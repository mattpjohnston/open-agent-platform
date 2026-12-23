package proxy

import (
	"math"
	"math/big"
	"strconv"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func usdToExactRat(usd float64) *big.Rat {
	if usd <= 0 || math.IsNaN(usd) || math.IsInf(usd, 0) {
		return nil
	}
	r, ok := new(big.Rat).SetString(strconv.FormatFloat(usd, 'g', -1, 64))
	if !ok || r.Sign() <= 0 {
		return nil
	}
	return r
}

// BreakerConfig sets unattended Chore Mode safety limits.
// All fields must remain zero in Craft Mode.
type BreakerConfig struct {
	MaxDuration time.Duration
	MaxRequests int
	MaxSpendUSD float64
	Now         func() time.Time
}

// Breaker enforces unattended-only Chore Mode circuit breakers while leaving
// interactive Craft Mode strictly unlimited. Spend caps are enforced retrospectively
// after each completed response using exact rational decimal accumulation so neither
// binary floating-point drift nor per-response rounding misses an exact spend threshold.
type Breaker struct {
	mode        domain.RunMode
	maxDuration time.Duration
	maxRequests int
	maxSpend    *big.Rat
	now         func() time.Time
	startedAt   time.Time

	mu        sync.Mutex
	requests  int
	spend     *big.Rat
	tripped   bool
	trippedBy string
}

// NewBreaker constructs a Breaker enforcing zero limits in Craft Mode and configured
// wall-time, request-count, and spend limits in Chore Mode.
func NewBreaker(mode domain.RunMode, cfg BreakerConfig) (*Breaker, error) {
	var (
		vp  domain.ValidPolicy
		err error
	)
	switch {
	case mode == domain.RunModeCraft && cfg.MaxDuration == 0 && cfg.MaxRequests == 0 && cfg.MaxSpendUSD == 0:
		vp = domain.CraftPolicy()
	case mode == domain.RunModeChore:
		vp, err = domain.ChorePolicy(cfg.MaxDuration, cfg.MaxRequests, cfg.MaxSpendUSD)
	default:
		vp, err = domain.NewValidPolicy(domain.Policy{
			Mode:        mode,
			MaxDuration: cfg.MaxDuration,
			MaxRequests: cfg.MaxRequests,
			MaxSpendUSD: cfg.MaxSpendUSD,
		})
	}
	if err != nil {
		if mode == domain.RunModeCraft {
			return nil, security.InvalidInputError("craft mode forbids duration, request, or spend limits")
		}
		return nil, security.InvalidInputError("invalid circuit breaker policy")
	}
	pol := vp.Policy()
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Breaker{
		mode:        pol.Mode,
		maxDuration: pol.MaxDuration,
		maxRequests: pol.MaxRequests,
		maxSpend:    usdToExactRat(pol.MaxSpendUSD),
		spend:       new(big.Rat),
		now:         nowFn,
		startedAt:   nowFn(),
	}, nil
}

// HasSpendCap reports whether a Chore Mode spend limit is active.
func (b *Breaker) HasSpendCap() bool {
	return b != nil && b.mode == domain.RunModeChore && b.maxSpend != nil
}

// RemainingDuration returns the wall-time remaining before Chore Mode max_duration trips,
// or 0 if no duration cap is active.
func (b *Breaker) RemainingDuration() time.Duration {
	if b == nil || b.mode != domain.RunModeChore || b.maxDuration <= 0 {
		return 0
	}
	rem := b.maxDuration - b.now().Sub(b.startedAt)
	if rem < time.Millisecond {
		return time.Millisecond
	}
	return rem
}

// Trip forces the Chore Mode breaker open with reason. It is a no-op in Craft Mode.
func (b *Breaker) Trip(reason string) {
	if b == nil || b.mode != domain.RunModeChore {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.tripped {
		b.tripped = true
		b.trippedBy = reason
	}
}

func (b *Breaker) trippedError() error {
	switch b.trippedBy {
	case "chore mode max_duration exceeded":
		return security.CircuitTrippedError("chore mode max_duration exceeded")
	case "chore mode max_requests exceeded":
		return security.CircuitTrippedError("chore mode max_requests exceeded")
	case "chore mode max_spend_usd exceeded":
		return security.CircuitTrippedError("chore mode max_spend_usd exceeded")
	case "chore mode usage parse failed":
		return security.CircuitTrippedError("chore mode usage parse failed")
	case "chore mode inference response missing usage":
		return security.CircuitTrippedError("chore mode inference response missing usage")
	case "chore mode inference stream incomplete":
		return security.CircuitTrippedError("chore mode inference stream incomplete")
	default:
		return security.CircuitTrippedError("chore mode circuit breaker tripped")
	}
}

// Allow checks whether another request may proceed and increments request count in Chore Mode.
func (b *Breaker) Allow() error {
	if b == nil {
		return nil
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.mode == domain.RunModeCraft {
		return security.CheckInvariant(!b.tripped, "craft mode breaker must never trip")
	}

	if b.tripped {
		return b.trippedError()
	}
	if b.maxDuration > 0 && b.now().Sub(b.startedAt) >= b.maxDuration {
		b.tripped = true
		b.trippedBy = "chore mode max_duration exceeded"
		return security.CircuitTrippedError("chore mode max_duration exceeded")
	}
	if b.maxRequests > 0 && b.requests >= b.maxRequests {
		b.tripped = true
		b.trippedBy = "chore mode max_requests exceeded"
		return security.CircuitTrippedError("chore mode max_requests exceeded")
	}
	if b.maxSpend != nil && b.spend.Cmp(b.maxSpend) >= 0 {
		b.tripped = true
		b.trippedBy = "chore mode max_spend_usd exceeded"
		return security.CircuitTrippedError("chore mode max_spend_usd exceeded")
	}
	b.requests++
	return nil
}

// RecordUsage accumulates observed usage in exact decimal rationals and latches
// spend caps in Chore Mode.
func (b *Breaker) RecordUsage(u Usage) {
	b.recordSpend(u, usdToExactRat(u.EstimatedUSD))
}

func (b *Breaker) recordSpend(u Usage, exactUSD *big.Rat) {
	if b == nil || b.mode == domain.RunModeCraft {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	switch {
	case math.IsInf(u.EstimatedUSD, 1) && b.maxSpend != nil:
		b.spend.Set(b.maxSpend)
	case exactUSD != nil:
		b.spend.Add(b.spend, exactUSD)
	}
	if b.maxSpend != nil && b.spend.Cmp(b.maxSpend) >= 0 && !b.tripped {
		b.tripped = true
		b.trippedBy = "chore mode max_spend_usd exceeded"
	}
}

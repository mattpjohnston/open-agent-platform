package proxy

import (
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// BreakerConfig sets unattended Chore Mode safety limits.
// All fields must remain zero in Craft Mode.
type BreakerConfig struct {
	MaxDuration time.Duration
	MaxRequests int
	MaxSpendUSD float64
	Now         func() time.Time
}

// Breaker enforces unattended-only Chore Mode circuit breakers while leaving
// interactive Craft Mode strictly unlimited.
type Breaker struct {
	mode        domain.RunMode
	maxDuration time.Duration
	maxRequests int
	maxSpendUSD float64
	now         func() time.Time
	startedAt   time.Time

	mu        sync.Mutex
	requests  int
	spendUSD  float64
	tripped   bool
	trippedBy string
}

// NewBreaker constructs a Breaker enforcing zero limits in Craft Mode and configured
// wall-time, request-count, and spend limits in Chore Mode.
func NewBreaker(mode domain.RunMode, cfg BreakerConfig) (*Breaker, error) {
	vp, err := domain.NewValidPolicy(domain.Policy{
		Mode:        mode,
		MaxDuration: cfg.MaxDuration,
		MaxRequests: cfg.MaxRequests,
		MaxSpendUSD: cfg.MaxSpendUSD,
	})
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
		maxSpendUSD: pol.MaxSpendUSD,
		now:         nowFn,
		startedAt:   nowFn(),
	}, nil
}

// Mode returns the RunMode the breaker was constructed with.
func (b *Breaker) Mode() domain.RunMode {
	if b == nil {
		return domain.RunModeCraft
	}
	return b.mode
}

// HasSpendCap reports whether a Chore Mode spend limit is active.
func (b *Breaker) HasSpendCap() bool {
	return b != nil && b.mode == domain.RunModeChore && b.maxSpendUSD > 0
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
		return security.CircuitTrippedError(b.trippedBy)
	}
	if b.maxDuration > 0 && b.now().Sub(b.startedAt) >= b.maxDuration {
		b.tripped = true
		b.trippedBy = "chore mode max_duration exceeded"
		return security.CircuitTrippedError(b.trippedBy)
	}
	if b.maxRequests > 0 && b.requests >= b.maxRequests {
		b.tripped = true
		b.trippedBy = "chore mode max_requests exceeded"
		return security.CircuitTrippedError(b.trippedBy)
	}
	if b.maxSpendUSD > 0 && b.spendUSD >= b.maxSpendUSD {
		b.tripped = true
		b.trippedBy = "chore mode max_spend_usd exceeded"
		return security.CircuitTrippedError(b.trippedBy)
	}
	b.requests++
	return nil
}

// RecordUsage accumulates observed usage and latches spend caps in Chore Mode.
func (b *Breaker) RecordUsage(u Usage) {
	if b == nil || b.mode == domain.RunModeCraft {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if u.EstimatedUSD > 0 {
		b.spendUSD += u.EstimatedUSD
	}
	if b.maxSpendUSD > 0 && b.spendUSD >= b.maxSpendUSD && !b.tripped {
		b.tripped = true
		b.trippedBy = "chore mode max_spend_usd exceeded"
	}
}

package proxy

import (
	"errors"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func propProxySeed(t *testing.T) uint64 {
	t.Helper()
	if raw := strings.TrimSpace(os.Getenv("OAP_PROP_SEED")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			t.Fatalf("invalid OAP_PROP_SEED %q: %v", raw, err)
		}
		return v
	}
	return 77
}

func TestPropertyBreakerCraftUnlimitedAndChoreMonotonicLatch(t *testing.T) {
	seed := propProxySeed(t)
	rng := rand.New(rand.NewPCG(seed, seed^0xa5a5a5a5a5a5a5a5))

	const trials = 1500
	for trial := range trials {
		// Property 1: Craft Mode never fails Allow regardless of requests, spend, Trip, or elapsed time.
		nowCraft := time.Unix(1700000000, 0).UTC()
		craft, err := NewBreaker(domain.RunModeCraft, BreakerConfig{Now: func() time.Time { return nowCraft }})
		if err != nil {
			t.Fatalf("craft breaker failed: %v", err)
		}
		for step := range 10 {
			nowCraft = nowCraft.Add(time.Duration(rng.IntN(3600)) * time.Second)
			craft.Trip("ignored")
			craft.RecordUsage(Usage{InputTokens: 1000, OutputTokens: 1000, EstimatedUSD: float64(step+1) * 100.0})
			if err := craft.Allow(); err != nil {
				t.Fatalf("seed=%d trial=%d step=%d: craft breaker tripped unexpectedly: %v", seed, trial, step, err)
			}
		}

		// Property 2: Chore Mode trips when limits are hit and stays permanently latched.
		nowChore := time.Unix(1700000000, 0).UTC()
		maxReq := rng.IntN(6) + 1
		maxDur := time.Duration(rng.IntN(10)+1) * time.Second
		maxSpendTenths := rng.IntN(50) + 10
		maxSpend := float64(maxSpendTenths) / 10.0
		chore, err := NewBreaker(domain.RunModeChore, BreakerConfig{
			MaxRequests: maxReq,
			MaxDuration: maxDur,
			MaxSpendUSD: maxSpend,
			Now:         func() time.Time { return nowChore },
		})
		if err != nil {
			t.Fatalf("chore breaker failed: %v", err)
		}
		var (
			reqs        int
			spendTenths int
			elapsed     time.Duration
			tripped     bool
		)
		for range 12 {
			dt := time.Duration(rng.IntN(4)) * time.Second
			nowChore = nowChore.Add(dt)
			elapsed += dt

			shouldTrip := tripped || elapsed >= maxDur || reqs >= maxReq || spendTenths >= maxSpendTenths
			allowErr := chore.Allow()
			if shouldTrip {
				if !errors.Is(allowErr, security.ErrCircuitTripped) {
					t.Fatalf("seed=%d trial=%d: expected circuit trip (elapsed=%v reqs=%d spend=%.1f max=%.1f), got %v",
						seed, trial, elapsed, reqs, float64(spendTenths)/10.0, maxSpend, allowErr)
				}
				tripped = true
			} else if allowErr != nil {
				t.Fatalf("seed=%d trial=%d: unexpected trip before limits: %v", seed, trial, allowErr)
			}
			if !tripped {
				reqs++
				deltaTenths := rng.IntN(20)
				chore.RecordUsage(Usage{EstimatedUSD: float64(deltaTenths) / 10.0})
				spendTenths += deltaTenths
				if spendTenths >= maxSpendTenths {
					tripped = true
				}
			}
		}
	}
}

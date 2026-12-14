package domain

import (
	"math"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func propSeed(t *testing.T) uint64 {
	t.Helper()
	if raw := strings.TrimSpace(os.Getenv("OAP_PROP_SEED")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			t.Fatalf("invalid OAP_PROP_SEED %q: %v", raw, err)
		}
		return v
	}
	return 42
}

func TestPropertyDomainPolicyAndStateMachine(t *testing.T) {
	seed := propSeed(t)
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // deterministic seeded RNG in property test (2026-12-10)

	statuses := []RunStatus{
		RunStatusPending,
		RunStatusRunning,
		RunStatusSucceeded,
		RunStatusFailed,
		RunStatusCancelled,
		RunStatusBlocked,
	}

	const iterations = 1500
	for i := range iterations {
		dur := time.Duration(rng.Int64N(int64(2 * time.Hour)))
		reqs := rng.IntN(1000)
		spend := float64(rng.IntN(10000)) / 100.0
		switch i % 3 {
		case 0:
			// Craft Mode never permits positive limits.
			craft := Policy{
				Mode:        RunModeCraft,
				MaxDuration: dur,
				MaxRequests: reqs,
				MaxSpendUSD: spend,
			}
			err := craft.Validate()
			_, vpErr := NewValidPolicy(craft)
			wantErr := dur > 0 || reqs > 0 || spend > 0
			if (err != nil) != wantErr || (vpErr != nil) != wantErr {
				t.Fatalf("seed=%d iter=%d: craft policy mismatch dur=%v reqs=%d spend=%v err=%v", seed, i, dur, reqs, spend, err)
			}
		case 1:
			// Negative or non-finite values always fail in Chore Mode.
			bad := Policy{Mode: RunModeChore}
			switch rng.IntN(5) {
			case 0:
				bad.MaxDuration = -time.Duration(rng.IntN(1000) + 1)
			case 1:
				bad.MaxRequests = -(rng.IntN(100) + 1)
			case 2:
				bad.MaxSpendUSD = -float64(rng.IntN(100)+1) / 10.0
			case 3:
				bad.MaxSpendUSD = math.NaN()
			case 4:
				bad.MaxSpendUSD = math.Inf(1)
			}
			if bad.Validate() == nil {
				t.Fatalf("seed=%d iter=%d: expected invalid chore policy to fail: %+v", seed, i, bad)
			}
		case 2:
			vp, err := ChorePolicy(dur, reqs, spend)
			if err != nil || vp.Policy().Mode != RunModeChore {
				t.Fatalf("seed=%d iter=%d: valid chore policy failed: %v", seed, i, err)
			}
		}

		// Lifecycle DAG properties hold over every sampled pair.
		from := statuses[rng.IntN(len(statuses))]
		to := statuses[rng.IntN(len(statuses))]
		if from.IsTerminal() && from.CanTransitionTo(to) {
			t.Fatalf("seed=%d iter=%d: terminal %q permitted transition to %q", seed, i, from, to)
		}
		if from == RunStatusPending && to == RunStatusSucceeded && from.CanTransitionTo(to) {
			t.Fatalf("seed=%d iter=%d: pending must never jump straight to succeeded", seed, i)
		}

		// SafeRelPath always blocks traversal, case-shifted restricted names, slashes, and control bytes.
		badPaths := []string{
			"../" + strconv.Itoa(i),
			"/" + strconv.Itoa(i),
			"dir\\.mcp.json",
			".MCP.json",
			"sub/.GiT/config",
			"a\rb",
		}
		picked := badPaths[rng.IntN(len(badPaths))]
		if _, err := NewSafeRelPath(picked); err == nil {
			t.Fatalf("seed=%d iter=%d: expected SafeRelPath rejection for %q", seed, i, picked)
		}

		// GateDecision transitions are strictly monotonic from pending to terminal states.
		decisions := []GateDecision{GateDecisionPending, GateDecisionApproved, GateDecisionRejected}
		dFrom := decisions[rng.IntN(len(decisions))]
		dTo := decisions[rng.IntN(len(decisions))]
		if dFrom.IsTerminal() && dFrom.CanTransitionTo(dTo) {
			t.Fatalf("seed=%d iter=%d: terminal gate %q permitted transition to %q", seed, i, dFrom, dTo)
		}
		if !dFrom.CanTransitionTo(GateDecisionPending) {
			// always true
		} else {
			t.Fatalf("seed=%d iter=%d: gate must never transition back to pending", seed, i)
		}
	}
}

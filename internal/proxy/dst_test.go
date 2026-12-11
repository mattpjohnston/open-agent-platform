package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func simSeeds(t *testing.T) []uint64 {
	t.Helper()
	if raw := strings.TrimSpace(os.Getenv("OAP_SIM_SEED")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			t.Fatalf("invalid OAP_SIM_SEED %q: %v", raw, err)
		}
		return []uint64{v}
	}
	count := 50
	if testing.Short() {
		count = 10
	}
	if raw := strings.TrimSpace(os.Getenv("OAP_SIM_SEEDS")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			t.Fatalf("invalid OAP_SIM_SEEDS %q", raw)
		}
		count = v
	}
	out := make([]uint64, count)
	for i := range count {
		out[i] = uint64(i + 1)
	}
	return out
}

func runProxySim(seed uint64) (string, error) {
	rng := rand.New(rand.NewPCG(seed, seed^0x51a7)) //nolint:gosec // deterministic seeded DST RNG in test (2026-12-10)
	simTime := time.Unix(1700000000, 0).UTC()

	mode := domain.RunModeCraft
	var cfg BreakerConfig
	cfg.Now = func() time.Time { return simTime }
	if seed%2 == 1 {
		mode = domain.RunModeChore
		cfg.MaxDuration = time.Duration(rng.IntN(15)+1) * time.Second
		cfg.MaxRequests = rng.IntN(12) + 1
		cfg.MaxSpendUSD = float64(rng.IntN(80)+5) / 10.0
	}

	b, err := NewBreaker(mode, cfg)
	if err != nil {
		return "", err
	}

	var trace bytes.Buffer
	latched := false
	for tick := range 120 {
		switch rng.IntN(4) {
		case 0:
			simTime = simTime.Add(time.Duration(rng.IntN(1500)) * time.Millisecond)
			_, _ = fmt.Fprintf(&trace, "t=%d advance rem=%v\n", tick, b.RemainingDuration())
		case 1:
			aerr := b.Allow()
			if mode == domain.RunModeCraft && aerr != nil {
				return "", fmt.Errorf("seed=%d tick=%d craft breaker failed Allow: %w", seed, tick, aerr)
			}
			if latched && aerr == nil {
				return "", fmt.Errorf("seed=%d tick=%d chore breaker un-latched", seed, tick)
			}
			if errors.Is(aerr, security.ErrCircuitTripped) {
				latched = true
			}
			_, _ = fmt.Fprintf(&trace, "t=%d allow err=%v\n", tick, aerr)
		case 2:
			delta := float64(rng.IntN(25)) / 10.0
			b.RecordUsage(Usage{InputTokens: 100, OutputTokens: 50, EstimatedUSD: delta})
			_, _ = fmt.Fprintf(&trace, "t=%d usage=%.2f\n", tick, delta)
		case 3:
			b.Trip("sim-trip")
			if mode == domain.RunModeChore {
				latched = true
			}
			_, _ = fmt.Fprintf(&trace, "t=%d trip\n", tick)
		}
	}

	sum := sha256.Sum256(trace.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

func TestDeterministicSimulationBreakerReplay(t *testing.T) {
	for _, seed := range simSeeds(t) {
		h1, err1 := runProxySim(seed)
		if err1 != nil {
			t.Fatalf("sim failed for seed %d: %v", seed, err1)
		}
		h2, err2 := runProxySim(seed)
		if err2 != nil {
			t.Fatalf("replay failed for seed %d: %v", seed, err2)
		}
		if h1 != h2 {
			t.Fatalf("non-deterministic trace hash for seed %d: %s vs %s", seed, h1, h2)
		}
	}
}

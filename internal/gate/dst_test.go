package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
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

var (
	gateSQLiteTplOnce  sync.Once
	gateSQLiteTplBytes []byte
	errGateSQLiteTpl   error
)

func seedEmptyGateSQLite(stateDir string) error {
	gateSQLiteTplOnce.Do(func() {
		dir, err := os.MkdirTemp("", "oap-gate-tpl-")
		if err != nil {
			errGateSQLiteTpl = err
			return
		}
		defer func() { _ = os.RemoveAll(dir) }()
		st, err := store.OpenSQLite(dir, nil)
		if err != nil {
			errGateSQLiteTpl = err
			return
		}
		if err := st.Close(); err != nil {
			errGateSQLiteTpl = err
			return
		}
		gateSQLiteTplBytes, errGateSQLiteTpl = os.ReadFile(filepath.Join(dir, "oap.db")) //nolint:gosec // reads clean template SQLite schema bytes from temp dir (2026-12-22)
	})
	if errGateSQLiteTpl != nil {
		return errGateSQLiteTpl
	}
	return os.WriteFile(filepath.Join(stateDir, "oap.db"), gateSQLiteTplBytes, 0o600)
}

func runGateSim(stateDir string, seed uint64) (string, error) {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e37)) //nolint:gosec // deterministic seeded DST RNG in test (2026-12-11)
	if err := seedEmptyGateSQLite(stateDir); err != nil {
		return "", err
	}
	st, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = st.Close() }()

	simTime := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	ctx := context.Background()
	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-sim-1",
		Mode:      domain.RunModeChore,
		Status:    domain.RunStatusRunning,
		Repo:      "mattpjohnston/open-agent-platform",
		Harness:   "exec",
		CreatedAt: simTime,
		UpdatedAt: simTime,
	}); err != nil {
		return "", err
	}

	budget := domain.PacingBudget{MaxPendingPerHuman: 3, MaxOutboundPerChannelHour: 4}
	win := domain.PublishWindow{Timezone: "UTC", Days: []string{"mon", "tue", "wed", "thu", "fri"}, Start: "09:00", End: "17:00"}
	q := NewQueue(st, nil, func() time.Time { return simTime })

	var trace bytes.Buffer
	var gateSeq int
	kinds := []domain.GateKind{domain.GateKindTaste, domain.GateKindAccountability, domain.GateKindMeatProxy}
	for tick := range 60 {
		switch rng.IntN(5) {
		case 0:
			simTime = simTime.Add(time.Duration(rng.IntN(45)+1) * time.Minute)
			dec, werr := EvaluatePublishWindow(win, simTime)
			if werr != nil {
				return "", werr
			}
			_, _ = fmt.Fprintf(&trace, "t=%d win=%v\n", tick, dec.Allowed)
		case 1:
			gateSeq++
			id := fmt.Sprintf("gate-%d", gateSeq)
			mode := domain.RunModeChore
			if rng.IntN(3) == 0 {
				mode = domain.RunModeCraft
			}
			g, enqErr := q.Enqueue(ctx, EnqueueRequest{
				ID:           id,
				RunID:        "run-sim-1",
				Kind:         kinds[rng.IntN(len(kinds))],
				Assignee:     "matt",
				Channel:      "github",
				Reason:       "dst gate check",
				Mode:         mode,
				PacingBudget: &budget,
			})
			if mode == domain.RunModeCraft && enqErr != nil {
				return "", fmt.Errorf("seed=%d tick=%d craft gate throttled: %w", seed, tick, enqErr)
			}
			_, _ = fmt.Fprintf(&trace, "t=%d enq=%s ok=%v dec=%s\n", tick, id, enqErr == nil, g.Decision)
		case 2:
			pending, lerr := q.List(ctx, store.GateFilter{Decision: domain.GateDecisionPending})
			if lerr != nil {
				return "", lerr
			}
			if len(pending) > 0 {
				target := pending[rng.IntN(len(pending))]
				var rerr error
				if rng.IntN(2) == 0 {
					_, rerr = q.Approve(ctx, target.ID, "matt", "ok")
				} else {
					_, rerr = q.Reject(ctx, target.ID, "matt", "no")
				}
				if rerr != nil {
					return "", rerr
				}
				// Re-resolving a terminal gate must always fail.
				if _, retryErr := q.Approve(ctx, target.ID, "matt", "retry"); retryErr == nil {
					return "", fmt.Errorf("seed=%d tick=%d resolved gate %s accepted duplicate resolution", seed, tick, target.ID)
				}
				_, _ = fmt.Fprintf(&trace, "t=%d resolve=%s\n", tick, target.ID)
			}
		case 3:
			dec, perr := CheckPacing(ctx, st, budget, "matt", "github", simTime)
			if dec.Allowed {
				if recErr := st.RecordOutboundEvent(ctx, "github", "publish", "run-sim-1", simTime); recErr != nil {
					return "", recErr
				}
			}
			_, _ = fmt.Fprintf(&trace, "t=%d pace=%v pend=%d out=%d err=%v\n", tick, dec.Allowed, dec.PendingForHuman, dec.OutboundInLastHour, perr != nil)
		case 4:
			stats, serr := q.Stats(ctx, "run-sim-1")
			if serr != nil {
				return "", serr
			}
			if stats.Pending+stats.Approved+stats.Rejected != stats.Total {
				return "", fmt.Errorf("seed=%d tick=%d broken gate stats sum: %+v", seed, tick, stats)
			}
			_, _ = fmt.Fprintf(&trace, "t=%d stats=%d/%d\n", tick, stats.MeatProxyCount, stats.Total)
		}
	}
	sum := sha256.Sum256(trace.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

func TestDeterministicSimulationGateReplay(t *testing.T) {
	t.Parallel()
	for _, seed := range simSeeds(t) {
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			t.Parallel()
			h1, err := runGateSim(t.TempDir(), seed)
			if err != nil {
				t.Fatalf("first gate sim failed: %v", err)
			}
			h2, err := runGateSim(t.TempDir(), seed)
			if err != nil {
				t.Fatalf("replay gate sim failed: %v", err)
			}
			if h1 != h2 {
				t.Fatalf("seed=%d gate DST trace diverged: %s != %s", seed, h1, h2)
			}
		})
	}
}

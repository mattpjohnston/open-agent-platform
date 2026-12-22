package control_test

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

var (
	controlSQLiteTplOnce  sync.Once
	controlSQLiteTplBytes []byte
	errControlSQLiteTpl   error

	controlRSAOnce sync.Once
	controlRSAKey  *rsa.PrivateKey
	errControlRSA  error
)

func openSeededControlSQLite(t *testing.T, backstop *security.SecretBackstop) *store.SQLiteStore {
	t.Helper()
	controlSQLiteTplOnce.Do(func() {
		dir, err := os.MkdirTemp("", "oap-ctrl-tpl-")
		if err != nil {
			errControlSQLiteTpl = err
			return
		}
		defer func() { _ = os.RemoveAll(dir) }()
		st, err := store.OpenSQLite(dir, nil)
		if err != nil {
			errControlSQLiteTpl = err
			return
		}
		if err := st.Close(); err != nil {
			errControlSQLiteTpl = err
			return
		}
		controlSQLiteTplBytes, errControlSQLiteTpl = os.ReadFile(filepath.Join(dir, "oap.db")) //nolint:gosec // reads clean template SQLite schema bytes from temp dir (2026-12-22)
	})
	if errControlSQLiteTpl != nil {
		t.Fatal(errControlSQLiteTpl)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "oap.db"), controlSQLiteTplBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLite(dir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func sharedControlRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	controlRSAOnce.Do(func() {
		controlRSAKey, errControlRSA = rsa.GenerateKey(cryptorand.Reader, 2048)
	})
	if errControlRSA != nil {
		t.Fatal(errControlRSA)
	}
	return controlRSAKey
}

func simSeeds(t *testing.T) int {
	t.Helper()
	if raw := strings.TrimSpace(os.Getenv("OAP_SIM_SEEDS")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			t.Fatalf("invalid OAP_SIM_SEEDS %q: %v", raw, err)
		}
		return n
	}
	return 20
}

func TestDeterministicSimulationControlReplay(t *testing.T) {
	t.Parallel()
	seeds := simSeeds(t)
	labelsPool := []string{"linux", "gpu", "xcode"}

	for seed := 1; seed <= seeds; seed++ {
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewPCG(uint64(seed), uint64(seed)^0x517cc1b727220a95)) //nolint:gosec // deterministic DST seed PRNG (2026-12-14)
			q := control.NewPriorityQueue()

			st := openSeededControlSQLite(t, nil)
			defer func() { _ = st.Close() }()
			now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
			sched := domain.Schedule{
				ID:        "dst-cron",
				Cron:      "* * * * *",
				Repos:     []string{"org/a"},
				Mode:      domain.RunModeChore,
				Harness:   "exec",
				Command:   []string{"true"},
				Enabled:   true,
				CreatedAt: now,
			}
			if err := st.UpsertSchedule(context.Background(), sched); err != nil {
				t.Fatal(err)
			}
			scheduler := control.NewCronScheduler(st, q, nil, func() time.Time { return now }, nil)

			pol := domain.SpawnPolicy{MaxDepth: 2, MaxChildren: 3, RequireApproval: true}
			outstanding := make(map[string]control.QueuedJob)
			firedMinutes := make(map[int64]bool)

			for step := 0; step < 30; step++ {
				switch rng.IntN(4) {
				case 0:
					mode := domain.RunModeChore
					if rng.IntN(3) == 0 {
						mode = domain.RunModeCraft
					}
					lbl := labelsPool[rng.IntN(len(labelsPool))]
					req := map[string]string{"cap": lbl}
					job := control.QueuedJob{
						RunID:          fmt.Sprintf("sim-%d-%d", seed, step),
						Mode:           mode,
						Repo:           "org/app",
						Harness:        "exec",
						Command:        []string{"true"},
						RequiredLabels: req,
						EnqueuedAt:     now,
					}
					if err := q.Enqueue(job); err != nil {
						t.Fatalf("seed=%d step=%d enqueue failed: %v", seed, step, err)
					}
					outstanding[job.RunID] = job

				case 1:
					capLabel := labelsPool[rng.IntN(len(labelsPool))]
					worker := domain.WorkerInfo{
						ID:     fmt.Sprintf("w-%d", rng.IntN(3)),
						Labels: map[string]string{"cap": capLabel},
					}
					hasMatchingCraft := false
					for _, job := range outstanding {
						if job.Mode == domain.RunModeCraft && worker.MatchesLabels(job.RequiredLabels) {
							hasMatchingCraft = true
							break
						}
					}
					popped, ok := q.DequeueFor(worker)
					if ok {
						delete(outstanding, popped.RunID)
						if hasMatchingCraft && popped.Mode != domain.RunModeCraft {
							t.Fatalf("seed=%d step=%d: INVARIANT VIOLATED chore %s popped ahead of matching craft", seed, step, popped.RunID)
						}
						if !worker.MatchesLabels(popped.RequiredLabels) {
							t.Fatalf("seed=%d step=%d: popped job labels mismatched worker", seed, step)
						}
					} else if hasMatchingCraft {
						t.Fatalf("seed=%d step=%d: matching craft existed but DequeueFor returned false", seed, step)
					}

				case 2:
					depth := rng.IntN(4)
					children := rng.IntN(5)
					approved := rng.IntN(2) == 1
					err := pol.CanSpawn(depth, children, approved)
					shouldFail := depth+1 > pol.MaxDepth || children >= pol.MaxChildren || !approved
					if (err != nil) != shouldFail {
						t.Fatalf("seed=%d step=%d: CanSpawn(%d,%d,%v) mismatch err=%v", seed, step, depth, children, approved, err)
					}

				case 3:
					offsetSec := rng.IntN(180)
					ts := now.Add(time.Duration(offsetSec) * time.Second)
					minSlot := ts.UTC().Truncate(time.Minute).Unix()
					triggered, err := scheduler.Tick(context.Background(), ts)
					if err != nil {
						t.Fatalf("seed=%d step=%d tick failed: %v", seed, step, err)
					}
					if firedMinutes[minSlot] && len(triggered) > 0 {
						t.Fatalf("seed=%d step=%d: duplicate cron fire in minute %d", seed, step, minSlot)
					}
					if len(triggered) > 0 {
						firedMinutes[minSlot] = true
						for _, r := range triggered {
							outstanding[r.ID] = control.QueuedJob{
								RunID:   r.ID,
								Mode:    r.Mode,
								Repo:    r.Repo,
								Harness: r.Harness,
								Command: []string{"true"},
							}
						}
					}
				}
			}
		})
	}
}

func TestDeterministicSimulationWorkerLeaseLifecycle(t *testing.T) {
	t.Parallel()
	seeds := simSeeds(t)
	ctx := context.Background()

	for seed := 1; seed <= seeds; seed++ {
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewPCG(uint64(seed)^0x9e3779b97f4a7c15, uint64(seed))) //nolint:gosec // deterministic DST seed PRNG (2026-12-16)
			st := openSeededControlSQLite(t, nil)
			defer func() { _ = st.Close() }()

			now := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
			grace := 30 * time.Second
			runID := fmt.Sprintf("sim-lease-%d", seed)
			workerID := fmt.Sprintf("w-sim-%d", seed%3)
			leaseID := fmt.Sprintf("lease-%d-0", seed)

			run := domain.Run{
				ID:        runID,
				Mode:      domain.RunModeCraft,
				Status:    domain.RunStatusPending,
				Repo:      "org/sim",
				Harness:   "exec",
				CreatedAt: now,
				UpdatedAt: now,
			}
			job := store.QueuedJobRecord{
				RunID:      runID,
				Mode:       domain.RunModeCraft,
				Repo:       "org/sim",
				Harness:    "exec",
				Command:    []string{"true"},
				State:      "queued",
				EnqueuedAt: now,
			}
			if err := st.CreateQueuedRuns(ctx, []domain.Run{run}, []store.QueuedJobRecord{job}); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := st.LeaseQueuedJob(ctx, runID, workerID, leaseID, now); err != nil || !ok {
				t.Fatalf("seed=%d LeaseQueuedJob failed: ok=%v err=%v", seed, ok, err)
			}
			if err := st.MarkLeasedRunRunning(ctx, runID, workerID, leaseID, now); err != nil {
				t.Fatal(err)
			}

			var (
				maxWorkerSeq int64
				persistedCnt int
				leaseAlive   = true
				disconnected = false
				expiresAt    time.Time
			)

			for step := 0; step < 25 && leaseAlive; step++ {
				switch rng.IntN(4) {
				case 0: // Emit new or replayed event seq.
					var seq int64
					if maxWorkerSeq > 0 && rng.IntN(2) == 0 {
						seq = int64(rng.IntN(int(maxWorkerSeq)) + 1) // replay
					} else {
						seq = maxWorkerSeq + 1
					}
					applied, aerr := st.AppendWorkerEventDedup(ctx, runID, workerID, leaseID, seq, domain.Event{
						ID:        fmt.Sprintf("ev-%d-%d-%d", seed, step, seq),
						RunID:     runID,
						Type:      "log",
						Timestamp: now,
						Summary:   fmt.Sprintf("seq-%d", seq),
					})
					if aerr != nil {
						t.Fatalf("seed=%d step=%d AppendWorkerEventDedup failed: %v", seed, step, aerr)
					}
					if seq <= maxWorkerSeq {
						if applied {
							t.Fatalf("seed=%d step=%d: replayed seq %d <= %d was applied twice", seed, step, seq, maxWorkerSeq)
						}
					} else {
						if !applied {
							t.Fatalf("seed=%d step=%d: fresh seq %d was not applied", seed, step, seq)
						}
						maxWorkerSeq = seq
						persistedCnt++
					}

				case 1: // Transient disconnect within grace.
					if !disconnected {
						expiresAt = now.Add(grace)
						if err := st.SetWorkerLeasesExpiry(ctx, workerID, []string{leaseID}, expiresAt); err != nil {
							t.Fatal(err)
						}
						disconnected = true
					}
					// Advance time strictly inside grace and verify ExpireStaleLeases NEVER reaps early.
					probe := now.Add(5 * time.Second)
					if probe.Before(expiresAt) {
						now = probe
						_, expiredIDs, eerr := st.ExpireStaleLeases(ctx, now)
						if eerr != nil {
							t.Fatal(eerr)
						}
						if len(expiredIDs) > 0 {
							t.Fatalf("seed=%d step=%d: lease reaped prematurely at %v < %v", seed, step, now, expiresAt)
						}
					}

				case 2: // Reconnect and claim lease.
					if disconnected {
						accepted, rejected, _, _, rerr := st.ResumeWorkerLeases(ctx, workerID, []string{leaseID}, time.Time{}, now)
						if rerr != nil {
							t.Fatal(rerr)
						}
						if now.Before(expiresAt) {
							if len(accepted) != 1 || len(rejected) != 0 {
								t.Fatalf("seed=%d step=%d: expected unexpired lease resume accepted, got acc=%d rej=%d", seed, step, len(accepted), len(rejected))
							}
							disconnected = false
							expiresAt = time.Time{}
						} else {
							if len(accepted) != 0 || len(rejected) != 1 {
								t.Fatalf("seed=%d step=%d: expected expired lease resume rejected, got acc=%d rej=%d", seed, step, len(accepted), len(rejected))
							}
							leaseAlive = false
						}
					}

				case 3: // Advance clock past expiry if disconnected.
					if disconnected {
						now = expiresAt.Add(time.Second)
						_, expiredIDs, eerr := st.ExpireStaleLeases(ctx, now)
						if eerr != nil {
							t.Fatal(eerr)
						}
						if len(expiredIDs) != 1 || expiredIDs[0] != runID {
							t.Fatalf("seed=%d step=%d: expected expired run %s, got %v", seed, step, runID, expiredIDs)
						}
						r, _, _ := st.GetRun(ctx, runID)
						if r.Status != domain.RunStatusFailed {
							t.Fatalf("seed=%d step=%d: expected expired running lease status=failed, got %q", seed, step, r.Status)
						}
						leaseAlive = false
					}
				}
			}

			evs, err := st.ListEvents(ctx, runID, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(evs) != persistedCnt {
				t.Fatalf("seed=%d: expected exactly %d persisted unique events, got %d", seed, persistedCnt, len(evs))
			}
		})
	}
}

package control_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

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
	seeds := simSeeds(t)
	labelsPool := []string{"linux", "gpu", "xcode"}

	for seed := 1; seed <= seeds; seed++ {
		rng := rand.New(rand.NewPCG(uint64(seed), uint64(seed)^0x517cc1b727220a95)) //nolint:gosec // deterministic DST seed PRNG (2026-12-14)
		q := control.NewPriorityQueue()

		st, err := store.OpenSQLite(t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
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
		_ = st.Close()
	}
}

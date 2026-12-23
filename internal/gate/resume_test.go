package gate_test

import (
	"context"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/gate"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestQueueApproveAndRejectUnifiedWithSpawnResume(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-parent-cli",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusRunning,
		Repo:      "repo",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	pol := domain.SpawnPolicy{MaxDepth: 2, MaxChildren: 4, RequireApproval: true}
	makePausedChild := func(childID, gateID string) {
		t.Helper()
		child := domain.Run{
			ID:          childID,
			ParentRunID: "run-parent-cli",
			Depth:       1,
			Mode:        domain.RunModeCraft,
			Status:      domain.RunStatusPending,
			Repo:        "repo",
			Harness:     "exec",
			CreatedAt:   now,
			UpdatedAt:   now,
			Labels:      map[string]string{"spawn_paused": "true", "spawn_gate_id": gateID},
		}
		job := store.QueuedJobRecord{
			RunID:      childID,
			Mode:       domain.RunModeCraft,
			Repo:       "repo",
			Harness:    "exec",
			Command:    []string{"true"},
			State:      "paused",
			EnqueuedAt: now,
		}
		g := &domain.Gate{
			ID:        gateID,
			RunID:     childID,
			Kind:      domain.GateKindAccountability,
			Decision:  domain.GateDecisionPending,
			Assignee:  "matt",
			Channel:   "control",
			Reason:    "approve spawned child",
			Metadata:  map[string]string{"action": "spawn", "child_run_id": childID},
			CreatedAt: now,
		}
		if err := st.CreateSpawnChild(ctx, "run-parent-cli", pol, child, job, g); err != nil {
			t.Fatal(err)
		}
	}

	makePausedChild("run-child-approve", "gate-spawn-approve")
	makePausedChild("run-child-reject", "gate-spawn-reject")

	q := gate.NewQueue(st, nil, func() time.Time { return now.Add(time.Second) })

	// CLI Queue.Approve must atomically promote the paused child job to recoverable queued state.
	if _, err := q.Approve(ctx, "gate-spawn-approve", "matt", "go"); err != nil {
		t.Fatalf("Queue.Approve failed: %v", err)
	}
	recoverable, err := st.ListRecoverableJobs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	resumed := false
	for _, rec := range recoverable {
		if rec.RunID == "run-child-approve" && rec.State == "queued" {
			resumed = true
		}
	}
	if !resumed {
		t.Fatalf("expected Queue.Approve to promote paused spawn child to queued, got recoverable=%+v", recoverable)
	}

	// CLI Queue.Reject must atomically cancel the paused child run.
	if _, err := q.Reject(ctx, "gate-spawn-reject", "matt", "no"); err != nil {
		t.Fatalf("Queue.Reject failed: %v", err)
	}
	rejectedChild, found, err := st.GetRun(ctx, "run-child-reject")
	if err != nil || !found || rejectedChild.Status != domain.RunStatusCancelled {
		t.Fatalf("expected Queue.Reject to cancel paused spawn child, got run=%+v found=%v err=%v", rejectedChild, found, err)
	}
}

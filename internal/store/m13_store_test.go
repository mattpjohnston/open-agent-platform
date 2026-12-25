package store_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestM13ListRunsPageFilteringAndKeysetPagination(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fixtures := []domain.Run{
		{ID: "run-a1", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded, Repo: "org/alpha", Harness: "exec", CreatedAt: base.Add(1 * time.Second), UpdatedAt: base.Add(1 * time.Second)},
		{ID: "run-a2", Mode: domain.RunModeCraft, Status: domain.RunStatusFailed, Repo: "org/alpha", Harness: "exec", CreatedAt: base.Add(2 * time.Second), UpdatedAt: base.Add(2 * time.Second)},
		// Equal timestamp tie-breaker: ordered DESC by ID ("run-b2" before "run-b1").
		{ID: "run-b1", Mode: domain.RunModeChore, Status: domain.RunStatusFailed, Repo: "org/beta", Harness: "exec", CreatedAt: base.Add(3 * time.Second), UpdatedAt: base.Add(3 * time.Second)},
		{ID: "run-b2", Mode: domain.RunModeChore, Status: domain.RunStatusFailed, Repo: "org/beta", Harness: "exec", CreatedAt: base.Add(3 * time.Second), UpdatedAt: base.Add(3 * time.Second)},
		{ID: "run-c1", Mode: domain.RunModeCraft, Status: domain.RunStatusRunning, Repo: "org/gamma", Harness: "acp", CreatedAt: base.Add(4 * time.Second), UpdatedAt: base.Add(4 * time.Second)},
	}
	for _, r := range fixtures {
		if err := st.CreateRun(ctx, r); err != nil {
			t.Fatalf("CreateRun(%s): %v", r.ID, err)
		}
	}

	// Walk all 5 runs with page size 2 and verify exact descending (created_at_ns, id) order without overlap.
	var walked []string
	var hasCursor bool
	var cursorNs int64
	var cursorID string
	for pageNum := 0; pageNum < 10; pageNum++ {
		page, hasMore, err := st.ListRunsPage(ctx, store.RunFilter{
			Limit:             2,
			HasCursor:         hasCursor,
			BeforeCreatedAtNs: cursorNs,
			BeforeID:          cursorID,
		})
		if err != nil {
			t.Fatalf("page %d: %v", pageNum, err)
		}
		for _, r := range page {
			walked = append(walked, r.ID)
		}
		if !hasMore {
			break
		}
		last := page[len(page)-1]
		hasCursor = true
		cursorNs = last.CreatedAt.UTC().UnixNano()
		cursorID = last.ID
	}
	wantOrder := []string{"run-c1", "run-b2", "run-b1", "run-a2", "run-a1"}
	if len(walked) != len(wantOrder) {
		t.Fatalf("walked=%v want=%v", walked, wantOrder)
	}
	for i := range wantOrder {
		if walked[i] != wantOrder[i] {
			t.Fatalf("walked[%d]=%q want %q (all=%v)", i, walked[i], wantOrder[i], walked)
		}
	}

	// Combined filters: status=failed, mode=chore, repo=org/beta -> run-b2, run-b1.
	filtered, hasMore, err := st.ListRunsPage(ctx, store.RunFilter{
		Status: domain.RunStatusFailed,
		Mode:   domain.RunModeChore,
		Repo:   "org/beta",
		Limit:  1,
	})
	if err != nil {
		t.Fatalf("filtered page 1: %v", err)
	}
	if len(filtered) != 1 || filtered[0].ID != "run-b2" || !hasMore {
		t.Fatalf("unexpected filtered page 1: runs=%+v hasMore=%v", filtered, hasMore)
	}
	filtered2, hasMore2, err := st.ListRunsPage(ctx, store.RunFilter{
		Status:            domain.RunStatusFailed,
		Mode:              domain.RunModeChore,
		Repo:              "org/beta",
		Limit:             1,
		HasCursor:         true,
		BeforeCreatedAtNs: filtered[0].CreatedAt.UTC().UnixNano(),
		BeforeID:          filtered[0].ID,
	})
	if err != nil {
		t.Fatalf("filtered page 2: %v", err)
	}
	if len(filtered2) != 1 || filtered2[0].ID != "run-b1" || hasMore2 {
		t.Fatalf("unexpected filtered page 2: runs=%+v hasMore=%v", filtered2, hasMore2)
	}

	// Fail-closed validation checks.
	if _, _, err := st.ListRunsPage(ctx, store.RunFilter{Status: domain.RunStatus("bogus")}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on bad status, got %v", err)
	}
	if _, _, err := st.ListRunsPage(ctx, store.RunFilter{Mode: domain.RunMode("bogus")}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on bad mode, got %v", err)
	}
	if _, _, err := st.ListRunsPage(ctx, store.RunFilter{Repo: "bad\nrepo"}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on control char repo, got %v", err)
	}
	if _, _, err := st.ListRunsPage(ctx, store.RunFilter{HasCursor: true, BeforeCreatedAtNs: 0, BeforeID: "run-1"}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on zero cursor ns, got %v", err)
	}
	if _, _, err := st.ListRunsPage(ctx, store.RunFilter{HasCursor: true, BeforeCreatedAtNs: 100, BeforeID: "../escape"}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on bad cursor id, got %v", err)
	}
}

func TestM13ListPublicationsKeysetExactBoundaryHasMore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	base := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	run := domain.Run{ID: "run-pub-k1", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded, Repo: "org/repo", Harness: "exec", CreatedAt: base, UpdatedAt: base}
	if err := st.CreateRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	patch := []byte("diff --git a/f b/f\n")
	if err := st.SaveDiff(ctx, run.ID, patch); err != nil {
		t.Fatal(err)
	}
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])
	for i, id := range []string{"pub-k1", "pub-k2"} {
		ts := base.Add(time.Duration(i+1) * time.Second)
		intent := domain.PublishIntent{
			RunID:           run.ID,
			Action:          domain.GateActionPublish,
			PatchSHA256:     patchSHA,
			BaseCommit:      "11111111aaaa",
			Publisher:       "git-local",
			CanonicalTarget: "org/repo",
			HeadBranch:      "oap/" + id,
			BaseBranch:      "main",
			Title:           "title " + id,
			Draft:           true,
			PolicyDigest:    strings.Repeat("a", 64),
		}
		intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
		pub := domain.Publication{
			ID:              id,
			RunID:           run.ID,
			Mode:            domain.RunModeCraft,
			Publisher:       "git-local",
			Repo:            "org/repo",
			Remote:          "org/repo",
			CanonicalTarget: intent.CanonicalTarget,
			PolicyDigest:    intent.PolicyDigest,
			HeadBranch:      intent.HeadBranch,
			BaseBranch:      "main",
			BaseCommit:      intent.BaseCommit,
			CommitSHA:       "22222222bbbb",
			PRID:            "#1",
			PatchSHA256:     patchSHA,
			Title:           intent.Title,
			Draft:           true,
			IntentDigest:    hex.EncodeToString(intentSum[:]),
			State:           domain.PublicationStatePublished,
			CreatedAt:       ts,
			UpdatedAt:       ts,
		}
		if _, _, err := st.RecordPublicationReceipt(ctx, pub); err != nil {
			t.Fatalf("RecordPublicationReceipt(%s): %v", id, err)
		}
	}

	// Exact match of limit=2 must report hasMore=false (no phantom next page).
	pubs, hasMore, err := st.ListPublicationsKeyset(ctx, run.ID, 2, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(pubs) != 2 || hasMore || pubs[0].ID != "pub-k2" || pubs[1].ID != "pub-k1" {
		t.Fatalf("unexpected exact-boundary result: len=%d hasMore=%v pubs=%+v", len(pubs), hasMore, pubs)
	}

	// Limit=1 -> page 1 hasMore=true, page 2 hasMore=false.
	p1, hm1, err := st.ListPublicationsKeyset(ctx, "", 1, false, 0, "")
	if err != nil || len(p1) != 1 || p1[0].ID != "pub-k2" || !hm1 {
		t.Fatalf("page 1 mismatch: len=%d hm=%v err=%v", len(p1), hm1, err)
	}
	p2, hm2, err := st.ListPublicationsKeyset(ctx, "", 1, true, p1[0].CreatedAt.UTC().UnixNano(), p1[0].ID)
	if err != nil || len(p2) != 1 || p2[0].ID != "pub-k1" || hm2 {
		t.Fatalf("page 2 mismatch: len=%d hm=%v err=%v", len(p2), hm2, err)
	}
	// Non-positive cursor timestamps fail closed consistently.
	if _, _, err := st.ListPublicationsKeyset(ctx, "", 1, true, 0, p1[0].ID); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for zero publication cursor timestamp, got %v", err)
	}
	if _, _, err := st.ListPublicationsKeyset(ctx, "", 1, true, -5, p1[0].ID); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for negative publication cursor timestamp, got %v", err)
	}
}

func TestM13WorkerDrainStatePersistenceAndV6Upgrade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()

	st, err := store.OpenSQLite(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)
	// Unknown worker with createIfMissing=false returns found=false.
	found, err := st.SetWorkerDraining(ctx, "wrk-unknown", true, false, now)
	if err != nil || found {
		t.Fatalf("expected (false, nil) for unknown worker, got (%v, %v)", found, err)
	}
	if _, err := st.SetWorkerDraining(ctx, "../bad", true, true, now); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid worker id, got %v", err)
	}

	// Register worker -> initially not draining.
	draining, err := st.RecordWorkerSeen(ctx, "wrk-alpha", now)
	if err != nil || draining {
		t.Fatalf("RecordWorkerSeen initial: draining=%v err=%v", draining, err)
	}
	// Mark draining -> persists across store close & reopen.
	found, err = st.SetWorkerDraining(ctx, "wrk-alpha", true, false, now.Add(time.Second))
	if err != nil || !found {
		t.Fatalf("SetWorkerDraining(true): found=%v err=%v", found, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := store.OpenSQLite(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	drainingAfterReopen, err := st2.RecordWorkerSeen(ctx, "wrk-alpha", now.Add(2*time.Second))
	if err != nil || !drainingAfterReopen {
		t.Fatalf("expected draining=true after reopen, got draining=%v err=%v", drainingAfterReopen, err)
	}
	// Undrain -> clears durable flag.
	found, err = st2.SetWorkerDraining(ctx, "wrk-alpha", false, false, now.Add(3*time.Second))
	if err != nil || !found {
		t.Fatalf("SetWorkerDraining(false): found=%v err=%v", found, err)
	}
	drainingAfterUndrain, err := st2.RecordWorkerSeen(ctx, "wrk-alpha", now.Add(4*time.Second))
	if err != nil || drainingAfterUndrain {
		t.Fatalf("expected draining=false after undrain, got draining=%v err=%v", drainingAfterUndrain, err)
	}
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}

	// Verify downgrading DB user_version to 6 and dropping worker_states cleanly migrates back to v7 on open.
	dbPath := filepath.Join(dir, "oap.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx, `DROP TABLE worker_states; PRAGMA user_version = 6;`); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}

	st3, err := store.OpenSQLite(dir, nil)
	if err != nil {
		t.Fatalf("v6->v7 migration failed: %v", err)
	}
	defer func() { _ = st3.Close() }()
	info, err := st3.DBStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.SchemaVersion != 11 || info.ExpectedSchemaVersion != 11 || !info.IntegrityOK || !info.SchemaCompatible {
		t.Fatalf("expected schema v11 healthy after upgrade, got %+v", info)
	}

	// Atomic SetScheduleEnabled toggles only enabled without resurrecting missing schedules.
	if _, found, err := st3.SetScheduleEnabled(ctx, "sched-missing", false); err != nil || found {
		t.Fatalf("expected (false, nil) on missing schedule toggle, got (%v, %v)", found, err)
	}
	if err := st3.UpsertSchedule(ctx, domain.Schedule{
		ID:        "sched-atomic",
		Cron:      "0 3 * * *",
		Repos:     []string{"org/repo"},
		Mode:      domain.RunModeChore,
		Harness:   "exec",
		Command:   []string{"echo", "v2"},
		Enabled:   true,
		CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	toggled, found, err := st3.SetScheduleEnabled(ctx, "sched-atomic", false)
	if err != nil || !found || toggled.Enabled || len(toggled.Command) != 2 || toggled.Command[1] != "v2" {
		t.Fatalf("unexpected atomic schedule toggle result: %+v found=%v err=%v", toggled, found, err)
	}
}

package store_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

const testChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func synthToken(t *testing.T, prefix string, n int) string {
	t.Helper()
	b := make([]byte, n)
	max := big.NewInt(int64(len(testChars)))
	for i := range b {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			t.Fatal(err)
		}
		b[i] = testChars[idx.Int64()]
	}
	return prefix + string(b)
}

func TestSQLiteStoreLifecyclePersistenceAndSecurity(t *testing.T) {
	t.Parallel()
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	run1 := domain.Run{
		ID:        "run-1",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusRunning,
		Repo:      "/workspace/app",
		Harness:   "exec",
		Runner:    "direct",
		CreatedAt: now,
		UpdatedAt: now,
		Labels:    map[string]string{"env": "local"},
	}
	if err := st.CreateRun(ctx, run1); err != nil {
		t.Fatalf("CreateRun failed: %v", err)
	}

	// Reject path-traversal runIDs before touching disk or SQLite.
	for _, badID := range []string{"", "../escape", "a/b", "run\\x", ".hidden"} {
		badRun := run1
		badRun.ID = badID
		if err := st.CreateRun(ctx, badRun); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for runID %q, got %v", badID, err)
		}
	}

	// Concurrent event writers under -race.
	var wg sync.WaitGroup
	errCh := make(chan error, 10)
	for i := 0; i < 10; i++ {
		seq := int64(i + 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			ev := domain.Event{
				ID:        fmt.Sprintf("ev-%d", seq),
				RunID:     "run-1",
				Seq:       seq,
				Type:      "stdout",
				Timestamp: now.Add(time.Duration(seq) * time.Millisecond),
				Summary:   fmt.Sprintf("line %d", seq),
			}
			if aerr := st.AppendEvent(ctx, ev); aerr != nil {
				errCh <- aerr
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent AppendEvent error: %v", e)
	}

	events, err := st.ListEvents(ctx, "run-1", 4)
	if err != nil {
		t.Fatalf("ListEvents failed: %v", err)
	}
	if len(events) != 6 || events[0].Seq != 5 || events[5].Seq != 10 {
		t.Fatalf("unexpected filtered events: %+v", events)
	}

	// Reject secrets in events and diffs without writing to disk or DB.
	secretTok := synthToken(t, "gh"+"p_", 36)
	badEv := domain.Event{
		ID:        "ev-secret",
		RunID:     "run-1",
		Seq:       99,
		Type:      "stdout",
		Timestamp: now,
		Summary:   "token=" + secretTok,
	}
	if err := st.AppendEvent(ctx, badEv); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for secret event, got %v", err)
	}
	if err := st.SaveDiff(ctx, "run-1", []byte("+api_key="+secretTok+"\n")); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for secret diff, got %v", err)
	}

	// Verify transcript.jsonl contains 10 lines and zero secrets.
	transcriptRaw, err := os.ReadFile(filepath.Join(stateDir, "runs", "run-1", "transcript.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(transcriptRaw), secretTok) {
		t.Fatal("secret leaked into transcript.jsonl")
	}
	lines := strings.Split(strings.TrimSpace(string(transcriptRaw)), "\n")
	if len(lines) != 10 {
		t.Fatalf("expected 10 transcript lines, got %d", len(lines))
	}

	patch := []byte("diff --git a/a.txt b/a.txt\n+hello\n")
	if err := st.SaveDiff(ctx, "run-1", patch); err != nil {
		t.Fatalf("SaveDiff failed: %v", err)
	}
	run1.Status = domain.RunStatusSucceeded
	run1.ExitCode = 0
	run1.Summary = "completed cleanly"
	if err := st.UpdateRun(ctx, run1); err != nil {
		t.Fatalf("UpdateRun failed: %v", err)
	}
	// Terminal runs cannot transition back to running or another terminal state.
	illegal := run1
	illegal.Status = domain.RunStatusRunning
	if err := st.UpdateRun(ctx, illegal); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on illegal terminal transition, got %v", err)
	}

	// Reopen SQLite store and verify durability.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatalf("reopen OpenSQLite failed: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	gotRun, found, err := reopened.GetRun(ctx, "run-1")
	if err != nil || !found {
		t.Fatalf("GetRun after reopen failed: found=%v err=%v", found, err)
	}
	if gotRun.Status != domain.RunStatusSucceeded || gotRun.Runner != "direct" || gotRun.Labels["env"] != "local" {
		t.Fatalf("unexpected reopened run: %+v", gotRun)
	}
	gotDiff, found, err := reopened.GetDiff(ctx, "run-1")
	if err != nil || !found || string(gotDiff) != string(patch) {
		t.Fatalf("GetDiff after reopen failed: found=%v err=%v diff=%q", found, err, string(gotDiff))
	}
	runs, err := reopened.ListRuns(ctx, 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("ListRuns after reopen failed: len=%d err=%v", len(runs), err)
	}
}

func TestOpenSQLiteConcurrentWALInit(t *testing.T) {
	t.Parallel()
	stateDir := t.TempDir()
	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := store.OpenSQLite(stateDir, nil)
			if err != nil {
				errs <- err
				return
			}
			_ = st.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent OpenSQLite failed: %v", err)
	}

	info, err := os.Stat(filepath.Join(stateDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected oap.db mode 0600, got %#o", perm)
	}
	dirInfo, err := os.Stat(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected stateDir mode 0700, got %#o", perm)
	}
}

func TestSQLiteStoreReadSideSecretBlocking(t *testing.T) {
	t.Parallel()
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// Tamper directly into oap.db bypassing CreateRun to prove GetRun and ListRuns
	// enforce SecretBackstop on read.
	rawDB, err := sql.Open("sqlite", filepath.Join(stateDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawDB.Close() }()

	tampered := synthToken(t, "ghp_", 28)
	ctx := context.Background()
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO runs (id, mode, status, repo, harness, runner, exit_code, summary, created_at_ns, updated_at_ns, labels_json) VALUES (?, 'craft', 'failed', '/tmp/r', 'exec', 'direct', 1, ?, 1, 1, '')`,
		"run-tampered", tampered,
	); err != nil {
		t.Fatal(err)
	}

	if _, _, err := st.GetRun(ctx, "run-tampered"); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected GetRun to reject tampered secret, got %v", err)
	}
	if _, err := st.ListRuns(ctx, 10); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ListRuns to reject tampered secret, got %v", err)
	}
}

func TestSQLiteStoreGatesAndPacing(t *testing.T) {
	t.Parallel()
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-g1",
		Mode:      domain.RunModeChore,
		Status:    domain.RunStatusRunning,
		Repo:      "mattpjohnston/open-agent-platform",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	g1 := domain.Gate{
		ID:        "gate-1",
		RunID:     "run-g1",
		Kind:      domain.GateKindTaste,
		Decision:  domain.GateDecisionPending,
		Assignee:  "alice",
		Channel:   "pr",
		Reason:    "review API shape",
		Metadata:  map[string]string{"pr": "31"},
		CreatedAt: now,
	}
	g2 := domain.Gate{
		ID:        "gate-2",
		RunID:     "run-g1",
		Kind:      domain.GateKindMeatProxy,
		Decision:  domain.GateDecisionPending,
		Assignee:  "alice",
		Channel:   "slack",
		Reason:    "no self-service test env",
		CreatedAt: now.Add(time.Second),
	}
	if err := st.CreateGate(ctx, g1); err != nil {
		t.Fatalf("CreateGate g1 failed: %v", err)
	}
	if err := st.CreateGate(ctx, g2); err != nil {
		t.Fatalf("CreateGate g2 failed: %v", err)
	}

	secretGate := g1
	secretGate.ID = "gate-sec"
	secretGate.Reason = synthToken(t, "ghp_", 28)
	if err := st.CreateGate(ctx, secretGate); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected in gate reason, got %v", err)
	}

	got, found, err := st.GetGate(ctx, "gate-1")
	if err != nil || !found || got.Assignee != "alice" || got.Metadata["pr"] != "31" {
		t.Fatalf("unexpected GetGate result: got=%+v found=%v err=%v", got, found, err)
	}
	pendingCount, err := st.CountPendingGates(ctx, "alice")
	if err != nil || pendingCount != 2 {
		t.Fatalf("expected 2 pending gates for alice, got %d err=%v", pendingCount, err)
	}

	resolved, err := st.ResolveGate(ctx, "gate-1", domain.GateDecisionApproved, "alice", "lgtm", now.Add(2*time.Second))
	if err != nil || resolved.Decision != domain.GateDecisionApproved || resolved.ResolutionNote != "lgtm" {
		t.Fatalf("ResolveGate failed: resolved=%+v err=%v", resolved, err)
	}
	if _, err := st.ResolveGate(ctx, "gate-1", domain.GateDecisionRejected, "alice", "retry", now.Add(3*time.Second)); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput resolving already-resolved gate, got %v", err)
	}

	meatOnly, err := st.ListGates(ctx, store.GateFilter{RunID: "run-g1", Kind: domain.GateKindMeatProxy})
	if err != nil || len(meatOnly) != 1 || meatOnly[0].ID != "gate-2" {
		t.Fatalf("unexpected ListGates result: %+v err=%v", meatOnly, err)
	}
	trimmedPending, err := st.CountPendingGates(ctx, " alice ")
	if err != nil || trimmedPending != 1 {
		t.Fatalf("expected CountPendingGates to trim assignee whitespace, got %d err=%v", trimmedPending, err)
	}

	stats, err := st.GetGateStats(ctx, "")
	if err != nil {
		t.Fatalf("GetGateStats failed: %v", err)
	}
	if stats.Total != 2 || stats.Approved != 1 || stats.Pending != 1 || stats.MeatProxyCount != 1 || stats.MeatProxyRatio != 0.5 {
		t.Fatalf("unexpected gate stats: %+v", stats)
	}

	if err := st.RecordOutboundEvent(ctx, "pr", "publish", "run-g1", now); err != nil {
		t.Fatalf("RecordOutboundEvent failed: %v", err)
	}
	if err := st.RecordOutboundEvent(ctx, "pr", "publish", "run-g1", now.Add(-2*time.Hour)); err != nil {
		t.Fatalf("RecordOutboundEvent old failed: %v", err)
	}
	if err := st.RecordOutboundEvent(ctx, synthToken(t, "xoxb-", 24), "publish", "run-g1", now); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected secret detection in RecordOutboundEvent, got %v", err)
	}
	sinceCount, err := st.CountOutboundEventsSince(ctx, "pr", now.Add(-time.Hour))
	if err != nil || sinceCount != 1 {
		t.Fatalf("expected 1 outbound event within 1h window, got %d err=%v", sinceCount, err)
	}

	// Verify read-side SecretBackstop scanning on raw SQLite gates rows.
	rawDB, err := sql.Open("sqlite", filepath.Join(stateDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawDB.Close() }()
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO gates (id, run_id, kind, decision, reason, created_at_ns) VALUES ('gate-tamper', 'run-g1', 'taste', 'pending', ?, 1)`,
		synthToken(t, "sk_live_", 26),
	); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.GetGate(ctx, "gate-tamper"); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected GetGate to block tampered secret, got %v", err)
	}
	if _, err := st.ListGates(ctx, store.GateFilter{RunID: "run-g1"}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ListGates to block tampered secret, got %v", err)
	}
}

func TestSQLiteStoreM4MigrationSchedulesSteerChildrenAndDeliveries(t *testing.T) {
	t.Parallel()
	// Create a pre-M4 SQLite runs table lacking parent_run_id/depth/worker_id columns,
	// then reopen with OpenSQLite to verify idempotent ALTER TABLE migration.
	stateDir := t.TempDir()
	dbPath := filepath.Join(stateDir, "oap.db")
	legacyDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := legacyDB.ExecContext(ctx, `CREATE TABLE runs (
		id TEXT PRIMARY KEY,
		mode TEXT NOT NULL,
		status TEXT NOT NULL,
		repo TEXT NOT NULL,
		harness TEXT NOT NULL,
		runner TEXT NOT NULL DEFAULT '',
		exit_code INTEGER NOT NULL DEFAULT 0,
		summary TEXT NOT NULL DEFAULT '',
		created_at_ns INTEGER NOT NULL,
		updated_at_ns INTEGER NOT NULL,
		labels_json TEXT NOT NULL DEFAULT ''
	);`); err != nil {
		t.Fatal(err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatalf("OpenSQLite migration failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC().Truncate(time.Second)
	parent := domain.Run{
		ID:        "run-parent",
		WorkerID:  "worker-1",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusRunning,
		Repo:      "org/repo",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := st.CreateRun(ctx, parent); err != nil {
		t.Fatalf("CreateRun parent failed: %v", err)
	}
	child := domain.Run{
		ID:          "run-child-1",
		ParentRunID: "run-parent",
		Depth:       1,
		WorkerID:    "worker-1",
		Mode:        domain.RunModeChore,
		Status:      domain.RunStatusPending,
		Repo:        "org/repo",
		Harness:     "exec",
		CreatedAt:   now.Add(time.Second),
		UpdatedAt:   now.Add(time.Second),
	}
	if err := st.CreateRun(ctx, child); err != nil {
		t.Fatalf("CreateRun child failed: %v", err)
	}
	children, err := st.ListChildRuns(ctx, "run-parent")
	if err != nil || len(children) != 1 || children[0].Depth != 1 || children[0].ParentRunID != "run-parent" || children[0].WorkerID != "worker-1" {
		t.Fatalf("unexpected ListChildRuns result: %+v err=%v", children, err)
	}

	// Schedules CRUD + SecretBackstop.
	sched := domain.Schedule{
		ID:        "sched-1",
		Cron:      "0 * * * *",
		Repos:     []string{"org/a", "org/b"},
		Mode:      domain.RunModeChore,
		Harness:   "exec",
		Command:   []string{"echo", "sync"},
		Labels:    map[string]string{"os": "linux"},
		Enabled:   true,
		CreatedAt: now,
	}
	if err := st.UpsertSchedule(ctx, sched); err != nil {
		t.Fatalf("UpsertSchedule failed: %v", err)
	}
	gotSched, found, err := st.GetSchedule(ctx, "sched-1")
	if err != nil || !found || len(gotSched.Repos) != 2 || gotSched.Labels["os"] != "linux" {
		t.Fatalf("GetSchedule failed: got=%+v found=%v err=%v", gotSched, found, err)
	}
	allScheds, err := st.ListSchedules(ctx)
	if err != nil || len(allScheds) != 1 {
		t.Fatalf("ListSchedules failed: len=%d err=%v", len(allScheds), err)
	}
	badSched := sched
	badSched.ID = "sched-sec"
	badSched.Command = []string{"echo", synthToken(t, "ghp_", 28)}
	if err := st.UpsertSchedule(ctx, badSched); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected in UpsertSchedule, got %v", err)
	}
	if err := st.DeleteSchedule(ctx, "sched-1"); err != nil {
		t.Fatalf("DeleteSchedule failed: %v", err)
	}

	// Steer messages + SecretBackstop.
	steer := domain.SteerMessage{
		ID:        "steer-1",
		RunID:     "run-parent",
		Seq:       1,
		Author:    "matt",
		Content:   "check nil pointers",
		CreatedAt: now,
	}
	if err := st.AppendSteer(ctx, steer); err != nil {
		t.Fatalf("AppendSteer failed: %v", err)
	}
	badSteer := steer
	badSteer.Seq = 2
	badSteer.ID = "steer-2"
	badSteer.Content = synthToken(t, "sk_live_", 24)
	if err := st.AppendSteer(ctx, badSteer); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected in AppendSteer, got %v", err)
	}
	steers, err := st.ListSteer(ctx, "run-parent", 0)
	if err != nil || len(steers) != 1 || steers[0].Content != "check nil pointers" {
		t.Fatalf("ListSteer failed: %+v err=%v", steers, err)
	}

	// Webhook delivery deduplication.
	isNew, err := st.RecordDeliveryIfNew(ctx, "github", "deliv-uuid-1", now)
	if err != nil || !isNew {
		t.Fatalf("first RecordDeliveryIfNew failed: isNew=%v err=%v", isNew, err)
	}
	isNewDup, err := st.RecordDeliveryIfNew(ctx, "github", "deliv-uuid-1", now.Add(time.Second))
	if err != nil || isNewDup {
		t.Fatalf("duplicate RecordDeliveryIfNew should return false: isNew=%v err=%v", isNewDup, err)
	}
}

func TestStoreConcurrentPreM4MigrationAndDurableControlOps(t *testing.T) {
	t.Parallel()
	// Two concurrent OpenSQLite callers on the same pre-M4 SQLite DB must both migrate cleanly.
	stateDir := t.TempDir()
	dbPath := filepath.Join(stateDir, "oap.db")
	legacyDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := legacyDB.ExecContext(ctx, `CREATE TABLE runs (
		id TEXT PRIMARY KEY,
		mode TEXT NOT NULL,
		status TEXT NOT NULL,
		repo TEXT NOT NULL,
		harness TEXT NOT NULL,
		runner TEXT NOT NULL DEFAULT '',
		exit_code INTEGER NOT NULL DEFAULT 0,
		summary TEXT NOT NULL DEFAULT '',
		created_at_ns INTEGER NOT NULL,
		updated_at_ns INTEGER NOT NULL,
		labels_json TEXT NOT NULL DEFAULT ''
	);`); err != nil {
		t.Fatal(err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	stores := make([]*store.SQLiteStore, 2)
	startGate := make(chan struct{})
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			stores[idx], errs[idx] = store.OpenSQLite(stateDir, nil)
		}(i)
	}
	close(startGate)
	wg.Wait()
	for i := range 2 {
		if errs[i] != nil {
			t.Fatalf("concurrent OpenSQLite[%d] failed: %v", i, errs[i])
		}
		if stores[i] != nil {
			defer func(s *store.SQLiteStore) { _ = s.Close() }(stores[i])
		}
	}

	st := stores[0]
	now := time.Now().UTC().Truncate(time.Second)

	// Transactional durable queued run + lease lifecycle + diff artifact commit.
	runA := domain.Run{
		ID:        "run-lease-a",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusPending,
		Repo:      "org/a",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}
	jobA := store.QueuedJobRecord{
		RunID:      runA.ID,
		Mode:       runA.Mode,
		Repo:       runA.Repo,
		Harness:    runA.Harness,
		Command:    []string{"echo", "ok"},
		State:      "queued",
		EnqueuedAt: now,
	}
	if err := st.CreateQueuedRuns(ctx, []domain.Run{runA}, []store.QueuedJobRecord{jobA}); err != nil {
		t.Fatalf("CreateQueuedRuns failed: %v", err)
	}
	leased, ok, err := st.LeaseQueuedJob(ctx, runA.ID, "worker-1", "lease-1", now.Add(time.Second))
	if err != nil || !ok || leased.LeaseID != "lease-1" || leased.WorkerID != "worker-1" {
		t.Fatalf("LeaseQueuedJob failed: ok=%v leased=%+v err=%v", ok, leased, err)
	}
	// Wrong worker/lease cannot mark running or complete!
	if err := st.MarkLeasedRunRunning(ctx, runA.ID, "worker-2", "lease-1", now.Add(2*time.Second)); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected impersonating worker MarkLeasedRunRunning to fail with ErrUnauthorized, got %v", err)
	}
	if err := st.MarkLeasedRunRunning(ctx, runA.ID, "worker-1", "lease-1", now.Add(2*time.Second)); err != nil {
		t.Fatalf("MarkLeasedRunRunning failed: %v", err)
	}
	// Completion with wrong lease fails without touching run state.
	if err := st.CompleteLeasedJob(ctx, runA.ID, "worker-1", "wrong-lease", domain.RunStatusSucceeded, 0, "done", []byte("patch"), nil, nil, now.Add(3*time.Second)); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected stale lease CompleteLeasedJob to fail with ErrUnauthorized, got %v", err)
	}
	// Secret in diff rolls back both diff and terminal state atomically!
	badDiff := []byte("+" + synthToken(t, "ghp_", 28))
	if err := st.CompleteLeasedJob(ctx, runA.ID, "worker-1", "lease-1", domain.RunStatusSucceeded, 0, "done", badDiff, nil, nil, now.Add(3*time.Second)); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected on diff guard, got %v", err)
	}
	gotMid, _, err := st.GetRun(ctx, runA.ID)
	if err != nil || gotMid.Status != domain.RunStatusRunning {
		t.Fatalf("expected rolled-back run to stay running, got status=%s err=%v", gotMid.Status, err)
	}
	if err := st.CompleteLeasedJob(ctx, runA.ID, "worker-1", "lease-1", domain.RunStatusSucceeded, 0, "done", []byte("diff --git a/f b/f\n"), nil, nil, now.Add(4*time.Second)); err != nil {
		t.Fatalf("CompleteLeasedJob failed: %v", err)
	}

	// Concurrent CreateSpawnChild respects MaxChildren atomically across goroutines.
	pol := domain.SpawnPolicy{MaxDepth: 2, MaxChildren: 1, RequireApproval: true}
	var spawnMu sync.Mutex
	var firstGateID string
	runP := domain.Run{
		ID:        "run-spawn-parent",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusRunning,
		Repo:      "org/a",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := st.CreateRun(ctx, runP); err != nil {
		t.Fatal(err)
	}
	spawnGate2 := make(chan struct{})
	var okCount int
	var wg2 sync.WaitGroup
	for i := range 2 {
		wg2.Add(1)
		go func(idx int) {
			defer wg2.Done()
			<-spawnGate2
			cid := fmt.Sprintf("run-c-%d", idx)
			gid := fmt.Sprintf("gate-c-%d", idx)
			child := domain.Run{
				ID:          cid,
				ParentRunID: runP.ID,
				Depth:       1,
				Mode:        domain.RunModeCraft,
				Status:      domain.RunStatusPending,
				Repo:        "org/a",
				Harness:     "exec",
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			cjob := store.QueuedJobRecord{
				RunID:      cid,
				Mode:       domain.RunModeCraft,
				Repo:       "org/a",
				Harness:    "exec",
				Command:    []string{"echo", "child"},
				EnqueuedAt: now,
			}
			g := domain.Gate{
				ID:        gid,
				RunID:     cid,
				Kind:      domain.GateKindAccountability,
				Decision:  domain.GateDecisionPending,
				Assignee:  "matt",
				Channel:   "control",
				Reason:    "approve spawn",
				Metadata:  map[string]string{"action": "spawn", "child_run_id": cid},
				CreatedAt: now,
			}
			if cerr := st.CreateSpawnChild(ctx, runP.ID, pol, child, cjob, &g); cerr == nil {
				spawnMu.Lock()
				okCount++
				firstGateID = gid
				spawnMu.Unlock()
			}
		}(i)
	}
	close(spawnGate2)
	wg2.Wait()
	if okCount != 1 {
		t.Fatalf("expected atomic CreateSpawnChild fanout cap=1 to admit 1 child, got %d", okCount)
	}
	resolvedGate, resumedJob, err := st.ResolveGateAndResumeSpawn(ctx, firstGateID, domain.GateDecisionApproved, "matt", "ok", now.Add(5*time.Second))
	if err != nil || resolvedGate.Decision != domain.GateDecisionApproved || resumedJob == nil || resumedJob.State != "queued" {
		t.Fatalf("ResolveGateAndResumeSpawn failed: gate=%+v job=%+v err=%v", resolvedGate, resumedJob, err)
	}

	// ClaimScheduleRuns allows only 1 claim per minute across stores, and skips deleted schedules.
	sched := domain.Schedule{
		ID:        "sched-atomic",
		Cron:      "* * * * *",
		Repos:     []string{"org/a"},
		Mode:      domain.RunModeChore,
		Harness:   "exec",
		Command:   []string{"echo", "cron"},
		Enabled:   true,
		CreatedAt: now,
	}
	if err := st.UpsertSchedule(ctx, sched); err != nil {
		t.Fatal(err)
	}
	minute := time.Date(2026, 8, 1, 2, 3, 0, 0, time.UTC)
	mkCron := func(id string) ([]domain.Run, []store.QueuedJobRecord) {
		r := domain.Run{ID: id, Mode: domain.RunModeChore, Status: domain.RunStatusPending, Repo: "org/a", Harness: "exec", CreatedAt: minute, UpdatedAt: minute}
		j := store.QueuedJobRecord{RunID: id, Mode: domain.RunModeChore, Repo: "org/a", Harness: "exec", Command: []string{"echo", "cron"}, State: "queued", EnqueuedAt: minute}
		return []domain.Run{r}, []store.QueuedJobRecord{j}
	}
	r1, j1 := mkCron("run-cron-1")
	r2, j2 := mkCron("run-cron-2")
	claimed1, err := stores[0].ClaimScheduleRuns(ctx, sched.ID, minute, r1, j1)
	if err != nil || !claimed1 {
		t.Fatalf("first ClaimScheduleRuns failed: claimed=%v err=%v", claimed1, err)
	}
	claimed2, err := stores[1].ClaimScheduleRuns(ctx, sched.ID, minute.Add(20*time.Second), r2, j2)
	if err != nil || claimed2 {
		t.Fatalf("second ClaimScheduleRuns in same UTC minute should return false: claimed=%v err=%v", claimed2, err)
	}

	// UpsertSchedule must preserve execution bookkeeping LastRunAt rather than resetting to caller input.
	sched.Command = []string{"echo", "updated-cmd"}
	sched.LastRunAt = time.Time{}
	if err := st.UpsertSchedule(ctx, sched); err != nil {
		t.Fatalf("UpsertSchedule update failed: %v", err)
	}
	reloadedSched, found, err := st.GetSchedule(ctx, sched.ID)
	if err != nil || !found || reloadedSched.LastRunAt.Unix() != minute.Unix() {
		t.Fatalf("expected UpsertSchedule to preserve LastRunAt=%s, got %+v err=%v", minute, reloadedSched, err)
	}

	// Cancelling a paused spawn run also rejects its pending gate atomically.
	childPause := domain.Run{
		ID:          "run-c-pause",
		ParentRunID: runP.ID,
		Depth:       1,
		Mode:        domain.RunModeCraft,
		Status:      domain.RunStatusPending,
		Repo:        "org/a",
		Harness:     "exec",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	cjobPause := store.QueuedJobRecord{
		RunID:      childPause.ID,
		Mode:       domain.RunModeCraft,
		Repo:       "org/a",
		Harness:    "exec",
		Command:    []string{"echo", "paused"},
		EnqueuedAt: now,
	}
	gatePause := domain.Gate{
		ID:        "gate-c-pause",
		RunID:     childPause.ID,
		Kind:      domain.GateKindAccountability,
		Decision:  domain.GateDecisionPending,
		Assignee:  "matt",
		Channel:   "control",
		Reason:    "approve",
		Metadata:  map[string]string{"action": "spawn", "child_run_id": childPause.ID},
		CreatedAt: now,
	}
	polUnlimited := domain.SpawnPolicy{MaxDepth: 2, MaxChildren: 4, RequireApproval: true}
	if err := st.CreateSpawnChild(ctx, runP.ID, polUnlimited, childPause, cjobPause, &gatePause); err != nil {
		t.Fatalf("CreateSpawnChild paused failed: %v", err)
	}
	cancelledNow, _, _, _, found, err := st.CancelRunIfUnleased(ctx, childPause.ID, "abort paused", now.Add(time.Second))
	if err != nil || !found || !cancelledNow {
		t.Fatalf("CancelRunIfUnleased on paused child failed: cancelled=%v found=%v err=%v", cancelledNow, found, err)
	}
	afterGate, gFound, gErr := st.GetGate(ctx, gatePause.ID)
	if gErr != nil || !gFound || afterGate.Decision != domain.GateDecisionRejected {
		t.Fatalf("expected gate on cancelled paused child to become rejected, got %+v err=%v", afterGate, gErr)
	}

	// Lease-scoped CleanupWorkerLeases must leave newer leases on the same worker ID intact,
	// and CancelRunIfUnleased on a leased run blocks ReleaseJobLease & MarkLeasedRunRunning.
	runOld := domain.Run{ID: "run-old-lease", Mode: domain.RunModeCraft, Status: domain.RunStatusPending, Repo: "org/a", Harness: "exec", CreatedAt: now, UpdatedAt: now}
	jobOld := store.QueuedJobRecord{RunID: runOld.ID, Mode: domain.RunModeCraft, Repo: "org/a", Harness: "exec", Command: []string{"true"}, State: "queued", EnqueuedAt: now}
	runNew := domain.Run{ID: "run-new-lease", Mode: domain.RunModeCraft, Status: domain.RunStatusPending, Repo: "org/a", Harness: "exec", CreatedAt: now, UpdatedAt: now}
	jobNew := store.QueuedJobRecord{RunID: runNew.ID, Mode: domain.RunModeCraft, Repo: "org/a", Harness: "exec", Command: []string{"true"}, State: "queued", EnqueuedAt: now}
	if err := st.CreateQueuedRuns(ctx, []domain.Run{runOld, runNew}, []store.QueuedJobRecord{jobOld, jobNew}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.LeaseQueuedJob(ctx, runOld.ID, "worker-reconn", "lease-old", now); err != nil || !ok {
		t.Fatalf("lease old failed: ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.LeaseQueuedJob(ctx, runNew.ID, "worker-reconn", "lease-new", now); err != nil || !ok {
		t.Fatalf("lease new failed: ok=%v err=%v", ok, err)
	}
	requeued, err := st.CleanupWorkerLeases(ctx, "worker-reconn", []string{"lease-old"}, now.Add(time.Second))
	if err != nil || len(requeued) != 1 || requeued[0].RunID != runOld.ID {
		t.Fatalf("expected CleanupWorkerLeases scoped to lease-old only, got %+v err=%v", requeued, err)
	}
	stillHeld, verr := st.VerifyWorkerLease(ctx, runNew.ID, "worker-reconn", "lease-new")
	if verr != nil || !stillHeld {
		t.Fatalf("expected lease-new to remain valid after lease-old cleanup, stillHeld=%v err=%v", stillHeld, verr)
	}
	// Cancel intent on lease-new blocks MarkLeasedRunRunning AND ReleaseJobLease re-queueing!
	cancImm, wID, lID, _, fnd, cerr := st.CancelRunIfUnleased(ctx, runNew.ID, "abort in dispatch", now.Add(2*time.Second))
	if cerr != nil || !fnd || cancImm || wID != "worker-reconn" || lID != "lease-new" {
		t.Fatalf("expected CancelRunIfUnleased to return active lease & record intent: canc=%v w=%q l=%q err=%v", cancImm, wID, lID, cerr)
	}
	if err := st.MarkLeasedRunRunning(ctx, runNew.ID, "worker-reconn", "lease-new", now.Add(3*time.Second)); err == nil {
		t.Fatal("expected MarkLeasedRunRunning to fail when cancel_requested=1")
	}
	if _, relOK, rerr := st.ReleaseJobLease(ctx, runNew.ID, "worker-reconn", "lease-new", now.Add(3*time.Second)); rerr != nil || relOK {
		t.Fatalf("expected ReleaseJobLease not to requeue cancelled job: relOK=%v err=%v", relOK, rerr)
	}
	postCanc, _, _ := st.GetRun(ctx, runNew.ID)
	if postCanc.Status != domain.RunStatusCancelled {
		t.Fatalf("expected released job with cancel_requested=1 to be cancelled, got %s", postCanc.Status)
	}

	// Snapshot & BenchReport persistence + SecretBackstop checks.
	snap := domain.RunSnapshot{
		RunID:      runNew.ID,
		Repo:       "/workspace/app",
		BaseCommit: "0123456789abcdef0123456789abcdef01234567",
		Mode:       domain.RunModeCraft,
		Harness:    "exec",
		Runner:     "docker",
		Command:    []string{"./scripts/test"},
		Prompt:     "verify snapshot persistence",
		VerifyCmd:  "go test ./...",
		RepoConfig: domain.RepoConfig{Image: "golang:1.24-alpine", Setup: []string{"echo warm"}},
		RecordedAt: now,
	}
	if err := st.SaveSnapshot(ctx, snap); err != nil {
		t.Fatalf("SaveSnapshot failed: %v", err)
	}
	loadedSnap, found, err := st.GetSnapshot(ctx, runNew.ID)
	if err != nil || !found || loadedSnap.BaseCommit != snap.BaseCommit || loadedSnap.RepoConfig.Image != "golang:1.24-alpine" || len(loadedSnap.RepoConfig.Setup) != 1 {
		t.Fatalf("GetSnapshot failed: found=%v snap=%+v err=%v", found, loadedSnap, err)
	}
	badCfgSnap := snap
	badCfgSnap.RepoConfig = domain.RepoConfig{Image: "golang:1.24", Setup: []string{"echo " + synthToken(t, "gh"+"p_", 36)}}
	if err := st.SaveSnapshot(ctx, badCfgSnap); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for secret in RunSnapshot.RepoConfig, got %v", err)
	}
	badSnap := snap
	badSnap.Prompt = "leak " + synthToken(t, "gh"+"p_", 36)
	if err := st.SaveSnapshot(ctx, badSnap); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for secret in RunSnapshot, got %v", err)
	}

	rep := domain.BenchReport{
		ID:             "bench-store-1",
		SourceRunID:    runNew.ID,
		Repo:           snap.Repo,
		BaseCommit:     snap.BaseCommit,
		CreatedAt:      now,
		OverallVerdict: domain.VerdictAmbiguous,
		Variants: []domain.BenchVariantResult{
			{
				Variant: "arm-a",
				RunID:   "run-1-arm-a",
				Harness: "exec",
				Status:  domain.RunStatusSucceeded,
				Verdict: domain.VerdictPass,
			},
			{
				Variant: "arm-b",
				RunID:   "run-1-arm-b",
				Harness: "acp",
				Status:  domain.RunStatusSucceeded,
				Verdict: domain.VerdictAmbiguous,
				GateID:  "gate-ambig-1",
			},
		},
	}
	if err := st.SaveBenchReport(ctx, rep); err != nil {
		t.Fatalf("SaveBenchReport failed: %v", err)
	}
	loadedRep, found, err := st.GetBenchReport(ctx, rep.ID)
	if err != nil || !found || loadedRep.OverallVerdict != domain.VerdictAmbiguous || len(loadedRep.Variants) != 2 {
		t.Fatalf("GetBenchReport mismatch: found=%v rep=%+v err=%v", found, loadedRep, err)
	}
	reports, err := st.ListBenchReports(ctx, "", 10)
	if err != nil || len(reports) != 1 || reports[0].ID != rep.ID {
		t.Fatalf("ListBenchReports mismatch: %+v err=%v", reports, err)
	}
	filteredNone, err := st.ListBenchReports(ctx, "run-does-not-exist", 10)
	if err != nil || len(filteredNone) != 0 {
		t.Fatalf("expected SQL source_run_id filter to return 0 rows, got %+v err=%v", filteredNone, err)
	}
	if _, lerr := st.ListBenchReports(ctx, "", 1001); !errors.Is(lerr, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for limit > 1000, got %v", lerr)
	}
	badRep := rep
	badRep.ID = "bench-secret"
	badRep.Summary = "token=" + synthToken(t, "gh"+"p_", 36)
	if err := st.SaveBenchReport(ctx, badRep); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for secret in BenchReport, got %v", err)
	}

	// Verify corrupted stored report fails domain validation on read paths.
	db, dberr := sql.Open("sqlite", dbPath)
	if dberr != nil {
		t.Fatal(dberr)
	}
	defer func() { _ = db.Close() }()
	if _, uerr := db.ExecContext(ctx, `UPDATE bench_reports SET report_json=? WHERE id=?`, `{"id":"bench-1","source_run_id":"run-1","repo":"/r","base_commit":"bad","created_at":"2026-12-15T00:00:00Z","variants":[],"overall_verdict":"PASS"}`, rep.ID); uerr != nil {
		t.Fatal(uerr)
	}
	if _, _, gerr := st.GetBenchReport(ctx, rep.ID); !errors.Is(gerr, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when corrupted stored report fails validation on GetBenchReport, got %v", gerr)
	}
	if _, lerr := st.ListBenchReports(ctx, "", 10); !errors.Is(lerr, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when corrupted stored report fails validation on ListBenchReports, got %v", lerr)
	}
}

func TestGetMetricsSnapshotAtomicConsistency(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	base := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	const totalJobs = 40
	for i := range totalJobs {
		runID := fmt.Sprintf("run-snap-%02d", i)
		run := domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusPending,
			Repo: "org/repo", Harness: "exec", CreatedAt: base, UpdatedAt: base,
		}
		job := store.QueuedJobRecord{
			RunID: runID, Mode: domain.RunModeCraft, Repo: "org/repo",
			Harness: "exec", Command: []string{"true"}, State: "queued", EnqueuedAt: base,
		}
		if err := st.CreateQueuedRuns(ctx, []domain.Run{run}, []store.QueuedJobRecord{job}); err != nil {
			t.Fatal(err)
		}
		leaseID := fmt.Sprintf("lease-snap-%02d", i)
		if _, ok, err := st.LeaseQueuedJob(ctx, runID, "worker-snap-1", leaseID, base); err != nil || !ok {
			t.Fatalf("lease %s failed: ok=%v err=%v", runID, ok, err)
		}
		if err := st.MarkLeasedRunRunning(ctx, runID, "worker-snap-1", leaseID, base); err != nil {
			t.Fatal(err)
		}
	}

	doneCh := make(chan struct{})
	writerErrCh := make(chan error, 1)
	go func() {
		defer close(doneCh)
		for i := range totalJobs {
			runID := fmt.Sprintf("run-snap-%02d", i)
			leaseID := fmt.Sprintf("lease-snap-%02d", i)
			usage := &domain.UsageSummary{Requests: 1, InputTokens: 10, OutputTokens: 5, EstimatedUSD: 0.01}
			if err := st.CompleteLeasedJob(ctx, runID, "worker-snap-1", leaseID, domain.RunStatusSucceeded, 0, "ok", nil, usage, nil, base.Add(time.Second)); err != nil {
				writerErrCh <- err
				return
			}
		}
	}()

	for {
		snap, serr := st.GetMetricsSnapshot(ctx)
		if serr != nil {
			t.Fatalf("GetMetricsSnapshot failed: %v", serr)
		}
		doneJobs := snap.QueuedJobsByState["done"]
		succeededRuns := snap.RunsByModeStatus[domain.RunModeCraft][domain.RunStatusSucceeded]
		if succeededRuns != doneJobs || snap.UsageInputTokens != int64(doneJobs)*10 || snap.UsageOutputTokens != int64(doneJobs)*5 {
			t.Fatalf("inconsistent metrics snapshot: done=%d succeeded=%d in=%d out=%d",
				doneJobs, succeededRuns, snap.UsageInputTokens, snap.UsageOutputTokens)
		}
		select {
		case <-doneCh:
			select {
			case werr := <-writerErrCh:
				t.Fatalf("writer failed: %v", werr)
			default:
			}
			return
		default:
		}
	}
}

func TestCreateWebhookRunsMultiKeyDeduplication(t *testing.T) {
	t.Parallel()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	makeRunJob := func(id string) ([]domain.Run, []store.QueuedJobRecord) {
		return []domain.Run{{
			ID:        id,
			Mode:      domain.RunModeChore,
			Status:    domain.RunStatusPending,
			Repo:      "org/repo",
			Harness:   "exec",
			CreatedAt: now,
			UpdatedAt: now,
		}}, []store.QueuedJobRecord{{
			RunID:      id,
			Mode:       domain.RunModeChore,
			Repo:       "org/repo",
			Harness:    "exec",
			Command:    []string{"true"},
			State:      "queued",
			EnqueuedAt: now,
		}}
	}

	runs1, jobs1 := makeRunJob("run-wh-1")
	accepted, err := st.CreateWebhookRuns(ctx, "github", "ghd-key-a", now, runs1, jobs1, "gh-body-a")
	if err != nil || !accepted {
		t.Fatalf("first CreateWebhookRuns failed: accepted=%v err=%v", accepted, err)
	}

	// Same delivery key with different body key must fail and roll back without burning gh-body-b!
	runs2, jobs2 := makeRunJob("run-wh-2")
	accepted2, err := st.CreateWebhookRuns(ctx, "github", "ghd-key-a", now, runs2, jobs2, "gh-body-b")
	if err != nil || accepted2 {
		t.Fatalf("expected duplicate delivery key to be rejected, accepted=%v err=%v", accepted2, err)
	}

	// Different delivery key with same body key must fail and roll back without burning ghd-key-b!
	runs3, jobs3 := makeRunJob("run-wh-3")
	accepted3, err := st.CreateWebhookRuns(ctx, "github", "ghd-key-b", now, runs3, jobs3, "gh-body-a")
	if err != nil || accepted3 {
		t.Fatalf("expected duplicate body key to be rejected, accepted=%v err=%v", accepted3, err)
	}

	// Neither ghd-key-b nor gh-body-b was burned by rolled-back attempts, so a fresh delivery succeeds.
	runs4, jobs4 := makeRunJob("run-wh-4")
	accepted4, err := st.CreateWebhookRuns(ctx, "github", "ghd-key-b", now, runs4, jobs4, "gh-body-b")
	if err != nil || !accepted4 {
		t.Fatalf("expected unburned fresh pair to succeed, accepted=%v err=%v", accepted4, err)
	}

	listed, err := st.ListRuns(ctx, 10)
	if err != nil || len(listed) != 2 {
		t.Fatalf("expected strictly 2 persisted runs, got len=%d err=%v", len(listed), err)
	}
}

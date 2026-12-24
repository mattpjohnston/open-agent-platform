package store_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestSQLiteRoutingDecisionPersistenceAndV8Migration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()

	st, err := store.OpenSQLite(dir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	obs := now.Add(-20 * time.Second)
	dec := &domain.RoutingDecision{
		Role: "reviewer",
		Mode: domain.RunModeCraft,
		Selected: domain.RoleChoice{
			ID:             "reviewer-codex",
			Harness:        "codex",
			Model:          "gpt-5-codex",
			ModelFamily:    domain.ModelFamilyOpenAI,
			PaceProviderID: "chat_gpt_plus",
			TrustMode:      domain.CraftTrustModeNativeLocal,
			BillingSource:  "local_auth",
		},
		Skipped: []domain.SkippedChoice{
			{
				ChoiceID:       "reviewer-claude",
				Harness:        "claude",
				ModelFamily:    domain.ModelFamilyClaude,
				PaceProviderID: "claude_pro",
				Reason:         domain.SkipReasonSameModelFamily,
			},
		},
		ExcludedFamily: domain.ModelFamilyClaude,
		PaceStatus:     domain.PaceStatusHealthy,
		PaceObservedAt: &obs,
		ClaimID:        "rclaim-11223344",
		DecidedAt:      now,
	}

	// Persist on Run.
	run := domain.Run{
		ID:              "run-routed-1",
		Mode:            domain.RunModeCraft,
		Status:          domain.RunStatusPending,
		Repo:            "/tmp/repo",
		Harness:         "exec",
		Runner:          "direct",
		RoutingDecision: dec,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := st.CreateRun(ctx, run); err != nil {
		t.Fatalf("CreateRun with routing_decision: %v", err)
	}
	gotRun, found, err := st.GetRun(ctx, run.ID)
	if err != nil || !found || gotRun.RoutingDecision == nil {
		t.Fatalf("GetRun routing decision missing: found=%v err=%v dec=%+v", found, err, gotRun.RoutingDecision)
	}
	if gotRun.RoutingDecision.Selected.ID != "reviewer-codex" || len(gotRun.RoutingDecision.Skipped) != 1 || gotRun.RoutingDecision.Skipped[0].Reason != domain.SkipReasonSameModelFamily {
		t.Fatalf("unexpected persisted run routing decision: %+v", gotRun.RoutingDecision)
	}

	// Persist on CraftSession and verify Fork preserves it.
	sess := domain.CraftSession{
		ID:              "craft-routed-1",
		RepoRoot:        "/tmp/repo",
		BaseCommit:      "abc1234",
		Mode:            domain.CraftTrustModeNativeLocal,
		Harness:         "codex",
		Model:           "gpt-5-codex",
		BillingSource:   "local_auth",
		Status:          domain.CraftStatusActive,
		RoutingDecision: dec,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := st.CreateCraftSession(ctx, sess); err != nil {
		t.Fatalf("CreateCraftSession with routing_decision: %v", err)
	}
	entry, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID:          "entry-1",
		SessionID:   sess.ID,
		Kind:        domain.CraftEntryUser,
		PayloadJSON: `{"text":"hello"}`,
		CreatedAt:   now,
	})
	if err != nil {
		t.Fatal(err)
	}
	gotSess, found, err := st.GetCraftSession(ctx, sess.ID)
	if err != nil || !found || gotSess.RoutingDecision == nil || gotSess.RoutingDecision.Selected.ID != "reviewer-codex" {
		t.Fatalf("GetCraftSession routing decision mismatch: found=%v err=%v dec=%+v", found, err, gotSess.RoutingDecision)
	}
	forked, err := st.ForkCraftSession(ctx, sess.ID, entry.ID, "craft-routed-fork", now.Add(time.Second))
	if err != nil || forked.RoutingDecision == nil || forked.RoutingDecision.Selected.ID != "reviewer-codex" {
		t.Fatalf("ForkCraftSession did not preserve routing decision: err=%v dec=%+v", err, forked.RoutingDecision)
	}

	// SecretBackstop blocks secrets inside RoutingDecision fields.
	secretDec := *dec
	secretDec.Selected.Model = "ghp_0123456789abcdef0123456789abcdef0123"
	badRun := run
	badRun.ID = "run-secret-dec"
	badRun.RoutingDecision = &secretDec
	if err := st.CreateRun(ctx, badRun); err == nil {
		t.Fatal("expected SecretBackstop to block secret inside RoutingDecision")
	}
	_ = st.Close()

	// Verify v8 DB with pre-existing runs & craft_sessions migrates cleanly to v9.
	v8Dir := t.TempDir()
	stV8, err := store.OpenSQLite(v8Dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = stV8.Close()

	rawDB, err := sql.Open("sqlite", filepath.Join(v8Dir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`DROP TABLE routing_claims`,
		`ALTER TABLE runs DROP COLUMN routing_decision_json`,
		`ALTER TABLE craft_sessions DROP COLUMN routing_decision_json`,
		`INSERT INTO runs (id, mode, status, repo, harness, created_at_ns, updated_at_ns) VALUES ('run-v8-existing', 'craft', 'succeeded', '/tmp/r', 'exec', 100, 100)`,
		`INSERT INTO craft_sessions (id, repo_root, base_commit, mode, harness, billing_source, status, created_at, updated_at) VALUES ('craft-v8-existing', '/tmp/r', 'deadbeef', 'native_local', 'claude', 'local_auth', 'completed', 100, 100)`,
		`PRAGMA user_version = 8`,
	} {
		if _, err := rawDB.ExecContext(ctx, stmt); err != nil {
			_ = rawDB.Close()
			t.Fatalf("setup v8 db (%s): %v", stmt, err)
		}
	}
	_ = rawDB.Close()

	// Regression (Finding 9): OpenSQLiteReadOnly on an unmigrated v8 DB returns empty active claims cleanly.
	roV8, err := store.OpenSQLiteReadOnly(v8Dir, nil)
	if err != nil {
		t.Fatalf("OpenSQLiteReadOnly on v8 DB failed: %v", err)
	}
	roClaims, err := roV8.ListActiveRoutingClaims(ctx, now)
	_ = roV8.Close()
	if err != nil || len(roClaims) != 0 {
		t.Fatalf("expected empty active claims on read-only v8 DB without error, got claims=%+v err=%v", roClaims, err)
	}

	migrated, err := store.OpenSQLite(v8Dir, nil)
	if err != nil {
		t.Fatalf("v8 -> v9 migration failed: %v", err)
	}
	defer func() { _ = migrated.Close() }()

	// Regression (Finding 8): ListRecoverableJobs reclaims routing_claims for runs finalized on restart.
	crashNow := time.Now().UTC()
	crashRun := domain.Run{
		ID:        "run-crash-reclaim",
		Mode:      domain.RunModeChore,
		Status:    domain.RunStatusPending,
		Repo:      "org/repo",
		Harness:   "exec",
		CreatedAt: crashNow,
		UpdatedAt: crashNow,
	}
	crashJob := store.QueuedJobRecord{
		RunID:      crashRun.ID,
		Mode:       domain.RunModeChore,
		Repo:       "org/repo",
		Harness:    "exec",
		Command:    []string{"echo", "x"},
		State:      "queued",
		EnqueuedAt: crashNow,
	}
	if err := migrated.CreateQueuedRuns(ctx, []domain.Run{crashRun}, []store.QueuedJobRecord{crashJob}); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := migrated.AcquireRoutingClaim(ctx, domain.RoutingClaim{
		ClaimID:     "rclaim-crash-1",
		ProviderKey: "pace:claude_pro",
		RunID:       crashRun.ID,
		Role:        "chore",
		CreatedAt:   crashNow,
		ExpiresAt:   crashNow.Add(30 * time.Minute),
	}, 1, crashNow); err != nil || !ok {
		t.Fatalf("acquire crash claim failed: ok=%v err=%v", ok, err)
	}
	if _, leased, err := migrated.LeaseQueuedJob(ctx, crashRun.ID, "worker-1", "lease-1", crashNow); err != nil || !leased {
		t.Fatalf("lease crash job failed: leased=%v err=%v", leased, err)
	}
	if err := migrated.MarkLeasedRunRunning(ctx, crashRun.ID, "worker-1", "lease-1", crashNow); err != nil {
		t.Fatal(err)
	}
	if err := migrated.SetWorkerLeasesExpiry(ctx, "worker-1", []string{"lease-1"}, crashNow.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := migrated.ListRecoverableJobs(ctx); err != nil {
		t.Fatalf("ListRecoverableJobs failed: %v", err)
	}
	remainingClaims, err := migrated.ListActiveRoutingClaims(ctx, crashNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(remainingClaims) != 0 {
		t.Fatalf("expected crash-finalized run routing claim reclaimed by ListRecoverableJobs, got %+v", remainingClaims)
	}

	if r, ok, err := migrated.GetRun(ctx, "run-v8-existing"); err != nil || !ok || r.RoutingDecision != nil {
		t.Fatalf("expected v8 run readable with nil routing decision, got ok=%v err=%v dec=%+v", ok, err, r.RoutingDecision)
	}
	if cs, ok, err := migrated.GetCraftSession(ctx, "craft-v8-existing"); err != nil || !ok || cs.RoutingDecision != nil {
		t.Fatalf("expected v8 craft session readable with nil routing decision, got ok=%v err=%v dec=%+v", ok, err, cs.RoutingDecision)
	}
}

func TestAtomicRoutingClaimsConcurrencyAndExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()

	st, err := store.OpenSQLite(dir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	// Sub-second timestamp ordering check: 0.500s must expire before 1.000s (tests fixed-width format!).
	ok, active, err := st.AcquireRoutingClaim(ctx, domain.RoutingClaim{
		ClaimID:     "rclaim-subsec-1",
		ProviderKey: "pace:claude_pro",
		Role:        "chore",
		CreatedAt:   baseTime,
		ExpiresAt:   baseTime.Add(500 * time.Millisecond),
	}, 1, baseTime)
	if err != nil || !ok || active != 1 {
		t.Fatalf("expected sub-second claim acquired: ok=%v active=%d err=%v", ok, active, err)
	}
	// At +250ms still active -> rejected.
	ok, active, err = st.AcquireRoutingClaim(ctx, domain.RoutingClaim{
		ClaimID:     "rclaim-subsec-2",
		ProviderKey: "pace:claude_pro",
		Role:        "chore",
		CreatedAt:   baseTime.Add(250 * time.Millisecond),
		ExpiresAt:   baseTime.Add(10 * time.Second),
	}, 1, baseTime.Add(250*time.Millisecond))
	if err != nil || ok || active != 1 {
		t.Fatalf("expected claim blocked while unexpired: ok=%v active=%d err=%v", ok, active, err)
	}
	// At +1s (whole second, no fractional digits in RFC3339Nano!) subsec-1 MUST be pruned and subsec-2 acquired!
	ok, active, err = st.AcquireRoutingClaim(ctx, domain.RoutingClaim{
		ClaimID:     "rclaim-subsec-2",
		ProviderKey: "pace:claude_pro",
		Role:        "chore",
		CreatedAt:   baseTime.Add(1 * time.Second),
		ExpiresAt:   baseTime.Add(10 * time.Second),
	}, 1, baseTime.Add(1*time.Second))
	if err != nil || !ok || active != 1 {
		t.Fatalf("expected expired sub-second claim pruned at whole-second boundary: ok=%v active=%d err=%v", ok, active, err)
	}
	if err := st.ReleaseRoutingClaim(ctx, "rclaim-subsec-2"); err != nil {
		t.Fatal(err)
	}

	// Concurrent race test: 10 goroutines racing across separate SQLiteStore handles on the same WAL DB
	// for a single provider with maxActive = 2. Strictly 2 must succeed!
	const (
		goroutines = 10
		maxActive  = 2
	)
	var (
		wg        sync.WaitGroup
		startGate = make(chan struct{})
		acquired  atomic.Int32
		errCount  atomic.Int32
	)
	stores := make([]*store.SQLiteStore, goroutines)
	for i := 0; i < goroutines; i++ {
		if i%2 == 0 {
			stores[i] = st
		} else {
			s2, oerr := store.OpenSQLite(dir, security.NewSecretBackstop())
			if oerr != nil {
				t.Fatalf("open concurrent store %d: %v", i, oerr)
			}
			stores[i] = s2
			defer func(cs *store.SQLiteStore) { _ = cs.Close() }(s2)
		}
	}

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			got, _, aerr := stores[idx].AcquireRoutingClaim(ctx, domain.RoutingClaim{
				ClaimID:     fmt.Sprintf("rclaim-race-%d", idx),
				ProviderKey: "pace:chat_gpt_plus",
				Role:        "chore",
				CreatedAt:   baseTime,
				ExpiresAt:   baseTime.Add(30 * time.Minute),
			}, maxActive, baseTime)
			if aerr != nil {
				errCount.Add(1)
				return
			}
			if got {
				acquired.Add(1)
			}
		}(i)
	}
	close(startGate)
	wg.Wait()

	if errCount.Load() != 0 {
		t.Fatalf("expected 0 SQLite errors under concurrent BEGIN IMMEDIATE claims, got %d", errCount.Load())
	}
	if acquired.Load() != maxActive {
		t.Fatalf("expected strictly %d acquired claims under race, got %d", maxActive, acquired.Load())
	}
	activeList, err := st.ListActiveRoutingClaims(ctx, baseTime)
	if err != nil {
		t.Fatal(err)
	}
	if len(activeList) != maxActive {
		t.Fatalf("expected %d active claims persisted, got %d", maxActive, len(activeList))
	}
}

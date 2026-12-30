package store_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestSQLiteSchemaUserVersionMigrationAndForwardCompatFailClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	stateDir := t.TempDir()
	dbPath := filepath.Join(stateDir, "oap.db")

	// Simulate a legacy v0.1.0/v0.2.0 SQLite DB with user_version = 0 and existing run row.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	if _, err := rawDB.ExecContext(ctx, `
CREATE TABLE runs (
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
);
INSERT INTO runs (id, mode, status, repo, harness, created_at_ns, updated_at_ns) VALUES ('run-legacy-1', 'craft', 'succeeded', 'repo', 'exec', ?, ?);
`, now.UnixNano(), now.UnixNano()); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	// Opening with M7 SQLiteStore upgrades cleanly from user_version=0 -> 2 and preserves legacy runs.
	st, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatalf("legacy DB migration failed: %v", err)
	}
	gotRun, found, err := st.GetRun(ctx, "run-legacy-1")
	if err != nil || !found || gotRun.ID != "run-legacy-1" {
		t.Fatalf("expected legacy run preserved after migration, got run=%+v found=%v err=%v", gotRun, found, err)
	}
	_ = st.Close()

	// Verify PRAGMA user_version is 11 and test forward-incompatible newer DB fails closed.
	checkDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var ver int
	if err := checkDB.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&ver); err != nil {
		t.Fatal(err)
	}
	if ver != 11 {
		t.Fatalf("expected PRAGMA user_version == 11, got %d", ver)
	}
	if _, err := checkDB.ExecContext(ctx, `PRAGMA user_version = 999`); err != nil {
		t.Fatal(err)
	}
	_ = checkDB.Close()

	if _, err := store.OpenSQLite(stateDir, nil); err == nil {
		t.Fatal("expected OpenSQLite to fail closed on newer unsupported PRAGMA user_version=999")
	}

	// Verify incremental upgrades starting from v1..v10 fixtures all reach v11 cleanly.
	for _, startVer := range []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10} {
		t.Run(fmt.Sprintf("upgrade_from_v%d", startVer), func(t *testing.T) {
			dir := t.TempDir()
			stInit, err := store.OpenSQLite(dir, nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = stInit.Close()

			// Reset user_version to startVer and drop newer schema additions to simulate that version.
			p := filepath.Join(dir, "oap.db")
			db, err := sql.Open("sqlite", p)
			if err != nil {
				t.Fatal(err)
			}
			if startVer < 11 {
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS session_memory_fts`)
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS session_touched_files`)
			}
			if startVer < 10 {
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS session_triage`)
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS session_review_comments`)
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS session_permissions`)
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS session_secret_prompts`)
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS push_subscriptions`)
			}
			if startVer < 9 {
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS routing_claims`)
				_, _ = db.ExecContext(ctx, `ALTER TABLE runs DROP COLUMN routing_decision_json`)
				_, _ = db.ExecContext(ctx, `ALTER TABLE craft_sessions DROP COLUMN routing_decision_json`)
			}
			if startVer < 8 {
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS craft_checkpoints`)
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS craft_entries`)
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS craft_sessions`)
			}
			if startVer < 7 {
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS worker_states`)
				_, _ = db.ExecContext(ctx, `DROP INDEX IF EXISTS idx_runs_status_created`)
				_, _ = db.ExecContext(ctx, `DROP INDEX IF EXISTS idx_runs_mode_created`)
				_, _ = db.ExecContext(ctx, `DROP INDEX IF EXISTS idx_runs_repo_created`)
			}
			if startVer < 6 && startVer >= 3 {
				if _, err := db.ExecContext(ctx, `ALTER TABLE publications DROP COLUMN origin_publication_id`); err != nil {
					t.Fatalf("drop origin_publication_id for v%d fixture: %v", startVer, err)
				}
				if startVer == 5 {
					nowNs := now.UnixNano()
					_, err = db.ExecContext(ctx, `INSERT INTO runs (id, mode, status, repo, harness, created_at_ns, updated_at_ns) VALUES ('run-v5-pub', 'craft', 'succeeded', 'repo', 'exec', ?, ?)`, nowNs, nowNs)
					if err != nil {
						t.Fatal(err)
					}
					_, err = db.ExecContext(ctx, `INSERT INTO publications (id, run_id, intent_digest, state, mode, publisher, head_branch, base_branch, base_commit, patch_sha256, created_at_ns, updated_at_ns) VALUES ('pub-v5-row', 'run-v5-pub', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'failed', 'craft', 'git-local', 'oap/v5', 'main', 'abc1234', 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', ?, ?)`, nowNs, nowNs)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			if startVer < 5 {
				_, _ = db.ExecContext(ctx, `DROP INDEX IF EXISTS idx_publish_res_active_intent`)
				if startVer == 4 {
					// Seed duplicate active reservations for the same intent_digest (legal in v4)
					// to prove v4 -> v5 migration reconciles duplicates cleanly instead of failing.
					nowNs := now.UnixNano()
					_, _ = db.ExecContext(ctx, `INSERT INTO runs (id, mode, status, repo, harness, created_at_ns, updated_at_ns) VALUES ('run-dup-v4', 'chore', 'succeeded', 'repo', 'exec', ?, ?)`, nowNs, nowNs)
					_, _ = db.ExecContext(ctx, `INSERT INTO publish_reservations (id, run_id, channel, intent_digest, status, created_at_ns, updated_at_ns) VALUES ('res-dup-1', 'run-dup-v4', 'ch', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'reserved', ?, ?)`, nowNs, nowNs)
					_, _ = db.ExecContext(ctx, `INSERT INTO publish_reservations (id, run_id, channel, intent_digest, status, created_at_ns, updated_at_ns) VALUES ('res-dup-2', 'run-dup-v4', 'ch', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'reserved', ?, ?)`, nowNs+1, nowNs+1)
				}
			}
			if startVer < 4 {
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS bench_variant_diffs`)
			}
			if startVer < 3 {
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS publications`)
			}
			if startVer < 2 {
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS publish_reservations`)
				_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS auth_revocations`)
			}
			if _, err := db.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, startVer)); err != nil {
				t.Fatal(err)
			}
			_ = db.Close()

			upgraded, err := store.OpenSQLite(dir, nil)
			if err != nil {
				t.Fatalf("upgrade from v%d failed: %v", startVer, err)
			}
			defer func() { _ = upgraded.Close() }()

			check, err := sql.Open("sqlite", p)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = check.Close() }()
			var gotVer int
			if err := check.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&gotVer); err != nil {
				t.Fatal(err)
			}
			if gotVer != 11 {
				t.Fatalf("expected v%d -> v11, got v%d", startVer, gotVer)
			}
			if startVer == 5 {
				pubs, lerr := upgraded.ListPublications(ctx, "run-v5-pub")
				if lerr != nil || len(pubs) != 1 || pubs[0].ID != "pub-v5-row" {
					t.Fatalf("expected v5 publication row readable after v5->v7 upgrade, pubs=%+v err=%v", pubs, lerr)
				}
			}
		})
	}

	// Malformed v6 DB missing origin_publication_id must fail DBStatus schema compatibility.
	malformedDir := t.TempDir()
	malSt, err := store.OpenSQLite(malformedDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = malSt.Close()
	malDB, err := sql.Open("sqlite", filepath.Join(malformedDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := malDB.ExecContext(ctx, `ALTER TABLE publications DROP COLUMN origin_publication_id`); err != nil {
		_ = malDB.Close()
		t.Fatal(err)
	}
	_ = malDB.Close()
	malReopen, err := store.OpenSQLite(malformedDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = malReopen.Close() }()
	rep, err := malReopen.DBStatus(ctx)
	if err != nil || rep.SchemaCompatible || rep.SchemaDetail != "missing_required_columns" || len(rep.MissingColumns) != 1 || rep.MissingColumns[0] != "publications.origin_publication_id" {
		t.Fatalf("expected malformed v6 DB missing origin_publication_id to report incompatible schema, rep=%+v err=%v", rep, err)
	}
}

func TestAtomicCreateGateIfCapacityAndReservePublishBarriers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	const racers = 8
	for i := 0; i < racers; i++ {
		if err := st.CreateRun(ctx, domain.Run{
			ID:        fmt.Sprintf("run-atomic-%d", i),
			Mode:      domain.RunModeChore,
			Status:    domain.RunStatusSucceeded,
			Repo:      "repo",
			Harness:   "exec",
			CreatedAt: now,
			UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Concurrent CreateGateIfCapacity barrier with MaxPendingPerHuman=1 admits exactly 1 of 8 racers.
	budget := &domain.PacingBudget{MaxPendingPerHuman: 1, MaxOutboundPerChannelHour: 1}
	startGates := make(chan struct{})
	var gateOK, gateBlocked atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGates
			_, gerr := st.CreateGateIfCapacity(ctx, domain.Gate{
				ID:        fmt.Sprintf("gate-race-%d", idx),
				RunID:     fmt.Sprintf("run-atomic-%d", idx),
				Kind:      domain.GateKindAccountability,
				Decision:  domain.GateDecisionPending,
				Assignee:  "matt",
				Channel:   "ch-1",
				Reason:    "approve publish",
				CreatedAt: now,
			}, domain.RunModeChore, budget, now, nil)
			switch {
			case gerr == nil:
				gateOK.Add(1)
			case errors.Is(gerr, security.ErrGateBlocked):
				gateBlocked.Add(1)
			default:
				t.Errorf("unexpected gate admission error: %v", gerr)
			}
		}(i)
	}
	close(startGates)
	wg.Wait()
	if gateOK.Load() != 1 || gateBlocked.Load() != racers-1 {
		t.Fatalf("expected exactly 1 gate admitted out of %d, got ok=%d blocked=%d", racers, gateOK.Load(), gateBlocked.Load())
	}

	// 2. Concurrent ReservePublish barrier with MaxOutboundPerChannelHour=1 admits exactly 1 of 8 racers.
	startPub := make(chan struct{})
	var resOK, resBlocked atomic.Int32
	var winnerID string
	var winMu sync.Mutex
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startPub
			resID := fmt.Sprintf("pubres-race-%d", idx)
			rerr := st.ReservePublish(ctx, resID, fmt.Sprintf("run-atomic-%d", idx), "ch-1", "", domain.RunModeChore, budget, now)
			switch {
			case rerr == nil:
				resOK.Add(1)
				winMu.Lock()
				winnerID = resID
				winMu.Unlock()
			case errors.Is(rerr, security.ErrGateBlocked):
				resBlocked.Add(1)
			default:
				t.Errorf("unexpected publish reservation error: %v", rerr)
			}
		}(i)
	}
	close(startPub)
	wg.Wait()
	if resOK.Load() != 1 || resBlocked.Load() != racers-1 {
		t.Fatalf("expected exactly 1 publish reservation out of %d, got ok=%d blocked=%d", racers, resOK.Load(), resBlocked.Load())
	}

	// Releasing the failed reservation frees the slot cleanly; committing turns it into an outbound_event.
	if err := st.FinalizePublishReservation(ctx, winnerID, false, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := st.ReservePublish(ctx, "pubres-after-release", "run-atomic-0", "ch-1", "", domain.RunModeChore, budget, now.Add(2*time.Second)); err != nil {
		t.Fatalf("expected reservation to succeed after releasing failed attempt: %v", err)
	}
	if err := st.FinalizePublishReservation(ctx, "pubres-after-release", true, now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := st.ReservePublish(ctx, "pubres-after-commit", "run-atomic-1", "ch-1", "", domain.RunModeChore, budget, now.Add(4*time.Second)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected committed reservation to block subsequent chore publish within 1h, got %v", err)
	}
}

func TestBeginPublicationAttemptExclusiveLockAndStaleReservationRevalidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-pub-lock-1",
		Mode:      domain.RunModeChore,
		Status:    domain.RunStatusSucceeded,
		Repo:      "repo",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	testPatch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+new\n")
	if err := st.SaveDiff(ctx, "run-pub-lock-1", testPatch); err != nil {
		t.Fatal(err)
	}
	testPatchSum := sha256.Sum256(testPatch)

	intentDigest := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	patchSHA := hex.EncodeToString(testPatchSum[:])
	budget := &domain.PacingBudget{MaxOutboundPerChannelHour: 1}

	const racers = 8
	start := make(chan struct{})
	var won, blocked atomic.Int32
	var winMu sync.Mutex
	var winPub domain.Publication
	var winOwner string
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			owner := fmt.Sprintf("owner-%d", idx)
			pub, already, berr := st.BeginPublicationAttempt(ctx, domain.Publication{
				ID:           fmt.Sprintf("pub-race-%d", idx),
				RunID:        "run-pub-lock-1",
				IntentDigest: intentDigest,
				State:        domain.PublicationStatePrepared,
				Mode:         domain.RunModeChore,
				Publisher:    "git-local",
				Channel:      "ch-lock",
				HeadBranch:   "oap/run-pub-lock-1",
				BaseBranch:   "main",
				BaseCommit:   "abc1234",
				PatchSHA256:  patchSHA,
				CreatedAt:    now,
				UpdatedAt:    now,
			}, fmt.Sprintf("res-race-%d", idx), owner, 5*time.Minute, budget, now)
			switch {
			case berr == nil && !already:
				won.Add(1)
				winMu.Lock()
				winPub = pub
				winOwner = owner
				winMu.Unlock()
			case errors.Is(berr, security.ErrGateBlocked):
				blocked.Add(1)
			default:
				t.Errorf("unexpected BeginPublicationAttempt outcome: already=%v err=%v", already, berr)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if won.Load() != 1 || blocked.Load() != racers-1 {
		t.Fatalf("expected exactly 1 exclusive publication lock winner out of %d, got won=%d blocked=%d", racers, won.Load(), blocked.Load())
	}

	// Wrong owner or wrong expectedState must fail closed on TransitionPublication.
	badTrans := winPub
	badTrans.State = domain.PublicationStatePushPending
	badTrans.UpdatedAt = now.Add(time.Second)
	if err := st.TransitionPublication(ctx, badTrans, "owner-intruder", domain.PublicationStateReserved, 5*time.Minute, badTrans.UpdatedAt); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected wrong lock owner to be rejected, got %v", err)
	}
	if err := st.TransitionPublication(ctx, badTrans, winOwner, domain.PublicationStatePrepared, 5*time.Minute, badTrans.UpdatedAt); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected stale expectedState CAS mismatch to be rejected, got %v", err)
	}

	// Release lock and release the reservation, then consume the 1/hr channel budget;
	// retrying must NOT reuse the released reservation and must block on pacing_budget!
	if err := st.ReleasePublicationLock(ctx, winPub.ID, winOwner); err != nil {
		t.Fatal(err)
	}
	if err := st.FinalizePublishReservation(ctx, winPub.ReservationID, false, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordOutboundEvent(ctx, "ch-lock", "publish", "run-pub-lock-1", now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, winPub, "res-retry-2", "owner-retry", 5*time.Minute, budget, now.Add(4*time.Second)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected released reservation not to bypass saturated Chore pacing budget, got %v", err)
	}

	// Aged (>1h) reserved reservation must NOT bypass a saturated hourly Chore pacing budget.
	later := now.Add(2 * time.Hour)
	agedPub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID:           "pub-aged-1",
		RunID:        "run-pub-lock-1",
		IntentDigest: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		State:        domain.PublicationStatePrepared,
		Mode:         domain.RunModeChore,
		Publisher:    "git-local",
		Channel:      "ch-aged",
		HeadBranch:   "oap/aged-1",
		BaseBranch:   "main",
		BaseCommit:   "abc1234",
		PatchSHA256:  patchSHA,
		CreatedAt:    later,
		UpdatedAt:    later,
	}, "res-aged-1", "owner-aged-1", 5*time.Minute, budget, later)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ReleasePublicationLock(ctx, agedPub.ID, "owner-aged-1"); err != nil {
		t.Fatal(err)
	}
	// Advance >1h so res-aged-1 ages out, then consume the 1/hr channel budget with another publish.
	afterAge := later.Add(65 * time.Minute)
	if err := st.RecordOutboundEvent(ctx, "ch-aged", "publish", "run-pub-lock-1", afterAge.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, agedPub, "res-aged-2", "owner-aged-2", 5*time.Minute, budget, afterAge); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected aged (>1h) reservation to be re-admitted and blocked against saturated pacing budget, got %v", err)
	}

	// Atomic SaveBenchReportWithDiffs replaces report and removes obsolete prior variant diffs.
	benchNow := now.Add(4 * time.Hour)
	rep1 := domain.BenchReport{
		ID:             "bench-atomic-replace",
		SourceRunID:    "run-pub-lock-1",
		Repo:           "repo",
		BaseCommit:     "abc1234",
		CreatedAt:      benchNow,
		OverallVerdict: domain.VerdictPass,
		Variants: []domain.BenchVariantResult{
			{Variant: "old-arm", RunID: "bench-atomic-replace-v0", Harness: "exec", Status: domain.RunStatusSucceeded, Verdict: domain.VerdictPass},
			{Variant: "shared-arm", RunID: "bench-atomic-replace-v1", Harness: "exec", Status: domain.RunStatusSucceeded, Verdict: domain.VerdictPass},
		},
	}
	if err := st.SaveBenchReportWithDiffs(ctx, rep1, map[string][]byte{
		"old-arm":    []byte("diff --git a/old b/old\n+old\n"),
		"shared-arm": []byte("diff --git a/s b/s\n+v1\n"),
	}); err != nil {
		t.Fatal(err)
	}
	rep2 := domain.BenchReport{
		ID:             "bench-atomic-replace",
		SourceRunID:    "run-pub-lock-1",
		Repo:           "repo",
		BaseCommit:     "abc1234",
		CreatedAt:      benchNow.Add(time.Minute),
		OverallVerdict: domain.VerdictFail,
		Variants: []domain.BenchVariantResult{
			{Variant: "shared-arm", RunID: "bench-atomic-replace-v0", Harness: "exec", Status: domain.RunStatusBlocked, Verdict: domain.VerdictFail},
		},
	}
	if err := st.SaveBenchReportWithDiffs(ctx, rep2, map[string][]byte{
		"shared-arm": []byte("diff --git a/s b/s\n+should-not-persist\n"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, foundOld, err := st.GetBenchVariantDiff(ctx, rep2.ID, "old-arm"); err != nil || foundOld {
		t.Fatalf("expected removed variant diff to be deleted atomically, got found=%v err=%v", foundOld, err)
	}
	if _, foundBlocked, err := st.GetBenchVariantDiff(ctx, rep2.ID, "shared-arm"); err != nil || foundBlocked {
		t.Fatalf("expected blocked replacement variant diff to be cleared atomically, got found=%v err=%v", foundBlocked, err)
	}
}

func TestDurableAuthRevocationsAndConsumeOnceAcrossReopen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}

	nowUnix := int64(1_800_000_000)
	expUnix := nowUnix + 3600

	if err := st.RecordAuthRevocation(ctx, "oidc_session", "sid-digest-1", expUnix, nowUnix); err != nil {
		t.Fatal(err)
	}
	fresh1, err := st.ConsumeAuthOnce(ctx, "oidc_flow", "flow-digest-1", expUnix, nowUnix)
	if err != nil || !fresh1 {
		t.Fatalf("expected first ConsumeAuthOnce to succeed, got fresh=%v err=%v", fresh1, err)
	}
	_ = st.Close()

	// Reopen SQLite DB simulating a full server restart.
	st2, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()

	revoked, err := st2.IsAuthRevoked(ctx, "oidc_session", "sid-digest-1", nowUnix+10)
	if err != nil || !revoked {
		t.Fatalf("expected revoked session to remain revoked after DB reopen, got revoked=%v err=%v", revoked, err)
	}
	fresh2, err := st2.ConsumeAuthOnce(ctx, "oidc_flow", "flow-digest-1", expUnix, nowUnix+10)
	if err != nil || fresh2 {
		t.Fatalf("expected replayed flow to be rejected after DB reopen, got fresh=%v err=%v", fresh2, err)
	}
}

func TestBeginPublicationAttemptRecordsDirMismatchAndExactOneHourPacingBoundary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.OpenSQLite(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	rdPatch := []byte("diff --git a/rd.txt b/rd.txt\n--- a/rd.txt\n+++ b/rd.txt\n@@ -1 +1 @@\n-old\n+new\n")
	rdPatchSum := sha256.Sum256(rdPatch)
	for _, rid := range []string{"run-rd-1", "run-rd-2", "run-bound-1", "run-bound-2"} {
		if err := st.CreateRun(ctx, domain.Run{
			ID:        rid,
			Mode:      domain.RunModeChore,
			Status:    domain.RunStatusSucceeded,
			Repo:      "repo-test",
			Harness:   "exec",
			CreatedAt: t0,
			UpdatedAt: t0,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, rid, rdPatch); err != nil {
			t.Fatal(err)
		}
	}

	patchSHA := hex.EncodeToString(rdPatchSum[:])
	budget := &domain.PacingBudget{MaxOutboundPerChannelHour: 1}

	// 1. Transactional RecordsDir check rejects empty -> non-empty backfill and non-empty -> different
	// WITHOUT mutating existing RecordsDir or leaking a Chore pacing reservation.
	basePub := domain.Publication{
		ID:           "pub-rd-empty",
		RunID:        "run-rd-1",
		IntentDigest: "1111111111111111111111111111111111111111111111111111111111111111",
		State:        domain.PublicationStatePrepared,
		Mode:         domain.RunModeChore,
		Publisher:    "git-local",
		RecordsDir:   "",
		Channel:      "ch-rd",
		HeadBranch:   "oap/rd-1",
		BaseBranch:   "main",
		BaseCommit:   "abc1234",
		PatchSHA256:  patchSHA,
		CreatedAt:    t0,
		UpdatedAt:    t0,
	}
	created, _, err := st.BeginPublicationAttempt(ctx, basePub, "res-rd-1", "owner-rd-1", 5*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	created.State = domain.PublicationStateFailed
	if err := st.TransitionPublication(ctx, created, "owner-rd-1", domain.PublicationStateReserved, 5*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	if err := st.ReleasePublicationLock(ctx, created.ID, "owner-rd-1"); err != nil {
		t.Fatal(err)
	}

	// Attempt to hijack with non-empty RecordsDir must fail with ErrGateBlocked and leave ch-rd pacing count at 0.
	hijack := basePub
	hijack.RecordsDir = "/tmp/other-records"
	if _, _, err := st.BeginPublicationAttempt(ctx, hijack, "res-rd-hijack", "owner-rd-2", 5*time.Minute, budget, t0.Add(time.Second)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked on empty->non-empty RecordsDir mismatch, got %v", err)
	}
	gotPub, found, err := st.GetPublicationByID(ctx, created.ID)
	if err != nil || !found || gotPub.RecordsDir != "" || gotPub.State != domain.PublicationStateFailed {
		t.Fatalf("expected mismatched attempt not to mutate publication, got %+v err=%v", gotPub, err)
	}
	if cnt, err := st.CountOutboundEventsSince(ctx, "ch-rd", t0.Add(-time.Minute)); err != nil || cnt != 0 {
		t.Fatalf("expected 0 leaked reservations on RecordsDir mismatch, got cnt=%d err=%v", cnt, err)
	}

	// 2. Exact 1-hour pacing boundary (ts_ns > cutoff and created_at_ns > cutoff) is consistent
	// across CountOutboundEventsSince and BeginPublicationAttempt for both committed events and reservations.
	if err := st.RecordOutboundEvent(ctx, "ch-bound-ev", "publish", "run-bound-1", t0); err != nil {
		t.Fatal(err)
	}
	if cnt, err := st.CountOutboundEventsSince(ctx, "ch-bound-ev", t0.Add(time.Hour-time.Second).Add(-time.Hour)); err != nil || cnt != 1 {
		t.Fatalf("expected event at T0 to count at T0+59m59s, got cnt=%d err=%v", cnt, err)
	}
	if cnt, err := st.CountOutboundEventsSince(ctx, "ch-bound-ev", t0.Add(time.Hour).Add(-time.Hour)); err != nil || cnt != 0 {
		t.Fatalf("expected event at T0 to expire at exact T0+1h, got cnt=%d err=%v", cnt, err)
	}

	// Now verify a fresh Chore publish at exact T0+1h succeeds against MaxOutboundPerChannelHour=1.
	if _, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID:           "pub-bound-ev",
		RunID:        "run-bound-2",
		IntentDigest: "2222222222222222222222222222222222222222222222222222222222222222",
		State:        domain.PublicationStatePrepared,
		Mode:         domain.RunModeChore,
		Publisher:    "git-local",
		Channel:      "ch-bound-ev",
		HeadBranch:   "oap/bound-ev",
		BaseBranch:   "main",
		BaseCommit:   "abc1234",
		PatchSHA256:  patchSHA,
		CreatedAt:    t0.Add(time.Hour),
		UpdatedAt:    t0.Add(time.Hour),
	}, "res-bound-ev", "owner-bound-ev", 5*time.Minute, budget, t0.Add(time.Hour)); err != nil {
		t.Fatalf("expected Chore publish at exact T0+1h after committed event to succeed, got %v", err)
	}

	// Same exact 1-hour boundary for active publish_reservations.
	resPub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID:           "pub-bound-res-1",
		RunID:        "run-bound-1",
		IntentDigest: "3333333333333333333333333333333333333333333333333333333333333333",
		State:        domain.PublicationStatePrepared,
		Mode:         domain.RunModeChore,
		Publisher:    "git-local",
		Channel:      "ch-bound-res",
		HeadBranch:   "oap/bound-res-1",
		BaseBranch:   "main",
		BaseCommit:   "abc1234",
		PatchSHA256:  patchSHA,
		CreatedAt:    t0,
		UpdatedAt:    t0,
	}, "res-bound-res-1", "owner-bound-res-1", 5*time.Minute, budget, t0)
	if err != nil || resPub.ReservationID == "" {
		t.Fatalf("initial reservation failed: pub=%+v err=%v", resPub, err)
	}
	resDB, err := sql.Open("sqlite", filepath.Join(dir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resDB.Close() }()
	var resCreatedNs int64
	if err := resDB.QueryRowContext(ctx, `SELECT created_at_ns FROM publish_reservations WHERE id=?`, resPub.ReservationID).Scan(&resCreatedNs); err != nil {
		t.Fatal(err)
	}
	resCreated := time.Unix(0, resCreatedNs).UTC()
	if resCreated.Before(t0) {
		t.Fatalf("expected reservation created_at %v >= %v", resCreated, t0)
	}
	if cnt, err := st.CountOutboundEventsSince(ctx, "ch-bound-res", resCreated.Add(-time.Nanosecond)); err != nil || cnt != 1 {
		t.Fatalf("expected reservation to count at created_at+1h-1ns, got cnt=%d err=%v", cnt, err)
	}
	if cnt, err := st.CountOutboundEventsSince(ctx, "ch-bound-res", resCreated); err != nil || cnt != 0 {
		t.Fatalf("expected reservation to expire at exact created_at+1h, got cnt=%d err=%v", cnt, err)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID:           "pub-bound-res-2",
		RunID:        "run-bound-2",
		IntentDigest: "4444444444444444444444444444444444444444444444444444444444444444",
		State:        domain.PublicationStatePrepared,
		Mode:         domain.RunModeChore,
		Publisher:    "git-local",
		Channel:      "ch-bound-res",
		HeadBranch:   "oap/bound-res-2",
		BaseBranch:   "main",
		BaseCommit:   "abc1234",
		PatchSHA256:  patchSHA,
		CreatedAt:    resCreated.Add(time.Hour),
		UpdatedAt:    resCreated.Add(time.Hour),
	}, "res-bound-res-2", "owner-bound-res-2", 5*time.Minute, budget, resCreated.Add(time.Hour)); err != nil {
		t.Fatalf("expected Chore publish at exact created_at+1h after prior reservation to succeed, got %v", err)
	}
}

func TestBeginPublicationAttemptSerializesAgainstConcurrentPrune(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	stateDir := t.TempDir()
	stPub, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stPub.Close() }()
	stPrune, err := store.OpenSQLiteExisting(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stPrune.Close() }()

	oldTS := time.Now().UTC().Add(-60 * 24 * time.Hour)
	now := time.Now().UTC()
	patchA := []byte("diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n-a\n+b\n")
	sumA := sha256.Sum256(patchA)
	shaA := hex.EncodeToString(sumA[:])

	// Case 1: Independent connection prunes diff before BeginPublicationAttempt ->
	// BeginPublicationAttempt fails cleanly with zero orphaned publications.
	if err := stPub.CreateRun(ctx, domain.Run{
		ID: "run-race-prune-first", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "repo", Harness: "exec", CreatedAt: oldTS, UpdatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	if err := stPub.SaveDiff(ctx, "run-race-prune-first", patchA); err != nil {
		t.Fatal(err)
	}
	if _, err := stPrune.Prune(ctx, store.PruneOptions{OlderThan: 30 * 24 * time.Hour}); err != nil {
		t.Fatalf("prune failed: %v", err)
	}
	if _, _, err := stPub.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-prune-first", RunID: "run-race-prune-first",
		IntentDigest: "1111111111111111111111111111111111111111111111111111111111111112",
		State:        domain.PublicationStatePrepared, Mode: domain.RunModeCraft,
		Publisher: "git-local", Channel: "ch", HeadBranch: "oap/r1", BaseBranch: "main",
		BaseCommit: "abc1234", PatchSHA256: shaA, CreatedAt: now, UpdatedAt: now,
	}, "res-prune-first", "owner-1", 5*time.Minute, nil, now); err == nil {
		t.Fatal("expected BeginPublicationAttempt to fail when diff was concurrently pruned")
	}
	if pubs, err := stPub.ListPublications(ctx, "run-race-prune-first"); err != nil || len(pubs) != 0 {
		t.Fatalf("expected 0 orphaned publications after failed begin, got %d err=%v", len(pubs), err)
	}

	// Case 2: BeginPublicationAttempt commits first -> independent connection Prune MUST protect
	// the run and preserve its stored diff for subsequent crash recovery/resume.
	if err := stPub.CreateRun(ctx, domain.Run{
		ID: "run-race-pub-first", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "repo", Harness: "exec", CreatedAt: oldTS, UpdatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	if err := stPub.SaveDiff(ctx, "run-race-pub-first", patchA); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stPub.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-pub-first", RunID: "run-race-pub-first",
		IntentDigest: "2222222222222222222222222222222222222222222222222222222222222223",
		State:        domain.PublicationStatePrepared, Mode: domain.RunModeCraft,
		Publisher: "git-local", Channel: "ch", HeadBranch: "oap/r2", BaseBranch: "main",
		BaseCommit: "abc1234", PatchSHA256: shaA, CreatedAt: now, UpdatedAt: now,
	}, "res-pub-first", "owner-2", 5*time.Minute, nil, now); err != nil {
		t.Fatalf("BeginPublicationAttempt failed: %v", err)
	}
	if _, err := stPrune.Prune(ctx, store.PruneOptions{OlderThan: 30 * 24 * time.Hour}); err != nil {
		t.Fatalf("prune after begin failed: %v", err)
	}
	gotPatch, found, err := stPub.GetDiff(ctx, "run-race-pub-first")
	if err != nil || !found || string(gotPatch) != string(patchA) {
		t.Fatalf("expected active publication to protect stored diff from prune, found=%v err=%v", found, err)
	}

	// Case 3: Publish-gate admission (`CreateGateIfCapacity` with action=publish + patch_sha256)
	// fails cleanly when an independent connection already pruned the run's stored diff.
	if err := stPub.CreateRun(ctx, domain.Run{
		ID: "run-race-gate-prune", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "repo", Harness: "exec", CreatedAt: oldTS, UpdatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	if err := stPub.SaveDiff(ctx, "run-race-gate-prune", patchA); err != nil {
		t.Fatal(err)
	}
	if _, err := stPrune.Prune(ctx, store.PruneOptions{OlderThan: 30 * 24 * time.Hour}); err != nil {
		t.Fatalf("prune before gate failed: %v", err)
	}
	if _, err := stPub.CreateGateIfCapacity(ctx, domain.Gate{
		ID:       "gate-pruned-diff",
		RunID:    "run-race-gate-prune",
		Kind:     domain.GateKindAccountability,
		Decision: domain.GateDecisionPending,
		Reason:   "publish approval",
		Metadata: map[string]string{
			"action":        string(domain.GateActionPublish),
			"intent_digest": "3333333333333333333333333333333333333333333333333333333333333334",
			"patch_sha256":  shaA,
		},
		CreatedAt: now,
	}, domain.RunModeCraft, nil, now, nil); err == nil {
		t.Fatal("expected publish gate admission to fail when stored diff was concurrently pruned")
	}
}

func TestRecordPublicationReceiptLifecycleAndGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	baseTime := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n")
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])
	for _, id := range []string{"run-rcpt-1", "run-rcpt-2", "run-rcpt-nodiff"} {
		if err := st.CreateRun(ctx, domain.Run{
			ID: id, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/repo", Harness: "exec", CreatedAt: baseTime, UpdatedAt: baseTime,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveDiff(ctx, "run-rcpt-1", patch); err != nil {
		t.Fatal(err)
	}

	calcIntent := func(p domain.Publication) string {
		intent := domain.PublishIntent{
			RunID:           p.RunID,
			Action:          domain.GateActionPublish,
			GateKind:        p.GateKind,
			PatchSHA256:     p.PatchSHA256,
			BaseCommit:      p.BaseCommit,
			Publisher:       p.Publisher,
			CanonicalTarget: p.CanonicalTarget,
			HeadBranch:      p.HeadBranch,
			BaseBranch:      p.BaseBranch,
			Title:           p.Title,
			Body:            p.Body,
			Draft:           p.Draft,
			PolicyDigest:    p.PolicyDigest,
		}
		if vErr := intent.Validate(); vErr != nil {
			t.Fatalf("test fixture intent invalid: %v", vErr)
		}
		sum := sha256.Sum256([]byte(intent.CanonicalString()))
		return hex.EncodeToString(sum[:])
	}

	failedRec := domain.Publication{
		ID:              "pub-rcpt-1",
		RunID:           "run-rcpt-1",
		State:           domain.PublicationStateFailed,
		Mode:            domain.RunModeCraft,
		PolicyDigest:    strings.Repeat("d", 64),
		CanonicalTarget: "remote=https://github.com/org/repo.git",
		Publisher:       "git-local",
		RecordsDir:      "/host/private/records",
		ReservationID:   "res-host-1",
		HeadBranch:      "oap/run-rcpt-1",
		BaseBranch:      "main",
		BaseCommit:      "abc1234",
		PatchSHA256:     patchSHA,
		LastError:       "network reset",
		CreatedAt:       baseTime,
		UpdatedAt:       baseTime.Add(5 * time.Second),
	}
	failedRec.IntentDigest = calcIntent(failedRec)

	backdatedRec := failedRec
	backdatedRec.UpdatedAt = backdatedRec.CreatedAt.Add(-time.Hour)
	if _, _, err := st.RecordPublicationReceipt(ctx, backdatedRec); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when receipt updated_at precedes created_at, got %v", err)
	}

	stored, created, err := st.RecordPublicationReceipt(ctx, failedRec)
	if err != nil || !created {
		t.Fatalf("expected created=true err=nil, got created=%v err=%v", created, err)
	}
	if stored.RecordsDir != "" || stored.ReservationID != "" {
		t.Fatalf("expected host-local records_dir and reservation_id cleared, got %+v", stored)
	}

	// Conflicting run/mode/patch digest or any digest-bound intent metadata field rejected.
	for _, tc := range []struct {
		name   string
		mutate func(*domain.Publication)
	}{
		{"run_id", func(p *domain.Publication) { p.RunID = "run-rcpt-2" }},
		{"mode", func(p *domain.Publication) { p.Mode = domain.RunModeChore }},
		{"head_branch", func(p *domain.Publication) { p.HeadBranch = "oap/tampered" }},
		{"base_branch", func(p *domain.Publication) { p.BaseBranch = "other" }},
		{"title", func(p *domain.Publication) { p.Title = "changed title" }},
		{"draft", func(p *domain.Publication) { p.Draft = true }},
	} {
		conflict := failedRec
		tc.mutate(&conflict)
		conflict.UpdatedAt = baseTime.Add(time.Minute)
		if _, _, err := st.RecordPublicationReceipt(ctx, conflict); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked on %s intent conflict, got %v", tc.name, err)
		}
	}

	// Stale updated_at rejected (still >= created_at, but older than stored updated_at).
	stale := failedRec
	stale.State = domain.PublicationStateReconciliationRequired
	stale.UpdatedAt = baseTime.Add(time.Second)
	if _, _, err := st.RecordPublicationReceipt(ctx, stale); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked on stale updated_at, got %v", err)
	}

	// Multi-hop failed -> reconciliation_required -> published preserves ID and CreatedAt.
	recon := failedRec
	recon.ID = "pub-rcpt-other-id"
	recon.State = domain.PublicationStateReconciliationRequired
	recon.CreatedAt = baseTime.Add(time.Minute)
	recon.UpdatedAt = baseTime.Add(2 * time.Minute)
	storedRecon, created, err := st.RecordPublicationReceipt(ctx, recon)
	if err != nil || created {
		t.Fatalf("expected updated reconciliation_required, created=%v err=%v", created, err)
	}
	if storedRecon.ID != "pub-rcpt-1" || storedRecon.OriginPublicationID != "pub-rcpt-other-id" || !storedRecon.CreatedAt.Equal(baseTime) {
		t.Fatalf("expected original ID, incoming OriginPublicationID, and CreatedAt preserved, got id=%q origin=%q created=%v", storedRecon.ID, storedRecon.OriginPublicationID, storedRecon.CreatedAt)
	}
	reloadedRecon, found, err := st.GetPublicationByID(ctx, "pub-rcpt-1")
	if err != nil || !found || reloadedRecon.OriginPublicationID != "pub-rcpt-other-id" {
		t.Fatalf("expected persisted OriginPublicationID via GetPublicationByID, found=%v origin=%q err=%v", found, reloadedRecon.OriginPublicationID, err)
	}

	published := recon
	published.State = domain.PublicationStatePublished
	published.CommitSHA = "deadbeef12345678"
	published.CommitTimestamp = baseTime.Add(3 * time.Minute).Format(time.RFC3339)
	published.PRURL = "https://github.com/org/repo/pull/42"
	published.PRID = "42"
	published.PRNumber = 42
	published.LastError = ""
	published.UpdatedAt = baseTime.Add(3 * time.Minute)
	storedPub, created, err := st.RecordPublicationReceipt(ctx, published)
	if err != nil || created || storedPub.State != domain.PublicationStatePublished {
		t.Fatalf("expected published update, created=%v state=%s err=%v", created, storedPub.State, err)
	}

	// Idempotent re-sync of identical published receipt succeeds cleanly.
	idem, created, err := st.RecordPublicationReceipt(ctx, published)
	if err != nil || created || idem.CommitSHA != published.CommitSHA {
		t.Fatalf("expected idempotent published re-sync, created=%v err=%v", created, err)
	}
	// Contradictory expected_commit_sha or commit_timestamp on published receipt fails closed.
	badExpOnPublished := published
	badExpOnPublished.ExpectedCommitSHA = "0000111122223333"
	if _, _, err := st.RecordPublicationReceipt(ctx, badExpOnPublished); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked on contradictory expected_commit_sha against published receipt, got %v", err)
	}
	badTSOnPublished := published
	badTSOnPublished.CommitTimestamp = "2020-01-01T00:00:00Z"
	if _, _, err := st.RecordPublicationReceipt(ctx, badTSOnPublished); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked on contradictory commit_timestamp against published receipt, got %v", err)
	}

	// Pre-push failed receipt (no external effect or commit SHA) must NOT permanently pin
	// commit_timestamp; a later successful publish from another host with a new timestamp succeeds.
	tsFailed := failedRec
	tsFailed.ID = "pub-rcpt-ts-replace"
	tsFailed.HeadBranch = "oap/ts-replace"
	tsFailed.IntentDigest = calcIntent(tsFailed)
	tsFailed.CommitTimestamp = baseTime.Format(time.RFC3339)
	if _, created, err := st.RecordPublicationReceipt(ctx, tsFailed); err != nil || !created {
		t.Fatalf("expected pre-push failed receipt created, created=%v err=%v", created, err)
	}
	tsPublished := tsFailed
	tsPublished.State = domain.PublicationStatePublished
	tsPublished.CommitTimestamp = baseTime.Add(5 * time.Minute).Format(time.RFC3339)
	tsPublished.ExpectedCommitSHA = "deadbeef12345678"
	tsPublished.CommitSHA = "deadbeef12345678"
	tsPublished.PRURL = "local://pr/42"
	tsPublished.PRID = "42"
	tsPublished.PRNumber = 42
	tsPublished.LastError = ""
	tsPublished.UpdatedAt = baseTime.Add(6 * time.Minute)
	if got, created, err := st.RecordPublicationReceipt(ctx, tsPublished); err != nil || created || got.CommitTimestamp != tsPublished.CommitTimestamp {
		t.Fatalf("expected published receipt with new commit_timestamp to succeed after pre-push failure, created=%v ts=%q err=%v", created, got.CommitTimestamp, err)
	}

	// Failed pre-push receipt timestamp must NOT be inherited by a subsequent push_pending
	// receipt that omits CommitTimestamp, so a later published receipt with its own timestamp succeeds.
	tsOmitFailed := failedRec
	tsOmitFailed.ID = "pub-rcpt-ts-omit"
	tsOmitFailed.HeadBranch = "oap/ts-omit"
	tsOmitFailed.IntentDigest = calcIntent(tsOmitFailed)
	tsOmitFailed.CommitTimestamp = baseTime.Format(time.RFC3339)
	if _, created, err := st.RecordPublicationReceipt(ctx, tsOmitFailed); err != nil || !created {
		t.Fatalf("expected pre-push failed receipt created, created=%v err=%v", created, err)
	}
	tsOmitPushPending := tsOmitFailed
	tsOmitPushPending.State = domain.PublicationStatePushPending
	tsOmitPushPending.CommitTimestamp = ""
	tsOmitPushPending.LastError = ""
	tsOmitPushPending.UpdatedAt = baseTime.Add(2 * time.Minute)
	gotPP, created, err := st.RecordPublicationReceipt(ctx, tsOmitPushPending)
	if err != nil || created || gotPP.CommitTimestamp != "" {
		t.Fatalf("expected push_pending omitting timestamp not to inherit failed pre-push timestamp, created=%v ts=%q err=%v", created, gotPP.CommitTimestamp, err)
	}
	tsOmitPublished := tsOmitPushPending
	tsOmitPublished.State = domain.PublicationStatePublished
	tsOmitPublished.CommitTimestamp = baseTime.Add(5 * time.Minute).Format(time.RFC3339)
	tsOmitPublished.ExpectedCommitSHA = "cafebabe12345678"
	tsOmitPublished.CommitSHA = "cafebabe12345678"
	tsOmitPublished.PRURL = "local://plugin-pr/7"
	tsOmitPublished.PRID = "plug-7"
	tsOmitPublished.PRNumber = 7
	tsOmitPublished.UpdatedAt = baseTime.Add(6 * time.Minute)
	if got, created, err := st.RecordPublicationReceipt(ctx, tsOmitPublished); err != nil || created || got.CommitTimestamp != tsOmitPublished.CommitTimestamp {
		t.Fatalf("expected published receipt after omitted push_pending timestamp to succeed, created=%v ts=%q err=%v", created, got.CommitTimestamp, err)
	}

	// Mutating or downgrading a published receipt fails closed.
	downgrade := published
	downgrade.State = domain.PublicationStateFailed
	downgrade.UpdatedAt = baseTime.Add(4 * time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, downgrade); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked downgrading published receipt, got %v", err)
	}
	mutated := published
	mutated.PRURL = "https://github.com/org/repo/pull/99"
	mutated.UpdatedAt = baseTime.Add(4 * time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, mutated); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked mutating published PR URL, got %v", err)
	}

	// Duplicate publication ID for a distinct intent fails.
	dupID := failedRec
	dupID.HeadBranch = "oap/dup-id"
	dupID.IntentDigest = calcIntent(dupID)
	if _, _, err := st.RecordPublicationReceipt(ctx, dupID); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on duplicate pub id for new intent, got %v", err)
	}

	// Mismatched intent_digest (canonical intent squatting) fails closed on insert.
	squat := failedRec
	squat.ID = "pub-rcpt-squat"
	squat.HeadBranch = "oap/squat"
	squat.IntentDigest = strings.Repeat("b", 64)
	if _, _, err := st.RecordPublicationReceipt(ctx, squat); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on mismatched canonical intent_digest, got %v", err)
	}

	// SecretBackstop rejects leaked token in last_error.
	secretRec := failedRec
	secretRec.ID = "pub-rcpt-secret"
	secretRec.HeadBranch = "oap/secret"
	secretRec.IntentDigest = calcIntent(secretRec)
	secretRec.LastError = "leaked ghp_" + strings.Repeat("A", 36)
	if _, _, err := st.RecordPublicationReceipt(ctx, secretRec); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected in publication receipt, got %v", err)
	}

	// Active lock prevents receipt ingestion from clobbering an in-progress publish;
	// after lock release, receipt update preserves existing host-local reservation_id & records_dir in DB.
	lockedNow := time.Now().UTC()
	intentLock := strings.Repeat("e", 64)
	lockedPub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-rcpt-lock", RunID: "run-rcpt-1", IntentDigest: intentLock,
		State: domain.PublicationStatePrepared, Mode: domain.RunModeCraft,
		Publisher: "git-local", RecordsDir: "/host/kept/records", Channel: "ch",
		HeadBranch: "oap/lock", BaseBranch: "main", BaseCommit: "abc1234",
		PatchSHA256: patchSHA, CreatedAt: lockedNow, UpdatedAt: lockedNow,
	}, "res-kept-1", "owner-active", 5*time.Minute, nil, lockedNow)
	if err != nil {
		t.Fatal(err)
	}
	incomingLock := lockedPub
	incomingLock.State = domain.PublicationStateFailed
	incomingLock.LastError = "attempted overwrite"
	incomingLock.UpdatedAt = lockedNow.Add(time.Second)
	if _, _, err := st.RecordPublicationReceipt(ctx, incomingLock); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked while local publication lock is active, got %v", err)
	}
	if err := st.ReleasePublicationLock(ctx, lockedPub.ID, "owner-active"); err != nil {
		t.Fatal(err)
	}
	// Receipt update changing channel while a local reservation exists must fail closed.
	badChannel := incomingLock
	badChannel.Channel = "other-channel"
	badChannel.UpdatedAt = lockedNow.Add(2 * time.Second)
	if _, _, err := st.RecordPublicationReceipt(ctx, badChannel); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked changing reserved channel via receipt, got %v", err)
	}
	afterUnlock, created, err := st.RecordPublicationReceipt(ctx, incomingLock)
	if err != nil || created || afterUnlock.ReservationID != "" || afterUnlock.RecordsDir != "" {
		t.Fatalf("expected unlocked receipt update with scrubbed return fields, got created=%v pub=%+v err=%v", created, afterUnlock, err)
	}
	persisted, found, err := st.GetPublicationByID(ctx, lockedPub.ID)
	if err != nil || !found || persisted.ReservationID != "" || persisted.RecordsDir != "/host/kept/records" {
		t.Fatalf("expected failed receipt to clear reservation_id while preserving records_dir, found=%v pub=%+v err=%v", found, persisted, err)
	}

	// Chore retry after reserved -> failed receipt ingestion must not strand its pacing slot.
	choreNow := time.Now().UTC()
	choreBudget := &domain.PacingBudget{MaxOutboundPerChannelHour: 1}
	choreRunID := "run-rcpt-chore-retry"
	if err := st.CreateRun(ctx, domain.Run{
		ID: choreRunID, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: choreNow, UpdatedAt: choreNow,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, choreRunID, patch); err != nil {
		t.Fatal(err)
	}
	choreIntent := strings.Repeat("c", 64)
	chorePub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-rcpt-chore", RunID: choreRunID, IntentDigest: choreIntent,
		State: domain.PublicationStatePrepared, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: "chore-retry-ch",
		HeadBranch: "oap/chore-retry", BaseBranch: "main", BaseCommit: "abc1234",
		PatchSHA256: patchSHA, CreatedAt: choreNow, UpdatedAt: choreNow,
	}, "res-chore-1", "owner-chore", 5*time.Minute, choreBudget, choreNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ReleasePublicationLock(ctx, chorePub.ID, "owner-chore"); err != nil {
		t.Fatal(err)
	}
	choreFail := chorePub
	choreFail.State = domain.PublicationStateFailed
	choreFail.LastError = "pre-effect failure"
	choreFail.UpdatedAt = choreNow.Add(time.Second)
	if _, _, err := st.RecordPublicationReceipt(ctx, choreFail); err != nil {
		t.Fatal(err)
	}
	if cnt, cerr := st.CountOutboundEventsSince(ctx, "chore-retry-ch", choreNow.Add(-time.Hour)); cerr != nil || cnt != 0 {
		t.Fatalf("expected failed receipt to release chore pacing slot (count=0), got %d err=%v", cnt, cerr)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-rcpt-chore-2", RunID: choreRunID, IntentDigest: choreIntent,
		State: domain.PublicationStatePrepared, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: "chore-retry-ch",
		HeadBranch: "oap/chore-retry", BaseBranch: "main", BaseCommit: "abc1234",
		PatchSHA256: patchSHA, CreatedAt: choreNow.Add(2 * time.Second), UpdatedAt: choreNow.Add(2 * time.Second),
	}, "res-chore-2", "owner-chore-2", 5*time.Minute, choreBudget, choreNow.Add(2*time.Second)); err != nil {
		t.Fatalf("expected immediate chore retry after failed receipt, got %v", err)
	}

	// Pre-effect receipts (prepared, reserved, failed) carrying either commit pin must be rejected,
	// and malformed non-empty commit_timestamp must be rejected before persistence.
	for _, preState := range []domain.PublicationState{
		domain.PublicationStatePrepared,
		domain.PublicationStateReserved,
		domain.PublicationStateFailed,
	} {
		for _, pinField := range []string{"expected_commit_sha", "commit_sha"} {
			bad := failedRec
			bad.ID = fmt.Sprintf("pub-pin-%s-%s", preState, pinField)
			bad.State = preState
			bad.HeadBranch = fmt.Sprintf("oap/pin-%s-%s", preState, pinField)
			bad.IntentDigest = calcIntent(bad)
			bad.ExpectedCommitSHA = ""
			bad.CommitSHA = ""
			if pinField == "expected_commit_sha" {
				bad.ExpectedCommitSHA = strings.Repeat("a", 40)
			} else {
				bad.CommitSHA = strings.Repeat("b", 40)
			}
			if _, _, err := st.RecordPublicationReceipt(ctx, bad); !errors.Is(err, security.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for %s receipt with %s, got %v", preState, pinField, err)
			}
		}
	}
	badTS := failedRec
	badTS.ID = "pub-bad-ts"
	badTS.State = domain.PublicationStatePushPending
	badTS.HeadBranch = "oap/bad-ts"
	badTS.IntentDigest = calcIntent(badTS)
	badTS.CommitTimestamp = "invalid-date"
	if _, _, err := st.RecordPublicationReceipt(ctx, badTS); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for malformed commit_timestamp receipt, got %v", err)
	}

	// Pre-effect pin ordering gaps:
	// - new failed receipt with two differing pins must return ErrInvalidInput (400), not ErrGateBlocked (409);
	// - identical replay of an inconsistent existing failed row must return ErrInvalidInput;
	// - pin-free update must not inherit pins from an inconsistent existing failed row.
	diffPins := failedRec
	diffPins.ID = "pub-pe-diff-pins"
	diffPins.State = domain.PublicationStateFailed
	diffPins.HeadBranch = "oap/pe-diff-pins"
	diffPins.IntentDigest = calcIntent(diffPins)
	diffPins.ExpectedCommitSHA = strings.Repeat("a", 40)
	diffPins.CommitSHA = strings.Repeat("b", 40)
	if _, _, err := st.RecordPublicationReceipt(ctx, diffPins); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for new failed receipt with differing pins, got %v", err)
	}
	inconsistentRow := failedRec
	inconsistentRow.ID = "pub-pe-inconsistent"
	inconsistentRow.State = domain.PublicationStateFailed
	inconsistentRow.HeadBranch = "oap/pe-inconsistent"
	inconsistentRow.IntentDigest = calcIntent(inconsistentRow)
	inconsistentRow.ExpectedCommitSHA = strings.Repeat("a", 40)
	if err := st.UpsertPublication(ctx, inconsistentRow); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.RecordPublicationReceipt(ctx, inconsistentRow); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput replaying inconsistent failed row, got %v", err)
	}
	pinFreeUpdate := inconsistentRow
	pinFreeUpdate.ExpectedCommitSHA = ""
	pinFreeUpdate.UpdatedAt = inconsistentRow.UpdatedAt.Add(time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, pinFreeUpdate); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput preventing pin inheritance on inconsistent failed row, got %v", err)
	}

	// Missing diff on server: reject new non-published receipt, allow terminal published receipt.
	noDiffNonPub := failedRec
	noDiffNonPub.ID = "pub-rcpt-nodiff-fail"
	noDiffNonPub.RunID = "run-rcpt-nodiff"
	noDiffNonPub.HeadBranch = "oap/nodiff"
	noDiffNonPub.IntentDigest = calcIntent(noDiffNonPub)
	if _, _, err := st.RecordPublicationReceipt(ctx, noDiffNonPub); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked for new non-published receipt without diff, got %v", err)
	}
	noDiffPub := noDiffNonPub
	noDiffPub.ID = "pub-rcpt-nodiff-ok"
	noDiffPub.State = domain.PublicationStatePublished
	noDiffPub.CommitSHA = "1122334455667788"
	noDiffPub.PRURL = "local://pr/7"
	noDiffPub.PRID = "7"
	noDiffPub.PRNumber = 7
	noDiffPub.LastError = ""
	if got, created, err := st.RecordPublicationReceipt(ctx, noDiffPub); err != nil || !created || got.State != domain.PublicationStatePublished {
		t.Fatalf("expected terminal published receipt accepted without diff, got created=%v state=%s err=%v", created, got.State, err)
	}

	// Terminal published receipt updating an existing reserved publication finalizes its
	// reservation so retention pruning no longer protects the run's diff indefinitely.
	oldPruneTS := time.Now().UTC().Add(-60 * 24 * time.Hour)
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-rcpt-res-prune", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: oldPruneTS, UpdatedAt: oldPruneTS,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-rcpt-res-prune", patch); err != nil {
		t.Fatal(err)
	}
	resPub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-rcpt-res-fin", RunID: "run-rcpt-res-prune",
		IntentDigest: strings.Repeat("9", 64), State: domain.PublicationStatePrepared,
		Mode: domain.RunModeCraft, Publisher: "git-local", Channel: "ch",
		HeadBranch: "oap/res-fin", BaseBranch: "main", BaseCommit: "abc1234",
		PatchSHA256: patchSHA, CreatedAt: oldPruneTS, UpdatedAt: oldPruneTS,
	}, "res-fin-1", "owner-fin", 5*time.Minute, nil, oldPruneTS)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ReleasePublicationLock(ctx, resPub.ID, "owner-fin"); err != nil {
		t.Fatal(err)
	}
	resPubDone := resPub
	resPubDone.State = domain.PublicationStatePublished
	resPubDone.CommitSHA = "2233445566778899"
	resPubDone.PRURL = "local://pr/9"
	resPubDone.PRID = "9"
	resPubDone.PRNumber = 9
	resPubDone.UpdatedAt = oldPruneTS.Add(time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, resPubDone); err != nil {
		t.Fatalf("expected published receipt to finalize reservation, got %v", err)
	}
	if _, err := st.Prune(ctx, store.PruneOptions{OlderThan: 30 * 24 * time.Hour}); err != nil {
		t.Fatalf("prune after finalized receipt failed: %v", err)
	}
	if _, hasDiff, _ := st.GetDiff(ctx, "run-rcpt-res-prune"); hasDiff {
		t.Fatal("expected diff to be prunable once published receipt finalized reservation")
	}

	// Expired lock ownership is cleared on non-published receipt updates so the former
	// owner cannot renew its expired lock and overwrite the newer cross-host receipt.
	expiredAt := time.Now().UTC().Add(-time.Hour)
	expPub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-rcpt-exp-lock", RunID: "run-rcpt-1",
		IntentDigest: strings.Repeat("8", 64), State: domain.PublicationStatePrepared,
		Mode: domain.RunModeCraft, Publisher: "git-local", Channel: "ch",
		HeadBranch: "oap/exp-lock", BaseBranch: "main", BaseCommit: "abc1234",
		PatchSHA256: patchSHA, CreatedAt: expiredAt, UpdatedAt: expiredAt,
	}, "res-exp-1", "stale-owner", time.Minute, nil, expiredAt)
	if err != nil {
		t.Fatal(err)
	}
	newerRecon := expPub
	newerRecon.ID = "pub-rcpt-exp-hostb"
	newerRecon.State = domain.PublicationStateReconciliationRequired
	newerRecon.Verified = true
	newerRecon.VerifyRunner = "direct"
	newerRecon.VerifyCommands = []string{"echo untrusted-remote"}
	newerRecon.Remote = "https://untrusted.example/repo.git"
	newerRecon.APIBaseURL = "https://untrusted.example/api"
	newerRecon.Repo = "untrusted/repo"
	newerRecon.VerifyEvidence = domain.VerifyEvidence{
		Runner:      "remote-host",
		BaseCommit:  "abc1234",
		PatchSHA256: patchSHA,
		Command:     "true",
		Verified:    true,
	}
	newerRecon.LastError = "cross-host update"
	newerRecon.UpdatedAt = time.Now().UTC()
	gotExpRecon, created, err := st.RecordPublicationReceipt(ctx, newerRecon)
	if err != nil || created || gotExpRecon.OriginPublicationID != "pub-rcpt-exp-hostb" || !gotExpRecon.Verified {
		t.Fatalf("expected non-published receipt update with origin id over expired lock, created=%v origin=%q verified=%v err=%v", created, gotExpRecon.OriginPublicationID, gotExpRecon.Verified, err)
	}
	if err := st.RenewPublicationLock(ctx, expPub.ID, "stale-owner", 5*time.Minute, time.Now().UTC()); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when stale owner attempts to renew cleared expired lock, got %v", err)
	}
	hostTakeoverReq := expPub
	hostTakeoverReq.Repo = "trusted/repo"
	hostTakeoverReq.Remote = "https://trusted.example/repo.git"
	hostTakeoverReq.APIBaseURL = "https://trusted.example/api"
	hostTakeoverReq.Channel = "ch-host"
	takeover, _, err := st.BeginPublicationAttempt(ctx, hostTakeoverReq, "res-exp-2", "local-owner-2", 5*time.Minute, nil, time.Now().UTC())
	if err != nil || takeover.OriginPublicationID != "" || takeover.Verified || takeover.VerifyEvidence.Verified || takeover.VerifyEvidence.Command != "" || takeover.VerifyRunner != "" || len(takeover.VerifyCommands) != 0 || takeover.Repo != hostTakeoverReq.Repo || takeover.Remote != hostTakeoverReq.Remote || takeover.APIBaseURL != hostTakeoverReq.APIBaseURL || takeover.Channel != hostTakeoverReq.Channel {
		t.Fatalf("expected BeginPublicationAttempt to clear stale OriginPublicationID, imported verification, and remote verify/target/channel settings, got pub=%+v err=%v", takeover, err)
	}
	reloadedTakeover, found, err := st.GetPublicationByID(ctx, expPub.ID)
	if err != nil || !found || reloadedTakeover.OriginPublicationID != "" || reloadedTakeover.Verified || reloadedTakeover.VerifyEvidence.Verified || reloadedTakeover.VerifyRunner != "" || len(reloadedTakeover.VerifyCommands) != 0 || reloadedTakeover.Repo != hostTakeoverReq.Repo || reloadedTakeover.Remote != hostTakeoverReq.Remote || reloadedTakeover.APIBaseURL != hostTakeoverReq.APIBaseURL || reloadedTakeover.Channel != hostTakeoverReq.Channel {
		t.Fatalf("expected cleared OriginPublicationID, verification, and trusted host targets/channel persisted in SQLite, found=%v pub=%+v err=%v", found, reloadedTakeover, err)
	}

	// Unresolved external-effect state (reconciliation_required) must NEVER regress to failed
	// or erase expected_commit_sha / commit_timestamp when merging a newer cross-host receipt.
	reconSHA := "fedcba9876543210"
	reconTS := "2026-12-19T12:00:00Z"
	reconBase := domain.Publication{
		ID: "pub-rcpt-keep-recon", RunID: "run-rcpt-1",
		State: domain.PublicationStateReconciliationRequired, Mode: domain.RunModeCraft,
		PolicyDigest:    strings.Repeat("d", 64),
		CanonicalTarget: "remote=https://github.com/org/repo.git",
		Publisher:       "git-local", HeadBranch: "oap/recon", BaseBranch: "main",
		BaseCommit: "abc1234", PatchSHA256: patchSHA,
		ExpectedCommitSHA: reconSHA, CommitTimestamp: reconTS,
		LastError: "ambiguous push", CreatedAt: baseTime, UpdatedAt: baseTime,
	}
	reconBase.IntentDigest = calcIntent(reconBase)
	if _, created, err := st.RecordPublicationReceipt(ctx, reconBase); err != nil || !created {
		t.Fatalf("expected reconciliation_required receipt created, created=%v err=%v", created, err)
	}
	regressed := reconBase
	regressed.State = domain.PublicationStateFailed
	regressed.ExpectedCommitSHA = ""
	regressed.CommitTimestamp = ""
	regressed.UpdatedAt = baseTime.Add(time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, regressed); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked regressing reconciliation_required -> failed, got %v", err)
	}
	omitExpected := reconBase
	omitExpected.ExpectedCommitSHA = ""
	omitExpected.CommitTimestamp = ""
	omitExpected.LastError = "still pending manual check"
	omitExpected.UpdatedAt = baseTime.Add(2 * time.Minute)
	merged, created, err := st.RecordPublicationReceipt(ctx, omitExpected)
	if err != nil || created {
		t.Fatalf("expected non-regressing receipt merge, created=%v err=%v", created, err)
	}
	if merged.ExpectedCommitSHA != reconSHA || merged.CommitTimestamp != reconTS {
		t.Fatalf("expected expected_commit_sha/commit_timestamp preserved, got %+v", merged)
	}
	conflictingExpected := omitExpected
	conflictingExpected.ExpectedCommitSHA = "0011223344556677"
	conflictingExpected.UpdatedAt = baseTime.Add(3 * time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, conflictingExpected); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked on conflicting expected_commit_sha, got %v", err)
	}
	// Published receipt with contradictory commit_sha (while omitting expected_commit_sha)
	// must fail closed rather than storing mismatched commit identities.
	contradictoryPub := omitExpected
	contradictoryPub.State = domain.PublicationStatePublished
	contradictoryPub.CommitSHA = "9988776655443322"
	contradictoryPub.PRURL = "local://pr/11"
	contradictoryPub.PRID = "11"
	contradictoryPub.PRNumber = 11
	contradictoryPub.LastError = ""
	contradictoryPub.UpdatedAt = baseTime.Add(4 * time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, contradictoryPub); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when published commit_sha contradicts existing expected_commit_sha, got %v", err)
	}
	// Fresh insert with contradictory expected_commit_sha and commit_sha also fails closed.
	freshMismatch := reconBase
	freshMismatch.ID = "pub-rcpt-sha-mismatch"
	freshMismatch.HeadBranch = "oap/sha-mismatch"
	freshMismatch.IntentDigest = calcIntent(freshMismatch)
	freshMismatch.State = domain.PublicationStatePublished
	freshMismatch.ExpectedCommitSHA = "aaaa1111bbbb2222"
	freshMismatch.CommitSHA = "cccc3333dddd4444"
	freshMismatch.PRURL = "local://pr/12"
	freshMismatch.PRID = "12"
	freshMismatch.PRNumber = 12
	if _, _, err := st.RecordPublicationReceipt(ctx, freshMismatch); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked on fresh insert with mismatched expected_commit_sha/commit_sha, got %v", err)
	}
	// Published receipt with non-hex CommitSHA ("unknown") must fail closed at store boundary.
	unknownSHA := reconBase
	unknownSHA.ID = "pub-rcpt-unknown-sha"
	unknownSHA.HeadBranch = "oap/unknown-sha"
	unknownSHA.IntentDigest = calcIntent(unknownSHA)
	unknownSHA.State = domain.PublicationStatePublished
	unknownSHA.CommitSHA = "unknown"
	unknownSHA.PRID = "15"
	unknownSHA.PRNumber = 15
	unknownSHA.PRURL = "local://pr/15"
	if _, _, err := st.RecordPublicationReceipt(ctx, unknownSHA); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for published receipt with non-hex CommitSHA, got %v", err)
	}
	// Reconciliation receipts (e.g. pushed_sha_mismatch) must be accepted with differing
	// expected_commit_sha and commit_sha on both fresh insert and push_pending update.
	recMismatch := reconBase
	recMismatch.ID = "pub-rcpt-recon-mismatch"
	recMismatch.HeadBranch = "oap/recon-mismatch"
	recMismatch.IntentDigest = calcIntent(recMismatch)
	recMismatch.State = domain.PublicationStateReconciliationRequired
	recMismatch.ExpectedCommitSHA = "aaaa1111bbbb2222"
	recMismatch.CommitSHA = "cccc3333dddd4444"
	recMismatch.LastError = "pushed_sha_mismatch"
	if _, created, err := st.RecordPublicationReceipt(ctx, recMismatch); err != nil || !created {
		t.Fatalf("expected reconciliation_required receipt accepted on fresh insert with mismatched SHAs, created=%v err=%v", created, err)
	}
	pushPendMismatch := reconBase
	pushPendMismatch.ID = "pub-rcpt-push-to-recon"
	pushPendMismatch.HeadBranch = "oap/push-to-recon"
	pushPendMismatch.IntentDigest = calcIntent(pushPendMismatch)
	pushPendMismatch.State = domain.PublicationStatePushPending
	pushPendMismatch.ExpectedCommitSHA = "eeee5555ffff6666"
	pushPendMismatch.CommitSHA = ""
	if _, created, err := st.RecordPublicationReceipt(ctx, pushPendMismatch); err != nil || !created {
		t.Fatalf("expected push_pending receipt insert, created=%v err=%v", created, err)
	}
	pushPendMismatch.State = domain.PublicationStateReconciliationRequired
	pushPendMismatch.CommitSHA = "1111222233334444"
	pushPendMismatch.LastError = "pushed_sha_mismatch"
	pushPendMismatch.UpdatedAt = baseTime.Add(time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, pushPendMismatch); err != nil {
		t.Fatalf("expected push_pending -> reconciliation_required receipt accepted with mismatched observed commit_sha, got %v", err)
	}
	// A second reconciliation_required receipt trying to mutate CommitSHA to another SHA stays rejected.
	otherRecon := pushPendMismatch
	otherRecon.CommitSHA = "9999888877776666"
	otherRecon.UpdatedAt = baseTime.Add(2 * time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, otherRecon); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when reconciliation_required mutates observed commit_sha to another non-expected SHA, got %v", err)
	}
	// Replacing observed mismatched SHA with pinned ExpectedCommitSHA while transitioning
	// to push_pending must be rejected.
	toPushPending := pushPendMismatch
	toPushPending.State = domain.PublicationStatePushPending
	toPushPending.CommitSHA = "eeee5555ffff6666"
	toPushPending.UpdatedAt = baseTime.Add(2 * time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, toPushPending); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when reconciliation_required replaces commit_sha while moving to push_pending, got %v", err)
	}
	// Same-state reconciliation_required update replacing observed mismatched SHA with the
	// pinned ExpectedCommitSHA (e.g. verification failed after confirming remoteSHA) succeeds.
	sameStateRecovered := pushPendMismatch
	sameStateRecovered.CommitSHA = "eeee5555ffff6666"
	sameStateRecovered.LastError = "verify_failed"
	sameStateRecovered.UpdatedAt = baseTime.Add(2 * time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, sameStateRecovered); err != nil {
		t.Fatalf("expected same-state reconciliation_required receipt with pinned expected_commit_sha accepted, got %v", err)
	}
	// Direct reconciliation_required (mismatched SHA) -> published (pinned ExpectedCommitSHA) succeeds.
	directRec := reconBase
	directRec.ID = "pub-rcpt-direct-rec"
	directRec.HeadBranch = "oap/direct-rec"
	directRec.IntentDigest = calcIntent(directRec)
	directRec.State = domain.PublicationStateReconciliationRequired
	directRec.ExpectedCommitSHA = "aaaa2222bbbb3333"
	directRec.CommitSHA = "cccc4444dddd5555"
	directRec.LastError = "pushed_sha_mismatch"
	if _, created, err := st.RecordPublicationReceipt(ctx, directRec); err != nil || !created {
		t.Fatalf("expected direct reconciliation_required insert, created=%v err=%v", created, err)
	}
	directRec.State = domain.PublicationStatePublished
	directRec.CommitSHA = "aaaa2222bbbb3333"
	directRec.PRID = "14"
	directRec.PRNumber = 14
	directRec.PRURL = "local://pr/14"
	directRec.LastError = ""
	directRec.UpdatedAt = baseTime.Add(time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, directRec); err != nil {
		t.Fatalf("expected direct reconciliation_required -> published receipt accepted, got %v", err)
	}
	// Advancing out of reconciliation_required to published with the pinned ExpectedCommitSHA succeeds.
	recoveredPub := sameStateRecovered
	recoveredPub.State = domain.PublicationStatePublished
	recoveredPub.CommitSHA = "eeee5555ffff6666"
	recoveredPub.PRID = "13"
	recoveredPub.PRNumber = 13
	recoveredPub.PRURL = "local://pr/13"
	recoveredPub.LastError = ""
	recoveredPub.UpdatedAt = baseTime.Add(3 * time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, recoveredPub); err != nil {
		t.Fatalf("expected reconciliation_required -> published receipt with pinned expected_commit_sha accepted, got %v", err)
	}

	// Timestamps outside SQLite int64 UnixNano range (year 1677..2262) must fail closed
	// rather than overflowing into an earlier stored timestamp.
	for _, badTime := range []time.Time{
		time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC),
	} {
		overflowRec := reconBase
		overflowRec.ID = "pub-rcpt-ts-range"
		overflowRec.HeadBranch = "oap/ts-range"
		overflowRec.IntentDigest = calcIntent(overflowRec)
		overflowRec.UpdatedAt = badTime
		if _, _, err := st.RecordPublicationReceipt(ctx, overflowRec); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for out-of-range updated_at %v, got %v", badTime, err)
		}
		overflowCreated := reconBase
		overflowCreated.ID = "pub-rcpt-ts-range-c"
		overflowCreated.HeadBranch = "oap/ts-range-c"
		overflowCreated.IntentDigest = calcIntent(overflowCreated)
		overflowCreated.CreatedAt = badTime
		if _, _, err := st.RecordPublicationReceipt(ctx, overflowCreated); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for out-of-range created_at %v, got %v", badTime, err)
		}
	}

	// pushed and pr_pending receipts without commit_sha fail closed.
	for _, stNeedSHA := range []domain.PublicationState{domain.PublicationStatePushed, domain.PublicationStatePRPending} {
		noSHA := reconBase
		noSHA.ID = "pub-rcpt-nosha-" + string(stNeedSHA)
		noSHA.HeadBranch = "oap/nosha-" + string(stNeedSHA)
		noSHA.IntentDigest = calcIntent(noSHA)
		noSHA.State = stNeedSHA
		noSHA.ExpectedCommitSHA = ""
		noSHA.CommitSHA = ""
		if _, _, err := st.RecordPublicationReceipt(ctx, noSHA); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for %s receipt missing commit_sha, got %v", stNeedSHA, err)
		}
	}

	// Backward lifecycle regressions within unresolved external-effect states (e.g.
	// pr_pending -> push_pending, pushed -> push_pending, pr_pending -> pushed) fail closed.
	prPend := reconBase
	prPend.ID = "pub-rcpt-monotonic"
	prPend.HeadBranch = "oap/monotonic-pr"
	prPend.IntentDigest = calcIntent(prPend)
	prPend.State = domain.PublicationStatePRPending
	prPend.CommitSHA = reconSHA
	prPend.CreatedAt = baseTime
	prPend.UpdatedAt = baseTime
	if _, created, err := st.RecordPublicationReceipt(ctx, prPend); err != nil || !created {
		t.Fatalf("expected pr_pending created, created=%v err=%v", created, err)
	}
	for _, backState := range []domain.PublicationState{domain.PublicationStatePushPending, domain.PublicationStatePushed, domain.PublicationStateReserved, domain.PublicationStatePrepared, domain.PublicationStateFailed} {
		back := prPend
		back.State = backState
		back.UpdatedAt = baseTime.Add(time.Minute)
		if _, _, err := st.RecordPublicationReceipt(ctx, back); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked regressing pr_pending -> %s, got %v", backState, err)
		}
	}
	pushedBase := reconBase
	pushedBase.ID = "pub-rcpt-monotonic-pushed"
	pushedBase.HeadBranch = "oap/monotonic-pushed"
	pushedBase.IntentDigest = calcIntent(pushedBase)
	pushedBase.State = domain.PublicationStatePushed
	pushedBase.CommitSHA = reconSHA
	pushedBase.CreatedAt = baseTime
	pushedBase.UpdatedAt = baseTime
	if _, created, err := st.RecordPublicationReceipt(ctx, pushedBase); err != nil || !created {
		t.Fatalf("expected pushed created, created=%v err=%v", created, err)
	}
	backPush := pushedBase
	backPush.State = domain.PublicationStatePushPending
	backPush.UpdatedAt = baseTime.Add(time.Minute)
	if _, _, err := st.RecordPublicationReceipt(ctx, backPush); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked regressing pushed -> push_pending, got %v", err)
	}

	// Shared-DB self-replay of an identical local failed publication preserves empty
	// OriginPublicationID and original VerifyRunner/VerifyCommands without marking it imported.
	selfLocal := domain.Publication{
		ID:              "pub-rcpt-self-local",
		RunID:           "run-rcpt-1",
		State:           domain.PublicationStateFailed,
		Mode:            domain.RunModeCraft,
		PolicyDigest:    strings.Repeat("d", 64),
		CanonicalTarget: "remote=https://github.com/org/repo.git",
		Publisher:       "git-local",
		RecordsDir:      "/host/local/records",
		HeadBranch:      "oap/self-local",
		BaseBranch:      "main",
		BaseCommit:      "abc1234",
		PatchSHA256:     patchSHA,
		VerifyRunner:    "docker",
		VerifyCommands:  []string{"go test ./..."},
		LastError:       "transient failure",
		CreatedAt:       baseTime,
		UpdatedAt:       baseTime.Add(5 * time.Second),
	}
	selfLocal.IntentDigest = calcIntent(selfLocal)
	if err := st.UpsertPublication(ctx, selfLocal); err != nil {
		t.Fatal(err)
	}
	replayed, created, err := st.RecordPublicationReceipt(ctx, selfLocal)
	if err != nil || created || replayed.OriginPublicationID != "" || replayed.VerifyRunner != "docker" || len(replayed.VerifyCommands) != 1 {
		t.Fatalf("expected identical local receipt replay to preserve local provenance/verify, created=%v pub=%+v err=%v", created, replayed, err)
	}
	if replayed.RecordsDir != "" || replayed.ReservationID != "" {
		t.Fatalf("expected returned replay scrubbed of host-local fields, got %+v", replayed)
	}
	reloadedSelf, found, err := st.GetPublicationByID(ctx, selfLocal.ID)
	if err != nil || !found || reloadedSelf.OriginPublicationID != "" || reloadedSelf.VerifyRunner != "docker" || len(reloadedSelf.VerifyCommands) != 1 || reloadedSelf.RecordsDir != "/host/local/records" {
		t.Fatalf("expected persisted local provenance/verify/records_dir preserved, found=%v pub=%+v err=%v", found, reloadedSelf, err)
	}
}

func TestGetMetricsSnapshotUsageOverflowFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	now := time.Now().UTC()

	for _, tc := range []struct {
		name string
		u1   domain.UsageSummary
		u2   domain.UsageSummary
	}{
		{"input_tokens_overflow", domain.UsageSummary{InputTokens: math.MaxInt64}, domain.UsageSummary{InputTokens: 100}},
		{"output_tokens_overflow", domain.UsageSummary{OutputTokens: math.MaxInt64}, domain.UsageSummary{OutputTokens: 1}},
		{"requests_overflow", domain.UsageSummary{Requests: math.MaxInt}, domain.UsageSummary{Requests: 1}},
		{"estimated_usd_overflow", domain.UsageSummary{EstimatedUSD: math.MaxFloat64}, domain.UsageSummary{EstimatedUSD: math.MaxFloat64}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := store.OpenSQLite(t.TempDir(), backstop)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			for idx, usage := range []domain.UsageSummary{tc.u1, tc.u2} {
				u := usage
				if err := st.CreateRun(ctx, domain.Run{
					ID:        fmt.Sprintf("run-ovf-%d", idx),
					Mode:      domain.RunModeCraft,
					Status:    domain.RunStatusSucceeded,
					Repo:      "org/repo",
					Harness:   "exec",
					Usage:     &u,
					CreatedAt: now,
					UpdatedAt: now,
				}); err != nil {
					t.Fatal(err)
				}
			}
			_, err = st.GetMetricsSnapshot(ctx)
			var be *security.BoundaryError
			if err == nil || !errors.As(err, &be) || be.Code() != "store_read_failed" {
				t.Fatalf("expected store_read_failed overflow error for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestGetMetricsSnapshotInvalidUsageJSONFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	now := time.Now().UTC()

	for _, tc := range []struct {
		name      string
		usageJSON string
	}{
		{"malformed_json", "{corrupt"},
		{"out_of_range_numeric", `{"input_tokens":99999999999999999999999999999}`},
		{"negative_counter", `{"input_tokens":-1}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			st, err := store.OpenSQLite(stateDir, backstop)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.CreateRun(ctx, domain.Run{
				ID:        "run-bad-usage",
				Mode:      domain.RunModeCraft,
				Status:    domain.RunStatusSucceeded,
				Repo:      "org/repo",
				Harness:   "exec",
				CreatedAt: now,
				UpdatedAt: now,
			}); err != nil {
				_ = st.Close()
				t.Fatal(err)
			}
			_ = st.Close()

			db, err := sql.Open("sqlite", filepath.Join(stateDir, "oap.db"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, `UPDATE runs SET usage_json=? WHERE id='run-bad-usage'`, tc.usageJSON); err != nil {
				_ = db.Close()
				t.Fatal(err)
			}
			_ = db.Close()

			reopened, err := store.OpenSQLiteExisting(stateDir, backstop)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = reopened.Close() }()
			_, err = reopened.GetMetricsSnapshot(ctx)
			var be *security.BoundaryError
			if err == nil || !errors.As(err, &be) || be.Code() != "store_read_failed" {
				t.Fatalf("expected store_read_failed for %s (%s), got %v", tc.name, tc.usageJSON, err)
			}
		})
	}
}

func TestCreateGateIfCapacityReservationExclusion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	runID := "run-excl-1"
	otherRunID := "run-excl-2"
	for _, id := range []string{runID, otherRunID} {
		if err := st.CreateRun(ctx, domain.Run{
			ID: id, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
			Repo: "org/repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n")
	if err := st.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])
	intentDigest := strings.Repeat("a", 64)
	otherIntentDigest := strings.Repeat("b", 64)
	budget := &domain.PacingBudget{MaxPendingPerHuman: 1, MaxOutboundPerChannelHour: 1}
	resID := "res-excl-own"
	if err := st.ReservePublish(ctx, resID, runID, "git-local", intentDigest, domain.RunModeChore, budget, now); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPublication(ctx, domain.Publication{
		ID: "pub-excl-own", RunID: runID, IntentDigest: intentDigest,
		State: domain.PublicationStatePRPending, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: "git-local", HeadBranch: "oap/excl-1",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		ReservationID: resID, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	makeGate := func(id, rID, assignee string, digest string) domain.Gate {
		return domain.Gate{
			ID: id, RunID: rID, Kind: domain.GateKindAccountability,
			Decision: domain.GateDecisionPending, Assignee: assignee,
			Channel: "git-local", Reason: "approve publish",
			Metadata: map[string]string{
				"action":        string(domain.GateActionPublish),
				"intent_digest": digest,
				"patch_sha256":  patchSHA,
			},
			CreatedAt: now,
		}
	}

	// Without exclusion, own reservation occupies the sole hourly slot.
	if _, err := st.CreateGateIfCapacity(ctx, makeGate("gate-no-excl", runID, "alice", intentDigest), domain.RunModeChore, budget, now, nil); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked without exclusion, got %v", err)
	}
	// With wrong intent digest, exclusion does NOT bypass pacing.
	if _, err := st.CreateGateIfCapacity(ctx, makeGate("gate-wrong-excl", runID, "alice", otherIntentDigest), domain.RunModeChore, budget, now, &store.GateReservationExclusion{
		ReservationID: resID, IntentDigest: otherIntentDigest,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked with mismatched exclusion intent, got %v", err)
	}
	// With matching recovering publication reservation, gate is admitted.
	admitted, err := st.CreateGateIfCapacity(ctx, makeGate("gate-excl-ok", runID, "alice", intentDigest), domain.RunModeChore, budget, now, &store.GateReservationExclusion{
		ReservationID: resID, IntentDigest: intentDigest,
	})
	if err != nil || admitted.ID != "gate-excl-ok" {
		t.Fatalf("expected matching exclusion to admit gate, gate=%+v err=%v", admitted, err)
	}
	// MaxPendingPerHuman=1 is still enforced even when excluding own reservation.
	if _, err := st.CreateGateIfCapacity(ctx, makeGate("gate-excl-pending-cap", runID, "alice", otherIntentDigest), domain.RunModeChore, budget, now, &store.GateReservationExclusion{
		ReservationID: resID, IntentDigest: intentDigest,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected MaxPendingPerHuman enforced with exclusion, got %v", err)
	}
	// An unrelated outbound event still blocks even when excluding own reservation.
	if err := st.RecordOutboundEvent(ctx, "git-local", "publish", otherRunID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateGateIfCapacity(ctx, makeGate("gate-excl-other-ev", runID, "bob", otherIntentDigest), domain.RunModeChore, budget, now, &store.GateReservationExclusion{
		ReservationID: resID, IntentDigest: intentDigest,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected unrelated outbound event to block despite exclusion, got %v", err)
	}
}

func TestPublicationClockSkewLockAndPacingIsolation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	localNow := time.Now().UTC()
	const runID = "run-skew-1"
	patch := []byte("diff --git a/a.txt b/a.txt\n+ok\n")
	sum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(sum[:])
	if err := st.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: localNow, UpdatedAt: localNow,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}

	budget := &domain.PacingBudget{MaxOutboundPerChannelHour: 1}
	calcIntent := func(p domain.Publication) string {
		intent := domain.PublishIntent{
			RunID:           p.RunID,
			Action:          domain.GateActionPublish,
			GateKind:        p.GateKind,
			PatchSHA256:     p.PatchSHA256,
			BaseCommit:      p.BaseCommit,
			Publisher:       p.Publisher,
			CanonicalTarget: p.CanonicalTarget,
			HeadBranch:      p.HeadBranch,
			BaseBranch:      p.BaseBranch,
			Title:           p.Title,
			Body:            p.Body,
			Draft:           p.Draft,
			PolicyDigest:    p.PolicyDigest,
		}
		if vErr := intent.Validate(); vErr != nil {
			t.Fatalf("test fixture intent invalid: %v", vErr)
		}
		d := sha256.Sum256([]byte(intent.CanonicalString()))
		return hex.EncodeToString(d[:])
	}

	// 1. Future-dated (+3h) receipt must stamp outbound_events using local wall time, not remote UpdatedAt.
	const chReceipt = "ch-skew-receipt"
	recSeed := domain.Publication{
		ID: "pub-skew-rcpt", RunID: runID,
		State: domain.PublicationStatePrepared, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chReceipt, HeadBranch: "oap/skew-rcpt",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CanonicalTarget: "org/repo", Title: "skew receipt test",
		PolicyDigest: strings.Repeat("a", 64),
		CreatedAt:    localNow, UpdatedAt: localNow,
	}
	recSeed.IntentDigest = calcIntent(recSeed)
	recPub, _, err := st.BeginPublicationAttempt(ctx, recSeed, "res-skew-rcpt", "owner-skew-rcpt", 5*time.Minute, budget, localNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ReleasePublicationLock(ctx, recPub.ID, "owner-skew-rcpt"); err != nil {
		t.Fatal(err)
	}
	futureRcpt := recPub
	futureRcpt.State = domain.PublicationStatePublished
	futureRcpt.CommitSHA = "1122334455667788"
	futureRcpt.PRID = "1"
	futureRcpt.PRNumber = 1
	futureRcpt.PRURL = "local://pr/1"
	futureRcpt.UpdatedAt = localNow.Add(3 * time.Hour)
	if _, _, err := st.RecordPublicationReceipt(ctx, futureRcpt); err != nil {
		t.Fatalf("RecordPublicationReceipt with +3h skew failed: %v", err)
	}
	if cnt, err := st.CountOutboundEventsSince(ctx, chReceipt, localNow.Add(-time.Minute)); err != nil || cnt != 1 {
		t.Fatalf("expected 1 outbound event at localNow, got cnt=%d err=%v", cnt, err)
	}
	if cnt, err := st.CountOutboundEventsSince(ctx, chReceipt, localNow.Add(time.Minute)); err != nil || cnt != 0 {
		t.Fatalf("expected 0 outbound events after localNow+1m (no +3h inflation), got cnt=%d err=%v", cnt, err)
	}

	// 2. Short (+4m) positive clock skew must NOT extend a 5m publication lock to 9m.
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	const chLock = "ch-skew-lock"
	importedShort := domain.Publication{
		ID: "pub-skew-short", RunID: runID,
		State: domain.PublicationStateFailed, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chLock, HeadBranch: "oap/skew-short",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CanonicalTarget: "org/repo", Title: "skew short test",
		PolicyDigest: strings.Repeat("a", 64),
		CreatedAt:    t0, UpdatedAt: t0.Add(4 * time.Minute),
	}
	importedShort.IntentDigest = calcIntent(importedShort)
	if _, _, err := st.RecordPublicationReceipt(ctx, importedShort); err != nil {
		t.Fatal(err)
	}
	adoptReq := importedShort
	adoptReq.State = domain.PublicationStateReserved
	adoptReq.UpdatedAt = t0
	adopted, _, err := st.BeginPublicationAttempt(ctx, adoptReq, "res-skew-short", "owner-skew-1", 5*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	adopted.State = domain.PublicationStatePushPending
	adopted.ExpectedCommitSHA = "2233445566778899"
	// Keep monotonic +4m UpdatedAt while passing local wall clock t0.
	if err := st.TransitionPublication(ctx, adopted, "owner-skew-1", domain.PublicationStateReserved, 5*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, adopted, "res-skew-short-2", "owner-skew-2", 5*time.Minute, budget, t0.Add(4*time.Minute)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected owner-skew-2 blocked at t0+4m, got %v", err)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, adopted, "res-skew-short-3", "owner-skew-2", 5*time.Minute, budget, t0.Add(6*time.Minute)); err != nil {
		t.Fatalf("expected owner-skew-2 to acquire expired 5m lock at t0+6m despite +4m skew, got %v", err)
	}

	// 3. +3h skewed TransitionPublication(published) records pacing at local t0 while preserving monotonic UpdatedAt.
	const chTrans = "ch-skew-trans"
	skewedPub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-skew-trans", RunID: runID, IntentDigest: strings.Repeat("3", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chTrans, HeadBranch: "oap/skew-trans",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0, UpdatedAt: t0,
	}, "res-skew-trans", "owner-skew-trans", 5*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	skewedPub.UpdatedAt = t0.Add(3 * time.Hour)
	skewedPub.State = domain.PublicationStatePushPending
	skewedPub.ExpectedCommitSHA = "3344556677889900"
	if err := st.TransitionPublication(ctx, skewedPub, "owner-skew-trans", domain.PublicationStateReserved, 5*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	skewedPub.State = domain.PublicationStatePushed
	skewedPub.CommitSHA = "3344556677889900"
	if err := st.TransitionPublication(ctx, skewedPub, "owner-skew-trans", domain.PublicationStatePushPending, 5*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	skewedPub.State = domain.PublicationStatePublished
	skewedPub.PRID = "3"
	skewedPub.PRNumber = 3
	skewedPub.PRURL = "local://pr/3"
	if err := st.TransitionPublication(ctx, skewedPub, "owner-skew-trans", domain.PublicationStatePushed, 5*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	if cnt, err := st.CountOutboundEventsSince(ctx, chTrans, t0.Add(-time.Minute)); err != nil || cnt != 1 {
		t.Fatalf("expected 1 outbound event at t0, got cnt=%d err=%v", cnt, err)
	}
	if cnt, err := st.CountOutboundEventsSince(ctx, chTrans, t0.Add(time.Minute)); err != nil || cnt != 0 {
		t.Fatalf("expected 0 outbound events after t0+1m (no +3h inflation), got cnt=%d err=%v", cnt, err)
	}
	reloaded, found, err := st.GetPublicationByID(ctx, skewedPub.ID)
	if err != nil || !found || reloaded.UpdatedAt.Before(t0.Add(3*time.Hour)) {
		t.Fatalf("expected monotonic UpdatedAt >= t0+3h, found=%v updated=%v err=%v", found, reloaded.UpdatedAt, err)
	}
}

func TestBeginPublicationAttemptLegacyRaceAndMutexWaitLockExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	const runID = "run-leg-race-1"
	patch := []byte("diff --git a/a.txt b/a.txt\n+ok\n")
	sum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(sum[:])
	if err := st.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}

	legacyDigest := strings.Repeat("4", 64)
	currentDigest := strings.Repeat("5", 64)
	legacySeed := domain.Publication{
		ID: "pub-leg-1", RunID: runID, IntentDigest: legacyDigest,
		State: domain.PublicationStateReserved, Mode: domain.RunModeCraft,
		Publisher: "git-local", Channel: "ch-leg", HeadBranch: "oap/leg",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: now, UpdatedAt: now,
	}
	currentSeed := legacySeed
	currentSeed.ID = "pub-cur-1"
	currentSeed.IntentDigest = currentDigest

	// 1. Seed recoverable legacy row in reserved state.
	if err := st.UpsertPublication(ctx, legacySeed); err != nil {
		t.Fatal(err)
	}
	// Current-digest attempt must be rejected atomically while legacy row is reserved.
	if _, _, err := st.BeginPublicationAttempt(ctx, currentSeed, "res-cur-blocked", "owner-cur", 5*time.Minute, nil, now, store.BeginPublicationOptions{
		ConflictingIntentDigest: legacyDigest,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected current attempt blocked while legacy row is reserved, got %v", err)
	}
	// Transition legacy row to failed; now current attempt succeeds.
	legacySeed.State = domain.PublicationStateFailed
	if err := st.UpsertPublication(ctx, legacySeed); err != nil {
		t.Fatal(err)
	}
	// Stale legacy retry must be rejected once row transitioned to failed.
	if _, _, err := st.BeginPublicationAttempt(ctx, legacySeed, "res-leg-stale", "owner-leg", 5*time.Minute, nil, now, store.BeginPublicationOptions{
		RequireExistingRecoverable: true,
		ConflictingIntentDigest:    currentDigest,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected stale legacy retry rejected on failed row, got %v", err)
	}
	curPub, _, err := st.BeginPublicationAttempt(ctx, currentSeed, "res-cur-ok", "owner-cur", 5*time.Minute, nil, now, store.BeginPublicationOptions{
		ConflictingIntentDigest: legacyDigest,
	})
	if err != nil {
		t.Fatalf("expected current attempt to succeed once legacy row failed, got %v", err)
	}
	// Even if a legacy row is reserved when checked, an existing current-digest row blocks legacy resume.
	legacyRes2 := legacySeed
	legacyRes2.ID = "pub-leg-2"
	legacyRes2.IntentDigest = strings.Repeat("6", 64)
	legacyRes2.State = domain.PublicationStateReserved
	if err := st.UpsertPublication(ctx, legacyRes2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, legacyRes2, "res-leg-superseded", "owner-leg-2", 5*time.Minute, nil, now, store.BeginPublicationOptions{
		RequireExistingRecoverable: true,
		ConflictingIntentDigest:    curPub.IntentDigest,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected legacy resume rejected when current-digest row exists, got %v", err)
	}

	// 2. Waiting on SQLite write lock longer than lockTTL must NOT produce an already-expired lock.
	rawDB, err := sql.Open("sqlite", filepath.Join(stateDir, "oap.db")+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawDB.Close() }()
	conn, err := rawDB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	waitSeed := currentSeed
	waitSeed.ID = "pub-wait-1"
	waitSeed.IntentDigest = strings.Repeat("7", 64)
	waitStartNow := time.Now().UTC()
	doneCh := make(chan error, 1)
	go func() {
		_, _, berr := st.BeginPublicationAttempt(ctx, waitSeed, "res-wait-1", "owner-wait-1", 500*time.Millisecond, nil, waitStartNow)
		doneCh <- berr
	}()
	time.Sleep(600 * time.Millisecond)
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		t.Fatal(err)
	}
	if berr := <-doneCh; berr != nil {
		t.Fatalf("expected BeginPublicationAttempt to succeed after write lock released, got %v", berr)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, waitSeed, "res-wait-rival", "owner-wait-rival", 500*time.Millisecond, nil, time.Now().UTC()); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected rival owner blocked immediately after wait-adjusted lock acquisition, got %v", err)
	}

	// 3. RenewPublicationLock waiting on SQLite write lock longer than lockTTL must NOT renew an already-expired lock.
	waitPub, found, err := st.GetPublicationByID(ctx, waitSeed.ID)
	if err != nil || !found {
		t.Fatalf("expected waitSeed publication, found=%v err=%v", found, err)
	}
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	renewStartNow := time.Now().UTC()
	renewDoneCh := make(chan error, 1)
	go func() {
		renewDoneCh <- st.RenewPublicationLock(ctx, waitPub.ID, "owner-wait-1", 500*time.Millisecond, renewStartNow)
	}()
	time.Sleep(600 * time.Millisecond)
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		t.Fatal(err)
	}
	if rerr := <-renewDoneCh; rerr != nil {
		t.Fatalf("expected RenewPublicationLock to succeed after write lock released, got %v", rerr)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, waitSeed, "res-wait-rival-2", "owner-wait-rival-2", 500*time.Millisecond, nil, time.Now().UTC()); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected rival owner blocked immediately after wait-adjusted lock renewal, got %v", err)
	}
}

func TestChoreReservationRenewalAndExpiryDuringLongVerification(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	patch := []byte("diff --git a/a.txt b/a.txt\n+ok\n")
	sum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(sum[:])
	for _, r := range []struct {
		id   string
		mode domain.RunMode
	}{
		{"run-res-ren-chore-a", domain.RunModeChore},
		{"run-res-ren-chore-b", domain.RunModeChore},
		{"run-res-exp-chore", domain.RunModeChore},
		{"run-res-exp-rival", domain.RunModeChore},
		{"run-res-craft", domain.RunModeCraft},
	} {
		if err := st.CreateRun(ctx, domain.Run{
			ID: r.id, Mode: r.mode, Status: domain.RunStatusSucceeded,
			Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, r.id, patch); err != nil {
			t.Fatal(err)
		}
	}

	budget := &domain.PacingBudget{MaxOutboundPerChannelHour: 1}

	// Subcase A: Renewing lock across the 1h boundary refreshes the Chore reservation so rival stays blocked.
	const chRen = "ch-res-renew"
	pubA, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-ren-a", RunID: "run-res-ren-chore-a", IntentDigest: strings.Repeat("a", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chRen, HeadBranch: "oap/ren-a",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0, UpdatedAt: t0,
	}, "res-ren-a", "owner-ren-a", 40*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RenewPublicationLock(ctx, pubA.ID, "owner-ren-a", 40*time.Minute, t0.Add(30*time.Minute)); err != nil {
		t.Fatalf("renew at +30m failed: %v", err)
	}
	if err := st.RenewPublicationLock(ctx, pubA.ID, "owner-ren-a", 40*time.Minute, t0.Add(55*time.Minute)); err != nil {
		t.Fatalf("renew at +55m failed: %v", err)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-ren-b", RunID: "run-res-ren-chore-b", IntentDigest: strings.Repeat("b", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chRen, HeadBranch: "oap/ren-b",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0.Add(65 * time.Minute), UpdatedAt: t0.Add(65 * time.Minute),
	}, "res-ren-b", "owner-ren-b", 40*time.Minute, budget, t0.Add(65*time.Minute)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected rival Chore publication blocked at +65m by refreshed reservation, got %v", err)
	}
	pubA.State = domain.PublicationStatePushPending
	pubA.ExpectedCommitSHA = "1122334455667788"
	if err := st.TransitionPublication(ctx, pubA, "owner-ren-a", domain.PublicationStateReserved, 40*time.Minute, t0.Add(65*time.Minute)); err != nil {
		t.Fatalf("expected renewed Chore publication push_pending transition to succeed at +65m, got %v", err)
	}

	// Subcase B: Unrenewed Chore reservation past 1h fails closed on both RenewPublicationLock and TransitionPublication.
	const chExp = "ch-res-expire"
	pubExp, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-exp-a", RunID: "run-res-exp-chore", IntentDigest: strings.Repeat("c", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chExp, HeadBranch: "oap/exp-a",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0, UpdatedAt: t0,
	}, "res-exp-a", "owner-exp-a", 90*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-exp-rival", RunID: "run-res-exp-rival", IntentDigest: strings.Repeat("d", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chExp, HeadBranch: "oap/exp-rival",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0.Add(62 * time.Minute), UpdatedAt: t0.Add(62 * time.Minute),
	}, "res-exp-rival", "owner-exp-rival", 40*time.Minute, budget, t0.Add(62*time.Minute)); err != nil {
		t.Fatalf("expected rival to claim slot once unrenewed reservation aged past 1h, got %v", err)
	}
	if err := st.RenewPublicationLock(ctx, pubExp.ID, "owner-exp-a", 40*time.Minute, t0.Add(65*time.Minute)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected RenewPublicationLock ErrGateBlocked on expired Chore reservation, got %v", err)
	}
	pubExp.State = domain.PublicationStatePushPending
	pubExp.ExpectedCommitSHA = "2233445566778899"
	if err := st.TransitionPublication(ctx, pubExp, "owner-exp-a", domain.PublicationStateReserved, 40*time.Minute, t0.Add(65*time.Minute)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected TransitionPublication(push_pending) ErrGateBlocked on expired Chore reservation, got %v", err)
	}

	// Subcase C: Craft Mode stays strictly unlimited even if reservation ages past 1h without renewal.
	pubCraft, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-craft-unlim", RunID: "run-res-craft", IntentDigest: strings.Repeat("e", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeCraft,
		Publisher: "git-local", Channel: chExp, HeadBranch: "oap/craft-unlim",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0, UpdatedAt: t0,
	}, "res-craft-unlim", "owner-craft", 90*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RenewPublicationLock(ctx, pubCraft.ID, "owner-craft", 40*time.Minute, t0.Add(65*time.Minute)); err != nil {
		t.Fatalf("expected Craft RenewPublicationLock unrestricted at +65m, got %v", err)
	}
	pubCraft.State = domain.PublicationStatePushPending
	pubCraft.ExpectedCommitSHA = "3344556677889900"
	if err := st.TransitionPublication(ctx, pubCraft, "owner-craft", domain.PublicationStateReserved, 40*time.Minute, t0.Add(65*time.Minute)); err != nil {
		t.Fatalf("expected Craft TransitionPublication(push_pending) unrestricted at +65m, got %v", err)
	}

	// Subcase D: Recovery transitions (reconciliation_required -> push_pending and push_pending -> push_pending)
	// also enforce unexpired Chore reservations, and SQLite write-lock wait across expiry fails closed.
	const chRec = "ch-res-recovery"
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-res-rec-chore", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-res-rec-chore", patch); err != nil {
		t.Fatal(err)
	}
	recPub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-rec", RunID: "run-res-rec-chore", IntentDigest: strings.Repeat("f", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chRec, HeadBranch: "oap/res-rec",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0, UpdatedAt: t0,
	}, "res-rec-1", "owner-rec", 90*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	recPub.State = domain.PublicationStatePushPending
	recPub.ExpectedCommitSHA = "4455667788990011"
	if err := st.TransitionPublication(ctx, recPub, "owner-rec", domain.PublicationStateReserved, 90*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	recPub.State = domain.PublicationStateReconciliationRequired
	if err := st.TransitionPublication(ctx, recPub, "owner-rec", domain.PublicationStatePushPending, 90*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	recPub.State = domain.PublicationStatePushPending
	recPub.LastError = ""
	if err := st.TransitionPublication(ctx, recPub, "owner-rec", domain.PublicationStateReconciliationRequired, 40*time.Minute, t0.Add(65*time.Minute)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected reconciliation_required -> push_pending ErrGateBlocked on expired Chore reservation, got %v", err)
	}
	if err := st.RenewPublicationLock(ctx, recPub.ID, "owner-rec", 40*time.Minute, t0.Add(65*time.Minute)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected RenewPublicationLock ErrGateBlocked on expired reconciliation_required Chore reservation, got %v", err)
	}

	// Subcase E: SQLite write-lock wait pushing TransitionPublication past 1h reservation expiry fails closed.
	waitStateDir := t.TempDir()
	waitSt, err := store.OpenSQLite(waitStateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = waitSt.Close() }()
	wBase := time.Now().UTC()
	if err := waitSt.CreateRun(ctx, domain.Run{
		ID: "run-res-wait-exp", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: wBase, UpdatedAt: wBase,
	}); err != nil {
		t.Fatal(err)
	}
	if err := waitSt.SaveDiff(ctx, "run-res-wait-exp", patch); err != nil {
		t.Fatal(err)
	}
	wPub, _, err := waitSt.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-wait-exp", RunID: "run-res-wait-exp", IntentDigest: strings.Repeat("9", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: "ch-res-wait-exp", HeadBranch: "oap/res-wait-exp",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: wBase, UpdatedAt: wBase,
	}, "res-wait-exp", "owner-w-exp", 90*time.Minute, budget, wBase)
	if err != nil {
		t.Fatal(err)
	}
	rawWaitDB, err := sql.Open("sqlite", filepath.Join(waitStateDir, "oap.db")+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawWaitDB.Close() }()
	wConn, err := rawWaitDB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wConn.Close() }()
	if _, err := wConn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	// Pass now = wBase + 59m59.95s; holding BEGIN IMMEDIATE for 130ms crosses the exact 1h expiry.
	nearExpiry := wBase.Add(time.Hour - 50*time.Millisecond)
	wPub.State = domain.PublicationStatePushPending
	wPub.ExpectedCommitSHA = "5566778899001122"
	txErrCh := make(chan error, 1)
	go func() {
		txErrCh <- waitSt.TransitionPublication(ctx, wPub, "owner-w-exp", domain.PublicationStateReserved, 40*time.Minute, nearExpiry)
	}()
	time.Sleep(130 * time.Millisecond)
	if _, err := wConn.ExecContext(ctx, "COMMIT"); err != nil {
		t.Fatal(err)
	}
	if terr := <-txErrCh; !errors.Is(terr, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when SQLite lock wait crossed 1h reservation expiry, got %v", terr)
	}

	// Subcase F: Pushed Chore publication resumed at +3599s whose reservation expires at +3601s
	// cannot transition to pr_pending or renew its lock once a rival claims the released slot.
	const chPR = "ch-res-pr-expiry"
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-res-pr-a", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-res-pr-b", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-res-pr-a", patch); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-res-pr-b", patch); err != nil {
		t.Fatal(err)
	}
	prA, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-pr-a", RunID: "run-res-pr-a", IntentDigest: strings.Repeat("8", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chPR, HeadBranch: "oap/res-pr-a",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0, UpdatedAt: t0,
	}, "res-pr-a", "owner-pr-a", 90*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	prA.State = domain.PublicationStatePushPending
	prA.ExpectedCommitSHA = "6677889900112233"
	if err := st.TransitionPublication(ctx, prA, "owner-pr-a", domain.PublicationStateReserved, 90*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	prA.State = domain.PublicationStatePushed
	prA.CommitSHA = "6677889900112233"
	if err := st.TransitionPublication(ctx, prA, "owner-pr-a", domain.PublicationStatePushPending, 90*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	// Rival claims the released channel slot at +3601s.
	if _, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-pr-b", RunID: "run-res-pr-b", IntentDigest: strings.Repeat("7", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chPR, HeadBranch: "oap/res-pr-b",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0.Add(3601 * time.Second), UpdatedAt: t0.Add(3601 * time.Second),
	}, "res-pr-b", "owner-pr-b", 40*time.Minute, budget, t0.Add(3601*time.Second)); err != nil {
		t.Fatalf("expected rival to claim expired slot at +3601s, got %v", err)
	}
	if err := st.RenewPublicationLock(ctx, prA.ID, "owner-pr-a", 40*time.Minute, t0.Add(3602*time.Second)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected RenewPublicationLock ErrGateBlocked on expired pushed Chore reservation, got %v", err)
	}
	prA.State = domain.PublicationStatePRPending
	if err := st.TransitionPublication(ctx, prA, "owner-pr-a", domain.PublicationStatePushed, 40*time.Minute, t0.Add(3602*time.Second)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected pushed -> pr_pending ErrGateBlocked on expired Chore reservation, got %v", err)
	}

	// Subcase G: Recording a confirmed remote CommitSHA on push_pending (without changing state
	// or verified) must succeed even after Chore reservation expiry, while flipping verified or
	// retrying push_pending with an already-persisted CommitSHA still fails closed.
	const chConfirm = "ch-res-confirm-sha"
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-res-confirm-a", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-res-confirm-a", patch); err != nil {
		t.Fatal(err)
	}
	confPub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-confirm-a", RunID: "run-res-confirm-a", IntentDigest: strings.Repeat("6", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chConfirm, HeadBranch: "oap/res-confirm-a",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0, UpdatedAt: t0,
	}, "res-confirm-a", "owner-confirm-a", 90*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	confPub.State = domain.PublicationStatePushPending
	confPub.ExpectedCommitSHA = "7788990011223344"
	if err := st.TransitionPublication(ctx, confPub, "owner-confirm-a", domain.PublicationStateReserved, 90*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	// Flipping Verified while recording CommitSHA on an expired reservation must stay blocked,
	// even with a nonempty LastError such as push_branch_failed.
	confVerifyFlip := confPub
	confVerifyFlip.CommitSHA = "7788990011223344"
	confVerifyFlip.Verified = true
	confVerifyFlip.LastError = "push_branch_failed"
	if err := st.TransitionPublication(ctx, confVerifyFlip, "owner-confirm-a", domain.PublicationStatePushPending, 40*time.Minute, t0.Add(65*time.Minute)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected push_pending self-transition flipping Verified (with LastError) to stay blocked on expired Chore reservation, got %v", err)
	}
	// Changing LastError while recording CommitSHA on an expired reservation must also stay blocked.
	confErrChange := confPub
	confErrChange.CommitSHA = "7788990011223344"
	confErrChange.LastError = "push_branch_failed"
	if err := st.TransitionPublication(ctx, confErrChange, "owner-confirm-a", domain.PublicationStatePushPending, 40*time.Minute, t0.Add(65*time.Minute)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected push_pending self-transition changing LastError while recording CommitSHA to stay blocked on expired Chore reservation, got %v", err)
	}
	// Mutating an already-pinned ExpectedCommitSHA while recording CommitSHA on an expired reservation must stay blocked.
	confPinMut := confPub
	confPinMut.ExpectedCommitSHA = "8899aabbccddeeff"
	confPinMut.CommitSHA = "7788990011223344"
	if err := st.TransitionPublication(ctx, confPinMut, "owner-confirm-a", domain.PublicationStatePushPending, 40*time.Minute, t0.Add(65*time.Minute)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected push_pending self-transition mutating ExpectedCommitSHA while recording CommitSHA to stay blocked on expired Chore reservation, got %v", err)
	}
	// Clearing ReservationID while recording CommitSHA on an expired reservation must stay blocked
	// so pacing enforcement cannot be disabled for subsequent transitions.
	confClearRes := confPub
	confClearRes.ReservationID = ""
	confClearRes.CommitSHA = "7788990011223344"
	if err := st.TransitionPublication(ctx, confClearRes, "owner-confirm-a", domain.PublicationStatePushPending, 40*time.Minute, t0.Add(65*time.Minute)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected push_pending self-transition clearing ReservationID while recording CommitSHA to stay blocked, got %v", err)
	}
	// Pure confirmed CommitSHA persistence (Verified and LastError unchanged) succeeds even past expiry,
	// without extending lock_expires_at_ns beyond the original t0 + 90m expiry.
	confPub.CommitSHA = "7788990011223344"
	if err := st.TransitionPublication(ctx, confPub, "owner-confirm-a", domain.PublicationStatePushPending, 40*time.Minute, t0.Add(65*time.Minute)); err != nil {
		t.Fatalf("expected recording confirmed CommitSHA to succeed after Chore reservation expiry, got %v", err)
	}
	// At t0 + 91m (past original 90m lock, before t0 + 65m + 40m = 105m), a rival must be able to acquire the lock.
	if _, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-confirm-a", RunID: "run-res-confirm-a", IntentDigest: strings.Repeat("6", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chConfirm, HeadBranch: "oap/res-confirm-a",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0.Add(91 * time.Minute), UpdatedAt: t0.Add(91 * time.Minute),
	}, "res-confirm-rival", "owner-confirm-rival", 40*time.Minute, budget, t0.Add(91*time.Minute)); err != nil {
		t.Fatalf("expected rival to acquire lock at +91m because expired-reservation CommitSHA write must not extend lock, got %v", err)
	}
	// Subsequent push_pending self-transitions (CommitSHA already persisted) must stay blocked,
	// both with empty LastError and with nonempty LastError ("push_branch_failed").
	if err := st.TransitionPublication(ctx, confPub, "owner-confirm-rival", domain.PublicationStatePushPending, 40*time.Minute, t0.Add(152*time.Minute)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected push_pending retry with already-persisted CommitSHA to stay blocked on expired Chore reservation, got %v", err)
	}
	confRetryErr := confPub
	confRetryErr.LastError = "push_branch_failed"
	if err := st.TransitionPublication(ctx, confRetryErr, "owner-confirm-rival", domain.PublicationStatePushPending, 40*time.Minute, t0.Add(152*time.Minute)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected push_pending retry with nonempty LastError to stay blocked on expired Chore reservation, got %v", err)
	}
	// Verified downgrade (true -> false, e.g. forced re-verification on resume) while recording
	// confirmed CommitSHA on an expired Chore reservation succeeds without extending the lock.
	const chConfirmDown = "ch-res-confirm-downgrade"
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-res-confirm-b", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-res-confirm-b", patch); err != nil {
		t.Fatal(err)
	}
	downPub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-confirm-b", RunID: "run-res-confirm-b", IntentDigest: strings.Repeat("5", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chConfirmDown, HeadBranch: "oap/res-confirm-b",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0, UpdatedAt: t0,
	}, "res-confirm-b", "owner-confirm-b", 90*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	downPub.State = domain.PublicationStatePushPending
	downPub.ExpectedCommitSHA = "8899001122334455"
	downPub.Verified = true
	if err := st.TransitionPublication(ctx, downPub, "owner-confirm-b", domain.PublicationStateReserved, 90*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	downPub.CommitSHA = "8899001122334455"
	downPub.Verified = false
	if err := st.TransitionPublication(ctx, downPub, "owner-confirm-b", domain.PublicationStatePushPending, 40*time.Minute, t0.Add(65*time.Minute)); err != nil {
		t.Fatalf("expected recording confirmed CommitSHA with Verified downgrade (true -> false) to succeed after expiry, got %v", err)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-confirm-b", RunID: "run-res-confirm-b", IntentDigest: strings.Repeat("5", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chConfirmDown, HeadBranch: "oap/res-confirm-b",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0.Add(91 * time.Minute), UpdatedAt: t0.Add(91 * time.Minute),
	}, "res-confirm-b-rival", "owner-confirm-b-rival", 40*time.Minute, budget, t0.Add(91*time.Minute)); err != nil {
		t.Fatalf("expected rival to acquire lock at +91m after Verified-downgrade CommitSHA write, got %v", err)
	}
	// Confirmed CommitSHA persistence in reconciliation_required past Chore reservation expiry
	// also must not extend lock_expires_at_ns beyond the original t0 + 90m expiry.
	const chConfirmRec = "ch-res-confirm-reconcile"
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-res-confirm-c", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-res-confirm-c", patch); err != nil {
		t.Fatal(err)
	}
	recConfPub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-confirm-c", RunID: "run-res-confirm-c", IntentDigest: strings.Repeat("4", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chConfirmRec, HeadBranch: "oap/res-confirm-c",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0, UpdatedAt: t0,
	}, "res-confirm-c", "owner-confirm-c", 90*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	recConfPub.State = domain.PublicationStatePushPending
	recConfPub.ExpectedCommitSHA = "99aabbccddeeff00"
	if err := st.TransitionPublication(ctx, recConfPub, "owner-confirm-c", domain.PublicationStateReserved, 90*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	recConfPub.State = domain.PublicationStateReconciliationRequired
	if err := st.TransitionPublication(ctx, recConfPub, "owner-confirm-c", domain.PublicationStatePushPending, 90*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	recConfPub.CommitSHA = "99aabbccddeeff00"
	if err := st.TransitionPublication(ctx, recConfPub, "owner-confirm-c", domain.PublicationStateReconciliationRequired, 40*time.Minute, t0.Add(65*time.Minute)); err != nil {
		t.Fatalf("expected recording confirmed CommitSHA in reconciliation_required to succeed after expiry, got %v", err)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-confirm-c", RunID: "run-res-confirm-c", IntentDigest: strings.Repeat("4", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chConfirmRec, HeadBranch: "oap/res-confirm-c",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0.Add(91 * time.Minute), UpdatedAt: t0.Add(91 * time.Minute),
	}, "res-confirm-c-rival", "owner-confirm-c-rival", 40*time.Minute, budget, t0.Add(91*time.Minute)); err != nil {
		t.Fatalf("expected rival to acquire lock at +91m because reconciliation_required CommitSHA write must not extend lock, got %v", err)
	}
	// push_pending -> pushed confirmed-commit transition past Chore reservation expiry
	// also must not extend lock_expires_at_ns beyond the original t0 + 90m expiry.
	const chConfirmPush = "ch-res-confirm-pushed"
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-res-confirm-d", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-res-confirm-d", patch); err != nil {
		t.Fatal(err)
	}
	pushedConfPub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-confirm-d", RunID: "run-res-confirm-d", IntentDigest: strings.Repeat("3", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chConfirmPush, HeadBranch: "oap/res-confirm-d",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0, UpdatedAt: t0,
	}, "res-confirm-d", "owner-confirm-d", 90*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	pushedConfPub.State = domain.PublicationStatePushPending
	pushedConfPub.ExpectedCommitSHA = "aabbccddeeff0011"
	if err := st.TransitionPublication(ctx, pushedConfPub, "owner-confirm-d", domain.PublicationStateReserved, 90*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	pushedConfPub.State = domain.PublicationStatePushed
	pushedConfPub.CommitSHA = "aabbccddeeff0011"
	if err := st.TransitionPublication(ctx, pushedConfPub, "owner-confirm-d", domain.PublicationStatePushPending, 40*time.Minute, t0.Add(65*time.Minute)); err != nil {
		t.Fatalf("expected push_pending -> pushed confirmed CommitSHA write to succeed after expiry, got %v", err)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-confirm-d", RunID: "run-res-confirm-d", IntentDigest: strings.Repeat("3", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chConfirmPush, HeadBranch: "oap/res-confirm-d",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0.Add(91 * time.Minute), UpdatedAt: t0.Add(91 * time.Minute),
	}, "res-confirm-d-rival", "owner-confirm-d-rival", 40*time.Minute, budget, t0.Add(91*time.Minute)); err != nil {
		t.Fatalf("expected rival to acquire lock at +91m because push_pending -> pushed past expiry must not extend lock, got %v", err)
	}
	// push_pending -> reconciliation_required past Chore reservation expiry
	// also succeeds without extending lock_expires_at_ns beyond the original t0 + 90m expiry.
	const chConfirmToRec = "ch-res-confirm-to-reconcile"
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-res-confirm-e", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-res-confirm-e", patch); err != nil {
		t.Fatal(err)
	}
	toRecPub, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-confirm-e", RunID: "run-res-confirm-e", IntentDigest: strings.Repeat("2", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chConfirmToRec, HeadBranch: "oap/res-confirm-e",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0, UpdatedAt: t0,
	}, "res-confirm-e", "owner-confirm-e", 90*time.Minute, budget, t0)
	if err != nil {
		t.Fatal(err)
	}
	toRecPub.State = domain.PublicationStatePushPending
	toRecPub.ExpectedCommitSHA = "bbccddeeff001122"
	if err := st.TransitionPublication(ctx, toRecPub, "owner-confirm-e", domain.PublicationStateReserved, 90*time.Minute, t0); err != nil {
		t.Fatal(err)
	}
	toRecPub.State = domain.PublicationStateReconciliationRequired
	toRecPub.LastError = "verify_failed"
	if err := st.TransitionPublication(ctx, toRecPub, "owner-confirm-e", domain.PublicationStatePushPending, 40*time.Minute, t0.Add(65*time.Minute)); err != nil {
		t.Fatalf("expected push_pending -> reconciliation_required to succeed after expiry, got %v", err)
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, domain.Publication{
		ID: "pub-res-confirm-e", RunID: "run-res-confirm-e", IntentDigest: strings.Repeat("2", 64),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: chConfirmToRec, HeadBranch: "oap/res-confirm-e",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0.Add(91 * time.Minute), UpdatedAt: t0.Add(91 * time.Minute),
	}, "res-confirm-e-rival", "owner-confirm-e-rival", 40*time.Minute, budget, t0.Add(91*time.Minute)); err != nil {
		t.Fatalf("expected rival to acquire lock at +91m because push_pending -> reconciliation_required past expiry must not extend lock, got %v", err)
	}
}

func TestListPublicationsPageKeysetPaginationAndValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.OpenSQLite(dir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t0 := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	const runID = "run-pub-page-1"
	if err := st.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	patch := []byte("diff --git a/a b/a\n")
	if err := st.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])

	// Insert 5 publications where pub-02, pub-03, pub-04 share the exact same CreatedAt tie.
	specs := []struct {
		id      string
		created time.Time
	}{
		{"pub-01", t0},
		{"pub-02", t0.Add(10 * time.Second)},
		{"pub-03", t0.Add(10 * time.Second)},
		{"pub-04", t0.Add(10 * time.Second)},
		{"pub-05", t0.Add(20 * time.Second)},
	}
	for i, sp := range specs {
		intent := domain.PublishIntent{
			RunID: runID, Action: domain.GateActionPublish,
			PatchSHA256: patchSHA, BaseCommit: "abc1234", Publisher: "git-local",
			CanonicalTarget: "org/repo", HeadBranch: "oap/" + sp.id, BaseBranch: "main",
			Title: "page " + sp.id, Draft: true, PolicyDigest: strings.Repeat("a", 64),
		}
		sum := sha256.Sum256([]byte(intent.CanonicalString()))
		if _, _, err := st.RecordPublicationReceipt(ctx, domain.Publication{
			ID: sp.id, RunID: runID, IntentDigest: hex.EncodeToString(sum[:]),
			State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
			PolicyDigest: intent.PolicyDigest, CanonicalTarget: intent.CanonicalTarget,
			Publisher: "git-local", Repo: "org/repo", Remote: "org/repo",
			HeadBranch: intent.HeadBranch, BaseBranch: "main", BaseCommit: "abc1234",
			PatchSHA256: patchSHA, Title: intent.Title, Draft: true,
			CreatedAt: sp.created, UpdatedAt: sp.created,
		}); err != nil {
			t.Fatal(err)
		}
		_ = i
	}

	if _, err := st.ListPublicationsPage(ctx, runID, 0, false, 0, ""); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for limit=0, got %v", err)
	}
	if _, err := st.ListPublicationsPage(ctx, runID, 101, false, 0, ""); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for limit=101, got %v", err)
	}
	if _, err := st.ListPublicationsPage(ctx, runID, 2, true, t0.UnixNano(), "../bad"); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid cursor id, got %v", err)
	}

	var got []string
	var hasCursor bool
	var beforeNs int64
	var beforeID string
	mutatedOldest := false
	for {
		page, perr := st.ListPublicationsPage(ctx, runID, 2, hasCursor, beforeNs, beforeID)
		if perr != nil {
			t.Fatalf("ListPublicationsPage failed: %v", perr)
		}
		for _, p := range page {
			got = append(got, p.ID)
		}
		if len(page) < 2 {
			break
		}
		// Advance unread pub-01's UpdatedAt past the newest row between page 1 and page 2;
		// immutable (created_at_ns DESC, id DESC) cursor must still return pub-01.
		if !mutatedOldest {
			mutatedOldest = true
			oldest, found, gerr := st.GetPublicationByID(ctx, "pub-01")
			if gerr != nil || !found {
				t.Fatalf("load pub-01 failed: found=%v err=%v", found, gerr)
			}
			oldest.UpdatedAt = t0.Add(time.Minute)
			if _, _, rerr := st.RecordPublicationReceipt(ctx, oldest); rerr != nil {
				t.Fatalf("update pub-01 UpdatedAt failed: %v", rerr)
			}
		}
		last := page[len(page)-1]
		hasCursor = true
		beforeNs = last.CreatedAt.UTC().UnixNano()
		beforeID = last.ID
	}
	want := []string{"pub-05", "pub-04", "pub-03", "pub-02", "pub-01"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("unexpected keyset pagination order: got %v want %v", got, want)
	}

	// Verify SQLite uses covering-seek pagination indexes with zero temp B-tree sort.
	planDB, err := sql.Open("sqlite", filepath.Join(dir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = planDB.Close() }()
	for _, tc := range []struct {
		name      string
		query     string
		args      []any
		wantIndex string
	}{
		{
			"all_runs_cursor",
			`EXPLAIN QUERY PLAN SELECT * FROM publications WHERE (created_at_ns, id) < (?, ?) ORDER BY created_at_ns DESC, id DESC LIMIT ?`,
			[]any{t0.UnixNano(), "pub-05", 8},
			"idx_publications_created",
		},
		{
			"by_run_cursor",
			`EXPLAIN QUERY PLAN SELECT * FROM publications WHERE run_id=? AND (created_at_ns, id) < (?, ?) ORDER BY created_at_ns DESC, id DESC LIMIT ?`,
			[]any{runID, t0.UnixNano(), "pub-05", 8},
			"idx_publications_run_created",
		},
	} {
		rows, qerr := planDB.QueryContext(ctx, tc.query, tc.args...)
		if qerr != nil {
			t.Fatalf("%s query plan failed: %v", tc.name, qerr)
		}
		var planText strings.Builder
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if serr := rows.Scan(&id, &parent, &notused, &detail); serr != nil {
				_ = rows.Close()
				t.Fatal(serr)
			}
			planText.WriteString(detail)
			planText.WriteByte('\n')
		}
		if rerr := rows.Err(); rerr != nil {
			_ = rows.Close()
			t.Fatal(rerr)
		}
		_ = rows.Close()
		gotPlan := planText.String()
		if !strings.Contains(gotPlan, "SEARCH publications") || !strings.Contains(gotPlan, tc.wantIndex) || strings.Contains(gotPlan, "TEMP B-TREE") {
			t.Fatalf("%s expected SEARCH using %s without TEMP B-TREE, got:\n%s", tc.name, tc.wantIndex, gotPlan)
		}
	}
}

func TestBeginPublicationAttemptLockContentionReleasesExpiredReservation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.OpenSQLite(dir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t0 := time.Date(2026, 12, 20, 2, 0, 0, 0, time.UTC)
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-1\n+2\n")
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])
	budget := &domain.PacingBudget{MaxOutboundPerChannelHour: 1}
	const (
		runID   = "run-lock-res-exp"
		pubID   = "pub-lock-res-exp"
		channel = "ch-lock-res-exp"
	)
	if err := st.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}
	intentSum := sha256.Sum256([]byte("intent-lock-res-exp"))
	basePub := domain.Publication{
		ID: pubID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: channel, HeadBranch: "oap/lock-res-exp",
		BaseBranch: "main", BaseCommit: "abc1234", PatchSHA256: patchSHA,
		CreatedAt: t0, UpdatedAt: t0,
	}
	if _, _, err := st.BeginPublicationAttempt(ctx, basePub, "res-exp-old", "owner-1", time.Minute, budget, t0); err != nil {
		t.Fatal(err)
	}
	if err := st.ReleasePublicationLock(ctx, pubID, "owner-1"); err != nil {
		t.Fatal(err)
	}

	// Hold BEGIN IMMEDIATE on a separate SQLite connection for 200ms while retrying 50ms before
	// reservation expiry so the wait crosses the 1-hour Chore pacing reservation boundary.
	extDB, err := sql.Open("sqlite", filepath.Join(dir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = extDB.Close() }()
	conn, err := extDB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	// The first write also advances its timestamp by its own lock wait.
	// Measure the expiry from the stored reservation, not the request time.
	var createdNs int64
	if err := conn.QueryRowContext(ctx, "SELECT created_at_ns FROM publish_reservations WHERE id=?", "res-exp-old").Scan(&createdNs); err != nil {
		t.Fatal(err)
	}
	releaseDone := make(chan error, 1)
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, rerr := conn.ExecContext(ctx, `ROLLBACK`)
		releaseDone <- rerr
	}()

	retryAt := time.Unix(0, createdNs).UTC().Add(time.Hour - 50*time.Millisecond)
	acquired, _, err := st.BeginPublicationAttempt(ctx, basePub, "res-exp-fresh", "owner-2", time.Minute, budget, retryAt)
	if rerr := <-releaseDone; rerr != nil {
		t.Fatalf("rollback external lock failed: %v", rerr)
	}
	if err != nil {
		t.Fatalf("expected contended BeginPublicationAttempt to re-admit fresh reservation, got %v", err)
	}
	if acquired.ReservationID != "res-exp-fresh" {
		t.Fatalf("expected expired reservation res-exp-old to be replaced by res-exp-fresh after lock wait, got %q", acquired.ReservationID)
	}
	acquired.State = domain.PublicationStatePushPending
	acquired.ExpectedCommitSHA = "aabbccddeeff0011"
	if err := st.TransitionPublication(ctx, acquired, "owner-2", domain.PublicationStateReserved, time.Minute, retryAt.Add(200*time.Millisecond)); err != nil {
		t.Fatalf("expected TransitionPublication(push_pending) to succeed with fresh reservation, got %v", err)
	}

	// A second intent must remain blocked past the pre-wait expiry.
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-lock-res-exp-2", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-lock-res-exp-2", patch); err != nil {
		t.Fatal(err)
	}
	intent2Sum := sha256.Sum256([]byte("intent-lock-res-exp-2"))
	secondPub := basePub
	secondPub.ID = "pub-lock-res-exp-2"
	secondPub.RunID = "run-lock-res-exp-2"
	secondPub.IntentDigest = hex.EncodeToString(intent2Sum[:])
	secondPub.HeadBranch = "oap/lock-res-exp-2"
	// ReservePublish uses the supplied instant exactly. BeginPublicationAttempt
	// also adds its own write wait, which can cross the boundary under load.
	if err := st.ReservePublish(ctx, "res-at-boundary", secondPub.RunID, channel, secondPub.IntentDigest, secondPub.Mode, budget, retryAt.Add(time.Hour)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected replacement reservation to include lock wait, got %v", err)
	}
	secondPub.CreatedAt = retryAt.Add(time.Hour - time.Minute)
	secondPub.UpdatedAt = secondPub.CreatedAt
	if _, _, err := st.BeginPublicationAttempt(ctx, secondPub, "res-exp-second", "owner-3", time.Minute, budget, secondPub.CreatedAt); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected second intent to be blocked while contended replacement reservation is <1h old, got %v", err)
	}

	// Verify reacquiring a nearly-expired Chore reservation (+59m59s) refreshes its timestamp
	// so TransitionPublication(push_pending) 2s later succeeds instead of expiring immediately.
	const runID3 = "run-reacq-refresh"
	if err := st.CreateRun(ctx, domain.Run{
		ID: runID3, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, runID3, patch); err != nil {
		t.Fatal(err)
	}
	intent3Sum := sha256.Sum256([]byte("intent-reacq-refresh"))
	reacqPub := basePub
	reacqPub.ID = "pub-reacq-refresh"
	reacqPub.RunID = runID3
	reacqPub.Channel = "ch-reacq-refresh"
	reacqPub.IntentDigest = hex.EncodeToString(intent3Sum[:])
	reacqPub.HeadBranch = "oap/reacq-refresh"
	if _, _, err := st.BeginPublicationAttempt(ctx, reacqPub, "res-reacq-1", "owner-r1", time.Minute, budget, t0); err != nil {
		t.Fatal(err)
	}
	if err := st.ReleasePublicationLock(ctx, reacqPub.ID, "owner-r1"); err != nil {
		t.Fatal(err)
	}
	reacqAt := t0.Add(time.Hour - time.Second)
	reacq, _, err := st.BeginPublicationAttempt(ctx, reacqPub, "res-reacq-2", "owner-r2", time.Minute, budget, reacqAt)
	if err != nil {
		t.Fatalf("reacquire at +59m59s failed: %v", err)
	}
	if reacq.ReservationID != "res-reacq-1" {
		t.Fatalf("expected existing fresh reservation reused, got %q", reacq.ReservationID)
	}
	reacq.State = domain.PublicationStatePushPending
	reacq.ExpectedCommitSHA = strings.Repeat("d", 40)
	if err := st.TransitionPublication(ctx, reacq, "owner-r2", domain.PublicationStateReserved, time.Minute, reacqAt.Add(2*time.Second)); err != nil {
		t.Fatalf("expected TransitionPublication(push_pending) 2s after reacquiring +59m59s reservation to succeed, got %v", err)
	}

	// Verify reusing a standalone Chore reservation created via ReservePublish at t0
	// refreshes its timestamp on BeginPublicationAttempt at +59m59s.
	const runID4 = "run-standalone-res-refresh"
	if err := st.CreateRun(ctx, domain.Run{
		ID: runID4, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, runID4, patch); err != nil {
		t.Fatal(err)
	}
	intent4Sum := sha256.Sum256([]byte("intent-standalone-res-refresh"))
	intent4 := hex.EncodeToString(intent4Sum[:])
	if err := st.ReservePublish(ctx, "res-standalone-1", runID4, "ch-standalone-1", intent4, domain.RunModeChore, budget, t0); err != nil {
		t.Fatalf("ReservePublish failed: %v", err)
	}
	standPub := basePub
	standPub.ID = "pub-standalone-refresh"
	standPub.RunID = runID4
	standPub.Channel = "ch-standalone-1"
	standPub.IntentDigest = intent4
	standPub.HeadBranch = "oap/standalone-refresh"
	standAcq, _, err := st.BeginPublicationAttempt(ctx, standPub, "res-standalone-2", "owner-s1", time.Minute, budget, reacqAt)
	if err != nil {
		t.Fatalf("BeginPublicationAttempt reusing standalone reservation failed: %v", err)
	}
	if standAcq.ReservationID != "res-standalone-1" {
		t.Fatalf("expected standalone reservation reused, got %q", standAcq.ReservationID)
	}
	standAcq.State = domain.PublicationStatePushPending
	standAcq.ExpectedCommitSHA = strings.Repeat("e", 40)
	if err := st.TransitionPublication(ctx, standAcq, "owner-s1", domain.PublicationStateReserved, time.Minute, reacqAt.Add(2*time.Second)); err != nil {
		t.Fatalf("expected TransitionPublication(push_pending) 2s after reusing standalone +59m59s reservation to succeed, got %v", err)
	}
}

func TestRecordPublicationReceiptPreservesConfirmedPRCoordinates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t0 := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-1\n+2\n")
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])
	const runID = "run-sync-pr-keep"
	if err := st.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}
	intent := domain.PublishIntent{
		RunID: runID, Action: domain.GateActionPublish, GateKind: domain.GateKindTaste,
		PatchSHA256: patchSHA, BaseCommit: "abc1234", Publisher: "git-local",
		CanonicalTarget: "org/repo", HeadBranch: "oap/sync-pr-keep", BaseBranch: "main",
		Title: "keep pr coords", Body: "body", Draft: true,
		PolicyDigest: strings.Repeat("a", 64),
	}
	sum := sha256.Sum256([]byte(intent.CanonicalString()))
	digest := hex.EncodeToString(sum[:])
	base := domain.Publication{
		ID: "pub-sync-pr-keep-1", RunID: runID, IntentDigest: digest,
		State: domain.PublicationStatePRPending, Mode: domain.RunModeChore, GateKind: domain.GateKindTaste,
		PolicyDigest: intent.PolicyDigest, CanonicalTarget: intent.CanonicalTarget,
		Publisher: "git-local", Repo: "org/repo", Remote: "org/repo",
		HeadBranch: intent.HeadBranch, BaseBranch: "main", BaseCommit: "abc1234",
		PatchSHA256: patchSHA, ExpectedCommitSHA: strings.Repeat("b", 40), CommitSHA: strings.Repeat("b", 40),
		CommitTimestamp: t0.Format(time.RFC3339), Title: intent.Title, Body: intent.Body, Draft: true,
		PRID: "local-pr-7", PRNumber: 7, PRURL: "https://example.invalid/pr/7", PRDraft: true,
		CreatedAt: t0, UpdatedAt: t0,
	}
	if _, _, err := st.RecordPublicationReceipt(ctx, base); err != nil {
		t.Fatalf("seed pr_pending receipt with PR coords: %v", err)
	}

	newerEmptyPR := base
	newerEmptyPR.ID = "pub-sync-pr-keep-2"
	newerEmptyPR.PRID = ""
	newerEmptyPR.PRNumber = 0
	newerEmptyPR.PRURL = ""
	newerEmptyPR.PRDraft = false
	newerEmptyPR.UpdatedAt = t0.Add(10 * time.Second)
	synced, _, err := st.RecordPublicationReceipt(ctx, newerEmptyPR)
	if err != nil {
		t.Fatalf("sync newer pr_pending receipt without PR coords failed: %v", err)
	}
	if synced.PRID != base.PRID || synced.PRNumber != base.PRNumber || synced.PRURL != base.PRURL || !synced.PRDraft {
		t.Fatalf("expected confirmed PR coords preserved, got %+v", synced)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*domain.Publication)
	}{
		{"pr_id", func(p *domain.Publication) { p.PRID = "local-pr-8" }},
		{"pr_url", func(p *domain.Publication) { p.PRURL = "https://example.invalid/pr/8" }},
		{"pr_number", func(p *domain.Publication) { p.PRNumber = 8 }},
	} {
		conflict := base
		conflict.ID = "pub-sync-pr-conflict-" + tc.name
		conflict.UpdatedAt = t0.Add(20 * time.Second)
		tc.mutate(&conflict)
		if _, _, err := st.RecordPublicationReceipt(ctx, conflict); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked on conflicting %s, got %v", tc.name, err)
		}
	}

	// Advancing to published with PRID only (omitting PRURL/PRNumber) must inherit and replay idempotently.
	pubOmittedPR := base
	pubOmittedPR.ID = "pub-sync-pr-keep-pub"
	pubOmittedPR.State = domain.PublicationStatePublished
	pubOmittedPR.PRURL = ""
	pubOmittedPR.PRNumber = 0
	pubOmittedPR.UpdatedAt = t0.Add(25 * time.Second)
	pubStored, _, err := st.RecordPublicationReceipt(ctx, pubOmittedPR)
	if err != nil {
		t.Fatalf("publish receipt omitting PRURL/PRNumber failed: %v", err)
	}
	if pubStored.PRURL != base.PRURL || pubStored.PRNumber != base.PRNumber {
		t.Fatalf("expected published receipt to inherit PRURL/PRNumber, got %+v", pubStored)
	}
	if pubReplay, created, err := st.RecordPublicationReceipt(ctx, pubOmittedPR); err != nil || created || pubReplay.PRURL != base.PRURL || pubReplay.PRNumber != base.PRNumber {
		t.Fatalf("expected idempotent replay of published receipt with omitted PRURL/PRNumber, created=%v replay=%+v err=%v", created, pubReplay, err)
	}

	// Verify TransitionPublication permits recording discovered PR coordinates on pushed -> pr_pending
	// even after a Chore pacing reservation expires (without extending the lock).
	const runID2 = "run-exp-pushed-pr"
	if err := st.CreateRun(ctx, domain.Run{
		ID: runID2, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, runID2, patch); err != nil {
		t.Fatal(err)
	}
	intent2Sum := sha256.Sum256([]byte("intent-exp-pushed-pr"))
	pushed := domain.Publication{
		ID: "pub-exp-pushed-pr", RunID: runID2, IntentDigest: hex.EncodeToString(intent2Sum[:]),
		State: domain.PublicationStateReserved, Mode: domain.RunModeChore,
		Publisher: "git-local", Channel: "ch-exp-pushed-pr",
		HeadBranch: "oap/exp-pushed-pr", BaseBranch: "main", BaseCommit: "abc1234",
		PatchSHA256: patchSHA, CreatedAt: t0, UpdatedAt: t0,
	}
	acq, _, err := st.BeginPublicationAttempt(ctx, pushed, "res-exp-pushed-pr", "owner-p", 2*time.Hour, &domain.PacingBudget{MaxOutboundPerChannelHour: 1}, t0)
	if err != nil {
		t.Fatal(err)
	}
	acq.State = domain.PublicationStatePushPending
	acq.ExpectedCommitSHA = strings.Repeat("c", 40)
	if err := st.TransitionPublication(ctx, acq, "owner-p", domain.PublicationStateReserved, 2*time.Hour, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	acq.State = domain.PublicationStatePushed
	acq.CommitSHA = strings.Repeat("c", 40)
	if err := st.TransitionPublication(ctx, acq, "owner-p", domain.PublicationStatePushPending, 2*time.Hour, t0.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	acq.State = domain.PublicationStatePRPending
	acq.PRID = "local-pr-9"
	acq.PRNumber = 9
	acq.PRURL = "https://example.invalid/pr/9"
	acq.PRDraft = true
	if err := st.TransitionPublication(ctx, acq, "owner-p", domain.PublicationStatePushed, 2*time.Hour, t0.Add(65*time.Minute)); err != nil {
		t.Fatalf("expected pushed -> pr_pending with confirmed PR coords past Chore reservation expiry to succeed, got %v", err)
	}

	// Verify pre-effect receipts (prepared, reserved, failed) carrying PR coordinates fail closed.
	for _, preState := range []domain.PublicationState{
		domain.PublicationStatePrepared,
		domain.PublicationStateReserved,
		domain.PublicationStateFailed,
	} {
		for _, tc := range []struct {
			name   string
			mutate func(*domain.Publication)
		}{
			{"pr_id", func(p *domain.Publication) { p.PRID = "prior-pr" }},
			{"pr_url", func(p *domain.Publication) { p.PRURL = "https://example.invalid/pr/123" }},
			{"pr_number", func(p *domain.Publication) { p.PRNumber = 123 }},
		} {
			badIntent := intent
			badIntent.HeadBranch = fmt.Sprintf("oap/pe-%s-%s", preState, tc.name)
			badSum := sha256.Sum256([]byte(badIntent.CanonicalString()))
			bad := domain.Publication{
				ID: fmt.Sprintf("pub-pe-%s-%s", preState, tc.name), RunID: runID,
				IntentDigest: hex.EncodeToString(badSum[:]), State: preState,
				Mode: domain.RunModeChore, GateKind: domain.GateKindTaste,
				PolicyDigest: badIntent.PolicyDigest, CanonicalTarget: badIntent.CanonicalTarget,
				Publisher: "git-local", Repo: "org/repo", Remote: "org/repo",
				HeadBranch: badIntent.HeadBranch, BaseBranch: "main", BaseCommit: "abc1234",
				PatchSHA256: patchSHA, Title: badIntent.Title, Body: badIntent.Body, Draft: true,
				CreatedAt: t0, UpdatedAt: t0,
			}
			tc.mutate(&bad)
			if _, _, err := st.RecordPublicationReceipt(ctx, bad); !errors.Is(err, security.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for pre-effect %s receipt with %s, got %v", preState, tc.name, err)
			}
		}
	}
	// Also verify updating an existing clean pre-effect receipt cannot attach PR coordinates.
	cleanIntent := intent
	cleanIntent.HeadBranch = "oap/pe-update-pr"
	cleanSum := sha256.Sum256([]byte(cleanIntent.CanonicalString()))
	cleanPre := domain.Publication{
		ID: "pub-pe-update-pr", RunID: runID,
		IntentDigest: hex.EncodeToString(cleanSum[:]), State: domain.PublicationStatePrepared,
		Mode: domain.RunModeChore, GateKind: domain.GateKindTaste,
		PolicyDigest: cleanIntent.PolicyDigest, CanonicalTarget: cleanIntent.CanonicalTarget,
		Publisher: "git-local", Repo: "org/repo", Remote: "org/repo",
		HeadBranch: cleanIntent.HeadBranch, BaseBranch: "main", BaseCommit: "abc1234",
		PatchSHA256: patchSHA, Title: cleanIntent.Title, Body: cleanIntent.Body, Draft: true,
		CreatedAt: t0, UpdatedAt: t0,
	}
	if _, _, err := st.RecordPublicationReceipt(ctx, cleanPre); err != nil {
		t.Fatalf("seed clean prepared receipt failed: %v", err)
	}
	cleanPre.ID = "pub-pe-update-pr-2"
	cleanPre.State = domain.PublicationStateFailed
	cleanPre.PRID = "prior-pr"
	cleanPre.UpdatedAt = t0.Add(time.Second)
	if _, _, err := st.RecordPublicationReceipt(ctx, cleanPre); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when updating pre-effect receipt with PRID, got %v", err)
	}
}

func TestRecordPublicationReceiptEqualTimestampNoRegression(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t0 := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-1\n+2\n")
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])
	const runID = "run-eq-ts"
	if err := st.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: t0, UpdatedAt: t0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}
	intent := domain.PublishIntent{
		RunID: runID, Action: domain.GateActionPublish, GateKind: domain.GateKindTaste,
		PatchSHA256: patchSHA, BaseCommit: "abc1234", Publisher: "git-local",
		CanonicalTarget: "org/repo", HeadBranch: "oap/eq-ts", BaseBranch: "main",
		Title: "eq ts", Body: "body", Draft: true,
		PolicyDigest: strings.Repeat("a", 64),
	}
	sum := sha256.Sum256([]byte(intent.CanonicalString()))
	digest := hex.EncodeToString(sum[:])
	recon := domain.Publication{
		ID: "pub-eq-ts-1", RunID: runID, IntentDigest: digest,
		State: domain.PublicationStateReconciliationRequired, Mode: domain.RunModeCraft, GateKind: domain.GateKindTaste,
		PolicyDigest: intent.PolicyDigest, CanonicalTarget: intent.CanonicalTarget,
		Publisher: "git-local", Repo: "org/repo", Remote: "org/repo",
		HeadBranch: intent.HeadBranch, BaseBranch: "main", BaseCommit: "abc1234",
		PatchSHA256: patchSHA, ExpectedCommitSHA: strings.Repeat("b", 40), CommitSHA: strings.Repeat("b", 40),
		CommitTimestamp: t0.Format(time.RFC3339), Title: intent.Title, Body: intent.Body, Draft: true,
		LastError: "remote_head_changed", CreatedAt: t0, UpdatedAt: t0,
	}
	if _, _, err := st.RecordPublicationReceipt(ctx, recon); err != nil {
		t.Fatalf("seed reconciliation_required failed: %v", err)
	}

	// Same-timestamp cross-state transition from reconciliation_required -> pr_pending must fail closed.
	prSameTS := recon
	prSameTS.ID = "pub-eq-ts-2"
	prSameTS.State = domain.PublicationStatePRPending
	prSameTS.LastError = "ambiguous push"
	if _, _, err := st.RecordPublicationReceipt(ctx, prSameTS); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked on equal-timestamp reconciliation_required -> pr_pending, got %v", err)
	}

	// Strictly newer (+1ns) pr_pending omitting ExpectedCommitSHA inherits it and replays idempotently.
	prNewer := prSameTS
	prNewer.ExpectedCommitSHA = ""
	prNewer.UpdatedAt = t0.Add(time.Nanosecond)
	stored, _, err := st.RecordPublicationReceipt(ctx, prNewer)
	if err != nil {
		t.Fatalf("expected strictly newer +1ns reconciliation_required -> pr_pending to succeed, got %v", err)
	}
	if stored.ExpectedCommitSHA != recon.ExpectedCommitSHA {
		t.Fatalf("expected ExpectedCommitSHA inherited, got %q", stored.ExpectedCommitSHA)
	}
	if _, _, err := st.RecordPublicationReceipt(ctx, recon); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked replaying older reconciliation_required receipt, got %v", err)
	}

	// Identical cross-host replay (matching OriginPublicationID, omitted ExpectedCommitSHA, and UpdatedAt) succeeds idempotently.
	if replay, created, err := st.RecordPublicationReceipt(ctx, prNewer); err != nil || created || replay.ID != stored.ID || replay.OriginPublicationID != "pub-eq-ts-2" || replay.ExpectedCommitSHA != recon.ExpectedCommitSHA {
		t.Fatalf("expected idempotent cross-host replay, created=%v replay=%+v err=%v", created, replay, err)
	}

	// Verification evidence bound to a different patch_sha256 or base_commit must fail closed.
	for _, tc := range []struct {
		name string
		ev   domain.VerifyEvidence
	}{
		{"mismatched_patch", domain.VerifyEvidence{Verified: true, Runner: "docker", Command: "go test ./...", BaseCommit: recon.BaseCommit, PatchSHA256: strings.Repeat("9", 64)}},
		{"mismatched_base", domain.VerifyEvidence{Verified: true, Runner: "docker", Command: "go test ./...", BaseCommit: strings.Repeat("9", 40), PatchSHA256: recon.PatchSHA256}},
	} {
		badEv := prNewer
		badEv.ID = "pub-eq-ts-badev-" + tc.name
		badEv.Verified = true
		badEv.VerifyEvidence = tc.ev
		badEv.UpdatedAt = t0.Add(time.Second)
		if _, _, err := st.RecordPublicationReceipt(ctx, badEv); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for %s, got %v", tc.name, err)
		}
	}

	// Negative local clock skew on BeginPublicationAttempt and TransitionPublication strictly advances UpdatedAt.
	skewNow := t0.Add(-time.Hour)
	acq, _, err := st.BeginPublicationAttempt(ctx, stored, "res-eq-ts", "owner-eq", time.Minute, nil, skewNow)
	if err != nil {
		t.Fatalf("BeginPublicationAttempt under negative clock skew failed: %v", err)
	}
	if !acq.UpdatedAt.After(stored.UpdatedAt) {
		t.Fatalf("expected BeginPublicationAttempt to strictly advance UpdatedAt past %v, got %v", stored.UpdatedAt, acq.UpdatedAt)
	}
	acq.UpdatedAt = skewNow
	if err := st.TransitionPublication(ctx, acq, "owner-eq", domain.PublicationStatePRPending, time.Minute, skewNow); err != nil {
		t.Fatalf("TransitionPublication under negative clock skew failed: %v", err)
	}
	after, found, err := st.GetPublicationByID(ctx, stored.ID)
	if err != nil || !found || !after.UpdatedAt.After(acq.UpdatedAt) {
		// Note: acq.UpdatedAt was mutated to skewNow above, compare against stored.UpdatedAt.Add(time.Nanosecond)
		t.Fatalf("expected persisted UpdatedAt > stored+1ns under skew, found=%v after=%+v err=%v", found, after, err)
	}
	if !after.UpdatedAt.After(stored.UpdatedAt.Add(time.Nanosecond)) {
		t.Fatalf("expected TransitionPublication to strictly advance UpdatedAt past %v, got %v", stored.UpdatedAt.Add(time.Nanosecond), after.UpdatedAt)
	}
}

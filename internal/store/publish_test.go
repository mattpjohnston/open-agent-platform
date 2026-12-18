package store_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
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

func TestSQLiteSchemaUserVersionMigrationAndForwardCompatFailClosed(t *testing.T) {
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

	// Verify PRAGMA user_version is 5 and test forward-incompatible newer DB fails closed.
	checkDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var ver int
	if err := checkDB.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&ver); err != nil {
		t.Fatal(err)
	}
	if ver != 5 {
		t.Fatalf("expected PRAGMA user_version == 5, got %d", ver)
	}
	if _, err := checkDB.ExecContext(ctx, `PRAGMA user_version = 999`); err != nil {
		t.Fatal(err)
	}
	_ = checkDB.Close()

	if _, err := store.OpenSQLite(stateDir, nil); err == nil {
		t.Fatal("expected OpenSQLite to fail closed on newer unsupported PRAGMA user_version=999")
	}

	// Verify incremental upgrades starting from v1, v2, v3, and v4 fixtures all reach v5 cleanly.
	for _, startVer := range []int{1, 2, 3, 4} {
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
			if gotVer != 5 {
				t.Fatalf("expected v%d -> v5, got v%d", startVer, gotVer)
			}
		})
	}
}

func TestAtomicCreateGateIfCapacityAndReservePublishBarriers(t *testing.T) {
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
			}, domain.RunModeChore, budget, now)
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
	if err := st.TransitionPublication(ctx, badTrans, "owner-intruder", domain.PublicationStateReserved, 5*time.Minute); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected wrong lock owner to be rejected, got %v", err)
	}
	if err := st.TransitionPublication(ctx, badTrans, winOwner, domain.PublicationStatePrepared, 5*time.Minute); !errors.Is(err, security.ErrGateBlocked) {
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
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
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
	if err := st.TransitionPublication(ctx, created, "owner-rd-1", domain.PublicationStateReserved, 5*time.Minute); err != nil {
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
	if cnt, err := st.CountOutboundEventsSince(ctx, "ch-bound-res", t0.Add(time.Hour-time.Second).Add(-time.Hour)); err != nil || cnt != 1 {
		t.Fatalf("expected reservation at T0 to count at T0+59m59s, got cnt=%d err=%v", cnt, err)
	}
	if cnt, err := st.CountOutboundEventsSince(ctx, "ch-bound-res", t0.Add(time.Hour).Add(-time.Hour)); err != nil || cnt != 0 {
		t.Fatalf("expected reservation at T0 to expire at exact T0+1h, got cnt=%d err=%v", cnt, err)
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
		CreatedAt:    t0.Add(time.Hour),
		UpdatedAt:    t0.Add(time.Hour),
	}, "res-bound-res-2", "owner-bound-res-2", 5*time.Minute, budget, t0.Add(time.Hour)); err != nil {
		t.Fatalf("expected Chore publish at exact T0+1h after prior reservation to succeed, got %v", err)
	}
}

func TestBeginPublicationAttemptSerializesAgainstConcurrentPrune(t *testing.T) {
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
	}, domain.RunModeCraft, nil, now); err == nil {
		t.Fatal("expected publish gate admission to fail when stored diff was concurrently pruned")
	}
}

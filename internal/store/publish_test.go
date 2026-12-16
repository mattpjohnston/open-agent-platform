package store_test

import (
	"context"
	"database/sql"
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

	// Verify PRAGMA user_version is >= 2 and test forward-incompatible newer DB fails closed.
	checkDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var ver int
	if err := checkDB.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&ver); err != nil {
		t.Fatal(err)
	}
	if ver < 2 {
		t.Fatalf("expected PRAGMA user_version >= 2, got %d", ver)
	}
	if _, err := checkDB.ExecContext(ctx, `PRAGMA user_version = 999`); err != nil {
		t.Fatal(err)
	}
	_ = checkDB.Close()

	if _, err := store.OpenSQLite(stateDir, nil); err == nil {
		t.Fatal("expected OpenSQLite to fail closed on newer unsupported PRAGMA user_version=999")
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

package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver (zero CGO).

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	currentSQLiteSchemaVersion = 11

	sqliteSchema = `
CREATE TABLE IF NOT EXISTS runs (
	id TEXT PRIMARY KEY,
	parent_run_id TEXT NOT NULL DEFAULT '',
	depth INTEGER NOT NULL DEFAULT 0,
	worker_id TEXT NOT NULL DEFAULT '',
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
CREATE TABLE IF NOT EXISTS events (
	id TEXT NOT NULL,
	run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
	seq INTEGER NOT NULL,
	type TEXT NOT NULL,
	ts_ns INTEGER NOT NULL,
	summary TEXT NOT NULL DEFAULT '',
	metadata_json TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (run_id, seq)
);
CREATE TABLE IF NOT EXISTS diffs (
	run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
	patch BLOB NOT NULL,
	updated_at_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_at_ns DESC, id DESC);
CREATE TABLE IF NOT EXISTS gates (
	id TEXT PRIMARY KEY,
	run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
	kind TEXT NOT NULL,
	decision TEXT NOT NULL,
	assignee TEXT NOT NULL DEFAULT '',
	channel TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	resolution_note TEXT NOT NULL DEFAULT '',
	metadata_json TEXT NOT NULL DEFAULT '',
	created_at_ns INTEGER NOT NULL,
	resolved_at_ns INTEGER NOT NULL DEFAULT 0,
	resolved_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_gates_decision_assignee ON gates(decision, assignee, created_at_ns DESC);
CREATE INDEX IF NOT EXISTS idx_gates_run ON gates(run_id, created_at_ns DESC);
CREATE TABLE IF NOT EXISTS outbound_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	channel TEXT NOT NULL,
	kind TEXT NOT NULL,
	run_id TEXT NOT NULL DEFAULT '',
	ts_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_outbound_channel_ts ON outbound_events(channel, ts_ns DESC);
CREATE TABLE IF NOT EXISTS schedules (
	id TEXT PRIMARY KEY,
	cron TEXT NOT NULL,
	repos_json TEXT NOT NULL,
	mode TEXT NOT NULL,
	harness TEXT NOT NULL,
	command_json TEXT NOT NULL,
	labels_json TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	last_run_at_ns INTEGER NOT NULL DEFAULT 0,
	created_at_ns INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS steer_messages (
	id TEXT NOT NULL,
	run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
	seq INTEGER NOT NULL,
	author TEXT NOT NULL,
	content TEXT NOT NULL,
	created_at_ns INTEGER NOT NULL,
	PRIMARY KEY (run_id, seq)
);
CREATE TABLE IF NOT EXISTS webhook_deliveries (
	source TEXT NOT NULL,
	delivery_id TEXT NOT NULL,
	received_at_ns INTEGER NOT NULL,
	PRIMARY KEY (source, delivery_id)
);
CREATE TABLE IF NOT EXISTS queued_jobs (
	run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
	mode TEXT NOT NULL,
	repo TEXT NOT NULL,
	harness TEXT NOT NULL,
	command_json TEXT NOT NULL,
	prompt TEXT NOT NULL DEFAULT '',
	required_labels_json TEXT NOT NULL DEFAULT '',
	env_json TEXT NOT NULL DEFAULT '',
	state TEXT NOT NULL,
	lease_id TEXT NOT NULL DEFAULT '',
	worker_id TEXT NOT NULL DEFAULT '',
	enqueued_at_ns INTEGER NOT NULL,
	leased_at_ns INTEGER NOT NULL DEFAULT 0,
	cancel_requested INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_queued_jobs_state ON queued_jobs(state, enqueued_at_ns ASC, run_id ASC);
CREATE TABLE IF NOT EXISTS schedule_claims (
	schedule_id TEXT NOT NULL,
	minute_unix INTEGER NOT NULL,
	claimed_at_ns INTEGER NOT NULL,
	PRIMARY KEY (schedule_id, minute_unix)
);
CREATE TABLE IF NOT EXISTS run_snapshots (
	run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
	repo TEXT NOT NULL,
	base_commit TEXT NOT NULL,
	mode TEXT NOT NULL,
	harness TEXT NOT NULL,
	runner TEXT NOT NULL DEFAULT '',
	command_json TEXT NOT NULL,
	prompt TEXT NOT NULL DEFAULT '',
	verify_cmd TEXT NOT NULL DEFAULT '',
	repo_config_json TEXT NOT NULL DEFAULT '',
	recorded_at_ns INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS bench_reports (
	id TEXT PRIMARY KEY,
	source_run_id TEXT NOT NULL,
	repo TEXT NOT NULL,
	base_commit TEXT NOT NULL,
	overall_verdict TEXT NOT NULL,
	report_json TEXT NOT NULL,
	created_at_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bench_reports_created ON bench_reports(created_at_ns DESC, id DESC);
`

	sqliteMigrationV2 = `
CREATE TABLE IF NOT EXISTS publish_reservations (
	id TEXT PRIMARY KEY,
	run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
	channel TEXT NOT NULL,
	intent_digest TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	created_at_ns INTEGER NOT NULL,
	updated_at_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_publish_res_channel_status_ts ON publish_reservations(channel, status, created_at_ns DESC);
CREATE TABLE IF NOT EXISTS auth_revocations (
	namespace TEXT NOT NULL,
	token_key TEXT NOT NULL,
	exp_unix INTEGER NOT NULL,
	PRIMARY KEY (namespace, token_key)
);
CREATE INDEX IF NOT EXISTS idx_auth_revocations_ns_exp ON auth_revocations(namespace, exp_unix);
`

	sqliteMigrationV3 = `
CREATE TABLE IF NOT EXISTS publications (
	id TEXT PRIMARY KEY,
	run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
	intent_digest TEXT NOT NULL UNIQUE,
	state TEXT NOT NULL,
	mode TEXT NOT NULL,
	publisher TEXT NOT NULL,
	channel TEXT NOT NULL DEFAULT '',
	repo TEXT NOT NULL DEFAULT '',
	remote TEXT NOT NULL DEFAULT '',
	head_branch TEXT NOT NULL,
	base_branch TEXT NOT NULL,
	base_commit TEXT NOT NULL,
	patch_sha256 TEXT NOT NULL,
	expected_commit_sha TEXT NOT NULL DEFAULT '',
	commit_sha TEXT NOT NULL DEFAULT '',
	commit_timestamp TEXT NOT NULL DEFAULT '',
	title TEXT NOT NULL DEFAULT '',
	body TEXT NOT NULL DEFAULT '',
	draft INTEGER NOT NULL DEFAULT 1,
	reservation_id TEXT NOT NULL DEFAULT '',
	pr_id TEXT NOT NULL DEFAULT '',
	pr_number INTEGER NOT NULL DEFAULT 0,
	pr_url TEXT NOT NULL DEFAULT '',
	pr_draft INTEGER NOT NULL DEFAULT 0,
	verified INTEGER NOT NULL DEFAULT 0,
	verify_evidence_json TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	created_at_ns INTEGER NOT NULL,
	updated_at_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_publications_run ON publications(run_id, updated_at_ns DESC);
`

	sqliteMigrationV4 = `
CREATE TABLE IF NOT EXISTS bench_variant_diffs (
	bench_id TEXT NOT NULL,
	variant TEXT NOT NULL,
	patch BLOB NOT NULL,
	updated_at_ns INTEGER NOT NULL,
	PRIMARY KEY (bench_id, variant)
);
`

	sqliteMigrationV5 = `
UPDATE publish_reservations
SET status='released', updated_at_ns=created_at_ns
WHERE status='reserved' AND intent_digest != ''
  AND id NOT IN (
    SELECT keep_id FROM (
      SELECT COALESCE(
        (SELECT p.reservation_id FROM publications p
         WHERE p.intent_digest = pr.intent_digest
           AND p.reservation_id != ''
           AND EXISTS (
             SELECT 1 FROM publish_reservations pr2
             WHERE pr2.id = p.reservation_id AND pr2.status = 'reserved'
           )
         LIMIT 1),
        (SELECT pr3.id FROM publish_reservations pr3
         WHERE pr3.intent_digest = pr.intent_digest AND pr3.status = 'reserved'
         ORDER BY pr3.created_at_ns DESC, pr3.id DESC LIMIT 1)
      ) AS keep_id
      FROM publish_reservations pr
      WHERE pr.status='reserved' AND pr.intent_digest != ''
      GROUP BY pr.intent_digest
    )
  );
CREATE UNIQUE INDEX IF NOT EXISTS idx_publish_res_active_intent
	ON publish_reservations(intent_digest)
	WHERE status='reserved' AND intent_digest != '';
`

	sqliteMigrationV7 = `
CREATE TABLE IF NOT EXISTS worker_states (
	worker_id TEXT PRIMARY KEY,
	draining INTEGER NOT NULL DEFAULT 0,
	updated_at_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_status_created ON runs(status, created_at_ns DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_runs_mode_created ON runs(mode, created_at_ns DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_runs_repo_created ON runs(repo, created_at_ns DESC, id DESC);
`

	sqliteMigrationV8 = `
CREATE TABLE IF NOT EXISTS craft_sessions (
	id TEXT PRIMARY KEY,
	repo_root TEXT NOT NULL,
	base_commit TEXT NOT NULL,
	mode TEXT NOT NULL,
	harness TEXT NOT NULL,
	model TEXT NOT NULL DEFAULT '',
	billing_source TEXT NOT NULL,
	status TEXT NOT NULL,
	head_entry_id TEXT NOT NULL DEFAULT '',
	worktree_path TEXT NOT NULL DEFAULT '',
	native_session_id TEXT NOT NULL DEFAULT '',
	source_session_id TEXT NOT NULL DEFAULT '',
	source_entry_id TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_craft_sessions_updated ON craft_sessions(updated_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS craft_entries (
	id TEXT NOT NULL,
	session_id TEXT NOT NULL REFERENCES craft_sessions(id) ON DELETE CASCADE,
	parent_id TEXT NOT NULL DEFAULT '',
	seq INTEGER NOT NULL,
	kind TEXT NOT NULL,
	payload_json TEXT NOT NULL,
	context_edit_target_id TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	PRIMARY KEY (session_id, id),
	UNIQUE (session_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_craft_entries_session_seq ON craft_entries(session_id, seq ASC);
CREATE INDEX IF NOT EXISTS idx_craft_entries_parent ON craft_entries(session_id, parent_id);
CREATE TABLE IF NOT EXISTS craft_checkpoints (
	id TEXT PRIMARY KEY,
	session_id TEXT NOT NULL REFERENCES craft_sessions(id) ON DELETE CASCADE,
	entry_id TEXT NOT NULL,
	base_commit TEXT NOT NULL,
	diff_sha256 TEXT NOT NULL,
	diff_bytes INTEGER NOT NULL,
	patch BLOB NOT NULL DEFAULT x'',
	verify_status TEXT NOT NULL,
	stagnation_fp TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_craft_checkpoints_session_created ON craft_checkpoints(session_id, created_at DESC, id DESC);
`

	sqliteMigrationV9 = `
CREATE TABLE IF NOT EXISTS routing_claims (
	claim_id TEXT PRIMARY KEY,
	provider_key TEXT NOT NULL,
	run_id TEXT DEFAULT '',
	role TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_routing_claims_provider_expires ON routing_claims(provider_key, expires_at);
`

	sqliteMigrationV10 = `
CREATE TABLE IF NOT EXISTS session_triage (
	session_id TEXT PRIMARY KEY,
	manual_bucket TEXT NOT NULL DEFAULT '',
	pinned_skills_json TEXT NOT NULL DEFAULT '[]',
	baro_report_json TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS session_review_comments (
	id TEXT PRIMARY KEY,
	session_id TEXT NOT NULL,
	diff_scope TEXT NOT NULL,
	file_path TEXT NOT NULL,
	line_start INTEGER NOT NULL,
	line_end INTEGER NOT NULL,
	hunk_header TEXT NOT NULL DEFAULT '',
	body TEXT NOT NULL,
	consumed_by_entry_id TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_review_comments_session ON session_review_comments(session_id, created_at ASC, id ASC);
CREATE TABLE IF NOT EXISTS session_permissions (
	id TEXT PRIMARY KEY,
	session_id TEXT NOT NULL,
	tool_name TEXT NOT NULL,
	summary TEXT NOT NULL,
	arguments_redacted TEXT NOT NULL DEFAULT '',
	decision TEXT NOT NULL,
	decided_by TEXT NOT NULL DEFAULT '',
	decided_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_permissions_session ON session_permissions(session_id, created_at ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_events_review_run_seq ON events(run_id, seq ASC) WHERE type = 'review';
CREATE TABLE IF NOT EXISTS session_secret_prompts (
	id TEXT PRIMARY KEY,
	session_id TEXT NOT NULL,
	key_name TEXT NOT NULL,
	purpose TEXT NOT NULL,
	status TEXT NOT NULL,
	created_at TEXT NOT NULL,
	resolved_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_session_secret_prompts_session ON session_secret_prompts(session_id, created_at ASC, id ASC);
CREATE TABLE IF NOT EXISTS push_subscriptions (
	id TEXT PRIMARY KEY,
	endpoint_hash TEXT NOT NULL UNIQUE,
	endpoint TEXT NOT NULL,
	p256dh TEXT NOT NULL,
	auth TEXT NOT NULL,
	created_at TEXT NOT NULL
);
`

	sqliteMigrationV11 = `
CREATE VIRTUAL TABLE IF NOT EXISTS session_memory_fts USING fts5(
	session_id UNINDEXED,
	entry_id UNINDEXED,
	repo_root UNINDEXED,
	kind UNINDEXED,
	content
);
CREATE TABLE IF NOT EXISTS session_touched_files (
	session_id TEXT NOT NULL,
	repo_root TEXT NOT NULL,
	file_path TEXT NOT NULL,
	commit_sha TEXT NOT NULL DEFAULT '',
	touched_at INTEGER NOT NULL,
	PRIMARY KEY (session_id, file_path)
);
CREATE INDEX IF NOT EXISTS idx_session_touched_files_repo_path
	ON session_touched_files(repo_root, file_path, touched_at DESC);
CREATE INDEX IF NOT EXISTS idx_session_touched_files_session
	ON session_touched_files(session_id, touched_at DESC);
CREATE TABLE IF NOT EXISTS session_memory_backfill (
	scope TEXT PRIMARY KEY,
	last_rowid INTEGER NOT NULL DEFAULT 0,
	target_rowid INTEGER NOT NULL DEFAULT 0,
	done INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL DEFAULT 0
);
`
)

// SQLiteStore implements Store using pure-Go SQLite WAL plus per-run JSONL
// transcripts and patch artifacts checked by SecretBackstop.
type SQLiteStore struct {
	db       *sql.DB
	stateDir string
	dbPath   string
	runsDir  string
	readOnly bool
	backstop *security.SecretBackstop
	mu       sync.Mutex
}

var _ Store = (*SQLiteStore)(nil)

func validateStateDirNoSymlinks(absState string, requireExistingDB bool) error {
	root, err := os.OpenRoot(absState)
	if err != nil {
		if !requireExistingDB && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if requireExistingDB && errors.Is(err, os.ErrNotExist) {
			return security.InvalidInputError("sqlite database does not exist in state directory")
		}
		return security.SymlinkBlockedError("cannot open state directory")
	}
	defer func() { _ = root.Close() }()

	if dbInfo, lerr := root.Lstat("oap.db"); lerr == nil {
		if dbInfo.Mode()&os.ModeSymlink != 0 || !dbInfo.Mode().IsRegular() {
			return security.SymlinkBlockedError("sqlite database path must be a regular file")
		}
	} else if requireExistingDB {
		return security.InvalidInputError("sqlite database does not exist in state directory")
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return security.SymlinkBlockedError("cannot inspect sqlite database path")
	}

	if runsInfo, lerr := root.Lstat("runs"); lerr == nil {
		if runsInfo.Mode()&os.ModeSymlink != 0 || !runsInfo.IsDir() {
			return security.SymlinkBlockedError("runs artifact directory must not be a symlink")
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return security.SymlinkBlockedError("cannot inspect runs artifact directory")
	}

	if _, err := inspectSQLiteSidecars(root); err != nil {
		return err
	}
	return nil
}

var sqliteSidecarNames = []string{"oap.db-wal", "oap.db-shm", "oap.db-journal"}

// inspectSQLiteSidecars validates every SQLite journal/WAL sidecar entry (never returning early)
// so a symlinked or special sidecar fails closed even when an earlier sidecar is a regular file.
func inspectSQLiteSidecars(stateRoot *os.Root) (anyPresent bool, err error) {
	for _, sidecar := range sqliteSidecarNames {
		scInfo, lerr := stateRoot.Lstat(sidecar)
		if lerr == nil {
			if scInfo.Mode()&os.ModeSymlink != 0 || !scInfo.Mode().IsRegular() {
				return false, security.SymlinkBlockedError("sqlite sidecar path must not be a symlink")
			}
			anyPresent = true
			continue
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return false, security.SymlinkBlockedError("cannot inspect sqlite sidecar path")
		}
	}
	return anyPresent, nil
}

// isSQLiteWALFormat returns true strictly when oap.db is a regular SQLite 3 database whose
// 100-byte header declares WAL file format write/read versions (bytes 18==2 && 19==2).
// Rollback-journal databases return false so SQLite-coordinated mode=ro reads handle hot
// journals and active rollback writers safely without bypassing locking or recovery.
func isSQLiteWALFormat(stateRoot *os.Root, expectedInfo os.FileInfo) (bool, error) {
	f, err := stateRoot.Open("oap.db")
	if err != nil {
		return false, security.SymlinkBlockedError("cannot inspect sqlite database header")
	}
	defer func() { _ = f.Close() }()
	actualInfo, serr := f.Stat()
	if serr != nil || !actualInfo.Mode().IsRegular() || !os.SameFile(expectedInfo, actualInfo) {
		return false, security.SymlinkBlockedError("sqlite database path must be a regular file")
	}
	var hdr [20]byte
	n, rerr := io.ReadFull(f, hdr[:])
	if rerr != nil {
		if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read sqlite database header")
	}
	if n < 20 || !bytes.Equal(hdr[:16], []byte("SQLite format 3\x00")) {
		return false, nil
	}
	return hdr[18] == 2 && hdr[19] == 2, nil
}

// OpenSQLite initializes or opens a WAL-mode SQLite store and run artifact directory under stateDir.
func OpenSQLite(stateDir string, backstop *security.SecretBackstop) (*SQLiteStore, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, security.InvalidInputError("state directory must not be empty")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	absState, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot resolve state directory")
	}
	if err := validateStateDirNoSymlinks(absState, false); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absState, 0o700); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot prepare state directory")
	}
	_ = os.Chmod(absState, 0o700) //nolint:gosec // owner-only directory requires execute bit 0o700 (2026-12-10)
	runsDir := filepath.Join(absState, "runs")
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot prepare state directory")
	}
	_ = os.Chmod(runsDir, 0o700) //nolint:gosec // owner-only directory requires execute bit 0o700 (2026-12-10)

	dbPath := filepath.Join(absState, "oap.db")
	dbf, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // creates owner-only SQLite database inside validated stateDir (2026-12-09)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot prepare sqlite file")
	}
	_ = dbf.Close()
	_ = os.Chmod(dbPath, 0o600)

	dsn := (&url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(dbPath),
		RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)&_txlock=immediate",
	}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot open sqlite database")
	}
	db.SetMaxOpenConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := execSchemaInitTxWithRetry(ctx, db); err != nil {
		_ = db.Close()
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot initialize sqlite schema")
	}
	// Ensure targeted control_meta partial index exists even on pre-existing v10 databases.
	_, _ = db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_events_review_run_seq ON events(run_id, seq ASC) WHERE type = 'review'`)
	if err := ensureWave2Tables(ctx, db); err != nil {
		_ = db.Close()
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot initialize wave2 sqlite tables")
	}
	// Ensure resumable backfill cursor table exists even on databases created at v11 before this table was added.
	_, _ = db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS session_memory_backfill (
		scope TEXT PRIMARY KEY,
		last_rowid INTEGER NOT NULL DEFAULT 0,
		target_rowid INTEGER NOT NULL DEFAULT 0,
		done INTEGER NOT NULL DEFAULT 0,
		updated_at INTEGER NOT NULL DEFAULT 0
	)`)

	st := &SQLiteStore{
		db:       db,
		stateDir: absState,
		dbPath:   dbPath,
		runsDir:  runsDir,
		backstop: backstop,
	}
	// Run resumable keyset-batched FTS5/touched-files backfill strictly OUTSIDE the
	// 10s schema open transaction with per-batch timeouts and bounded memory.
	if err := st.runPendingSessionMemoryBackfill(context.Background()); err != nil {
		_ = db.Close()
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot backfill session memory index")
	}
	return st, nil
}

// OpenSQLiteExisting opens an existing SQLite store under stateDir strictly in mode=rw
// without creating directories or files, changing permissions, or running schema migrations.
// Fails closed if the database is missing, symlinked, or has an incompatible schema version.
func OpenSQLiteExisting(stateDir string, backstop *security.SecretBackstop) (*SQLiteStore, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, security.InvalidInputError("state directory must not be empty")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	absState, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot resolve state directory")
	}
	if err := validateStateDirNoSymlinks(absState, true); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(absState, "oap.db")

	dsn := (&url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(dbPath),
		RawQuery: "mode=rw&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_txlock=immediate",
	}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot open existing sqlite database")
	}
	db.SetMaxOpenConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot open existing sqlite database")
	}
	if err := validateExistingSQLiteSchemaV5(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &SQLiteStore{
		db:       db,
		stateDir: absState,
		dbPath:   dbPath,
		runsDir:  filepath.Join(absState, "runs"),
		backstop: backstop,
	}, nil
}

// OpenSQLiteReadOnly opens an existing SQLite store strictly read-only without creating directories,
// modifying permissions, running schema migrations, or creating WAL/SHM sidecars for idle databases.
func OpenSQLiteReadOnly(stateDir string, backstop *security.SecretBackstop) (*SQLiteStore, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, security.InvalidInputError("state directory must not be empty")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	absState, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot resolve state directory")
	}
	if err := validateStateDirNoSymlinks(absState, true); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(absState, "oap.db")

	st := &SQLiteStore{
		stateDir: absState,
		dbPath:   dbPath,
		runsDir:  filepath.Join(absState, "runs"),
		readOnly: true,
		backstop: backstop,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := st.withReadOnlyConn(ctx, false, func(db *sql.DB) error {
		var schemaVer int
		return db.QueryRowContext(ctx, `PRAGMA schema_version`).Scan(&schemaVer)
	}); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot query sqlite database read-only")
	}
	return st, nil
}

func (s *SQLiteStore) withReadOnlyConn(ctx context.Context, allowVacuum bool, fn func(*sql.DB) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.readOnly && s.db != nil {
		return fn(s.db)
	}
	if s.stateDir == "" || s.dbPath == "" {
		return security.InvalidInputError("sqlite store is not open")
	}
	stateRoot, err := os.OpenRoot(s.stateDir)
	if err != nil {
		return security.SymlinkBlockedError("cannot open state directory")
	}
	defer func() { _ = stateRoot.Close() }()

	queryOnlyParam := "&_pragma=query_only(ON)"
	if allowVacuum {
		queryOnlyParam = ""
	}

	sidecarsBefore, scErr := inspectSQLiteSidecars(stateRoot)
	if scErr != nil {
		return scErr
	}
	info1, statErr1 := stateRoot.Lstat("oap.db")
	if statErr1 != nil || info1.Mode()&os.ModeSymlink != 0 || !info1.Mode().IsRegular() {
		return security.SymlinkBlockedError("sqlite database path must be a regular file")
	}
	isWAL, walHdrErr := isSQLiteWALFormat(stateRoot, info1)
	if walHdrErr != nil {
		return walHdrErr
	}

	// Restrict the speculative mode=ro&immutable=1 optimization strictly to cleanly closed
	// idle WAL databases (bytes 18==2 && 19==2, zero -wal/-shm/-journal sidecars).
	// Rollback-journal databases always use SQLite-coordinated mode=ro so hot journals and
	// active rollback writers are handled with full ACID locking and recovery.
	if isWAL && !sidecarsBefore {
		immDSN := (&url.URL{
			Scheme:   "file",
			Path:     filepath.ToSlash(s.dbPath),
			RawQuery: "mode=ro&immutable=1" + queryOnlyParam,
		}).String()
		db, openErr := sql.Open("sqlite", immDSN)
		if openErr == nil {
			db.SetMaxOpenConns(1)
			fnErr := fn(db)
			_ = db.Close()

			info2, statErr2 := stateRoot.Lstat("oap.db")
			if statErr2 != nil || info2.Mode()&os.ModeSymlink != 0 || !info2.Mode().IsRegular() {
				return security.SymlinkBlockedError("sqlite database path changed or became invalid during read")
			}
			sidecarsAfter, scErr2 := inspectSQLiteSidecars(stateRoot)
			if scErr2 != nil {
				return scErr2
			}
			unchanged := !sidecarsAfter &&
				os.SameFile(info1, info2) &&
				info1.Size() == info2.Size() &&
				info1.ModTime().Equal(info2.ModTime())
			if unchanged {
				return fnErr
			}
		}
	}

	// Live / rollback-journal SQLite-coordinated path: revalidate stateDir before fallback.
	if err := validateStateDirNoSymlinks(s.stateDir, true); err != nil {
		return err
	}
	liveDSN := (&url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(s.dbPath),
		RawQuery: "mode=ro&_pragma=busy_timeout(5000)" + queryOnlyParam,
	}).String()
	db, err := sql.Open("sqlite", liveDSN)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot open sqlite database read-only")
	}
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()
	return fn(db)
}

func execSchemaInitTxWithRetry(ctx context.Context, db *sql.DB) error {
	for {
		conn, err := db.Conn(ctx)
		if err != nil {
			if isSQLiteBusyErr(err) {
				if waitErr := sleepBusyContext(ctx); waitErr != nil {
					return err
				}
				continue
			}
			return err
		}

		retry, initErr := runSchemaInitOnConn(ctx, conn)
		_ = conn.Close()
		if initErr == nil {
			return nil
		}
		if retry && isSQLiteBusyErr(initErr) {
			if waitErr := sleepBusyContext(ctx); waitErr != nil {
				return initErr
			}
			continue
		}
		return initErr
	}
}

func runSchemaInitOnConn(ctx context.Context, conn *sql.Conn) (bool, error) {
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return true, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	var userVersion int
	if err := conn.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&userVersion); err != nil {
		return true, err
	}
	if userVersion > currentSQLiteSchemaVersion {
		return false, security.InvalidInputError("sqlite database schema version is newer than this oap binary")
	}

	if userVersion < 1 {
		if _, err := conn.ExecContext(ctx, sqliteSchema); err != nil {
			return true, err
		}
		if err := ensureM4SchemaColumnsConn(ctx, conn); err != nil {
			return true, err
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA user_version = 1`); err != nil {
			return true, err
		}
		userVersion = 1
	}
	if userVersion < 2 {
		if _, err := conn.ExecContext(ctx, sqliteMigrationV2); err != nil {
			return true, err
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA user_version = 2`); err != nil {
			return true, err
		}
		userVersion = 2
	}
	if userVersion < 3 {
		if _, err := conn.ExecContext(ctx, sqliteMigrationV3); err != nil {
			return true, err
		}
		if err := ensureM7V3ColumnsConn(ctx, conn); err != nil {
			return true, err
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA user_version = 3`); err != nil {
			return true, err
		}
		userVersion = 3
	}
	if userVersion < 4 {
		if _, err := conn.ExecContext(ctx, sqliteMigrationV4); err != nil {
			return true, err
		}
		if err := ensureM7V4ColumnsConn(ctx, conn); err != nil {
			return true, err
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA user_version = 4`); err != nil {
			return true, err
		}
		userVersion = 4
	}
	if userVersion < 5 {
		if _, err := conn.ExecContext(ctx, sqliteMigrationV5); err != nil {
			return true, err
		}
		if err := ensureM7V5ColumnsConn(ctx, conn); err != nil {
			return true, err
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA user_version = 5`); err != nil {
			return true, err
		}
		userVersion = 5
	}
	if userVersion < 6 {
		if err := ensureM9V6ColumnsConn(ctx, conn); err != nil {
			return true, err
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA user_version = 6`); err != nil {
			return true, err
		}
		userVersion = 6
	}
	if userVersion < 7 {
		if _, err := conn.ExecContext(ctx, sqliteMigrationV7); err != nil {
			return true, err
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA user_version = 7`); err != nil {
			return true, err
		}
		userVersion = 7
	}
	if userVersion < 8 {
		if _, err := conn.ExecContext(ctx, sqliteMigrationV8); err != nil {
			return true, err
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA user_version = 8`); err != nil {
			return true, err
		}
		userVersion = 8
	}
	if userVersion < 9 {
		if _, err := conn.ExecContext(ctx, sqliteMigrationV9); err != nil {
			return true, err
		}
		if err := ensureM10V9ColumnsConn(ctx, conn); err != nil {
			return true, err
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA user_version = 9`); err != nil {
			return true, err
		}
		userVersion = 9
	}
	if userVersion < 10 {
		if _, err := conn.ExecContext(ctx, sqliteMigrationV10); err != nil {
			return true, err
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA user_version = 10`); err != nil {
			return true, err
		}
		userVersion = 10
	}
	if userVersion < 11 {
		if _, err := conn.ExecContext(ctx, sqliteMigrationV11); err != nil {
			return true, err
		}
		if err := initSessionMemoryBackfillCursorConn(ctx, conn); err != nil {
			return true, err
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA user_version = 11`); err != nil {
			return true, err
		}
	}

	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return true, err
	}
	committed = true
	return false, nil
}

func ensureM4SchemaColumnsConn(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(runs)`)
	if err != nil {
		return err
	}
	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid         int
			name, ctype string
			notnull     int
			dflt        sql.NullString
			pk          int
		)
		if scanErr := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); scanErr != nil {
			_ = rows.Close()
			return scanErr
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	migrations := []struct {
		col  string
		stmt string
	}{
		{"parent_run_id", `ALTER TABLE runs ADD COLUMN parent_run_id TEXT NOT NULL DEFAULT ''`},
		{"depth", `ALTER TABLE runs ADD COLUMN depth INTEGER NOT NULL DEFAULT 0`},
		{"worker_id", `ALTER TABLE runs ADD COLUMN worker_id TEXT NOT NULL DEFAULT ''`},
	}
	for _, m := range migrations {
		if !cols[m.col] {
			if _, err := conn.ExecContext(ctx, m.stmt); err != nil {
				return err
			}
		}
	}
	if _, err := conn.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_runs_parent ON runs(parent_run_id, created_at_ns DESC)`); err != nil {
		return err
	}

	jobRows, err := conn.QueryContext(ctx, `PRAGMA table_info(queued_jobs)`)
	if err != nil {
		return err
	}
	jobCols := make(map[string]bool)
	for jobRows.Next() {
		var (
			cid         int
			name, ctype string
			notnull     int
			dflt        sql.NullString
			pk          int
		)
		if scanErr := jobRows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); scanErr != nil {
			_ = jobRows.Close()
			return scanErr
		}
		jobCols[name] = true
	}
	if err := jobRows.Err(); err != nil {
		_ = jobRows.Close()
		return err
	}
	_ = jobRows.Close()
	if !jobCols["cancel_requested"] {
		if _, err := conn.ExecContext(ctx, `ALTER TABLE queued_jobs ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}

	snapRows, err := conn.QueryContext(ctx, `PRAGMA table_info(run_snapshots)`)
	if err != nil {
		return err
	}
	snapCols := make(map[string]bool)
	for snapRows.Next() {
		var (
			cid         int
			name, ctype string
			notnull     int
			dflt        sql.NullString
			pk          int
		)
		if scanErr := snapRows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); scanErr != nil {
			_ = snapRows.Close()
			return scanErr
		}
		snapCols[name] = true
	}
	if err := snapRows.Err(); err != nil {
		_ = snapRows.Close()
		return err
	}
	_ = snapRows.Close()
	if !snapCols["repo_config_json"] {
		if _, err := conn.ExecContext(ctx, `ALTER TABLE run_snapshots ADD COLUMN repo_config_json TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

func ensureM7V3ColumnsConn(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(queued_jobs)`)
	if err != nil {
		return err
	}
	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid         int
			name, ctype string
			notnull     int
			dflt        sql.NullString
			pk          int
		)
		if scanErr := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); scanErr != nil {
			_ = rows.Close()
			return scanErr
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, m := range []struct {
		col  string
		stmt string
	}{
		{"lease_expires_at_ns", `ALTER TABLE queued_jobs ADD COLUMN lease_expires_at_ns INTEGER NOT NULL DEFAULT 0`},
		{"last_worker_event_seq", `ALTER TABLE queued_jobs ADD COLUMN last_worker_event_seq INTEGER NOT NULL DEFAULT 0`},
	} {
		if !cols[m.col] {
			if _, err := conn.ExecContext(ctx, m.stmt); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureM7V4ColumnsConn(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(runs)`)
	if err != nil {
		return err
	}
	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid         int
			name, ctype string
			notnull     int
			dflt        sql.NullString
			pk          int
		)
		if scanErr := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); scanErr != nil {
			_ = rows.Close()
			return scanErr
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	if !cols["usage_json"] {
		if _, err := conn.ExecContext(ctx, `ALTER TABLE runs ADD COLUMN usage_json TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

func ensureM7V5ColumnsConn(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(publications)`)
	if err != nil {
		return err
	}
	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid         int
			name, ctype string
			notnull     int
			dflt        sql.NullString
			pk          int
		)
		if scanErr := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); scanErr != nil {
			_ = rows.Close()
			return scanErr
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, m := range []struct {
		col  string
		stmt string
	}{
		{"gate_kind", `ALTER TABLE publications ADD COLUMN gate_kind TEXT NOT NULL DEFAULT ''`},
		{"policy_digest", `ALTER TABLE publications ADD COLUMN policy_digest TEXT NOT NULL DEFAULT ''`},
		{"canonical_target", `ALTER TABLE publications ADD COLUMN canonical_target TEXT NOT NULL DEFAULT ''`},
		{"api_base_url", `ALTER TABLE publications ADD COLUMN api_base_url TEXT NOT NULL DEFAULT ''`},
		{"records_dir", `ALTER TABLE publications ADD COLUMN records_dir TEXT NOT NULL DEFAULT ''`},
		{"verify_commands_json", `ALTER TABLE publications ADD COLUMN verify_commands_json TEXT NOT NULL DEFAULT ''`},
		{"verify_runner", `ALTER TABLE publications ADD COLUMN verify_runner TEXT NOT NULL DEFAULT ''`},
		{"lock_owner", `ALTER TABLE publications ADD COLUMN lock_owner TEXT NOT NULL DEFAULT ''`},
		{"lock_expires_at_ns", `ALTER TABLE publications ADD COLUMN lock_expires_at_ns INTEGER NOT NULL DEFAULT 0`},
	} {
		if !cols[m.col] {
			if _, err := conn.ExecContext(ctx, m.stmt); err != nil {
				return err
			}
		}
	}

	jobRows, err := conn.QueryContext(ctx, `PRAGMA table_info(queued_jobs)`)
	if err != nil {
		return err
	}
	jobCols := make(map[string]bool)
	for jobRows.Next() {
		var (
			cid         int
			name, ctype string
			notnull     int
			dflt        sql.NullString
			pk          int
		)
		if scanErr := jobRows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); scanErr != nil {
			_ = jobRows.Close()
			return scanErr
		}
		jobCols[name] = true
	}
	if err := jobRows.Err(); err != nil {
		_ = jobRows.Close()
		return err
	}
	_ = jobRows.Close()
	if !jobCols["last_delivered_steer_seq"] {
		if _, err := conn.ExecContext(ctx, `ALTER TABLE queued_jobs ADD COLUMN last_delivered_steer_seq INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	return nil
}

func ensureM9V6ColumnsConn(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(publications)`)
	if err != nil {
		return err
	}
	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid         int
			name, ctype string
			notnull     int
			dflt        sql.NullString
			pk          int
		)
		if scanErr := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); scanErr != nil {
			_ = rows.Close()
			return scanErr
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	if !cols["origin_publication_id"] {
		if _, err := conn.ExecContext(ctx, `ALTER TABLE publications ADD COLUMN origin_publication_id TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	// Match ListPublicationsPage row-value cursor order (created_at_ns DESC, id DESC)
	// so pagination performs B-tree seeks instead of full-table scans + temp sorts.
	if _, err := conn.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_publications_created ON publications(created_at_ns DESC, id DESC)`); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_publications_run_created ON publications(run_id, created_at_ns DESC, id DESC)`); err != nil {
		return err
	}
	return nil
}

func ensureM10V9ColumnsConn(ctx context.Context, conn *sql.Conn) error {
	for _, spec := range []struct {
		table string
		stmt  string
	}{
		{"runs", `ALTER TABLE runs ADD COLUMN routing_decision_json TEXT NOT NULL DEFAULT ''`},
		{"craft_sessions", `ALTER TABLE craft_sessions ADD COLUMN routing_decision_json TEXT NOT NULL DEFAULT ''`},
	} {
		rows, err := conn.QueryContext(ctx, `PRAGMA table_info(`+spec.table+`)`)
		if err != nil {
			return err
		}
		hasCol := false
		for rows.Next() {
			var (
				cid         int
				name, ctype string
				notnull     int
				dflt        sql.NullString
				pk          int
			)
			if scanErr := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); scanErr != nil {
				_ = rows.Close()
				return scanErr
			}
			if name == "routing_decision_json" {
				hasCol = true
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
		if !hasCol {
			if _, err := conn.ExecContext(ctx, spec.stmt); err != nil {
				return err
			}
		}
	}
	return nil
}

func isSQLiteBusyErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "busy") || strings.Contains(lower, "locked")
}

func sleepBusyContext(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(15 * time.Millisecond):
		return nil
	}
}

func (s *SQLiteStore) beginImmediateTx(ctx context.Context) (*sql.Tx, error) {
	for {
		tx, err := s.db.BeginTx(ctx, nil)
		if err == nil {
			return tx, nil
		}
		if !isSQLiteBusyErr(err) {
			return nil, err
		}
		if waitErr := sleepBusyContext(ctx); waitErr != nil {
			return nil, err
		}
	}
}

// Close closes the underlying SQLite connection pool.
func (s *SQLiteStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func validateRunID(runID string) error {
	if _, err := domain.NewRunID(runID); err != nil {
		return security.InvalidInputError("invalid run id")
	}
	return nil
}

func (s *SQLiteStore) runArtifactDir(runID string) string {
	return filepath.Join(s.runsDir, runID)
}

func validateGateID(gateID string) error {
	if _, err := domain.NewGateID(gateID); err != nil {
		return security.InvalidInputError("invalid gate id")
	}
	return nil
}

func (s *SQLiteStore) checkFieldsAndMapSecrets(fields []string, m map[string]string) (string, error) {
	for _, field := range fields {
		if field == "" {
			continue
		}
		if err := s.backstop.Check([]byte(field)); err != nil {
			return "", err
		}
	}
	for k, v := range m {
		if err := s.backstop.Check([]byte(k)); err != nil {
			return "", err
		}
		if err := s.backstop.Check([]byte(v)); err != nil {
			return "", err
		}
	}
	if len(m) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return "", security.InvalidInputError("cannot encode metadata map")
	}
	if err := s.backstop.Check(raw); err != nil {
		return "", err
	}
	return string(raw), nil
}

func (s *SQLiteStore) checkRoutingDecisionSecrets(dec *domain.RoutingDecision) (string, error) {
	if dec == nil {
		return "", nil
	}
	if err := dec.Validate(); err != nil {
		return "", security.InvalidInputError("invalid routing decision")
	}
	raw, err := json.Marshal(dec)
	if err != nil {
		return "", security.InvalidInputError("cannot encode routing decision")
	}
	if err := s.backstop.Check(raw); err != nil {
		return "", err
	}
	return string(raw), nil
}

func (s *SQLiteStore) checkRunSecrets(run domain.Run) (string, string, string, error) {
	labelsJSON, err := s.checkFieldsAndMapSecrets([]string{run.ID, run.ParentRunID, run.WorkerID, run.Repo, run.Harness, run.Runner, run.Summary}, run.Labels)
	if err != nil {
		return "", "", "", err
	}
	var usageJSON string
	if run.Usage != nil && !run.Usage.IsEmpty() {
		if err := run.Usage.Validate(); err != nil {
			return "", "", "", security.InvalidInputError("invalid run usage summary")
		}
		raw, merr := json.Marshal(run.Usage)
		if merr != nil {
			return "", "", "", security.InvalidInputError("cannot encode run usage summary")
		}
		if berr := s.backstop.Check(raw); berr != nil {
			return "", "", "", berr
		}
		usageJSON = string(raw)
	}
	routingJSON, err := s.checkRoutingDecisionSecrets(run.RoutingDecision)
	if err != nil {
		return "", "", "", err
	}
	return labelsJSON, usageJSON, routingJSON, nil
}

func (s *SQLiteStore) checkEventSecrets(ev domain.Event) (string, error) {
	return s.checkFieldsAndMapSecrets([]string{ev.ID, ev.RunID, ev.Type, ev.Summary}, ev.Metadata)
}

func (s *SQLiteStore) checkGateSecrets(gate domain.Gate) (string, error) {
	return s.checkFieldsAndMapSecrets([]string{
		gate.ID,
		gate.RunID,
		gate.Assignee,
		gate.Channel,
		gate.Reason,
		gate.ResolutionNote,
		gate.ResolvedBy,
	}, gate.Metadata)
}

// CreateRun persists a new validated Run record and creates its run artifact directory.
func (s *SQLiteStore) CreateRun(ctx context.Context, run domain.Run) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(run.ID); err != nil {
		return err
	}
	if err := run.Validate(); err != nil {
		return security.InvalidInputError("invalid run record")
	}
	if run.UpdatedAt.IsZero() {
		run.UpdatedAt = run.CreatedAt
	}
	labelsJSON, usageJSON, routingJSON, err := s.checkRunSecrets(run)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.runArtifactDir(run.ID), 0o700); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prepare run artifact directory")
	}

	const q = `INSERT INTO runs (id, parent_run_id, depth, worker_id, mode, status, repo, harness, runner, exit_code, summary, created_at_ns, updated_at_ns, labels_json, usage_json, routing_decision_json)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = s.db.ExecContext(ctx, q,
		run.ID,
		run.ParentRunID,
		run.Depth,
		run.WorkerID,
		string(run.Mode),
		string(run.Status),
		run.Repo,
		run.Harness,
		run.Runner,
		run.ExitCode,
		run.Summary,
		run.CreatedAt.UTC().UnixNano(),
		run.UpdatedAt.UTC().UnixNano(),
		labelsJSON,
		usageJSON,
		routingJSON,
	)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert run record")
	}
	return nil
}

// UpdateRun updates mutable state of an existing Run record.
func (s *SQLiteStore) UpdateRun(ctx context.Context, run domain.Run) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(run.ID); err != nil {
		return err
	}
	if err := run.Validate(); err != nil {
		return security.InvalidInputError("invalid run record")
	}
	if run.UpdatedAt.IsZero() {
		run.UpdatedAt = time.Now().UTC()
	}
	labelsJSON, usageJSON, routingJSON, err := s.checkRunSecrets(run)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin run update transaction")
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	var curStatus string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM runs WHERE id=?`, run.ID).Scan(&curStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return security.InvalidInputError("run not found")
		}
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read current run status")
	}
	if err := security.CheckInvariant(domain.RunStatus(curStatus).CanTransitionTo(run.Status), "illegal run status transition"); err != nil {
		return err
	}

	const q = `UPDATE runs SET parent_run_id=?, depth=?, worker_id=?, mode=?, status=?, repo=?, harness=?, runner=?, exit_code=?, summary=?, updated_at_ns=?, labels_json=?, usage_json=?, routing_decision_json=? WHERE id=?`
	res, err := tx.ExecContext(ctx, q,
		run.ParentRunID,
		run.Depth,
		run.WorkerID,
		string(run.Mode),
		string(run.Status),
		run.Repo,
		run.Harness,
		run.Runner,
		run.ExitCode,
		run.Summary,
		run.UpdatedAt.UTC().UnixNano(),
		labelsJSON,
		usageJSON,
		routingJSON,
		run.ID,
	)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update run record")
	}
	affected, err := res.RowsAffected()
	if err != nil || affected == 0 {
		return security.InvalidInputError("run not found")
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit run update")
	}
	tx = nil
	return nil
}

// GetRun fetches one Run by ID, returning found=false if absent.
func (s *SQLiteStore) GetRun(ctx context.Context, runID string) (domain.Run, bool, error) {
	if s == nil || (!s.readOnly && s.db == nil) {
		return domain.Run{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return domain.Run{}, false, err
	}

	const q = `SELECT ` + runSelectColumns + ` FROM runs WHERE id=?`
	var (
		run   domain.Run
		found bool
	)
	err := s.withReadOnlyConn(ctx, false, func(db *sql.DB) error {
		r, scanErr := scanRun(db.QueryRowContext(ctx, q, runID))
		if errors.Is(scanErr, sql.ErrNoRows) {
			return nil
		}
		if scanErr != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read run record")
		}
		run = r
		found = true
		return nil
	})
	if err != nil {
		return domain.Run{}, false, err
	}
	if !found {
		return domain.Run{}, false, nil
	}
	if _, _, _, serr := s.checkRunSecrets(run); serr != nil {
		return domain.Run{}, false, serr
	}
	return run, true, nil
}

// SaveRunUsage persists read-only proxy usage telemetry onto an existing Run record.
func (s *SQLiteStore) SaveRunUsage(ctx context.Context, runID string, usage domain.UsageSummary) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return err
	}
	if usage.IsEmpty() {
		return nil
	}
	if err := usage.Validate(); err != nil {
		return security.InvalidInputError("invalid run usage summary")
	}
	raw, err := json.Marshal(usage)
	if err != nil {
		return security.InvalidInputError("cannot encode run usage summary")
	}
	if err := s.backstop.Check(raw); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.db.ExecContext(ctx, `UPDATE runs SET usage_json=? WHERE id=?`, string(raw), runID); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot save run usage summary")
	}
	return nil
}

const runSelectColumns = `id, parent_run_id, depth, worker_id, mode, status, repo, harness, runner, exit_code, summary, created_at_ns, updated_at_ns, labels_json, usage_json, routing_decision_json`

func (s *SQLiteStore) scanRunRows(rows *sql.Rows) ([]domain.Run, error) {
	defer func() { _ = rows.Close() }()

	var out []domain.Run
	for rows.Next() {
		r, scanErr := scanRun(rows)
		if scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode run record")
		}
		if _, _, _, serr := s.checkRunSecrets(r); serr != nil {
			return nil, serr
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate runs")
	}
	return out, nil
}

// ListRuns returns runs ordered newest-first, optionally capped by limit (>0).
func (s *SQLiteStore) ListRuns(ctx context.Context, limit int) ([]domain.Run, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if limit < 0 {
		return nil, security.InvalidInputError("list limit must be non-negative")
	}

	var rows *sql.Rows
	var err error
	if limit > 0 {
		rows, err = s.db.QueryContext(ctx, `SELECT `+runSelectColumns+` FROM runs ORDER BY created_at_ns DESC, id DESC LIMIT ?`, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT `+runSelectColumns+` FROM runs ORDER BY created_at_ns DESC, id DESC`)
	}
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query runs")
	}
	return s.scanRunRows(rows)
}

// ListRunsPage returns one filtered, keyset-paginated slice of runs ordered newest-first
// by immutable (created_at_ns DESC, id DESC) alongside hasMore.
func (s *SQLiteStore) ListRunsPage(ctx context.Context, filter RunFilter) ([]domain.Run, bool, error) {
	if s == nil || s.db == nil {
		return nil, false, security.InvalidInputError("store is not initialized")
	}
	if filter.Limit < 1 || filter.Limit > 500 {
		return nil, false, security.InvalidInputError("runs page limit must be between 1 and 500")
	}
	if filter.Status != "" && !filter.Status.Valid() {
		return nil, false, security.InvalidInputError("invalid run status filter")
	}
	if filter.Mode != "" && !filter.Mode.Valid() {
		return nil, false, security.InvalidInputError("invalid run mode filter")
	}
	repo := strings.TrimSpace(filter.Repo)
	if repo != "" {
		if len(repo) > 512 || strings.ContainsFunc(repo, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return nil, false, security.InvalidInputError("invalid run repo filter")
		}
		if err := s.backstop.Check([]byte(repo)); err != nil {
			return nil, false, err
		}
	}
	var beforeID string
	if filter.HasCursor {
		if filter.BeforeCreatedAtNs <= 0 {
			return nil, false, security.InvalidInputError("invalid run cursor timestamp")
		}
		beforeID = strings.TrimSpace(filter.BeforeID)
		if err := validateRunID(beforeID); err != nil {
			return nil, false, security.InvalidInputError("invalid run cursor id")
		}
	}

	var (
		clauses []string
		args    []any
	)
	if filter.Status != "" {
		clauses = append(clauses, `status = ?`)
		args = append(args, string(filter.Status))
	}
	if filter.Mode != "" {
		clauses = append(clauses, `mode = ?`)
		args = append(args, string(filter.Mode))
	}
	if repo != "" {
		clauses = append(clauses, `repo = ?`)
		args = append(args, repo)
	}
	if filter.HasCursor {
		clauses = append(clauses, `(created_at_ns, id) < (?, ?)`)
		args = append(args, filter.BeforeCreatedAtNs, beforeID)
	}

	var q strings.Builder
	q.WriteString(`SELECT ` + runSelectColumns + ` FROM runs`)
	if len(clauses) > 0 {
		q.WriteString(` WHERE `)
		q.WriteString(strings.Join(clauses, ` AND `))
	}
	q.WriteString(` ORDER BY created_at_ns DESC, id DESC LIMIT ?`)
	args = append(args, filter.Limit+1)

	rows, err := s.db.QueryContext(ctx, q.String(), args...)
	if err != nil {
		return nil, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query runs")
	}
	out, err := s.scanRunRows(rows)
	if err != nil {
		return nil, false, err
	}
	hasMore := len(out) > filter.Limit
	if hasMore {
		out = out[:filter.Limit]
	}
	return out, hasMore, nil
}

// AppendEvent checks ev against SecretBackstop, records it in SQLite, and appends
// one JSON line to <stateDir>/runs/<runID>/transcript.jsonl.
func (s *SQLiteStore) AppendEvent(ctx context.Context, ev domain.Event) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(ev.RunID); err != nil {
		return err
	}
	if err := ev.Validate(); err != nil {
		return security.InvalidInputError("invalid run event")
	}
	metaJSON, err := s.checkEventSecrets(ev)
	if err != nil {
		return err
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return security.InvalidInputError("cannot marshal run event")
	}
	if err := s.backstop.Check(line); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin event transaction")
	}
	defer func() { _ = tx.Rollback() }()

	const q = `INSERT INTO events (id, run_id, seq, type, ts_ns, summary, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?)`
	if _, err := tx.ExecContext(ctx, q,
		ev.ID,
		ev.RunID,
		ev.Seq,
		ev.Type,
		ev.Timestamp.UTC().UnixNano(),
		ev.Summary,
		metaJSON,
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert run event")
	}

	// Commit authoritative SQLite event row before appending JSONL transcript mirror
	// so a crash or rolled-back transaction never leaves duplicate lines in transcript.jsonl.
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit run event")
	}
	_ = s.appendTranscriptLine(ev.RunID, line)
	return nil
}

func (s *SQLiteStore) appendTranscriptLine(runID string, line []byte) error {
	runDir := s.runArtifactDir(runID)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prepare transcript directory")
	}
	transcriptPath := filepath.Join(runDir, "transcript.jsonl")
	f, err := os.OpenFile(transcriptPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // validated runID inside host stateDir (2026-12-09)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot open transcript file")
	}
	_, werr := f.Write(append(line, '\n'))
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot append transcript line")
	}
	return nil
}

// ListEvents returns chronological events for runID strictly after afterSeq.
func (s *SQLiteStore) ListEvents(ctx context.Context, runID string, afterSeq int64) ([]domain.Event, error) {
	return s.ListEventsPage(ctx, runID, afterSeq, 0)
}

// ListEventsPage returns up to limit chronological events (or all when limit==0)
// for runID strictly after afterSeq, pushing LIMIT directly into SQLite.
func (s *SQLiteStore) ListEventsPage(ctx context.Context, runID string, afterSeq int64, limit int) ([]domain.Event, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return nil, err
	}
	if limit < 0 {
		return nil, security.InvalidInputError("events limit must be non-negative")
	}

	var (
		rows *sql.Rows
		err  error
	)
	if limit > 0 {
		const qLim = `SELECT id, run_id, seq, type, ts_ns, summary, metadata_json FROM events WHERE run_id=? AND seq>? ORDER BY seq ASC LIMIT ?`
		rows, err = s.db.QueryContext(ctx, qLim, runID, afterSeq, limit)
	} else {
		const q = `SELECT id, run_id, seq, type, ts_ns, summary, metadata_json FROM events WHERE run_id=? AND seq>? ORDER BY seq ASC`
		rows, err = s.db.QueryContext(ctx, q, runID, afterSeq)
	}
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query run events")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.Event
	for rows.Next() {
		var (
			ev       domain.Event
			tsNs     int64
			metaJSON string
		)
		if err := rows.Scan(&ev.ID, &ev.RunID, &ev.Seq, &ev.Type, &tsNs, &ev.Summary, &metaJSON); err != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode run event")
		}
		ev.Timestamp = time.Unix(0, tsNs).UTC()
		if metaJSON != "" {
			if err := json.Unmarshal([]byte(metaJSON), &ev.Metadata); err != nil {
				return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "corrupt event metadata")
			}
		}
		if _, err := s.checkEventSecrets(ev); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate run events")
	}
	return out, nil
}

// LatestEventSeq returns the highest persisted event sequence for runID (0 when none exist).
func (s *SQLiteStore) LatestEventSeq(ctx context.Context, runID string) (int64, error) {
	if s == nil || s.db == nil {
		return 0, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return 0, err
	}
	var latest int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM events WHERE run_id=?`, runID).Scan(&latest); err != nil {
		return 0, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query latest event seq")
	}
	return latest, nil
}

// DataVersion returns SQLite's PRAGMA data_version integer, which increments whenever
// another connection or process commits changes to the database file.
func (s *SQLiteStore) DataVersion(ctx context.Context) (int64, error) {
	if s == nil || s.db == nil {
		return 0, security.InvalidInputError("store is not initialized")
	}
	var ver int64
	if err := s.db.QueryRowContext(ctx, `PRAGMA data_version`).Scan(&ver); err != nil {
		return 0, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query sqlite data_version")
	}
	return ver, nil
}

// SaveDiff checks patch against SecretBackstop, stores it in SQLite, and writes
// <stateDir>/runs/<runID>/diff.patch atomically with mode 0o600.
func (s *SQLiteStore) SaveDiff(ctx context.Context, runID string, patch []byte) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return err
	}
	if len(patch) > MaxDiffBytes {
		return security.InvalidInputError("diff patch exceeds size limit")
	}
	if err := s.backstop.Check(patch); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin diff transaction")
	}
	defer func() { _ = tx.Rollback() }()

	if err := s.saveDiffRowTx(ctx, tx, runID, patch, time.Now().UTC()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit diff record")
	}
	// Materialize diff.patch strictly AFTER SQLite commit so a rolled-back transaction
	// never exposes an uncommitted diff artifact on disk.
	return s.materializeDiffArtifact(runID, patch)
}

func (s *SQLiteStore) saveDiffRowTx(ctx context.Context, tx *sql.Tx, runID string, patch []byte, at time.Time) error {
	const q = `INSERT INTO diffs (run_id, patch, updated_at_ns) VALUES (?, ?, ?)
ON CONFLICT(run_id) DO UPDATE SET patch=excluded.patch, updated_at_ns=excluded.updated_at_ns`
	if _, err := tx.ExecContext(ctx, q, runID, patch, at.UTC().UnixNano()); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot save run diff")
	}
	return nil
}

func (s *SQLiteStore) materializeDiffArtifact(runID string, patch []byte) error {
	runDir := s.runArtifactDir(runID)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prepare diff directory")
	}
	tmpFile, err := os.CreateTemp(runDir, "diff-*.tmp")
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot create temporary diff artifact")
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if cerr := tmpFile.Chmod(0o600); cerr != nil {
		_ = tmpFile.Close()
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot restrict temporary diff artifact")
	}
	if _, werr := tmpFile.Write(patch); werr != nil {
		_ = tmpFile.Close()
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot write diff artifact")
	}
	if serr := tmpFile.Sync(); serr != nil {
		_ = tmpFile.Close()
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot sync diff artifact")
	}
	if cerr := tmpFile.Close(); cerr != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot close diff artifact")
	}
	diffPath := filepath.Join(runDir, "diff.patch")
	if err := os.Rename(tmpPath, diffPath); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize diff artifact")
	}
	cleanupTmp = false
	return nil
}

// GetDiff fetches the stored patch for runID and re-checks it with SecretBackstop.
func (s *SQLiteStore) GetDiff(ctx context.Context, runID string) ([]byte, bool, error) {
	if s == nil || s.db == nil {
		return nil, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return nil, false, err
	}

	var patch []byte
	err := s.db.QueryRowContext(ctx, `SELECT patch FROM diffs WHERE run_id=?`, runID).Scan(&patch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read run diff")
	}
	if err := s.backstop.Check(patch); err != nil {
		return nil, false, err
	}
	return patch, true, nil
}

// GetDiffMeta reports whether runID has a non-empty diff patch and its last update timestamp.
func (s *SQLiteStore) GetDiffMeta(ctx context.Context, runID string) (bool, time.Time, bool, error) {
	if s == nil || s.db == nil {
		return false, time.Time{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return false, time.Time{}, false, err
	}
	var (
		patch       []byte
		updatedAtNs int64
	)
	err := s.db.QueryRowContext(ctx, `SELECT patch, updated_at_ns FROM diffs WHERE run_id=?`, runID).Scan(&patch, &updatedAtNs)
	if errors.Is(err, sql.ErrNoRows) {
		return false, time.Time{}, false, nil
	}
	if err != nil {
		return false, time.Time{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read run diff metadata")
	}
	if err := s.backstop.Check(patch); err != nil {
		return false, time.Time{}, false, err
	}
	return len(bytes.TrimSpace(patch)) > 0, time.Unix(0, updatedAtNs).UTC(), true, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRun(rs rowScanner) (domain.Run, error) {
	var (
		r           domain.Run
		modeStr     string
		statusStr   string
		createdNs   int64
		updatedNs   int64
		labelsJSON  string
		usageJSON   string
		routingJSON string
	)
	if err := rs.Scan(
		&r.ID,
		&r.ParentRunID,
		&r.Depth,
		&r.WorkerID,
		&modeStr,
		&statusStr,
		&r.Repo,
		&r.Harness,
		&r.Runner,
		&r.ExitCode,
		&r.Summary,
		&createdNs,
		&updatedNs,
		&labelsJSON,
		&usageJSON,
		&routingJSON,
	); err != nil {
		return domain.Run{}, err
	}
	r.Mode = domain.RunMode(modeStr)
	r.Status = domain.RunStatus(statusStr)
	r.CreatedAt = time.Unix(0, createdNs).UTC()
	r.UpdatedAt = time.Unix(0, updatedNs).UTC()
	if labelsJSON != "" {
		if err := json.Unmarshal([]byte(labelsJSON), &r.Labels); err != nil {
			return domain.Run{}, err
		}
	}
	if strings.TrimSpace(usageJSON) != "" {
		var u domain.UsageSummary
		if err := json.Unmarshal([]byte(usageJSON), &u); err != nil {
			return domain.Run{}, err
		}
		r.Usage = &u
	}
	if strings.TrimSpace(routingJSON) != "" {
		var rd domain.RoutingDecision
		if err := json.Unmarshal([]byte(routingJSON), &rd); err != nil {
			return domain.Run{}, err
		}
		r.RoutingDecision = &rd
	}
	return r, nil
}

// CreateGate persists a new validated governance Gate record checked by SecretBackstop.
func (s *SQLiteStore) CreateGate(ctx context.Context, gate domain.Gate) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := gate.Validate(); err != nil {
		return security.InvalidInputError("invalid gate record")
	}
	metaJSON, err := s.checkGateSecrets(gate)
	if err != nil {
		return err
	}

	var resolvedNs int64
	if !gate.ResolvedAt.IsZero() {
		resolvedNs = gate.ResolvedAt.UTC().UnixNano()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO gates (id, run_id, kind, decision, assignee, channel, reason, resolution_note, metadata_json, created_at_ns, resolved_at_ns, resolved_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := s.db.ExecContext(ctx, q,
		gate.ID,
		gate.RunID,
		string(gate.Kind),
		string(gate.Decision),
		gate.Assignee,
		gate.Channel,
		gate.Reason,
		gate.ResolutionNote,
		metaJSON,
		gate.CreatedAt.UTC().UnixNano(),
		resolvedNs,
		gate.ResolvedBy,
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert gate record")
	}
	return nil
}

// GetGate retrieves a single Gate by ID and checks it with SecretBackstop.
func (s *SQLiteStore) GetGate(ctx context.Context, gateID string) (domain.Gate, bool, error) {
	if s == nil || s.db == nil {
		return domain.Gate{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateGateID(gateID); err != nil {
		return domain.Gate{}, false, err
	}

	const q = `SELECT id, run_id, kind, decision, assignee, channel, reason, resolution_note, metadata_json, created_at_ns, resolved_at_ns, resolved_by FROM gates WHERE id=?`
	g, err := scanGate(s.db.QueryRowContext(ctx, q, gateID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Gate{}, false, nil
	}
	if err != nil {
		return domain.Gate{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read gate record")
	}
	if _, serr := s.checkGateSecrets(g); serr != nil {
		return domain.Gate{}, false, serr
	}
	return g, true, nil
}

// ListGates returns filtered Gate records ordered newest-first.
func (s *SQLiteStore) ListGates(ctx context.Context, filter GateFilter) ([]domain.Gate, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if filter.Limit < 0 {
		return nil, security.InvalidInputError("list limit must be non-negative")
	}
	if filter.RunID != "" {
		if err := validateRunID(filter.RunID); err != nil {
			return nil, err
		}
	}
	if filter.Kind != "" && !filter.Kind.Valid() {
		return nil, security.InvalidInputError("invalid gate kind filter")
	}
	if filter.Decision != "" && !filter.Decision.Valid() {
		return nil, security.InvalidInputError("invalid gate decision filter")
	}

	var (
		rows *sql.Rows
		err  error
	)
	if filter.Limit > 0 {
		const qLimit = `SELECT id, run_id, kind, decision, assignee, channel, reason, resolution_note, metadata_json, created_at_ns, resolved_at_ns, resolved_by
FROM gates
WHERE (? = '' OR run_id = ?)
  AND (? = '' OR kind = ?)
  AND (? = '' OR decision = ?)
  AND (? = '' OR assignee = ?)
ORDER BY created_at_ns DESC, id DESC
LIMIT ?`
		rows, err = s.db.QueryContext(ctx, qLimit,
			filter.RunID, filter.RunID,
			string(filter.Kind), string(filter.Kind),
			string(filter.Decision), string(filter.Decision),
			filter.Assignee, filter.Assignee,
			filter.Limit,
		)
	} else {
		const qAll = `SELECT id, run_id, kind, decision, assignee, channel, reason, resolution_note, metadata_json, created_at_ns, resolved_at_ns, resolved_by
FROM gates
WHERE (? = '' OR run_id = ?)
  AND (? = '' OR kind = ?)
  AND (? = '' OR decision = ?)
  AND (? = '' OR assignee = ?)
ORDER BY created_at_ns DESC, id DESC`
		rows, err = s.db.QueryContext(ctx, qAll,
			filter.RunID, filter.RunID,
			string(filter.Kind), string(filter.Kind),
			string(filter.Decision), string(filter.Decision),
			filter.Assignee, filter.Assignee,
		)
	}
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query gates")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.Gate
	for rows.Next() {
		g, scanErr := scanGate(rows)
		if scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode gate record")
		}
		if _, serr := s.checkGateSecrets(g); serr != nil {
			return nil, serr
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate gates")
	}
	return out, nil
}

// ResolveGate atomically resolves a pending gate to approved or rejected.
func (s *SQLiteStore) ResolveGate(ctx context.Context, gateID string, decision domain.GateDecision, actor, note string, at time.Time) (domain.Gate, error) {
	if s == nil || s.db == nil {
		return domain.Gate{}, security.InvalidInputError("store is not initialized")
	}
	if err := validateGateID(gateID); err != nil {
		return domain.Gate{}, err
	}
	if decision != domain.GateDecisionApproved && decision != domain.GateDecisionRejected {
		return domain.Gate{}, security.InvalidInputError("gate resolution must be approved or rejected")
	}
	if strings.TrimSpace(actor) == "" {
		return domain.Gate{}, security.InvalidInputError("gate resolver must not be empty")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	if _, serr := s.checkFieldsAndMapSecrets([]string{actor, note}, nil); serr != nil {
		return domain.Gate{}, serr
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Gate{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin gate resolution transaction")
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	const sel = `SELECT id, run_id, kind, decision, assignee, channel, reason, resolution_note, metadata_json, created_at_ns, resolved_at_ns, resolved_by FROM gates WHERE id=?`
	cur, err := scanGate(tx.QueryRowContext(ctx, sel, gateID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Gate{}, security.InvalidInputError("gate not found")
	}
	if err != nil {
		return domain.Gate{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read gate record")
	}
	if _, serr := s.checkGateSecrets(cur); serr != nil {
		return domain.Gate{}, serr
	}
	if err := security.CheckInvariant(cur.Decision.CanTransitionTo(decision), "illegal gate decision transition"); err != nil {
		return domain.Gate{}, err
	}
	if err := cur.Resolve(decision, actor, note, at); err != nil {
		return domain.Gate{}, security.InvalidInputError("invalid gate resolution")
	}

	const upd = `UPDATE gates SET decision=?, resolved_at_ns=?, resolved_by=?, resolution_note=? WHERE id=?`
	res, err := tx.ExecContext(ctx, upd,
		string(cur.Decision),
		cur.ResolvedAt.UTC().UnixNano(),
		cur.ResolvedBy,
		cur.ResolutionNote,
		cur.ID,
	)
	if err != nil {
		return domain.Gate{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update gate record")
	}
	affected, err := res.RowsAffected()
	if err != nil || affected == 0 {
		return domain.Gate{}, security.InvalidInputError("gate not found")
	}
	if err := tx.Commit(); err != nil {
		return domain.Gate{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit gate resolution")
	}
	tx = nil
	return cur, nil
}

// CountPendingGates returns the count of pending gates, optionally scoped to one assignee.
func (s *SQLiteStore) CountPendingGates(ctx context.Context, assignee string) (int, error) {
	if s == nil || s.db == nil {
		return 0, security.InvalidInputError("store is not initialized")
	}
	assignee = strings.TrimSpace(assignee)
	if assignee == "" {
		var count int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM gates WHERE decision=?`, string(domain.GateDecisionPending)).Scan(&count); err != nil {
			return 0, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count pending gates")
		}
		return count, nil
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM gates WHERE decision=? AND assignee=?`, string(domain.GateDecisionPending), assignee).Scan(&count); err != nil {
		return 0, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count pending gates")
	}
	return count, nil
}

// RecordOutboundEvent records a secret-checked outbound publish/notification event for pacing backpressure.
func (s *SQLiteStore) RecordOutboundEvent(ctx context.Context, channel, kind, runID string, at time.Time) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	channel = strings.TrimSpace(channel)
	kind = strings.TrimSpace(kind)
	if channel == "" || kind == "" {
		return security.InvalidInputError("outbound channel and kind must not be empty")
	}
	if runID != "" {
		if err := validateRunID(runID); err != nil {
			return err
		}
	}
	if _, serr := s.checkFieldsAndMapSecrets([]string{channel, kind, runID}, nil); serr != nil {
		return serr
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO outbound_events (channel, kind, run_id, ts_ns) VALUES (?, ?, ?, ?)`,
		channel, kind, runID, at.UTC().UnixNano(),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot record outbound event")
	}
	return nil
}

// CountOutboundEventsSince counts recorded outbound events plus active in-flight
// publish reservations on channel with timestamp >= since.
func (s *SQLiteStore) CountOutboundEventsSince(ctx context.Context, channel string, since time.Time) (int, error) {
	if s == nil || s.db == nil {
		return 0, security.InvalidInputError("store is not initialized")
	}
	channel = strings.TrimSpace(channel)
	if channel == "" {
		return 0, security.InvalidInputError("outbound channel must not be empty")
	}
	sinceNs := since.UTC().UnixNano()
	var eventsCount, reservedCount int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM outbound_events WHERE channel=? AND ts_ns>?`,
		channel, sinceNs,
	).Scan(&eventsCount); err != nil {
		return 0, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count outbound events")
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM publish_reservations WHERE channel=? AND status='reserved' AND created_at_ns>?`,
		channel, sinceNs,
	).Scan(&reservedCount); err != nil {
		return 0, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count publish reservations")
	}
	return eventsCount + reservedCount, nil
}

// GetGateStats aggregates gate counts and meat_proxy metrics, optionally filtered by runID.
func (s *SQLiteStore) GetGateStats(ctx context.Context, runID string) (domain.GateStats, error) {
	if s == nil || s.db == nil {
		return domain.GateStats{}, security.InvalidInputError("store is not initialized")
	}
	if runID != "" {
		if err := validateRunID(runID); err != nil {
			return domain.GateStats{}, err
		}
	}

	stats := domain.GateStats{
		ByKind: map[domain.GateKind]int{
			domain.GateKindTaste:          0,
			domain.GateKindAccountability: 0,
			domain.GateKindMeatProxy:      0,
		},
	}

	var (
		rows *sql.Rows
		err  error
	)
	if runID != "" {
		rows, err = s.db.QueryContext(ctx, `SELECT kind, decision FROM gates WHERE run_id=?`, runID)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT kind, decision FROM gates`)
	}
	if err != nil {
		return domain.GateStats{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query gate stats")
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var kindStr, decStr string
		if scanErr := rows.Scan(&kindStr, &decStr); scanErr != nil {
			return domain.GateStats{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode gate stats")
		}
		stats.Total++
		kind := domain.GateKind(kindStr)
		stats.ByKind[kind]++
		if kind == domain.GateKindMeatProxy {
			stats.MeatProxyCount++
		}
		switch domain.GateDecision(decStr) {
		case domain.GateDecisionPending:
			stats.Pending++
		case domain.GateDecisionApproved:
			stats.Approved++
		case domain.GateDecisionRejected:
			stats.Rejected++
		}
	}
	if err := rows.Err(); err != nil {
		return domain.GateStats{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate gate stats")
	}
	if stats.Total > 0 {
		stats.MeatProxyRatio = float64(stats.MeatProxyCount) / float64(stats.Total)
	}
	return stats, nil
}

func scanGate(rs rowScanner) (domain.Gate, error) {
	var (
		g          domain.Gate
		kindStr    string
		decStr     string
		metaJSON   string
		createdNs  int64
		resolvedNs int64
	)
	if err := rs.Scan(
		&g.ID,
		&g.RunID,
		&kindStr,
		&decStr,
		&g.Assignee,
		&g.Channel,
		&g.Reason,
		&g.ResolutionNote,
		&metaJSON,
		&createdNs,
		&resolvedNs,
		&g.ResolvedBy,
	); err != nil {
		return domain.Gate{}, err
	}
	g.Kind = domain.GateKind(kindStr)
	g.Decision = domain.GateDecision(decStr)
	g.CreatedAt = time.Unix(0, createdNs).UTC()
	if resolvedNs > 0 {
		g.ResolvedAt = time.Unix(0, resolvedNs).UTC()
	}
	if metaJSON != "" {
		if err := json.Unmarshal([]byte(metaJSON), &g.Metadata); err != nil {
			return domain.Gate{}, err
		}
	}
	return g, nil
}

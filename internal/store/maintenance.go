package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

var requiredSQLiteTablesV5 = []string{
	"auth_revocations",
	"bench_reports",
	"bench_variant_diffs",
	"craft_checkpoints",
	"craft_entries",
	"craft_sessions",
	"diffs",
	"events",
	"gates",
	"outbound_events",
	"publications",
	"publish_reservations",
	"push_subscriptions",
	"queued_jobs",
	"routing_claims",
	"run_snapshots",
	"runs",
	"schedule_claims",
	"schedules",
	"session_memory_backfill",
	"session_memory_fts",
	"session_permissions",
	"session_review_comments",
	"session_secret_prompts",
	"session_touched_files",
	"session_triage",
	"steer_messages",
	"webhook_deliveries",
	"worker_states",
}

var requiredSQLiteColumnsV6 = map[string][]string{
	"auth_revocations": {
		"namespace", "token_key", "exp_unix",
	},
	"bench_reports": {
		"id", "source_run_id", "repo", "base_commit", "overall_verdict", "report_json", "created_at_ns",
	},
	"bench_variant_diffs": {
		"bench_id", "variant", "patch", "updated_at_ns",
	},
	"craft_checkpoints": {
		"id", "session_id", "entry_id", "base_commit", "diff_sha256",
		"diff_bytes", "patch", "verify_status", "stagnation_fp", "created_at",
	},
	"craft_entries": {
		"id", "session_id", "parent_id", "seq", "kind",
		"payload_json", "context_edit_target_id", "created_at",
	},
	"craft_sessions": {
		"id", "repo_root", "base_commit", "mode", "harness", "model",
		"billing_source", "status", "head_entry_id", "worktree_path",
		"native_session_id", "source_session_id", "source_entry_id",
		"routing_decision_json", "created_at", "updated_at",
	},
	"diffs": {
		"run_id", "patch", "updated_at_ns",
	},
	"events": {
		"id", "run_id", "seq", "type", "ts_ns", "summary", "metadata_json",
	},
	"gates": {
		"id", "run_id", "kind", "decision", "assignee", "channel", "reason",
		"resolution_note", "metadata_json", "created_at_ns", "resolved_at_ns", "resolved_by",
	},
	"outbound_events": {
		"id", "channel", "kind", "run_id", "ts_ns",
	},
	"publications": {
		"id", "run_id", "intent_digest", "state", "mode", "publisher", "channel",
		"repo", "remote", "head_branch", "base_branch", "base_commit", "patch_sha256",
		"expected_commit_sha", "commit_sha", "commit_timestamp", "title", "body",
		"draft", "reservation_id", "pr_id", "pr_number", "pr_url", "pr_draft",
		"verified", "verify_evidence_json", "last_error", "created_at_ns", "updated_at_ns",
		"gate_kind", "policy_digest", "canonical_target", "api_base_url", "records_dir",
		"verify_commands_json", "verify_runner", "lock_owner", "lock_expires_at_ns", "origin_publication_id",
	},
	"publish_reservations": {
		"id", "run_id", "channel", "intent_digest", "status", "created_at_ns", "updated_at_ns",
	},
	"push_subscriptions": {
		"id", "endpoint_hash", "endpoint", "p256dh", "auth", "created_at",
	},
	"queued_jobs": {
		"run_id", "mode", "repo", "harness", "command_json", "prompt",
		"required_labels_json", "env_json", "state", "lease_id", "worker_id",
		"enqueued_at_ns", "leased_at_ns", "cancel_requested",
		"lease_expires_at_ns", "last_worker_event_seq", "last_delivered_steer_seq",
	},
	"routing_claims": {
		"claim_id", "provider_key", "run_id", "role", "expires_at", "created_at",
	},
	"run_snapshots": {
		"run_id", "repo", "base_commit", "mode", "harness", "runner",
		"command_json", "prompt", "verify_cmd", "repo_config_json", "recorded_at_ns",
	},
	"runs": {
		"id", "parent_run_id", "depth", "worker_id", "mode", "status",
		"repo", "harness", "runner", "exit_code", "summary",
		"created_at_ns", "updated_at_ns", "labels_json", "usage_json", "routing_decision_json",
	},
	"schedule_claims": {
		"schedule_id", "minute_unix", "claimed_at_ns",
	},
	"schedules": {
		"id", "cron", "repos_json", "mode", "harness", "command_json",
		"labels_json", "enabled", "last_run_at_ns", "created_at_ns",
	},
	"session_memory_backfill": {
		"scope", "last_rowid", "target_rowid", "done", "updated_at",
	},
	"session_memory_fts": {
		"session_id", "entry_id", "repo_root", "kind", "content",
	},
	"session_permissions": {
		"id", "session_id", "tool_name", "summary", "arguments_redacted",
		"decision", "decided_by", "decided_at", "created_at",
	},
	"session_review_comments": {
		"id", "session_id", "diff_scope", "file_path", "line_start", "line_end",
		"hunk_header", "body", "consumed_by_entry_id", "created_at",
	},
	"session_secret_prompts": {
		"id", "session_id", "key_name", "purpose", "status", "created_at", "resolved_at",
	},
	"session_touched_files": {
		"session_id", "repo_root", "file_path", "commit_sha", "touched_at",
	},
	"session_triage": {
		"session_id", "manual_bucket", "pinned_skills_json", "baro_report_json", "updated_at",
	},
	"steer_messages": {
		"id", "run_id", "seq", "author", "content", "created_at_ns",
	},
	"webhook_deliveries": {
		"source", "delivery_id", "received_at_ns",
	},
	"worker_states": {
		"worker_id", "draining", "updated_at_ns",
	},
}

// DBStatusReport summarizes SQLite WAL health, schema compatibility, storage size, and active row counts.
type DBStatusReport struct {
	DBPath                string         `json:"db_path"`
	SchemaVersion         int            `json:"schema_version"`
	ExpectedSchemaVersion int            `json:"expected_schema_version"`
	SchemaCompatible      bool           `json:"schema_compatible"`
	SchemaDetail          string         `json:"schema_detail,omitempty"`
	MissingTables         []string       `json:"missing_tables,omitempty"`
	MissingColumns        []string       `json:"missing_columns,omitempty"`
	JournalMode           string         `json:"journal_mode"`
	IntegrityOK           bool           `json:"integrity_ok"`
	IntegrityDetail       string         `json:"integrity_detail,omitempty"`
	DBBytes               int64          `json:"db_bytes"`
	WALBytes              int64          `json:"wal_bytes"`
	TableCounts           map[string]int `json:"table_counts"`
	ActiveLeasedJobs      int            `json:"active_leased_jobs"`
	PendingQueuedJobs     int            `json:"pending_queued_jobs"`
	PendingGates          int            `json:"pending_gates"`
	InFlightPubs          int            `json:"in_flight_publications"`
}

// DBBackupReport summarizes an online transactionally consistent SQLite WAL backup.
type DBBackupReport struct {
	SourcePath string    `json:"source_path"`
	BackupPath string    `json:"backup_path"`
	SizeBytes  int64     `json:"size_bytes"`
	SHA256     string    `json:"sha256"`
	CreatedAt  time.Time `json:"created_at"`
}

// PruneOptions configures safe retention pruning of terminal historical artifacts.
type PruneOptions struct {
	OlderThan time.Duration
	DryRun    bool
	Now       func() time.Time
}

// DBPruneReport summarizes pruned (or would-be-pruned in dry-run) historical artifacts.
type DBPruneReport struct {
	DryRun                  bool      `json:"dry_run"`
	Cutoff                  time.Time `json:"cutoff"`
	EligibleRuns            int       `json:"eligible_runs"`
	ProtectedRuns           int       `json:"protected_runs"`
	PrunedEvents            int       `json:"pruned_events"`
	PrunedDiffs             int       `json:"pruned_diffs"`
	PrunedSteerMessages     int       `json:"pruned_steer_messages"`
	PrunedBenchVariantDiffs int       `json:"pruned_bench_variant_diffs"`
	PrunedArtifactFiles     int       `json:"pruned_artifact_files"`
	ArtifactCleanupErrors   int       `json:"artifact_cleanup_errors,omitempty"`
	CheckpointedWAL         bool      `json:"checkpointed_wal"`
}

func validateExistingSQLiteSchemaV5(ctx context.Context, db *sql.DB) error {
	var userVersion int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&userVersion); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read sqlite schema version")
	}
	if userVersion == 0 {
		return security.InvalidInputError("sqlite database is uninitialized or empty")
	}
	if userVersion > currentSQLiteSchemaVersion {
		return security.InvalidInputError("sqlite database schema version is newer than this oap binary")
	}
	if userVersion < currentSQLiteSchemaVersion {
		return security.InvalidInputError("sqlite database schema requires migration before live maintenance")
	}
	existingTables, err := listSQLiteTables(ctx, db)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect sqlite tables")
	}
	for _, req := range requiredSQLiteTablesV5 {
		if !existingTables[req] {
			return security.InvalidInputError("sqlite database is missing required oap schema tables")
		}
	}
	missingCols, err := findMissingRequiredColumnsV5(ctx, db, existingTables)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect sqlite table columns")
	}
	if len(missingCols) > 0 {
		return security.InvalidInputError("sqlite database is missing required oap schema columns")
	}
	return nil
}

func findMissingRequiredColumnsV5(ctx context.Context, db *sql.DB, existingTables map[string]bool) ([]string, error) {
	tableNames := make([]string, 0, len(requiredSQLiteColumnsV6))
	for tbl := range requiredSQLiteColumnsV6 {
		tableNames = append(tableNames, tbl)
	}
	sort.Strings(tableNames)

	var missing []string
	for _, tbl := range tableNames {
		if !existingTables[tbl] {
			continue
		}
		cols, err := listSQLiteTableColumns(ctx, db, tbl)
		if err != nil {
			return nil, err
		}
		for _, reqCol := range requiredSQLiteColumnsV6[tbl] {
			if !cols[reqCol] {
				missing = append(missing, tbl+"."+reqCol)
			}
		}
	}
	return missing, nil
}

func listSQLiteTableColumns(ctx context.Context, db *sql.DB, tableName string) (map[string]bool, error) {
	// tableName is strictly sourced from the static compile-time requiredSQLiteColumnsV6 map.
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+tableName+`)`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]bool)
	for rows.Next() {
		var (
			cid         int
			name, ctype string
			notnull     int
			dflt        sql.NullString
			pk          int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		out[name] = true
	}
	return out, rows.Err()
}

// DBStatus inspects schema version, compatibility, integrity, file sizes, and active operational state.
// Safe to execute on a read-only SQLiteStore opened via OpenSQLiteReadOnly without mutating stateDir.
func (s *SQLiteStore) DBStatus(ctx context.Context) (DBStatusReport, error) {
	if s == nil || (s.db == nil && !s.readOnly) {
		return DBStatusReport{}, security.InvalidInputError("sqlite store is not open")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var report DBStatusReport
	err := s.withReadOnlyConn(ctx, false, func(db *sql.DB) error {
		rep := DBStatusReport{
			DBPath:                s.dbPath,
			ExpectedSchemaVersion: currentSQLiteSchemaVersion,
			TableCounts:           make(map[string]int, 10),
		}

		if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&rep.SchemaVersion); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read sqlite schema version")
		}
		if err := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&rep.JournalMode); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read sqlite journal mode")
		}
		var integrity string
		if err := db.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&integrity); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot run sqlite integrity check")
		}
		rep.IntegrityOK = strings.EqualFold(strings.TrimSpace(integrity), "ok")
		if !rep.IntegrityOK {
			rep.IntegrityDetail = "integrity_check_failed"
		}

		if stateRoot, rerr := os.OpenRoot(s.stateDir); rerr == nil {
			if info, serr := stateRoot.Lstat("oap.db"); serr == nil {
				rep.DBBytes = info.Size()
			}
			if info, serr := stateRoot.Lstat("oap.db-wal"); serr == nil {
				rep.WALBytes = info.Size()
			}
			_ = stateRoot.Close()
		}

		existingTables, err := listSQLiteTables(ctx, db)
		if err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect sqlite tables")
		}
		for _, reqTable := range requiredSQLiteTablesV5 {
			if !existingTables[reqTable] {
				rep.MissingTables = append(rep.MissingTables, reqTable)
			}
		}
		missingCols, colErr := findMissingRequiredColumnsV5(ctx, db, existingTables)
		if colErr != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect sqlite table columns")
		}
		rep.MissingColumns = missingCols

		switch {
		case rep.SchemaVersion == 0:
			rep.SchemaCompatible = false
			rep.SchemaDetail = "uninitialized_or_empty_database"
		case rep.SchemaVersion > currentSQLiteSchemaVersion:
			rep.SchemaCompatible = false
			rep.SchemaDetail = "schema_version_newer_than_binary"
		case rep.SchemaVersion < currentSQLiteSchemaVersion:
			rep.SchemaCompatible = false
			rep.SchemaDetail = "schema_migration_required"
		case len(rep.MissingTables) > 0:
			rep.SchemaCompatible = false
			rep.SchemaDetail = "missing_required_tables"
		case len(rep.MissingColumns) > 0:
			rep.SchemaCompatible = false
			rep.SchemaDetail = "missing_required_columns"
		default:
			rep.SchemaCompatible = true
		}

		tableQueries := []struct {
			name  string
			query string
		}{
			{"runs", `SELECT COUNT(*) FROM runs`},
			{"events", `SELECT COUNT(*) FROM events`},
			{"diffs", `SELECT COUNT(*) FROM diffs`},
			{"gates", `SELECT COUNT(*) FROM gates`},
			{"bench_reports", `SELECT COUNT(*) FROM bench_reports`},
			{"bench_variant_diffs", `SELECT COUNT(*) FROM bench_variant_diffs`},
			{"publications", `SELECT COUNT(*) FROM publications`},
			{"queued_jobs", `SELECT COUNT(*) FROM queued_jobs`},
			{"run_snapshots", `SELECT COUNT(*) FROM run_snapshots`},
			{"auth_revocations", `SELECT COUNT(*) FROM auth_revocations`},
			{"craft_sessions", `SELECT COUNT(*) FROM craft_sessions`},
			{"craft_entries", `SELECT COUNT(*) FROM craft_entries`},
			{"craft_checkpoints", `SELECT COUNT(*) FROM craft_checkpoints`},
			{"routing_claims", `SELECT COUNT(*) FROM routing_claims`},
		}
		for _, tq := range tableQueries {
			if !existingTables[tq.name] {
				rep.TableCounts[tq.name] = 0
				continue
			}
			var count int
			if err := db.QueryRowContext(ctx, tq.query).Scan(&count); err != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count sqlite table rows")
			}
			rep.TableCounts[tq.name] = count
		}

		missingColSet := make(map[string]bool, len(rep.MissingColumns))
		for _, col := range rep.MissingColumns {
			missingColSet[col] = true
		}

		if existingTables["queued_jobs"] && !missingColSet["queued_jobs.state"] {
			if err := db.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM queued_jobs WHERE state = 'leased'`,
			).Scan(&rep.ActiveLeasedJobs); err != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count active leased jobs")
			}
			if err := db.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM queued_jobs WHERE state != 'done' AND state != 'leased'`,
			).Scan(&rep.PendingQueuedJobs); err != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count pending queued jobs")
			}
		}
		if existingTables["gates"] && !missingColSet["gates.decision"] {
			if err := db.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM gates WHERE decision = 'pending'`,
			).Scan(&rep.PendingGates); err != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count pending gates")
			}
		}
		if existingTables["publications"] && !missingColSet["publications.state"] {
			if err := db.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM publications WHERE state NOT IN ('published','failed')`,
			).Scan(&rep.InFlightPubs); err != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count in-flight publications")
			}
		}
		report = rep
		return nil
	})
	if err != nil {
		return DBStatusReport{}, err
	}
	return report, nil
}

// BackupTo writes a transactionally consistent, owner-only (0600) online SQLite snapshot to targetPath
// without mutating or migrating the source database.
// Existing destination files, symlinks, and active DB/WAL/SHM/journal paths are rejected fail-closed,
// and destination publishing uses a synchronized temporary file linked atomically so interrupted
// copies never expose a partial destination file.
func (s *SQLiteStore) BackupTo(ctx context.Context, targetPath string) (DBBackupReport, error) {
	if s == nil || (s.db == nil && !s.readOnly) {
		return DBBackupReport{}, security.InvalidInputError("sqlite store is not open")
	}
	rawTarget := strings.TrimSpace(targetPath)
	if rawTarget == "" || strings.ContainsAny(rawTarget, "\x00\r\n") {
		return DBBackupReport{}, security.InvalidInputError("invalid backup target path")
	}
	absTarget, err := filepath.Abs(rawTarget)
	if err != nil {
		return DBBackupReport{}, security.InvalidInputError("cannot resolve backup target path")
	}

	parentDir := filepath.Dir(absTarget)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return DBBackupReport{}, security.InvalidInputError("cannot prepare backup target directory")
	}
	canonicalParent, err := filepath.EvalSymlinks(parentDir)
	if err != nil {
		return DBBackupReport{}, security.SymlinkBlockedError("cannot resolve backup target directory")
	}
	pInfo, err := os.Stat(canonicalParent)
	if err != nil || !pInfo.IsDir() {
		return DBBackupReport{}, security.InvalidInputError("backup target parent is not a directory")
	}
	baseName := filepath.Base(absTarget)
	if baseName == "" || baseName == "." || baseName == ".." {
		return DBBackupReport{}, security.InvalidInputError("invalid backup target filename")
	}
	canonicalTarget := filepath.Join(canonicalParent, baseName)
	canonicalDBPath := s.dbPath
	if resolvedDB, derr := filepath.EvalSymlinks(s.dbPath); derr == nil {
		canonicalDBPath = resolvedDB
	}
	for _, forbidden := range []string{
		s.dbPath,
		s.dbPath + "-wal",
		s.dbPath + "-shm",
		s.dbPath + "-journal",
		canonicalDBPath,
		canonicalDBPath + "-wal",
		canonicalDBPath + "-shm",
		canonicalDBPath + "-journal",
	} {
		if canonicalTarget == forbidden {
			return DBBackupReport{}, security.InvalidInputError("backup target cannot overwrite active database or sidecar files")
		}
	}

	destRoot, err := os.OpenRoot(canonicalParent)
	if err != nil {
		return DBBackupReport{}, security.SymlinkBlockedError("cannot open backup destination directory")
	}
	defer func() { _ = destRoot.Close() }()
	if _, lerr := destRoot.Lstat(baseName); lerr == nil {
		return DBBackupReport{}, security.InvalidInputError("backup target path already exists")
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return DBBackupReport{}, security.InvalidInputError("cannot inspect backup target path")
	}

	// Stage VACUUM INTO inside a private 0700 temp directory outside stateDir so read-only
	// source mounts and cleanly closed source directories remain strictly untouched.
	stageDir, err := os.MkdirTemp("", "oap-backup-*")
	if err != nil {
		return DBBackupReport{}, security.InvalidInputError("cannot prepare backup staging directory")
	}
	defer func() { _ = os.RemoveAll(stageDir) }()
	_ = os.Chmod(stageDir, 0o700) //nolint:gosec // owner-only staging directory requires 0o700 (2026-12-18)
	stagedPath := filepath.Join(stageDir, "backup.db")

	s.mu.Lock()
	vacuumErr := s.withReadOnlyConn(ctx, true, func(db *sql.DB) error {
		var userVersion int
		if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&userVersion); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read sqlite schema version")
		}
		if userVersion < 1 || userVersion > currentSQLiteSchemaVersion {
			return security.InvalidInputError("sqlite database has unsupported or uninitialized schema version")
		}
		tables, err := listSQLiteTables(ctx, db)
		if err != nil || !tables["runs"] {
			return security.InvalidInputError("sqlite database does not contain a valid oap schema")
		}
		// Remove any partial staged file if a speculative immutable read retried onto live WAL.
		_ = os.Remove(stagedPath)
		if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, stagedPath); err != nil {
			return security.InvalidInputError("sqlite online backup failed")
		}
		return nil
	})
	s.mu.Unlock()
	if vacuumErr != nil {
		return DBBackupReport{}, vacuumErr
	}
	if err := verifyStagedSQLiteBackup(ctx, stagedPath); err != nil {
		return DBBackupReport{}, err
	}
	if err := os.Chmod(stagedPath, 0o600); err != nil {
		return DBBackupReport{}, security.InvalidInputError("cannot restrict backup file permissions")
	}

	srcFile, err := os.Open(stagedPath) //nolint:gosec // reads owner-only staged backup file (2026-12-18)
	if err != nil {
		return DBBackupReport{}, security.InvalidInputError("cannot open staged backup snapshot")
	}
	defer func() { _ = srcFile.Close() }()

	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return DBBackupReport{}, security.InvalidInputError("cannot generate backup staging filename")
	}
	tmpName := ".oap-backup-" + hex.EncodeToString(rnd[:]) + ".tmp"

	// Copy and sync into a hidden 0600 temporary file inside destRoot, then publish atomically
	// via hard Link (which fails with EEXIST without overwriting existing files or symlinks).
	tmpFile, err := destRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return DBBackupReport{}, security.InvalidInputError("cannot create temporary backup target file")
	}
	defer func() {
		_ = destRoot.Remove(tmpName)
	}()

	h := sha256.New()
	sizeBytes, copyErr := io.Copy(io.MultiWriter(tmpFile, h), srcFile)
	syncErr := tmpFile.Sync()
	closeErr := tmpFile.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		return DBBackupReport{}, security.InvalidInputError("cannot write and sync backup snapshot")
	}

	if err := destRoot.Link(tmpName, baseName); err != nil {
		if os.IsExist(err) {
			return DBBackupReport{}, security.InvalidInputError("backup target path already exists")
		}
		return DBBackupReport{}, security.InvalidInputError("cannot publish backup snapshot atomically")
	}

	return DBBackupReport{
		SourcePath: s.dbPath,
		BackupPath: canonicalTarget,
		SizeBytes:  sizeBytes,
		SHA256:     hex.EncodeToString(h.Sum(nil)),
		CreatedAt:  time.Now().UTC(),
	}, nil
}

func verifyStagedSQLiteBackup(ctx context.Context, stagedPath string) error {
	dsn := (&url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(stagedPath),
		RawQuery: "mode=ro&_pragma=query_only(ON)",
	}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return security.InvalidInputError("cannot verify staged backup snapshot")
	}
	defer func() { _ = db.Close() }()
	var res string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&res); err != nil || !strings.EqualFold(strings.TrimSpace(res), "ok") {
		return security.InvalidInputError("staged backup snapshot failed integrity check")
	}
	return nil
}

// Prune removes historical transcripts, diffs, steer messages, and benchmark variant diff blobs
// older than opts.OlderThan while strictly preserving active/leased/paused jobs, pending gates,
// non-published (in-flight, reconciliation-required, or retryable failed) publications, active
// publish reservations, run summaries, and auth revocations. DryRun is safe on a read-only store.
func (s *SQLiteStore) Prune(ctx context.Context, opts PruneOptions) (DBPruneReport, error) {
	if s == nil || (s.db == nil && !s.readOnly) {
		return DBPruneReport{}, security.InvalidInputError("sqlite store is not open")
	}
	if !opts.DryRun && (s.readOnly || s.db == nil) {
		return DBPruneReport{}, security.InvalidInputError("cannot prune read-only sqlite store")
	}
	if opts.OlderThan <= 0 {
		return DBPruneReport{}, security.InvalidInputError("prune --older-than must be a positive duration")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	cutoff := nowFn().UTC().Add(-opts.OlderThan)
	cutoffNS := cutoff.UnixNano()

	s.mu.Lock()
	defer s.mu.Unlock()

	if opts.DryRun {
		return s.pruneDryRunLocked(ctx, cutoff, cutoffNS)
	}
	if err := validateStateDirNoSymlinks(s.stateDir, true); err != nil {
		return DBPruneReport{}, err
	}

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return DBPruneReport{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin prune transaction")
	}
	defer func() { _ = tx.Rollback() }()

	eligibleRunIDs, protectedRuns, err := selectPrunableRuns(ctx, tx, cutoffNS)
	if err != nil {
		return DBPruneReport{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot select prunable runs")
	}

	report := DBPruneReport{
		DryRun:        false,
		Cutoff:        cutoff,
		EligibleRuns:  len(eligibleRunIDs),
		ProtectedRuns: protectedRuns,
	}

	for _, runID := range eligibleRunIDs {
		var evCount, diffCount, steerCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE run_id = ?`, runID).Scan(&evCount); err != nil {
			return DBPruneReport{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count prunable events")
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM diffs WHERE run_id = ?`, runID).Scan(&diffCount); err != nil {
			return DBPruneReport{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count prunable diffs")
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM steer_messages WHERE run_id = ?`, runID).Scan(&steerCount); err != nil {
			return DBPruneReport{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count prunable steer messages")
		}
		report.PrunedEvents += evCount
		report.PrunedDiffs += diffCount
		report.PrunedSteerMessages += steerCount

		if _, err := tx.ExecContext(ctx, `DELETE FROM events WHERE run_id = ?`, runID); err != nil {
			return DBPruneReport{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prune run events")
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM diffs WHERE run_id = ?`, runID); err != nil {
			return DBPruneReport{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prune run diffs")
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM steer_messages WHERE run_id = ?`, runID); err != nil {
			return DBPruneReport{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prune run steer messages")
		}
	}

	prunableBenchIDs, err := selectPrunableBenchIDs(ctx, tx, cutoffNS)
	if err != nil {
		return DBPruneReport{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot select prunable benchmarks")
	}
	for _, benchID := range prunableBenchIDs {
		var bvCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM bench_variant_diffs WHERE bench_id = ?`, benchID).Scan(&bvCount); err != nil {
			return DBPruneReport{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count prunable bench variant diffs")
		}
		report.PrunedBenchVariantDiffs += bvCount
		if bvCount > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM bench_variant_diffs WHERE bench_id = ?`, benchID); err != nil {
				return DBPruneReport{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prune bench variant diffs")
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return DBPruneReport{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit prune transaction")
	}

	// Remove on-disk mirror files safely via stateDir-anchored pinned os.Root handles only after commit.
	removed, cleanupErrs := removeRunArtifactFilesSafe(s.stateDir, eligibleRunIDs)
	report.PrunedArtifactFiles = removed
	report.ArtifactCleanupErrors = cleanupErrs

	if report.PrunedEvents > 0 || report.PrunedDiffs > 0 || report.PrunedSteerMessages > 0 || report.PrunedBenchVariantDiffs > 0 {
		var busy, logFrames, checkpointed int
		if err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed); err == nil && busy == 0 {
			report.CheckpointedWAL = true
		}
	}
	if cleanupErrs > 0 {
		return report, security.NewBoundaryError(security.ErrInvalidInput, "artifact_cleanup_failed", "pruned sqlite rows but failed to remove one or more run artifact files")
	}
	return report, nil
}

func (s *SQLiteStore) pruneDryRunLocked(ctx context.Context, cutoff time.Time, cutoffNS int64) (DBPruneReport, error) {
	if err := validateStateDirNoSymlinks(s.stateDir, true); err != nil {
		return DBPruneReport{}, err
	}
	var report DBPruneReport
	err := s.withReadOnlyConn(ctx, false, func(db *sql.DB) error {
		if err := validateExistingSQLiteSchemaV5(ctx, db); err != nil {
			return err
		}
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot begin dry-run prune query")
		}
		defer func() { _ = tx.Rollback() }()

		eligibleRunIDs, protectedRuns, err := selectPrunableRuns(ctx, tx, cutoffNS)
		if err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot select prunable runs")
		}
		rep := DBPruneReport{
			DryRun:        true,
			Cutoff:        cutoff,
			EligibleRuns:  len(eligibleRunIDs),
			ProtectedRuns: protectedRuns,
		}
		for _, runID := range eligibleRunIDs {
			var evCount, diffCount, steerCount int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE run_id = ?`, runID).Scan(&evCount); err != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count prunable events")
			}
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM diffs WHERE run_id = ?`, runID).Scan(&diffCount); err != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count prunable diffs")
			}
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM steer_messages WHERE run_id = ?`, runID).Scan(&steerCount); err != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count prunable steer messages")
			}
			rep.PrunedEvents += evCount
			rep.PrunedDiffs += diffCount
			rep.PrunedSteerMessages += steerCount
		}

		prunableBenchIDs, err := selectPrunableBenchIDs(ctx, tx, cutoffNS)
		if err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot select prunable benchmarks")
		}
		for _, benchID := range prunableBenchIDs {
			var bvCount int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM bench_variant_diffs WHERE bench_id = ?`, benchID).Scan(&bvCount); err != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count prunable bench variant diffs")
			}
			rep.PrunedBenchVariantDiffs += bvCount
		}

		fileCount, ferr := countRunArtifactFilesSafe(s.stateDir, eligibleRunIDs)
		if ferr != nil {
			return ferr
		}
		rep.PrunedArtifactFiles = fileCount
		report = rep
		return nil
	})
	if err != nil {
		return DBPruneReport{}, err
	}
	return report, nil
}

func selectPrunableRuns(ctx context.Context, tx *sql.Tx, cutoffNS int64) (eligible []string, protected int, err error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT r.id
		FROM runs r
		WHERE r.status IN ('succeeded', 'failed', 'cancelled', 'blocked')
		  AND r.updated_at_ns < ?
		  AND NOT EXISTS (
		    SELECT 1 FROM queued_jobs q
		    WHERE q.run_id = r.id
		      AND q.state != 'done'
		  )
		  AND NOT EXISTS (
		    SELECT 1 FROM gates g
		    WHERE g.run_id = r.id
		      AND g.decision = 'pending'
		  )
		  AND NOT EXISTS (
		    SELECT 1 FROM publications p
		    WHERE p.run_id = r.id
		      AND p.state != 'published'
		  )
		  AND NOT EXISTS (
		    SELECT 1 FROM publish_reservations pr
		    WHERE pr.run_id = r.id
		      AND pr.status = 'reserved'
		  )
		ORDER BY r.updated_at_ns ASC, r.id ASC
	`, cutoffNS)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, 0, err
		}
		eligible = append(eligible, id)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	var totalRuns int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs`).Scan(&totalRuns); err != nil {
		return nil, 0, err
	}
	protected = totalRuns - len(eligible)
	if protected < 0 {
		protected = 0
	}
	return eligible, protected, nil
}

func selectPrunableBenchIDs(ctx context.Context, tx *sql.Tx, cutoffNS int64) ([]string, error) {
	pendingBenchIDs := make(map[string]bool)
	gRows, err := tx.QueryContext(ctx, `SELECT metadata_json FROM gates WHERE decision = 'pending' AND metadata_json != ''`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = gRows.Close() }()
	for gRows.Next() {
		var raw string
		if err := gRows.Scan(&raw); err != nil {
			return nil, err
		}
		var meta map[string]string
		if json.Unmarshal([]byte(raw), &meta) == nil {
			if bid := strings.TrimSpace(meta["bench_id"]); bid != "" {
				pendingBenchIDs[bid] = true
			}
		}
	}
	if err := gRows.Err(); err != nil {
		return nil, err
	}

	bRows, err := tx.QueryContext(ctx, `SELECT id FROM bench_reports WHERE created_at_ns < ? ORDER BY created_at_ns ASC, id ASC`, cutoffNS)
	if err != nil {
		return nil, err
	}
	defer func() { _ = bRows.Close() }()
	var out []string
	for bRows.Next() {
		var bid string
		if err := bRows.Scan(&bid); err != nil {
			return nil, err
		}
		if !pendingBenchIDs[bid] {
			out = append(out, bid)
		}
	}
	if err := bRows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func listSQLiteTables(ctx context.Context, db *sql.DB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out[name] = true
	}
	return out, rows.Err()
}

func openValidatedRunsRoot(stateDir string) (*os.Root, *os.Root, bool, error) {
	stateRoot, err := os.OpenRoot(stateDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, false, nil
		}
		return nil, nil, false, security.SymlinkBlockedError("cannot open state directory")
	}
	runsInfo, lerr := stateRoot.Lstat("runs")
	if lerr != nil {
		_ = stateRoot.Close()
		if errors.Is(lerr, os.ErrNotExist) {
			return nil, nil, false, nil
		}
		return nil, nil, false, security.SymlinkBlockedError("cannot inspect runs artifact directory")
	}
	if runsInfo.Mode()&os.ModeSymlink != 0 || !runsInfo.IsDir() {
		_ = stateRoot.Close()
		return nil, nil, false, security.SymlinkBlockedError("runs artifact directory must not be a symlink")
	}
	runsRoot, oerr := stateRoot.OpenRoot("runs")
	if oerr != nil {
		_ = stateRoot.Close()
		return nil, nil, false, security.SymlinkBlockedError("cannot open runs artifact directory")
	}
	openedInfo, serr := runsRoot.Stat(".")
	if serr != nil || !os.SameFile(runsInfo, openedInfo) {
		_ = runsRoot.Close()
		_ = stateRoot.Close()
		return nil, nil, false, security.SymlinkBlockedError("runs artifact directory substituted during open")
	}
	return stateRoot, runsRoot, true, nil
}

func openPinnedRunDir(runsRoot *os.Root, runID string) (*os.Root, os.FileInfo, bool, error) {
	dInfo, lerr := runsRoot.Lstat(runID)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil, nil, false, nil
		}
		return nil, nil, false, security.SymlinkBlockedError("cannot inspect run artifact directory")
	}
	if dInfo.Mode()&os.ModeSymlink != 0 || !dInfo.IsDir() {
		return nil, nil, false, security.SymlinkBlockedError("run artifact directory must not be a symlink")
	}
	runRoot, oerr := runsRoot.OpenRoot(runID)
	if oerr != nil {
		if errors.Is(oerr, os.ErrNotExist) {
			return nil, nil, false, nil
		}
		return nil, nil, false, security.SymlinkBlockedError("cannot open run artifact directory")
	}
	// os.Root follows relative symlinks inside its boundary, so compare the pinned handle's
	// identity against the earlier Lstat via os.SameFile to defeat directory substitution races.
	openedInfo, serr := runRoot.Stat(".")
	if serr != nil || !os.SameFile(dInfo, openedInfo) {
		_ = runRoot.Close()
		return nil, nil, false, security.SymlinkBlockedError("run artifact directory substituted during open")
	}
	return runRoot, dInfo, true, nil
}

func countRunArtifactFilesSafe(stateDir string, runIDs []string) (int, error) {
	stateRoot, runsRoot, exists, err := openValidatedRunsRoot(stateDir)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil
	}
	defer func() {
		_ = runsRoot.Close()
		_ = stateRoot.Close()
	}()

	count := 0
	for _, runID := range runIDs {
		if validateRunID(runID) != nil {
			continue
		}
		runRoot, _, present, perr := openPinnedRunDir(runsRoot, runID)
		if perr != nil {
			return 0, perr
		}
		if !present {
			continue
		}
		for _, name := range []string{"transcript.jsonl", "diff.patch"} {
			fInfo, serr := runRoot.Lstat(name)
			if serr == nil && fInfo.Mode()&os.ModeSymlink == 0 && fInfo.Mode().IsRegular() {
				count++
			}
		}
		_ = runRoot.Close()
	}
	return count, nil
}

func removeRunArtifactFilesSafe(stateDir string, runIDs []string) (removed, errCount int) {
	stateRoot, runsRoot, exists, err := openValidatedRunsRoot(stateDir)
	if err != nil {
		if len(runIDs) == 0 {
			return 0, 1
		}
		return 0, len(runIDs)
	}
	if !exists {
		return 0, 0
	}
	defer func() {
		_ = runsRoot.Close()
		_ = stateRoot.Close()
	}()

	for _, runID := range runIDs {
		if validateRunID(runID) != nil {
			errCount++
			continue
		}
		runRoot, dInfo, present, perr := openPinnedRunDir(runsRoot, runID)
		if perr != nil {
			errCount++
			continue
		}
		if !present {
			continue
		}
		for _, name := range []string{"transcript.jsonl", "diff.patch"} {
			fInfo, serr := runRoot.Lstat(name)
			if serr != nil {
				if errors.Is(serr, os.ErrNotExist) {
					continue
				}
				errCount++
				continue
			}
			if fInfo.Mode()&os.ModeSymlink != 0 || !fInfo.Mode().IsRegular() {
				errCount++
				continue
			}
			if rerr := runRoot.Remove(name); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				errCount++
				continue
			}
			removed++
		}
		_ = runRoot.Close()
		if afterInfo, aerr := runsRoot.Lstat(runID); aerr == nil && afterInfo.Mode()&os.ModeSymlink == 0 && afterInfo.IsDir() && os.SameFile(dInfo, afterInfo) {
			_ = runsRoot.Remove(runID) // removes directory only if empty
		}
	}
	return removed, errCount
}

// GetMetricsSnapshot gathers lightweight aggregate operational counts for Prometheus exposition
// without executing full PRAGMA integrity_check scans.
func addInt64Checked(acc, delta int64) (int64, bool) {
	if (delta > 0 && acc > math.MaxInt64-delta) || (delta < 0 && acc < math.MinInt64-delta) {
		return 0, false
	}
	return acc + delta, true
}

func (s *SQLiteStore) GetMetricsSnapshot(ctx context.Context) (domain.MetricsSnapshot, error) {
	if s == nil || s.db == nil {
		return domain.MetricsSnapshot{}, security.InvalidInputError("sqlite store is not open")
	}
	snap := domain.MetricsSnapshot{
		RunsByModeStatus:    make(map[domain.RunMode]map[domain.RunStatus]int),
		PublicationsByState: make(map[domain.PublicationState]int),
		QueuedJobsByState:   make(map[string]int),
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot begin metrics snapshot transaction")
	}
	defer func() { _ = tx.Rollback() }()

	if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&snap.SchemaVersion); err != nil {
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read sqlite schema version")
	}

	runRows, err := tx.QueryContext(ctx, `SELECT mode, status, COUNT(*) FROM runs GROUP BY mode, status`)
	if err != nil {
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot aggregate run metrics")
	}
	for runRows.Next() {
		var modeStr, statusStr string
		var count int
		if serr := runRows.Scan(&modeStr, &statusStr, &count); serr != nil {
			_ = runRows.Close()
			return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode run metric row")
		}
		mode := domain.RunMode(modeStr)
		status := domain.RunStatus(statusStr)
		if snap.RunsByModeStatus[mode] == nil {
			snap.RunsByModeStatus[mode] = make(map[domain.RunStatus]int)
		}
		snap.RunsByModeStatus[mode][status] += count
	}
	if err := runRows.Err(); err != nil {
		_ = runRows.Close()
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate run metrics")
	}
	_ = runRows.Close()

	usageRows, err := tx.QueryContext(ctx, `SELECT usage_json FROM runs WHERE usage_json != ''`)
	if err != nil {
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot aggregate usage metrics")
	}
	for usageRows.Next() {
		var raw string
		if serr := usageRows.Scan(&raw); serr != nil {
			_ = usageRows.Close()
			return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode usage metric row")
		}
		var u domain.UsageSummary
		if uerr := json.Unmarshal([]byte(raw), &u); uerr != nil {
			_ = usageRows.Close()
			return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode usage summary metrics")
		}
		if verr := u.Validate(); verr != nil {
			_ = usageRows.Close()
			return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "invalid persisted usage summary metrics")
		}
		var ok bool
		if snap.UsageRequests, ok = addInt64Checked(snap.UsageRequests, int64(u.Requests)); !ok {
			_ = usageRows.Close()
			return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "usage request count overflow")
		}
		if snap.UsageInputTokens, ok = addInt64Checked(snap.UsageInputTokens, u.InputTokens); !ok {
			_ = usageRows.Close()
			return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "usage input token count overflow")
		}
		if snap.UsageOutputTokens, ok = addInt64Checked(snap.UsageOutputTokens, u.OutputTokens); !ok {
			_ = usageRows.Close()
			return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "usage output token count overflow")
		}
		sumUSD := snap.UsageEstimatedUSD + u.EstimatedUSD
		if math.IsNaN(u.EstimatedUSD) || math.IsInf(u.EstimatedUSD, 0) || math.IsNaN(sumUSD) || math.IsInf(sumUSD, 0) {
			_ = usageRows.Close()
			return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "usage estimated usd overflow")
		}
		snap.UsageEstimatedUSD = sumUSD
	}
	if err := usageRows.Err(); err != nil {
		_ = usageRows.Close()
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate usage metrics")
	}
	_ = usageRows.Close()

	gs := domain.GateStats{ByKind: make(map[domain.GateKind]int)}
	gateRows, err := tx.QueryContext(ctx, `SELECT kind, decision FROM gates`)
	if err != nil {
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query gate stats")
	}
	for gateRows.Next() {
		var kindStr, decStr string
		if scanErr := gateRows.Scan(&kindStr, &decStr); scanErr != nil {
			_ = gateRows.Close()
			return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode gate stats")
		}
		gs.Total++
		kind := domain.GateKind(kindStr)
		gs.ByKind[kind]++
		if kind == domain.GateKindMeatProxy {
			gs.MeatProxyCount++
		}
		switch domain.GateDecision(decStr) {
		case domain.GateDecisionPending:
			gs.Pending++
		case domain.GateDecisionApproved:
			gs.Approved++
		case domain.GateDecisionRejected:
			gs.Rejected++
		}
	}
	if err := gateRows.Err(); err != nil {
		_ = gateRows.Close()
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate gate stats")
	}
	_ = gateRows.Close()
	if gs.Total > 0 {
		gs.MeatProxyRatio = float64(gs.MeatProxyCount) / float64(gs.Total)
	}
	snap.GateStats = gs

	pubRows, err := tx.QueryContext(ctx, `SELECT state, COUNT(*) FROM publications GROUP BY state`)
	if err != nil {
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot aggregate publication metrics")
	}
	for pubRows.Next() {
		var stateStr string
		var count int
		if serr := pubRows.Scan(&stateStr, &count); serr != nil {
			_ = pubRows.Close()
			return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode publication metric row")
		}
		snap.PublicationsByState[domain.PublicationState(stateStr)] += count
	}
	if err := pubRows.Err(); err != nil {
		_ = pubRows.Close()
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate publication metrics")
	}
	_ = pubRows.Close()

	schedRows, err := tx.QueryContext(ctx, `SELECT enabled, COUNT(*) FROM schedules GROUP BY enabled`)
	if err != nil {
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot aggregate schedule metrics")
	}
	for schedRows.Next() {
		var enabledInt, count int
		if serr := schedRows.Scan(&enabledInt, &count); serr != nil {
			_ = schedRows.Close()
			return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode schedule metric row")
		}
		if enabledInt != 0 {
			snap.SchedulesEnabled += count
		} else {
			snap.SchedulesDisabled += count
		}
	}
	if err := schedRows.Err(); err != nil {
		_ = schedRows.Close()
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate schedule metrics")
	}
	_ = schedRows.Close()

	jobRows, err := tx.QueryContext(ctx, `SELECT state, COUNT(*) FROM queued_jobs GROUP BY state`)
	if err != nil {
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot aggregate queued job metrics")
	}
	for jobRows.Next() {
		var stateStr string
		var count int
		if serr := jobRows.Scan(&stateStr, &count); serr != nil {
			_ = jobRows.Close()
			return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode queued job metric row")
		}
		snap.QueuedJobsByState[stateStr] += count
	}
	if err := jobRows.Err(); err != nil {
		_ = jobRows.Close()
		return domain.MetricsSnapshot{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate queued job metrics")
	}
	_ = jobRows.Close()
	_ = tx.Commit()

	if stateRoot, rerr := os.OpenRoot(s.stateDir); rerr == nil {
		if info, serr := stateRoot.Lstat("oap.db"); serr == nil {
			snap.DBBytes = info.Size()
		}
		if info, serr := stateRoot.Lstat("oap.db-wal"); serr == nil {
			snap.WALBytes = info.Size()
		}
		_ = stateRoot.Close()
	}
	return snap, nil
}

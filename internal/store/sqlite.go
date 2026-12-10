package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver (zero CGO).

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	maxDiffBytes = 16 << 20
	sqliteSchema = `
CREATE TABLE IF NOT EXISTS runs (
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
`
)

var validRunIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// SQLiteStore implements Store using pure-Go SQLite WAL plus per-run JSONL
// transcripts and patch artifacts checked by SecretBackstop.
type SQLiteStore struct {
	db       *sql.DB
	runsDir  string
	backstop *security.SecretBackstop
	mu       sync.Mutex
}

// OpenSQLite initializes or opens a WAL-mode SQLite store and run artifact directory under stateDir.
func OpenSQLite(stateDir string, backstop *security.SecretBackstop) (*SQLiteStore, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, security.InvalidInputError("state directory must not be empty")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	runsDir := filepath.Join(stateDir, "runs")
	if err := os.MkdirAll(runsDir, 0o750); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot prepare state directory")
	}

	dbPath := filepath.Join(stateDir, "oap.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot open sqlite database")
	}
	db.SetMaxOpenConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, pragma := range []string{
		"PRAGMA busy_timeout=5000;",
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA foreign_keys=ON;",
	} {
		if err := execSQLiteWithBusyRetry(ctx, db, pragma); err != nil {
			_ = db.Close()
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot configure sqlite pragmas")
		}
	}
	if err := execSQLiteWithBusyRetry(ctx, db, sqliteSchema); err != nil {
		_ = db.Close()
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_open_failed", "cannot initialize sqlite schema")
	}

	return &SQLiteStore{
		db:       db,
		runsDir:  runsDir,
		backstop: backstop,
	}, nil
}

func execSQLiteWithBusyRetry(ctx context.Context, db *sql.DB, stmt string) error {
	for {
		_, err := db.ExecContext(ctx, stmt)
		if err == nil {
			return nil
		}
		lower := strings.ToLower(err.Error())
		if !strings.Contains(lower, "busy") && !strings.Contains(lower, "locked") {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(15 * time.Millisecond):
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
	if !validRunIDRe.MatchString(runID) || strings.Contains(runID, "..") {
		return security.InvalidInputError("invalid run id")
	}
	return nil
}

func (s *SQLiteStore) runArtifactDir(runID string) string {
	return filepath.Join(s.runsDir, runID)
}

func (s *SQLiteStore) checkRunSecrets(run domain.Run) (string, error) {
	for _, field := range []string{run.ID, run.Repo, run.Harness, run.Runner, run.Summary} {
		if field == "" {
			continue
		}
		if err := s.backstop.Check([]byte(field)); err != nil {
			return "", err
		}
	}
	for k, v := range run.Labels {
		if err := s.backstop.Check([]byte(k)); err != nil {
			return "", err
		}
		if err := s.backstop.Check([]byte(v)); err != nil {
			return "", err
		}
	}
	if len(run.Labels) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(run.Labels)
	if err != nil {
		return "", security.InvalidInputError("cannot encode run labels")
	}
	if err := s.backstop.Check(raw); err != nil {
		return "", err
	}
	return string(raw), nil
}

func (s *SQLiteStore) checkEventSecrets(ev domain.Event) (string, error) {
	for _, field := range []string{ev.ID, ev.RunID, ev.Type, ev.Summary} {
		if field == "" {
			continue
		}
		if err := s.backstop.Check([]byte(field)); err != nil {
			return "", err
		}
	}
	for k, v := range ev.Metadata {
		if err := s.backstop.Check([]byte(k)); err != nil {
			return "", err
		}
		if err := s.backstop.Check([]byte(v)); err != nil {
			return "", err
		}
	}
	if len(ev.Metadata) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(ev.Metadata)
	if err != nil {
		return "", security.InvalidInputError("cannot encode event metadata")
	}
	if err := s.backstop.Check(raw); err != nil {
		return "", err
	}
	return string(raw), nil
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
	labelsJSON, err := s.checkRunSecrets(run)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.runArtifactDir(run.ID), 0o750); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prepare run artifact directory")
	}

	const q = `INSERT INTO runs (id, mode, status, repo, harness, runner, exit_code, summary, created_at_ns, updated_at_ns, labels_json)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = s.db.ExecContext(ctx, q,
		run.ID,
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
	labelsJSON, err := s.checkRunSecrets(run)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `UPDATE runs SET mode=?, status=?, repo=?, harness=?, runner=?, exit_code=?, summary=?, updated_at_ns=?, labels_json=? WHERE id=?`
	res, err := s.db.ExecContext(ctx, q,
		string(run.Mode),
		string(run.Status),
		run.Repo,
		run.Harness,
		run.Runner,
		run.ExitCode,
		run.Summary,
		run.UpdatedAt.UTC().UnixNano(),
		labelsJSON,
		run.ID,
	)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update run record")
	}
	affected, err := res.RowsAffected()
	if err != nil || affected == 0 {
		return security.InvalidInputError("run not found")
	}
	return nil
}

// GetRun fetches one Run by ID, returning found=false if absent.
func (s *SQLiteStore) GetRun(ctx context.Context, runID string) (domain.Run, bool, error) {
	if s == nil || s.db == nil {
		return domain.Run{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return domain.Run{}, false, err
	}

	const q = `SELECT id, mode, status, repo, harness, runner, exit_code, summary, created_at_ns, updated_at_ns, labels_json FROM runs WHERE id=?`
	row := s.db.QueryRowContext(ctx, q, runID)
	run, err := scanRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Run{}, false, nil
	}
	if err != nil {
		return domain.Run{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read run record")
	}
	return run, true, nil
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
		rows, err = s.db.QueryContext(ctx, `SELECT id, mode, status, repo, harness, runner, exit_code, summary, created_at_ns, updated_at_ns, labels_json FROM runs ORDER BY created_at_ns DESC, id DESC LIMIT ?`, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT id, mode, status, repo, harness, runner, exit_code, summary, created_at_ns, updated_at_ns, labels_json FROM runs ORDER BY created_at_ns DESC, id DESC`)
	}
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query runs")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.Run
	for rows.Next() {
		r, scanErr := scanRun(rows)
		if scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode run record")
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate runs")
	}
	return out, nil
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

	const q = `INSERT INTO events (id, run_id, seq, type, ts_ns, summary, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?)`
	if _, err := s.db.ExecContext(ctx, q,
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

	runDir := s.runArtifactDir(ev.RunID)
	if err := os.MkdirAll(runDir, 0o750); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prepare transcript directory")
	}
	transcriptPath := filepath.Join(runDir, "transcript.jsonl")
	f, err := os.OpenFile(transcriptPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // validated runID inside host stateDir (2026-12-09)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot open transcript file")
	}
	_, werr := f.Write(append(line, '\n'))
	cerr := f.Close()
	if werr != nil || cerr != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot append transcript line")
	}
	return nil
}

// ListEvents returns chronological events for runID strictly after afterSeq.
func (s *SQLiteStore) ListEvents(ctx context.Context, runID string, afterSeq int64) ([]domain.Event, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return nil, err
	}

	const q = `SELECT id, run_id, seq, type, ts_ns, summary, metadata_json FROM events WHERE run_id=? AND seq>? ORDER BY seq ASC`
	rows, err := s.db.QueryContext(ctx, q, runID, afterSeq)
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

// SaveDiff checks patch against SecretBackstop, stores it in SQLite, and writes
// <stateDir>/runs/<runID>/diff.patch atomically with mode 0o600.
func (s *SQLiteStore) SaveDiff(ctx context.Context, runID string, patch []byte) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return err
	}
	if len(patch) > maxDiffBytes {
		return security.InvalidInputError("diff patch exceeds size limit")
	}
	if err := s.backstop.Check(patch); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO diffs (run_id, patch, updated_at_ns) VALUES (?, ?, ?)
ON CONFLICT(run_id) DO UPDATE SET patch=excluded.patch, updated_at_ns=excluded.updated_at_ns`
	if _, err := s.db.ExecContext(ctx, q, runID, patch, time.Now().UTC().UnixNano()); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot save run diff")
	}

	runDir := s.runArtifactDir(runID)
	if err := os.MkdirAll(runDir, 0o750); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prepare diff directory")
	}
	diffPath := filepath.Join(runDir, "diff.patch")
	tmpPath := diffPath + ".tmp"
	if err := os.WriteFile(tmpPath, patch, 0o600); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot write diff artifact")
	}
	if err := os.Rename(tmpPath, diffPath); err != nil {
		_ = os.Remove(tmpPath)
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize diff artifact")
	}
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

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRun(rs rowScanner) (domain.Run, error) {
	var (
		r          domain.Run
		modeStr    string
		statusStr  string
		createdNs  int64
		updatedNs  int64
		labelsJSON string
	)
	if err := rs.Scan(
		&r.ID,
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
	return r, nil
}

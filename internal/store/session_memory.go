package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"math"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	maxMemoryIndexEntryBytes    = 32 << 10
	maxMemorySnippetBytes       = 320
	defaultMemorySearchLimit    = 10
	maxMemorySearchLimit        = 50
	maxMemoryFTSTokens          = 12
	defaultBackfillBatchSize    = 250
	maxBackfillBatchBufferBytes = 4 << 20
	perBackfillBatchTimeout     = 15 * time.Second
	backfillScopeEntries        = "entries"
	backfillScopeCheckpoints    = "checkpoints"
)

type sqlExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// initSessionMemoryBackfillCursorConn runs inside the O(1) v11 schema migration transaction.
// It snapshots MAX(rowid) for craft_entries and craft_checkpoints so newly appended post-v11
// rows (which are indexed synchronously by AppendCraftEntry / CreateCraftSessionWithEntriesAtomic)
// strictly lie above target_rowid and are never double-indexed by resumable backfill batches.
func initSessionMemoryBackfillCursorConn(ctx context.Context, conn *sql.Conn) error {
	var maxEntryRowID, maxCPRowID int64
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(rowid), 0) FROM craft_entries`).Scan(&maxEntryRowID); err != nil {
		return err
	}
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(rowid), 0) FROM craft_checkpoints`).Scan(&maxCPRowID); err != nil {
		return err
	}
	nowNs := time.Now().UTC().UnixNano()
	entriesDone := 0
	if maxEntryRowID == 0 {
		entriesDone = 1
	}
	cpsDone := 0
	if maxCPRowID == 0 {
		cpsDone = 1
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT OR REPLACE INTO session_memory_backfill (scope, last_rowid, target_rowid, done, updated_at) VALUES (?, 0, ?, ?, ?)`,
		backfillScopeEntries, maxEntryRowID, entriesDone, nowNs,
	); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT OR REPLACE INTO session_memory_backfill (scope, last_rowid, target_rowid, done, updated_at) VALUES (?, 0, ?, ?, ?)`,
		backfillScopeCheckpoints, maxCPRowID, cpsDone, nowNs,
	); err != nil {
		return err
	}
	return nil
}

func (s *SQLiteStore) runPendingSessionMemoryBackfill(ctx context.Context) error {
	for {
		batchCtx, cancel := context.WithTimeout(ctx, perBackfillBatchTimeout)
		processed, done, err := s.BackfillSessionMemoryBatch(batchCtx, defaultBackfillBatchSize)
		cancel()
		if err != nil {
			return err
		}
		if done || processed == 0 {
			return nil
		}
	}
}

// BackfillSessionMemoryBatch processes up to batchSize (and ~4 MiB) of pending pre-v11
// craft_entries or craft_checkpoints rows strictly by keyset (rowid > last_rowid AND
// rowid <= target_rowid), committing cursor progress atomically after every batch so
// interruptions resume idempotently with zero duplicates and bounded memory.
func (s *SQLiteStore) BackfillSessionMemoryBatch(ctx context.Context, batchSize int) (int, bool, error) {
	if s == nil || s.db == nil {
		return 0, false, security.InvalidInputError("store is not initialized")
	}
	if s.readOnly {
		return 0, true, nil
	}
	if batchSize <= 0 {
		batchSize = defaultBackfillBatchSize
	}
	if batchSize > 1000 {
		batchSize = 1000
	}
	backstop := s.backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return 0, false, err
	}

	processed, done, err := s.backfillEntriesBatchLocked(ctx, batchSize, backstop)
	if err != nil {
		return processed, false, err
	}
	if !done {
		return processed, false, nil
	}
	cpProcessed, cpDone, err := s.backfillCheckpointsBatchLocked(ctx, batchSize, backstop)
	if err != nil {
		return processed + cpProcessed, false, err
	}
	return processed + cpProcessed, cpDone, nil
}

func (s *SQLiteStore) readBackfillCursorTx(ctx context.Context, tx *sql.Tx, scope string) (lastRowID, targetRowID int64, done bool, exists bool, err error) {
	var doneInt int
	err = tx.QueryRowContext(ctx,
		`SELECT last_rowid, target_rowid, done FROM session_memory_backfill WHERE scope = ?`,
		scope,
	).Scan(&lastRowID, &targetRowID, &doneInt)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, true, false, nil
	}
	if err != nil {
		return 0, 0, false, false, err
	}
	return lastRowID, targetRowID, doneInt != 0, true, nil
}

func (s *SQLiteStore) backfillEntriesBatchLocked(ctx context.Context, batchSize int, backstop *security.SecretBackstop) (int, bool, error) {
	// Acquire the BEGIN IMMEDIATE write lock before reading the cursor and batch rows
	// so concurrent processes opening a v10 DB never select and double-index the same range.
	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback() }()

	lastRowID, targetRowID, done, exists, err := s.readBackfillCursorTx(ctx, tx, backfillScopeEntries)
	if err != nil {
		return 0, false, err
	}
	if !exists || done {
		return 0, true, nil
	}

	type entryRow struct {
		rowID       int64
		sessionID   string
		entryID     string
		repoRoot    string
		kind        string
		payloadJSON string
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT e.rowid, e.session_id, e.id, s.repo_root, e.kind, e.payload_json
		FROM craft_entries e
		JOIN craft_sessions s ON s.id = e.session_id
		WHERE e.rowid > ? AND e.rowid <= ?
		ORDER BY e.rowid ASC
		LIMIT ?`, lastRowID, targetRowID, batchSize)
	if err != nil {
		return 0, false, err
	}
	var batch []entryRow
	batchBytes := 0
	for rows.Next() {
		var r entryRow
		if scanErr := rows.Scan(&r.rowID, &r.sessionID, &r.entryID, &r.repoRoot, &r.kind, &r.payloadJSON); scanErr != nil {
			_ = rows.Close()
			return 0, false, scanErr
		}
		batch = append(batch, r)
		batchBytes += len(r.payloadJSON)
		if batchBytes >= maxBackfillBatchBufferBytes {
			break
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, false, err
	}
	// Close cursor before issuing writes on the single SQLite transaction connection.
	_ = rows.Close()

	nowNs := time.Now().UTC().UnixNano()
	if len(batch) == 0 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE session_memory_backfill SET last_rowid = target_rowid, done = 1, updated_at = ? WHERE scope = ?`,
			nowNs, backfillScopeEntries,
		); err != nil {
			return 0, false, err
		}
		if err := tx.Commit(); err != nil {
			return 0, false, err
		}
		return 0, true, nil
	}

	nextLast := lastRowID
	for _, r := range batch {
		if err := ctx.Err(); err != nil {
			return 0, false, err
		}
		if err := indexCraftEntryMemoryExec(ctx, tx, r.sessionID, r.entryID, r.repoRoot, r.kind, r.payloadJSON, backstop); err != nil {
			return 0, false, err
		}
		nextLast = r.rowID
	}
	scopeDone := 0
	if nextLast >= targetRowID || (len(batch) < batchSize && batchBytes < maxBackfillBatchBufferBytes) {
		scopeDone = 1
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE session_memory_backfill SET last_rowid = ?, done = ?, updated_at = ? WHERE scope = ?`,
		nextLast, scopeDone, nowNs, backfillScopeEntries,
	); err != nil {
		return 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return len(batch), scopeDone != 0, nil
}

func (s *SQLiteStore) backfillCheckpointsBatchLocked(ctx context.Context, batchSize int, backstop *security.SecretBackstop) (int, bool, error) {
	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback() }()

	lastRowID, targetRowID, done, exists, err := s.readBackfillCursorTx(ctx, tx, backfillScopeCheckpoints)
	if err != nil {
		return 0, false, err
	}
	if !exists || done {
		return 0, true, nil
	}

	type cpRow struct {
		rowID      int64
		sessionID  string
		repoRoot   string
		baseCommit string
		patch      []byte
		createdNs  int64
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT c.rowid, c.session_id, s.repo_root, c.base_commit, c.patch, c.created_at
		FROM craft_checkpoints c
		JOIN craft_sessions s ON s.id = c.session_id
		WHERE c.rowid > ? AND c.rowid <= ? AND length(c.patch) > 0
		ORDER BY c.rowid ASC
		LIMIT ?`, lastRowID, targetRowID, batchSize)
	if err != nil {
		return 0, false, err
	}
	var batch []cpRow
	batchBytes := 0
	for rows.Next() {
		var r cpRow
		if scanErr := rows.Scan(&r.rowID, &r.sessionID, &r.repoRoot, &r.baseCommit, &r.patch, &r.createdNs); scanErr != nil {
			_ = rows.Close()
			return 0, false, scanErr
		}
		batch = append(batch, r)
		batchBytes += len(r.patch)
		if batchBytes >= maxBackfillBatchBufferBytes {
			break
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, false, err
	}
	_ = rows.Close()

	nowNs := time.Now().UTC().UnixNano()
	if len(batch) == 0 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE session_memory_backfill SET last_rowid = target_rowid, done = 1, updated_at = ? WHERE scope = ?`,
			nowNs, backfillScopeCheckpoints,
		); err != nil {
			return 0, false, err
		}
		if err := tx.Commit(); err != nil {
			return 0, false, err
		}
		return 0, true, nil
	}

	nextLast := lastRowID
	for _, r := range batch {
		if err := ctx.Err(); err != nil {
			return 0, false, err
		}
		nextLast = r.rowID
		if backstop.HasSecret([]byte(r.repoRoot)) {
			continue
		}
		commitSHA := strings.TrimSpace(r.baseCommit)
		if backstop.HasSecret([]byte(commitSHA)) {
			commitSHA = ""
		}
		files, ferr := security.ExtractSafeDiffFiles(string(r.patch))
		if ferr != nil || len(files) == 0 {
			continue
		}
		cleanFiles := make([]string, 0, len(files))
		for _, f := range files {
			if backstop.HasSecret([]byte(f)) {
				continue
			}
			cleanFiles = append(cleanFiles, f)
		}
		if len(cleanFiles) == 0 {
			continue
		}
		if err := upsertSessionTouchedFilesExec(ctx, tx, r.sessionID, r.repoRoot, commitSHA, cleanFiles, time.Unix(0, r.createdNs).UTC()); err != nil {
			return 0, false, err
		}
	}
	scopeDone := 0
	if nextLast >= targetRowID || (len(batch) < batchSize && batchBytes < maxBackfillBatchBufferBytes) {
		scopeDone = 1
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE session_memory_backfill SET last_rowid = ?, done = ?, updated_at = ? WHERE scope = ?`,
		nextLast, scopeDone, nowNs, backfillScopeCheckpoints,
	); err != nil {
		return 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return len(batch), scopeDone != 0, nil
}

func redactJSONAwareText(raw string, backstop *security.SecretBackstop) string {
	if raw == "" {
		return ""
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	clean, _, err := backstop.Redact(raw)
	if err != nil {
		return "[REDACTED]"
	}
	// Decode JSON string escapes if raw contains escaped JSON segments (e.g. "\nghp_...").
	if strings.Contains(clean, `\`) {
		trimmed := strings.TrimSpace(clean)
		if len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid([]byte(trimmed)) {
			var decoded any
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			if derr := dec.Decode(&decoded); derr == nil {
				var parts []string
				collectScrubbedJSONLeaves(decoded, backstop, 0, &parts)
				return strings.TrimSpace(strings.Join(parts, "\n"))
			}
		}
		// Handle snippet fragments containing escaped \n, \r, \t, or \" without outer JSON braces.
		unesc := strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t", `\"`, `"`).Replace(clean)
		if unesc != clean {
			redactedUnesc, red, rerr := backstop.Redact(unesc)
			if rerr != nil {
				return "[REDACTED]"
			}
			if red {
				return redactedUnesc
			}
		}
	}
	return clean
}

func collectScrubbedJSONLeaves(v any, backstop *security.SecretBackstop, depth int, parts *[]string) {
	if depth > 12 {
		return
	}
	switch val := v.(type) {
	case string:
		t := strings.TrimSpace(val)
		if t == "" {
			return
		}
		if depth < 6 && len(t) >= 2 && (t[0] == '{' || t[0] == '[') && json.Valid([]byte(t)) {
			dec := json.NewDecoder(strings.NewReader(t))
			dec.UseNumber()
			var nested any
			if err := dec.Decode(&nested); err == nil {
				if err := dec.Decode(&struct{}{}); errors.Is(err, io.EOF) {
					switch nested.(type) {
					case map[string]any, []any:
						collectScrubbedJSONLeaves(nested, backstop, depth+1, parts)
						return
					}
				}
			}
		}
		clean, _, err := backstop.Redact(t)
		if err != nil {
			clean = "[REDACTED]"
		}
		*parts = append(*parts, clean)
	case []any:
		for _, item := range val {
			collectScrubbedJSONLeaves(item, backstop, depth+1, parts)
		}
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			switch k {
			case "control_meta", "delivery", "is_error", "stop_reason", "tool_call_id", "diff_sha256", "stagnation_fp":
				continue
			}
			collectScrubbedJSONLeaves(val[k], backstop, depth+1, parts)
		}
	}
}

func extractSearchableEntryText(payloadJSON string, backstop *security.SecretBackstop) string {
	trimmed := strings.TrimSpace(payloadJSON)
	if trimmed == "" || trimmed == "{}" {
		return ""
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return ""
	}
	var parts []string
	collectScrubbedJSONLeaves(decoded, backstop, 0, &parts)
	// Return full extracted text BEFORE truncation so SecretBackstop.Redact sees complete
	// secret tokens even when a secret straddles the 32 KiB index budget boundary.
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func indexCraftEntryMemoryExec(
	ctx context.Context,
	exec sqlExecer,
	sessionID, entryID, repoRoot, kind, payloadJSON string,
	backstop *security.SecretBackstop,
) error {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	content := extractSearchableEntryText(payloadJSON, backstop)
	if content == "" {
		return nil
	}
	// Redact full text BEFORE truncating to maxMemoryIndexEntryBytes so a token straddling
	// byte 32768 cannot be cut into an undetectable partial secret prefix.
	clean, _, err := backstop.Redact(content)
	if err != nil {
		clean = "[REDACTED]"
	}
	if len(clean) > maxMemoryIndexEntryBytes {
		clean = trimUTF8Prefix(clean, maxMemoryIndexEntryBytes)
	}
	if backstop.HasSecret([]byte(clean)) {
		clean = "[REDACTED]"
	}
	_, err = exec.ExecContext(ctx,
		`INSERT INTO session_memory_fts (session_id, entry_id, repo_root, kind, content) VALUES (?, ?, ?, ?, ?)`,
		sessionID, entryID, repoRoot, kind, clean,
	)
	return err
}

func upsertSessionTouchedFilesExec(
	ctx context.Context,
	exec sqlExecer,
	sessionID, repoRoot, commitSHA string,
	files []string,
	at time.Time,
) error {
	if len(files) == 0 {
		return nil
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	ts := at.UTC().UnixNano()
	const q = `INSERT INTO session_touched_files (session_id, repo_root, file_path, commit_sha, touched_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(session_id, file_path) DO UPDATE SET
			repo_root = excluded.repo_root,
			commit_sha = CASE WHEN excluded.commit_sha != '' THEN excluded.commit_sha ELSE session_touched_files.commit_sha END,
			touched_at = CASE WHEN excluded.touched_at > session_touched_files.touched_at THEN excluded.touched_at ELSE session_touched_files.touched_at END`
	for _, rawFile := range files {
		safe, err := domain.NewSafeRelPath(strings.TrimSpace(rawFile))
		if err != nil {
			continue
		}
		if _, err := exec.ExecContext(ctx, q, sessionID, repoRoot, safe.String(), strings.TrimSpace(commitSHA), ts); err != nil {
			return err
		}
	}
	return nil
}

// CreateCraftSessionWithEntriesAtomic atomically creates a CraftSession, inserts its initial
// or imported CraftEntries (updating head_entry_id and indexing scrubbed FTS5 memory),
// persists optional pinned_skills into session_triage, and records optional session_touched_files
// inside a single SQLite BEGIN IMMEDIATE transaction so failures never leave partial sessions.
func (s *SQLiteStore) CreateCraftSessionWithEntriesAtomic(
	ctx context.Context,
	sess domain.CraftSession,
	entries []domain.CraftEntry,
	pinnedSkills []string,
	touchedFiles []string,
	commitSHA string,
) (domain.CraftSession, []domain.CraftEntry, error) {
	if s == nil || s.db == nil {
		return domain.CraftSession{}, nil, security.InvalidInputError("store is not initialized")
	}
	if sess.UpdatedAt.IsZero() {
		sess.UpdatedAt = sess.CreatedAt
	}
	if err := sess.Validate(); err != nil {
		return domain.CraftSession{}, nil, security.InvalidInputError("invalid craft session record")
	}
	routingJSON, err := s.checkCraftSessionSecrets(sess)
	if err != nil {
		return domain.CraftSession{}, nil, err
	}

	prepared := make([]domain.CraftEntry, len(entries))
	for i, e := range entries {
		if e.SessionID == "" {
			e.SessionID = sess.ID
		}
		if e.SessionID != sess.ID {
			return domain.CraftSession{}, nil, security.InvalidInputError("craft entry session_id must match session")
		}
		if e.CreatedAt.IsZero() {
			e.CreatedAt = sess.CreatedAt
		}
		if strings.TrimSpace(e.PayloadJSON) == "" {
			e.PayloadJSON = "{}"
		}
		if !json.Valid([]byte(e.PayloadJSON)) {
			return domain.CraftSession{}, nil, security.InvalidInputError("craft entry payload_json must be valid JSON")
		}
		if err := e.Validate(); err != nil {
			return domain.CraftSession{}, nil, security.InvalidInputError("invalid craft entry record")
		}
		if err := s.checkCraftEntrySecrets(e); err != nil {
			return domain.CraftSession{}, nil, err
		}
		prepared[i] = e
	}

	var skillsJSON string
	if len(pinnedSkills) > 0 {
		triage := domain.SessionTriageState{
			SessionID:    sess.ID,
			PinnedSkills: pinnedSkills,
			UpdatedAt:    sess.UpdatedAt,
		}
		if err := triage.Validate(); err != nil {
			return domain.CraftSession{}, nil, security.InvalidInputError("invalid pinned_skills")
		}
		rawSkills, merr := json.Marshal(pinnedSkills)
		if merr != nil {
			return domain.CraftSession{}, nil, security.InvalidInputError("cannot encode pinned skills")
		}
		if err := s.backstop.Check(rawSkills); err != nil {
			return domain.CraftSession{}, nil, err
		}
		skillsJSON = string(rawSkills)
	}

	cleanCommit := strings.TrimSpace(commitSHA)
	if security.HasASCIIControlBytes(cleanCommit) {
		return domain.CraftSession{}, nil, security.InvalidInputError("touched files commit_sha contains control characters")
	}
	if err := s.backstop.Check([]byte(cleanCommit)); err != nil {
		return domain.CraftSession{}, nil, err
	}
	validatedFiles := make([]string, 0, len(touchedFiles))
	seenFiles := make(map[string]bool, len(touchedFiles))
	for _, f := range touchedFiles {
		trimmed := strings.TrimSpace(f)
		if trimmed == "" {
			continue
		}
		if err := s.backstop.Check([]byte(trimmed)); err != nil {
			return domain.CraftSession{}, nil, err
		}
		safe, perr := domain.NewSafeRelPath(trimmed)
		if perr != nil {
			return domain.CraftSession{}, nil, security.PathDeniedError("session touched file must be a safe repo-relative path")
		}
		sp := safe.String()
		if !seenFiles[sp] {
			seenFiles[sp] = true
			validatedFiles = append(validatedFiles, sp)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.CraftSession{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin atomic craft session transaction")
	}
	defer func() { _ = tx.Rollback() }()

	const insSess = `INSERT INTO craft_sessions (
		id, repo_root, base_commit, mode, harness, model, billing_source, status,
		head_entry_id, worktree_path, native_session_id, source_session_id, source_entry_id,
		routing_decision_json, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := tx.ExecContext(ctx, insSess,
		sess.ID,
		sess.RepoRoot,
		sess.BaseCommit,
		string(sess.Mode),
		sess.Harness,
		sess.Model,
		sess.BillingSource,
		string(sess.Status),
		sess.HeadEntryID,
		sess.WorktreePath,
		sess.NativeSessionID,
		sess.SourceSessionID,
		sess.SourceEntryID,
		routingJSON,
		sess.CreatedAt.UTC().UnixNano(),
		sess.UpdatedAt.UTC().UnixNano(),
	); err != nil {
		return domain.CraftSession{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert craft session")
	}

	insertedIDs := make(map[string]bool, len(prepared))
	const insEntry = `INSERT INTO craft_entries (id, session_id, parent_id, seq, kind, payload_json, context_edit_target_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	for i := range prepared {
		e := &prepared[i]
		if e.ParentID == "" && sess.HeadEntryID != "" {
			e.ParentID = sess.HeadEntryID
		}
		if e.ParentID != "" && !insertedIDs[e.ParentID] {
			return domain.CraftSession{}, nil, security.InvalidInputError("craft entry parent_id not found in atomic batch")
		}
		e.Seq = int64(i + 1)
		if _, err := tx.ExecContext(ctx, insEntry,
			e.ID, e.SessionID, e.ParentID, e.Seq, string(e.Kind),
			e.PayloadJSON, e.ContextEditTargetID, e.CreatedAt.UTC().UnixNano(),
		); err != nil {
			return domain.CraftSession{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert craft entry")
		}
		if err := indexCraftEntryMemoryExec(ctx, tx, e.SessionID, e.ID, sess.RepoRoot, string(e.Kind), e.PayloadJSON, s.backstop); err != nil {
			return domain.CraftSession{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot index craft entry memory")
		}
		insertedIDs[e.ID] = true
		sess.HeadEntryID = e.ID
		if e.CreatedAt.After(sess.UpdatedAt) {
			sess.UpdatedAt = e.CreatedAt
		}
	}
	if len(prepared) > 0 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE craft_sessions SET head_entry_id=?, updated_at=? WHERE id=?`,
			sess.HeadEntryID, sess.UpdatedAt.UTC().UnixNano(), sess.ID,
		); err != nil {
			return domain.CraftSession{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot advance craft session head")
		}
	}

	if skillsJSON != "" {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO session_triage (session_id, manual_bucket, pinned_skills_json, baro_report_json, updated_at)
			 VALUES (?, '', ?, '', ?)
			 ON CONFLICT(session_id) DO UPDATE SET
				pinned_skills_json = excluded.pinned_skills_json,
				updated_at = excluded.updated_at`,
			sess.ID, skillsJSON, formatCockpitTime(sess.UpdatedAt),
		); err != nil {
			return domain.CraftSession{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist session triage pinned_skills")
		}
	}

	if len(validatedFiles) > 0 {
		if err := upsertSessionTouchedFilesExec(ctx, tx, sess.ID, sess.RepoRoot, cleanCommit, validatedFiles, sess.UpdatedAt); err != nil {
			return domain.CraftSession{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot record session touched files")
		}
	}

	if err := tx.Commit(); err != nil {
		return domain.CraftSession{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit atomic craft session")
	}
	return sess, prepared, nil
}

// RecordSessionTouchedFiles records repo-relative files modified or inspected by sessionID
// for fast file-blame cross-session lookups.
func (s *SQLiteStore) RecordSessionTouchedFiles(
	ctx context.Context,
	sessionID, repoRoot, commitSHA string,
	files []string,
	at time.Time,
) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateCraftSessionID(sessionID); err != nil {
		return err
	}
	cleanRepo := strings.TrimSpace(repoRoot)
	if cleanRepo == "" || security.HasASCIIControlBytes(cleanRepo) {
		return security.InvalidInputError("touched files repo_root must not be empty")
	}
	cleanCommit := strings.TrimSpace(commitSHA)
	if security.HasASCIIControlBytes(cleanCommit) {
		return security.InvalidInputError("touched files commit_sha contains control characters")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{sessionID, cleanRepo, cleanCommit}, nil); err != nil {
		return err
	}
	if len(files) == 0 {
		return nil
	}
	validated := make([]string, 0, len(files))
	seen := make(map[string]bool, len(files))
	for _, f := range files {
		trimmed := strings.TrimSpace(f)
		if trimmed == "" {
			continue
		}
		if err := s.backstop.Check([]byte(trimmed)); err != nil {
			return err
		}
		safe, err := domain.NewSafeRelPath(trimmed)
		if err != nil {
			return security.PathDeniedError("session touched file must be a safe repo-relative path")
		}
		p := safe.String()
		if !seen[p] {
			seen[p] = true
			validated = append(validated, p)
		}
	}
	if len(validated) == 0 {
		return nil
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin touched files transaction")
	}
	defer func() { _ = tx.Rollback() }()

	if err := upsertSessionTouchedFilesExec(ctx, tx, sessionID, cleanRepo, cleanCommit, validated, at); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot record session touched files")
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit session touched files")
	}
	return nil
}

// ListSessionTouchedFiles returns all recorded repo-relative files for sessionID ordered newest-first.
func (s *SQLiteStore) ListSessionTouchedFiles(ctx context.Context, sessionID string) ([]SessionTouchedFile, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateCraftSessionID(sessionID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT session_id, repo_root, file_path, commit_sha, touched_at
		FROM session_touched_files
		WHERE session_id = ?
		ORDER BY touched_at DESC, file_path ASC`, sessionID)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query session touched files")
	}
	defer func() { _ = rows.Close() }()

	var out []SessionTouchedFile
	for rows.Next() {
		var (
			rec       SessionTouchedFile
			touchedNs int64
		)
		if scanErr := rows.Scan(&rec.SessionID, &rec.RepoRoot, &rec.FilePath, &rec.CommitSHA, &touchedNs); scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode session touched file")
		}
		rec.TouchedAt = time.Unix(0, touchedNs).UTC()
		if _, serr := s.checkFieldsAndMapSecrets([]string{rec.RepoRoot, rec.FilePath, rec.CommitSHA}, nil); serr != nil {
			return nil, serr
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate session touched files")
	}
	return out, nil
}

// SearchSessionMemory combines FTS5 BM25 keyword search over session_memory_fts and
// file-blame lookup over session_touched_files, deduplicating per session in SQL before
// applying LIMIT and enforcing same-repo scoping unless query.AllowCrossRepo is set.
func (s *SQLiteStore) SearchSessionMemory(ctx context.Context, query MemorySearchQuery) ([]SessionMemoryHit, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	repoRoot := strings.TrimSpace(query.RepoRoot)
	keyword := strings.TrimSpace(query.Keyword)
	filePath := strings.TrimSpace(query.FilePath)
	excludeID := strings.TrimSpace(query.ExcludeSessionID)

	if !query.AllowCrossRepo && repoRoot == "" {
		return nil, security.InvalidInputError("memory search requires repo_root unless cross-repo is permitted")
	}
	if keyword == "" && filePath == "" {
		return nil, security.InvalidInputError("memory search requires keyword or file_path")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{repoRoot, keyword, filePath, excludeID}, nil); err != nil {
		return nil, err
	}
	if excludeID != "" {
		if err := validateCraftSessionID(excludeID); err != nil {
			return nil, err
		}
	}
	var cleanFilePath string
	if filePath != "" {
		safe, err := domain.NewSafeRelPath(filePath)
		if err != nil {
			return nil, security.PathDeniedError("memory search file_path must be a safe repo-relative path")
		}
		cleanFilePath = safe.String()
	}

	limit := query.Limit
	if limit <= 0 {
		limit = defaultMemorySearchLimit
	}
	if limit > maxMemorySearchLimit {
		limit = maxMemorySearchLimit
	}

	crossFlag := 0
	if query.AllowCrossRepo {
		crossFlag = 1
	}

	type kwMatch struct {
		entryID string
		snippet string
		score   float64
	}
	kwBySession := make(map[string]kwMatch)
	candidateIDs := make(map[string]string) // sessionID -> matchReason

	if keyword != "" {
		andExpr, orExpr := buildSafeFTS5Queries(keyword)
		if andExpr != "" {
			matches, err := s.runFTS5MemoryQuery(ctx, andExpr, cleanFilePath, crossFlag, repoRoot, excludeID, limit)
			if err != nil {
				return nil, err
			}
			if len(matches) == 0 && orExpr != "" && orExpr != andExpr {
				matches, err = s.runFTS5MemoryQuery(ctx, orExpr, cleanFilePath, crossFlag, repoRoot, excludeID, limit)
				if err != nil {
					return nil, err
				}
			}
			reason := "keyword"
			if cleanFilePath != "" {
				reason = "keyword+file_blame"
			}
			for _, m := range matches {
				kwBySession[m.sessionID] = kwMatch{
					entryID: m.entryID,
					snippet: m.snippet,
					score:   m.score,
				}
				candidateIDs[m.sessionID] = reason
			}
		}
	} else if cleanFilePath != "" {
		// Pure file-blame lookup: group by session_id in SQL BEFORE applying LIMIT so one
		// large refactor session cannot starve other matching sessions. Use case-sensitive
		// BINARY range comparison (file_path >= "<dir>/" AND file_path < "<dir>0") rather
		// than ASCII case-insensitive LIKE so index range scans apply and casing matches Go.
		prefixLo := cleanFilePath + "/"
		prefixHi := cleanFilePath + "0"
		rows, err := s.db.QueryContext(ctx, `
			SELECT session_id
			FROM session_touched_files
			WHERE (file_path = ? OR (file_path >= ? AND file_path < ?))
			  AND (? = 1 OR repo_root = ?)
			  AND (? = '' OR session_id != ?)
			GROUP BY session_id
			ORDER BY MAX(touched_at) DESC, session_id ASC
			LIMIT ?`,
			cleanFilePath, prefixLo, prefixHi, crossFlag, repoRoot, excludeID, excludeID, limit,
		)
		if err != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query session file blame")
		}
		for rows.Next() {
			var sid string
			if scanErr := rows.Scan(&sid); scanErr != nil {
				_ = rows.Close()
				return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode session file blame")
			}
			candidateIDs[sid] = "file_blame"
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate session file blame")
		}
		_ = rows.Close()
	}

	if len(candidateIDs) == 0 {
		return nil, nil
	}

	hits := make([]SessionMemoryHit, 0, len(candidateIDs))
	for sid, reason := range candidateIDs {
		sess, found, err := s.GetCraftSession(ctx, sid)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		if !query.AllowCrossRepo && sess.RepoRoot != repoRoot {
			continue
		}
		hit := SessionMemoryHit{
			SessionID:   sess.ID,
			RepoRoot:    sess.RepoRoot,
			Harness:     sess.Harness,
			Model:       sess.Model,
			Status:      string(sess.Status),
			CreatedAt:   sess.CreatedAt,
			UpdatedAt:   sess.UpdatedAt,
			MatchReason: reason,
		}
		if kw, ok := kwBySession[sid]; ok {
			cleanSnip := redactJSONAwareText(kw.snippet, s.backstop)
			if len(cleanSnip) > maxMemorySnippetBytes {
				cleanSnip = trimUTF8Prefix(cleanSnip, maxMemorySnippetBytes) + "..."
			}
			hit.Snippet = strings.TrimSpace(cleanSnip)
			hit.MatchedEntryID = kw.entryID
			hit.Score += kw.score
		}

		// Load touched files for this session (filtered by cleanFilePath when set), checking
		// every returned FilePath and CommitSHA through SecretBackstop via ListSessionTouchedFiles.
		touched, terr := s.ListSessionTouchedFiles(ctx, sid)
		if terr != nil {
			return nil, terr
		}
		for _, tf := range touched {
			if cleanFilePath != "" && tf.FilePath != cleanFilePath && !strings.HasPrefix(tf.FilePath, cleanFilePath+"/") {
				continue
			}
			hit.MatchedFiles = appendUniqueBounded(hit.MatchedFiles, tf.FilePath, 16)
			if tf.CommitSHA != "" {
				hit.CommitSHAs = appendUniqueBounded(hit.CommitSHAs, tf.CommitSHA, 8)
			}
		}
		if cleanFilePath != "" {
			hit.Score += 10.0
		}
		if reason == "keyword+file_blame" {
			hit.Score += 20.0
		}

		scanFields := make([]string, 0, 3+len(hit.MatchedFiles)+len(hit.CommitSHAs))
		scanFields = append(scanFields, hit.RepoRoot, hit.Model, hit.Snippet)
		scanFields = append(scanFields, hit.MatchedFiles...)
		scanFields = append(scanFields, hit.CommitSHAs...)
		if _, serr := s.checkFieldsAndMapSecrets(scanFields, nil); serr != nil {
			return nil, serr
		}
		hits = append(hits, hit)
	}

	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		if !hits[i].UpdatedAt.Equal(hits[j].UpdatedAt) {
			return hits[i].UpdatedAt.After(hits[j].UpdatedAt)
		}
		return hits[i].SessionID < hits[j].SessionID
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

type rawFTSHit struct {
	sessionID string
	entryID   string
	snippet   string
	score     float64
}

func (s *SQLiteStore) runFTS5MemoryQuery(
	ctx context.Context,
	matchExpr, cleanFilePath string,
	crossFlag int,
	repoRoot, excludeID string,
	limit int,
) ([]rawFTSHit, error) {
	prefixLo := ""
	prefixHi := ""
	if cleanFilePath != "" {
		prefixLo = cleanFilePath + "/"
		prefixHi = cleanFilePath + "0"
	}
	rows, err := s.db.QueryContext(ctx, `
		WITH matched AS (
			SELECT session_id, entry_id,
			       snippet(session_memory_fts, 4, '', '', '...', 24) AS snip,
			       bm25(session_memory_fts) AS rnk
			FROM session_memory_fts
			WHERE session_memory_fts MATCH ?
			  AND (? = 1 OR repo_root = ?)
			  AND (? = '' OR session_id != ?)
			  AND (? = '' OR EXISTS (
				SELECT 1 FROM session_touched_files tf
				WHERE tf.session_id = session_memory_fts.session_id
				  AND (tf.file_path = ? OR (tf.file_path >= ? AND tf.file_path < ?))
				  AND (? = 1 OR tf.repo_root = ?)
			  ))
		),
		ranked AS (
			SELECT session_id, entry_id, snip, rnk,
			       ROW_NUMBER() OVER (PARTITION BY session_id ORDER BY rnk ASC, entry_id ASC) AS rn
			FROM matched
		)
		SELECT session_id, entry_id, snip, rnk
		FROM ranked
		WHERE rn = 1
		ORDER BY rnk ASC, session_id ASC
		LIMIT ?`,
		matchExpr,
		crossFlag, repoRoot,
		excludeID, excludeID,
		cleanFilePath, cleanFilePath, prefixLo, prefixHi, crossFlag, repoRoot,
		limit,
	)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot execute fts5 session memory query")
	}
	defer func() { _ = rows.Close() }()

	var out []rawFTSHit
	for rows.Next() {
		var (
			h    rawFTSHit
			rank float64
		)
		if scanErr := rows.Scan(&h.sessionID, &h.entryID, &h.snippet, &rank); scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode fts5 session memory hit")
		}
		// SQLite bm25 returns more negative numbers for stronger matches; invert to positive score.
		h.score = 1.0 / (1.0 + math.Abs(rank))
		if rank < 0 {
			h.score = 1.0 - rank
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate fts5 session memory hits")
	}
	return out, nil
}

func buildSafeFTS5Queries(raw string) (andExpr, orExpr string) {
	var tokens []string
	seen := make(map[string]bool)
	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		tok := strings.ToLower(cur.String())
		cur.Reset()
		if len(tok) < 2 || seen[tok] || len(tokens) >= maxMemoryFTSTokens {
			return
		}
		seen[tok] = true
		tokens = append(tokens, `"`+tok+`"`)
	}
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	if len(tokens) == 0 {
		return "", ""
	}
	return strings.Join(tokens, " "), strings.Join(tokens, " OR ")
}

func appendUniqueBounded(dst []string, val string, maxLen int) []string {
	if len(dst) >= maxLen {
		return dst
	}
	for _, existing := range dst {
		if existing == val {
			return dst
		}
	}
	return append(dst, val)
}

func trimUTF8Prefix(s string, maxBytes int) string {
	for len(s) > maxBytes {
		_, size := utf8.DecodeLastRuneInString(s)
		if size <= 0 {
			return s[:maxBytes]
		}
		s = s[:len(s)-size]
	}
	return s
}

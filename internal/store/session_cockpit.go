package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const cockpitTimeFormat = "2006-01-02T15:04:05.000000000Z"

func formatCockpitTime(t time.Time) string {
	return t.UTC().Format(cockpitTimeFormat)
}

func parseCockpitTime(raw string) (time.Time, error) {
	if t, err := time.Parse(cockpitTimeFormat, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func validateCockpitSessionID(id string) error {
	if _, err := domain.NewCraftSessionID(id); err != nil {
		return security.InvalidInputError("invalid session id")
	}
	return nil
}

// UpsertSessionTriage persists manual triage overrides, pinned skills, and optional redacted
// Baro incident summaries without touching immutable session entries or checkpoints.
func (s *SQLiteStore) UpsertSessionTriage(ctx context.Context, state domain.SessionTriageState) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if state.UpdatedAt.IsZero() {
		state.UpdatedAt = time.Now().UTC()
	}
	if err := state.Validate(); err != nil {
		return security.InvalidInputError("invalid session triage state")
	}

	skills := state.PinnedSkills
	if skills == nil {
		skills = []string{}
	}
	skillsRaw, err := json.Marshal(skills)
	if err != nil {
		return security.InvalidInputError("cannot encode pinned skills")
	}
	if err := s.backstop.Check(skillsRaw); err != nil {
		return err
	}

	baroJSON := ""
	if state.BaroReport != nil {
		raw, merr := json.Marshal(state.BaroReport)
		if merr != nil {
			return security.InvalidInputError("cannot encode baro incident report")
		}
		if err := s.backstop.Check(raw); err != nil {
			return err
		}
		baroJSON = string(raw)
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{state.SessionID, string(state.ManualBucket)}, nil); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO session_triage (session_id, manual_bucket, pinned_skills_json, baro_report_json, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(session_id) DO UPDATE SET
			manual_bucket = excluded.manual_bucket,
			pinned_skills_json = excluded.pinned_skills_json,
			baro_report_json = excluded.baro_report_json,
			updated_at = excluded.updated_at`
	if _, err := s.db.ExecContext(ctx, q,
		state.SessionID,
		string(state.ManualBucket),
		string(skillsRaw),
		baroJSON,
		formatCockpitTime(state.UpdatedAt),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist session triage state")
	}
	return nil
}

// UpdateSessionTriageFields atomically updates manual_bucket and/or pinned_skills without
// overwriting baro_report_json or racing with concurrent Baro attachments.
func (s *SQLiteStore) UpdateSessionTriageFields(
	ctx context.Context,
	sessionID string,
	manualBucket *domain.TriageBucket,
	pinnedSkills *[]string,
	at time.Time,
) (domain.SessionTriageState, error) {
	if s == nil || s.db == nil {
		return domain.SessionTriageState{}, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return domain.SessionTriageState{}, err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	var skillsJSON string
	if pinnedSkills != nil {
		skills := *pinnedSkills
		if skills == nil {
			skills = []string{}
		}
		tmp := domain.SessionTriageState{SessionID: sessionID, PinnedSkills: skills, UpdatedAt: at}
		if err := tmp.Validate(); err != nil {
			return domain.SessionTriageState{}, security.InvalidInputError("invalid pinned_skills")
		}
		raw, err := json.Marshal(skills)
		if err != nil {
			return domain.SessionTriageState{}, security.InvalidInputError("cannot encode pinned skills")
		}
		if err := s.backstop.Check(raw); err != nil {
			return domain.SessionTriageState{}, err
		}
		skillsJSON = string(raw)
	}
	if manualBucket != nil {
		tmp := domain.SessionTriageState{SessionID: sessionID, ManualBucket: *manualBucket, UpdatedAt: at}
		if err := tmp.Validate(); err != nil {
			return domain.SessionTriageState{}, security.InvalidInputError("invalid manual_bucket")
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.SessionTriageState{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin triage update transaction")
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO session_triage (session_id, manual_bucket, pinned_skills_json, baro_report_json, updated_at)
		 VALUES (?, '', '[]', '', ?) ON CONFLICT(session_id) DO NOTHING`,
		sessionID, formatCockpitTime(at),
	); err != nil {
		return domain.SessionTriageState{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot initialize session triage row")
	}
	if manualBucket != nil {
		if _, err := tx.ExecContext(ctx,
			`UPDATE session_triage SET manual_bucket=?, updated_at=? WHERE session_id=?`,
			string(*manualBucket), formatCockpitTime(at), sessionID,
		); err != nil {
			return domain.SessionTriageState{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update session manual_bucket")
		}
	}
	if pinnedSkills != nil {
		if _, err := tx.ExecContext(ctx,
			`UPDATE session_triage SET pinned_skills_json=?, updated_at=? WHERE session_id=?`,
			skillsJSON, formatCockpitTime(at), sessionID,
		); err != nil {
			return domain.SessionTriageState{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update session pinned_skills")
		}
	}
	updated, err := scanSessionTriage(tx.QueryRowContext(ctx,
		`SELECT session_id, manual_bucket, pinned_skills_json, baro_report_json, updated_at FROM session_triage WHERE session_id=?`,
		sessionID,
	))
	if err != nil {
		return domain.SessionTriageState{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot reload session triage")
	}
	if err := tx.Commit(); err != nil {
		return domain.SessionTriageState{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit session triage update")
	}
	return updated, nil
}

// UpdateSessionBaroReport atomically updates strictly baro_report_json without clobbering
// manual_bucket or pinned_skills.
func (s *SQLiteStore) UpdateSessionBaroReport(
	ctx context.Context,
	sessionID string,
	report domain.BaroIncidentSummary,
	at time.Time,
) (domain.SessionTriageState, error) {
	if s == nil || s.db == nil {
		return domain.SessionTriageState{}, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return domain.SessionTriageState{}, err
	}
	if err := report.Validate(); err != nil {
		return domain.SessionTriageState{}, security.InvalidInputError("invalid baro incident report")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	baroRaw, err := json.Marshal(report)
	if err != nil {
		return domain.SessionTriageState{}, security.InvalidInputError("cannot encode baro incident report")
	}
	if err := s.backstop.Check(baroRaw); err != nil {
		return domain.SessionTriageState{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.SessionTriageState{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin baro report update transaction")
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO session_triage (session_id, manual_bucket, pinned_skills_json, baro_report_json, updated_at)
		 VALUES (?, '', '[]', ?, ?)
		 ON CONFLICT(session_id) DO UPDATE SET
			baro_report_json = excluded.baro_report_json,
			updated_at = excluded.updated_at`,
		sessionID, string(baroRaw), formatCockpitTime(at),
	); err != nil {
		return domain.SessionTriageState{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist baro report")
	}
	updated, err := scanSessionTriage(tx.QueryRowContext(ctx,
		`SELECT session_id, manual_bucket, pinned_skills_json, baro_report_json, updated_at FROM session_triage WHERE session_id=?`,
		sessionID,
	))
	if err != nil {
		return domain.SessionTriageState{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot reload session baro report")
	}
	if err := tx.Commit(); err != nil {
		return domain.SessionTriageState{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit baro report update")
	}
	return updated, nil
}

// AppendCraftTurnAtomic appends one CraftEntry, consumes attached review comments, and optionally
// records a CraftCheckpoint inside one SQLite BEGIN IMMEDIATE transaction so rejected requests
// never leave partial state behind.
func (s *SQLiteStore) AppendCraftTurnAtomic(
	ctx context.Context,
	entry domain.CraftEntry,
	consumeCommentIDs []string,
	cp *domain.CraftCheckpoint,
) (domain.CraftEntry, error) {
	if s == nil || s.db == nil {
		return domain.CraftEntry{}, security.InvalidInputError("store is not initialized")
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	if strings.TrimSpace(entry.PayloadJSON) == "" {
		entry.PayloadJSON = "{}"
	}
	if err := entry.Validate(); err != nil {
		return domain.CraftEntry{}, security.InvalidInputError("invalid craft entry record")
	}
	if err := s.checkCraftEntrySecrets(entry); err != nil {
		return domain.CraftEntry{}, err
	}
	for _, cid := range consumeCommentIDs {
		if err := validateCockpitSessionID(cid); err != nil {
			return domain.CraftEntry{}, security.InvalidInputError("invalid review comment id")
		}
	}
	if cp != nil {
		cpCopy := *cp
		if cpCopy.SessionID != entry.SessionID {
			return domain.CraftEntry{}, security.InvalidInputError("craft checkpoint session_id must match entry session_id")
		}
		if cpCopy.CreatedAt.IsZero() {
			cpCopy.CreatedAt = entry.CreatedAt
		}
		if len(cpCopy.Patch) > MaxDiffBytes {
			return domain.CraftEntry{}, security.InvalidInputError("craft checkpoint patch exceeds size limit")
		}
		if err := cpCopy.Validate(); err != nil {
			return domain.CraftEntry{}, security.InvalidInputError("invalid craft checkpoint record")
		}
		if err := s.checkCraftCheckpointSecrets(cpCopy); err != nil {
			return domain.CraftEntry{}, err
		}
		cp = &cpCopy
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin atomic craft turn transaction")
	}
	defer func() { _ = tx.Rollback() }()

	var (
		headID   string
		repoRoot string
	)
	if err := tx.QueryRowContext(ctx, `SELECT head_entry_id, repo_root FROM craft_sessions WHERE id=?`, entry.SessionID).Scan(&headID, &repoRoot); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.CraftEntry{}, security.InvalidInputError("craft session not found")
		}
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot load craft session head")
	}
	if entry.ParentID == "" {
		entry.ParentID = headID
	}
	var maxSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM craft_entries WHERE session_id=?`, entry.SessionID).Scan(&maxSeq); err != nil {
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot compute next craft entry seq")
	}
	entry.Seq = maxSeq + 1

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO craft_entries (id, session_id, parent_id, seq, kind, payload_json, context_edit_target_id, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID, entry.SessionID, entry.ParentID, entry.Seq, string(entry.Kind),
		entry.PayloadJSON, entry.ContextEditTargetID, entry.CreatedAt.UTC().UnixNano(),
	); err != nil {
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert craft entry")
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE craft_sessions SET head_entry_id=?, updated_at=? WHERE id=?`,
		entry.ID, entry.CreatedAt.UTC().UnixNano(), entry.SessionID,
	); err != nil {
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot advance craft session head")
	}
	if err := indexCraftEntryMemoryExec(ctx, tx, entry.SessionID, entry.ID, repoRoot, string(entry.Kind), entry.PayloadJSON, s.backstop); err != nil {
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot index craft entry memory")
	}
	for _, cid := range consumeCommentIDs {
		res, uerr := tx.ExecContext(ctx,
			`UPDATE session_review_comments SET consumed_by_entry_id=? WHERE session_id=? AND id=? AND consumed_by_entry_id=''`,
			entry.ID, entry.SessionID, cid,
		)
		if uerr != nil {
			return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot consume review comment")
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.CraftEntry{}, security.InvalidInputError("attached review comment not found or already consumed")
		}
	}
	if cp != nil {
		patchBytes := cp.Patch
		if patchBytes == nil {
			patchBytes = []byte{}
		}
		if _, cerr := tx.ExecContext(ctx,
			`INSERT INTO craft_checkpoints (id, session_id, entry_id, base_commit, diff_sha256, diff_bytes, patch, verify_status, stagnation_fp, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			cp.ID, cp.SessionID, entry.ID, cp.BaseCommit, cp.DiffSHA256,
			cp.DiffBytes, patchBytes, string(cp.VerifyStatus), cp.StagnationFP,
			cp.CreatedAt.UTC().UnixNano(),
		); cerr != nil {
			return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot save craft checkpoint")
		}
		if len(patchBytes) > 0 && repoRoot != "" {
			if files, ferr := security.ExtractSafeDiffFiles(string(patchBytes)); ferr == nil && len(files) > 0 {
				if terr := upsertSessionTouchedFilesExec(ctx, tx, cp.SessionID, repoRoot, cp.BaseCommit, files, cp.CreatedAt); terr != nil {
					return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot index session touched files")
				}
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit atomic craft turn")
	}
	return entry, nil
}

func scanSessionTriage(rs rowScanner) (domain.SessionTriageState, error) {
	var (
		out         domain.SessionTriageState
		manualStr   string
		skillsJSON  string
		baroJSON    string
		updatedText string
	)
	if err := rs.Scan(&out.SessionID, &manualStr, &skillsJSON, &baroJSON, &updatedText); err != nil {
		return domain.SessionTriageState{}, err
	}
	out.ManualBucket = domain.TriageBucket(manualStr)
	if strings.TrimSpace(skillsJSON) != "" {
		if err := json.Unmarshal([]byte(skillsJSON), &out.PinnedSkills); err != nil {
			return domain.SessionTriageState{}, err
		}
	}
	if strings.TrimSpace(baroJSON) != "" {
		var rep domain.BaroIncidentSummary
		if err := json.Unmarshal([]byte(baroJSON), &rep); err != nil {
			return domain.SessionTriageState{}, err
		}
		out.BaroReport = &rep
	}
	ts, err := parseCockpitTime(updatedText)
	if err != nil {
		return domain.SessionTriageState{}, err
	}
	out.UpdatedAt = ts
	return out, nil
}

// GetSessionTriage loads the triage state for sessionID if present.
func (s *SQLiteStore) GetSessionTriage(ctx context.Context, sessionID string) (domain.SessionTriageState, bool, error) {
	if s == nil || s.db == nil {
		return domain.SessionTriageState{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return domain.SessionTriageState{}, false, err
	}
	const q = `SELECT session_id, manual_bucket, pinned_skills_json, baro_report_json, updated_at
		FROM session_triage WHERE session_id=?`
	st, err := scanSessionTriage(s.db.QueryRowContext(ctx, q, sessionID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.SessionTriageState{}, false, nil
	}
	if err != nil {
		return domain.SessionTriageState{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read session triage state")
	}
	return st, true, nil
}

// ListSessionTriages returns all persisted triage overrides indexed by session_id.
func (s *SQLiteStore) ListSessionTriages(ctx context.Context) (map[string]domain.SessionTriageState, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	const q = `SELECT session_id, manual_bucket, pinned_skills_json, baro_report_json, updated_at FROM session_triage`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot list session triages")
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string]domain.SessionTriageState)
	for rows.Next() {
		st, scanErr := scanSessionTriage(rows)
		if scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode session triage")
		}
		out[st.SessionID] = st
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate session triages")
	}
	return out, nil
}

// CreateSessionReviewComment persists a diff-scoped inline review comment checked by SecretBackstop.
func (s *SQLiteStore) CreateSessionReviewComment(ctx context.Context, comment domain.SessionReviewComment) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if comment.CreatedAt.IsZero() {
		comment.CreatedAt = time.Now().UTC()
	}
	if err := comment.Validate(); err != nil {
		return security.InvalidInputError("invalid session review comment")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{
		comment.ID,
		comment.SessionID,
		string(comment.DiffScope),
		comment.FilePath,
		comment.HunkHeader,
		comment.Body,
		comment.ConsumedByEntryID,
	}, nil); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO session_review_comments (
		id, session_id, diff_scope, file_path, line_start, line_end,
		hunk_header, body, consumed_by_entry_id, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := s.db.ExecContext(ctx, q,
		comment.ID,
		comment.SessionID,
		string(comment.DiffScope),
		comment.FilePath,
		comment.LineStart,
		comment.LineEnd,
		comment.HunkHeader,
		comment.Body,
		comment.ConsumedByEntryID,
		formatCockpitTime(comment.CreatedAt),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert session review comment")
	}
	return nil
}

// ListSessionReviewComments returns review comments for sessionID ordered chronologically.
func (s *SQLiteStore) ListSessionReviewComments(ctx context.Context, sessionID string) ([]domain.SessionReviewComment, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return nil, err
	}
	const q = `SELECT id, session_id, diff_scope, file_path, line_start, line_end,
		hunk_header, body, consumed_by_entry_id, created_at
		FROM session_review_comments WHERE session_id=? ORDER BY created_at ASC, id ASC`
	rows, err := s.db.QueryContext(ctx, q, sessionID)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query session review comments")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.SessionReviewComment
	for rows.Next() {
		var (
			c           domain.SessionReviewComment
			scopeStr    string
			createdText string
		)
		if scanErr := rows.Scan(
			&c.ID, &c.SessionID, &scopeStr, &c.FilePath,
			&c.LineStart, &c.LineEnd, &c.HunkHeader, &c.Body,
			&c.ConsumedByEntryID, &createdText,
		); scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode session review comment")
		}
		c.DiffScope = domain.DiffScope(scopeStr)
		ts, perr := parseCockpitTime(createdText)
		if perr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot parse review comment timestamp")
		}
		c.CreatedAt = ts
		if _, serr := s.checkFieldsAndMapSecrets([]string{c.FilePath, c.HunkHeader, c.Body}, nil); serr != nil {
			return nil, serr
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate session review comments")
	}
	return out, nil
}

// DeleteSessionReviewComment deletes a review comment scoped to sessionID.
func (s *SQLiteStore) DeleteSessionReviewComment(ctx context.Context, sessionID, commentID string) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return false, err
	}
	if err := validateCockpitSessionID(commentID); err != nil {
		return false, security.InvalidInputError("invalid review comment id")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.ExecContext(ctx, `DELETE FROM session_review_comments WHERE session_id=? AND id=?`, sessionID, commentID)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot delete session review comment")
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot confirm review comment deletion")
	}
	return n > 0, nil
}

// MarkSessionReviewCommentsConsumed marks the listed review comments as consumed by entryID.
func (s *SQLiteStore) MarkSessionReviewCommentsConsumed(ctx context.Context, sessionID string, commentIDs []string, entryID string) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if len(commentIDs) == 0 {
		return nil
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return err
	}
	if err := validateCockpitSessionID(entryID); err != nil {
		return security.InvalidInputError("invalid consuming entry id")
	}
	for _, cid := range commentIDs {
		if err := validateCockpitSessionID(cid); err != nil {
			return security.InvalidInputError("invalid review comment id")
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin comment consume transaction")
	}
	defer func() { _ = tx.Rollback() }()

	for _, cid := range commentIDs {
		if _, err := tx.ExecContext(ctx,
			`UPDATE session_review_comments SET consumed_by_entry_id=? WHERE session_id=? AND id=? AND consumed_by_entry_id=''`,
			entryID, sessionID, cid,
		); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot mark review comment consumed")
		}
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit review comment consume update")
	}
	return nil
}

// CreateToolPermission records a per-tool permission request card checked by SecretBackstop.
func (s *SQLiteStore) CreateToolPermission(ctx context.Context, req domain.ToolPermissionRequest) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if req.CreatedAt.IsZero() {
		req.CreatedAt = time.Now().UTC()
	}
	if err := req.Validate(); err != nil {
		return security.InvalidInputError("invalid tool permission request")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{
		req.ID, req.SessionID, req.ToolName, req.Summary, req.ArgumentsRedacted, req.DecidedBy,
	}, nil); err != nil {
		return err
	}

	decidedAtStr := ""
	if req.DecidedAt != nil && !req.DecidedAt.IsZero() {
		decidedAtStr = formatCockpitTime(*req.DecidedAt)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO session_permissions (
		id, session_id, tool_name, summary, arguments_redacted,
		decision, decided_by, decided_at, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := s.db.ExecContext(ctx, q,
		req.ID, req.SessionID, req.ToolName, req.Summary, req.ArgumentsRedacted,
		string(req.Decision), req.DecidedBy, decidedAtStr, formatCockpitTime(req.CreatedAt),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert tool permission request")
	}
	return nil
}

func scanToolPermission(rs rowScanner) (domain.ToolPermissionRequest, error) {
	var (
		p           domain.ToolPermissionRequest
		decStr      string
		decidedText string
		createdText string
	)
	if err := rs.Scan(
		&p.ID, &p.SessionID, &p.ToolName, &p.Summary, &p.ArgumentsRedacted,
		&decStr, &p.DecidedBy, &decidedText, &createdText,
	); err != nil {
		return domain.ToolPermissionRequest{}, err
	}
	p.Decision = domain.ToolPermissionDecision(decStr)
	ct, err := parseCockpitTime(createdText)
	if err != nil {
		return domain.ToolPermissionRequest{}, err
	}
	p.CreatedAt = ct
	if strings.TrimSpace(decidedText) != "" {
		dt, derr := parseCockpitTime(decidedText)
		if derr != nil {
			return domain.ToolPermissionRequest{}, derr
		}
		p.DecidedAt = &dt
	}
	return p, nil
}

// ListToolPermissions returns tool permission requests for sessionID (or all sessions if empty).
func (s *SQLiteStore) ListToolPermissions(ctx context.Context, sessionID string) ([]domain.ToolPermissionRequest, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	var (
		rows *sql.Rows
		err  error
	)
	const cols = `id, session_id, tool_name, summary, arguments_redacted, decision, decided_by, decided_at, created_at`
	if strings.TrimSpace(sessionID) != "" {
		if err := validateCockpitSessionID(sessionID); err != nil {
			return nil, err
		}
		rows, err = s.db.QueryContext(ctx, `SELECT `+cols+` FROM session_permissions WHERE session_id=? ORDER BY created_at ASC, id ASC`, sessionID)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT `+cols+` FROM session_permissions ORDER BY created_at ASC, id ASC`)
	}
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query tool permissions")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.ToolPermissionRequest
	for rows.Next() {
		p, scanErr := scanToolPermission(rows)
		if scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode tool permission")
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate tool permissions")
	}
	return out, nil
}

// ResolveToolPermission transitions a pending tool permission request to approved or rejected.
func (s *SQLiteStore) ResolveToolPermission(
	ctx context.Context,
	sessionID, permID string,
	decision domain.ToolPermissionDecision,
	decidedBy string,
	at time.Time,
) (domain.ToolPermissionRequest, bool, error) {
	if s == nil || s.db == nil {
		return domain.ToolPermissionRequest{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return domain.ToolPermissionRequest{}, false, err
	}
	if err := validateCockpitSessionID(permID); err != nil {
		return domain.ToolPermissionRequest{}, false, security.InvalidInputError("invalid tool permission id")
	}
	if decision != domain.ToolPermissionApproved && decision != domain.ToolPermissionRejected {
		return domain.ToolPermissionRequest{}, false, security.InvalidInputError("invalid tool permission resolution decision")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{decidedBy}, nil); err != nil {
		return domain.ToolPermissionRequest{}, false, err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.ToolPermissionRequest{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin permission resolution transaction")
	}
	defer func() { _ = tx.Rollback() }()

	const sel = `SELECT id, session_id, tool_name, summary, arguments_redacted, decision, decided_by, decided_at, created_at
		FROM session_permissions WHERE session_id=? AND id=?`
	cur, err := scanToolPermission(tx.QueryRowContext(ctx, sel, sessionID, permID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ToolPermissionRequest{}, false, nil
	}
	if err != nil {
		return domain.ToolPermissionRequest{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read tool permission")
	}
	if cur.Decision != domain.ToolPermissionPending {
		return domain.ToolPermissionRequest{}, true, security.GateBlockedError("tool permission already resolved")
	}

	atUTC := at.UTC()
	if _, err := tx.ExecContext(ctx,
		`UPDATE session_permissions SET decision=?, decided_by=?, decided_at=? WHERE session_id=? AND id=?`,
		string(decision), decidedBy, formatCockpitTime(atUTC), sessionID, permID,
	); err != nil {
		return domain.ToolPermissionRequest{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot resolve tool permission")
	}
	if err := tx.Commit(); err != nil {
		return domain.ToolPermissionRequest{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit tool permission resolution")
	}
	cur.Decision = decision
	cur.DecidedBy = decidedBy
	cur.DecidedAt = &atUTC
	return cur, true, nil
}

// CreateSecretPrompt records metadata for a host-bound request_secret card (strictly no value column).
func (s *SQLiteStore) CreateSecretPrompt(ctx context.Context, req domain.SecretPromptRequest) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if req.CreatedAt.IsZero() {
		req.CreatedAt = time.Now().UTC()
	}
	if err := req.Validate(); err != nil {
		return security.InvalidInputError("invalid secret prompt request")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{req.ID, req.SessionID, req.KeyName, req.Purpose}, nil); err != nil {
		return err
	}

	resolvedAtStr := ""
	if req.ResolvedAt != nil && !req.ResolvedAt.IsZero() {
		resolvedAtStr = formatCockpitTime(*req.ResolvedAt)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO session_secret_prompts (id, session_id, key_name, purpose, status, created_at, resolved_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`
	if _, err := s.db.ExecContext(ctx, q,
		req.ID, req.SessionID, req.KeyName, req.Purpose,
		string(req.Status), formatCockpitTime(req.CreatedAt), resolvedAtStr,
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert secret prompt request")
	}
	return nil
}

func scanSecretPrompt(rs rowScanner) (domain.SecretPromptRequest, error) {
	var (
		sp           domain.SecretPromptRequest
		statusStr    string
		createdText  string
		resolvedText string
	)
	if err := rs.Scan(&sp.ID, &sp.SessionID, &sp.KeyName, &sp.Purpose, &statusStr, &createdText, &resolvedText); err != nil {
		return domain.SecretPromptRequest{}, err
	}
	sp.Status = domain.SecretPromptStatus(statusStr)
	ct, err := parseCockpitTime(createdText)
	if err != nil {
		return domain.SecretPromptRequest{}, err
	}
	sp.CreatedAt = ct
	if strings.TrimSpace(resolvedText) != "" {
		rt, rerr := parseCockpitTime(resolvedText)
		if rerr != nil {
			return domain.SecretPromptRequest{}, rerr
		}
		sp.ResolvedAt = &rt
	}
	return sp, nil
}

// ListSecretPrompts returns secret prompt metadata for sessionID (or all sessions if empty).
func (s *SQLiteStore) ListSecretPrompts(ctx context.Context, sessionID string) ([]domain.SecretPromptRequest, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	var (
		rows *sql.Rows
		err  error
	)
	const cols = `id, session_id, key_name, purpose, status, created_at, resolved_at`
	if strings.TrimSpace(sessionID) != "" {
		if err := validateCockpitSessionID(sessionID); err != nil {
			return nil, err
		}
		rows, err = s.db.QueryContext(ctx, `SELECT `+cols+` FROM session_secret_prompts WHERE session_id=? ORDER BY created_at ASC, id ASC`, sessionID)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT `+cols+` FROM session_secret_prompts ORDER BY created_at ASC, id ASC`)
	}
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query secret prompts")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.SecretPromptRequest
	for rows.Next() {
		sp, scanErr := scanSecretPrompt(rows)
		if scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode secret prompt")
		}
		out = append(out, sp)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate secret prompts")
	}
	return out, nil
}

// ResolveSecretPrompt transitions a pending secret prompt to provided or cancelled.
// Plaintext secret values are never accepted or persisted by the store layer.
func (s *SQLiteStore) ResolveSecretPrompt(
	ctx context.Context,
	sessionID, secretID string,
	status domain.SecretPromptStatus,
	at time.Time,
) (domain.SecretPromptRequest, bool, error) {
	if s == nil || s.db == nil {
		return domain.SecretPromptRequest{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return domain.SecretPromptRequest{}, false, err
	}
	if err := validateCockpitSessionID(secretID); err != nil {
		return domain.SecretPromptRequest{}, false, security.InvalidInputError("invalid secret prompt id")
	}
	if status != domain.SecretPromptProvided && status != domain.SecretPromptCancelled {
		return domain.SecretPromptRequest{}, false, security.InvalidInputError("invalid secret prompt resolution status")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.SecretPromptRequest{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin secret prompt resolution transaction")
	}
	defer func() { _ = tx.Rollback() }()

	const sel = `SELECT id, session_id, key_name, purpose, status, created_at, resolved_at
		FROM session_secret_prompts WHERE session_id=? AND id=?`
	cur, err := scanSecretPrompt(tx.QueryRowContext(ctx, sel, sessionID, secretID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.SecretPromptRequest{}, false, nil
	}
	if err != nil {
		return domain.SecretPromptRequest{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read secret prompt")
	}
	if cur.Status != domain.SecretPromptPending {
		return domain.SecretPromptRequest{}, true, security.GateBlockedError("secret prompt already resolved")
	}

	atUTC := at.UTC()
	if _, err := tx.ExecContext(ctx,
		`UPDATE session_secret_prompts SET status=?, resolved_at=? WHERE session_id=? AND id=?`,
		string(status), formatCockpitTime(atUTC), sessionID, secretID,
	); err != nil {
		return domain.SecretPromptRequest{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot resolve secret prompt")
	}
	if err := tx.Commit(); err != nil {
		return domain.SecretPromptRequest{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit secret prompt resolution")
	}
	cur.Status = status
	cur.ResolvedAt = &atUTC
	return cur, true, nil
}

// UpsertPushSubscription persists a validated HTTPS Web Push subscription keyed by endpoint_hash.
func (s *SQLiteStore) UpsertPushSubscription(ctx context.Context, sub domain.PushSubscriptionRecord) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if sub.CreatedAt.IsZero() {
		sub.CreatedAt = time.Now().UTC()
	}
	if err := sub.Validate(); err != nil {
		return security.InvalidInputError("invalid push subscription")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{sub.ID, sub.EndpointHash, sub.Endpoint}, nil); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO push_subscriptions (id, endpoint_hash, endpoint, p256dh, auth, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(endpoint_hash) DO UPDATE SET
			endpoint = excluded.endpoint,
			p256dh = excluded.p256dh,
			auth = excluded.auth,
			created_at = excluded.created_at`
	if _, err := s.db.ExecContext(ctx, q,
		sub.ID, sub.EndpointHash, sub.Endpoint, sub.P256DH, sub.Auth, formatCockpitTime(sub.CreatedAt),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot save push subscription")
	}
	return nil
}

// ListPushSubscriptions returns all stored Web Push subscriptions ordered newest-first.
func (s *SQLiteStore) ListPushSubscriptions(ctx context.Context) ([]domain.PushSubscriptionRecord, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	const q = `SELECT id, endpoint_hash, endpoint, p256dh, auth, created_at
		FROM push_subscriptions ORDER BY created_at DESC, id DESC`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot list push subscriptions")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.PushSubscriptionRecord
	for rows.Next() {
		var (
			sub         domain.PushSubscriptionRecord
			createdText string
		)
		if scanErr := rows.Scan(&sub.ID, &sub.EndpointHash, &sub.Endpoint, &sub.P256DH, &sub.Auth, &createdText); scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode push subscription")
		}
		ts, perr := parseCockpitTime(createdText)
		if perr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot parse push subscription timestamp")
		}
		sub.CreatedAt = ts
		out = append(out, sub)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate push subscriptions")
	}
	return out, nil
}

// DeletePushSubscriptionByHash removes a push subscription by its SHA-256 endpoint hash.
func (s *SQLiteStore) DeletePushSubscriptionByHash(ctx context.Context, endpointHash string) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	if !domain.IsHexSHA256(endpointHash) {
		return false, security.InvalidInputError("invalid push endpoint hash")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.ExecContext(ctx, `DELETE FROM push_subscriptions WHERE endpoint_hash=?`, endpointHash)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot delete push subscription")
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot confirm push subscription deletion")
	}
	return n > 0, nil
}

const craftEngineWorkerStatePrefix = "craft-engine:"

// ListRunControlMetaEvents fetches strictly control_meta review events for the given run IDs
// using the partial index on events(run_id, seq) WHERE type='review', avoiding full-table
// scans across non-meta stdout/tool events.
func (s *SQLiteStore) ListRunControlMetaEvents(ctx context.Context, runIDs []string) (map[string][]domain.Event, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	out := make(map[string][]domain.Event)
	if len(runIDs) == 0 {
		return out, nil
	}
	cleanIDs := make([]string, 0, len(runIDs))
	seen := make(map[string]bool, len(runIDs))
	for _, id := range runIDs {
		if seen[id] {
			continue
		}
		if err := validateRunID(id); err != nil {
			return nil, err
		}
		seen[id] = true
		cleanIDs = append(cleanIDs, id)
	}

	const q = `SELECT id, run_id, seq, type, ts_ns, summary, metadata_json
		FROM events
		WHERE type = 'review'
		  AND run_id IN (SELECT value FROM json_each(?))
		  AND instr(metadata_json, '"control_meta":"true"') > 0
		ORDER BY run_id ASC, seq ASC`
	const batchSize = 200
	for start := 0; start < len(cleanIDs); start += batchSize {
		end := min(start+batchSize, len(cleanIDs))
		idsJSON, merr := json.Marshal(cleanIDs[start:end])
		if merr != nil {
			return nil, security.InvalidInputError("cannot encode run ids")
		}
		rows, err := s.db.QueryContext(ctx, q, string(idsJSON))
		if err != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query run control metadata events")
		}
		for rows.Next() {
			var (
				ev       domain.Event
				tsNs     int64
				metaJSON string
			)
			if scanErr := rows.Scan(&ev.ID, &ev.RunID, &ev.Seq, &ev.Type, &tsNs, &ev.Summary, &metaJSON); scanErr != nil {
				_ = rows.Close()
				return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode run control metadata event")
			}
			ev.Timestamp = time.Unix(0, tsNs).UTC()
			if metaJSON != "" {
				if uerr := json.Unmarshal([]byte(metaJSON), &ev.Metadata); uerr != nil {
					_ = rows.Close()
					return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "corrupt run control metadata")
				}
			}
			if _, serr := s.checkEventSecrets(ev); serr != nil {
				_ = rows.Close()
				return nil, serr
			}
			out[ev.RunID] = append(out[ev.RunID], ev)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate run control metadata events")
		}
		_ = rows.Close()
	}
	return out, nil
}

// RecordCraftEngineHeartbeat records or clears a live Craft engine turn heartbeat in SQLite so
// cross-process control servers can distinguish actively executing Craft sessions from idle ones.
func (s *SQLiteStore) RecordCraftEngineHeartbeat(ctx context.Context, sessionID string, active bool, at time.Time) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateCraftSessionID(sessionID); err != nil {
		return err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	key := craftEngineWorkerStatePrefix + sessionID

	s.mu.Lock()
	defer s.mu.Unlock()

	if !active {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM worker_states WHERE worker_id=?`, key); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot clear craft engine heartbeat")
		}
		return nil
	}
	const q = `INSERT INTO worker_states (worker_id, draining, updated_at_ns) VALUES (?, 0, ?)
		ON CONFLICT(worker_id) DO UPDATE SET draining=0, updated_at_ns=excluded.updated_at_ns`
	if _, err := s.db.ExecContext(ctx, q, key, at.UTC().UnixNano()); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist craft engine heartbeat")
	}
	return nil
}

// IsCraftEngineActive reports whether sessionID has a live Craft engine heartbeat at or after since.
func (s *SQLiteStore) IsCraftEngineActive(ctx context.Context, sessionID string, since time.Time) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	if err := validateCraftSessionID(sessionID); err != nil {
		return false, err
	}
	key := craftEngineWorkerStatePrefix + sessionID
	var count int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM worker_states WHERE worker_id=? AND draining=0 AND updated_at_ns>=?`,
		key, since.UTC().UnixNano(),
	).Scan(&count); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot check craft engine heartbeat")
	}
	return count > 0, nil
}

// ListActiveCraftEngineSessions returns the set of Craft session IDs with fresh live engine heartbeats.
func (s *SQLiteStore) ListActiveCraftEngineSessions(ctx context.Context, since time.Time) (map[string]bool, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT worker_id FROM worker_states WHERE worker_id LIKE 'craft-engine:%' AND draining=0 AND updated_at_ns>=?`,
		since.UTC().UnixNano(),
	)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query active craft engine heartbeats")
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string]bool)
	for rows.Next() {
		var wid string
		if scanErr := rows.Scan(&wid); scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode active craft engine heartbeat")
		}
		if sid, ok := strings.CutPrefix(wid, craftEngineWorkerStatePrefix); ok && sid != "" {
			out[sid] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate active craft engine heartbeats")
	}
	return out, nil
}

// ListActiveLeasedRunIDs returns run IDs currently held by an unexpired active worker lease.
func (s *SQLiteStore) ListActiveLeasedRunIDs(ctx context.Context, now time.Time) (map[string]bool, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT j.run_id
		 FROM queued_jobs j
		 JOIN runs r ON r.id = j.run_id
		 WHERE j.state = 'leased'
		   AND (j.lease_expires_at_ns = 0 OR j.lease_expires_at_ns > ?)
		   AND r.status IN ('pending', 'running')`,
		now.UTC().UnixNano(),
	)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query active leased runs")
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string]bool)
	for rows.Next() {
		var runID string
		if scanErr := rows.Scan(&runID); scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode active leased run id")
		}
		if runID != "" {
			out[runID] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate active leased runs")
	}
	return out, nil
}

package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type craftContextEditPayload struct {
	Op              string          `json:"op"`
	Replacement     json.RawMessage `json:"replacement,omitempty"`
	ReplacementJSON string          `json:"replacement_json,omitempty"`
	Text            string          `json:"text,omitempty"`
	Reason          string          `json:"reason,omitempty"`
}

func validateCraftSessionID(id string) error {
	if _, err := domain.NewCraftSessionID(id); err != nil {
		return security.InvalidInputError("invalid craft session id")
	}
	return nil
}

func validateCraftEntryID(id string) error {
	if _, err := domain.NewCraftEntryID(id); err != nil {
		return security.InvalidInputError("invalid craft entry id")
	}
	return nil
}

const craftSessionSelectColumns = `id, repo_root, base_commit, mode, harness, model, billing_source, status,
		head_entry_id, worktree_path, native_session_id, source_session_id, source_entry_id,
		routing_decision_json, created_at, updated_at`

func (s *SQLiteStore) checkCraftSessionSecrets(sess domain.CraftSession) (string, error) {
	_, err := s.checkFieldsAndMapSecrets([]string{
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
	}, nil)
	if err != nil {
		return "", err
	}
	return s.checkRoutingDecisionSecrets(sess.RoutingDecision)
}

func (s *SQLiteStore) checkCraftEntrySecrets(entry domain.CraftEntry) error {
	_, err := s.checkFieldsAndMapSecrets([]string{
		entry.ID,
		entry.SessionID,
		entry.ParentID,
		string(entry.Kind),
		entry.PayloadJSON,
		entry.ContextEditTargetID,
	}, nil)
	return err
}

func (s *SQLiteStore) checkCraftCheckpointSecrets(cp domain.CraftCheckpoint) error {
	if _, err := s.checkFieldsAndMapSecrets([]string{
		cp.ID,
		cp.SessionID,
		cp.EntryID,
		cp.BaseCommit,
		cp.DiffSHA256,
		string(cp.VerifyStatus),
		cp.StagnationFP,
	}, nil); err != nil {
		return err
	}
	if len(cp.Patch) > 0 {
		if err := s.backstop.Check(cp.Patch); err != nil {
			return err
		}
	}
	return nil
}

func scanCraftSession(rs rowScanner) (domain.CraftSession, error) {
	var (
		sess        domain.CraftSession
		modeStr     string
		statusStr   string
		routingJSON string
		createdNs   int64
		updatedNs   int64
	)
	if err := rs.Scan(
		&sess.ID,
		&sess.RepoRoot,
		&sess.BaseCommit,
		&modeStr,
		&sess.Harness,
		&sess.Model,
		&sess.BillingSource,
		&statusStr,
		&sess.HeadEntryID,
		&sess.WorktreePath,
		&sess.NativeSessionID,
		&sess.SourceSessionID,
		&sess.SourceEntryID,
		&routingJSON,
		&createdNs,
		&updatedNs,
	); err != nil {
		return domain.CraftSession{}, err
	}
	sess.Mode = domain.CraftTrustMode(modeStr)
	sess.Status = domain.CraftSessionStatus(statusStr)
	sess.CreatedAt = time.Unix(0, createdNs).UTC()
	sess.UpdatedAt = time.Unix(0, updatedNs).UTC()
	if strings.TrimSpace(routingJSON) != "" {
		var rd domain.RoutingDecision
		if err := json.Unmarshal([]byte(routingJSON), &rd); err != nil {
			return domain.CraftSession{}, err
		}
		sess.RoutingDecision = &rd
	}
	return sess, nil
}

func scanCraftEntry(rs rowScanner) (domain.CraftEntry, error) {
	var (
		e         domain.CraftEntry
		kindStr   string
		createdNs int64
	)
	if err := rs.Scan(
		&e.ID,
		&e.SessionID,
		&e.ParentID,
		&e.Seq,
		&kindStr,
		&e.PayloadJSON,
		&e.ContextEditTargetID,
		&createdNs,
	); err != nil {
		return domain.CraftEntry{}, err
	}
	e.Kind = domain.CraftEntryKind(kindStr)
	e.CreatedAt = time.Unix(0, createdNs).UTC()
	return e, nil
}

func scanCraftCheckpoint(rs rowScanner) (domain.CraftCheckpoint, error) {
	var (
		cp        domain.CraftCheckpoint
		statusStr string
		createdNs int64
	)
	if err := rs.Scan(
		&cp.ID,
		&cp.SessionID,
		&cp.EntryID,
		&cp.BaseCommit,
		&cp.DiffSHA256,
		&cp.DiffBytes,
		&cp.Patch,
		&statusStr,
		&cp.StagnationFP,
		&createdNs,
	); err != nil {
		return domain.CraftCheckpoint{}, err
	}
	cp.VerifyStatus = domain.CraftVerifyStatus(statusStr)
	cp.CreatedAt = time.Unix(0, createdNs).UTC()
	return cp, nil
}

// CreateCraftSession persists a new Craft session checked by SecretBackstop.
func (s *SQLiteStore) CreateCraftSession(ctx context.Context, sess domain.CraftSession) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if sess.UpdatedAt.IsZero() {
		sess.UpdatedAt = sess.CreatedAt
	}
	if err := sess.Validate(); err != nil {
		return security.InvalidInputError("invalid craft session record")
	}
	routingJSON, err := s.checkCraftSessionSecrets(sess)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO craft_sessions (
		id, repo_root, base_commit, mode, harness, model, billing_source, status,
		head_entry_id, worktree_path, native_session_id, source_session_id, source_entry_id,
		routing_decision_json, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := s.db.ExecContext(ctx, q,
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
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert craft session")
	}
	return nil
}

// UpdateCraftSession updates mutable session header metadata (harness, model, status,
// head_entry_id, worktree_path, native_session_id) without mutating any persisted entries.
func (s *SQLiteStore) UpdateCraftSession(ctx context.Context, sess domain.CraftSession) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if sess.UpdatedAt.IsZero() {
		sess.UpdatedAt = time.Now().UTC()
	}
	if err := sess.Validate(); err != nil {
		return security.InvalidInputError("invalid craft session record")
	}
	routingJSON, err := s.checkCraftSessionSecrets(sess)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `UPDATE craft_sessions
		SET harness=?, model=?, status=?, head_entry_id=?, worktree_path=?, native_session_id=?, routing_decision_json=?, updated_at=?
		WHERE id=?`
	res, err := s.db.ExecContext(ctx, q,
		sess.Harness,
		sess.Model,
		string(sess.Status),
		sess.HeadEntryID,
		sess.WorktreePath,
		sess.NativeSessionID,
		routingJSON,
		sess.UpdatedAt.UTC().UnixNano(),
		sess.ID,
	)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update craft session")
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return security.InvalidInputError("craft session not found")
	}
	return nil
}

// GetCraftSession loads one CraftSession by ID and verifies it with SecretBackstop.
func (s *SQLiteStore) GetCraftSession(ctx context.Context, sessionID string) (domain.CraftSession, bool, error) {
	if s == nil || s.db == nil {
		return domain.CraftSession{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateCraftSessionID(sessionID); err != nil {
		return domain.CraftSession{}, false, err
	}

	const q = `SELECT ` + craftSessionSelectColumns + ` FROM craft_sessions WHERE id=?`
	sess, err := scanCraftSession(s.db.QueryRowContext(ctx, q, sessionID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.CraftSession{}, false, nil
	}
	if err != nil {
		return domain.CraftSession{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read craft session")
	}
	if _, serr := s.checkCraftSessionSecrets(sess); serr != nil {
		return domain.CraftSession{}, false, serr
	}
	return sess, true, nil
}

// ListCraftSessions returns Craft sessions ordered most-recently-updated first.
func (s *SQLiteStore) ListCraftSessions(ctx context.Context, limit int) ([]domain.CraftSession, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if limit < 0 {
		return nil, security.InvalidInputError("list limit must be non-negative")
	}

	var (
		rows *sql.Rows
		err  error
	)
	const baseSelect = `SELECT ` + craftSessionSelectColumns + ` FROM craft_sessions ORDER BY updated_at DESC, id DESC`
	if limit > 0 {
		rows, err = s.db.QueryContext(ctx, baseSelect+` LIMIT ?`, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, baseSelect)
	}
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query craft sessions")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.CraftSession
	for rows.Next() {
		sess, scanErr := scanCraftSession(rows)
		if scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode craft session")
		}
		if _, serr := s.checkCraftSessionSecrets(sess); serr != nil {
			return nil, serr
		}
		out = append(out, sess)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate craft sessions")
	}
	return out, nil
}

// AppendCraftEntry appends one immutable entry to the session tree and advances head_entry_id.
func (s *SQLiteStore) AppendCraftEntry(ctx context.Context, entry domain.CraftEntry) (domain.CraftEntry, error) {
	if s == nil || s.db == nil {
		return domain.CraftEntry{}, security.InvalidInputError("store is not initialized")
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	if strings.TrimSpace(entry.PayloadJSON) == "" {
		entry.PayloadJSON = "{}"
	}
	if !json.Valid([]byte(entry.PayloadJSON)) {
		return domain.CraftEntry{}, security.InvalidInputError("craft entry payload_json must be valid JSON")
	}
	if err := entry.Validate(); err != nil {
		return domain.CraftEntry{}, security.InvalidInputError("invalid craft entry record")
	}
	if err := s.checkCraftEntrySecrets(entry); err != nil {
		return domain.CraftEntry{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin craft entry transaction")
	}
	defer func() { _ = tx.Rollback() }()

	var (
		curHead  string
		repoRoot string
	)
	if err := tx.QueryRowContext(ctx, `SELECT head_entry_id, repo_root FROM craft_sessions WHERE id=?`, entry.SessionID).Scan(&curHead, &repoRoot); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.CraftEntry{}, security.InvalidInputError("craft session not found")
		}
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read craft session head")
	}

	if entry.ParentID == "" && curHead != "" {
		entry.ParentID = curHead
	}
	if entry.ParentID != "" {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM craft_entries WHERE session_id=? AND id=?`, entry.SessionID, entry.ParentID).Scan(&exists); err != nil {
			return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot verify parent craft entry")
		}
		if exists == 0 {
			return domain.CraftEntry{}, security.InvalidInputError("craft entry parent_id not found in session")
		}
	}
	if entry.Kind == domain.CraftEntryContextEdit {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM craft_entries WHERE session_id=? AND id=?`, entry.SessionID, entry.ContextEditTargetID).Scan(&exists); err != nil {
			return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot verify context_edit target entry")
		}
		if exists == 0 {
			return domain.CraftEntry{}, security.InvalidInputError("context_edit target entry not found in session")
		}
	}

	var maxSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM craft_entries WHERE session_id=?`, entry.SessionID).Scan(&maxSeq); err != nil {
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot compute craft entry sequence")
	}
	if entry.Seq == 0 {
		entry.Seq = maxSeq + 1
	} else if entry.Seq <= maxSeq {
		return domain.CraftEntry{}, security.InvalidInputError("craft entry seq must be strictly increasing")
	}

	const ins = `INSERT INTO craft_entries (id, session_id, parent_id, seq, kind, payload_json, context_edit_target_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := tx.ExecContext(ctx, ins,
		entry.ID,
		entry.SessionID,
		entry.ParentID,
		entry.Seq,
		string(entry.Kind),
		entry.PayloadJSON,
		entry.ContextEditTargetID,
		entry.CreatedAt.UTC().UnixNano(),
	); err != nil {
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert craft entry")
	}

	if _, err := tx.ExecContext(ctx, `UPDATE craft_sessions SET head_entry_id=?, updated_at=? WHERE id=?`,
		entry.ID, entry.CreatedAt.UTC().UnixNano(), entry.SessionID,
	); err != nil {
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot advance craft session head")
	}

	if err := indexCraftEntryMemoryExec(ctx, tx, entry.SessionID, entry.ID, repoRoot, string(entry.Kind), entry.PayloadJSON, s.backstop); err != nil {
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot index craft entry memory")
	}

	if err := tx.Commit(); err != nil {
		return domain.CraftEntry{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit craft entry")
	}
	return entry, nil
}

// ListCraftEntries returns all raw immutable entries ever persisted for sessionID ordered by seq ASC.
func (s *SQLiteStore) ListCraftEntries(ctx context.Context, sessionID string) ([]domain.CraftEntry, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateCraftSessionID(sessionID); err != nil {
		return nil, err
	}
	return s.listCraftEntriesQuery(ctx, s.db, sessionID)
}

type craftQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func (s *SQLiteStore) listCraftEntriesQuery(ctx context.Context, q craftQueryer, sessionID string) ([]domain.CraftEntry, error) {
	const sel = `SELECT id, session_id, parent_id, seq, kind, payload_json, context_edit_target_id, created_at
		FROM craft_entries WHERE session_id=? ORDER BY seq ASC`
	rows, err := q.QueryContext(ctx, sel, sessionID)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query craft entries")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.CraftEntry
	for rows.Next() {
		e, scanErr := scanCraftEntry(rows)
		if scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode craft entry")
		}
		if serr := s.checkCraftEntrySecrets(e); serr != nil {
			return nil, serr
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate craft entries")
	}
	return out, nil
}

func walkCraftAncestorChain(entries []domain.CraftEntry, leafEntryID string) ([]domain.CraftEntry, error) {
	if strings.TrimSpace(leafEntryID) == "" {
		return nil, nil
	}
	byID := make(map[string]domain.CraftEntry, len(entries))
	for _, e := range entries {
		byID[e.ID] = e
	}
	var rev []domain.CraftEntry
	visited := make(map[string]bool, len(entries))
	cur := leafEntryID
	for cur != "" {
		if visited[cur] {
			return nil, security.InvalidInputError("craft entry parent chain contains a cycle")
		}
		e, ok := byID[cur]
		if !ok {
			return nil, security.InvalidInputError("craft entry not found in session")
		}
		visited[cur] = true
		rev = append(rev, e)
		cur = e.ParentID
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, nil
}

func applyBranchContextEdits(chain []domain.CraftEntry) ([]domain.CraftEntry, error) {
	if len(chain) == 0 {
		return nil, nil
	}
	projected := make([]domain.CraftEntry, 0, len(chain))
	indexByID := make(map[string]int, len(chain))
	omitted := make(map[string]bool)

	for _, e := range chain {
		if e.Kind != domain.CraftEntryContextEdit {
			indexByID[e.ID] = len(projected)
			projected = append(projected, e)
			continue
		}
		targetIdx, exists := indexByID[e.ContextEditTargetID]
		if !exists {
			// Context edit targets an entry outside this ancestor chain: ignore safely.
			continue
		}
		var edit craftContextEditPayload
		if err := json.Unmarshal([]byte(e.PayloadJSON), &edit); err != nil {
			return nil, security.InvalidInputError("corrupt context_edit payload")
		}
		switch strings.ToLower(strings.TrimSpace(edit.Op)) {
		case "omit":
			omitted[e.ContextEditTargetID] = true
		case "replace":
			delete(omitted, e.ContextEditTargetID)
			var repl string
			switch {
			case len(bytes.TrimSpace(edit.Replacement)) > 0:
				repl = string(bytes.TrimSpace(edit.Replacement))
			case strings.TrimSpace(edit.ReplacementJSON) != "":
				repl = strings.TrimSpace(edit.ReplacementJSON)
			default:
				encoded, err := json.Marshal(map[string]string{"text": edit.Text})
				if err != nil {
					return nil, security.InvalidInputError("cannot encode context_edit replacement")
				}
				repl = string(encoded)
			}
			projected[targetIdx].PayloadJSON = repl
		default:
			return nil, security.InvalidInputError("unsupported context_edit operation")
		}
	}

	out := make([]domain.CraftEntry, 0, len(projected))
	for _, e := range projected {
		if omitted[e.ID] {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// GetCraftBranch walks the parent_id chain from leafEntryID (or head_entry_id when empty)
// to the root and applies branch-relative context_edit omissions/replacements without
// mutating raw persisted history.
func (s *SQLiteStore) GetCraftBranch(ctx context.Context, sessionID, leafEntryID string) ([]domain.CraftEntry, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateCraftSessionID(sessionID); err != nil {
		return nil, err
	}
	if leafEntryID != "" {
		if err := validateCraftEntryID(leafEntryID); err != nil {
			return nil, err
		}
	}

	sess, found, err := s.GetCraftSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, security.InvalidInputError("craft session not found")
	}
	targetLeaf := leafEntryID
	if targetLeaf == "" {
		targetLeaf = sess.HeadEntryID
	}
	if targetLeaf == "" {
		return nil, nil
	}

	rawEntries, err := s.listCraftEntriesQuery(ctx, s.db, sessionID)
	if err != nil {
		return nil, err
	}
	chain, err := walkCraftAncestorChain(rawEntries, targetLeaf)
	if err != nil {
		return nil, err
	}
	return applyBranchContextEdits(chain)
}

// ForkCraftSession creates a new non-destructive CraftSession branched at atEntryID
// from sourceSessionID, copying the immutable ancestor chain into the new session while
// leaving sourceSessionID completely untouched.
func (s *SQLiteStore) ForkCraftSession(ctx context.Context, sourceSessionID, atEntryID, newSessionID string, at time.Time) (domain.CraftSession, error) {
	if s == nil || s.db == nil {
		return domain.CraftSession{}, security.InvalidInputError("store is not initialized")
	}
	if err := validateCraftSessionID(sourceSessionID); err != nil {
		return domain.CraftSession{}, err
	}
	if err := validateCraftEntryID(atEntryID); err != nil {
		return domain.CraftSession{}, err
	}
	if err := validateCraftSessionID(newSessionID); err != nil {
		return domain.CraftSession{}, err
	}
	if sourceSessionID == newSessionID {
		return domain.CraftSession{}, security.InvalidInputError("fork session id must differ from source session id")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.CraftSession{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin craft fork transaction")
	}
	defer func() { _ = tx.Rollback() }()

	const selSess = `SELECT ` + craftSessionSelectColumns + ` FROM craft_sessions WHERE id=?`
	srcSess, err := scanCraftSession(tx.QueryRowContext(ctx, selSess, sourceSessionID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.CraftSession{}, security.InvalidInputError("source craft session not found")
	}
	if err != nil {
		return domain.CraftSession{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read source craft session")
	}

	rawEntries, err := s.listCraftEntriesQuery(ctx, tx, sourceSessionID)
	if err != nil {
		return domain.CraftSession{}, err
	}
	chain, err := walkCraftAncestorChain(rawEntries, atEntryID)
	if err != nil {
		return domain.CraftSession{}, err
	}

	forked := domain.CraftSession{
		ID:              newSessionID,
		RepoRoot:        srcSess.RepoRoot,
		BaseCommit:      srcSess.BaseCommit,
		Mode:            srcSess.Mode,
		Harness:         srcSess.Harness,
		Model:           srcSess.Model,
		BillingSource:   srcSess.BillingSource,
		Status:          domain.CraftStatusActive,
		HeadEntryID:     atEntryID,
		WorktreePath:    "",
		SourceSessionID: sourceSessionID,
		SourceEntryID:   atEntryID,
		RoutingDecision: srcSess.RoutingDecision,
		CreatedAt:       at.UTC(),
		UpdatedAt:       at.UTC(),
	}
	if err := forked.Validate(); err != nil {
		return domain.CraftSession{}, security.InvalidInputError("invalid forked craft session")
	}
	routingJSON, err := s.checkCraftSessionSecrets(forked)
	if err != nil {
		return domain.CraftSession{}, err
	}

	const insSess = `INSERT INTO craft_sessions (
		id, repo_root, base_commit, mode, harness, model, billing_source, status,
		head_entry_id, worktree_path, native_session_id, source_session_id, source_entry_id,
		routing_decision_json, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := tx.ExecContext(ctx, insSess,
		forked.ID,
		forked.RepoRoot,
		forked.BaseCommit,
		string(forked.Mode),
		forked.Harness,
		forked.Model,
		forked.BillingSource,
		string(forked.Status),
		forked.HeadEntryID,
		forked.WorktreePath,
		forked.NativeSessionID,
		forked.SourceSessionID,
		forked.SourceEntryID,
		routingJSON,
		forked.CreatedAt.UnixNano(),
		forked.UpdatedAt.UnixNano(),
	); err != nil {
		return domain.CraftSession{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert forked craft session")
	}

	const insEntry = `INSERT INTO craft_entries (id, session_id, parent_id, seq, kind, payload_json, context_edit_target_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	for i, e := range chain {
		if _, err := tx.ExecContext(ctx, insEntry,
			e.ID,
			forked.ID,
			e.ParentID,
			int64(i+1),
			string(e.Kind),
			e.PayloadJSON,
			e.ContextEditTargetID,
			e.CreatedAt.UTC().UnixNano(),
		); err != nil {
			return domain.CraftSession{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot copy ancestor entry into fork")
		}
		if err := indexCraftEntryMemoryExec(ctx, tx, forked.ID, e.ID, forked.RepoRoot, string(e.Kind), e.PayloadJSON, s.backstop); err != nil {
			return domain.CraftSession{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot index forked craft entry memory")
		}
	}

	if err := tx.Commit(); err != nil {
		return domain.CraftSession{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit forked craft session")
	}
	return forked, nil
}

// RewindCraftSession moves head_entry_id to an existing entry in sessionID without deleting
// any previously recorded entries.
func (s *SQLiteStore) RewindCraftSession(ctx context.Context, sessionID, toEntryID string, at time.Time) (domain.CraftSession, error) {
	if s == nil || s.db == nil {
		return domain.CraftSession{}, security.InvalidInputError("store is not initialized")
	}
	if err := validateCraftSessionID(sessionID); err != nil {
		return domain.CraftSession{}, err
	}
	if err := validateCraftEntryID(toEntryID); err != nil {
		return domain.CraftSession{}, err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.CraftSession{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin craft rewind transaction")
	}
	defer func() { _ = tx.Rollback() }()

	const selSess = `SELECT ` + craftSessionSelectColumns + ` FROM craft_sessions WHERE id=?`
	sess, err := scanCraftSession(tx.QueryRowContext(ctx, selSess, sessionID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.CraftSession{}, security.InvalidInputError("craft session not found")
	}
	if err != nil {
		return domain.CraftSession{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read craft session")
	}

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM craft_entries WHERE session_id=? AND id=?`, sessionID, toEntryID).Scan(&exists); err != nil {
		return domain.CraftSession{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot verify target craft entry")
	}
	if exists == 0 {
		return domain.CraftSession{}, security.InvalidInputError("target rewind entry not found in session")
	}

	sess.HeadEntryID = toEntryID
	sess.Status = domain.CraftStatusActive
	sess.UpdatedAt = at.UTC()

	if _, err := tx.ExecContext(ctx, `UPDATE craft_sessions SET head_entry_id=?, status=?, updated_at=? WHERE id=?`,
		sess.HeadEntryID, string(sess.Status), sess.UpdatedAt.UnixNano(), sess.ID,
	); err != nil {
		return domain.CraftSession{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot rewind craft session")
	}

	if err := tx.Commit(); err != nil {
		return domain.CraftSession{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit craft rewind")
	}
	return sess, nil
}

// SaveCraftCheckpoint persists an append-only diff/verify/stagnation checkpoint checked by SecretBackstop.
func (s *SQLiteStore) SaveCraftCheckpoint(ctx context.Context, cp domain.CraftCheckpoint) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	if len(cp.Patch) > MaxDiffBytes {
		return security.InvalidInputError("craft checkpoint patch exceeds size limit")
	}
	if err := cp.Validate(); err != nil {
		return security.InvalidInputError("invalid craft checkpoint record")
	}
	if err := s.checkCraftCheckpointSecrets(cp); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin craft checkpoint transaction")
	}
	defer func() { _ = tx.Rollback() }()

	patchBytes := cp.Patch
	if patchBytes == nil {
		patchBytes = []byte{}
	}
	const q = `INSERT INTO craft_checkpoints (
		id, session_id, entry_id, base_commit, diff_sha256, diff_bytes, patch,
		verify_status, stagnation_fp, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := tx.ExecContext(ctx, q,
		cp.ID,
		cp.SessionID,
		cp.EntryID,
		cp.BaseCommit,
		cp.DiffSHA256,
		cp.DiffBytes,
		patchBytes,
		string(cp.VerifyStatus),
		cp.StagnationFP,
		cp.CreatedAt.UTC().UnixNano(),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert craft checkpoint")
	}
	if len(patchBytes) > 0 {
		var repoRoot string
		if qerr := tx.QueryRowContext(ctx, `SELECT repo_root FROM craft_sessions WHERE id=?`, cp.SessionID).Scan(&repoRoot); qerr != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot load craft session repo_root for checkpoint")
		}
		if repoRoot != "" {
			if files, ferr := security.ExtractSafeDiffFiles(string(patchBytes)); ferr == nil && len(files) > 0 {
				if terr := upsertSessionTouchedFilesExec(ctx, tx, cp.SessionID, repoRoot, cp.BaseCommit, files, cp.CreatedAt); terr != nil {
					return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot index session touched files")
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit craft checkpoint")
	}
	return nil
}

// ListCraftCheckpoints returns all checkpoints for sessionID ordered newest-first.
func (s *SQLiteStore) ListCraftCheckpoints(ctx context.Context, sessionID string) ([]domain.CraftCheckpoint, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateCraftSessionID(sessionID); err != nil {
		return nil, err
	}

	const q = `SELECT id, session_id, entry_id, base_commit, diff_sha256, diff_bytes, patch,
		verify_status, stagnation_fp, created_at
		FROM craft_checkpoints WHERE session_id=? ORDER BY created_at DESC, id DESC`
	rows, err := s.db.QueryContext(ctx, q, sessionID)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query craft checkpoints")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.CraftCheckpoint
	for rows.Next() {
		cp, scanErr := scanCraftCheckpoint(rows)
		if scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode craft checkpoint")
		}
		if serr := s.checkCraftCheckpointSecrets(cp); serr != nil {
			return nil, serr
		}
		out = append(out, cp)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate craft checkpoints")
	}
	return out, nil
}

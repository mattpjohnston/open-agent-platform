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

const wave2SQLiteSchema = `
CREATE TABLE IF NOT EXISTS session_artifacts (
	id TEXT PRIMARY KEY,
	session_id TEXT NOT NULL,
	title TEXT NOT NULL,
	kind TEXT NOT NULL,
	content TEXT NOT NULL,
	revision INTEGER NOT NULL,
	updated_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_artifacts_session ON session_artifacts(session_id, updated_at DESC, id ASC);

CREATE TABLE IF NOT EXISTS artifact_revisions (
	artifact_id TEXT NOT NULL REFERENCES session_artifacts(id) ON DELETE CASCADE,
	revision INTEGER NOT NULL,
	content TEXT NOT NULL,
	created_at TEXT NOT NULL,
	PRIMARY KEY (artifact_id, revision)
);

CREATE TABLE IF NOT EXISTS artifact_comments (
	id TEXT PRIMARY KEY,
	artifact_id TEXT NOT NULL REFERENCES session_artifacts(id) ON DELETE CASCADE,
	session_id TEXT NOT NULL,
	start_line INTEGER NOT NULL,
	end_line INTEGER NOT NULL,
	quote TEXT NOT NULL DEFAULT '',
	body TEXT NOT NULL,
	author TEXT NOT NULL DEFAULT '',
	resolved INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifact_comments_artifact ON artifact_comments(session_id, artifact_id, start_line ASC, created_at ASC);

CREATE TABLE IF NOT EXISTS human_prompts (
	id TEXT PRIMARY KEY,
	session_id TEXT NOT NULL,
	kind TEXT NOT NULL,
	title TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT '',
	multi_select INTEGER NOT NULL DEFAULT 0,
	allow_other INTEGER NOT NULL DEFAULT 0,
	options_json TEXT NOT NULL DEFAULT '[]',
	fields_json TEXT NOT NULL DEFAULT '[]',
	status TEXT NOT NULL,
	response_json TEXT NOT NULL DEFAULT '',
	responded_by TEXT NOT NULL DEFAULT '',
	responded_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_human_prompts_session ON human_prompts(session_id, created_at ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_human_prompts_status ON human_prompts(status, session_id);

CREATE TABLE IF NOT EXISTS toolbox_approvals (
	name TEXT PRIMARY KEY,
	script_path TEXT NOT NULL,
	sha256 TEXT NOT NULL,
	approved_by TEXT NOT NULL DEFAULT '',
	approved_at TEXT NOT NULL
);
`

func ensureWave2Tables(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, wave2SQLiteSchema)
	return err
}

// ArtifactConflictPayload captures server state and 3-way merge output when an optimistic CAS
// revision update detects concurrent edits.
type ArtifactConflictPayload struct {
	ArtifactID       string `json:"artifact_id"`
	ExpectedRevision int64  `json:"expected_revision"`
	ServerRevision   int64  `json:"server_revision"`
	ServerContent    string `json:"server_content"`
	BaseContent      string `json:"base_content"`
	MergedContent    string `json:"merged_content"`
	HasConflict      bool   `json:"has_conflict"`
	ConflictBlocks   int    `json:"conflict_blocks"`
}

// Wave2Store exposes persistence for revisioned session artifacts, selection comments,
// typed human prompts, and SHA-256 hash-pinned toolbox approvals.
type Wave2Store interface {
	CreateSessionArtifact(ctx context.Context, art domain.SessionArtifact) error
	GetSessionArtifact(ctx context.Context, sessionID, artifactID string) (domain.SessionArtifact, bool, error)
	ListSessionArtifacts(ctx context.Context, sessionID string) ([]domain.SessionArtifact, error)
	UpdateSessionArtifactCAS(ctx context.Context, sessionID, artifactID, title, content, updatedBy string, expectedRevision int64, at time.Time) (domain.SessionArtifact, *ArtifactConflictPayload, bool, error)
	CreateArtifactComment(ctx context.Context, comment domain.ArtifactComment) error
	ListArtifactComments(ctx context.Context, sessionID, artifactID string) ([]domain.ArtifactComment, error)

	CreateHumanPrompt(ctx context.Context, prompt domain.HumanPromptRequest) error
	GetHumanPrompt(ctx context.Context, sessionID, promptID string) (domain.HumanPromptRequest, bool, error)
	ListHumanPrompts(ctx context.Context, sessionID string) ([]domain.HumanPromptRequest, error)
	ListPendingHumanPromptCounts(ctx context.Context) (map[string]int, error)
	ResolveHumanPrompt(ctx context.Context, sessionID, promptID string, status domain.HumanPromptStatus, responseJSON, respondedBy string, at time.Time) (domain.HumanPromptRequest, bool, error)

	UpsertToolboxApproval(ctx context.Context, approval domain.ToolboxApproval) error
	GetToolboxApproval(ctx context.Context, name string) (domain.ToolboxApproval, bool, error)
	ListToolboxApprovals(ctx context.Context) ([]domain.ToolboxApproval, error)

	GetDiffMeta(ctx context.Context, runID string) (nonEmpty bool, updatedAt time.Time, found bool, err error)
}

var _ Wave2Store = (*SQLiteStore)(nil)

// CreateSessionArtifact persists a new revision-1 session artifact and its initial base revision.
func (s *SQLiteStore) CreateSessionArtifact(ctx context.Context, art domain.SessionArtifact) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if art.Revision == 0 {
		art.Revision = 1
	}
	now := time.Now().UTC()
	if art.CreatedAt.IsZero() {
		art.CreatedAt = now
	}
	if art.UpdatedAt.IsZero() {
		art.UpdatedAt = art.CreatedAt
	}
	if err := art.Validate(); err != nil {
		return security.InvalidInputError("invalid session artifact")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{art.ID, art.SessionID, art.Title, art.Content, art.UpdatedBy}, nil); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin artifact create transaction")
	}
	defer func() { _ = tx.Rollback() }()

	createdAt := formatCockpitTime(art.CreatedAt)
	updatedAt := formatCockpitTime(art.UpdatedAt)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO session_artifacts (id, session_id, title, kind, content, revision, updated_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		art.ID, art.SessionID, art.Title, string(art.Kind), art.Content, art.Revision, art.UpdatedBy, createdAt, updatedAt,
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot create session artifact")
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO artifact_revisions (artifact_id, revision, content, created_at) VALUES (?, ?, ?, ?)`,
		art.ID, art.Revision, art.Content, createdAt,
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot record artifact revision")
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit artifact creation")
	}
	return nil
}

// GetSessionArtifact loads one artifact scoped to sessionID.
func (s *SQLiteStore) GetSessionArtifact(ctx context.Context, sessionID, artifactID string) (domain.SessionArtifact, bool, error) {
	if s == nil || s.db == nil {
		return domain.SessionArtifact{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return domain.SessionArtifact{}, false, err
	}
	if _, err := domain.NewRunID(artifactID); err != nil {
		return domain.SessionArtifact{}, false, security.InvalidInputError("invalid artifact id")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var (
		art       domain.SessionArtifact
		kindRaw   string
		createdAt string
		updatedAt string
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT id, session_id, title, kind, content, revision, updated_by, created_at, updated_at
		 FROM session_artifacts WHERE session_id = ? AND id = ?`,
		sessionID, artifactID,
	).Scan(&art.ID, &art.SessionID, &art.Title, &kindRaw, &art.Content, &art.Revision, &art.UpdatedBy, &createdAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.SessionArtifact{}, false, nil
	}
	if err != nil {
		return domain.SessionArtifact{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read session artifact")
	}
	art.Kind = domain.ArtifactKind(kindRaw)
	if t, perr := parseCockpitTime(createdAt); perr == nil {
		art.CreatedAt = t
	}
	if t, perr := parseCockpitTime(updatedAt); perr == nil {
		art.UpdatedAt = t
	}
	return art, true, nil
}

// ListSessionArtifacts returns all artifacts scoped to sessionID ordered by updated_at DESC.
func (s *SQLiteStore) ListSessionArtifacts(ctx context.Context, sessionID string) ([]domain.SessionArtifact, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, session_id, title, kind, content, revision, updated_by, created_at, updated_at
		 FROM session_artifacts WHERE session_id = ? ORDER BY updated_at DESC, id ASC`,
		sessionID,
	)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot list session artifacts")
	}
	defer func() { _ = rows.Close() }()

	out := make([]domain.SessionArtifact, 0)
	for rows.Next() {
		var (
			art       domain.SessionArtifact
			kindRaw   string
			createdAt string
			updatedAt string
		)
		if err := rows.Scan(&art.ID, &art.SessionID, &art.Title, &kindRaw, &art.Content, &art.Revision, &art.UpdatedBy, &createdAt, &updatedAt); err != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode session artifact")
		}
		art.Kind = domain.ArtifactKind(kindRaw)
		if t, perr := parseCockpitTime(createdAt); perr == nil {
			art.CreatedAt = t
		}
		if t, perr := parseCockpitTime(updatedAt); perr == nil {
			art.UpdatedAt = t
		}
		out = append(out, art)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate session artifacts")
	}
	return out, nil
}

// UpdateSessionArtifactCAS atomically updates an artifact when expectedRevision matches the
// current server revision. On mismatch, returns a non-nil ArtifactConflictPayload containing
// server state, base revision content, and deterministic 3-way line merge output.
func (s *SQLiteStore) UpdateSessionArtifactCAS(
	ctx context.Context,
	sessionID, artifactID, title, content, updatedBy string,
	expectedRevision int64,
	at time.Time,
) (domain.SessionArtifact, *ArtifactConflictPayload, bool, error) {
	if s == nil || s.db == nil {
		return domain.SessionArtifact{}, nil, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return domain.SessionArtifact{}, nil, false, err
	}
	if _, err := domain.NewRunID(artifactID); err != nil {
		return domain.SessionArtifact{}, nil, false, security.InvalidInputError("invalid artifact id")
	}
	if expectedRevision < 1 {
		return domain.SessionArtifact{}, nil, false, security.InvalidInputError("expected_revision must be >= 1")
	}
	if len(content) > domain.MaxArtifactContentBytes {
		return domain.SessionArtifact{}, nil, false, security.InvalidInputError("artifact content exceeds 1 MiB limit")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{title, content, updatedBy}, nil); err != nil {
		return domain.SessionArtifact{}, nil, false, err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.SessionArtifact{}, nil, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin artifact update transaction")
	}
	defer func() { _ = tx.Rollback() }()

	var (
		cur       domain.SessionArtifact
		kindRaw   string
		createdAt string
		updatedAt string
	)
	err = tx.QueryRowContext(ctx,
		`SELECT id, session_id, title, kind, content, revision, updated_by, created_at, updated_at
		 FROM session_artifacts WHERE session_id = ? AND id = ?`,
		sessionID, artifactID,
	).Scan(&cur.ID, &cur.SessionID, &cur.Title, &kindRaw, &cur.Content, &cur.Revision, &cur.UpdatedBy, &createdAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.SessionArtifact{}, nil, false, nil
	}
	if err != nil {
		return domain.SessionArtifact{}, nil, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read session artifact for update")
	}
	cur.Kind = domain.ArtifactKind(kindRaw)
	if t, perr := parseCockpitTime(createdAt); perr == nil {
		cur.CreatedAt = t
	}
	if t, perr := parseCockpitTime(updatedAt); perr == nil {
		cur.UpdatedAt = t
	}

	if cur.Revision != expectedRevision {
		var baseContent string
		_ = tx.QueryRowContext(ctx,
			`SELECT content FROM artifact_revisions WHERE artifact_id = ? AND revision = ?`,
			artifactID, expectedRevision,
		).Scan(&baseContent)
		mergeRes := domain.ThreeWayMergeLines(baseContent, content, cur.Content)
		return cur, &ArtifactConflictPayload{
			ArtifactID:       artifactID,
			ExpectedRevision: expectedRevision,
			ServerRevision:   cur.Revision,
			ServerContent:    cur.Content,
			BaseContent:      baseContent,
			MergedContent:    mergeRes.MergedContent,
			HasConflict:      mergeRes.HasConflict,
			ConflictBlocks:   mergeRes.ConflictBlocks,
		}, true, nil
	}

	nextTitle := strings.TrimSpace(title)
	if nextTitle == "" {
		nextTitle = cur.Title
	}
	nextArt := domain.SessionArtifact{
		ID:        cur.ID,
		SessionID: cur.SessionID,
		Title:     nextTitle,
		Kind:      cur.Kind,
		Content:   content,
		Revision:  cur.Revision + 1,
		UpdatedBy: strings.TrimSpace(updatedBy),
		CreatedAt: cur.CreatedAt,
		UpdatedAt: at.UTC(),
	}
	if err := nextArt.Validate(); err != nil {
		return domain.SessionArtifact{}, nil, true, security.InvalidInputError("invalid updated artifact fields")
	}

	ts := formatCockpitTime(nextArt.UpdatedAt)
	if _, err := tx.ExecContext(ctx,
		`UPDATE session_artifacts SET title = ?, content = ?, revision = ?, updated_by = ?, updated_at = ?
		 WHERE session_id = ? AND id = ? AND revision = ?`,
		nextArt.Title, nextArt.Content, nextArt.Revision, nextArt.UpdatedBy, ts,
		sessionID, artifactID, expectedRevision,
	); err != nil {
		return domain.SessionArtifact{}, nil, true, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update session artifact")
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO artifact_revisions (artifact_id, revision, content, created_at) VALUES (?, ?, ?, ?)`,
		artifactID, nextArt.Revision, nextArt.Content, ts,
	); err != nil {
		return domain.SessionArtifact{}, nil, true, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot record artifact revision")
	}
	if err := tx.Commit(); err != nil {
		return domain.SessionArtifact{}, nil, true, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit artifact update")
	}
	return nextArt, nil, true, nil
}

// CreateArtifactComment persists a line-anchored selection comment for an artifact.
func (s *SQLiteStore) CreateArtifactComment(ctx context.Context, comment domain.ArtifactComment) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if comment.CreatedAt.IsZero() {
		comment.CreatedAt = time.Now().UTC()
	}
	if err := comment.Validate(); err != nil {
		return security.InvalidInputError("invalid artifact comment")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{comment.ID, comment.ArtifactID, comment.SessionID, comment.Quote, comment.Body, comment.Author}, nil); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	resolvedInt := 0
	if comment.Resolved {
		resolvedInt = 1
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO artifact_comments (id, artifact_id, session_id, start_line, end_line, quote, body, author, resolved, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		comment.ID, comment.ArtifactID, comment.SessionID, comment.StartLine, comment.EndLine,
		comment.Quote, comment.Body, comment.Author, resolvedInt, formatCockpitTime(comment.CreatedAt),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist artifact comment")
	}
	return nil
}

// ListArtifactComments lists selection comments for an artifact ordered by line number and creation time.
func (s *SQLiteStore) ListArtifactComments(ctx context.Context, sessionID, artifactID string) ([]domain.ArtifactComment, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return nil, err
	}
	if _, err := domain.NewRunID(artifactID); err != nil {
		return nil, security.InvalidInputError("invalid artifact id")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, artifact_id, session_id, start_line, end_line, quote, body, author, resolved, created_at
		 FROM artifact_comments WHERE session_id = ? AND artifact_id = ?
		 ORDER BY start_line ASC, created_at ASC, id ASC`,
		sessionID, artifactID,
	)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot list artifact comments")
	}
	defer func() { _ = rows.Close() }()

	out := make([]domain.ArtifactComment, 0)
	for rows.Next() {
		var (
			c           domain.ArtifactComment
			resolvedInt int
			createdAt   string
		)
		if err := rows.Scan(&c.ID, &c.ArtifactID, &c.SessionID, &c.StartLine, &c.EndLine, &c.Quote, &c.Body, &c.Author, &resolvedInt, &createdAt); err != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode artifact comment")
		}
		c.Resolved = resolvedInt != 0
		if t, perr := parseCockpitTime(createdAt); perr == nil {
			c.CreatedAt = t
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate artifact comments")
	}
	return out, nil
}

// CreateHumanPrompt persists a pending typed HumanPromptRequest scoped to a session.
func (s *SQLiteStore) CreateHumanPrompt(ctx context.Context, prompt domain.HumanPromptRequest) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if prompt.Status == "" {
		prompt.Status = domain.HumanPromptStatusPending
	}
	if prompt.CreatedAt.IsZero() {
		prompt.CreatedAt = time.Now().UTC()
	}
	if err := prompt.Validate(); err != nil {
		return security.InvalidInputError("invalid human prompt request")
	}
	optsRaw, err := json.Marshal(prompt.Options)
	if err != nil {
		return security.InvalidInputError("cannot encode human prompt options")
	}
	fieldsRaw, err := json.Marshal(prompt.Fields)
	if err != nil {
		return security.InvalidInputError("cannot encode human prompt fields")
	}
	if err := s.backstop.Check(optsRaw); err != nil {
		return err
	}
	if err := s.backstop.Check(fieldsRaw); err != nil {
		return err
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{prompt.ID, prompt.SessionID, prompt.Title, prompt.Description, prompt.Source}, nil); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	multiInt := 0
	if prompt.MultiSelect {
		multiInt = 1
	}
	otherInt := 0
	if prompt.AllowOther {
		otherInt = 1
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO human_prompts (id, session_id, kind, title, description, source, multi_select, allow_other, options_json, fields_json, status, response_json, responded_by, responded_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', ?)`,
		prompt.ID, prompt.SessionID, string(prompt.Kind), prompt.Title, prompt.Description, prompt.Source,
		multiInt, otherInt, string(optsRaw), string(fieldsRaw), string(prompt.Status), formatCockpitTime(prompt.CreatedAt),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist human prompt")
	}
	return nil
}

func scanHumanPromptRow(scanner interface{ Scan(dest ...any) error }) (domain.HumanPromptRequest, error) {
	var (
		p            domain.HumanPromptRequest
		kindRaw      string
		statusRaw    string
		multiInt     int
		otherInt     int
		optsJSON     string
		fieldsJSON   string
		respondedRaw string
		createdRaw   string
	)
	if err := scanner.Scan(
		&p.ID, &p.SessionID, &kindRaw, &p.Title, &p.Description, &p.Source,
		&multiInt, &otherInt, &optsJSON, &fieldsJSON, &statusRaw,
		&p.ResponseJSON, &p.RespondedBy, &respondedRaw, &createdRaw,
	); err != nil {
		return domain.HumanPromptRequest{}, err
	}
	p.Kind = domain.HumanPromptKind(kindRaw)
	p.Status = domain.HumanPromptStatus(statusRaw)
	p.MultiSelect = multiInt != 0
	p.AllowOther = otherInt != 0
	if strings.TrimSpace(optsJSON) != "" && optsJSON != "null" {
		_ = json.Unmarshal([]byte(optsJSON), &p.Options)
	}
	if strings.TrimSpace(fieldsJSON) != "" && fieldsJSON != "null" {
		_ = json.Unmarshal([]byte(fieldsJSON), &p.Fields)
	}
	if t, err := parseCockpitTime(createdRaw); err == nil {
		p.CreatedAt = t
	}
	if strings.TrimSpace(respondedRaw) != "" {
		if t, err := parseCockpitTime(respondedRaw); err == nil {
			p.RespondedAt = &t
		}
	}
	return p, nil
}

// GetHumanPrompt loads one HumanPromptRequest scoped to sessionID.
func (s *SQLiteStore) GetHumanPrompt(ctx context.Context, sessionID, promptID string) (domain.HumanPromptRequest, bool, error) {
	if s == nil || s.db == nil {
		return domain.HumanPromptRequest{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return domain.HumanPromptRequest{}, false, err
	}
	if _, err := domain.NewRunID(promptID); err != nil {
		return domain.HumanPromptRequest{}, false, security.InvalidInputError("invalid prompt id")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	row := s.db.QueryRowContext(ctx,
		`SELECT id, session_id, kind, title, description, source, multi_select, allow_other, options_json, fields_json, status, response_json, responded_by, responded_at, created_at
		 FROM human_prompts WHERE session_id = ? AND id = ?`,
		sessionID, promptID,
	)
	p, err := scanHumanPromptRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.HumanPromptRequest{}, false, nil
	}
	if err != nil {
		return domain.HumanPromptRequest{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read human prompt")
	}
	return p, true, nil
}

// ListHumanPrompts returns all human prompts scoped to sessionID ordered chronologically.
func (s *SQLiteStore) ListHumanPrompts(ctx context.Context, sessionID string) ([]domain.HumanPromptRequest, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, session_id, kind, title, description, source, multi_select, allow_other, options_json, fields_json, status, response_json, responded_by, responded_at, created_at
		 FROM human_prompts WHERE session_id = ? ORDER BY created_at ASC, id ASC`,
		sessionID,
	)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot list human prompts")
	}
	defer func() { _ = rows.Close() }()

	out := make([]domain.HumanPromptRequest, 0)
	for rows.Next() {
		p, serr := scanHumanPromptRow(rows)
		if serr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode human prompt")
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate human prompts")
	}
	return out, nil
}

// ListPendingHumanPromptCounts returns pending human prompt counts grouped by session_id.
func (s *SQLiteStore) ListPendingHumanPromptCounts(ctx context.Context) (map[string]int, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.QueryContext(ctx,
		`SELECT session_id, COUNT(*) FROM human_prompts WHERE status = ? GROUP BY session_id`,
		string(domain.HumanPromptStatusPending),
	)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count pending human prompts")
	}
	defer func() { _ = rows.Close() }()

	counts := make(map[string]int)
	for rows.Next() {
		var sid string
		var cnt int
		if err := rows.Scan(&sid, &cnt); err != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode pending human prompt count")
		}
		counts[sid] = cnt
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate pending human prompt counts")
	}
	return counts, nil
}

// ResolveHumanPrompt atomically transitions a pending HumanPromptRequest to resolved or cancelled.
func (s *SQLiteStore) ResolveHumanPrompt(
	ctx context.Context,
	sessionID, promptID string,
	status domain.HumanPromptStatus,
	responseJSON, respondedBy string,
	at time.Time,
) (domain.HumanPromptRequest, bool, error) {
	if s == nil || s.db == nil {
		return domain.HumanPromptRequest{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateCockpitSessionID(sessionID); err != nil {
		return domain.HumanPromptRequest{}, false, err
	}
	if _, err := domain.NewRunID(promptID); err != nil {
		return domain.HumanPromptRequest{}, false, security.InvalidInputError("invalid prompt id")
	}
	if status != domain.HumanPromptStatusResolved && status != domain.HumanPromptStatusCancelled {
		return domain.HumanPromptRequest{}, false, security.InvalidInputError("human prompt resolution must be resolved or cancelled")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{responseJSON, respondedBy}, nil); err != nil {
		return domain.HumanPromptRequest{}, false, err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.HumanPromptRequest{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin prompt resolve transaction")
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRowContext(ctx,
		`SELECT id, session_id, kind, title, description, source, multi_select, allow_other, options_json, fields_json, status, response_json, responded_by, responded_at, created_at
		 FROM human_prompts WHERE session_id = ? AND id = ?`,
		sessionID, promptID,
	)
	cur, err := scanHumanPromptRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.HumanPromptRequest{}, false, nil
	}
	if err != nil {
		return domain.HumanPromptRequest{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read human prompt")
	}
	if cur.Status != domain.HumanPromptStatusPending {
		return domain.HumanPromptRequest{}, true, security.GateBlockedError("human prompt is already resolved")
	}

	resolvedAt := at.UTC()
	if _, err := tx.ExecContext(ctx,
		`UPDATE human_prompts SET status = ?, response_json = ?, responded_by = ?, responded_at = ?
		 WHERE session_id = ? AND id = ? AND status = ?`,
		string(status), responseJSON, strings.TrimSpace(respondedBy), formatCockpitTime(resolvedAt),
		sessionID, promptID, string(domain.HumanPromptStatusPending),
	); err != nil {
		return domain.HumanPromptRequest{}, true, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot resolve human prompt")
	}
	if err := tx.Commit(); err != nil {
		return domain.HumanPromptRequest{}, true, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit human prompt resolution")
	}

	cur.Status = status
	cur.ResponseJSON = responseJSON
	cur.RespondedBy = strings.TrimSpace(respondedBy)
	cur.RespondedAt = &resolvedAt
	return cur, true, nil
}

// UpsertToolboxApproval persists a SHA-256 hash-pinned operator approval for a host toolbox script.
func (s *SQLiteStore) UpsertToolboxApproval(ctx context.Context, approval domain.ToolboxApproval) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if approval.ApprovedAt.IsZero() {
		approval.ApprovedAt = time.Now().UTC()
	}
	if err := approval.Validate(); err != nil {
		return security.InvalidInputError("invalid toolbox approval")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{approval.Name, approval.ScriptPath, approval.SHA256, approval.ApprovedBy}, nil); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO toolbox_approvals (name, script_path, sha256, approved_by, approved_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(name) DO UPDATE SET
			script_path = excluded.script_path,
			sha256 = excluded.sha256,
			approved_by = excluded.approved_by,
			approved_at = excluded.approved_at`,
		approval.Name, approval.ScriptPath, approval.SHA256, approval.ApprovedBy, formatCockpitTime(approval.ApprovedAt),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist toolbox approval")
	}
	return nil
}

// GetToolboxApproval looks up the SHA-256 hash-pinned operator approval for one toolbox script.
func (s *SQLiteStore) GetToolboxApproval(ctx context.Context, name string) (domain.ToolboxApproval, bool, error) {
	if s == nil {
		return domain.ToolboxApproval{}, false, security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewRunID(name); err != nil {
		return domain.ToolboxApproval{}, false, security.InvalidInputError("invalid toolbox name")
	}

	var (
		out      domain.ToolboxApproval
		found    bool
		atString string
	)
	err := s.withReadOnlyConn(ctx, false, func(db *sql.DB) error {
		out = domain.ToolboxApproval{}
		found = false
		atString = ""
		qerr := db.QueryRowContext(ctx,
			`SELECT name, script_path, sha256, approved_by, approved_at FROM toolbox_approvals WHERE name = ?`,
			name,
		).Scan(&out.Name, &out.ScriptPath, &out.SHA256, &out.ApprovedBy, &atString)
		if errors.Is(qerr, sql.ErrNoRows) {
			return nil
		}
		if qerr != nil {
			if strings.Contains(qerr.Error(), "no such table") {
				return nil
			}
			return qerr
		}
		found = true
		return nil
	})
	if err != nil {
		return domain.ToolboxApproval{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read toolbox approval")
	}
	if !found {
		return domain.ToolboxApproval{}, false, nil
	}
	if t, perr := parseCockpitTime(atString); perr == nil {
		out.ApprovedAt = t
	}
	return out, true, nil
}

// UsageQueryRecord aggregates read-only run/session usage and cached-input telemetry.
type UsageQueryRecord struct {
	ID                    string
	Kind                  string // run | craft
	Model                 string
	Provider              string
	Requests              int
	InputTokens           int64
	CachedInputTokens     int64
	CacheWriteInputTokens int64
	HasCacheTelemetry     bool
	OutputTokens          int64
	EstimatedUSD          float64
}

// ListUsageRecordsReadOnly inspects run and craft session usage strictly through a read-only
// SQLite connection (safe on read-only state dirs without creating WAL/SHM sidecars).
func (s *SQLiteStore) ListUsageRecordsReadOnly(ctx context.Context, sessionID string) ([]UsageQueryRecord, bool, error) {
	if s == nil {
		return nil, false, security.InvalidInputError("store is not initialized")
	}
	targetID := strings.TrimSpace(sessionID)
	if targetID != "" {
		if _, err := domain.NewRunID(targetID); err != nil {
			return nil, false, security.InvalidInputError("invalid session or run id")
		}
	}

	records := make([]UsageQueryRecord, 0)
	foundTarget := targetID == ""
	err := s.withReadOnlyConn(ctx, false, func(db *sql.DB) error {
		records = records[:0]
		foundTarget = targetID == ""
		// 1. Inspect runs + usage_json + routing_decision_json + meter event cached_input_tokens.
		var (
			rows *sql.Rows
			qerr error
		)
		if targetID != "" {
			rows, qerr = db.QueryContext(ctx,
				`SELECT id, COALESCE(usage_json,''), COALESCE(routing_decision_json,'')
				 FROM runs WHERE id = ?`,
				targetID,
			)
		} else {
			rows, qerr = db.QueryContext(ctx,
				`SELECT id, COALESCE(usage_json,''), COALESCE(routing_decision_json,'')
				 FROM runs ORDER BY created_at_ns DESC, id DESC LIMIT 500`,
			)
		}
		if qerr != nil && !strings.Contains(qerr.Error(), "no such table") {
			return qerr
		}
		if rows != nil {
			for rows.Next() {
				var id, usageJSON, rdJSON string
				if serr := rows.Scan(&id, &usageJSON, &rdJSON); serr != nil {
					_ = rows.Close()
					return serr
				}
				foundTarget = true
				var u domain.UsageSummary
				if strings.TrimSpace(usageJSON) != "" {
					_ = json.Unmarshal([]byte(usageJSON), &u)
				}
				hasCacheTel := u.CachedInputTokens > 0 || u.CacheWriteInputTokens > 0 ||
					strings.Contains(usageJSON, `"cached_input_tokens"`) ||
					strings.Contains(usageJSON, `"cache_write_input_tokens"`)
				lastModel := strings.TrimSpace(u.LastModel)
				provider := ""
				if len(u.Providers) > 0 {
					provider = strings.TrimSpace(u.Providers[0])
				}
				if strings.TrimSpace(rdJSON) != "" {
					var rd domain.RoutingDecision
					if json.Unmarshal([]byte(rdJSON), &rd) == nil {
						if lastModel == "" {
							lastModel = strings.TrimSpace(rd.Selected.Model)
						}
						if provider == "" {
							provider = strings.TrimSpace(rd.Selected.Provider)
						}
					}
				}
				records = append(records, UsageQueryRecord{
					ID:                    id,
					Kind:                  "run",
					Model:                 lastModel,
					Provider:              provider,
					Requests:              u.Requests,
					InputTokens:           u.InputTokens,
					CachedInputTokens:     u.CachedInputTokens,
					CacheWriteInputTokens: u.CacheWriteInputTokens,
					HasCacheTelemetry:     hasCacheTel,
					OutputTokens:          u.OutputTokens,
					EstimatedUSD:          u.EstimatedUSD,
				})
			}
			rerr := rows.Err()
			_ = rows.Close()
			if rerr != nil {
				return rerr
			}
		}

		// Populate cached_input_tokens from events metadata only when runs.usage_json lacks it (after closing rows!).
		for i := range records {
			if records[i].CachedInputTokens > 0 {
				continue
			}
			evRows, eerr := db.QueryContext(ctx,
				`SELECT metadata_json FROM events WHERE run_id = ? AND metadata_json != ''`,
				records[i].ID,
			)
			if eerr != nil {
				continue
			}
			for evRows.Next() {
				var metaJSON string
				if evRows.Scan(&metaJSON) == nil {
					var meta map[string]string
					if json.Unmarshal([]byte(metaJSON), &meta) == nil {
						for _, k := range []string{"cached_input_tokens", "cache_read_tokens"} {
							raw, present := meta[k]
							if !present {
								continue
							}
							records[i].HasCacheTelemetry = true
							if trimmed := strings.TrimSpace(raw); trimmed != "" {
								var v int64
								if json.Unmarshal([]byte(trimmed), &v) == nil && v > 0 {
									records[i].CachedInputTokens += v
								}
							}
						}
					}
				}
			}
			_ = evRows.Close()
		}

		// 2. Inspect craft_sessions when querying a craft session (or workspace overview).
		var (
			cRows *sql.Rows
			cerr  error
		)
		if targetID != "" && !foundTarget {
			cRows, cerr = db.QueryContext(ctx,
				`SELECT id, COALESCE(model,''), COALESCE(routing_decision_json,'') FROM craft_sessions WHERE id = ?`,
				targetID,
			)
		} else if targetID == "" {
			cRows, cerr = db.QueryContext(ctx,
				`SELECT id, COALESCE(model,''), COALESCE(routing_decision_json,'') FROM craft_sessions ORDER BY updated_at DESC, id DESC LIMIT 500`,
			)
		}
		if cerr != nil && !strings.Contains(cerr.Error(), "no such table") {
			return cerr
		}
		var craftRecs []UsageQueryRecord
		if cRows != nil {
			for cRows.Next() {
				var cid, model, rdJSON string
				if serr := cRows.Scan(&cid, &model, &rdJSON); serr != nil {
					_ = cRows.Close()
					return serr
				}
				foundTarget = true
				provider := ""
				if strings.TrimSpace(rdJSON) != "" {
					var rd domain.RoutingDecision
					if json.Unmarshal([]byte(rdJSON), &rd) == nil {
						if model == "" {
							model = rd.Selected.Model
						}
						provider = rd.Selected.Provider
					}
				}
				craftRecs = append(craftRecs, UsageQueryRecord{
					ID:       cid,
					Kind:     "craft",
					Model:    strings.TrimSpace(model),
					Provider: provider,
				})
			}
			rerr := cRows.Err()
			_ = cRows.Close()
			if rerr != nil {
				return rerr
			}
		}

		// Aggregate craft_entries usage ONLY after closing cRows (MaxOpenConns=1 in read-only mode!).
		for i := range craftRecs {
			rec := &craftRecs[i]
			ceRows, ceErr := db.QueryContext(ctx, `SELECT payload_json FROM craft_entries WHERE session_id = ?`, rec.ID)
			if ceErr == nil {
				for ceRows.Next() {
					var pj string
					if ceRows.Scan(&pj) == nil {
						var pl map[string]any
						if json.Unmarshal([]byte(pj), &pl) == nil {
							if nested, ok := pl["usage"].(map[string]any); ok && nested != nil {
								reqAdded := false
								if reqV, rok := nested["requests"].(float64); rok && reqV > 0 {
									rec.Requests += int(reqV)
									reqAdded = true
								}
								if inV, iok := nested["input_tokens"].(float64); iok && inV > 0 {
									rec.InputTokens += int64(inV)
									if !reqAdded {
										rec.Requests++
									}
								}
								if outV, ook := nested["output_tokens"].(float64); ook && outV > 0 {
									rec.OutputTokens += int64(outV)
								}
								if cV, cok := nested["cached_input_tokens"].(float64); cok {
									rec.HasCacheTelemetry = true
									if cV > 0 {
										rec.CachedInputTokens += int64(cV)
									}
								}
								if cwV, cwok := nested["cache_write_input_tokens"].(float64); cwok {
									rec.HasCacheTelemetry = true
									if cwV > 0 {
										rec.CacheWriteInputTokens += int64(cwV)
									}
								}
								if usdV, uok := nested["estimated_usd"].(float64); uok && usdV > 0 {
									rec.EstimatedUSD += usdV
								}
								if rec.Model == "" {
									if lm, lok := nested["last_model"].(string); lok && strings.TrimSpace(lm) != "" {
										rec.Model = strings.TrimSpace(lm)
									}
								}
								if rec.Provider == "" {
									if provs, pok := nested["providers"].([]any); pok && len(provs) > 0 {
										if p0, sok := provs[0].(string); sok && strings.TrimSpace(p0) != "" {
											rec.Provider = strings.TrimSpace(p0)
										}
									}
								}
								continue
							}
							if inV, ok := pl["input_tokens"].(float64); ok && inV > 0 {
								rec.InputTokens += int64(inV)
								rec.Requests++
							}
							if outV, ok := pl["output_tokens"].(float64); ok && outV > 0 {
								rec.OutputTokens += int64(outV)
							}
							if cV, ok := pl["cached_input_tokens"].(float64); ok {
								rec.HasCacheTelemetry = true
								if cV > 0 {
									rec.CachedInputTokens += int64(cV)
								}
							}
							if cwV, ok := pl["cache_write_input_tokens"].(float64); ok {
								rec.HasCacheTelemetry = true
								if cwV > 0 {
									rec.CacheWriteInputTokens += int64(cwV)
								}
							}
							if usdV, ok := pl["estimated_usd"].(float64); ok && usdV > 0 {
								rec.EstimatedUSD += usdV
							}
						}
					}
				}
				_ = ceRows.Close()
			}
			if targetID != "" || rec.Requests > 0 || rec.InputTokens > 0 || rec.OutputTokens > 0 {
				records = append(records, *rec)
			}
		}
		return nil
	})
	if err != nil {
		return nil, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read usage telemetry")
	}
	return records, foundTarget, nil
}

// ListToolboxApprovals lists all stored SHA-256 hash-pinned toolbox approvals ordered by name.
func (s *SQLiteStore) ListToolboxApprovals(ctx context.Context) ([]domain.ToolboxApproval, error) {
	if s == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}

	out := make([]domain.ToolboxApproval, 0)
	err := s.withReadOnlyConn(ctx, false, func(db *sql.DB) error {
		out = out[:0]
		rows, qerr := db.QueryContext(ctx,
			`SELECT name, script_path, sha256, approved_by, approved_at FROM toolbox_approvals ORDER BY name ASC`,
		)
		if qerr != nil {
			if strings.Contains(qerr.Error(), "no such table") {
				return nil
			}
			return qerr
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var a domain.ToolboxApproval
			var atString string
			if serr := rows.Scan(&a.Name, &a.ScriptPath, &a.SHA256, &a.ApprovedBy, &atString); serr != nil {
				return serr
			}
			if t, perr := parseCockpitTime(atString); perr == nil {
				a.ApprovedAt = t
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot list toolbox approvals")
	}
	return out, nil
}

package domain

import (
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// TriageBucket groups canonical sessions in the operator cockpit triage rail.
type TriageBucket string

const (
	TriageNeedsApproval TriageBucket = "needs_approval"
	TriageWorking       TriageBucket = "working"
	TriageVerified      TriageBucket = "verified"
	TriageSnoozed       TriageBucket = "snoozed"
	TriageArchived      TriageBucket = "archived"
)

// Valid reports whether b is a recognized TriageBucket.
func (b TriageBucket) Valid() bool {
	switch b {
	case TriageNeedsApproval, TriageWorking, TriageVerified, TriageSnoozed, TriageArchived:
		return true
	default:
		return false
	}
}

// ParseManualTriageBucket parses an operator manual triage override ("auto"/"" clears override,
// "snoozed", or "archived").
func ParseManualTriageBucket(raw string) (TriageBucket, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return "", nil
	case string(TriageSnoozed):
		return TriageSnoozed, nil
	case string(TriageArchived):
		return TriageArchived, nil
	default:
		return "", errors.New("invalid manual triage bucket")
	}
}

// DeriveTriageBucket deterministically maps session status, pending approvals/secrets/gates,
// and optional manual snooze/archive overrides into a canonical TriageBucket.
func DeriveTriageBucket(manual TriageBucket, status string, pendingApprovals, pendingSecrets, pendingGates int) TriageBucket {
	if manual == TriageSnoozed || manual == TriageArchived {
		return manual
	}
	norm := strings.ToLower(strings.TrimSpace(status))
	if pendingApprovals > 0 || pendingSecrets > 0 || pendingGates > 0 ||
		norm == string(CraftStatusBlocked) || norm == string(CraftStatusStagnant) || norm == string(CraftStatusFailed) {
		return TriageNeedsApproval
	}
	switch norm {
	case string(CraftStatusActive), string(CraftStatusPaused), string(RunStatusRunning), string(RunStatusPending):
		return TriageWorking
	default:
		return TriageVerified
	}
}

// DiffScope selects which diff slice is displayed in the review workspace.
type DiffScope string

const (
	DiffScopeTurn        DiffScope = "turn"
	DiffScopeUncommitted DiffScope = "uncommitted"
	DiffScopeBranch      DiffScope = "branch"
)

// Valid reports whether s is a recognized DiffScope.
func (s DiffScope) Valid() bool {
	switch s {
	case DiffScopeTurn, DiffScopeUncommitted, DiffScopeBranch:
		return true
	default:
		return false
	}
}

// ParseDiffScope parses and validates a diff scope query string (empty defaults to turn).
func ParseDiffScope(raw string) (DiffScope, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(DiffScopeTurn):
		return DiffScopeTurn, nil
	case string(DiffScopeUncommitted):
		return DiffScopeUncommitted, nil
	case string(DiffScopeBranch):
		return DiffScopeBranch, nil
	default:
		return "", errors.New("invalid diff scope")
	}
}

// SessionKind differentiates tree-structured Craft sessions from legacy one-shot runs.
type SessionKind string

const (
	SessionKindCraft SessionKind = "craft"
	SessionKindRun   SessionKind = "run"
)

// Valid reports whether k is a recognized SessionKind.
func (k SessionKind) Valid() bool {
	switch k {
	case SessionKindCraft, SessionKindRun:
		return true
	default:
		return false
	}
}

// BaroIncidentSchemaV1 is the canonical redacted incident report schema accepted from Baro.
const BaroIncidentSchemaV1 = "baro.incident_report.v1"

// BaroIncidentSummary carries a redacted, bounded Baro incident summary attached to a session.
type BaroIncidentSummary struct {
	Schema     string            `json:"schema"`
	IncidentID string            `json:"incident_id,omitempty"`
	Host       string            `json:"host,omitempty"`
	Workload   string            `json:"workload,omitempty"`
	Summary    string            `json:"summary"`
	ObservedAt string            `json:"observed_at,omitempty"`
	Metrics    map[string]string `json:"metrics,omitempty"`
}

// Validate checks structural invariants for a redacted Baro incident report attachment.
func (b BaroIncidentSummary) Validate() error {
	if strings.TrimSpace(b.Schema) != BaroIncidentSchemaV1 {
		return errors.New("baro incident report schema must be baro.incident_report.v1")
	}
	if strings.TrimSpace(b.Summary) == "" || len(b.Summary) > 4096 || hasASCIIControlChars(b.Summary) {
		return errors.New("baro incident summary must be non-empty, <=4096 bytes, and contain no control characters")
	}
	if len(b.IncidentID) > 128 || hasASCIIControlChars(b.IncidentID) ||
		len(b.Host) > 128 || hasASCIIControlChars(b.Host) ||
		len(b.Workload) > 128 || hasASCIIControlChars(b.Workload) ||
		len(b.ObservedAt) > 64 || hasASCIIControlChars(b.ObservedAt) {
		return errors.New("baro incident metadata contains invalid or control characters")
	}
	if len(b.Metrics) > 32 {
		return errors.New("baro incident metrics exceeds maximum entry count")
	}
	for k, v := range b.Metrics {
		if strings.TrimSpace(k) == "" || len(k) > 64 || len(v) > 256 || hasASCIIControlChars(k) || hasASCIIControlChars(v) {
			return errors.New("baro incident metric entry is invalid")
		}
	}
	return nil
}

// SessionTriageState persists manual triage overrides, pinned skills, and optional Baro context
// without mutating any immutable session history or checkpoints.
type SessionTriageState struct {
	SessionID    string               `json:"session_id"`
	ManualBucket TriageBucket         `json:"manual_bucket,omitempty"`
	PinnedSkills []string             `json:"pinned_skills,omitempty"`
	BaroReport   *BaroIncidentSummary `json:"baro_report,omitempty"`
	UpdatedAt    time.Time            `json:"updated_at"`
}

// Validate checks structural invariants for SessionTriageState.
func (t SessionTriageState) Validate() error {
	if !isValidEntityID(t.SessionID) {
		return errors.New("invalid triage session_id")
	}
	if t.ManualBucket != "" && t.ManualBucket != TriageSnoozed && t.ManualBucket != TriageArchived {
		return errors.New("manual_bucket must be empty, snoozed, or archived")
	}
	if len(t.PinnedSkills) > 32 {
		return errors.New("pinned_skills exceeds maximum count")
	}
	for _, sk := range t.PinnedSkills {
		trimmed := strings.TrimSpace(sk)
		if trimmed == "" || len(trimmed) > 64 || hasASCIIControlChars(trimmed) {
			return errors.New("invalid pinned skill identifier")
		}
	}
	if t.BaroReport != nil {
		if err := t.BaroReport.Validate(); err != nil {
			return err
		}
	}
	if t.UpdatedAt.IsZero() {
		return errors.New("triage updated_at must not be zero")
	}
	return nil
}

// InteractionMode toggles between autonomous build edits and read-only planning.
type InteractionMode string

const (
	InteractionModeBuild InteractionMode = "build"
	InteractionModePlan  InteractionMode = "plan"
)

// Valid reports whether m is a recognized InteractionMode.
func (m InteractionMode) Valid() bool {
	return m == InteractionModeBuild || m == InteractionModePlan
}

// ParseInteractionMode parses and validates an interaction mode string (empty defaults to build).
func ParseInteractionMode(raw string) (InteractionMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(InteractionModeBuild):
		return InteractionModeBuild, nil
	case string(InteractionModePlan):
		return InteractionModePlan, nil
	default:
		return "", errors.New("invalid interaction mode")
	}
}

// ParseEffortLevel validates a selectable reasoning effort level (empty clears explicit override).
func ParseEffortLevel(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case "low", "medium", "high", "xhigh":
		return strings.ToLower(strings.TrimSpace(raw)), nil
	default:
		return "", errors.New("invalid effort level")
	}
}

// QueuedTurnSummary represents a pending queued follow-up turn editable before delivery.
type QueuedTurnSummary struct {
	ID        string    `json:"id"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

// RestackResult summarizes a host-verified commit reorganization operation.
type RestackResult struct {
	SessionID     string `json:"session_id"`
	Status        string `json:"status"`
	TreeVerified  bool   `json:"tree_verified"`
	BeforeTree    string `json:"before_tree,omitempty"`
	AfterTree     string `json:"after_tree,omitempty"`
	CommitsBefore int    `json:"commits_before"`
	CommitsAfter  int    `json:"commits_after"`
	Message       string `json:"message"`
}

// UnifiedSession presents a canonical cockpit record unifying tree-structured CraftSessions
// and legacy one-shot Runs behind a single session tree API.
type UnifiedSession struct {
	ID                string               `json:"id"`
	Kind              SessionKind          `json:"kind"`
	TriageBucket      TriageBucket         `json:"triage_bucket"`
	ManualTriage      TriageBucket         `json:"manual_triage,omitempty"`
	SnoozeUntil       string               `json:"snooze_until,omitempty"`
	Status            string               `json:"status"`
	Mode              RunMode              `json:"mode"`
	InteractionMode   InteractionMode      `json:"interaction_mode,omitempty"`
	Effort            string               `json:"effort,omitempty"`
	TrustMode         CraftTrustMode       `json:"trust_mode"`
	BillingSource     string               `json:"billing_source"`
	Repo              string               `json:"repo"`
	Branch            string               `json:"branch,omitempty"`
	WorktreePath      string               `json:"worktree_path,omitempty"`
	Harness           string               `json:"harness"`
	HarnessAlias      string               `json:"harness_alias,omitempty"`
	Model             string               `json:"model,omitempty"`
	Provider          string               `json:"provider,omitempty"`
	RoutingDecision   *RoutingDecision     `json:"routing_decision,omitempty"`
	Summary           string               `json:"summary,omitempty"`
	PinnedSkills      []string             `json:"pinned_skills,omitempty"`
	QueuedTurns       []QueuedTurnSummary  `json:"queued_turns,omitempty"`
	PendingApprovals  int                  `json:"pending_approvals"`
	PendingSecrets    int                  `json:"pending_secrets"`
	PendingGates      int                  `json:"pending_gates"`
	TurnCount         int                  `json:"turn_count"`
	Usage             *UsageSummary        `json:"usage,omitempty"`
	BaroReportSummary *BaroIncidentSummary `json:"baro_report_summary,omitempty"`
	SourceSessionID   string               `json:"source_session_id,omitempty"`
	HeadEntryID       string               `json:"head_entry_id,omitempty"`
	CreatedAt         time.Time            `json:"created_at"`
	UpdatedAt         time.Time            `json:"updated_at"`
}

// SessionReviewComment persists an inline diff review comment attached to a specific scope and hunk/line range.
type SessionReviewComment struct {
	ID                string    `json:"id"`
	SessionID         string    `json:"session_id"`
	DiffScope         DiffScope `json:"diff_scope"`
	FilePath          string    `json:"file_path"`
	LineStart         int       `json:"line_start"`
	LineEnd           int       `json:"line_end"`
	HunkHeader        string    `json:"hunk_header,omitempty"`
	Body              string    `json:"body"`
	ConsumedByEntryID string    `json:"consumed_by_entry_id,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

// Validate checks structural invariants for SessionReviewComment.
func (c SessionReviewComment) Validate() error {
	if !isValidEntityID(c.ID) {
		return errors.New("invalid review comment id")
	}
	if !isValidEntityID(c.SessionID) {
		return errors.New("invalid review comment session_id")
	}
	if !c.DiffScope.Valid() {
		return errors.New("invalid review comment diff_scope")
	}
	if _, err := NewSafeRelPath(c.FilePath); err != nil {
		return errors.New("invalid review comment file_path")
	}
	if c.LineStart < 1 || c.LineEnd < c.LineStart {
		return errors.New("invalid review comment line range")
	}
	if len(c.HunkHeader) > 256 || hasASCIIControlChars(c.HunkHeader) {
		return errors.New("invalid review comment hunk_header")
	}
	if strings.TrimSpace(c.Body) == "" || len(c.Body) > 8192 || strings.ContainsRune(c.Body, '\x00') {
		return errors.New("review comment body must be non-empty and <=8192 bytes without NUL")
	}
	if c.ConsumedByEntryID != "" && !isValidEntityID(c.ConsumedByEntryID) {
		return errors.New("invalid review comment consumed_by_entry_id")
	}
	if c.CreatedAt.IsZero() {
		return errors.New("review comment created_at must not be zero")
	}
	return nil
}

// ToolPermissionDecision tracks interactive per-tool approval state.
type ToolPermissionDecision string

const (
	ToolPermissionPending  ToolPermissionDecision = "pending"
	ToolPermissionApproved ToolPermissionDecision = "approved"
	ToolPermissionRejected ToolPermissionDecision = "rejected"
)

// Valid reports whether d is a recognized ToolPermissionDecision.
func (d ToolPermissionDecision) Valid() bool {
	switch d {
	case ToolPermissionPending, ToolPermissionApproved, ToolPermissionRejected:
		return true
	default:
		return false
	}
}

// ToolPermissionRequest represents an interactive per-tool approval card in a session stream.
type ToolPermissionRequest struct {
	ID                string                 `json:"id"`
	SessionID         string                 `json:"session_id"`
	ToolName          string                 `json:"tool_name"`
	Summary           string                 `json:"summary"`
	ArgumentsRedacted string                 `json:"arguments_redacted,omitempty"`
	Decision          ToolPermissionDecision `json:"decision"`
	DecidedBy         string                 `json:"decided_by,omitempty"`
	DecidedAt         *time.Time             `json:"decided_at,omitempty"`
	CreatedAt         time.Time              `json:"created_at"`
}

// Validate checks structural invariants for ToolPermissionRequest.
func (p ToolPermissionRequest) Validate() error {
	if !isValidEntityID(p.ID) {
		return errors.New("invalid tool permission id")
	}
	if !isValidEntityID(p.SessionID) {
		return errors.New("invalid tool permission session_id")
	}
	if strings.TrimSpace(p.ToolName) == "" || len(p.ToolName) > 128 || hasASCIIControlChars(p.ToolName) {
		return errors.New("invalid tool permission tool_name")
	}
	if strings.TrimSpace(p.Summary) == "" || len(p.Summary) > 1024 || hasASCIIControlChars(p.Summary) {
		return errors.New("invalid tool permission summary")
	}
	if len(p.ArgumentsRedacted) > 8192 || strings.ContainsRune(p.ArgumentsRedacted, '\x00') {
		return errors.New("invalid tool permission arguments_redacted")
	}
	if !p.Decision.Valid() {
		return errors.New("invalid tool permission decision")
	}
	if len(p.DecidedBy) > 128 || hasASCIIControlChars(p.DecidedBy) {
		return errors.New("invalid tool permission decided_by")
	}
	if p.CreatedAt.IsZero() {
		return errors.New("tool permission created_at must not be zero")
	}
	return nil
}

// SecretPromptStatus tracks lifecycle state of a host-bound request_secret card.
type SecretPromptStatus string

const (
	SecretPromptPending   SecretPromptStatus = "pending"
	SecretPromptProvided  SecretPromptStatus = "provided"
	SecretPromptCancelled SecretPromptStatus = "cancelled"
)

// Valid reports whether s is a recognized SecretPromptStatus.
func (s SecretPromptStatus) Valid() bool {
	switch s {
	case SecretPromptPending, SecretPromptProvided, SecretPromptCancelled:
		return true
	default:
		return false
	}
}

// SecretPromptRequest tracks metadata for a private host-bound secret prompt.
// By construction it NEVER carries a secret value field.
type SecretPromptRequest struct {
	ID         string             `json:"id"`
	SessionID  string             `json:"session_id"`
	KeyName    string             `json:"key_name"`
	Purpose    string             `json:"purpose"`
	Status     SecretPromptStatus `json:"status"`
	CreatedAt  time.Time          `json:"created_at"`
	ResolvedAt *time.Time         `json:"resolved_at,omitempty"`
}

// Validate checks structural invariants for SecretPromptRequest.
func (s SecretPromptRequest) Validate() error {
	if !isValidEntityID(s.ID) {
		return errors.New("invalid secret prompt id")
	}
	if !isValidEntityID(s.SessionID) {
		return errors.New("invalid secret prompt session_id")
	}
	if strings.TrimSpace(s.KeyName) == "" || len(s.KeyName) > 128 || hasASCIIControlChars(s.KeyName) {
		return errors.New("invalid secret prompt key_name")
	}
	if strings.TrimSpace(s.Purpose) == "" || len(s.Purpose) > 1024 || hasASCIIControlChars(s.Purpose) {
		return errors.New("invalid secret prompt purpose")
	}
	if !s.Status.Valid() {
		return errors.New("invalid secret prompt status")
	}
	if s.CreatedAt.IsZero() {
		return errors.New("secret prompt created_at must not be zero")
	}
	return nil
}

// PushSubscriptionRecord persists a zero-knowledge HTTPS Web Push subscription.
type PushSubscriptionRecord struct {
	ID           string    `json:"id"`
	EndpointHash string    `json:"endpoint_hash"`
	Endpoint     string    `json:"endpoint"`
	P256DH       string    `json:"p256dh"`
	Auth         string    `json:"auth"`
	CreatedAt    time.Time `json:"created_at"`
}

// Validate enforces HTTPS-only push endpoints without userinfo and valid key material.
func (p PushSubscriptionRecord) Validate() error {
	if !isValidEntityID(p.ID) {
		return errors.New("invalid push subscription id")
	}
	if !IsHexSHA256(p.EndpointHash) {
		return errors.New("invalid push subscription endpoint_hash")
	}
	if strings.TrimSpace(p.Endpoint) == "" || len(p.Endpoint) > 2048 || hasASCIIControlChars(p.Endpoint) {
		return errors.New("invalid push subscription endpoint")
	}
	u, err := url.Parse(p.Endpoint)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil {
		return errors.New("push subscription endpoint must be a valid https url without userinfo")
	}
	if strings.TrimSpace(p.P256DH) == "" || len(p.P256DH) > 512 || hasASCIIControlChars(p.P256DH) {
		return errors.New("invalid push subscription p256dh key")
	}
	if strings.TrimSpace(p.Auth) == "" || len(p.Auth) > 256 || hasASCIIControlChars(p.Auth) {
		return errors.New("invalid push subscription auth key")
	}
	if p.CreatedAt.IsZero() {
		return errors.New("push subscription created_at must not be zero")
	}
	return nil
}

// ReviewGuideItem summarizes one logical file change for human review ordering.
type ReviewGuideItem struct {
	FilePath string `json:"file_path"`
	Added    int    `json:"added"`
	Removed  int    `json:"removed"`
	Hunks    int    `json:"hunks"`
	Category string `json:"category"`
	Priority int    `json:"priority,omitempty"`
	Muted    bool   `json:"muted,omitempty"`
}

type patchFileSection struct {
	path    string
	content string
}

func unquoteDiffPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		if unq, err := strconv.Unquote(trimmed); err == nil {
			trimmed = unq
		}
	}
	return trimmed
}

func stripABPrefix(p string) string {
	p = unquoteDiffPath(p)
	if strings.HasPrefix(p, "a/") || strings.HasPrefix(p, "b/") {
		return p[2:]
	}
	return p
}

// parseHunkCounts parses a unified diff hunk header ("@@ -a[,b] +c[,d] @@")
// and returns the expected old and new line counts in the hunk body.
func parseHunkCounts(line string) (oldCount, newCount int, ok bool) {
	if !strings.HasPrefix(line, "@@ -") {
		return 0, 0, false
	}
	end := strings.Index(line[4:], " @@")
	if end < 0 {
		return 0, 0, false
	}
	header := line[4 : 4+end]
	parts := strings.SplitN(header, " +", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	parseCount := func(spec string) (int, bool) {
		if idx := strings.IndexByte(spec, ','); idx >= 0 {
			n, err := strconv.Atoi(spec[idx+1:])
			if err != nil || n < 0 {
				return 0, false
			}
			return n, true
		}
		if _, err := strconv.Atoi(spec); err != nil {
			return 0, false
		}
		return 1, true
	}
	oc, ok1 := parseCount(parts[0])
	nc, ok2 := parseCount(parts[1])
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	return oc, nc, true
}

func splitUnifiedPatchByFile(raw string) []patchFileSection {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	lines := strings.Split(raw, "\n")
	var sections []patchFileSection
	var curPath string
	var curLines []string
	var inHunk bool
	var remOld, remNew int

	flush := func() {
		if len(curLines) == 0 {
			return
		}
		sections = append(sections, patchFileSection{
			path:    curPath,
			content: strings.Join(curLines, "\n"),
		})
		curLines = nil
		curPath = ""
		inHunk = false
		remOld = 0
		remNew = 0
	}

	for _, line := range lines {
		if inHunk {
			consumed := false
			switch {
			case line == `\ No newline at end of file`:
				consumed = true
			case strings.HasPrefix(line, "+") && remNew > 0:
				remNew--
				consumed = true
			case strings.HasPrefix(line, "-") && remOld > 0:
				remOld--
				consumed = true
			case (strings.HasPrefix(line, " ") || line == "") && remOld > 0 && remNew > 0:
				remOld--
				remNew--
				consumed = true
			}
			if consumed {
				if remOld <= 0 && remNew <= 0 {
					inHunk = false
				}
				curLines = append(curLines, line)
				continue
			}
			inHunk = false
			remOld = 0
			remNew = 0
		}

		if oc, nc, ok := parseHunkCounts(line); ok {
			inHunk = oc > 0 || nc > 0
			remOld = oc
			remNew = nc
			curLines = append(curLines, line)
			continue
		}

		switch {
		case strings.HasPrefix(line, "diff --git "):
			flush()
			curPath = extractGitDiffPath(line)
		case strings.HasPrefix(line, "rename to "):
			if p := unquoteDiffPath(strings.TrimPrefix(line, "rename to ")); p != "" {
				curPath = p
			}
		case strings.HasPrefix(line, "+++ "):
			rawP := unquoteDiffPath(strings.TrimPrefix(line, "+++ "))
			if rawP != "" && rawP != "/dev/null" {
				curPath = stripABPrefix(rawP)
			}
		case curPath == "" && strings.HasPrefix(line, "--- "):
			rawP := unquoteDiffPath(strings.TrimPrefix(line, "--- "))
			if rawP != "" && rawP != "/dev/null" {
				curPath = stripABPrefix(rawP)
			}
		}
		curLines = append(curLines, line)
	}
	flush()
	return sections
}

func extractGitDiffPath(header string) string {
	rest := strings.TrimSpace(strings.TrimPrefix(header, "diff --git "))
	// Handle standard "a/<path> b/<path>" including spaces inside <path>.
	if idx := strings.LastIndex(rest, " b/"); idx >= 0 {
		p := stripABPrefix(rest[idx+1:])
		if p != "" && p != "/dev/null" {
			return p
		}
	}
	if idx := strings.LastIndex(rest, ` "b/`); idx >= 0 {
		p := stripABPrefix(rest[idx+1:])
		if p != "" && p != "/dev/null" {
			return p
		}
	}
	fields := strings.Fields(header)
	if len(fields) >= 4 {
		p := stripABPrefix(fields[3])
		if p != "/dev/null" && p != "" {
			return p
		}
		return stripABPrefix(fields[2])
	}
	return ""
}

// FilterTurnOnlyPatch removes pull/rebase base-drift file sections strictly using
// host-derived baseDriftPaths or exact equality with baselinePatch from a prior checkpoint.
// Patch body content is never inspected for sentinel markers so untrusted diffs cannot hide themselves.
func FilterTurnOnlyPatch(fullPatch, baselinePatch string, baseDriftPaths map[string]bool) (filteredPatch string, excludedPaths []string) {
	return FilterTurnOnlyPatchWithConflicts(fullPatch, baselinePatch, baseDriftPaths, nil)
}

// FilterTurnOnlyPatchWithConflicts applies --diff-merges=remerge turn-only filtering semantics:
// clean upstream pull/merge/rebase base-drift paths are excluded while any path with authored
// edits or merge-conflict resolutions in conflictResolvedPaths is always retained.
func FilterTurnOnlyPatchWithConflicts(
	fullPatch, baselinePatch string,
	baseDriftPaths map[string]bool,
	conflictResolvedPaths map[string]bool,
) (filteredPatch string, excludedPaths []string) {
	sections := splitUnifiedPatchByFile(fullPatch)
	if len(sections) == 0 {
		return "", nil
	}
	baselineByPath := make(map[string]string)
	for _, sec := range splitUnifiedPatchByFile(baselinePatch) {
		if sec.path != "" {
			baselineByPath[sec.path] = strings.TrimSpace(sec.content)
		}
	}

	var kept []string
	seenExcluded := make(map[string]bool)
	for _, sec := range sections {
		isConflictResolution := sec.path != "" && conflictResolvedPaths[sec.path]
		isDrift := false
		if !isConflictResolution {
			switch {
			case sec.path != "" && baseDriftPaths[sec.path]:
				isDrift = true
			case sec.path != "" && baselineByPath[sec.path] != "" && baselineByPath[sec.path] == strings.TrimSpace(sec.content):
				isDrift = true
			}
		}
		if isDrift {
			if sec.path != "" && !seenExcluded[sec.path] {
				seenExcluded[sec.path] = true
				excludedPaths = append(excludedPaths, sec.path)
			}
			continue
		}
		kept = append(kept, sec.content)
	}
	if len(kept) == 0 {
		return "", excludedPaths
	}
	out := strings.Join(kept, "\n")
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	return out, excludedPaths
}

// BuildReviewGuide produces a lightweight logical change guide ordered by risk/category.
func BuildReviewGuide(patch string) []ReviewGuideItem {
	sections := splitUnifiedPatchByFile(patch)
	if len(sections) == 0 {
		return nil
	}
	items := make([]ReviewGuideItem, 0, len(sections))
	for _, sec := range sections {
		if sec.path == "" {
			continue
		}
		var added, removed, hunks int
		var inHunk bool
		var remOld, remNew int
		for _, line := range strings.Split(sec.content, "\n") {
			if inHunk {
				switch {
				case line == `\ No newline at end of file`:
					continue
				case strings.HasPrefix(line, "+") && remNew > 0:
					added++
					remNew--
					if remOld <= 0 && remNew <= 0 {
						inHunk = false
					}
					continue
				case strings.HasPrefix(line, "-") && remOld > 0:
					removed++
					remOld--
					if remOld <= 0 && remNew <= 0 {
						inHunk = false
					}
					continue
				case (strings.HasPrefix(line, " ") || line == "") && remOld > 0 && remNew > 0:
					remOld--
					remNew--
					if remOld <= 0 && remNew <= 0 {
						inHunk = false
					}
					continue
				default:
					inHunk = false
					remOld = 0
					remNew = 0
				}
			}
			if oc, nc, ok := parseHunkCounts(line); ok {
				hunks++
				inHunk = oc > 0 || nc > 0
				remOld = oc
				remNew = nc
			}
		}
		category := classifyReviewFileCategory(sec.path)
		priority, muted := reviewCategoryOrder(category)
		items = append(items, ReviewGuideItem{
			FilePath: sec.path,
			Added:    added,
			Removed:  removed,
			Hunks:    hunks,
			Category: category,
			Priority: priority,
			Muted:    muted,
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Priority != items[j].Priority {
			return items[i].Priority < items[j].Priority
		}
		return items[i].FilePath < items[j].FilePath
	})
	return items
}

func reviewCategoryOrder(category string) (priority int, muted bool) {
	switch category {
	case "security":
		return 1, false
	case "core":
		return 2, false
	case "ui":
		return 3, false
	case "tests":
		return 4, true
	case "docs":
		return 5, true
	case "generated":
		return 6, true
	default:
		return 3, false
	}
}

func classifyReviewFileCategory(filePath string) string {
	low := strings.ToLower(filePath)
	switch {
	case strings.HasSuffix(low, ".lock") || strings.HasSuffix(low, "lock.yaml") || strings.HasSuffix(low, "go.sum") || strings.Contains(low, "/dist/"):
		return "generated"
	case strings.Contains(low, "security") || strings.Contains(low, "auth") || strings.Contains(low, "smt2"):
		return "security"
	case strings.HasSuffix(low, "_test.go") || strings.Contains(low, ".test.") || strings.Contains(low, ".spec."):
		return "tests"
	case strings.HasSuffix(low, ".md") || strings.HasSuffix(low, ".txt"):
		return "docs"
	case strings.HasSuffix(low, ".css") || strings.HasSuffix(low, ".tsx") || strings.HasSuffix(low, ".html"):
		return "ui"
	default:
		return "core"
	}
}

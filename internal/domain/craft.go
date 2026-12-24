package domain

import (
	"errors"
	"strings"
	"time"
)

// CraftSessionID is a refinement type wrapping a validated Craft session identifier.
type CraftSessionID struct {
	value string
}

// NewCraftSessionID validates raw as a safe Craft session identifier.
func NewCraftSessionID(raw string) (CraftSessionID, error) {
	if !isValidEntityID(raw) {
		return CraftSessionID{}, errors.New("invalid craft session id")
	}
	return CraftSessionID{value: raw}, nil
}

// String returns the validated Craft session identifier string.
func (id CraftSessionID) String() string {
	return id.value
}

// CraftEntryID is a refinement type wrapping a validated Craft entry identifier.
type CraftEntryID struct {
	value string
}

// NewCraftEntryID validates raw as a safe Craft entry identifier.
func NewCraftEntryID(raw string) (CraftEntryID, error) {
	if !isValidEntityID(raw) {
		return CraftEntryID{}, errors.New("invalid craft entry id")
	}
	return CraftEntryID{value: raw}, nil
}

// String returns the validated Craft entry identifier string.
func (id CraftEntryID) String() string {
	return id.value
}

// CraftCheckpointID is a refinement type wrapping a validated Craft checkpoint identifier.
type CraftCheckpointID struct {
	value string
}

// NewCraftCheckpointID validates raw as a safe Craft checkpoint identifier.
func NewCraftCheckpointID(raw string) (CraftCheckpointID, error) {
	if !isValidEntityID(raw) {
		return CraftCheckpointID{}, errors.New("invalid craft checkpoint id")
	}
	return CraftCheckpointID{value: raw}, nil
}

// String returns the validated Craft checkpoint identifier string.
func (id CraftCheckpointID) String() string {
	return id.value
}

// CraftTrustMode differentiates Mode A (Native Local) from Mode B (Vault Sandbox).
type CraftTrustMode string

const (
	// CraftTrustModeNativeLocal runs official CLIs with the user's local login (never
	// touching or proxying consumer OAuth tokens) plus isolated worktrees and offline verify.
	CraftTrustModeNativeLocal CraftTrustMode = "native_local"
	// CraftTrustModeVaultSandbox runs inside a zero-egress container sandbox with host UDS
	// proxy credential injection strictly for commercial APIs / gateways.
	CraftTrustModeVaultSandbox CraftTrustMode = "vault_sandbox"
)

// ParseCraftTrustMode parses CLI or stored trust mode names ("native-local", "native_local",
// "vault-sandbox", "vault_sandbox").
func ParseCraftTrustMode(raw string) (CraftTrustMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "native-local", "native_local":
		return CraftTrustModeNativeLocal, nil
	case "vault-sandbox", "vault_sandbox":
		return CraftTrustModeVaultSandbox, nil
	default:
		return "", errors.New("invalid craft trust mode")
	}
}

// Valid reports whether m is a recognized Craft trust mode.
func (m CraftTrustMode) Valid() bool {
	switch m {
	case CraftTrustModeNativeLocal, CraftTrustModeVaultSandbox:
		return true
	default:
		return false
	}
}

// HeaderLabel returns the explicit operator-facing trust mode banner label.
func (m CraftTrustMode) HeaderLabel() string {
	switch m {
	case CraftTrustModeNativeLocal:
		return "Mode A: Native Local · Offline Verify"
	case CraftTrustModeVaultSandbox:
		return "Mode B: Vault Sandbox · Zero Egress"
	default:
		return "Unknown Craft Mode"
	}
}

// DefaultBillingSource returns the default billing source tag for m.
func (m CraftTrustMode) DefaultBillingSource() string {
	switch m {
	case CraftTrustModeNativeLocal:
		return "local_auth"
	case CraftTrustModeVaultSandbox:
		return "vault_proxy"
	default:
		return ""
	}
}

// CraftSessionStatus tracks the lifecycle state of a persistent Craft session.
type CraftSessionStatus string

const (
	CraftStatusActive    CraftSessionStatus = "active"
	CraftStatusPaused    CraftSessionStatus = "paused"
	CraftStatusStagnant  CraftSessionStatus = "stagnant"
	CraftStatusCompleted CraftSessionStatus = "completed"
	CraftStatusFailed    CraftSessionStatus = "failed"
	CraftStatusBlocked   CraftSessionStatus = "blocked"
	CraftStatusCancelled CraftSessionStatus = "cancelled"
)

// Valid reports whether s is a recognized Craft session status.
func (s CraftSessionStatus) Valid() bool {
	switch s {
	case CraftStatusActive, CraftStatusPaused, CraftStatusStagnant, CraftStatusCompleted, CraftStatusFailed, CraftStatusBlocked, CraftStatusCancelled:
		return true
	default:
		return false
	}
}

// CraftEntryKind classifies append-only nodes inside the Craft session tree.
type CraftEntryKind string

const (
	CraftEntryUser        CraftEntryKind = "user"
	CraftEntryAssistant   CraftEntryKind = "assistant"
	CraftEntryToolCall    CraftEntryKind = "tool_call"
	CraftEntryToolResult  CraftEntryKind = "tool_result"
	CraftEntryVerify      CraftEntryKind = "verify"
	CraftEntryReview      CraftEntryKind = "review"
	CraftEntryHandoff     CraftEntryKind = "handoff"
	CraftEntryContextEdit CraftEntryKind = "context_edit"
	CraftEntryHookBlock   CraftEntryKind = "hook_block"
	CraftEntryCheckpoint  CraftEntryKind = "checkpoint"
)

// Valid reports whether k is a recognized Craft entry kind.
func (k CraftEntryKind) Valid() bool {
	switch k {
	case CraftEntryUser, CraftEntryAssistant, CraftEntryToolCall, CraftEntryToolResult,
		CraftEntryVerify, CraftEntryReview, CraftEntryHandoff, CraftEntryContextEdit,
		CraftEntryHookBlock, CraftEntryCheckpoint:
		return true
	default:
		return false
	}
}

// CraftVerifyStatus records the deterministic verification outcome of a checkpoint.
type CraftVerifyStatus string

const (
	CraftVerifyPending CraftVerifyStatus = "pending"
	CraftVerifyPassed  CraftVerifyStatus = "passed"
	CraftVerifyFailed  CraftVerifyStatus = "failed"
	CraftVerifySkipped CraftVerifyStatus = "skipped"
	CraftVerifyBlocked CraftVerifyStatus = "blocked"
)

// Valid reports whether s is a recognized Craft verification status.
func (s CraftVerifyStatus) Valid() bool {
	switch s {
	case CraftVerifyPending, CraftVerifyPassed, CraftVerifyFailed, CraftVerifySkipped, CraftVerifyBlocked:
		return true
	default:
		return false
	}
}

// CraftHookEvent identifies a deterministic lifecycle hook point.
type CraftHookEvent string

const (
	CraftHookPreToolUse CraftHookEvent = "PreToolUse"
	CraftHookPostVerify CraftHookEvent = "PostVerify"
	CraftHookPrePublish CraftHookEvent = "PrePublish"
)

// Valid reports whether e is a recognized Craft lifecycle hook event.
func (e CraftHookEvent) Valid() bool {
	switch e {
	case CraftHookPreToolUse, CraftHookPostVerify, CraftHookPrePublish:
		return true
	default:
		return false
	}
}

// NativeProfile selects the capability-aware prompt and tool surface for --harness native.
type NativeProfile string

const (
	// NativeProfileAuto picks frontier for frontier models and assisted for mid/lower-tier models.
	NativeProfileAuto NativeProfile = "auto"
	// NativeProfileFrontier exposes minimal 2-tool bash + host-owned context_edit surface.
	NativeProfileFrontier NativeProfile = "frontier"
	// NativeProfileAssisted exposes 4-tool read/write/apply_patch/bash + threshold auto-compaction.
	NativeProfileAssisted NativeProfile = "assisted"
)

// ParseNativeProfile parses and validates a native profile name (empty defaults to auto).
func ParseNativeProfile(raw string) (NativeProfile, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return NativeProfileAuto, nil
	case "frontier":
		return NativeProfileFrontier, nil
	case "assisted":
		return NativeProfileAssisted, nil
	default:
		return "", errors.New("invalid native profile")
	}
}

// Valid reports whether p is a recognized NativeProfile.
func (p NativeProfile) Valid() bool {
	switch p {
	case NativeProfileAuto, NativeProfileFrontier, NativeProfileAssisted:
		return true
	default:
		return false
	}
}

// ValidCraftHarnessName reports whether name is a recognized Craft harness adapter.
func ValidCraftHarnessName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "native", "claude", "codex", "pi", "agy", "opencode", "acp", "exec":
		return true
	default:
		return false
	}
}

// CraftSession persists top-level metadata for a tree-structured multi-turn Craft session.
type CraftSession struct {
	ID              string             `json:"id"`
	RepoRoot        string             `json:"repo_root"`
	BaseCommit      string             `json:"base_commit"`
	Mode            CraftTrustMode     `json:"mode"`
	Harness         string             `json:"harness"`
	Model           string             `json:"model,omitempty"`
	BillingSource   string             `json:"billing_source"`
	Status          CraftSessionStatus `json:"status"`
	HeadEntryID     string             `json:"head_entry_id,omitempty"`
	WorktreePath    string             `json:"worktree_path,omitempty"`
	NativeSessionID string             `json:"native_session_id,omitempty"`
	SourceSessionID string             `json:"source_session_id,omitempty"`
	SourceEntryID   string             `json:"source_entry_id,omitempty"`
	RoutingDecision *RoutingDecision   `json:"routing_decision,omitempty"`
	CreatedAt       time.Time          `json:"created_at"`
	UpdatedAt       time.Time          `json:"updated_at"`
}

// Validate checks structural invariants for a CraftSession value.
func (s CraftSession) Validate() error {
	if _, err := NewCraftSessionID(s.ID); err != nil {
		return err
	}
	if strings.TrimSpace(s.RepoRoot) == "" || hasASCIIControlChars(s.RepoRoot) {
		return errors.New("craft session repo_root must not be empty or contain control characters")
	}
	if strings.TrimSpace(s.BaseCommit) == "" || hasASCIIControlChars(s.BaseCommit) {
		return errors.New("craft session base_commit must not be empty or contain control characters")
	}
	if !s.Mode.Valid() {
		return errors.New("invalid craft session mode")
	}
	if !ValidCraftHarnessName(s.Harness) {
		return errors.New("invalid craft session harness")
	}
	if hasASCIIControlChars(s.Model) || hasASCIIControlChars(s.WorktreePath) || hasASCIIControlChars(s.NativeSessionID) {
		return errors.New("craft session metadata contains control characters")
	}
	if strings.TrimSpace(s.BillingSource) == "" || hasASCIIControlChars(s.BillingSource) {
		return errors.New("craft session billing_source must not be empty or contain control characters")
	}
	if !s.Status.Valid() {
		return errors.New("invalid craft session status")
	}
	if s.HeadEntryID != "" {
		if _, err := NewCraftEntryID(s.HeadEntryID); err != nil {
			return errors.New("invalid craft session head_entry_id")
		}
	}
	if s.SourceSessionID != "" {
		if _, err := NewCraftSessionID(s.SourceSessionID); err != nil {
			return errors.New("invalid craft session source_session_id")
		}
		if s.SourceSessionID == s.ID {
			return errors.New("craft session cannot reference itself as source")
		}
	}
	if s.SourceEntryID != "" {
		if _, err := NewCraftEntryID(s.SourceEntryID); err != nil {
			return errors.New("invalid craft session source_entry_id")
		}
	}
	if s.RoutingDecision != nil {
		if err := s.RoutingDecision.Validate(); err != nil {
			return err
		}
	}
	if s.CreatedAt.IsZero() {
		return errors.New("craft session created_at must not be zero")
	}
	return nil
}

// CraftEntry represents one immutable append-only node in a Craft session tree.
type CraftEntry struct {
	ID                  string         `json:"id"`
	SessionID           string         `json:"session_id"`
	ParentID            string         `json:"parent_id,omitempty"`
	Seq                 int64          `json:"seq"`
	Kind                CraftEntryKind `json:"kind"`
	PayloadJSON         string         `json:"payload_json"`
	ContextEditTargetID string         `json:"context_edit_target_id,omitempty"`
	CreatedAt           time.Time      `json:"created_at"`
}

// Validate checks structural invariants for a CraftEntry value.
func (e CraftEntry) Validate() error {
	if _, err := NewCraftEntryID(e.ID); err != nil {
		return err
	}
	if _, err := NewCraftSessionID(e.SessionID); err != nil {
		return err
	}
	if e.ParentID != "" {
		if _, err := NewCraftEntryID(e.ParentID); err != nil {
			return errors.New("invalid craft entry parent_id")
		}
		if e.ParentID == e.ID {
			return errors.New("craft entry cannot be its own parent")
		}
	}
	if e.Seq < 0 {
		return errors.New("craft entry seq must be non-negative")
	}
	if !e.Kind.Valid() {
		return errors.New("invalid craft entry kind")
	}
	if strings.ContainsRune(e.PayloadJSON, '\x00') {
		return errors.New("craft entry payload_json must not contain NUL bytes")
	}
	if e.Kind == CraftEntryContextEdit {
		if _, err := NewCraftEntryID(e.ContextEditTargetID); err != nil {
			return errors.New("context_edit entry requires valid context_edit_target_id")
		}
		if e.ContextEditTargetID == e.ID {
			return errors.New("context_edit entry cannot target itself")
		}
	} else if e.ContextEditTargetID != "" {
		return errors.New("only context_edit entries may set context_edit_target_id")
	}
	if e.CreatedAt.IsZero() {
		return errors.New("craft entry created_at must not be zero")
	}
	return nil
}

// CraftCheckpoint records an immutable diff, verification, and stagnation snapshot at an entry.
type CraftCheckpoint struct {
	ID           string            `json:"id"`
	SessionID    string            `json:"session_id"`
	EntryID      string            `json:"entry_id"`
	BaseCommit   string            `json:"base_commit"`
	DiffSHA256   string            `json:"diff_sha256"`
	DiffBytes    int               `json:"diff_bytes"`
	Patch        []byte            `json:"-"`
	VerifyStatus CraftVerifyStatus `json:"verify_status"`
	StagnationFP string            `json:"stagnation_fp,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
}

// Validate checks structural invariants for a CraftCheckpoint value.
func (c CraftCheckpoint) Validate() error {
	if _, err := NewCraftCheckpointID(c.ID); err != nil {
		return err
	}
	if _, err := NewCraftSessionID(c.SessionID); err != nil {
		return err
	}
	if _, err := NewCraftEntryID(c.EntryID); err != nil {
		return err
	}
	if strings.TrimSpace(c.BaseCommit) == "" || hasASCIIControlChars(c.BaseCommit) {
		return errors.New("craft checkpoint base_commit must not be empty")
	}
	if strings.TrimSpace(c.DiffSHA256) == "" || hasASCIIControlChars(c.DiffSHA256) {
		return errors.New("craft checkpoint diff_sha256 must not be empty")
	}
	if c.DiffBytes < 0 {
		return errors.New("craft checkpoint diff_bytes must be non-negative")
	}
	if !c.VerifyStatus.Valid() {
		return errors.New("invalid craft checkpoint verify_status")
	}
	if hasASCIIControlChars(c.StagnationFP) {
		return errors.New("craft checkpoint stagnation_fp contains control characters")
	}
	if c.CreatedAt.IsZero() {
		return errors.New("craft checkpoint created_at must not be zero")
	}
	return nil
}

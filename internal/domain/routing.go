package domain

import (
	"errors"
	"math"
	"strings"
	"time"
)

const (
	// DefaultPaceMaxAgeSec is the default freshness limit (5 minutes) for Pace allowance windows.
	DefaultPaceMaxAgeSec = 300
	// DefaultRoutingClaimTTLSec is the default TTL (30 minutes) for active concurrent routing claims.
	DefaultRoutingClaimTTLSec = 1800
	// CraftAllowanceBypassNote records that Craft Mode bypassed chore allowance caps.
	CraftAllowanceBypassNote = "allowance_bypassed_craft_mode"
)

// RoleName is a refinement type wrapping a validated lowercase role identifier (e.g. author, reviewer, planner, chore).
type RoleName struct {
	value string
}

// NewRoleName validates and normalizes raw as a safe lowercase role identifier.
func NewRoleName(raw string) (RoleName, error) {
	if hasASCIIControlChars(raw) {
		return RoleName{}, errors.New("invalid role name")
	}
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if !isValidEntityID(trimmed) {
		return RoleName{}, errors.New("invalid role name")
	}
	return RoleName{value: trimmed}, nil
}

// String returns the validated lowercase role identifier.
func (r RoleName) String() string {
	return r.value
}

// RoutingClaimID is a refinement type wrapping a validated routing claim identifier.
type RoutingClaimID struct {
	value string
}

// NewRoutingClaimID validates raw as a safe routing claim identifier.
func NewRoutingClaimID(raw string) (RoutingClaimID, error) {
	if !isValidEntityID(raw) {
		return RoutingClaimID{}, errors.New("invalid routing claim id")
	}
	return RoutingClaimID{value: raw}, nil
}

// String returns the validated routing claim identifier.
func (id RoutingClaimID) String() string {
	return id.value
}

// ModelFamily identifies the normalized model family used for cross-family review enforcement.
type ModelFamily string

const (
	ModelFamilyClaude  ModelFamily = "claude"
	ModelFamilyOpenAI  ModelFamily = "openai"
	ModelFamilyGemini  ModelFamily = "gemini"
	ModelFamilyGrok    ModelFamily = "grok"
	ModelFamilyLocal   ModelFamily = "local"
	ModelFamilyUnknown ModelFamily = "unknown"
)

// classifyKnownModelFamily maps recognized provider, model, or alias tokens into canonical ModelFamily values.
// Returns ("", false) for unrecognized tokens so InferModelFamily fails closed to ModelFamilyUnknown.
func classifyKnownModelFamily(raw string) (ModelFamily, bool) {
	if hasASCIIControlChars(raw) {
		return "", false
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", false
	}
	switch {
	case s == "claude" || s == "anthropic" ||
		s == "sonnet" || s == "opus" || s == "haiku" ||
		strings.HasPrefix(s, "claude") ||
		strings.HasPrefix(s, "sonnet") ||
		strings.HasPrefix(s, "opus") ||
		strings.HasPrefix(s, "haiku"):
		return ModelFamilyClaude, true
	case s == "openai" || s == "codex" || s == "chatgpt" ||
		strings.HasPrefix(s, "gpt") || strings.HasPrefix(s, "o1") ||
		strings.HasPrefix(s, "o3") || strings.HasPrefix(s, "o4") ||
		strings.HasPrefix(s, "o5") || strings.HasPrefix(s, "codex") ||
		strings.HasPrefix(s, "chatgpt"):
		return ModelFamilyOpenAI, true
	case s == "gemini" || s == "google" || strings.HasPrefix(s, "gemini"):
		return ModelFamilyGemini, true
	case s == "grok" || s == "xai" || strings.HasPrefix(s, "grok"):
		return ModelFamilyGrok, true
	case s == "local" || s == "ollama" || s == "llama" || s == "qwen" || s == "deepseek" ||
		strings.HasPrefix(s, "llama") || strings.HasPrefix(s, "qwen") || strings.HasPrefix(s, "deepseek"):
		return ModelFamilyLocal, true
	default:
		return "", false
	}
}

// ParseModelFamily strictly validates and normalizes raw into a canonical ModelFamily.
// Unlike NormalizeModelFamily, invalid syntax or ASCII control characters return an error
// instead of coercing to ModelFamilyUnknown.
func ParseModelFamily(raw string) (ModelFamily, error) {
	if hasASCIIControlChars(raw) {
		return "", errors.New("invalid model family")
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	if !isValidEntityID(s) {
		return "", errors.New("invalid model family")
	}
	if fam, ok := classifyKnownModelFamily(s); ok {
		return fam, nil
	}
	if s == "unknown" {
		return ModelFamilyUnknown, nil
	}
	return ModelFamily(s), nil
}

// NormalizeModelFamily maps provider/model aliases into canonical lowercase ModelFamily identifiers.
func NormalizeModelFamily(raw string) ModelFamily {
	if strings.TrimSpace(raw) == "" && !hasASCIIControlChars(raw) {
		return ""
	}
	fam, err := ParseModelFamily(raw)
	if err != nil {
		return ModelFamilyUnknown
	}
	return fam
}

// Valid reports whether f is a non-empty canonical lowercase ModelFamily without control chars or padding.
func (f ModelFamily) Valid() bool {
	raw := string(f)
	if hasASCIIControlChars(raw) || raw != strings.ToLower(raw) {
		return false
	}
	return isValidEntityID(raw)
}

// InferModelFamily infers a canonical ModelFamily from harness, provider, and model hints.
// Single-vendor CLI harnesses (claude, codex, agy) always map to their fixed vendor family
// regardless of ignored provider overrides. For multi-vendor harnesses, unrecognized model
// identifiers fall through to provider and fail closed to ModelFamilyUnknown rather than
// inventing synthetic names.
func InferModelFamily(harnessName, provider, model string) ModelFamily {
	hLow := strings.ToLower(strings.TrimSpace(harnessName))
	switch hLow {
	case "claude":
		return ModelFamilyClaude
	case "codex":
		return ModelFamilyOpenAI
	case "agy":
		return ModelFamilyGemini
	}
	if m := strings.TrimSpace(model); m != "" && !hasASCIIControlChars(m) {
		parts := strings.Split(m, "/")
		for i := len(parts) - 1; i >= 0; i-- {
			if fam, ok := classifyKnownModelFamily(parts[i]); ok {
				return fam
			}
		}
	}
	if p := strings.TrimSpace(provider); p != "" {
		if fam, ok := classifyKnownModelFamily(p); ok {
			return fam
		}
	}
	if hLow == "exec" {
		return ModelFamilyLocal
	}
	return ModelFamilyUnknown
}

// PaceAllowanceStatus classifies a provider's read-only Pace allowance reading.
type PaceAllowanceStatus string

const (
	PaceStatusHealthy       PaceAllowanceStatus = "healthy"
	PaceStatusExhausted     PaceAllowanceStatus = "exhausted"
	PaceStatusUnknown       PaceAllowanceStatus = "unknown"
	PaceStatusNotApplicable PaceAllowanceStatus = "not_applicable"
)

// Valid reports whether s is a recognized PaceAllowanceStatus.
func (s PaceAllowanceStatus) Valid() bool {
	switch s {
	case PaceStatusHealthy, PaceStatusExhausted, PaceStatusUnknown, PaceStatusNotApplicable:
		return true
	default:
		return false
	}
}

// Skip reasons recorded in RoutingDecision.Skipped for every passed-over choice.
const (
	SkipReasonHarnessUnavailable = "harness_unavailable"
	SkipReasonSameModelFamily    = "same_model_family"
	SkipReasonPaceExhausted      = "pace_exhausted"
	SkipReasonPaceHeadroomLow    = "pace_headroom_low"
	SkipReasonAllowanceClaimed   = "allowance_claimed"
	SkipReasonTrustModeMismatch  = "trust_mode_mismatch"
)

// RoleChoice defines one ordered candidate inside a RoleConfig.
// It carries strictly declarative routing metadata and never holds credentials,
// OAuth tokens, or multi-account rotation parameters.
type RoleChoice struct {
	ID                  string         `json:"id" yaml:"id"`
	Harness             string         `json:"harness" yaml:"harness"`
	Model               string         `json:"model,omitempty" yaml:"model,omitempty"`
	ModelFamily         ModelFamily    `json:"model_family,omitempty" yaml:"model_family,omitempty"`
	Provider            string         `json:"provider,omitempty" yaml:"provider,omitempty"`
	PaceProviderID      string         `json:"pace_provider_id,omitempty" yaml:"pace_provider_id,omitempty"`
	TrustMode           CraftTrustMode `json:"trust_mode,omitempty" yaml:"trust_mode,omitempty"`
	BillingSource       string         `json:"billing_source,omitempty" yaml:"billing_source,omitempty"`
	MaxConcurrentClaims int            `json:"max_concurrent_claims,omitempty" yaml:"max_concurrent_claims,omitempty"`
}

// EffectiveModelFamily returns the normalized explicit ModelFamily or infers one from model/provider/harness.
func (c RoleChoice) EffectiveModelFamily() ModelFamily {
	if strings.TrimSpace(string(c.ModelFamily)) != "" {
		return NormalizeModelFamily(string(c.ModelFamily))
	}
	return InferModelFamily(c.Harness, c.Provider, c.Model)
}

// CompatibleWithTrustMode reports whether c obeys Dual-Mode trust and billing alignment for reqMode.
func (c RoleChoice) CompatibleWithTrustMode(reqMode CraftTrustMode) bool {
	if reqMode == "" {
		return true
	}
	if c.TrustMode != "" && c.TrustMode != reqMode {
		return false
	}
	billing := strings.ToLower(strings.TrimSpace(c.BillingSource))
	if reqMode == CraftTrustModeNativeLocal && billing == "vault_proxy" {
		return false
	}
	if reqMode == CraftTrustModeVaultSandbox && billing == "local_auth" {
		return false
	}
	return true
}

// Validate checks structural and Dual-Mode trust invariants for a RoleChoice.
func (c RoleChoice) Validate() error {
	if !isValidEntityID(c.ID) {
		return errors.New("invalid role choice id")
	}
	if hasASCIIControlChars(c.Harness) || strings.TrimSpace(c.Harness) != c.Harness || !ValidCraftHarnessName(c.Harness) {
		return errors.New("invalid role choice harness")
	}
	if hasASCIIControlChars(c.Model) || hasASCIIControlChars(c.Provider) ||
		hasASCIIControlChars(c.PaceProviderID) || hasASCIIControlChars(c.BillingSource) ||
		hasASCIIControlChars(string(c.ModelFamily)) {
		return errors.New("role choice fields must not contain control characters")
	}
	if strings.TrimSpace(string(c.ModelFamily)) != "" {
		if _, err := ParseModelFamily(string(c.ModelFamily)); err != nil {
			return errors.New("invalid role choice model_family")
		}
	}
	if c.PaceProviderID != "" && !isValidEntityID(c.PaceProviderID) {
		return errors.New("invalid role choice pace_provider_id")
	}
	if c.TrustMode != "" && !c.TrustMode.Valid() {
		return errors.New("invalid role choice trust_mode")
	}
	billing := strings.ToLower(strings.TrimSpace(c.BillingSource))
	switch billing {
	case "", "local_auth", "vault_proxy":
	default:
		return errors.New("invalid role choice billing_source")
	}
	if c.TrustMode == CraftTrustModeNativeLocal && billing == "vault_proxy" {
		return errors.New("native_local choice cannot use vault_proxy billing")
	}
	if c.TrustMode == CraftTrustModeVaultSandbox && billing == "local_auth" {
		return errors.New("vault_sandbox choice cannot use local consumer subscription auth")
	}
	if c.MaxConcurrentClaims < 0 {
		return errors.New("role choice max_concurrent_claims must be non-negative")
	}
	return nil
}

// RoleConfig holds ordered candidate choices and selection constraints for one role.
type RoleConfig struct {
	Choices                []RoleChoice `json:"choices" yaml:"choices"`
	RequireDifferentFamily bool         `json:"require_different_family,omitempty" yaml:"require_different_family,omitempty"`
	MinHeadroom            float64      `json:"min_headroom,omitempty" yaml:"min_headroom,omitempty"`
}

// Validate checks structural invariants for a RoleConfig.
func (rc RoleConfig) Validate() error {
	if len(rc.Choices) == 0 {
		return errors.New("role config must define at least one choice")
	}
	if math.IsNaN(rc.MinHeadroom) || math.IsInf(rc.MinHeadroom, 0) || rc.MinHeadroom < 0 || rc.MinHeadroom > 1 {
		return errors.New("role config min_headroom must be finite and between 0 and 1")
	}
	seen := make(map[string]bool, len(rc.Choices))
	for _, ch := range rc.Choices {
		if err := ch.Validate(); err != nil {
			return err
		}
		if seen[ch.ID] {
			return errors.New("duplicate choice id within role")
		}
		seen[ch.ID] = true
	}
	return nil
}

// RoleRoutingPolicy defines declarative ordered role tables and read-only allowance windows.
type RoleRoutingPolicy struct {
	Roles         map[string]RoleConfig `json:"roles,omitempty" yaml:"roles,omitempty"`
	PaceMaxAgeSec int                   `json:"pace_max_age_sec,omitempty" yaml:"pace_max_age_sec,omitempty"`
	ClaimTTLSec   int                   `json:"claim_ttl_sec,omitempty" yaml:"claim_ttl_sec,omitempty"`
}

// IsEmpty reports whether p defines no roles or explicit tuning parameters.
func (p RoleRoutingPolicy) IsEmpty() bool {
	return len(p.Roles) == 0 && p.PaceMaxAgeSec == 0 && p.ClaimTTLSec == 0
}

// EffectivePaceMaxAge returns the configured freshness threshold or DefaultPaceMaxAgeSec.
func (p RoleRoutingPolicy) EffectivePaceMaxAge() time.Duration {
	if p.PaceMaxAgeSec > 0 {
		return time.Duration(p.PaceMaxAgeSec) * time.Second
	}
	return DefaultPaceMaxAgeSec * time.Second
}

// EffectiveClaimTTL returns the configured claim TTL or DefaultRoutingClaimTTLSec.
func (p RoleRoutingPolicy) EffectiveClaimTTL() time.Duration {
	if p.ClaimTTLSec > 0 {
		return time.Duration(p.ClaimTTLSec) * time.Second
	}
	return DefaultRoutingClaimTTLSec * time.Second
}

// Validate checks structural invariants across all roles in p.
func (p RoleRoutingPolicy) Validate() error {
	if p.PaceMaxAgeSec < 0 {
		return errors.New("routing pace_max_age_sec must be non-negative")
	}
	if p.ClaimTTLSec < 0 {
		return errors.New("routing claim_ttl_sec must be non-negative")
	}
	for rawName, rc := range p.Roles {
		rn, err := NewRoleName(rawName)
		if err != nil || rn.String() != rawName {
			return errors.New("invalid routing role name")
		}
		if err := rc.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// Clone returns a deep copy of p.
func (p RoleRoutingPolicy) Clone() RoleRoutingPolicy {
	out := RoleRoutingPolicy{
		PaceMaxAgeSec: p.PaceMaxAgeSec,
		ClaimTTLSec:   p.ClaimTTLSec,
	}
	if len(p.Roles) > 0 {
		out.Roles = make(map[string]RoleConfig, len(p.Roles))
		for k, rc := range p.Roles {
			choices := make([]RoleChoice, len(rc.Choices))
			copy(choices, rc.Choices)
			out.Roles[k] = RoleConfig{
				Choices:                choices,
				RequireDifferentFamily: rc.RequireDifferentFamily,
				MinHeadroom:            rc.MinHeadroom,
			}
		}
	}
	return out
}

// DefaultRoleRoutingPolicy returns safe built-in role routing defaults for author, reviewer, planner, and chore.
func DefaultRoleRoutingPolicy() RoleRoutingPolicy {
	return RoleRoutingPolicy{
		PaceMaxAgeSec: DefaultPaceMaxAgeSec,
		ClaimTTLSec:   DefaultRoutingClaimTTLSec,
		Roles: map[string]RoleConfig{
			"author": {
				Choices: []RoleChoice{
					{
						ID:             "author-claude-native",
						Harness:        "claude",
						ModelFamily:    ModelFamilyClaude,
						PaceProviderID: "claude_pro",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:             "author-codex-native",
						Harness:        "codex",
						ModelFamily:    ModelFamilyOpenAI,
						PaceProviderID: "chat_gpt_plus",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:             "author-agy-native",
						Harness:        "agy",
						ModelFamily:    ModelFamilyGemini,
						PaceProviderID: "google_ultra",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:            "author-opencode-native",
						Harness:       "opencode",
						ModelFamily:   ModelFamilyLocal,
						TrustMode:     CraftTrustModeNativeLocal,
						BillingSource: "local_auth",
					},
					{
						ID:            "author-pi-native",
						Harness:       "pi",
						ModelFamily:   ModelFamilyLocal,
						TrustMode:     CraftTrustModeNativeLocal,
						BillingSource: "local_auth",
					},
					{
						ID:            "author-native-anthropic",
						Harness:       "native",
						Provider:      "anthropic",
						ModelFamily:   ModelFamilyClaude,
						TrustMode:     CraftTrustModeVaultSandbox,
						BillingSource: "vault_proxy",
					},
					{
						ID:            "author-native-openai",
						Harness:       "native",
						Provider:      "openai",
						ModelFamily:   ModelFamilyOpenAI,
						TrustMode:     CraftTrustModeVaultSandbox,
						BillingSource: "vault_proxy",
					},
					{
						ID:            "author-exec-sandbox",
						Harness:       "exec",
						ModelFamily:   ModelFamilyLocal,
						TrustMode:     CraftTrustModeVaultSandbox,
						BillingSource: "vault_proxy",
					},
				},
			},
			"reviewer": {
				RequireDifferentFamily: true,
				Choices: []RoleChoice{
					{
						ID:             "reviewer-codex-native",
						Harness:        "codex",
						ModelFamily:    ModelFamilyOpenAI,
						PaceProviderID: "chat_gpt_plus",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:             "reviewer-claude-native",
						Harness:        "claude",
						ModelFamily:    ModelFamilyClaude,
						PaceProviderID: "claude_pro",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:             "reviewer-agy-native",
						Harness:        "agy",
						ModelFamily:    ModelFamilyGemini,
						PaceProviderID: "google_ultra",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:             "reviewer-acp-gemini",
						Harness:        "acp",
						ModelFamily:    ModelFamilyGemini,
						PaceProviderID: "google_ultra",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:            "reviewer-native-openai",
						Harness:       "native",
						Provider:      "openai",
						ModelFamily:   ModelFamilyOpenAI,
						TrustMode:     CraftTrustModeVaultSandbox,
						BillingSource: "vault_proxy",
					},
					{
						ID:            "reviewer-native-anthropic",
						Harness:       "native",
						Provider:      "anthropic",
						ModelFamily:   ModelFamilyClaude,
						TrustMode:     CraftTrustModeVaultSandbox,
						BillingSource: "vault_proxy",
					},
					{
						ID:            "reviewer-exec-sandbox",
						Harness:       "exec",
						ModelFamily:   ModelFamilyLocal,
						TrustMode:     CraftTrustModeVaultSandbox,
						BillingSource: "vault_proxy",
					},
				},
			},
			"planner": {
				Choices: []RoleChoice{
					{
						ID:             "planner-claude-native",
						Harness:        "claude",
						ModelFamily:    ModelFamilyClaude,
						PaceProviderID: "claude_pro",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:             "planner-codex-native",
						Harness:        "codex",
						ModelFamily:    ModelFamilyOpenAI,
						PaceProviderID: "chat_gpt_plus",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:             "planner-agy-native",
						Harness:        "agy",
						ModelFamily:    ModelFamilyGemini,
						PaceProviderID: "google_ultra",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:            "planner-native-anthropic",
						Harness:       "native",
						Provider:      "anthropic",
						ModelFamily:   ModelFamilyClaude,
						TrustMode:     CraftTrustModeVaultSandbox,
						BillingSource: "vault_proxy",
					},
					{
						ID:            "planner-exec-sandbox",
						Harness:       "exec",
						ModelFamily:   ModelFamilyLocal,
						TrustMode:     CraftTrustModeVaultSandbox,
						BillingSource: "vault_proxy",
					},
				},
			},
			"chore": {
				MinHeadroom: 0.10,
				Choices: []RoleChoice{
					{
						ID:             "chore-codex-native",
						Harness:        "codex",
						ModelFamily:    ModelFamilyOpenAI,
						PaceProviderID: "chat_gpt_plus",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:             "chore-claude-native",
						Harness:        "claude",
						ModelFamily:    ModelFamilyClaude,
						PaceProviderID: "claude_pro",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:             "chore-agy-native",
						Harness:        "agy",
						ModelFamily:    ModelFamilyGemini,
						PaceProviderID: "google_ultra",
						TrustMode:      CraftTrustModeNativeLocal,
						BillingSource:  "local_auth",
					},
					{
						ID:            "chore-native-openai",
						Harness:       "native",
						Provider:      "openai",
						ModelFamily:   ModelFamilyOpenAI,
						TrustMode:     CraftTrustModeVaultSandbox,
						BillingSource: "vault_proxy",
					},
					{
						ID:            "chore-exec-sandbox",
						Harness:       "exec",
						ModelFamily:   ModelFamilyLocal,
						TrustMode:     CraftTrustModeVaultSandbox,
						BillingSource: "vault_proxy",
					},
				},
			},
		},
	}
}

// SkippedChoice records one candidate passed over during ordered role selection.
type SkippedChoice struct {
	ChoiceID       string      `json:"choice_id"`
	Harness        string      `json:"harness"`
	Model          string      `json:"model,omitempty"`
	ModelFamily    ModelFamily `json:"model_family,omitempty"`
	PaceProviderID string      `json:"pace_provider_id,omitempty"`
	Reason         string      `json:"reason"`
}

// RoutingDecision captures the complete auditable selection outcome for a run or Craft session.
type RoutingDecision struct {
	Role           string              `json:"role"`
	Mode           RunMode             `json:"mode"`
	Selected       RoleChoice          `json:"selected"`
	Skipped        []SkippedChoice     `json:"skipped,omitempty"`
	ManualOverride bool                `json:"manual_override,omitempty"`
	ExcludedFamily ModelFamily         `json:"excluded_family,omitempty"`
	PaceStatus     PaceAllowanceStatus `json:"pace_status"`
	PaceObservedAt *time.Time          `json:"pace_observed_at,omitempty"`
	Note           string              `json:"note,omitempty"`
	ClaimID        string              `json:"claim_id,omitempty"`
	DecidedAt      time.Time           `json:"decided_at"`
}

// Validate checks structural invariants for a persisted or transmitted RoutingDecision.
func (d RoutingDecision) Validate() error {
	if _, err := NewRoleName(d.Role); err != nil {
		return err
	}
	if !d.Mode.Valid() {
		return errors.New("invalid routing decision mode")
	}
	if err := d.Selected.Validate(); err != nil {
		return err
	}
	if !d.PaceStatus.Valid() {
		return errors.New("invalid routing decision pace_status")
	}
	if hasASCIIControlChars(d.Note) {
		return errors.New("routing decision note contains control characters")
	}
	if d.ExcludedFamily != "" && !d.ExcludedFamily.Valid() {
		return errors.New("invalid routing decision excluded_family")
	}
	if d.ClaimID != "" {
		if _, err := NewRoutingClaimID(d.ClaimID); err != nil {
			return err
		}
	}
	for _, sk := range d.Skipped {
		if strings.TrimSpace(sk.ChoiceID) == "" || hasASCIIControlChars(sk.ChoiceID) ||
			strings.TrimSpace(sk.Reason) == "" || hasASCIIControlChars(sk.Reason) ||
			hasASCIIControlChars(sk.Harness) || hasASCIIControlChars(sk.Model) ||
			hasASCIIControlChars(sk.PaceProviderID) || hasASCIIControlChars(string(sk.ModelFamily)) {
			return errors.New("invalid skipped routing choice")
		}
		if strings.TrimSpace(string(sk.ModelFamily)) != "" {
			if _, err := ParseModelFamily(string(sk.ModelFamily)); err != nil {
				return errors.New("invalid skipped routing choice model_family")
			}
		}
	}
	if d.DecidedAt.IsZero() {
		return errors.New("routing decision decided_at must not be zero")
	}
	return nil
}

// RoutingClaim represents one atomic active concurrent allowance claim in SQLite.
type RoutingClaim struct {
	ClaimID     string    `json:"claim_id"`
	ProviderKey string    `json:"provider_key"`
	RunID       string    `json:"run_id,omitempty"`
	Role        string    `json:"role"`
	ExpiresAt   time.Time `json:"expires_at"`
	CreatedAt   time.Time `json:"created_at"`
}

// Validate checks structural invariants for a RoutingClaim.
func (c RoutingClaim) Validate() error {
	if _, err := NewRoutingClaimID(c.ClaimID); err != nil {
		return err
	}
	if strings.TrimSpace(c.ProviderKey) == "" || len(c.ProviderKey) > 128 || hasASCIIControlChars(c.ProviderKey) {
		return errors.New("invalid routing claim provider_key")
	}
	if c.RunID != "" {
		if _, err := NewRunID(c.RunID); err != nil {
			return errors.New("invalid routing claim run_id")
		}
	}
	if _, err := NewRoleName(c.Role); err != nil {
		return err
	}
	if c.CreatedAt.IsZero() || c.ExpiresAt.IsZero() || !c.ExpiresAt.After(c.CreatedAt) {
		return errors.New("routing claim timestamps must be valid with expires_at after created_at")
	}
	return nil
}

// PaceWindowReading summarizes one allowance window reported by `pace status --format json`.
type PaceWindowReading struct {
	Kind         string     `json:"kind"`
	Used         float64    `json:"used"`
	Elapsed      float64    `json:"elapsed"`
	WindowSecs   int64      `json:"window_secs,omitempty"`
	ResetsInSecs int64      `json:"resets_in_secs,omitempty"`
	PaceKind     string     `json:"pace_kind"`
	Headroom     *float64   `json:"headroom,omitempty"`
	Remaining    float64    `json:"remaining"`
	ObservedAt   *time.Time `json:"observed_at,omitempty"`
	Stale        bool       `json:"stale,omitempty"`
}

// PaceProviderReading summarizes one provider's sanitized read-only allowance state from Pace.
type PaceProviderReading struct {
	ProviderID   string              `json:"provider_id"`
	DisplayName  string              `json:"display_name,omitempty"`
	ShortCode    string              `json:"short_code,omitempty"`
	SourceHealth string              `json:"source_health"`
	StateStatus  string              `json:"state_status"`
	Status       PaceAllowanceStatus `json:"status"`
	Reason       string              `json:"reason,omitempty"`
	PlanLabel    string              `json:"plan_label,omitempty"`
	Exhausted    bool                `json:"exhausted"`
	MinRemaining *float64            `json:"min_remaining,omitempty"`
	MinHeadroom  *float64            `json:"min_headroom,omitempty"`
	ObservedAt   *time.Time          `json:"observed_at,omitempty"`
	Stale        bool                `json:"stale,omitempty"`
	Windows      []PaceWindowReading `json:"windows,omitempty"`
}

// PaceAllowanceSnapshot holds the sanitized read-only result of probing `pace status --format json`.
type PaceAllowanceSnapshot struct {
	Available     bool                           `json:"available"`
	SchemaVersion int                            `json:"schema_version,omitempty"`
	CapturedAt    *time.Time                     `json:"captured_at,omitempty"`
	CheckedAt     time.Time                      `json:"checked_at"`
	MaxAgeSec     int                            `json:"max_age_sec"`
	Reason        string                         `json:"reason,omitempty"`
	Providers     map[string]PaceProviderReading `json:"providers,omitempty"`
}

// CompanionToolStatus describes the read-only availability of an optional local companion CLI.
type CompanionToolStatus struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Version string `json:"version,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// SystemCompanionStatus aggregates read-only status for Pace, Baro, and Cede companion CLIs.
type SystemCompanionStatus struct {
	CheckedAt     time.Time              `json:"checked_at"`
	Pace          CompanionToolStatus    `json:"pace"`
	PaceAllowance *PaceAllowanceSnapshot `json:"pace_allowance,omitempty"`
	Baro          CompanionToolStatus    `json:"baro"`
	Cede          CompanionToolStatus    `json:"cede"`
}

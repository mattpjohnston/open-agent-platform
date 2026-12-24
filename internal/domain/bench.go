package domain

import (
	"errors"
	"math"
	"strings"
	"time"
)

// Verdict represents a three-way benchmark or scorer outcome.
type Verdict string

const (
	// VerdictPass indicates deterministic verification succeeded with zero ambiguity.
	VerdictPass Verdict = "PASS"
	// VerdictAmbiguous indicates conflicting, missing, or uncertain signals that require human review.
	VerdictAmbiguous Verdict = "AMBIGUOUS"
	// VerdictFail indicates a verified failure or hard policy violation.
	VerdictFail Verdict = "FAIL"
)

// Valid reports whether v is a recognized three-way Verdict.
func (v Verdict) Valid() bool {
	return v == VerdictPass || v == VerdictAmbiguous || v == VerdictFail
}

// BenchID is a refinement type wrapping a validated clean-room benchmark run identifier.
type BenchID struct {
	value string
}

// NewBenchID validates raw as a safe benchmark identifier (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, no "..").
func NewBenchID(raw string) (BenchID, error) {
	if !isValidEntityID(raw) {
		return BenchID{}, errors.New("invalid bench id")
	}
	return BenchID{value: raw}, nil
}

// String returns the validated benchmark identifier string.
func (id BenchID) String() string {
	return id.value
}

// PrincipalRole defines the coarse control-plane authorization tier for an authenticated Principal.
type PrincipalRole string

const (
	// PrincipalRoleOperator grants full read and mutating control-plane access.
	PrincipalRoleOperator PrincipalRole = "operator"
	// PrincipalRoleViewer grants read-only access to runs, logs, diffs, benchmarks, publications, and metrics.
	PrincipalRoleViewer PrincipalRole = "viewer"
)

// Valid reports whether r is a recognized PrincipalRole.
func (r PrincipalRole) Valid() bool {
	return r == PrincipalRoleOperator || r == PrincipalRoleViewer
}

// CanMutate reports whether r permits mutating control-plane operations.
func (r PrincipalRole) CanMutate() bool {
	return r == PrincipalRoleOperator
}

// Principal identifies an authenticated enterprise OIDC caller.
type Principal struct {
	Subject string        `json:"subject"`
	Email   string        `json:"email,omitempty"`
	Groups  []string      `json:"groups,omitempty"`
	Issuer  string        `json:"issuer,omitempty"`
	Role    PrincipalRole `json:"role,omitempty"`
}

// Validate checks structural invariants for an authenticated Principal.
func (p Principal) Validate() error {
	subj := strings.TrimSpace(p.Subject)
	if subj == "" || len(subj) > 256 || hasASCIIControlChars(p.Subject) {
		return errors.New("invalid principal subject")
	}
	if hasASCIIControlChars(p.Email) || hasASCIIControlChars(p.Issuer) {
		return errors.New("principal contains control characters")
	}
	for _, g := range p.Groups {
		if strings.TrimSpace(g) == "" || hasASCIIControlChars(g) {
			return errors.New("principal group contains empty or control characters")
		}
	}
	if p.Role != "" && !p.Role.Valid() {
		return errors.New("invalid principal role")
	}
	return nil
}

func isValidHexCommit(sha string) bool {
	if len(sha) < 7 || len(sha) > 64 {
		return false
	}
	for i := 0; i < len(sha); i++ {
		c := sha[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func hasUnsafeMultilineControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == '\n' || b == '\r' || b == '\t' {
			continue
		}
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

// RunSnapshot records the exact reproducible baseline configuration of a historical run
// so clean-room A/B replay can reconstruct an identical starting tree and container environment at BaseCommit.
type RunSnapshot struct {
	RunID      string     `json:"run_id"`
	Repo       string     `json:"repo"`
	BaseCommit string     `json:"base_commit"`
	Mode       RunMode    `json:"mode"`
	Harness    string     `json:"harness"`
	Runner     string     `json:"runner,omitempty"`
	Command    []string   `json:"command"`
	Prompt     string     `json:"prompt,omitempty"`
	VerifyCmd  string     `json:"verify_cmd,omitempty"`
	RepoConfig RepoConfig `json:"repo_config,omitempty"`
	RecordedAt time.Time  `json:"recorded_at"`
}

// Validate checks structural invariants for a RunSnapshot.
func (s RunSnapshot) Validate() error {
	if _, err := NewRunID(s.RunID); err != nil {
		return errors.New("invalid snapshot run_id")
	}
	if strings.TrimSpace(s.Repo) == "" || hasASCIIControlChars(s.Repo) {
		return errors.New("snapshot repo must not be empty or contain control characters")
	}
	if !isValidHexCommit(s.BaseCommit) {
		return errors.New("snapshot base_commit must be a 7-64 char hex revision")
	}
	if !s.Mode.Valid() {
		return errors.New("invalid snapshot mode")
	}
	if strings.TrimSpace(s.Harness) == "" || hasASCIIControlChars(s.Harness) {
		return errors.New("snapshot harness must not be empty or contain control characters")
	}
	if hasASCIIControlChars(s.Runner) || hasControlBytes(s.VerifyCmd) || strings.ContainsRune(s.Prompt, '\x00') {
		return errors.New("snapshot metadata contains control characters")
	}
	if len(s.Command) == 0 || strings.TrimSpace(s.Command[0]) == "" {
		return errors.New("snapshot command must not be empty")
	}
	for _, arg := range s.Command {
		if strings.ContainsRune(arg, '\x00') {
			return errors.New("snapshot command argument contains control characters")
		}
	}
	if err := s.RepoConfig.Validate(); err != nil {
		return err
	}
	if s.RecordedAt.IsZero() {
		return errors.New("snapshot recorded_at must not be zero")
	}
	return nil
}

// ScorerResult captures one built-in or pluggable scorer verdict on a replay variant.
type ScorerResult struct {
	Scorer         string            `json:"scorer"`
	Verdict        Verdict           `json:"verdict"`
	Score          float64           `json:"score"`
	Summary        string            `json:"summary,omitempty"`
	NeedsHumanGate bool              `json:"needs_human_gate,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

// Validate checks structural invariants for a ScorerResult.
func (r ScorerResult) Validate() error {
	if strings.TrimSpace(r.Scorer) == "" || hasASCIIControlChars(r.Scorer) {
		return errors.New("scorer name must not be empty or contain control characters")
	}
	if !r.Verdict.Valid() {
		return errors.New("invalid scorer verdict")
	}
	if math.IsNaN(r.Score) || math.IsInf(r.Score, 0) || r.Score < 0 || r.Score > 1 {
		return errors.New("scorer score must be in [0, 1]")
	}
	if hasUnsafeMultilineControlChars(r.Summary) {
		return errors.New("scorer summary contains control characters")
	}
	for k, v := range r.Metadata {
		if strings.TrimSpace(k) == "" || hasASCIIControlChars(k) || hasASCIIControlChars(v) {
			return errors.New("scorer metadata contains invalid key or control characters")
		}
	}
	return nil
}

// AggregateVerdicts combines scorer verdicts fail-closed:
// missing/empty or any ambiguous/human-gated signal returns AMBIGUOUS + routeToHuman=true,
// any FAIL returns FAIL + routeToHuman=false, and only unanimous PASS returns PASS.
func AggregateVerdicts(results []ScorerResult) (verdict Verdict, routeToHuman bool) {
	if len(results) == 0 {
		return VerdictAmbiguous, true
	}
	sawAmbiguous := false
	for _, r := range results {
		if !r.Verdict.Valid() {
			return VerdictFail, false
		}
		if r.Verdict == VerdictFail {
			return VerdictFail, false
		}
		if r.Verdict == VerdictAmbiguous || r.NeedsHumanGate {
			sawAmbiguous = true
		}
	}
	if sawAmbiguous {
		return VerdictAmbiguous, true
	}
	return VerdictPass, false
}

// BenchVariant defines one arm (harness, provider/model config, command, or repo patch tweak) in an A/B replay.
type BenchVariant struct {
	Name       string            `json:"name" yaml:"name"`
	Harness    string            `json:"harness,omitempty" yaml:"harness"`
	Profile    string            `json:"profile,omitempty" yaml:"profile"`
	Provider   string            `json:"provider,omitempty" yaml:"provider"`
	Model      string            `json:"model,omitempty" yaml:"model"`
	Command    []string          `json:"command,omitempty" yaml:"command"`
	Env        map[string]string `json:"env,omitempty" yaml:"env"`
	ConfigPath string            `json:"config_path,omitempty" yaml:"config_path"`
	RepoPatch  string            `json:"repo_patch,omitempty" yaml:"repo_patch"`
}

// Validate checks structural invariants for a BenchVariant.
func (v BenchVariant) Validate() error {
	if !isValidEntityID(v.Name) {
		return errors.New("invalid bench variant name")
	}
	if hasASCIIControlChars(v.Harness) || hasASCIIControlChars(v.Profile) || hasASCIIControlChars(v.Provider) || hasASCIIControlChars(v.Model) || hasASCIIControlChars(v.ConfigPath) {
		return errors.New("bench variant contains control characters")
	}
	if strings.TrimSpace(v.Profile) != "" {
		if _, err := ParseNativeProfile(v.Profile); err != nil {
			return errors.New("invalid bench variant native profile")
		}
	}
	for _, arg := range v.Command {
		if hasUnsafeMultilineControlChars(arg) {
			return errors.New("bench variant command contains control characters")
		}
	}
	if len(v.Command) > 0 && strings.TrimSpace(v.Command[0]) == "" {
		return errors.New("bench variant command executable must not be empty")
	}
	for k, val := range v.Env {
		if strings.TrimSpace(k) == "" || hasASCIIControlChars(k) || hasASCIIControlChars(val) || strings.ContainsRune(k, '=') {
			return errors.New("bench variant env key or value is invalid")
		}
	}
	if hasUnsafeMultilineControlChars(v.RepoPatch) {
		return errors.New("bench variant repo_patch contains invalid control characters")
	}
	return nil
}

// BenchVariantResult records isolated replay metrics and scorer outcomes for a single variant arm.
type BenchVariantResult struct {
	Variant    string         `json:"variant"`
	RunID      string         `json:"run_id"`
	Harness    string         `json:"harness"`
	Provider   string         `json:"provider,omitempty"`
	Model      string         `json:"model,omitempty"`
	Status     RunStatus      `json:"status"`
	ExitCode   int            `json:"exit_code"`
	DurationMS int64          `json:"duration_ms"`
	DiffBytes  int            `json:"diff_bytes"`
	Usage      *UsageSummary  `json:"usage,omitempty"`
	Verdict    Verdict        `json:"verdict"`
	GateID     string         `json:"gate_id,omitempty"`
	Scorers    []ScorerResult `json:"scorers,omitempty"`
	Summary    string         `json:"summary,omitempty"`
}

// Validate checks structural invariants for a BenchVariantResult.
func (r BenchVariantResult) Validate() error {
	if !isValidEntityID(r.Variant) {
		return errors.New("invalid variant name")
	}
	if _, err := NewRunID(r.RunID); err != nil {
		return errors.New("invalid variant run_id")
	}
	if strings.TrimSpace(r.Harness) == "" || hasASCIIControlChars(r.Harness) || hasASCIIControlChars(r.Provider) || hasASCIIControlChars(r.Model) {
		return errors.New("invalid variant harness or model")
	}
	if !r.Status.Valid() {
		return errors.New("invalid variant run status")
	}
	if r.DurationMS < 0 || r.DiffBytes < 0 {
		return errors.New("variant duration and diff bytes must be non-negative")
	}
	if r.Usage != nil {
		if err := r.Usage.Validate(); err != nil {
			return err
		}
	}
	if !r.Verdict.Valid() {
		return errors.New("invalid variant verdict")
	}
	if r.GateID != "" {
		if _, err := NewGateID(r.GateID); err != nil {
			return errors.New("invalid variant gate_id")
		}
	}
	for _, sc := range r.Scorers {
		if err := sc.Validate(); err != nil {
			return err
		}
	}
	if hasUnsafeMultilineControlChars(r.Summary) {
		return errors.New("variant summary contains control characters")
	}
	return nil
}

// BenchReport captures the deterministic A/B comparison across all variants of a replayed snapshot.
type BenchReport struct {
	ID             string               `json:"id"`
	SourceRunID    string               `json:"source_run_id"`
	Repo           string               `json:"repo"`
	BaseCommit     string               `json:"base_commit"`
	CreatedAt      time.Time            `json:"created_at"`
	Variants       []BenchVariantResult `json:"variants"`
	OverallVerdict Verdict              `json:"overall_verdict"`
	Summary        string               `json:"summary,omitempty"`
}

// Validate checks structural invariants for a BenchReport.
func (r BenchReport) Validate() error {
	if _, err := NewBenchID(r.ID); err != nil {
		return errors.New("invalid bench report id")
	}
	if _, err := NewRunID(r.SourceRunID); err != nil {
		return errors.New("invalid bench report source_run_id")
	}
	if strings.TrimSpace(r.Repo) == "" || hasASCIIControlChars(r.Repo) {
		return errors.New("invalid bench report repo")
	}
	if !isValidHexCommit(r.BaseCommit) {
		return errors.New("invalid bench report base_commit")
	}
	if r.CreatedAt.IsZero() {
		return errors.New("bench report created_at must not be zero")
	}
	if len(r.Variants) == 0 {
		return errors.New("bench report must contain at least one variant")
	}
	seen := make(map[string]struct{}, len(r.Variants))
	for _, v := range r.Variants {
		if err := v.Validate(); err != nil {
			return err
		}
		if _, dup := seen[v.Variant]; dup {
			return errors.New("duplicate bench variant result")
		}
		seen[v.Variant] = struct{}{}
	}
	if !r.OverallVerdict.Valid() {
		return errors.New("invalid bench report overall_verdict")
	}
	if hasUnsafeMultilineControlChars(r.Summary) {
		return errors.New("bench report summary contains control characters")
	}
	return nil
}

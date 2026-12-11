// Package domain defines pure zero-I/O value types and policy invariants for oap.
package domain

import (
	"errors"
	"math"
	"net/url"
	"strings"
	"time"
)

// PluginProtocol is the out-of-process JSON-over-stdio protocol version for oap plugins.
const PluginProtocol = "oap.plugin.v1"

// RunMode differentiates interactive engineering runs from unattended chore runs.
type RunMode string

const (
	// RunModeCraft is interactive mode with zero duration, request, or spend limits.
	RunModeCraft RunMode = "craft"
	// RunModeChore is unattended mode with explicit circuit-breaker limits.
	RunModeChore RunMode = "chore"
)

// Valid reports whether m is a recognized run mode.
func (m RunMode) Valid() bool {
	return m == RunModeCraft || m == RunModeChore
}

// RunStatus identifies the lifecycle state of a run.
type RunStatus string

const (
	RunStatusPending   RunStatus = "pending"
	RunStatusRunning   RunStatus = "running"
	RunStatusSucceeded RunStatus = "succeeded"
	RunStatusFailed    RunStatus = "failed"
	RunStatusCancelled RunStatus = "cancelled"
	RunStatusBlocked   RunStatus = "blocked"
)

// IsTerminal reports whether s is a final, non-transitioning run status.
func (s RunStatus) IsTerminal() bool {
	switch s {
	case RunStatusSucceeded, RunStatusFailed, RunStatusCancelled, RunStatusBlocked:
		return true
	case RunStatusPending, RunStatusRunning:
		return false
	default:
		return false
	}
}

// CanTransitionTo reports whether moving from s to next obeys the Run lifecycle DAG.
func (s RunStatus) CanTransitionTo(next RunStatus) bool {
	if !next.Valid() {
		return false
	}
	switch s {
	case RunStatusPending:
		switch next {
		case RunStatusPending, RunStatusRunning, RunStatusFailed, RunStatusCancelled, RunStatusBlocked:
			return true
		case RunStatusSucceeded:
			return false
		default:
			return false
		}
	case RunStatusRunning:
		switch next {
		case RunStatusRunning, RunStatusSucceeded, RunStatusFailed, RunStatusCancelled, RunStatusBlocked:
			return true
		case RunStatusPending:
			return false
		default:
			return false
		}
	case RunStatusSucceeded, RunStatusFailed, RunStatusCancelled, RunStatusBlocked:
		return false
	default:
		return false
	}
}

// Valid reports whether s is a recognized run status.
func (s RunStatus) Valid() bool {
	switch s {
	case RunStatusPending, RunStatusRunning, RunStatusSucceeded, RunStatusFailed, RunStatusCancelled, RunStatusBlocked:
		return true
	default:
		return false
	}
}

// Run captures top-level metadata for an agent execution.
type Run struct {
	ID        string            `json:"id"`
	Mode      RunMode           `json:"mode"`
	Status    RunStatus         `json:"status"`
	Repo      string            `json:"repo"`
	Harness   string            `json:"harness"`
	Runner    string            `json:"runner,omitempty"`
	ExitCode  int               `json:"exit_code,omitempty"`
	Summary   string            `json:"summary,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
	Labels    map[string]string `json:"labels,omitempty"`
}

// Validate checks structural invariants for a Run value.
func (r Run) Validate() error {
	if strings.TrimSpace(r.ID) == "" {
		return errors.New("run id must not be empty")
	}
	if !r.Mode.Valid() {
		return errors.New("invalid run mode")
	}
	if !r.Status.Valid() {
		return errors.New("invalid run status")
	}
	if r.CreatedAt.IsZero() {
		return errors.New("run created_at must not be zero")
	}
	return nil
}

// TransitionTo moves r to next if the lifecycle edge is permitted and records at.
func (r *Run) TransitionTo(next RunStatus, at time.Time) error {
	if r == nil {
		return errors.New("run must not be nil")
	}
	if at.IsZero() {
		return errors.New("transition timestamp must not be zero")
	}
	if !r.Status.CanTransitionTo(next) {
		return errors.New("illegal run status transition")
	}
	r.Status = next
	r.UpdatedAt = at.UTC()
	return nil
}

// Event records a chronological lifecycle occurrence during a run.
type Event struct {
	ID        string            `json:"id"`
	RunID     string            `json:"run_id"`
	Seq       int64             `json:"seq"`
	Type      string            `json:"type"`
	Timestamp time.Time         `json:"timestamp"`
	Summary   string            `json:"summary,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// Validate checks structural invariants for an Event value.
func (e Event) Validate() error {
	if strings.TrimSpace(e.ID) == "" {
		return errors.New("event id must not be empty")
	}
	if strings.TrimSpace(e.RunID) == "" {
		return errors.New("event run_id must not be empty")
	}
	if e.Seq < 0 {
		return errors.New("event seq must be non-negative")
	}
	if strings.TrimSpace(e.Type) == "" {
		return errors.New("event type must not be empty")
	}
	if e.Timestamp.IsZero() {
		return errors.New("event timestamp must not be zero")
	}
	return nil
}

// Policy defines execution scope and unattended circuit-breaker limits.
type Policy struct {
	Mode         RunMode       `json:"mode"`
	AllowedPaths []string      `json:"allowed_paths,omitempty"`
	DeniedPaths  []string      `json:"denied_paths,omitempty"`
	MaxDuration  time.Duration `json:"max_duration,omitempty"`
	MaxRequests  int           `json:"max_requests,omitempty"`
	MaxSpendUSD  float64       `json:"max_spend_usd,omitempty"`
}

// Validate enforces Policy invariants, including zero limits in Craft Mode.
func (p Policy) Validate() error {
	if !p.Mode.Valid() {
		return errors.New("invalid policy mode")
	}
	if math.IsNaN(p.MaxSpendUSD) || math.IsInf(p.MaxSpendUSD, 0) {
		return errors.New("policy max_spend_usd must be finite")
	}
	if p.MaxDuration < 0 || p.MaxRequests < 0 || p.MaxSpendUSD < 0 {
		return errors.New("policy limits must be non-negative")
	}
	if p.Mode == RunModeCraft {
		if p.MaxDuration > 0 || p.MaxRequests > 0 || p.MaxSpendUSD > 0 {
			return errors.New("craft mode policy must not set duration, request, or spend limits")
		}
	}
	return nil
}

// GateKind classifies why human review or intervention was requested.
type GateKind string

const (
	GateKindTaste          GateKind = "taste"
	GateKindAccountability GateKind = "accountability"
	GateKindMeatProxy      GateKind = "meat_proxy"
)

// Valid reports whether k is a recognized gate kind.
func (k GateKind) Valid() bool {
	return k == GateKindTaste || k == GateKindAccountability || k == GateKindMeatProxy
}

// GateDecision represents the approval state of a gate.
type GateDecision string

const (
	GateDecisionPending  GateDecision = "pending"
	GateDecisionApproved GateDecision = "approved"
	GateDecisionRejected GateDecision = "rejected"
)

// Valid reports whether d is a recognized gate decision.
func (d GateDecision) Valid() bool {
	return d == GateDecisionPending || d == GateDecisionApproved || d == GateDecisionRejected
}

// Gate represents a human-attention checkpoint for a run.
type Gate struct {
	ID         string       `json:"id"`
	RunID      string       `json:"run_id"`
	Kind       GateKind     `json:"kind"`
	Decision   GateDecision `json:"decision"`
	Reason     string       `json:"reason,omitempty"`
	CreatedAt  time.Time    `json:"created_at"`
	ResolvedAt time.Time    `json:"resolved_at,omitempty"`
	ResolvedBy string       `json:"resolved_by,omitempty"`
}

// Validate checks structural invariants for a Gate value.
func (g Gate) Validate() error {
	if strings.TrimSpace(g.ID) == "" {
		return errors.New("gate id must not be empty")
	}
	if strings.TrimSpace(g.RunID) == "" {
		return errors.New("gate run_id must not be empty")
	}
	if !g.Kind.Valid() {
		return errors.New("invalid gate kind")
	}
	if !g.Decision.Valid() {
		return errors.New("invalid gate decision")
	}
	if g.CreatedAt.IsZero() {
		return errors.New("gate created_at must not be zero")
	}
	if g.Decision != GateDecisionPending && g.ResolvedAt.IsZero() {
		return errors.New("resolved gate must record resolved_at")
	}
	return nil
}

// AuditEntry captures one append-only host boundary audit event without secrets.
type AuditEntry struct {
	Timestamp  time.Time `json:"timestamp"`
	RunID      string    `json:"run_id,omitempty"`
	Actor      string    `json:"actor"`
	Action     string    `json:"action"`
	Resource   string    `json:"resource,omitempty"`
	Outcome    string    `json:"outcome"`
	Provider   string    `json:"provider,omitempty"`
	Path       string    `json:"path,omitempty"`
	StatusCode int       `json:"status_code,omitempty"`
	Detail     string    `json:"detail,omitempty"`
}

// Validate checks structural invariants for an AuditEntry value.
func (a AuditEntry) Validate() error {
	if a.Timestamp.IsZero() {
		return errors.New("audit entry timestamp must not be zero")
	}
	if strings.TrimSpace(a.Actor) == "" {
		return errors.New("audit entry actor must not be empty")
	}
	if strings.TrimSpace(a.Action) == "" {
		return errors.New("audit entry action must not be empty")
	}
	if strings.TrimSpace(a.Outcome) == "" {
		return errors.New("audit entry outcome must not be empty")
	}
	if a.StatusCode < 0 {
		return errors.New("audit entry status_code must be non-negative")
	}
	return nil
}

// ProviderSpec declaratively describes an upstream model provider configuration.
type ProviderSpec struct {
	Name              string   `json:"name" yaml:"name"`
	Kind              string   `json:"kind,omitempty" yaml:"kind,omitempty"`
	BaseURL           string   `json:"base_url" yaml:"base_url"`
	AllowedPaths      []string `json:"allowed_paths" yaml:"allowed_paths"`
	AuthHeader        string   `json:"auth_header,omitempty" yaml:"auth_header,omitempty"`
	AuthValueTemplate string   `json:"auth_value_template,omitempty" yaml:"auth_value_template,omitempty"`
	APIKeyEnv         string   `json:"api_key_env,omitempty" yaml:"api_key_env,omitempty"`
	PluginCommand     []string `json:"plugin_command,omitempty" yaml:"plugin_command,omitempty"`
}

// Validate checks structural invariants for a ProviderSpec value.
func (s ProviderSpec) Validate() error {
	if strings.TrimSpace(s.Name) == "" {
		return errors.New("provider name must not be empty")
	}
	parsed, err := url.Parse(s.BaseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return errors.New("provider base_url must include scheme and host")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("provider base_url scheme must be http or https")
	}
	if parsed.User != nil {
		return errors.New("provider base_url must not contain userinfo")
	}
	if len(s.AllowedPaths) == 0 {
		return errors.New("provider allowed_paths must not be empty")
	}
	for _, p := range s.AllowedPaths {
		if strings.TrimSpace(p) == "" {
			return errors.New("provider allowed_paths must not contain blank entries")
		}
	}
	return nil
}

// RepoConfig defines optional repository-owned settings from .oap.yaml.
type RepoConfig struct {
	Image        string   `json:"image,omitempty" yaml:"image,omitempty"`
	Dockerfile   string   `json:"dockerfile,omitempty" yaml:"dockerfile,omitempty"`
	Setup        []string `json:"setup,omitempty" yaml:"setup,omitempty"`
	Verify       string   `json:"verify,omitempty" yaml:"verify,omitempty"`
	Harness      string   `json:"harness,omitempty" yaml:"harness,omitempty"`
	AllowedPaths []string `json:"allowed_paths,omitempty" yaml:"allowed_paths,omitempty"`
	DeniedPaths  []string `json:"denied_paths,omitempty" yaml:"denied_paths,omitempty"`
}

func hasControlBytes(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func isValidOCIImageRef(img string) bool {
	if len(img) == 0 || len(img) > 256 || strings.Contains(img, "..") {
		return false
	}
	first := img[0]
	if (first < 'a' || first > 'z') && (first < 'A' || first > 'Z') && (first < '0' || first > '9') {
		return false
	}
	for i := 0; i < len(img); i++ {
		b := img[i]
		isAlnum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		switch {
		case isAlnum, b == '.', b == '_', b == '/', b == ':', b == '@', b == '-':
		default:
			return false
		}
	}
	return true
}

// Validate checks structural invariants for an optional .oap.yaml RepoConfig value.
func (c RepoConfig) Validate() error {
	img := strings.TrimSpace(c.Image)
	df := strings.TrimSpace(c.Dockerfile)
	if img != "" && df != "" {
		return errors.New("repo config cannot specify both image and dockerfile")
	}
	if hasControlBytes(c.Image) || hasControlBytes(c.Dockerfile) || hasControlBytes(c.Verify) || hasControlBytes(c.Harness) {
		return errors.New("repo config contains unsafe control characters")
	}
	if img != "" && !isValidOCIImageRef(img) {
		return errors.New("repo config image must be a valid OCI image reference")
	}
	if df != "" {
		if _, err := NewSafeRelPath(df); err != nil {
			return err
		}
	}
	if h := strings.TrimSpace(c.Harness); h != "" && h != "exec" && h != "acp" {
		return errors.New("repo config harness must be exec or acp")
	}
	for _, cmd := range c.Setup {
		if strings.TrimSpace(cmd) == "" || strings.ContainsRune(cmd, '\x00') {
			return errors.New("repo config setup command must not be blank")
		}
	}
	for _, p := range c.AllowedPaths {
		if strings.TrimSpace(p) == "" || hasControlBytes(p) || strings.Contains(p, "..") {
			return errors.New("repo config allowed_paths contains invalid entry")
		}
	}
	for _, p := range c.DeniedPaths {
		if strings.TrimSpace(p) == "" || hasControlBytes(p) || strings.Contains(p, "..") {
			return errors.New("repo config denied_paths contains invalid entry")
		}
	}
	return nil
}

// Package domain defines pure zero-I/O value types and policy invariants for oap.
package domain

import (
	"errors"
	"math"
	"net/url"
	"path"
	"sort"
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

// UsageSummary records read-only inference request, token, and estimated spend telemetry
// observed at the host UDS proxy. Craft Mode remains strictly unlimited.
type UsageSummary struct {
	Requests              int      `json:"requests,omitempty"`
	InputTokens           int64    `json:"input_tokens,omitempty"`
	CachedInputTokens     int64    `json:"cached_input_tokens,omitempty"`
	CacheWriteInputTokens int64    `json:"cache_write_input_tokens,omitempty"`
	OutputTokens          int64    `json:"output_tokens,omitempty"`
	EstimatedUSD          float64  `json:"estimated_usd,omitempty"`
	Providers             []string `json:"providers,omitempty"`
	LastModel             string   `json:"last_model,omitempty"`
}

// IsEmpty reports whether no inference usage has been observed.
func (u UsageSummary) IsEmpty() bool {
	return u.Requests == 0 && u.InputTokens == 0 && u.CachedInputTokens == 0 && u.CacheWriteInputTokens == 0 && u.OutputTokens == 0 && u.EstimatedUSD == 0 && len(u.Providers) == 0 && u.LastModel == ""
}

// Validate checks structural invariants for a UsageSummary value.
func (u UsageSummary) Validate() error {
	if u.Requests < 0 || u.InputTokens < 0 || u.CachedInputTokens < 0 || u.CacheWriteInputTokens < 0 || u.OutputTokens < 0 {
		return errors.New("usage counters must be non-negative")
	}
	if math.IsNaN(u.EstimatedUSD) || math.IsInf(u.EstimatedUSD, 0) || u.EstimatedUSD < 0 {
		return errors.New("usage estimated_usd must be finite and non-negative")
	}
	if hasASCIIControlChars(u.LastModel) {
		return errors.New("usage last_model contains control characters")
	}
	for _, p := range u.Providers {
		if strings.TrimSpace(p) == "" || hasASCIIControlChars(p) {
			return errors.New("usage provider contains invalid characters")
		}
	}
	return nil
}

// Add merges another UsageSummary into u, deduplicating and sorting provider names.
func (u *UsageSummary) Add(other UsageSummary) {
	if u == nil {
		return
	}
	u.Requests += other.Requests
	u.InputTokens += other.InputTokens
	u.CachedInputTokens += other.CachedInputTokens
	u.CacheWriteInputTokens += other.CacheWriteInputTokens
	u.OutputTokens += other.OutputTokens
	u.EstimatedUSD += other.EstimatedUSD
	if len(other.Providers) > 0 {
		seen := make(map[string]struct{}, len(u.Providers)+len(other.Providers))
		for _, p := range u.Providers {
			if t := strings.TrimSpace(p); t != "" {
				seen[t] = struct{}{}
			}
		}
		for _, p := range other.Providers {
			if t := strings.TrimSpace(p); t != "" {
				seen[t] = struct{}{}
			}
		}
		merged := make([]string, 0, len(seen))
		for p := range seen {
			merged = append(merged, p)
		}
		sort.Strings(merged)
		u.Providers = merged
	}
	if m := strings.TrimSpace(other.LastModel); m != "" {
		u.LastModel = m
	}
}

// Run captures top-level metadata for an agent execution.
type Run struct {
	ID              string            `json:"id"`
	ParentRunID     string            `json:"parent_run_id,omitempty"`
	Depth           int               `json:"depth,omitempty"`
	WorkerID        string            `json:"worker_id,omitempty"`
	Mode            RunMode           `json:"mode"`
	Status          RunStatus         `json:"status"`
	Repo            string            `json:"repo"`
	Harness         string            `json:"harness"`
	Runner          string            `json:"runner,omitempty"`
	ExitCode        int               `json:"exit_code,omitempty"`
	Summary         string            `json:"summary,omitempty"`
	Usage           *UsageSummary     `json:"usage,omitempty"`
	RoutingDecision *RoutingDecision  `json:"routing_decision,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
	Labels          map[string]string `json:"labels,omitempty"`
}

// Validate checks structural invariants for a Run value.
func (r Run) Validate() error {
	if strings.TrimSpace(r.ID) == "" {
		return errors.New("run id must not be empty")
	}
	if r.Depth < 0 {
		return errors.New("run depth must be non-negative")
	}
	if r.ParentRunID != "" {
		if _, err := NewRunID(r.ParentRunID); err != nil {
			return errors.New("invalid parent_run_id")
		}
		if r.ParentRunID == r.ID {
			return errors.New("run cannot be its own parent")
		}
		if r.Depth <= 0 {
			return errors.New("child run must have positive depth")
		}
	}
	if r.WorkerID != "" {
		if _, err := NewWorkerID(r.WorkerID); err != nil {
			return errors.New("invalid worker_id")
		}
	}
	if !r.Mode.Valid() {
		return errors.New("invalid run mode")
	}
	if !r.Status.Valid() {
		return errors.New("invalid run status")
	}
	if r.Usage != nil {
		if err := r.Usage.Validate(); err != nil {
			return err
		}
	}
	if r.RoutingDecision != nil {
		if err := r.RoutingDecision.Validate(); err != nil {
			return err
		}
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

// IsTerminal reports whether d is a finalized gate decision.
func (d GateDecision) IsTerminal() bool {
	switch d {
	case GateDecisionApproved, GateDecisionRejected:
		return true
	case GateDecisionPending:
		return false
	default:
		return false
	}
}

// CanTransitionTo reports whether transitioning from d to next is legal.
func (d GateDecision) CanTransitionTo(next GateDecision) bool {
	if d != GateDecisionPending {
		return false
	}
	return next == GateDecisionApproved || next == GateDecisionRejected
}

// Gate represents a human-attention checkpoint for a run.
type Gate struct {
	ID             string            `json:"id"`
	RunID          string            `json:"run_id"`
	Kind           GateKind          `json:"kind"`
	Decision       GateDecision      `json:"decision"`
	Assignee       string            `json:"assignee,omitempty"`
	Channel        string            `json:"channel,omitempty"`
	Reason         string            `json:"reason,omitempty"`
	ResolutionNote string            `json:"resolution_note,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	ResolvedAt     time.Time         `json:"resolved_at,omitzero"`
	ResolvedBy     string            `json:"resolved_by,omitempty"`
}

// Validate checks structural invariants for a Gate value.
func (g Gate) Validate() error {
	if _, err := NewGateID(g.ID); err != nil {
		return errors.New("invalid gate id")
	}
	if _, err := NewRunID(g.RunID); err != nil {
		return errors.New("invalid gate run_id")
	}
	if hasASCIIControlChars(g.Assignee) || hasASCIIControlChars(g.Channel) || hasASCIIControlChars(g.ResolvedBy) {
		return errors.New("gate identifier field contains control characters")
	}
	if strings.ContainsRune(g.Reason, '\x00') || strings.ContainsRune(g.ResolutionNote, '\x00') {
		return errors.New("gate text contains NUL byte")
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
	if g.Decision == GateDecisionPending && !g.ResolvedAt.IsZero() {
		return errors.New("pending gate must not record resolved_at")
	}
	if g.Decision != GateDecisionPending && g.ResolvedAt.IsZero() {
		return errors.New("resolved gate must record resolved_at")
	}
	return nil
}

// Resolve transitions a pending gate monotonically to approved or rejected.
func (g *Gate) Resolve(decision GateDecision, actor, note string, at time.Time) error {
	if g == nil {
		return errors.New("gate must not be nil")
	}
	actor = strings.TrimSpace(actor)
	if actor == "" || hasASCIIControlChars(actor) {
		return errors.New("gate resolver must not be empty or contain control characters")
	}
	if strings.ContainsRune(note, '\x00') {
		return errors.New("gate resolution note must not contain NUL bytes")
	}
	if at.IsZero() {
		return errors.New("gate resolution timestamp must not be zero")
	}
	if !g.Decision.CanTransitionTo(decision) {
		return errors.New("gate can only transition once from pending to approved or rejected")
	}
	g.Decision = decision
	g.ResolvedBy = actor
	g.ResolutionNote = note
	g.ResolvedAt = at.UTC()
	return nil
}

// GateStats summarizes gate queue volume, including meat_proxy infrastructure gaps.
type GateStats struct {
	Total          int              `json:"total"`
	Pending        int              `json:"pending"`
	Approved       int              `json:"approved"`
	Rejected       int              `json:"rejected"`
	ByKind         map[GateKind]int `json:"by_kind"`
	MeatProxyCount int              `json:"meat_proxy_count"`
	MeatProxyRatio float64          `json:"meat_proxy_ratio"`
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

// PacingBudget bounds unattended human attention load and outbound channel frequency.
type PacingBudget struct {
	MaxPendingPerHuman        int `json:"max_pending_per_human,omitempty" yaml:"max_pending_per_human,omitempty"`
	MaxOutboundPerChannelHour int `json:"max_outbound_per_channel_hour,omitempty" yaml:"max_outbound_per_channel_hour,omitempty"`
}

// Validate checks that pacing limits are non-negative.
func (b PacingBudget) Validate() error {
	if b.MaxPendingPerHuman < 0 || b.MaxOutboundPerChannelHour < 0 {
		return errors.New("repo config pacing_budget limits must be non-negative")
	}
	return nil
}

// ParseWeekday parses a weekday abbreviation or full name into time.Weekday.
func ParseWeekday(raw string) (time.Weekday, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "sun", "sunday":
		return time.Sunday, true
	case "mon", "monday":
		return time.Monday, true
	case "tue", "tuesday":
		return time.Tuesday, true
	case "wed", "wednesday":
		return time.Wednesday, true
	case "thu", "thursday":
		return time.Thursday, true
	case "fri", "friday":
		return time.Friday, true
	case "sat", "saturday":
		return time.Saturday, true
	default:
		return time.Sunday, false
	}
}

// ParseClockMinutes parses strict 24-hour "HH:MM" strings into minutes since midnight [0, 1440).
func ParseClockMinutes(raw string) (int, bool) {
	if len(raw) != 5 || raw[2] != ':' {
		return 0, false
	}
	if raw[0] < '0' || raw[0] > '9' || raw[1] < '0' || raw[1] > '9' || raw[3] < '0' || raw[3] > '9' || raw[4] < '0' || raw[4] > '9' {
		return 0, false
	}
	hh := int(raw[0]-'0')*10 + int(raw[1]-'0')
	mm := int(raw[3]-'0')*10 + int(raw[4]-'0')
	if hh > 23 || mm > 59 {
		return 0, false
	}
	return hh*60 + mm, true
}

func isValidTimezoneSpec(tz string) bool {
	if tz == "" || tz == "UTC" || tz == "Local" {
		return true
	}
	if strings.HasPrefix(tz, "UTC") && len(tz) == 9 && (tz[3] == '+' || tz[3] == '-') {
		return isValidOffsetPair(tz[4:])
	}
	if len(tz) == 6 && (tz[0] == '+' || tz[0] == '-') {
		return isValidOffsetPair(tz[1:])
	}
	if len(tz) > 64 || strings.HasPrefix(tz, "/") || strings.HasSuffix(tz, "/") || strings.Contains(tz, "..") || strings.Contains(tz, "//") {
		return false
	}
	for i := 0; i < len(tz); i++ {
		b := tz[i]
		isAlnum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlnum && b != '/' && b != '_' && b != '-' && b != '+' {
			return false
		}
	}
	return true
}

func isValidOffsetPair(hhmm string) bool {
	if len(hhmm) != 5 || hhmm[2] != ':' {
		return false
	}
	for _, idx := range []int{0, 1, 3, 4} {
		if hhmm[idx] < '0' || hhmm[idx] > '9' {
			return false
		}
	}
	hh := int(hhmm[0]-'0')*10 + int(hhmm[1]-'0')
	mm := int(hhmm[3]-'0')*10 + int(hhmm[4]-'0')
	return hh <= 14 && mm < 60 && (hh != 14 || mm == 0)
}

// PublishWindow restricts unattended chore publishing to active weekdays and local hours.
type PublishWindow struct {
	Timezone string   `json:"timezone,omitempty" yaml:"timezone,omitempty"`
	Days     []string `json:"days,omitempty" yaml:"days,omitempty"`
	Start    string   `json:"start,omitempty" yaml:"start,omitempty"`
	End      string   `json:"end,omitempty" yaml:"end,omitempty"`
}

// Validate checks timezone syntax, weekday labels, and HH:MM clock bounds.
func (w PublishWindow) Validate() error {
	tz := strings.TrimSpace(w.Timezone)
	if hasASCIIControlChars(w.Timezone) || !isValidTimezoneSpec(tz) {
		return errors.New("repo config publish_window timezone is invalid")
	}
	for _, d := range w.Days {
		if _, ok := ParseWeekday(d); !ok {
			return errors.New("repo config publish_window contains invalid weekday")
		}
	}
	start := strings.TrimSpace(w.Start)
	end := strings.TrimSpace(w.End)
	if (start == "") != (end == "") {
		return errors.New("repo config publish_window start and end must both be set or both be empty")
	}
	if start != "" {
		startMin, ok1 := ParseClockMinutes(start)
		endMin, ok2 := ParseClockMinutes(end)
		if !ok1 || !ok2 {
			return errors.New("repo config publish_window must use 24h HH:MM format")
		}
		if startMin == endMin {
			return errors.New("repo config publish_window start and end must differ")
		}
	}
	return nil
}

// RepoConfig defines optional repository-owned settings from .oap.yaml.
type RepoConfig struct {
	Image         string         `json:"image,omitempty" yaml:"image,omitempty"`
	Dockerfile    string         `json:"dockerfile,omitempty" yaml:"dockerfile,omitempty"`
	Setup         []string       `json:"setup,omitempty" yaml:"setup,omitempty"`
	Verify        string         `json:"verify,omitempty" yaml:"verify,omitempty"`
	Harness       string         `json:"harness,omitempty" yaml:"harness,omitempty"`
	AllowedPaths  []string       `json:"allowed_paths,omitempty" yaml:"allowed_paths,omitempty"`
	DeniedPaths   []string       `json:"denied_paths,omitempty" yaml:"denied_paths,omitempty"`
	PacingBudget  *PacingBudget  `json:"pacing_budget,omitempty" yaml:"pacing_budget,omitempty"`
	PublishWindow *PublishWindow `json:"publish_window,omitempty" yaml:"publish_window,omitempty"`
	MemoryMB      int            `json:"memory_mb,omitempty" yaml:"memory_mb,omitempty"`
	CPUs          float64        `json:"cpus,omitempty" yaml:"cpus,omitempty"`
	VerifyTimeout string         `json:"verify_timeout,omitempty" yaml:"verify_timeout,omitempty"`
}

// ResourceCaps parses and validates optional sandbox resource caps declared in .oap.yaml.
func (c RepoConfig) ResourceCaps() (SandboxResourceCaps, error) {
	verifyTimeout, err := ParseVerifyTimeout(c.VerifyTimeout)
	if err != nil {
		return SandboxResourceCaps{}, err
	}
	caps := SandboxResourceCaps{
		MemoryMB:      c.MemoryMB,
		CPUs:          c.CPUs,
		VerifyTimeout: verifyTimeout,
	}
	if err := caps.Validate(); err != nil {
		return SandboxResourceCaps{}, err
	}
	return caps, nil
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
		if _, err := ValidateRepoGlobPattern(p); err != nil {
			return errors.New("repo config allowed_paths contains invalid entry")
		}
	}
	for _, p := range c.DeniedPaths {
		if _, err := ValidateRepoGlobPattern(p); err != nil {
			return errors.New("repo config denied_paths contains invalid entry")
		}
	}
	if c.PacingBudget != nil {
		if err := c.PacingBudget.Validate(); err != nil {
			return err
		}
	}
	if c.PublishWindow != nil {
		if err := c.PublishWindow.Validate(); err != nil {
			return err
		}
	}
	if _, err := c.ResourceCaps(); err != nil {
		return err
	}
	return nil
}

// ValidateRepoGlobPattern validates and normalizes an allowed_paths/denied_paths
// repository-relative glob pattern, rejecting control bytes, empty values,
// backslashes, absolute paths, and traversal segments while allowing filenames
// containing ".." such as foo..bar.go.
func ValidateRepoGlobPattern(raw string) (string, error) {
	if hasASCIIControlChars(raw) {
		return "", errors.New("scope pattern contains control characters")
	}
	p := strings.TrimSpace(raw)
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') || strings.Contains(p, "//") {
		return "", errors.New("scope pattern must be a clean relative glob")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == ".." {
			return "", errors.New("scope pattern contains invalid path segment")
		}
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", errors.New("scope pattern escapes repository root")
	}
	return cleaned, nil
}

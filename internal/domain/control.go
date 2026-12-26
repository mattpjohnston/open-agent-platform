package domain

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SpawnPolicy bounds recursive parent/child run spawning and approval enforcement.
type SpawnPolicy struct {
	MaxDepth        int  `json:"max_depth" yaml:"max_depth"`
	MaxChildren     int  `json:"max_children" yaml:"max_children"`
	RequireApproval bool `json:"require_approval" yaml:"require_approval"`
}

// DefaultSpawnPolicy returns safe enterprise defaults for parent/child spawning.
func DefaultSpawnPolicy() SpawnPolicy {
	return SpawnPolicy{
		MaxDepth:        2,
		MaxChildren:     4,
		RequireApproval: true,
	}
}

// Validate checks structural bounds for SpawnPolicy.
func (p SpawnPolicy) Validate() error {
	if p.MaxDepth < 0 {
		return errors.New("spawn max_depth must be non-negative")
	}
	if p.MaxChildren < 0 {
		return errors.New("spawn max_children must be non-negative")
	}
	return nil
}

// CanSpawn enforces depth, fanout, and approval invariants for spawning a child run.
func (p SpawnPolicy) CanSpawn(parentDepth, existingChildren int, gateApproved bool) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if parentDepth < 0 || existingChildren < 0 {
		return errors.New("parent depth and child count must be non-negative")
	}
	if p.MaxDepth > 0 && parentDepth+1 > p.MaxDepth {
		return errors.New("spawn depth limit exceeded")
	}
	if p.MaxChildren > 0 && existingChildren >= p.MaxChildren {
		return errors.New("spawn fanout limit exceeded")
	}
	if p.RequireApproval && !gateApproved {
		return errors.New("spawn requires human gate approval")
	}
	return nil
}

// WorkerInfo describes an outbound-only connected worker registered with oap server.
type WorkerInfo struct {
	ID              string            `json:"id"`
	Labels          map[string]string `json:"labels,omitempty"`
	Status          string            `json:"status"`
	Draining        bool              `json:"draining,omitempty"`
	ActiveRuns      int               `json:"active_runs"`
	MaxConcurrent   int               `json:"max_concurrent"`
	ConnectedAt     time.Time         `json:"connected_at"`
	LastHeartbeatAt time.Time         `json:"last_heartbeat_at"`
}

// Validate checks structural invariants for WorkerInfo.
func (w WorkerInfo) Validate() error {
	if _, err := NewWorkerID(w.ID); err != nil {
		return err
	}
	if w.ActiveRuns < 0 || w.MaxConcurrent < 0 {
		return errors.New("worker concurrency counts must be non-negative")
	}
	if hasASCIIControlChars(w.Status) {
		return errors.New("worker status contains control characters")
	}
	for k, v := range w.Labels {
		if strings.TrimSpace(k) == "" || hasASCIIControlChars(k) || hasASCIIControlChars(v) {
			return errors.New("worker label contains invalid key or control characters")
		}
	}
	return nil
}

// MatchesLabels reports whether w carries every required label key/value pair.
func (w WorkerInfo) MatchesLabels(required map[string]string) bool {
	if len(required) == 0 {
		return true
	}
	if len(w.Labels) == 0 {
		return false
	}
	for k, want := range required {
		got, ok := w.Labels[k]
		if !ok || got != want {
			return false
		}
	}
	return true
}

// SteerMessage captures mid-run checkpoint guidance sent to a running execution.
type SteerMessage struct {
	ID        string    `json:"id"`
	RunID     string    `json:"run_id"`
	Seq       int64     `json:"seq"`
	Author    string    `json:"author"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

// Validate checks structural invariants for a SteerMessage.
func (m SteerMessage) Validate() error {
	if !isValidEntityID(m.ID) {
		return errors.New("invalid steer message id")
	}
	if _, err := NewRunID(m.RunID); err != nil {
		return errors.New("invalid steer message run_id")
	}
	if m.Seq < 0 {
		return errors.New("steer message seq must be non-negative")
	}
	author := strings.TrimSpace(m.Author)
	if author == "" || hasASCIIControlChars(author) {
		return errors.New("steer message author must not be empty or contain control characters")
	}
	if strings.TrimSpace(m.Content) == "" || strings.ContainsRune(m.Content, '\x00') {
		return errors.New("steer message content must not be empty or contain NUL bytes")
	}
	if m.CreatedAt.IsZero() {
		return errors.New("steer message created_at must not be zero")
	}
	return nil
}

// CronSpec represents a parsed 5-field UTC cron schedule (minute hour dom month dow).
type CronSpec struct {
	minutes     [60]bool
	hours       [24]bool
	dom         [32]bool
	months      [13]bool
	dow         [7]bool
	domWildcard bool
	dowWildcard bool
}

// ParseCron parses a standard 5-field cron expression ("m h dom mon dow").
func ParseCron(expr string) (CronSpec, error) {
	if hasASCIIControlChars(expr) {
		return CronSpec{}, errors.New("cron expression contains control characters")
	}
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return CronSpec{}, errors.New("cron expression must have exactly 5 fields")
	}
	var spec CronSpec
	spec.domWildcard = strings.HasPrefix(fields[2], "*")
	spec.dowWildcard = strings.HasPrefix(fields[4], "*")

	minSet, err := parseCronField(fields[0], 0, 59, false)
	if err != nil {
		return CronSpec{}, errors.New("invalid cron minute field")
	}
	copy(spec.minutes[:], minSet)

	hourSet, err := parseCronField(fields[1], 0, 23, false)
	if err != nil {
		return CronSpec{}, errors.New("invalid cron hour field")
	}
	copy(spec.hours[:], hourSet)

	domSet, err := parseCronField(fields[2], 1, 31, false)
	if err != nil {
		return CronSpec{}, errors.New("invalid cron day-of-month field")
	}
	for i := 1; i <= 31; i++ {
		spec.dom[i] = domSet[i-1]
	}

	monSet, err := parseCronField(fields[3], 1, 12, false)
	if err != nil {
		return CronSpec{}, errors.New("invalid cron month field")
	}
	for i := 1; i <= 12; i++ {
		spec.months[i] = monSet[i-1]
	}

	dowSet, err := parseCronField(fields[4], 0, 6, true)
	if err != nil {
		return CronSpec{}, errors.New("invalid cron day-of-week field")
	}
	copy(spec.dow[:], dowSet)
	return spec, nil
}

func parseCronField(raw string, minVal, maxVal int, allowSundaySeven bool) ([]bool, error) {
	span := maxVal - minVal + 1
	out := make([]bool, span)
	effMax := maxVal
	if allowSundaySeven {
		effMax = 7
	}
	parts := strings.Split(raw, ",")
	for _, part := range parts {
		if part == "" {
			return nil, errors.New("empty cron list item")
		}
		base := part
		step := 1
		if left, right, hasStep := strings.Cut(part, "/"); hasStep {
			if left == "" || right == "" || strings.ContainsRune(right, '/') {
				return nil, errors.New("invalid cron step syntax")
			}
			parsedStep, err := strconv.Atoi(right)
			if err != nil || parsedStep <= 0 {
				return nil, errors.New("cron step must be positive integer")
			}
			step = parsedStep
			base = left
		}

		var rangeStart, rangeEnd int
		switch {
		case base == "*":
			rangeStart = minVal
			rangeEnd = maxVal
		case strings.ContainsRune(base, '-'):
			loStr, hiStr, ok := strings.Cut(base, "-")
			if !ok || loStr == "" || hiStr == "" || strings.ContainsRune(hiStr, '-') {
				return nil, errors.New("invalid cron range syntax")
			}
			lo, err1 := parseCronValue(loStr, minVal, effMax)
			hi, err2 := parseCronValue(hiStr, minVal, effMax)
			if err1 != nil || err2 != nil || lo > hi {
				return nil, errors.New("invalid cron range bounds")
			}
			rangeStart = lo
			rangeEnd = hi
		default:
			val, err := parseCronValue(base, minVal, effMax)
			if err != nil {
				return nil, err
			}
			rangeStart = val
			if strings.ContainsRune(part, '/') {
				rangeEnd = maxVal
				if val == 7 {
					rangeEnd = 7
				}
			} else {
				rangeEnd = val
			}
		}

		for v := rangeStart; v <= rangeEnd; {
			idx := v - minVal
			if allowSundaySeven && v == 7 {
				idx = 0
			}
			out[idx] = true
			if step > rangeEnd-v {
				break
			}
			v += step
		}
	}
	return out, nil
}

func parseCronValue(raw string, minVal, maxVal int) (int, error) {
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, err
	}
	if v < minVal || v > maxVal {
		return 0, errors.New("cron value out of bounds")
	}
	return v, nil
}

// Matches reports whether t (in UTC) satisfies the cron schedule.
func (c CronSpec) Matches(t time.Time) bool {
	utc := t.UTC()
	if !c.minutes[utc.Minute()] || !c.hours[utc.Hour()] || !c.months[int(utc.Month())] {
		return false
	}
	domMatch := c.dom[utc.Day()]
	dowMatch := c.dow[int(utc.Weekday())]
	// Standard cron ORs day-of-month and day-of-week when both are explicitly restricted.
	if !c.domWildcard && !c.dowWildcard {
		return domMatch || dowMatch
	}
	return domMatch && dowMatch
}

// Next returns the next UTC minute strictly after after that matches c.
func (c CronSpec) Next(after time.Time) (time.Time, bool) {
	if after.IsZero() {
		return time.Time{}, false
	}
	cursor := after.UTC().Truncate(time.Minute).Add(time.Minute)
	const maxMinutes = 4 * 366 * 24 * 60
	for i := 0; i < maxMinutes; i++ {
		if c.Matches(cursor) {
			return cursor, true
		}
		cursor = cursor.Add(time.Minute)
	}
	return time.Time{}, false
}

// MaxScheduleRepos bounds the repositories targeted by a single recurring schedule or fanout batch.
const MaxScheduleRepos = 64

// Schedule defines an opt-in recurring unattended chore schedule.
type Schedule struct {
	ID        string            `json:"id" yaml:"id"`
	Cron      string            `json:"cron" yaml:"cron"`
	Repos     []string          `json:"repos" yaml:"repos"`
	Mode      RunMode           `json:"mode" yaml:"mode"`
	Harness   string            `json:"harness" yaml:"harness"`
	Command   []string          `json:"command" yaml:"command"`
	Labels    map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	Enabled   bool              `json:"enabled" yaml:"enabled"`
	LastRunAt time.Time         `json:"last_run_at,omitzero" yaml:"last_run_at,omitempty"`
	CreatedAt time.Time         `json:"created_at" yaml:"created_at"`
}

// Validate checks structural invariants for a recurring Chore Schedule.
func (s Schedule) Validate() error {
	if _, err := NewScheduleID(s.ID); err != nil {
		return err
	}
	if _, err := ParseCron(s.Cron); err != nil {
		return err
	}
	if len(s.Repos) == 0 {
		return errors.New("schedule repos must not be empty")
	}
	if len(s.Repos) > MaxScheduleRepos {
		return errors.New("schedule repos exceeds maximum batch size")
	}
	seenRepos := make(map[string]bool, len(s.Repos))
	for _, repo := range s.Repos {
		trimmed := strings.TrimSpace(repo)
		if trimmed == "" || hasASCIIControlChars(repo) {
			return errors.New("schedule repo entry must not be blank or contain control characters")
		}
		if seenRepos[trimmed] {
			return errors.New("schedule repos must not contain duplicates")
		}
		seenRepos[trimmed] = true
	}
	if s.Mode != RunModeChore {
		return errors.New("schedule mode must be chore")
	}
	harness := strings.TrimSpace(s.Harness)
	if harness == "" || hasASCIIControlChars(harness) {
		return errors.New("schedule harness must not be empty or contain control characters")
	}
	if len(s.Command) == 0 || strings.TrimSpace(s.Command[0]) == "" {
		return errors.New("schedule command must not be empty")
	}
	for _, arg := range s.Command {
		if strings.ContainsRune(arg, '\x00') || hasASCIIControlChars(arg) {
			return errors.New("schedule command contains control characters")
		}
	}
	for k, v := range s.Labels {
		if strings.TrimSpace(k) == "" || hasASCIIControlChars(k) || hasASCIIControlChars(v) {
			return errors.New("schedule label contains invalid key or control characters")
		}
	}
	if s.CreatedAt.IsZero() {
		return errors.New("schedule created_at must not be zero")
	}
	return nil
}

// MCPServerSpec declaratively defines one host-allowlisted MCP backend without exposing secrets to sandboxes.
type MCPServerSpec struct {
	Name              string                           `json:"name" yaml:"name"`
	Transport         string                           `json:"transport" yaml:"transport"`
	Command           []string                         `json:"command,omitempty" yaml:"command,omitempty"`
	BaseURL           string                           `json:"base_url,omitempty" yaml:"base_url,omitempty"`
	AllowedTools      []string                         `json:"allowed_tools" yaml:"allowed_tools"`
	DefaultToolPolicy MCPToolPolicyDecision            `json:"default_tool_policy,omitempty" yaml:"default_tool_policy,omitempty"`
	ToolPolicies      map[string]MCPToolPolicyDecision `json:"tool_policies,omitempty" yaml:"tool_policies,omitempty"`
	AuthHeader        string                           `json:"auth_header,omitempty" yaml:"auth_header,omitempty"`
	APIKeyEnv         string                           `json:"api_key_env,omitempty" yaml:"api_key_env,omitempty"`
	EnvAllowlist      []string                         `json:"env_allowlist,omitempty" yaml:"env_allowlist,omitempty"`
}

// Validate checks strict allowlist and credential-isolation invariants for MCPServerSpec.
func (s MCPServerSpec) Validate() error {
	if !isValidEntityID(s.Name) {
		return errors.New("invalid mcp server name")
	}
	switch s.Transport {
	case "stdio":
		if len(s.Command) == 0 || strings.TrimSpace(s.Command[0]) == "" {
			return errors.New("stdio mcp server requires non-empty command")
		}
		for _, arg := range s.Command {
			if strings.ContainsRune(arg, '\x00') || hasASCIIControlChars(arg) {
				return errors.New("mcp server command contains control characters")
			}
		}
		if strings.TrimSpace(s.BaseURL) != "" {
			return errors.New("stdio mcp server must not set base_url")
		}
	case "http":
		if len(s.Command) > 0 {
			return errors.New("http mcp server must not set command")
		}
		parsed, err := url.Parse(s.BaseURL)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return errors.New("http mcp server base_url must use http or https with host")
		}
		if parsed.User != nil {
			return errors.New("http mcp server base_url must not contain userinfo")
		}
	default:
		return errors.New("mcp server transport must be stdio or http")
	}
	if len(s.AllowedTools) == 0 {
		return errors.New("mcp server allowed_tools must not be empty")
	}
	allowedSet := make(map[string]bool, len(s.AllowedTools))
	for _, tool := range s.AllowedTools {
		trimmed := strings.TrimSpace(tool)
		if trimmed == "" || hasASCIIControlChars(tool) || strings.ContainsRune(trimmed, '*') {
			return errors.New("mcp server allowed_tools entry is invalid")
		}
		allowedSet[trimmed] = true
	}
	if s.DefaultToolPolicy != "" && !s.DefaultToolPolicy.Valid() {
		return errors.New("mcp server default_tool_policy must be allow, ask, or deny")
	}
	for tool, dec := range s.ToolPolicies {
		trimmed := strings.TrimSpace(tool)
		if trimmed == "" || hasASCIIControlChars(tool) {
			return errors.New("mcp server tool_policies key is invalid")
		}
		if trimmed != "*" && !allowedSet[trimmed] {
			return errors.New("mcp server tool_policies references tool not in allowed_tools")
		}
		if !dec.Valid() {
			return errors.New("mcp server tool_policies decision must be allow, ask, or deny")
		}
	}
	if hasASCIIControlChars(s.AuthHeader) || strings.ContainsAny(s.AuthHeader, " \t:") {
		return errors.New("mcp server auth_header contains invalid characters")
	}
	if s.APIKeyEnv != "" && !isValidEnvVarName(s.APIKeyEnv) {
		return errors.New("mcp server api_key_env is invalid")
	}
	for _, envName := range s.EnvAllowlist {
		if !isValidEnvVarName(envName) {
			return errors.New("mcp server env_allowlist contains invalid variable name")
		}
	}
	return nil
}

func isValidEnvVarName(name string) bool {
	if strings.TrimSpace(name) == "" || hasASCIIControlChars(name) || strings.ContainsRune(name, '=') || strings.ContainsAny(name, " \t") {
		return false
	}
	return true
}

// MetricsSnapshot holds lightweight aggregate operational counts for Prometheus /metrics exposition.
type MetricsSnapshot struct {
	RunsByModeStatus    map[RunMode]map[RunStatus]int
	UsageRequests       int64
	UsageInputTokens    int64
	UsageOutputTokens   int64
	UsageEstimatedUSD   float64
	GateStats           GateStats
	PublicationsByState map[PublicationState]int
	SchedulesEnabled    int
	SchedulesDisabled   int
	QueuedJobsByState   map[string]int
	DBBytes             int64
	WALBytes            int64
	SchemaVersion       int
}

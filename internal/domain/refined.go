package domain

import (
	"errors"
	"path"
	"strings"
	"time"
)

func hasASCIIControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// isValidEntityID checks `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` with no "..".
func isValidEntityID(raw string) bool {
	if len(raw) == 0 || len(raw) > 64 || strings.Contains(raw, "..") {
		return false
	}
	first := raw[0]
	if (first < 'a' || first > 'z') && (first < 'A' || first > 'Z') && (first < '0' || first > '9') {
		return false
	}
	for i := 1; i < len(raw); i++ {
		b := raw[i]
		isAlnum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlnum && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

// RunID is a refinement type wrapping a validated non-empty run identifier.
type RunID struct {
	value string
}

// NewRunID validates raw as a safe run identifier (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, no "..").
func NewRunID(raw string) (RunID, error) {
	if !isValidEntityID(raw) {
		return RunID{}, errors.New("invalid run id")
	}
	return RunID{value: raw}, nil
}

// String returns the validated run identifier string.
func (id RunID) String() string {
	return id.value
}

// GateID is a refinement type wrapping a validated non-empty gate identifier.
type GateID struct {
	value string
}

// NewGateID validates raw as a safe gate identifier (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, no "..").
func NewGateID(raw string) (GateID, error) {
	if !isValidEntityID(raw) {
		return GateID{}, errors.New("invalid gate id")
	}
	return GateID{value: raw}, nil
}

// String returns the validated gate identifier string.
func (id GateID) String() string {
	return id.value
}

// WorkerID is a refinement type wrapping a validated non-empty outbound worker identifier.
type WorkerID struct {
	value string
}

// NewWorkerID validates raw as a safe worker identifier (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, no "..").
func NewWorkerID(raw string) (WorkerID, error) {
	if !isValidEntityID(raw) {
		return WorkerID{}, errors.New("invalid worker id")
	}
	return WorkerID{value: raw}, nil
}

// String returns the validated worker identifier string.
func (id WorkerID) String() string {
	return id.value
}

// ScheduleID is a refinement type wrapping a validated non-empty cron schedule identifier.
type ScheduleID struct {
	value string
}

// NewScheduleID validates raw as a safe schedule identifier (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, no "..").
func NewScheduleID(raw string) (ScheduleID, error) {
	if !isValidEntityID(raw) {
		return ScheduleID{}, errors.New("invalid schedule id")
	}
	return ScheduleID{value: raw}, nil
}

// String returns the validated schedule identifier string.
func (id ScheduleID) String() string {
	return id.value
}

// TriggerID is a refinement type wrapping a validated non-empty trigger or delivery identifier.
type TriggerID struct {
	value string
}

// NewTriggerID validates raw as a safe trigger identifier (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, no "..").
func NewTriggerID(raw string) (TriggerID, error) {
	if !isValidEntityID(raw) {
		return TriggerID{}, errors.New("invalid trigger id")
	}
	return TriggerID{value: raw}, nil
}

// String returns the validated trigger identifier string.
func (id TriggerID) String() string {
	return id.value
}

// SafeRelPath is a refinement type wrapping a repo-relative path that excludes
// traversal, control characters, backslashes, and restricted `.git`/`.mcp.json` segments.
type SafeRelPath struct {
	value string
}

// NewSafeRelPath validates raw as a repository-relative safe path.
func NewSafeRelPath(raw string) (SafeRelPath, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasASCIIControlChars(raw) {
		return SafeRelPath{}, errors.New("path must not be empty or contain control characters")
	}
	if strings.HasPrefix(trimmed, "/") || strings.ContainsRune(trimmed, '\\') {
		return SafeRelPath{}, errors.New("path must be a relative slash path")
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(trimmed, "..") {
		return SafeRelPath{}, errors.New("path must stay within repository root")
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if strings.EqualFold(seg, ".git") || strings.EqualFold(seg, ".mcp.json") || seg == ".." {
			return SafeRelPath{}, errors.New("path references restricted segment")
		}
	}
	return SafeRelPath{value: cleaned}, nil
}

// String returns the cleaned repository-relative path.
func (p SafeRelPath) String() string {
	return p.value
}

// ValidPolicy is a refinement type wrapping a validated Craft or Chore Policy.
type ValidPolicy struct {
	policy Policy
}

// NewValidPolicy constructs a ValidPolicy after enforcing Policy invariants
// (including zero limits in Craft Mode).
func NewValidPolicy(p Policy) (ValidPolicy, error) {
	if err := p.Validate(); err != nil {
		return ValidPolicy{}, err
	}
	return ValidPolicy{policy: p}, nil
}

// CraftPolicy returns the unlimited interactive Craft Mode ValidPolicy.
func CraftPolicy() ValidPolicy {
	return ValidPolicy{policy: Policy{Mode: RunModeCraft}}
}

// ChorePolicy constructs a ValidPolicy for unattended Chore Mode with circuit breakers.
func ChorePolicy(maxDuration time.Duration, maxRequests int, maxSpendUSD float64) (ValidPolicy, error) {
	return NewValidPolicy(Policy{
		Mode:        RunModeChore,
		MaxDuration: maxDuration,
		MaxRequests: maxRequests,
		MaxSpendUSD: maxSpendUSD,
	})
}

// Policy returns the underlying validated Policy value.
func (vp ValidPolicy) Policy() Policy {
	return vp.policy
}

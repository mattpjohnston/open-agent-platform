package domain

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	// MinSandboxMemoryMB matches Docker's minimum supported container memory limit (6 MB).
	MinSandboxMemoryMB = 6
	// MaxSandboxMemoryMB bounds container memory caps to 1 TiB so MB-to-byte conversions never overflow.
	MaxSandboxMemoryMB = 1 << 20
	// MinSandboxCPUs matches the Linux CFS minimum quota granularity (0.01 CPU = 1ms / 100ms).
	MinSandboxCPUs = 0.01
	// MaxSandboxCPUs bounds container CPU caps to prevent float-to-nanocpu overflow.
	MaxSandboxCPUs = 1024.0
	// MaxSandboxVerifyTimeout bounds per-verify command timeout caps.
	MaxSandboxVerifyTimeout = 24 * time.Hour
)

// SandboxResourceCaps bounds container memory, CPU quota, and post-run verify timeout.
// Zero values indicate an unset dimension (inheriting the host ceiling or runner default).
// Container resource caps are strictly separate from inference Policy limits so Craft Mode
// always retains zero inference duration, request, or spend limits.
type SandboxResourceCaps struct {
	MemoryMB      int           `json:"memory_mb,omitempty" yaml:"memory_mb,omitempty"`
	CPUs          float64       `json:"cpus,omitempty" yaml:"cpus,omitempty"`
	VerifyTimeout time.Duration `json:"verify_timeout,omitempty" yaml:"verify_timeout,omitempty"`
}

// Validate checks bounds, finiteness, and overflow safety for SandboxResourceCaps.
func (c SandboxResourceCaps) Validate() error {
	if c.MemoryMB < 0 {
		return errors.New("sandbox memory_mb must be non-negative")
	}
	if c.MemoryMB > 0 && (c.MemoryMB < MinSandboxMemoryMB || c.MemoryMB > MaxSandboxMemoryMB) {
		return errors.New("sandbox memory_mb is out of supported bounds")
	}
	if math.IsNaN(c.CPUs) || math.IsInf(c.CPUs, 0) || math.Signbit(c.CPUs) {
		return errors.New("sandbox cpus must be finite and non-negative")
	}
	if c.CPUs > 0 {
		if c.CPUs < MinSandboxCPUs || c.CPUs > MaxSandboxCPUs {
			return errors.New("sandbox cpus is out of supported bounds")
		}
		if _, frac, hasDot := strings.Cut(strconv.FormatFloat(c.CPUs, 'f', -1, 64), "."); hasDot && len(frac) > 9 {
			return errors.New("sandbox cpus exceeds docker nanocpu precision")
		}
	}
	if c.VerifyTimeout < 0 || c.VerifyTimeout > MaxSandboxVerifyTimeout {
		return errors.New("sandbox verify_timeout is out of supported bounds")
	}
	return nil
}

// FormatDockerMemory formats MemoryMB as a Docker --memory flag argument (e.g. "512m"),
// returning "" when unset.
func (c SandboxResourceCaps) FormatDockerMemory() string {
	if c.MemoryMB <= 0 {
		return ""
	}
	return strconv.Itoa(c.MemoryMB) + "m"
}

// FormatDockerCPUs formats CPUs as a fixed-point Docker --cpus flag argument (e.g. "1.5"),
// returning "" when unset.
func (c SandboxResourceCaps) FormatDockerCPUs() string {
	if c.CPUs <= 0 || math.IsNaN(c.CPUs) || math.IsInf(c.CPUs, 0) {
		return ""
	}
	return strconv.FormatFloat(c.CPUs, 'f', -1, 64)
}

// ParseVerifyTimeout parses a declarative verify_timeout duration string (e.g. "5m", "90s").
// An empty string represents an unset timeout (0, nil). Non-empty values must parse as a
// positive duration within MaxSandboxVerifyTimeout without control characters.
func ParseVerifyTimeout(raw string) (time.Duration, error) {
	if raw == "" {
		return 0, nil
	}
	if hasASCIIControlChars(raw) {
		return 0, errors.New("verify_timeout contains control characters")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, errors.New("verify_timeout must not be blank")
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, errors.New("verify_timeout must be a valid Go duration")
	}
	if d <= 0 || d > MaxSandboxVerifyTimeout {
		return 0, errors.New("verify_timeout must be positive and within supported bounds")
	}
	return d, nil
}

// TightenSandboxResourceCaps monotonically composes a host/worker ceiling with a requested
// resource cap set by taking the stricter (smallest positive) limit on every dimension.
// Both inputs are validated fail-closed so invalid caps never pass through.
func TightenSandboxResourceCaps(ceiling, requested SandboxResourceCaps) (SandboxResourceCaps, error) {
	if err := ceiling.Validate(); err != nil {
		return SandboxResourceCaps{}, err
	}
	if err := requested.Validate(); err != nil {
		return SandboxResourceCaps{}, err
	}
	return SandboxResourceCaps{
		MemoryMB:      minPositive(ceiling.MemoryMB, requested.MemoryMB),
		CPUs:          minPositive(ceiling.CPUs, requested.CPUs),
		VerifyTimeout: minPositive(ceiling.VerifyTimeout, requested.VerifyTimeout),
	}, nil
}

func minPositive[T ~int | ~int64 | ~float64](a, b T) T {
	switch {
	case a <= 0:
		return b
	case b <= 0:
		return a
	case a < b:
		return a
	default:
		return b
	}
}

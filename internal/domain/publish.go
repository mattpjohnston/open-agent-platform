package domain

import (
	"errors"
	"strings"
)

// VerifyEvidence captures immutable proof of credential-free offline patch verification.
type VerifyEvidence struct {
	Runner      string `json:"runner,omitempty"`
	BaseCommit  string `json:"base_commit,omitempty"`
	PatchSHA256 string `json:"patch_sha256,omitempty"`
	Command     string `json:"command,omitempty"`
	Verified    bool   `json:"verified"`
}

// Validate checks structural invariants for VerifyEvidence.
func (e VerifyEvidence) Validate() error {
	if hasASCIIControlChars(e.Runner) || hasASCIIControlChars(e.BaseCommit) || hasASCIIControlChars(e.PatchSHA256) {
		return errors.New("verify evidence contains unsafe control characters")
	}
	if strings.ContainsRune(e.Command, '\x00') {
		return errors.New("verify evidence command contains NUL byte")
	}
	if e.PatchSHA256 != "" && !IsHexSHA256(e.PatchSHA256) {
		return errors.New("verify evidence patch_sha256 must be a 64-char lowercase hex sha256")
	}
	if e.Verified {
		if strings.TrimSpace(e.Runner) == "" {
			return errors.New("verified evidence must record runner")
		}
		if strings.TrimSpace(e.BaseCommit) == "" {
			return errors.New("verified evidence must record base_commit")
		}
		if !IsHexSHA256(e.PatchSHA256) {
			return errors.New("verified evidence must record patch_sha256")
		}
		if strings.TrimSpace(e.Command) == "" {
			return errors.New("verified evidence must record command")
		}
	}
	return nil
}

// IsHexSHA256 reports whether s is a 64-character lowercase hexadecimal SHA-256 digest.
func IsHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isHex := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')
		if !isHex {
			return false
		}
	}
	return true
}

// TightenPacingBudget composes two optional PacingBudgets monotonically by taking
// the stricter (smallest positive) limit for each dimension so caller options can
// never weaken a trusted base-branch .oap.yaml budget.
func TightenPacingBudget(a, b *PacingBudget) *PacingBudget {
	if a == nil && b == nil {
		return nil
	}
	if a == nil {
		cp := *b
		return &cp
	}
	if b == nil {
		cp := *a
		return &cp
	}
	return &PacingBudget{
		MaxPendingPerHuman:        minPositiveInt(a.MaxPendingPerHuman, b.MaxPendingPerHuman),
		MaxOutboundPerChannelHour: minPositiveInt(a.MaxOutboundPerChannelHour, b.MaxOutboundPerChannelHour),
	}
}

func minPositiveInt(a, b int) int {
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

// MergeDeniedPaths returns the deduplicated union of denied path glob lists while
// preserving order so caller options can never weaken base-branch denials.
func MergeDeniedPaths(lists ...[]string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, list := range lists {
		for _, raw := range list {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			if _, ok := seen[trimmed]; ok {
				continue
			}
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	return out
}

// ComposeVerifyCommands returns the ordered deduplicated list of non-empty verification
// commands so caller --verify overrides remain strictly additive on top of base-branch
// .oap.yaml verify checks.
func ComposeVerifyCommands(cmds ...string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, raw := range cmds {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

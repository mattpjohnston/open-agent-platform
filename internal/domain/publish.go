package domain

import (
	"errors"
	"sort"
	"strconv"
	"strings"
)

// GateAction identifies the exact privileged operation authorized by a Gate.
type GateAction string

const (
	GateActionSpawn   GateAction = "spawn"
	GateActionPublish GateAction = "publish"
	GateActionBench   GateAction = "bench"
)

// Valid reports whether a is a known GateAction.
func (a GateAction) Valid() bool {
	return a == GateActionSpawn || a == GateActionPublish || a == GateActionBench
}

// PublishIntent binds a publish approval gate to the exact patch, base commit,
// target repository/branch/draft mode, publisher, and effective policy digest.
// Any change to any bound field invalidates prior approvals.
type PublishIntent struct {
	RunID           string     `json:"run_id"`
	Action          GateAction `json:"action"`
	GateKind        GateKind   `json:"gate_kind"`
	PatchSHA256     string     `json:"patch_sha256"`
	BaseCommit      string     `json:"base_commit"`
	Publisher       string     `json:"publisher"`
	CanonicalTarget string     `json:"canonical_target"`
	HeadBranch      string     `json:"head_branch"`
	BaseBranch      string     `json:"base_branch"`
	Title           string     `json:"title,omitempty"`
	Body            string     `json:"body,omitempty"`
	Draft           bool       `json:"draft"`
	PolicyDigest    string     `json:"policy_digest"`
}

// Validate checks structural invariants for a PublishIntent.
func (i PublishIntent) Validate() error {
	if _, err := NewRunID(i.RunID); err != nil {
		return errors.New("publish intent run_id is invalid")
	}
	if i.Action != GateActionPublish {
		return errors.New("publish intent action must be publish")
	}
	if i.GateKind != "" && !i.GateKind.Valid() {
		return errors.New("publish intent gate_kind is invalid")
	}
	if !IsHexSHA256(i.PatchSHA256) {
		return errors.New("publish intent patch_sha256 must be a 64-char lowercase hex sha256")
	}
	if strings.TrimSpace(i.BaseCommit) == "" || hasASCIIControlChars(i.BaseCommit) {
		return errors.New("publish intent base_commit must be non-empty")
	}
	if strings.TrimSpace(i.Publisher) == "" || hasASCIIControlChars(i.Publisher) {
		return errors.New("publish intent publisher must be non-empty")
	}
	if strings.TrimSpace(i.CanonicalTarget) == "" || hasASCIIControlChars(i.CanonicalTarget) {
		return errors.New("publish intent canonical_target must be non-empty")
	}
	if strings.TrimSpace(i.HeadBranch) == "" || hasASCIIControlChars(i.HeadBranch) {
		return errors.New("publish intent head_branch must be non-empty")
	}
	if strings.TrimSpace(i.BaseBranch) == "" || hasASCIIControlChars(i.BaseBranch) {
		return errors.New("publish intent base_branch must be non-empty")
	}
	if strings.ContainsRune(i.Title, '\x00') || strings.ContainsRune(i.Body, '\x00') {
		return errors.New("publish intent title/body contains NUL byte")
	}
	if !IsHexSHA256(i.PolicyDigest) {
		return errors.New("publish intent policy_digest must be a 64-char lowercase hex sha256")
	}
	return nil
}

// CanonicalString returns an unambiguous canonical representation of PublishIntent
// suitable for SHA-256 digest computation outside internal/domain.
func (i PublishIntent) CanonicalString() string {
	var b strings.Builder
	b.WriteString("v1\n")
	writeQuotedKV(&b, "run_id", i.RunID)
	writeQuotedKV(&b, "action", string(i.Action))
	writeQuotedKV(&b, "gate_kind", string(i.GateKind))
	writeQuotedKV(&b, "patch_sha256", i.PatchSHA256)
	writeQuotedKV(&b, "base_commit", i.BaseCommit)
	writeQuotedKV(&b, "publisher", i.Publisher)
	writeQuotedKV(&b, "canonical_target", i.CanonicalTarget)
	writeQuotedKV(&b, "head_branch", i.HeadBranch)
	writeQuotedKV(&b, "base_branch", i.BaseBranch)
	writeQuotedKV(&b, "title", i.Title)
	writeQuotedKV(&b, "body", i.Body)
	writeQuotedKV(&b, "draft", strconv.FormatBool(i.Draft))
	writeQuotedKV(&b, "policy_digest", i.PolicyDigest)
	return b.String()
}

// CanonicalPublishPolicyString produces an unambiguous canonical encoding of the
// effective publish policy (mode, allowlist layers, denied paths, verify commands,
// and Chore-only window/pacing rules) for SHA-256 digest computation.
func CanonicalPublishPolicyString(
	mode RunMode,
	allowLayers [][]string,
	denied []string,
	verifyCmds []string,
	windows []*PublishWindow,
	budget *PacingBudget,
) string {
	var b strings.Builder
	b.WriteString("policy.v1\n")
	writeQuotedKV(&b, "mode", string(mode))

	layerIdx := 0
	for _, layer := range allowLayers {
		norm := sortedUniqueTrimmed(layer)
		if len(norm) == 0 {
			continue
		}
		layerIdx++
		for _, p := range norm {
			writeQuotedKV(&b, "allow."+strconv.Itoa(layerIdx), p)
		}
	}
	for _, p := range sortedUniqueTrimmed(denied) {
		writeQuotedKV(&b, "deny", p)
	}
	for _, c := range ComposeVerifyCommands(verifyCmds...) {
		writeQuotedKV(&b, "verify", c)
	}
	if mode == RunModeChore {
		winIdx := 0
		for _, w := range windows {
			if w == nil {
				continue
			}
			winIdx++
			days := sortedUniqueLower(w.Days)
			writeQuotedKV(&b, "window."+strconv.Itoa(winIdx),
				strings.TrimSpace(w.Timezone)+"|"+strings.Join(days, ",")+"|"+strings.TrimSpace(w.Start)+"|"+strings.TrimSpace(w.End))
		}
		if budget != nil {
			writeQuotedKV(&b, "pacing.max_pending", strconv.Itoa(budget.MaxPendingPerHuman))
			writeQuotedKV(&b, "pacing.max_outbound", strconv.Itoa(budget.MaxOutboundPerChannelHour))
		}
	}
	return b.String()
}

func writeQuotedKV(b *strings.Builder, k, v string) {
	b.WriteString(k)
	b.WriteByte('=')
	b.WriteString(strconv.Quote(v))
	b.WriteByte('\n')
}

func sortedUniqueTrimmed(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func sortedUniqueLower(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		t := strings.ToLower(strings.TrimSpace(s))
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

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

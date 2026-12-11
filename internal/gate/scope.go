// Package gate implements deterministic diff path-scope contracts, PacingBudget
// backpressure, active-hours publish_window checks, and typed governance queues.
package gate

import (
	"bytes"
	"path"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const maxScopePatchBytes = 16 << 20

// ScopeReport summarizes every file touched by a patch and any scope or deny violations.
type ScopeReport struct {
	Allowed    bool     `json:"allowed"`
	Files      []string `json:"files"`
	OutOfScope []string `json:"out_of_scope,omitempty"`
	Denied     []string `json:"denied,omitempty"`
}

// EvaluateDiffScope extracts every path touched by patch (failing closed on unsafe diffs,
// non-regular file modes, .git/.mcp.json, traversal, or binary patches) and enforces
// deniedPaths > allowedPaths scope semantics.
func EvaluateDiffScope(patch []byte, allowedPaths, deniedPaths []string) (ScopeReport, error) {
	if len(patch) > maxScopePatchBytes {
		return ScopeReport{}, security.InvalidInputError("diff patch exceeds size limit")
	}
	if len(bytes.TrimSpace(patch)) == 0 {
		return ScopeReport{}, security.InvalidInputError("diff patch must not be empty")
	}
	if bytes.Contains(patch, []byte{0}) {
		return ScopeReport{}, security.PathDeniedError("diff contains NUL byte")
	}

	allowedPats, err := normalizeGlobPatterns(allowedPaths)
	if err != nil {
		return ScopeReport{}, err
	}
	deniedPats, err := normalizeGlobPatterns(deniedPaths)
	if err != nil {
		return ScopeReport{}, err
	}

	files, err := security.ExtractSafeDiffFiles(string(patch))
	if err != nil {
		return ScopeReport{}, err
	}
	if len(files) == 0 {
		return ScopeReport{}, security.InvalidInputError("diff modifies no repository files")
	}

	var denied, outOfScope []string
	for _, f := range files {
		if matchesAnyGlob(deniedPats, f) {
			denied = append(denied, f)
			continue
		}
		if len(allowedPats) > 0 && !matchesAnyGlob(allowedPats, f) {
			outOfScope = append(outOfScope, f)
		}
	}

	report := ScopeReport{
		Allowed:    len(denied) == 0 && len(outOfScope) == 0,
		Files:      files,
		OutOfScope: outOfScope,
		Denied:     denied,
	}
	if len(denied) > 0 {
		return report, security.PathDeniedError("diff touches denied path")
	}
	if len(outOfScope) > 0 {
		return report, security.PathDeniedError("diff touches path outside allowed_paths")
	}
	return report, nil
}

func normalizeGlobPatterns(rawPatterns []string) ([]string, error) {
	if len(rawPatterns) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(rawPatterns))
	for _, raw := range rawPatterns {
		if security.HasASCIIControlBytes(raw) {
			return nil, security.InvalidInputError("scope pattern contains control characters")
		}
		p := strings.TrimSpace(raw)
		if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') || strings.Contains(p, "//") {
			return nil, security.InvalidInputError("scope pattern must be a clean relative glob")
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "" || seg == ".." {
				return nil, security.InvalidInputError("scope pattern contains invalid path segment")
			}
		}
		cleaned := path.Clean(p)
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
			return nil, security.InvalidInputError("scope pattern escapes repository root")
		}
		out = append(out, cleaned)
	}
	return out, nil
}

func matchesAnyGlob(patterns []string, target string) bool {
	for _, p := range patterns {
		if matchGlob(p, target) {
			return true
		}
	}
	return false
}

// matchGlob matches POSIX path target against glob pattern supporting '**', '*', and '?'
// strictly in polynomial time using a greedy single-wildcard-segment backtrack.
func matchGlob(pattern, target string) bool {
	pSegs := strings.Split(pattern, "/")
	tSegs := strings.Split(target, "/")

	pi, ti := 0, 0
	lastDoubleStar := -1
	nextTarget := 0

	for ti < len(tSegs) {
		switch {
		case pi < len(pSegs) && pSegs[pi] == "**":
			lastDoubleStar = pi
			nextTarget = ti
			pi++
		case pi < len(pSegs) && matchSegmentGlob(pSegs[pi], tSegs[ti]):
			pi++
			ti++
		case lastDoubleStar != -1:
			nextTarget++
			ti = nextTarget
			pi = lastDoubleStar + 1
		default:
			return false
		}
	}
	for pi < len(pSegs) && pSegs[pi] == "**" {
		pi++
	}
	return pi == len(pSegs)
}

func matchSegmentGlob(pattern, seg string) bool {
	pi, si := 0, 0
	starIdx := -1
	matchIdx := 0

	for si < len(seg) {
		switch {
		case pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == seg[si]):
			pi++
			si++
		case pi < len(pattern) && pattern[pi] == '*':
			starIdx = pi
			matchIdx = si
			pi++
		case starIdx != -1:
			matchIdx++
			si = matchIdx
			pi = starIdx + 1
		default:
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

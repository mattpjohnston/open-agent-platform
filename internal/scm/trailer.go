package scm

import (
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	// SessionTrailerKey is the standard Git trailer key linking commits to OAP sessions.
	SessionTrailerKey = "OAP-Session-ID"
	// DisableSessionTrailerEnv opts out of automatic OAP-Session-ID commit trailers when truthy.
	DisableSessionTrailerEnv = "OAP_DISABLE_SESSION_TRAILER"
)

// IsSessionTrailerDisabled reports whether automatic OAP-Session-ID commit trailers are disabled
// via explicit request/config boolean or OAP_DISABLE_SESSION_TRAILER environment variable.
func IsSessionTrailerDisabled(explicitDisabled bool, lookupEnv func(string) string) bool {
	if explicitDisabled {
		return true
	}
	if lookupEnv == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(lookupEnv(DisableSessionTrailerEnv))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// FormatCommitMessageWithSessionTrailer appends an "OAP-Session-ID: <sessionID>" Git trailer
// to msg unless disabled, sessionID is empty/invalid, or an OAP-Session-ID trailer is already
// present. Preserves standard Git trailer block spacing (attaching directly to an existing
// trailing trailer block, or inserting a blank line before starting a new trailer block)
// while keeping trailing "#" comments, "---" patch dividers, and "# -+ >8 -+" scissor blocks
// intact after the trailer block.
func FormatCommitMessageWithSessionTrailer(msg, sessionID string, disabled bool) string {
	norm := strings.TrimRight(strings.ReplaceAll(msg, "\r\n", "\n"), "\n")
	if disabled {
		return norm
	}
	sid := strings.TrimSpace(sessionID)
	if sid == "" || security.HasASCIIControlBytes(sid) || strings.ContainsAny(sid, " \t\r\n") {
		return norm
	}
	trailerLine := SessionTrailerKey + ": " + sid
	if strings.TrimSpace(norm) == "" {
		return trailerLine
	}

	lines := strings.Split(norm, "\n")
	head, suffix := splitCommitMessageSuffix(lines)
	if len(head) == 0 {
		if len(suffix) == 0 {
			return trailerLine
		}
		return trailerLine + "\n" + strings.Join(suffix, "\n")
	}

	lastParaStart := len(head)
	for i := len(head) - 1; i >= 0; i-- {
		if strings.TrimSpace(head[i]) == "" {
			break
		}
		lastParaStart = i
	}
	lastPara := head[lastParaStart:]

	// Only classify lastPara as an existing trailer block when preceded by a blank line
	// so single-line Conventional Commit subjects ("feat: ...", "oap: ...") are never
	// mistaken for trailer blocks. Still preserve idempotency for a standalone trailer block
	// that already contains OAP-Session-ID.
	hasBlankBefore := lastParaStart > 0 && strings.TrimSpace(head[lastParaStart-1]) == ""
	if lastParaStart == 0 && allGitTrailerLines(lastPara) && hasSessionTrailer(lastPara) {
		return norm
	}
	isTrailerBlock := hasBlankBefore && allGitTrailerLines(lastPara)
	if isTrailerBlock {
		if hasSessionTrailer(lastPara) {
			return norm
		}
		return joinCommitHeadAndSuffix(append(append([]string(nil), head...), trailerLine), suffix)
	}

	return joinCommitHeadAndSuffix(append(append([]string(nil), head...), "", trailerLine), suffix)
}

func splitCommitMessageSuffix(lines []string) (head, suffix []string) {
	firstNonBlank := -1
	for i, ln := range lines {
		if strings.TrimSpace(ln) != "" {
			firstNonBlank = i
			break
		}
	}
	if firstNonBlank < 0 {
		return nil, nil
	}
	suffixStart := len(lines)
	for i, ln := range lines {
		// Never treat the commit subject/title (first non-blank line) as a trailing divider/scissor.
		if i <= firstNonBlank {
			continue
		}
		if isGitScissorLine(ln) || isGitPatchDividerLine(ln) {
			suffixStart = i
			break
		}
	}
	if suffixStart == len(lines) {
		// Trim trailing blank and whitespace-only lines at end of message when there is
		// no trailing patch divider or scissor block.
		end := len(lines)
		for end > firstNonBlank+1 && strings.TrimSpace(lines[end-1]) == "" {
			end--
		}
		lines = lines[:end]
		suffixStart = end
	}
	// Preserve any trailing "#" comment block and blank/whitespace lines directly preceding
	// the trailing comment or divider/scissor suffix, NEVER peeling the commit subject/title.
	for suffixStart > firstNonBlank+1 {
		prev := lines[suffixStart-1]
		if strings.HasPrefix(prev, "#") || strings.TrimSpace(prev) == "" {
			suffixStart--
			continue
		}
		break
	}
	return lines[:suffixStart], lines[suffixStart:]
}

func joinCommitHeadAndSuffix(head, suffix []string) string {
	if len(suffix) == 0 {
		return strings.Join(head, "\n")
	}
	combined := make([]string, 0, len(head)+len(suffix))
	combined = append(combined, head...)
	combined = append(combined, suffix...)
	return strings.Join(combined, "\n")
}

func hasSessionTrailer(lines []string) bool {
	for _, ln := range lines {
		if key, ok := parseGitTrailerKey(ln); ok && strings.EqualFold(key, SessionTrailerKey) {
			return true
		}
	}
	return false
}

func isGitPatchDividerLine(line string) bool {
	return strings.TrimRight(line, " \t") == "---"
}

func isGitScissorLine(line string) bool {
	if !strings.HasPrefix(line, "#") {
		return false
	}
	rest := strings.TrimSpace(line[1:])
	before, after, ok := strings.Cut(rest, ">8")
	if !ok {
		before, after, ok = strings.Cut(rest, "8<")
		if !ok {
			return false
		}
	}
	return isAllDashes(strings.TrimSpace(before)) && isAllDashes(strings.TrimSpace(after))
}

func isAllDashes(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '-' {
			return false
		}
	}
	return true
}

func isGitTrailerContinuationLine(line string) bool {
	return (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) && strings.TrimSpace(line) != ""
}

func allGitTrailerLines(lines []string) bool {
	if len(lines) == 0 {
		return false
	}
	seenTrailer := false
	for _, ln := range lines {
		if isGitTrailerContinuationLine(ln) {
			if !seenTrailer {
				return false
			}
			continue
		}
		if _, ok := parseGitTrailerKey(ln); !ok {
			return false
		}
		seenTrailer = true
	}
	return seenTrailer
}

func parseGitTrailerKey(line string) (string, bool) {
	key, val, ok := strings.Cut(line, ":")
	if !ok || key == "" || strings.TrimSpace(val) == "" {
		return "", false
	}
	if !strings.HasPrefix(val, " ") && !strings.HasPrefix(val, "\t") {
		return "", false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' {
			return "", false
		}
	}
	return key, true
}

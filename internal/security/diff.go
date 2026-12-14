package security

import (
	"path"
	"sort"
	"strconv"
	"strings"
)

type diffPathKind uint8

const (
	diffPathGit diffPathKind = iota
	diffPathRepoRelative
)

// ExtractSafeDiffFiles validates unified/git diff syntax, rejects binary
// patches, forbidden paths (.git, .mcp.json, traversal, absolute paths,
// non-regular file modes such as symlinks/gitlinks/special files), control
// bytes, NUL bytes, and truncated or malformed hunks, returning the sorted
// unique repository-relative file paths touched by the diff.
func ExtractSafeDiffFiles(diffText string) ([]string, error) {
	if strings.ContainsRune(diffText, '\x00') {
		return nil, PathDeniedError("diff contains NUL byte")
	}

	fileSet := make(map[string]struct{})
	addFile := func(clean string) {
		if clean != "" {
			fileSet[clean] = struct{}{}
		}
	}

	var oldRem, newRem int
	var sawOldHeader, hunkAllowed bool
	var activeGitPaths map[string]bool
	for _, rawLine := range strings.Split(diffText, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if oldRem > 0 || newRem > 0 {
			if strings.HasPrefix(line, "diff --git ") {
				return nil, PathDeniedError("diff contains truncated hunk")
			}
			switch {
			case line == "" || strings.HasPrefix(line, " "):
				if oldRem == 0 || newRem == 0 {
					return nil, PathDeniedError("diff contains malformed hunk context line")
				}
				oldRem--
				newRem--
			case strings.HasPrefix(line, "-"):
				if oldRem == 0 {
					return nil, PathDeniedError("diff contains extra removal line in hunk")
				}
				oldRem--
			case strings.HasPrefix(line, "+"):
				if newRem == 0 {
					return nil, PathDeniedError("diff contains extra addition line in hunk")
				}
				newRem--
			case strings.HasPrefix(line, "\\ "):
			default:
				return nil, PathDeniedError("diff contains malformed hunk line")
			}
			if oldRem == 0 && newRem == 0 {
				activeGitPaths = nil
			}
			continue
		}

		// Outside hunks, enforce a strict column-0 allowlist of canonical git/unified diff headers.
		switch {
		case line == "":
			sawOldHeader, hunkAllowed, activeGitPaths = false, false, nil
		case hunkAllowed && strings.HasPrefix(line, "\\ "):
			if HasASCIIControlBytes(line) {
				return nil, PathDeniedError("diff contains control characters")
			}
		case strings.HasPrefix(line, "diff --git "):
			sawOldHeader, hunkAllowed = false, false
			paths, err := parseDiffGitPaths(strings.TrimPrefix(line, "diff --git "))
			if err != nil {
				return nil, err
			}
			activeGitPaths = make(map[string]bool, len(paths))
			for _, p := range paths {
				addFile(p)
				activeGitPaths[p] = true
			}
		case strings.HasPrefix(line, "@@ "):
			if !hunkAllowed {
				return nil, PathDeniedError("diff contains invalid hunk header")
			}
			oc, nc, ok := parseUnifiedHunkCounts(line)
			if !ok {
				return nil, PathDeniedError("diff contains invalid hunk header")
			}
			oldRem, newRem = oc, nc
		case line == "GIT binary patch" || strings.HasPrefix(line, "Binary files "):
			return nil, PathDeniedError("diff contains unscannable binary patch")
		case hasDiffModePrefix(line):
			if hasForbiddenDiffModeLine(line) {
				return nil, SymlinkBlockedError("diff_forbidden_mode")
			}
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "index "):
			if hasForbiddenDiffModeLine(line) {
				return nil, SymlinkBlockedError("diff_forbidden_mode")
			}
			if !isValidGitIndexHeader(line) {
				return nil, PathDeniedError("diff contains invalid index header")
			}
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "similarity index ") || strings.HasPrefix(line, "dissimilarity index "):
			if !isValidSimilarityHeader(line) {
				return nil, PathDeniedError("diff contains invalid similarity header")
			}
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "rename from "):
			p, err := cleanDiffPath(strings.TrimPrefix(line, "rename from "), diffPathRepoRelative)
			if err != nil {
				return nil, err
			}
			addFile(p)
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "rename to "):
			p, err := cleanDiffPath(strings.TrimPrefix(line, "rename to "), diffPathRepoRelative)
			if err != nil {
				return nil, err
			}
			addFile(p)
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "copy from "):
			p, err := cleanDiffPath(strings.TrimPrefix(line, "copy from "), diffPathRepoRelative)
			if err != nil {
				return nil, err
			}
			addFile(p)
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "copy to "):
			p, err := cleanDiffPath(strings.TrimPrefix(line, "copy to "), diffPathRepoRelative)
			if err != nil {
				return nil, err
			}
			addFile(p)
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "---\t"):
			paths, err := parseUnifiedHeaderPaths(line[3:], activeGitPaths)
			if err != nil {
				return nil, err
			}
			for _, p := range paths {
				addFile(p)
			}
			sawOldHeader = true
			hunkAllowed = false
		case strings.HasPrefix(line, "+++ ") || strings.HasPrefix(line, "+++\t"):
			paths, err := parseUnifiedHeaderPaths(line[3:], activeGitPaths)
			if err != nil {
				return nil, err
			}
			for _, p := range paths {
				addFile(p)
			}
			hunkAllowed = sawOldHeader
			sawOldHeader = false
			activeGitPaths = nil
		default:
			return nil, PathDeniedError("diff contains unsupported header line")
		}
	}
	if oldRem > 0 || newRem > 0 {
		return nil, PathDeniedError("diff contains truncated hunk")
	}

	files := make([]string, 0, len(fileSet))
	for f := range fileSet {
		files = append(files, f)
	}
	sort.Strings(files)
	return files, nil
}

func parseDiffGitPaths(rest string) ([]string, error) {
	if HasASCIIControlBytes(rest) {
		return nil, PathDeniedError("diff header contains control characters")
	}
	trimmed := strings.TrimSpace(rest)
	if trimmed == "" {
		return nil, PathDeniedError("diff header missing paths")
	}
	if strings.HasPrefix(trimmed, "\"") {
		p1, after, ok := readDiffToken(trimmed)
		if !ok || after == "" || after[0] != ' ' {
			return nil, PathDeniedError("diff contains malformed git header")
		}
		after = strings.TrimSpace(after)
		if after == "" {
			return nil, PathDeniedError("diff contains malformed git header")
		}
		p2 := after
		if strings.HasPrefix(after, "\"") {
			tok2, rem, ok2 := readDiffToken(after)
			if !ok2 || strings.TrimSpace(rem) != "" {
				return nil, PathDeniedError("diff contains malformed git header")
			}
			p2 = tok2
		}
		c1, err := cleanDiffPath(p1, diffPathGit)
		if err != nil {
			return nil, err
		}
		c2, err := cleanDiffPath(p2, diffPathGit)
		if err != nil {
			return nil, err
		}
		return []string{c1, c2}, nil
	}

	// Check every mixed-quote and unquoted "a/... b/..." split so multi-space
	// paths cannot conceal forbidden targets in another split interpretation.
	var candidates []string
	matchedAny := false
	for i := 0; i < len(trimmed); i++ {
		if i > 0 && trimmed[i] == ' ' && strings.HasPrefix(trimmed[i+1:], "\"") {
			p1 := trimmed[:i]
			p2, rem, ok := readDiffToken(trimmed[i+1:])
			if ok && strings.TrimSpace(rem) == "" {
				c1, err := cleanDiffPath(p1, diffPathGit)
				if err != nil {
					return nil, err
				}
				c2, err := cleanDiffPath(p2, diffPathGit)
				if err != nil {
					return nil, err
				}
				candidates = append(candidates, c1, c2)
				matchedAny = true
			}
		}
	}
	if !strings.ContainsRune(trimmed, '"') {
		for i := 0; i < len(trimmed); i++ {
			if i > 0 && trimmed[i] == ' ' && strings.HasPrefix(trimmed[i+1:], "b/") {
				p1 := trimmed[:i]
				p2 := trimmed[i+1:]
				if strings.HasPrefix(p1, "a/") {
					c1, err := cleanDiffPath(p1, diffPathGit)
					if err != nil {
						return nil, err
					}
					c2, err := cleanDiffPath(p2, diffPathGit)
					if err != nil {
						return nil, err
					}
					candidates = append(candidates, c1, c2)
					matchedAny = true
				}
			}
		}
	}
	if matchedAny {
		return candidates, nil
	}
	p1, p2, rem, ok := splitQuotedOrSimplePair(trimmed)
	if !ok || strings.TrimSpace(rem) != "" {
		return nil, PathDeniedError("diff contains malformed git header")
	}
	c1, err := cleanDiffPath(p1, diffPathGit)
	if err != nil {
		return nil, err
	}
	c2, err := cleanDiffPath(p2, diffPathGit)
	if err != nil {
		return nil, err
	}
	return []string{c1, c2}, nil
}

func splitQuotedOrSimplePair(rest string) (string, string, string, bool) {
	rest = strings.TrimSpace(rest)
	first, after, ok := readDiffToken(rest)
	if !ok {
		return "", "", "", false
	}
	second, rem, ok := readDiffToken(strings.TrimSpace(after))
	if !ok {
		return "", "", "", false
	}
	return first, second, rem, true
}

func readDiffToken(s string) (string, string, bool) {
	if s == "" {
		return "", "", false
	}
	if s[0] == '"' {
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' {
				i++
				continue
			}
			if s[i] == '"' {
				return s[:i+1], s[i+1:], true
			}
		}
		return "", "", false
	}
	if idx := strings.IndexByte(s, ' '); idx >= 0 {
		return s[:idx], s[idx:], true
	}
	return s, "", true
}

func parseUnifiedHeaderPaths(raw string, activeGitPaths map[string]bool) ([]string, error) {
	for i := 0; i < len(raw); i++ {
		if (raw[i] < 0x20 && raw[i] != '\t') || raw[i] == 0x7f {
			return nil, PathDeniedError("diff header contains control characters")
		}
	}
	// Strip leading horizontal whitespace before splitting on \t timestamp delimiter.
	trimmed := strings.TrimLeft(raw, " \t")
	hasTab := false
	if before, _, foundTab := strings.Cut(trimmed, "\t"); foundTab {
		trimmed = before
		hasTab = true
	}
	if trimmed == "" {
		return nil, PathDeniedError("diff header missing path")
	}
	if trimmed == "/dev/null" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "\"") {
		tok, rem, ok := readDiffToken(trimmed)
		if !ok || (rem != "" && rem[0] != ' ' && rem[0] != '\t') {
			return nil, PathDeniedError("diff contains malformed quoted path")
		}
		clean, err := cleanDiffPath(tok, diffPathGit)
		if err != nil {
			return nil, err
		}
		return []string{clean}, nil
	}
	cleanFull, err := cleanDiffPath(trimmed, diffPathGit)
	if err != nil {
		return nil, err
	}
	out := []string{cleanFull}
	includePrefixes := !hasTab && strings.ContainsRune(trimmed, ' ') && !activeGitPaths[cleanFull]
	// Traditional unified headers use space-delimited dates/timestamps accepted by
	// git apply/patch; validate every space-delimited prefix as well.
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == ' ' {
			prefix := strings.TrimSpace(trimmed[:i])
			if prefix != "" {
				cp, perr := cleanDiffPath(prefix, diffPathGit)
				if perr != nil {
					return nil, perr
				}
				if includePrefixes {
					out = append(out, cp)
				}
			}
		}
	}
	return out, nil
}

func cleanDiffPath(raw string, kind diffPathKind) (string, error) {
	if raw == "" {
		return "", PathDeniedError("diff header missing path")
	}
	if HasASCIIControlBytes(raw) {
		return "", PathDeniedError("diff references forbidden path syntax")
	}
	trimmed := raw
	if !strings.HasPrefix(raw, "\"") {
		if strings.HasPrefix(raw, " ") || strings.HasSuffix(raw, " ") {
			return "", PathDeniedError("diff path contains unquoted leading or trailing space")
		}
		if strings.ContainsRune(trimmed, '\\') || strings.ContainsRune(trimmed, '"') {
			return "", PathDeniedError("diff references forbidden path syntax")
		}
	} else {
		unq, err := unquoteGitCStyle(trimmed)
		if err != nil {
			return "", err
		}
		trimmed = unq
	}
	if trimmed == "" {
		return "", PathDeniedError("diff header missing path")
	}
	if HasASCIIControlBytes(trimmed) || strings.ContainsRune(trimmed, '\\') {
		return "", PathDeniedError("diff references forbidden path syntax")
	}
	if kind == diffPathGit {
		// Strip strictly one canonical git diff prefix (never both a/ and b/), and
		// reject non-canonical multi-segment prefixes that git apply -p1 would strip.
		switch {
		case strings.HasPrefix(trimmed, "a/"):
			trimmed = trimmed[2:]
		case strings.HasPrefix(trimmed, "b/"):
			trimmed = trimmed[2:]
		case strings.ContainsRune(trimmed, '/'):
			return "", PathDeniedError("diff path must use canonical a/ or b/ prefix")
		}
	}
	if strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "//") {
		return "", PathDeniedError("diff references absolute path")
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if strings.EqualFold(seg, ".mcp.json") || strings.EqualFold(seg, ".git") || seg == ".." {
			return "", PathDeniedError("diff references forbidden path")
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", PathDeniedError("diff references forbidden path")
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if strings.EqualFold(seg, ".mcp.json") || strings.EqualFold(seg, ".git") || seg == ".." {
			return "", PathDeniedError("diff references forbidden path")
		}
	}
	return cleaned, nil
}

func unquoteGitCStyle(raw string) (string, error) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", PathDeniedError("diff contains malformed quoted path")
	}
	var b strings.Builder
	b.Grow(len(raw) - 2)
	for i := 1; i < len(raw)-1; i++ {
		ch := raw[i]
		if ch == '"' {
			return "", PathDeniedError("diff contains malformed quoted path")
		}
		if ch != '\\' {
			b.WriteByte(ch)
			continue
		}
		i++
		if i >= len(raw)-1 {
			return "", PathDeniedError("diff contains malformed quoted path")
		}
		esc := raw[i]
		switch esc {
		case '"', '\\':
			b.WriteByte(esc)
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case '0', '1', '2', '3':
			if i+2 >= len(raw)-1 {
				return "", PathDeniedError("diff contains malformed quoted path")
			}
			d1, d2 := raw[i+1], raw[i+2]
			if d1 < '0' || d1 > '7' || d2 < '0' || d2 > '7' {
				return "", PathDeniedError("diff contains malformed quoted path")
			}
			val := (esc-'0')*64 + (d1-'0')*8 + (d2 - '0')
			b.WriteByte(val)
			i += 2
		default:
			return "", PathDeniedError("diff contains malformed quoted path")
		}
	}
	return b.String(), nil
}

func parseUnifiedHunkCounts(line string) (int, int, bool) {
	if !strings.HasPrefix(line, "@@ -") {
		return 0, 0, false
	}
	rest := strings.TrimPrefix(line, "@@ -")
	endIdx := strings.Index(rest, " @@")
	if endIdx < 0 {
		return 0, 0, false
	}
	afterClose := rest[endIdx+len(" @@"):]
	if afterClose != "" && afterClose[0] != ' ' {
		return 0, 0, false
	}
	oldSpec, newSpec, hasPlus := strings.Cut(rest[:endIdx], " +")
	if !hasPlus {
		return 0, 0, false
	}
	oldCount, ok := parseHunkRangeCount(oldSpec)
	if !ok {
		return 0, 0, false
	}
	newCount, ok := parseHunkRangeCount(newSpec)
	if !ok {
		return 0, 0, false
	}
	return oldCount, newCount, true
}

func parseHunkRangeCount(spec string) (int, bool) {
	if spec == "" {
		return 0, false
	}
	startStr, countStr, hasComma := strings.Cut(spec, ",")
	if _, ok := parseStrictASCIIUint(startStr); !ok {
		return 0, false
	}
	if !hasComma {
		return 1, true
	}
	return parseStrictASCIIUint(countStr)
}

func parseStrictASCIIUint(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// HasASCIIControlBytes reports whether s contains any ASCII C0 control byte or DEL (0x7f).
func HasASCIIControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func hasDiffModePrefix(line string) bool {
	for _, prefix := range []string{"new file mode ", "new mode ", "deleted file mode ", "old mode "} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func hasForbiddenDiffModeLine(line string) bool {
	if HasASCIIControlBytes(line) {
		return true
	}
	for _, prefix := range []string{"new file mode ", "new mode ", "deleted file mode ", "old mode "} {
		if strings.HasPrefix(line, prefix) {
			mode := strings.Trim(strings.TrimPrefix(line, prefix), " ")
			return !isAllowedRegularDiffMode(mode)
		}
	}
	if strings.HasPrefix(line, "index ") {
		fields := strings.Fields(line)
		if len(fields) > 3 {
			return true
		}
		if len(fields) == 3 && !isAllowedRegularDiffMode(fields[2]) {
			return true
		}
	}
	return false
}

func isAllowedRegularDiffMode(mode string) bool {
	if mode == "" {
		return false
	}
	for i := 0; i < len(mode); i++ {
		if mode[i] < '0' || mode[i] > '7' {
			return false
		}
	}
	parsed, err := strconv.ParseUint(mode, 8, 32)
	if err != nil {
		return false
	}
	// Restrict strictly to regular-file modes (0100000..0100777), rejecting symlinks,
	// gitlinks, FIFOs, directories, and setuid/setgid/sticky bits.
	return (parsed &^ 0o777) == 0o100000
}

func isValidGitIndexHeader(line string) bool {
	if HasASCIIControlBytes(line) || !strings.HasPrefix(line, "index ") {
		return false
	}
	fields := strings.Fields(line)
	if len(fields) != 2 && len(fields) != 3 {
		return false
	}
	if !strings.Contains(fields[1], "..") {
		return false
	}
	for i := 0; i < len(fields[1]); i++ {
		b := fields[1][i]
		isHex := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
		if !isHex && b != '.' && b != ',' {
			return false
		}
	}
	return true
}

func isValidSimilarityHeader(line string) bool {
	if HasASCIIControlBytes(line) {
		return false
	}
	var rest string
	switch {
	case strings.HasPrefix(line, "similarity index "):
		rest = strings.TrimPrefix(line, "similarity index ")
	case strings.HasPrefix(line, "dissimilarity index "):
		rest = strings.TrimPrefix(line, "dissimilarity index ")
	default:
		return false
	}
	if !strings.HasSuffix(rest, "%") {
		return false
	}
	pct, ok := parseStrictASCIIUint(strings.TrimSuffix(rest, "%"))
	return ok && pct <= 100
}

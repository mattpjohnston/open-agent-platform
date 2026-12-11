package sandbox

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type failHelper interface {
	Helper()
	Fatalf(format string, args ...any)
}

func initGitRepoDir(h failHelper, dir string) {
	h.Helper()
	cmd := exec.CommandContext(context.Background(), "git", "init", "-q") //nolint:gosec // test helper initializes temp git repo (2026-12-10)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
	if out, err := cmd.CombinedOutput(); err != nil {
		h.Fatalf("git init failed: %v\n%s", err, string(out))
	}
}

func initEmptyGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	initGitRepoDir(t, dir)
	return dir
}

func runGitApplySummary(repoDir, diff string) (string, bool) {
	cmd := exec.CommandContext(context.Background(), "git", "apply", "--summary", "--numstat", "-") //nolint:gosec // differential test executes local git apply --summary inside temp repo (2026-12-10)
	cmd.Dir = repoDir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
	cmd.Stdin = strings.NewReader(diff)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err == nil
}

func isAllowedSummaryMode(tok string) bool {
	return tok == "100644" || tok == "100755" || tok == "0100644" || tok == "0100755"
}

func unquoteGitPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		if unq, err := strconv.Unquote(trimmed); err == nil {
			return unq
		}
	}
	return trimmed
}

func expandGitArrowPaths(pathSpec string) []string {
	trimmed := strings.TrimSpace(pathSpec)
	// Strip trailing git rename/copy similarity percentage, e.g. " (100%)".
	if idx := strings.LastIndex(trimmed, " ("); idx >= 0 && strings.HasSuffix(trimmed, "%)") {
		trimmed = strings.TrimSpace(trimmed[:idx])
	}
	arrowIdx := strings.Index(trimmed, " => ")
	if arrowIdx < 0 {
		return []string{unquoteGitPath(trimmed)}
	}
	openBrace := strings.LastIndexByte(trimmed[:arrowIdx], '{')
	closeRel := strings.IndexByte(trimmed[arrowIdx+4:], '}')
	if openBrace >= 0 && closeRel >= 0 {
		closeBrace := arrowIdx + 4 + closeRel
		prefix := trimmed[:openBrace]
		oldPart := trimmed[openBrace+1 : arrowIdx]
		newPart := trimmed[arrowIdx+4 : closeBrace]
		suffix := trimmed[closeBrace+1:]
		buildExpanded := func(part string) string {
			p := prefix + part + suffix
			if part == "" && strings.HasSuffix(prefix, "/") && strings.HasPrefix(suffix, "/") {
				p = prefix + suffix[1:]
			}
			return unquoteGitPath(p)
		}
		return []string{buildExpanded(oldPart), buildExpanded(newPart)}
	}
	return []string{unquoteGitPath(trimmed[:arrowIdx]), unquoteGitPath(trimmed[arrowIdx+4:])}
}

func isUnsafeReportedPath(pathSpec string) bool {
	for _, p := range expandGitArrowPaths(pathSpec) {
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "/") {
			return true
		}
		// Split strictly on path separators '/' and '\' — never spaces or braces.
		toks := strings.FieldsFunc(p, func(r rune) bool {
			return r == '/' || r == '\\'
		})
		for _, tok := range toks {
			if tok == ".mcp.json" || tok == ".git" || tok == ".." {
				return true
			}
		}
	}
	return false
}

func gitApplyOutputViolatesPolicy(summary string) bool {
	for _, rawLine := range strings.Split(strings.ToLower(summary), "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		// Numstat lines follow `<add>\t<del>\t<path>`.
		if cols := strings.SplitN(rawLine, "\t", 3); len(cols) == 3 {
			if isUnsafeReportedPath(cols[2]) {
				return true
			}
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "create mode "):
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "create mode "))
			modeTok, pathPart, _ := strings.Cut(rest, " ")
			if !isAllowedSummaryMode(modeTok) || isUnsafeReportedPath(pathPart) {
				return true
			}
		case strings.HasPrefix(trimmed, "delete mode "):
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "delete mode "))
			modeTok, pathPart, _ := strings.Cut(rest, " ")
			if !isAllowedSummaryMode(modeTok) || isUnsafeReportedPath(pathPart) {
				return true
			}
		case strings.HasPrefix(trimmed, "mode change "):
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "mode change "))
			fields := strings.Fields(rest)
			if len(fields) < 4 || fields[1] != "=>" || !isAllowedSummaryMode(fields[0]) || !isAllowedSummaryMode(fields[2]) {
				return true
			}
			// Preserve original spacing in pathPart by slicing past the 3rd field (`newMode`).
			afterArrow := rest[strings.Index(rest, "=>")+2:]
			afterNewMode := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(afterArrow), fields[2]))
			if isUnsafeReportedPath(afterNewMode) {
				return true
			}
		case strings.HasPrefix(trimmed, "create "):
			if isUnsafeReportedPath(strings.TrimPrefix(trimmed, "create ")) {
				return true
			}
		case strings.HasPrefix(trimmed, "delete "):
			if isUnsafeReportedPath(strings.TrimPrefix(trimmed, "delete ")) {
				return true
			}
		case strings.HasPrefix(trimmed, "rename "):
			if isUnsafeReportedPath(strings.TrimPrefix(trimmed, "rename ")) {
				return true
			}
		case strings.HasPrefix(trimmed, "copy "):
			if isUnsafeReportedPath(strings.TrimPrefix(trimmed, "copy ")) {
				return true
			}
		case strings.HasPrefix(trimmed, "rewrite "):
			if isUnsafeReportedPath(strings.TrimPrefix(trimmed, "rewrite ")) {
				return true
			}
		default:
			if isUnsafeReportedPath(trimmed) {
				return true
			}
		}
	}
	return false
}

func FuzzValidatePluginDiffSafe(f *testing.F) {
	f.Add([]byte("diff --git a/a.txt b/a.txt\nindex 1111111..2222222 100644\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+new\n"))
	f.Add([]byte("diff --git a/link b/link\nnew file mode 0120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd\n"))
	f.Add([]byte("--- /dev/null\n+++ b/.mcp.json 2026-12-10\n@@ -0,0 +1 @@\n+{}\n"))
	f.Add([]byte("--- /dev/null\n+++ b/{.mcp.json 2026-12-10\n@@ -0,0 +1 @@\n+{}\n"))
	f.Add([]byte("--- /dev/null\n+++ b/1 .mcp.json 2026-12-10\n@@ -0,0 +1 @@\n+{}\n"))
	f.Add([]byte("--- /dev/null\n+++ b/a{..}b 2026-12-10\n@@ -0,0 +1 @@\n+{}\n"))
	f.Add([]byte(" --- /dev/null\n +++ b/.mcp.json\n @@ -0,0 +1 @@\n +{}\n"))
	f.Add([]byte("*** a/.git/config\t2026-12-10 ****\n--- b/ok.txt\n"))
	f.Add([]byte("--- 0\n+++ 1.mCp.json\n@@ -0,0 +0 @@\n+\n"))
	f.Add([]byte("--- 0\n+++ 0\n@@ -0,0 +0 @@\n+\x00"))
	f.Add([]byte("diff --git a/ok b/ok\n--- /dev/null\n+++ b/\".mcp\\056json\"\n@@ -0,0 +1 @@\n+x\n"))
	f.Add([]byte("diff --git a/ok b/ok\nnew file mode 104755\n--- /dev/null\n+++ b/ok\n@@ -0,0 +1 @@\n+x\n"))

	repo := f.TempDir()
	initGitRepoDir(f, repo)

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		src := string(data)
		err := validatePluginDiffSafe(src)
		if err == nil {
			if strings.Contains(src, "\x00") {
				t.Fatal("accepted diff containing NUL byte")
			}
			// Run differential git-apply oracle unconditionally on every validator-accepted diff.
			if summary, ok := runGitApplySummary(repo, src); ok && gitApplyOutputViolatesPolicy(summary) {
				t.Fatalf("differential bypass: validatePluginDiffSafe accepted unsafe patch accepted by git apply:\nsummary:\n%s\npatch:\n%s", summary, src)
			}
			return
		}
		if !errors.Is(err, security.ErrPathDenied) && !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("unexpected error type from validatePluginDiffSafe: %v", err)
		}
	})
}

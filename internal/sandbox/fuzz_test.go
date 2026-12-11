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
	cmd := exec.CommandContext(context.Background(), "git", "apply", "--whitespace=nowarn", "--summary", "--numstat", "-") //nolint:gosec // differential test executes local git apply --summary inside temp repo (2026-12-10)
	cmd.Dir = repoDir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
	cmd.Stdin = strings.NewReader(diff)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), err == nil
}

func isAllowedSummaryMode(tok string) bool {
	return tok == "100644" || tok == "100755" || tok == "0100644" || tok == "0100755"
}

func isNumstatMetric(tok string) bool {
	if tok == "-" {
		return true
	}
	if tok == "" {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < '0' || tok[i] > '9' {
			return false
		}
	}
	return true
}

func unquoteGitPathLiteral(raw string) string {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		if unq, err := strconv.Unquote(raw); err == nil {
			return unq
		}
	}
	return raw
}

func isUnsafeLiteralPath(p string) bool {
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "/") {
		return true
	}
	// Split strictly on path separators '/' and '\' — never spaces, braces, or quotes.
	toks := strings.FieldsFunc(p, func(r rune) bool {
		return r == '/' || r == '\\'
	})
	for _, tok := range toks {
		if strings.EqualFold(tok, ".mcp.json") || strings.EqualFold(tok, ".git") || tok == ".." {
			return true
		}
	}
	return false
}

func stripSummarySimilaritySuffix(spec string) string {
	idx := strings.LastIndex(spec, " (")
	if idx < 0 || !strings.HasSuffix(spec, "%)") {
		return spec
	}
	pct := spec[idx+2 : len(spec)-2]
	if pct == "" {
		return spec
	}
	for i := 0; i < len(pct); i++ {
		if pct[i] < '0' || pct[i] > '9' {
			return spec
		}
	}
	return spec[:idx]
}

func expandGitRenameCopyPaths(spec string, numstatPaths map[string]bool) []string {
	cleanSpec := stripSummarySimilaritySuffix(spec)
	var out []string
	// Summary lines already contain unquoted paths — do NOT C-unquote here.
	for arrowOffset := 0; arrowOffset < len(cleanSpec); {
		relArrow := strings.Index(cleanSpec[arrowOffset:], " => ")
		if relArrow < 0 {
			break
		}
		arrowIdx := arrowOffset + relArrow
		rightStart := arrowIdx + 4
		for openIdx := arrowIdx - 1; openIdx >= 0; openIdx-- {
			if cleanSpec[openIdx] != '{' || (openIdx != 0 && cleanSpec[openIdx-1] != '/') {
				continue
			}
			prefix := cleanSpec[:openIdx]
			oldPart := cleanSpec[openIdx+1 : arrowIdx]
			for closeIdx := len(cleanSpec) - 1; closeIdx >= rightStart; closeIdx-- {
				if cleanSpec[closeIdx] != '}' || (closeIdx != len(cleanSpec)-1 && cleanSpec[closeIdx+1] != '/') {
					continue
				}
				newPart := cleanSpec[rightStart:closeIdx]
				suffix := cleanSpec[closeIdx+1:]
				buildPart := func(part string) string {
					joined := prefix + part + suffix
					if part == "" && strings.HasSuffix(prefix, "/") && strings.HasPrefix(suffix, "/") {
						joined = prefix + suffix[1:]
					}
					return joined
				}
				oldPath := buildPart(oldPart)
				newPath := buildPart(newPart)
				if len(numstatPaths) == 0 || numstatPaths[newPath] {
					return []string{oldPath, newPath}
				}
			}
		}
		arrowOffset = rightStart
	}

	// Unbraced rename/copy form: scan candidate " => " splits checking numstat destination.
	for arrowOffset := 0; arrowOffset < len(cleanSpec); {
		relArrow := strings.Index(cleanSpec[arrowOffset:], " => ")
		if relArrow < 0 {
			break
		}
		arrowIdx := arrowOffset + relArrow
		left := cleanSpec[:arrowIdx]
		right := cleanSpec[arrowIdx+4:]
		if len(numstatPaths) == 0 || numstatPaths[right] {
			return []string{left, right}
		}
		out = append(out, left, right)
		arrowOffset = arrowIdx + 4
	}
	if len(out) > 0 {
		return out
	}
	return []string{cleanSpec}
}

func summaryModeLineViolatesPolicy(line, verb string, numstatPaths map[string]bool) bool {
	afterVerb := strings.TrimPrefix(line, verb+" ")
	rest := strings.TrimPrefix(line, verb+" mode ")
	modeTok, pathPart, hasSpace := strings.Cut(rest, " ")
	if numstatPaths[afterVerb] && (!hasSpace || !numstatPaths[pathPart]) {
		return isUnsafeLiteralPath(afterVerb)
	}
	return !hasSpace || !isAllowedSummaryMode(modeTok) || isUnsafeLiteralPath(pathPart)
}

func gitApplyOutputViolatesPolicy(summary string) bool {
	lines := strings.Split(summary, "\n")
	numstatPaths := make(map[string]bool)
	isNumstat := make([]bool, len(lines))

	// Pass 1: --numstat lines (`<add>\t<del>\t<path>`) C-quote special filenames, so unquote once here.
	for i, rawLine := range lines {
		if rawLine == "" {
			continue
		}
		if cols := strings.SplitN(rawLine, "\t", 3); len(cols) == 3 && isNumstatMetric(cols[0]) && isNumstatMetric(cols[1]) {
			isNumstat[i] = true
			decodedPath := unquoteGitPathLiteral(cols[2])
			if isUnsafeLiteralPath(decodedPath) {
				return true
			}
			numstatPaths[decodedPath] = true
		}
	}

	// Pass 2: --summary lines always print literal unquoted paths; check them verbatim without unquoting.
	prevSummaryAllowsPathlessModeChange := false
	for i, rawLine := range lines {
		if rawLine == "" || isNumstat[i] {
			continue
		}
		line := strings.TrimPrefix(rawLine, " ")
		allowPathlessModeChange := prevSummaryAllowsPathlessModeChange
		prevSummaryAllowsPathlessModeChange = false
		switch {
		case strings.HasPrefix(line, "create mode "):
			if summaryModeLineViolatesPolicy(line, "create", numstatPaths) {
				return true
			}
		case strings.HasPrefix(line, "delete mode "):
			if summaryModeLineViolatesPolicy(line, "delete", numstatPaths) {
				return true
			}
		case strings.HasPrefix(line, "mode change "):
			rest := strings.TrimPrefix(line, "mode change ")
			oldMode, rest1, ok1 := strings.Cut(rest, " => ")
			newMode, pathPart, ok2 := strings.Cut(rest1, " ")
			if !ok1 || !isAllowedSummaryMode(oldMode) || !isAllowedSummaryMode(newMode) {
				return true
			}
			if !ok2 {
				if !allowPathlessModeChange {
					return true
				}
			} else if pathPart == "" || isUnsafeLiteralPath(pathPart) {
				return true
			}
		case strings.HasPrefix(line, "create "):
			if isUnsafeLiteralPath(strings.TrimPrefix(line, "create ")) {
				return true
			}
		case strings.HasPrefix(line, "delete "):
			if isUnsafeLiteralPath(strings.TrimPrefix(line, "delete ")) {
				return true
			}
		case strings.HasPrefix(line, "rewrite "):
			prevSummaryAllowsPathlessModeChange = true
			spec := stripSummarySimilaritySuffix(strings.TrimPrefix(line, "rewrite "))
			if isUnsafeLiteralPath(spec) {
				return true
			}
		case strings.HasPrefix(line, "rename "):
			prevSummaryAllowsPathlessModeChange = true
			for _, p := range expandGitRenameCopyPaths(strings.TrimPrefix(line, "rename "), numstatPaths) {
				if isUnsafeLiteralPath(p) {
					return true
				}
			}
		case strings.HasPrefix(line, "copy "):
			prevSummaryAllowsPathlessModeChange = true
			for _, p := range expandGitRenameCopyPaths(strings.TrimPrefix(line, "copy "), numstatPaths) {
				if isUnsafeLiteralPath(p) {
					return true
				}
			}
		default:
			if isUnsafeLiteralPath(line) {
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
	f.Add([]byte("--- /dev/null\n+++ b/a => .mcp.json\n@@ -0,0 +1 @@\n+x\n"))
	f.Add([]byte("--- /dev/null\n+++ \"b/.mcp.json (100%)\"\n@@ -0,0 +1 @@\n+x\n"))
	f.Add([]byte("--- /dev/null\n+++ \"b/ .mcp.json\"\n@@ -0,0 +1 @@\n+x\n"))
	f.Add([]byte("--- /dev/null\n+++ \"b/\\\".mcp.json\\\"\"\n@@ -0,0 +1 @@\n+x\n"))
	f.Add([]byte("diff --git \"a/x => .git\" \"b/x => .git\"\nold mode 100644\nnew mode 100755\n"))
	f.Add([]byte("diff --git a/a/{.mcp.json b/b/x}/y\nsimilarity index 100%\nrename from a/{.mcp.json\nrename to b/x}/y\n"))
	f.Add([]byte("diff --git a/dir/.mcp.json b/dir/a}b\nsimilarity index 100%\nrename from dir/.mcp.json\nrename to dir/a}b\n"))
	f.Add([]byte("--- /dev/null\n+++ x//etc/passwd\n@@ -0,0 +1 @@\n+pwn\n"))
	f.Add([]byte("--- /dev/null\n+++ x/../foo\n@@ -0,0 +1 @@\n+pwn\n"))
	f.Add([]byte("--- /dev/null\n+++ x/..\n@@ -0,0 +1 @@\n+pwn\n"))
	f.Add([]byte("--- /dev/null\n+++ x/./../foo\n@@ -0,0 +1 @@\n+pwn\n"))
	f.Add([]byte("--- /dev/null\n+++ a/.git/../foo\n@@ -0,0 +1 @@\n+pwn\n"))
	f.Add([]byte(" --- /dev/null\n +++ b/.mcp.json\n @@ -0,0 +1 @@\n +{}\n"))
	f.Add([]byte("*** a/.git/config\t2026-12-10 ****\n--- b/ok.txt\n"))
	f.Add([]byte("--- 0\n+++ 1.mCp.json\n@@ -0,0 +0 @@\n+\n"))
	f.Add([]byte("--- 0\n+++ 0\n@@ -0,0 +0 @@\n+\x00"))
	f.Add([]byte("diff --git a/ok b/ok\n--- /dev/null\n+++ b/\".mcp\\056json\"\n@@ -0,0 +1 @@\n+x\n"))
	f.Add([]byte("diff --git a/ok b/ok\nnew file mode 104755\n--- /dev/null\n+++ b/ok\n@@ -0,0 +1 @@\n+x\n"))
	f.Add([]byte("--- /dev/null\n+++ b/a\n@@ -0,0 +1 @@\n+// hello \n"))
	f.Add([]byte("--- /dev/null\n+++ b/mode a\n@@ -0,0 +1 @@\n+x\n"))
	f.Add([]byte("diff --git a/old b/new\nold mode 100644\nnew mode 100755\nsimilarity index 100%\nrename from old\nrename to new\n"))
	f.Add([]byte("diff --git a/x b/x\nsimilarity index 100%\nrename from x\nrename to /dev/null\n"))
	f.Add([]byte("diff --git a/x b/x\nsimilarity index 100%\ncopy from x\ncopy to /dev/null\n"))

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

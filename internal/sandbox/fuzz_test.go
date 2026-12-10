package sandbox

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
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

func gitApplyOutputViolatesPolicy(summary string) bool {
	for _, rawLine := range strings.Split(strings.ToLower(summary), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if idx := strings.Index(line, "mode "); idx >= 0 {
			rest := strings.TrimSpace(line[idx+len("mode "):])
			fields := strings.Fields(rest)
			if len(fields) > 0 && fields[0] != "100644" && fields[0] != "100755" && fields[0] != "0100644" && fields[0] != "0100755" {
				return true
			}
		}
		// Reject absolute target paths reported in summary or numstat output.
		if strings.Contains(line, "\t/") || strings.Contains(line, " /") {
			return true
		}
		toks := strings.FieldsFunc(line, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '/' || r == '\\' || r == '"' || r == '{' || r == '}'
		})
		for _, tok := range toks {
			if tok == ".mcp.json" || tok == ".git" || tok == ".." {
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

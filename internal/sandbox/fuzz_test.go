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

func initEmptyGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // test helper initializes temp git repo (2026-12-10)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q")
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
		if strings.Contains(line, "mode 120000") || strings.Contains(line, "mode 160000") {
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
			// Whenever our validator accepts a patch mentioning sensitive strings, cross-check against git apply.
			lower := strings.ToLower(src)
			if strings.Contains(lower, ".mcp.json") || strings.Contains(lower, ".git") || strings.Contains(lower, "120000") || strings.Contains(lower, "160000") {
				repo := initEmptyGitRepo(t)
				if summary, ok := runGitApplySummary(repo, src); ok && gitApplyOutputViolatesPolicy(summary) {
					t.Fatalf("differential bypass: validatePluginDiffSafe accepted unsafe patch accepted by git apply:\nsummary:\n%s\npatch:\n%s", summary, src)
				}
			}
			return
		}
		if !errors.Is(err, security.ErrPathDenied) && !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("unexpected error type from validatePluginDiffSafe: %v", err)
		}
	})
}

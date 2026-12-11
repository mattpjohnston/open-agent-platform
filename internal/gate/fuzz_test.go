package gate

import (
	"errors"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func FuzzEvaluateDiffScope(f *testing.F) {
	f.Add([]byte("diff --git a/internal/a.go b/internal/a.go\n--- /dev/null\n+++ b/internal/a.go\n@@ -0,0 +1 @@\n+x\n"))
	f.Add([]byte("--- /dev/null\n+++ b/.mcp.json\n@@ -0,0 +1 @@\n+{}\n"))
	f.Add([]byte("--- /dev/null\n+++ b/.github/workflows/ci.yml\n@@ -0,0 +1 @@\n+name: x\n"))
	f.Add([]byte("--- /dev/null\n+++ x/../etc/passwd\n@@ -0,0 +1 @@\n+pwn\n"))
	f.Add([]byte("--- /dev/null\n+++ b/internal/x.go 2026-12-10\n@@ -0,0 +1 @@\n+x\n"))
	f.Add([]byte("diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd\n"))
	f.Add([]byte("--- /dev/null\n+++ b/internal/a..0\n@@ -0,0 +1 @@\n+x\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		rep, err := EvaluateDiffScope(data, []string{"internal/**"}, []string{".github/**"})
		if err != nil {
			if !errors.Is(err, security.ErrInvalidInput) &&
				!errors.Is(err, security.ErrPathDenied) &&
				!errors.Is(err, security.ErrSymlinkEscape) {
				t.Fatalf("unexpected error type from EvaluateDiffScope: %v", err)
			}
			return
		}
		if !rep.Allowed || len(rep.Files) == 0 {
			t.Fatalf("accepted diff with invalid report: %+v", rep)
		}
		for _, file := range rep.Files {
			if strings.HasPrefix(file, "/") || strings.ContainsRune(file, '\\') || strings.ContainsRune(file, '\x00') {
				t.Fatalf("accepted unsafe path syntax %q", file)
			}
			segs := strings.Split(file, "/")
			for _, seg := range segs {
				if seg == ".." || strings.EqualFold(seg, ".git") || strings.EqualFold(seg, ".mcp.json") {
					t.Fatalf("accepted restricted path segment %q in %q", seg, file)
				}
			}
			if segs[0] == ".github" {
				t.Fatalf("accepted denied .github path %q", file)
			}
		}
	})
}

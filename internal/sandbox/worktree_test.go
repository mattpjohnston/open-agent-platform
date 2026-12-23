package sandbox_test

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func initTestGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", dir}, args...)...) //nolint:gosec // test helper git setup (2026-12-09)
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q")
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", "-A")
	runGit("-c", "user.name=tester", "-c", "user.email=tester@local", "commit", "-q", "-m", "init")
	return dir
}

func TestSnapshotDiffExtractionAndHostileTamperingBlocks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repoDir := initTestGitRepo(t, map[string]string{
		"hello.txt": "hello\n",
		"sub/a.txt": "alpha\n",
	})

	t.Run("extracts clean diff even if container commits locally or plants malicious .git/config", func(t *testing.T) {
		snap, err := sandbox.CreateSnapshot(ctx, "snap-clean-1", repoDir, "")
		if err != nil {
			t.Fatalf("CreateSnapshot failed: %v", err)
		}
		defer func() { _ = snap.Cleanup() }()

		// Simulate agent modifying hello.txt AND committing it inside WorkDir/.git
		// plus planting a malicious [diff] external hook inside WorkDir/.git/config.
		if err := os.WriteFile(filepath.Join(snap.WorkDir, "hello.txt"), []byte("hello world\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(snap.WorkDir, "new.txt"), []byte("brand new\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		pwnMarker := filepath.Join(t.TempDir(), "pwned")
		malConfig := "[core]\n\trepositoryformatversion = 0\n[diff]\n\texternal = touch " + pwnMarker + "\n"
		if err := os.WriteFile(filepath.Join(snap.WorkDir, ".git", "config"), []byte(malConfig), 0o600); err != nil {
			t.Fatal(err)
		}
		gitCommitCmd := exec.CommandContext(ctx, "git", "-C", snap.WorkDir, "add", "-A") //nolint:gosec // test fixture commits inside temp snapshot (2026-12-09)
		_ = gitCommitCmd.Run()
		gitCommit2 := exec.CommandContext(ctx, "git", "-C", snap.WorkDir, "-c", "user.name=evil", "-c", "user.email=e@l", "commit", "-q", "-m", "hide") //nolint:gosec // test fixture commits inside temp snapshot (2026-12-09)
		_ = gitCommit2.Run()

		patch, err := sandbox.ExtractSnapshotDiff(ctx, snap, nil, nil)
		if err != nil {
			t.Fatalf("ExtractSnapshotDiff failed: %v", err)
		}
		if _, err := os.Stat(pwnMarker); err == nil {
			t.Fatal("host diff executed malicious container .git/config hook!")
		}
		patchStr := string(patch)
		if !strings.Contains(patchStr, "+hello world") || !strings.Contains(patchStr, "new.txt") {
			t.Fatalf("expected committed container changes in host diff, got:\n%s", patchStr)
		}
		if strings.Contains(patchStr, ".git/") {
			t.Fatalf("host diff leaked internal .git files:\n%s", patchStr)
		}
	})

	t.Run("fails closed on escaping symlink, banned .mcp.json, secret, and canary leak", func(t *testing.T) {
		snap, err := sandbox.CreateSnapshot(ctx, "snap-hostile-1", repoDir, "")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = snap.Cleanup() }()

		// 1. Escaping symlink inside WorkDir.
		escapeLink := filepath.Join(snap.WorkDir, "escape")
		if err := os.Symlink("/etc/passwd", escapeLink); err != nil {
			t.Fatal(err)
		}
		if _, err := sandbox.ExtractSnapshotDiff(ctx, snap, nil, nil); !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape, got %v", err)
		}
		_ = os.Remove(escapeLink)

		// 2. Banned .mcp.json created in subdirectory.
		mcpPath := filepath.Join(snap.WorkDir, "sub", ".mcp.json")
		if err := os.WriteFile(mcpPath, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := sandbox.ExtractSnapshotDiff(ctx, snap, nil, nil); !errors.Is(err, security.ErrPathDenied) {
			t.Fatalf("expected ErrPathDenied for .mcp.json, got %v", err)
		}
		_ = os.Remove(mcpPath)

		// 3. Secret written into workspace file.
		secretTok := synthSecret(t, "gh"+"p_", 36)
		secFile := filepath.Join(snap.WorkDir, "leak.txt")
		if err := os.WriteFile(secFile, []byte("token="+secretTok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := sandbox.ExtractSnapshotDiff(ctx, snap, nil, nil); !errors.Is(err, security.ErrSecretDetected) {
			t.Fatalf("expected ErrSecretDetected, got %v", err)
		}
		_ = os.Remove(secFile)

		// 4. Base64-encoded honey-token canary leak inside binary/text file.
		canary, err := security.GenerateCanary()
		if err != nil {
			t.Fatal(err)
		}
		canaryFile := filepath.Join(snap.WorkDir, "canary.bin")
		encodedCanary := base64.StdEncoding.EncodeToString([]byte(canary.Token()))
		if err := os.WriteFile(canaryFile, []byte("data="+encodedCanary+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := sandbox.ExtractSnapshotDiff(ctx, snap, nil, canary); !errors.Is(err, security.ErrCanaryLeak) {
			t.Fatalf("expected ErrCanaryLeak, got %v", err)
		}
		_ = os.Remove(canaryFile)

		// 5. Nested .git directory (gitlink/embedded repo spoofing) must fail closed.
		nestedGitDir := filepath.Join(snap.WorkDir, "sub", ".git")
		if err := os.MkdirAll(nestedGitDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if _, err := sandbox.ExtractSnapshotDiff(ctx, snap, nil, nil); !errors.Is(err, security.ErrPathDenied) {
			t.Fatalf("expected ErrPathDenied for nested .git dir, got %v", err)
		}
		_ = os.RemoveAll(nestedGitDir)

		// 6. Nested .git pointer file (gitdir: external host repo) must fail closed.
		nestedGitFile := filepath.Join(snap.WorkDir, "sub", ".git")
		if err := os.WriteFile(nestedGitFile, []byte("gitdir: "+repoDir+"/.git\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := sandbox.ExtractSnapshotDiff(ctx, snap, nil, nil); !errors.Is(err, security.ErrPathDenied) {
			t.Fatalf("expected ErrPathDenied for nested .git file, got %v", err)
		}
		_ = os.Remove(nestedGitFile)
	})

	t.Run("preserves files larger than 8 MiB without silent truncation", func(t *testing.T) {
		bigContent := strings.Repeat("A", 9<<20)
		bigRepo := initTestGitRepo(t, map[string]string{"big.dat": bigContent})
		snap, err := sandbox.CreateSnapshot(ctx, "snap-big-1", bigRepo, "")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = snap.Cleanup() }()

		baseInfo, err := os.Stat(filepath.Join(snap.WorkDir, "big.dat"))
		if err != nil {
			t.Fatal(err)
		}
		if baseInfo.Size() != int64(len(bigContent)) {
			t.Fatalf("expected un-truncated %d bytes in snapshot, got %d", len(bigContent), baseInfo.Size())
		}
	})
}

package sandbox_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

var (
	sandboxPluginHelperOnce sync.Once
	sandboxPluginHelperDir  string
	sandboxPluginHelperPath string
	errSandboxPluginHelper  error
)

func TestMain(m *testing.M) {
	if os.Getenv("OAP_TEST_DOCKER_PROXY") == "1" {
		os.Exit(runDockerTestProxy())
	}
	code := m.Run()
	cleanupCachedSandboxShimBinary()
	if sandboxPluginHelperDir != "" {
		_ = os.RemoveAll(sandboxPluginHelperDir)
	}
	os.Exit(code)
}

// buildSandboxPluginHelperBinary compiles the pure-stdlib mock sandbox plugin helper once
// without -race so 45+ plugin invocations execute in ~1-2ms instead of ~1s each under -race.
func buildSandboxPluginHelperBinary(t *testing.T) string {
	t.Helper()
	sandboxPluginHelperOnce.Do(func() {
		dir, err := os.MkdirTemp(initialSandboxTempDir, "oap-sandbox-plugin-helper-")
		if err != nil {
			errSandboxPluginHelper = err
			return
		}
		sandboxPluginHelperDir = dir
		binPath := filepath.Join(dir, "pluginhelper")
		cmd := exec.CommandContext(context.Background(), "go", "build", "-trimpath", "-o", binPath, "./testdata/pluginhelper") //nolint:gosec // builds local test plugin helper without -race (2026-12-22)
		cmd.Env = append(append([]string(nil), initialSandboxEnv...), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			errSandboxPluginHelper = fmt.Errorf("failed building sandbox plugin helper: %w\n%s", err, string(out))
			return
		}
		sandboxPluginHelperPath = binPath
	})
	if errSandboxPluginHelper != nil {
		t.Fatal(errSandboxPluginHelper)
	}
	return sandboxPluginHelperPath
}

func TestDirectRunnerLifecycleProxyAndCredentialIsolation(t *testing.T) {
	realKey := synthSecret(t, "sk-proj-", 28)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+realKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"mock-ok"}`))
	}))
	defer upstream.Close()

	prov, err := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: realKey})
	if err != nil {
		t.Fatal(err)
	}
	reg := proxy.NewRegistry()
	_ = reg.Register(prov)

	sockDir, err := os.MkdirTemp("/tmp", "oapdir-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")

	srv, err := proxy.NewServer(proxy.ServerConfig{SocketPath: sockPath, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = srv.Shutdown(context.Background())
		_ = wait()
	}()

	// Deliberately place realKey in host process env; DirectRunner must strip it.
	t.Setenv("OPENAI_API_KEY", realKey)

	repoDir := initTestGitRepo(t, map[string]string{"note.txt": "v1\n"})
	runner := &sandbox.DirectRunner{}
	ctx := context.Background()

	env, err := runner.Prepare(ctx, sandbox.SandboxSpec{
		RunID:           "direct-1",
		RepoDir:         repoDir,
		ProxySocketPath: sockPath,
	})
	if err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	inst, err := runner.Start(ctx, env)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = runner.Destroy(ctx, inst) }()

	// Child runs python3 querying $OPENAI_BASE_URL/models using $OPENAI_API_KEY (placeholder)
	// and verifying real host key is absent from env.
	script := `set -e
test "$OPENAI_API_KEY" = "oap-placeholder-token"
case "$(env)" in
  *"sk-proj-"*) exit 99 ;;
esac
python3 -c '
import os, urllib.request
req = urllib.request.Request(
    os.environ["OPENAI_BASE_URL"] + "/models",
    headers={"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"]},
)
with urllib.request.urlopen(req, timeout=5) as resp:
    open("model.json", "wb").write(resp.read())
'
`
	var stdout, stderr bytes.Buffer
	code, err := runner.Exec(ctx, inst, sandbox.ExecRequest{
		Argv:   []string{"sh", "-c", script},
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil || code != 0 {
		t.Fatalf("DirectRunner Exec failed: code=%d err=%v stderr=%s", code, err, stderr.String())
	}

	// Verify Exec refuses direct secret env injection.
	if _, eerr := runner.Exec(ctx, inst, sandbox.ExecRequest{
		Argv: []string{"true"},
		Env:  []string{"CUSTOM_LEAK=" + realKey},
	}); !errors.Is(eerr, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for secret in ExecRequest.Env, got %v", eerr)
	}

	patch, err := runner.ExtractDiff(ctx, inst)
	if err != nil {
		t.Fatalf("ExtractDiff failed: %v", err)
	}
	if !strings.Contains(string(patch), `"model":"mock-ok"`) {
		t.Fatalf("expected verified diff with proxy response, got:\n%s", string(patch))
	}

	// Verify background grandchild spawned during DirectRunner Exec is killed via process group.
	bgStart := time.Now()
	var bgOut bytes.Buffer
	bgCode, bgErr := runner.Exec(ctx, inst, sandbox.ExecRequest{
		Argv:   []string{"sh", "-c", "sleep 20 >/dev/null 2>&1 & echo $! > bg.pid; echo bg-parent-done"},
		Stdout: &bgOut,
	})
	if bgErr != nil || bgCode != 0 || time.Since(bgStart) > 3*time.Second || !strings.Contains(bgOut.String(), "bg-parent-done") {
		t.Fatalf("DirectRunner bg child cleanup failed: code=%d err=%v elapsed=%v out=%q", bgCode, bgErr, time.Since(bgStart), bgOut.String())
	}
	pidRaw, perr := os.ReadFile(filepath.Join(inst.WorkDir, "bg.pid"))
	if perr != nil {
		t.Fatal(perr)
	}
	bgPID, perr := strconv.Atoi(strings.TrimSpace(string(pidRaw)))
	if perr != nil || bgPID <= 0 {
		t.Fatalf("invalid bg.pid %q: %v", string(pidRaw), perr)
	}
	killDeadline := time.Now().Add(time.Second)
	for time.Now().Before(killDeadline) {
		if kerr := syscall.Kill(bgPID, 0); errors.Is(kerr, syscall.ESRCH) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if kerr := syscall.Kill(bgPID, 0); !errors.Is(kerr, syscall.ESRCH) {
		_ = syscall.Kill(bgPID, syscall.SIGKILL)
		t.Fatalf("expected background grandchild pid %d to be killed on shim exit, still alive (err=%v)", bgPID, kerr)
	}
}

func TestCommandRunnerPluginProtocolAndSecurityChecks(t *testing.T) {
	exePath := buildSandboxPluginHelperBinary(t)
	t.Setenv("OAP_TEST_SANDBOX_PLUGIN", "1")

	repoDir := initTestGitRepo(t, map[string]string{"a.txt": "one\n"})
	ctx := context.Background()

	runner := &sandbox.CommandRunner{
		RunnerName: "mock-cloud",
		Command:    []string{exePath},
		Timeout:    10 * time.Second,
	}
	reg := sandbox.NewRegistry()
	if err := reg.Register(runner); err != nil {
		t.Fatal(err)
	}
	if got, ok := reg.Get("mock-cloud"); !ok || got.Name() != "mock-cloud" {
		t.Fatal("Registry failed to look up mock-cloud runner")
	}

	env, err := runner.Prepare(ctx, sandbox.SandboxSpec{
		RunID:      "cmd-1",
		RepoDir:    repoDir,
		RepoConfig: domain.RepoConfig{Image: "base:1"},
	})
	if err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	inst, err := runner.Start(ctx, env)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = runner.Destroy(ctx, inst) }()

	var stdout bytes.Buffer
	code, err := runner.Exec(ctx, inst, sandbox.ExecRequest{
		Argv:   []string{"agent", "--step"},
		Stdin:  strings.NewReader("go"),
		Stdout: &stdout,
	})
	if err != nil || code != 0 || stdout.String() != "ok:vm-42\n" {
		t.Fatalf("Exec unexpected: code=%d err=%v out=%q", code, err, stdout.String())
	}

	patch, err := runner.ExtractDiff(ctx, inst)
	if err != nil {
		t.Fatalf("ExtractDiff failed: %v", err)
	}
	if !strings.Contains(string(patch), "plugin:agent --step:go") {
		t.Fatalf("expected plugin workspace diff, got:\n%s", string(patch))
	}

	// Secret and disguised .mcp.json/symlink/binary patches returned by plugin must fail closed.
	t.Setenv("OAP_TEST_PLUGIN_MODE", "secret-diff")
	t.Setenv("OAP_TEST_PLUGIN_SECRET", synthSecret(t, "gh"+"p_", 36))
	if _, err := runner.ExtractDiff(ctx, inst); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for secret in plugin diff, got %v", err)
	}
	for _, tc := range []struct {
		mode string
		want error
	}{
		{"diff-noprefix-mcp", security.ErrPathDenied},
		{"diff-cquoted-mcp", security.ErrPathDenied},
		{"diff-tab-mcp", security.ErrPathDenied},
		{"diff-abs-path", security.ErrPathDenied},
		{"diff-space-mcp", security.ErrPathDenied},
		{"diff-bad-quote", security.ErrPathDenied},
		{"diff-binary", security.ErrPathDenied},
		{"diff-symlink", security.ErrSymlinkEscape},
		{"diff-index-symlink", security.ErrSymlinkEscape},
		{"diff-gitlink", security.ErrSymlinkEscape},
		{"diff-octal-symlink", security.ErrSymlinkEscape},
		{"diff-symlink-perms", security.ErrSymlinkEscape},
		{"diff-mode-change-symlink", security.ErrSymlinkEscape},
		{"diff-octal-gitlink", security.ErrSymlinkEscape},
		{"diff-fifo-mode", security.ErrSymlinkEscape},
		{"diff-setuid-mode", security.ErrSymlinkEscape},
		{"diff-index-octal-symlink", security.ErrSymlinkEscape},
		{"diff-preamble-bad-hunk", security.ErrPathDenied},
		{"diff-preamble-valid-hunk", security.ErrPathDenied},
		{"diff-preamble-spaced-hunk", security.ErrPathDenied},
		{"diff-preamble-signed-hunk", security.ErrPathDenied},
		{"diff-after-valid-blank-hunk", security.ErrPathDenied},
		{"diff-rename-old-new-mcp", security.ErrPathDenied},
		{"diff-rename-old-git", security.ErrPathDenied},
		{"diff-space-ts-mcp", security.ErrPathDenied},
		{"diff-space-ts-dir-mcp", security.ErrPathDenied},
		{"diff-space-ts-old-git", security.ErrPathDenied},
		{"diff-quoted-space-ts-mcp", security.ErrPathDenied},
		{"diff-cr-rename-mcp", security.ErrPathDenied},
		{"diff-cr-unified-mcp", security.ErrPathDenied},
		{"diff-cr-unified-git", security.ErrPathDenied},
		{"diff-leading-tab-mcp", security.ErrPathDenied},
		{"diff-tab-header-mcp", security.ErrPathDenied},
		{"diff-index-header-mcp", security.ErrPathDenied},
		{"diff-empty-header-path", security.ErrPathDenied},
		{"diff-mixed-quoted-git-mcp", security.ErrPathDenied},
		{"diff-context-stars-git", security.ErrPathDenied},
		{"diff-indent-space-mcp", security.ErrPathDenied},
		{"diff-indent-tab-mcp", security.ErrPathDenied},
		{"diff-indent-x-mcp", security.ErrPathDenied},
		{"diff-indent-space-symlink", security.ErrPathDenied},
		{"diff-appended-indent-mcp", security.ErrPathDenied},
	} {
		t.Setenv("OAP_TEST_PLUGIN_MODE", tc.mode)
		if _, derr := runner.ExtractDiff(ctx, inst); !errors.Is(derr, tc.want) {
			t.Fatalf("plugin diff mode %s: expected %v, got %v", tc.mode, tc.want, derr)
		}
	}

	t.Setenv("OAP_TEST_PLUGIN_MODE", "diff-hunk-sql-comment")
	sqlPatch, derr := runner.ExtractDiff(ctx, inst)
	if derr != nil || !strings.Contains(string(sqlPatch), "--- /etc/passwd") {
		t.Fatalf("expected valid SQL comment deletion hunk to pass without false positive, got err=%v patch=%q", derr, string(sqlPatch))
	}

	for _, validMode := range []string{"diff-valid-pure-rename", "diff-valid-mode-change"} {
		t.Setenv("OAP_TEST_PLUGIN_MODE", validMode)
		if _, derr := runner.ExtractDiff(ctx, inst); derr != nil {
			t.Fatalf("expected canonical git diff %s to succeed, got %v", validMode, derr)
		}
	}

	// Reject req.Dir traversal and streaming stdin pipes in CommandRunner.Exec.
	if _, derr := runner.Exec(ctx, inst, sandbox.ExecRequest{
		Argv: []string{"true"},
		Dir:  "../outside",
	}); !errors.Is(derr, security.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for CommandRunner req.Dir escape, got %v", derr)
	}
	pr, pw, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	_ = pw.Close()
	_, serr := runner.Exec(ctx, inst, sandbox.ExecRequest{Argv: []string{"true"}, Stdin: pr})
	_ = pr.Close()
	if !errors.Is(serr, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for streaming pipe stdin, got %v", serr)
	}

	// Verify plugin error modes are value-free and kill grandchildren cleanly.
	for _, mode := range []string{"bad-protocol", "plugin-error", "grandchild-hang"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("OAP_TEST_PLUGIN_MODE", mode)
			badRunner := &sandbox.CommandRunner{Command: []string{exePath}, Timeout: 120 * time.Millisecond}
			start := time.Now()
			_, perr := badRunner.Prepare(ctx, sandbox.SandboxSpec{RunID: "err-1", RepoDir: repoDir})
			if !errors.Is(perr, security.ErrPluginFailed) {
				t.Fatalf("mode %s expected ErrPluginFailed, got %v", mode, perr)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatalf("mode %s hung past timeout (%s)", mode, time.Since(start))
			}
			if strings.Contains(perr.Error(), "sensitive internal") {
				t.Fatalf("plugin error leaked raw payload: %q", perr.Error())
			}
		})
	}
}

func TestVerifyPatchCommandRunnerPrepareSeesOnlyUnpatchedBaseRef(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repoDir := initTestGitRepo(t, map[string]string{
		"base.txt": "clean-base\n",
	})

	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test fixture git command (2026-12-17)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@local",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@local",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	baseCommit := runGit("rev-parse", "HEAD")

	// Commit an agent patch onto HEAD (exactly mirroring PublishPipeline committing before VerifyPatch).
	if err := os.WriteFile(filepath.Join(repoDir, "injected.txt"), []byte("agent-patched-content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "injected.txt")
	runGit("commit", "-m", "agent patch commit")
	patch := []byte(runGit("diff", baseCommit, "HEAD") + "\n")

	// Write a tiny oap.plugin.v1 sandbox plugin that fails prepare if injected.txt or .git is present,
	// and fails start/exec if injected.txt is missing or .git is present.
	pluginScript := filepath.Join(t.TempDir(), "verify-plugin.sh")
	scriptBody := `#!/bin/sh
set -eu
req=$(cat)
op=$(printf '%s' "$req" | sed -n 's/.*"op":"\([^"]*\)".*/\1/p')
repo_dir=$(printf '%s' "$req" | sed -n 's/.*"repo_dir":"\([^"]*\)".*/\1/p')
work_dir=$(printf '%s' "$req" | sed -n 's/.*"work_dir":"\([^"]*\)".*/\1/p')
case "$op" in
  prepare)
    test -f "$repo_dir/base.txt"
    test ! -e "$repo_dir/injected.txt"
    test ! -e "$repo_dir/.git"
    printf '{"protocol":"oap.plugin.v1","image":"verified-base:1"}\n'
    ;;
  start)
    test -f "$work_dir/base.txt"
    test -f "$work_dir/injected.txt"
    test ! -e "$work_dir/.git"
    test ! -e "$repo_dir/.git"
    printf '{"protocol":"oap.plugin.v1","work_dir":"%s"}\n' "$work_dir"
    ;;
  exec)
    test -f "$work_dir/injected.txt"
    test ! -e "$work_dir/.git"
    printf '{"protocol":"oap.plugin.v1","exit_code":0,"stdout":"verified-ok\\n"}\n'
    ;;
  destroy)
    printf '{"protocol":"oap.plugin.v1"}\n'
    ;;
  *)
    printf '{"protocol":"oap.plugin.v1","error":"unknown op"}\n'
    exit 1
    ;;
esac
`
	if err := os.WriteFile(pluginScript, []byte(scriptBody), 0o700); err != nil { //nolint:gosec // executable test plugin script (2026-12-17)
		t.Fatal(err)
	}

	runner := &sandbox.CommandRunner{
		RunnerName: "cmd-verify-check",
		Command:    []string{pluginScript},
		Timeout:    10 * time.Second,
	}
	ev, err := sandbox.VerifyPatch(ctx, runner, sandbox.VerifyPatchSpec{
		RunID:       "run-cmd-prep-base",
		BaseRepoDir: repoDir,
		BaseCommit:  baseCommit,
		RepoConfig:  domain.RepoConfig{Setup: []string{"echo setup"}},
		Patch:       patch,
		Commands:    []string{"true"},
		WorkRoot:    t.TempDir(),
	})
	if err != nil {
		t.Fatalf("VerifyPatch with CommandRunner failed: %v", err)
	}
	if !ev.Verified || ev.BaseCommit != baseCommit || ev.Runner != "cmd-verify-check" {
		t.Fatalf("unexpected verify evidence: %+v", ev)
	}
}

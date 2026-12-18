package sandbox_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// writeGitTrapScript writes a zero-quoting executable trap script that creates sentinelPath
// whenever invoked, plus verifies via a positive control that untrusted host `git diff`
// against a repo configured with this script WOULD actually execute it.
func writeGitTrapScript(t *testing.T, sentinelPath string) string {
	t.Helper()
	trapDir := t.TempDir()
	trapScript := filepath.Join(trapDir, "trip.sh")
	body := "#!/bin/sh\nprintf tripped > '" + sentinelPath + "'\n"
	if err := os.WriteFile(trapScript, []byte(body), 0o700); err != nil { //nolint:gosec // executable test trap script inside temp dir (2026-12-18)
		t.Fatal(err)
	}
	return trapScript
}

func assertPositiveGitTrapControl(t *testing.T, trapScript, sentinelPath string) {
	t.Helper()
	ctrlRepo := initTestGitRepo(t, map[string]string{"probe.txt": "v1\n"})
	if err := os.WriteFile(filepath.Join(ctrlRepo, "probe.txt"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	poison := "[core]\n\trepositoryformatversion = 0\n[diff]\n\texternal = " + trapScript + "\n"
	if err := os.WriteFile(filepath.Join(ctrlRepo, ".git", "config"), []byte(poison), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), "git", "-c", "core.fsmonitor=false", "-C", ctrlRepo, "diff", "HEAD") //nolint:gosec // positive control proving untrusted git diff triggers trap (2026-12-18)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0"}
	_ = cmd.Run()
	if _, err := os.Stat(sentinelPath); err != nil {
		t.Fatalf("positive control failed: untrusted host git diff did not invoke trap script: %v", err)
	}
	_ = os.Remove(sentinelPath)
}

func TestVerifyIntegrityFailClosedCompletenessAndPostVerifyHygiene(t *testing.T) {
	ctx := context.Background()
	direct := &sandbox.DirectRunner{}

	// 1. Fail closed when snapshot or pre-verify integrity state is missing.
	if _, err := sandbox.CaptureVerifyIntegrityState(ctx, nil); err == nil {
		t.Fatal("expected nil snapshot capture to fail closed")
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, direct, nil, nil, true); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected nil instance post-verify check to fail closed with ErrPathDenied, got %v", err)
	}

	repoDir := initTestGitRepo(t, map[string]string{
		"README.md":  "hello\n",
		"src/app.go": "package app\n",
	})
	snap, err := sandbox.CreateSnapshot(ctx, "run-vi-1", repoDir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snap.Cleanup() }()
	inst := &sandbox.Instance{RunID: "run-vi-1", Runner: direct.Name(), WorkDir: snap.WorkDir, Workspace: snap}

	if err := sandbox.VerifyPostVerifyWorkspace(ctx, direct, inst, nil, true); !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected missing pre-verify state to fail closed with ErrVerifyFailed, got %v", err)
	}

	// Incomplete hygiene scan (cancelled context) MUST fail closed with ErrPathDenied so callers discard diffs!
	cancelCtx, cancelNow := context.WithCancel(ctx)
	cancelNow()
	if err := sandbox.VerifyPostVerifyWorkspace(cancelCtx, direct, inst, nil, false); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected cancelled post-verify hygiene scan to return ErrPathDenied, got %v", err)
	}

	// 2. Arm an empirically verified trap script in WorkDir/.git/config (positive control proves
	// untrusted host git WOULD fire it); OAP extraction & verification must NEVER fire it!
	sentinel := filepath.Join(t.TempDir(), "git-pwned")
	trapScript := writeGitTrapScript(t, sentinel)
	assertPositiveGitTrapControl(t, trapScript, sentinel)

	poisonCfg := "[core]\n\trepositoryformatversion = 0\n\tfsmonitor = " + trapScript + "\n[diff]\n\texternal = " + trapScript + "\n"
	if err := os.WriteFile(filepath.Join(snap.WorkDir, ".git", "config"), []byte(poisonCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Agent creates newly added binary file, newly added empty file, executable script,
	// space-containing path, and internal symlink.
	binPath := filepath.Join(snap.WorkDir, "new.bin")
	if err := os.WriteFile(binPath, []byte{0x00, 0x01, 0xff, 0xfe, 0x42}, 0o600); err != nil {
		t.Fatal(err)
	}
	emptyPath := filepath.Join(snap.WorkDir, "empty.txt")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(snap.WorkDir, "tool.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	spacedPath := filepath.Join(snap.WorkDir, "dir with space", "file name.txt")
	if err := os.MkdirAll(filepath.Dir(spacedPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spacedPath, []byte("spaced-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(snap.WorkDir, "doc-link")
	if err := os.Symlink("README.md", linkPath); err != nil {
		t.Fatal(err)
	}

	patch, state, err := sandbox.ExtractDiffAndCaptureVerifyIntegrity(ctx, direct, inst, true)
	if err != nil || len(patch) == 0 || state == nil {
		t.Fatalf("ExtractDiffAndCaptureVerifyIntegrity failed: len=%d state=%v err=%v", len(patch), state != nil, err)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatal("host executed malicious WorkDir/.git/config during ExtractDiffAndCaptureVerifyIntegrity")
	}

	// Ordinary untracked verify artifact (__pycache__/mod.pyc) must pass post-verify integrity!
	pycPath := filepath.Join(snap.WorkDir, "__pycache__", "mod.cpython-312.pyc")
	if err := os.MkdirAll(filepath.Dir(pycPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pycPath, []byte{0x00, 0xca, 0xfe}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, direct, inst, state, true); err != nil {
		t.Fatalf("expected untracked verify artifact to pass post-verify check, got %v", err)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatal("host executed malicious WorkDir/.git/config during VerifyPostVerifyWorkspace")
	}

	// 3. Mutating a newly added binary file MUST fail closed.
	if err := os.WriteFile(binPath, []byte{0x00, 0x01, 0xff, 0xfe, 0x99}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, direct, inst, state, true); !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected newly added binary mutation to fail with ErrVerifyFailed, got %v", err)
	}
	if err := os.WriteFile(binPath, []byte{0x00, 0x01, 0xff, 0xfe, 0x42}, 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Mutating a newly added empty file MUST fail closed.
	if err := os.WriteFile(emptyPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, direct, inst, state, true); !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected newly added empty file mutation to fail with ErrVerifyFailed, got %v", err)
	}
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. Changing executable bit on a regular file MUST fail closed.
	if err := os.Chmod(scriptPath, 0o700); err != nil { //nolint:gosec // test toggles owner executable bit 0o700 to verify mode fingerprinting (2026-12-18)
		t.Fatal(err)
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, direct, inst, state, true); !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected executable bit change to fail with ErrVerifyFailed, got %v", err)
	}
	if err := os.Chmod(scriptPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// 6. Retargeting a symlink MUST fail closed.
	if err := os.Remove(linkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("src/app.go", linkPath); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, direct, inst, state, true); !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected symlink target mutation to fail with ErrVerifyFailed, got %v", err)
	}
	if err := os.Remove(linkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("README.md", linkPath); err != nil {
		t.Fatal(err)
	}

	// 7. Mutating a path containing spaces MUST fail closed.
	if err := os.WriteFile(spacedPath, []byte("spaced-v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, direct, inst, state, true); !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected spaced-path mutation to fail with ErrVerifyFailed, got %v", err)
	}
	if err := os.WriteFile(spacedPath, []byte("spaced-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 8. Post-verification workspace hygiene: banned .mcp.json created by verify MUST fail closed
	// with ErrPathDenied even when checkMutations is false!
	mcpPath := filepath.Join(snap.WorkDir, ".mcp.json")
	if err := os.WriteFile(mcpPath, []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, direct, inst, state, false); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected post-verify .mcp.json to fail closed with ErrPathDenied, got %v", err)
	}
	_ = os.Remove(mcpPath)

	// 9. Post-verification escaping symlink and symlink-to-.git MUST fail closed with ErrSymlinkEscape!
	evilLink := filepath.Join(snap.WorkDir, "escape-link")
	if err := os.Symlink("/etc/passwd", evilLink); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, direct, inst, state, false); !errors.Is(err, security.ErrSymlinkEscape) {
		t.Fatalf("expected post-verify escaping symlink to fail with ErrSymlinkEscape, got %v", err)
	}
	_ = os.Remove(evilLink)

	gitLink := filepath.Join(snap.WorkDir, "git-cfg-link")
	if err := os.Symlink(".git/config", gitLink); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, direct, inst, state, false); !errors.Is(err, security.ErrSymlinkEscape) {
		t.Fatalf("expected post-verify symlink to .git/config to fail with ErrSymlinkEscape, got %v", err)
	}
	_ = os.Remove(gitLink)
}

func TestDockerContainerPoisonedGitConfigAndQuiescedVerifyIntegrity(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real docker container test in -short mode")
	}
	if err := exec.CommandContext(context.Background(), "docker", "info").Run(); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("docker daemon unavailable in CI: %v", err)
		}
		t.Skipf("docker daemon unavailable: %v", err)
	}
	if err := exec.CommandContext(context.Background(), "docker", "image", "inspect", "alpine:latest").Run(); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("alpine:latest image missing in CI: %v", err)
		}
		t.Skipf("alpine:latest image not cached locally: %v", err)
	}

	ctx := context.Background()
	repoDir := initTestGitRepo(t, map[string]string{"app.txt": "base\n"})
	sentinel := filepath.Join(t.TempDir(), "host-git-pwned")
	trapScript := writeGitTrapScript(t, sentinel)
	assertPositiveGitTrapControl(t, trapScript, sentinel)

	runner := &sandbox.DockerRunner{DefaultImage: "alpine:latest"}
	prep, err := runner.Prepare(ctx, sandbox.SandboxSpec{
		RunID:      "run-dk-gitpoison",
		RepoDir:    repoDir,
		RepoConfig: domain.RepoConfig{Image: "alpine:latest"},
		NoProxy:    true,
		WorkRoot:   t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	inst, err := runner.Start(ctx, prep)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runner.Destroy(context.Background(), inst) }()

	// Inside the container, modify app.txt AND poison /workspace/.git/config with the live trap script.
	script := "printf 'updated\\n' > /workspace/app.txt && printf '[core]\\n\\trepositoryformatversion = 0\\n\\tfsmonitor = " +
		trapScript + "\\n[diff]\\n\\texternal = " + trapScript + "\\n' > /workspace/.git/config"
	var out, errOut bytes.Buffer
	code, err := runner.Exec(ctx, inst, sandbox.ExecRequest{
		Argv:   []string{"sh", "-c", script},
		Stdout: &out,
		Stderr: &errOut,
	})
	if err != nil || code != 0 {
		t.Fatalf("docker exec failed: code=%d err=%v stderr=%s", code, err, errOut.String())
	}

	// Single quiesced window extracts diff + captures pre-verify integrity atomically.
	patch, state, err := sandbox.ExtractDiffAndCaptureVerifyIntegrity(ctx, runner, inst, true)
	if err != nil {
		t.Fatalf("ExtractDiffAndCaptureVerifyIntegrity failed: %v", err)
	}
	if !bytes.Contains(patch, []byte("+updated")) {
		t.Fatalf("expected updated diff, got:\n%s", string(patch))
	}
	// Run a verify command inside Docker that creates an untracked artifact.
	code, err = runner.Exec(ctx, inst, sandbox.ExecRequest{
		Argv: []string{"sh", "-c", "mkdir -p /workspace/.cache && echo ok > /workspace/.cache/verify.tmp"},
	})
	if err != nil || code != 0 {
		t.Fatalf("docker verify exec failed: code=%d err=%v", code, err)
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, runner, inst, state, true); err != nil {
		t.Fatalf("VerifyPostVerifyWorkspace failed: %v", err)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatal("host executed container-poisoned .git/config!")
	}
}

type failingQuiescerRunner struct {
	*sandbox.DirectRunner
	quiesceErr error
}

func (f *failingQuiescerRunner) WithQuiesced(_ context.Context, _ *sandbox.Instance, _ func() error) error {
	return f.quiesceErr
}

func TestVerifyPostVerifyQuiesceFailureMapsToPathDenied(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestGitRepo(t, map[string]string{"app.txt": "v1\n"})
	snap, err := sandbox.CreateSnapshot(ctx, "run-qfail-1", repoDir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snap.Cleanup() }()

	direct := &sandbox.DirectRunner{}
	inst := &sandbox.Instance{RunID: "run-qfail-1", Runner: direct.Name(), WorkDir: snap.WorkDir, Workspace: snap}
	_, state, err := sandbox.ExtractDiffAndCaptureVerifyIntegrity(ctx, direct, inst, true)
	if err != nil {
		t.Fatalf("ExtractDiffAndCaptureVerifyIntegrity failed: %v", err)
	}

	// Any quiescence error (e.g., Docker inspect/pause timeout returning UpstreamFailedError)
	// before hygiene finishes MUST map to security.ErrPathDenied so callers discard diffs!
	qFailRunner := &failingQuiescerRunner{
		DirectRunner: direct,
		quiesceErr:   security.UpstreamFailedError("cannot quiesce running container"),
	}
	for _, checkMutations := range []bool{false, true} {
		if err := sandbox.VerifyPostVerifyWorkspace(ctx, qFailRunner, inst, state, checkMutations); !errors.Is(err, security.ErrPathDenied) {
			t.Fatalf("checkMutations=%v: expected quiesce failure to fail closed with ErrPathDenied, got %v", checkMutations, err)
		}
	}
}

func TestCommandRunnerNonEmptyPluginDiffAtomicVerification(t *testing.T) {
	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OAP_TEST_SANDBOX_PLUGIN", "1")

	ctx := context.Background()
	repoDir := initTestGitRepo(t, map[string]string{"app.txt": "v1\n"})
	// Nest WorkRoot inside an unrelated parent git repo with a colon in the directory name
	// AND an incompatible ancestor .git/config (`core.repositoryformatversion=99`) so any
	// ancestor .git discovery causes `git apply` to fail (verified via positive control).
	parentRepo := initTestGitRepo(t, map[string]string{"parent.txt": "ancestor\n"})
	cfgTrap := exec.CommandContext(ctx, "git", "-C", parentRepo, "config", "core.repositoryformatversion", "99") //nolint:gosec // temp test repo config (2026-12-18)
	if out, err := cfgTrap.CombinedOutput(); err != nil {
		t.Fatalf("configure ancestor git trap failed: %v\n%s", err, out)
	}
	nestedWorkRoot := filepath.Join(parentRepo, "nested:colon:workroot")
	posDir := filepath.Join(nestedWorkRoot, "pos-check")
	if err := os.MkdirAll(posDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(posDir, "app.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateAPatch := "diff --git a/app.txt b/app.txt\nindex 0000001..0000002 100644\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-v1\n+v2\n"
	posCmd := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "apply", "--binary", "--whitespace=nowarn", "-") //nolint:gosec // positive control verifying ancestor discovery breaks unisolated git apply (2026-12-18)
	posCmd.Dir = posDir
	posCmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0"}
	posCmd.Stdin = bytes.NewReader([]byte(stateAPatch))
	if err := posCmd.Run(); err == nil {
		t.Fatal("positive control failed: unisolated git apply unexpectedly succeeded inside broken ancestor repo")
	}

	runner := &sandbox.CommandRunner{
		RunnerName: "mock-atomic",
		Command:    []string{exePath},
		Timeout:    10 * time.Second,
	}
	env, err := runner.Prepare(ctx, sandbox.SandboxSpec{
		RunID:      "cmd-atomic-1",
		RepoDir:    repoDir,
		WorkRoot:   nestedWorkRoot,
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

	// Mutate workspace to state A ("v2\n") and return a non-empty equivalent plugin patch
	// with distinct index headers (exercising verifyPluginPatchMatchesStagedState).
	if err := os.WriteFile(filepath.Join(inst.WorkDir, "app.txt"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	diffFile := filepath.Join(t.TempDir(), "plugin.patch")
	if err := os.WriteFile(diffFile, []byte(stateAPatch), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OAP_TEST_PLUGIN_MODE", "custom-diff-file")
	t.Setenv("OAP_TEST_PLUGIN_DIFF_FILE", diffFile)

	gotPatch, state, err := sandbox.ExtractDiffAndCaptureVerifyIntegrity(ctx, runner, inst, true)
	if err != nil {
		t.Fatalf("expected matching non-empty plugin patch to pass atomic verification, got %v", err)
	}
	if string(gotPatch) != stateAPatch {
		t.Fatalf("expected plugin patch to be returned unchanged, got:\n%s", string(gotPatch))
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, runner, inst, state, true); err != nil {
		t.Fatalf("expected unmodified workspace to pass post-verify integrity check, got %v", err)
	}

	// Mutate workspace to state B ("v3\n"):
	// 1. Existing integrity state from state A must detect mutation during post-verify.
	if err := os.WriteFile(filepath.Join(inst.WorkDir, "app.txt"), []byte("v3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.VerifyPostVerifyWorkspace(ctx, runner, inst, state, true); !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected post-verify mutation to fail with ErrVerifyFailed, got %v", err)
	}
	// 2. Stale/mismatching non-empty plugin patch (still representing state A while workspace is state B)
	//    MUST fail closed during ExtractDiffAndCaptureVerifyIntegrity!
	if _, _, err := sandbox.ExtractDiffAndCaptureVerifyIntegrity(ctx, runner, inst, true); !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected mismatching plugin patch vs current workspace to fail with ErrVerifyFailed, got %v", err)
	}
}

func TestTrackedGitignoredFileCapturedAndPluginOmissionRejected(t *testing.T) {
	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OAP_TEST_SANDBOX_PLUGIN", "1")

	ctx := context.Background()
	// Create a repository with a tracked file (`tracked.gen`) that is ALSO covered by `.gitignore`,
	// plus verify that untracked ignored artifacts cannot bypass CommandRunner patch equivalence.
	repoDir := initTestGitRepo(t, map[string]string{
		".gitignore": "tracked.gen\n*.tmp\n",
		"app.txt":    "v1\n",
	})
	if err := os.WriteFile(filepath.Join(repoDir, "tracked.gen"), []byte("gen-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"-C", repoDir, "add", "-f", "tracked.gen"},
		{"-C", repoDir, "-c", "user.name=test", "-c", "user.email=test@local", "commit", "-q", "-m", "track ignored file"},
	} {
		cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // temp git repo fixture (2026-12-18)
		if out, cerr := cmd.CombinedOutput(); cerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, cerr, out)
		}
	}

	// 1. DirectRunner (CreateSnapshot with `git add -A -f`) MUST capture edits to tracked.gen!
	direct := &sandbox.DirectRunner{}
	dEnv, err := direct.Prepare(ctx, sandbox.SandboxSpec{RunID: "direct-gitign-1", RepoDir: repoDir, NoProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	dInst, err := direct.Start(ctx, dEnv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = direct.Destroy(ctx, dInst) }()
	if err := os.WriteFile(filepath.Join(dInst.WorkDir, "tracked.gen"), []byte("gen-v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	directPatch, _, err := sandbox.ExtractDiffAndCaptureVerifyIntegrity(ctx, direct, dInst, true)
	if err != nil {
		t.Fatalf("DirectRunner ExtractDiffAndCaptureVerifyIntegrity failed: %v", err)
	}
	if !bytes.Contains(directPatch, []byte("+gen-v2")) {
		t.Fatalf("expected tracked-but-gitignored file change in host diff, got:\n%s", string(directPatch))
	}

	// 2. CommandRunner with non-empty plugin patch MUST unconditionally verify workspace equivalence:
	//    even if a plugin returns a patch byte-equal to hostPatch while an untracked `.tmp` file
	//    remains in the workspace (absent from the patch), verification MUST fail closed!
	cmdRunner := &sandbox.CommandRunner{
		RunnerName: "mock-gitign",
		Command:    []string{exePath},
		Timeout:    10 * time.Second,
	}
	cEnv, err := cmdRunner.Prepare(ctx, sandbox.SandboxSpec{
		RunID:      "cmd-gitign-1",
		RepoDir:    repoDir,
		RepoConfig: domain.RepoConfig{Image: "base:1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cInst, err := cmdRunner.Start(ctx, cEnv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmdRunner.Destroy(ctx, cInst) }()
	if err := os.WriteFile(filepath.Join(cInst.WorkDir, "tracked.gen"), []byte("gen-v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cInst.WorkDir, "hidden.tmp"), []byte("unpatched\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Compute exact hostPatch (which omits hidden.tmp because of *.tmp in .gitignore).
	hostPatch, err := sandbox.ExtractSnapshotDiff(ctx, cInst.Workspace, security.NewSecretBackstop(), nil)
	if err != nil {
		t.Fatal(err)
	}
	diffFile := filepath.Join(t.TempDir(), "plugin-host-equal.patch")
	if err := os.WriteFile(diffFile, hostPatch, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OAP_TEST_PLUGIN_MODE", "custom-diff-file")
	t.Setenv("OAP_TEST_PLUGIN_DIFF_FILE", diffFile)
	if _, _, err := sandbox.ExtractDiffAndCaptureVerifyIntegrity(ctx, cmdRunner, cInst, true); !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected plugin patch omitting workspace hidden.tmp to fail with ErrVerifyFailed, got %v", err)
	}
	// Once hidden.tmp is removed so the plugin patch reproduces the exact workspace state, it succeeds!
	if err := os.Remove(filepath.Join(cInst.WorkDir, "hidden.tmp")); err != nil {
		t.Fatal(err)
	}
	if gotPatch, _, err := sandbox.ExtractDiffAndCaptureVerifyIntegrity(ctx, cmdRunner, cInst, true); err != nil {
		t.Fatalf("expected exact matching plugin patch (including tracked.gen) to pass, got %v", err)
	} else if !bytes.Contains(gotPatch, []byte("+gen-v2")) {
		t.Fatalf("expected tracked.gen in verified plugin patch, got:\n%s", string(gotPatch))
	}
}

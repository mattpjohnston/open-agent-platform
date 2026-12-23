package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// DirectRunner executes commands in an isolated host workspace snapshot via
// proxy.RunShim (stripping host credentials and forwarding loopback traffic to the
// host UDS proxy) and extracts verified host diffs.
type DirectRunner struct {
	DisableSignalForwarding bool
}

// Name returns the built-in runner identifier "direct".
func (d *DirectRunner) Name() string {
	return "direct"
}

// Prepare validates direct sandbox configuration without mutating the source repository.
func (d *DirectRunner) Prepare(_ context.Context, spec SandboxSpec) (*PreparedEnv, error) {
	if err := validateSandboxID(spec.RunID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(spec.RepoDir) == "" {
		return nil, security.InvalidInputError("repository path must not be empty")
	}
	if !spec.NoProxy && strings.TrimSpace(spec.ProxySocketPath) == "" {
		return nil, security.InvalidInputError("direct runner requires proxy socket path")
	}
	effectiveCaps, err := resolveEffectiveSandboxCaps(domain.SandboxResourceCaps{}, spec.ResourceCeilings, spec.RepoConfig)
	if err != nil {
		return nil, err
	}
	backstop := spec.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	var patchCopy []byte
	if len(spec.Patch) > 0 {
		patchCopy = append([]byte(nil), spec.Patch...)
	}
	env := &PreparedEnv{
		RunID:            spec.RunID,
		Runner:           d.Name(),
		RepoDir:          spec.RepoDir,
		BaseRef:          strings.TrimSpace(spec.BaseRef),
		WorkRoot:         spec.WorkRoot,
		ResourceCaps:     effectiveCaps,
		ProxySocketPath:  spec.ProxySocketPath,
		ShimBinaryPath:   spec.ShimBinaryPath,
		PlaceholderToken: spec.PlaceholderToken,
		NoProxy:          spec.NoProxy,
		Patch:            patchCopy,
		StripGit:         spec.StripGit,
		Backstop:         backstop,
		Canary:           spec.Canary,
	}
	if env.NoProxy {
		env.ProxySocketPath = ""
		env.PlaceholderToken = ""
	}
	return env, nil
}

// Start creates an isolated host workspace snapshot for direct execution.
func (d *DirectRunner) Start(ctx context.Context, env *PreparedEnv) (*Instance, error) {
	if env == nil {
		return nil, security.InvalidInputError("prepared environment must not be nil")
	}
	if err := validateSandboxID(env.RunID); err != nil {
		return nil, err
	}
	snap, err := createSnapshotForRef(ctx, env.RunID, env.RepoDir, env.BaseRef, env.WorkRoot)
	if err != nil {
		return nil, err
	}
	if err := applyPatchAndStripGit(ctx, snap.WorkDir, env.Patch, env.StripGit); err != nil {
		_ = snap.Cleanup()
		return nil, err
	}
	backstop := env.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	return &Instance{
		RunID:     env.RunID,
		Runner:    d.Name(),
		WorkDir:   snap.WorkDir,
		Workspace: snap,
		Prepared:  env,
		Backstop:  backstop,
		Canary:    env.Canary,
	}, nil
}

// Exec runs req.Argv wrapped in proxy.RunShim inside the isolated snapshot WorkDir.
func (d *DirectRunner) Exec(ctx context.Context, inst *Instance, req ExecRequest) (int, error) {
	if inst == nil || inst.Workspace == nil || inst.Prepared == nil {
		return 1, security.InvalidInputError("direct sandbox instance is not running")
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return 1, security.InvalidInputError("exec command must not be empty")
	}

	execDir := inst.WorkDir
	if strings.TrimSpace(req.Dir) != "" {
		if err := security.VerifyPathWithinRoot(inst.WorkDir, req.Dir); err != nil {
			return 1, err
		}
		execDir = filepath.Join(inst.WorkDir, filepath.FromSlash(req.Dir))
	}

	backstop := inst.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	if inst.Prepared.NoProxy {
		isoHome, err := os.MkdirTemp("", "oap-verify-home-")
		if err != nil {
			return 1, security.InvalidInputError("cannot create isolated verify home")
		}
		defer func() { _ = os.RemoveAll(isoHome) }()

		directEnv := []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + isoHome,
			"TMPDIR=" + isoHome,
			"PWD=" + execDir,
			"CI=true",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_TERMINAL_PROMPT=0",
		}
		for _, kv := range req.Env {
			if err := validateSafeExecEnvKV(kv, backstop); err != nil {
				return 1, err
			}
			// Preserve isolated host HOME/TMPDIR for direct credential-free verify.
			if k, _, ok := strings.Cut(kv, "="); ok && (k == "HOME" || k == "TMPDIR") {
				continue
			}
			directEnv = append(directEnv, kv)
		}
		cmd := exec.CommandContext(ctx, req.Argv[0], req.Argv[1:]...) //nolint:gosec // explicit direct sandbox verification command in stripped env (2026-12-16)
		configureRunnerProcessGroup(cmd)
		defer killRunnerProcessGroup(cmd)
		cmd.Dir = execDir
		cmd.Env = directEnv
		cmd.Stdin = req.Stdin
		cmd.Stdout = req.Stdout
		cmd.Stderr = req.Stderr
		err = cmd.Run()
		killRunnerProcessGroup(cmd)
		return exitCodeFromExecErr(err)
	}

	envList := buildMinimalDirectEnv(inst.WorkDir)
	for _, kv := range req.Env {
		if err := validateSafeExecEnvKV(kv, backstop); err != nil {
			return 1, err
		}
		envList = append(envList, kv)
	}

	return proxy.RunShim(ctx, proxy.ShimConfig{
		SocketPath:              inst.Prepared.ProxySocketPath,
		ListenAddr:              "127.0.0.1:0",
		PlaceholderToken:        inst.Prepared.PlaceholderToken,
		Command:                 req.Argv,
		Dir:                     execDir,
		Env:                     envList,
		Stdin:                   req.Stdin,
		Stdout:                  req.Stdout,
		Stderr:                  req.Stderr,
		DisableSignalForwarding: d.DisableSignalForwarding,
	})
}

// ExtractDiff delegates diff extraction and security verification to the host snapshot verifier.
func (d *DirectRunner) ExtractDiff(ctx context.Context, inst *Instance) ([]byte, error) {
	if inst == nil || inst.Workspace == nil {
		return nil, security.InvalidInputError("direct sandbox workspace is unavailable")
	}
	return ExtractSnapshotDiff(ctx, inst.Workspace, inst.Backstop, inst.Canary)
}

func (d *DirectRunner) extractDiffAndVerifyState(ctx context.Context, inst *Instance, captureVerifyState bool) ([]byte, *VerifyIntegrityState, error) {
	if inst == nil || inst.Workspace == nil {
		return nil, nil, security.InvalidInputError("direct sandbox workspace is unavailable")
	}
	return extractSnapshotDiffWithVerifyState(ctx, inst.Workspace, inst.Backstop, inst.Canary, captureVerifyState)
}

// Destroy removes the temporary workspace snapshot.
func (d *DirectRunner) Destroy(_ context.Context, inst *Instance) error {
	if inst == nil || inst.Workspace == nil {
		return nil
	}
	return inst.Workspace.Cleanup()
}

func buildMinimalDirectEnv(workDir string) []string {
	out := make([]string, 0, 8)
	for _, key := range []string{"PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "PYTHONUNBUFFERED"} {
		if val, ok := os.LookupEnv(key); ok {
			out = append(out, key+"="+val)
		}
	}
	out = append(out, "HOME="+workDir, "PWD="+workDir)
	return out
}

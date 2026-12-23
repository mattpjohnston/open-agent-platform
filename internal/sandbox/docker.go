package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultDockerImage   = "alpine:latest"
	dockerStandbyScript  = "while :; do sleep 60; done"
	maxDockerSetupBytes  = 64 << 10
	dockerPrepTimeout    = 10 * time.Minute
	dockerDestroyTimeout = 15 * time.Second
)

// DockerRunner implements two-phase sandbox isolation over Docker containers:
// Phase 1 (Prepare) builds dependencies with optional network access, and Phase 2
// (Start/Exec) enforces --network none, --cap-drop ALL, --security-opt no-new-privileges:true,
// --pids-limit 256, read-only /opt/oap/oap shim mount, SELinux labels when active,
// and monotonically bounded --memory / --cpus container resource caps on setup and
// execution containers (Dockerfile image builds run under the host Docker builder's
// own cgroup/driver limits).
type DockerRunner struct {
	DefaultImage        string
	ResourceCeilings    domain.SandboxResourceCaps
	IsolateProcessGroup bool
}

func appendDockerResourceCapArgs(args []string, caps domain.SandboxResourceCaps) []string {
	if mem := caps.FormatDockerMemory(); mem != "" {
		args = append(args, "--memory", mem)
	}
	if cpus := caps.FormatDockerCPUs(); cpus != "" {
		args = append(args, "--cpus", cpus)
	}
	return args
}

// BuildDockerSetupCreateArgs builds the Phase-1 setup `docker create` argv with
// monotonically bounded container resource caps placed before the image separator.
func BuildDockerSetupCreateArgs(containerName, image, setupScript string, caps domain.SandboxResourceCaps) []string {
	args := []string{
		"create", "--name", containerName,
		"--init",
		"--pids-limit", "256",
		"--security-opt", "no-new-privileges:true",
	}
	args = appendDockerResourceCapArgs(args, caps)
	return append(args,
		"-w", "/workspace",
		"--", image,
		"sh", "-ec", setupScript,
	)
}

// BuildDockerRunArgs builds the Phase-2 offline hardened `docker run` argv with
// monotonically bounded container resource caps placed before the image separator.
func BuildDockerRunArgs(containerName, userSpec, image, workMount, shimMount, sockMount string, caps domain.SandboxResourceCaps) []string {
	args := []string{
		"run", "-d",
		"--name", containerName,
		"--init",
		"--network", "none",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"--pids-limit", "256",
		"--user", userSpec,
	}
	args = appendDockerResourceCapArgs(args, caps)
	if shimMount != "" && sockMount != "" {
		args = append(args, "-v", shimMount, "-v", sockMount)
	}
	return append(args,
		"-v", workMount,
		"-w", "/workspace",
		"--", image,
		"sh", "-c", dockerStandbyScript,
	)
}

// Name returns the built-in runner identifier "docker".
func (d *DockerRunner) Name() string {
	return "docker"
}

// Prepare executes Phase 1 (Dockerfile build or .oap.yaml setup commands) before offline execution.
func (d *DockerRunner) Prepare(ctx context.Context, spec SandboxSpec) (*PreparedEnv, error) {
	if err := validateSandboxID(spec.RunID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(spec.RepoDir) == "" {
		return nil, security.InvalidInputError("repository path must not be empty")
	}
	if !spec.NoProxy {
		if strings.TrimSpace(spec.ProxySocketPath) == "" {
			return nil, security.InvalidInputError("docker runner requires proxy socket path")
		}
		if err := validateSocketDirSafe(spec.ProxySocketPath); err != nil {
			return nil, err
		}
		if strings.TrimSpace(spec.ShimBinaryPath) == "" {
			return nil, security.InvalidInputError("docker runner requires shim binary path")
		}
		if _, err := os.Stat(spec.ShimBinaryPath); err != nil {
			return nil, security.InvalidInputError("shim binary path is unavailable")
		}
	}
	if spec.Backstop == nil {
		spec.Backstop = security.NewSecretBackstop()
	}

	baseImg := strings.TrimSpace(spec.RepoConfig.Image)
	if baseImg == "" {
		baseImg = strings.TrimSpace(d.DefaultImage)
	}
	if baseImg == "" {
		baseImg = defaultDockerImage
	}
	if err := (domain.RepoConfig{Image: baseImg}).Validate(); err != nil {
		return nil, security.InvalidInputError("invalid docker image reference")
	}
	effectiveCaps, err := resolveEffectiveSandboxCaps(d.ResourceCeilings, spec.ResourceCeilings, spec.RepoConfig)
	if err != nil {
		return nil, err
	}

	var patchCopy []byte
	if len(spec.Patch) > 0 {
		patchCopy = append([]byte(nil), spec.Patch...)
	}
	env := &PreparedEnv{
		RunID:            spec.RunID,
		Runner:           d.Name(),
		Image:            baseImg,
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
		Backstop:         spec.Backstop,
		Canary:           spec.Canary,
	}
	if env.NoProxy {
		env.ProxySocketPath = ""
		env.ShimBinaryPath = ""
		env.PlaceholderToken = ""
	}

	prepCtx, cancel := context.WithTimeout(ctx, dockerPrepTimeout)
	defer cancel()

	builtEphemeral := false
	cleanupPrepTag := ""
	defer func() {
		if cleanupPrepTag != "" {
			cleanCtx, ccancel := context.WithTimeout(context.Background(), dockerDestroyTimeout)
			_, _ = runDockerCommand(cleanCtx, "rmi", "-f", cleanupPrepTag)
			ccancel()
		}
	}()

	if df := strings.TrimSpace(spec.RepoConfig.Dockerfile); df != "" {
		if err := (domain.RepoConfig{Dockerfile: df}).Validate(); err != nil {
			return nil, security.InvalidInputError("invalid dockerfile path")
		}
		buildSnap, berr := createSnapshotForRef(prepCtx, spec.RunID+"-df", spec.RepoDir, env.BaseRef, spec.WorkRoot)
		if berr != nil {
			return nil, berr
		}
		defer func() { _ = buildSnap.Cleanup() }()
		if err := security.VerifyPathWithinRoot(buildSnap.WorkDir, df); err != nil {
			return nil, err
		}
		prepTag := fmt.Sprintf("oap-prep-%s:latest", strings.ToLower(spec.RunID))
		dfPath := filepath.Join(buildSnap.WorkDir, filepath.FromSlash(df))
		if err := runDockerChecked(prepCtx, "build", "-f", dfPath, "-t", prepTag, buildSnap.WorkDir); err != nil {
			return nil, security.UpstreamFailedError("docker prepare image build failed")
		}
		env.Image = prepTag
		env.EphemeralImage = true
		builtEphemeral = true
		cleanupPrepTag = prepTag
	}

	if len(spec.RepoConfig.Setup) > 0 {
		setupScript := strings.Join(spec.RepoConfig.Setup, "\n")
		if len(setupScript) > maxDockerSetupBytes || strings.ContainsRune(setupScript, '\x00') {
			return nil, security.InvalidInputError("invalid repo setup script")
		}
		if err := env.Backstop.Check([]byte(setupScript)); err != nil {
			return nil, err
		}
		setupSnap, err := createSnapshotForRef(prepCtx, spec.RunID+"-prep", spec.RepoDir, env.BaseRef, spec.WorkRoot)
		if err != nil {
			return nil, err
		}
		defer func() { _ = setupSnap.Cleanup() }()

		prepCont := "oap-setup-" + spec.RunID
		prepTag := fmt.Sprintf("oap-prep-%s:latest", strings.ToLower(spec.RunID))
		defer func() {
			forceRemoveDockerContainer(prepCont)
		}()

		if err := runDockerChecked(prepCtx, BuildDockerSetupCreateArgs(prepCont, env.Image, setupScript, effectiveCaps)...); err != nil {
			return nil, security.UpstreamFailedError("docker prepare container creation failed")
		}
		if err := runDockerChecked(prepCtx, "cp", setupSnap.WorkDir+"/.", prepCont+":/workspace"); err != nil {
			return nil, security.UpstreamFailedError("docker prepare workspace copy failed")
		}
		if err := runDockerChecked(prepCtx, "start", "-a", prepCont); err != nil {
			return nil, security.UpstreamFailedError("docker prepare setup command failed")
		}

		setupOutParent := spec.WorkRoot
		if strings.TrimSpace(setupOutParent) == "" {
			setupOutParent = os.TempDir()
		}
		if err := os.MkdirAll(setupOutParent, 0o700); err != nil {
			return nil, security.InvalidInputError("cannot create setup workspace output parent")
		}
		setupOutDir, err := os.MkdirTemp(setupOutParent, "oap-setupout-"+spec.RunID+"-")
		if err != nil {
			return nil, security.InvalidInputError("cannot create setup workspace output dir")
		}
		cleanupSetupOut := true
		defer func() {
			if cleanupSetupOut {
				_ = os.RemoveAll(setupOutDir)
			}
		}()
		if err := runDockerChecked(prepCtx, "cp", prepCont+":/workspace/.", setupOutDir); err != nil {
			return nil, security.UpstreamFailedError("docker prepare workspace capture failed")
		}
		if err := VerifyCleanWorkspaceTree(setupOutDir); err != nil {
			return nil, err
		}

		if err := runDockerChecked(prepCtx, "commit", prepCont, prepTag); err != nil {
			return nil, security.UpstreamFailedError("docker prepare commit failed")
		}
		env.SetupDir = setupOutDir
		cleanupSetupOut = false
		env.Image = prepTag
		env.EphemeralImage = true
		builtEphemeral = true
		cleanupPrepTag = prepTag
	}

	if builtEphemeral {
		cleanupPrepTag = ""
	}
	return env, nil
}

// Start launches the offline hardened Docker container for Phase 2 execution.
func (d *DockerRunner) Start(ctx context.Context, env *PreparedEnv) (*Instance, error) {
	if env == nil {
		return nil, security.InvalidInputError("prepared environment must not be nil")
	}
	cleanupOnStartFail := true
	defer func() {
		if cleanupOnStartFail {
			d.cleanupPreparedEnv(env)
		}
	}()

	if err := validateSandboxID(env.RunID); err != nil {
		return nil, err
	}
	if err := (domain.RepoConfig{Image: env.Image}).Validate(); err != nil {
		return nil, security.InvalidInputError("invalid docker image reference")
	}
	effectiveCaps, err := domain.TightenSandboxResourceCaps(d.ResourceCeilings, env.ResourceCaps)
	if err != nil {
		return nil, security.InvalidInputError("invalid sandbox resource caps")
	}
	if !env.NoProxy {
		if err := validateSocketDirSafe(env.ProxySocketPath); err != nil {
			return nil, err
		}
		if _, err := os.Stat(env.ShimBinaryPath); err != nil {
			return nil, security.InvalidInputError("shim binary path is unavailable")
		}
	}

	snap, err := createSnapshotForRef(ctx, env.RunID, env.RepoDir, env.BaseRef, env.WorkRoot)
	if err != nil {
		return nil, err
	}
	cleanupSnap := true
	defer func() {
		if cleanupSnap {
			_ = snap.Cleanup()
		}
	}()

	if env.SetupDir != "" {
		if err := clearNonGitWorkspaceEntries(snap.WorkDir); err != nil {
			return nil, err
		}
		if err := stageCleanTree(env.SetupDir, snap.WorkDir); err != nil {
			return nil, err
		}
	}
	if err := applyPatchAndStripGit(ctx, snap.WorkDir, env.Patch, env.StripGit); err != nil {
		return nil, err
	}

	selinuxEnforcing := proxy.InspectSELinux().Enforcing
	workMount := snap.WorkDir + ":/workspace"
	if selinuxEnforcing {
		workMount += ":z"
	}

	var (
		stagedShim string
		shimMount  string
		sockMount  string
	)
	containerName := "oap-run-" + env.RunID
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 || gid == 0 {
		uid, gid = 65532, 65532
	}
	userSpec := fmt.Sprintf("%d:%d", uid, gid)

	if !env.NoProxy {
		// Stage a disposable copy of the host shim binary so applying SELinux :ro,z
		// never mutates security labels on the user's original binary.
		stagedShim = filepath.Join(snap.RootDir, "oap-shim")
		if err := copyExecutableFile(env.ShimBinaryPath, stagedShim); err != nil {
			return nil, security.InvalidInputError("cannot stage container shim binary")
		}
		shimMount = stagedShim + ":/opt/oap/oap:ro"
		sockMount = filepath.Dir(env.ProxySocketPath) + ":/run/oap-proxy:ro"
		if selinuxEnforcing {
			shimMount += ",z"
			sockMount += ",z"
		}
	}
	args := BuildDockerRunArgs(containerName, userSpec, env.Image, workMount, shimMount, sockMount, effectiveCaps)

	out, err := runDockerCommand(ctx, args...)
	if err != nil {
		forceRemoveDockerContainer(containerName)
		return nil, security.UpstreamFailedError("cannot start hardened docker sandbox")
	}
	cid := strings.TrimSpace(string(out))
	if cid == "" {
		cid = containerName
	}

	backstop := env.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	cleanupSnap = false
	cleanupOnStartFail = false
	return &Instance{
		RunID:          env.RunID,
		Runner:         d.Name(),
		ContainerID:    cid,
		WorkDir:        snap.WorkDir,
		StagedShimPath: stagedShim,
		Workspace:      snap,
		Prepared:       env,
		Backstop:       backstop,
		Canary:         env.Canary,
	}, nil
}

// Exec runs req.Argv inside inst wrapped by /opt/oap/oap shim over stdio.
func (d *DockerRunner) Exec(ctx context.Context, inst *Instance, req ExecRequest) (int, error) {
	if inst == nil || strings.TrimSpace(inst.ContainerID) == "" {
		return 1, security.InvalidInputError("docker sandbox instance is not running")
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return 1, security.InvalidInputError("exec command must not be empty")
	}

	backstop := inst.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	args := []string{"exec"}
	if req.Stdin != nil {
		args = append(args, "-i")
	}
	if strings.TrimSpace(req.Dir) != "" {
		if err := security.VerifyPathWithinRoot(inst.WorkDir, req.Dir); err != nil {
			return 1, err
		}
		args = append(args, "-w", filepath.ToSlash(filepath.Join("/workspace", req.Dir)))
	} else {
		args = append(args, "-w", "/workspace")
	}

	for _, kv := range req.Env {
		if err := validateSafeExecEnvKV(kv, backstop); err != nil {
			return 1, err
		}
		args = append(args, "-e", kv)
	}

	if inst.Prepared != nil && inst.Prepared.NoProxy {
		args = append(args, inst.ContainerID)
		args = append(args, req.Argv...)
	} else {
		sockName := filepath.Base(inst.Prepared.ProxySocketPath)
		containerSock := "/run/oap-proxy/" + sockName
		token := strings.TrimSpace(inst.Prepared.PlaceholderToken)
		if token == "" {
			token = proxy.DefaultPlaceholderToken
		}
		args = append(args,
			inst.ContainerID,
			"/opt/oap/oap", "shim",
			"--sock", containerSock,
			"--listen", "127.0.0.1:0",
			"--placeholder-token", token,
			"--",
		)
		args = append(args, req.Argv...)
	}

	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // intentional docker exec wrapping in-container shim (2026-12-09)
	if d.IsolateProcessGroup {
		isolateChildProcessGroup(cmd)
	}
	cmd.Stdin = req.Stdin
	cmd.Stdout = req.Stdout
	cmd.Stderr = req.Stderr
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		killCtx, kcancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = runDockerCommand(killCtx, "kill", "--signal=SIGKILL", inst.ContainerID)
		kcancel()
	}
	return exitCodeFromExecErr(err)
}

// WithQuiesced pauses a running Docker container for the duration of fn (idempotently
// reentrant if already paused) so host-side diff extraction and workspace integrity
// inspection observe a single frozen filesystem state with zero concurrent writes.
func (d *DockerRunner) WithQuiesced(ctx context.Context, inst *Instance, fn func() error) error {
	if inst == nil || inst.Workspace == nil {
		return security.InvalidInputError("docker sandbox workspace is unavailable")
	}
	if strings.TrimSpace(inst.ContainerID) != "" {
		stateOut, ierr := runDockerCommand(ctx, "inspect", "-f", "{{.State.Running}} {{.State.Paused}}", inst.ContainerID)
		if ierr != nil {
			return security.UpstreamFailedError("cannot inspect docker container state before quiesce")
		}
		fields := strings.Fields(string(stateOut))
		running := len(fields) >= 1 && fields[0] == "true"
		paused := len(fields) >= 2 && fields[1] == "true"
		if running && !paused {
			if err := runDockerChecked(ctx, "pause", inst.ContainerID); err != nil {
				return security.UpstreamFailedError("cannot quiesce running container")
			}
			defer func() {
				unpauseCtx, ucancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, _ = runDockerCommand(unpauseCtx, "unpause", inst.ContainerID)
				ucancel()
			}()
		}
	}
	return fn()
}

// ExtractDiff freezes the container before delegating diff extraction and security verification.
func (d *DockerRunner) ExtractDiff(ctx context.Context, inst *Instance) ([]byte, error) {
	patch, _, err := d.extractDiffAndVerifyState(ctx, inst, false)
	return patch, err
}

func (d *DockerRunner) extractDiffAndVerifyState(ctx context.Context, inst *Instance, captureVerifyState bool) ([]byte, *VerifyIntegrityState, error) {
	var (
		patch []byte
		state *VerifyIntegrityState
	)
	err := d.WithQuiesced(ctx, inst, func() error {
		var derr error
		patch, state, derr = extractSnapshotDiffWithVerifyState(ctx, inst.Workspace, inst.Backstop, inst.Canary, captureVerifyState)
		return derr
	})
	return patch, state, err
}

// Destroy tears down the container, removes ephemeral Phase-1 images, and cleans workspace snapshots.
func (d *DockerRunner) Destroy(ctx context.Context, inst *Instance) error {
	if inst == nil {
		return nil
	}
	var errs []error
	baseCtx := ctx
	if baseCtx == nil || baseCtx.Err() != nil {
		baseCtx = context.Background()
	}
	cleanCtx, cancel := context.WithTimeout(baseCtx, dockerDestroyTimeout)
	defer cancel()

	if inst.ContainerID != "" {
		if _, err := runDockerCommand(cleanCtx, "rm", "-f", inst.ContainerID); err != nil {
			errs = append(errs, security.UpstreamFailedError("failed to remove docker sandbox container"))
		}
	}
	if inst.Prepared != nil {
		if inst.Prepared.EphemeralImage && inst.Prepared.Image != "" {
			if _, err := runDockerCommand(cleanCtx, "rmi", "-f", inst.Prepared.Image); err != nil {
				errs = append(errs, security.UpstreamFailedError("failed to remove ephemeral prepared image"))
			}
		}
		if inst.Prepared.SetupDir != "" {
			if err := os.RemoveAll(inst.Prepared.SetupDir); err != nil {
				errs = append(errs, security.InvalidInputError("failed to remove setup workspace cache"))
			}
		}
	}
	if inst.Workspace != nil {
		if err := inst.Workspace.Cleanup(); err != nil {
			errs = append(errs, security.InvalidInputError("failed to cleanup sandbox snapshot"))
		}
	}
	return errors.Join(errs...)
}

func (d *DockerRunner) cleanupPreparedEnv(env *PreparedEnv) {
	if env == nil {
		return
	}
	if env.SetupDir != "" {
		_ = os.RemoveAll(env.SetupDir)
	}
	if env.EphemeralImage && env.Image != "" {
		cleanCtx, cancel := context.WithTimeout(context.Background(), dockerDestroyTimeout)
		_, _ = runDockerCommand(cleanCtx, "rmi", "-f", env.Image)
		cancel()
	}
}

func validateSocketDirSafe(sockPath string) error {
	info, err := os.Lstat(sockPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return security.InvalidInputError("proxy socket is missing or not a unix socket")
	}
	sockDir := filepath.Dir(sockPath)
	dirInfo, err := os.Lstat(sockDir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return security.PathDeniedError("proxy socket directory must be a real private directory")
	}
	if dirInfo.Mode().Perm() != 0o700 {
		return security.PathDeniedError("proxy socket directory must have 0700 permissions")
	}
	if !isOwnedByCurrentUser(dirInfo) {
		return security.PathDeniedError("proxy socket directory must be owned by current user")
	}
	entries, err := os.ReadDir(sockDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(sockPath) {
		return security.PathDeniedError("proxy socket directory must contain only the proxy socket")
	}
	return nil
}

func validateSafeExecEnvKV(kv string, backstop *security.SecretBackstop) error {
	k, v, ok := strings.Cut(kv, "=")
	if !ok || strings.TrimSpace(k) == "" || strings.ContainsAny(k, "\r\n\x00") || strings.ContainsAny(v, "\r\n\x00") {
		return security.InvalidInputError("invalid exec environment variable")
	}
	upper := strings.ToUpper(k)
	switch upper {
	case "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_HOME", "GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENAI_COMPAT_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "AWS_SECRET_ACCESS_KEY":
		return security.InvalidInputError("credential env variable must not be passed directly into sandbox")
	}
	if backstop != nil {
		if err := backstop.Check([]byte(kv)); err != nil {
			return err
		}
	}
	return nil
}

func copyExecutableFile(src, dst string) error {
	in, err := os.Open(src) //nolint:gosec // host oap shim binary path configured by runner (2026-12-09)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755) //nolint:gosec // staged executable for read-only container mount (2026-12-09)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func runDockerCommand(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // intentional docker CLI runner control (2026-12-09)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), err
}

func runDockerChecked(ctx context.Context, args ...string) error {
	_, err := runDockerCommand(ctx, args...)
	return err
}

func forceRemoveDockerContainer(name string) {
	cleanCtx, cancel := context.WithTimeout(context.Background(), dockerDestroyTimeout)
	defer cancel()
	_, _ = runDockerCommand(cleanCtx, "rm", "-f", name)
}

func exitCodeFromExecErr(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if code := exitErr.ExitCode(); code >= 0 {
			return code, nil
		}
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
		return 1, nil
	}
	return 1, security.UpstreamFailedError("sandbox command execution failed")
}

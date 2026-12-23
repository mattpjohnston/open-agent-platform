package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultCommandRunnerTimeout  = 2 * time.Minute
	maxCommandPluginResponseSize = 16 << 20
	maxCommandPluginStdinSize    = 4 << 20
)

// CommandRunner delegates sandbox lifecycle operations to an external executable speaking
// the out-of-process JSON-over-stdio domain.PluginProtocol ("oap.plugin.v1").
type CommandRunner struct {
	RunnerName string
	Command    []string
	Timeout    time.Duration
}

type runnerPluginRequest struct {
	Protocol         string            `json:"protocol"`
	Op               string            `json:"op"`
	RunID            string            `json:"run_id"`
	RepoDir          string            `json:"repo_dir,omitempty"`
	Image            string            `json:"image,omitempty"`
	Dockerfile       string            `json:"dockerfile,omitempty"`
	Setup            []string          `json:"setup,omitempty"`
	MemoryMB         int               `json:"memory_mb,omitempty"`
	CPUs             float64           `json:"cpus,omitempty"`
	VerifyTimeout    string            `json:"verify_timeout,omitempty"`
	ProxySocketPath  string            `json:"proxy_socket_path,omitempty"`
	PlaceholderToken string            `json:"placeholder_token,omitempty"`
	NoProxy          bool              `json:"no_proxy,omitempty"`
	StripGit         bool              `json:"strip_git,omitempty"`
	WorkDir          string            `json:"work_dir,omitempty"`
	Meta             map[string]string `json:"meta,omitempty"`
	Argv             []string          `json:"argv,omitempty"`
	Env              []string          `json:"env,omitempty"`
	Dir              string            `json:"dir,omitempty"`
	Stdin            string            `json:"stdin,omitempty"`
}

type runnerPluginResponse struct {
	Protocol string            `json:"protocol"`
	Image    string            `json:"image,omitempty"`
	WorkDir  string            `json:"work_dir,omitempty"`
	ExitCode int               `json:"exit_code,omitempty"`
	Stdout   string            `json:"stdout,omitempty"`
	Stderr   string            `json:"stderr,omitempty"`
	Diff     string            `json:"diff,omitempty"`
	Meta     map[string]string `json:"meta,omitempty"`
	Error    string            `json:"error,omitempty"`
}

// Name returns the configured runner name or "command".
func (c *CommandRunner) Name() string {
	if strings.TrimSpace(c.RunnerName) != "" {
		return strings.TrimSpace(c.RunnerName)
	}
	return "command"
}

// Prepare invokes the plugin "prepare" op.
func (c *CommandRunner) Prepare(ctx context.Context, spec SandboxSpec) (*PreparedEnv, error) {
	if err := validateSandboxID(spec.RunID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(spec.RepoDir) == "" {
		return nil, security.InvalidInputError("repository path must not be empty")
	}
	effectiveCaps, err := resolveEffectiveSandboxCaps(domain.SandboxResourceCaps{}, spec.ResourceCeilings, spec.RepoConfig)
	if err != nil {
		return nil, err
	}
	backstop := spec.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	baseRef := strings.TrimSpace(spec.BaseRef)
	prepRepoDir := spec.RepoDir
	if baseRef != "" {
		// Pin Phase-1 plugin prepare strictly to the unpatched BaseRef tree so agent-edited
		// files/scripts/Dockerfiles never enter Phase-1 preparation.
		prepSnap, perr := createSnapshotForRef(ctx, spec.RunID+"-prep", spec.RepoDir, baseRef, spec.WorkRoot)
		if perr != nil {
			return nil, perr
		}
		defer func() { _ = prepSnap.Cleanup() }()
		if spec.StripGit {
			if rerr := os.RemoveAll(filepath.Join(prepSnap.WorkDir, ".git")); rerr != nil {
				return nil, security.PathDeniedError("cannot strip git metadata from prepare workspace")
			}
		}
		prepRepoDir = prepSnap.WorkDir
	}
	if df := strings.TrimSpace(spec.RepoConfig.Dockerfile); df != "" {
		if err := security.VerifyPathWithinRoot(prepRepoDir, df); err != nil {
			return nil, err
		}
	}

	var verifyTimeoutStr string
	if effectiveCaps.VerifyTimeout > 0 {
		verifyTimeoutStr = effectiveCaps.VerifyTimeout.String()
	}
	resp, err := c.invoke(ctx, runnerPluginRequest{
		Op:               "prepare",
		RunID:            spec.RunID,
		RepoDir:          prepRepoDir,
		Image:            spec.RepoConfig.Image,
		Dockerfile:       spec.RepoConfig.Dockerfile,
		Setup:            append([]string(nil), spec.RepoConfig.Setup...),
		MemoryMB:         effectiveCaps.MemoryMB,
		CPUs:             effectiveCaps.CPUs,
		VerifyTimeout:    verifyTimeoutStr,
		ProxySocketPath:  spec.ProxySocketPath,
		PlaceholderToken: spec.PlaceholderToken,
		NoProxy:          spec.NoProxy,
		StripGit:         spec.StripGit,
	})
	if err != nil {
		return nil, err
	}
	var patchCopy []byte
	if len(spec.Patch) > 0 {
		patchCopy = append([]byte(nil), spec.Patch...)
	}
	env := &PreparedEnv{
		RunID:            spec.RunID,
		Runner:           c.Name(),
		Image:            resp.Image,
		RepoDir:          spec.RepoDir,
		BaseRef:          baseRef,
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
		Meta:             cloneStringMap(resp.Meta),
	}
	if env.NoProxy {
		env.ProxySocketPath = ""
		env.PlaceholderToken = ""
	}
	return env, nil
}

// Start creates a host workspace snapshot and invokes the plugin "start" op.
func (c *CommandRunner) Start(ctx context.Context, env *PreparedEnv) (*Instance, error) {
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
	cleanupSnap := true
	defer func() {
		if cleanupSnap {
			_ = snap.Cleanup()
		}
	}()
	if err := applyPatchAndStripGit(ctx, snap.WorkDir, env.Patch, env.StripGit); err != nil {
		return nil, err
	}

	startRepoDir := env.RepoDir
	if env.StripGit || env.BaseRef != "" {
		startRepoDir = snap.WorkDir
	}
	if err := env.ResourceCaps.Validate(); err != nil {
		return nil, security.InvalidInputError("invalid sandbox resource caps")
	}
	var startVerifyTimeout string
	if env.ResourceCaps.VerifyTimeout > 0 {
		startVerifyTimeout = env.ResourceCaps.VerifyTimeout.String()
	}
	resp, err := c.invoke(ctx, runnerPluginRequest{
		Op:               "start",
		RunID:            env.RunID,
		RepoDir:          startRepoDir,
		Image:            env.Image,
		MemoryMB:         env.ResourceCaps.MemoryMB,
		CPUs:             env.ResourceCaps.CPUs,
		VerifyTimeout:    startVerifyTimeout,
		ProxySocketPath:  env.ProxySocketPath,
		PlaceholderToken: env.PlaceholderToken,
		NoProxy:          env.NoProxy,
		StripGit:         env.StripGit,
		WorkDir:          snap.WorkDir,
		Meta:             cloneStringMap(env.Meta),
	})
	if err != nil {
		return nil, err
	}

	workDir := snap.WorkDir
	if strings.TrimSpace(resp.WorkDir) != "" && resp.WorkDir != snap.WorkDir {
		return nil, security.PluginFailedError("sandbox plugin returned unexpected work directory")
	}

	backstop := env.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	cleanupSnap = false
	return &Instance{
		RunID:     env.RunID,
		Runner:    c.Name(),
		WorkDir:   workDir,
		Workspace: snap,
		Prepared:  env,
		Backstop:  backstop,
		Canary:    env.Canary,
		Meta:      mergeStringMaps(env.Meta, resp.Meta),
	}, nil
}

// Exec delegates command execution to the plugin "exec" op with checked env vars.
func (c *CommandRunner) Exec(ctx context.Context, inst *Instance, req ExecRequest) (int, error) {
	if inst == nil || inst.Prepared == nil {
		return 1, security.InvalidInputError("command sandbox instance is not running")
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return 1, security.InvalidInputError("exec command must not be empty")
	}

	if strings.TrimSpace(req.Dir) != "" {
		if err := security.VerifyPathWithinRoot(inst.WorkDir, req.Dir); err != nil {
			return 1, err
		}
	}

	backstop := inst.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	for _, kv := range req.Env {
		if err := validateSafeExecEnvKV(kv, backstop); err != nil {
			return 1, err
		}
	}

	var stdinStr string
	if req.Stdin != nil {
		if _, isPipeReader := req.Stdin.(*io.PipeReader); isPipeReader {
			return 1, security.InvalidInputError("command runner does not support interactive streaming stdin pipes")
		}
		if f, ok := req.Stdin.(*os.File); ok {
			if fi, serr := f.Stat(); serr == nil && fi.Mode()&os.ModeNamedPipe != 0 {
				return 1, security.InvalidInputError("command runner does not support interactive streaming stdin pipes")
			}
		}
		rawStdin, rerr := io.ReadAll(io.LimitReader(req.Stdin, maxCommandPluginStdinSize+1))
		if rerr != nil {
			return 1, security.InvalidInputError("cannot read exec stdin")
		}
		if len(rawStdin) > maxCommandPluginStdinSize {
			return 1, security.InvalidInputError("exec stdin exceeds plugin limit")
		}
		stdinStr = string(rawStdin)
	}

	resp, err := c.invoke(ctx, runnerPluginRequest{
		Op:      "exec",
		RunID:   inst.RunID,
		WorkDir: inst.WorkDir,
		Meta:    cloneStringMap(inst.Meta),
		Argv:    req.Argv,
		Env:     req.Env,
		Dir:     req.Dir,
		Stdin:   stdinStr,
	})
	if err != nil {
		return 1, err
	}
	if req.Stdout != nil && resp.Stdout != "" {
		_, _ = io.WriteString(req.Stdout, resp.Stdout)
	}
	if req.Stderr != nil && resp.Stderr != "" {
		_, _ = io.WriteString(req.Stderr, resp.Stderr)
	}
	return resp.ExitCode, nil
}

// ExtractDiff invokes the plugin "extract_diff" op and enforces workspace symlink,
// .mcp.json, SecretBackstop, and Canary checks on both local files and returned patches.
func (c *CommandRunner) ExtractDiff(ctx context.Context, inst *Instance) ([]byte, error) {
	patch, _, err := c.extractDiffAndVerifyState(ctx, inst, false)
	return patch, err
}

func (c *CommandRunner) extractDiffAndVerifyState(ctx context.Context, inst *Instance, captureVerifyState bool) ([]byte, *VerifyIntegrityState, error) {
	if inst == nil || inst.Workspace == nil {
		return nil, nil, security.InvalidInputError("command sandbox workspace is unavailable")
	}
	backstop := inst.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	if err := VerifyCleanWorkspaceTree(inst.Workspace.WorkDir); err != nil {
		return nil, nil, err
	}

	resp, err := c.invoke(ctx, runnerPluginRequest{
		Op:      "extract_diff",
		RunID:   inst.RunID,
		WorkDir: inst.WorkDir,
		Meta:    cloneStringMap(inst.Meta),
	})
	if err != nil {
		return nil, nil, err
	}

	if resp.Diff != "" {
		patch := []byte(resp.Diff)
		if len(patch) > maxSnapshotDiffBytes {
			return nil, nil, security.InvalidInputError("plugin diff exceeds size limit")
		}
		if err := backstop.Check(patch); err != nil {
			return nil, nil, err
		}
		if inst.Canary != nil {
			if err := inst.Canary.Scan(patch); err != nil {
				return nil, nil, err
			}
		}
		if err := validatePluginDiffSafe(resp.Diff); err != nil {
			return nil, nil, err
		}
		if !captureVerifyState {
			return patch, nil, nil
		}
		// Atomically validate the host workspace tree & capture the integrity state from one
		// immutable staged snapshot, then unconditionally verify the plugin-returned patch
		// reproduces that exact workspace state before accepting.
		_, hostState, serr := extractSnapshotDiffWithVerifyState(ctx, inst.Workspace, backstop, inst.Canary, true)
		if serr != nil {
			return nil, nil, serr
		}
		if err := verifyPluginPatchMatchesStagedState(ctx, inst.Workspace, patch, hostState); err != nil {
			return nil, nil, err
		}
		return patch, hostState, nil
	}
	return extractSnapshotDiffWithVerifyState(ctx, inst.Workspace, backstop, inst.Canary, captureVerifyState)
}

func verifyPluginPatchMatchesStagedState(ctx context.Context, snap *Snapshot, patch []byte, expected *VerifyIntegrityState) error {
	if snap == nil || expected == nil || strings.TrimSpace(snap.BaseDir) == "" || strings.TrimSpace(snap.RootDir) == "" {
		return security.VerifyFailedError("cannot verify plugin diff against host baseline")
	}
	verifyTree, err := os.MkdirTemp(snap.RootDir, "plugver-")
	if err != nil {
		return security.VerifyFailedError("cannot prepare plugin diff verification workspace")
	}
	defer func() { _ = os.RemoveAll(verifyTree) }()

	if err := stageCleanTree(snap.BaseDir, verifyTree); err != nil {
		return security.VerifyFailedError("cannot clone host baseline for plugin diff verification")
	}
	// Bind git to an isolated empty host-private GIT_DIR rather than GIT_CEILING_DIRECTORIES
	// so colon-containing paths on Unix can never fall through to ancestor .git discovery.
	tmpGitDir, err := os.MkdirTemp(snap.RootDir, "pluggit-")
	if err != nil {
		return security.VerifyFailedError("cannot prepare isolated git metadata for plugin diff verification")
	}
	defer func() { _ = os.RemoveAll(tmpGitDir) }()
	applyGitEnv := []string{
		"GIT_DIR=" + tmpGitDir,
		"GIT_WORK_TREE=" + verifyTree,
	}
	if _, err := runIsolatedGit(ctx, applyGitEnv, "init", "-q"); err != nil {
		return security.VerifyFailedError("cannot initialize isolated git metadata for plugin diff verification")
	}
	applyCmd := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "apply", "--binary", "--whitespace=nowarn", "-") //nolint:gosec // isolated git apply in host-private temp dir (2026-12-18)
	applyCmd.Dir = verifyTree
	applyCmd.Env = append(isolatedGitEnv(), applyGitEnv...)
	applyCmd.Stdin = bytes.NewReader(patch)
	if err := applyCmd.Run(); err != nil {
		return security.VerifyFailedError("plugin diff cannot be applied cleanly to host baseline")
	}
	appliedState, err := captureVerifyIntegrityStateFromStagedDir(ctx, snap.BaseDir, verifyTree)
	if err != nil {
		return err
	}
	if appliedState.digest != expected.digest || !slices.Equal(appliedState.protectedPaths, expected.protectedPaths) {
		return security.VerifyFailedError("plugin diff disagrees with current workspace state")
	}
	return nil
}

func validatePluginDiffSafe(diffText string) error {
	_, err := security.ExtractSafeDiffFiles(diffText)
	return err
}

// Destroy invokes the plugin "destroy" op and cleans up the host snapshot.
func (c *CommandRunner) Destroy(ctx context.Context, inst *Instance) error {
	if inst == nil {
		return nil
	}
	var errs []error
	if _, err := c.invoke(ctx, runnerPluginRequest{
		Op:      "destroy",
		RunID:   inst.RunID,
		WorkDir: inst.WorkDir,
		Meta:    cloneStringMap(inst.Meta),
	}); err != nil {
		errs = append(errs, err)
	}
	if inst.Workspace != nil {
		if err := inst.Workspace.Cleanup(); err != nil {
			errs = append(errs, security.InvalidInputError("failed to cleanup sandbox snapshot"))
		}
	}
	return errors.Join(errs...)
}

func (c *CommandRunner) invoke(ctx context.Context, req runnerPluginRequest) (*runnerPluginResponse, error) {
	if c == nil || len(c.Command) == 0 || strings.TrimSpace(c.Command[0]) == "" {
		return nil, security.PluginFailedError("sandbox plugin command is not configured")
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultCommandRunnerTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req.Protocol = domain.PluginProtocol
	rawIn, err := json.Marshal(req)
	if err != nil {
		return nil, security.PluginFailedError("cannot encode sandbox plugin request")
	}
	rawIn = append(rawIn, '\n')

	cmd := exec.CommandContext(runCtx, c.Command[0], c.Command[1:]...) //nolint:gosec // intentional host-configured sandbox plugin command (2026-12-09)
	configureRunnerProcessGroup(cmd)
	cmd.Stdin = bytes.NewReader(rawIn)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: maxCommandPluginResponseSize + 1}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 4 << 10}

	if err := cmd.Run(); err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return nil, security.PluginFailedError("sandbox plugin timed out")
		}
		return nil, security.PluginFailedError("sandbox plugin exited with error")
	}
	if stdout.Len() > maxCommandPluginResponseSize {
		return nil, security.PluginFailedError("sandbox plugin response exceeded size limit")
	}

	var resp runnerPluginResponse
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &resp); err != nil {
		return nil, security.PluginFailedError("sandbox plugin emitted invalid json")
	}
	if resp.Protocol != domain.PluginProtocol {
		return nil, security.PluginFailedError("sandbox plugin protocol mismatch")
	}
	if strings.TrimSpace(resp.Error) != "" {
		return nil, security.PluginFailedError("sandbox plugin reported an error")
	}
	return &resp, nil
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() < l.max {
		rem := l.max - l.buf.Len()
		if len(p) > rem {
			l.buf.Write(p[:rem])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func mergeStringMaps(a, b map[string]string) map[string]string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make(map[string]string, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

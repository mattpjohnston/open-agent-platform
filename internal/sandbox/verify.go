package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	// DefaultVerifyPatchTimeout is the default execution timeout for publish verification
	// commands when neither .oap.yaml nor the caller specifies a verify_timeout.
	DefaultVerifyPatchTimeout = 5 * time.Minute
	defaultVerifyStartTimeout = DefaultVerifyPatchTimeout
	maxVerifyOutputBytes      = 1 << 20
	verifyScanOverlapBytes    = 4096
)

// VerifyPatchSpec configures credential-free offline verification of a verified diff
// against a trusted unpatched base repository tree.
type VerifyPatchSpec struct {
	RunID            string
	BaseRepoDir      string
	BaseCommit       string
	RepoConfig       domain.RepoConfig
	ResourceCeilings domain.SandboxResourceCaps
	Patch            []byte
	Commands         []string
	Timeout          time.Duration
	WorkRoot         string
	Backstop         *security.SecretBackstop
}

type boundedVerifyBuffer struct {
	buf      bytes.Buffer
	max      int
	backstop *security.SecretBackstop
	overlap  []byte
	secErr   error
}

func (b *boundedVerifyBuffer) Write(p []byte) (int, error) {
	if b.backstop != nil && b.secErr == nil && len(p) > 0 {
		combined := make([]byte, len(b.overlap)+len(p))
		copy(combined, b.overlap)
		copy(combined[len(b.overlap):], p)
		if err := b.backstop.Check(combined); err != nil {
			b.secErr = err
		}
		if len(combined) > verifyScanOverlapBytes {
			b.overlap = append(b.overlap[:0], combined[len(combined)-verifyScanOverlapBytes:]...)
		} else {
			b.overlap = append(b.overlap[:0], combined...)
		}
	}
	rem := b.max - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

// VerifyPatch runs Phase-1 prepare strictly on the trusted unpatched base tree,
// launches an offline credential-free (.git-free, proxy-free) sandbox with Patch
// applied, executes every verify command in order, checks all output through
// SecretBackstop, tears down the sandbox unconditionally, and returns VerifyEvidence.
func VerifyPatch(ctx context.Context, runner Runner, spec VerifyPatchSpec) (domain.VerifyEvidence, error) {
	if runner == nil {
		return domain.VerifyEvidence{}, security.InvalidInputError("verify patch requires sandbox runner")
	}
	if strings.TrimSpace(spec.BaseRepoDir) == "" {
		return domain.VerifyEvidence{}, security.InvalidInputError("verify patch requires base repository directory")
	}
	baseCommit := strings.TrimSpace(spec.BaseCommit)
	if baseCommit == "" {
		return domain.VerifyEvidence{}, security.InvalidInputError("verify patch requires base_commit")
	}
	if len(bytes.TrimSpace(spec.Patch)) == 0 {
		return domain.VerifyEvidence{}, security.InvalidInputError("verify patch requires non-empty patch")
	}
	cmds := domain.ComposeVerifyCommands(spec.Commands...)
	if len(cmds) == 0 {
		return domain.VerifyEvidence{}, security.InvalidInputError("verify patch requires at least one verify command")
	}

	backstop := spec.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if err := backstop.Check(spec.Patch); err != nil {
		return domain.VerifyEvidence{}, err
	}
	for _, c := range cmds {
		if err := backstop.Check([]byte(c)); err != nil {
			return domain.VerifyEvidence{}, err
		}
	}

	sum := sha256.Sum256(spec.Patch)
	patchSHA := hex.EncodeToString(sum[:])

	verifyID, err := newVerifySandboxID(patchSHA)
	if err != nil {
		return domain.VerifyEvidence{}, security.InvalidInputError("cannot generate verify sandbox identifier")
	}

	// Only base-branch image/dockerfile/setup and monotonically bounded resource caps
	// may enter Phase-1 Prepare; never propagate agent-edited scripts or credentials.
	prepCfg := domain.RepoConfig{
		Image:         strings.TrimSpace(spec.RepoConfig.Image),
		Dockerfile:    strings.TrimSpace(spec.RepoConfig.Dockerfile),
		Setup:         append([]string(nil), spec.RepoConfig.Setup...),
		MemoryMB:      spec.RepoConfig.MemoryMB,
		CPUs:          spec.RepoConfig.CPUs,
		VerifyTimeout: strings.TrimSpace(spec.RepoConfig.VerifyTimeout),
	}
	if err := prepCfg.Validate(); err != nil {
		return domain.VerifyEvidence{}, security.InvalidInputError("invalid base repo config for verify sandbox")
	}
	repoCaps, err := prepCfg.ResourceCaps()
	if err != nil {
		return domain.VerifyEvidence{}, security.InvalidInputError("invalid base repo config for verify sandbox")
	}
	if spec.Timeout < 0 {
		return domain.VerifyEvidence{}, security.InvalidInputError("verify timeout must be non-negative")
	}
	if spec.Timeout > 0 {
		if err := (domain.SandboxResourceCaps{VerifyTimeout: spec.Timeout}).Validate(); err != nil {
			return domain.VerifyEvidence{}, security.InvalidInputError("invalid verify timeout")
		}
	}
	effectiveCaps, err := resolveEffectiveSandboxCaps(domain.SandboxResourceCaps{}, spec.ResourceCeilings, prepCfg)
	if err != nil {
		return domain.VerifyEvidence{}, err
	}
	// Host ceilings tighten verify_timeout and never extend the built-in 5-minute default
	// when neither .oap.yaml nor spec.Timeout requested an explicit timeout.
	requestedTimeout := repoCaps.VerifyTimeout
	if spec.Timeout > 0 && (requestedTimeout <= 0 || spec.Timeout < requestedTimeout) {
		requestedTimeout = spec.Timeout
	}
	if requestedTimeout <= 0 {
		requestedTimeout = DefaultVerifyPatchTimeout
	}
	if effectiveCaps.VerifyTimeout <= 0 || requestedTimeout < effectiveCaps.VerifyTimeout {
		effectiveCaps.VerifyTimeout = requestedTimeout
	}

	env, err := runner.Prepare(ctx, SandboxSpec{
		RunID:            verifyID,
		RepoDir:          spec.BaseRepoDir,
		BaseRef:          baseCommit,
		RepoConfig:       prepCfg,
		ResourceCeilings: effectiveCaps,
		NoProxy:          true,
		Patch:            spec.Patch,
		StripGit:         true,
		WorkRoot:         spec.WorkRoot,
		Backstop:         backstop,
	})
	if err != nil {
		return domain.VerifyEvidence{}, err
	}
	effectiveCaps, err = domain.TightenSandboxResourceCaps(effectiveCaps, env.ResourceCaps)
	if err != nil {
		return domain.VerifyEvidence{}, security.InvalidInputError("invalid prepared verify resource caps")
	}

	startCtx, startCancel := context.WithTimeout(ctx, defaultVerifyStartTimeout)
	inst, err := runner.Start(startCtx, env)
	startCancel()
	if err != nil {
		return domain.VerifyEvidence{}, err
	}
	defer func() {
		_ = runner.Destroy(context.Background(), inst)
	}()

	// Apply verify_timeout strictly to verify command execution (not Phase-1 image/setup prepare).
	timeout := effectiveCaps.VerifyTimeout
	if timeout <= 0 {
		timeout = DefaultVerifyPatchTimeout
	}
	verifyCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	execEnv := []string{
		"CI=true",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"HOME=/tmp",
		"TMPDIR=/tmp",
	}
	for _, verifyCmd := range cmds {
		stdout := &boundedVerifyBuffer{max: maxVerifyOutputBytes, backstop: backstop}
		stderr := &boundedVerifyBuffer{max: maxVerifyOutputBytes, backstop: backstop}
		exitCode, execErr := runner.Exec(verifyCtx, inst, ExecRequest{
			Argv:   []string{"sh", "-c", verifyCmd},
			Env:    execEnv,
			Stdout: stdout,
			Stderr: stderr,
		})
		if stdout.secErr != nil {
			return domain.VerifyEvidence{}, stdout.secErr
		}
		if stderr.secErr != nil {
			return domain.VerifyEvidence{}, stderr.secErr
		}
		if serr := backstop.Check(stdout.buf.Bytes()); serr != nil {
			return domain.VerifyEvidence{}, serr
		}
		if serr := backstop.Check(stderr.buf.Bytes()); serr != nil {
			return domain.VerifyEvidence{}, serr
		}
		if errors.Is(verifyCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return domain.VerifyEvidence{}, security.VerifyFailedError("repository verify command timed out before publish")
		}
		if execErr != nil {
			if errors.Is(execErr, security.ErrSecretDetected) || errors.Is(execErr, security.ErrCanaryLeak) || errors.Is(execErr, security.ErrPathDenied) || errors.Is(execErr, security.ErrSymlinkEscape) {
				return domain.VerifyEvidence{}, execErr
			}
			return domain.VerifyEvidence{}, security.VerifyFailedError("repository verify command failed before publish")
		}
		if exitCode != 0 {
			return domain.VerifyEvidence{}, security.VerifyFailedError("repository verify command failed before publish")
		}
	}

	evidence := domain.VerifyEvidence{
		Runner:      runner.Name(),
		BaseCommit:  baseCommit,
		PatchSHA256: patchSHA,
		Command:     strings.Join(cmds, " && "),
		Verified:    true,
	}
	if err := evidence.Validate(); err != nil {
		return domain.VerifyEvidence{}, security.VerifyFailedError("invalid verify evidence produced")
	}
	return evidence, nil
}

func newVerifySandboxID(patchSHA string) (string, error) {
	var nonce [4]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	prefix := patchSHA
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	return "verify-" + prefix + "-" + hex.EncodeToString(nonce[:]), nil
}

func applyPatchAndStripGit(ctx context.Context, workDir string, patch []byte, stripGit bool) error {
	if len(patch) > 0 {
		if err := VerifyCleanWorkspaceTree(workDir); err != nil {
			return err
		}
		cmd := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "apply", "--whitespace=nowarn", "-") //nolint:gosec // applies verified patch cleanly onto isolated sandbox workdir (2026-12-16)
		cmd.Dir = workDir
		cmd.Env = isolatedGitEnv()
		cmd.Stdin = bytes.NewReader(patch)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return security.UpstreamFailedError("failed to apply verified diff onto verify sandbox")
		}
		if err := security.VerifyWorkspaceNoSymlinkEscape(workDir); err != nil {
			return err
		}
		if err := VerifyCleanWorkspaceTree(workDir); err != nil {
			return err
		}
	}
	if stripGit {
		gitPath := filepath.Join(workDir, ".git")
		if err := os.RemoveAll(gitPath); err != nil {
			return security.PathDeniedError("cannot remove .git from isolated verify workspace")
		}
		if _, err := os.Lstat(gitPath); !errors.Is(err, os.ErrNotExist) {
			return security.PathDeniedError("isolated verify workspace still contains .git")
		}
	}
	return nil
}

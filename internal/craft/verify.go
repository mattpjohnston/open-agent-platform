package craft

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	maxCraftVerifyOutputBytes = 256 * 1024
	craftVerifyScanOverlap    = 4096
)

// OfflineVerifySpec configures one isolated offline verification pass for a Craft turn.
type OfflineVerifySpec struct {
	SessionID   string
	BaseRepoDir string
	BaseCommit  string
	RepoConfig  domain.RepoConfig
	Patch       []byte
	Command     string
	Timeout     time.Duration
	WorkRoot    string
	Backstop    *security.SecretBackstop
	Canary      *security.Canary
}

// VerifyOutcome summarizes deterministic offline verification and post-verify integrity checks.
type VerifyOutcome struct {
	Passed                bool
	ExitCode              int
	Runner                string
	Command               string
	Output                string
	Redacted              bool
	MutatedProtectedFiles bool
}

type boundedScanBuf struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	max      int
	backstop *security.SecretBackstop
	canary   *security.Canary
	overlap  []byte
	canaryEr error
	redacted bool
}

func (b *boundedScanBuf) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	combined := make([]byte, len(b.overlap)+len(p))
	copy(combined, b.overlap)
	copy(combined[len(b.overlap):], p)
	if b.canary != nil && b.canaryEr == nil {
		if err := b.canary.Scan(combined); err != nil {
			b.canaryEr = err
		}
	}
	if b.backstop != nil && b.backstop.HasSecret(combined) {
		b.redacted = true
	}
	if len(combined) > craftVerifyScanOverlap {
		b.overlap = append(b.overlap[:0], combined[len(combined)-craftVerifyScanOverlap:]...)
	} else {
		b.overlap = append(b.overlap[:0], combined...)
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

func (b *boundedScanBuf) snapshot() (text string, redacted bool, canaryErr error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String(), b.redacted, b.canaryEr
}

// RunOfflineVerify executes spec.Command inside a disposable offline sandbox
// (NoProxy=true, StripGit=true, --network none on Docker or stripped DirectRunner),
// captures bounded redacted stdout/stderr, and enforces sandbox.VerifyPostVerifyWorkspace
// before tearing down the verification sandbox.
func RunOfflineVerify(ctx context.Context, runner sandbox.Runner, spec OfflineVerifySpec) (VerifyOutcome, error) {
	if runner == nil {
		runner = &sandbox.DirectRunner{DisableSignalForwarding: true}
	}
	verifyCmd := strings.TrimSpace(spec.Command)
	if verifyCmd == "" {
		return VerifyOutcome{}, security.InvalidInputError("offline verify requires non-empty command")
	}
	if strings.TrimSpace(spec.BaseRepoDir) == "" || strings.TrimSpace(spec.BaseCommit) == "" {
		return VerifyOutcome{}, security.InvalidInputError("offline verify requires base repo dir and base commit")
	}
	backstop := spec.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if err := backstop.Check([]byte(verifyCmd)); err != nil {
		return VerifyOutcome{}, err
	}
	if spec.Canary != nil {
		if err := spec.Canary.Scan([]byte(verifyCmd)); err != nil {
			return VerifyOutcome{}, err
		}
	}

	var nonce [4]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return VerifyOutcome{}, security.InvalidInputError("cannot generate craft verify sandbox id")
	}
	verifyID := "cv-" + hex.EncodeToString(nonce[:])

	prepCfg := domain.RepoConfig{
		Image:         strings.TrimSpace(spec.RepoConfig.Image),
		Dockerfile:    strings.TrimSpace(spec.RepoConfig.Dockerfile),
		Setup:         append([]string(nil), spec.RepoConfig.Setup...),
		MemoryMB:      spec.RepoConfig.MemoryMB,
		CPUs:          spec.RepoConfig.CPUs,
		VerifyTimeout: strings.TrimSpace(spec.RepoConfig.VerifyTimeout),
	}

	env, err := runner.Prepare(ctx, sandbox.SandboxSpec{
		RunID:      verifyID,
		RepoDir:    spec.BaseRepoDir,
		BaseRef:    spec.BaseCommit,
		RepoConfig: prepCfg,
		NoProxy:    true,
		Patch:      spec.Patch,
		StripGit:   true,
		WorkRoot:   spec.WorkRoot,
		Backstop:   backstop,
		Canary:     spec.Canary,
	})
	if err != nil {
		return VerifyOutcome{}, err
	}

	inst, err := runner.Start(ctx, env)
	if err != nil {
		return VerifyOutcome{}, err
	}
	defer func() {
		_ = runner.Destroy(context.Background(), inst)
	}()

	verifyState, err := sandbox.CaptureVerifyIntegrityState(ctx, inst.Workspace)
	if err != nil {
		return VerifyOutcome{}, err
	}

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = sandbox.DefaultVerifyPatchTimeout
	}
	verifyCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	outBuf := &boundedScanBuf{
		max:      maxCraftVerifyOutputBytes,
		backstop: backstop,
		canary:   spec.Canary,
	}
	execEnv := []string{
		"CI=true",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"HOME=/tmp",
		"TMPDIR=/tmp",
	}
	exitCode, execErr := runner.Exec(verifyCtx, inst, sandbox.ExecRequest{
		Argv:   []string{"sh", "-c", verifyCmd},
		Env:    execEnv,
		Stdout: outBuf,
		Stderr: outBuf,
	})

	rawOut, bufRedacted, bufCanaryErr := outBuf.snapshot()
	if bufCanaryErr != nil {
		return VerifyOutcome{Runner: runner.Name(), Command: verifyCmd, ExitCode: 1}, bufCanaryErr
	}
	if spec.Canary != nil {
		if cerr := spec.Canary.Scan([]byte(rawOut)); cerr != nil {
			return VerifyOutcome{Runner: runner.Name(), Command: verifyCmd, ExitCode: 1}, cerr
		}
	}

	timedOut := errors.Is(verifyCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
	verifyPassed := !timedOut && execErr == nil && exitCode == 0

	// Always enforce post-verify workspace hygiene (even on failed verify) and check
	// protected-file mutation guard when verify passed, BEFORE destroying the sandbox.
	postErr := sandbox.VerifyPostVerifyWorkspace(context.Background(), runner, inst, verifyState, verifyPassed)
	if postErr != nil {
		var be *security.BoundaryError
		if errors.As(postErr, &be) && be.Code() == "verify_mutated_tracked_files" {
			return VerifyOutcome{
				Passed:                false,
				ExitCode:              1,
				Runner:                runner.Name(),
				Command:               verifyCmd,
				Output:                "verification modified tracked or patched files after diff capture",
				Redacted:              bufRedacted,
				MutatedProtectedFiles: true,
			}, postErr
		}
		return VerifyOutcome{
			Passed:   false,
			ExitCode: 1,
			Runner:   runner.Name(),
			Command:  verifyCmd,
			Redacted: bufRedacted,
		}, postErr
	}

	if timedOut {
		if rawOut == "" {
			rawOut = "verification timed out"
		} else {
			rawOut += "\nverification timed out"
		}
		exitCode = 124
	}
	if execErr != nil {
		if isCraftSecurityErr(execErr) {
			return VerifyOutcome{Runner: runner.Name(), Command: verifyCmd, ExitCode: 1}, execErr
		}
		if exitCode == 0 {
			exitCode = 1
		}
	}

	safeLines := strings.Split(strings.ReplaceAll(rawOut, "\r\n", "\n"), "\n")
	redacted := bufRedacted
	for i, ln := range safeLines {
		if backstop.HasSecret([]byte(ln)) {
			redacted = true
			safeLines[i] = "[REDACTED: secret pattern detected]"
		}
	}

	return VerifyOutcome{
		Passed:   verifyPassed,
		ExitCode: exitCode,
		Runner:   runner.Name(),
		Command:  verifyCmd,
		Output:   strings.TrimSpace(strings.Join(safeLines, "\n")),
		Redacted: redacted,
	}, nil
}

func isCraftSecurityErr(err error) bool {
	return errors.Is(err, security.ErrSecretDetected) ||
		errors.Is(err, security.ErrCanaryLeak) ||
		errors.Is(err, security.ErrSymlinkEscape) ||
		errors.Is(err, security.ErrPathDenied) ||
		errors.Is(err, security.ErrMCPDenied)
}

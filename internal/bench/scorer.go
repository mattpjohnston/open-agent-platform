// Package bench implements clean-room A/B replay and three-way verification scorers.
package bench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultScorerTimeout   = 2 * time.Minute
	maxScorerInputDiffLen  = 4 << 20
	maxScorerPluginOutLen  = 2 << 20
	maxVerifyCmdOutputLen  = 256 << 10
	defaultVerifyScorerCmd = "verify"
)

// ScoreInput supplies clean-room replay artifacts to a three-way Scorer.
type ScoreInput struct {
	BenchID              string
	Variant              domain.BenchVariant
	Snapshot             domain.RunSnapshot
	Runner               sandbox.Runner
	Instance             *sandbox.Instance
	VerifyIntegrityState *sandbox.VerifyIntegrityState
	WorkDir              string
	DiffPatch            []byte
	ExitCode             int
	Duration             time.Duration
	Events               []domain.Event
}

// Scorer evaluates one replay variant and returns a FAIL, AMBIGUOUS, or PASS verdict.
type Scorer interface {
	Name() string
	Score(ctx context.Context, input ScoreInput) (domain.ScorerResult, error)
}

// VerifyScorer executes the recorded snapshot verify command inside the isolated variant workspace.
type VerifyScorer struct {
	Timeout  time.Duration
	Backstop *security.SecretBackstop
	Canary   *security.Canary
}

// Name returns "verify".
func (v VerifyScorer) Name() string {
	return defaultVerifyScorerCmd
}

// Score executes input.Snapshot.VerifyCmd inside input.WorkDir and converts exit 0 -> PASS, non-zero -> FAIL.
func (v VerifyScorer) Score(ctx context.Context, input ScoreInput) (domain.ScorerResult, error) {
	verifyCmd := strings.TrimSpace(input.Snapshot.VerifyCmd)
	if verifyCmd == "" {
		return domain.ScorerResult{
			Scorer:         v.Name(),
			Verdict:        domain.VerdictAmbiguous,
			Score:          0.5,
			Summary:        "no verify command recorded in snapshot",
			NeedsHumanGate: true,
		}, nil
	}
	workDir := strings.TrimSpace(input.WorkDir)
	if workDir == "" && input.Instance != nil {
		workDir = strings.TrimSpace(input.Instance.WorkDir)
	}
	if workDir == "" {
		return domain.ScorerResult{}, security.InvalidInputError("verify scorer requires non-empty work_dir")
	}
	if input.Runner == nil || input.Instance == nil {
		return domain.ScorerResult{}, security.InvalidInputError("verify scorer requires active sandbox runner and instance")
	}
	if err := security.VerifyWorkspaceNoSymlinkEscape(workDir); err != nil {
		return domain.ScorerResult{}, err
	}
	backstop := v.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if err := backstop.Check([]byte(verifyCmd)); err != nil {
		return domain.ScorerResult{}, err
	}

	verifyState := input.VerifyIntegrityState
	if verifyState == nil {
		var stateErr error
		verifyState, stateErr = sandbox.CaptureVerifyIntegrityState(ctx, input.Instance.Workspace)
		if stateErr != nil {
			return domain.ScorerResult{}, stateErr
		}
	}

	timeout := v.Timeout
	if timeout <= 0 {
		timeout = defaultScorerTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var combined limitedBuffer
	combined.limit = maxVerifyCmdOutputLen
	code, err := input.Runner.Exec(runCtx, input.Instance, sandbox.ExecRequest{
		Argv:   []string{"sh", "-c", verifyCmd},
		Stdout: &combined,
		Stderr: &combined,
	})
	verifyTimedOut := errors.Is(runCtx.Err(), context.DeadlineExceeded)
	parentCanceled := errors.Is(ctx.Err(), context.Canceled)
	cancel()
	rawOut := combined.buf.Bytes()
	if berr := backstop.Check(rawOut); berr != nil {
		return domain.ScorerResult{}, berr
	}
	if v.Canary != nil {
		if cerr := v.Canary.Scan(rawOut); cerr != nil {
			return domain.ScorerResult{}, cerr
		}
	}

	postCtx, postCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	postErr := sandbox.VerifyPostVerifyWorkspace(postCtx, input.Runner, input.Instance, verifyState, err == nil && code == 0 && !verifyTimedOut && !parentCanceled)
	postCancel()
	if postErr != nil {
		if errors.Is(postErr, security.ErrVerifyFailed) {
			return domain.ScorerResult{
				Scorer:  v.Name(),
				Verdict: domain.VerdictFail,
				Score:   0.0,
				Summary: "verification modified tracked or patched files after diff capture",
			}, nil
		}
		return domain.ScorerResult{}, postErr
	}

	if parentCanceled || errors.Is(ctx.Err(), context.Canceled) {
		return domain.ScorerResult{}, context.Canceled
	}
	if verifyTimedOut {
		return domain.ScorerResult{
			Scorer:  v.Name(),
			Verdict: domain.VerdictFail,
			Score:   0.0,
			Summary: "verify command timed out",
		}, nil
	}
	if err == nil && code == 0 {
		return domain.ScorerResult{
			Scorer:  v.Name(),
			Verdict: domain.VerdictPass,
			Score:   1.0,
			Summary: "verify command succeeded",
		}, nil
	}
	return domain.ScorerResult{
		Scorer:  v.Name(),
		Verdict: domain.VerdictFail,
		Score:   0.0,
		Summary: "verify command failed",
	}, nil
}

// CommandScorer delegates variant scoring to an out-of-process oap.plugin.v1 JSON-over-stdio executable.
type CommandScorer struct {
	ScorerName string
	Command    []string
	PassEnv    []string
	Env        []string
	Timeout    time.Duration
	Backstop   *security.SecretBackstop
	Canary     *security.Canary
}

type scorerPluginRequest struct {
	Protocol   string              `json:"protocol"`
	Op         string              `json:"op"`
	BenchID    string              `json:"bench_id"`
	Variant    domain.BenchVariant `json:"variant"`
	Snapshot   domain.RunSnapshot  `json:"snapshot"`
	WorkDir    string              `json:"work_dir,omitempty"`
	Diff       string              `json:"diff,omitempty"`
	ExitCode   int                 `json:"exit_code"`
	DurationMS int64               `json:"duration_ms"`
	Events     []domain.Event      `json:"events,omitempty"`
}

type scorerPluginResponse struct {
	Protocol       string            `json:"protocol"`
	Scorer         string            `json:"scorer,omitempty"`
	Verdict        domain.Verdict    `json:"verdict"`
	Score          float64           `json:"score"`
	Summary        string            `json:"summary,omitempty"`
	NeedsHumanGate bool              `json:"needs_human_gate,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	Error          string            `json:"error,omitempty"`
}

// Name returns the configured scorer plugin name or "command".
func (c *CommandScorer) Name() string {
	if c != nil && strings.TrimSpace(c.ScorerName) != "" {
		return strings.TrimSpace(c.ScorerName)
	}
	if c != nil && len(c.Command) > 0 && strings.TrimSpace(c.Command[0]) != "" {
		return filepath.Base(strings.TrimSpace(c.Command[0]))
	}
	return "command"
}

// Score invokes the external scorer plugin and validates its oap.plugin.v1 three-way response fail-closed.
func (c *CommandScorer) Score(ctx context.Context, input ScoreInput) (domain.ScorerResult, error) {
	if c == nil || len(c.Command) == 0 || strings.TrimSpace(c.Command[0]) == "" {
		return domain.ScorerResult{}, security.InvalidInputError("scorer plugin command must not be empty")
	}
	backstop := c.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	diffBytes := input.DiffPatch
	if err := backstop.Check(diffBytes); err != nil {
		return domain.ScorerResult{}, err
	}
	if c.Canary != nil {
		if err := c.Canary.Scan(diffBytes); err != nil {
			return domain.ScorerResult{}, err
		}
	}
	if len(diffBytes) > maxScorerInputDiffLen {
		return domain.ScorerResult{
			Scorer:         c.Name(),
			Verdict:        domain.VerdictAmbiguous,
			Score:          0.5,
			Summary:        "diff exceeded scorer input limit; human review required",
			NeedsHumanGate: true,
			Metadata:       map[string]string{"diff_truncated": "true"},
		}, nil
	}

	reqPayload := scorerPluginRequest{
		Protocol:   domain.PluginProtocol,
		Op:         "score",
		BenchID:    input.BenchID,
		Variant:    input.Variant,
		Snapshot:   input.Snapshot,
		WorkDir:    input.WorkDir,
		Diff:       string(diffBytes),
		ExitCode:   input.ExitCode,
		DurationMS: input.Duration.Milliseconds(),
		Events:     input.Events,
	}
	reqJSON, err := json.Marshal(reqPayload)
	if err != nil {
		return domain.ScorerResult{}, security.InvalidInputError("cannot serialize scorer plugin request")
	}
	if err := backstop.Check(reqJSON); err != nil {
		return domain.ScorerResult{}, err
	}
	if c.Canary != nil {
		if err := c.Canary.Scan(reqJSON); err != nil {
			return domain.ScorerResult{}, err
		}
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultScorerTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Isolate scorer HOME, TMPDIR, and working directory away from the untrusted
	// agent workspace so files like .gitconfig or scripts in WorkDir are never read implicitly.
	scorerTmp, err := os.MkdirTemp("", "oap-scorer-home-")
	if err != nil {
		return domain.ScorerResult{}, security.InvalidInputError("cannot create isolated scorer home directory")
	}
	defer func() { _ = os.RemoveAll(scorerTmp) }()

	cmd := exec.CommandContext(runCtx, c.Command[0], c.Command[1:]...) //nolint:gosec // host-configured external scorer plugin (2026-12-15)
	cmd.Dir = scorerTmp
	cmd.Stdin = bytes.NewReader(reqJSON)
	cmd.Env = sanitizedSubprocessEnv(scorerTmp, c.PassEnv, c.Env, backstop)
	configureScorerProcessGroup(cmd)

	var stdoutBuf limitedBuffer
	stdoutBuf.limit = maxScorerPluginOutLen + 1
	cmd.Stdout = &stdoutBuf
	var stderrBuf limitedBuffer
	stderrBuf.limit = 64 << 10
	cmd.Stderr = &stderrBuf

	waitErr := cmd.Run()
	killScorerProcessGroup(cmd)
	outBytes := stdoutBuf.buf.Bytes()

	// If the plugin exited 0 cleanly while a lingering child held stdout open past WaitDelay,
	// do not fail the scorer after reaping the process group.
	if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 0 && errors.Is(waitErr, exec.ErrWaitDelay) {
		waitErr = nil
	}

	if err := scanOutputSecurity(stderrBuf.buf.Bytes(), backstop, c.Canary); err != nil {
		return domain.ScorerResult{}, err
	}
	if err := scanOutputSecurity(outBytes, backstop, c.Canary); err != nil {
		return domain.ScorerResult{}, err
	}
	if len(outBytes) > maxScorerPluginOutLen {
		return domain.ScorerResult{}, security.ScorerFailedError("scorer plugin output exceeded size limit")
	}
	if waitErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return domain.ScorerResult{}, security.ScorerFailedError("scorer plugin timed out")
		}
		return domain.ScorerResult{}, security.ScorerFailedError("scorer plugin process failed")
	}

	return parseScorerPluginResponse(outBytes, c.Name(), backstop, c.Canary)
}

func scanOutputSecurity(raw []byte, backstop *security.SecretBackstop, canary *security.Canary) error {
	if len(raw) == 0 {
		return nil
	}
	if backstop != nil {
		if err := backstop.Check(raw); err != nil {
			return err
		}
	}
	if canary != nil {
		if err := canary.Scan(raw); err != nil {
			return err
		}
	}
	return nil
}

func parseScorerPluginResponse(raw []byte, defaultName string, backstop *security.SecretBackstop, canary *security.Canary) (domain.ScorerResult, error) {
	if err := scanOutputSecurity(raw, backstop, canary); err != nil {
		return domain.ScorerResult{}, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return domain.ScorerResult{}, security.ScorerFailedError("scorer plugin returned empty output")
	}
	if len(raw) > maxScorerPluginOutLen {
		return domain.ScorerResult{}, security.ScorerFailedError("scorer plugin output exceeded size limit")
	}

	var resp scorerPluginResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return domain.ScorerResult{}, security.ScorerFailedError("malformed scorer plugin response")
	}
	if resp.Protocol != domain.PluginProtocol {
		return domain.ScorerResult{}, security.ScorerFailedError("scorer plugin protocol mismatch")
	}
	if strings.TrimSpace(resp.Error) != "" {
		return domain.ScorerResult{}, security.ScorerFailedError("scorer plugin reported failure")
	}
	if !resp.Verdict.Valid() {
		return domain.ScorerResult{}, security.ScorerFailedError("scorer plugin returned invalid verdict")
	}
	scorerName := strings.TrimSpace(resp.Scorer)
	if scorerName == "" {
		scorerName = strings.TrimSpace(defaultName)
	}
	if scorerName == "" {
		scorerName = "command"
	}

	res := domain.ScorerResult{
		Scorer:         scorerName,
		Verdict:        resp.Verdict,
		Score:          resp.Score,
		Summary:        resp.Summary,
		NeedsHumanGate: resp.NeedsHumanGate || resp.Verdict == domain.VerdictAmbiguous,
		Metadata:       resp.Metadata,
	}
	if err := res.Validate(); err != nil {
		return domain.ScorerResult{}, security.ScorerFailedError("scorer plugin returned invalid result")
	}
	return res, nil
}

func sanitizedSubprocessEnv(isolatedHome string, passEnv, explicit []string, backstop *security.SecretBackstop) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + isolatedHome,
		"TMPDIR=" + isolatedHome,
		"LC_ALL=C.UTF-8",
		"LANG=C.UTF-8",
	}
	for _, key := range passEnv {
		k := strings.TrimSpace(key)
		if k == "" {
			continue
		}
		if val, ok := os.LookupEnv(k); ok {
			if backstop != nil && backstop.Check([]byte(val)) != nil {
				continue
			}
			env = append(env, k+"="+val)
		}
	}
	for _, entry := range explicit {
		k, _, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(k) == "" {
			continue
		}
		if backstop != nil && backstop.Check([]byte(entry)) != nil {
			continue
		}
		env = append(env, entry)
	}
	return env
}

type limitedBuffer struct {
	limit int
	buf   bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return len(p), nil
	}
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

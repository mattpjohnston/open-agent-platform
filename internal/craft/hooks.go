package craft

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultHookTimeout    = 30 * time.Second
	maxHookOutputBytes    = 32 * 1024
	hookHardBlockExitCode = 2
)

// HookSpec configures one deterministic host-side lifecycle hook command.
type HookSpec struct {
	Name    string
	Command []string
	Timeout time.Duration
}

// HookConfig groups lifecycle hook lists by event point.
type HookConfig struct {
	PreToolUse []HookSpec
	PostVerify []HookSpec
	PrePublish []HookSpec
}

// HookInput is serialized as structured JSON to hook stdin.
type HookInput struct {
	Event      domain.CraftHookEvent `json:"event"`
	SessionID  string                `json:"session_id"`
	Mode       domain.CraftTrustMode `json:"mode"`
	RepoRoot   string                `json:"repo_root"`
	Tool       string                `json:"tool,omitempty"`
	Action     string                `json:"action,omitempty"`
	Command    string                `json:"command,omitempty"`
	Path       string                `json:"path,omitempty"`
	DiffSHA256 string                `json:"diff_sha256,omitempty"`
	VerifyOK   *bool                 `json:"verify_ok,omitempty"`
	Summary    string                `json:"summary,omitempty"`
}

// HookResult summarizes deterministic lifecycle hook evaluation.
type HookResult struct {
	Allowed  bool   `json:"allowed"`
	Blocked  bool   `json:"blocked"`
	ExitCode int    `json:"exit_code"`
	HookName string `json:"hook_name,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func (c HookConfig) specsFor(ev domain.CraftHookEvent) []HookSpec {
	switch ev {
	case domain.CraftHookPreToolUse:
		return c.PreToolUse
	case domain.CraftHookPostVerify:
		return c.PostVerify
	case domain.CraftHookPrePublish:
		return c.PrePublish
	default:
		return nil
	}
}

// RunHooks executes every hook configured for input.Event sequentially with structured
// JSON stdin. Exit code 2 hard-blocks fail-closed; any non-zero exit code, spawn error,
// or timeout also fails closed without leaking secrets or canary tokens.
func RunHooks(ctx context.Context, cfg HookConfig, input HookInput, backstop *security.SecretBackstop, canary *security.Canary) (HookResult, error) {
	if !input.Event.Valid() {
		return HookResult{Allowed: false, Blocked: true, ExitCode: 1, Reason: "invalid hook event"}, security.InvalidInputError("invalid craft hook event")
	}
	specs := cfg.specsFor(input.Event)
	if len(specs) == 0 {
		return HookResult{Allowed: true}, nil
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	payload, err := json.Marshal(input)
	if err != nil {
		return HookResult{Allowed: false, Blocked: true, ExitCode: 1, Reason: "cannot marshal hook payload"}, security.InvalidInputError("cannot encode hook input")
	}
	if canary != nil {
		if cerr := canary.Scan(payload); cerr != nil {
			return HookResult{Allowed: false, Blocked: true, ExitCode: 1, Reason: "canary detected in hook payload"}, cerr
		}
	}
	if serr := backstop.Check(payload); serr != nil {
		return HookResult{Allowed: false, Blocked: true, ExitCode: 1, Reason: "secret detected in hook payload"}, serr
	}

	for idx, spec := range specs {
		name := strings.TrimSpace(spec.Name)
		if name == "" {
			name = string(input.Event)
		}
		if len(spec.Command) == 0 || strings.TrimSpace(spec.Command[0]) == "" {
			return HookResult{
				Allowed:  false,
				Blocked:  true,
				ExitCode: 1,
				HookName: name,
				Reason:   "empty hook command",
			}, security.InvalidInputError("craft hook command must not be empty")
		}
		_ = idx

		timeout := spec.Timeout
		if timeout <= 0 {
			timeout = defaultHookTimeout
		}
		hookCtx, cancel := context.WithTimeout(ctx, timeout)
		cmd := exec.CommandContext(hookCtx, spec.Command[0], spec.Command[1:]...) //nolint:gosec // intentional host-configured lifecycle hook command (2026-12-23)
		configureHookProcessGroup(cmd)
		if strings.TrimSpace(input.RepoRoot) != "" {
			cmd.Dir = input.RepoRoot
		}
		cmd.Stdin = bytes.NewReader(payload)
		outBuf := &boundedScanBuf{
			max:      maxHookOutputBytes,
			backstop: backstop,
			canary:   canary,
		}
		cmd.Stdout = outBuf
		cmd.Stderr = outBuf
		runErr := cmd.Run()
		cancel()

		rawOut, bufRedacted, bufCanaryErr := outBuf.snapshot()
		if bufCanaryErr != nil {
			return HookResult{
				Allowed:  false,
				Blocked:  true,
				ExitCode: 1,
				HookName: name,
				Reason:   "canary leak in hook output",
			}, bufCanaryErr
		}
		if canary != nil {
			if cerr := canary.Scan([]byte(rawOut)); cerr != nil {
				return HookResult{
					Allowed:  false,
					Blocked:  true,
					ExitCode: 1,
					HookName: name,
					Reason:   "canary leak in hook output",
				}, cerr
			}
		}

		reason := sanitizeHookReason(rawOut, backstop)
		if bufRedacted && reason != "" {
			reason = "[REDACTED: secret pattern detected in hook output]"
		}
		if runErr == nil {
			continue
		}

		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			code := exitErr.ExitCode()
			if code == hookHardBlockExitCode {
				if reason == "" {
					reason = "blocked by lifecycle hook (exit 2)"
				}
				return HookResult{
					Allowed:  false,
					Blocked:  true,
					ExitCode: hookHardBlockExitCode,
					HookName: name,
					Reason:   reason,
				}, nil
			}
			if reason == "" {
				reason = "lifecycle hook exited non-zero (fail-closed)"
			}
			return HookResult{
				Allowed:  false,
				Blocked:  true,
				ExitCode: code,
				HookName: name,
				Reason:   reason,
			}, nil
		}

		if reason == "" {
			reason = "lifecycle hook execution failed (fail-closed)"
		}
		return HookResult{
			Allowed:  false,
			Blocked:  true,
			ExitCode: 1,
			HookName: name,
			Reason:   reason,
		}, nil
	}

	return HookResult{Allowed: true}, nil
}

func sanitizeHookReason(raw string, backstop *security.SecretBackstop) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) > 512 {
		trimmed = trimmed[:512]
	}
	if backstop != nil && backstop.HasSecret([]byte(trimmed)) {
		return "[REDACTED: secret pattern detected in hook output]"
	}
	return trimmed
}

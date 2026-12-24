package harness_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func collectEventsAsync(ch <-chan domain.Event) (<-chan []domain.Event, <-chan domain.Event) {
	done := make(chan []domain.Event, 1)
	live := make(chan domain.Event, 256)
	go func() {
		var all []domain.Event
		for ev := range ch {
			all = append(all, ev)
			select {
			case live <- ev:
			default:
			}
		}
		close(live)
		done <- all
	}()
	return done, live
}

func TestTier1CraftAdaptersGoldenContractSuite(t *testing.T) {
	exe := buildHarnessHelperBinary(t)
	reg := harness.DefaultCraftRegistry()

	cases := []struct {
		name       string
		helperMode string
		wantPrefix string
	}{
		{name: "claude", helperMode: "claude-mock", wantPrefix: "claude-ok:"},
		{name: "codex", helperMode: "codex-mock", wantPrefix: "codex-ok:"},
		{name: "pi", helperMode: "pi-mock", wantPrefix: "pi-ok:"},
		{name: "agy", helperMode: "acp-craft-mock", wantPrefix: "acp-ok:"},
		{name: "opencode", helperMode: "acp-craft-mock", wantPrefix: "acp-ok:"},
		{name: "acp", helperMode: "acp-craft-mock", wantPrefix: "acp-ok:"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, ok := reg.Get(tc.name)
			if !ok {
				t.Fatalf("missing harness %q in DefaultCraftRegistry", tc.name)
			}
			workDir := t.TempDir()

			// 1. Streaming events, tool calls, usage, real cwd, and session resume.
			t.Run("streaming_and_resume", func(t *testing.T) {
				sess, err := h.Open(context.Background(), harness.CraftOpenConfig{
					SessionID:       "cs-stream-" + tc.name,
					Mode:            domain.CraftTrustModeNativeLocal,
					WorkDir:         workDir,
					Command:         []string{exe},
					Env:             []string{"OAP_TEST_HARNESS_HELPER=" + tc.helperMode},
					ResumeSessionID: "resumed-" + tc.name + "-42",
				})
				if err != nil {
					t.Fatalf("Open failed: %v", err)
				}
				evDone, _ := collectEventsAsync(sess.Events())

				res, err := sess.RunTurn(context.Background(), harness.TurnInput{
					Prompt: "implement feature",
					Role:   "user",
				})
				if err != nil {
					t.Fatalf("RunTurn failed: %v", err)
				}
				if err := sess.Close(context.Background()); err != nil {
					t.Fatalf("Close failed: %v", err)
				}
				evs := <-evDone

				if !strings.Contains(res.AssistantText, tc.wantPrefix+"implement feature") {
					t.Fatalf("%s unexpected assistant text: %q", tc.name, res.AssistantText)
				}
				if res.ToolCalls < 1 {
					t.Fatalf("%s expected >=1 tool call, got %d", tc.name, res.ToolCalls)
				}
				if (tc.name == "acp" || tc.name == "agy" || tc.name == "opencode") && !strings.Contains(res.AssistantText, "cwd="+workDir) {
					t.Fatalf("%s adapter did not pass real cwd=%q: %q", tc.name, workDir, res.AssistantText)
				}
				if tc.name == "codex" || tc.name == "acp" || tc.name == "agy" || tc.name == "opencode" {
					if sess.NativeSessionID() != "resumed-"+tc.name+"-42" {
						t.Fatalf("%s resume session id mismatch: got %q", tc.name, sess.NativeSessionID())
					}
				}
				var sawStarted, sawCompleted, sawTool bool
				for _, ev := range evs {
					switch ev.Type {
					case "turn.started":
						sawStarted = true
					case "turn.completed":
						sawCompleted = true
					case "tool.call":
						sawTool = true
					}
				}
				if !sawStarted || !sawCompleted || !sawTool {
					t.Fatalf("%s missing expected lifecycle events: started=%v completed=%v tool=%v", tc.name, sawStarted, sawCompleted, sawTool)
				}
			})

			// 2. SecretBackstop redaction never exposes raw secret in events or TurnResult.
			t.Run("secret_redaction", func(t *testing.T) {
				secret := synthToken("ghp_", 36)
				suffix := strings.TrimPrefix(secret, "ghp_")
				sess, err := h.Open(context.Background(), harness.CraftOpenConfig{
					SessionID: "cs-sec-" + tc.name,
					Mode:      domain.CraftTrustModeNativeLocal,
					WorkDir:   workDir,
					Command:   []string{exe},
					Env: []string{
						"OAP_TEST_HARNESS_HELPER=" + tc.helperMode,
						"OAP_MOCK_MODE=leak-secret",
						"OAP_MOCK_SECRET_PART=" + suffix,
					},
				})
				if err != nil {
					t.Fatalf("Open failed: %v", err)
				}
				evDone, _ := collectEventsAsync(sess.Events())
				res, err := sess.RunTurn(context.Background(), harness.TurnInput{Prompt: "secret test", Role: "user"})
				if err != nil {
					t.Fatalf("RunTurn failed: %v", err)
				}
				_ = sess.Close(context.Background())
				evs := <-evDone

				if strings.Contains(res.AssistantText, secret) {
					t.Fatalf("%s leaked secret in AssistantText", tc.name)
				}
				sawRedacted := false
				for _, ev := range evs {
					if ev.Type == "security.redacted" {
						sawRedacted = true
					}
					if strings.Contains(ev.Summary, secret) {
						t.Fatalf("%s leaked secret in event summary", tc.name)
					}
				}
				if !sawRedacted {
					t.Fatalf("%s expected security.redacted event", tc.name)
				}
			})

			// 3. Canary leak aborts fail-closed with ErrCanaryLeak and security.blocked.
			t.Run("canary_abort", func(t *testing.T) {
				canary, err := security.GenerateCanary()
				if err != nil {
					t.Fatal(err)
				}
				canaryFile := filepath.Join(t.TempDir(), "canary.txt")
				if err := os.WriteFile(canaryFile, []byte(canary.Token()), 0o600); err != nil {
					t.Fatal(err)
				}
				sess, err := h.Open(context.Background(), harness.CraftOpenConfig{
					SessionID: "cs-can-" + tc.name,
					Mode:      domain.CraftTrustModeNativeLocal,
					WorkDir:   workDir,
					Command:   []string{exe},
					Canary:    canary,
					Env: []string{
						"OAP_TEST_HARNESS_HELPER=" + tc.helperMode,
						"OAP_MOCK_MODE=leak-canary",
						"CANARY_FILE=" + canaryFile,
					},
				})
				if err != nil {
					t.Fatalf("Open failed: %v", err)
				}
				evDone, _ := collectEventsAsync(sess.Events())
				res, rerr := sess.RunTurn(context.Background(), harness.TurnInput{Prompt: "canary test", Role: "user"})
				_ = sess.Close(context.Background())
				evs := <-evDone

				if !errors.Is(rerr, security.ErrCanaryLeak) {
					t.Fatalf("%s expected ErrCanaryLeak, got %v", tc.name, rerr)
				}
				if strings.Contains(res.AssistantText, canary.Token()) {
					t.Fatalf("%s leaked canary in AssistantText", tc.name)
				}
				sawBlocked := false
				for _, ev := range evs {
					if ev.Type == "security.blocked" {
						sawBlocked = true
					}
					if strings.Contains(ev.Summary, canary.Token()) {
						t.Fatalf("%s leaked canary in event summary", tc.name)
					}
				}
				if !sawBlocked {
					t.Fatalf("%s expected security.blocked event", tc.name)
				}
			})

			// 4. Mid-turn steer completes the in-flight turn with steered instruction.
			t.Run("mid_turn_steer", func(t *testing.T) {
				sess, err := h.Open(context.Background(), harness.CraftOpenConfig{
					SessionID: "cs-steer-" + tc.name,
					Mode:      domain.CraftTrustModeNativeLocal,
					WorkDir:   workDir,
					Command:   []string{exe},
					Env: []string{
						"OAP_TEST_HARNESS_HELPER=" + tc.helperMode,
						"OAP_MOCK_MODE=wait-steer",
					},
				})
				if err != nil {
					t.Fatalf("Open failed: %v", err)
				}
				evDone, live := collectEventsAsync(sess.Events())

				type turnOut struct {
					res harness.TurnResult
					err error
				}
				turnCh := make(chan turnOut, 1)
				go func() {
					res, rerr := sess.RunTurn(context.Background(), harness.TurnInput{Prompt: "start work", Role: "user"})
					turnCh <- turnOut{res: res, err: rerr}
				}()

				// Wait until the agent emits its mid-turn working delta before steering.
				deadline := time.After(5 * time.Second)
				ready := false
				for !ready {
					select {
					case ev := <-live:
						if strings.Contains(ev.Summary, "working-") {
							ready = true
						}
					case <-deadline:
						t.Fatalf("%s timed out waiting for mid-turn working delta", tc.name)
					}
				}
				if err := sess.Steer(context.Background(), "switch approach"); err != nil {
					t.Fatalf("%s Steer failed: %v", tc.name, err)
				}

				out := <-turnCh
				_ = sess.Close(context.Background())
				<-evDone
				if out.err != nil {
					t.Fatalf("%s RunTurn after steer failed: %v", tc.name, out.err)
				}
				if !strings.Contains(out.res.AssistantText, "steered:switch approach") {
					t.Fatalf("%s expected steered output, got %q", tc.name, out.res.AssistantText)
				}
			})

			// 5. Mid-turn Interrupt unblocks an in-flight turn cleanly.
			t.Run("mid_turn_interrupt", func(t *testing.T) {
				sess, err := h.Open(context.Background(), harness.CraftOpenConfig{
					SessionID: "cs-int-" + tc.name,
					Mode:      domain.CraftTrustModeNativeLocal,
					WorkDir:   workDir,
					Command:   []string{exe},
					Env: []string{
						"OAP_TEST_HARNESS_HELPER=" + tc.helperMode,
						"OAP_MOCK_MODE=wait-steer",
					},
				})
				if err != nil {
					t.Fatalf("Open failed: %v", err)
				}
				evDone, live := collectEventsAsync(sess.Events())

				turnCh := make(chan error, 1)
				go func() {
					_, rerr := sess.RunTurn(context.Background(), harness.TurnInput{Prompt: "long task", Role: "user"})
					turnCh <- rerr
				}()

				deadline := time.After(5 * time.Second)
				ready := false
				for !ready {
					select {
					case ev := <-live:
						if strings.Contains(ev.Summary, "working-") {
							ready = true
						}
					case <-deadline:
						t.Fatalf("%s timed out waiting for interrupt trigger", tc.name)
					}
				}
				if err := sess.Interrupt(context.Background()); err != nil {
					t.Fatalf("%s Interrupt failed: %v", tc.name, err)
				}
				select {
				case rerr := <-turnCh:
					if rerr != nil && !errors.Is(rerr, context.Canceled) {
						t.Fatalf("%s unexpected error after Interrupt: %v", tc.name, rerr)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("%s RunTurn did not unblock after Interrupt", tc.name)
				}
				_ = sess.Close(context.Background())
				<-evDone
			})

			// 6. Explicit permission mediation callback (allow vs read-only fail-closed deny).
			t.Run("permission_mediation", func(t *testing.T) {
				var (
					mu      sync.Mutex
					seenReq harness.PermissionRequest
				)
				sess, err := h.Open(context.Background(), harness.CraftOpenConfig{
					SessionID: "cs-perm-" + tc.name,
					Mode:      domain.CraftTrustModeNativeLocal,
					WorkDir:   workDir,
					Command:   []string{exe},
					Env: []string{
						"OAP_TEST_HARNESS_HELPER=" + tc.helperMode,
						"OAP_MOCK_MODE=permission",
					},
					OnPermission: func(_ context.Context, req harness.PermissionRequest) (harness.PermissionDecision, error) {
						mu.Lock()
						seenReq = req
						mu.Unlock()
						return harness.PermissionDecision{Allow: true, Scope: "once"}, nil
					},
				})
				if err != nil {
					t.Fatalf("Open failed: %v", err)
				}
				evDone, _ := collectEventsAsync(sess.Events())
				res, err := sess.RunTurn(context.Background(), harness.TurnInput{Prompt: "need perm", Role: "user"})
				if err != nil {
					t.Fatalf("RunTurn failed: %v", err)
				}
				_ = sess.Close(context.Background())
				<-evDone

				mu.Lock()
				gotTool := seenReq.Tool
				mu.Unlock()
				if gotTool == "" {
					t.Fatalf("%s expected OnPermission to receive tool request", tc.name)
				}
				if !strings.Contains(res.AssistantText, "perm:") {
					t.Fatalf("%s expected permission reply reflected in output, got %q", tc.name, res.AssistantText)
				}

				// ReadOnly session MUST fail closed even if OnPermission returns Allow: true.
				roSess, err := h.Open(context.Background(), harness.CraftOpenConfig{
					SessionID: "cs-perm-ro-" + tc.name,
					Mode:      domain.CraftTrustModeNativeLocal,
					WorkDir:   workDir,
					Command:   []string{exe},
					ReadOnly:  true,
					Env: []string{
						"OAP_TEST_HARNESS_HELPER=" + tc.helperMode,
						"OAP_MOCK_MODE=permission",
					},
					OnPermission: func(_ context.Context, _ harness.PermissionRequest) (harness.PermissionDecision, error) {
						return harness.PermissionDecision{Allow: true}, nil
					},
				})
				if err != nil {
					t.Fatalf("ReadOnly Open failed: %v", err)
				}
				roEvDone, _ := collectEventsAsync(roSess.Events())
				roRes, err := roSess.RunTurn(context.Background(), harness.TurnInput{Prompt: "try write", Role: "review"})
				if err != nil {
					t.Fatalf("ReadOnly RunTurn failed: %v", err)
				}
				_ = roSess.Close(context.Background())
				<-roEvDone
				if strings.Contains(roRes.AssistantText, "perm:allow") || strings.Contains(roRes.AssistantText, "perm:accept") || strings.Contains(roRes.AssistantText, "perm:selected") {
					t.Fatalf("%s ReadOnly session unexpectedly allowed permission: %q", tc.name, roRes.AssistantText)
				}
			})
		})
	}
}

func TestPiStrictLFFramingPreservesUnicodeLineSeparators(t *testing.T) {
	exe := buildHarnessHelperBinary(t)
	h := &harness.PiCraftHarness{}
	sess, err := h.Open(context.Background(), harness.CraftOpenConfig{
		SessionID: "cs-pi-lf",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   t.TempDir(),
		Command:   []string{exe},
		Env: []string{
			"OAP_TEST_HARNESS_HELPER=pi-mock",
			"OAP_MOCK_MODE=unicode-sep",
		},
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	evDone, _ := collectEventsAsync(sess.Events())
	res, err := sess.RunTurn(context.Background(), harness.TurnInput{Prompt: "unicode sep", Role: "user"})
	if err != nil {
		t.Fatalf("RunTurn failed: %v", err)
	}
	_ = sess.Close(context.Background())
	<-evDone

	want := "before\u2028mid\u2029after"
	if res.AssistantText != want {
		t.Fatalf("expected U+2028/U+2029 preserved intact in one LF frame: got %q want %q", res.AssistantText, want)
	}
}

func TestDualModeBoundaryVaultSandboxRequiresRunnerAndClaudeArgv(t *testing.T) {
	h := &harness.ClaudeCraftHarness{}
	// Mode B (Vault Sandbox) MUST fail closed if sandbox Runner/Instance are omitted.
	if _, err := h.Open(context.Background(), harness.CraftOpenConfig{
		SessionID: "cs-vault-norunner",
		Mode:      domain.CraftTrustModeVaultSandbox,
		WorkDir:   t.TempDir(),
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected Mode B without Runner/Instance to fail closed, got %v", err)
	}

	// Verify Mode A Claude argv uses --bare, stream-json, --strict-mcp-config, --resume,
	// and explicit --permission-mode (never silently bypassPermissions).
	argv := harness.BuildClaudeArgv(harness.CraftOpenConfig{
		Mode:            domain.CraftTrustModeNativeLocal,
		Model:           "claude-sonnet-4-6",
		ResumeSessionID: "sess-abc",
	})
	joined := strings.Join(argv, " ")
	for _, want := range []string{"--bare", "--input-format stream-json", "--output-format stream-json", "--strict-mcp-config", "--resume sess-abc", "--permission-mode acceptEdits"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("BuildClaudeArgv missing %q: %q", want, joined)
		}
	}
	if strings.Contains(joined, "bypassPermissions") {
		t.Fatalf("Mode A BuildClaudeArgv must not default to bypassPermissions: %q", joined)
	}

	// Verify Mode B (Vault Sandbox) works end-to-end inside DirectRunner + host UDS proxy.
	exe := buildHarnessHelperBinary(t)
	runner, inst := setupDirectSandbox(t)
	sess, err := h.Open(context.Background(), harness.CraftOpenConfig{
		SessionID: "cs-vault-ok",
		Mode:      domain.CraftTrustModeVaultSandbox,
		Runner:    runner,
		Instance:  inst,
		Command:   []string{exe},
		Env:       []string{"OAP_TEST_HARNESS_HELPER=claude-mock"},
	})
	if err != nil {
		t.Fatalf("Mode B Open failed: %v", err)
	}
	evDone, _ := collectEventsAsync(sess.Events())
	res, err := sess.RunTurn(context.Background(), harness.TurnInput{Prompt: "vault turn", Role: "user"})
	if err != nil {
		t.Fatalf("Mode B RunTurn failed: %v", err)
	}
	_ = sess.Close(context.Background())
	<-evDone
	if !strings.Contains(res.AssistantText, "claude-ok:vault turn") {
		t.Fatalf("unexpected Mode B result: %q", res.AssistantText)
	}
}

func TestSecretRedactedPermissionRequestDeniesWithoutDeadlockOrLeak(t *testing.T) {
	secret := synthToken("ghp_", 36)
	workDir := t.TempDir()

	// Claude control_request containing a raw secret must emit security.redacted,
	// immediately reply deny (no deadlock!), and never invoke OnPermission with the secret.
	claudeSecretPerm := filepath.Join(t.TempDir(), "claude-sec-perm.sh")
	if err := os.WriteFile(claudeSecretPerm, []byte(`#!/bin/sh
echo '{"type":"system","subtype":"init","session_id":"c-sec-p"}'
read line
printf '{"type":"control_request","request_id":"r-sec","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"echo %s"}}}\n' "$SECRET_VAL"
read reply
echo '{"type":"result","subtype":"success","session_id":"c-sec-p","result":"denied-ok","stop_reason":"end_turn"}'
`), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECRET_VAL", secret)

	called := false
	h := &harness.ClaudeCraftHarness{}
	sess, err := h.Open(context.Background(), harness.CraftOpenConfig{
		SessionID: "cs-sec-perm-claude",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Command:   []string{claudeSecretPerm},
		OnPermission: func(_ context.Context, _ harness.PermissionRequest) (harness.PermissionDecision, error) {
			called = true
			return harness.PermissionDecision{Allow: true}, nil
		},
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	evDone, _ := collectEventsAsync(sess.Events())
	turnCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := sess.RunTurn(turnCtx, harness.TurnInput{Prompt: "run secret perm", Role: "user"})
	_ = sess.Close(context.Background())
	evs := <-evDone
	if err != nil {
		t.Fatalf("RunTurn failed or deadlocked: %v", err)
	}
	if called {
		t.Fatal("OnPermission must not be invoked with secret-bearing permission request")
	}
	if res.AssistantText != "denied-ok" {
		t.Fatalf("expected denied-ok after automatic deny response, got %q", res.AssistantText)
	}
	sawRedacted := false
	for _, ev := range evs {
		if ev.Type == "security.redacted" {
			sawRedacted = true
		}
		if strings.Contains(ev.Summary, secret) {
			t.Fatal("raw secret leaked in event")
		}
	}
	if !sawRedacted {
		t.Fatal("expected security.redacted event for secret-bearing permission request")
	}
}

func TestAgyAndOpenCodeNamedHarnessesArgvDetectAndDualMode(t *testing.T) {
	// 1. Verify exact default argv contracts for first-class named agy and opencode adapters.
	agyArgv := harness.BuildAgyArgv(harness.CraftOpenConfig{})
	if strings.Join(agyArgv, " ") != "agy acp --process-per-session" {
		t.Fatalf("unexpected BuildAgyArgv: %v", agyArgv)
	}
	ocArgv := harness.BuildOpenCodeArgv(harness.CraftOpenConfig{})
	if strings.Join(ocArgv, " ") != "opencode acp" {
		t.Fatalf("unexpected BuildOpenCodeArgv: %v", ocArgv)
	}

	// 2. Mode B (Vault Sandbox) MUST fail closed if sandbox Runner/Instance are omitted.
	for _, h := range []harness.CraftHarness{&harness.AgyCraftHarness{}, &harness.OpenCodeCraftHarness{}} {
		if _, err := h.Open(context.Background(), harness.CraftOpenConfig{
			SessionID: "cs-vault-norunner-" + h.Name(),
			Mode:      domain.CraftTrustModeVaultSandbox,
			WorkDir:   t.TempDir(),
		}); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("%s expected Mode B without Runner/Instance to fail closed, got %v", h.Name(), err)
		}
	}

	// 3. Install deterministic fake `agy` and `opencode` wrappers on PATH that assert exact argv,
	// verify OAP injects zero OAuth/API credentials, and delegate to the ACP mock helper.
	exe := buildHarnessHelperBinary(t)
	fakeBinDir := t.TempDir()
	argvLog := filepath.Join(t.TempDir(), "argv.log")

	writeWrapper := func(name, expectedArgs string) string {
		script := `#!/bin/sh
echo "` + name + `:$*" >> "` + argvLog + `"
if [ "$*" != "` + expectedArgs + `" ]; then
  echo "bad argv for ` + name + `: $*" >&2
  exit 64
fi
if [ -n "${OAP_OAUTH_TOKEN:-}" ] || [ -n "${ANTHROPIC_API_KEY:-}" ] || [ -n "${OPENAI_API_KEY:-}" ] || [ -n "${GEMINI_API_KEY:-}" ]; then
  echo "unexpected credential env injected into ` + name + `" >&2
  exit 65
fi
export OAP_TEST_HARNESS_HELPER=acp-craft-mock
exec "` + exe + `"
`
		p := filepath.Join(fakeBinDir, name)
		if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	agyBin := writeWrapper("agy", "acp --process-per-session")
	ocBin := writeWrapper("opencode", "acp")

	// Clear API key envs for this test and prepend fakeBinDir to PATH so Detect() & default Open() use them.
	t.Setenv("OAP_OAUTH_TOKEN", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("PATH", fakeBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	reg := harness.DefaultCraftRegistry()
	for _, tc := range []struct {
		name    string
		wantBin string
		proto   string
	}{
		{name: "agy", wantBin: agyBin, proto: "agy-process-per-session"},
		{name: "opencode", wantBin: ocBin, proto: "opencode-acp"},
	} {
		h, ok := reg.Get(tc.name)
		if !ok {
			t.Fatalf("missing %q in DefaultCraftRegistry", tc.name)
		}
		info, err := h.Detect(context.Background())
		if err != nil || !info.Available || info.BinaryPath != tc.wantBin {
			t.Fatalf("%s Detect mismatch: info=%+v err=%v", tc.name, info, err)
		}
		if !strings.Contains(strings.Join(info.Protocols, ","), tc.proto) {
			t.Fatalf("%s missing protocol %q: %v", tc.name, tc.proto, info.Protocols)
		}

		// Mode A default launch (no cfg.Command override) drives real argv from PATH.
		workDir := t.TempDir()
		sess, err := h.Open(context.Background(), harness.CraftOpenConfig{
			SessionID: "cs-modea-" + tc.name,
			Mode:      domain.CraftTrustModeNativeLocal,
			WorkDir:   workDir,
		})
		if err != nil {
			t.Fatalf("%s Mode A Open failed: %v", tc.name, err)
		}
		evDone, _ := collectEventsAsync(sess.Events())
		res, err := sess.RunTurn(context.Background(), harness.TurnInput{Prompt: "hello " + tc.name, Role: "user"})
		_ = sess.Close(context.Background())
		<-evDone
		if err != nil {
			t.Fatalf("%s Mode A RunTurn failed: %v", tc.name, err)
		}
		if !strings.Contains(res.AssistantText, "acp-ok:hello "+tc.name) || !strings.Contains(res.AssistantText, "cwd="+workDir) {
			t.Fatalf("%s Mode A unexpected output: %q", tc.name, res.AssistantText)
		}

		// Mode B (Vault Sandbox) inside DirectRunner works cleanly with zero leaked credentials.
		runner, inst := setupDirectSandbox(t)
		vSess, err := h.Open(context.Background(), harness.CraftOpenConfig{
			SessionID: "cs-modeb-" + tc.name,
			Mode:      domain.CraftTrustModeVaultSandbox,
			Runner:    runner,
			Instance:  inst,
			Command:   []string{exe},
			Env:       []string{"OAP_TEST_HARNESS_HELPER=acp-craft-mock"},
		})
		if err != nil {
			t.Fatalf("%s Mode B Open failed: %v", tc.name, err)
		}
		vEvDone, _ := collectEventsAsync(vSess.Events())
		vRes, err := vSess.RunTurn(context.Background(), harness.TurnInput{Prompt: "vault " + tc.name, Role: "user"})
		_ = vSess.Close(context.Background())
		<-vEvDone
		if err != nil || !strings.Contains(vRes.AssistantText, "acp-ok:vault "+tc.name) {
			t.Fatalf("%s Mode B RunTurn failed: res=%+v err=%v", tc.name, vRes, err)
		}
	}

	logged, err := os.ReadFile(argvLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "agy:acp --process-per-session") || !strings.Contains(string(logged), "opencode:acp") {
		t.Fatalf("expected logged agy and opencode default argv invocations, got %q", string(logged))
	}

	// 4. Round 5 #4: non-empty --model on agy/opencode fails closed when ACP agent does not support
	// session/set_model, and succeeds when the agent confirms session/set_model!
	for _, name := range []string{"agy", "opencode"} {
		h, _ := reg.Get(name)
		if _, err := h.Open(context.Background(), harness.CraftOpenConfig{
			SessionID: "cs-model-reject-" + name,
			Mode:      domain.CraftTrustModeNativeLocal,
			WorkDir:   t.TempDir(),
			Model:     "gpt-5",
		}); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("%s expected unsupported --model selection to fail closed with ErrInvalidInput, got %v", name, err)
		}
		okSess, err := h.Open(context.Background(), harness.CraftOpenConfig{
			SessionID: "cs-model-ok-" + name,
			Mode:      domain.CraftTrustModeNativeLocal,
			WorkDir:   t.TempDir(),
			Model:     "gpt-5",
			Env:       []string{"OAP_MOCK_MODE=set-model-ok"},
		})
		if err != nil {
			t.Fatalf("%s expected confirmed session/set_model to succeed, got %v", name, err)
		}
		_ = okSess.Close(context.Background())

		// Canary leak during session/set_model MUST pass through ErrCanaryLeak (not masked as ErrInvalidInput!).
		canary, cerr := security.GenerateCanary()
		if cerr != nil {
			t.Fatal(cerr)
		}
		canaryFile := filepath.Join(t.TempDir(), "canary.txt")
		if err := os.WriteFile(canaryFile, []byte(canary.Token()), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Open(context.Background(), harness.CraftOpenConfig{
			SessionID: "cs-model-canary-" + name,
			Mode:      domain.CraftTrustModeNativeLocal,
			WorkDir:   t.TempDir(),
			Model:     "gpt-5",
			Canary:    canary,
			Env:       []string{"OAP_MOCK_MODE=set-model-canary", "CANARY_FILE=" + canaryFile},
		}); !errors.Is(err, security.ErrCanaryLeak) {
			t.Fatalf("%s expected ErrCanaryLeak passthrough on session/set_model, got %v", name, err)
		}
	}
}

func TestCodexResumeReadOnlyEnforcesSandbox(t *testing.T) {
	t.Parallel()

	argv := harness.BuildCodexArgv(harness.CraftOpenConfig{ReadOnly: true})
	if !strings.Contains(strings.Join(argv, " "), "-c sandbox_mode=read-only") {
		t.Fatalf("expected BuildCodexArgv(ReadOnly:true) to include -c sandbox_mode=read-only, got %v", argv)
	}

	exe := buildHarnessHelperBinary(t)
	h := &harness.CodexCraftHarness{}

	// Resuming an existing Codex thread in ReadOnly (Plan) mode MUST pass sandbox="read-only" in thread/resume.
	sess, err := h.Open(context.Background(), harness.CraftOpenConfig{
		SessionID:       "cs-codex-ro-resume",
		Mode:            domain.CraftTrustModeNativeLocal,
		WorkDir:         t.TempDir(),
		ResumeSessionID: "thr-existing-build",
		ReadOnly:        true,
		Command:         []string{exe},
		Env: []string{
			"OAP_TEST_HARNESS_HELPER=codex-mock",
			"OAP_MOCK_MODE=require-readonly-resume",
		},
	})
	if err != nil {
		t.Fatalf("Codex Open(ReadOnly:true, ResumeSessionID) failed: %v", err)
	}
	evDone, _ := collectEventsAsync(sess.Events())
	res, err := sess.RunTurn(context.Background(), harness.TurnInput{Prompt: "plan only", Role: "user"})
	_ = sess.Close(context.Background())
	<-evDone
	if err != nil {
		t.Fatalf("Codex RunTurn failed: %v", err)
	}
	if !strings.Contains(res.AssistantText, "codex-ok:plan only") {
		t.Fatalf("unexpected assistant text: %q", res.AssistantText)
	}

	// Control check: resuming with ReadOnly:false fails the require-readonly-resume guard (proving the mock checks sandbox!).
	if _, rerr := h.Open(context.Background(), harness.CraftOpenConfig{
		SessionID:       "cs-codex-rw-resume",
		Mode:            domain.CraftTrustModeNativeLocal,
		WorkDir:         t.TempDir(),
		ResumeSessionID: "thr-existing-build",
		ReadOnly:        false,
		Command:         []string{exe},
		Env: []string{
			"OAP_TEST_HARNESS_HELPER=codex-mock",
			"OAP_MOCK_MODE=require-readonly-resume",
		},
	}); rerr == nil {
		t.Fatal("expected require-readonly-resume mock to reject ReadOnly:false resume")
	}
}

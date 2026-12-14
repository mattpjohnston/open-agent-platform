package harness_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv("OAP_TEST_HARNESS_HELPER"); mode != "" {
		os.Exit(runHarnessHelper(mode))
	}
	os.Exit(m.Run())
}

func runHarnessHelper(mode string) int {
	switch mode {
	case "exec-stream":
		fmt.Println("line-1-ok")
		fmt.Fprintln(os.Stderr, "stderr-warn-1")
		if s := os.Getenv("INJECT_SECRET"); s != "" {
			fmt.Println("secret=" + s)
		}
		if c := os.Getenv("INJECT_CANARY"); c != "" {
			fmt.Println("canary=" + c)
		}
		if p := os.Getenv("OAP_PROMPT"); p != "" {
			fmt.Println("prompt=" + p)
		}
		return 0
	case "exec-interactive":
		fmt.Println("ready")
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			txt := sc.Text()
			fmt.Println("echo:" + txt)
			if txt == "quit" {
				return 0
			}
		}
		return 0
	case "exec-sleep":
		fmt.Println("sleeping")
		time.Sleep(30 * time.Second)
		return 0
	case "exec-flood":
		for i := range 320 {
			fmt.Printf("flood-line-%d\n", i)
		}
		time.Sleep(15 * time.Second)
		return 0
	case "acp-agent":
		return runMockACPAgent(os.Getenv("OAP_ACP_MODE"))
	default:
		return 2
	}
}

func runMockACPAgent(behavior string) int {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	writeMsg := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = os.Stdout.Write(append(b, '\n'))
	}

	turn := 0
	for sc.Scan() {
		var req struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      any            `json:"id"`
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
			Error   *struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			continue
		}
		switch req.Method {
		case "":
			if behavior == "agent-request" && fmt.Sprintf("%v", req.ID) == "99" && req.Error != nil && req.Error.Code == -32601 {
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "sess-123",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "handled-32601"},
						},
					},
				})
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": float64(3), "result": map[string]any{"stopReason": "end_turn"}})
			}
		case "initialize":
			if behavior == "flood-stderr-init-fail" {
				for i := range 320 {
					fmt.Fprintf(os.Stderr, "hs-flood-%d\n", i)
				}
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32001, "message": "init denied"},
				})
				return 0
			}
			if behavior == "flood-stderr-then-succeed" {
				for i := range 300 {
					fmt.Fprintf(os.Stderr, "hs-ok-flood-%d\n", i)
				}
			}
			if behavior == "oversized-init" {
				_, _ = os.Stdout.WriteString(strings.Repeat("x", 1200*1024))
				time.Sleep(10 * time.Second)
				return 0
			}
			if behavior == "oversized-init-canary-boundary" {
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE")) //nolint:gosec // test helper reads canary fixture path from test env (2026-12-10)
				tok := strings.TrimSpace(string(canaryRaw))
				_, _ = os.Stdout.WriteString(strings.Repeat("x", 1024*1024-8) + tok + strings.Repeat("y", 64))
				time.Sleep(10 * time.Second)
				return 0
			}
			if behavior == "handshake-stderr-canary" {
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE")) //nolint:gosec // test helper reads canary fixture path from test env (2026-12-10)
				fmt.Fprintln(os.Stderr, "leaked: "+strings.TrimSpace(string(canaryRaw)))
				time.Sleep(10 * time.Second)
				return 0
			}
			if behavior == "handshake-escaped-notif-canary" {
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE")) //nolint:gosec // test helper reads canary fixture path from test env (2026-12-10)
				tok := strings.TrimSpace(string(canaryRaw))
				escaped := `\u006f` + tok[1:]
				_, _ = fmt.Fprintf(os.Stdout, `{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sess-pre","update":{"sessionUpdate":"%s","status":"ok"}}}`+"\n", escaped)
				time.Sleep(10 * time.Second)
				return 0
			}
			if behavior == "handshake-flood-stderr-and-stdout-canary" {
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE")) //nolint:gosec // test helper reads canary fixture path from test env (2026-12-10)
				for i := range 300 {
					fmt.Fprintf(os.Stderr, "hs-canary-flood-%d\n", i)
				}
				_, _ = fmt.Fprintln(os.Stdout, strings.TrimSpace(string(canaryRaw)))
				time.Sleep(10 * time.Second)
				return 0
			}
			if behavior == "bad-json" {
				fmt.Println("not-valid-json")
				return 0
			}
			if behavior == "init-error" {
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32001, "message": "init denied"},
				})
				return 0
			}
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"protocolVersion": 1},
			})
		case "session/new":
			if behavior == "missing-session" {
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result":  map[string]any{},
				})
				return 0
			}
			if behavior == "leak-escaped-canary-session" {
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE")) //nolint:gosec // test helper reads canary fixture path from test env (2026-12-10)
				tok := strings.TrimSpace(string(canaryRaw))
				escaped := `\u006f` + tok[1:]
				_, _ = fmt.Fprintf(os.Stdout, `{"jsonrpc":"2.0","id":%v,"result":{"sessionId":"%s"}}`+"\n", req.ID, escaped)
				return 0
			}
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"sessionId": "sess-123"},
			})
			if behavior == "ignore-stdin" {
				time.Sleep(15 * time.Second)
				return 0
			}
		case "session/prompt":
			turn++
			fmt.Fprintf(os.Stderr, "acp-stderr-turn-%d\n", turn)
			switch behavior {
			case "leak-escaped-canary-update":
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE")) //nolint:gosec // test helper reads canary fixture path from test env (2026-12-10)
				tok := strings.TrimSpace(string(canaryRaw))
				escaped := `\u006f` + tok[1:]
				_, _ = fmt.Fprintf(os.Stdout, `{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sess-123","update":{"sessionUpdate":"%s","status":"ok","content":{"type":"text","text":"innocent"}}}}`+"\n", escaped)
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"stopReason": "end_turn"}})
			case "agent-request":
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      99,
					"method":  "session/request_permission",
					"params":  map[string]any{"tool": "bash"},
				})
			case "leak-canary":
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE")) //nolint:gosec // test helper reads canary fixture path from test env (2026-12-09)
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "sess-123",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "oops " + strings.TrimSpace(string(canaryRaw))},
						},
					},
				})
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"stopReason": "end_turn"}})
			case "leak-secret":
				sec := "ghp_" + "ABCDEF1234567890" + "abcdefghijklmnopqr"
				if part := os.Getenv("OAP_ACP_SECRET_PART"); part != "" {
					sec = "ghp_" + part
				}
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "sess-123",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "key=" + sec},
						},
					},
				})
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"stopReason": "end_turn"}})
			case "wait-cancel":
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "sess-123",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "working..."},
						},
					},
				})
				// Block until session/cancel arrives or stdin closes.
			default:
				text := "prompt"
				if items, ok := req.Params["prompt"].([]any); ok && len(items) > 0 {
					if m, ok := items[0].(map[string]any); ok {
						if s, ok := m["text"].(string); ok {
							text = s
						}
					}
				}
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "sess-123",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": fmt.Sprintf("turn-%d:%s", turn, text)},
						},
					},
				})
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"stopReason": "end_turn"}})
			}
		case "session/cancel":
			if marker := os.Getenv("CANCEL_MARKER"); marker != "" {
				_ = os.WriteFile(marker, []byte("cancelled"), 0o600) //nolint:gosec // test helper writes temp cancel marker file (2026-12-09)
			}
			return 0
		}
	}
	return 0
}

func synthToken(prefix string, length int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, length)
	for i := range b {
		b[i] = alpha[(i*7+13)%len(alpha)]
	}
	return prefix + string(b)
}

func setupDirectSandbox(t *testing.T) (*sandbox.DirectRunner, *sandbox.Instance) {
	t.Helper()
	repo := t.TempDir()
	ctx := context.Background()

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test git repo setup (2026-12-09)
		cmd.Dir = repo
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runGit("init", "-q")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "-A")
	runGit("commit", "-q", "-m", "init")

	reg := proxy.NewRegistry()
	sockDir, err := os.MkdirTemp("/tmp", "oap-h-")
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
	t.Cleanup(func() {
		_ = srv.Shutdown(context.Background())
		_ = wait()
	})

	runner := &sandbox.DirectRunner{}
	env, err := runner.Prepare(ctx, sandbox.SandboxSpec{
		RunID:           "h-" + fmt.Sprintf("%d", time.Now().UnixNano()%100000),
		RepoDir:         repo,
		ProxySocketPath: sockPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	inst, err := runner.Start(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runner.Destroy(context.Background(), inst) })
	return runner, inst
}

func waitBaselineGoroutines(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= base+2 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("goroutine leak detected: base=%d now=%d", base, runtime.NumGoroutine())
}

func TestExecAdapterStreamingRedactionCanaryAndStop(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runner, inst := setupDirectSandbox(t)
	reg := harness.DefaultRegistry()
	adapter, ok := reg.Get("exec")
	if !ok {
		t.Fatal("missing exec adapter")
	}

	t.Run("streams stdout stderr prompt and cleans goroutines", func(t *testing.T) {
		baseG := runtime.NumGoroutine()
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "run-stream",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Prompt:   "say hi",
			Env:      []string{"OAP_TEST_HARNESS_HELPER=exec-stream"},
		})
		if err != nil {
			t.Fatal(err)
		}

		var evs []domain.Event
		for ev := range adapter.Events(sess) {
			evs = append(evs, ev)
		}
		code, err := sess.Wait()
		if err != nil || code != 0 {
			t.Fatalf("Wait got code=%d err=%v", code, err)
		}
		waitBaselineGoroutines(t, baseG)

		if len(evs) < 5 {
			t.Fatalf("expected >=5 events, got %d (%+v)", len(evs), evs)
		}
		if evs[0].Type != "session.started" || evs[len(evs)-1].Type != "session.exited" {
			t.Fatalf("unexpected start/end events: %+v", evs)
		}
		var prevSeq int64
		sawStdout, sawStderr, sawPrompt := false, false, false
		for _, ev := range evs {
			if ev.Seq <= prevSeq {
				t.Fatalf("non-monotonic seq: prev=%d curr=%d", prevSeq, ev.Seq)
			}
			prevSeq = ev.Seq
			if ev.Type == "output.stdout" && ev.Summary == "line-1-ok" {
				sawStdout = true
			}
			if ev.Type == "output.stdout" && ev.Summary == "prompt=say hi" {
				sawPrompt = true
			}
			if ev.Type == "output.stderr" && ev.Summary == "stderr-warn-1" {
				sawStderr = true
			}
		}
		if !sawStdout || !sawStderr || !sawPrompt {
			t.Fatalf("missing streamed output: stdout=%v stderr=%v prompt=%v", sawStdout, sawStderr, sawPrompt)
		}
	})

	t.Run("interactive SendInput works cleanly", func(t *testing.T) {
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:       "run-inter",
			Runner:      runner,
			Instance:    inst,
			Command:     []string{exe},
			Interactive: true,
			Env:         []string{"OAP_TEST_HARNESS_HELPER=exec-interactive"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := adapter.SendInput(context.Background(), sess, "hello"); err != nil {
			t.Fatal(err)
		}
		if err := adapter.SendInput(context.Background(), sess, "quit"); err != nil {
			t.Fatal(err)
		}
		var sawEcho bool
		for ev := range sess.Events() {
			if ev.Summary == "echo:hello" {
				sawEcho = true
			}
		}
		code, err := sess.Wait()
		if err != nil || code != 0 || !sawEcho {
			t.Fatalf("interactive failure: code=%d err=%v sawEcho=%v", code, err, sawEcho)
		}
	})

	t.Run("redacts secret output lines without leaking token", func(t *testing.T) {
		secret := synthToken("sk-proj-", 28)
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "run-redact",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Env: []string{
				"OAP_TEST_HARNESS_HELPER=exec-stream",
				"INJECT_SECRET=" + secret, // wait: validateStartConfig rejects secrets in StartConfig.Env too!
			},
		})
		if !errors.Is(err, security.ErrSecretDetected) {
			if sess != nil {
				_ = adapter.Stop(context.Background(), sess)
			}
			t.Fatalf("expected ErrSecretDetected in StartConfig.Env, got %v", err)
		}

		// Test output redaction via helper printing synthesized secret generated inside subprocess.
		secretPrefix := "ghp_" + "ABCDEF1234567890" + "abcdefghijklmnopqr"
		py := fmt.Sprintf("import sys; print('leak=' + %q + %q)", "ghp_", secretPrefix[4:])
		sess, err = adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "run-redact-out",
			Runner:   runner,
			Instance: inst,
			Command:  []string{"python3", "-c", py},
		})
		if err != nil {
			t.Fatal(err)
		}
		var redacted bool
		for ev := range sess.Events() {
			if ev.Type == "security.redacted" {
				redacted = true
			}
			if strings.Contains(ev.Summary, secretPrefix) {
				t.Fatalf("raw secret leaked in event summary: %+v", ev)
			}
		}
		_, _ = sess.Wait()
		if !redacted {
			t.Fatal("expected security.redacted event for stdout secret")
		}
	})

	t.Run("aborts fail-closed on canary output", func(t *testing.T) {
		canary, err := security.GenerateCanary()
		if err != nil {
			t.Fatal(err)
		}
		tok := canary.Token()
		half := len(tok) / 2
		py := fmt.Sprintf("print(%q + %q)", tok[:half], tok[half:])
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "run-canary",
			Runner:   runner,
			Instance: inst,
			Command:  []string{"python3", "-c", py},
			Canary:   canary,
		})
		if err != nil {
			t.Fatal(err)
		}
		var sawBlocked bool
		for ev := range sess.Events() {
			if ev.Type == "security.blocked" {
				sawBlocked = true
			}
			if strings.Contains(ev.Summary, tok) {
				t.Fatal("canary leaked into emitted event")
			}
		}
		_, werr := sess.Wait()
		if !errors.Is(werr, security.ErrCanaryLeak) || !sawBlocked {
			t.Fatalf("expected ErrCanaryLeak & security.blocked event, got werr=%v blocked=%v", werr, sawBlocked)
		}
	})

	t.Run("Stop cancels sleeping process without leak", func(t *testing.T) {
		baseG := runtime.NumGoroutine()
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "run-stop",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Env:      []string{"OAP_TEST_HARNESS_HELPER=exec-sleep"},
		})
		if err != nil {
			t.Fatal(err)
		}
		// Wait briefly for "sleeping" event before canceling.
		for ev := range sess.Events() {
			if ev.Summary == "sleeping" {
				stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				err := adapter.Stop(stopCtx, sess)
				cancel()
				if err != nil {
					t.Fatalf("Stop failed: %v", err)
				}
			}
		}
		_, _ = sess.Wait()
		waitBaselineGoroutines(t, baseG)
	})

	t.Run("Stop does not deadlock when >256 events fill buffer", func(t *testing.T) {
		baseG := runtime.NumGoroutine()
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "run-flood-stop",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Env:      []string{"OAP_TEST_HARNESS_HELPER=exec-flood"},
		})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(150 * time.Millisecond)
		stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err = adapter.Stop(stopCtx, sess)
		cancel()
		if err != nil {
			t.Fatalf("Stop on full buffer failed: %v", err)
		}
		for range sess.Events() {
		}
		_, _ = sess.Wait()
		waitBaselineGoroutines(t, baseG)
	})
}

func TestACPAdapterHandshakeStreamingSteerCancelAndErrors(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runner, inst := setupDirectSandbox(t)
	reg := harness.DefaultRegistry()
	adapter, ok := reg.Get("acp")
	if !ok {
		t.Fatal("missing acp adapter")
	}

	t.Run("single shot prompt streams acp.update and closes cleanly", func(t *testing.T) {
		baseG := runtime.NumGoroutine()
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "acp-single",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Prompt:   "build feature",
			Env:      []string{"OAP_TEST_HARNESS_HELPER=acp-agent"},
		})
		if err != nil {
			t.Fatal(err)
		}
		var gotUpdate, gotStderr bool
		for ev := range adapter.Events(sess) {
			if ev.Type == "acp.update" && ev.Summary == "turn-1:build feature" {
				gotUpdate = true
			}
			if ev.Type == "output.stderr" && ev.Summary == "acp-stderr-turn-1" {
				gotStderr = true
			}
		}
		code, err := sess.Wait()
		if err != nil || code != 0 || !gotUpdate || !gotStderr {
			t.Fatalf("acp single failed: code=%d err=%v update=%v stderr=%v", code, err, gotUpdate, gotStderr)
		}
		waitBaselineGoroutines(t, baseG)
	})

	t.Run("interactive mid-run steering via SendInput", func(t *testing.T) {
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:       "acp-steer",
			Runner:      runner,
			Instance:    inst,
			Command:     []string{exe},
			Prompt:      "step one",
			Interactive: true,
			Env:         []string{"OAP_TEST_HARNESS_HELPER=acp-agent"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := adapter.SendInput(context.Background(), sess, "steer two"); err != nil {
			t.Fatal(err)
		}
		_ = sess.CloseInput()

		var summaries []string
		for ev := range sess.Events() {
			if ev.Type == "acp.update" {
				summaries = append(summaries, ev.Summary)
			}
		}
		code, err := sess.Wait()
		if err != nil || code != 0 || len(summaries) != 2 || summaries[0] != "turn-1:step one" || summaries[1] != "turn-2:steer two" {
			t.Fatalf("acp steer failed: code=%d err=%v updates=%v", code, err, summaries)
		}
	})

	t.Run("Stop sends session/cancel notification", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "cancelled.flag")
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "acp-cancel",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Prompt:   "stay busy",
			Env: []string{
				"OAP_TEST_HARNESS_HELPER=acp-agent",
				"OAP_ACP_MODE=wait-cancel",
				"CANCEL_MARKER=" + marker,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		for ev := range sess.Events() {
			if ev.Summary == "working..." {
				stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = adapter.Stop(stopCtx, sess)
				cancel()
			}
		}
		stopCode, stopErr := sess.Wait()
		if stopErr != nil || stopCode != 0 {
			t.Fatalf("expected clean Stop exit code 0 err nil, got code=%d err=%v", stopCode, stopErr)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("expected session/cancel marker to be written: %v", err)
		}
	})

	t.Run("fails closed on invalid json, init error, missing sessionId, and stderr flood", func(t *testing.T) {
		for _, mode := range []string{"bad-json", "init-error", "missing-session", "flood-stderr-init-fail"} {
			t.Run(mode, func(t *testing.T) {
				baseG := runtime.NumGoroutine()
				_, err := adapter.Start(context.Background(), harness.StartConfig{
					RunID:    "acp-fail-" + mode,
					Runner:   runner,
					Instance: inst,
					Command:  []string{exe},
					Env: []string{
						"OAP_TEST_HARNESS_HELPER=acp-agent",
						"OAP_ACP_MODE=" + mode,
					},
				})
				if !errors.Is(err, security.ErrPluginFailed) {
					t.Fatalf("mode %s: expected ErrPluginFailed, got %v", mode, err)
				}
				waitBaselineGoroutines(t, baseG)
			})
		}
	})

	t.Run("completes handshake and streams cleanly when pre-handshake stderr floods 256+ lines", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		sess, err := adapter.Start(ctx, harness.StartConfig{
			RunID:    "acp-flood-ok",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Prompt:   "after flood",
			Env: []string{
				"OAP_TEST_HARNESS_HELPER=acp-agent",
				"OAP_ACP_MODE=flood-stderr-then-succeed",
			},
		})
		if err != nil {
			t.Fatalf("Start deadlocked or failed under stderr flood: %v", err)
		}
		var (
			firstType string
			stderrCnt int
			gotUpdate bool
		)
		for ev := range sess.Events() {
			if firstType == "" {
				firstType = ev.Type
			}
			if ev.Type == "output.stderr" {
				stderrCnt++
			}
			if ev.Type == "acp.update" && ev.Summary == "turn-1:after flood" {
				gotUpdate = true
			}
		}
		code, werr := sess.Wait()
		// 300 pre-handshake flood lines + 1 turn stderr line ("acp-stderr-turn-1").
		if werr != nil || code != 0 || firstType != "session.started" || stderrCnt != 301 || !gotUpdate {
			t.Fatalf("unexpected flood result: code=%d err=%v first=%q stderr=%d update=%v", code, werr, firstType, stderrCnt, gotUpdate)
		}
	})

	t.Run("redacts secret update and aborts fail-closed on canary update", func(t *testing.T) {
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "acp-secret",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Prompt:   "trigger secret",
			Env: []string{
				"OAP_TEST_HARNESS_HELPER=acp-agent",
				"OAP_ACP_MODE=leak-secret",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		var sawRedacted bool
		for ev := range sess.Events() {
			if ev.Type == "security.redacted" {
				sawRedacted = true
			}
			if strings.Contains(ev.Summary, "ghp_") {
				t.Fatalf("secret leaked in ACP event summary: %+v", ev)
			}
		}
		_, _ = sess.Wait()
		if !sawRedacted {
			t.Fatal("expected security.redacted event for ACP update")
		}

		canary, err := security.GenerateCanary()
		if err != nil {
			t.Fatal(err)
		}
		canaryFile := filepath.Join(t.TempDir(), "canary.txt")
		if err := os.WriteFile(canaryFile, []byte(canary.Token()), 0o600); err != nil {
			t.Fatal(err)
		}
		csess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "acp-canary",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Prompt:   "trigger canary",
			Canary:   canary,
			Env: []string{
				"OAP_TEST_HARNESS_HELPER=acp-agent",
				"OAP_ACP_MODE=leak-canary",
				"CANARY_FILE=" + canaryFile,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		var sawBlocked bool
		for ev := range csess.Events() {
			if ev.Type == "security.blocked" {
				sawBlocked = true
			}
			if strings.Contains(ev.Summary, canary.Token()) {
				t.Fatal("canary leaked into ACP event")
			}
		}
		_, werr := csess.Wait()
		if !errors.Is(werr, security.ErrCanaryLeak) || !sawBlocked {
			t.Fatalf("expected ErrCanaryLeak and security.blocked, got werr=%v blocked=%v", werr, sawBlocked)
		}

		// JSON-escaped \u006fap_canary_... in sessionId must fail handshake without leaking.
		if _, serr := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "acp-esc-sess",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Canary:   canary,
			Env: []string{
				"OAP_TEST_HARNESS_HELPER=acp-agent",
				"OAP_ACP_MODE=leak-escaped-canary-session",
				"CANARY_FILE=" + canaryFile,
			},
		}); !errors.Is(serr, security.ErrCanaryLeak) {
			t.Fatalf("expected ErrCanaryLeak on escaped sessionId, got %v", serr)
		}

		// JSON-escaped \u006fap_canary_... inside update_type metadata must abort cleanly and never reach Events().
		esess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "acp-esc-upd",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Prompt:   "trigger escaped",
			Canary:   canary,
			Env: []string{
				"OAP_TEST_HARNESS_HELPER=acp-agent",
				"OAP_ACP_MODE=leak-escaped-canary-update",
				"CANARY_FILE=" + canaryFile,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		var sawEscBlocked bool
		for ev := range esess.Events() {
			if ev.Type == "security.blocked" {
				sawEscBlocked = true
			}
			for _, v := range ev.Metadata {
				if strings.Contains(v, canary.Token()) {
					t.Fatal("escaped canary leaked into ACP event metadata")
				}
			}
		}
		_, ewerr := esess.Wait()
		if !errors.Is(ewerr, security.ErrCanaryLeak) || !sawEscBlocked {
			t.Fatalf("expected ErrCanaryLeak and security.blocked for escaped metadata, got %v blocked=%v", ewerr, sawEscBlocked)
		}
	})

	t.Run("replies -32601 to agent-initiated JSON-RPC requests and completes turn", func(t *testing.T) {
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "acp-agent-req",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Prompt:   "ask permission",
			Env: []string{
				"OAP_TEST_HARNESS_HELPER=acp-agent",
				"OAP_ACP_MODE=agent-request",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		var sawHandled bool
		for ev := range sess.Events() {
			if ev.Type == "acp.update" && ev.Summary == "handled-32601" {
				sawHandled = true
			}
		}
		code, err := sess.Wait()
		if err != nil || code != 0 || !sawHandled {
			t.Fatalf("agent-request failed: code=%d err=%v handled=%v", code, err, sawHandled)
		}
	})

	t.Run("oversized frame without newline fails closed immediately without hanging", func(t *testing.T) {
		baseG := runtime.NumGoroutine()
		start := time.Now()
		_, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "acp-oversize",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Env: []string{
				"OAP_TEST_HARNESS_HELPER=acp-agent",
				"OAP_ACP_MODE=oversized-init",
			},
		})
		elapsed := time.Since(start)
		if !errors.Is(err, security.ErrPluginFailed) || elapsed > 5*time.Second {
			t.Fatalf("expected immediate ErrPluginFailed on oversized frame, got err=%v elapsed=%v", err, elapsed)
		}
		waitBaselineGoroutines(t, baseG)
	})

	t.Run("handshake canary leaks fail immediately with ErrCanaryLeak", func(t *testing.T) {
		canary, err := security.GenerateCanary()
		if err != nil {
			t.Fatal(err)
		}
		canaryFile := filepath.Join(t.TempDir(), "canary.txt")
		if err := os.WriteFile(canaryFile, []byte(canary.Token()), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{
			"handshake-stderr-canary",
			"handshake-escaped-notif-canary",
			"handshake-flood-stderr-and-stdout-canary",
			"oversized-init-canary-boundary",
		} {
			t.Run(mode, func(t *testing.T) {
				baseG := runtime.NumGoroutine()
				start := time.Now()
				_, herr := adapter.Start(context.Background(), harness.StartConfig{
					RunID:    "acp-" + mode,
					Runner:   runner,
					Instance: inst,
					Command:  []string{exe},
					Canary:   canary,
					Env: []string{
						"OAP_TEST_HARNESS_HELPER=acp-agent",
						"OAP_ACP_MODE=" + mode,
						"CANARY_FILE=" + canaryFile,
					},
				})
				elapsed := time.Since(start)
				if !errors.Is(herr, security.ErrCanaryLeak) || elapsed > 4*time.Second {
					t.Fatalf("mode %s: expected fast ErrCanaryLeak (<4s), got err=%v elapsed=%v", mode, herr, elapsed)
				}
				waitBaselineGoroutines(t, baseG)
			})
		}
	})

	t.Run("context cancel sends session/cancel cleanly before teardown", func(t *testing.T) {
		baseG := runtime.NumGoroutine()
		marker := filepath.Join(t.TempDir(), "ctx-cancelled.flag")
		ctx, cancelCtx := context.WithCancel(context.Background())
		defer cancelCtx()
		sess, err := adapter.Start(ctx, harness.StartConfig{
			RunID:    "acp-ctx-cancel",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Prompt:   "work until ctx cancel",
			Env: []string{
				"OAP_TEST_HARNESS_HELPER=acp-agent",
				"OAP_ACP_MODE=wait-cancel",
				"CANCEL_MARKER=" + marker,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		for ev := range sess.Events() {
			if ev.Summary == "working..." {
				cancelCtx()
			}
		}
		code, err := sess.Wait()
		if err != nil || code != 0 {
			t.Fatalf("expected clean exit on ctx cancel session/cancel, got code=%d err=%v", code, err)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("expected session/cancel marker on ctx cancel: %v", err)
		}
		waitBaselineGoroutines(t, baseG)
	})
}

func TestRalphLoopExampleOverDirectRunnerProxy(t *testing.T) {
	realKey := synthToken("sk-proj-", 28)

	var (
		mu   sync.Mutex
		turn int
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+realKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		bodyBytes, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()

		mu.Lock()
		turn++
		cur := turn
		mu.Unlock()

		var content string
		if cur == 1 {
			content = `{"done": false, "summary": "initial buggy attempt", "edits": [{"path": "calc.py", "content": "def add(a, b):\n    return a - b\n"}]}`
		} else {
			if !strings.Contains(string(bodyBytes), "verify exit=") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			content = `{"done": true, "summary": "fixed add", "edits": [{"path": "calc.py", "content": "def add(a, b):\n    return a + b\n"}]}`
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"content": content}},
			},
		})
	}))
	defer upstream.Close()

	ralphSrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "ralph-loop", "ralph.py"))
	if err != nil {
		t.Fatal(err)
	}

	repo := t.TempDir()
	ctx := context.Background()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test git repo setup (2026-12-09)
		cmd.Dir = repo
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v: %v\n%s", args, gerr, string(out))
		}
	}
	runGit("init", "-q")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(repo, "ralph.py"), ralphSrc, 0o600); err != nil { //nolint:gosec // test copies ralph.py into temp repo (2026-12-09)
		t.Fatal(err)
	}
	runGit("add", "-A")
	runGit("commit", "-q", "-m", "init")

	prov, err := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: realKey})
	if err != nil {
		t.Fatal(err)
	}
	reg := proxy.NewRegistry()
	_ = reg.Register(prov)

	sockDir, err := os.MkdirTemp("/tmp", "oap-ralph-")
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
	t.Cleanup(func() {
		_ = srv.Shutdown(context.Background())
		_ = wait()
	})

	runner := &sandbox.DirectRunner{}
	env, err := runner.Prepare(ctx, sandbox.SandboxSpec{
		RunID:           "ralph-run",
		RepoDir:         repo,
		ProxySocketPath: sockPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	inst, err := runner.Start(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runner.Destroy(context.Background(), inst) }()

	execAdapter := &harness.ExecAdapter{}
	sess, err := execAdapter.Start(ctx, harness.StartConfig{
		RunID:    "ralph-run",
		Runner:   runner,
		Instance: inst,
		Prompt:   "implement calc.add(a, b)",
		Command: []string{
			"python3", "ralph.py",
			"--max-iters", "3",
			"--verify", "python3 -c 'import calc; assert calc.add(2, 3) == 5'",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var (
		sawComplete bool
		eventLogs   []string
	)
	for ev := range sess.Events() {
		eventLogs = append(eventLogs, ev.Type+":"+ev.Summary)
		if strings.Contains(ev.Summary, "task complete") {
			sawComplete = true
		}
	}
	code, err := sess.Wait()
	if err != nil || code != 0 || !sawComplete {
		t.Fatalf("ralph.py failed: code=%d err=%v complete=%v logs=%v", code, err, sawComplete, eventLogs)
	}

	patch, err := runner.ExtractDiff(ctx, inst)
	if err != nil {
		t.Fatalf("ExtractDiff failed: %v", err)
	}
	if !strings.Contains(string(patch), "calc.py") || !strings.Contains(string(patch), "+    return a + b") {
		t.Fatalf("expected calc.py diff, got:\n%s", string(patch))
	}
}

func TestSendInputCancelOnFullPipe(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	payload := strings.Repeat("a", 256*1024)

	t.Run("exec adapter cancels full stdin write and stops without deadlock", func(t *testing.T) {
		baseG := runtime.NumGoroutine()
		runner, inst := setupDirectSandbox(t)
		adapter := &harness.ExecAdapter{}
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:       "exec-full-pipe",
			Runner:      runner,
			Instance:    inst,
			Command:     []string{exe},
			Interactive: true,
			Env:         []string{"OAP_TEST_HARNESS_HELPER=exec-sleep"},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Ensure process has started and opened stdin before saturating pipe.
		for ev := range sess.Events() {
			if ev.Summary == "sleeping" {
				break
			}
		}

		sendCtx, sendCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		start := time.Now()
		err1 := adapter.SendInput(sendCtx, sess, payload)
		sendCancel()
		if !errors.Is(err1, context.DeadlineExceeded) || time.Since(start) > time.Second {
			t.Fatalf("expected fast DeadlineExceeded on first SendInput, got err=%v elapsed=%v", err1, time.Since(start))
		}

		sendCtx2, sendCancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
		err2 := adapter.SendInput(sendCtx2, sess, "follow-up")
		sendCancel2()
		if !errors.Is(err2, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded on queued second SendInput, got %v", err2)
		}

		stopCtx, stopCancel := context.WithTimeout(context.Background(), 2*time.Second)
		stopErr := adapter.Stop(stopCtx, sess)
		stopCancel()
		if stopErr != nil {
			t.Fatalf("Stop deadlocked or failed: %v", stopErr)
		}
		for range sess.Events() {
		}
		_, _ = sess.Wait()
		waitBaselineGoroutines(t, baseG)
	})

	t.Run("acp adapter cancels full stdin write and stops cleanly", func(t *testing.T) {
		baseG := runtime.NumGoroutine()
		runner, inst := setupDirectSandbox(t)
		adapter := &harness.ACPAdapter{}
		sess, err := adapter.Start(context.Background(), harness.StartConfig{
			RunID:       "acp-full-pipe",
			Runner:      runner,
			Instance:    inst,
			Command:     []string{exe},
			Interactive: true,
			Env: []string{
				"OAP_TEST_HARNESS_HELPER=acp-agent",
				"OAP_ACP_MODE=ignore-stdin",
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		sendCtx, sendCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		start := time.Now()
		err1 := adapter.SendInput(sendCtx, sess, payload)
		sendCancel()
		if !errors.Is(err1, context.DeadlineExceeded) || time.Since(start) > time.Second {
			t.Fatalf("expected fast DeadlineExceeded on ACP SendInput, got err=%v elapsed=%v", err1, time.Since(start))
		}

		stopCtx, stopCancel := context.WithTimeout(context.Background(), 4*time.Second)
		stopErr := adapter.Stop(stopCtx, sess)
		stopCancel()
		if stopErr != nil {
			t.Fatalf("ACP Stop deadlocked or failed: %v", stopErr)
		}
		for range sess.Events() {
		}
		_, _ = sess.Wait()
		waitBaselineGoroutines(t, baseG)
	})

	t.Run("acp adapter cancels initial prompt write on full pipe without deadlock", func(t *testing.T) {
		baseG := runtime.NumGoroutine()
		runner, inst := setupDirectSandbox(t)
		adapter := &harness.ACPAdapter{}
		startCtx, startCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer startCancel()
		start := time.Now()
		_, err := adapter.Start(startCtx, harness.StartConfig{
			RunID:    "acp-full-initial-prompt",
			Runner:   runner,
			Instance: inst,
			Command:  []string{exe},
			Prompt:   payload,
			Env: []string{
				"OAP_TEST_HARNESS_HELPER=acp-agent",
				"OAP_ACP_MODE=ignore-stdin",
			},
		})
		if err == nil || time.Since(start) > time.Second {
			t.Fatalf("expected fast cancellation on blocked initial ACP prompt write, got err=%v elapsed=%v", err, time.Since(start))
		}
		waitBaselineGoroutines(t, baseG)
	})
}

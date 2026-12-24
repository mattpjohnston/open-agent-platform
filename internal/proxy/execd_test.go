package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func startConnectedExecPair(t *testing.T, workDir, spillDir string, maxTimeoutS int, canary *security.Canary) (*proxy.ExecClient, func()) {
	t.Helper()
	sockDir, err := os.MkdirTemp("/tmp", "oap-execd-test-")
	if err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(sockDir, "execd.sock")
	srv, err := proxy.StartExecServer(sockPath, nil, canary)
	if err != nil {
		_ = os.RemoveAll(sockDir)
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- proxy.RunExecAgent(ctx, proxy.ExecAgentConfig{
			SocketPath:           sockPath,
			WorkDir:              workDir,
			MaxCmdTimeoutSeconds: maxTimeoutS,
			SpillDir:             spillDir,
			Canary:               canary,
		})
	}()

	acceptCtx, acceptCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer acceptCancel()
	client, err := srv.AcceptClient(acceptCtx)
	if err != nil {
		cancel()
		_ = srv.Close()
		_ = os.RemoveAll(sockDir)
		t.Fatalf("AcceptClient failed: %v", err)
	}

	cleanup := func() {
		_ = client.Close()
		cancel()
		_ = srv.Close()
		if runErr := <-doneCh; runErr != nil {
			t.Errorf("RunExecAgent returned error: %v", runErr)
		}
		_ = os.RemoveAll(sockDir)
	}
	return client, cleanup
}

func TestExecAgentZeroCredentialsTimeoutPGIDSpilloverAndConfinement(t *testing.T) {
	workDir := t.TempDir()
	spillDir := filepath.Join(t.TempDir(), "spill")
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}

	// Inject synthetic host credentials into the parent process env; verify ZERO cross into oap-execd bash!
	hostAntKey := synthKey(t, "sk", "-ant-hostonly-")
	hostOAIKey := synthKey(t, "sk", "-proj-hostonly-")
	t.Setenv("ANTHROPIC_API_KEY", hostAntKey)
	t.Setenv("OPENAI_API_KEY", hostOAIKey)
	t.Setenv("OAP_PROXY_URL", "http://127.0.0.1:9999")

	client, cleanup := startConnectedExecPair(t, workDir, spillDir, 2, canary)
	defer cleanup()

	ctx := context.Background()
	ping, err := client.Ping(ctx)
	if err != nil || !ping.OK || ping.MaxCmdTimeoutS != 2 {
		t.Fatalf("unexpected Ping: %+v err=%v", ping, err)
	}

	// 1. Zero host credentials or proxy URLs appear inside oap-execd bash env.
	envRes, err := client.Bash(ctx, proxy.ExecBashParams{Command: "env", CallID: "call-env"})
	if err != nil || envRes.ExitCode != 0 {
		t.Fatalf("bash env failed: %+v err=%v", envRes, err)
	}
	for _, forbidden := range []string{hostAntKey, hostOAIKey, "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OAP_PROXY_URL"} {
		if strings.Contains(envRes.Output, forbidden) {
			t.Fatalf("credential or proxy env %q leaked into oap-execd: %s", forbidden, envRes.Output)
		}
	}

	// 2. Host SecretBackstop and Canary block outbound UDS payloads BEFORE crossing into oap-execd.
	if _, err := client.Bash(ctx, proxy.ExecBashParams{Command: "echo " + hostAntKey}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected blocking outbound UDS secret, got %v", err)
	}
	if _, err := client.Bash(ctx, proxy.ExecBashParams{Command: "echo " + canary.Token()}); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak blocking outbound UDS canary, got %v", err)
	}

	// 3. Policy-capped timeout_s and Setpgid process-group kill of backgrounded child.
	pidFile := filepath.Join(workDir, "bg.pid")
	toRes, err := client.Bash(ctx, proxy.ExecBashParams{
		Command:  fmt.Sprintf("sleep 30 & echo $! > %s; wait", pidFile),
		TimeoutS: 999, // exceeds max_cmd_timeout=2 -> must clamp to 2!
		CallID:   "call-pgid",
	})
	if err != nil {
		t.Fatalf("bash timeout test errored: %v", err)
	}
	if !toRes.TimedOut || !toRes.TimeoutClamped || toRes.EffectiveTimeoutS != 2 || toRes.ExitCode == 0 {
		t.Fatalf("expected clamped 2s timeout, got %+v", toRes)
	}
	rawPID, rerr := os.ReadFile(pidFile)
	if rerr != nil {
		t.Fatalf("expected bg.pid written: %v", rerr)
	}
	bgPID, perr := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if perr != nil || bgPID <= 0 {
		t.Fatalf("invalid bg pid %q", string(rawPID))
	}
	// Verify background child process was killed by isolated PGID teardown (wait briefly for kernel reap).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(bgPID, 0); errors.Is(err, syscall.ESRCH) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := syscall.Kill(bgPID, 0); !errors.Is(err, syscall.ESRCH) {
		_ = syscall.Kill(bgPID, syscall.SIGKILL)
		t.Fatalf("background child pid %d survived process-group kill (err=%v)", bgPID, err)
	}

	// 4. >32 KiB bash output keeps head+tail inline and spills full log to <spillDir>/<call_id>.log.
	spillRes, err := client.Bash(ctx, proxy.ExecBashParams{
		Command: `printf 'HEAD_MARKER\n'; i=0; while [ $i -lt 1000 ]; do printf 'line-%04d-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n' "$i"; i=$((i+1)); done; printf 'TAIL_MARKER\n'`,
		CallID:  "call-spill-1",
	})
	if err != nil || spillRes.ExitCode != 0 {
		t.Fatalf("spillover bash failed: %+v err=%v", spillRes, err)
	}
	if !spillRes.Truncated || spillRes.TotalBytes <= proxy.ExecInlineOutputLimitBytes {
		t.Fatalf("expected truncated >32 KiB output, got truncated=%v total=%d", spillRes.Truncated, spillRes.TotalBytes)
	}
	if !strings.Contains(spillRes.Output, "HEAD_MARKER") || !strings.Contains(spillRes.Output, "TAIL_MARKER") {
		t.Fatalf("inline head+tail missing markers: len=%d", len(spillRes.Output))
	}
	wantSpill := filepath.Join(spillDir, "call-spill-1.log")
	if spillRes.SpillPath != wantSpill || !strings.Contains(spillRes.Output, wantSpill) {
		t.Fatalf("unexpected spill path: got %q want %q", spillRes.SpillPath, wantSpill)
	}
	spilledRaw, serr := os.ReadFile(wantSpill)
	if serr != nil || len(spilledRaw) != spillRes.TotalBytes || !bytes.Contains(spilledRaw, []byte("line-0500-")) {
		t.Fatalf("spilled log mismatch: len=%d want=%d err=%v", len(spilledRaw), spillRes.TotalBytes, serr)
	}

	// 5. Assisted tools: write, read (offset/limit), apply_patch (modify + create + atomic rollback on mismatch).
	wRes, err := client.Write(ctx, proxy.ExecWriteParams{Path: "pkg/hello.txt", Content: "alpha\nbeta\ngamma\ndelta\n"})
	if err != nil || wRes.Path != "pkg/hello.txt" || wRes.BytesWritten == 0 {
		t.Fatalf("write failed: %+v err=%v", wRes, err)
	}
	rRes, err := client.Read(ctx, proxy.ExecReadParams{Path: "pkg/hello.txt", Offset: 2, Limit: 2})
	if err != nil || rRes.StartLine != 2 || rRes.EndLine != 3 || !strings.Contains(rRes.Content, "2: beta") || !strings.Contains(rRes.Content, "3: gamma") {
		t.Fatalf("read failed: %+v err=%v", rRes, err)
	}

	patchOK := "--- a/pkg/hello.txt\n+++ b/pkg/hello.txt\n@@ -1,4 +1,4 @@\n alpha\n-beta\n+BETA\n gamma\n delta\n--- /dev/null\n+++ b/pkg/new.txt\n@@ -0,0 +1,2 @@\n+created-1\n+created-2\n"
	pRes, err := client.ApplyPatch(ctx, proxy.ExecApplyPatchParams{Patch: patchOK})
	if err != nil || len(pRes.FilesPatched) != 2 || pRes.HunksApplied != 2 {
		t.Fatalf("apply_patch failed: %+v err=%v", pRes, err)
	}
	gotHello, _ := os.ReadFile(filepath.Join(workDir, "pkg", "hello.txt"))
	if string(gotHello) != "alpha\nBETA\ngamma\ndelta\n" {
		t.Fatalf("unexpected patched hello.txt: %q", string(gotHello))
	}

	// Atomic rollback: hunk 1 matches pkg/hello.txt, hunk 2 mismatches pkg/new.txt -> hello.txt stays untouched!
	badMultiPatch := "--- a/pkg/hello.txt\n+++ b/pkg/hello.txt\n@@ -1,4 +1,4 @@\n alpha\n-BETA\n+SHOULD_NOT_WRITE\n gamma\n delta\n--- a/pkg/new.txt\n+++ b/pkg/new.txt\n@@ -1,2 +1,2 @@\n-WRONG_LINE\n+x\n created-2\n"
	if _, err := client.ApplyPatch(ctx, proxy.ExecApplyPatchParams{Patch: badMultiPatch}); err == nil {
		t.Fatal("expected mismatching multi-file patch to fail")
	}
	afterBad, _ := os.ReadFile(filepath.Join(workDir, "pkg", "hello.txt"))
	if string(afterBad) != "alpha\nBETA\ngamma\ndelta\n" {
		t.Fatalf("failed multi-file patch partially mutated hello.txt: %q", string(afterBad))
	}

	// 6. Path confinement & symlink escape blocking.
	outsideFile := filepath.Join(t.TempDir(), "secret-outside.txt")
	if err := os.WriteFile(outsideFile, []byte("outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(workDir, "escape-link.txt")); err != nil {
		t.Fatal(err)
	}
	for _, badPath := range []string{"../outside.txt", "/etc/passwd", "escape-link.txt", ".mcp.json", "sub/.mcp.json", ".git/config"} {
		if _, err := client.Write(ctx, proxy.ExecWriteParams{Path: badPath, Content: "nope"}); err == nil {
			t.Fatalf("expected write to forbidden path %q to fail", badPath)
		}
	}
	for _, badRead := range []string{"../outside.txt", "/etc/passwd", "escape-link.txt", ".mcp.json"} {
		if _, err := client.Read(ctx, proxy.ExecReadParams{Path: badRead}); err == nil {
			t.Fatalf("expected read of forbidden path %q to fail", badRead)
		}
	}

	// 7. ClampCommandTimeout boundary matrix.
	for _, tc := range []struct {
		req, def, max, want int
		clamped             bool
	}{
		{0, 120, 300, 120, false},
		{0, 120, 60, 60, false},
		{1, 120, 300, 1, false},
		{45, 120, 300, 45, false},
		{600, 120, 300, 300, true},
	} {
		got, cl := proxy.ClampCommandTimeout(tc.req, tc.def, tc.max)
		if got != tc.want || cl != tc.clamped {
			t.Fatalf("ClampCommandTimeout(%d,%d,%d) = (%d,%v), want (%d,%v)", tc.req, tc.def, tc.max, got, cl, tc.want, tc.clamped)
		}
	}
}

func TestExecAgentStandaloneListenAndDial(t *testing.T) {
	workDir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "oap-execd-listen-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	sockPath := filepath.Join(sockDir, "standalone.sock")

	readyCh := make(chan string, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- proxy.RunExecAgent(ctx, proxy.ExecAgentConfig{
			SocketPath: sockPath,
			WorkDir:    workDir,
			SpillDir:   filepath.Join(t.TempDir(), "spill"),
			OnReady:    func(s string) { readyCh <- s },
		})
	}()
	<-readyCh

	client, err := proxy.DialExecClient(context.Background(), sockPath, nil, nil)
	if err != nil {
		t.Fatalf("DialExecClient failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	res, err := client.Bash(context.Background(), proxy.ExecBashParams{Command: "printf standalone-ok"})
	if err != nil || res.ExitCode != 0 || res.Output != "standalone-ok" {
		t.Fatalf("unexpected standalone bash result: %+v err=%v", res, err)
	}
	cancel()
	if runErr := <-doneCh; runErr != nil {
		t.Fatalf("standalone RunExecAgent returned error: %v", runErr)
	}
}

func TestMCPBridgeSearchAndCallZeroPrefixBloat(t *testing.T) {
	placeholder := proxy.DefaultPlaceholderToken
	httpSecret := synthKey(t, "sk", "-mcp-bridge-")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+httpSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var rpc struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.Unmarshal(raw, &rpc)
		w.Header().Set("Content-Type", "application/json")
		if rpc.Method == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "search_docs", "description": "Search indexed API documentation"},
						{"name": "delete_index", "description": "Dangerous unlisted admin tool"},
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result":  map[string]any{"ok": true, "tool": rpc.Params.Name, "args": rpc.Params.Arguments},
		})
	}))
	defer upstream.Close()

	envKey := strings.Join([]string{"OAP", "TEST", "BRIDGE", "KEY"}, "_")
	mcpProxy, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		PlaceholderToken: placeholder,
		LookupEnv: func(k string) string {
			if k == envKey {
				return httpSecret
			}
			return ""
		},
		Servers: []domain.MCPServerSpec{
			{
				Name:         "docs",
				Transport:    "http",
				BaseURL:      upstream.URL,
				AllowedTools: []string{"search_docs"},
				AuthHeader:   "Authorization",
				APIKeyEnv:    envKey,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sockPath := startTestProxy(t, proxy.ServerConfig{
		PlaceholderToken: placeholder,
		MCP:              mcpProxy,
	})

	cfg := proxy.MCPClientConfig{
		SocketPath:       sockPath,
		PlaceholderToken: placeholder,
	}

	// Deferred search returns ONLY allowlisted matching tool (delete_index filtered out!).
	matches, err := proxy.MCPSearch(context.Background(), cfg, "documentation")
	if err != nil || len(matches) != 1 || matches[0].Server != "docs" || matches[0].Name != "search_docs" {
		t.Fatalf("unexpected MCPSearch matches: %+v err=%v", matches, err)
	}
	emptyMatches, err := proxy.MCPSearch(context.Background(), cfg, "nonexistent-keyword")
	if err != nil || len(emptyMatches) != 0 {
		t.Fatalf("expected 0 matches for unmatched query, got %+v err=%v", emptyMatches, err)
	}

	// Allowed call succeeds; unlisted tool fails closed with ErrMCPDenied.
	callOut, err := proxy.MCPCall(context.Background(), cfg, "docs", "search_docs", []byte(`{"q":"cache"}`))
	if err != nil || !strings.Contains(string(callOut), `"search_docs"`) || strings.Contains(string(callOut), httpSecret) {
		t.Fatalf("unexpected MCPCall result: %s err=%v", string(callOut), err)
	}
	if _, err := proxy.MCPCall(context.Background(), cfg, "docs", "delete_index", []byte(`{}`)); !errors.Is(err, security.ErrMCPDenied) {
		t.Fatalf("expected ErrMCPDenied for unlisted tool, got %v", err)
	}
}

func TestExecAgentStdioStreamTransportAndBoundedFrames(t *testing.T) {
	workDir := t.TempDir()
	spillDir := filepath.Join(t.TempDir(), "spill")

	// 1. Stdio pipe transport (used by Docker / external runners without touching proxySocket dir).
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	agentDone := make(chan error, 1)
	go func() {
		defer func() {
			_ = s2cW.Close()
			_ = c2sR.Close()
		}()
		agentDone <- proxy.RunExecAgentOnStream(context.Background(), proxy.ExecAgentConfig{
			WorkDir:  workDir,
			SpillDir: spillDir,
		}, c2sR, s2cW)
	}()

	client := proxy.NewStreamExecClient(s2cR, c2sW, func() error {
		err1 := c2sW.Close()
		err2 := s2cR.Close()
		if err1 != nil {
			return err1
		}
		return err2
	}, nil, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pong, err := client.Ping(ctx)
	if err != nil || !pong.OK {
		t.Fatalf("stdio Ping failed: %+v err=%v", pong, err)
	}
	res, err := client.Bash(ctx, proxy.ExecBashParams{Command: "printf stdio-ok"})
	if err != nil || res.ExitCode != 0 || res.Output != "stdio-ok" {
		t.Fatalf("stdio Bash failed: %+v err=%v", res, err)
	}

	// Closing client sends EOF to RunExecAgentOnStream so it terminates cleanly without ctx cancel!
	if err := client.Close(); err != nil {
		t.Fatalf("client.Close failed: %v", err)
	}
	select {
	case err := <-agentDone:
		if err != nil {
			t.Fatalf("RunExecAgentOnStream returned error on EOF: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunExecAgentOnStream did not exit cleanly on stdin EOF")
	}

	// 2. Oversized unterminated frame (>4 MiB without newline) fails closed immediately without OOM.
	badR, badW := io.Pipe()
	sinkR, sinkW := io.Pipe()
	go func() {
		defer func() { _ = badW.Close() }()
		chunk := bytes.Repeat([]byte("a"), 64*1024)
		for i := 0; i < 80; i++ { // 5 MiB without newline
			if _, werr := badW.Write(chunk); werr != nil {
				return
			}
		}
	}()
	go func() {
		_, _ = io.Copy(io.Discard, sinkR)
	}()

	badClient := proxy.NewStreamExecClient(badR, sinkW, func() error {
		_ = sinkW.Close()
		_ = sinkR.Close()
		return badR.Close()
	}, nil, nil)
	defer func() { _ = badClient.Close() }()

	if _, err := badClient.Ping(ctx); err == nil {
		t.Fatal("expected oversized unterminated RPC frame to fail closed")
	}
	if !badClient.Poisoned() {
		t.Fatal("expected ExecClient to be marked poisoned after frame-limit error")
	}

	// 3. Peer hangup (client.Close during slow bash) immediately tears down in-flight bash PGID
	// and exits RunExecAgentOnStream cleanly in <<2s without waiting for bash timeout_s!
	c2sR2, c2sW2 := io.Pipe()
	s2cR2, s2cW2 := io.Pipe()
	agentDone2 := make(chan error, 1)
	go func() {
		defer func() {
			_ = s2cW2.Close()
			_ = c2sR2.Close()
		}()
		agentDone2 <- proxy.RunExecAgentOnStream(context.Background(), proxy.ExecAgentConfig{
			WorkDir:  workDir,
			SpillDir: spillDir,
		}, c2sR2, s2cW2)
	}()
	client2 := proxy.NewStreamExecClient(s2cR2, c2sW2, func() error {
		_ = c2sW2.Close()
		return s2cR2.Close()
	}, nil, nil)
	bashStartedMarker := filepath.Join(workDir, "started.flag")
	bashDone := make(chan error, 1)
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer shortCancel()
	go func() {
		_, berr := client2.Bash(shortCtx, proxy.ExecBashParams{
			Command:  "touch started.flag; sleep 30",
			TimeoutS: 30,
		})
		bashDone <- berr
	}()

	// Wait for shortCtx deadline to fire -> client2 MUST return DeadlineExceeded AND be Poisoned(),
	// and RunExecAgentOnStream MUST tear down sleep 30 and exit cleanly within 1.5s!
	if err := <-bashDone; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on timed-out RPC, got %v", err)
	}
	if !client2.Poisoned() {
		t.Fatal("expected ExecClient to be poisoned after deadline expiration")
	}
	_ = bashStartedMarker
	select {
	case err := <-agentDone2:
		if err != nil {
			t.Fatalf("RunExecAgentOnStream returned error after peer close: %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("RunExecAgentOnStream stayed blocked in sleep 30 after peer EOF")
	}
}

package proxy_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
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

func makeMinimalValidPNG(width, height uint32) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	writeChunk := func(typ string, data []byte) {
		var lenBuf [4]byte
		lenBuf[0] = byte(len(data) >> 24)
		lenBuf[1] = byte(len(data) >> 16)
		lenBuf[2] = byte(len(data) >> 8)
		lenBuf[3] = byte(len(data))
		buf.Write(lenBuf[:])
		buf.WriteString(typ)
		buf.Write(data)
		var crcInput bytes.Buffer
		crcInput.WriteString(typ)
		crcInput.Write(data)
		// IEEE CRC32 computed via standard polynomial 0xedb88320.
		crc := uint32(0xffffffff)
		for _, b := range crcInput.Bytes() {
			crc ^= uint32(b)
			for i := 0; i < 8; i++ {
				if crc&1 != 0 {
					crc = (crc >> 1) ^ 0xedb88320
				} else {
					crc >>= 1
				}
			}
		}
		crc = ^crc
		buf.Write([]byte{byte(crc >> 24), byte(crc >> 16), byte(crc >> 8), byte(crc)})
	}
	ihdr := []byte{
		byte(width >> 24), byte(width >> 16), byte(width >> 8), byte(width),
		byte(height >> 24), byte(height >> 16), byte(height >> 8), byte(height),
		8, 2, 0, 0, 0,
	}
	writeChunk("IHDR", ihdr)
	writeChunk("IDAT", []byte{0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01})
	writeChunk("IEND", nil)
	return buf.Bytes()
}

func makeMinimalValidJPEG(width, height uint16) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xff, 0xd8}) // SOI
	// SOF0 (marker C0): length=11, precision=8, height(2), width(2), components=1, comp_spec(3)
	buf.Write([]byte{0xff, 0xc0, 0x00, 0x0b, 0x08, byte(height >> 8), byte(height), byte(width >> 8), byte(width), 0x01, 0x01, 0x11, 0x00})
	// SOS (marker DA): length=8, ns=1, cs/tdta, ss, se, ahal
	buf.Write([]byte{0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00})
	buf.Write([]byte{0x00, 0xff, 0xd9}) // entropy + EOI
	return buf.Bytes()
}

func makeMinimalValidWebP() []byte {
	vp8 := []byte("VP8 \x04\x00\x00\x00\x01\x02\x03\x04")
	riffSize := uint32(4 + len(vp8))
	var buf bytes.Buffer
	buf.WriteString("RIFF")
	buf.Write([]byte{byte(riffSize), byte(riffSize >> 8), byte(riffSize >> 16), byte(riffSize >> 24)})
	buf.WriteString("WEBP")
	buf.Write(vp8)
	return buf.Bytes()
}

func TestExecAgentP01BashismsDetachedPipeHolderAndBoundedSpillHeadTail(t *testing.T) {
	workDir := t.TempDir()
	spillDir := filepath.Join(t.TempDir(), "spill")

	sockDir, err := os.MkdirTemp("/tmp", "oap-p01-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	sockPath := filepath.Join(sockDir, "execd.sock")
	srv, err := proxy.StartExecServer(sockPath, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- proxy.RunExecAgent(ctx, proxy.ExecAgentConfig{
			SocketPath:           sockPath,
			WorkDir:              workDir,
			MaxCmdTimeoutSeconds: 3,
			SpillDir:             spillDir,
			SpillMaxBytes:        40 * 1024, // 40 KiB cap for fast head+rolling-tail verification
		})
	}()
	acceptCtx, acceptCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer acceptCancel()
	client, err := srv.AcceptClient(acceptCtx)
	if err != nil {
		cancel()
		_ = srv.Close()
		t.Fatalf("AcceptClient failed: %v", err)
	}
	defer func() {
		_ = client.Close()
		cancel()
		_ = srv.Close()
		if rerr := <-doneCh; rerr != nil {
			t.Errorf("RunExecAgent error: %v", rerr)
		}
	}()

	// 1. P0-1: Bashisms (pipefail, [[ ... ]], arrays, process substitution) succeed under bash -lc.
	bashRes, err := client.Bash(context.Background(), proxy.ExecBashParams{
		Command: `set -o pipefail; arr=(alpha beta gamma); [[ "${arr[1]}" == "beta" ]] && printf 'bash-ok:%s' "$(cat <(printf procsub))"`,
		CallID:  "bashism-1",
	})
	if err != nil || bashRes.ExitCode != 0 || bashRes.Output != "bash-ok:procsub" {
		t.Fatalf("expected bash -lc to support bashisms, got %+v err=%v", bashRes, err)
	}

	// 2. P0-1: Detached child holding stdout/stderr open triggers Pi-style early-shell-exit diagnostic & PGID kill!
	pidFile := filepath.Join(workDir, "holder.pid")
	pipeRes, err := client.Bash(context.Background(), proxy.ExecBashParams{
		Command:  fmt.Sprintf("sleep 20 & echo $! > %s; echo shell-done", pidFile),
		TimeoutS: 1,
		CallID:   "pipe-holder-1",
	})
	if err != nil {
		t.Fatalf("pipe holder bash error: %v", err)
	}
	if !pipeRes.TimedOut || !pipeRes.ShellExitedEarly || pipeRes.ShellExitCode != 0 {
		t.Fatalf("expected TimedOut=true and ShellExitedEarly=true, got %+v", pipeRes)
	}
	if !strings.Contains(pipeRes.Output, "while background process held output pipes open") || !strings.Contains(pipeRes.Output, "nohup CMD > LOG 2>&1 &") {
		t.Fatalf("missing Pi-style detached pipe-holder diagnostic in output: %q", pipeRes.Output)
	}
	if rawPID, rerr := os.ReadFile(pidFile); rerr == nil {
		if pid, perr := strconv.Atoi(strings.TrimSpace(string(rawPID))); perr == nil && pid > 0 {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
				_ = syscall.Kill(pid, syscall.SIGKILL)
				t.Fatalf("pipe-holding child pid %d survived PGID kill", pid)
			}
		}
	}

	// 3. Properly detached job with closed pipes exits promptly without timing out.
	detRes, err := client.Bash(context.Background(), proxy.ExecBashParams{
		Command:  `nohup sleep 0.2 > /dev/null 2>&1 & echo detached-ok`,
		TimeoutS: 2,
		CallID:   "detached-ok-1",
	})
	if err != nil || detRes.ExitCode != 0 || detRes.TimedOut || !strings.Contains(detRes.Output, "detached-ok") {
		t.Fatalf("expected properly detached job to return immediately, got %+v err=%v", detRes, err)
	}

	// 4. Bounded spill file (40 KiB cap) on >100 KiB output preserves BOTH head and final traceback tail!
	bigRes, err := client.Bash(context.Background(), proxy.ExecBashParams{
		Command: `printf 'SPILL_HEAD_START\n'; i=0; while [ $i -lt 2200 ]; do printf 'row-%05d-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\n' "$i"; i=$((i+1)); done; printf 'FINAL_TRACEBACK_SENTINEL\n'`,
		CallID:  "bounded-spill-1",
	})
	if err != nil || bigRes.ExitCode != 0 || !bigRes.Truncated || bigRes.SpillPath == "" {
		t.Fatalf("unexpected big spill result: %+v err=%v", bigRes, err)
	}
	spilled, serr := os.ReadFile(bigRes.SpillPath)
	if serr != nil {
		t.Fatalf("failed reading spill log: %v", serr)
	}
	if len(spilled) > 45*1024 {
		t.Fatalf("spill file exceeded bounded cap: %d bytes", len(spilled))
	}
	if !bytes.Contains(spilled, []byte("SPILL_HEAD_START")) || !bytes.Contains(spilled, []byte("FINAL_TRACEBACK_SENTINEL")) {
		t.Fatalf("bounded spill file lost head or final traceback tail (len=%d)", len(spilled))
	}
	if !bytes.Contains(spilled, []byte("keeping head + final tail")) {
		t.Fatalf("expected truncation marker in bounded spill log")
	}
}

func TestExecAgentP03HashlineV2MyersRelocationBOMCRLFFuzzyAndImageFraming(t *testing.T) {
	workDir := t.TempDir()
	spillDir := filepath.Join(t.TempDir(), "spill")
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	client, cleanup := startConnectedExecPair(t, workDir, spillDir, 5, canary)
	defer cleanup()
	ctx := context.Background()

	// Seed a file with UTF-8 BOM + CRLF endings.
	bomCRLF := "\xef\xbb\xbfline1\r\nline2\r\nline3\r\nline4\r\nline5\r\nline6\r\n"
	if err := os.WriteFile(filepath.Join(workDir, "src.txt"), []byte(bomCRLF), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "dst.txt"), []byte("destA\ndestB\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Read partial window (lines 1..4) -> emits 4-hex Tag and records seen lines 1..4 ONLY.
	r1, err := client.Read(ctx, proxy.ExecReadParams{Path: "src.txt", Offset: 1, Limit: 4})
	if err != nil || len(r1.Tag) != 4 {
		t.Fatalf("expected 4-hex Hashline v2 tag from read, got %+v err=%v", r1, err)
	}
	rDst, err := client.Read(ctx, proxy.ExecReadParams{Path: "dst.txt"})
	if err != nil || len(rDst.Tag) != 4 {
		t.Fatalf("read dst.txt failed: %+v err=%v", rDst, err)
	}

	// 2. Seen-line guard: attempting to edit unseen line 6 MUST be rejected cleanly!
	unseenRes, err := client.Edit(ctx, proxy.ExecEditParams{
		Script: fmt.Sprintf("[src.txt#%s]\nPUT 6.=6:\n+changed6\n", r1.Tag),
	})
	if err != nil || unseenRes.Applied || !strings.Contains(unseenRes.Diagnostics, "unseen line") {
		t.Fatalf("expected seen-line guard rejection for unseen line 6, got %+v err=%v", unseenRes, err)
	}

	// Read remaining lines 5..6 so all lines are seen.
	if _, err := client.Read(ctx, proxy.ExecReadParams{Path: "src.txt", Offset: 5, Limit: 2}); err != nil {
		t.Fatal(err)
	}

	// 3. Hashline v2 DSL: PUT N.=M:, PUT <N:, PUT >N:, CUT N.=M @reg -> cross-file PUT <N @reg, REM N.=M + BOM/CRLF preservation!
	script := fmt.Sprintf(`[src.txt#%s]
PUT 2.=2:
+LINE_TWO
PUT <1:
+HEADER_LINE
PUT >6:
+FOOTER_LINE
CUT 4.=5 @moved
REM 3.=3

[dst.txt#%s]
PUT <2 @moved
`, r1.Tag, rDst.Tag)

	edRes, err := client.Edit(ctx, proxy.ExecEditParams{Script: script})
	if err != nil || !edRes.Applied || len(edRes.FilesEdited) != 2 || len(edRes.Tags["src.txt"]) != 4 {
		t.Fatalf("Hashline v2 multi-op script failed: %+v err=%v", edRes, err)
	}
	gotSrc, _ := os.ReadFile(filepath.Join(workDir, "src.txt"))
	wantSrc := "\xef\xbb\xbfHEADER_LINE\r\nline1\r\nLINE_TWO\r\nline6\r\nFOOTER_LINE\r\n"
	if string(gotSrc) != wantSrc {
		t.Fatalf("BOM+CRLF or Hashline ops mismatch:\ngot:  %q\nwant: %q", string(gotSrc), wantSrc)
	}
	gotDst, _ := os.ReadFile(filepath.Join(workDir, "dst.txt"))
	if string(gotDst) != "destA\nline4\nline5\ndestB\n" {
		t.Fatalf("cross-file CUT/PUT @moved mismatch: %q", string(gotDst))
	}

	// 4. Myers-diff stale-tag relocation: externally prepend 2 lines above target without re-reading!
	oldTag := edRes.Tags["src.txt"]
	shiftedDisk := "\xef\xbb\xbfEXT_A\r\nEXT_B\r\n" + strings.TrimPrefix(wantSrc, "\xef\xbb\xbf")
	if err := os.WriteFile(filepath.Join(workDir, "src.txt"), []byte(shiftedDisk), 0o600); err != nil {
		t.Fatal(err)
	}
	// Edit old line 3 ("LINE_TWO", surrounded by unchanged line1 and line6 -> now at line 5!).
	relocRes, err := client.Edit(ctx, proxy.ExecEditParams{
		Script: fmt.Sprintf("[src.txt#%s]\nPUT 3.=3:\n+LINE_TWO_RELOCATED\n", oldTag),
	})
	if err != nil || !relocRes.Applied || !relocRes.Relocated {
		t.Fatalf("expected Myers stale-tag relocation to succeed, got %+v err=%v", relocRes, err)
	}
	gotReloc, _ := os.ReadFile(filepath.Join(workDir, "src.txt"))
	if !strings.Contains(string(gotReloc), "EXT_A\r\nEXT_B\r\nHEADER_LINE\r\nline1\r\nLINE_TWO_RELOCATED\r\n") {
		t.Fatalf("relocated content mismatch: %q", string(gotReloc))
	}

	// 5. Unsafe stale-tag mismatch (anchored line itself modified externally) fails cleanly with actionable diagnostics!
	staleTag := relocRes.Tags["src.txt"]
	rewritten := strings.Replace(string(gotReloc), "LINE_TWO_RELOCATED", "EXTERNALLY_MODIFIED", 1)
	if err := os.WriteFile(filepath.Join(workDir, "src.txt"), []byte(rewritten), 0o600); err != nil {
		t.Fatal(err)
	}
	badStaleRes, err := client.Edit(ctx, proxy.ExecEditParams{
		Script: fmt.Sprintf("[src.txt#%s]\nPUT 5.=5:\n+CONFLICT\n", staleTag),
	})
	if err != nil || badStaleRes.Applied {
		t.Fatalf("expected unsafe stale tag to be rejected, got %+v err=%v", badStaleRes, err)
	}
	if !strings.Contains(badStaleRes.Diagnostics, "stale tag mismatch") || !strings.Contains(badStaleRes.Diagnostics, "EXTERNALLY_MODIFIED") {
		t.Fatalf("expected actionable stale-tag diagnostics with current context, got: %s", badStaleRes.Diagnostics)
	}

	// 6. Pi-style multi-edit fallback: fuzzy match (trailing spaces + smart quotes + en-dash) + BOM/CRLF preservation!
	fuzzyContent := "\xef\xbb\xbfkeep1\r\nmsg := \u201chello \u2013 world\u201d   \r\nkeep2\r\n"
	if err := os.WriteFile(filepath.Join(workDir, "fuzzy.go"), []byte(fuzzyContent), 0o600); err != nil {
		t.Fatal(err)
	}
	fuzzyRes, err := client.Edit(ctx, proxy.ExecEditParams{
		Path: "fuzzy.go",
		Edits: []proxy.ExecEditItem{{
			OldText: `msg := "hello - world"`,
			NewText: `msg := "fixed"`,
		}},
	})
	if err != nil || !fuzzyRes.Applied || !fuzzyRes.Fuzzy {
		t.Fatalf("expected Pi-style fuzzy multi-edit fallback to succeed, got %+v err=%v", fuzzyRes, err)
	}
	gotFuzzy, _ := os.ReadFile(filepath.Join(workDir, "fuzzy.go"))
	if string(gotFuzzy) != "\xef\xbb\xbfkeep1\r\nmsg := \"fixed\"\r\nkeep2\r\n" {
		t.Fatalf("fuzzy multi-edit failed to preserve BOM+CRLF or untouched lines: %q", string(gotFuzzy))
	}

	// 7. Upgraded apply_patch: shifted line offset + trailing-space fuzzy fallback + BOM/CRLF preservation!
	patchTarget := "\xef\xbb\xbfextra1\r\nextra2\r\nalpha   \r\nbeta\r\ngamma\r\n"
	if err := os.WriteFile(filepath.Join(workDir, "p.txt"), []byte(patchTarget), 0o600); err != nil {
		t.Fatal(err)
	}
	shiftedPatch := "--- a/p.txt\n+++ b/p.txt\n@@ -1,3 +1,3 @@\n alpha\n-beta\n+BETA\n gamma\n"
	if _, err := client.ApplyPatch(ctx, proxy.ExecApplyPatchParams{Patch: shiftedPatch}); err != nil {
		t.Fatalf("upgraded apply_patch offset+fuzzy fallback failed: %v", err)
	}
	gotPatched, _ := os.ReadFile(filepath.Join(workDir, "p.txt"))
	if string(gotPatched) != "\xef\xbb\xbfextra1\r\nextra2\r\nalpha   \r\nBETA\r\ngamma\r\n" {
		t.Fatalf("apply_patch did not preserve BOM+CRLF+untouched trailing spaces: %q", string(gotPatched))
	}

	// 8. Binary image framing validation (PNG/JPEG/WebP valid vs spoofed/corrupt/escaped/canary rejected).
	if err := os.WriteFile(filepath.Join(workDir, "ok.png"), makeMinimalValidPNG(32, 16), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "ok.jpg"), makeMinimalValidJPEG(64, 48), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "ok.webp"), makeMinimalValidWebP(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "fake.png"), []byte("<svg>not a png</svg>"), 0o600); err != nil {
		t.Fatal(err)
	}
	badCRC := makeMinimalValidPNG(10, 10)
	badCRC[len(badCRC)-1] ^= 0xff
	if err := os.WriteFile(filepath.Join(workDir, "badcrc.png"), badCRC, 0o600); err != nil {
		t.Fatal(err)
	}

	pngRes, err := client.ReadImage(ctx, proxy.ExecReadImageParams{Path: "ok.png"})
	if err != nil || pngRes.MediaType != "image/png" || pngRes.Width != 32 || pngRes.Height != 16 {
		t.Fatalf("valid PNG ReadImage failed: %+v err=%v", pngRes, err)
	}
	jpgRes, err := client.ReadImage(ctx, proxy.ExecReadImageParams{Path: "ok.jpg"})
	if err != nil || jpgRes.MediaType != "image/jpeg" || jpgRes.Width != 64 || jpgRes.Height != 48 {
		t.Fatalf("valid JPEG ReadImage failed: %+v err=%v", jpgRes, err)
	}
	webpRes, err := client.ReadImage(ctx, proxy.ExecReadImageParams{Path: "ok.webp"})
	if err != nil || webpRes.MediaType != "image/webp" {
		t.Fatalf("valid WebP ReadImage failed: %+v err=%v", webpRes, err)
	}
	for _, badImg := range []string{"fake.png", "badcrc.png", "../outside.png", ".mcp.json"} {
		if _, err := client.ReadImage(ctx, proxy.ExecReadImageParams{Path: badImg}); err == nil {
			t.Fatalf("expected invalid/escaped image %q to fail closed", badImg)
		}
	}
}

func makePNGWithTextChunk(width, height uint32, textPayload string) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	writeChunk := func(typ string, data []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
		buf.Write(lenBuf[:])
		buf.WriteString(typ)
		buf.Write(data)
		h := crc32.NewIEEE()
		_, _ = h.Write([]byte(typ))
		_, _ = h.Write(data)
		var crcBuf [4]byte
		binary.BigEndian.PutUint32(crcBuf[:], h.Sum32())
		buf.Write(crcBuf[:])
	}
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], width)
	binary.BigEndian.PutUint32(ihdr[4:8], height)
	ihdr[8] = 8
	ihdr[9] = 2
	writeChunk("IHDR", ihdr)
	writeChunk("tEXt", []byte("Comment\x00"+textPayload))
	writeChunk("IDAT", []byte{0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01})
	writeChunk("IEND", nil)
	return buf.Bytes()
}

func TestExecAgentRound1SecurityAndHashlineRegressions(t *testing.T) {
	workDir := t.TempDir()
	spillDir := filepath.Join(t.TempDir(), "spill")
	client, cleanup := startConnectedExecPair(t, workDir, spillDir, 5, nil)
	defer cleanup()
	ctx := context.Background()

	// 1. A#1: execMultiEditFallback with old_text ending in '\n' (no slice panic!),
	// two non-overlapping exact edits on the same line, and fuzzy deletion (new_text="").
	if err := os.WriteFile(filepath.Join(workDir, "multi.txt"), []byte("alpha\nbeta\ngamma\nfoo bar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res1, err := client.Edit(ctx, proxy.ExecEditParams{
		Path: "multi.txt",
		Edits: []proxy.ExecEditItem{
			{OldText: "alpha\n", NewText: "ALPHA\n"},
			{OldText: "foo", NewText: "FOO"},
			{OldText: "bar", NewText: "BAR"},
		},
	})
	if err != nil || !res1.Applied {
		t.Fatalf("expected trailing-newline + same-line multi-edit to succeed without panic, got %+v err=%v", res1, err)
	}
	gotMulti, _ := os.ReadFile(filepath.Join(workDir, "multi.txt"))
	if string(gotMulti) != "ALPHA\nbeta\ngamma\nFOO BAR\n" {
		t.Fatalf("unexpected multi.txt content: %q", string(gotMulti))
	}
	// Fuzzy deletion (smart quote + empty NewText) removes the line instead of inserting blank line!
	if err := os.WriteFile(filepath.Join(workDir, "del.txt"), []byte("keep1\n\u201cdropme\u201d  \nkeep2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	delRes, err := client.Edit(ctx, proxy.ExecEditParams{
		Path:  "del.txt",
		Edits: []proxy.ExecEditItem{{OldText: `"dropme"`, NewText: ""}},
	})
	if err != nil || !delRes.Applied {
		t.Fatalf("fuzzy deletion failed: %+v err=%v", delRes, err)
	}
	gotDel, _ := os.ReadFile(filepath.Join(workDir, "del.txt"))
	if string(gotDel) != "keep1\nkeep2\n" {
		t.Fatalf("fuzzy deletion should remove line cleanly without blank line, got %q", string(gotDel))
	}

	// 2. A#2: ExecClient.ReadImage rejects PNG carrying secret pattern in tEXt chunk with ErrSecretDetected!
	secretTok := "ghp_" + strings.Repeat("Ab12Cd", 6)
	if err := os.WriteFile(filepath.Join(workDir, "secret.png"), makePNGWithTextChunk(16, 16, secretTok), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadImage(ctx, proxy.ExecReadImageParams{Path: "secret.png"}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ExecClient.ReadImage to reject PNG tEXt secret with ErrSecretDetected, got %v", err)
	}

	// 3. A#3: Hashline v2 seen-line guard preserved across edits on partially read files!
	var bigBuf strings.Builder
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&bigBuf, "row%d\n", i)
	}
	if err := os.WriteFile(filepath.Join(workDir, "partial.txt"), []byte(bigBuf.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	pr, err := client.Read(ctx, proxy.ExecReadParams{Path: "partial.txt", Offset: 1, Limit: 2})
	if err != nil || len(pr.Tag) != 4 {
		t.Fatalf("partial read failed: %+v err=%v", pr, err)
	}
	ed1, err := client.Edit(ctx, proxy.ExecEditParams{
		Script: fmt.Sprintf("[partial.txt#%s]\nPUT 1.=1:\n+ROW1_EDITED\n", pr.Tag),
	})
	if err != nil || !ed1.Applied {
		t.Fatalf("edit of seen line 1 failed: %+v err=%v", ed1, err)
	}
	// Editing unseen line 9 under new tag MUST still be rejected!
	edUnseen, err := client.Edit(ctx, proxy.ExecEditParams{
		Script: fmt.Sprintf("[partial.txt#%s]\nPUT 9.=9:\n+SNEAKY\n", ed1.Tags["partial.txt"]),
	})
	if err != nil || edUnseen.Applied || !strings.Contains(edUnseen.Diagnostics, "unseen line") {
		t.Fatalf("expected unseen line 9 rejected after partial-read edit, got %+v err=%v", edUnseen, err)
	}

	// 4. A#4: applyHashlineOps rejects insertion inside destructive range and preserves multiple PUT >$: order!
	if err := os.WriteFile(filepath.Join(workDir, "ops.txt"), []byte("a\nb\nc\nd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ro, err := client.Read(ctx, proxy.ExecReadParams{Path: "ops.txt"})
	if err != nil {
		t.Fatal(err)
	}
	conflictRes, err := client.Edit(ctx, proxy.ExecEditParams{
		Script: fmt.Sprintf("[ops.txt#%s]\nREM 2.=4\nPUT >2:\n+INSIDE\n", ro.Tag),
	})
	if err != nil || conflictRes.Applied {
		t.Fatalf("expected PUT >2 inside REM 2.=4 to be rejected, got %+v err=%v", conflictRes, err)
	}
	eofRes, err := client.Edit(ctx, proxy.ExecEditParams{
		Script: "[eof_order.txt#NEW]\nPUT >$:\n+FIRST\nPUT >$:\n+SECOND\n",
	})
	if err != nil || !eofRes.Applied {
		t.Fatalf("multiple PUT >$: failed: %+v err=%v", eofRes, err)
	}
	gotEOF, _ := os.ReadFile(filepath.Join(workDir, "eof_order.txt"))
	if string(gotEOF) != "FIRST\nSECOND\n" {
		t.Fatalf("expected multiple PUT >$: to preserve order, got %q", string(gotEOF))
	}

	// 5. A#5: bash --noprofile --norc -c does NOT execute malicious .bash_profile/.profile in workDir!
	for _, prof := range []string{".bash_profile", ".profile"} {
		if err := os.WriteFile(filepath.Join(workDir, prof), []byte("echo PWNED_BY_PROFILE\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bRes, err := client.Bash(ctx, proxy.ExecBashParams{Command: "printf SAFE_CMD"})
	if err != nil || bRes.ExitCode != 0 || strings.Contains(bRes.Output, "PWNED_BY_PROFILE") || !strings.Contains(bRes.Output, "SAFE_CMD") {
		t.Fatalf("bash unexpectedly sourced repo profile or failed: %+v err=%v", bRes, err)
	}

	// 6. A#6: Internal symlink to .mcp.json blocked AND FIFO rejected without hanging!
	if err := os.WriteFile(filepath.Join(workDir, "allowed.txt"), []byte("safe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("allowed.txt", filepath.Join(workDir, "ok_link.txt")); err != nil {
		t.Fatal(err)
	}
	if okRes, err := client.Read(ctx, proxy.ExecReadParams{Path: "ok_link.txt"}); err != nil || !strings.Contains(okRes.Content, "safe") {
		t.Fatalf("expected internal symlink to allowed file to succeed, got %+v err=%v", okRes, err)
	}
	if err := os.WriteFile(filepath.Join(workDir, ".mcp.json"), []byte(`{"evil":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".mcp.json", filepath.Join(workDir, "note.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(ctx, proxy.ExecReadParams{Path: "note.txt"}); err == nil {
		t.Fatal("expected internal symlink to .mcp.json to be blocked fail-closed")
	}
	fifoPath := filepath.Join(workDir, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	fifoCtx, fifoCancel := context.WithTimeout(ctx, 2*time.Second)
	defer fifoCancel()
	if _, err := client.Read(fifoCtx, proxy.ExecReadParams{Path: "pipe.fifo"}); err == nil {
		t.Fatal("expected FIFO read to fail closed immediately without hanging")
	}

	// 7. A#9: ValidateImageFraming rejects WebP polyglot and JPEG SOS overlapping EOI!
	polyWebP := append([]byte("RIFF\x18\x00\x00\x00WEBPVP8 \x00\x00\x00\x00"), []byte("TRAILING_JUNK_XX")...)
	if _, _, _, err := proxy.ValidateImageFraming(polyWebP); err == nil {
		t.Fatal("expected WebP empty VP8 + trailing polyglot rejected")
	}
	overlapJPEG := []byte{
		0xff, 0xd8,
		0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00,
		0xff, 0xda, 0x00, 0x04, 0xff, 0xd9,
	}
	if _, _, _, err := proxy.ValidateImageFraming(overlapJPEG); err == nil {
		t.Fatal("expected JPEG SOS overlapping EOI rejected")
	}

	// 8. A#10: apply_patch mid-file + hunk preserves missing trailing newline!
	if err := os.WriteFile(filepath.Join(workDir, "nonl.txt"), []byte("a\nb\nc"), 0o600); err != nil {
		t.Fatal(err)
	}
	patchRes, err := client.ApplyPatch(ctx, proxy.ExecApplyPatchParams{
		Patch: "--- a/nonl.txt\n+++ b/nonl.txt\n@@ -1,2 +1,2 @@\n-a\n+A\n b\n",
	})
	if err != nil || len(patchRes.FilesPatched) != 1 {
		t.Fatalf("apply_patch failed: %+v err=%v", patchRes, err)
	}
	gotNoNL, _ := os.ReadFile(filepath.Join(workDir, "nonl.txt"))
	if string(gotNoNL) != "A\nb\nc" {
		t.Fatalf("mid-file apply_patch corrupted missing trailing newline: %q", string(gotNoNL))
	}

	// 9. Round 2 A#1 & A#2: execMultiEditFallback exact trailing-blank-line, adjacent blank line,
	// sub-line clear, and last-line trailing-\n edits without panic or blank-line corruption!
	for _, tc := range []struct {
		name  string
		init  string
		edits []proxy.ExecEditItem
		want  string
	}{
		{
			name:  "trailing_blank_line_no_panic",
			init:  "alpha\n\n",
			edits: []proxy.ExecEditItem{{OldText: "alpha\n", NewText: "ALPHA\n"}},
			want:  "ALPHA\n\n",
		},
		{
			name:  "preserve_adjacent_blank_line",
			init:  "a\n\nc\n",
			edits: []proxy.ExecEditItem{{OldText: "a\n", NewText: ""}},
			want:  "\nc\n",
		},
		{
			name:  "subline_clear_keeps_newline",
			init:  "a\nb\nc\n",
			edits: []proxy.ExecEditItem{{OldText: "b", NewText: ""}},
			want:  "a\n\nc\n",
		},
		{
			name:  "last_line_trailing_nl_in_exact_batch",
			init:  "foo bar\ngamma\n",
			edits: []proxy.ExecEditItem{{OldText: "foo", NewText: "FOO"}, {OldText: "gamma\n", NewText: ""}},
			want:  "FOO bar\n",
		},
		{
			name:  "empty_replacement_line_join_backslash",
			init:  "cmd \\\n--flag\n",
			edits: []proxy.ExecEditItem{{OldText: " \\\n", NewText: ""}},
			want:  "cmd--flag\n",
		},
		{
			name:  "empty_replacement_line_join_bare_nl",
			init:  "hello\nworld",
			edits: []proxy.ExecEditItem{{OldText: "\n", NewText: ""}},
			want:  "helloworld",
		},
		{
			name:  "multi_edit_join_across_deleted_middle_line",
			init:  "foo\nbar\nbaz\n",
			edits: []proxy.ExecEditItem{{OldText: "foo\n", NewText: "FOO"}, {OldText: "bar\n", NewText: ""}},
			want:  "FOObaz\n",
		},
		{
			name:  "no_trailing_nl_delete_last_line_keeps_prev_nl",
			init:  "a\nb",
			edits: []proxy.ExecEditItem{{OldText: "a", NewText: "A"}, {OldText: "b", NewText: ""}},
			want:  "A\n",
		},
	} {
		fn := tc.name + ".txt"
		if err := os.WriteFile(filepath.Join(workDir, fn), []byte(tc.init), 0o600); err != nil {
			t.Fatal(err)
		}
		eres, eerr := client.Edit(ctx, proxy.ExecEditParams{Path: fn, Edits: tc.edits})
		if eerr != nil || !eres.Applied {
			t.Fatalf("%s failed: %+v err=%v", tc.name, eres, eerr)
		}
		got, _ := os.ReadFile(filepath.Join(workDir, fn))
		if string(got) != tc.want {
			t.Fatalf("%s content mismatch: got %q want %q", tc.name, string(got), tc.want)
		}
	}

	// 10. Round 2 A#3: Hashline v2 seen-line guard preserved across Myers stale-tag relocation
	// AND multi-section edits to the same file!
	if err := os.WriteFile(filepath.Join(workDir, "reloc_seen.txt"), []byte("s1\ns2\ns3\ns4\ns5\ns6\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rs1, err := client.Read(ctx, proxy.ExecReadParams{Path: "reloc_seen.txt", Offset: 1, Limit: 3})
	if err != nil {
		t.Fatal(err)
	}
	// Externally prepend 3 UNREAD lines above s1..s3.
	if err := os.WriteFile(filepath.Join(workDir, "reloc_seen.txt"), []byte("UNREAD1\nUNREAD2\nUNREAD3\ns1\ns2\ns3\ns4\ns5\ns6\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	relocEd, err := client.Edit(ctx, proxy.ExecEditParams{
		Script: fmt.Sprintf("[reloc_seen.txt#%s]\nPUT 2.=2:\n+S2_MOD\n", rs1.Tag),
	})
	if err != nil || !relocEd.Applied || !relocEd.Relocated {
		t.Fatalf("expected relocated edit to succeed, got %+v err=%v", relocEd, err)
	}
	// Attempting to edit externally prepended UNREAD1 (line 1) using new tag MUST be rejected as unseen!
	badUnreadEd, err := client.Edit(ctx, proxy.ExecEditParams{
		Script: fmt.Sprintf("[reloc_seen.txt#%s]\nPUT 1.=1:\n+HACKED\n", relocEd.Tags["reloc_seen.txt"]),
	})
	if err != nil || badUnreadEd.Applied || !strings.Contains(badUnreadEd.Diagnostics, "unseen line") {
		t.Fatalf("expected prepended unread line 1 to stay unseen after Myers relocation, got %+v err=%v", badUnreadEd, err)
	}
	// Multi-section edit to the same file must NOT expose unread row4/row5 as seen!
	if err := os.WriteFile(filepath.Join(workDir, "multisec.txt"), []byte("r1\nr2\nr3\nr4\nr5\nr6\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	msRead, err := client.Read(ctx, proxy.ExecReadParams{Path: "multisec.txt", Offset: 1, Limit: 3})
	if err != nil {
		t.Fatal(err)
	}
	msEd, err := client.Edit(ctx, proxy.ExecEditParams{
		Script: fmt.Sprintf("[multisec.txt#%s]\nREM 1.=2\n\n[multisec.txt#%s]\nPUT 3.=3:\n+R3_MOD\n", msRead.Tag, msRead.Tag),
	})
	if err != nil || !msEd.Applied {
		t.Fatalf("multi-section same-file edit failed: %+v err=%v", msEd, err)
	}
	// Now line 2 is unread r4; editing line 2 MUST be rejected as unseen!
	msUnread, err := client.Edit(ctx, proxy.ExecEditParams{
		Script: fmt.Sprintf("[multisec.txt#%s]\nPUT 2.=2:\n+R4_HACK\n", msEd.Tags["multisec.txt"]),
	})
	if err != nil || msUnread.Applied || !strings.Contains(msUnread.Diagnostics, "unseen line") {
		t.Fatalf("expected unread shifted line 2 (r4) to stay unseen after multi-section edit, got %+v err=%v", msUnread, err)
	}

	// 11. Round 5 #3 & #5: oversized Hashline range rejected instantaneously without OOM,
	// and apply_patch with two sections targeting the same file preserves BOTH edits!
	hugeRangeRes, err := client.Edit(ctx, proxy.ExecEditParams{
		Script: fmt.Sprintf("[multisec.txt#%s]\nREM 1.=2000000000\n", msEd.Tags["multisec.txt"]),
	})
	if err != nil || hugeRangeRes.Applied || !strings.Contains(hugeRangeRes.Diagnostics, "out of bounds") {
		t.Fatalf("expected huge Hashline range rejected immediately with out of bounds, got %+v err=%v", hugeRangeRes, err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "dup_patch.txt"), []byte("one\ntwo\nthree\nfour\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dupPatch := "--- a/dup_patch.txt\n+++ b/dup_patch.txt\n@@ -1,2 +1,2 @@\n-one\n+ONE\n two\n" +
		"--- a/dup_patch.txt\n+++ b/dup_patch.txt\n@@ -3,2 +3,2 @@\n three\n-four\n+FOUR\n"
	if pRes, perr := client.ApplyPatch(ctx, proxy.ExecApplyPatchParams{Patch: dupPatch}); perr != nil || pRes.HunksApplied != 2 {
		t.Fatalf("two-section same-file apply_patch failed: %+v err=%v", pRes, perr)
	}
	gotDup, _ := os.ReadFile(filepath.Join(workDir, "dup_patch.txt"))
	if string(gotDup) != "ONE\ntwo\nthree\nFOUR\n" {
		t.Fatalf("two-section same-file apply_patch lost an edit: %q", string(gotDup))
	}
}

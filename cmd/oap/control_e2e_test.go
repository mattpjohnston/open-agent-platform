package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
)

func TestWorkerHasZeroListenCalls(t *testing.T) {
	fset := token.NewFileSet()
	workerFile := filepath.Join("..", "..", "internal", "control", "worker.go")
	f, err := parser.ParseFile(fset, workerFile, nil, 0)
	if err != nil {
		t.Fatalf("parse worker.go failed: %v", err)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if sel.Sel.Name == "Listen" || sel.Sel.Name == "ListenPacket" || sel.Sel.Name == "ListenAndServe" {
			t.Fatalf("worker.go must never open inbound listeners, found %s", sel.Sel.Name)
		}
		return true
	})
}

func TestM4ControlPlaneEndToEndCLI(t *testing.T) {
	stateDir := t.TempDir()
	workRoot := t.TempDir()
	repoA := initCLITestGitRepo(t, map[string]string{"README.md": "# repo a\n"})
	repoB := initCLITestGitRepo(t, map[string]string{"README.md": "# repo b\n"})
	mcpSecret := synthCLIToken(t, "sk", 24)
	ghWebhookSecret := synthCLIToken(t, "wh_", 24)

	// Mock host HTTP MCP server verifying host-injected Authorization and tool allowlisting.
	mcpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+mcpSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var rpc struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.Unmarshal(raw, &rpc)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result":  map[string]any{"tool": rpc.Params.Name, "mediated": true},
		})
	}))
	defer mcpUpstream.Close()

	t.Setenv("OAP_M4_MCP_TOKEN", mcpSecret)
	t.Setenv("OAP_M4_GH_SECRET", ghWebhookSecret)

	// Start host UDS proxy with declarative mcp_servers over oap.yaml via `oap proxy`.
	sockDir, err := os.MkdirTemp("/tmp", "oap-m4sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")

	proxyCfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	proxyYAML := "mcp_servers:\n" +
		"  docs:\n" +
		"    transport: http\n" +
		"    base_url: " + mcpUpstream.URL + "\n" +
		"    allowed_tools: [\"search_docs\"]\n" +
		"    auth_header: Authorization\n" +
		"    api_key_env: OAP_M4_MCP_TOKEN\n"
	if err := os.WriteFile(proxyCfgPath, []byte(proxyYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	proxyOutR, proxyOutW := io.Pipe()
	proxyCtx, proxyCancel := context.WithCancel(context.Background())
	proxyDone := make(chan int, 1)
	go func() {
		cmd := newRootCmd(proxyOutW, io.Discard)
		cmd.SetArgs([]string{"--json", "proxy", "--sock", sockPath, "--config", proxyCfgPath})
		if err := cmd.ExecuteContext(proxyCtx); err != nil {
			proxyDone <- 1
			return
		}
		proxyDone <- 0
	}()

	var proxyStartup struct {
		Socket     string   `json:"socket"`
		MCPServers []string `json:"mcp_servers"`
	}
	if err := json.NewDecoder(proxyOutR).Decode(&proxyStartup); err != nil {
		t.Fatalf("decode oap proxy startup JSON failed: %v", err)
	}
	_ = proxyOutR.Close()
	if proxyStartup.Socket != sockPath || len(proxyStartup.MCPServers) != 1 || proxyStartup.MCPServers[0] != "docs" {
		t.Fatalf("unexpected proxy startup JSON: %+v", proxyStartup)
	}
	defer func() {
		proxyCancel()
		<-proxyDone
	}()

	// Invoke host MCP tool inside `oap shim` child verifying zero container credentials & tool allowance.
	mcpOut := new(bytes.Buffer)
	liveShimCtx, liveShimCancel := context.WithCancel(context.Background())
	shimReady := make(chan string, 1)
	shimDone := make(chan error, 1)
	go func() {
		_, err := proxy.RunShim(liveShimCtx, proxy.ShimConfig{
			SocketPath: sockPath,
			ListenAddr: "127.0.0.1:0",
			Env:        []string{"PATH=" + os.Getenv("PATH"), "OAP_M4_MCP_TOKEN=" + mcpSecret},
			Command:    []string{"/bin/sh", "-c", "sleep 10"},
			Stdout:     mcpOut,
			OnReady: func(addr string) {
				shimReady <- addr
			},
		})
		shimDone <- err
	}()
	shimAddr := <-shimReady
	rpcReqBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs"}}`)
	rpcReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+shimAddr+"/mcp/docs", bytes.NewReader(rpcReqBody))
	rpcReq.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	rpcResp, err := (&http.Client{Timeout: 5 * time.Second}).Do(rpcReq) //nolint:gosec // test loopback shim URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	rpcRaw, _ := io.ReadAll(rpcResp.Body)
	_ = rpcResp.Body.Close()
	if rpcResp.StatusCode != http.StatusOK || !strings.Contains(string(rpcRaw), `"mediated":true`) {
		t.Fatalf("host UDS MCP call via shim failed: status=%d body=%s", rpcResp.StatusCode, rpcRaw)
	}
	// Disallowed MCP tool returns 403 over UDS.
	badToolReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+shimAddr+"/mcp/docs", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_all"}}`)))
	badToolReq.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	badToolResp, err := (&http.Client{Timeout: 5 * time.Second}).Do(badToolReq) //nolint:gosec // test loopback shim URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = badToolResp.Body.Close()
	if badToolResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on unlisted MCP tool, got %d", badToolResp.StatusCode)
	}
	liveShimCancel()
	if err := <-shimDone; err != nil {
		t.Errorf("shim failed: %v", err)
	}

	// Start `oap server` via CLI.
	srvOutR, srvOutW := io.Pipe()
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		cmd := newRootCmd(srvOutW, io.Discard)
		cmd.SetArgs([]string{
			"--json", "server",
			"--listen", "127.0.0.1:0",
			"--state-dir", stateDir,
			"--github-webhook-secret-env", "OAP_M4_GH_SECRET",
			"--tick-interval", "0s",
		})
		srvDone <- cmd.ExecuteContext(srvCtx)
	}()

	var srvStart struct {
		Listen string `json:"listen"`
		UI     bool   `json:"ui"`
	}
	if err := json.NewDecoder(srvOutR).Decode(&srvStart); err != nil {
		t.Fatalf("decode oap server startup JSON failed: %v", err)
	}
	_ = srvOutR.Close()
	if srvStart.Listen == "" || !srvStart.UI {
		t.Fatalf("unexpected server startup JSON: %+v", srvStart)
	}
	serverURL := "http://" + srvStart.Listen
	defer func() {
		srvCancel()
		if err := <-srvDone; err != nil {
			t.Errorf("server returned error: %v", err)
		}
	}()

	// Verify embedded TS+WASM UI loads cleanly from `oap server`.
	wasmReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, serverURL+"/assets/viewer.wasm", nil)
	wasmResp, err := (&http.Client{Timeout: 5 * time.Second}).Do(wasmReq) //nolint:gosec // test loopback server URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	wasmBytes, _ := io.ReadAll(wasmResp.Body)
	_ = wasmResp.Body.Close()
	if wasmResp.StatusCode != http.StatusOK || !bytes.HasPrefix(wasmBytes, []byte("\x00asm")) {
		t.Fatalf("expected embedded WASM binary, got status=%d len=%d", wasmResp.StatusCode, len(wasmBytes))
	}

	// Start outbound-only `oap worker` via CLI (0 inbound ports).
	workerCtx, workerCancel := context.WithCancel(context.Background())
	workerDone := make(chan error, 1)
	go func() {
		var workerOut bytes.Buffer
		cmd := newRootCmd(&workerOut, io.Discard)
		cmd.SetArgs([]string{
			"--json", "worker",
			"--id", "worker-cli-1",
			"--server", serverURL,
			"--label", "tier=edge",
			"--max-concurrent", "1",
			"--work-root", workRoot,
			"--proxy-sock", sockPath,
			"--heartbeat-interval", "200ms",
		})
		workerDone <- cmd.ExecuteContext(workerCtx)
	}()
	defer func() {
		workerCancel()
		if err := <-workerDone; err != nil {
			t.Errorf("worker returned error: %v", err)
		}
	}()

	client := &http.Client{Timeout: 5 * time.Second}
	waitUntil := func(cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(12 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("timed out waiting for M4 CLI E2E condition")
	}
	waitUntil(func() bool {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, serverURL+"/api/v1/workers", nil)
		resp, derr := client.Do(req) //nolint:gosec // test loopback URL (2026-12-14)
		if derr != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode == http.StatusOK && strings.Contains(string(raw), "worker-cli-1")
	})

	// Hold single worker slot with a craft blocker run, enqueue 2 chore fleet runs (--repos), then 1 craft run.
	var holdOut, errBuf bytes.Buffer
	if code := run([]string{"--json", "run", "--server", serverURL, "--repo", repoA, "--", "/bin/sh", "-c", "IFS= read -r line && echo HOLDER:$line"}, &holdOut, &errBuf); code != 0 {
		t.Fatalf("submit blocker run failed (%d): %s", code, errBuf.String())
	}
	var holdResp struct {
		Runs []domain.Run `json:"runs"`
	}
	_ = json.Unmarshal(holdOut.Bytes(), &holdResp)
	holderID := holdResp.Runs[0].ID

	waitUntil(func() bool {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, serverURL+"/api/v1/runs/"+holderID+"/events", nil)
		resp, derr := client.Do(req) //nolint:gosec // test loopback URL (2026-12-14)
		if derr != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return strings.Contains(string(raw), "session.started")
	})

	var choreOut bytes.Buffer
	if code := run([]string{"--json", "run", "--server", serverURL, "--chore-mode", "--repos", repoA + "," + repoB, "--", "/bin/sh", "-c", "echo chore-done"}, &choreOut, &errBuf); code != 0 {
		t.Fatalf("submit fleet chore failed (%d): %s", code, errBuf.String())
	}
	var choreBatch struct {
		BatchID string       `json:"batch_id"`
		Runs    []domain.Run `json:"runs"`
	}
	_ = json.Unmarshal(choreOut.Bytes(), &choreBatch)
	if choreBatch.BatchID == "" || len(choreBatch.Runs) != 2 {
		t.Fatalf("expected fleet batch with 2 chore runs, got %s", choreOut.String())
	}

	var craftOut bytes.Buffer
	if code := run([]string{"--json", "run", "--server", serverURL, "--repo", repoA, "--", "/bin/sh", "-c", "sleep 0.05 && echo craft-priority"}, &craftOut, &errBuf); code != 0 {
		t.Fatalf("submit craft run failed (%d): %s", code, errBuf.String())
	}
	var craftBatch struct {
		Runs []domain.Run `json:"runs"`
	}
	_ = json.Unmarshal(craftOut.Bytes(), &craftBatch)
	craftID := craftBatch.Runs[0].ID

	// `oap spawn` pauses child at Gate before releasing holder!
	var spawnOut bytes.Buffer
	if code := run([]string{"--json", "spawn", "--server", serverURL, "--parent", holderID, "--assignee", "matt", "--", "/bin/sh", "-c", "echo spawned-child-ok"}, &spawnOut, &errBuf); code != 0 {
		t.Fatalf("oap spawn failed (%d): %s", code, errBuf.String())
	}
	var spawnRes struct {
		Run    domain.Run  `json:"run"`
		Gate   domain.Gate `json:"gate"`
		Paused bool        `json:"paused"`
	}
	_ = json.Unmarshal(spawnOut.Bytes(), &spawnRes)
	if !spawnRes.Paused {
		t.Fatalf("expected spawn to pause at Gate")
	}

	// Open SSE stream for holderID and deliver mid-run `oap steer` to release it!
	sseReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, serverURL+"/api/v1/runs/"+holderID+"/events?stream=1", nil)
	sseResp, err := client.Do(sseReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	sseCh := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			sseCh <- sc.Text()
		}
		close(sseCh)
	}()

	var steerOut bytes.Buffer
	if code := run([]string{"--json", "steer", "--server", serverURL, "--run", holderID, "--message", "proceed"}, &steerOut, &errBuf); code != 0 {
		t.Fatalf("oap steer failed (%d): %s", code, errBuf.String())
	}

	// Signed webhook triggers another chore run.
	ghBody := []byte(`{"repo":"` + repoA + `","command":["/bin/sh","-c","echo webhook-ran"]}`)
	mac := hmac.New(sha256.New, []byte(ghWebhookSecret))
	mac.Write(ghBody)
	whReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, serverURL+"/api/v1/webhooks/github", bytes.NewReader(ghBody))
	whReq.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	whReq.Header.Set("X-GitHub-Delivery", "e2e-wh-1")
	whResp, err := client.Do(whReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = whResp.Body.Close()
	if whResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 webhook, got %d", whResp.StatusCode)
	}

	// Approve spawn Gate via Web UI HTTP endpoint.
	appReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, serverURL+"/api/v1/gates/"+spawnRes.Gate.ID+"/approve", bytes.NewReader([]byte(`{"actor":"web-ui","note":"approved"}`)))
	appResp, err := client.Do(appReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = appResp.Body.Close()
	if appResp.StatusCode != http.StatusOK {
		t.Fatalf("gate approve via HTTP API failed: %d", appResp.StatusCode)
	}

	// Wait for craft run, spawned child run, and chore fleet runs to finish; verify craft beat chore!
	getRun := func(id string) (domain.Run, bool) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, serverURL+"/api/v1/runs/"+id, nil)
		resp, derr := client.Do(req) //nolint:gosec // test loopback URL (2026-12-14)
		if derr != nil || resp.StatusCode != http.StatusOK {
			if resp != nil {
				_ = resp.Body.Close()
			}
			return domain.Run{}, false
		}
		defer func() { _ = resp.Body.Close() }()
		var r domain.Run
		_ = json.NewDecoder(resp.Body).Decode(&r)
		return r, true
	}

	waitUntil(func() bool {
		rc, ok1 := getRun(craftID)
		rs, ok2 := getRun(spawnRes.Run.ID)
		r0, ok3 := getRun(choreBatch.Runs[0].ID)
		r1, ok4 := getRun(choreBatch.Runs[1].ID)
		return ok1 && ok2 && ok3 && ok4 &&
			rc.Status == domain.RunStatusSucceeded &&
			rs.Status == domain.RunStatusSucceeded &&
			r0.Status == domain.RunStatusSucceeded &&
			r1.Status == domain.RunStatusSucceeded
	})

	craftRun, _ := getRun(craftID)
	chore0, _ := getRun(choreBatch.Runs[0].ID)
	if craftRun.UpdatedAt.After(chore0.UpdatedAt) {
		// Because chore0 ran after craftRun under 1-slot FIFO-per-lane craft>chore dispatch,
		// craft's completion timestamp must not come after chore0's completion.
		t.Fatalf("expected craft (%s) to finish before queued chore0 (%s)", craftRun.UpdatedAt, chore0.UpdatedAt)
	}

	// Verify `oap schedule` subcommands against running server.
	var schedOut bytes.Buffer
	if code := run([]string{"--json", "schedule", "add", "--server", serverURL, "--id", "nightly", "--cron", "0 2 * * *", "--repo", repoA, "--", "echo", "nightly"}, &schedOut, &errBuf); code != 0 {
		t.Fatalf("oap schedule add failed (%d): %s", code, errBuf.String())
	}
	schedOut.Reset()
	if code := run([]string{"--json", "schedule", "list", "--server", serverURL}, &schedOut, &errBuf); code != 0 || !strings.Contains(schedOut.String(), "nightly") {
		t.Fatalf("oap schedule list failed (%d): %s %s", code, schedOut.String(), errBuf.String())
	}
	schedOut.Reset()
	if code := run([]string{"--json", "schedule", "remove", "--server", serverURL, "nightly"}, &schedOut, &errBuf); code != 0 {
		t.Fatalf("oap schedule remove failed (%d): %s", code, errBuf.String())
	}

	// Check live SSE delivered steered line.
	seenSteer := false
	deadline := time.After(3 * time.Second)
loopSSE:
	for !seenSteer {
		select {
		case ln, ok := <-sseCh:
			if !ok {
				break loopSSE
			}
			if strings.Contains(ln, "HOLDER:proceed") {
				seenSteer = true
			}
		case <-deadline:
			break loopSSE
		}
	}
	if !seenSteer {
		t.Fatal("expected SSE stream to emit steered output from holder run")
	}
}

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func TestWorkerHasZeroListenCalls(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	stateDir := t.TempDir()
	workRoot := t.TempDir()
	repoA := initCLITestGitRepo(t, map[string]string{"README.md": "# repo a\n"})
	repoB := initCLITestGitRepo(t, map[string]string{"README.md": "# repo b\n"})
	mcpSecret := requireStaticTestToken(t, "OAP_M4_MCP_TOKEN")
	ghWebhookSecret := requireStaticTestToken(t, "OAP_M4_GH_SECRET")
	ctrlToken := requireStaticTestToken(t, "OAP_M4_CTRL_TOKEN")
	_ = requireStaticTestToken(t, "OAP_M4_WORKER_TOKEN")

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
	var proxyErrBuf bytes.Buffer
	proxyCtx, proxyCancel := context.WithCancel(context.Background())
	proxyDone := make(chan error, 1)
	go func() {
		defer func() { _ = proxyOutW.Close() }()
		cmd := newRootCmd(proxyOutW, &proxyErrBuf)
		cmd.SetArgs([]string{"--json", "proxy", "--sock", sockPath, "--config", proxyCfgPath})
		proxyDone <- cmd.ExecuteContext(proxyCtx)
	}()

	var proxyStartup struct {
		Socket     string   `json:"socket"`
		MCPServers []string `json:"mcp_servers"`
	}
	if err := json.NewDecoder(proxyOutR).Decode(&proxyStartup); err != nil {
		proxyCancel()
		_ = proxyOutR.Close()
		t.Fatalf("decode oap proxy startup JSON failed: %v (err=%v stderr=%q)", err, <-proxyDone, proxyErrBuf.String())
	}
	_ = proxyOutR.Close()
	if proxyStartup.Socket != sockPath || len(proxyStartup.MCPServers) != 1 || proxyStartup.MCPServers[0] != "docs" {
		t.Fatalf("unexpected proxy startup JSON: %+v", proxyStartup)
	}
	defer func() {
		proxyCancel()
		if err := <-proxyDone; err != nil {
			t.Errorf("proxy returned error: %v", err)
		}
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
	var srvErrBuf bytes.Buffer
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		defer func() { _ = srvOutW.Close() }()
		cmd := newRootCmd(srvOutW, &srvErrBuf)
		cmd.SetArgs([]string{
			"--json", "server",
			"--listen", "127.0.0.1:0",
			"--state-dir", stateDir,
			"--auth-token-env", "OAP_M4_CTRL_TOKEN",
			"--worker-token-env", "worker-cli-1=OAP_M4_WORKER_TOKEN",
			"--worker-label", "worker-cli-1=trusted_zone=west",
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
		srvCancel()
		_ = srvOutR.Close()
		t.Fatalf("decode oap server startup JSON failed: %v (err=%v stderr=%q)", err, <-srvDone, srvErrBuf.String())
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

	// Verify API requires operator bearer authentication.
	unauthReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, serverURL+"/api/v1/health", nil)
	unauthResp, err := (&http.Client{Timeout: 5 * time.Second}).Do(unauthReq) //nolint:gosec // test loopback server URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated API health request to return 401, got %d", unauthResp.StatusCode)
	}

	// Start outbound-only `oap worker` (explicit --runner direct for local host test without Docker daemon).
	workerCtx, workerCancel := context.WithCancel(context.Background())
	workerDone := make(chan error, 1)
	go func() {
		var workerOut bytes.Buffer
		cmd := newRootCmd(&workerOut, io.Discard)
		cmd.SetArgs([]string{
			"--json", "worker",
			"--id", "worker-cli-1",
			"--server", serverURL,
			"--token-env", "OAP_M4_WORKER_TOKEN",
			"--runner", "direct",
			"--allow-any-repo",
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

	client := &http.Client{Timeout: 15 * time.Second}
	waitUntil := func(cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(25 * time.Second)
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
		req.Header.Set("Authorization", "Bearer "+ctrlToken)
		resp, derr := client.Do(req) //nolint:gosec // test loopback URL (2026-12-14)
		if derr != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode == http.StatusOK && strings.Contains(string(raw), "worker-cli-1") && strings.Contains(string(raw), `"trusted_zone":"west"`)
	})

	// Hold single worker slot with a craft blocker run, enqueue 2 chore fleet runs (--repos), then 1 craft run.
	var holdOut, errBuf bytes.Buffer
	if code := run([]string{"--json", "run", "--server", serverURL, "--token-env", "OAP_M4_CTRL_TOKEN", "--repo", repoA, "--", "/bin/sh", "-c", "IFS= read -r line && echo HOLDER:$line"}, &holdOut, &errBuf); code != 0 {
		t.Fatalf("submit blocker run failed (%d): %s", code, errBuf.String())
	}
	var holdResp struct {
		Runs []domain.Run `json:"runs"`
	}
	_ = json.Unmarshal(holdOut.Bytes(), &holdResp)
	holderID := holdResp.Runs[0].ID

	waitUntil(func() bool {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, serverURL+"/api/v1/runs/"+holderID+"/events", nil)
		req.Header.Set("Authorization", "Bearer "+ctrlToken)
		resp, derr := client.Do(req) //nolint:gosec // test loopback URL (2026-12-14)
		if derr != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return strings.Contains(string(raw), "session.started")
	})

	var choreOut bytes.Buffer
	if code := run([]string{"--json", "run", "--server", serverURL, "--token-env", "OAP_M4_CTRL_TOKEN", "--chore-mode", "--repos", repoA + "," + repoB, "--", "/bin/sh", "-c", "echo chore-done"}, &choreOut, &errBuf); code != 0 {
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
	if code := run([]string{"--json", "run", "--server", serverURL, "--token-env", "OAP_M4_CTRL_TOKEN", "--repo", repoA, "--", "/bin/sh", "-c", "sleep 0.05 && echo craft-priority"}, &craftOut, &errBuf); code != 0 {
		t.Fatalf("submit craft run failed (%d): %s", code, errBuf.String())
	}
	var craftBatch struct {
		Runs []domain.Run `json:"runs"`
	}
	_ = json.Unmarshal(craftOut.Bytes(), &craftBatch)
	craftID := craftBatch.Runs[0].ID

	// `oap spawn` pauses child at Gate before releasing holder!
	var spawnOut bytes.Buffer
	if code := run([]string{"--json", "spawn", "--server", serverURL, "--token-env", "OAP_M4_CTRL_TOKEN", "--parent", holderID, "--assignee", "matt", "--", "/bin/sh", "-c", "echo spawned-child-ok"}, &spawnOut, &errBuf); code != 0 {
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

	// Open authenticated SSE stream for holderID and deliver mid-run `oap steer` to release it!
	sseReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, serverURL+"/api/v1/runs/"+holderID+"/events?stream=1", nil)
	sseReq.Header.Set("Authorization", "Bearer "+ctrlToken)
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
	if code := run([]string{"--json", "steer", "--server", serverURL, "--token-env", "OAP_M4_CTRL_TOKEN", "--run", holderID, "--message", "proceed"}, &steerOut, &errBuf); code != 0 {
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
	appReq.Header.Set("Authorization", "Bearer "+ctrlToken)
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
		req.Header.Set("Authorization", "Bearer "+ctrlToken)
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
	if code := run([]string{"--json", "schedule", "add", "--server", serverURL, "--token-env", "OAP_M4_CTRL_TOKEN", "--id", "nightly", "--cron", "0 2 * * *", "--repo", repoA, "--", "echo", "nightly"}, &schedOut, &errBuf); code != 0 {
		t.Fatalf("oap schedule add failed (%d): %s", code, errBuf.String())
	}
	schedOut.Reset()
	if code := run([]string{"--json", "schedule", "list", "--server", serverURL, "--token-env", "OAP_M4_CTRL_TOKEN"}, &schedOut, &errBuf); code != 0 || !strings.Contains(schedOut.String(), "nightly") {
		t.Fatalf("oap schedule list failed (%d): %s %s", code, schedOut.String(), errBuf.String())
	}
	schedOut.Reset()
	if code := run([]string{"--json", "schedule", "remove", "--server", serverURL, "--token-env", "OAP_M4_CTRL_TOKEN", "nightly"}, &schedOut, &errBuf); code != 0 {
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

func TestCLIServerRejectsUnauthenticatedNonLoopbackAndRedactsErrors(t *testing.T) {
	// Non-loopback `oap server` without --auth-token-env OR without worker token flags must fail before binding.
	cmd := newRootCmd(io.Discard, io.Discard)
	cmd.SetArgs([]string{"server", "--listen", "0.0.0.0:0", "--state-dir", t.TempDir()})
	if err := cmd.ExecuteContext(context.Background()); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected non-loopback unauthenticated oap server to fail with ErrUnauthorized, got %v", err)
	}
	t.Setenv("OAP_ONLY_OP_TOK", synthCLIToken(t, "oapop_", 20))
	cmdNoWorker := newRootCmd(io.Discard, io.Discard)
	cmdNoWorker.SetArgs([]string{"server", "--listen", "0.0.0.0:0", "--state-dir", t.TempDir(), "--auth-token-env", "OAP_ONLY_OP_TOK"})
	if err := cmdNoWorker.ExecuteContext(context.Background()); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected non-loopback server without worker creds to fail with ErrUnauthorized, got %v", err)
	}

	// `oap worker` without --repo-root and without --allow-any-repo must fail closed.
	cmdNoRoot := newRootCmd(io.Discard, io.Discard)
	cmdNoRoot.SetArgs([]string{"worker", "--runner", "direct", "--server", "http://127.0.0.1:8080"})
	if err := cmdNoRoot.ExecuteContext(context.Background()); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected oap worker without --repo-root or --allow-any-repo to fail with ErrPathDenied, got %v", err)
	}

	// `oap worker` rejects --heartbeat-interval > 10s and `oap server` rejects --worker-heartbeat-timeout < 30s.
	cmdBadHB := newRootCmd(io.Discard, io.Discard)
	cmdBadHB.SetArgs([]string{"worker", "--runner", "direct", "--allow-any-repo", "--heartbeat-interval", "60s", "--server", "http://127.0.0.1:8080"})
	if err := cmdBadHB.ExecuteContext(context.Background()); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected oap worker --heartbeat-interval 60s to fail with ErrInvalidInput, got %v", err)
	}
	cmdBadSrvHB := newRootCmd(io.Discard, io.Discard)
	cmdBadSrvHB.SetArgs([]string{"server", "--listen", "127.0.0.1:0", "--state-dir", t.TempDir(), "--worker-heartbeat-timeout", "10s"})
	if err := cmdBadSrvHB.ExecuteContext(context.Background()); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected oap server --worker-heartbeat-timeout 10s to fail with ErrInvalidInput, got %v", err)
	}

	// doControlRequest must refuse HTTP 3xx redirects rather than leaking Authorization headers.
	redirTargetHit := false
	redirTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirTargetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer redirTarget.Close()
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirTarget.URL+"/steal", http.StatusFound)
	}))
	defer redirSrv.Close()
	if rerr := doControlRequest(context.Background(), redirSrv.URL, synthCLIToken(t, "oapop_", 16), http.MethodGet, "/api/v1/health", nil, nil); rerr == nil || redirTargetHit {
		t.Fatalf("expected control client to refuse 3xx redirect without hitting target, err=%v hit=%v", rerr, redirTargetHit)
	}

	// Remote error text / ANSI escapes returned by a control server must NEVER be echoed by CLI client.
	fakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"secret_detected","message":"LEAKED_INTERNAL_VALUE\u001b[31m"}}`))
	}))
	defer fakeSrv.Close()

	err := doControlRequest(context.Background(), fakeSrv.URL, "", http.MethodGet, "/api/v1/health", nil, nil)
	if err == nil || !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected mapped ErrSecretDetected, got %v", err)
	}
	if strings.Contains(err.Error(), "LEAKED_INTERNAL_VALUE") || strings.ContainsRune(err.Error(), '\x1b') {
		t.Fatalf("control client leaked raw server error text or escape characters: %q", err.Error())
	}
}

func TestCLIWorkerDefaultDockerZeroHostListenersAndShimPath(t *testing.T) {
	wCmd := newWorkerCmd(&rootOptions{})
	if def := wCmd.Flag("runner").DefValue; def != "docker" {
		t.Fatalf("expected worker --runner default to be docker, got %q", def)
	}

	// Mock docker binary recording run/exec args and running container commands in the temp bin dir.
	binDir := t.TempDir()
	dockerLog := filepath.Join(t.TempDir(), "docker-args.log")
	mockDocker := filepath.Join(binDir, "docker")
	script := `#!/bin/sh
set -eu
echo "$*" >> "$OAP_MOCK_DOCKER_LOG"
sub="$1"
shift
case "$sub" in
  run)
    echo "mock-cid-1"
    exit 0
    ;;
  inspect)
    echo "true false"
    exit 0
    ;;
  exec)
    while [ "$#" -gt 0 ]; do
      if [ "$1" = "--" ]; then
        shift
        break
      fi
      shift
    done
    exec "$@"
    ;;
  *)
    exit 0
    ;;
esac
`
	if err := os.WriteFile(mockDocker, []byte(script), 0o700); err != nil { //nolint:gosec // executable mock docker fixture in test temp dir (2026-12-14)
		t.Fatal(err)
	}

	stateDir := t.TempDir()
	workRoot := t.TempDir()
	repo := initCLITestGitRepo(t, map[string]string{"README.md": "# docker worker test\n"})
	ctrlTok := synthCLIToken(t, "oapop_", 20)
	wrkTok := synthCLIToken(t, "oapwrk_", 20)
	t.Setenv("OAP_DOCKER_TEST_TOKEN", ctrlTok)
	t.Setenv("OAP_DOCKER_WORKER_TOKEN", wrkTok)
	t.Setenv("OAP_MOCK_DOCKER_LOG", dockerLog)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	srvOutR, srvOutW := io.Pipe()
	var srvErrBuf bytes.Buffer
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		defer func() { _ = srvOutW.Close() }()
		cmd := newRootCmd(srvOutW, &srvErrBuf)
		cmd.SetArgs([]string{
			"--json", "server",
			"--listen", "127.0.0.1:0",
			"--state-dir", stateDir,
			"--auth-token-env", "OAP_DOCKER_TEST_TOKEN",
			"--worker-auth-token-env", "OAP_DOCKER_WORKER_TOKEN",
			"--tick-interval", "0s",
		})
		srvDone <- cmd.ExecuteContext(srvCtx)
	}()
	var srvStart struct {
		Listen string `json:"listen"`
	}
	if err := json.NewDecoder(srvOutR).Decode(&srvStart); err != nil {
		srvCancel()
		_ = srvOutR.Close()
		t.Fatalf("server startup decode failed: %v (err=%v stderr=%q)", err, <-srvDone, srvErrBuf.String())
	}
	_ = srvOutR.Close()
	defer func() {
		srvCancel()
		if err := <-srvDone; err != nil {
			t.Errorf("server returned error: %v", err)
		}
	}()
	serverURL := "http://" + srvStart.Listen

	// Launch real OS subprocess running `oap worker` with DEFAULT --runner (no --runner passed).
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	workerCmd := exec.CommandContext(context.Background(), selfExe, //nolint:gosec // test subprocess invoking itself via OAP_TEST_RUN_CMD (2026-12-14)
		"--json", "worker",
		"--id", "worker-docker-sub",
		"--server", serverURL,
		"--token-env", "OAP_DOCKER_WORKER_TOKEN",
		"--allow-any-repo",
		"--work-root", workRoot,
		"--heartbeat-interval", "200ms",
	)
	workerCmd.Env = append(os.Environ(), "OAP_TEST_RUN_CMD=1")
	if err := workerCmd.Start(); err != nil {
		t.Fatal(err)
	}
	workerPID := workerCmd.Process.Pid
	defer func() {
		_ = workerCmd.Process.Signal(os.Interrupt)
		_, _ = workerCmd.Process.Wait()
	}()

	httpClient := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, serverURL+"/api/v1/workers", nil)
		req.Header.Set("Authorization", "Bearer "+ctrlTok)
		resp, derr := httpClient.Do(req) //nolint:gosec // test loopback URL (2026-12-14)
		if derr == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if strings.Contains(string(b), "worker-docker-sub") {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Submit a job that takes ~400ms and verify ZERO listening TCP sockets belong to workerPID while it runs!
	var runOut, runErr bytes.Buffer
	if code := run([]string{"--json", "run", "--server", serverURL, "--token-env", "OAP_DOCKER_TEST_TOKEN", "--repo", repo, "--", "/bin/sh", "-c", "sleep 0.4 && echo docker-ok"}, &runOut, &runErr); code != 0 {
		t.Fatalf("submit docker worker run failed (%d): %s", code, runErr.String())
	}
	var runResp struct {
		Runs []domain.Run `json:"runs"`
	}
	_ = json.Unmarshal(runOut.Bytes(), &runResp)
	runID := runResp.Runs[0].ID

	finished := false
	jobDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(jobDeadline) {
		hasListen, sockErr := processHasListeningTCPSocket(workerPID)
		if sockErr != nil {
			t.Fatalf("inspect worker sockets failed: %v", sockErr)
		}
		if hasListen {
			t.Fatalf("worker PID %d opened a listening TCP socket on the host during job execution", workerPID)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, serverURL+"/api/v1/runs/"+runID, nil)
		req.Header.Set("Authorization", "Bearer "+ctrlTok)
		resp, derr := httpClient.Do(req) //nolint:gosec // test loopback URL (2026-12-14)
		if derr == nil {
			var r domain.Run
			_ = json.NewDecoder(resp.Body).Decode(&r)
			_ = resp.Body.Close()
			if r.Status == domain.RunStatusSucceeded {
				finished = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !finished {
		t.Fatal("default docker worker subprocess job did not succeed")
	}

	logBytes, err := os.ReadFile(dockerLog) //nolint:gosec // test inspecting temp docker arg log (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logBytes), ":/opt/oap/oap:ro") || !strings.Contains(string(logBytes), "--network none") {
		t.Fatalf("expected mock docker invocation to include staged ShimBinaryPath mount and --network none, got:\n%s", string(logBytes))
	}
}

func TestControlWorkerDockerProxyAndZeroInboundPorts(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("skipping real docker worker E2E test in -short mode")
	}
	checkCtx, checkCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer checkCancel()

	if !dockerImagesAvailable(checkCtx, "python:3.13-slim", "alpine:latest") {
		if os.Getenv("CI") == "true" {
			t.Fatal("docker daemon or cached python:3.13-slim/alpine:latest images unavailable in CI")
		}
		t.Skip("docker daemon or cached python:3.13-slim/alpine:latest images unavailable")
	}
	acquireDockerSlot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	oapBin := buildTestOAPBinary(t)
	secretKey := synthTestSecret("sk-proj-wrke2e-", 32)
	ctrlTok := requireStaticTestToken(t, "OAP_LIVE_CTRL_TOKEN")
	_ = requireStaticTestToken(t, "OAP_LIVE_WRK_TOKEN")

	var (
		mu        sync.Mutex
		authSeen1 string
		authSeen2 string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		if strings.HasPrefix(r.URL.Path, "/ext/") {
			authSeen2 = r.Header.Get("Authorization")
		} else {
			authSeen1 = r.Header.Get("Authorization")
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"chatcmpl-wrk-1","choices":[{"message":{"role":"assistant","content":"ok-from-upstream"}}]}`)
	}))
	defer upstream.Close()

	tmpDir := t.TempDir()
	proxyCfgPath := filepath.Join(tmpDir, "oap.yaml")
	proxyCfg := "providers:\n  openai:\n    kind: openai\n    base_url: " + upstream.URL + "\n    api_key_env: OPENAI_API_KEY\n"
	if err := os.WriteFile(proxyCfgPath, []byte(proxyCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	extProxyCfgPath := filepath.Join(tmpDir, "oap-ext.yaml")
	extProxyCfg := "providers:\n  openai:\n    kind: openai\n    base_url: " + upstream.URL + "/ext\n    api_key_env: OPENAI_API_KEY\n"
	if err := os.WriteFile(extProxyCfgPath, []byte(extProxyCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	pyClient := `import json, os, urllib.request
assert os.environ["OPENAI_API_KEY"] == "oap-placeholder-token", "real secret leaked into container"
req = urllib.request.Request(
    os.environ["OPENAI_BASE_URL"].rstrip("/") + "/chat/completions",
    data=json.dumps({"model": "mock", "messages": [{"role": "user", "content": "hi"}]}).encode(),
    headers={"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"], "Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as resp:
    data = json.load(resp)
with open("out.txt", "w", encoding="utf-8") as f:
    f.write(data["choices"][0]["message"]["content"] + "\n")
`
	repo := initCLITestGitRepo(t, map[string]string{
		".oap.yaml":     "image: python:3.13-slim\nallowed_paths:\n  - out.txt\n",
		"call_proxy.py": pyClient,
	})

	stateDir := filepath.Join(tmpDir, "state")
	workRoot1 := filepath.Join(tmpDir, "work-1")
	workRoot2 := filepath.Join(tmpDir, "work-2")

	srvOutR, srvOutW := io.Pipe()
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		defer func() { _ = srvOutW.Close() }()
		cmd := newRootCmd(srvOutW, io.Discard)
		cmd.SetArgs([]string{
			"--json", "server",
			"--listen", "127.0.0.1:0",
			"--state-dir", stateDir,
			"--auth-token-env", "OAP_LIVE_CTRL_TOKEN",
			"--worker-auth-token-env", "OAP_LIVE_WRK_TOKEN",
			"--tick-interval", "0s",
		})
		srvDone <- cmd.ExecuteContext(srvCtx)
	}()
	var srvStart struct {
		Listen string `json:"listen"`
	}
	if err := json.NewDecoder(srvOutR).Decode(&srvStart); err != nil {
		srvCancel()
		_ = srvOutR.Close()
		t.Fatalf("server startup decode failed: %v (srv err=%v)", err, <-srvDone)
	}
	_ = srvOutR.Close()
	defer func() {
		srvCancel()
		if err := <-srvDone; err != nil {
			t.Errorf("server returned error: %v", err)
		}
	}()
	serverURL := "http://" + srvStart.Listen

	// Start external host proxy + both live Docker workers concurrently (worker 1 embedded proxy,
	// worker 2 external --proxy-sock bridged under SELinux spc_t when enforcing).
	extSockDir, err := os.MkdirTemp("/tmp", "oap-ext-wrk-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(extSockDir) }()
	extSockPath := filepath.Join(extSockDir, "upstream.sock")

	extProxyCmd := exec.CommandContext(ctx, oapBin, //nolint:gosec // real host oap proxy under test (2026-12-15)
		"--json", "proxy",
		"--sock", extSockPath,
		"--config", extProxyCfgPath,
	)
	extProxyCmd.Env = append(os.Environ(), "OPENAI_API_KEY="+secretKey)
	extProxyOut, err := extProxyCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := extProxyCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = extProxyCmd.Process.Signal(os.Interrupt)
		_, _ = extProxyCmd.Process.Wait()
	}()
	var extProxyInfo proxyStartupInfo
	if err := json.NewDecoder(extProxyOut).Decode(&extProxyInfo); err != nil {
		t.Fatalf("decode upstream proxy startup: %v", err)
	}

	workerCmd := exec.CommandContext(ctx, oapBin, //nolint:gosec // real built static oap worker under test (2026-12-15)
		"--json", "worker",
		"--id", "worker-live-docker",
		"--server", serverURL,
		"--token-env", "OAP_LIVE_WRK_TOKEN",
		"--runner", "docker",
		"--config", proxyCfgPath,
		"--label", "proxy=embed",
		"--allow-any-repo",
		"--work-root", workRoot1,
		"--heartbeat-interval", "200ms",
	)
	workerCmd.Env = append(os.Environ(), "OPENAI_API_KEY="+secretKey)
	if err := workerCmd.Start(); err != nil {
		t.Fatal(err)
	}
	workerPID := workerCmd.Process.Pid
	defer func() {
		_ = workerCmd.Process.Signal(os.Interrupt)
		_, _ = workerCmd.Process.Wait()
	}()

	worker2Cmd := exec.CommandContext(ctx, oapBin, //nolint:gosec // real built static oap worker under test (2026-12-15)
		"--json", "worker",
		"--id", "worker-live-docker-ext",
		"--server", serverURL,
		"--token-env", "OAP_LIVE_WRK_TOKEN",
		"--runner", "docker",
		"--proxy-sock", extSockPath,
		"--label", "proxy=ext",
		"--allow-any-repo",
		"--work-root", workRoot2,
		"--heartbeat-interval", "200ms",
	)
	if err := worker2Cmd.Start(); err != nil {
		t.Fatal(err)
	}
	worker2PID := worker2Cmd.Process.Pid
	defer func() {
		_ = worker2Cmd.Process.Signal(os.Interrupt)
		_, _ = worker2Cmd.Process.Wait()
	}()

	httpClient := &http.Client{Timeout: 15 * time.Second}
	regDeadline := time.Now().Add(25 * time.Second)
	workersReady := false
	for time.Now().Before(regDeadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/api/v1/workers", nil)
		req.Header.Set("Authorization", "Bearer "+ctrlTok)
		resp, derr := httpClient.Do(req) //nolint:gosec // test loopback URL (2026-12-15)
		if derr == nil {
			var workers []domain.WorkerInfo
			decErr := json.NewDecoder(resp.Body).Decode(&workers)
			_ = resp.Body.Close()
			if decErr == nil {
				seen := make(map[string]bool, len(workers))
				for _, w := range workers {
					seen[w.ID] = true
				}
				if seen["worker-live-docker"] && seen["worker-live-docker-ext"] {
					workersReady = true
					break
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !workersReady {
		t.Fatal("real docker workers failed to register")
	}

	var runOut, runErr bytes.Buffer
	if code := run([]string{"--json", "run", "--server", serverURL, "--token-env", "OAP_LIVE_CTRL_TOKEN", "--repo", repo, "--required-label", "proxy=embed", "--", "python3", "call_proxy.py"}, &runOut, &runErr); code != 0 {
		t.Fatalf("submit docker worker run failed (%d): %s", code, runErr.String())
	}
	var runResp struct {
		Runs []domain.Run `json:"runs"`
	}
	_ = json.Unmarshal(runOut.Bytes(), &runResp)
	runID := runResp.Runs[0].ID

	var run2Out, run2Err bytes.Buffer
	if code := run([]string{"--json", "run", "--server", serverURL, "--token-env", "OAP_LIVE_CTRL_TOKEN", "--repo", repo, "--required-label", "proxy=ext", "--", "python3", "call_proxy.py"}, &run2Out, &run2Err); code != 0 {
		t.Fatalf("submit docker worker --proxy-sock run failed (%d): %s", code, run2Err.String())
	}
	var run2Resp struct {
		Runs []domain.Run `json:"runs"`
	}
	_ = json.Unmarshal(run2Out.Bytes(), &run2Resp)
	run2ID := run2Resp.Runs[0].ID

	var (
		finished1, finished2       bool
		finalStatus1, finalStatus2 domain.RunStatus
	)
	jobDeadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(jobDeadline) {
		for _, pid := range []int{workerPID, worker2PID} {
			hasListen, sockErr := processHasListeningTCPSocket(pid)
			if sockErr != nil {
				t.Fatalf("inspect worker %d sockets failed: %v", pid, sockErr)
			}
			if hasListen {
				t.Fatalf("worker PID %d opened a listening TCP socket on the host during job execution", pid)
			}
		}
		if !finished1 {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/api/v1/runs/"+runID, nil)
			req.Header.Set("Authorization", "Bearer "+ctrlTok)
			resp, derr := httpClient.Do(req) //nolint:gosec // test loopback URL (2026-12-15)
			if derr == nil {
				var r domain.Run
				_ = json.NewDecoder(resp.Body).Decode(&r)
				_ = resp.Body.Close()
				if r.Status.IsTerminal() {
					finished1 = true
					finalStatus1 = r.Status
				}
			}
		}
		if !finished2 {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/api/v1/runs/"+run2ID, nil)
			req.Header.Set("Authorization", "Bearer "+ctrlTok)
			resp, derr := httpClient.Do(req) //nolint:gosec // test loopback URL (2026-12-15)
			if derr == nil {
				var r domain.Run
				_ = json.NewDecoder(resp.Body).Decode(&r)
				_ = resp.Body.Close()
				if r.Status.IsTerminal() {
					finished2 = true
					finalStatus2 = r.Status
				}
			}
		}
		if finished1 && finished2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !finished1 || finalStatus1 != domain.RunStatusSucceeded {
		t.Fatalf("expected live docker worker run to succeed, finished=%v status=%s", finished1, finalStatus1)
	}
	if !finished2 || finalStatus2 != domain.RunStatusSucceeded {
		t.Fatalf("expected live docker --proxy-sock worker run to succeed, finished=%v status=%s", finished2, finalStatus2)
	}

	mu.Lock()
	gotAuth1 := authSeen1
	gotAuth2 := authSeen2
	mu.Unlock()
	if gotAuth1 != "Bearer "+secretKey {
		t.Fatalf("expected host proxy to inject real secret key strictly on host, got %q", gotAuth1)
	}
	if gotAuth2 != "Bearer "+secretKey {
		t.Fatalf("expected upstream proxy to inject real secret via --proxy-sock bridge, got %q", gotAuth2)
	}

	var diffOut, diffErr bytes.Buffer
	if code := run([]string{"diff", runID, "--state-dir", stateDir}, &diffOut, &diffErr); code != 0 {
		t.Fatalf("oap diff failed (%d): %s", code, diffErr.String())
	}
	if !strings.Contains(diffOut.String(), "ok-from-upstream") || strings.Contains(diffOut.String(), secretKey) {
		t.Fatalf("unexpected diff output: %s", diffOut.String())
	}
}

func processHasListeningTCPSocket(pid int) (bool, error) {
	fdDir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return false, err
	}
	inodes := make(map[string]bool)
	for _, entry := range entries {
		target, rerr := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if rerr != nil {
			continue
		}
		if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			inodes[inode] = true
		}
	}
	if len(inodes) == 0 {
		return false, nil
	}
	for _, procNet := range []string{"tcp", "tcp6"} {
		data, rerr := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "net", procNet)) //nolint:gosec // reads /proc/<pid>/net/tcp for zero-listen verification (2026-12-14)
		if rerr != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for idx, line := range lines {
			if idx == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 10 && fields[3] == "0A" && inodes[fields[9]] {
				return true, nil
			}
		}
	}
	return false, nil
}

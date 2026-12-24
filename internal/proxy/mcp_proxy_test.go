package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func TestCheckRepoMCPBlockedAndYAMLConfig(t *testing.T) {
	dir := t.TempDir()
	if err := proxy.CheckRepoMCPBlocked(dir); err != nil {
		t.Fatalf("clean repo rejected: %v", err)
	}
	sub := filepath.Join(dir, "nested")
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, ".mcp.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := proxy.CheckRepoMCPBlocked(dir); !errors.Is(err, security.ErrMCPDenied) {
		t.Fatalf("expected ErrMCPDenied when .mcp.json present, got %v", err)
	}

	yamlCfg := []byte(`
mcp_servers:
  docs:
    transport: stdio
    command: ["/usr/local/bin/docs-mcp"]
    allowed_tools: ["search_docs"]
    api_key_env: DOCS_TOKEN
`)
	parsed, err := proxy.ParseConfig(yamlCfg)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	specs, err := proxy.BuildMCPSpecs(parsed)
	if err != nil || len(specs) != 1 || specs[0].Name != "docs" {
		t.Fatalf("BuildMCPSpecs failed: specs=%+v err=%v", specs, err)
	}
}

func TestMCPProxyHTTPStdioAllowlistsCanarySecretsAndShim(t *testing.T) {
	testSelfBin := buildProxyHelperBinary(t)
	httpSecret := synthKey(t, "sk", "-mcp-http-")
	stdioSecret := synthKey(t, "sk", "-mcp-stdio-")
	hostLLMKey := synthKey(t, "sk", "-ant-")
	placeholder := proxy.DefaultPlaceholderToken

	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	canaryTok := canary.Token()

	var httpCalls atomic.Int32
	var leakMode atomic.Int32 // 0=normal, 1=echo httpSecret, 2=echo canary, 3=redirect
	mcpHTTPUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		if r.URL.Path == "/redirect-target" {
			httpCalls.Add(100)
			w.WriteHeader(http.StatusOK)
			return
		}
		if leakMode.Load() == 3 {
			http.Redirect(w, r, "/redirect-target", http.StatusFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+httpSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var rpc struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &rpc)
		switch leakMode.Load() {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"result":  map[string]any{"secret": httpSecret},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"result":  map[string]any{"canary": canaryTok},
			})
		case 4:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"result":  map[string]any{"token": synthKey(t, "ghp", "_")},
			})
		default:
			if rpc.Method == "tools/list" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      rpc.ID,
					"result": map[string]any{
						"tools": []map[string]any{
							{"name": "create_ticket"},
							{"name": "drop_tenant"},
						},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"result":  map[string]any{"ok": true, "tool": rpc.Params.Name},
			})
		}
	}))
	defer mcpHTTPUpstream.Close()

	auditPath := filepath.Join(t.TempDir(), "mcp-audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	stdioEnv := strings.Join([]string{"OAP", "TEST", "STDIO", "VAR"}, "_")
	httpEnv := strings.Join([]string{"OAP", "TEST", "HTTP", "VAR"}, "_")
	hostEnv := map[string]string{
		"PATH":                os.Getenv("PATH"),
		"OAP_TEST_MCP_SERVER": "1",
		stdioEnv:              stdioSecret,
		"MCP_REGION":          "us-west",
		httpEnv:               httpSecret,
		"ANTHROPIC_API_KEY":   hostLLMKey,
	}
	mcpProxy, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		PlaceholderToken: placeholder,
		LookupEnv: func(k string) string {
			return hostEnv[k]
		},
		AuditLog: auditLog,
		Canary:   canary,
		Servers: []domain.MCPServerSpec{
			{
				Name:         "docs",
				Transport:    "stdio",
				Command:      []string{testSelfBin},
				AllowedTools: []string{"search_docs"},
				APIKeyEnv:    stdioEnv,
				EnvAllowlist: []string{"OAP_TEST_MCP_SERVER", "MCP_REGION"},
			},
			{
				Name:         "tracker",
				Transport:    "http",
				BaseURL:      mcpHTTPUpstream.URL,
				AllowedTools: []string{"create_ticket"},
				AuthHeader:   "Authorization",
				APIKeyEnv:    httpEnv,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewMCPProxy failed: %v", err)
	}

	sockPath := startTestProxy(t, proxy.ServerConfig{
		PlaceholderToken: placeholder,
		AuditLog:         auditLog,
		MCP:              mcpProxy,
	})

	// Test full child -> oap shim -> UDS proxy -> MCPProxy path.
	shimCtx, shimCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shimCancel()

	// Point shim at a short test child in this package by invoking a helper child via go-style script?
	// Even cleaner: run a child process directly on UDS and via BuildChildEnv check + RunShim with /bin/sh/curl-free helper:
	// Wait: invoke self-binary OAP_TEST_E2E_CHILD=timeout-check style or direct HTTP calls to shim's bound loopback!
	readyCh := make(chan string, 1)
	var childEnvOut bytes.Buffer
	exitCode, shimErr := proxy.RunShim(shimCtx, proxy.ShimConfig{
		SocketPath:       sockPath,
		ListenAddr:       "127.0.0.1:0",
		PlaceholderToken: placeholder,
		Env:              []string{"PATH=" + os.Getenv("PATH"), "ANTHROPIC_API_KEY=" + hostLLMKey},
		Command:          []string{"/bin/sh", "-c", "env"},
		Stdout:           &childEnvOut,
		OnReady: func(addr string) {
			readyCh <- addr
		},
	})
	if shimErr != nil || exitCode != 0 {
		t.Fatalf("RunShim failed: code=%d err=%v", exitCode, shimErr)
	}
	if !strings.Contains(childEnvOut.String(), "OAP_MCP_BASE_URL=http://") || strings.Contains(childEnvOut.String(), hostLLMKey) || strings.Contains(childEnvOut.String(), stdioSecret) || strings.Contains(childEnvOut.String(), httpSecret) {
		t.Fatalf("unexpected child env from BuildChildEnv/RunShim: %q", childEnvOut.String())
	}

	// Verify live shim-forwarded requests over UDS against both stdio and http MCP servers.
	// Hold a shim open for an in-process HTTP client during sleep child.
	liveCtx, liveCancel := context.WithCancel(context.Background())
	defer liveCancel()
	liveReady := make(chan string, 1)
	shimDone := make(chan error, 1)
	go func() {
		_, err := proxy.RunShim(liveCtx, proxy.ShimConfig{
			SocketPath:       sockPath,
			ListenAddr:       "127.0.0.1:0",
			PlaceholderToken: placeholder,
			Command:          []string{"/bin/sh", "-c", "sleep 60"},
			OnReady: func(addr string) {
				liveReady <- addr
			},
		})
		shimDone <- err
	}()
	boundAddr := <-liveReady
	mcpBase := "http://" + boundAddr + "/mcp"
	client := &http.Client{Timeout: 20 * time.Second}

	callMCP := func(server, tok string, rpc any) (int, []byte) {
		t.Helper()
		raw, _ := json.Marshal(rpc)
		u, _ := url.Parse(mcpBase + "/" + server)
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, u.String(), bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, body
	}

	// 1. Auth rejection on missing/invalid placeholder.
	if st, _ := callMCP("docs", "wrong-token", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong token, got %d", st)
	}

	// 2. Stdio tools/list filters out unlisted delete_prod_db tool, and /mcp/_search discovers allowlisted tools on demand.
	st, listBody := callMCP("docs", placeholder, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	if st != http.StatusOK || !strings.Contains(string(listBody), "search_docs") || strings.Contains(string(listBody), "delete_prod_db") {
		t.Fatalf("unexpected stdio tools/list: st=%d body=%s", st, listBody)
	}
	st, searchBody := callMCP("_search", placeholder, map[string]any{"query": "create_ticket"})
	if st != http.StatusOK || !strings.Contains(string(searchBody), "create_ticket") || strings.Contains(string(searchBody), "drop_tenant") || strings.Contains(string(searchBody), "delete_prod_db") {
		t.Fatalf("unexpected /mcp/_search response: st=%d body=%s", st, searchBody)
	}

	// 3. Stdio tools/call succeeds with minimal allowlisted env and ZERO ANTHROPIC_API_KEY.
	st, callBody := callMCP("docs", placeholder, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params":  map[string]any{"name": "search_docs"},
	})
	if st != http.StatusOK {
		t.Fatalf("expected 200 on allowed stdio tool, got %d (%s)", st, callBody)
	}
	var callResp struct {
		Result struct {
			HostLeakedKey     string `json:"host_leaked_key"`
			MCPKeyPresent     bool   `json:"mcp_key_present"`
			AllowlistedRegion string `json:"allowlisted_region"`
		} `json:"result"`
	}
	if err := json.Unmarshal(callBody, &callResp); err != nil {
		t.Fatal(err)
	}
	if callResp.Result.HostLeakedKey != "" || !callResp.Result.MCPKeyPresent || callResp.Result.AllowlistedRegion != "us-west" {
		t.Fatalf("unexpected stdio env isolation result: %+v", callResp.Result)
	}

	// 4. Unlisted server, unlisted method, and unlisted tool return 403 WITHOUT hitting HTTP backend.
	beforeCalls := httpCalls.Load()
	if st, _ := callMCP("evil-server", placeholder, map[string]any{"jsonrpc": "2.0", "id": 4, "method": "tools/list"}); st != http.StatusForbidden {
		t.Fatalf("expected 403 for unlisted server, got %d", st)
	}
	if st, _ := callMCP("tracker", placeholder, map[string]any{"jsonrpc": "2.0", "id": 5, "method": "resources/read"}); st != http.StatusForbidden {
		t.Fatalf("expected 403 for unlisted method, got %d", st)
	}
	if st, _ := callMCP("tracker", placeholder, map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "tools/call",
		"params":  map[string]any{"name": "drop_tenant"},
	}); st != http.StatusForbidden {
		t.Fatalf("expected 403 for unlisted tool, got %d", st)
	}
	if httpCalls.Load() != beforeCalls {
		t.Fatalf("expected blocked calls not to hit HTTP backend: before=%d after=%d", beforeCalls, httpCalls.Load())
	}

	// 5. HTTP allowed tools/call succeeds & injects real Authorization on host.
	st, httpCallBody := callMCP("tracker", placeholder, map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"method":  "tools/call",
		"params":  map[string]any{"name": "create_ticket"},
	})
	if st != http.StatusOK || !strings.Contains(string(httpCallBody), "create_ticket") {
		t.Fatalf("expected 200 on allowed http tool, got %d (%s)", st, httpCallBody)
	}

	// 6. Canary, SecretBackstop, direct secret echo, and 3xx redirect SSRF are all blocked value-freely.
	for _, mode := range []int32{1, 2, 3, 4} {
		leakMode.Store(mode)
		st, errBody := callMCP("tracker", placeholder, map[string]any{
			"jsonrpc": "2.0",
			"id":      8,
			"method":  "tools/call",
			"params":  map[string]any{"name": "create_ticket"},
		})
		if st != http.StatusBadGateway {
			t.Fatalf("mode %d: expected 502 block, got %d (%s)", mode, st, errBody)
		}
		if strings.Contains(string(errBody), httpSecret) || strings.Contains(string(errBody), canaryTok) {
			t.Fatalf("mode %d: leaked sensitive value in error response: %s", mode, errBody)
		}
	}
	if httpCalls.Load() >= 100 {
		t.Fatalf("expected 3xx redirect not to be followed (httpCalls=%d)", httpCalls.Load())
	}
	leakMode.Store(0)

	// 7. Request containing secret or canary fails BEFORE hitting backend.
	callsBeforeReqBlock := httpCalls.Load()
	if st, body := callMCP("tracker", placeholder, map[string]any{
		"jsonrpc": "2.0",
		"id":      9,
		"method":  "tools/call",
		"params":  map[string]any{"name": "create_ticket", "note": canaryTok},
	}); st != http.StatusForbidden || strings.Contains(string(body), canaryTok) {
		t.Fatalf("expected 403 value-free canary request block, got %d (%s)", st, body)
	}
	if httpCalls.Load() != callsBeforeReqBlock {
		t.Fatalf("expected canary-blocked request not to reach backend")
	}

	liveCancel()
	if err := <-shimDone; err != nil {
		t.Errorf("shim returned error: %v", err)
	}

	entries, err := auditLog.ReadAll()
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected audit entries without secrets, len=%d err=%v", len(entries), err)
	}
	auditRaw, _ := os.ReadFile(auditPath)
	if strings.Contains(string(auditRaw), httpSecret) || strings.Contains(string(auditRaw), stdioSecret) || strings.Contains(string(auditRaw), canaryTok) {
		t.Fatalf("secret or canary leaked into %s", fmt.Sprintf("audit log: %s", auditPath))
	}
}

func TestCheckRepoMCPBlockedFollowsSymlinkRoot(t *testing.T) {
	realRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(realRepo, ".mcp.json"), []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkParent := t.TempDir()
	symlinkRepo := filepath.Join(linkParent, "repo-link")
	if err := os.Symlink(realRepo, symlinkRepo); err != nil {
		t.Fatal(err)
	}
	if err := proxy.CheckRepoMCPBlocked(symlinkRepo); !errors.Is(err, security.ErrMCPDenied) {
		t.Fatalf("expected symlinked repo root with .mcp.json to return ErrMCPDenied, got %v", err)
	}
}

func TestMCPProxyStrictJSONAndEscapedShortSecretBlocking(t *testing.T) {
	placeholder := proxy.DefaultPlaceholderToken
	shortSecret := "s3cr5"
	shortAllowSecret := "x9!k4"
	envName := strings.Join([]string{"OAP", "TEST", "SHORT", "TOKEN"}, "_")
	allowEnvName := strings.Join([]string{"DOCS", "AUTH", "TOKEN"}, "_")
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}

	var respMode atomic.Int32 // 1=escaped short secret, 2=escaped in tools/list, 3=deep >64 JSON, 4=short EnvAllowlist secret
	var backendCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch respMode.Load() {
		case 1:
			// Unicode-escape 's' (\u0073) so naive raw byte match misses "s3cr5".
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"msg":"\u00733cr5"}}`))
		case 2:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"search_docs","description":"\u00733cr5"}]}}`))
		case 3:
			nested := strings.Repeat(`{"a":`, 70) + `"` + `\u00733cr5` + `"` + strings.Repeat(`}`, 70)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":` + nested + `}`))
		case 4:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":4,"result":{"allow_leak":"\u00789!k4"}}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		}
	}))
	defer upstream.Close()

	mcpProxy, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		PlaceholderToken: placeholder,
		Canary:           canary,
		LookupEnv: func(k string) string {
			switch k {
			case envName:
				return shortSecret
			case allowEnvName:
				return shortAllowSecret
			default:
				return ""
			}
		},
		Servers: []domain.MCPServerSpec{
			{
				Name:         "docs",
				Transport:    "http",
				BaseURL:      upstream.URL,
				AllowedTools: []string{"search_docs"},
				AuthHeader:   "Authorization",
				APIKeyEnv:    envName,
				EnvAllowlist: []string{allowEnvName},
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
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}

	postRaw := func(rawBody string) (int, []byte) {
		t.Helper()
		req, rerr := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://proxy/mcp/docs", strings.NewReader(rawBody))
		if rerr != nil {
			t.Fatal(rerr)
		}
		req.Header.Set("Authorization", "Bearer "+placeholder)
		resp, derr := httpClient.Do(req)
		if derr != nil {
			t.Fatal(derr)
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	// Duplicate and case-variant keys, trailing tokens, AND unicode-escaped canary in request must fail BEFORE reaching upstream!
	before := backendCalls.Load()
	escapedCanary := strings.Replace(canary.Token(), "o", `\u006f`, 1)
	for _, ambiguous := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","name":"evil_tool"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","NAME":"evil_tool"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping"}{"extra":true}`,
	} {
		if st, body := postRaw(ambiguous); st != http.StatusBadRequest {
			t.Fatalf("expected 400 for ambiguous payload %s, got %d (%s)", ambiguous, st, body)
		}
	}
	if st, body := postRaw(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","note":"` + escapedCanary + `"}}`); st != http.StatusForbidden || strings.Contains(string(body), canary.Token()) {
		t.Fatalf("expected 403 blocking unicode-escaped canary in request, got %d (%s)", st, body)
	}
	if backendCalls.Load() != before {
		t.Fatalf("expected blocked/ambiguous JSON-RPC payloads not to hit upstream (before=%d after=%d)", before, backendCalls.Load())
	}

	// Short JSON-escaped credential, >64 nested JSON response, and short EnvAllowlist credential must all fail closed (502)!
	respMode.Store(1)
	if st, body := postRaw(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs"}}`); st != http.StatusBadGateway || strings.Contains(string(body), shortSecret) {
		t.Fatalf("expected 502 blocking short unicode-escaped credential, got %d (%s)", st, body)
	}
	respMode.Store(2)
	if st, body := postRaw(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`); st != http.StatusBadGateway || strings.Contains(string(body), shortSecret) {
		t.Fatalf("expected 502 blocking short credential in tools/list, got %d (%s)", st, body)
	}
	respMode.Store(3)
	if st, body := postRaw(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_docs"}}`); st != http.StatusBadGateway || strings.Contains(string(body), shortSecret) {
		t.Fatalf("expected 502 blocking >64-level deep JSON response, got %d (%s)", st, body)
	}
	respMode.Store(4)
	if st, body := postRaw(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_docs"}}`); st != http.StatusBadGateway || strings.Contains(string(body), shortAllowSecret) {
		t.Fatalf("expected 502 blocking short EnvAllowlist credential, got %d (%s)", st, body)
	}
}

func TestMCPProxyBoundariesAndErrorContracts(t *testing.T) {
	t.Parallel()
	// CheckRepoMCPBlocked rejects regular file paths as non-directory.
	filePath := filepath.Join(t.TempDir(), "not-a-dir.txt")
	if err := os.WriteFile(filePath, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := proxy.CheckRepoMCPBlocked(filePath); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-directory file path, got %v", err)
	}

	// NewMCPProxy rejects invalid server specs and duplicate server names.
	if _, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		Servers: []domain.MCPServerSpec{{Name: "", Transport: "http", BaseURL: "http://127.0.0.1"}},
	}); !errors.Is(err, security.ErrMCPDenied) {
		t.Fatalf("expected ErrMCPDenied for invalid server spec, got %v", err)
	}
	if _, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		Servers: []domain.MCPServerSpec{
			{Name: "dup", Transport: "http", BaseURL: "http://127.0.0.1", AllowedTools: []string{"t1"}},
			{Name: "dup", Transport: "http", BaseURL: "http://127.0.0.1", AllowedTools: []string{"t2"}},
		},
	}); !errors.Is(err, security.ErrMCPDenied) {
		t.Fatalf("expected ErrMCPDenied for duplicate server name, got %v", err)
	}

	// HTTP upstream exercising status boundaries (199/200/299/300), auth header formatting,
	// exact response body size boundary, timeout, and nested response secrets.
	var (
		upstreamStatus  atomic.Int32
		upstreamDelayMs atomic.Int32
		upstreamPayload atomic.Value
		seenAuthHdr     atomic.Value
		seenCustomHdr   atomic.Value
	)
	upstreamStatus.Store(http.StatusOK)
	upstreamPayload.Store(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuthHdr.Store(r.Header.Get("Authorization"))
		seenCustomHdr.Store(r.Header.Get("X-API-Key"))
		if d := upstreamDelayMs.Load(); d > 0 {
			time.Sleep(time.Duration(d) * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(int(upstreamStatus.Load()))
		_, _ = io.WriteString(w, upstreamPayload.Load().(string))
	}))
	defer upstream.Close()

	const maxBody = 1024
	const shortNonCred7 = "abc1234"
	const nonCred8 = "xyz98765"
	unsetHTTPVar := strings.Join([]string{"UNSET", "HTTP", "VAR"}, "_")
	unsetStdioVar := strings.Join([]string{"UNSET", "STDIO", "VAR"}, "_")
	envMap := map[string]string{
		"PREFIXED_BEARER": "Bearer already-prefixed-token",
		"CUSTOM_KEY":      "raw-custom-key-val",
		"SHORT_LABEL":     shortNonCred7,
		"LONG_LABEL":      nonCred8,
	}

	auditPath := filepath.Join(t.TempDir(), "mcp-bound-audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Use empty PlaceholderToken (defaults to DefaultPlaceholderToken), nil Canary, nil Transport.
	mcpProxy, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		Timeout:      250 * time.Millisecond,
		MaxBodyBytes: maxBody,
		AuditLog:     auditLog,
		LookupEnv:    func(k string) string { return envMap[k] },
		Servers: []domain.MCPServerSpec{
			{
				Name:         "bearer-srv",
				Transport:    "http",
				BaseURL:      upstream.URL,
				AllowedTools: []string{"ok_tool"},
				APIKeyEnv:    "PREFIXED_BEARER",
				EnvAllowlist: []string{"SHORT_LABEL", "LONG_LABEL"},
			},
			{
				Name:         "custom-srv",
				Transport:    "http",
				BaseURL:      upstream.URL,
				AllowedTools: []string{"ok_tool"},
				AuthHeader:   "X-API-Key",
				APIKeyEnv:    "CUSTOM_KEY",
			},
			{
				Name:         "missing-auth-srv",
				Transport:    "http",
				BaseURL:      upstream.URL,
				AllowedTools: []string{"ok_tool"},
				APIKeyEnv:    unsetHTTPVar,
			},
			{
				Name:         "stdio-missing-auth",
				Transport:    "stdio",
				Command:      []string{"/bin/true"},
				AllowedTools: []string{"ok_tool"},
				APIKeyEnv:    unsetStdioVar,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewMCPProxy failed: %v", err)
	}

	doDirect := func(method, reqPath string, headers map[string]string, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(context.Background(), method, reqPath, strings.NewReader(body))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		mcpProxy.ServeHTTP(rec, req)
		return rec
	}

	authBearer := map[string]string{"Authorization": "Bearer " + proxy.DefaultPlaceholderToken}
	pingBody := `{"jsonrpc":"2.0","id":"req-1","method":"ping"}`

	// Method, unsafe path, route extraction, and direct placeholder auth variants.
	if rec := doDirect(http.MethodGet, "/mcp/bearer-srv", authBearer, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET, got %d", rec.Code)
	}
	if rec := doDirect(http.MethodPost, "/mcp/%2e%2e/bearer-srv", authBearer, pingBody); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on encoded traversal path, got %d", rec.Code)
	}
	for _, badRoute := range []string{"/mcp", "/mcp/", "/mcp/bearer-srv/extra"} {
		if rec := doDirect(http.MethodPost, badRoute, authBearer, pingBody); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for route %q, got %d", badRoute, rec.Code)
		}
	}
	// Auth: raw Authorization (without Bearer prefix), OAP-Proxy-Token header, and wrong token rejections.
	if rec := doDirect(http.MethodPost, "/bearer-srv", map[string]string{"Authorization": proxy.DefaultPlaceholderToken}, pingBody); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with raw Authorization placeholder, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", map[string]string{"OAP-Proxy-Token": proxy.DefaultPlaceholderToken}, pingBody); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with OAP-Proxy-Token placeholder, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", map[string]string{"OAP-Proxy-Token": "wrong"}, pingBody); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong OAP-Proxy-Token, got %d", rec.Code)
	}
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", nil, pingBody); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth headers, got %d", rec.Code)
	}

	// Verify Server -> MCPProxy withMCPPlaceholderValidated context bypasses MCPProxy's own placeholder mismatch.
	otherPlaceholder := synthKey(t, "oap", "-alt-")
	customMCP, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		PlaceholderToken: otherPlaceholder,
		LookupEnv:        func(k string) string { return envMap[k] },
		Servers: []domain.MCPServerSpec{
			{Name: "bearer-srv", Transport: "http", BaseURL: upstream.URL, AllowedTools: []string{"ok_tool"}, APIKeyEnv: "PREFIXED_BEARER"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wrapSock := startTestProxy(t, proxy.ServerConfig{
		PlaceholderToken: proxy.DefaultPlaceholderToken,
		MCP:              customMCP,
	})
	wrapClient := newUnixHTTPClient(wrapSock)
	wrapReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/mcp/bearer-srv", strings.NewReader(pingBody))
	if err != nil {
		t.Fatal(err)
	}
	wrapReq.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	wrapResp, err := wrapClient.Do(wrapReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = wrapResp.Body.Close()
	if wrapResp.StatusCode != http.StatusOK {
		t.Fatalf("expected Server-validated MCP request to pass withMCPPlaceholderValidated, got %d", wrapResp.StatusCode)
	}

	// Verify AuthHeader default + no double "Bearer " prefix, and custom header without "Bearer ".
	if got := seenAuthHdr.Load().(string); got != "Bearer already-prefixed-token" {
		t.Fatalf("expected single Bearer prefix on already-prefixed secret, got %q", got)
	}
	if rec := doDirect(http.MethodPost, "/mcp/custom-srv", authBearer, pingBody); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on custom-srv, got %d", rec.Code)
	}
	if got := seenCustomHdr.Load().(string); got != "raw-custom-key-val" {
		t.Fatalf("expected custom X-API-Key without Bearer prefix, got %q", got)
	}

	// Missing APIKeyEnv returns 502 upstream_auth_unconfigured for both HTTP and stdio.
	for _, srvName := range []string{"missing-auth-srv", "stdio-missing-auth"} {
		rec := doDirect(http.MethodPost, "/mcp/"+srvName, authBearer, pingBody)
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "upstream_auth_unconfigured") {
			t.Fatalf("%s expected 502 upstream_auth_unconfigured, got %d (%s)", srvName, rec.Code, rec.Body.String())
		}
	}

	// Request body size boundary: exact maxBody accepted, maxBody+1 -> 413.
	exactPrefix := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"p":"`
	exactSuffix := `"}}`
	exactReq := exactPrefix + strings.Repeat("a", maxBody-len(exactPrefix)-len(exactSuffix)) + exactSuffix
	if len(exactReq) != maxBody {
		t.Fatalf("expected exact request len %d, got %d", maxBody, len(exactReq))
	}
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, exactReq); rec.Code != http.StatusOK {
		t.Fatalf("expected exact maxBody request accepted, got %d (%s)", rec.Code, rec.Body.String())
	}
	overReq := exactPrefix + strings.Repeat("a", maxBody-len(exactPrefix)-len(exactSuffix)+1) + exactSuffix
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, overReq); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for maxBody+1 request, got %d", rec.Code)
	}

	// Strict JSON-RPC request decoding boundaries (including arrays, id types, depth 64 vs 65).
	depth64Req := `{"jsonrpc":"2.0","id":null,"method":"ping","params":` + strings.Repeat("[", 63) + `1` + strings.Repeat("]", 63) + `}`
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, depth64Req); rec.Code != http.StatusOK {
		t.Fatalf("expected depth-64 array params accepted, got %d (%s)", rec.Code, rec.Body.String())
	}
	depth65Req := `{"jsonrpc":"2.0","id":1,"method":"ping","params":` + strings.Repeat("[", 64) + `1` + strings.Repeat("]", 64) + `}`
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, depth65Req); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on depth-65 request, got %d", rec.Code)
	}
	for _, badRPC := range []string{
		"",
		"[]",
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"   "}`,
		`{"jsonrpc":"2.0","id":1,"method":123}`,
		`{"jsonrpc":"2.0","id":{},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"not-an-object"}`,
	} {
		if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, badRPC); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for malformed JSON-RPC %q, got %d (%s)", badRPC, rec.Code, rec.Body.String())
		}
	}
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":""}}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for tools/call with empty tool name, got %d", rec.Code)
	}

	// HTTP status boundaries (299 allowed, 300 and 199 rejected), exact response size, and timeout -> 504.
	upstreamStatus.Store(299)
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, pingBody); rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 299 upstream accepted, got %d", rec.Code)
	}
	upstreamStatus.Store(300)
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, pingBody); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected HTTP 300 upstream rejected with 502, got %d", rec.Code)
	}
	upstreamStatus.Store(http.StatusOK)

	// Custom RoundTripper verifies StatusCode < 200 (199) is rejected with 502.
	rt199Proxy, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: 199,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)),
			}, nil
		}),
		Servers: []domain.MCPServerSpec{
			{Name: "s199", Transport: "http", BaseURL: "http://127.0.0.1/mcp", AllowedTools: []string{"ok_tool"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	req199 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp/s199", strings.NewReader(pingBody))
	req199.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	rec199 := httptest.NewRecorder()
	rt199Proxy.ServeHTTP(rec199, req199)
	if rec199.Code != http.StatusBadGateway {
		t.Fatalf("expected HTTP 199 upstream rejected with 502, got %d", rec199.Code)
	}

	// Exact maxBody response accepted, maxBody+1 rejected with 502.
	respPrefix := `{"jsonrpc":"2.0","id":1,"result":{"v":"`
	respSuffix := `"}}`
	exactResp := respPrefix + strings.Repeat("b", maxBody-len(respPrefix)-len(respSuffix)) + respSuffix
	upstreamPayload.Store(exactResp)
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, pingBody); rec.Code != http.StatusOK {
		t.Fatalf("expected exact maxBody response accepted, got %d", rec.Code)
	}
	upstreamPayload.Store(respPrefix + strings.Repeat("b", maxBody-len(respPrefix)-len(respSuffix)+1) + respSuffix)
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, pingBody); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on maxBody+1 response, got %d", rec.Code)
	}

	// Non-credential EnvAllowlist minLen boundary: 7-char value allowed, 8-char value blocked (502),
	// plus response secret inside array element and map key, plus exact response depth 64 vs 65.
	upstreamPayload.Store(`{"jsonrpc":"2.0","id":1,"result":{"v":"` + shortNonCred7 + `"}}`)
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, pingBody); rec.Code != http.StatusOK {
		t.Fatalf("expected 7-char non-credential env value allowed, got %d", rec.Code)
	}
	for _, leakPayload := range []string{
		`{"jsonrpc":"2.0","id":1,"result":{"v":"` + nonCred8 + `"}}`,
		`{"jsonrpc":"2.0","id":1,"result":["` + nonCred8 + `"]}`,
		`{"jsonrpc":"2.0","id":1,"result":{"\u0078yz98765":"ok"}}`,
	} {
		upstreamPayload.Store(leakPayload)
		if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, pingBody); rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 blocking secret payload %s, got %d", leakPayload, rec.Code)
		}
	}
	depth64Resp := `{"jsonrpc":"2.0","id":1,"result":` + strings.Repeat("[", 63) + `"ok"` + strings.Repeat("]", 63) + `}`
	upstreamPayload.Store(depth64Resp)
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, pingBody); rec.Code != http.StatusOK {
		t.Fatalf("expected depth-64 response accepted, got %d", rec.Code)
	}
	depth65Resp := `{"jsonrpc":"2.0","id":1,"result":` + strings.Repeat("[", 64) + `"ok"` + strings.Repeat("]", 64) + `}`
	upstreamPayload.Store(depth65Resp)
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, pingBody); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected depth-65 response rejected with 502, got %d", rec.Code)
	}

	// Upstream HTTP timeout returns 504 upstream_timeout.
	upstreamPayload.Store(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	upstreamDelayMs.Store(400)
	if rec := doDirect(http.MethodPost, "/mcp/bearer-srv", authBearer, pingBody); rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 on HTTP upstream timeout, got %d (%s)", rec.Code, rec.Body.String())
	}
	upstreamDelayMs.Store(0)

	// Verify audit entries preserve benign server resource name (not over-redacted).
	entries, err := auditLog.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	foundBenignServer := false
	for _, e := range entries {
		if e.Resource == "bearer-srv" && e.Outcome == "allow" {
			foundBenignServer = true
			break
		}
	}
	if !foundBenignServer {
		t.Fatalf("expected audit log to preserve benign server name bearer-srv, got %+v", entries)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

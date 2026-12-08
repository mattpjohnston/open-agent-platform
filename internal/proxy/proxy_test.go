package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const testAlphaNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func synthKey(t *testing.T, parts ...string) string {
	t.Helper()
	b := make([]byte, 28)
	max := big.NewInt(int64(len(testAlphaNum)))
	for i := range b {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			t.Fatalf("rand.Int failed: %v", err)
		}
		b[i] = testAlphaNum[idx.Int64()]
	}
	return strings.Join(parts, "") + string(b)
}

func shortSockPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "oap-")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "p.sock")
}

func newUnixHTTPClient(sockPath string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func startTestProxy(t *testing.T, cfg proxy.ServerConfig) string {
	t.Helper()
	if cfg.SocketPath == "" {
		cfg.SocketPath = shortSockPath(t)
	}
	srv, err := proxy.NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatalf("ListenAndServeInBackground failed: %v", err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		if werr := wait(); werr != nil {
			t.Errorf("proxy server wait returned error: %v", werr)
		}
	})
	return cfg.SocketPath
}

// TestMain handles optional subprocess execution for the mock external signer and E2E child.
func TestMain(m *testing.M) {
	switch {
	case os.Getenv("OAP_TEST_SIGNER_PLUGIN") == "1":
		os.Exit(runMockSignerHelper())
	case os.Getenv("OAP_TEST_E2E_CHILD") == "1":
		os.Exit(runE2EChildHelper())
	}
	os.Exit(m.Run())
}

func runMockSignerHelper() int {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return 2
	}
	var req struct {
		Protocol   string `json:"protocol"`
		Op         string `json:"op"`
		Provider   string `json:"provider"`
		Method     string `json:"method"`
		URL        string `json:"url"`
		BodySHA256 string `json:"body_sha256"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &req); err != nil {
		return 2
	}
	mode := os.Getenv("OAP_TEST_SIGNER_MODE")
	switch mode {
	case "bad-protocol":
		_, _ = fmt.Fprintln(os.Stdout, `{"protocol":"wrong.v0","headers":{"X-Sig":"abc"}}`)
		return 0
	case "bad-header":
		_, _ = fmt.Fprintln(os.Stdout, `{"protocol":"oap.plugin.v1","headers":{"Host":"evil.example"}}`)
		return 0
	case "plugin-error":
		_, _ = fmt.Fprintln(os.Stdout, `{"protocol":"oap.plugin.v1","error":"denied by policy"}`)
		return 0
	case "sleep":
		time.Sleep(500 * time.Millisecond)
		return 0
	}

	resp := map[string]any{
		"protocol": domain.PluginProtocol,
		"headers": map[string]string{
			"Authorization": "OAP-SIG " + os.Getenv("OAP_TEST_SIGNER_SECRET"),
			"X-Body-Hash":   req.BodySHA256,
		},
	}
	_ = json.NewEncoder(os.Stdout).Encode(resp)
	return 0
}

func TestRegistryValidation(t *testing.T) {
	reg := proxy.NewRegistry()
	p, err := proxy.NewAnthropicProvider(proxy.BuiltinConfig{APIKey: synthKey(t, "sk", "-ant-")})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(p); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if err := reg.Register(p); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected duplicate error, got %v", err)
	}
	bad, err := proxy.NewCustomProvider(proxy.CustomProviderConfig{
		Name:         "../bad",
		BaseURL:      "https://api.example.com",
		AllowedPaths: []string{"GET /v1/models"},
	})
	if bad != nil || !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected invalid provider name rejection, got %v", err)
	}
}

func TestBuiltinProvidersYAMLCustomAndSignerPlugin(t *testing.T) {
	anthropicKey := synthKey(t, "sk", "-ant-")
	openAIKey := synthKey(t, "sk", "-proj-")
	geminiKey := synthKey(t, "AI", "za")
	compatKey := synthKey(t, "sk", "-compat-")
	customKey := synthKey(t, "corp", "-")
	signerSecret := synthKey(t, "sig", "-")

	var upstreamMu sync.Mutex
	seen := make(map[string]http.Header)
	seenPaths := make(map[string]string)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamMu.Lock()
		seen[r.URL.Path] = r.Header.Clone()
		seenPaths[r.URL.Path] = r.URL.RawQuery
		upstreamMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "generateContent"):
			_, _ = w.Write([]byte(`{"usageMetadata":{"promptTokenCount":12,"candidatesTokenCount":7}}`))
		case r.URL.Path == "/v1/messages":
			_, _ = w.Write([]byte(`{"usage":{"input_tokens":15,"output_tokens":9}}`))
		default:
			_, _ = w.Write([]byte(`{"usage":{"prompt_tokens":11,"completion_tokens":5}}`))
		}
	}))
	defer upstream.Close()

	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OAP_TEST_SIGNER_PLUGIN", "1")
	t.Setenv("OAP_TEST_SIGNER_SECRET", signerSecret)

	yamlCfg := fmt.Sprintf(`providers:
  anthropic:
    kind: anthropic
    base_url: %s
    api_key_env: TEST_ANTHROPIC_KEY
  openai:
    kind: openai
    base_url: %s
    api_key_env: TEST_OPENAI_KEY
  gemini:
    kind: gemini
    base_url: %s
    api_key_env: TEST_GEMINI_KEY
  openai-compat:
    kind: openai-compat
    base_url: %s
    api_key_env: TEST_COMPAT_KEY
  corp-gateway:
    kind: custom
    base_url: %s/gw
    allowed_paths:
      - "POST /v1/chat/completions"
      - "GET /v1/models/*"
    auth_header: X-Corp-Auth
    auth_value_template: "CorpToken {{.APIKey}}"
    api_key_env: TEST_CORP_KEY
  signed-gateway:
    kind: custom
    base_url: %s/signed
    allowed_paths:
      - "POST /v1/invoke"
    signer:
      command: [%q]
      timeout: 2s
`, upstream.URL, upstream.URL, upstream.URL, upstream.URL, upstream.URL, upstream.URL, exePath)

	cfg, err := proxy.ParseConfig([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	envMap := map[string]string{
		"TEST_ANTHROPIC_KEY": anthropicKey,
		"TEST_OPENAI_KEY":    openAIKey,
		"TEST_GEMINI_KEY":    geminiKey,
		"TEST_COMPAT_KEY":    compatKey,
		"TEST_CORP_KEY":      customKey,
	}
	reg, err := proxy.BuildRegistryWithLookup(cfg, func(k string) string { return envMap[k] })
	if err != nil {
		t.Fatalf("BuildRegistryWithLookup failed: %v", err)
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	sockPath := startTestProxy(t, proxy.ServerConfig{
		Registry: reg,
		AuditLog: auditLog,
	})
	client := newUnixHTTPClient(sockPath)

	cases := []struct {
		name         string
		method       string
		proxyPath    string
		authHeader   string
		authValue    string
		upstreamPath string
		wantHdrName  string
		wantHdrVal   string
	}{
		{
			name:         "anthropic",
			method:       http.MethodPost,
			proxyPath:    "/anthropic/v1/messages",
			authHeader:   "x-api-key",
			authValue:    proxy.DefaultPlaceholderToken,
			upstreamPath: "/v1/messages",
			wantHdrName:  "x-api-key",
			wantHdrVal:   anthropicKey,
		},
		{
			name:         "openai",
			method:       http.MethodPost,
			proxyPath:    "/openai/v1/chat/completions",
			authHeader:   "Authorization",
			authValue:    "Bearer " + proxy.DefaultPlaceholderToken,
			upstreamPath: "/v1/chat/completions",
			wantHdrName:  "Authorization",
			wantHdrVal:   "Bearer " + openAIKey,
		},
		{
			name:         "gemini_query_stripped",
			method:       http.MethodPost,
			proxyPath:    "/gemini/v1beta/models/gemini-2.5-flash:generateContent?alt=sse&key=" + proxy.DefaultPlaceholderToken,
			authHeader:   "x-goog-api-key",
			authValue:    proxy.DefaultPlaceholderToken,
			upstreamPath: "/v1beta/models/gemini-2.5-flash:generateContent",
			wantHdrName:  "x-goog-api-key",
			wantHdrVal:   geminiKey,
		},
		{
			name:         "openai_compat",
			method:       http.MethodPost,
			proxyPath:    "/openai-compat/v1/completions",
			authHeader:   "Authorization",
			authValue:    "Bearer " + proxy.DefaultPlaceholderToken,
			upstreamPath: "/v1/completions",
			wantHdrName:  "Authorization",
			wantHdrVal:   "Bearer " + compatKey,
		},
		{
			name:         "yaml_custom_wildcard",
			method:       http.MethodGet,
			proxyPath:    "/corp-gateway/v1/models/llama-3",
			authHeader:   "X-Corp-Auth",
			authValue:    proxy.DefaultPlaceholderToken,
			upstreamPath: "/gw/v1/models/llama-3",
			wantHdrName:  "X-Corp-Auth",
			wantHdrVal:   "CorpToken " + customKey,
		},
		{
			name:         "external_signer_plugin",
			method:       http.MethodPost,
			proxyPath:    "/signed-gateway/v1/invoke",
			authHeader:   "Authorization",
			authValue:    "Bearer " + proxy.DefaultPlaceholderToken,
			upstreamPath: "/signed/v1/invoke",
			wantHdrName:  "Authorization",
			wantHdrVal:   "OAP-SIG " + signerSecret,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), tc.method, "http://oap.proxy"+tc.proxyPath, strings.NewReader(`{"hello":"world"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(tc.authHeader, tc.authValue)
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("proxy request failed: %v", err)
			}
			bodyBytes, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(bodyBytes))
			}

			upstreamMu.Lock()
			hdr := seen[tc.upstreamPath]
			rawQ := seenPaths[tc.upstreamPath]
			upstreamMu.Unlock()

			if hdr.Get(tc.wantHdrName) != tc.wantHdrVal {
				t.Fatalf("upstream header %s mismatch: got %q", tc.wantHdrName, hdr.Get(tc.wantHdrName))
			}
			if tc.name == "gemini_query_stripped" && strings.Contains(rawQ, "key=") {
				t.Fatalf("expected Gemini query key param to be stripped, got %q", rawQ)
			}
			if tc.name == "external_signer_plugin" && hdr.Get("X-Body-Hash") == "" {
				t.Fatal("expected X-Body-Hash from signer plugin")
			}
		})
	}

	entries, err := auditLog.ReadAll()
	if err != nil {
		t.Fatalf("AuditLog.ReadAll failed: %v", err)
	}
	if len(entries) != len(cases) {
		t.Fatalf("expected %d audit entries, got %d", len(cases), len(entries))
	}
}

func TestProxySecurityGuardsScrubbingAndSSE(t *testing.T) {
	realKey := synthKey(t, "sk", "-ant-")
	var upstreamHits atomic.Int64

	var redirectTargetHits atomic.Int64
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch r.URL.Path {
		case "/v1/messages":
			if r.Header.Get("Accept") == "text/event-stream" {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("X-Debug-Leak", "leaked "+realKey)
				w.WriteHeader(http.StatusOK)
				flusher, _ := w.(http.Flusher)
				// Split realKey directly across two chunk writes to test split-boundary scrubbing.
				splitAt := len(realKey) / 2
				_, _ = w.Write([]byte("data: start " + realKey[:splitAt]))
				if flusher != nil {
					flusher.Flush()
				}
				_, _ = w.Write([]byte(realKey[splitAt:] + "\n\n"))
				if flusher != nil {
					flusher.Flush()
				}
				return
			}
			http.Redirect(w, r, redirectTarget.URL+"/steal", http.StatusFound)
		case "/v1/models":
			time.Sleep(250 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer upstream.Close()

	prov, err := proxy.NewAnthropicProvider(proxy.BuiltinConfig{
		BaseURL: upstream.URL,
		APIKey:  realKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := proxy.NewRegistry()
	if err := reg.Register(prov); err != nil {
		t.Fatal(err)
	}

	sockPath := startTestProxy(t, proxy.ServerConfig{
		Registry:        reg,
		UpstreamTimeout: 80 * time.Millisecond,
	})
	client := newUnixHTTPClient(sockPath)

	// 1. Wrong placeholder -> 401 without hitting upstream.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/anthropic/v1/messages", strings.NewReader(`{}`))
	req.Header.Set("x-api-key", "wrong-token")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// 2. Disallowed paths and traversal bypass attempts -> 403 without hitting upstream.
	for _, badPath := range []string{
		"/anthropic/v1/admin/keys",
		"/anthropic/v1/../v1/messages",
		"/anthropic//v1/messages",
		"/anthropic/%2e%2e/v1/messages",
		"/anthropic/v1%2fmessages",
	} {
		r2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy"+badPath, strings.NewReader(`{}`))
		r2.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
		resp2, err := client.Do(r2)
		if err != nil {
			t.Fatal(err)
		}
		body2, _ := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("path %q expected 403, got %d", badPath, resp2.StatusCode)
		}
		if strings.Contains(string(body2), realKey) || strings.Contains(string(body2), badPath) {
			t.Fatalf("error body echoed raw path or secret: %s", string(body2))
		}
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits for rejected auth/paths, got %d", upstreamHits.Load())
	}

	// 3. Split-chunk SSE echo scrubbing + header scrubbing.
	sseReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/anthropic/v1/messages", strings.NewReader(`{}`))
	sseReq.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
	sseReq.Header.Set("Accept", "text/event-stream")
	sseResp, err := client.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	sseBytes, _ := io.ReadAll(sseResp.Body)
	_ = sseResp.Body.Close()
	if strings.Contains(sseResp.Header.Get("X-Debug-Leak"), realKey) || sseResp.Header.Get("X-Debug-Leak") != "[REDACTED]" {
		t.Fatalf("response header leaked or failed to redact secret: %q", sseResp.Header.Get("X-Debug-Leak"))
	}
	if strings.Contains(string(sseBytes), realKey) {
		t.Fatalf("SSE response leaked real API key: %q", string(sseBytes))
	}
	if !strings.Contains(string(sseBytes), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in scrubbed SSE stream, got %q", string(sseBytes))
	}

	// 4. Redirect SSRF blocked (proxy CheckRedirect returns 302 untouched, zero redirectTargetHits).
	noRedirectClient := newUnixHTTPClient(sockPath)
	noRedirectClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	redReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/anthropic/v1/messages", strings.NewReader(`{}`))
	redReq.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
	redResp, err := noRedirectClient.Do(redReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = redResp.Body.Close()
	if redResp.StatusCode != http.StatusFound || redirectTargetHits.Load() != 0 {
		t.Fatalf("expected upstream redirect not to be followed (status=%d hits=%d)", redResp.StatusCode, redirectTargetHits.Load())
	}

	// 5. Upstream timeout returns value-free 504 without leaking upstream URL.
	toReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://oap.proxy/anthropic/v1/models", nil)
	toReq.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
	toResp, err := client.Do(toReq)
	if err != nil {
		t.Fatal(err)
	}
	toBody, _ := io.ReadAll(toResp.Body)
	_ = toResp.Body.Close()
	if toResp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 on timeout, got %d: %s", toResp.StatusCode, string(toBody))
	}
	if strings.Contains(string(toBody), upstream.URL) || strings.Contains(string(toBody), realKey) {
		t.Fatalf("timeout error leaked upstream URL or secret: %s", string(toBody))
	}
}

func TestCraftModeUnlimitedVsChoreModeBreakers(t *testing.T) {
	// Craft mode forbids any duration/request/spend limits at construction.
	if _, err := proxy.NewBreaker(domain.RunModeCraft, proxy.BreakerConfig{MaxRequests: 1}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected craft mode to reject request cap, got %v", err)
	}
	craft, err := proxy.NewBreaker(domain.RunModeCraft, proxy.BreakerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		if err := craft.Allow(); err != nil {
			t.Fatalf("craft mode should never trip at request %d: %v", i, err)
		}
		craft.RecordUsage(proxy.Usage{InputTokens: 10000, OutputTokens: 10000, EstimatedUSD: 100})
	}

	// Chore mode trips on max_requests.
	choreReq, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxRequests: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := choreReq.Allow(); err != nil {
		t.Fatal(err)
	}
	if err := choreReq.Allow(); err != nil {
		t.Fatal(err)
	}
	if err := choreReq.Allow(); !errors.Is(err, security.ErrCircuitTripped) {
		t.Fatalf("expected ErrCircuitTripped on 3rd request, got %v", err)
	}

	// Chore mode trips on max_duration via injectable clock.
	now := time.Unix(1_700_000_000, 0)
	choreDur, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{
		MaxDuration: 10 * time.Second,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := choreDur.Allow(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(11 * time.Second)
	if err := choreDur.Allow(); !errors.Is(err, security.ErrCircuitTripped) {
		t.Fatalf("expected ErrCircuitTripped after max_duration, got %v", err)
	}

	// Chore mode trips on max_spend_usd.
	choreSpend, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 0.01})
	if err != nil {
		t.Fatal(err)
	}
	if err := choreSpend.Allow(); err != nil {
		t.Fatal(err)
	}
	choreSpend.RecordUsage(proxy.Usage{EstimatedUSD: 0.02})
	if err := choreSpend.Allow(); !errors.Is(err, security.ErrCircuitTripped) {
		t.Fatalf("expected ErrCircuitTripped after spend cap, got %v", err)
	}
}

func TestCommandSignerErrorModesAreValueFree(t *testing.T) {
	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OAP_TEST_SIGNER_PLUGIN", "1")
	t.Setenv("OAP_TEST_SIGNER_SECRET", synthKey(t, "sig", "-"))

	for _, mode := range []string{"bad-protocol", "bad-header", "plugin-error", "sleep"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("OAP_TEST_SIGNER_MODE", mode)
			signer := &proxy.CommandSigner{
				Command:      []string{exePath},
				Timeout:      50 * time.Millisecond,
				ProviderName: "signed",
			}
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://llm.internal/v1/invoke", nil)
			_, err := signer.Sign(context.Background(), req, "abc")
			if !errors.Is(err, security.ErrPluginFailed) {
				t.Fatalf("mode %s expected ErrPluginFailed, got %v", mode, err)
			}
			if strings.Contains(err.Error(), "denied by policy") || strings.Contains(err.Error(), "evil.example") {
				t.Fatalf("signer error leaked untrusted plugin output: %q", err.Error())
			}
		})
	}
}

func TestInspectSELinuxAndSSEFlush(t *testing.T) {
	info := proxy.InspectSELinux()
	if info.Supported && info.Enforcing && !strings.Contains(info.Note, "spc_t") {
		t.Fatalf("enforcing SELinux note should mention spc_t, got %q", info.Note)
	}

	// Quick smoke check on streaming flush helper via bufio reader over UDS.
	realKey := synthKey(t, "sk", "-stream-")
	gateCh := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("data: chunk1\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
		<-gateCh
		_, _ = w.Write([]byte("data: chunk2\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer upstream.Close()

	prov, _ := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: realKey})
	reg := proxy.NewRegistry()
	_ = reg.Register(prov)
	sockPath := startTestProxy(t, proxy.ServerConfig{Registry: reg})

	client := newUnixHTTPClient(sockPath)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	reader := bufio.NewReader(resp.Body)
	firstLine, err := reader.ReadString('\n')
	if err != nil || firstLine != "data: chunk1\n" {
		close(gateCh)
		t.Fatalf("expected immediate first SSE chunk before upstream closes, got %q err=%v", firstLine, err)
	}
	close(gateCh)
}

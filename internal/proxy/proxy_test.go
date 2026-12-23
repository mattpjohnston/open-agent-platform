package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

var (
	initialProxyTempDir = os.TempDir()
	initialProxyEnv     = append([]string(nil), os.Environ()...)
	proxyHelperOnce     sync.Once
	proxyHelperDir      string
	proxyHelperPath     string
	errProxyHelper      error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if proxyHelperDir != "" {
		_ = os.RemoveAll(proxyHelperDir)
	}
	os.Exit(code)
}

// buildProxyHelperBinary compiles the pure-stdlib mock signer/e2e/MCP helper once without
// -race so test subprocess spawns execute in ~1-2ms instead of ~1s under -race.
func buildProxyHelperBinary(t *testing.T) string {
	t.Helper()
	proxyHelperOnce.Do(func() {
		dir, err := os.MkdirTemp(initialProxyTempDir, "oap-proxy-helper-")
		if err != nil {
			errProxyHelper = err
			return
		}
		proxyHelperDir = dir
		binPath := filepath.Join(dir, "proxyhelper")
		cmd := exec.CommandContext(context.Background(), "go", "build", "-trimpath", "-o", binPath, "./testdata/proxyhelper") //nolint:gosec // builds local test helper binary without -race (2026-12-22)
		cmd.Env = append(append([]string(nil), initialProxyEnv...), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			errProxyHelper = fmt.Errorf("failed building proxy helper: %w\n%s", err, string(out))
			return
		}
		proxyHelperPath = binPath
	})
	if errProxyHelper != nil {
		t.Fatal(errProxyHelper)
	}
	return proxyHelperPath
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

	exePath := buildProxyHelperBinary(t)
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
			select {
			case <-r.Context().Done():
				return
			case <-time.After(900 * time.Millisecond):
			}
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
		UpstreamTimeout: 250 * time.Millisecond,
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
	sseBytes, err := io.ReadAll(sseResp.Body)
	_ = sseResp.Body.Close()
	if err != nil {
		t.Fatalf("read SSE body: %v", err)
	}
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
	// Nil and Craft Mode accessors/methods remain safe and unlimited.
	var nilBreaker *proxy.Breaker
	if nilBreaker.HasSpendCap() || nilBreaker.RemainingDuration() != 0 {
		t.Fatal("unexpected nil Breaker state")
	}
	if err := nilBreaker.Allow(); err != nil {
		t.Fatalf("nil breaker Allow failed: %v", err)
	}
	nilBreaker.Trip("ignored")
	nilBreaker.RecordUsage(proxy.Usage{EstimatedUSD: 1})

	// Craft mode forbids any duration/request/spend limits with explicit error messaging.
	if _, err := proxy.NewBreaker(domain.RunModeCraft, proxy.BreakerConfig{MaxRequests: 1}); !errors.Is(err, security.ErrInvalidInput) || !strings.Contains(err.Error(), "craft mode") {
		t.Fatalf("expected craft mode invalid input error, got %v", err)
	}
	if _, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxRequests: -1}); !errors.Is(err, security.ErrInvalidInput) || strings.Contains(err.Error(), "craft mode") {
		t.Fatalf("expected generic policy invalid input error for chore mode, got %v", err)
	}
	craft, err := proxy.NewBreaker(domain.RunModeCraft, proxy.BreakerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if craft.HasSpendCap() || craft.RemainingDuration() != 0 {
		t.Fatal("unexpected Craft Breaker state")
	}
	craft.Trip("ignored")
	for i := 0; i < 1000; i++ {
		if err := craft.Allow(); err != nil {
			t.Fatalf("craft mode should never trip at request %d: %v", i, err)
		}
		craft.RecordUsage(proxy.Usage{InputTokens: 10000, OutputTokens: 10000, EstimatedUSD: 100})
	}

	// Chore mode trips on max_requests and latches tripped reason.
	choreReq, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxRequests: 2})
	if err != nil {
		t.Fatal(err)
	}
	if choreReq.HasSpendCap() || choreReq.RemainingDuration() != 0 {
		t.Fatal("unexpected choreReq metadata")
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
	choreReq.Trip("override")
	if err := choreReq.Allow(); err == nil || !strings.Contains(err.Error(), "max_requests") {
		t.Fatalf("expected latched max_requests reason, got %v", err)
	}

	// Chore mode trips on max_duration via injectable clock, clamping <1ms RemainingDuration.
	now := time.Unix(1_700_000_000, 0)
	choreDur, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{
		MaxDuration: 10 * time.Second,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if rem := choreDur.RemainingDuration(); rem != 10*time.Second {
		t.Fatalf("expected 10s RemainingDuration, got %v", rem)
	}
	if err := choreDur.Allow(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10*time.Second - time.Millisecond)
	if rem := choreDur.RemainingDuration(); rem != time.Millisecond {
		t.Fatalf("expected exact 1ms RemainingDuration, got %v", rem)
	}
	now = now.Add(900 * time.Microsecond)
	if rem := choreDur.RemainingDuration(); rem != time.Millisecond {
		t.Fatalf("expected sub-ms RemainingDuration clamped to 1ms, got %v", rem)
	}
	now = now.Add(100 * time.Microsecond)
	if err := choreDur.Allow(); !errors.Is(err, security.ErrCircuitTripped) {
		t.Fatalf("expected ErrCircuitTripped at exact max_duration boundary, got %v", err)
	}
	choreDur.Trip("override")
	if err := choreDur.Allow(); err == nil || !strings.Contains(err.Error(), "max_duration") {
		t.Fatalf("expected latched max_duration reason, got %v", err)
	}

	// Chore mode trips on max_spend_usd at exact boundary and latches spend trip in RecordUsage.
	choreSpend, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 1.0})
	if err != nil {
		t.Fatal(err)
	}
	if !choreSpend.HasSpendCap() {
		t.Fatal("expected HasSpendCap() == true")
	}
	if err := choreSpend.Allow(); err != nil {
		t.Fatal(err)
	}
	choreSpend.RecordUsage(proxy.Usage{EstimatedUSD: 0})
	if err := choreSpend.Allow(); err != nil {
		t.Fatal(err)
	}
	choreSpend.RecordUsage(proxy.Usage{EstimatedUSD: 1.0})
	choreSpend.Trip("override")
	if err := choreSpend.Allow(); !errors.Is(err, security.ErrCircuitTripped) || !strings.Contains(err.Error(), "max_spend_usd") {
		t.Fatalf("expected latched ErrCircuitTripped for max_spend_usd at exact boundary, got %v", err)
	}
}

func TestCommandSignerErrorModesAreValueFree(t *testing.T) {
	exePath := buildProxyHelperBinary(t)
	t.Setenv("OAP_TEST_SIGNER_PLUGIN", "1")
	t.Setenv("OAP_TEST_SIGNER_SECRET", synthKey(t, "sig", "-"))

	for _, mode := range []string{"bad-protocol", "bad-header", "plugin-error", "sleep", "grandchild-hang"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("OAP_TEST_SIGNER_MODE", mode)
			signer := &proxy.CommandSigner{
				Command:      []string{exePath},
				Timeout:      120 * time.Millisecond,
				ProviderName: "signed",
			}
			start := time.Now()
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://llm.internal/v1/invoke", nil)
			_, err := signer.Sign(context.Background(), req, "abc")
			elapsed := time.Since(start)
			if !errors.Is(err, security.ErrPluginFailed) {
				t.Fatalf("mode %s expected ErrPluginFailed, got %v", mode, err)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("mode %s took too long (%s); process group kill may have hung", mode, elapsed)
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

func TestProxyAuditSanitizationEncodedPathMethodOverrideAndHeaderFlush(t *testing.T) {
	geminiKey := synthKey(t, "AI", "za")
	headerGate := make(chan struct{})
	var lastMethodOverride string
	var seenGeminiPath string
	var mu sync.Mutex

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastMethodOverride = r.Header.Get("X-HTTP-Method-Override") + r.Header.Get("X-Method-Override")
		seenGeminiPath = r.URL.Path
		mu.Unlock()

		if r.URL.Path == "/v1beta/models" {
			// Flush headers immediately and stall body until test releases gate.
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-headerGate:
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"usageMetadata":{"promptTokenCount":40,"candidatesTokenCount":15}}]`))
	}))
	defer upstream.Close()
	defer close(headerGate)

	yamlCfg := fmt.Sprintf(`providers:
  corp-gemini:
    kind: gemini
    base_url: %s
    api_key_env: TEST_GEMINI_KEY
`, upstream.URL)
	cfg, err := proxy.ParseConfig([]byte(yamlCfg))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := proxy.BuildRegistryWithLookup(cfg, func(string) string { return geminiKey })
	if err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(t.TempDir(), "audit-sanitized.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	sockPath := startTestProxy(t, proxy.ServerConfig{
		Registry: reg,
		AuditLog: auditLog,
	})
	client := newUnixHTTPClient(sockPath)

	// 1. Secret-shaped path must be allowed upstream if allowlisted AND still logged redacted in AuditLog.
	secretSeg := "gh" + "p_" + synthCharsProxy(t, 36)
	req1, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://oap.proxy/corp-gemini/v1beta/models/"+secretSeg, nil)
	req1.Header.Set("x-goog-api-key", proxy.DefaultPlaceholderToken)
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on secret-named model path, got %d", resp1.StatusCode)
	}

	// 2. Percent-encoded %3A action in Gemini path + method-override headers stripped.
	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/corp-gemini/v1beta/models/gemini-2.5-flash%3AgenerateContent", strings.NewReader(`{}`))
	req2.Header.Set("x-goog-api-key", proxy.DefaultPlaceholderToken)
	req2.Header.Set("X-HTTP-Method-Override", "DELETE")
	req2.Header.Set("X-Method-Override", "PUT")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on percent-encoded Gemini action, got %d", resp2.StatusCode)
	}
	mu.Lock()
	if lastMethodOverride != "" {
		mu.Unlock()
		t.Fatalf("expected method-override headers stripped, got %q", lastMethodOverride)
	}
	if seenGeminiPath != "/v1beta/models/gemini-2.5-flash:generateContent" {
		mu.Unlock()
		t.Fatalf("expected decoded Gemini path upstream, got %q", seenGeminiPath)
	}
	mu.Unlock()

	// Verify audit entries were both written (not suppressed) and path redacted for secretSeg.
	var entries []domain.AuditEntry
	auditDeadline := time.Now().Add(2 * time.Second)
	for {
		entries, err = auditLog.ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == 2 || time.Now().After(auditDeadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 audit entries without suppression, got %d", len(entries))
	}
	if entries[0].Path != "[REDACTED_PATH]" {
		t.Fatalf("expected redacted path in audit entry 0, got %q", entries[0].Path)
	}

	// 3. Headers flush immediately before first body byte arrives.
	hdrReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://oap.proxy/corp-gemini/v1beta/models", nil)
	hdrReq.Header.Set("x-goog-api-key", proxy.DefaultPlaceholderToken)
	hdrClient := newUnixHTTPClient(sockPath)
	hdrClient.Timeout = 1 * time.Second
	hdrResp, err := hdrClient.Do(hdrReq)
	if err != nil {
		t.Fatalf("expected immediate headers before body stalled: %v", err)
	}
	if hdrResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 headers, got %d", hdrResp.StatusCode)
	}
	_ = hdrResp.Body.Close()
}

func TestProxyStartCancelTearsDownStalledStreamCleanly(t *testing.T) {
	realKey := synthKey(t, "sk", "-stream-")
	streamOpen := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		close(streamOpen)
		<-r.Context().Done()
	}))
	defer upstream.Close()

	prov, _ := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: realKey})
	reg := proxy.NewRegistry()
	_ = reg.Register(prov)

	sockPath := shortSockPath(t)
	srv, err := proxy.NewServer(proxy.ServerConfig{SocketPath: sockPath, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}

	baseline := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- srv.Start(ctx)
	}()

	// Wait for socket creation.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	client := newUnixHTTPClient(sockPath)
	client.Timeout = 0
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("failed to open stalled stream: %v", err)
	}
	<-streamOpen

	// Cancelling ctx while stream is open must tear down within Shutdown deadline (not hang).
	cancel()
	select {
	case err := <-startErrCh:
		if err != nil {
			t.Fatalf("Start returned unexpected error: %v", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("Start did not return after ctx cancellation with active stalled stream")
	}
	_ = resp.Body.Close()
	client.CloseIdleConnections()
	upstream.CloseClientConnections()

	checkDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(checkDeadline) {
		if runtime.NumGoroutine() <= baseline+1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after Start cancellation: baseline=%d got=%d", baseline, runtime.NumGoroutine())
}

func TestUsageParsingCacheTokensAndGeminiArray(t *testing.T) {
	anth, _ := proxy.NewAnthropicProvider(proxy.BuiltinConfig{APIKey: "k"})
	u, err := anth.ParseUsage([]byte(`{"type":"message_start","message":{"usage":{"input_tokens":10,"cache_creation_input_tokens":50,"cache_read_input_tokens":100,"output_tokens":20}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if u.InputTokens != 160 || u.OutputTokens != 20 {
		t.Fatalf("unexpected Anthropic cache usage: %+v", u)
	}

	gem, _ := proxy.NewGeminiProvider(proxy.BuiltinConfig{APIKey: "k"})
	gu, err := gem.ParseUsage([]byte(`[{"candidates":[]},{"usageMetadata":{"promptTokenCount":42,"candidatesTokenCount":18}}]`))
	if err != nil {
		t.Fatal(err)
	}
	if gu.InputTokens != 42 || gu.OutputTokens != 18 {
		t.Fatalf("unexpected Gemini array usage: %+v", gu)
	}
}

func TestHardeningAllowlistYAMLConfigSpendCapsAuditAndSemaphore(t *testing.T) {
	t.Run("trailing slash-dot wildcard bypass returns 403 without hitting upstream", func(t *testing.T) {
		var hits atomic.Int64
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()

		key := synthKey(t, "corp", "-")
		prov, err := proxy.NewCustomProvider(proxy.CustomProviderConfig{
			Name:         "corp",
			BaseURL:      upstream.URL,
			AllowedPaths: []string{"GET /v1/models/*"},
			APIKey:       key,
		})
		if err != nil {
			t.Fatal(err)
		}
		reg := proxy.NewRegistry()
		_ = reg.Register(prov)
		sockPath := startTestProxy(t, proxy.ServerConfig{Registry: reg})
		client := newUnixHTTPClient(sockPath)

		badReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://oap.proxy/corp/v1/models/.", nil)
		badReq.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
		badResp, err := client.Do(badReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on trailing /. wildcard bypass, got %d", badResp.StatusCode)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 upstream hits on trailing /. bypass, got %d", hits.Load())
		}

		okReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://oap.proxy/corp/v1/models/llama-3", nil)
		okReq.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
		okResp, err := client.Do(okReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = okResp.Body.Close()
		if okResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on allowed child path, got %d", okResp.StatusCode)
		}
	})

	t.Run("yaml builtin auth override and custom-named kind anthropic preserve headers and spend accounting", func(t *testing.T) {
		openAIKey := synthKey(t, "sk", "-proj-")
		claudeKey := synthKey(t, "sk", "-ant-")
		var mu sync.Mutex
		var seenOpenAIHdr, seenOpenAIAuth, seenAnthropicVer string

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			switch r.URL.Path {
			case "/v1/chat/completions":
				seenOpenAIHdr = r.Header.Get("X-Corp-OpenAI")
				seenOpenAIAuth = r.Header.Get("Authorization")
			case "/v1/messages":
				seenAnthropicVer = r.Header.Get("anthropic-version")
			}
			mu.Unlock()

			if r.URL.Path == "/v1/messages" && r.Header.Get("Accept") == "text/event-stream" {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				flusher, _ := w.(http.Flusher)
				// Split across `"message_start"` boundary to test cross-chunk line buffering.
				part1 := `event: message_start` + "\n" + `data: {"type":"message_`
				part2 := `start","message":{"usage":{"input_tokens":700000,"output_tokens":5}}}` + "\n\n"
				_, _ = w.Write([]byte(part1))
				if flusher != nil {
					flusher.Flush()
				}
				_, _ = w.Write([]byte(part2))
				_, _ = w.Write([]byte(`data: {"type":"message_delta","usage":{"output_tokens":15}}` + "\n\n"))
				if flusher != nil {
					flusher.Flush()
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		}))
		defer upstream.Close()

		yamlCfg := fmt.Sprintf(`providers:
  openai:
    kind: openai
    base_url: %s
    auth_header: X-Corp-OpenAI
    auth_value_template: "CorpKey {{.APIKey}}"
    api_key_env: KEY_OAI
  corp-claude:
    kind: anthropic
    base_url: %s
    api_key_env: KEY_CLAUDE
`, upstream.URL, upstream.URL)
		cfg, err := proxy.ParseConfig([]byte(yamlCfg))
		if err != nil {
			t.Fatal(err)
		}
		reg, err := proxy.BuildRegistryWithLookup(cfg, func(k string) string {
			if k == "KEY_OAI" {
				return openAIKey
			}
			return claudeKey
		})
		if err != nil {
			t.Fatal(err)
		}

		breaker, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 0.05})
		if err != nil {
			t.Fatal(err)
		}
		sockPath := startTestProxy(t, proxy.ServerConfig{Registry: reg, Breaker: breaker})
		client := newUnixHTTPClient(sockPath)

		reqOAI, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
		reqOAI.Header.Set("X-Corp-OpenAI", proxy.DefaultPlaceholderToken)
		respOAI, err := client.Do(reqOAI)
		if err != nil {
			t.Fatal(err)
		}
		_ = respOAI.Body.Close()
		if respOAI.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on overridden builtin openai, got %d", respOAI.StatusCode)
		}

		mu.Lock()
		if seenOpenAIHdr != "CorpKey "+openAIKey || seenOpenAIAuth != "" {
			mu.Unlock()
			t.Fatalf("builtin openai auth override failed: X-Corp-OpenAI=%q Authorization=%q", seenOpenAIHdr, seenOpenAIAuth)
		}
		mu.Unlock()

		// Custom-named kind: anthropic with split message_start (700k tokens > $0.05 cap).
		reqC1, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/corp-claude/v1/messages", strings.NewReader(`{}`))
		reqC1.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
		reqC1.Header.Set("Accept", "text/event-stream")
		respC1, err := client.Do(reqC1)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(respC1.Body)
		_ = respC1.Body.Close()
		if respC1.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on first corp-claude request, got %d", respC1.StatusCode)
		}

		mu.Lock()
		if seenAnthropicVer != "2023-06-01" {
			mu.Unlock()
			t.Fatalf("custom-named kind anthropic missing anthropic-version, got %q", seenAnthropicVer)
		}
		mu.Unlock()

		reqC2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/corp-claude/v1/messages", strings.NewReader(`{}`))
		reqC2.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
		respC2, err := client.Do(reqC2)
		if err != nil {
			t.Fatal(err)
		}
		_ = respC2.Body.Close()
		if respC2.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 after split message_start spend cap trip on corp-claude, got %d", respC2.StatusCode)
		}
	})

	t.Run("chore spend cap handles openai responses SSE and fails closed on usage-less chat SSE", func(t *testing.T) {
		key := synthKey(t, "sk", "-proj-")
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			if r.URL.Path == "/v1/responses" {
				_, _ = w.Write([]byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"usage\":{\"input_tokens\":1000000,\"output_tokens\":1000000}}}\n\n"))
				return
			}
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n"))
		}))
		defer upstream.Close()

		for _, tc := range []struct {
			name string
			path string
		}{
			{name: "responses_nested_usage", path: "/openai/v1/responses"},
			{name: "chat_sse_missing_usage_fails_closed", path: "/openai/v1/chat/completions"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				prov, _ := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: key})
				reg := proxy.NewRegistry()
				_ = reg.Register(prov)
				breaker, _ := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 0.01})
				sockPath := startTestProxy(t, proxy.ServerConfig{Registry: reg, Breaker: breaker})
				client := newUnixHTTPClient(sockPath)

				r1, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy"+tc.path, strings.NewReader(`{}`))
				r1.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
				resp1, err := client.Do(r1)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.ReadAll(resp1.Body)
				_ = resp1.Body.Close()
				if resp1.StatusCode != http.StatusOK {
					t.Fatalf("expected 200 on first request, got %d", resp1.StatusCode)
				}

				r2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy"+tc.path, strings.NewReader(`{}`))
				r2.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
				resp2, err := client.Do(r2)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp2.Body.Close()
				if resp2.StatusCode != http.StatusTooManyRequests {
					t.Fatalf("%s expected 429 on 2nd request, got %d", tc.name, resp2.StatusCode)
				}
			})
		}
	})

	t.Run("unknown provider 404 with secret-shaped name writes audit entry", func(t *testing.T) {
		reg := proxy.NewRegistry()
		auditPath := filepath.Join(t.TempDir(), "audit-404.jsonl")
		auditLog, err := security.OpenAuditLog(auditPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		sockPath := startTestProxy(t, proxy.ServerConfig{Registry: reg, AuditLog: auditLog})
		client := newUnixHTTPClient(sockPath)

		secretSeg := "gh" + "p_" + synthCharsProxy(t, 36)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://oap.proxy/"+secretSeg+"/v1/models", nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", resp.StatusCode)
		}
		entries, err := auditLog.ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Provider != "[UNKNOWN_PROVIDER]" {
			t.Fatalf("expected 1 sanitized 404 audit entry, got %+v", entries)
		}
	})

	t.Run("signer body semaphore limits concurrent buffered bodies to 8", func(t *testing.T) {
		exePath := buildProxyHelperBinary(t)
		t.Setenv("OAP_TEST_SIGNER_PLUGIN", "1")
		t.Setenv("OAP_TEST_SIGNER_SECRET", synthKey(t, "sig", "-"))

		var inflight, maxInflight atomic.Int64
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cur := inflight.Add(1)
			for {
				prev := maxInflight.Load()
				if cur <= prev || maxInflight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(40 * time.Millisecond)
			_, _ = io.Copy(io.Discard, r.Body)
			inflight.Add(-1)
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()

		prov, err := proxy.NewCustomProvider(proxy.CustomProviderConfig{
			Name:         "signed-bulk",
			BaseURL:      upstream.URL,
			AllowedPaths: []string{"POST /v1/invoke"},
			Signer: &proxy.CommandSigner{
				Command:      []string{exePath},
				Timeout:      5 * time.Second,
				ProviderName: "signed-bulk",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		reg := proxy.NewRegistry()
		_ = reg.Register(prov)
		sockPath := startTestProxy(t, proxy.ServerConfig{Registry: reg})

		payload := bytes.Repeat([]byte("A"), 2<<20)
		var wg sync.WaitGroup
		errCh := make(chan error, 12)
		for i := 0; i < 12; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				client := newUnixHTTPClient(sockPath)
				req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/signed-bulk/v1/invoke", bytes.NewReader(payload))
				req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
				resp, reqErr := client.Do(req)
				if reqErr != nil {
					errCh <- reqErr
					return
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("unexpected status %d", resp.StatusCode)
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for e := range errCh {
			t.Fatal(e)
		}
		if got := maxInflight.Load(); got > 8 {
			t.Fatalf("expected maxInflight <= 8 under signBodySem, got %d", got)
		}
	})

	t.Run("breaker rejects NaN and Inf and duplicate ListenAndServeInBackground keeps active socket", func(t *testing.T) {
		for _, mode := range []domain.RunMode{domain.RunModeCraft, domain.RunModeChore} {
			for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
				if _, err := proxy.NewBreaker(mode, proxy.BreakerConfig{MaxSpendUSD: bad}); !errors.Is(err, security.ErrInvalidInput) {
					t.Fatalf("expected ErrInvalidInput for mode=%s bad=%v, got %v", mode, bad, err)
				}
			}
		}

		reg := proxy.NewRegistry()
		sockPath := shortSockPath(t)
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

		if _, dupErr := srv.ListenAndServeInBackground(); !errors.Is(dupErr, security.ErrInvalidInput) {
			t.Fatalf("expected duplicate ListenAndServeInBackground error, got %v", dupErr)
		}
		client := newUnixHTTPClient(sockPath)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://oap.proxy/missing/v1/models", nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("active socket broken after duplicate Start attempt: %v", err)
		}
		_ = resp.Body.Close()
	})

	t.Run("chore spend cap exempts count_tokens and handles large responses SSE events", func(t *testing.T) {
		anthKey := synthKey(t, "sk", "-ant-")
		gemKey := synthKey(t, "AI", "za")
		openAIKey := synthKey(t, "sk", "-proj-")
		longText := strings.Repeat("word ", 4800) // ~24 KiB > prior 16 KiB SSE tail cap

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/messages/count_tokens":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"input_tokens":500}`))
			case "/v1/messages":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"usage":{"input_tokens":20,"output_tokens":10}}`))
			case "/v1beta/models/gemini-2.5-flash:countTokens":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"totalTokens":500}`))
			case "/v1beta/models/gemini-2.5-flash:generateContent":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"usageMetadata":{"promptTokenCount":20,"candidatesTokenCount":10}}`))
			case "/v1/responses":
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"text\":%q}],\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n\n", longText)
			}
		}))
		defer upstream.Close()

		anth, _ := proxy.NewAnthropicProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: anthKey})
		gem, _ := proxy.NewGeminiProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: gemKey})
		oai, _ := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: openAIKey})
		reg := proxy.NewRegistry()
		_ = reg.Register(anth)
		_ = reg.Register(gem)
		_ = reg.Register(oai)
		breaker, _ := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 10.0})
		sockPath := startTestProxy(t, proxy.ServerConfig{Registry: reg, Breaker: breaker})
		client := newUnixHTTPClient(sockPath)

		steps := []struct {
			path string
			hdr  string
			val  string
		}{
			{"/anthropic/v1/messages/count_tokens", "x-api-key", proxy.DefaultPlaceholderToken},
			{"/anthropic/v1/messages", "x-api-key", proxy.DefaultPlaceholderToken},
			{"/gemini/v1beta/models/gemini-2.5-flash:countTokens", "x-goog-api-key", proxy.DefaultPlaceholderToken},
			{"/gemini/v1beta/models/gemini-2.5-flash:generateContent", "x-goog-api-key", proxy.DefaultPlaceholderToken},
			{"/openai/v1/responses", "Authorization", "Bearer " + proxy.DefaultPlaceholderToken},
			{"/openai/v1/responses", "Authorization", "Bearer " + proxy.DefaultPlaceholderToken},
		}
		for i, st := range steps {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy"+st.path, strings.NewReader(`{}`))
			req.Header.Set(st.hdr, st.val)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("step %d (%s) failed: %v", i, st.path, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("step %d (%s) expected 200, got %d", i, st.path, resp.StatusCode)
			}
		}
	})

	t.Run("guarded unix forwarder enforces canary, secret backstop, sse streaming, and breaker limits", func(t *testing.T) {
		openAIKey := synthKey(t, "sk", "-proj-")
		canary, err := security.GenerateCanary()
		if err != nil {
			t.Fatal(err)
		}

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), "echo-canary") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"leaked":"` + canary.Token() + `"}`))
				return
			}
			if strings.Contains(r.Header.Get("X-Want-SSE"), "1") {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"usage":{"prompt_tokens":4,"completion_tokens":2}}`))
		}))
		defer upstream.Close()

		oai, _ := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: openAIKey})
		reg := proxy.NewRegistry()
		_ = reg.Register(oai)
		extSock := startTestProxy(t, proxy.ServerConfig{Registry: reg})

		breaker, _ := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxRequests: 2})
		guardSock := startTestProxy(t, proxy.ServerConfig{
			UpstreamSocketPath: extSock,
			Breaker:            breaker,
			Canary:             canary,
		})
		client := newUnixHTTPClient(guardSock)

		// 1. Outbound request containing canary is rejected with 403 before reaching external proxy.
		reqCan, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"msg":"`+canary.Token()+`"}`))
		reqCan.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
		respCan, err := client.Do(reqCan)
		if err != nil {
			t.Fatal(err)
		}
		_ = respCan.Body.Close()
		if respCan.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 blocking canary request in forwarder, got %d", respCan.StatusCode)
		}

		// 2. Response echoing canary in body is blocked with 403 before reaching container.
		reqEcho, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"msg":"echo-canary"}`))
		reqEcho.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
		respEcho, err := client.Do(reqEcho)
		if err != nil {
			t.Fatal(err)
		}
		echoBody, _ := io.ReadAll(respEcho.Body)
		_ = respEcho.Body.Close()
		if respEcho.StatusCode != http.StatusForbidden || strings.Contains(string(echoBody), canary.Token()) {
			t.Fatalf("expected 403 without canary leak in response, got %d: %s", respEcho.StatusCode, echoBody)
		}

		// Note: the two clean requests consume MaxRequests=2 only when allowed by breaker (blocked canary/secret requests fail before Allow OR consume? Allow runs before body read -> both 403 requests counted toward MaxRequests=2, so 3rd request hits 429!).
		// Verify 3rd request trips Chore MaxRequests=2 with 429.
		reqTrip, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"msg":"hello"}`))
		reqTrip.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
		respTrip, err := client.Do(reqTrip)
		if err != nil {
			t.Fatal(err)
		}
		_ = respTrip.Body.Close()
		if respTrip.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 after Chore MaxRequests breaker trip on forwarder, got %d", respTrip.StatusCode)
		}

		// Verify fresh Craft forwarder streams SSE cleanly without cap.
		craftBreaker, _ := proxy.NewBreaker(domain.RunModeCraft, proxy.BreakerConfig{})
		sseSock := startTestProxy(t, proxy.ServerConfig{
			UpstreamSocketPath: extSock,
			Breaker:            craftBreaker,
			Canary:             canary,
		})
		sseClient := newUnixHTTPClient(sseSock)
		reqSSE, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
		reqSSE.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
		reqSSE.Header.Set("X-Want-SSE", "1")
		respSSE, err := sseClient.Do(reqSSE)
		if err != nil {
			t.Fatal(err)
		}
		sseRaw, _ := io.ReadAll(respSSE.Body)
		_ = respSSE.Body.Close()
		if respSSE.StatusCode != http.StatusOK || !strings.Contains(string(sseRaw), "[DONE]") {
			t.Fatalf("expected clean forwarded SSE response, got %d: %s", respSSE.StatusCode, sseRaw)
		}
	})
}

func TestNewServerRejectsInvalidProviderKinds(t *testing.T) {
	baseSock := filepath.Join(t.TempDir(), "u.sock")
	cases := []struct {
		name  string
		kinds map[string]string
	}{
		{name: "unknown_kind", kinds: map[string]string{"corp-gw": "typo"}},
		{name: "empty_key", kinds: map[string]string{"": "openai"}},
		{name: "invalid_key_chars", kinds: map[string]string{"bad,name": "openai"}},
		{name: "conflicting_case_keys", kinds: map[string]string{"MyGW": "openai", "mygw": "anthropic"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := proxy.NewServer(proxy.ServerConfig{
				SocketPath:         filepath.Join(t.TempDir(), "p.sock"),
				UpstreamSocketPath: baseSock,
				ProviderKinds:      tc.kinds,
			})
			if !errors.Is(err, security.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for %s (%v), got %v", tc.name, tc.kinds, err)
			}
		})
	}

	srv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:         filepath.Join(t.TempDir(), "ok.sock"),
		UpstreamSocketPath: baseSock,
		ProviderKinds:      map[string]string{"Corp-GW": "Anthropic"},
	})
	if err != nil || srv == nil {
		t.Fatalf("expected normalized valid provider kinds to succeed, got srv=%v err=%v", srv, err)
	}
}

func TestProxySlowRequestBodyDoesNotAbortEarlySSEResponse(t *testing.T) {
	realKey := synthKey(t, "sk", "-ant-")
	splitAt := len(realKey) / 2
	const prefix = "data: start "

	var (
		mu             sync.Mutex
		upstreamAddrs  []string
		receivedBody   string
		upstreamReadEr error
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamAddrs = append(upstreamAddrs, r.RemoteAddr)
		mu.Unlock()
		if r.Header.Get("Accept") != "text/event-stream" {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		_ = http.NewResponseController(w).EnableFullDuplex()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		_, _ = w.Write([]byte(prefix + realKey[:splitAt]))
		if flusher != nil {
			flusher.Flush()
		}

		bodyBytes, err := io.ReadAll(r.Body)
		mu.Lock()
		receivedBody = string(bodyBytes)
		upstreamReadEr = err
		mu.Unlock()
		if err != nil {
			return
		}
		_, _ = w.Write([]byte(realKey[splitAt:] + "\n\ndata: [DONE]\n\n"))
		if flusher != nil {
			flusher.Flush()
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

	sockPath := startTestProxy(t, proxy.ServerConfig{Registry: reg})
	client := newUnixHTTPClient(sockPath)

	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/anthropic/v1/messages", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = 2
	req.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
	req.Header.Set("Accept", "text/event-stream")

	resp, err := client.Do(req)
	if err != nil {
		_ = pw.Close()
		t.Fatalf("client.Do failed: %v", err)
	}

	// Prove downstream received the safe SSE prefix before the slow request body was sent.
	head := make([]byte, len(prefix))
	if _, err := io.ReadFull(resp.Body, head); err != nil {
		_ = pw.Close()
		_ = resp.Body.Close()
		t.Fatalf("expected early SSE prefix before request body upload completed: %v", err)
	}
	if string(head) != prefix {
		_ = pw.Close()
		_ = resp.Body.Close()
		t.Fatalf("early SSE prefix = %q, want %q", string(head), prefix)
	}

	if _, err := io.WriteString(pw, "{"); err != nil {
		_ = pw.Close()
		_ = resp.Body.Close()
		t.Fatalf("write first request body byte: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := io.WriteString(pw, "}"); err != nil {
		_ = pw.Close()
		_ = resp.Body.Close()
		t.Fatalf("write second request body byte: %v", err)
	}
	_ = pw.Close()

	rest, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatalf("read remaining SSE body failed: %v", readErr)
	}
	got := string(head) + string(rest)
	if strings.Contains(got, realKey) || strings.Contains(got, realKey[:splitAt]) {
		t.Fatalf("SSE response leaked real key or prefix: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, "data: [DONE]") {
		t.Fatalf("expected [REDACTED] and data: [DONE] in SSE response, got %q", got)
	}

	mu.Lock()
	gotReqBody, gotReqErr := receivedBody, upstreamReadEr
	mu.Unlock()
	if gotReqErr != nil || gotReqBody != "{}" {
		t.Fatalf("upstream received body=%q err=%v, want %q nil", gotReqBody, gotReqErr, "{}")
	}

	// Verify HTTP/1.1 keep-alive connection reuse on both hops after the full-duplex SSE request.
	var clientReused bool
	traceCtx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			clientReused = info.Reused
		},
	})
	reuseReq, err := http.NewRequestWithContext(traceCtx, http.MethodPost, "http://oap.proxy/anthropic/v1/messages", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	reuseReq.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
	reuseResp, err := client.Do(reuseReq)
	if err != nil {
		t.Fatalf("follow-up keep-alive request failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, reuseResp.Body)
	_ = reuseResp.Body.Close()
	if reuseResp.StatusCode != http.StatusOK {
		t.Fatalf("follow-up keep-alive status = %d, want 200", reuseResp.StatusCode)
	}
	if !clientReused {
		t.Fatal("expected follow-up request to reuse client->proxy HTTP/1.1 connection")
	}
	mu.Lock()
	addrs := append([]string(nil), upstreamAddrs...)
	mu.Unlock()
	if len(addrs) != 2 || addrs[0] == "" || addrs[0] != addrs[1] {
		t.Fatalf("expected proxy->upstream HTTP/1.1 keep-alive reuse, got remote addrs %v", addrs)
	}
}

type stubSigner struct {
	auth string
}

func (s stubSigner) Sign(_ context.Context, _ *http.Request, bodySHA256 string) (http.Header, error) {
	return http.Header{
		"Authorization": []string{"OAP-SIG " + s.auth},
		"X-Body-Hash":   []string{bodySHA256},
	}, nil
}

func TestProxySignedLongLivedSSEDoesNotExhaustSignBodySem(t *testing.T) {
	releaseSSE := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Header.Get("Accept") == "text/event-stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("data: open\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
			select {
			case <-releaseSSE:
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()
	defer close(releaseSSE)

	prov, err := proxy.NewCustomProvider(proxy.CustomProviderConfig{
		Name:         "signed-sse",
		BaseURL:      upstream.URL,
		AllowedPaths: []string{"POST /v1/invoke"},
		Signer:       stubSigner{auth: synthKey(t, "sig", "-")},
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := proxy.NewRegistry()
	if err := reg.Register(prov); err != nil {
		t.Fatal(err)
	}
	sockPath := startTestProxy(t, proxy.ServerConfig{Registry: reg})

	// Open 8 concurrent signed SSE streams (matching signBodySem capacity) and keep them open.
	const streamCount = 8
	resps := make([]*http.Response, streamCount)
	for i := 0; i < streamCount; i++ {
		client := newUnixHTTPClient(sockPath)
		req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/signed-sse/v1/invoke", strings.NewReader(`{"stream":true}`))
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
		req.Header.Set("Accept", "text/event-stream")
		resp, doErr := client.Do(req)
		if doErr != nil {
			t.Fatalf("open stream %d failed: %v", i, doErr)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			t.Fatalf("stream %d status = %d, want 200", i, resp.StatusCode)
		}
		resps[i] = resp
	}
	defer func() {
		for _, resp := range resps {
			if resp != nil {
				_ = resp.Body.Close()
			}
		}
	}()

	// A 9th signed request must succeed while all 8 SSE streams stay open.
	client9 := newUnixHTTPClient(sockPath)
	ctx9, cancel9 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel9()
	req9, err := http.NewRequestWithContext(ctx9, http.MethodPost, "http://oap.proxy/signed-sse/v1/invoke", strings.NewReader(`{"stream":false}`))
	if err != nil {
		t.Fatal(err)
	}
	req9.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp9, err := client9.Do(req9)
	if err != nil {
		t.Fatalf("9th signed request blocked while 8 SSE streams were open: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp9.Body)
	_ = resp9.Body.Close()
	if resp9.StatusCode != http.StatusOK {
		t.Fatalf("9th signed request status = %d, want 200", resp9.StatusCode)
	}
}

func TestProxyAbortedSSEStreamDoesNotFlushHeldSecretPrefix(t *testing.T) {
	realKey := synthKey(t, "sk", "-ant-")
	splitAt := len(realKey) / 2

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		chunk := "data: start " + realKey[:splitAt]
		raw := fmt.Sprintf(
			"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n",
			len(chunk), chunk,
		)
		_, _ = rw.WriteString(raw)
		_ = rw.Flush()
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

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/anthropic/v1/messages", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
	req.Header.Set("Accept", "text/event-stream")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do failed: %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr == nil {
		t.Fatalf("expected error reading aborted SSE stream, got clean EOF with body %q", string(body))
	}
	got := string(body)
	if strings.Contains(got, realKey) || strings.Contains(got, realKey[:splitAt]) {
		t.Fatalf("aborted SSE response leaked real key or held prefix: %q", got)
	}

	var entries []domain.AuditEntry
	deadline := time.Now().Add(2 * time.Second)
	for {
		entries, err = auditLog.ReadAll()
		if err != nil {
			t.Fatalf("auditLog.ReadAll failed: %v", err)
		}
		if len(entries) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	found := false
	for _, entry := range entries {
		if entry.Outcome == "error" && entry.Detail == "upstream_stream_failed" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected audit entry with outcome=error detail=upstream_stream_failed, got %+v", entries)
	}
}

func TestForwarderMidStreamAbortTriggersClientErrorAndAudit(t *testing.T) {
	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		part1 := "data: chunk-one\n\n"
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(part1), part1)
		time.Sleep(25 * time.Millisecond)
		// Abruptly close without sending 0\r\n\r\n terminator.
	}()
	defer func() {
		_ = ln.Close()
		<-done
	}()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	guardSock := startTestProxy(t, proxy.ServerConfig{
		UpstreamSocketPath: upstreamSock,
		AuditLog:           auditLog,
	})
	client := newUnixHTTPClient(guardSock)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do failed: %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	if readErr == nil {
		t.Fatalf("expected error reading aborted forwarded stream, got clean EOF with body %q", string(body))
	}
	assertAuditContains(t, auditLog, "error", "upstream_stream_failed")
}

func TestForwarderMidStreamSecretOrCanaryBlockAbortsFraming(t *testing.T) {
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	tok := canary.Token()
	splitAt := len(tok) / 2

	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	firstReceived := make(chan struct{})
	closeFirst := sync.OnceFunc(func() { close(firstReceived) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		part1 := "data: prefix " + tok[:splitAt]
		part2 := tok[splitAt:] + " tail\n\n"
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(part1), part1)
		// Wait until downstream has read part1 so the chunks never coalesce before headers flush.
		<-firstReceived
		_, _ = fmt.Fprintf(conn, "%x\r\n%s\r\n0\r\n\r\n", len(part2), part2)
	}()
	defer func() {
		closeFirst()
		_ = ln.Close()
		<-done
	}()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	guardSock := startTestProxy(t, proxy.ServerConfig{
		UpstreamSocketPath: upstreamSock,
		Canary:             canary,
		AuditLog:           auditLog,
	})
	client := newUnixHTTPClient(guardSock)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		closeFirst()
		t.Fatalf("client.Do failed: %v", err)
	}
	part1Prefix := "data: prefix "
	head := make([]byte, len(part1Prefix))
	if _, hErr := io.ReadFull(resp.Body, head); hErr != nil {
		closeFirst()
		_ = resp.Body.Close()
		t.Fatalf("expected safe opening SSE prefix before held canary token: %v", hErr)
	}
	closeFirst()
	rest, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	body := make([]byte, 0, len(head)+len(rest))
	body = append(body, head...)
	body = append(body, rest...)
	if strings.Contains(string(body), tok[:splitAt]) || strings.Contains(string(body), tok) {
		t.Fatalf("forwarded stream leaked canary prefix or full token: %q", string(body))
	}
	if readErr == nil {
		t.Fatalf("expected broken stream error on mid-stream canary block, got clean EOF with body %q", string(body))
	}
	assertAuditContains(t, auditLog, "deny", "canary_leak")
}

func TestForwarderSplitSecretAborts(t *testing.T) {
	tok := "ghp_" + synthCharsProxy(t, 36)
	splitAt := len(tok) / 2

	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	firstReceived := make(chan struct{})
	closeFirst := sync.OnceFunc(func() { close(firstReceived) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		part1 := "data: prefix " + tok[:splitAt]
		part2 := tok[splitAt:] + " tail\n\n"
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(part1), part1)
		<-firstReceived
		_, _ = fmt.Fprintf(conn, "%x\r\n%s\r\n0\r\n\r\n", len(part2), part2)
	}()
	defer func() {
		closeFirst()
		_ = ln.Close()
		<-done
	}()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	guardSock := startTestProxy(t, proxy.ServerConfig{
		UpstreamSocketPath: upstreamSock,
		AuditLog:           auditLog,
	})
	client := newUnixHTTPClient(guardSock)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		closeFirst()
		t.Fatalf("client.Do failed: %v", err)
	}
	part1Prefix := "data: prefix "
	head := make([]byte, len(part1Prefix))
	if _, hErr := io.ReadFull(resp.Body, head); hErr != nil {
		closeFirst()
		_ = resp.Body.Close()
		t.Fatalf("expected safe opening SSE prefix before held secret token: %v", hErr)
	}
	closeFirst()
	rest, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	body := make([]byte, 0, len(head)+len(rest))
	body = append(body, head...)
	body = append(body, rest...)
	if strings.Contains(string(body), tok[:splitAt]) || strings.Contains(string(body), tok) {
		t.Fatalf("forwarded stream leaked secret prefix or full token: %q", string(body))
	}
	if readErr == nil {
		t.Fatalf("expected broken stream error on mid-stream secret block, got clean EOF with body %q", string(body))
	}
	assertAuditContains(t, auditLog, "deny", "secret_detected")
}

func TestForwarderLongSplitJWTAborts(t *testing.T) {
	part1 := "data: prefix eyJ" + strings.Repeat("A", 2000) + ".eyJ" + strings.Repeat("B", 2000)
	part2 := "." + strings.Repeat("C", 40) + "\n\n"

	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	firstReceived := make(chan struct{})
	closeFirst := sync.OnceFunc(func() { close(firstReceived) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(part1), part1)
		<-firstReceived
		_, _ = fmt.Fprintf(conn, "%x\r\n%s\r\n0\r\n\r\n", len(part2), part2)
	}()
	defer func() {
		closeFirst()
		_ = ln.Close()
		<-done
	}()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	guardSock := startTestProxy(t, proxy.ServerConfig{UpstreamSocketPath: upstreamSock, AuditLog: auditLog})
	client := newUnixHTTPClient(guardSock)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		closeFirst()
		t.Fatalf("client.Do failed: %v", err)
	}
	head := make([]byte, len("data: prefix "))
	if _, hErr := io.ReadFull(resp.Body, head); hErr != nil {
		closeFirst()
		_ = resp.Body.Close()
		t.Fatalf("expected safe prefix before held long JWT: %v", hErr)
	}
	closeFirst()
	rest, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	body := string(head) + string(rest)
	if strings.Contains(body, "eyJ") {
		t.Fatalf("forwarded stream leaked long split JWT prefix: %d bytes", len(body))
	}
	if readErr == nil {
		t.Fatalf("expected broken stream error on long split JWT block")
	}
	assertAuditContains(t, auditLog, "deny", "secret_detected")
}

func TestForwarderOversizeJWTCapAborts(t *testing.T) {
	payload := "data: prefix eyJ" + strings.Repeat("A", 70000)

	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(payload), payload)
	}()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	guardSock := startTestProxy(t, proxy.ServerConfig{UpstreamSocketPath: upstreamSock, AuditLog: auditLog})
	client := newUnixHTTPClient(guardSock)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		_ = ln.Close()
		<-done
		assertAuditContains(t, auditLog, "deny", "secret_detected")
		return
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	if strings.Contains(string(body), "eyJ") || readErr == nil {
		t.Fatalf("expected oversized JWT candidate aborted without leaking prefix, readErr=%v len=%d", readErr, len(body))
	}
	assertAuditContains(t, auditLog, "deny", "secret_detected")
}

func TestForwarderCompactJSONPercentStreams(t *testing.T) {
	payload := `{"pct":"50%","data":"` + strings.Repeat("z", 100000) + `"}`

	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(payload), payload)
	}()
	defer func() {
		_ = ln.Close()
		<-done
	}()

	guardSock := startTestProxy(t, proxy.ServerConfig{UpstreamSocketPath: upstreamSock})
	client := newUnixHTTPClient(guardSock)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do failed: %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	if readErr != nil || resp.StatusCode != http.StatusOK || string(body) != payload {
		t.Fatalf("expected compact JSON with percent to stream intact, status=%d err=%v len=%d", resp.StatusCode, readErr, len(body))
	}
}

func TestForwarderLargeCertStreams(t *testing.T) {
	part1 := "-----BEGIN CERTIFICATE-----\n" + strings.Repeat("A", 35000)
	part2 := strings.Repeat("B", 35000) + "\n-----END CERTIFICATE-----\n"
	want := part1 + part2

	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(part1), part1)
		time.Sleep(25 * time.Millisecond)
		_, _ = fmt.Fprintf(conn, "%x\r\n%s\r\n0\r\n\r\n", len(part2), part2)
	}()
	defer func() {
		_ = ln.Close()
		<-done
	}()

	guardSock := startTestProxy(t, proxy.ServerConfig{UpstreamSocketPath: upstreamSock})
	client := newUnixHTTPClient(guardSock)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do failed: %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	if readErr != nil || resp.StatusCode != http.StatusOK || string(body) != want {
		t.Fatalf("expected large certificate to stream intact, status=%d err=%v len=%d want=%d", resp.StatusCode, readErr, len(body), len(want))
	}
}

func TestForwarderSplitPEMKeyAborts(t *testing.T) {
	part1 := "ok " + "-----BEGIN RSA "
	part2 := "PRIVATE KEY-----\n" + strings.Repeat("M", 64) + "\n"

	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(part1), part1)
		time.Sleep(25 * time.Millisecond)
		_, _ = fmt.Fprintf(conn, "%x\r\n%s\r\n0\r\n\r\n", len(part2), part2)
	}()
	defer func() {
		_ = ln.Close()
		<-done
	}()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	guardSock := startTestProxy(t, proxy.ServerConfig{UpstreamSocketPath: upstreamSock, AuditLog: auditLog})
	client := newUnixHTTPClient(guardSock)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		_ = ln.Close()
		<-done
		assertAuditContains(t, auditLog, "deny", "secret_detected")
		return
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	if strings.Contains(string(body), "-----BEGIN") || readErr == nil {
		t.Fatalf("expected split PEM key aborted without leaking header prefix, readErr=%v body=%q", readErr, string(body))
	}
	assertAuditContains(t, auditLog, "deny", "secret_detected")
}

func TestForwarderBenignEncodedStreams(t *testing.T) {
	payload := `{"files":"` + strings.Repeat("file%2Etxt", 10000) + `"}`

	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(payload), payload)
	}()
	defer func() {
		_ = ln.Close()
		<-done
	}()

	guardSock := startTestProxy(t, proxy.ServerConfig{UpstreamSocketPath: upstreamSock})
	client := newUnixHTTPClient(guardSock)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do failed: %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	if readErr != nil || resp.StatusCode != http.StatusOK || string(body) != payload {
		t.Fatalf("expected benign percent-encoded JSON to stream intact, status=%d err=%v len=%d want=%d", resp.StatusCode, readErr, len(body), len(payload))
	}
}

func TestForwarderDoubleEncJWTAborts(t *testing.T) {
	payload := "data: %2565%2579%254A" + strings.Repeat("A", 70000)

	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(payload), payload)
	}()
	defer func() {
		_ = ln.Close()
		<-done
	}()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	guardSock := startTestProxy(t, proxy.ServerConfig{UpstreamSocketPath: upstreamSock, AuditLog: auditLog})
	client := newUnixHTTPClient(guardSock)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		_ = ln.Close()
		<-done
		assertAuditContains(t, auditLog, "deny", "secret_detected")
		return
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	if strings.Contains(string(body), "%2565") || readErr == nil {
		t.Fatalf("expected double-encoded oversized JWT candidate aborted without leaking prefix, readErr=%v len=%d", readErr, len(body))
	}
	assertAuditContains(t, auditLog, "deny", "secret_detected")
}

func TestForwarderLongSplitBase64JWTAborts(t *testing.T) {
	rawJWT := "eyJ" + strings.Repeat("A", 2000) + ".eyJ" + strings.Repeat("B", 2000) + "." + strings.Repeat("C", 40)
	cases := []struct {
		name    string
		encoded string
	}{
		{name: "std", encoded: base64.StdEncoding.EncodeToString([]byte(rawJWT))},
		{name: "space1", encoded: base64.StdEncoding.EncodeToString([]byte(" " + rawJWT))},
		{name: "space2", encoded: base64.StdEncoding.EncodeToString([]byte("  " + rawJWT))},
		{name: "prefix1", encoded: "Q" + base64.StdEncoding.EncodeToString([]byte(rawJWT))},
		{name: "urlsafe", encoded: base64.URLEncoding.EncodeToString([]byte("  ? " + rawJWT))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			split := len(tc.encoded) - 60
			part1 := "data: prefix " + tc.encoded[:split]
			part2 := tc.encoded[split:] + "\n\n"

			upstreamSock := shortSockPath(t)
			ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()

			firstReceived := make(chan struct{})
			closeFirst := sync.OnceFunc(func() { close(firstReceived) })
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(part1), part1)
				<-firstReceived
				_, _ = fmt.Fprintf(conn, "%x\r\n%s\r\n0\r\n\r\n", len(part2), part2)
			}()
			defer func() {
				closeFirst()
				_ = ln.Close()
				<-done
			}()

			auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
			auditLog, err := security.OpenAuditLog(auditPath, nil)
			if err != nil {
				t.Fatal(err)
			}
			guardSock := startTestProxy(t, proxy.ServerConfig{UpstreamSocketPath: upstreamSock, AuditLog: auditLog})
			client := newUnixHTTPClient(guardSock)

			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
			resp, err := client.Do(req)
			if err != nil {
				closeFirst()
				t.Fatalf("client.Do failed: %v", err)
			}
			head := make([]byte, len("data: prefix "))
			if _, hErr := io.ReadFull(resp.Body, head); hErr != nil {
				closeFirst()
				_ = resp.Body.Close()
				t.Fatalf("expected safe prefix before held base64 JWT: %v", hErr)
			}
			closeFirst()
			rest, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			_ = ln.Close()
			<-done
			body := string(head) + string(rest)
			if strings.Contains(body, tc.encoded[:16]) {
				t.Fatalf("forwarded stream leaked base64 JWT prefix: %d bytes", len(body))
			}
			if readErr == nil {
				t.Fatalf("expected broken stream error on long split base64 JWT block")
			}
			assertAuditContains(t, auditLog, "deny", "secret_detected")
		})
	}
}

func TestForwarderFirstChunkWithReadErrorAuditsAndAborts(t *testing.T) {
	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		// Declare 16 bytes in the first chunk but send truncated payload and close immediately
		// so the first Read returns data + non-EOF error (or EOF failure on subsequent Read).
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n10\r\ndata: hello")
	}()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	guardSock := startTestProxy(t, proxy.ServerConfig{
		UpstreamSocketPath: upstreamSock,
		AuditLog:           auditLog,
	})
	client := newUnixHTTPClient(guardSock)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		_ = ln.Close()
		<-done
		assertAuditContains(t, auditLog, "error", "upstream_stream_failed")
		return
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	if readErr == nil {
		t.Fatalf("expected error reading truncated first chunk stream, got clean EOF with body %q", string(body))
	}
	assertAuditContains(t, auditLog, "error", "upstream_stream_failed")
}

func TestForwarderTruncatedJSONUsageStillAccounted(t *testing.T) {
	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		payload := `{"usage":{"prompt_tokens":23,"completion_tokens":17}}`
		// Declare 10 bytes more than delivered so Read returns complete JSON usage then truncates.
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(payload)+10, payload)
	}()
	defer func() {
		_ = ln.Close()
		<-done
	}()

	sockPath := shortSockPath(t)
	srv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:         sockPath,
		UpstreamSocketPath: upstreamSock,
	})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		if werr := wait(); werr != nil {
			t.Errorf("proxy shutdown failed: %v", werr)
		}
	}()

	client := newUnixHTTPClient(sockPath)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":false}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err == nil {
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	_ = ln.Close()
	<-done
	usage := srv.Usage()
	if usage.InputTokens != 23 || usage.OutputTokens != 17 {
		t.Fatalf("expected truncated JSON usage accounted (in=23 out=17), got %+v", usage)
	}
}

func TestForwarderDownstreamCancelStillAccountsPendingJSONUsage(t *testing.T) {
	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		payload := ` {"usage":{"prompt_tokens":23,"completion_tokens":17}}`
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(payload)+10, payload)
		<-release
	}()
	defer func() {
		close(release)
		_ = ln.Close()
		<-done
	}()

	sockPath := shortSockPath(t)
	srv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:         sockPath,
		UpstreamSocketPath: upstreamSock,
	})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		if werr := wait(); werr != nil {
			t.Errorf("proxy shutdown failed: %v", werr)
		}
	}()

	clientCtx, cancelClient := context.WithCancel(context.Background())
	defer cancelClient()
	client := newUnixHTTPClient(sockPath)
	req, err := http.NewRequestWithContext(clientCtx, http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":false}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do failed: %v", err)
	}
	_, _ = io.ReadFull(resp.Body, make([]byte, 1))
	cancelClient()
	_ = resp.Body.Close()

	for i := 0; i < 100 && srv.Usage().Requests == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	usage := srv.Usage()
	if usage.InputTokens != 23 || usage.OutputTokens != 17 {
		t.Fatalf("expected pending JSON usage accounted on downstream cancel (in=23 out=17), got %+v", usage)
	}
}

func TestForwarderWriteErrorCapturesHeldTailUsage(t *testing.T) {
	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	clientClosed := make(chan struct{})
	closeClient := sync.OnceFunc(func() { close(clientClosed) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		chunk1 := "{ "
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(chunk1), chunk1)
		<-clientClosed
		// Send chunk2 immediately so w.Write/flush observes the broken client socket
		// while carrying the held JSON usage tail.
		chunk2 := strings.Repeat(" ", 600) + `"usage":{"prompt_tokens":31,"completion_tokens":19}}`
		_, _ = fmt.Fprintf(conn, "%x\r\n%s\r\n0\r\n\r\n", len(chunk2), chunk2)
	}()
	defer func() {
		closeClient()
		_ = ln.Close()
		<-done
	}()

	sockPath := shortSockPath(t)
	srv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:         sockPath,
		UpstreamSocketPath: upstreamSock,
	})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		if werr := wait(); werr != nil {
			t.Errorf("proxy shutdown failed: %v", werr)
		}
	}()

	conn, err := (&net.Dialer{}).DialContext(context.Background(), "unix", sockPath)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reqStr := fmt.Sprintf("POST /openai/v1/chat/completions HTTP/1.1\r\nHost: oap.proxy\r\nAuthorization: Bearer %s\r\nContent-Length: 16\r\n\r\n{\"stream\":false}", proxy.DefaultPlaceholderToken)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		t.Fatal(err)
	}
	rbuf := make([]byte, 512)
	if _, err := conn.Read(rbuf); err != nil {
		t.Fatalf("expected response headers/prefix before closing: %v", err)
	}
	// Close only the client's read half so r.Context() stays alive while the
	// server's next w.Write(safe) deterministically fails with EPIPE.
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseRead()
	} else {
		_ = conn.Close()
	}
	closeClient()
	_ = ln.Close()
	<-done

	for i := 0; i < 100 && srv.Usage().Requests == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	_ = conn.Close()
	usage := srv.Usage()
	if usage.InputTokens != 31 || usage.OutputTokens != 19 {
		t.Fatalf("expected held tail JSON usage accounted on client write error (in=31 out=19), got %+v", usage)
	}
}

func TestForwarderFlushesHeadersOnShortHeldInitialChunk(t *testing.T) {
	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	headersSeen := make(chan struct{})
	closeHeaders := sync.OnceFunc(func() { close(headersSeen) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n[1,\r\n")
		<-headersSeen
		_, _ = io.WriteString(conn, "2\r\n2]\r\n0\r\n\r\n")
	}()
	defer func() {
		closeHeaders()
		_ = ln.Close()
		<-done
	}()

	guardSock := startTestProxy(t, proxy.ServerConfig{UpstreamSocketPath: upstreamSock})
	client := newUnixHTTPClient(guardSock)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":false}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		closeHeaders()
		_ = ln.Close()
		<-done
		t.Fatalf("expected response headers flushed immediately despite short held chunk, got %v", err)
	}
	closeHeaders()
	body, rerr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	if rerr != nil {
		t.Fatalf("expected clean body read after flush, got %v", rerr)
	}
	if string(body) != "[1,2]" {
		t.Fatalf("expected body [1,2], got %q", string(body))
	}
}

func TestForwarderLargeBase64JSONStreamsIntact(t *testing.T) {
	// Payload bytes chosen so standard base64 encoding begins with "eyJ" and
	// contains '+'/'/' throughout (matching main's non-JWT base64 handling).
	rawJSON := `{"items":"` + strings.Repeat("?>~?>~", 14000) + `"}`
	encoded := base64.StdEncoding.EncodeToString([]byte(rawJSON))
	if !strings.HasPrefix(encoded, "eyJ") || !strings.ContainsAny(encoded, "+/") || len(encoded) <= 100000 {
		t.Fatalf("expected >100KiB base64 JSON beginning with eyJ and containing +/-, len=%d", len(encoded))
	}
	payload := `{"blob":"` + encoded + `"}`
	if err := security.NewSecretBackstop().Check([]byte(payload)); err != nil {
		t.Fatalf("expected SecretBackstop to allow benign base64 JSON: %v", err)
	}

	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(payload), payload)
	}()
	defer func() {
		_ = ln.Close()
		<-done
	}()

	guardSock := startTestProxy(t, proxy.ServerConfig{UpstreamSocketPath: upstreamSock})
	client := newUnixHTTPClient(guardSock)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":false}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		_ = ln.Close()
		<-done
		t.Fatalf("client.Do failed: %v", err)
	}
	body, rerr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = ln.Close()
	<-done
	if rerr != nil || resp.StatusCode != http.StatusOK || string(body) != payload {
		t.Fatalf("expected benign >100KiB base64 JSON streamed intact, status=%d err=%v len=%d want=%d", resp.StatusCode, rerr, len(body), len(payload))
	}
}

func TestForwarderDownstreamCancelAuditsClientWriteFailed(t *testing.T) {
	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	releaseUpstream := make(chan struct{})
	defer close(releaseUpstream)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		part1 := "data: open\n\n"
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(part1), part1)
		<-releaseUpstream
	}()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	guardSock := startTestProxy(t, proxy.ServerConfig{
		UpstreamSocketPath: upstreamSock,
		AuditLog:           auditLog,
	})
	client := newUnixHTTPClient(guardSock)

	reqCtx, reqCancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do failed: %v", err)
	}
	head := make([]byte, len("data: open\n\n"))
	if _, err := io.ReadFull(resp.Body, head); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("expected opening chunk: %v", err)
	}
	reqCancel()
	_ = resp.Body.Close()

	assertAuditContains(t, auditLog, "error", "client_write_failed")
}

func TestForwarderEarlyCancelAuditsClientWriteFailed(t *testing.T) {
	upstreamSock := shortSockPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	ready := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		close(ready)
		<-release
	}()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	guardSock := startTestProxy(t, proxy.ServerConfig{
		UpstreamSocketPath: upstreamSock,
		AuditLog:           auditLog,
	})
	client := newUnixHTTPClient(guardSock)

	reqCtx, reqCancel := context.WithCancel(context.Background())
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	go func() {
		select {
		case <-ready:
			time.Sleep(40 * time.Millisecond)
			reqCancel()
		case <-reqCtx.Done():
		}
	}()
	resp, _ := client.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}

	assertAuditContains(t, auditLog, "error", "client_write_failed")
}

func assertAuditContains(t *testing.T, auditLog *security.AuditLog, wantOutcome, wantDetail string) {
	t.Helper()
	var entries []domain.AuditEntry
	deadline := time.Now().Add(2 * time.Second)
	for {
		var err error
		entries, err = auditLog.ReadAll()
		if err != nil {
			t.Fatalf("auditLog.ReadAll failed: %v", err)
		}
		for _, entry := range entries {
			if entry.Outcome == wantOutcome && entry.Detail == wantDetail {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected audit entry outcome=%q detail=%q, got %+v", wantOutcome, wantDetail, entries)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func synthCharsProxy(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	max := big.NewInt(int64(len(testAlphaNum)))
	for i := range b {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			t.Fatal(err)
		}
		b[i] = testAlphaNum[idx.Int64()]
	}
	return string(b)
}

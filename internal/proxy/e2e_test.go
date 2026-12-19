package proxy_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type childReport struct {
	EnvCheckOK bool           `json:"env_check_ok"`
	Statuses   map[string]int `json:"statuses"`
	SSEChunks  []string       `json:"sse_chunks"`
	CustomBody string         `json:"custom_body"`
	SignerBody string         `json:"signer_body"`
	CraftCount int            `json:"craft_count"`
	Disallowed int            `json:"disallowed_status"`
	Traversal  int            `json:"traversal_status"`
	EchoedBody string         `json:"echoed_body"`
	ErrorText  string         `json:"error_text,omitempty"`
}

func mustLoopbackURL(envKey, suffix string) (string, error) {
	raw := os.Getenv(envKey) + suffix
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", fmt.Errorf("non-loopback shim URL: %q", host)
		}
	}
	return u.String(), nil
}

func runE2EChildHelper() int {
	mode := os.Getenv("OAP_TEST_E2E_MODE")
	switch mode {
	case "sleep-signal":
		// Wait until terminated by signal from parent/shim.
		time.Sleep(10 * time.Second)
		return 0
	case "timeout-check":
		client := &http.Client{Timeout: 5 * time.Second}
		u, err := mustLoopbackURL("ANTHROPIC_BASE_URL", "/v1/models")
		if err != nil {
			return 2
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
		if err != nil {
			return 2
		}
		req.Header.Set("x-api-key", os.Getenv("ANTHROPIC_API_KEY"))
		resp, err := client.Do(req) //nolint:gosec // validated loopback shim URL (2026-12-08)
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err.Error())
			return 2
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_, _ = fmt.Fprintf(os.Stdout, "%d|%s", resp.StatusCode, strings.TrimSpace(string(body)))
		return 0
	case "chore-flood":
		client := &http.Client{Timeout: 5 * time.Second}
		targetURL, err := mustLoopbackURL("OPENAI_BASE_URL", "/chat/completions")
		if err != nil {
			return 2
		}
		for i := 1; i <= 5; i++ {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, targetURL, strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"))
			resp, err := client.Do(req) //nolint:gosec // validated loopback shim URL (2026-12-08)
			if err != nil {
				return 2
			}
			_ = resp.Body.Close()
			_, _ = fmt.Fprintf(os.Stdout, "%d,", resp.StatusCode)
		}
		return 0
	case "gzip-spend":
		client := &http.Client{Timeout: 5 * time.Second}
		targetURL, err := mustLoopbackURL("OPENAI_BASE_URL", "/chat/completions")
		if err != nil {
			return 2
		}
		for i := 1; i <= 3; i++ {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, targetURL, strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"))
			req.Header.Set("Accept-Encoding", "gzip")
			resp, err := client.Do(req) //nolint:gosec // validated loopback shim URL (2026-12-08)
			if err != nil {
				_, _ = fmt.Fprintf(os.Stdout, "err:%v;", err)
				return 2
			}
			bodyBytes, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if readErr != nil {
				_, _ = fmt.Fprintf(os.Stdout, "readerr:%v;", readErr)
				return 2
			}
			_, _ = fmt.Fprintf(os.Stdout, "%d:%s|", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
		}
		return 0
	}

	// Default full E2E suite inside child process.
	rep := childReport{
		Statuses: make(map[string]int),
	}

	keyHashes := strings.Split(os.Getenv("OAP_TEST_KEY_HASHES"), ",")
	hashSet := make(map[string]struct{}, len(keyHashes))
	for _, h := range keyHashes {
		if h != "" {
			hashSet[h] = struct{}{}
		}
	}

	// Verify none of the real host keys leaked into child process environment.
	rep.EnvCheckOK = true
	for _, kv := range os.Environ() {
		_, val, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		sum := sha256.Sum256([]byte(val))
		if _, leaked := hashSet[hex.EncodeToString(sum[:])]; leaked {
			rep.EnvCheckOK = false
		}
	}
	if os.Getenv("ANTHROPIC_API_KEY") != proxy.DefaultPlaceholderToken ||
		os.Getenv("OPENAI_API_KEY") != proxy.DefaultPlaceholderToken ||
		os.Getenv("GEMINI_API_KEY") != proxy.DefaultPlaceholderToken ||
		!strings.HasSuffix(os.Getenv("OPENAI_BASE_URL"), "/openai/v1") ||
		!strings.HasSuffix(os.Getenv("OPENAI_COMPAT_BASE_URL"), "/openai-compat/v1") ||
		os.Getenv("GOOGLE_GEMINI_BASE_URL") == "" {
		rep.EnvCheckOK = false
	}

	client := &http.Client{Timeout: 5 * time.Second}
	doReq := func(method, urlStr, hdrName, hdrVal, body string) (int, string, error) {
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(context.Background(), method, urlStr, bodyReader) //nolint:gosec // validated loopback shim URL (2026-12-08)
		if err != nil {
			return 0, "", err
		}
		if hdrName != "" {
			req.Header.Set(hdrName, hdrVal)
		}
		resp, err := client.Do(req) //nolint:gosec // validated loopback shim URL (2026-12-08)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), err
	}

	// 1. Anthropic JSON.
	code, _, err := doReq(http.MethodPost, os.Getenv("ANTHROPIC_BASE_URL")+"/v1/messages", "x-api-key", os.Getenv("ANTHROPIC_API_KEY"), `{"model":"c"}`)
	if err != nil {
		rep.ErrorText = err.Error()
	}
	rep.Statuses["anthropic"] = code

	// 2. OpenAI JSON (OpenAI SDKs append /chat/completions directly onto OPENAI_BASE_URL).
	code, _, err = doReq(http.MethodPost, os.Getenv("OPENAI_BASE_URL")+"/chat/completions", "Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"), `{"model":"g"}`)
	if err != nil {
		rep.ErrorText = err.Error()
	}
	rep.Statuses["openai"] = code

	// 3. Gemini JSON.
	code, _, err = doReq(http.MethodPost, os.Getenv("GEMINI_API_BASE")+"/v1beta/models/gemini-2.5-flash:generateContent?key="+os.Getenv("GEMINI_API_KEY"), "", "", `{"contents":[]}`)
	if err != nil {
		rep.ErrorText = err.Error()
	}
	rep.Statuses["gemini"] = code

	// 4. OpenAI-compat JSON (also /v1 included in OPENAI_COMPAT_BASE_URL).
	code, _, err = doReq(http.MethodPost, os.Getenv("OPENAI_COMPAT_BASE_URL")+"/chat/completions", "Authorization", "Bearer "+os.Getenv("OPENAI_COMPAT_API_KEY"), `{"model":"local"}`)
	if err != nil {
		rep.ErrorText = err.Error()
	}
	rep.Statuses["openai-compat"] = code

	// 5. YAML custom provider.
	code, customBody, err := doReq(http.MethodPost, os.Getenv("OAP_PROXY_URL")+"/corp-gw/v1/chat/completions", "X-Corp-Auth", os.Getenv("OAP_PROXY_TOKEN"), `{}`)
	if err != nil {
		rep.ErrorText = err.Error()
	}
	rep.Statuses["corp-gw"] = code
	rep.CustomBody = customBody

	// 6. External signer plugin provider.
	code, signerBody, err := doReq(http.MethodPost, os.Getenv("OAP_PROXY_URL")+"/signed-gw/v1/invoke", "Authorization", "Bearer "+os.Getenv("OAP_PROXY_TOKEN"), `{"prompt":"hi"}`)
	if err != nil {
		rep.ErrorText = err.Error()
	}
	rep.Statuses["signed-gw"] = code
	rep.SignerBody = signerBody

	// 7. SSE streaming through shim -> UDS -> proxy -> mock upstream.
	sseURL, err := mustLoopbackURL("OPENAI_BASE_URL", "/chat/completions")
	if err != nil {
		rep.ErrorText = err.Error()
	}
	sseReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, sseURL, strings.NewReader(`{"stream":true}`))
	sseReq.Header.Set("Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"))
	sseReq.Header.Set("Accept", "text/event-stream")
	sseResp, err := client.Do(sseReq) //nolint:gosec // validated loopback shim URL (2026-12-08)
	if err == nil {
		scanner := bufio.NewScanner(sseResp.Body)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data:") {
				rep.SSEChunks = append(rep.SSEChunks, line)
			}
		}
		if scanErr := scanner.Err(); scanErr != nil {
			rep.ErrorText = scanErr.Error()
			rep.Statuses["sse"] = 0
		} else {
			rep.Statuses["sse"] = sseResp.StatusCode
		}
		_ = sseResp.Body.Close()
	}

	// 8. Craft Mode unlimited bursts.
	for i := 0; i < 15; i++ {
		c, _, e := doReq(http.MethodGet, os.Getenv("OPENAI_BASE_URL")+"/models", "Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"), "")
		if e == nil && c == http.StatusOK {
			rep.CraftCount++
		}
	}

	// 9. Disallowed path & traversal bypasses through shim -> 403.
	rep.Disallowed, _, _ = doReq(http.MethodPost, os.Getenv("OPENAI_BASE_URL")+"/admin/secret", "Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"), `{}`)
	rep.Traversal, _, _ = doReq(http.MethodPost, os.Getenv("OPENAI_BASE_URL")+"/../v1/models", "Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"), `{}`)
	for _, bypass := range []string{"/%2e%2e/v1/models", "%2fmodels", "//models", "/./models"} {
		bCode, _, _ := doReq(http.MethodPost, os.Getenv("OPENAI_BASE_URL")+bypass, "Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"), `{}`)
		if bCode != http.StatusForbidden {
			rep.Traversal = bCode
		}
	}

	// 10. Echoed real-key scrubbing check via shim.
	_, echoed, _ := doReq(http.MethodPost, os.Getenv("ANTHROPIC_BASE_URL")+"/v1/messages?echo=1", "x-api-key", os.Getenv("ANTHROPIC_API_KEY"), `{}`)
	rep.EchoedBody = echoed

	_ = json.NewEncoder(os.Stdout).Encode(rep)
	return 0
}

func TestEndToEndShimToUDSProxyAndMockUpstream(t *testing.T) {
	anthropicKey := synthKey(t, "sk", "-ant-")
	openAIKey := synthKey(t, "sk", "-proj-")
	geminiKey := synthKey(t, "AI", "za")
	compatKey := synthKey(t, "sk", "-compat-")
	corpKey := synthKey(t, "corp", "-")
	signerKey := synthKey(t, "sig", "-")
	allRealKeys := []string{anthropicKey, openAIKey, geminiKey, compatKey, corpKey, signerKey}

	var mu sync.Mutex
	upstreamAuthSeen := make(map[string]string)
	var disallowedHits atomic.Int64

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/gw/"):
			upstreamAuthSeen["corp-gw"] = r.Header.Get("X-Corp-Auth")
		case strings.HasPrefix(r.URL.Path, "/signed/"):
			upstreamAuthSeen["signed-gw"] = r.Header.Get("Authorization")
		case r.URL.Path == "/v1/messages":
			upstreamAuthSeen["anthropic"] = r.Header.Get("x-api-key")
		case r.URL.Path == "/v1/chat/completions":
			if r.Header.Get("Authorization") == "Bearer "+openAIKey {
				upstreamAuthSeen["openai"] = r.Header.Get("Authorization")
			} else {
				upstreamAuthSeen["openai-compat"] = r.Header.Get("Authorization")
			}
		case strings.Contains(r.URL.Path, "generateContent"):
			upstreamAuthSeen["gemini"] = r.Header.Get("x-goog-api-key")
		default:
			if strings.Contains(r.URL.Path, "admin") {
				disallowedHits.Add(1)
			}
		}
		mu.Unlock()

		if r.URL.Query().Get("echo") == "1" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"echo":"` + anthropicKey + `"}`))
			return
		}
		if r.Header.Get("Accept") == "text/event-stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			for _, tok := range []string{"hello", "world", "[DONE]"} {
				_, _ = fmt.Fprintf(w, "data: %s\n\n", tok)
				if flusher != nil {
					flusher.Flush()
				}
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"usage":{"input_tokens":5,"output_tokens":3}}`))
	}))
	defer upstream.Close()

	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	yamlCfg := fmt.Sprintf(`providers:
  anthropic:
    kind: anthropic
    base_url: %s
    api_key_env: E2E_ANTHROPIC_KEY
  openai:
    kind: openai
    base_url: %s
    api_key_env: E2E_OPENAI_KEY
  gemini:
    kind: gemini
    base_url: %s
    api_key_env: E2E_GEMINI_KEY
  openai-compat:
    kind: openai-compat
    base_url: %s
    api_key_env: E2E_COMPAT_KEY
  corp-gw:
    kind: custom
    base_url: %s/gw
    allowed_paths:
      - "POST /v1/chat/completions"
    auth_header: X-Corp-Auth
    auth_value_template: "Token {{key}}"
    api_key_env: E2E_CORP_KEY
  signed-gw:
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
		t.Fatal(err)
	}
	envMap := map[string]string{
		"E2E_ANTHROPIC_KEY": anthropicKey,
		"E2E_OPENAI_KEY":    openAIKey,
		"E2E_GEMINI_KEY":    geminiKey,
		"E2E_COMPAT_KEY":    compatKey,
		"E2E_CORP_KEY":      corpKey,
	}
	reg, err := proxy.BuildRegistryWithLookup(cfg, func(k string) string { return envMap[k] })
	if err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(t.TempDir(), "e2e-audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Signer plugin runs host-side via CommandSigner inheriting process env.
	t.Setenv("OAP_TEST_SIGNER_PLUGIN", "1")
	t.Setenv("OAP_TEST_SIGNER_SECRET", signerKey)

	sockPath := startTestProxy(t, proxy.ServerConfig{
		Registry: reg,
		AuditLog: auditLog,
	})

	// Deliberately place real keys in shim's base env to prove BuildChildEnv strips/replaces them.
	keyHashes := make([]string, 0, len(allRealKeys))
	for _, k := range allRealKeys {
		sum := sha256.Sum256([]byte(k))
		keyHashes = append(keyHashes, hex.EncodeToString(sum[:]))
	}
	baseEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"ANTHROPIC_API_KEY=" + anthropicKey,
		"ANTHROPIC_AUTH_TOKEN=" + anthropicKey,
		"OPENAI_API_KEY=" + openAIKey,
		"GEMINI_API_KEY=" + geminiKey,
		"GOOGLE_API_KEY=" + geminiKey,
		"OPENAI_COMPAT_API_KEY=" + compatKey,
		"OAP_TEST_E2E_CHILD=1",
		"OAP_TEST_KEY_HASHES=" + strings.Join(keyHashes, ","),
	}

	var boundAddr string
	var stdout, stderr bytes.Buffer
	exitCode, err := proxy.RunShim(context.Background(), proxy.ShimConfig{
		SocketPath: sockPath,
		ListenAddr: "127.0.0.1:0",
		Command:    []string{exePath},
		Env:        baseEnv,
		Stdout:     &stdout,
		Stderr:     &stderr,
		OnReady:    func(addr string) { boundAddr = addr },
	})
	if err != nil {
		t.Fatalf("RunShim failed: %v (stderr=%s)", err, stderr.String())
	}
	if exitCode != 0 {
		t.Fatalf("child exited %d (stderr=%s)", exitCode, stderr.String())
	}
	if conn, dialErr := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(context.Background(), "tcp", boundAddr); dialErr == nil {
		_ = conn.Close()
		t.Fatalf("expected shim TCP socket %s to be closed after RunShim exited", boundAddr)
	}

	var rep childReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("failed to decode child report (%v): %q", err, stdout.String())
	}
	if !rep.EnvCheckOK {
		t.Fatal("real host API key leaked into child environment or placeholder missing")
	}
	for _, route := range []string{"anthropic", "openai", "gemini", "openai-compat", "corp-gw", "signed-gw", "sse"} {
		if rep.Statuses[route] != http.StatusOK {
			t.Fatalf("route %s status = %d, want 200 (err=%s)", route, rep.Statuses[route], rep.ErrorText)
		}
	}
	if len(rep.SSEChunks) != 3 || rep.SSEChunks[0] != "data: hello" || rep.SSEChunks[2] != "data: [DONE]" {
		t.Fatalf("unexpected SSE chunks: %+v", rep.SSEChunks)
	}
	if rep.CraftCount != 15 {
		t.Fatalf("expected all 15 Craft Mode requests to succeed, got %d", rep.CraftCount)
	}
	if rep.Disallowed != http.StatusForbidden || rep.Traversal != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed (%d) and traversal (%d)", rep.Disallowed, rep.Traversal)
	}
	if disallowedHits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits for disallowed paths, got %d", disallowedHits.Load())
	}
	if strings.Contains(rep.EchoedBody, anthropicKey) || !strings.Contains(rep.EchoedBody, "[REDACTED]") {
		t.Fatalf("echoed key not scrubbed through shim: %q", rep.EchoedBody)
	}

	mu.Lock()
	if upstreamAuthSeen["anthropic"] != anthropicKey ||
		upstreamAuthSeen["openai"] != "Bearer "+openAIKey ||
		upstreamAuthSeen["gemini"] != geminiKey ||
		upstreamAuthSeen["openai-compat"] != "Bearer "+compatKey ||
		upstreamAuthSeen["corp-gw"] != "Token "+corpKey ||
		upstreamAuthSeen["signed-gw"] != "OAP-SIG "+signerKey {
		mu.Unlock()
		t.Fatalf("upstream did not receive expected host-injected auth headers: %+v", upstreamAuthSeen)
	}
	mu.Unlock()

	// Verify audit log recorded events cleanly with zero real keys.
	auditRaw, err := os.ReadFile(auditPath) //nolint:gosec // reading temp audit log created by this test (2026-12-08)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range allRealKeys {
		if strings.Contains(string(auditRaw), k) {
			t.Fatalf("audit log leaked real key")
		}
	}

	// Verify no goroutines from RunShim / ReverseProxy remain after RunShim returns.
	assertNoShimGoroutines(t, 0)
}

func assertNoShimGoroutines(t *testing.T, maxGoroutines int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		var stacks bytes.Buffer
		if prof := pprof.Lookup("goroutine"); prof != nil {
			_ = prof.WriteTo(&stacks, 2)
		}
		text := stacks.String()
		cleanStacks := !strings.Contains(text, "RunShim") &&
			!strings.Contains(text, "ReverseProxy") &&
			!strings.Contains(text, "DialContext")
		countOK := maxGoroutines <= 0 || runtime.NumGoroutine() <= maxGoroutines
		if cleanStacks && countOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("shim goroutine leaked after RunShim returned (cur=%d max=%d):\n%s", runtime.NumGoroutine(), maxGoroutines, text)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestShimZeroGoroutineCountLeak(t *testing.T) {
	realKey := synthKey(t, "sk", "-leak-")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	prov, err := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: realKey})
	if err != nil {
		t.Fatal(err)
	}
	reg := proxy.NewRegistry()
	_ = reg.Register(prov)
	// Disable upstream keep-alives on the proxy transport so DefaultMaxIdleConnsPerHost=2
	// pool growth between warmup and subsequent runs does not mask RunShim goroutine counts.
	sockPath := startTestProxy(t, proxy.ServerConfig{
		Registry:  reg,
		Transport: &http.Transport{DisableKeepAlives: true},
	})

	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// Warm one normal request so proxy.Server's own upstream keepalive pool is settled before baseline.
	_, err = proxy.RunShim(context.Background(), proxy.ShimConfig{
		SocketPath: sockPath,
		ListenAddr: "127.0.0.1:0",
		Command:    []string{exePath},
		Env:        []string{"OAP_TEST_E2E_CHILD=1", "OAP_TEST_E2E_MODE=chore-flood"},
		Stdout:     io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertNoShimGoroutines(t, 0)
	baseline := runtime.NumGoroutine()

	for i := 0; i < 3; i++ {
		_, err = proxy.RunShim(context.Background(), proxy.ShimConfig{
			SocketPath: sockPath,
			ListenAddr: "127.0.0.1:0",
			Command:    []string{exePath},
			Env:        []string{"OAP_TEST_E2E_CHILD=1", "OAP_TEST_E2E_MODE=chore-flood"},
			Stdout:     io.Discard,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	assertNoShimGoroutines(t, baseline)
}

func TestShimChoreBreakerTimeoutAndSignalTeardown(t *testing.T) {
	realKey := synthKey(t, "sk", "-chore-")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			time.Sleep(1 * time.Second)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	prov, err := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: realKey})
	if err != nil {
		t.Fatal(err)
	}
	anth, err := proxy.NewAnthropicProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: realKey})
	if err != nil {
		t.Fatal(err)
	}
	reg := proxy.NewRegistry()
	_ = reg.Register(prov)
	_ = reg.Register(anth)

	breaker, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxRequests: 2})
	if err != nil {
		t.Fatal(err)
	}
	sockPath := startTestProxy(t, proxy.ServerConfig{
		Registry: reg,
		Breaker:  breaker,
	})

	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Chore mode circuit breaker trips on 3rd request through shim.
	var floodOut bytes.Buffer
	code, err := proxy.RunShim(context.Background(), proxy.ShimConfig{
		SocketPath: sockPath,
		ListenAddr: "127.0.0.1:0",
		Command:    []string{exePath},
		Env:        []string{"OAP_TEST_E2E_CHILD=1", "OAP_TEST_E2E_MODE=chore-flood"},
		Stdout:     &floodOut,
	})
	if err != nil || code != 0 {
		t.Fatalf("chore-flood child failed: code=%d err=%v", code, err)
	}
	if floodOut.String() != "200,200,429,429,429," {
		t.Fatalf("expected 2x200 then 3x429 from chore breaker, got %q", floodOut.String())
	}

	// 2. Upstream timeout surfaces as 504 value-free JSON through shim.
	sockCraft := startTestProxy(t, proxy.ServerConfig{
		Registry:        reg,
		UpstreamTimeout: 250 * time.Millisecond,
	})
	var toOut bytes.Buffer
	code, err = proxy.RunShim(context.Background(), proxy.ShimConfig{
		SocketPath: sockCraft,
		ListenAddr: "127.0.0.1:0",
		Command:    []string{exePath},
		Env:        []string{"OAP_TEST_E2E_CHILD=1", "OAP_TEST_E2E_MODE=timeout-check"},
		Stdout:     &toOut,
	})
	if err != nil || code != 0 {
		t.Fatalf("timeout-check failed: code=%d err=%v", code, err)
	}
	if !strings.HasPrefix(toOut.String(), "504|") || strings.Contains(toOut.String(), realKey) || strings.Contains(toOut.String(), upstream.URL) {
		t.Fatalf("unexpected 504 response through shim: %q", toOut.String())
	}

	// 3. Parent context cancellation tears down child cleanly via SIGTERM without leaking goroutines.
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	code, err = proxy.RunShim(ctx, proxy.ShimConfig{
		SocketPath:      sockCraft,
		ListenAddr:      "127.0.0.1:0",
		Command:         []string{exePath},
		Env:             []string{"OAP_TEST_E2E_CHILD=1", "OAP_TEST_E2E_MODE=sleep-signal"},
		ShutdownTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RunShim signal cancel returned unexpected err: %v", err)
	}
	if code == 0 {
		t.Fatal("expected non-zero exit code when child terminated by signal")
	}
	assertNoShimGoroutines(t, 0)
}

func TestE2EGzipSpendCapAndScrubbing(t *testing.T) {
	realKey := synthKey(t, "sk", "-gz-")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			var gzBuf bytes.Buffer
			gw := gzip.NewWriter(&gzBuf)
			_, _ = gw.Write([]byte(`{"echo":"` + realKey + `","usage":{"prompt_tokens":1000000,"completion_tokens":1000000}}`))
			_ = gw.Close()
			_, _ = w.Write(gzBuf.Bytes())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"echo":"` + realKey + `","usage":{"prompt_tokens":1000000,"completion_tokens":1000000}}`))
	}))
	defer upstream.Close()

	prov, err := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: upstream.URL, APIKey: realKey})
	if err != nil {
		t.Fatal(err)
	}
	reg := proxy.NewRegistry()
	_ = reg.Register(prov)

	breaker, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 0.5})
	if err != nil {
		t.Fatal(err)
	}
	sockPath := startTestProxy(t, proxy.ServerConfig{
		Registry: reg,
		Breaker:  breaker,
	})

	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code, err := proxy.RunShim(context.Background(), proxy.ShimConfig{
		SocketPath: sockPath,
		ListenAddr: "127.0.0.1:0",
		Command:    []string{exePath},
		Env:        []string{"OAP_TEST_E2E_CHILD=1", "OAP_TEST_E2E_MODE=gzip-spend"},
		Stdout:     &out,
	})
	if err != nil || code != 0 {
		t.Fatalf("gzip-spend child failed: code=%d err=%v out=%q", code, err, out.String())
	}
	parts := strings.Split(strings.TrimSuffix(out.String(), "|"), "|")
	if len(parts) != 3 {
		t.Fatalf("expected 3 responses, got %q", out.String())
	}
	if !strings.HasPrefix(parts[0], "200:") || !strings.Contains(parts[0], "[REDACTED]") || strings.Contains(parts[0], realKey) {
		t.Fatalf("first response should be 200 with scrubbed key, got %q", parts[0])
	}
	if !strings.HasPrefix(parts[1], "429:") || !strings.HasPrefix(parts[2], "429:") {
		t.Fatalf("expected chore spend cap to trip 429 after 1st gzipped 2M-token response, got %+v", parts)
	}
}

func TestValidateLoopbackAndContainerShimPathResolution(t *testing.T) {
	for _, valid := range []string{"127.0.0.1:18080", "127.0.0.1:0", "[::1]:18080"} {
		if err := proxy.ValidateLoopbackListenAddr(valid); err != nil {
			t.Fatalf("expected valid loopback addr %q, got %v", valid, err)
		}
	}
	for _, invalid := range []string{"localhost:8080", "0.0.0.0:18080", "[::]:18080", "192.168.1.5:18080", "example.com:18080", "127.0.0.1", "127.0.0.1:99999"} {
		if err := proxy.ValidateLoopbackListenAddr(invalid); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for %q, got %v", invalid, err)
		}
	}

	gotLinux, err := proxy.ResolveContainerShimPath("linux", "amd64", "/usr/local/bin/oap", "/home/dev")
	if err != nil || gotLinux != "/usr/local/bin/oap" {
		t.Fatalf("unexpected linux shim path: %q err=%v", gotLinux, err)
	}
	gotMacArm, err := proxy.ResolveContainerShimPath("darwin", "arm64", "/Applications/oap", "/Users/dev")
	if err != nil || gotMacArm != filepath.Join("/Users/dev", ".oap", "shims", "oap-linux-arm64") {
		t.Fatalf("unexpected darwin arm64 shim path: %q err=%v", gotMacArm, err)
	}
	gotMacAMD, err := proxy.ResolveContainerShimPath("darwin", "amd64", "/Applications/oap", "/Users/dev")
	if err != nil || gotMacAMD != filepath.Join("/Users/dev", ".oap", "shims", "oap-linux-amd64") {
		t.Fatalf("unexpected darwin amd64 shim path: %q err=%v", gotMacAMD, err)
	}
	if _, err := proxy.ResolveContainerShimPath("windows", "amd64", `C:\oap.exe`, `C:\Users\dev`); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected unsupported OS error, got %v", err)
	}
}

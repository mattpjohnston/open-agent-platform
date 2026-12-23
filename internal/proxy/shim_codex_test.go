package proxy_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
)

func TestShimCodexParityEnvConfigAndResponsesHTTP(t *testing.T) {
	realOpenAIKey := synthKey(t, "sk", "-codex-")
	var (
		mu       sync.Mutex
		seenAuth string
		seenPath string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenAuth = r.Header.Get("Authorization")
		seenPath = r.URL.Path
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"resp_1","model":"gpt-5-codex","usage":{"input_tokens":18,"output_tokens":7}}`))
	}))
	defer upstream.Close()

	prov, err := proxy.NewOpenAIProvider(proxy.BuiltinConfig{
		BaseURL: upstream.URL,
		APIKey:  realOpenAIKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := proxy.NewRegistry()
	if err := reg.Register(prov); err != nil {
		t.Fatal(err)
	}
	sockPath := startTestProxy(t, proxy.ServerConfig{Registry: reg})

	// 1. Verify BuildChildEnv replaces host CODEX_API_KEY, strips host CODEX_HOME, and sets loopback URLs.
	env := proxy.BuildChildEnv([]string{
		"PATH=/usr/bin",
		"CODEX_API_KEY=" + realOpenAIKey,
		"CODEX_HOME=/home/user/.codex",
	}, "127.0.0.1:18080", proxy.DefaultPlaceholderToken)
	envMap := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			envMap[k] = v
		}
	}
	if envMap["CODEX_API_KEY"] != proxy.DefaultPlaceholderToken {
		t.Fatalf("expected placeholder CODEX_API_KEY, got %q", envMap["CODEX_API_KEY"])
	}
	if _, leakedHome := envMap["CODEX_HOME"]; leakedHome {
		t.Fatal("expected host CODEX_HOME to be stripped from child env")
	}
	if envMap["CODEX_BASE_URL"] != "http://127.0.0.1:18080/openai/v1" || envMap["OPENAI_RESPONSES_URL"] != "http://127.0.0.1:18080/openai/v1/responses" {
		t.Fatalf("unexpected codex URLs: base=%q responses=%q", envMap["CODEX_BASE_URL"], envMap["OPENAI_RESPONSES_URL"])
	}

	// 2. Verify RunShim injects ephemeral CODEX_HOME/config.toml pointing to loopback HTTP /v1/responses
	// and routes POST /openai/v1/responses cleanly to upstream with host API key swap.
	var stdout, stderr bytes.Buffer
	readyCh := make(chan string, 1)
	var shimDone = make(chan struct{})
	var exitCode int
	var shimErr error
	go func() {
		defer close(shimDone)
		exitCode, shimErr = proxy.RunShim(context.Background(), proxy.ShimConfig{
			SocketPath:       sockPath,
			ListenAddr:       "127.0.0.1:0",
			PlaceholderToken: proxy.DefaultPlaceholderToken,
			Env:              []string{"PATH=" + os.Getenv("PATH"), "CODEX_API_KEY=" + realOpenAIKey, "CODEX_HOME=/host/secret/codex"},
			Command:          []string{"/bin/sh", "-c", `cat "$CODEX_HOME/config.toml"; echo "---KEY=$CODEX_API_KEY---"; sleep 0.2`},
			Stdout:           &stdout,
			Stderr:           &stderr,
			OnReady: func(boundAddr string) {
				readyCh <- boundAddr
			},
		})
	}()

	boundAddr := <-readyCh
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+boundAddr+"/openai/v1/responses", strings.NewReader(`{"model":"gpt-5-codex","input":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("POST /openai/v1/responses via shim failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "resp_1") {
		t.Fatalf("unexpected /v1/responses response: status=%d body=%s", resp.StatusCode, string(body))
	}

	<-shimDone
	if shimErr != nil || exitCode != 0 {
		t.Fatalf("RunShim failed: code=%d err=%v stderr=%s", exitCode, shimErr, stderr.String())
	}
	outText := stdout.String()
	for _, want := range []string{
		`base_url = "http://` + boundAddr + `/openai/v1"`,
		`env_key = "CODEX_API_KEY"`,
		`wire_api = "responses"`,
		`supports_websockets = false`,
		`---KEY=` + proxy.DefaultPlaceholderToken + `---`,
	} {
		if !strings.Contains(outText, want) {
			t.Fatalf("shim codex config missing %q:\n%s", want, outText)
		}
	}
	if strings.Contains(outText, realOpenAIKey) {
		t.Fatal("real OpenAI key leaked into shim child output")
	}

	mu.Lock()
	defer mu.Unlock()
	if seenPath != "/v1/responses" || seenAuth != "Bearer "+realOpenAIKey {
		t.Fatalf("upstream mismatch: path=%q auth=%q", seenPath, seenAuth)
	}
}

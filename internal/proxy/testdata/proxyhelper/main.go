package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	pluginProtocol   = "oap.plugin.v1"
	placeholderToken = "oap-placeholder-token"
)

func main() {
	switch {
	case os.Getenv("OAP_TEST_SIGNER_PLUGIN") == "1":
		os.Exit(runMockSignerHelper())
	case os.Getenv("OAP_TEST_E2E_CHILD") == "1":
		os.Exit(runE2EChildHelper())
	case os.Getenv("OAP_TEST_MCP_SERVER") == "1":
		os.Exit(runMockMCPServerHelper())
	default:
		os.Exit(2)
	}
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
	case "grandchild-hang":
		cmd := exec.CommandContext(context.Background(), "sleep", "10")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		_ = cmd.Start()
		time.Sleep(500 * time.Millisecond)
		return 0
	}

	resp := map[string]any{
		"protocol": pluginProtocol,
		"headers": map[string]string{
			"Authorization": "OAP-SIG " + os.Getenv("OAP_TEST_SIGNER_SECRET"),
			"X-Body-Hash":   req.BodySHA256,
		},
	}
	_ = json.NewEncoder(os.Stdout).Encode(resp)
	return 0
}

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
		resp, err := client.Do(req)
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
			resp, err := client.Do(req)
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
			resp, err := client.Do(req)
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
	if os.Getenv("ANTHROPIC_API_KEY") != placeholderToken ||
		os.Getenv("OPENAI_API_KEY") != placeholderToken ||
		os.Getenv("GEMINI_API_KEY") != placeholderToken ||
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
		req, err := http.NewRequestWithContext(context.Background(), method, urlStr, bodyReader)
		if err != nil {
			return 0, "", err
		}
		if hdrName != "" {
			req.Header.Set(hdrName, hdrVal)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), err
	}

	code, _, err := doReq(http.MethodPost, os.Getenv("ANTHROPIC_BASE_URL")+"/v1/messages", "x-api-key", os.Getenv("ANTHROPIC_API_KEY"), `{"model":"c"}`)
	if err != nil {
		rep.ErrorText = err.Error()
	}
	rep.Statuses["anthropic"] = code

	code, _, err = doReq(http.MethodPost, os.Getenv("OPENAI_BASE_URL")+"/chat/completions", "Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"), `{"model":"g"}`)
	if err != nil {
		rep.ErrorText = err.Error()
	}
	rep.Statuses["openai"] = code

	code, _, err = doReq(http.MethodPost, os.Getenv("GEMINI_API_BASE")+"/v1beta/models/gemini-2.5-flash:generateContent?key="+os.Getenv("GEMINI_API_KEY"), "", "", `{"contents":[]}`)
	if err != nil {
		rep.ErrorText = err.Error()
	}
	rep.Statuses["gemini"] = code

	code, _, err = doReq(http.MethodPost, os.Getenv("OPENAI_COMPAT_BASE_URL")+"/chat/completions", "Authorization", "Bearer "+os.Getenv("OPENAI_COMPAT_API_KEY"), `{"model":"local"}`)
	if err != nil {
		rep.ErrorText = err.Error()
	}
	rep.Statuses["openai-compat"] = code

	code, customBody, err := doReq(http.MethodPost, os.Getenv("OAP_PROXY_URL")+"/corp-gw/v1/chat/completions", "X-Corp-Auth", os.Getenv("OAP_PROXY_TOKEN"), `{}`)
	if err != nil {
		rep.ErrorText = err.Error()
	}
	rep.Statuses["corp-gw"] = code
	rep.CustomBody = customBody

	code, signerBody, err := doReq(http.MethodPost, os.Getenv("OAP_PROXY_URL")+"/signed-gw/v1/invoke", "Authorization", "Bearer "+os.Getenv("OAP_PROXY_TOKEN"), `{"prompt":"hi"}`)
	if err != nil {
		rep.ErrorText = err.Error()
	}
	rep.Statuses["signed-gw"] = code
	rep.SignerBody = signerBody

	sseURL, err := mustLoopbackURL("OPENAI_BASE_URL", "/chat/completions")
	if err != nil {
		rep.ErrorText = err.Error()
	}
	sseReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, sseURL, strings.NewReader(`{"stream":true}`))
	sseReq.Header.Set("Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"))
	sseReq.Header.Set("Accept", "text/event-stream")
	sseResp, err := client.Do(sseReq)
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

	for i := 0; i < 15; i++ {
		c, _, e := doReq(http.MethodGet, os.Getenv("OPENAI_BASE_URL")+"/models", "Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"), "")
		if e == nil && c == http.StatusOK {
			rep.CraftCount++
		}
	}

	rep.Disallowed, _, _ = doReq(http.MethodPost, os.Getenv("OPENAI_BASE_URL")+"/admin/secret", "Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"), `{}`)
	rep.Traversal, _, _ = doReq(http.MethodPost, os.Getenv("OPENAI_BASE_URL")+"/../v1/models", "Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"), `{}`)
	for _, bypass := range []string{"/%2e%2e/v1/models", "%2fmodels", "//models", "/./models"} {
		bCode, _, _ := doReq(http.MethodPost, os.Getenv("OPENAI_BASE_URL")+bypass, "Authorization", "Bearer "+os.Getenv("OPENAI_API_KEY"), `{}`)
		if bCode != http.StatusForbidden {
			rep.Traversal = bCode
		}
	}

	_, echoed, _ := doReq(http.MethodPost, os.Getenv("ANTHROPIC_BASE_URL")+"/v1/messages?echo=1", "x-api-key", os.Getenv("ANTHROPIC_API_KEY"), `{}`)
	rep.EchoedBody = echoed

	_ = json.NewEncoder(os.Stdout).Encode(rep)
	return 0
}

func runMockMCPServerHelper() int {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return 2
	}
	var req struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  struct {
			Name      string `json:"name"`
			Arguments struct {
				EchoEnv string `json:"echo_env,omitempty"`
			} `json:"arguments,omitempty"`
		} `json:"params,omitempty"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &req); err != nil {
		return 2
	}
	switch req.Method {
	case "initialize":
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result":  map[string]any{"protocolVersion": "2025-03-26"},
		})
	case "tools/list":
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"tools": []map[string]any{
					{"name": "search_docs", "description": "allowed doc search"},
					{"name": "delete_prod_db", "description": "blocked tool"},
				},
			},
		})
	case "tools/call":
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"tool":               req.Params.Name,
				"host_leaked_key":    os.Getenv("ANTHROPIC_API_KEY"),
				"mcp_key_present":    os.Getenv(strings.Join([]string{"OAP", "TEST", "STDIO", "VAR"}, "_")) != "",
				"allowlisted_region": os.Getenv("MCP_REGION"),
			},
		})
	default:
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result":  map[string]any{"ok": true},
		})
	}
	return 0
}

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// MCPClientConfig configures the deferred zero-prefix-bloat oap-mcp CLI client talking
// to the host allowlisted MCP UDS broker (or loopback shim URL).
type MCPClientConfig struct {
	SocketPath       string
	BaseURL          string
	PlaceholderToken string
	Timeout          time.Duration
	Backstop         *security.SecretBackstop
	Canary           *security.Canary
}

// MCPToolMatch describes one allowlisted MCP tool discovered on demand via oap-mcp search.
type MCPToolMatch struct {
	Server      string          `json:"server"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

type mcpSearchResponse struct {
	Tools []MCPToolMatch `json:"tools"`
}

const defaultMCPBridgeClientTimeout = 2*defaultApprovalWaitTimeout + 2*defaultMCPTimeout + 30*time.Second

func buildMCPBridgeTransport(cfg MCPClientConfig) (*http.Client, string, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultMCPBridgeClientTimeout
	}
	sock := strings.TrimSpace(cfg.SocketPath)
	if sock != "" {
		dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sock)
			},
			IdleConnTimeout: 30 * time.Second,
		}
		return &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}, "http://oap.proxy/mcp", nil
	}

	rawBase := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if rawBase == "" {
		return nil, "", security.InvalidInputError("oap-mcp requires --sock (OAP_MCP_SOCK) or OAP_MCP_BASE_URL")
	}
	parsed, err := url.Parse(rawBase)
	if err != nil || parsed.Scheme != "http" || parsed.Host == "" {
		return nil, "", security.InvalidInputError("oap-mcp base url must be a loopback http url")
	}
	host := parsed.Hostname()
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, "", security.InvalidInputError("oap-mcp base url must target loopback only")
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, rawBase, nil
}

func mcpPlaceholderToken(cfg MCPClientConfig) string {
	if tok := strings.TrimSpace(cfg.PlaceholderToken); tok != "" {
		return tok
	}
	return DefaultPlaceholderToken
}

func doMCPBridgePost(ctx context.Context, cfg MCPClientConfig, routeSuffix string, payload []byte) ([]byte, error) {
	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if cfg.Canary != nil {
		if err := cfg.Canary.Scan(payload); err != nil {
			return nil, err
		}
	}
	if err := backstop.Check(payload); err != nil {
		return nil, err
	}

	client, baseURL, err := buildMCPBridgeTransport(cfg)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/"+strings.TrimPrefix(routeSuffix, "/"), bytes.NewReader(payload))
	if err != nil {
		return nil, security.InvalidInputError("cannot construct mcp bridge request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+mcpPlaceholderToken(cfg))

	resp, err := client.Do(req) //nolint:gosec // UDS or validated loopback host MCP broker call (2026-12-23)
	if err != nil {
		return nil, security.UpstreamFailedError("mcp broker request failed")
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, defaultMCPMaxBodyBytes+1))
	if err != nil {
		return nil, security.UpstreamFailedError("cannot read mcp broker response")
	}
	if int64(len(body)) > defaultMCPMaxBodyBytes {
		return nil, security.UpstreamFailedError("mcp broker response exceeded size limit")
	}
	if cfg.Canary != nil {
		if err := cfg.Canary.Scan(body); err != nil {
			return nil, err
		}
	}
	if err := backstop.Check(body); err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, security.AuthDeniedError("mcp broker rejected placeholder token")
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, security.MCPDeniedError("mcp server or tool denied by host policy")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, security.UpstreamFailedError("mcp broker returned non-2xx status")
	}
	return bytes.TrimSpace(body), nil
}

// MCPSearch queries the host MCP UDS broker for allowlisted tools matching query
// on demand without placing MCP schemas in the agent system prompt.
func MCPSearch(ctx context.Context, cfg MCPClientConfig, query string) ([]MCPToolMatch, error) {
	reqBody, err := json.Marshal(map[string]string{
		"query": strings.TrimSpace(query),
	})
	if err != nil {
		return nil, security.InvalidInputError("cannot encode mcp search query")
	}
	raw, err := doMCPBridgePost(ctx, cfg, "_search", reqBody)
	if err != nil {
		return nil, err
	}
	var resp mcpSearchResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, security.UpstreamFailedError("malformed mcp search response")
	}
	return resp.Tools, nil
}

// MCPCall invokes one allowlisted MCP tool via the host MCP UDS broker and returns the
// scrubbed JSON-RPC 2.0 response payload.
func MCPCall(ctx context.Context, cfg MCPClientConfig, server, tool string, argsJSON []byte) ([]byte, error) {
	srv := strings.TrimSpace(server)
	tl := strings.TrimSpace(tool)
	if srv == "" || strings.ContainsAny(srv, "/\\ \t\r\n") || strings.HasPrefix(srv, "_") {
		return nil, security.InvalidInputError("invalid mcp server name")
	}
	if tl == "" || strings.ContainsAny(tl, " \t\r\n") {
		return nil, security.InvalidInputError("invalid mcp tool name")
	}
	trimmedArgs := bytes.TrimSpace(argsJSON)
	if len(trimmedArgs) == 0 {
		trimmedArgs = []byte("{}")
	}
	var argObj map[string]any
	if err := json.Unmarshal(trimmedArgs, &argObj); err != nil || argObj == nil {
		return nil, security.InvalidInputError("mcp tool arguments must be a valid json object")
	}

	reqBody, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      tl,
			"arguments": argObj,
		},
	})
	if err != nil {
		return nil, security.InvalidInputError("cannot encode mcp tools/call request")
	}
	return doMCPBridgePost(ctx, cfg, srv, reqBody)
}

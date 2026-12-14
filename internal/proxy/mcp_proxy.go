package proxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultMCPTimeout      = 15 * time.Second
	defaultMCPMaxBodyBytes = 1 << 20
)

type mcpAuthContextKey struct{}

func withMCPPlaceholderValidated(ctx context.Context) context.Context {
	return context.WithValue(ctx, mcpAuthContextKey{}, true)
}

func isMCPPlaceholderValidated(ctx context.Context) bool {
	v, _ := ctx.Value(mcpAuthContextKey{}).(bool)
	return v
}

// CheckRepoMCPBlocked fails closed if a repository contains any committed or generated .mcp.json file.
func CheckRepoMCPBlocked(repoDir string) error {
	cleanDir := strings.TrimSpace(repoDir)
	if cleanDir == "" {
		return security.InvalidInputError("repository path must not be empty")
	}
	absDir, err := filepath.Abs(cleanDir)
	if err != nil {
		return security.InvalidInputError("cannot resolve repository path")
	}
	var blocked bool
	walkErr := filepath.WalkDir(absDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(d.Name(), ".mcp.json") {
			blocked = true
			return fs.SkipAll
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, fs.SkipAll) {
		return security.InvalidInputError("cannot inspect repository for .mcp.json")
	}
	if blocked {
		return security.MCPDeniedError("repository .mcp.json configuration is blocked by host policy")
	}
	return nil
}

// MCPProxyConfig configures host-mediated JSON-RPC 2.0 MCP forwarding over UDS.
type MCPProxyConfig struct {
	Servers          []domain.MCPServerSpec
	PlaceholderToken string
	LookupEnv        func(string) string
	Timeout          time.Duration
	MaxBodyBytes     int64
	AuditLog         *security.AuditLog
	Backstop         *security.SecretBackstop
	Canary           *security.Canary
	Transport        http.RoundTripper
}

type mcpServerEntry struct {
	spec         domain.MCPServerSpec
	allowedTools map[string]bool
}

// MCPProxy enforces strict server/method/tool allowlists, host-only credential injection,
// response/request secret scanning, and audit logging across stdio and http MCP backends.
type MCPProxy struct {
	servers          map[string]mcpServerEntry
	placeholderToken string
	lookupEnv        func(string) string
	timeout          time.Duration
	maxBodyBytes     int64
	auditLog         *security.AuditLog
	backstop         *security.SecretBackstop
	canary           *security.Canary
	client           *http.Client
}

type mcpRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpToolCallParams struct {
	Name string `json:"name"`
}

// NewMCPProxy validates cfg and constructs a fail-closed host MCP proxy handler.
func NewMCPProxy(cfg MCPProxyConfig) (*MCPProxy, error) {
	if strings.TrimSpace(cfg.PlaceholderToken) == "" {
		cfg.PlaceholderToken = DefaultPlaceholderToken
	}
	lookupEnv := cfg.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultMCPTimeout
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMCPMaxBodyBytes
	}
	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	transport := cfg.Transport
	if transport == nil {
		transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout: 15 * time.Second,
			IdleConnTimeout:     60 * time.Second,
		}
	}

	servers := make(map[string]mcpServerEntry, len(cfg.Servers))
	for _, spec := range cfg.Servers {
		if err := spec.Validate(); err != nil {
			return nil, security.MCPDeniedError("invalid mcp server configuration")
		}
		if _, exists := servers[spec.Name]; exists {
			return nil, security.MCPDeniedError("duplicate mcp server name")
		}
		tools := make(map[string]bool, len(spec.AllowedTools))
		for _, t := range spec.AllowedTools {
			tools[strings.TrimSpace(t)] = true
		}
		servers[spec.Name] = mcpServerEntry{
			spec:         spec,
			allowedTools: tools,
		}
	}

	return &MCPProxy{
		servers:          servers,
		placeholderToken: cfg.PlaceholderToken,
		lookupEnv:        lookupEnv,
		timeout:          timeout,
		maxBodyBytes:     maxBody,
		auditLog:         cfg.AuditLog,
		backstop:         backstop,
		canary:           cfg.Canary,
		client: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				// Prevent SSRF pivots via HTTP 3xx redirects from allowlisted MCP URLs.
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// ServeHTTP enforces placeholder auth, path/server/method/tool allowlists, secret & canary
// scanning, and host-side credential mediation for POST /mcp/<server> (or /<server>).
func (p *MCPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		p.writeDeniedAudit(w, http.StatusMethodNotAllowed, "method_not_allowed", "mcp proxy requires POST requests", "", "")
		return
	}

	rawPath := rawPathBeforeQuery(r)
	if hasUnsafePathSyntax(rawPath) || hasUnsafePathSyntax(r.URL.Path) {
		p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "unsafe mcp request path", "", "")
		return
	}

	if !isMCPPlaceholderValidated(r.Context()) && !p.validPlaceholder(r) {
		p.writeDeniedAudit(w, http.StatusUnauthorized, "unauthorized", "invalid or missing placeholder token", "", "")
		return
	}

	serverName, ok := extractMCPServerName(r.URL.Path)
	if !ok {
		p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "missing or invalid mcp server route", "", "")
		return
	}
	entry, exists := p.servers[serverName]
	if !exists {
		p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "mcp server is not allowlisted", "[UNKNOWN_MCP_SERVER]", "")
		return
	}

	rawReq, err := io.ReadAll(io.LimitReader(r.Body, p.maxBodyBytes+1))
	_ = r.Body.Close()
	if err != nil {
		p.writeDeniedAudit(w, http.StatusBadRequest, "invalid_input", "cannot read mcp request body", serverName, "")
		return
	}
	if int64(len(rawReq)) > p.maxBodyBytes {
		p.writeDeniedAudit(w, http.StatusRequestEntityTooLarge, "invalid_input", "mcp request exceeds size limit", serverName, "")
		return
	}

	if berr := p.backstop.Check(rawReq); berr != nil {
		p.writeDeniedAudit(w, http.StatusForbidden, "secret_detected", "mcp request blocked by host secret guard", serverName, "")
		return
	}
	if p.canary != nil {
		if cerr := p.canary.Scan(rawReq); cerr != nil {
			p.writeDeniedAudit(w, http.StatusForbidden, "canary_leak", "mcp request blocked by canary guard", serverName, "")
			return
		}
	}

	var rpcReq mcpRPCRequest
	if err := json.Unmarshal(bytes.TrimSpace(rawReq), &rpcReq); err != nil || rpcReq.JSONRPC != "2.0" {
		p.writeDeniedAudit(w, http.StatusBadRequest, "invalid_input", "mcp request must be valid JSON-RPC 2.0", serverName, "")
		return
	}
	if !isAllowedMCPMethod(rpcReq.Method) {
		p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "mcp method is not allowlisted", serverName, "")
		return
	}

	if rpcReq.Method == "tools/call" {
		var callParams mcpToolCallParams
		if err := json.Unmarshal(rpcReq.Params, &callParams); err != nil || !entry.allowedTools[callParams.Name] {
			p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "mcp tool is not allowlisted", serverName, rpcReq.Method)
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), p.timeout)
	defer cancel()

	var respBytes []byte
	switch entry.spec.Transport {
	case "stdio":
		respBytes, err = p.invokeStdio(ctx, entry.spec, bytes.TrimSpace(rawReq))
	case "http":
		respBytes, err = p.invokeHTTP(ctx, entry.spec, bytes.TrimSpace(rawReq))
	default:
		err = security.MCPDeniedError("unsupported mcp server transport")
	}
	if err != nil {
		status := http.StatusBadGateway
		code := "upstream_failed"
		if errors.Is(err, security.ErrUnauthorized) {
			code = "upstream_auth_unconfigured"
		} else if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
			code = "upstream_timeout"
		}
		p.writeDeniedAudit(w, status, code, "mcp backend call failed", serverName, rpcReq.Method)
		return
	}

	if containsAnySecretBytes(respBytes, p.collectKnownSecrets()) {
		p.writeDeniedAudit(w, http.StatusBadGateway, "secret_detected", "mcp response blocked because it contains host secret", serverName, rpcReq.Method)
		return
	}
	if berr := p.backstop.Check(respBytes); berr != nil {
		p.writeDeniedAudit(w, http.StatusBadGateway, "secret_detected", "mcp response blocked by host secret guard", serverName, rpcReq.Method)
		return
	}
	if p.canary != nil {
		if cerr := p.canary.Scan(respBytes); cerr != nil {
			p.writeDeniedAudit(w, http.StatusBadGateway, "canary_leak", "mcp response blocked by canary guard", serverName, rpcReq.Method)
			return
		}
	}

	if rpcReq.Method == "tools/list" {
		filtered, ferr := filterMCPToolsResponse(respBytes, entry.allowedTools)
		if ferr != nil {
			p.writeDeniedAudit(w, http.StatusBadGateway, "upstream_failed", "mcp backend returned invalid tools/list response", serverName, rpcReq.Method)
			return
		}
		respBytes = filtered
	}

	p.recordAudit(serverName, rpcReq.Method, http.StatusOK, "allow", "ok")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}

func extractMCPServerName(reqPath string) (string, bool) {
	trimmed := strings.TrimPrefix(reqPath, "/")
	if trimmed == "mcp" {
		return "", false
	}
	trimmed = strings.TrimPrefix(trimmed, "mcp/")
	if trimmed == "" || strings.ContainsRune(trimmed, '/') {
		return "", false
	}
	return trimmed, true
}

func isAllowedMCPMethod(method string) bool {
	switch method {
	case "initialize", "ping", "tools/list", "tools/call":
		return true
	default:
		return false
	}
}

func (p *MCPProxy) validPlaceholder(r *http.Request) bool {
	expected := []byte(p.placeholderToken)
	var candidates []string
	if auth := r.Header.Get("Authorization"); auth != "" {
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			candidates = append(candidates, strings.TrimSpace(auth[len("bearer "):]))
		} else {
			candidates = append(candidates, strings.TrimSpace(auth))
		}
	}
	if tok := r.Header.Get("OAP-Proxy-Token"); tok != "" {
		candidates = append(candidates, strings.TrimSpace(tok))
	}
	for _, cand := range candidates {
		if len(cand) == len(expected) && subtle.ConstantTimeCompare([]byte(cand), expected) == 1 {
			return true
		}
	}
	return false
}

func (p *MCPProxy) buildMinimalStdioEnv(spec domain.MCPServerSpec) ([]string, error) {
	allowed := make(map[string]bool)
	for _, k := range spec.EnvAllowlist {
		allowed[k] = true
	}
	if spec.APIKeyEnv != "" {
		allowed[spec.APIKeyEnv] = true
	}

	keys := make([]string, 0, len(allowed))
	for k := range allowed {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	pathVal := p.lookupEnv("PATH")
	if strings.TrimSpace(pathVal) == "" {
		pathVal = "/usr/local/bin:/usr/bin:/bin"
	}
	env := []string{"PATH=" + pathVal}
	for _, k := range keys {
		val := p.lookupEnv(k)
		if k == spec.APIKeyEnv && strings.TrimSpace(val) == "" {
			return nil, security.AuthDeniedError("host mcp credential is unavailable")
		}
		if val != "" {
			env = append(env, k+"="+val)
		}
	}
	return env, nil
}

func (p *MCPProxy) invokeStdio(ctx context.Context, spec domain.MCPServerSpec, reqBytes []byte) ([]byte, error) {
	env, err := p.buildMinimalStdioEnv(spec)
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, spec.Command[0], spec.Command[1:]...) //nolint:gosec // host-configured mcp stdio server command (2026-12-14)
	configureSignerProcessGroup(cmd)
	cmd.Env = env
	cmd.Stdin = bytes.NewReader(append(append([]byte(nil), reqBytes...), '\n'))

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: int(p.maxBodyBytes) + 1}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 4 << 10}

	if startErr := cmd.Start(); startErr != nil {
		return nil, security.PluginFailedError("mcp stdio server failed to start")
	}
	defer killSignerProcessGroup(cmd)

	if waitErr := cmd.Wait(); waitErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, context.DeadlineExceeded
		}
		return nil, security.UpstreamFailedError("mcp stdio server exited with error")
	}
	if int64(stdout.Len()) > p.maxBodyBytes {
		return nil, security.UpstreamFailedError("mcp stdio response exceeded size limit")
	}
	out := bytes.TrimSpace(stdout.Bytes())
	if !json.Valid(out) {
		return nil, security.UpstreamFailedError("mcp stdio server emitted invalid json")
	}
	return out, nil
}

func (p *MCPProxy) invokeHTTP(ctx context.Context, spec domain.MCPServerSpec, reqBytes []byte) ([]byte, error) {
	outReq, err := http.NewRequestWithContext(ctx, http.MethodPost, spec.BaseURL, bytes.NewReader(reqBytes))
	if err != nil {
		return nil, security.InvalidInputError("cannot construct mcp http request")
	}
	outReq.Header.Set("Content-Type", "application/json")
	outReq.Header.Set("Accept", "application/json")

	if spec.APIKeyEnv != "" {
		secret := strings.TrimSpace(p.lookupEnv(spec.APIKeyEnv))
		if secret == "" {
			return nil, security.AuthDeniedError("host mcp credential is unavailable")
		}
		hdr := strings.TrimSpace(spec.AuthHeader)
		if hdr == "" {
			hdr = "Authorization"
		}
		val := secret
		if strings.EqualFold(hdr, "Authorization") && !strings.HasPrefix(strings.ToLower(secret), "bearer ") {
			val = "Bearer " + secret
		}
		outReq.Header.Set(hdr, val)
	}

	resp, err := p.client.Do(outReq) //nolint:gosec // intentional host forwarding to allowlisted mcp base_url (2026-12-14)
	if err != nil {
		if isTimeoutErr(err) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, context.DeadlineExceeded
		}
		return nil, security.UpstreamFailedError("mcp http request failed")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, security.UpstreamFailedError("mcp http upstream returned non-2xx status")
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, p.maxBodyBytes+1))
	if err != nil {
		return nil, security.UpstreamFailedError("cannot read mcp http response")
	}
	if int64(len(raw)) > p.maxBodyBytes {
		return nil, security.UpstreamFailedError("mcp http response exceeded size limit")
	}
	trimmed := bytes.TrimSpace(raw)
	if !json.Valid(trimmed) {
		return nil, security.UpstreamFailedError("mcp http upstream emitted invalid json")
	}
	return trimmed, nil
}

func (p *MCPProxy) collectKnownSecrets() [][]byte {
	seen := make(map[string]struct{})
	add := func(val string) {
		val = strings.TrimSpace(val)
		if len(val) < 8 {
			return
		}
		seen[val] = struct{}{}
	}
	for _, entry := range p.servers {
		if entry.spec.APIKeyEnv != "" {
			add(p.lookupEnv(entry.spec.APIKeyEnv))
		}
		for _, k := range entry.spec.EnvAllowlist {
			add(p.lookupEnv(k))
		}
	}
	out := make([][]byte, 0, len(seen))
	for s := range seen {
		out = append(out, []byte(s))
	}
	return out
}

func filterMCPToolsResponse(raw []byte, allowed map[string]bool) ([]byte, error) {
	var env map[string]json.RawMessage
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	rawResult, hasResult := env["result"]
	if !hasResult {
		return raw, nil
	}
	var resultMap map[string]json.RawMessage
	if err := json.Unmarshal(rawResult, &resultMap); err != nil {
		return nil, err
	}
	rawTools, hasTools := resultMap["tools"]
	if !hasTools {
		return raw, nil
	}
	var tools []map[string]any
	if err := json.Unmarshal(rawTools, &tools); err != nil {
		return nil, err
	}
	filtered := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		name, _ := t["name"].(string)
		if allowed[name] {
			filtered = append(filtered, t)
		}
	}
	encodedTools, err := json.Marshal(filtered)
	if err != nil {
		return nil, err
	}
	resultMap["tools"] = encodedTools
	encodedResult, err := json.Marshal(resultMap)
	if err != nil {
		return nil, err
	}
	env["result"] = encodedResult
	return json.Marshal(env)
}

func (p *MCPProxy) writeDeniedAudit(w http.ResponseWriter, status int, code, msg, serverName, method string) {
	p.recordAudit(serverName, method, status, "deny", code)
	writeValueFreeJSONError(w, status, code, msg)
}

func (p *MCPProxy) recordAudit(serverName, method string, status int, outcome, detail string) {
	if p.auditLog == nil {
		return
	}
	safeServer := serverName
	if p.backstop != nil && safeServer != "" && p.backstop.HasSecret([]byte(safeServer)) {
		safeServer = "[REDACTED_SERVER]"
	}
	entry := domain.AuditEntry{
		Timestamp:  time.Now().UTC(),
		Actor:      "mcp_proxy",
		Action:     "mcp.rpc",
		Resource:   safeServer,
		Outcome:    outcome,
		Path:       method,
		StatusCode: status,
		Detail:     detail,
	}
	if err := p.auditLog.Append(entry); errors.Is(err, security.ErrSecretDetected) {
		entry.Resource = "[REDACTED_SERVER]"
		entry.Path = "[REDACTED_METHOD]"
		entry.Detail = "[REDACTED_DETAIL]"
		_ = p.auditLog.Append(entry)
	}
}

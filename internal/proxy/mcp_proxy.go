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
	"sync"
	"time"
	"unicode"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultMCPTimeout      = 15 * time.Second
	defaultMCPMaxBodyBytes = 1 << 20
	maxMCPJSONDepth        = 64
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
	canonicalDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return security.InvalidInputError("cannot resolve repository path")
	}
	info, err := os.Stat(canonicalDir)
	if err != nil || !info.IsDir() {
		return security.InvalidInputError("repository path is not a directory")
	}
	var blocked bool
	walkErr := filepath.WalkDir(canonicalDir, func(p string, d fs.DirEntry, werr error) error {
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
	Servers             []domain.MCPServerSpec
	PlaceholderToken    string
	LookupEnv           func(string) string
	Timeout             time.Duration
	ApprovalWaitTimeout time.Duration
	MaxBodyBytes        int64
	AuditLog            *security.AuditLog
	Backstop            *security.SecretBackstop
	Canary              *security.Canary
	Transport           http.RoundTripper
	ToolPolicy          *MCPToolPolicy
	SessionID           string
	PromptBroker        MCPHumanPromptBroker
}

type mcpServerEntry struct {
	spec         domain.MCPServerSpec
	allowedTools map[string]bool
}

// MCPProxy enforces strict server/method/tool allowlists, host-only credential injection,
// response/request secret scanning, and audit logging across stdio and http MCP backends.
type MCPProxy struct {
	servers             map[string]mcpServerEntry
	placeholderToken    string
	lookupEnv           func(string) string
	timeout             time.Duration
	approvalWaitTimeout time.Duration
	maxBodyBytes        int64
	auditLog            *security.AuditLog
	backstop            *security.SecretBackstop
	canary              *security.Canary
	client              *http.Client
	toolPolicy          *MCPToolPolicy
	promptBroker        MCPHumanPromptBroker

	mu              sync.RWMutex
	sessionID       string
	narrowedActive  bool
	narrowedAllowed map[string]bool
}

// SetSessionID binds the active host session identifier for persisted HumanPromptRequest cards.
func (p *MCPProxy) SetSessionID(sessionID string) {
	if p == nil {
		return
	}
	trimmed := strings.TrimSpace(sessionID)
	p.mu.Lock()
	p.sessionID = trimmed
	p.mu.Unlock()
}

func (p *MCPProxy) getSessionID() string {
	if p == nil {
		return ""
	}
	p.mu.RLock()
	sid := p.sessionID
	p.mu.RUnlock()
	return sid
}

func (p *MCPProxy) effectiveApprovalWaitTimeout() time.Duration {
	if p == nil || p.approvalWaitTimeout <= 0 {
		return defaultApprovalWaitTimeout
	}
	return p.approvalWaitTimeout
}

// ServerNames returns the sorted list of host-configured allowlisted MCP server names.
func (p *MCPProxy) ServerNames() []string {
	if p == nil {
		return nil
	}
	names := make([]string, 0, len(p.servers))
	for name := range p.servers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// SetSkillMCPAllowlist applies fail-closed dynamic skill-scoped MCP narrowing on top of
// the host oap.yaml server allowlist. It can ONLY narrow p.servers (effective ⊆ host);
// passing active=true with an empty slice denies every MCP server at call and search time.
func (p *MCPProxy) SetSkillMCPAllowlist(allowed []string, active bool) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !active {
		p.narrowedActive = false
		p.narrowedAllowed = nil
		return
	}
	set := make(map[string]bool, len(allowed))
	for _, raw := range allowed {
		key := strings.ToLower(strings.TrimSpace(raw))
		if key != "" && key != ".mcp.json" {
			set[key] = true
		}
	}
	p.narrowedActive = true
	p.narrowedAllowed = set
}

func (p *MCPProxy) isServerEffective(name string) bool {
	if _, exists := p.servers[name]; !exists {
		return false
	}
	p.mu.RLock()
	active := p.narrowedActive
	allowed := p.narrowedAllowed
	p.mu.RUnlock()
	if !active {
		return true
	}
	return allowed[strings.ToLower(name)]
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
		servers:             servers,
		placeholderToken:    cfg.PlaceholderToken,
		lookupEnv:           lookupEnv,
		timeout:             timeout,
		approvalWaitTimeout: cfg.ApprovalWaitTimeout,
		maxBodyBytes:        maxBody,
		auditLog:            cfg.AuditLog,
		backstop:            backstop,
		canary:              cfg.Canary,
		toolPolicy:          cfg.ToolPolicy,
		promptBroker:        cfg.PromptBroker,
		sessionID:           strings.TrimSpace(cfg.SessionID),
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
	if serverName == "_search" {
		p.handleSearch(w, r)
		return
	}
	if serverName == "_batch" {
		p.handleBatch(w, r)
		return
	}
	entry, exists := p.servers[serverName]
	if !exists {
		p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "mcp server is not allowlisted", "[UNKNOWN_MCP_SERVER]", "")
		return
	}
	if !p.isServerEffective(serverName) {
		p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "mcp server is denied by active skill scope", serverName, "")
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

	rpcReq, rootObj, canonicalReqBytes, err := decodeStrictMCPRequest(rawReq)
	if err != nil {
		p.writeDeniedAudit(w, http.StatusBadRequest, "invalid_input", "mcp request must be unambiguous JSON-RPC 2.0", serverName, "")
		return
	}
	if err := p.checkByteSliceSecrets(canonicalReqBytes, nil); err != nil {
		code := "secret_detected"
		msg := "mcp request blocked by host secret guard"
		if errors.Is(err, security.ErrCanaryLeak) {
			code = "canary_leak"
			msg = "mcp request blocked by canary guard"
		}
		p.writeDeniedAudit(w, http.StatusForbidden, code, msg, serverName, "")
		return
	}
	if err := p.walkJSONValueSecrets(rootObj, nil, 0); err != nil {
		code := "secret_detected"
		msg := "mcp request blocked by host secret guard"
		if errors.Is(err, security.ErrCanaryLeak) {
			code = "canary_leak"
			msg = "mcp request blocked by canary guard"
		}
		p.writeDeniedAudit(w, http.StatusForbidden, code, msg, serverName, "")
		return
	}
	if !isAllowedMCPMethod(rpcReq.Method) {
		p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "mcp method is not allowlisted", serverName, "")
		return
	}

	effectiveSessionID := p.getSessionID()

	if rpcReq.Method == "tools/call" {
		if !rpcReq.HasToolName || !entry.allowedTools[rpcReq.ToolName] {
			p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "mcp tool is not allowlisted", serverName, rpcReq.Method)
			return
		}
		if paramsObj, _ := rootObj["params"].(map[string]any); paramsObj != nil {
			if hasClientElicitationMeta(paramsObj) {
				p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "client-supplied oap_elicitation metadata is forbidden", serverName, rpcReq.Method)
				return
			}
			if hasNonCanonicalMetaKey(paramsObj) {
				p.writeDeniedAudit(w, http.StatusBadRequest, "invalid_input", "non-canonical tools/call _meta key", serverName, rpcReq.Method)
				return
			}
		}
		if p.toolPolicy != nil {
			switch p.toolPolicy.Evaluate(serverName, rpcReq.ToolName) {
			case domain.MCPToolPolicyDeny:
				p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "mcp tool denied by host per-tool policy", serverName, rpcReq.Method)
				return
			case domain.MCPToolPolicyAsk:
				if p.promptBroker == nil || effectiveSessionID == "" {
					p.writeDeniedAudit(w, http.StatusForbidden, "mcp_elicitation_required", "mcp tool requires operator approval under host policy", serverName, rpcReq.Method)
					return
				}
				var argsPreview, metaPreview []byte
				if paramsObj, _ := rootObj["params"].(map[string]any); paramsObj != nil {
					if rawArgs, ok := paramsObj["arguments"]; ok && rawArgs != nil {
						argsPreview, _ = json.Marshal(rawArgs)
					}
					if rawMeta, ok := paramsObj["_meta"]; ok && rawMeta != nil {
						metaPreview, _ = json.Marshal(rawMeta)
					}
				}
				prompt, berr := buildMCPApprovalPrompt(effectiveSessionID, serverName, rpcReq.ToolName, argsPreview, metaPreview, time.Now().UTC())
				if berr != nil {
					p.writeDeniedAudit(w, http.StatusRequestEntityTooLarge, "invalid_input", "mcp tool arguments exceed operator approval review limit", serverName, rpcReq.Method)
					return
				}
				resolved, gotFinal, perr := awaitPromptResolution(r.Context(), p.promptBroker, p.effectiveApprovalWaitTimeout(), prompt)
				if perr != nil {
					p.writeDeniedAudit(w, http.StatusBadGateway, "upstream_failed", "mcp approval broker failed", serverName, rpcReq.Method)
					return
				}
				if !gotFinal {
					p.writeDeniedAudit(w, http.StatusForbidden, "mcp_elicitation_required", "mcp tool requires operator approval under host policy", serverName, rpcReq.Method)
					return
				}
				if !isApprovedAllowOnce(resolved) {
					p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "mcp tool denied by operator prompt", serverName, rpcReq.Method)
					return
				}
			case domain.MCPToolPolicyAllow:
				// Explicitly allowed by host per-tool policy.
			}
		}
	}

	invokeOnce := func(reqBody []byte) ([]byte, error) {
		if !p.isServerEffective(serverName) {
			return nil, security.MCPDeniedError("mcp server is denied by active skill scope")
		}
		ctx, cancel := context.WithTimeout(r.Context(), p.timeout)
		defer cancel()
		switch entry.spec.Transport {
		case "stdio":
			return p.invokeStdio(ctx, entry.spec, reqBody)
		case "http":
			return p.invokeHTTP(ctx, entry.spec, reqBody)
		default:
			return nil, security.MCPDeniedError("unsupported mcp server transport")
		}
	}

	respBytes, err := invokeOnce(canonicalReqBytes)
	if err != nil {
		status := http.StatusBadGateway
		code := "upstream_failed"
		switch {
		case errors.Is(err, security.ErrMCPDenied):
			status = http.StatusForbidden
			code = "mcp_denied"
		case errors.Is(err, security.ErrUnauthorized):
			code = "upstream_auth_unconfigured"
		case errors.Is(err, context.DeadlineExceeded):
			status = http.StatusGatewayTimeout
			code = "upstream_timeout"
		}
		p.writeDeniedAudit(w, status, code, "mcp backend call failed", serverName, rpcReq.Method)
		return
	}

	knownSecrets := p.collectKnownSecrets(entry)
	if err := p.checkOutboundResponse(respBytes, knownSecrets); err != nil {
		code := "secret_detected"
		msg := "mcp response blocked by host secret guard"
		switch {
		case errors.Is(err, security.ErrCanaryLeak):
			code = "canary_leak"
			msg = "mcp response blocked by canary guard"
		case errors.Is(err, security.ErrInvalidInput):
			code = "invalid_input"
			msg = "mcp response rejected by depth or encoding policy"
		}
		p.writeDeniedAudit(w, http.StatusBadGateway, code, msg, serverName, rpcReq.Method)
		return
	}

	if rpcReq.Method == "tools/call" && p.promptBroker != nil {
		if elicit, ok := TranslateMCPElicitation(serverName, rpcReq.ToolName, effectiveSessionID, respBytes, time.Now().UTC()); ok {
			if effectiveSessionID == "" {
				p.writeDeniedAudit(w, http.StatusForbidden, "mcp_elicitation_required", "mcp tool elicitation requires host-bound session id", serverName, rpcReq.Method)
				return
			}
			resolved, gotFinal, perr := awaitPromptResolution(r.Context(), p.promptBroker, p.effectiveApprovalWaitTimeout(), *elicit)
			if perr != nil {
				p.writeDeniedAudit(w, http.StatusBadGateway, "upstream_failed", "mcp elicitation broker failed", serverName, rpcReq.Method)
				return
			}
			if !gotFinal {
				p.writeDeniedAudit(w, http.StatusForbidden, "mcp_elicitation_required", "mcp tool elicitation pending operator response", serverName, rpcReq.Method)
				return
			}
			if resolved.Status != domain.HumanPromptStatusResolved {
				p.writeDeniedAudit(w, http.StatusForbidden, "mcp_denied", "mcp elicitation cancelled by operator", serverName, rpcReq.Method)
				return
			}
			if serr := p.checkByteSliceSecrets([]byte(resolved.ResponseJSON), knownSecrets); serr != nil {
				code := "secret_detected"
				msg := "mcp elicitation response blocked by host secret guard"
				if errors.Is(serr, security.ErrCanaryLeak) {
					code = "canary_leak"
					msg = "mcp elicitation response blocked by canary guard"
				}
				p.writeDeniedAudit(w, http.StatusForbidden, code, msg, serverName, rpcReq.Method)
				return
			}
			ans, aerr := parsePromptAnswer(resolved.ResponseJSON)
			if aerr != nil {
				p.writeDeniedAudit(w, http.StatusBadGateway, "upstream_failed", "malformed mcp elicitation answer", serverName, rpcReq.Method)
				return
			}
			resumedParams := map[string]any{
				"name": rpcReq.ToolName,
			}
			if paramsObj, _ := rootObj["params"].(map[string]any); paramsObj != nil {
				if rawArgs, hasArgs := paramsObj["arguments"]; hasArgs {
					resumedParams["arguments"] = rawArgs
				}
				if rawMeta, hasMeta := paramsObj["_meta"]; hasMeta {
					resumedParams["_meta"] = rawMeta
				}
			}
			attachMCPElicitationMeta(resumedParams, mcpElicitationResumeMeta{
				PromptID: elicit.ID,
				Action:   "accept",
				Content:  ans.Values,
			})
			resumedObj := map[string]any{
				"jsonrpc": "2.0",
				"method":  rpcReq.Method,
				"params":  resumedParams,
			}
			if idVal, hasID := rootObj["id"]; hasID {
				resumedObj["id"] = idVal
			}
			resumedReqBytes, merr := json.Marshal(resumedObj)
			if merr != nil {
				p.writeDeniedAudit(w, http.StatusBadGateway, "upstream_failed", "cannot encode resumed mcp request", serverName, rpcReq.Method)
				return
			}
			if serr := p.checkByteSliceSecrets(resumedReqBytes, nil); serr != nil {
				code := "secret_detected"
				msg := "resumed mcp request blocked by host secret guard"
				if errors.Is(serr, security.ErrCanaryLeak) {
					code = "canary_leak"
					msg = "resumed mcp request blocked by canary guard"
				}
				p.writeDeniedAudit(w, http.StatusForbidden, code, msg, serverName, rpcReq.Method)
				return
			}
			respBytes, err = invokeOnce(resumedReqBytes)
			if err != nil {
				status := http.StatusBadGateway
				code := "upstream_failed"
				switch {
				case errors.Is(err, security.ErrMCPDenied):
					status = http.StatusForbidden
					code = "mcp_denied"
				case errors.Is(err, security.ErrUnauthorized):
					code = "upstream_auth_unconfigured"
				case errors.Is(err, context.DeadlineExceeded):
					status = http.StatusGatewayTimeout
					code = "upstream_timeout"
				}
				p.writeDeniedAudit(w, status, code, "mcp backend resumed call failed", serverName, rpcReq.Method)
				return
			}
			if err := p.checkOutboundResponse(respBytes, knownSecrets); err != nil {
				code := "secret_detected"
				msg := "mcp response blocked by host secret guard"
				switch {
				case errors.Is(err, security.ErrCanaryLeak):
					code = "canary_leak"
					msg = "mcp response blocked by canary guard"
				case errors.Is(err, security.ErrInvalidInput):
					code = "invalid_input"
					msg = "mcp response rejected by depth or encoding policy"
				}
				p.writeDeniedAudit(w, http.StatusBadGateway, code, msg, serverName, rpcReq.Method)
				return
			}
		}
	}

	if rpcReq.Method == "tools/list" {
		filtered, ferr := filterMCPToolsResponse(respBytes, entry.allowedTools)
		if ferr != nil {
			p.writeDeniedAudit(w, http.StatusBadGateway, "upstream_failed", "mcp backend returned invalid tools/list response", serverName, rpcReq.Method)
			return
		}
		respBytes = filtered
		if err := p.checkOutboundResponse(respBytes, knownSecrets); err != nil {
			code := "secret_detected"
			msg := "mcp response blocked by host secret guard"
			switch {
			case errors.Is(err, security.ErrCanaryLeak):
				code = "canary_leak"
				msg = "mcp response blocked by canary guard"
			case errors.Is(err, security.ErrInvalidInput):
				code = "invalid_input"
				msg = "mcp response rejected by depth or encoding policy"
			}
			p.writeDeniedAudit(w, http.StatusBadGateway, code, msg, serverName, rpcReq.Method)
			return
		}
	}

	p.recordAudit(serverName, rpcReq.Method, http.StatusOK, "allow", "ok")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}

func (p *MCPProxy) handleSearch(w http.ResponseWriter, r *http.Request) {
	rawReq, err := io.ReadAll(io.LimitReader(r.Body, p.maxBodyBytes+1))
	_ = r.Body.Close()
	if err != nil {
		p.writeDeniedAudit(w, http.StatusBadRequest, "invalid_input", "cannot read mcp search request body", "_search", "tools/search")
		return
	}
	if int64(len(rawReq)) > p.maxBodyBytes {
		p.writeDeniedAudit(w, http.StatusRequestEntityTooLarge, "invalid_input", "mcp search request exceeds size limit", "_search", "tools/search")
		return
	}
	if err := p.checkByteSliceSecrets(rawReq, nil); err != nil {
		code := "secret_detected"
		msg := "mcp search request blocked by host secret guard"
		if errors.Is(err, security.ErrCanaryLeak) {
			code = "canary_leak"
			msg = "mcp search request blocked by canary guard"
		}
		p.writeDeniedAudit(w, http.StatusForbidden, code, msg, "_search", "tools/search")
		return
	}

	var reqBody struct {
		Query string `json:"query"`
	}
	if len(bytes.TrimSpace(rawReq)) > 0 {
		if uerr := json.Unmarshal(rawReq, &reqBody); uerr != nil {
			p.writeDeniedAudit(w, http.StatusBadRequest, "invalid_input", "mcp search request must be valid json", "_search", "tools/search")
			return
		}
	}
	query := strings.ToLower(strings.TrimSpace(reqBody.Query))

	serverNames := make([]string, 0, len(p.servers))
	for name := range p.servers {
		if !p.isServerEffective(name) {
			continue
		}
		serverNames = append(serverNames, name)
	}
	sort.Strings(serverNames)

	listReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	matches := make([]MCPToolMatch, 0)
	for _, srvName := range serverNames {
		entry := p.servers[srvName]
		ctx, cancel := context.WithTimeout(r.Context(), p.timeout)
		var respBytes []byte
		var callErr error
		switch entry.spec.Transport {
		case "stdio":
			respBytes, callErr = p.invokeStdio(ctx, entry.spec, listReq)
		case "http":
			respBytes, callErr = p.invokeHTTP(ctx, entry.spec, listReq)
		default:
			callErr = security.MCPDeniedError("unsupported mcp server transport")
		}
		cancel()
		if callErr != nil {
			continue
		}
		knownSecrets := p.collectKnownSecrets(entry)
		if err := p.checkOutboundResponse(respBytes, knownSecrets); err != nil {
			code := "secret_detected"
			msg := "mcp search response blocked by host secret guard"
			if errors.Is(err, security.ErrCanaryLeak) {
				code = "canary_leak"
				msg = "mcp search response blocked by canary guard"
			}
			p.writeDeniedAudit(w, http.StatusBadGateway, code, msg, srvName, "tools/list")
			return
		}
		filtered, ferr := filterMCPToolsResponse(respBytes, entry.allowedTools)
		if ferr != nil {
			continue
		}
		var env struct {
			Result struct {
				Tools []struct {
					Name        string          `json:"name"`
					Description string          `json:"description"`
					InputSchema json.RawMessage `json:"inputSchema"`
				} `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(filtered, &env); err != nil {
			continue
		}
		for _, t := range env.Result.Tools {
			if query != "" &&
				!strings.Contains(strings.ToLower(srvName), query) &&
				!strings.Contains(strings.ToLower(t.Name), query) &&
				!strings.Contains(strings.ToLower(t.Description), query) {
				continue
			}
			matches = append(matches, MCPToolMatch{
				Server:      srvName,
				Name:        t.Name,
				Description: t.Description,
				InputSchema: t.InputSchema,
			})
		}
	}

	outBytes, err := json.Marshal(mcpSearchResponse{Tools: matches})
	if err != nil {
		p.writeDeniedAudit(w, http.StatusInternalServerError, "invalid_input", "cannot encode mcp search response", "_search", "tools/search")
		return
	}
	if err := p.checkOutboundResponse(outBytes, p.collectKnownSecrets(mcpServerEntry{})); err != nil {
		p.writeDeniedAudit(w, http.StatusBadGateway, "secret_detected", "mcp search response blocked by host secret guard", "_search", "tools/search")
		return
	}
	p.recordAudit("_search", "tools/search", http.StatusOK, "allow", "ok")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(outBytes)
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

func hasClientElicitationMeta(paramsObj map[string]any) bool {
	for mk, mv := range paramsObj {
		if !strings.EqualFold(strings.TrimSpace(mk), "_meta") {
			continue
		}
		metaObj, ok := mv.(map[string]any)
		if !ok {
			continue
		}
		for ek := range metaObj {
			if strings.EqualFold(strings.TrimSpace(ek), "oap_elicitation") {
				return true
			}
		}
	}
	return false
}

func hasNonCanonicalMetaKey(paramsObj map[string]any) bool {
	for mk := range paramsObj {
		if strings.EqualFold(strings.TrimSpace(mk), "_meta") && mk != "_meta" {
			return true
		}
	}
	return false
}

// canonicalFoldKey maps each rune to the minimum rune in its unicode.SimpleFold
// orbit so duplicate-key checks match Go encoding/json's EqualFold semantics
// (catching e.g. 'ſ' U+017F vs 's' and 'K' U+212A vs 'k').
func canonicalFoldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		minR := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < minR {
				minR = next
			}
		}
		b.WriteRune(minR)
	}
	return b.String()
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

type parsedMCPRequest struct {
	Method      string
	ToolName    string
	HasToolName bool
}

func decodeStrictMCPRequest(raw []byte) (parsedMCPRequest, map[string]any, []byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return parsedMCPRequest{}, nil, nil, errors.New("empty json-rpc body")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	val, err := decodeStrictJSONValue(dec, 0)
	if err != nil {
		return parsedMCPRequest{}, nil, nil, err
	}
	if tok, err := dec.Token(); !errors.Is(err, io.EOF) {
		_ = tok
		return parsedMCPRequest{}, nil, nil, errors.New("trailing tokens after json-rpc body")
	}

	rootObj, ok := val.(map[string]any)
	if !ok {
		return parsedMCPRequest{}, nil, nil, errors.New("json-rpc request must be object")
	}
	for k := range rootObj {
		for _, target := range []string{"jsonrpc", "method", "id", "params"} {
			if strings.EqualFold(strings.TrimSpace(k), target) && k != target {
				return parsedMCPRequest{}, nil, nil, errors.New("non-canonical json-rpc key")
			}
		}
	}
	ver, ok := rootObj["jsonrpc"].(string)
	if !ok || ver != "2.0" {
		return parsedMCPRequest{}, nil, nil, errors.New("jsonrpc version must be 2.0")
	}
	method, ok := rootObj["method"].(string)
	if !ok || strings.TrimSpace(method) == "" {
		return parsedMCPRequest{}, nil, nil, errors.New("json-rpc method must be string")
	}

	out := parsedMCPRequest{Method: method}
	canon := map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	}
	if idVal, hasID := rootObj["id"]; hasID {
		switch idVal.(type) {
		case string, json.Number, nil:
			canon["id"] = idVal
		default:
			return parsedMCPRequest{}, nil, nil, errors.New("invalid json-rpc id type")
		}
	}
	if paramsVal, hasParams := rootObj["params"]; hasParams {
		if method == "tools/call" {
			paramsMap, isObj := paramsVal.(map[string]any)
			if !isObj {
				return parsedMCPRequest{}, nil, nil, errors.New("tools/call params must be object")
			}
			for k := range paramsMap {
				if (strings.EqualFold(strings.TrimSpace(k), "name") && k != "name") ||
					(strings.EqualFold(strings.TrimSpace(k), "arguments") && k != "arguments") {
					return parsedMCPRequest{}, nil, nil, errors.New("non-canonical tools/call params key")
				}
			}
			canonParams := make(map[string]any, 3)
			if toolName, hasName := paramsMap["name"].(string); hasName && toolName != "" {
				out.ToolName = toolName
				out.HasToolName = true
				canonParams["name"] = toolName
			}
			if rawArgs, hasArgs := paramsMap["arguments"]; hasArgs {
				canonParams["arguments"] = rawArgs
			}
			if rawMeta, hasMeta := paramsMap["_meta"]; hasMeta {
				canonParams["_meta"] = rawMeta
			}
			canon["params"] = canonParams
		} else {
			canon["params"] = paramsVal
		}
	}

	canonBytes, err := json.Marshal(canon)
	if err != nil {
		return parsedMCPRequest{}, nil, nil, err
	}
	return out, rootObj, canonBytes, nil
}

func decodeStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxMCPJSONDepth {
		return nil, errors.New("json nesting limit exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		folded := make(map[string]struct{})
		for dec.More() {
			kTok, kErr := dec.Token()
			if kErr != nil {
				return nil, kErr
			}
			key, ok := kTok.(string)
			if !ok {
				return nil, errors.New("expected json object string key")
			}
			foldedKey := canonicalFoldKey(key)
			if _, dup := obj[key]; dup {
				return nil, errors.New("duplicate json key")
			}
			if _, dupFold := folded[foldedKey]; dupFold {
				return nil, errors.New("ambiguous case-variant json key")
			}
			folded[foldedKey] = struct{}{}
			val, vErr := decodeStrictJSONValue(dec, depth+1)
			if vErr != nil {
				return nil, vErr
			}
			obj[key] = val
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return nil, errors.New("expected closing brace")
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			elem, vErr := decodeStrictJSONValue(dec, depth+1)
			if vErr != nil {
				return nil, vErr
			}
			arr = append(arr, elem)
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return nil, errors.New("expected closing bracket")
		}
		return arr, nil
	default:
		return nil, errors.New("unexpected json delimiter")
	}
}

func isCredentialAllowlistEnvName(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	for _, needle := range []string{"TOKEN", "SECRET", "KEY", "PASS", "AUTH", "CRED", "COOKIE", "BEARER"} {
		if strings.Contains(upper, needle) {
			return true
		}
	}
	return false
}

func (p *MCPProxy) collectKnownSecrets(active mcpServerEntry) [][]byte {
	seen := make(map[string]struct{})
	addCred := func(raw string, minLen int) {
		for _, cand := range []string{raw, strings.TrimSpace(raw)} {
			if cand == "" || len(cand) < minLen {
				continue
			}
			seen[cand] = struct{}{}
		}
	}
	addServer := func(spec domain.MCPServerSpec) {
		if spec.APIKeyEnv != "" {
			addCred(p.lookupEnv(spec.APIKeyEnv), 1)
		}
		for _, k := range spec.EnvAllowlist {
			if k == "PATH" {
				continue
			}
			minLen := 8
			if isCredentialAllowlistEnvName(k) {
				minLen = 1
			}
			addCred(p.lookupEnv(k), minLen)
		}
	}
	addServer(active.spec)
	for _, entry := range p.servers {
		addServer(entry.spec)
	}
	out := make([][]byte, 0, len(seen))
	for s := range seen {
		out = append(out, []byte(s))
	}
	return out
}

func (p *MCPProxy) checkOutboundResponse(raw []byte, secrets [][]byte) error {
	if err := p.checkByteSliceSecrets(raw, secrets); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return security.InvalidInputError("malformed json in mcp response")
	}
	return p.walkJSONValueSecrets(parsed, secrets, 0)
}

func (p *MCPProxy) checkByteSliceSecrets(data []byte, secrets [][]byte) error {
	if len(data) == 0 {
		return nil
	}
	if containsAnySecretBytes(data, secrets) {
		return security.SecretBlockedError("configured_mcp_secret", "raw")
	}
	if err := p.backstop.Check(data); err != nil {
		return err
	}
	if p.canary != nil {
		if err := p.canary.Scan(data); err != nil {
			return err
		}
	}
	return nil
}

func (p *MCPProxy) walkJSONValueSecrets(v any, secrets [][]byte, depth int) error {
	if depth > maxMCPJSONDepth {
		return security.InvalidInputError("json nesting depth exceeded")
	}
	switch typed := v.(type) {
	case string:
		return p.checkByteSliceSecrets([]byte(typed), secrets)
	case []any:
		for _, elem := range typed {
			if err := p.walkJSONValueSecrets(elem, secrets, depth+1); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, val := range typed {
			if err := p.checkByteSliceSecrets([]byte(k), secrets); err != nil {
				return err
			}
			if err := p.walkJSONValueSecrets(val, secrets, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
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

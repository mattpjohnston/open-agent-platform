package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultMCPBatchConcurrency = 4
	maxMCPBatchConcurrency     = 16
	maxMCPBatchCalls           = 64
)

// MCPToolPolicy governs per-(server, tool) admission for oap-mcp batch calls.
// Any unlisted tool defaults to DefaultDecision (fail-closed "ask" when empty).
type MCPToolPolicy struct {
	DefaultDecision domain.MCPToolPolicyDecision                       `json:"default_decision,omitempty"`
	Rules           map[string]map[string]domain.MCPToolPolicyDecision `json:"rules,omitempty"`
}

// Evaluate returns the fail-closed policy decision for (server, tool).
func (p MCPToolPolicy) Evaluate(server, tool string) domain.MCPToolPolicyDecision {
	srv := strings.TrimSpace(server)
	tl := strings.TrimSpace(tool)
	if srv == "" || tl == "" {
		return domain.MCPToolPolicyDeny
	}
	if srvRules, ok := p.Rules[srv]; ok {
		if dec, exists := srvRules[tl]; exists && dec.Valid() {
			return dec
		}
		if wild, exists := srvRules["*"]; exists && wild.Valid() {
			return wild
		}
	}
	if p.DefaultDecision.Valid() {
		return p.DefaultDecision
	}
	// Fail-closed default: require explicit human elicitation/approval unless explicitly allowed.
	return domain.MCPToolPolicyAsk
}

// MCPBatchCall describes one tool invocation inside an oap-mcp batch request.
type MCPBatchCall struct {
	ID        string          `json:"id,omitempty"`
	Server    string          `json:"server"`
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	TimeoutMS int             `json:"timeout_ms,omitempty"`
}

// MCPBatchItemResult records the deterministic per-call result inside an MCP batch response.
type MCPBatchItemResult struct {
	Index       int                          `json:"index"`
	ID          string                       `json:"id,omitempty"`
	Server      string                       `json:"server"`
	Tool        string                       `json:"tool"`
	Status      string                       `json:"status"` // ok | denied | elicitation_required | error
	Policy      domain.MCPToolPolicyDecision `json:"policy"`
	Result      json.RawMessage              `json:"result,omitempty"`
	Elicitation *domain.HumanPromptRequest   `json:"elicitation,omitempty"`
	Error       string                       `json:"error,omitempty"`
	DurationMS  int64                        `json:"duration_ms"`
}

// MCPBatchResponse aggregates ordered results for a bounded concurrent oap-mcp batch execution.
type MCPBatchResponse struct {
	Results []MCPBatchItemResult `json:"results"`
}

// MCPBatchExecutor runs bounded concurrent multi-tool MCP batches with deterministic output
// ordering, per-tool allow|ask|deny enforcement, SecretBackstop + Canary scrubbing, and
// translation of MCP elicitation/create payloads into typed HumanPromptRequest dialogs.
type MCPBatchExecutor struct {
	ClientConfig   MCPClientConfig
	Policy         MCPToolPolicy
	SessionID      string
	MaxConcurrency int
	DefaultTimeout time.Duration
	Backstop       *security.SecretBackstop
	Canary         *security.Canary
	InvokeFn       func(ctx context.Context, server, tool string, argsJSON []byte) ([]byte, error)
	Now            func() time.Time
}

// Execute runs calls concurrently under bounded concurrency while preserving exact input order.
func (e *MCPBatchExecutor) Execute(ctx context.Context, calls []MCPBatchCall) (MCPBatchResponse, error) {
	if len(calls) == 0 {
		return MCPBatchResponse{Results: []MCPBatchItemResult{}}, nil
	}
	if len(calls) > maxMCPBatchCalls {
		return MCPBatchResponse{}, security.InvalidInputError("mcp batch exceeds maximum call count")
	}

	maxConc := defaultMCPBatchConcurrency
	if e != nil && e.MaxConcurrency > 0 {
		maxConc = e.MaxConcurrency
	}
	if maxConc > maxMCPBatchConcurrency {
		maxConc = maxMCPBatchConcurrency
	}

	defaultTimeout := defaultMCPTimeout
	if e != nil && e.DefaultTimeout > 0 {
		defaultTimeout = e.DefaultTimeout
	}

	backstop := security.NewSecretBackstop()
	var canary *security.Canary
	if e != nil {
		if e.Backstop != nil {
			backstop = e.Backstop
		}
		canary = e.Canary
	}

	nowFn := func() time.Time { return time.Now().UTC() }
	if e != nil && e.Now != nil {
		nowFn = e.Now
	}

	sessionID := "session-local"
	if e != nil && strings.TrimSpace(e.SessionID) != "" {
		sessionID = strings.TrimSpace(e.SessionID)
	}

	invoke := func(callCtx context.Context, server, tool string, argsJSON []byte) ([]byte, error) {
		if e != nil && e.InvokeFn != nil {
			return e.InvokeFn(callCtx, server, tool, argsJSON)
		}
		cfg := MCPClientConfig{Backstop: backstop, Canary: canary}
		if e != nil {
			cfg = e.ClientConfig
			if cfg.Backstop == nil {
				cfg.Backstop = backstop
			}
			if cfg.Canary == nil {
				cfg.Canary = canary
			}
		}
		return MCPCall(callCtx, cfg, server, tool, argsJSON)
	}

	results := make([]MCPBatchItemResult, len(calls))
	sem := make(chan struct{}, maxConc)
	var wg sync.WaitGroup

	for idx, call := range calls {
		wg.Add(1)
		go func(i int, c MCPBatchCall) {
			defer wg.Done()
			start := time.Now()
			item := MCPBatchItemResult{
				Index:  i,
				ID:     strings.TrimSpace(c.ID),
				Server: strings.TrimSpace(c.Server),
				Tool:   strings.TrimSpace(c.Tool),
			}

			var pol MCPToolPolicy
			if e != nil {
				pol = e.Policy
			}
			dec := pol.Evaluate(item.Server, item.Tool)
			item.Policy = dec

			switch dec {
			case domain.MCPToolPolicyDeny:
				item.Status = "denied"
				item.Error = "mcp tool denied by host per-tool policy"
				item.DurationMS = time.Since(start).Milliseconds()
				results[i] = item
				return
			case domain.MCPToolPolicyAsk:
				prompt := buildMCPApprovalPrompt(sessionID, item.Server, item.Tool, nowFn())
				item.Status = "elicitation_required"
				item.Elicitation = &prompt
				item.DurationMS = time.Since(start).Milliseconds()
				results[i] = item
				return
			case domain.MCPToolPolicyAllow:
				// Continue to bounded concurrent execution below.
			}

			args := bytes.TrimSpace(c.Arguments)
			if len(args) == 0 {
				args = []byte("{}")
			}
			if canary != nil {
				if err := canary.Scan(args); err != nil {
					item.Status = "error"
					item.Error = err.Error()
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
			}
			if err := backstop.Check(args); err != nil {
				item.Status = "error"
				item.Error = err.Error()
				item.DurationMS = time.Since(start).Milliseconds()
				results[i] = item
				return
			}

			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				item.Status = "error"
				item.Error = "mcp batch cancelled"
				item.DurationMS = time.Since(start).Milliseconds()
				results[i] = item
				return
			}

			callTimeout := defaultTimeout
			if c.TimeoutMS > 0 {
				callTimeout = time.Duration(c.TimeoutMS) * time.Millisecond
				if callTimeout > 2*time.Minute {
					callTimeout = 2 * time.Minute
				}
			}
			callCtx, cancel := context.WithTimeout(ctx, callTimeout)
			rawResp, err := invoke(callCtx, item.Server, item.Tool, args)
			cancel()

			if err != nil {
				item.Status = "error"
				item.Error = err.Error()
				item.DurationMS = time.Since(start).Milliseconds()
				results[i] = item
				return
			}
			if canary != nil {
				if cerr := canary.Scan(rawResp); cerr != nil {
					item.Status = "error"
					item.Error = cerr.Error()
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
			}
			if berr := backstop.Check(rawResp); berr != nil {
				item.Status = "error"
				item.Error = berr.Error()
				item.DurationMS = time.Since(start).Milliseconds()
				results[i] = item
				return
			}

			if elicit, ok := TranslateMCPElicitation(item.Server, item.Tool, sessionID, rawResp, nowFn()); ok {
				item.Status = "elicitation_required"
				item.Elicitation = elicit
				item.DurationMS = time.Since(start).Milliseconds()
				results[i] = item
				return
			}

			trimmedResp := bytes.TrimSpace(rawResp)
			if json.Valid(trimmedResp) {
				item.Result = append(json.RawMessage(nil), trimmedResp...)
			} else {
				encoded, _ := json.Marshal(string(trimmedResp))
				item.Result = encoded
			}
			item.Status = "ok"
			item.DurationMS = time.Since(start).Milliseconds()
			results[i] = item
		}(idx, call)
	}

	wg.Wait()
	return MCPBatchResponse{Results: results}, nil
}

func buildMCPApprovalPrompt(sessionID, server, tool string, now time.Time) domain.HumanPromptRequest {
	return domain.HumanPromptRequest{
		ID:          randomBatchPromptID("mcpask-"),
		SessionID:   sessionID,
		Kind:        domain.HumanPromptKindChoice,
		Title:       "Approve MCP tool " + server + "." + tool,
		Description: "Host per-tool policy requires operator confirmation before executing this MCP tool.",
		Source:      "mcp:" + server + "/" + tool,
		Options: []domain.HumanPromptOption{
			{ID: "allow_once", Label: "Allow once", Description: "Approve this single invocation"},
			{ID: "deny", Label: "Deny", Description: "Reject this MCP tool call"},
		},
		Status:    domain.HumanPromptStatusPending,
		CreatedAt: now.UTC(),
	}
}

type mcpElicitationSchema struct {
	Type       string                              `json:"type"`
	Properties map[string]mcpElicitationPropSchema `json:"properties"`
	Required   []string                            `json:"required"`
}

type mcpElicitationPropSchema struct {
	Type        string   `json:"type"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Enum        []string `json:"enum"`
	Default     any      `json:"default"`
}

type mcpElicitationPayload struct {
	Message         string               `json:"message"`
	RequestedSchema mcpElicitationSchema `json:"requestedSchema"`
}

// TranslateMCPElicitation converts an MCP elicitation/create request (either top-level JSON-RPC
// method "elicitation/create" or nested inside result.elicitation / result.requestedSchema)
// into a validated typed domain.HumanPromptRequest so desktop, iPad, and phone operators can respond.
func TranslateMCPElicitation(server, tool, sessionID string, rawPayload []byte, now time.Time) (*domain.HumanPromptRequest, bool) {
	trimmed := bytes.TrimSpace(rawPayload)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return nil, false
	}

	var envelope struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return nil, false
	}

	var payload mcpElicitationPayload
	matched := false
	if envelope.Method == "elicitation/create" && len(envelope.Params) > 0 {
		if err := json.Unmarshal(envelope.Params, &payload); err == nil && len(payload.RequestedSchema.Properties) > 0 {
			matched = true
		}
	}
	if !matched && len(envelope.Result) > 0 {
		var resultWrap struct {
			Method          string                 `json:"method"`
			Elicitation     *mcpElicitationPayload `json:"elicitation"`
			Message         string                 `json:"message"`
			RequestedSchema *mcpElicitationSchema  `json:"requestedSchema"`
		}
		if err := json.Unmarshal(envelope.Result, &resultWrap); err == nil {
			switch {
			case resultWrap.Elicitation != nil && len(resultWrap.Elicitation.RequestedSchema.Properties) > 0:
				payload = *resultWrap.Elicitation
				matched = true
			case resultWrap.RequestedSchema != nil && len(resultWrap.RequestedSchema.Properties) > 0:
				payload = mcpElicitationPayload{
					Message:         resultWrap.Message,
					RequestedSchema: *resultWrap.RequestedSchema,
				}
				matched = true
			}
		}
	}
	if !matched {
		return nil, false
	}

	reqSet := make(map[string]bool, len(payload.RequestedSchema.Required))
	for _, r := range payload.RequestedSchema.Required {
		reqSet[strings.TrimSpace(r)] = true
	}

	propNames := make([]string, 0, len(payload.RequestedSchema.Properties))
	for k := range payload.RequestedSchema.Properties {
		propNames = append(propNames, k)
	}
	sort.Strings(propNames)

	fields := make([]domain.HumanPromptField, 0, len(propNames))
	for _, propName := range propNames {
		if len(fields) >= 32 {
			break
		}
		prop := payload.RequestedSchema.Properties[propName]
		var fieldType domain.HumanPromptFieldType
		var opts []string
		if len(prop.Enum) > 0 {
			fieldType = domain.HumanPromptFieldSelect
			opts = append([]string(nil), prop.Enum...)
		} else {
			switch strings.ToLower(strings.TrimSpace(prop.Type)) {
			case "boolean":
				fieldType = domain.HumanPromptFieldBoolean
			case "number", "integer":
				fieldType = domain.HumanPromptFieldNumber
			default:
				fieldType = domain.HumanPromptFieldText
			}
		}
		label := strings.TrimSpace(prop.Title)
		if label == "" {
			label = propName
		}
		defVal := ""
		if prop.Default != nil {
			if b, merr := json.Marshal(prop.Default); merr == nil {
				defVal = strings.Trim(string(b), `"`)
			}
		}
		fields = append(fields, domain.HumanPromptField{
			ID:           propName,
			Label:        label,
			Type:         fieldType,
			Required:     reqSet[propName],
			Description:  strings.TrimSpace(prop.Description),
			Options:      opts,
			DefaultValue: defVal,
		})
	}
	if len(fields) == 0 {
		return nil, false
	}

	title := strings.TrimSpace(payload.Message)
	if title == "" {
		title = "MCP elicitation from " + server + "." + tool
	}
	if len(title) > 256 {
		title = title[:256]
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if strings.TrimSpace(sessionID) == "" {
		sessionID = "session-local"
	}
	source := "mcp:" + strings.TrimSpace(server)
	if strings.TrimSpace(tool) != "" {
		source += "/" + strings.TrimSpace(tool)
	}
	if len(source) > 128 {
		source = source[:128]
	}

	req := domain.HumanPromptRequest{
		ID:          randomBatchPromptID("elicit-"),
		SessionID:   sessionID,
		Kind:        domain.HumanPromptKindMCPElicitation,
		Title:       title,
		Description: "Structured input requested by MCP server " + strings.TrimSpace(server),
		Source:      source,
		Fields:      fields,
		Status:      domain.HumanPromptStatusPending,
		CreatedAt:   now.UTC(),
	}
	if err := req.Validate(); err != nil {
		return nil, false
	}
	return &req, true
}

func randomBatchPromptID(prefix string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return prefix + "fallback01"
	}
	return prefix + hex.EncodeToString(b[:])
}

type mcpBatchBridgeRequest struct {
	SessionID      string         `json:"session_id,omitempty"`
	MaxConcurrency int            `json:"max_concurrency,omitempty"`
	Calls          []MCPBatchCall `json:"calls"`
}

// MCPBatchBridge sends a batch of MCP tool invocations to the host MCPProxy's `/_batch`
// endpoint so per-tool allow|ask|deny policy is strictly enforced host-side (never bypassable
// from inside an untrusted sandbox).
func MCPBatchBridge(ctx context.Context, cfg MCPClientConfig, calls []MCPBatchCall, sessionID string, maxConcurrency int) (MCPBatchResponse, error) {
	if len(calls) == 0 {
		return MCPBatchResponse{Results: []MCPBatchItemResult{}}, nil
	}
	if len(calls) > maxMCPBatchCalls {
		return MCPBatchResponse{}, security.InvalidInputError("mcp batch exceeds maximum call count")
	}
	reqBytes, err := json.Marshal(mcpBatchBridgeRequest{
		SessionID:      strings.TrimSpace(sessionID),
		MaxConcurrency: maxConcurrency,
		Calls:          calls,
	})
	if err != nil {
		return MCPBatchResponse{}, security.InvalidInputError("cannot encode mcp batch request")
	}
	raw, err := doMCPBridgePost(ctx, cfg, "_batch", reqBytes)
	if err != nil {
		return MCPBatchResponse{}, err
	}
	var resp MCPBatchResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return MCPBatchResponse{}, security.UpstreamFailedError("malformed mcp batch response")
	}
	return resp, nil
}

// handleBatch executes POST /mcp/_batch inside the host MCPProxy enforcing host-owned
// server allowlists, tool allowlists, per-tool allow|ask|deny policies, secret/canary scanning,
// and MCP elicitation translation.
func (p *MCPProxy) handleBatch(w http.ResponseWriter, r *http.Request) {
	rawReq, err := io.ReadAll(io.LimitReader(r.Body, p.maxBodyBytes+1))
	_ = r.Body.Close()
	if err != nil {
		p.writeDeniedAudit(w, http.StatusBadRequest, "invalid_input", "cannot read mcp batch request body", "_batch", "tools/batch")
		return
	}
	if int64(len(rawReq)) > p.maxBodyBytes {
		p.writeDeniedAudit(w, http.StatusRequestEntityTooLarge, "invalid_input", "mcp batch request exceeds size limit", "_batch", "tools/batch")
		return
	}
	if err := p.checkByteSliceSecrets(rawReq, nil); err != nil {
		code := "secret_detected"
		msg := "mcp batch request blocked by host secret guard"
		if errors.Is(err, security.ErrCanaryLeak) || strings.Contains(err.Error(), "canary") {
			code = "canary_leak"
			msg = "mcp batch request blocked by canary guard"
		}
		p.writeDeniedAudit(w, http.StatusForbidden, code, msg, "_batch", "tools/batch")
		return
	}

	// Strictly decode the full batch JSON payload enforcing maxMCPJSONDepth + duplicate key rejection,
	// and scan all decoded values so \uXXXX-escaped secrets or canaries can never evade raw scanners.
	dec := json.NewDecoder(bytes.NewReader(rawReq))
	dec.UseNumber()
	rootVal, derr := decodeStrictJSONValue(dec, 0)
	if derr != nil {
		p.writeDeniedAudit(w, http.StatusBadRequest, "invalid_input", "mcp batch request must be unambiguous json", "_batch", "tools/batch")
		return
	}
	if err := p.walkJSONValueSecrets(rootVal, nil, 0); err != nil {
		code := "secret_detected"
		msg := "mcp batch request blocked by host secret guard"
		if errors.Is(err, security.ErrCanaryLeak) || strings.Contains(err.Error(), "canary") {
			code = "canary_leak"
			msg = "mcp batch request blocked by canary guard"
		}
		p.writeDeniedAudit(w, http.StatusForbidden, code, msg, "_batch", "tools/batch")
		return
	}

	var req mcpBatchBridgeRequest
	if err := json.Unmarshal(rawReq, &req); err != nil {
		p.writeDeniedAudit(w, http.StatusBadRequest, "invalid_input", "mcp batch request must be valid json", "_batch", "tools/batch")
		return
	}
	if len(req.Calls) > maxMCPBatchCalls {
		p.writeDeniedAudit(w, http.StatusBadRequest, "invalid_input", "mcp batch exceeds maximum call count", "_batch", "tools/batch")
		return
	}

	// Host-owned policy: intersect explicit ToolPolicy strictly with host-allowlisted (server, tool)
	// pairs so unlisted servers or tools ALWAYS evaluate to Deny (never ElicitationRequired).
	effectivePol := MCPToolPolicy{DefaultDecision: domain.MCPToolPolicyDeny, Rules: make(map[string]map[string]domain.MCPToolPolicyDecision)}
	for srvName, entry := range p.servers {
		m := make(map[string]domain.MCPToolPolicyDecision, len(entry.allowedTools))
		for tl := range entry.allowedTools {
			if p.toolPolicy != nil {
				m[tl] = p.toolPolicy.Evaluate(srvName, tl)
			} else {
				m[tl] = domain.MCPToolPolicyAllow
			}
		}
		effectivePol.Rules[srvName] = m
	}

	exec := &MCPBatchExecutor{
		Policy:         effectivePol,
		SessionID:      req.SessionID,
		MaxConcurrency: req.MaxConcurrency,
		DefaultTimeout: p.timeout,
		Backstop:       p.backstop,
		Canary:         p.canary,
		InvokeFn: func(callCtx context.Context, server, tool string, argsJSON []byte) ([]byte, error) {
			entry, ok := p.servers[server]
			if !ok || !entry.allowedTools[tool] {
				return nil, security.MCPDeniedError("mcp server or tool is not allowlisted")
			}
			argDec := json.NewDecoder(bytes.NewReader(argsJSON))
			argDec.UseNumber()
			argVal, aerr := decodeStrictJSONValue(argDec, 0)
			if aerr != nil {
				return nil, security.InvalidInputError("mcp tool arguments must be unambiguous json")
			}
			argObj, okObj := argVal.(map[string]any)
			if !okObj || argObj == nil {
				return nil, security.InvalidInputError("mcp tool arguments must be a valid json object")
			}
			if serr := p.walkJSONValueSecrets(argObj, nil, 0); serr != nil {
				return nil, serr
			}
			rpcBytes, merr := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"method":  "tools/call",
				"params":  map[string]any{"name": tool, "arguments": argObj},
			})
			if merr != nil {
				return nil, security.InvalidInputError("cannot encode mcp batch tool call")
			}
			if serr := p.checkByteSliceSecrets(rpcBytes, nil); serr != nil {
				return nil, serr
			}
			var respBytes []byte
			var cerr error
			switch entry.spec.Transport {
			case "stdio":
				respBytes, cerr = p.invokeStdio(callCtx, entry.spec, rpcBytes)
			case "http":
				respBytes, cerr = p.invokeHTTP(callCtx, entry.spec, rpcBytes)
			default:
				cerr = security.MCPDeniedError("unsupported mcp server transport")
			}
			if cerr != nil {
				return nil, cerr
			}
			if serr := p.checkOutboundResponse(respBytes, p.collectKnownSecrets(entry)); serr != nil {
				return nil, serr
			}
			return respBytes, nil
		},
	}
	batchRes, err := exec.Execute(r.Context(), req.Calls)
	if err != nil {
		p.writeDeniedAudit(w, http.StatusBadRequest, "invalid_input", "mcp batch execution rejected", "_batch", "tools/batch")
		return
	}
	outBytes, err := json.Marshal(batchRes)
	if err != nil {
		p.writeDeniedAudit(w, http.StatusInternalServerError, "invalid_input", "cannot encode mcp batch response", "_batch", "tools/batch")
		return
	}
	if err := p.checkOutboundResponse(outBytes, p.collectKnownSecrets(mcpServerEntry{})); err != nil {
		p.writeDeniedAudit(w, http.StatusBadGateway, "secret_detected", "mcp batch response blocked by host secret guard", "_batch", "tools/batch")
		return
	}
	p.recordAudit("_batch", "tools/batch", http.StatusOK, "allow", "ok")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(outBytes)
}

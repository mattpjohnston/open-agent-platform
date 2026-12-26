package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultMCPBatchConcurrency     = 4
	maxMCPBatchConcurrency         = 16
	maxMCPBatchCalls               = 64
	defaultApprovalWaitTimeout     = 2 * time.Minute
	maxMCPApprovalDescriptionBytes = 4096
)

// MCPHumanPromptBroker persists MCP approval/elicitation prompts host-side and waits for operator
// resolution without coupling internal/proxy to internal/store.
type MCPHumanPromptBroker interface {
	SubmitPrompt(ctx context.Context, prompt domain.HumanPromptRequest) error
	AwaitResolution(ctx context.Context, sessionID, promptID string) (domain.HumanPromptRequest, error)
	CancelPrompt(ctx context.Context, sessionID, promptID, reason string) error
}

type mcpElicitationAnswerContextKey struct{}

type mcpElicitationResumeMeta struct {
	PromptID string            `json:"prompt_id"`
	Action   string            `json:"action"`
	Content  map[string]string `json:"content,omitempty"`
}

func withMCPElicitationResume(ctx context.Context, meta mcpElicitationResumeMeta) context.Context {
	return context.WithValue(ctx, mcpElicitationAnswerContextKey{}, meta)
}

func mcpElicitationResumeFromContext(ctx context.Context) (mcpElicitationResumeMeta, bool) {
	v, ok := ctx.Value(mcpElicitationAnswerContextKey{}).(mcpElicitationResumeMeta)
	return v, ok
}

func attachMCPElicitationMeta(params map[string]any, meta mcpElicitationResumeMeta) {
	if params == nil {
		return
	}
	existing, ok := params["_meta"].(map[string]any)
	if !ok || existing == nil {
		existing = make(map[string]any, 1)
	}
	for k, v := range params {
		if k == "_meta" || !strings.EqualFold(strings.TrimSpace(k), "_meta") {
			continue
		}
		if alt, isMap := v.(map[string]any); isMap {
			for ak, av := range alt {
				if _, exists := existing[ak]; !exists {
					existing[ak] = av
				}
			}
		}
		delete(params, k)
	}
	for k := range existing {
		if k != "oap_elicitation" && strings.EqualFold(strings.TrimSpace(k), "oap_elicitation") {
			delete(existing, k)
		}
	}
	params["_meta"] = existing
	existing["oap_elicitation"] = map[string]any{
		"prompt_id": meta.PromptID,
		"action":    meta.Action,
		"content":   meta.Content,
	}
}

func parsePromptAnswer(raw string) (domain.HumanPromptAnswer, error) {
	var ans domain.HumanPromptAnswer
	if strings.TrimSpace(raw) == "" {
		return ans, nil
	}
	if err := json.Unmarshal([]byte(raw), &ans); err != nil {
		return domain.HumanPromptAnswer{}, err
	}
	return ans, nil
}

func isApprovedAllowOnce(resolved domain.HumanPromptRequest) bool {
	if resolved.Status != domain.HumanPromptStatusResolved {
		return false
	}
	ans, err := parsePromptAnswer(resolved.ResponseJSON)
	if err != nil {
		return false
	}
	allowOnce := false
	for _, s := range ans.Selected {
		switch strings.TrimSpace(s) {
		case "deny":
			return false
		case "allow_once":
			allowOnce = true
		}
	}
	return allowOnce
}

func awaitPromptResolution(
	ctx context.Context,
	broker MCPHumanPromptBroker,
	waitTimeout time.Duration,
	prompt domain.HumanPromptRequest,
) (domain.HumanPromptRequest, bool, error) {
	if ctx.Err() != nil {
		return prompt, false, nil
	}
	cancelPendingPrompt := func(reason string) {
		cancelCtx, cancelFn := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancelFn()
		_ = broker.CancelPrompt(cancelCtx, prompt.SessionID, prompt.ID, reason)
	}
	if err := broker.SubmitPrompt(ctx, prompt); err != nil {
		if ctx.Err() != nil {
			cancelPendingPrompt("client_disconnected")
			return prompt, false, nil
		}
		cancelPendingPrompt("submit_error")
		return domain.HumanPromptRequest{}, false, err
	}
	if waitTimeout <= 0 {
		waitTimeout = defaultApprovalWaitTimeout
	}
	waitCtx, cancel := context.WithTimeout(ctx, waitTimeout)
	defer cancel()
	resolved, err := broker.AwaitResolution(waitCtx, prompt.SessionID, prompt.ID)
	if err != nil {
		if ctx.Err() != nil {
			cancelPendingPrompt("client_disconnected")
			return prompt, false, nil
		}
		cancelPendingPrompt("approval_timeout")
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return prompt, false, nil
		}
		return domain.HumanPromptRequest{}, false, err
	}
	if resolved.Status == domain.HumanPromptStatusPending {
		reason := "approval_timeout"
		if ctx.Err() != nil {
			reason = "client_disconnected"
		}
		cancelPendingPrompt(reason)
		return resolved, false, nil
	}
	return resolved, true, nil
}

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
	ClientConfig        MCPClientConfig
	Policy              MCPToolPolicy
	SessionID           string
	MaxConcurrency      int
	DefaultTimeout      time.Duration
	ApprovalWaitTimeout time.Duration
	PromptBroker        MCPHumanPromptBroker
	Backstop            *security.SecretBackstop
	Canary              *security.Canary
	InvokeFn            func(ctx context.Context, server, tool string, argsJSON []byte) ([]byte, error)
	Now                 func() time.Time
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
	var broker MCPHumanPromptBroker
	waitTimeout := defaultApprovalWaitTimeout
	if e != nil {
		if strings.TrimSpace(e.SessionID) != "" {
			sessionID = strings.TrimSpace(e.SessionID)
		}
		broker = e.PromptBroker
		if e.ApprovalWaitTimeout > 0 {
			waitTimeout = e.ApprovalWaitTimeout
		}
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

			args := bytes.TrimSpace(c.Arguments)
			if len(args) == 0 {
				args = []byte("{}")
			}
			if dec == domain.MCPToolPolicyDeny {
				item.Status = "denied"
				item.Error = "mcp tool denied by host per-tool policy"
				item.DurationMS = time.Since(start).Milliseconds()
				results[i] = item
				return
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

			if dec == domain.MCPToolPolicyAsk {
				prompt, berr := buildMCPApprovalPrompt(sessionID, item.Server, item.Tool, args, nil, nowFn())
				if berr != nil {
					item.Status = "error"
					item.Error = berr.Error()
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
				if broker == nil {
					item.Status = "elicitation_required"
					item.Elicitation = &prompt
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
				resolved, gotFinal, perr := awaitPromptResolution(ctx, broker, waitTimeout, prompt)
				if perr != nil {
					item.Status = "error"
					item.Error = "mcp approval broker failed"
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
				if !gotFinal {
					item.Status = "elicitation_required"
					item.Elicitation = &prompt
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
				if !isApprovedAllowOnce(resolved) {
					item.Status = "denied"
					item.Error = "mcp tool denied by operator prompt"
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
			}

			holdingSem := false
			releaseSem := func() {
				if holdingSem {
					<-sem
					holdingSem = false
				}
			}
			defer releaseSem()

			select {
			case sem <- struct{}{}:
				holdingSem = true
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
				if errors.Is(err, security.ErrMCPDenied) {
					item.Status = "denied"
				} else {
					item.Status = "error"
				}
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
				if broker == nil {
					item.Status = "elicitation_required"
					item.Elicitation = elicit
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
				// Release semaphore slot while awaiting human input so other batch items progress.
				releaseSem()
				resolved, gotFinal, perr := awaitPromptResolution(ctx, broker, waitTimeout, *elicit)
				if perr != nil {
					item.Status = "error"
					item.Error = "mcp elicitation broker failed"
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
				if !gotFinal {
					item.Status = "elicitation_required"
					item.Elicitation = elicit
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
				if resolved.Status != domain.HumanPromptStatusResolved {
					item.Status = "denied"
					item.Error = "mcp elicitation cancelled by operator"
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
				if canary != nil {
					if cerr := canary.Scan([]byte(resolved.ResponseJSON)); cerr != nil {
						item.Status = "error"
						item.Error = cerr.Error()
						item.DurationMS = time.Since(start).Milliseconds()
						results[i] = item
						return
					}
				}
				if berr := backstop.Check([]byte(resolved.ResponseJSON)); berr != nil {
					item.Status = "error"
					item.Error = berr.Error()
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
				ans, aerr := parsePromptAnswer(resolved.ResponseJSON)
				if aerr != nil {
					item.Status = "error"
					item.Error = "malformed mcp elicitation answer"
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
				select {
				case sem <- struct{}{}:
					holdingSem = true
				case <-ctx.Done():
					item.Status = "error"
					item.Error = "mcp batch cancelled"
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
				resumeCtx, resumeCancel := context.WithTimeout(withMCPElicitationResume(ctx, mcpElicitationResumeMeta{
					PromptID: elicit.ID,
					Action:   "accept",
					Content:  ans.Values,
				}), callTimeout)
				rawResp, err = invoke(resumeCtx, item.Server, item.Tool, args)
				resumeCancel()
				if err != nil {
					if errors.Is(err, security.ErrMCPDenied) {
						item.Status = "denied"
					} else {
						item.Status = "error"
					}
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
				if secondElicit, stillNeeds := TranslateMCPElicitation(item.Server, item.Tool, sessionID, rawResp, nowFn()); stillNeeds {
					item.Status = "elicitation_required"
					item.Elicitation = secondElicit
					item.DurationMS = time.Since(start).Milliseconds()
					results[i] = item
					return
				}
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

func escapeUnsafePreviewJSON(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if !unicode.IsPrint(r) || unicode.In(r, unicode.Bidi_Control, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) {
			if r <= 0xFFFF {
				_, _ = fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				r1, r2 := utf16.EncodeRune(r)
				_, _ = fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func canonicalMCPJSONForPreview(rawJSON []byte) (string, error) {
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) == 0 {
		return "{}", nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	val, err := decodeStrictJSONValue(dec, 0)
	if err != nil {
		return "", security.InvalidInputError("mcp tool arguments must be unambiguous json")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", security.InvalidInputError("mcp tool arguments contain trailing tokens")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(val); err != nil {
		return "", security.InvalidInputError("cannot format mcp tool arguments for approval")
	}
	out := strings.TrimRight(buf.String(), "\n")
	out = escapeUnsafePreviewJSON(out)
	if out == "" {
		return "{}", nil
	}
	return out, nil
}

func buildMCPApprovalPrompt(sessionID, server, tool string, argsJSON, metaJSON []byte, now time.Time) (domain.HumanPromptRequest, error) {
	canonArgs, err := canonicalMCPJSONForPreview(argsJSON)
	if err != nil {
		return domain.HumanPromptRequest{}, err
	}
	desc := "Host per-tool policy requires operator confirmation before executing " + server + "." + tool + ". Arguments: " + canonArgs
	if len(bytes.TrimSpace(metaJSON)) > 0 {
		canonMeta, merr := canonicalMCPJSONForPreview(metaJSON)
		if merr != nil {
			return domain.HumanPromptRequest{}, merr
		}
		desc += ". Meta: " + canonMeta
	}
	if len(desc) > maxMCPApprovalDescriptionBytes {
		return domain.HumanPromptRequest{}, security.InvalidInputError("mcp tool arguments exceed operator approval review limit (4096 bytes)")
	}
	prompt := domain.HumanPromptRequest{
		ID:          randomBatchPromptID("mcpask-"),
		SessionID:   sessionID,
		Kind:        domain.HumanPromptKindChoice,
		Title:       "Approve MCP tool " + server + "." + tool,
		Description: desc,
		Source:      "mcp:" + server + "/" + tool,
		Options: []domain.HumanPromptOption{
			{ID: "allow_once", Label: "Allow once", Description: "Approve this single invocation"},
			{ID: "deny", Label: "Deny", Description: "Reject this MCP tool call"},
		},
		Status:    domain.HumanPromptStatusPending,
		CreatedAt: now.UTC(),
	}
	if err := prompt.Validate(); err != nil {
		return domain.HumanPromptRequest{}, security.InvalidInputError("mcp approval prompt failed validation")
	}
	return prompt, nil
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
	MaxConcurrency int            `json:"max_concurrency,omitempty"`
	Calls          []MCPBatchCall `json:"calls"`
}

// MCPBatchBridge sends a batch of MCP tool invocations to the host MCPProxy's `/_batch`
// endpoint so per-tool allow|ask|deny policy is strictly enforced host-side (never bypassable
// from inside an untrusted sandbox).
func MCPBatchBridge(ctx context.Context, cfg MCPClientConfig, calls []MCPBatchCall, maxConcurrency int) (MCPBatchResponse, error) {
	if len(calls) == 0 {
		return MCPBatchResponse{Results: []MCPBatchItemResult{}}, nil
	}
	if len(calls) > maxMCPBatchCalls {
		return MCPBatchResponse{}, security.InvalidInputError("mcp batch exceeds maximum call count")
	}
	reqBytes, err := json.Marshal(mcpBatchBridgeRequest{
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

	// Host-owned policy: intersect explicit ToolPolicy strictly with host-allowlisted and
	// skill-effective (server, tool) pairs so unlisted or narrowed-out servers/tools ALWAYS
	// evaluate to Deny (never ElicitationRequired).
	effectivePol := MCPToolPolicy{DefaultDecision: domain.MCPToolPolicyDeny, Rules: make(map[string]map[string]domain.MCPToolPolicyDecision)}
	for srvName, entry := range p.servers {
		if !p.isServerEffective(srvName) {
			continue
		}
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

	hostSessionID := p.getSessionID()
	activeBroker := p.promptBroker
	effectiveSessionID := hostSessionID
	if hostSessionID == "" {
		// Fail closed: never trust a container-supplied session_id for persisted
		// prompts and never write unanswerable prompts under "session-local".
		activeBroker = nil
		effectiveSessionID = "session-local"
	}

	exec := &MCPBatchExecutor{
		Policy:              effectivePol,
		SessionID:           effectiveSessionID,
		MaxConcurrency:      req.MaxConcurrency,
		DefaultTimeout:      p.timeout,
		ApprovalWaitTimeout: p.approvalWaitTimeout,
		PromptBroker:        activeBroker,
		Backstop:            p.backstop,
		Canary:              p.canary,
		InvokeFn: func(callCtx context.Context, server, tool string, argsJSON []byte) ([]byte, error) {
			entry, ok := p.servers[server]
			if !ok || !p.isServerEffective(server) || !entry.allowedTools[tool] {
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
			params := map[string]any{"name": tool, "arguments": argObj}
			if meta, okMeta := mcpElicitationResumeFromContext(callCtx); okMeta {
				attachMCPElicitationMeta(params, meta)
			}
			rpcBytes, merr := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"method":  "tools/call",
				"params":  params,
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

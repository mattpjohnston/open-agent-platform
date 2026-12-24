package nativeagent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	providerRequestTimeout   = 5 * time.Minute
	maxProviderResponseBytes = 8 << 20
	maxProviderStreamBytes   = 32 << 20
	maxSSELineBytes          = 2 << 20
	streamDeltaHoldBytes     = 512
	defaultAnthropicVersion  = "2023-06-01"
	defaultAnthropicMaxToks  = 4096
)

// ProviderSpec defines a host-only inference provider endpoint and credential source.
// Credentials remain strictly on the trusted host and never cross the UDS boundary.
type ProviderSpec struct {
	Name        string // "anthropic" | "openai" | "gemini" | "openai-compat"
	Kind        string // wire protocol: "anthropic" | "openai" | "gemini" | "openai-compat"
	BaseURL     string
	Model       string
	APIKey      string
	AuthHeader  string
	AllowEmpty  bool
	HTTPClient  *http.Client
	PricingYAML *proxy.Config
}

// ProviderUsage captures normalized token counts including prompt-cache hits and writes.
type ProviderUsage struct {
	InputTokens           int64
	CachedInputTokens     int64
	CacheWriteInputTokens int64
	OutputTokens          int64
}

// ProviderTurnRequest holds one host-brain inference turn payload.
type ProviderTurnRequest struct {
	SessionID    string
	SystemPrompt string
	Tools        []ToolDef
	Messages     []TranscriptEntry
	MaxTokens    int
	OnTextDelta  func(delta string)
}

// ProviderTurnResponse holds the assembled streaming or JSON provider turn output.
type ProviderTurnResponse struct {
	AssistantText   string
	ToolCalls       []ToolCall
	ReasoningBlocks []ReasoningBlock
	StopReason      string
	Usage           ProviderUsage
	Redacted        bool
}

// ProviderStructuralError marks a 4xx payload rejection (e.g. after context_edit)
// so the host brain can roll back the projection overlay and retry cleanly.
type ProviderStructuralError struct {
	StatusCode int
}

func (e *ProviderStructuralError) Error() string {
	return fmt.Sprintf("provider rejected structured request (http %d)", e.StatusCode)
}

// ResolveProviderSpec resolves host-side provider config from oap.yaml or commercial API
// env vars without ever touching consumer OAuth token files.
func ResolveProviderSpec(requestedProvider, requestedModel, configPath string, lookupEnv func(string) string) (ProviderSpec, error) {
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	provName := strings.ToLower(strings.TrimSpace(requestedProvider))
	model := strings.TrimSpace(requestedModel)

	if strings.TrimSpace(configPath) != "" {
		cfg, err := proxy.LoadConfig(configPath)
		if err != nil {
			return ProviderSpec{}, err
		}
		if len(cfg.Providers) > 0 {
			if provName == "" {
				names := make([]string, 0, len(cfg.Providers))
				for k := range cfg.Providers {
					names = append(names, k)
				}
				sort.Strings(names)
				if inferred := inferProviderFromModel(model); inferred != "" {
					if _, ok := cfg.Providers[inferred]; ok {
						provName = inferred
					} else {
						for _, name := range names {
							if strings.EqualFold(strings.TrimSpace(cfg.Providers[name].Kind), inferred) {
								provName = name
								break
							}
						}
					}
				}
				if provName == "" {
					provName = names[0]
				}
			}
			pc, exists := cfg.Providers[provName]
			if !exists {
				return ProviderSpec{}, security.InvalidInputError("requested provider not found in oap.yaml")
			}
			kind := strings.ToLower(strings.TrimSpace(pc.Kind))
			if kind == "" {
				kind = inferProviderKind(provName)
			}
			apiKey := ""
			if strings.TrimSpace(pc.APIKeyEnv) != "" {
				apiKey = lookupEnv(strings.TrimSpace(pc.APIKeyEnv))
			}
			if apiKey == "" && !pc.AllowEmptyKey {
				return ProviderSpec{}, security.AuthDeniedError("host provider api key is unavailable")
			}
			base := strings.TrimSpace(pc.BaseURL)
			if base == "" {
				base = defaultProviderBaseURL(kind)
			}
			return ProviderSpec{
				Name: provName, Kind: kind, BaseURL: base, Model: defaultModelIfEmpty(kind, model),
				APIKey: apiKey, AuthHeader: pc.AuthHeader, AllowEmpty: pc.AllowEmptyKey, PricingYAML: cfg,
			}, nil
		}
	}

	if provName == "" {
		provName = inferProviderFromModelOrEnv(model, lookupEnv)
	}
	kind := inferProviderKind(provName)
	base := defaultProviderBaseURL(kind)
	var apiKey string
	var allowEmpty bool
	switch kind {
	case "anthropic":
		if u := strings.TrimSpace(lookupEnv("ANTHROPIC_BASE_URL")); u != "" {
			base = u
		}
		apiKey = lookupEnv("ANTHROPIC_API_KEY")
	case "openai":
		if u := strings.TrimSpace(lookupEnv("OPENAI_BASE_URL")); u != "" {
			base = u
		}
		apiKey = lookupEnv("OPENAI_API_KEY")
	case "gemini":
		if u := strings.TrimSpace(lookupEnv("GEMINI_API_BASE")); u != "" {
			base = u
		}
		apiKey = lookupEnv("GEMINI_API_KEY")
	case "openai-compat":
		base = strings.TrimSpace(lookupEnv("OPENAI_COMPAT_BASE_URL"))
		apiKey = lookupEnv("OPENAI_COMPAT_API_KEY")
		allowEmpty = apiKey == ""
	default:
		return ProviderSpec{}, security.InvalidInputError("unsupported native provider")
	}
	if strings.TrimSpace(base) == "" {
		return ProviderSpec{}, security.InvalidInputError("native provider base_url must not be empty")
	}
	if apiKey == "" && !allowEmpty {
		return ProviderSpec{}, security.AuthDeniedError("host provider api key is not configured")
	}
	return ProviderSpec{Name: provName, Kind: kind, BaseURL: base, Model: defaultModelIfEmpty(kind, model), APIKey: apiKey, AllowEmpty: allowEmpty}, nil
}

func inferProviderKind(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "anthropic", "openai", "gemini", "openai-compat":
		return strings.ToLower(strings.TrimSpace(name))
	default:
		return "openai-compat"
	}
}

func inferProviderFromModel(model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.HasPrefix(m, "claude"):
		return "anthropic"
	case strings.HasPrefix(m, "gpt-"), strings.HasPrefix(m, "o3"), strings.HasPrefix(m, "o4"), strings.HasPrefix(m, "codex"):
		return "openai"
	case strings.HasPrefix(m, "gemini"):
		return "gemini"
	default:
		return ""
	}
}

func inferProviderFromModelOrEnv(model string, lookupEnv func(string) string) string {
	if p := inferProviderFromModel(model); p != "" {
		return p
	}
	switch {
	case lookupEnv("ANTHROPIC_API_KEY") != "":
		return "anthropic"
	case lookupEnv("OPENAI_API_KEY") != "":
		return "openai"
	case lookupEnv("GEMINI_API_KEY") != "":
		return "gemini"
	case strings.TrimSpace(lookupEnv("OPENAI_COMPAT_BASE_URL")) != "":
		return "openai-compat"
	default:
		return "anthropic"
	}
}

func defaultProviderBaseURL(kind string) string {
	switch kind {
	case "anthropic":
		return "https://api.anthropic.com"
	case "openai":
		return "https://api.openai.com"
	case "gemini":
		return "https://generativelanguage.googleapis.com"
	default:
		return ""
	}
}

func defaultModelIfEmpty(kind, model string) string {
	if strings.TrimSpace(model) != "" {
		return strings.TrimSpace(model)
	}
	switch kind {
	case "anthropic":
		return "claude-sonnet-4-5"
	case "openai":
		return "gpt-5"
	case "gemini":
		return "gemini-2.5-pro"
	default:
		return "default-model"
	}
}

// ProviderClient sends host-side inference requests over pure Go net/http SSE/JSON with
// SecretBackstop and Canary scanning on every outbound request and inbound chunk.
type ProviderClient struct {
	spec     ProviderSpec
	client   *http.Client
	backstop *security.SecretBackstop
	canary   *security.Canary
}

// NewProviderClient validates spec and builds a host-only ProviderClient.
func NewProviderClient(spec ProviderSpec, backstop *security.SecretBackstop, canary *security.Canary) (*ProviderClient, error) {
	parsed, err := url.Parse(strings.TrimSpace(spec.BaseURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return nil, security.InvalidInputError("provider base_url must be a valid http or https url without userinfo")
	}
	if spec.APIKey == "" && !spec.AllowEmpty {
		return nil, security.AuthDeniedError("host provider credential is required")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	hc := spec.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout:   30 * time.Second,
				ResponseHeaderTimeout: 90 * time.Second,
				IdleConnTimeout:       90 * time.Second,
			},
			Timeout:       providerRequestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if spec.Kind == "" {
		spec.Kind = inferProviderKind(spec.Name)
	}
	return &ProviderClient{spec: spec, client: hc, backstop: backstop, canary: canary}, nil
}

// StreamTurn executes one inference turn strictly on the host with prompt-cache hints,
// SSE streaming (with JSON fallback), and SecretBackstop/Canary guards.
func (c *ProviderClient) StreamTurn(ctx context.Context, req ProviderTurnRequest) (ProviderTurnResponse, error) {
	endpoint, bodyObj, headers, err := c.buildWireRequest(req)
	if err != nil {
		return ProviderTurnResponse{}, err
	}
	rawBody, err := json.Marshal(bodyObj)
	if err != nil {
		return ProviderTurnResponse{}, security.InvalidInputError("cannot encode provider turn request")
	}
	if c.canary != nil {
		if cerr := c.canary.Scan(rawBody); cerr != nil {
			return ProviderTurnResponse{}, cerr
		}
	}
	if berr := c.backstop.Check(rawBody); berr != nil {
		return ProviderTurnResponse{}, berr
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return ProviderTurnResponse{}, security.InvalidInputError("cannot construct provider http request")
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "text/event-stream, application/json")
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}

	resp, err := c.client.Do(httpReq) //nolint:gosec // intentional host-side LLM provider request (2026-12-23)
	if err != nil {
		if ctx.Err() != nil {
			return ProviderTurnResponse{}, ctx.Err()
		}
		return ProviderTurnResponse{}, security.UpstreamFailedError("provider inference request failed")
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	switch {
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity:
		return ProviderTurnResponse{}, &ProviderStructuralError{StatusCode: resp.StatusCode}
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return ProviderTurnResponse{}, security.AuthDeniedError("provider rejected host credentials")
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return ProviderTurnResponse{}, security.UpstreamFailedError("provider returned non-2xx status")
	}

	isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	var parsed ProviderTurnResponse
	switch c.spec.Kind {
	case "anthropic":
		parsed, err = c.decodeAnthropic(resp.Body, isSSE, req.OnTextDelta)
	case "openai":
		parsed, err = c.decodeOpenAIResponses(resp.Body, isSSE, req.OnTextDelta)
	case "gemini":
		parsed, err = c.decodeGemini(resp.Body, isSSE, req.OnTextDelta)
	case "openai-compat":
		parsed, err = c.decodeOpenAICompat(resp.Body, isSSE, req.OnTextDelta)
	default:
		return ProviderTurnResponse{}, security.InvalidInputError("unsupported provider wire protocol")
	}
	if err != nil {
		return ProviderTurnResponse{}, err
	}
	return c.scrubTurnResponse(parsed)
}

func (c *ProviderClient) buildWireRequest(req ProviderTurnRequest) (string, any, map[string]string, error) {
	base := strings.TrimRight(c.spec.BaseURL, "/")
	headers := make(map[string]string)
	switch c.spec.Kind {
	case "anthropic":
		headers["anthropic-version"] = defaultAnthropicVersion
		setHeaderAuth(headers, c.spec.AuthHeader, "x-api-key", c.spec.APIKey, false)
		return joinEndpoint(base, "/v1/messages"), buildAnthropicRequest(c.spec.Model, req), headers, nil
	case "openai":
		setHeaderAuth(headers, c.spec.AuthHeader, "Authorization", c.spec.APIKey, true)
		return joinEndpoint(base, "/v1/responses"), buildOpenAIResponsesRequest(c.spec.Model, req), headers, nil
	case "gemini":
		setHeaderAuth(headers, c.spec.AuthHeader, "x-goog-api-key", c.spec.APIKey, false)
		return fmt.Sprintf("%s/v1beta/models/%s:streamGenerateContent?alt=sse", base, url.PathEscape(c.spec.Model)), buildGeminiRequest(req), headers, nil
	case "openai-compat":
		setHeaderAuth(headers, c.spec.AuthHeader, "Authorization", c.spec.APIKey, true)
		return joinEndpoint(base, "/v1/chat/completions"), buildOpenAICompatRequest(c.spec.Model, req), headers, nil
	default:
		return "", nil, nil, security.InvalidInputError("unsupported provider wire protocol")
	}
}

func joinEndpoint(base, suffix string) string {
	if strings.HasSuffix(base, "/v1") && strings.HasPrefix(suffix, "/v1/") {
		return base + strings.TrimPrefix(suffix, "/v1")
	}
	return base + suffix
}

func setHeaderAuth(headers map[string]string, customHdr, fallbackHdr, apiKey string, bearer bool) {
	if apiKey == "" {
		return
	}
	hdr := strings.TrimSpace(customHdr)
	if hdr == "" {
		hdr = fallbackHdr
	}
	if bearer && strings.EqualFold(hdr, "Authorization") && !strings.HasPrefix(strings.ToLower(apiKey), "bearer ") {
		headers[hdr] = "Bearer " + apiKey
		return
	}
	headers[hdr] = apiKey
}

func (c *ProviderClient) checkChunkSecurity(data []byte) (redacted bool, fatal error) {
	if len(data) == 0 {
		return false, nil
	}
	if c.canary != nil {
		if err := c.canary.Scan(data); err != nil {
			return false, err
		}
	}
	if (len(c.spec.APIKey) >= 8 && bytes.Contains(data, []byte(c.spec.APIKey))) || c.backstop.HasSecret(data) {
		return true, nil
	}
	return false, nil
}

func (c *ProviderClient) scrubTurnResponse(res ProviderTurnResponse) (ProviderTurnResponse, error) {
	if c.canary != nil {
		if err := c.canary.Scan([]byte(res.AssistantText)); err != nil {
			return ProviderTurnResponse{}, err
		}
		for _, tc := range res.ToolCalls {
			if err := c.canary.Scan([]byte(tc.Name)); err != nil {
				return ProviderTurnResponse{}, err
			}
			if err := c.canary.Scan(tc.Arguments); err != nil {
				return ProviderTurnResponse{}, err
			}
		}
		for _, rb := range res.ReasoningBlocks {
			if err := c.canary.Scan([]byte(rb.Text)); err != nil {
				return ProviderTurnResponse{}, err
			}
			if err := c.canary.Scan([]byte(rb.Encrypted)); err != nil {
				return ProviderTurnResponse{}, err
			}
		}
	}
	if red, _ := c.checkChunkSecurity([]byte(res.AssistantText)); red {
		res.AssistantText = redactLines(res.AssistantText, c.backstop, c.spec.APIKey)
		res.Redacted = true
	}
	for _, tc := range res.ToolCalls {
		if red, _ := c.checkChunkSecurity(tc.Arguments); red {
			return ProviderTurnResponse{}, security.SecretBlockedError("provider_tool_call_secret", "raw")
		}
	}
	return res, nil
}

func redactLines(text string, backstop *security.SecretBackstop, apiKey string) string {
	lines := strings.Split(text, "\n")
	changed := false
	for i, ln := range lines {
		if (len(apiKey) >= 8 && strings.Contains(ln, apiKey)) || (backstop != nil && backstop.HasSecret([]byte(ln))) {
			lines[i] = "[REDACTED: secret pattern detected]"
			changed = true
		}
	}
	if !changed {
		return "[REDACTED: secret pattern detected]"
	}
	return strings.Join(lines, "\n")
}

// --- Shared provider wire structs ---

type anthropicUsageWire struct {
	InputTokens              int64 `json:"input_tokens"`
	OutputTokens             int64 `json:"output_tokens"`
	CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
	CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
}

func (u anthropicUsageWire) toUsage() ProviderUsage {
	return ProviderUsage{
		InputTokens:           max(u.InputTokens, 0) + max(u.CacheReadInputTokens, 0) + max(u.CacheCreationInputTokens, 0),
		CachedInputTokens:     max(u.CacheReadInputTokens, 0),
		CacheWriteInputTokens: max(u.CacheCreationInputTokens, 0),
		OutputTokens:          max(u.OutputTokens, 0),
	}
}

type openAIUsageWire struct {
	InputTokens        int64 `json:"input_tokens"`
	OutputTokens       int64 `json:"output_tokens"`
	PromptTokens       int64 `json:"prompt_tokens"`
	CompletionTokens   int64 `json:"completion_tokens"`
	InputTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`
	PromptTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
}

func (u openAIUsageWire) toUsage() ProviderUsage {
	inTok := max(u.InputTokens, u.PromptTokens)
	outTok := max(u.OutputTokens, u.CompletionTokens)
	var cached int64
	if u.InputTokensDetails != nil {
		cached = max(u.InputTokensDetails.CachedTokens, 0)
	} else if u.PromptTokensDetails != nil {
		cached = max(u.PromptTokensDetails.CachedTokens, 0)
	}
	return ProviderUsage{InputTokens: max(inTok, 0), CachedInputTokens: min(cached, max(inTok, 0)), OutputTokens: max(outTok, 0)}
}

// --- Anthropic /v1/messages (cache_control: ephemeral) ---

func buildAnthropicRequest(model string, req ProviderTurnRequest) map[string]any {
	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = defaultAnthropicMaxToks
	}
	ephemeral := map[string]string{"type": "ephemeral"}
	tools := make([]map[string]any, 0, len(req.Tools))
	for i, td := range req.Tools {
		item := map[string]any{"name": td.Name, "description": td.Description, "input_schema": td.InputSchema}
		if i == len(req.Tools)-1 {
			item["cache_control"] = ephemeral
		}
		tools = append(tools, item)
	}
	messages := make([]map[string]any, 0, len(req.Messages))
	appendCoalesced := func(role string, blocks []map[string]any) {
		if len(blocks) == 0 {
			return
		}
		if n := len(messages); n > 0 && messages[n-1]["role"] == role {
			existing := messages[n-1]["content"].([]map[string]any)
			messages[n-1]["content"] = append(existing, blocks...)
			return
		}
		messages = append(messages, map[string]any{"role": role, "content": blocks})
	}
	for _, m := range req.Messages {
		switch m.Role {
		case "assistant":
			blocks := make([]map[string]any, 0, 1+len(m.ToolCalls)+len(m.ReasoningBlocks))
			for _, rb := range m.ReasoningBlocks {
				if rb.Type == "redacted_thinking" && rb.Encrypted != "" {
					blocks = append(blocks, map[string]any{"type": "redacted_thinking", "data": rb.Encrypted})
				} else if rb.Text != "" {
					blk := map[string]any{"type": "thinking", "thinking": rb.Text}
					if rb.Signature != "" {
						blk["signature"] = rb.Signature
					}
					blocks = append(blocks, blk)
				}
			}
			if m.Text != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": m.Text})
			}
			for _, tc := range m.ToolCalls {
				var input any = map[string]any{}
				if len(tc.Arguments) > 0 {
					_ = json.Unmarshal(tc.Arguments, &input)
				}
				blocks = append(blocks, map[string]any{"type": "tool_use", "id": tc.ID, "name": tc.Name, "input": input})
			}
			appendCoalesced("assistant", blocks)
		case "tool_result":
			blk := map[string]any{"type": "tool_result", "tool_use_id": m.ToolCallID, "content": m.Text}
			if m.IsToolError {
				blk["is_error"] = true
			}
			appendCoalesced("user", []map[string]any{blk})
		default:
			blocks := make([]map[string]any, 0, 1+len(m.Images))
			if m.Text != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": m.Text})
			}
			for _, img := range m.Images {
				blocks = append(blocks, map[string]any{
					"type":   "image",
					"source": map[string]string{"type": "base64", "media_type": img.MediaType, "data": img.DataBase64},
				})
			}
			if len(blocks) == 0 {
				blocks = append(blocks, map[string]any{"type": "text", "text": " "})
			}
			appendCoalesced("user", blocks)
		}
	}
	if len(messages) >= 2 {
		last := messages[len(messages)-1]
		if last["role"] == "user" {
			blocks := last["content"].([]map[string]any)
			for i := len(blocks) - 1; i >= 0; i-- {
				if blocks[i]["type"] != "image" {
					blocks[i]["cache_control"] = ephemeral
					break
				}
			}
		}
	}
	payload := map[string]any{
		"model": model, "max_tokens": maxTok, "stream": true,
		"system":   []map[string]any{{"type": "text", "text": req.SystemPrompt, "cache_control": ephemeral}},
		"messages": messages,
	}
	if len(tools) > 0 {
		payload["tools"] = tools
	}
	return payload
}

func (c *ProviderClient) decodeAnthropic(r io.Reader, isSSE bool, onDelta func(string)) (ProviderTurnResponse, error) {
	if !isSSE {
		raw, err := readBoundedBody(r, c.canary)
		if err != nil {
			return ProviderTurnResponse{}, err
		}
		var body struct {
			Type       string          `json:"type"`
			Error      json.RawMessage `json:"error"`
			StopReason string          `json:"stop_reason"`
			Content    []struct {
				Type, Text, ID, Name, Thinking, Signature, Data string
				Input                                           json.RawMessage `json:"input"`
			} `json:"content"`
			Usage anthropicUsageWire `json:"usage"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return ProviderTurnResponse{}, security.UpstreamFailedError("malformed anthropic json response")
		}
		if body.Type == "error" || isNonNullJSON(body.Error) {
			return ProviderTurnResponse{}, security.UpstreamFailedError("anthropic json response reported error")
		}
		res := ProviderTurnResponse{StopReason: body.StopReason, Usage: body.Usage.toUsage()}
		var text strings.Builder
		for _, b := range body.Content {
			switch b.Type {
			case "text":
				text.WriteString(b.Text)
			case "tool_use":
				args, aerr := validateToolArgs(b.Input)
				if aerr != nil {
					return ProviderTurnResponse{}, aerr
				}
				res.ToolCalls = append(res.ToolCalls, ToolCall{ID: b.ID, Name: b.Name, Arguments: args})
			case "thinking":
				res.ReasoningBlocks = append(res.ReasoningBlocks, ReasoningBlock{Type: "thinking", Text: b.Thinking, Signature: b.Signature})
			case "redacted_thinking":
				res.ReasoningBlocks = append(res.ReasoningBlocks, ReasoningBlock{Type: "redacted_thinking", Encrypted: b.Data})
			}
		}
		res.AssistantText = text.String()
		return res, nil
	}

	var (
		res         ProviderTurnResponse
		textBuf     strings.Builder
		gate        = newStreamingDeltaGate(c, &textBuf, &res.Redacted, onDelta)
		toolBlocks  = make(map[int]*toolAccum)
		thinkBlocks = make(map[int]*ReasoningBlock)
		toolOrder   []int
		thinkOrder  []int
	)
	err := readSSEDataLines(r, c.canary, func(data []byte) error {
		if _, fatal := c.checkChunkSecurity(data); fatal != nil {
			return fatal
		}
		var ev struct {
			Type    string          `json:"type"`
			Error   json.RawMessage `json:"error"`
			Index   int             `json:"index"`
			Message *struct {
				Usage anthropicUsageWire `json:"usage"`
			} `json:"message"`
			ContentBlock *struct{ Type, ID, Name, Data string } `json:"content_block"`
			Delta        *struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				PartialJSON string `json:"partial_json"`
				Thinking    string `json:"thinking"`
				Signature   string `json:"signature"`
				StopReason  string `json:"stop_reason"`
			} `json:"delta"`
			Usage *struct {
				OutputTokens int64 `json:"output_tokens"`
			} `json:"usage"`
		}
		if !decodeJSON(data, &ev) {
			return nil
		}
		if ev.Type == "error" || isNonNullJSON(ev.Error) {
			return security.UpstreamFailedError("anthropic sse stream reported error")
		}
		switch ev.Type {
		case "message_start":
			if ev.Message != nil {
				res.Usage = ev.Message.Usage.toUsage()
			}
		case "content_block_start":
			if ev.ContentBlock != nil {
				switch ev.ContentBlock.Type {
				case "tool_use":
					if _, seen := toolBlocks[ev.Index]; !seen {
						toolOrder = append(toolOrder, ev.Index)
					}
					toolBlocks[ev.Index] = &toolAccum{id: ev.ContentBlock.ID, name: ev.ContentBlock.Name}
				case "thinking":
					if _, seen := thinkBlocks[ev.Index]; !seen {
						thinkOrder = append(thinkOrder, ev.Index)
					}
					thinkBlocks[ev.Index] = &ReasoningBlock{Type: "thinking"}
				case "redacted_thinking":
					if _, seen := thinkBlocks[ev.Index]; !seen {
						thinkOrder = append(thinkOrder, ev.Index)
					}
					thinkBlocks[ev.Index] = &ReasoningBlock{Type: "redacted_thinking", Encrypted: ev.ContentBlock.Data}
				}
			}
		case "content_block_delta":
			if ev.Delta != nil {
				switch ev.Delta.Type {
				case "text_delta":
					if err := gate.Push(ev.Delta.Text); err != nil {
						return err
					}
				case "input_json_delta":
					if acc, ok := toolBlocks[ev.Index]; ok {
						acc.args.WriteString(ev.Delta.PartialJSON)
					}
				case "thinking_delta":
					if tb, ok := thinkBlocks[ev.Index]; ok {
						tb.Text += ev.Delta.Thinking
					}
				case "signature_delta":
					if tb, ok := thinkBlocks[ev.Index]; ok {
						tb.Signature += ev.Delta.Signature
					}
				}
			}
		case "message_delta":
			if ev.Delta != nil && ev.Delta.StopReason != "" {
				res.StopReason = ev.Delta.StopReason
			}
			if ev.Usage != nil && ev.Usage.OutputTokens > 0 {
				res.Usage.OutputTokens = ev.Usage.OutputTokens
			}
		}
		return nil
	})
	if err != nil {
		return ProviderTurnResponse{}, err
	}
	if err := gate.Flush(); err != nil {
		return ProviderTurnResponse{}, err
	}
	res.AssistantText = textBuf.String()
	for _, idx := range toolOrder {
		acc := toolBlocks[idx]
		args, aerr := validateToolArgs([]byte(acc.args.String()))
		if aerr != nil {
			return ProviderTurnResponse{}, aerr
		}
		res.ToolCalls = append(res.ToolCalls, ToolCall{ID: acc.id, Name: acc.name, Arguments: args})
	}
	for _, idx := range thinkOrder {
		res.ReasoningBlocks = append(res.ReasoningBlocks, *thinkBlocks[idx])
	}
	if res.StopReason == "" {
		res.StopReason = "end_turn"
	}
	return res, nil
}

// --- OpenAI /v1/responses (prompt_cache_key) ---

func buildOpenAIResponsesRequest(model string, req ProviderTurnRequest) map[string]any {
	tools := make([]map[string]any, 0, len(req.Tools))
	for _, td := range req.Tools {
		tools = append(tools, map[string]any{"type": "function", "name": td.Name, "description": td.Description, "parameters": td.InputSchema})
	}
	input := make([]map[string]any, 0, len(req.Messages))
	for _, m := range req.Messages {
		switch m.Role {
		case "assistant":
			for _, rb := range m.ReasoningBlocks {
				if rb.Encrypted != "" {
					input = append(input, map[string]any{"type": "reasoning", "encrypted_content": rb.Encrypted})
				}
			}
			if m.Text != "" {
				input = append(input, map[string]any{"type": "message", "role": "assistant", "content": []map[string]any{{"type": "output_text", "text": m.Text}}})
			}
			for _, tc := range m.ToolCalls {
				input = append(input, map[string]any{"type": "function_call", "call_id": tc.ID, "name": tc.Name, "arguments": string(tc.Arguments)})
			}
		case "tool_result":
			input = append(input, map[string]any{"type": "function_call_output", "call_id": m.ToolCallID, "output": m.Text})
		default:
			parts := make([]map[string]any, 0, 1+len(m.Images))
			if m.Text != "" || len(m.Images) == 0 {
				parts = append(parts, map[string]any{"type": "input_text", "text": m.Text})
			}
			for _, img := range m.Images {
				parts = append(parts, map[string]any{"type": "input_image", "image_url": "data:" + img.MediaType + ";base64," + img.DataBase64})
			}
			input = append(input, map[string]any{"type": "message", "role": "user", "content": parts})
		}
	}
	payload := map[string]any{
		"model": model, "instructions": req.SystemPrompt, "input": input,
		"stream": true, "prompt_cache_key": "oap-native-" + req.SessionID,
	}
	if len(tools) > 0 {
		payload["tools"] = tools
	}
	return payload
}

type openAIResponseItemWire struct {
	ID               string                        `json:"id"`
	Type             string                        `json:"type"`
	CallID           string                        `json:"call_id"`
	Name             string                        `json:"name"`
	Arguments        string                        `json:"arguments"`
	EncryptedContent string                        `json:"encrypted_content"`
	Content          []struct{ Type, Text string } `json:"content"`
}

func (c *ProviderClient) decodeOpenAIResponses(r io.Reader, isSSE bool, onDelta func(string)) (ProviderTurnResponse, error) {
	if !isSSE {
		raw, err := readBoundedBody(r, c.canary)
		if err != nil {
			return ProviderTurnResponse{}, err
		}
		var body struct {
			Status string                   `json:"status"`
			Error  json.RawMessage          `json:"error"`
			Output []openAIResponseItemWire `json:"output"`
			Usage  *openAIUsageWire         `json:"usage"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return ProviderTurnResponse{}, security.UpstreamFailedError("malformed openai responses json")
		}
		if isNonNullJSON(body.Error) || body.Status == "failed" || body.Status == "incomplete" {
			return ProviderTurnResponse{}, security.UpstreamFailedError("openai responses json reported failure")
		}
		res := ProviderTurnResponse{StopReason: body.Status}
		var text strings.Builder
		for _, item := range body.Output {
			switch item.Type {
			case "message":
				for _, p := range item.Content {
					text.WriteString(p.Text)
				}
			case "function_call":
				args, aerr := validateToolArgs([]byte(item.Arguments))
				if aerr != nil {
					return ProviderTurnResponse{}, aerr
				}
				res.ToolCalls = append(res.ToolCalls, ToolCall{ID: item.CallID, Name: item.Name, Arguments: args})
			case "reasoning":
				if item.EncryptedContent != "" {
					res.ReasoningBlocks = append(res.ReasoningBlocks, ReasoningBlock{Type: "reasoning", Encrypted: item.EncryptedContent})
				}
			}
		}
		res.AssistantText = text.String()
		if body.Usage != nil {
			res.Usage = body.Usage.toUsage()
		}
		return res, nil
	}

	var (
		res      ProviderTurnResponse
		textBuf  strings.Builder
		gate     = newStreamingDeltaGate(c, &textBuf, &res.Redacted, onDelta)
		fnByItem = make(map[string]*toolAccum)
		fnOrder  []string
	)
	err := readSSEDataLines(r, c.canary, func(data []byte) error {
		if _, fatal := c.checkChunkSecurity(data); fatal != nil {
			return fatal
		}
		var ev struct {
			Type     string                  `json:"type"`
			Error    json.RawMessage         `json:"error"`
			ItemID   string                  `json:"item_id"`
			Delta    string                  `json:"delta"`
			Item     *openAIResponseItemWire `json:"item"`
			Response *struct {
				Status string           `json:"status"`
				Usage  *openAIUsageWire `json:"usage"`
			} `json:"response"`
		}
		if !decodeJSON(data, &ev) {
			return nil
		}
		if isNonNullJSON(ev.Error) {
			return security.UpstreamFailedError("openai responses sse stream reported failure")
		}
		switch ev.Type {
		case "error", "response.failed", "response.incomplete":
			return security.UpstreamFailedError("openai responses sse stream reported failure")
		case "response.output_text.delta":
			if err := gate.Push(ev.Delta); err != nil {
				return err
			}
		case "response.output_item.added":
			if ev.Item != nil && ev.Item.Type == "function_call" {
				key := firstNonEmpty(ev.Item.ID, ev.Item.CallID)
				if _, seen := fnByItem[key]; !seen {
					fnOrder = append(fnOrder, key)
				}
				fnByItem[key] = &toolAccum{id: firstNonEmpty(ev.Item.CallID, key), name: ev.Item.Name}
			}
		case "response.function_call_arguments.delta":
			if acc, ok := fnByItem[ev.ItemID]; ok {
				acc.args.WriteString(ev.Delta)
			}
		case "response.output_item.done":
			if ev.Item != nil {
				switch ev.Item.Type {
				case "function_call":
					key := firstNonEmpty(ev.Item.ID, ev.Item.CallID)
					acc, ok := fnByItem[key]
					if !ok {
						acc = &toolAccum{id: firstNonEmpty(ev.Item.CallID, key), name: ev.Item.Name}
						fnByItem[key] = acc
						fnOrder = append(fnOrder, key)
					}
					if acc.args.Len() == 0 && ev.Item.Arguments != "" {
						acc.args.WriteString(ev.Item.Arguments)
					}
				case "reasoning":
					if ev.Item.EncryptedContent != "" {
						res.ReasoningBlocks = append(res.ReasoningBlocks, ReasoningBlock{Type: "reasoning", Encrypted: ev.Item.EncryptedContent})
					}
				}
			}
		case "response.completed":
			if ev.Response != nil {
				res.StopReason = ev.Response.Status
				if ev.Response.Usage != nil {
					res.Usage = ev.Response.Usage.toUsage()
				}
			}
		}
		return nil
	})
	if err != nil {
		return ProviderTurnResponse{}, err
	}
	if err := gate.Flush(); err != nil {
		return ProviderTurnResponse{}, err
	}
	res.AssistantText = textBuf.String()
	for _, key := range fnOrder {
		acc := fnByItem[key]
		args, aerr := validateToolArgs([]byte(acc.args.String()))
		if aerr != nil {
			return ProviderTurnResponse{}, aerr
		}
		res.ToolCalls = append(res.ToolCalls, ToolCall{ID: acc.id, Name: acc.name, Arguments: args})
	}
	if res.StopReason == "" {
		res.StopReason = "completed"
	}
	return res, nil
}

// --- Gemini streamGenerateContent / generateContent ---

func buildGeminiRequest(req ProviderTurnRequest) map[string]any {
	contents := make([]map[string]any, 0, len(req.Messages))
	appendCoalesced := func(role string, parts []map[string]any) {
		if len(parts) == 0 {
			return
		}
		if n := len(contents); n > 0 && contents[n-1]["role"] == role {
			existing := contents[n-1]["parts"].([]map[string]any)
			contents[n-1]["parts"] = append(existing, parts...)
			return
		}
		contents = append(contents, map[string]any{"role": role, "parts": parts})
	}
	for _, m := range req.Messages {
		switch m.Role {
		case "assistant":
			parts := make([]map[string]any, 0, 1+len(m.ToolCalls))
			if m.Text != "" {
				parts = append(parts, map[string]any{"text": m.Text})
			}
			for _, tc := range m.ToolCalls {
				var args any = map[string]any{}
				if len(tc.Arguments) > 0 {
					_ = json.Unmarshal(tc.Arguments, &args)
				}
				parts = append(parts, map[string]any{"functionCall": map[string]any{"name": tc.Name, "args": args}})
			}
			appendCoalesced("model", parts)
		case "tool_result":
			appendCoalesced("user", []map[string]any{
				{"functionResponse": map[string]any{"name": m.ToolName, "response": map[string]any{"output": m.Text}}},
			})
		default:
			parts := make([]map[string]any, 0, 1+len(m.Images))
			if m.Text != "" {
				parts = append(parts, map[string]any{"text": m.Text})
			}
			for _, img := range m.Images {
				parts = append(parts, map[string]any{"inlineData": map[string]string{"mimeType": img.MediaType, "data": img.DataBase64}})
			}
			if len(parts) == 0 {
				parts = append(parts, map[string]any{"text": " "})
			}
			appendCoalesced("user", parts)
		}
	}
	payload := map[string]any{
		"systemInstruction": map[string]any{"parts": []map[string]any{{"text": req.SystemPrompt}}},
		"contents":          contents,
	}
	if len(req.Tools) > 0 {
		decls := make([]map[string]any, 0, len(req.Tools))
		for _, td := range req.Tools {
			decls = append(decls, map[string]any{"name": td.Name, "description": td.Description, "parameters": td.InputSchema})
		}
		payload["tools"] = []map[string]any{{"functionDeclarations": decls}}
	}
	return payload
}

func (c *ProviderClient) decodeGemini(r io.Reader, isSSE bool, onDelta func(string)) (ProviderTurnResponse, error) {
	var (
		res     ProviderTurnResponse
		textBuf strings.Builder
		callSeq int
	)
	if !isSSE {
		raw, err := readBoundedBody(r, c.canary)
		if err != nil {
			return ProviderTurnResponse{}, err
		}
		gate := newStreamingDeltaGate(c, &textBuf, &res.Redacted, nil)
		if err := mergeGeminiChunk(raw, true, &res, gate, &callSeq); err != nil {
			return ProviderTurnResponse{}, err
		}
		if err := gate.Flush(); err != nil {
			return ProviderTurnResponse{}, err
		}
		res.AssistantText = textBuf.String()
		return res, nil
	}
	gate := newStreamingDeltaGate(c, &textBuf, &res.Redacted, onDelta)
	err := readSSEDataLines(r, c.canary, func(data []byte) error {
		if _, fatal := c.checkChunkSecurity(data); fatal != nil {
			return fatal
		}
		return mergeGeminiChunk(data, false, &res, gate, &callSeq)
	})
	if err != nil {
		return ProviderTurnResponse{}, err
	}
	if err := gate.Flush(); err != nil {
		return ProviderTurnResponse{}, err
	}
	res.AssistantText = textBuf.String()
	if res.StopReason == "" {
		res.StopReason = "STOP"
	}
	return res, nil
}

func mergeGeminiChunk(raw []byte, strictJSON bool, res *ProviderTurnResponse, gate *streamingDeltaGate, callSeq *int) error {
	var chunk struct {
		Error      json.RawMessage `json:"error"`
		Candidates []struct {
			FinishReason string `json:"finishReason"`
			Content      struct {
				Parts []struct {
					Text         string `json:"text"`
					Thought      bool   `json:"thought"`
					FunctionCall *struct {
						Name string          `json:"name"`
						Args json.RawMessage `json:"args"`
					} `json:"functionCall"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		UsageMetadata *struct {
			PromptTokenCount        int64 `json:"promptTokenCount"`
			CachedContentTokenCount int64 `json:"cachedContentTokenCount"`
			CandidatesTokenCount    int64 `json:"candidatesTokenCount"`
			ThoughtsTokenCount      int64 `json:"thoughtsTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal(raw, &chunk); err != nil {
		if strictJSON {
			return security.UpstreamFailedError("malformed gemini json response")
		}
		return nil
	}
	if isNonNullJSON(chunk.Error) {
		return security.UpstreamFailedError("gemini stream reported error")
	}
	for _, cand := range chunk.Candidates {
		if cand.FinishReason != "" {
			res.StopReason = cand.FinishReason
		}
		for _, p := range cand.Content.Parts {
			if p.Thought && p.Text != "" {
				res.ReasoningBlocks = append(res.ReasoningBlocks, ReasoningBlock{Type: "thought", Text: p.Text})
				continue
			}
			if p.Text != "" {
				if err := gate.Push(p.Text); err != nil {
					return err
				}
			}
			if p.FunctionCall != nil {
				args, aerr := validateToolArgs(p.FunctionCall.Args)
				if aerr != nil {
					return aerr
				}
				*callSeq++
				res.ToolCalls = append(res.ToolCalls, ToolCall{
					ID: fmt.Sprintf("gem-call-%d", *callSeq), Name: p.FunctionCall.Name, Arguments: args,
				})
			}
		}
	}
	if u := chunk.UsageMetadata; u != nil {
		res.Usage.InputTokens = max(res.Usage.InputTokens, u.PromptTokenCount)
		res.Usage.CachedInputTokens = max(res.Usage.CachedInputTokens, min(u.CachedContentTokenCount, res.Usage.InputTokens))
		res.Usage.OutputTokens = max(res.Usage.OutputTokens, max(u.CandidatesTokenCount, 0)+max(u.ThoughtsTokenCount, 0))
	}
	return nil
}

// --- OpenAI-Compat /v1/chat/completions (Bedrock/Vertex/OpenRouter/vLLM) ---

func buildOpenAICompatRequest(model string, req ProviderTurnRequest) map[string]any {
	msgs := make([]map[string]any, 0, len(req.Messages)+1)
	msgs = append(msgs, map[string]any{"role": "system", "content": req.SystemPrompt})
	for _, m := range req.Messages {
		switch m.Role {
		case "assistant":
			msg := map[string]any{"role": "assistant"}
			if m.Text != "" {
				msg["content"] = m.Text
			}
			if len(m.ToolCalls) > 0 {
				tcs := make([]map[string]any, 0, len(m.ToolCalls))
				for _, tc := range m.ToolCalls {
					tcs = append(tcs, map[string]any{
						"id": tc.ID, "type": "function",
						"function": map[string]string{"name": tc.Name, "arguments": string(tc.Arguments)},
					})
				}
				msg["tool_calls"] = tcs
			}
			msgs = append(msgs, msg)
		case "tool_result":
			msgs = append(msgs, map[string]any{"role": "tool", "tool_call_id": m.ToolCallID, "content": m.Text})
		default:
			if len(m.Images) == 0 {
				msgs = append(msgs, map[string]any{"role": "user", "content": m.Text})
			} else {
				parts := make([]map[string]any, 0, 1+len(m.Images))
				if m.Text != "" {
					parts = append(parts, map[string]any{"type": "text", "text": m.Text})
				}
				for _, img := range m.Images {
					parts = append(parts, map[string]any{"type": "image_url", "image_url": map[string]string{"url": "data:" + img.MediaType + ";base64," + img.DataBase64}})
				}
				msgs = append(msgs, map[string]any{"role": "user", "content": parts})
			}
		}
	}
	payload := map[string]any{
		"model": model, "messages": msgs, "stream": true,
		"stream_options": map[string]bool{"include_usage": true},
	}
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, td := range req.Tools {
			tools = append(tools, map[string]any{
				"type":     "function",
				"function": map[string]any{"name": td.Name, "description": td.Description, "parameters": td.InputSchema},
			})
		}
		payload["tools"] = tools
	}
	return payload
}

type compatToolCallWire struct {
	Index    int    `json:"index"`
	ID       string `json:"id"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

func (c *ProviderClient) decodeOpenAICompat(r io.Reader, isSSE bool, onDelta func(string)) (ProviderTurnResponse, error) {
	if !isSSE {
		raw, err := readBoundedBody(r, c.canary)
		if err != nil {
			return ProviderTurnResponse{}, err
		}
		var body struct {
			Error   json.RawMessage `json:"error"`
			Choices []struct {
				FinishReason string `json:"finish_reason"`
				Message      struct {
					Content   string               `json:"content"`
					ToolCalls []compatToolCallWire `json:"tool_calls"`
				} `json:"message"`
			} `json:"choices"`
			Usage *openAIUsageWire `json:"usage"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return ProviderTurnResponse{}, security.UpstreamFailedError("malformed openai-compat json response")
		}
		if isNonNullJSON(body.Error) {
			return ProviderTurnResponse{}, security.UpstreamFailedError("openai-compat json response reported error")
		}
		var res ProviderTurnResponse
		if len(body.Choices) > 0 {
			ch := body.Choices[0]
			res.StopReason = ch.FinishReason
			res.AssistantText = ch.Message.Content
			for i, tc := range ch.Message.ToolCalls {
				args, aerr := validateToolArgs([]byte(tc.Function.Arguments))
				if aerr != nil {
					return ProviderTurnResponse{}, aerr
				}
				id := firstNonEmpty(tc.ID, fmt.Sprintf("compat-call-%d", i+1))
				res.ToolCalls = append(res.ToolCalls, ToolCall{ID: id, Name: tc.Function.Name, Arguments: args})
			}
		}
		if body.Usage != nil {
			res.Usage = body.Usage.toUsage()
		}
		return res, nil
	}

	var (
		res     ProviderTurnResponse
		textBuf strings.Builder
		gate    = newStreamingDeltaGate(c, &textBuf, &res.Redacted, onDelta)
		tcByIdx = make(map[int]*toolAccum)
		tcOrder []int
	)
	err := readSSEDataLines(r, c.canary, func(data []byte) error {
		if bytes.Equal(bytes.TrimSpace(data), []byte("[DONE]")) {
			return nil
		}
		if _, fatal := c.checkChunkSecurity(data); fatal != nil {
			return fatal
		}
		var ev struct {
			Error   json.RawMessage `json:"error"`
			Choices []struct {
				FinishReason string `json:"finish_reason"`
				Delta        struct {
					Content   string               `json:"content"`
					ToolCalls []compatToolCallWire `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
			Usage *openAIUsageWire `json:"usage"`
		}
		if !decodeJSON(data, &ev) {
			return nil
		}
		if isNonNullJSON(ev.Error) {
			return security.UpstreamFailedError("openai-compat sse stream reported error")
		}
		for _, ch := range ev.Choices {
			if ch.FinishReason != "" {
				res.StopReason = ch.FinishReason
			}
			if ch.Delta.Content != "" {
				if err := gate.Push(ch.Delta.Content); err != nil {
					return err
				}
			}
			for _, tc := range ch.Delta.ToolCalls {
				acc, ok := tcByIdx[tc.Index]
				if !ok {
					acc = &toolAccum{}
					tcByIdx[tc.Index] = acc
					tcOrder = append(tcOrder, tc.Index)
				}
				if tc.ID != "" {
					acc.id = tc.ID
				}
				if tc.Function.Name != "" {
					acc.name = tc.Function.Name
				}
				if tc.Function.Arguments != "" {
					acc.args.WriteString(tc.Function.Arguments)
				}
			}
		}
		if ev.Usage != nil {
			res.Usage = ev.Usage.toUsage()
		}
		return nil
	})
	if err != nil {
		return ProviderTurnResponse{}, err
	}
	if err := gate.Flush(); err != nil {
		return ProviderTurnResponse{}, err
	}
	res.AssistantText = textBuf.String()
	sort.Ints(tcOrder)
	for _, idx := range tcOrder {
		acc := tcByIdx[idx]
		args, aerr := validateToolArgs([]byte(acc.args.String()))
		if aerr != nil {
			return ProviderTurnResponse{}, aerr
		}
		res.ToolCalls = append(res.ToolCalls, ToolCall{
			ID:        firstNonEmpty(acc.id, fmt.Sprintf("compat-call-%d", idx+1)),
			Name:      acc.name,
			Arguments: args,
		})
	}
	if res.StopReason == "" {
		res.StopReason = "stop"
	}
	return res, nil
}

type toolAccum struct {
	id   string
	name string
	args strings.Builder
}

// streamingDeltaGate buffers a rolling tail overlap window before releasing SSE text deltas
// to onDelta so secrets or honey-token canaries split across multiple chunks never leak.
type streamingDeltaGate struct {
	client       *ProviderClient
	buf          *strings.Builder
	redacted     *bool
	onDelta      func(string)
	pending      string
	canaryTail   string
	suppressLine bool
}

func newStreamingDeltaGate(client *ProviderClient, buf *strings.Builder, redacted *bool, onDelta func(string)) *streamingDeltaGate {
	return &streamingDeltaGate{client: client, buf: buf, redacted: redacted, onDelta: onDelta}
}

func (g *streamingDeltaGate) emit(chunk string) {
	if chunk == "" {
		return
	}
	g.buf.WriteString(chunk)
	if g.onDelta != nil {
		g.onDelta(chunk)
	}
}

func (g *streamingDeltaGate) Push(chunk string) error {
	if chunk == "" {
		return nil
	}
	// Always scan rolling raw overlap for honey-token canaries even while suppressing a secret line.
	combinedCanary := g.canaryTail + chunk
	if g.client.canary != nil {
		if err := g.client.canary.Scan([]byte(combinedCanary)); err != nil {
			g.pending = ""
			return err
		}
	}
	if len(combinedCanary) > streamDeltaHoldBytes {
		g.canaryTail = combinedCanary[len(combinedCanary)-streamDeltaHoldBytes:]
	} else {
		g.canaryTail = combinedCanary
	}

	if g.suppressLine {
		nl := strings.IndexByte(chunk, '\n')
		if nl < 0 {
			return nil
		}
		g.suppressLine = false
		chunk = chunk[nl:]
	}

	g.pending += chunk
	red, fatal := g.client.checkChunkSecurity([]byte(g.pending))
	if fatal != nil {
		g.pending = ""
		return fatal
	}
	if red {
		*g.redacted = true
		lines := strings.Split(g.pending, "\n")
		out := make([]string, 0, len(lines))
		anyRedacted := false
		lastRedacted := false
		for i, ln := range lines {
			isSec := (len(g.client.spec.APIKey) >= 8 && strings.Contains(ln, g.client.spec.APIKey)) ||
				(g.client.backstop != nil && g.client.backstop.HasSecret([]byte(ln)))
			if isSec {
				out = append(out, "[REDACTED: secret pattern detected]")
				anyRedacted = true
				if i == len(lines)-1 {
					lastRedacted = true
				}
			} else {
				out = append(out, ln)
			}
		}
		if !anyRedacted {
			g.emit("[REDACTED: secret pattern detected]")
			g.pending = ""
			g.suppressLine = true
			return nil
		}
		if lastRedacted {
			g.emit(strings.Join(out, "\n"))
			g.pending = ""
			g.suppressLine = true
			return nil
		}
		g.emit(strings.Join(out[:len(out)-1], "\n") + "\n")
		g.pending = out[len(out)-1]
		g.suppressLine = false
		return nil
	}

	if len(g.pending) > streamDeltaHoldBytes {
		cut := len(g.pending) - streamDeltaHoldBytes
		for cut > 0 && !utf8.RuneStart(g.pending[cut]) {
			cut--
		}
		if cut > 0 {
			g.emit(g.pending[:cut])
			g.pending = g.pending[cut:]
		}
	}
	return nil
}

func (g *streamingDeltaGate) Flush() error {
	if g.pending == "" {
		return nil
	}
	red, fatal := g.client.checkChunkSecurity([]byte(g.pending))
	if fatal != nil {
		g.pending = ""
		return fatal
	}
	if red {
		*g.redacted = true
		g.emit(redactLines(g.pending, g.client.backstop, g.client.spec.APIKey))
	} else {
		g.emit(g.pending)
	}
	g.pending = ""
	return nil
}

func validateToolArgs(raw []byte) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage("{}"), nil
	}
	if !json.Valid(trimmed) {
		return nil, security.UpstreamFailedError("provider emitted invalid tool arguments json")
	}
	return append(json.RawMessage(nil), trimmed...), nil
}

func isNonNullJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func readSSEDataLines(r io.Reader, canary *security.Canary, onData func([]byte) error) error {
	lr := &io.LimitedReader{R: r, N: maxProviderStreamBytes + 1}
	br := bufio.NewReaderSize(lr, maxSSELineBytes)
	var dataBuf bytes.Buffer
	flush := func() error {
		if dataBuf.Len() == 0 {
			return nil
		}
		payload := append([]byte(nil), bytes.TrimSpace(dataBuf.Bytes())...)
		dataBuf.Reset()
		if len(payload) == 0 {
			return nil
		}
		return onData(payload)
	}
	for {
		line, err := br.ReadSlice('\n')
		if lr.N <= 0 {
			if canary != nil {
				if cerr := canary.Scan(line); cerr != nil {
					return cerr
				}
			}
			return security.UpstreamFailedError("provider sse stream exceeded maximum size")
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			if canary != nil {
				if cerr := canary.Scan(line); cerr != nil {
					return cerr
				}
			}
			return security.UpstreamFailedError("provider sse line exceeded maximum size")
		}
		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) == 0 {
			if ferr := flush(); ferr != nil {
				return ferr
			}
		} else if bytes.HasPrefix(trimmed, []byte("data:")) {
			val := bytes.TrimSpace(trimmed[len("data:"):])
			if dataBuf.Len()+len(val)+1 > maxSSELineBytes {
				if canary != nil {
					if cerr := canary.Scan(val); cerr != nil {
						return cerr
					}
				}
				return security.UpstreamFailedError("provider sse event exceeded maximum size")
			}
			if dataBuf.Len() > 0 {
				dataBuf.WriteByte('\n')
			}
			dataBuf.Write(val)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return flush()
			}
			return security.UpstreamFailedError("provider sse stream interrupted")
		}
	}
}

func readBoundedBody(r io.Reader, canary *security.Canary) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxProviderResponseBytes+1))
	if err != nil {
		return nil, security.UpstreamFailedError("cannot read provider response body")
	}
	if len(raw) > maxProviderResponseBytes {
		return nil, security.UpstreamFailedError("provider response exceeded size limit")
	}
	if canary != nil {
		if cerr := canary.Scan(raw); cerr != nil {
			return nil, cerr
		}
	}
	return raw, nil
}

package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultAnthropicBaseURL   = "https://api.anthropic.com"
	defaultOpenAIBaseURL      = "https://api.openai.com"
	defaultGeminiBaseURL      = "https://generativelanguage.googleapis.com"
	defaultAnthropicAPIVer    = "2023-06-01"
	maxUsageParseBodyBytes    = 2 << 20
)

var validGeminiModelRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type baseProvider struct {
	name              string
	baseURL           *url.URL
	rules             []allowRule
	authHeader        string
	authValueTemplate string
	apiKey            string
	allowEmptyKey     bool
	signer            Signer
	defaultHeaders    map[string]string
	stripKeyQuery     bool
	usageParser       func([]byte) (Usage, error)
}

func (p *baseProvider) Name() string {
	return p.name
}

func (p *baseProvider) AllowedPath(method, reqPath string) bool {
	return matchAllowRules(p.rules, method, reqPath)
}

func (p *baseProvider) AuthHeader() string {
	return p.authHeader
}

func (p *baseProvider) SecretValues() []string {
	if p.apiKey == "" {
		return nil
	}
	return []string{p.apiKey}
}

func (p *baseProvider) Rewrite(ctx context.Context, req *http.Request) error {
	if req == nil || req.URL == nil {
		return security.InvalidInputError("cannot rewrite nil request")
	}

	joined := joinBasePath(p.baseURL.Path, req.URL.Path)
	req.URL.Scheme = p.baseURL.Scheme
	req.URL.Host = p.baseURL.Host
	req.URL.Path = joined
	req.URL.RawPath = ""
	req.Host = p.baseURL.Host

	if p.stripKeyQuery && req.URL.RawQuery != "" {
		q := req.URL.Query()
		q.Del("key")
		req.URL.RawQuery = q.Encode()
	}

	for k, v := range p.defaultHeaders {
		if req.Header.Get(k) == "" {
			req.Header.Set(k, v)
		}
	}

	if p.signer != nil {
		digest, err := computeAndRewindBodySHA256(ctx, req)
		if err != nil {
			return err
		}
		signed, err := p.signer.Sign(ctx, req, digest)
		if err != nil {
			return err
		}
		for k, vals := range signed {
			for _, v := range vals {
				req.Header.Set(k, v)
			}
		}
		return nil
	}

	if p.apiKey == "" {
		if p.allowEmptyKey {
			return nil
		}
		return security.AuthDeniedError("host provider credential is not configured")
	}

	authValue := formatAuthHeaderValue(p.authHeader, p.authValueTemplate, p.apiKey)
	req.Header.Set(p.authHeader, authValue)
	return nil
}

func (p *baseProvider) ParseUsage(body []byte) (Usage, error) {
	if p.usageParser == nil {
		return Usage{}, nil
	}
	return p.usageParser(body)
}

func joinBasePath(basePath, reqPath string) string {
	cleanedReq := path.Clean("/" + strings.TrimPrefix(reqPath, "/"))
	trimmedBase := strings.TrimRight(basePath, "/")
	if trimmedBase == "" || trimmedBase == "/" {
		return cleanedReq
	}
	return trimmedBase + cleanedReq
}

func formatAuthHeaderValue(headerName, tmpl, key string) string {
	if tmpl != "" {
		out := strings.ReplaceAll(tmpl, "{{.APIKey}}", key)
		return strings.ReplaceAll(out, "{{key}}", key)
	}
	if strings.EqualFold(headerName, "Authorization") {
		return "Bearer " + key
	}
	return key
}

func validateBaseURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, security.InvalidInputError("provider base_url must include scheme and host")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, security.InvalidInputError("provider base_url scheme must be http or https")
	}
	if parsed.User != nil {
		return nil, security.InvalidInputError("provider base_url must not contain userinfo")
	}
	return parsed, nil
}

// BuiltinConfig configures one of the four built-in inference providers.
type BuiltinConfig struct {
	BaseURL       string
	APIKey        string
	AllowEmptyKey bool
	Signer        Signer
}

// NewAnthropicProvider builds the built-in Anthropic provider adapter.
func NewAnthropicProvider(cfg BuiltinConfig) (Provider, error) {
	baseRaw := cfg.BaseURL
	if strings.TrimSpace(baseRaw) == "" {
		baseRaw = defaultAnthropicBaseURL
	}
	base, err := validateBaseURL(baseRaw)
	if err != nil {
		return nil, err
	}
	return &baseProvider{
		name:    "anthropic",
		baseURL: base,
		rules: []allowRule{
			{method: http.MethodPost, exact: "/v1/messages"},
			{method: http.MethodPost, exact: "/v1/messages/count_tokens"},
			{method: http.MethodGet, exact: "/v1/models"},
		},
		authHeader:    "x-api-key",
		apiKey:        cfg.APIKey,
		allowEmptyKey: cfg.AllowEmptyKey,
		signer:        cfg.Signer,
		defaultHeaders: map[string]string{
			"anthropic-version": defaultAnthropicAPIVer,
		},
		usageParser: parseAnthropicUsage,
	}, nil
}

// NewOpenAIProvider builds the built-in OpenAI provider adapter.
func NewOpenAIProvider(cfg BuiltinConfig) (Provider, error) {
	baseRaw := cfg.BaseURL
	if strings.TrimSpace(baseRaw) == "" {
		baseRaw = defaultOpenAIBaseURL
	}
	base, err := validateBaseURL(baseRaw)
	if err != nil {
		return nil, err
	}
	return &baseProvider{
		name:    "openai",
		baseURL: base,
		rules: []allowRule{
			{method: http.MethodPost, exact: "/v1/chat/completions"},
			{method: http.MethodPost, exact: "/v1/responses"},
			{method: http.MethodPost, exact: "/v1/embeddings"},
			{method: http.MethodGet, exact: "/v1/models"},
		},
		authHeader:    "Authorization",
		apiKey:        cfg.APIKey,
		allowEmptyKey: cfg.AllowEmptyKey,
		signer:        cfg.Signer,
		usageParser:   parseOpenAIUsage,
	}, nil
}

// NewOpenAICompatProvider builds the built-in OpenAI-compatible gateway provider
// for vLLM, Ollama, LiteLLM, or internal corporate gateways.
func NewOpenAICompatProvider(cfg BuiltinConfig) (Provider, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return nil, security.InvalidInputError("openai-compat provider requires base_url")
	}
	base, err := validateBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	return &baseProvider{
		name:    "openai-compat",
		baseURL: base,
		rules: []allowRule{
			{method: http.MethodPost, exact: "/v1/chat/completions"},
			{method: http.MethodPost, exact: "/v1/completions"},
			{method: http.MethodPost, exact: "/v1/responses"},
			{method: http.MethodPost, exact: "/v1/embeddings"},
			{method: http.MethodGet, exact: "/v1/models"},
		},
		authHeader:    "Authorization",
		apiKey:        cfg.APIKey,
		allowEmptyKey: cfg.AllowEmptyKey,
		signer:        cfg.Signer,
		usageParser:   parseOpenAIUsage,
	}, nil
}

type geminiProvider struct {
	*baseProvider
}

// NewGeminiProvider builds the built-in Gemini API provider adapter.
func NewGeminiProvider(cfg BuiltinConfig) (Provider, error) {
	baseRaw := cfg.BaseURL
	if strings.TrimSpace(baseRaw) == "" {
		baseRaw = defaultGeminiBaseURL
	}
	base, err := validateBaseURL(baseRaw)
	if err != nil {
		return nil, err
	}
	return &geminiProvider{
		baseProvider: &baseProvider{
			name:          "gemini",
			baseURL:       base,
			authHeader:    "x-goog-api-key",
			apiKey:        cfg.APIKey,
			allowEmptyKey: cfg.AllowEmptyKey,
			signer:        cfg.Signer,
			stripKeyQuery: true,
			usageParser:   parseGeminiUsage,
		},
	}, nil
}

func (g *geminiProvider) AllowedPath(method, reqPath string) bool {
	if method == http.MethodGet && reqPath == "/v1beta/models" {
		return true
	}
	const prefix = "/v1beta/models/"
	if !strings.HasPrefix(reqPath, prefix) {
		return false
	}
	rest := strings.TrimPrefix(reqPath, prefix)
	if strings.Contains(rest, "/") || rest == "" {
		return false
	}
	if method == http.MethodGet {
		return validGeminiModelRe.MatchString(rest)
	}
	if method != http.MethodPost {
		return false
	}
	model, action, ok := strings.Cut(rest, ":")
	if !ok || !validGeminiModelRe.MatchString(model) {
		return false
	}
	switch action {
	case "generateContent", "streamGenerateContent", "countTokens":
		return true
	default:
		return false
	}
}

func parseAnthropicUsage(body []byte) (Usage, error) {
	if len(body) == 0 || len(body) > maxUsageParseBodyBytes {
		return Usage{}, nil
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Usage{}, nil
	}
	type anthropicUsageFields struct {
		InputTokens              int64 `json:"input_tokens"`
		OutputTokens             int64 `json:"output_tokens"`
		CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
		CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
	}
	var payload struct {
		Usage   *anthropicUsageFields `json:"usage"`
		Message *struct {
			Usage *anthropicUsageFields `json:"usage"`
		} `json:"message"`
	}
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return Usage{}, err
	}
	u := payload.Usage
	if u == nil && payload.Message != nil {
		u = payload.Message.Usage
	}
	if u == nil {
		return Usage{}, nil
	}
	return Usage{
		InputTokens:  u.InputTokens + u.CacheCreationInputTokens + u.CacheReadInputTokens,
		OutputTokens: u.OutputTokens,
	}, nil
}

func parseOpenAIUsage(body []byte) (Usage, error) {
	if len(body) == 0 || len(body) > maxUsageParseBodyBytes {
		return Usage{}, nil
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Usage{}, nil
	}
	var payload struct {
		Usage *struct {
			PromptTokens     int64 `json:"prompt_tokens"`
			CompletionTokens int64 `json:"completion_tokens"`
			InputTokens      int64 `json:"input_tokens"`
			OutputTokens     int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return Usage{}, err
	}
	if payload.Usage == nil {
		return Usage{}, nil
	}
	inTok := payload.Usage.PromptTokens
	if payload.Usage.InputTokens > 0 {
		inTok = payload.Usage.InputTokens
	}
	outTok := payload.Usage.CompletionTokens
	if payload.Usage.OutputTokens > 0 {
		outTok = payload.Usage.OutputTokens
	}
	return Usage{
		InputTokens:  inTok,
		OutputTokens: outTok,
	}, nil
}

func parseGeminiUsage(body []byte) (Usage, error) {
	if len(body) == 0 || len(body) > maxUsageParseBodyBytes {
		return Usage{}, nil
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return Usage{}, nil
	}
	type geminiEntry struct {
		UsageMetadata *struct {
			PromptTokenCount     int64 `json:"promptTokenCount"`
			CandidatesTokenCount int64 `json:"candidatesTokenCount"`
		} `json:"usageMetadata"`
	}
	switch trimmed[0] {
	case '{':
		var payload geminiEntry
		if err := json.Unmarshal(trimmed, &payload); err != nil {
			return Usage{}, err
		}
		if payload.UsageMetadata == nil {
			return Usage{}, nil
		}
		return Usage{
			InputTokens:  payload.UsageMetadata.PromptTokenCount,
			OutputTokens: payload.UsageMetadata.CandidatesTokenCount,
		}, nil
	case '[':
		var entries []geminiEntry
		if err := json.Unmarshal(trimmed, &entries); err != nil {
			return Usage{}, err
		}
		var maxIn, maxOut int64
		for _, item := range entries {
			if item.UsageMetadata == nil {
				continue
			}
			if item.UsageMetadata.PromptTokenCount > maxIn {
				maxIn = item.UsageMetadata.PromptTokenCount
			}
			if item.UsageMetadata.CandidatesTokenCount > maxOut {
				maxOut = item.UsageMetadata.CandidatesTokenCount
			}
		}
		return Usage{
			InputTokens:  maxIn,
			OutputTokens: maxOut,
		}, nil
	default:
		return Usage{}, nil
	}
}

package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func closeBodyQuietly(rc io.ReadCloser) {
	if rc != nil {
		_ = rc.Close()
	}
}

func resolveAuthConfig(header, fallbackHeader, tmpl string) (string, string, error) {
	h := strings.TrimSpace(header)
	if h == "" {
		h = fallbackHeader
	}
	if !isValidHeaderName(h) || hasForbiddenHeader(h) {
		return "", "", security.InvalidInputError("invalid provider auth_header")
	}
	if hasControlOrCRLF(tmpl) {
		return "", "", security.InvalidInputError("invalid provider auth_value_template")
	}
	return h, tmpl, nil
}

func resolveProviderName(name, fallback string) (string, error) {
	resolved := strings.TrimSpace(name)
	if resolved == "" {
		resolved = fallback
	}
	if !validProviderNameRe.MatchString(resolved) {
		return "", security.InvalidInputError("invalid provider name")
	}
	return resolved, nil
}

const (
	defaultAnthropicBaseURL = "https://api.anthropic.com"
	defaultOpenAIBaseURL    = "https://api.openai.com"
	defaultGeminiBaseURL    = "https://generativelanguage.googleapis.com"
	defaultAnthropicAPIVer  = "2023-06-01"
	maxUsageParseBodyBytes  = 2 << 20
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
			closeBodyQuietly(req.Body)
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
	Name              string
	BaseURL           string
	AllowedPaths      []string
	AuthHeader        string
	AuthValueTemplate string
	APIKey            string
	AllowEmptyKey     bool
	Signer            Signer
}

func resolveRulesOrDefault(paths, defaults []string) ([]allowRule, error) {
	if len(paths) > 0 {
		return parseAllowRules(paths)
	}
	return parseAllowRules(defaults)
}

// NewAnthropicProvider builds the built-in Anthropic provider adapter.
func NewAnthropicProvider(cfg BuiltinConfig) (Provider, error) {
	name, err := resolveProviderName(cfg.Name, "anthropic")
	if err != nil {
		return nil, err
	}
	baseRaw := cfg.BaseURL
	if strings.TrimSpace(baseRaw) == "" {
		baseRaw = defaultAnthropicBaseURL
	}
	base, err := validateBaseURL(baseRaw)
	if err != nil {
		return nil, err
	}
	rules, err := resolveRulesOrDefault(cfg.AllowedPaths, []string{
		"POST /v1/messages",
		"POST /v1/messages/count_tokens",
		"GET /v1/models",
	})
	if err != nil {
		return nil, err
	}
	authHeader, authTmpl, err := resolveAuthConfig(cfg.AuthHeader, "x-api-key", cfg.AuthValueTemplate)
	if err != nil {
		return nil, err
	}
	return &baseProvider{
		name:              name,
		baseURL:           base,
		rules:             rules,
		authHeader:        authHeader,
		authValueTemplate: authTmpl,
		apiKey:            cfg.APIKey,
		allowEmptyKey:     cfg.AllowEmptyKey,
		signer:            cfg.Signer,
		defaultHeaders: map[string]string{
			"anthropic-version": defaultAnthropicAPIVer,
		},
		usageParser: parseAnthropicUsage,
	}, nil
}

// NewOpenAIProvider builds the built-in OpenAI provider adapter.
func NewOpenAIProvider(cfg BuiltinConfig) (Provider, error) {
	name, err := resolveProviderName(cfg.Name, "openai")
	if err != nil {
		return nil, err
	}
	baseRaw := cfg.BaseURL
	if strings.TrimSpace(baseRaw) == "" {
		baseRaw = defaultOpenAIBaseURL
	}
	base, err := validateBaseURL(baseRaw)
	if err != nil {
		return nil, err
	}
	rules, err := resolveRulesOrDefault(cfg.AllowedPaths, []string{
		"POST /v1/chat/completions",
		"POST /v1/responses",
		"POST /v1/embeddings",
		"GET /v1/models",
	})
	if err != nil {
		return nil, err
	}
	authHeader, authTmpl, err := resolveAuthConfig(cfg.AuthHeader, "Authorization", cfg.AuthValueTemplate)
	if err != nil {
		return nil, err
	}
	return &baseProvider{
		name:              name,
		baseURL:           base,
		rules:             rules,
		authHeader:        authHeader,
		authValueTemplate: authTmpl,
		apiKey:            cfg.APIKey,
		allowEmptyKey:     cfg.AllowEmptyKey,
		signer:            cfg.Signer,
		usageParser:       parseOpenAIUsage,
	}, nil
}

// NewOpenAICompatProvider builds the built-in OpenAI-compatible gateway provider
// for vLLM, Ollama, LiteLLM, or internal corporate gateways.
func NewOpenAICompatProvider(cfg BuiltinConfig) (Provider, error) {
	name, err := resolveProviderName(cfg.Name, "openai-compat")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return nil, security.InvalidInputError("openai-compat provider requires base_url")
	}
	base, err := validateBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	rules, err := resolveRulesOrDefault(cfg.AllowedPaths, []string{
		"POST /v1/chat/completions",
		"POST /v1/completions",
		"POST /v1/responses",
		"POST /v1/embeddings",
		"GET /v1/models",
	})
	if err != nil {
		return nil, err
	}
	authHeader, authTmpl, err := resolveAuthConfig(cfg.AuthHeader, "Authorization", cfg.AuthValueTemplate)
	if err != nil {
		return nil, err
	}
	return &baseProvider{
		name:              name,
		baseURL:           base,
		rules:             rules,
		authHeader:        authHeader,
		authValueTemplate: authTmpl,
		apiKey:            cfg.APIKey,
		allowEmptyKey:     cfg.AllowEmptyKey,
		signer:            cfg.Signer,
		usageParser:       parseOpenAIUsage,
	}, nil
}

type geminiProvider struct {
	*baseProvider
}

// NewGeminiProvider builds the built-in Gemini API provider adapter.
func NewGeminiProvider(cfg BuiltinConfig) (Provider, error) {
	name, err := resolveProviderName(cfg.Name, "gemini")
	if err != nil {
		return nil, err
	}
	baseRaw := cfg.BaseURL
	if strings.TrimSpace(baseRaw) == "" {
		baseRaw = defaultGeminiBaseURL
	}
	base, err := validateBaseURL(baseRaw)
	if err != nil {
		return nil, err
	}
	authHeader, authTmpl, err := resolveAuthConfig(cfg.AuthHeader, "x-goog-api-key", cfg.AuthValueTemplate)
	if err != nil {
		return nil, err
	}
	bp := &baseProvider{
		name:              name,
		baseURL:           base,
		authHeader:        authHeader,
		authValueTemplate: authTmpl,
		apiKey:            cfg.APIKey,
		allowEmptyKey:     cfg.AllowEmptyKey,
		signer:            cfg.Signer,
		stripKeyQuery:     true,
		usageParser:       parseGeminiUsage,
	}
	if len(cfg.AllowedPaths) > 0 {
		rules, err := parseAllowRules(cfg.AllowedPaths)
		if err != nil {
			return nil, err
		}
		bp.rules = rules
		return bp, nil
	}
	return &geminiProvider{baseProvider: bp}, nil
}

func (g *geminiProvider) AllowedPath(method, reqPath string) bool {
	if hasUnsafePathSyntax(reqPath) {
		return false
	}
	if method == http.MethodGet && reqPath == "/v1beta/models" {
		return true
	}
	const prefix = "/v1beta/models/"
	if !strings.HasPrefix(reqPath, prefix) {
		return false
	}
	rest := strings.TrimPrefix(reqPath, prefix)
	if rest == "" || rest == "." || rest == ".." || strings.Contains(rest, "/") || strings.Contains(rest, "..") {
		return false
	}
	if method == http.MethodGet {
		return validGeminiModelRe.MatchString(rest)
	}
	if method != http.MethodPost {
		return false
	}
	model, action, ok := strings.Cut(rest, ":")
	if !ok || model == "." || !validGeminiModelRe.MatchString(model) {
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
		Model   string                `json:"model"`
		Usage   *anthropicUsageFields `json:"usage"`
		Message *struct {
			Model string                `json:"model"`
			Usage *anthropicUsageFields `json:"usage"`
		} `json:"message"`
	}
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return Usage{}, err
	}
	model := strings.TrimSpace(payload.Model)
	if model == "" && payload.Message != nil {
		model = strings.TrimSpace(payload.Message.Model)
	}
	u := payload.Usage
	if u == nil && payload.Message != nil {
		u = payload.Message.Usage
	}
	if u == nil {
		return Usage{Model: model}, nil
	}
	baseIn := max(u.InputTokens, 0)
	cacheWrite := max(u.CacheCreationInputTokens, 0)
	cacheRead := max(u.CacheReadInputTokens, 0)
	inTok := addNonNegInt64(addNonNegInt64(baseIn, cacheWrite), cacheRead)
	cachedTok := min(cacheRead, inTok)
	writeTok := min(cacheWrite, inTok-cachedTok)
	return Usage{
		InputTokens:           inTok,
		CachedInputTokens:     cachedTok,
		CacheWriteInputTokens: writeTok,
		OutputTokens:          max(u.OutputTokens, 0),
		Model:                 model,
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
	type openAITokenDetails struct {
		CachedTokens int64 `json:"cached_tokens"`
	}
	type openAIUsageFields struct {
		PromptTokens        int64               `json:"prompt_tokens"`
		CompletionTokens    int64               `json:"completion_tokens"`
		InputTokens         int64               `json:"input_tokens"`
		OutputTokens        int64               `json:"output_tokens"`
		PromptTokensDetails *openAITokenDetails `json:"prompt_tokens_details"`
		InputTokensDetails  *openAITokenDetails `json:"input_tokens_details"`
	}
	var payload struct {
		Model    string             `json:"model"`
		Usage    *openAIUsageFields `json:"usage"`
		Response *struct {
			Model string             `json:"model"`
			Usage *openAIUsageFields `json:"usage"`
		} `json:"response"`
	}
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return Usage{}, err
	}
	model := strings.TrimSpace(payload.Model)
	if model == "" && payload.Response != nil {
		model = strings.TrimSpace(payload.Response.Model)
	}
	u := payload.Usage
	if u == nil && payload.Response != nil {
		u = payload.Response.Usage
	}
	if u == nil {
		return Usage{Model: model}, nil
	}
	inTok := u.PromptTokens
	if u.InputTokens > 0 {
		inTok = u.InputTokens
	}
	outTok := u.CompletionTokens
	if u.OutputTokens > 0 {
		outTok = u.OutputTokens
	}
	var cachedTok int64
	if u.InputTokensDetails != nil && u.InputTokensDetails.CachedTokens > 0 {
		cachedTok = u.InputTokensDetails.CachedTokens
	} else if u.PromptTokensDetails != nil && u.PromptTokensDetails.CachedTokens > 0 {
		cachedTok = u.PromptTokensDetails.CachedTokens
	}
	inTok = max(inTok, 0)
	outTok = max(outTok, 0)
	cachedTok = min(max(cachedTok, 0), inTok)
	return Usage{
		InputTokens:       inTok,
		CachedInputTokens: cachedTok,
		OutputTokens:      outTok,
		Model:             model,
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
		ModelVersion  string `json:"modelVersion"`
		UsageMetadata *struct {
			PromptTokenCount        int64 `json:"promptTokenCount"`
			CachedContentTokenCount int64 `json:"cachedContentTokenCount"`
			CandidatesTokenCount    int64 `json:"candidatesTokenCount"`
			ThoughtsTokenCount      int64 `json:"thoughtsTokenCount"`
		} `json:"usageMetadata"`
	}
	switch trimmed[0] {
	case '{':
		var payload geminiEntry
		if err := json.Unmarshal(trimmed, &payload); err != nil {
			return Usage{}, err
		}
		model := strings.TrimSpace(payload.ModelVersion)
		if payload.UsageMetadata == nil {
			return Usage{Model: model}, nil
		}
		inTok := max(payload.UsageMetadata.PromptTokenCount, 0)
		cachedTok := min(max(payload.UsageMetadata.CachedContentTokenCount, 0), inTok)
		outTok := addNonNegInt64(max(payload.UsageMetadata.CandidatesTokenCount, 0), max(payload.UsageMetadata.ThoughtsTokenCount, 0))
		return Usage{
			InputTokens:       inTok,
			CachedInputTokens: cachedTok,
			OutputTokens:      outTok,
			Model:             model,
		}, nil
	case '[':
		var entries []geminiEntry
		if err := json.Unmarshal(trimmed, &entries); err != nil {
			return Usage{}, err
		}
		var maxIn, maxCached, maxCand, maxThoughts int64
		var model string
		for _, item := range entries {
			if m := strings.TrimSpace(item.ModelVersion); m != "" {
				model = m
			}
			if item.UsageMetadata == nil {
				continue
			}
			if item.UsageMetadata.PromptTokenCount > maxIn {
				maxIn = item.UsageMetadata.PromptTokenCount
			}
			if item.UsageMetadata.CachedContentTokenCount > maxCached {
				maxCached = item.UsageMetadata.CachedContentTokenCount
			}
			if item.UsageMetadata.CandidatesTokenCount > maxCand {
				maxCand = item.UsageMetadata.CandidatesTokenCount
			}
			if item.UsageMetadata.ThoughtsTokenCount > maxThoughts {
				maxThoughts = item.UsageMetadata.ThoughtsTokenCount
			}
		}
		maxIn = max(maxIn, 0)
		maxCached = min(max(maxCached, 0), maxIn)
		outTok := addNonNegInt64(max(maxCand, 0), max(maxThoughts, 0))
		return Usage{
			InputTokens:       maxIn,
			CachedInputTokens: maxCached,
			OutputTokens:      outTok,
			Model:             model,
		}, nil
	default:
		return Usage{}, nil
	}
}

func addNonNegInt64(a, b int64) int64 {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func geminiModelFromPath(upstreamPath string) string {
	const prefix = "/v1beta/models/"
	if !strings.HasPrefix(upstreamPath, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(upstreamPath, prefix)
	model, _, ok := strings.Cut(rest, ":")
	if !ok || model == "." || !validGeminiModelRe.MatchString(model) {
		return ""
	}
	return model
}

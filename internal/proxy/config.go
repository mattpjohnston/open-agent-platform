package proxy

import (
	"bytes"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// Config represents host proxy configuration loaded from oap.yaml.
type Config struct {
	Providers map[string]ProviderConfig `yaml:"providers"`
}

// ProviderConfig describes a built-in override or declarative custom provider in oap.yaml.
type ProviderConfig struct {
	Kind              string        `yaml:"kind,omitempty"`
	BaseURL           string        `yaml:"base_url,omitempty"`
	AllowedPaths      []string      `yaml:"allowed_paths,omitempty"`
	AuthHeader        string        `yaml:"auth_header,omitempty"`
	AuthValueTemplate string        `yaml:"auth_value_template,omitempty"`
	APIKeyEnv         string        `yaml:"api_key_env,omitempty"`
	AllowEmptyKey     bool          `yaml:"allow_empty_key,omitempty"`
	Signer            *SignerConfig `yaml:"signer,omitempty"`
}

// SignerConfig describes an out-of-process oap.plugin.v1 auth-signer binary.
type SignerConfig struct {
	Command []string      `yaml:"command"`
	Timeout time.Duration `yaml:"timeout,omitempty"`
}

type allowRule struct {
	method   string
	exact    string
	wildcard string // prefix ending before '*' single-segment wildcard
}

func parseAllowRules(patterns []string) ([]allowRule, error) {
	if len(patterns) == 0 {
		return nil, security.InvalidInputError("allowed_paths must not be empty")
	}
	rules := make([]allowRule, 0, len(patterns))
	for _, raw := range patterns {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return nil, security.InvalidInputError("allowed_paths contains empty rule")
		}
		method := ""
		pattern := entry
		if m, p, hasSpace := strings.Cut(entry, " "); hasSpace {
			method = strings.ToUpper(strings.TrimSpace(m))
			pattern = strings.TrimSpace(p)
			if !isValidHTTPMethod(method) {
				return nil, security.InvalidInputError("allowed_paths contains unsupported method")
			}
		}
		if !strings.HasPrefix(pattern, "/") || strings.Contains(pattern, "..") || strings.ContainsAny(pattern, "?#\r\n\\") {
			return nil, security.InvalidInputError("allowed_paths entry must be a clean path starting with /")
		}
		if strings.HasSuffix(pattern, "/*") {
			prefix := strings.TrimSuffix(pattern, "*")
			rules = append(rules, allowRule{method: method, wildcard: prefix})
			continue
		}
		if strings.Contains(pattern, "*") {
			return nil, security.InvalidInputError("wildcard * is only supported as a trailing segment")
		}
		cleaned := path.Clean(pattern)
		rules = append(rules, allowRule{method: method, exact: cleaned})
	}
	return rules, nil
}

func matchAllowRules(rules []allowRule, method, reqPath string) bool {
	for _, rule := range rules {
		if rule.method != "" && rule.method != method {
			continue
		}
		if rule.exact != "" && reqPath == rule.exact {
			return true
		}
		if rule.wildcard != "" && strings.HasPrefix(reqPath, rule.wildcard) {
			rem := strings.TrimPrefix(reqPath, rule.wildcard)
			if rem != "" && !strings.Contains(rem, "/") {
				return true
			}
		}
	}
	return false
}

func isValidHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead:
		return true
	default:
		return false
	}
}

// CustomProviderConfig configures a declarative custom provider.
type CustomProviderConfig struct {
	Name              string
	BaseURL           string
	AllowedPaths      []string
	AuthHeader        string
	AuthValueTemplate string
	APIKey            string
	AllowEmptyKey     bool
	Signer            Signer
}

// NewCustomProvider validates and constructs a declarative YAML/custom provider.
func NewCustomProvider(cfg CustomProviderConfig) (Provider, error) {
	if !validProviderNameRe.MatchString(cfg.Name) {
		return nil, security.InvalidInputError("invalid custom provider name")
	}
	base, err := validateBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	rules, err := parseAllowRules(cfg.AllowedPaths)
	if err != nil {
		return nil, err
	}
	authHeader := strings.TrimSpace(cfg.AuthHeader)
	if authHeader == "" {
		authHeader = "Authorization"
	}
	if !isValidHeaderName(authHeader) || hasForbiddenHeader(authHeader) {
		return nil, security.InvalidInputError("invalid custom provider auth_header")
	}
	if hasControlOrCRLF(cfg.AuthValueTemplate) {
		return nil, security.InvalidInputError("invalid custom provider auth_value_template")
	}
	return &baseProvider{
		name:              cfg.Name,
		baseURL:           base,
		rules:             rules,
		authHeader:        authHeader,
		authValueTemplate: cfg.AuthValueTemplate,
		apiKey:            cfg.APIKey,
		allowEmptyKey:     cfg.AllowEmptyKey,
		signer:            cfg.Signer,
		usageParser:       parseOpenAIUsage,
	}, nil
}

// LoadConfig reads and strictly validates an oap.yaml configuration file.
func LoadConfig(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, security.InvalidInputError("config path must not be empty")
	}
	raw, err := os.ReadFile(path) //nolint:gosec // user-configured host config file path (2026-12-08)
	if err != nil {
		return nil, security.InvalidInputError("cannot read proxy config file")
	}
	return ParseConfig(raw)
}

// ParseConfig parses YAML configuration bytes with strict field checking.
func ParseConfig(raw []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, security.InvalidInputError("invalid proxy yaml config")
	}
	if len(cfg.Providers) == 0 {
		return nil, security.InvalidInputError("proxy config defines no providers")
	}
	return &cfg, nil
}

// BuildRegistry builds a validated provider registry from cfg using host os.Getenv.
func BuildRegistry(cfg *Config) (*Registry, error) {
	return BuildRegistryWithLookup(cfg, os.Getenv)
}

// BuildRegistryWithLookup builds a validated provider registry using lookupEnv to resolve host secrets.
func BuildRegistryWithLookup(cfg *Config, lookupEnv func(string) string) (*Registry, error) {
	if cfg == nil {
		return nil, security.InvalidInputError("config must not be nil")
	}
	if lookupEnv == nil {
		lookupEnv = func(string) string { return "" }
	}
	reg := NewRegistry()
	for name, pc := range cfg.Providers {
		p, err := buildConfiguredProvider(name, pc, lookupEnv)
		if err != nil {
			return nil, err
		}
		if err := reg.Register(p); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

func buildConfiguredProvider(name string, pc ProviderConfig, lookupEnv func(string) string) (Provider, error) {
	var signer Signer
	if pc.Signer != nil {
		if len(pc.Signer.Command) == 0 || strings.TrimSpace(pc.Signer.Command[0]) == "" {
			return nil, security.InvalidInputError("signer command must not be empty")
		}
		signer = &CommandSigner{
			Command:      append([]string(nil), pc.Signer.Command...),
			Timeout:      pc.Signer.Timeout,
			ProviderName: name,
		}
	}

	var apiKey string
	if strings.TrimSpace(pc.APIKeyEnv) != "" {
		apiKey = lookupEnv(strings.TrimSpace(pc.APIKeyEnv))
		if apiKey == "" && signer == nil && !pc.AllowEmptyKey {
			return nil, security.InvalidInputError("configured api_key_env is unset on host")
		}
	} else if signer == nil && !pc.AllowEmptyKey {
		return nil, security.InvalidInputError("provider requires api_key_env, signer, or allow_empty_key")
	}

	kind := strings.TrimSpace(pc.Kind)
	if kind == "" {
		switch name {
		case "anthropic", "openai", "gemini", "openai-compat":
			kind = name
		default:
			kind = "custom"
		}
	}

	bcfg := BuiltinConfig{
		BaseURL:       pc.BaseURL,
		APIKey:        apiKey,
		AllowEmptyKey: pc.AllowEmptyKey,
		Signer:        signer,
	}

	switch kind {
	case "anthropic":
		if name == "anthropic" && len(pc.AllowedPaths) == 0 {
			return NewAnthropicProvider(bcfg)
		}
		return buildBuiltinOrNamedCustom(name, defaultAnthropicBaseURL, "x-api-key", []string{"POST /v1/messages", "POST /v1/messages/count_tokens", "GET /v1/models"}, pc, apiKey, signer)
	case "openai":
		if name == "openai" && len(pc.AllowedPaths) == 0 {
			return NewOpenAIProvider(bcfg)
		}
		return buildBuiltinOrNamedCustom(name, defaultOpenAIBaseURL, "Authorization", []string{"POST /v1/chat/completions", "POST /v1/responses", "POST /v1/embeddings", "GET /v1/models"}, pc, apiKey, signer)
	case "gemini":
		if name == "gemini" && len(pc.AllowedPaths) == 0 {
			return NewGeminiProvider(bcfg)
		}
		baseURL := strings.TrimSpace(pc.BaseURL)
		if baseURL == "" {
			baseURL = defaultGeminiBaseURL
		}
		base, err := validateBaseURL(baseURL)
		if err != nil {
			return nil, err
		}
		authHeader := strings.TrimSpace(pc.AuthHeader)
		if authHeader == "" {
			authHeader = "x-goog-api-key"
		}
		if !isValidHeaderName(authHeader) || hasForbiddenHeader(authHeader) {
			return nil, security.InvalidInputError("invalid gemini provider auth_header")
		}
		if hasControlOrCRLF(pc.AuthValueTemplate) {
			return nil, security.InvalidInputError("invalid gemini provider auth_value_template")
		}
		if len(pc.AllowedPaths) == 0 {
			return &geminiProvider{
				baseProvider: &baseProvider{
					name:              name,
					baseURL:           base,
					authHeader:        authHeader,
					authValueTemplate: pc.AuthValueTemplate,
					apiKey:            apiKey,
					allowEmptyKey:     pc.AllowEmptyKey,
					signer:            signer,
					stripKeyQuery:     true,
					usageParser:       parseGeminiUsage,
				},
			}, nil
		}
		rules, err := parseAllowRules(pc.AllowedPaths)
		if err != nil {
			return nil, err
		}
		return &baseProvider{
			name:              name,
			baseURL:           base,
			rules:             rules,
			authHeader:        authHeader,
			authValueTemplate: pc.AuthValueTemplate,
			apiKey:            apiKey,
			allowEmptyKey:     pc.AllowEmptyKey,
			signer:            signer,
			stripKeyQuery:     true,
			usageParser:       parseGeminiUsage,
		}, nil
	case "openai-compat":
		if name == "openai-compat" && len(pc.AllowedPaths) == 0 {
			return NewOpenAICompatProvider(bcfg)
		}
		return buildBuiltinOrNamedCustom(name, pc.BaseURL, "Authorization", []string{"POST /v1/chat/completions", "POST /v1/completions", "POST /v1/responses", "POST /v1/embeddings", "GET /v1/models"}, pc, apiKey, signer)
	case "custom":
		return NewCustomProvider(CustomProviderConfig{
			Name:              name,
			BaseURL:           pc.BaseURL,
			AllowedPaths:      pc.AllowedPaths,
			AuthHeader:        pc.AuthHeader,
			AuthValueTemplate: pc.AuthValueTemplate,
			APIKey:            apiKey,
			AllowEmptyKey:     pc.AllowEmptyKey,
			Signer:            signer,
		})
	default:
		return nil, security.InvalidInputError("unsupported provider kind")
	}
}

func buildBuiltinOrNamedCustom(name, fallbackBaseURL, fallbackHeader string, fallbackPaths []string, pc ProviderConfig, apiKey string, signer Signer) (Provider, error) {
	baseURL := strings.TrimSpace(pc.BaseURL)
	if baseURL == "" {
		baseURL = fallbackBaseURL
	}
	authHeader := strings.TrimSpace(pc.AuthHeader)
	if authHeader == "" {
		authHeader = fallbackHeader
	}
	paths := pc.AllowedPaths
	if len(paths) == 0 {
		paths = fallbackPaths
	}
	return NewCustomProvider(CustomProviderConfig{
		Name:              name,
		BaseURL:           baseURL,
		AllowedPaths:      paths,
		AuthHeader:        authHeader,
		AuthValueTemplate: pc.AuthValueTemplate,
		APIKey:            apiKey,
		AllowEmptyKey:     pc.AllowEmptyKey,
		Signer:            signer,
	})
}

// BuildDefaultRegistry builds built-in providers from standard host environment variables.
func BuildDefaultRegistry(lookupEnv func(string) string) (*Registry, error) {
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	reg := NewRegistry()
	if key := lookupEnv("ANTHROPIC_API_KEY"); key != "" {
		p, err := NewAnthropicProvider(BuiltinConfig{APIKey: key})
		if err != nil {
			return nil, err
		}
		if err := reg.Register(p); err != nil {
			return nil, err
		}
	}
	if key := lookupEnv("OPENAI_API_KEY"); key != "" {
		p, err := NewOpenAIProvider(BuiltinConfig{APIKey: key})
		if err != nil {
			return nil, err
		}
		if err := reg.Register(p); err != nil {
			return nil, err
		}
	}
	if key := lookupEnv("GEMINI_API_KEY"); key != "" {
		p, err := NewGeminiProvider(BuiltinConfig{APIKey: key})
		if err != nil {
			return nil, err
		}
		if err := reg.Register(p); err != nil {
			return nil, err
		}
	}
	if compatURL := strings.TrimSpace(lookupEnv("OPENAI_COMPAT_BASE_URL")); compatURL != "" {
		key := lookupEnv("OPENAI_COMPAT_API_KEY")
		p, err := NewOpenAICompatProvider(BuiltinConfig{
			BaseURL:       compatURL,
			APIKey:        key,
			AllowEmptyKey: key == "",
		})
		if err != nil {
			return nil, err
		}
		if err := reg.Register(p); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

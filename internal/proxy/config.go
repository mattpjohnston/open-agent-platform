package proxy

import (
	"bytes"
	"errors"
	"io"
	"math"
	"math/big"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// NativeConfig configures optional native host-brain harness features in oap.yaml.
type NativeConfig struct {
	EnableTaskSubagents bool              `yaml:"enable_task_subagents,omitempty"`
	LSPServers          []LSPServerConfig `yaml:"lsp_servers,omitempty"`
}

// Config represents host proxy configuration loaded from oap.yaml.
type Config struct {
	Providers  map[string]ProviderConfig  `yaml:"providers,omitempty"`
	MCPServers map[string]MCPServerConfig `yaml:"mcp_servers,omitempty"`
	Pricing    *domain.PricingTable       `yaml:"pricing,omitempty"`
	Routing    *domain.RoleRoutingPolicy  `yaml:"routing,omitempty"`
	Native     *NativeConfig              `yaml:"native,omitempty"`
}

// MCPServerConfig declaratively describes a host-mediated MCP backend in oap.yaml.
type MCPServerConfig struct {
	Transport         string                                  `yaml:"transport"`
	Command           []string                                `yaml:"command,omitempty"`
	BaseURL           string                                  `yaml:"base_url,omitempty"`
	AllowedTools      []string                                `yaml:"allowed_tools"`
	DefaultToolPolicy domain.MCPToolPolicyDecision            `yaml:"default_tool_policy,omitempty"`
	ToolPolicies      map[string]domain.MCPToolPolicyDecision `yaml:"tool_policies,omitempty"`
	AuthHeader        string                                  `yaml:"auth_header,omitempty"`
	APIKeyEnv         string                                  `yaml:"api_key_env,omitempty"`
	EnvAllowlist      []string                                `yaml:"env_allowlist,omitempty"`
}

// ToSpec converts c into a named domain.MCPServerSpec.
func (c MCPServerConfig) ToSpec(name string) domain.MCPServerSpec {
	var polCopy map[string]domain.MCPToolPolicyDecision
	if len(c.ToolPolicies) > 0 {
		polCopy = make(map[string]domain.MCPToolPolicyDecision, len(c.ToolPolicies))
		for k, v := range c.ToolPolicies {
			polCopy[k] = v
		}
	}
	return domain.MCPServerSpec{
		Name:              name,
		Transport:         c.Transport,
		Command:           append([]string(nil), c.Command...),
		BaseURL:           c.BaseURL,
		AllowedTools:      append([]string(nil), c.AllowedTools...),
		DefaultToolPolicy: c.DefaultToolPolicy,
		ToolPolicies:      polCopy,
		AuthHeader:        c.AuthHeader,
		APIKeyEnv:         c.APIKeyEnv,
		EnvAllowlist:      append([]string(nil), c.EnvAllowlist...),
	}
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
	if hasUnsafePathSyntax(reqPath) {
		return false
	}
	for _, rule := range rules {
		if rule.method != "" && rule.method != method {
			continue
		}
		if rule.exact != "" && reqPath == rule.exact {
			return true
		}
		if rule.wildcard != "" && strings.HasPrefix(reqPath, rule.wildcard) {
			rem := strings.TrimPrefix(reqPath, rule.wildcard)
			if rem != "" && rem != "." && rem != ".." && !strings.Contains(rem, "/") {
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

type yamlModelPricing struct {
	InputPer1M           *float64 `yaml:"input_per_1m"`
	OutputPer1M          *float64 `yaml:"output_per_1m"`
	CachedInputPer1M     *float64 `yaml:"cached_input_per_1m,omitempty"`
	CacheWriteInputPer1M *float64 `yaml:"cache_write_input_per_1m,omitempty"`
}

type yamlPricingTable struct {
	Default *yamlModelPricing            `yaml:"default,omitempty"`
	Models  map[string]*yamlModelPricing `yaml:"models,omitempty"`
}

type yamlConfig struct {
	Providers  map[string]ProviderConfig  `yaml:"providers,omitempty"`
	MCPServers map[string]MCPServerConfig `yaml:"mcp_servers,omitempty"`
	Pricing    *yamlPricingTable          `yaml:"pricing,omitempty"`
	Routing    *domain.RoleRoutingPolicy  `yaml:"routing,omitempty"`
	Native     *NativeConfig              `yaml:"native,omitempty"`
}

func resolveYAMLAlias(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	return node
}

func validatePricingYAMLNodes(raw []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return security.InvalidInputError("invalid proxy yaml config")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return security.InvalidInputError("invalid proxy yaml config: multi-document yaml is not supported")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		kNode := root.Content[i]
		if kNode.Tag == "!!merge" || kNode.Value == "<<" {
			return security.InvalidInputError("invalid proxy yaml config")
		}
		if kNode.Value != "pricing" {
			continue
		}
		pNode := resolveYAMLAlias(root.Content[i+1])
		if pNode == nil || pNode.Kind != yaml.MappingNode {
			return security.InvalidInputError("invalid pricing configuration")
		}
		for j := 0; j+1 < len(pNode.Content); j += 2 {
			fKey := pNode.Content[j]
			if fKey.Tag == "!!merge" || fKey.Value == "<<" {
				return security.InvalidInputError("invalid pricing configuration")
			}
			fieldVal := resolveYAMLAlias(pNode.Content[j+1])
			switch fKey.Value {
			case "default":
				if err := validateModelPricingNode(fieldVal); err != nil {
					return err
				}
			case "models":
				if fieldVal == nil || fieldVal.Kind != yaml.MappingNode {
					return security.InvalidInputError("invalid pricing configuration")
				}
				for k := 0; k+1 < len(fieldVal.Content); k += 2 {
					mKey := fieldVal.Content[k]
					if mKey.Tag == "!!merge" || mKey.Value == "<<" {
						return security.InvalidInputError("invalid pricing configuration")
					}
					if err := validateModelPricingNode(resolveYAMLAlias(fieldVal.Content[k+1])); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func validateModelPricingNode(node *yaml.Node) error {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return security.InvalidInputError("pricing entry must be a mapping with explicit input_per_1m and output_per_1m")
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		kNode := node.Content[i]
		if kNode.Tag == "!!merge" || kNode.Value == "<<" {
			return security.InvalidInputError("invalid pricing configuration")
		}
		val := resolveYAMLAlias(node.Content[i+1])
		if val == nil || (val.Kind == yaml.ScalarNode && val.Tag == "!!null") {
			return security.InvalidInputError("pricing rate must not be null")
		}
	}
	return nil
}

func convertYAMLModelPricing(in *yamlModelPricing) (domain.ModelPricing, error) {
	if in == nil || in.InputPer1M == nil || in.OutputPer1M == nil {
		return domain.ModelPricing{}, security.InvalidInputError("pricing entry requires explicit input_per_1m and output_per_1m")
	}
	out := domain.ModelPricing{
		InputPer1M:  *in.InputPer1M,
		OutputPer1M: *in.OutputPer1M,
	}
	if in.CachedInputPer1M != nil {
		v := *in.CachedInputPer1M
		out.CachedInputPer1M = &v
	}
	if in.CacheWriteInputPer1M != nil {
		v := *in.CacheWriteInputPer1M
		out.CacheWriteInputPer1M = &v
	}
	return out, nil
}

// ParseConfig parses YAML configuration bytes with strict field checking.
func ParseConfig(raw []byte) (*Config, error) {
	if err := validatePricingYAMLNodes(raw); err != nil {
		return nil, err
	}
	var rawCfg yamlConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&rawCfg); err != nil {
		return nil, security.InvalidInputError("invalid proxy yaml config")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, security.InvalidInputError("invalid proxy yaml config: multi-document yaml is not supported")
	}
	cfg := Config{
		Providers:  rawCfg.Providers,
		MCPServers: rawCfg.MCPServers,
		Routing:    rawCfg.Routing,
		Native:     rawCfg.Native,
	}
	if cfg.Native != nil {
		for _, srv := range cfg.Native.LSPServers {
			if strings.TrimSpace(srv.Binary) == "" || security.HasASCIIControlBytes(srv.Binary) {
				return nil, security.InvalidInputError("invalid native lsp_servers binary")
			}
			if security.HasASCIIControlBytes(srv.Language) {
				return nil, security.InvalidInputError("invalid native lsp_servers language")
			}
			for _, arg := range srv.Args {
				if security.HasASCIIControlBytes(arg) {
					return nil, security.InvalidInputError("invalid native lsp_servers argument")
				}
			}
			for _, ext := range srv.Extensions {
				if security.HasASCIIControlBytes(ext) {
					return nil, security.InvalidInputError("invalid native lsp_servers extension")
				}
			}
			if srv.Timeout < 0 {
				return nil, security.InvalidInputError("invalid native lsp_servers timeout")
			}
		}
	}
	if cfg.Routing != nil {
		if err := cfg.Routing.Validate(); err != nil {
			return nil, security.InvalidInputError("invalid routing configuration")
		}
		cloned := cfg.Routing.Clone()
		cfg.Routing = &cloned
	}
	if rawCfg.Pricing != nil {
		tbl := &domain.PricingTable{}
		if rawCfg.Pricing.Default != nil {
			def, err := convertYAMLModelPricing(rawCfg.Pricing.Default)
			if err != nil {
				return nil, err
			}
			tbl.Default = &def
		}
		if len(rawCfg.Pricing.Models) > 0 {
			tbl.Models = make(map[string]domain.ModelPricing, len(rawCfg.Pricing.Models))
			for k, v := range rawCfg.Pricing.Models {
				converted, err := convertYAMLModelPricing(v)
				if err != nil {
					return nil, err
				}
				tbl.Models[k] = converted
			}
		}
		if err := tbl.Validate(); err != nil {
			return nil, security.InvalidInputError("invalid pricing configuration")
		}
		cfg.Pricing = tbl
	}
	if len(cfg.Providers) == 0 && len(cfg.MCPServers) == 0 && (cfg.Pricing == nil || cfg.Pricing.IsEmpty()) && (cfg.Routing == nil || cfg.Routing.IsEmpty()) && cfg.Native == nil {
		return nil, security.InvalidInputError("proxy config defines no providers")
	}
	return &cfg, nil
}

// PricingEstimator computes exact rational USD spend (for Chore spend-cap
// enforcement without intermediate float64 rounding drift) and float64 telemetry
// estimates from a validated domain.PricingTable (falling back to $3/$15 per 1M).
type PricingEstimator struct {
	table domain.PricingTable
}

// NewPricingEstimator validates table and constructs an immutable PricingEstimator.
func NewPricingEstimator(table domain.PricingTable) (*PricingEstimator, error) {
	if err := table.Validate(); err != nil {
		return nil, security.InvalidInputError("invalid pricing configuration")
	}
	return &PricingEstimator{table: table.Clone()}, nil
}

// BuildPricingEstimator builds a PricingEstimator from cfg.Pricing, falling back to
// built-in $3/$15 per 1M token pricing when cfg has no pricing table.
func BuildPricingEstimator(cfg *Config) (*PricingEstimator, error) {
	if cfg == nil || cfg.Pricing == nil || cfg.Pricing.IsEmpty() {
		return &PricingEstimator{}, nil
	}
	return NewPricingEstimator(*cfg.Pricing)
}

// Estimate returns the nearest float64 USD estimate (for usage/Prometheus telemetry)
// together with the exact decimal rational USD spend (for Chore spend-cap accounting).
func (e *PricingEstimator) Estimate(provider string, u Usage) (float64, *big.Rat) {
	if u.EstimatedUSD > 0 && !math.IsNaN(u.EstimatedUSD) && !math.IsInf(u.EstimatedUSD, 0) {
		return u.EstimatedUSD, usdToExactRat(u.EstimatedUSD)
	}
	var table domain.PricingTable
	if e != nil {
		table = e.table
	}
	rate, _ := table.Resolve(provider, u.Model)
	billing, ok := rate.Billing(u.InputTokens, u.CachedInputTokens, u.CacheWriteInputTokens, u.OutputTokens)
	if !ok {
		return 0, nil
	}
	totalMicro := new(big.Rat)
	addScaledTokenCost(totalMicro, billing.UncachedInputTokens, billing.InputPer1M)
	addScaledTokenCost(totalMicro, billing.CachedInputTokens, billing.CachedInputPer1M)
	addScaledTokenCost(totalMicro, billing.CacheWriteInputTokens, billing.CacheWriteInputPer1M)
	addScaledTokenCost(totalMicro, billing.OutputTokens, billing.OutputPer1M)
	if totalMicro.Sign() <= 0 {
		return 0, nil
	}
	exact := new(big.Rat).Quo(totalMicro, big.NewRat(1_000_000, 1))
	f, _ := exact.Float64()
	if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, exact
	}
	return f, exact
}

func addScaledTokenCost(acc *big.Rat, tokens int64, ratePer1M float64) {
	if tokens <= 0 {
		return
	}
	rate := usdToExactRat(ratePer1M)
	if rate == nil {
		return
	}
	acc.Add(acc, new(big.Rat).Mul(new(big.Rat).SetInt64(tokens), rate))
}

// BuildRegistryForConfig selects the active provider registry consistently across
// proxy, run, worker, bench, and doctor: explicit providers take priority, pricing-only
// configs activate default env-based providers, and MCP-only configs stay provider-free.
func BuildRegistryForConfig(cfg *Config, lookupEnv func(string) string) (*Registry, error) {
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	if cfg == nil {
		return BuildDefaultRegistry(lookupEnv)
	}
	switch {
	case len(cfg.Providers) > 0:
		return BuildRegistryWithLookup(cfg, lookupEnv)
	case len(cfg.MCPServers) == 0:
		return BuildDefaultRegistry(lookupEnv)
	default:
		return NewRegistry(), nil
	}
}

// BuildMCPSpecs validates and converts configured YAML mcp_servers into sorted domain specs.
func BuildMCPSpecs(cfg *Config) ([]domain.MCPServerSpec, error) {
	if cfg == nil {
		return nil, security.InvalidInputError("config must not be nil")
	}
	if len(cfg.MCPServers) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(cfg.MCPServers))
	for name := range cfg.MCPServers {
		names = append(names, name)
	}
	sort.Strings(names)
	specs := make([]domain.MCPServerSpec, 0, len(names))
	for _, name := range names {
		spec := cfg.MCPServers[name].ToSpec(name)
		if err := spec.Validate(); err != nil {
			return nil, security.MCPDeniedError("invalid mcp server configuration")
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

// BuildMCPToolPolicy constructs a host-owned MCPToolPolicy from oap.yaml mcp_servers
// default_tool_policy and tool_policies entries. Returns nil when no server sets any
// per-tool policy override, preserving existing allowlist behavior.
func BuildMCPToolPolicy(cfg *Config) (*MCPToolPolicy, error) {
	if cfg == nil {
		return nil, security.InvalidInputError("config must not be nil")
	}
	hasAny := false
	for _, sc := range cfg.MCPServers {
		if sc.DefaultToolPolicy != "" || len(sc.ToolPolicies) > 0 {
			hasAny = true
			break
		}
	}
	if !hasAny {
		return nil, nil
	}
	pol := &MCPToolPolicy{
		DefaultDecision: domain.MCPToolPolicyDeny,
		Rules:           make(map[string]map[string]domain.MCPToolPolicyDecision, len(cfg.MCPServers)),
	}
	for name, sc := range cfg.MCPServers {
		spec := sc.ToSpec(name)
		if err := spec.Validate(); err != nil {
			return nil, security.MCPDeniedError("invalid mcp server tool policy configuration")
		}
		srvRules := make(map[string]domain.MCPToolPolicyDecision, len(spec.ToolPolicies)+1)
		def := spec.DefaultToolPolicy
		if def == "" {
			def = domain.MCPToolPolicyAllow
		}
		srvRules["*"] = def
		for tool, dec := range spec.ToolPolicies {
			srvRules[strings.TrimSpace(tool)] = dec
		}
		pol.Rules[name] = srvRules
	}
	return pol, nil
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
		Name:              name,
		BaseURL:           pc.BaseURL,
		AllowedPaths:      pc.AllowedPaths,
		AuthHeader:        pc.AuthHeader,
		AuthValueTemplate: pc.AuthValueTemplate,
		APIKey:            apiKey,
		AllowEmptyKey:     pc.AllowEmptyKey,
		Signer:            signer,
	}

	switch kind {
	case "anthropic":
		return NewAnthropicProvider(bcfg)
	case "openai":
		return NewOpenAIProvider(bcfg)
	case "gemini":
		return NewGeminiProvider(bcfg)
	case "openai-compat":
		return NewOpenAICompatProvider(bcfg)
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

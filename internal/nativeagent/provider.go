package nativeagent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultStreamIdleTimeout = 90 * time.Second
	defaultMaxRequestRetries = 4
	defaultMaxStreamRetries  = 5
	defaultRetryBaseDelay    = 500 * time.Millisecond
	loopbackRetryBaseDelay   = 20 * time.Millisecond
	defaultRetryMaxDelay     = 30 * time.Second
	maxRetryAfterDelay       = 60 * time.Second
	maxProviderResponseBytes = 8 << 20
	maxProviderStreamBytes   = 32 << 20
	maxSSELineBytes          = 2 << 20
	streamDeltaHoldBytes     = 512
	defaultAnthropicVersion  = "2023-06-01"
	fallbackModelMaxOutToks  = 64000
)

// ProviderSpec defines a host-only inference provider endpoint and credential source.
// Credentials remain strictly on the trusted host and never cross the UDS boundary.
type ProviderSpec struct {
	Name              string // "anthropic" | "openai" | "gemini" | "openai-compat"
	Kind              string // wire protocol: "anthropic" | "openai" | "gemini" | "openai-compat"
	BaseURL           string
	Model             string
	APIKey            string
	AuthHeader        string
	AllowEmpty        bool
	ReasoningEffort   string // "" | "off" | "none" | "low" | "medium" | "high" | "max"
	ModelOverrides    map[string]ModelCapabilities
	StreamIdleTimeout time.Duration
	MaxRequestRetries int // 0 uses default (4); <0 disables request retries
	MaxStreamRetries  int // 0 uses default (5); <0 disables stream retries
	RetryBaseDelay    time.Duration
	RetryMaxDelay     time.Duration
	HTTPClient        *http.Client
	PricingYAML       *proxy.Config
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
	SessionID        string
	SystemPrompt     string
	Tools            []ToolDef
	Messages         []TranscriptEntry
	MaxTokens        int
	ReasoningEffort  string
	CacheBreakpoints []int // message end indices (request_ends[-3:]) for rolling Anthropic caching
	OnTextDelta      func(delta string)
	OnFirstChunk     func()
}

// ProviderTurnResponse holds the assembled streaming or JSON provider turn output.
type ProviderTurnResponse struct {
	AssistantText       string
	TextBlocks          []TextBlock
	ToolCalls           []ToolCall
	ReasoningBlocks     []ReasoningBlock
	StopReason          string
	IncompleteMaxTokens bool
	Usage               ProviderUsage
	Redacted            bool
}

// ProviderStructuralError marks a 4xx payload rejection (e.g. after context_edit)
// so the host brain can roll back the projection overlay and retry cleanly.
type ProviderStructuralError struct {
	StatusCode int
}

func (e *ProviderStructuralError) Error() string {
	return fmt.Sprintf("provider rejected structured request (http %d)", e.StatusCode)
}

// ProviderOverflowError marks an HTTP 413 or context_length_exceeded rejection so
// the host brain can trigger automatic emergency compaction in both frontier and assisted modes.
type ProviderOverflowError struct {
	StatusCode int
}

func (e *ProviderOverflowError) Error() string {
	return fmt.Sprintf("provider context window exceeded (http %d)", e.StatusCode)
}

type retryableStreamError struct {
	reason string
	cause  error
}

func (e *retryableStreamError) Error() string { return e.cause.Error() }
func (e *retryableStreamError) Unwrap() error { return e.cause }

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
	m := normalizeModelSlug(model)
	switch {
	case strings.HasPrefix(m, "claude"):
		return "anthropic"
	case strings.HasPrefix(m, "gpt-"), strings.HasPrefix(m, "o3"), strings.HasPrefix(m, "o4"), strings.HasPrefix(m, "codex"):
		return "openai"
	case strings.HasPrefix(m, "gemini"):
		return "gemini"
	case strings.HasPrefix(m, "deepseek"), strings.HasPrefix(m, "kimi"), strings.HasPrefix(m, "glm"), strings.HasPrefix(m, "grok"):
		return "openai-compat"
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
		return "claude-sonnet-4-6"
	case "openai":
		return "gpt-5"
	case "gemini":
		return "gemini-2.5-pro"
	default:
		return "default-model"
	}
}

func isProviderLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// ProviderClient sends host-side inference requests over pure Go net/http SSE/JSON with
// keepalive-immune stall watchdog, 2-layer retries, and SecretBackstop/Canary guards.
type ProviderClient struct {
	spec            ProviderSpec
	client          *http.Client
	isLoopback      bool
	backstop        *security.SecretBackstop
	canary          *security.Canary
	nextSynthCallID atomic.Int64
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
		// Deliberately NO flat http.Client.Timeout: long reasoning turns are guarded by the
		// keepalive-immune stall watchdog instead of a fixed 5-minute wall cap.
		hc = &http.Client{
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout:   30 * time.Second,
				ResponseHeaderTimeout: 90 * time.Second,
				IdleConnTimeout:       90 * time.Second,
			},
			Timeout:       0,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if spec.Kind == "" {
		spec.Kind = inferProviderKind(spec.Name)
	}
	return &ProviderClient{
		spec:       spec,
		client:     hc,
		isLoopback: isProviderLoopbackHost(parsed.Hostname()),
		backstop:   backstop,
		canary:     canary,
	}, nil
}

func (c *ProviderClient) effectiveStreamIdleTimeout() time.Duration {
	if c.spec.StreamIdleTimeout > 0 {
		return c.spec.StreamIdleTimeout
	}
	return defaultStreamIdleTimeout
}

func (c *ProviderClient) effectiveRetryConfig() (maxReq, maxStream int, baseDelay, maxDelay time.Duration) {
	maxReq = defaultMaxRequestRetries
	if c.spec.MaxRequestRetries < 0 {
		maxReq = 0
	} else if c.spec.MaxRequestRetries > 0 {
		maxReq = c.spec.MaxRequestRetries
	}
	maxStream = defaultMaxStreamRetries
	if c.spec.MaxStreamRetries < 0 {
		maxStream = 0
	} else if c.spec.MaxStreamRetries > 0 {
		maxStream = c.spec.MaxStreamRetries
	}
	baseDelay = c.spec.RetryBaseDelay
	if baseDelay <= 0 {
		if c.isLoopback {
			baseDelay = loopbackRetryBaseDelay
		} else {
			baseDelay = defaultRetryBaseDelay
		}
	}
	maxDelay = c.spec.RetryMaxDelay
	if maxDelay <= 0 {
		maxDelay = defaultRetryMaxDelay
	}
	return maxReq, maxStream, baseDelay, maxDelay
}

func (c *ProviderClient) modelCaps() ModelCapabilities {
	return LookupModelCapabilities(c.spec.Model, c.spec.ModelOverrides)
}

func (c *ProviderClient) effectiveEffort(req ProviderTurnRequest) string {
	eff := strings.ToLower(strings.TrimSpace(req.ReasoningEffort))
	if eff == "" {
		eff = strings.ToLower(strings.TrimSpace(c.spec.ReasoningEffort))
	}
	return eff
}

// IsCacheWarmingReplayable reports whether c's provider/model safely supports Anthropic
// max_tokens: 0 cache keepalive pings without mutating budget_tokens cache keys.
func (c *ProviderClient) IsCacheWarmingReplayable() bool {
	if c == nil || c.spec.Kind != "anthropic" {
		return false
	}
	caps := c.modelCaps()
	eff := strings.ToLower(strings.TrimSpace(c.spec.ReasoningEffort))
	return caps.AdaptiveThinking || eff == "off" || eff == "none"
}

// SendCacheKeepalive sends a non-streaming Anthropic max_tokens: 0 cache-warming ping
// using the exact request prefix so Anthropic's 5-minute cache TTL stays hot during long bash calls.
func (c *ProviderClient) SendCacheKeepalive(ctx context.Context, req ProviderTurnRequest) (ProviderUsage, error) {
	if !c.IsCacheWarmingReplayable() {
		return ProviderUsage{}, security.InvalidInputError("cache keepalive is only supported on replayable anthropic models")
	}
	endpoint, bodyObj, headers, err := c.buildWireRequest(req)
	if err != nil {
		return ProviderUsage{}, err
	}
	payload, ok := bodyObj.(map[string]any)
	if !ok {
		return ProviderUsage{}, security.InvalidInputError("cannot prepare anthropic keepalive payload")
	}
	payload["max_tokens"] = 0
	payload["stream"] = false
	rawBody, err := json.Marshal(payload)
	if err != nil {
		return ProviderUsage{}, security.InvalidInputError("cannot encode keepalive payload")
	}
	if c.canary != nil {
		if cerr := c.canary.Scan(rawBody); cerr != nil {
			return ProviderUsage{}, cerr
		}
	}
	if berr := c.backstop.Check(rawBody); berr != nil {
		return ProviderUsage{}, berr
	}

	pingTimeout := min(c.effectiveStreamIdleTimeout(), 30*time.Second)
	pingCtx, pingCancel := context.WithTimeout(ctx, pingTimeout)
	defer pingCancel()

	httpReq, err := http.NewRequestWithContext(pingCtx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return ProviderUsage{}, security.InvalidInputError("cannot construct keepalive request")
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}
	resp, err := c.client.Do(httpReq) //nolint:gosec // intentional host-side Anthropic cache keepalive ping (2026-12-24)
	if err != nil {
		return ProviderUsage{}, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ProviderUsage{}, security.UpstreamFailedError("cache keepalive ping returned non-2xx")
	}
	raw, err := readBoundedBody(resp.Body, c.canary)
	if err != nil {
		return ProviderUsage{}, err
	}
	var parsed struct {
		Usage anthropicUsageWire `json:"usage"`
	}
	_ = json.Unmarshal(raw, &parsed)
	return parsed.Usage.toUsage(), nil
}

// StreamTurn executes one inference turn strictly on the host with prompt-cache hints,
// keepalive-immune stall watchdog, 2-layer retry ladder, SSE streaming (with JSON fallback),
// and SecretBackstop/Canary guards.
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

	maxReqRetries, maxStreamRetries, baseDelay, maxDelay := c.effectiveRetryConfig()
	reqRetriesUsed := 0
	streamRetriesUsed := 0
	loopbackRefused := 0

	for {
		if ctx.Err() != nil {
			return ProviderTurnResponse{}, ctx.Err()
		}
		res, retryKind, retryAfter, attemptErr := c.streamTurnOnce(ctx, endpoint, rawBody, headers, req)
		if attemptErr == nil {
			return res, nil
		}
		// Never retry fail-closed security violations or parent context cancellation.
		if errors.Is(attemptErr, security.ErrCanaryLeak) ||
			errors.Is(attemptErr, security.ErrSecretDetected) ||
			errors.Is(attemptErr, security.ErrUnauthorized) {
			return ProviderTurnResponse{}, attemptErr
		}
		if ctx.Err() != nil {
			return ProviderTurnResponse{}, ctx.Err()
		}
		var structErr *ProviderStructuralError
		var overflowErr *ProviderOverflowError
		if errors.As(attemptErr, &structErr) || errors.As(attemptErr, &overflowErr) {
			return ProviderTurnResponse{}, attemptErr
		}

		switch retryKind {
		case "loopback_refused":
			loopbackRefused++
			// Fast-fail on loopback connection refused (1 quick retry max).
			if loopbackRefused > 1 || reqRetriesUsed >= maxReqRetries {
				return ProviderTurnResponse{}, attemptErr
			}
			reqRetriesUsed++
			if err := sleepWithContext(ctx, min(baseDelay, 25*time.Millisecond)); err != nil {
				return ProviderTurnResponse{}, err
			}
		case "request":
			if reqRetriesUsed >= maxReqRetries {
				return ProviderTurnResponse{}, attemptErr
			}
			delay := computeBackoffDelay(baseDelay, maxDelay, reqRetriesUsed, retryAfter)
			reqRetriesUsed++
			if err := sleepWithContext(ctx, delay); err != nil {
				return ProviderTurnResponse{}, err
			}
		case "stream":
			if streamRetriesUsed >= maxStreamRetries {
				return ProviderTurnResponse{}, attemptErr
			}
			delay := computeBackoffDelay(baseDelay, maxDelay, streamRetriesUsed, retryAfter)
			streamRetriesUsed++
			if err := sleepWithContext(ctx, delay); err != nil {
				return ProviderTurnResponse{}, err
			}
		default:
			return ProviderTurnResponse{}, attemptErr
		}
	}
}

func (c *ProviderClient) streamTurnOnce(
	ctx context.Context,
	endpoint string,
	rawBody []byte,
	headers map[string]string,
	req ProviderTurnRequest,
) (res ProviderTurnResponse, retryKind string, retryAfter time.Duration, err error) {
	attemptCtx, attemptCancel := context.WithCancel(ctx)
	defer attemptCancel()

	httpReq, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return ProviderTurnResponse{}, "", 0, security.InvalidInputError("cannot construct provider http request")
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "text/event-stream, application/json")
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}

	resp, err := c.client.Do(httpReq) //nolint:gosec // intentional host-side LLM provider request (2026-12-24)
	if err != nil {
		if ctx.Err() != nil {
			return ProviderTurnResponse{}, "", 0, ctx.Err()
		}
		if c.isLoopback && isConnRefusedErr(err) {
			return ProviderTurnResponse{}, "loopback_refused", 0, security.UpstreamFailedError("provider loopback connection refused")
		}
		return ProviderTurnResponse{}, "request", 0, security.UpstreamFailedError("provider inference request failed")
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	switch {
	case resp.StatusCode == http.StatusRequestEntityTooLarge:
		return ProviderTurnResponse{}, "", 0, &ProviderOverflowError{StatusCode: resp.StatusCode}
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity:
		// Peek bounded error body purely to classify context overflow (never echoed into BoundaryError!).
		errPeek, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		if looksLikeContextOverflowBody(errPeek) {
			return ProviderTurnResponse{}, "", 0, &ProviderOverflowError{StatusCode: resp.StatusCode}
		}
		return ProviderTurnResponse{}, "", 0, &ProviderStructuralError{StatusCode: resp.StatusCode}
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return ProviderTurnResponse{}, "", 0, security.AuthDeniedError("provider rejected host credentials")
	case isRetryableHTTPStatus(resp.StatusCode):
		ra := parseRetryAfterHeader(resp.Header.Get("Retry-After"))
		return ProviderTurnResponse{}, "request", ra, security.UpstreamFailedError("provider returned retryable status")
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return ProviderTurnResponse{}, "", 0, security.UpstreamFailedError("provider returned non-2xx status")
	}

	var firstChunkOnce sync.Once
	notifyFirstChunk := func() {
		if req.OnFirstChunk != nil {
			firstChunkOnce.Do(req.OnFirstChunk)
		}
	}

	isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	watch := newStallWatch(c.effectiveStreamIdleTimeout(), func() {
		attemptCancel()
		_ = resp.Body.Close()
	})
	defer watch.Stop()

	var bodyReader io.Reader = resp.Body
	if !isSSE {
		bodyReader = &activityReader{r: resp.Body, onRead: watch.Touch}
	}

	var emittedDelta bool
	var wrappedDelta func(string)
	if req.OnTextDelta != nil {
		wrappedDelta = func(delta string) {
			if delta != "" {
				emittedDelta = true
			}
			req.OnTextDelta(delta)
		}
	}

	onActivity := func() {
		notifyFirstChunk()
		watch.Touch()
	}

	var parsed ProviderTurnResponse
	switch c.spec.Kind {
	case "anthropic":
		parsed, err = c.decodeAnthropic(bodyReader, isSSE, wrappedDelta, onActivity)
	case "openai":
		parsed, err = c.decodeOpenAIResponses(bodyReader, isSSE, wrappedDelta, onActivity)
	case "gemini":
		parsed, err = c.decodeGemini(bodyReader, isSSE, wrappedDelta, onActivity)
	case "openai-compat":
		parsed, err = c.decodeOpenAICompat(bodyReader, isSSE, wrappedDelta, onActivity)
	default:
		return ProviderTurnResponse{}, "", 0, security.InvalidInputError("unsupported provider wire protocol")
	}
	if err != nil {
		// Fail-closed security violations always take priority over stall/retry classification.
		if errors.Is(err, security.ErrCanaryLeak) || errors.Is(err, security.ErrSecretDetected) {
			return ProviderTurnResponse{}, "", 0, err
		}
		// Never silently retry after partial text was already emitted to downstream subscribers.
		if emittedDelta {
			return ProviderTurnResponse{}, "", 0, err
		}
		if watch.Triggered() {
			return ProviderTurnResponse{}, "stream", 0, security.UpstreamFailedError("provider stream stalled without payload")
		}
		var rse *retryableStreamError
		if errors.As(err, &rse) {
			return ProviderTurnResponse{}, "stream", 0, err
		}
		return ProviderTurnResponse{}, "", 0, err
	}
	notifyFirstChunk()
	scrubbed, serr := c.scrubTurnResponse(parsed)
	if serr != nil {
		return ProviderTurnResponse{}, "", 0, serr
	}
	return scrubbed, "", 0, nil
}

// stallWatch closes/cancels an idle SSE stream if no real payload/delta chunks arrive
// within timeout (explicitly ignoring keepalive comments and ping frames!).
type stallWatch struct {
	timeout   time.Duration
	onStall   func()
	timer     *time.Timer
	mu        sync.Mutex
	stopped   bool
	triggered bool
}

func newStallWatch(timeout time.Duration, onStall func()) *stallWatch {
	if timeout <= 0 {
		timeout = defaultStreamIdleTimeout
	}
	sw := &stallWatch{timeout: timeout, onStall: onStall}
	sw.timer = time.AfterFunc(timeout, func() {
		sw.mu.Lock()
		if sw.stopped {
			sw.mu.Unlock()
			return
		}
		sw.triggered = true
		sw.mu.Unlock()
		if sw.onStall != nil {
			sw.onStall()
		}
	})
	return sw
}

func (sw *stallWatch) Touch() {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if !sw.stopped && !sw.triggered && sw.timer != nil {
		sw.timer.Reset(sw.timeout)
	}
}

func (sw *stallWatch) Stop() {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	sw.stopped = true
	if sw.timer != nil {
		sw.timer.Stop()
	}
}

func (sw *stallWatch) Triggered() bool {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.triggered
}

func isRetryableHTTPStatus(code int) bool {
	switch code {
	case http.StatusRequestTimeout, // 408
		http.StatusConflict,            // 409
		http.StatusTooManyRequests,     // 429
		http.StatusInternalServerError, // 500
		http.StatusBadGateway,          // 502
		http.StatusServiceUnavailable,  // 503
		http.StatusGatewayTimeout,      // 504
		529:                            // Anthropic overloaded
		return true
	default:
		return false
	}
}

type activityReader struct {
	r      io.Reader
	onRead func()
}

func (a *activityReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 && a.onRead != nil {
		a.onRead()
	}
	return n, err
}

func parseRetryAfterHeader(raw string) time.Duration {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	if secs, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(secs) && !math.IsInf(secs, 0) && secs > 0 {
		if secs >= maxRetryAfterDelay.Seconds() {
			return maxRetryAfterDelay
		}
		return time.Duration(secs * float64(time.Second))
	}
	if t, err := http.ParseTime(trimmed); err == nil {
		d := time.Until(t)
		if d > 0 {
			return min(d, maxRetryAfterDelay)
		}
	}
	return 0
}

func computeBackoffDelay(base, maxD time.Duration, attempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		return min(retryAfter, maxRetryAfterDelay)
	}
	d := base
	for i := 0; i < attempt && d < maxD; i++ {
		d *= 2
	}
	if d > maxD {
		d = maxD
	}
	return d
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func isConnRefusedErr(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func looksLikeContextOverflowBody(body []byte) bool {
	low := strings.ToLower(string(body))
	for _, needle := range []string{
		"context_length_exceeded",
		"prompt is too long",
		"maximum context length",
		"exceeds the maximum number of tokens",
		"input is too long",
		"token limit exceeded",
		"too many input tokens",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func (c *ProviderClient) buildWireRequest(req ProviderTurnRequest) (string, any, map[string]string, error) {
	base := strings.TrimRight(c.spec.BaseURL, "/")
	headers := make(map[string]string)
	caps := c.modelCaps()
	effort := c.effectiveEffort(req)

	switch c.spec.Kind {
	case "anthropic":
		headers["anthropic-version"] = defaultAnthropicVersion
		setHeaderAuth(headers, c.spec.AuthHeader, "x-api-key", c.spec.APIKey, false)
		return joinEndpoint(base, "/v1/messages"), buildAnthropicRequest(c.spec.Model, caps, effort, req), headers, nil
	case "openai":
		setHeaderAuth(headers, c.spec.AuthHeader, "Authorization", c.spec.APIKey, true)
		if sid := strings.TrimSpace(req.SessionID); sid != "" {
			headers["session_id"] = "oap-native-" + sid
		}
		return joinEndpoint(base, "/v1/responses"), buildOpenAIResponsesRequest(c.spec.Model, caps, effort, req), headers, nil
	case "gemini":
		setHeaderAuth(headers, c.spec.AuthHeader, "x-goog-api-key", c.spec.APIKey, false)
		return fmt.Sprintf("%s/v1beta/models/%s:streamGenerateContent?alt=sse", base, url.PathEscape(c.spec.Model)), buildGeminiRequest(c.spec.Model, caps, effort, req), headers, nil
	case "openai-compat":
		setHeaderAuth(headers, c.spec.AuthHeader, "Authorization", c.spec.APIKey, true)
		return joinEndpoint(base, "/v1/chat/completions"), buildOpenAICompatRequest(c.spec.Model, caps, req), headers, nil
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
		for _, tb := range res.TextBlocks {
			if err := c.canary.Scan([]byte(tb.Text)); err != nil {
				return ProviderTurnResponse{}, err
			}
		}
		for _, tc := range res.ToolCalls {
			if err := c.canary.Scan([]byte(tc.Name)); err != nil {
				return ProviderTurnResponse{}, err
			}
			if err := c.canary.Scan(tc.Arguments); err != nil {
				return ProviderTurnResponse{}, err
			}
			if tc.ThoughtSignature != "" {
				if err := c.canary.Scan([]byte(tc.ThoughtSignature)); err != nil {
					return ProviderTurnResponse{}, err
				}
			}
		}
		for _, rb := range res.ReasoningBlocks {
			if err := c.canary.Scan([]byte(rb.Text)); err != nil {
				return ProviderTurnResponse{}, err
			}
			if err := c.canary.Scan([]byte(rb.Signature)); err != nil {
				return ProviderTurnResponse{}, err
			}
			if err := c.canary.Scan([]byte(rb.Encrypted)); err != nil {
				return ProviderTurnResponse{}, err
			}
		}
	}

	// Track the earliest modified or dropped wire block order. Anthropic's signed-thinking
	// prefix-check rejects requests where text before a thinking block changed or where a
	// middle thinking block was dropped while a later one was kept.
	mutatedOrder := math.MaxInt
	markMutated := func(order int) {
		if order <= 0 {
			mutatedOrder = 0
			return
		}
		if order < mutatedOrder {
			mutatedOrder = order
		}
	}

	if len(res.TextBlocks) > 0 {
		anyBlockRedacted := false
		var joined strings.Builder
		for i := range res.TextBlocks {
			if red, _ := c.checkChunkSecurity([]byte(res.TextBlocks[i].Text)); red {
				res.TextBlocks[i].Text = redactLines(res.TextBlocks[i].Text, c.backstop, c.spec.APIKey)
				res.Redacted = true
				anyBlockRedacted = true
				markMutated(res.TextBlocks[i].BlockOrder)
			}
			joined.WriteString(res.TextBlocks[i].Text)
		}
		if anyBlockRedacted {
			res.AssistantText = joined.String()
		}
	}
	if red, _ := c.checkChunkSecurity([]byte(res.AssistantText)); red {
		res.AssistantText = redactLines(res.AssistantText, c.backstop, c.spec.APIKey)
		// Secret spanned across split text blocks or no TextBlocks existed; clear split blocks
		// and invalidate all thinking blocks in this turn.
		res.TextBlocks = nil
		res.Redacted = true
		markMutated(0)
	}

	// Drop any signed/encrypted reasoning block containing a secret pattern AND every
	// reasoning block at or after the earliest mutated/dropped block in this response so
	// outbound backstop.Check and Anthropic's prefix-check / unbroken-run rules both hold.
	if len(res.ReasoningBlocks) > 0 {
		for _, rb := range res.ReasoningBlocks {
			redText, _ := c.checkChunkSecurity([]byte(rb.Text))
			redSig, _ := c.checkChunkSecurity([]byte(rb.Signature))
			redEnc, _ := c.checkChunkSecurity([]byte(rb.Encrypted))
			if redText || redSig || redEnc {
				res.Redacted = true
				markMutated(rb.BlockOrder)
			}
		}
		if mutatedOrder != math.MaxInt {
			cleanBlocks := make([]ReasoningBlock, 0, len(res.ReasoningBlocks))
			for _, rb := range res.ReasoningBlocks {
				if rb.BlockOrder > 0 && rb.BlockOrder < mutatedOrder {
					cleanBlocks = append(cleanBlocks, rb)
				}
			}
			res.ReasoningBlocks = cleanBlocks
		}
	}
	for i := range res.ToolCalls {
		if red, _ := c.checkChunkSecurity(res.ToolCalls[i].Arguments); red {
			return ProviderTurnResponse{}, security.SecretBlockedError("provider_tool_call_secret", "raw")
		}
		if res.ToolCalls[i].ThoughtSignature != "" {
			if red, _ := c.checkChunkSecurity([]byte(res.ToolCalls[i].ThoughtSignature)); red {
				res.ToolCalls[i].ThoughtSignature = ""
				res.Redacted = true
			}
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

func effectiveMaxOutputTokens(reqMax int, caps ModelCapabilities) int {
	if reqMax > 0 {
		return reqMax
	}
	if caps.MaxOutputTokens > 0 {
		return caps.MaxOutputTokens
	}
	return fallbackModelMaxOutToks
}

// --- Anthropic /v1/messages (128k/64k caps, adaptive thinking, eager_input_streaming, rolling breakpoints) ---

func buildAnthropicRequest(model string, caps ModelCapabilities, effort string, req ProviderTurnRequest) map[string]any {
	maxTok := effectiveMaxOutputTokens(req.MaxTokens, caps)
	ephemeral := map[string]string{"type": "ephemeral"}

	tools := make([]map[string]any, 0, len(req.Tools))
	for _, td := range req.Tools {
		item := map[string]any{
			"name":                  td.Name,
			"description":           td.Description,
			"input_schema":          td.InputSchema,
			"eager_input_streaming": true,
		}
		tools = append(tools, item)
	}

	messages := make([]map[string]any, 0, len(req.Messages))
	rawToWireIdx := make([]int, len(req.Messages))
	appendCoalesced := func(role string, blocks []map[string]any) int {
		if len(blocks) == 0 {
			return max(len(messages)-1, 0)
		}
		if n := len(messages); n > 0 && messages[n-1]["role"] == role {
			existing := messages[n-1]["content"].([]map[string]any)
			messages[n-1]["content"] = append(existing, blocks...)
			return n - 1
		}
		messages = append(messages, map[string]any{"role": role, "content": blocks})
		return len(messages) - 1
	}

	for i, m := range req.Messages {
		switch m.Role {
		case "assistant":
			type orderedAnthropicBlock struct {
				order int
				blk   map[string]any
			}
			ordered := make([]orderedAnthropicBlock, 0, max(1, len(m.TextBlocks))+len(m.ToolCalls)+len(m.ReasoningBlocks))
			hasExplicitOrder := false
			for _, rb := range m.ReasoningBlocks {
				if rb.BlockOrder > 0 {
					hasExplicitOrder = true
				}
				if rb.Type == "redacted_thinking" && rb.Encrypted != "" {
					ordered = append(ordered, orderedAnthropicBlock{
						order: rb.BlockOrder,
						blk:   map[string]any{"type": "redacted_thinking", "data": rb.Encrypted},
					})
				} else if rb.Signature != "" {
					// Preserve signed thinking blocks even when thinking text is empty (Opus 4.7+/5.x/Fable
					// return thinking:"" + signature by default); filter unsigned/cut-off thinking blocks.
					ordered = append(ordered, orderedAnthropicBlock{
						order: rb.BlockOrder,
						blk:   map[string]any{"type": "thinking", "thinking": rb.Text, "signature": rb.Signature},
					})
				}
			}
			if len(m.TextBlocks) > 0 {
				for _, tb := range m.TextBlocks {
					if tb.BlockOrder > 0 {
						hasExplicitOrder = true
					}
					if tb.Text != "" {
						ordered = append(ordered, orderedAnthropicBlock{
							order: tb.BlockOrder,
							blk:   map[string]any{"type": "text", "text": tb.Text},
						})
					}
				}
			} else if m.Text != "" {
				ordered = append(ordered, orderedAnthropicBlock{
					order: 0,
					blk:   map[string]any{"type": "text", "text": m.Text},
				})
			}
			for _, tc := range m.ToolCalls {
				if tc.BlockOrder > 0 {
					hasExplicitOrder = true
				}
				var input any = map[string]any{}
				if len(tc.Arguments) > 0 {
					_ = json.Unmarshal(tc.Arguments, &input)
				}
				ord := tc.BlockOrder
				if ord == 0 {
					ord = math.MaxInt
				}
				ordered = append(ordered, orderedAnthropicBlock{
					order: ord,
					blk:   map[string]any{"type": "tool_use", "id": tc.ID, "name": tc.Name, "input": input},
				})
			}
			if hasExplicitOrder {
				// Preserve exact interleaved wire order (e.g., [think1, tool1, think2, tool2])
				// required by Opus 5.5+/Sonnet 5.5+/Fable signed-thinking position validation.
				sort.SliceStable(ordered, func(a, b int) bool {
					return ordered[a].order < ordered[b].order
				})
			}
			blocks := make([]map[string]any, len(ordered))
			for idx, ob := range ordered {
				blocks[idx] = ob.blk
			}
			rawToWireIdx[i] = appendCoalesced("assistant", blocks)
		case "tool_result":
			blk := map[string]any{"type": "tool_result", "tool_use_id": m.ToolCallID, "content": m.Text}
			if m.IsToolError {
				blk["is_error"] = true
			}
			rawToWireIdx[i] = appendCoalesced("user", []map[string]any{blk})
		case "system":
			// Mid-conversation role:"system" on supported Claude models is only accepted at tail or
			// immediately before an assistant turn that actually emits wire blocks (system -> user
			// returns HTTP 400). Skip consecutive system notes and empty assistant entries (such as
			// empty content refusals) when checking what follows on the wire!
			nextWireIsAssistantOrTail := true
			for k := i + 1; k < len(req.Messages); k++ {
				nxt := req.Messages[k]
				if nxt.Role == "system" {
					continue
				}
				if nxt.Role == "assistant" {
					if !hasAnthropicAssistantWireBlocks(nxt) {
						continue
					}
					nextWireIsAssistantOrTail = true
					break
				}
				nextWireIsAssistantOrTail = false
				break
			}
			role := "user"
			if caps.SupportsSystemNotes && nextWireIsAssistantOrTail {
				role = "system"
			}
			rawToWireIdx[i] = appendCoalesced(role, []map[string]any{{"type": "text", "text": m.Text}})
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
			rawToWireIdx[i] = appendCoalesced("user", blocks)
		}
	}

	// Place rolling Anthropic cache_control breakpoints (request_ends[-3:] + tail), keeping
	// total explicit breakpoints <= 4 (1 on system[0], up to 3 across tools + messages).
	markMsgIdx := func(wireIdx int) bool {
		if wireIdx < 0 || wireIdx >= len(messages) {
			return false
		}
		blocks, ok := messages[wireIdx]["content"].([]map[string]any)
		if !ok {
			return false
		}
		for j := len(blocks) - 1; j >= 0; j-- {
			bt, _ := blocks[j]["type"].(string)
			if bt != "image" && bt != "thinking" && bt != "redacted_thinking" {
				if blocks[j]["cache_control"] != nil {
					return false
				}
				blocks[j]["cache_control"] = ephemeral
				return true
			}
		}
		return false
	}

	msgBreakpointTargets := make([]int, 0, 4)
	seenTarget := make(map[int]bool)
	addTarget := func(wIdx int) {
		if wIdx < 0 || wIdx >= len(messages) || seenTarget[wIdx] {
			return
		}
		seenTarget[wIdx] = true
		msgBreakpointTargets = append(msgBreakpointTargets, wIdx)
	}
	// Take last 3 prior request ends mapped to wire message indices.
	startBP := max(len(req.CacheBreakpoints)-3, 0)
	for _, endCount := range req.CacheBreakpoints[startBP:] {
		rawIdx := endCount - 1
		if rawIdx >= 0 && rawIdx < len(rawToWireIdx) {
			addTarget(rawToWireIdx[rawIdx])
		}
	}
	if len(messages) >= 2 {
		// Always ensure trailing non-assistant message carries a breakpoint too.
		for k := len(messages) - 1; k >= 0; k-- {
			if messages[k]["role"] == "user" || messages[k]["role"] == "system" {
				addTarget(k)
				break
			}
		}
	}
	// Keep at most 3 message breakpoints (most recent 3) so system[0] + messages <= 4 total.
	if len(msgBreakpointTargets) > 3 {
		msgBreakpointTargets = msgBreakpointTargets[len(msgBreakpointTargets)-3:]
	}
	markedMsgs := 0
	for _, idx := range msgBreakpointTargets {
		if markMsgIdx(idx) {
			markedMsgs++
		}
	}
	// If budget remains (< 3 message breakpoints), mark last tool too (total <= 4).
	if len(tools) > 0 && markedMsgs < 3 {
		tools[len(tools)-1]["cache_control"] = ephemeral
	}

	payload := map[string]any{
		"model":      model,
		"max_tokens": maxTok,
		"stream":     true,
		"system":     []map[string]any{{"type": "text", "text": req.SystemPrompt, "cache_control": ephemeral}},
		"messages":   messages,
	}
	if len(tools) > 0 {
		payload["tools"] = tools
	}

	// Adaptive thinking + output_config.effort (only emitted on models that support thinking;
	// models with ThinkingAlwaysOn reject {type:"disabled"} with HTTP 400 so use effort:"low").
	switch effort {
	case "off", "none":
		if caps.AdaptiveThinking {
			if caps.ThinkingAlwaysOn {
				payload["output_config"] = map[string]any{"effort": "low"}
			} else {
				payload["thinking"] = map[string]any{"type": "disabled"}
			}
		}
	default:
		if caps.AdaptiveThinking {
			payload["thinking"] = map[string]any{"type": "adaptive"}
			outEff := effort
			if outEff == "" {
				outEff = "high"
			}
			payload["output_config"] = map[string]any{"effort": outEff}
		}
	}
	return payload
}

func hasAnthropicAssistantWireBlocks(m TranscriptEntry) bool {
	if m.Text != "" || len(m.ToolCalls) > 0 {
		return true
	}
	for _, tb := range m.TextBlocks {
		if tb.Text != "" {
			return true
		}
	}
	for _, rb := range m.ReasoningBlocks {
		if (rb.Type == "redacted_thinking" && rb.Encrypted != "") || rb.Signature != "" {
			return true
		}
	}
	return false
}

func isCutOffStopReason(stopReason string) bool {
	return stopReason == "max_tokens" || stopReason == "refusal"
}

func (c *ProviderClient) decodeAnthropic(r io.Reader, isSSE bool, onDelta func(string), onActivity func()) (ProviderTurnResponse, error) {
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
			return ProviderTurnResponse{}, classifyAnthropicStreamError(body.Error)
		}
		res := ProviderTurnResponse{
			StopReason:          body.StopReason,
			IncompleteMaxTokens: body.StopReason == "max_tokens",
			Usage:               body.Usage.toUsage(),
		}
		var text strings.Builder
		droppedThinkOrder := math.MaxInt
		for idx, b := range body.Content {
			blockOrd := idx + 1
			switch b.Type {
			case "text":
				if b.Text != "" {
					res.TextBlocks = append(res.TextBlocks, TextBlock{Text: b.Text, BlockOrder: blockOrd})
					text.WriteString(b.Text)
				}
			case "tool_use":
				args, aerr := validateToolArgs(b.Input)
				if aerr != nil {
					if isCutOffStopReason(body.StopReason) {
						res.ToolCalls = append(res.ToolCalls, ToolCall{
							ID: b.ID, Name: b.Name, Arguments: json.RawMessage("{}"),
							BlockOrder: blockOrd, Truncated: true, TruncatedReason: body.StopReason,
						})
						continue
					}
					return ProviderTurnResponse{}, aerr
				}
				res.ToolCalls = append(res.ToolCalls, ToolCall{ID: b.ID, Name: b.Name, Arguments: args, BlockOrder: blockOrd})
			case "thinking":
				if b.Signature != "" && blockOrd < droppedThinkOrder {
					res.ReasoningBlocks = append(res.ReasoningBlocks, ReasoningBlock{
						Type: "thinking", Text: b.Thinking, Signature: b.Signature, BlockOrder: blockOrd,
					})
				} else if blockOrd < droppedThinkOrder {
					droppedThinkOrder = blockOrd
				}
			case "redacted_thinking":
				if b.Data != "" && blockOrd < droppedThinkOrder {
					res.ReasoningBlocks = append(res.ReasoningBlocks, ReasoningBlock{
						Type: "redacted_thinking", Encrypted: b.Data, BlockOrder: blockOrd,
					})
				} else if blockOrd < droppedThinkOrder {
					droppedThinkOrder = blockOrd
				}
			}
		}
		res.AssistantText = text.String()
		return res, nil
	}

	var (
		res             ProviderTurnResponse
		textBuf         strings.Builder
		gate            = newStreamingDeltaGate(c, &textBuf, &res.Redacted, onDelta)
		textBlocks      = make(map[int]*strings.Builder)
		toolBlocks      = make(map[int]*toolAccum)
		thinkBlocks     = make(map[int]*ReasoningBlock)
		textOrder       []int
		toolOrder       []int
		thinkOrder      []int
		activeTextIdx   = -1
		sseMutatedOrder = math.MaxInt
		sawStopEvt      bool
	)
	recordRedaction := func(prevRed, blockIdx int) {
		if gate.redactions > prevRed && blockIdx >= 0 {
			if ord := blockIdx + 1; ord < sseMutatedOrder {
				sseMutatedOrder = ord
			}
		}
	}
	flushActiveText := func() error {
		if activeTextIdx < 0 {
			return nil
		}
		prev := gate.redactions
		idx := activeTextIdx
		err := gate.endBlock()
		recordRedaction(prev, idx)
		activeTextIdx = -1
		return err
	}
	selectTextBlock := func(idx int) error {
		if activeTextIdx == idx {
			return nil
		}
		if err := flushActiveText(); err != nil {
			return err
		}
		if _, seen := textBlocks[idx]; !seen {
			textOrder = append(textOrder, idx)
			textBlocks[idx] = &strings.Builder{}
		}
		activeTextIdx = idx
		gate.blockBuf = textBlocks[idx]
		return nil
	}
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
		// Ignore keepalive/ping frames so stallWatch is keepalive-immune!
		if ev.Type == "ping" || ev.Type == "keepalive" {
			return nil
		}
		if ev.Type == "error" || isNonNullJSON(ev.Error) {
			return classifyAnthropicStreamError(ev.Error)
		}
		if onActivity != nil {
			onActivity()
		}
		switch ev.Type {
		case "message_start":
			if ev.Message != nil {
				res.Usage = ev.Message.Usage.toUsage()
			}
		case "content_block_start":
			if ev.ContentBlock != nil {
				if ev.ContentBlock.Type != "text" && activeTextIdx >= 0 && ev.Index != activeTextIdx {
					if err := flushActiveText(); err != nil {
						return err
					}
				}
				switch ev.ContentBlock.Type {
				case "text":
					if err := selectTextBlock(ev.Index); err != nil {
						return err
					}
				case "tool_use":
					if _, seen := toolBlocks[ev.Index]; !seen {
						toolOrder = append(toolOrder, ev.Index)
					}
					toolBlocks[ev.Index] = &toolAccum{id: ev.ContentBlock.ID, name: ev.ContentBlock.Name}
				case "thinking":
					if _, seen := thinkBlocks[ev.Index]; !seen {
						thinkOrder = append(thinkOrder, ev.Index)
					}
					thinkBlocks[ev.Index] = &ReasoningBlock{Type: "thinking", BlockOrder: ev.Index + 1}
				case "redacted_thinking":
					if _, seen := thinkBlocks[ev.Index]; !seen {
						thinkOrder = append(thinkOrder, ev.Index)
					}
					thinkBlocks[ev.Index] = &ReasoningBlock{Type: "redacted_thinking", Encrypted: ev.ContentBlock.Data, BlockOrder: ev.Index + 1}
				}
			}
		case "content_block_delta":
			if ev.Delta != nil {
				switch ev.Delta.Type {
				case "text_delta":
					if err := selectTextBlock(ev.Index); err != nil {
						return err
					}
					prev := gate.redactions
					if err := gate.Push(ev.Delta.Text); err != nil {
						return err
					}
					recordRedaction(prev, ev.Index)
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
		case "content_block_stop":
			if ev.Index == activeTextIdx {
				if err := flushActiveText(); err != nil {
					return err
				}
			}
		case "message_delta":
			if ev.Delta != nil && ev.Delta.StopReason != "" {
				res.StopReason = ev.Delta.StopReason
				sawStopEvt = true
			}
			if ev.Usage != nil && ev.Usage.OutputTokens > 0 {
				res.Usage.OutputTokens = ev.Usage.OutputTokens
			}
		case "message_stop":
			sawStopEvt = true
		}
		return nil
	})
	if err != nil {
		return ProviderTurnResponse{}, err
	}
	if err := flushActiveText(); err != nil {
		return ProviderTurnResponse{}, err
	}
	for _, idx := range textOrder {
		if s := textBlocks[idx].String(); s != "" {
			res.TextBlocks = append(res.TextBlocks, TextBlock{Text: s, BlockOrder: idx + 1})
		}
	}
	res.AssistantText = textBuf.String()
	res.IncompleteMaxTokens = res.StopReason == "max_tokens"

	for _, idx := range toolOrder {
		acc := toolBlocks[idx]
		args, aerr := validateToolArgs([]byte(acc.args.String()))
		if aerr != nil {
			if isCutOffStopReason(res.StopReason) {
				res.ToolCalls = append(res.ToolCalls, ToolCall{
					ID: acc.id, Name: acc.name, Arguments: json.RawMessage("{}"),
					BlockOrder: idx + 1, Truncated: true, TruncatedReason: res.StopReason,
				})
				continue
			}
			return ProviderTurnResponse{}, aerr
		}
		res.ToolCalls = append(res.ToolCalls, ToolCall{ID: acc.id, Name: acc.name, Arguments: args, BlockOrder: idx + 1})
	}
	for _, idx := range thinkOrder {
		tb := thinkBlocks[idx]
		if tb.BlockOrder >= sseMutatedOrder {
			continue
		}
		switch {
		case tb.Type == "redacted_thinking" && tb.Encrypted != "":
			res.ReasoningBlocks = append(res.ReasoningBlocks, *tb)
		case tb.Type == "thinking" && tb.Signature != "":
			res.ReasoningBlocks = append(res.ReasoningBlocks, *tb)
		case tb.BlockOrder < sseMutatedOrder:
			sseMutatedOrder = tb.BlockOrder
		}
	}
	if !sawStopEvt && res.StopReason == "" {
		return ProviderTurnResponse{}, &retryableStreamError{
			reason: "missing_stop_reason",
			cause:  security.UpstreamFailedError("anthropic sse stream ended without stop_reason"),
		}
	}
	if res.StopReason == "" {
		res.StopReason = "end_turn"
	}
	return res, nil
}

func classifyAnthropicStreamError(errRaw json.RawMessage) error {
	var parsed struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(errRaw, &parsed)
	if looksLikeContextOverflowBody(errRaw) {
		return &ProviderOverflowError{StatusCode: http.StatusRequestEntityTooLarge}
	}
	switch strings.ToLower(strings.TrimSpace(parsed.Type)) {
	case "overloaded_error", "rate_limit_error", "api_error":
		return &retryableStreamError{
			reason: parsed.Type,
			cause:  security.UpstreamFailedError("anthropic sse stream reported transient error"),
		}
	default:
		return security.UpstreamFailedError("anthropic sse stream reported error")
	}
}

// --- OpenAI /v1/responses (session_id header, prompt_cache_key, store:false, encrypted reasoning, strip replay IDs) ---

func buildOpenAIResponsesRequest(model string, caps ModelCapabilities, effort string, req ProviderTurnRequest) map[string]any {
	tools := make([]map[string]any, 0, len(req.Tools))
	for _, td := range req.Tools {
		tools = append(tools, map[string]any{"type": "function", "name": td.Name, "description": td.Description, "parameters": td.InputSchema})
	}
	input := make([]map[string]any, 0, len(req.Messages))
	for _, m := range req.Messages {
		switch m.Role {
		case "assistant":
			// Strip any replay item "id" fields and filter unsigned/cut-off reasoning items!
			// OpenAI /v1/responses strictly requires "summary": [] on replayed reasoning input items.
			for _, rb := range m.ReasoningBlocks {
				if rb.Encrypted != "" {
					input = append(input, map[string]any{"type": "reasoning", "summary": []any{}, "encrypted_content": rb.Encrypted})
				}
			}
			if m.Text != "" {
				input = append(input, map[string]any{
					"type": "message", "role": "assistant",
					"content": []map[string]any{{"type": "output_text", "text": m.Text}},
				})
			}
			for _, tc := range m.ToolCalls {
				input = append(input, map[string]any{"type": "function_call", "call_id": tc.ID, "name": tc.Name, "arguments": string(tc.Arguments)})
			}
		case "tool_result":
			input = append(input, map[string]any{"type": "function_call_output", "call_id": m.ToolCallID, "output": m.Text})
		case "system":
			input = append(input, map[string]any{
				"type": "message", "role": "developer",
				"content": []map[string]any{{"type": "input_text", "text": m.Text}},
			})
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
		"model":               model,
		"instructions":        req.SystemPrompt,
		"input":               input,
		"stream":              true,
		"store":               false,
		"parallel_tool_calls": true,
		"prompt_cache_key":    "oap-native-" + req.SessionID,
		"max_output_tokens":   effectiveMaxOutputTokens(req.MaxTokens, caps),
	}
	if effort != "off" && effort != "none" && (caps.AdaptiveThinking || effort != "") {
		eff := effort
		switch eff {
		case "", "max":
			eff = "high"
		}
		payload["include"] = []string{"reasoning.encrypted_content"}
		payload["reasoning"] = map[string]any{"effort": eff}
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

func (c *ProviderClient) decodeOpenAIResponses(r io.Reader, isSSE bool, onDelta func(string), onActivity func()) (ProviderTurnResponse, error) {
	if !isSSE {
		raw, err := readBoundedBody(r, c.canary)
		if err != nil {
			return ProviderTurnResponse{}, err
		}
		var body struct {
			Status            string                   `json:"status"`
			Error             json.RawMessage          `json:"error"`
			IncompleteDetails *struct{ Reason string } `json:"incomplete_details"`
			Output            []openAIResponseItemWire `json:"output"`
			Usage             *openAIUsageWire         `json:"usage"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return ProviderTurnResponse{}, security.UpstreamFailedError("malformed openai responses json")
		}
		if isNonNullJSON(body.Error) || body.Status == "failed" {
			if looksLikeContextOverflowBody(body.Error) || looksLikeContextOverflowBody(raw) {
				return ProviderTurnResponse{}, &ProviderOverflowError{StatusCode: http.StatusRequestEntityTooLarge}
			}
			return ProviderTurnResponse{}, security.UpstreamFailedError("openai responses json reported failure")
		}
		isMaxTokIncomplete := body.Status == "incomplete" && body.IncompleteDetails != nil && body.IncompleteDetails.Reason == "max_output_tokens"
		if body.Status == "incomplete" && !isMaxTokIncomplete {
			return ProviderTurnResponse{}, security.UpstreamFailedError("openai responses json reported failure")
		}
		res := ProviderTurnResponse{StopReason: body.Status, IncompleteMaxTokens: isMaxTokIncomplete}
		if isMaxTokIncomplete {
			res.StopReason = "max_tokens"
		}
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
					if isMaxTokIncomplete {
						res.ToolCalls = append(res.ToolCalls, ToolCall{
							ID: item.CallID, Name: item.Name, Arguments: json.RawMessage("{}"),
							Truncated: true, TruncatedReason: "max_tokens",
						})
						continue
					}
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
		res          ProviderTurnResponse
		textBuf      strings.Builder
		gate         = newStreamingDeltaGate(c, &textBuf, &res.Redacted, onDelta)
		fnByItem     = make(map[string]*toolAccum)
		fnOrder      []string
		sawCompleted bool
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
				Status            string                   `json:"status"`
				Error             json.RawMessage          `json:"error"`
				IncompleteDetails *struct{ Reason string } `json:"incomplete_details"`
				Usage             *openAIUsageWire         `json:"usage"`
			} `json:"response"`
		}
		if !decodeJSON(data, &ev) {
			return nil
		}
		if ev.Type == "ping" || ev.Type == "keepalive" || ev.Type == "" {
			return nil
		}
		if isNonNullJSON(ev.Error) {
			if looksLikeContextOverflowBody(ev.Error) {
				return &ProviderOverflowError{StatusCode: http.StatusRequestEntityTooLarge}
			}
			return security.UpstreamFailedError("openai responses sse stream reported failure")
		}
		switch ev.Type {
		case "error", "response.failed":
			if (ev.Response != nil && isNonNullJSON(ev.Response.Error) && looksLikeContextOverflowBody(ev.Response.Error)) ||
				looksLikeContextOverflowBody(data) {
				return &ProviderOverflowError{StatusCode: http.StatusRequestEntityTooLarge}
			}
			return security.UpstreamFailedError("openai responses sse stream reported failure")
		case "response.incomplete":
			if ev.Response != nil && ev.Response.IncompleteDetails != nil && ev.Response.IncompleteDetails.Reason == "max_output_tokens" {
				if onActivity != nil {
					onActivity()
				}
				res.StopReason = "max_tokens"
				res.IncompleteMaxTokens = true
				sawCompleted = true
				if ev.Response.Usage != nil {
					res.Usage = ev.Response.Usage.toUsage()
				}
				return nil
			}
			return security.UpstreamFailedError("openai responses sse stream reported failure")
		}
		if onActivity != nil {
			onActivity()
		}
		switch ev.Type {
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
			sawCompleted = true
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
			if res.IncompleteMaxTokens {
				res.ToolCalls = append(res.ToolCalls, ToolCall{
					ID: acc.id, Name: acc.name, Arguments: json.RawMessage("{}"),
					Truncated: true, TruncatedReason: "max_tokens",
				})
				continue
			}
			return ProviderTurnResponse{}, aerr
		}
		res.ToolCalls = append(res.ToolCalls, ToolCall{ID: acc.id, Name: acc.name, Arguments: args})
	}
	if !sawCompleted && res.StopReason == "" {
		return ProviderTurnResponse{}, &retryableStreamError{
			reason: "missing_response_completed",
			cause:  security.UpstreamFailedError("openai responses sse stream ended without completion"),
		}
	}
	if res.StopReason == "" {
		res.StopReason = "completed"
	}
	return res, nil
}

// --- Gemini streamGenerateContent / generateContent (with thinkingConfig) ---

func buildGeminiRequest(model string, caps ModelCapabilities, effort string, req ProviderTurnRequest) map[string]any {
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
				part := map[string]any{"functionCall": map[string]any{"name": tc.Name, "args": args}}
				if tc.ThoughtSignature != "" {
					part["thoughtSignature"] = tc.ThoughtSignature
				}
				parts = append(parts, part)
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

	genCfg := map[string]any{
		"maxOutputTokens": effectiveMaxOutputTokens(req.MaxTokens, caps),
	}
	slug := normalizeModelSlug(model)
	isGemini34 := strings.HasPrefix(slug, "gemini-3") || strings.HasPrefix(slug, "gemini-4")
	switch effort {
	case "off", "none":
		// Gemini 2.5 Pro, Gemini 3/4, and non-thinking models (e.g. gemini-2.0-flash, gemini-1.5-*)
		// reject thinkingBudget: 0 with HTTP 400; only emit on Gemini 2.5 Flash/Lite.
		if caps.AdaptiveThinking && !isGemini34 && !strings.HasPrefix(slug, "gemini-2.5-pro") {
			genCfg["thinkingConfig"] = map[string]any{"thinkingBudget": 0}
		}
	default:
		if caps.AdaptiveThinking || effort != "" {
			tc := map[string]any{"includeThoughts": true}
			if isGemini34 {
				lvl := strings.ToUpper(effort)
				switch lvl {
				case "", "MAX":
					lvl = "HIGH"
				}
				tc["thinkingLevel"] = lvl
			} else {
				budget := 8192
				switch effort {
				case "low":
					budget = 2048
				case "medium":
					budget = 8192
				case "high", "max":
					budget = 16384
				}
				tc["thinkingBudget"] = budget
			}
			genCfg["thinkingConfig"] = tc
		}
	}

	payload := map[string]any{
		"systemInstruction": map[string]any{"parts": []map[string]any{{"text": req.SystemPrompt}}},
		"contents":          contents,
		"generationConfig":  genCfg,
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

func (c *ProviderClient) decodeGemini(r io.Reader, isSSE bool, onDelta func(string), onActivity func()) (ProviderTurnResponse, error) {
	var (
		res     ProviderTurnResponse
		textBuf strings.Builder
	)
	if !isSSE {
		raw, err := readBoundedBody(r, c.canary)
		if err != nil {
			return ProviderTurnResponse{}, err
		}
		gate := newStreamingDeltaGate(c, &textBuf, &res.Redacted, nil)
		if err := mergeGeminiChunk(raw, true, &res, gate, &c.nextSynthCallID, nil); err != nil {
			return ProviderTurnResponse{}, err
		}
		if err := gate.Flush(); err != nil {
			return ProviderTurnResponse{}, err
		}
		res.AssistantText = textBuf.String()
		res.IncompleteMaxTokens = res.StopReason == "MAX_TOKENS"
		return res, nil
	}
	gate := newStreamingDeltaGate(c, &textBuf, &res.Redacted, onDelta)
	err := readSSEDataLines(r, c.canary, func(data []byte) error {
		if _, fatal := c.checkChunkSecurity(data); fatal != nil {
			return fatal
		}
		return mergeGeminiChunk(data, false, &res, gate, &c.nextSynthCallID, onActivity)
	})
	if err != nil {
		return ProviderTurnResponse{}, err
	}
	if err := gate.Flush(); err != nil {
		return ProviderTurnResponse{}, err
	}
	res.AssistantText = textBuf.String()
	res.IncompleteMaxTokens = res.StopReason == "MAX_TOKENS"
	if res.StopReason == "" {
		return ProviderTurnResponse{}, &retryableStreamError{
			reason: "missing_finish_reason",
			cause:  security.UpstreamFailedError("gemini sse stream ended without finishReason"),
		}
	}
	return res, nil
}

func mergeGeminiChunk(raw []byte, strictJSON bool, res *ProviderTurnResponse, gate *streamingDeltaGate, callSeq *atomic.Int64, onActivity func()) error {
	var chunk struct {
		Error      json.RawMessage `json:"error"`
		Candidates []struct {
			FinishReason string `json:"finishReason"`
			Content      struct {
				Parts []struct {
					Text             string `json:"text"`
					Thought          bool   `json:"thought"`
					ThoughtSignature string `json:"thoughtSignature"`
					FunctionCall     *struct {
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
		if looksLikeContextOverflowBody(chunk.Error) {
			return &ProviderOverflowError{StatusCode: http.StatusRequestEntityTooLarge}
		}
		return security.UpstreamFailedError("gemini stream reported error")
	}
	if onActivity != nil && (len(chunk.Candidates) > 0 || chunk.UsageMetadata != nil) {
		onActivity()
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
				seq := callSeq.Add(1)
				res.ToolCalls = append(res.ToolCalls, ToolCall{
					ID:               fmt.Sprintf("gem-call-%d", seq),
					Name:             p.FunctionCall.Name,
					Arguments:        args,
					ThoughtSignature: p.ThoughtSignature,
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

func buildOpenAICompatRequest(model string, caps ModelCapabilities, req ProviderTurnRequest) map[string]any {
	msgs := make([]map[string]any, 0, len(req.Messages)+1)
	msgs = append(msgs, map[string]any{"role": "system", "content": req.SystemPrompt})
	for _, m := range req.Messages {
		switch m.Role {
		case "assistant":
			if m.Text == "" && len(m.ToolCalls) == 0 {
				continue
			}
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
		"model":          model,
		"messages":       msgs,
		"max_tokens":     effectiveMaxOutputTokens(req.MaxTokens, caps),
		"stream":         true,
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

func (c *ProviderClient) decodeOpenAICompat(r io.Reader, isSSE bool, onDelta func(string), onActivity func()) (ProviderTurnResponse, error) {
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
			if looksLikeContextOverflowBody(body.Error) {
				return ProviderTurnResponse{}, &ProviderOverflowError{StatusCode: http.StatusRequestEntityTooLarge}
			}
			return ProviderTurnResponse{}, security.UpstreamFailedError("openai-compat json response reported error")
		}
		var res ProviderTurnResponse
		if len(body.Choices) > 0 {
			ch := body.Choices[0]
			res.StopReason = ch.FinishReason
			res.IncompleteMaxTokens = ch.FinishReason == "length"
			res.AssistantText = ch.Message.Content
			for _, tc := range ch.Message.ToolCalls {
				args, aerr := validateToolArgs([]byte(tc.Function.Arguments))
				if aerr != nil {
					if ch.FinishReason == "length" {
						id := firstNonEmpty(tc.ID, fmt.Sprintf("compat-call-%d", c.nextSynthCallID.Add(1)))
						res.ToolCalls = append(res.ToolCalls, ToolCall{
							ID: id, Name: tc.Function.Name, Arguments: json.RawMessage("{}"),
							Truncated: true, TruncatedReason: "max_tokens",
						})
						continue
					}
					return ProviderTurnResponse{}, aerr
				}
				id := firstNonEmpty(tc.ID, fmt.Sprintf("compat-call-%d", c.nextSynthCallID.Add(1)))
				res.ToolCalls = append(res.ToolCalls, ToolCall{ID: id, Name: tc.Function.Name, Arguments: args})
			}
		}
		if body.Usage != nil {
			res.Usage = body.Usage.toUsage()
		}
		return res, nil
	}

	var (
		res             ProviderTurnResponse
		textBuf         strings.Builder
		gate            = newStreamingDeltaGate(c, &textBuf, &res.Redacted, onDelta)
		tcByIdx         = make(map[int]*toolAccum)
		tcOrder         []int
		sawDoneOrFinish bool
	)
	err := readSSEDataLines(r, c.canary, func(data []byte) error {
		if bytes.Equal(bytes.TrimSpace(data), []byte("[DONE]")) {
			sawDoneOrFinish = true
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
			if looksLikeContextOverflowBody(ev.Error) {
				return &ProviderOverflowError{StatusCode: http.StatusRequestEntityTooLarge}
			}
			return security.UpstreamFailedError("openai-compat sse stream reported error")
		}
		if onActivity != nil && (len(ev.Choices) > 0 || ev.Usage != nil) {
			onActivity()
		}
		for _, ch := range ev.Choices {
			if ch.FinishReason != "" {
				res.StopReason = ch.FinishReason
				sawDoneOrFinish = true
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
	res.IncompleteMaxTokens = res.StopReason == "length"
	sort.Ints(tcOrder)
	for _, idx := range tcOrder {
		acc := tcByIdx[idx]
		args, aerr := validateToolArgs([]byte(acc.args.String()))
		if aerr != nil {
			if res.IncompleteMaxTokens {
				res.ToolCalls = append(res.ToolCalls, ToolCall{
					ID: firstNonEmpty(acc.id, fmt.Sprintf("compat-call-%d", c.nextSynthCallID.Add(1))), Name: acc.name,
					Arguments: json.RawMessage("{}"), Truncated: true, TruncatedReason: "max_tokens",
				})
				continue
			}
			return ProviderTurnResponse{}, aerr
		}
		res.ToolCalls = append(res.ToolCalls, ToolCall{
			ID:        firstNonEmpty(acc.id, fmt.Sprintf("compat-call-%d", c.nextSynthCallID.Add(1))),
			Name:      acc.name,
			Arguments: args,
		})
	}
	if !sawDoneOrFinish && res.StopReason == "" {
		return ProviderTurnResponse{}, &retryableStreamError{
			reason: "missing_finish_reason",
			cause:  security.UpstreamFailedError("openai-compat sse stream ended prematurely without finish_reason or [DONE]"),
		}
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
	blockBuf     *strings.Builder
	redacted     *bool
	redactions   int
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
	if g.blockBuf != nil {
		g.blockBuf.WriteString(chunk)
	}
	if g.onDelta != nil {
		g.onDelta(chunk)
	}
}

func (g *streamingDeltaGate) endBlock() error {
	err := g.Flush()
	g.suppressLine = false
	g.blockBuf = nil
	return err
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
		g.redactions++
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
		g.redactions++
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
	scanBufferedCanary := func(extra []byte) error {
		if canary == nil {
			return nil
		}
		if dataBuf.Len() > 0 {
			if cerr := canary.Scan(dataBuf.Bytes()); cerr != nil {
				return cerr
			}
		}
		if len(extra) > 0 {
			if cerr := canary.Scan(extra); cerr != nil {
				return cerr
			}
		}
		return nil
	}
	for {
		line, err := br.ReadSlice('\n')
		if lr.N <= 0 {
			if cerr := scanBufferedCanary(line); cerr != nil {
				return cerr
			}
			return security.UpstreamFailedError("provider sse stream exceeded maximum size")
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			if cerr := scanBufferedCanary(line); cerr != nil {
				return cerr
			}
			return security.UpstreamFailedError("provider sse line exceeded maximum size")
		}
		trimmed := bytes.TrimRight(line, "\r\n")
		switch {
		case len(trimmed) == 0:
			if ferr := flush(); ferr != nil {
				return ferr
			}
		case bytes.HasPrefix(trimmed, []byte(":")):
			// SSE comment / keepalive ping line — intentionally ignored by stall watchdog.
		case bytes.HasPrefix(trimmed, []byte("data:")):
			val := bytes.TrimSpace(trimmed[len("data:"):])
			if dataBuf.Len()+len(val)+1 > maxSSELineBytes {
				if cerr := scanBufferedCanary(val); cerr != nil {
					return cerr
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
			if cerr := scanBufferedCanary(line); cerr != nil {
				return cerr
			}
			return &retryableStreamError{
				reason: "sse_read_interrupted",
				cause:  security.UpstreamFailedError("provider sse stream interrupted"),
			}
		}
	}
}

func readBoundedBody(r io.Reader, canary *security.Canary) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxProviderResponseBytes+1))
	if canary != nil && len(raw) > 0 {
		if cerr := canary.Scan(raw); cerr != nil {
			return nil, cerr
		}
	}
	if err != nil {
		return nil, &retryableStreamError{
			reason: "body_read_error",
			cause:  security.UpstreamFailedError("cannot read provider response body"),
		}
	}
	if len(raw) > maxProviderResponseBytes {
		return nil, security.UpstreamFailedError("provider response exceeded size limit")
	}
	return raw, nil
}

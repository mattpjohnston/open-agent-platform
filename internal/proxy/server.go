package proxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// DefaultPlaceholderToken is the dummy token injected inside credential-free containers
// and swapped for real host credentials by the host UDS proxy.
const DefaultPlaceholderToken = "oap-placeholder-token"

const (
	defaultSocketMode      = os.FileMode(0o600)
	maxUsageCaptureBytes   = 1 << 20
	maxSSETailCaptureBytes = maxUsageCaptureBytes
)

// CostEstimator optionally overrides per-request USD cost estimation on a proxy Server.
type CostEstimator func(provider string, u Usage) float64

// ServerConfig configures the host Unix domain socket inference proxy.
type ServerConfig struct {
	SocketPath            string
	SocketMode            os.FileMode
	Registry              *Registry
	PlaceholderToken      string
	Breaker               *Breaker
	AuditLog              *security.AuditLog
	Backstop              *security.SecretBackstop
	UpstreamTimeout       time.Duration
	ResponseHeaderTimeout time.Duration
	Transport             http.RoundTripper
	CostEstimator         CostEstimator
	PricingEstimator      *PricingEstimator
	MCP                   *MCPProxy
	UpstreamSocketPath    string
	ProviderKinds         map[string]string
	Canary                *security.Canary
}

// Server listens on a host Unix domain socket, validates container placeholder tokens
// and provider path allowlists, injects real credentials strictly on the host, and
// streams responses without leaking secrets.
type Server struct {
	cfg              ServerConfig
	httpServer       *http.Server
	client           *http.Client
	backstop         *security.SecretBackstop
	breaker          *Breaker
	costEstimator    CostEstimator
	pricingEstimator *PricingEstimator
	baseCtx          context.Context
	baseCancel       context.CancelFunc

	mu       sync.Mutex
	listener net.Listener
	started  bool
	usageMu  sync.Mutex
	usage    domain.UsageSummary
}

// ValidateProviderKinds validates and normalizes credential-free provider parser kinds
// (anthropic, gemini, or openai) used when forwarding traffic over an upstream proxy socket.
func ValidateProviderKinds(raw map[string]string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		name := strings.ToLower(strings.TrimSpace(k))
		if !validProviderNameRe.MatchString(name) {
			return nil, security.InvalidInputError("invalid provider name in provider-kinds mapping")
		}
		kind := strings.ToLower(strings.TrimSpace(v))
		switch kind {
		case "anthropic", "gemini", "openai":
		default:
			return nil, security.InvalidInputError("provider kind must be anthropic, gemini, or openai")
		}
		if prev, exists := out[name]; exists && prev != kind {
			return nil, security.InvalidInputError("conflicting provider-kinds mapping")
		}
		out[name] = kind
	}
	return out, nil
}

// NewServer validates cfg and constructs a host UDS Server without opening sockets yet.
func NewServer(cfg ServerConfig) (*Server, error) {
	sockPath := strings.TrimSpace(cfg.SocketPath)
	if sockPath == "" {
		return nil, security.InvalidInputError("proxy socket path must not be empty")
	}
	if len(sockPath) > MaxUnixSocketPathLen {
		return nil, security.InvalidInputError("proxy socket path exceeds unix socket limit")
	}
	cfg.SocketPath = sockPath
	upstreamSock := strings.TrimSpace(cfg.UpstreamSocketPath)
	if upstreamSock != "" && len(upstreamSock) > MaxUnixSocketPathLen {
		return nil, security.InvalidInputError("upstream proxy socket path exceeds unix socket limit")
	}
	cfg.UpstreamSocketPath = upstreamSock
	if len(cfg.ProviderKinds) > 0 {
		normalizedKinds, kerr := ValidateProviderKinds(cfg.ProviderKinds)
		if kerr != nil {
			return nil, kerr
		}
		cfg.ProviderKinds = normalizedKinds
	}
	if cfg.Registry == nil && cfg.MCP == nil && upstreamSock == "" {
		return nil, security.InvalidInputError("proxy provider registry must not be nil")
	}
	if cfg.Registry == nil {
		cfg.Registry = NewRegistry()
	}
	if strings.TrimSpace(cfg.PlaceholderToken) == "" {
		cfg.PlaceholderToken = DefaultPlaceholderToken
	}
	if cfg.SocketMode == 0 {
		cfg.SocketMode = defaultSocketMode
	}
	if cfg.UpstreamTimeout < 0 {
		return nil, security.InvalidInputError("upstream timeout must be non-negative")
	}
	if cfg.ResponseHeaderTimeout < 0 {
		return nil, security.InvalidInputError("response header timeout must be non-negative")
	}
	if cfg.Backstop == nil {
		cfg.Backstop = security.NewSecretBackstop()
	}
	breaker := cfg.Breaker
	if breaker == nil {
		var err error
		breaker, err = NewBreaker(domain.RunModeCraft, BreakerConfig{})
		if err != nil {
			return nil, err
		}
	}
	pricingEst := cfg.PricingEstimator
	if pricingEst == nil {
		pricingEst = &PricingEstimator{}
	}

	transport := cfg.Transport
	if transport == nil {
		if upstreamSock != "" {
			transport = &http.Transport{
				DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{
						Timeout:   30 * time.Second,
						KeepAlive: 30 * time.Second,
					}).DialContext(dialCtx, "unix", upstreamSock)
				},
				ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
				IdleConnTimeout:       90 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
			}
		} else {
			transport = &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout:   30 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				TLSHandshakeTimeout:   30 * time.Second,
				ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
				IdleConnTimeout:       90 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
			}
		}
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	srv := &Server{
		cfg:              cfg,
		backstop:         cfg.Backstop,
		breaker:          breaker,
		costEstimator:    cfg.CostEstimator,
		pricingEstimator: pricingEst,
		baseCtx:          baseCtx,
		baseCancel:       baseCancel,
		client: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				// Never follow upstream HTTP redirects so allowlisted origins cannot pivot via 3xx SSRF.
				return http.ErrUseLastResponse
			},
		},
	}
	srv.httpServer = &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 15 * time.Second,
		BaseContext: func(net.Listener) context.Context {
			return srv.baseCtx
		},
	}
	return srv, nil
}

// Start binds the Unix domain socket and serves requests until ctx is cancelled or Shutdown is called.
func (s *Server) Start(ctx context.Context) error {
	errCh, err := s.startListener()
	if err != nil {
		return err
	}

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Shutdown(shutCtx)
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		s.cleanupSocket()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// ListenAndServeInBackground starts the UDS listener synchronously so callers know the
// socket is ready immediately, returning a wait function for graceful shutdown.
func (s *Server) ListenAndServeInBackground() (wait func() error, err error) {
	errCh, err := s.startListener()
	if err != nil {
		return nil, err
	}
	return func() error {
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}, nil
}

func (s *Server) startListener() (<-chan error, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil, security.InvalidInputError("proxy server already started")
	}
	ln, err := s.listenUnix()
	if err != nil {
		return nil, err
	}
	s.listener = ln
	s.started = true

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.httpServer.Serve(ln)
	}()
	return errCh, nil
}

// Addr returns the bound Unix socket path if listening.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Shutdown gracefully stops the proxy server, forces active stream teardown if the
// deadline expires, and removes its Unix socket file.
func (s *Server) Shutdown(ctx context.Context) error {
	s.baseCancel()
	err := s.httpServer.Shutdown(ctx)
	if err != nil {
		if closeErr := s.httpServer.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}
	s.client.CloseIdleConnections()
	s.cleanupSocket()
	return err
}

func (s *Server) listenUnix() (net.Listener, error) {
	sockPath := s.cfg.SocketPath
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o750); err != nil {
		return nil, security.InvalidInputError("cannot prepare socket directory")
	}
	if info, err := os.Lstat(sockPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, security.InvalidInputError("existing path at socket location is not a socket")
		}
		if rmErr := os.Remove(sockPath); rmErr != nil {
			return nil, security.InvalidInputError("cannot remove stale proxy socket")
		}
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sockPath)
	if err != nil {
		return nil, security.InvalidInputError("cannot listen on unix socket")
	}
	if err := os.Chmod(sockPath, s.cfg.SocketMode); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, security.InvalidInputError("cannot set socket permissions")
	}
	return ln, nil
}

func (s *Server) cleanupSocket() {
	if info, err := os.Lstat(s.cfg.SocketPath); err == nil && info.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(s.cfg.SocketPath)
	}
}

// ServeHTTP enforces path traversal checks, provider routing, placeholder auth,
// path allowlists, chore-mode circuit breakers, credential injection, and secret-scrubbed streaming.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath := rawPathBeforeQuery(r)
	if hasUnsafePathSyntax(rawPath) || hasUnsafePathSyntax(r.URL.Path) {
		s.writeErrorAndAudit(w, http.StatusForbidden, "path_denied", "unsafe request path", "", "", "deny")
		return
	}

	// Route and allowlist against the decoded path after verifying wire syntax is safe
	// (so safe encodings such as %3A pass without double-encoding upstream).
	routePath := r.URL.Path
	if routePath == "" {
		routePath = rawPath
	}
	if s.cfg.UpstreamSocketPath != "" {
		s.serveUnixForward(w, r, routePath)
		return
	}
	if routePath == "/mcp" || strings.HasPrefix(routePath, "/mcp/") {
		if s.cfg.MCP == nil {
			s.writeErrorAndAudit(w, http.StatusNotFound, "mcp_not_configured", "mcp proxy is not configured", "mcp", routePath, "deny")
			return
		}
		if !s.validPlaceholder(r, nil) {
			s.writeErrorAndAudit(w, http.StatusUnauthorized, "unauthorized", "invalid or missing placeholder token", "mcp", routePath, "deny")
			return
		}
		if err := s.breaker.Allow(); err != nil {
			s.writeErrorAndAudit(w, http.StatusTooManyRequests, "circuit_tripped", "chore mode circuit breaker tripped", "mcp", routePath, "deny")
			return
		}
		s.cfg.MCP.ServeHTTP(w, r.WithContext(withMCPPlaceholderValidated(r.Context())))
		return
	}
	providerName, upstreamPath, ok := splitProviderPath(routePath)
	if !ok {
		s.writeErrorAndAudit(w, http.StatusNotFound, "provider_not_found", "missing provider route", "", "", "deny")
		return
	}

	prov, found := s.cfg.Registry.Get(providerName)
	if !found {
		s.writeErrorAndAudit(w, http.StatusNotFound, "provider_not_found", "unknown provider", "[UNKNOWN_PROVIDER]", upstreamPath, "deny")
		return
	}

	if !s.validPlaceholder(r, prov) {
		s.writeErrorAndAudit(w, http.StatusUnauthorized, "unauthorized", "invalid or missing placeholder token", providerName, upstreamPath, "deny")
		return
	}

	if !prov.AllowedPath(r.Method, upstreamPath) {
		s.writeErrorAndAudit(w, http.StatusForbidden, "path_denied", "provider path is not allowlisted", providerName, upstreamPath, "deny")
		return
	}

	if err := s.breaker.Allow(); err != nil {
		s.writeErrorAndAudit(w, http.StatusTooManyRequests, "circuit_tripped", "chore mode circuit breaker tripped", providerName, upstreamPath, "deny")
		return
	}

	reqCtx := r.Context()
	reqTimeout := s.cfg.UpstreamTimeout
	if rem := s.breaker.RemainingDuration(); rem > 0 && (reqTimeout <= 0 || rem < reqTimeout) {
		reqTimeout = rem
	}
	if reqTimeout > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(reqCtx, reqTimeout)
		defer cancel()
	}

	outReq := r.Clone(reqCtx)
	outReq.RequestURI = ""
	outReq.URL = cloneURL(r.URL)
	outReq.URL.Path = upstreamPath
	outReq.URL.RawPath = ""
	stripClientCredentials(outReq, prov)

	preRewriteHeaders := snapshotHeaders(outReq.Header)
	if err := prov.Rewrite(reqCtx, outReq); err != nil {
		switch {
		case errors.Is(err, security.ErrPluginFailed):
			s.writeErrorAndAudit(w, http.StatusBadGateway, "plugin_failed", "external auth signer failed", providerName, upstreamPath, "error")
		case errors.Is(err, security.ErrUnauthorized):
			s.writeErrorAndAudit(w, http.StatusBadGateway, "upstream_auth_unconfigured", "host provider credential is unavailable", providerName, upstreamPath, "error")
		default:
			s.writeErrorAndAudit(w, http.StatusBadGateway, "upstream_rewrite_failed", "cannot prepare upstream request", providerName, upstreamPath, "error")
		}
		return
	}

	defer closeBodyQuietly(outReq.Body)
	secrets := collectScrubSecrets(prov, preRewriteHeaders, outReq.Header)
	releaseSignSlot := detachDeferredRelease(outReq.Body)

	resp, err := func() (*http.Response, error) {
		defer releaseSignSlot()
		return s.client.Do(outReq) //nolint:gosec // intentional proxy forwarding to configured provider origin (2026-12-08)
	}()
	if err != nil {
		if isTimeoutErr(err) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			s.writeErrorAndAudit(w, http.StatusGatewayTimeout, "upstream_timeout", "upstream request timed out", providerName, upstreamPath, "error")
			return
		}
		s.writeErrorAndAudit(w, http.StatusBadGateway, "upstream_failed", "upstream request failed", providerName, upstreamPath, "error")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody {
		// Prevent net/http chunkWriter.writeHeader from draining/closing r.Body
		// out from under Transport's writeLoop when upstream replies early.
		_ = http.NewResponseController(w).EnableFullDuplex()
	}

	copySafeResponseHeaders(w.Header(), resp.Header, secrets, s.backstop)
	w.WriteHeader(resp.StatusCode)

	isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	var (
		streamReadErr  error
		clientWriteErr error
	)
	sw := newScrubbingFlushWriter(w, secrets)
	if ferr := sw.Flush(); ferr != nil {
		clientWriteErr = ferr
	}
	capture := newUsageCapture(isSSE)

	if clientWriteErr == nil {
		buf := make([]byte, 32*1024)
		for {
			n, readErr := resp.Body.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				capture.Write(chunk)
				if _, werr := sw.Write(chunk); werr != nil {
					clientWriteErr = werr
					break
				}
			}
			if readErr != nil {
				if !errors.Is(readErr, io.EOF) {
					streamReadErr = readErr
				}
				break
			}
		}
	}
	if streamReadErr == nil && clientWriteErr == nil {
		if ferr := sw.Flush(); ferr != nil {
			clientWriteErr = ferr
		}
	}

	capturedBytes, incompleteSSE := capture.Result()
	usage, uerr := prov.ParseUsage(capturedBytes)
	s.accountObservedUsage(providerName, r.Method, upstreamPath, resp.StatusCode, usage, uerr, streamReadErr != nil || incompleteSSE)

	switch {
	case streamReadErr != nil:
		s.recordAudit(providerName, upstreamPath, resp.StatusCode, "error", "upstream_stream_failed")
		if r.Context().Value(http.ServerContextKey) != nil {
			// Abort downstream chunked framing so clients observe an error rather than
			// a clean 200 EOF, without flushing held secret-prefix bytes.
			panic(http.ErrAbortHandler)
		}
	case clientWriteErr != nil:
		s.recordAudit(providerName, upstreamPath, resp.StatusCode, "error", "client_write_failed")
	default:
		s.recordAudit(providerName, upstreamPath, resp.StatusCode, "allow", "")
	}
}

func isNonBillablePath(upstreamPath string) bool {
	return upstreamPath == "/v1/messages/count_tokens" || strings.HasSuffix(upstreamPath, ":countTokens")
}

func rawPathBeforeQuery(r *http.Request) string {
	target := r.RequestURI
	if target == "" && r.URL != nil {
		target = r.URL.EscapedPath()
	}
	if qIdx := strings.IndexByte(target, '?'); qIdx >= 0 {
		target = target[:qIdx]
	}
	return target
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func hasUnsafePathSyntax(p string) bool {
	if p == "" || p[0] != '/' {
		return true
	}
	for i := 0; i < len(p); i++ {
		b := p[i]
		if b <= 0x20 || b == 0x7f || b == '\\' || b == ';' || b == '?' || b == '#' {
			return true
		}
		if b == '%' && (i+2 >= len(p) || !isHexByte(p[i+1]) || !isHexByte(p[i+2])) {
			return true
		}
	}
	if strings.Contains(p, "//") || strings.Contains(p, "..") || strings.Contains(p, "/./") || strings.HasSuffix(p, "/.") {
		return true
	}
	lower := strings.ToLower(p)
	for _, encoded := range []string{"%2e", "%2f", "%5c", "%00", "%0a", "%0d", "%3f", "%23", "%3b"} {
		if strings.Contains(lower, encoded) {
			return true
		}
	}
	cleaned := path.Clean(p)
	return cleaned == "." || strings.HasPrefix(cleaned, "/..")
}

func splitProviderPath(rawPath string) (providerName, upstreamPath string, ok bool) {
	trimmed := strings.TrimPrefix(rawPath, "/")
	if trimmed == "" {
		return "", "", false
	}
	name, rest, hasRest := strings.Cut(trimmed, "/")
	if !hasRest || name == "" || rest == "" {
		return "", "", false
	}
	return name, "/" + rest, true
}

func (s *Server) validPlaceholder(r *http.Request, prov Provider) bool {
	expected := []byte(s.cfg.PlaceholderToken)
	var candidates []string

	if auth := r.Header.Get("Authorization"); auth != "" {
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			candidates = append(candidates, strings.TrimSpace(auth[len("bearer "):]))
		} else {
			candidates = append(candidates, strings.TrimSpace(auth))
		}
	}
	if k := r.Header.Get("x-api-key"); k != "" {
		candidates = append(candidates, strings.TrimSpace(k))
	}
	if k := r.Header.Get("x-goog-api-key"); k != "" {
		candidates = append(candidates, strings.TrimSpace(k))
	}
	if ahp, ok := prov.(authHeaderProvider); ok && ahp.AuthHeader() != "" {
		if v := r.Header.Get(ahp.AuthHeader()); v != "" {
			if strings.HasPrefix(strings.ToLower(v), "bearer ") {
				candidates = append(candidates, strings.TrimSpace(v[len("bearer "):]))
			} else {
				candidates = append(candidates, strings.TrimSpace(v))
			}
		}
	}
	if r.URL != nil && r.URL.RawQuery != "" {
		if k := r.URL.Query().Get("key"); k != "" {
			candidates = append(candidates, strings.TrimSpace(k))
		}
	}

	for _, cand := range candidates {
		if len(cand) == len(expected) && subtle.ConstantTimeCompare([]byte(cand), expected) == 1 {
			return true
		}
	}
	return false
}

func stripClientCredentials(req *http.Request, prov Provider) {
	for _, h := range []string{
		"Authorization",
		"x-api-key",
		"x-goog-api-key",
		"Proxy-Authorization",
		"Cookie",
		// Strip Accept-Encoding so Go's Transport negotiates compression and
		// transparently decompresses responses before key scrubbing and ParseUsage.
		"Accept-Encoding",
		// Strip method-override headers so clients cannot bypass method allowlists.
		"X-HTTP-Method-Override",
		"X-Method-Override",
		"X-Http-Method",
		"X-Original-Method",
	} {
		req.Header.Del(h)
	}
	if ahp, ok := prov.(authHeaderProvider); ok && ahp.AuthHeader() != "" {
		req.Header.Del(ahp.AuthHeader())
	}
	if req.URL != nil && req.URL.RawQuery != "" {
		q := req.URL.Query()
		if q.Has("key") {
			q.Del("key")
			req.URL.RawQuery = q.Encode()
		}
	}
}

func cloneURL(u *url.URL) *url.URL {
	if u == nil {
		return &url.URL{}
	}
	copied := *u
	return &copied
}

func snapshotHeaders(h http.Header) map[string]string {
	snap := make(map[string]string, len(h))
	for k, vals := range h {
		snap[strings.ToLower(k)] = strings.Join(vals, ",")
	}
	return snap
}

func collectScrubSecrets(prov Provider, before map[string]string, after http.Header) [][]byte {
	seen := make(map[string]struct{})
	add := func(val string) {
		val = strings.TrimSpace(val)
		if len(val) < 8 {
			return
		}
		if _, exists := seen[val]; exists {
			return
		}
		seen[val] = struct{}{}
		if strings.HasPrefix(strings.ToLower(val), "bearer ") {
			bare := strings.TrimSpace(val[len("bearer "):])
			if len(bare) >= 8 {
				seen[bare] = struct{}{}
			}
		}
	}

	if sb, ok := prov.(secretBearer); ok {
		for _, v := range sb.SecretValues() {
			add(v)
		}
	}
	for k, vals := range after {
		lk := strings.ToLower(k)
		if lk == "anthropic-version" || lk == "content-type" || lk == "accept" {
			continue
		}
		joined := strings.Join(vals, ",")
		if prev, had := before[lk]; !had || prev != joined {
			for _, v := range vals {
				add(v)
			}
		}
	}

	out := make([][]byte, 0, len(seen))
	for v := range seen {
		out = append(out, []byte(v))
	}
	// Longest secrets first so prefixes never win over full tokens during scrubbing.
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return bytes.Compare(out[i], out[j]) < 0
	})
	return out
}

func copySafeResponseHeaders(dst, src http.Header, secrets [][]byte, backstop *security.SecretBackstop) {
	for k, vals := range src {
		if isHopByHopHeader(k) {
			continue
		}
		// Scrubbing may shorten/change body length; let net/http frame via chunked encoding.
		if len(secrets) > 0 && strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			if containsAnySecretBytes([]byte(v), secrets) || (backstop != nil && backstop.HasSecret([]byte(v))) {
				dst.Add(k, "[REDACTED]")
				continue
			}
			dst.Add(k, v)
		}
	}
}

func isHopByHopHeader(name string) bool {
	switch strings.ToLower(name) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func containsAnySecretBytes(b []byte, secrets [][]byte) bool {
	for _, sec := range secrets {
		if bytes.Contains(b, sec) {
			return true
		}
	}
	return false
}

func isTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

type apiErrorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (s *Server) writeErrorAndAudit(w http.ResponseWriter, status int, code, msg, provider, reqPath, outcome string) {
	s.recordAudit(provider, reqPath, status, outcome, code)
	writeValueFreeJSONError(w, status, code, msg)
}

func writeValueFreeJSONError(w http.ResponseWriter, status int, code, msg string) {
	var body apiErrorBody
	body.Error.Code = code
	body.Error.Message = msg
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (s *Server) recordAudit(provider, reqPath string, status int, outcome, detail string) {
	if s.cfg.AuditLog == nil {
		return
	}
	safeProvider := provider
	if s.backstop != nil && safeProvider != "" && s.backstop.HasSecret([]byte(safeProvider)) {
		safeProvider = "[REDACTED_PROVIDER]"
	}
	safePath := reqPath
	if s.backstop != nil && safePath != "" && s.backstop.HasSecret([]byte(safePath)) {
		safePath = "[REDACTED_PATH]"
	}
	safeDetail := detail
	if s.backstop != nil && safeDetail != "" && s.backstop.HasSecret([]byte(safeDetail)) {
		safeDetail = "[REDACTED_DETAIL]"
	}
	entry := domain.AuditEntry{
		Timestamp:  time.Now().UTC(),
		Actor:      "proxy",
		Action:     "proxy.forward",
		Resource:   safeProvider,
		Outcome:    outcome,
		Provider:   safeProvider,
		Path:       safePath,
		StatusCode: status,
		Detail:     safeDetail,
	}
	if err := s.cfg.AuditLog.Append(entry); errors.Is(err, security.ErrSecretDetected) {
		entry.Provider = "[REDACTED_PROVIDER]"
		entry.Resource = "[REDACTED_PROVIDER]"
		entry.Path = "[REDACTED_PATH]"
		entry.Detail = "[REDACTED_DETAIL]"
		_ = s.cfg.AuditLog.Append(entry)
	}
}

// scrubbingFlushWriter streams bytes immediately while holding only trailing bytes
// that match a non-empty prefix of any host secret so split-chunk echoes are redacted.
type scrubbingFlushWriter struct {
	w       io.Writer
	rc      *http.ResponseController
	secrets [][]byte
	pending []byte
}

func newScrubbingFlushWriter(w http.ResponseWriter, secrets [][]byte) *scrubbingFlushWriter {
	return &scrubbingFlushWriter{
		w:       w,
		rc:      http.NewResponseController(w),
		secrets: secrets,
	}
}

func (sw *scrubbingFlushWriter) flushDownstream() error {
	if sw.rc == nil {
		return nil
	}
	if err := sw.rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func (sw *scrubbingFlushWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(sw.secrets) == 0 {
		n, err := sw.w.Write(p)
		if err != nil {
			return n, err
		}
		if ferr := sw.flushDownstream(); ferr != nil {
			return n, ferr
		}
		return n, nil
	}

	combined := make([]byte, len(sw.pending)+len(p))
	copy(combined, sw.pending)
	copy(combined[len(sw.pending):], p)
	sw.pending = sw.pending[:0]

	for _, sec := range sw.secrets {
		combined = bytes.ReplaceAll(combined, sec, []byte("[REDACTED]"))
	}

	hold := longestSecretPrefixOverlap(combined, sw.secrets)
	safeLen := len(combined) - hold
	if safeLen > 0 {
		if _, err := sw.w.Write(combined[:safeLen]); err != nil {
			return 0, err
		}
		if ferr := sw.flushDownstream(); ferr != nil {
			return 0, ferr
		}
	}
	if hold > 0 {
		sw.pending = append(sw.pending[:0], combined[safeLen:]...)
	}
	return len(p), nil
}

func (sw *scrubbingFlushWriter) Flush() error {
	if len(sw.pending) > 0 {
		if _, err := sw.w.Write(sw.pending); err != nil {
			return err
		}
		sw.pending = sw.pending[:0]
	}
	return sw.flushDownstream()
}

func longestSecretPrefixOverlap(buf []byte, secrets [][]byte) int {
	maxHold := 0
	for _, sec := range secrets {
		limit := min(len(sec)-1, len(buf))
		for k := limit; k > maxHold; k-- {
			if bytes.Equal(buf[len(buf)-k:], sec[:k]) {
				maxHold = k
				break
			}
		}
	}
	return maxHold
}

type usageCapture struct {
	sse          bool
	buf          []byte
	lineBuf      []byte
	sseBytesSeen int
	messageStart []byte
}

const maxSSEMessageStartScanBytes = 64 << 10

func newUsageCapture(sse bool) *usageCapture {
	return &usageCapture{sse: sse}
}

func (u *usageCapture) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	if !u.sse {
		if len(u.buf) < maxUsageCaptureBytes {
			rem := maxUsageCaptureBytes - len(u.buf)
			if len(p) > rem {
				u.buf = append(u.buf, p[:rem]...)
			} else {
				u.buf = append(u.buf, p...)
			}
		}
		return
	}
	if len(u.messageStart) == 0 && u.sseBytesSeen < maxSSEMessageStartScanBytes {
		u.sseBytesSeen += len(p)
		if rem := maxSSEMessageStartScanBytes - len(u.lineBuf); rem > 0 {
			if len(p) > rem {
				u.lineBuf = append(u.lineBuf, p[:rem]...)
			} else {
				u.lineBuf = append(u.lineBuf, p...)
			}
		}
		for {
			nl := bytes.IndexByte(u.lineBuf, '\n')
			if nl < 0 {
				break
			}
			if start := extractAnthropicMessageStart(u.lineBuf[:nl]); start != nil {
				u.messageStart = start
				u.lineBuf = nil
				break
			}
			copy(u.lineBuf, u.lineBuf[nl+1:])
			u.lineBuf = u.lineBuf[:len(u.lineBuf)-nl-1]
		}
	}
	if len(p) >= maxSSETailCaptureBytes {
		u.buf = append(u.buf[:0], p[len(p)-maxSSETailCaptureBytes:]...)
		return
	}
	if len(u.buf)+len(p) > 2*maxSSETailCaptureBytes {
		keep := maxSSETailCaptureBytes - len(p)
		copy(u.buf, u.buf[len(u.buf)-keep:])
		u.buf = u.buf[:keep]
	}
	u.buf = append(u.buf, p...)
}

func (u *usageCapture) Bytes() []byte {
	raw, _ := u.Result()
	return raw
}

func (u *usageCapture) Result() ([]byte, bool) {
	if !u.sse {
		return u.buf, false
	}
	if len(u.messageStart) == 0 && len(u.lineBuf) > 0 {
		if start := extractAnthropicMessageStart(u.lineBuf); start != nil {
			u.messageStart = start
		}
		u.lineBuf = nil
	}
	var tailPayload []byte
	lines := bytes.Split(u.buf, []byte("\n"))
	if len(u.messageStart) > 0 {
		// For Anthropic SSE streams, require a genuine message_delta event carrying
		// explicit numeric usage.output_tokens so content_block_delta text containing
		// the word "usage" cannot falsely mark a truncated stream complete.
		for i := len(lines) - 1; i >= 0; i-- {
			line := bytes.TrimSpace(lines[i])
			if !bytes.HasPrefix(line, []byte("data:")) {
				continue
			}
			payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
			if len(payload) > 0 && payload[0] == '{' && isAnthropicMessageDeltaUsage(payload) {
				tailPayload = payload
				break
			}
		}
		if len(tailPayload) > 0 {
			if merged, ok := mergeAnthropicSSEUsage(u.messageStart, tailPayload); ok {
				return merged, false
			}
		}
		return u.messageStart, true
	}
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
		if len(payload) > 0 && payload[0] == '{' && (bytes.Contains(payload, []byte("usage")) || bytes.Contains(payload, []byte("usageMetadata"))) {
			tailPayload = payload
			break
		}
	}
	return tailPayload, false
}

func extractAnthropicMessageStart(line []byte) []byte {
	trimmed := bytes.TrimSpace(line)
	if !bytes.HasPrefix(trimmed, []byte("data:")) {
		return nil
	}
	payload := bytes.TrimSpace(bytes.TrimPrefix(trimmed, []byte("data:")))
	if !isAnthropicMessageStart(payload) {
		return nil
	}
	return append([]byte(nil), payload...)
}

func isAnthropicMessageStart(payload []byte) bool {
	if len(payload) == 0 || payload[0] != '{' || !bytes.Contains(payload, []byte(`"message_start"`)) {
		return false
	}
	var ev struct {
		Type    string `json:"type"`
		Message *struct {
			Usage json.RawMessage `json:"usage"`
		} `json:"message"`
	}
	if err := json.Unmarshal(payload, &ev); err != nil {
		return false
	}
	return ev.Type == "message_start" && ev.Message != nil
}

func isAnthropicMessageDeltaUsage(payload []byte) bool {
	var ev struct {
		Type  string `json:"type"`
		Usage *struct {
			OutputTokens *int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(payload, &ev); err != nil {
		return false
	}
	return ev.Type == "message_delta" && ev.Usage != nil && ev.Usage.OutputTokens != nil
}

func (s *Server) accountObservedUsage(providerName, method, upstreamPath string, statusCode int, usage Usage, uerr error, streamIncomplete bool) {
	if uerr == nil {
		if strings.TrimSpace(usage.Model) == "" {
			if pathModel := geminiModelFromPath(upstreamPath); pathModel != "" {
				usage.Model = pathModel
			}
		}
		if s.costEstimator != nil {
			usage.EstimatedUSD = s.costEstimator(providerName, usage)
			s.breaker.RecordUsage(usage)
		} else {
			var exactUSD *big.Rat
			usage.EstimatedUSD, exactUSD = s.pricingEstimator.Estimate(providerName, usage)
			s.breaker.recordSpend(usage, exactUSD)
		}
		s.recordObservedUsage(providerName, usage)
	} else {
		s.recordObservedUsage(providerName, Usage{})
	}
	if statusCode >= 200 && statusCode < 300 && s.breaker.HasSpendCap() {
		switch {
		case uerr != nil:
			s.breaker.Trip("chore mode usage parse failed")
		case streamIncomplete:
			s.breaker.Trip("chore mode inference stream incomplete")
		case method == http.MethodPost && !isNonBillablePath(upstreamPath) && usage.InputTokens == 0 && usage.OutputTokens == 0 && usage.EstimatedUSD <= 0:
			// Fail closed on 2xx inference POST responses (such as OpenAI chat SSE without
			// stream_options.include_usage) that report zero verifiable token or spend usage.
			s.breaker.Trip("chore mode inference response missing usage")
		}
	}
}

func mergeAnthropicSSEUsage(startEvent, deltaEvent []byte) ([]byte, bool) {
	startUsage, err1 := parseAnthropicUsage(startEvent)
	deltaUsage, err2 := parseAnthropicUsage(deltaEvent)
	if err1 != nil || err2 != nil {
		return nil, false
	}
	inTok := max(startUsage.InputTokens, deltaUsage.InputTokens)
	outTok := max(startUsage.OutputTokens, deltaUsage.OutputTokens)
	cachedTok := min(max(startUsage.CachedInputTokens, deltaUsage.CachedInputTokens), inTok)
	writeTok := min(max(startUsage.CacheWriteInputTokens, deltaUsage.CacheWriteInputTokens), inTok-cachedTok)
	if inTok == 0 && outTok == 0 {
		return nil, false
	}
	usageFields := map[string]int64{
		"input_tokens":  inTok - cachedTok - writeTok,
		"output_tokens": outTok,
	}
	if cachedTok > 0 {
		usageFields["cache_read_input_tokens"] = cachedTok
	}
	if writeTok > 0 {
		usageFields["cache_creation_input_tokens"] = writeTok
	}
	combined := map[string]any{
		"usage": usageFields,
	}
	if m := startUsage.Model; m != "" {
		combined["model"] = m
	} else if m := deltaUsage.Model; m != "" {
		combined["model"] = m
	}
	raw, err := json.Marshal(combined)
	if err != nil {
		return nil, false
	}
	return raw, true
}

func (s *Server) recordObservedUsage(providerName string, u Usage) {
	if s == nil {
		return
	}
	safeProvider := strings.TrimSpace(providerName)
	if safeProvider != "" && ((s.backstop != nil && s.backstop.HasSecret([]byte(safeProvider))) || strings.ContainsAny(safeProvider, "\r\n\x00")) {
		safeProvider = ""
	}
	safeModel := strings.TrimSpace(u.Model)
	if safeModel != "" && ((s.backstop != nil && s.backstop.HasSecret([]byte(safeModel))) || strings.ContainsAny(safeModel, "\r\n\x00")) {
		safeModel = ""
	}
	inTok := max(u.InputTokens, 0)
	cachedTok := max(u.CachedInputTokens, 0)
	cacheWriteTok := max(u.CacheWriteInputTokens, 0)
	outTok := max(u.OutputTokens, 0)
	usd := u.EstimatedUSD
	if usd < 0 {
		usd = 0
	}
	delta := domain.UsageSummary{
		Requests:              1,
		InputTokens:           inTok,
		CachedInputTokens:     cachedTok,
		CacheWriteInputTokens: cacheWriteTok,
		OutputTokens:          outTok,
		EstimatedUSD:          usd,
		LastModel:             safeModel,
	}
	if safeProvider != "" {
		delta.Providers = []string{safeProvider}
	}
	s.usageMu.Lock()
	s.usage.Add(delta)
	s.usageMu.Unlock()
}

// Usage returns a defensive snapshot of read-only inference usage observed by the proxy.
func (s *Server) Usage() domain.UsageSummary {
	if s == nil {
		return domain.UsageSummary{}
	}
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	cp := s.usage
	if len(s.usage.Providers) > 0 {
		cp.Providers = append([]string(nil), s.usage.Providers...)
	}
	return cp
}

// WriteUsageSummaryFile atomically writes a secret-checked UsageSummary JSON file (0600).
func WriteUsageSummaryFile(dstPath string, summary domain.UsageSummary, backstop *security.SecretBackstop) error {
	trimmed := strings.TrimSpace(dstPath)
	if trimmed == "" {
		return security.InvalidInputError("usage output path must not be empty")
	}
	if err := summary.Validate(); err != nil {
		return security.InvalidInputError("invalid usage summary")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return security.InvalidInputError("cannot resolve usage output path")
	}
	dir := filepath.Dir(absPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return security.InvalidInputError("cannot create usage output directory")
	}
	if info, lerr := os.Lstat(absPath); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
			return security.SymlinkBlockedError("usage_output_target_invalid")
		}
		if err := security.VerifyPathWithinRoot(dir, filepath.Base(absPath)); err != nil {
			return err
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return security.InvalidInputError("cannot inspect usage output path")
	}
	raw, err := json.Marshal(summary)
	if err != nil {
		return security.InvalidInputError("cannot encode usage summary")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if err := backstop.Check(raw); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".oap-usage-*")
	if err != nil {
		return security.InvalidInputError("cannot create temporary usage file")
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return security.InvalidInputError("cannot protect temporary usage file")
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return security.InvalidInputError("cannot write usage summary")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return security.InvalidInputError("cannot sync usage summary")
	}
	if err := tmp.Close(); err != nil {
		return security.InvalidInputError("cannot close usage summary")
	}
	if err := os.Rename(tmpName, absPath); err != nil {
		return security.InvalidInputError("cannot commit usage summary file")
	}
	cleanupTmp = false
	return nil
}

// ReadUsageSummaryFile loads and validates a secret-checked UsageSummary JSON file.
func ReadUsageSummaryFile(srcPath string, backstop *security.SecretBackstop) (domain.UsageSummary, error) {
	trimmed := strings.TrimSpace(srcPath)
	if trimmed == "" {
		return domain.UsageSummary{}, nil
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return domain.UsageSummary{}, security.InvalidInputError("cannot resolve usage summary path")
	}
	if _, lerr := os.Lstat(absPath); errors.Is(lerr, os.ErrNotExist) {
		return domain.UsageSummary{}, nil
	}
	if err := security.VerifyPathWithinRoot(filepath.Dir(absPath), filepath.Base(absPath)); err != nil {
		return domain.UsageSummary{}, err
	}
	raw, err := os.ReadFile(absPath) //nolint:gosec // symlink-verified host usage summary JSON file (2026-12-16)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return domain.UsageSummary{}, nil
		}
		return domain.UsageSummary{}, security.InvalidInputError("cannot read usage summary file")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if err := backstop.Check(raw); err != nil {
		return domain.UsageSummary{}, err
	}
	var summary domain.UsageSummary
	if err := json.Unmarshal(bytes.TrimSpace(raw), &summary); err != nil {
		return domain.UsageSummary{}, security.InvalidInputError("cannot decode usage summary file")
	}
	if err := summary.Validate(); err != nil {
		return domain.UsageSummary{}, security.InvalidInputError("invalid usage summary file")
	}
	return summary, nil
}

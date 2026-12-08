package proxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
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
	defaultUpstreamTimeout       = 5 * time.Minute
	defaultResponseHeaderTimeout = 60 * time.Second
	defaultSocketMode            = os.FileMode(0o600)
	maxUsageCaptureBytes         = 1 << 20
	maxSSETailCaptureBytes       = 16 << 10
)

// CostEstimator estimates USD cost for a provider response when usage tokens are reported.
type CostEstimator func(provider string, u Usage) float64

// DefaultCostEstimator provides conservative non-zero spend estimation when a provider
// reports input/output tokens without an upstream USD total.
func DefaultCostEstimator(_ string, u Usage) float64 {
	if u.EstimatedUSD > 0 {
		return u.EstimatedUSD
	}
	if u.InputTokens <= 0 && u.OutputTokens <= 0 {
		return 0
	}
	return float64(u.InputTokens)*3e-6 + float64(u.OutputTokens)*15e-6
}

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
}

// Server listens on a host Unix domain socket, validates container placeholder tokens
// and provider path allowlists, injects real credentials strictly on the host, and
// streams responses without leaking secrets.
type Server struct {
	cfg           ServerConfig
	httpServer    *http.Server
	client        *http.Client
	backstop      *security.SecretBackstop
	breaker       *Breaker
	costEstimator CostEstimator

	mu       sync.Mutex
	listener net.Listener
	started  bool
}

// NewServer validates cfg and constructs a host UDS Server without opening sockets yet.
func NewServer(cfg ServerConfig) (*Server, error) {
	if strings.TrimSpace(cfg.SocketPath) == "" {
		return nil, security.InvalidInputError("proxy socket path must not be empty")
	}
	if cfg.Registry == nil {
		return nil, security.InvalidInputError("proxy provider registry must not be nil")
	}
	if strings.TrimSpace(cfg.PlaceholderToken) == "" {
		cfg.PlaceholderToken = DefaultPlaceholderToken
	}
	if cfg.SocketMode == 0 {
		cfg.SocketMode = defaultSocketMode
	}
	if cfg.UpstreamTimeout <= 0 {
		cfg.UpstreamTimeout = defaultUpstreamTimeout
	}
	if cfg.ResponseHeaderTimeout <= 0 {
		cfg.ResponseHeaderTimeout = defaultResponseHeaderTimeout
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
	costFn := cfg.CostEstimator
	if costFn == nil {
		costFn = DefaultCostEstimator
	}

	transport := cfg.Transport
	if transport == nil {
		transport = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
			IdleConnTimeout:       90 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}

	srv := &Server{
		cfg:           cfg,
		backstop:      cfg.Backstop,
		breaker:       breaker,
		costEstimator: costFn,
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
	}
	return srv, nil
}

// Start binds the Unix domain socket and serves requests until ctx is cancelled or Shutdown is called.
func (s *Server) Start(ctx context.Context) error {
	ln, err := s.listenUnix()
	if err != nil {
		return err
	}

	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		_ = ln.Close()
		return security.InvalidInputError("proxy server already started")
	}
	s.listener = ln
	s.started = true
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.httpServer.Serve(ln)
	}()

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
	ln, err := s.listenUnix()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		_ = ln.Close()
		return nil, security.InvalidInputError("proxy server already started")
	}
	s.listener = ln
	s.started = true
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.httpServer.Serve(ln)
	}()
	return func() error {
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}, nil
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

// Shutdown gracefully stops the proxy server and removes its Unix socket file.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpServer.Shutdown(ctx)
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

	providerName, upstreamPath, ok := splitProviderPath(rawPath)
	if !ok {
		s.writeErrorAndAudit(w, http.StatusNotFound, "provider_not_found", "missing provider route", "", "", "deny")
		return
	}

	prov, found := s.cfg.Registry.Get(providerName)
	if !found {
		s.writeErrorAndAudit(w, http.StatusNotFound, "provider_not_found", "unknown provider", providerName, upstreamPath, "deny")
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

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.UpstreamTimeout)
	defer cancel()

	outReq := r.Clone(ctx)
	outReq.RequestURI = ""
	outReq.URL = cloneURL(r.URL)
	outReq.URL.Path = upstreamPath
	outReq.URL.RawPath = ""
	stripClientCredentials(outReq, prov)

	preRewriteHeaders := snapshotHeaders(outReq.Header)
	if err := prov.Rewrite(ctx, outReq); err != nil {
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

	secrets := collectScrubSecrets(prov, preRewriteHeaders, outReq.Header)

	resp, err := s.client.Do(outReq) //nolint:gosec // intentional proxy forwarding to configured provider origin (2026-12-08)
	if err != nil {
		if isTimeoutErr(err) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			s.writeErrorAndAudit(w, http.StatusGatewayTimeout, "upstream_timeout", "upstream request timed out", providerName, upstreamPath, "error")
			return
		}
		s.writeErrorAndAudit(w, http.StatusBadGateway, "upstream_failed", "upstream request failed", providerName, upstreamPath, "error")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	copySafeResponseHeaders(w.Header(), resp.Header, secrets, s.backstop)
	w.WriteHeader(resp.StatusCode)

	isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	sw := newScrubbingFlushWriter(w, secrets)
	capture := newUsageCapture(isSSE)

	buf := make([]byte, 32*1024)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			capture.Write(chunk)
			if _, werr := sw.Write(chunk); werr != nil {
				break
			}
		}
		if readErr != nil {
			break
		}
	}
	_ = sw.Flush()

	if usage, uerr := prov.ParseUsage(capture.Bytes()); uerr == nil {
		usage.EstimatedUSD = s.costEstimator(providerName, usage)
		s.breaker.RecordUsage(usage)
	}

	s.recordAudit(providerName, upstreamPath, resp.StatusCode, "allow", "")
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

func hasUnsafePathSyntax(p string) bool {
	if p == "" || p[0] != '/' {
		return true
	}
	if strings.Contains(p, "//") || strings.Contains(p, "..") || strings.Contains(p, "/./") || strings.ContainsAny(p, "\\;\x00\r\n") {
		return true
	}
	lower := strings.ToLower(p)
	for _, encoded := range []string{"%2e", "%2f", "%5c", "%00", "%0a", "%0d"} {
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
	if bp, ok := prov.(*baseProvider); ok && bp.authHeader != "" {
		if v := r.Header.Get(bp.authHeader); v != "" {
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
	for _, h := range []string{"Authorization", "x-api-key", "x-goog-api-key", "Proxy-Authorization", "Cookie"} {
		req.Header.Del(h)
	}
	if bp, ok := prov.(*baseProvider); ok && bp.authHeader != "" {
		req.Header.Del(bp.authHeader)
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
	_ = s.cfg.AuditLog.Append(domain.AuditEntry{
		Timestamp:  time.Now().UTC(),
		Actor:      "proxy",
		Action:     "proxy.forward",
		Resource:   provider,
		Outcome:    outcome,
		Provider:   provider,
		Path:       reqPath,
		StatusCode: status,
		Detail:     detail,
	})
}

// scrubbingFlushWriter streams bytes immediately while holding only trailing bytes
// that match a non-empty prefix of any host secret so split-chunk echoes are redacted.
type scrubbingFlushWriter struct {
	w       io.Writer
	flusher http.Flusher
	secrets [][]byte
	pending []byte
}

func newScrubbingFlushWriter(w http.ResponseWriter, secrets [][]byte) *scrubbingFlushWriter {
	flusher, _ := w.(http.Flusher)
	return &scrubbingFlushWriter{
		w:       w,
		flusher: flusher,
		secrets: secrets,
	}
}

func (sw *scrubbingFlushWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(sw.secrets) == 0 {
		n, err := sw.w.Write(p)
		if sw.flusher != nil {
			sw.flusher.Flush()
		}
		return n, err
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
		if sw.flusher != nil {
			sw.flusher.Flush()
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
	if sw.flusher != nil {
		sw.flusher.Flush()
	}
	return nil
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
	sse bool
	buf []byte
}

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
	u.buf = append(u.buf, p...)
	if len(u.buf) > maxSSETailCaptureBytes {
		u.buf = append([]byte(nil), u.buf[len(u.buf)-maxSSETailCaptureBytes:]...)
	}
}

func (u *usageCapture) Bytes() []byte {
	if !u.sse {
		return u.buf
	}
	lines := bytes.Split(u.buf, []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
		if len(payload) > 0 && payload[0] == '{' && (bytes.Contains(payload, []byte("usage")) || bytes.Contains(payload, []byte("usageMetadata"))) {
			return payload
		}
	}
	return nil
}

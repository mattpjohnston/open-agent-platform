package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/pairclient"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// PairScope identifies the trusted local peer scope enforced by a scope-isolated PairBridge target.
type PairScope string

const (
	// PairScopeViewer authorizes strictly read-only viewer API access (never mutations or /ws/worker).
	PairScopeViewer PairScope = pairclient.ScopeViewer
	// PairScopeOperator authorizes operator API access (never /ws/worker or remote pairing admin).
	PairScopeOperator PairScope = pairclient.ScopeOperator
	// PairScopeWorker authorizes strictly GET /ws/worker WebSocket enrollment (never operator/viewer APIs).
	PairScopeWorker PairScope = pairclient.ScopeWorker
)

type pairScopeContextKey struct{}

func withPairScope(ctx context.Context, scope PairScope) context.Context {
	return context.WithValue(ctx, pairScopeContextKey{}, scope)
}

func pairScopeFromContext(ctx context.Context) (PairScope, bool) {
	v, ok := ctx.Value(pairScopeContextKey{}).(PairScope)
	return v, ok
}

// handleRemotePairingForbidden unconditionally rejects remote HTTP and paired-tunnel requests
// to /api/v1/pairing* with HTTP 403. Pairing open, confirmation, rejection, and revocation are
// strictly local UDS operations enforced by oap-net-pair.
func (s *Server) handleRemotePairingForbidden(w http.ResponseWriter, r *http.Request) {
	actor := "remote"
	if p, ok := apiPrincipalFromContext(r.Context()); ok && strings.TrimSpace(p.Subject) != "" {
		actor = strings.TrimSpace(p.Subject)
	} else if scope, ok := pairScopeFromContext(r.Context()); ok {
		actor = "pair:" + string(scope)
	}
	s.recordAudit("", actor, "control.pairing.remote_denied", "deny", "pairing_local_only")
	writeControlError(w, http.StatusForbidden, "pairing_local_only", "pairing open and confirmation are strictly local UDS only")
}

// PairScopeHandler returns an HTTP handler bound strictly to a single trusted PairScope.
// It NEVER trusts HTTP headers for peer identity, re-checks device-policy.jsonc fail-closed,
// unconditionally denies /api/v1/pairing*, and confines each scope to its exact boundary:
//   - PairScopeViewer: read-only API/UI (403 on mutations, /ws/worker, /metrics)
//   - PairScopeOperator: operator API/UI (403 on /ws/worker, /metrics, /api/v1/pairing*)
//   - PairScopeWorker: strictly GET /ws/worker (403 on all other paths)
func (s *Server) PairScopeHandler(scope PairScope, policyPath string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimSpace(r.Header.Get(portalLoopHeaderName)) != "" {
			s.recordAudit("", "pair:"+string(scope), "control.pairing.portal_loop_denied", "deny", "portal_hop_rejected")
			writeControlError(w, http.StatusLoopDetected, "path_denied", "portal proxy hop rejected on pairing bridge")
			return
		}
		if policyPath != "" {
			pol, err := pairclient.LoadOptionalDevicePolicy(policyPath)
			if err != nil || !pol.RemotePairingEnabled || !pol.AllowsScope(string(scope)) {
				s.recordAudit("", "pair:"+string(scope), "control.pairing.policy_denied", "deny", "policy_disabled")
				writeControlError(w, http.StatusForbidden, "policy_disabled", "remote pairing disabled by device policy")
				return
			}
		}

		reqPath := r.URL.Path
		if reqPath == "/api/v1/pairing" || strings.HasPrefix(reqPath, "/api/v1/pairing/") {
			s.handleRemotePairingForbidden(w, r.WithContext(withPairScope(r.Context(), scope)))
			return
		}

		// Allowlist Host header strictly to prevent DNS rebinding from browser tabs on the
		// same workstation UID (where Host and Origin would both be evil.example:<port>).
		if !isAllowedPairBridgeHost(r.Host) {
			s.recordAudit("", "pair:"+string(scope), "control.pairing.host_denied", "deny", "untrusted_host")
			writeControlError(w, http.StatusForbidden, "untrusted_host", "untrusted host header on pairing bridge")
			return
		}

		// Reject cross-origin browser requests (CSRF) fail-closed.
		// Opaque-sandboxed preview portal capability paths (/_cap/<tok>) run inside
		// <iframe sandbox="allow-scripts allow-forms">, so their subresources and form
		// POSTs legitimately send Sec-Fetch-Site: cross-site and Origin: null.
		// Ambient PairBridge auth is never used when _cap is present; handlePortalProxy
		// validates the capability token strictly and non-null untrusted origins remain denied.
		capPortal := isCleanCapabilityPortalPath(reqPath)
		if secSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); secSite != "" {
			allowedSite := strings.EqualFold(secSite, "same-origin") ||
				strings.EqualFold(secSite, "none") ||
				(capPortal && strings.EqualFold(secSite, "cross-site"))
			if !allowedSite {
				s.recordAudit("", "pair:"+string(scope), "control.pairing.csrf_denied", "deny", "cross_site_rejected")
				writeControlError(w, http.StatusForbidden, "csrf_denied", "cross-site request rejected on pairing bridge")
				return
			}
		}
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			allowedOrigin := s.isTrustedMutationOrigin(r, origin) ||
				(capPortal && strings.EqualFold(origin, "null"))
			if !allowedOrigin {
				s.recordAudit("", "pair:"+string(scope), "control.pairing.csrf_denied", "deny", "untrusted_origin")
				writeControlError(w, http.StatusForbidden, "csrf_denied", "untrusted origin rejected on pairing bridge")
				return
			}
		}

		switch scope {
		case PairScopeWorker:
			if r.Method != http.MethodGet || reqPath != "/ws/worker" {
				s.recordAudit("", "pair:worker", "control.pairing.scope_denied", "deny", "worker_scope_restricted")
				writeControlError(w, http.StatusForbidden, "forbidden", "paired worker scope is restricted to /ws/worker")
				return
			}
		case PairScopeViewer:
			if reqPath == "/ws/worker" || reqPath == "/metrics" || isMutatingHTTPMethod(r.Method) {
				s.recordAudit("", "pair:viewer", "control.pairing.scope_denied", "deny", "viewer_scope_readonly")
				writeControlError(w, http.StatusForbidden, "forbidden", "paired viewer scope is read-only")
				return
			}
		case PairScopeOperator:
			if reqPath == "/ws/worker" || reqPath == "/metrics" {
				s.recordAudit("", "pair:operator", "control.pairing.scope_denied", "deny", "operator_scope_restricted")
				writeControlError(w, http.StatusForbidden, "forbidden", "paired operator scope cannot access worker or metrics endpoints")
				return
			}
		default:
			s.recordAudit("", "pair:unknown", "control.pairing.scope_denied", "deny", "unknown_pair_scope")
			writeControlError(w, http.StatusForbidden, "forbidden", "unknown paired scope")
			return
		}

		s.handler.ServeHTTP(w, r.WithContext(withPairScope(r.Context(), scope)))
	})
}

// PairBridgeConfig configures scope-isolated local UDS (0600 + SO_PEERCRED) and optional
// loopback TCP targets bridging authenticated oap-net-pair streams into a control Server.
type PairBridgeConfig struct {
	BridgeDir         string
	PolicyPath        string
	EnableLoopbackTCP bool
}

type scopeBridgeEndpoint struct {
	scope      PairScope
	service    string
	capability string
	udsPath    string
	udsServer  *http.Server
	tcpAddr    string
	tcpServer  *http.Server
}

// PairBridge manages scope-isolated local UDS and loopback targets for oap-net-pair.
type PairBridge struct {
	endpoints map[PairScope]*scopeBridgeEndpoint
	order     []PairScope
}

// StartPairBridge verifies device-policy.jsonc fail-closed and starts scope-isolated local
// UDS (0600 + same-UID SO_PEERCRED) and optional loopback TCP targets for oap-net-pair.
func StartPairBridge(ctx context.Context, srv *Server, cfg PairBridgeConfig) (*PairBridge, error) {
	if srv == nil {
		return nil, security.InvalidInputError("pair bridge requires non-nil control server")
	}
	if cfg.PolicyPath != "" {
		pol, err := pairclient.LoadOptionalDevicePolicy(cfg.PolicyPath)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", pairclient.ErrPolicyDisabled, err)
		}
		if !pol.RemotePairingEnabled {
			return nil, pairclient.ErrPolicyDisabled
		}
	}

	specs := []struct {
		scope      PairScope
		service    string
		capability string
		sockName   string
	}{
		{PairScopeViewer, pairclient.ServiceViewer, pairclient.CapabilityReadRuns, "viewer.sock"},
		{PairScopeOperator, pairclient.ServiceOperator, pairclient.CapabilitySteerRun, "operator.sock"},
		{PairScopeWorker, pairclient.ServiceWorker, pairclient.CapabilityWorkerSession, "worker.sock"},
	}

	bridge := &PairBridge{
		endpoints: make(map[PairScope]*scopeBridgeEndpoint, len(specs)),
		order:     make([]PairScope, 0, len(specs)),
	}

	cleanupOnErr := func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = bridge.Shutdown(shutCtx)
	}

	if strings.TrimSpace(cfg.BridgeDir) != "" {
		if err := os.MkdirAll(cfg.BridgeDir, 0o700); err != nil {
			return nil, fmt.Errorf("create pair bridge dir: %w", err)
		}
	}

	for _, spec := range specs {
		ep := &scopeBridgeEndpoint{
			scope:      spec.scope,
			service:    spec.service,
			capability: spec.capability,
		}
		handler := srv.PairScopeHandler(spec.scope, cfg.PolicyPath)

		if strings.TrimSpace(cfg.BridgeDir) != "" {
			sockPath := filepath.Join(cfg.BridgeDir, spec.sockName)
			ln, err := listenSecure0600UDS(sockPath)
			if err != nil {
				cleanupOnErr()
				return nil, err
			}
			udsSrv := &http.Server{
				Handler:           handler,
				ReadHeaderTimeout: 15 * time.Second,
				BaseContext:       func(net.Listener) context.Context { return srv.baseCtx },
			}
			ep.udsPath = sockPath
			ep.udsServer = udsSrv
			go func(s *http.Server, l net.Listener) {
				_ = s.Serve(l)
			}(udsSrv, ln)
		}

		if cfg.EnableLoopbackTCP {
			rawLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				cleanupOnErr()
				return nil, fmt.Errorf("listen loopback pair target %s: %w", spec.service, err)
			}
			uid := os.Getuid()
			if uid < 0 || uid > math.MaxUint32 {
				_ = rawLn.Close()
				cleanupOnErr()
				return nil, fmt.Errorf("invalid process uid %d", uid)
			}
			ln := &loopbackOnlyListener{Listener: rawLn, expectedUID: uint32(uid)}
			tcpSrv := &http.Server{
				Handler:           handler,
				ReadHeaderTimeout: 15 * time.Second,
				BaseContext:       func(net.Listener) context.Context { return srv.baseCtx },
			}
			ep.tcpAddr = rawLn.Addr().String()
			ep.tcpServer = tcpSrv
			srv.registerOwnedPort(rawLn.Addr())
			go func(s *http.Server, l net.Listener) {
				_ = s.Serve(l)
			}(tcpSrv, ln)
		}

		bridge.endpoints[spec.scope] = ep
		bridge.order = append(bridge.order, spec.scope)
	}

	return bridge, nil
}

// SocketPath returns the 0600 UDS target path for scope (empty when BridgeDir was omitted).
func (b *PairBridge) SocketPath(scope PairScope) string {
	if b == nil {
		return ""
	}
	if ep, ok := b.endpoints[scope]; ok {
		return ep.udsPath
	}
	return ""
}

// ServiceRegistrations returns the --service arguments binding oap-net-pair to each scope-isolated
// loopback target in deterministic order.
func (b *PairBridge) ServiceRegistrations() []pairclient.ServiceRegistration {
	if b == nil {
		return nil
	}
	regs := make([]pairclient.ServiceRegistration, 0, len(b.order))
	for _, scope := range b.order {
		ep := b.endpoints[scope]
		if ep.tcpAddr == "" {
			continue
		}
		regs = append(regs, pairclient.ServiceRegistration{
			Name:       ep.service,
			Capability: ep.capability,
			TargetAddr: ep.tcpAddr,
		})
	}
	return regs
}

// Shutdown gracefully stops all scope-isolated listeners and removes UDS socket files.
func (b *PairBridge) Shutdown(ctx context.Context) error {
	if b == nil {
		return nil
	}
	var errs error
	for _, scope := range b.order {
		ep := b.endpoints[scope]
		if ep.udsServer != nil {
			if err := ep.udsServer.Shutdown(ctx); err != nil {
				errs = errors.Join(errs, err, ep.udsServer.Close())
			}
		}
		if ep.tcpServer != nil {
			if err := ep.tcpServer.Shutdown(ctx); err != nil {
				errs = errors.Join(errs, err, ep.tcpServer.Close())
			}
		}
		if ep.udsPath != "" {
			_ = os.Remove(ep.udsPath)
		}
	}
	return errs
}

type loopbackOnlyListener struct {
	net.Listener
	expectedUID uint32
}

func (l *loopbackOnlyListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if isLoopbackNetAddr(conn.RemoteAddr()) && verifySameUIDLoopbackTCPConn(conn, l.expectedUID) {
			return conn, nil
		}
		_ = conn.Close()
	}
}

// isCleanCapabilityPortalPath reports whether reqPath is a canonical, traversal-free
// capability-scoped portal path matching /api/v1/sessions/{id}/portals/{service}/_cap/{tok}[/...].
func isCleanCapabilityPortalPath(reqPath string) bool {
	if reqPath == "" || !strings.HasPrefix(reqPath, "/api/v1/sessions/") {
		return false
	}
	if strings.Contains(reqPath, "..") || strings.Contains(reqPath, "\\") {
		return false
	}
	cleaned := path.Clean(reqPath)
	if cleaned != reqPath && (!strings.HasSuffix(reqPath, "/") || cleaned+"/" != reqPath) {
		return false
	}
	trimmed := strings.TrimPrefix(reqPath, "/")
	parts := strings.Split(trimmed, "/")
	// Expected: api / v1 / sessions / {id} / portals / {service} / _cap / {tok} [/ ...]
	if len(parts) < 8 {
		return false
	}
	if parts[0] != "api" || parts[1] != "v1" || parts[2] != "sessions" || parts[4] != "portals" || parts[6] != "_cap" {
		return false
	}
	return parts[3] != "" && parts[5] != "" && parts[7] != ""
}

func isAllowedPairBridgeHost(rawHost string) bool {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" {
		return false
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if strings.EqualFold(host, "localhost") || strings.EqualFold(host, "oap-bridge") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return isHexEndpointID(host)
}

func isHexEndpointID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isHexLower := c >= 'a' && c <= 'f'
		isHexUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isHexLower && !isHexUpper {
			return false
		}
	}
	return true
}

func randomSocketSuffix() (string, error) {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

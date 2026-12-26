package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	// MaxVisualFeedbackWidgetBytes enforces the hard < 5 KB size budget for the injected annotation widget.
	MaxVisualFeedbackWidgetBytes = 5120

	portalAuthCookieName       = "oap_portal_sess"
	portalLoopHeaderName       = "X-OAP-Portal-Hop"
	defaultScopedIframeAuthTTL = 15 * time.Minute
	maxScopedIframeAuthEntries = 512
	maxPortalServicesYAMLBytes = 64 << 10
	maxPortalHTMLBodyBytes     = 4 << 20
	maxPortalRequestBodyBytes  = 10 << 20
	portalProxyTimeout         = 15 * time.Second
)

type portalMaxBytesReader struct {
	rc       io.ReadCloser
	exceeded atomic.Bool
}

func (m *portalMaxBytesReader) Read(p []byte) (int, error) {
	n, err := m.rc.Read(p)
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		m.exceeded.Store(true)
	}
	return n, err
}

func (m *portalMaxBytesReader) Close() error {
	return m.rc.Close()
}

type scopedIframeAuthEntry struct {
	kind      string
	sessionID string
	target    string
	role      domain.PrincipalRole
	subject   string
	expiresAt time.Time
}

type scopedIframeAuthStore struct {
	mu      sync.Mutex
	entries map[string]scopedIframeAuthEntry
}

func newScopedIframeAuthStore() *scopedIframeAuthStore {
	return &scopedIframeAuthStore{entries: make(map[string]scopedIframeAuthEntry)}
}

func (st *scopedIframeAuthStore) mint(kind, sessionID, target string, role domain.PrincipalRole, subject string, now time.Time) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", security.InvalidInputError("cannot generate scoped iframe token")
	}
	tok := hex.EncodeToString(raw[:])

	st.mu.Lock()
	defer st.mu.Unlock()
	for k, e := range st.entries {
		if !e.expiresAt.After(now) {
			delete(st.entries, k)
		}
	}
	if len(st.entries) >= maxScopedIframeAuthEntries {
		var oldestKey string
		var oldestAt time.Time
		for k, e := range st.entries {
			if oldestKey == "" || e.expiresAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = e.expiresAt
			}
		}
		if oldestKey != "" {
			delete(st.entries, oldestKey)
		}
	}
	st.entries[tok] = scopedIframeAuthEntry{
		kind:      kind,
		sessionID: sessionID,
		target:    target,
		role:      role,
		subject:   subject,
		expiresAt: now.Add(defaultScopedIframeAuthTTL),
	}
	return tok, nil
}

func (st *scopedIframeAuthStore) lookup(kind, sessionID, target, token string, now time.Time) (scopedIframeAuthEntry, bool) {
	if st == nil || strings.TrimSpace(token) == "" {
		return scopedIframeAuthEntry{}, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for k, e := range st.entries {
		if len(k) == len(token) && subtle.ConstantTimeCompare([]byte(k), []byte(token)) == 1 {
			if !e.expiresAt.After(now) {
				delete(st.entries, k)
				return scopedIframeAuthEntry{}, false
			}
			if e.kind == kind && e.sessionID == sessionID && e.target == target {
				return e, true
			}
			return scopedIframeAuthEntry{}, false
		}
	}
	return scopedIframeAuthEntry{}, false
}

func (st *scopedIframeAuthStore) revokeBySubject(subject string) {
	if st == nil {
		return
	}
	target := strings.TrimSpace(subject)
	st.mu.Lock()
	defer st.mu.Unlock()
	for k, e := range st.entries {
		if target == "" || e.subject == target {
			delete(st.entries, k)
		}
	}
}

func (s *Server) authenticateScopedIframeRequest(
	r *http.Request,
	kind, sessionID, target, cookieName string,
) (role domain.PrincipalRole, subject string, failStatus int, ok bool) {
	// Prefer scoped HttpOnly SameSite=Strict iframe cookie when present and valid.
	if c, err := r.Cookie(cookieName); err == nil && c.Value != "" {
		if entry, valid := s.portalAuth.lookup(kind, sessionID, target, c.Value, s.now().UTC()); valid {
			return entry.role, entry.subject, 0, true
		}
	}
	if principal, authMethod, csrfToken, valid := s.authenticateRequest(r, false); valid {
		if authMethod == "session" && isMutatingHTTPMethod(r.Method) {
			if secSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); secSite != "" {
				if !strings.EqualFold(secSite, "same-origin") && !strings.EqualFold(secSite, "none") {
					return "", "", http.StatusForbidden, false
				}
			}
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !s.isTrustedMutationOrigin(r, origin) {
				return "", "", http.StatusForbidden, false
			}
			gotCSRF := r.Header.Get(oapCSRFHeaderName)
			if len(gotCSRF) != len(csrfToken) || subtle.ConstantTimeCompare([]byte(gotCSRF), []byte(csrfToken)) != 1 {
				return "", "", http.StatusForbidden, false
			}
		}
		subj := strings.TrimSpace(principal.Subject)
		if subj == "" {
			subj = "control"
		}
		return effectivePrincipalRole(principal, authMethod), subj, 0, true
	}
	return "", "", http.StatusUnauthorized, false
}

type portalServicesFile struct {
	Services []domain.PortalServiceSpec `yaml:"services"`
}

// PortalServiceView is the validated loopback service descriptor returned by GET /api/v1/sessions/{id}/portals.
type PortalServiceView struct {
	Name        string `json:"name"`
	TargetURL   string `json:"target_url"`
	ProxyPath   string `json:"proxy_path"`
	HealthPath  string `json:"health_path,omitempty"`
	Description string `json:"description,omitempty"`
}

// LoadPortalServicesConfig safely reads <repoRoot>/.oap/services.yaml using os.OpenRoot
// (rejecting symlinks) and validates EVERY service target is strictly loopback.
func LoadPortalServicesConfig(repoRoot string) ([]domain.PortalServiceSpec, bool, error) {
	cleanRoot := strings.TrimSpace(repoRoot)
	if cleanRoot == "" {
		return nil, false, nil
	}
	absRoot, err := filepath.Abs(cleanRoot)
	if err != nil {
		return nil, false, security.InvalidInputError("cannot resolve portal repository root")
	}
	info, err := os.Stat(absRoot)
	if err != nil || !info.IsDir() {
		return nil, false, nil
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, false, security.PathDeniedError("cannot confine portal repository root")
	}
	defer func() { _ = root.Close() }()

	oapInfo, err := root.Lstat(".oap")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, security.PathDeniedError("cannot inspect .oap directory")
	}
	if oapInfo.Mode()&os.ModeSymlink != 0 || !oapInfo.IsDir() {
		return nil, false, security.SymlinkBlockedError(".oap directory must not be a symlink")
	}

	svcInfo, err := root.Lstat(filepath.Join(".oap", "services.yaml"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, security.PathDeniedError("cannot inspect .oap/services.yaml")
	}
	if svcInfo.Mode()&os.ModeSymlink != 0 || !svcInfo.Mode().IsRegular() {
		return nil, false, security.SymlinkBlockedError(".oap/services.yaml must be a regular non-symlink file")
	}
	if svcInfo.Size() > maxPortalServicesYAMLBytes {
		return nil, false, security.InvalidInputError(".oap/services.yaml exceeds size limit")
	}

	f, err := root.Open(filepath.Join(".oap", "services.yaml"))
	if err != nil {
		return nil, false, security.PathDeniedError("cannot open .oap/services.yaml")
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxPortalServicesYAMLBytes+1))
	if err != nil || len(raw) > maxPortalServicesYAMLBytes {
		return nil, false, security.InvalidInputError("cannot read .oap/services.yaml")
	}

	var parsed portalServicesFile
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&parsed); err != nil && !errors.Is(err, io.EOF) {
		return nil, true, security.InvalidInputError("malformed .oap/services.yaml")
	}

	seen := make(map[string]bool, len(parsed.Services))
	out := make([]domain.PortalServiceSpec, 0, len(parsed.Services))
	for _, svc := range parsed.Services {
		resolved, verr := svc.ResolvedLoopbackURL()
		if verr != nil {
			return nil, true, security.PathDeniedError("portal service target rejected: strict loopback upstream required")
		}
		if seen[svc.Name] {
			return nil, true, security.InvalidInputError("duplicate portal service name in .oap/services.yaml")
		}
		seen[svc.Name] = true
		svc.URL = resolved
		out = append(out, svc)
	}
	return out, true, nil
}

// NewLoopbackPortalTransport builds an http.Transport whose DialContext resolves the target
// host and fails closed unless EVERY resolved IP is strictly loopback (127.0.0.0/8 or ::1),
// then dials that verified loopback IP directly (immune to DNS rebinding and SSRF).
func NewLoopbackPortalTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, security.PathDeniedError("portal upstream address missing port")
			}
			cleanHost := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
			if ip := net.ParseIP(cleanHost); ip != nil {
				if !ip.IsLoopback() {
					return nil, security.PathDeniedError("portal dialer blocked non-loopback IP address")
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			if cleanHost != "localhost" {
				return nil, security.PathDeniedError("portal dialer blocked non-loopback hostname")
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
			if err != nil || len(ips) == 0 {
				return nil, security.PathDeniedError("portal dialer failed to resolve localhost")
			}
			for _, ipAddr := range ips {
				if !ipAddr.IP.IsLoopback() {
					return nil, security.PathDeniedError("portal dialer blocked non-loopback DNS resolution")
				}
			}
			var lastErr error
			for _, ipAddr := range ips {
				conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			return nil, lastErr
		},
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: portalProxyTimeout,
	}
}

const visualFeedbackWidgetCSS = `.ov-b{position:fixed;pointer-events:none;z-index:2147483646;border:2px solid #2563eb;background:rgba(37,99,235,.12);border-radius:3px;display:none}` +
	`.ov-t{position:fixed;bottom:10px;right:10px;z-index:2147483647;background:#111827;color:#f9fafb;font:12px/1.3 system-ui,sans-serif;padding:6px 10px;border-radius:6px;box-shadow:0 4px 12px rgba(0,0,0,.25);display:none}` +
	`.ov-p{position:fixed;bottom:44px;right:10px;z-index:2147483647;background:#111827;color:#f9fafb;padding:8px;border-radius:8px;width:280px;font:12px/1.3 system-ui,sans-serif;box-shadow:0 8px 24px rgba(0,0,0,.35)}` +
	`.ov-l{font-family:monospace;font-size:11px;margin-bottom:6px;word-break:break-all;color:#93c5fd}` +
	`.ov-i{width:100%;box-sizing:border-box;padding:5px 7px;border-radius:4px;border:1px solid #374151;background:#1f2937;color:#fff;margin-bottom:6px}` +
	`.ov-r{display:flex;gap:6px;justify-content:flex-end}` +
	`.ov-c{padding:4px 8px;border-radius:4px;border:1px solid #4b5563;background:transparent;color:#e5e7eb;cursor:pointer}` +
	`.ov-s{padding:4px 10px;border-radius:4px;border:0;background:#2563eb;color:#fff;cursor:pointer}` +
	`.ov-on{display:block}`

// VisualFeedbackWidgetScript returns the < 5 KB strict-CSP annotation widget injected into
// sandboxed preview portals. Uses nonce-scoped CSS classes (zero style.cssText violations),
// verifies parent origin/source on postMessage, scrubs capability tokens, and posts captured
// selector + tag + text + bbox + note strictly to the exact cockpit parent origin.
func VisualFeedbackWidgetScript(serviceName string, parentOrigin ...string) string {
	safeSvc := sanitizeJSStringLiteral(serviceName)
	origin := ""
	if len(parentOrigin) > 0 {
		origin = sanitizeJSStringLiteral(parentOrigin[0])
	}
	script := `(function(){if(window.__oapVfw)return;window.__oapVfw=1;` +
		`var d=document,w=window,S="` + safeSvc + `",P="` + origin + `"||w.location.origin,on=false,box,bar,cur,pop;` +
		`function mk(t,c){var e=d.createElement(t);e.className=c;return e;}` +
		`function cp(e){if(!e||e.nodeType!==1)return"";if(e.id)return"#"+CSS.escape(e.id);var p=[],n=e;` +
		`while(n&&n.nodeType===1&&p.length<5){var s=n.tagName.toLowerCase();` +
		`if(n.classList&&n.classList.length){s+="."+Array.prototype.slice.call(n.classList,0,2).map(function(c){return CSS.escape(c);}).join(".");}` +
		`else if(n.parentElement){var sb=Array.prototype.filter.call(n.parentElement.children,function(c){return c.tagName===n.tagName;});` +
		`if(sb.length>1)s+=":nth-of-type("+(sb.indexOf(n)+1)+")";}` +
		`p.unshift(s);n=n.parentElement;if(n&&n.id){p.unshift("#"+CSS.escape(n.id));break;}}return p.join(" > ");}` +
		`function ui(){if(box)return;box=mk("div","ov-b");box.setAttribute("data-oap-vfw","1");` +
		`bar=mk("div","ov-t");bar.setAttribute("data-oap-vfw","1");bar.textContent="OAP Annotate ON (click element · Esc exit)";` +
		`d.documentElement.appendChild(box);d.documentElement.appendChild(bar);}` +
		`function cls(){if(pop&&pop.parentNode)pop.parentNode.removeChild(pop);pop=null;}` +
		`function postP(m){if(!P||P==="null")return;try{w.parent.postMessage(m,P);}catch(_){}}` +
		`function setM(v){ui();on=!!v;box.classList.remove("ov-on");bar.classList.toggle("ov-on",on);if(!on)cls();` +
		`postP({type:"oap.visual_feedback.state",service:S,enabled:on});}` +
		`function own(t){return !!(t&&t.closest&&t.closest("[data-oap-vfw]"));}` +
		`d.addEventListener("mousemove",function(e){if(!on||pop||own(e.target))return;cur=e.target;` +
		`var r=cur.getBoundingClientRect();box.style.left=r.left+"px";box.style.top=r.top+"px";box.style.width=r.width+"px";box.style.height=r.height+"px";box.classList.add("ov-on");},true);` +
		`d.addEventListener("click",function(e){if(!on||own(e.target))return;e.preventDefault();e.stopPropagation();` +
		`var t=e.target,r=t.getBoundingClientRect(),sel=cp(t),txt=(t.innerText||t.textContent||"").trim().replace(/\s+/g," ").replace(/\/_cap\/[^\s/?#"'<>]+/g,"/_cap/[redacted]").slice(0,160);` +
		`cls();pop=mk("form","ov-p");pop.setAttribute("data-oap-vfw","1");` +
		`var lbl=mk("div","ov-l");lbl.textContent=sel;` +
		`var inp=mk("input","ov-i");inp.type="text";inp.placeholder="Note for agent (optional)...";inp.setAttribute("aria-label","Visual feedback note");` +
		`var row=mk("div","ov-r"),cb=mk("button","ov-c"),sb=mk("button","ov-s");` +
		`cb.type="button";cb.textContent="Cancel";cb.onclick=cls;sb.type="submit";sb.textContent="Attach";` +
		`row.appendChild(cb);row.appendChild(sb);pop.appendChild(lbl);pop.appendChild(inp);pop.appendChild(row);` +
		`pop.onsubmit=function(ev){ev.preventDefault();` +
		`postP({type:"oap.visual_feedback.v1",service:S,selector:sel,tag:t.tagName.toLowerCase(),text:txt,` +
		`bbox:{x:Math.round(r.left),y:Math.round(r.top),w:Math.round(r.width),h:Math.round(r.height)},note:inp.value.trim(),` +
		`path:(w.location.pathname.replace(/^\/api\/v1\/sessions\/[^\/]+\/portals\/[^\/]+(?:\/_cap\/[^\/]+)?/,"")||"/")});` +
		`cls();setM(false);};d.documentElement.appendChild(pop);inp.focus();},true);` +
		`w.addEventListener("keydown",function(e){if(on&&(e.key==="Escape"||((e.metaKey||e.ctrlKey)&&e.shiftKey&&(e.key==="."||e.code==="Period")))){e.preventDefault();setM(false);}},true);` +
		`w.addEventListener("message",function(e){if(e.source!==w.parent||!e.data)return;if(P&&P!=="null"&&e.origin!==P)return;` +
		`if(e.data.type==="oap.visual_feedback.toggle"){setM(typeof e.data.enabled==="boolean"?e.data.enabled:!on);}});})();`
	_ = security.CheckInvariant(len(script)+len(visualFeedbackWidgetCSS) < MaxVisualFeedbackWidgetBytes, "visual feedback widget must stay under 5 KB")
	return script
}

func sanitizeJSStringLiteral(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\\' || c == '"' || c == '\'' || c == '<' || c == '>' || c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// sessionPortalRepoRoot strictly resolves the trusted repository root (never an untrusted
// agent-writable worktree) when loading declarative .oap/services.yaml portal targets.
func (s *Server) sessionPortalRepoRoot(target sessionTarget) string {
	switch target.kind {
	case domain.SessionKindCraft:
		if target.craft != nil {
			return strings.TrimSpace(target.craft.RepoRoot)
		}
	case domain.SessionKindRun:
		if target.run != nil {
			return strings.TrimSpace(target.run.Repo)
		}
	}
	return ""
}

func (s *Server) handleListSessionPortals(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	target, found, err := s.lookupSessionTarget(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}

	repoRoot := s.sessionPortalRepoRoot(target)
	services, hasFile, loadErr := LoadPortalServicesConfig(repoRoot)
	if loadErr != nil {
		writeBoundaryError(w, loadErr)
		return
	}
	views := make([]PortalServiceView, 0, len(services))
	for _, svc := range services {
		views = append(views, PortalServiceView{
			Name:        svc.Name,
			TargetURL:   svc.URL,
			ProxyPath:   fmt.Sprintf("/api/v1/sessions/%s/portals/%s/", sessionID, svc.Name),
			HealthPath:  svc.HealthPath,
			Description: svc.Description,
		})
	}
	resp := map[string]any{
		"session_id":  sessionID,
		"config_file": hasFile,
		"services":    views,
	}
	if !s.checkJSONPayloadBackstop(w, resp) {
		return
	}
	writeControlJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePortalSessionCookie(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	serviceName := strings.TrimSpace(r.PathValue("service"))
	if _, err := domain.NewRunID(serviceName); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid portal service name")
		return
	}
	target, found, err := s.lookupSessionTarget(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	services, _, loadErr := LoadPortalServicesConfig(s.sessionPortalRepoRoot(target))
	if loadErr != nil {
		writeBoundaryError(w, loadErr)
		return
	}
	var matched bool
	for _, svc := range services {
		if svc.Name == serviceName {
			matched = true
			break
		}
	}
	if !matched {
		writeControlError(w, http.StatusNotFound, "not_found", "portal service not configured")
		return
	}

	principal, authMethod, _, _ := s.authenticateRequest(r, false)
	role := effectivePrincipalRole(principal, authMethod)
	subject := auditActorForRequest(r)
	tok, err := s.portalAuth.mint("portal", sessionID, serviceName, role, subject, s.now().UTC())
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	portalPrefix := fmt.Sprintf("/api/v1/sessions/%s/portals/%s/", sessionID, serviceName)
	cookie := &http.Cookie{ //nolint:gosec // HttpOnly and SameSite=Strict enforced; Secure enabled on TLS/HTTPS and false only on local HTTP loopback (2026-12-24)
		Name:     portalAuthCookieName,
		Value:    tok,
		Path:     portalPrefix,
		MaxAge:   int(defaultScopedIframeAuthTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
	w.Header().Set("Cache-Control", "no-store")
	writeControlJSON(w, http.StatusOK, map[string]any{
		"service":    serviceName,
		"proxy_path": fmt.Sprintf("%s_cap/%s/", portalPrefix, tok),
	})
}

func (s *Server) handlePortalProxy(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	serviceName := strings.TrimSpace(r.PathValue("service"))
	if _, err := domain.NewRunID(serviceName); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid portal service name")
		return
	}
	if strings.TrimSpace(r.Header.Get(portalLoopHeaderName)) != "" {
		writeControlError(w, http.StatusLoopDetected, "path_denied", "portal proxy loop detected")
		return
	}
	if !isAllowedPortalHTTPMethod(r.Method) {
		w.Header().Set("Allow", "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE")
		writeControlError(w, http.StatusMethodNotAllowed, "method_not_allowed", "http method not allowed on preview portal")
		return
	}

	// Enforce caller transport boundary: loopback or PairBridge E2EE only (aligned with Z3 Model 2).
	_, hasPairScope := pairScopeFromContext(r.Context())
	if !hasPairScope && (!isLoopbackRemoteAddr(r.RemoteAddr) || hasProxyForwardingHeaders(r)) {
		s.recordAudit(sessionID, "remote", "control.portal.caller_deny", "deny", "non_loopback_caller")
		writeControlError(w, http.StatusForbidden, "forbidden", "preview portals are restricted to loopback or PairBridge E2EE callers")
		return
	}

	rawRest := r.PathValue("rest")
	subPath := rawRest
	capToken := ""
	capPrefix := ""
	if strings.HasPrefix(rawRest, "_cap/") {
		after := strings.TrimPrefix(rawRest, "_cap/")
		if tokPart, tailPart, ok := strings.Cut(after, "/"); ok && tokPart != "" {
			capToken = tokPart
			subPath = tailPart
			capPrefix = "/_cap/" + capToken
		} else if after != "" {
			capToken = after
			subPath = ""
			capPrefix = "/_cap/" + capToken
		}
	}

	var (
		role       domain.PrincipalRole
		subject    string
		failStatus int
		authed     bool
	)
	if capToken != "" {
		if entry, ok := s.portalAuth.lookup("portal", sessionID, serviceName, capToken, s.now().UTC()); ok {
			role = entry.role
			subject = entry.subject
			authed = true
		} else {
			failStatus = http.StatusUnauthorized
		}
	} else {
		role, subject, failStatus, authed = s.authenticateScopedIframeRequest(r, "portal", sessionID, serviceName, portalAuthCookieName)
	}
	if !authed {
		if failStatus == http.StatusForbidden {
			s.recordAudit(sessionID, "session", "control.portal.csrf_deny", "deny", serviceName)
			writeControlError(w, http.StatusForbidden, "csrf_denied", "missing or invalid csrf token for portal mutation")
			return
		}
		s.recordAudit(sessionID, "anonymous", "control.portal.auth_deny", "deny", serviceName)
		writeControlError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing control token")
		return
	}
	if isMutatingHTTPMethod(r.Method) && !role.CanMutate() {
		s.recordAudit(sessionID, subject, "control.portal.rbac_deny", "deny", "viewer_mutation_denied")
		writeControlError(w, http.StatusForbidden, "forbidden", "read-only viewer role cannot mutate preview portal")
		return
	}

	target, found, err := s.lookupSessionTarget(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	services, _, loadErr := LoadPortalServicesConfig(s.sessionPortalRepoRoot(target))
	if loadErr != nil {
		writeBoundaryError(w, loadErr)
		return
	}
	var svcSpec *domain.PortalServiceSpec
	for i := range services {
		if services[i].Name == serviceName {
			svcSpec = &services[i]
			break
		}
	}
	if svcSpec == nil {
		writeControlError(w, http.StatusNotFound, "not_found", "portal service not configured")
		return
	}

	resolvedURL, verr := svcSpec.ResolvedLoopbackURL()
	if verr != nil {
		writeControlError(w, http.StatusForbidden, "path_denied", "portal target failed loopback validation")
		return
	}
	upstreamBase, err := url.Parse(resolvedURL)
	if err != nil {
		writeControlError(w, http.StatusForbidden, "path_denied", "invalid portal target url")
		return
	}
	// Block self-dialing ANY OAP control server or PairBridge listening port (independent of spoofable Host).
	upstreamPort := upstreamBase.Port()
	if s.isOwnedPort(upstreamPort) {
		writeControlError(w, http.StatusForbidden, "path_denied", "portal upstream cannot target an oap server or pair bridge port")
		return
	}
	if localAddr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && localAddr != nil {
		if _, localPort, lerr := net.SplitHostPort(localAddr.String()); lerr == nil && localPort != "" && localPort == upstreamPort {
			writeControlError(w, http.StatusForbidden, "path_denied", "portal upstream cannot target the oap control server port")
			return
		}
	}
	if _, reqPort, perr := net.SplitHostPort(strings.TrimSpace(r.Host)); perr == nil && reqPort != "" && reqPort == upstreamPort {
		writeControlError(w, http.StatusForbidden, "path_denied", "portal upstream cannot target the oap control server port")
		return
	}

	if strings.Contains(subPath, "..") || strings.ContainsRune(subPath, '\\') {
		writeControlError(w, http.StatusForbidden, "path_denied", "unsafe portal sub-path")
		return
	}

	allowOpaqueNullCORS := capToken != "" && authed && strings.EqualFold(strings.TrimSpace(r.Header.Get("Origin")), "null")
	if r.Method == http.MethodOptions && allowOpaqueNullCORS {
		if rawACRM := strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")); rawACRM != "" {
			reqMethod := strings.ToUpper(rawACRM)
			if !isAllowedPortalHTTPMethod(reqMethod) {
				w.Header().Set("Allow", "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE")
				writeControlError(w, http.StatusMethodNotAllowed, "method_not_allowed", "requested preflight method not allowed on preview portal")
				return
			}
			if isMutatingHTTPMethod(reqMethod) && !role.CanMutate() {
				s.recordAudit(sessionID, subject, "control.portal.rbac_deny", "deny", "viewer_mutation_denied")
				writeControlError(w, http.StatusForbidden, "forbidden", "read-only viewer role cannot mutate preview portal")
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", "null")
			if role.CanMutate() {
				w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE")
			} else {
				w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
			}
			if allowedHdrs := sanitizeAllowedPortalCORSHeaders(r.Header.Get("Access-Control-Request-Headers")); allowedHdrs != "" {
				w.Header().Set("Access-Control-Allow-Headers", allowedHdrs)
			}
			w.Header().Set("Access-Control-Max-Age", "60")
			w.Header().Set("Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	targetURL := *upstreamBase
	targetURL.Path = strings.TrimRight(upstreamBase.Path, "/") + "/" + strings.TrimPrefix(subPath, "/")
	targetURL.RawQuery = r.URL.RawQuery

	if r.ContentLength > maxPortalRequestBodyBytes {
		writeControlError(w, http.StatusRequestEntityTooLarge, "invalid_input", "portal request body exceeds size limit")
		return
	}

	var (
		reqBody     io.Reader
		limitedBody *portalMaxBytesReader
	)
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		limitedBody = &portalMaxBytesReader{
			rc: http.MaxBytesReader(w, r.Body, maxPortalRequestBodyBytes),
		}
		reqBody = limitedBody
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), reqBody)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "cannot build portal upstream request")
		return
	}
	if r.ContentLength > 0 {
		outReq.ContentLength = r.ContentLength
	}
	for k, vals := range r.Header {
		if isStrippedPortalRequestHeader(k) {
			continue
		}
		for _, v := range vals {
			outReq.Header.Add(k, v)
		}
	}
	outReq.Header.Set("Accept-Encoding", "identity")
	outReq.Header.Set(portalLoopHeaderName, "1")

	client := &http.Client{
		Transport: s.portalTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(outReq) //nolint:gosec // strict loopback-only anti-SSRF transport verified at parse and connect time (2026-12-24)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) || (limitedBody != nil && limitedBody.exceeded.Load()) {
			writeControlError(w, http.StatusRequestEntityTooLarge, "invalid_input", "portal request body exceeds size limit")
			return
		}
		writeControlError(w, http.StatusBadGateway, "upstream_failed", "loopback portal service unreachable")
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if limitedBody != nil && limitedBody.exceeded.Load() {
		writeControlError(w, http.StatusRequestEntityTooLarge, "invalid_input", "portal request body exceeds size limit")
		return
	}

	portalPrefix := fmt.Sprintf("/api/v1/sessions/%s/portals/%s%s", sessionID, serviceName, capPrefix)
	var rewrittenLocation string
	rawLocations := make([]string, 0, len(resp.Header.Values("Location")))
	for _, lv := range resp.Header.Values("Location") {
		if trimmedLoc := strings.TrimSpace(lv); trimmedLoc != "" {
			rawLocations = append(rawLocations, trimmedLoc)
		}
	}
	if len(rawLocations) > 1 {
		writeControlError(w, http.StatusBadGateway, "path_denied", "portal blocked ambiguous multi-location upstream redirect")
		return
	}
	if len(rawLocations) == 1 {
		safeLoc, okLoc := validateAndRewritePortalRedirect(rawLocations[0], upstreamBase, portalPrefix)
		if !okLoc {
			writeControlError(w, http.StatusBadGateway, "path_denied", "portal blocked unsafe or non-loopback upstream redirect")
			return
		}
		rewrittenLocation = safeLoc
	}

	// Strictly parse & canonicalize upstream Content-Type to defeat duplicate/comma MIME smuggling
	// (WHATWG MIME Sniffing §3 picks the last valid Content-Type value).
	ctVals := resp.Header.Values("Content-Type")
	if len(ctVals) > 1 {
		writeControlError(w, http.StatusBadGateway, "path_denied", "portal blocked ambiguous multi-content-type response")
		return
	}
	var (
		mimeType    string
		canonicalCT string
	)
	if len(ctVals) == 1 && strings.TrimSpace(ctVals[0]) != "" {
		if strings.Contains(ctVals[0], ",") {
			writeControlError(w, http.StatusBadGateway, "path_denied", "portal blocked comma-smuggled content-type response")
			return
		}
		parsedType, parsedParams, perr := mime.ParseMediaType(ctVals[0])
		if perr != nil {
			writeControlError(w, http.StatusBadGateway, "path_denied", "portal blocked malformed content-type response")
			return
		}
		mimeType = strings.ToLower(strings.TrimSpace(parsedType))
		canonicalCT = mime.FormatMediaType(mimeType, parsedParams)
		if canonicalCT == "" {
			canonicalCT = mimeType
		}
	}
	if strings.HasPrefix(mimeType, "multipart/") {
		writeControlError(w, http.StatusBadGateway, "path_denied", "portal blocked multipart response")
		return
	}
	isHTML := mimeType == "text/html" || mimeType == "application/xhtml+xml"

	// Buffer HTML up front (with overflow detection and bounded read timer) before writing
	// headers so oversized/stalled HTML returns a clean 502 while non-HTML streams indefinitely.
	var htmlBytes []byte
	if isHTML {
		htmlTimer := time.AfterFunc(portalProxyTimeout, func() { _ = resp.Body.Close() })
		var rerr error
		htmlBytes, rerr = io.ReadAll(io.LimitReader(resp.Body, maxPortalHTMLBodyBytes+1))
		htmlTimer.Stop()
		if rerr != nil {
			writeControlError(w, http.StatusBadGateway, "upstream_failed", "cannot read portal html response")
			return
		}
		if len(htmlBytes) > maxPortalHTMLBodyBytes {
			writeControlError(w, http.StatusBadGateway, "upstream_failed", "portal html response exceeds size limit")
			return
		}
	}

	for k, vals := range resp.Header {
		if isStrippedPortalResponseHeader(k) {
			continue
		}
		if isHTML && strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	if allowOpaqueNullCORS {
		// Permit opaque null-origin module scripts and fetch() inside capability-scoped
		// sandboxed iframes without ever granting Access-Control-Allow-Credentials.
		w.Header().Set("Access-Control-Allow-Origin", "null")
		w.Header().Add("Vary", "Origin")
	}
	if canonicalCT != "" {
		w.Header().Set("Content-Type", canonicalCT)
	}
	if rewrittenLocation != "" {
		w.Header().Set("Location", rewrittenLocation)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Cache-Control", "no-store")

	if !isHTML {
		if !isPassivePortalSubresourceMIME(mimeType) {
			w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; frame-ancestors 'self'")
		}
		streamPortalResponse(r.Context(), w, resp)
		return
	}

	nonce := generateScriptNonce()
	upstreamCSP := strings.Join(resp.Header.Values("Content-Security-Policy"), ", ")
	parentOrigin := deriveRequestOrigin(r, s.cookieSecure(r))
	portalOriginPrefix := ""
	if parentOrigin != "" {
		portalOriginPrefix = sanitizeCSPSource(parentOrigin + portalPrefix + "/")
	}
	// Always enforce OAP's mandatory opaque sandbox + frame-ancestors as an independent CSP header
	// so comma-separated or malformed upstream CSP policies can never weaken isolation.
	w.Header().Add("Content-Security-Policy", "sandbox allow-scripts allow-forms; frame-ancestors 'self'")
	if adapted := buildPortalHTMLCSP(upstreamCSP, nonce, portalOriginPrefix); adapted != "" {
		w.Header().Add("Content-Security-Policy", adapted)
	}
	injected := injectVisualFeedbackWidget(string(htmlBytes), serviceName, parentOrigin, nonce)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write([]byte(injected)) //nolint:gosec // authenticated sandboxed opaque-origin loopback preview with nonce-gated feedback widget (2026-12-24)
}

func streamPortalResponse(ctx context.Context, w http.ResponseWriter, resp *http.Response) {
	w.WriteHeader(resp.StatusCode)
	flusher, canFlush := w.(http.Flusher)
	if canFlush {
		flusher.Flush()
	}
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if rerr == io.EOF {
			return
		}
		if rerr != nil {
			if ctx.Err() == nil {
				// Abort the HTTP response so clients observe a transport error rather than a clean EOF.
				panic(http.ErrAbortHandler)
			}
			return
		}
	}
}

func isAllowedPortalHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isPassivePortalSubresourceMIME(mimeType string) bool {
	switch mimeType {
	case "text/css", "application/javascript", "text/javascript", "application/json", "text/plain",
		"application/wasm", "image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon", "image/vnd.microsoft.icon":
		return true
	default:
		return strings.HasPrefix(mimeType, "font/")
	}
}

func hasUnsafeRedirectTraversal(raw string) bool {
	if strings.ContainsRune(raw, '\\') {
		return true
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func validateAndRewritePortalRedirect(rawLoc string, upstreamBase *url.URL, portalPrefix string) (string, bool) {
	if strings.HasPrefix(rawLoc, "//") || strings.ContainsAny(rawLoc, "\r\n\x00\\") {
		return "", false
	}
	parsed, err := url.Parse(rawLoc)
	if err != nil || parsed.User != nil {
		return "", false
	}
	// Protocol-relative or scheme-less host redirect (e.g. //evil.example) fails closed.
	if parsed.Scheme == "" && parsed.Host != "" {
		return "", false
	}
	if hasUnsafeRedirectTraversal(parsed.Path) || hasUnsafeRedirectTraversal(parsed.EscapedPath()) {
		return "", false
	}
	if !parsed.IsAbs() {
		relPath := parsed.Path
		if relPath == "" {
			relPath = "/"
		}
		if strings.HasPrefix(relPath, portalPrefix+"/") || relPath == portalPrefix {
			relPath = strings.TrimPrefix(relPath, portalPrefix)
		}
		cleaned := path.Clean("/" + strings.TrimPrefix(relPath, "/"))
		out := url.URL{Path: portalPrefix + cleaned, RawQuery: parsed.RawQuery, Fragment: parsed.Fragment}
		return out.String(), true
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if host != "localhost" && host != "::1" && host != "127.0.0.1" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", false
		}
	}
	port := parsed.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if pNum, perr := strconv.Atoi(port); perr != nil || pNum < 1 || pNum > 65535 {
		return "", false
	}
	// Only permit absolute redirects staying on the exact same configured loopback upstream port.
	if port != upstreamBase.Port() {
		return "", false
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(parsed.Path, "/"))
	out := url.URL{Path: portalPrefix + cleaned, RawQuery: parsed.RawQuery, Fragment: parsed.Fragment}
	return out.String(), true
}

func deriveRequestOrigin(r *http.Request, secure bool) string {
	if r == nil || strings.TrimSpace(r.Host) == "" {
		return ""
	}
	scheme := "http"
	if secure {
		scheme = "https"
	}
	return scheme + "://" + strings.TrimSpace(r.Host)
}

func isStrippedPortalRequestHeader(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "authorization", "cookie", "x-oap-csrf", "oap-proxy-token", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "accept-encoding", "host":
		return true
	default:
		return false
	}
}

func isValidPortalHeaderToken(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return false
		}
	}
	return true
}

func sanitizeAllowedPortalCORSHeaders(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	seen := make(map[string]bool)
	out := make([]string, 0, 8)
	for _, part := range strings.Split(raw, ",") {
		hdr := strings.TrimSpace(part)
		lower := strings.ToLower(hdr)
		if !isValidPortalHeaderToken(hdr) || isStrippedPortalRequestHeader(lower) || lower == strings.ToLower(portalLoopHeaderName) {
			continue
		}
		if seen[lower] {
			continue
		}
		seen[lower] = true
		out = append(out, hdr)
	}
	return strings.Join(out, ", ")
}

func isStrippedPortalResponseHeader(k string) bool {
	lower := strings.ToLower(strings.TrimSpace(k))
	if strings.HasPrefix(lower, "access-control-") {
		return true
	}
	switch lower {
	case "set-cookie", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
		"content-type", "location",
		"content-security-policy", "content-security-policy-report-only", "x-frame-options", "service-worker-allowed":
		return true
	default:
		return false
	}
}

func generateScriptNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "oapfallbacknonce"
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func sanitizeCSPSource(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c == ';' || c == ',' || c == '\'' || c == '"' || c == '<' || c == '>' || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func expandOpaquePortalSelf(tail, portalOriginPrefix string) string {
	if portalOriginPrefix == "" || tail == "" {
		return tail
	}
	tokens := strings.Fields(tail)
	out := make([]string, 0, len(tokens)+1)
	for _, tok := range tokens {
		out = append(out, tok)
		if strings.EqualFold(tok, "'self'") {
			out = append(out, portalOriginPrefix)
		}
	}
	return strings.Join(out, " ")
}

func appendNonceIfNeeded(tail, nonce string) string {
	low := strings.ToLower(tail)
	// Per CSP2/3, adding 'nonce-...' disables 'unsafe-inline'; only append nonce when upstream
	// does not rely on bare 'unsafe-inline' (or already uses a nonce/hash).
	if !strings.Contains(low, "'unsafe-inline'") || strings.Contains(low, "'nonce-") || strings.Contains(low, "'sha256-") {
		if strings.TrimSpace(tail) == "" {
			return "'nonce-" + nonce + "'"
		}
		return tail + " 'nonce-" + nonce + "'"
	}
	return tail
}

// buildPortalHTMLCSP adapts an upstream Content-Security-Policy (including comma-separated multi-policy
// headers and CSP3 script-src-elem/style-src-elem directives) so proxied subresources and the injected
// Visual Feedback Widget work inside an opaque null-origin sandbox while never weakening OAP's
// separate mandatory `sandbox allow-scripts allow-forms; frame-ancestors 'self'` header.
func buildPortalHTMLCSP(upstreamCSP, nonce, portalOriginPrefix string) string {
	trimmed := strings.TrimSpace(upstreamCSP)
	if trimmed == "" {
		return ""
	}
	policies := strings.Split(trimmed, ",")
	adaptedPolicies := make([]string, 0, len(policies))

	for _, rawPolicy := range policies {
		pol := strings.TrimSpace(rawPolicy)
		if pol == "" {
			continue
		}
		parts := strings.Split(pol, ";")
		out := make([]string, 0, len(parts)+2)
		var defaultSrcTail string
		hasScriptSrc := false
		hasStyleSrc := false

		for _, p := range parts {
			dir := strings.TrimSpace(p)
			if dir == "" {
				continue
			}
			fields := strings.Fields(dir)
			if len(fields) == 0 {
				continue
			}
			name := strings.ToLower(fields[0])
			tail := strings.TrimSpace(dir[len(fields[0]):])
			switch name {
			case "sandbox", "frame-ancestors":
				// Handled strictly by OAP's independent mandatory CSP header.
				continue
			case "default-src":
				expanded := expandOpaquePortalSelf(tail, portalOriginPrefix)
				defaultSrcTail = expanded
				out = append(out, name+" "+expanded)
			case "script-src", "script-src-elem":
				expanded := expandOpaquePortalSelf(tail, portalOriginPrefix)
				out = append(out, name+" "+appendNonceIfNeeded(expanded, nonce))
				if name == "script-src" {
					hasScriptSrc = true
				}
			case "style-src", "style-src-elem":
				expanded := expandOpaquePortalSelf(tail, portalOriginPrefix)
				out = append(out, name+" "+appendNonceIfNeeded(expanded, nonce))
				if name == "style-src" {
					hasStyleSrc = true
				}
			case "img-src", "connect-src", "font-src", "media-src", "worker-src", "child-src", "manifest-src", "form-action":
				expanded := expandOpaquePortalSelf(tail, portalOriginPrefix)
				if expanded != "" {
					out = append(out, name+" "+expanded)
				} else {
					out = append(out, dir)
				}
			default:
				out = append(out, dir)
			}
		}
		if defaultSrcTail != "" {
			if !hasScriptSrc {
				out = append(out, "script-src "+appendNonceIfNeeded(defaultSrcTail, nonce))
			}
			if !hasStyleSrc {
				out = append(out, "style-src "+appendNonceIfNeeded(defaultSrcTail, nonce))
			}
		}
		if len(out) > 0 {
			adaptedPolicies = append(adaptedPolicies, strings.Join(out, "; "))
		}
	}
	return strings.Join(adaptedPolicies, ", ")
}

func injectVisualFeedbackWidget(rawHTML, serviceName, parentOrigin, nonce string) string {
	styleTag := `<style nonce="` + nonce + `" data-oap-vfw-style="1">` + visualFeedbackWidgetCSS + `</style>`
	scriptTag := `<script nonce="` + nonce + `" data-oap-feedback-widget="1">` + VisualFeedbackWidgetScript(serviceName, parentOrigin) + `</script>`
	snippet := styleTag + scriptTag
	if idx := lastIndexASCIIFold(rawHTML, "</body>"); idx >= 0 {
		return rawHTML[:idx] + snippet + rawHTML[idx:]
	}
	return rawHTML + snippet
}

// indexASCIIFold finds the first byte index of lowercase ASCII needle in raw using
// pure ASCII byte folding (1:1 byte-length preserving, immune to multi-byte UTF-8 shift/panic).
func indexASCIIFold(raw, lowerASCII string) int {
	n := len(lowerASCII)
	if n == 0 || len(raw) < n {
		return -1
	}
	for i := 0; i <= len(raw)-n; i++ {
		matched := true
		for j := 0; j < n; j++ {
			b := raw[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerASCII[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}

// lastIndexASCIIFold finds the last byte index of lowercase ASCII needle in raw without
// allocating or shifting multi-byte UTF-8 offsets.
func lastIndexASCIIFold(raw, lowerASCII string) int {
	n := len(lowerASCII)
	if n == 0 || len(raw) < n {
		return -1
	}
	for i := len(raw) - n; i >= 0; i-- {
		matched := true
		for j := 0; j < n; j++ {
			b := raw[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerASCII[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}

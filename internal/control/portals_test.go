package control_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestVisualFeedbackWidgetScriptUnder5KB(t *testing.T) {
	t.Parallel()
	script := control.VisualFeedbackWidgetScript("preview-web-service", "http://127.0.0.1:4242")
	if len(script) == 0 {
		t.Fatal("visual feedback widget script must not be empty")
	}
	if len(script) >= control.MaxVisualFeedbackWidgetBytes {
		t.Fatalf("visual feedback widget script size %d bytes exceeds strict < 5 KB (%d bytes) budget", len(script), control.MaxVisualFeedbackWidgetBytes)
	}
	if strings.Contains(script, "cssText") {
		t.Fatal("visual feedback widget must not use style.cssText (violates strict CSP)")
	}
	if !strings.Contains(script, "oap.visual_feedback.v1") || !strings.Contains(script, "w.parent") {
		t.Fatal("visual feedback widget missing expected postMessage contract or parent verification")
	}
}

func TestPortalsLoopbackOnlyAuthHeaderStripWidgetInjectionAndSSRFReject(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Spin up local loopback dev service verifying sensitive headers are stripped.
	var sawSensitiveHeader atomic.Bool
	var devURL string
	devSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-OAP-CSRF") != "" {
			sawSensitiveHeader.Store(true)
		}
		switch r.URL.Path {
		case "/redirect-meta":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
			return
		case "/redirect-proto-rel":
			w.Header().Set("Location", "//evil.example/pwn")
			w.WriteHeader(http.StatusFound)
			return
		case "/redirect-traversal":
			w.Header().Set("Location", devURL+"/../../../../api/v1/sessions")
			w.WriteHeader(http.StatusFound)
			return
		case "/redirect-rel-traversal":
			w.Header().Set("Location", "../../../auth/login")
			w.WriteHeader(http.StatusFound)
			return
		case "/redirect-local":
			w.Header().Set("Location", devURL+"/next?ok=1#sec")
			w.WriteHeader(http.StatusFound)
			return
		case "/logo.svg":
			w.Header().Set("Content-Type", "image/svg+xml")
			_, _ = io.WriteString(w, `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
			return
		case "/report.pdf":
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = io.WriteString(w, "%PDF-1.4\n")
			return
		case "/multipart":
			w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary=frame")
			_, _ = io.WriteString(w, "--frame\r\nContent-Type: text/html\r\n\r\n<script>alert(1)</script>\r\n--frame--")
			return
		case "/csp-comma":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self', frame-ancestors *")
			_, _ = io.WriteString(w, "<!doctype html><html><body><p>Comma CSP</p></body></html>")
			return
		case "/csp3-elem":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src-elem 'self'; style-src-elem 'self'")
			_, _ = io.WriteString(w, "<!doctype html><html><body><p>CSP3</p></body></html>")
			return
		case "/csp-unsafe-inline":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
			_, _ = io.WriteString(w, "<!doctype html><html><body><p>Inline</p></body></html>")
			return
		case "/ct-dup":
			w.Header().Add("Content-Type", "image/png")
			w.Header().Add("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<script>alert(1)</script>")
			return
		case "/ct-comma":
			w.Header().Set("Content-Type", "image/png; a=b, text/html")
			_, _ = io.WriteString(w, "<script>alert(1)</script>")
			return
		case "/loc-multi":
			w.Header().Add("Location", "   ")
			w.Header().Add("Location", "https://evil.example/pwn")
			w.WriteHeader(http.StatusFound)
			return
		case "/csp-multi-hdr":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Add("Content-Security-Policy", "default-src 'self'")
			w.Header().Add("Content-Security-Policy", "img-src 'self' data:")
			_, _ = io.WriteString(w, "<!doctype html><html><body><p>Multi CSP</p></body></html>")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src-attr 'none'")
		_, _ = io.WriteString(w, "<!doctype html><html><body><h1 id='hero'>Local Preview</h1></body></html>")
	}))
	defer devSrv.Close()
	devURL = devSrv.URL

	repoDir := t.TempDir()
	worktreeDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, ".oap"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(worktreeDir, ".oap"), 0o700); err != nil {
		t.Fatal(err)
	}
	servicesYAML := fmt.Sprintf("services:\n  - name: web\n    url: %s\n    health_path: /\n    description: Local web dev app\n", devSrv.URL)
	if err := os.WriteFile(filepath.Join(repoDir, ".oap", "services.yaml"), []byte(servicesYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	// Untrusted agent-editable worktree tries to inject an extra portal service — MUST be ignored!
	if err := os.WriteFile(filepath.Join(worktreeDir, ".oap", "services.yaml"), []byte("services:\n  - name: injected\n    url: "+devSrv.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	const opTok = "oap-test-portal-op-token"
	srv, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: opTok})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		ts.Close()
	}()

	now := time.Now().UTC()
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-portal-1", RepoRoot: repoDir, WorktreePath: worktreeDir, BaseCommit: "def456", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Unauthenticated request to portal proxy MUST return 401!
	unauthReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web/", nil)
	unauthResp, err := ts.Client().Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated portal request, got %d", unauthResp.StatusCode)
	}

	// 2. List portals returns validated loopback service strictly from trusted RepoRoot (NOT WorktreePath!).
	listReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals", nil)
	listReq.Header.Set("Authorization", "Bearer "+opTok)
	listResp, err := ts.Client().Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	var listBody struct {
		Services []control.PortalServiceView `json:"services"`
	}
	_ = json.NewDecoder(listResp.Body).Decode(&listBody)
	_ = listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK || len(listBody.Services) != 1 || listBody.Services[0].Name != "web" {
		t.Fatalf("unexpected portal list response (must ignore worktree .oap/services.yaml): status=%d body=%+v", listResp.StatusCode, listBody)
	}

	// 3. Authenticated portal proxy strips OAP auth/cookies, injects < 5 KB widget with strict sandbox & style/script nonces!
	proxReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web/", nil)
	proxReq.Header.Set("Authorization", "Bearer "+opTok)
	proxReq.Header.Set("Cookie", "oap_session=sensitive-secret")
	proxReq.Header.Set("X-OAP-CSRF", "csrf-secret")
	proxResp, err := ts.Client().Do(proxReq)
	if err != nil {
		t.Fatal(err)
	}
	htmlRaw, _ := io.ReadAll(proxResp.Body)
	_ = proxResp.Body.Close()
	if proxResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from portal proxy, got %d", proxResp.StatusCode)
	}
	if sawSensitiveHeader.Load() {
		t.Fatal("portal proxy leaked Authorization, Cookie, or X-OAP-CSRF header to local dev service")
	}
	htmlStr := string(htmlRaw)
	if !strings.Contains(htmlStr, `data-oap-feedback-widget="1"`) || !strings.Contains(htmlStr, `data-oap-vfw-style="1"`) || !strings.Contains(htmlStr, "Local Preview") {
		t.Fatalf("expected injected visual feedback widget + nonce style in proxied HTML, got %q", htmlStr)
	}
	cspHeaders := proxResp.Header.Values("Content-Security-Policy")
	cspJoined := strings.Join(cspHeaders, " || ")
	if len(cspHeaders) < 2 || cspHeaders[0] != "sandbox allow-scripts allow-forms; frame-ancestors 'self'" ||
		strings.Contains(cspJoined, "allow-same-origin") ||
		!strings.Contains(cspJoined, "script-src ") || !strings.Contains(cspJoined, "style-src ") {
		t.Fatalf("expected independent mandatory sandbox header + adapted script-src/style-src nonces, got %q", cspHeaders)
	}

	// 3b. Active SVG and non-passive PDF receive fail-closed sandbox CSP; multipart/x-mixed-replace is blocked with 502!
	for _, nonHTML := range []string{"/logo.svg", "/report.pdf"} {
		nrReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web"+nonHTML, nil)
		nrReq.Header.Set("Authorization", "Bearer "+opTok)
		nrResp, err := ts.Client().Do(nrReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = nrResp.Body.Close()
		if nrCSP := nrResp.Header.Get("Content-Security-Policy"); !strings.Contains(nrCSP, "sandbox;") || !strings.Contains(nrCSP, "default-src 'none'") {
			t.Fatalf("expected strict sandbox CSP on %s response, got %q", nonHTML, nrCSP)
		}
	}
	mpReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web/multipart", nil)
	mpReq.Header.Set("Authorization", "Bearer "+opTok)
	mpResp, err := ts.Client().Do(mpReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = mpResp.Body.Close()
	if mpResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 blocking multipart/x-mixed-replace response, got %d", mpResp.StatusCode)
	}

	// 3b2. Duplicate/comma-smuggled Content-Type and multi-Location headers MUST fail closed with 502!
	for _, smugglePath := range []string{"/ct-dup", "/ct-comma", "/loc-multi"} {
		smReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web"+smugglePath, nil)
		smReq.Header.Set("Authorization", "Bearer "+opTok)
		smResp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(smReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = smResp.Body.Close()
		if smResp.StatusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 blocking header smuggling on %s, got %d", smugglePath, smResp.StatusCode)
		}
	}

	// 3b3. Multiple upstream CSP headers are ALL preserved and adapted (not silently dropped)!
	multiCSPReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web/csp-multi-hdr", nil)
	multiCSPReq.Header.Set("Authorization", "Bearer "+opTok)
	multiCSPResp, err := ts.Client().Do(multiCSPReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = multiCSPResp.Body.Close()
	multiCSPJoined := strings.Join(multiCSPResp.Header.Values("Content-Security-Policy"), " || ")
	if !strings.Contains(multiCSPJoined, "img-src 'self' http://") {
		t.Fatalf("expected second upstream CSP header (img-src) preserved and adapted, got %q", multiCSPJoined)
	}

	// 3c. Comma-injected upstream `frame-ancestors *` MUST be stripped while mandatory sandbox + frame-ancestors 'self' holds!
	commaReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web/csp-comma", nil)
	commaReq.Header.Set("Authorization", "Bearer "+opTok)
	commaResp, err := ts.Client().Do(commaReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = commaResp.Body.Close()
	commaJoined := strings.Join(commaResp.Header.Values("Content-Security-Policy"), " || ")
	if strings.Contains(commaJoined, "frame-ancestors *") || !strings.Contains(commaJoined, "sandbox allow-scripts allow-forms; frame-ancestors 'self'") {
		t.Fatalf("comma-injected upstream CSP weakened isolation: %v", commaResp.Header.Values("Content-Security-Policy"))
	}

	// 3d. CSP3 script-src-elem/style-src-elem expand 'self' + add nonce; default-src 'self' 'unsafe-inline' preserves inline scripts!
	csp3Req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web/csp3-elem", nil)
	csp3Req.Header.Set("Authorization", "Bearer "+opTok)
	csp3Resp, err := ts.Client().Do(csp3Req)
	if err != nil {
		t.Fatal(err)
	}
	_ = csp3Resp.Body.Close()
	csp3Joined := strings.Join(csp3Resp.Header.Values("Content-Security-Policy"), " || ")
	if !strings.Contains(csp3Joined, "script-src-elem 'self' http://") || !strings.Contains(csp3Joined, "style-src-elem 'self' http://") {
		t.Fatalf("expected CSP3 script-src-elem/style-src-elem expansion + nonce, got %q", csp3Joined)
	}

	inlineReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web/csp-unsafe-inline", nil)
	inlineReq.Header.Set("Authorization", "Bearer "+opTok)
	inlineResp, err := ts.Client().Do(inlineReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = inlineResp.Body.Close()
	inlineJoined := strings.Join(inlineResp.Header.Values("Content-Security-Policy"), " || ")
	if strings.Contains(inlineJoined, "'nonce-") {
		t.Fatalf("must not append nonce when upstream default-src allows bare 'unsafe-inline': %q", inlineJoined)
	}

	// 3e. Non-standard HTTP/WebDAV methods (MOVE/PROPPATCH) MUST return 405 Method Not Allowed!
	webdavReq, _ := http.NewRequestWithContext(ctx, "MOVE", ts.URL+"/api/v1/sessions/craft-portal-1/portals/web/", nil)
	webdavReq.Header.Set("Authorization", "Bearer "+opTok)
	webdavResp, err := ts.Client().Do(webdavReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = webdavResp.Body.Close()
	if webdavResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 Method Not Allowed on WebDAV MOVE, got %d", webdavResp.StatusCode)
	}

	// 4. Upstream redirects: metadata IP, protocol-relative //evil.example, and .. traversal MUST fail closed with 502;
	// loopback redirect with query/fragment MUST rewrite safely under portal prefix!
	noFollowClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, badPath := range []string{"/redirect-meta", "/redirect-proto-rel", "/redirect-traversal", "/redirect-rel-traversal"} {
		redirReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web"+badPath, nil)
		redirReq.Header.Set("Authorization", "Bearer "+opTok)
		redirResp, err := noFollowClient.Do(redirReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = redirResp.Body.Close()
		if redirResp.StatusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 blocking unsafe redirect %s, got %d", badPath, redirResp.StatusCode)
		}
	}
	okRedirReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web/redirect-local", nil)
	okRedirReq.Header.Set("Authorization", "Bearer "+opTok)
	okRedirResp, err := noFollowClient.Do(okRedirReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = okRedirResp.Body.Close()
	if okRedirResp.StatusCode != http.StatusFound || okRedirResp.Header.Get("Location") != "/api/v1/sessions/craft-portal-1/portals/web/next?ok=1#sec" {
		t.Fatalf("expected rewritten loopback redirect, got status=%d location=%q", okRedirResp.StatusCode, okRedirResp.Header.Get("Location"))
	}

	// 4b. Portal loop header MUST return 508 Loop Detected globally (both portal & non-portal routes!),
	// and untrusted proxy forwarding header MUST return 403!
	for _, loopPath := range []string{"/api/v1/sessions/craft-portal-1/portals/web/", "/api/v1/health"} {
		loopReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+loopPath, nil)
		loopReq.Header.Set("Authorization", "Bearer "+opTok)
		loopReq.Header.Set("X-OAP-Portal-Hop", "1")
		loopResp, err := ts.Client().Do(loopReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = loopResp.Body.Close()
		if loopResp.StatusCode != http.StatusLoopDetected {
			t.Fatalf("expected 508 on portal loop header for %s, got %d", loopPath, loopResp.StatusCode)
		}
	}

	// 4b2. Portal targeting an OAP PairBridge same-UID loopback TCP listener MUST be rejected with 403 (even with spoofed Host)!
	bridge, err := control.StartPairBridge(ctx, srv, control.PairBridgeConfig{EnableLoopbackTCP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bridge.Shutdown(context.Background()) }()
	opBridgeAddr := ""
	for _, reg := range bridge.ServiceRegistrations() {
		if strings.Contains(reg.Name, "operator") {
			opBridgeAddr = reg.TargetAddr
			break
		}
	}
	if opBridgeAddr == "" {
		t.Fatal("expected PairBridge operator loopback TCP addr")
	}
	pbRepo := t.TempDir()
	_ = os.MkdirAll(filepath.Join(pbRepo, ".oap"), 0o700)
	_ = os.WriteFile(filepath.Join(pbRepo, ".oap", "services.yaml"), []byte("services:\n  - name: pbridge\n    url: http://"+opBridgeAddr+"\n"), 0o600)
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-portal-pb", RepoRoot: pbRepo, BaseCommit: "def456", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	pbReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-pb/portals/pbridge/api/v1/health", nil)
	pbReq.Header.Set("Authorization", "Bearer "+opTok)
	pbReq.Host = "127.0.0.1" // spoofed Host without port must NOT bypass owned-port SSRF defense!
	pbResp, err := ts.Client().Do(pbReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = pbResp.Body.Close()
	if pbResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 blocking portal SSRF to PairBridge loopback TCP port %s, got %d", opBridgeAddr, pbResp.StatusCode)
	}

	fwdReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web/", nil)
	fwdReq.Header.Set("Authorization", "Bearer "+opTok)
	fwdReq.Header.Set("X-Forwarded-For", "203.0.113.10")
	fwdResp, err := ts.Client().Do(fwdReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = fwdResp.Body.Close()
	if fwdResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when X-Forwarded-For sent without PairBridge, got %d", fwdResp.StatusCode)
	}

	// 4c. Mint portal session -> verify both cookie and _cap/ path work -> logout -> verify BOTH revoked immediately (401)!
	mintReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web/session", nil)
	mintReq.Header.Set("Authorization", "Bearer "+opTok)
	mintResp, err := ts.Client().Do(mintReq)
	if err != nil {
		t.Fatal(err)
	}
	var mintBody struct {
		ProxyPath string `json:"proxy_path"`
	}
	_ = json.NewDecoder(mintResp.Body).Decode(&mintBody)
	_ = mintResp.Body.Close()
	if mintResp.StatusCode != http.StatusOK || len(mintResp.Cookies()) == 0 || !strings.Contains(mintBody.ProxyPath, "/_cap/") {
		t.Fatalf("expected 200 + portal cookie + _cap path, got %d cookies=%d body=%+v", mintResp.StatusCode, len(mintResp.Cookies()), mintBody)
	}
	portalCookie := mintResp.Cookies()[0]

	// Verify scoped _cap/ path authenticates subresource without cookies (required inside opaque null-origin sandboxed iframe).
	capReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+mintBody.ProxyPath, nil)
	capResp, err := ts.Client().Do(capReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = capResp.Body.Close()
	if capResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 via scoped _cap/ portal path, got %d", capResp.StatusCode)
	}

	logoutReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/auth/logout", nil)
	logoutReq.Header.Set("Authorization", "Bearer "+opTok)
	logoutResp, err := ts.Client().Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /auth/logout, got %d", logoutResp.StatusCode)
	}

	revokedReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-portal-1/portals/web/", nil)
	revokedReq.AddCookie(portalCookie)
	revokedResp, err := ts.Client().Do(revokedReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = revokedResp.Body.Close()
	if revokedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected revoked portal cookie to return 401 after logout, got %d", revokedResp.StatusCode)
	}

	revokedCapReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+mintBody.ProxyPath, nil)
	revokedCapResp, err := ts.Client().Do(revokedCapReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = revokedCapResp.Body.Close()
	if revokedCapResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected revoked _cap/ portal path to return 401 after logout, got %d", revokedCapResp.StatusCode)
	}

	// 5. Non-loopback .oap/services.yaml (metadata / private LAN / DNS rebind) MUST fail closed!
	unsafeDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(unsafeDir, ".oap"), 0o700)
	for _, badURL := range []string{
		"http://169.254.169.254:80",
		"http://192.168.1.50:3000",
		"http://10.0.0.1:8080",
		"http://127.0.0.1.nip.io:3000",
	} {
		_ = os.WriteFile(filepath.Join(unsafeDir, ".oap", "services.yaml"), []byte("services:\n  - name: evil\n    url: "+badURL+"\n"), 0o600)
		if _, _, lerr := control.LoadPortalServicesConfig(unsafeDir); lerr == nil {
			t.Fatalf("expected non-loopback service %q rejected fail-closed", badURL)
		}
	}

	// 6. Connect-time anti-SSRF transport rejects non-loopback IP directly.
	tr := control.NewLoopbackPortalTransport()
	if _, derr := tr.DialContext(ctx, "tcp", "169.254.169.254:80"); derr == nil {
		t.Fatal("expected loopback portal transport to reject 169.254.169.254 at dial time")
	}
	if _, derr := tr.DialContext(ctx, "tcp", "example.com:80"); derr == nil {
		t.Fatal("expected loopback portal transport to reject external host at dial time")
	}
}

func TestLocalSandboxExecutorAllowedReposEnforcesDiscoveredAllowlist(t *testing.T) {
	t.Parallel()
	allowedRepo := t.TempDir()
	disallowedRepo := t.TempDir()
	exec := &control.LocalSandboxExecutor{
		AllowedRepos: []string{allowedRepo},
	}
	if _, err := exec.StartJob(context.Background(), control.QueuedJob{
		RunID: "run-allowlist-deny",
		Repo:  disallowedRepo,
		Mode:  domain.RunModeCraft,
	}); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("expected disallowed repo rejected by AllowedRepos allowlist, got err=%v", err)
	}
}

func TestPairBridgeCapabilityPortalOpaqueSandboxAndCSRFRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	devSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/asset.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, "console.log('ok');")
		case "/submit":
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "submitted")
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<!doctype html><html><body><p>ok</p></body></html>")
		}
	}))
	defer devSrv.Close()

	repoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, ".oap"), 0o700); err != nil {
		t.Fatal(err)
	}
	servicesYAML := fmt.Sprintf("services:\n  - name: web\n    url: %s\n", devSrv.URL)
	if err := os.WriteFile(filepath.Join(repoDir, ".oap", "services.yaml"), []byte(servicesYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	const opTok = "oap-pair-portal-op-tok"
	srv, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: opTok})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	now := time.Now().UTC()
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-pair-portal", RepoRoot: repoDir, BaseCommit: "abc123", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	opBridge := httptest.NewServer(srv.PairScopeHandler(control.PairScopeOperator, ""))
	defer opBridge.Close()
	viewerBridge := httptest.NewServer(srv.PairScopeHandler(control.PairScopeViewer, ""))
	defer viewerBridge.Close()

	// Mint portal capability token over PairScopeOperator with same-origin headers.
	mintReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, opBridge.URL+"/api/v1/sessions/craft-pair-portal/portals/web/session", nil)
	mintReq.Header.Set("Sec-Fetch-Site", "same-origin")
	mintReq.Header.Set("Origin", opBridge.URL)
	mintResp, err := opBridge.Client().Do(mintReq)
	if err != nil {
		t.Fatal(err)
	}
	var mintBody struct {
		ProxyPath string `json:"proxy_path"`
	}
	_ = json.NewDecoder(mintResp.Body).Decode(&mintBody)
	_ = mintResp.Body.Close()
	if mintResp.StatusCode != http.StatusOK || !strings.Contains(mintBody.ProxyPath, "/_cap/") {
		t.Fatalf("expected 200 mint over PairScopeOperator, got %d proxy_path=%q", mintResp.StatusCode, mintBody.ProxyPath)
	}

	// 1. Opaque sandbox GET subresource with Sec-Fetch-Site: cross-site and valid _cap MUST succeed.
	assetReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, opBridge.URL+mintBody.ProxyPath+"asset.js", nil)
	assetReq.Header.Set("Sec-Fetch-Site", "cross-site")
	assetResp, err := opBridge.Client().Do(assetReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = assetResp.Body.Close()
	if assetResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid _cap subresource with cross-site over PairBridge, got %d", assetResp.StatusCode)
	}

	// 2. Bogus _cap token MUST fail closed with 401 (never falls back to ambient PairBridge auth).
	badCapPath := "/api/v1/sessions/craft-pair-portal/portals/web/_cap/invalid-token/asset.js"
	badReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, opBridge.URL+badCapPath, nil)
	badReq.Header.Set("Sec-Fetch-Site", "cross-site")
	badResp, err := opBridge.Client().Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bogus _cap token over PairBridge, got %d", badResp.StatusCode)
	}

	// 3. Opaque sandbox form POST (Origin: null, Sec-Fetch-Site: cross-site) over PairScopeOperator MUST succeed.
	postReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, opBridge.URL+mintBody.ProxyPath+"submit", strings.NewReader("a=1"))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Origin", "null")
	postReq.Header.Set("Sec-Fetch-Site", "cross-site")
	postResp, err := opBridge.Client().Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid _cap form POST with Origin: null over PairScopeOperator, got %d", postResp.StatusCode)
	}

	// 4. Non-null untrusted Origin MUST still fail closed with 403 csrf_denied.
	evilReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, opBridge.URL+mintBody.ProxyPath+"submit", strings.NewReader("a=1"))
	evilReq.Header.Set("Origin", "https://evil.example")
	evilReq.Header.Set("Sec-Fetch-Site", "cross-site")
	evilResp, err := opBridge.Client().Do(evilReq)
	if err != nil {
		t.Fatal(err)
	}
	evilBody, _ := io.ReadAll(evilResp.Body)
	_ = evilResp.Body.Close()
	if evilResp.StatusCode != http.StatusForbidden || !strings.Contains(string(evilBody), "csrf_denied") {
		t.Fatalf("expected 403 csrf_denied for untrusted non-null origin, got %d %s", evilResp.StatusCode, string(evilBody))
	}

	// 5. Non-capability endpoints and uncleaned traversal paths MUST still reject cross-site/null Origin.
	for _, rejectPath := range []string{
		"/api/v1/sessions",
		"/api/v1/sessions/craft-pair-portal/portals/web/session",
		"/api/v1/sessions/craft-pair-portal/portals/web/_cap/tok//asset.js",
		"/api/v1/sessions/craft-pair-portal/portals/web/_cap/tok/../session",
	} {
		rReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, opBridge.URL+rejectPath, nil)
		rReq.Header.Set("Sec-Fetch-Site", "cross-site")
		rReq.Header.Set("Origin", "null")
		rResp, rErr := opBridge.Client().Do(rReq)
		if rErr != nil {
			t.Fatal(rErr)
		}
		rBody, _ := io.ReadAll(rResp.Body)
		_ = rResp.Body.Close()
		if rResp.StatusCode != http.StatusForbidden || !strings.Contains(string(rBody), "csrf_denied") {
			t.Fatalf("expected 403 csrf_denied for %q with cross-site/null Origin, got %d %s", rejectPath, rResp.StatusCode, string(rBody))
		}
	}

	// 6. PairScopeViewer MUST still reject mutations even on valid _cap paths with Origin: null.
	vReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, viewerBridge.URL+mintBody.ProxyPath+"submit", strings.NewReader("a=1"))
	vReq.Header.Set("Origin", "null")
	vReq.Header.Set("Sec-Fetch-Site", "cross-site")
	vResp, err := viewerBridge.Client().Do(vReq)
	if err != nil {
		t.Fatal(err)
	}
	vBody, _ := io.ReadAll(vResp.Body)
	_ = vResp.Body.Close()
	if vResp.StatusCode != http.StatusForbidden || !strings.Contains(string(vBody), "forbidden") {
		t.Fatalf("expected 403 forbidden for PairScopeViewer POST on _cap path, got %d %s", vResp.StatusCode, string(vBody))
	}
}

func TestNewLoopbackPortalTransportDualStackLocalhost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tr := control.NewLoopbackPortalTransport()
	defer tr.CloseIdleConnections()

	dialViaLocalhost := func(network, bindAddr string) {
		t.Helper()
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, network, bindAddr)
		if err != nil {
			if network == "tcp6" {
				t.Logf("skipping IPv6 loopback check (%s unavailable): %v", bindAddr, err)
				return
			}
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		_, port, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			conn, aerr := ln.Accept()
			if aerr == nil {
				_ = conn.Close()
			}
		}()
		dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		conn, err := tr.DialContext(dialCtx, "tcp", net.JoinHostPort("localhost", port))
		if err != nil {
			t.Fatalf("expected NewLoopbackPortalTransport to dial localhost:%s backed by %s, got %v", port, bindAddr, err)
		}
		_ = conn.Close()
		<-acceptDone
	}

	dialViaLocalhost("tcp4", "127.0.0.1:0")
	dialViaLocalhost("tcp6", "[::1]:0")
}

func TestPortalOpaqueNullCORSAndStreamingAndOversizedHTML(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	bigJS := bytes.Repeat([]byte("a"), 5*1024*1024)
	bigHTML := "<!doctype html><html><body>" + strings.Repeat("x", 4*1024*1024+1024) + "</body></html>"

	devSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mod.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.Header().Set("Access-Control-Allow-Origin", "https://evil.example")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			_, _ = io.WriteString(w, "export const ok = true;")
		case "/big.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write(bigJS)
		case "/big.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, bigHTML)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<!doctype html><html><body>ok</body></html>")
		}
	}))
	defer devSrv.Close()

	repoDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(repoDir, ".oap"), 0o700)
	_ = os.WriteFile(filepath.Join(repoDir, ".oap", "services.yaml"), []byte(fmt.Sprintf("services:\n  - name: web\n    url: %s\n", devSrv.URL)), 0o600)

	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	const opTok = "oap-portal-cors-op-tok"
	srv, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: opTok})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	now := time.Now().UTC()
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-portal-cors", RepoRoot: repoDir, BaseCommit: "abc123", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	opBridge := httptest.NewServer(srv.PairScopeHandler(control.PairScopeOperator, ""))
	defer opBridge.Close()
	viewerBridge := httptest.NewServer(srv.PairScopeHandler(control.PairScopeViewer, ""))
	defer viewerBridge.Close()

	mint := func(baseURL string) string {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/sessions/craft-portal-cors/portals/web/session", nil)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", baseURL)
		resp, merr := http.DefaultClient.Do(req)
		if merr != nil {
			t.Fatal(merr)
		}
		var out struct {
			ProxyPath string `json:"proxy_path"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(out.ProxyPath, "/_cap/") {
			t.Fatalf("mint failed: status=%d path=%q", resp.StatusCode, out.ProxyPath)
		}
		return out.ProxyPath
	}

	opCap := mint(opBridge.URL)
	viewerCap := mint(viewerBridge.URL)

	// 1. Valid _cap + Origin: null GET returns ACAO: null without ACAC and strips upstream CORS headers.
	modReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, opBridge.URL+opCap+"mod.js", nil)
	modReq.Header.Set("Origin", "null")
	modReq.Header.Set("Sec-Fetch-Site", "cross-site")
	modResp, err := opBridge.Client().Do(modReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = modResp.Body.Close()
	if modResp.StatusCode != http.StatusOK || modResp.Header.Get("Access-Control-Allow-Origin") != "null" || modResp.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("unexpected opaque null CORS response: status=%d ACAO=%q ACAC=%q", modResp.StatusCode, modResp.Header.Get("Access-Control-Allow-Origin"), modResp.Header.Get("Access-Control-Allow-Credentials"))
	}

	// 2. Operator OPTIONS preflight for POST returns 204 and strips auth/control headers.
	preReq, _ := http.NewRequestWithContext(ctx, http.MethodOptions, opBridge.URL+opCap+"api/ping", nil)
	preReq.Header.Set("Origin", "null")
	preReq.Header.Set("Sec-Fetch-Site", "cross-site")
	preReq.Header.Set("Access-Control-Request-Method", "POST")
	preReq.Header.Set("Access-Control-Request-Headers", "Content-Type, Authorization, Cookie, X-OAP-CSRF")
	preResp, err := opBridge.Client().Do(preReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = preResp.Body.Close()
	allowHdrs := strings.ToLower(preResp.Header.Get("Access-Control-Allow-Headers"))
	if preResp.StatusCode != http.StatusNoContent || preResp.Header.Get("Access-Control-Allow-Origin") != "null" ||
		!strings.Contains(allowHdrs, "content-type") || strings.Contains(allowHdrs, "authorization") ||
		strings.Contains(allowHdrs, "cookie") || strings.Contains(allowHdrs, "x-oap-csrf") ||
		preResp.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("unexpected operator preflight response: status=%d hdrs=%+v", preResp.StatusCode, preResp.Header)
	}

	// 3. Viewer OPTIONS preflight for POST returns 403 forbidden.
	vPreReq, _ := http.NewRequestWithContext(ctx, http.MethodOptions, viewerBridge.URL+viewerCap+"api/ping", nil)
	vPreReq.Header.Set("Origin", "null")
	vPreReq.Header.Set("Sec-Fetch-Site", "cross-site")
	vPreReq.Header.Set("Access-Control-Request-Method", "POST")
	vPreResp, err := viewerBridge.Client().Do(vPreReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = vPreResp.Body.Close()
	if vPreResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST preflight, got %d", vPreResp.StatusCode)
	}

	// 4. Invalid _cap and non-null untrusted origin never receive ACAO.
	badCapReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, opBridge.URL+"/api/v1/sessions/craft-portal-cors/portals/web/_cap/bogus/mod.js", nil)
	badCapReq.Header.Set("Origin", "null")
	badCapResp, err := opBridge.Client().Do(badCapReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badCapResp.Body.Close()
	if badCapResp.StatusCode != http.StatusUnauthorized || badCapResp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected 401 with empty ACAO for invalid _cap, got %d ACAO=%q", badCapResp.StatusCode, badCapResp.Header.Get("Access-Control-Allow-Origin"))
	}

	evilReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, opBridge.URL+opCap+"mod.js", nil)
	evilReq.Header.Set("Origin", "https://evil.example")
	evilResp, err := opBridge.Client().Do(evilReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = evilResp.Body.Close()
	if evilResp.StatusCode != http.StatusForbidden || evilResp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected 403 with empty ACAO for non-null origin, got %d ACAO=%q", evilResp.StatusCode, evilResp.Header.Get("Access-Control-Allow-Origin"))
	}

	// 5. 5 MiB JS asset streams intact without 4 MiB truncation.
	bigJSReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, opBridge.URL+opCap+"big.js", nil)
	bigJSResp, err := opBridge.Client().Do(bigJSReq)
	if err != nil {
		t.Fatal(err)
	}
	gotJS, rerr := io.ReadAll(bigJSResp.Body)
	_ = bigJSResp.Body.Close()
	if rerr != nil || bigJSResp.StatusCode != http.StatusOK || len(gotJS) != len(bigJS) {
		t.Fatalf("expected 5 MiB JS intact, got status=%d len=%d want=%d err=%v", bigJSResp.StatusCode, len(gotJS), len(bigJS), rerr)
	}

	// 6. Oversized >4 MiB HTML returns 502 Bad Gateway instead of silently truncating.
	bigHTMLReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, opBridge.URL+opCap+"big.html", nil)
	bigHTMLResp, err := opBridge.Client().Do(bigHTMLReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = bigHTMLResp.Body.Close()
	if bigHTMLResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 for oversized HTML, got %d", bigHTMLResp.StatusCode)
	}
}

func TestPortalStreamsSSEUnbufferedAndAbortsOnUpstreamTruncate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tick1Read := make(chan struct{})
	devSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: tick-1\n\n")
			if fl != nil {
				fl.Flush()
			}
			select {
			case <-tick1Read:
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, "data: tick-2\n\n")
			if fl != nil {
				fl.Flush()
			}
		case "/trunc":
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, bufrw, err := hj.Hijack()
			if err != nil {
				return
			}
			_, _ = bufrw.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1000\r\n\r\n0123456789")
			_ = bufrw.Flush()
			_ = conn.Close()
		default:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "ok")
		}
	}))
	defer devSrv.Close()

	repoDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(repoDir, ".oap"), 0o700)
	_ = os.WriteFile(filepath.Join(repoDir, ".oap", "services.yaml"), []byte(fmt.Sprintf("services:\n  - name: web\n    url: %s\n", devSrv.URL)), 0o600)

	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	const streamOpTok = "oap-portal-stream-op-tok"
	srv, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: streamOpTok})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	now := time.Now().UTC()
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-portal-stream", RepoRoot: repoDir, BaseCommit: "abc123", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	opBridge := httptest.NewServer(srv.PairScopeHandler(control.PairScopeOperator, ""))
	defer opBridge.Close()

	// 1. SSE tick-1 MUST arrive immediately over the wire before upstream emits tick-2 (zero buffering).
	sseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, opBridge.URL+"/api/v1/sessions/craft-portal-stream/portals/web/events", nil)
	sseResp, err := opBridge.Client().Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(sseResp.Body)
	line1, lerr := br.ReadString('\n')
	if lerr != nil || strings.TrimSpace(line1) != "data: tick-1" {
		_ = sseResp.Body.Close()
		t.Fatalf("expected immediate unbuffered tick-1, got line=%q err=%v", line1, lerr)
	}
	close(tick1Read)
	rest, rerr := io.ReadAll(br)
	_ = sseResp.Body.Close()
	if rerr != nil || !strings.Contains(string(rest), "data: tick-2") {
		t.Fatalf("expected tick-2 after unblocking upstream, got rest=%q err=%v", string(rest), rerr)
	}

	// 2. Truncated upstream body MUST abort the response so the client observes an error, not a clean EOF.
	trReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, opBridge.URL+"/api/v1/sessions/craft-portal-stream/portals/web/trunc", nil)
	trResp, err := opBridge.Client().Do(trReq)
	if err != nil {
		t.Fatal(err)
	}
	data, terr := io.ReadAll(trResp.Body)
	_ = trResp.Body.Close()
	if terr == nil {
		t.Fatalf("expected read error on truncated upstream portal response, got clean EOF with %d bytes (%q)", len(data), string(data))
	}
}

func TestPortalRejectsOversizedRequestBodyWith413(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var (
		upstreamHits  atomic.Int32
		upstreamSaved atomic.Int32
	)
	devSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/upload" {
			http.NotFound(w, r)
			return
		}
		upstreamHits.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusBadRequest)
			return
		}
		upstreamSaved.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "saved:%d", len(body))
	}))
	defer devSrv.Close()

	repoDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(repoDir, ".oap"), 0o700)
	_ = os.WriteFile(filepath.Join(repoDir, ".oap", "services.yaml"), []byte(fmt.Sprintf("services:\n  - name: web\n    url: %s\n", devSrv.URL)), 0o600)

	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	const uploadOpTok = "oap-portal-upload-op-tok"
	srv, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: uploadOpTok})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	now := time.Now().UTC()
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-portal-upload", RepoRoot: repoDir, BaseCommit: "abc123", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	opBridge := httptest.NewServer(srv.PairScopeHandler(control.PairScopeOperator, ""))
	defer opBridge.Close()

	uploadURL := opBridge.URL + "/api/v1/sessions/craft-portal-upload/portals/web/upload"

	// 1. Explicit Content-Length > 10 MiB MUST fail with 413 and 0 upstream hits.
	oversized := bytes.Repeat([]byte("a"), (10<<20)+1)
	req1, _ := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, bytes.NewReader(oversized))
	req1.Header.Set("Content-Type", "application/octet-stream")
	resp1, err := opBridge.Client().Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(body1), "invalid_input") {
		t.Fatalf("explicit oversized Content-Length: expected 413 invalid_input, got %d %q", resp1.StatusCode, string(body1))
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("explicit oversized Content-Length: expected 0 upstream hits, got %d", upstreamHits.Load())
	}

	// 2. Chunked upload (Content-Length: -1) > 10 MiB MUST fail with 413 and upstream MUST NOT report saved.
	chunkedPayload := bytes.Repeat([]byte("b"), (10<<20)+(64<<10))
	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, io.NopCloser(bytes.NewReader(chunkedPayload)))
	req2.ContentLength = -1
	req2.Header.Set("Content-Type", "application/octet-stream")
	resp2, err := opBridge.Client().Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(body2), "invalid_input") {
		t.Fatalf("chunked oversized upload: expected 413 invalid_input, got %d %q", resp2.StatusCode, string(body2))
	}
	if upstreamSaved.Load() != 0 {
		t.Fatalf("chunked oversized upload: upstream must not save truncated body, saved=%d", upstreamSaved.Load())
	}

	// 3. Legitimate 2 MiB upload (> old 1 MiB LimitReader cap) succeeds with exact byte count.
	validPayload := bytes.Repeat([]byte("c"), 2<<20)
	req3, _ := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, bytes.NewReader(validPayload))
	req3.Header.Set("Content-Type", "application/octet-stream")
	resp3, err := opBridge.Client().Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK || string(body3) != fmt.Sprintf("saved:%d", 2<<20) {
		t.Fatalf("2 MiB upload: expected 200 saved:%d, got %d %q", 2<<20, resp3.StatusCode, string(body3))
	}
}

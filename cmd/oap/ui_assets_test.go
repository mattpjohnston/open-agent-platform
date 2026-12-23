//go:build !headless

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestControlServerServesEmbeddedUI(t *testing.T) {
	t.Parallel()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	srv, err := control.NewServer(control.ServerConfig{
		Store:     st,
		AuthToken: synthCLIToken(t, "oapui_", 20),
	})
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

	for _, retired := range []string{"/assets/viewer.wasm", "/assets/wasm.js"} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+retired, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ts.Client().Do(req) //nolint:gosec // test loopback server URL (2026-12-21)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for retired asset %s, got %d", retired, resp.StatusCode)
		}
	}

	fontReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/assets/paper.woff2", nil)
	if err != nil {
		t.Fatal(err)
	}
	fontResp, err := ts.Client().Do(fontReq) //nolint:gosec // test loopback server URL (2026-12-21)
	if err != nil {
		t.Fatal(err)
	}
	fontBytes, _ := io.ReadAll(fontResp.Body)
	_ = fontResp.Body.Close()
	if fontResp.StatusCode != http.StatusOK || fontResp.Header.Get("Content-Type") != "font/woff2" || !bytes.HasPrefix(fontBytes, []byte("wOF2")) {
		t.Fatalf("expected embedded Paper Mono WOFF2, got status=%d ct=%q len=%d", fontResp.StatusCode, fontResp.Header.Get("Content-Type"), len(fontBytes))
	}

	for _, tc := range []struct {
		path   string
		wantCT string
		needle string
	}{
		{path: "/", wantCT: "text/html", needle: "oidc-login-link"},
		{path: "/", wantCT: "text/html", needle: "workers-list"},
		{path: "/", wantCT: "text/html", needle: "schedules-list"},
		{path: "/", wantCT: "text/html", needle: "pub-scope-toggle"},
		{path: "/runs/run-1", wantCT: "text/html", needle: "active-run-title"},
		{path: "/benchmarks/bench-1", wantCT: "text/html", needle: "bench-compare"},
		{path: "/assets/styles.css", wantCT: "text/css", needle: "@font-face"},
		{path: "/assets/styles.css", wantCT: "text/css", needle: "[hidden]"},
		{path: "/assets/OFL.txt", wantCT: "text/plain", needle: "SIL OPEN FONT LICENSE"},
		{path: "/assets/text.js", wantCT: "application/javascript", needle: "classifyDiff"},
		{path: "/assets/api.js", wantCT: "application/javascript", needle: "/api/v1/auth/me"},
		{path: "/assets/api.js", wantCT: "application/javascript", needle: "/api/v1/benchmarks"},
		{path: "/assets/api.js", wantCT: "application/javascript", needle: "/api/v1/schedules"},
		{path: "/assets/app.js", wantCT: "application/javascript", needle: "selectBenchmark"},
		{path: "/assets/app.js", wantCT: "application/javascript", needle: "resetDashboardState"},
	} {
		greq, gerr := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+tc.path, nil)
		if gerr != nil {
			t.Fatal(gerr)
		}
		gresp, derr := ts.Client().Do(greq) //nolint:gosec // test loopback server URL (2026-12-15)
		if derr != nil {
			t.Fatal(derr)
		}
		body, _ := io.ReadAll(gresp.Body)
		_ = gresp.Body.Close()
		if gresp.StatusCode != http.StatusOK || !strings.Contains(gresp.Header.Get("Content-Type"), tc.wantCT) || !strings.Contains(string(body), tc.needle) {
			t.Fatalf("unexpected UI response for %s: status=%d ct=%q body_len=%d", tc.path, gresp.StatusCode, gresp.Header.Get("Content-Type"), len(body))
		}
		csp := gresp.Header.Get("Content-Security-Policy")
		if gresp.Header.Get("X-Content-Type-Options") != "nosniff" || gresp.Header.Get("X-Frame-Options") != "DENY" ||
			gresp.Header.Get("Referrer-Policy") != "no-referrer" || !strings.Contains(csp, "script-src 'self'") ||
			!strings.Contains(csp, "font-src 'self'") || strings.Contains(csp, "wasm-unsafe-eval") {
			t.Fatalf("missing required security headers on %s: %+v", tc.path, gresp.Header)
		}
	}

	badReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/benchmarks/..%2Fbad", nil)
	if err != nil {
		t.Fatal(err)
	}
	badResp, err := ts.Client().Do(badReq) //nolint:gosec // test loopback server URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden && badResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 403 or 404 on traversal benchmark route, got %d", badResp.StatusCode)
	}
}

func signCLITestIDToken(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	payBytes, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestServerCLIBrowserOIDCLoginStartup(t *testing.T) {
	t.Parallel()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "k-cli-browser"
	var (
		issuerURL string
		mu        sync.Mutex
		codeMeta  = map[string]struct{ challenge, nonce string }{}
	)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 issuerURL,
				"jwks_uri":               issuerURL + "/jwks",
				"authorization_endpoint": issuerURL + "/authorize",
				"token_endpoint":         issuerURL + "/token",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": kid,
					"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
				}},
			})
		case "/token":
			_ = r.ParseForm()
			code := r.FormValue("code")
			verifier := r.FormValue("code_verifier")
			mu.Lock()
			entry, ok := codeMeta[code]
			mu.Unlock()
			if !ok {
				http.Error(w, "unknown code", http.StatusBadRequest)
				return
			}
			sum := sha256.Sum256([]byte(verifier))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != entry.challenge {
				http.Error(w, "pkce mismatch", http.StatusBadRequest)
				return
			}
			now := time.Now().UTC()
			idTok := signCLITestIDToken(t, priv, kid, map[string]any{
				"iss":   issuerURL,
				"aud":   "oap-cli-browser",
				"sub":   "cli-alice@example.com",
				"nonce": entry.nonce,
				"iat":   now.Unix(),
				"exp":   now.Add(5 * time.Minute).Unix(),
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token_type": "Bearer",
				"id_token":   idTok,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	issuerURL = idp.URL

	// Non-loopback server must reject non-HTTPS --oidc-redirect-url before binding.
	var rejectOut, rejectErr bytes.Buffer
	if code := run([]string{
		"server",
		"--listen", "0.0.0.0:0",
		"--state-dir", t.TempDir(),
		"--oidc-issuer", issuerURL,
		"--oidc-audience", "oap-cli-api",
		"--oidc-allow-any-authenticated",
		"--oidc-client-id", "oap-cli-browser",
		"--oidc-redirect-url", "http://127.0.0.1:8080/auth/callback",
	}, &rejectOut, &rejectErr); code == 0 {
		t.Fatal("expected non-loopback server with HTTP --oidc-redirect-url to fail")
	}

	stateDir := t.TempDir()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		defer func() { _ = outW.Close() }()
		cmd := newRootCmd(outW, io.Discard)
		cmd.SetArgs([]string{
			"--json", "server",
			"--listen", "127.0.0.1:0",
			"--state-dir", stateDir,
			"--oidc-issuer", issuerURL,
			"--oidc-audience", "oap-cli-api",
			"--oidc-allow-any-authenticated",
			"--oidc-client-id", "oap-cli-browser",
			"--tick-interval", "0s",
		})
		done <- cmd.ExecuteContext(ctx)
	}()

	var startup struct {
		Listen string `json:"listen"`
	}
	if err := json.NewDecoder(outR).Decode(&startup); err != nil {
		cancel()
		_ = outR.Close()
		t.Fatalf("server startup decode failed: %v (exec err=%v)", err, <-done)
	}
	_ = outR.Close()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("server exit error: %v", err)
		}
	}()

	baseURL := "http://" + startup.Listen
	noRedir := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/api/v1/auth/me", nil)
	resp, err := noRedir.Do(req) //nolint:gosec // test loopback control server (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	var me struct {
		Authenticated    bool `json:"authenticated"`
		OIDCLoginEnabled bool `json:"oidc_login_enabled"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&me)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !me.OIDCLoginEnabled || me.Authenticated {
		t.Fatalf("expected OIDC browser login enabled and unauthenticated via CLI flags, got status=%d me=%+v", resp.StatusCode, me)
	}

	// Execute end-to-end login -> callback -> /auth/me -> logout -> replay denied against CLI server.
	loginReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/auth/login", nil)
	loginResp, err := noRedir.Do(loginReq) //nolint:gosec // test loopback control server (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from /auth/login, got %d", loginResp.StatusCode)
	}
	var flowCookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == "oap_oidc_flow" {
			flowCookie = c
		}
	}
	if flowCookie == nil {
		t.Fatal("missing oap_oidc_flow cookie")
	}
	authLoc, err := url.Parse(loginResp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := authLoc.Query()
	mu.Lock()
	codeMeta["cli-code-1"] = struct{ challenge, nonce string }{challenge: q.Get("code_challenge"), nonce: q.Get("nonce")}
	mu.Unlock()

	cbReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/auth/callback?code=cli-code-1&state="+url.QueryEscape(q.Get("state")), nil)
	cbReq.AddCookie(flowCookie)
	cbResp, err := noRedir.Do(cbReq) //nolint:gosec // test loopback control server (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from /auth/callback, got %d", cbResp.StatusCode)
	}
	var sessCookie *http.Cookie
	for _, c := range cbResp.Cookies() {
		if c.Name == "oap_session" {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly {
		t.Fatalf("missing HttpOnly oap_session cookie: %+v", sessCookie)
	}

	meAuthReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/api/v1/auth/me", nil)
	meAuthReq.AddCookie(sessCookie)
	meAuthResp, err := noRedir.Do(meAuthReq) //nolint:gosec // test loopback control server (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	var authMe struct {
		Authenticated bool   `json:"authenticated"`
		Subject       string `json:"subject"`
		CSRFToken     string `json:"csrf_token"`
	}
	_ = json.NewDecoder(meAuthResp.Body).Decode(&authMe)
	_ = meAuthResp.Body.Close()
	if !authMe.Authenticated || authMe.Subject != "cli-alice@example.com" || authMe.CSRFToken == "" {
		t.Fatalf("unexpected CLI /api/v1/auth/me response: %+v", authMe)
	}

	logoutReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/auth/logout", nil)
	logoutReq.AddCookie(sessCookie)
	logoutReq.Header.Set("X-OAP-CSRF", authMe.CSRFToken)
	logoutReq.Header.Set("Origin", baseURL)
	logoutResp, err := noRedir.Do(logoutReq) //nolint:gosec // test loopback control server (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on CLI /auth/logout, got %d", logoutResp.StatusCode)
	}

	replayReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/api/v1/runs", nil)
	replayReq.AddCookie(sessCookie)
	replayResp, err := noRedir.Do(replayReq) //nolint:gosec // test loopback control server (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 replaying logged-out CLI session, got %d", replayResp.StatusCode)
	}
}

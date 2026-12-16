package control_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/auth"
	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestControlServerMutationAuditLoggingComplete(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	auditPath := filepath.Join(t.TempDir(), "control-audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	token := "oap-test-" + strings.Repeat("a", 8)
	srv, err := control.NewServer(control.ServerConfig{
		Store:     st,
		AuthToken: token,
		AuditLog:  auditLog,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	doReq := func(method, path string, body any, authHdr string) *http.Response {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, ts.URL+path, &buf)
		if err != nil {
			t.Fatal(err)
		}
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Unauthorized mutating request logs control.auth.deny.
	resp := doReq(http.MethodPost, "/api/v1/runs", map[string]any{"repo": "r", "command": []string{"true"}}, "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// 2. Create run -> cancel run -> logs control.run.cancel.
	resp = doReq(http.MethodPost, "/api/v1/runs", map[string]any{"repos": []string{"r"}, "mode": "craft", "harness": "exec", "command": []string{"true"}}, "Bearer "+token)
	var createdResp struct {
		Runs []domain.Run `json:"runs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&createdResp); err != nil || len(createdResp.Runs) != 1 {
		t.Fatalf("create run failed: err=%v len=%d", err, len(createdResp.Runs))
	}
	created := createdResp.Runs
	_ = resp.Body.Close()

	resp = doReq(http.MethodPost, "/api/v1/runs/"+created[0].ID+"/cancel", nil, "Bearer "+token)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on cancel, got %d", resp.StatusCode)
	}

	// 3. Approve a gate -> logs control.gate.approve.
	if err := st.CreateGate(ctx, domain.Gate{
		ID:        "gate-audit-1",
		RunID:     created[0].ID,
		Kind:      domain.GateKindAccountability,
		Decision:  domain.GateDecisionPending,
		Assignee:  "matt",
		Reason:    "audit check",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	resp = doReq(http.MethodPost, "/api/v1/gates/gate-audit-1/approve", map[string]string{"actor": "matt", "note": "ok"}, "Bearer "+token)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on gate approve, got %d", resp.StatusCode)
	}

	// 4. Upsert schedule -> run-due -> delete schedule -> logs all 3 actions.
	resp = doReq(http.MethodPost, "/api/v1/schedules", domain.Schedule{
		ID:      "sched-audit-1",
		Cron:    "0 9 * * *",
		Repos:   []string{"repo-a"},
		Mode:    domain.RunModeChore,
		Harness: "exec",
		Command: []string{"true"},
		Enabled: true,
	}, "Bearer "+token)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on schedule upsert, got %d", resp.StatusCode)
	}
	resp = doReq(http.MethodPost, "/api/v1/schedules/run-due", map[string]string{"at": "2026-12-16T09:00:00Z"}, "Bearer "+token)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on run-due, got %d", resp.StatusCode)
	}
	resp = doReq(http.MethodDelete, "/api/v1/schedules/sched-audit-1", nil, "Bearer "+token)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on delete schedule, got %d", resp.StatusCode)
	}

	entries, err := auditLog.ReadAll()
	if err != nil {
		t.Fatalf("auditLog.ReadAll failed: %v", err)
	}
	seenActions := make(map[string]bool)
	for _, e := range entries {
		seenActions[e.Action] = true
	}
	for _, want := range []string{
		"control.auth.deny",
		"control.runs.create",
		"control.run.cancel",
		"control.gate.approve",
		"control.schedule.upsert",
		"control.schedule.run_due",
		"control.schedule.delete",
	} {
		if !seenActions[want] {
			t.Fatalf("missing audit log entry for action %q; saw %v", want, seenActions)
		}
	}
}

func TestOIDCBrowserSessionRevocationAndFlowReplayPersistAcrossServerRestart(t *testing.T) {
	ctx := context.Background()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	kid := "m7-restart-kid"
	nB64 := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())

	var (
		issuerURL     string
		redirectURL   string
		lastNonce     string
		lastChallenge string
	)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 issuerURL,
				"jwks_uri":               issuerURL + "/jwks.json",
				"authorization_endpoint": issuerURL + "/authorize",
				"token_endpoint":         issuerURL + "/token",
			})
		case "/jwks.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": nB64, "e": eB64}},
			})
		case "/authorize":
			q := r.URL.Query()
			lastNonce = q.Get("nonce")
			lastChallenge = q.Get("code_challenge")
			redir := redirectURL + "?code=code-m7&state=" + url.QueryEscape(q.Get("state"))
			http.Redirect(w, r, redir, http.StatusFound)
		case "/token":
			_ = r.ParseForm()
			sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != lastChallenge {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			now := time.Now().UTC()
			idTok := signTestRS256JWT(t, priv, kid, map[string]any{
				"iss":    issuerURL,
				"aud":    "oap-web-ui",
				"sub":    "alice@example.com",
				"groups": []string{"eng-platform"},
				"nonce":  lastNonce,
				"iat":    now.Unix(),
				"exp":    now.Add(time.Hour).Unix(),
			})
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": idTok})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer idp.Close()
	issuerURL = idp.URL

	stateDir := t.TempDir()
	sessionSecret := []byte("0123456789abcdef0123456789abcdef-m7-restart")

	startInstance := func() (string, func()) {
		st, serr := store.OpenSQLite(stateDir, nil)
		if serr != nil {
			t.Fatal(serr)
		}
		verifier, verr := auth.NewOIDCVerifier(auth.OIDCConfig{
			IssuerURL:     issuerURL,
			Audience:      "oap-web-ui",
			AllowedGroups: []string{"eng-platform"},
		})
		if verr != nil {
			t.Fatal(verr)
		}
		ln, lerr := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		baseURL := "http://" + ln.Addr().String()
		redirectURL = baseURL + "/auth/callback"
		flow, ferr := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{
			IssuerURL:       issuerURL,
			ClientID:        "oap-web-ui",
			RedirectURL:     redirectURL,
			SessionSecret:   sessionSecret,
			Verifier:        verifier,
			RevocationStore: st,
		})
		if ferr != nil {
			t.Fatal(ferr)
		}
		srv, nerr := control.NewServer(control.ServerConfig{
			Store:        st,
			OIDCVerifier: verifier,
			BrowserAuth:  flow,
		})
		if nerr != nil {
			t.Fatal(nerr)
		}
		sctx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- srv.Start(sctx, ln, 0) }()
		return baseURL, func() {
			cancel()
			if serr := <-done; serr != nil {
				t.Errorf("server exit error: %v", serr)
			}
			_ = st.Close()
		}
	}

	// Instance 1: complete login, capture session cookie + CSRF token + callback flow, then logout.
	baseURL1, stop1 := startInstance()
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	loginReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL1+"/auth/login", nil)
	loginResp, err := noRedir.Do(loginReq)
	if err != nil || loginResp.StatusCode != http.StatusFound {
		t.Fatalf("login failed: err=%v resp=%v", err, loginResp)
	}
	var flowCookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == "oap_oidc_flow" {
			flowCookie = c
		}
	}
	authLoc := loginResp.Header.Get("Location")
	_ = loginResp.Body.Close()

	idpReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, authLoc, nil)
	idpResp, err := noRedir.Do(idpReq)
	if err != nil || idpResp.StatusCode != http.StatusFound {
		t.Fatalf("idp authorize failed: err=%v resp=%v", err, idpResp)
	}
	cbURL := idpResp.Header.Get("Location")
	_ = idpResp.Body.Close()

	cbReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, cbURL, nil)
	cbReq.AddCookie(flowCookie)
	cbResp, err := noRedir.Do(cbReq)
	if err != nil || cbResp.StatusCode != http.StatusFound {
		t.Fatalf("callback failed: err=%v resp=%v", err, cbResp)
	}
	var sessCookie *http.Cookie
	for _, c := range cbResp.Cookies() {
		if c.Name == "oap_session" {
			sessCookie = c
		}
	}
	_ = cbResp.Body.Close()
	if sessCookie == nil || sessCookie.Value == "" {
		t.Fatal("missing session cookie after login")
	}

	// Fetch CSRF token and log out on instance 1.
	meReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL1+"/api/v1/auth/me", nil)
	meReq.AddCookie(sessCookie)
	meResp, err := noRedir.Do(meReq)
	if err != nil || meResp.StatusCode != http.StatusOK {
		t.Fatalf("auth/me failed: err=%v resp=%v", err, meResp)
	}
	var meBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(meResp.Body).Decode(&meBody); err != nil || meBody.CSRFToken == "" {
		t.Fatalf("missing csrf token: err=%v", err)
	}
	_ = meResp.Body.Close()

	logoutReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL1+"/auth/logout", nil)
	logoutReq.AddCookie(sessCookie)
	logoutReq.Header.Set("X-OAP-CSRF", meBody.CSRFToken)
	logoutReq.Header.Set("Origin", baseURL1)
	logoutResp, err := noRedir.Do(logoutReq)
	if err != nil || logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("logout failed: err=%v resp=%v", err, logoutResp)
	}
	_ = logoutResp.Body.Close()
	stop1()

	// Instance 2 (fresh server + fresh OIDCBrowserFlow with SAME SessionSecret + SAME SQLite DB):
	baseURL2, stop2 := startInstance()
	defer stop2()

	// 1. Revoked session cookie MUST stay 401 across server restart!
	runsReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL2+"/api/v1/runs", nil)
	runsReq.AddCookie(sessCookie)
	runsResp, err := noRedir.Do(runsReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = runsResp.Body.Close()
	if runsResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked OIDC session cookie must stay 401 across server restart, got %d", runsResp.StatusCode)
	}

	// 2. Consumed callback flow MUST stay 401 across server restart!
	replayURL := strings.Replace(cbURL, baseURL1, baseURL2, 1)
	replayReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, replayURL, nil)
	replayReq.AddCookie(flowCookie)
	replayResp, err := noRedir.Do(replayReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("consumed OIDC callback flow must stay 401 across server restart, got %d", replayResp.StatusCode)
	}
}

type failingRevocationBrowserAuth struct {
	csrf    string
	revoked bool
	failRev bool
}

func (f *failingRevocationBrowserAuth) StartLogin(context.Context) (string, string, error) {
	return "", "", security.InvalidInputError("unused")
}

func (f *failingRevocationBrowserAuth) CompleteLogin(context.Context, string, string, string) (domain.Principal, string, string, error) {
	return domain.Principal{}, "", "", security.InvalidInputError("unused")
}

func (f *failingRevocationBrowserAuth) AuthenticateSession(cookie string) (domain.Principal, string, bool) {
	if cookie == "valid-sess" && !f.revoked {
		return domain.Principal{Subject: "alice@example.com"}, f.csrf, true
	}
	return domain.Principal{}, "", false
}

func (f *failingRevocationBrowserAuth) AuthenticateSessionForLogout(cookie string) (domain.Principal, string, bool) {
	if cookie == "valid-sess" {
		return domain.Principal{Subject: "alice@example.com"}, f.csrf, true
	}
	return domain.Principal{}, "", false
}

func (f *failingRevocationBrowserAuth) RevokeSession(string) error {
	f.revoked = true
	if f.failRev {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "simulated revocation persistence error")
	}
	return nil
}

func (f *failingRevocationBrowserAuth) SecureCookies() bool       { return false }
func (f *failingRevocationBrowserAuth) RedirectOrigin() string    { return "" }
func (f *failingRevocationBrowserAuth) SessionMaxAgeSeconds() int { return 3600 }

func TestLogoutFailsClosedWith500WhenRevocationPersistenceFails(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	auditPath := filepath.Join(t.TempDir(), "logout-audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	bAuth := &failingRevocationBrowserAuth{csrf: "csrf-fail-test", failRev: true}
	srv, err := control.NewServer(control.ServerConfig{
		Store:       st,
		BrowserAuth: bAuth,
		AuditLog:    auditLog,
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

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: "oap_session", Value: "valid-sess", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	req.Header.Set("X-OAP-CSRF", "csrf-fail-test")
	req.Header.Set("Origin", ts.URL)
	resp, err := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-16)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500 when session revocation persistence fails, got %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "oap_session" && c.MaxAge < 0 {
			t.Fatal("failed logout must retain browser cookie so client can retry durable revocation")
		}
	}

	// Ordinary API calls are immediately blocked in memory even after failed persistence.
	runsReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/runs", nil)
	runsReq.AddCookie(&http.Cookie{Name: "oap_session", Value: "valid-sess", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	runsResp, err := ts.Client().Do(runsReq) //nolint:gosec // test loopback URL (2026-12-16)
	if err != nil {
		t.Fatal(err)
	}
	_ = runsResp.Body.Close()
	if runsResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected ordinary API calls to be rejected immediately after failed logout persistence, got %d", runsResp.StatusCode)
	}

	// Once persistence recovers, retrying POST /auth/logout succeeds and clears the cookie.
	bAuth.failRev = false
	retryReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/auth/logout", nil)
	retryReq.AddCookie(&http.Cookie{Name: "oap_session", Value: "valid-sess", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	retryReq.Header.Set("X-OAP-CSRF", "csrf-fail-test")
	retryReq.Header.Set("Origin", ts.URL)
	retryResp, err := ts.Client().Do(retryReq) //nolint:gosec // test loopback URL (2026-12-16)
	if err != nil {
		t.Fatal(err)
	}
	_ = retryResp.Body.Close()
	if retryResp.StatusCode != http.StatusOK {
		t.Fatalf("expected retried logout to succeed once revocation store recovers, got %d", retryResp.StatusCode)
	}

	entries, err := auditLog.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	foundDeny, foundAllow := false, false
	for _, e := range entries {
		if e.Action == "control.auth.logout" && e.Outcome == "deny" {
			foundDeny = true
		}
		if e.Action == "control.auth.logout" && e.Outcome == "allow" {
			foundAllow = true
		}
	}
	if !foundDeny || !foundAllow {
		t.Fatalf("expected deny then allow audit entries for failed+retried logout, got %+v", entries)
	}
}

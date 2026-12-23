package control_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/mattpjohnston/open-agent-platform/internal/auth"
	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func signM9JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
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

func TestM9OIDCRBACEnforcementMetricsAndPublicationReceipts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	auditPath := filepath.Join(t.TempDir(), "m9-audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, backstop)
	if err != nil {
		t.Fatal(err)
	}

	key := sharedControlRSAKey(t)
	pubJWK := map[string]any{
		"kty": "RSA",
		"kid": "k-m9",
		"use": "sig",
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
	fixedNow := time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	var (
		idpMu      sync.Mutex
		nonces     = map[string]string{}
		codeSub    = map[string]string{}
		codeGroups = map[string][]string{}
	)
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 idp.URL,
				"jwks_uri":               idp.URL + "/jwks",
				"authorization_endpoint": idp.URL + "/authorize",
				"token_endpoint":         idp.URL + "/token",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{pubJWK}})
		case "/token":
			_ = r.ParseForm()
			code := r.FormValue("code")
			idpMu.Lock()
			nonce := nonces[code]
			sub := codeSub[code]
			groups := append([]string(nil), codeGroups[code]...)
			idpMu.Unlock()
			idTok := signM9JWT(t, key, "k-m9", map[string]any{
				"iss":    idp.URL,
				"sub":    sub,
				"aud":    "oap-ui-m9",
				"nonce":  nonce,
				"groups": groups,
				"iat":    fixedNow.Unix(),
				"exp":    fixedNow.Add(time.Hour).Unix(),
			})
			_ = json.NewEncoder(w).Encode(map[string]any{"id_token": idTok})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	verifier, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:     idp.URL,
		Audience:      "oap-api-m9",
		AllowedGroups: []string{"operators"},
		ViewerGroups:  []string{"viewers"},
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	opTok := synthControlSecret(t, "oapop_")
	metricsTok := synthControlSecret(t, "oapmet_")
	workerTok := synthControlSecret(t, "oapwrk_")

	// Reusing worker token or operator token as metrics token must fail closed.
	if _, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		MetricsAuthToken: workerTok,
		WorkerAuthToken:  workerTok,
	}); err == nil {
		t.Fatal("expected NewServer to reject identical MetricsAuthToken and WorkerAuthToken")
	}
	if _, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		MetricsAuthToken: opTok,
		WorkerAuthToken:  workerTok,
	}); err == nil {
		t.Fatal("expected NewServer to reject identical MetricsAuthToken and AuthToken")
	}
	if _, err := control.NewServer(control.ServerConfig{
		Store:               st,
		AuthToken:           opTok,
		MetricsAuthToken:    metricsTok,
		WorkerAuthToken:     workerTok,
		GitHubWebhookSecret: metricsTok,
	}); err == nil {
		t.Fatal("expected NewServer to reject identical MetricsAuthToken and GitHubWebhookSecret")
	}
	if _, err := control.NewServer(control.ServerConfig{
		Store:                st,
		AuthToken:            opTok,
		MetricsAuthToken:     metricsTok,
		WorkerAuthToken:      workerTok,
		GenericWebhookSecret: metricsTok,
	}); err == nil {
		t.Fatal("expected NewServer to reject identical MetricsAuthToken and GenericWebhookSecret")
	}

	sharedSecret := bytes.Repeat([]byte{0x44}, 32)
	browserAuth, err := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{
		IssuerURL:       idp.URL,
		ClientID:        "oap-ui-m9",
		RedirectURL:     "http://127.0.0.1:8080/auth/callback",
		SessionSecret:   sharedSecret,
		Verifier:        verifier,
		RevocationStore: st,
		Now:             nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		MetricsAuthToken: metricsTok,
		OIDCVerifier:     verifier,
		BrowserAuth:      browserAuth,
		WorkerAuthToken:  workerTok,
		Backstop:         backstop,
		AuditLog:         auditLog,
		Now:              nowFn,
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

	// Seed a succeeded run with diff & usage, a pending gate, a meat_proxy gate, and a schedule.
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n")
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])
	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-m9-ok",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusSucceeded,
		Repo:      "org/repo",
		Harness:   "exec",
		Usage:     &domain.UsageSummary{Requests: 2, InputTokens: 100, OutputTokens: 50, EstimatedUSD: 0.25},
		CreatedAt: fixedNow,
		UpdatedAt: fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-m9-ok", patch); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-m9-fail",
		Mode:      domain.RunModeChore,
		Status:    domain.RunStatusFailed,
		Repo:      "org/repo",
		Harness:   "exec",
		CreatedAt: fixedNow,
		UpdatedAt: fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGate(ctx, domain.Gate{
		ID: "gate-m9-1", RunID: "run-m9-ok", Kind: domain.GateKindMeatProxy,
		Decision: domain.GateDecisionPending, Reason: "gap", CreatedAt: fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSchedule(ctx, domain.Schedule{
		ID: "sched-m9-1", Cron: "0 * * * *", Repos: []string{"org/repo"},
		Mode: domain.RunModeChore, Harness: "exec", Command: []string{"echo", "ok"},
		Enabled: true, CreatedAt: fixedNow,
	}); err != nil {
		t.Fatal(err)
	}

	makeBearer := func(sub string, groups []string) string {
		return signM9JWT(t, key, "k-m9", map[string]any{
			"iss":    idp.URL,
			"sub":    sub,
			"aud":    "oap-api-m9",
			"groups": groups,
			"iat":    fixedNow.Unix(),
			"exp":    fixedNow.Add(time.Hour).Unix(),
		})
	}
	viewerJWT := makeBearer("viewer@example.com", []string{"viewers"})
	operatorJWT := makeBearer("op@example.com", []string{"operators"})

	doHTTP := func(method, path, bearer string, cookie *http.Cookie, csrf string, body any) *http.Response {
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
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-OAP-CSRF", csrf)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-19)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. /api/v1/auth/me reports viewer vs operator roles.
	resp := doHTTP(http.MethodGet, "/api/v1/auth/me", viewerJWT, nil, "", nil)
	var meViewer map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&meViewer)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || meViewer["role"] != "viewer" {
		t.Fatalf("expected viewer role in auth/me, got status=%d body=%+v", resp.StatusCode, meViewer)
	}

	resp = doHTTP(http.MethodGet, "/api/v1/auth/me", operatorJWT, nil, "", nil)
	var meOp map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&meOp)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || meOp["role"] != "operator" {
		t.Fatalf("expected operator role in auth/me, got status=%d body=%+v", resp.StatusCode, meOp)
	}

	// 2. Viewer JWT can read all read routes and /metrics, but every mutating route returns 403 forbidden.
	for _, path := range []string{"/api/v1/health", "/api/v1/runs", "/api/v1/runs/run-m9-ok", "/api/v1/gates", "/api/v1/publications", "/api/v1/workers", "/api/v1/schedules", "/api/v1/benchmarks", "/metrics"} {
		r := doHTTP(http.MethodGet, path, viewerJWT, nil, "", nil)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected viewer GET %s -> 200, got %d", path, r.StatusCode)
		}
	}

	mutChecks := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/api/v1/runs", map[string]any{"repos": []string{"org/repo"}, "mode": "craft", "harness": "exec", "command": []string{"true"}}},
		{http.MethodPost, "/api/v1/runs/run-m9-ok/steer", map[string]any{"author": "v", "content": "hi"}},
		{http.MethodPost, "/api/v1/runs/run-m9-ok/spawn", map[string]any{"repo": "org/repo", "harness": "exec", "command": []string{"true"}}},
		{http.MethodPost, "/api/v1/runs/run-m9-ok/cancel", nil},
		{http.MethodPost, "/api/v1/publications", map[string]any{"id": "pub-v"}},
		{http.MethodPost, "/api/v1/gates/gate-m9-1/approve", map[string]any{"actor": "v"}},
		{http.MethodPost, "/api/v1/gates/gate-m9-1/reject", map[string]any{"actor": "v"}},
		{http.MethodPost, "/api/v1/benchmarks", map[string]any{}},
		{http.MethodPost, "/api/v1/schedules", map[string]any{"id": "s2"}},
		{http.MethodPost, "/api/v1/schedules/run-due", map[string]any{}},
		{http.MethodDelete, "/api/v1/schedules/sched-m9-1", nil},
	}
	for _, mc := range mutChecks {
		r := doHTTP(mc.method, mc.path, viewerJWT, nil, "", mc.body)
		raw, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden || !strings.Contains(string(raw), `"forbidden"`) {
			t.Fatalf("expected viewer %s %s -> 403 forbidden, got %d body=%s", mc.method, mc.path, r.StatusCode, string(raw))
		}
	}

	// 3. Viewer browser session cookie is denied on mutations with valid CSRF, yet POST /auth/logout succeeds!
	authURL, fc, err := browserAuth.StartLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	parsedAuthURL, _ := url.Parse(authURL)
	q := parsedAuthURL.Query()
	idpMu.Lock()
	nonces["c-viewer"] = q.Get("nonce")
	codeSub["c-viewer"] = "viewer@example.com"
	codeGroups["c-viewer"] = []string{"viewers"}
	idpMu.Unlock()
	_, sessCookieVal, csrfTok, err := browserAuth.CompleteLogin(ctx, "c-viewer", q.Get("state"), fc)
	if err != nil {
		t.Fatal(err)
	}
	sessCookie := &http.Cookie{Name: "oap_session", Value: sessCookieVal, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
	rDeny := doHTTP(http.MethodPost, "/api/v1/gates/gate-m9-1/approve", "", sessCookie, csrfTok, map[string]string{"actor": "v"})
	_ = rDeny.Body.Close()
	if rDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("expected viewer session approve -> 403, got %d", rDeny.StatusCode)
	}
	rOut := doHTTP(http.MethodPost, "/auth/logout", "", sessCookie, csrfTok, nil)
	_ = rOut.Body.Close()
	if rOut.StatusCode != http.StatusOK {
		t.Fatalf("expected viewer POST /auth/logout -> 200, got %d", rOut.StatusCode)
	}

	// 4. POST /api/v1/publications validation, create (201), transition (200), idempotent (200), immutable (409).
	calcIntentDigest := func(p domain.Publication) string {
		intent := domain.PublishIntent{
			RunID:           p.RunID,
			Action:          domain.GateActionPublish,
			GateKind:        p.GateKind,
			PatchSHA256:     p.PatchSHA256,
			BaseCommit:      p.BaseCommit,
			Publisher:       p.Publisher,
			CanonicalTarget: p.CanonicalTarget,
			HeadBranch:      p.HeadBranch,
			BaseBranch:      p.BaseBranch,
			Title:           p.Title,
			Body:            p.Body,
			Draft:           p.Draft,
			PolicyDigest:    p.PolicyDigest,
		}
		sum := sha256.Sum256([]byte(intent.CanonicalString()))
		return hex.EncodeToString(sum[:])
	}
	basePub := domain.Publication{
		ID:              "pub-m9-1",
		RunID:           "run-m9-ok",
		State:           domain.PublicationStateFailed,
		Mode:            domain.RunModeCraft,
		PolicyDigest:    strings.Repeat("d", 64),
		CanonicalTarget: "remote=https://github.com/org/repo.git",
		Publisher:       "git-local",
		Remote:          "https://github.com/org/repo.git",
		HeadBranch:      "oap/run-m9-ok",
		BaseBranch:      "main",
		BaseCommit:      "0123456789abcdef",
		PatchSHA256:     patchSHA,
		LastError:       "temp network failure",
		CreatedAt:       fixedNow,
		UpdatedAt:       fixedNow,
	}
	basePub.IntentDigest = calcIntentDigest(basePub)

	// Unknown run -> 404, non-succeeded run -> 409, mismatched mode -> 400, mismatched patch -> 409, userinfo -> 400, secret -> 403.
	missingRun := basePub
	missingRun.RunID = "run-nope"
	r := doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", missingRun)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown run, got %d", r.StatusCode)
	}

	failedRunPub := basePub
	failedRunPub.RunID = "run-m9-fail"
	failedRunPub.Mode = domain.RunModeChore
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", failedRunPub)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for failed run publication, got %d", r.StatusCode)
	}

	wrongMode := basePub
	wrongMode.Mode = domain.RunModeChore
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", wrongMode)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched mode, got %d", r.StatusCode)
	}

	wrongPatch := basePub
	wrongPatch.PatchSHA256 = strings.Repeat("f", 64)
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", wrongPatch)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for mismatched patch digest, got %d", r.StatusCode)
	}

	credRemote := basePub
	credRemote.Remote = "https://user:pass@github.com/org/repo.git"
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", credRemote)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for embedded remote credentials, got %d", r.StatusCode)
	}

	scpCredRemote := basePub
	scpCredRemote.Remote = "user:secret@github.com:org/repo.git"
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", scpCredRemote)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for SCP-style embedded remote credentials, got %d", r.StatusCode)
	}

	helperRemote := basePub
	helperRemote.Remote = "ext::sh -c id"
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", helperRemote)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for git external remote helper spec, got %d", r.StatusCode)
	}

	for _, badTarget := range []string{
		"remote=https://u:p@github.com/org/repo.git|repo=org/repo",
		"remote=user:pass@github.com:org/repo.git",
		"api=https://u:p@api.github.com",
		"https://u:p@github.com/org/repo.git",
		"https://u:p@github.com/org/repo.git?ref=main",
		"unknown=https://u:p@github.com/org/repo.git",
		"unknown=user:pass@github.com:org/repo.git",
	} {
		badCanon := basePub
		badCanon.CanonicalTarget = badTarget
		r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", badCanon)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for credentialed canonical_target %q, got %d", badTarget, r.StatusCode)
		}
	}

	for _, badRepo := range []string{
		"https://u:p@github.com/org/repo",
		"user:pass@github.com:org/repo.git",
	} {
		badRepoPub := basePub
		badRepoPub.Repo = badRepo
		r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", badRepoPub)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for credentialed repo %q, got %d", badRepo, r.StatusCode)
		}
	}

	validCanon := basePub
	validCanon.ID = "pub-m9-valid-canon"
	validCanon.CanonicalTarget = "remote=https://github.com/org/repo.git|repo=org/repo|api=https://api.github.com"
	validCanon.IntentDigest = calcIntentDigest(validCanon)
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", validCanon)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for valid canonical_target, got %d", r.StatusCode)
	}

	squatDigest := basePub
	squatDigest.ID = "pub-m9-squat-digest"
	squatDigest.HeadBranch = "oap/squat-digest"
	squatDigest.IntentDigest = strings.Repeat("b", 64)
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", squatDigest)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched canonical intent_digest, got %d", r.StatusCode)
	}

	jsPRURL := basePub
	jsPRURL.PRURL = "javascript:alert(1)"
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", jsPRURL)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for javascript: pr_url, got %d", r.StatusCode)
	}

	credPRURL := basePub
	credPRURL.PRURL = "https://u:p@github.com/org/repo/pull/1"
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", credPRURL)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for credentialed pr_url, got %d", r.StatusCode)
	}

	localPR := basePub
	localPR.ID = "pub-m9-local-pr"
	localPR.HeadBranch = "oap/local-pr"
	localPR.IntentDigest = calcIntentDigest(localPR)
	localPR.State = domain.PublicationStatePublished
	localPR.CommitSHA = "abcdef0123456789"
	localPR.PRURL = "local://pr/1"
	localPR.PRID = "1"
	localPR.PRNumber = 1
	localPR.LastError = ""
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", localPR)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for local://pr/1 publication receipt, got %d", r.StatusCode)
	}
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", localPR)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on idempotent local://pr/1 re-post, got %d", r.StatusCode)
	}

	pluginLocalPR := localPR
	pluginLocalPR.ID = "pub-m9-plugin-pr"
	pluginLocalPR.HeadBranch = "oap/plugin-pr"
	pluginLocalPR.IntentDigest = calcIntentDigest(pluginLocalPR)
	pluginLocalPR.PRURL = "local://plugin-pr/7"
	pluginLocalPR.PRID = "plug-7"
	pluginLocalPR.PRNumber = 7
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", pluginLocalPR)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for local://plugin-pr/7 publication receipt, got %d", r.StatusCode)
	}

	for _, emptyHostCase := range []struct {
		name string
		edit func(*domain.Publication)
	}{
		{"local-empty-host", func(p *domain.Publication) { p.PRURL = "local://:123/1" }},
		{"api-empty-host", func(p *domain.Publication) { p.APIBaseURL = "https://:443/api" }},
		{"remote-empty-host", func(p *domain.Publication) { p.Remote = "https://:443/repo.git" }},
		{"pr-query-secret", func(p *domain.Publication) { p.PRURL = "https://host/pr/1?sig=abc" }},
		{"pr-fragment-secret", func(p *domain.Publication) { p.PRURL = "https://host/pr/1#token=abc" }},
		{"api-query-secret", func(p *domain.Publication) { p.APIBaseURL = "https://api.github.com?sig=abc" }},
	} {
		badHost := basePub
		badHost.ID = "pub-m9-empty-host"
		badHost.IntentDigest = strings.Repeat("c", 64)
		emptyHostCase.edit(&badHost)
		r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", badHost)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", emptyHostCase.name, r.StatusCode)
		}
	}

	// Second host updating same intent under a different ID preserves stable server ID
	// while exposing the originating host's publication ID via origin_publication_id.
	secondHostOrigin := validCanon
	secondHostOrigin.ID = "pub-m9-hostb-origin"
	secondHostOrigin.State = domain.PublicationStatePushPending
	secondHostOrigin.LastError = "host-b push in progress"
	secondHostOrigin.UpdatedAt = validCanon.UpdatedAt.Add(5 * time.Minute)
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", secondHostOrigin)
	var postedOrigin domain.Publication
	if decErr := json.NewDecoder(r.Body).Decode(&postedOrigin); decErr != nil {
		_ = r.Body.Close()
		t.Fatalf("decode second-host receipt response: %v", decErr)
	}
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK || postedOrigin.ID != validCanon.ID || postedOrigin.OriginPublicationID != "pub-m9-hostb-origin" {
		t.Fatalf("expected 200 preserving server ID %q with origin %q, status=%d got=%+v", validCanon.ID, "pub-m9-hostb-origin", r.StatusCode, postedOrigin)
	}
	r = doHTTP(http.MethodGet, "/api/v1/runs/"+validCanon.RunID+"/publications", operatorJWT, nil, "", nil)
	var listedOrigin []domain.Publication
	if decErr := json.NewDecoder(r.Body).Decode(&listedOrigin); decErr != nil {
		_ = r.Body.Close()
		t.Fatalf("decode run publications for origin check: %v", decErr)
	}
	_ = r.Body.Close()
	foundOrigin := false
	for _, p := range listedOrigin {
		if p.ID == validCanon.ID && p.OriginPublicationID == "pub-m9-hostb-origin" {
			foundOrigin = true
		}
	}
	if !foundOrigin {
		t.Fatalf("expected GET run publications to expose origin_publication_id=pub-m9-hostb-origin on %q, got %+v", validCanon.ID, listedOrigin)
	}

	secretPub := basePub
	secretPub.LastError = "leak ghp_" + strings.Repeat("B", 36)
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", secretPub)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for secret in publication receipt, got %d", r.StatusCode)
	}

	// Create 201 -> update to reconciliation_required (200) -> published (200) -> idempotent (200) -> downgrade (409).
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", basePub)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on initial receipt create, got %d", r.StatusCode)
	}

	reconPub := basePub
	reconPub.State = domain.PublicationStateReconciliationRequired
	reconPub.UpdatedAt = fixedNow.Add(time.Minute)
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", reconPub)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on reconciliation_required update, got %d", r.StatusCode)
	}

	// Changing digest-bound intent metadata under an existing intent_digest must fail with 409 Conflict.
	for _, mutateIntent := range []func(*domain.Publication){
		func(p *domain.Publication) { p.HeadBranch = "oap/other-branch" },
		func(p *domain.Publication) { p.BaseBranch = "release" },
		func(p *domain.Publication) { p.Title = "tampered title" },
		func(p *domain.Publication) { p.Draft = true },
	} {
		tampered := reconPub
		mutateIntent(&tampered)
		tampered.UpdatedAt = fixedNow.Add(90 * time.Second)
		r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", tampered)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 modifying digest-bound intent metadata, got %d", r.StatusCode)
		}
	}

	// Verify /metrics reports reconciliation_required and all expected gauges while rejecting bad/missing auth.
	unauthM := doHTTP(http.MethodGet, "/metrics", "", nil, "", nil)
	_ = unauthM.Body.Close()
	if unauthM.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth /metrics, got %d", unauthM.StatusCode)
	}
	badM := doHTTP(http.MethodGet, "/metrics", "wrong-metrics-tok", nil, "", nil)
	_ = badM.Body.Close()
	if badM.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong token /metrics, got %d", badM.StatusCode)
	}
	// MetricsAuthToken succeeds on /metrics ONLY and is rejected on /api/v1/runs and /ws/worker.
	metResp := doHTTP(http.MethodGet, "/metrics", metricsTok, nil, "", nil)
	metBytes, _ := io.ReadAll(metResp.Body)
	_ = metResp.Body.Close()
	if metResp.StatusCode != http.StatusOK || !strings.Contains(metResp.Header.Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("expected 200 text/plain; version=0.0.4 on /metrics, got %d ct=%q", metResp.StatusCode, metResp.Header.Get("Content-Type"))
	}
	metText := string(metBytes)
	for _, want := range []string{
		`oap_up 1`,
		`oap_queue_depth{mode="craft"} 0`,
		`oap_workers_online 0`,
		`oap_runs_total{mode="craft",status="succeeded"} 1`,
		`oap_runs_total{mode="chore",status="failed"} 1`,
		`# TYPE oap_usage_requests_total gauge`,
		`oap_usage_requests_total 2`,
		`# TYPE oap_usage_input_tokens_total gauge`,
		`oap_usage_input_tokens_total 100`,
		`# TYPE oap_usage_output_tokens_total gauge`,
		`oap_usage_output_tokens_total 50`,
		`# TYPE oap_usage_estimated_usd_total gauge`,
		`oap_usage_estimated_usd_total 0.250000`,
		`oap_gates_total{decision="pending"} 1`,
		`oap_gates_by_kind{kind="meat_proxy"} 1`,
		`oap_gates_meat_proxy_ratio 1.000000`,
		`oap_publications_total{state="push_pending"} 1`,
		`oap_publications_total{state="reconciliation_required"} 1`,
		`oap_schedules_total{enabled="true"} 1`,
		`oap_queued_jobs_total{state="done"} 0`,
		`oap_store_schema_version 6`,
	} {
		if !strings.Contains(metText, want) {
			t.Fatalf("missing metric line %q in:\n%s", want, metText)
		}
	}

	metAPIDeny := doHTTP(http.MethodGet, "/api/v1/runs", metricsTok, nil, "", nil)
	_ = metAPIDeny.Body.Close()
	if metAPIDeny.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected MetricsAuthToken rejected on /api/v1/runs, got %d", metAPIDeny.StatusCode)
	}
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/worker"
	wsConn, wsResp, wsErr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + metricsTok}},
	})
	if wsConn != nil {
		_ = wsConn.CloseNow()
	}
	if wsResp != nil && wsResp.Body != nil {
		_ = wsResp.Body.Close()
	}
	if wsErr == nil || (wsResp != nil && wsResp.StatusCode != http.StatusUnauthorized) {
		t.Fatalf("expected MetricsAuthToken rejected on /ws/worker, err=%v resp=%+v", wsErr, wsResp)
	}

	// Static operator token also works on /metrics.
	opMet := doHTTP(http.MethodGet, "/metrics", opTok, nil, "", nil)
	_ = opMet.Body.Close()
	if opMet.StatusCode != http.StatusOK {
		t.Fatalf("expected static operator token /metrics -> 200, got %d", opMet.StatusCode)
	}

	// Finish publication lifecycle -> published -> idempotent -> immutable downgrade rejection.
	pubDone := reconPub
	pubDone.State = domain.PublicationStatePublished
	pubDone.CommitSHA = "deadbeef12345678"
	pubDone.PRURL = "https://github.com/org/repo/pull/77"
	pubDone.PRID = "77"
	pubDone.PRNumber = 77
	pubDone.LastError = ""
	pubDone.UpdatedAt = fixedNow.Add(2 * time.Minute)
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", pubDone)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on published transition, got %d", r.StatusCode)
	}
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", pubDone)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on idempotent published re-post, got %d", r.StatusCode)
	}
	pubDowngrade := pubDone
	pubDowngrade.State = domain.PublicationStateFailed
	pubDowngrade.UpdatedAt = fixedNow.Add(3 * time.Minute)
	r = doHTTP(http.MethodPost, "/api/v1/publications", operatorJWT, nil, "", pubDowngrade)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 downgrading published receipt, got %d", r.StatusCode)
	}

	// Verify audit log recorded viewer RBAC denials and publication receipt ingestion.
	entries, err := auditLog.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var sawRBACDeny, sawPubRecord bool
	for _, e := range entries {
		if e.Action == "control.auth.rbac_deny" && e.Outcome == "deny" {
			sawRBACDeny = true
		}
		if e.Action == "control.publications.record" && e.Outcome == "allow" {
			sawPubRecord = true
		}
	}
	if !sawRBACDeny || !sawPubRecord {
		t.Fatalf("expected audit entries for rbac_deny=%v and publications.record=%v", sawRBACDeny, sawPubRecord)
	}

	// Publication GET endpoints must strip host-local reservation_id and records_dir even when
	// persisted on an existing row shared with a local publisher.
	if err := st.UpsertPublication(ctx, domain.Publication{
		ID:            "pub-m9-local-meta",
		RunID:         "run-m9-ok",
		IntentDigest:  strings.Repeat("6", 64),
		State:         domain.PublicationStateFailed,
		Mode:          domain.RunModeCraft,
		Publisher:     "git-local",
		RecordsDir:    "/host/secret/records",
		ReservationID: "res-secret-1",
		PRURL:         "https://" + "user" + ":abc@host/pr/1",
		Remote:        "https://github.com/org/repo.git?sig=xyz",
		HeadBranch:    "oap/local-meta",
		BaseBranch:    "main",
		BaseCommit:    "0123456789abcdef",
		PatchSHA256:   patchSHA,
		CreatedAt:     fixedNow,
		UpdatedAt:     fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	for _, pubGETPath := range []string{"/api/v1/publications?run_id=run-m9-ok", "/api/v1/runs/run-m9-ok/publications"} {
		for _, tc := range []struct {
			role string
			tok  string
		}{
			{"viewer", viewerJWT},
			{"operator", operatorJWT},
		} {
			gr := doHTTP(http.MethodGet, pubGETPath, tc.tok, nil, "", nil)
			gBody, _ := io.ReadAll(gr.Body)
			_ = gr.Body.Close()
			if gr.StatusCode != http.StatusOK {
				t.Fatalf("%s GET %s failed: %d", tc.role, pubGETPath, gr.StatusCode)
			}
			if strings.Contains(string(gBody), "/host/secret/records") || strings.Contains(string(gBody), "res-secret-1") {
				t.Fatalf("%s GET %s leaked host-local records_dir/reservation_id: %s", tc.role, pubGETPath, string(gBody))
			}
			if strings.Contains(string(gBody), "user:abc") || strings.Contains(string(gBody), "sig=xyz") {
				t.Fatalf("%s GET %s leaked unsafe URL credentials: %s", tc.role, pubGETPath, string(gBody))
			}
		}
	}

	// A configured MetricsAuthToken that also validates as an OIDC JWT must NEVER fall through
	// to OIDCVerifier on /api/v1/* routes.
	oidcMetricsSrv, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		MetricsAuthToken: operatorJWT,
		OIDCVerifier:     verifier,
		WorkerAuthToken:  workerTok,
		Backstop:         backstop,
		Now:              nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	oidcMetricsTS := httptest.NewServer(oidcMetricsSrv)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = oidcMetricsSrv.Shutdown(shutCtx)
		oidcMetricsTS.Close()
	}()
	reqMet, _ := http.NewRequestWithContext(ctx, http.MethodGet, oidcMetricsTS.URL+"/metrics", nil)
	reqMet.Header.Set("Authorization", "Bearer "+operatorJWT)
	respMet, err := oidcMetricsTS.Client().Do(reqMet) //nolint:gosec // test loopback URL (2026-12-19)
	if err != nil {
		t.Fatal(err)
	}
	_ = respMet.Body.Close()
	if respMet.StatusCode != http.StatusOK {
		t.Fatalf("expected JWT metrics token /metrics -> 200, got %d", respMet.StatusCode)
	}
	reqAPI, _ := http.NewRequestWithContext(ctx, http.MethodGet, oidcMetricsTS.URL+"/api/v1/runs", nil)
	reqAPI.Header.Set("Authorization", "Bearer "+operatorJWT)
	respAPI, err := oidcMetricsTS.Client().Do(reqAPI) //nolint:gosec // test loopback URL (2026-12-19)
	if err != nil {
		t.Fatal(err)
	}
	_ = respAPI.Body.Close()
	if respAPI.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected JWT metrics token /api/v1/runs -> 401 (no OIDC fallthrough), got %d", respAPI.StatusCode)
	}
}

func TestMetricsWorkerCapacityOverflowFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthControlSecret(t, "oapop_")
	workerTok := synthControlSecret(t, "oapwk_")
	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       opTok,
		WorkerAuthToken: workerTok,
		Backstop:        backstop,
		Now:             time.Now,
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

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/worker"
	for _, wID := range []string{"worker-ovf-1", "worker-ovf-2"} {
		conn, resp, derr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": []string{"Bearer " + workerTok}},
		})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if derr != nil {
			t.Fatalf("dial %s failed: %v", wID, derr)
		}
		defer func() { _ = conn.Close(websocket.StatusNormalClosure, "") }()
		reg, _ := json.Marshal(control.WSMessage{
			Type:   "worker_register",
			Worker: &domain.WorkerInfo{ID: wID, Status: "online", MaxConcurrent: math.MaxInt},
		})
		if werr := conn.Write(ctx, websocket.MessageText, reg); werr != nil {
			t.Fatalf("register %s failed: %v", wID, werr)
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/workers", nil)
		req.Header.Set("Authorization", "Bearer "+opTok)
		resp, err := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-19)
		if err != nil {
			t.Fatal(err)
		}
		var workers []domain.WorkerInfo
		_ = json.NewDecoder(resp.Body).Decode(&workers)
		_ = resp.Body.Close()
		if len(workers) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected 2 registered workers, got %+v", workers)
		}
		time.Sleep(15 * time.Millisecond)
	}

	metReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/metrics", nil)
	metReq.Header.Set("Authorization", "Bearer "+opTok)
	metResp, err := ts.Client().Do(metReq) //nolint:gosec // test loopback URL (2026-12-19)
	if err != nil {
		t.Fatal(err)
	}
	metBody, _ := io.ReadAll(metResp.Body)
	_ = metResp.Body.Close()
	if metResp.StatusCode != http.StatusInternalServerError || !strings.Contains(string(metBody), "metrics_overflow") {
		t.Fatalf("expected 500 metrics_overflow on worker capacity overflow, status=%d body=%s", metResp.StatusCode, string(metBody))
	}

	// Confirm server mutex was cleanly released after overflow error.
	chkReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/workers", nil)
	chkReq.Header.Set("Authorization", "Bearer "+opTok)
	chkResp, err := ts.Client().Do(chkReq) //nolint:gosec // test loopback URL (2026-12-19)
	if err != nil {
		t.Fatal(err)
	}
	_ = chkResp.Body.Close()
	if chkResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /api/v1/workers 200 after overflow error (mutex unlocked), got %d", chkResp.StatusCode)
	}
}

type finalizationRaceStore struct {
	store.Store
	steerOnce           sync.Once
	steerInFlightCh     chan struct{}
	releaseSteerCh      chan struct{}
	terminalOnce        sync.Once
	terminalCommittedCh chan struct{}
}

func (s *finalizationRaceStore) AppendEvent(ctx context.Context, ev domain.Event) error {
	if ev.Type == "steer" {
		s.steerOnce.Do(func() {
			close(s.steerInFlightCh)
		})
		<-s.releaseSteerCh
	}
	return s.Store.AppendEvent(ctx, ev)
}

func (s *finalizationRaceStore) CancelRunIfUnleased(ctx context.Context, runID, summary string, at time.Time) (bool, string, string, domain.Run, bool, error) {
	cancelled, workerID, leaseID, run, found, err := s.Store.CancelRunIfUnleased(ctx, runID, summary, at)
	if err == nil && found && cancelled {
		s.terminalOnce.Do(func() {
			close(s.terminalCommittedCh)
		})
	}
	return cancelled, workerID, leaseID, run, found, err
}

func TestRunEventsNonStreamWaitsForFinalizationAndSteerCommit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	baseStore, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = baseStore.Close() }()

	raceStore := &finalizationRaceStore{
		Store:               baseStore,
		steerInFlightCh:     make(chan struct{}),
		releaseSteerCh:      make(chan struct{}),
		terminalCommittedCh: make(chan struct{}),
	}

	now := time.Now().UTC()
	const (
		runID          = "run-fin-barrier-1"
		unrelatedRunID = "run-fin-unrelated-2"
	)
	if err := baseStore.CreateRun(ctx, domain.Run{
		ID:        runID,
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusPending,
		Repo:      "org/repo",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := baseStore.CreateRun(ctx, domain.Run{
		ID:        unrelatedRunID,
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusSucceeded,
		Repo:      "org/repo",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	opTok := synthControlSecret(t, "oapop_")
	workerTok := synthControlSecret(t, "oapwk_")
	srv, err := control.NewServer(control.ServerConfig{
		Store:           raceStore,
		AuthToken:       opTok,
		WorkerAuthToken: workerTok,
		Backstop:        backstop,
		Now:             time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	handlerDoneCh := make(chan struct{}, 4)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trackExit := r.Header.Get("X-Test-Track-Exit") == "1"
		if trackExit {
			defer func() {
				handlerDoneCh <- struct{}{}
			}()
		}
		srv.ServeHTTP(w, r)
	}))
	var releaseOnce sync.Once
	releaseSteer := func() {
		releaseOnce.Do(func() {
			close(raceStore.releaseSteerCh)
		})
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		ts.Close()
	}()
	// LIFO: release any blocked steer handler BEFORE shutting down srv/ts on test failure.
	defer releaseSteer()

	type httpResult struct {
		status int
		body   []byte
		err    error
	}

	steerDone := make(chan httpResult, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs/"+runID+"/steer", bytes.NewReader([]byte(`{"author":"op","content":"capture-me"}`)))
		req.Header.Set("Authorization", "Bearer "+opTok)
		req.Header.Set("Content-Type", "application/json")
		resp, derr := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-19)
		if derr != nil {
			steerDone <- httpResult{err: derr}
			return
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		steerDone <- httpResult{status: resp.StatusCode, body: b}
	}()

	select {
	case <-raceStore.steerInFlightCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight steer AppendEvent")
	}

	cancelDone := make(chan httpResult, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs/"+runID+"/cancel", nil)
		req.Header.Set("Authorization", "Bearer "+opTok)
		resp, derr := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-19)
		if derr != nil {
			cancelDone <- httpResult{err: derr}
			return
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		cancelDone <- httpResult{status: resp.StatusCode, body: b}
	}()

	select {
	case <-raceStore.terminalCommittedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cancel terminal commit")
	}

	// Verify run already reports terminal status while finalization barrier is active.
	getReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/runs/"+runID, nil)
	getReq.Header.Set("Authorization", "Bearer "+opTok)
	getResp, err := ts.Client().Do(getReq) //nolint:gosec // test loopback URL (2026-12-19)
	if err != nil {
		t.Fatal(err)
	}
	var gotRun domain.Run
	_ = json.NewDecoder(getResp.Body).Decode(&gotRun)
	_ = getResp.Body.Close()
	if gotRun.Status != domain.RunStatusCancelled {
		t.Fatalf("expected cancelled run after terminal commit, got %q", gotRun.Status)
	}

	eventsDone := make(chan httpResult, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/runs/"+runID+"/events", nil)
		req.Header.Set("Authorization", "Bearer "+opTok)
		resp, derr := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-19)
		if derr != nil {
			eventsDone <- httpResult{err: derr}
			return
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		eventsDone <- httpResult{status: resp.StatusCode, body: b}
	}()

	select {
	case res := <-eventsDone:
		t.Fatalf("non-stream events returned before finalization completed: status=%d err=%v body=%s", res.status, res.err, string(res.body))
	case <-time.After(25 * time.Millisecond):
	}

	// Unrelated terminal run's events endpoint must NOT block on runID's stalled steerMu.
	unrelCtx, unrelCancel := context.WithTimeout(ctx, 2*time.Second)
	defer unrelCancel()
	unrelReq, _ := http.NewRequestWithContext(unrelCtx, http.MethodGet, ts.URL+"/api/v1/runs/"+unrelatedRunID+"/events", nil)
	unrelReq.Header.Set("Authorization", "Bearer "+opTok)
	unrelResp, unrelErr := ts.Client().Do(unrelReq) //nolint:gosec // test loopback URL (2026-12-19)
	if unrelErr != nil {
		t.Fatalf("unrelated terminal run events blocked behind stalled steer: %v", unrelErr)
	}
	_ = unrelResp.Body.Close()
	if unrelResp.StatusCode != http.StatusOK {
		t.Fatalf("expected unrelated terminal run events 200, got %d", unrelResp.StatusCode)
	}

	// Context cancellation while blocked in finalization must return promptly on BOTH client and server.
	tctx, tcancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer tcancel()
	abortReq, _ := http.NewRequestWithContext(tctx, http.MethodGet, ts.URL+"/api/v1/runs/"+runID+"/events", nil)
	abortReq.Header.Set("Authorization", "Bearer "+opTok)
	abortReq.Header.Set("X-Test-Track-Exit", "1")
	abortStart := time.Now()
	abortResp, abortErr := ts.Client().Do(abortReq) //nolint:gosec // test loopback URL (2026-12-19)
	if abortResp != nil && abortResp.Body != nil {
		_ = abortResp.Body.Close()
	}
	if abortErr == nil {
		t.Fatalf("expected timeout error while blocked in finalization, got status=%d", abortResp.StatusCode)
	}
	if elapsed := time.Since(abortStart); elapsed > time.Second {
		t.Fatalf("expected prompt context cancellation, took %v", elapsed)
	}
	select {
	case <-handlerDoneCh:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("server-side events handler did not exit promptly after request cancellation")
	}

	releaseSteer()

	for name, ch := range map[string]chan httpResult{
		"steer":  steerDone,
		"cancel": cancelDone,
		"events": eventsDone,
	} {
		select {
		case res := <-ch:
			if res.err != nil {
				t.Fatalf("%s failed: %v", name, res.err)
			}
			if res.status != http.StatusOK {
				t.Fatalf("%s expected 200, got %d body=%s", name, res.status, string(res.body))
			}
			if name == "events" {
				var evs []domain.Event
				if uerr := json.Unmarshal(res.body, &evs); uerr != nil {
					t.Fatalf("unmarshal events: %v (body=%s)", uerr, string(res.body))
				}
				foundSteer := false
				for _, ev := range evs {
					if ev.Type == "steer" && strings.Contains(ev.Summary, "capture-me") {
						foundSteer = true
						break
					}
				}
				if !foundSteer {
					t.Fatalf("expected steer event in post-terminal non-stream events, got %+v", evs)
				}
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %s", name)
		}
	}
}

func TestRejectSpawnGateCancelsSteeredChildCleanly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthControlSecret(t, "oapop_")
	workerTok := synthControlSecret(t, "oapwk_")
	now := time.Now().UTC()
	const parentID = "run-spawn-parent-1"
	if err := st.CreateRun(ctx, domain.Run{
		ID: parentID, Mode: domain.RunModeCraft, Status: domain.RunStatusRunning,
		Repo: "org/repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       opTok,
		WorkerAuthToken: workerTok,
		SpawnPolicy: &domain.SpawnPolicy{
			MaxChildren:     2,
			MaxDepth:        2,
			RequireApproval: true,
		},
		Backstop: backstop,
		Now:      time.Now,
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

	spawnReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs/"+parentID+"/spawn", bytes.NewReader([]byte(`{"mode":"chore","repo":"org/repo","harness":"exec","command":["/bin/sh","-c","echo child"],"assignee":"alice"}`)))
	spawnReq.Header.Set("Authorization", "Bearer "+opTok)
	spawnReq.Header.Set("Content-Type", "application/json")
	spawnResp, err := ts.Client().Do(spawnReq) //nolint:gosec // test loopback URL (2026-12-19)
	if err != nil {
		t.Fatal(err)
	}
	var spawned struct {
		Paused bool        `json:"paused"`
		Run    domain.Run  `json:"run"`
		Gate   domain.Gate `json:"gate"`
	}
	_ = json.NewDecoder(spawnResp.Body).Decode(&spawned)
	_ = spawnResp.Body.Close()
	if spawnResp.StatusCode != http.StatusAccepted || !spawned.Paused || spawned.Gate.ID == "" {
		t.Fatalf("expected 202 paused spawn, status=%d spawned=%+v", spawnResp.StatusCode, spawned)
	}

	// Send a steer to populate eventSeq before rejecting the spawn gate.
	steerReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs/"+spawned.Run.ID+"/steer", bytes.NewReader([]byte(`{"author":"op","content":"pre-reject-steer"}`)))
	steerReq.Header.Set("Authorization", "Bearer "+opTok)
	steerReq.Header.Set("Content-Type", "application/json")
	steerResp, err := ts.Client().Do(steerReq) //nolint:gosec // test loopback URL (2026-12-19)
	if err != nil {
		t.Fatal(err)
	}
	_ = steerResp.Body.Close()
	if steerResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 steering paused child, got %d", steerResp.StatusCode)
	}

	// Reject the spawn gate: child transitions to cancelled cleanly.
	rejReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/gates/"+spawned.Gate.ID+"/reject", bytes.NewReader([]byte(`{"actor":"alice","note":"nope"}`)))
	rejReq.Header.Set("Authorization", "Bearer "+opTok)
	rejReq.Header.Set("Content-Type", "application/json")
	rejResp, err := ts.Client().Do(rejReq) //nolint:gosec // test loopback URL (2026-12-19)
	if err != nil {
		t.Fatal(err)
	}
	_ = rejResp.Body.Close()
	if rejResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 rejecting spawn gate, got %d", rejResp.StatusCode)
	}

	// Subsequent steer must fail closed with 409 Conflict.
	steerAfterReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs/"+spawned.Run.ID+"/steer", bytes.NewReader([]byte(`{"author":"op","content":"post-reject-steer"}`)))
	steerAfterReq.Header.Set("Authorization", "Bearer "+opTok)
	steerAfterReq.Header.Set("Content-Type", "application/json")
	steerAfterResp, err := ts.Client().Do(steerAfterReq) //nolint:gosec // test loopback URL (2026-12-19)
	if err != nil {
		t.Fatal(err)
	}
	_ = steerAfterResp.Body.Close()
	if steerAfterResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 steering rejected child, got %d", steerAfterResp.StatusCode)
	}

	// Events endpoint returns prior steer cleanly without hanging.
	evCtx, evCancel := context.WithTimeout(ctx, time.Second)
	defer evCancel()
	evReq, _ := http.NewRequestWithContext(evCtx, http.MethodGet, ts.URL+"/api/v1/runs/"+spawned.Run.ID+"/events", nil)
	evReq.Header.Set("Authorization", "Bearer "+opTok)
	evResp, err := ts.Client().Do(evReq) //nolint:gosec // test loopback URL (2026-12-19)
	if err != nil {
		t.Fatal(err)
	}
	var evs []domain.Event
	_ = json.NewDecoder(evResp.Body).Decode(&evs)
	_ = evResp.Body.Close()
	if evResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 events, got %d", evResp.StatusCode)
	}
	foundSteer := false
	for _, ev := range evs {
		if ev.Type == "steer" && strings.Contains(ev.Summary, "pre-reject-steer") {
			foundSteer = true
			break
		}
	}
	if !foundSteer {
		t.Fatalf("expected pre-reject steer event preserved, got %+v", evs)
	}
}

type metricsErrStore struct {
	store.Store
	err error
}

func (s *metricsErrStore) GetMetricsSnapshot(_ context.Context) (domain.MetricsSnapshot, error) {
	return domain.MetricsSnapshot{}, s.err
}

func TestMetricsStoreFailureReturnsHTTP500(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	baseStore, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = baseStore.Close() }()

	opTok := synthControlSecret(t, "oapop_")
	workerTok := synthControlSecret(t, "oapwk_")
	srv, err := control.NewServer(control.ServerConfig{
		Store: &metricsErrStore{
			Store: baseStore,
			err:   security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "corrupt persisted usage"),
		},
		AuthToken:       opTok,
		WorkerAuthToken: workerTok,
		Backstop:        backstop,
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

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+opTok)
	resp, err := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-20)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(string(body), "metrics_store_failed") {
		t.Fatalf("expected HTTP 500 metrics_store_failed, got %d body=%s", resp.StatusCode, string(body))
	}
}

type blockingLeaseStore struct {
	store.Store
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *blockingLeaseStore) LeaseQueuedJob(ctx context.Context, runID, workerID, leaseID string, at time.Time) (store.QueuedJobRecord, bool, error) {
	s.once.Do(func() { close(s.entered) })
	<-s.release
	return s.Store.LeaseQueuedJob(ctx, runID, workerID, leaseID, at)
}

func TestMetricsExcludesReservingDispatchFromActiveRuns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	baseStore, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = baseStore.Close() }()

	opTok := synthControlSecret(t, "oapop_")
	workerTok := synthControlSecret(t, "oapwk_")
	bs := &blockingLeaseStore{
		Store:   baseStore,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	srv, err := control.NewServer(control.ServerConfig{
		Store:           bs,
		AuthToken:       opTok,
		WorkerAuthToken: workerTok,
		Backstop:        backstop,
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

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/worker"
	conn, resp, derr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + workerTok}},
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if derr != nil {
		t.Fatalf("dial worker failed: %v", derr)
	}
	defer func() { _ = conn.Close(websocket.StatusNormalClosure, "") }()
	reg, _ := json.Marshal(control.WSMessage{
		Type:   "worker_register",
		Worker: &domain.WorkerInfo{ID: "worker-res-metric", Status: "online", MaxConcurrent: 1},
	})
	if werr := conn.Write(ctx, websocket.MessageText, reg); werr != nil {
		t.Fatalf("register worker failed: %v", werr)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		wReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/workers", nil)
		wReq.Header.Set("Authorization", "Bearer "+opTok)
		wResp, werr := ts.Client().Do(wReq) //nolint:gosec // test loopback URL (2026-12-20)
		if werr != nil {
			t.Fatal(werr)
		}
		var workers []domain.WorkerInfo
		_ = json.NewDecoder(wResp.Body).Decode(&workers)
		_ = wResp.Body.Close()
		if len(workers) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected worker registered, got %+v", workers)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Submit run in a goroutine because handleCreateRuns calls tryDispatch() synchronously,
	// which blocks inside blockingLeaseStore.LeaseQueuedJob until bs.release is closed.
	subDone := make(chan error, 1)
	go func() {
		submitBody := bytes.NewBufferString(`{"repos":["org/repo"],"mode":"craft","harness":"exec","command":["true"]}`)
		subReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs", submitBody)
		subReq.Header.Set("Authorization", "Bearer "+opTok)
		subReq.Header.Set("Content-Type", "application/json")
		subResp, serr := ts.Client().Do(subReq) //nolint:gosec // test loopback URL (2026-12-20)
		if serr != nil {
			subDone <- serr
			return
		}
		_ = subResp.Body.Close()
		if subResp.StatusCode != http.StatusCreated && subResp.StatusCode != http.StatusAccepted {
			subDone <- http.ErrAbortHandler
			return
		}
		subDone <- nil
	}()

	select {
	case <-bs.entered:
	case serr := <-subDone:
		close(bs.release)
		t.Fatalf("submit returned before entering LeaseQueuedJob: %v", serr)
	case <-time.After(3 * time.Second):
		close(bs.release)
		t.Fatalf("timed out waiting for LeaseQueuedJob dispatch reservation (submit=%v)", <-subDone)
	}
	metReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/metrics", nil)
	metReq.Header.Set("Authorization", "Bearer "+opTok)
	metResp, err := ts.Client().Do(metReq) //nolint:gosec // test loopback URL (2026-12-20)
	if err != nil {
		close(bs.release)
		t.Fatalf("metrics request failed: %v (submit=%v)", err, <-subDone)
	}
	metBody, _ := io.ReadAll(metResp.Body)
	_ = metResp.Body.Close()
	close(bs.release)
	if serr := <-subDone; serr != nil {
		t.Fatalf("submit run failed: %v", serr)
	}

	if metResp.StatusCode != http.StatusOK || !strings.Contains(string(metBody), "oap_workers_active_runs 0\n") {
		t.Fatalf("expected oap_workers_active_runs 0 while dispatch is still reserving, status=%d body=\n%s", metResp.StatusCode, string(metBody))
	}
}

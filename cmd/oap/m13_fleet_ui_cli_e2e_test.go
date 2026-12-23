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
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/auth"
	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestM13CLIWorkersDrainDoctorMetricsRBACRunsAndUXPolish(t *testing.T) {
	stDir := t.TempDir()
	st, err := store.OpenSQLite(stDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// Seed OIDC IdP to test viewer vs operator RBAC diagnostics in `oap doctor --server` and `oap workers drain`.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "cli-m13-k1"
	var issuerURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuerURL, "jwks_uri": issuerURL + "/jwks"})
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
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	issuerURL = idp.URL

	opTok := synthCLIToken(t, "oapopm13_", 20)
	wrkTok := synthCLIToken(t, "oapwrkm13_", 20)
	metTok := synthCLIToken(t, "oapmetm13_", 20)
	t.Setenv("OAP_M13_OP_TOKEN", opTok)
	t.Setenv("OAP_M13_METRICS_TOKEN", metTok)

	// Mint a viewer RS256 JWT inline.
	now := time.Now().UTC()
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	payJSON, _ := json.Marshal(map[string]any{
		"iss": issuerURL,
		"aud": "oap-cli-m13",
		"sub": "viewer-cli@example.com",
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	viewerJWT := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	t.Setenv("OAP_M13_VIEWER_TOKEN", viewerJWT)

	verifier, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:       issuerURL,
		Audience:        "oap-cli-m13",
		AllowedSubjects: []string{"op-cli@example.com"},
		ViewerSubjects:  []string{"viewer-cli@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  wrkTok,
		MetricsAuthToken: metTok,
		OIDCVerifier:     verifier,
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

	// Pre-seed a worker record in SQLite so `oap workers drain`/`undrain` can operate cleanly even offline.
	if _, err := st.RecordWorkerSeen(context.Background(), "wrk-cli-1", now); err != nil {
		t.Fatal(err)
	}

	// 1. `oap workers drain` / `undrain`: viewer forbidden, operator succeeds, invalid worker ID rejected.
	var out, errOut bytes.Buffer
	if code := run([]string{"workers", "drain", "wrk-cli-1", "--server", ts.URL, "--token-env", "OAP_M13_VIEWER_TOKEN"}, &out, &errOut); code == 0 {
		t.Fatalf("expected viewer drain to fail, stdout=%s stderr=%s", out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "workers", "drain", "wrk-cli-1", "--server", ts.URL, "--token-env", "OAP_M13_OP_TOKEN"}, &out, &errOut); code != 0 {
		t.Fatalf("operator workers drain failed (%d): %s %s", code, out.String(), errOut.String())
	}
	var drainedW domain.WorkerInfo
	if err := json.Unmarshal(out.Bytes(), &drainedW); err != nil || !drainedW.Draining {
		t.Fatalf("expected draining worker JSON, got %q err=%v", out.String(), err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "workers", "undrain", "wrk-cli-1", "--server", ts.URL, "--token-env", "OAP_M13_OP_TOKEN"}, &out, &errOut); code != 0 {
		t.Fatalf("operator workers undrain failed (%d): %s %s", code, out.String(), errOut.String())
	}
	var undrainedW domain.WorkerInfo
	if err := json.Unmarshal(out.Bytes(), &undrainedW); err != nil || undrainedW.Draining {
		t.Fatalf("expected undrained worker JSON, got %q err=%v", out.String(), err)
	}

	// 2. `oap doctor --server` with operator + dedicated --metrics-token-env: checks health, RBAC role=operator, /metrics 200, ZERO secret echo!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "doctor",
		"--state-dir", t.TempDir(),
		"--server", ts.URL,
		"--token-env", "OAP_M13_OP_TOKEN",
		"--metrics-token-env", "OAP_M13_METRICS_TOKEN",
	}, &out, &errOut); code != 0 {
		t.Fatalf("doctor --server operator failed (%d): stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	combinedDoc := out.String() + errOut.String()
	for _, secret := range []string{opTok, metTok, wrkTok} {
		if strings.Contains(combinedDoc, secret) {
			t.Fatalf("doctor leaked secret %q in output!", secret)
		}
	}
	var docRep doctorReport
	if err := json.Unmarshal(out.Bytes(), &docRep); err != nil {
		t.Fatalf("parse doctor report: %v raw=%s", err, out.String())
	}
	checksByName := map[string]doctorCheck{}
	for _, ch := range docRep.Checks {
		checksByName[ch.Name] = ch
	}
	if checksByName["control_server"].Status != "pass" {
		t.Fatalf("expected control_server pass, got %+v", checksByName["control_server"])
	}
	if checksByName["control_rbac"].Status != "pass" || checksByName["control_rbac"].Metadata["role"] != "operator" {
		t.Fatalf("expected control_rbac operator pass, got %+v", checksByName["control_rbac"])
	}
	if checksByName["control_metrics"].Status != "pass" || checksByName["control_metrics"].Metadata["oap_up"] != float64(1) {
		t.Fatalf("expected control_metrics pass with oap_up=1, got %+v", checksByName["control_metrics"])
	}

	// 2b. `oap doctor --server` with viewer JWT reports role=viewer and read-only capabilities without leaking JWT.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "doctor",
		"--state-dir", t.TempDir(),
		"--server", ts.URL,
		"--token-env", "OAP_M13_VIEWER_TOKEN",
		"--metrics-token-env", "OAP_M13_METRICS_TOKEN",
	}, &out, &errOut); code != 0 {
		t.Fatalf("doctor --server viewer failed (%d): stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if strings.Contains(out.String()+errOut.String(), viewerJWT) {
		t.Fatal("doctor leaked viewer JWT in output")
	}
	var viewerDoc doctorReport
	if err := json.Unmarshal(out.Bytes(), &viewerDoc); err != nil {
		t.Fatal(err)
	}
	var rbacCheck doctorCheck
	for _, ch := range viewerDoc.Checks {
		if ch.Name == "control_rbac" {
			rbacCheck = ch
		}
	}
	if rbacCheck.Status != "pass" || rbacCheck.Metadata["role"] != "viewer" || rbacCheck.Metadata["can_mutate"] != false || !strings.Contains(rbacCheck.Detail, "read-only") {
		t.Fatalf("expected viewer RBAC diagnostics, got %+v", rbacCheck)
	}

	// 2c. `oap doctor --server` with a bad metrics token fails control_metrics cleanly without leaking the token.
	badMetTok := synthCLIToken(t, "oapbadmet_", 20)
	t.Setenv("OAP_M13_BAD_METRICS_TOKEN", badMetTok)
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "doctor",
		"--state-dir", t.TempDir(),
		"--server", ts.URL,
		"--token-env", "OAP_M13_OP_TOKEN",
		"--metrics-token-env", "OAP_M13_BAD_METRICS_TOKEN",
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected doctor to fail when --metrics-token-env is rejected, stdout=%s", out.String())
	}
	if strings.Contains(out.String()+errOut.String(), badMetTok) {
		t.Fatal("doctor leaked rejected metrics token in output")
	}

	// 2d. Embedded URL userinfo credentials in --server are stripped before HTTP requests
	//     (never sent as Basic auth and never echoed in output) (Finding 11).
	var sawBasicAuth atomic.Bool
	userinfoProbeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Authorization")), "basic ") {
			sawBasicAuth.Store(true)
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer userinfoProbeSrv.Close()
	userinfoURL := strings.Replace(userinfoProbeSrv.URL, "http://", "http://alice:secretpass@", 1)
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "doctor",
		"--state-dir", t.TempDir(),
		"--server", userinfoURL,
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected doctor against 401 probe server to fail, stdout=%s", out.String())
	}
	if sawBasicAuth.Load() {
		t.Fatal("doctor transmitted embedded URL userinfo as Basic Authorization header")
	}
	if strings.Contains(out.String()+errOut.String(), "secretpass") {
		t.Fatal("doctor leaked embedded URL password in output")
	}

	// 2e. `oap doctor --server` without --token-env against an endpoint exposing public /api/v1/health
	//     preserves exit-0 connectivity check (warns on unconfigured RBAC/metrics credentials),
	//     while --metrics-token-env verifies /metrics cleanly without failing on missing API token.
	publicHealthTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/health":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","workers_online":0,"workers_draining":0,"queue":{"craft_queued":0,"chore_queued":0}}`))
		case "/api/v1/auth/me":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"authenticated":false,"auth_method":"none","oidc_login_enabled":false}`))
		case "/metrics":
			if r.Header.Get("Authorization") != "Bearer "+metTok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = w.Write([]byte("# TYPE oap_up gauge\noap_up 1\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer publicHealthTS.Close()

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "doctor",
		"--state-dir", t.TempDir(),
		"--server", publicHealthTS.URL,
	}, &out, &errOut); code != 0 {
		t.Fatalf("doctor --server without token against public health failed (%d): stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var noTokDoc doctorReport
	if err := json.Unmarshal(out.Bytes(), &noTokDoc); err != nil {
		t.Fatal(err)
	}
	noTokChecks := map[string]doctorCheck{}
	for _, ch := range noTokDoc.Checks {
		noTokChecks[ch.Name] = ch
	}
	if noTokChecks["control_server"].Status != "pass" || noTokChecks["control_rbac"].Status != "warn" || noTokChecks["control_metrics"].Status != "warn" {
		t.Fatalf("expected pass/warn/warn without tokens, got server=%s rbac=%s metrics=%s",
			noTokChecks["control_server"].Status, noTokChecks["control_rbac"].Status, noTokChecks["control_metrics"].Status)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "doctor",
		"--state-dir", t.TempDir(),
		"--server", publicHealthTS.URL,
		"--metrics-token-env", "OAP_M13_METRICS_TOKEN",
	}, &out, &errOut); code != 0 {
		t.Fatalf("doctor --server with --metrics-token-env only failed (%d): stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var metOnlyDoc doctorReport
	if err := json.Unmarshal(out.Bytes(), &metOnlyDoc); err != nil {
		t.Fatal(err)
	}
	metOnlyChecks := map[string]doctorCheck{}
	for _, ch := range metOnlyDoc.Checks {
		metOnlyChecks[ch.Name] = ch
	}
	if metOnlyChecks["control_server"].Status != "pass" || metOnlyChecks["control_metrics"].Status != "pass" || metOnlyChecks["control_rbac"].Status != "warn" {
		t.Fatalf("expected server=pass rbac=warn metrics=pass with --metrics-token-env only, got %+v", metOnlyChecks)
	}
	// Rejected --token-env against /api/v1/auth/me (authenticated: false) must still fail control_rbac.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "doctor",
		"--state-dir", t.TempDir(),
		"--server", publicHealthTS.URL,
		"--token-env", "OAP_M13_OP_TOKEN",
		"--metrics-token-env", "OAP_M13_METRICS_TOKEN",
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected rejected --token-env against unauthenticated /api/v1/auth/me to fail, stdout=%s", out.String())
	}

	// 3. Seed runs for CLI `oap runs` filtering/pagination, `oap cancel --run`, `oap steer`, and `oap logs -f` empty terminal notices.
	seedRuns := []domain.Run{
		{ID: "run-ux-ok", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded, Repo: "org/ux", Harness: "exec", Summary: "finished zero events", CreatedAt: now.Add(1 * time.Second), UpdatedAt: now.Add(1 * time.Second)},
		{ID: "run-ux-fail", Mode: domain.RunModeChore, Status: domain.RunStatusFailed, Repo: "org/ux", Harness: "exec", ExitCode: 2, Summary: "boom before output", CreatedAt: now.Add(2 * time.Second), UpdatedAt: now.Add(2 * time.Second)},
		{ID: "run-ux-blk", Mode: domain.RunModeCraft, Status: domain.RunStatusBlocked, Repo: "org/other", Harness: "exec", Summary: "blocked by policy", CreatedAt: now.Add(3 * time.Second), UpdatedAt: now.Add(3 * time.Second)},
		{ID: "run-ux-can", Mode: domain.RunModeCraft, Status: domain.RunStatusPending, Repo: "org/ux", Harness: "exec", CreatedAt: now.Add(4 * time.Second), UpdatedAt: now.Add(4 * time.Second)},
	}
	for _, r := range seedRuns {
		if err := st.CreateRun(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}

	// `oap runs --status failed --mode chore --repo org/ux` (both local and remote).
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "runs", "--state-dir", stDir, "--status", "failed", "--mode", "chore", "--repo", "org/ux"}, &out, &errOut); code != 0 {
		t.Fatalf("local filtered runs failed: %d %s %s", code, out.String(), errOut.String())
	}
	var localFiltered []domain.Run
	if err := json.Unmarshal(out.Bytes(), &localFiltered); err != nil || len(localFiltered) != 1 || localFiltered[0].ID != "run-ux-fail" {
		t.Fatalf("unexpected local filtered runs: %q err=%v", out.String(), err)
	}
	// Local unfiltered pagination exposes next_cursor in human output and --json --paginated envelope,
	// while preserving legacy local --limit > 500 compatibility.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"runs", "--state-dir", stDir, "--limit", "2"}, &out, &errOut); code != 0 {
		t.Fatalf("local paginated runs human failed: %d %s %s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "next_cursor: ") {
		t.Fatalf("expected next_cursor line on bounded local runs output, got %q", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "runs", "--state-dir", stDir, "--limit", "2", "--paginated"}, &out, &errOut); code != 0 {
		t.Fatalf("local paginated runs json failed: %d %s %s", code, out.String(), errOut.String())
	}
	var pagedJSON struct {
		Runs       []domain.Run `json:"runs"`
		NextCursor string       `json:"next_cursor"`
		HasMore    bool         `json:"has_more"`
	}
	if err := json.Unmarshal(out.Bytes(), &pagedJSON); err != nil || len(pagedJSON.Runs) != 2 || !pagedJSON.HasMore || pagedJSON.NextCursor == "" {
		t.Fatalf("unexpected --json --paginated payload: %q err=%v", out.String(), err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "runs", "--state-dir", stDir, "--limit", "600"}, &out, &errOut); code != 0 {
		t.Fatalf("expected legacy local --limit 600 to remain valid, got %d %s", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "runs", "--server", ts.URL, "--token-env", "OAP_M13_OP_TOKEN", "--status", "blocked", "--repo", "org/other"}, &out, &errOut); code != 0 {
		t.Fatalf("remote filtered runs failed: %d %s %s", code, out.String(), errOut.String())
	}
	var remoteFiltered []domain.Run
	if err := json.Unmarshal(out.Bytes(), &remoteFiltered); err != nil || len(remoteFiltered) != 1 || remoteFiltered[0].ID != "run-ux-blk" {
		t.Fatalf("unexpected remote filtered runs: %q err=%v", out.String(), err)
	}
	// Rolling-upgrade safety (Round 2 Finding 8): older server omitting X-OAP-Has-More fails closed on filtered queries.
	legacyRunsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":"run-legacy","mode":"craft","status":"running","repo":"org/other","harness":"exec"}]`))
	}))
	defer legacyRunsSrv.Close()
	out.Reset()
	errOut.Reset()
	if code := run([]string{"runs", "--server", legacyRunsSrv.URL, "--status", "failed"}, &out, &errOut); code == 0 {
		t.Fatalf("expected filtered oap runs against legacy server without pagination header to fail closed, stdout=%s", out.String())
	}

	// 4. `oap cancel` accepts `--run <run-id>` AND positional `<run-id>`, and rejects conflicts fail-closed.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"cancel", "--run", "run-ux-can", "run-ux-can", "--server", ts.URL, "--token-env", "OAP_M13_OP_TOKEN"}, &out, &errOut); code == 0 {
		t.Fatalf("expected conflict error when both --run and positional arg passed to cancel")
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"cancel", "--run", "run-ux-can", "--server", ts.URL, "--token-env", "OAP_M13_OP_TOKEN"}, &out, &errOut); code != 0 {
		t.Fatalf("expected cancel --run to succeed, got %d %s %s", code, out.String(), errOut.String())
	}
	// `oap steer` rejects explicit empty `--run ""` combined with positional run-id fail-closed.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"steer", "--run", "", "run-ux-can", "hello"}, &out, &errOut); code == 0 {
		t.Fatalf("expected steer to fail closed when --run is explicitly passed alongside positional run-id")
	}

	// 5. `oap logs -f` emits clear human-mode terminal summary notices when a run ended with zero events,
	//    while `--json` stays pure NDJSON (empty output).
	for _, tc := range []struct {
		runID  string
		needle string
	}{
		{runID: "run-ux-ok", needle: "status=succeeded (finished zero events) — no transcript events emitted"},
		{runID: "run-ux-fail", needle: "status=failed exit_code=2 (boom before output) — no transcript events emitted"},
		{runID: "run-ux-blk", needle: "status=blocked (blocked by policy) — no transcript events emitted"},
		{runID: "run-ux-can", needle: "status=cancelled"},
	} {
		// Local human mode
		out.Reset()
		errOut.Reset()
		if code := run([]string{"logs", tc.runID, "-f", "--state-dir", stDir}, &out, &errOut); code != 0 {
			t.Fatalf("local logs -f %s failed (%d): %s", tc.runID, code, errOut.String())
		}
		if !strings.Contains(out.String(), tc.needle) {
			t.Fatalf("local logs -f %s missing notice %q in %q", tc.runID, tc.needle, out.String())
		}
		// Remote human mode
		out.Reset()
		errOut.Reset()
		if code := run([]string{"logs", tc.runID, "-f", "--server", ts.URL, "--token-env", "OAP_M13_OP_TOKEN"}, &out, &errOut); code != 0 {
			t.Fatalf("remote logs -f %s failed (%d): %s", tc.runID, code, errOut.String())
		}
		if !strings.Contains(out.String(), tc.needle) {
			t.Fatalf("remote logs -f %s missing notice %q in %q", tc.runID, tc.needle, out.String())
		}
		// JSON mode remains pure NDJSON (zero human notice lines)
		out.Reset()
		errOut.Reset()
		if code := run([]string{"--json", "logs", tc.runID, "-f", "--state-dir", stDir}, &out, &errOut); code != 0 {
			t.Fatalf("json logs -f %s failed (%d): %s", tc.runID, code, errOut.String())
		}
		if strings.TrimSpace(out.String()) != "" {
			t.Fatalf("expected empty pure NDJSON for zero-event terminal run %s, got %q", tc.runID, out.String())
		}
	}
}

func TestM13DirectWorkerRealSIGTERMDrainPreservesActiveJob(t *testing.T) {
	oapBin := buildTestOAPBinary(t)
	repoDir := initCLITestGitRepo(t, nil)

	sockDir, err := os.MkdirTemp("/tmp", "oapm13sig-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")

	proxySrv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath: sockPath,
		Registry:   proxy.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	proxyWait, err := proxySrv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = proxySrv.Shutdown(shutCtx)
		_ = proxyWait()
	}()

	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthCLIToken(t, "oapopreal_", 20)
	wrkTok := synthCLIToken(t, "oapwrkreal_", 20)
	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       opTok,
		WorkerAuthToken: wrkTok,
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

	workRoot := t.TempDir()
	workerCmd := exec.CommandContext(context.Background(), oapBin,
		"worker",
		"--id", "wrk-real-sigterm",
		"--server", ts.URL,
		"--token-env", "OAP_M13_REAL_WRK_TOK",
		"--runner", "direct",
		"--allow-any-repo",
		"--proxy-sock", sockPath,
		"--work-root", workRoot,
		"--drain-timeout", "10s",
	)
	workerCmd.Env = append(append([]string(nil), os.Environ()...), "OAP_M13_REAL_WRK_TOK="+wrkTok)
	var wrkOut bytes.Buffer
	workerCmd.Stdout = &wrkOut
	workerCmd.Stderr = &wrkOut
	if err := workerCmd.Start(); err != nil {
		t.Fatalf("start oap worker: %v", err)
	}
	workerWaitCh := make(chan error, 1)
	go func() { workerWaitCh <- workerCmd.Wait() }()
	var workerReaped bool
	defer func() {
		if workerReaped {
			return
		}
		if workerCmd.Process != nil {
			_ = workerCmd.Process.Kill()
		}
		if killErr := <-workerWaitCh; killErr != nil {
			t.Logf("cleanup killed worker: %v", killErr)
		}
	}()

	// Wait for worker registration.
	regDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(regDeadline) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/workers", nil)
		req.Header.Set("Authorization", "Bearer "+opTok)
		resp, derr := ts.Client().Do(req)
		if derr == nil {
			var list []domain.WorkerInfo
			_ = json.NewDecoder(resp.Body).Decode(&list)
			_ = resp.Body.Close()
			if len(list) == 1 && list[0].ID == "wrk-real-sigterm" {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
	}

	markerPath := filepath.Join(t.TempDir(), "started.marker")
	payload, _ := json.Marshal(map[string]any{
		"repos":   []string{repoDir},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"sh", "-c", "touch " + markerPath + "; sleep 0.6; echo survived-real-sigterm"},
	})
	createReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/runs", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	createReq.Header.Set("Authorization", "Bearer "+opTok)
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := ts.Client().Do(createReq)
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		Run domain.Run `json:"run"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&created)
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated || created.Run.ID == "" {
		t.Fatalf("create direct worker run failed: status=%d run=%+v", createResp.StatusCode, created.Run)
	}

	// Wait until the child shell inside proxy.RunShim is actively executing.
	markerDeadline := time.Now().Add(8 * time.Second)
	for {
		if _, err := os.Stat(markerPath); err == nil {
			break
		}
		if time.Now().After(markerDeadline) {
			t.Fatal("direct worker job never created start marker")
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Send a REAL OS SIGTERM to the oap worker process while the direct job is running!
	if err := workerCmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM to worker: %v", err)
	}

	select {
	case err := <-workerWaitCh:
		workerReaped = true
		if err != nil {
			t.Fatalf("worker exited with error after SIGTERM drain: %v\noutput:\n%s", err, wrkOut.String())
		}
	case <-time.After(12 * time.Second):
		t.Fatal("worker did not exit cleanly after active job finished")
	}

	finalRun, found, err := st.GetRun(context.Background(), created.Run.ID)
	if err != nil || !found {
		t.Fatalf("GetRun(%s): found=%v err=%v", created.Run.ID, found, err)
	}
	if finalRun.Status != domain.RunStatusSucceeded {
		t.Fatalf("expected active --runner direct job to survive SIGTERM and succeed, got status=%s summary=%q exit=%d\nworker output:\n%s",
			finalRun.Status, finalRun.Summary, finalRun.ExitCode, wrkOut.String())
	}
	evs, err := st.ListEvents(context.Background(), created.Run.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	sawOutput := false
	for _, ev := range evs {
		if strings.Contains(ev.Summary, "survived-real-sigterm") {
			sawOutput = true
			break
		}
	}
	if !sawOutput {
		t.Fatalf("expected transcript to contain survived-real-sigterm, got events=%+v", evs)
	}
}

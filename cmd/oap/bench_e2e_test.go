package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestM5BenchReplayCLIEndToEnd(t *testing.T) {
	t.Parallel()
	bin := buildTestOAPBinary(t)
	stateDir := t.TempDir()

	// Seed a git repo with baseline status.txt != ok, run creates status.txt=ok.
	repo := initCLITestGitRepo(t, map[string]string{"status.txt": "baseline\n"})

	var otlpMu sync.Mutex
	var otlpBodies []string
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		otlpMu.Lock()
		otlpBodies = append(otlpBodies, string(raw))
		otlpMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpSrv.Close()

	// 1. Run oap run to persist both the Run record and its RunSnapshot pinned at current HEAD.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	stdout, stderr, code, err := runCLI(ctx, bin,
		"--json", "run",
		"--repo", repo,
		"--runner", "direct",
		"--harness", "exec",
		"--verify", "grep -qx ok status.txt",
		"--state-dir", stateDir,
		"--otlp-endpoint", otlpSrv.URL+"/v1/traces",
		"--", "sh", "-c", "echo ok > status.txt",
	)
	if err != nil || code != 0 {
		t.Fatalf("oap run failed (code=%d, err=%v)\nstdout:\n%s\nstderr:\n%s", code, err, stdout, stderr)
	}
	var runOut runResultInfo
	if jerr := json.Unmarshal(stdout, &runOut); jerr != nil {
		t.Fatalf("decode oap run json: %v\n%s", jerr, stdout)
	}
	if runOut.Status != domain.RunStatusSucceeded {
		t.Fatalf("expected oap run succeeded, got %+v", runOut)
	}

	// 2. Advance main HEAD in repo cleanly; bench replay MUST checkout the older snapshot BaseCommit.
	if err := os.WriteFile(filepath.Join(repo, "moved_head.txt"), []byte("newer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	}
	for _, args := range [][]string{{"add", "moved_head.txt"}, {"commit", "--no-gpg-sign", "-q", "-m", "advance head"}} {
		gc := exec.CommandContext(ctx, "git", args...) //nolint:gosec // advance test repo commit beyond snapshot base (2026-12-15)
		gc.Dir = repo
		gc.Env = gitEnv
		if out, gerr := gc.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v: %v (%s)", args, gerr, out)
		}
	}

	// 3. Configure variants YAML requiring moved_head.txt to be ABSENT (proving BaseCommit checkout) + external 3-way scorer.
	scorerScript := filepath.Join(t.TempDir(), "scorer.py")
	scorerBody := `#!/usr/bin/env python3
import json, sys
req = json.load(sys.stdin)
v = req["variant"]["name"]
if v == "arm-pass":
    print(json.dumps({"protocol": "oap.plugin.v1", "scorer": "ci-ext", "verdict": "PASS", "score": 1.0}))
else:
    print(json.dumps({"protocol": "oap.plugin.v1", "scorer": "ci-ext", "verdict": "AMBIGUOUS", "score": 0.5, "needs_human_gate": True, "summary": "tie break"}))
`
	if err := os.WriteFile(scorerScript, []byte(scorerBody), 0o700); err != nil { //nolint:gosec // test scorer script (2026-12-15)
		t.Fatal(err)
	}

	variantsFile := filepath.Join(t.TempDir(), "variants.yaml")
	variantsYAML := `variants:
  - name: arm-pass
    harness: exec
    provider: openai
    model: model-a
    command: ["sh", "-c", "test ! -e moved_head.txt && echo ok > status.txt"]
  - name: arm-ambig
    harness: exec
    provider: anthropic
    model: model-b
    command: ["sh", "-c", "test ! -e moved_head.txt && echo ok > status.txt"]
`
	if err := os.WriteFile(variantsFile, []byte(variantsYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Execute oap --json bench replay without --runner so it honors recorded snap.Runner ("direct"),
	// and verify a relative scorer script path resolves cleanly from the caller's working directory.
	relScorerDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relScorerBase := "tmp-rel-scorer-" + runOut.RunID + ".py"
	relScorerFull := filepath.Join(relScorerDir, relScorerBase)
	if err := os.WriteFile(relScorerFull, []byte(scorerBody), 0o700); err != nil { //nolint:gosec // temp relative scorer fixture (2026-12-15)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(relScorerFull) })

	bOut, bErr, bCode, err := runCLI(ctx, bin,
		"--json", "bench", "replay",
		"--run", runOut.RunID,
		"--variants", variantsFile,
		"--scorer-cmd", "python3",
		"--scorer-cmd", relScorerBase,
		"--otlp-endpoint", otlpSrv.URL+"/v1/traces",
		"--state-dir", stateDir,
	)
	if err != nil || bCode != 0 {
		t.Fatalf("oap bench replay failed (code=%d err=%v)\nstdout:\n%s\nstderr:\n%s", bCode, err, bOut, bErr)
	}

	// 4b. Seed a docker-runner snapshot and verify --runner direct fails closed unless --allow-host-downgrade is set.
	stCheck, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	nowSnap := time.Now().UTC()
	dockerRun := domain.Run{
		ID:        "run-docker-guard",
		Repo:      repo,
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusSucceeded,
		Harness:   "exec",
		Runner:    "docker",
		CreatedAt: nowSnap,
		UpdatedAt: nowSnap,
	}
	if err := stCheck.CreateRun(ctx, dockerRun); err != nil {
		t.Fatal(err)
	}
	srcSnap, ok, err := stCheck.GetSnapshot(ctx, runOut.RunID)
	if err != nil || !ok {
		t.Fatalf("GetSnapshot(%s): ok=%v err=%v", runOut.RunID, ok, err)
	}
	srcSnap.RunID = dockerRun.ID
	srcSnap.Runner = "docker"
	if err := stCheck.SaveSnapshot(ctx, srcSnap); err != nil {
		t.Fatal(err)
	}
	_ = stCheck.Close()

	if _, _, dgDenyCode, _ := runCLI(ctx, bin,
		"--json", "bench", "replay",
		"--run", dockerRun.ID,
		"--variants", variantsFile,
		"--runner", "direct",
		"--state-dir", stateDir,
	); dgDenyCode == 0 {
		t.Fatal("expected docker -> direct downgrade without --allow-host-downgrade to fail closed")
	}
	if _, dgErr, dgAllowCode, err := runCLI(ctx, bin,
		"--json", "bench", "replay",
		"--run", dockerRun.ID,
		"--variants", variantsFile,
		"--runner", "direct",
		"--allow-host-downgrade",
		"--state-dir", stateDir,
	); err != nil || dgAllowCode != 0 {
		t.Fatalf("expected docker -> direct with --allow-host-downgrade to succeed, code=%d err=%v stderr=%s", dgAllowCode, err, dgErr)
	}
	var report domain.BenchReport
	if jerr := json.Unmarshal(bOut, &report); jerr != nil {
		t.Fatalf("decode bench report: %v\n%s", jerr, bOut)
	}
	if report.OverallVerdict != domain.VerdictAmbiguous || len(report.Variants) != 2 {
		t.Fatalf("unexpected bench report: %+v", report)
	}
	if report.Variants[0].Verdict != domain.VerdictPass || report.Variants[1].Verdict != domain.VerdictAmbiguous || report.Variants[1].GateID == "" {
		t.Fatalf("unexpected variant verdicts: %+v", report.Variants)
	}

	// 5. Verify oap bench list and show return the persisted report.
	listOut, listErr, listCode, err := runCLI(ctx, bin, "--json", "bench", "list", "--run", runOut.RunID, "--state-dir", stateDir)
	if err != nil || listCode != 0 {
		t.Fatalf("oap bench list failed: code=%d err=%v stderr=%s", listCode, err, listErr)
	}
	var listed []domain.BenchReport
	if jerr := json.Unmarshal(listOut, &listed); jerr != nil || len(listed) != 1 || listed[0].ID != report.ID {
		t.Fatalf("unexpected bench list output: err=%v out=%s", jerr, listOut)
	}

	showOut, showErr, showCode, err := runCLI(ctx, bin, "--json", "bench", "show", report.ID, "--state-dir", stateDir)
	if err != nil || showCode != 0 {
		t.Fatalf("oap bench show failed: code=%d err=%v stderr=%s", showCode, err, showErr)
	}
	var shown domain.BenchReport
	if jerr := json.Unmarshal(showOut, &shown); jerr != nil || shown.ID != report.ID {
		t.Fatalf("unexpected bench show output: err=%v out=%s", jerr, showOut)
	}

	// 6. Verify accountability gate was persisted and is visible via oap gate list.
	gOut, gErr, gCode, err := runCLI(ctx, bin, "--json", "gate", "list", "--run", runOut.RunID, "--state-dir", stateDir)
	if err != nil || gCode != 0 {
		t.Fatalf("oap gate list failed: code=%d err=%v stderr=%s", gCode, err, gErr)
	}
	if !strings.Contains(string(gOut), report.Variants[1].GateID) || !strings.Contains(string(gOut), "accountability") {
		t.Fatalf("expected accountability gate in gate list output, got %s", gOut)
	}

	// 6b. Verify oap bench list --limit 1001 fails closed rather than silently truncating to 50.
	if _, _, badLimCode, _ := runCLI(ctx, bin, "--json", "bench", "list", "--limit", "1001", "--state-dir", stateDir); badLimCode == 0 {
		t.Fatal("expected oap bench list --limit 1001 to fail closed")
	}

	// 7. Verify both oap-cli and oap-bench spans arrived over OTLP/HTTP.
	otlpMu.Lock()
	joinedOTLP := strings.Join(otlpBodies, "\n")
	otlpMu.Unlock()
	if !strings.Contains(joinedOTLP, "oap-cli") || !strings.Contains(joinedOTLP, "oap-bench") || !strings.Contains(joinedOTLP, report.ID) {
		t.Fatalf("expected oap-cli and oap-bench OTLP traces, got:\n%s", joinedOTLP)
	}
}

func TestM5ServerOIDCAndPublishDelegatedCLI(t *testing.T) {
	bin := buildTestOAPBinary(t)
	stateDir := t.TempDir()

	// Generate RSA keys for OIDC JWT issuer and GitHub App JWT signing.
	oidcKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	appPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(appKey),
	})
	appPEMPath := filepath.Join(t.TempDir(), "gh-app.pem")
	if err := os.WriteFile(appPEMPath, appPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	var idpURL string
	const kid = "k-cli-1"
	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   idpURL,
				"jwks_uri": idpURL + "/keys",
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": kid,
					"n":   base64.RawURLEncoding.EncodeToString(oidcKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(oidcKey.E)).Bytes()),
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idpSrv.Close()
	idpURL = idpSrv.URL

	// 1. Start oap --json server with --oidc-issuer + --oidc-audience and verify bearer JWT auth live.
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	srvCmd := exec.CommandContext(srvCtx, bin, //nolint:gosec // built oap binary OIDC server E2E test (2026-12-15)
		"--json", "server",
		"--listen", "127.0.0.1:0",
		"--state-dir", stateDir,
		"--oidc-issuer", idpURL,
		"--oidc-audience", "oap-cli-test",
		"--oidc-allowed-group", "platform-eng",
	)
	srvOutPipe, err := srvCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var srvStderr bytes.Buffer
	srvCmd.Stderr = &srvStderr
	if err := srvCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		srvCancel()
		_ = srvCmd.Wait()
	}()

	var startup struct {
		Listen string `json:"listen"`
	}
	dec := json.NewDecoder(bufio.NewReader(srvOutPipe))
	if derr := dec.Decode(&startup); derr != nil || startup.Listen == "" {
		t.Fatalf("failed reading server startup json: err=%v stderr=%s", derr, srvStderr.String())
	}

	now := time.Now().UTC()
	hdrB, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	clB, _ := json.Marshal(map[string]any{
		"iss":    idpURL,
		"aud":    "oap-cli-test",
		"sub":    "ci-user@example.com",
		"groups": []string{"platform-eng"},
		"iat":    now.Add(-time.Minute).Unix(),
		"exp":    now.Add(5 * time.Minute).Unix(),
	})
	signingIn := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(clB)
	sum := sha256.Sum256([]byte(signingIn))
	sig, err := rsa.SignPKCS1v15(rand.Reader, oidcKey, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	jwt := signingIn + "." + base64.RawURLEncoding.EncodeToString(sig)

	httpClient := &http.Client{Timeout: 3 * time.Second}
	unauthReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+startup.Listen+"/api/v1/runs", nil)
	unauthResp, err := httpClient.Do(unauthReq) //nolint:gosec // test loopback oap server URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without OIDC JWT, got %d", unauthResp.StatusCode)
	}

	authReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+startup.Listen+"/api/v1/runs", nil)
	authReq.Header.Set("Authorization", "Bearer "+jwt)
	authResp, err := httpClient.Do(authReq) //nolint:gosec // test loopback oap server URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid OIDC JWT, got %d", authResp.StatusCode)
	}
	srvCancel()

	// 2. Test oap publish with GitHub App installation token minting AND OAuth refresh token flow.
	appInstallTok := synthCLIToken(t, "ghs_", 28)
	oauthAccessTok := synthCLIToken(t, "gho_", 28)
	var ghMu sync.Mutex
	var prBearerTokens []string
	var oauthRefreshTokensSeen []string
	bareRemote := filepath.Join(t.TempDir(), "remote.git")
	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/77/access_tokens":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      appInstallTok,
				"expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/login/oauth/access_token":
			rawBody, _ := io.ReadAll(r.Body)
			ghMu.Lock()
			oauthRefreshTokensSeen = append(oauthRefreshTokensSeen, string(rawBody))
			callNum := len(oauthRefreshTokensSeen)
			ghMu.Unlock()
			nextRefresh := "rft-next"
			if callNum > 1 {
				nextRefresh = "rft-next-2"
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  oauthAccessTok,
				"refresh_token": nextRefresh,
				"expires_in":    28800,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/org/repo/pulls":
			var payload struct {
				Head string `json:"head"`
				Base string `json:"base"`
			}
			_ = json.NewDecoder(r.Body).Decode(&payload)
			headOut, _ := exec.CommandContext(r.Context(), "git", "-C", bareRemote, "rev-parse", "refs/heads/"+payload.Head).Output() //nolint:gosec // test fixture git repo (2026-12-20)
			baseOut, _ := exec.CommandContext(r.Context(), "git", "-C", bareRemote, "rev-parse", "refs/heads/"+payload.Base).Output() //nolint:gosec // test fixture git repo (2026-12-20)
			ghMu.Lock()
			prBearerTokens = append(prBearerTokens, r.Header.Get("Authorization"))
			ghMu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       501,
				"number":   51,
				"html_url": "https://github.com/org/repo/pull/51",
				"draft":    true,
				"head":     map[string]string{"sha": strings.TrimSpace(string(headOut))},
				"base":     map[string]string{"sha": strings.TrimSpace(string(baseOut))},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghMock.Close()

	// Prepare verified diff run + local bare remote.
	pubState := t.TempDir()
	pubRepo := initCLITestGitRepo(t, map[string]string{".oap.yaml": "verify: \"grep -qx changed change.txt\"\n"})
	bareCmd := exec.CommandContext(context.Background(), "git", "clone", "--bare", "-q", pubRepo, bareRemote) //nolint:gosec // bare local remote for publish test (2026-12-15)
	if out, cerr := bareCmd.CombinedOutput(); cerr != nil {
		t.Fatalf("git clone --bare: %v (%s)", cerr, out)
	}

	ctxPub, cancelPub := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelPub()
	rOut, rErr, rCode, err := runCLI(ctxPub, bin,
		"--json", "run",
		"--repo", pubRepo,
		"--runner", "direct",
		"--harness", "exec",
		"--state-dir", pubState,
		"--", "sh", "-c", "echo changed > change.txt",
	)
	if err != nil || rCode != 0 {
		t.Fatalf("run before publish failed: code=%d err=%v out=%s err=%s", rCode, err, rOut, rErr)
	}
	var pubRun runResultInfo
	_ = json.Unmarshal(rOut, &pubRun)

	// Publish #1: GitHub App installation token minting via --github-app-key-file.
	p1Out, p1Err, p1Code, err := runCLI(ctxPub, bin,
		"--json", "publish",
		"--run", pubRun.RunID,
		"--state-dir", pubState,
		"--publisher", "github",
		"--github-api", ghMock.URL,
		"--github-repo", "org/repo",
		"--remote", bareRemote,
		"--branch", "ws/app-branch",
		"--title", "App PR",
		"--verify-runner", "direct",
		"--github-app-id", "42",
		"--github-app-installation-id", "77",
		"--github-app-key-file", appPEMPath,
	)
	if err != nil || p1Code != 0 {
		t.Fatalf("oap publish (github-app) failed: code=%d err=%v out=%s stderr=%s", p1Code, err, p1Out, p1Err)
	}

	// Publish #2: Delegated GitHub OAuth refresh token exchange via 0600 host file
	// even when ambient OAP_GITHUB_APP_KEY_FILE points to a bad path; verify atomic rotation.
	t.Setenv("OAP_GITHUB_APP_KEY_FILE", filepath.Join(t.TempDir(), "nonexistent.pem"))
	t.Setenv("OAP_TEST_GH_CLIENT_SECRET", "oauth-client-secret")
	refreshFile := filepath.Join(t.TempDir(), "gh-refresh.tok")
	if err := os.WriteFile(refreshFile, []byte("oauth-refresh-tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p2Out, p2Err, p2Code, err := runCLI(ctxPub, bin,
		"--json", "publish",
		"--run", pubRun.RunID,
		"--state-dir", pubState,
		"--publisher", "github",
		"--github-api", ghMock.URL,
		"--github-repo", "org/repo",
		"--remote", bareRemote,
		"--branch", "ws/oauth-branch",
		"--title", "OAuth PR",
		"--verify-runner", "direct",
		"--github-oauth-client-id", "oauth-client-id",
		"--github-oauth-client-secret-env", "OAP_TEST_GH_CLIENT_SECRET",
		"--github-oauth-refresh-token-file", refreshFile,
		"--github-oauth-base-url", ghMock.URL,
	)
	if err != nil || p2Code != 0 {
		t.Fatalf("oap publish (github-oauth) failed: code=%d err=%v out=%s stderr=%s", p2Code, err, p2Out, p2Err)
	}
	rotatedRaw, err := os.ReadFile(refreshFile) //nolint:gosec // test check for rotated refresh token file (2026-12-15)
	if err != nil || strings.TrimSpace(string(rotatedRaw)) != "rft-next" {
		t.Fatalf("expected rotated refresh token 'rft-next' persisted on disk, got %q err=%v", string(rotatedRaw), err)
	}
	if rinfo, serr := os.Stat(refreshFile); serr != nil || rinfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected rotated refresh token file mode 0600, info=%v err=%v", rinfo, serr)
	}

	// Second publish with the same file must automatically use the persisted rotated token 'rft-next'.
	if p2cOut, p2cErr, p2cCode, err := runCLI(ctxPub, bin,
		"--json", "publish",
		"--run", pubRun.RunID,
		"--state-dir", pubState,
		"--publisher", "github",
		"--github-api", ghMock.URL,
		"--github-repo", "org/repo",
		"--remote", bareRemote,
		"--branch", "ws/oauth-branch-2",
		"--title", "OAuth PR 2",
		"--verify-runner", "direct",
		"--github-oauth-client-id", "oauth-client-id",
		"--github-oauth-client-secret-env", "OAP_TEST_GH_CLIENT_SECRET",
		"--github-oauth-refresh-token-file", refreshFile,
		"--github-oauth-base-url", ghMock.URL,
	); err != nil || p2cCode != 0 {
		t.Fatalf("second oap publish (rotated refresh file) failed: code=%d err=%v out=%s stderr=%s", p2cCode, err, p2cOut, p2cErr)
	}

	// Publish #2b: Explicit --github-app-key-env must override ambient OAP_GITHUB_APP_KEY_FILE.
	appPEMBytes, err := os.ReadFile(appPEMPath) //nolint:gosec // read test RSA PEM for env var test (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OAP_TEST_GH_APP_PEM", string(appPEMBytes))
	if p2bOut, p2bErr, p2bCode, err := runCLI(ctxPub, bin,
		"--json", "publish",
		"--run", pubRun.RunID,
		"--state-dir", pubState,
		"--publisher", "github",
		"--github-api", ghMock.URL,
		"--github-repo", "org/repo",
		"--remote", bareRemote,
		"--branch", "ws/app-key-env-branch",
		"--title", "App Env Override PR",
		"--verify-runner", "direct",
		"--github-app-id", "42",
		"--github-app-installation-id", "77",
		"--github-app-key-env", "OAP_TEST_GH_APP_PEM",
	); err != nil || p2bCode != 0 {
		t.Fatalf("oap publish (--github-app-key-env override) failed: code=%d err=%v out=%s stderr=%s", p2bCode, err, p2bOut, p2bErr)
	}

	ghMu.Lock()
	if len(oauthRefreshTokensSeen) != 2 || !strings.Contains(oauthRefreshTokensSeen[0], "refresh_token=oauth-refresh-tok") || !strings.Contains(oauthRefreshTokensSeen[1], "refresh_token=rft-next") {
		ghMu.Unlock()
		t.Fatalf("unexpected OAuth refresh token rotation sequence: %v", oauthRefreshTokensSeen)
	}
	if len(prBearerTokens) != 4 || prBearerTokens[0] != "Bearer "+appInstallTok || prBearerTokens[1] != "Bearer "+oauthAccessTok || prBearerTokens[2] != "Bearer "+oauthAccessTok || prBearerTokens[3] != "Bearer "+appInstallTok {
		ghMu.Unlock()
		t.Fatalf("unexpected delegated PR tokens: got %v", prBearerTokens)
	}
	ghMu.Unlock()
	if strings.Contains(string(p1Out)+string(p2Out), appInstallTok) || strings.Contains(string(p1Out)+string(p2Out), oauthAccessTok) {
		t.Fatal("delegated GitHub tokens must never appear in publish output")
	}

	// Publish #3: GitHub App via OAP_GITHUB_APP_* env vars alone (including OAP_GITHUB_APP_KEY_FILE without flags).
	t.Setenv("OAP_GITHUB_APP_ID", "42")
	t.Setenv("OAP_GITHUB_APP_INSTALLATION_ID", "77")
	t.Setenv("OAP_GITHUB_APP_KEY_FILE", appPEMPath)
	p3Out, p3Err, p3Code, err := runCLI(ctxPub, bin,
		"--json", "publish",
		"--run", pubRun.RunID,
		"--state-dir", pubState,
		"--publisher", "github",
		"--github-api", ghMock.URL,
		"--github-repo", "org/repo",
		"--remote", bareRemote,
		"--branch", "ws/app-env-branch",
		"--title", "App Env PR",
		"--verify-runner", "direct",
	)
	if err != nil || p3Code != 0 {
		t.Fatalf("oap publish (OAP_GITHUB_APP_KEY_FILE) failed: code=%d err=%v out=%s stderr=%s", p3Code, err, p3Out, p3Err)
	}

	// Publish #4: Explicit --github-token-env must override ambient OAP_GITHUB_APP_* / OAP_GITHUB_OAUTH_CLIENT_ID env vars.
	explicitPAT := synthCLIToken(t, "ghp_", 36)
	t.Setenv("OAP_TEST_EXPLICIT_PAT", explicitPAT)
	t.Setenv("OAP_GITHUB_OAUTH_CLIENT_ID", "ambient-oauth-client")
	p4Out, p4Err, p4Code, err := runCLI(ctxPub, bin,
		"--json", "publish",
		"--run", pubRun.RunID,
		"--state-dir", pubState,
		"--publisher", "github",
		"--github-api", ghMock.URL,
		"--github-repo", "org/repo",
		"--remote", bareRemote,
		"--branch", "ws/explicit-pat-branch",
		"--title", "Explicit PAT PR",
		"--verify-runner", "direct",
		"--github-token-env", "OAP_TEST_EXPLICIT_PAT",
	)
	if err != nil || p4Code != 0 {
		t.Fatalf("oap publish (--github-token-env precedence) failed: code=%d err=%v out=%s stderr=%s", p4Code, err, p4Out, p4Err)
	}
	ghMu.Lock()
	defer ghMu.Unlock()
	if len(prBearerTokens) != 6 || prBearerTokens[4] != "Bearer "+appInstallTok || prBearerTokens[5] != "Bearer "+explicitPAT {
		t.Fatalf("unexpected final delegated/explicit PR tokens: %v", prBearerTokens)
	}

	// Verify oap server --oidc-issuer fails closed unless groups, subjects, or --oidc-allow-any-authenticated is specified.
	if _, _, oidcFailCode, _ := runCLI(ctxPub, bin,
		"server", "--listen", "127.0.0.1:0", "--state-dir", stateDir,
		"--oidc-issuer", idpURL, "--oidc-audience", "oap-cli-test",
	); oidcFailCode == 0 {
		t.Fatal("expected oap server with --oidc-issuer without group/subject/allow-any to fail closed")
	}

	// Loop 4 P2-1 regression: secret in --prompt caught during SaveSnapshot must mark RunStatusBlocked + security.blocked event.
	blkOut, blkErr, blkCode, _ := runCLI(ctxPub, bin,
		"--json", "run",
		"--repo", pubRepo,
		"--runner", "direct",
		"--harness", "exec",
		"--state-dir", pubState,
		"--prompt", "leak "+synthCLIToken(t, "ghp_", 36),
		"--", "true",
	)
	if blkCode == 0 {
		t.Fatalf("expected non-zero exit for secret-bearing --prompt, out=%s err=%s", blkOut, blkErr)
	}
	var blkRun runResultInfo
	if jerr := json.Unmarshal(blkOut, &blkRun); jerr != nil {
		t.Fatalf("decode blocked run JSON: %v\nstdout:\n%s\nstderr:\n%s", jerr, blkOut, blkErr)
	}
	if blkRun.Status != domain.RunStatusBlocked || blkRun.Summary == "" {
		t.Fatalf("expected RunStatusBlocked with diagnostic summary in JSON output, got %+v", blkRun)
	}
	stBlk, err := store.OpenSQLite(pubState, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stBlk.Close() }()
	evs, err := stBlk.ListEvents(ctxPub, blkRun.RunID, 0)
	if err != nil {
		t.Fatal(err)
	}
	hasSecBlocked := false
	for _, ev := range evs {
		if ev.Type == "security.blocked" {
			hasSecBlocked = true
			break
		}
	}
	if !hasSecBlocked {
		t.Fatalf("expected security.blocked event persisted for %s, got %+v", blkRun.RunID, evs)
	}
}

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/scm"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func signM12Webhook(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

type syncedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func (b *syncedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestM12ServerDeclarativeWebhookConfigAndCLIEndToEnd(t *testing.T) {
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "webhooks.yaml")
	validYAML := `rules:
  - id: m12-comment
    event: issue_comment
    actions: [created]
    repos: [mattpjohnston/open-agent-platform]
    allowed_senders: [mattpjohnston]
    allowed_author_associations: [OWNER, MEMBER]
    command_prefix: /oap
    allowed_commands: [fix]
    mode: chore
    profile: pr-steward
    harness: exec
    prompt_template: "Fix #{{number}} in {{repo}}: {{command_args}}"
    command: ["/bin/sh", "-c", "echo ok"]
`
	if err := os.WriteFile(cfgPath, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Server startup fails closed when --github-webhook-config is set without --github-webhook-secret-env.
	var out, errOut bytes.Buffer
	if code := run([]string{
		"server", "--listen", "127.0.0.1:0", "--state-dir", t.TempDir(),
		"--github-webhook-config", cfgPath,
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected server to fail closed without --github-webhook-secret-env, stdout=%s", out.String())
	}

	// 2. Server startup fails closed on invalid YAML (unknown field).
	badCfgPath := filepath.Join(cfgDir, "bad-webhooks.yaml")
	if err := os.WriteFile(badCfgPath, []byte(validYAML+"\nunknown_root: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctrlTok := synthCLIToken(t, "oapctrl_", 24)
	ghSec := synthCLIToken(t, "oapghsec_", 24)
	t.Setenv("OAP_M12_CTRL_TOK", ctrlTok)
	t.Setenv("OAP_M12_GH_SEC", ghSec)
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"server", "--listen", "127.0.0.1:0", "--state-dir", t.TempDir(),
		"--auth-token-env", "OAP_M12_CTRL_TOK",
		"--github-webhook-secret-env", "OAP_M12_GH_SEC",
		"--github-webhook-config", badCfgPath,
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected server to reject invalid webhook YAML at startup, stdout=%s", out.String())
	}

	// 2b. Server startup fails closed when --github-webhook-config is explicitly empty or whitespace.
	for _, emptyVal := range []string{"", "   "} {
		out.Reset()
		errOut.Reset()
		if code := run([]string{
			"server", "--listen", "127.0.0.1:0", "--state-dir", t.TempDir(),
			"--auth-token-env", "OAP_M12_CTRL_TOK",
			"--github-webhook-secret-env", "OAP_M12_GH_SEC",
			"--github-webhook-config=" + emptyVal,
		}, &out, &errOut); code == 0 {
			t.Fatalf("expected server to reject explicit empty --github-webhook-config=%q", emptyVal)
		}
	}

	// 3. Start real oap server with valid declarative webhook config and exercise signed deliveries.
	srvCtx, cancelSrv := context.WithCancel(context.Background())
	defer cancelSrv()
	stateDir := t.TempDir()
	var srvOut, srvErr syncedBuffer
	srvCmd := newRootCmd(&srvOut, &srvErr)
	srvCmd.SetArgs([]string{
		"--json", "server",
		"--listen", "127.0.0.1:0",
		"--state-dir", stateDir,
		"--auth-token-env", "OAP_M12_CTRL_TOK",
		"--github-webhook-secret-env", "OAP_M12_GH_SEC",
		"--github-webhook-config", cfgPath,
	})
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srvCmd.ExecuteContext(srvCtx)
	}()

	var listenAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var startInfo struct {
			Listen string `json:"listen"`
		}
		if json.Unmarshal(srvOut.Bytes(), &startInfo) == nil && startInfo.Listen != "" {
			listenAddr = startInfo.Listen
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if listenAddr == "" {
		cancelSrv()
		t.Fatalf("server failed to report listen addr (stderr=%s)", srvErr.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	postWH := func(event, delivery string, body []byte) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+listenAddr+"/api/v1/webhooks/github", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Hub-Signature-256", signM12Webhook(ghSec, body))
		req.Header.Set("X-GitHub-Event", event)
		req.Header.Set("X-GitHub-Delivery", delivery)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	okPayload := []byte(`{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"issue":{"number":81,"title":"M12"},"comment":{"body":"/oap fix verify rules","author_association":"OWNER","user":{"login":"mattpjohnston"}}}`)
	if code, raw := postWH("issue_comment", "e2e-m12-1", okPayload); code != http.StatusAccepted || !strings.Contains(string(raw), `"rule_id":"m12-comment"`) {
		t.Fatalf("expected 202 accepted declarative webhook, got %d (%s)", code, raw)
	}
	if code, _ := postWH("issue_comment", "e2e-m12-1", okPayload); code != http.StatusConflict {
		t.Fatalf("expected 409 duplicate delivery rejection, got %d", code)
	}
	unauthPayload := []byte(`{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"stranger"},"issue":{"number":81,"title":"M12"},"comment":{"body":"/oap fix","author_association":"NONE","user":{"login":"stranger"}}}`)
	if code, _ := postWH("issue_comment", "e2e-m12-2", unauthPayload); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized sender/association, got %d", code)
	}

	cancelSrv()
	if err := <-srvDone; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("oap server exited with error: %v", err)
	}
}

func TestM12PublishCommentCLIEndToEnd(t *testing.T) {
	// Create fake `gh` executable stub recording invocations to logPath.
	stubDir := t.TempDir()
	logPath := filepath.Join(stubDir, "gh-invocations.jsonl")
	ghBin := filepath.Join(stubDir, "gh")
	stubScript := `#!/usr/bin/env python3
import json, os, sys
rec = {"args": sys.argv[1:], "stdin": sys.stdin.read(), "gh_host": os.environ.get("GH_HOST", "")}
with open(` + `"` + logPath + `"` + `, "a", encoding="utf-8") as f:
    f.write(json.dumps(rec) + "\n")
`
	if err := os.WriteFile(ghBin, []byte(stubScript), 0o700); err != nil {
		t.Fatal(err)
	}

	// Seed local SQLite store with a succeeded run and published PR receipt.
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	sha := strings.Repeat("12345678", 5)
	if err := st.CreateRun(context.Background(), domain.Run{
		ID:        "run-m12-pub",
		Mode:      domain.RunModeChore,
		Status:    domain.RunStatusSucceeded,
		Repo:      "mattpjohnston/open-agent-platform",
		Harness:   "exec",
		Summary:   "all checks passed",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPublication(context.Background(), domain.Publication{
		ID:              "pub-m12-1",
		RunID:           "run-m12-pub",
		IntentDigest:    strings.Repeat("a", 64),
		State:           domain.PublicationStatePublished,
		Mode:            domain.RunModeChore,
		PolicyDigest:    strings.Repeat("b", 64),
		CanonicalTarget: "github:mattpjohnston/open-agent-platform",
		Publisher:       "github",
		Repo:            "mattpjohnston/open-agent-platform",
		HeadBranch:      "oap/run-m12-pub",
		BaseBranch:      "main",
		BaseCommit:      strings.Repeat("c", 40),
		PatchSHA256:     strings.Repeat("d", 64),
		CommitSHA:       sha,
		PRID:            "81",
		PRNumber:        81,
		PRURL:           "https://github.com/mattpjohnston/open-agent-platform/pull/81",
		Title:           "M12 webhook routing",
		Draft:           true,
		Verified:        true,
		CreatedAt:       now,
		UpdatedAt:       now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	leaked := synthCLIToken(t, "ghp_", 28)

	// 1. --dry-run with secret redacts by default and NEVER invokes fake gh.
	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--repo", "mattpjohnston/open-agent-platform",
		"--pr", "81",
		"--body", "Check output leaked=" + leaked + " end.",
		"--dry-run",
	}, &out, &errOut); code != 0 {
		t.Fatalf("dry-run publish comment failed (%d): %s", code, errOut.String())
	}
	var dryRes scm.FeedbackResult
	if err := json.Unmarshal(out.Bytes(), &dryRes); err != nil {
		t.Fatalf("decode dry-run JSON failed: %v\n%s", err, out.String())
	}
	if !dryRes.DryRun || !dryRes.Redacted || dryRes.CommentPosted || strings.Contains(dryRes.Body, leaked) || !strings.Contains(dryRes.Body, "[REDACTED]") {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatal("expected dry-run not to invoke gh stub")
	}

	// 2. --redact-secrets=false rejects secret fail-closed without invoking fake gh.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--repo", "mattpjohnston/open-agent-platform",
		"--pr", "81",
		"--body", "secret=" + leaked,
		"--redact-secrets=false",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected --redact-secrets=false to fail closed on secret")
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatal("expected rejected secret not to invoke gh stub")
	}

	// 3. Live `oap publish comment --run run-m12-pub` auto-resolves repo/PR/SHA and posts summary + commit status via fake gh!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--state-dir", stateDir,
		"--run", "run-m12-pub",
		"--body", "Run verified; scrubbed " + leaked,
		"--status-state", "success",
		"--status-description", "verified cleanly",
	}, &out, &errOut); code != 0 {
		t.Fatalf("live publish comment failed (%d): %s", code, errOut.String())
	}
	var liveRes scm.FeedbackResult
	if err := json.Unmarshal(out.Bytes(), &liveRes); err != nil || !liveRes.CommentPosted || !liveRes.StatusPosted || !liveRes.Redacted {
		t.Fatalf("unexpected live publish comment result: %+v (err=%v)", liveRes, err)
	}
	rawCalls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCalls), leaked) {
		t.Fatal("raw secret leaked to gh stub!")
	}
	if !strings.Contains(string(rawCalls), "pr") || !strings.Contains(string(rawCalls), "statuses/"+sha) {
		t.Fatalf("expected fake gh stub to receive both PR comment and commit status, got:\n%s", string(rawCalls))
	}

	// 4. --run with NO --body auto-generates formatted run summary via --publisher=github loopback mock.
	var sawComment bool
	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/repos/mattpjohnston/open-agent-platform/issues/81/comments" {
			sawComment = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":999}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer ghMock.Close()

	ghMockStateDir := t.TempDir()
	ghMockStore, err := store.OpenSQLite(ghMockStateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	if err := ghMockStore.CreateRun(context.Background(), domain.Run{
		ID: "run-m12-ghmock", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "mattpjohnston/open-agent-platform", Harness: "exec", Summary: "all checks passed",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ghMockStore.UpsertPublication(context.Background(), domain.Publication{
		ID: "pub-m12-ghmock", RunID: "run-m12-ghmock", IntentDigest: strings.Repeat("e", 64),
		State: domain.PublicationStatePublished, Mode: domain.RunModeChore,
		PolicyDigest: strings.Repeat("b", 64), CanonicalTarget: "github:mattpjohnston/open-agent-platform",
		Publisher: "github", APIBaseURL: ghMock.URL, Repo: "mattpjohnston/open-agent-platform",
		HeadBranch: "oap/run-m12-ghmock", BaseBranch: "main", BaseCommit: strings.Repeat("c", 40),
		PatchSHA256: strings.Repeat("d", 64), CommitSHA: sha, PRID: "81", PRNumber: 81,
		PRURL: ghMock.URL + "/mattpjohnston/open-agent-platform/pull/81", Title: "M12 webhook routing",
		Draft: true, Verified: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = ghMockStore.Close()

	t.Setenv("OAP_M12_GH_API_TOK", synthCLIToken(t, "ghs_", 24))
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "github",
		"--github-api", ghMock.URL,
		"--github-token-env", "OAP_M12_GH_API_TOK",
		"--state-dir", ghMockStateDir,
		"--run", "run-m12-ghmock",
	}, &out, &errOut); code != 0 {
		t.Fatalf("github publish comment --run failed (%d): %s", code, errOut.String())
	}
	if !sawComment {
		t.Fatal("expected loopback GitHub API to receive auto-formatted run comment")
	}

	// 5. --publisher=git-local writes local comment and status JSON records.
	recDir := filepath.Join(t.TempDir(), "records")
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "git-local",
		"--records-dir", recDir,
		"--repo", "local/repo",
		"--pr", "5",
		"--body", "local feedback",
		"--status-state", "success",
		"--commit-sha", sha,
	}, &out, &errOut); code != 0 {
		t.Fatalf("git-local publish comment failed (%d): %s", code, errOut.String())
	}
	recEntries, err := os.ReadDir(recDir)
	if err != nil {
		t.Fatal(err)
	}
	foundCommentRec := false
	foundStatusRec := false
	for _, e := range recEntries {
		if strings.HasPrefix(e.Name(), "comment-") && strings.HasSuffix(e.Name(), "-5.json") {
			foundCommentRec = true
		}
		if strings.HasPrefix(e.Name(), "status-") && strings.Contains(e.Name(), sha) && strings.HasSuffix(e.Name(), ".json") {
			foundStatusRec = true
		}
	}
	if !foundCommentRec {
		t.Fatalf("expected repo-scoped comment-*-5.json record in %s", recDir)
	}
	if !foundStatusRec {
		t.Fatalf("expected repo+context-scoped status-*%s-*.json record in %s", sha, recDir)
	}

	// 5b. --publisher=git-local without --records-dir OR without any target (--pr/--issue/--pr-id) fails closed.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--publisher", "git-local",
		"--repo", "local/repo",
		"--pr", "5",
		"--body", "must fail without records-dir",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected git-local publish comment without --records-dir to fail closed")
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--publisher", "git-local",
		"--records-dir", recDir,
		"--repo", "local/repo",
		"--body", "must fail without target",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected untargeted git-local publish comment to fail closed instead of writing comment-0.json")
	}
	if _, err := os.Stat(filepath.Join(recDir, "comment-0.json")); !os.IsNotExist(err) {
		t.Fatal("untargeted git-local publish comment wrote comment-0.json")
	}

	// 6. Partial failure: PR comment succeeds while commit status returns 500 -> nonzero exit AND JSON preserves comment_posted=true!
	var partialCommentHits, partialStatusHits int
	partialSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/mattpjohnston/open-agent-platform/issues/81/comments":
			partialCommentHits++
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":1001}`))
		case "/repos/mattpjohnston/open-agent-platform/statuses/" + sha:
			partialStatusHits++
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer partialSrv.Close()

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "github",
		"--github-api", partialSrv.URL,
		"--github-token-env", "OAP_M12_GH_API_TOK",
		"--repo", "mattpjohnston/open-agent-platform",
		"--pr", "81",
		"--commit-sha", sha,
		"--body", "partial test comment",
		"--status-state", "success",
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected nonzero exit when commit status fails after comment succeeds, stdout=%s", out.String())
	}
	var partialRes scm.FeedbackResult
	if err := json.Unmarshal(out.Bytes(), &partialRes); err != nil {
		t.Fatalf("expected structured JSON on partial failure, got err=%v stdout=%s", err, out.String())
	}
	if !partialRes.CommentPosted || partialRes.StatusPosted || partialRes.Error == "" || partialCommentHits != 1 || partialStatusHits != 1 {
		t.Fatalf("expected partial failure result with comment_posted=true status_posted=false, got %+v (hits=%d/%d)", partialRes, partialCommentHits, partialStatusHits)
	}

	// 7. GHES APIBaseURL inheritance for trusted local receipts vs explicit requirement for imported receipts.
	var ghesAHits, ghesBHits int
	ghesA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghesAHits++
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":2001}`))
	}))
	defer ghesA.Close()
	ghesB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghesBHits++
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":2002}`))
	}))
	defer ghesB.Close()

	ghesStateDir := t.TempDir()
	ghesStore, err := store.OpenSQLite(ghesStateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		runID    string
		pubID    string
		originID string
		apiURL   string
		intent   string
	}{
		{"run-ghes-local", "pub-ghes-local", "", ghesA.URL, strings.Repeat("1", 64)},
		{"run-ghes-imported", "pub-ghes-imported", "orig-pub-1", ghesA.URL, strings.Repeat("2", 64)},
		{"run-ghes-imported-noapi", "pub-ghes-imported-noapi", "orig-pub-2", "", strings.Repeat("3", 64)},
	} {
		if err := ghesStore.CreateRun(context.Background(), domain.Run{
			ID: tc.runID, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
			Repo: "mattpjohnston/open-agent-platform", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := ghesStore.UpsertPublication(context.Background(), domain.Publication{
			ID: tc.pubID, OriginPublicationID: tc.originID, RunID: tc.runID,
			IntentDigest: tc.intent, State: domain.PublicationStatePublished, Mode: domain.RunModeChore,
			PolicyDigest: strings.Repeat("b", 64), CanonicalTarget: "github:mattpjohnston/open-agent-platform",
			Publisher: "github", APIBaseURL: tc.apiURL, Repo: "mattpjohnston/open-agent-platform",
			HeadBranch: "oap/" + tc.runID, BaseBranch: "main", BaseCommit: strings.Repeat("c", 40),
			PatchSHA256: strings.Repeat("d", 64), CommitSHA: sha, PRID: "81", PRNumber: 81,
			PRURL: ghesA.URL + "/mattpjohnston/open-agent-platform/pull/81", Title: "GHES", Draft: true, Verified: true,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = ghesStore.Close()

	// Trusted local receipt inherits ghesA.URL even when GITHUB_API_URL points elsewhere (ghesB).
	t.Setenv("GITHUB_API_URL", ghesB.URL)
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "github",
		"--github-token-env", "OAP_M12_GH_API_TOK",
		"--state-dir", ghesStateDir,
		"--run", "run-ghes-local",
		"--body", "ghes local receipt",
	}, &out, &errOut); code != 0 {
		t.Fatalf("trusted local GHES receipt comment failed (%d): %s", code, errOut.String())
	}
	if ghesAHits != 1 || ghesBHits != 0 {
		t.Fatalf("expected comment to hit recorded GHES host A (1) and not B (0), got A=%d B=%d", ghesAHits, ghesBHits)
	}

	// Imported receipts (both with and without APIBaseURL) must fail closed unless explicit forge host/API is provided.
	for _, impRun := range []string{"run-ghes-imported", "run-ghes-imported-noapi"} {
		out.Reset()
		errOut.Reset()
		if code := run([]string{
			"publish", "comment",
			"--publisher", "github",
			"--github-token-env", "OAP_M12_GH_API_TOK",
			"--state-dir", ghesStateDir,
			"--run", impRun,
			"--body", "should require explicit api",
		}, &out, &errOut); code == 0 {
			t.Fatalf("expected imported receipt %s without explicit --github-api to fail closed", impRun)
		}
		out.Reset()
		errOut.Reset()
		if code := run([]string{
			"publish", "comment",
			"--publisher", "gh",
			"--gh-bin", ghBin,
			"--state-dir", ghesStateDir,
			"--run", impRun,
			"--body", "should require explicit host",
		}, &out, &errOut); code == 0 {
			t.Fatalf("expected imported receipt %s on default gh backend without explicit --github-host/--github-api to fail closed", impRun)
		}
	}
	// Imported GHES receipt WITHOUT APIBaseURL still checks PRURL host against explicit --github-host,
	// preventing GHES PR 81 / commit SHA from being inherited onto github.com!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--state-dir", ghesStateDir,
		"--publication", "pub-ghes-imported-noapi",
		"--github-host", "github.com",
		"--body", "wrong forge host must fail",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected imported GHES receipt with PRURL on ghesA to reject --github-host github.com")
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--state-dir", ghesStateDir,
		"--run", "run-ghes-imported-noapi",
		"--github-host", "github.com",
		"--body", "wrong forge host must not inherit PR 81",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected --run run-ghes-imported-noapi with --github-host github.com to refuse inheriting GHES PR 81")
	}

	// Default gh backend rejects unsupported explicit --github-app-* / --github-oauth-* flags fail-closed.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--repo", "mattpjohnston/open-agent-platform",
		"--pr", "81",
		"--github-app-id", "12345",
		"--body", "should reject app flag on gh backend",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected --publisher=gh with --github-app-id to fail closed instead of silently using ambient gh auth")
	}

	// Explicitly empty feedback flags (--status-state="", --body="", empty --body-file) fail closed instead of auto-posting run summary.
	emptyBodyFile := filepath.Join(t.TempDir(), "empty.md")
	if err := os.WriteFile(emptyBodyFile, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, emptyFeedbackArgs := range [][]string{
		{"--status-state="},
		{"--body="},
		{"--body-file", emptyBodyFile},
	} {
		out.Reset()
		errOut.Reset()
		args := append([]string{
			"publish", "comment",
			"--publisher", "gh",
			"--gh-bin", ghBin,
			"--state-dir", stateDir,
			"--run", "run-m12-pub",
		}, emptyFeedbackArgs...)
		if code := run(args, &out, &errOut); code == 0 {
			t.Fatalf("expected explicit empty feedback %v to fail closed instead of generating run summary", emptyFeedbackArgs)
		}
	}

	// Default gh backend inherits GHES host from trusted local receipt and overrides ambient GH_HOST.
	t.Setenv("GH_HOST", "ambient.wrong.example")
	ghesLogBefore, _ := os.ReadFile(logPath)
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--state-dir", ghesStateDir,
		"--run", "run-ghes-local",
		"--body", "ghes via default gh backend",
		"--status-state", "success",
	}, &out, &errOut); code != 0 {
		t.Fatalf("default gh backend on trusted local GHES receipt failed (%d): %s", code, errOut.String())
	}
	ghesLogAfter, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	newGHESLines := string(ghesLogAfter[len(ghesLogBefore):])
	wantHost := strings.TrimPrefix(ghesA.URL, "http://")
	if !strings.Contains(newGHESLines, wantHost+"/mattpjohnston/open-agent-platform") ||
		!strings.Contains(newGHESLines, `"--hostname", "`+wantHost+`"`) ||
		!strings.Contains(newGHESLines, `"gh_host": "`+wantHost+`"`) {
		t.Fatalf("expected default gh backend to bind both comment and status to recorded GHES host %q, got:\n%s", wantHost, newGHESLines)
	}

	// 8b. Repository override (--repo org/other) MUST NOT inherit PR 81 or commit SHA from org/a's receipt!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--state-dir", stateDir,
		"--run", "run-m12-pub",
		"--repo", "otherorg/otherrepo",
		"--body", "must not inherit PR 81",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected --repo override to fail closed instead of inheriting original repo's PR 81")
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--state-dir", stateDir,
		"--run", "run-m12-pub",
		"--repo", "otherorg/otherrepo",
		"--status-state", "success",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected --repo override with --status-state to fail closed instead of inheriting original repo's commit SHA")
	}

	// 8c. Explicit zero/empty targets (--issue 0, --pr 0, --pr-id "") MUST fail closed instead of inheriting receipt PR 81!
	for _, badArgs := range [][]string{
		{"--issue", "0"},
		{"--pr", "0"},
		{"--pr-id", ""},
	} {
		out.Reset()
		errOut.Reset()
		args := append([]string{
			"publish", "comment",
			"--publisher", "gh",
			"--gh-bin", ghBin,
			"--state-dir", stateDir,
			"--run", "run-m12-pub",
			"--body", "must fail closed",
		}, badArgs...)
		if code := run(args, &out, &errOut); code == 0 {
			t.Fatalf("expected explicit %v to fail closed instead of falling back to receipt PR", badArgs)
		}
	}

	// 8. Coherent target override: --run <id> --issue 42 does NOT inherit PRID="81" from PR publication!
	issueRecDir := filepath.Join(t.TempDir(), "issue-records")
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "git-local",
		"--records-dir", issueRecDir,
		"--state-dir", stateDir,
		"--run", "run-m12-pub",
		"--issue", "42",
		"--body", "related issue note",
	}, &out, &errOut); code != 0 {
		t.Fatalf("--run with explicit --issue failed (%d): %s", code, errOut.String())
	}
	issueRecEntries, err := os.ReadDir(issueRecDir)
	if err != nil {
		t.Fatal(err)
	}
	sawIssue42 := false
	for _, e := range issueRecEntries {
		if strings.HasPrefix(e.Name(), "comment-") && strings.HasSuffix(e.Name(), "-issue-42.json") {
			sawIssue42 = true
		}
		if strings.Contains(e.Name(), "-81.json") {
			t.Fatalf("explicit --issue 42 unexpectedly inherited publication PRID=81 and wrote %s", e.Name())
		}
	}
	if !sawIssue42 {
		t.Fatalf("expected repo-scoped comment-*-issue-42.json in %s", issueRecDir)
	}

	// 9. Zero-write --dry-run: nonexistent --state-dir and --audit-log leave ZERO files/dirs on disk!
	nonexistentState := filepath.Join(t.TempDir(), "missing-state-dir")
	dryAuditPath := filepath.Join(t.TempDir(), "dry-audit.jsonl")
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--dry-run",
		"--state-dir", nonexistentState,
		"--audit-log", dryAuditPath,
		"--run", "run-m12-pub",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected dry-run against nonexistent state-dir to fail cleanly")
	}
	if _, err := os.Stat(nonexistentState); !os.IsNotExist(err) {
		t.Fatal("dry-run unexpectedly created nonexistent --state-dir")
	}
	if _, err := os.Stat(dryAuditPath); !os.IsNotExist(err) {
		t.Fatal("dry-run unexpectedly created --audit-log")
	}
	// Valid --dry-run with existing state-dir and --audit-log still creates ZERO audit log file.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--dry-run",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--state-dir", stateDir,
		"--audit-log", dryAuditPath,
		"--run", "run-m12-pub",
	}, &out, &errOut); code != 0 {
		t.Fatalf("valid dry-run with existing read-only state-dir failed (%d): %s", code, errOut.String())
	}
	if _, err := os.Stat(dryAuditPath); !os.IsNotExist(err) {
		t.Fatal("valid dry-run unexpectedly wrote --audit-log file")
	}

	// 10. Publisher provenance & state guards:
	//   a) git-local receipt (PRNumber=1, PRID="local-pr-1") must NEVER be inherited by default --publisher gh.
	//   b) Unreconciled (reconciliation_required) GitHub receipt must NEVER be auto-inherited for comments/status.
	provStateDir := t.TempDir()
	provStore, err := store.OpenSQLite(provStateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		runID     string
		pubID     string
		publisher string
		state     domain.PublicationState
		prNum     int
		prID      string
		intent    string
	}{
		{"run-local-only", "pub-local-only", "git-local", domain.PublicationStatePublished, 1, "local-pr-1", strings.Repeat("5", 64)},
		{"run-unreconciled", "pub-unreconciled", "github", domain.PublicationStateReconciliationRequired, 81, "81", strings.Repeat("6", 64)},
	} {
		if err := provStore.CreateRun(context.Background(), domain.Run{
			ID: tc.runID, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
			Repo: "mattpjohnston/open-agent-platform", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := provStore.UpsertPublication(context.Background(), domain.Publication{
			ID: tc.pubID, RunID: tc.runID, IntentDigest: tc.intent, State: tc.state, Mode: domain.RunModeChore,
			PolicyDigest: strings.Repeat("b", 64), CanonicalTarget: tc.publisher + ":mattpjohnston/open-agent-platform",
			Publisher: tc.publisher, Repo: "mattpjohnston/open-agent-platform",
			HeadBranch: "oap/" + tc.runID, BaseBranch: "main", BaseCommit: strings.Repeat("c", 40),
			PatchSHA256: strings.Repeat("d", 64), CommitSHA: sha, PRID: tc.prID, PRNumber: tc.prNum,
			PRURL: "https://github.com/mattpjohnston/open-agent-platform/pull/81", Title: "Guard", Draft: true, Verified: true,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = provStore.Close()

	guardLogBefore, _ := os.ReadFile(logPath)
	for _, guardArgs := range [][]string{
		{"publish", "comment", "--publisher", "gh", "--gh-bin", ghBin, "--state-dir", provStateDir, "--run", "run-local-only"},
		{"publish", "comment", "--publisher", "gh", "--gh-bin", ghBin, "--state-dir", provStateDir, "--run", "run-unreconciled"},
		{"publish", "comment", "--publisher", "gh", "--gh-bin", ghBin, "--state-dir", provStateDir, "--publication", "pub-unreconciled", "--body", "hi"},
		{"publish", "comment", "--publisher", "gh", "--gh-bin", ghBin, "--state-dir", provStateDir, "--run", "run-unreconciled", "--status-state", "success"},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(guardArgs, &out, &errOut); code == 0 {
			t.Fatalf("expected provenance/state guard to fail closed for %v, stdout=%s", guardArgs, out.String())
		}
	}
	guardLogAfter, _ := os.ReadFile(logPath)
	if len(guardLogAfter) != len(guardLogBefore) {
		t.Fatal("expected zero gh invocations when provenance/state guards fail closed")
	}

	// 11. Explicitly empty or unset --github-token-env must fail closed instead of falling back to ambient auth.
	for _, tokArgs := range [][]string{
		{"--publisher", "gh", "--gh-bin", ghBin, "--github-token-env="},
		{"--publisher", "gh", "--gh-bin", ghBin, "--github-token-env", "OAP_M12_DEFINITELY_UNSET_TOK"},
		{"--publisher", "github", "--github-api", ghMock.URL, "--github-token-env="},
		{"--publisher", "github", "--github-api", ghMock.URL, "--github-token-env", "OAP_M12_DEFINITELY_UNSET_TOK"},
	} {
		out.Reset()
		errOut.Reset()
		args := append([]string{"publish", "comment", "--repo", "mattpjohnston/open-agent-platform", "--pr", "81", "--body", "hi"}, tokArgs...)
		if code := run(args, &out, &errOut); code == 0 {
			t.Fatalf("expected explicit empty/unset token env %v to fail closed", tokArgs)
		}
	}

	// 12. Cross-host isolation, explicit PR override commit-SHA isolation, empty --publication="", and remote early-stop pagination.
	//   a) GHES local receipt + explicit --github-host github.com must NOT inherit PR 81 or commit SHA onto github.com!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--state-dir", ghesStateDir,
		"--run", "run-ghes-local",
		"--github-host", "github.com",
		"--body", "must not cross hosts",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected GHES receipt with --github-host github.com to refuse inheriting PR 81 across forge hosts")
	}
	//   b) Overriding --pr 82 on a receipt for PR 81 must NOT inherit PR 81's commit SHA for --status-state!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--state-dir", stateDir,
		"--run", "run-m12-pub",
		"--pr", "82",
		"--body", "verified",
		"--status-state", "success",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected --pr 82 override without explicit --commit-sha to fail closed instead of marking PR 81's commit")
	}
	//   c) Explicitly empty --publication="" or --run="" must fail closed instead of selecting another receipt.
	for _, emptySel := range [][]string{
		{"--run", "run-m12-pub", "--publication="},
		{"--run=", "--publication", "pub-m12-1"},
	} {
		out.Reset()
		errOut.Reset()
		args := append([]string{"publish", "comment", "--publisher", "gh", "--gh-bin", ghBin, "--state-dir", stateDir, "--body", "hi"}, emptySel...)
		if code := run(args, &out, &errOut); code == 0 {
			t.Fatalf("expected explicit empty selector %v to fail closed", emptySel)
		}
	}
	//   d) Remote lookup by --publication stops on page 1 once the requested ID is found (never scans subsequent pages).
	var remotePageCalls int
	remotePubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/publications":
			remotePageCalls++
			if remotePageCalls > 1 {
				t.Errorf("expected early-stop remote publication lookup on page 1, got page %d", remotePageCalls)
			}
			// Return a full page of 8 items with our target on page 1 so naive listAllPublicationsPaged would request page 2!
			page := make([]domain.Publication, 8)
			for i := range page {
				id := "pub-other-" + string(rune('a'+i))
				if i == 0 {
					id = "pub-target-p1"
				}
				page[i] = domain.Publication{
					ID: id, RunID: "run-m12-pub", State: domain.PublicationStatePublished,
					Publisher: "github", Repo: "mattpjohnston/open-agent-platform",
					CommitSHA: sha, PRNumber: 81, PRID: "81", CreatedAt: now, UpdatedAt: now,
				}
			}
			_ = json.NewEncoder(w).Encode(page)
		case "/api/v1/runs/run-m12-pub":
			_ = json.NewEncoder(w).Encode(domain.Run{
				ID: "run-m12-pub", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
				Repo: "mattpjohnston/open-agent-platform", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer remotePubSrv.Close()

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--dry-run",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--server", remotePubSrv.URL,
		"--github-host", "github.com",
		"--publication", "pub-target-p1",
		"--body", "early-stop remote lookup",
	}, &out, &errOut); code != 0 {
		t.Fatalf("remote --publication lookup failed (%d): %s", code, errOut.String())
	}
	if remotePageCalls != 1 {
		t.Fatalf("expected strictly 1 remote publications page request, got %d", remotePageCalls)
	}

	// 13. Ambient GH_HOST/GITHUB_API_URL cannot redirect trusted local github.com receipts without APIBaseURL,
	// and non-GitHub --records-dir overrides cannot inherit PR coordinates from another records dir!
	t.Setenv("GH_HOST", "ambient.ghes.invalid")
	t.Setenv("GITHUB_API_URL", ghesB.URL)
	pinLogBefore, _ := os.ReadFile(logPath)
	pubAuditPath := filepath.Join(t.TempDir(), "pub-only-audit.jsonl")
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "gh",
		"--gh-bin", ghBin,
		"--state-dir", stateDir,
		"--publication", "pub-m12-1",
		"--audit-log", pubAuditPath,
		"--body", "pinned github.com default",
	}, &out, &errOut); code != 0 {
		t.Fatalf("pinned local github.com receipt failed (%d): %s", code, errOut.String())
	}
	pinLogAfter, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	pinLines := string(pinLogAfter[len(pinLogBefore):])
	if !strings.Contains(pinLines, "github.com/mattpjohnston/open-agent-platform") || !strings.Contains(pinLines, `"gh_host": "github.com"`) {
		t.Fatalf("expected local receipt without APIBaseURL to pin github.com against ambient GH_HOST, got:\n%s", pinLines)
	}
	// Publication-only invocation (no --run flag) must still record resolved run_id in audit log!
	pubAuditRaw, err := os.ReadFile(pubAuditPath)
	if err != nil || !strings.Contains(string(pubAuditRaw), `"run_id":"run-m12-pub"`) {
		t.Fatalf("expected publication-only audit entry to record resolved run_id, err=%v raw=%s", err, string(pubAuditRaw))
	}

	// git-local --records-dir override differing from recorded receipt records_dir must NOT inherit PR coordinates!
	localDirA := filepath.Join(t.TempDir(), "rec-a")
	localDirB := filepath.Join(t.TempDir(), "rec-b")
	localStateDir := t.TempDir()
	localSt, err := store.OpenSQLite(localStateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	if err := localSt.CreateRun(context.Background(), domain.Run{
		ID: "run-loc-dest", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "local/repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := localSt.UpsertPublication(context.Background(), domain.Publication{
		ID: "pub-loc-dest", RunID: "run-loc-dest", IntentDigest: strings.Repeat("7", 64),
		State: domain.PublicationStatePublished, Mode: domain.RunModeChore,
		PolicyDigest: strings.Repeat("b", 64), CanonicalTarget: "git-local:local/repo",
		Publisher: "git-local", RecordsDir: localDirA, Repo: "local/repo",
		HeadBranch: "oap/run-loc-dest", BaseBranch: "main", BaseCommit: strings.Repeat("c", 40),
		PatchSHA256: strings.Repeat("d", 64), CommitSHA: sha, PRID: "local-pr-1", PRNumber: 1,
		PRURL: "local://pr/1", Title: "Local", Draft: true, Verified: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	// Also test in-memory git-local receipt (empty RecordsDir) + explicit --records-dir refuses inheriting synthetic local-pr-1!
	if err := localSt.CreateRun(context.Background(), domain.Run{
		ID: "run-loc-mem", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "local/repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := localSt.UpsertPublication(context.Background(), domain.Publication{
		ID: "pub-loc-mem", RunID: "run-loc-mem", IntentDigest: strings.Repeat("8", 64),
		State: domain.PublicationStatePublished, Mode: domain.RunModeChore,
		PolicyDigest: strings.Repeat("b", 64), CanonicalTarget: "git-local:local/repo",
		Publisher: "git-local", RecordsDir: "", Repo: "local/repo",
		HeadBranch: "oap/run-loc-mem", BaseBranch: "main", BaseCommit: strings.Repeat("c", 40),
		PatchSHA256: strings.Repeat("d", 64), CommitSHA: sha, PRID: "local-pr-1", PRNumber: 1,
		PRURL: "local://pr/1", Title: "In-Memory Local", Draft: true, Verified: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = localSt.Close()

	for _, locRun := range []string{"run-loc-dest", "run-loc-mem"} {
		out.Reset()
		errOut.Reset()
		if code := run([]string{
			"publish", "comment",
			"--publisher", "git-local",
			"--state-dir", localStateDir,
			"--run", locRun,
			"--records-dir", localDirB,
			"--body", "must not inherit PR 1 into dir B",
		}, &out, &errOut); code == 0 {
			t.Fatalf("expected %s with differing/missing records_dir to refuse inheriting PR coordinates into localDirB", locRun)
		}
	}

	// 15. Backend-specific flags and empty --publisher fail closed BEFORE invoking gh (even via PATH)!
	zeroGHDir := t.TempDir()
	zeroGHLog := filepath.Join(zeroGHDir, "zero-gh-calls.log")
	zeroGHBin := filepath.Join(zeroGHDir, "gh")
	if err := os.WriteFile(zeroGHBin, []byte("#!/bin/sh\necho invoked >> '"+zeroGHLog+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", zeroGHDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	badFlagCases := [][]string{
		{"publish", "comment", "--records-dir", localDirA, "--repo", "mattpjohnston/open-agent-platform", "--pr", "42", "--body", "must not hit gh"},
		{"publish", "comment", "--publisher=", "--repo", "mattpjohnston/open-agent-platform", "--pr", "42", "--body", "empty publisher"},
		{"publish", "comment", "--publisher-cmd", "/bin/true", "--repo", "mattpjohnston/open-agent-platform", "--pr", "42", "--body", "wrong backend"},
		{"publish", "comment", "--remote", "/tmp/bare.git", "--repo", "mattpjohnston/open-agent-platform", "--pr", "42", "--body", "remote on gh"},
		{"publish", "comment", "--pr-id", "local-pr-1", "--repo", "mattpjohnston/open-agent-platform", "--pr", "42", "--body", "pr-id on gh"},
		{"publish", "comment", "--publisher", "git-local", "--records-dir", localDirA, "--github-repo", "org/repo", "--pr", "1", "--body", "gh-repo on git-local"},
		// Incomplete status flags without --status-state MUST NOT silently post a run summary!
		{"publish", "comment", "--state-dir", stateDir, "--run", "run-m12-pub", "--commit-sha", sha, "--status-description", "verified"},
		{"publish", "comment", "--state-dir", stateDir, "--run", "run-m12-pub", "--status-context", "ci/check"},
		{"publish", "comment", "--state-dir", stateDir, "--run", "run-m12-pub", "--status-target-url", "https://example.com/run"},
		// GitHub REST dry-run rejects bare hostname (matching live execution).
		{"publish", "comment", "--publisher", "github", "--github-api", "ghes.example.com", "--repo", "mattpjohnston/open-agent-platform", "--pr", "42", "--body", "bare host rest", "--dry-run"},
	}
	for _, args := range badFlagCases {
		out.Reset()
		errOut.Reset()
		if code := run(args, &out, &errOut); code == 0 {
			t.Fatalf("expected %v to fail closed, stdout=%s", args, out.String())
		}
	}
	if _, statErr := os.Stat(zeroGHLog); !os.IsNotExist(statErr) {
		raw, _ := os.ReadFile(zeroGHLog)
		t.Fatalf("expected zero gh invocations across rejected flag combinations, got: %s", string(raw))
	}
	// Bare --github-host remains supported on --publisher=gh during dry-run.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "gh",
		"--gh-bin", zeroGHBin,
		"--github-host", "ghes.example.com",
		"--repo", "mattpjohnston/open-agent-platform",
		"--pr", "42",
		"--body", "bare host gh dry-run",
		"--dry-run",
	}, &out, &errOut); code != 0 {
		t.Fatalf("expected --publisher gh --github-host ghes.example.com --dry-run to succeed (%d): %s", code, errOut.String())
	}

	// 16. Malformed GITHUB_API_URL="/" must NOT silently fall back to https://api.github.com (dry-run or live)!
	t.Setenv("GITHUB_API_URL", "/")
	for _, dryFlag := range [][]string{{"--dry-run"}, nil} {
		out.Reset()
		errOut.Reset()
		args := append([]string{
			"publish", "comment",
			"--publisher", "github",
			"--repo", "mattpjohnston/open-agent-platform",
			"--pr", "42",
			"--body", "slash api url must fail",
		}, dryFlag...)
		if code := run(args, &out, &errOut); code == 0 {
			t.Fatalf("expected GITHUB_API_URL='/' with args %v to fail closed, stdout=%s", args, out.String())
		}
	}
	t.Setenv("GITHUB_API_URL", "")

	// 17. Auto-generated summary comment uses resolved forge slug and NEVER leaks host Run.Repo filesystem path!
	hostPathStateDir := t.TempDir()
	hpSt, err := store.OpenSQLite(hostPathStateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	if err := hpSt.CreateRun(context.Background(), domain.Run{
		ID: "run-host-path", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "/home/privateuser/secret-client-repo", Harness: "exec", Summary: "tests passed",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := hpSt.UpsertPublication(context.Background(), domain.Publication{
		ID: "pub-host-path", RunID: "run-host-path", IntentDigest: strings.Repeat("5", 64),
		State: domain.PublicationStatePublished, Mode: domain.RunModeChore,
		PolicyDigest: strings.Repeat("b", 64), CanonicalTarget: "github:mattpjohnston/open-agent-platform",
		Publisher: "github", APIBaseURL: "https://api.github.com", Repo: "mattpjohnston/open-agent-platform",
		HeadBranch: "oap/run-host-path", BaseBranch: "main", BaseCommit: strings.Repeat("c", 40),
		PatchSHA256: strings.Repeat("d", 64), CommitSHA: sha, PRID: "91", PRNumber: 91,
		PRURL: "https://github.com/mattpjohnston/open-agent-platform/pull/91", Title: "Clean", Draft: true, Verified: true,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = hpSt.Close()

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "gh",
		"--gh-bin", zeroGHBin,
		"--state-dir", hostPathStateDir,
		"--run", "run-host-path",
		"--dry-run",
	}, &out, &errOut); code != 0 {
		t.Fatalf("auto-summary dry-run failed (%d): %s", code, errOut.String())
	}
	var hostPathDry scm.FeedbackResult
	if err := json.Unmarshal(out.Bytes(), &hostPathDry); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hostPathDry.Body, "mattpjohnston/open-agent-platform") || strings.Contains(hostPathDry.Body, "privateuser") || strings.Contains(hostPathDry.Body, "secret-client-repo") {
		t.Fatalf("auto-summary leaked host path or missed forge slug:\n%s", hostPathDry.Body)
	}

	// 18. Persisted relative git-local receipt resolves canonical target consistently across working directories!
	relRepoA := t.TempDir()
	relRepoB := t.TempDir()
	relBare := filepath.Join(t.TempDir(), "bare.git")
	relRecDir := filepath.Join(t.TempDir(), "rel-recs")
	relStateDir := t.TempDir()
	relSt, err := store.OpenSQLite(relStateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	if err := relSt.CreateRun(context.Background(), domain.Run{
		ID: "run-rel-canon", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: relRepoA, Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := relSt.UpsertPublication(context.Background(), domain.Publication{
		ID: "pub-rel-canon", RunID: "run-rel-canon", IntentDigest: strings.Repeat("6", 64),
		State: domain.PublicationStatePublished, Mode: domain.RunModeChore,
		PolicyDigest: strings.Repeat("b", 64), CanonicalTarget: "remote=" + relBare + "|repo=" + relRepoA,
		Publisher: "git-local", RecordsDir: relRecDir, Repo: ".", Remote: relBare,
		HeadBranch: "oap/run-rel-canon", BaseBranch: "main", BaseCommit: strings.Repeat("c", 40),
		PatchSHA256: strings.Repeat("d", 64), CommitSHA: sha, PRID: "local-pr-7", PRNumber: 7,
		PRURL: "local://pr/7", Title: "Rel", Draft: true, Verified: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := relSt.CreateRun(context.Background(), domain.Run{
		ID: "run-rel-ambig", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: ".", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := relSt.UpsertPublication(context.Background(), domain.Publication{
		ID: "pub-rel-ambig", RunID: "run-rel-ambig", IntentDigest: strings.Repeat("4", 64),
		State: domain.PublicationStatePublished, Mode: domain.RunModeChore,
		PolicyDigest: strings.Repeat("b", 64), CanonicalTarget: "git-local:.",
		Publisher: "git-local", RecordsDir: relRecDir, Repo: ".", Remote: relBare,
		HeadBranch: "oap/run-rel-ambig", BaseBranch: "main", BaseCommit: strings.Repeat("c", 40),
		PatchSHA256: strings.Repeat("d", 64), CommitSHA: sha, PRID: "local-pr-8", PRNumber: 8,
		PRURL: "local://pr/8", Title: "Ambig", Draft: true, Verified: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := relSt.CreateRun(context.Background(), domain.Run{
		ID: "run-rel-bare", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "checkout", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := relSt.UpsertPublication(context.Background(), domain.Publication{
		ID: "pub-rel-bare", RunID: "run-rel-bare", IntentDigest: strings.Repeat("3", 64),
		State: domain.PublicationStatePublished, Mode: domain.RunModeChore,
		PolicyDigest: strings.Repeat("b", 64), CanonicalTarget: "remote=" + relBare + "|repo=checkout",
		Publisher: "git-local", RecordsDir: relRecDir, Repo: "checkout", Remote: relBare,
		HeadBranch: "oap/run-rel-bare", BaseBranch: "main", BaseCommit: strings.Repeat("c", 40),
		PatchSHA256: strings.Repeat("d", 64), CommitSHA: sha, PRID: "local-pr-9", PRNumber: 9,
		PRURL: "local://pr/9", Title: "BareRel", Draft: true, Verified: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := relSt.CreateRun(context.Background(), domain.Run{
		ID: "run-rel-at", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "checkout@2", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := relSt.UpsertPublication(context.Background(), domain.Publication{
		ID: "pub-rel-at", RunID: "run-rel-at", IntentDigest: strings.Repeat("2", 64),
		State: domain.PublicationStatePublished, Mode: domain.RunModeChore,
		PolicyDigest: strings.Repeat("b", 64), CanonicalTarget: "remote=" + relBare + "|repo=checkout@2",
		Publisher: "git-local", RecordsDir: relRecDir, Repo: "checkout@2", Remote: relBare,
		HeadBranch: "oap/run-rel-at", BaseBranch: "main", BaseCommit: strings.Repeat("c", 40),
		PatchSHA256: strings.Repeat("d", 64), CommitSHA: sha, PRID: "local-pr-10", PRNumber: 10,
		PRURL: "local://pr/10", Title: "AtRel", Draft: true, Verified: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := relSt.CreateRun(context.Background(), domain.Run{
		ID: "run-scp-remote", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: relRepoA, Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := relSt.UpsertPublication(context.Background(), domain.Publication{
		ID: "pub-scp-remote", RunID: "run-scp-remote", IntentDigest: strings.Repeat("1", 64),
		State: domain.PublicationStatePublished, Mode: domain.RunModeChore,
		PolicyDigest: strings.Repeat("b", 64), CanonicalTarget: "remote=forge:acme/service.git|repo=" + relRepoA,
		Publisher: "git-local", RecordsDir: relRecDir, Repo: relRepoA, Remote: "forge:acme/service.git",
		HeadBranch: "oap/run-scp-remote", BaseBranch: "main", BaseCommit: strings.Repeat("c", 40),
		PatchSHA256: strings.Repeat("d", 64), CommitSHA: sha, PRID: "local-pr-11", PRNumber: 11,
		PRURL: "local://pr/11", Title: "SCPRemote", Draft: true, Verified: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = relSt.Close()

	// Running from repoA and repoB without --repo resolves canonical relRepoA -> single stable feedback file!
	t.Chdir(relRepoA)
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment", "--publisher", "git-local", "--state-dir", relStateDir, "--run", "run-rel-canon", "--body", "from repoA",
	}, &out, &errOut); code != 0 {
		t.Fatalf("rel receipt comment from repoA failed (%d): %s", code, errOut.String())
	}
	t.Chdir(relRepoB)
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment", "--publisher", "git-local", "--state-dir", relStateDir, "--run", "run-rel-canon", "--body", "from repoB",
	}, &out, &errOut); code != 0 {
		t.Fatalf("rel receipt comment from repoB failed (%d): %s", code, errOut.String())
	}
	relEntries, err := os.ReadDir(relRecDir)
	if err != nil {
		t.Fatal(err)
	}
	relComments := 0
	for _, e := range relEntries {
		if strings.HasPrefix(e.Name(), "comment-") && strings.HasSuffix(e.Name(), ".json") {
			relComments++
		}
	}
	if relComments != 1 {
		t.Fatalf("expected cross-directory feedback for same canonical receipt to target 1 stable file, got %d", relComments)
	}
	// From repoB with explicit --repo . must NOT inherit repoA's PR 7!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment", "--publisher", "git-local", "--state-dir", relStateDir, "--run", "run-rel-canon", "--records-dir", relRecDir, "--repo", ".", "--body", "wrong checkout",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected --repo . from repoB NOT to inherit repoA's receipt PR coordinates")
	}
	// Ambiguous relative receipts (dot, bare relative, OR relative path containing '@' like checkout@2) fail closed!
	for _, ambigPubID := range []string{"pub-rel-ambig", "pub-rel-bare", "pub-rel-at"} {
		out.Reset()
		errOut.Reset()
		if code := run([]string{
			"publish", "comment", "--publisher", "git-local", "--state-dir", relStateDir, "--publication", ambigPubID, "--body", "ambiguous",
		}, &out, &errOut); code == 0 {
			t.Fatalf("expected ambiguous relative receipt %s without canonical absolute repo to fail closed", ambigPubID)
		}
	}
	// Bare relative and '@' relative receipts also cannot be auto-inherited via --run!
	for _, ambigRunID := range []string{"run-rel-bare", "run-rel-at"} {
		out.Reset()
		errOut.Reset()
		if code := run([]string{
			"publish", "comment", "--publisher", "git-local", "--state-dir", relStateDir, "--run", ambigRunID, "--records-dir", relRecDir, "--body", "must not inherit relative receipt",
		}, &out, &errOut); code == 0 {
			t.Fatalf("expected --run %s for relative git-local receipt to refuse inheriting PR coordinates", ambigRunID)
		}
	}

	// Valid username-less SCP remote ("forge:acme/service.git") is NOT treated as an ambiguous relative path!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment", "--publisher", "git-local", "--state-dir", relStateDir, "--publication", "pub-scp-remote", "--body", "scp remote ok", "--dry-run",
	}, &out, &errOut); code != 0 {
		t.Fatalf("expected username-less SCP remote receipt to succeed (%d): %s", code, errOut.String())
	}

	// 19. Explicit --pr 82 override on PR 81 receipt excludes PR 81's branch/commit/PR URL/verified state from auto-summary!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "gh",
		"--gh-bin", zeroGHBin,
		"--state-dir", stateDir,
		"--run", "run-m12-pub",
		"--pr", "82",
		"--dry-run",
	}, &out, &errOut); code != 0 {
		t.Fatalf("--run with explicit --pr 82 dry-run failed (%d): %s", code, errOut.String())
	}
	var prOverrideDry scm.FeedbackResult
	if err := json.Unmarshal(out.Bytes(), &prOverrideDry); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(prOverrideDry.Body, "run-m12-pub") {
		t.Fatalf("expected run summary to include run id, got:\n%s", prOverrideDry.Body)
	}
	for _, leakedPubField := range []string{"pull/81", "oap/run-m12-pub", sha, "**Verified**"} {
		if strings.Contains(prOverrideDry.Body, leakedPubField) {
			t.Fatalf("expected --pr 82 override summary NOT to publish PR 81 evidence %q:\n%s", leakedPubField, prOverrideDry.Body)
		}
	}

	// 20. Conflicting explicit --pr and --pr-id on git-local fail closed!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--publisher", "git-local",
		"--records-dir", relRecDir,
		"--repo", relRepoA,
		"--pr", "81",
		"--pr-id", "local-pr-82",
		"--body", "conflicting selectors",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected simultaneous explicit --pr and --pr-id to fail closed")
	}

	// 21. Webhook run with repo_template checkout differing from webhook_repo MUST require explicit --repo/--github-repo!
	whMismatchState := t.TempDir()
	whSt, err := store.OpenSQLite(whMismatchState, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	if err := whSt.CreateRun(context.Background(), domain.Run{
		ID:        "run-wh-mirror",
		Mode:      domain.RunModeChore,
		Status:    domain.RunStatusSucceeded,
		Repo:      "mirrors/service",
		Harness:   "exec",
		Labels:    map[string]string{"webhook_repo": "acme/service"},
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = whSt.Close()
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "comment",
		"--publisher", "gh",
		"--gh-bin", zeroGHBin,
		"--state-dir", whMismatchState,
		"--run", "run-wh-mirror",
		"--issue", "42",
		"--body", "must not post to mirrors/service",
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected webhook run with Repo=mirrors/service != webhook_repo=acme/service to fail closed without explicit --repo, stdout=%s", out.String())
	}
	// Passing explicit --repo acme/service succeeds on dry-run!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "comment",
		"--publisher", "gh",
		"--gh-bin", zeroGHBin,
		"--state-dir", whMismatchState,
		"--run", "run-wh-mirror",
		"--repo", "acme/service",
		"--issue", "42",
		"--body", "explicit target repo ok",
		"--dry-run",
	}, &out, &errOut); code != 0 {
		t.Fatalf("expected explicit --repo acme/service to succeed (%d): %s", code, errOut.String())
	}
}

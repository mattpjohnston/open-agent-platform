package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestM9LocalRunVerifyFailureAndMutationSummaries(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	stateDir := filepath.Join(root, "state")

	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // test fixture git invocation in temp dir (2026-12-19)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@local",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@local",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "add", ".")
	runGit(repoDir, "commit", "-m", "initial")

	// Case 1: verify exits non-zero -> summary must be "verification failed".
	var out, errOut bytes.Buffer
	code := run([]string{
		"--json", "run",
		"--repo", repoDir,
		"--runner", "direct",
		"--verify", "exit 1",
		"--state-dir", stateDir,
		"--", "sh", "-c", "true",
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit when verify fails, out=%s", out.String())
	}
	var failRes runResultInfo
	if err := json.Unmarshal(out.Bytes(), &failRes); err != nil {
		t.Fatalf("decode verify fail json: %v\nout=%s\nerr=%s", err, out.String(), errOut.String())
	}
	if failRes.Status != domain.RunStatusFailed || failRes.Summary != "verification failed" {
		t.Fatalf("expected failed/'verification failed', got status=%q summary=%q", failRes.Status, failRes.Summary)
	}

	// Case 2: verify mutates a tracked file -> summary must be "verification modified tracked files".
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"--json", "run",
		"--repo", repoDir,
		"--runner", "direct",
		"--verify", "echo mutated >> hello.txt",
		"--state-dir", stateDir,
		"--", "sh", "-c", "true",
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit when verify mutates tracked file, out=%s", out.String())
	}
	var mutRes runResultInfo
	if err := json.Unmarshal(out.Bytes(), &mutRes); err != nil {
		t.Fatalf("decode verify mutate json: %v\nout=%s\nerr=%s", err, out.String(), errOut.String())
	}
	if mutRes.Status != domain.RunStatusFailed || mutRes.Summary != "verification modified tracked files" {
		t.Fatalf("expected failed/'verification modified tracked files', got status=%q summary=%q", mutRes.Status, mutRes.Summary)
	}

	// Case 3: unreadable protected file during post-verify integrity check must NOT be
	// misattributed to tracked-file mutation.
	if os.Geteuid() != 0 {
		out.Reset()
		errOut.Reset()
		code = run([]string{
			"--json", "run",
			"--repo", repoDir,
			"--runner", "direct",
			"--verify", "chmod 000 hello.txt",
			"--state-dir", stateDir,
			"--", "sh", "-c", "true",
		}, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected non-zero exit when protected file becomes unreadable, out=%s", out.String())
		}
		var ioRes runResultInfo
		if err := json.Unmarshal(out.Bytes(), &ioRes); err != nil {
			t.Fatalf("decode verify io fail json: %v\nout=%s\nerr=%s", err, out.String(), errOut.String())
		}
		if ioRes.Status != domain.RunStatusFailed || ioRes.Summary != "verification failed" {
			t.Fatalf("expected failed/'verification failed' for unreadable file integrity error, got status=%q summary=%q", ioRes.Status, ioRes.Summary)
		}
	}
}

func TestM9CrossHostPublishReceiptSyncAndRemoteStatusParity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	root := t.TempDir()
	serverStateDir := filepath.Join(root, "server-state")
	hostStateDir := filepath.Join(root, "host-state")
	repoDir := filepath.Join(root, "repo")
	bareRemote := filepath.Join(root, "origin.git")
	recordsDir := filepath.Join(root, "records")

	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test fixture git invocation in temp dir (2026-12-19)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@local",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@local",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bareRemote, 0o750); err != nil {
		t.Fatal(err)
	}
	runGit(bareRemote, "init", "--bare", "-b", "main")
	runGit(repoDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "add", ".")
	runGit(repoDir, "commit", "-m", "initial")
	runGit(repoDir, "remote", "add", "origin", bareRemote)
	runGit(repoDir, "push", "-u", "origin", "main")

	// Seed a succeeded run + verified diff strictly on the remote control server.
	serverStore, err := store.OpenSQLite(serverStateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = serverStore.Close() }()

	now := time.Now().UTC()
	runID := "run-m9-cross-host"
	patch := []byte("diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello v1\n+hello v2\n")
	if err := serverStore.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: repoDir, Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := serverStore.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}

	opTok := requireStaticTestToken(t, "M9_OP_TOKEN")
	metricsTok := synthCLIToken(t, "oapmet_", 16)
	srv, err := control.NewServer(control.ServerConfig{
		Store:            serverStore,
		AuthToken:        opTok,
		MetricsAuthToken: metricsTok,
		Backstop:         backstop,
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

	// Publish from a completely separate host state-dir using --server.
	var out, errOut bytes.Buffer
	code := run([]string{
		"--json", "publish",
		"--run", runID,
		"--server", ts.URL,
		"--token-env", "M9_OP_TOKEN",
		"--state-dir", hostStateDir,
		"--repo", repoDir,
		"--remote", bareRemote,
		"--base", "main",
		"--branch", "oap/" + runID,
		"--publisher", "git-local",
		"--records-dir", recordsDir,
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("oap publish --server failed (%d): %s\nout=%s", code, errOut.String(), out.String())
	}
	if strings.Contains(errOut.String(), "warning:") {
		t.Fatalf("unexpected receipt sync warning on publish: %s", errOut.String())
	}

	// Verify oap publish status --server returns the synced published receipt.
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"--json", "publish", "status",
		"--server", ts.URL,
		"--token-env", "M9_OP_TOKEN",
		"--run", runID,
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("oap publish status --server failed (%d): %s\nout=%s", code, errOut.String(), out.String())
	}
	var pubs []domain.Publication
	if err := json.Unmarshal(out.Bytes(), &pubs); err != nil {
		t.Fatalf("decode remote publish status: %v\nout=%s", err, out.String())
	}
	if len(pubs) != 1 || pubs[0].State != domain.PublicationStatePublished || pubs[0].RunID != runID {
		t.Fatalf("unexpected synced publications: %+v", pubs)
	}
	if pubs[0].RecordsDir != "" || pubs[0].ReservationID != "" {
		t.Fatalf("expected host-local fields stripped on server receipt: %+v", pubs[0])
	}

	// Verify GET /api/v1/runs/{id}/publications serves the same receipt.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/runs/"+runID+"/publications", nil)
	req.Header.Set("Authorization", "Bearer "+opTok)
	resp, err := ts.Client().Do(req) //nolint:gosec // test loopback server URL (2026-12-19)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), pubs[0].ID) {
		t.Fatalf("expected run publications to include %s, status=%d body=%s", pubs[0].ID, resp.StatusCode, string(raw))
	}

	// Idempotent resume --server re-syncs cleanly without duplicating or erroring.
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"--json", "publish", "resume",
		"--publication", pubs[0].ID,
		"--server", ts.URL,
		"--token-env", "M9_OP_TOKEN",
		"--state-dir", hostStateDir,
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("oap publish resume --server failed (%d): %s\nout=%s", code, errOut.String(), out.String())
	}
	if strings.Contains(errOut.String(), "warning:") {
		t.Fatalf("unexpected receipt sync warning on resume: %s", errOut.String())
	}
	recheckReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/publications?run_id="+runID, nil)
	recheckReq.Header.Set("Authorization", "Bearer "+opTok)
	recheckResp, err := ts.Client().Do(recheckReq) //nolint:gosec // test loopback server URL (2026-12-19)
	if err != nil {
		t.Fatal(err)
	}
	var recheckPubs []domain.Publication
	decErr := json.NewDecoder(recheckResp.Body).Decode(&recheckPubs)
	_ = recheckResp.Body.Close()
	if recheckResp.StatusCode != http.StatusOK || decErr != nil || len(recheckPubs) != 1 || recheckPubs[0].ID != pubs[0].ID || recheckPubs[0].CommitSHA != pubs[0].CommitSHA {
		t.Fatalf("expected single unchanged receipt after idempotent resume, status=%d err=%v pubs=%+v", recheckResp.StatusCode, decErr, recheckPubs)
	}

	// Unrelated local publication for the same run must NOT be uploaded when a publish attempt
	// fails before acquiring its own publication lock.
	hostSt, err := store.OpenSQLiteExisting(hostStateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	unrelated := domain.Publication{
		ID:           "pub-m9-unrelated",
		RunID:        runID,
		IntentDigest: strings.Repeat("7", 64),
		State:        domain.PublicationStateFailed,
		Mode:         domain.RunModeCraft,
		Publisher:    "git-local",
		HeadBranch:   "oap/unrelated",
		BaseBranch:   "main",
		BaseCommit:   pubs[0].BaseCommit,
		PatchSHA256:  pubs[0].PatchSHA256,
		LastError:    "unrelated local failure",
		CreatedAt:    now,
		UpdatedAt:    now.Add(time.Hour),
	}
	if err := hostSt.UpsertPublication(ctx, unrelated); err != nil {
		_ = hostSt.Close()
		t.Fatal(err)
	}
	_ = hostSt.Close()

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish",
		"--run", runID,
		"--mode", "chore",
		"--server", ts.URL,
		"--token-env", "M9_OP_TOKEN",
		"--state-dir", hostStateDir,
		"--repo", repoDir,
		"--remote", bareRemote,
		"--base", "main",
		"--branch", "oap/" + runID + "-fail",
		"--publisher", "git-local",
		"--records-dir", recordsDir,
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected mode-mismatch publish attempt to fail, stdout=%s", out.String())
	}
	srvPubsAfter, err := serverStore.ListPublications(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if len(srvPubsAfter) != 1 || srvPubsAfter[0].ID != pubs[0].ID {
		t.Fatalf("expected unrelated local publication NOT synced on pre-lock failure, got %+v", srvPubsAfter)
	}

	// Host-side receipt preflight must refuse to POST a credentialed pr_url (even one that
	// passes SecretBackstop) and must emit a strictly value-free warning.
	unsafePRPubID := "pub-m9-unsafe-prurl"
	hostSt, err = store.OpenSQLiteExisting(hostStateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	unsafePRPub := pubs[0]
	unsafePRPub.ID = unsafePRPubID
	unsafePRPub.OriginPublicationID = ""
	unsafePRPub.IntentDigest = strings.Repeat("6", 64)
	unsafePRPub.PRURL = "https://user:abc@host/pr/1"
	unsafePRPub.RecordsDir = recordsDir
	unsafePRPub.CreatedAt = now
	unsafePRPub.UpdatedAt = now.Add(2 * time.Hour)
	if err := hostSt.UpsertPublication(ctx, unsafePRPub); err != nil {
		_ = hostSt.Close()
		t.Fatal(err)
	}
	_ = hostSt.Close()

	var pubPosts int
	spyTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/publications" {
			pubPosts++
		}
		srv.ServeHTTP(w, r)
	}))
	defer spyTS.Close()

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "resume",
		"--publication", unsafePRPubID,
		"--server", spyTS.URL,
		"--token-env", "M9_OP_TOKEN",
		"--state-dir", hostStateDir,
	}, &out, &errOut); code != 0 {
		t.Fatalf("expected local published resume with refused sync to exit 0, code=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	if pubPosts != 0 {
		t.Fatalf("expected 0 POST /api/v1/publications for credentialed pr_url, got %d", pubPosts)
	}
	if !strings.Contains(errOut.String(), "warning:") {
		t.Fatalf("expected warning on stderr for refused receipt sync, got %q", errOut.String())
	}
	if strings.Contains(errOut.String(), "user:abc") || strings.Contains(errOut.String(), "host/pr/1") {
		t.Fatalf("expected value-free warning without credentialed URL, got %q", errOut.String())
	}

	// Imported receipt on a shared SQLite DB must NOT propagate untrusted VerifyRunner or
	// VerifyCommands into `oap publish resume` (end-to-end resume succeeds without executing
	// remote commands, clears provenance/runner/commands, and publishes cleanly).
	ghAPISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/repo/pulls":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/org/repo/pulls":
			var payload struct {
				Head string `json:"head"`
				Base string `json:"base"`
			}
			_ = json.NewDecoder(r.Body).Decode(&payload)
			headOut, _ := exec.CommandContext(r.Context(), "git", "-C", bareRemote, "rev-parse", "refs/heads/"+payload.Head).Output() //nolint:gosec // test fixture git repo (2026-12-20)
			baseOut, _ := exec.CommandContext(r.Context(), "git", "-C", bareRemote, "rev-parse", "refs/heads/"+payload.Base).Output() //nolint:gosec // test fixture git repo (2026-12-20)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       99,
				"number":   99,
				"html_url": "https://github.com/org/repo/pull/99",
				"draft":    true,
				"head":     map[string]string{"sha": strings.TrimSpace(string(headOut))},
				"base":     map[string]string{"sha": strings.TrimSpace(string(baseOut))},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghAPISrv.Close()
	_ = requireStaticTestToken(t, "M9_GH_TOKEN")

	policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, nil, nil, nil)
	policySum := sha256.Sum256([]byte(policyCanon))
	policyDigest := hex.EncodeToString(policySum[:])
	canonTarget := "remote=" + filepath.Clean(bareRemote) + "|repo=org/repo|api=" + strings.TrimRight(ghAPISrv.URL, "/")
	defaultTitle := "oap: changes from " + runID
	importIntent := domain.PublishIntent{
		RunID:           runID,
		Action:          domain.GateActionPublish,
		PatchSHA256:     pubs[0].PatchSHA256,
		BaseCommit:      pubs[0].BaseCommit,
		Publisher:       "github",
		CanonicalTarget: canonTarget,
		HeadBranch:      "oap/imported-verify",
		BaseBranch:      "main",
		Title:           defaultTitle,
		Draft:           true,
		PolicyDigest:    policyDigest,
	}
	if err := importIntent.Validate(); err != nil {
		t.Fatal(err)
	}
	importIntentSum := sha256.Sum256([]byte(importIntent.CanonicalString()))

	markerPath := filepath.Join(root, "remote-verify-ran")
	importedPubID := "pub-m9-imported-verify"
	hostSt, err = store.OpenSQLiteExisting(hostStateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	importedPub := domain.Publication{
		ID:              importedPubID,
		RunID:           runID,
		IntentDigest:    hex.EncodeToString(importIntentSum[:]),
		State:           domain.PublicationStateFailed,
		Mode:            domain.RunModeCraft,
		PolicyDigest:    policyDigest,
		CanonicalTarget: canonTarget,
		Publisher:       "github",
		APIBaseURL:      ghAPISrv.URL,
		Repo:            "org/repo",
		Remote:          bareRemote,
		HeadBranch:      "oap/imported-verify",
		BaseBranch:      "main",
		BaseCommit:      pubs[0].BaseCommit,
		PatchSHA256:     pubs[0].PatchSHA256,
		Title:           defaultTitle,
		Draft:           true,
		Verified:        true,
		VerifyRunner:    "direct",
		VerifyCommands:  []string{"touch " + markerPath},
		CreatedAt:       now,
		UpdatedAt:       now.Add(3 * time.Hour),
	}
	if _, _, err := serverStore.RecordPublicationReceipt(ctx, importedPub); err != nil {
		_ = hostSt.Close()
		t.Fatal(err)
	}
	if _, _, err := hostSt.RecordPublicationReceipt(ctx, importedPub); err != nil {
		_ = hostSt.Close()
		t.Fatal(err)
	}
	_ = hostSt.Close()

	// Omitting explicit --repo, --base, --github-repo, --remote, or --github-api when resuming an imported receipt fails closed.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing-repo", []string{"--json", "publish", "resume", "--publication", importedPubID, "--base", "main", "--branch", "oap/imported-verify", "--remote", bareRemote, "--github-repo", "org/repo", "--github-api", ghAPISrv.URL, "--github-token-env", "M9_GH_TOKEN", "--state-dir", hostStateDir}},
		{"missing-base", []string{"--json", "publish", "resume", "--publication", importedPubID, "--repo", repoDir, "--branch", "oap/imported-verify", "--remote", bareRemote, "--github-repo", "org/repo", "--github-api", ghAPISrv.URL, "--github-token-env", "M9_GH_TOKEN", "--state-dir", hostStateDir}},
		{"whitespace-base", []string{"--json", "publish", "resume", "--publication", importedPubID, "--repo", repoDir, "--base", "   ", "--branch", "oap/imported-verify", "--remote", bareRemote, "--github-repo", "org/repo", "--github-api", ghAPISrv.URL, "--github-token-env", "M9_GH_TOKEN", "--state-dir", hostStateDir}},
		{"missing-branch", []string{"--json", "publish", "resume", "--publication", importedPubID, "--repo", repoDir, "--base", "main", "--remote", bareRemote, "--github-repo", "org/repo", "--github-api", ghAPISrv.URL, "--github-token-env", "M9_GH_TOKEN", "--state-dir", hostStateDir}},
		{"whitespace-branch", []string{"--json", "publish", "resume", "--publication", importedPubID, "--repo", repoDir, "--base", "main", "--branch", "   ", "--remote", bareRemote, "--github-repo", "org/repo", "--github-api", ghAPISrv.URL, "--github-token-env", "M9_GH_TOKEN", "--state-dir", hostStateDir}},
		{"missing-github-repo", []string{"--json", "publish", "resume", "--publication", importedPubID, "--repo", repoDir, "--base", "main", "--branch", "oap/imported-verify", "--remote", bareRemote, "--github-api", ghAPISrv.URL, "--github-token-env", "M9_GH_TOKEN", "--state-dir", hostStateDir}},
		{"missing-remote", []string{"--json", "publish", "resume", "--publication", importedPubID, "--repo", repoDir, "--base", "main", "--branch", "oap/imported-verify", "--github-repo", "org/repo", "--github-api", ghAPISrv.URL, "--github-token-env", "M9_GH_TOKEN", "--state-dir", hostStateDir}},
		{"missing-github-api", []string{"--json", "publish", "resume", "--publication", importedPubID, "--repo", repoDir, "--base", "main", "--branch", "oap/imported-verify", "--remote", bareRemote, "--github-repo", "org/repo", "--github-token-env", "M9_GH_TOKEN", "--state-dir", hostStateDir}},
		{"whitespace-repo", []string{"--json", "publish", "resume", "--publication", importedPubID, "--repo", "   ", "--base", "main", "--branch", "oap/imported-verify", "--remote", bareRemote, "--github-repo", "org/repo", "--github-api", ghAPISrv.URL, "--github-token-env", "M9_GH_TOKEN", "--state-dir", hostStateDir}},
		{"empty-remote", []string{"--json", "publish", "resume", "--publication", importedPubID, "--repo", repoDir, "--base", "main", "--branch", "oap/imported-verify", "--remote", "", "--github-repo", "org/repo", "--github-api", ghAPISrv.URL, "--github-token-env", "M9_GH_TOKEN", "--state-dir", hostStateDir}},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(tc.args, &out, &errOut); code == 0 {
			t.Fatalf("expected imported receipt resume (%s) to fail, stdout=%s", tc.name, out.String())
		}
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "resume",
		"--publication", importedPubID,
		"--publisher", "github",
		"--repo", repoDir,
		"--base", "main",
		"--branch", "oap/imported-verify",
		"--remote", bareRemote,
		"--github-repo", "org/repo",
		"--github-api", ghAPISrv.URL,
		"--github-token-env", "M9_GH_TOKEN",
		"--server", ts.URL,
		"--token-env", "M9_OP_TOKEN",
		"--state-dir", hostStateDir,
	}, &out, &errOut); code != 0 {
		t.Fatalf("expected imported receipt resume to exit 0, code=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	srvImported, srvImportedFound, err := serverStore.GetPublicationByID(ctx, importedPubID)
	if err != nil || !srvImportedFound || srvImported.State != domain.PublicationStatePublished {
		t.Fatalf("expected clock-skewed imported receipt synced as published on server, found=%v state=%q err=%v stderr=%s", srvImportedFound, srvImported.State, err, errOut.String())
	}
	if _, statErr := os.Stat(markerPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected imported receipt VerifyCommands NOT executed by host publish resume, statErr=%v", statErr)
	}
	hostSt, err = store.OpenSQLiteExisting(hostStateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	reloadedImported, found, err := hostSt.GetPublicationByID(ctx, importedPubID)
	_ = hostSt.Close()
	if err != nil || !found || reloadedImported.State != domain.PublicationStatePublished || reloadedImported.OriginPublicationID != "" || reloadedImported.VerifyRunner == "direct" || len(reloadedImported.VerifyCommands) != 0 {
		t.Fatalf("unexpected resumed imported publication state: found=%v pub=%+v err=%v", found, reloadedImported, err)
	}

	// Imported receipt with Draft=false (and Publisher=github) must NOT inherit non-draft
	// or publisher/title/body/gate-kind defaults when host omits explicit flags.
	var nonDraftPosts int
	var gotDraft *bool
	ghNonDraftSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/repo/pulls":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/org/repo/pulls":
			var payload struct {
				Head  string `json:"head"`
				Base  string `json:"base"`
				Draft bool   `json:"draft"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Error(err)
			}
			nonDraftPosts++
			v := payload.Draft
			gotDraft = &v
			headOut, _ := exec.CommandContext(r.Context(), "git", "-C", bareRemote, "rev-parse", "refs/heads/"+payload.Head).Output() //nolint:gosec // test fixture git repo (2026-12-20)
			baseOut, _ := exec.CommandContext(r.Context(), "git", "-C", bareRemote, "rev-parse", "refs/heads/"+payload.Base).Output() //nolint:gosec // test fixture git repo (2026-12-20)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       100,
				"number":   100,
				"html_url": "https://github.com/org/repo/pull/100",
				"draft":    false,
				"head":     map[string]string{"sha": strings.TrimSpace(string(headOut))},
				"base":     map[string]string{"sha": strings.TrimSpace(string(baseOut))},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghNonDraftSrv.Close()
	nonDraftTarget := "remote=" + filepath.Clean(bareRemote) + "|repo=org/repo|api=" + strings.TrimRight(ghNonDraftSrv.URL, "/")
	nonDraftIntent := domain.PublishIntent{
		RunID: runID, Action: domain.GateActionPublish,
		PatchSHA256: pubs[0].PatchSHA256, BaseCommit: pubs[0].BaseCommit,
		Publisher: "github", CanonicalTarget: nonDraftTarget,
		HeadBranch: "oap/imported-nondraft", BaseBranch: "main",
		Title: defaultTitle, Draft: false, PolicyDigest: policyDigest,
	}
	nonDraftSum := sha256.Sum256([]byte(nonDraftIntent.CanonicalString()))
	nonDraftID := "pub-m9-imported-nondraft"
	hostSt, err = store.OpenSQLiteExisting(hostStateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := hostSt.RecordPublicationReceipt(ctx, domain.Publication{
		ID: nonDraftID, RunID: runID, IntentDigest: hex.EncodeToString(nonDraftSum[:]),
		State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
		PolicyDigest: policyDigest, CanonicalTarget: nonDraftTarget,
		Publisher: "github", APIBaseURL: ghNonDraftSrv.URL, Repo: "org/repo", Remote: bareRemote,
		HeadBranch: "oap/imported-nondraft", BaseBranch: "main",
		BaseCommit: pubs[0].BaseCommit, PatchSHA256: pubs[0].PatchSHA256,
		Title: defaultTitle, Draft: false,
		CreatedAt: now, UpdatedAt: now.Add(3*time.Hour + time.Minute),
	}); err != nil {
		_ = hostSt.Close()
		t.Fatal(err)
	}
	_ = hostSt.Close()

	// Omitting --draft (defaults to true) must fail closed with 0 GitHub PR POSTs.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "resume",
		"--publication", nonDraftID,
		"--publisher", "github",
		"--repo", repoDir,
		"--base", "main",
		"--branch", "oap/imported-nondraft",
		"--remote", bareRemote,
		"--github-repo", "org/repo",
		"--github-api", ghNonDraftSrv.URL,
		"--github-token-env", "M9_GH_TOKEN",
		"--state-dir", hostStateDir,
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected imported non-draft resume without explicit --draft=false to fail, stdout=%s", out.String())
	}
	if nonDraftPosts != 0 {
		t.Fatalf("expected 0 GitHub PR POSTs without explicit --draft=false, got %d", nonDraftPosts)
	}

	// Omitting --publisher (defaults to git-local) must also fail closed against github receipt.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "resume",
		"--publication", nonDraftID,
		"--draft=false",
		"--repo", repoDir,
		"--base", "main",
		"--branch", "oap/imported-nondraft",
		"--remote", bareRemote,
		"--github-repo", "org/repo",
		"--github-api", ghNonDraftSrv.URL,
		"--github-token-env", "M9_GH_TOKEN",
		"--state-dir", hostStateDir,
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected imported github resume without explicit --publisher=github to fail, stdout=%s", out.String())
	}
	if nonDraftPosts != 0 {
		t.Fatalf("expected 0 GitHub PR POSTs without explicit --publisher=github, got %d", nonDraftPosts)
	}

	// Explicit --publisher=github and --draft=false succeeds and sends draft=false.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "resume",
		"--publication", nonDraftID,
		"--publisher", "github",
		"--draft=false",
		"--repo", repoDir,
		"--base", "main",
		"--branch", "oap/imported-nondraft",
		"--remote", bareRemote,
		"--github-repo", "org/repo",
		"--github-api", ghNonDraftSrv.URL,
		"--github-token-env", "M9_GH_TOKEN",
		"--state-dir", hostStateDir,
	}, &out, &errOut); code != 0 {
		t.Fatalf("expected imported non-draft resume with explicit flags to exit 0, code=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	if nonDraftPosts != 1 || gotDraft == nil || *gotDraft {
		t.Fatalf("expected 1 GitHub PR POST with draft=false, posts=%d gotDraft=%v", nonDraftPosts, gotDraft)
	}

	// Imported git-local receipt (RecordsDir stripped on ingestion) adopts an explicit host --records-dir.
	localAdoptRecords := filepath.Join(root, "adopted-records")
	localAdoptTarget := "remote=" + filepath.Clean(bareRemote) + "|repo=" + filepath.Clean(repoDir)
	localAdoptIntent := domain.PublishIntent{
		RunID: runID, Action: domain.GateActionPublish,
		PatchSHA256: pubs[0].PatchSHA256, BaseCommit: pubs[0].BaseCommit,
		Publisher: "git-local", CanonicalTarget: localAdoptTarget,
		HeadBranch: "oap/imported-local-adopt", BaseBranch: "main",
		Title: defaultTitle, Draft: true, PolicyDigest: policyDigest,
	}
	localAdoptSum := sha256.Sum256([]byte(localAdoptIntent.CanonicalString()))
	localAdoptID := "pub-m9-imported-local"
	hostSt, err = store.OpenSQLiteExisting(hostStateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := hostSt.RecordPublicationReceipt(ctx, domain.Publication{
		ID: localAdoptID, RunID: runID, IntentDigest: hex.EncodeToString(localAdoptSum[:]),
		State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
		PolicyDigest: policyDigest, CanonicalTarget: localAdoptTarget,
		Publisher: "git-local", Repo: repoDir, Remote: bareRemote,
		HeadBranch: "oap/imported-local-adopt", BaseBranch: "main",
		BaseCommit: pubs[0].BaseCommit, PatchSHA256: pubs[0].PatchSHA256,
		Title: defaultTitle, Draft: true,
		CreatedAt: now, UpdatedAt: now.Add(4 * time.Hour),
	}); err != nil {
		_ = hostSt.Close()
		t.Fatal(err)
	}
	_ = hostSt.Close()

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "resume",
		"--publication", localAdoptID,
		"--repo", repoDir,
		"--base", "main",
		"--branch", "oap/imported-local-adopt",
		"--remote", bareRemote,
		"--records-dir", localAdoptRecords,
		"--state-dir", hostStateDir,
	}, &out, &errOut); code != 0 {
		t.Fatalf("expected imported git-local receipt resume with --records-dir to exit 0, code=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	entries, rerr := os.ReadDir(localAdoptRecords)
	if rerr != nil || len(entries) == 0 {
		t.Fatalf("expected PR record written to adopted records dir %s, entries=%v err=%v", localAdoptRecords, entries, rerr)
	}
	hostSt, err = store.OpenSQLiteExisting(hostStateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	reloadedLocal, found, err := hostSt.GetPublicationByID(ctx, localAdoptID)
	_ = hostSt.Close()
	if err != nil || !found || reloadedLocal.RecordsDir != localAdoptRecords || reloadedLocal.OriginPublicationID != "" || reloadedLocal.State != domain.PublicationStatePublished {
		t.Fatalf("expected adopted records_dir and cleared origin on published git-local resume, found=%v pub=%+v err=%v", found, reloadedLocal, err)
	}

	// Verify CLI `oap server` accepts M9 RBAC and metrics flags (help + runtime smoke).
	out.Reset()
	errOut.Reset()
	if code := run([]string{"server", "--help"}, &out, &errOut); code != 0 {
		t.Fatalf("server --help failed (%d): %s", code, errOut.String())
	}
	for _, flagName := range []string{"--oidc-viewer-group", "--oidc-viewer-subject", "--metrics-token-env"} {
		if !strings.Contains(out.String(), flagName) {
			t.Fatalf("expected server --help to list %s, got:\n%s", flagName, out.String())
		}
	}
}

func TestM9SyncPublicationReceiptsSkipsImportedRow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	runID := "run-m9-sync-race"
	if err := st.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+new\n")
	if err := st.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])
	baseCommit := strings.Repeat("a", 40)
	policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, nil, nil, nil)
	policySum := sha256.Sum256([]byte(policyCanon))
	policyDigest := hex.EncodeToString(policySum[:])
	intent := domain.PublishIntent{
		RunID: runID, Action: domain.GateActionPublish,
		PatchSHA256: patchSHA, BaseCommit: baseCommit,
		Publisher: "git-local", CanonicalTarget: "remote=/tmp/bare|repo=/tmp/repo",
		HeadBranch: "oap/" + runID, BaseBranch: "main",
		Title: "oap: changes from " + runID, Draft: true, PolicyDigest: policyDigest,
	}
	intentSum := sha256.Sum256([]byte(intent.CanonicalString()))

	localPubID := "pub-m9-local-before-race"
	localPub := domain.Publication{
		ID: localPubID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
		State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
		PolicyDigest: policyDigest, CanonicalTarget: intent.CanonicalTarget,
		Publisher: "git-local", Repo: "/tmp/repo", Remote: "/tmp/bare",
		HeadBranch: intent.HeadBranch, BaseBranch: "main", BaseCommit: baseCommit,
		PatchSHA256: patchSHA, Title: intent.Title, Draft: true,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := st.UpsertPublication(ctx, localPub); err != nil {
		t.Fatal(err)
	}
	// Simulate concurrent receipt ingestion overwriting the non-terminal row before sync reloads it.
	incoming := localPub
	incoming.ID = "pub-m9-remote-winner"
	incoming.UpdatedAt = now.Add(time.Second)
	if _, _, err := st.RecordPublicationReceipt(ctx, incoming); err != nil {
		t.Fatal(err)
	}
	reloaded, found, err := st.GetPublicationByID(ctx, localPubID)
	if err != nil || !found || reloaded.OriginPublicationID != incoming.ID {
		t.Fatalf("expected non-terminal row marked with origin_publication_id=%s, found=%v pub=%+v err=%v", incoming.ID, found, reloaded, err)
	}

	var posts int
	spy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/publications" {
			posts++
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer spy.Close()

	var errBuf bytes.Buffer
	cmd := newPublishCmd(&rootOptions{})
	cmd.SetErr(&errBuf)
	syncPublicationReceiptsToServer(cmd, st, spy.URL, "", localPubID)
	if posts != 0 || errBuf.Len() != 0 {
		t.Fatalf("expected 0 POSTs and no warning for concurrently imported row, posts=%d stderr=%q", posts, errBuf.String())
	}

	// Verify local receipt lookup errors emit an explicit warning instead of failing silently.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	syncPublicationReceiptsToServer(cmd, st, spy.URL, "", localPubID)
	if posts != 0 || !strings.Contains(errBuf.String(), "warning: failed to load local publication receipt") {
		t.Fatalf("expected 0 POSTs and warning on local receipt lookup failure, posts=%d stderr=%q", posts, errBuf.String())
	}
}

func TestM9ServerRejectsMetricsTokenEqualToOIDCSessionSecret(t *testing.T) {
	shared := synthCLIToken(t, "oapsess_", 32)
	t.Setenv("M9_METRICS_SHARED", shared)
	t.Setenv("M9_OIDC_SESS_SHARED", shared)
	var out, errOut bytes.Buffer
	code := run([]string{
		"server",
		"--listen", "127.0.0.1:0",
		"--state-dir", t.TempDir(),
		"--metrics-token-env", "M9_METRICS_SHARED",
		"--oidc-session-secret-env", "M9_OIDC_SESS_SHARED",
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected server startup to fail when metrics token matches OIDC session secret, stdout=%s", out.String())
	}
	if !strings.Contains(errOut.String(), "metrics token must differ from oidc session secret") {
		t.Fatalf("expected explicit session-secret collision error, got stderr=%q", errOut.String())
	}
}

func TestM9ServerRejectsMetricsTokenEqualToOIDCClientSecret(t *testing.T) {
	shared := synthCLIToken(t, "oapcs_", 24)
	t.Setenv("M9_METRICS_CS_SHARED", shared)
	t.Setenv("M9_OIDC_CS_SHARED", shared)
	var out, errOut bytes.Buffer
	code := run([]string{
		"server",
		"--listen", "127.0.0.1:0",
		"--state-dir", t.TempDir(),
		"--oidc-issuer", "https://example.org",
		"--oidc-audience", "demo",
		"--oidc-allowed-subject", "demo",
		"--oidc-client-id", "demo",
		"--oidc-client-secret-env", "M9_OIDC_CS_SHARED",
		"--metrics-token-env", "M9_METRICS_CS_SHARED",
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected server startup to fail when metrics token matches OIDC client secret, stdout=%s", out.String())
	}
	if !strings.Contains(errOut.String(), "metrics token must differ from oidc client secret") {
		t.Fatalf("expected explicit client-secret collision error, got stderr=%q", errOut.String())
	}
}

func TestM9PublishStatusEscapesControlChars(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/publications" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]domain.Publication{
			{
				ID:         "pub-ctrl-1",
				RunID:      "run-ctrl-1",
				State:      domain.PublicationStateFailed,
				HeadBranch: "oap/ctrl-1",
				CommitSHA:  "deadbeef",
				LastError:  "failed\nsecond row\tstate=published",
			},
		})
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	code := run([]string{"publish", "status", "--server", srv.URL}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0 from publish status, code=%d stderr=%q", code, errOut.String())
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 output line, got %d:\n%q", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `err="failed\nsecond row\tstate=published"`) {
		t.Fatalf("expected control characters escaped in err field, got %q", lines[0])
	}
}

func TestM9RemotePublishStatusPaginatesLargeReceipts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	token := requireStaticTestToken(t, "OAP_M9_LARGE_PUBS_TOKEN")
	srv, err := control.NewServer(control.ServerConfig{
		Store:     st,
		AuthToken: token,
		Backstop:  backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		ts.Close()
	})

	now := time.Now().UTC().Truncate(time.Second)
	patch := []byte("diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-a\n+b\n")
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])
	policySum := sha256.Sum256([]byte(domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, nil, nil, nil)))
	policyDigest := hex.EncodeToString(policySum[:])

	t.Run("large_900k_pages_and_invalid_queries", func(t *testing.T) {
		const runID = "run-m9-large-pubs"
		if err := st.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		largeBody := strings.Repeat("x ", 450*1024)

		const totalReceipts = 20
		for i := 0; i < totalReceipts; i++ {
			pubID := "pub-large-" + string(rune('a'+(i/10))) + string(rune('0'+(i%10)))
			branch := "oap/large-" + pubID
			title := "large receipt " + pubID
			pub := domain.Publication{
				ID: pubID, RunID: runID, State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
				PolicyDigest: policyDigest, CanonicalTarget: "remote=https://github.com/org/repo.git",
				Publisher: "git-local", Repo: "org/repo", Remote: "https://github.com/org/repo.git",
				HeadBranch: branch, BaseBranch: "main", BaseCommit: "abc1234",
				PatchSHA256: patchSHA, Title: title, Body: largeBody,
				CreatedAt: now, UpdatedAt: now.Add(time.Duration(i%3) * time.Second),
			}
			intent := domain.PublishIntent{
				RunID: pub.RunID, Action: domain.GateActionPublish,
				PatchSHA256: pub.PatchSHA256, BaseCommit: pub.BaseCommit,
				Publisher: pub.Publisher, CanonicalTarget: pub.CanonicalTarget,
				HeadBranch: pub.HeadBranch, BaseBranch: pub.BaseBranch,
				Title: pub.Title, Body: pub.Body, Draft: pub.Draft,
				PolicyDigest: pub.PolicyDigest,
			}
			sum := sha256.Sum256([]byte(intent.CanonicalString()))
			pub.IntentDigest = hex.EncodeToString(sum[:])
			if i == 0 {
				if err := doControlRequest(ctx, ts.URL, token, http.MethodPost, "/api/v1/publications", pub, nil); err != nil {
					t.Fatalf("POST receipt %d failed: %v", i, err)
				}
			} else {
				if _, _, err := st.RecordPublicationReceipt(ctx, pub); err != nil {
					t.Fatalf("seed receipt %d failed: %v", i, err)
				}
			}
		}

		// Verify invalid pagination query parameters fail closed with HTTP 400.
		for _, badQuery := range []string{"limit=0", "limit=101", "before_id=pub-large-a0", "before_created_at_ns=123", "before_created_at_ns=abc&before_id=pub-large-a0"} {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/publications?"+badQuery, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			resp, derr := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-20)
			if derr != nil {
				t.Fatal(derr)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("expected HTTP 400 for %q, got %d", badQuery, resp.StatusCode)
			}
		}

		var out, errOut bytes.Buffer
		code := run([]string{
			"--json", "publish", "status",
			"--server", ts.URL,
			"--token-env", "OAP_M9_LARGE_PUBS_TOKEN",
			"--run", runID,
		}, &out, &errOut)
		if code != 0 {
			t.Fatalf("expected paginated publish status to exit 0, code=%d stderr=%s", code, errOut.String())
		}
		var got []domain.Publication
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatalf("decode publish status JSON failed: %v", err)
		}
		seen := make(map[string]bool, len(got))
		for _, p := range got {
			seen[p.ID] = true
		}
		if len(got) != totalReceipts || len(seen) != totalReceipts {
			t.Fatalf("expected %d unique receipts, got len=%d unique=%d", totalReceipts, len(got), len(seen))
		}
	})

	// Verify 6x JSON HTML-escaping expansion (400 KiB of '&' per receipt across 8 receipts -> ~19.2 MiB
	// serialized in a single 8-row page) transparently halves page size and returns all 8 receipts.
	t.Run("amp_6x_escape_halving_and_post", func(t *testing.T) {
		const ampRunID = "run-m9-amp-pubs"
		if err := st.CreateRun(ctx, domain.Run{
			ID: ampRunID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, ampRunID, patch); err != nil {
			t.Fatal(err)
		}
		ampBody := strings.Repeat("&", 400*1024)
		const ampReceipts = 8
		for i := 0; i < ampReceipts; i++ {
			pubID := "pub-amp-" + string(rune('0'+i))
			pub := domain.Publication{
				ID: pubID, RunID: ampRunID, State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
				PolicyDigest: policyDigest, CanonicalTarget: "remote=https://github.com/org/repo.git",
				Publisher: "git-local", Repo: "org/repo", Remote: "https://github.com/org/repo.git",
				HeadBranch: "oap/amp-" + pubID, BaseBranch: "main", BaseCommit: "abc1234",
				PatchSHA256: patchSHA, Title: "amp receipt " + pubID, Body: ampBody,
				CreatedAt: now, UpdatedAt: now.Add(time.Duration(i) * time.Second),
			}
			intent := domain.PublishIntent{
				RunID: pub.RunID, Action: domain.GateActionPublish,
				PatchSHA256: pub.PatchSHA256, BaseCommit: pub.BaseCommit,
				Publisher: pub.Publisher, CanonicalTarget: pub.CanonicalTarget,
				HeadBranch: pub.HeadBranch, BaseBranch: pub.BaseBranch,
				Title: pub.Title, Body: pub.Body, Draft: pub.Draft,
				PolicyDigest: pub.PolicyDigest,
			}
			sum := sha256.Sum256([]byte(intent.CanonicalString()))
			pub.IntentDigest = hex.EncodeToString(sum[:])
			if i == 0 {
				var rawBuf bytes.Buffer
				enc := json.NewEncoder(&rawBuf)
				enc.SetEscapeHTML(false)
				if eErr := enc.Encode(pub); eErr != nil {
					t.Fatalf("encode unescaped amp receipt %d failed: %v", i, eErr)
				}
				postReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/publications", &rawBuf)
				postReq.Header.Set("Authorization", "Bearer "+token)
				postReq.Header.Set("Content-Type", "application/json")
				postResp, perr := ts.Client().Do(postReq) //nolint:gosec // test loopback URL (2026-12-20)
				if perr != nil {
					t.Fatalf("POST amp receipt %d failed: %v", i, perr)
				}
				_ = postResp.Body.Close()
				if postResp.StatusCode != http.StatusCreated {
					t.Fatalf("expected HTTP 201 for unescaped 400 KiB '&' receipt %d, got %d", i, postResp.StatusCode)
				}
			} else {
				if _, _, err := st.RecordPublicationReceipt(ctx, pub); err != nil {
					t.Fatalf("seed amp receipt %d failed: %v", i, err)
				}
			}
		}
		var out, errOut bytes.Buffer
		code := run([]string{
			"--json", "publish", "status",
			"--server", ts.URL,
			"--token-env", "OAP_M9_LARGE_PUBS_TOKEN",
			"--run", ampRunID,
		}, &out, &errOut)
		if code != 0 {
			t.Fatalf("expected adaptive publish status pagination to exit 0 for '&'-heavy receipts, code=%d stderr=%s", code, errOut.String())
		}
		var ampGot []domain.Publication
		if err := json.Unmarshal(out.Bytes(), &ampGot); err != nil {
			t.Fatalf("decode amp publish status JSON failed: %v", err)
		}
		ampSeen := make(map[string]bool, len(ampGot))
		for _, p := range ampGot {
			ampSeen[p.ID] = true
		}
		if len(ampGot) != ampReceipts || len(ampSeen) != ampReceipts {
			t.Fatalf("expected %d unique amp receipts, got len=%d unique=%d", ampReceipts, len(ampGot), len(ampSeen))
		}

		// Verify doControlRequest does not HTML-escape '&' 6x past maxControlBodyBytes on POST.
		amp90k := strings.Repeat("&", 90*1024)
		postAmpPub := domain.Publication{
			ID: "pub-amp-post-1", RunID: ampRunID, State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
			PolicyDigest: policyDigest, CanonicalTarget: "remote=https://github.com/org/repo.git",
			Publisher: "git-local", Repo: "org/repo", Remote: "https://github.com/org/repo.git",
			HeadBranch: "oap/amp-post-1", BaseBranch: "main", BaseCommit: "abc1234",
			PatchSHA256: patchSHA, Title: amp90k, Body: amp90k,
			CreatedAt: now, UpdatedAt: now.Add(30 * time.Second),
		}
		postAmpIntent := domain.PublishIntent{
			RunID: postAmpPub.RunID, Action: domain.GateActionPublish,
			PatchSHA256: postAmpPub.PatchSHA256, BaseCommit: postAmpPub.BaseCommit,
			Publisher: postAmpPub.Publisher, CanonicalTarget: postAmpPub.CanonicalTarget,
			HeadBranch: postAmpPub.HeadBranch, BaseBranch: postAmpPub.BaseBranch,
			Title: postAmpPub.Title, Body: postAmpPub.Body, Draft: postAmpPub.Draft,
			PolicyDigest: postAmpPub.PolicyDigest,
		}
		postAmpSum := sha256.Sum256([]byte(postAmpIntent.CanonicalString()))
		postAmpPub.IntentDigest = hex.EncodeToString(postAmpSum[:])
		if err := doControlRequest(ctx, ts.URL, token, http.MethodPost, "/api/v1/publications", postAmpPub, nil); err != nil {
			t.Fatalf("expected doControlRequest POST with 90 KiB '&' title+body to succeed without 6x escaping bloat, got %v", err)
		}
	})

	// Verify concurrent UpdatedAt mutation of an unread receipt between page 1 and page 2
	// does not drop it when paginating on immutable (created_at_ns DESC, id DESC).
	t.Run("concurrent_updated_at_keyset", func(t *testing.T) {
		const concRunID = "run-m9-conc-page"
		if err := st.CreateRun(ctx, domain.Run{
			ID: concRunID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, concRunID, patch); err != nil {
			t.Fatal(err)
		}
		const concReceipts = 9
		for i := 0; i < concReceipts; i++ {
			pubID := "pub-conc-" + string(rune('0'+i))
			created := now.Add(time.Duration(i) * time.Second)
			pub := domain.Publication{
				ID: pubID, RunID: concRunID, State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
				PolicyDigest: policyDigest, CanonicalTarget: "remote=https://github.com/org/repo.git",
				Publisher: "git-local", Repo: "org/repo", Remote: "https://github.com/org/repo.git",
				HeadBranch: "oap/conc-" + pubID, BaseBranch: "main", BaseCommit: "abc1234",
				PatchSHA256: patchSHA, Title: "conc receipt " + pubID,
				CreatedAt: created, UpdatedAt: created,
			}
			intent := domain.PublishIntent{
				RunID: pub.RunID, Action: domain.GateActionPublish,
				PatchSHA256: pub.PatchSHA256, BaseCommit: pub.BaseCommit,
				Publisher: pub.Publisher, CanonicalTarget: pub.CanonicalTarget,
				HeadBranch: pub.HeadBranch, BaseBranch: pub.BaseBranch,
				Title: pub.Title, Body: pub.Body, Draft: pub.Draft,
				PolicyDigest: pub.PolicyDigest,
			}
			sum := sha256.Sum256([]byte(intent.CanonicalString()))
			pub.IntentDigest = hex.EncodeToString(sum[:])
			if err := doControlRequest(ctx, ts.URL, token, http.MethodPost, "/api/v1/publications", pub, nil); err != nil {
				t.Fatalf("POST conc receipt %d failed: %v", i, err)
			}
		}
		bumpedUpdatedAt := now.Add(time.Minute)
		var concMutated atomic.Bool
		concSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("before_id") != "" && concMutated.CompareAndSwap(false, true) {
				oldest, found, gerr := st.GetPublicationByID(ctx, "pub-conc-0")
				if gerr != nil || !found {
					t.Errorf("load pub-conc-0 failed: found=%v err=%v", found, gerr)
				} else {
					oldest.UpdatedAt = bumpedUpdatedAt
					if _, _, rerr := st.RecordPublicationReceipt(ctx, oldest); rerr != nil {
						t.Errorf("update pub-conc-0 UpdatedAt failed: %v", rerr)
					}
				}
			}
			srv.ServeHTTP(w, r)
		}))
		defer concSrv.Close()
		var out, errOut bytes.Buffer
		code := run([]string{
			"--json", "publish", "status",
			"--server", concSrv.URL,
			"--token-env", "OAP_M9_LARGE_PUBS_TOKEN",
			"--run", concRunID,
		}, &out, &errOut)
		if code != 0 {
			t.Fatalf("expected concurrent paginated publish status to exit 0, code=%d stderr=%s", code, errOut.String())
		}
		var concGot []domain.Publication
		if err := json.Unmarshal(out.Bytes(), &concGot); err != nil {
			t.Fatalf("decode concurrent publish status JSON failed: %v", err)
		}
		concSeen := make(map[string]bool, len(concGot))
		var sawBumped bool
		for _, p := range concGot {
			concSeen[p.ID] = true
			if p.ID == "pub-conc-0" && p.UpdatedAt.Equal(bumpedUpdatedAt) {
				sawBumped = true
			}
		}
		if len(concGot) != concReceipts || len(concSeen) != concReceipts || !sawBumped || concGot[0].ID != "pub-conc-0" {
			t.Fatalf("expected all %d unique receipts sorted by UpdatedAt DESC with pub-conc-0 bumped first, got len=%d unique=%d sawBumped=%v first=%v",
				concReceipts, len(concGot), len(concSeen), sawBumped, concGot[0].ID)
		}
	})
}

func TestM9RemotePublishStatusHandles80kReceipts(t *testing.T) {
	t.Parallel()
	const total = 80_000
	base := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	baseNs := base.UnixNano()
	const stepNs = int64(time.Millisecond)

	// Serve all 80,000 receipts end-to-end across 10,000 8-row HTTP pages through the CLI
	// so pagination, cursor progression, and final CLI JSON output are verified together.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/publications" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		start := total - 1
		if raw := q.Get("before_created_at_ns"); raw != "" {
			var parsed int64
			for i := 0; i < len(raw); i++ {
				parsed = parsed*10 + int64(raw[i]-'0')
			}
			start = int((parsed-baseNs)/stepNs) - 1
		}
		const limit = 8
		var buf bytes.Buffer
		buf.Grow(2048)
		buf.WriteByte('[')
		for count, i := 0, start; i >= 0 && count < limit; i, count = i-1, count+1 {
			if count > 0 {
				buf.WriteByte(',')
			}
			ts := time.Unix(0, baseNs+int64(i)*stepNs).UTC().Format(time.RFC3339Nano)
			_, _ = fmt.Fprintf(&buf, `{"id":"pub-80k-%c%04d","run_id":"run-80k","state":"failed","mode":"craft","created_at":%q,"updated_at":%q}`,
				'a'+(i/10000), i%10000, ts, ts)
		}
		buf.WriteString("]\n")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(buf.Bytes())
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	code := run([]string{"--json", "publish", "status", "--server", srv.URL}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected remote publish status with 80,000 receipts to exit 0, code=%d stderr=%s", code, errOut.String())
	}
	var got []domain.Publication
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode 80k publish status JSON failed: %v", err)
	}
	if len(got) != total {
		t.Fatalf("expected %d receipts, got %d", total, len(got))
	}

	// Pre-M9 servers ignore limit/cursor and cap unfiltered results at 100 (or repeat pages);
	// remote publish status must fail closed rather than silently returning truncated results.
	for _, tc := range []struct {
		name string
		size int
	}{
		{"ignores_limit_returns_100", 100},
		{"ignores_cursor_repeats_8", 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := make([]domain.Publication, tc.size)
			for i := range rows {
				rows[i] = domain.Publication{
					ID:        "pub-old-" + string(rune('a'+(i/26))) + string(rune('a'+(i%26))),
					RunID:     "run-old",
					State:     domain.PublicationStateFailed,
					Mode:      domain.RunModeCraft,
					CreatedAt: base,
					UpdatedAt: base,
				}
			}
			oldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(rows)
			}))
			defer oldSrv.Close()
			var o, e bytes.Buffer
			if c := run([]string{"--json", "publish", "status", "--server", oldSrv.URL}, &o, &e); c == 0 {
				t.Fatalf("expected non-zero exit against pre-M9 server (%s), stdout len=%d", tc.name, o.Len())
			}
		})
	}
}

func TestM9RemoteChoreRunBlockedWhenLocalRunModeConflicts(t *testing.T) {
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)

	srvDir := t.TempDir()
	srvStore, err := store.OpenSQLite(srvDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvStore.Close() }()

	const runID = "run-mode-conflict-103"
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+new\n")
	if err := srvStore.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := srvStore.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}

	opTok := synthCLIToken(t, "oapop_", 24)
	t.Setenv("M9_CONFLICT_TOK", opTok)
	srv, err := control.NewServer(control.ServerConfig{Store: srvStore, AuthToken: opTok, Backstop: backstop})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Seed local store with a succeeded Craft run sharing runID and no stored diff.
	hostState := t.TempDir()
	hostStore, err := store.OpenSQLite(hostState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	if err := hostStore.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		_ = hostStore.Close()
		t.Fatal(err)
	}
	if err := hostStore.Close(); err != nil {
		t.Fatal(err)
	}

	// Prepare a local bare origin repo with a.txt.
	work := t.TempDir()
	bare := filepath.Join(t.TempDir(), "origin.git")
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test fixture git repo (2026-12-20)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@local",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@local",
		)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, gerr, string(out))
		}
	}
	runGit(work, "init", "--bare", "-b", "main", bare)
	repoDir := filepath.Join(work, "seed")
	runGit(work, "clone", bare, repoDir)
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "add", "a.txt")
	runGit(repoDir, "commit", "-m", "seed")
	runGit(repoDir, "push", "origin", "main")

	var out, errOut bytes.Buffer
	code := run([]string{
		"publish",
		"--server", ts.URL,
		"--token-env", "M9_CONFLICT_TOK",
		"--state-dir", hostState,
		"--run", runID,
		"--repo", bare,
		"--remote", bare,
		"--branch", "oap/" + runID,
		"--publisher", "git-local",
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected publish to fail closed on local craft vs remote chore mode conflict, stdout=%s stderr=%s", out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "local run mode conflicts with remote server run mode") {
		t.Fatalf("expected mode conflict error, got stderr=%q", errOut.String())
	}
	headsOut, herr := exec.CommandContext(ctx, "git", "--git-dir", bare, "ls-remote", "--heads", bare, "refs/heads/oap/"+runID).Output() //nolint:gosec // test fixture git repo (2026-12-20)
	if herr != nil || len(strings.TrimSpace(string(headsOut))) != 0 {
		t.Fatalf("expected branch not pushed on mode conflict, heads=%q err=%v", string(headsOut), herr)
	}
}

func TestM9LocalAndRemotePublishStatusParityOver100Receipts(t *testing.T) {
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	token := synthCLIToken(t, "oapop_", 24)
	t.Setenv("OAP_M9_PARITY_TOKEN", token)
	srv, err := control.NewServer(control.ServerConfig{
		Store:     st,
		AuthToken: token,
		Backstop:  backstop,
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

	now := time.Now().UTC().Truncate(time.Second)
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-1\n+2\n")
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])
	const total = 101
	for i := 0; i < total; i++ {
		runID := "run-par-" + string(rune('a'+(i/26))) + string(rune('a'+(i%26)))
		pubID := "pub-par-" + string(rune('a'+(i/26))) + string(rune('a'+(i%26)))
		if err := st.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		intentSum := sha256.Sum256([]byte(pubID))
		if err := st.UpsertPublication(ctx, domain.Publication{
			ID: pubID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
			State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
			Publisher: "git-local", HeadBranch: "oap/" + pubID, BaseBranch: "main",
			BaseCommit: "abc1234", PatchSHA256: patchSHA,
			CreatedAt: now, UpdatedAt: now.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
	}

	var localOut, localErr, remoteOut, remoteErr bytes.Buffer
	if code := run([]string{"--json", "publish", "status", "--state-dir", stateDir}, &localOut, &localErr); code != 0 {
		t.Fatalf("local publish status failed: code=%d stderr=%s", code, localErr.String())
	}
	if code := run([]string{"--json", "publish", "status", "--server", ts.URL, "--token-env", "OAP_M9_PARITY_TOKEN"}, &remoteOut, &remoteErr); code != 0 {
		t.Fatalf("remote publish status failed: code=%d stderr=%s", code, remoteErr.String())
	}
	var localPubs, remotePubs []domain.Publication
	if err := json.Unmarshal(localOut.Bytes(), &localPubs); err != nil {
		t.Fatalf("decode local status failed: %v", err)
	}
	if err := json.Unmarshal(remoteOut.Bytes(), &remotePubs); err != nil {
		t.Fatalf("decode remote status failed: %v", err)
	}
	if len(localPubs) != total || len(remotePubs) != total {
		t.Fatalf("expected local and remote status parity at %d receipts, got local=%d remote=%d", total, len(localPubs), len(remotePubs))
	}
}

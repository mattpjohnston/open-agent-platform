package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/scm"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func synthCLIToken(t *testing.T, prefix string, n int) string {
	t.Helper()
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, n)
	limit := big.NewInt(int64(len(chars)))
	for i := range buf {
		idx, err := rand.Int(rand.Reader, limit)
		if err != nil {
			t.Fatal(err)
		}
		buf[i] = chars[idx.Int64()]
	}
	return prefix + string(buf)
}

func runGitTestCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // test git repo setup (2026-12-11)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return string(out)
}

func setupTestRepoAndRemote(t *testing.T, repoYAML string) (repoDir, bareRemote string) {
	t.Helper()
	root := t.TempDir()
	repoDir = filepath.Join(root, "repo")
	bareRemote = filepath.Join(root, "remote.git")

	runGitTestCmd(t, root, "init", "-q", "-b", "main", repoDir)
	if err := os.MkdirAll(filepath.Join(repoDir, "internal"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "internal", "ok.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if repoYAML != "" {
		if err := os.WriteFile(filepath.Join(repoDir, ".oap.yaml"), []byte(repoYAML), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runGitTestCmd(t, repoDir, "add", "-A")
	runGitTestCmd(t, repoDir, "-c", "user.name=test", "-c", "user.email=test@local", "commit", "-q", "-m", "initial")
	runGitTestCmd(t, root, "clone", "--bare", "-q", repoDir, bareRemote)
	return repoDir, bareRemote
}

func TestPublishAndGateCLIEndToEnd(t *testing.T) {
	repoYAML := `verify: "test -f internal/ok.txt && test -z \"${OAP_CLI_TEST_TOKEN:-}\""
allowed_paths:
  - internal/**
denied_paths:
  - internal/forbidden/**
pacing_budget:
  max_pending_per_human: 2
  max_outbound_per_channel_hour: 1
`
	repoDir, bareRemote := setupTestRepoAndRemote(t, repoYAML)
	stateDir := t.TempDir()
	recordsDir := filepath.Join(t.TempDir(), "records")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	st, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	validPatch := []byte("diff --git a/internal/ok.txt b/internal/ok.txt\n--- a/internal/ok.txt\n+++ b/internal/ok.txt\n@@ -1 +1 @@\n-v1\n+v2\n")
	deniedPatch := []byte("diff --git a/internal/forbidden/x.txt b/internal/forbidden/x.txt\nnew file mode 100644\n--- /dev/null\n+++ b/internal/forbidden/x.txt\n@@ -0,0 +1 @@\n+bad\n")
	secretPatch := []byte("diff --git a/internal/ok.txt b/internal/ok.txt\n--- a/internal/ok.txt\n+++ b/internal/ok.txt\n@@ -1 +1 @@\n-v1\n+" + synthCLIToken(t, "ghp_", 28) + "\n")

	for _, tc := range []struct {
		id    string
		mode  domain.RunMode
		patch []byte
	}{
		{"run-cli-craft", domain.RunModeCraft, validPatch},
		{"run-cli-chore", domain.RunModeChore, validPatch},
		{"run-cli-denied", domain.RunModeChore, deniedPatch},
		{"run-cli-secret", domain.RunModeCraft, secretPatch},
	} {
		if err := st.CreateRun(ctx, domain.Run{
			ID:        tc.id,
			Mode:      tc.mode,
			Status:    domain.RunStatusSucceeded,
			Repo:      repoDir,
			Harness:   "exec",
			Runner:    "direct",
			CreatedAt: now,
			UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, tc.id, tc.patch); err != nil && tc.id != "run-cli-secret" {
			t.Fatalf("SaveDiff %s failed: %v", tc.id, err)
		}
	}
	// Create explicit meat_proxy gate for reject & stats coverage.
	if err := st.CreateGate(ctx, domain.Gate{
		ID:        "gate-meat-1",
		RunID:     "run-cli-chore",
		Kind:      domain.GateKindMeatProxy,
		Decision:  domain.GateDecisionPending,
		Assignee:  "matt",
		Channel:   "git-local",
		Reason:    "manual infra setup required",
		CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Token is present in host env during oap publish, but must NOT enter verify command env.
	ghToken := synthCLIToken(t, "github_pat_", 32)
	t.Setenv("OAP_CLI_TEST_TOKEN", ghToken)

	// 1. Out-of-scope / denied diff fails closed (both with default repo and owner/repo slug override).
	var out, errOut bytes.Buffer
	if code := run([]string{
		"publish", "--run", "run-cli-denied", "--state-dir", stateDir, "--remote", bareRemote,
	}, &out, &errOut); code == 0 {
		t.Fatal("expected out-of-scope diff to fail publish")
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "--run", "run-cli-denied", "--state-dir", stateDir, "--repo", "mattpjohnston/open-agent-platform", "--remote", bareRemote,
	}, &out, &errOut); code == 0 {
		t.Fatal("expected slug --repo fallback to storedRun.Repo to load .oap.yaml and block denied path")
	}

	// 2. Chore publish requiring accountability gate enqueues gate and blocks until approved.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"publish", "--run", "run-cli-chore", "--state-dir", stateDir, "--repo", repoDir,
		"--remote", bareRemote, "--gate-kind", "accountability", "--assignee", "matt", "--channel", "git-local",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected publish without approved gate to fail and queue pending gate")
	}

	// 3. List pending gates -> approve the newly queued gate -> reject meat_proxy gate -> check stats!
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "gate", "list", "--state-dir", stateDir, "--run", "run-cli-chore", "--decision", "pending"}, &out, &errOut); code != 0 {
		t.Fatalf("gate list failed: %s", errOut.String())
	}
	var listed []domain.Gate
	if err := json.Unmarshal(out.Bytes(), &listed); err != nil || len(listed) != 2 {
		t.Fatalf("expected 2 pending gates, got len=%d err=%v out=%s", len(listed), err, out.String())
	}
	var acctGateID string
	for _, g := range listed {
		if g.Kind == domain.GateKindAccountability {
			acctGateID = g.ID
		}
	}
	if acctGateID == "" {
		t.Fatal("missing queued accountability gate")
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "gate", "approve", "--state-dir", stateDir, "--by", "matt", "--note", "reviewed", acctGateID}, &out, &errOut); code != 0 {
		t.Fatalf("gate approve failed: %s", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"gate", "reject", "--state-dir", stateDir, "--by", "matt", "--note", "defer infra", "gate-meat-1"}, &out, &errOut); code != 0 {
		t.Fatalf("gate reject failed: %s", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "gate", "stats", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("gate stats failed: %s", errOut.String())
	}
	var stats domain.GateStats
	if err := json.Unmarshal(out.Bytes(), &stats); err != nil || stats.MeatProxyCount != 1 || stats.Total != 2 {
		t.Fatalf("unexpected gate stats: %+v err=%v", stats, err)
	}

	// 4. Approved Chore publish succeeds via git-local + verifies stripped env!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "--run", "run-cli-chore", "--state-dir", stateDir, "--repo", repoDir,
		"--remote", bareRemote, "--branch", "oap/chore-approved", "--gate-kind", "accountability",
		"--records-dir", recordsDir, "--audit-log", auditPath,
	}, &out, &errOut); code != 0 {
		t.Fatalf("approved publish failed: %s", errOut.String())
	}
	var choreRes scm.PublishResult
	if err := json.Unmarshal(out.Bytes(), &choreRes); err != nil || !choreRes.Verified || !choreRes.PR.Draft || choreRes.Branch != "oap/chore-approved" {
		t.Fatalf("unexpected chore publish result: %+v err=%v", choreRes, err)
	}

	// 5. Craft publish ignores saturated MaxOutboundPerChannelHour=1 and opens a Draft PR via loopback GitHub mock.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":77,"number":77,"html_url":"https://github.com/mattpjohnston/open-agent-platform/pull/77","draft":true}`))
	}))
	defer srv.Close()

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "--run", "run-cli-craft", "--state-dir", stateDir, "--repo", repoDir,
		"--remote", bareRemote, "--publisher", "github", "--github-api", srv.URL,
		"--github-repo", "mattpjohnston/open-agent-platform", "--github-token-env", "OAP_CLI_TEST_TOKEN",
		"--branch", "oap/craft-gh",
	}, &out, &errOut); code != 0 {
		t.Fatalf("craft github publish failed: %s", errOut.String())
	}
	var craftRes scm.PublishResult
	if err := json.Unmarshal(out.Bytes(), &craftRes); err != nil || craftRes.PR.Number != 77 || craftRes.Publisher != "github" {
		t.Fatalf("unexpected craft github result: %+v err=%v", craftRes, err)
	}

	// 6. Verify remote actually contains pushed branch and audit log contains clean entries.
	branches := runGitTestCmd(t, bareRemote, "branch")
	if !strings.Contains(branches, "oap/chore-approved") || !strings.Contains(branches, "oap/craft-gh") {
		t.Fatalf("expected pushed branches on remote, got:\n%s", branches)
	}
	auditRaw, err := os.ReadFile(auditPath) //nolint:gosec // read temp audit log written in test (2026-12-11)
	if err != nil || strings.Contains(string(auditRaw), ghToken) {
		t.Fatalf("audit log read error or leaked token: err=%v", err)
	}
}

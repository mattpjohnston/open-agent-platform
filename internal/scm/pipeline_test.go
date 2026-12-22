package scm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

// isolatedTestRunner wraps DirectRunner under a non-"direct" runner name solely for
// fast -short unit/contract tests when Docker is intentionally skipped.
type isolatedTestRunner struct {
	inner sandbox.DirectRunner
}

func (r *isolatedTestRunner) Name() string { return "test-isolated" }
func (r *isolatedTestRunner) Prepare(ctx context.Context, spec sandbox.SandboxSpec) (*sandbox.PreparedEnv, error) {
	return r.inner.Prepare(ctx, spec)
}
func (r *isolatedTestRunner) Start(ctx context.Context, env *sandbox.PreparedEnv) (*sandbox.Instance, error) {
	return r.inner.Start(ctx, env)
}
func (r *isolatedTestRunner) Exec(ctx context.Context, inst *sandbox.Instance, req sandbox.ExecRequest) (int, error) {
	return r.inner.Exec(ctx, inst, req)
}
func (r *isolatedTestRunner) ExtractDiff(ctx context.Context, inst *sandbox.Instance) ([]byte, error) {
	return r.inner.ExtractDiff(ctx, inst)
}
func (r *isolatedTestRunner) Destroy(ctx context.Context, inst *sandbox.Instance) error {
	return r.inner.Destroy(ctx, inst)
}

func hasDockerAlpineForSCMTest(t *testing.T) bool {
	t.Helper()
	if err := exec.CommandContext(context.Background(), "docker", "info").Run(); err != nil {
		return false
	}
	return exec.CommandContext(context.Background(), "docker", "image", "inspect", "alpine:latest").Run() == nil
}

func seedRunAndDiff(t *testing.T, st store.Store, runID string, mode domain.RunMode, status domain.RunStatus, repo string, patch []byte) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 14, 0, 0, 0, time.UTC)
	if err := st.CreateRun(ctx, domain.Run{
		ID:        runID,
		Mode:      mode,
		Status:    status,
		Repo:      repo,
		Harness:   "exec",
		Runner:    "direct",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if len(patch) > 0 {
		if err := st.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPublishPipelineSplitCredentialAndGovernanceGates(t *testing.T) {
	bare := initSeededOriginRepo(t)
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	goodPatch := []byte(`diff --git a/internal/app/app.go b/internal/app/app.go
--- a/internal/app/app.go
+++ b/internal/app/app.go
@@ -1 +1,2 @@
 package app
+func Published() {}
`)
	seedRunAndDiff(t, st, "run-craft-ok", domain.RunModeCraft, domain.RunStatusSucceeded, bare, goodPatch)
	seedRunAndDiff(t, st, "run-chore-ok", domain.RunModeChore, domain.RunStatusSucceeded, bare, goodPatch)
	seedRunAndDiff(t, st, "run-bad-scope", domain.RunModeChore, domain.RunStatusSucceeded, bare, []byte("diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-# seed\n+# changed\n"))
	seedRunAndDiff(t, st, "run-failed", domain.RunModeChore, domain.RunStatusFailed, bare, goodPatch)

	tok := synthTestToken(t, "github_pat_", 32)
	var apiHitCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHitCount.Add(1)
		var payload struct {
			Head string `json:"head"`
			Base string `json:"base"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		headOut, _ := exec.CommandContext(r.Context(), "git", "-C", bare, "rev-parse", "refs/heads/"+payload.Head).Output() //nolint:gosec // test fixture git repo (2026-12-20)
		baseOut, _ := exec.CommandContext(r.Context(), "git", "-C", bare, "rev-parse", "refs/heads/"+payload.Base).Output() //nolint:gosec // test fixture git repo (2026-12-20)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":       1,
			"number":   12,
			"html_url": "https://github.com/mattpjohnston/open-agent-platform/pull/12",
			"draft":    true,
			"head":     map[string]string{"sha": strings.TrimSpace(string(headOut))},
			"base":     map[string]string{"sha": strings.TrimSpace(string(baseOut))},
		})
	}))
	defer srv.Close()

	// Set host process credentials to prove repo `verify` runs in stripped env without them!
	t.Setenv("GITHUB_TOKEN", tok)
	t.Setenv("ANTHROPIC_API_KEY", synthTestToken(t, "sk-ant-", 24))

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	closedNow := time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC) // 02:00 UTC
	openNow := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)  // 12:00 UTC
	window := &domain.PublishWindow{Timezone: "UTC", Days: []string{"fri"}, Start: "09:00", End: "17:00"}
	budget := &domain.PacingBudget{MaxPendingPerHuman: 1, MaxOutboundPerChannelHour: 1}

	var testVerifier sandbox.Runner
	if testing.Short() || !hasDockerAlpineForSCMTest(t) {
		testVerifier = &isolatedTestRunner{}
	}
	pipe := &PublishPipeline{
		Store: st,
		Publisher: &GitHubPublisher{
			APIBaseURL:  srv.URL,
			Token:       tok,
			DefaultRepo: "mattpjohnston/open-agent-platform",
		},
		Verifier: testVerifier,
		AuditLog: auditLog,
		Now:      func() time.Time { return closedNow },
	}

	ctx := context.Background()

	// 1. Failed runs are blocked before touching repo/remote.
	if _, err := pipe.Execute(ctx, PublishRequest{RunID: "run-failed", Draft: true}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked for non-succeeded run, got %v", err)
	}

	// 2. Out-of-scope diff fails closed.
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:        "run-bad-scope",
		AllowedPaths: []string{"internal/**"},
		Draft:        true,
	}); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied for out-of-scope diff, got %v", err)
	}

	// 3. Chore mode blocked outside publish_window.
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-chore-ok",
		Remote:        bare,
		Repo:          "mattpjohnston/open-agent-platform",
		AllowedPaths:  []string{"internal/**"},
		PublishWindow: window,
		Draft:         true,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked outside chore publish_window, got %v", err)
	}

	// 4. Verify failure blocks push & PR cleanly and releases Chore pacing reservation in the shared store.
	pipe.Now = func() time.Time { return openNow }
	prevHits := apiHitCount.Load()
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-chore-ok",
		Remote:        bare,
		Repo:          "mattpjohnston/open-agent-platform",
		AllowedPaths:  []string{"internal/**"},
		PublishWindow: window,
		PacingBudget:  budget,
		VerifyCommand: "false",
		Draft:         true,
	}); !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected ErrVerifyFailed when repo verify fails, got %v", err)
	}
	if apiHitCount.Load() != prevHits {
		t.Fatal("PR API must not be invoked when verify fails")
	}

	// 5. Verify command executes strictly without host tokens or .git inside isolated sandbox, and host push+PR succeed inside window.
	verifyScript := `test -z "${GITHUB_TOKEN:-}" && test -z "${ANTHROPIC_API_KEY:-}" && test -z "${OAP_GIT_ASKPASS_TOKEN:-}" && test -z "${GIT_ASKPASS:-}" && test ! -e .git && grep -q Published internal/app/app.go`
	res, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-chore-ok",
		Remote:        bare,
		Repo:          "mattpjohnston/open-agent-platform",
		AllowedPaths:  []string{"internal/**"},
		PublishWindow: window,
		PacingBudget:  budget,
		VerifyCommand: verifyScript,
		Draft:         true,
	})
	if err != nil {
		t.Fatalf("expected chore publish to succeed inside open window: %v", err)
	}
	if !res.Verified || !res.VerifyEvidence.Verified || res.BaseCommit == "" || !res.PR.Draft || res.PR.Number != 12 || res.Branch != "oap/run-chore-ok" {
		t.Fatalf("unexpected PublishResult: %+v", res)
	}
	// Also confirm direct Craft verify strips host credentials completely.
	envMarker := filepath.Join(t.TempDir(), "verify-env.txt")
	craftEnvRes, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-craft-ok",
		Remote:        bare,
		Repo:          "mattpjohnston/open-agent-platform",
		Branch:        "oap/run-craft-env-check",
		AllowedPaths:  []string{"internal/**"},
		VerifyRunner:  "direct",
		VerifyCommand: `test -z "${GITHUB_TOKEN:-}" && test -z "${ANTHROPIC_API_KEY:-}" && env > "` + envMarker + `"`,
		Draft:         true,
	})
	if err != nil || !craftEnvRes.Verified {
		t.Fatalf("expected direct craft verify to succeed without host credentials, got res=%+v err=%v", craftEnvRes, err)
	}
	envBytes, err := os.ReadFile(envMarker) //nolint:gosec // reading temp verify env output from this test (2026-12-11)
	if err != nil || strings.Contains(string(envBytes), tok) {
		t.Fatalf("verify env missing or leaked token: err=%v", err)
	}

	// 6. Second Chore publish within 1h saturates MaxOutboundPerChannelHour=1 -> ErrGateBlocked.
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-chore-ok",
		Remote:        bare,
		Repo:          "mattpjohnston/open-agent-platform",
		Branch:        "oap/run-chore-ok-2",
		AllowedPaths:  []string{"internal/**"},
		PublishWindow: window,
		PacingBudget:  budget,
		Draft:         true,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked on saturated chore outbound pacing, got %v", err)
	}

	// 7. Craft Mode has zero pacing/window caps EVEN when closed window + saturated budget passed.
	pipe.Now = func() time.Time { return closedNow }
	craftRes, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-craft-ok",
		Remote:        bare,
		Repo:          "mattpjohnston/open-agent-platform",
		AllowedPaths:  []string{"internal/**"},
		PublishWindow: window,
		PacingBudget:  budget,
		Draft:         true,
	})
	if err != nil || craftRes.Mode != domain.RunModeCraft {
		t.Fatalf("craft mode must never be blocked by pacing/window caps, got res=%+v err=%v", craftRes, err)
	}

	// 8. Secret in verify stdout or PR title fails closed, and AuditLog stays clean and readable.
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:  "run-craft-ok",
		Remote: bare,
		Repo:   "mattpjohnston/open-agent-platform",
		Title:  "secret " + tok,
		Draft:  true,
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected in PR title, got %v", err)
	}
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-craft-ok",
		Remote:        bare,
		Repo:          "mattpjohnston/open-agent-platform",
		Branch:        "oap/run-craft-secret-out",
		VerifyRunner:  "direct",
		VerifyCommand: "echo " + synthTestToken(t, "ghp_", 28),
		Draft:         true,
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected when verify stdout leaks secret, got %v", err)
	}

	entries, err := auditLog.ReadAll()
	if err != nil || len(entries) < 4 {
		t.Fatalf("expected readable secret-checked audit entries, got len=%d err=%v", len(entries), err)
	}

	// 9. P0-1: Verify executes inside an exported .git-free directory (cannot read/poison mirror .git or amend HEAD).
	noGitRes, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-craft-ok",
		Remote:        bare,
		Repo:          "mattpjohnston/open-agent-platform",
		Branch:        "oap/run-craft-nogit-verify",
		AllowedPaths:  []string{"internal/**"},
		VerifyRunner:  "direct",
		VerifyCommand: "test ! -e .git",
		Draft:         true,
	})
	if err != nil || !noGitRes.Verified {
		t.Fatalf("expected verify command to run in .git-free export dir, got res=%+v err=%v", noGitRes, err)
	}

	// 10. P1-1: An approved meat_proxy gate must NEVER satisfy --gate-kind accountability.
	if err := st.CreateGate(ctx, domain.Gate{
		ID:         "gate-other-kind-1",
		RunID:      "run-craft-ok",
		Kind:       domain.GateKindMeatProxy,
		Decision:   domain.GateDecisionApproved,
		Assignee:   "matt",
		Channel:    "cli",
		Reason:     "approved infra setup",
		CreatedAt:  openNow,
		ResolvedAt: openNow,
		ResolvedBy: "matt",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:        "run-craft-ok",
		Remote:       bare,
		Repo:         "mattpjohnston/open-agent-platform",
		Branch:       "oap/run-craft-wrong-kind",
		AllowedPaths: []string{"internal/**"},
		GateKind:     domain.GateKindAccountability,
		Assignee:     "matt",
		Draft:        true,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when only unrelated gate kind is approved, got %v", err)
	}

	// 11. P1-5: Secrets embedded inside remote query parameters fail closed upfront.
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:        "run-craft-ok",
		Remote:       "https://github.com/mattpjohnston/open-agent-platform.git?token=" + tok,
		Repo:         "mattpjohnston/open-agent-platform",
		Branch:       "oap/run-craft-secret-remote",
		AllowedPaths: []string{"internal/**"},
		Draft:        true,
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for secret in remote URL query, got %v", err)
	}

	// 12. P1-2: Base-branch .oap.yaml governance in the fetched mirror is enforced even if RepoConfig is zero.
	cfgSeed := filepath.Join(t.TempDir(), "cfg-seed")
	if _, err := runIsolatedGitCmd(ctx, "", nil, "init", "-q", "-b", "main", cfgSeed); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgSeed, ".oap.yaml"), []byte("allowed_paths:\n  - docs/**\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cfgSeed, "internal", "app"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgSeed, "internal", "app", "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(ctx, cfgSeed, nil, "add", "-A"); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(ctx, cfgSeed, nil, "-c", "user.name=t", "-c", "user.email=t@local", "commit", "-q", "-m", "cfg"); err != nil {
		t.Fatal(err)
	}
	cfgBare := filepath.Join(t.TempDir(), "cfg-origin.git")
	if _, err := runIsolatedGitCmd(ctx, "", nil, "clone", "--bare", "-q", cfgSeed, cfgBare); err != nil {
		t.Fatal(err)
	}
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:  "run-craft-ok",
		Remote: cfgBare,
		Repo:   "mattpjohnston/open-agent-platform",
		Branch: "oap/run-base-oap-yaml-block",
		Draft:  true,
	}); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected base-branch .oap.yaml allowed_paths to block internal/app/app.go, got %v", err)
	}

	// 13. P1-3: Base-branch .oap.yaml must block BEFORE enqueuePublishGate mutates gate store.
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:    "run-chore-ok",
		Remote:   cfgBare,
		Repo:     "mattpjohnston/open-agent-platform",
		Branch:   "oap/run-no-premature-gate",
		GateKind: domain.GateKindAccountability,
		Assignee: "zoe",
		Draft:    true,
	}); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected base-branch .oap.yaml scope denial before gate enqueue, got %v", err)
	}
	if pendingZoe, cerr := st.CountPendingGates(ctx, "zoe"); cerr != nil || pendingZoe != 0 {
		t.Fatalf("expected 0 enqueued gates for zoe when base .oap.yaml denied scope, got %d err=%v", pendingZoe, cerr)
	}

	// 14. P1-1: .gitattributes export-ignore cannot hide files from verifyDir.
	attrPatch := []byte("diff --git a/internal/app/.gitattributes b/internal/app/.gitattributes\n" +
		"new file mode 100644\n--- /dev/null\n+++ b/internal/app/.gitattributes\n@@ -0,0 +1 @@\n+*.marker export-ignore\n" +
		"diff --git a/internal/app/app.marker b/internal/app/app.marker\n" +
		"new file mode 100644\n--- /dev/null\n+++ b/internal/app/app.marker\n@@ -0,0 +1 @@\n+secret_test\n")
	seedRunAndDiff(t, st, "run-attr-export", domain.RunModeCraft, domain.RunStatusSucceeded, bare, attrPatch)
	attrRes, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-attr-export",
		Remote:        bare,
		Repo:          "mattpjohnston/open-agent-platform",
		Branch:        "oap/run-attr-export",
		AllowedPaths:  []string{"internal/**"},
		VerifyRunner:  "direct",
		VerifyCommand: "test -f internal/app/app.marker",
		Draft:         true,
	})
	if err != nil || !attrRes.Verified {
		t.Fatalf("expected copyWorkspaceWithoutGit to preserve .gitattributes export-ignore files, got res=%+v err=%v", attrRes, err)
	}

	// 15. P1-2: Tampering with mirror .git/config during direct Craft verify is caught before PushBranch.
	isoTmp := t.TempDir()
	t.Setenv("TMPDIR", isoTmp)
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-craft-ok",
		Remote:        bare,
		Repo:          "mattpjohnston/open-agent-platform",
		Branch:        "oap/run-gitconfig-tamper",
		AllowedPaths:  []string{"internal/**"},
		VerifyRunner:  "direct",
		VerifyCommand: "for f in " + isoTmp + "/oap-gh-mirror-*/work/.git/config; do echo '# tampered' >> \"$f\"; done",
		Draft:         true,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when verify mutates mirror .git/config, got %v", err)
	}

	// 16. P2-2: CommandPublisher returning empty commit_sha fails SHA verification cleanly.
	emptySHAScript := filepath.Join(t.TempDir(), "empty_sha_plugin.py")
	emptySHACode := `#!/usr/bin/env python3
import json, subprocess, sys
req = json.load(sys.stdin)
op = req["op"]
if op == "fetch_mirror":
    dest = req["dest_dir"]
    subprocess.run(["git", "clone", "--no-local", "-q", req["remote"], dest], check=True)
    print(json.dumps({"protocol": "oap.plugin.v1", "work_dir": dest, "remote": req["remote"], "base_branch": "main"}))
elif op == "push_branch":
    print(json.dumps({"protocol": "oap.plugin.v1", "remote": req["remote"], "branch": req["branch"], "commit_sha": ""}))
else:
    print(json.dumps({"protocol": "oap.plugin.v1", "error": "unexpected op"}))
`
	if err := os.WriteFile(emptySHAScript, []byte(emptySHACode), 0o700); err != nil { //nolint:gosec // temp plugin fixture in test (2026-12-13)
		t.Fatal(err)
	}
	emptySHAPipe := &PublishPipeline{
		Store: st,
		Publisher: &CommandPublisher{
			PublisherName: "empty-sha",
			Command:       []string{"python3", emptySHAScript},
			PassEnv:       []string{"PATH"},
		},
		Now: func() time.Time { return openNow },
	}
	if _, err := emptySHAPipe.Execute(ctx, PublishRequest{
		RunID:        "run-craft-ok",
		Remote:       bare,
		Repo:         bare,
		Branch:       "oap/run-empty-sha-reject",
		AllowedPaths: []string{"internal/**"},
		Draft:        true,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when publisher omits pushed commit_sha, got %v", err)
	}

	// 17. Round 3 P1-1: .gitignore matching a newly patched file fails closed instead of running verify on untracked files.
	giPatch := []byte("diff --git a/internal/app/.gitignore b/internal/app/.gitignore\n" +
		"new file mode 100644\n--- /dev/null\n+++ b/internal/app/.gitignore\n@@ -0,0 +1 @@\n+ignored_bypass.go\n" +
		"diff --git a/internal/app/ignored_bypass.go b/internal/app/ignored_bypass.go\n" +
		"new file mode 100644\n--- /dev/null\n+++ b/internal/app/ignored_bypass.go\n@@ -0,0 +1 @@\n+package app\n")
	seedRunAndDiff(t, st, "run-gitignore-bypass", domain.RunModeCraft, domain.RunStatusSucceeded, bare, giPatch)
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-gitignore-bypass",
		Remote:        bare,
		Repo:          "mattpjohnston/open-agent-platform",
		Branch:        "oap/run-gitignore-bypass",
		AllowedPaths:  []string{"internal/**"},
		VerifyCommand: "true",
		Draft:         true,
	}); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied when patch introduces gitignored file omitted from commit, got %v", err)
	}

	// 18. Round 3 P1-2: Background process spawned by direct Craft verifyCmd is killed immediately on exit.
	bgMarker := filepath.Join(t.TempDir(), "bg-survived")
	bgRes, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-craft-ok",
		Remote:        bare,
		Repo:          "mattpjohnston/open-agent-platform",
		Branch:        "oap/run-bg-reap",
		AllowedPaths:  []string{"internal/**"},
		VerifyRunner:  "direct",
		VerifyCommand: `(sleep 0.25; touch "` + bgMarker + `") </dev/null >/dev/null 2>&1 & exit 0`,
		Draft:         true,
	})
	if err != nil || !bgRes.Verified {
		t.Fatalf("expected verifyCmd exiting 0 with background child to pass and reap pgid, got res=%+v err=%v", bgRes, err)
	}
	time.Sleep(350 * time.Millisecond)
	if _, statErr := os.Stat(bgMarker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("background process in verifyCmd process group survived exit: statErr=%v", statErr)
	}

	// 19. Round 3 P2-1: Plugin-returned invalid base_branch is rejected before verify/push.
	badBaseScript := filepath.Join(t.TempDir(), "bad_base_plugin.py")
	badBaseCode := `#!/usr/bin/env python3
import json, subprocess, sys
req = json.load(sys.stdin)
if req["op"] == "fetch_mirror":
    dest = req["dest_dir"]
    subprocess.run(["git", "clone", "--no-local", "-q", req["remote"], dest], check=True)
    print(json.dumps({"protocol": "oap.plugin.v1", "work_dir": dest, "remote": req["remote"], "base_branch": "-bad"}))
else:
    print(json.dumps({"protocol": "oap.plugin.v1", "error": "should not reach later ops"}))
`
	if err := os.WriteFile(badBaseScript, []byte(badBaseCode), 0o700); err != nil { //nolint:gosec // temp plugin fixture in test (2026-12-13)
		t.Fatal(err)
	}
	badBasePipe := &PublishPipeline{
		Store: st,
		Publisher: &CommandPublisher{
			PublisherName: "bad-base",
			Command:       []string{"python3", badBaseScript},
			PassEnv:       []string{"PATH"},
		},
		Now: func() time.Time { return openNow },
	}
	if _, err := badBasePipe.Execute(ctx, PublishRequest{
		RunID:        "run-craft-ok",
		Remote:       bare,
		Repo:         bare,
		Branch:       "oap/run-bad-base",
		AllowedPaths: []string{"internal/**"},
		Draft:        true,
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for plugin base_branch=-bad, got %v", err)
	}

	// 20. Round 3 P1-1: Approved or pending bench accountability gates (Metadata["bench_id"] != "")
	// must NEVER bypass or hijack publish gate checks for the same source run.
	seedRunAndDiff(t, st, "run-bench-pub", domain.RunModeCraft, domain.RunStatusSucceeded, bare, goodPatch)
	benchPipe := &PublishPipeline{
		Store: st,
		Publisher: &GitLocalPublisher{
			RecordsDir: t.TempDir(),
			Backstop:   security.NewSecretBackstop(),
		},
		Now: func() time.Time { return openNow },
	}
	if err := st.CreateGate(ctx, domain.Gate{
		ID:         "gate-bench-approved",
		RunID:      "run-bench-pub",
		Kind:       domain.GateKindAccountability,
		Decision:   domain.GateDecisionApproved,
		Reason:     "bench replay tie-breaker",
		Metadata:   map[string]string{"bench_id": "bench-xyz", "variant": "arm-a"},
		CreatedAt:  openNow,
		ResolvedAt: openNow,
		ResolvedBy: "alice",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGate(ctx, domain.Gate{
		ID:        "gate-bench-pending",
		RunID:     "run-bench-pub",
		Kind:      domain.GateKindAccountability,
		Decision:  domain.GateDecisionPending,
		Reason:    "bench replay tie-breaker 2",
		Metadata:  map[string]string{"bench_id": "bench-xyz2", "variant": "arm-b"},
		CreatedAt: openNow,
	}); err != nil {
		t.Fatal(err)
	}
	_, benchGateErr := benchPipe.Execute(ctx, PublishRequest{
		RunID:        "run-bench-pub",
		Remote:       bare,
		Branch:       "oap/bench-isolation",
		AllowedPaths: []string{"internal/**"},
		GateKind:     domain.GateKindAccountability,
		GateReason:   "approve publish to main",
	})
	if !errors.Is(benchGateErr, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked even when bench accountability gates exist, got %v", benchGateErr)
	}
	allGates, gerr := st.ListGates(ctx, store.GateFilter{RunID: "run-bench-pub", Kind: domain.GateKindAccountability, Decision: domain.GateDecisionPending})
	if gerr != nil || len(allGates) != 2 {
		t.Fatalf("expected fresh pending publish gate enqueued alongside bench gate (total 2), got len=%d err=%v", len(allGates), gerr)
	}
	foundPublishGate := false
	for _, g := range allGates {
		if g.Metadata["bench_id"] == "" && g.Reason == "approve publish to main" {
			foundPublishGate = true
		}
	}
	if !foundPublishGate {
		t.Fatalf("expected dedicated publish accountability gate without reusing bench gate: %+v", allGates)
	}
}

func TestPublishAuthoritativePolicyAndMonotonicComposition(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// Seed a bare remote whose trusted base branch enforces strict .oap.yaml rules.
	seedDir := filepath.Join(t.TempDir(), "seed")
	if _, err := runIsolatedGitCmd(ctx, "", nil, "init", "-q", "-b", "main", seedDir); err != nil {
		t.Fatal(err)
	}
	baseYAML := `allowed_paths:
  - internal/**
denied_paths:
  - internal/secret/**
verify: "grep -q MUST_EXIST internal/app/app.go"
pacing_budget:
  max_pending_per_human: 2
  max_outbound_per_channel_hour: 1
publish_window:
  timezone: UTC
  days: [fri]
  start: "09:00"
  end: "17:00"
`
	if err := os.WriteFile(filepath.Join(seedDir, ".oap.yaml"), []byte(baseYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(seedDir, "internal", "app"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "internal", "app", "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "README.md"), []byte("# seed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(ctx, seedDir, nil, "add", "-A"); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(ctx, seedDir, nil, "-c", "user.name=t", "-c", "user.email=t@local", "commit", "-q", "-m", "base"); err != nil {
		t.Fatal(err)
	}
	bare := filepath.Join(t.TempDir(), "origin.git")
	if _, err := runIsolatedGitCmd(ctx, "", nil, "clone", "--bare", "-q", seedDir, bare); err != nil {
		t.Fatal(err)
	}

	passingPatch := []byte("diff --git a/internal/app/app.go b/internal/app/app.go\n--- a/internal/app/app.go\n+++ b/internal/app/app.go\n@@ -1 +1,2 @@\n package app\n+// MUST_EXIST\n")
	failingVerifyPatch := []byte("diff --git a/internal/app/app.go b/internal/app/app.go\n--- a/internal/app/app.go\n+++ b/internal/app/app.go\n@@ -1 +1,2 @@\n package app\n+// missing marker\n")
	outsideBaseScopePatch := []byte("diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-# seed\n+# changed\n")

	seedRunAndDiff(t, st, "run-m7-chore", domain.RunModeChore, domain.RunStatusSucceeded, bare, passingPatch)
	seedRunAndDiff(t, st, "run-m7-craft", domain.RunModeCraft, domain.RunStatusSucceeded, bare, passingPatch)
	seedRunAndDiff(t, st, "run-m7-badverify", domain.RunModeCraft, domain.RunStatusSucceeded, bare, failingVerifyPatch)
	seedRunAndDiff(t, st, "run-m7-outscope", domain.RunModeCraft, domain.RunStatusSucceeded, bare, outsideBaseScopePatch)

	openNow := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)  // Friday 12:00 UTC
	closedNow := time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC) // Friday 02:00 UTC

	pipe := &PublishPipeline{
		Store: st,
		Publisher: &GitLocalPublisher{
			RecordsDir: t.TempDir(),
			Backstop:   security.NewSecretBackstop(),
		},
		Verifier: &isolatedTestRunner{},
		Now:      func() time.Time { return openNow },
	}

	// 1. Caller cannot downgrade persisted Chore run to Craft (or vice versa).
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:  "run-m7-chore",
		Remote: bare,
		Mode:   domain.RunModeCraft,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when downgrading chore run to craft, got %v", err)
	}
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:  "run-m7-craft",
		Remote: bare,
		Mode:   domain.RunModeChore,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when changing craft run to chore, got %v", err)
	}

	// 2. Caller AllowedPaths:["**"] cannot widen base-branch .oap.yaml allowed_paths:["internal/**"].
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:        "run-m7-outscope",
		Remote:       bare,
		AllowedPaths: []string{"**"},
	}); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected base-branch allowed_paths to block README.md despite caller AllowedPaths=**, got %v", err)
	}

	// 3. Caller VerifyCommand:"true" cannot weaken base-branch .oap.yaml verify.
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-m7-badverify",
		Remote:        bare,
		VerifyCommand: "true",
		VerifyRunner:  "direct",
	}); !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected base-branch verify to fail despite caller VerifyCommand=true, got %v", err)
	}

	// 4. Caller open PublishWindow cannot bypass closed base-branch publish_window in Chore Mode.
	pipe.Now = func() time.Time { return closedNow }
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-m7-chore",
		Remote:        bare,
		PublishWindow: &domain.PublishWindow{Timezone: "UTC", Days: []string{"fri"}, Start: "00:00", End: "23:59"},
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected base-branch publish_window to block chore publish despite caller open window, got %v", err)
	}

	// 5. Chore Mode strictly rejects direct verify runner (both via flag and injected runner).
	pipe.Now = func() time.Time { return openNow }
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:        "run-m7-chore",
		Remote:       bare,
		VerifyRunner: "direct",
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when requesting --verify-runner=direct for chore run, got %v", err)
	}
	directPipe := &PublishPipeline{
		Store:     st,
		Publisher: pipe.Publisher,
		Verifier:  &sandbox.DirectRunner{},
		Now:       func() time.Time { return openNow },
	}
	if _, err := directPipe.Execute(ctx, PublishRequest{
		RunID:  "run-m7-chore",
		Remote: bare,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when injecting DirectRunner for chore run, got %v", err)
	}

	// 6. Caller generous PacingBudget cannot weaken base-branch max_outbound_per_channel_hour=1.
	res1, err := pipe.Execute(ctx, PublishRequest{
		RunID:        "run-m7-chore",
		Remote:       bare,
		Branch:       "oap/m7-chore-1",
		PacingBudget: &domain.PacingBudget{MaxOutboundPerChannelHour: 50},
	})
	if err != nil || !res1.Verified {
		t.Fatalf("expected first chore publish inside open window to pass, got res=%+v err=%v", res1, err)
	}
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:        "run-m7-chore",
		Remote:       bare,
		Branch:       "oap/m7-chore-2",
		PacingBudget: &domain.PacingBudget{MaxOutboundPerChannelHour: 50},
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected base-branch pacing_budget=1 to block second chore publish despite caller budget=50, got %v", err)
	}
}

func TestPublishIntentBindingAndApprovalInvalidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	bare := initSeededOriginRepo(t)
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	patchV1 := []byte("diff --git a/internal/app/app.go b/internal/app/app.go\n--- a/internal/app/app.go\n+++ b/internal/app/app.go\n@@ -1 +1,2 @@\n package app\n+// v1\n")
	patchV2 := []byte("diff --git a/internal/app/app.go b/internal/app/app.go\n--- a/internal/app/app.go\n+++ b/internal/app/app.go\n@@ -1 +1,2 @@\n package app\n+// v2\n")
	seedRunAndDiff(t, st, "run-intent-1", domain.RunModeCraft, domain.RunStatusSucceeded, bare, patchV1)

	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	pipe := &PublishPipeline{
		Store: st,
		Publisher: &GitLocalPublisher{
			RecordsDir: t.TempDir(),
			Backstop:   security.NewSecretBackstop(),
		},
		Verifier: &isolatedTestRunner{},
		Now:      func() time.Time { return now },
	}

	// 1. An approved spawn gate (action=spawn) and an unbound legacy gate MUST NOT authorize publish.
	for _, g := range []domain.Gate{
		{
			ID:         "gate-spawn-approved",
			RunID:      "run-intent-1",
			Kind:       domain.GateKindAccountability,
			Decision:   domain.GateDecisionApproved,
			Assignee:   "matt",
			Channel:    "control",
			Reason:     "approve child spawn",
			Metadata:   map[string]string{"action": "spawn", "child_run_id": "run-intent-1"},
			CreatedAt:  now,
			ResolvedAt: now,
			ResolvedBy: "matt",
		},
		{
			ID:         "gate-unbound-approved",
			RunID:      "run-intent-1",
			Kind:       domain.GateKindAccountability,
			Decision:   domain.GateDecisionApproved,
			Assignee:   "matt",
			Channel:    "git-local",
			Reason:     "legacy unbound approval",
			CreatedAt:  now,
			ResolvedAt: now,
			ResolvedBy: "matt",
		},
	} {
		if err := st.CreateGate(ctx, g); err != nil {
			t.Fatal(err)
		}
	}

	baseReq := PublishRequest{
		RunID:        "run-intent-1",
		Remote:       bare,
		Branch:       "oap/intent-bound",
		AllowedPaths: []string{"internal/**"},
		Draft:        true,
		GateKind:     domain.GateKindAccountability,
		Assignee:     "matt",
	}
	if _, err := pipe.Execute(ctx, baseReq); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected spawn/unbound gates to be rejected for publish, got %v", err)
	}

	// Re-executing before approval deduplicates the pending publish gate cleanly.
	if _, err := pipe.Execute(ctx, baseReq); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked on duplicate pre-approval publish, got %v", err)
	}
	pending, err := st.ListGates(ctx, store.GateFilter{RunID: "run-intent-1", Kind: domain.GateKindAccountability, Decision: domain.GateDecisionPending})
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected exactly 1 deduplicated pending publish gate, got len=%d err=%v", len(pending), err)
	}
	pubGate := pending[0]
	if pubGate.Metadata["action"] != string(domain.GateActionPublish) || !domain.IsHexSHA256(pubGate.Metadata["intent_digest"]) {
		t.Fatalf("expected publish intent metadata on queued gate, got %+v", pubGate.Metadata)
	}

	// Approve the exact bound publish gate.
	if _, _, err := st.ResolveGateAndResumeSpawn(ctx, pubGate.ID, domain.GateDecisionApproved, "matt", "reviewed", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	// 2. Changing head_branch, draft, or policy invalidates the approval.
	mutatedBranch := baseReq
	mutatedBranch.Branch = "oap/other-branch"
	if _, err := pipe.Execute(ctx, mutatedBranch); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("changing head_branch must invalidate publish approval, got %v", err)
	}
	mutatedDraft := baseReq
	mutatedDraft.Draft = false
	if _, err := pipe.Execute(ctx, mutatedDraft); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("changing draft flag must invalidate publish approval, got %v", err)
	}
	mutatedPolicy := baseReq
	mutatedPolicy.DeniedPaths = []string{"internal/extra/**"}
	if _, err := pipe.Execute(ctx, mutatedPolicy); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("changing policy must invalidate publish approval, got %v", err)
	}

	// 3. Changing diff invalidates approval; restoring original diff allows exact match.
	if err := st.SaveDiff(ctx, "run-intent-1", patchV2); err != nil {
		t.Fatal(err)
	}
	if _, err := pipe.Execute(ctx, baseReq); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("changing diff after approval must invalidate publish approval, got %v", err)
	}
	if err := st.SaveDiff(ctx, "run-intent-1", patchV1); err != nil {
		t.Fatal(err)
	}

	// 4. Exact approved intent succeeds cleanly.
	res, err := pipe.Execute(ctx, baseReq)
	if err != nil || res.IntentDigest != pubGate.Metadata["intent_digest"] {
		t.Fatalf("expected approved exact intent to succeed, got res=%+v err=%v", res, err)
	}

	// 5. Advancing target base_commit after approval invalidates prior approval (Decision 4).
	workClone := filepath.Join(t.TempDir(), "advance-base")
	if _, err := runIsolatedGitCmd(ctx, "", nil, "clone", "-q", bare, workClone); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workClone, "README.md"), []byte("# advanced base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(ctx, workClone, nil, "add", "README.md"); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(ctx, workClone, nil, "-c", "user.name=t", "-c", "user.email=t@local", "commit", "-q", "-m", "advance main"); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(ctx, workClone, nil, "push", "-q", "origin", "main"); err != nil {
		t.Fatal(err)
	}
	if _, err := pipe.Execute(ctx, baseReq); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("advancing base_commit after approval must invalidate approval, got %v", err)
	}
}

func TestPublishPipelineConcurrentChorePacingAtomic(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	bare := initSeededOriginRepo(t)
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	goodPatch := []byte("diff --git a/internal/app/app.go b/internal/app/app.go\n--- a/internal/app/app.go\n+++ b/internal/app/app.go\n@@ -1 +1,2 @@\n package app\n+// race-test\n")
	const racers = 6
	for i := 0; i < racers; i++ {
		seedRunAndDiff(t, st, "run-race-"+string(rune('a'+i)), domain.RunModeChore, domain.RunStatusSucceeded, bare, goodPatch)
	}

	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	pipe := &PublishPipeline{
		Store: st,
		Publisher: &GitLocalPublisher{
			RecordsDir: t.TempDir(),
			Backstop:   security.NewSecretBackstop(),
		},
		Verifier: &isolatedTestRunner{},
		Now:      func() time.Time { return now },
	}

	startCh := make(chan struct{})
	var succeeded atomic.Int32
	var blocked atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		runID := "run-race-" + string(rune('a'+i))
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			<-startCh
			_, execErr := pipe.Execute(ctx, PublishRequest{
				RunID:        id,
				Remote:       bare,
				Branch:       "oap/" + id,
				Channel:      "shared-chore-channel",
				AllowedPaths: []string{"internal/**"},
				PacingBudget: &domain.PacingBudget{MaxOutboundPerChannelHour: 1},
				Draft:        true,
			})
			switch {
			case execErr == nil:
				succeeded.Add(1)
			case errors.Is(execErr, security.ErrGateBlocked):
				blocked.Add(1)
			default:
				t.Errorf("unexpected error for %s: %v", id, execErr)
			}
		}(runID)
	}
	close(startCh)
	wg.Wait()

	if succeeded.Load() != 1 || blocked.Load() != racers-1 {
		t.Fatalf("atomic chore pacing budget=1 must admit exactly 1 of %d racers; succeeded=%d blocked=%d", racers, succeeded.Load(), blocked.Load())
	}
}

func TestPublishVerifyDetectsSecretBeyond1MiBOutput(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	bare := initSeededOriginRepo(t)
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	patch := []byte("diff --git a/internal/app/app.go b/internal/app/app.go\n--- a/internal/app/app.go\n+++ b/internal/app/app.go\n@@ -1 +1,2 @@\n package app\n+// over-1mb-verify\n")
	seedRunAndDiff(t, st, "run-verify-big", domain.RunModeCraft, domain.RunStatusSucceeded, bare, patch)

	pipe := &PublishPipeline{
		Store: st,
		Publisher: &GitLocalPublisher{
			RecordsDir: t.TempDir(),
			Backstop:   security.NewSecretBackstop(),
		},
		Now: func() time.Time { return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC) },
	}
	// Synthesize realistic-length GitHub token strictly at runtime AFTER >1 MiB of benign output.
	verifyCmd := `python3 -c 'import sys; sys.stdout.write("ok\n" * 400000); sys.stdout.write("ghp_" + "Ab12Cd34Ef" * 4 + "\n")'`
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:         "run-verify-big",
		Remote:        bare,
		Branch:        "oap/verify-big",
		VerifyRunner:  "direct",
		VerifyCommand: verifyCmd,
		Draft:         true,
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for secret emitted after 1 MiB of verify output, got %v", err)
	}
}

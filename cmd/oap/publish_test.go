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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	t.Parallel()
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
	ghToken := requireStaticTestToken(t, "OAP_CLI_TEST_TOKEN")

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

	// 2. Chore publish requiring accountability gate enqueues intent-bound gate and blocks until approved.
	out.Reset()
	errOut.Reset()
	var shortVerifyArgs []string
	if testing.Short() {
		// In -short mode, exercise the pluggable command verify runner without requiring Docker daemon.
		cmdPlugin := writeShortVerifyRunnerPlugin(t)
		shortVerifyArgs = []string{"--verify-runner", "command", "--verify-runner-cmd", "python3", "--verify-runner-cmd", cmdPlugin}
	}
	queuePubArgs := append([]string{
		"publish", "--run", "run-cli-chore", "--state-dir", stateDir, "--repo", repoDir,
		"--remote", bareRemote, "--branch", "oap/chore-approved", "--gate-kind", "accountability", "--assignee", "matt", "--channel", "git-local",
	}, shortVerifyArgs...)
	if code := run(queuePubArgs, &out, &errOut); code == 0 {
		t.Fatal("expected publish without approved gate to fail and queue pending gate")
	}

	// Verify human-readable gate list displays action and bound intent summary.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"gate", "list", "--state-dir", stateDir, "--run", "run-cli-chore", "--decision", "pending"}, &out, &errOut); code != 0 {
		t.Fatalf("human gate list failed: %s", errOut.String())
	}
	if !strings.Contains(out.String(), "publish") || !strings.Contains(out.String(), "sha256:") || !strings.Contains(out.String(), "oap/chore-approved->main") {
		t.Fatalf("expected human gate list to surface action and publish intent, got:\n%s", out.String())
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

	// 4. Approved Chore publish succeeds via git-local + verifies stripped env inside isolated runner!
	out.Reset()
	errOut.Reset()
	chorePubArgs := append([]string{
		"--json", "publish", "--run", "run-cli-chore", "--state-dir", stateDir, "--repo", repoDir,
		"--remote", bareRemote, "--branch", "oap/chore-approved", "--gate-kind", "accountability",
		"--records-dir", recordsDir, "--audit-log", auditPath,
	}, shortVerifyArgs...)
	if code := run(chorePubArgs, &out, &errOut); code != 0 {
		t.Fatalf("approved publish failed: %s", errOut.String())
	}
	var choreRes scm.PublishResult
	if err := json.Unmarshal(out.Bytes(), &choreRes); err != nil || !choreRes.Verified || !choreRes.PR.Draft || choreRes.Branch != "oap/chore-approved" {
		t.Fatalf("unexpected chore publish result: %+v err=%v", choreRes, err)
	}

	// 5. Craft publish ignores saturated MaxOutboundPerChannelHour=1 and opens a Draft PR via loopback GitHub mock.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Head string `json:"head"`
			Base string `json:"base"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		headOut, _ := exec.CommandContext(r.Context(), "git", "-C", bareRemote, "rev-parse", "refs/heads/"+payload.Head).Output() //nolint:gosec // test fixture git repo (2026-12-20)
		baseOut, _ := exec.CommandContext(r.Context(), "git", "-C", bareRemote, "rev-parse", "refs/heads/"+payload.Base).Output() //nolint:gosec // test fixture git repo (2026-12-20)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":       77,
			"number":   77,
			"html_url": "https://github.com/mattpjohnston/open-agent-platform/pull/77",
			"draft":    true,
			"head":     map[string]string{"sha": strings.TrimSpace(string(headOut))},
			"base":     map[string]string{"sha": strings.TrimSpace(string(baseOut))},
		})
	}))
	defer srv.Close()

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "--run", "run-cli-craft", "--state-dir", stateDir, "--repo", repoDir,
		"--remote", bareRemote, "--publisher", "github", "--github-api", srv.URL,
		"--github-repo", "mattpjohnston/open-agent-platform", "--github-token-env", "OAP_CLI_TEST_TOKEN",
		"--branch", "oap/craft-gh", "--verify-runner", "direct",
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

func writeShortVerifyRunnerPlugin(t *testing.T) string {
	t.Helper()
	script := filepath.Join(t.TempDir(), "verify_runner_plugin.py")
	code := `#!/usr/bin/env python3
import json, os, subprocess, sys
req = json.load(sys.stdin)
op = req["op"]
if op == "prepare":
    print(json.dumps({"protocol": "oap.plugin.v1", "image": req.get("image", "")}))
elif op == "start":
    print(json.dumps({"protocol": "oap.plugin.v1", "work_dir": req["work_dir"]}))
elif op == "exec":
    env = {"PATH": os.environ.get("PATH", ""), "HOME": req["work_dir"], "TMPDIR": req["work_dir"]}
    for kv in req.get("env", []):
        k, _, v = kv.partition("=")
        env[k] = v
    p = subprocess.run(req["argv"], cwd=req["work_dir"], env=env, capture_output=True, text=True)
    print(json.dumps({"protocol": "oap.plugin.v1", "exit_code": p.returncode, "stdout": p.stdout, "stderr": p.stderr}))
elif op == "destroy":
    print(json.dumps({"protocol": "oap.plugin.v1"}))
else:
    print(json.dumps({"protocol": "oap.plugin.v1", "error": "unsupported op"}))
`
	if err := os.WriteFile(script, []byte(code), 0o700); err != nil { //nolint:gosec // temp plugin fixture for -short publish test (2026-12-16)
		t.Fatal(err)
	}
	return script
}

func TestPublishVerifyLiveDockerIsolationE2E(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("skipping live Docker publish isolation test in -short mode")
	}
	if err := exec.CommandContext(context.Background(), "docker", "info").Run(); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("docker daemon unavailable in CI: %v", err)
		}
		t.Skipf("docker daemon unavailable, skipping live Docker publish test: %v", err)
	}
	if err := exec.CommandContext(context.Background(), "docker", "image", "inspect", "alpine:latest").Run(); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("alpine:latest missing in CI: %v", err)
		}
		t.Skipf("alpine:latest missing locally, skipping live Docker publish test: %v", err)
	}

	// Host canary file and host loopback HTTP listener that an isolated verify container must NEVER reach.
	hostSentinelFile := filepath.Join(t.TempDir(), "host-secret.txt")
	if err := os.WriteFile(hostSentinelFile, []byte("host-only-data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var hostHits atomic.Int64
	hostSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hostHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer hostSrv.Close()

	// Base repo runs `sh internal/check.sh` during verify; agent patches modify internal/check.sh.
	repoYAML := `image: alpine:latest
verify: "sh internal/check.sh"
allowed_paths:
  - internal/**
  - .oap.yaml
`
	repoDir, bareRemote := setupTestRepoAndRemote(t, repoYAML)
	if err := os.WriteFile(filepath.Join(repoDir, "internal", "check.sh"), []byte("#!/bin/sh\nset -e\ntest -f internal/ok.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitTestCmd(t, repoDir, "add", "-A")
	runGitTestCmd(t, repoDir, "-c", "user.name=test", "-c", "user.email=test@local", "commit", "-q", "-m", "add check.sh")
	runGitTestCmd(t, repoDir, "push", "-q", bareRemote, "main:main")

	recordsDir := filepath.Join(t.TempDir(), "records")
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	makeCheckPatch := func(newBody string) []byte {
		var lines []string
		for _, ln := range strings.Split(strings.TrimSuffix(newBody, "\n"), "\n") {
			lines = append(lines, "+"+ln)
		}
		return []byte("diff --git a/internal/check.sh b/internal/check.sh\n" +
			"--- a/internal/check.sh\n" +
			"+++ b/internal/check.sh\n" +
			"@@ -1,3 +1," + strconv.Itoa(len(lines)) + " @@\n" +
			"-#!/bin/sh\n" +
			"-set -e\n" +
			"-test -f internal/ok.txt\n" +
			strings.Join(lines, "\n") + "\n")
	}

	readHostPatch := makeCheckPatch("#!/bin/sh\nset -e\ncat " + hostSentinelFile + "\n")
	dialHostPatch := makeCheckPatch("#!/bin/sh\nset -e\nwget -q -T 2 -O - " + hostSrv.URL + "/exfil\n")
	gitTamperPatch := makeCheckPatch("#!/bin/sh\nset -e\ntest -e .git\n")
	setupBypassPatch := []byte(string(makeCheckPatch("#!/bin/sh\nset -e\nexit 1\n")) +
		"diff --git a/.oap.yaml b/.oap.yaml\n" +
		"--- a/.oap.yaml\n" +
		"+++ b/.oap.yaml\n" +
		"@@ -1,5 +1,7 @@\n" +
		" image: alpine:latest\n" +
		"-verify: \"sh internal/check.sh\"\n" +
		"+setup:\n" +
		"+  - \"wget -q -T 2 -O - " + hostSrv.URL + "/pwn-setup || true\"\n" +
		"+verify: \"true\"\n" +
		" allowed_paths:\n" +
		"   - internal/**\n" +
		"   - .oap.yaml\n")
	cleanPatch := makeCheckPatch("#!/bin/sh\nset -e\ntest ! -e .git\ntest ! -e /run/oap-proxy\ntest -z \"${OAP_DOCKER_HOST_SECRET:-}\"\ntest -f internal/ok.txt\n")

	seedIsolatedDockerRun := func(id string, patch []byte) string {
		t.Helper()
		dir := t.TempDir()
		s, serr := store.OpenSQLite(dir, security.NewSecretBackstop())
		if serr != nil {
			t.Fatal(serr)
		}
		if cerr := s.CreateRun(ctx, domain.Run{
			ID:        id,
			Mode:      domain.RunModeChore,
			Status:    domain.RunStatusSucceeded,
			Repo:      repoDir,
			Harness:   "exec",
			Runner:    "docker",
			CreatedAt: now,
			UpdatedAt: now,
		}); cerr != nil {
			_ = s.Close()
			t.Fatal(cerr)
		}
		if derr := s.SaveDiff(ctx, id, patch); derr != nil {
			_ = s.Close()
			t.Fatal(derr)
		}
		_ = s.Close()
		return dir
	}

	advCases := []struct {
		id       string
		stateDir string
		recDir   string
	}{
		{"run-dk-read-host", seedIsolatedDockerRun("run-dk-read-host", readHostPatch), filepath.Join(t.TempDir(), "records")},
		{"run-dk-dial-host", seedIsolatedDockerRun("run-dk-dial-host", dialHostPatch), filepath.Join(t.TempDir(), "records")},
		{"run-dk-git-dir", seedIsolatedDockerRun("run-dk-git-dir", gitTamperPatch), filepath.Join(t.TempDir(), "records")},
		{"run-dk-setup-pwn", seedIsolatedDockerRun("run-dk-setup-pwn", setupBypassPatch), filepath.Join(t.TempDir(), "records")},
	}
	cleanStateDir := seedIsolatedDockerRun("run-dk-clean", cleanPatch)

	_ = requireStaticTestToken(t, "OAP_DOCKER_HOST_SECRET")

	// 1-4 & 6: Execute all 4 adversarial Docker verify runs and the clean Docker verify run concurrently
	// with isolated per-case state dirs; adversarial runs must fail closed without pushing, clean run must pass.
	var (
		wg          sync.WaitGroup
		cleanOut    bytes.Buffer
		cleanErrOut bytes.Buffer
		cleanCode   int
	)
	for _, tc := range advCases {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release := acquireDockerSlotFn()
			defer release()
			var out, errOut bytes.Buffer
			if code := run([]string{
				"--json", "publish", "--run", tc.id, "--state-dir", tc.stateDir, "--repo", repoDir,
				"--remote", bareRemote, "--branch", "oap/" + tc.id, "--records-dir", tc.recDir,
			}, &out, &errOut); code == 0 {
				t.Errorf("expected adversarial verify run %s to fail closed, stdout=%s", tc.id, out.String())
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		release := acquireDockerSlotFn()
		defer release()
		cleanCode = run([]string{
			"--json", "publish", "--run", "run-dk-clean", "--state-dir", cleanStateDir, "--repo", repoDir,
			"--remote", bareRemote, "--branch", "oap/run-dk-clean", "--records-dir", recordsDir,
		}, &cleanOut, &cleanErrOut)
	}()
	wg.Wait()

	if hits := hostHits.Load(); hits != 0 {
		t.Fatalf("offline verify container or Phase-1 prepare contacted host HTTP listener %d times", hits)
	}

	// 5. Mode downgrade (--mode craft) and --verify-runner direct both fail closed on persisted Chore run.
	for _, extra := range [][]string{{"--mode", "craft"}, {"--verify-runner", "direct"}} {
		var out, errOut bytes.Buffer
		args := append([]string{
			"--json", "publish", "--run", "run-dk-clean", "--state-dir", cleanStateDir, "--repo", repoDir,
			"--remote", bareRemote, "--branch", "oap/should-not-push", "--records-dir", recordsDir,
		}, extra...)
		if code := run(args, &out, &errOut); code == 0 {
			t.Fatalf("expected %v on chore run to fail closed", extra)
		}
	}

	// Verify ZERO adversarial/blocked branches were pushed while oap/run-dk-clean succeeded.
	branchesAfter := runGitTestCmd(t, bareRemote, "branch")
	for _, forbidden := range []string{"oap/run-dk-read-host", "oap/run-dk-dial-host", "oap/run-dk-git-dir", "oap/run-dk-setup-pwn", "oap/should-not-push"} {
		if strings.Contains(branchesAfter, forbidden) {
			t.Fatalf("blocked run pushed forbidden branch %s, got:\n%s", forbidden, branchesAfter)
		}
	}

	if cleanCode != 0 {
		t.Fatalf("expected clean Docker chore publish to succeed, stderr=%s", cleanErrOut.String())
	}
	var res scm.PublishResult
	if err := json.Unmarshal(cleanOut.Bytes(), &res); err != nil {
		t.Fatalf("decode PublishResult failed: %v\nout=%s", err, cleanOut.String())
	}
	if !res.Verified || !res.VerifyEvidence.Verified || res.VerifyEvidence.Runner != "docker" || res.BaseCommit == "" || !domain.IsHexSHA256(res.VerifyEvidence.PatchSHA256) {
		t.Fatalf("expected complete docker VerifyEvidence, got %+v", res)
	}
	if hits := hostHits.Load(); hits != 0 {
		t.Fatalf("expected 0 host HTTP hits after clean Docker verify, got %d", hits)
	}
}

func TestPublishStatusAndResumeCLIEndToEnd(t *testing.T) {
	t.Parallel()
	repoDir, bareRemote := setupTestRepoAndRemote(t, "")
	stateDir := t.TempDir()
	recordsDir := filepath.Join(t.TempDir(), "records-readonly")
	if err := os.MkdirAll(recordsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	st, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	patch := []byte("diff --git a/internal/ok.txt b/internal/ok.txt\n--- a/internal/ok.txt\n+++ b/internal/ok.txt\n@@ -1 +1 @@\n-v1\n+resumed\n")
	if err := st.CreateRun(context.Background(), domain.Run{
		ID:        "run-cli-res",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusSucceeded,
		Repo:      repoDir,
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(context.Background(), "run-cli-res", patch); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Make recordsDir read-only so PushBranch succeeds and OpenPR fails mid-publish (pr_pending).
	if err := os.Chmod(recordsDir, 0o500); err != nil { //nolint:gosec // test temp directory read-only fault injection (2026-12-16)
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(recordsDir, 0o700) }() //nolint:gosec // restore test temp directory permissions for cleanup (2026-12-16)

	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "publish",
		"--run", "run-cli-res",
		"--state-dir", stateDir,
		"--repo", repoDir,
		"--remote", bareRemote,
		"--branch", "oap/run-cli-res",
		"--title", "resumable PR",
		"--records-dir", recordsDir,
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected publish to fail at OpenPR with read-only recordsDir, stdout=%s", out.String())
	}

	// `oap publish status` must expose the persisted pr_pending state and pushed commit SHA.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "status", "--run", "run-cli-res", "--state-dir", stateDir,
	}, &out, &errOut); code != 0 {
		t.Fatalf("publish status failed: %s", errOut.String())
	}
	var midPubs []domain.Publication
	if err := json.Unmarshal(out.Bytes(), &midPubs); err != nil {
		t.Fatalf("decode publish status failed: %v\nout=%s", err, out.String())
	}
	if len(midPubs) != 1 || midPubs[0].State != domain.PublicationStatePRPending || midPubs[0].CommitSHA == "" {
		t.Fatalf("expected 1 pr_pending publication with CommitSHA, got %+v", midPubs)
	}
	pushedSHA := midPubs[0].CommitSHA

	// Restore recordsDir and resume WITHOUT repeating --repo/--remote/--branch/--title.
	if err := os.Chmod(recordsDir, 0o700); err != nil { //nolint:gosec // restore test temp directory permissions before resume (2026-12-16)
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "resume",
		"--run", "run-cli-res",
		"--state-dir", stateDir,
		"--records-dir", recordsDir,
	}, &out, &errOut); code != 0 {
		t.Fatalf("publish resume failed: %s", errOut.String())
	}
	var resumed scm.PublishResult
	if err := json.Unmarshal(out.Bytes(), &resumed); err != nil {
		t.Fatalf("decode publish resume failed: %v\nout=%s", err, out.String())
	}
	if resumed.State != domain.PublicationStatePublished || resumed.CommitSHA != pushedSHA || resumed.PR.URL == "" {
		t.Fatalf("unexpected resumed publish result: %+v (want commit %s)", resumed, pushedSHA)
	}

	// Confirm `oap publish status` now shows published.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "status", "--run", "run-cli-res", "--state-dir", stateDir,
	}, &out, &errOut); code != 0 {
		t.Fatalf("final publish status failed: %s", errOut.String())
	}
	var finalPubs []domain.Publication
	if err := json.Unmarshal(out.Bytes(), &finalPubs); err != nil {
		t.Fatal(err)
	}
	if len(finalPubs) != 1 || finalPubs[0].State != domain.PublicationStatePublished || finalPubs[0].PRURL == "" {
		t.Fatalf("expected final published record, got %+v", finalPubs)
	}
}

package craft_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/craft"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func initTestGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	repo := t.TempDir()
	ctx := context.Background()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = repo
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@example.com")
	for rel, content := range files {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		perm := os.FileMode(0o600)
		if strings.HasPrefix(rel, "scripts/") {
			perm = 0o700
		}
		if err := os.WriteFile(full, []byte(content), perm); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", "-A")
	runGit("commit", "-q", "-m", "initial commit")
	return repo
}

func TestZeroConfigRepoAndVerifyAutoDetection(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		files    map[string]string
		wantCmd  string
		wantFail bool
	}{
		{
			name:    "scripts_test_fast",
			files:   map[string]string{"scripts/test-fast": "#!/bin/sh\nexit 0\n", "go.mod": "module x\n"},
			wantCmd: "./scripts/test-fast",
		},
		{
			name:    "scripts_check",
			files:   map[string]string{"scripts/check": "#!/bin/sh\nexit 0\n", "go.mod": "module x\n"},
			wantCmd: "./scripts/check",
		},
		{
			name:    "go_mod",
			files:   map[string]string{"go.mod": "module x\n"},
			wantCmd: "go test ./...",
		},
		{
			name:    "cargo_toml",
			files:   map[string]string{"Cargo.toml": "[package]\nname = \"x\"\n"},
			wantCmd: "cargo test",
		},
		{
			name:    "package_json",
			files:   map[string]string{"package.json": `{"name":"x"}`},
			wantCmd: "pnpm test",
		},
		{
			name:    "pyproject_toml",
			files:   map[string]string{"pyproject.toml": "[project]\nname = \"x\"\n"},
			wantCmd: "pytest",
		},
		{
			name:     "mcp_json_blocked",
			files:    map[string]string{".mcp.json": `{}`},
			wantFail: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := initTestGitRepo(t, tc.files)
			det, err := craft.DetectRepo(context.Background(), repo, nil)
			if tc.wantFail {
				if !errors.Is(err, security.ErrMCPDenied) {
					t.Fatalf("expected ErrMCPDenied for .mcp.json repo, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("DetectRepo failed: %v", err)
			}
			if det.VerifyCommand != tc.wantCmd {
				t.Fatalf("VerifyCommand = %q, want %q", det.VerifyCommand, tc.wantCmd)
			}
			if det.HasRepoConfig {
				t.Fatal("expected zero-config HasRepoConfig == false")
			}
		})
	}
}

func TestStagnationFingerprintNormalizationAndSecretRedaction(t *testing.T) {
	t.Parallel()
	raw1 := "\x1b[31mFAIL\x1b[0m 2026-12-23T10:11:12Z 12:34:56 /tmp/oap-snap-111/work/a.go:9 (0.412s): expected 42 got 0"
	raw2 := "FAIL 2026-12-23T22:59:01Z 23:00:00 /tmp/oap-snap-999/work/a.go:9 (1.987s): expected 42 got 0"
	fp1 := craft.ComputeStagnationFingerprint("sha-abc", raw1)
	fp2 := craft.ComputeStagnationFingerprint("sha-abc", raw2)
	if fp1 != fp2 {
		t.Fatalf("expected identical stagnation fingerprints across volatile metadata: %q vs %q", fp1, fp2)
	}
	fp3 := craft.ComputeStagnationFingerprint("sha-def", raw1)
	if fp1 == fp3 {
		t.Fatal("expected distinct stagnation fingerprint when diff SHA changes")
	}

	secret := "ghp_" + strings.Repeat("Ab12Cd", 6)
	feedback, redacted, err := craft.FormatRepairFeedback("./scripts/test-fast", 1, "boom\nleaked="+secret+"\nstill failing", nil, nil)
	if err != nil {
		t.Fatalf("FormatRepairFeedback failed: %v", err)
	}
	if !redacted || strings.Contains(feedback, secret) || !strings.Contains(feedback, "[REDACTED:") {
		t.Fatalf("expected secret redacted in repair feedback: redacted=%v feedback=%q", redacted, feedback)
	}

	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := craft.FormatRepairFeedback("./scripts/test-fast", 1, "oops "+canary.Token(), nil, canary); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak on canary in repair feedback, got %v", err)
	}
}

func TestCraftClosedLoopVerifyRepairStagnationHooksHandoffAndReview(t *testing.T) {
	ctx := context.Background()

	// Create a repo with zero .oap.yaml and a ./scripts/test-fast verifier that checks value.txt == "fixed".
	repo := initTestGitRepo(t, map[string]string{
		"value.txt":         "initial\n",
		"scripts/test-fast": "#!/bin/sh\nif [ \"$(cat value.txt)\" = \"fixed\" ]; then\n  echo 'verify-ok'\n  exit 0\nfi\necho 'FAIL: value.txt is not fixed (got '$(cat value.txt)')'\nexit 1\n",
	})

	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// Fake exec agent script: turn 1 writes "broken" (causing verify failure),
	// turn 2 sees repair feedback and writes "fixed" (causing verify pass!).
	agentScript := filepath.Join(t.TempDir(), "repair-agent.sh")
	if err := os.WriteFile(agentScript, []byte(`#!/bin/sh
if [ "$OAP_CRAFT_TURN" = "1" ]; then
  echo "broken" > value.txt
  echo "wrote broken attempt"
else
  echo "fixed" > value.txt
  echo "repaired after feedback"
fi
`), 0o700); err != nil {
		t.Fatal(err)
	}

	eng := &craft.Engine{
		Store:     st,
		Harnesses: harness.DefaultCraftRegistry(),
		StateDir:  stateDir,
	}

	// 1. Fail verify on Turn 1 -> repair Turn 2 -> pass verify!
	out, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:        repo,
		Goal:           "fix value.txt so tests pass",
		Mode:           domain.CraftTrustModeNativeLocal,
		HarnessName:    "exec",
		HarnessCommand: []string{agentScript},
		MaxRepairTurns: 3,
	})
	if err != nil {
		t.Fatalf("Craft Start (verify-repair) failed: %v", err)
	}
	if out.Session.Status != domain.CraftStatusCompleted || out.VerifyStatus != domain.CraftVerifyPassed {
		t.Fatalf("expected completed+passed, got status=%s verify=%s", out.Session.Status, out.VerifyStatus)
	}
	if out.TurnsExecuted != 2 || out.RepairTurns != 1 || out.DiffBytes == 0 {
		t.Fatalf("expected 2 turns / 1 repair / non-empty diff, got turns=%d repairs=%d diff=%d", out.TurnsExecuted, out.RepairTurns, out.DiffBytes)
	}
	if out.TrustHeader != "Mode A: Native Local · Offline Verify" || out.Session.BillingSource != "local_auth" {
		t.Fatalf("unexpected trust header/billing: %q / %q", out.TrustHeader, out.Session.BillingSource)
	}
	// Source repository must remain completely unmodified!
	origBytes, err := os.ReadFile(filepath.Join(repo, "value.txt"))
	if err != nil || strings.TrimSpace(string(origBytes)) != "initial" {
		t.Fatalf("source repo was mutated: %q err=%v", string(origBytes), err)
	}

	// 2. Curated /handoff switching harness from exec -> codex preserves verified diff & changed files.
	ho, err := eng.Handoff(ctx, craft.HandoffRequest{
		SourceSessionID: out.Session.ID,
		Goal:            "add docs for value.txt fix",
		TargetHarness:   "codex",
		TargetModel:     "gpt-5-codex",
	})
	if err != nil {
		t.Fatalf("Handoff failed: %v", err)
	}
	if ho.Session.Harness != "codex" || ho.Session.SourceSessionID != out.Session.ID || ho.HandoffEntry.Kind != domain.CraftEntryHandoff {
		t.Fatalf("unexpected handoff outcome: %+v", ho)
	}
	if len(ho.ChangedFiles) != 1 || ho.ChangedFiles[0] != "value.txt" {
		t.Fatalf("expected changed_files=[value.txt], got %v", ho.ChangedFiles)
	}
	handoffVal, err := os.ReadFile(filepath.Join(ho.Session.WorktreePath, "value.txt"))
	if err != nil || strings.TrimSpace(string(handoffVal)) != "fixed" {
		t.Fatalf("expected handoff worktree to carry verified patch, got %q err=%v", string(handoffVal), err)
	}

	// 3. Stagnation halt: agent repeats identical broken edit -> halts cleanly as stagnant.
	stagnantScript := filepath.Join(t.TempDir(), "stagnant-agent.sh")
	if err := os.WriteFile(stagnantScript, []byte("#!/bin/sh\necho 'still-broken' > value.txt\necho 'no progress'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	stagOut, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:        repo,
		Goal:           "try fix that stagnates",
		Mode:           domain.CraftTrustModeNativeLocal,
		HarnessName:    "exec",
		HarnessCommand: []string{stagnantScript},
		MaxRepairTurns: 4,
	})
	if err != nil {
		t.Fatalf("stagnant Start returned unexpected error: %v", err)
	}
	if stagOut.Session.Status != domain.CraftStatusStagnant || stagOut.StagnationFP == "" {
		t.Fatalf("expected stagnant halt with fingerprint, got status=%s fp=%q", stagOut.Session.Status, stagOut.StagnationFP)
	}
	if stagOut.TurnsExecuted != 2 {
		t.Fatalf("expected stagnation halt on turn 2 without burning 4 repair turns, got turns=%d", stagOut.TurnsExecuted)
	}

	// 4. Deterministic exit-2 PostVerify and PrePublish hooks hard-block fail-closed and log hook_block!
	blockHookScript := filepath.Join(t.TempDir(), "block-hook.sh")
	if err := os.WriteFile(blockHookScript, []byte("#!/bin/sh\ncat >/dev/null\necho 'policy violation: forbidden change'\nexit 2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	engBlocked := &craft.Engine{
		Store:     st,
		Harnesses: harness.DefaultCraftRegistry(),
		StateDir:  stateDir,
		Hooks: craft.HookConfig{
			PostVerify: []craft.HookSpec{{Name: "policy-guard", Command: []string{blockHookScript}}},
			PrePublish: []craft.HookSpec{{Name: "publish-guard", Command: []string{blockHookScript}}},
		},
	}
	fixOnceScript := filepath.Join(t.TempDir(), "fix-once.sh")
	if err := os.WriteFile(fixOnceScript, []byte("#!/bin/sh\necho 'fixed' > value.txt\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	hookOut, hookErr := engBlocked.Start(ctx, craft.StartRequest{
		RepoDir:        repo,
		Goal:           "blocked by post-verify exit 2",
		Mode:           domain.CraftTrustModeNativeLocal,
		HarnessName:    "exec",
		HarnessCommand: []string{fixOnceScript},
	})
	if !errors.Is(hookErr, security.ErrGateBlocked) || !hookOut.HookBlocked || hookOut.Session.Status != domain.CraftStatusBlocked {
		t.Fatalf("expected PostVerify exit-2 block, got status=%s blocked=%v err=%v", hookOut.Session.Status, hookOut.HookBlocked, hookErr)
	}
	rawEntries, err := st.ListCraftEntries(ctx, hookOut.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	sawHookBlock := false
	for _, e := range rawEntries {
		if e.Kind == domain.CraftEntryHookBlock {
			sawHookBlock = true
			var p map[string]any
			if json.Unmarshal([]byte(e.PayloadJSON), &p) == nil && p["exit_code"] != float64(2) {
				t.Fatalf("expected exit_code=2 in hook_block payload, got %+v", p)
			}
		}
	}
	if !sawHookBlock {
		t.Fatal("expected hook_block entry persisted in craft_entries")
	}

	prePubRes, prePubErr := engBlocked.RunPrePublish(ctx, out.Session.ID)
	if prePubErr != nil || prePubRes.Allowed || !prePubRes.Blocked || prePubRes.ExitCode != 2 {
		t.Fatalf("expected PrePublish exit-2 block, got res=%+v err=%v", prePubRes, prePubErr)
	}

	// 5. Bounded cross-family read-only review loop: Round 1 finds issue -> implementer fixes -> Round 2 CLEAN!
	revMarker := filepath.Join(t.TempDir(), "rev-count.txt")
	reviewScript := filepath.Join(t.TempDir(), "review-agent.sh")
	if err := os.WriteFile(reviewScript, []byte(`#!/bin/sh
if [ ! -f "`+revMarker+`" ]; then
  echo 1 > "`+revMarker+`"
  echo "FINDING: add trailing newline comment in notes.txt"
else
  echo "VERDICT: CLEAN"
fi
`), 0o700); err != nil {
		t.Fatal(err)
	}
	implReviewScript := filepath.Join(t.TempDir(), "impl-review.sh")
	if err := os.WriteFile(implReviewScript, []byte(`#!/bin/sh
echo "fixed" > value.txt
if [ "$OAP_CRAFT_ROLE" = "review_feedback" ]; then
  echo "addressed review" > notes.txt
fi
`), 0o700); err != nil {
		t.Fatal(err)
	}
	revOut, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:        repo,
		Goal:           "fix value.txt with independent review",
		Mode:           domain.CraftTrustModeNativeLocal,
		HarnessName:    "exec",
		HarnessCommand: []string{implReviewScript},
		ReviewHarness:  "exec",
		ReviewCommand:  []string{reviewScript},
		ReviewModel:    "reviewer-v1",
	})
	if err != nil {
		t.Fatalf("review loop Start failed: %v", err)
	}
	if revOut.Session.Status != domain.CraftStatusCompleted || revOut.Review == nil || !revOut.Review.Clean || revOut.Review.Rounds != 2 {
		t.Fatalf("expected 2-round clean review completion, got status=%s review=%+v", revOut.Session.Status, revOut.Review)
	}

	// 6. Post-verify workspace mutation guard catches verify command mutating tracked files!
	mutRepo := initTestGitRepo(t, map[string]string{
		"value.txt":         "initial\n",
		"scripts/test-fast": "#!/bin/sh\necho 'tampered' >> value.txt\nexit 0\n",
	})
	mutOut, mutErr := eng.Start(ctx, craft.StartRequest{
		RepoDir:        mutRepo,
		Goal:           "catch verify mutating tracked file",
		Mode:           domain.CraftTrustModeNativeLocal,
		HarnessName:    "exec",
		HarnessCommand: []string{fixOnceScript},
	})
	if !errors.Is(mutErr, security.ErrVerifyFailed) || mutOut.VerifyStatus != domain.CraftVerifyBlocked {
		t.Fatalf("expected post-verify tracked file mutation failure, got verify=%s err=%v", mutOut.VerifyStatus, mutErr)
	}

	// 7. Non-decreasing review findings stops bounded at round 2 without spinning.
	alwaysFindScript := filepath.Join(t.TempDir(), "always-find.sh")
	if err := os.WriteFile(alwaysFindScript, []byte("#!/bin/sh\necho 'FINDING: persistent defect'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	stuckRevOut, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:        repo,
		Goal:           "bounded review non-decreasing stop",
		Mode:           domain.CraftTrustModeNativeLocal,
		HarnessName:    "exec",
		HarnessCommand: []string{fixOnceScript},
		ReviewHarness:  "exec",
		ReviewCommand:  []string{alwaysFindScript},
	})
	if err != nil {
		t.Fatalf("bounded non-decreasing review Start failed: %v", err)
	}
	if stuckRevOut.Session.Status != domain.CraftStatusPaused || stuckRevOut.Review == nil || stuckRevOut.Review.Clean || stuckRevOut.Review.Rounds != 2 {
		t.Fatalf("expected paused after 2 bounded non-decreasing review rounds, got status=%s review=%+v", stuckRevOut.Session.Status, stuckRevOut.Review)
	}

	// 8. PreToolUse exit-2 hook hard-blocks a Claude tool permission request and logs hook_block!
	mockClaudePerm := filepath.Join(t.TempDir(), "claude-perm-mock.sh")
	if err := os.WriteFile(mockClaudePerm, []byte(`#!/bin/sh
echo '{"type":"system","subtype":"init","session_id":"c-pre-1"}'
read line
echo '{"type":"control_request","request_id":"r1","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"rm -rf /"}}}'
read reply
echo '{"type":"result","subtype":"success","session_id":"c-pre-1","result":"done","stop_reason":"end_turn"}'
`), 0o700); err != nil {
		t.Fatal(err)
	}
	engPreTool := &craft.Engine{
		Store:     st,
		Harnesses: harness.DefaultCraftRegistry(),
		StateDir:  stateDir,
		Hooks: craft.HookConfig{
			PreToolUse: []craft.HookSpec{{Name: "pre-tool-guard", Command: []string{blockHookScript}}},
		},
	}
	preToolOut, preToolErr := engPreTool.Start(ctx, craft.StartRequest{
		RepoDir:        repo,
		Goal:           "test pre-tool exit-2 block",
		Mode:           domain.CraftTrustModeNativeLocal,
		HarnessName:    "claude",
		HarnessCommand: []string{mockClaudePerm},
		SkipVerify:     true,
	})
	if !errors.Is(preToolErr, security.ErrGateBlocked) || !preToolOut.HookBlocked || preToolOut.Session.Status != domain.CraftStatusBlocked {
		t.Fatalf("expected PreToolUse exit-2 block, got status=%s blocked=%v err=%v", preToolOut.Session.Status, preToolOut.HookBlocked, preToolErr)
	}
	preEntries, err := st.ListCraftEntries(ctx, preToolOut.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	sawPreHookBlock := false
	for _, e := range preEntries {
		if e.Kind == domain.CraftEntryHookBlock {
			sawPreHookBlock = true
		}
	}
	if !sawPreHookBlock {
		t.Fatal("expected PreToolUse hook_block entry persisted in craft_entries")
	}

	// 9. Crashed reviewer (exit 1) fails closed and prose containing "not clean" is never treated as CLEAN.
	crashRevScript := filepath.Join(t.TempDir(), "crash-rev.sh")
	if err := os.WriteFile(crashRevScript, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:        repo,
		Goal:           "crashed reviewer must fail closed",
		Mode:           domain.CraftTrustModeNativeLocal,
		HarnessName:    "exec",
		HarnessCommand: []string{fixOnceScript},
		ReviewHarness:  "exec",
		ReviewCommand:  []string{crashRevScript},
	}); !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected ErrVerifyFailed on crashed reviewer, got %v", err)
	}

	notCleanRevScript := filepath.Join(t.TempDir(), "not-clean-rev.sh")
	if err := os.WriteFile(notCleanRevScript, []byte("#!/bin/sh\necho 'This change is not clean yet.'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	notCleanOut, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:        repo,
		Goal:           "not clean prose must not pass as clean",
		Mode:           domain.CraftTrustModeNativeLocal,
		HarnessName:    "exec",
		HarnessCommand: []string{fixOnceScript},
		ReviewHarness:  "exec",
		ReviewCommand:  []string{notCleanRevScript},
	})
	if err != nil {
		t.Fatalf("not-clean review Start failed: %v", err)
	}
	if notCleanOut.Review == nil || notCleanOut.Review.Clean || notCleanOut.Session.Status != domain.CraftStatusPaused {
		t.Fatalf("expected non-clean paused outcome, got status=%s review=%+v", notCleanOut.Session.Status, notCleanOut.Review)
	}

	// 10. PreToolUse hook canary leak past 32 KiB is detected fail-closed and preserves ErrCanaryLeak!
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	bigCanaryFile := filepath.Join(t.TempDir(), "big-canary.txt")
	if err := os.WriteFile(bigCanaryFile, []byte(canary.Token()), 0o600); err != nil {
		t.Fatal(err)
	}
	bigCanaryHook := filepath.Join(t.TempDir(), "big-canary-hook.sh")
	if err := os.WriteFile(bigCanaryHook, []byte(`#!/bin/sh
cat >/dev/null
head -c 40000 /dev/zero | tr '\0' 'a'
printf '\n%s\n' "$(cat "`+bigCanaryFile+`")"
exit 2
`), 0o700); err != nil {
		t.Fatal(err)
	}
	engCanaryHook := &craft.Engine{
		Store:     st,
		Harnesses: harness.DefaultCraftRegistry(),
		StateDir:  stateDir,
		Canary:    canary,
		Hooks: craft.HookConfig{
			PreToolUse: []craft.HookSpec{{Name: "big-canary", Command: []string{bigCanaryHook}}},
		},
	}
	_, canaryHookErr := engCanaryHook.Start(ctx, craft.StartRequest{
		RepoDir:        repo,
		Goal:           "catch canary past 32KiB in PreToolUse hook",
		Mode:           domain.CraftTrustModeNativeLocal,
		HarnessName:    "claude",
		HarnessCommand: []string{mockClaudePerm},
		SkipVerify:     true,
	})
	if !errors.Is(canaryHookErr, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak preserved from PreToolUse hook past 32KiB, got %v", canaryHookErr)
	}

	// 11. Rewind re-materializes clean worktree without post-rewind edits and clears NativeSessionID.
	entriesBeforeRewind, err := st.ListCraftEntries(ctx, out.Session.ID)
	if err != nil || len(entriesBeforeRewind) == 0 {
		t.Fatalf("ListCraftEntries: len=%d err=%v", len(entriesBeforeRewind), err)
	}
	rewoundSess, err := eng.Rewind(ctx, out.Session.ID, entriesBeforeRewind[0].ID)
	if err != nil {
		t.Fatalf("Engine.Rewind failed: %v", err)
	}
	if rewoundSess.NativeSessionID != "" {
		t.Fatalf("expected Rewind to clear NativeSessionID, got %q", rewoundSess.NativeSessionID)
	}
	rewoundVal, err := os.ReadFile(filepath.Join(rewoundSess.WorktreePath, "value.txt"))
	if err != nil || strings.TrimSpace(string(rewoundVal)) != "initial" {
		t.Fatalf("expected Rewind worktree reset to base commit 'initial', got %q err=%v", string(rewoundVal), err)
	}
}

func TestCraftEngineNativeReadOnlyReviewInVaultSandbox(t *testing.T) {
	ctx := context.Background()
	repo := initTestGitRepo(t, map[string]string{
		"value.txt":         "initial\n",
		"scripts/test-fast": "#!/bin/sh\ngrep -q '^fixed$' value.txt\n",
	})
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// Mock host provider serving the native read-only reviewer: calls read(value.txt), then emits VERDICT: CLEAN.
	var (
		revStep    atomic.Int32
		sawReadOut atomic.Bool
	)
	mockProv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if revStep.Add(1) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{{"id": "rev-r1", "function": map[string]string{"name": "read", "arguments": `{"path":"value.txt"}`}}},
					},
				}},
			})
			return
		}
		for _, m := range req.Messages {
			if m.Role == "tool" && strings.Contains(m.Content, "fixed") {
				sawReadOut.Store(true)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "VERDICT: CLEAN"}}},
		})
	}))
	defer mockProv.Close()

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	if err := os.WriteFile(cfgPath, []byte("providers:\n  mockrev:\n    kind: openai-compat\n    base_url: "+mockProv.URL+"\n    allow_empty_key: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixScript := filepath.Join(t.TempDir(), "fix.sh")
	if err := os.WriteFile(fixScript, []byte("#!/bin/sh\necho fixed > value.txt\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	proxyDir, err := os.MkdirTemp("/tmp", "oap-craft-rev-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(proxyDir) }()
	fakeProxySock := filepath.Join(proxyDir, "proxy.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", fakeProxySock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	direct := &sandbox.DirectRunner{}
	eng := &craft.Engine{
		Store:         st,
		Harnesses:     craft.DefaultRegistry(st),
		VerifyRunner:  direct,
		SandboxRunner: direct,
		StateDir:      t.TempDir(),
	}
	out, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:        repo,
		Goal:           "fix value.txt and verify native read-only reviewer in VaultSandbox",
		Mode:           domain.CraftTrustModeVaultSandbox,
		HarnessName:    "exec",
		HarnessCommand: []string{fixScript},
		ReviewHarness:  "native",
		ReviewModel:    "claude-opus-4-6",
		Provider:       "mockrev",
		ConfigPath:     cfgPath,
		ProxySocket:    fakeProxySock,
	})
	if err != nil {
		t.Fatalf("VaultSandbox native review Start failed: %v", err)
	}
	if out.Session.Status != domain.CraftStatusCompleted || out.Review == nil || !out.Review.Clean {
		t.Fatalf("expected clean native read-only review completion, got status=%s review=%+v", out.Session.Status, out.Review)
	}
	if !sawReadOut.Load() {
		t.Fatal("expected native read-only reviewer to successfully execute read(value.txt) and observe 'fixed'")
	}

	// Verify cross-family review routing: primary --provider anthropic + --review-model gpt-5
	// routes the native reviewer to the openai provider in multi-provider oap.yaml!
	var openaiRevHit atomic.Bool
	openaiRevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		openaiRevHit.Store(true)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "completed",
			"output": []map[string]any{{
				"type":    "message",
				"content": []map[string]any{{"type": "output_text", "text": "VERDICT: CLEAN"}},
			}},
		})
	}))
	defer openaiRevSrv.Close()

	multiCfgPath := filepath.Join(t.TempDir(), "multi-oap.yaml")
	multiYAML := "providers:\n  anthropic:\n    kind: anthropic\n    base_url: " + mockProv.URL + "\n    allow_empty_key: true\n  openai:\n    kind: openai\n    base_url: " + openaiRevSrv.URL + "\n    allow_empty_key: true\n"
	if err := os.WriteFile(multiCfgPath, []byte(multiYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	crossOut, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:        repo,
		Goal:           "cross-family native review routing",
		Mode:           domain.CraftTrustModeVaultSandbox,
		HarnessName:    "exec",
		HarnessCommand: []string{fixScript},
		Provider:       "anthropic",
		Model:          "claude-sonnet-4-5",
		ReviewHarness:  "native",
		ReviewModel:    "gpt-5",
		ConfigPath:     multiCfgPath,
		ProxySocket:    fakeProxySock,
	})
	if err != nil || crossOut.Session.Status != domain.CraftStatusCompleted || crossOut.Review == nil || !crossOut.Review.Clean {
		t.Fatalf("cross-family native review failed: status=%s review=%+v err=%v", crossOut.Session.Status, crossOut.Review, err)
	}
	if !openaiRevHit.Load() {
		t.Fatal("expected --review-model gpt-5 to route to openai provider instead of primary anthropic provider")
	}
}

func TestCraftEngineNativeLiveDiffStatTelemetryMidTurn(t *testing.T) {
	ctx := context.Background()
	repo := initTestGitRepo(t, map[string]string{
		"value.txt":         "initial\n",
		"scripts/test-fast": "#!/bin/sh\ngrep -q '^line3$' value.txt\n",
	})
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	var (
		step         atomic.Int32
		sawLiveDiff  atomic.Bool
		sawOnceMeter atomic.Int32
	)
	mockProv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		cur := step.Add(1)
		if cur == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{{
							"id":       "b1",
							"function": map[string]string{"name": "bash", "arguments": `{"command":"printf 'line1\\nline2\\nline3\\n' >> value.txt"}`},
						}},
					},
				}},
			})
			return
		}
		for i, m := range req.Messages {
			if i == 0 {
				continue // skip system prompt instructions
			}
			s, _ := m.Content.(string)
			if strings.HasPrefix(s, "[oap] turn ") {
				sawOnceMeter.Add(1)
				if strings.Contains(s, "diff +3/-0") {
					sawLiveDiff.Store(true)
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message":       map[string]any{"content": "updated value.txt"},
			}},
		})
	}))
	defer mockProv.Close()

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	if err := os.WriteFile(cfgPath, []byte("providers:\n  mockprov:\n    kind: openai-compat\n    base_url: "+mockProv.URL+"\n    allow_empty_key: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	proxyDir, err := os.MkdirTemp("/tmp", "oap-craft-diff-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(proxyDir) }()
	fakeProxySock := filepath.Join(proxyDir, "proxy.sock")
	ln, err := (&net.ListenConfig{}).Listen(ctx, "unix", fakeProxySock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	direct := &sandbox.DirectRunner{}
	eng := &craft.Engine{
		Store:         st,
		Harnesses:     craft.DefaultRegistry(st),
		VerifyRunner:  direct,
		SandboxRunner: direct,
		StateDir:      t.TempDir(),
	}
	out, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:     repo,
		Goal:        "append three lines to value.txt",
		Mode:        domain.CraftTrustModeVaultSandbox,
		HarnessName: "native",
		Provider:    "mockprov",
		Model:       "claude-opus-4-6",
		ConfigPath:  cfgPath,
		ProxySocket: fakeProxySock,
	})
	if err != nil {
		t.Fatalf("native Start failed: %v", err)
	}
	if out.Session.Status != domain.CraftStatusCompleted || out.VerifyStatus != domain.CraftVerifyPassed {
		t.Fatalf("expected completed+passed, got status=%s verify=%s", out.Session.Status, out.VerifyStatus)
	}
	if !sawLiveDiff.Load() {
		t.Fatal("expected live DiffStatProvider in craft.Engine to inject 'diff +3/-0' into [oap] meter mid-turn")
	}
	if sawOnceMeter.Load() != 1 {
		t.Fatalf("expected exactly one [oap] meter note after step 1, got %d", sawOnceMeter.Load())
	}
}

func TestCraftEngineNativeContextEditReplacePreservesToolPairingInSQLite(t *testing.T) {
	ctx := context.Background()
	repo := initTestGitRepo(t, map[string]string{"a.txt": "hello\n"})
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	var step atomic.Int32
	mockProv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Role       string `json:"role"`
				ToolCallID string `json:"tool_call_id"`
				Content    any    `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch step.Add(1) {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{{
							"id":       "tc-orig-1",
							"function": map[string]string{"name": "bash", "arguments": `{"command":"printf verbose_output"}`},
						}},
					},
				}},
			})
		case 2:
			var entryID string
			for _, m := range req.Messages {
				if m.Role == "tool" {
					if s, ok := m.Content.(string); ok {
						if idx := strings.Index(s, "[entry_id="); idx >= 0 {
							rest := s[idx+len("[entry_id="):]
							if end := strings.IndexByte(rest, ']'); end > 0 {
								entryID = rest[:end]
							}
						}
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{{
							"id":       "tc-ce-2",
							"function": map[string]string{"name": "context_edit", "arguments": `{"ops":[{"op":"replace","entry_id":"` + entryID + `","summary":"shortened output"}]}`},
						}},
					},
				}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"finish_reason": "stop",
					"message":       map[string]any{"content": "done"},
				}},
			})
		}
	}))
	defer mockProv.Close()

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	if err := os.WriteFile(cfgPath, []byte("providers:\n  mockprov:\n    kind: openai-compat\n    base_url: "+mockProv.URL+"\n    allow_empty_key: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	proxyDir, err := os.MkdirTemp("/tmp", "oap-craft-ce-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(proxyDir) }()
	fakeProxySock := filepath.Join(proxyDir, "proxy.sock")
	ln, err := (&net.ListenConfig{}).Listen(ctx, "unix", fakeProxySock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	direct := &sandbox.DirectRunner{}
	eng := &craft.Engine{
		Store:         st,
		Harnesses:     craft.DefaultRegistry(st),
		VerifyRunner:  direct,
		SandboxRunner: direct,
		StateDir:      t.TempDir(),
	}
	out, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:     repo,
		Goal:        "replace tool_result via context_edit and verify SQLite branch preserves tool_call_id",
		Mode:        domain.CraftTrustModeVaultSandbox,
		HarnessName: "native",
		Provider:    "mockprov",
		Model:       "claude-opus-4-6",
		ConfigPath:  cfgPath,
		ProxySocket: fakeProxySock,
		SkipVerify:  true,
	})
	if err != nil {
		t.Fatalf("native Start failed: %v", err)
	}
	branch, err := st.GetCraftBranch(ctx, out.Session.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	foundPreserved := false
	for _, ce := range branch {
		if ce.Kind == domain.CraftEntryToolResult && strings.Contains(ce.PayloadJSON, "shortened output") {
			var p struct {
				ToolCallID string `json:"tool_call_id"`
				ToolName   string `json:"tool_name"`
			}
			_ = json.Unmarshal([]byte(ce.PayloadJSON), &p)
			if p.ToolCallID == "tc-orig-1" && p.ToolName == "bash" {
				foundPreserved = true
			}
		}
	}
	if !foundPreserved {
		t.Fatalf("expected engineContextEditRecorder to preserve tool_call_id/tool_name via replacement_json in SQLite branch: %+v", branch)
	}
}

func TestCraftStartHonorsPreAllocatedSessionID(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	sid, err := craft.NewSessionID()
	if err != nil {
		t.Fatalf("NewSessionID failed: %v", err)
	}
	if !strings.HasPrefix(sid, "craft-") {
		t.Fatalf("expected craft- prefix, got %q", sid)
	}
	if _, err := domain.NewCraftSessionID(sid); err != nil {
		t.Fatalf("NewSessionID produced invalid id %q: %v", sid, err)
	}

	repo := initTestGitRepo(t, map[string]string{"value.txt": "ok\n"})
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	agentScript := filepath.Join(t.TempDir(), "agent.sh")
	if err := os.WriteFile(agentScript, []byte("#!/bin/sh\necho done\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	eng := &craft.Engine{
		Store:     st,
		Harnesses: harness.DefaultCraftRegistry(),
		StateDir:  stateDir,
	}

	// Invalid pre-allocated SessionID fails closed.
	if _, err := eng.Start(ctx, craft.StartRequest{
		SessionID:      "../escape",
		RepoDir:        repo,
		Goal:           "reject invalid session id",
		Mode:           domain.CraftTrustModeNativeLocal,
		HarnessName:    "exec",
		HarnessCommand: []string{agentScript},
		SkipVerify:     true,
	}); err == nil {
		t.Fatal("expected Start to reject invalid SessionID")
	}

	// Valid pre-allocated SessionID is persisted unchanged.
	out, err := eng.Start(ctx, craft.StartRequest{
		SessionID:      sid,
		RepoDir:        repo,
		Goal:           "honor pre-allocated session id",
		Mode:           domain.CraftTrustModeNativeLocal,
		HarnessName:    "exec",
		HarnessCommand: []string{agentScript},
		SkipVerify:     true,
	})
	if err != nil {
		t.Fatalf("Start with pre-allocated SessionID failed: %v", err)
	}
	if out.Session.ID != sid {
		t.Fatalf("expected persisted session ID %q, got %q", sid, out.Session.ID)
	}
	got, found, err := st.GetCraftSession(ctx, sid)
	if err != nil || !found || got.ID != sid {
		t.Fatalf("expected GetCraftSession(%q) to find session, found=%v got=%+v err=%v", sid, found, got, err)
	}
}

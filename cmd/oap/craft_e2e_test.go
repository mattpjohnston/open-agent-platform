package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/craft"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

// dup-ok: isolated black-box E2E git repository fixture in cmd/oap
func initCraftE2ERepo(t *testing.T, files map[string]string) string {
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

func TestM10CraftCLIFullLifecycleRepairStagnationHooksForkRewindHandoffAndVaultMode(t *testing.T) {
	repo := initCraftE2ERepo(t, map[string]string{
		"app.txt":           "v0\n",
		"scripts/test-fast": "#!/bin/sh\ngrep -qx 'v2' app.txt || { echo 'FAIL: expected v2 in app.txt'; exit 1; }\necho 'PASS'\n",
	})
	stateDir := t.TempDir()

	// Repair agent: Turn 1 writes v1 (fails verify) -> Turn 2 writes v2 (passes verify).
	repairAgent := filepath.Join(t.TempDir(), "agent-repair.sh")
	if err := os.WriteFile(repairAgent, []byte(`#!/bin/sh
if [ "$OAP_CRAFT_TURN" = "1" ]; then
  echo "v1" > app.txt
  echo "attempt-1"
else
  echo "v2" > app.txt
  echo "attempt-2-repaired"
fi
`), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. `oap craft "<goal>"` text output prints Mode A header & billing source, repairs, and passes.
	var out, errOut bytes.Buffer
	code := run([]string{
		"craft", "upgrade app.txt to v2",
		"--repo", repo,
		"--state-dir", stateDir,
		"--mode", "native-local",
		"--harness", "exec",
		"--harness-cmd", repairAgent,
		"--max-repair-turns", "3",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("oap craft failed (code=%d): stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "Mode A: Native Local · Offline Verify (billing: local_auth)") {
		t.Fatalf("missing Mode A trust & billing header: %q", out.String())
	}
	if !strings.Contains(out.String(), "status=completed") || !strings.Contains(out.String(), "repairs=1") || !strings.Contains(out.String(), "verify=passed") {
		t.Fatalf("unexpected craft summary: %q", out.String())
	}

	// 2. `oap --json craft list` retrieves the created session.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "craft", "list", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("craft list failed: %s", errOut.String())
	}
	var sessions []domain.CraftSession
	if err := json.Unmarshal(out.Bytes(), &sessions); err != nil || len(sessions) != 1 {
		t.Fatalf("decode craft list: len=%d err=%v raw=%s", len(sessions), err, out.String())
	}
	sessID := sessions[0].ID

	// 3. `oap --json craft show <id> --raw` inspects entries and checkpoints.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "craft", "show", sessID, "--raw", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("craft show failed: %s", errOut.String())
	}
	var shown craftShowOutput
	if err := json.Unmarshal(out.Bytes(), &shown); err != nil {
		t.Fatalf("decode craft show: %v\n%s", err, out.String())
	}
	if shown.Session.ID != sessID || len(shown.Entries) < 4 || len(shown.Checkpoints) < 2 {
		t.Fatalf("unexpected craft show payload: %+v", shown)
	}
	firstEntryID := shown.Entries[0].ID
	origRawCount := len(shown.RawEntries)

	// 4. `oap --json craft fork <id> --at <entry-id>` non-destructively branches.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "craft", "fork", sessID, "--at", firstEntryID, "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("craft fork failed: %s", errOut.String())
	}
	var forked domain.CraftSession
	if err := json.Unmarshal(out.Bytes(), &forked); err != nil || forked.SourceSessionID != sessID || forked.HeadEntryID != firstEntryID {
		t.Fatalf("unexpected craft fork output: %+v err=%v", forked, err)
	}

	// 5. `oap --json craft rewind <id> --to <entry-id>` moves head without deleting history.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "craft", "rewind", sessID, "--to", firstEntryID, "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("craft rewind failed: %s", errOut.String())
	}
	var rewound domain.CraftSession
	if err := json.Unmarshal(out.Bytes(), &rewound); err != nil || rewound.HeadEntryID != firstEntryID {
		t.Fatalf("unexpected craft rewind output: %+v err=%v", rewound, err)
	}
	// Verify zero entries deleted after rewind.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "craft", "show", sessID, "--raw", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("craft show after rewind failed: %s", errOut.String())
	}
	var afterRewind craftShowOutput
	if err := json.Unmarshal(out.Bytes(), &afterRewind); err != nil || len(afterRewind.RawEntries) != origRawCount {
		t.Fatalf("rewind mutated raw history: got %d want %d (err=%v)", len(afterRewind.RawEntries), origRawCount, err)
	}

	// 6. `oap --json craft resume <id> "<prompt>"` continues session cleanly.
	resumeAgent := filepath.Join(t.TempDir(), "agent-resume.sh")
	if err := os.WriteFile(resumeAgent, []byte("#!/bin/sh\necho 'v2' > app.txt\necho 'resumed' > extra.txt\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "craft", "resume", sessID, "add extra.txt",
		"--state-dir", stateDir,
		"--harness", "exec",
		"--harness-cmd", resumeAgent,
	}, &out, &errOut); code != 0 {
		t.Fatalf("craft resume failed: code=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var resumedOut craft.RunOutcome
	if err := json.Unmarshal(out.Bytes(), &resumedOut); err != nil || resumedOut.Session.Status != domain.CraftStatusCompleted || resumedOut.VerifyStatus != domain.CraftVerifyPassed {
		t.Fatalf("unexpected craft resume outcome: %+v err=%v", resumedOut, err)
	}

	// 7. `oap --json craft handoff <id> --goal "<next>" --harness codex` distills curated fresh session.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "craft", "handoff", sessID,
		"--goal", "review and finalize release",
		"--harness", "codex",
		"--model", "gpt-5-codex",
		"--state-dir", stateDir,
	}, &out, &errOut); code != 0 {
		t.Fatalf("craft handoff failed: %s", errOut.String())
	}
	var handoffOut craft.HandoffOutcome
	if err := json.Unmarshal(out.Bytes(), &handoffOut); err != nil {
		t.Fatalf("decode craft handoff: %v\n%s", err, out.String())
	}
	if handoffOut.SourceSessionID != sessID || handoffOut.Session.Harness != "codex" || handoffOut.Session.Model != "gpt-5-codex" || len(handoffOut.ChangedFiles) != 2 {
		t.Fatalf("unexpected craft handoff outcome: %+v", handoffOut)
	}

	// 8. Stagnation halt via CLI returns status=stagnant without burning repair budget.
	stagAgent := filepath.Join(t.TempDir(), "agent-stag.sh")
	if err := os.WriteFile(stagAgent, []byte("#!/bin/sh\necho 'still-v1' > app.txt\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "craft", "stagnating task",
		"--repo", repo,
		"--state-dir", stateDir,
		"--harness", "exec",
		"--harness-cmd", stagAgent,
		"--max-repair-turns", "4",
	}, &out, &errOut); code != 0 {
		t.Fatalf("craft stagnation run exited %d: %s %s", code, out.String(), errOut.String())
	}
	var stagRes craft.RunOutcome
	if err := json.Unmarshal(out.Bytes(), &stagRes); err != nil || stagRes.Session.Status != domain.CraftStatusStagnant || stagRes.StagnationFP == "" {
		t.Fatalf("expected stagnant CLI result, got %+v err=%v", stagRes, err)
	}

	// 9. Deterministic exit-2 PostVerify hook blocks fail-closed via CLI.
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"--json", "craft", "blocked by hook",
		"--repo", repo,
		"--state-dir", stateDir,
		"--harness", "exec",
		"--harness-cmd", resumeAgent,
		"--hook-post-verify", "echo 'denied by post-verify policy'; exit 2",
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit code on exit-2 hook block, stdout=%s", out.String())
	}
	var hookRes craft.RunOutcome
	if err := json.Unmarshal(out.Bytes(), &hookRes); err != nil || !hookRes.HookBlocked || hookRes.Session.Status != domain.CraftStatusBlocked {
		t.Fatalf("expected hook_blocked+blocked status, got %+v err=%v", hookRes, err)
	}

	// 10. Mode B (Vault Sandbox) via CLI prints Mode B header, handles multiline repair turns
	// cleanly, and keeps cross-family read-only reviewer strictly inside the Vault Sandbox!
	vaultAgent := filepath.Join(t.TempDir(), "agent-vault.sh")
	if err := os.WriteFile(vaultAgent, []byte(`#!/bin/sh
if [ "$CODEX_API_KEY" != "oap-placeholder-token" ]; then
  echo "missing placeholder CODEX_API_KEY" >&2
  exit 1
fi
if [ "$OAP_CRAFT_TURN" = "1" ]; then
  echo "v1" > app.txt
else
  echo "v2" > app.txt
fi
echo "vault-ok"
`), 0o700); err != nil {
		t.Fatal(err)
	}
	vaultReviewer := filepath.Join(t.TempDir(), "reviewer-vault.sh")
	if err := os.WriteFile(vaultReviewer, []byte(`#!/bin/sh
if [ "$CODEX_API_KEY" != "oap-placeholder-token" ]; then
  echo "reviewer escaped Vault Sandbox!" >&2
  exit 1
fi
echo "VERDICT: CLEAN"
`), 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"craft", "vault sandbox edit\nwith multiline goal",
		"--repo", repo,
		"--state-dir", stateDir,
		"--mode", "vault-sandbox",
		"--runner", "direct",
		"--harness", "exec",
		"--harness-cmd", vaultAgent,
		"--review-harness", "exec",
		"--review-cmd", vaultReviewer,
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("vault-sandbox craft failed (code=%d): stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "Mode B: Vault Sandbox · Zero Egress (billing: vault_proxy)") {
		t.Fatalf("missing Mode B trust & billing header: %q", out.String())
	}
	if !strings.Contains(out.String(), "status=completed") || !strings.Contains(out.String(), "verify=passed") || !strings.Contains(out.String(), "repairs=1") || !strings.Contains(out.String(), "clean=true") {
		t.Fatalf("unexpected vault-sandbox summary: %q", out.String())
	}

	// 11. Deterministic exit-2 PrePublish hook via CLI blocks fail-closed after verify passes.
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"--json", "craft", "blocked by pre-publish hook",
		"--repo", repo,
		"--state-dir", stateDir,
		"--harness", "exec",
		"--harness-cmd", resumeAgent,
		"--hook-pre-publish", "echo 'denied by pre-publish policy'; exit 2",
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit code on PrePublish exit-2 hook block, stdout=%s", out.String())
	}
	var prePubRes craft.RunOutcome
	if err := json.Unmarshal(out.Bytes(), &prePubRes); err != nil || !prePubRes.HookBlocked || prePubRes.Session.Status != domain.CraftStatusBlocked {
		t.Fatalf("expected PrePublish hook_blocked+blocked status, got %+v err=%v", prePubRes, err)
	}
}

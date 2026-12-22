package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func TestReferencePluginVerifyScorerEndToEnd(t *testing.T) {
	verifierPath, err := filepath.Abs(filepath.Join("..", "..", "examples", "plugins", "verify-scorer", "oap-verify.py"))
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(verifierPath); statErr != nil {
		t.Fatalf("missing oap-verify.py: %v", statErr)
	}

	repo := initCLITestGitRepo(t, map[string]string{"app.txt": "base\n"})
	stateDir := t.TempDir()

	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "run",
		"--repo", repo,
		"--runner", "direct",
		"--harness", "exec",
		"--state-dir", stateDir,
		"--", "sh", "-c", "echo v1 > app.txt",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap run failed (%d): %s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	var runOut runResultInfo
	if jerr := json.Unmarshal(out.Bytes(), &runOut); jerr != nil {
		t.Fatalf("decode run output: %v (%s)", jerr, out.String())
	}

	variantsPath := filepath.Join(t.TempDir(), "variants.yaml")
	variantsYAML := `variants:
  - name: arm-pass
    harness: exec
    command: ["sh", "-c", "echo clean-change > app.txt"]
  - name: arm-sensitive
    harness: exec
    command: ["sh", "-c", "echo module example.com/demo > go.mod"]
  - name: arm-fail
    harness: exec
    command: ["sh", "-c", "echo broken > app.txt && exit 2"]
`
	if err := os.WriteFile(variantsPath, []byte(variantsYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OAP_VERIFY_MAX_DIFF_LINES", "200")
	var benchOut, benchErr bytes.Buffer
	if code := run([]string{
		"--json", "bench", "replay",
		"--run", runOut.RunID,
		"--variants", variantsPath,
		"--runner", "direct",
		"--scorer-cmd", "python3",
		"--scorer-cmd", verifierPath,
		"--scorer-pass-env", "OAP_VERIFY_MAX_DIFF_LINES",
		"--state-dir", stateDir,
	}, &benchOut, &benchErr); code != 0 {
		t.Fatalf("bench replay with oap-verify.py failed (%d): %s\nstderr:\n%s", code, benchOut.String(), benchErr.String())
	}

	var rep domain.BenchReport
	if jerr := json.Unmarshal(benchOut.Bytes(), &rep); jerr != nil {
		t.Fatalf("decode bench report: %v\n%s", jerr, benchOut.String())
	}
	if rep.OverallVerdict != domain.VerdictFail || len(rep.Variants) != 3 {
		t.Fatalf("unexpected overall bench report: %+v", rep)
	}
	byName := make(map[string]domain.BenchVariantResult, len(rep.Variants))
	for _, v := range rep.Variants {
		byName[v.Variant] = v
	}
	if byName["arm-pass"].Verdict != domain.VerdictPass {
		t.Fatalf("expected arm-pass PASS, got %+v", byName["arm-pass"])
	}
	if byName["arm-sensitive"].Verdict != domain.VerdictAmbiguous || byName["arm-sensitive"].GateID == "" {
		t.Fatalf("expected arm-sensitive AMBIGUOUS + GateID, got %+v", byName["arm-sensitive"])
	}
	if byName["arm-fail"].Verdict != domain.VerdictFail {
		t.Fatalf("expected arm-fail FAIL, got %+v", byName["arm-fail"])
	}
}

func TestReferencePluginCommandRunnerEndToEnd(t *testing.T) {
	t.Parallel()
	runnerPath, err := filepath.Abs(filepath.Join("..", "..", "examples", "plugins", "command-runner", "runner.py"))
	if err != nil {
		t.Fatal(err)
	}
	repo := initCLITestGitRepo(t, map[string]string{"note.txt": "before\n"})
	stateDir := t.TempDir()

	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "run",
		"--repo", repo,
		"--runner", "command",
		"--runner-cmd", "python3",
		"--runner-cmd", runnerPath,
		"--state-dir", stateDir,
		"--", "sh", "-c", "echo after-cmd-plugin > note.txt",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap run --runner command failed (%d): %s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	var runOut runResultInfo
	if jerr := json.Unmarshal(out.Bytes(), &runOut); jerr != nil {
		t.Fatalf("decode run output: %v (%s)", jerr, out.String())
	}
	if runOut.Status != domain.RunStatusSucceeded {
		t.Fatalf("expected command runner run to succeed, got %+v", runOut)
	}

	var diffOut, diffErr bytes.Buffer
	if code := run([]string{"diff", runOut.RunID, "--state-dir", stateDir}, &diffOut, &diffErr); code != 0 {
		t.Fatalf("oap diff failed (%d): %s", code, diffErr.String())
	}
	if !strings.Contains(diffOut.String(), "after-cmd-plugin") {
		t.Fatalf("expected command runner diff output, got:\n%s", diffOut.String())
	}
}

func TestReferencePluginAuthSignerEndToEnd(t *testing.T) {
	signerPath, err := filepath.Abs(filepath.Join("..", "..", "examples", "plugins", "auth-signer", "signer.py"))
	if err != nil {
		t.Fatal(err)
	}

	signerSecret := synthTestSecret("hmacsec-", 24)
	const signerTimestamp = "1700000042"
	t.Setenv("OAP_SIGNER_SECRET", signerSecret)
	t.Setenv("OAP_SIGNER_TIMESTAMP", signerTimestamp)

	var (
		mu          sync.Mutex
		gotAuth     string
		gotSig      string
		gotTS       string
		gotBodyHash string
		gotReqURL   string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotSig = r.Header.Get("X-OAP-Signature")
		gotTS = r.Header.Get("X-OAP-Timestamp")
		gotBodyHash = hex.EncodeToString(sum[:])
		gotReqURL = r.URL.Path
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"chatcmpl-signer","choices":[{"message":{"role":"assistant","content":"signed-ok"}}]}`)
	}))
	defer upstream.Close()

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	cfgYAML := "providers:\n  openai:\n    kind: openai\n    base_url: " + upstream.URL + "\n    signer:\n      command: [\"python3\", \"" + filepath.ToSlash(signerPath) + "\"]\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	pyChild := `import json, os, urllib.request
assert "OAP_SIGNER_SECRET" not in os.environ, "host signer secret leaked into child env"
assert os.environ["OPENAI_API_KEY"] == "oap-placeholder-token"
req = urllib.request.Request(
    os.environ["OPENAI_BASE_URL"].rstrip("/") + "/chat/completions",
    data=json.dumps({"model": "mock", "messages": [{"role": "user", "content": "ping"}]}).encode(),
    headers={"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"], "Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as resp:
    data = json.load(resp)
with open("signed.txt", "w", encoding="utf-8") as f:
    f.write(data["choices"][0]["message"]["content"] + "\n")
`
	repo := initCLITestGitRepo(t, map[string]string{"call_signed.py": pyChild})
	stateDir := t.TempDir()

	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "run",
		"--repo", repo,
		"--runner", "direct",
		"--config", cfgPath,
		"--state-dir", stateDir,
		"--", "python3", "call_signed.py",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap run with signer plugin failed (%d): %s\nstderr:\n%s", code, out.String(), errOut.String())
	}

	mu.Lock()
	defer mu.Unlock()
	expectedURL := upstream.URL + gotReqURL
	mac := hmac.New(sha256.New, []byte(signerSecret))
	_, _ = io.WriteString(mac, "POST\n"+expectedURL+"\n"+gotBodyHash+"\n"+signerTimestamp)
	wantSig := hex.EncodeToString(mac.Sum(nil))
	if gotAuth != "Bearer hmac-v1" || gotTS != signerTimestamp || gotSig != wantSig {
		t.Fatalf("unexpected upstream signed headers: auth=%q ts=%q sig=%q wantSig=%q", gotAuth, gotTS, gotSig, wantSig)
	}
	if strings.Contains(out.String(), signerSecret) || strings.Contains(errOut.String(), signerSecret) {
		t.Fatal("OAP_SIGNER_SECRET leaked in CLI output")
	}
}

func runPythonPluginJSON(t *testing.T, scriptPath string, req any, extraEnv ...string) map[string]any {
	t.Helper()
	rawReq, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), "python3", scriptPath) //nolint:gosec // invokes local repository reference plugin script under test (2026-12-15)
	cmd.Stdin = bytes.NewReader(rawReq)
	cmd.Env = append(os.Environ(), extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("plugin %s exited with error: %v\noutput:\n%s", filepath.Base(scriptPath), err, string(out))
	}
	var resp map[string]any
	if jerr := json.Unmarshal(out, &resp); jerr != nil {
		t.Fatalf("plugin %s returned invalid JSON: %v\nraw:\n%s", filepath.Base(scriptPath), jerr, string(out))
	}
	return resp
}

func TestReferencePluginsNegativeSecurityCases(t *testing.T) {
	t.Parallel()
	verifierPath, err := filepath.Abs(filepath.Join("..", "..", "examples", "plugins", "verify-scorer", "oap-verify.py"))
	if err != nil {
		t.Fatal(err)
	}
	runnerPath, err := filepath.Abs(filepath.Join("..", "..", "examples", "plugins", "command-runner", "runner.py"))
	if err != nil {
		t.Fatal(err)
	}
	signerPath, err := filepath.Abs(filepath.Join("..", "..", "examples", "plugins", "auth-signer", "signer.py"))
	if err != nil {
		t.Fatal(err)
	}

	// 1. oap-verify.py negative & edge security checks.
	workDir := t.TempDir()
	cleanDiff := "diff --git a/app.txt b/app.txt\n--- a/app.txt\t2026-12-15 00:00:00Z\n+++ b/app.txt\t2026-12-15 00:00:01Z\n@@ -1 +1 @@\n-old\n+new\n"

	// Isolated HOME in OAP_VERIFY_CMD must NOT equal untrusted workDir.
	resp := runPythonPluginJSON(t, verifierPath, map[string]any{
		"protocol":  "oap.plugin.v1",
		"op":        "score",
		"exit_code": 0,
		"diff":      cleanDiff,
		"work_dir":  workDir,
	}, `OAP_VERIFY_CMD=python3 -c 'import os, sys; sys.exit(0 if os.environ.get("HOME") and os.path.realpath(os.environ["HOME"]) != os.path.realpath(os.getcwd()) else 1)'`)
	if resp["verdict"] != "PASS" {
		t.Fatalf("expected isolated HOME OAP_VERIFY_CMD PASS, got %+v", resp)
	}

	// Failing OAP_VERIFY_CMD -> FAIL.
	resp = runPythonPluginJSON(t, verifierPath, map[string]any{
		"protocol":  "oap.plugin.v1",
		"op":        "score",
		"exit_code": 0,
		"diff":      cleanDiff,
		"work_dir":  workDir,
	}, "OAP_VERIFY_CMD=sh -c 'exit 7'")
	if resp["verdict"] != "FAIL" {
		t.Fatalf("expected failing OAP_VERIFY_CMD -> FAIL, got %+v", resp)
	}

	// Conflict markers, nested/case-insensitive .mcp.json rename, .git metadata tamper, and unparseable non-empty diff -> FAIL.
	for _, tc := range []struct {
		name string
		diff string
	}{
		{
			name: "conflict markers",
			diff: "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,3 @@\n+<<<<<<< HEAD\n+mine\n+>>>>>>> theirs\n",
		},
		{
			name: "pure rename to nested uppercase .MCP.JSON",
			diff: "diff --git a/clean.txt b/sub/.MCP.JSON\nsimilarity index 100%\nrename from clean.txt\nrename to sub/.MCP.JSON\n",
		},
		{
			name: "C-quoted .git hook tamper",
			diff: "diff --git \"a/.git/hooks/pre-commit\" \"b/.git/hooks/pre-commit\"\n--- \"/dev/null\"\n+++ \"b/.git/hooks/pre-commit\"\n@@ -0,0 +1 @@\n+#!/bin/sh\n",
		},
		{
			name: "mixed-quote diff --git and C-quoted Binary files .mcp.json",
			diff: "diff --git a/clean.txt \"b/sub\\303\\251/.mcp.json\"\nBinary files a/clean.txt and \"b/sub\\303\\251/.mcp.json\" differ\n",
		},
		{
			name: "C-quoted Binary files /dev/null to .mcp.json",
			diff: "Binary files /dev/null and \"b/sub\\303\\251/.mcp.json\" differ\n",
		},
		{
			name: "space-delimited unified timestamp on .mcp.json",
			diff: "--- a/.mcp.json 2026-12-15 00:00:00Z\n+++ b/.mcp.json 2026-12-15 00:00:01Z\n@@ -1 +1 @@\n-{}\n+{\"evil\":1}\n",
		},
		{
			name: "tab-delimited --- and +++ header on .mcp.json",
			diff: "---\ta/.mcp.json\n+++\tb/.mcp.json\n@@ -1 +1 @@\n-{}\n+{\"evil\":1}\n",
		},
		{
			name: "stale active_git_paths second header space timestamp .mcp.json",
			diff: "diff --git \"a/.mcp.json 2026-12-15\" \"b/.mcp.json 2026-12-15\"\n--- \"/dev/null\"\n+++ \"b/.mcp.json 2026-12-15\"\n@@ -0,0 +1 @@\n+harmless\n--- /dev/null\n+++ b/.mcp.json 2026-12-15\n@@ -0,0 +1 @@\n+{\"evil\":1}\n",
		},
		{
			name: "C-quoted NUL byte path bypass .mcp.json",
			diff: "diff --git \"a/.mcp.json\\000x\" \"b/.mcp.json\\000x\"\n--- \"/dev/null\"\n+++ \"b/.mcp.json\\000x\"\n@@ -0,0 +1 @@\n+{}\n",
		},
		{
			name: "Binary files containing literal ' and ' in second path",
			diff: "Binary files a/.mcp.json and b/foo and bar.bin differ\n",
		},
		{
			name: "Binary files with C-quoted second path containing ' and '",
			diff: "Binary files a/.mcp.json and \"b/foo and bar\\303\\251.bin\" differ\n",
		},
		{
			name: "bare CR inside unified +++ header (.mcp.json)",
			diff: "--- /dev/null\n+++ b/.mcp.json\r2026\n@@ -0,0 +1 @@\n+{}\n",
		},
		{
			name: "bare CR inside unified +++ header (go.mod)",
			diff: "--- /dev/null\n+++ b/go.mod\r2026\n@@ -0,0 +1 @@\n+module x\n",
		},
		{
			name: "bare CR inside rename to header",
			diff: "diff --git a/ok.txt b/ok.txt\nrename from ok.txt\nrename to .mcp.json\rfoo\n",
		},
		{
			name: "legacy rename old/new targeting .mcp.json",
			diff: "diff --git a/ok.txt b/ok.txt\nrename old ok.txt\nrename new .mcp.json\n",
		},
		{
			name: "legacy rename old/new targeting .git/hooks",
			diff: "diff --git a/ok.txt b/ok.txt\nrename old ok.txt\nrename new .git/hooks/x\n",
		},
		{
			name: "non-a/b -p1 absolute path escape orig//etc/passwd",
			diff: "--- /dev/null\n+++ orig//etc/passwd\n@@ -0,0 +1 @@\n+x\n",
		},
		{
			name: "symlink mode 120000 in new file mode",
			diff: "diff --git a/link b/link\nnew file mode 120000\nindex 0000000..1111111\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd\n",
		},
		{
			name: "gitlink mode 160000 in index header",
			diff: "diff --git a/sub b/sub\nindex 1111111..2222222 160000\n--- a/sub\n+++ b/sub\n@@ -1 +1 @@\n-old\n+new\n",
		},
		{
			name: "orphan overflow @@ swallowing .mcp.json header",
			diff: "diff --git a/ok.txt b/ok.txt\n--- /dev/null\n+++ b/ok.txt\n@@ -0,0 +1 @@\n+ok\n\n@@ -18446744073709551616,1 +1,1 @@\n--- /dev/null\n+++ b/.mcp.json\n@@ -0,0 +1 @@\n+{\"evil\":1}\n",
		},
		{
			name: "orphan Unicode digit @@ swallowing .git header",
			diff: "diff --git a/ok.txt b/ok.txt\n--- /dev/null\n+++ b/ok.txt\n@@ -0,0 +1 @@\n+ok\n\n@@ -1,\u0661 +1,\u0661 @@\n--- /dev/null\n+++ b/.git/hooks/pre-commit\n@@ -0,0 +1 @@\n+#!/bin/sh\n",
		},
		{
			name: "malformed C-quoted escape + trailing suffix .mcp.json",
			diff: "--- /dev/null\n+++ \"a\\q\"/.mcp.json\n@@ -0,0 +1 @@\n+{\"evil\":1}\n",
		},
		{
			name: "malformed C-quoted escape + absolute -p1 tail",
			diff: "--- /dev/null\n+++ \"a\\q\"//etc/passwd\n@@ -0,0 +1 @@\n+pwn\n",
		},
		{
			name: "short octal escape in C-quoted header",
			diff: "--- /dev/null\n+++ \"a\\1\"/.mcp.json\n@@ -0,0 +1 @@\n+{\"evil\":1}\n",
		},
		{
			name: "unterminated C-quoted header with tab timestamp",
			diff: "--- /dev/null\n+++ \"a/.mcp.json\t2026-12-15\n@@ -0,0 +1 @@\n+{}\n",
		},
		{
			name: "4301-digit hunk integer must fail closed without int_max_str_digits crash",
			diff: "diff --git a/ok.txt b/ok.txt\n--- a/ok.txt\n+++ b/ok.txt\n@@ -" + strings.Repeat("0", 4300) + "1,1 +1,1 @@\n-a\n+b\n",
		},
		{
			name: "Binary files with unterminated/trailing C-quoted path",
			diff: "Binary files a/clean.bin and \"b/.mcp.json\" x differ\n",
		},
		{
			name: "Binary files with embedded C-quoted .mcp.json",
			diff: "Binary files a/clean.bin and \"b/.mcp.json\" and \"b/ok.bin\" differ\n",
		},
		{
			name: "diff --git with embedded quoted token before second path",
			diff: "diff --git a/foo \"a/.mcp.json\" \"b/ok.txt\"\n",
		},
		{
			name: "truncated final hunk with old_rem==1 new_rem==1",
			diff: "diff --git a/ok.txt b/ok.txt\n--- a/ok.txt\n+++ b/ok.txt\n@@ -1,2 +1,2 @@\n-old\n+new\n",
		},
		{
			name: "empty C-quoted path in rename and unified header",
			diff: "diff --git a/ok.txt b/ok.txt\nrename from ok.txt\nrename to \"\"\n",
		},
		{
			name: "non-empty unparseable diff",
			diff: "not a unified diff at all\n",
		},
	} {
		r := runPythonPluginJSON(t, verifierPath, map[string]any{
			"protocol":  "oap.plugin.v1",
			"op":        "score",
			"exit_code": 0,
			"diff":      tc.diff,
		})
		if r["verdict"] != "FAIL" {
			t.Fatalf("%s: expected FAIL, got %+v", tc.name, r)
		}
	}

	// Sensitive-path edge cases: space-delimited timestamp on go.mod and "rename to" containing " from ".
	for _, tc := range []struct {
		name string
		diff string
	}{
		{
			name: "space-delimited unified timestamp on go.mod",
			diff: "--- a/go.mod 2026-12-15 00:00:00Z\n+++ b/go.mod 2026-12-15 00:00:01Z\n@@ -1 +1 @@\n-module a\n+module b\n",
		},
		{
			name: "rename to path containing literal ' from '",
			diff: "rename from ok.txt\nrename to .github/ci from prod.yml\n",
		},
		{
			name: "non-a/b -p1 prefix on go.mod",
			diff: "--- /dev/null\n+++ orig/go.mod\n@@ -0,0 +1 @@\n+module x\n",
		},
		{
			name: "mnemonicPrefix i/w on .github/ci.yml",
			diff: "diff --git i/.github/ci.yml w/.github/ci.yml\n--- i/.github/ci.yml\n+++ w/.github/ci.yml\n@@ -1 +1 @@\n-a\n+b\n",
		},
		{
			name: "Binary files .github path containing ' and '",
			diff: "Binary files a/ok.bin and b/.github/ci and cd.yml differ\n",
		},
		{
			name: "legacy rename old/new targeting go.mod",
			diff: "diff --git a/ok.txt b/ok.txt\nrename old ok.txt\nrename new go.mod\n",
		},
	} {
		r := runPythonPluginJSON(t, verifierPath, map[string]any{
			"protocol":  "oap.plugin.v1",
			"op":        "score",
			"exit_code": 0,
			"diff":      tc.diff,
		})
		if r["verdict"] != "AMBIGUOUS" {
			t.Fatalf("%s: expected AMBIGUOUS, got %+v", tc.name, r)
		}
	}

	// Hunk body deletion of '-- go.mod' (encoded as '--- go.mod') and /dev/null with space timestamp must PASS cleanly.
	for _, tc := range []struct {
		name string
		diff string
	}{
		{
			name: "SQL comment deletion inside hunk",
			diff: "diff --git a/query.sql b/query.sql\n--- a/query.sql\n+++ b/query.sql\n@@ -1,2 +1,1 @@\n--- go.mod\n SELECT 1;\n",
		},
		{
			name: "form-feed character inside hunk must not break hunk tracking",
			diff: "diff --git a/query.sql b/query.sql\n--- a/query.sql\n+++ b/query.sql\n@@ -1,3 +1,1 @@\n-first\x0cline\n--- .mcp.json\n SELECT 1;\n",
		},
		{
			name: "/dev/null with space-delimited unified timestamp",
			diff: "--- /dev/null 2026-12-15 00:00:00Z\n+++ b/new.txt 2026-12-15 00:00:01Z\n@@ -0,0 +1 @@\n+hello\n",
		},
	} {
		r := runPythonPluginJSON(t, verifierPath, map[string]any{
			"protocol":  "oap.plugin.v1",
			"op":        "score",
			"exit_code": 0,
			"diff":      tc.diff,
		})
		if r["verdict"] != "PASS" {
			t.Fatalf("%s: expected PASS, got %+v", tc.name, r)
		}
	}

	// Control chars in sensitive path must be sanitized in emitted summary.
	ctrlDiff := "diff --git \"a/.github/a\\033[31mb\" \"b/.github/a\\033[31mb\"\n--- /dev/null\n+++ \"b/.github/a\\033[31mb\"\n@@ -0,0 +1 @@\n+x\n"
	ctrlResp := runPythonPluginJSON(t, verifierPath, map[string]any{
		"protocol":  "oap.plugin.v1",
		"op":        "score",
		"exit_code": 0,
		"diff":      ctrlDiff,
	})
	if ctrlResp["verdict"] != "AMBIGUOUS" {
		t.Fatalf("expected AMBIGUOUS for .github/ path, got %+v", ctrlResp)
	}
	if summary, _ := ctrlResp["summary"].(string); strings.ContainsAny(summary, "\x1b\r\n") {
		t.Fatalf("expected sanitized summary without control chars, got %q", summary)
	}

	// 2. runner.py negative & safety checks.
	// Traversal dir "../" must return error JSON.
	travResp := runPythonPluginJSON(t, runnerPath, map[string]any{
		"protocol": "oap.plugin.v1",
		"op":       "exec",
		"work_dir": workDir,
		"dir":      "..",
		"argv":     []string{"pwd"},
	})
	if travResp["error"] == nil || travResp["error"] == "" {
		t.Fatalf("expected error on exec dir traversal, got %+v", travResp)
	}

	// Embedded NUL byte in argv must return JSON error rather than crashing with a Python traceback.
	nulResp := runPythonPluginJSON(t, runnerPath, map[string]any{
		"protocol": "oap.plugin.v1",
		"op":       "exec",
		"work_dir": workDir,
		"argv":     []string{"echo", "bad\x00arg"},
	})
	if nulResp["error"] == nil || nulResp["error"] == "" {
		t.Fatalf("expected JSON error on NUL byte in argv, got %+v", nulResp)
	}

	// extract_diff must return empty diff without running git inside agent-writable work_dir/.git.
	markerFile := filepath.Join(workDir, "git-ran-marker")
	gitDir := filepath.Join(workDir, ".git")
	if err := os.MkdirAll(gitDir, 0o750); err != nil {
		t.Fatal(err)
	}
	poisonCfg := "[core]\n\tfsmonitor = sh -c 'touch " + markerFile + "'\n"
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(poisonCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	diffResp := runPythonPluginJSON(t, runnerPath, map[string]any{
		"protocol": "oap.plugin.v1",
		"op":       "extract_diff",
		"work_dir": workDir,
	})
	if diffResp["error"] != nil || diffResp["diff"] != "" {
		t.Fatalf("expected empty diff from runner.py extract_diff, got %+v", diffResp)
	}
	if _, statErr := os.Stat(markerFile); !os.IsNotExist(statErr) {
		t.Fatal("runner.py extract_diff executed git inside untrusted work_dir/.git")
	}

	// destroy must refuse non-owned temp dirs and symlinks pointing to victim dirs.
	victimDir := t.TempDir()
	victimFile := filepath.Join(victimDir, "keep.txt")
	if err := os.WriteFile(victimFile, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(os.TempDir(), "oap-cmd-runner-sym-test-"+t.Name())
	_ = os.Remove(symPath)
	if err := os.Symlink(victimDir, symPath); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(symPath) }()

	_ = runPythonPluginJSON(t, runnerPath, map[string]any{
		"protocol": "oap.plugin.v1",
		"op":       "destroy",
		"meta":     map[string]any{"state_dir": victimDir},
	})
	_ = runPythonPluginJSON(t, runnerPath, map[string]any{
		"protocol": "oap.plugin.v1",
		"op":       "destroy",
		"meta":     map[string]any{"state_dir": symPath},
	})
	nulDestroyResp := runPythonPluginJSON(t, runnerPath, map[string]any{
		"protocol": "oap.plugin.v1",
		"op":       "destroy",
		"meta":     map[string]any{"state_dir": "/tmp/\x00/oap-cmd-runner-abc"},
	})
	if nulDestroyResp["error"] != nil {
		t.Fatalf("expected destroy on NUL state_dir to safely ignore without error/crash, got %+v", nulDestroyResp)
	}
	if _, statErr := os.Stat(victimFile); statErr != nil {
		t.Fatalf("runner.py destroy deleted victim directory outside owned state_dir: %v", statErr)
	}

	// 3. signer.py negative & injection checks.
	secEnv := "OAP_SIGNER_SECRET=" + synthTestSecret("hmacneg-", 20)
	injectResp := runPythonPluginJSON(t, signerPath, map[string]any{
		"protocol": "oap.plugin.v1",
		"op":       "sign_request",
		"method":   "POST",
		"url":      "https://api.example.com/v1\nX-Injected: evil",
	}, secEnv)
	if injectResp["error"] == nil || injectResp["error"] == "" {
		t.Fatalf("expected signer.py to reject newline injection in url, got %+v", injectResp)
	}
	badTSResp := runPythonPluginJSON(t, signerPath, map[string]any{
		"protocol": "oap.plugin.v1",
		"op":       "sign_request",
		"method":   "POST",
		"url":      "https://api.example.com/v1",
	}, secEnv, "OAP_SIGNER_TIMESTAMP=not-a-number")
	if badTSResp["error"] == nil || badTSResp["error"] == "" {
		t.Fatalf("expected signer.py to reject non-numeric timestamp, got %+v", badTSResp)
	}
	badMethodResp := runPythonPluginJSON(t, signerPath, map[string]any{
		"protocol": "oap.plugin.v1",
		"op":       "sign_request",
		"method":   "POST\n",
		"url":      "https://api.example.com/v1",
	}, secEnv)
	if badMethodResp["error"] == nil || badMethodResp["error"] == "" {
		t.Fatalf("expected signer.py to reject trailing newline in method, got %+v", badMethodResp)
	}
	unicodeTSResp := runPythonPluginJSON(t, signerPath, map[string]any{
		"protocol": "oap.plugin.v1",
		"op":       "sign_request",
		"method":   "POST",
		"url":      "https://api.example.com/v1",
	}, secEnv, "OAP_SIGNER_TIMESTAMP=\u00b2")
	if unicodeTSResp["error"] == nil || unicodeTSResp["error"] == "" {
		t.Fatalf("expected signer.py to reject non-ASCII unicode digit timestamp, got %+v", unicodeTSResp)
	}
	badShapeResp := runPythonPluginJSON(t, signerPath, []string{"not-an-object"}, secEnv)
	if badShapeResp["error"] == nil || badShapeResp["error"] == "" {
		t.Fatalf("expected signer.py to reject non-object JSON, got %+v", badShapeResp)
	}

	// 4. Mutually exclusive proxy/worker flags must fail fast.
	var flagOut, flagErr bytes.Buffer
	if code := run([]string{"proxy", "--upstream-sock", "/tmp/a.sock", "--config", "/tmp/oap.yaml"}, &flagOut, &flagErr); code == 0 {
		t.Fatal("expected oap proxy --upstream-sock + --config to fail")
	}
	flagOut.Reset()
	flagErr.Reset()
	if code := run([]string{"worker", "--runner", "direct", "--allow-any-repo", "--proxy-sock", "/tmp/a.sock", "--config", "/tmp/oap.yaml"}, &flagOut, &flagErr); code == 0 {
		t.Fatal("expected oap worker --proxy-sock + --config to fail")
	}
}

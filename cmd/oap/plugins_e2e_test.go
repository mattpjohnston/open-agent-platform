package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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

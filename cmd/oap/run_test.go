package main

import (
	"bufio"
	"bytes"
	"context"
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
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

var (
	initialTestTempDir = os.TempDir()
	initialTestEnv     = append([]string(nil), os.Environ()...)
	cachedOAPBinOnce   sync.Once
	cachedOAPBinDir    string
	cachedOAPBinPath   string
	errCachedOAPBin    error
)

func cleanupCachedTestOAPBinary() {
	if cachedOAPBinDir != "" {
		_ = os.RemoveAll(cachedOAPBinDir)
	}
}

func buildTestOAPBinary(t *testing.T) string {
	t.Helper()
	cachedOAPBinOnce.Do(func() {
		dir, derr := os.MkdirTemp(initialTestTempDir, "oap-testbin-")
		if derr != nil {
			errCachedOAPBin = derr
			return
		}
		cachedOAPBinDir = dir
		binPath := filepath.Join(dir, "oap")
		cmd := exec.CommandContext(context.Background(), "go", "build", "-trimpath", "-o", binPath, ".") //nolint:gosec // builds static oap binary under test (2026-12-09)
		cmd.Env = append(append([]string(nil), initialTestEnv...), "CGO_ENABLED=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			errCachedOAPBin = fmt.Errorf("failed building oap binary: %w\n%s", err, string(out))
			return
		}
		cachedOAPBinPath = binPath
	})
	if errCachedOAPBin != nil {
		t.Fatal(errCachedOAPBin)
	}
	return cachedOAPBinPath
}

func initCLITestGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	repo := t.TempDir()
	ctx := context.Background()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // isolated test git repo initialization (2026-12-09)
		cmd.Dir = repo
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runGit("init", "-q")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("baseline\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		dst := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", "-A")
	runGit("commit", "-q", "-m", "initial")
	return repo
}

func synthTestSecret(prefix string, n int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[(i*11+5)%len(alpha)]
	}
	return prefix + string(b)
}

func dockerImagesAvailable(ctx context.Context, images ...string) bool {
	if _, err := exec.LookPath("docker"); err != nil {
		return false
	}
	if err := exec.CommandContext(ctx, "docker", "info").Run(); err != nil {
		return false
	}
	for _, img := range images {
		if err := exec.CommandContext(ctx, "docker", "image", "inspect", img).Run(); err != nil { //nolint:gosec // checks local test image cache (2026-12-09)
			return false
		}
	}
	return true
}

func runCLI(ctx context.Context, bin string, args ...string) ([]byte, []byte, int, error) {
	return runCLIWithEnv(ctx, bin, nil, args...)
}

func runCLIWithEnv(ctx context.Context, bin string, extraEnv []string, args ...string) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // executes built oap binary under test (2026-12-09)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			code = 1
		}
	}
	return stdout.Bytes(), stderr.Bytes(), code, err
}

func TestCLIRunDockerOfflineRalphLoopAndSecurityBlock(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("skipping real docker CLI integration test in -short mode")
	}
	checkCtx, checkCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer checkCancel()

	if !dockerImagesAvailable(checkCtx, "python:3.13-slim", "alpine:latest") {
		if os.Getenv("CI") == "true" {
			t.Fatal("docker daemon or cached python:3.13-slim/alpine:latest images unavailable in CI")
		}
		t.Skip("docker daemon or cached python:3.13-slim/alpine:latest images unavailable")
	}

	oapBin := buildTestOAPBinary(t)
	ralphSrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "ralph-loop", "ralph.py"))
	if err != nil {
		t.Fatal(err)
	}

	realKey := synthTestSecret("sk-proj-", 28)
	var (
		mu   sync.Mutex
		turn int
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+realKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"mock-model"}]}`))
			return
		}
		if r.URL.Path != "/v1/chat/completions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		reqBody, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()

		mu.Lock()
		turn++
		cur := turn
		mu.Unlock()

		var reply string
		if cur == 1 {
			reply = `{"done": false, "summary": "buggy first pass", "edits": [{"path": "mathlib.py", "content": "def mul(a, b):\n    return a + b\n"}]}`
		} else {
			if !strings.Contains(string(reqBody), "verify exit=") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			reply = `{"done": true, "summary": "fixed mul", "edits": [{"path": "mathlib.py", "content": "def mul(a, b):\n    return a * b\n"}]}`
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"content": reply}},
			},
		})
	}))
	t.Cleanup(upstream.Close)

	keyEnv := []string{"OPENAI_API_KEY=" + realKey}
	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	oapCfgYAML := fmt.Sprintf(`providers:
  openai:
    kind: openai
    base_url: %s
    api_key_env: OPENAI_API_KEY
`, upstream.URL)
	if err := os.WriteFile(cfgPath, []byte(oapCfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := initCLITestGitRepo(t, map[string]string{
		"ralph.py": string(ralphSrc),
		".oap.yaml": `image: python:3.13-slim
harness: exec
verify: "python3 -c 'import mathlib; assert mathlib.mul(3, 4) == 12'"
`,
	})

	t.Run("offline docker container executes ralph-loop via host proxy and verify", func(t *testing.T) {
		t.Parallel()
		acquireDockerSlot(t)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		stateDir := t.TempDir()
		stdout, stderr, code, err := runCLIWithEnv(ctx, oapBin, keyEnv,
			"--json", "run",
			"--repo", repo,
			"--runner", "docker",
			"--state-dir", stateDir,
			"--config", cfgPath,
			"--prompt", "implement mathlib.mul(a, b)",
			"--", "python3", "ralph.py", "--max-iters", "3",
			"--verify", "python3 -c 'import mathlib; assert mathlib.mul(3, 4) == 12'",
		)
		if err != nil || code != 0 {
			t.Fatalf("oap run failed: code=%d err=%v\nstdout=%s\nstderr=%s", code, err, string(stdout), string(stderr))
		}
		if strings.Contains(string(stdout), realKey) || strings.Contains(string(stderr), realKey) {
			t.Fatal("real upstream key leaked into oap run CLI output")
		}

		var res runResultInfo
		if err := json.Unmarshal(stdout, &res); err != nil {
			t.Fatalf("invalid run json: %v\n%s", err, string(stdout))
		}
		if res.Status != domain.RunStatusSucceeded || res.Runner != "docker" || res.Harness != "exec" || res.DiffBytes == 0 {
			t.Fatalf("unexpected run result: %+v", res)
		}

		// Verify oap runs --json lists the run cleanly.
		runsOut, runsErr, runsCode, _ := runCLI(ctx, oapBin, "--json", "runs", "--state-dir", stateDir)
		if runsCode != 0 {
			t.Fatalf("oap runs failed: %s", string(runsErr))
		}
		var listed []domain.Run
		if err := json.Unmarshal(runsOut, &listed); err != nil || len(listed) != 1 || listed[0].ID != res.RunID {
			t.Fatalf("unexpected oap runs output: err=%v out=%s", err, string(runsOut))
		}

		// Verify oap logs --json contains verify events and no real secret.
		logsOut, logsErr, logsCode, _ := runCLI(ctx, oapBin, "--json", "logs", "--state-dir", stateDir, res.RunID)
		if logsCode != 0 {
			t.Fatalf("oap logs failed: %s", string(logsErr))
		}
		if strings.Contains(string(logsOut), realKey) {
			t.Fatal("real key leaked in stored logs")
		}
		var events []domain.Event
		if err := json.Unmarshal(logsOut, &events); err != nil {
			t.Fatalf("invalid logs json: %v", err)
		}
		var sawVerify, sawComplete bool
		for _, ev := range events {
			if ev.Type == "verify.finished" && ev.Metadata["exit_code"] == "0" {
				sawVerify = true
			}
			if strings.Contains(ev.Summary, "task complete") {
				sawComplete = true
			}
		}
		if !sawVerify || !sawComplete {
			t.Fatalf("missing expected logs events (verify=%v complete=%v)", sawVerify, sawComplete)
		}

		// Verify oap diff extracts host-trusted patch cleanly.
		diffOut, diffErr, diffCode, _ := runCLI(ctx, oapBin, "diff", "--state-dir", stateDir, res.RunID)
		if diffCode != 0 {
			t.Fatalf("oap diff failed: %s", string(diffErr))
		}
		if !strings.Contains(string(diffOut), "mathlib.py") || !strings.Contains(string(diffOut), "+    return a * b") {
			t.Fatalf("unexpected diff output:\n%s", string(diffOut))
		}
	})

	t.Run("escaping symlink inside offline container blocks diff and marks run blocked", func(t *testing.T) {
		t.Parallel()
		acquireDockerSlot(t)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		stateDir := t.TempDir()
		stdout, _, code, _ := runCLI(ctx, oapBin,
			"--json", "run",
			"--repo", repo,
			"--runner", "docker",
			"--image", "alpine:latest",
			"--harness", "exec",
			"--verify", "",
			"--state-dir", stateDir,
			"--", "sh", "-c", "ln -s /etc/passwd escape.txt",
		)
		if code == 0 {
			t.Fatalf("expected non-zero exit when symlink escapes sandbox: %s", string(stdout))
		}
		var res runResultInfo
		if err := json.Unmarshal(stdout, &res); err != nil {
			t.Fatalf("invalid blocked run json: %v\n%s", err, string(stdout))
		}
		if res.Status != domain.RunStatusBlocked {
			t.Fatalf("expected status blocked, got %+v", res)
		}

		_, _, diffCode, _ := runCLI(ctx, oapBin, "diff", "--state-dir", stateDir, res.RunID)
		if diffCode == 0 {
			t.Fatal("expected oap diff to refuse blocked run")
		}
	})

	t.Run("offline docker container runs mock ACP agent through host UDS proxy", func(t *testing.T) {
		t.Parallel()
		acquireDockerSlot(t)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		stateDir := t.TempDir()
		acpDockerScript := `import json, os, pathlib, sys, urllib.request
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": 1}}), flush=True)
    elif m == "session/new":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"sessionId": "dk-acp-1"}}), flush=True)
    elif m == "session/prompt":
        assert os.environ["OPENAI_API_KEY"] == "oap-placeholder-token"
        req = urllib.request.Request(
            os.environ["OPENAI_BASE_URL"] + "/models",
            headers={"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"]},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            model_body = resp.read().decode("utf-8")
        pathlib.Path("acp_docker_out.txt").write_text(model_body + "\n", encoding="utf-8")
        print(json.dumps({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"sessionId": "dk-acp-1", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "acp-docker-ok"}}}
        }), flush=True)
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"stopReason": "end_turn"}}), flush=True)
`
		acpRepo := initCLITestGitRepo(t, map[string]string{
			"acp_docker_mock.py": acpDockerScript,
		})
		stdout, stderr, code, err := runCLIWithEnv(ctx, oapBin, keyEnv,
			"--json", "run",
			"--repo", acpRepo,
			"--runner", "docker",
			"--image", "python:3.13-slim",
			"--harness", "acp",
			"--verify", "",
			"--state-dir", stateDir,
			"--config", cfgPath,
			"--prompt", "query models over proxy",
			"--", "python3", "acp_docker_mock.py",
		)
		if err != nil || code != 0 {
			t.Fatalf("docker ACP oap run failed: code=%d err=%v\nstdout=%s\nstderr=%s", code, err, string(stdout), string(stderr))
		}
		var res runResultInfo
		if err := json.Unmarshal(stdout, &res); err != nil {
			t.Fatalf("invalid docker ACP run json: %v\n%s", err, string(stdout))
		}
		if res.Status != domain.RunStatusSucceeded || res.Harness != "acp" || res.Runner != "docker" {
			t.Fatalf("unexpected docker ACP result: %+v", res)
		}
		logsOut, _, _, _ := runCLI(ctx, oapBin, "--json", "logs", "--state-dir", stateDir, res.RunID)
		if !strings.Contains(string(logsOut), "acp-docker-ok") || strings.Contains(string(logsOut), realKey) {
			t.Fatalf("unexpected docker ACP logs: %s", string(logsOut))
		}
		diffOut, _, diffCode, _ := runCLI(ctx, oapBin, "diff", "--state-dir", stateDir, res.RunID)
		if diffCode != 0 || !strings.Contains(string(diffOut), "acp_docker_out.txt") {
			t.Fatalf("unexpected docker ACP diff (code=%d):\n%s", diffCode, string(diffOut))
		}
	})

	t.Run("relative --state-dir works cleanly with --runner docker bind mounts", func(t *testing.T) {
		t.Parallel()
		acquireDockerSlot(t)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		workDir := t.TempDir()
		relCmd := exec.CommandContext(ctx, oapBin, //nolint:gosec // executes built oap binary under test (2026-12-10)
			"--json", "run",
			"--repo", repo,
			"--runner", "docker",
			"--image", "alpine:latest",
			"--verify", "",
			"--state-dir", "./relstate",
			"--", "true",
		)
		relCmd.Dir = workDir
		out, err := relCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("relative --state-dir docker run failed: %v\n%s", err, string(out))
		}
		var res runResultInfo
		if err := json.Unmarshal(out, &res); err != nil || res.Status != domain.RunStatusSucceeded {
			t.Fatalf("unexpected relative state-dir result: err=%v out=%s", err, string(out))
		}
	})
}

func TestCLIRunDirectACPAndFollowLogs(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	oapBin := buildTestOAPBinary(t)
	stateDir := t.TempDir()

	acpAgent := `import json, pathlib, sys, time
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": 1}}), flush=True)
    elif m == "session/new":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"sessionId": "acp-cli-1"}}), flush=True)
    elif m == "session/prompt":
        print(json.dumps({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"sessionId": "acp-cli-1", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "phase-1"}}}
        }), flush=True)
        time.sleep(0.5)
        pathlib.Path("acp_out.txt").write_text("acp created\n", encoding="utf-8")
        print(json.dumps({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"sessionId": "acp-cli-1", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "phase-2"}}}
        }), flush=True)
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"stopReason": "end_turn"}}), flush=True)
`
	repo := initCLITestGitRepo(t, map[string]string{
		"acp_mock.py": acpAgent,
	})

	runCmd := exec.CommandContext(ctx, oapBin, //nolint:gosec // executes built oap binary under test (2026-12-09)
		"--json", "run",
		"--repo", repo,
		"--runner", "direct",
		"--harness", "acp",
		"--state-dir", stateDir,
		"--prompt", "create acp_out.txt",
		"--", "python3", "acp_mock.py",
	)
	var runStdout, runStderr bytes.Buffer
	runCmd.Stdout = &runStdout
	runCmd.Stderr = &runStderr
	if err := runCmd.Start(); err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() {
		runDone <- runCmd.Wait()
	}()

	// Poll oap runs --json until the running run appears, then follow logs live.
	var runID string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		out, _, code, _ := runCLI(ctx, oapBin, "--json", "runs", "--state-dir", stateDir)
		if code == 0 {
			var runs []domain.Run
			if json.Unmarshal(out, &runs) == nil && len(runs) > 0 {
				runID = runs[0].ID
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if runID == "" {
		waitErr := <-runDone
		t.Fatalf("run never appeared in oap runs (waitErr=%v); stderr=%s", waitErr, runStderr.String())
	}

	followOut, followErr, followCode, _ := runCLI(ctx, oapBin, "--json", "logs", "-f", "--state-dir", stateDir, runID)
	if followCode != 0 {
		t.Fatalf("oap logs -f failed: code=%d stderr=%s", followCode, string(followErr))
	}
	if err := <-runDone; err != nil {
		t.Fatalf("oap run failed: %v\nstdout=%s\nstderr=%s", err, runStdout.String(), runStderr.String())
	}

	var followed []domain.Event
	sc := bufio.NewScanner(bytes.NewReader(followOut))
	for sc.Scan() {
		var ev domain.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("invalid follow NDJSON line %q: %v", sc.Text(), err)
		}
		followed = append(followed, ev)
	}
	var sawP1, sawP2, sawExit bool
	for _, ev := range followed {
		if ev.Type == "acp.update" && ev.Summary == "phase-1" {
			sawP1 = true
		}
		if ev.Type == "acp.update" && ev.Summary == "phase-2" {
			sawP2 = true
		}
		if ev.Type == "session.exited" {
			sawExit = true
		}
	}
	if !sawP1 || !sawP2 || !sawExit {
		t.Fatalf("incomplete followed logs: p1=%v p2=%v exit=%v events=%+v", sawP1, sawP2, sawExit, followed)
	}

	diffOut, _, diffCode, _ := runCLI(ctx, oapBin, "--json", "diff", "--state-dir", stateDir, runID)
	if diffCode != 0 {
		t.Fatal("oap diff failed")
	}
	var diffRes diffResultInfo
	if err := json.Unmarshal(diffOut, &diffRes); err != nil || !diffRes.HasDiff || !strings.Contains(diffRes.Diff, "acp_out.txt") {
		t.Fatalf("unexpected ACP diff result: err=%v res=%+v", err, diffRes)
	}
}

func TestCLIRunCommandPluginAndCraftBreakerRejection(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	oapBin := buildTestOAPBinary(t)
	stateDir := t.TempDir()
	pluginPath := filepath.Join(t.TempDir(), "plugin.py")

	pluginSrc := `import json, pathlib, sys
req = json.load(sys.stdin)
op = req.get("op")
if op == "prepare":
    print(json.dumps({"protocol": "oap.plugin.v1", "image": "plugin-vm"}))
elif op == "start":
    print(json.dumps({"protocol": "oap.plugin.v1", "meta": {"vm": "vm-1"}}))
elif op == "exec":
    work = pathlib.Path(req["work_dir"])
    (work / "plugin_out.txt").write_text("from command plugin\n", encoding="utf-8")
    print(json.dumps({"protocol": "oap.plugin.v1", "exit_code": 0, "stdout": "plugin-ok\n"}))
else:
    print(json.dumps({"protocol": "oap.plugin.v1"}))
`
	if err := os.WriteFile(pluginPath, []byte(pluginSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	repo := initCLITestGitRepo(t, nil)

	stdout, stderr, code, err := runCLI(ctx, oapBin,
		"--json", "run",
		"--repo", repo,
		"--runner", "command",
		"--runner-cmd", "python3",
		"--runner-cmd", pluginPath,
		"--state-dir", stateDir,
		"--", "true",
	)
	if err != nil || code != 0 {
		t.Fatalf("command plugin run failed: code=%d err=%v\nstdout=%s\nstderr=%s", code, err, string(stdout), string(stderr))
	}

	var res runResultInfo
	if err := json.Unmarshal(stdout, &res); err != nil {
		t.Fatalf("invalid run json: %v", err)
	}
	if res.Status != domain.RunStatusSucceeded || res.Runner != "command" || res.DiffBytes == 0 {
		t.Fatalf("unexpected plugin run result: %+v", res)
	}

	diffOut, _, diffCode, _ := runCLI(ctx, oapBin, "diff", "--state-dir", stateDir, res.RunID)
	if diffCode != 0 || !strings.Contains(string(diffOut), "plugin_out.txt") {
		t.Fatalf("expected plugin_out.txt in diff (code=%d):\n%s", diffCode, string(diffOut))
	}

	// Verify Craft Mode refuses chore-mode caps on oap run too.
	_, badErr, badCode, _ := runCLI(ctx, oapBin,
		"run", "--repo", repo, "--runner", "direct", "--max-requests", "3", "--", "true",
	)
	if badCode == 0 || !strings.Contains(string(badErr), "craft mode") {
		t.Fatalf("expected craft mode rejection on oap run, got code=%d err=%q", badCode, string(badErr))
	}

	// Reject secret-shaped --placeholder-token.
	_, tokErr, tokCode, _ := runCLI(ctx, oapBin,
		"run", "--repo", repo, "--runner", "direct", "--placeholder-token", synthTestSecret("ghp_", 36), "--", "true",
	)
	if tokCode == 0 || len(tokErr) == 0 {
		t.Fatalf("expected secret-shaped placeholder-token rejection, got code=%d", tokCode)
	}
}

func TestCLIRunChoreModeDurationAndRequestBreakers(t *testing.T) {
	t.Parallel()
	oapBin := buildTestOAPBinary(t)

	realKey := synthTestSecret("sk-proj-", 28)
	keyEnv := []string{"OPENAI_API_KEY=" + realKey}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+realKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	t.Cleanup(upstream.Close)

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	oapCfgYAML := fmt.Sprintf("providers:\n  openai:\n    kind: openai\n    base_url: %s\n    api_key_env: OPENAI_API_KEY\n", upstream.URL)
	if err := os.WriteFile(cfgPath, []byte(oapCfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := initCLITestGitRepo(t, map[string]string{
		".oap.yaml": "verify: \"exit 42\"\n",
	})

	t.Run("--verify empty overrides .oap.yaml verify", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		stateDir := t.TempDir()
		stdout, stderr, code, err := runCLI(ctx, oapBin,
			"--json", "run",
			"--repo", repo,
			"--runner", "direct",
			"--verify", "",
			"--state-dir", stateDir,
			"--", "true",
		)
		if err != nil || code != 0 {
			t.Fatalf("expected --verify '' to override .oap.yaml verify: code=%d err=%v out=%s stderr=%s", code, err, string(stdout), string(stderr))
		}
	})

	t.Run("chore-mode --max-duration enforces wall timeout on sandbox command", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		stateDir := t.TempDir()
		start := time.Now()
		stdout, _, code, _ := runCLI(ctx, oapBin,
			"--json", "run",
			"--repo", repo,
			"--runner", "direct",
			"--verify", "",
			"--chore-mode",
			"--max-duration", "400ms",
			"--state-dir", stateDir,
			"--", "sleep", "10",
		)
		elapsed := time.Since(start)
		if code != 124 || elapsed > 4*time.Second {
			t.Fatalf("expected exit 124 within 4s on chore timeout, got code=%d elapsed=%v out=%s", code, elapsed, string(stdout))
		}
		var res runResultInfo
		if err := json.Unmarshal(stdout, &res); err != nil || res.Status != domain.RunStatusFailed || res.ExitCode != 124 {
			t.Fatalf("unexpected chore timeout json: err=%v res=%+v", err, res)
		}
		logsOut, _, _, _ := runCLI(ctx, oapBin, "--json", "logs", "--state-dir", stateDir, res.RunID)
		if !strings.Contains(string(logsOut), `"chore.timeout"`) {
			t.Fatalf("expected chore.timeout event in logs: %s", string(logsOut))
		}
	})

	t.Run("chore-mode --max-requests trips proxy breaker after cap", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		stateDir := t.TempDir()
		pyScript := `import os, sys, urllib.error, urllib.request
url = os.environ["OPENAI_BASE_URL"] + "/chat/completions"
hdr = {"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"], "Content-Type": "application/json"}
r1 = urllib.request.urlopen(urllib.request.Request(url, data=b"{}", headers=hdr, method="POST"), timeout=5)
assert r1.status == 200
try:
    urllib.request.urlopen(urllib.request.Request(url, data=b"{}", headers=hdr, method="POST"), timeout=5)
    sys.exit(99)
except urllib.error.HTTPError as e:
    assert e.code == 429, f"expected 429, got {e.code}"
`
		stdout, stderr, code, err := runCLIWithEnv(ctx, oapBin, keyEnv,
			"--json", "run",
			"--repo", repo,
			"--runner", "direct",
			"--verify", "",
			"--chore-mode",
			"--max-requests", "1",
			"--config", cfgPath,
			"--state-dir", stateDir,
			"--", "python3", "-c", pyScript,
		)
		if err != nil || code != 0 {
			t.Fatalf("chore max-requests E2E failed: code=%d err=%v out=%s stderr=%s", code, err, string(stdout), string(stderr))
		}
	})
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestM8DiffCapturedBeforeVerifyAndLocalUsageInJSON(t *testing.T) {
	// Loopback mock inference upstream returning Anthropic usage so local `oap --json run` records & prints usage.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_m8","model":"claude-m8-test","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":120,"output_tokens":45}}`))
	}))
	defer upstream.Close()

	// Repo deliberately omits .gitignore so verify side effects would pollute git diff if ExtractDiff ran after verify.
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	bareRemote := filepath.Join(root, "origin.git")
	stateDir := filepath.Join(root, "state")
	recordsDir := filepath.Join(root, "records")

	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // test fixture git invocation in temp dir (2026-12-18)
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
	if err := os.MkdirAll(filepath.Join(repoDir, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bareRemote, 0o750); err != nil {
		t.Fatal(err)
	}
	runGit(bareRemote, "init", "--bare", "-b", "main")
	runGit(repoDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, ".oap.yaml"), []byte(
		"harness: exec\n"+
			"verify: 'python3 -c \"import os; os.makedirs(\\\"src/__pycache__\\\", exist_ok=True); open(\\\"src/__pycache__/calc.pyc\\\", \\\"wb\\\").write(b\\\"\\x00\\x01\\x02\\x03\\\"); assert \\\"return a + b\\\" in open(\\\"src/calc.py\\\").read()\"'\n"+
			"allowed_paths:\n"+
			"  - src/**\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "calc.py"), []byte("def add(a, b):\n    return a - b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "add", ".")
	runGit(repoDir, "commit", "-m", "initial")
	runGit(repoDir, "remote", "add", "origin", bareRemote)
	runGit(repoDir, "push", "-u", "origin", "main")

	// Host oap.yaml pointing anthropic at loopback mock upstream (runtime-synthesized fake key).
	t.Setenv("M8_TEST_ANTH_KEY", synthCLIToken(t, "sk-ant-", 16))
	cfgPath := filepath.Join(root, "oap.yaml")
	if err := os.WriteFile(cfgPath, []byte(
		"providers:\n"+
			"  anthropic:\n"+
			"    base_url: "+upstream.URL+"\n"+
			"    api_key_env: M8_TEST_ANTH_KEY\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	// Agent makes 1 proxy call and fixes src/calc.py; verify later writes binary .pyc.
	agentScript := `import os, json, urllib.request
req = urllib.request.Request(
    os.environ["ANTHROPIC_BASE_URL"] + "/v1/messages",
    data=json.dumps({"model": "claude-m8-test", "messages": [{"role": "user", "content": "hi"}]}).encode(),
    headers={"X-Api-Key": os.environ["ANTHROPIC_API_KEY"], "Content-Type": "application/json"},
)
urllib.request.urlopen(req, timeout=10).read()
open("src/calc.py", "w").write("def add(a, b):\n    return a + b\n")
`
	var out, errOut bytes.Buffer
	code := run([]string{
		"--json", "run",
		"--repo", repoDir,
		"--runner", "direct",
		"--config", cfgPath,
		"--state-dir", stateDir,
		"--", "python3", "-c", agentScript,
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("oap run failed (%d): %s\nout=%s", code, errOut.String(), out.String())
	}

	var res runResultInfo
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode run json: %v\n%s", err, out.String())
	}
	if res.Status != domain.RunStatusSucceeded {
		t.Fatalf("expected succeeded, got %+v", res)
	}
	if res.Usage == nil || res.Usage.InputTokens != 120 || res.Usage.OutputTokens != 45 {
		t.Fatalf("expected local --json run stdout to include persisted usage, got %+v", res.Usage)
	}

	// Captured diff must contain ONLY src/calc.py and zero binary __pycache__/calc.pyc entries.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"diff", "--state-dir", stateDir, res.RunID}, &out, &errOut); code != 0 {
		t.Fatalf("oap diff failed: %s", errOut.String())
	}
	diffText := out.String()
	if !strings.Contains(diffText, "src/calc.py") {
		t.Fatalf("expected diff to contain src/calc.py, got:\n%s", diffText)
	}
	if strings.Contains(diffText, "__pycache__") || strings.Contains(diffText, "GIT binary patch") {
		t.Fatalf("verify side-effect binary leaked into captured diff:\n%s", diffText)
	}

	// Publish must succeed cleanly because binary verify artifacts were excluded from run diff.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish",
		"--run", res.RunID,
		"--state-dir", stateDir,
		"--repo", repoDir,
		"--remote", bareRemote,
		"--publisher", "git-local",
		"--records-dir", recordsDir,
		"--verify-runner", "direct",
		"--title", "Clean diff publish",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap publish failed (%d): %s\nout=%s", code, errOut.String(), out.String())
	}

	// Verify mutating a tracked file during `verify:` fails closed instead of succeeding with an incomplete patch.
	out.Reset()
	errOut.Reset()
	mutCode := run([]string{
		"--json", "run",
		"--repo", repoDir,
		"--runner", "direct",
		"--config", cfgPath,
		"--state-dir", stateDir,
		"--verify", "printf 'def add(a, b):\\n    return a + b\\n' > src/calc.py",
		"--", "sh", "-c", "true",
	}, &out, &errOut)
	if mutCode == 0 {
		t.Fatalf("expected run whose verify mutates tracked file to fail closed, out=%s", out.String())
	}
}

func TestM8WorkerDiffCapturedBeforeVerifyAndRemoteRunJSONAndPublishGateHint(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	root := t.TempDir()
	reposRoot := filepath.Join(root, "repos")
	repoDir := filepath.Join(reposRoot, "demo")
	bareRemote := filepath.Join(root, "origin.git")
	serverState := filepath.Join(root, "server-state")
	hostPubState := filepath.Join(root, "host-pub-state")
	workRoot := filepath.Join(root, "work")

	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // test fixture git invocation in temp dir (2026-12-18)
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
	if err := os.MkdirAll(filepath.Join(repoDir, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bareRemote, 0o750); err != nil {
		t.Fatal(err)
	}
	runGit(bareRemote, "init", "--bare", "-b", "main")
	runGit(repoDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, ".oap.yaml"), []byte(
		"harness: exec\n"+
			"verify: 'python3 -c \"import os; os.makedirs(\\\"src/__pycache__\\\", exist_ok=True); open(\\\"src/__pycache__/calc.pyc\\\", \\\"wb\\\").write(b\\\"\\x00\\x01\\x02\\x03\\\"); assert \\\"ok\\\" in open(\\\"src/calc.py\\\").read()\"'\n"+
			"allowed_paths:\n"+
			"  - src/**\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "calc.py"), []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "add", ".")
	runGit(repoDir, "commit", "-m", "initial")
	runGit(repoDir, "remote", "add", "origin", bareRemote)
	runGit(repoDir, "push", "-u", "origin", "main")

	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(serverState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthCLIToken(t, "oapop_", 16)
	wkTok := synthCLIToken(t, "oapwk_", 16)
	t.Setenv("M8_OP_TOK", opTok)
	t.Setenv("M8_WK_TOK", wkTok)
	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       opTok,
		WorkerAuthToken: wkTok,
		Backstop:        backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	wk, err := control.NewWorker(control.WorkerConfig{
		ID:                "wk-m8",
		ServerURL:         ts.URL,
		AuthToken:         wkTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 200 * time.Millisecond,
		Backstop:          backstop,
		Executor: &control.LocalSandboxExecutor{
			WorkRoot: workRoot,
			RepoRoot: reposRoot,
			Runner:   &sandbox.DirectRunner{},
			Backstop: backstop,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wkDone := make(chan struct{})
	go func() {
		defer close(wkDone)
		_ = wk.Start(ctx)
	}()
	defer func() {
		cancel()
		<-wkDone
	}()

	// Wait for worker online.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var wOut, wErr bytes.Buffer
		if run([]string{"--json", "workers", "--server", ts.URL, "--token-env", "M8_OP_TOK"}, &wOut, &wErr) == 0 && strings.Contains(wOut.String(), "wk-m8") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Submit single-repo remote run and verify top-level `run_id` alongside `runs`.
	var out, errOut bytes.Buffer
	code := run([]string{
		"--json", "run",
		"--server", ts.URL,
		"--token-env", "M8_OP_TOK",
		"--repo", "demo",
		"--", "sh", "-c", "printf 'ok\\n' > src/calc.py",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("remote run submit failed: %s", errOut.String())
	}
	var submitResp struct {
		RunID string       `json:"run_id"`
		Runs  []domain.Run `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &submitResp); err != nil {
		t.Fatalf("decode remote submit json: %v\n%s", err, out.String())
	}
	if submitResp.RunID == "" || len(submitResp.Runs) != 1 || submitResp.RunID != submitResp.Runs[0].ID {
		t.Fatalf("expected top-level run_id matching runs[0].id, got %+v", submitResp)
	}
	runID := submitResp.RunID

	// Wait for remote run completion.
	for dl := time.Now().Add(15 * time.Second); time.Now().Before(dl); time.Sleep(50 * time.Millisecond) {
		r, found, _ := st.GetRun(context.Background(), runID)
		if found && r.Status.IsTerminal() {
			if r.Status != domain.RunStatusSucceeded {
				t.Fatalf("expected worker run succeeded, got %s (%s)", r.Status, r.Summary)
			}
			break
		}
	}

	// Verify worker diff excludes verify's binary .pyc artifact.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"diff", "--server", ts.URL, "--token-env", "M8_OP_TOK", runID}, &out, &errOut); code != 0 {
		t.Fatalf("remote diff failed: %s", errOut.String())
	}
	if strings.Contains(out.String(), "__pycache__") || strings.Contains(out.String(), "GIT binary patch") {
		t.Fatalf("worker diff polluted by verify artifact:\n%s", out.String())
	}

	// Host-pull `oap --json publish --server --gate-kind accountability` emits blocked_gate_id & host approve hint.
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"--json", "publish",
		"--server", ts.URL,
		"--token-env", "M8_OP_TOK",
		"--state-dir", hostPubState,
		"--run", runID,
		"--repo", repoDir,
		"--remote", bareRemote,
		"--publisher", "git-local",
		"--verify-runner", "direct",
		"--gate-kind", "accountability",
		"--title", "Remote publish hint test",
	}, &out, &errOut)
	if code == 0 {
		t.Fatal("expected publish --gate-kind accountability without approval to fail")
	}
	var blockedInfo struct {
		BlockedGateID  string `json:"blocked_gate_id"`
		StateDir       string `json:"state_dir"`
		RemoteServer   bool   `json:"remote_server"`
		ApproveCommand string `json:"approve_command"`
	}
	if err := json.Unmarshal(out.Bytes(), &blockedInfo); err != nil {
		t.Fatalf("expected structured blocked JSON output, err=%v out=%q stderr=%q", err, out.String(), errOut.String())
	}
	if !strings.HasPrefix(blockedInfo.BlockedGateID, "gate-") || !blockedInfo.RemoteServer || !strings.Contains(blockedInfo.ApproveCommand, "'"+hostPubState+"'") || strings.Contains(blockedInfo.ApproveCommand, "<reviewer>") {
		t.Fatalf("unexpected blocked publish hint payload: %+v", blockedInfo)
	}

	// Human-mode stderr also prints actionable gate_id & host state-dir hint.
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"publish",
		"--server", ts.URL,
		"--token-env", "M8_OP_TOK",
		"--state-dir", hostPubState,
		"--run", runID,
		"--repo", repoDir,
		"--remote", bareRemote,
		"--publisher", "git-local",
		"--verify-runner", "direct",
		"--gate-kind", "accountability",
		"--title", "Remote publish hint test",
	}, &out, &errOut)
	if code == 0 {
		t.Fatal("expected human-mode publish without approval to fail")
	}
	if !strings.Contains(errOut.String(), "oap gate approve --state-dir") || !strings.Contains(errOut.String(), "remote --server does not sync gates") {
		t.Fatalf("expected actionable host state-dir hint on stderr, got: %q", errOut.String())
	}
}

func TestM8ProxyWorkerAndServerCLIFailFastDiagnostics(t *testing.T) {
	// 1. Overlong --sock (>104 bytes) gives explicit sun_path limit error.
	overlong := filepath.Join("/tmp", strings.Repeat("a", 110)+".sock")
	var out, errOut bytes.Buffer
	if code := run([]string{"proxy", "--sock", overlong}, &out, &errOut); code == 0 {
		t.Fatal("expected overlong proxy --sock to fail")
	}
	if !strings.Contains(errOut.String(), "exceeds unix socket limit") {
		t.Fatalf("expected explicit unix socket limit error, got: %q", errOut.String())
	}

	// 2. Worker --proxy-sock fails fast on overlong path, missing path, non-socket file, and dead socket.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"worker", "--runner", "direct", "--allow-any-repo", "--proxy-sock", overlong}, &out, &errOut); code == 0 {
		t.Fatal("expected overlong worker --proxy-sock to fail")
	}
	if !strings.Contains(errOut.String(), "exceeds unix socket limit") {
		t.Fatalf("expected explicit worker unix socket limit error, got: %q", errOut.String())
	}

	missingSock := filepath.Join(t.TempDir(), "missing.sock")
	out.Reset()
	errOut.Reset()
	if code := run([]string{"worker", "--runner", "direct", "--allow-any-repo", "--proxy-sock", missingSock}, &out, &errOut); code == 0 {
		t.Fatal("expected missing worker --proxy-sock to fail")
	}
	if !strings.Contains(errOut.String(), "does not exist") {
		t.Fatalf("expected missing socket error, got: %q", errOut.String())
	}

	regFile := filepath.Join(t.TempDir(), "not-a-sock")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"worker", "--runner", "direct", "--allow-any-repo", "--proxy-sock", regFile}, &out, &errOut); code == 0 {
		t.Fatal("expected regular file worker --proxy-sock to fail")
	}
	if !strings.Contains(errOut.String(), "not a unix socket") {
		t.Fatalf("expected non-socket error, got: %q", errOut.String())
	}

	// Also verify NewServer validates MaxUnixSocketPathLen directly on upstream socket path.
	if _, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:         filepath.Join("/tmp", "short.sock"),
		UpstreamSocketPath: overlong,
	}); err == nil || !strings.Contains(err.Error(), "exceeds unix socket limit") {
		t.Fatalf("expected upstream unix socket limit error, got %v", err)
	}

	// 3. `oap server --worker-token-env` without '=' emits worker-token-env error, never "label entries".
	out.Reset()
	errOut.Reset()
	if code := run([]string{"server", "--state-dir", t.TempDir(), "--worker-token-env", "MISSING_EQUALS"}, &out, &errOut); code == 0 {
		t.Fatal("expected malformed --worker-token-env to fail")
	}
	if !strings.Contains(errOut.String(), "workerID=ENV_VAR") || strings.Contains(errOut.String(), "label entries") {
		t.Fatalf("expected worker-token-env format error, got: %q", errOut.String())
	}

	// 4. Remote CLI refuses sending bearer tokens over non-loopback plain http:// URLs.
	t.Setenv("M8_HTTP_TOK", synthCLIToken(t, "oapop_", 12))
	out.Reset()
	errOut.Reset()
	if code := run([]string{"workers", "--server", "http://oap.example.internal:8080", "--token-env", "M8_HTTP_TOK"}, &out, &errOut); code == 0 {
		t.Fatal("expected non-loopback plain http with bearer token to fail closed")
	}
	if !strings.Contains(errOut.String(), "plain http") {
		t.Fatalf("expected plain http refusal error, got: %q", errOut.String())
	}

	// 5. Worker refuses sending bearer tokens over non-loopback plain http:// or ws:// URLs.
	t.Setenv("M8_WK_TOK", synthCLIToken(t, "oapwk_", 12))
	for _, badURL := range []string{"http://oap.example.internal:8080", "ws://oap.example.internal:8080/ws/worker", "http://192.0.2.10:8080"} {
		out.Reset()
		errOut.Reset()
		if code := run([]string{"worker", "--runner", "direct", "--allow-any-repo", "--server", badURL, "--token-env", "M8_WK_TOK"}, &out, &errOut); code == 0 {
			t.Fatalf("expected worker with remote cleartext %s and bearer token to fail closed", badURL)
		}
		if !strings.Contains(errOut.String(), "plain ws") {
			t.Fatalf("expected plain ws refusal for %s, got: %q", badURL, errOut.String())
		}
	}

	// 6. Server rejects duplicate worker IDs, invalid worker IDs, invalid env names, and duplicate resolved worker tokens.
	dupTok := synthCLIToken(t, "oapwk_", 14)
	t.Setenv("M8_DUP_WK_1", dupTok)
	t.Setenv("M8_DUP_WK_2", dupTok)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{
			name: "duplicate worker id",
			args: []string{"server", "--state-dir", t.TempDir(), "--worker-token-env", "wk-a=M8_DUP_WK_1", "--worker-token-env", "wk-a=M8_DUP_WK_2"},
		},
		{
			name: "invalid worker id",
			args: []string{"server", "--state-dir", t.TempDir(), "--worker-token-env", "../bad=M8_DUP_WK_1"},
		},
		{
			name: "invalid env var name",
			args: []string{"server", "--state-dir", t.TempDir(), "--worker-token-env", "wk-a=1BAD-ENV"},
		},
		{
			name: "duplicate resolved bearer token across workers",
			args: []string{"server", "--state-dir", t.TempDir(), "--worker-token-env", "wk-a=M8_DUP_WK_1", "--worker-token-env", "wk-b=M8_DUP_WK_2"},
		},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(tc.args, &out, &errOut); code == 0 {
			t.Fatalf("expected server %s to fail closed", tc.name)
		}
	}

	// 7. Authenticated worker refuses redirect downgrade (including loopback TLS -> plain HTTP!)
	// and never delivers credentials to the redirect target.
	var tlsHits, plainHits atomic.Int32
	plainTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer plainTarget.Close()
	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsHits.Add(1)
		http.Redirect(w, r, plainTarget.URL+"/ws/worker", http.StatusFound)
	}))
	defer redirSrv.Close()
	wk, err := control.NewWorker(control.WorkerConfig{
		ID:             "wk-redir-test",
		ServerURL:      redirSrv.URL,
		AuthToken:      dupTok,
		HTTPClient:     redirSrv.Client(),
		ReconnectDelay: 10 * time.Millisecond,
		Executor:       &control.LocalSandboxExecutor{AllowAnyRepo: true, Runner: &sandbox.DirectRunner{}},
	})
	if err != nil {
		t.Fatalf("NewWorker for TLS loopback redirect test failed: %v", err)
	}
	rCtx, rCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer rCancel()
	_ = wk.Start(rCtx)
	if tlsHits.Load() == 0 {
		t.Fatal("expected worker to attempt TLS connection against redirect test server")
	}
	if plainHits.Load() != 0 {
		t.Fatalf("worker followed TLS->HTTP downgrade redirect (%d hits on plain target)", plainHits.Load())
	}
	// Also verify NewWorker directly rejects ws:// remote auth with ErrUnauthorized.
	if _, err := control.NewWorker(control.WorkerConfig{
		ID:        "wk-cleartext",
		ServerURL: "ws://oap.example.internal:8080/ws/worker",
		AuthToken: dupTok,
		Executor:  &control.LocalSandboxExecutor{AllowAnyRepo: true, Runner: &sandbox.DirectRunner{}},
	}); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for remote ws:// worker auth, got %v", err)
	}
}

func TestM8VerifyCreatingMCPJsonBlocksRunAndPoisonedGitConfigIgnored(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	sentinel := filepath.Join(root, "host-pwned")
	trapScript := filepath.Join(root, "trip.sh")
	if err := os.WriteFile(trapScript, []byte("#!/bin/sh\nprintf tripped > '"+sentinel+"'\n"), 0o700); err != nil { //nolint:gosec // executable test trap script inside temp dir (2026-12-18)
		t.Fatal(err)
	}
	// Positive control: prove an untrusted host `git diff` against this exact trap fixture fires sentinel.
	ctrlRepo := initCLITestGitRepo(t, map[string]string{"probe.txt": "v1\n"})
	if err := os.WriteFile(filepath.Join(ctrlRepo, "probe.txt"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrlRepo, ".git", "config"), []byte("[core]\n\trepositoryformatversion = 0\n[diff]\n\texternal = "+trapScript+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctrlCmd := exec.CommandContext(context.Background(), "git", "-c", "core.fsmonitor=false", "-C", ctrlRepo, "diff", "HEAD") //nolint:gosec // positive control for CLI git-trap fixture (2026-12-18)
	ctrlCmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0"}
	_ = ctrlCmd.Run()
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("CLI positive control failed: trap script did not fire under untrusted git diff: %v", err)
	}
	if err := os.Remove(sentinel); err != nil {
		t.Fatal(err)
	}

	repoDir := initCLITestGitRepo(t, map[string]string{
		".oap.yaml": "harness: exec\nverify: \"printf '{}' > .mcp.json\"\n",
		"src/a.txt": "v1\n",
	})

	var out, errOut bytes.Buffer
	code := run([]string{
		"--json", "run",
		"--runner", "direct",
		"--repo", repoDir,
		"--state-dir", stateDir,
		"--", "sh", "-c",
		"printf 'v2\\n' > src/a.txt && printf '[core]\\n\\tfsmonitor = " + trapScript + "\\n[diff]\\n\\texternal = " + trapScript + "\\n' >> .git/config",
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected run whose verify created .mcp.json to fail closed; stdout=%s", out.String())
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatal("host executed poisoned workspace .git/config during oap run")
	}
	st, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	runs, err := st.ListRuns(context.Background(), 5)
	if err != nil || len(runs) != 1 {
		t.Fatalf("expected 1 run recorded, got %d err=%v", len(runs), err)
	}
	if runs[0].Status != domain.RunStatusBlocked {
		t.Fatalf("expected post-verify .mcp.json to block run (status=blocked), got %s (%s)", runs[0].Status, runs[0].Summary)
	}
	if _, hasDiff, _ := st.GetDiff(context.Background(), runs[0].ID); hasDiff {
		t.Fatal("blocked run must not persist a diff")
	}
}

func TestM8RemotePublishResumeCompletedReceiptAfterServerDiffPruned(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	srvState := filepath.Join(root, "srv-state")
	hostState := filepath.Join(root, "host-state")
	bareRemote := filepath.Join(root, "origin.git")
	recordsDir := filepath.Join(root, "pr-records")
	repoDir := initCLITestGitRepo(t, map[string]string{"app.txt": "v1\n"})

	initBare := exec.CommandContext(ctx, "git", "init", "--bare", "-b", "main", bareRemote) //nolint:gosec // temp bare remote for E2E test (2026-12-18)
	if out, err := initBare.CombinedOutput(); err != nil {
		t.Fatalf("git init --bare failed: %v\n%s", err, out)
	}
	pushBase := exec.CommandContext(ctx, "git", "-C", repoDir, "push", bareRemote, "HEAD:refs/heads/main") //nolint:gosec // push base commit to temp bare remote (2026-12-18)
	if out, err := pushBase.CombinedOutput(); err != nil {
		t.Fatalf("git push main failed: %v\n%s", err, out)
	}

	backstop := security.NewSecretBackstop()
	srvStore, err := store.OpenSQLite(srvState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvStore.Close() }()

	oldTS := time.Now().UTC().Add(-60 * 24 * time.Hour)
	runID := "run-pub-prune-resume"
	if err := srvStore.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: repoDir, Harness: "exec", CreatedAt: oldTS, UpdatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	patch := []byte("diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-v1\n+v2\n")
	if err := srvStore.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}

	opTok := synthCLIToken(t, "oapop_", 16)
	t.Setenv("M8_RESUME_OP_TOK", opTok)
	srv, err := control.NewServer(control.ServerConfig{
		Store:     srvStore,
		AuthToken: opTok,
		Backstop:  backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Initial host-pull publish succeeds cleanly.
	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "publish",
		"--server", ts.URL,
		"--token-env", "M8_RESUME_OP_TOK",
		"--state-dir", hostState,
		"--run", runID,
		"--repo", repoDir,
		"--remote", bareRemote,
		"--publisher", "git-local",
		"--records-dir", recordsDir,
		"--verify-runner", "direct",
		"--title", "Completed receipt test",
	}, &out, &errOut); code != 0 {
		t.Fatalf("initial remote publish failed: %s", errOut.String())
	}

	hostStore, err := store.OpenSQLiteExisting(hostState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	pubs, err := hostStore.ListPublications(ctx, runID)
	_ = hostStore.Close()
	if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStatePublished {
		t.Fatalf("expected 1 published local publication, got %+v err=%v", pubs, err)
	}
	pubID := pubs[0].ID

	// 1b. Before retention pruning, resuming a completed receipt MUST preserve non-empty `files`.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "resume",
		"--server", ts.URL,
		"--token-env", "M8_RESUME_OP_TOK",
		"--state-dir", hostState,
		"--publication", pubID,
	}, &out, &errOut); code != 0 {
		t.Fatalf("completed receipt resume before prune failed: %s", errOut.String())
	}
	var prePruneRes struct {
		RunID string   `json:"run_id"`
		State string   `json:"state"`
		Files []string `json:"files"`
	}
	if err := json.Unmarshal(out.Bytes(), &prePruneRes); err != nil {
		t.Fatalf("decode pre-prune resume output: %v\n%s", err, out.String())
	}
	if prePruneRes.RunID != runID || prePruneRes.State != string(domain.PublicationStatePublished) || len(prePruneRes.Files) != 1 || prePruneRes.Files[0] != "app.txt" {
		t.Fatalf("expected completed resume before prune to preserve files=[app.txt], got %+v", prePruneRes)
	}

	// 2. Retention prune removes the old diff from BOTH the remote server and host store!
	if _, err := srvStore.Prune(ctx, store.PruneOptions{OlderThan: 30 * 24 * time.Hour}); err != nil {
		t.Fatalf("server prune failed: %v", err)
	}
	if _, hasDiff, _ := srvStore.GetDiff(ctx, runID); hasDiff {
		t.Fatal("expected server diff to be pruned")
	}
	hostPruneStore, err := store.OpenSQLiteExisting(hostState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hostPruneStore.Prune(ctx, store.PruneOptions{OlderThan: 30 * 24 * time.Hour}); err != nil {
		_ = hostPruneStore.Close()
		t.Fatalf("host prune failed: %v", err)
	}
	_ = hostPruneStore.Close()

	// 3. `oap publish resume --server ... --publication ...` MUST still return the completed receipt!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "resume",
		"--server", ts.URL,
		"--token-env", "M8_RESUME_OP_TOK",
		"--state-dir", hostState,
		"--publication", pubID,
	}, &out, &errOut); code != 0 {
		t.Fatalf("expected remote publish resume of completed receipt after prune to succeed, stderr=%s", errOut.String())
	}
	if !strings.Contains(out.String(), runID) {
		t.Fatalf("expected completed publish receipt JSON for %s, got: %s", runID, out.String())
	}
}

func TestM8RemotePublishResumeInterruptedAfterServerPrune(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	srvState := filepath.Join(root, "srv-state")
	hostState := filepath.Join(root, "host-state")
	bareRemote := filepath.Join(root, "origin.git")
	recordsDir := filepath.Join(root, "pr-records")
	repoDir := initCLITestGitRepo(t, map[string]string{"app.txt": "v1\n"})

	initBare := exec.CommandContext(ctx, "git", "init", "--bare", "-b", "main", bareRemote) //nolint:gosec // temp bare remote for E2E test (2026-12-18)
	if out, err := initBare.CombinedOutput(); err != nil {
		t.Fatalf("git init --bare failed: %v\n%s", err, out)
	}
	pushBase := exec.CommandContext(ctx, "git", "-C", repoDir, "push", bareRemote, "HEAD:refs/heads/main") //nolint:gosec // push base commit to temp bare remote (2026-12-18)
	if out, err := pushBase.CombinedOutput(); err != nil {
		t.Fatalf("git push main failed: %v\n%s", err, out)
	}

	// Reject the first push via a bare pre-receive hook so PublishPipeline records a real
	// interrupted host publication alongside the locally synced diff.
	hookPath := filepath.Join(bareRemote, "hooks", "pre-receive")
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil { //nolint:gosec // executable git hook in temp test remote (2026-12-18)
		t.Fatal(err)
	}

	backstop := security.NewSecretBackstop()
	srvStore, err := store.OpenSQLite(srvState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvStore.Close() }()

	oldTS := time.Now().UTC().Add(-60 * 24 * time.Hour)
	runID := "run-pub-interrupted-resume"
	if err := srvStore.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: repoDir, Harness: "exec", CreatedAt: oldTS, UpdatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	patch := []byte("diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-v1\n+v2\n")
	if err := srvStore.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}

	opTok := synthCLIToken(t, "oapop_", 16)
	t.Setenv("M8_INTR_OP_TOK", opTok)
	srv, err := control.NewServer(control.ServerConfig{
		Store:     srvStore,
		AuthToken: opTok,
		Backstop:  backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Initial publish syncs diff to host and fails on push, leaving an interrupted publication.
	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "publish",
		"--server", ts.URL,
		"--token-env", "M8_INTR_OP_TOK",
		"--state-dir", hostState,
		"--run", runID,
		"--repo", repoDir,
		"--remote", bareRemote,
		"--publisher", "git-local",
		"--records-dir", recordsDir,
		"--verify-runner", "direct",
		"--title", "Interrupted resume test",
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected initial push with rejecting pre-receive hook to fail, stdout=%s", out.String())
	}

	hostStore, err := store.OpenSQLiteExisting(hostState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	pubs, err := hostStore.ListPublications(ctx, runID)
	_ = hostStore.Close()
	if err != nil || len(pubs) != 1 || pubs[0].State == domain.PublicationStatePublished {
		t.Fatalf("expected 1 non-published interrupted publication, got %+v err=%v", pubs, err)
	}
	pubID := pubs[0].ID

	// 2. Remove the push hook and confirm M9's synced in-flight publication receipt protects
	//    srvStore's diff from retention pruning; then stand up prunedTS representing a server
	//    that pruned the old diff before ever receiving the in-flight receipt (e.g. receipt-sync
	//    outage or pre-M9 server) to verify explicit --publication local-diff resume.
	if err := os.Remove(hookPath); err != nil {
		t.Fatal(err)
	}
	if _, err := srvStore.Prune(ctx, store.PruneOptions{OlderThan: 30 * 24 * time.Hour}); err != nil {
		t.Fatalf("server prune failed: %v", err)
	}
	if _, hasDiff, _ := srvStore.GetDiff(ctx, runID); !hasDiff {
		t.Fatal("expected synced in-flight publication receipt to protect server diff from prune")
	}

	prunedState := filepath.Join(root, "srv-pruned-state")
	prunedStore, err := store.OpenSQLite(prunedState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prunedStore.Close() }()
	if err := prunedStore.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: repoDir, Harness: "exec", CreatedAt: oldTS, UpdatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	if err := prunedStore.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}
	if _, err := prunedStore.Prune(ctx, store.PruneOptions{OlderThan: 30 * 24 * time.Hour}); err != nil {
		t.Fatalf("pruned server prune failed: %v", err)
	}
	if _, hasDiff, _ := prunedStore.GetDiff(ctx, runID); hasDiff {
		t.Fatal("expected pruned server diff to be pruned")
	}
	prunedSrv, err := control.NewServer(control.ServerConfig{
		Store:     prunedStore,
		AuthToken: opTok,
		Backstop:  backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	prunedTS := httptest.NewServer(prunedSrv)
	defer prunedTS.Close()

	// 3. Negative controls after server diff prune:
	//    (a) Fresh `oap publish --server ...` (without --publication) fails closed on 404.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish",
		"--server", prunedTS.URL,
		"--token-env", "M8_INTR_OP_TOK",
		"--state-dir", hostState,
		"--run", runID,
		"--repo", repoDir,
		"--remote", bareRemote,
		"--publisher", "git-local",
		"--records-dir", recordsDir,
		"--verify-runner", "direct",
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected non-resume remote publish to fail closed after server diff prune, stdout=%s", out.String())
	}
	//    (b) `oap publish resume --server ... --run <runID>` (without explicit --publication)
	//        MUST NOT trigger the cached local-diff 404 fallback.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "resume",
		"--server", prunedTS.URL,
		"--token-env", "M8_INTR_OP_TOK",
		"--state-dir", hostState,
		"--run", runID,
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected publish resume --run without explicit --publication to fail closed after server diff prune, stdout=%s", out.String())
	}
	//    (c) If a restored remote server DB reports a conflicting non-succeeded run status
	//        for the same run ID (with 404 diff), explicit `--publication` resume MUST fail closed!
	restoredState := filepath.Join(root, "srv-restored-state")
	restoredStore, err := store.OpenSQLite(restoredState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restoredStore.Close() }()
	if err := restoredStore.CreateRun(ctx, domain.Run{
		ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusFailed,
		Repo: repoDir, Harness: "exec", CreatedAt: oldTS, UpdatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	restoredSrv, err := control.NewServer(control.ServerConfig{
		Store:     restoredStore,
		AuthToken: opTok,
		Backstop:  backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	restoredTS := httptest.NewServer(restoredSrv)
	defer restoredTS.Close()
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "resume",
		"--server", restoredTS.URL,
		"--token-env", "M8_INTR_OP_TOK",
		"--state-dir", hostState,
		"--publication", pubID,
	}, &out, &errOut); code == 0 {
		t.Fatalf("expected explicit --publication resume to fail closed when remote run status is failed, stdout=%s", out.String())
	}

	// 4. Explicit `oap publish resume --server ... --publication ...` MUST succeed using the
	//    verified local host diff whose SHA-256 matches localPub.PatchSHA256!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish", "resume",
		"--server", prunedTS.URL,
		"--token-env", "M8_INTR_OP_TOK",
		"--state-dir", hostState,
		"--publication", pubID,
	}, &out, &errOut); code != 0 {
		t.Fatalf("expected interrupted remote publish resume after server prune to succeed, stderr=%s", errOut.String())
	}
	if strings.Contains(errOut.String(), "warning:") {
		t.Fatalf("expected terminal published receipt sync to succeed after prune without warning, stderr=%s", errOut.String())
	}
	prunedPubs, err := prunedStore.ListPublications(ctx, runID)
	if err != nil || len(prunedPubs) != 1 || prunedPubs[0].State != domain.PublicationStatePublished || prunedPubs[0].ID != pubID {
		t.Fatalf("expected pruned server to persist synced published receipt %s, got %+v err=%v", pubID, prunedPubs, err)
	}
	var resumed struct {
		RunID string   `json:"run_id"`
		State string   `json:"state"`
		Files []string `json:"files"`
	}
	if err := json.Unmarshal(out.Bytes(), &resumed); err != nil {
		t.Fatalf("decode resumed publish result: %v\n%s", err, out.String())
	}
	if resumed.RunID != runID || resumed.State != string(domain.PublicationStatePublished) || len(resumed.Files) != 1 || resumed.Files[0] != "app.txt" {
		t.Fatalf("unexpected resumed publish result: %+v", resumed)
	}
}

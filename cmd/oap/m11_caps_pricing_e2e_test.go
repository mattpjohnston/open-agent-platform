package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func TestM11CLIRunPricingChoreSpendCapCraftUnlimitedAndVerifyTimeoutCeilings(t *testing.T) {
	// Uses t.Setenv for env ceiling checks; keep non-parallel.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/chat/completions" {
			// 50k prompt (40k cached) + 10k completion:
			// Custom model rate: $10/1M input, $1/1M cached, $20/1M output
			// = (10k*10 + 40k*1 + 10k*20)/1e6 = (100k + 40k + 200k)/1e6 = $0.34 per call!
			_, _ = io.WriteString(w, `{"model":"custom-m11-v2","usage":{"prompt_tokens":50000,"completion_tokens":10000,"prompt_tokens_details":{"cached_tokens":40000}}}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer upstream.Close()

	apiKey := synthTestSecret("sk-proj-", 28)
	t.Setenv("OAP_M11_CLI_OAI_KEY", apiKey)

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	yamlCfg := fmt.Sprintf(`providers:
  openai:
    kind: openai
    base_url: %s
    api_key_env: OAP_M11_CLI_OAI_KEY
pricing:
  models:
    custom-m11-*:
      input_per_1m: 10.0
      output_per_1m: 20.0
      cached_input_per_1m: 1.0
`, upstream.URL)
	if err := os.WriteFile(cfgPath, []byte(yamlCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	repoDir := initCLITestGitRepo(t, map[string]string{
		"README.md": "hello\n",
	})
	stateDir := t.TempDir()

	callTwoRequests := `python3 -c '
import os, urllib.request, urllib.error, sys
url = os.environ["OPENAI_BASE_URL"] + "/chat/completions"
key = os.environ["OPENAI_API_KEY"]
codes = []
for _ in range(2):
    req = urllib.request.Request(url, data=b"{}", headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()
            codes.append(resp.status)
    except urllib.error.HTTPError as e:
        e.read()
        codes.append(e.code)
if codes != [200, 200]:
    sys.stderr.write("CODES=" + ",".join(str(c) for c in codes) + "\n")
    sys.exit(42)
'`

	// 1. Craft Mode with pricing oap.yaml: 2 calls ($0.68 total) succeed uncapped and record exact $0.68!
	var out, errOut bytes.Buffer
	code := run([]string{
		"--json", "run",
		"--runner", "direct",
		"--repo", repoDir,
		"--state-dir", stateDir,
		"--config", cfgPath,
		"--", "sh", "-c", callTwoRequests,
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("Craft run failed (code=%d): stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var craftRes runResultInfo
	if err := json.Unmarshal(out.Bytes(), &craftRes); err != nil {
		t.Fatalf("decode craft result: %v\n%s", err, out.String())
	}
	if craftRes.Mode != domain.RunModeCraft || craftRes.Usage == nil || math.Abs(craftRes.Usage.EstimatedUSD-0.68) > 1e-6 {
		t.Fatalf("unexpected craft result/usage: %+v (usage=%+v)", craftRes, craftRes.Usage)
	}

	// 2. Chore Mode with --max-spend-usd 0.30: custom rate ($0.34/call) trips after call 1, so call 2 gets 429!
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"--json", "run",
		"--runner", "direct",
		"--repo", repoDir,
		"--state-dir", stateDir,
		"--config", cfgPath,
		"--chore-mode",
		"--max-spend-usd", "0.30",
		"--", "sh", "-c", callTwoRequests,
	}, &out, &errOut)
	if code != 42 {
		t.Fatalf("expected Chore run to hit 429 spend cap (exit 42), got code=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var choreRes runResultInfo
	if err := json.Unmarshal(out.Bytes(), &choreRes); err != nil {
		t.Fatalf("decode chore result: %v\n%s", err, out.String())
	}
	if choreRes.Mode != domain.RunModeChore || choreRes.Usage == nil || math.Abs(choreRes.Usage.EstimatedUSD-0.34) > 1e-6 {
		t.Fatalf("expected Chore usage $0.34 (1 billed call), got %+v (usage=%+v)", choreRes, choreRes.Usage)
	}

	// 3. Verify timeout monotonic host ceiling via CLI flag and env var on Craft Mode run:
	// Repo asks for 30s verify_timeout, host ceiling clamps to 250ms, fails with "verification timed out" (NOT chore max_duration).
	timeoutRepo := initCLITestGitRepo(t, map[string]string{
		".oap.yaml": "verify: \"sleep 10\"\nverify_timeout: 30s\n",
		"file.txt":  "v1\n",
	})

	out.Reset()
	errOut.Reset()
	t0 := time.Now()
	code = run([]string{
		"--json", "run",
		"--runner", "direct",
		"--repo", timeoutRepo,
		"--state-dir", stateDir,
		"--max-verify-timeout", "250ms",
		"--", "sh", "-c", "echo ok > out.txt",
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected verify timeout failure, got 0: %s", out.String())
	}
	if time.Since(t0) > 5*time.Second {
		t.Fatalf("CLI --max-verify-timeout took too long: %v", time.Since(t0))
	}
	var vtRes runResultInfo
	if err := json.Unmarshal(out.Bytes(), &vtRes); err != nil {
		t.Fatalf("decode timeout result: %v\n%s", err, out.String())
	}
	if vtRes.Summary != "verification timed out" {
		t.Fatalf("expected summary 'verification timed out', got %q", vtRes.Summary)
	}

	// Same via env var OAP_MAX_VERIFY_TIMEOUT, AND verify a looser CLI flag cannot weaken the host env ceiling.
	t.Setenv("OAP_MAX_VERIFY_TIMEOUT", "250ms")
	out.Reset()
	errOut.Reset()
	tEnv := time.Now()
	code = run([]string{
		"--json", "run",
		"--runner", "direct",
		"--repo", timeoutRepo,
		"--state-dir", stateDir,
		"--max-verify-timeout", "30s",
		"--", "sh", "-c", "echo ok2 > out.txt",
	}, &out, &errOut)
	if code == 0 || !strings.Contains(out.String(), "verification timed out") || time.Since(tEnv) > 5*time.Second {
		t.Fatalf("expected OAP_MAX_VERIFY_TIMEOUT=250ms to dominate looser CLI --max-verify-timeout=30s, code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	t.Setenv("OAP_MAX_VERIFY_TIMEOUT", "")

	// 4. Invalid CLI/env ceilings, remote ceiling/limit/config flags, flag value leakage, and invalid pricing config fail closed.
	var remoteHits atomic.Int32
	remoteTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		remoteHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"runs":[]}`)
	}))
	defer remoteTS.Close()

	remoteRejectCases := []struct {
		argv    []string
		wantErr string
	}{
		{
			argv:    []string{"run", "--server", remoteTS.URL, "--repo", "svc", "--max-memory-mb", "256", "--", "true"},
			wantErr: "invalid_input: host resource ceiling flags apply to local runs and workers, not remote --server submissions",
		},
		{
			argv:    []string{"run", "--server", remoteTS.URL, "--repo", "svc", "--chore-mode", "--max-spend-usd", "1", "--", "true"},
			wantErr: "invalid_input: chore limit flags (--max-duration, --max-requests, --max-spend-usd) apply to local runs and workers, not remote --server submissions",
		},
		{
			argv:    []string{"run", "--server", remoteTS.URL, "--repo", "svc", "--chore-mode", "--max-requests", "5", "--", "true"},
			wantErr: "invalid_input: chore limit flags (--max-duration, --max-requests, --max-spend-usd) apply to local runs and workers, not remote --server submissions",
		},
		{
			argv:    []string{"run", "--server", remoteTS.URL, "--repo", "svc", "--chore-mode", "--max-duration", "10s", "--", "true"},
			wantErr: "invalid_input: chore limit flags (--max-duration, --max-requests, --max-spend-usd) apply to local runs and workers, not remote --server submissions",
		},
		{
			argv:    []string{"run", "--server", remoteTS.URL, "--repo", "svc", "--config", cfgPath, "--", "true"},
			wantErr: "invalid_input: --config applies to local runs and workers, not remote --server submissions",
		},
	}
	for _, tc := range remoteRejectCases {
		out.Reset()
		errOut.Reset()
		if rc := run(tc.argv, &out, &errOut); rc == 0 {
			t.Fatalf("expected non-zero exit for remote flags %v, got 0 (out=%s)", tc.argv, out.String())
		}
		if gotErr := strings.TrimSpace(errOut.String()); gotErr != tc.wantErr {
			t.Fatalf("stderr mismatch for %v:\ngot:  %q\nwant: %q", tc.argv, gotErr, tc.wantErr)
		}
	}
	if hits := remoteHits.Load(); hits != 0 {
		t.Fatalf("expected 0 HTTP requests to remote server for rejected local-only flags, got %d", hits)
	}

	badCfgPath := filepath.Join(t.TempDir(), "bad-pricing.yaml")
	if err := os.WriteFile(badCfgPath, []byte("pricing:\n  models:\n    gpt-4o:\n      input_per_1m: -5\n      output_per_1m: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, argv := range [][]string{
		{"run", "--runner", "direct", "--repo", repoDir, "--max-memory-mb", "-1", "--", "true"},
		{"run", "--runner", "direct", "--repo", repoDir, "--max-memory-mb", "3", "--", "true"},
		{"run", "--runner", "direct", "--repo", repoDir, "--max-cpus", "-0.5", "--", "true"},
		{"run", "--runner", "direct", "--repo", repoDir, "--max-verify-timeout", "-1s", "--", "true"},
		{"worker", "--runner", "direct", "--allow-any-repo", "--max-memory-mb", "2"},
		{"worker", "--runner", "direct", "--allow-any-repo", "--chore-max-spend-usd", "-1"},
		{"worker", "--runner", "direct", "--allow-any-repo", "--config", badCfgPath},
		{"proxy", "--upstream-sock", "/tmp/nonexistent.sock", "--config", cfgPath},
		{"worker", "--runner", "direct", "--allow-any-repo", "--proxy-sock", "/tmp/nonexistent.sock", "--config", cfgPath},
		{"doctor", "--config", badCfgPath},
	} {
		out.Reset()
		errOut.Reset()
		if rc := run(argv, &out, &errOut); rc == 0 {
			t.Fatalf("expected non-zero exit for invalid args %v, got 0 (out=%s)", argv, out.String())
		}
	}

	// Flag parse errors must be value-free (never echo raw malformed argument values to stderr).
	const probeSentinel = "SENSITIVE_FLAG_PROBE_998877"
	out.Reset()
	errOut.Reset()
	if rc := run([]string{"run", "--max-memory-mb", probeSentinel, "--", "true"}, &out, &errOut); rc == 0 {
		t.Fatal("expected malformed --max-memory-mb to fail")
	}
	if strings.Contains(errOut.String(), probeSentinel) || strings.Contains(out.String(), probeSentinel) {
		t.Fatalf("flag parse error leaked supplied value %q: stderr=%q stdout=%q", probeSentinel, errOut.String(), out.String())
	}

	// Doctor passes with valid pricing oap.yaml and resource-capped repo.
	out.Reset()
	errOut.Reset()
	if rc := run([]string{"--json", "doctor", "--config", cfgPath, "--repo", timeoutRepo}, &out, &errOut); rc != 0 {
		t.Fatalf("expected doctor to pass with valid pricing + repo caps, rc=%d out=%s err=%s", rc, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "1 model pricing rules") {
		t.Fatalf("expected doctor output to report pricing rules, got: %s", out.String())
	}
}

func TestM11CLIServerWorkerConfigPricingDrivesPrometheusMetrics(t *testing.T) {
	// End-to-end CLI test: oap server + oap worker --config <pricing oap.yaml> -> /metrics oap_usage_estimated_usd_total.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// 100k input (50k cached) + 50k output @ $4/$1 cached / $8 output = (50k*4 + 50k*1 + 50k*8)/1e6 = $0.65!
		_, _ = io.WriteString(w, `{"model":"fleet-pricing-model","usage":{"prompt_tokens":100000,"completion_tokens":50000,"prompt_tokens_details":{"cached_tokens":50000}}}`)
	}))
	defer upstream.Close()

	apiKey := synthTestSecret("sk-proj-", 28)
	t.Setenv("OAP_M11_FLEET_OAI_KEY", apiKey)
	t.Setenv("OAP_M11_CTRL_TOKEN", "oap-m11-e2e-token")
	t.Setenv("OAP_M11_WORKER_TOKEN", "oap-m11-e2e-worker-token")
	t.Setenv("OAP_M11_METRICS_TOKEN", "oap-m11-e2e-metrics-token")

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	yamlCfg := fmt.Sprintf(`providers:
  openai:
    kind: openai
    base_url: %s
    api_key_env: OAP_M11_FLEET_OAI_KEY
pricing:
  models:
    fleet-pricing-model:
      input_per_1m: 4.0
      output_per_1m: 8.0
      cached_input_per_1m: 1.0
`, upstream.URL)
	if err := os.WriteFile(cfgPath, []byte(yamlCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	repoRoot := t.TempDir()
	repo := initCLITestGitRepo(t, map[string]string{
		".oap.yaml": "memory_mb: 256\ncpus: 0.5\n",
		"a.txt":     "ok\n",
	})
	if err := os.Rename(repo, filepath.Join(repoRoot, "svc")); err != nil {
		t.Fatal(err)
	}

	// Pick free loopback port for oap server.
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := ln.Addr().String()
	_ = ln.Close()
	serverURL := "http://" + listenAddr

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var srvErrBuf bytes.Buffer
	srvState := t.TempDir()
	srvDone := make(chan error, 1)
	go func() {
		cmd := newRootCmd(io.Discard, &srvErrBuf)
		cmd.SetArgs([]string{
			"server",
			"--listen", listenAddr,
			"--state-dir", srvState,
			"--auth-token-env", "OAP_M11_CTRL_TOKEN",
			"--worker-auth-token-env", "OAP_M11_WORKER_TOKEN",
			"--metrics-token-env", "OAP_M11_METRICS_TOKEN",
		})
		srvDone <- cmd.ExecuteContext(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		if serr := <-srvDone; serr != nil {
			t.Errorf("server exited with error: %v", serr)
		}
	})

	// Wait for server /api/v1/health.
	srvReady := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/api/v1/health", nil)
		req.Header.Set("Authorization", "Bearer oap-m11-e2e-token")
		resp, derr := http.DefaultClient.Do(req)
		if derr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				srvReady = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !srvReady {
		t.Fatalf("oap server did not start within timeout (stderr=%s)", srvErrBuf.String())
	}

	// Start upstream credentialed oap proxy and connect worker via --proxy-sock + pricing-only --config!
	upProxyDir, err := os.MkdirTemp("/tmp", "oap-m11-px-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(upProxyDir) })
	upProxySock := filepath.Join(upProxyDir, "p.sock")

	pricingOnlyPath := filepath.Join(t.TempDir(), "pricing-only.yaml")
	if err := os.WriteFile(pricingOnlyPath, []byte(`pricing:
  models:
    fleet-pricing-model:
      input_per_1m: 4.0
      output_per_1m: 8.0
      cached_input_per_1m: 1.0
`), 0o600); err != nil {
		t.Fatal(err)
	}

	var pxErrBuf bytes.Buffer
	pxDone := make(chan error, 1)
	go func() {
		cmd := newRootCmd(io.Discard, &pxErrBuf)
		cmd.SetArgs([]string{
			"proxy",
			"--sock", upProxySock,
			"--config", cfgPath,
		})
		pxDone <- cmd.ExecuteContext(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		if perr := <-pxDone; perr != nil {
			t.Errorf("upstream proxy exited with error: %v", perr)
		}
	})
	pxReady := false
	pxDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(pxDeadline) {
		if info, serr := os.Lstat(upProxySock); serr == nil && info.Mode()&os.ModeSocket != 0 {
			pxReady = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !pxReady {
		t.Fatalf("upstream proxy did not bind socket within timeout (stderr=%s)", pxErrBuf.String())
	}

	var wrkErrBuf bytes.Buffer
	wrkDone := make(chan error, 1)
	go func() {
		cmd := newRootCmd(io.Discard, &wrkErrBuf)
		cmd.SetArgs([]string{
			"worker",
			"--id", "worker-m11-cli",
			"--server", serverURL,
			"--token-env", "OAP_M11_WORKER_TOKEN",
			"--runner", "direct",
			"--repo-root", repoRoot,
			"--work-root", t.TempDir(),
			"--proxy-sock", upProxySock,
			"--provider-kinds", "openai=openai",
			"--config", pricingOnlyPath,
			"--max-memory-mb", "512",
			"--max-cpus", "2",
			"--max-verify-timeout", "5m",
			"--heartbeat-interval", "1s",
		})
		wrkDone <- cmd.ExecuteContext(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		if werr := <-wrkDone; werr != nil {
			t.Errorf("worker exited with error: %v", werr)
		}
	})

	// Wait for worker online.
	workerReady := false
	wrkDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(wrkDeadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/api/v1/workers", nil)
		req.Header.Set("Authorization", "Bearer oap-m11-e2e-token")
		resp, derr := http.DefaultClient.Do(req)
		if derr == nil {
			var ws []domain.WorkerInfo
			_ = json.NewDecoder(resp.Body).Decode(&ws)
			_ = resp.Body.Close()
			if len(ws) == 1 {
				workerReady = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !workerReady {
		t.Fatalf("worker did not come online within timeout (srvErr=%s wrkErr=%s)", srvErrBuf.String(), wrkErrBuf.String())
	}

	// Submit run via CLI `oap run --server ...`.
	var subOut, subErr bytes.Buffer
	callOne := `python3 -c '
import os, urllib.request
req = urllib.request.Request(os.environ["OPENAI_BASE_URL"] + "/chat/completions", data=b"{}", headers={"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"], "Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=5) as resp:
    assert resp.status == 200
    resp.read()
'`
	rc := run([]string{
		"--json", "run",
		"--server", serverURL,
		"--token-env", "OAP_M11_CTRL_TOKEN",
		"--repo", "svc",
		"--", "sh", "-c", callOne,
	}, &subOut, &subErr)
	if rc != 0 {
		t.Fatalf("remote submit failed rc=%d out=%s err=%s", rc, subOut.String(), subErr.String())
	}
	var subResp struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(subOut.Bytes(), &subResp); err != nil || subResp.RunID == "" {
		t.Fatalf("unexpected submit output: %s", subOut.String())
	}

	// Wait for run completion and assert terminal state explicitly.
	runCompleted := false
	var lastStatus domain.RunStatus
	runDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(runDeadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/api/v1/runs/"+subResp.RunID, nil)
		req.Header.Set("Authorization", "Bearer oap-m11-e2e-token")
		resp, derr := http.DefaultClient.Do(req)
		if derr == nil {
			var r domain.Run
			_ = json.NewDecoder(resp.Body).Decode(&r)
			_ = resp.Body.Close()
			lastStatus = r.Status
			if r.Status.IsTerminal() {
				if r.Status != domain.RunStatusSucceeded {
					t.Fatalf("expected succeeded run, got status=%s summary=%q", r.Status, r.Summary)
				}
				runCompleted = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !runCompleted {
		t.Fatalf("run %s did not reach terminal state before timeout (last status=%q)", subResp.RunID, lastStatus)
	}

	// Scrape /metrics and assert exact $0.650000 from pricing-only oap.yaml through forwarded worker CLI!
	metReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/metrics", nil)
	metReq.Header.Set("Authorization", "Bearer oap-m11-e2e-metrics-token")
	metResp, err := http.DefaultClient.Do(metReq)
	if err != nil {
		t.Fatal(err)
	}
	metRaw, _ := io.ReadAll(metResp.Body)
	_ = metResp.Body.Close()
	if metResp.StatusCode != http.StatusOK {
		t.Fatalf("/metrics status=%d", metResp.StatusCode)
	}
	if !strings.Contains(string(metRaw), "oap_usage_estimated_usd_total 0.650000") {
		t.Fatalf("expected oap_usage_estimated_usd_total 0.650000 in /metrics, got:\n%s", string(metRaw))
	}
}

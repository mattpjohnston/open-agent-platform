package control_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestM11WorkerPricingPrometheusMetricsChoreCapAndVerifyTimeoutCeiling(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Mock upstream inference provider returning deterministic token counts for pro-model.
	// 10k prompt (5k cached) + 5k completion:
	// Custom rate: $20/1M input, $2/1M cached_input, $40/1M output
	// Cost per call = (5000*20 + 5000*2 + 5000*40) / 1e6 = (100000 + 10000 + 200000)/1e6 = $0.31 per call!
	// (Old flat $3/$15 would have produced (10000*3 + 5000*15)/1e6 = $0.105 per call.)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"pro-model-v1","usage":{"prompt_tokens":10000,"completion_tokens":5000,"prompt_tokens_details":{"cached_tokens":5000}}}`)
	}))
	defer upstream.Close()

	openAIKey := synthControlSecret(t, "sk-proj-")
	yamlCfg := fmt.Sprintf(`providers:
  openai:
    kind: openai
    base_url: %s
    api_key_env: TEST_M11_OAI_KEY
pricing:
  models:
    pro-model*:
      input_per_1m: 20.0
      output_per_1m: 40.0
      cached_input_per_1m: 2.0
`, upstream.URL)
	parsedCfg, err := proxy.ParseConfig([]byte(yamlCfg))
	if err != nil {
		t.Fatal(err)
	}
	pricingEstimator, err := proxy.BuildPricingEstimator(parsedCfg)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := proxy.BuildRegistryWithLookup(parsedCfg, func(string) string { return openAIKey })
	if err != nil {
		t.Fatal(err)
	}

	// Set up host UDS upstream proxy for worker forwarding so we don't depend on process env vars.
	upDir, err := os.MkdirTemp("/tmp", "oap-m11up-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(upDir) })
	upSock := filepath.Join(upDir, "up.sock")
	upSrv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:       upSock,
		Registry:         reg,
		PricingEstimator: pricingEstimator,
	})
	if err != nil {
		t.Fatal(err)
	}
	upWait, err := upSrv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = upSrv.Shutdown(context.Background())
		_ = upWait()
	})

	repoRoot := t.TempDir()
	// Repo 1: Craft & Chore inference tests with .oap.yaml resource caps.
	repoPricing := initTempGitRepo(t, false)
	if err := os.Rename(repoPricing, filepath.Join(repoRoot, "pricing-repo")); err != nil {
		t.Fatal(err)
	}
	repoPricing = filepath.Join(repoRoot, "pricing-repo")
	if err := os.WriteFile(filepath.Join(repoPricing, ".oap.yaml"), []byte("memory_mb: 512\ncpus: 2.0\nverify_timeout: 30s\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Repo 2: Verify timeout test — repo asks for 30s, worker ceiling clamps to 250ms.
	repoTimeout := initTempGitRepo(t, false)
	if err := os.Rename(repoTimeout, filepath.Join(repoRoot, "timeout-repo")); err != nil {
		t.Fatal(err)
	}
	repoTimeout = filepath.Join(repoRoot, "timeout-repo")
	if err := os.WriteFile(filepath.Join(repoTimeout, ".oap.yaml"), []byte("verify: \"sleep 10\"\nverify_timeout: 30s\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	authTok := "oap-m11-ctrl-tok"
	workerTok := "oap-m11-worker-tok"
	metricsTok := "oap-m11-metrics-tok"
	srv, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        authTok,
		WorkerAuthToken:  workerTok,
		MetricsAuthToken: metricsTok,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	wrk, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-m11",
		ServerURL:         ts.URL,
		AuthToken:         workerTok,
		MaxConcurrent:     1,
		HeartbeatInterval: time.Second,
		Executor: &control.LocalSandboxExecutor{
			WorkRoot:         t.TempDir(),
			RepoRoot:         repoRoot,
			ProxySocketPath:  upSock,
			ProviderKinds:    map[string]string{"openai": "openai"},
			PricingEstimator: pricingEstimator,
			Runner:           &sandbox.DirectRunner{},
			ChoreMaxSpendUSD: 0.25, // < $0.31 single call cost at custom rate!
			ResourceCeilings: domain.SandboxResourceCaps{
				MemoryMB:      256,
				CPUs:          1.0,
				VerifyTimeout: 250 * time.Millisecond,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wrkCtx, wrkCancel := context.WithCancel(ctx)
	wrkDone := make(chan error, 1)
	go func() { wrkDone <- wrk.Start(wrkCtx) }()
	t.Cleanup(func() {
		wrkCancel()
		if werr := <-wrkDone; werr != nil {
			t.Errorf("worker exited with error: %v", werr)
		}
	})

	// Wait for worker registration.
	workerOnline := false
	waitWorker := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitWorker) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/workers", nil)
		req.Header.Set("Authorization", "Bearer "+authTok)
		resp, derr := http.DefaultClient.Do(req)
		if derr == nil {
			var ws []domain.WorkerInfo
			_ = json.NewDecoder(resp.Body).Decode(&ws)
			_ = resp.Body.Close()
			if len(ws) == 1 {
				workerOnline = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !workerOnline {
		t.Fatal("worker did not register within timeout")
	}

	submitAndWait := func(mode domain.RunMode, repo string, command []string) domain.Run {
		t.Helper()
		payload, _ := json.Marshal(control.FanOutRequest{
			Repos:   []string{repo},
			Mode:    mode,
			Harness: "exec",
			Command: command,
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs", strings.NewReader(string(payload)))
		req.Header.Set("Authorization", "Bearer "+authTok)
		req.Header.Set("Content-Type", "application/json")
		resp, derr := http.DefaultClient.Do(req)
		if derr != nil {
			t.Fatal(derr)
		}
		var out struct {
			Runs []domain.Run `json:"runs"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			_ = resp.Body.Close()
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if len(out.Runs) != 1 {
			t.Fatalf("expected 1 run, got %d", len(out.Runs))
		}
		runID := out.Runs[0].ID

		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			r, found, gerr := st.GetRun(ctx, runID)
			if gerr == nil && found && r.Status.IsTerminal() {
				return r
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for run %s", runID)
		return domain.Run{}
	}

	// Shell snippet calling $OPENAI_BASE_URL/chat/completions N times and printing HTTP status codes.
	callScript := func(n int) string {
		return fmt.Sprintf(`python3 -c '
import os, urllib.request, urllib.error, sys
url = os.environ["OPENAI_BASE_URL"] + "/chat/completions"
key = os.environ["OPENAI_API_KEY"]
codes = []
for _ in range(%d):
    req = urllib.request.Request(url, data=b"{}", headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()
            codes.append(resp.status)
    except urllib.error.HTTPError as e:
        e.read()
        codes.append(e.code)
print("CODES=" + ",".join(str(c) for c in codes))
if any(c != 200 for c in codes):
    sys.exit(42)
'`, n)
	}

	// 1. Craft Mode: 2 calls ($0.62 total > worker ChoreMaxSpendUSD $0.25) -> MUST SUCCEED (Craft Mode uncapped!).
	craftRun := submitAndWait(domain.RunModeCraft, "pricing-repo", []string{"sh", "-c", callScript(2)})
	if craftRun.Status != domain.RunStatusSucceeded {
		t.Fatalf("expected Craft Mode run to succeed despite $0.62 > Chore cap $0.25, got status=%s summary=%q", craftRun.Status, craftRun.Summary)
	}
	if craftRun.Usage == nil || math.Abs(craftRun.Usage.EstimatedUSD-0.62) > 1e-6 {
		t.Fatalf("expected Craft Mode EstimatedUSD=0.62 from custom pricing, got %+v", craftRun.Usage)
	}

	// 2. Chore Mode: 2 calls against ChoreMaxSpendUSD=$0.25 -> call 1 ($0.31) latches spend cap, call 2 gets HTTP 429 (exit 42)!
	choreRun := submitAndWait(domain.RunModeChore, "pricing-repo", []string{"sh", "-c", callScript(2)})
	if choreRun.Status != domain.RunStatusFailed || choreRun.ExitCode != 42 {
		t.Fatalf("expected Chore Mode 2nd request to hit 429 spend cap (exit 42), got status=%s exit=%d summary=%q", choreRun.Status, choreRun.ExitCode, choreRun.Summary)
	}
	if choreRun.Usage == nil || math.Abs(choreRun.Usage.EstimatedUSD-0.31) > 1e-6 {
		t.Fatalf("expected Chore Mode EstimatedUSD=0.31 (1 billed call before cap), got %+v", choreRun.Usage)
	}

	// 3. Scrape Prometheus /metrics and verify oap_usage_estimated_usd_total equals exact custom pricing sum ($0.62 + $0.31 = $0.93).
	metReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/metrics", nil)
	metReq.Header.Set("Authorization", "Bearer "+metricsTok)
	metResp, err := http.DefaultClient.Do(metReq)
	if err != nil {
		t.Fatal(err)
	}
	metRaw, _ := io.ReadAll(metResp.Body)
	_ = metResp.Body.Close()
	if metResp.StatusCode != http.StatusOK {
		t.Fatalf("/metrics status=%d", metResp.StatusCode)
	}
	var gotMetricUSD float64
	foundMetric := false
	for _, line := range strings.Split(string(metRaw), "\n") {
		if strings.HasPrefix(line, "oap_usage_estimated_usd_total ") {
			valStr := strings.TrimSpace(strings.TrimPrefix(line, "oap_usage_estimated_usd_total "))
			v, perr := strconv.ParseFloat(valStr, 64)
			if perr != nil {
				t.Fatalf("parse metric %q: %v", line, perr)
			}
			gotMetricUSD = v
			foundMetric = true
		}
	}
	if !foundMetric || math.Abs(gotMetricUSD-0.93) > 1e-5 {
		t.Fatalf("Prometheus oap_usage_estimated_usd_total = %v (found=%v), want 0.930000\n%s", gotMetricUSD, foundMetric, string(metRaw))
	}

	// 4. Verify timeout monotonic ceiling: repo asks for 30s, worker ceiling clamps to 250ms -> kills verify cleanly.
	startVerify := time.Now()
	timeoutRun := submitAndWait(domain.RunModeCraft, "timeout-repo", []string{"sh", "-c", "echo done > ok.txt"})
	if timeoutRun.Status != domain.RunStatusFailed {
		t.Fatalf("expected Craft run with timed-out verify to fail, got status=%s summary=%q", timeoutRun.Status, timeoutRun.Summary)
	}
	if !strings.Contains(timeoutRun.Summary, "verification timed out") {
		t.Fatalf("expected 'verification timed out' summary, got %q", timeoutRun.Summary)
	}
	if elapsed := time.Since(startVerify); elapsed > 5*time.Second {
		t.Fatalf("verify timeout ceiling took too long: %v", elapsed)
	}

	// 5. Chore timeout expiring during verification preserves Chore timeout classification.
	choreExec := &control.LocalSandboxExecutor{
		WorkRoot:     t.TempDir(),
		RepoRoot:     repoRoot,
		Runner:       &sandbox.DirectRunner{},
		ChoreTimeout: 350 * time.Millisecond,
	}
	choreJobExec, err := choreExec.StartJob(ctx, control.QueuedJob{
		RunID:   "run-chore-verify-exp",
		Repo:    "timeout-repo",
		Mode:    domain.RunModeChore,
		Harness: "exec",
		Command: []string{"sh", "-c", "echo done > ok.txt"},
	})
	if err != nil {
		t.Fatalf("choreExec.StartJob failed: %v", err)
	}
	for range choreJobExec.Events() {
	}
	_, _, _, choreWaitErr := choreJobExec.Wait()
	if !errors.Is(choreWaitErr, context.DeadlineExceeded) {
		t.Fatalf("expected Chore context.DeadlineExceeded when Chore deadline expires during verify, got %v", choreWaitErr)
	}

	// 6. Invalid ResourceCeilings on LocalSandboxExecutor fail closed on StartJob.
	badExec := &control.LocalSandboxExecutor{
		WorkRoot:         t.TempDir(),
		RepoRoot:         repoRoot,
		Runner:           &sandbox.DirectRunner{},
		ResourceCeilings: domain.SandboxResourceCaps{MemoryMB: -1},
	}
	if _, serr := badExec.StartJob(ctx, control.QueuedJob{
		RunID:   "run-bad-ceil",
		Repo:    "pricing-repo",
		Mode:    domain.RunModeCraft,
		Harness: "exec",
		Command: []string{"true"},
	}); !errors.Is(serr, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid LocalSandboxExecutor.ResourceCeilings, got %v", serr)
	}
}

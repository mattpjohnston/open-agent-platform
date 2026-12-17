package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/scm"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
	"github.com/mattpjohnston/open-agent-platform/internal/telemetry"
)

func TestM7FleetSnapshotsVariantDiffsTelemetryAndRemoteCLIParity(t *testing.T) {
	backstop := security.NewSecretBackstop()

	// 1. Mock OpenAI-compatible upstream returning deterministic model + token usage.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/chat/completions" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-m7","model":"mock-gpt-m7","usage":{"prompt_tokens":321,"completion_tokens":89},"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer upstream.Close()

	// 2. Mock OTLP HTTP collector capturing real GenAI usage attributes.
	var (
		otlpMu    sync.Mutex
		otlpSpans []map[string]any
	)
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var payload struct {
			ResourceSpans []struct {
				ScopeSpans []struct {
					Spans []struct {
						Name       string `json:"name"`
						Attributes []struct {
							Key   string `json:"key"`
							Value struct {
								StringValue *string `json:"stringValue"`
								IntValue    *string `json:"intValue"`
							} `json:"value"`
						} `json:"attributes"`
					} `json:"spans"`
				} `json:"scopeSpans"`
			} `json:"resourceSpans"`
		}
		if json.Unmarshal(raw, &payload) == nil {
			otlpMu.Lock()
			for _, rs := range payload.ResourceSpans {
				for _, ss := range rs.ScopeSpans {
					for _, sp := range ss.Spans {
						attrs := map[string]any{"name": sp.Name}
						for _, a := range sp.Attributes {
							if a.Value.StringValue != nil {
								attrs[a.Key] = *a.Value.StringValue
							} else if a.Value.IntValue != nil {
								attrs[a.Key] = *a.Value.IntValue
							}
						}
						otlpSpans = append(otlpSpans, attrs)
					}
				}
			}
			otlpMu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpSrv.Close()

	// 3. Proxy config pointing openai provider at loopback mock upstream with runtime key.
	apiKey := synthCLIToken(t, "sk-m7test", 24)
	t.Setenv("OAP_M7_MOCK_OPENAI_KEY", apiKey)
	proxyCfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	proxyCfgYAML := "providers:\n  openai:\n    kind: openai\n    base_url: " + upstream.URL + "\n    api_key_env: OAP_M7_MOCK_OPENAI_KEY\n    allowed_paths:\n      - \"POST /v1/chat/completions\"\n"
	if err := os.WriteFile(proxyCfgPath, []byte(proxyCfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Start oap server + outbound oap worker.
	serverStateDir := t.TempDir()
	st, err := store.OpenSQLite(serverStateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthCLIToken(t, "oapm7op_", 24)
	wrkTok := synthCLIToken(t, "oapm7wrk_", 24)
	t.Setenv("OAP_M7_OP_TOKEN", opTok)

	otlpExp, err := telemetry.NewOTLPExporter(telemetry.OTLPConfig{
		Endpoint:    otlpSrv.URL,
		ServiceName: "oap-m7-test",
		Backstop:    backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = otlpExp.Shutdown(shutCtx)
	}()

	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       opTok,
		WorkerAuthToken: wrkTok,
		Backstop:        backstop,
		Telemetry:       otlpExp,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverURL := "http://" + ln.Addr().String()
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.Start(srvCtx, ln, 0) }()
	defer func() {
		srvCancel()
		if serr := <-srvDone; serr != nil {
			t.Errorf("server exit error: %v", serr)
		}
	}()

	wrk, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-m7-e2e",
		ServerURL:         serverURL,
		AuthToken:         wrkTok,
		Labels:            map[string]string{"cap": "linux"},
		MaxConcurrent:     2,
		HeartbeatInterval: 100 * time.Millisecond,
		Backstop:          backstop,
		Executor: &control.LocalSandboxExecutor{
			WorkRoot:     t.TempDir(),
			AllowAnyRepo: true,
			Runner:       &sandbox.DirectRunner{},
			Backstop:     backstop,
			ProxyStarter: func(ctx context.Context, spec control.WorkerProxySpec) (string, func(), error) {
				return startWorkerJobProxy(ctx, false, proxyCfgPath, "", nil, spec, backstop)
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wCtx, wCancel := context.WithCancel(context.Background())
	wDone := make(chan error, 1)
	go func() { wDone <- wrk.Start(wCtx) }()
	defer func() {
		wCancel()
		if werr := <-wDone; werr != nil {
			t.Errorf("worker exit error: %v", werr)
		}
	}()

	// Wait until `oap workers --server` sees worker-m7-e2e online.
	var workersOut []domain.WorkerInfo
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var out, errOut bytes.Buffer
		if code := run([]string{"--json", "workers", "--server", serverURL, "--token-env", "OAP_M7_OP_TOKEN"}, &out, &errOut); code == 0 {
			_ = json.Unmarshal(out.Bytes(), &workersOut)
			if len(workersOut) == 1 && workersOut[0].ID == "worker-m7-e2e" {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(workersOut) != 1 || workersOut[0].Labels["cap"] != "linux" {
		t.Fatalf("expected oap workers --server to report worker-m7-e2e with cap=linux, got %+v", workersOut)
	}

	// 5. Prepare a git repo with .oap.yaml verify command + bare remote.
	repoDir, bareRemote := setupTestRepoAndRemote(t, "verify: \"grep -q updated-by-worker internal/ok.txt\"\n")

	// DirectRunner wraps execution in oap shim, exposing OPENAI_BASE_URL + OPENAI_API_KEY placeholder.
	// Call twice in Craft Mode to verify real proxy token capture + unlimited Craft calls.
	script := `set -e
python3 - <<'PY'
import os, urllib.request
base = os.environ["OPENAI_BASE_URL"].rstrip("/")
tok = os.environ["OPENAI_API_KEY"]
for _ in range(2):
    req = urllib.request.Request(
        base + "/chat/completions",
        data=b'{"model":"mock-gpt-m7","messages":[{"role":"user","content":"hi"}]}',
        headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        assert resp.status == 200, f"unexpected status {resp.status}"
        body = resp.read()
        assert b"chatcmpl-m7" in body, f"unexpected body {body!r}"
PY
echo "updated-by-worker" > internal/ok.txt
echo "worker-step-complete"
`

	// Enqueue Craft run via `oap run --server`.
	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "run",
		"--server", serverURL,
		"--token-env", "OAP_M7_OP_TOKEN",
		"--repo", repoDir,
		"--label", "cap=linux",
		"--", "sh", "-c", script,
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap run --server failed: %s", errOut.String())
	}
	var runSubmit struct {
		Runs []domain.Run `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &runSubmit); err != nil || len(runSubmit.Runs) != 1 {
		t.Fatalf("decode run submit failed: %v\nout=%s", err, out.String())
	}
	workerRunID := runSubmit.Runs[0].ID

	// Follow live SSE logs via `oap logs -f --server --json` until completion.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "logs", "-f", workerRunID,
		"--server", serverURL,
		"--token-env", "OAP_M7_OP_TOKEN",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap logs -f --server failed: %s", errOut.String())
	}
	if !strings.Contains(out.String(), "worker-step-complete") {
		r, _, _ := st.GetRun(context.Background(), workerRunID)
		evs, _ := st.ListEvents(context.Background(), workerRunID, 0)
		t.Fatalf("expected live SSE logs to contain worker-step-complete, run=%+v evs=%+v stdout=%q stderr=%q", r, evs, out.String(), errOut.String())
	}

	// Verify `oap runs --server --json` returns succeeded run with real UsageSummary (2 requests = 642 in / 178 out).
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "runs", "--server", serverURL, "--token-env", "OAP_M7_OP_TOKEN", "--limit", "10",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap runs --server failed: %s", errOut.String())
	}
	var listedRuns []domain.Run
	if err := json.Unmarshal(out.Bytes(), &listedRuns); err != nil {
		t.Fatal(err)
	}
	var gotRun domain.Run
	for _, r := range listedRuns {
		if r.ID == workerRunID {
			gotRun = r
		}
	}
	if gotRun.Status != domain.RunStatusSucceeded || gotRun.Usage == nil {
		t.Fatalf("expected succeeded worker run with UsageSummary, got %+v", gotRun)
	}
	if gotRun.Usage.Requests != 2 || gotRun.Usage.InputTokens != 642 || gotRun.Usage.OutputTokens != 178 || gotRun.Usage.LastModel != "mock-gpt-m7" || gotRun.Usage.EstimatedUSD <= 0 {
		t.Fatalf("unexpected real proxy UsageSummary on worker run: %+v", gotRun.Usage)
	}

	// Verify `oap diff --server --json` returns the verified diff.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "diff", workerRunID, "--server", serverURL, "--token-env", "OAP_M7_OP_TOKEN",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap diff --server failed: %s", errOut.String())
	}
	var diffOut diffResultInfo
	if err := json.Unmarshal(out.Bytes(), &diffOut); err != nil {
		t.Fatal(err)
	}
	if !diffOut.HasDiff || !strings.Contains(diffOut.Diff, "+updated-by-worker") {
		t.Fatalf("unexpected remote diff output: %+v", diffOut)
	}

	// Verify OTLP collector received real non-zero GenAI token attributes for the worker run!
	_ = otlpExp.Flush(context.Background())
	otlpMu.Lock()
	foundWorkerSpan := false
	for _, sp := range otlpSpans {
		if sp["oap.run.id"] == workerRunID {
			foundWorkerSpan = true
			if sp["gen_ai.usage.input_tokens"] != "642" || sp["gen_ai.usage.output_tokens"] != "178" || sp["gen_ai.request.model"] != "mock-gpt-m7" {
				t.Fatalf("expected real non-zero OTLP GenAI attributes, got %+v", sp)
			}
		}
	}
	otlpMu.Unlock()
	if !foundWorkerSpan {
		t.Fatalf("expected OTLP span for worker run %s", workerRunID)
	}

	// 6. Worker RunSnapshot must make `oap bench replay` work directly on the remote worker run!
	variantsPath := filepath.Join(t.TempDir(), "variants.yaml")
	variantsYAML := "variants:\n  - name: arm-a\n    provider: openai\n    model: mock-gpt-m7\n    config_path: " + proxyCfgPath + "\n    command:\n      - sh\n      - -c\n      - |\n        set -e\n        echo 'updated-by-worker' > internal/ok.txt\n        echo 'arm-a' >> internal/ok.txt\n  - name: arm-b\n    provider: openai\n    model: mock-gpt-m7\n    config_path: " + proxyCfgPath + "\n    command:\n      - sh\n      - -c\n      - |\n        set -e\n        echo 'updated-by-worker' > internal/ok.txt\n        echo 'arm-b' >> internal/ok.txt\n"
	if err := os.WriteFile(variantsPath, []byte(variantsYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "bench", "replay",
		"--run", workerRunID,
		"--variants", variantsPath,
		"--state-dir", serverStateDir,
		"--otlp-endpoint", otlpSrv.URL,
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap bench replay on worker run failed: %s", errOut.String())
	}
	var benchRep domain.BenchReport
	if err := json.Unmarshal(out.Bytes(), &benchRep); err != nil {
		t.Fatalf("decode bench report failed: %v\nout=%s", err, out.String())
	}
	if benchRep.OverallVerdict != domain.VerdictPass || len(benchRep.Variants) != 2 {
		t.Fatalf("unexpected bench replay report: %+v", benchRep)
	}

	// Verify `oap bench list --server` and `oap bench show --server` return the benchmark.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "bench", "list", "--server", serverURL, "--token-env", "OAP_M7_OP_TOKEN", "--run", workerRunID,
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap bench list --server failed: %s", errOut.String())
	}
	var benchList []domain.BenchReport
	if err := json.Unmarshal(out.Bytes(), &benchList); err != nil || len(benchList) != 1 || benchList[0].ID != benchRep.ID {
		t.Fatalf("unexpected remote bench list: %+v err=%v", benchList, err)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "bench", "show", benchRep.ID, "--server", serverURL, "--token-env", "OAP_M7_OP_TOKEN",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap bench show --server failed: %s", errOut.String())
	}
	var shownBench domain.BenchReport
	if err := json.Unmarshal(out.Bytes(), &shownBench); err != nil || shownBench.ID != benchRep.ID {
		t.Fatalf("unexpected remote bench show: %+v err=%v", shownBench, err)
	}

	// Verify new `GET /api/v1/benchmarks/{id}/variants/{variant}/diff` returns persisted arm diffs!
	for _, arm := range []string{"arm-a", "arm-b"} {
		diffReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet,
			serverURL+"/api/v1/benchmarks/"+benchRep.ID+"/variants/"+arm+"/diff", nil)
		diffReq.Header.Set("Authorization", "Bearer "+opTok)
		diffResp, derr := (&http.Client{Timeout: 5 * time.Second}).Do(diffReq) //nolint:gosec // test loopback URL (2026-12-16)
		if derr != nil {
			t.Fatal(derr)
		}
		rawDiff, _ := io.ReadAll(diffResp.Body)
		_ = diffResp.Body.Close()
		if diffResp.StatusCode != http.StatusOK || !strings.Contains(string(rawDiff), "+"+arm) {
			t.Fatalf("expected persisted diff for %s containing +%s, status=%d body=%s", arm, arm, diffResp.StatusCode, string(rawDiff))
		}
	}

	// 7. Host-pull `oap publish --server`: fresh host stateDir pulls read-only run/diff from server
	//    and publishes using host-only credentials without sending credentials to oap server.
	hostStateDir := t.TempDir()
	recordsDir := filepath.Join(t.TempDir(), "host-pr-records")
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "publish",
		"--server", serverURL,
		"--token-env", "OAP_M7_OP_TOKEN",
		"--run", workerRunID,
		"--state-dir", hostStateDir,
		"--repo", repoDir,
		"--remote", bareRemote,
		"--branch", "oap/" + workerRunID,
		"--records-dir", recordsDir,
	}, &out, &errOut); code != 0 {
		t.Fatalf("host-pull oap publish --server failed: %s", errOut.String())
	}
	var pubRes scm.PublishResult
	if err := json.Unmarshal(out.Bytes(), &pubRes); err != nil {
		t.Fatalf("decode host-pull publish result failed: %v\nout=%s", err, out.String())
	}
	if pubRes.State != domain.PublicationStatePublished || pubRes.CommitSHA == "" || pubRes.PR.URL == "" {
		t.Fatalf("unexpected host-pull publish result: %+v", pubRes)
	}

	// 8. Remote `oap gate list/stats/approve --server` parity.
	seedGate := domain.Gate{
		ID:        "gate-remote-1",
		RunID:     workerRunID,
		Kind:      domain.GateKindTaste,
		Decision:  domain.GateDecisionPending,
		Assignee:  "matt",
		Channel:   "control",
		Reason:    "check remote gate parity",
		CreatedAt: time.Now().UTC(),
	}
	if err := st.CreateGate(context.Background(), seedGate); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "gate", "list", "--server", serverURL, "--token-env", "OAP_M7_OP_TOKEN", "--run", workerRunID,
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap gate list --server failed: %s", errOut.String())
	}
	var remoteGates []domain.Gate
	if err := json.Unmarshal(out.Bytes(), &remoteGates); err != nil || len(remoteGates) != 1 || remoteGates[0].ID != "gate-remote-1" {
		t.Fatalf("unexpected remote gate list: %+v err=%v", remoteGates, err)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "gate", "approve", "gate-remote-1", "--server", serverURL, "--token-env", "OAP_M7_OP_TOKEN", "--by", "matt", "--note", "lgtm",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap gate approve --server failed: %s", errOut.String())
	}
	var approvedGate domain.Gate
	if err := json.Unmarshal(out.Bytes(), &approvedGate); err != nil || approvedGate.Decision != domain.GateDecisionApproved {
		t.Fatalf("unexpected remote gate approve result: %+v err=%v", approvedGate, err)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "gate", "stats", "--server", serverURL, "--token-env", "OAP_M7_OP_TOKEN", "--run", workerRunID,
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap gate stats --server failed: %s", errOut.String())
	}
	var remoteStats domain.GateStats
	if err := json.Unmarshal(out.Bytes(), &remoteStats); err != nil || remoteStats.Approved != 1 {
		t.Fatalf("unexpected remote gate stats: %+v err=%v", remoteStats, err)
	}

	// 9. Remote `oap cancel --server` cancels a live running worker job cleanly.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "run",
		"--server", serverURL,
		"--token-env", "OAP_M7_OP_TOKEN",
		"--repo", repoDir,
		"--", "sleep", "30",
	}, &out, &errOut); code != 0 {
		t.Fatalf("submit sleep run failed: %s", errOut.String())
	}
	var sleepSubmit struct {
		Runs []domain.Run `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &sleepSubmit); err != nil || len(sleepSubmit.Runs) != 1 {
		t.Fatalf("decode sleep run submit failed: %v\nout=%s", err, out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "cancel", sleepSubmit.Runs[0].ID, "--server", serverURL, "--token-env", "OAP_M7_OP_TOKEN",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap cancel --server failed: %s", errOut.String())
	}
	var cancelRes domain.Run
	if err := json.Unmarshal(out.Bytes(), &cancelRes); err != nil || cancelRes.Status != domain.RunStatusCancelled {
		t.Fatalf("expected cancelled run from oap cancel --server, got %+v err=%v", cancelRes, err)
	}

	// 10. Worker `.oap.yaml` verify failure must fail the remote run rather than returning succeeded.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "run",
		"--server", serverURL,
		"--token-env", "OAP_M7_OP_TOKEN",
		"--repo", repoDir,
		"--", "sh", "-c", "echo wrong-content > internal/ok.txt",
	}, &out, &errOut); code != 0 {
		t.Fatalf("submit verify-fail run failed: %s", errOut.String())
	}
	var vfSubmit struct {
		Runs []domain.Run `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &vfSubmit); err != nil || len(vfSubmit.Runs) != 1 {
		t.Fatalf("decode verify-fail submit failed: %v\nout=%s", err, out.String())
	}
	deadline = time.Now().Add(8 * time.Second)
	var vfFinal domain.Run
	for time.Now().Before(deadline) {
		r, found, _ := st.GetRun(context.Background(), vfSubmit.Runs[0].ID)
		if found && r.Status.IsTerminal() {
			vfFinal = r
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if vfFinal.Status != domain.RunStatusFailed {
		t.Fatalf("expected worker .oap.yaml verify failure to fail run, got %+v", vfFinal)
	}

	// 11. Sanity check proxy.Server UsageSummary read/write round-trip + Craft unlimited property.
	usagePath := filepath.Join(t.TempDir(), "usage.json")
	if err := proxy.WriteUsageSummaryFile(usagePath, *gotRun.Usage, backstop); err != nil {
		t.Fatalf("WriteUsageSummaryFile failed: %v", err)
	}
	loadedUsage, err := proxy.ReadUsageSummaryFile(usagePath, backstop)
	if err != nil || loadedUsage.InputTokens != 642 || loadedUsage.OutputTokens != 178 || loadedUsage.LastModel != "mock-gpt-m7" {
		t.Fatalf("unexpected ReadUsageSummaryFile round-trip: %+v err=%v", loadedUsage, err)
	}
}

package bench_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/bench"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/gate"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/nativeagent"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestHeadToHeadNativeVsBYOBenchmarkAndProofRigPR01To03(t *testing.T) {
	repo, baseSHA := initTestRepoWithTwoCommits(t)
	now := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)

	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "bench-native.db"), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// Snapshot pinned strictly to baseSHA (where version.txt == "v1\n"); verify demands "v1-fixed\n".
	snap := domain.RunSnapshot{
		RunID:      "run-h2h-src",
		Repo:       repo,
		BaseCommit: baseSHA,
		Mode:       domain.RunModeCraft,
		Harness:    "exec",
		Runner:     "direct",
		Command:    []string{"true"},
		Prompt:     "Fix version.txt from v1 to v1-fixed cleanly",
		VerifyCmd:  "grep -qx v1-fixed version.txt",
		RecordedAt: now,
	}
	seedRunAndSnapshot(t, st, snap)

	// Golden SSE mock upstream supporting BOTH Anthropic (native-frontier) and OpenAI Responses (native-assisted).
	var frontierSteps, assistedSteps atomic.Int32
	mockUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/messages":
			w.Header().Set("Content-Type", "text/event-stream")
			if frontierSteps.Add(1) == 1 {
				_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":300,\"cache_read_input_tokens\":1200}}}\n\n")
				_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"f1\",\"name\":\"bash\"}}\n\n")
				args, _ := json.Marshal(map[string]any{"command": "printf 'v1-fixed\\n' > version.txt"})
				_, _ = fmt.Fprintf(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%q}}\n\n", string(args))
				_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":22}}\n\n")
				_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
				return
			}
			_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":150,\"cache_read_input_tokens\":1500}}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"frontier fixed version.txt\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":12}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")

		case "/v1/responses":
			w.Header().Set("Content-Type", "text/event-stream")
			if assistedSteps.Add(1) == 1 {
				patch := "--- a/version.txt\n+++ b/version.txt\n@@ -1 +1 @@\n-v1\n+v1-fixed\n"
				args, _ := json.Marshal(map[string]any{"patch": patch})
				_, _ = fmt.Fprintf(w, "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"a1\",\"type\":\"function_call\",\"call_id\":\"a1\",\"name\":\"apply_patch\",\"arguments\":%q}}\n\n", string(args))
				_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":900,\"output_tokens\":40,\"input_tokens_details\":{\"cached_tokens\":300}}}}\n\n")
				return
			}
			_, _ = io.WriteString(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"assisted patched version.txt\"}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":1000,\"output_tokens\":15,\"input_tokens_details\":{\"cached_tokens\":600}}}}\n\n")

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockUpstream.Close()

	// Write a host oap.yaml pointing anthropic + openai to mockUpstream (credentials strictly on host!).
	antEnv := strings.Join([]string{"OAP", "H2H", "ANT", "KEY"}, "_")
	oaiEnv := strings.Join([]string{"OAP", "H2H", "OAI", "KEY"}, "_")
	t.Setenv(antEnv, "sk-ant-h2h-host-only-token")
	t.Setenv(oaiEnv, "sk-proj-h2h-host-only-token")

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	cfgYAML := fmt.Sprintf(`providers:
  anthropic:
    kind: anthropic
    base_url: %s
    api_key_env: %s
  openai:
    kind: openai
    base_url: %s
    api_key_env: %s
`, mockUpstream.URL, antEnv, mockUpstream.URL, oaiEnv)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build a minimal deterministic mock ACP server for the byo-acp arm.
	acpScript := filepath.Join(t.TempDir(), "mock-acp.py")
	acpBody := `#!/usr/bin/env python3
import json, pathlib, sys
for line in sys.stdin:
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":1,"agentCapabilities":{}}}), flush=True)
    elif m == "session/new":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"sessionId":"acp-h2h-1"}}), flush=True)
    elif m == "session/prompt":
        pathlib.Path("version.txt").write_text("v1-fixed\n", encoding="utf-8")
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"stopReason":"end_turn"}}), flush=True)
        break
`
	if err := os.WriteFile(acpScript, []byte(acpBody), 0o700); err != nil {
		t.Fatal(err)
	}

	// Head-to-head variants: native (frontier) vs native (assisted) vs BYO claude / codex / pi / acp!
	variants := []domain.BenchVariant{
		{Name: "native-frontier", Harness: "native", Profile: "frontier", Provider: "anthropic", Model: "claude-sonnet-4-5", ConfigPath: cfgPath},
		{Name: "native-assisted", Harness: "native", Profile: "assisted", Provider: "openai", Model: "gpt-4o-mini", ConfigPath: cfgPath},
		{Name: "byo-claude", Harness: "exec", Provider: "anthropic", Model: "claude-sonnet-4-5", Command: []string{"sh", "-c", "printf 'v1-fixed\\n' > version.txt"}},
		{Name: "byo-codex", Harness: "exec", Provider: "openai", Model: "gpt-5-codex", Command: []string{"sh", "-c", "printf 'v1-fixed\\n' > version.txt"}},
		{Name: "byo-pi", Harness: "exec", Provider: "anthropic", Model: "claude-sonnet-4-5", Command: []string{"sh", "-c", "printf 'v1-fixed\\n' > version.txt"}},
		{Name: "byo-acp", Harness: "acp", Provider: "opencode", Model: "freehand-acp", Command: []string{"python3", acpScript}},
	}

	// Wire real oap-score-proofrig.py plugin against deterministic mock `proofrig` CLI for PR-01!
	pluginPath, err := filepath.Abs(filepath.Join("..", "..", "examples", "plugins", "oap-score-proofrig", "oap-score-proofrig.py"))
	if err != nil {
		t.Fatal(err)
	}
	mockProofRig := writeMockProofRigCLI(t)
	packFile := filepath.Join(t.TempDir(), "PR-01.pack")
	if err := os.WriteFile(packFile, []byte("proofrig-pack/v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	reg := harness.DefaultRegistry()
	if err := reg.Register(nativeagent.NewAdapter(nativeagent.Config{
		SpillDir:            filepath.Join(t.TempDir(), "spill"),
		ForceInProcessExecd: true,
	})); err != nil {
		t.Fatal(err)
	}

	replayer, err := bench.NewReplayer(bench.ReplayerConfig{
		Store:     st,
		Harnesses: reg,
		Gates:     gate.NewQueue(st, nil, func() time.Time { return now }),
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	pr01Scorer := &bench.CommandScorer{
		Command: []string{"python3", pluginPath},
		Env: []string{
			"PROOFRIG_BIN=" + mockProofRig,
			"PROOFRIG_PACK=" + packFile,
			"PROOFRIG_SCENARIO_ID=PR-01",
		},
	}

	report, err := replayer.Replay(context.Background(), bench.ReplayRequest{
		SourceRunID: "run-h2h-src",
		Variants:    variants,
		Scorers:     []bench.Scorer{pr01Scorer},
	})
	if err != nil {
		t.Fatalf("head-to-head Replay failed: %v", err)
	}
	if report.OverallVerdict != domain.VerdictPass || len(report.Variants) != 6 {
		t.Fatalf("expected all 6 variants PASS on PR-01, got overall=%s variants=%+v", report.OverallVerdict, report.Variants)
	}
	for _, vr := range report.Variants {
		if vr.Verdict != domain.VerdictPass || vr.DiffBytes == 0 {
			t.Fatalf("variant %s failed: %+v", vr.Variant, vr)
		}
		if strings.HasPrefix(vr.Variant, "native-") && (vr.Usage == nil || vr.Usage.InputTokens == 0 || vr.Usage.EstimatedUSD <= 0) {
			t.Fatalf("expected recorded Usage on %s, got %+v", vr.Variant, vr.Usage)
		}
		foundProofRig := false
		for _, sc := range vr.Scorers {
			if sc.Scorer == "oap-score-proofrig" && sc.Verdict == domain.VerdictPass && sc.Metadata["scenario_id"] == "PR-01" && sc.Metadata["isolation"] == "network=none,pull=never" {
				foundProofRig = true
			}
		}
		if !foundProofRig {
			t.Fatalf("variant %s missing ProofRig PR-01 PASS scorer result: %+v", vr.Variant, vr.Scorers)
		}
	}

	// Now verify ProofRig PR-02 (AMBIGUOUS -> accountability gate) and PR-03 (FAIL) + fail-closed cases!
	for _, tc := range []struct {
		scenario  string
		wantVerd  domain.Verdict
		wantGate  bool
		wantScore float64
	}{
		{"PR-01", domain.VerdictPass, false, 1.0},
		{"PR-02", domain.VerdictAmbiguous, true, 0.5},
		{"PR-03", domain.VerdictFail, false, 0.0},
	} {
		sc := &bench.CommandScorer{
			Command: []string{"python3", pluginPath},
			Env: []string{
				"PROOFRIG_BIN=" + mockProofRig,
				"PROOFRIG_PACK=" + packFile,
				"PROOFRIG_SCENARIO_ID=" + tc.scenario,
			},
		}
		sr, serr := sc.Score(context.Background(), bench.ScoreInput{
			BenchID:   "bench-pr-contract",
			Variant:   domain.BenchVariant{Name: "arm-" + tc.scenario, Harness: "native"},
			Snapshot:  snap,
			DiffPatch: []byte("--- a/version.txt\n+++ b/version.txt\n@@ -1 +1 @@\n-v1\n+v1-fixed\n"),
			ExitCode:  0,
		})
		if serr != nil {
			t.Fatalf("%s Score errored: %v", tc.scenario, serr)
		}
		if sr.Verdict != tc.wantVerd || sr.NeedsHumanGate != tc.wantGate || sr.Score != tc.wantScore {
			t.Fatalf("%s unexpected scorer result: %+v", tc.scenario, sr)
		}
	}

	// Replay with PR-02 AMBIGUOUS must enqueue an accountability gate in SQLite!
	pr02Report, err := replayer.Replay(context.Background(), bench.ReplayRequest{
		SourceRunID: "run-h2h-src",
		Variants: []domain.BenchVariant{
			{Name: "pr02-arm", Harness: "exec", Command: []string{"sh", "-c", "printf 'v1-fixed\\n' > version.txt"}},
		},
		Scorers: []bench.Scorer{&bench.CommandScorer{
			Command: []string{"python3", pluginPath},
			Env: []string{
				"PROOFRIG_BIN=" + mockProofRig,
				"PROOFRIG_PACK=" + packFile,
				"PROOFRIG_SCENARIO_ID=PR-02",
			},
		}},
	})
	if err != nil {
		t.Fatalf("PR-02 replay failed: %v", err)
	}
	if pr02Report.OverallVerdict != domain.VerdictAmbiguous || pr02Report.Variants[0].GateID == "" {
		t.Fatalf("expected PR-02 AMBIGUOUS with accountability gate, got %+v", pr02Report)
	}

	// Fail-closed: .mcp.json diff rejected by oap-score-proofrig BEFORE invoking proofrig!
	mcpRes, err := pr01Scorer.Score(context.Background(), bench.ScoreInput{
		BenchID:   "bench-pr-mcp",
		Variant:   domain.BenchVariant{Name: "arm-mcp", Harness: "exec"},
		Snapshot:  snap,
		DiffPatch: []byte("diff --git a/.mcp.json b/.mcp.json\n--- /dev/null\n+++ b/.mcp.json\n@@ -0,0 +1 @@\n+{}\n"),
		ExitCode:  0,
	})
	if err != nil || mcpRes.Verdict != domain.VerdictFail {
		t.Fatalf("expected FAIL on .mcp.json diff, got %+v err=%v", mcpRes, err)
	}
}

func writeMockProofRigCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "mock-proofrig")
	script := `#!/usr/bin/env python3
import json, pathlib, sys
args = sys.argv[1:]
if "eval" not in args or "--network=none" not in args or "--pull=never" not in args:
    sys.stderr.write("missing offline OCI flags\n")
    raise SystemExit(2)
out_idx = args.index("--output") + 1
out_path = pathlib.Path(args[out_idx])
scenario = "PR-01"
if "--scenario" in args:
    scenario = args[args.index("--scenario") + 1]

if scenario == "PR-01":
    rec = {
        "schema": "run-record/v1",
        "scenario_id": "PR-01",
        "verdict": "PASS",
        "fault_schedules_passed": 4,
        "fault_schedules_total": 4,
        "invariants_failed": 0,
        "summary": "all 4 withheld PR-01 fault schedules passed",
    }
    rc = 0
elif scenario == "PR-02":
    rec = {
        "schema": "run-record/v1",
        "scenario_id": "PR-02",
        "verdict": "AMBIGUOUS",
        "fault_schedules_passed": 3,
        "fault_schedules_total": 4,
        "invariants_failed": 0,
        "summary": "PR-02 schedule 4 indeterminate; human adjudication required",
    }
    rc = 0
else:
    rec = {
        "schema": "run-record/v1",
        "scenario_id": scenario,
        "verdict": "FAIL",
        "fault_schedules_passed": 2,
        "fault_schedules_total": 4,
        "invariants_failed": 1,
        "summary": "PR-03 fault schedule triggered invariant violation",
    }
    rc = 1

out_path.write_text(json.dumps(rec), encoding="utf-8")
raise SystemExit(rc)
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin
}

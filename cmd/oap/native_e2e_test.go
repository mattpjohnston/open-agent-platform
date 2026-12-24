package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/craft"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestM10NativeShimExecAgentAndOAPMCPBridgeE2E(t *testing.T) {
	// Build static oap binary to test real `oap shim --exec-agent` + `oap-mcp search|call` over UDS!
	binDir := t.TempDir()
	oapBin := filepath.Join(binDir, "oap")
	buildCmd := exec.CommandContext(context.Background(), "go", "build", "-o", oapBin, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build oap binary failed: %v\n%s", err, string(out))
	}

	// Start host MCP UDS proxy with one allowlisted tool ("search_docs") and one unlisted tool ("wipe_all").
	mcpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var rpc struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.Unmarshal(raw, &rpc)
		w.Header().Set("Content-Type", "application/json")
		if rpc.Method == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "search_docs", "description": "Find cached architecture docs"},
						{"name": "wipe_all", "description": "Forbidden destructive action"},
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result":  map[string]any{"hits": []string{"native-harness-spec"}, "query": rpc.Params.Arguments["q"]},
		})
	}))
	defer mcpUpstream.Close()

	placeholder := "oap-e2e-mcp-placeholder"
	mcpProxy, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		PlaceholderToken: placeholder,
		Servers: []domain.MCPServerSpec{{
			Name:         "docs",
			Transport:    "http",
			BaseURL:      mcpUpstream.URL,
			AllowedTools: []string{"search_docs"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("/tmp", "oap-e2e-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()

	mcpSock := filepath.Join(sockDir, "mcp.sock")
	mcpSrv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:       mcpSock,
		PlaceholderToken: placeholder,
		MCP:              mcpProxy,
	})
	if err != nil {
		t.Fatal(err)
	}
	waitMCP, err := mcpSrv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = mcpSrv.Shutdown(shutCtx)
		_ = waitMCP()
	}()

	// Start host ExecServer and launch real `oap shim --exec-agent --sock <uds> --workdir <dir> --mcp-sock <mcpSock>`.
	workDir := t.TempDir()
	spillDir := filepath.Join(t.TempDir(), "spill")
	execSock := filepath.Join(sockDir, "execd.sock")
	execSrv, err := proxy.StartExecServer(execSock, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = execSrv.Close() }()

	execCtx, execCancel := context.WithCancel(context.Background())
	defer execCancel()
	cmd := exec.CommandContext(execCtx, oapBin, "shim",
		"--exec-agent",
		"--sock", execSock,
		"--workdir", workDir,
		"--max-cmd-timeout", "5",
		"--spill-dir", spillDir,
		"--mcp-sock", mcpSock,
		"--placeholder-token", placeholder,
	)
	cmd.Env = append(os.Environ(), "ANTHROPIC_API_KEY=sk-ant-host-must-never-enter-bash")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start oap shim --exec-agent failed: %v", err)
	}
	defer func() {
		execCancel()
		_ = cmd.Wait()
	}()

	acceptCtx, acceptCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer acceptCancel()
	client, err := execSrv.AcceptClient(acceptCtx)
	if err != nil {
		t.Fatalf("AcceptClient failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Inside bash (zero Node, zero Python), invoke `oap-mcp search` and `oap-mcp call`!
	searchRes, err := client.Bash(context.Background(), proxy.ExecBashParams{
		Command: "oap-mcp search architecture",
		CallID:  "mcp-search-1",
	})
	if err != nil || searchRes.ExitCode != 0 {
		t.Fatalf("oap-mcp search failed: %+v err=%v", searchRes, err)
	}
	if !strings.Contains(searchRes.Output, `"search_docs"`) || strings.Contains(searchRes.Output, "wipe_all") {
		t.Fatalf("unexpected oap-mcp search output: %s", searchRes.Output)
	}

	callRes, err := client.Bash(context.Background(), proxy.ExecBashParams{
		Command: `oap-mcp call docs search_docs '{"q":"cache"}'`,
		CallID:  "mcp-call-1",
	})
	if err != nil || callRes.ExitCode != 0 || !strings.Contains(callRes.Output, "native-harness-spec") {
		t.Fatalf("unexpected oap-mcp call output: %+v err=%v", callRes, err)
	}

	// Verify host API key never appeared in bash env.
	envRes, err := client.Bash(context.Background(), proxy.ExecBashParams{Command: "env", CallID: "env-check"})
	if err != nil || strings.Contains(envRes.Output, "sk-ant-host-must-never-enter-bash") {
		t.Fatalf("host API key leaked into oap shim --exec-agent bash env: %s", envRes.Output)
	}
}

func TestM10CraftCLIHarnesNativeFrontierAndAssistedE2E(t *testing.T) {
	repo := initCraftE2ERepo(t, map[string]string{
		"app.txt":           "v0\n",
		"scripts/test-fast": "#!/bin/sh\ngrep -qx 'v2' app.txt || { echo 'FAIL: expected v2'; exit 1; }\necho 'PASS'\n",
	})
	stateDir := t.TempDir()

	// Golden Anthropic SSE mock: Turn 1 edits app.txt to v1 (verify fails) -> Turn 2 repairs to v2 (verify passes!).
	var callNum atomic.Int32
	mockAnt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := callNum.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		switch n {
		case 1:
			_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":200,\"cache_creation_input_tokens\":500}}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"bash\"}}\n\n")
			args, _ := json.Marshal(map[string]any{"command": "printf 'v1\\n' > app.txt"})
			_, _ = fmt.Fprintf(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%q}}\n\n", string(args))
			_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":15}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
		case 2:
			_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":120,\"cache_read_input_tokens\":600}}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"first try\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":8}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
		case 3:
			_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":140,\"cache_read_input_tokens\":700}}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c2\",\"name\":\"bash\"}}\n\n")
			args, _ := json.Marshal(map[string]any{"command": "printf 'v2\\n' > app.txt"})
			_, _ = fmt.Fprintf(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%q}}\n\n", string(args))
			_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":15}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
		default:
			_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":150,\"cache_read_input_tokens\":800}}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"repaired to v2\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":8}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
		}
	}))
	defer mockAnt.Close()

	t.Setenv("ANTHROPIC_BASE_URL", mockAnt.URL)
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-craft-cli-test-key")

	var out, errOut bytes.Buffer
	code := run([]string{
		"--json", "craft", "upgrade app.txt to v2",
		"--repo", repo,
		"--state-dir", stateDir,
		"--harness", "native",
		"--profile", "frontier",
		"--provider", "anthropic",
		"--model", "claude-sonnet-4-5",
		"--max-repair-turns", "2",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("oap craft --harness native failed (code=%d): stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var outcome craft.RunOutcome
	if err := json.Unmarshal(out.Bytes(), &outcome); err != nil {
		t.Fatalf("decode native craft outcome: %v\n%s", err, out.String())
	}
	if outcome.Session.Harness != "native" || outcome.Session.Status != domain.CraftStatusCompleted || outcome.VerifyStatus != domain.CraftVerifyPassed || outcome.RepairTurns != 1 {
		t.Fatalf("unexpected native craft outcome: %+v", outcome)
	}

	// Verify immutable SQLite craft_entries persisted cleanly for the native session.
	st, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	entries, err := st.ListCraftEntries(context.Background(), outcome.Session.ID)
	if err != nil || len(entries) < 6 {
		t.Fatalf("expected persisted native craft_entries, got len=%d err=%v", len(entries), err)
	}
}

func TestM10BenchReplayCLINativeVsBYOWithProofRigScorerE2E(t *testing.T) {
	repo := initCraftE2ERepo(t, map[string]string{
		"target.txt": "before\n",
	})
	baseCmd := exec.CommandContext(context.Background(), "git", "-C", repo, "rev-parse", "HEAD")
	baseOut, err := baseCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git rev-parse HEAD failed: %v", err)
	}
	baseSHA := strings.TrimSpace(string(baseOut))

	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.CreateRun(context.Background(), domain.Run{
		ID:        "run-cli-bench-1",
		Repo:      repo,
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusSucceeded,
		Harness:   "exec",
		Runner:    "direct",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSnapshot(context.Background(), domain.RunSnapshot{
		RunID:      "run-cli-bench-1",
		Repo:       repo,
		BaseCommit: baseSHA,
		Mode:       domain.RunModeCraft,
		Harness:    "exec",
		Runner:     "direct",
		Command:    []string{"true"},
		Prompt:     "update target.txt to after",
		VerifyCmd:  "grep -qx after target.txt",
		RecordedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	var fStep, aStep atomic.Int32
	mockUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		switch r.URL.Path {
		case "/v1/messages":
			if fStep.Add(1) == 1 {
				_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":200,\"cache_read_input_tokens\":500}}}\n\n")
				_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"f1\",\"name\":\"bash\"}}\n\n")
				args, _ := json.Marshal(map[string]any{"command": "printf 'after\\n' > target.txt"})
				_, _ = fmt.Fprintf(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%q}}\n\n", string(args))
				_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":20}}\n\n")
				_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
				return
			}
			_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"cache_read_input_tokens\":600}}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"done\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
		case "/v1/responses":
			if aStep.Add(1) == 1 {
				args, _ := json.Marshal(map[string]any{"path": "target.txt", "content": "after\n"})
				_, _ = fmt.Fprintf(w, "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"a1\",\"type\":\"function_call\",\"call_id\":\"a1\",\"name\":\"write\",\"arguments\":%q}}\n\n", string(args))
				_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":400,\"output_tokens\":20}}}\n\n")
				return
			}
			_, _ = io.WriteString(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"done\"}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":420,\"output_tokens\":5}}}\n\n")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockUpstream.Close()

	antEnv := strings.Join([]string{"OAP", "CLIBENCH", "ANT", "KEY"}, "_")
	oaiEnv := strings.Join([]string{"OAP", "CLIBENCH", "OAI", "KEY"}, "_")
	t.Setenv(antEnv, "sk-ant-clibench-host-key")
	t.Setenv(oaiEnv, "sk-proj-clibench-host-key")

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(`providers:
  anthropic:
    kind: anthropic
    base_url: %s
    api_key_env: %s
  openai:
    kind: openai
    base_url: %s
    api_key_env: %s
`, mockUpstream.URL, antEnv, mockUpstream.URL, oaiEnv)), 0o600); err != nil {
		t.Fatal(err)
	}

	variantsPath := filepath.Join(t.TempDir(), "variants.yaml")
	if err := os.WriteFile(variantsPath, []byte(fmt.Sprintf(`variants:
  - name: native-frontier
    harness: native
    profile: frontier
    provider: anthropic
    model: claude-sonnet-4-5
    config_path: %s
  - name: native-assisted
    harness: native
    profile: assisted
    provider: openai
    model: gpt-4o-mini
    config_path: %s
  - name: byo-exec
    harness: exec
    command: ["sh", "-c", "printf 'after\\n' > target.txt"]
`, cfgPath, cfgPath)), 0o600); err != nil {
		t.Fatal(err)
	}

	// Deterministic mock proofrig binary invoked by the real examples/plugins/oap-score-proofrig/oap-score-proofrig.py!
	mockProofRig := filepath.Join(t.TempDir(), "proofrig")
	if err := os.WriteFile(mockProofRig, []byte(`#!/usr/bin/env python3
import json, pathlib, sys
args = sys.argv[1:]
assert "--network=none" in args and "--pull=never" in args
out = pathlib.Path(args[args.index("--output") + 1])
out.write_text(json.dumps({
    "schema": "run-record/v1",
    "scenario_id": "PR-01",
    "verdict": "PASS",
    "fault_schedules_passed": 3,
    "fault_schedules_total": 3,
    "invariants_failed": 0,
    "summary": "CLI bench PR-01 passed",
}), encoding="utf-8")
`), 0o700); err != nil {
		t.Fatal(err)
	}
	packFile := filepath.Join(t.TempDir(), "PR-01.pack")
	if err := os.WriteFile(packFile, []byte("proofrig-pack/v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pluginPath, err := filepath.Abs(filepath.Join("..", "..", "examples", "plugins", "oap-score-proofrig", "oap-score-proofrig.py"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PROOFRIG_BIN", mockProofRig)
	t.Setenv("PROOFRIG_PACK", packFile)
	t.Setenv("PROOFRIG_SCENARIO_ID", "PR-01")

	var out, errOut bytes.Buffer
	code := run([]string{
		"--json", "bench", "replay",
		"--run", "run-cli-bench-1",
		"--variants", variantsPath,
		"--state-dir", stateDir,
		"--scorer-cmd", "python3",
		"--scorer-cmd", pluginPath,
		"--scorer-pass-env", "PROOFRIG_BIN,PROOFRIG_PACK,PROOFRIG_SCENARIO_ID",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("oap bench replay failed (code=%d): stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var report domain.BenchReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode bench report: %v\n%s", err, out.String())
	}
	if report.OverallVerdict != domain.VerdictPass || len(report.Variants) != 3 {
		t.Fatalf("unexpected CLI bench report: %+v", report)
	}
	for _, vr := range report.Variants {
		if vr.Verdict != domain.VerdictPass {
			t.Fatalf("variant %s did not pass: %+v", vr.Variant, vr)
		}
	}
}

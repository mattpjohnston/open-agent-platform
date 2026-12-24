package nativeagent_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/nativeagent"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func synthAPIKey(prefix, body string) string {
	return prefix + "-" + body + "0123456789abcdef"
}

func TestProfileResolutionPromptsAndToolSurfaces(t *testing.T) {
	t.Parallel()
	cases := []struct {
		req   domain.NativeProfile
		model string
		want  domain.NativeProfile
	}{
		{domain.NativeProfileAuto, "claude-opus-4-6", domain.NativeProfileFrontier},
		{domain.NativeProfileAuto, "claude-sonnet-4-5", domain.NativeProfileFrontier},
		{domain.NativeProfileAuto, "gpt-5.2", domain.NativeProfileFrontier},
		{domain.NativeProfileAuto, "gemini-2.5-pro", domain.NativeProfileFrontier},
		{domain.NativeProfileAuto, "claude-3-5-haiku-20241022", domain.NativeProfileAssisted},
		{domain.NativeProfileAuto, "gpt-4o-mini", domain.NativeProfileAssisted},
		{domain.NativeProfileAuto, "gemini-2.5-flash", domain.NativeProfileAssisted},
		{domain.NativeProfileAuto, "qwen2.5-coder-32b", domain.NativeProfileAssisted},
		{domain.NativeProfileAuto, "llama-3.3-70b-instruct", domain.NativeProfileAssisted},
		{domain.NativeProfileFrontier, "qwen2.5-coder-32b", domain.NativeProfileFrontier},
		{domain.NativeProfileAssisted, "claude-opus-4-6", domain.NativeProfileAssisted},
	}
	for _, tc := range cases {
		if got := nativeagent.ResolveProfile(tc.req, tc.model); got != tc.want {
			t.Fatalf("ResolveProfile(%q, %q) = %q, want %q", tc.req, tc.model, got, tc.want)
		}
	}

	// Frontier prompt is ~200-280 words, purely descriptive, static prefix, and exposes [bash, context_edit, view_image, view_media].
	fp := nativeagent.BuildSystemPrompt(domain.NativeProfileFrontier, false, false)
	wordCount := len(strings.Fields(fp))
	if wordCount < 140 || wordCount > 360 {
		t.Fatalf("unexpected frontier system prompt word count: %d", wordCount)
	}
	fTools := nativeagent.ToolDefsForProfile(domain.NativeProfileFrontier, false)
	if len(fTools) != 4 || fTools[0].Name != "bash" || fTools[1].Name != "context_edit" || fTools[2].Name != "view_image" || fTools[3].Name != "view_media" {
		t.Fatalf("frontier must expose [bash, context_edit, view_image, view_media], got %+v", fTools)
	}

	// Assisted exposes Hashline v2 + multi-edit + vision surface: read, write, edit, apply_patch, bash, view_image, view_media.
	aTools := nativeagent.ToolDefsForProfile(domain.NativeProfileAssisted, false)
	if len(aTools) != 7 || aTools[0].Name != "read" || aTools[1].Name != "write" || aTools[2].Name != "edit" || aTools[3].Name != "apply_patch" || aTools[4].Name != "bash" || aTools[5].Name != "view_image" || aTools[6].Name != "view_media" {
		t.Fatalf("assisted must expose [read, write, edit, apply_patch, bash, view_image, view_media], got %+v", aTools)
	}
}

func TestFrontierContextEditSQLiteImmutabilityMeterCacheAndZeroCreds(t *testing.T) {
	workDir := t.TempDir()
	spillDir := filepath.Join(t.TempDir(), "spill")
	hostKey := synthAPIKey("sk", "ant-hostsecret-")
	t.Setenv("ANTHROPIC_API_KEY", hostKey)

	// Open real host SQLite store and create a Craft session to prove raw craft_entries immutability.
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	const sessID = "craft-native-1"
	now := time.Now().UTC()
	if err := st.CreateCraftSession(context.Background(), domain.CraftSession{
		ID:            sessID,
		RepoRoot:      workDir,
		BaseCommit:    "0123456789abcdef",
		Mode:          domain.CraftTrustModeNativeLocal,
		Harness:       "native",
		Model:         "claude-sonnet-4-5",
		BillingSource: "local_auth",
		Status:        domain.CraftStatusActive,
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatal(err)
	}

	var (
		reqMu        sync.Mutex
		capturedReqs []map[string]any
		stepNum      atomic.Int32
		capturedID   string
	)
	mockAnthropic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" || r.Header.Get("x-api-key") != hostKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(raw, &decoded)
		reqMu.Lock()
		capturedReqs = append(capturedReqs, decoded)
		reqMu.Unlock()

		n := stepNum.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		writeSSE := func(payload string) {
			_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
			if flusher != nil {
				flusher.Flush()
			}
		}

		switch n {
		case 1:
			// Step 1: emit verbose output + verify env has zero host keys via bash tool.
			writeSSE(`{"type":"message_start","message":{"usage":{"input_tokens":500,"cache_creation_input_tokens":1000,"cache_read_input_tokens":0,"output_tokens":0}}}`)
			writeSSE(`{"type":"content_block_start","index":0,"content_block":{"type":"thinking"}}`)
			writeSSE(`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"inspect workspace safely"}}`)
			writeSSE(`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig-anth-xyz"}}`)
			writeSSE(`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"call_bash_1","name":"bash"}}`)
			cmd := `env; i=0; while [ $i -lt 300 ]; do printf 'VERBOSE_LOG_LINE_%03d_abcdefghijklmnopqrstuvwxyz\n' "$i"; i=$((i+1)); done`
			argsBytes, _ := json.Marshal(map[string]any{"command": cmd, "timeout_s": 10})
			writeSSE(fmt.Sprintf(`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":%q}}`, string(argsBytes)))
			writeSSE(`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":45}}`)
			writeSSE(`{"type":"message_stop"}`)

		case 2:
			// Extract entry_id from tool_result message and invoke host-owned context_edit(replace)!
			rawStr := string(raw)
			idx := strings.Index(rawStr, "[entry_id=")
			if idx >= 0 {
				rest := rawStr[idx+len("[entry_id="):]
				if end := strings.IndexByte(rest, ']'); end > 0 {
					capturedID = rest[:end]
				}
			}
			// Simulate strong prompt cache hit (1800 cached tokens).
			writeSSE(`{"type":"message_start","message":{"usage":{"input_tokens":200,"cache_read_input_tokens":1800,"output_tokens":0}}}`)
			writeSSE(`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_edit_1","name":"context_edit"}}`)
			editArgs, _ := json.Marshal(map[string]any{
				"ops": []map[string]string{{
					"op":       "replace",
					"entry_id": capturedID,
					"summary":  "Verbose 300-line env/log output condensed cleanly.",
				}},
			})
			writeSSE(fmt.Sprintf(`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":%q}}`, string(editArgs)))
			writeSSE(`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":30}}`)
			writeSSE(`{"type":"message_stop"}`)

		default:
			// Simulate abrupt cache hit drop (1800 -> 100) so cache_miss event triggers!
			writeSSE(`{"type":"message_start","message":{"usage":{"input_tokens":400,"cache_read_input_tokens":100,"output_tokens":0}}}`)
			writeSSE(`{"type":"content_block_start","index":0,"content_block":{"type":"text"}}`)
			writeSSE(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"All done cleanly."}}`)
			writeSSE(`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}`)
			writeSSE(`{"type":"message_stop"}`)
		}
	}))
	defer mockAnthropic.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		Store: st,
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:    "anthropic",
			Kind:    "anthropic",
			BaseURL: mockAnthropic.URL,
			Model:   "claude-sonnet-4-5",
			APIKey:  hostKey,
		},
		SpillDir:            spillDir,
		ForceInProcessExecd: true,
	})

	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: sessID,
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Model:     "claude-sonnet-4-5",
		Profile:   domain.NativeProfileAuto,
	})
	if err != nil {
		t.Fatalf("OpenNative failed: %v", err)
	}
	if ns.Profile() != domain.NativeProfileFrontier {
		t.Fatalf("expected auto profile -> frontier for claude-sonnet-4-5, got %s", ns.Profile())
	}

	var (
		evMu   sync.Mutex
		events []domain.Event
	)
	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		for ev := range ns.Events() {
			evMu.Lock()
			events = append(events, ev)
			evMu.Unlock()
		}
	}()

	res, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "Inspect env and condense verbose log", Role: "user"})
	if err != nil || res.IsError || !strings.Contains(res.AssistantText, "All done cleanly.") || res.ToolCalls != 2 {
		t.Fatalf("unexpected RunTurn outcome: %+v err=%v", res, err)
	}

	_ = ns.Close(context.Background())
	<-evDone

	reqMu.Lock()
	reqs := append([]map[string]any(nil), capturedReqs...)
	reqMu.Unlock()
	if len(reqs) != 3 {
		t.Fatalf("expected 3 provider steps, got %d", len(reqs))
	}

	// Verify static system prompt has Anthropic cache_control: ephemeral and stays byte-identical across turns!
	sys0, _ := json.Marshal(reqs[0]["system"])
	sys2, _ := json.Marshal(reqs[2]["system"])
	if !strings.Contains(string(sys0), `"cache_control":{"type":"ephemeral"}`) || string(sys0) != string(sys2) {
		t.Fatalf("system prompt prefix mutated or lacked cache_control: %s vs %s", string(sys0), string(sys2))
	}

	// Verify Step 2 observation included the live [oap] turn meter and ZERO hostKey!
	req2JSON, _ := json.Marshal(reqs[1])
	if !strings.Contains(string(req2JSON), "[oap] turn 1 | ctx ") || !strings.Contains(string(req2JSON), "verify: pending") {
		t.Fatalf("missing live 1-line resource meter in observation: %s", string(req2JSON))
	}
	if strings.Contains(string(req2JSON), hostKey) {
		t.Fatal("host API key leaked into sandbox observation / provider request!")
	}

	// Verify Step 3 projected payload shrank dramatically after context_edit while raw SQLite craft_entries stayed verbatim!
	req3JSON, _ := json.Marshal(reqs[2])
	if strings.Contains(string(req3JSON), "VERBOSE_LOG_LINE_150") {
		t.Fatal("expected context_edit replace to strip verbose log lines from Step 3 projection")
	}
	if !strings.Contains(string(req3JSON), "Verbose 300-line env/log output condensed cleanly.") {
		t.Fatalf("expected concise context_edit summary in Step 3 projection: %s", string(req3JSON))
	}

	rawSQLiteEntries, err := st.ListCraftEntries(context.Background(), sessID)
	if err != nil {
		t.Fatal(err)
	}
	foundRawVerbose := false
	foundContextEditRow := false
	for _, e := range rawSQLiteEntries {
		if e.ID == capturedID && strings.Contains(e.PayloadJSON, "VERBOSE_LOG_LINE_150") {
			foundRawVerbose = true
		}
		if e.Kind == domain.CraftEntryContextEdit && e.ContextEditTargetID == capturedID {
			foundContextEditRow = true
		}
	}
	if !foundRawVerbose || !foundContextEditRow {
		t.Fatalf("SQLite immutability check failed: foundRawVerbose=%v foundContextEditRow=%v (entries=%d)", foundRawVerbose, foundContextEditRow, len(rawSQLiteEntries))
	}

	branchEntries, err := st.GetCraftBranch(context.Background(), sessID, "")
	if err != nil {
		t.Fatal(err)
	}
	foundProjected := false
	for _, be := range branchEntries {
		if be.ID == capturedID && strings.Contains(be.PayloadJSON, "Verbose 300-line env/log output condensed cleanly.") && !strings.Contains(be.PayloadJSON, "VERBOSE_LOG_LINE_150") {
			foundProjected = true
		}
	}
	if !foundProjected {
		t.Fatalf("expected GetCraftBranch to project context_edit replacement for %s", capturedID)
	}

	// Verify cache_miss observability event fired when cached tokens dropped 1800 -> 100.
	sawCacheMiss := false
	for _, ev := range events {
		if ev.Type == "cache_miss" {
			sawCacheMiss = true
		}
	}
	if !sawCacheMiss {
		t.Fatal("expected cache_miss observability event when cached tokens dropped sharply")
	}
}

func TestContextEditRollbackAndCrossModelReasoningStripAndTailImage(t *testing.T) {
	workDir := t.TempDir()
	antKey := synthAPIKey("sk", "ant-switch-")
	oaiKey := synthAPIKey("sk", "proj-switch-")

	var antStep atomic.Int32
	mockAnt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := antStep.Add(1)
		if n == 3 {
			// Simulate HTTP 400 structural error right after context_edit to prove rollback + retry!
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid edit projection"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stop_reason": "tool_use",
				"content": []map[string]any{
					{"type": "thinking", "thinking": "anthropic private chain", "signature": "sig-ant-1"},
					{"type": "redacted_thinking", "data": "encrypted-ant-blob"},
					{"type": "tool_use", "id": "c1", "name": "bash", "input": map[string]any{"command": "echo step1-data"}},
				},
				"usage": map[string]int64{"input_tokens": 200, "output_tokens": 25},
			})
		case 2:
			raw, _ := io.ReadAll(r.Body)
			rawStr := string(raw)
			targetID := "ent-0003"
			if idx := strings.Index(rawStr, "[entry_id="); idx >= 0 {
				rest := rawStr[idx+len("[entry_id="):]
				if end := strings.IndexByte(rest, ']'); end > 0 {
					targetID = rest[:end]
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stop_reason": "tool_use",
				"content": []map[string]any{
					{"type": "tool_use", "id": "c2", "name": "context_edit", "input": map[string]any{
						"ops": []map[string]string{{"op": "omit", "entry_id": targetID}},
					}},
				},
				"usage": map[string]int64{"input_tokens": 220, "output_tokens": 20},
			})
		default:
			// Retry after rollback succeeds and observes restored step1-data!
			raw, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(raw), "step1-data") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stop_reason": "end_turn",
				"content":     []map[string]any{{"type": "text", "text": "rollback recovered"}},
				"usage":       map[string]int64{"input_tokens": 240, "output_tokens": 10},
			})
		}
	}))
	defer mockAnt.Close()

	var oaiReceivedRaw string
	mockOAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/responses" || r.Header.Get("Authorization") != "Bearer "+oaiKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		oaiReceivedRaw = string(raw)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"switched ok\"}\n\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":300,\"output_tokens\":8,\"input_tokens_details\":{\"cached_tokens\":120}}}}\n\n")
	}))
	defer mockOAI.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name: "anthropic", Kind: "anthropic", BaseURL: mockAnt.URL, Model: "claude-opus-4-6", APIKey: antKey,
		},
		SpillDir:            filepath.Join(t.TempDir(), "spill"),
		ForceInProcessExecd: true,
	})
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-switch-1",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Model:     "claude-opus-4-6",
	})
	if err != nil {
		t.Fatal(err)
	}
	var events []domain.Event
	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		for ev := range ns.Events() {
			events = append(events, ev)
		}
	}()

	// Turn 1 exercises context_edit -> HTTP 400 -> automatic rollback + retry!
	r1, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "run step1", Role: "user"})
	if err != nil || r1.AssistantText != "rollback recovered" {
		t.Fatalf("expected rollback recovery, got %+v err=%v", r1, err)
	}

	// Cache-safe tail append_view image attachment (and invalid MIME rejection).
	if _, err := ns.AppendImageView(context.Background(), "image/svg+xml", []byte("<svg/>"), "bad"); err == nil {
		t.Fatal("expected invalid image MIME rejection")
	}
	if _, err := ns.AppendImageView(context.Background(), "image/png", []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a}, "ui screenshot"); err != nil {
		t.Fatalf("AppendImageView PNG failed: %v", err)
	}

	// Mid-session /model switch to OpenAI Responses API -> foreign Anthropic encrypted reasoning MUST be stripped!
	if err := ns.SwitchModel(nativeagent.ProviderSpec{
		Name: "openai", Kind: "openai", BaseURL: mockOAI.URL, Model: "gpt-5", APIKey: oaiKey,
	}); err != nil {
		t.Fatal(err)
	}
	r2, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "continue on openai", Role: "user"})
	if err != nil || r2.AssistantText != "switched ok" {
		t.Fatalf("post-switch OpenAI turn failed: %+v err=%v", r2, err)
	}

	_ = ns.Close(context.Background())
	<-evDone

	if strings.Contains(oaiReceivedRaw, "encrypted-ant-blob") || strings.Contains(oaiReceivedRaw, "sig-ant-1") {
		t.Fatalf("foreign Anthropic reasoning leaked into OpenAI Responses request: %s", oaiReceivedRaw)
	}
	if !strings.Contains(oaiReceivedRaw, `"prompt_cache_key":"oap-native-craft-switch-1"`) || !strings.Contains(oaiReceivedRaw, `"input_image"`) {
		t.Fatalf("expected prompt_cache_key and tail input_image in OpenAI request: %s", oaiReceivedRaw)
	}

	sawRollback, sawReasoningDrop := false, false
	for _, ev := range events {
		if ev.Type == "context_edit.rollback" {
			sawRollback = true
		}
		if ev.Type == "reasoning_drop" {
			sawReasoningDrop = true
		}
	}
	if !sawRollback || !sawReasoningDrop {
		t.Fatalf("expected rollback=%v and reasoning_drop=%v events", sawRollback, sawReasoningDrop)
	}
}

func TestAssistedProfileFourToolsAutoCompactionAndAllFourProviders(t *testing.T) {
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "calc.txt"), []byte("val=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Test assisted profile with OpenAI-Compat SSE mock: read -> apply_patch -> write -> bash,
	// plus low context window so assisted auto-compaction triggers WITHOUT splitting tool pairs!
	var step atomic.Int32
	var seenToolNames []string
	mockCompat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Tools    []struct{ Function struct{ Name string } } `json:"tools"`
			Messages []struct {
				Role       string                `json:"role"`
				ToolCallID string                `json:"tool_call_id"`
				ToolCalls  []struct{ ID string } `json:"tool_calls"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &body)
		if len(seenToolNames) == 0 {
			for _, td := range body.Tools {
				seenToolNames = append(seenToolNames, td.Function.Name)
			}
		}
		// Invariant: EVERY tool message MUST have a preceding assistant tool_calls matching its tool_call_id!
		knownCallIDs := make(map[string]bool)
		for _, m := range body.Messages {
			for _, tc := range m.ToolCalls {
				knownCallIDs[tc.ID] = true
			}
			if m.Role == "tool" && !knownCallIDs[m.ToolCallID] {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, "split tool_call/tool_result pair!")
				return
			}
		}

		n := step.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		sendTC := func(id, name string, args any) {
			ab, _ := json.Marshal(args)
			chunk, _ := json.Marshal(map[string]any{
				"choices": []map[string]any{{
					"delta": map[string]any{
						"tool_calls": []map[string]any{{
							"index": 0, "id": id, "type": "function",
							"function": map[string]string{"name": name, "arguments": string(ab)},
						}},
					},
				}},
			})
			_, _ = fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", chunk)
		}
		switch n {
		case 1:
			sendTC("t1", "read", map[string]any{"path": "calc.txt"})
		case 2:
			sendTC("t2", "apply_patch", map[string]any{
				"patch": "--- a/calc.txt\n+++ b/calc.txt\n@@ -1 +1 @@\n-val=1\n+val=2\n",
			})
		case 3:
			sendTC("t3", "write", map[string]any{"path": "note.txt", "content": strings.Repeat("padding-data-", 400)})
		case 4:
			sendTC("t4", "bash", map[string]any{"command": "cat calc.txt"})
		case 5:
			sendTC("t5", "read", map[string]any{"path": "note.txt"})
		default:
			_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"assisted complete\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":300,\"completion_tokens\":10}}\n\ndata: [DONE]\n\n")
		}
	}))
	defer mockCompat.Close()

	var keepaliveHits atomic.Int32
	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name: "openai-compat", Kind: "openai-compat", BaseURL: mockCompat.URL, Model: "qwen2.5-coder-32b", AllowEmpty: true,
		},
		SpillDir:            filepath.Join(t.TempDir(), "spill"),
		ContextWindowTokens: 1600,
		ReserveTokens:       400,
		CacheKeepaliveEvery: 15 * time.Millisecond,
		CacheKeepaliveHook: func(_ context.Context) error {
			keepaliveHits.Add(1)
			return nil
		},
		ForceInProcessExecd: true,
	})

	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-assisted-1",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Model:     "qwen2.5-coder-32b",
		Profile:   domain.NativeProfileAuto,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ns.Profile() != domain.NativeProfileAssisted {
		t.Fatalf("expected auto profile -> assisted for qwen2.5-coder-32b, got %s", ns.Profile())
	}

	var events []domain.Event
	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		for ev := range ns.Events() {
			events = append(events, ev)
		}
	}()

	res, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "update calc.txt to val=2", Role: "user"})
	if err != nil || res.AssistantText != "assisted complete" {
		t.Fatalf("assisted RunTurn failed: %+v err=%v", res, err)
	}
	// Let idle keepalive fire at least once before Close().
	time.Sleep(40 * time.Millisecond)
	_ = ns.Close(context.Background())
	<-evDone

	if strings.Join(seenToolNames, ",") != "read,write,edit,apply_patch,bash,view_image,view_media" {
		t.Fatalf("unexpected assisted tool list: %v", seenToolNames)
	}
	gotCalc, _ := os.ReadFile(filepath.Join(workDir, "calc.txt"))
	if string(gotCalc) != "val=2\n" {
		t.Fatalf("expected calc.txt=val=2, got %q", string(gotCalc))
	}
	sawCompaction := false
	for _, ev := range events {
		if ev.Type == "compaction_cost" {
			sawCompaction = true
		}
	}
	if !sawCompaction {
		t.Fatal("expected compaction_cost event during assisted auto-compaction")
	}
	if keepaliveHits.Load() == 0 {
		t.Fatal("expected idle cache keepalive hook to trigger while idle")
	}

	// Also verify Gemini SSE client wire protocol cleanly.
	gemKey := synthAPIKey("AIzaSy", "gemmocktestkey")
	mockGem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != gemKey || !strings.Contains(r.URL.Path, ":streamGenerateContent") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"gemini ok\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":100,\"cachedContentTokenCount\":60,\"candidatesTokenCount\":5}}\n\n")
	}))
	defer mockGem.Close()

	gemClient, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "gemini", Kind: "gemini", BaseURL: mockGem.URL, Model: "gemini-2.5-pro", APIKey: gemKey,
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	gResp, err := gemClient.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID:    "gem-1",
		SystemPrompt: "static",
		Messages:     []nativeagent.TranscriptEntry{{ID: "e1", Role: "user", Text: "hello"}},
	})
	if err != nil || gResp.AssistantText != "gemini ok" || gResp.Usage.CachedInputTokens != 60 {
		t.Fatalf("unexpected gemini response: %+v err=%v", gResp, err)
	}
}

func TestSecretBackstopRedactionAndCanaryFailClosedAbort(t *testing.T) {
	workDir := t.TempDir()
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	leakedSecret := strings.Join([]string{"ghp", "secretleakpattern0123456789abcdef"}, "_")

	// Case 1: bash emits a secret pattern -> redacted in observation & security.redacted event emitted (never reaches provider raw!).
	var (
		step         atomic.Int32
		sawRawSecret atomic.Bool
	)
	secretFile := filepath.Join(workDir, "leak.txt")
	if err := os.WriteFile(secretFile, []byte("ok\n"+leakedSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mockRedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), leakedSecret) {
			sawRawSecret.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		if step.Add(1) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{{
							"id":       "tc1",
							"function": map[string]string{"name": "bash", "arguments": `{"command":"cat leak.txt"}`},
						}},
					},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "redacted handled"}}},
		})
	}))
	defer mockRedSrv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec:        &nativeagent.ProviderSpec{Name: "openai-compat", Kind: "openai-compat", BaseURL: mockRedSrv.URL, Model: "claude-opus-4-6", AllowEmpty: true},
		SpillDir:            filepath.Join(t.TempDir(), "spill"),
		ForceInProcessExecd: true,
	})
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-redact-1", Mode: domain.CraftTrustModeNativeLocal, WorkDir: workDir, Model: "claude-opus-4-6", Canary: canary,
	})
	if err != nil {
		t.Fatal(err)
	}
	var events []domain.Event
	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		for ev := range ns.Events() {
			events = append(events, ev)
		}
	}()
	res, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "read leak.txt", Role: "user"})
	_ = ns.Close(context.Background())
	<-evDone
	if err != nil || res.AssistantText != "redacted handled" {
		t.Fatalf("expected clean redaction flow, got %+v err=%v", res, err)
	}
	if sawRawSecret.Load() {
		t.Fatal("raw secret leaked to upstream provider!")
	}
	sawRedactedEv := false
	for _, ev := range events {
		if ev.Type == "security.redacted" {
			sawRedactedEv = true
		}
	}
	if !sawRedactedEv {
		t.Fatal("expected security.redacted event")
	}

	// Case 2: Honey-token canary in tool output triggers immediate fail-closed ErrCanaryLeak abort!
	canaryFile := filepath.Join(workDir, "canary.txt")
	if err := os.WriteFile(canaryFile, []byte("oops "+canary.Token()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mockCanarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"message": map[string]any{
					"tool_calls": []map[string]any{{
						"id":       "tc-can",
						"function": map[string]string{"name": "bash", "arguments": `{"command":"cat canary.txt"}`},
					}},
				},
			}},
		})
	}))
	defer mockCanarySrv.Close()

	nhCan := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec:        &nativeagent.ProviderSpec{Name: "openai-compat", Kind: "openai-compat", BaseURL: mockCanarySrv.URL, Model: "claude-opus-4-6", AllowEmpty: true},
		SpillDir:            filepath.Join(t.TempDir(), "spill"),
		ForceInProcessExecd: true,
	})
	nsCan, err := nhCan.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-canary-1", Mode: domain.CraftTrustModeNativeLocal, WorkDir: workDir, Model: "claude-opus-4-6", Canary: canary,
	})
	if err != nil {
		t.Fatal(err)
	}
	evDone2 := make(chan struct{})
	var canEvents []domain.Event
	go func() {
		defer close(evDone2)
		for ev := range nsCan.Events() {
			canEvents = append(canEvents, ev)
		}
	}()
	_, canErr := nsCan.RunTurn(context.Background(), harness.TurnInput{Prompt: "cat canary.txt", Role: "user"})
	_ = nsCan.Close(context.Background())
	<-evDone2
	if !errors.Is(canErr, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak fail-closed abort, got %v", canErr)
	}
	sawBlocked := false
	for _, ev := range canEvents {
		if ev.Type == "security.blocked" {
			sawBlocked = true
		}
	}
	if !sawBlocked {
		t.Fatal("expected security.blocked event on canary abort")
	}
}

type fakeDockerExecRunner struct {
	workDir      string
	execArgvs    [][]string
	ctxCanceled  atomic.Bool
	cleanEOFExit atomic.Bool
	mu           sync.Mutex
}

func (f *fakeDockerExecRunner) Name() string { return "docker" }

func (f *fakeDockerExecRunner) Prepare(_ context.Context, _ sandbox.SandboxSpec) (*sandbox.PreparedEnv, error) {
	return &sandbox.PreparedEnv{}, nil
}

func (f *fakeDockerExecRunner) Start(_ context.Context, env *sandbox.PreparedEnv) (*sandbox.Instance, error) {
	return &sandbox.Instance{RunID: "fake-docker-1", WorkDir: f.workDir, Prepared: env}, nil
}

func (f *fakeDockerExecRunner) Exec(ctx context.Context, _ *sandbox.Instance, req sandbox.ExecRequest) (int, error) {
	f.mu.Lock()
	f.execArgvs = append(f.execArgvs, append([]string(nil), req.Argv...))
	f.mu.Unlock()
	err := proxy.RunExecAgentOnStream(ctx, proxy.ExecAgentConfig{
		WorkDir:  f.workDir,
		SpillDir: filepath.Join(f.workDir, ".spill"),
	}, req.Stdin, req.Stdout)
	if ctx.Err() != nil {
		f.ctxCanceled.Store(true)
	} else {
		f.cleanEOFExit.Store(true)
	}
	return 0, err
}

func (f *fakeDockerExecRunner) ExtractDiff(_ context.Context, _ *sandbox.Instance) ([]byte, error) {
	return nil, nil
}

func (f *fakeDockerExecRunner) Destroy(_ context.Context, _ *sandbox.Instance) error { return nil }

func TestDockerRunnerStdioIsolationAndFailClosedVaultSandbox(t *testing.T) {
	workDir := t.TempDir()
	proxyDir := t.TempDir()
	fakeProxySock := filepath.Join(proxyDir, "proxy.sock")
	if err := os.WriteFile(fakeProxySock, []byte("placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}

	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "docker ok"}}},
		})
	}))
	defer mockSrv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{Name: "openai-compat", Kind: "openai-compat", BaseURL: mockSrv.URL, Model: "claude-opus-4-6", AllowEmpty: true},
	})

	// Fail closed when VaultSandbox lacks Runner/Instance.
	if _, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "vault-missing-inst",
		Mode:      domain.CraftTrustModeVaultSandbox,
		WorkDir:   workDir,
	}); err == nil {
		t.Fatal("expected VaultSandbox without Runner/Instance to fail closed")
	}

	// Fake DockerRunner verifies stdio transport: zero files added to proxyDir and clean EOF shutdown (no ctx-cancel SIGKILL).
	fakeDocker := &fakeDockerExecRunner{workDir: workDir}
	inst := &sandbox.Instance{RunID: "fake-docker-1", WorkDir: workDir}
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID:   "vault-docker-1",
		Mode:        domain.CraftTrustModeVaultSandbox,
		WorkDir:     workDir,
		ProxySocket: fakeProxySock,
		Runner:      fakeDocker,
		Instance:    inst,
	})
	if err != nil {
		t.Fatalf("OpenNative with fake DockerRunner failed: %v", err)
	}
	res, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "ping", Role: "user"})
	if err != nil || res.AssistantText != "docker ok" {
		t.Fatalf("RunTurn failed: %+v err=%v", res, err)
	}
	if err := ns.Close(context.Background()); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	entries, err := os.ReadDir(proxyDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "proxy.sock" {
		t.Fatalf("expected zero extra files in proxy socket dir, got %v err=%v", entries, err)
	}
	if fakeDocker.ctxCanceled.Load() || !fakeDocker.cleanEOFExit.Load() {
		t.Fatalf("expected graceful EOF exit without ctx-cancel SIGKILL (ctxCanceled=%v cleanEOF=%v)",
			fakeDocker.ctxCanceled.Load(), fakeDocker.cleanEOFExit.Load())
	}
	if len(fakeDocker.execArgvs) != 1 || !strings.Contains(strings.Join(fakeDocker.execArgvs[0], " "), "--sock stdio") {
		t.Fatalf("expected --sock stdio argv for docker runner, got %v", fakeDocker.execArgvs)
	}

	// Also verify ReadOnly frontier prompt advertises read tool, not bash.
	roPrompt := nativeagent.BuildSystemPrompt(domain.NativeProfileFrontier, false, true)
	if !strings.Contains(roPrompt, "read(path") || strings.Contains(roPrompt, "bash(command") {
		t.Fatalf("read-only frontier prompt should advertise read and omit bash, got:\n%s", roPrompt)
	}
}

func TestStreamingDeltaGateBlocksSplitTokenCanaryAndSecrets(t *testing.T) {
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	secret := strings.Join([]string{"ghp", "splitsecret0123456789abcdef0123456789"}, "_")

	serveChunks := func(chunks []string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10}}}\n\n")
			for _, ch := range chunks {
				b, _ := json.Marshal(map[string]any{
					"type": "content_block_delta", "index": 0,
					"delta": map[string]string{"type": "text_delta", "text": ch},
				})
				_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			}
			_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":12}}\n\n")
		}))
	}

	splitEvery := func(s string, n int) []string {
		var out []string
		for i := 0; i < len(s); i += n {
			end := min(i+n, len(s))
			out = append(out, s[i:end])
		}
		return out
	}

	// Case 1: Canary split across 4-byte SSE text_delta chunks -> zero bytes emitted to onDelta, ErrCanaryLeak returned.
	canarySrv := serveChunks(splitEvery("prefix "+canary.Token()+" suffix", 4))
	defer canarySrv.Close()
	canClient, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "anthropic", Kind: "anthropic", BaseURL: canarySrv.URL, Model: "claude-opus-4-6", APIKey: synthAPIKey("sk-ant", "gate1"),
	}, nil, canary)
	if err != nil {
		t.Fatal(err)
	}
	var leakedCanaryDeltas strings.Builder
	_, err = canClient.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "s1", SystemPrompt: "sys",
		Messages:    []nativeagent.TranscriptEntry{{ID: "e1", Role: "user", Text: "hi"}},
		OnTextDelta: func(d string) { leakedCanaryDeltas.WriteString(d) },
	})
	if !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak for split SSE canary, got %v", err)
	}
	if strings.Contains(leakedCanaryDeltas.String(), "oap-canary") {
		t.Fatalf("canary fragment leaked to onDelta before detection: %q", leakedCanaryDeltas.String())
	}

	// Case 2: Secret split across 4-byte SSE text_delta chunks -> fully redacted (including tail), zero secret bytes emitted!
	secSrv := serveChunks(splitEvery("hello\ntoken="+secret+"-tail\nafter-safe", 4))
	defer secSrv.Close()
	secClient, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "anthropic", Kind: "anthropic", BaseURL: secSrv.URL, Model: "claude-opus-4-6", APIKey: synthAPIKey("sk-ant", "gate2"),
	}, nil, canary)
	if err != nil {
		t.Fatal(err)
	}
	var emitted strings.Builder
	resp, err := secClient.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "s2", SystemPrompt: "sys",
		Messages:    []nativeagent.TranscriptEntry{{ID: "e1", Role: "user", Text: "hi"}},
		OnTextDelta: func(d string) { emitted.WriteString(d) },
	})
	if err != nil {
		t.Fatalf("expected split-secret SSE stream to redact cleanly, got err=%v", err)
	}
	if !resp.Redacted {
		t.Fatal("expected resp.Redacted=true for split-secret SSE stream")
	}
	for _, out := range []string{emitted.String(), resp.AssistantText} {
		if strings.Contains(out, "ghp_") || strings.Contains(out, "splitsecret") || strings.Contains(out, "-tail") {
			t.Fatalf("secret or secret tail leaked in output: %q", out)
		}
		if !strings.Contains(out, "[REDACTED") || !strings.Contains(out, "after-safe") {
			t.Fatalf("expected redacted marker and trailing safe line, got: %q", out)
		}
	}
}

func TestOversizedSSELineAndMidStreamErrorsFailClosed(t *testing.T) {
	apiKey := synthAPIKey("sk-ant", "errchecks")

	// 1. Oversized SSE line (>2 MiB without newline) fails closed immediately without OOM.
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: ")
		chunk := strings.Repeat("x", 64*1024)
		for i := 0; i < 40; i++ { // 2.5 MiB single line without \n
			if _, werr := io.WriteString(w, chunk); werr != nil {
				return
			}
		}
	}))
	defer bigSrv.Close()
	bigClient, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "anthropic", Kind: "anthropic", BaseURL: bigSrv.URL, Model: "claude-opus-4-6", APIKey: apiKey,
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bigClient.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "big", SystemPrompt: "sys", Messages: []nativeagent.TranscriptEntry{{ID: "e1", Role: "user", Text: "hi"}},
	}); !errors.Is(err, security.ErrUpstreamFailed) {
		t.Fatalf("expected ErrUpstreamFailed on oversized SSE line, got %v", err)
	}

	// 2. Mid-stream SSE error events + truncated tool-call JSON across Anthropic, OpenAI, Gemini, OpenAI-Compat.
	cases := []struct {
		name string
		kind string
		body string
	}{
		{"anthropic-sse-error", "anthropic", "data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"busy\"}}\n\n"},
		{"anthropic-truncated-tool", "anthropic", "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"bash\"}}\n\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"ls\"}}\n\n"},
		{"openai-response-failed", "openai", "data: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\"}}\n\n"},
		{"openai-response-incomplete", "openai", "data: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\"}}\n\n"},
		{"openai-truncated-tool", "openai", "data: {\"type\":\"response.output_item.added\",\"item\":{\"id\":\"fc1\",\"type\":\"function_call\",\"call_id\":\"c1\",\"name\":\"bash\"}}\n\ndata: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc1\",\"delta\":\"{\\\"command\\\":\\\"echo\"}\n\n"},
		{"gemini-sse-error", "gemini", "data: {\"error\":{\"code\":503,\"message\":\"unavailable\",\"status\":\"UNAVAILABLE\"}}\n\n"},
		{"compat-sse-error", "openai-compat", "data: {\"error\":{\"message\":\"upstream down\"}}\n\n"},
		{"compat-truncated-tool", "openai-compat", "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"unclosed\"}}]}}]}\n\ndata: [DONE]\n\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			cli, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
				Name: tc.kind, Kind: tc.kind, BaseURL: srv.URL, Model: "claude-opus-4-6", APIKey: apiKey,
			}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
				SessionID: "err-case", SystemPrompt: "sys",
				Messages: []nativeagent.TranscriptEntry{{ID: "e1", Role: "user", Text: "hi"}},
			}); !errors.Is(err, security.ErrUpstreamFailed) {
				t.Fatalf("%s: expected ErrUpstreamFailed, got %v", tc.name, err)
			}
		})
	}
}

func TestAnthropicAndGeminiRequestCoalescing(t *testing.T) {
	msgs := []nativeagent.TranscriptEntry{
		{ID: "u1", Role: "user", Text: "run two tools"},
		{ID: "u2", Role: "user", Text: "[steer] also inspect stderr"},
		{
			ID: "a1", Role: "assistant", Text: "", // empty assistant text with parallel tool calls must NOT emit empty text block!
			ToolCalls: []nativeagent.ToolCall{
				{ID: "c1", Name: "bash", Arguments: json.RawMessage(`{"command":"echo 1"}`)},
				{ID: "c2", Name: "bash", Arguments: json.RawMessage(`{"command":"echo 2"}`)},
			},
		},
		{ID: "r1", Role: "tool_result", ToolCallID: "c1", ToolName: "bash", Text: "1"},
		{ID: "r2", Role: "tool_result", ToolCallID: "c2", ToolName: "bash", Text: "2"},
	}

	// 1. Anthropic coalescing: [user(2 text blocks), assistant(2 tool_use, zero empty text), user(2 tool_result, cache_control on last)].
	var anthBody map[string]any
	anthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &anthBody)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"stop_reason": "end_turn",
			"content":     []map[string]any{{"type": "text", "text": "ok"}},
		})
	}))
	defer anthSrv.Close()
	anthCli, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "anthropic", Kind: "anthropic", BaseURL: anthSrv.URL, Model: "claude-opus-4-6", APIKey: synthAPIKey("sk-ant", "coal"),
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := anthCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "coal-a", SystemPrompt: "sys", Messages: msgs,
	}); err != nil {
		t.Fatalf("anthropic coalesced request failed: %v", err)
	}
	anthMsgs, _ := anthBody["messages"].([]any)
	if len(anthMsgs) != 3 {
		t.Fatalf("expected 3 coalesced alternating Anthropic messages, got %d: %#v", len(anthMsgs), anthMsgs)
	}
	roles := []string{
		anthMsgs[0].(map[string]any)["role"].(string),
		anthMsgs[1].(map[string]any)["role"].(string),
		anthMsgs[2].(map[string]any)["role"].(string),
	}
	if strings.Join(roles, ",") != "user,assistant,user" {
		t.Fatalf("unexpected Anthropic roles: %v", roles)
	}
	asstBlocks := anthMsgs[1].(map[string]any)["content"].([]any)
	if len(asstBlocks) != 2 {
		t.Fatalf("expected 2 tool_use blocks and zero empty text blocks in assistant msg, got %#v", asstBlocks)
	}
	lastUserBlocks := anthMsgs[2].(map[string]any)["content"].([]any)
	if len(lastUserBlocks) != 2 {
		t.Fatalf("expected 2 coalesced tool_result blocks in final user msg, got %#v", lastUserBlocks)
	}
	if lastUserBlocks[1].(map[string]any)["cache_control"] == nil {
		t.Fatalf("expected cache_control on trailing coalesced tool_result block: %#v", lastUserBlocks[1])
	}

	// 2. Gemini coalescing: [user(2 text parts), model(2 functionCall), user(2 functionResponse)].
	var gemBody map[string]any
	gemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gemBody)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{{"finishReason": "STOP", "content": map[string]any{"parts": []map[string]any{{"text": "ok"}}}}},
		})
	}))
	defer gemSrv.Close()
	gemCli, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "gemini", Kind: "gemini", BaseURL: gemSrv.URL, Model: "gemini-2.5-pro", APIKey: synthAPIKey("AIzaSy", "coal"),
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gemCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "coal-g", SystemPrompt: "sys", Messages: msgs,
	}); err != nil {
		t.Fatalf("gemini coalesced request failed: %v", err)
	}
	gemContents, _ := gemBody["contents"].([]any)
	if len(gemContents) != 3 {
		t.Fatalf("expected 3 coalesced alternating Gemini contents, got %d: %#v", len(gemContents), gemContents)
	}
	lastGemParts := gemContents[2].(map[string]any)["parts"].([]any)
	if len(lastGemParts) != 2 {
		t.Fatalf("expected 2 coalesced functionResponse parts in Gemini user turn, got %#v", lastGemParts)
	}
}

func TestNativeResumeRehydratesSQLiteBranchAndToolPairing(t *testing.T) {
	workDir := t.TempDir()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	sessID := "craft-resume-native-1"
	now := time.Now().UTC()
	if err := st.CreateCraftSession(context.Background(), domain.CraftSession{
		ID: sessID, RepoRoot: workDir, BaseCommit: strings.Repeat("a", 40), Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", Model: "claude-opus-4-6", BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		Status: domain.CraftStatusActive, WorktreePath: workDir, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	// Turn 1: user -> assistant(bash) -> tool_result(verbose) -> assistant(context_edit replace) -> tool_result -> done.
	var (
		step         atomic.Int32
		verboseID    string
		resumedInput string
	)
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		n := step.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{{"id": "c1", "function": map[string]string{"name": "bash", "arguments": `{"command":"printf '%s%s' UNIQUE_RAW_ MARKER_123"}`}}},
					},
				}},
			})
		case 2:
			var req struct {
				Messages []struct{ Role, Content string } `json:"messages"`
			}
			_ = json.Unmarshal(raw, &req)
			for _, m := range req.Messages {
				if m.Role == "tool" && strings.Contains(m.Content, "[entry_id=") {
					start := strings.Index(m.Content, "[entry_id=") + len("[entry_id=")
					end := strings.Index(m.Content[start:], "]")
					verboseID = m.Content[start : start+end]
				}
			}
			args, _ := json.Marshal(map[string]any{
				"ops": []map[string]string{{"op": "replace", "entry_id": verboseID, "summary": "COMPACT_RESUMED_SUMMARY_456"}},
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{{"id": "c2", "function": map[string]string{"name": "context_edit", "arguments": string(args)}}},
					},
				}},
			})
		case 3:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "turn 1 done"}}},
			})
		default:
			resumedInput = string(raw)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "turn 2 resumed"}}},
			})
		}
	}))
	defer mockSrv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		Store:               st,
		ProviderSpec:        &nativeagent.ProviderSpec{Name: "openai-compat", Kind: "openai-compat", BaseURL: mockSrv.URL, Model: "claude-opus-4-6", AllowEmpty: true},
		SpillDir:            filepath.Join(t.TempDir(), "spill"),
		ForceInProcessExecd: true,
	})
	ns1, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: sessID, Mode: domain.CraftTrustModeNativeLocal, WorkDir: workDir, Model: "claude-opus-4-6",
	})
	if err != nil {
		t.Fatal(err)
	}
	res1, err := ns1.RunTurn(context.Background(), harness.TurnInput{Prompt: "turn one goal", Role: "user"})
	if err != nil || res1.AssistantText != "turn 1 done" {
		t.Fatalf("turn 1 failed: %+v err=%v", res1, err)
	}
	nativeID := ns1.NativeSessionID()
	_ = ns1.Close(context.Background())

	// Simulate process restart: open a brand-new NativeSession with ResumeSessionID!
	ns2, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: sessID, Mode: domain.CraftTrustModeNativeLocal, WorkDir: workDir, Model: "claude-opus-4-6",
		ResumeSessionID: nativeID,
	})
	if err != nil {
		t.Fatalf("resume OpenNative failed: %v", err)
	}
	res2, err := ns2.RunTurn(context.Background(), harness.TurnInput{Prompt: "turn two follow-up", Role: "user"})
	_ = ns2.Close(context.Background())
	if err != nil || res2.AssistantText != "turn 2 resumed" {
		t.Fatalf("resumed turn 2 failed: %+v err=%v", res2, err)
	}
	if !strings.Contains(resumedInput, "turn one goal") || !strings.Contains(resumedInput, "COMPACT_RESUMED_SUMMARY_456") {
		t.Fatalf("expected resumed payload to carry prior goal and replaced context_edit summary, got:\n%s", resumedInput)
	}
	if strings.Contains(resumedInput, "UNIQUE_RAW_MARKER_123") {
		t.Fatalf("expected replaced raw marker to be omitted on resume projection, got:\n%s", resumedInput)
	}
	// Verify tool_call_id "c1" was preserved/repaired on the replaced tool_result entry!
	if !strings.Contains(resumedInput, `"tool_call_id":"c1"`) {
		t.Fatalf("expected paired tool_call_id c1 preserved after SQLite context_edit replace, got:\n%s", resumedInput)
	}
}

func TestContextEditRollbackDoesNotPolluteSQLiteAndAssistantOmitPreservesToolCalls(t *testing.T) {
	workDir := t.TempDir()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	sessID := "craft-rollback-sqlite-1"
	now := time.Now().UTC()
	if err := st.CreateCraftSession(context.Background(), domain.CraftSession{
		ID: sessID, RepoRoot: workDir, BaseCommit: strings.Repeat("b", 40), Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", Model: "claude-opus-4-6", BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		Status: domain.CraftStatusActive, WorktreePath: workDir, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Verify omitting an assistant entry with ToolCalls keeps ToolCalls intact so pairing never breaks!
	tr := nativeagent.NewTranscript("asst-omit", nil, nil, nil)
	_, _ = tr.Append(context.Background(), domain.CraftEntryUser, nativeagent.TranscriptEntry{Role: "user", Text: "go", Pinned: true})
	asstEnt, _ := tr.Append(context.Background(), domain.CraftEntryAssistant, nativeagent.TranscriptEntry{
		Role:      "assistant",
		Text:      "verbose reasoning prose before tool call",
		ToolCalls: []nativeagent.ToolCall{{ID: "tc-keep", Name: "bash", Arguments: json.RawMessage(`{"command":"ls"}`)}},
	})
	_, _ = tr.Append(context.Background(), domain.CraftEntryToolResult, nativeagent.TranscriptEntry{
		Role: "tool_result", ToolCallID: "tc-keep", ToolName: "bash", Text: "out",
	})
	if _, err := tr.ApplyContextEdits(context.Background(), []harness.ContextEditOp{{Op: "omit", EntryID: asstEnt.ID}}); err != nil {
		t.Fatal(err)
	}
	proj := tr.ProjectForModel("anthropic", "claude-opus-4-6")
	if len(proj.Messages) != 3 || len(proj.Messages[1].ToolCalls) != 1 || proj.Messages[1].ToolCalls[0].ID != "tc-keep" {
		t.Fatalf("expected omitted assistant entry to retain ToolCalls for pairing, got %+v", proj.Messages)
	}

	// 2. Multi-context_edit step gets HTTP 400 -> BOTH edits roll back AND zero context_edit rows land in SQLite!
	var (
		step      atomic.Int32
		firstID   string
		secondID  string
		rejected4 bool
	)
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		n := step.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{
							{"id": "b1", "function": map[string]string{"name": "bash", "arguments": `{"command":"printf first-val"}`}},
							{"id": "b2", "function": map[string]string{"name": "bash", "arguments": `{"command":"printf second-val"}`}},
						},
					},
				}},
			})
		case 2:
			var req struct {
				Messages []struct{ Role, Content string } `json:"messages"`
			}
			_ = json.Unmarshal(raw, &req)
			for _, m := range req.Messages {
				if m.Role == "tool" && strings.Contains(m.Content, "[entry_id=") {
					start := strings.Index(m.Content, "[entry_id=") + len("[entry_id=")
					end := strings.Index(m.Content[start:], "]")
					id := m.Content[start : start+end]
					if strings.Contains(m.Content, "first-val") {
						firstID = id
					} else if strings.Contains(m.Content, "second-val") {
						secondID = id
					}
				}
			}
			args1, _ := json.Marshal(map[string]any{"ops": []map[string]string{{"op": "replace", "entry_id": firstID, "summary": "bad-edit-1"}}})
			args2, _ := json.Marshal(map[string]any{"ops": []map[string]string{{"op": "replace", "entry_id": secondID, "summary": "bad-edit-2"}}})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{
							{"id": "ce1", "function": map[string]string{"name": "context_edit", "arguments": string(args1)}},
							{"id": "ce2", "function": map[string]string{"name": "context_edit", "arguments": string(args2)}},
						},
					},
				}},
			})
		case 3:
			// Simulate provider rejecting the combined multi-context_edit projection with HTTP 400!
			rejected4 = true
			w.WriteHeader(http.StatusBadRequest)
		default:
			// After rollback, NEITHER b1 NOR b2 tool_result may show the rolled-back summary overlays!
			var retryReq struct {
				Messages []struct {
					Role       string `json:"role"`
					ToolCallID string `json:"tool_call_id"`
					Content    string `json:"content"`
				} `json:"messages"`
			}
			_ = json.Unmarshal(raw, &retryReq)
			for _, m := range retryReq.Messages {
				if (m.ToolCallID == "b1" || m.ToolCallID == "b2") &&
					(strings.Contains(m.Content, "bad-edit-1") || strings.Contains(m.Content, "bad-edit-2")) {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "rolled back cleanly"}}},
			})
		}
	}))
	defer mockSrv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		Store:               st,
		ProviderSpec:        &nativeagent.ProviderSpec{Name: "openai-compat", Kind: "openai-compat", BaseURL: mockSrv.URL, Model: "claude-opus-4-6", AllowEmpty: true},
		SpillDir:            filepath.Join(t.TempDir(), "spill"),
		ForceInProcessExecd: true,
	})
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: sessID, Mode: domain.CraftTrustModeNativeLocal, WorkDir: workDir, Model: "claude-opus-4-6",
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "trigger rollback", Role: "user"})
	_ = ns.Close(context.Background())
	if err != nil || !rejected4 || res.AssistantText != "rolled back cleanly" {
		t.Fatalf("expected multi-edit rollback recovery, got %+v rejected=%v err=%v", res, rejected4, err)
	}

	// Verify ZERO rejected context_edit rows were written to SQLite!
	entries, err := st.ListCraftEntries(context.Background(), sessID)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Kind == domain.CraftEntryContextEdit {
			t.Fatalf("rolled-back context_edit must NOT be persisted in SQLite, found %+v", e)
		}
	}
}

func TestInterruptMidBashReopensExecClientAndPairsToolResult(t *testing.T) {
	workDir := t.TempDir()
	var (
		step            atomic.Int32
		bashStarted     = make(chan struct{})
		secondTurnInput string
	)
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		n := step.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{{"id": "slow-1", "function": map[string]string{"name": "bash", "arguments": `{"command":"sleep 10","timeout_s":15}`}}},
					},
				}},
			})
		case 2:
			secondTurnInput = string(raw)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{{"id": "fast-2", "function": map[string]string{"name": "bash", "arguments": `{"command":"printf recovered-ok"}`}}},
					},
				}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "recovered after interrupt"}}},
			})
		}
	}))
	defer mockSrv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec:        &nativeagent.ProviderSpec{Name: "openai-compat", Kind: "openai-compat", BaseURL: mockSrv.URL, Model: "claude-opus-4-6", AllowEmpty: true},
		SpillDir:            filepath.Join(t.TempDir(), "spill"),
		ForceInProcessExecd: true,
	})
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-interrupt-1", Mode: domain.CraftTrustModeNativeLocal, WorkDir: workDir, Model: "claude-opus-4-6",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(context.Background()) }()

	go func() {
		for ev := range ns.Events() {
			if ev.Type == "tool.call" && ev.Metadata["call_id"] == "slow-1" {
				close(bashStarted)
			}
		}
	}()

	turn1Done := make(chan error, 1)
	go func() {
		_, rerr := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "run slow cmd", Role: "user"})
		turn1Done <- rerr
	}()

	select {
	case <-bashStarted:
		time.Sleep(80 * time.Millisecond)
		if err := ns.Interrupt(context.Background()); err != nil {
			t.Fatalf("Interrupt failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for slow bash tool call to start")
	}

	select {
	case err := <-turn1Done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from interrupted turn, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("interrupted turn did not exit promptly")
	}

	// Follow-up turn on the SAME session must cleanly relaunch ExecClient and include paired interrupted tool_result!
	res2, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "run fast cmd", Role: "user"})
	if err != nil || res2.AssistantText != "recovered after interrupt" {
		t.Fatalf("follow-up turn after Interrupt failed: %+v err=%v", res2, err)
	}
	if !strings.Contains(secondTurnInput, `"tool_call_id":"slow-1"`) || !strings.Contains(secondTurnInput, "[interrupted by operator]") {
		t.Fatalf("expected paired synthetic interrupted tool_result for slow-1, got:\n%s", secondTurnInput)
	}
}

func TestMultiProviderConfigMatchesModelFamilyAndEarlyExitRollsBackContextEdit(t *testing.T) {
	// 1. Multi-provider oap.yaml with anthropic + openai picks openai for gpt-5 (not alphabetically-first anthropic).
	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	yamlBody := strings.Join([]string{
		"providers:",
		"  anthropic:",
		"    kind: anthropic",
		"    base_url: https://api.anthropic.example",
		"    allow_empty_key: true",
		"  openai:",
		"    kind: openai",
		"    base_url: https://api.openai.example",
		"    allow_empty_key: true",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, err := nativeagent.ResolveProviderSpec("", "gpt-5", cfgPath, func(string) string { return "" })
	if err != nil {
		t.Fatalf("ResolveProviderSpec multi-provider failed: %v", err)
	}
	if spec.Name != "openai" || spec.Kind != "openai" || spec.Model != "gpt-5" {
		t.Fatalf("expected openai provider matched for gpt-5, got %+v", spec)
	}

	// 2. Parallel context_edit + slow bash interrupted mid-bash rolls back staged context_edit on early RunTurn exit!
	workDir := t.TempDir()
	var (
		step         atomic.Int32
		slowStarted  = make(chan struct{})
		targetID     string
		turn2Payload string
	)
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		n := step.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{{"id": "seed-1", "function": map[string]string{"name": "bash", "arguments": `{"command":"printf '%s%s' ORIGINAL_ RAW_BODY_999"}`}}},
					},
				}},
			})
		case 2:
			var req struct {
				Messages []struct{ Role, Content string } `json:"messages"`
			}
			_ = json.Unmarshal(raw, &req)
			for _, m := range req.Messages {
				if m.Role == "tool" && strings.Contains(m.Content, "[entry_id=") {
					start := strings.Index(m.Content, "[entry_id=") + len("[entry_id=")
					end := strings.Index(m.Content[start:], "]")
					targetID = m.Content[start : start+end]
				}
			}
			ceArgs, _ := json.Marshal(map[string]any{
				"ops": []map[string]string{{"op": "replace", "entry_id": targetID, "summary": "UNVALIDATED_STAGED_SUMMARY"}},
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{
							{"id": "ce-par", "function": map[string]string{"name": "context_edit", "arguments": string(ceArgs)}},
							{"id": "slow-par", "function": map[string]string{"name": "bash", "arguments": `{"command":"sleep 15","timeout_s":15}`}},
						},
					},
				}},
			})
		default:
			turn2Payload = string(raw)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "clean turn 2"}}},
			})
		}
	}))
	defer mockSrv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec:        &nativeagent.ProviderSpec{Name: "openai-compat", Kind: "openai-compat", BaseURL: mockSrv.URL, Model: "claude-opus-4-6", AllowEmpty: true},
		SpillDir:            filepath.Join(t.TempDir(), "spill"),
		ForceInProcessExecd: true,
	})
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-par-rollback-1", Mode: domain.CraftTrustModeNativeLocal, WorkDir: workDir, Model: "claude-opus-4-6",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(context.Background()) }()

	go func() {
		for ev := range ns.Events() {
			if ev.Type == "tool.call" && ev.Metadata["call_id"] == "slow-par" {
				close(slowStarted)
			}
		}
	}()

	done1 := make(chan error, 1)
	go func() {
		_, rerr := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "seed and interrupt", Role: "user"})
		done1 <- rerr
	}()

	select {
	case <-slowStarted:
		time.Sleep(60 * time.Millisecond)
		_ = ns.Interrupt(context.Background())
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for slow-par tool call")
	}
	if err := <-done1; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from interrupted parallel turn, got %v", err)
	}

	res2, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "follow up", Role: "user"})
	if err != nil || res2.AssistantText != "clean turn 2" {
		t.Fatalf("turn 2 failed: %+v err=%v", res2, err)
	}
	// Verify seed-1 tool_result still carries ORIGINAL_RAW_BODY_999 (the unvalidated staged edit was rolled back!).
	var req2 struct {
		Messages []struct {
			ToolCallID string `json:"tool_call_id"`
			Content    string `json:"content"`
		} `json:"messages"`
	}
	_ = json.Unmarshal([]byte(turn2Payload), &req2)
	sawOriginal := false
	for _, m := range req2.Messages {
		if m.ToolCallID == "seed-1" {
			if strings.Contains(m.Content, "UNVALIDATED_STAGED_SUMMARY") {
				t.Fatalf("unvalidated staged context_edit survived interrupted turn: %s", m.Content)
			}
			if strings.Contains(m.Content, "ORIGINAL_RAW_BODY_999") {
				sawOriginal = true
			}
		}
	}
	if !sawOriginal {
		t.Fatalf("expected rolled-back seed-1 tool_result to retain ORIGINAL_RAW_BODY_999, got:\n%s", turn2Payload)
	}
}

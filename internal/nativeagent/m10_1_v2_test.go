package nativeagent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func makeValidTestPNG(width, height uint32) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	writeChunk := func(typ string, data []byte) {
		buf.Write([]byte{byte(len(data) >> 24), byte(len(data) >> 16), byte(len(data) >> 8), byte(len(data))})
		buf.WriteString(typ)
		buf.Write(data)
		crc := uint32(0xffffffff)
		for _, b := range append([]byte(typ), data...) {
			crc ^= uint32(b)
			for i := 0; i < 8; i++ {
				if crc&1 != 0 {
					crc = (crc >> 1) ^ 0xedb88320
				} else {
					crc >>= 1
				}
			}
		}
		crc = ^crc
		buf.Write([]byte{byte(crc >> 24), byte(crc >> 16), byte(crc >> 8), byte(crc)})
	}
	ihdr := []byte{
		byte(width >> 24), byte(width >> 16), byte(width >> 8), byte(width),
		byte(height >> 24), byte(height >> 16), byte(height >> 8), byte(height),
		8, 2, 0, 0, 0,
	}
	writeChunk("IHDR", ihdr)
	writeChunk("IDAT", []byte{0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01})
	writeChunk("IEND", nil)
	return buf.Bytes()
}

func TestDeclarativeModelCapabilityCatalogAndOverrides(t *testing.T) {
	t.Parallel()
	cases := []struct {
		model     string
		wantProf  domain.NativeProfile
		minMaxOut int
	}{
		{"claude-opus-5-6", domain.NativeProfileFrontier, 128000},
		{"anthropic/claude-opus-4-6", domain.NativeProfileFrontier, 128000},
		{"claude-fable-1", domain.NativeProfileFrontier, 128000},
		{"claude-sonnet-5-5", domain.NativeProfileAssisted, 64000},
		{"claude-sonnet-4-5", domain.NativeProfileFrontier, 64000},
		{"gpt-6-astra", domain.NativeProfileFrontier, 128000},
		{"gpt-6-sol", domain.NativeProfileAssisted, 64000},
		{"gpt-6-luna", domain.NativeProfileAssisted, 64000},
		{"gpt-5.3-codex", domain.NativeProfileFrontier, 128000},
		{"gemini-4-pro", domain.NativeProfileFrontier, 65536},
		{"gemini-4-flash", domain.NativeProfileAssisted, 65536},
		{"gemini-3-pro", domain.NativeProfileFrontier, 65536},
		{"deepseek-v4-pro", domain.NativeProfileFrontier, 64000},
		{"deepseek-v4.1-flash", domain.NativeProfileAssisted, 64000},
		{"kimi-k3", domain.NativeProfileFrontier, 64000},
		{"glm-5", domain.NativeProfileFrontier, 64000},
		{"grok-4", domain.NativeProfileFrontier, 64000},
		{"grok-4-fast", domain.NativeProfileAssisted, 64000},
		{"unknown-local-7b", domain.NativeProfileAssisted, 32768},
	}
	for _, tc := range cases {
		got := nativeagent.ResolveProfile(domain.NativeProfileAuto, tc.model)
		if got != tc.wantProf {
			t.Fatalf("ResolveProfile(auto, %q) = %q, want %q", tc.model, got, tc.wantProf)
		}
		caps := nativeagent.LookupModelCapabilities(tc.model)
		if caps.MaxOutputTokens < tc.minMaxOut || caps.MaxOutputTokens == 4096 {
			t.Fatalf("model %q unexpected max_output_tokens=%d (want >=%d, never 4096)", tc.model, caps.MaxOutputTokens, tc.minMaxOut)
		}
	}

	// Explicit override support changes tier & caps cleanly.
	overrides := map[string]nativeagent.ModelCapabilities{
		"custom-super-*": {
			Tier:            "frontier",
			ContextWindow:   512000,
			MaxOutputTokens: 96000,
		},
	}
	if got := nativeagent.ResolveProfile(domain.NativeProfileAuto, "custom-super-v1", overrides); got != domain.NativeProfileFrontier {
		t.Fatalf("expected override frontier for custom-super-v1, got %q", got)
	}
	if win := nativeagent.DefaultContextWindow(domain.NativeProfileFrontier, "custom-super-v1", overrides); win != 512000 {
		t.Fatalf("expected override context window 512000, got %d", win)
	}
}

func TestProviderWireFidelityAnthropicOpenAIGeminiAndCutoffRecovery(t *testing.T) {
	// 1. Anthropic: 128k max_tokens, eager_input_streaming, adaptive thinking + effort,
	// rolling cache breakpoints (request_ends[-3:] <= 4), role: "system" note on Claude 5,
	// unsigned thinking stripped on replay, AND cut-off stop_reason=max_tokens tool_use recovery!
	var anthReqs []map[string]any
	var anthStep atomic.Int32
	anthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(raw, &decoded)
		anthReqs = append(anthReqs, decoded)

		n := anthStep.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		switch n {
		case 1:
			// Emit cut-off tool_use with invalid JSON + stop_reason="max_tokens" -> MUST return safe tool error (NOT fatal crash)!
			_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":500,\"cache_read_input_tokens\":1000}}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"cut1\",\"name\":\"bash\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"echo cut\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},\"usage\":{\"output_tokens\":4096}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
		case 2:
			// Second step: simple valid bash tool call to build 2nd request_end breakpoint.
			_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":600,\"cache_read_input_tokens\":1500}}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"ok2\",\"name\":\"bash\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"printf ok2\\\"}\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":20}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
		default:
			_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":700,\"cache_read_input_tokens\":2000}}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"recovered from cutoff\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":10}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
		}
	}))
	defer anthSrv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:            "anthropic",
			Kind:            "anthropic",
			BaseURL:         anthSrv.URL,
			Model:           "claude-opus-5-6",
			APIKey:          synthAPIKey("sk-ant", "wire56"),
			ReasoningEffort: "high",
		},
		SpillDir:            filepath.Join(t.TempDir(), "spill"),
		ForceInProcessExecd: true,
	})
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "wire-anth-56",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   t.TempDir(),
		Model:     "claude-opus-5-6",
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "test cutoff and rolling cache", Role: "user"})
	_ = ns.Close(context.Background())
	if err != nil || res.AssistantText != "recovered from cutoff" {
		t.Fatalf("expected clean cut-off recovery, got %+v err=%v", res, err)
	}
	if len(anthReqs) != 3 {
		t.Fatalf("expected 3 Anthropic requests, got %d", len(anthReqs))
	}
	// Check req[0] wire parameters: max_tokens=128000, adaptive thinking, output_config.effort=high, eager_input_streaming=true.
	if maxTok, _ := anthReqs[0]["max_tokens"].(float64); maxTok != 128000 {
		t.Fatalf("expected Anthropic max_tokens=128000 for claude-opus-5-6, got %v", anthReqs[0]["max_tokens"])
	}
	thinking, _ := anthReqs[0]["thinking"].(map[string]any)
	outCfg, _ := anthReqs[0]["output_config"].(map[string]any)
	if thinking["type"] != "adaptive" || outCfg["effort"] != "high" {
		t.Fatalf("expected adaptive thinking + high effort, got thinking=%#v outCfg=%#v", thinking, outCfg)
	}
	tools0, _ := anthReqs[0]["tools"].([]any)
	if len(tools0) == 0 || tools0[0].(map[string]any)["eager_input_streaming"] != true {
		t.Fatalf("expected eager_input_streaming:true on Anthropic tools: %#v", tools0)
	}
	// Check req[1] received safe tool error for truncated cut1 AND mid-conversation role:"system" meter note!
	req1Bytes, _ := json.Marshal(anthReqs[1])
	if !strings.Contains(string(req1Bytes), "truncated due to stop_reason=max_tokens") {
		t.Fatalf("expected safe truncated tool error in req[1], got %s", string(req1Bytes))
	}
	if !strings.Contains(string(req1Bytes), `"role":"system"`) {
		t.Fatalf("expected mid-conversation role:system meter note on claude-opus-5-6, got %s", string(req1Bytes))
	}
	// Check req[2] has rolling cache_control breakpoints (<= 4 total across system+tools+messages, >= 2 in messages).
	req2Bytes, _ := json.Marshal(anthReqs[2])
	bpCount := strings.Count(string(req2Bytes), `"cache_control":{"type":"ephemeral"}`)
	if bpCount < 3 || bpCount > 4 {
		t.Fatalf("expected 3..4 rolling Anthropic cache breakpoints in req[2], got %d: %s", bpCount, string(req2Bytes))
	}

	// 2. OpenAI Responses: session_id header, store:false, include reasoning.encrypted_content,
	// parallel_tool_calls:true, reasoning.effort, zero replay "id" fields, unsigned reasoning filtered!
	var oaiHeaderSession string
	var oaiBody map[string]any
	oaiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oaiHeaderSession = r.Header.Get("session_id")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &oaiBody)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "completed",
			"output": []map[string]any{{"type": "message", "content": []map[string]any{{"type": "output_text", "text": "oai ok"}}}},
			"usage":  map[string]any{"input_tokens": 100, "output_tokens": 10},
		})
	}))
	defer oaiSrv.Close()

	oaiCli, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "openai", Kind: "openai", BaseURL: oaiSrv.URL, Model: "gpt-6-astra", APIKey: synthAPIKey("sk-proj", "oaiwire"), ReasoningEffort: "medium",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = oaiCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID:    "sess-oai-99",
		SystemPrompt: "sys",
		Messages: []nativeagent.TranscriptEntry{
			{ID: "u1", Role: "user", Text: "hi"},
			{
				ID: "a1", Role: "assistant", Text: "thinking...",
				ReasoningBlocks: []nativeagent.ReasoningBlock{
					{Type: "reasoning", Text: "unsigned draft"}, // must be filtered out!
					{Type: "reasoning", Encrypted: "enc-valid-blob"},
				},
				ToolCalls: []nativeagent.ToolCall{{ID: "fc1", Name: "bash", Arguments: json.RawMessage(`{"command":"ls"}`)}},
			},
			{ID: "r1", Role: "tool_result", ToolCallID: "fc1", ToolName: "bash", Text: "ok"},
		},
	})
	if err != nil {
		t.Fatalf("OpenAI StreamTurn failed: %v", err)
	}
	if oaiHeaderSession != "oap-native-sess-oai-99" {
		t.Fatalf("expected session_id header oap-native-sess-oai-99, got %q", oaiHeaderSession)
	}
	if oaiBody["store"] != false || oaiBody["parallel_tool_calls"] != true || oaiBody["prompt_cache_key"] != "oap-native-sess-oai-99" {
		t.Fatalf("unexpected OpenAI wire flags: %#v", oaiBody)
	}
	if reasonObj, _ := oaiBody["reasoning"].(map[string]any); reasonObj["effort"] != "medium" {
		t.Fatalf("expected reasoning.effort=medium, got %#v", oaiBody["reasoning"])
	}
	inputs, _ := oaiBody["input"].([]any)
	sawEncrypted := false
	for _, item := range inputs {
		m := item.(map[string]any)
		if _, hasID := m["id"]; hasID {
			t.Fatalf("replayed OpenAI input item must NOT include 'id' field: %#v", m)
		}
		if m["type"] == "reasoning" {
			if m["encrypted_content"] != "enc-valid-blob" {
				t.Fatalf("unexpected reasoning item: %#v", m)
			}
			sawEncrypted = true
		}
	}
	if !sawEncrypted {
		t.Fatal("expected valid encrypted reasoning item in OpenAI replay")
	}

	// 3. Gemini thinkingConfig support (Gemini 4 thinkingLevel + effort=off thinkingBudget=0).
	var gemBody map[string]any
	gemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gemBody)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{{"finishReason": "STOP", "content": map[string]any{"parts": []map[string]any{{"text": "gem ok"}}}}},
		})
	}))
	defer gemSrv.Close()

	gemCli, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "gemini", Kind: "gemini", BaseURL: gemSrv.URL, Model: "gemini-4-pro", APIKey: synthAPIKey("AIzaSy", "gemwire"), ReasoningEffort: "high",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gemCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "g1", SystemPrompt: "sys", Messages: []nativeagent.TranscriptEntry{{ID: "u1", Role: "user", Text: "hi"}},
	}); err != nil {
		t.Fatal(err)
	}
	genCfg, _ := gemBody["generationConfig"].(map[string]any)
	tcCfg, _ := genCfg["thinkingConfig"].(map[string]any)
	if tcCfg["thinkingLevel"] != "HIGH" || tcCfg["includeThoughts"] != true {
		t.Fatalf("expected Gemini 4 thinkingConfig with thinkingLevel=HIGH, got %#v", genCfg)
	}
}

func TestStallWatchdogIgnoresPingsAndTwoLayerRetryLadder(t *testing.T) {
	// 1. Keepalive-immune stall watchdog: attempt 1 streams SSE comments & ping frames every 15ms
	// without real deltas -> stall watchdog MUST fire at 70ms and retry to attempt 2 which succeeds!
	var attempt atomic.Int32
	stallSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempt.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		switch n {
		case 1:
			// HTTP 429 with Retry-After header -> Layer 1 retry!
			w.Header().Set("Retry-After", "0.02")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		case 2:
			// Stream ONLY keepalive comments + Anthropic ping events -> must trip stall watchdog!
			for range 12 {
				select {
				case <-r.Context().Done():
					return
				case <-time.After(15 * time.Millisecond):
					_, _ = io.WriteString(w, ": keepalive comment\n\n")
					_, _ = io.WriteString(w, "data: {\"type\":\"ping\"}\n\n")
					if flusher != nil {
						flusher.Flush()
					}
				}
			}
			return
		case 3:
			// Stream drops silently mid-stream without stop_reason -> Layer 2 retry!
			_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":50}}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"partial\"}}\n\n")
			return
		default:
			_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":50}}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"resilient-ok\"}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}\n\n")
			_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
		}
	}))
	defer stallSrv.Close()

	cli, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name:              "anthropic",
		Kind:              "anthropic",
		BaseURL:           stallSrv.URL,
		Model:             "claude-opus-5-6",
		APIKey:            synthAPIKey("sk-ant", "stalltest"),
		StreamIdleTimeout: 70 * time.Millisecond,
		RetryBaseDelay:    10 * time.Millisecond,
		MaxRequestRetries: 3,
		MaxStreamRetries:  3,
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID:    "stall-1",
		SystemPrompt: "sys",
		Messages:     []nativeagent.TranscriptEntry{{ID: "u1", Role: "user", Text: "go"}},
	})
	if err != nil || resp.AssistantText != "resilient-ok" {
		t.Fatalf("expected 2-layer retry + stall watchdog recovery, got %+v err=%v", resp, err)
	}
	if attempt.Load() != 4 {
		t.Fatalf("expected 4 attempts (429 + ping-stall + missing-stop + success), got %d", attempt.Load())
	}

	// 2. Fast-fail on loopback connection refused (closed local port).
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	refusedCli, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name:              "anthropic",
		Kind:              "anthropic",
		BaseURL:           "http://" + closedAddr,
		Model:             "claude-opus-5-6",
		APIKey:            synthAPIKey("sk-ant", "refused"),
		MaxRequestRetries: 5,
		RetryBaseDelay:    200 * time.Millisecond,
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	_, err = refusedCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "refused", SystemPrompt: "sys", Messages: []nativeagent.TranscriptEntry{{ID: "u1", Role: "user", Text: "hi"}},
	})
	if err == nil {
		t.Fatal("expected connection refused error")
	}
	if elapsed := time.Since(t0); elapsed > 500*time.Millisecond {
		t.Fatalf("loopback connection refused did not fast-fail (took %v)", elapsed)
	}
}

func TestLiveInBashCacheKeepaliveBreakEvenAndAutoDisableOnCacheWrite(t *testing.T) {
	// Break-even unit checks: 100k cached tokens on Opus is net-positive; 1k tokens is below $0.05 threshold.
	pos := nativeagent.EvaluateCacheKeepalive("claude-opus-5-6", 100_000, 0, 1.0)
	if !pos.ShouldWarm || pos.ExpectedSavings < 0.05 {
		t.Fatalf("expected 100k cached tokens on claude-opus-5-6 to warm, got %+v", pos)
	}
	small := nativeagent.EvaluateCacheKeepalive("claude-opus-5-6", 1_000, 0, 1.0)
	if small.ShouldWarm || small.Reason != "below_min_savings" {
		t.Fatalf("expected 1k cached tokens to skip keepalive, got %+v", small)
	}

	// Integration: during a 180ms bash sleep, keepalive fires max_tokens:0 ping, then 2nd ping returns
	// cache_creation_input_tokens > 0 which auto-disables further keepalive pings immediately!
	var (
		mainStep      atomic.Int32
		keepaliveHits atomic.Int32
	)
	antSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		// Detect non-streaming max_tokens:0 keepalive ping!
		if mt, _ := body["max_tokens"].(float64); mt == 0 && body["stream"] == false {
			k := keepaliveHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			writeToks := int64(0)
			if k >= 2 {
				writeToks = 50000 // triggers auto-disable!
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stop_reason": "end_turn",
				"content":     []any{},
				"usage": map[string]int64{
					"input_tokens":                10,
					"cache_read_input_tokens":     100000,
					"cache_creation_input_tokens": writeToks,
				},
			})
			return
		}

		n := mainStep.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stop_reason": "tool_use",
				"content":     []map[string]any{{"type": "tool_use", "id": "b1", "name": "bash", "input": map[string]any{"command": "sleep 0.25 && echo done"}}},
				"usage":       map[string]int64{"input_tokens": 500, "cache_read_input_tokens": 100000, "output_tokens": 20},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"stop_reason": "end_turn",
			"content":     []map[string]any{{"type": "text", "text": "bash keepalive ok"}},
			"usage":       map[string]int64{"input_tokens": 500, "cache_read_input_tokens": 100000, "output_tokens": 10},
		})
	}))
	defer antSrv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name: "anthropic", Kind: "anthropic", BaseURL: antSrv.URL, Model: "claude-opus-5-6", APIKey: synthAPIKey("sk-ant", "ka123"),
		},
		SpillDir:            filepath.Join(t.TempDir(), "spill"),
		CacheKeepaliveEvery: 30 * time.Millisecond,
		ForceInProcessExecd: true,
	})
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "ka-live-1", Mode: domain.CraftTrustModeNativeLocal, WorkDir: t.TempDir(), Model: "claude-opus-5-6",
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
	res, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "run slow bash", Role: "user"})
	_ = ns.Close(context.Background())
	<-evDone
	if err != nil || res.AssistantText != "bash keepalive ok" {
		t.Fatalf("RunTurn failed: %+v err=%v", res, err)
	}
	if keepaliveHits.Load() != 2 {
		t.Fatalf("expected exactly 2 keepalive pings (1 ok + 1 cache_write auto-disable), got %d", keepaliveHits.Load())
	}
	sawOK, sawDisabled := false, false
	for _, ev := range events {
		if ev.Type == "cache_keepalive" {
			if ev.Metadata["status"] == "ok" {
				sawOK = true
			}
			if ev.Metadata["status"] == "disabled_cache_write" {
				sawDisabled = true
			}
		}
	}
	if !sawOK || !sawDisabled {
		t.Fatalf("expected cache_keepalive ok=%v and disabled_cache_write=%v events", sawOK, sawDisabled)
	}
}

func TestVisionViewImageViewMediaEmergency413CompactionOncePerTurnMeterAndFanout(t *testing.T) {
	workDir := t.TempDir()
	blobDir := filepath.Join(t.TempDir(), "blobs")
	if err := os.WriteFile(filepath.Join(workDir, "ui.png"), makeValidTestPNG(40, 20), 0o600); err != nil {
		t.Fatal(err)
	}
	leakedSecret := strings.Join([]string{"ghp", "visionsecret0123456789abcdef01234567"}, "_")

	// Separate fast vision distiller provider for view_media (also emits a secret to verify redaction!).
	visionSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(raw), "data:image/png;base64,") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message":       map[string]any{"content": "Detected green button; bad=" + leakedSecret},
			}},
		})
	}))
	defer visionSrv.Close()

	// Primary frontier server tests:
	// 1. Parallel batch (2 bash + view_image + view_media) -> verify ONCE-PER-TURN [oap] meter!
	// 2. Empty reply retry + max_tokens continuation!
	// 3. Frontier HTTP 413 -> automatic emergency structured compaction + retry succeeds!
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	const sessID = "craft-v2-full-1"
	now := time.Now().UTC()
	if err := st.CreateCraftSession(context.Background(), domain.CraftSession{
		ID: sessID, RepoRoot: workDir, BaseCommit: strings.Repeat("c", 40), Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", Model: "claude-opus-5-6", BillingSource: "local_auth", Status: domain.CraftStatusActive,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	var (
		step         atomic.Int32
		step2Raw     string
		post413Raw   string
		triggered413 atomic.Bool
	)
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		n := step.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Parallel batch of 4 tool calls!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"tool_calls": []map[string]any{
							{"id": "b1", "function": map[string]string{"name": "bash", "arguments": `{"command":"printf batch1"}`}},
							{"id": "b2", "function": map[string]string{"name": "bash", "arguments": `{"command":"printf batch2"}`}},
							{"id": "vi", "function": map[string]string{"name": "view_image", "arguments": `{"path":"ui.png","caption":"screenshot"}`}},
							{"id": "vm", "function": map[string]string{"name": "view_media", "arguments": `{"path":"ui.png","goal":"describe button"}`}},
						},
					},
				}},
			})
		case 2:
			step2Raw = string(raw)
			// Return HTTP 413 in FRONTIER mode to prove automatic emergency overflow compaction!
			triggered413.Store(true)
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		case 3:
			// LLM structured compaction summarizer call (from emergency 413!).
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"finish_reason": "stop",
					"message": map[string]any{
						"content": "## Goal\nVerify vision and parallel tools.\n## Constraints\nKeep workspace clean.\n## Progress\nInspected ui.png.\n## Decisions\nUse view_media.\n## Next Steps\nConclude.\n## Read Files\n- ui.png\n## Modified Files\n- (none)",
					},
				}},
			})
		case 4:
			post413Raw = string(raw)
			// Return empty reply once -> must auto-retry!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": ""}}},
			})
		case 5:
			// Return partial text cut off by finish_reason=length -> must auto-continue!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "length", "message": map[string]any{"content": "Part1-"}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "Part2-done"}}},
			})
		}
	}))
	defer primarySrv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		Store:        st,
		ProviderSpec: &nativeagent.ProviderSpec{Name: "openai-compat", Kind: "openai-compat", BaseURL: primarySrv.URL, Model: "claude-opus-5-6", AllowEmpty: true},
		VisionProviderSpec: &nativeagent.ProviderSpec{
			Name: "openai-compat", Kind: "openai-compat", BaseURL: visionSrv.URL, Model: "gemini-4-flash", AllowEmpty: true,
		},
		SpillDir:            filepath.Join(t.TempDir(), "spill"),
		ImageBlobDir:        blobDir,
		ForceInProcessExecd: true,
	})
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: sessID, Mode: domain.CraftTrustModeNativeLocal, WorkDir: workDir, Model: "claude-opus-5-6",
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

	res, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "Inspect ui.png and run parallel checks", Role: "user"})
	_ = ns.Close(context.Background())
	<-evDone
	if err != nil || res.AssistantText != "Part1-Part2-done" {
		t.Fatalf("unexpected RunTurn result: %+v err=%v", res, err)
	}
	if !triggered413.Load() {
		t.Fatal("expected HTTP 413 overflow path to run")
	}
	// Verify ONCE-PER-TURN meter (exactly 1 [oap] turn meter message despite 4 parallel tool calls!).
	var step2Payload struct {
		Messages []struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(step2Raw), &step2Payload); err != nil {
		t.Fatalf("decode step2 payload: %v", err)
	}
	meterCount := 0
	for i, m := range step2Payload.Messages {
		if i == 0 {
			continue // skip system prompt template
		}
		if s, ok := m.Content.(string); ok && strings.HasPrefix(s, "[oap] turn ") {
			meterCount++
		}
	}
	if meterCount != 1 {
		t.Fatalf("expected exactly 1 [oap] meter message per turn for 4 parallel tools, got %d in:\n%s", meterCount, step2Raw)
	}
	// Verify view_image attached image at tail + persisted SHA-256 blob on host!
	if !strings.Contains(step2Raw, "data:image/png;base64,") {
		t.Fatalf("expected tail view_image attachment in step 2 payload")
	}
	blobEntries, err := os.ReadDir(blobDir)
	if err != nil || len(blobEntries) != 1 || !strings.HasSuffix(blobEntries[0].Name(), ".png") {
		t.Fatalf("expected 1 host SHA-256 PNG blob in %s, got %v err=%v", blobDir, blobEntries, err)
	}
	// Verify view_media redacted secret before reaching primary model!
	if strings.Contains(step2Raw, leakedSecret) || !strings.Contains(step2Raw, "[REDACTED:") {
		t.Fatalf("expected view_media output redacted before reaching primary model: %s", step2Raw)
	}
	// Verify post-413 payload carries structured LLM checkpoint!
	if !strings.Contains(post413Raw, "## Goal") || !strings.Contains(post413Raw, "## Read Files") {
		t.Fatalf("expected structured compaction checkpoint after 413 overflow, got: %s", post413Raw)
	}
	// Verify ZERO SQLite/in-memory divergence: raw SQLite tool_result rows contain verbatim output (no [oap] meter spam!).
	sqlEntries, err := st.ListCraftEntries(context.Background(), sessID)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range sqlEntries {
		if e.Kind == domain.CraftEntryToolResult && strings.Contains(e.PayloadJSON, "[oap] turn ") {
			t.Fatalf("SQLite raw tool_result must not be polluted with meter text: %s", e.PayloadJSON)
		}
	}
	// Verify compaction_cost event recorded trigger=overflow_413.
	sawOverflowEvent := false
	for _, ev := range events {
		if ev.Type == "compaction_cost" && ev.Metadata["trigger"] == "overflow_413" {
			sawOverflowEvent = true
		}
	}
	if !sawOverflowEvent {
		t.Fatal("expected compaction_cost event with trigger=overflow_413")
	}
}

func TestPromptCacheFanoutSingleFlightConcurrencyAndLeaderHandoff(t *testing.T) {
	fanout := nativeagent.NewPromptCacheFanout(30 * time.Second)
	key := nativeagent.BuildCacheFanoutKey("anthropic", "claude-opus-5-6", "https://api.anthropic.com", "static sys", "high", nil)

	// Case 1: 8 concurrent goroutines on cold key -> strictly 1 leader warms while 7 wait, then all 7 unblock together!
	const workers = 8
	var leaders atomic.Int32
	var followers atomic.Int32
	leaderReady := make(chan *nativeagent.CacheFanoutLease, 1)
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			lease, err := fanout.Acquire(context.Background(), key)
			if err != nil {
				t.Errorf("Acquire error: %v", err)
				return
			}
			if lease.IsLeader() {
				leaders.Add(1)
				leaderReady <- lease
			} else {
				followers.Add(1)
			}
		}()
	}

	lead := <-leaderReady
	time.Sleep(40 * time.Millisecond)
	if followers.Load() != 0 {
		t.Fatalf("followers unblocked BEFORE leader marked cache warm! followers=%d", followers.Load())
	}
	lead.MarkWarmed()
	wg.Wait()
	if leaders.Load() != 1 || followers.Load() != workers-1 {
		t.Fatalf("expected 1 leader and %d followers, got leaders=%d followers=%d", workers-1, leaders.Load(), followers.Load())
	}

	// Case 2: Leader failure hands off leadership cleanly to the next waiting sibling (never thundering herd!).
	key2 := nativeagent.BuildCacheFanoutKey("anthropic", "claude-opus-5-6", "https://api.anthropic.com", "cold-2", "high", nil)
	l1, err := fanout.Acquire(context.Background(), key2)
	if err != nil || !l1.IsLeader() {
		t.Fatalf("expected first caller to be leader, got %v err=%v", l1.IsLeader(), err)
	}
	var promoted atomic.Int32
	var wg2 sync.WaitGroup
	wg2.Add(3)
	for range 3 {
		go func() {
			defer wg2.Done()
			l, aerr := fanout.Acquire(context.Background(), key2)
			if aerr != nil {
				t.Errorf("sibling Acquire failed: %v", aerr)
				return
			}
			if l.IsLeader() {
				promoted.Add(1)
				time.Sleep(20 * time.Millisecond)
				l.MarkWarmed()
			}
		}()
	}
	time.Sleep(30 * time.Millisecond)
	l1.ReleaseFailed()
	wg2.Wait()
	if promoted.Load() != 1 {
		t.Fatalf("expected exactly 1 sibling promoted to leader after ReleaseFailed, got %d", promoted.Load())
	}

	// Case 3: Cancelled waiter exits promptly without blocking on leader.
	key3 := nativeagent.BuildCacheFanoutKey("anthropic", "claude-opus-5-6", "https://api.anthropic.com", "cold-3", "high", nil)
	l3, err := fanout.Acquire(context.Background(), key3)
	if err != nil || !l3.IsLeader() {
		t.Fatal("expected l3 leader")
	}
	defer l3.ReleaseFailed()
	cctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := fanout.Acquire(cctx, key3); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected cancelled waiter to exit with DeadlineExceeded, got %v", err)
	}
}

func TestRound1ProviderContextHarnessRegressions(t *testing.T) {
	// 1. B#13: Pre-4.6 Claude 4 models disable adaptive_thinking; 4.6+ enable it.
	if caps := nativeagent.LookupModelCapabilities("claude-opus-4-5"); caps.AdaptiveThinking || caps.SupportsSystemNotes {
		t.Fatalf("claude-opus-4-5 must disable adaptive_thinking & system notes: %+v", caps)
	}
	if caps := nativeagent.LookupModelCapabilities("claude-sonnet-4-0"); caps.AdaptiveThinking {
		t.Fatalf("claude-sonnet-4-0 must disable adaptive_thinking: %+v", caps)
	}
	if caps := nativeagent.LookupModelCapabilities("claude-opus-4-6"); !caps.AdaptiveThinking || caps.SupportsSystemNotes {
		t.Fatalf("claude-opus-4-6 should enable adaptive_thinking and disable system notes: %+v", caps)
	}
	if caps := nativeagent.LookupModelCapabilities("claude-opus-5-6"); !caps.AdaptiveThinking || !caps.SupportsSystemNotes {
		t.Fatalf("claude-opus-5-6 should enable adaptive_thinking & system notes: %+v", caps)
	}

	// 2. B#1 & B#4: OpenAI /v1/responses replays reasoning with required "summary": [] and maps effort="max"->"high".
	var oaiWire map[string]any
	oaiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&oaiWire)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "completed",
			"output": []map[string]any{{"type": "message", "content": []map[string]any{{"type": "output_text", "text": "ok"}}}},
		})
	}))
	defer oaiSrv.Close()
	oaiCli, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "openai", Kind: "openai", BaseURL: oaiSrv.URL, Model: "gpt-6", AllowEmpty: true, ReasoningEffort: "max",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oaiCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r1-oai",
		Messages: []nativeagent.TranscriptEntry{
			{ID: "u1", Role: "user", Text: "hi"},
			{ID: "a1", Role: "assistant", Text: "thinking", ReasoningBlocks: []nativeagent.ReasoningBlock{{Type: "reasoning", Encrypted: "enc-xyz"}}},
			{ID: "u2", Role: "user", Text: "next"},
		},
	}); err != nil {
		t.Fatalf("OpenAI replay turn failed: %v", err)
	}
	rawOAI, _ := json.Marshal(oaiWire)
	if !strings.Contains(string(rawOAI), `"summary":[]`) || !strings.Contains(string(rawOAI), `"effort":"high"`) {
		t.Fatalf("expected replayed reasoning summary:[] and effort:high, got: %s", string(rawOAI))
	}

	// 3. B#2 & B#11: Anthropic claude-opus-4-6 emits system notes as "user"; claude-opus-5-6 keeps
	// "system" deterministic even when followed by a user steer; thinking blocks skipped for cache_control.
	var anth46Wire, anth56Wire map[string]any
	var anthCalls atomic.Int32
	anthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if anthCalls.Add(1) == 1 {
			anth46Wire = body
		} else {
			anth56Wire = body
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"stop_reason": "end_turn",
			"content":     []map[string]any{{"type": "text", "text": "ok"}},
		})
	}))
	defer anthSrv.Close()
	for _, mod := range []string{"claude-opus-4-6", "claude-opus-5-6"} {
		cli, cerr := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
			Name: "anthropic", Kind: "anthropic", BaseURL: anthSrv.URL, Model: mod, AllowEmpty: true,
		}, nil, nil)
		if cerr != nil {
			t.Fatal(cerr)
		}
		if _, cerr := cli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
			SessionID:        "r1-anth",
			CacheBreakpoints: []int{2}, // points at assistant with ONLY thinking block -> must NOT receive cache_control!
			Messages: []nativeagent.TranscriptEntry{
				{ID: "u1", Role: "user", Text: "step1"},
				{ID: "a1", Role: "assistant", ReasoningBlocks: []nativeagent.ReasoningBlock{{Type: "thinking", Text: "secret thought", Signature: "sig1"}}},
				{ID: "s1", Role: "system", Text: "[oap] turn 1"},
				{ID: "u2", Role: "user", Text: "[steer] stay focused"},
			},
		}); cerr != nil {
			t.Fatalf("Anthropic %s failed: %v", mod, cerr)
		}
	}
	raw46, _ := json.Marshal(anth46Wire)
	raw56, _ := json.Marshal(anth56Wire)
	if strings.Contains(string(raw46), `"role":"system"`) {
		t.Fatalf("claude-opus-4-6 must not emit role:system inside messages[]: %s", string(raw46))
	}
	// Round 5 #1: system note followed by a user steer MUST downgrade to role:"user" (system -> user is HTTP 400).
	if strings.Contains(string(raw56), `"role":"system"`) {
		t.Fatalf("claude-opus-5-6 must downgrade system note followed by user steer to role:user (avoiding HTTP 400): %s", string(raw56))
	}
	// Verify thinking block never received cache_control!
	msgs56 := anth56Wire["messages"].([]any)
	for _, rawM := range msgs56 {
		m := rawM.(map[string]any)
		for _, rawB := range m["content"].([]any) {
			b := rawB.(map[string]any)
			if b["type"] == "thinking" && b["cache_control"] != nil {
				t.Fatalf("Anthropic thinking block must never carry cache_control: %v", b)
			}
		}
	}

	// 4. B#4: Gemini 3 preserves & replays thoughtSignature on functionCall, omits thinkingBudget:0 on effort=off, maps max->HIGH.
	var gemStep atomic.Int32
	var gemReq2, gemOffReq map[string]any
	gemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		n := gemStep.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{{
					"finishReason": "STOP",
					"content": map[string]any{"parts": []map[string]any{{
						"functionCall":     map[string]any{"name": "bash", "args": map[string]any{"command": "ls"}},
						"thoughtSignature": "sig-gem3-abc",
					}}},
				}},
			})
		case 2:
			gemReq2 = body
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{{"finishReason": "MAX_TOKENS", "content": map[string]any{"parts": []map[string]any{{"text": "cut"}}}}},
			})
		default:
			gemOffReq = body
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{{"finishReason": "STOP", "content": map[string]any{"parts": []map[string]any{{"text": "ok"}}}}},
			})
		}
	}))
	defer gemSrv.Close()
	gemCli, err := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "gemini", Kind: "gemini", BaseURL: gemSrv.URL, Model: "gemini-3-pro", AllowEmpty: true, ReasoningEffort: "max",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	gResp1, err := gemCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r1-gem", Messages: []nativeagent.TranscriptEntry{{ID: "u1", Role: "user", Text: "run"}},
	})
	if err != nil || len(gResp1.ToolCalls) != 1 || gResp1.ToolCalls[0].ThoughtSignature != "sig-gem3-abc" {
		t.Fatalf("expected Gemini 3 thoughtSignature captured, got %+v err=%v", gResp1, err)
	}
	gResp2, err := gemCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r1-gem",
		Messages: []nativeagent.TranscriptEntry{
			{ID: "u1", Role: "user", Text: "run"},
			{ID: "a1", Role: "assistant", ToolCalls: gResp1.ToolCalls},
			{ID: "tr1", Role: "tool_result", ToolCallID: gResp1.ToolCalls[0].ID, ToolName: "bash", Text: "ok"},
		},
	})
	if err != nil || !gResp2.IncompleteMaxTokens {
		t.Fatalf("expected non-SSE Gemini MAX_TOKENS -> IncompleteMaxTokens=true, got %+v err=%v", gResp2, err)
	}
	rawGem2, _ := json.Marshal(gemReq2)
	if !strings.Contains(string(rawGem2), `"thoughtSignature":"sig-gem3-abc"`) || !strings.Contains(string(rawGem2), `"thinkingLevel":"HIGH"`) {
		t.Fatalf("expected replayed thoughtSignature and thinkingLevel:HIGH, got: %s", string(rawGem2))
	}
	if _, err := gemCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r1-gem-off", ReasoningEffort: "off",
		Messages: []nativeagent.TranscriptEntry{{ID: "u1", Role: "user", Text: "summarize"}},
	}); err != nil {
		t.Fatalf("Gemini 3 effort=off failed: %v", err)
	}
	rawGemOff, _ := json.Marshal(gemOffReq)
	if strings.Contains(string(rawGemOff), `"thinkingBudget":0`) {
		t.Fatalf("Gemini 3 effort=off must NOT send thinkingBudget:0: %s", string(rawGemOff))
	}

	// 5. B#3 & B#9: Transcript.Append scrubs secrets in BOTH memory & SQLite, and context_edit replace
	// preserves tool_call_id/tool_name across SQLite RehydrateFromBranch (no tool output swapping!).
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	const sid = "craft-r1-regress"
	now := time.Now().UTC()
	if err := st.CreateCraftSession(context.Background(), domain.CraftSession{
		ID: sid, RepoRoot: t.TempDir(), BaseCommit: "abc1234", Mode: domain.CraftTrustModeVaultSandbox,
		Harness: "native", BillingSource: "vault_proxy", Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	h := nativeagent.NewCraftHarness(nativeagent.Config{Store: st})
	_ = h
	rec := &sqliteTestRecorder{store: st}
	tr := nativeagent.NewTranscript(sid, rec, security.NewSecretBackstop(), nil)
	fakeSecret := "ghp_" + strings.Repeat("Ab12Cd", 6)
	_, err = tr.Append(context.Background(), domain.CraftEntryAssistant, nativeagent.TranscriptEntry{
		Role: "assistant",
		ToolCalls: []nativeagent.ToolCall{
			{ID: "call-1", Name: "bash", Arguments: json.RawMessage(`{"command":"cmd1"}`)},
			{ID: "call-2", Name: "read", Arguments: json.RawMessage(`{"path":"a.go"}`)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	e1, err := tr.Append(context.Background(), domain.CraftEntryToolResult, nativeagent.TranscriptEntry{
		Role: "tool_result", ToolCallID: "call-1", ToolName: "bash", Text: "leaked=" + fakeSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	e2, err := tr.Append(context.Background(), domain.CraftEntryToolResult, nativeagent.TranscriptEntry{
		Role: "tool_result", ToolCallID: "call-2", ToolName: "read", Text: "important file contents",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Verify in-memory projection does NOT retain unredacted secret!
	proj := tr.ProjectForModel("anthropic", "claude-opus-5-6")
	for _, m := range proj.Messages {
		if strings.Contains(m.Text, fakeSecret) {
			t.Fatalf("Transcript.Append retained unredacted secret in memory: %q", m.Text)
		}
	}
	// Omit call-1 and replace call-2, commit to SQLite, then rehydrate fresh transcript from SQLite branch!
	if _, err := tr.ApplyContextEdits(context.Background(), []harness.ContextEditOp{
		{Op: "omit", EntryID: e1.ID},
		{Op: "replace", EntryID: e2.ID, Summary: "summarized a.go"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := tr.CommitContextEdits(context.Background()); err != nil {
		t.Fatal(err)
	}
	branch, err := rec.LoadBranch(context.Background(), sid)
	if err != nil {
		t.Fatal(err)
	}
	tr2 := nativeagent.NewTranscript(sid, rec, security.NewSecretBackstop(), nil)
	tr2.RehydrateFromBranch(branch)
	proj2 := tr2.ProjectForModel("anthropic", "claude-opus-5-6")
	var call1Text, call2Text string
	for _, m := range proj2.Messages {
		if m.ToolCallID == "call-1" {
			call1Text = m.Text
		}
		if m.ToolCallID == "call-2" {
			call2Text = m.Text
		}
	}
	if !strings.Contains(call1Text, "[omitted entry]") || !strings.Contains(call2Text, "summarized a.go") {
		t.Fatalf("SQLite context_edit replace swapped or lost tool_call_id: call-1=%q call-2=%q", call1Text, call2Text)
	}

	// 6. B#5: MeterState.LastCachedTokens() excludes uncached input tokens.
	meter := nativeagent.NewMeterState("s-meter", 200000, nil, nil)
	meter.RecordProviderUsage("anthropic", "claude-opus-5-6", nativeagent.ProviderUsage{InputTokens: 50000, OutputTokens: 100})
	if got := meter.LastCachedTokens(); got != 0 {
		t.Fatalf("expected 0 cached tokens when turn was uncached, got %d", got)
	}
	meter.RecordProviderUsage("anthropic", "claude-opus-5-6", nativeagent.ProviderUsage{InputTokens: 50000, CachedInputTokens: 10000, CacheWriteInputTokens: 35000})
	if got := meter.LastCachedTokens(); got != 45000 {
		t.Fatalf("expected 45000 cached+write tokens, got %d", got)
	}

	// 7. B#6 & B#7 & B#8: SSE error frame must NOT fire OnFirstChunk; partial emitted delta must NOT retry/duplicate;
	// non-SSE stalled body aborts via stallWatch!
	var firstChunkFired atomic.Bool
	errSSESrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\"}}\n\n")
	}))
	defer errSSESrv.Close()
	errCli, _ := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "anthropic", Kind: "anthropic", BaseURL: errSSESrv.URL, Model: "claude-opus-5-6", AllowEmpty: true, MaxStreamRetries: -1,
	}, nil, nil)
	if _, err := errCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID:    "s-err-sse",
		Messages:     []nativeagent.TranscriptEntry{{ID: "u1", Role: "user", Text: "hi"}},
		OnFirstChunk: func() { firstChunkFired.Store(true) },
	}); err == nil {
		t.Fatal("expected overloaded_error SSE to fail")
	}
	if firstChunkFired.Load() {
		t.Fatal("SSE error frame must NOT trigger OnFirstChunk / MarkWarmed")
	}

	var partialAttempts atomic.Int32
	var collectedDeltas strings.Builder
	partialSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		partialAttempts.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		chunk := strings.Repeat("x", 600) // exceeds streamDeltaHoldBytes (512) -> flushes downstream!
		_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\""+chunk+"\"}}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		// Drop stream without message_stop!
	}))
	defer partialSrv.Close()
	partialCli, _ := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "anthropic", Kind: "anthropic", BaseURL: partialSrv.URL, Model: "claude-opus-5-6", AllowEmpty: true, MaxStreamRetries: 3, RetryBaseDelay: time.Millisecond,
	}, nil, nil)
	if _, err := partialCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID:   "s-partial",
		Messages:    []nativeagent.TranscriptEntry{{ID: "u1", Role: "user", Text: "hi"}},
		OnTextDelta: func(d string) { collectedDeltas.WriteString(d) },
	}); err == nil {
		t.Fatal("expected dropped stream after partial delta to return error")
	}
	if partialAttempts.Load() != 1 {
		t.Fatalf("expected zero retries after downstream delta was already emitted (preventing duplicate text), got %d attempts", partialAttempts.Load())
	}

	stallJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		<-r.Context().Done()
	}))
	defer stallJSONSrv.Close()
	stallJSONCli, _ := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "anthropic", Kind: "anthropic", BaseURL: stallJSONSrv.URL, Model: "claude-opus-5-6", AllowEmpty: true,
		StreamIdleTimeout: 120 * time.Millisecond, MaxStreamRetries: -1,
	}, nil, nil)
	start := time.Now()
	if _, err := stallJSONCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "s-stall-json", Messages: []nativeagent.TranscriptEntry{{ID: "u1", Role: "user", Text: "hi"}},
	}); err == nil {
		t.Fatal("expected stalled non-SSE JSON body to abort via stallWatch")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("stalled non-SSE JSON body took too long to abort: %v", elapsed)
	}

	// 8. Round 2 B#1 & B#6 & B#9: Transcript preserves Gemini ThoughtSignature on same-provider replay,
	// strips it on cross-provider switch, rejects ephemeral targets in ApplyContextEdits, and generates
	// monotonically unique Gemini tool call IDs across turns!
	trGem := nativeagent.NewTranscript("r2-gem-sig", nil, security.NewSecretBackstop(), nil)
	_, err = trGem.Append(context.Background(), domain.CraftEntryAssistant, nativeagent.TranscriptEntry{
		Role:           "assistant",
		ProviderOrigin: "gemini",
		ModelOrigin:    "gemini-3-pro",
		ToolCalls: []nativeagent.ToolCall{{
			ID:               "gem-call-1",
			Name:             "bash",
			Arguments:        json.RawMessage(`{"command":"pwd"}`),
			ThoughtSignature: "sig-preserved-123",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sysNote := trGem.AppendSystemNote("[oap] turn 1")
	if _, err := trGem.ApplyContextEdits(context.Background(), []harness.ContextEditOp{{Op: "omit", EntryID: sysNote.ID}}); err == nil {
		t.Fatal("expected ApplyContextEdits to reject ephemeral system note target")
	}
	sameProj := trGem.ProjectForModel("gemini", "gemini-3-pro")
	if len(sameProj.Messages) == 0 || len(sameProj.Messages[0].ToolCalls) != 1 || sameProj.Messages[0].ToolCalls[0].ThoughtSignature != "sig-preserved-123" {
		t.Fatalf("Transcript dropped Gemini ThoughtSignature on same-provider replay: %+v", sameProj.Messages)
	}
	crossProj := trGem.ProjectForModel("anthropic", "claude-opus-5-6")
	if len(crossProj.Messages) == 0 || crossProj.Messages[0].ToolCalls[0].ThoughtSignature != "" {
		t.Fatalf("Transcript failed to strip Gemini ThoughtSignature on cross-provider switch: %+v", crossProj.Messages)
	}
	// Monotonic Gemini synthetic tool call IDs across separate StreamTurn calls.
	var monoStep atomic.Int32
	monoGemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		monoStep.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{{
				"finishReason": "STOP",
				"content":      map[string]any{"parts": []map[string]any{{"functionCall": map[string]any{"name": "bash", "args": map[string]any{"command": "ls"}}}}},
			}},
		})
	}))
	defer monoGemSrv.Close()
	monoCli, _ := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "gemini", Kind: "gemini", BaseURL: monoGemSrv.URL, Model: "gemini-3-pro", AllowEmpty: true,
	}, nil, nil)
	rA, _ := monoCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{SessionID: "m", Messages: []nativeagent.TranscriptEntry{{ID: "u", Role: "user", Text: "1"}}})
	rB, _ := monoCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{SessionID: "m", Messages: []nativeagent.TranscriptEntry{{ID: "u", Role: "user", Text: "2"}}})
	if len(rA.ToolCalls) != 1 || len(rB.ToolCalls) != 1 || rA.ToolCalls[0].ID == rB.ToolCalls[0].ID {
		t.Fatalf("expected unique monotonic Gemini tool call IDs across turns, got %q and %q", rA.ToolCalls[0].ID, rB.ToolCalls[0].ID)
	}

	// 9. Round 2 B#2: In-bash cache keepalive ErrCanaryLeak cancels running bash and aborts RunTurn!
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	var kaStep atomic.Int32
	kaCanarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if mt, ok := body["max_tokens"].(float64); ok && mt == 0 {
			// Keepalive ping response leaks canary!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"leak":  canary.Token(),
				"usage": map[string]any{"cache_read_input_tokens": 20000},
			})
			return
		}
		if kaStep.Add(1) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stop_reason": "tool_use",
				"content": []map[string]any{{
					"type": "tool_use", "id": "ka-b1", "name": "bash",
					"input": map[string]any{"command": "sleep 5"},
				}},
				"usage": map[string]any{"input_tokens": 40000, "cache_read_input_tokens": 35000, "output_tokens": 20},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"stop_reason": "end_turn",
			"content":     []map[string]any{{"type": "text", "text": "should never reach"}},
		})
	}))
	defer kaCanarySrv.Close()
	hKA := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec:        &nativeagent.ProviderSpec{Name: "anthropic", Kind: "anthropic", BaseURL: kaCanarySrv.URL, Model: "claude-opus-5-6", AllowEmpty: true},
		ForceInProcessExecd: true,
		CacheKeepaliveEvery: 40 * time.Millisecond,
	})
	kaSess, err := hKA.Open(context.Background(), harness.CraftOpenConfig{
		SessionID: "r2-ka-canary", Mode: domain.CraftTrustModeNativeLocal, WorkDir: t.TempDir(), Canary: canary,
	})
	if err != nil {
		t.Fatal(err)
	}
	kaDone := make(chan struct{})
	go func() {
		defer close(kaDone)
		for range kaSess.Events() {
		}
	}()
	kaStart := time.Now()
	_, kaErr := kaSess.RunTurn(context.Background(), harness.TurnInput{Prompt: "run sleep", Role: "user"})
	_ = kaSess.Close(context.Background())
	<-kaDone
	if !errors.Is(kaErr, security.ErrCanaryLeak) {
		t.Fatalf("expected in-bash keepalive ErrCanaryLeak to abort RunTurn with ErrCanaryLeak, got %v", kaErr)
	}
	if time.Since(kaStart) > 3*time.Second {
		t.Fatalf("expected keepalive ErrCanaryLeak to cancel sleeping bash promptly, took %v", time.Since(kaStart))
	}

	// 10. Round 3 B#1, B#2, B#3, B#5:
	// (a) Compaction summarizer canary leak fails closed (does NOT fall back to deterministic compaction!).
	trCan := nativeagent.NewTranscript("r3-comp-can", nil, security.NewSecretBackstop(), canary)
	for i := 0; i < 12; i++ {
		_, _ = trCan.Append(context.Background(), domain.CraftEntryUser, nativeagent.TranscriptEntry{
			Role: "user", Text: fmt.Sprintf("step %d %s", i, strings.Repeat("w", 200)), Pinned: i == 0,
		})
	}
	compRes := trCan.CompactStructured(context.Background(), 2000, 100, true, "overflow_413", func(_ context.Context, _ string, _ []nativeagent.TranscriptEntry, _, _ []string) (string, error) {
		return "## Goal\nleaked " + canary.Token(), nil
	})
	if compRes.Applied || !errors.Is(compRes.FatalErr, security.ErrCanaryLeak) {
		t.Fatalf("expected compaction canary leak to fail closed without applying fallback, got %+v", compRes)
	}

	// (b) Anthropic signed thinking block containing a secret is dropped cleanly by scrubTurnResponse
	// (preventing permanent session bricking on the next step!).
	secretInThought := "ghp_" + strings.Repeat("Xy98Za", 6)
	var thinkStep atomic.Int32
	thinkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if thinkStep.Add(1) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stop_reason": "end_turn",
				"content": []map[string]any{
					{"type": "thinking", "thinking": "checking token " + secretInThought, "signature": "sig-1"},
					{"type": "text", "text": "safe reply"},
				},
			})
			return
		}
		// Oversized body containing canary -> must fail closed with ErrCanaryLeak, NOT size-limit!
		_, _ = io.WriteString(w, canary.Token())
		_, _ = io.WriteString(w, strings.Repeat("A", (8<<20)+16))
	}))
	defer thinkSrv.Close()
	thinkCli, _ := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "anthropic", Kind: "anthropic", BaseURL: thinkSrv.URL, Model: "claude-opus-5-6", AllowEmpty: true, MaxStreamRetries: -1,
	}, security.NewSecretBackstop(), canary)
	tResp, err := thinkCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r3-think", Messages: []nativeagent.TranscriptEntry{{ID: "u", Role: "user", Text: "check"}},
	})
	if err != nil || !tResp.Redacted || len(tResp.ReasoningBlocks) != 0 {
		t.Fatalf("expected secret-bearing thinking block dropped & Redacted=true, got %+v err=%v", tResp, err)
	}
	if _, err := thinkCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r3-oversize-can", Messages: []nativeagent.TranscriptEntry{{ID: "u", Role: "user", Text: "big"}},
	}); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected oversized non-SSE body containing canary to fail closed with ErrCanaryLeak, got %v", err)
	}

	// (c) Non-reasoning OpenAI gpt-4o-mini omits include:[reasoning.encrypted_content], and non-thinking
	// Anthropic claude-3-5-haiku with effort=off omits thinking:{type:disabled}.
	var capWire map[string]any
	capSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capWire = nil
		_ = json.NewDecoder(r.Body).Decode(&capWire)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "responses") {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []map[string]any{{"type": "message", "content": []map[string]any{{"type": "output_text", "text": "ok"}}}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"stop_reason": "end_turn", "content": []map[string]any{{"type": "text", "text": "ok"}}})
	}))
	defer capSrv.Close()
	miniCli, _ := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "openai", Kind: "openai", BaseURL: capSrv.URL, Model: "gpt-4o-mini", AllowEmpty: true,
	}, nil, nil)
	if _, err := miniCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r3-mini", Messages: []nativeagent.TranscriptEntry{{ID: "u", Role: "user", Text: "hi"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, hasInc := capWire["include"]; hasInc {
		t.Fatalf("non-reasoning gpt-4o-mini must not send include:[reasoning.encrypted_content]: %v", capWire)
	}
	haikuCli, _ := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "anthropic", Kind: "anthropic", BaseURL: capSrv.URL, Model: "claude-3-5-haiku", AllowEmpty: true, ReasoningEffort: "off",
	}, nil, nil)
	if _, err := haikuCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r3-haiku", Messages: []nativeagent.TranscriptEntry{{ID: "u", Role: "user", Text: "hi"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, hasThink := capWire["thinking"]; hasThink {
		t.Fatalf("non-thinking claude-3-5-haiku must not send thinking:{type:disabled}: %v", capWire)
	}

	// 11. Round 4 B#1 & B#2:
	// (a) Non-thinking gemini-2.0-flash with effort=off omits thinkingConfig.
	gem20Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capWire = nil
		_ = json.NewDecoder(r.Body).Decode(&capWire)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{{
				"finishReason": "STOP",
				"content": map[string]any{"parts": []map[string]any{{
					"functionCall":     map[string]any{"name": "bash", "args": map[string]any{"command": "pwd"}},
					"thoughtSignature": "leaked-" + secretInThought,
				}}},
			}},
		})
	}))
	defer gem20Srv.Close()
	gem20Cli, _ := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "gemini", Kind: "gemini", BaseURL: gem20Srv.URL, Model: "gemini-2.0-flash", AllowEmpty: true, ReasoningEffort: "off",
	}, security.NewSecretBackstop(), nil)
	g20Resp, err := gem20Cli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r4-gem20", Messages: []nativeagent.TranscriptEntry{{ID: "u", Role: "user", Text: "hi"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	genCfg, _ := capWire["generationConfig"].(map[string]any)
	if _, hasTC := genCfg["thinkingConfig"]; hasTC {
		t.Fatalf("non-thinking gemini-2.0-flash must not send thinkingConfig on effort=off: %v", genCfg)
	}
	if !g20Resp.Redacted || len(g20Resp.ToolCalls) != 1 || g20Resp.ToolCalls[0].ThoughtSignature != "" {
		t.Fatalf("expected secret-bearing ThoughtSignature cleared & Redacted=true, got %+v", g20Resp)
	}

	// 12. Round 5 (Claude cross-model findings #1, #2, #6, #7):
	// - claude-opus-5-6 with effort="off" omits thinking:{type:disabled} and uses output_config.effort="low"
	// - empty-text signed thinking block (thinking:"", signature:"sig-empty") is preserved on replay
	// - thinking blocks AFTER a context_edit are dropped by ProjectForModel
	// - claude-sonnet-5-5 has 1M context window, 128k output & SupportsSystemNotes=true; claude-sonnet-5 has SupportsSystemNotes=false
	s55 := nativeagent.LookupModelCapabilities("claude-sonnet-5-5")
	if s55.ContextWindow != 1_000_000 || s55.MaxOutputTokens != 128000 || !s55.SupportsSystemNotes || !s55.ThinkingAlwaysOn || s55.InputPer1M != 2.0 {
		t.Fatalf("unexpected claude-sonnet-5-5 catalog caps: %+v", s55)
	}
	s50 := nativeagent.LookupModelCapabilities("claude-sonnet-5")
	if s50.SupportsSystemNotes || s50.MaxOutputTokens != 128000 {
		t.Fatalf("unexpected claude-sonnet-5 catalog caps: %+v", s50)
	}
	o56 := nativeagent.LookupModelCapabilities("claude-opus-5-6")
	if !o56.ThinkingAlwaysOn || o56.InputPer1M != 4.0 || o56.CachedInputPer1M != 0.20 {
		t.Fatalf("unexpected claude-opus-5-6 catalog caps: %+v", o56)
	}
	var r5AnthWire map[string]any
	r5AnthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r5AnthWire = nil
		_ = json.NewDecoder(r.Body).Decode(&r5AnthWire)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"stop_reason": "end_turn", "content": []map[string]any{{"type": "text", "text": "ok"}}})
	}))
	defer r5AnthSrv.Close()
	r5AnthCli, _ := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "anthropic", Kind: "anthropic", BaseURL: r5AnthSrv.URL, Model: "claude-opus-5-6", AllowEmpty: true, ReasoningEffort: "off",
	}, nil, nil)
	if _, err := r5AnthCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r5-opus",
		Messages: []nativeagent.TranscriptEntry{
			{ID: "u1", Role: "user", Text: "hi"},
			{ID: "a1", Role: "assistant", Text: "reply", ReasoningBlocks: []nativeagent.ReasoningBlock{{Type: "thinking", Text: "", Signature: "sig-empty-text"}}},
			{ID: "s1", Role: "system", Text: "[oap] turn 1"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, hasThink := r5AnthWire["thinking"]; hasThink {
		t.Fatalf("claude-opus-5-6 (ThinkingAlwaysOn) must not send thinking:{type:disabled} on effort=off: %v", r5AnthWire)
	}
	outCfg, _ := r5AnthWire["output_config"].(map[string]any)
	if outCfg["effort"] != "low" {
		t.Fatalf("expected claude-opus-5-6 effort=off to use output_config.effort=low, got %v", r5AnthWire)
	}
	rawR5, _ := json.Marshal(r5AnthWire)
	if !strings.Contains(string(rawR5), `"signature":"sig-empty-text"`) {
		t.Fatalf("expected empty-text signed thinking block preserved on replay, got: %s", string(rawR5))
	}
	if !strings.Contains(string(rawR5), `"role":"system"`) {
		t.Fatalf("expected tail system note on claude-opus-5-6 to use role:system, got: %s", string(rawR5))
	}
	// Verify thinking blocks after an edited prefix are dropped cleanly!
	trMut := nativeagent.NewTranscript("r5-mut-think", nil, security.NewSecretBackstop(), nil)
	_, _ = trMut.Append(context.Background(), domain.CraftEntryUser, nativeagent.TranscriptEntry{Role: "user", Text: "start", Pinned: true})
	eTool, _ := trMut.Append(context.Background(), domain.CraftEntryUser, nativeagent.TranscriptEntry{Role: "user", Text: "large observation"})
	_, _ = trMut.Append(context.Background(), domain.CraftEntryAssistant, nativeagent.TranscriptEntry{
		Role: "assistant", Text: "analyzed", ProviderOrigin: "anthropic", ModelOrigin: "claude-opus-5-6",
		ReasoningBlocks: []nativeagent.ReasoningBlock{{Type: "thinking", Text: "", Signature: "sig-after-edit"}},
	})
	if _, err := trMut.ApplyContextEdits(context.Background(), []harness.ContextEditOp{{Op: "replace", EntryID: eTool.ID, Summary: "short"}}); err != nil {
		t.Fatal(err)
	}
	mutProj := trMut.ProjectForModel("anthropic", "claude-opus-5-6")
	for _, m := range mutProj.Messages {
		if len(m.ReasoningBlocks) > 0 {
			t.Fatalf("expected thinking blocks computed BEFORE context_edit to be dropped, got %+v", m.ReasoningBlocks)
		}
	}
	// Round 6 #2: thinking blocks appended AFTER context_edit MUST be preserved on subsequent turns!
	_, _ = trMut.Append(context.Background(), domain.CraftEntryAssistant, nativeagent.TranscriptEntry{
		Role: "assistant", Text: "post-edit step", ProviderOrigin: "anthropic", ModelOrigin: "claude-opus-5-6",
		ReasoningBlocks: []nativeagent.ReasoningBlock{{Type: "thinking", Text: "", Signature: "sig-post-edit-valid"}},
	})
	mutProj2 := trMut.ProjectForModel("anthropic", "claude-opus-5-6")
	if last := mutProj2.Messages[len(mutProj2.Messages)-1]; len(last.ReasoningBlocks) != 1 || last.ReasoningBlocks[0].Signature != "sig-post-edit-valid" {
		t.Fatalf("expected thinking block generated AFTER context_edit to be preserved, got %+v", last.ReasoningBlocks)
	}
	if mutProj2.ReasoningBlocksDropped != 0 {
		t.Fatalf("same-model prefix drop must not report foreign ReasoningBlocksDropped=%d", mutProj2.ReasoningBlocksDropped)
	}

	// Round 6 #1: tool_result -> system -> empty assistant refusal -> user MUST downgrade system to user!
	if _, err := r5AnthCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r6-empty-refusal",
		Messages: []nativeagent.TranscriptEntry{
			{ID: "u1", Role: "user", Text: "run"},
			{ID: "a1", Role: "assistant", ToolCalls: []nativeagent.ToolCall{{ID: "tc1", Name: "bash", Arguments: json.RawMessage(`{"command":"ls"}`)}}},
			{ID: "tr1", Role: "tool_result", ToolCallID: "tc1", ToolName: "bash", Text: "ok"},
			{ID: "s1", Role: "system", Text: "[oap] turn 1"},
			{ID: "a2", Role: "assistant", Text: ""}, // empty refusal produces zero wire blocks!
			{ID: "u2", Role: "user", Text: "try something else"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	rawRefusal, _ := json.Marshal(r5AnthWire)
	if strings.Contains(string(rawRefusal), `"role":"system"`) {
		t.Fatalf("expected system note before empty assistant refusal + user to downgrade to role:user, got: %s", string(rawRefusal))
	}
	// Round 6 #4: verify exact catalog prices for plain claude-opus-5 vs 5.5/5.6 and sonnet 5.5/5.6!
	if plainOpus5 := nativeagent.LookupModelCapabilities("claude-opus-5"); plainOpus5.InputPer1M != 5.0 || plainOpus5.CachedInputPer1M != 0.50 {
		t.Fatalf("unexpected plain claude-opus-5 pricing: %+v", plainOpus5)
	}
	if s55.CachedInputPer1M != 0.10 {
		t.Fatalf("expected claude-sonnet-5-5 cached read $0.10, got %v", s55.CachedInputPer1M)
	}

	// 13. Round 7 #1 & #2:
	// (a) Interleaved [think1, tool1, think2, tool2] preserves EXACT wire block order across SSE decode -> replay!
	var interStep atomic.Int32
	var interReplay map[string]any
	interSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if interStep.Add(1) == 1 {
			w.Header().Set("Content-Type", "text/event-stream")
			lines := []string{
				`data: {"type":"message_start","message":{"usage":{"input_tokens":100}}}`,
				`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking"}}`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig-t1"}}`,
				`data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"call-1","name":"bash"}}`,
				`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"echo 1\"}"}}`,
				`data: {"type":"content_block_start","index":2,"content_block":{"type":"thinking"}}`,
				`data: {"type":"content_block_delta","index":2,"delta":{"type":"signature_delta","signature":"sig-t2"}}`,
				`data: {"type":"content_block_start","index":3,"content_block":{"type":"tool_use","id":"call-2","name":"bash"}}`,
				`data: {"type":"content_block_delta","index":3,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"echo 2\"}"}}`,
				`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":30}}`,
				`data: {"type":"message_stop"}`,
			}
			for _, ln := range lines {
				_, _ = io.WriteString(w, ln+"\n\n")
			}
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&interReplay)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"stop_reason": "end_turn", "content": []map[string]any{{"type": "text", "text": "done"}}})
	}))
	defer interSrv.Close()
	interCli, _ := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "anthropic", Kind: "anthropic", BaseURL: interSrv.URL, Model: "claude-opus-5-6", AllowEmpty: true,
	}, nil, nil)
	iResp, err := interCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r7-inter", Messages: []nativeagent.TranscriptEntry{{ID: "u1", Role: "user", Text: "run two"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := interCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r7-inter",
		Messages: []nativeagent.TranscriptEntry{
			{ID: "u1", Role: "user", Text: "run two"},
			{ID: "a1", Role: "assistant", Text: iResp.AssistantText, TextBlocks: iResp.TextBlocks, ToolCalls: iResp.ToolCalls, ReasoningBlocks: iResp.ReasoningBlocks},
			{ID: "tr1", Role: "tool_result", ToolCallID: "call-1", ToolName: "bash", Text: "1"},
			{ID: "tr2", Role: "tool_result", ToolCallID: "call-2", ToolName: "bash", Text: "2"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	msgsInter := interReplay["messages"].([]any)
	asstBlocks := msgsInter[1].(map[string]any)["content"].([]any)
	if len(asstBlocks) != 4 {
		t.Fatalf("expected 4 interleaved blocks, got %d: %v", len(asstBlocks), asstBlocks)
	}
	gotOrder := []string{
		asstBlocks[0].(map[string]any)["type"].(string) + ":" + fmt.Sprint(asstBlocks[0].(map[string]any)["signature"]),
		asstBlocks[1].(map[string]any)["type"].(string) + ":" + fmt.Sprint(asstBlocks[1].(map[string]any)["id"]),
		asstBlocks[2].(map[string]any)["type"].(string) + ":" + fmt.Sprint(asstBlocks[2].(map[string]any)["signature"]),
		asstBlocks[3].(map[string]any)["type"].(string) + ":" + fmt.Sprint(asstBlocks[3].(map[string]any)["id"]),
	}
	wantOrder := []string{"thinking:sig-t1", "tool_use:call-1", "thinking:sig-t2", "tool_use:call-2"}
	for i := range wantOrder {
		if gotOrder[i] != wantOrder[i] {
			t.Fatalf("interleaved thinking/tool replay order corrupted: got %v want %v", gotOrder, wantOrder)
		}
	}

	// (b) Verify updated live catalog pricing & capabilities across Opus 4/4.5/4.6/4.8/5.6, Fable/Mythos 5.1/5.2, Sonnet 4.6, Haiku 4.5 & 5.5, dotted aliases, and non-retired Anthropic default!
	if c := nativeagent.LookupModelCapabilities("claude-opus-4-8"); c.InputPer1M != 5.0 || c.OutputPer1M != 25.0 || c.LongContextAbove != 0 {
		t.Fatalf("unexpected claude-opus-4-8 pricing: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("anthropic/claude-opus-4.8"); c.InputPer1M != 5.0 || c.OutputPer1M != 25.0 || c.LongContextAbove != 0 {
		t.Fatalf("dotted anthropic/claude-opus-4.8 mismatch: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("claude-opus-5.6"); c.InputPer1M != 4.0 || c.CachedInputPer1M != 0.20 || c.OutputPer1M != 20.0 {
		t.Fatalf("dotted claude-opus-5.6 mismatch: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("claude-sonnet-4.6"); c.ContextWindow != 1_000_000 || c.MaxOutputTokens != 128000 || c.LongContextAbove != 0 {
		t.Fatalf("dotted claude-sonnet-4.6 mismatch: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("claude-opus-4-6"); c.ContextWindow != 1_000_000 || c.MaxOutputTokens != 128000 {
		t.Fatalf("unexpected claude-opus-4-6 caps: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("claude-opus-4-5"); c.InputPer1M != 5.0 || c.OutputPer1M != 25.0 || c.MaxOutputTokens != 64000 || c.AdaptiveThinking {
		t.Fatalf("unexpected claude-opus-4-5 caps: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("claude-opus-4-1"); c.MaxOutputTokens != 32000 {
		t.Fatalf("unexpected claude-opus-4-1 max_output_tokens: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("claude-fable-5-2"); c.InputPer1M != 8.0 || c.CachedInputPer1M != 0.20 || c.OutputPer1M != 40.0 {
		t.Fatalf("unexpected claude-fable-5-2 pricing: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("claude-fable-5.1"); c.InputPer1M != 10.0 || c.CachedInputPer1M != 0.25 || c.OutputPer1M != 50.0 {
		t.Fatalf("unexpected claude-fable-5.1 pricing: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("claude-mythos-5-2"); c.CachedInputPer1M != 0.20 {
		t.Fatalf("unexpected claude-mythos-5-2 cached pricing: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("claude-mythos-5.1"); c.CachedInputPer1M != 0.25 {
		t.Fatalf("unexpected claude-mythos-5.1 cached pricing: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("claude-fable-5"); c.CachedInputPer1M != 1.00 {
		t.Fatalf("unexpected claude-fable-5 cached pricing: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("claude-haiku-5-5"); c.ContextWindow != 1_000_000 || c.MaxOutputTokens != 128000 || !c.AdaptiveThinking || c.ThinkingAlwaysOn || !c.SupportsSystemNotes || c.InputPer1M != 0.10 || c.LongContextInputMul != 5.0 || c.LongContextOutputMul != 5.0 {
		t.Fatalf("unexpected claude-haiku-5-5 caps: %+v", c)
	}
	if c := nativeagent.LookupModelCapabilities("claude-haiku-4-5"); c.InputPer1M != 1.0 || c.OutputPer1M != 5.0 {
		t.Fatalf("unexpected claude-haiku-4-5 pricing: %+v", c)
	}
	// Default Anthropic model must not be retired claude-sonnet-4-5.
	defSpec, err := nativeagent.ResolveProviderSpec("anthropic", "", "", func(k string) string {
		if k == "ANTHROPIC_API_KEY" {
			return "sk-ant-test-key"
		}
		return ""
	})
	if err != nil || defSpec.Model != "claude-sonnet-4-6" {
		t.Fatalf("expected default anthropic model claude-sonnet-4-6, got (%+v, %v)", defSpec, err)
	}

	// 14. Round 8 #1:
	// (a) [text1, thinking, text2, tool_use] preserves split text blocks in exact wire order (SSE & JSON)!
	var splitStep atomic.Int32
	var splitReplay map[string]any
	splitSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		step := splitStep.Add(1)
		switch step {
		case 1:
			w.Header().Set("Content-Type", "text/event-stream")
			lines := []string{
				`data: {"type":"message_start","message":{"usage":{"input_tokens":50}}}`,
				`data: {"type":"content_block_start","index":0,"content_block":{"type":"text"}}`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Intro before think."}}`,
				`data: {"type":"content_block_stop","index":0}`,
				`data: {"type":"content_block_start","index":1,"content_block":{"type":"thinking"}}`,
				`data: {"type":"content_block_delta","index":1,"delta":{"type":"signature_delta","signature":"sig-mid"}}`,
				`data: {"type":"content_block_stop","index":1}`,
				`data: {"type":"content_block_start","index":2,"content_block":{"type":"text"}}`,
				`data: {"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"Outro after think."}}`,
				`data: {"type":"content_block_stop","index":2}`,
				`data: {"type":"content_block_start","index":3,"content_block":{"type":"tool_use","id":"call-split","name":"bash"}}`,
				`data: {"type":"content_block_delta","index":3,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"true\"}"}}`,
				`data: {"type":"content_block_stop","index":3}`,
				`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":20}}`,
				`data: {"type":"message_stop"}`,
			}
			for _, ln := range lines {
				_, _ = io.WriteString(w, ln+"\n\n")
			}
		case 2:
			_ = json.NewDecoder(r.Body).Decode(&splitReplay)
			w.Header().Set("Content-Type", "application/json")
			// (b) Secret inside text1 before think1 MUST drop think1; secret inside think2 MUST drop think2 & think3 while keeping think1!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stop_reason": "end_turn",
				"content": []map[string]any{
					{"type": "thinking", "thinking": "clean first", "signature": "sig-keep-1"},
					{"type": "text", "text": "clean intro"},
					{"type": "thinking", "thinking": "leaked ghp_1234567890abcdef1234567890abcdef1234", "signature": "sig-bad-2"},
					{"type": "text", "text": "middle text"},
					{"type": "thinking", "thinking": "later clean", "signature": "sig-drop-3"},
				},
			})
		default:
			// (c) Secret inside SSE text block 0 before thinking block 1 MUST drop thinking block 1!
			w.Header().Set("Content-Type", "text/event-stream")
			lines := []string{
				`data: {"type":"message_start","message":{"usage":{"input_tokens":50}}}`,
				`data: {"type":"content_block_start","index":0,"content_block":{"type":"text"}}`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"secret ghp_1234567890abcdef1234567890abcdef1234"}}`,
				`data: {"type":"content_block_stop","index":0}`,
				`data: {"type":"content_block_start","index":1,"content_block":{"type":"thinking"}}`,
				`data: {"type":"content_block_delta","index":1,"delta":{"type":"signature_delta","signature":"sig-after-redacted-text"}}`,
				`data: {"type":"content_block_stop","index":1}`,
				`data: {"type":"content_block_start","index":2,"content_block":{"type":"text"}}`,
				`data: {"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"safe tail"}}`,
				`data: {"type":"content_block_stop","index":2}`,
				`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":15}}`,
				`data: {"type":"message_stop"}`,
			}
			for _, ln := range lines {
				_, _ = io.WriteString(w, ln+"\n\n")
			}
		}
	}))
	defer splitSrv.Close()
	splitCli, _ := nativeagent.NewProviderClient(nativeagent.ProviderSpec{
		Name: "anthropic", Kind: "anthropic", BaseURL: splitSrv.URL, Model: "claude-opus-5-6", AllowEmpty: true,
	}, nil, nil)
	sp1, err := splitCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r8-split", Messages: []nativeagent.TranscriptEntry{{ID: "u1", Role: "user", Text: "split"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sp2, err := splitCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r8-split",
		Messages: []nativeagent.TranscriptEntry{
			{ID: "u1", Role: "user", Text: "split"},
			{ID: "a1", Role: "assistant", Text: sp1.AssistantText, TextBlocks: sp1.TextBlocks, ToolCalls: sp1.ToolCalls, ReasoningBlocks: sp1.ReasoningBlocks},
			{ID: "tr1", Role: "tool_result", ToolCallID: "call-split", ToolName: "bash", Text: "ok"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	spMsgs := splitReplay["messages"].([]any)
	spAsst := spMsgs[1].(map[string]any)["content"].([]any)
	if len(spAsst) != 4 {
		t.Fatalf("expected 4 split blocks [text1, thinking, text2, tool_use], got %d: %v", len(spAsst), spAsst)
	}
	wantSplit := []string{"text:Intro before think.", "thinking:sig-mid", "text:Outro after think.", "tool_use:call-split"}
	gotSplit := []string{
		spAsst[0].(map[string]any)["type"].(string) + ":" + fmt.Sprint(spAsst[0].(map[string]any)["text"]),
		spAsst[1].(map[string]any)["type"].(string) + ":" + fmt.Sprint(spAsst[1].(map[string]any)["signature"]),
		spAsst[2].(map[string]any)["type"].(string) + ":" + fmt.Sprint(spAsst[2].(map[string]any)["text"]),
		spAsst[3].(map[string]any)["type"].(string) + ":" + fmt.Sprint(spAsst[3].(map[string]any)["id"]),
	}
	for i := range wantSplit {
		if gotSplit[i] != wantSplit[i] {
			t.Fatalf("split [text, think, text, tool] replay order corrupted: got %v want %v", gotSplit, wantSplit)
		}
	}
	// Verify unbroken-run rule on middle secret thinking block: only sig-keep-1 survives!
	if !sp2.Redacted || len(sp2.ReasoningBlocks) != 1 || sp2.ReasoningBlocks[0].Signature != "sig-keep-1" {
		t.Fatalf("expected only sig-keep-1 to survive after middle secret thinking block, got redacted=%v blocks=%+v", sp2.Redacted, sp2.ReasoningBlocks)
	}
	// Verify SSE redaction of text block 0 drops thinking block 1 while keeping clean text block 2!
	sp3, err := splitCli.StreamTurn(context.Background(), nativeagent.ProviderTurnRequest{
		SessionID: "r8-split", Messages: []nativeagent.TranscriptEntry{{ID: "u1", Role: "user", Text: "redact-sse"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sp3.Redacted || len(sp3.ReasoningBlocks) != 0 {
		t.Fatalf("expected thinking block after redacted SSE text block to be dropped, got redacted=%v blocks=%+v", sp3.Redacted, sp3.ReasoningBlocks)
	}
	if len(sp3.TextBlocks) != 2 || sp3.TextBlocks[1].Text != "safe tail" {
		t.Fatalf("expected second clean text block preserved after SSE block 0 redaction, got %+v", sp3.TextBlocks)
	}
}

type sqliteTestRecorder struct {
	store *store.SQLiteStore
}

func (r *sqliteTestRecorder) RecordEntry(ctx context.Context, sessionID string, kind domain.CraftEntryKind, payloadJSON string) (string, error) {
	id := fmt.Sprintf("ent-%d", time.Now().UnixNano())
	stored, err := r.store.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: id, SessionID: sessionID, Kind: kind, PayloadJSON: payloadJSON, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		return "", err
	}
	return stored.ID, nil
}

func (r *sqliteTestRecorder) RecordContextEdit(ctx context.Context, sessionID string, op harness.ContextEditOp) (string, error) {
	body := map[string]string{"op": op.Op, "text": op.Summary}
	if op.ReplacementJSON != "" {
		body["replacement_json"] = op.ReplacementJSON
	}
	payload, _ := json.Marshal(body)
	id := fmt.Sprintf("ce-%d", time.Now().UnixNano())
	stored, err := r.store.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: id, SessionID: sessionID, Kind: domain.CraftEntryContextEdit,
		PayloadJSON: string(payload), ContextEditTargetID: op.EntryID, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		return "", err
	}
	return stored.ID, nil
}

func (r *sqliteTestRecorder) LoadBranch(ctx context.Context, sessionID string) ([]domain.CraftEntry, error) {
	return r.store.GetCraftBranch(ctx, sessionID, "")
}

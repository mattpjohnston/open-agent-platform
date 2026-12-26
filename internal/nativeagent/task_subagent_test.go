package nativeagent_test

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func TestTaskSubagentReadOnlyDepthCapConcurrencyAndCancel(t *testing.T) {
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "readme.txt"), []byte("hello from workspace\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hostSecret := strings.Join([]string{"sk", "ant-api03-parentsecret1234567890abcdef"}, "-")
	t.Setenv("ANTHROPIC_API_KEY", hostSecret)

	var (
		childSawWriteTool atomic.Bool
		childSawTaskAtD2  atomic.Bool
		releaseSlow       = make(chan struct{})
	)
	mockProv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodyStr := string(raw)

		var req struct {
			Tools    []struct{ Function struct{ Name string } } `json:"tools"`
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &req)
		toolNames := make(map[string]bool)
		for _, td := range req.Tools {
			toolNames[td.Function.Name] = true
		}

		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(bodyStr, "SLOW_ASYNC_TASK") {
			select {
			case <-releaseSlow:
			case <-r.Context().Done():
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "slow async finished"}, "finish_reason": "stop"}},
				"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
			})
			return
		}
		if strings.Contains(bodyStr, "DEPTH2_LEAF") {
			if toolNames["task"] {
				childSawTaskAtD2.Store(true)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "depth2 leaf done"}, "finish_reason": "stop"}},
				"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
			})
			return
		}
		if strings.Contains(bodyStr, "INSPECT_READONLY") {
			if toolNames["write"] || toolNames["edit"] || toolNames["bash"] {
				childSawWriteTool.Store(true)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "inspected safely"}, "finish_reason": "stop"}},
				"usage":   map[string]any{"prompt_tokens": 15, "completion_tokens": 8},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "ok"}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
		})
	}))
	defer mockProv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:    "openai-compat",
			Kind:    "openai-compat",
			BaseURL: mockProv.URL,
			Model:   "qwen2.5-coder-32b",
			APIKey:  hostSecret,
		},
		ForceInProcessExecd: true,
		EnableTaskSubagents: true,
	})

	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-task-parent",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Profile:   domain.NativeProfileAssisted,
		Backstop:  security.NewSecretBackstop(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(context.Background()) }()

	// 1. Default read_only=true synchronous subagent executes with zero write/bash tools.
	syncRes, err := ns.RunTaskSubagent(context.Background(), nativeagent.TaskSubagentParams{
		Goal: "INSPECT_READONLY check readme.txt",
	})
	if err != nil || syncRes.Status != "completed" || !syncRes.ReadOnly || syncRes.Depth != 1 || syncRes.Output != "inspected safely" {
		t.Fatalf("unexpected sync read-only task result: %+v err=%v", syncRes, err)
	}
	if childSawWriteTool.Load() {
		t.Fatal("read-only task subagent unexpectedly exposed write/edit/bash tools")
	}

	// 2. Bounded concurrency cap (max_concurrent = 3): 4th concurrent async task MUST be rejected!
	var asyncIDs []string
	for i := 0; i < nativeagent.MaxTaskSubagentConcurrent; i++ {
		r, rerr := ns.RunTaskSubagent(context.Background(), nativeagent.TaskSubagentParams{
			Goal:  "SLOW_ASYNC_TASK work",
			Async: true,
		})
		if rerr != nil || r.Status != "running" {
			t.Fatalf("async spawn %d failed: %+v err=%v", i, r, rerr)
		}
		asyncIDs = append(asyncIDs, r.TaskID)
	}
	overCap, err := ns.RunTaskSubagent(context.Background(), nativeagent.TaskSubagentParams{
		Goal:  "SLOW_ASYNC_TASK fourth",
		Async: true,
	})
	if err != nil || overCap.Status != "rejected" || !strings.Contains(overCap.Error, "max_concurrent") {
		t.Fatalf("expected 4th concurrent task rejected, got %+v err=%v", overCap, err)
	}

	// Cancel first async task, release remaining 2, verify clean wait.
	cancelled, err := ns.RunTaskSubagent(context.Background(), nativeagent.TaskSubagentParams{
		Action: "cancel",
		TaskID: asyncIDs[0],
	})
	if err != nil || cancelled.Status != "cancelled" {
		t.Fatalf("expected cancelled status, got %+v err=%v", cancelled, err)
	}
	close(releaseSlow)
	for _, id := range asyncIDs[1:] {
		waited, werr := ns.RunTaskSubagent(context.Background(), nativeagent.TaskSubagentParams{
			Action: "wait",
			TaskID: id,
		})
		if werr != nil || waited.Status != "completed" {
			t.Fatalf("expected async task %s completed, got %+v err=%v", id, waited, werr)
		}
	}

	// 3. Hard depth cap (max_depth = 2): session opened at TaskDepth=2 MUST reject spawning depth 3!
	leafHarness := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:    "openai-compat",
			Kind:    "openai-compat",
			BaseURL: mockProv.URL,
			Model:   "qwen2.5-coder-32b",
			APIKey:  hostSecret,
		},
		ForceInProcessExecd: true,
		EnableTaskSubagents: true,
		TaskDepth:           nativeagent.MaxTaskSubagentDepth,
	})
	leafSess, err := leafHarness.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-task-leaf",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Profile:   domain.NativeProfileAssisted,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = leafSess.Close(context.Background()) }()

	// Leaf session at depth 2 must NOT expose task tool in provider request AND must reject RunTaskSubagent!
	if _, err := leafSess.RunTurn(context.Background(), harness.TurnInput{Prompt: "DEPTH2_LEAF check", Role: "user"}); err != nil {
		t.Fatal(err)
	}
	if childSawTaskAtD2.Load() {
		t.Fatal("depth-2 leaf session must not expose task tool")
	}
	depthBlocked, err := leafSess.RunTaskSubagent(context.Background(), nativeagent.TaskSubagentParams{
		Goal: "attempt depth 3 fork bomb",
	})
	if err != nil || depthBlocked.Status != "rejected" || !strings.Contains(depthBlocked.Error, "max_depth") {
		t.Fatalf("expected depth-2 spawn rejected, got %+v err=%v", depthBlocked, err)
	}

	// 4. Parent Close() cleanly tears down running async tasks without goroutine leaks.
	closeGate := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// net/http only notices a disconnect, and cancels r.Context, once the body is read.
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-closeGate:
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()
	defer close(closeGate)

	parentCancelHarness := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name: "openai-compat", Kind: "openai-compat", BaseURL: slowSrv.URL, Model: "qwen2.5-coder-32b", APIKey: hostSecret,
		},
		ForceInProcessExecd: true,
		EnableTaskSubagents: true,
	})
	parentSess, err := parentCancelHarness.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-task-close", Mode: domain.CraftTrustModeNativeLocal, WorkDir: workDir, Profile: domain.NativeProfileAssisted,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parentSess.RunTaskSubagent(context.Background(), nativeagent.TaskSubagentParams{
		Goal: "long task", Async: true,
	}); err != nil {
		t.Fatal(err)
	}
	doneClose := make(chan struct{})
	go func() {
		_ = parentSess.Close(context.Background())
		close(doneClose)
	}()
	select {
	case <-doneClose:
	case <-time.After(3 * time.Second):
		t.Fatal("parent Close() hung waiting for async subagent cancellation")
	}
}

func TestTaskSubagentForwardsOnPermissionToChildWriteTools(t *testing.T) {
	workDir := t.TempDir()
	var childTurn atomic.Int32
	mockProv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodyStr := string(raw)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(bodyStr, "CHILD_TRY_WRITE") && childTurn.Add(1) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-w1",
							"type": "function",
							"function": map[string]any{
								"name":      "write",
								"arguments": `{"path":"blocked.txt","content":"nope"}`,
							},
						}},
					},
					"finish_reason": "tool_calls",
				}},
				"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "finished after gate"}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
		})
	}))
	defer mockProv.Close()

	var writeGateCalled atomic.Int32
	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name: "openai-compat", Kind: "openai-compat", BaseURL: mockProv.URL, Model: "qwen2.5-coder-32b", APIKey: "k",
		},
		ForceInProcessExecd: true,
		EnableTaskSubagents: true,
	})
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-perm-parent",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Profile:   domain.NativeProfileAssisted,
		OnPermission: func(_ context.Context, req harness.PermissionRequest) (harness.PermissionDecision, error) {
			if req.Tool == "write" {
				writeGateCalled.Add(1)
				return harness.PermissionDecision{Allow: false, Reason: "denied in test"}, nil
			}
			return harness.PermissionDecision{Allow: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(context.Background()) }()

	readOnlyFalse := false
	res, err := ns.RunTaskSubagent(context.Background(), nativeagent.TaskSubagentParams{
		Goal:     "CHILD_TRY_WRITE attempt write",
		ReadOnly: &readOnlyFalse,
	})
	if err != nil || res.Status != "completed" {
		t.Fatalf("unexpected child task outcome: %+v err=%v", res, err)
	}
	if writeGateCalled.Load() != 1 {
		t.Fatalf("expected parent OnPermission to intercept child write tool exactly once, got %d", writeGateCalled.Load())
	}
	if _, statErr := os.Stat(filepath.Join(workDir, "blocked.txt")); !os.IsNotExist(statErr) {
		t.Fatal("denied child write unexpectedly wrote blocked.txt")
	}
}

func TestTaskSubagentCanaryLeakAbortsParentSession(t *testing.T) {
	workDir := t.TempDir()
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}

	mockProv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(raw), "TRIGGER_CHILD_LEAK") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "leaked " + canary.Token()}, "finish_reason": "stop"}},
				"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "ok"}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
		})
	}))
	defer mockProv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name: "openai-compat", Kind: "openai-compat", BaseURL: mockProv.URL, Model: "qwen2.5-coder-32b", APIKey: "k",
		},
		ForceInProcessExecd: true,
		EnableTaskSubagents: true,
	})
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-canary-parent",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Profile:   domain.NativeProfileAssisted,
		Backstop:  security.NewSecretBackstop(),
		Canary:    canary,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(context.Background()) }()

	_, err = ns.RunTaskSubagent(context.Background(), nativeagent.TaskSubagentParams{
		Goal: "TRIGGER_CHILD_LEAK",
	})
	if !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected child canary leak to propagate security.ErrCanaryLeak, got err=%v", err)
	}
	// After canary abort, subsequent sync or async spawns on the aborted parent MUST fail closed immediately!
	if _, err = ns.RunTaskSubagent(context.Background(), nativeagent.TaskSubagentParams{
		Goal: "benign follow-up after abort",
	}); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected subsequent spawn after canary abort to fail closed with ErrCanaryLeak, got err=%v", err)
	}

	// Async depth-2 grandchild canary leak MUST also propagate up through depth-1 to depth-0!
	var d1Called atomic.Int32
	var d1TimedOut atomic.Bool
	grandchildServed := make(chan struct{})
	var gcServedOnce sync.Once
	grandchildProv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		w.Header().Set("Content-Type", "application/json")
		// Match depth-2 exclusively (never depth-1's follow-up containing tool_calls args!).
		if !strings.Contains(body, "SPAWN_GRANDCHILD_ASYNC") && strings.Contains(body, "GRANDCHILD_ASYNC_LEAK") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "grandchild " + canary.Token()}, "finish_reason": "stop"}},
				"usage":   map[string]any{"prompt_tokens": 5, "completion_tokens": 5},
			})
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			gcServedOnce.Do(func() { close(grandchildServed) })
			return
		}
		if strings.Contains(body, "SPAWN_GRANDCHILD_ASYNC") && d1Called.Add(1) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-gc1",
							"type": "function",
							"function": map[string]any{
								"name":      "task",
								"arguments": `{"goal":"GRANDCHILD_ASYNC_LEAK","async":true}`,
							},
						}},
					},
					"finish_reason": "tool_calls",
				}},
				"usage": map[string]any{"prompt_tokens": 5, "completion_tokens": 5},
			})
			return
		}
		// Keep depth-1's second request open until depth-2's canary leak cancels depth-1
		// (never unblock early on grandchildServed, which races with depth-2 reading the response).
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-r.Context().Done():
			return
		case <-timer.C:
			d1TimedOut.Store(true)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "d1 finished"}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 5, "completion_tokens": 5},
		})
	}))
	defer grandchildProv.Close()

	gcHarness := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name: "openai-compat", Kind: "openai-compat", BaseURL: grandchildProv.URL, Model: "qwen2.5-coder-32b", APIKey: "k",
		},
		ForceInProcessExecd: true,
		EnableTaskSubagents: true,
	})
	gcRoot, err := gcHarness.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-canary-grandchild-root",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Profile:   domain.NativeProfileAssisted,
		Backstop:  security.NewSecretBackstop(),
		Canary:    canary,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gcRoot.Close(context.Background()) }()

	_, err = gcRoot.RunTaskSubagent(context.Background(), nativeagent.TaskSubagentParams{
		Goal: "SPAWN_GRANDCHILD_ASYNC",
	})
	if d1TimedOut.Load() {
		t.Fatal("depth-1 follow-up request timed out waiting for depth-2 canary leak cancellation")
	}
	if !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected async depth-2 grandchild canary leak to propagate security.ErrCanaryLeak to depth-0, got err=%v", err)
	}
	select {
	case <-grandchildServed:
	default:
		t.Fatal("expected async depth-2 grandchild to actually execute and trigger the leak")
	}
}

func TestTaskSubagentStopsBeforeNextRequestOnTokenBudget(t *testing.T) {
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "readme.txt"), []byte("budget test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	mockProv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Consume 45 tokens (> MaxTokens 40) and emit a tool call so the loop tries to take step 2.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-read-1",
							"type": "function",
							"function": map[string]any{
								"name":      "read",
								"arguments": `{"path":"readme.txt"}`,
							},
						}},
					},
					"finish_reason": "tool_calls",
				}},
				"usage": map[string]any{"prompt_tokens": 30, "completion_tokens": 15},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "should never run"}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 20, "completion_tokens": 10},
		})
	}))
	defer mockProv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name: "openai-compat", Kind: "openai-compat", BaseURL: mockProv.URL, Model: "qwen2.5-coder-32b", APIKey: "k",
		},
		ForceInProcessExecd: true,
		EnableTaskSubagents: true,
	})
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID: "craft-budget-parent", Mode: domain.CraftTrustModeNativeLocal, WorkDir: workDir, Profile: domain.NativeProfileAssisted,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(context.Background()) }()

	res, err := ns.RunTaskSubagent(context.Background(), nativeagent.TaskSubagentParams{
		Goal:      "Read readme repeatedly",
		MaxSteps:  8,
		MaxTokens: 40,
	})
	if err != nil {
		t.Fatalf("expected clean budget failure result without fatal error, got err=%v", err)
	}
	if res.Status != "failed" || !strings.Contains(res.Error, "token budget") {
		t.Fatalf("expected failed token budget status, got %+v", res)
	}
	if requests.Load() != 1 {
		t.Fatalf("expected subagent to stop BEFORE step 2 request (1 total), got %d requests", requests.Load())
	}
}

func TestNativeYAMLConfigActivatesTaskAndLSP(t *testing.T) {
	workDir := t.TempDir()
	markerPath := filepath.Join(t.TempDir(), "lsp-invoked")
	lspScript := filepath.Join(t.TempDir(), "mock-lsp.sh")
	scriptBody := "#!/bin/sh\n" +
		"echo invoked >> " + markerPath + "\n" +
		"exit 0\n"
	if err := os.WriteFile(lspScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}

	var sawTaskTool atomic.Bool
	var callNum atomic.Int32
	mockProv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Tools []struct{ Function struct{ Name string } } `json:"tools"`
		}
		_ = json.Unmarshal(raw, &req)
		for _, td := range req.Tools {
			if td.Function.Name == "task" {
				sawTaskTool.Store(true)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if callNum.Add(1) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-w1",
							"type": "function",
							"function": map[string]any{
								"name":      "write",
								"arguments": `{"path":"hello.txt","content":"hi"}`,
							},
						}},
					},
					"finish_reason": "tool_calls",
				}},
				"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "wrote hello"}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5},
		})
	}))
	defer mockProv.Close()

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	cfgYAML := "providers:\n" +
		"  compat:\n" +
		"    kind: openai-compat\n" +
		"    base_url: " + mockProv.URL + "\n" +
		"    allow_empty_key: true\n" +
		"native:\n" +
		"  enable_task_subagents: true\n" +
		"  lsp_servers:\n" +
		"    - language: text\n" +
		"      binary: " + lspScript + "\n" +
		"      extensions: [\".txt\"]\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ForceInProcessExecd: true,
	})
	ns, err := nh.OpenNative(context.Background(), harness.CraftOpenConfig{
		SessionID:          "craft-yaml-native",
		Mode:               domain.CraftTrustModeNativeLocal,
		WorkDir:            workDir,
		Profile:            domain.NativeProfileAssisted,
		Provider:           "compat",
		Model:              "qwen2.5-coder-32b",
		ProviderConfigPath: cfgPath,
	})
	if err != nil {
		t.Fatalf("OpenNative with oap.yaml native config: %v", err)
	}
	defer func() { _ = ns.Close(context.Background()) }()

	if _, err := ns.RunTurn(context.Background(), harness.TurnInput{Prompt: "write hello.txt", Role: "user"}); err != nil {
		t.Fatalf("RunTurn failed: %v", err)
	}
	if !sawTaskTool.Load() {
		t.Fatal("expected native.enable_task_subagents in oap.yaml to expose task tool")
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("expected native.lsp_servers in oap.yaml to invoke mock LSP script on edit: %v", err)
	}
}

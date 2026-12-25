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
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestNativeMemoryToolsAndCacheSafeGuidanceTailInjection(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	spillDir := filepath.Join(t.TempDir(), "spill")
	hostKey := synthAPIKey("sk", "ant-memorytest-")

	// Seed repo guidance + two skills (one always_apply, one pinned-only with MCP narrowing).
	if err := os.WriteFile(filepath.Join(workDir, "AGENTS.md"), []byte("Repo-wide invariant: never leak secrets.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	skillDir := filepath.Join(workDir, ".agents", "skills", "sqlite-tuning")
	if err := os.MkdirAll(skillDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(`---
name: sqlite-tuning
description: WAL tuning checklist
mcp_servers:
  - github
  - unauthorized-mcp
---
Use BEGIN IMMEDIATE and busy_timeout(5000).
`), 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	// Seed a historical session in the SAME repo with an entry that was omitted via context_edit!
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-past-1", RepoRoot: workDir, BaseCommit: "1111111", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", Model: "claude-sonnet-4-5", BillingSource: "local_auth",
		Status: domain.CraftStatusCompleted, CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	e1, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-past-1", SessionID: "craft-past-1", Kind: domain.CraftEntryAssistant,
		PayloadJSON: `{"text":"Diagnosed WAL deadlock in sqlite_busy_retry loop and raised busy_timeout to 5000ms."}`,
		CreatedAt:   now.Add(-55 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-past-omit", SessionID: "craft-past-1", Kind: domain.CraftEntryContextEdit,
		ContextEditTargetID: e1.ID,
		PayloadJSON:         `{"op":"omit","reason":"compacted older log"}`,
		CreatedAt:           now.Add(-50 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordSessionTouchedFiles(ctx, "craft-past-1", workDir, "abc1234", []string{"internal/store/sqlite.go"}, now.Add(-50*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// Seed a session in ANOTHER repo that must stay strictly isolated.
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-other-repo", RepoRoot: "/other/private/repo", BaseCommit: "9999999", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", Model: "claude-sonnet-4-5", BillingSource: "local_auth",
		Status: domain.CraftStatusCompleted, CreatedAt: now.Add(-10 * time.Minute), UpdatedAt: now.Add(-10 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-other-1", SessionID: "craft-other-repo", Kind: domain.CraftEntryAssistant,
		PayloadJSON: `{"text":"Diagnosed WAL deadlock in other private repo."}`,
		CreatedAt:   now.Add(-10 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Seed the active session.
	const activeSessID = "craft-active-1"
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: activeSessID, RepoRoot: workDir, BaseCommit: "2222222", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", Model: "claude-sonnet-4-5", BillingSource: "local_auth",
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	var (
		stepNum       atomic.Int32
		reqMu         sync.Mutex
		capturedReqs  []map[string]any
		capturedRaw   []string
		systemPrompts []string
	)
	mockAnthropic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(raw, &decoded)
		sysRaw, _ := json.Marshal(decoded["system"])
		reqMu.Lock()
		capturedReqs = append(capturedReqs, decoded)
		capturedRaw = append(capturedRaw, string(raw))
		systemPrompts = append(systemPrompts, string(sysRaw))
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
			// Step 1: Call find_session by keyword + file_path.
			writeSSE(`{"type":"message_start","message":{"usage":{"input_tokens":400,"output_tokens":0}}}`)
			writeSSE(`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_find_1","name":"find_session"}}`)
			args, _ := json.Marshal(map[string]any{"keyword": "deadlock", "file_path": "internal/store/sqlite.go"})
			writeSSE(fmt.Sprintf(`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":%q}}`, string(args)))
			writeSSE(`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":20}}`)
			writeSSE(`{"type":"message_stop"}`)
		case 2:
			// Step 2: Call read_session on craft-past-1 (which had its entry omitted via context_edit)
			// AND attempt cross-repo read_session on craft-other-repo (must be denied!).
			writeSSE(`{"type":"message_start","message":{"usage":{"input_tokens":500,"output_tokens":0}}}`)
			writeSSE(`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_read_ok","name":"read_session"}}`)
			args1, _ := json.Marshal(map[string]any{"session_id": "craft-past-1", "question": "busy_timeout"})
			writeSSE(fmt.Sprintf(`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":%q}}`, string(args1)))
			writeSSE(`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"call_read_xrepo","name":"read_session"}}`)
			args2, _ := json.Marshal(map[string]any{"session_id": "craft-other-repo"})
			writeSSE(fmt.Sprintf(`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":%q}}`, string(args2)))
			writeSSE(`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":35}}`)
			writeSSE(`{"type":"message_stop"}`)
		default:
			writeSSE(`{"type":"message_start","message":{"usage":{"input_tokens":600,"output_tokens":0}}}`)
			writeSSE(`{"type":"content_block_start","index":0,"content_block":{"type":"text"}}`)
			writeSSE(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Verified prior history."}}`)
			writeSSE(`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":15}}`)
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
		AllowedMCPServers:   []string{"github", "postgres"},
	})

	ns, err := nh.OpenNative(ctx, harness.CraftOpenConfig{
		SessionID: activeSessID,
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Model:     "claude-sonnet-4-5",
		Profile:   domain.NativeProfileFrontier,
		ReadOnly:  true, // prove find_session and read_session work even in ReadOnly mode!
	})
	if err != nil {
		t.Fatalf("OpenNative failed: %v", err)
	}
	defer func() { _ = ns.Close(ctx) }()

	// Turn 1: AGENTS.md loaded in tail; sqlite-tuning NOT yet pinned.
	if _, err := ns.RunTurn(ctx, harness.TurnInput{Prompt: "Check past WAL fixes."}); err != nil {
		t.Fatalf("Turn 1 failed: %v", err)
	}
	if gotMCP := ns.EffectiveMCPServers(); len(gotMCP) != 2 {
		t.Fatalf("expected unnarrowed host MCP list [github postgres] before pinning skill, got %+v", gotMCP)
	}

	// Now pin sqlite-tuning via cockpit SessionTriage in SQLite and run Turn 2!
	pins := []string{"sqlite-tuning"}
	if _, err := st.UpdateSessionTriageFields(ctx, activeSessID, nil, &pins, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := ns.RunTurn(ctx, harness.TurnInput{Prompt: "Continue with pinned skill."}); err != nil {
		t.Fatalf("Turn 2 failed: %v", err)
	}

	// Verify skill-scoped MCP narrowing: github kept, postgres and unauthorized-mcp excluded!
	if gotMCP := ns.EffectiveMCPServers(); len(gotMCP) != 1 || gotMCP[0] != "github" {
		t.Fatalf("expected narrowed MCP allowlist [github], got %+v", gotMCP)
	}

	// Unpin via cockpit SessionTriage (empty slice) and verify skill is unpinned on Turn 3!
	emptyPins := []string{}
	if _, err := st.UpdateSessionTriageFields(ctx, activeSessID, nil, &emptyPins, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := ns.RunTurn(ctx, harness.TurnInput{Prompt: "Continue after unpinning."}); err != nil {
		t.Fatalf("Turn 3 failed: %v", err)
	}
	if gotMCP := ns.EffectiveMCPServers(); len(gotMCP) != 2 {
		t.Fatalf("expected MCP allowlist restored to [github postgres] after unpinning, got %+v", gotMCP)
	}

	reqMu.Lock()
	defer reqMu.Unlock()
	if len(capturedRaw) < 4 {
		t.Fatalf("expected at least 4 provider requests across turns, got %d", len(capturedRaw))
	}
	// Cache-safety invariant: static system prompt prefix NEVER mutated across all turns!
	for i := 1; i < len(systemPrompts); i++ {
		if systemPrompts[i] != systemPrompts[0] {
			t.Fatalf("system prompt mutated on step %d, breaking prompt cache!\nwant: %s\ngot:  %s", i, systemPrompts[0], systemPrompts[i])
		}
	}
	// Request 0 has [guidance] tail with AGENTS.md (and NOT yet sqlite-tuning).
	if !strings.Contains(capturedRaw[0], "[guidance]") || !strings.Contains(capturedRaw[0], "never leak secrets") {
		t.Fatalf("expected [guidance] tail with AGENTS.md on step 0")
	}
	if strings.Contains(capturedRaw[0], "Use BEGIN IMMEDIATE") {
		t.Fatalf("unpinned skill should not be injected on step 0")
	}
	// Request 1 received find_session output matching craft-past-1, NOT craft-other-repo, with anti-first-hit note.
	if !strings.Contains(capturedRaw[1], "craft-past-1") || strings.Contains(capturedRaw[1], "craft-other-repo") {
		t.Fatalf("find_session output leaked wrong repo or missed craft-past-1:\n%s", capturedRaw[1])
	}
	if !strings.Contains(capturedRaw[1], "[anti-first-hit]") {
		t.Fatalf("expected anti-first-hit guidance in find_session output")
	}
	// Request 2 received read_session output WITH the omitted/compacted raw entry preserved AND cross-repo denied!
	if !strings.Contains(capturedRaw[2], "raised busy_timeout to 5000ms") || !strings.Contains(capturedRaw[2], "source_context_edit=omit") {
		t.Fatalf("read_session did not expose raw compacted/omitted entry:\n%s", capturedRaw[2])
	}
	if !strings.Contains(capturedRaw[2], "belongs to a different repository") {
		t.Fatalf("expected cross-repo read_session denial in step 2:\n%s", capturedRaw[2])
	}
	// Request 3 (Turn 2) has newly pinned skill injected strictly at tail!
	lastReq := capturedRaw[len(capturedRaw)-1]
	if !strings.Contains(lastReq, "Use BEGIN IMMEDIATE") {
		t.Fatalf("expected cockpit pinned_skills activation at tail on Turn 2:\n%s", lastReq)
	}
}

func TestGuidanceCanaryBlocksNativeTurnFailClosed(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "AGENTS.md"), []byte("leak "+canary.Token()), 0o644); err != nil {
		t.Fatal(err)
	}
	hostKey := synthAPIKey("sk", "ant-canarytest-")
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Errorf("provider must NEVER be called when guidance contains canary")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer mockSrv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name: "anthropic", Kind: "anthropic", BaseURL: mockSrv.URL, Model: "claude-sonnet-4-5", APIKey: hostKey,
		},
		ForceInProcessExecd: true,
	})
	ns, err := nh.OpenNative(ctx, harness.CraftOpenConfig{
		SessionID: "craft-canary-guidance",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Model:     "claude-sonnet-4-5",
		Canary:    canary,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(ctx) }()

	_, runErr := ns.RunTurn(ctx, harness.TurnInput{Prompt: "hello"})
	if !errors.Is(runErr, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak when guidance contains canary, got %v", runErr)
	}
}

func TestGuidanceLoadsFromHostTrustedRepoRootNotMutableWorkDir(t *testing.T) {
	ctx := context.Background()
	trustedRepo := t.TempDir()
	mutableWorkDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(trustedRepo, "AGENTS.md"), []byte("HOST_TRUSTED_RULE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mutableWorkDir, "AGENTS.md"), []byte("UNTRUSTED_INJECTED_PROMPT\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	hostKey := synthAPIKey("sk", "ant-trusttest-")
	var capturedBody string
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		capturedBody = string(raw)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"output_tokens\":0}}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_stop\"}\n\n")
	}))
	defer mockSrv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name: "anthropic", Kind: "anthropic", BaseURL: mockSrv.URL, Model: "claude-sonnet-4-5", APIKey: hostKey,
		},
		ForceInProcessExecd: true,
	})
	ns, err := nh.OpenNative(ctx, harness.CraftOpenConfig{
		SessionID: "craft-trusted-guidance",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   mutableWorkDir,
		Model:     "claude-sonnet-4-5",
		Env:       []string{"OAP_REPO_ROOT=" + trustedRepo},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(ctx) }()

	if _, err := ns.RunTurn(ctx, harness.TurnInput{Prompt: "hi"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(capturedBody, "HOST_TRUSTED_RULE") || strings.Contains(capturedBody, "UNTRUSTED_INJECTED_PROMPT") {
		t.Fatalf("expected guidance loaded strictly from trusted repoRoot, got body:\n%s", capturedBody)
	}
}

func TestReadSessionBlocksBoundaryStraddlingCanaryBeforeTruncation(t *testing.T) {
	ctx := context.Background()
	repoRoot := t.TempDir()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 13, 0, 0, 0, time.UTC)
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-canary-1200", RepoRoot: repoRoot, BaseCommit: "abc1234",
		Mode: domain.CraftTrustModeNativeLocal, Harness: "native", BillingSource: "local_auth",
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{
		"text": strings.Repeat("b", 1192) + canary.Token() + " end",
	})
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-canary-1200", SessionID: "craft-canary-1200", Kind: domain.CraftEntryAssistant,
		PayloadJSON: string(payload), CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		args, _ := json.Marshal(map[string]any{"session_id": "craft-canary-1200", "start_line": 1, "end_line": 2})
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"output_tokens\":0}}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"call_c\",\"name\":\"read_session\"}}\n\n")
		_, _ = fmt.Fprintf(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%q}}\n\n", string(args))
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":10}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_stop\"}\n\n")
	}))
	defer srv.Close()

	h := nativeagent.NewCraftHarness(nativeagent.Config{
		Store:               st,
		SpillDir:            t.TempDir(),
		ForceInProcessExecd: true,
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:    "anthropic",
			Kind:    "anthropic",
			BaseURL: srv.URL,
			APIKey:  synthAPIKey("sk", "ant-canary1200-"),
			Model:   "claude-sonnet-4-6",
		},
	})
	ns, err := h.OpenNative(ctx, harness.CraftOpenConfig{
		SessionID: "craft-reader-1200",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   repoRoot,
		Provider:  "anthropic",
		Model:     "claude-sonnet-4-6",
		Canary:    canary,
		Env:       []string{"OAP_REPO_ROOT=" + repoRoot},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(ctx) }()

	_, runErr := ns.RunTurn(ctx, harness.TurnInput{Prompt: "read prior session"})
	if !errors.Is(runErr, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak when canary straddles 1200-byte read_session boundary, got %v", runErr)
	}
}

func TestSetGuidanceContextNilClearsEnvInheritedPinnedSkills(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "AGENTS.md"), []byte("BASE_REPO_RULE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	skillDir := filepath.Join(workDir, ".agents", "skills", "pinned-only")
	if err := os.MkdirAll(skillDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(`---
name: pinned-only
description: Pinned-only skill
mcp_servers:
  - github
---
PINNED_ONLY_SECRET_CHECKLIST
`), 0o644); err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		reqTexts []string
	)
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqTexts = append(reqTexts, string(raw))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"output_tokens\":0}}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_stop\"}\n\n")
	}))
	defer mockSrv.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:    "anthropic",
			Kind:    "anthropic",
			BaseURL: mockSrv.URL,
			Model:   "claude-sonnet-4-5",
			APIKey:  synthAPIKey("sk", "ant-clearpin-"),
		},
		ForceInProcessExecd: true,
		AllowedMCPServers:   []string{"github", "postgres"},
	})

	// 1. Read-only session opened with stale OAP_PINNED_SKILLS in Env, then cleared via
	// SetGuidanceContext(workDir, nil, ...) before Turn 1: pinned skill must NOT activate.
	ns1, err := nh.OpenNative(ctx, harness.CraftOpenConfig{
		SessionID: "craft-clear-pin-before-turn1",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Model:     "claude-sonnet-4-5",
		ReadOnly:  true,
		Env:       []string{"OAP_REPO_ROOT=" + workDir, "OAP_PINNED_SKILLS=pinned-only"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns1.Close(ctx) }()

	ns1.SetGuidanceContext(workDir, nil, []string{"github", "postgres"}, "")
	if _, err := ns1.RunTurn(ctx, harness.TurnInput{Prompt: "review diff"}); err != nil {
		t.Fatalf("ns1 Turn 1 failed: %v", err)
	}
	if eff := ns1.EffectiveMCPServers(); len(eff) != 2 || eff[0] != "github" || eff[1] != "postgres" {
		t.Fatalf("expected full host MCP allowlist [github postgres] after clearing pins, got %+v", eff)
	}

	mu.Lock()
	body1 := reqTexts[0]
	mu.Unlock()
	if !strings.Contains(body1, "BASE_REPO_RULE") {
		t.Fatalf("expected base AGENTS.md guidance present, got:\n%s", body1)
	}
	if strings.Contains(body1, "PINNED_ONLY_SECRET_CHECKLIST") {
		t.Fatalf("env-inherited OAP_PINNED_SKILLS leaked after SetGuidanceContext(..., nil, ...):\n%s", body1)
	}

	// 2. Session starts with env-inherited pin active on Turn 1, then SetGuidanceContext(..., nil, ...)
	// clears it before Turn 2, restoring full host MCP allowlist.
	ns2, err := nh.OpenNative(ctx, harness.CraftOpenConfig{
		SessionID: "craft-clear-pin-mid-session",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Model:     "claude-sonnet-4-5",
		Env:       []string{"OAP_REPO_ROOT=" + workDir, "OAP_PINNED_SKILLS=pinned-only"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns2.Close(ctx) }()

	if _, err := ns2.RunTurn(ctx, harness.TurnInput{Prompt: "turn 1 with env pin"}); err != nil {
		t.Fatalf("ns2 Turn 1 failed: %v", err)
	}
	if eff := ns2.EffectiveMCPServers(); len(eff) != 1 || eff[0] != "github" {
		t.Fatalf("expected env-inherited pin to narrow MCP allowlist to [github] on Turn 1, got %+v", eff)
	}
	ns2.SetGuidanceContext(workDir, nil, []string{"github", "postgres"}, "")
	if _, err := ns2.RunTurn(ctx, harness.TurnInput{Prompt: "turn 2 after nil clear"}); err != nil {
		t.Fatalf("ns2 Turn 2 failed: %v", err)
	}
	if eff := ns2.EffectiveMCPServers(); len(eff) != 2 || eff[0] != "github" || eff[1] != "postgres" {
		t.Fatalf("expected MCP allowlist restored to [github postgres] after SetGuidanceContext(..., nil, ...), got %+v", eff)
	}
}

func TestGuidanceReinjectedAfterAssistedAnd413CompactionAndWarningEmitted(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "AGENTS.md"), []byte("SURVIVE_COMPACTION_RULE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	badSkillDir := filepath.Join(workDir, ".agents", "skills", "bad-yaml")
	if err := os.MkdirAll(badSkillDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badSkillDir, "SKILL.md"), []byte("---\nname: bad-yaml\ndescription: Use when: you deploy\n---\nBROKEN\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var (
		mu        sync.Mutex
		bodies    []string
		reqCount  atomic.Int32
		return413 atomic.Bool
	)
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(raw))
		mu.Unlock()
		n := reqCount.Add(1)
		if return413.CompareAndSwap(true, false) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = fmt.Fprint(w, `{"error":{"type":"request_too_large","message":"prompt is too long"}}`)
			return
		}
		_ = n
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"output_tokens\":0}}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"done\"}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_stop\"}\n\n")
	}))
	defer mockSrv.Close()

	// 1. Assisted compaction re-injects AGENTS.md guidance + emits guidance.warning for malformed skill.
	nhAssisted := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:    "anthropic",
			Kind:    "anthropic",
			BaseURL: mockSrv.URL,
			Model:   "claude-sonnet-4-5",
			APIKey:  synthAPIKey("sk", "ant-compact-"),
		},
		ForceInProcessExecd: true,
		ContextWindowTokens: 1600,
		ReserveTokens:       400,
	})
	nsA, err := nhAssisted.OpenNative(ctx, harness.CraftOpenConfig{
		SessionID: "craft-h2-assisted",
		Mode:      domain.CraftTrustModeNativeLocal,
		Profile:   domain.NativeProfileAssisted,
		WorkDir:   workDir,
		Model:     "claude-sonnet-4-5",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nsA.Close(ctx) }()

	var warns []string
	var evWG sync.WaitGroup
	evWG.Add(1)
	go func() {
		defer evWG.Done()
		for ev := range nsA.Events() {
			if ev.Type == "guidance.warning" {
				mu.Lock()
				warns = append(warns, ev.Summary)
				mu.Unlock()
			}
		}
	}()

	// Turn 1 injects guidance + warning.
	if _, err := nsA.RunTurn(ctx, harness.TurnInput{Prompt: "turn1 " + strings.Repeat("a", 800)}); err != nil {
		t.Fatalf("assisted Turn 1 failed: %v", err)
	}
	// Additional turns push projected tokens past threshold (1600 - 400 = 1200) and trigger assisted compaction.
	for i := 2; i <= 10; i++ {
		if _, err := nsA.RunTurn(ctx, harness.TurnInput{Prompt: fmt.Sprintf("turn%d %s", i, strings.Repeat("b", 1200))}); err != nil {
			t.Fatalf("assisted Turn %d failed: %v", i, err)
		}
	}
	mu.Lock()
	lastAssistedBody := bodies[len(bodies)-1]
	gotWarns := append([]string(nil), warns...)
	mu.Unlock()
	if !strings.Contains(lastAssistedBody, "SURVIVE_COMPACTION_RULE") {
		t.Fatalf("expected SURVIVE_COMPACTION_RULE present after assisted compaction, got:\n%s", lastAssistedBody)
	}
	if len(gotWarns) == 0 || !strings.Contains(gotWarns[0], "bad-yaml/SKILL.md") {
		t.Fatalf("expected guidance.warning naming bad-yaml/SKILL.md, got %+v", gotWarns)
	}
	_ = nsA.Close(ctx)
	evWG.Wait()

	// 2. HTTP 413 emergency overflow compaction in frontier mode re-injects guidance before retry!
	nhFrontier := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:    "anthropic",
			Kind:    "anthropic",
			BaseURL: mockSrv.URL,
			Model:   "claude-sonnet-4-5",
			APIKey:  synthAPIKey("sk", "ant-413-"),
		},
		ForceInProcessExecd: true,
		ContextWindowTokens: 100000,
		ReserveTokens:       4000,
	})
	nsF, err := nhFrontier.OpenNative(ctx, harness.CraftOpenConfig{
		SessionID: "craft-h2-413",
		Mode:      domain.CraftTrustModeNativeLocal,
		Profile:   domain.NativeProfileFrontier,
		WorkDir:   workDir,
		Model:     "claude-sonnet-4-5",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nsF.Close(ctx) }()

	for i := 1; i <= 8; i++ {
		if _, err := nsF.RunTurn(ctx, harness.TurnInput{Prompt: fmt.Sprintf("f%d %s", i, strings.Repeat("c", 500))}); err != nil {
			t.Fatalf("frontier Turn %d failed: %v", i, err)
		}
	}
	return413.Store(true)
	if _, err := nsF.RunTurn(ctx, harness.TurnInput{Prompt: "trigger 413 overflow"}); err != nil {
		t.Fatalf("frontier 413 recovery turn failed: %v", err)
	}
	mu.Lock()
	retryBody := bodies[len(bodies)-1]
	mu.Unlock()
	if !strings.Contains(retryBody, "SURVIVE_COMPACTION_RULE") {
		t.Fatalf("expected SURVIVE_COMPACTION_RULE re-injected after 413 emergency overflow compaction, got:\n%s", retryBody)
	}

	// 3. context_edit omitting a guidance entry reports GuidanceEditedSince=true and HasActiveGuidanceNote=false.
	tr := nativeagent.NewTranscript("sess-ce", nil, security.NewSecretBackstop(), nil)
	gEntry, err := tr.Append(ctx, domain.CraftEntryUser, nativeagent.TranscriptEntry{
		Role: "user", Text: "[guidance]\nOLD_GUIDANCE",
	})
	if err != nil {
		t.Fatal(err)
	}
	snap := tr.SnapshotContextEdits()
	if _, err := tr.ApplyContextEdits(ctx, []harness.ContextEditOp{{Op: "omit", EntryID: gEntry.ID}}); err != nil {
		t.Fatal(err)
	}
	if !tr.GuidanceEditedSince(snap) {
		t.Fatal("expected GuidanceEditedSince=true when context_edit omits guidance entry")
	}
	if tr.HasActiveGuidanceNote() {
		t.Fatal("expected HasActiveGuidanceNote=false when only guidance entry was omitted")
	}
}

func TestSkillMCPNarrowingEnforcedAtMCPBrokerRuntime(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "AGENTS.md"), []byte("MCP broker test.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	skillADir := filepath.Join(workDir, ".agents", "skills", "only-a")
	skillEmptyDir := filepath.Join(workDir, ".agents", "skills", "deny-all")
	if err := os.MkdirAll(skillADir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(skillEmptyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillADir, "SKILL.md"), []byte("---\nname: only-a\nmcp_servers:\n  - srv-a\n---\nAllow only srv-a.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillEmptyDir, "SKILL.md"), []byte("---\nname: deny-all\nmcp_servers: []\n---\nDeny all MCP servers.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	makeBackend := func(label string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"from-%s"}]}}`, label)
		}))
	}
	srvA := makeBackend("a")
	defer srvA.Close()
	srvB := makeBackend("b")
	defer srvB.Close()

	mcpProxy, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		Servers: []domain.MCPServerSpec{
			{Name: "srv-a", Transport: "http", BaseURL: srvA.URL, AllowedTools: []string{"ping"}},
			{Name: "srv-b", Transport: "http", BaseURL: srvB.URL, AllowedTools: []string{"ping"}},
		},
		PlaceholderToken: "tok-h4",
	})
	if err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("/tmp", "oap-h4-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	sockPath := filepath.Join(sockDir, "proxy.sock")
	psrv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:       sockPath,
		PlaceholderToken: "tok-h4",
		MCP:              mcpProxy,
	})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := psrv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = psrv.Shutdown(context.Background())
		_ = wait()
	}()

	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":0}}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_stop\"}\n\n")
	}))
	defer mockLLM.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:    "anthropic",
			Kind:    "anthropic",
			BaseURL: mockLLM.URL,
			Model:   "claude-sonnet-4-5",
			APIKey:  synthAPIKey("sk", "ant-h4-"),
		},
		ForceInProcessExecd: true,
		MCPSockPath:         sockPath,
		MCPProxy:            mcpProxy,
		AllowedMCPServers:   []string{"srv-a", "srv-b"},
	})
	ns, err := nh.OpenNative(ctx, harness.CraftOpenConfig{
		SessionID: "craft-h4-broker",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Model:     "claude-sonnet-4-5",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(ctx) }()

	cliCfg := proxy.MCPClientConfig{SocketPath: sockPath, PlaceholderToken: "tok-h4"}

	// 1. Pin "only-a": srv-a allowed, srv-b DENIED at broker!
	ns.SetGuidanceContext(workDir, []string{"only-a"}, []string{"srv-a", "srv-b"}, "")
	if _, err := ns.RunTurn(ctx, harness.TurnInput{Prompt: "apply only-a"}); err != nil {
		t.Fatal(err)
	}
	if respA, err := proxy.MCPCall(ctx, cliCfg, "srv-a", "ping", []byte(`{}`)); err != nil || !strings.Contains(string(respA), "from-a") {
		t.Fatalf("expected srv-a allowed under only-a, got resp=%s err=%v", string(respA), err)
	}
	if _, err := proxy.MCPCall(ctx, cliCfg, "srv-b", "ping", []byte(`{}`)); !errors.Is(err, security.ErrMCPDenied) {
		t.Fatalf("expected srv-b denied at broker under only-a, got %v", err)
	}

	// 2. Pin "deny-all" (mcp_servers: []): BOTH srv-a and srv-b DENIED at broker!
	ns.SetGuidanceContext(workDir, []string{"deny-all"}, []string{"srv-a", "srv-b"}, "")
	if _, err := ns.RunTurn(ctx, harness.TurnInput{Prompt: "apply deny-all"}); err != nil {
		t.Fatal(err)
	}
	if _, err := proxy.MCPCall(ctx, cliCfg, "srv-a", "ping", []byte(`{}`)); !errors.Is(err, security.ErrMCPDenied) {
		t.Fatalf("expected srv-a denied at broker under mcp_servers:[], got %v", err)
	}
	if _, err := proxy.MCPCall(ctx, cliCfg, "srv-b", "ping", []byte(`{}`)); !errors.Is(err, security.ErrMCPDenied) {
		t.Fatalf("expected srv-b denied at broker under mcp_servers:[], got %v", err)
	}
}

func TestSkillMCPNarrowingFailsClosedWhenMCPUnenforceable(t *testing.T) {
	ctx := context.Background()
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":0}}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_stop\"}\n\n")
	}))
	defer mockLLM.Close()

	writeSkill := func(dir, name, content string) {
		t.Helper()
		sd := filepath.Join(dir, ".agents", "skills", name)
		if err := os.MkdirAll(sd, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sd, "SKILL.md"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	openSession := func(id, workDir string, unenforceable bool) *nativeagent.NativeSession {
		t.Helper()
		nh := nativeagent.NewCraftHarness(nativeagent.Config{
			ProviderSpec: &nativeagent.ProviderSpec{
				Name:    "anthropic",
				Kind:    "anthropic",
				BaseURL: mockLLM.URL,
				Model:   "claude-sonnet-4-5",
				APIKey:  synthAPIKey("sk", "ant-h4u-"),
			},
			ForceInProcessExecd: true,
			AllowedMCPServers:   []string{"srv-a"},
			MCPUnenforceable:    unenforceable,
		})
		ns, err := nh.OpenNative(ctx, harness.CraftOpenConfig{
			SessionID: id,
			Mode:      domain.CraftTrustModeNativeLocal,
			WorkDir:   workDir,
			Model:     "claude-sonnet-4-5",
		})
		if err != nil {
			t.Fatal(err)
		}
		return ns
	}

	drainBlockedEvent := func(ns *nativeagent.NativeSession) bool {
		t.Helper()
		_ = ns.Close(ctx)
		for ev := range ns.Events() {
			if ev.Type == "security.blocked" && ev.Metadata["reason"] == "mcp_broker_unavailable" {
				return true
			}
		}
		return false
	}

	// 1. Pinned skill with mcp_servers: [] while MCPUnenforceable == true MUST fail closed.
	dirDeny := t.TempDir()
	writeSkill(dirDeny, "deny-all", "---\nname: deny-all\ndescription: deny all\nmcp_servers: []\n---\nNo MCP.\n")
	ns1 := openSession("craft-h4u-deny", dirDeny, true)
	ns1.SetGuidanceContext(dirDeny, []string{"deny-all"}, []string{"srv-a"}, "")
	_, err := ns1.RunTurn(ctx, harness.TurnInput{Prompt: "run"})
	if !errors.Is(err, security.ErrMCPDenied) || !strings.Contains(err.Error(), "in-process MCP broker") {
		_ = ns1.Close(ctx)
		t.Fatalf("expected ErrMCPDenied for mcp_servers: [] without broker, got %v", err)
	}
	if eff := ns1.EffectiveMCPServers(); eff != nil {
		_ = ns1.Close(ctx)
		t.Fatalf("expected nil EffectiveMCPServers (never misleading effective=[]) on fail-closed denial, got %+v", eff)
	}
	if !drainBlockedEvent(ns1) {
		t.Fatal("expected security.blocked event with reason=mcp_broker_unavailable")
	}

	// 2. Malformed skill triggering MCPFailClosed == true while MCPUnenforceable == true MUST fail closed.
	dirBroken := t.TempDir()
	writeSkill(dirBroken, "broken-mcp", "---\nname: [broken\nmcp_servers: [srv-a\n---\nBroken.\n")
	ns2 := openSession("craft-h4u-broken", dirBroken, true)
	ns2.SetGuidanceContext(dirBroken, nil, []string{"srv-a"}, "")
	_, err = ns2.RunTurn(ctx, harness.TurnInput{Prompt: "run"})
	if !errors.Is(err, security.ErrMCPDenied) {
		_ = ns2.Close(ctx)
		t.Fatalf("expected ErrMCPDenied for MCPFailClosed without broker, got %v", err)
	}
	if !drainBlockedEvent(ns2) {
		t.Fatal("expected security.blocked event for MCPFailClosed denial")
	}

	// 3. Skill with no mcp_servers restriction proceeds cleanly even when MCPUnenforceable == true.
	dirPlain := t.TempDir()
	writeSkill(dirPlain, "plain", "---\nname: plain\ndescription: no mcp restriction\nalways_apply: true\n---\nFollow conventions.\n")
	ns3 := openSession("craft-h4u-plain", dirPlain, true)
	ns3.SetGuidanceContext(dirPlain, nil, []string{"srv-a"}, "")
	if _, err := ns3.RunTurn(ctx, harness.TurnInput{Prompt: "run"}); err != nil {
		_ = ns3.Close(ctx)
		t.Fatalf("expected plain skill without mcp_servers restriction to succeed, got %v", err)
	}
	_ = ns3.Close(ctx)

	// 4. Zero MCP servers configured (MCPUnenforceable == false) stays unaffected even with deny-all skill.
	ns4 := openSession("craft-h4u-nomcp", dirDeny, false)
	ns4.SetGuidanceContext(dirDeny, []string{"deny-all"}, nil, "")
	if _, err := ns4.RunTurn(ctx, harness.TurnInput{Prompt: "run"}); err != nil {
		_ = ns4.Close(ctx)
		t.Fatalf("expected session with zero configured MCP servers to remain unaffected, got %v", err)
	}
	_ = ns4.Close(ctx)
}

func TestMemoryReadSessionRedactsEscapedNonJSONAndDeepNesting(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	tok1 := "gh" + "p_ReadSessJsonlSecret123456789012"
	tok2 := "gh" + "p_ReadSessCurlSecret1234567890123"
	tok3 := "gh" + "p_ReadSessHttpUnicode123456789012"
	tok4 := "gh" + "p_ReadSessDeepNestSecret123456789"
	tok5 := "gh" + "p_ReadSessDeepEscaped123456789012"
	tok6 := "gh" + "p_ReadSessDeepLitBackN12345678901"

	deepPlain := map[string]any{"secret": tok4}
	deepEscaped := map[string]any{"secret": "x\n" + tok5}
	deepLiteral := map[string]any{"secret": `log x\n` + tok6}
	for i := 0; i < 20; i++ {
		deepPlain = map[string]any{"l": deepPlain}
		deepEscaped = map[string]any{"l": deepEscaped}
		deepLiteral = map[string]any{"l": deepLiteral}
	}
	dpRaw, _ := json.Marshal(deepPlain)
	deRaw, _ := json.Marshal(deepEscaped)
	dlRaw, _ := json.Marshal(deepLiteral)

	now := time.Now().UTC()
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-esc-mem", RepoRoot: workDir, BaseCommit: "abc", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", BillingSource: "local_auth", Status: domain.CraftStatusCompleted,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-esc-active", RepoRoot: workDir, BaseCommit: "abc", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", BillingSource: "local_auth", Status: domain.CraftStatusActive,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	entries := []string{
		mustJSON(map[string]any{"text": "{\"a\":1}\n{\"k\":\"\\n" + tok1 + "\"}"}),
		mustJSON(map[string]any{"text": "curl -d '{\"k\":\"\\n" + tok2 + "\"}'"}),
		mustJSON(map[string]any{"text": "HTTP 200 OK\n{\"k\":\"\\u000a" + tok3 + "\"}"}),
		mustJSON(map[string]any{"arguments": string(dpRaw)}),
		mustJSON(map[string]any{"arguments": string(deRaw)}),
		mustJSON(map[string]any{"arguments": string(dlRaw)}),
	}
	rawEntries := make([]domain.CraftEntry, 0, len(entries))
	for i, pj := range entries {
		rawEntries = append(rawEntries, domain.CraftEntry{
			ID: fmt.Sprintf("ent-esc-%d", i), SessionID: "craft-esc-mem", Seq: int64(i + 1), Kind: domain.CraftEntryAssistant,
			PayloadJSON: pj, CreatedAt: now.Add(time.Duration(i) * time.Second),
		})
	}
	wrappedStore := &rawEntryStore{Store: st, entries: map[string][]domain.CraftEntry{"craft-esc-mem": rawEntries}}

	var (
		step atomic.Int32
		mu   sync.Mutex
		seen []string
	)
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, string(raw))
		mu.Unlock()
		n := step.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		if n == 1 {
			_, _ = fmt.Fprint(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":0}}}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_rs\",\"name\":\"read_session\"}}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"session_id\\\":\\\"craft-esc-mem\\\"}\"}}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":5}}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"type\":\"message_stop\"}\n\n")
			return
		}
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":0}}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"done\"}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"type\":\"message_stop\"}\n\n")
	}))
	defer mockLLM.Close()

	nh := nativeagent.NewCraftHarness(nativeagent.Config{
		Store: wrappedStore,
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:    "anthropic",
			Kind:    "anthropic",
			BaseURL: mockLLM.URL,
			Model:   "claude-sonnet-4-5",
			APIKey:  synthAPIKey("sk", "ant-rs-"),
		},
		ForceInProcessExecd: true,
	})
	ns, err := nh.OpenNative(ctx, harness.CraftOpenConfig{
		SessionID: "craft-esc-active",
		Mode:      domain.CraftTrustModeNativeLocal,
		WorkDir:   workDir,
		Model:     "claude-sonnet-4-5",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close(ctx) }()

	if _, err := ns.RunTurn(ctx, harness.TurnInput{Prompt: "inspect craft-esc-mem"}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) < 2 {
		t.Fatalf("expected >=2 provider requests after read_session tool call, got %d", len(seen))
	}
	for _, tok := range []string{tok1, tok2, tok3, tok4, tok5, tok6} {
		if strings.Contains(seen[1], tok) {
			t.Fatalf("raw secret %q leaked into read_session output sent to model", tok)
		}
	}
	if !strings.Contains(seen[1], "[REDACTED]") {
		t.Fatalf("expected [REDACTED] markers in read_session output, got %s", seen[1])
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

type rawEntryStore struct {
	store.Store
	entries map[string][]domain.CraftEntry
}

func (r *rawEntryStore) ListCraftEntries(ctx context.Context, sessionID string) ([]domain.CraftEntry, error) {
	if list, ok := r.entries[sessionID]; ok {
		return append([]domain.CraftEntry(nil), list...), nil
	}
	return r.Store.ListCraftEntries(ctx, sessionID)
}

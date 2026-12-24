package craft

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type controlTestHarness struct {
	name      string
	onOpen    func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error)
	openedCfg harness.CraftOpenConfig
	mu        sync.Mutex
}

func (h *controlTestHarness) Name() string { return h.name }
func (h *controlTestHarness) Detect(_ context.Context) (harness.HarnessInfo, error) {
	return harness.HarnessInfo{Name: h.name, Available: true, SupportsResume: true, SupportsInterrupt: true}, nil
}
func (h *controlTestHarness) Open(_ context.Context, cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
	h.mu.Lock()
	h.openedCfg = cfg
	h.mu.Unlock()
	return h.onOpen(cfg)
}

type controlTestHandle struct {
	nativeID    string
	evCh        chan domain.Event
	runTurnFn   func(ctx context.Context, input harness.TurnInput) (harness.TurnResult, error)
	interruptFn func(ctx context.Context) error
	closeOnce   sync.Once
}

func newControlTestHandle(runTurnFn func(ctx context.Context, input harness.TurnInput) (harness.TurnResult, error)) *controlTestHandle {
	return &controlTestHandle{
		nativeID:  "nat-test-1",
		evCh:      make(chan domain.Event, 8),
		runTurnFn: runTurnFn,
	}
}

func (h *controlTestHandle) NativeSessionID() string { return h.nativeID }
func (h *controlTestHandle) RunTurn(ctx context.Context, input harness.TurnInput) (harness.TurnResult, error) {
	return h.runTurnFn(ctx, input)
}
func (h *controlTestHandle) Steer(_ context.Context, _ string) error { return nil }
func (h *controlTestHandle) Queue(_ context.Context, _ string) error { return nil }
func (h *controlTestHandle) Interrupt(ctx context.Context) error {
	if h.interruptFn != nil {
		return h.interruptFn(ctx)
	}
	return nil
}
func (h *controlTestHandle) Events() <-chan domain.Event { return h.evCh }
func (h *controlTestHandle) Close(_ context.Context) error {
	h.closeOnce.Do(func() { close(h.evCh) })
	return nil
}

func initCraftTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=Craft Test",
			"GIT_AUTHOR_EMAIL=craft@example.com",
			"GIT_COMMITTER_NAME=Craft Test",
			"GIT_COMMITTER_EMAIL=craft@example.com",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "initial")
	return dir
}

// TestFinding4PlanModeDeniesMutationsAndPermitsReadOnlyInspection proves that Plan mode
// denies mutating tool permission requests with explicit read-only reason while permitting
// read-only inspection and injecting explicit Plan mode instructions into the turn context.
func TestFinding4PlanModeDeniesMutationsAndPermitsReadOnlyInspection(t *testing.T) {
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	repoDir := initCraftTestRepo(t)
	var (
		capturedPrompt string
		readDec        harness.PermissionDecision
		gitStatusDec   harness.PermissionDecision
		writeDec       harness.PermissionDecision
		editDec        harness.PermissionDecision
		mutShellDec    harness.PermissionDecision
	)

	mockH := &controlTestHarness{
		name: "claude",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			return newControlTestHandle(func(ctx context.Context, input harness.TurnInput) (harness.TurnResult, error) {
				capturedPrompt = input.Prompt
				readDec, _ = cfg.OnPermission(ctx, harness.PermissionRequest{Tool: "read_file", Action: "read", Path: "README.md"})
				gitStatusDec, _ = cfg.OnPermission(ctx, harness.PermissionRequest{Tool: "bash", Command: "git status"})
				writeDec, _ = cfg.OnPermission(ctx, harness.PermissionRequest{Tool: "write_file", Action: "write", Path: "README.md"})
				editDec, _ = cfg.OnPermission(ctx, harness.PermissionRequest{Tool: "edit_file", Action: "edit", Path: "README.md"})
				mutShellDec, _ = cfg.OnPermission(ctx, harness.PermissionRequest{Tool: "bash", Command: "echo pwn > README.md"})
				return harness.TurnResult{AssistantText: "Plan produced", StopReason: "end_turn"}, nil
			}), nil
		},
	}
	reg := harness.NewCraftRegistry()
	if err := reg.Register(mockH); err != nil {
		t.Fatal(err)
	}

	eng := &Engine{
		Store:     st,
		Harnesses: reg,
		StateDir:  t.TempDir(),
	}
	out, err := eng.Start(context.Background(), StartRequest{
		RepoDir:         repoDir,
		Goal:            "Draft architecture plan",
		Mode:            domain.CraftTrustModeNativeLocal,
		HarnessName:     "claude",
		SkipVerify:      true,
		InteractionMode: domain.InteractionModePlan,
	})
	if err != nil {
		t.Fatalf("Start in plan mode failed: %v", err)
	}
	if out.InteractionMode != domain.InteractionModePlan {
		t.Fatalf("expected InteractionMode=plan, got %q", out.InteractionMode)
	}
	if !strings.Contains(capturedPrompt, "PLAN MODE — READ-ONLY") {
		t.Fatalf("expected Plan read-only preamble injected in turn context, got %q", capturedPrompt)
	}
	if !readDec.Allow {
		t.Fatalf("expected read_file to be permitted in Plan mode, got %+v", readDec)
	}
	if !gitStatusDec.Allow {
		t.Fatalf("expected read-only `git status` to be permitted in Plan mode, got %+v", gitStatusDec)
	}
	for name, dec := range map[string]harness.PermissionDecision{
		"write_file":     writeDec,
		"edit_file":      editDec,
		"mutating_shell": mutShellDec,
	} {
		if dec.Allow || dec.Reason != planModePermissionReason {
			t.Fatalf("expected %s denied with %q in Plan mode, got %+v", name, planModePermissionReason, dec)
		}
	}
}

// TestFinding4ResumeAppliesControlMetaConfig proves that craft.Engine.Resume resolves and
// applies stored control_meta updates for harness, model, effort, and interaction_mode.
func TestFinding4ResumeAppliesControlMetaConfig(t *testing.T) {
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	repoDir := initCraftTestRepo(t)
	var (
		codexOpened  bool
		codexCfg     harness.CraftOpenConfig
		codexPrompt  string
		writeBlocked harness.PermissionDecision
	)

	claudeH := &controlTestHarness{
		name: "claude",
		onOpen: func(_ harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			return newControlTestHandle(func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				return harness.TurnResult{AssistantText: "Initial turn", StopReason: "end_turn"}, nil
			}), nil
		},
	}
	codexH := &controlTestHarness{
		name: "codex",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			codexOpened = true
			codexCfg = cfg
			return newControlTestHandle(func(ctx context.Context, input harness.TurnInput) (harness.TurnResult, error) {
				codexPrompt = input.Prompt
				writeBlocked, _ = cfg.OnPermission(ctx, harness.PermissionRequest{Tool: "write_file", Action: "write", Path: "a.go"})
				return harness.TurnResult{AssistantText: "Resumed plan turn", StopReason: "end_turn"}, nil
			}), nil
		},
	}
	reg := harness.NewCraftRegistry()
	_ = reg.Register(claudeH)
	_ = reg.Register(codexH)

	eng := &Engine{
		Store:     st,
		Harnesses: reg,
		StateDir:  t.TempDir(),
	}
	startOut, err := eng.Start(context.Background(), StartRequest{
		RepoDir:     repoDir,
		Goal:        "Initial build task",
		Mode:        domain.CraftTrustModeNativeLocal,
		HarnessName: "claude",
		Model:       "claude-sonnet-4-6",
		SkipVerify:  true,
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// Persist cockpit control_meta update switching harness/model/effort/interaction_mode.
	metaRaw, _ := json.Marshal(map[string]any{
		"control_meta":     true,
		"interaction_mode": "plan",
		"harness":          "codex",
		"model":            "gpt-5-codex",
		"effort":           "xhigh",
		"text":             "Updated cockpit config",
	})
	if _, err := st.AppendCraftEntry(context.Background(), domain.CraftEntry{
		ID:          "ce-ctrl-meta-1",
		SessionID:   startOut.Session.ID,
		Kind:        domain.CraftEntryReview,
		PayloadJSON: string(metaRaw),
		CreatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	resOut, err := eng.Resume(context.Background(), ResumeRequest{
		SessionID:  startOut.Session.ID,
		Prompt:     "Continue with updated cockpit config",
		SkipVerify: true,
	})
	if err != nil {
		t.Fatalf("Resume failed: %v", err)
	}
	if !codexOpened {
		t.Fatal("expected Resume to switch to codex harness from control_meta")
	}
	if codexCfg.Model != "gpt-5-codex" || resOut.Session.Harness != "codex" || resOut.Session.Model != "gpt-5-codex" {
		t.Fatalf("expected resumed harness=codex model=gpt-5-codex, got cfg=%+v sess=%+v", codexCfg.Model, resOut.Session)
	}
	if resOut.Effort != "xhigh" || resOut.InteractionMode != domain.InteractionModePlan {
		t.Fatalf("expected effort=xhigh interaction_mode=plan, got effort=%q mode=%q", resOut.Effort, resOut.InteractionMode)
	}
	hasEffortEnv := false
	for _, kv := range codexCfg.Env {
		if kv == "OAP_EFFORT=xhigh" {
			hasEffortEnv = true
		}
	}
	if !hasEffortEnv {
		t.Fatalf("expected OAP_EFFORT=xhigh in resumed harness env, got %v", codexCfg.Env)
	}
	if !strings.Contains(codexPrompt, "PLAN MODE — READ-ONLY") {
		t.Fatalf("expected Plan preamble on resumed turn, got %q", codexPrompt)
	}
	if writeBlocked.Allow || writeBlocked.Reason != planModePermissionReason {
		t.Fatalf("expected mutating write denied in resumed Plan mode, got %+v", writeBlocked)
	}
}

// TestFinding5ActiveCraftEngineConsumesInterruptAndAcknowledges proves that an actively running
// Craft engine publishes a live heartbeat, consumes a pending interrupt_request entry, cancels
// the active turn + calls handle.Interrupt(), records interrupt_acknowledged, and clears heartbeat on exit.
func TestFinding5ActiveCraftEngineConsumesInterruptAndAcknowledges(t *testing.T) {
	origPoll := craftInterruptPollInterval
	origHB := craftEngineHeartbeatInterval
	craftInterruptPollInterval = 20 * time.Millisecond
	craftEngineHeartbeatInterval = 50 * time.Millisecond
	defer func() {
		craftInterruptPollInterval = origPoll
		craftEngineHeartbeatInterval = origHB
	}()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	repoDir := initCraftTestRepo(t)
	turnStarted := make(chan string, 1)
	var interruptCalled atomic.Bool

	mockH := &controlTestHarness{
		name: "claude",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			h := newControlTestHandle(func(ctx context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				select {
				case turnStarted <- cfg.SessionID:
				default:
				}
				<-ctx.Done()
				return harness.TurnResult{}, ctx.Err()
			})
			h.interruptFn = func(_ context.Context) error {
				interruptCalled.Store(true)
				return nil
			}
			return h, nil
		},
	}
	reg := harness.NewCraftRegistry()
	_ = reg.Register(mockH)

	eng := &Engine{
		Store:     st,
		Harnesses: reg,
		StateDir:  t.TempDir(),
	}

	type startRes struct {
		out RunOutcome
		err error
	}
	doneCh := make(chan startRes, 1)
	go func() {
		out, serr := eng.Start(context.Background(), StartRequest{
			RepoDir:     repoDir,
			Goal:        "Long running craft turn",
			Mode:        domain.CraftTrustModeNativeLocal,
			HarnessName: "claude",
			SkipVerify:  true,
		})
		doneCh <- startRes{out: out, err: serr}
	}()

	var sid string
	select {
	case sid = <-turnStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for craft turn to start")
	}

	// Verify live heartbeat is active in SQLite.
	live, err := st.IsCraftEngineActive(context.Background(), sid, time.Now().UTC().Add(-10*time.Second))
	if err != nil || !live {
		t.Fatalf("expected active craft engine heartbeat for %s, got live=%v err=%v", sid, live, err)
	}

	// Persist interrupt_request entry (matching POST /api/v1/sessions/{id}/interrupt).
	reqID := "int-test-req-1"
	reqRaw, _ := json.Marshal(map[string]any{
		"control_meta":      true,
		"interrupt_request": true,
		"request_id":        reqID,
		"requested_at":      time.Now().UTC().Format(time.RFC3339Nano),
		"status":            "interrupt_requested",
		"text":              "Interrupt requested",
	})
	if _, err := st.AppendCraftEntry(context.Background(), domain.CraftEntry{
		ID:          "ce-int-req-1",
		SessionID:   sid,
		Kind:        domain.CraftEntryReview,
		PayloadJSON: string(reqRaw),
		CreatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	var res startRes
	select {
	case res = <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("craft engine did not cancel turn after interrupt_request")
	}

	if res.out.Session.Status != domain.CraftStatusCancelled {
		t.Fatalf("expected cancelled session status after interrupt, got %q (err=%v)", res.out.Session.Status, res.err)
	}
	if !interruptCalled.Load() {
		t.Fatal("expected handle.Interrupt() to be called on interrupt_request")
	}

	// Verify interrupt_acknowledged persisted for reqID and heartbeat cleared after exit.
	entries, err := st.ListCraftEntries(context.Background(), sid)
	if err != nil {
		t.Fatal(err)
	}
	acked := false
	for _, e := range entries {
		gotID, _, isAck := parseInterruptEntry(e)
		if isAck && gotID == reqID {
			acked = true
			break
		}
	}
	if !acked {
		t.Fatalf("expected interrupt_acknowledged entry for %s in %+v", reqID, entries)
	}
	stillLive, err := st.IsCraftEngineActive(context.Background(), sid, time.Now().UTC().Add(-10*time.Second))
	if err != nil || stillLive {
		t.Fatalf("expected heartbeat cleared after exit, got stillLive=%v err=%v", stillLive, err)
	}
}

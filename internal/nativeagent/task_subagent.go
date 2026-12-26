package nativeagent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	// MaxTaskSubagentDepth is the hard recursion depth cap preventing fork bombs (0 -> 1 -> 2).
	MaxTaskSubagentDepth = 2
	// MaxTaskSubagentConcurrent caps concurrently running subagents across a session tree.
	MaxTaskSubagentConcurrent = 3

	defaultTaskSubagentMaxSteps  = 8
	maxTaskSubagentStepsCap      = 32
	defaultTaskSubagentMaxTokens = 32_000
	maxTaskSubagentTokensCap     = 128_000
	defaultTaskSubagentTimeout   = 60 * time.Second
	maxTaskSubagentTimeout       = 5 * time.Minute
	maxStoredAsyncTasks          = 64
)

var errTaskTokenBudgetExceeded = errors.New("subagent exceeded token budget")

// TaskSubagentParams configures one bounded host-managed Task subagent invocation.
type TaskSubagentParams struct {
	Action    string `json:"action,omitempty"` // spawn (default) | status | wait | cancel
	TaskID    string `json:"task_id,omitempty"`
	Goal      string `json:"goal,omitempty"`
	ReadOnly  *bool  `json:"read_only,omitempty"` // defaults to true
	Async     bool   `json:"async,omitempty"`
	MaxSteps  int    `json:"max_steps,omitempty"`
	MaxTokens int    `json:"max_tokens,omitempty"`
	TimeoutS  int    `json:"timeout_s,omitempty"`
}

// TaskSubagentResult summarizes the bounded outcome or status of a host-managed Task subagent.
type TaskSubagentResult struct {
	TaskID     string `json:"task_id"`
	Status     string `json:"status"` // completed | running | failed | cancelled | rejected
	ReadOnly   bool   `json:"read_only"`
	Depth      int    `json:"depth"`
	Output     string `json:"output,omitempty"`
	StepsUsed  int    `json:"steps_used,omitempty"`
	TokensUsed int64  `json:"tokens_used,omitempty"`
	Error      string `json:"error,omitempty"`
}

// TaskToolDef returns the deterministic static schema for the bounded host-managed task tool.
func TaskToolDef() ToolDef {
	return ToolDef{
		Name:        "task",
		Description: "Launch or inspect a bounded host-managed subagent (default read_only=true, hard max_depth=2, max_concurrent=3, bounded steps/tokens, zero credential exposure). Supports action=spawn|status|wait|cancel and async=true.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action": map[string]any{
					"type":        "string",
					"enum":        []string{"spawn", "status", "wait", "cancel"},
					"description": "Subagent lifecycle action (default: spawn).",
				},
				"task_id": map[string]any{
					"type":        "string",
					"description": "Async subagent task_id for status, wait, or cancel.",
				},
				"goal": map[string]any{
					"type":        "string",
					"description": "Scoped objective for the bounded subagent (required for spawn).",
				},
				"read_only": map[string]any{
					"type":        "boolean",
					"description": "Restrict subagent strictly to read-only inspection tools (default: true).",
				},
				"async": map[string]any{
					"type":        "boolean",
					"description": "Run subagent asynchronously and return task_id immediately.",
				},
				"max_steps": map[string]any{
					"type":        "integer",
					"description": "Maximum tool steps for this subagent (1..32, default 8).",
				},
				"max_tokens": map[string]any{
					"type":        "integer",
					"description": "Maximum total tokens for this subagent (default 32000, cap 128000).",
				},
				"timeout_s": map[string]any{
					"type":        "integer",
					"description": "Timeout in seconds for this subagent (default 60, cap 300).",
				},
			},
		},
	}
}

type asyncTaskHandle struct {
	mu     sync.Mutex
	res    TaskSubagentResult
	done   chan struct{}
	cancel context.CancelFunc
}

func (h *asyncTaskHandle) snapshot() TaskSubagentResult {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.res
}

func (h *asyncTaskHandle) finish(res TaskSubagentResult) {
	h.mu.Lock()
	h.res = res
	h.mu.Unlock()
	close(h.done)
}

// TaskSubagentManager owns bounded subagent recursion depth, shared concurrency limits,
// async handles, and clean parent-cancellation teardown for a NativeSession.
type TaskSubagentManager struct {
	parent   *NativeSession
	depth    int
	maxDepth int
	sem      chan struct{}

	mu     sync.Mutex
	closed bool
	tasks  map[string]*asyncTaskHandle
	wg     sync.WaitGroup
}

func newTaskSubagentManager(parent *NativeSession, depth int, sharedSem chan struct{}) *TaskSubagentManager {
	if depth < 0 {
		depth = 0
	}
	sem := sharedSem
	if sem == nil {
		sem = make(chan struct{}, MaxTaskSubagentConcurrent)
	}
	return &TaskSubagentManager{
		parent:   parent,
		depth:    depth,
		maxDepth: MaxTaskSubagentDepth,
		sem:      sem,
		tasks:    make(map[string]*asyncTaskHandle),
	}
}

// CancelAndWait cancels all active async subagents and waits for them to drain cleanly.
func (m *TaskSubagentManager) CancelAndWait() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.closed = true
	cancels := make([]context.CancelFunc, 0, len(m.tasks))
	for _, h := range m.tasks {
		if h.cancel != nil {
			cancels = append(cancels, h.cancel)
		}
	}
	m.mu.Unlock()
	for _, c := range cancels {
		c()
	}
	m.wg.Wait()
}

// RunTask executes or manages a bounded Task subagent under hard depth, concurrency,
// step, token, and credential-isolation invariants.
func (m *TaskSubagentManager) RunTask(ctx context.Context, params TaskSubagentParams) (TaskSubagentResult, error) {
	if m == nil || m.parent == nil {
		return TaskSubagentResult{Status: "rejected", Error: "task subagent manager is not enabled"}, nil
	}
	action := strings.ToLower(strings.TrimSpace(params.Action))
	if action == "" {
		action = "spawn"
	}

	switch action {
	case "status":
		res := m.taskStatus(params.TaskID)
		return res, m.parent.getCanaryAbort()
	case "wait":
		res := m.taskWait(ctx, params.TaskID)
		return res, m.parent.getCanaryAbort()
	case "cancel":
		res := m.taskCancel(params.TaskID)
		return res, m.parent.getCanaryAbort()
	case "spawn":
		return m.spawnTask(ctx, params)
	default:
		return TaskSubagentResult{Status: "rejected", Error: "unsupported task action"}, nil
	}
}

func (m *TaskSubagentManager) taskStatus(taskID string) TaskSubagentResult {
	id := strings.TrimSpace(taskID)
	m.mu.Lock()
	h := m.tasks[id]
	m.mu.Unlock()
	if h == nil {
		return TaskSubagentResult{TaskID: id, Status: "rejected", Error: "unknown task_id"}
	}
	return h.snapshot()
}

func (m *TaskSubagentManager) taskWait(ctx context.Context, taskID string) TaskSubagentResult {
	id := strings.TrimSpace(taskID)
	m.mu.Lock()
	h := m.tasks[id]
	m.mu.Unlock()
	if h == nil {
		return TaskSubagentResult{TaskID: id, Status: "rejected", Error: "unknown task_id"}
	}
	select {
	case <-h.done:
		return h.snapshot()
	case <-ctx.Done():
		return TaskSubagentResult{TaskID: id, Status: "cancelled", Error: "wait cancelled by parent context"}
	}
}

func (m *TaskSubagentManager) taskCancel(taskID string) TaskSubagentResult {
	id := strings.TrimSpace(taskID)
	m.mu.Lock()
	h := m.tasks[id]
	m.mu.Unlock()
	if h == nil {
		return TaskSubagentResult{TaskID: id, Status: "rejected", Error: "unknown task_id"}
	}
	if h.cancel != nil {
		h.cancel()
	}
	<-h.done
	return h.snapshot()
}

func (m *TaskSubagentManager) spawnTask(ctx context.Context, params TaskSubagentParams) (TaskSubagentResult, error) {
	if cErr := m.parent.getCanaryAbort(); cErr != nil {
		return TaskSubagentResult{Status: "failed", Depth: m.depth, Error: cErr.Error()}, cErr
	}
	// Hard depth cap prevents recursive fork bombs: depth 0 -> 1 -> 2, never >= 3.
	if m.depth >= m.maxDepth {
		return TaskSubagentResult{
			Status: "rejected",
			Depth:  m.depth,
			Error:  fmt.Sprintf("task subagent max_depth (%d) reached; recursive spawn blocked", m.maxDepth),
		}, nil
	}

	goal := strings.TrimSpace(params.Goal)
	if goal == "" {
		return TaskSubagentResult{Status: "rejected", Depth: m.depth, Error: "task goal must not be empty"}, nil
	}
	if err := m.parent.checkOutboundText(goal); err != nil {
		if errors.Is(err, security.ErrCanaryLeak) {
			m.parent.recordCanaryAbort(err)
		}
		return TaskSubagentResult{Status: "rejected", Depth: m.depth, Error: err.Error()}, err
	}

	readOnly := true
	if params.ReadOnly != nil {
		readOnly = *params.ReadOnly
	}
	if m.parent.cfg.ReadOnly && !readOnly {
		return TaskSubagentResult{
			Status:   "rejected",
			ReadOnly: true,
			Depth:    m.depth,
			Error:    "read-only parent session cannot spawn writable task subagent",
		}, nil
	}

	maxSteps := params.MaxSteps
	if maxSteps <= 0 {
		maxSteps = defaultTaskSubagentMaxSteps
	}
	if maxSteps > maxTaskSubagentStepsCap {
		maxSteps = maxTaskSubagentStepsCap
	}

	maxTokens := params.MaxTokens
	if maxTokens <= 0 {
		maxTokens = defaultTaskSubagentMaxTokens
	}
	if maxTokens > maxTaskSubagentTokensCap {
		maxTokens = maxTaskSubagentTokensCap
	}

	timeout := defaultTaskSubagentTimeout
	if params.TimeoutS > 0 {
		timeout = time.Duration(params.TimeoutS) * time.Second
		if timeout > maxTaskSubagentTimeout {
			timeout = maxTaskSubagentTimeout
		}
	}

	taskID := randomTaskSubagentID()
	childDepth := m.depth + 1

	// Acquire bounded concurrency slot non-blockingly for async (so concurrency cap is strictly
	// observable and cannot queue unbounded goroutines) or with context cancellation for sync.
	if params.Async {
		select {
		case m.sem <- struct{}{}:
		default:
			return TaskSubagentResult{
				TaskID:   taskID,
				Status:   "rejected",
				ReadOnly: readOnly,
				Depth:    childDepth,
				Error:    fmt.Sprintf("task subagent max_concurrent (%d) reached", cap(m.sem)),
			}, nil
		}
	} else {
		select {
		case m.sem <- struct{}{}:
		case <-ctx.Done():
			if cErr := m.parent.getCanaryAbort(); cErr != nil {
				return TaskSubagentResult{TaskID: taskID, Status: "failed", ReadOnly: readOnly, Depth: childDepth, Error: cErr.Error()}, cErr
			}
			return TaskSubagentResult{TaskID: taskID, Status: "cancelled", ReadOnly: readOnly, Depth: childDepth, Error: "parent context cancelled"}, nil
		default:
			return TaskSubagentResult{
				TaskID:   taskID,
				Status:   "rejected",
				ReadOnly: readOnly,
				Depth:    childDepth,
				Error:    fmt.Sprintf("task subagent max_concurrent (%d) reached", cap(m.sem)),
			}, nil
		}
	}

	// Derive child context strictly linked to parent's session lifecycle context so parent Close
	// or canary abort tears down every running subagent (sync AND async) immediately.
	baseCtx := m.parent.sessCtx
	if !params.Async {
		baseCtx = ctx
	}
	childCtx, childCancel := context.WithTimeout(baseCtx, timeout)
	var stopParentWatch func() bool
	if !params.Async && m.parent.sessCtx != nil {
		stopParentWatch = context.AfterFunc(m.parent.sessCtx, childCancel)
	}

	if params.Async {
		m.mu.Lock()
		if cErr := m.parent.getCanaryAbort(); cErr != nil {
			m.mu.Unlock()
			childCancel()
			<-m.sem
			return TaskSubagentResult{
				TaskID:   taskID,
				Status:   "failed",
				ReadOnly: readOnly,
				Depth:    childDepth,
				Error:    cErr.Error(),
			}, cErr
		}
		if m.closed {
			m.mu.Unlock()
			childCancel()
			<-m.sem
			return TaskSubagentResult{
				TaskID:   taskID,
				Status:   "cancelled",
				ReadOnly: readOnly,
				Depth:    childDepth,
				Error:    "parent session is closing",
			}, nil
		}
		if len(m.tasks) >= maxStoredAsyncTasks {
			m.mu.Unlock()
			childCancel()
			<-m.sem
			return TaskSubagentResult{
				TaskID:   taskID,
				Status:   "rejected",
				ReadOnly: readOnly,
				Depth:    childDepth,
				Error:    "async task registry capacity reached",
			}, nil
		}
		handle := &asyncTaskHandle{
			res: TaskSubagentResult{
				TaskID:   taskID,
				Status:   "running",
				ReadOnly: readOnly,
				Depth:    childDepth,
			},
			done:   make(chan struct{}),
			cancel: childCancel,
		}
		m.tasks[taskID] = handle
		m.wg.Add(1)
		m.mu.Unlock()

		go func() {
			defer m.wg.Done()
			defer childCancel()
			defer func() { <-m.sem }()
			res, _ := m.executeChildSession(childCtx, taskID, goal, readOnly, childDepth, maxSteps, maxTokens)
			handle.finish(res)
		}()

		return handle.snapshot(), nil
	}

	if stopParentWatch != nil {
		defer stopParentWatch()
	}
	defer childCancel()
	defer func() { <-m.sem }()
	res, err := m.executeChildSession(childCtx, taskID, goal, readOnly, childDepth, maxSteps, maxTokens)
	if err == nil {
		if cErr := m.parent.getCanaryAbort(); cErr != nil {
			res.Status = "failed"
			res.Error = cErr.Error()
			return res, cErr
		}
	}
	return res, err
}

func (m *TaskSubagentManager) executeChildSession(
	ctx context.Context,
	taskID, goal string,
	readOnly bool,
	childDepth, maxSteps, maxTokens int,
) (TaskSubagentResult, error) {
	parent := m.parent
	parent.mu.Lock()
	provSpec := parent.providerSpec
	parent.mu.Unlock()

	childHarnessCfg := parent.harnessCfg
	childHarnessCfg.ProviderSpec = &provSpec
	childHarnessCfg.MaxStepsPerTurn = maxSteps
	childHarnessCfg.MaxTokensPerTurn = int64(maxTokens)
	childHarnessCfg.ContextWindowTokens = maxTokens
	childHarnessCfg.EnableTaskSubagents = true
	childHarnessCfg.TaskDepth = childDepth
	childHarnessCfg.taskConcurrencySem = m.sem
	childHarnessCfg.CacheKeepaliveEvery = 0
	childHarnessCfg.CacheKeepaliveHook = nil
	// Avoid mutating parent's SQLite craft_entries from isolated subagent scratch turns.
	childHarnessCfg.Store = nil

	// Credential-free child open config: strip custom env, preserve parent permission hooks & mode.
	childOpenCfg := harness.CraftOpenConfig{
		SessionID:      taskID,
		Mode:           parent.cfg.Mode,
		WorkDir:        parent.launchSpec.workDir,
		Runner:         parent.launchSpec.runner,
		Instance:       parent.launchSpec.instance,
		ShimBinary:     parent.launchSpec.shimBinary,
		Profile:        parent.profile,
		ReadOnly:       readOnly,
		PermissionMode: parent.cfg.PermissionMode,
		OnPermission:   parent.cfg.OnPermission,
		Backstop:       parent.backstop,
		Canary:         parent.canary,
	}

	childHarness := NewCraftHarness(childHarnessCfg)
	childSess, err := childHarness.OpenNative(ctx, childOpenCfg)
	if err != nil {
		if errors.Is(err, security.ErrCanaryLeak) {
			parent.recordCanaryAbort(err)
			return TaskSubagentResult{
				TaskID:   taskID,
				Status:   "failed",
				ReadOnly: readOnly,
				Depth:    childDepth,
				Error:    err.Error(),
			}, err
		}
		if cErr := parent.getCanaryAbort(); cErr != nil {
			return TaskSubagentResult{
				TaskID:   taskID,
				Status:   "failed",
				ReadOnly: readOnly,
				Depth:    childDepth,
				Error:    cErr.Error(),
			}, cErr
		}
		status := "failed"
		if ctx.Err() != nil {
			status = "cancelled"
		}
		return TaskSubagentResult{
			TaskID:   taskID,
			Status:   status,
			ReadOnly: readOnly,
			Depth:    childDepth,
			Error:    err.Error(),
		}, nil
	}

	turnRes, err := childSess.RunTurn(ctx, harness.TurnInput{
		Prompt: goal,
		Role:   "user",
	})
	// Close child session BEFORE checking canary status so any running async grandchildren are
	// drained cleanly and grandchild canary leaks propagate up the entire session tree.
	_ = childSess.Close(context.Background())

	usage := turnRes.Usage
	tokensUsed := usage.InputTokens + usage.OutputTokens

	if cErr := childSess.getCanaryAbort(); cErr != nil {
		parent.recordCanaryAbort(cErr)
		return TaskSubagentResult{
			TaskID:     taskID,
			Status:     "failed",
			ReadOnly:   readOnly,
			Depth:      childDepth,
			TokensUsed: tokensUsed,
			Error:      cErr.Error(),
		}, cErr
	}
	if err != nil {
		if errors.Is(err, errTaskTokenBudgetExceeded) {
			return TaskSubagentResult{
				TaskID:     taskID,
				Status:     "failed",
				ReadOnly:   readOnly,
				Depth:      childDepth,
				Output:     strings.TrimSpace(turnRes.AssistantText),
				StepsUsed:  usage.Requests,
				TokensUsed: tokensUsed,
				Error:      fmt.Sprintf("subagent exceeded token budget (%d > %d)", tokensUsed, maxTokens),
			}, nil
		}
		if errors.Is(err, security.ErrCanaryLeak) {
			parent.recordCanaryAbort(err)
			return TaskSubagentResult{
				TaskID:     taskID,
				Status:     "failed",
				ReadOnly:   readOnly,
				Depth:      childDepth,
				TokensUsed: tokensUsed,
				Error:      err.Error(),
			}, err
		}
		if cErr := parent.getCanaryAbort(); cErr != nil {
			return TaskSubagentResult{
				TaskID:     taskID,
				Status:     "failed",
				ReadOnly:   readOnly,
				Depth:      childDepth,
				TokensUsed: tokensUsed,
				Error:      cErr.Error(),
			}, cErr
		}
		status := "failed"
		if ctx.Err() != nil {
			status = "cancelled"
		}
		return TaskSubagentResult{
			TaskID:     taskID,
			Status:     status,
			ReadOnly:   readOnly,
			Depth:      childDepth,
			TokensUsed: tokensUsed,
			Error:      err.Error(),
		}, nil
	}

	outText := strings.TrimSpace(turnRes.AssistantText)
	if err := parent.checkOutboundText(outText); err != nil {
		if errors.Is(err, security.ErrCanaryLeak) {
			parent.recordCanaryAbort(err)
			return TaskSubagentResult{
				TaskID:     taskID,
				Status:     "failed",
				ReadOnly:   readOnly,
				Depth:      childDepth,
				TokensUsed: tokensUsed,
				Error:      err.Error(),
			}, err
		}
		return TaskSubagentResult{
			TaskID:     taskID,
			Status:     "failed",
			ReadOnly:   readOnly,
			Depth:      childDepth,
			TokensUsed: tokensUsed,
			Error:      err.Error(),
		}, nil
	}
	if int64(maxTokens) > 0 && tokensUsed > int64(maxTokens) {
		return TaskSubagentResult{
			TaskID:     taskID,
			Status:     "failed",
			ReadOnly:   readOnly,
			Depth:      childDepth,
			Output:     outText,
			TokensUsed: tokensUsed,
			Error:      fmt.Sprintf("subagent exceeded token budget (%d > %d)", tokensUsed, maxTokens),
		}, nil
	}

	return TaskSubagentResult{
		TaskID:     taskID,
		Status:     "completed",
		ReadOnly:   readOnly,
		Depth:      childDepth,
		Output:     outText,
		StepsUsed:  usage.Requests,
		TokensUsed: tokensUsed,
	}, nil
}

func (s *NativeSession) executeTaskSubagentTool(ctx context.Context, tc ToolCall) (string, bool, error) {
	if s.taskMgr == nil {
		return "task subagents are not enabled for this session", true, nil
	}
	var params TaskSubagentParams
	if !decodeJSON(tc.Arguments, &params) {
		return "invalid task subagent arguments", true, nil
	}
	res, fatalErr := s.RunTaskSubagent(ctx, params)
	if fatalErr != nil {
		msg, ferr := classifyToolErr("task subagent blocked", fatalErr)
		return msg, true, ferr
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return "cannot encode task subagent result", true, security.InvalidInputError("cannot encode task subagent result")
	}
	isErr := res.Status == "rejected" || res.Status == "failed"
	return string(raw), isErr, nil
}

// formatDeferredLSPDiagnostics runs optional host-configured deferred oap-lsp diagnostics
// strictly after file mutations without adding any tool schema to the static prompt prefix.
func (s *NativeSession) formatDeferredLSPDiagnostics(ctx context.Context, editedFiles []string) (string, error) {
	if len(s.harnessCfg.LSPServers) == 0 || len(editedFiles) == 0 {
		return "", nil
	}
	rep, err := proxy.RunLSPDiagnostics(ctx, s.harnessCfg.LSPServers, s.launchSpec.workDir, editedFiles, s.backstop, s.canary)
	if err != nil {
		if errors.Is(err, security.ErrCanaryLeak) {
			return "", err
		}
		return "", nil
	}
	if !rep.Configured || len(rep.Diagnostics) == 0 {
		return "", nil
	}
	var b strings.Builder
	b.WriteString("\n[oap-lsp diagnostics]")
	for _, d := range rep.Diagnostics {
		fmt.Fprintf(&b, "\n%s:%d:%d [%s] %s", d.File, d.Line, d.Column, d.Severity, d.Message)
	}
	return b.String(), nil
}

func randomTaskSubagentID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "task-sub001"
	}
	return "task-" + hex.EncodeToString(b[:])
}

// RunTaskSubagent invokes the session's bounded TaskSubagentManager directly (useful for
// host-driven workflows and integration verification).
func (s *NativeSession) RunTaskSubagent(ctx context.Context, params TaskSubagentParams) (TaskSubagentResult, error) {
	if s == nil || s.taskMgr == nil {
		return TaskSubagentResult{Status: "rejected", Error: "task subagents are not enabled"}, nil
	}
	return s.taskMgr.RunTask(ctx, params)
}

// Ensure domain.Event stays referenced cleanly for subagent lifecycle emissions.
var _ = domain.Event{}

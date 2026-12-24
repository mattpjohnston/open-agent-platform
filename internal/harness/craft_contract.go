package harness

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	craftHandshakeTimeout = 15 * time.Second
	craftInterruptGrace   = 2 * time.Second
	craftMaxLineBytes     = 1024 * 1024
)

// PermissionRequest describes a harness-initiated tool, command, or file approval request.
type PermissionRequest struct {
	ID        string            `json:"id"`
	Tool      string            `json:"tool"`
	Action    string            `json:"action,omitempty"`
	Command   string            `json:"command,omitempty"`
	Path      string            `json:"path,omitempty"`
	RawMethod string            `json:"raw_method,omitempty"`
	Details   map[string]string `json:"details,omitempty"`
}

// PermissionDecision expresses an explicit host, hook, or operator approval decision.
type PermissionDecision struct {
	Allow  bool   `json:"allow"`
	Reason string `json:"reason,omitempty"`
	Scope  string `json:"scope,omitempty"`
}

// PermissionMediator resolves harness-initiated permission prompts fail-closed.
type PermissionMediator func(ctx context.Context, req PermissionRequest) (PermissionDecision, error)

// HarnessInfo reports local availability and protocol capabilities of a CraftHarness.
type HarnessInfo struct {
	Name              string   `json:"name"`
	Available         bool     `json:"available"`
	BinaryPath        string   `json:"binary_path,omitempty"`
	SupportsResume    bool     `json:"supports_resume"`
	SupportsSteer     bool     `json:"supports_steer"`
	SupportsInterrupt bool     `json:"supports_interrupt"`
	Protocols         []string `json:"protocols,omitempty"`
}

// ContextEditOp represents one host-owned append-only context projection edit.
type ContextEditOp struct {
	Op              string `json:"op"`
	EntryID         string `json:"entry_id"`
	Summary         string `json:"summary,omitempty"`
	ReplacementJSON string `json:"replacement_json,omitempty"`
}

// ContextEditRecorder persists immutable entries and branch-relative context_edit overlays
// in host SQLite without mutating raw persisted rows, and loads projected branch history
// when resuming a native Craft session across process restarts.
type ContextEditRecorder interface {
	RecordEntry(ctx context.Context, sessionID string, kind domain.CraftEntryKind, payloadJSON string) (string, error)
	RecordContextEdit(ctx context.Context, sessionID string, op ContextEditOp) (string, error)
	LoadBranch(ctx context.Context, sessionID string) ([]domain.CraftEntry, error)
}

// CraftOpenConfig configures opening or resuming a multi-turn Craft session.
type CraftOpenConfig struct {
	SessionID          string
	Mode               domain.CraftTrustMode
	WorkDir            string
	Model              string
	Profile            domain.NativeProfile
	Provider           string
	ProviderConfigPath string
	ProxySocket        string
	ShimBinary         string
	Placeholder        string
	MaxCmdTimeout      time.Duration
	Command            []string
	Env                []string
	ResumeSessionID    string
	Runner             sandbox.Runner
	Instance           *sandbox.Instance
	Backstop           *security.SecretBackstop
	Canary             *security.Canary
	OnPermission       PermissionMediator
	ContextEdits       ContextEditRecorder
	PermissionMode     string
	ReadOnly           bool
}

// TurnInput carries one prompt, feedback, or handoff turn into a CraftSessionHandle.
type TurnInput struct {
	Prompt string
	Role   string
}

// TurnResult summarizes one completed agent turn.
type TurnResult struct {
	NativeSessionID string
	AssistantText   string
	StopReason      string
	ToolCalls       int
	Usage           domain.UsageSummary
	IsError         bool
}

// CraftHarness discovers availability and opens resumable multi-turn Craft sessions.
type CraftHarness interface {
	Name() string
	Detect(ctx context.Context) (HarnessInfo, error)
	Open(ctx context.Context, cfg CraftOpenConfig) (CraftSessionHandle, error)
}

// CraftSessionHandle drives one active local or sandboxed multi-turn Craft session.
type CraftSessionHandle interface {
	NativeSessionID() string
	RunTurn(ctx context.Context, input TurnInput) (TurnResult, error)
	Steer(ctx context.Context, message string) error
	Queue(ctx context.Context, message string) error
	Interrupt(ctx context.Context) error
	Events() <-chan domain.Event
	Close(ctx context.Context) error
}

// CraftRegistry maps Craft harness names ("claude", "codex", "pi", "agy", "opencode", "acp", "exec") to implementations.
type CraftRegistry struct {
	mu        sync.RWMutex
	harnesses map[string]CraftHarness
	order     []string
}

// NewCraftRegistry creates an empty CraftRegistry.
func NewCraftRegistry() *CraftRegistry {
	return &CraftRegistry{
		harnesses: make(map[string]CraftHarness),
	}
}

// DefaultCraftRegistry returns a CraftRegistry pre-populated with Tier-1 BYO adapters.
func DefaultCraftRegistry() *CraftRegistry {
	reg := NewCraftRegistry()
	_ = reg.Register(&ClaudeCraftHarness{})
	_ = reg.Register(&CodexCraftHarness{})
	_ = reg.Register(&PiCraftHarness{})
	_ = reg.Register(&AgyCraftHarness{})
	_ = reg.Register(&OpenCodeCraftHarness{})
	_ = reg.Register(&ACPCraftHarness{})
	_ = reg.Register(&ExecCraftHarness{})
	return reg
}

// List returns all registered CraftHarness adapters in deterministic registration order.
func (r *CraftRegistry) List() []CraftHarness {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]CraftHarness, 0, len(r.order))
	for _, name := range r.order {
		if h, ok := r.harnesses[name]; ok {
			out = append(out, h)
		}
	}
	return out
}

// Register adds a CraftHarness by its non-empty Name().
func (r *CraftRegistry) Register(h CraftHarness) error {
	if h == nil {
		return security.InvalidInputError("craft harness must not be nil")
	}
	name := strings.TrimSpace(h.Name())
	if name == "" {
		return security.InvalidInputError("craft harness name must not be empty")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.harnesses[name]; exists {
		return security.InvalidInputError("duplicate craft harness registration")
	}
	r.harnesses[name] = h
	r.order = append(r.order, name)
	return nil
}

// Get looks up a registered CraftHarness by name.
func (r *CraftRegistry) Get(name string) (CraftHarness, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	h, ok := r.harnesses[strings.ToLower(strings.TrimSpace(name))]
	return h, ok
}

// AutoDetect probes registered Craft harnesses in priority order and returns the first
// locally installed Tier-1 harness (excluding generic "exec" unless no other is available).
func (r *CraftRegistry) AutoDetect(ctx context.Context) (CraftHarness, HarnessInfo, bool) {
	if r == nil {
		return nil, HarnessInfo{}, false
	}
	r.mu.RLock()
	order := append([]string(nil), r.order...)
	byName := make(map[string]CraftHarness, len(r.harnesses))
	for k, v := range r.harnesses {
		byName[k] = v
	}
	r.mu.RUnlock()

	for _, name := range order {
		if name == "exec" {
			continue
		}
		h := byName[name]
		if info, err := h.Detect(ctx); err == nil && info.Available {
			return h, info, true
		}
	}
	if h, ok := byName["exec"]; ok {
		if info, err := h.Detect(ctx); err == nil && info.Available {
			return h, info, true
		}
	}
	return nil, HarnessInfo{}, false
}

func validateCraftOpenConfig(cfg CraftOpenConfig) (*security.SecretBackstop, []string, error) {
	if strings.TrimSpace(cfg.SessionID) == "" {
		return nil, nil, security.InvalidInputError("craft session id must not be empty")
	}
	if !cfg.Mode.Valid() {
		return nil, nil, security.InvalidInputError("invalid craft trust mode")
	}
	if cfg.Mode == domain.CraftTrustModeVaultSandbox {
		if cfg.Runner == nil || cfg.Instance == nil {
			return nil, nil, security.InvalidInputError("vault sandbox mode requires sandbox runner and instance")
		}
	}
	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	env := make([]string, 0, len(cfg.Env))
	for _, kv := range cfg.Env {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			return nil, nil, security.InvalidInputError("craft harness env entries must be KEY=VALUE")
		}
		if cfg.Canary != nil {
			if err := cfg.Canary.Scan([]byte(kv)); err != nil {
				return nil, nil, err
			}
		}
		if err := backstop.Check([]byte(kv)); err != nil {
			return nil, nil, err
		}
		env = append(env, kv)
	}
	if cfg.ResumeSessionID != "" {
		if cfg.Canary != nil {
			if err := cfg.Canary.Scan([]byte(cfg.ResumeSessionID)); err != nil {
				return nil, nil, err
			}
		}
		if err := backstop.Check([]byte(cfg.ResumeSessionID)); err != nil {
			return nil, nil, err
		}
	}
	return backstop, env, nil
}

type craftProcess struct {
	sess        *Session
	procCtx     context.Context
	cancel      context.CancelFunc
	stdinWriter *pipeStdinWriter
	stdoutR     *io.PipeReader
	stderrR     *io.PipeReader

	execWG    sync.WaitGroup
	stderrWG  sync.WaitGroup
	closeOnce sync.Once

	mu       sync.Mutex
	hostCmd  *exec.Cmd
	execCode int
	execErr  error
}

func startCraftProcess(harnessName string, cfg CraftOpenConfig, argv, extraEnv []string) (*craftProcess, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return nil, security.InvalidInputError("craft harness command must not be empty")
	}
	backstop, env, err := validateCraftOpenConfig(cfg)
	if err != nil {
		return nil, err
	}
	cfg.Backstop = backstop
	env = append(env, extraEnv...)

	procCtx, cancel := context.WithCancel(context.Background())
	sess := newSession(StartConfig{
		RunID:    cfg.SessionID,
		Backstop: backstop,
		Canary:   cfg.Canary,
	}, cancel)

	stdinR, stdinW, perr := os.Pipe()
	if perr != nil {
		cancel()
		return nil, security.InvalidInputError("cannot create stdin pipe for craft harness")
	}
	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	stdinWriter := newPipeStdinWriter(stdinW)

	cp := &craftProcess{
		sess:        sess,
		procCtx:     procCtx,
		cancel:      cancel,
		stdinWriter: stdinWriter,
		stdoutR:     stdoutR,
		stderrR:     stderrR,
	}

	sess.emit(domain.Event{
		Type:    "session.started",
		Summary: "started " + harnessName + " craft session",
		Metadata: map[string]string{
			"harness": harnessName,
			"mode":    string(cfg.Mode),
		},
	})

	cp.stderrWG.Add(1)
	go func() {
		defer cp.stderrWG.Done()
		streamPipeLines(sess, stderrR, "output.stderr", "stderr")
		_ = stderrR.Close()
	}()

	useSandboxRunner := cfg.Mode == domain.CraftTrustModeVaultSandbox || (cfg.Runner != nil && cfg.Instance != nil)
	cp.execWG.Add(1)
	go func() {
		defer cp.execWG.Done()
		var (
			code int
			rerr error
		)
		if useSandboxRunner {
			code, rerr = cfg.Runner.Exec(procCtx, cfg.Instance, sandbox.ExecRequest{
				Argv:   argv,
				Env:    env,
				Stdin:  stdinR,
				Stdout: stdoutW,
				Stderr: stderrW,
			})
		} else {
			// Mode A (Native Local): run the unmodified CLI in cfg.WorkDir inheriting host
			// login environment without ever reading, hashing, storing, or proxying OAuth tokens.
			cmd := exec.CommandContext(procCtx, argv[0], argv[1:]...) //nolint:gosec // intentional Mode A native CLI execution (2026-12-23)
			configureCraftProcessGroup(cmd)
			if strings.TrimSpace(cfg.WorkDir) != "" {
				cmd.Dir = cfg.WorkDir
			}
			cmd.Env = append(append([]string(nil), os.Environ()...), env...)
			cmd.Stdin = stdinR
			cmd.Stdout = stdoutW
			cmd.Stderr = stderrW
			cmd.WaitDelay = craftInterruptGrace
			startErr := cmd.Start()
			if startErr != nil {
				code = defaultExitOnError
				rerr = security.PluginFailedError("craft harness failed to start")
			} else {
				cp.mu.Lock()
				cp.hostCmd = cmd
				cp.mu.Unlock()
				waitErr := cmd.Wait()
				cp.mu.Lock()
				cp.hostCmd = nil
				cp.mu.Unlock()
				killCraftProcessGroup(cmd)
				code, rerr = craftExitCodeFromErr(waitErr)
			}
		}

		cp.mu.Lock()
		cp.execCode = code
		cp.execErr = rerr
		cp.mu.Unlock()

		_ = stdoutW.Close()
		_ = stderrW.Close()
		_ = stdinR.Close()
		_ = stdinWriter.close()
		stdinWriter.wait()
	}()

	return cp, nil
}

func craftExitCodeFromErr(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if code := exitErr.ExitCode(); code >= 0 {
			return code, nil
		}
		return defaultExitOnError, nil
	}
	return defaultExitOnError, err
}

func (cp *craftProcess) writeJSONLine(ctx context.Context, payload any) error {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return security.InvalidInputError("cannot encode craft harness json payload")
	}
	encoded = append(encoded, '\n')
	if err := cp.stdinWriter.writeContext(ctx, encoded); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return security.PluginFailedError("cannot write craft harness json payload")
	}
	return nil
}

func (cp *craftProcess) interruptHost() {
	cp.mu.Lock()
	cmd := cp.hostCmd
	cp.mu.Unlock()
	if cmd != nil {
		interruptCraftProcess(cmd)
	}
}

func (cp *craftProcess) closeAll(waitReader func(), extraErr error) {
	cp.closeOnce.Do(func() {
		cp.sess.beginStopping()
		_ = cp.stdinWriter.close()
		cp.cancel()
		_ = cp.stdoutR.Close()
		_ = cp.stderrR.Close()
		cp.execWG.Wait()
		if waitReader != nil {
			waitReader()
		}
		cp.stderrWG.Wait()
		cp.mu.Lock()
		code := cp.execCode
		rerr := cp.execErr
		cp.mu.Unlock()
		if extraErr != nil {
			if code == 0 {
				code = defaultExitOnError
			}
			rerr = extraErr
		}
		cp.sess.finish(code, rerr)
	})
}

func mediateCraftPermission(ctx context.Context, sess *Session, readOnly bool, mediator PermissionMediator, req PermissionRequest) PermissionDecision {
	meta := map[string]string{
		"tool":   req.Tool,
		"action": req.Action,
	}
	if req.Path != "" {
		meta["path"] = req.Path
	}
	sess.emit(domain.Event{
		Type:     "permission.requested",
		Summary:  "permission requested: " + req.Tool,
		Metadata: meta,
	})

	var dec PermissionDecision
	switch {
	case readOnly:
		dec = PermissionDecision{Allow: false, Reason: "read-only review session denies tool writes", Scope: "deny"}
	case mediator == nil:
		dec = PermissionDecision{Allow: false, Reason: "no permission mediator configured (fail-closed)", Scope: "deny"}
	default:
		var err error
		dec, err = mediator(ctx, req)
		if err != nil {
			dec = PermissionDecision{Allow: false, Reason: "permission mediator error (fail-closed)", Scope: "deny"}
		}
	}

	outcome := "denied"
	if dec.Allow {
		outcome = "allowed"
	}
	sess.emit(domain.Event{
		Type:    "permission.resolved",
		Summary: "permission " + outcome + ": " + req.Tool,
		Metadata: map[string]string{
			"tool":    req.Tool,
			"outcome": outcome,
			"scope":   dec.Scope,
		},
	})
	return dec
}

// readStrictLFJSONLines reads strictly LF-delimited (0x0A) JSONL lines without splitting
// on Unicode U+2028/U+2029 line/paragraph separators, while enforcing bounded line sizes
// and Canary scanning across overflow chunks.
func readStrictLFJSONLines(r io.Reader, sess *Session, onLine func(line []byte) bool, onFatal func(error)) {
	br := bufio.NewReaderSize(r, craftMaxLineBytes)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			var fatalErr error = security.PluginFailedError("harness stdout message exceeded maximum size")
			canaryFound := false
			if scanErr := sess.scanSecurity(line); errors.Is(scanErr, security.ErrCanaryLeak) {
				fatalErr = scanErr
				canaryFound = true
			}
			onFatal(fatalErr)
			if canaryFound {
				sess.triggerCanaryAbort(fatalErr)
			}
			drainAndScanRemainder(br, line, sess, onFatal)
			return
		}
		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) > 0 {
			if !onLine(trimmed) {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// scanAndRedactionCheck validates a raw JSON line and decoded fields against Canary (fatal)
// and SecretBackstop (returns redacted=true so callers emit security.redacted instead of raw content).
func scanAndRedactionCheck(sess *Session, rawLine []byte) (redacted bool, fatalErr error) {
	if sess.canary != nil {
		if err := sess.canary.Scan(rawLine); err != nil {
			return false, err
		}
	}
	if err := scanDecodedJSONSecurity(sess, rawLine); err != nil {
		if errors.Is(err, security.ErrCanaryLeak) {
			return false, err
		}
		if errors.Is(err, security.ErrSecretDetected) {
			return true, nil
		}
	}
	if sess.backstop != nil && sess.backstop.HasSecret(rawLine) {
		return true, nil
	}
	return false, nil
}

type craftTurnOutcome struct {
	res TurnResult
	err error
}

type craftTurnState struct {
	mu              sync.Mutex
	nativeSessionID string
	activeDone      chan craftTurnOutcome
	activeText      strings.Builder
	activeToolCalls int
	activeUsage     domain.UsageSummary
	queued          []string
	protocolErr     error
}

func (ts *craftTurnState) setNativeSessionID(id string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	ts.mu.Lock()
	ts.nativeSessionID = id
	ts.mu.Unlock()
}

func (ts *craftTurnState) getNativeSessionID() string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.nativeSessionID
}

func (ts *craftTurnState) recordErr(err error) {
	if err == nil {
		return
	}
	ts.mu.Lock()
	if ts.protocolErr == nil || (errors.Is(err, security.ErrCanaryLeak) && !errors.Is(ts.protocolErr, security.ErrCanaryLeak)) {
		ts.protocolErr = err
	}
	ts.mu.Unlock()
}

func (ts *craftTurnState) getErr() error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.protocolErr
}

func (ts *craftTurnState) startTurn() (chan craftTurnOutcome, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.activeDone != nil {
		return nil, security.InvalidInputError("another turn is already in progress")
	}
	ch := make(chan craftTurnOutcome, 1)
	ts.activeDone = ch
	ts.activeText.Reset()
	ts.activeToolCalls = 0
	ts.activeUsage = domain.UsageSummary{}
	return ch, nil
}

func (ts *craftTurnState) appendText(chunk string) {
	if chunk == "" {
		return
	}
	ts.mu.Lock()
	ts.activeText.WriteString(chunk)
	ts.mu.Unlock()
}

// setFinalText records an authoritative aggregated assistant message without duplicating
// text already accumulated via streaming deltas.
func (ts *craftTurnState) setFinalText(finalText string) {
	if finalText == "" {
		return
	}
	ts.mu.Lock()
	if ts.activeText.Len() == 0 {
		ts.activeText.WriteString(finalText)
	} else {
		cur := ts.activeText.String()
		if cur != finalText && !strings.Contains(cur, finalText) {
			ts.activeText.Reset()
			ts.activeText.WriteString(finalText)
		}
	}
	ts.mu.Unlock()
}

func (ts *craftTurnState) cancelActiveTurn() {
	ts.mu.Lock()
	ts.activeDone = nil
	ts.mu.Unlock()
}

func (ts *craftTurnState) incToolCalls() {
	ts.mu.Lock()
	ts.activeToolCalls++
	ts.mu.Unlock()
}

func (ts *craftTurnState) addUsage(u domain.UsageSummary) {
	ts.mu.Lock()
	ts.activeUsage.Add(u)
	ts.mu.Unlock()
}

func (ts *craftTurnState) completeTurn(stopReason, fallbackText string, isErr bool, err error) {
	ts.mu.Lock()
	ch := ts.activeDone
	ts.activeDone = nil
	text := ts.activeText.String()
	if text == "" && fallbackText != "" {
		text = fallbackText
	}
	res := TurnResult{
		NativeSessionID: ts.nativeSessionID,
		AssistantText:   text,
		StopReason:      stopReason,
		ToolCalls:       ts.activeToolCalls,
		Usage:           ts.activeUsage,
		IsError:         isErr || err != nil,
	}
	ts.mu.Unlock()
	if ch != nil {
		ch <- craftTurnOutcome{res: res, err: err}
	}
}

func (ts *craftTurnState) enqueue(msg string) {
	ts.mu.Lock()
	ts.queued = append(ts.queued, msg)
	ts.mu.Unlock()
}

func (ts *craftTurnState) takeQueued() []string {
	ts.mu.Lock()
	out := append([]string(nil), ts.queued...)
	ts.queued = nil
	ts.mu.Unlock()
	return out
}

func mergeQueuedPrompt(prompt string, queued []string) string {
	if len(queued) == 0 {
		return prompt
	}
	return prompt + "\n\n" + strings.Join(queued, "\n")
}

// awaitCraftTurn waits for one active turn to complete while ensuring an already-buffered
// completion on doneCh strictly wins over concurrent stdoutCh closure.
func awaitCraftTurn(
	ctx context.Context,
	doneCh <-chan craftTurnOutcome,
	stdoutCh <-chan struct{},
	turns *craftTurnState,
	fatalErr func() error,
	interrupt func(context.Context) error,
	eofErr error,
) (TurnResult, error) {
	finish := func(out craftTurnOutcome) (TurnResult, error) {
		if cerr := fatalErr(); cerr != nil {
			return out.res, cerr
		}
		return out.res, out.err
	}

	// Prefer an already-delivered turn outcome over stdoutCh closure if both are ready.
	select {
	case out := <-doneCh:
		return finish(out)
	default:
	}

	select {
	case out := <-doneCh:
		return finish(out)
	case <-stdoutCh:
		select {
		case out := <-doneCh:
			return finish(out)
		default:
		}
		turns.cancelActiveTurn()
		if cerr := fatalErr(); cerr != nil {
			return TurnResult{IsError: true}, cerr
		}
		return TurnResult{IsError: true}, eofErr
	case <-ctx.Done():
		turns.cancelActiveTurn()
		_ = interrupt(context.Background())
		if cerr := fatalErr(); cerr != nil {
			return TurnResult{IsError: true}, cerr
		}
		return TurnResult{IsError: true, StopReason: "interrupted"}, ctx.Err()
	}
}

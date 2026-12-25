package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// ACPCraftHarness implements CraftHarness over strict ACP JSON-RPC 2.0 (supporting
// opencode acp, copilot --acp, agy, and freehand acp) with real cwd, optional
// session/load resume, _meta.steering, and explicit permission mediation.
type ACPCraftHarness struct{}

// Name returns "acp".
func (h *ACPCraftHarness) Name() string {
	return "acp"
}

type acpCandidate struct {
	bin  string
	argv []string
}

var defaultACPCandidates = []acpCandidate{
	{bin: "opencode", argv: []string{"opencode", "acp"}},
	{bin: "copilot", argv: []string{"copilot", "--acp"}},
	{bin: "agy", argv: []string{"agy", "acp", "--process-per-session"}},
	{bin: "freehand", argv: []string{"freehand", "acp"}},
}

// Detect probes PATH for installed ACP-compatible agents (opencode, copilot, agy, freehand).
func (h *ACPCraftHarness) Detect(_ context.Context) (HarnessInfo, error) {
	for _, cand := range defaultACPCandidates {
		if binPath, err := exec.LookPath(cand.bin); err == nil {
			return HarnessInfo{
				Name:              h.Name(),
				Available:         true,
				BinaryPath:        binPath,
				SupportsResume:    true,
				SupportsSteer:     true,
				SupportsInterrupt: true,
				Protocols:         []string{"acp-jsonrpc-2.0"},
			}, nil
		}
	}
	return HarnessInfo{
		Name:              h.Name(),
		Available:         false,
		SupportsResume:    true,
		SupportsSteer:     true,
		SupportsInterrupt: true,
		Protocols:         []string{"acp-jsonrpc-2.0"},
	}, nil
}

// BuildACPArgv resolves the ACP agent command line from cfg.Command or installed ACP binaries.
func BuildACPArgv(cfg CraftOpenConfig) ([]string, error) {
	if len(cfg.Command) > 0 {
		return append([]string(nil), cfg.Command...), nil
	}
	for _, cand := range defaultACPCandidates {
		if _, err := exec.LookPath(cand.bin); err == nil {
			return append([]string(nil), cand.argv...), nil
		}
	}
	return nil, security.InvalidInputError("no acp agent binary found in PATH (install opencode, copilot, agy, or freehand)")
}

// AgyCraftHarness is a first-class named BYO CraftHarness driving Google Antigravity
// (`agy acp --process-per-session`) over strict ACP JSON-RPC 2.0 with Mode A local auth
// (never reading or proxying OAuth credentials) and full Mode B sandbox support.
type AgyCraftHarness struct{}

// Name returns "agy".
func (h *AgyCraftHarness) Name() string { return "agy" }

// Detect probes PATH for the local agy binary.
func (h *AgyCraftHarness) Detect(_ context.Context) (HarnessInfo, error) {
	binPath, err := exec.LookPath("agy")
	return HarnessInfo{
		Name:              h.Name(),
		Available:         err == nil,
		BinaryPath:        binPath,
		SupportsResume:    true,
		SupportsSteer:     true,
		SupportsInterrupt: true,
		Protocols:         []string{"acp-jsonrpc-2.0", "agy-process-per-session"},
	}, nil
}

// BuildAgyArgv constructs the safe agy ACP command line (`agy acp --process-per-session`).
func BuildAgyArgv(cfg CraftOpenConfig) []string {
	if len(cfg.Command) > 0 {
		return append([]string(nil), cfg.Command...)
	}
	return []string{"agy", "acp", "--process-per-session"}
}

// Open launches `agy acp --process-per-session` over ACP JSON-RPC 2.0.
func (h *AgyCraftHarness) Open(ctx context.Context, cfg CraftOpenConfig) (CraftSessionHandle, error) {
	return openACPCraftSession(ctx, h.Name(), BuildAgyArgv(cfg), cfg)
}

// OpenCodeCraftHarness is a first-class named BYO CraftHarness driving OpenCode
// (`opencode acp`) over strict ACP JSON-RPC 2.0.
type OpenCodeCraftHarness struct{}

// Name returns "opencode".
func (h *OpenCodeCraftHarness) Name() string { return "opencode" }

// Detect probes PATH for the local opencode binary.
func (h *OpenCodeCraftHarness) Detect(_ context.Context) (HarnessInfo, error) {
	binPath, err := exec.LookPath("opencode")
	return HarnessInfo{
		Name:              h.Name(),
		Available:         err == nil,
		BinaryPath:        binPath,
		SupportsResume:    true,
		SupportsSteer:     true,
		SupportsInterrupt: true,
		Protocols:         []string{"acp-jsonrpc-2.0", "opencode-acp"},
	}, nil
}

// BuildOpenCodeArgv constructs the safe opencode ACP command line (`opencode acp`).
func BuildOpenCodeArgv(cfg CraftOpenConfig) []string {
	if len(cfg.Command) > 0 {
		return append([]string(nil), cfg.Command...)
	}
	return []string{"opencode", "acp"}
}

// Open launches `opencode acp` over ACP JSON-RPC 2.0.
func (h *OpenCodeCraftHarness) Open(ctx context.Context, cfg CraftOpenConfig) (CraftSessionHandle, error) {
	return openACPCraftSession(ctx, h.Name(), BuildOpenCodeArgv(cfg), cfg)
}

// Open launches an ACP agent, performs initialize + session/load (or session/new) with
// real cwd, and mediates permissions and _meta.steering over stdio JSON-RPC 2.0.
func (h *ACPCraftHarness) Open(ctx context.Context, cfg CraftOpenConfig) (CraftSessionHandle, error) {
	argv, err := BuildACPArgv(cfg)
	if err != nil {
		return nil, err
	}
	return openACPCraftSession(ctx, h.Name(), argv, cfg)
}

func openACPCraftSession(ctx context.Context, harnessName string, argv []string, cfg CraftOpenConfig) (CraftSessionHandle, error) {
	extraEnv := []string{"OAP_TRUST_MODE=" + string(cfg.Mode)}
	cp, err := startCraftProcess(harnessName, cfg, argv, extraEnv)
	if err != nil {
		return nil, err
	}

	s := &acpCraftSession{
		cp:       cp,
		cfg:      cfg,
		pending:  make(map[int64]chan acpRPCEnvelope),
		stdoutCh: make(chan struct{}),
	}

	s.readerWG.Add(1)
	go func() {
		defer s.readerWG.Done()
		defer func() {
			close(s.stdoutCh)
			s.failAllPending()
		}()
		readStrictLFJSONLines(cp.stdoutR, cp.sess, s.handleLine, func(ferr error) {
			s.turns.recordErr(ferr)
			cp.cancel()
		})
	}()

	hsCtx, hsCancel := context.WithTimeout(ctx, craftHandshakeTimeout)
	defer hsCancel()

	initResp, err := s.callRPC(hsCtx, "initialize", map[string]any{
		"protocolVersion":    1,
		"clientCapabilities": map[string]any{},
		"clientInfo": map[string]string{
			"name":    "oap",
			"version": "0.6.0",
		},
	})
	if err != nil {
		_ = s.Close(context.Background())
		return nil, err
	}
	if serr := scanDecodedJSONSecurity(cp.sess, initResp.Result); serr != nil {
		_ = s.Close(context.Background())
		return nil, serr
	}

	loadCap, steerCap := parseACPInitCapabilities(initResp.Result)
	s.steeringSupported = steerCap
	cwd := resolveACPCwd(cfg.WorkDir, cfg.Instance)

	var (
		sessionID    string
		sessionRawJS json.RawMessage
	)
	if resumeID := strings.TrimSpace(cfg.ResumeSessionID); resumeID != "" && loadCap {
		loadResp, lerr := s.callRPC(hsCtx, "session/load", map[string]any{
			"sessionId":  resumeID,
			"cwd":        cwd,
			"mcpServers": []any{},
		})
		if lerr != nil {
			_ = s.Close(context.Background())
			return nil, lerr
		}
		if serr := scanDecodedJSONSecurity(cp.sess, loadResp.Result); serr != nil {
			_ = s.Close(context.Background())
			return nil, serr
		}
		sessionID = resumeID
		sessionRawJS = loadResp.Result
	} else {
		newResp, nerr := s.callRPC(hsCtx, "session/new", map[string]any{
			"cwd":        cwd,
			"mcpServers": []any{},
		})
		if nerr != nil {
			_ = s.Close(context.Background())
			return nil, nerr
		}
		if serr := scanDecodedJSONSecurity(cp.sess, newResp.Result); serr != nil {
			_ = s.Close(context.Background())
			return nil, serr
		}
		var newRes acpNewSessionResult
		if len(newResp.Result) == 0 || json.Unmarshal(newResp.Result, &newRes) != nil || strings.TrimSpace(newRes.SessionID) == "" {
			_ = s.Close(context.Background())
			return nil, security.PluginFailedError("acp session/new missing sessionId")
		}
		sessionID = strings.TrimSpace(newRes.SessionID)
		sessionRawJS = newResp.Result
	}
	if serr := cp.sess.scanSecurity([]byte(sessionID)); serr != nil {
		_ = s.Close(context.Background())
		return nil, serr
	}

	// Never silently ignore --model on ACP / agy / opencode sessions (which could violate
	// cross-family review guarantees): negotiate via ACP session/set_model and fail closed
	// if the agent does not support or confirm the requested model!
	if reqModel := strings.TrimSpace(cfg.Model); reqModel != "" {
		if err := applyACPModelSelection(hsCtx, s, cp.sess, sessionID, reqModel, sessionRawJS); err != nil {
			_ = s.Close(context.Background())
			return nil, err
		}
	}

	s.turns.setNativeSessionID(sessionID)
	return s, nil
}

func applyACPModelSelection(
	ctx context.Context,
	s *acpCraftSession,
	sess *Session,
	sessionID, reqModel string,
	sessionResult json.RawMessage,
) error {
	var initModels struct {
		Models *struct {
			CurrentModelID string `json:"currentModelId"`
		} `json:"models"`
		ModelID string `json:"modelId"`
	}
	if len(sessionResult) > 0 && json.Unmarshal(sessionResult, &initModels) == nil {
		cur := strings.TrimSpace(initModels.ModelID)
		if initModels.Models != nil && strings.TrimSpace(initModels.Models.CurrentModelID) != "" {
			cur = strings.TrimSpace(initModels.Models.CurrentModelID)
		}
		if cur != "" && strings.EqualFold(cur, reqModel) {
			return nil
		}
	}
	resp, err := s.callRPC(ctx, "session/set_model", map[string]any{
		"sessionId": sessionID,
		"modelId":   reqModel,
	})
	if err != nil {
		if ferr := s.fatalErr(); ferr != nil {
			return ferr
		}
		if errors.Is(err, security.ErrCanaryLeak) || errors.Is(err, security.ErrSecretDetected) ||
			errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return security.InvalidInputError("acp harness does not support requested --model selection")
	}
	if serr := scanDecodedJSONSecurity(sess, resp.Result); serr != nil {
		return serr
	}
	var setRes struct {
		CurrentModelID string `json:"currentModelId"`
		ModelID        string `json:"modelId"`
	}
	if len(resp.Result) > 0 && json.Unmarshal(resp.Result, &setRes) == nil {
		got := strings.TrimSpace(setRes.CurrentModelID)
		if got == "" {
			got = strings.TrimSpace(setRes.ModelID)
		}
		if got != "" && !strings.EqualFold(got, reqModel) {
			return security.InvalidInputError("acp harness did not switch to requested --model")
		}
	}
	return nil
}

type acpCraftSession struct {
	cp                *craftProcess
	cfg               CraftOpenConfig
	turns             craftTurnState
	nextID            atomic.Int64
	steeringSupported bool
	readerWG          sync.WaitGroup
	stdoutCh          chan struct{}

	pendingMu sync.Mutex
	pending   map[int64]chan acpRPCEnvelope
}

func (s *acpCraftSession) NativeSessionID() string {
	return s.turns.getNativeSessionID()
}

func (s *acpCraftSession) Events() <-chan domain.Event {
	return s.cp.sess.Events()
}

func (s *acpCraftSession) fatalErr() error {
	if cerr := s.cp.sess.canaryError(); cerr != nil {
		return cerr
	}
	return s.turns.getErr()
}

func (s *acpCraftSession) failAllPending() {
	s.pendingMu.Lock()
	for id, ch := range s.pending {
		close(ch)
		delete(s.pending, id)
	}
	s.pendingMu.Unlock()
}

func (s *acpCraftSession) callRPC(ctx context.Context, method string, params any) (acpRPCEnvelope, error) {
	id := s.nextID.Add(1)
	ch := make(chan acpRPCEnvelope, 1)

	s.pendingMu.Lock()
	select {
	case <-s.stdoutCh:
		s.pendingMu.Unlock()
		if ferr := s.fatalErr(); ferr != nil {
			return acpRPCEnvelope{}, ferr
		}
		return acpRPCEnvelope{}, security.PluginFailedError("acp stdout stream closed")
	default:
		s.pending[id] = ch
	}
	s.pendingMu.Unlock()

	if err := s.cp.writeJSONLine(ctx, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	}); err != nil {
		s.pendingMu.Lock()
		delete(s.pending, id)
		s.pendingMu.Unlock()
		if ferr := s.fatalErr(); ferr != nil {
			return acpRPCEnvelope{}, ferr
		}
		return acpRPCEnvelope{}, err
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			if ferr := s.fatalErr(); ferr != nil {
				return acpRPCEnvelope{}, ferr
			}
			return acpRPCEnvelope{}, security.PluginFailedError("acp closed stream before responding")
		}
		if resp.Error != nil {
			return acpRPCEnvelope{}, security.PluginFailedError("acp returned json-rpc error")
		}
		return resp, nil
	case <-s.stdoutCh:
		s.pendingMu.Lock()
		delete(s.pending, id)
		s.pendingMu.Unlock()
		if ferr := s.fatalErr(); ferr != nil {
			return acpRPCEnvelope{}, ferr
		}
		return acpRPCEnvelope{}, security.PluginFailedError("acp exited before responding")
	case <-ctx.Done():
		s.pendingMu.Lock()
		delete(s.pending, id)
		s.pendingMu.Unlock()
		if ferr := s.fatalErr(); ferr != nil {
			return acpRPCEnvelope{}, ferr
		}
		return acpRPCEnvelope{}, ctx.Err()
	}
}

func (s *acpCraftSession) handleLine(trimmed []byte) bool {
	redacted, fatalErr := scanAndRedactionCheck(s.cp.sess, trimmed)
	if fatalErr != nil {
		s.turns.recordErr(fatalErr)
		s.cp.sess.triggerCanaryAbort(fatalErr)
		s.cp.cancel()
		return false
	}

	var env acpRPCEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil || env.JSONRPC != "2.0" {
		s.turns.recordErr(security.PluginFailedError("acp craft agent sent invalid json-rpc frame"))
		s.cp.cancel()
		return false
	}

	if env.Method != "" {
		trimmedID := bytes.TrimSpace(env.ID)
		if len(trimmedID) > 0 && !bytes.Equal(trimmedID, []byte("null")) {
			s.handleServerRequest(trimmedID, env, redacted)
			return true
		}
		s.handleNotification(env, redacted)
		return true
	}

	if len(env.ID) == 0 || bytes.Equal(bytes.TrimSpace(env.ID), []byte("null")) {
		s.turns.recordErr(security.PluginFailedError("acp json-rpc response missing id"))
		s.cp.cancel()
		return false
	}
	var id int64
	if err := json.Unmarshal(env.ID, &id); err != nil {
		s.turns.recordErr(security.PluginFailedError("acp json-rpc response invalid id"))
		s.cp.cancel()
		return false
	}
	s.pendingMu.Lock()
	ch, ok := s.pending[id]
	if ok {
		delete(s.pending, id)
	}
	s.pendingMu.Unlock()
	if ok {
		ch <- env
	}
	return true
}

func (s *acpCraftSession) handleServerRequest(rawID json.RawMessage, env acpRPCEnvelope, redacted bool) {
	wctx, wcancel := context.WithTimeout(s.cp.procCtx, craftInterruptGrace)
	defer wcancel()

	if env.Method == "session/request_permission" {
		if redacted {
			s.cp.sess.emit(domain.Event{
				Type:    "security.redacted",
				Summary: "output redacted: secret pattern detected",
				Metadata: map[string]string{
					"stream": "acp",
					"method": env.Method,
				},
			})
			_ = s.cp.writeJSONLine(wctx, buildACPPermissionResponse(rawID, PermissionDecision{Allow: false}))
			return
		}
		req := parseACPPermissionRequest(rawID, env.Params)
		dec := mediateCraftPermission(s.cp.procCtx, s.cp.sess, s.cfg.ReadOnly, s.cfg.OnPermission, req)
		_ = s.cp.writeJSONLine(wctx, buildACPPermissionResponse(rawID, dec))
		return
	}
	_ = s.cp.writeJSONLine(wctx, map[string]any{
		"jsonrpc": "2.0",
		"id":      rawID,
		"error": map[string]any{
			"code":    -32601,
			"message": "method not found",
		},
	})
}

func (s *acpCraftSession) handleNotification(env acpRPCEnvelope, redacted bool) {
	if redacted {
		s.cp.sess.emit(domain.Event{
			Type:    "security.redacted",
			Summary: "output redacted: secret pattern detected",
			Metadata: map[string]string{
				"stream": "acp",
				"method": env.Method,
			},
		})
		return
	}
	if env.Method != "session/update" {
		return
	}
	var upd acpSessionUpdateParams
	if json.Unmarshal(env.Params, &upd) != nil {
		return
	}
	switch upd.Update.SessionUpdate {
	case "agent_message_chunk":
		if upd.Update.Content.Text != "" {
			s.turns.appendText(upd.Update.Content.Text)
			s.cp.sess.emitSafeLine("agent.delta", "acp", upd.Update.Content.Text, nil)
		}
	case "tool_call":
		s.turns.incToolCalls()
		title := upd.Update.Title
		if title == "" {
			title = "tool_call"
		}
		s.cp.sess.emitSafeLine("tool.call", "acp", title, map[string]string{
			"tool_name": title,
			"status":    upd.Update.Status,
		})
	case "tool_call_update":
		txt := upd.Update.Content.Text
		if txt == "" {
			txt = upd.Update.Message
		}
		s.cp.sess.emitSafeLine("tool.result", "acp", txt, map[string]string{
			"status": upd.Update.Status,
		})
	default:
		txt := upd.Update.Content.Text
		if txt == "" {
			txt = upd.Update.Message
		}
		if txt != "" {
			s.turns.appendText(txt)
			s.cp.sess.emitSafeLine("agent.message", "acp", txt, map[string]string{
				"update_type": upd.Update.SessionUpdate,
			})
		}
	}
}

func (s *acpCraftSession) RunTurn(ctx context.Context, input TurnInput) (TurnResult, error) {
	if err := s.cp.sess.checkOutboundText(input.Prompt); err != nil {
		return TurnResult{}, err
	}
	if _, err := s.turns.startTurn(); err != nil {
		return TurnResult{}, err
	}
	prompt := mergeQueuedPrompt(input.Prompt, s.turns.takeQueued())

	s.cp.sess.emit(domain.Event{
		Type:    "turn.started",
		Summary: "started acp turn",
		Metadata: map[string]string{
			"role": input.Role,
		},
	})

	resp, err := s.callRPC(ctx, "session/prompt", map[string]any{
		"sessionId": s.turns.getNativeSessionID(),
		"prompt": []map[string]string{
			{"type": "text", "text": prompt},
		},
	})
	if err != nil {
		if ctx.Err() != nil {
			_ = s.Interrupt(context.Background())
		}
		if ferr := s.fatalErr(); ferr != nil {
			err = ferr
		}
		s.turns.cancelActiveTurn()
		return TurnResult{IsError: true}, err
	}
	if ferr := s.fatalErr(); ferr != nil {
		s.turns.cancelActiveTurn()
		return TurnResult{IsError: true}, ferr
	}
	if serr := scanDecodedJSONSecurity(s.cp.sess, resp.Result); serr != nil {
		s.turns.cancelActiveTurn()
		return TurnResult{IsError: true}, serr
	}

	var parsed struct {
		StopReason string `json:"stopReason"`
	}
	_ = json.Unmarshal(resp.Result, &parsed)
	stopReason := parsed.StopReason
	if stopReason == "" {
		stopReason = "end_turn"
	}

	s.turns.mu.Lock()
	text := s.turns.activeText.String()
	toolCalls := s.turns.activeToolCalls
	usage := s.turns.activeUsage
	s.turns.activeDone = nil
	s.turns.mu.Unlock()

	s.cp.sess.emit(domain.Event{
		Type:    "turn.completed",
		Summary: "completed acp turn",
		Metadata: map[string]string{
			"stop_reason": stopReason,
			"session_id":  s.turns.getNativeSessionID(),
		},
	})

	return TurnResult{
		NativeSessionID: s.turns.getNativeSessionID(),
		AssistantText:   text,
		StopReason:      stopReason,
		ToolCalls:       toolCalls,
		Usage:           usage,
		IsError:         false,
	}, nil
}

func (s *acpCraftSession) Steer(ctx context.Context, message string) error {
	if err := s.cp.sess.checkOutboundText(message); err != nil {
		return err
	}
	params := map[string]any{
		"sessionId": s.turns.getNativeSessionID(),
		"prompt": []map[string]string{
			{"type": "text", "text": message},
		},
	}
	if s.steeringSupported {
		params["_meta"] = map[string]any{
			"steering": true,
		}
	}
	_, err := s.callRPC(ctx, "session/prompt", params)
	return err
}

func (s *acpCraftSession) Queue(_ context.Context, message string) error {
	if err := s.cp.sess.checkOutboundText(message); err != nil {
		return err
	}
	s.turns.enqueue(message)
	return nil
}

func (s *acpCraftSession) Interrupt(ctx context.Context) error {
	wctx, wcancel := context.WithTimeout(ctx, craftInterruptGrace)
	defer wcancel()
	err := s.cp.writeJSONLine(wctx, map[string]any{
		"jsonrpc": "2.0",
		"method":  "session/cancel",
		"params": map[string]string{
			"sessionId": s.turns.getNativeSessionID(),
		},
	})
	if err != nil {
		s.cp.interruptHost()
	}
	return err
}

func (s *acpCraftSession) Close(_ context.Context) error {
	s.cp.closeAll(func() {
		s.readerWG.Wait()
	}, s.fatalErr())
	return nil
}

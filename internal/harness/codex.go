package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// CodexCraftHarness drives Codex CLI via `codex app-server --listen stdio://`,
// parsing JSON-RPC NDJSON frames while gracefully tolerating omitted `"jsonrpc":"2.0"`
// fields per the observed Codex app-server wire format.
type CodexCraftHarness struct{}

// Name returns "codex".
func (h *CodexCraftHarness) Name() string {
	return "codex"
}

// Detect probes PATH for the local codex CLI binary.
func (h *CodexCraftHarness) Detect(_ context.Context) (HarnessInfo, error) {
	binPath, err := exec.LookPath("codex")
	return HarnessInfo{
		Name:              h.Name(),
		Available:         err == nil,
		BinaryPath:        binPath,
		SupportsResume:    true,
		SupportsSteer:     true,
		SupportsInterrupt: true,
		Protocols:         []string{"codex-app-server"},
	}, nil
}

// BuildCodexArgv constructs the codex app-server command line for cfg.
func BuildCodexArgv(cfg CraftOpenConfig) []string {
	if len(cfg.Command) > 0 {
		return append([]string(nil), cfg.Command...)
	}
	argv := []string{"codex", "app-server", "--listen", "stdio://"}
	if strings.TrimSpace(cfg.Model) != "" {
		argv = append(argv, "-c", "model="+strings.TrimSpace(cfg.Model))
	}
	if cfg.ReadOnly {
		argv = append(argv, "-c", "sandbox_mode=read-only")
	}
	return argv
}

type codexRPCFrame struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *acpRPCError    `json:"error,omitempty"`
}

// Open launches codex app-server, executes initialize + thread/start (or thread/resume),
// and streams structured events and permission approvals.
func (h *CodexCraftHarness) Open(ctx context.Context, cfg CraftOpenConfig) (CraftSessionHandle, error) {
	argv := BuildCodexArgv(cfg)
	extraEnv := []string{"OAP_TRUST_MODE=" + string(cfg.Mode)}
	cp, err := startCraftProcess(h.Name(), cfg, argv, extraEnv)
	if err != nil {
		return nil, err
	}

	s := &codexCraftSession{
		cp:       cp,
		cfg:      cfg,
		pending:  make(map[int64]chan codexRPCFrame),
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
		errFinal := s.fatalErr()
		if errFinal == nil {
			errFinal = security.PluginFailedError("codex app-server exited before completing turn")
		}
		s.turns.completeTurn("eof", "", true, errFinal)
	}()

	hsCtx, hsCancel := context.WithTimeout(ctx, craftHandshakeTimeout)
	defer hsCancel()

	initResp, err := s.callRPC(hsCtx, "initialize", map[string]any{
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

	cwd := resolveACPCwd(cfg.WorkDir, cfg.Instance)

	sandboxPolicy := "workspace-write"
	if cfg.ReadOnly {
		sandboxPolicy = "read-only"
	}

	var threadResp codexRPCFrame
	if strings.TrimSpace(cfg.ResumeSessionID) != "" {
		resumeParams := map[string]any{
			"threadId": strings.TrimSpace(cfg.ResumeSessionID),
			"cwd":      cwd,
			"sandbox":  sandboxPolicy,
		}
		if strings.TrimSpace(cfg.Model) != "" {
			resumeParams["model"] = strings.TrimSpace(cfg.Model)
		}
		threadResp, err = s.callRPC(hsCtx, "thread/resume", resumeParams)
	} else {
		params := map[string]any{
			"cwd":     cwd,
			"sandbox": sandboxPolicy,
		}
		if strings.TrimSpace(cfg.Model) != "" {
			params["model"] = strings.TrimSpace(cfg.Model)
		}
		threadResp, err = s.callRPC(hsCtx, "thread/start", params)
	}
	if err != nil {
		_ = s.Close(context.Background())
		return nil, err
	}
	if serr := scanDecodedJSONSecurity(cp.sess, threadResp.Result); serr != nil {
		_ = s.Close(context.Background())
		return nil, serr
	}

	if tid := extractCodexThreadID(threadResp.Result); tid != "" {
		s.turns.setNativeSessionID(tid)
	} else if strings.TrimSpace(cfg.ResumeSessionID) != "" {
		s.turns.setNativeSessionID(strings.TrimSpace(cfg.ResumeSessionID))
	}
	if s.turns.getNativeSessionID() == "" {
		_ = s.Close(context.Background())
		return nil, security.PluginFailedError("codex thread handshake missing threadId")
	}
	return s, nil
}

func extractCodexThreadID(raw json.RawMessage) string {
	var parsed struct {
		ThreadID string `json:"threadId"`
		Thread   *struct {
			ID string `json:"id"`
		} `json:"thread"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return ""
	}
	if strings.TrimSpace(parsed.ThreadID) != "" {
		return strings.TrimSpace(parsed.ThreadID)
	}
	if parsed.Thread != nil && strings.TrimSpace(parsed.Thread.ID) != "" {
		return strings.TrimSpace(parsed.Thread.ID)
	}
	return ""
}

func extractCodexTurnID(raw json.RawMessage) string {
	var parsed struct {
		TurnID string `json:"turnId"`
		Turn   *struct {
			ID string `json:"id"`
		} `json:"turn"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return ""
	}
	if strings.TrimSpace(parsed.TurnID) != "" {
		return strings.TrimSpace(parsed.TurnID)
	}
	if parsed.Turn != nil && strings.TrimSpace(parsed.Turn.ID) != "" {
		return strings.TrimSpace(parsed.Turn.ID)
	}
	return ""
}

type codexCraftSession struct {
	cp       *craftProcess
	cfg      CraftOpenConfig
	turns    craftTurnState
	nextID   atomic.Int64
	readerWG sync.WaitGroup
	stdoutCh chan struct{}

	pendingMu    sync.Mutex
	pending      map[int64]chan codexRPCFrame
	turnIDMu     sync.Mutex
	activeTurnID string
}

func (s *codexCraftSession) NativeSessionID() string {
	return s.turns.getNativeSessionID()
}

func (s *codexCraftSession) Events() <-chan domain.Event {
	return s.cp.sess.Events()
}

func (s *codexCraftSession) fatalErr() error {
	if cerr := s.cp.sess.canaryError(); cerr != nil {
		return cerr
	}
	return s.turns.getErr()
}

func (s *codexCraftSession) failAllPending() {
	s.pendingMu.Lock()
	for id, ch := range s.pending {
		close(ch)
		delete(s.pending, id)
	}
	s.pendingMu.Unlock()
}

func (s *codexCraftSession) callRPC(ctx context.Context, method string, params any) (codexRPCFrame, error) {
	id := s.nextID.Add(1)
	ch := make(chan codexRPCFrame, 1)

	s.pendingMu.Lock()
	select {
	case <-s.stdoutCh:
		s.pendingMu.Unlock()
		return codexRPCFrame{}, security.PluginFailedError("codex stdout stream closed")
	default:
		s.pending[id] = ch
	}
	s.pendingMu.Unlock()

	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	}
	if err := s.cp.writeJSONLine(ctx, req); err != nil {
		s.pendingMu.Lock()
		delete(s.pending, id)
		s.pendingMu.Unlock()
		return codexRPCFrame{}, err
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			if ferr := s.fatalErr(); ferr != nil {
				return codexRPCFrame{}, ferr
			}
			return codexRPCFrame{}, security.PluginFailedError("codex closed stream before responding")
		}
		if resp.Error != nil {
			return codexRPCFrame{}, security.PluginFailedError("codex returned json-rpc error")
		}
		return resp, nil
	case <-s.stdoutCh:
		s.pendingMu.Lock()
		delete(s.pending, id)
		s.pendingMu.Unlock()
		if ferr := s.fatalErr(); ferr != nil {
			return codexRPCFrame{}, ferr
		}
		return codexRPCFrame{}, security.PluginFailedError("codex exited before responding")
	case <-ctx.Done():
		s.pendingMu.Lock()
		delete(s.pending, id)
		s.pendingMu.Unlock()
		if ferr := s.fatalErr(); ferr != nil {
			return codexRPCFrame{}, ferr
		}
		return codexRPCFrame{}, ctx.Err()
	}
}

func (s *codexCraftSession) handleLine(trimmed []byte) bool {
	redacted, fatalErr := scanAndRedactionCheck(s.cp.sess, trimmed)
	if fatalErr != nil {
		s.turns.recordErr(fatalErr)
		s.cp.sess.triggerCanaryAbort(fatalErr)
		s.cp.cancel()
		return false
	}

	// Codex app-server intentionally omits `"jsonrpc":"2.0"`; dispatch on method/id.
	var frame codexRPCFrame
	if err := json.Unmarshal(trimmed, &frame); err != nil {
		s.turns.recordErr(security.PluginFailedError("codex sent invalid json frame"))
		s.cp.cancel()
		return false
	}

	if frame.Method != "" {
		trimmedID := bytes.TrimSpace(frame.ID)
		if len(trimmedID) > 0 && !bytes.Equal(trimmedID, []byte("null")) {
			s.handleServerRequest(trimmedID, frame, redacted)
			return true
		}
		s.handleNotification(frame, redacted)
		return true
	}

	if len(frame.ID) == 0 || bytes.Equal(bytes.TrimSpace(frame.ID), []byte("null")) {
		s.turns.recordErr(security.PluginFailedError("codex json-rpc response missing id"))
		s.cp.cancel()
		return false
	}
	var id int64
	if err := json.Unmarshal(frame.ID, &id); err != nil {
		s.turns.recordErr(security.PluginFailedError("codex json-rpc response invalid id"))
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
		ch <- frame
	}
	return true
}

func (s *codexCraftSession) handleServerRequest(rawID json.RawMessage, frame codexRPCFrame, redacted bool) {
	wctx, wcancel := context.WithTimeout(s.cp.procCtx, craftInterruptGrace)
	defer wcancel()

	switch frame.Method {
	case "item/commandExecution/requestApproval", "item/fileChange/requestApproval", "item/permissions/requestApproval":
		if redacted {
			s.cp.sess.emit(domain.Event{
				Type:    "security.redacted",
				Summary: "output redacted: secret pattern detected",
				Metadata: map[string]string{
					"stream": "codex",
					"method": frame.Method,
				},
			})
			_ = s.cp.writeJSONLine(wctx, map[string]any{
				"id": rawID,
				"result": map[string]string{
					"decision": "decline",
				},
			})
			return
		}
		var p struct {
			Command string `json:"command"`
			Path    string `json:"path"`
			Reason  string `json:"reason"`
		}
		_ = json.Unmarshal(frame.Params, &p)
		dec := mediateCraftPermission(s.cp.procCtx, s.cp.sess, s.cfg.ReadOnly, s.cfg.OnPermission, PermissionRequest{
			ID:        string(rawID),
			Tool:      frame.Method,
			Action:    p.Reason,
			Command:   p.Command,
			Path:      p.Path,
			RawMethod: frame.Method,
		})
		decisionStr := "decline"
		if dec.Allow {
			decisionStr = "accept"
		}
		_ = s.cp.writeJSONLine(wctx, map[string]any{
			"id": rawID,
			"result": map[string]string{
				"decision": decisionStr,
			},
		})
	default:
		_ = s.cp.writeJSONLine(wctx, map[string]any{
			"id": rawID,
			"error": map[string]any{
				"code":    -32601,
				"message": "method not found",
			},
		})
	}
}

func (s *codexCraftSession) handleNotification(frame codexRPCFrame, redacted bool) {
	if redacted {
		s.cp.sess.emit(domain.Event{
			Type:    "security.redacted",
			Summary: "output redacted: secret pattern detected",
			Metadata: map[string]string{
				"stream": "codex",
				"method": frame.Method,
			},
		})
		if frame.Method == "turn/completed" {
			s.turns.completeTurn("end_turn", "[REDACTED]", false, nil)
		}
		return
	}

	switch frame.Method {
	case "thread/started":
		if tid := extractCodexThreadID(frame.Params); tid != "" {
			s.turns.setNativeSessionID(tid)
		}
	case "turn/started":
		if tid := extractCodexTurnID(frame.Params); tid != "" {
			s.turnIDMu.Lock()
			s.activeTurnID = tid
			s.turnIDMu.Unlock()
		}
	case "item/agentMessage/delta":
		var p struct {
			Delta string `json:"delta"`
		}
		if json.Unmarshal(frame.Params, &p) == nil && p.Delta != "" {
			s.turns.appendText(p.Delta)
			s.cp.sess.emitSafeLine("agent.delta", "codex", p.Delta, nil)
		}
	case "item/started":
		var p struct {
			Item struct {
				ID   string `json:"id"`
				Type string `json:"type"`
				Name string `json:"name"`
			} `json:"item"`
		}
		if json.Unmarshal(frame.Params, &p) == nil && p.Item.Type != "" && p.Item.Type != "agentMessage" {
			s.turns.incToolCalls()
			name := p.Item.Name
			if name == "" {
				name = p.Item.Type
			}
			s.cp.sess.emitSafeLine("tool.call", "codex", name, map[string]string{
				"tool_name": name,
				"item_id":   p.Item.ID,
			})
		}
	case "item/completed":
		var p struct {
			Item struct {
				ID     string `json:"id"`
				Type   string `json:"type"`
				Text   string `json:"text"`
				Output string `json:"output"`
			} `json:"item"`
		}
		if json.Unmarshal(frame.Params, &p) == nil {
			if p.Item.Type == "agentMessage" && p.Item.Text != "" {
				s.turns.setFinalText(p.Item.Text)
				s.cp.sess.emitSafeLine("agent.message", "codex", p.Item.Text, nil)
			} else if p.Item.Type != "" && p.Item.Type != "agentMessage" {
				s.cp.sess.emitSafeLine("tool.result", "codex", p.Item.Output, map[string]string{
					"item_id":   p.Item.ID,
					"item_type": p.Item.Type,
				})
			}
		}
	case "item/commandExecution/outputDelta", "item/fileChange/patchUpdated":
		var p struct {
			Delta string `json:"delta"`
			Patch string `json:"patch"`
		}
		if json.Unmarshal(frame.Params, &p) == nil {
			txt := p.Delta
			if txt == "" {
				txt = p.Patch
			}
			if txt != "" {
				s.cp.sess.emitSafeLine("tool.result", "codex", txt, map[string]string{"method": frame.Method})
			}
		}
	case "thread/tokenUsage/updated":
		var p struct {
			InputTokens  int64  `json:"inputTokens"`
			OutputTokens int64  `json:"outputTokens"`
			Model        string `json:"model"`
		}
		if json.Unmarshal(frame.Params, &p) == nil {
			s.turns.addUsage(domain.UsageSummary{
				Requests:     1,
				InputTokens:  p.InputTokens,
				OutputTokens: p.OutputTokens,
				Providers:    []string{"openai"},
				LastModel:    p.Model,
			})
		}
	case "turn/completed":
		var p struct {
			Status string `json:"status"`
			Error  string `json:"error"`
		}
		_ = json.Unmarshal(frame.Params, &p)
		stopReason := p.Status
		if stopReason == "" {
			stopReason = "completed"
		}
		isErr := stopReason == "failed" || p.Error != ""
		s.turnIDMu.Lock()
		s.activeTurnID = ""
		s.turnIDMu.Unlock()
		s.cp.sess.emit(domain.Event{
			Type:    "turn.completed",
			Summary: "completed codex turn",
			Metadata: map[string]string{
				"stop_reason": stopReason,
				"session_id":  s.turns.getNativeSessionID(),
			},
		})
		s.turns.completeTurn(stopReason, "", isErr, nil)
	}
}

func (s *codexCraftSession) RunTurn(ctx context.Context, input TurnInput) (TurnResult, error) {
	if err := s.cp.sess.checkOutboundText(input.Prompt); err != nil {
		return TurnResult{}, err
	}
	doneCh, err := s.turns.startTurn()
	if err != nil {
		return TurnResult{}, err
	}
	prompt := mergeQueuedPrompt(input.Prompt, s.turns.takeQueued())

	s.cp.sess.emit(domain.Event{
		Type:    "turn.started",
		Summary: "started codex turn",
		Metadata: map[string]string{
			"role": input.Role,
		},
	})

	resp, err := s.callRPC(ctx, "turn/start", map[string]any{
		"threadId": s.turns.getNativeSessionID(),
		"input": []map[string]string{
			{"type": "text", "text": prompt},
		},
	})
	if err != nil {
		if ferr := s.fatalErr(); ferr != nil {
			err = ferr
		}
		s.turns.completeTurn("error", "", true, err)
		return TurnResult{IsError: true}, err
	}
	if tid := extractCodexTurnID(resp.Result); tid != "" {
		s.turnIDMu.Lock()
		s.activeTurnID = tid
		s.turnIDMu.Unlock()
	}

	return awaitCraftTurn(ctx, doneCh, s.stdoutCh, &s.turns, s.fatalErr, s.Interrupt,
		security.PluginFailedError("codex app-server exited before completing turn"))
}

func (s *codexCraftSession) Steer(ctx context.Context, message string) error {
	if err := s.cp.sess.checkOutboundText(message); err != nil {
		return err
	}
	s.turnIDMu.Lock()
	turnID := s.activeTurnID
	s.turnIDMu.Unlock()
	params := map[string]any{
		"threadId": s.turns.getNativeSessionID(),
		"input": []map[string]string{
			{"type": "text", "text": message},
		},
	}
	if turnID != "" {
		params["turnId"] = turnID
	}
	_, err := s.callRPC(ctx, "turn/steer", params)
	return err
}

func (s *codexCraftSession) Queue(_ context.Context, message string) error {
	if err := s.cp.sess.checkOutboundText(message); err != nil {
		return err
	}
	s.turns.enqueue(message)
	return nil
}

func (s *codexCraftSession) Interrupt(ctx context.Context) error {
	s.turnIDMu.Lock()
	turnID := s.activeTurnID
	s.turnIDMu.Unlock()
	params := map[string]any{
		"threadId": s.turns.getNativeSessionID(),
	}
	if turnID != "" {
		params["turnId"] = turnID
	}
	wctx, wcancel := context.WithTimeout(ctx, craftInterruptGrace)
	defer wcancel()
	_, err := s.callRPC(wctx, "turn/interrupt", params)
	if err != nil {
		s.cp.interruptHost()
	}
	return err
}

func (s *codexCraftSession) Close(_ context.Context) error {
	s.cp.closeAll(func() {
		s.readerWG.Wait()
	}, s.fatalErr())
	return nil
}

package harness

import (
	"context"
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// ClaudeCraftHarness drives Claude Code via bidirectional NDJSON stream-json
// (`claude --bare -p --input-format stream-json --output-format stream-json --verbose`)
// honoring Dual-Mode boundaries (Mode A preserves user login without touching OAuth
// tokens; Mode B routes commercial ANTHROPIC_API_KEY via host proxy + oap shim).
type ClaudeCraftHarness struct{}

// Name returns "claude".
func (h *ClaudeCraftHarness) Name() string {
	return "claude"
}

// Detect probes PATH for the local claude CLI binary.
func (h *ClaudeCraftHarness) Detect(_ context.Context) (HarnessInfo, error) {
	binPath, err := exec.LookPath("claude")
	return HarnessInfo{
		Name:              h.Name(),
		Available:         err == nil,
		BinaryPath:        binPath,
		SupportsResume:    true,
		SupportsSteer:     true,
		SupportsInterrupt: true,
		Protocols:         []string{"claude-stream-json"},
	}, nil
}

// BuildClaudeArgv constructs the safe claude stream-json command line for cfg.
func BuildClaudeArgv(cfg CraftOpenConfig) []string {
	var argv []string
	if len(cfg.Command) > 0 {
		argv = append(argv, cfg.Command...)
	} else {
		argv = []string{
			"claude",
			"--bare",
			"-p",
			"--input-format", "stream-json",
			"--output-format", "stream-json",
			"--verbose",
			"--strict-mcp-config",
		}
		if strings.TrimSpace(cfg.Model) != "" {
			argv = append(argv, "--model", strings.TrimSpace(cfg.Model))
		}
		if strings.TrimSpace(cfg.ResumeSessionID) != "" {
			argv = append(argv, "--resume", strings.TrimSpace(cfg.ResumeSessionID))
		}
		permMode := strings.TrimSpace(cfg.PermissionMode)
		if cfg.ReadOnly {
			permMode = "plan"
		} else if permMode == "" {
			permMode = "acceptEdits"
		}
		argv = append(argv, "--permission-mode", permMode)
	}
	return argv
}

type claudeFrame struct {
	Type      string          `json:"type"`
	Subtype   string          `json:"subtype,omitempty"`
	SessionID string          `json:"session_id,omitempty"`
	RequestID string          `json:"request_id,omitempty"`
	Model     string          `json:"model,omitempty"`
	Result    string          `json:"result,omitempty"`
	IsError   bool            `json:"is_error,omitempty"`
	Stop      string          `json:"stop_reason,omitempty"`
	CostUSD   float64         `json:"total_cost_usd,omitempty"`
	Usage     *claudeUsage    `json:"usage,omitempty"`
	Message   *claudeMessage  `json:"message,omitempty"`
	Event     *claudeStreamEv `json:"event,omitempty"`
	Request   json.RawMessage `json:"request,omitempty"`
}

type claudeUsage struct {
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
}

type claudeMessage struct {
	Role    string               `json:"role"`
	Content []claudeContentBlock `json:"content"`
}

type claudeContentBlock struct {
	Type      string `json:"type"`
	Text      string `json:"text,omitempty"`
	ID        string `json:"id,omitempty"`
	Name      string `json:"name,omitempty"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	Content   string `json:"content,omitempty"`
}

type claudeStreamEv struct {
	Type  string `json:"type"`
	Delta *struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"delta,omitempty"`
}

type claudeControlPermReq struct {
	Subtype  string         `json:"subtype"`
	ToolName string         `json:"tool_name,omitempty"`
	Input    map[string]any `json:"input,omitempty"`
}

// Open launches a persistent Claude stream-json session.
func (h *ClaudeCraftHarness) Open(_ context.Context, cfg CraftOpenConfig) (CraftSessionHandle, error) {
	argv := BuildClaudeArgv(cfg)
	extraEnv := []string{"OAP_TRUST_MODE=" + string(cfg.Mode)}
	cp, err := startCraftProcess(h.Name(), cfg, argv, extraEnv)
	if err != nil {
		return nil, err
	}

	s := &claudeCraftSession{
		cp:       cp,
		cfg:      cfg,
		stdoutCh: make(chan struct{}),
	}
	if cfg.ResumeSessionID != "" {
		s.turns.setNativeSessionID(cfg.ResumeSessionID)
	}

	s.readerWG.Add(1)
	go func() {
		defer s.readerWG.Done()
		defer close(s.stdoutCh)
		readStrictLFJSONLines(cp.stdoutR, cp.sess, s.handleLine, func(ferr error) {
			s.turns.recordErr(ferr)
			cp.cancel()
		})
		// Unblock any active turn if stdout closed before emitting a result frame.
		errFinal := s.fatalErr()
		if errFinal == nil {
			errFinal = security.PluginFailedError("claude session exited before completing turn")
		}
		s.turns.completeTurn("eof", "", true, errFinal)
	}()

	return s, nil
}

type claudeCraftSession struct {
	cp       *craftProcess
	cfg      CraftOpenConfig
	turns    craftTurnState
	reqSeq   atomic.Int64
	readerWG sync.WaitGroup
	stdoutCh chan struct{}
}

func (s *claudeCraftSession) NativeSessionID() string {
	return s.turns.getNativeSessionID()
}

func (s *claudeCraftSession) Events() <-chan domain.Event {
	return s.cp.sess.Events()
}

func (s *claudeCraftSession) fatalErr() error {
	if cerr := s.cp.sess.canaryError(); cerr != nil {
		return cerr
	}
	return s.turns.getErr()
}

func (s *claudeCraftSession) handleLine(trimmed []byte) bool {
	redacted, fatalErr := scanAndRedactionCheck(s.cp.sess, trimmed)
	if fatalErr != nil {
		s.turns.recordErr(fatalErr)
		s.cp.sess.triggerCanaryAbort(fatalErr)
		s.cp.cancel()
		return false
	}

	var frame claudeFrame
	if err := json.Unmarshal(trimmed, &frame); err != nil {
		s.turns.recordErr(security.PluginFailedError("claude emitted invalid stream-json frame"))
		s.cp.cancel()
		return false
	}
	if frame.SessionID != "" && !redacted {
		s.turns.setNativeSessionID(frame.SessionID)
	}

	if redacted {
		s.cp.sess.emit(domain.Event{
			Type:    "security.redacted",
			Summary: "output redacted: secret pattern detected",
			Metadata: map[string]string{
				"stream": "claude",
				"type":   frame.Type,
			},
		})
		switch frame.Type {
		case "control_request":
			s.writeControlDeny(frame.RequestID, "permission request redacted: secret pattern detected")
		case "result":
			s.completeFromResult(frame, true)
		}
		return true
	}

	switch frame.Type {
	case "system":
		meta := map[string]string{"subtype": frame.Subtype}
		if frame.Model != "" {
			meta["model"] = frame.Model
		}
		if frame.SessionID != "" {
			meta["session_id"] = frame.SessionID
		}
		s.cp.sess.emitSafeLine("session.init", "claude", "claude stream initialized", meta)
	case "stream_event":
		if frame.Event != nil && frame.Event.Delta != nil && frame.Event.Delta.Text != "" {
			s.turns.appendText(frame.Event.Delta.Text)
			s.cp.sess.emitSafeLine("agent.delta", "claude", frame.Event.Delta.Text, nil)
		}
	case "assistant":
		if frame.Message != nil {
			var combinedText strings.Builder
			for _, blk := range frame.Message.Content {
				switch blk.Type {
				case "text":
					if blk.Text != "" {
						combinedText.WriteString(blk.Text)
						s.cp.sess.emitSafeLine("agent.message", "claude", blk.Text, nil)
					}
				case "tool_use":
					s.turns.incToolCalls()
					s.cp.sess.emitSafeLine("tool.call", "claude", blk.Name, map[string]string{
						"tool_name":   blk.Name,
						"tool_use_id": blk.ID,
					})
				}
			}
			if combinedText.Len() > 0 {
				s.turns.setFinalText(combinedText.String())
			}
		}
	case "user", "tool_result":
		if frame.Message != nil {
			for _, blk := range frame.Message.Content {
				if blk.Type == "tool_result" {
					s.cp.sess.emitSafeLine("tool.result", "claude", blk.Content, map[string]string{
						"tool_use_id": blk.ToolUseID,
					})
				}
			}
		}
	case "control_request":
		s.handleControlRequest(frame)
	case "result":
		s.completeFromResult(frame, false)
	}
	return true
}

func (s *claudeCraftSession) handleControlRequest(frame claudeFrame) {
	var perm claudeControlPermReq
	_ = json.Unmarshal(frame.Request, &perm)
	toolName := strings.TrimSpace(perm.ToolName)
	if toolName == "" {
		toolName = strings.TrimSpace(perm.Subtype)
	}
	req := PermissionRequest{
		ID:        frame.RequestID,
		Tool:      toolName,
		Action:    perm.Subtype,
		RawMethod: "control_request",
	}
	if perm.Input != nil {
		if cmdStr, ok := perm.Input["command"].(string); ok {
			req.Command = cmdStr
		}
		if pathStr, ok := perm.Input["file_path"].(string); ok {
			req.Path = pathStr
		}
	}
	dec := mediateCraftPermission(s.cp.procCtx, s.cp.sess, s.cfg.ReadOnly, s.cfg.OnPermission, req)
	behavior := "deny"
	if dec.Allow {
		behavior = "allow"
	}
	s.writeControlResponse(frame.RequestID, behavior, dec.Reason)
}

func (s *claudeCraftSession) writeControlDeny(requestID, reason string) {
	s.writeControlResponse(requestID, "deny", reason)
}

func (s *claudeCraftSession) writeControlResponse(requestID, behavior, reason string) {
	wctx, wcancel := context.WithTimeout(s.cp.procCtx, craftInterruptGrace)
	defer wcancel()
	_ = s.cp.writeJSONLine(wctx, map[string]any{
		"type":       "control_response",
		"request_id": requestID,
		"response": map[string]any{
			"subtype":  "success",
			"behavior": behavior,
			"message":  reason,
		},
	})
}

func (s *claudeCraftSession) completeFromResult(frame claudeFrame, redacted bool) {
	if frame.Usage != nil || frame.CostUSD > 0 {
		u := domain.UsageSummary{
			Requests:     1,
			EstimatedUSD: frame.CostUSD,
			Providers:    []string{"anthropic"},
			LastModel:    frame.Model,
		}
		if frame.Usage != nil {
			u.InputTokens = frame.Usage.InputTokens
			u.OutputTokens = frame.Usage.OutputTokens
		}
		s.turns.addUsage(u)
	}
	stopReason := frame.Stop
	if stopReason == "" {
		stopReason = frame.Subtype
	}
	if stopReason == "" {
		stopReason = "end_turn"
	}
	fallbackText := frame.Result
	if redacted {
		fallbackText = "[REDACTED]"
	}
	s.cp.sess.emit(domain.Event{
		Type:    "turn.completed",
		Summary: "completed claude turn",
		Metadata: map[string]string{
			"stop_reason": stopReason,
			"session_id":  s.turns.getNativeSessionID(),
		},
	})
	s.turns.completeTurn(stopReason, fallbackText, frame.IsError, nil)
}

func (s *claudeCraftSession) RunTurn(ctx context.Context, input TurnInput) (TurnResult, error) {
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
		Summary: "started claude turn",
		Metadata: map[string]string{
			"role": input.Role,
		},
	})

	payload := map[string]any{
		"type": "user",
		"message": map[string]any{
			"role": "user",
			"content": []map[string]string{
				{"type": "text", "text": prompt},
			},
		},
	}
	if sid := s.turns.getNativeSessionID(); sid != "" {
		payload["session_id"] = sid
	}
	if werr := s.cp.writeJSONLine(ctx, payload); werr != nil {
		if ferr := s.fatalErr(); ferr != nil {
			werr = ferr
		}
		s.turns.completeTurn("error", "", true, werr)
		return TurnResult{IsError: true}, werr
	}

	return awaitCraftTurn(ctx, doneCh, s.stdoutCh, &s.turns, s.fatalErr, s.Interrupt,
		security.PluginFailedError("claude session exited before completing turn"))
}

func (s *claudeCraftSession) Steer(ctx context.Context, message string) error {
	if err := s.cp.sess.checkOutboundText(message); err != nil {
		return err
	}
	payload := map[string]any{
		"type": "user",
		"message": map[string]any{
			"role": "user",
			"content": []map[string]string{
				{"type": "text", "text": message},
			},
		},
	}
	if sid := s.turns.getNativeSessionID(); sid != "" {
		payload["session_id"] = sid
	}
	return s.cp.writeJSONLine(ctx, payload)
}

func (s *claudeCraftSession) Queue(_ context.Context, message string) error {
	if err := s.cp.sess.checkOutboundText(message); err != nil {
		return err
	}
	s.turns.enqueue(message)
	return nil
}

func (s *claudeCraftSession) Interrupt(ctx context.Context) error {
	reqID := "oap-int-" + strconv.FormatInt(s.reqSeq.Add(1), 10)
	wctx, wcancel := context.WithTimeout(ctx, craftInterruptGrace)
	defer wcancel()
	err := s.cp.writeJSONLine(wctx, map[string]any{
		"type":       "control_request",
		"request_id": reqID,
		"request": map[string]string{
			"subtype": "interrupt",
		},
	})
	if err != nil {
		s.cp.interruptHost()
	}
	return err
}

func (s *claudeCraftSession) Close(_ context.Context) error {
	s.cp.closeAll(func() {
		s.readerWG.Wait()
	}, s.fatalErr())
	return nil
}

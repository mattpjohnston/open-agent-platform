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

// PiCraftHarness drives Pi (`pi --mode rpc`) using strict LF-only (0x0A) JSONL framing
// that preserves Unicode U+2028/U+2029 inside frames, mapping prompt, steer, follow_up,
// abort, and agent_settled events cleanly.
type PiCraftHarness struct{}

// Name returns "pi".
func (h *PiCraftHarness) Name() string {
	return "pi"
}

// Detect probes PATH for the local pi CLI binary.
func (h *PiCraftHarness) Detect(_ context.Context) (HarnessInfo, error) {
	binPath, err := exec.LookPath("pi")
	return HarnessInfo{
		Name:              h.Name(),
		Available:         err == nil,
		BinaryPath:        binPath,
		SupportsResume:    true,
		SupportsSteer:     true,
		SupportsInterrupt: true,
		Protocols:         []string{"pi-rpc-jsonl"},
	}, nil
}

// BuildPiArgv constructs the safe pi --mode rpc command line for cfg.
func BuildPiArgv(cfg CraftOpenConfig) []string {
	if len(cfg.Command) > 0 {
		return append([]string(nil), cfg.Command...)
	}
	argv := []string{"pi", "--mode", "rpc"}
	if strings.TrimSpace(cfg.Model) != "" {
		argv = append(argv, "--model", strings.TrimSpace(cfg.Model))
	}
	if strings.TrimSpace(cfg.ResumeSessionID) != "" {
		argv = append(argv, "--session", strings.TrimSpace(cfg.ResumeSessionID))
	}
	if cfg.ReadOnly {
		argv = append(argv, "--no-tools")
	}
	return argv
}

type piRPCFrame struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	Command   string `json:"command,omitempty"`
	Success   *bool  `json:"success,omitempty"`
	Error     string `json:"error,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	Delta     string `json:"delta,omitempty"`
	Text      string `json:"text,omitempty"`
	ToolName  string `json:"toolName,omitempty"`
	ToolCall  string `json:"toolCallId,omitempty"`
	Result    string `json:"result,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Data      *struct {
		SessionID string `json:"sessionId,omitempty"`
	} `json:"data,omitempty"`
	AssistantMessageEvent *struct {
		Type  string `json:"type"`
		Delta string `json:"delta"`
	} `json:"assistantMessageEvent,omitempty"`
	Message *struct {
		Role    string `json:"role"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage *struct {
			Input  int64 `json:"input"`
			Output int64 `json:"output"`
			Cost   *struct {
				Total float64 `json:"total"`
			} `json:"cost"`
		} `json:"usage"`
	} `json:"message,omitempty"`
}

// Open launches a persistent Pi RPC session using strict LF-only JSONL framing.
func (h *PiCraftHarness) Open(_ context.Context, cfg CraftOpenConfig) (CraftSessionHandle, error) {
	argv := BuildPiArgv(cfg)
	extraEnv := []string{"OAP_TRUST_MODE=" + string(cfg.Mode)}
	cp, err := startCraftProcess(h.Name(), cfg, argv, extraEnv)
	if err != nil {
		return nil, err
	}

	s := &piCraftSession{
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
		errFinal := s.fatalErr()
		if errFinal == nil {
			errFinal = security.PluginFailedError("pi rpc session exited before settling turn")
		}
		s.turns.completeTurn("eof", "", true, errFinal)
	}()

	return s, nil
}

type piCraftSession struct {
	cp       *craftProcess
	cfg      CraftOpenConfig
	turns    craftTurnState
	cmdSeq   atomic.Int64
	readerWG sync.WaitGroup
	stdoutCh chan struct{}
}

func (s *piCraftSession) NativeSessionID() string {
	return s.turns.getNativeSessionID()
}

func (s *piCraftSession) Events() <-chan domain.Event {
	return s.cp.sess.Events()
}

func (s *piCraftSession) fatalErr() error {
	if cerr := s.cp.sess.canaryError(); cerr != nil {
		return cerr
	}
	return s.turns.getErr()
}

func (s *piCraftSession) handleLine(trimmed []byte) bool {
	redacted, fatalErr := scanAndRedactionCheck(s.cp.sess, trimmed)
	if fatalErr != nil {
		s.turns.recordErr(fatalErr)
		s.cp.sess.triggerCanaryAbort(fatalErr)
		s.cp.cancel()
		return false
	}

	var frame piRPCFrame
	if err := json.Unmarshal(trimmed, &frame); err != nil {
		s.turns.recordErr(security.PluginFailedError("pi rpc emitted invalid jsonl frame"))
		s.cp.cancel()
		return false
	}
	if !redacted {
		if frame.SessionID != "" {
			s.turns.setNativeSessionID(frame.SessionID)
		} else if frame.Data != nil && frame.Data.SessionID != "" {
			s.turns.setNativeSessionID(frame.Data.SessionID)
		}
	}

	if redacted {
		s.cp.sess.emit(domain.Event{
			Type:    "security.redacted",
			Summary: "output redacted: secret pattern detected",
			Metadata: map[string]string{
				"stream": "pi",
				"type":   frame.Type,
			},
		})
		switch frame.Type {
		case "permission_request":
			wctx, wcancel := context.WithTimeout(s.cp.procCtx, craftInterruptGrace)
			_ = s.cp.writeJSONLine(wctx, map[string]any{
				"type":   "permission_response",
				"id":     frame.ID,
				"allow":  false,
				"reason": "permission request redacted: secret pattern detected",
			})
			wcancel()
		case "agent_settled", "agent_end":
			s.completeSettled(frame, true)
		}
		return true
	}

	switch frame.Type {
	case "session_info", "session_started":
		s.cp.sess.emitSafeLine("session.init", "pi", "pi rpc initialized", map[string]string{
			"session_id": s.turns.getNativeSessionID(),
		})
	case "response":
		if frame.Success != nil && !*frame.Success {
			s.turns.completeTurn("error", "", true, security.PluginFailedError("pi rpc command failed"))
		}
	case "message_update":
		delta := frame.Delta
		if delta == "" && frame.AssistantMessageEvent != nil {
			delta = frame.AssistantMessageEvent.Delta
		}
		if delta == "" {
			delta = frame.Text
		}
		if delta != "" {
			s.turns.appendText(delta)
			s.cp.sess.emitSafeLine("agent.delta", "pi", delta, nil)
		}
	case "message_end":
		if frame.Message != nil {
			if frame.Message.Usage != nil {
				u := domain.UsageSummary{
					Requests:     1,
					InputTokens:  frame.Message.Usage.Input,
					OutputTokens: frame.Message.Usage.Output,
				}
				if frame.Message.Usage.Cost != nil {
					u.EstimatedUSD = frame.Message.Usage.Cost.Total
				}
				s.turns.addUsage(u)
			}
			var combined strings.Builder
			for _, blk := range frame.Message.Content {
				if blk.Type == "text" && blk.Text != "" {
					combined.WriteString(blk.Text)
					s.cp.sess.emitSafeLine("agent.message", "pi", blk.Text, nil)
				}
			}
			if combined.Len() > 0 {
				s.turns.setFinalText(combined.String())
			}
		}
	case "tool_execution_start":
		s.turns.incToolCalls()
		s.cp.sess.emitSafeLine("tool.call", "pi", frame.ToolName, map[string]string{
			"tool_name":    frame.ToolName,
			"tool_call_id": frame.ToolCall,
		})
	case "tool_execution_end":
		s.cp.sess.emitSafeLine("tool.result", "pi", frame.Result, map[string]string{
			"tool_name":    frame.ToolName,
			"tool_call_id": frame.ToolCall,
		})
	case "permission_request":
		dec := mediateCraftPermission(s.cp.procCtx, s.cp.sess, s.cfg.ReadOnly, s.cfg.OnPermission, PermissionRequest{
			ID:        frame.ID,
			Tool:      frame.ToolName,
			RawMethod: "permission_request",
		})
		wctx, wcancel := context.WithTimeout(s.cp.procCtx, craftInterruptGrace)
		_ = s.cp.writeJSONLine(wctx, map[string]any{
			"type":   "permission_response",
			"id":     frame.ID,
			"allow":  dec.Allow,
			"reason": dec.Reason,
		})
		wcancel()
	case "agent_settled", "agent_end":
		s.completeSettled(frame, false)
	}
	return true
}

func (s *piCraftSession) completeSettled(frame piRPCFrame, redacted bool) {
	stopReason := frame.Reason
	if stopReason == "" {
		stopReason = "settled"
	}
	fallback := ""
	if redacted {
		fallback = "[REDACTED]"
	}
	s.cp.sess.emit(domain.Event{
		Type:    "turn.completed",
		Summary: "completed pi turn",
		Metadata: map[string]string{
			"stop_reason": stopReason,
			"session_id":  s.turns.getNativeSessionID(),
		},
	})
	s.turns.completeTurn(stopReason, fallback, frame.Error != "", nil)
}

func (s *piCraftSession) nextCmdID(prefix string) string {
	return prefix + "-" + strconv.FormatInt(s.cmdSeq.Add(1), 10)
}

func (s *piCraftSession) RunTurn(ctx context.Context, input TurnInput) (TurnResult, error) {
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
		Summary: "started pi turn",
		Metadata: map[string]string{
			"role": input.Role,
		},
	})

	if werr := s.cp.writeJSONLine(ctx, map[string]any{
		"id":      s.nextCmdID("prompt"),
		"type":    "prompt",
		"message": prompt,
	}); werr != nil {
		if ferr := s.fatalErr(); ferr != nil {
			werr = ferr
		}
		s.turns.completeTurn("error", "", true, werr)
		return TurnResult{IsError: true}, werr
	}

	return awaitCraftTurn(ctx, doneCh, s.stdoutCh, &s.turns, s.fatalErr, s.Interrupt,
		security.PluginFailedError("pi rpc session exited before settling turn"))
}

func (s *piCraftSession) Steer(ctx context.Context, message string) error {
	if err := s.cp.sess.checkOutboundText(message); err != nil {
		return err
	}
	return s.cp.writeJSONLine(ctx, map[string]any{
		"id":      s.nextCmdID("steer"),
		"type":    "steer",
		"message": message,
	})
}

func (s *piCraftSession) Queue(ctx context.Context, message string) error {
	if err := s.cp.sess.checkOutboundText(message); err != nil {
		return err
	}
	return s.cp.writeJSONLine(ctx, map[string]any{
		"id":      s.nextCmdID("follow"),
		"type":    "follow_up",
		"message": message,
	})
}

func (s *piCraftSession) Interrupt(ctx context.Context) error {
	wctx, wcancel := context.WithTimeout(ctx, craftInterruptGrace)
	defer wcancel()
	err := s.cp.writeJSONLine(wctx, map[string]any{
		"id":   s.nextCmdID("abort"),
		"type": "abort",
	})
	if err != nil {
		s.cp.interruptHost()
	}
	return err
}

func (s *piCraftSession) Close(_ context.Context) error {
	s.cp.closeAll(func() {
		s.readerWG.Wait()
	}, s.fatalErr())
	return nil
}

package harness

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// ExecCraftHarness adapts any turn-per-process CLI command to the CraftHarness contract.
type ExecCraftHarness struct{}

// Name returns "exec".
func (h *ExecCraftHarness) Name() string {
	return "exec"
}

// Detect reports "sh" availability for generic exec Craft sessions.
func (h *ExecCraftHarness) Detect(_ context.Context) (HarnessInfo, error) {
	binPath, err := exec.LookPath("sh")
	return HarnessInfo{
		Name:              h.Name(),
		Available:         err == nil,
		BinaryPath:        binPath,
		SupportsResume:    false,
		SupportsSteer:     false,
		SupportsInterrupt: true,
		Protocols:         []string{"exec"},
	}, nil
}

// Open constructs a turn-per-process ExecCraftHarness handle.
func (h *ExecCraftHarness) Open(_ context.Context, cfg CraftOpenConfig) (CraftSessionHandle, error) {
	backstop, env, err := validateCraftOpenConfig(cfg)
	if err != nil {
		return nil, err
	}
	if len(cfg.Command) == 0 || strings.TrimSpace(cfg.Command[0]) == "" {
		return nil, security.InvalidInputError("exec craft harness requires command")
	}
	cfg.Backstop = backstop
	cfg.Env = env

	sess := newSession(StartConfig{
		RunID:    cfg.SessionID,
		Backstop: backstop,
		Canary:   cfg.Canary,
	}, nil)
	sess.emit(domain.Event{
		Type:    "session.started",
		Summary: "started exec craft session",
		Metadata: map[string]string{
			"harness": h.Name(),
			"mode":    string(cfg.Mode),
		},
	})
	return &execCraftSession{
		cfg:  cfg,
		sess: sess,
	}, nil
}

type execCraftSession struct {
	cfg  CraftOpenConfig
	sess *Session

	mu        sync.Mutex
	turnCount int
	active    *craftProcess
	queued    []string
	closed    bool
}

func (s *execCraftSession) NativeSessionID() string {
	return ""
}

func (s *execCraftSession) Events() <-chan domain.Event {
	return s.sess.Events()
}

func (s *execCraftSession) RunTurn(ctx context.Context, input TurnInput) (TurnResult, error) {
	if err := s.sess.checkOutboundText(input.Prompt); err != nil {
		return TurnResult{}, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return TurnResult{}, security.InvalidInputError("craft session is closed")
	}
	s.turnCount++
	turnNum := s.turnCount
	queued := append([]string(nil), s.queued...)
	s.queued = nil
	s.mu.Unlock()

	prompt := mergeQueuedPrompt(input.Prompt, queued)

	s.sess.emit(domain.Event{
		Type:    "turn.started",
		Summary: "started exec turn",
		Metadata: map[string]string{
			"role": input.Role,
		},
	})

	turnCfg := s.cfg
	singleLinePrompt := strings.ReplaceAll(strings.ReplaceAll(prompt, "\r", " "), "\n", " ")
	extraEnv := []string{
		"OAP_PROMPT=" + singleLinePrompt,
		"OAP_CRAFT_ROLE=" + input.Role,
		"OAP_CRAFT_TURN=" + strconv.Itoa(turnNum),
	}

	cp, err := startCraftProcess("exec", turnCfg, turnCfg.Command, extraEnv)
	if err != nil {
		return TurnResult{}, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cp.closeAll(nil, nil)
		return TurnResult{}, security.InvalidInputError("craft session is closed")
	}
	s.active = cp
	s.mu.Unlock()

	// Deliver the full multiline prompt on stdin and close stdin cleanly so scripts reading
	// stdin receive the exact prompt + EOF without hanging.
	go func() {
		_ = cp.stdinWriter.writeContext(cp.procCtx, []byte(prompt+"\n"))
		_ = cp.stdinWriter.close()
	}()

	var (
		outLines  []string
		outWG     sync.WaitGroup
		forwardWG sync.WaitGroup
	)
	forwardWG.Add(1)
	go func() {
		defer forwardWG.Done()
		for ev := range cp.sess.Events() {
			if ev.Type == "output.stderr" || ev.Type == "security.redacted" || ev.Type == "security.blocked" {
				s.sess.emit(ev)
			}
		}
	}()

	outWG.Add(1)
	go func() {
		defer outWG.Done()
		readBoundedLines(cp.stdoutR, maxEventLineBytes,
			func(line string) bool {
				if scanErr := s.sess.scanSecurity([]byte(line)); scanErr != nil {
					if errors.Is(scanErr, security.ErrCanaryLeak) {
						s.sess.triggerCanaryAbort(scanErr)
						cp.cancel()
						return false
					}
					s.sess.emit(domain.Event{
						Type:    "security.redacted",
						Summary: "output redacted: secret pattern detected",
						Metadata: map[string]string{
							"stream": "stdout",
						},
					})
					return true
				}
				outLines = append(outLines, line)
				return s.sess.emitSafeLine("agent.message", "stdout", line, nil)
			},
			func(chunk []byte) bool {
				if scanErr := s.sess.scanSecurity(chunk); scanErr != nil {
					if errors.Is(scanErr, security.ErrCanaryLeak) {
						s.sess.triggerCanaryAbort(scanErr)
						cp.cancel()
						return false
					}
					s.sess.emit(domain.Event{
						Type:    "security.redacted",
						Summary: "output redacted: secret pattern detected",
						Metadata: map[string]string{
							"stream": "stdout",
						},
					})
					return false
				}
				return true
			},
		)
	}()

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		cp.execWG.Wait()
		outWG.Wait()
	}()

	select {
	case <-doneCh:
	case <-ctx.Done():
		cp.interruptHost()
		cp.cancel()
		<-doneCh
	}

	cp.closeAll(nil, nil)
	forwardWG.Wait()

	s.mu.Lock()
	s.active = nil
	s.mu.Unlock()

	if cerr := s.sess.canaryError(); cerr != nil {
		return TurnResult{IsError: true}, cerr
	}
	if cerr := cp.sess.canaryError(); cerr != nil {
		s.sess.triggerCanaryAbort(cerr)
		return TurnResult{IsError: true}, cerr
	}
	if ctx.Err() != nil {
		return TurnResult{IsError: true, StopReason: "interrupted"}, ctx.Err()
	}

	cp.mu.Lock()
	code := cp.execCode
	rerr := cp.execErr
	cp.mu.Unlock()

	res := TurnResult{
		AssistantText: strings.Join(outLines, "\n"),
		StopReason:    "end_turn",
		IsError:       code != 0 || rerr != nil,
	}
	if res.IsError {
		res.StopReason = "error"
	}
	s.sess.emit(domain.Event{
		Type:    "turn.completed",
		Summary: "completed exec turn",
		Metadata: map[string]string{
			"stop_reason": res.StopReason,
		},
	})
	if rerr != nil {
		return res, rerr
	}
	return res, nil
}

func (s *execCraftSession) Steer(_ context.Context, message string) error {
	return s.Queue(context.Background(), message)
}

func (s *execCraftSession) Queue(_ context.Context, message string) error {
	if err := s.sess.checkOutboundText(message); err != nil {
		return err
	}
	s.mu.Lock()
	s.queued = append(s.queued, message)
	s.mu.Unlock()
	return nil
}

func (s *execCraftSession) Interrupt(_ context.Context) error {
	s.mu.Lock()
	cp := s.active
	s.mu.Unlock()
	if cp != nil {
		cp.interruptHost()
		cp.cancel()
	}
	return nil
}

func (s *execCraftSession) Close(_ context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	cp := s.active
	s.mu.Unlock()
	if cp != nil {
		cp.cancel()
	}
	s.sess.finish(0, nil)
	return nil
}

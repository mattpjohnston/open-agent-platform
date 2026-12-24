// Package harness streams sandboxed agent execution and ACP protocol events to the host.
package harness

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	eventBufferSize    = 256
	maxEventLineBytes  = 64 * 1024
	overlapScanBytes   = 512
	defaultExitOnError = 1
)

// StartConfig configures a harness session inside an already-started sandbox Instance.
type StartConfig struct {
	RunID           string
	Runner          sandbox.Runner
	Instance        *sandbox.Instance
	Command         []string
	Prompt          string
	Env             []string
	Interactive     bool
	WorkDir         string
	ResumeSessionID string
	OnPermission    PermissionMediator
	Backstop        *security.SecretBackstop
	Canary          *security.Canary
}

// Adapter starts and controls one agent protocol inside a sandbox Instance.
type Adapter interface {
	Name() string
	Start(ctx context.Context, cfg StartConfig) (*Session, error)
	SendInput(ctx context.Context, sess *Session, input string) error
	Events(sess *Session) <-chan domain.Event
	Stop(ctx context.Context, sess *Session) error
}

// Session manages a running harness session, its event stream, and teardown.
type Session struct {
	runID    string
	backstop *security.SecretBackstop
	canary   *security.Canary

	events   chan domain.Event
	done     chan struct{}
	stopCh   chan struct{}
	hardStop chan struct{}
	cancel   context.CancelFunc

	emitMu   sync.Mutex
	nextSeq  int64
	stopping atomic.Bool
	stopOnce sync.Once

	mu         sync.Mutex
	exitCode   int
	waitErr    error
	canaryErr  error
	finished   bool
	canaryOnce bool
	hardOnce   bool

	sendFn       func(context.Context, string) error
	closeInputFn func() error
	stopFn       func(context.Context) error
}

// ManagedSession lets sibling host-side adapters (such as internal/nativeagent) drive a
// standard *Session while preserving SecretBackstop redaction, Canary abort, and monotonic seqs.
type ManagedSession struct {
	sess *Session
}

// NewManagedSession creates a *Session paired with its host controller handle.
func NewManagedSession(cfg StartConfig, cancel context.CancelFunc) (*Session, *ManagedSession) {
	s := newSession(cfg, cancel)
	return s, &ManagedSession{sess: s}
}

// Emit publishes an event through Session's SecretBackstop and Canary guards.
func (m *ManagedSession) Emit(ev domain.Event) bool {
	if m == nil || m.sess == nil {
		return false
	}
	return m.sess.emit(ev)
}

// TriggerCanaryAbort immediately aborts the session on a honey-token canary leak.
func (m *ManagedSession) TriggerCanaryAbort(err error) {
	if m == nil || m.sess == nil {
		return
	}
	m.sess.triggerCanaryAbort(err)
}

// Finish emits session.exited and closes the session event stream.
func (m *ManagedSession) Finish(code int, runErr error) {
	if m == nil || m.sess == nil {
		return
	}
	m.sess.finish(code, runErr)
}

// SetHandlers attaches optional interactive SendInput and Stop callbacks.
func (m *ManagedSession) SetHandlers(sendFn func(context.Context, string) error, stopFn func(context.Context) error) {
	if m == nil || m.sess == nil {
		return
	}
	m.sess.sendFn = sendFn
	m.sess.stopFn = stopFn
}

func newSession(cfg StartConfig, cancel context.CancelFunc) *Session {
	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	return &Session{
		runID:    cfg.RunID,
		backstop: backstop,
		canary:   cfg.Canary,
		events:   make(chan domain.Event, eventBufferSize),
		done:     make(chan struct{}),
		stopCh:   make(chan struct{}),
		hardStop: make(chan struct{}),
		cancel:   cancel,
	}
}

// Events returns the closed-on-exit stream of host-monitored domain events.
func (s *Session) Events() <-chan domain.Event {
	return s.events
}

// SendInput sends interactive input or follow-up steering to the running session.
func (s *Session) SendInput(ctx context.Context, input string) error {
	if s == nil || s.sendFn == nil {
		return security.InvalidInputError("harness session does not accept input")
	}
	if err := s.checkOutboundText(input); err != nil {
		return err
	}
	return s.sendFn(ctx, input)
}

// CloseInput closes the interactive input stream cleanly so non-interactive agents can exit.
func (s *Session) CloseInput() error {
	if s == nil || s.closeInputFn == nil {
		return nil
	}
	return s.closeInputFn()
}

// Stop cancels execution and waits for session teardown until ctx expires.
func (s *Session) Stop(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if s.stopFn != nil {
		return s.stopFn(ctx)
	}
	s.beginStopping()
	_ = s.CloseInput()
	if s.cancel != nil {
		s.cancel()
	}
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		s.abortWaiters()
		return ctx.Err()
	}
}

// Wait blocks until execution and event draining complete and returns exit status.
func (s *Session) Wait() (int, error) {
	if s == nil {
		return defaultExitOnError, security.InvalidInputError("nil harness session")
	}
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.canaryErr != nil {
		if s.exitCode == 0 {
			return defaultExitOnError, s.canaryErr
		}
		return s.exitCode, s.canaryErr
	}
	return s.exitCode, s.waitErr
}

func (s *Session) checkOutboundText(text string) error {
	if s.canary != nil {
		if err := s.canary.Scan([]byte(text)); err != nil {
			return err
		}
	}
	if s.backstop != nil {
		if err := s.backstop.Check([]byte(text)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) beginStopping() {
	s.stopping.Store(true)
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
}

func (s *Session) abortWaiters() {
	s.beginStopping()
	s.mu.Lock()
	if !s.hardOnce {
		s.hardOnce = true
		close(s.hardStop)
	}
	s.mu.Unlock()
}

func (s *Session) emit(ev domain.Event) bool {
	if ev.Type != "security.redacted" && ev.Type != "security.blocked" {
		if err := s.scanEventFields(ev); err != nil {
			if errors.Is(err, security.ErrCanaryLeak) {
				s.triggerCanaryAbort(err)
				return false
			}
			streamName := ""
			if ev.Metadata != nil {
				streamName = ev.Metadata["stream"]
			}
			ev = domain.Event{
				Type:    "security.redacted",
				Summary: "output redacted: secret pattern detected",
				Metadata: map[string]string{
					"stream": streamName,
				},
			}
		}
	}

	s.emitMu.Lock()
	defer s.emitMu.Unlock()

	s.mu.Lock()
	finished := s.finished
	s.mu.Unlock()
	if finished {
		return false
	}

	prevSeq := s.nextSeq
	s.nextSeq++
	seq := s.nextSeq
	if err := security.CheckInvariant(seq == prevSeq+1 && seq > 0, "non-monotonic event sequence"); err != nil {
		return false
	}
	if ev.RunID == "" {
		ev.RunID = s.runID
	}
	ev.Seq = seq
	if ev.ID == "" {
		ev.ID = fmt.Sprintf("%s-%d", s.runID, seq)
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	if s.stopping.Load() {
		select {
		case s.events <- ev:
		case <-s.hardStop:
		default:
		}
		return true
	}

	select {
	case s.events <- ev:
	case <-s.stopCh:
	case <-s.hardStop:
	}
	return true
}

func (s *Session) scanEventFields(ev domain.Event) error {
	if err := s.scanSecurity([]byte(ev.Summary)); err != nil {
		return err
	}
	for k, v := range ev.Metadata {
		if err := s.scanSecurity([]byte(k)); err != nil {
			return err
		}
		if err := s.scanSecurity([]byte(v)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) emitSafeLine(eventType, streamName, rawLine string, extraMeta map[string]string) bool {
	if err := s.scanSecurity([]byte(rawLine)); err != nil {
		if errors.Is(err, security.ErrCanaryLeak) {
			s.triggerCanaryAbort(err)
			return false
		}
		s.emit(domain.Event{
			Type:    "security.redacted",
			Summary: "output redacted: secret pattern detected",
			Metadata: map[string]string{
				"stream": streamName,
			},
		})
		return true
	}

	meta := make(map[string]string, len(extraMeta)+1)
	for k, v := range extraMeta {
		meta[k] = v
	}
	if streamName != "" {
		meta["stream"] = streamName
	}
	return s.emit(domain.Event{
		Type:     eventType,
		Summary:  strings.TrimRight(rawLine, "\r"),
		Metadata: meta,
	})
}

func (s *Session) scanSecurity(raw []byte) error {
	if s.canary != nil {
		if err := s.canary.Scan(raw); err != nil {
			return err
		}
	}
	if s.backstop != nil {
		if err := s.backstop.Check(raw); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) canaryError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.canaryErr
}

func (s *Session) triggerCanaryAbort(err error) {
	emitBlocked := false
	s.mu.Lock()
	if s.canaryErr == nil {
		s.canaryErr = err
	}
	if !s.canaryOnce {
		s.canaryOnce = true
		emitBlocked = true
	}
	s.mu.Unlock()

	if s.cancel != nil {
		s.cancel()
	}
	// Unblock any producer stuck on s.events before trying to emit security.blocked
	// so pre-handshake floods never hang callers holding s.emitMu.
	s.beginStopping()
	if emitBlocked {
		s.emit(domain.Event{
			Type:    "security.blocked",
			Summary: "canary token leak blocked",
		})
	}
}

func (s *Session) finish(code int, runErr error) {
	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		return
	}
	if s.canaryErr != nil {
		if code == 0 {
			code = defaultExitOnError
		}
		runErr = s.canaryErr
	}
	s.exitCode = code
	s.waitErr = runErr
	s.mu.Unlock()

	meta := map[string]string{
		"exit_code": fmt.Sprintf("%d", code),
	}
	summary := fmt.Sprintf("session exited with code %d", code)
	if runErr != nil {
		summary = fmt.Sprintf("session failed with code %d", code)
	}
	s.emit(domain.Event{
		Type:     "session.exited",
		Summary:  summary,
		Metadata: meta,
	})

	s.emitMu.Lock()
	s.mu.Lock()
	s.finished = true
	s.mu.Unlock()
	close(s.events)
	close(s.done)
	s.emitMu.Unlock()
}

func validateStartConfig(cfg StartConfig) (*security.SecretBackstop, []string, error) {
	if cfg.Runner == nil {
		return nil, nil, security.InvalidInputError("harness runner must not be nil")
	}
	if cfg.Instance == nil {
		return nil, nil, security.InvalidInputError("harness sandbox instance must not be nil")
	}
	if len(cfg.Command) == 0 || strings.TrimSpace(cfg.Command[0]) == "" {
		return nil, nil, security.InvalidInputError("harness command must not be empty")
	}

	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	env := make([]string, 0, len(cfg.Env)+1)
	for _, kv := range cfg.Env {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			return nil, nil, security.InvalidInputError("harness env entries must be KEY=VALUE")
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

	if cfg.Prompt != "" {
		if cfg.Canary != nil {
			if err := cfg.Canary.Scan([]byte(cfg.Prompt)); err != nil {
				return nil, nil, err
			}
		}
		if err := backstop.Check([]byte(cfg.Prompt)); err != nil {
			return nil, nil, err
		}
		env = append(env, "OAP_PROMPT="+cfg.Prompt)
	}
	return backstop, env, nil
}

// readBoundedLines streams lines up to maxBytes cleanly while scanning every overflow chunk
// (plus boundary overlap) for security threats so long lines neither OOM nor smuggle secrets.
func readBoundedLines(r io.Reader, maxBytes int, onLine func(line string) bool, onOverflowCheck func(chunk []byte) bool) {
	br := bufio.NewReaderSize(r, maxBytes)
	for {
		frag, err := br.ReadSlice('\n')
		if !errors.Is(err, bufio.ErrBufferFull) {
			trimmed := bytes.TrimSuffix(frag, []byte{'\n'})
			if len(trimmed) > 0 || err == nil {
				if !onLine(string(trimmed)) {
					return
				}
			}
			if err != nil {
				return
			}
			continue
		}

		// Oversized line: scan the first buffer and subsequent chunks (with overlap) until '\n' or EOF.
		lineBuf := make([]byte, len(frag))
		copy(lineBuf, frag)
		redacted := !onOverflowCheck(lineBuf)
		tail := tailOverlapBytes(lineBuf)
		discardedBytes := 0
		for errors.Is(err, bufio.ErrBufferFull) {
			frag, err = br.ReadSlice('\n')
			discardedBytes += len(frag)
			combined := make([]byte, len(tail)+len(frag))
			copy(combined, tail)
			copy(combined[len(tail):], frag)
			if !onOverflowCheck(combined) {
				redacted = true
			}
			tail = tailOverlapBytes(combined)
		}
		if !redacted {
			note := fmt.Sprintf("%s ... [truncated %d bytes]", string(bytes.TrimRight(lineBuf, "\r\n")), discardedBytes)
			if !onLine(note) {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func tailOverlapBytes(b []byte) []byte {
	if len(b) <= overlapScanBytes {
		cp := make([]byte, len(b))
		copy(cp, b)
		return cp
	}
	cp := make([]byte, overlapScanBytes)
	copy(cp, b[len(b)-overlapScanBytes:])
	return cp
}

type stdinWriteReq struct {
	data []byte
	done chan error
}

// pipeStdinWriter serializes pipe writes in a single worker goroutine so
// caller contexts can cancel/time out without holding a mutex across blocked
// OS writes and teardown can close without deadlocking.
type pipeStdinWriter struct {
	w        *os.File
	pending  chan stdinWriteReq
	closedCh chan struct{}
	exitedCh chan struct{}

	mu     sync.Mutex
	closed bool
}

func newPipeStdinWriter(w *os.File) *pipeStdinWriter {
	if w == nil {
		return nil
	}
	pw := &pipeStdinWriter{
		w:        w,
		pending:  make(chan stdinWriteReq),
		closedCh: make(chan struct{}),
		exitedCh: make(chan struct{}),
	}
	go pw.run()
	return pw
}

func (pw *pipeStdinWriter) run() {
	defer func() {
		_ = pw.w.Close()
		close(pw.exitedCh)
	}()
	for {
		select {
		case <-pw.closedCh:
			return
		default:
		}
		select {
		case <-pw.closedCh:
			return
		case req := <-pw.pending:
			_, err := pw.w.Write(req.data)
			req.done <- err
		}
	}
}

func (pw *pipeStdinWriter) writeContext(ctx context.Context, data []byte) error {
	if pw == nil {
		return security.InvalidInputError("session input is not interactive or already closed")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-pw.closedCh:
		return security.InvalidInputError("session input is closed")
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	req := stdinWriteReq{
		data: data,
		done: make(chan error, 1),
	}
	select {
	case <-pw.closedCh:
		return security.InvalidInputError("session input is closed")
	case <-ctx.Done():
		return ctx.Err()
	case pw.pending <- req:
	}

	select {
	case err := <-req.done:
		return err
	default:
	}

	select {
	case err := <-req.done:
		return err
	case <-pw.closedCh:
		// Prefer an already-completed write if close raced right after Write returned.
		select {
		case err := <-req.done:
			return err
		default:
			return security.InvalidInputError("session input is closed")
		}
	case <-ctx.Done():
		select {
		case err := <-req.done:
			return err
		default:
			return ctx.Err()
		}
	}
}

func (pw *pipeStdinWriter) close() error {
	if pw == nil {
		return nil
	}
	pw.mu.Lock()
	if !pw.closed {
		pw.closed = true
		close(pw.closedCh)
	}
	pw.mu.Unlock()
	return nil
}

func (pw *pipeStdinWriter) wait() {
	if pw == nil {
		return
	}
	<-pw.exitedCh
}

// Registry maps harness names ("exec", "acp", etc.) to Adapter implementations.
type Registry struct {
	mu       sync.RWMutex
	adapters map[string]Adapter
}

// NewRegistry returns an empty Adapter registry.
func NewRegistry() *Registry {
	return &Registry{
		adapters: make(map[string]Adapter),
	}
}

// DefaultRegistry returns a registry pre-populated with built-in exec and acp adapters.
func DefaultRegistry() *Registry {
	reg := NewRegistry()
	_ = reg.Register(&ExecAdapter{})
	_ = reg.Register(&ACPAdapter{})
	return reg
}

// Register adds a harness Adapter by its non-empty Name().
func (r *Registry) Register(a Adapter) error {
	if a == nil {
		return security.InvalidInputError("harness adapter must not be nil")
	}
	name := strings.TrimSpace(a.Name())
	if name == "" {
		return security.InvalidInputError("harness adapter name must not be empty")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.adapters[name]; exists {
		return security.InvalidInputError("duplicate harness adapter registration")
	}
	r.adapters[name] = a
	return nil
}

// Get returns the Adapter registered under name.
func (r *Registry) Get(name string) (Adapter, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.adapters[strings.TrimSpace(name)]
	return a, ok
}

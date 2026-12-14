package harness

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// ExecAdapter streams stdout and stderr lines from any non-protocol CLI command
// running inside a sandbox Runner as normalized domain.Events.
type ExecAdapter struct{}

// Name returns "exec".
func (a *ExecAdapter) Name() string {
	return "exec"
}

// Start invokes cfg.Command via cfg.Runner.Exec inside cfg.Instance and streams output events.
func (a *ExecAdapter) Start(ctx context.Context, cfg StartConfig) (*Session, error) {
	backstop, env, err := validateStartConfig(cfg)
	if err != nil {
		return nil, err
	}
	cfg.Backstop = backstop

	sessCtx, cancel := context.WithCancel(ctx)
	sess := newSession(cfg, cancel)

	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()

	var (
		stdinR      *os.File
		stdinWriter *pipeStdinWriter
	)
	if cfg.Interactive {
		r, w, perr := os.Pipe()
		if perr != nil {
			cancel()
			_ = stdoutR.Close()
			_ = stdoutW.Close()
			_ = stderrR.Close()
			_ = stderrW.Close()
			return nil, security.InvalidInputError("cannot create stdin pipe for exec session")
		}
		stdinR = r
		stdinWriter = newPipeStdinWriter(w)
	}

	closeInput := func() error {
		return stdinWriter.close()
	}

	sess.sendFn = func(sendCtx context.Context, input string) error {
		if stdinWriter == nil {
			return security.InvalidInputError("exec session input is not interactive or already closed")
		}
		msg := input
		if !strings.HasSuffix(msg, "\n") {
			msg += "\n"
		}
		if werr := stdinWriter.writeContext(sendCtx, []byte(msg)); werr != nil {
			if errors.Is(werr, context.Canceled) || errors.Is(werr, context.DeadlineExceeded) {
				return werr
			}
			return security.PluginFailedError("failed writing stdin to sandbox command")
		}
		return nil
	}
	sess.closeInputFn = closeInput
	sess.stopFn = func(stopCtx context.Context) error {
		sess.beginStopping()
		_ = closeInput()
		cancel()
		select {
		case <-sess.done:
			return nil
		case <-stopCtx.Done():
			sess.abortWaiters()
			return stopCtx.Err()
		}
	}

	sess.emit(domain.Event{
		Type:    "session.started",
		Summary: "started exec session",
		Metadata: map[string]string{
			"harness": a.Name(),
		},
	})

	var readersWG sync.WaitGroup
	readersWG.Add(2)
	go func() {
		defer readersWG.Done()
		streamPipeLines(sess, stdoutR, "output.stdout", "stdout")
		_ = stdoutR.Close()
	}()
	go func() {
		defer readersWG.Done()
		streamPipeLines(sess, stderrR, "output.stderr", "stderr")
		_ = stderrR.Close()
	}()

	go func() {
		var stdinArg io.Reader
		if stdinR != nil {
			stdinArg = stdinR
		}
		code, execErr := cfg.Runner.Exec(sessCtx, cfg.Instance, sandbox.ExecRequest{
			Argv:   cfg.Command,
			Env:    env,
			Stdin:  stdinArg,
			Stdout: stdoutW,
			Stderr: stderrW,
		})
		_ = stdoutW.Close()
		_ = stderrW.Close()
		if stdinR != nil {
			_ = stdinR.Close()
		}
		_ = closeInput()
		stdinWriter.wait()
		readersWG.Wait()
		cancel()
		sess.finish(code, execErr)
	}()

	return sess, nil
}

// SendInput writes a line to the running interactive exec session's stdin.
func (a *ExecAdapter) SendInput(ctx context.Context, sess *Session, input string) error {
	return sess.SendInput(ctx, input)
}

// Events returns the event stream of a running session.
func (a *ExecAdapter) Events(sess *Session) <-chan domain.Event {
	if sess == nil {
		return nil
	}
	return sess.Events()
}

// Stop cancels the running exec session and waits for clean teardown.
func (a *ExecAdapter) Stop(ctx context.Context, sess *Session) error {
	return sess.Stop(ctx)
}

func streamPipeLines(sess *Session, r io.Reader, eventType, streamName string) {
	readBoundedLines(r, maxEventLineBytes,
		func(line string) bool {
			return sess.emitSafeLine(eventType, streamName, line, nil)
		},
		func(chunk []byte) bool {
			if err := sess.scanSecurity(chunk); err != nil {
				if errors.Is(err, security.ErrCanaryLeak) {
					sess.triggerCanaryAbort(err)
					return false
				}
				sess.emit(domain.Event{
					Type:    "security.redacted",
					Summary: "output redacted: secret pattern detected",
					Metadata: map[string]string{
						"stream": streamName,
					},
				})
				return false
			}
			return true
		},
	)
}

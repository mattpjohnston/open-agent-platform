package harness

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	acpHandshakeTimeout = 15 * time.Second
	acpCancelGrace      = 2 * time.Second
	acpMaxLineBytes     = 1024 * 1024
)

// ACPAdapter speaks Agent Client Protocol (JSON-RPC 2.0 NDJSON over stdio) to an agent
// running inside a sandbox Runner instance.
type ACPAdapter struct{}

// Name returns "acp".
func (a *ACPAdapter) Name() string {
	return "acp"
}

type acpRPCEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *acpRPCError    `json:"error,omitempty"`
}

type acpRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type acpNewSessionResult struct {
	SessionID string `json:"sessionId"`
}

type acpInitResult struct {
	AgentCapabilities struct {
		LoadSession bool `json:"loadSession"`
	} `json:"agentCapabilities"`
	Meta struct {
		Steering struct {
			Supported bool `json:"supported"`
		} `json:"steering"`
	} `json:"_meta"`
}

func parseACPInitCapabilities(raw json.RawMessage) (loadSession, steeringSupported bool) {
	var parsed acpInitResult
	if len(raw) == 0 || json.Unmarshal(raw, &parsed) != nil {
		return false, false
	}
	return parsed.AgentCapabilities.LoadSession, parsed.Meta.Steering.Supported
}

func resolveACPCwd(workDir string, inst *sandbox.Instance) string {
	if inst != nil && strings.EqualFold(strings.TrimSpace(inst.Runner), "docker") {
		return "/workspace"
	}
	if trimmed := strings.TrimSpace(workDir); trimmed != "" {
		return trimmed
	}
	if inst != nil && strings.TrimSpace(inst.WorkDir) != "" {
		return strings.TrimSpace(inst.WorkDir)
	}
	return "."
}

func buildACPPermissionResponse(rawID json.RawMessage, dec PermissionDecision) map[string]any {
	outcome := map[string]any{"outcome": "cancelled"}
	if dec.Allow {
		outcome = map[string]any{
			"outcome":  "selected",
			"optionId": "allow",
		}
	}
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      rawID,
		"result": map[string]any{
			"outcome": outcome,
		},
	}
}

func parseACPPermissionRequest(rawID json.RawMessage, params json.RawMessage) PermissionRequest {
	var p struct {
		Tool     string `json:"tool"`
		ToolCall *struct {
			Title string `json:"title"`
			Kind  string `json:"kind"`
		} `json:"toolCall"`
		Command string `json:"command"`
		Path    string `json:"path"`
	}
	_ = json.Unmarshal(params, &p)
	tool := strings.TrimSpace(p.Tool)
	action := ""
	if tool == "" && p.ToolCall != nil {
		tool = strings.TrimSpace(p.ToolCall.Title)
		action = strings.TrimSpace(p.ToolCall.Kind)
	}
	if tool == "" {
		tool = "acp_tool"
	}
	return PermissionRequest{
		ID:        string(rawID),
		Tool:      tool,
		Action:    action,
		Command:   p.Command,
		Path:      p.Path,
		RawMethod: "session/request_permission",
	}
}

type acpSessionUpdateParams struct {
	SessionID string `json:"sessionId"`
	Update    struct {
		SessionUpdate string `json:"sessionUpdate"`
		Status        string `json:"status"`
		Title         string `json:"title"`
		Message       string `json:"message"`
		Content       struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"update"`
}

// Start launches cfg.Command under cfg.Runner, performs ACP initialize + session/new,
// starts streaming notifications as domain.Events, and dispatches any initial cfg.Prompt.
func (a *ACPAdapter) Start(ctx context.Context, cfg StartConfig) (*Session, error) {
	backstop, env, err := validateStartConfig(cfg)
	if err != nil {
		return nil, err
	}
	cfg.Backstop = backstop

	procCtx, cancel := context.WithCancel(context.Background())
	sess := newSession(cfg, cancel)

	stdinR, stdinW, perr := os.Pipe()
	if perr != nil {
		cancel()
		return nil, security.InvalidInputError("cannot create stdin pipe for acp session")
	}
	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()

	stdinWriter := newPipeStdinWriter(stdinW)

	var (
		nextID atomic.Int64

		pendingMu sync.Mutex
		pending   = make(map[int64]chan acpRPCEnvelope)

		errMu       sync.Mutex
		protocolErr error

		execCode int
		execErr  error
	)

	recordProtocolErr := func(perr error) {
		if perr == nil {
			return
		}
		errMu.Lock()
		if protocolErr == nil || (errors.Is(perr, security.ErrCanaryLeak) && !errors.Is(protocolErr, security.ErrCanaryLeak)) {
			protocolErr = perr
		}
		errMu.Unlock()
	}

	getProtocolErr := func() error {
		errMu.Lock()
		defer errMu.Unlock()
		return protocolErr
	}

	closeInput := func() error {
		return stdinWriter.close()
	}

	writeJSONLine := func(writeCtx context.Context, payload any) error {
		encoded, merr := json.Marshal(payload)
		if merr != nil {
			return security.InvalidInputError("cannot encode acp json-rpc payload")
		}
		encoded = append(encoded, '\n')
		if werr := stdinWriter.writeContext(writeCtx, encoded); werr != nil {
			if errors.Is(werr, context.Canceled) || errors.Is(werr, context.DeadlineExceeded) {
				return werr
			}
			return security.PluginFailedError("cannot write acp json-rpc payload")
		}
		return nil
	}

	stdoutDone := make(chan struct{})
	failAllPending := func() {
		pendingMu.Lock()
		for id, ch := range pending {
			close(ch)
			delete(pending, id)
		}
		pendingMu.Unlock()
	}

	startRPC := func(callCtx context.Context, method string, params any) (int64, chan acpRPCEnvelope, error) {
		id := nextID.Add(1)
		respCh := make(chan acpRPCEnvelope, 1)

		pendingMu.Lock()
		select {
		case <-stdoutDone:
			pendingMu.Unlock()
			return 0, nil, security.PluginFailedError("acp stdout stream closed")
		default:
			pending[id] = respCh
		}
		pendingMu.Unlock()

		req := map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
			"params":  params,
		}
		if werr := writeJSONLine(callCtx, req); werr != nil {
			pendingMu.Lock()
			delete(pending, id)
			pendingMu.Unlock()
			return 0, nil, werr
		}
		return id, respCh, nil
	}

	fatalRPCError := func() error {
		if cerr := sess.canaryError(); cerr != nil {
			return cerr
		}
		return getProtocolErr()
	}

	awaitRPC := func(callCtx context.Context, id int64, respCh chan acpRPCEnvelope) (acpRPCEnvelope, error) {
		removePending := func() {
			pendingMu.Lock()
			delete(pending, id)
			pendingMu.Unlock()
		}
		checkResp := func(resp acpRPCEnvelope, ok bool) (acpRPCEnvelope, error) {
			if !ok {
				if perr := fatalRPCError(); perr != nil {
					return acpRPCEnvelope{}, perr
				}
				return acpRPCEnvelope{}, security.PluginFailedError("acp agent closed stream before responding")
			}
			if resp.Error != nil {
				return acpRPCEnvelope{}, security.PluginFailedError("acp agent returned json-rpc error")
			}
			return resp, nil
		}

		// Prefer an already-delivered response over stdoutDone if both became ready.
		select {
		case resp, ok := <-respCh:
			return checkResp(resp, ok)
		default:
		}

		select {
		case resp, ok := <-respCh:
			return checkResp(resp, ok)
		case <-stdoutDone:
			removePending()
			select {
			case resp, ok := <-respCh:
				if ok {
					return checkResp(resp, ok)
				}
			default:
			}
			if perr := fatalRPCError(); perr != nil {
				return acpRPCEnvelope{}, perr
			}
			return acpRPCEnvelope{}, security.PluginFailedError("acp agent exited before responding")
		case <-callCtx.Done():
			removePending()
			if perr := fatalRPCError(); perr != nil {
				return acpRPCEnvelope{}, perr
			}
			return acpRPCEnvelope{}, security.PluginFailedError("acp request canceled or timed out")
		}
	}

	callRPC := func(callCtx context.Context, method string, params any) (acpRPCEnvelope, error) {
		id, respCh, rerr := startRPC(callCtx, method, params)
		if rerr != nil {
			return acpRPCEnvelope{}, rerr
		}
		return awaitRPC(callCtx, id, respCh)
	}

	// Emit session.started before spawning stdout/stderr readers so a pre-handshake
	// flood (>=256 events) cannot fill sess.events and block Start on sess.emitMu.
	sess.emit(domain.Event{
		Type:    "session.started",
		Summary: "started acp session",
		Metadata: map[string]string{
			"harness": a.Name(),
		},
	})

	var (
		execWG    sync.WaitGroup
		readersWG sync.WaitGroup
		stdoutWG  sync.WaitGroup
		promptWG  sync.WaitGroup
	)

	execWG.Add(1)
	go func() {
		defer execWG.Done()
		code, rerr := cfg.Runner.Exec(procCtx, cfg.Instance, sandbox.ExecRequest{
			Argv:   cfg.Command,
			Env:    env,
			Stdin:  stdinR,
			Stdout: stdoutW,
			Stderr: stderrW,
		})
		errMu.Lock()
		execCode = code
		execErr = rerr
		errMu.Unlock()
		_ = stdoutW.Close()
		_ = stderrW.Close()
		_ = stdinR.Close()
		_ = closeInput()
		stdinWriter.wait()
	}()

	readersWG.Add(1)
	go func() {
		defer readersWG.Done()
		streamPipeLines(sess, stderrR, "output.stderr", "stderr")
		_ = stderrR.Close()
	}()

	stdoutWG.Add(1)
	go func() {
		defer stdoutWG.Done()
		defer func() {
			close(stdoutDone)
			failAllPending()
			_ = stdoutR.Close()
		}()
		readACPLines(stdoutR, sess, pendingMuLock{mu: &pendingMu, pending: pending},
			func(reqID json.RawMessage, env acpRPCEnvelope, redacted bool) {
				wctx, wcancel := context.WithTimeout(procCtx, acpCancelGrace)
				defer wcancel()
				if env.Method == "session/request_permission" && cfg.OnPermission != nil {
					if redacted {
						sess.emit(domain.Event{
							Type:    "security.redacted",
							Summary: "output redacted: secret pattern detected",
							Metadata: map[string]string{
								"stream": "acp",
								"method": env.Method,
							},
						})
						_ = writeJSONLine(wctx, buildACPPermissionResponse(reqID, PermissionDecision{Allow: false}))
						return
					}
					req := parseACPPermissionRequest(reqID, env.Params)
					dec := mediateCraftPermission(procCtx, sess, false, cfg.OnPermission, req)
					_ = writeJSONLine(wctx, buildACPPermissionResponse(reqID, dec))
					return
				}
				_ = writeJSONLine(wctx, map[string]any{
					"jsonrpc": "2.0",
					"id":      reqID,
					"error": map[string]any{
						"code":    -32601,
						"message": "method not found",
					},
				})
			},
			func(perr error) {
				recordProtocolErr(perr)
				cancel()
			},
		)
	}()

	cleanupFailedHandshake := func() {
		sess.beginStopping()
		sess.abortWaiters()
		_ = closeInput()
		cancel()
		_ = stdoutR.Close()
		_ = stderrR.Close()
		_ = stdoutW.Close()
		_ = stderrW.Close()
		execWG.Wait()
		stdoutWG.Wait()
		readersWG.Wait()
	}

	canaryLeakErr := func() error {
		if cerr := sess.canaryError(); cerr != nil {
			return cerr
		}
		if perr := getProtocolErr(); errors.Is(perr, security.ErrCanaryLeak) {
			return perr
		}
		return nil
	}

	failHandshake := func(err error) (*Session, error) {
		cleanupFailedHandshake()
		if cerr := canaryLeakErr(); cerr != nil {
			return nil, cerr
		}
		return nil, err
	}

	hsCtx, hsCancel := context.WithTimeout(ctx, acpHandshakeTimeout)
	defer hsCancel()

	initResp, herr := callRPC(hsCtx, "initialize", map[string]any{
		"protocolVersion":    1,
		"clientCapabilities": map[string]any{},
		"clientInfo": map[string]string{
			"name":    "oap",
			"version": "0.6.0",
		},
	})
	if herr != nil {
		return failHandshake(herr)
	}
	if err := scanDecodedJSONSecurity(sess, initResp.Result); err != nil {
		return failHandshake(err)
	}
	loadCap, _ := parseACPInitCapabilities(initResp.Result)
	cwd := resolveACPCwd(cfg.WorkDir, cfg.Instance)

	var sessionID string
	if resumeID := strings.TrimSpace(cfg.ResumeSessionID); resumeID != "" && loadCap {
		loadResp, lerr := callRPC(hsCtx, "session/load", map[string]any{
			"sessionId":  resumeID,
			"cwd":        cwd,
			"mcpServers": []any{},
		})
		if lerr != nil {
			return failHandshake(lerr)
		}
		if err := scanDecodedJSONSecurity(sess, loadResp.Result); err != nil {
			return failHandshake(err)
		}
		sessionID = resumeID
	} else {
		newResp, nerr := callRPC(hsCtx, "session/new", map[string]any{
			"cwd":        cwd,
			"mcpServers": []any{},
		})
		if nerr != nil {
			return failHandshake(nerr)
		}
		if err := scanDecodedJSONSecurity(sess, newResp.Result); err != nil {
			return failHandshake(err)
		}
		var newResult acpNewSessionResult
		if len(newResp.Result) == 0 || json.Unmarshal(newResp.Result, &newResult) != nil || strings.TrimSpace(newResult.SessionID) == "" {
			return failHandshake(security.PluginFailedError("acp session/new missing sessionId"))
		}
		sessionID = strings.TrimSpace(newResult.SessionID)
	}
	if err := sess.scanSecurity([]byte(sessionID)); err != nil {
		return failHandshake(err)
	}

	sess.sendFn = func(sendCtx context.Context, input string) error {
		resp, rerr := callRPC(sendCtx, "session/prompt", map[string]any{
			"sessionId": sessionID,
			"prompt": []map[string]string{
				{"type": "text", "text": input},
			},
		})
		if rerr != nil {
			return rerr
		}
		if serr := scanDecodedJSONSecurity(sess, resp.Result); serr != nil {
			if errors.Is(serr, security.ErrCanaryLeak) {
				sess.triggerCanaryAbort(serr)
			}
			return serr
		}
		return nil
	}
	sess.closeInputFn = closeInput
	sess.stopFn = func(stopCtx context.Context) error {
		sess.beginStopping()
		cancelWriteCtx, cancelWriteCancel := context.WithTimeout(stopCtx, acpCancelGrace)
		werr := writeJSONLine(cancelWriteCtx, map[string]any{
			"jsonrpc": "2.0",
			"method":  "session/cancel",
			"params": map[string]string{
				"sessionId": sessionID,
			},
		})
		cancelWriteCancel()
		_ = closeInput()

		if werr != nil {
			cancel()
			select {
			case <-sess.done:
				return nil
			case <-stopCtx.Done():
				sess.abortWaiters()
				return stopCtx.Err()
			}
		}

		graceTimer := time.NewTimer(acpCancelGrace)
		defer graceTimer.Stop()
		select {
		case <-sess.done:
			cancel()
			return nil
		case <-graceTimer.C:
		case <-stopCtx.Done():
			cancel()
			sess.abortWaiters()
			return stopCtx.Err()
		}

		cancel()
		select {
		case <-sess.done:
			return nil
		case <-stopCtx.Done():
			sess.abortWaiters()
			return stopCtx.Err()
		}
	}

	if cerr := canaryLeakErr(); cerr != nil {
		return failHandshake(cerr)
	}

	var (
		initID           int64
		initRespCh       chan acpRPCEnvelope
		promptDispatched bool
	)
	if cfg.Prompt != "" {
		// Dispatch initial prompt synchronously before Start returns so immediate
		// SendInput / CloseInput calls cannot overtake it on slow runners.
		var serr error
		initID, initRespCh, serr = startRPC(hsCtx, "session/prompt", map[string]any{
			"sessionId": sessionID,
			"prompt": []map[string]string{
				{"type": "text", "text": cfg.Prompt},
			},
		})
		if serr != nil {
			// If the agent received the initial prompt and leaked a canary fast enough
			// to close the stdin pipe before writeContext returned (without caller ctx
			// cancellation/timeout), keep the session running through normal teardown so
			// callers observe security.blocked and ErrCanaryLeak from Wait().
			if cerr := canaryLeakErr(); cerr != nil && !errors.Is(serr, context.Canceled) && !errors.Is(serr, context.DeadlineExceeded) {
				recordProtocolErr(cerr)
			} else {
				return failHandshake(serr)
			}
		} else {
			promptDispatched = true
		}
	}

	var ctxWatchWG sync.WaitGroup
	ctxWatchWG.Add(1)
	go func() { //nolint:gosec // fresh grace timeout after parent ctx cancellation to send session/cancel (2026-12-10)
		defer ctxWatchWG.Done()
		select {
		case <-ctx.Done():
			stopCtx, stopCancel := context.WithTimeout(context.Background(), acpCancelGrace+time.Second)
			_ = sess.Stop(stopCtx)
			stopCancel()
		case <-procCtx.Done():
		}
	}()

	if promptDispatched {
		promptWG.Add(1)
		go func() {
			defer promptWG.Done()
			resp, rerr := awaitRPC(procCtx, initID, initRespCh)
			if rerr != nil {
				if !sess.stopping.Load() {
					recordProtocolErr(rerr)
				}
				cancel()
				return
			}
			if serr := scanDecodedJSONSecurity(sess, resp.Result); serr != nil {
				if errors.Is(serr, security.ErrCanaryLeak) {
					sess.triggerCanaryAbort(serr)
				}
				recordProtocolErr(serr)
				cancel()
				return
			}
			if !cfg.Interactive {
				_ = closeInput()
			}
		}()
	} else if !cfg.Interactive {
		_ = closeInput()
	}

	go func() {
		execWG.Wait()
		stdoutWG.Wait()
		readersWG.Wait()
		promptWG.Wait()
		cancel()

		errMu.Lock()
		code := execCode
		runErr := execErr
		perr := protocolErr
		errMu.Unlock()

		if perr != nil {
			if code == 0 {
				code = defaultExitOnError
			}
			runErr = perr
		}
		sess.finish(code, runErr)
		ctxWatchWG.Wait()
	}()

	return sess, nil
}

// SendInput dispatches a follow-up session/prompt turn over ACP JSON-RPC.
func (a *ACPAdapter) SendInput(ctx context.Context, sess *Session, input string) error {
	return sess.SendInput(ctx, input)
}

// Events returns the normalized domain.Event stream from the ACP session.
func (a *ACPAdapter) Events(sess *Session) <-chan domain.Event {
	if sess == nil {
		return nil
	}
	return sess.Events()
}

// Stop sends session/cancel, closes stdin, cancels the session context, and waits cleanly.
func (a *ACPAdapter) Stop(ctx context.Context, sess *Session) error {
	return sess.Stop(ctx)
}

type pendingMuLock struct {
	mu      *sync.Mutex
	pending map[int64]chan acpRPCEnvelope
}

func (p pendingMuLock) resolve(id int64, env acpRPCEnvelope) bool {
	p.mu.Lock()
	ch, ok := p.pending[id]
	if ok {
		delete(p.pending, id)
	}
	p.mu.Unlock()
	if !ok {
		return false
	}
	ch <- env
	return true
}

func readACPLines(r io.Reader, sess *Session, pending pendingMuLock, onAgentReq func(json.RawMessage, acpRPCEnvelope, bool), onFatal func(error)) {
	br := bufio.NewReaderSize(r, acpMaxLineBytes)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			var fatalErr error = security.PluginFailedError("acp stdout message exceeded maximum size")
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
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if !handleACPRawLine(trimmed, sess, pending, onAgentReq, onFatal) {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func drainAndScanRemainder(br *bufio.Reader, firstChunk []byte, sess *Session, onFatal func(error)) {
	tail := tailOverlapBytes(firstChunk)
	var scanned int
	for scanned < 4*acpMaxLineBytes {
		chunk, err := br.ReadSlice('\n')
		scanned += len(chunk)
		combined := make([]byte, len(tail)+len(chunk))
		copy(combined, tail)
		copy(combined[len(tail):], chunk)
		if scanErr := sess.scanSecurity(combined); errors.Is(scanErr, security.ErrCanaryLeak) {
			onFatal(scanErr)
			sess.triggerCanaryAbort(scanErr)
		}
		tail = tailOverlapBytes(combined)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
	}
}

func handleACPRawLine(trimmed []byte, sess *Session, pending pendingMuLock, onAgentReq func(json.RawMessage, acpRPCEnvelope, bool), onFatal func(error)) bool {
	if err := sess.canary.Scan(trimmed); err != nil {
		onFatal(err)
		sess.triggerCanaryAbort(err)
		return false
	}

	var env acpRPCEnvelope
	if json.Unmarshal(trimmed, &env) != nil || env.JSONRPC != "2.0" {
		onFatal(security.PluginFailedError("acp agent sent invalid json-rpc frame"))
		return false
	}

	if env.Method != "" {
		trimmedID := bytes.TrimSpace(env.ID)
		if len(trimmedID) > 0 && !bytes.Equal(trimmedID, []byte("null")) {
			redacted := false
			if err := sess.scanSecurity([]byte(env.Method)); err != nil {
				if errors.Is(err, security.ErrCanaryLeak) {
					onFatal(err)
					sess.triggerCanaryAbort(err)
					return false
				}
				redacted = true
			}
			if err := scanDecodedJSONSecurity(sess, env.Params); err != nil {
				if errors.Is(err, security.ErrCanaryLeak) {
					onFatal(err)
					sess.triggerCanaryAbort(err)
					return false
				}
				if errors.Is(err, security.ErrSecretDetected) {
					redacted = true
				}
			}
			if onAgentReq != nil {
				idCopy := make([]byte, len(trimmedID))
				copy(idCopy, trimmedID)
				onAgentReq(idCopy, env, redacted)
			}
			return true
		}
		return emitACPNotification(sess, env, trimmed, onFatal)
	}

	if len(env.ID) == 0 || bytes.Equal(bytes.TrimSpace(env.ID), []byte("null")) {
		onFatal(security.PluginFailedError("acp json-rpc response missing id"))
		return false
	}
	var id int64
	if json.Unmarshal(env.ID, &id) != nil {
		onFatal(security.PluginFailedError("acp json-rpc response id is invalid"))
		return false
	}
	if !pending.resolve(id, env) {
		return true
	}
	return true
}

func scanDecodedJSONSecurity(sess *Session, raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var decoded any
	if err := json.Unmarshal(trimmed, &decoded); err != nil {
		return security.PluginFailedError("acp agent returned invalid json payload")
	}
	return scanJSONAny(sess, decoded)
}

func scanJSONAny(sess *Session, v any) error {
	switch x := v.(type) {
	case string:
		if err := sess.scanSecurity([]byte(x)); err != nil {
			return err
		}
	case []any:
		for _, item := range x {
			if err := scanJSONAny(sess, item); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, item := range x {
			if err := sess.scanSecurity([]byte(k)); err != nil {
				return err
			}
			if err := scanJSONAny(sess, item); err != nil {
				return err
			}
		}
	}
	return nil
}

func emitACPNotification(sess *Session, env acpRPCEnvelope, rawLine []byte, onFatal func(error)) bool {
	summary := env.Method
	meta := map[string]string{
		"method": env.Method,
	}

	if env.Method == "session/update" {
		var upd acpSessionUpdateParams
		if json.Unmarshal(env.Params, &upd) == nil {
			if upd.Update.SessionUpdate != "" {
				meta["update_type"] = upd.Update.SessionUpdate
			}
			if upd.Update.Status != "" {
				meta["status"] = upd.Update.Status
			}
			switch {
			case strings.TrimSpace(upd.Update.Content.Text) != "":
				summary = upd.Update.Content.Text
			case strings.TrimSpace(upd.Update.Message) != "":
				summary = upd.Update.Message
			case strings.TrimSpace(upd.Update.Title) != "":
				summary = upd.Update.Title
			case upd.Update.SessionUpdate != "":
				summary = upd.Update.SessionUpdate
			}
		}
	}

	if err := sess.scanSecurity(rawLine); err != nil {
		if errors.Is(err, security.ErrCanaryLeak) {
			if onFatal != nil {
				onFatal(err)
			}
			sess.triggerCanaryAbort(err)
			return false
		}
		sess.emit(domain.Event{
			Type:    "security.redacted",
			Summary: "output redacted: secret pattern detected",
			Metadata: map[string]string{
				"stream": "acp",
			},
		})
		return true
	}

	if !sess.emitSafeLine("acp.update", "acp", summary, meta) {
		if cerr := sess.canaryError(); cerr != nil && onFatal != nil {
			onFatal(cerr)
		}
		return false
	}
	return true
}

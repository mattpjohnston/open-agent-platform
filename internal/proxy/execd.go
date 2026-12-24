package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	// DefaultExecCmdTimeoutSeconds is the default bash tool timeout when model omits timeout_s.
	DefaultExecCmdTimeoutSeconds = 120
	// DefaultExecMaxCmdTimeoutSeconds is the default hard upper bound on bash timeout_s.
	DefaultExecMaxCmdTimeoutSeconds = 300
	// ExecInlineOutputLimitBytes bounds inline bash output before head+tail spillover.
	ExecInlineOutputLimitBytes = 32 * 1024
	execInlineHeadBytes        = 16 * 1024
	execInlineTailBytes        = 16 * 1024
	execSpillMaxBytes          = 16 * 1024 * 1024
	execReadDefaultLimit       = 200
	execReadMaxLines           = 2000
	execMaxRPCFrameBytes       = 4 << 20
	// DefaultExecSpillDir is the default directory for >32 KiB bash spillover logs.
	DefaultExecSpillDir = "/tmp/oap-out"
)

// ExecAgentConfig configures the static zero-dep sandbox-hands executor (oap-execd).
type ExecAgentConfig struct {
	SocketPath               string
	WorkDir                  string
	DefaultCmdTimeoutSeconds int
	MaxCmdTimeoutSeconds     int
	SpillDir                 string
	MCPSockPath              string
	MCPBaseURL               string
	PlaceholderToken         string
	SelfBinary               string
	Backstop                 *security.SecretBackstop
	Canary                   *security.Canary
	OnReady                  func(socketPath string)
}

// ExecPingResult reports oap-execd readiness and policy caps.
type ExecPingResult struct {
	OK               bool   `json:"ok"`
	WorkDir          string `json:"workdir"`
	MaxCmdTimeoutS   int    `json:"max_cmd_timeout_s"`
	DefaultTimeoutS  int    `json:"default_timeout_s"`
	SpillDir         string `json:"spill_dir"`
	MCPBridgeEnabled bool   `json:"mcp_bridge_enabled"`
}

// ExecBashParams specifies a sandboxed bash command execution request.
type ExecBashParams struct {
	Command  string `json:"command"`
	TimeoutS int    `json:"timeout_s,omitempty"`
	CallID   string `json:"call_id,omitempty"`
}

// ExecBashResult reports bounded bash execution output, timing, and spillover metadata.
type ExecBashResult struct {
	ExitCode          int    `json:"exit_code"`
	Output            string `json:"output"`
	TimedOut          bool   `json:"timed_out,omitempty"`
	Truncated         bool   `json:"truncated,omitempty"`
	TotalBytes        int    `json:"total_bytes"`
	SpillPath         string `json:"spill_path,omitempty"`
	EffectiveTimeoutS int    `json:"effective_timeout_s"`
	TimeoutClamped    bool   `json:"timeout_clamped,omitempty"`
	DurationMS        int64  `json:"duration_ms"`
	Redacted          bool   `json:"redacted,omitempty"`
}

// ExecReadParams specifies a confined workdir file read request (assisted profile).
type ExecReadParams struct {
	Path   string `json:"path"`
	Offset int    `json:"offset,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// ExecReadResult reports bounded lines read from a confined workdir file.
type ExecReadResult struct {
	Path       string `json:"path"`
	Content    string `json:"content"`
	TotalLines int    `json:"total_lines"`
	StartLine  int    `json:"start_line"`
	EndLine    int    `json:"end_line"`
	Truncated  bool   `json:"truncated,omitempty"`
	Redacted   bool   `json:"redacted,omitempty"`
}

// ExecWriteParams specifies a confined atomic file write request (assisted profile).
type ExecWriteParams struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// ExecWriteResult reports bytes written to a confined workdir file.
type ExecWriteResult struct {
	Path         string `json:"path"`
	BytesWritten int    `json:"bytes_written"`
}

// ExecApplyPatchParams specifies a unified diff patch applied strictly inside workdir.
type ExecApplyPatchParams struct {
	Patch string `json:"patch"`
}

// ExecApplyPatchResult reports files modified and hunks applied by apply_patch.
type ExecApplyPatchResult struct {
	FilesPatched []string `json:"files_patched"`
	HunksApplied int      `json:"hunks_applied"`
}

type execRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type execRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type execRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *execRPCError   `json:"error,omitempty"`
}

// ClampCommandTimeout enforces policy bounds 1 <= effective <= maxS with default fallback.
func ClampCommandTimeout(requestedS, defaultS, maxS int) (effectiveS int, clamped bool) {
	if maxS <= 0 {
		maxS = DefaultExecMaxCmdTimeoutSeconds
	}
	if defaultS <= 0 {
		defaultS = DefaultExecCmdTimeoutSeconds
	}
	if defaultS > maxS {
		defaultS = maxS
	}
	if requestedS <= 0 {
		return defaultS, false
	}
	if requestedS > maxS {
		return maxS, true
	}
	return requestedS, false
}

// SanitizeExecAgentEnv builds a strictly credential-free POSIX environment for sandboxed
// bash commands executed by oap-execd (zero API keys, zero proxy URLs, zero cloud creds).
func SanitizeExecAgentEnv(baseEnv []string, workDir, tmpDir, mcpBinDir, mcpSock, mcpBaseURL, placeholder string) []string {
	safeKeys := map[string]bool{
		"PATH":             true,
		"LANG":             true,
		"LC_ALL":           true,
		"TERM":             true,
		"TZ":               true,
		"USER":             true,
		"LOGNAME":          true,
		"SHELL":            true,
		"PYTHONUNBUFFERED": true,
	}
	captured := make(map[string]string, len(safeKeys))
	for _, kv := range baseEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !safeKeys[k] {
			continue
		}
		captured[k] = v
	}

	pathVal := captured["PATH"]
	if strings.TrimSpace(pathVal) == "" {
		pathVal = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	if strings.TrimSpace(mcpBinDir) != "" {
		pathVal = mcpBinDir + string(os.PathListSeparator) + pathVal
	}
	captured["PATH"] = pathVal
	if captured["LANG"] == "" {
		captured["LANG"] = "C.UTF-8"
	}
	if captured["LC_ALL"] == "" {
		captured["LC_ALL"] = "C.UTF-8"
	}

	out := make([]string, 0, len(captured)+6)
	for _, k := range []string{"PATH", "LANG", "LC_ALL", "TERM", "TZ", "USER", "LOGNAME", "SHELL", "PYTHONUNBUFFERED"} {
		if v, ok := captured[k]; ok && v != "" {
			out = append(out, k+"="+v)
		}
	}
	out = append(out,
		"HOME="+workDir,
		"PWD="+workDir,
		"TMPDIR="+tmpDir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	)
	if strings.TrimSpace(mcpSock) != "" || strings.TrimSpace(mcpBaseURL) != "" {
		tok := strings.TrimSpace(placeholder)
		if tok == "" {
			tok = DefaultPlaceholderToken
		}
		if strings.TrimSpace(mcpSock) != "" {
			out = append(out, "OAP_MCP_SOCK="+strings.TrimSpace(mcpSock))
		}
		if strings.TrimSpace(mcpBaseURL) != "" {
			out = append(out, "OAP_MCP_BASE_URL="+strings.TrimSpace(mcpBaseURL))
		}
		out = append(out, "OAP_PROXY_TOKEN="+tok)
	}
	return out
}

type execAgentRuntime struct {
	canonicalWorkDir string
	defaultTimeoutS  int
	maxTimeoutS      int
	spillDir         string
	tmpDir           string
	mcpBinDir        string
	mcpSock          string
	mcpBaseURL       string
	placeholder      string
	backstop         *security.SecretBackstop
	canary           *security.Canary
}

func prepareExecAgentRuntime(cfg ExecAgentConfig) (*execAgentRuntime, func(), error) {
	workDir := strings.TrimSpace(cfg.WorkDir)
	if workDir == "" {
		return nil, nil, security.InvalidInputError("exec-agent workdir must not be empty")
	}
	absWork, err := filepath.Abs(workDir)
	if err != nil {
		return nil, nil, security.InvalidInputError("exec-agent cannot resolve workdir")
	}
	canonWork, err := filepath.EvalSymlinks(absWork)
	if err != nil {
		return nil, nil, security.InvalidInputError("exec-agent workdir does not exist")
	}
	st, err := os.Stat(canonWork)
	if err != nil || !st.IsDir() {
		return nil, nil, security.InvalidInputError("exec-agent workdir is not a directory")
	}

	maxS := cfg.MaxCmdTimeoutSeconds
	if maxS <= 0 {
		maxS = DefaultExecMaxCmdTimeoutSeconds
	}
	defS := cfg.DefaultCmdTimeoutSeconds
	if defS <= 0 {
		defS = DefaultExecCmdTimeoutSeconds
	}
	if defS > maxS {
		defS = maxS
	}

	spillDir := strings.TrimSpace(cfg.SpillDir)
	if spillDir == "" {
		spillDir = DefaultExecSpillDir
	}
	if err := os.MkdirAll(spillDir, 0o700); err != nil {
		return nil, nil, security.InvalidInputError("exec-agent cannot prepare spill directory")
	}

	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	mcpBinDir, cleanupMCPBin, err := prepareMCPBridgeBinDir(cfg.SelfBinary, cfg.MCPSockPath, cfg.MCPBaseURL)
	if err != nil {
		return nil, nil, err
	}

	return &execAgentRuntime{
		canonicalWorkDir: canonWork,
		defaultTimeoutS:  defS,
		maxTimeoutS:      maxS,
		spillDir:         spillDir,
		tmpDir:           filepath.Dir(spillDir),
		mcpBinDir:        mcpBinDir,
		mcpSock:          strings.TrimSpace(cfg.MCPSockPath),
		mcpBaseURL:       strings.TrimSpace(cfg.MCPBaseURL),
		placeholder:      strings.TrimSpace(cfg.PlaceholderToken),
		backstop:         backstop,
		canary:           cfg.Canary,
	}, cleanupMCPBin, nil
}

// RunExecAgentOnStream runs the static zero-dependency oap-execd JSON-RPC 2.0 executor
// over an explicit reader/writer pair (such as stdin/stdout inside `docker exec -i`),
// exiting cleanly on EOF without requiring extra files in container socket mounts.
func RunExecAgentOnStream(ctx context.Context, cfg ExecAgentConfig, r io.Reader, w io.Writer) error {
	if r == nil || w == nil {
		return security.InvalidInputError("exec-agent stream reader and writer must not be nil")
	}
	rt, cleanupMCPBin, err := prepareExecAgentRuntime(cfg)
	if err != nil {
		return err
	}
	if cleanupMCPBin != nil {
		defer cleanupMCPBin()
	}
	if cfg.OnReady != nil {
		cfg.OnReady("stdio")
	}
	return rt.serveStream(ctx, r, w, nil)
}

// RunExecAgent runs the static zero-dependency oap-execd JSON-RPC 2.0 executor over a
// Unix domain socket. If cfg.SocketPath is an active host listener, RunExecAgent dials it
// (working cleanly inside read-only container socket mounts); otherwise it binds and serves
// on cfg.SocketPath until ctx is cancelled.
func RunExecAgent(ctx context.Context, cfg ExecAgentConfig) error {
	sockPath := strings.TrimSpace(cfg.SocketPath)
	if sockPath == "" {
		return security.InvalidInputError("exec-agent socket path must not be empty")
	}
	if len(sockPath) > MaxUnixSocketPathLen {
		return security.InvalidInputError("exec-agent socket path exceeds unix socket limit")
	}
	rt, cleanupMCPBin, err := prepareExecAgentRuntime(cfg)
	if err != nil {
		return err
	}
	if cleanupMCPBin != nil {
		defer cleanupMCPBin()
	}

	// Mode 1: connect to existing host-brain UDS listener (works even on :ro container mount).
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if conn, derr := dialer.DialContext(ctx, "unix", sockPath); derr == nil {
		if cfg.OnReady != nil {
			cfg.OnReady(sockPath)
		}
		return rt.serveConn(ctx, conn)
	}

	// Mode 2: bind & serve UDS directly when invoked standalone without a pre-bound host listener.
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o750); err != nil {
		return security.InvalidInputError("exec-agent cannot create socket directory")
	}
	if info, lerr := os.Lstat(sockPath); lerr == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return security.InvalidInputError("exec-agent socket path exists and is not a socket")
		}
		if rmErr := os.Remove(sockPath); rmErr != nil {
			return security.InvalidInputError("exec-agent cannot remove stale socket")
		}
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "unix", sockPath)
	if err != nil {
		return security.InvalidInputError("exec-agent cannot bind unix socket")
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return security.InvalidInputError("exec-agent cannot restrict socket permissions")
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	if cfg.OnReady != nil {
		cfg.OnReady(sockPath)
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, aerr := ln.Accept()
		if aerr != nil {
			if ctx.Err() != nil || errors.Is(aerr, net.ErrClosed) {
				return nil
			}
			return security.UpstreamFailedError("exec-agent accept failed")
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			_ = rt.serveConn(ctx, c)
		}(conn)
	}
}

func prepareMCPBridgeBinDir(selfBin, mcpSock, mcpBaseURL string) (string, func(), error) {
	if strings.TrimSpace(mcpSock) == "" && strings.TrimSpace(mcpBaseURL) == "" {
		return "", nil, nil
	}
	exe := strings.TrimSpace(selfBin)
	if exe == "" {
		var err error
		exe, err = os.Executable()
		if err != nil {
			return "", nil, security.InvalidInputError("exec-agent cannot locate oap binary for oap-mcp bridge")
		}
	}
	binDir, err := os.MkdirTemp("", "oap-mcp-bin-")
	if err != nil {
		return "", nil, security.InvalidInputError("exec-agent cannot create mcp bridge bin directory")
	}
	if err := os.Chmod(binDir, 0o700); err != nil { //nolint:gosec // owner-only temp bin dir requires execute bit 0o700 (2026-12-23)
		_ = os.RemoveAll(binDir)
		return "", nil, security.InvalidInputError("exec-agent cannot restrict mcp bridge bin directory")
	}
	linkPath := filepath.Join(binDir, "oap-mcp")
	if err := os.Symlink(exe, linkPath); err != nil {
		_ = os.RemoveAll(binDir)
		return "", nil, security.InvalidInputError("exec-agent cannot link oap-mcp helper")
	}
	return binDir, func() { _ = os.RemoveAll(binDir) }, nil
}

func (rt *execAgentRuntime) serveConn(ctx context.Context, conn net.Conn) error {
	return rt.serveStream(ctx, conn, conn, func() { _ = conn.Close() })
}

func (rt *execAgentRuntime) serveStream(ctx context.Context, r io.Reader, w io.Writer, closeFn func()) error {
	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()

	if closeFn != nil {
		defer closeFn()
		stopClose := context.AfterFunc(streamCtx, closeFn)
		defer stopClose()
	}

	br := bufio.NewReaderSize(r, execMaxRPCFrameBytes)
	var writeMu sync.Mutex
	writeResp := func(resp execRPCResponse) error {
		raw, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err = w.Write(raw)
		return err
	}

	type rpcFrame struct {
		line     []byte
		tooLarge bool
	}
	frames := make(chan rpcFrame, 1)
	go func() {
		defer close(frames)
		for {
			line, tooLarge, err := readBoundedRPCFrame(br, nil)
			if tooLarge {
				select {
				case frames <- rpcFrame{tooLarge: true}:
				case <-streamCtx.Done():
				}
				return
			}
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				select {
				case frames <- rpcFrame{line: trimmed}:
				case <-streamCtx.Done():
					return
				}
			}
			if err != nil {
				// Peer closed the stream (e.g. Interrupt() / Close()): cancel streamCtx
				// immediately so any in-flight bash process group tears down cleanly.
				streamCancel()
				return
			}
		}
	}()

	for frame := range frames {
		if frame.tooLarge {
			_ = writeResp(execRPCResponse{
				JSONRPC: "2.0",
				Error:   &execRPCError{Code: -32600, Message: "request exceeds maximum frame size"},
			})
			return nil
		}
		resp := rt.handleRequest(streamCtx, frame.line)
		if werr := writeResp(resp); werr != nil {
			streamCancel()
			return nil
		}
	}
	return nil
}

// readBoundedRPCFrame reads one LF-delimited JSON-RPC frame using ReadSlice so an
// untrusted peer streaming bytes without '\n' fails closed immediately at buffer capacity
// instead of exhausting host memory.
func readBoundedRPCFrame(br *bufio.Reader, canary *security.Canary) (line []byte, tooLarge bool, err error) {
	frag, rerr := br.ReadSlice('\n')
	if errors.Is(rerr, bufio.ErrBufferFull) {
		if canary != nil {
			if cerr := canary.Scan(frag); cerr != nil {
				return nil, false, cerr
			}
		}
		return nil, true, nil
	}
	cp := append([]byte(nil), frag...)
	return cp, false, rerr
}

func (rt *execAgentRuntime) handleRequest(ctx context.Context, raw []byte) execRPCResponse {
	var req execRPCRequest
	if err := json.Unmarshal(raw, &req); err != nil || req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		return execRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &execRPCError{Code: -32600, Message: "invalid json-rpc 2.0 request"},
		}
	}

	var (
		res any
		err error
	)
	switch req.Method {
	case "ping":
		res = ExecPingResult{
			OK:               true,
			WorkDir:          rt.canonicalWorkDir,
			MaxCmdTimeoutS:   rt.maxTimeoutS,
			DefaultTimeoutS:  rt.defaultTimeoutS,
			SpillDir:         rt.spillDir,
			MCPBridgeEnabled: rt.mcpSock != "" || rt.mcpBaseURL != "",
		}
	case "bash":
		var p ExecBashParams
		if uerr := json.Unmarshal(req.Params, &p); uerr != nil {
			return execRPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &execRPCError{Code: -32602, Message: "invalid bash params"}}
		}
		res, err = rt.execBash(ctx, p)
	case "read":
		var p ExecReadParams
		if uerr := json.Unmarshal(req.Params, &p); uerr != nil {
			return execRPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &execRPCError{Code: -32602, Message: "invalid read params"}}
		}
		res, err = rt.execRead(p)
	case "write":
		var p ExecWriteParams
		if uerr := json.Unmarshal(req.Params, &p); uerr != nil {
			return execRPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &execRPCError{Code: -32602, Message: "invalid write params"}}
		}
		res, err = rt.execWrite(p)
	case "apply_patch":
		var p ExecApplyPatchParams
		if uerr := json.Unmarshal(req.Params, &p); uerr != nil {
			return execRPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &execRPCError{Code: -32602, Message: "invalid apply_patch params"}}
		}
		res, err = rt.execApplyPatch(p)
	default:
		return execRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &execRPCError{Code: -32601, Message: "method not found"},
		}
	}

	if err != nil {
		return execRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &execRPCError{Code: -32000, Message: sanitizeExecErrMessage(err)},
		}
	}
	encoded, merr := json.Marshal(res)
	if merr != nil {
		return execRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &execRPCError{Code: -32603, Message: "cannot encode tool result"},
		}
	}
	return execRPCResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  encoded,
	}
}

func sanitizeExecErrMessage(err error) string {
	if err == nil {
		return ""
	}
	var bErr *security.BoundaryError
	if errors.As(err, &bErr) {
		return bErr.Error()
	}
	return "tool execution failed"
}

func sanitizeCallID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" && len(trimmed) <= 48 {
		valid := true
		for i := 0; i < len(trimmed); i++ {
			b := trimmed[i]
			ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
			if !ok {
				valid = false
				break
			}
		}
		if valid {
			return trimmed
		}
	}
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	return "call-" + hex.EncodeToString(buf[:])
}

func (rt *execAgentRuntime) execBash(ctx context.Context, p ExecBashParams) (ExecBashResult, error) {
	if strings.TrimSpace(p.Command) == "" {
		return ExecBashResult{}, security.InvalidInputError("bash command must not be empty")
	}
	if p.TimeoutS < 0 {
		return ExecBashResult{}, security.InvalidInputError("bash timeout_s must be non-negative")
	}

	effectiveS, clamped := ClampCommandTimeout(p.TimeoutS, rt.defaultTimeoutS, rt.maxTimeoutS)
	callID := sanitizeCallID(p.CallID)

	placeholder := strings.TrimSpace(rt.placeholder)
	if placeholder == "" {
		placeholder = DefaultPlaceholderToken
	}
	env := SanitizeExecAgentEnv(os.Environ(), rt.canonicalWorkDir, rt.tmpDir, rt.mcpBinDir, rt.mcpSock, rt.mcpBaseURL, placeholder)
	for _, kv := range env {
		if rt.canary != nil {
			if err := rt.canary.Scan([]byte(kv)); err != nil {
				return ExecBashResult{}, err
			}
		}
		if kv == "OAP_PROXY_TOKEN="+placeholder {
			// Still verify the placeholder value itself is not a real credential pattern.
			if err := rt.backstop.Check([]byte(placeholder)); err != nil {
				return ExecBashResult{}, err
			}
			continue
		}
		if err := rt.backstop.Check([]byte(kv)); err != nil {
			return ExecBashResult{}, err
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(effectiveS)*time.Second)
	defer cancel()

	capture := newBoundedSpillCapture(rt.spillDir, callID)
	defer capture.Close()

	cmd := exec.CommandContext(runCtx, "sh", "-c", p.Command) //nolint:gosec // intentional sandboxed bash tool execution inside isolated workdir (2026-12-23)
	cmd.Dir = rt.canonicalWorkDir
	cmd.Env = env
	cmd.Stdout = capture
	cmd.Stderr = capture
	cmd.Cancel = func() error {
		signalChildProcessGroup(cmd, syscall.SIGTERM)
		return nil
	}
	cmd.WaitDelay = 250 * time.Millisecond
	configureChildProcessGroup(cmd)

	started := time.Now()
	if err := cmd.Start(); err != nil {
		return ExecBashResult{}, security.PluginFailedError("bash tool failed to start shell")
	}

	waitErr := cmd.Wait()
	timedOut := waitErr != nil && errors.Is(runCtx.Err(), context.DeadlineExceeded)
	killChildProcessGroup(cmd)
	durationMS := max(time.Since(started).Milliseconds(), 0)

	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) && exitErr.ExitCode() >= 0 {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}
	if timedOut && exitCode == 0 {
		exitCode = 124
	}

	outText, truncated, spillPath, totalBytes := capture.Finalize()
	return ExecBashResult{
		ExitCode:          exitCode,
		Output:            outText,
		TimedOut:          timedOut,
		Truncated:         truncated,
		TotalBytes:        totalBytes,
		SpillPath:         spillPath,
		EffectiveTimeoutS: effectiveS,
		TimeoutClamped:    clamped,
		DurationMS:        durationMS,
	}, nil
}

type boundedSpillCapture struct {
	mu           sync.Mutex
	spillDir     string
	callID       string
	head         []byte
	tail         []byte
	totalBytes   int
	spilledBytes int
	spillPath    string
	spillFile    *os.File
	spilled      bool
	closed       bool
}

func newBoundedSpillCapture(spillDir, callID string) *boundedSpillCapture {
	return &boundedSpillCapture{
		spillDir: spillDir,
		callID:   callID,
		head:     make([]byte, 0, 4096),
	}
}

func (c *boundedSpillCapture) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	c.totalBytes += len(p)

	if !c.spilled {
		if len(c.head)+len(p) <= ExecInlineOutputLimitBytes {
			c.head = append(c.head, p...)
			return len(p), nil
		}
		// Crossing 32 KiB threshold: spill all prior bytes + p to /tmp/oap-out/<call_id>.log
		// and switch to keeping first 16 KiB head + last 16 KiB tail in memory.
		c.spilled = true
		prior := append([]byte(nil), c.head...)
		fullCombined := make([]byte, 0, len(prior)+len(p))
		fullCombined = append(fullCombined, prior...)
		fullCombined = append(fullCombined, p...)
		c.openSpillFileLocked()
		c.writeSpillLocked(fullCombined)
		if len(fullCombined) > execInlineHeadBytes {
			c.head = append([]byte(nil), fullCombined[:execInlineHeadBytes]...)
		} else {
			c.head = append([]byte(nil), fullCombined...)
		}
		c.appendTailLocked(fullCombined)
		return len(p), nil
	}

	c.writeSpillLocked(p)
	c.appendTailLocked(p)
	return len(p), nil
}

func (c *boundedSpillCapture) openSpillFileLocked() {
	if c.spillFile != nil || c.closed {
		return
	}
	if err := os.MkdirAll(c.spillDir, 0o700); err != nil {
		return
	}
	path := filepath.Join(c.spillDir, c.callID+".log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // sanitized callID under private spillDir (2026-12-23)
	if err != nil {
		return
	}
	c.spillFile = f
	c.spillPath = path
}

func (c *boundedSpillCapture) writeSpillLocked(chunk []byte) {
	if c.spillFile == nil || c.spilledBytes >= execSpillMaxBytes {
		return
	}
	rem := execSpillMaxBytes - c.spilledBytes
	toWrite := chunk
	if len(toWrite) > rem {
		toWrite = toWrite[:rem]
	}
	if n, err := c.spillFile.Write(toWrite); err == nil {
		c.spilledBytes += n
	}
}

func (c *boundedSpillCapture) appendTailLocked(chunk []byte) {
	if len(chunk) >= execInlineTailBytes {
		c.tail = append(c.tail[:0], chunk[len(chunk)-execInlineTailBytes:]...)
		return
	}
	c.tail = append(c.tail, chunk...)
	if len(c.tail) > execInlineTailBytes {
		drop := len(c.tail) - execInlineTailBytes
		copy(c.tail, c.tail[drop:])
		c.tail = c.tail[:execInlineTailBytes]
	}
}

func (c *boundedSpillCapture) Finalize() (output string, truncated bool, spillPath string, totalBytes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.spillFile != nil {
		_ = c.spillFile.Close()
		c.spillFile = nil
	}
	c.closed = true
	if !c.spilled {
		return string(c.head), false, "", c.totalBytes
	}
	omitted := max(c.totalBytes-len(c.head)-len(c.tail), 0)
	marker := fmt.Sprintf("\n... [oap: truncated %d bytes of %d total; full output saved to %s] ...\n",
		omitted, c.totalBytes, c.spillPath)
	return string(c.head) + marker + string(c.tail), true, c.spillPath, c.totalBytes
}

func (c *boundedSpillCapture) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.spillFile != nil {
		_ = c.spillFile.Close()
		c.spillFile = nil
	}
	c.closed = true
}

// resolveConfinedPath strictly confines relPath inside canonicalWorkDir without traversing
// ".." escapes, symlinks escaping workdir, .mcp.json, or (when forbidGit) .git metadata.
func resolveConfinedPath(canonicalWorkDir, relPath string, allowMissingLeaf, forbidGit bool) (absPath, cleanRel string, err error) {
	trimmed := strings.TrimSpace(relPath)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return "", "", security.PathDeniedError("path must be a non-empty relative path inside workdir")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", "", security.PathDeniedError("path contains control characters")
		}
	}
	slashed := strings.ReplaceAll(trimmed, "\\", "/")
	if strings.HasPrefix(slashed, "/") || filepath.IsAbs(trimmed) {
		return "", "", security.PathDeniedError("absolute paths are forbidden inside workdir")
	}
	rawParts := strings.Split(slashed, "/")
	parts := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		switch seg {
		case "", ".":
			continue
		case "..":
			return "", "", security.PathDeniedError("path traversal outside workdir is forbidden")
		}
		if strings.EqualFold(seg, ".mcp.json") {
			return "", "", security.MCPDeniedError("access to .mcp.json is blocked by host policy")
		}
		if forbidGit && strings.EqualFold(seg, ".git") {
			return "", "", security.PathDeniedError("modifying .git metadata is forbidden")
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return "", "", security.PathDeniedError("path must reference a file inside workdir")
	}
	cleanRel = strings.Join(parts, "/")

	cur := canonicalWorkDir
	for i, seg := range parts {
		next := filepath.Join(cur, seg)
		isLeaf := i == len(parts)-1
		info, lerr := os.Lstat(next)
		if lerr != nil {
			if os.IsNotExist(lerr) && allowMissingLeaf {
				cur = next
				continue
			}
			return "", "", security.PathDeniedError("target path does not exist inside workdir")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if allowMissingLeaf && isLeaf {
				return "", "", security.SymlinkBlockedError("symlink_write_target")
			}
			// Verify symlink resolves strictly within canonicalWorkDir.
			subRel := strings.Join(parts[:i+1], "/")
			if verr := security.VerifyPathWithinRoot(canonicalWorkDir, subRel); verr != nil {
				return "", "", verr
			}
			if allowMissingLeaf {
				// Never write through symlinked parent directories.
				return "", "", security.SymlinkBlockedError("symlink_write_parent")
			}
		}
		cur = next
	}

	if !allowMissingLeaf {
		if verr := security.VerifyPathWithinRoot(canonicalWorkDir, cleanRel); verr != nil {
			return "", "", verr
		}
	}
	return filepath.Join(canonicalWorkDir, filepath.FromSlash(cleanRel)), cleanRel, nil
}

func (rt *execAgentRuntime) execRead(p ExecReadParams) (ExecReadResult, error) {
	absPath, cleanRel, err := resolveConfinedPath(rt.canonicalWorkDir, p.Path, false, false)
	if err != nil {
		return ExecReadResult{}, err
	}
	info, err := os.Stat(absPath)
	if err != nil || info.IsDir() {
		return ExecReadResult{}, security.PathDeniedError("read target must be a regular file inside workdir")
	}
	f, err := os.Open(absPath) //nolint:gosec // path strictly confined inside canonicalWorkDir (2026-12-23)
	if err != nil {
		return ExecReadResult{}, security.PathDeniedError("cannot open target file")
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, execSpillMaxBytes+1))
	if err != nil {
		return ExecReadResult{}, security.PathDeniedError("cannot read target file")
	}
	if len(raw) > execSpillMaxBytes {
		return ExecReadResult{}, security.InvalidInputError("read target exceeds size limit")
	}

	lines := strings.Split(string(raw), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	total := len(lines)
	offset := p.Offset
	if offset < 1 {
		offset = 1
	}
	limit := p.Limit
	if limit <= 0 {
		limit = execReadDefaultLimit
	}
	if limit > execReadMaxLines {
		limit = execReadMaxLines
	}
	if offset > total {
		return ExecReadResult{
			Path:       cleanRel,
			Content:    "",
			TotalLines: total,
			StartLine:  offset,
			EndLine:    offset - 1,
		}, nil
	}
	endIdx := min(offset-1+limit, total)
	var b strings.Builder
	truncated := endIdx < total
	lastIncluded := offset - 1
	for i := offset - 1; i < endIdx; i++ {
		lineText := fmt.Sprintf("%d: %s\n", i+1, lines[i])
		if b.Len()+len(lineText) > ExecInlineOutputLimitBytes {
			truncated = true
			break
		}
		b.WriteString(lineText)
		lastIncluded = i + 1
	}
	return ExecReadResult{
		Path:       cleanRel,
		Content:    b.String(),
		TotalLines: total,
		StartLine:  offset,
		EndLine:    lastIncluded,
		Truncated:  truncated,
	}, nil
}

func atomicWriteConfinedFile(canonicalWorkDir, relPath string, data []byte) (string, error) {
	absPath, cleanRel, err := resolveConfinedPath(canonicalWorkDir, relPath, true, true)
	if err != nil {
		return "", err
	}
	parentDir := filepath.Dir(absPath)
	if err := os.MkdirAll(parentDir, 0o750); err != nil {
		return "", security.PathDeniedError("cannot create parent directory inside workdir")
	}
	// Re-verify confinement after directory creation.
	if _, _, err := resolveConfinedPath(canonicalWorkDir, cleanRel, true, true); err != nil {
		return "", err
	}
	tmpFile, err := os.CreateTemp(parentDir, ".oap-write-*")
	if err != nil {
		return "", security.PathDeniedError("cannot stage atomic file write")
	}
	tmpName := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return "", security.PathDeniedError("cannot write staged file")
	}
	if err := tmpFile.Close(); err != nil {
		return "", security.PathDeniedError("cannot close staged file")
	}
	if err := os.Rename(tmpName, absPath); err != nil {
		return "", security.PathDeniedError("cannot commit atomic file write")
	}
	cleanupTmp = false
	return cleanRel, nil
}

func (rt *execAgentRuntime) execWrite(p ExecWriteParams) (ExecWriteResult, error) {
	if len(p.Content) > execSpillMaxBytes {
		return ExecWriteResult{}, security.InvalidInputError("write content exceeds size limit")
	}
	cleanRel, err := atomicWriteConfinedFile(rt.canonicalWorkDir, p.Path, []byte(p.Content))
	if err != nil {
		return ExecWriteResult{}, err
	}
	return ExecWriteResult{
		Path:         cleanRel,
		BytesWritten: len(p.Content),
	}, nil
}

type parsedFilePatch struct {
	oldPath string
	newPath string
	hunks   []parsedPatchHunk
}

type parsedPatchHunk struct {
	oldStart int
	oldCount int
	newStart int
	newCount int
	lines    []string
}

func (rt *execAgentRuntime) execApplyPatch(p ExecApplyPatchParams) (ExecApplyPatchResult, error) {
	if strings.TrimSpace(p.Patch) == "" {
		return ExecApplyPatchResult{}, security.InvalidInputError("apply_patch requires non-empty unified diff")
	}
	filePatches, err := parseUnifiedDiff(p.Patch)
	if err != nil || len(filePatches) == 0 {
		return ExecApplyPatchResult{}, security.InvalidInputError("malformed unified diff patch")
	}

	type stagedMutation struct {
		relPath  string
		absPath  string
		deleteOp bool
		content  []byte
		hunks    int
	}
	staged := make([]stagedMutation, 0, len(filePatches))

	// Validate every file path and apply all hunks in memory before mutating disk.
	for _, fp := range filePatches {
		isCreate := fp.oldPath == "/dev/null"
		isDelete := fp.newPath == "/dev/null"
		if isCreate && isDelete {
			return ExecApplyPatchResult{}, security.InvalidInputError("patch file cannot both create and delete /dev/null")
		}
		targetRaw := fp.newPath
		if isDelete {
			targetRaw = fp.oldPath
		}
		absPath, cleanRel, perr := resolveConfinedPath(rt.canonicalWorkDir, targetRaw, true, true)
		if perr != nil {
			return ExecApplyPatchResult{}, perr
		}
		if !isCreate && fp.oldPath != "" && fp.oldPath != targetRaw {
			if _, _, oerr := resolveConfinedPath(rt.canonicalWorkDir, fp.oldPath, true, true); oerr != nil {
				return ExecApplyPatchResult{}, oerr
			}
		}

		var origLines []string
		hasTrailingNL := true
		if !isCreate {
			raw, rerr := os.ReadFile(absPath) //nolint:gosec // path strictly confined inside canonicalWorkDir (2026-12-23)
			if rerr != nil {
				return ExecApplyPatchResult{}, security.PathDeniedError("patch target file does not exist")
			}
			origLines, hasTrailingNL = splitFileLines(string(raw))
		}

		nextLines, nextTrailingNL, aerr := applyHunksToLines(origLines, hasTrailingNL, fp.hunks)
		if aerr != nil {
			return ExecApplyPatchResult{}, aerr
		}
		var joined []byte
		if len(nextLines) > 0 {
			text := strings.Join(nextLines, "\n")
			if nextTrailingNL {
				text += "\n"
			}
			joined = []byte(text)
		}
		staged = append(staged, stagedMutation{
			relPath:  cleanRel,
			absPath:  absPath,
			deleteOp: isDelete,
			content:  joined,
			hunks:    len(fp.hunks),
		})
	}

	patched := make([]string, 0, len(staged))
	totalHunks := 0
	for _, m := range staged {
		if m.deleteOp {
			if err := os.Remove(m.absPath); err != nil {
				return ExecApplyPatchResult{}, security.PathDeniedError("cannot delete patched file")
			}
		} else {
			if _, err := atomicWriteConfinedFile(rt.canonicalWorkDir, m.relPath, m.content); err != nil {
				return ExecApplyPatchResult{}, err
			}
		}
		patched = append(patched, m.relPath)
		totalHunks += m.hunks
	}
	return ExecApplyPatchResult{
		FilesPatched: patched,
		HunksApplied: totalHunks,
	}, nil
}

func splitFileLines(text string) ([]string, bool) {
	if text == "" {
		return nil, true
	}
	hasNL := strings.HasSuffix(text, "\n")
	if hasNL {
		text = text[:len(text)-1]
	}
	return strings.Split(text, "\n"), hasNL
}

func stripPatchPrefix(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.IndexByte(trimmed, '\t'); idx >= 0 {
		trimmed = strings.TrimSpace(trimmed[:idx])
	}
	if trimmed == "/dev/null" {
		return "/dev/null"
	}
	if strings.HasPrefix(trimmed, "a/") || strings.HasPrefix(trimmed, "b/") {
		return trimmed[2:]
	}
	return trimmed
}

func parseHunkHeader(line string) (oldStart, oldCount, newStart, newCount int, err error) {
	if !strings.HasPrefix(line, "@@ -") {
		return 0, 0, 0, 0, security.InvalidInputError("invalid hunk header")
	}
	rest := line[len("@@ -"):]
	endIdx := strings.Index(rest, " @@")
	if endIdx < 0 {
		return 0, 0, 0, 0, security.InvalidInputError("unterminated hunk header")
	}
	ranges := strings.Fields(rest[:endIdx])
	if len(ranges) != 2 || !strings.HasPrefix(ranges[1], "+") {
		return 0, 0, 0, 0, security.InvalidInputError("invalid hunk ranges")
	}
	parseRange := func(spec string) (int, int, error) {
		a, b, hasComma := strings.Cut(spec, ",")
		start, err1 := strconv.Atoi(a)
		if err1 != nil || start < 0 {
			return 0, 0, security.InvalidInputError("invalid hunk start line")
		}
		if !hasComma {
			return start, 1, nil
		}
		cnt, err2 := strconv.Atoi(b)
		if err2 != nil || cnt < 0 {
			return 0, 0, security.InvalidInputError("invalid hunk line count")
		}
		return start, cnt, nil
	}
	oldStart, oldCount, err = parseRange(ranges[0])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	newStart, newCount, err = parseRange(ranges[1][1:])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	return oldStart, oldCount, newStart, newCount, nil
}

func parseUnifiedDiff(patchText string) ([]parsedFilePatch, error) {
	rawLines := strings.Split(strings.ReplaceAll(patchText, "\r\n", "\n"), "\n")
	if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}

	var files []parsedFilePatch
	i := 0
	for i < len(rawLines) {
		ln := rawLines[i]
		if ln == "" || strings.HasPrefix(ln, "diff --git ") || strings.HasPrefix(ln, "index ") ||
			strings.HasPrefix(ln, "new file mode ") || strings.HasPrefix(ln, "deleted file mode ") {
			i++
			continue
		}
		if !strings.HasPrefix(ln, "--- ") {
			return nil, security.InvalidInputError("expected --- file header in patch")
		}
		oldPath := stripPatchPrefix(ln[4:])
		i++
		if i >= len(rawLines) || !strings.HasPrefix(rawLines[i], "+++ ") {
			return nil, security.InvalidInputError("expected +++ file header in patch")
		}
		newPath := stripPatchPrefix(rawLines[i][4:])
		i++

		fp := parsedFilePatch{oldPath: oldPath, newPath: newPath}
		for i < len(rawLines) && strings.HasPrefix(rawLines[i], "@@ -") {
			osLine, osCnt, nsLine, nsCnt, herr := parseHunkHeader(rawLines[i])
			if herr != nil {
				return nil, herr
			}
			i++
			hunk := parsedPatchHunk{
				oldStart: osLine,
				oldCount: osCnt,
				newStart: nsLine,
				newCount: nsCnt,
			}
			oldRem := osCnt
			newRem := nsCnt
			for i < len(rawLines) && (oldRem > 0 || newRem > 0) {
				hl := rawLines[i]
				if strings.HasPrefix(hl, `\ `) {
					hunk.lines = append(hunk.lines, hl)
					i++
					continue
				}
				if hl == "" {
					// Empty context line in minimal unified diff.
					if oldRem == 0 || newRem == 0 {
						return nil, security.InvalidInputError("unexpected empty line in patch hunk")
					}
					hunk.lines = append(hunk.lines, " ")
					oldRem--
					newRem--
					i++
					continue
				}
				switch hl[0] {
				case ' ':
					if oldRem == 0 || newRem == 0 {
						return nil, security.InvalidInputError("context line exceeds hunk count")
					}
					oldRem--
					newRem--
				case '-':
					if oldRem == 0 {
						return nil, security.InvalidInputError("removed line exceeds hunk count")
					}
					oldRem--
				case '+':
					if newRem == 0 {
						return nil, security.InvalidInputError("added line exceeds hunk count")
					}
					newRem--
				default:
					return nil, security.InvalidInputError("unexpected line prefix in patch hunk")
				}
				hunk.lines = append(hunk.lines, hl)
				i++
			}
			if oldRem != 0 || newRem != 0 {
				return nil, security.InvalidInputError("incomplete patch hunk")
			}
			for i < len(rawLines) && strings.HasPrefix(rawLines[i], `\ `) {
				hunk.lines = append(hunk.lines, rawLines[i])
				i++
			}
			fp.hunks = append(fp.hunks, hunk)
		}
		if len(fp.hunks) == 0 {
			return nil, security.InvalidInputError("patch file section contains zero hunks")
		}
		files = append(files, fp)
	}
	return files, nil
}

func applyHunksToLines(orig []string, origTrailingNL bool, hunks []parsedPatchHunk) ([]string, bool, error) {
	out := make([]string, 0, len(orig)+16)
	cursor := 0
	trailingNL := origTrailingNL

	for _, h := range hunks {
		startIdx := h.oldStart - 1
		if h.oldStart == 0 && h.oldCount == 0 {
			startIdx = 0
		}
		if startIdx < cursor || startIdx > len(orig) {
			return nil, false, security.InvalidInputError("patch hunk line offset out of bounds")
		}
		out = append(out, orig[cursor:startIdx]...)
		cursor = startIdx

		lastOp := byte(0)
		for _, hl := range h.lines {
			if strings.HasPrefix(hl, `\ `) {
				if lastOp == '+' {
					trailingNL = false
				}
				continue
			}
			op := hl[0]
			body := hl[1:]
			switch op {
			case ' ':
				if cursor >= len(orig) || orig[cursor] != body {
					return nil, false, security.InvalidInputError("patch context line mismatch")
				}
				out = append(out, body)
				cursor++
				lastOp = ' '
			case '-':
				if cursor >= len(orig) || orig[cursor] != body {
					return nil, false, security.InvalidInputError("patch deletion line mismatch")
				}
				cursor++
				lastOp = '-'
			case '+':
				out = append(out, body)
				trailingNL = true
				lastOp = '+'
			}
		}
	}
	out = append(out, orig[cursor:]...)
	return out, trailingNL, nil
}

// ExecServer is the host-side Unix domain socket listener that accepts a reverse
// connection from oap-execd running inside an isolated sandbox container.
type ExecServer struct {
	socketPath string
	ln         net.Listener
	backstop   *security.SecretBackstop
	canary     *security.Canary
	closeOnce  sync.Once
}

// StartExecServer binds a private 0600 host Unix domain socket for oap-execd tool calls.
func StartExecServer(socketPath string, backstop *security.SecretBackstop, canary *security.Canary) (*ExecServer, error) {
	sock := strings.TrimSpace(socketPath)
	if sock == "" || len(sock) > MaxUnixSocketPathLen {
		return nil, security.InvalidInputError("invalid exec server socket path")
	}
	if err := os.MkdirAll(filepath.Dir(sock), 0o750); err != nil {
		return nil, security.InvalidInputError("cannot create exec server socket dir")
	}
	if info, err := os.Lstat(sock); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, security.InvalidInputError("exec server socket path exists and is not a socket")
		}
		_ = os.Remove(sock)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sock)
	if err != nil {
		return nil, security.InvalidInputError("cannot bind exec server unix socket")
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sock)
		return nil, security.InvalidInputError("cannot restrict exec server socket permissions")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	return &ExecServer{
		socketPath: sock,
		ln:         ln,
		backstop:   backstop,
		canary:     canary,
	}, nil
}

// SocketPath returns the bound host Unix domain socket path.
func (s *ExecServer) SocketPath() string {
	if s == nil {
		return ""
	}
	return s.socketPath
}

// AcceptClient waits for oap-execd to connect over UDS and returns a typed ExecClient.
func (s *ExecServer) AcceptClient(ctx context.Context) (*ExecClient, error) {
	if s == nil || s.ln == nil {
		return nil, security.InvalidInputError("exec server is not initialized")
	}
	type acceptRes struct {
		conn net.Conn
		err  error
	}
	ch := make(chan acceptRes, 1)
	go func() {
		c, err := s.ln.Accept()
		ch <- acceptRes{conn: c, err: err}
	}()
	select {
	case <-ctx.Done():
		_ = s.Close()
		res := <-ch
		if res.conn != nil {
			_ = res.conn.Close()
		}
		return nil, ctx.Err()
	case res := <-ch:
		if res.err != nil {
			return nil, security.UpstreamFailedError("exec-agent failed to connect over uds")
		}
		return newExecClient(res.conn, s.backstop, s.canary), nil
	}
}

// Close closes the UDS listener and removes its socket file.
func (s *ExecServer) Close() error {
	if s == nil {
		return nil
	}
	var retErr error
	s.closeOnce.Do(func() {
		if s.ln != nil {
			retErr = s.ln.Close()
		}
		_ = os.Remove(s.socketPath)
	})
	return retErr
}

// ExecClient invokes credential-free tool RPCs on oap-execd over a Unix domain socket
// or container exec stdio stream while enforcing host SecretBackstop and Canary scanning
// on every request and response.
type ExecClient struct {
	conn     net.Conn
	r        io.Reader
	w        io.Writer
	closeFn  func() error
	br       *bufio.Reader
	backstop *security.SecretBackstop
	canary   *security.Canary

	callMu    sync.Mutex
	nextID    atomic.Int64
	poisoned  atomic.Bool
	closeOnce sync.Once
}

func newExecClient(conn net.Conn, backstop *security.SecretBackstop, canary *security.Canary) *ExecClient {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	return &ExecClient{
		conn:     conn,
		r:        conn,
		w:        conn,
		closeFn:  conn.Close,
		br:       bufio.NewReaderSize(conn, execMaxRPCFrameBytes),
		backstop: backstop,
		canary:   canary,
	}
}

// NewStreamExecClient constructs an ExecClient over a bidirectional pipe/stdio stream
// (used for Docker --runner docker execd transport without extra socket mount files).
func NewStreamExecClient(r io.Reader, w io.Writer, closeFn func() error, backstop *security.SecretBackstop, canary *security.Canary) *ExecClient {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	return &ExecClient{
		r:        r,
		w:        w,
		closeFn:  closeFn,
		br:       bufio.NewReaderSize(r, execMaxRPCFrameBytes),
		backstop: backstop,
		canary:   canary,
	}
}

// DialExecClient connects directly to a standalone listening oap-execd Unix socket.
func DialExecClient(ctx context.Context, socketPath string, backstop *security.SecretBackstop, canary *security.Canary) (*ExecClient, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", strings.TrimSpace(socketPath))
	if err != nil {
		return nil, security.UpstreamFailedError("cannot dial exec-agent unix socket")
	}
	return newExecClient(conn, backstop, canary), nil
}

// Poisoned reports whether the underlying transport was closed or desynchronized by a
// mid-RPC cancellation or framing error and must be re-opened before further tool calls.
func (c *ExecClient) Poisoned() bool {
	if c == nil {
		return true
	}
	return c.poisoned.Load()
}

// Close closes the underlying UDS connection or stdio pipe cleanly (signaling EOF to oap-execd).
func (c *ExecClient) Close() error {
	if c == nil {
		return nil
	}
	var err error
	c.closeOnce.Do(func() {
		c.poisoned.Store(true)
		if c.closeFn != nil {
			err = c.closeFn()
		}
	})
	return err
}

func (c *ExecClient) call(ctx context.Context, method string, params any, out any) (redacted bool, err error) {
	if c == nil || c.w == nil || c.br == nil || c.poisoned.Load() {
		return false, security.InvalidInputError("exec client is closed")
	}
	var rawParams json.RawMessage
	if params != nil {
		b, merr := json.Marshal(params)
		if merr != nil {
			return false, security.InvalidInputError("cannot encode exec rpc params")
		}
		// Never allow host secrets or canaries to cross the UDS boundary into oap-execd.
		if c.canary != nil {
			if cerr := c.canary.Scan(b); cerr != nil {
				return false, cerr
			}
		}
		if berr := c.backstop.Check(b); berr != nil {
			return false, berr
		}
		rawParams = b
	}

	reqID := c.nextID.Add(1)
	req := execRPCRequest{
		JSONRPC: "2.0",
		ID:      reqID,
		Method:  method,
		Params:  rawParams,
	}
	encoded, err := json.Marshal(req)
	if err != nil {
		return false, security.InvalidInputError("cannot encode exec rpc request")
	}
	encoded = append(encoded, '\n')

	c.callMu.Lock()
	defer c.callMu.Unlock()

	if c.poisoned.Load() {
		return false, security.InvalidInputError("exec client is closed")
	}

	if c.conn != nil {
		if dl, ok := ctx.Deadline(); ok {
			_ = c.conn.SetDeadline(dl)
		}
		defer func() { _ = c.conn.SetDeadline(time.Time{}) }()
	}

	stopCancel := context.AfterFunc(ctx, func() {
		// Poison & close on mid-RPC cancellation so a late reply from oap-execd can never
		// desynchronize subsequent JSON-RPC calls on the same stream.
		c.poisoned.Store(true)
		if c.conn != nil {
			_ = c.conn.SetDeadline(time.Now())
		}
		_ = c.Close()
	})
	defer stopCancel()

	if _, err := c.w.Write(encoded); err != nil {
		_ = c.Close()
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, security.UpstreamFailedError("cannot write exec rpc request")
	}

	line, tooLarge, err := readBoundedRPCFrame(c.br, c.canary)
	if err != nil {
		_ = c.Close()
		if errors.Is(err, security.ErrCanaryLeak) {
			return false, err
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, security.UpstreamFailedError("cannot read exec rpc response")
	}
	if tooLarge {
		_ = c.Close()
		return false, security.UpstreamFailedError("exec rpc response exceeded size limit")
	}
	if c.canary != nil {
		if cerr := c.canary.Scan(line); cerr != nil {
			_ = c.Close()
			return false, cerr
		}
	}

	var resp execRPCResponse
	if err := json.Unmarshal(bytes.TrimSpace(line), &resp); err != nil {
		_ = c.Close()
		return false, security.UpstreamFailedError("malformed exec rpc response")
	}
	if resp.ID != reqID {
		_ = c.Close()
		return false, security.UpstreamFailedError("mismatched exec rpc response id")
	}
	if resp.Error != nil {
		return false, security.PluginFailedError("exec-agent rejected tool call")
	}

	if out != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return false, security.UpstreamFailedError("cannot decode exec rpc result")
		}
	}
	if c.backstop.HasSecret(resp.Result) {
		redacted = true
	}
	return redacted, nil
}

// Ping verifies oap-execd liveness and retrieves active sandbox policy bounds.
func (c *ExecClient) Ping(ctx context.Context) (ExecPingResult, error) {
	var res ExecPingResult
	_, err := c.call(ctx, "ping", nil, &res)
	return res, err
}

// Bash executes a policy-bounded shell command inside oap-execd, redacting any secret patterns
// in command output and failing closed on Canary leaks.
func (c *ExecClient) Bash(ctx context.Context, p ExecBashParams) (ExecBashResult, error) {
	var res ExecBashResult
	redacted, err := c.call(ctx, "bash", p, &res)
	if err != nil {
		return ExecBashResult{}, err
	}
	if c.canary != nil {
		if cerr := c.canary.Scan([]byte(res.Output)); cerr != nil {
			return ExecBashResult{}, cerr
		}
	}
	if redacted || c.backstop.HasSecret([]byte(res.Output)) {
		res.Output = redactSecretLines(res.Output, c.backstop)
		res.Redacted = true
	}
	return res, nil
}

// Read executes a workdir-confined read inside oap-execd (assisted profile).
func (c *ExecClient) Read(ctx context.Context, p ExecReadParams) (ExecReadResult, error) {
	var res ExecReadResult
	redacted, err := c.call(ctx, "read", p, &res)
	if err != nil {
		return ExecReadResult{}, err
	}
	if c.canary != nil {
		if cerr := c.canary.Scan([]byte(res.Content)); cerr != nil {
			return ExecReadResult{}, cerr
		}
	}
	if redacted || c.backstop.HasSecret([]byte(res.Content)) {
		res.Content = redactSecretLines(res.Content, c.backstop)
		res.Redacted = true
	}
	return res, nil
}

// Write executes a workdir-confined atomic write inside oap-execd (assisted profile).
func (c *ExecClient) Write(ctx context.Context, p ExecWriteParams) (ExecWriteResult, error) {
	var res ExecWriteResult
	_, err := c.call(ctx, "write", p, &res)
	return res, err
}

// ApplyPatch executes a workdir-confined unified diff patch inside oap-execd (assisted profile).
func (c *ExecClient) ApplyPatch(ctx context.Context, p ExecApplyPatchParams) (ExecApplyPatchResult, error) {
	var res ExecApplyPatchResult
	_, err := c.call(ctx, "apply_patch", p, &res)
	return res, err
}

func redactSecretLines(text string, backstop *security.SecretBackstop) string {
	if backstop == nil || text == "" {
		return text
	}
	lines := strings.Split(text, "\n")
	changed := false
	for i, ln := range lines {
		if backstop.HasSecret([]byte(ln)) {
			lines[i] = "[REDACTED: secret pattern detected]"
			changed = true
		}
	}
	if !changed && backstop.HasSecret([]byte(text)) {
		return "[REDACTED: secret pattern detected]"
	}
	return strings.Join(lines, "\n")
}

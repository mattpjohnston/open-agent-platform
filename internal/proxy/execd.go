package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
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
	execSpillHeadBytes         = 3 * 1024 * 1024
	execSpillTailBytes         = 13 * 1024 * 1024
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
	SpillMaxBytes            int // optional cap for on-disk spill log (defaults to 16 MiB head+tail)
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
	ShellExitedEarly  bool   `json:"shell_exited_early,omitempty"`
	ShellExitMS       int64  `json:"shell_exit_ms,omitempty"`
	ShellExitCode     int    `json:"shell_exit_code,omitempty"`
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

// ExecReadResult reports bounded lines read from a confined workdir file along with its
// 4-hex Hashline v2 snapshot tag ([PATH#TAG]).
type ExecReadResult struct {
	Path       string `json:"path"`
	Tag        string `json:"tag,omitempty"`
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
	spillMaxBytes    int
	tmpDir           string
	mcpBinDir        string
	mcpSock          string
	mcpBaseURL       string
	placeholder      string
	backstop         *security.SecretBackstop
	canary           *security.Canary
	editStore        *hashlineStore
	fileMu           sync.Mutex
	fileLocks        map[string]*sync.Mutex
}

func (rt *execAgentRuntime) lockFiles(relPaths ...string) func() {
	if len(relPaths) == 0 {
		return func() {}
	}
	uniq := make([]string, 0, len(relPaths))
	seen := make(map[string]bool, len(relPaths))
	for _, p := range relPaths {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		uniq = append(uniq, p)
	}
	sort.Strings(uniq)
	locks := make([]*sync.Mutex, 0, len(uniq))
	rt.fileMu.Lock()
	for _, p := range uniq {
		mu, ok := rt.fileLocks[p]
		if !ok {
			mu = &sync.Mutex{}
			rt.fileLocks[p] = mu
		}
		locks = append(locks, mu)
	}
	rt.fileMu.Unlock()
	for _, mu := range locks {
		mu.Lock()
	}
	return func() {
		for i := len(locks) - 1; i >= 0; i-- {
			locks[i].Unlock()
		}
	}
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
		if info, lerr := os.Lstat(DefaultExecSpillDir); lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				tmpSpill, terr := os.MkdirTemp("", "oap-out-*")
				if terr != nil {
					return nil, nil, security.InvalidInputError("exec-agent cannot prepare spill directory")
				}
				spillDir = tmpSpill
			} else {
				spillDir = DefaultExecSpillDir
			}
		} else {
			spillDir = DefaultExecSpillDir
		}
	}
	if err := os.MkdirAll(spillDir, 0o700); err != nil {
		return nil, nil, security.InvalidInputError("exec-agent cannot prepare spill directory")
	}
	if sinfo, lerr := os.Lstat(spillDir); lerr != nil || sinfo.Mode()&os.ModeSymlink != 0 || !sinfo.IsDir() {
		return nil, nil, security.InvalidInputError("exec-agent spill directory must not be a symlink")
	}

	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	mcpBinDir, cleanupMCPBin, err := prepareMCPBridgeBinDir(cfg.SelfBinary, cfg.MCPSockPath, cfg.MCPBaseURL)
	if err != nil {
		return nil, nil, err
	}

	spillMax := cfg.SpillMaxBytes
	if spillMax <= 0 {
		spillMax = execSpillMaxBytes
	}
	return &execAgentRuntime{
		canonicalWorkDir: canonWork,
		defaultTimeoutS:  defS,
		maxTimeoutS:      maxS,
		spillDir:         spillDir,
		spillMaxBytes:    spillMax,
		tmpDir:           filepath.Dir(spillDir),
		mcpBinDir:        mcpBinDir,
		mcpSock:          strings.TrimSpace(cfg.MCPSockPath),
		mcpBaseURL:       strings.TrimSpace(cfg.MCPBaseURL),
		placeholder:      strings.TrimSpace(cfg.PlaceholderToken),
		backstop:         backstop,
		canary:           cfg.Canary,
		editStore:        newHashlineStore(),
		fileLocks:        make(map[string]*sync.Mutex),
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
	case "edit":
		var p ExecEditParams
		if uerr := json.Unmarshal(req.Params, &p); uerr != nil {
			return execRPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &execRPCError{Code: -32602, Message: "invalid edit params"}}
		}
		res, err = rt.execEdit(p)
	case "apply_patch":
		var p ExecApplyPatchParams
		if uerr := json.Unmarshal(req.Params, &p); uerr != nil {
			return execRPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &execRPCError{Code: -32602, Message: "invalid apply_patch params"}}
		}
		res, err = rt.execApplyPatch(p)
	case "read_image":
		var p ExecReadImageParams
		if uerr := json.Unmarshal(req.Params, &p); uerr != nil {
			return execRPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &execRPCError{Code: -32602, Message: "invalid read_image params"}}
		}
		res, err = rt.execReadImage(p)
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

func resolveBashShell() (shellBin string, shellArgs []string) {
	if bashPath, err := exec.LookPath("bash"); err == nil && strings.TrimSpace(bashPath) != "" {
		// Use --noprofile --norc -c so bashisms work without sourcing /etc/profile
		// (which clobbers SanitizeExecAgentEnv PATH/oap-mcp) or untrusted repo .profile files.
		return bashPath, []string{"--noprofile", "--norc", "-c"}
	}
	return "sh", []string{"-c"}
}

func exitCodeFromWaitErr(waitErr error) int {
	if waitErr == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) && exitErr.ExitCode() >= 0 {
		return exitErr.ExitCode()
	}
	return 1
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

	capture := newBoundedSpillCapture(rt.spillDir, callID, rt.spillMaxBytes)
	defer capture.Close()

	pr, pw, err := os.Pipe()
	if err != nil {
		return ExecBashResult{}, security.PluginFailedError("bash tool failed to open output pipe")
	}
	defer func() { _ = pr.Close() }()

	cmdCtx, cmdCancel := context.WithCancel(context.Background())
	defer cmdCancel()

	shellBin, shellArgs := resolveBashShell()
	shellArgs = append(shellArgs, p.Command)
	cmd := exec.CommandContext(cmdCtx, shellBin, shellArgs...) //nolint:gosec // intentional sandboxed bash tool execution inside isolated workdir (2026-12-24)
	cmd.Dir = rt.canonicalWorkDir
	cmd.Env = env
	cmd.Stdout = pw
	cmd.Stderr = pw
	cmd.Cancel = func() error {
		signalChildProcessGroup(cmd, syscall.SIGTERM)
		return nil
	}
	cmd.WaitDelay = 250 * time.Millisecond
	configureChildProcessGroup(cmd)

	started := time.Now()
	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		return ExecBashResult{}, security.PluginFailedError("bash tool failed to start shell")
	}
	// Close parent's write end immediately so pipe EOF coincides with all child writers exiting.
	_ = pw.Close()

	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		_, _ = io.Copy(capture, pr)
	}()

	type waitRes struct {
		err      error
		exitedAt time.Time
	}
	waitCh := make(chan waitRes, 1)
	go func() {
		werr := cmd.Wait()
		waitCh <- waitRes{err: werr, exitedAt: time.Now()}
	}()

	var (
		waitErr          error
		timedOut         bool
		shellExitedEarly bool
		shellExitMS      int64
		shellExitCode    int
	)

	select {
	case wr := <-waitCh:
		waitErr = wr.err
		shellExitCode = exitCodeFromWaitErr(wr.err)
		// Shell process exited; wait for pipe EOF or timeout (detecting detached pipe holders!).
		select {
		case <-copyDone:
		case <-runCtx.Done():
			timedOut = errors.Is(runCtx.Err(), context.DeadlineExceeded)
			shellExitedEarly = true
			shellExitMS = max(wr.exitedAt.Sub(started).Milliseconds(), 0)
			killChildProcessGroup(cmd)
			_ = pr.Close()
			<-copyDone
		}
	case <-runCtx.Done():
		timedOut = errors.Is(runCtx.Err(), context.DeadlineExceeded)
		cmdCancel()
		signalChildProcessGroup(cmd, syscall.SIGTERM)
		select {
		case wr := <-waitCh:
			waitErr = wr.err
		case <-time.After(250 * time.Millisecond):
			killChildProcessGroup(cmd)
			wr := <-waitCh
			waitErr = wr.err
		}
		killChildProcessGroup(cmd)
		select {
		case <-copyDone:
		case <-time.After(250 * time.Millisecond):
			_ = pr.Close()
			<-copyDone
		}
	}

	durationMS := max(time.Since(started).Milliseconds(), 0)
	exitCode := exitCodeFromWaitErr(waitErr)
	if timedOut {
		if exitCode == 0 {
			exitCode = 124
		}
	}

	outText, truncated, spillPath, totalBytes := capture.Finalize()
	if shellExitedEarly && timedOut {
		diag := fmt.Sprintf(
			"\n[oap] shell exited after %.1fs (code %d) while background process held output pipes open; detach long-running jobs with: nohup CMD > LOG 2>&1 &",
			float64(shellExitMS)/1000.0, shellExitCode,
		)
		outText += diag
	}
	return ExecBashResult{
		ExitCode:          exitCode,
		Output:            outText,
		TimedOut:          timedOut,
		ShellExitedEarly:  shellExitedEarly,
		ShellExitMS:       shellExitMS,
		ShellExitCode:     shellExitCode,
		Truncated:         truncated,
		TotalBytes:        totalBytes,
		SpillPath:         spillPath,
		EffectiveTimeoutS: effectiveS,
		TimeoutClamped:    clamped,
		DurationMS:        durationMS,
	}, nil
}

type boundedSpillCapture struct {
	mu              sync.Mutex
	spillDir        string
	callID          string
	spillMaxBytes   int
	spillHeadBytes  int
	spillTailBytes  int
	head            []byte
	tail            []byte
	totalBytes      int
	spilledBytes    int
	spillPath       string
	spillFile       *os.File
	spillOverflowed bool
	tailFiles       [2]*os.File
	tailPaths       [2]string
	tailCurIdx      int
	tailCurLen      int
	tailPrevLen     int
	spilled         bool
	closed          bool
}

func newBoundedSpillCapture(spillDir, callID string, spillMax int) *boundedSpillCapture {
	if spillMax <= 0 {
		spillMax = execSpillMaxBytes
	}
	headB := execSpillHeadBytes
	tailB := execSpillTailBytes
	if spillMax != execSpillMaxBytes {
		headB = max((spillMax*3)/16, 1024)
		tailB = max(spillMax-headB, 1024)
		if headB+tailB > spillMax && spillMax >= 2048 {
			headB = spillMax / 4
			tailB = spillMax - headB
		}
	}
	return &boundedSpillCapture{
		spillDir:       spillDir,
		callID:         callID,
		spillMaxBytes:  spillMax,
		spillHeadBytes: headB,
		spillTailBytes: tailB,
		head:           make([]byte, 0, 4096),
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
	if info, err := os.Lstat(c.spillDir); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return
	}
	root, err := os.OpenRoot(c.spillDir)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	name := c.callID + ".log"
	f, err := root.OpenFile(name, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	c.spillFile = f
	c.spillPath = filepath.Join(c.spillDir, name)
}

func (c *boundedSpillCapture) ensureTailFileLocked(idx int) *os.File {
	if c.tailFiles[idx] != nil {
		return c.tailFiles[idx]
	}
	if info, err := os.Lstat(c.spillDir); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil
	}
	f, err := os.CreateTemp(c.spillDir, fmt.Sprintf(".%s.tail.%d.*", c.callID, idx))
	if err != nil {
		return nil
	}
	c.tailFiles[idx] = f
	c.tailPaths[idx] = f.Name()
	return f
}

func (c *boundedSpillCapture) writeRollingTailLocked(chunk []byte) {
	if c.spillTailBytes <= 0 || len(chunk) == 0 {
		return
	}
	// If single chunk >= spillTailBytes, only its last spillTailBytes matter.
	if len(chunk) >= c.spillTailBytes {
		chunk = chunk[len(chunk)-c.spillTailBytes:]
		c.tailPrevLen = 0
		f := c.ensureTailFileLocked(c.tailCurIdx)
		if f == nil {
			return
		}
		_ = f.Truncate(0)
		c.tailCurLen = 0
		_, _ = f.Seek(0, io.SeekStart)
		if n, err := f.Write(chunk); err == nil {
			c.tailCurLen = n
		}
		return
	}
	rem := chunk
	for len(rem) > 0 {
		if c.tailCurLen >= c.spillTailBytes {
			// Rotate active tail file so tailPrev holds the previous full window and tailCur resets.
			c.tailPrevLen = c.tailCurLen
			c.tailCurIdx = 1 - c.tailCurIdx
			c.tailCurLen = 0
			f := c.ensureTailFileLocked(c.tailCurIdx)
			if f == nil {
				return
			}
			_ = f.Truncate(0)
			_, _ = f.Seek(0, io.SeekStart)
		}
		f := c.ensureTailFileLocked(c.tailCurIdx)
		if f == nil {
			return
		}
		space := c.spillTailBytes - c.tailCurLen
		take := min(len(rem), space)
		if n, err := f.Write(rem[:take]); err == nil {
			c.tailCurLen += n
		}
		rem = rem[take:]
	}
}

func (c *boundedSpillCapture) writeSpillLocked(chunk []byte) {
	if c.spillFile == nil || len(chunk) == 0 {
		return
	}
	if !c.spillOverflowed {
		if c.spilledBytes+len(chunk) <= c.spillMaxBytes {
			if n, err := c.spillFile.Write(chunk); err == nil {
				c.spilledBytes += n
			}
			return
		}
		// Transition cleanly to head + rolling tail mode so final traceback is never lost!
		c.spillOverflowed = true
		keepTailFromExisting := min(c.spilledBytes, c.spillTailBytes)
		if keepTailFromExisting > 0 {
			startOff := int64(c.spilledBytes - keepTailFromExisting)
			if _, err := c.spillFile.Seek(startOff, io.SeekStart); err == nil {
				buf := make([]byte, 32*1024)
				rem := keepTailFromExisting
				for rem > 0 {
					n, rerr := c.spillFile.Read(buf[:min(len(buf), rem)])
					if n > 0 {
						c.writeRollingTailLocked(buf[:n])
						rem -= n
					}
					if rerr != nil {
						break
					}
				}
			}
		}
		if c.spilledBytes > c.spillHeadBytes {
			_ = c.spillFile.Truncate(int64(c.spillHeadBytes))
			_, _ = c.spillFile.Seek(int64(c.spillHeadBytes), io.SeekStart)
			c.spilledBytes = c.spillHeadBytes
		} else {
			_, _ = c.spillFile.Seek(int64(c.spilledBytes), io.SeekStart)
		}
		// Also top up head bytes if existing file had fewer than spillHeadBytes before this huge chunk.
		if c.spilledBytes < c.spillHeadBytes {
			needHead := min(c.spillHeadBytes-c.spilledBytes, len(chunk))
			if n, err := c.spillFile.Write(chunk[:needHead]); err == nil {
				c.spilledBytes += n
			}
		}
	}
	c.writeRollingTailLocked(chunk)
}

func (c *boundedSpillCapture) finalizeOverflowSpillLocked() {
	if !c.spillOverflowed || c.spillFile == nil {
		return
	}
	prevIdx := 1 - c.tailCurIdx
	totalTailAvail := c.tailPrevLen + c.tailCurLen
	takeTail := min(totalTailAvail, c.spillTailBytes)
	omitted := max(c.totalBytes-c.spilledBytes-takeTail, 0)
	_, _ = c.spillFile.Seek(int64(c.spilledBytes), io.SeekStart)
	_, _ = fmt.Fprintf(c.spillFile, "\n... [oap: spill log truncated %d bytes of %d total; keeping head + final tail] ...\n",
		omitted, c.totalBytes)

	fromPrev := max(takeTail-c.tailCurLen, 0)
	if fromPrev > 0 && c.tailFiles[prevIdx] != nil {
		startOff := int64(c.tailPrevLen - fromPrev)
		if _, err := c.tailFiles[prevIdx].Seek(startOff, io.SeekStart); err == nil {
			_, _ = io.CopyN(c.spillFile, c.tailFiles[prevIdx], int64(fromPrev))
		}
	}
	if c.tailCurLen > 0 && c.tailFiles[c.tailCurIdx] != nil {
		fromCur := min(c.tailCurLen, takeTail)
		startOff := int64(c.tailCurLen - fromCur)
		if _, err := c.tailFiles[c.tailCurIdx].Seek(startOff, io.SeekStart); err == nil {
			_, _ = io.CopyN(c.spillFile, c.tailFiles[c.tailCurIdx], int64(fromCur))
		}
	}
}

func (c *boundedSpillCapture) cleanupTailFilesLocked() {
	for i := range c.tailFiles {
		if c.tailFiles[i] != nil {
			_ = c.tailFiles[i].Close()
			c.tailFiles[i] = nil
		}
		if c.tailPaths[i] != "" {
			_ = os.Remove(c.tailPaths[i])
			c.tailPaths[i] = ""
		}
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
		c.finalizeOverflowSpillLocked()
		_ = c.spillFile.Close()
		c.spillFile = nil
	}
	c.cleanupTailFilesLocked()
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
	c.cleanupTailFilesLocked()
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
		absTarget := filepath.Join(canonicalWorkDir, filepath.FromSlash(cleanRel))
		resolved, rerr := filepath.EvalSymlinks(absTarget)
		if rerr != nil {
			return "", "", security.PathDeniedError("target path does not exist inside workdir")
		}
		relResolved, relErr := filepath.Rel(canonicalWorkDir, resolved)
		if relErr != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
			return "", "", security.SymlinkBlockedError("symlink_escape")
		}
		for _, seg := range strings.Split(filepath.ToSlash(relResolved), "/") {
			if strings.EqualFold(seg, ".mcp.json") {
				return "", "", security.MCPDeniedError(".mcp.json is forbidden")
			}
			if forbidGit && strings.EqualFold(seg, ".git") {
				return "", "", security.PathDeniedError("access to .git is forbidden")
			}
		}
		return resolved, cleanRel, nil
	}
	return filepath.Join(canonicalWorkDir, filepath.FromSlash(cleanRel)), cleanRel, nil
}

func readConfinedRegularFile(absPath string, maxBytes int) ([]byte, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, os.ErrNotExist
		}
		return nil, security.PathDeniedError("cannot stat target file inside workdir")
	}
	if !info.Mode().IsRegular() {
		return nil, security.PathDeniedError("target must be a regular file inside workdir")
	}
	f, err := os.Open(absPath) //nolint:gosec // regular file strictly confined inside canonicalWorkDir (2026-12-24)
	if err != nil {
		return nil, security.PathDeniedError("cannot open target file")
	}
	defer func() { _ = f.Close() }()
	// Re-check opened fd to close TOCTOU window against FIFO swaps.
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() {
		return nil, security.PathDeniedError("target must be a regular file inside workdir")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return nil, security.PathDeniedError("cannot read target file")
	}
	if len(raw) > maxBytes {
		return nil, security.InvalidInputError("target file exceeds size limit")
	}
	return raw, nil
}

func (rt *execAgentRuntime) execRead(p ExecReadParams) (ExecReadResult, error) {
	absPath, cleanRel, err := resolveConfinedPath(rt.canonicalWorkDir, p.Path, false, false)
	if err != nil {
		return ExecReadResult{}, err
	}
	raw, err := readConfinedRegularFile(absPath, execSpillMaxBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return ExecReadResult{}, security.PathDeniedError("read target must be a regular file inside workdir")
		}
		return ExecReadResult{}, err
	}

	tag := ComputeHashlineTag(raw)
	lines, _, _ := decodeFileForEdit(raw)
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
		rt.editStore.recordRead(cleanRel, tag, lines, 0, -1)
		return ExecReadResult{
			Path:       cleanRel,
			Tag:        tag,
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
	rt.editStore.recordRead(cleanRel, tag, lines, offset, lastIncluded)
	return ExecReadResult{
		Path:       cleanRel,
		Tag:        tag,
		Content:    b.String(),
		TotalLines: total,
		StartLine:  offset,
		EndLine:    lastIncluded,
		Truncated:  truncated,
	}, nil
}

func (rt *execAgentRuntime) execReadImage(p ExecReadImageParams) (ExecReadImageResult, error) {
	absPath, cleanRel, err := resolveConfinedPath(rt.canonicalWorkDir, p.Path, false, false)
	if err != nil {
		return ExecReadImageResult{}, err
	}
	raw, err := readConfinedRegularFile(absPath, maxConfinedImageBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return ExecReadImageResult{}, security.PathDeniedError("image target must be a regular file inside workdir")
		}
		return ExecReadImageResult{}, err
	}
	mediaType, w, h, verr := ValidateImageFraming(raw)
	if verr != nil {
		return ExecReadImageResult{}, verr
	}
	return ExecReadImageResult{
		Path:       cleanRel,
		MediaType:  mediaType,
		DataBase64: base64.StdEncoding.EncodeToString(raw),
		SizeBytes:  len(raw),
		Width:      w,
		Height:     h,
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
	_, cleanRel, err := resolveConfinedPath(rt.canonicalWorkDir, p.Path, true, true)
	if err != nil {
		return ExecWriteResult{}, err
	}
	unlock := rt.lockFiles(cleanRel)
	defer unlock()

	data := []byte(p.Content)
	cleanRel, err = atomicWriteConfinedFile(rt.canonicalWorkDir, cleanRel, data)
	if err != nil {
		return ExecWriteResult{}, err
	}
	lines, _, _ := decodeFileForEdit(data)
	rt.editStore.recordFullSeen(cleanRel, ComputeHashlineTag(data), lines)
	return ExecWriteResult{
		Path:         cleanRel,
		BytesWritten: len(data),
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
		relPath   string
		absPath   string
		deleteOp  bool
		isCreate  bool
		prevTag   string
		content   []byte
		lines     []string
		endings   []string
		meta      fileEncodingMeta
		seenLines map[int]bool
		hunks     int
	}
	lockPaths := make([]string, 0, len(filePatches))
	for _, fp := range filePatches {
		targetRaw := fp.newPath
		if fp.newPath == "/dev/null" {
			targetRaw = fp.oldPath
		}
		if _, rel, perr := resolveConfinedPath(rt.canonicalWorkDir, targetRaw, true, true); perr == nil {
			lockPaths = append(lockPaths, rel)
		}
	}
	unlock := rt.lockFiles(lockPaths...)
	defer unlock()

	stagedByPath := make(map[string]*stagedMutation, len(filePatches))
	stagedOrder := make([]string, 0, len(filePatches))

	// Validate every file path and apply all hunks in memory before mutating disk,
	// chaining multiple patch sections targeting the same file onto staged content.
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

		var (
			origLines []string
			origEnds  []string
			prevTag   string
			baseSeen  map[int]bool
			meta      = fileEncodingMeta{dominantEnding: "\n", hasTrailingNL: true}
		)
		prevStage := stagedByPath[cleanRel]
		switch {
		case prevStage != nil:
			if isCreate && !prevStage.deleteOp {
				return ExecApplyPatchResult{}, security.InvalidInputError("patch attempts to recreate an existing staged file")
			}
			if !isCreate && prevStage.deleteOp {
				return ExecApplyPatchResult{}, security.PathDeniedError("patch target file was deleted by an earlier section")
			}
			if !isCreate {
				origLines = prevStage.lines
				origEnds = prevStage.endings
				meta = prevStage.meta
				baseSeen = prevStage.seenLines
			}
		case !isCreate:
			raw, rerr := readConfinedRegularFile(absPath, execSpillMaxBytes)
			if rerr != nil {
				if os.IsNotExist(rerr) {
					return ExecApplyPatchResult{}, security.PathDeniedError("patch target file does not exist")
				}
				return ExecApplyPatchResult{}, rerr
			}
			prevTag = ComputeHashlineTag(raw)
			origLines, origEnds, meta = decodeFileForEdit(raw)
			if snap, _ := rt.editStore.lookup(cleanRel, prevTag); snap != nil {
				baseSeen = snap.seenLines
			}
		}

		nextLines, nextEnds, nextMeta, spanEdits, aerr := applyHunksWithFallback(origLines, origEnds, meta, fp.hunks)
		if aerr != nil {
			return ExecApplyPatchResult{}, aerr
		}
		var joined []byte
		if len(nextLines) > 0 {
			joined = encodeFileAfterEdit(nextLines, nextEnds, nextMeta)
		}
		if len(joined) > execSpillMaxBytes {
			return ExecApplyPatchResult{}, security.InvalidInputError("patched file exceeds size limit")
		}
		var nextSeen map[int]bool
		if isCreate {
			nextSeen = make(map[int]bool, len(nextLines))
			for ln := 1; ln <= len(nextLines); ln++ {
				nextSeen[ln] = true
			}
		} else {
			nextSeen = propagateSeenLines(baseSeen, len(nextLines), spanEdits)
		}
		totalHunks := len(fp.hunks)
		if prevStage == nil {
			stagedOrder = append(stagedOrder, cleanRel)
		} else {
			totalHunks += prevStage.hunks
		}
		stagedByPath[cleanRel] = &stagedMutation{
			relPath:   cleanRel,
			absPath:   absPath,
			deleteOp:  isDelete,
			isCreate:  isCreate,
			prevTag:   prevTag,
			content:   joined,
			lines:     nextLines,
			endings:   nextEnds,
			meta:      nextMeta,
			seenLines: nextSeen,
			hunks:     totalHunks,
		}
	}

	patched := make([]string, 0, len(stagedOrder))
	totalHunks := 0
	for _, rel := range stagedOrder {
		m := stagedByPath[rel]
		if m.deleteOp {
			if err := os.Remove(m.absPath); err != nil {
				return ExecApplyPatchResult{}, security.PathDeniedError("cannot delete patched file")
			}
		} else {
			if _, err := atomicWriteConfinedFile(rt.canonicalWorkDir, m.relPath, m.content); err != nil {
				return ExecApplyPatchResult{}, err
			}
			newTag := ComputeHashlineTag(m.content)
			rt.editStore.commitSnapshot(m.relPath, newTag, m.lines, m.seenLines)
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

func matchHunkAtOffset(orig []string, start int, h parsedPatchHunk, fuzzy bool) bool {
	cursor := start
	for _, hl := range h.lines {
		if strings.HasPrefix(hl, `\ `) {
			continue
		}
		op := hl[0]
		body := hl[1:]
		if op == ' ' || op == '-' {
			if cursor >= len(orig) {
				return false
			}
			if fuzzy {
				if normalizeLineForFuzzy(orig[cursor]) != normalizeLineForFuzzy(body) {
					return false
				}
			} else if orig[cursor] != body {
				return false
			}
			cursor++
		}
	}
	return true
}

func locateHunkStart(orig []string, minCursor int, h parsedPatchHunk) (startIdx int, fuzzy bool, ok bool) {
	if h.oldStart == 0 && h.oldCount == 0 {
		if minCursor == 0 {
			return 0, false, true
		}
		return minCursor, false, true
	}
	preferred := h.oldStart - 1
	if preferred >= minCursor && preferred <= len(orig) && matchHunkAtOffset(orig, preferred, h, false) {
		return preferred, false, true
	}
	// Exact offset search across [minCursor..len(orig)] preferring closest offset to preferred.
	var exactMatches []int
	for cand := minCursor; cand <= len(orig); cand++ {
		if matchHunkAtOffset(orig, cand, h, false) {
			exactMatches = append(exactMatches, cand)
		}
	}
	if len(exactMatches) == 1 {
		return exactMatches[0], false, true
	}
	if len(exactMatches) > 1 {
		best := exactMatches[0]
		bestDist := absInt(best - preferred)
		tie := false
		for _, cand := range exactMatches[1:] {
			d := absInt(cand - preferred)
			if d < bestDist {
				best = cand
				bestDist = d
				tie = false
			} else if d == bestDist {
				tie = true
			}
		}
		if !tie {
			return best, false, true
		}
		return 0, false, false
	}
	// Fuzzy line-widening fallback (whitespace/smart-quote/dash normalization) requiring a unique match.
	var fuzzyMatches []int
	for cand := minCursor; cand <= len(orig); cand++ {
		if matchHunkAtOffset(orig, cand, h, true) {
			fuzzyMatches = append(fuzzyMatches, cand)
		}
	}
	if len(fuzzyMatches) == 1 {
		return fuzzyMatches[0], true, true
	}
	return 0, false, false
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func applyHunksWithFallback(orig, origEnds []string, meta fileEncodingMeta, hunks []parsedPatchHunk) ([]string, []string, fileEncodingMeta, []lineSpanEdit, error) {
	out := make([]string, 0, len(orig)+16)
	outEnds := make([]string, 0, len(orig)+16)
	var spanEdits []lineSpanEdit
	cursor := 0

	for _, h := range hunks {
		startIdx, _, ok := locateHunkStart(orig, cursor, h)
		if !ok || startIdx < cursor || startIdx > len(orig) {
			return nil, nil, meta, nil, security.InvalidInputError("patch context or deletion line mismatch")
		}
		out = append(out, orig[cursor:startIdx]...)
		outEnds = append(outEnds, origEnds[cursor:startIdx]...)
		cursor = startIdx

		localEnd := meta.dominantEnding
		if cursor < len(origEnds) && origEnds[cursor] != "" {
			localEnd = origEnds[cursor]
		}

		hunkStart := cursor
		hunkRepStart := len(out)
		lastOp := byte(0)
		for _, hl := range h.lines {
			if strings.HasPrefix(hl, `\ `) {
				if lastOp == '+' {
					meta.hasTrailingNL = false
					if len(outEnds) > 0 {
						outEnds[len(outEnds)-1] = ""
					}
				}
				continue
			}
			op := hl[0]
			body := hl[1:]
			switch op {
			case ' ':
				// Preserve exact original line bytes & line ending on untouched context lines!
				out = append(out, orig[cursor])
				end := localEnd
				if cursor < len(origEnds) {
					end = origEnds[cursor]
				}
				outEnds = append(outEnds, end)
				cursor++
				lastOp = ' '
			case '-':
				if cursor < len(origEnds) && origEnds[cursor] != "" {
					localEnd = origEnds[cursor]
				}
				cursor++
				lastOp = '-'
			case '+':
				out = append(out, body)
				outEnds = append(outEnds, localEnd)
				if cursor == len(orig) {
					meta.hasTrailingNL = true
				}
				lastOp = '+'
			}
		}
		spanEdits = append(spanEdits, lineSpanEdit{
			startLine: hunkStart,
			endLine:   cursor,
			repLines:  append([]string(nil), out[hunkRepStart:]...),
		})
	}
	out = append(out, orig[cursor:]...)
	outEnds = append(outEnds, origEnds[cursor:]...)
	return out, outEnds, meta, spanEdits, nil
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

// Edit executes a workdir-confined Hashline v2 or Pi-style multi-edit fallback inside oap-execd,
// scanning any returned diagnostics through Canary and SecretBackstop.
func (c *ExecClient) Edit(ctx context.Context, p ExecEditParams) (ExecEditResult, error) {
	var res ExecEditResult
	redacted, err := c.call(ctx, "edit", p, &res)
	if err != nil {
		return ExecEditResult{}, err
	}
	if c.canary != nil {
		if cerr := c.canary.Scan([]byte(res.Diagnostics)); cerr != nil {
			return ExecEditResult{}, cerr
		}
	}
	if redacted || c.backstop.HasSecret([]byte(res.Diagnostics)) {
		res.Diagnostics = redactSecretLines(res.Diagnostics, c.backstop)
		res.Redacted = true
	}
	return res, nil
}

// ReadImage reads a workdir-confined, binary-framing-verified PNG/JPEG/WebP image from oap-execd
// and enforces Canary + SecretBackstop + host-side binary framing validation before returning.
func (c *ExecClient) ReadImage(ctx context.Context, p ExecReadImageParams) (ExecReadImageResult, error) {
	var res ExecReadImageResult
	redacted, err := c.call(ctx, "read_image", p, &res)
	if err != nil {
		return ExecReadImageResult{}, err
	}
	if redacted {
		return ExecReadImageResult{}, security.SecretBlockedError("exec_read_image", "image rpc response contained secret pattern")
	}
	raw, derr := base64.StdEncoding.DecodeString(res.DataBase64)
	if derr != nil {
		return ExecReadImageResult{}, security.UpstreamFailedError("exec-agent returned malformed image base64")
	}
	if c.canary != nil {
		if cerr := c.canary.Scan(raw); cerr != nil {
			return ExecReadImageResult{}, cerr
		}
	}
	if c.backstop != nil {
		if berr := c.backstop.Check(raw); berr != nil {
			return ExecReadImageResult{}, berr
		}
		if berr := c.backstop.Check([]byte(res.Path)); berr != nil {
			return ExecReadImageResult{}, berr
		}
	}
	mediaType, w, h, verr := ValidateImageFraming(raw)
	if verr != nil {
		return ExecReadImageResult{}, verr
	}
	res.MediaType = mediaType
	res.Width = w
	res.Height = h
	res.SizeBytes = len(raw)
	return res, nil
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

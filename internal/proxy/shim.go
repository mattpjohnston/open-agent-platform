package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const defaultShimShutdownTimeout = 5 * time.Second

// ShimConfig configures the in-container loopback-to-UDS HTTP/SSE forwarder and child execution.
type ShimConfig struct {
	SocketPath              string
	ListenAddr              string
	PlaceholderToken        string
	Command                 []string
	Dir                     string
	Env                     []string
	Stdin                   io.Reader
	Stdout                  io.Writer
	Stderr                  io.Writer
	ShutdownTimeout         time.Duration
	ResponseHeaderTimeout   time.Duration
	DisableSignalForwarding bool
	OnReady                 func(boundAddr string)
}

// ValidateLoopbackListenAddr verifies addr binds strictly to a loopback IP literal and valid port.
func ValidateLoopbackListenAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return security.InvalidInputError("shim listen address must be host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return security.InvalidInputError("shim listen port must be between 0 and 65535")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return security.InvalidInputError("shim listen address must be a loopback IP literal (127.0.0.1 or ::1)")
	}
	return nil
}

// BuildChildEnv strips host-side secret/URL entries from baseEnv and injects
// loopback shim endpoints plus placeholder credentials for container processes.
func BuildChildEnv(baseEnv []string, boundAddr, placeholderToken string) []string {
	if strings.TrimSpace(placeholderToken) == "" {
		placeholderToken = DefaultPlaceholderToken
	}

	baseURL := "http://" + boundAddr
	overrides := map[string]string{
		"ANTHROPIC_BASE_URL":     baseURL + "/anthropic",
		"OPENAI_BASE_URL":        baseURL + "/openai/v1",
		"CODEX_BASE_URL":         baseURL + "/openai/v1",
		"OPENAI_RESPONSES_URL":   baseURL + "/openai/v1/responses",
		"GEMINI_API_BASE":        baseURL + "/gemini",
		"GOOGLE_GEMINI_BASE_URL": baseURL + "/gemini",
		"OPENAI_COMPAT_BASE_URL": baseURL + "/openai-compat/v1",
		"OAP_PROXY_URL":          baseURL,
		"OAP_MCP_BASE_URL":       baseURL + "/mcp",
		"ANTHROPIC_API_KEY":      placeholderToken,
		"OPENAI_API_KEY":         placeholderToken,
		"CODEX_API_KEY":          placeholderToken,
		"GEMINI_API_KEY":         placeholderToken,
		"GOOGLE_API_KEY":         placeholderToken,
		"OPENAI_COMPAT_API_KEY":  placeholderToken,
		"OAP_PROXY_TOKEN":        placeholderToken,
	}

	out := make([]string, 0, len(baseEnv)+len(overrides))
	for _, kv := range baseEnv {
		key, _, hasEq := strings.Cut(kv, "=")
		if !hasEq {
			continue
		}
		if key == "ANTHROPIC_AUTH_TOKEN" || key == "CODEX_HOME" {
			continue
		}
		if _, replaced := overrides[key]; replaced {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func prepareShimCodexHome(boundAddr string) (string, error) {
	dir, err := os.MkdirTemp("", "oap-codex-home-")
	if err != nil {
		return "", security.InvalidInputError("shim cannot prepare ephemeral codex home")
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // owner-only temp directory requires execute bit 0o700 (2026-12-23)
		_ = os.RemoveAll(dir)
		return "", security.InvalidInputError("shim cannot restrict ephemeral codex home")
	}
	cfgText := "model_provider = \"oap_proxy\"\n\n" +
		"[model_providers.oap_proxy]\n" +
		"name = \"OAP Host Proxy\"\n" +
		"base_url = \"http://" + boundAddr + "/openai/v1\"\n" +
		"env_key = \"CODEX_API_KEY\"\n" +
		"wire_api = \"responses\"\n" +
		"supports_websockets = false\n"
	cfgPath := dir + string(os.PathSeparator) + "config.toml"
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil { //nolint:gosec // writes credential-free codex config inside ephemeral 0o700 temp dir (2026-12-23)
		_ = os.RemoveAll(dir)
		return "", security.InvalidInputError("shim cannot write ephemeral codex config")
	}
	return dir, nil
}

// RunShim starts a loopback-only HTTP/SSE forwarder to cfg.SocketPath, executes cfg.Command
// with placeholder credentials and base URLs, forwards termination signals cleanly, and
// guarantees zero goroutine or socket leaks on return.
func RunShim(ctx context.Context, cfg ShimConfig) (int, error) {
	if strings.TrimSpace(cfg.SocketPath) == "" {
		return 1, security.InvalidInputError("shim socket path must not be empty")
	}
	if err := ValidateLoopbackListenAddr(cfg.ListenAddr); err != nil {
		return 1, err
	}
	if len(cfg.Command) == 0 || strings.TrimSpace(cfg.Command[0]) == "" {
		return 1, security.InvalidInputError("shim requires a child command to execute")
	}
	info, err := os.Lstat(cfg.SocketPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return 1, security.InvalidInputError("proxy socket is missing or not a unix socket")
	}

	if strings.TrimSpace(cfg.PlaceholderToken) == "" {
		cfg.PlaceholderToken = DefaultPlaceholderToken
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = defaultShimShutdownTimeout
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.ListenAddr)
	if err != nil {
		return 1, security.InvalidInputError("shim cannot bind loopback listener")
	}

	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	udsTransport := &http.Transport{
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(dialCtx, "unix", cfg.SocketPath)
		},
		ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
		IdleConnTimeout:       30 * time.Second,
	}

	rev := &httputil.ReverseProxy{
		Transport:     udsTransport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&url.URL{Scheme: "http", Host: "oap.proxy"})
			pr.Out.URL.Path = pr.In.URL.Path
			pr.Out.URL.RawPath = pr.In.URL.RawPath
			pr.Out.Host = "oap.proxy"
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			writeValueFreeJSONError(rw, http.StatusBadGateway, "shim_upstream_failed", "unable to reach host proxy socket")
		},
	}

	srvCtx, srvCancel := context.WithCancel(context.Background())
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody {
				_ = http.NewResponseController(w).EnableFullDuplex()
			}
			rev.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 15 * time.Second,
		BaseContext: func(net.Listener) context.Context {
			return srvCtx
		},
	}

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- httpSrv.Serve(ln)
	}()

	var serveErr error
	stopServer := func() {
		srvCancel()
		shutCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if shutErr := httpSrv.Shutdown(shutCtx); shutErr != nil {
			_ = httpSrv.Close()
		}
		udsTransport.CloseIdleConnections()
		if err := <-serveErrCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr = err
		}
	}

	var sigCh chan os.Signal
	if !cfg.DisableSignalForwarding {
		sigCh = make(chan os.Signal, 8)
		signal.Notify(sigCh, forwardedShimSignals...)
	}

	boundAddr := ln.Addr().String()
	codexHome, err := prepareShimCodexHome(boundAddr)
	if err != nil {
		if sigCh != nil {
			signal.Stop(sigCh)
		}
		stopServer()
		return 1, err
	}
	defer func() { _ = os.RemoveAll(codexHome) }()

	if cfg.OnReady != nil {
		cfg.OnReady(boundAddr)
	}

	baseEnv := cfg.Env
	if baseEnv == nil {
		baseEnv = os.Environ()
	}

	cmdCtx, cmdKill := context.WithCancel(context.Background())
	cmd := exec.CommandContext(cmdCtx, cfg.Command[0], cfg.Command[1:]...) //nolint:gosec // intentional user-configured child process inside shim (2026-12-08)
	if strings.TrimSpace(cfg.Dir) != "" {
		cmd.Dir = cfg.Dir
	}
	cmd.Env = append(BuildChildEnv(baseEnv, boundAddr, cfg.PlaceholderToken), "CODEX_HOME="+codexHome)
	cmd.Stdin = cfg.Stdin
	cmd.Stdout = cfg.Stdout
	cmd.Stderr = cfg.Stderr
	cmd.WaitDelay = cfg.ShutdownTimeout
	configureChildProcessGroup(cmd)

	if startErr := cmd.Start(); startErr != nil {
		if sigCh != nil {
			signal.Stop(sigCh)
		}
		cmdKill()
		stopServer()
		return 1, security.InvalidInputError("shim failed to start child command")
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var cancelTimer *time.Timer
	var cancelTimerCh <-chan time.Time
	ctxDoneCh := ctx.Done()
	var waitErr error

waitLoop:
	for {
		select {
		case sig := <-sigCh:
			if s, ok := sig.(syscall.Signal); ok {
				signalChildProcessGroup(cmd, s)
			} else if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		case <-ctxDoneCh:
			ctxDoneCh = nil
			signalChildProcessGroup(cmd, syscall.SIGTERM)
			cancelTimer = time.NewTimer(cfg.ShutdownTimeout)
			cancelTimerCh = cancelTimer.C
		case <-cancelTimerCh:
			cancelTimerCh = nil
			killChildProcessGroup(cmd)
			cmdKill()
		case waitErr = <-waitCh:
			break waitLoop
		}
	}

	if cancelTimer != nil {
		cancelTimer.Stop()
	}
	if sigCh != nil {
		signal.Stop(sigCh)
	}
	killChildProcessGroup(cmd)
	cmdKill()
	stopServer()

	if waitErr == nil {
		if serveErr != nil {
			return 1, serveErr
		}
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		if code := exitErr.ExitCode(); code >= 0 {
			return code, nil
		}
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
		return 1, nil
	}
	return 1, security.InvalidInputError("shim child process wait failed")
}

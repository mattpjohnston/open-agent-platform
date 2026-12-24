package pairclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	helperBinaryName      = "oap-net-pair"
	helperEnvOverride     = "OAP_NET_PAIR_BIN"
	helperReadyTimeout    = 15 * time.Second
	helperShutdownTimeout = 5 * time.Second
)

// ServiceRegistration maps a logical tunnel service name to a required pair-core capability
// and local loopback target address passed to oap-net-pair --service.
type ServiceRegistration struct {
	Name       string
	Capability string
	TargetAddr string
}

// HelperConfig configures lazy process management for oap-net-pair (pair-net-helper).
type HelperConfig struct {
	BinaryPath     string
	SocketPath     string
	StateDir       string
	PolicyPath     string
	RelayURL       string
	RelayAuthToken string
	RelayCACertDER string
	RelayOnly      bool
	// KillWithParent sets Linux Pdeathsig=SIGTERM on a pinned OS thread so a SIGKILL of
	// oap server does not leave an orphan helper pointing at dead ephemeral bridge ports.
	KillWithParent bool
	// ErrorLog optionally receives stderr output from a spawned oap-net-pair helper.
	ErrorLog       io.Writer
	Services       []ServiceRegistration
	DefaultService string
	DirectAddrs    []string
}

// HelperManager lazily locates, validates, spawns, and stops the process-isolated oap-net-pair
// daemon. Constructing a HelperManager spawns ZERO background processes and makes ZERO outbound
// network connections until EnsureStarted is explicitly invoked.
type HelperManager struct {
	cfg HelperConfig

	mu         sync.Mutex
	cmd        *exec.Cmd
	doneCh     chan struct{}
	endpointID string
	client     *Client
}

// NewHelperManager initializes a lazy HelperManager with zero side effects while idle.
func NewHelperManager(cfg HelperConfig) *HelperManager {
	return &HelperManager{cfg: cfg}
}

// ResolveBinary locates the oap-net-pair helper binary using BinaryPath, OAP_NET_PAIR_BIN,
// a sibling executable next to the running oap binary, or PATH. Returns ErrNotSupported when absent.
func (m *HelperManager) ResolveBinary() (string, error) {
	if p := strings.TrimSpace(m.cfg.BinaryPath); p != "" {
		return verifyExecutablePath(p)
	}
	if envPath := strings.TrimSpace(os.Getenv(helperEnvOverride)); envPath != "" {
		return verifyExecutablePath(envPath)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		sibling := filepath.Join(filepath.Dir(exe), helperBinaryName)
		if resolved, serr := verifyExecutablePath(sibling); serr == nil {
			return resolved, nil
		}
	}
	if found, err := exec.LookPath(helperBinaryName); err == nil && found != "" {
		return found, nil
	}
	return "", fmt.Errorf("%w: %s binary not found (install %s or set %s)", ErrNotSupported, helperBinaryName, helperBinaryName, helperEnvOverride)
}

func verifyExecutablePath(p string) (string, error) {
	info, err := os.Stat(p) //nolint:gosec // explicit operator-configured or PATH-resolved helper binary verification (2026-12-23)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: helper binary %s not found", ErrNotSupported, p)
		}
		return "", fmt.Errorf("stat helper binary %s: %w", p, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("%w: helper path %s is a directory", ErrNotSupported, p)
	}
	return p, nil
}

// HasActivePeers reports whether StateDir already holds at least one non-revoked, non-expired
// trusted peer grant without spawning any process or opening network sockets.
func (m *HelperManager) HasActivePeers() bool {
	if strings.TrimSpace(m.cfg.StateDir) == "" {
		return false
	}
	grants := loadPersistedPeerGrants(m.cfg.StateDir)
	if len(grants) == 0 {
		return false
	}
	nowUnix := time.Now().Unix()
	if nowUnix < 0 {
		nowUnix = 0
	}
	now := uint64(nowUnix)
	for _, g := range grants {
		if g.Revoked {
			continue
		}
		if g.ExpiresAtUnix == nil || now < *g.ExpiresAtUnix {
			return true
		}
	}
	return false
}

// EnsureStarted enforces fail-closed device policy and returns a ready Client connected to
// SocketPath.
//
// When Services is empty (client/worker mode) and SocketPath already answers Status, it reuses
// that verified 0600 helper. When Services is non-empty (server bridge mode), it NEVER adopts
// an unrelated surviving helper (which could point at stale ports), failing clearly if another
// live helper owns SocketPath and cleaning up stale dead sockets before spawning a fresh daemon.
func (m *HelperManager) EnsureStarted(ctx context.Context) (*Client, string, error) {
	if m.cfg.PolicyPath != "" {
		pol, err := LoadOptionalDevicePolicy(m.cfg.PolicyPath)
		if err != nil {
			return nil, "", fmt.Errorf("%w: %w", ErrPolicyDisabled, err)
		}
		if !pol.RemotePairingEnabled {
			return nil, "", ErrPolicyDisabled
		}
	}
	if strings.TrimSpace(m.cfg.SocketPath) == "" {
		return nil, "", fmt.Errorf("%w: empty helper socket path", ErrNotSupported)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.client != nil && m.processAliveLocked(ctx) {
		return m.client, m.endpointID, nil
	}

	candidate := NewClient(ClientConfig{
		SocketPath:     m.cfg.SocketPath,
		PolicyPath:     m.cfg.PolicyPath,
		StateDir:       m.cfg.StateDir,
		DefaultService: m.cfg.DefaultService,
		DirectAddrs:    m.cfg.DirectAddrs,
	})
	if err := verifyHelperSocket(m.cfg.SocketPath); err == nil {
		// Probe connectability first so a live helper temporarily blocked on a relay check
		// is NEVER mistaken for stale and unlinked; only ECONNREFUSED proves a dead socket.
		probeErr := probeUnixSocketAlive(ctx, m.cfg.SocketPath)
		switch {
		case probeErr == nil:
			if len(m.cfg.Services) > 0 {
				return nil, "", fmt.Errorf("existing oap-net-pair daemon is already running at %s; stop it before starting oap server --enable-pairing", m.cfg.SocketPath)
			}
			statusCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
			st, stErr := candidate.Status(statusCtx)
			cancel()
			if stErr != nil {
				return nil, "", fmt.Errorf("running oap-net-pair at %s failed status probe: %w", m.cfg.SocketPath, stErr)
			}
			m.client = candidate
			m.endpointID = st.EndpointID
			m.doneCh = nil
			return m.client, m.endpointID, nil
		case isConnRefusedErr(probeErr):
			// Verified 0600 Unix socket with ECONNREFUSED: safe to remove stale dead socket file.
			_ = os.Remove(m.cfg.SocketPath)
		default:
			return nil, "", fmt.Errorf("probe helper socket %s: %w", m.cfg.SocketPath, probeErr)
		}
	} else if errors.Is(err, ErrPermissionDenied) {
		return nil, "", err
	}

	binPath, err := m.ResolveBinary()
	if err != nil {
		return nil, "", err
	}
	if strings.TrimSpace(m.cfg.StateDir) == "" {
		return nil, "", errors.New("helper manager requires non-empty StateDir to spawn oap-net-pair")
	}
	if err := os.MkdirAll(m.cfg.StateDir, 0o700); err != nil {
		return nil, "", fmt.Errorf("create pair state dir: %w", err)
	}
	if sockDir := filepath.Dir(m.cfg.SocketPath); sockDir != "" && sockDir != "." {
		if err := os.MkdirAll(sockDir, 0o700); err != nil {
			return nil, "", fmt.Errorf("create pair socket dir: %w", err)
		}
	}

	args := []string{
		"--uds-path", m.cfg.SocketPath,
		"--state-dir", m.cfg.StateDir,
		"--print-ready-json",
	}
	if strings.TrimSpace(m.cfg.PolicyPath) != "" {
		args = append(args, "--policy-path", m.cfg.PolicyPath)
	}
	if relay := strings.TrimSpace(m.cfg.RelayURL); relay != "" && !IsPlaceholderRelayURL(relay) {
		args = append(args, "--relay-url", relay)
	}
	if strings.TrimSpace(m.cfg.RelayAuthToken) != "" {
		args = append(args, "--relay-auth-token", m.cfg.RelayAuthToken)
	}
	if strings.TrimSpace(m.cfg.RelayCACertDER) != "" {
		args = append(args, "--relay-ca-cert-der", m.cfg.RelayCACertDER)
	}
	if m.cfg.RelayOnly {
		args = append(args, "--relay-only")
	}
	for _, svc := range m.cfg.Services {
		args = append(args, "--service", fmt.Sprintf("%s=%s=%s", svc.Name, svc.Capability, svc.TargetAddr))
	}

	cmd := exec.Command(binPath, args...) //nolint:gosec,noctx // spawns verified local oap-net-pair helper binary managed explicitly via Close() (2026-12-23)
	configureHelperProcAttr(cmd, m.cfg.KillWithParent)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, "", fmt.Errorf("helper stdout pipe: %w", err)
	}
	if m.cfg.ErrorLog != nil {
		cmd.Stderr = m.cfg.ErrorLog
	} else {
		cmd.Stderr = io.Discard
	}

	// When KillWithParent is set on Linux (Pdeathsig), start and wait on the SAME locked OS
	// thread so Pdeathsig only fires when the parent process dies, never on goroutine migration.
	startErrCh := make(chan error, 1)
	doneCh := make(chan struct{})
	var waitErrMu sync.Mutex
	var procWaitErr error
	go func() {
		if m.cfg.KillWithParent {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
		}
		if serr := cmd.Start(); serr != nil {
			startErrCh <- serr
			close(doneCh)
			return
		}
		startErrCh <- nil
		werr := cmd.Wait()
		waitErrMu.Lock()
		procWaitErr = werr
		waitErrMu.Unlock()
		close(doneCh)
	}()

	if serr := <-startErrCh; serr != nil {
		return nil, "", fmt.Errorf("start %s: %w", binPath, serr)
	}

	type readyResult struct {
		endpointID string
		err        error
	}
	readyCh := make(chan readyResult, 1)
	go func() {
		br := bufio.NewReader(stdout)
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			readyCh <- readyResult{err: rerr}
			return
		}
		go func() {
			_, _ = io.Copy(io.Discard, br)
		}()
		var banner struct {
			EndpointID string `json:"endpoint_id"`
			UDSPath    string `json:"uds_path"`
		}
		if jerr := json.Unmarshal([]byte(strings.TrimSpace(line)), &banner); jerr != nil {
			readyCh <- readyResult{err: fmt.Errorf("parse helper ready banner: %w", jerr)}
			return
		}
		readyCh <- readyResult{endpointID: banner.EndpointID}
	}()

	timer := time.NewTimer(helperReadyTimeout)
	defer timer.Stop()

	select {
	case res := <-readyCh:
		if res.err != nil {
			stopProcess(cmd, doneCh)
			return nil, "", fmt.Errorf("pair helper failed during startup: %w", res.err)
		}
		m.cmd = cmd
		m.doneCh = doneCh
		m.endpointID = res.endpointID
		m.client = candidate
		return m.client, m.endpointID, nil
	case <-doneCh:
		waitErrMu.Lock()
		waitErr := procWaitErr
		waitErrMu.Unlock()
		return nil, "", fmt.Errorf("pair helper exited before ready: %w", waitErr)
	case <-ctx.Done():
		stopProcess(cmd, doneCh)
		return nil, "", ctx.Err()
	case <-timer.C:
		stopProcess(cmd, doneCh)
		return nil, "", errors.New("timed out waiting for pair helper readiness")
	}
}

// WaitExit returns a channel closed when the currently spawned helper process exits,
// or nil if this HelperManager does not own a child process (e.g. adopted socket).
func (m *HelperManager) WaitExit() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.doneCh
}

func (m *HelperManager) processAliveLocked(ctx context.Context) bool {
	if m.cmd == nil {
		if m.client == nil || verifyHelperSocket(m.cfg.SocketPath) != nil {
			m.client = nil
			return false
		}
		// Adopted helper: verify the socket is actually accepting connections so an unclean
		// crash (SIGTERM/SIGKILL/OOM leaving the socket file behind) triggers clean respawn.
		if err := probeUnixSocketAlive(ctx, m.cfg.SocketPath); err != nil {
			m.client = nil
			return false
		}
		return true
	}
	select {
	case <-m.doneCh:
		m.cmd = nil
		m.client = nil
		// Keep the closed doneCh intact until replaced by a successful respawn (or cleared on
		// adoption/Close) so external WaitExit() supervision loops keep retrying after a failed respawn.
		return false
	default:
		return true
	}
}

func probeUnixSocketAlive(ctx context.Context, sockPath string) error {
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(probeCtx, "unix", sockPath)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// Close stops any oap-net-pair helper process spawned by this HelperManager.
func (m *HelperManager) Close() error {
	m.mu.Lock()
	cmd := m.cmd
	doneCh := m.doneCh
	m.cmd = nil
	m.doneCh = nil
	m.client = nil
	m.endpointID = ""
	m.mu.Unlock()

	if cmd != nil {
		stopProcess(cmd, doneCh)
	}
	return nil
}

func stopProcess(cmd *exec.Cmd, doneCh <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(os.Interrupt)
	timer := time.NewTimer(helperShutdownTimeout)
	defer timer.Stop()
	select {
	case <-doneCh:
		return
	case <-timer.C:
		_ = cmd.Process.Kill()
		<-doneCh
	}
}

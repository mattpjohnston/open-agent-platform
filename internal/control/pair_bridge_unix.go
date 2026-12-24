//go:build unix

package control

import (
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
)

type sameUIDUnixListener struct {
	net.Listener
	expectedUID uint32
}

func (l *sameUIDUnixListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if verifySameUIDUnixConn(conn, l.expectedUID) {
			return conn, nil
		}
		_ = conn.Close()
	}
}

// listenSecure0600UDS atomically binds a 0600 Unix socket without symlink races and wraps
// Accept with kernel SO_PEERCRED same-UID verification.
func listenSecure0600UDS(sockPath string) (net.Listener, error) {
	parent := filepath.Dir(sockPath)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, fmt.Errorf("create uds parent: %w", err)
	}
	if info, err := os.Lstat(sockPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to bind pair bridge UDS on symlink %s", sockPath)
	}

	suffix, err := randomSocketSuffix()
	if err != nil {
		return nil, err
	}
	// Keep temp filename compact (7 bytes) to stay well within the 107-byte Unix sun_path limit.
	tmpPath := filepath.Join(parent, "."+suffix[:6])
	ln, err := net.Listen("unix", tmpPath) //nolint:noctx // local filesystem unix socket bind during startup (2026-12-23)
	if err != nil {
		return nil, fmt.Errorf("bind temp pair bridge uds: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("chmod 0600 pair bridge uds: %w", err)
	}
	if err := os.Rename(tmpPath, sockPath); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("publish pair bridge uds: %w", err)
	}

	uid := os.Getuid()
	if uid < 0 || uid > math.MaxUint32 {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("invalid process uid %d", uid)
	}
	return &sameUIDUnixListener{
		Listener:    ln,
		expectedUID: uint32(uid),
	}, nil
}

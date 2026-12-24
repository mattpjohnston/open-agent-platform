//go:build unix

package pairclient

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"
)

const maxPolicyFileBytes = 4 * 1024 * 1024

func defaultOSPolicyPath() string {
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/oap/device-policy.jsonc"
	}
	return "/etc/oap/device-policy.jsonc"
}

func readVerifiedPolicyFile(path string) ([]byte, error) {
	return readVerifiedFile(path, 0o022, ErrPolicyDisabled)
}

func readVerified0600File(path string) ([]byte, error) {
	return readVerifiedFile(path, 0o077, ErrPermissionDenied)
}

func readVerifiedFile(path string, forbiddenPermMask os.FileMode, denySentinel error) ([]byte, error) {
	// Open directly with O_NOFOLLOW | O_NONBLOCK so symlinks fail atomically with ELOOP
	// and a FIFO cannot block before fstat rejects non-regular files.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // symlink-safe O_NOFOLLOW open for OS-protected policy and 0600 peer store files (2026-12-23)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("file %s: symlink rejected: %w", path, denySentinel)
		}
		return nil, fmt.Errorf("open file %s: %w", path, err)
	}
	defer func() {
		_ = f.Close()
	}()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat file %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file %s: non-regular file rejected: %w", path, denySentinel)
	}
	if perm := info.Mode().Perm(); perm&forbiddenPermMask != 0 {
		return nil, fmt.Errorf("file %s: insecure permissions %#o: %w", path, perm, denySentinel)
	}
	if info.Size() > maxPolicyFileBytes {
		return nil, fmt.Errorf("file %s: exceeds maximum size: %w", path, denySentinel)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxPolicyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read file %s: %w", path, err)
	}
	if len(raw) > maxPolicyFileBytes {
		return nil, fmt.Errorf("file %s: exceeds maximum size: %w", path, denySentinel)
	}
	return raw, nil
}

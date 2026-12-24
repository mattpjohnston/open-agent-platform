//go:build !unix

package pairclient

import (
	"fmt"
	"io"
	"os"
)

const maxPolicyFileBytes = 4 * 1024 * 1024

func defaultOSPolicyPath() string {
	return ""
}

func readVerifiedPolicyFile(path string) ([]byte, error) {
	return readVerifiedNonUnixFile(path, ErrPolicyDisabled)
}

func readVerified0600File(path string) ([]byte, error) {
	return readVerifiedNonUnixFile(path, ErrPermissionDenied)
}

func readVerifiedNonUnixFile(path string, denySentinel error) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat file %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("file %s: symlink rejected: %w", path, denySentinel)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file %s: non-regular file rejected: %w", path, denySentinel)
	}
	f, err := os.Open(path) //nolint:gosec // verified non-symlink regular file read for policy/state files (2026-12-23)
	if err != nil {
		return nil, fmt.Errorf("open file %s: %w", path, err)
	}
	defer func() {
		_ = f.Close()
	}()
	raw, err := io.ReadAll(io.LimitReader(f, maxPolicyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read file %s: %w", path, err)
	}
	if len(raw) > maxPolicyFileBytes {
		return nil, fmt.Errorf("file %s: exceeds maximum size: %w", path, denySentinel)
	}
	return raw, nil
}

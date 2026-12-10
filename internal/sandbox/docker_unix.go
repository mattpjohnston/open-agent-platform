//go:build unix

package sandbox

import (
	"io/fs"
	"os"
	"syscall"
)

func isOwnedByCurrentUser(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(st.Uid) == os.Getuid() //nolint:gosec // compare inode UID against host os.Getuid() (2026-12-10)
}

//go:build unix

package sandbox

import (
	"os"
	"syscall"
)

func openRegularNonBlocking(root *os.Root, rel string) (*os.File, error) {
	return root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

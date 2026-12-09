//go:build !unix

package proxy

import (
	"os"
	"syscall"
)

var forwardedShimSignals = []os.Signal{
	os.Interrupt,
	syscall.SIGTERM,
}

//go:build unix

package pairclient

import (
	"errors"
	"syscall"
)

func isConnRefusedErr(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

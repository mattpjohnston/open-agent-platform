//go:build !unix

package proxy

import (
	"os/exec"
	"syscall"
)

func configureChildProcessGroup(_ *exec.Cmd) {}

func signalChildProcessGroup(cmd *exec.Cmd, sig syscall.Signal) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(sig)
}

func killChildProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}

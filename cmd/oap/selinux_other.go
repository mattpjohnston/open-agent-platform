//go:build !linux

package main

import (
	"os/exec"
	"syscall"
)

func setIsolatedProcessGroup(_ *exec.Cmd) {}

func signalIsolatedProcessGroup(cmd *exec.Cmd, sig syscall.Signal) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Signal(sig)
}

func killIsolatedProcessGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}

func needsSELinuxSPCProxy() bool {
	return false
}

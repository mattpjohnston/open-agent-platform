//go:build linux

package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
)

func setIsolatedProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return killIsolatedProcessGroup(cmd)
	}
}

func signalIsolatedProcessGroup(cmd *exec.Cmd, sig syscall.Signal) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if err := cmd.Process.Signal(syscall.Signal(0)); errors.Is(err, os.ErrProcessDone) {
		return err
	}
	if err := syscall.Kill(-cmd.Process.Pid, sig); err != nil {
		return cmd.Process.Signal(sig)
	}
	return nil
}

func killIsolatedProcessGroup(cmd *exec.Cmd) error {
	return signalIsolatedProcessGroup(cmd, syscall.SIGKILL)
}

func needsSELinuxSPCProxy() bool {
	if !proxy.InspectSELinux().Enforcing {
		return false
	}
	attr, err := os.ReadFile("/proc/self/attr/current")
	if err != nil {
		return false
	}
	return !strings.Contains(string(attr), ":spc_t:")
}

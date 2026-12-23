//go:build unix

package harness

import (
	"os/exec"
	"syscall"
)

func configureCraftProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func signalCraftProcessGroup(cmd *exec.Cmd, sig syscall.Signal) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(-pid, sig)
}

func interruptCraftProcess(cmd *exec.Cmd) {
	signalCraftProcessGroup(cmd, syscall.SIGINT)
}

func killCraftProcessGroup(cmd *exec.Cmd) {
	signalCraftProcessGroup(cmd, syscall.SIGKILL)
}

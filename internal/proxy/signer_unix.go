//go:build unix

package proxy

import (
	"os/exec"
	"syscall"
	"time"
)

func configureSignerProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 200 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Negative PID kills the entire process group so grandchild processes
		// cannot hold stdout/stderr pipes open past the plugin timeout.
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

func killSignerProcessGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil && cmd.Process.Pid > 0 {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

//go:build unix

package sandbox

import (
	"os/exec"
	"syscall"
	"time"
)

func configureRunnerProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 200 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Negative PID kills the entire plugin process group so spawned children
		// cannot hold stdout/stderr pipes open past timeout.
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

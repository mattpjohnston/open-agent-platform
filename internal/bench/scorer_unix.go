//go:build unix

package bench

import (
	"os/exec"
	"syscall"
	"time"
)

func configureScorerProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Negative PID terminates the entire process group so grandchildren
		// holding stdout/stderr cannot stall scorer termination past timeout.
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

func killScorerProcessGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil && cmd.Process.Pid > 0 {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

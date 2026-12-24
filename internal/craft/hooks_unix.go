//go:build unix

package craft

import (
	"os/exec"
	"syscall"
	"time"
)

// dup-ok: internal/craft cannot import internal/bench without violating package layering (2026-12-24).
func configureHookProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Negative PID terminates the entire process group so grandchildren
		// (e.g. dash subshells spawning sleep/test runners) cannot hold pipes open past cancel.
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

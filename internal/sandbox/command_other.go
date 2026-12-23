//go:build !unix

package sandbox

import (
	"os/exec"
	"time"
)

func configureRunnerProcessGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 200 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
}

func isolateChildProcessGroup(_ *exec.Cmd) {}

func killRunnerProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}

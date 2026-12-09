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

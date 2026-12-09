//go:build !unix

package proxy

import (
	"os/exec"
	"time"
)

func configureSignerProcessGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 200 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
}

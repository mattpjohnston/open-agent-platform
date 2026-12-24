//go:build !unix

package craft

import (
	"os/exec"
	"time"
)

// dup-ok: internal/craft cannot import internal/bench without violating package layering (2026-12-24).
func configureHookProcessGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
}

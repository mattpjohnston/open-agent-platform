//go:build !unix

package harness

import "os/exec"

func configureCraftProcessGroup(_ *exec.Cmd) {}

func interruptCraftProcess(cmd *exec.Cmd) {
	killCraftProcessGroup(cmd)
}

// dup-ok: platform !unix child process kill fallback inside internal/harness
func killCraftProcessGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

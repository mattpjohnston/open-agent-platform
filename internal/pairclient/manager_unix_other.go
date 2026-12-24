//go:build unix && !linux

package pairclient

import (
	"os/exec"
	"syscall"
)

func configureHelperProcAttr(cmd *exec.Cmd, _ bool) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

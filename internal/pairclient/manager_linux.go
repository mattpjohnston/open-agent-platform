//go:build linux

package pairclient

import (
	"os/exec"
	"syscall"
)

func configureHelperProcAttr(cmd *exec.Cmd, killWithParent bool) {
	attr := &syscall.SysProcAttr{
		Setpgid: true,
	}
	if killWithParent {
		attr.Pdeathsig = syscall.SIGTERM
	}
	cmd.SysProcAttr = attr
}

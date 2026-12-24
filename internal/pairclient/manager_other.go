//go:build !unix

package pairclient

import "os/exec"

func configureHelperProcAttr(_ *exec.Cmd, _ bool) {}

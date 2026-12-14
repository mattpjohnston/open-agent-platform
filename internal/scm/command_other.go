//go:build !unix

package scm

import "os/exec"

func configurePluginProcessGroup(_ *exec.Cmd) {}

func killPluginProcessGroup(_ *exec.Cmd) {}

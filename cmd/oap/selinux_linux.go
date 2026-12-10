//go:build linux

package main

import (
	"os"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
)

func needsSELinuxSPCProxy() bool {
	if !proxy.InspectSELinux().Enforcing {
		return false
	}
	attr, err := os.ReadFile("/proc/self/attr/current")
	if err != nil {
		return false
	}
	return !strings.Contains(string(attr), ":spc_t:")
}

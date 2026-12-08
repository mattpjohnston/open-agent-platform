//go:build linux

package proxy

import (
	"os"
	"strings"
)

// SELinuxInfo describes host SELinux enforcement and sandbox UDS socket guidance.
type SELinuxInfo struct {
	Supported bool   `json:"supported"`
	Enforcing bool   `json:"enforcing"`
	HostType  string `json:"host_type,omitempty"`
	Note      string `json:"note,omitempty"`
}

// InspectSELinux inspects /sys/fs/selinux/enforce so Linux hosts running confined
// container_t sandboxes know to keep the host UDS proxy running in spc_t.
func InspectSELinux() SELinuxInfo {
	raw, err := os.ReadFile("/sys/fs/selinux/enforce")
	if err != nil {
		return SELinuxInfo{Supported: false}
	}
	enforcing := strings.TrimSpace(string(raw)) == "1"
	note := "selinux permissive; host uds socket accessible to containers"
	if enforcing {
		note = "selinux enforcing: run host uds proxy in spc_t so container_t sandboxes can connect via unix_stream_socket"
	}
	return SELinuxInfo{
		Supported: true,
		Enforcing: enforcing,
		HostType:  "spc_t",
		Note:      note,
	}
}

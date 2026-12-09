//go:build !linux

package proxy

// SELinuxInfo describes host SELinux enforcement and sandbox UDS socket guidance.
type SELinuxInfo struct {
	Supported bool   `json:"supported"`
	Enforcing bool   `json:"enforcing"`
	HostType  string `json:"host_type,omitempty"`
	Note      string `json:"note,omitempty"`
}

// InspectSELinux reports SELinux as unsupported on non-Linux hosts.
func InspectSELinux() SELinuxInfo {
	return SELinuxInfo{Supported: false}
}

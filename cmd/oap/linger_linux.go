//go:build linux

package main

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

// checkSystemdLingerStatus reports whether systemd user lingering is enabled for the current
// Linux user (checked via /var/lib/systemd/linger/<user>, or OAP_LINGER_DIR in tests).
func checkSystemdLingerStatus() (enabled bool, warning string) {
	lingerDir := strings.TrimSpace(os.Getenv("OAP_LINGER_DIR"))
	if lingerDir == "" {
		lingerDir = "/var/lib/systemd/linger"
	}
	u, err := user.Current()
	if err != nil || strings.TrimSpace(u.Username) == "" || strings.ContainsAny(u.Username, "/\\") {
		return true, ""
	}
	cleanDir := filepath.Clean(lingerDir)
	// If systemd linger directory does not exist at all (e.g. minimal container without systemd),
	// only warn when OAP_LINGER_DIR was explicitly set or /run/systemd/system is present.
	if _, statErr := os.Stat(cleanDir); os.IsNotExist(statErr) { //nolint:gosec // read-only stat of system systemd linger directory (2026-12-23)
		if strings.TrimSpace(os.Getenv("OAP_LINGER_DIR")) == "" {
			if _, sysErr := os.Stat("/run/systemd/system"); os.IsNotExist(sysErr) {
				return true, ""
			}
		}
		return false, fmt.Sprintf("systemd user lingering is disabled for %s; enable with: loginctl enable-linger %s", u.Username, u.Username)
	}
	if _, err := os.Stat(filepath.Join(cleanDir, u.Username)); err == nil { //nolint:gosec // read-only stat of validated systemd user linger marker (2026-12-23)
		return true, ""
	}
	return false, fmt.Sprintf("systemd user lingering is disabled for %s; enable with: loginctl enable-linger %s", u.Username, u.Username)
}

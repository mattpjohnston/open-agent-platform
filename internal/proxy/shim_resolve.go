package proxy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// ResolveContainerShimPath returns the Linux static oap binary path to mount read-only
// inside containers. On Linux hosts it uses hostBinary directly; on macOS Docker Desktop
// hosts it resolves ~/.oap/shims/oap-linux-<arch>.
func ResolveContainerShimPath(goos, goarch, hostBinary, homeDir string) (string, error) {
	switch goos {
	case "linux":
		if strings.TrimSpace(hostBinary) == "" {
			return "", security.InvalidInputError("host binary path must not be empty on linux")
		}
		return hostBinary, nil
	case "darwin":
		if goarch != "amd64" && goarch != "arm64" {
			return "", security.InvalidInputError("unsupported architecture for linux container shim")
		}
		if strings.TrimSpace(homeDir) == "" {
			return "", security.InvalidInputError("home directory must not be empty on darwin")
		}
		return filepath.Join(homeDir, ".oap", "shims", "oap-linux-"+goarch), nil
	default:
		return "", security.InvalidInputError("unsupported host OS for container shim resolution")
	}
}

// ResolveCurrentContainerShimPath resolves the container shim path for the current host runtime.
func ResolveCurrentContainerShimPath() (string, error) {
	exe, _ := os.Executable()
	home, _ := os.UserHomeDir()
	return ResolveContainerShimPath(runtime.GOOS, runtime.GOARCH, exe, home)
}

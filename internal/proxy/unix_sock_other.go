//go:build !linux

package proxy

// MaxUnixSocketPathLen is the maximum usable pathname length (104 - 1 NUL terminator)
// for Unix domain sockets on macOS/BSD platforms.
const MaxUnixSocketPathLen = 103

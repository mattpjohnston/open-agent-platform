//go:build linux

package proxy

// MaxUnixSocketPathLen is the maximum usable pathname length (108 - 1 NUL terminator)
// for Unix domain sockets on Linux.
const MaxUnixSocketPathLen = 107

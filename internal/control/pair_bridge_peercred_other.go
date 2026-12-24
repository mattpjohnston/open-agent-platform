//go:build unix && !linux

package control

import "net"

func verifySameUIDUnixConn(conn net.Conn, _ uint32) bool {
	_, ok := conn.(*net.UnixConn)
	return ok
}

func verifySameUIDLoopbackTCPConn(conn net.Conn, _ uint32) bool {
	return isLoopbackNetAddr(conn.RemoteAddr())
}

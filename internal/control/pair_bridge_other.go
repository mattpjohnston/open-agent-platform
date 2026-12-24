//go:build !unix

package control

import (
	"errors"
	"net"
)

func listenSecure0600UDS(_ string) (net.Listener, error) {
	return nil, errors.New("unix domain socket pair bridge is unsupported on this platform")
}

func verifySameUIDLoopbackTCPConn(conn net.Conn, _ uint32) bool {
	return isLoopbackNetAddr(conn.RemoteAddr())
}

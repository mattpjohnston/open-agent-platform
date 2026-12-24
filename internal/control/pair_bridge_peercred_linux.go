//go:build linux

package control

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func verifySameUIDUnixConn(conn net.Conn, expectedUID uint32) bool {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	matched := false
	_ = rawConn.Control(func(fd uintptr) {
		ucred, gerr := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if gerr == nil && ucred.Uid == expectedUID {
			matched = true
		}
	})
	return matched
}

// verifySameUIDLoopbackTCPConn verifies via Linux /proc/net/tcp[6] that the loopback client
// socket connected to conn belongs to the exact same OS UID as this server process (expectedUID),
// failing closed if another local user initiated the connection or if lookup fails.
func verifySameUIDLoopbackTCPConn(conn net.Conn, expectedUID uint32) bool {
	localTCP, ok1 := conn.LocalAddr().(*net.TCPAddr)
	remoteTCP, ok2 := conn.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 || localTCP.IP == nil || remoteTCP.IP == nil {
		return false
	}
	if !localTCP.IP.IsLoopback() || !remoteTCP.IP.IsLoopback() {
		return false
	}

	var procPath, clientHex, serverHex string
	if c4, s4 := remoteTCP.IP.To4(), localTCP.IP.To4(); c4 != nil && s4 != nil {
		procPath = "/proc/net/tcp"
		clientHex = formatProcIPv4Port(c4, remoteTCP.Port)
		serverHex = formatProcIPv4Port(s4, localTCP.Port)
	} else {
		c16, s16 := remoteTCP.IP.To16(), localTCP.IP.To16()
		if c16 == nil || s16 == nil {
			return false
		}
		procPath = "/proc/net/tcp6"
		clientHex = formatProcIPv6Port(c16, remoteTCP.Port)
		serverHex = formatProcIPv6Port(s16, localTCP.Port)
	}

	raw, err := os.ReadFile(procPath) //nolint:gosec // reads kernel /proc/net/tcp[6] socket table for same-UID loopback verification (2026-12-23)
	if err != nil {
		return false
	}
	uid, found := lookupProcNetTCPClientUID(raw, clientHex, serverHex)
	return found && uid == expectedUID
}

func formatProcIPv4Port(ip4 net.IP, port int) string {
	addrWord := binary.NativeEndian.Uint32(ip4)
	return fmt.Sprintf("%08X:%04X", addrWord, port)
}

func formatProcIPv6Port(ip16 net.IP, port int) string {
	w0 := binary.NativeEndian.Uint32(ip16[0:4])
	w1 := binary.NativeEndian.Uint32(ip16[4:8])
	w2 := binary.NativeEndian.Uint32(ip16[8:12])
	w3 := binary.NativeEndian.Uint32(ip16[12:16])
	return fmt.Sprintf("%08X%08X%08X%08X:%04X", w0, w1, w2, w3, port)
}

func lookupProcNetTCPClientUID(table []byte, clientLocalHex, serverRemHex string) (uint32, bool) {
	sc := bufio.NewScanner(bytes.NewReader(table))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		// Match client's outbound socket (local=client, rem=server) excluding LISTEN ("0A").
		if fields[1] == clientLocalHex && fields[2] == serverRemHex && fields[3] != "0A" {
			uid, err := strconv.ParseUint(fields[7], 10, 32)
			if err != nil {
				return 0, false
			}
			return uint32(uid), true
		}
	}
	return 0, false
}

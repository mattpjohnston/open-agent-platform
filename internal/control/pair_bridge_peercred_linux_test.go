//go:build linux

package control

import (
	"net"
	"testing"
)

func TestLookupProcNetTCPClientUID(t *testing.T) {
	t.Parallel()
	clientHex := formatProcIPv4Port(net.ParseIP("127.0.0.1").To4(), 50000)
	serverHex := formatProcIPv4Port(net.ParseIP("127.0.0.1").To4(), 8080)
	sample := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + serverHex + " 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 100\n" +
		"   1: " + clientHex + " " + serverHex + " 01 00000000:00000000 00:00000000 00000000  1001        0 101\n"

	uid, found := lookupProcNetTCPClientUID([]byte(sample), clientHex, serverHex)
	if !found || uid != 1001 {
		t.Fatalf("expected uid=1001 found=true, got uid=%d found=%v", uid, found)
	}
	if _, ok := lookupProcNetTCPClientUID([]byte(sample), serverHex, "00000000:0000"); ok {
		t.Fatal("expected LISTEN socket row (state 0A) to be ignored")
	}
	if _, ok := lookupProcNetTCPClientUID([]byte(sample), clientHex, "0100007F:9999"); ok {
		t.Fatal("expected unmatched destination port to return found=false")
	}
}

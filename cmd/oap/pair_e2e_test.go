package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/pairclient"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func makeCLIPairInvite(t *testing.T, scopeByte byte, hostEIDHex, relayURL, label string, expiresAt uint64) string {
	t.Helper()
	hostBytes, err := hex.DecodeString(hostEIDHex)
	if err != nil || len(hostBytes) != 32 {
		t.Fatalf("bad hostEIDHex: %q", hostEIDHex)
	}
	var joinToken [32]byte
	if _, err := rand.Read(joinToken[:]); err != nil {
		t.Fatal(err)
	}
	var flags byte
	if label != "" {
		flags |= 0x02
	}
	buf := make([]byte, 0, 128)
	buf = append(buf, 1, flags, scopeByte)
	buf = append(buf, hostBytes...)
	buf = append(buf, joinToken[:]...)
	var exp [8]byte
	binary.BigEndian.PutUint64(exp[:], expiresAt)
	buf = append(buf, exp[:]...)
	var rlen [2]byte
	binary.BigEndian.PutUint16(rlen[:], uint16(len(relayURL)))
	buf = append(buf, rlen[:]...)
	buf = append(buf, relayURL...)
	if label != "" {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	return "pair-invite/1:" + base64.RawURLEncoding.EncodeToString(buf)
}

type fakeCLIHelperState struct {
	mu           sync.Mutex
	hostEID      string
	peerEID      string
	pendingSAS   string
	relayURL     string
	directAddrs  []string
	activePeers  []string
	pending      []pairclient.PendingInvite
	bridgeTarget string
}

func startFakeCLIOapNetPair(t *testing.T, sockPath, stateDir string, st *fakeCLIHelperState) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				line, rerr := br.ReadBytes('\n')
				if rerr != nil {
					return
				}
				var req struct {
					Method string          `json:"method"`
					Params json.RawMessage `json:"params"`
				}
				if err := json.Unmarshal(line, &req); err != nil {
					return
				}
				reply := func(ok bool, status int, result any, errMsg string) {
					env := map[string]any{"ok": ok, "status": status}
					if result != nil {
						env["result"] = result
					}
					if errMsg != "" {
						env["error"] = errMsg
					}
					raw, _ := json.Marshal(env)
					raw = append(raw, '\n')
					_, _ = conn.Write(raw)
				}

				switch req.Method {
				case "status":
					st.mu.Lock()
					res := map[string]any{
						"endpoint_id":     st.hostEID,
						"endpoint_online": true,
						"relay_url":       "https://relay.example.com/",
						"direct_addrs":    []string{},
						"policy_enabled":  true,
						"active_peers":    append([]string{}, st.activePeers...),
						"pending_invites": append([]pairclient.PendingInvite{}, st.pending...),
					}
					st.mu.Unlock()
					reply(true, 200, res, "")

				case "pairing.open":
					var p pairclient.OpenPairingRequest
					_ = json.Unmarshal(req.Params, &p)
					scopeByte := byte(2)
					switch p.Scope {
					case pairclient.ScopeOperator:
						scopeByte = 3
					case pairclient.ScopeWorker:
						scopeByte = 4
					}
					st.mu.Lock()
					relay := st.relayURL
					if relay == "" {
						relay = "https://relay.example.com/"
					}
					dAddrs := append([]string{}, st.directAddrs...)
					st.mu.Unlock()
					inv := makeCLIPairInvite(t, scopeByte, st.hostEID, relay, p.HostLabel, uint64(time.Now().Add(time.Hour).Unix()))
					invID := "inv-" + p.Scope
					st.mu.Lock()
					peer := st.peerEID
					sas := st.pendingSAS
					lbl := "joining-device"
					st.pending = append(st.pending, pairclient.PendingInvite{
						InviteID:      invID,
						Scope:         p.Scope,
						ReservedBy:    &peer,
						PendingSAS:    &sas,
						PeerLabel:     &lbl,
						ExpiresAtUnix: uint64(time.Now().Add(5 * time.Minute).Unix()),
					})
					st.mu.Unlock()
					if dAddrs == nil {
						dAddrs = []string{}
					}
					out := map[string]any{
						"invite_id":    invID,
						"invite":       inv,
						"host_eid":     st.hostEID,
						"relay_url":    relay,
						"direct_addrs": dAddrs,
					}
					if p.BaseFragmentURL != "" {
						out["fragment_url"] = p.BaseFragmentURL + "#" + strings.TrimPrefix(inv, "pair-invite/1:")
					}
					if p.TerminalCols > 0 && p.TerminalCols < 40 {
						out["qr_error"] = "terminal too narrow"
					} else if p.TerminalCols >= 40 {
						out["qr"] = "███ QR ███"
					}
					reply(true, 200, out, "")

				case "pairing.confirm":
					var p pairclient.ConfirmPairingRequest
					_ = json.Unmarshal(req.Params, &p)
					st.mu.Lock()
					if p.SAS != st.pendingSAS {
						st.mu.Unlock()
						reply(false, 403, nil, "sas mismatch")
						return
					}
					var confirmedScope string
					kept := st.pending[:0]
					for _, inv := range st.pending {
						if inv.InviteID == p.InviteID {
							confirmedScope = inv.Scope
							continue
						}
						kept = append(kept, inv)
					}
					st.pending = kept
					st.activePeers = append(st.activePeers, p.PeerEID)
					st.mu.Unlock()
					doc := `{"version":1,"peers":[{"peer_eid":"` + p.PeerEID + `","label":"paired-dev","scope":"` + confirmedScope + `","created_at_unix":1700000000,"expires_at_unix":null,"revoked":false}]}`
					_ = os.WriteFile(filepath.Join(stateDir, "trusted_peers.json"), []byte(doc), 0o600)
					reply(true, 200, map[string]any{"peer_eid": p.PeerEID, "scope": confirmedScope}, "")

				case "pairing.reject":
					var p pairclient.RejectPairingRequest
					_ = json.Unmarshal(req.Params, &p)
					st.mu.Lock()
					kept := st.pending[:0]
					for _, inv := range st.pending {
						if inv.InviteID != p.InviteID {
							kept = append(kept, inv)
						}
					}
					st.pending = kept
					st.mu.Unlock()
					reply(true, 200, map[string]any{"rejected": true}, "")

				case "pairing.revoke":
					var p struct {
						PeerEID string `json:"peer_eid"`
					}
					_ = json.Unmarshal(req.Params, &p)
					st.mu.Lock()
					kept := st.activePeers[:0]
					for _, eid := range st.activePeers {
						if eid != p.PeerEID {
							kept = append(kept, eid)
						}
					}
					st.activePeers = kept
					st.mu.Unlock()
					reply(true, 200, map[string]any{"revoked": true}, "")

				case "join":
					var p pairclient.JoinRequest
					_ = json.Unmarshal(req.Params, &p)
					parsed, perr := pairclient.ParseInvite(p.Invite)
					if perr != nil {
						reply(false, 400, nil, perr.Error())
						return
					}
					approved := true
					scope := parsed.Scope
					reply(true, 200, map[string]any{
						"invite_id": "inv-joined",
						"host_eid":  parsed.HostEID,
						"sas":       st.pendingSAS,
						"approved":  &approved,
						"scope":     &scope,
					}, "")

				case "network.change":
					reply(true, 200, map[string]any{"notified": true}, "")

				case "dial":
					st.mu.Lock()
					target := st.bridgeTarget
					st.mu.Unlock()
					if target == "" {
						reply(false, 502, nil, "no bridge target")
						return
					}
					up, derr := (&net.Dialer{}).DialContext(context.Background(), "unix", target)
					if derr != nil {
						reply(false, 502, nil, derr.Error())
						return
					}
					defer func() { _ = up.Close() }()
					reply(true, 200, map[string]any{}, "")
					done := make(chan struct{})
					go func() {
						_, _ = io.Copy(up, br)
						_ = up.Close()
						close(done)
					}()
					_, _ = io.Copy(conn, up)
					_ = conn.Close()
					<-done
				}
			}(c)
		}
	}()
}

func shortPairTestDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "oap-pcli-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func TestCLIPairLifecyclePolicyAndDegradation(t *testing.T) {
	dir := shortPairTestDir(t)
	stateDir := filepath.Join(dir, "oap-state")
	pairDir := filepath.Join(stateDir, "pair")
	sockPath := filepath.Join(pairDir, "helper.sock")
	policyPath := filepath.Join(dir, "device-policy.jsonc")
	if err := os.WriteFile(policyPath, []byte(`{"remote_pairing_enabled": true}`), 0o644); err != nil {
		t.Fatal(err)
	}

	hostEID := strings.Repeat("aa", 32)
	peerEID := strings.Repeat("bb", 32)
	fakeState := &fakeCLIHelperState{
		hostEID:    hostEID,
		peerEID:    peerEID,
		pendingSAS: "482910",
	}
	startFakeCLIOapNetPair(t, sockPath, pairDir, fakeState)

	// 1. oap pair opens single-use invite with #fragment URL and JSON output.
	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "pair",
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
		"--scope", "operator",
		"--ttl", "24h",
		"--base-url", "https://oap.example.com",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap pair failed (code=%d): %s", code, errOut.String())
	}
	var offerResp struct {
		InviteID    string `json:"invite_id"`
		Invite      string `json:"invite"`
		Scope       string `json:"scope"`
		FragmentURL string `json:"fragment_url"`
	}
	if err := json.Unmarshal(out.Bytes(), &offerResp); err != nil {
		t.Fatalf("decode oap pair json: %v (%s)", err, out.String())
	}
	if offerResp.Scope != pairclient.ScopeOperator || !strings.HasPrefix(offerResp.Invite, "pair-invite/1:") || !strings.Contains(offerResp.FragmentURL, "#") {
		t.Fatalf("unexpected oap pair output: %+v", offerResp)
	}

	// 1b. --relay-url mismatch is rejected BEFORE calling OpenPairing (no leaked pending invite).
	fakeState.mu.Lock()
	pendingBefore := len(fakeState.pending)
	fakeState.mu.Unlock()
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"pair",
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
		"--relay-url", "https://other-relay.example.com/",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected oap pair with mismatched --relay-url to fail")
	}
	fakeState.mu.Lock()
	if len(fakeState.pending) != pendingBefore {
		fakeState.mu.Unlock()
		t.Fatalf("mismatched --relay-url leaked a pending invite (before=%d after=%d)", pendingBefore, len(fakeState.pending))
	}
	fakeState.mu.Unlock()

	// 2. Narrow terminal omits QR cleanly instead of wrapping.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"pair",
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
		"--scope", "viewer",
		"--cols", "10",
		"--rows", "5",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap pair narrow failed: %s", errOut.String())
	}
	if !strings.Contains(out.String(), "QR omitted") {
		t.Fatalf("expected narrow terminal QR fallback notice, got: %s", out.String())
	}

	// 3. oap pair status shows pending SAS reservations.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "pair", "status",
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap pair status failed: %s", errOut.String())
	}
	if !strings.Contains(out.String(), "482910") {
		t.Fatalf("expected pending SAS in status output, got: %s", out.String())
	}

	// 4. Reject one pending invite cleanly.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "pair", "reject", "inv-oap_viewer",
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
		"--reason", "wrong device",
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap pair reject failed: %s", errOut.String())
	}

	// 5. Confirm without --sas OR with wrong SAS fails closed; confirm with matching SAS succeeds.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"pair", "confirm", peerEID[:12],
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
	}, &out, &errOut); code == 0 {
		t.Fatal("expected oap pair confirm without --sas to fail closed")
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"pair", "confirm", peerEID[:12],
		"--sas", "000000",
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
	}, &out, &errOut); code == 0 {
		t.Fatal("expected oap pair confirm with wrong SAS to fail")
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "pair", "confirm", peerEID[:12],
		"--sas", "482 910",
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap pair confirm valid SAS failed: %s", errOut.String())
	}

	// 6. oap pair peers lists active confirmed peer, and oap pair revoke removes it.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "pair", "peers",
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap pair peers failed: %s", errOut.String())
	}
	if !strings.Contains(out.String(), peerEID) || !strings.Contains(out.String(), pairclient.ScopeOperator) {
		t.Fatalf("expected confirmed peer in peers list, got: %s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "pair", "revoke", peerEID[:12],
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap pair revoke failed: %s", errOut.String())
	}

	// 7. Symlink device-policy.jsonc disables pairing fail-closed!
	symlinkPolicy := filepath.Join(dir, "symlink-policy.jsonc")
	if err := os.Symlink(policyPath, symlinkPolicy); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"pair",
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", symlinkPolicy,
	}, &out, &errOut); code == 0 {
		t.Fatal("expected oap pair to fail closed on symlink policy")
	}

	// 8. Missing helper degrades cleanly on oap pair status and oap server --enable-pairing.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "pair", "status",
		"--state-dir", t.TempDir(),
		"--pair-sock", filepath.Join(dir, "missing.sock"),
		"--policy-path", policyPath,
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap pair status on absent helper should degrade cleanly, got code=%d err=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"not_supported"`) {
		t.Fatalf("expected not_supported status, got: %s", out.String())
	}
}

func TestCLIWorkerInviteLingerWarningAndJoinOverBridge(t *testing.T) {
	dir := shortPairTestDir(t)
	stateDir := filepath.Join(dir, "server-state")
	pairDir := filepath.Join(stateDir, "pair")
	sockPath := filepath.Join(pairDir, "helper.sock")
	policyPath := filepath.Join(dir, "device-policy.jsonc")
	if err := os.WriteFile(policyPath, []byte(`{"remote_pairing_enabled": true}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Start real control.Server + PairBridge.
	st, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opToken := synthCLIToken(t, "oapcliop_", 20)
	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       opToken,
		WorkerAuthToken: synthCLIToken(t, "oapcliwk_", 20),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		ts.Close()
	}()

	ctx := context.Background()
	bridge, err := control.StartPairBridge(ctx, srv, control.PairBridgeConfig{
		BridgeDir:  filepath.Join(dir, "bridge"),
		PolicyPath: policyPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = bridge.Shutdown(shutCtx)
	}()

	hostEID := strings.Repeat("cc", 32)
	workerEID := strings.Repeat("dd", 32)
	fakeState := &fakeCLIHelperState{
		hostEID:      hostEID,
		peerEID:      workerEID,
		pendingSAS:   "654321",
		bridgeTarget: bridge.SocketPath(control.PairScopeWorker),
	}
	startFakeCLIOapNetPair(t, sockPath, pairDir, fakeState)

	// 1. oap worker invite warns cleanly on Linux when systemd linger is disabled.
	lingerDir := filepath.Join(dir, "linger-empty")
	if err := os.MkdirAll(lingerDir, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OAP_LINGER_DIR", lingerDir)

	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "worker", "invite",
		"--name", "gpu-worker-1",
		"--ttl", "12h",
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap worker invite failed (code=%d): %s", code, errOut.String())
	}
	var invResp struct {
		Invite        string `json:"invite"`
		Scope         string `json:"scope"`
		JoinCommand   string `json:"join_command"`
		LingerEnabled bool   `json:"linger_enabled"`
		LingerWarning string `json:"linger_warning"`
	}
	if err := json.Unmarshal(out.Bytes(), &invResp); err != nil {
		t.Fatalf("decode worker invite json: %v (%s)", err, out.String())
	}
	if invResp.Scope != pairclient.ScopeWorker || !strings.HasPrefix(invResp.JoinCommand, "oap worker join pair-invite/1:") {
		t.Fatalf("unexpected worker invite response: %+v", invResp)
	}
	if runtime.GOOS == "linux" {
		if invResp.LingerEnabled || !strings.Contains(errOut.String(), "loginctl enable-linger") {
			t.Fatalf("expected systemd linger warning on Linux, got enabled=%v stderr=%q", invResp.LingerEnabled, errOut.String())
		}
		// Enable linger file for current user and verify warning disappears.
		if u, uerr := user.Current(); uerr == nil && u.Username != "" {
			if err := os.WriteFile(filepath.Join(lingerDir, u.Username), []byte{}, 0o644); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			errOut.Reset()
			if code := run([]string{
				"--json", "worker", "invite",
				"--name", "gpu-worker-2",
				"--state-dir", stateDir,
				"--pair-sock", sockPath,
				"--policy-path", policyPath,
			}, &out, &errOut); code != 0 {
				t.Fatalf("second worker invite failed: %s", errOut.String())
			}
			if errOut.Len() != 0 {
				t.Fatalf("expected zero linger warning once enabled, got stderr=%q", errOut.String())
			}
		}
	}

	// 1b. No-relay placeholder https://localhost/ with zero direct addrs fails closed;
	// with direct addrs emits --direct-addr in join_command!
	fakeState.mu.Lock()
	fakeState.relayURL = "https://localhost/"
	fakeState.directAddrs = nil
	fakeState.mu.Unlock()
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"worker", "invite",
		"--name", "unreachable-worker",
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
	}, &out, &errOut); code == 0 {
		t.Fatal("expected worker invite with placeholder relay and no direct addrs to fail")
	}

	fakeState.mu.Lock()
	fakeState.directAddrs = []string{"192.168.1.50:41234", "[::1]:41234"}
	fakeState.mu.Unlock()
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "worker", "invite",
		"--name", "lan-worker",
		"--state-dir", stateDir,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
	}, &out, &errOut); code != 0 {
		t.Fatalf("LAN direct-addr worker invite failed: %s", errOut.String())
	}
	if !strings.Contains(out.String(), "--direct-addr 192.168.1.50:41234") || !strings.Contains(out.String(), "--direct-addr '[::1]:41234'") {
		t.Fatalf("expected --direct-addr with quoted IPv6 in no-relay join_command, got: %s", out.String())
	}
	fakeState.mu.Lock()
	fakeState.relayURL = "https://relay.example.com/"
	fakeState.directAddrs = nil
	fakeState.mu.Unlock()

	// 1c. N4: worker join --no-wait persists KnownHost route immediately so restart with pair://<eid> works!
	noWaitState := filepath.Join(dir, "nowait-wrk-state")
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "worker", "join", invResp.Invite,
		"--no-wait",
		"--direct-addr", "192.168.1.50:41234",
		"--state-dir", noWaitState,
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
	}, &out, &errOut); code != 0 {
		t.Fatalf("oap worker join --no-wait failed: %s", errOut.String())
	}
	kh, ok := pairclient.LookupKnownHost(filepath.Join(noWaitState, "pair"), hostEID)
	if !ok || kh.RelayURL != "https://relay.example.com/" || len(kh.DirectAddrs) != 1 || kh.DirectAddrs[0] != "192.168.1.50:41234" {
		t.Fatalf("expected KnownHost persisted on --no-wait, got %+v ok=%v", kh, ok)
	}

	// 2. Non-worker invite is rejected fail-closed by oap worker join!
	opInvite := makeCLIPairInvite(t, 3, hostEID, "https://relay.example.com/", "host", uint64(time.Now().Add(time.Hour).Unix()))
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"worker", "join", opInvite,
		"--join-only",
		"--pair-sock", sockPath,
		"--policy-path", policyPath,
	}, &out, &errOut); code == 0 {
		t.Fatal("expected oap worker join to reject non-worker invite")
	}

	// 3. oap worker join connects real control.Worker over pairclient.DialContext -> PairBridge and executes a real job!
	repoDir := initCLITestGitRepo(t, map[string]string{"hello.txt": "initial\n"})
	workRoot := filepath.Join(dir, "work-root")
	joinCtx, joinCancel := context.WithCancel(ctx)
	joinDone := make(chan error, 1)
	go func() {
		cmd := newRootCmd(io.Discard, io.Discard)
		cmd.SetArgs([]string{
			"worker", "join", invResp.Invite,
			"--id", "worker-cli-paired",
			"--runner", "direct",
			"--allow-any-repo",
			"--work-root", workRoot,
			"--heartbeat-interval", "1s",
			"--drain-timeout", "1s",
			"--state-dir", filepath.Join(dir, "wrk-state"),
			"--pair-sock", sockPath,
			"--policy-path", policyPath,
		})
		joinDone <- cmd.ExecuteContext(joinCtx)
	}()
	defer func() {
		joinCancel()
		if jerr := <-joinDone; jerr != nil && !errors.Is(jerr, context.Canceled) {
			t.Errorf("worker join exit error: %v", jerr)
		}
	}()

	// Wait for paired worker to appear in GET /api/v1/workers.
	waitWorker := time.Now().Add(10 * time.Second)
	workerOnline := false
	for time.Now().Before(waitWorker) {
		var workers []domain.WorkerInfo
		if err := doControlRequest(ctx, ts.URL, opToken, http.MethodGet, "/api/v1/workers", nil, &workers); err == nil {
			for _, w := range workers {
				if w.ID == "worker-cli-paired" {
					workerOnline = true
					break
				}
			}
		}
		if workerOnline {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !workerOnline {
		t.Fatal("timed out waiting for paired worker to register online")
	}

	// Submit a real job modifying hello.txt and verify succeeded + host-extracted diff!
	var createRes struct {
		Run domain.Run `json:"run"`
	}
	if err := doControlRequest(ctx, ts.URL, opToken, http.MethodPost, "/api/v1/runs", map[string]any{
		"repos":   []string{repoDir},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"sh", "-c", "printf 'paired-ok\\n' >> hello.txt"},
	}, &createRes); err != nil {
		t.Fatalf("create run failed: %v", err)
	}

	jobDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(jobDeadline) {
		var r domain.Run
		if err := doControlRequest(ctx, ts.URL, opToken, http.MethodGet, "/api/v1/runs/"+createRes.Run.ID, nil, &r); err == nil && r.Status.IsTerminal() {
			if r.Status != domain.RunStatusSucceeded {
				t.Fatalf("expected paired worker run to succeed, got status=%s summary=%q", r.Status, r.Summary)
			}
			diffReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/runs/"+createRes.Run.ID+"/diff", nil)
			diffReq.Header.Set("Authorization", "Bearer "+opToken)
			diffResp, derr := ts.Client().Do(diffReq)
			if derr != nil {
				t.Fatalf("fetch diff failed: %v", derr)
			}
			diffBody, _ := io.ReadAll(diffResp.Body)
			_ = diffResp.Body.Close()
			if diffResp.StatusCode != http.StatusOK || !strings.Contains(string(diffBody), "+paired-ok") {
				t.Fatalf("unexpected diff from paired worker: status=%d diff=%s", diffResp.StatusCode, string(diffBody))
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for paired worker job to finish")
}

func TestCLIServerEnablePairingDegradesCleanlyWhenHelperAbsent(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "device-policy.jsonc")
	if err := os.WriteFile(policyPath, []byte(`{"remote_pairing_enabled": true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OAP_NET_PAIR_BIN", filepath.Join(dir, "missing-oap-net-pair"))

	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		defer func() { _ = outW.Close() }()
		cmd := newRootCmd(outW, io.Discard)
		cmd.SetArgs([]string{
			"--json", "server",
			"--listen", "127.0.0.1:0",
			"--state-dir", filepath.Join(dir, "state"),
			"--enable-pairing",
			"--pair-policy", policyPath,
			"--tick-interval", "0s",
		})
		done <- cmd.ExecuteContext(ctx)
	}()

	var startup struct {
		Listen         string `json:"listen"`
		PairingEnabled bool   `json:"pairing_enabled"`
		PairingStatus  string `json:"pairing_status"`
	}
	if err := json.NewDecoder(outR).Decode(&startup); err != nil {
		cancel()
		_ = outR.Close()
		t.Fatalf("decode server startup json: %v (err=%v)", err, <-done)
	}
	_ = outR.Close()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("server exit error: %v", err)
		}
	}()

	if startup.PairingEnabled || startup.PairingStatus != "not_supported" || startup.Listen == "" {
		t.Fatalf("expected clean not_supported degradation, got %+v", startup)
	}
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestServerPairHelperSupervisionRecoversAfterCrashAndFailedRespawn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test helper requires Unix")
	}
	dir := shortPairTestDir(t)
	stateDir := filepath.Join(dir, "state")
	sockPath := filepath.Join(dir, "helper.sock")
	countFile := filepath.Join(dir, "attempts.txt")
	argsFile := filepath.Join(dir, "args.log")
	fakeBin := filepath.Join(dir, "fake-oap-net-pair")

	// Attempt 1: ready + crash after 30ms.
	// Attempts 2 & 3: fail immediately (testing backoff escalation past stableResetWindow during outage).
	// Attempt 4: ready + stay alive.
	script := `#!/bin/sh
set -eu
COUNT=0
if [ -f "` + countFile + `" ]; then
  COUNT=$(cat "` + countFile + `")
fi
COUNT=$((COUNT + 1))
echo "$COUNT" > "` + countFile + `"
printf '%s\n' "$*" >> "` + argsFile + `"

if [ "$COUNT" -eq 1 ]; then
  printf '{"endpoint_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","uds_path":"%s"}\n' "` + sockPath + `"
  sleep 0.03
  exit 1
fi
if [ "$COUNT" -eq 2 ] || [ "$COUNT" -eq 3 ]; then
  exit 1
fi
printf '{"endpoint_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","uds_path":"%s"}\n' "` + sockPath + `"
trap 'exit 0' INT TERM
while true; do
  sleep 0.05
done
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	services := []pairclient.ServiceRegistration{
		{Name: pairclient.ServiceViewer, Capability: pairclient.CapabilityReadRuns, TargetAddr: "127.0.0.1:41001"},
		{Name: pairclient.ServiceOperator, Capability: pairclient.CapabilitySteerRun, TargetAddr: "127.0.0.1:41002"},
		{Name: pairclient.ServiceWorker, Capability: pairclient.CapabilityWorkerSession, TargetAddr: "127.0.0.1:41003"},
	}
	mgr := pairclient.NewHelperManager(pairclient.HelperConfig{
		BinaryPath:     fakeBin,
		SocketPath:     sockPath,
		StateDir:       stateDir,
		KillWithParent: true,
		Services:       services,
	})
	defer func() { _ = mgr.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, _, err := mgr.EnsureStarted(ctx); err != nil {
		t.Fatalf("initial EnsureStarted failed: %v", err)
	}

	var errLog syncLogBuffer
	supCtx, supCancel := context.WithCancel(ctx)
	supDone := make(chan struct{})
	// Short 25ms stableResetWindow verifies sustained outage downtime does NOT reset backoff!
	go supervisePairHelper(supCtx, supDone, mgr, &errLog, 20*time.Millisecond, 80*time.Millisecond, 25*time.Millisecond)
	defer func() {
		supCancel()
		<-supDone
	}()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(errLog.String(), "restarted cleanly") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	logStr := errLog.String()
	if !strings.Contains(logStr, "restarted cleanly") {
		t.Fatalf("supervisor failed to recover past failed respawns (log=%q)", logStr)
	}
	if !strings.Contains(logStr, "restarting in 40ms") || !strings.Contains(logStr, "restarting in 80ms") {
		t.Fatalf("expected backoff escalation to 40ms and 80ms across sustained failures, got log=%q", logStr)
	}

	supCancel()
	<-supDone

	rawArgs, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawArgs)), "\n")
	if len(lines) < 4 {
		t.Fatalf("expected >= 4 helper invocations (start, 2 failed respawns, recovery), got %d:\n%s", len(lines), string(rawArgs))
	}
	if lines[0] != lines[3] {
		t.Fatalf("recovered helper received different args/ports than initial start:\nfirst:  %s\nfourth: %s", lines[0], lines[3])
	}
	for _, wantSvc := range []string{"oap-viewer=oap_read_runs=127.0.0.1:41001", "oap-operator=oap_steer_run=127.0.0.1:41002", "oap-worker=oap_worker_session=127.0.0.1:41003"} {
		if !strings.Contains(lines[3], wantSvc) {
			t.Fatalf("recovered helper missing service %q in %q", wantSvc, lines[3])
		}
	}
}

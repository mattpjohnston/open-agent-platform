package pairclient_test

import (
	"bufio"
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
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/pairclient"
)

func buildTestInvite(t *testing.T, scopeByte byte, hostEIDHex, relayURL, tailscaleURL, hostLabel string, expiresAt uint64) string {
	t.Helper()
	hostBytes, err := hex.DecodeString(hostEIDHex)
	if err != nil || len(hostBytes) != 32 {
		t.Fatalf("invalid test hostEIDHex %q", hostEIDHex)
	}
	var joinToken [32]byte
	if _, err := rand.Read(joinToken[:]); err != nil {
		t.Fatal(err)
	}
	var flags byte
	if tailscaleURL != "" {
		flags |= 0x01
	}
	if hostLabel != "" {
		flags |= 0x02
	}
	buf := make([]byte, 0, 128)
	buf = append(buf, 1, flags, scopeByte)
	buf = append(buf, hostBytes...)
	buf = append(buf, joinToken[:]...)
	var exp [8]byte
	binary.BigEndian.PutUint64(exp[:], expiresAt)
	buf = append(buf, exp[:]...)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(relayURL)))
	buf = append(buf, l[:]...)
	buf = append(buf, relayURL...)
	if tailscaleURL != "" {
		binary.BigEndian.PutUint16(l[:], uint16(len(tailscaleURL)))
		buf = append(buf, l[:]...)
		buf = append(buf, tailscaleURL...)
	}
	if hostLabel != "" {
		buf = append(buf, byte(len(hostLabel)))
		buf = append(buf, hostLabel...)
	}
	return "pair-invite/1:" + base64.RawURLEncoding.EncodeToString(buf)
}

func TestDevicePolicyFailClosedAndSocketChecks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Missing optional policy returns workstation defaults.
	optPol, err := pairclient.LoadOptionalDevicePolicy(filepath.Join(dir, "absent.jsonc"))
	if err != nil || !optPol.RemotePairingEnabled || !optPol.AllowsScope(pairclient.ScopeWorker) {
		t.Fatalf("expected workstation defaults for absent optional policy, got %+v err=%v", optPol, err)
	}

	// Missing required policy fails closed.
	reqPol, err := pairclient.LoadRequiredDevicePolicy(filepath.Join(dir, "absent.jsonc"))
	if err == nil || reqPol.RemotePairingEnabled {
		t.Fatalf("expected fail-closed for missing required policy, got %+v err=%v", reqPol, err)
	}

	// Valid JSONC policy with line and block comments parses cleanly.
	validPath := filepath.Join(dir, "device-policy.jsonc")
	validContent := `{
		// Workstation pairing policy
		"remote_pairing_enabled": true,
		/* Only allow viewer and worker */
		"allowed_scopes": ["oap_viewer", "oap_worker"],
		"relay_urls": ["https://eu1.relay.example.com/"],
		"max_grant_ttl_secs": 86400
	}`
	if err := os.WriteFile(validPath, []byte(validContent), 0o644); err != nil {
		t.Fatal(err)
	}
	pol, err := pairclient.LoadRequiredDevicePolicy(validPath)
	if err != nil {
		t.Fatalf("expected valid policy, got %v", err)
	}
	if !pol.RemotePairingEnabled || !pol.AllowsScope(pairclient.ScopeViewer) || pol.AllowsScope(pairclient.ScopeOperator) {
		t.Fatalf("unexpected parsed policy: %+v", pol)
	}

	// Group-writable and world-writable policies fail closed.
	for _, mode := range []os.FileMode{0o664, 0o622, 0o666} {
		if err := os.Chmod(validPath, mode); err != nil {
			t.Fatal(err)
		}
		p, perr := pairclient.LoadOptionalDevicePolicy(validPath)
		if perr == nil || p.RemotePairingEnabled {
			t.Fatalf("expected fail-closed for mode %#o, got %+v err=%v", mode, p, perr)
		}
	}
	if err := os.Chmod(validPath, 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlink policy fails closed via O_NOFOLLOW.
	linkPath := filepath.Join(dir, "link-policy.jsonc")
	if err := os.Symlink(validPath, linkPath); err != nil {
		t.Fatal(err)
	}
	p, err := pairclient.LoadOptionalDevicePolicy(linkPath)
	if err == nil || p.RemotePairingEnabled || !errors.Is(err, pairclient.ErrPolicyDisabled) {
		t.Fatalf("expected fail-closed symlink error, got %+v err=%v", p, err)
	}

	// FIFO (non-regular file) is rejected without blocking via O_NONBLOCK + fstat.
	fifoPath := filepath.Join(dir, "fifo-policy.jsonc")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	p, err = pairclient.LoadOptionalDevicePolicy(fifoPath)
	if err == nil || p.RemotePairingEnabled {
		t.Fatalf("expected fail-closed on FIFO, got %+v err=%v", p, err)
	}

	// Malformed JSONC cases all fail closed.
	badCases := map[string]string{
		"wrong-type":         `{"remote_pairing_enabled": "yes"}`,
		"unknown-field":      `{"remote_pairing_enabled": true, "extra": 1}`,
		"unknown-scope":      `{"remote_pairing_enabled": true, "allowed_scopes": ["root_admin"]}`,
		"missing-master":     `{"allowed_scopes": ["oap_viewer"]}`,
		"bad-relay-scheme":   `{"remote_pairing_enabled": true, "relay_urls": ["ftp://relay.example.com"]}`,
		"unterminated-block": `/* open forever {"remote_pairing_enabled": true}`,
		"trailing-tokens":    `{"remote_pairing_enabled": true} {"extra": true}`,
	}
	for name, body := range badCases {
		badPath := filepath.Join(dir, name+".jsonc")
		if err := os.WriteFile(badPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		got, gerr := pairclient.LoadOptionalDevicePolicy(badPath)
		if gerr == nil || got.RemotePairingEnabled {
			t.Fatalf("case %s: expected fail-closed, got %+v err=%v", name, got, gerr)
		}
	}

	// Disabled policy blocks CheckAvailable with ErrPolicyDisabled.
	disabledPath := filepath.Join(dir, "disabled.jsonc")
	if err := os.WriteFile(disabledPath, []byte(`{"remote_pairing_enabled": false}`), 0o644); err != nil {
		t.Fatal(err)
	}
	disabledClient := pairclient.NewClient(pairclient.ClientConfig{
		SocketPath: filepath.Join(dir, "missing.sock"),
		PolicyPath: disabledPath,
	})
	if err := disabledClient.CheckAvailable(); !errors.Is(err, pairclient.ErrPolicyDisabled) {
		t.Fatalf("expected ErrPolicyDisabled, got %v", err)
	}

	// Missing socket degrades cleanly to ErrNotSupported.
	missingClient := pairclient.NewClient(pairclient.ClientConfig{
		SocketPath: filepath.Join(dir, "missing.sock"),
	})
	if err := missingClient.CheckAvailable(); !errors.Is(err, pairclient.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported, got %v", err)
	}

	// Regular file and symlink in place of socket fail with ErrPermissionDenied.
	regSock := filepath.Join(dir, "not-a-sock")
	if err := os.WriteFile(regSock, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pairclient.NewClient(pairclient.ClientConfig{SocketPath: regSock}).CheckAvailable(); !errors.Is(err, pairclient.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for regular file socket, got %v", err)
	}
}

func TestParseInviteAndPairAddr(t *testing.T) {
	t.Parallel()
	hostEID := strings.Repeat("ab", 32)
	expires := uint64(time.Now().Add(time.Hour).Unix())
	raw := buildTestInvite(t, 4, hostEID, "https://eu1.relay.example.com/", "https://ws.tailnet.ts.net", "ws-host", expires)

	parsed, err := pairclient.ParseInvite(raw)
	if err != nil {
		t.Fatalf("ParseInvite failed: %v", err)
	}
	if parsed.HostEID != hostEID || parsed.Scope != pairclient.ScopeWorker || parsed.HostLabel != "ws-host" || parsed.TailscaleURL != "https://ws.tailnet.ts.net" {
		t.Fatalf("unexpected parsed invite: %+v", parsed)
	}

	// Fragment URL form also parses cleanly.
	fragB64 := strings.TrimPrefix(raw, "pair-invite/1:")
	fragParsed, err := pairclient.ParseInvite("https://oap.example.com/runs/r1#" + fragB64)
	if err != nil {
		t.Fatalf("ParseInvite fragment failed: %v", err)
	}
	if fragParsed.HostEID != hostEID || fragParsed.Scope != pairclient.ScopeWorker {
		t.Fatalf("unexpected fragment parsed invite: %+v", fragParsed)
	}

	// Invalid invites fail closed.
	for _, bad := range []string{"", "wrong-prefix:abc", "pair-invite/1:!!!", "pair-invite/1:AAAA", "https://oap.example.com/no-fragment"} {
		if _, err := pairclient.ParseInvite(bad); err == nil {
			t.Fatalf("expected ParseInvite error for %q", bad)
		}
	}

	// ParsePairAddr forms.
	peer, svc, err := pairclient.ParsePairAddr("pair://"+hostEID+"/oap-worker", "fallback")
	if err != nil || peer != hostEID || svc != "oap-worker" {
		t.Fatalf("unexpected ParsePairAddr pair://: peer=%q svc=%q err=%v", peer, svc, err)
	}
	peer, svc, err = pairclient.ParsePairAddr(hostEID+":80", "oap-worker")
	if err != nil || peer != hostEID || svc != "oap-worker" {
		t.Fatalf("unexpected ParsePairAddr host:port: peer=%q svc=%q err=%v", peer, svc, err)
	}
	if _, _, err := pairclient.ParsePairAddr(hostEID, ""); err == nil {
		t.Fatal("expected error when service is missing")
	}
}

func TestFakeUDSHelperRPCAndStreamSplice(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "helper.sock")
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "path": r.URL.Path})
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	hostEID := strings.Repeat("11", 32)
	peerEID := strings.Repeat("22", 32)
	inviteStr := buildTestInvite(t, 3, hostEID, "https://relay.example.com/", "", "ws-test", uint64(time.Now().Add(time.Hour).Unix()))

	// Write a 0600 trusted_peers.json so ListPeers enriches scope & label.
	peersJSON := `{"version":1,"peers":[{"peer_eid":"` + peerEID + `","label":"laptop","scope":"oap_operator","created_at_unix":1700000000,"expires_at_unix":null,"revoked":false}]}`
	if err := os.WriteFile(filepath.Join(stateDir, "trusted_peers.json"), []byte(peersJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var (
		mu       sync.Mutex
		revoked  bool
		rejected bool
		notified bool
	)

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
				writeResp := func(ok bool, status int, result any, errMsg string) {
					resp := map[string]any{"ok": ok, "status": status}
					if result != nil {
						resp["result"] = result
					}
					if errMsg != "" {
						resp["error"] = errMsg
					}
					raw, _ := json.Marshal(resp)
					raw = append(raw, '\n')
					_, _ = conn.Write(raw)
				}
				switch req.Method {
				case "status":
					mu.Lock()
					active := []string{peerEID}
					if revoked {
						active = []string{}
					}
					mu.Unlock()
					writeResp(true, 200, map[string]any{
						"endpoint_id":     hostEID,
						"endpoint_online": true,
						"policy_enabled":  true,
						"active_peers":    active,
						"pending_invites": []any{},
					}, "")
				case "pairing.open":
					writeResp(true, 200, map[string]any{
						"invite_id": "inv-1",
						"invite":    inviteStr,
						"host_eid":  hostEID,
						"relay_url": "https://relay.example.com/",
					}, "")
				case "pairing.confirm":
					var p pairclient.ConfirmPairingRequest
					_ = json.Unmarshal(req.Params, &p)
					if p.SAS != "123456" {
						writeResp(false, 403, nil, "sas mismatch")
						return
					}
					writeResp(true, 200, map[string]any{"confirmed": true}, "")
				case "pairing.reject":
					mu.Lock()
					rejected = true
					mu.Unlock()
					writeResp(true, 200, map[string]any{"rejected": true}, "")
				case "pairing.revoke":
					mu.Lock()
					revoked = true
					mu.Unlock()
					writeResp(true, 200, map[string]any{"revoked": true}, "")
				case "join":
					approved := true
					scope := pairclient.ScopeOperator
					writeResp(true, 200, map[string]any{
						"invite_id": "inv-1",
						"host_eid":  hostEID,
						"sas":       "123456",
						"approved":  &approved,
						"scope":     &scope,
					}, "")
				case "network.change":
					mu.Lock()
					notified = true
					mu.Unlock()
					writeResp(true, 200, map[string]any{"notified": true}, "")
				case "dial":
					up, derr := (&net.Dialer{}).DialContext(context.Background(), "tcp", backendAddr)
					if derr != nil {
						writeResp(false, 502, nil, derr.Error())
						return
					}
					defer func() { _ = up.Close() }()
					writeResp(true, 200, map[string]any{}, "")
					done := make(chan struct{})
					go func() {
						_, _ = io.Copy(up, br)
						close(done)
					}()
					_, _ = io.Copy(conn, up)
					<-done
				}
			}(c)
		}
	}()

	ctx := context.Background()
	client := pairclient.NewClient(pairclient.ClientConfig{
		SocketPath:     sockPath,
		StateDir:       stateDir,
		DefaultService: pairclient.ServiceOperator,
	})

	peers, err := client.ListPeers(ctx)
	if err != nil || len(peers) != 1 || peers[0].Scope != pairclient.ScopeOperator || peers[0].Label != "laptop" {
		t.Fatalf("unexpected ListPeers: %+v err=%v", peers, err)
	}

	offer, err := client.OpenPairing(ctx, pairclient.OpenPairingRequest{Scope: pairclient.ScopeOperator, TTLSecs: 300})
	if err != nil || offer.InviteID != "inv-1" {
		t.Fatalf("OpenPairing failed: %+v err=%v", offer, err)
	}

	// Wrong SAS fails with ErrPermissionDenied (403).
	if err := client.ConfirmPairing(ctx, pairclient.ConfirmPairingRequest{InviteID: "inv-1", PeerEID: peerEID, SAS: "000000"}); !errors.Is(err, pairclient.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied on bad SAS, got %v", err)
	}
	if err := client.ConfirmPairing(ctx, pairclient.ConfirmPairingRequest{InviteID: "inv-1", PeerEID: peerEID, SAS: "123456"}); err != nil {
		t.Fatalf("ConfirmPairing valid SAS failed: %v", err)
	}
	if err := client.RejectPairing(ctx, pairclient.RejectPairingRequest{InviteID: "inv-1", Reason: "test"}); err != nil {
		t.Fatalf("RejectPairing failed: %v", err)
	}
	if err := client.NotifyNetworkChange(ctx); err != nil {
		t.Fatalf("NotifyNetworkChange failed: %v", err)
	}
	jResp, err := client.Join(ctx, pairclient.JoinRequest{Invite: inviteStr, WaitForDecision: true})
	if err != nil || jResp.Approved == nil || !*jResp.Approved || jResp.SAS != "123456" {
		t.Fatalf("Join failed: %+v err=%v", jResp, err)
	}

	// DialContext via standard net/http.Transport splices cleanly without over-read.
	httpClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DialContext: client.DialContext},
	}
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+hostEID+"/api/v1/health", nil)
	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		t.Fatalf("HTTP over DialContext failed: %v", err)
	}
	body, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"/api/v1/health"`) {
		t.Fatalf("unexpected spliced HTTP response: status=%d body=%s", httpResp.StatusCode, string(body))
	}

	// HelperManager reuses live 0600 socket without spawning a binary in client mode (no Services).
	mgr := pairclient.NewHelperManager(pairclient.HelperConfig{
		BinaryPath: filepath.Join(dir, "does-not-exist"),
		SocketPath: sockPath,
		StateDir:   stateDir,
	})
	if !mgr.HasActivePeers() {
		t.Fatal("expected HasActivePeers=true for active trusted_peers.json")
	}
	reusedClient, eid, err := mgr.EnsureStarted(ctx)
	if err != nil || reusedClient == nil || eid != hostEID {
		t.Fatalf("expected HelperManager to reuse live socket, got eid=%q err=%v", eid, err)
	}
	_ = mgr.Close()

	// HelperManager with non-empty Services (server bridge mode) must NEVER adopt an unrelated running helper.
	srvMgr := pairclient.NewHelperManager(pairclient.HelperConfig{
		BinaryPath: filepath.Join(dir, "does-not-exist"),
		SocketPath: sockPath,
		StateDir:   stateDir,
		Services: []pairclient.ServiceRegistration{
			{Name: pairclient.ServiceWorker, Capability: pairclient.CapabilityWorkerSession, TargetAddr: "127.0.0.1:9999"},
		},
	})
	if _, _, err := srvMgr.EnsureStarted(ctx); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("expected server HelperManager to refuse adopting existing helper, got err=%v", err)
	}

	// KnownHost round-trip & placeholder relay URL detection.
	if err := pairclient.SaveKnownHost(stateDir, pairclient.KnownHost{
		HostEID:     hostEID,
		Label:       "ws-host",
		Scope:       pairclient.ScopeWorker,
		RelayURL:    "https://eu1.relay.example.com/",
		DirectAddrs: []string{"192.168.1.5:41000"},
	}); err != nil {
		t.Fatalf("SaveKnownHost failed: %v", err)
	}
	if kh, ok := pairclient.LookupKnownHost(stateDir, hostEID); !ok || kh.RelayURL != "https://eu1.relay.example.com/" || len(kh.DirectAddrs) != 1 {
		t.Fatalf("unexpected LookupKnownHost: %+v ok=%v", kh, ok)
	}
	if !pairclient.IsPlaceholderRelayURL("") || !pairclient.IsPlaceholderRelayURL("https://localhost/") || pairclient.IsPlaceholderRelayURL("https://localhost:40801/") || pairclient.IsPlaceholderRelayURL("https://eu1.relay.example.com/") {
		t.Fatal("IsPlaceholderRelayURL classification mismatch")
	}

	if err := client.RevokePeer(ctx, peerEID); err != nil {
		t.Fatalf("RevokePeer failed: %v", err)
	}
	mu.Lock()
	if !rejected || !revoked || !notified {
		t.Fatalf("expected rejected=%v revoked=%v notified=%v all true", rejected, revoked, notified)
	}
	mu.Unlock()

	// Missing binary + missing socket degrades cleanly to ErrNotSupported.
	absentMgr := pairclient.NewHelperManager(pairclient.HelperConfig{
		BinaryPath: filepath.Join(dir, "missing-helper"),
		SocketPath: filepath.Join(dir, "absent.sock"),
		StateDir:   filepath.Join(dir, "empty-state"),
	})
	if absentMgr.HasActivePeers() {
		t.Fatal("expected HasActivePeers=false on empty state dir")
	}
	if _, _, err := absentMgr.EnsureStarted(ctx); !errors.Is(err, pairclient.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported for missing helper binary, got %v", err)
	}

	// N1: A live listener whose Status hangs/times out must NEVER have its socket unlinked!
	busySock := filepath.Join(dir, "busy.sock")
	busyLn, err := (&net.ListenConfig{}).Listen(ctx, "unix", busySock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(busySock, 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busyLn.Close() }()
	go func() {
		for {
			c, aerr := busyLn.Accept()
			if aerr != nil {
				return
			}
			// Keep connection open without replying to simulate a helper blocked on relay connect.
			defer func() { _ = c.Close() }()
		}
	}()
	shortCtx, shortCancel := context.WithTimeout(ctx, 150*time.Millisecond)
	busyMgr := pairclient.NewHelperManager(pairclient.HelperConfig{
		BinaryPath: filepath.Join(dir, "missing-helper"),
		SocketPath: busySock,
		StateDir:   stateDir,
	})
	if _, _, err := busyMgr.EnsureStarted(shortCtx); err == nil {
		shortCancel()
		t.Fatal("expected timeout/error on unresponsive busy helper")
	}
	shortCancel()
	if _, statErr := os.Lstat(busySock); statErr != nil {
		t.Fatalf("busy live socket must NOT be deleted on timeout/cancel: %v", statErr)
	}

	// N2: An adopted helper whose socket dies uncleanly (ECONNREFUSED with socket file left on disk)
	// must NOT stay cached as alive; EnsureStarted must detect death, clean stale file, and try respawn.
	deadSock := filepath.Join(dir, "adopted.sock")
	uln, err := (&net.ListenConfig{}).Listen(ctx, "unix", deadSock)
	if err != nil {
		t.Fatal(err)
	}
	uln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := os.Chmod(deadSock, 0o600); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, aerr := uln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				_, _ = br.ReadBytes('\n')
				_, _ = conn.Write([]byte(`{"ok":true,"status":200,"result":{"endpoint_id":"` + hostEID + `","endpoint_online":false,"policy_enabled":true,"active_peers":[],"pending_invites":[]}}` + "\n"))
			}(c)
		}
	}()
	adoptMgr := pairclient.NewHelperManager(pairclient.HelperConfig{
		BinaryPath: filepath.Join(dir, "missing-helper"),
		SocketPath: deadSock,
		StateDir:   stateDir,
	})
	if _, eid, err := adoptMgr.EnsureStarted(ctx); err != nil || eid != hostEID {
		t.Fatalf("adopt failed: eid=%q err=%v", eid, err)
	}
	_ = uln.Close() // Leaves stale socket file on disk -> ECONNREFUSED!
	if _, _, err := adoptMgr.EnsureStarted(ctx); !errors.Is(err, pairclient.ErrNotSupported) {
		t.Fatalf("expected dead adopted helper to trigger respawn (ErrNotSupported for missing bin), got %v", err)
	}
	if _, statErr := os.Lstat(deadSock); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected stale ECONNREFUSED socket to be cleaned up, statErr=%v", statErr)
	}
}

func TestSupervisorRoutePriorityMakeBeforeBreakAndCursor(t *testing.T) {
	t.Parallel()
	cfg := pairclient.DefaultSupervisorConfig()
	cfg.UpgradeProbeInterval = 10 * time.Second
	sup := pairclient.NewSupervisor(cfg)

	if sup.State() != pairclient.StateIdle {
		t.Fatalf("expected initial StateIdle, got %v", sup.State())
	}

	// Start probes in native priority order: tailscale -> lan -> direct_udp -> pair_relay -> fallback.
	t0 := time.Unix(1000, 0).UTC()
	actions := sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventStart, Now: t0})
	if len(actions) != 1 || actions[0].Kind != pairclient.ActionProbeRoutes {
		t.Fatalf("expected ActionProbeRoutes on start, got %+v", actions)
	}
	wantOrder := []pairclient.RouteKind{
		pairclient.RouteTailscale,
		pairclient.RouteLanDirect,
		pairclient.RouteDirectUDP,
		pairclient.RoutePairRelay,
		pairclient.RouteFallback,
	}
	if len(actions[0].Routes) != len(wantOrder) {
		t.Fatalf("unexpected probe route count: %+v", actions[0].Routes)
	}
	for i, w := range wantOrder {
		if actions[0].Routes[i] != w {
			t.Fatalf("route[%d]=%s, want %s", i, actions[0].Routes[i], w)
		}
	}

	// Connect initially via PairRelay.
	actions = sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventProbeResult, Route: pairclient.RoutePairRelay, Reachable: true})
	if len(actions) != 1 || actions[0].Kind != pairclient.ActionConnect || actions[0].Route != pairclient.RoutePairRelay {
		t.Fatalf("expected connect on pair_relay, got %+v", actions)
	}
	sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventConnected, Route: pairclient.RoutePairRelay, Now: t0})
	active, ok := sup.ActiveRoute()
	if !ok || active != pairclient.RoutePairRelay || sup.State() != pairclient.StateConnected {
		t.Fatalf("expected connected on pair_relay, got state=%v active=%v ok=%v", sup.State(), active, ok)
	}

	// Advance (seq, eventLogId) replay cursor and preserve across upgrades/reconnects.
	sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventFrameReceived, Seq: 41, EventLogID: "log-a"})
	sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventFrameReceived, Seq: 42, EventLogID: "log-a"})
	sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventFrameReceived, Seq: 30, EventLogID: "log-a"}) // duplicate/stale ignored
	if cur := sup.Cursor(); cur.Seq != 42 || cur.EventLogID != "log-a" {
		t.Fatalf("unexpected cursor: %+v", cur)
	}

	// Periodic tick probes strictly better routes for make-before-break upgrade.
	actions = sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventTick, Now: t0.Add(15 * time.Second)})
	if len(actions) != 1 || actions[0].Kind != pairclient.ActionProbeRoutes || actions[0].Routes[0] != pairclient.RouteTailscale {
		t.Fatalf("expected better-route upgrade probe, got %+v", actions)
	}

	// Standby Tailscale probe succeeds -> EstablishStandby with preserved cursor, active untouched.
	actions = sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventProbeResult, Route: pairclient.RouteTailscale, Reachable: true})
	if len(actions) != 1 || actions[0].Kind != pairclient.ActionEstablishStandby || actions[0].Cursor.Seq != 42 {
		t.Fatalf("expected EstablishStandby with seq=42, got %+v", actions)
	}
	if standby, has := sup.StandbyRoute(); !has || standby != pairclient.RouteTailscale {
		t.Fatalf("expected standby=tailscale, got %v %v", standby, has)
	}

	// Standby failure keeps active PairRelay intact.
	sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventStandbyFailed, Route: pairclient.RouteTailscale})
	if activeNow, okNow := sup.ActiveRoute(); !okNow || activeNow != pairclient.RoutePairRelay {
		t.Fatalf("expected active route preserved after standby fail, got %v %v", activeNow, okNow)
	}

	// Next LAN probe succeeds and promotes make-before-break.
	sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventProbeResult, Route: pairclient.RouteLanDirect, Reachable: true})
	actions = sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventStandbyReady, Route: pairclient.RouteLanDirect})
	if len(actions) != 1 || actions[0].Kind != pairclient.ActionPromoteStandby || actions[0].FromRoute != pairclient.RoutePairRelay || actions[0].Route != pairclient.RouteLanDirect {
		t.Fatalf("expected PromoteStandby pair_relay->lan_direct, got %+v", actions)
	}

	// Suspend disconnects cleanly; Wake probes last-working-route (LanDirect) first!
	actions = sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventSystemSuspend})
	if len(actions) != 1 || actions[0].Kind != pairclient.ActionDisconnect || sup.State() != pairclient.StateSuspended {
		t.Fatalf("expected disconnect on suspend, got %+v state=%v", actions, sup.State())
	}
	actions = sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventSystemWake, Now: t0.Add(60 * time.Second)})
	if len(actions) != 1 || actions[0].Kind != pairclient.ActionProbeRoutes || actions[0].Routes[0] != pairclient.RouteLanDirect {
		t.Fatalf("expected wake to probe last-working-route lan_direct first, got %+v", actions)
	}

	// Reconnect preserves cursor and detects event_log_id rotation cleanly.
	actions = sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventProbeResult, Route: pairclient.RouteLanDirect, Reachable: true})
	if len(actions) != 1 || actions[0].Kind != pairclient.ActionConnect || actions[0].Cursor.Seq != 42 || actions[0].Cursor.EventLogID != "log-a" {
		t.Fatalf("expected reconnect with preserved cursor, got %+v", actions)
	}
	actions = sup.Step(pairclient.SupervisorEvent{Kind: pairclient.EventFrameReceived, Seq: 1, EventLogID: "log-b"})
	if len(actions) != 1 || actions[0].Kind != pairclient.ActionCursorLogRotated || actions[0].PreviousEventLogID != "log-a" || actions[0].NewEventLogID != "log-b" {
		t.Fatalf("expected ActionCursorLogRotated, got %+v", actions)
	}
	if cur := sup.Cursor(); cur.Seq != 1 || cur.EventLogID != "log-b" {
		t.Fatalf("expected rotated cursor (1, log-b), got %+v", cur)
	}
}

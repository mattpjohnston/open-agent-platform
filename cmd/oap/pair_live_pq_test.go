package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/pairclient"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

// TestLiveEndToEndPostQuantumPairingAndWorkerJob executes a full real post-quantum pairing &
// worker job run using live `pair-net-helper` (oap-net-pair) and `pair-relay` (strict X25519MLKEM768
// + iroh-relay-v3 + rat_v1 tokens). Skips cleanly in CI when OAP_LIVE_PAIR_HELPER/OAP_LIVE_PAIR_RELAY
// are unset.
func TestLiveEndToEndPostQuantumPairingAndWorkerJob(t *testing.T) {
	helperBin := strings.TrimSpace(os.Getenv("OAP_LIVE_PAIR_HELPER"))
	relayBin := strings.TrimSpace(os.Getenv("OAP_LIVE_PAIR_RELAY"))
	if helperBin == "" || relayBin == "" {
		t.Skip("skipping live PQ pairing test (set OAP_LIVE_PAIR_HELPER and OAP_LIVE_PAIR_RELAY to execute)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	tmp := shortPairTestDir(t)
	policyPath := filepath.Join(tmp, "device-policy.jsonc")
	if err := os.WriteFile(policyPath, []byte(`{"remote_pairing_enabled": true}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Start real control.Server + scope-isolated PairBridge.
	srvStateDir := filepath.Join(tmp, "server-state")
	st, err := store.OpenSQLite(srvStateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opToken := synthCLIToken(t, "oapliveop_", 20)
	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       opToken,
		WorkerAuthToken: synthCLIToken(t, "oaplivewk_", 20),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer func() {
		shutCtx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer scancel()
		_ = srv.Shutdown(shutCtx)
		ts.Close()
	}()

	bridge, err := control.StartPairBridge(ctx, srv, control.PairBridgeConfig{
		BridgeDir:         filepath.Join(tmp, "bridge"),
		PolicyPath:        policyPath,
		EnableLoopbackTCP: true,
	})
	if err != nil {
		t.Fatalf("StartPairBridge failed: %v", err)
	}
	defer func() {
		shutCtx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer scancel()
		_ = bridge.Shutdown(shutCtx)
	}()

	// 2. Spawn REAL pair-relay (strict X25519MLKEM768 + iroh-relay-v3 + Ed25519 rat_v1).
	signerPub, signerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDerPath := filepath.Join(tmp, "relay.der")
	relayReady := startLiveRelayProcess(t, ctx, tmp, relayBin, certDerPath, "livekid:"+hex.EncodeToString(signerPub))
	relayURL := relayReady["relay_url"]
	if relayURL == "" {
		t.Fatalf("pair-relay missing relay_url: %+v", relayReady)
	}

	// 3. Pre-generate deterministic 0600 Ed25519 identities for host & worker helpers so we can
	// mint exact rat_v1 relay tokens bound to each EndpointId.
	hostPairState := filepath.Join(srvStateDir, "pair")
	workerRootState := filepath.Join(tmp, "worker-state")
	workerPairState := filepath.Join(workerRootState, "pair")
	hostEID := writeLivePairIdentity(t, hostPairState)
	workerEID := writeLivePairIdentity(t, workerPairState)

	exp := uint64(time.Now().Add(15 * time.Minute).Unix())
	hostToken := mintLiveRatV1(t, "livekid", signerPriv, hostEID, "local", exp)
	workerToken := mintLiveRatV1(t, "livekid", signerPriv, workerEID, "local", exp)

	hostSock := filepath.Join(hostPairState, "helper.sock")
	workerSock := filepath.Join(workerPairState, "helper.sock")

	// 4. Spawn REAL HOST pair-net-helper (--relay-only!) via pairclient.HelperManager wired to PairBridge.
	hostMgr := pairclient.NewHelperManager(pairclient.HelperConfig{
		BinaryPath:     helperBin,
		SocketPath:     hostSock,
		StateDir:       hostPairState,
		PolicyPath:     policyPath,
		RelayURL:       relayURL,
		RelayAuthToken: hostToken,
		RelayCACertDER: certDerPath,
		RelayOnly:      true,
		Services:       bridge.ServiceRegistrations(),
	})
	hostClient, gotHostEID, err := hostMgr.EnsureStarted(ctx)
	if err != nil {
		t.Fatalf("start host pair-net-helper via HelperManager: %v", err)
	}
	defer func() { _ = hostMgr.Close() }()
	if gotHostEID != hostEID {
		t.Fatalf("host EID mismatch: got %q want %q", gotHostEID, hostEID)
	}

	// 5. Spawn REAL WORKER pair-net-helper (--relay-only!) via pairclient.HelperManager.
	workerMgr := pairclient.NewHelperManager(pairclient.HelperConfig{
		BinaryPath:     helperBin,
		SocketPath:     workerSock,
		StateDir:       workerPairState,
		PolicyPath:     policyPath,
		RelayURL:       relayURL,
		RelayAuthToken: workerToken,
		RelayCACertDER: certDerPath,
		RelayOnly:      true,
		DefaultService: pairclient.ServiceWorker,
	})
	workerClient, gotWorkerEID, err := workerMgr.EnsureStarted(ctx)
	if err != nil {
		t.Fatalf("start worker pair-net-helper via HelperManager: %v", err)
	}
	defer func() { _ = workerMgr.Close() }()
	if gotWorkerEID != workerEID {
		t.Fatalf("worker EID mismatch: got %q want %q", gotWorkerEID, workerEID)
	}

	// 6. Verify BOTH helpers remain offline (zero outbound connections) while idle!
	if idleHost, err := hostClient.Status(ctx); err != nil || idleHost.EndpointOnline {
		t.Fatalf("host helper must be offline while idle: st=%+v err=%v", idleHost, err)
	}
	if idleWrk, err := workerClient.Status(ctx); err != nil || idleWrk.EndpointOnline {
		t.Fatalf("worker helper must be offline while idle: st=%+v err=%v", idleWrk, err)
	}

	// 7. Create a real OapWorker invite via CLI `oap worker invite`.
	var invOut, invErr bytes.Buffer
	if code := run([]string{
		"--json", "worker", "invite",
		"--name", "live-pq-worker",
		"--ttl", "1h",
		"--state-dir", srvStateDir,
		"--pair-sock", hostSock,
		"--policy-path", policyPath,
	}, &invOut, &invErr); code != 0 {
		t.Fatalf("oap worker invite failed (code=%d): %s", code, invErr.String())
	}
	var invJSON struct {
		InviteID string `json:"invite_id"`
		Invite   string `json:"invite"`
		Scope    string `json:"scope"`
	}
	if err := json.Unmarshal(invOut.Bytes(), &invJSON); err != nil {
		t.Fatalf("decode invite json: %v (%s)", err, invOut.String())
	}
	if invJSON.Scope != pairclient.ScopeWorker || !strings.HasPrefix(invJSON.Invite, "pair-invite/1:") {
		t.Fatalf("unexpected live worker invite: %+v", invJSON)
	}

	// 8. Run REAL `oap worker join <pair-invite/1:...>` against the real worker pair-net-helper
	// and capture stdout to verify the joiner displays the exact 6-digit TLS EKM SAS BEFORE host approval!
	repoDir := initCLITestGitRepo(t, map[string]string{"pq.txt": "before\n"})
	workRoot := filepath.Join(tmp, "worker-sandboxes")
	joinOutR, joinOutW := io.Pipe()
	joinCtx, joinCancel := context.WithCancel(ctx)
	joinDone := make(chan error, 1)
	go func() {
		defer func() { _ = joinOutW.Close() }()
		cmd := newRootCmd(joinOutW, io.Discard)
		cmd.SetArgs([]string{
			"worker", "join", invJSON.Invite,
			"--id", "worker-live-pq",
			"--runner", "direct",
			"--allow-any-repo",
			"--work-root", workRoot,
			"--heartbeat-interval", "2s",
			"--drain-timeout", "2s",
			"--state-dir", workerRootState,
			"--pair-sock", workerSock,
			"--policy-path", policyPath,
		})
		joinDone <- cmd.ExecuteContext(joinCtx)
	}()
	defer func() {
		joinCancel()
		_ = joinOutR.Close()
		if jerr := <-joinDone; jerr != nil && !errors.Is(jerr, context.Canceled) {
			t.Errorf("live worker join exit error: %v", jerr)
		}
	}()

	workerSASCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(joinOutR)
		for sc.Scan() {
			line := sc.Text()
			if after, ok := strings.CutPrefix(strings.TrimSpace(line), "6-digit TLS EKM SAS:"); ok {
				workerSASCh <- strings.ReplaceAll(strings.TrimSpace(after), " ", "")
				// Keep draining stdout so worker never blocks on write.
				_, _ = io.Copy(io.Discard, joinOutR)
				return
			}
		}
	}()

	// 9. Verify the joiner displays its 6-digit SAS BEFORE host approval AND it matches host `oap pair status`!
	var workerDisplayedSAS string
	select {
	case workerDisplayedSAS = <-workerSASCh:
	case <-time.After(20 * time.Second):
		t.Fatal("timed out waiting for worker join to display 6-digit TLS EKM SAS before host approval")
	}

	var pendingSAS string
	sasDeadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(sasDeadline) {
		var stOut, stErr bytes.Buffer
		if code := run([]string{
			"--json", "pair", "status",
			"--state-dir", srvStateDir,
			"--pair-sock", hostSock,
			"--policy-path", policyPath,
		}, &stOut, &stErr); code == 0 {
			var stResp struct {
				PendingInvites []pairclient.PendingInvite `json:"pending_invites"`
			}
			if json.Unmarshal(stOut.Bytes(), &stResp) == nil {
				for _, inv := range stResp.PendingInvites {
					if inv.InviteID == invJSON.InviteID && inv.ReservedBy != nil && inv.PendingSAS != nil {
						if *inv.ReservedBy != workerEID {
							t.Fatalf("unexpected reserved_by %q, want %q", *inv.ReservedBy, workerEID)
						}
						pendingSAS = *inv.PendingSAS
						break
					}
				}
			}
		}
		if pendingSAS != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if pendingSAS == "" {
		t.Fatal("timed out waiting for live 6-digit TLS EKM SAS reservation over pair-relay")
	}
	if workerDisplayedSAS != pendingSAS {
		t.Fatalf("SAS mismatch between worker display (%q) and host status (%q)", workerDisplayedSAS, pendingSAS)
	}

	// 10. Verify remote HTTP POST /api/v1/pairing/confirm returns HTTP 403 even with operator token!
	remReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/pairing/confirm", strings.NewReader(`{}`))
	remReq.Header.Set("Authorization", "Bearer "+opToken)
	remResp, err := ts.Client().Do(remReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = remResp.Body.Close()
	if remResp.StatusCode != http.StatusForbidden {
		t.Fatalf("remote POST /api/v1/pairing/confirm returned %d, want 403", remResp.StatusCode)
	}

	// 11. Confirm locally over UDS via `oap pair confirm <worker-eid> --sas <sas> --json`!
	var confOut, confErr bytes.Buffer
	if code := run([]string{
		"--json", "pair", "confirm", workerEID,
		"--sas", pendingSAS,
		"--state-dir", srvStateDir,
		"--pair-sock", hostSock,
		"--policy-path", policyPath,
	}, &confOut, &confErr); code != 0 {
		t.Fatalf("oap pair confirm failed (code=%d): %s", code, confErr.String())
	}

	// 12. Wait for the live PQ paired worker to register online via /api/v1/workers!
	onlineDeadline := time.Now().Add(20 * time.Second)
	workerOnline := false
	for time.Now().Before(onlineDeadline) {
		var workers []domain.WorkerInfo
		if err := doControlRequest(ctx, ts.URL, opToken, http.MethodGet, "/api/v1/workers", nil, &workers); err == nil {
			for _, w := range workers {
				if w.ID == "worker-live-pq" {
					workerOnline = true
					break
				}
			}
		}
		if workerOnline {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !workerOnline {
		t.Fatal("timed out waiting for live PQ paired worker to connect over X25519MLKEM768 iroh tunnel")
	}

	// 13. Prove scope enforcement over the live PQ tunnel:
	// (a) OapWorker cannot dial oap-operator or oap-viewer (403 denied by host pair-net-helper).
	for _, forbiddenSvc := range []string{pairclient.ServiceOperator, pairclient.ServiceViewer} {
		conn, derr := workerClient.DialContext(ctx, "tcp", "pair://"+hostEID+"/"+forbiddenSvc)
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(derr, pairclient.ErrPermissionDenied) {
			t.Fatalf("expected 403 ErrPermissionDenied dialing %s as oap_worker, got %v", forbiddenSvc, derr)
		}
	}
	// (b) Even over the authorized oap-worker tunnel, HTTP GET /api/v1/runs is rejected with 403 by PairBridge!
	workerHTTP := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{DialContext: workerClient.DialContext},
	}
	badAPIReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+hostEID+"/api/v1/runs", nil)
	badAPIResp, err := workerHTTP.Do(badAPIReq)
	if err != nil {
		t.Fatalf("HTTP probe over live oap-worker PQ tunnel failed: %v", err)
	}
	_ = badAPIResp.Body.Close()
	if badAPIResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /api/v1/runs over live oap-worker PQ tunnel, got %d", badAPIResp.StatusCode)
	}

	// 14. Execute a REAL end-to-end job over the live post-quantum encrypted iroh 1.7 tunnel!
	var createRes struct {
		Run domain.Run `json:"run"`
	}
	if err := doControlRequest(ctx, ts.URL, opToken, http.MethodPost, "/api/v1/runs", map[string]any{
		"repos":   []string{repoDir},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"sh", "-c", "printf 'pq-x25519mlkem768-ok\\n' >> pq.txt"},
	}, &createRes); err != nil {
		t.Fatalf("create live PQ run failed: %v", err)
	}

	jobDeadline := time.Now().Add(30 * time.Second)
	succeeded := false
	for time.Now().Before(jobDeadline) {
		var r domain.Run
		if err := doControlRequest(ctx, ts.URL, opToken, http.MethodGet, "/api/v1/runs/"+createRes.Run.ID, nil, &r); err == nil && r.Status.IsTerminal() {
			if r.Status != domain.RunStatusSucceeded {
				t.Fatalf("live PQ job failed: status=%s summary=%q", r.Status, r.Summary)
			}
			succeeded = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !succeeded {
		t.Fatal("timed out waiting for live PQ job completion")
	}

	diffReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/runs/"+createRes.Run.ID+"/diff", nil)
	diffReq.Header.Set("Authorization", "Bearer "+opToken)
	diffResp, err := ts.Client().Do(diffReq)
	if err != nil {
		t.Fatalf("fetch live PQ diff failed: %v", err)
	}
	diffBody, _ := io.ReadAll(diffResp.Body)
	_ = diffResp.Body.Close()
	if diffResp.StatusCode != http.StatusOK || !strings.Contains(string(diffBody), "+pq-x25519mlkem768-ok") {
		t.Fatalf("unexpected live PQ diff: status=%d diff=%s", diffResp.StatusCode, string(diffBody))
	}

	// 15. Revoke worker locally via `oap pair revoke` and prove subsequent PQ dials fail closed with 403!
	var revOut, revErr bytes.Buffer
	if code := run([]string{
		"--json", "pair", "revoke", workerEID,
		"--state-dir", srvStateDir,
		"--pair-sock", hostSock,
		"--policy-path", policyPath,
	}, &revOut, &revErr); code != 0 {
		t.Fatalf("oap pair revoke failed (code=%d): %s", code, revErr.String())
	}
	revConn, revDialErr := workerClient.DialContext(ctx, "tcp", "pair://"+hostEID+"/"+pairclient.ServiceWorker)
	if revConn != nil {
		_ = revConn.Close()
	}
	if revDialErr == nil {
		t.Fatal("expected revoked worker PQ tunnel dial to fail closed")
	}

	t.Logf("LIVE PQ E2E PASSED: host=%s worker=%s sas=%s run=%s relay=%s", hostEID[:12], workerEID[:12], pendingSAS, createRes.Run.ID, relayURL)
}

func startLiveRelayProcess(t *testing.T, ctx context.Context, tmpDir, relayBin, certDerPath, tokenKey string) map[string]string {
	t.Helper()
	info, err := os.Stat(relayBin)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
		t.Fatalf("OAP_LIVE_PAIR_RELAY %q is not an executable file: %v", relayBin, err)
	}
	relayLink := filepath.Join(tmpDir, "pair-relay-bin")
	if err := os.Symlink(relayBin, relayLink); err != nil {
		t.Fatalf("symlink pair-relay: %v", err)
	}
	cmd := exec.CommandContext(
		ctx,
		relayLink,
		"--dev-localhost",
		"--dev-cert-out", certDerPath,
		"--region", "local",
		"--token-key", tokenKey,
		"--print-ready-json",
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatalf("start pair-relay: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})

	lineCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		br := bufio.NewReader(stdout)
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			errCh <- rerr
			return
		}
		go func() { _, _ = io.Copy(io.Discard, br) }()
		lineCh <- line
	}()

	select {
	case line := <-lineCh:
		var out map[string]string
		if err := json.Unmarshal([]byte(line), &out); err != nil {
			t.Fatalf("parse ready json %q from pair-relay: %v", line, err)
		}
		return out
	case rerr := <-errCh:
		t.Fatalf("pair-relay exited before ready: %v", rerr)
	case <-time.After(20 * time.Second):
		t.Fatal("timed out waiting for pair-relay ready banner")
	}
	return nil
}

func writeLivePairIdentity(t *testing.T, stateDir string) string {
	t.Helper()
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(stateDir, "identity.key")
	if err := os.WriteFile(keyPath, []byte("pair-ed25519-v1:"+hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(pub)
}

func mintLiveRatV1(t *testing.T, kid string, priv ed25519.PrivateKey, eidHex, region string, exp uint64) string {
	t.Helper()
	claims := map[string]any{
		"v":    1,
		"kid":  kid,
		"eid":  eidHex,
		"rgn":  region,
		"exp":  exp,
		"tier": "bootstrap",
		"kbps": 512,
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := "rat_v1." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

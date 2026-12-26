package control_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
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
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/pairclient"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func randomBridgeToken(t *testing.T, prefix string) string {
	t.Helper()
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return prefix + hex.EncodeToString(b[:])
}

func TestRemotePairingEndpointsReturn403AndHeadersUntrusted(t *testing.T) {
	t.Parallel()
	st, err := control.OpenTestSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opToken := randomBridgeToken(t, "oapop_")
	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       opToken,
		WorkerAuthToken: randomBridgeToken(t, "oapwrk_"),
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

	// Even with a valid operator bearer token, remote HTTP pairing endpoints MUST fail closed with 403.
	pairingPaths := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/pairing/open"},
		{http.MethodPost, "/api/v1/pairing/confirm"},
		{http.MethodPost, "/api/v1/pairing/reject"},
		{http.MethodPost, "/api/v1/pairing/revoke"},
		{http.MethodGet, "/api/v1/pairing/status"},
		{http.MethodPost, "/api/v1/pairing"},
	}
	for _, tc := range pairingPaths {
		req, err := http.NewRequestWithContext(context.Background(), tc.method, ts.URL+tc.path, strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+opToken)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s with operator bearer returned %d, want 403", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Forged X-OAP-Pair-* headers on the main TCP listener must NEVER grant access.
	forgedReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/runs", nil)
	forgedReq.Header.Set("X-OAP-Pair-Scope", pairclient.ScopeOperator)
	forgedReq.Header.Set("X-OAP-Peer-EID", strings.Repeat("aa", 32))
	forgedResp, err := ts.Client().Do(forgedReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = forgedResp.Body.Close()
	if forgedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("forged pair header on TCP returned %d, want 401", forgedResp.StatusCode)
	}
}

func unixHTTPClient(sockPath string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func shortUDSTempDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "oap-pb-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func TestPairBridgeUDSScopeIsolationAndPolicyFailClosed(t *testing.T) {
	t.Parallel()
	dir := shortUDSTempDir(t)
	st, err := store.OpenSQLite(filepath.Join(dir, "state"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	policyPath := filepath.Join(dir, "device-policy.jsonc")
	if err := os.WriteFile(policyPath, []byte(`{"remote_pairing_enabled": true}`), 0o644); err != nil {
		t.Fatal(err)
	}

	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       randomBridgeToken(t, "oapop_"),
		WorkerAuthToken: randomBridgeToken(t, "oapwrk_"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	ctx := context.Background()
	bridge, err := control.StartPairBridge(ctx, srv, control.PairBridgeConfig{
		BridgeDir:         filepath.Join(dir, "bridge"),
		PolicyPath:        policyPath,
		EnableLoopbackTCP: true,
	})
	if err != nil {
		t.Fatalf("StartPairBridge failed: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = bridge.Shutdown(shutCtx)
	}()

	if regs := bridge.ServiceRegistrations(); len(regs) != 3 {
		t.Fatalf("expected 3 service registrations, got %+v", regs)
	}

	viewerClient := unixHTTPClient(bridge.SocketPath(control.PairScopeViewer))
	operatorClient := unixHTTPClient(bridge.SocketPath(control.PairScopeOperator))
	workerClient := unixHTTPClient(bridge.SocketPath(control.PairScopeWorker))

	doReq := func(c *http.Client, method, path, body string) int {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, rerr := http.NewRequestWithContext(ctx, method, "http://oap-bridge"+path, rdr)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, derr := c.Do(req)
		if derr != nil {
			t.Fatalf("%s %s failed: %v", method, path, derr)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// OapViewer: read-only allowed; mutations, /ws/worker, /metrics, and /api/v1/pairing/* return 403.
	if code := doReq(viewerClient, http.MethodGet, "/api/v1/health", ""); code != http.StatusOK {
		t.Fatalf("viewer GET /api/v1/health = %d, want 200", code)
	}
	if code := doReq(viewerClient, http.MethodGet, "/api/v1/runs", ""); code != http.StatusOK {
		t.Fatalf("viewer GET /api/v1/runs = %d, want 200", code)
	}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/runs", `{"repos":["org/r"],"mode":"craft","harness":"exec","command":["true"]}`},
		{http.MethodPost, "/api/v1/gates/g1/approve", `{"actor":"v","note":"no"}`},
		{http.MethodPost, "/api/v1/workers/w1/drain", `{}`},
		{http.MethodPost, "/api/v1/pairing/confirm", `{}`},
		{http.MethodGet, "/ws/worker", ""},
		{http.MethodGet, "/metrics", ""},
	} {
		if code := doReq(viewerClient, tc.method, tc.path, tc.body); code != http.StatusForbidden {
			t.Fatalf("viewer %s %s = %d, want 403", tc.method, tc.path, code)
		}
	}

	// OapOperator: reads & operator mutations allowed; /api/v1/pairing/*, /ws/worker, /metrics return 403.
	if code := doReq(operatorClient, http.MethodPost, "/api/v1/runs", `{"repos":["org/r"],"mode":"craft","harness":"exec","command":["true"]}`); code != http.StatusCreated {
		t.Fatalf("operator POST /api/v1/runs = %d, want 201", code)
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/pairing/open"},
		{http.MethodPost, "/api/v1/pairing/confirm"},
		{http.MethodGet, "/ws/worker"},
		{http.MethodGet, "/metrics"},
	} {
		if code := doReq(operatorClient, tc.method, tc.path, `{}`); code != http.StatusForbidden {
			t.Fatalf("operator %s %s = %d, want 403", tc.method, tc.path, code)
		}
	}

	// OapWorker: all HTTP API/pairing/metrics routes return 403.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/health"},
		{http.MethodGet, "/api/v1/runs"},
		{http.MethodPost, "/api/v1/runs"},
		{http.MethodPost, "/api/v1/pairing/confirm"},
		{http.MethodGet, "/metrics"},
	} {
		if code := doReq(workerClient, tc.method, tc.path, ""); code != http.StatusForbidden {
			t.Fatalf("worker %s %s = %d, want 403", tc.method, tc.path, code)
		}
	}

	// OapOperator: cross-origin browser headers (CSRF / DNS rebinding) are rejected with 403.
	csrfReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oap-bridge/api/v1/runs", strings.NewReader(`{"repos":["org/r"],"mode":"craft","harness":"exec","command":["true"]}`))
	csrfReq.Header.Set("Content-Type", "application/json")
	csrfReq.Header.Set("Origin", "https://evil.example")
	csrfResp, err := operatorClient.Do(csrfReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted Origin on PairBridge, got %d", csrfResp.StatusCode)
	}

	secSiteReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://oap-bridge/api/v1/runs", nil)
	secSiteReq.Header.Set("Sec-Fetch-Site", "cross-site")
	secSiteResp, err := operatorClient.Do(secSiteReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = secSiteResp.Body.Close()
	if secSiteResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site: cross-site on PairBridge, got %d", secSiteResp.StatusCode)
	}

	// DNS rebinding attack: Host and Origin both match evil.example:<port> with Sec-Fetch-Site: same-origin -> MUST return 403!
	rebindReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://evil.example:43210/api/v1/runs", strings.NewReader(`{"repos":["org/r"],"mode":"craft","harness":"exec","command":["true"]}`))
	rebindReq.Host = "evil.example:43210"
	rebindReq.Header.Set("Content-Type", "application/json")
	rebindReq.Header.Set("Origin", "http://evil.example:43210")
	rebindReq.Header.Set("Sec-Fetch-Site", "same-origin")
	rebindResp, err := operatorClient.Do(rebindReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = rebindResp.Body.Close()
	if rebindResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for DNS rebinding Host+Origin=evil.example on PairBridge, got %d", rebindResp.StatusCode)
	}

	// Valid 64-char hex EndpointId Host header (used by pairclient.DialContext) is allowed.
	eidReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+strings.Repeat("ab", 32)+"/api/v1/health", nil)
	eidResp, err := viewerClient.Do(eidReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = eidResp.Body.Close()
	if eidResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for 64-hex EndpointId Host header, got %d", eidResp.StatusCode)
	}

	// Same-UID loopback TCP listener works for our own process.
	var viewerTCPAddr string
	for _, reg := range bridge.ServiceRegistrations() {
		if reg.Name == pairclient.ServiceViewer {
			viewerTCPAddr = reg.TargetAddr
		}
	}
	if viewerTCPAddr == "" {
		t.Fatal("missing loopback TCP viewer registration")
	}
	tcpReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+viewerTCPAddr+"/api/v1/health", nil)
	tcpResp, err := (&http.Client{Timeout: 5 * time.Second}).Do(tcpReq)
	if err != nil {
		t.Fatalf("same-UID loopback TCP viewer request failed: %v", err)
	}
	_ = tcpResp.Body.Close()
	if tcpResp.StatusCode != http.StatusOK {
		t.Fatalf("same-UID loopback TCP viewer GET /api/v1/health = %d, want 200", tcpResp.StatusCode)
	}

	// Fail-closed policy violation disables all paired bridge endpoints immediately.
	if err := os.WriteFile(policyPath, []byte(`{"remote_pairing_enabled": false}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := doReq(operatorClient, http.MethodGet, "/api/v1/runs", ""); code != http.StatusForbidden {
		t.Fatalf("operator GET after policy disable = %d, want 403", code)
	}
	if _, err := control.StartPairBridge(ctx, srv, control.PairBridgeConfig{PolicyPath: policyPath}); !errors.Is(err, pairclient.ErrPolicyDisabled) {
		t.Fatalf("expected ErrPolicyDisabled starting bridge under disabled policy, got %v", err)
	}
}

type blockingLeaseExecutor struct {
	startedCh chan struct{}
	releaseCh chan struct{}
	once      sync.Once
}

func (e *blockingLeaseExecutor) StartJob(_ context.Context, job control.QueuedJob) (control.JobExecution, error) {
	evCh := make(chan domain.Event, 4)
	doneCh := make(chan struct{})
	e.once.Do(func() { close(e.startedCh) })
	go func() {
		evCh <- domain.Event{
			ID:        "ev-paired-pre-drop",
			RunID:     job.RunID,
			Type:      "output.stdout",
			Timestamp: time.Now().UTC(),
			Summary:   "before-disconnect",
		}
		<-e.releaseCh
		evCh <- domain.Event{
			ID:        "ev-paired-post-resume",
			RunID:     job.RunID,
			Type:      "output.stdout",
			Timestamp: time.Now().UTC(),
			Summary:   "after-lease-resume",
		}
		close(evCh)
		close(doneCh)
	}()
	return &blockingLeaseExec{evCh: evCh, doneCh: doneCh}, nil
}

type blockingLeaseExec struct {
	evCh   chan domain.Event
	doneCh chan struct{}
}

func (b *blockingLeaseExec) Events() <-chan domain.Event                          { return b.evCh }
func (b *blockingLeaseExec) SendSteer(context.Context, domain.SteerMessage) error { return nil }
func (b *blockingLeaseExec) Wait() (int, string, []byte, error) {
	<-b.doneCh
	return 0, "resumed-ok", nil, nil
}

func TestPairedWorkerReconnectPreservesActiveLeaseResume(t *testing.T) {
	t.Parallel()
	dir := shortUDSTempDir(t)
	st, err := store.OpenSQLite(filepath.Join(dir, "state"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	srv, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        randomBridgeToken(t, "oapop_"),
		WorkerAuthToken:  randomBridgeToken(t, "oapwrk_"),
		WorkerLeaseGrace: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	ctx := context.Background()
	bridge, err := control.StartPairBridge(ctx, srv, control.PairBridgeConfig{
		BridgeDir: filepath.Join(dir, "bridge"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = bridge.Shutdown(shutCtx)
	}()

	// Fake UDS pair-net-helper that splices "oap-worker" into bridge.SocketPath(PairScopeWorker)
	// and lets the test forcibly cut the first tunnel connection to verify lease resume!
	fakeHelperSock := filepath.Join(dir, "fake-helper.sock")
	helperLn, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", fakeHelperSock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fakeHelperSock, 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = helperLn.Close() }()

	var (
		connMu    sync.Mutex
		firstConn net.Conn
		dialCount int
	)
	go func() {
		for {
			c, aerr := helperLn.Accept()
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
					Method string `json:"method"`
				}
				_ = json.Unmarshal(line, &req)
				switch req.Method {
				case "network.change":
					_, _ = conn.Write([]byte(`{"ok":true,"status":200,"result":{"notified":true}}` + "\n"))
				case "dial":
					up, derr := (&net.Dialer{}).DialContext(context.Background(), "unix", bridge.SocketPath(control.PairScopeWorker))
					if derr != nil {
						_, _ = conn.Write([]byte(`{"ok":false,"status":502,"error":"bridge unavailable"}` + "\n"))
						return
					}
					defer func() { _ = up.Close() }()
					connMu.Lock()
					dialCount++
					if dialCount == 1 {
						firstConn = conn
					}
					connMu.Unlock()
					_, _ = conn.Write([]byte(`{"ok":true,"status":200,"result":{}}` + "\n"))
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

	hostEID := strings.Repeat("55", 32)
	pClient := pairclient.NewClient(pairclient.ClientConfig{
		SocketPath:     fakeHelperSock,
		DefaultService: pairclient.ServiceWorker,
	})
	sup := pairclient.NewSupervisor(pairclient.DefaultSupervisorConfig())
	execStub := &blockingLeaseExecutor{
		startedCh: make(chan struct{}),
		releaseCh: make(chan struct{}),
	}

	worker, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-paired-resume",
		ServerURL:         "pair://" + hostEID + "/" + pairclient.ServiceWorker,
		MaxConcurrent:     1,
		HeartbeatInterval: time.Second,
		ReconnectDelay:    50 * time.Millisecond,
		PairClient:        pClient,
		Supervisor:        sup,
		Executor:          execStub,
	})
	if err != nil {
		t.Fatal(err)
	}

	wCtx, wCancel := context.WithCancel(ctx)
	wDone := make(chan error, 1)
	go func() { wDone <- worker.Start(wCtx) }()
	defer func() {
		wCancel()
		if werr := <-wDone; werr != nil && !errors.Is(werr, context.Canceled) {
			t.Errorf("paired worker exit error: %v", werr)
		}
	}()

	// Enqueue a Craft run via Operator UDS bridge.
	opClient := unixHTTPClient(bridge.SocketPath(control.PairScopeOperator))
	createReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://oap-bridge/api/v1/runs", bytes.NewBufferString(`{"repos":["org/r"],"mode":"craft","harness":"exec","command":["true"]}`))
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := opClient.Do(createReq)
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		Run domain.Run `json:"run"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&created)
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated || created.Run.ID == "" {
		t.Fatalf("failed to enqueue run: status=%d run=%+v", createResp.StatusCode, created.Run)
	}

	// Wait for the paired worker to start the job, then forcibly cut its first PQ tunnel!
	select {
	case <-execStub.startedCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for paired worker to start job")
	}

	// Wait briefly for job.start ack before dropping the first spliced tunnel.
	time.Sleep(150 * time.Millisecond)
	connMu.Lock()
	if firstConn != nil {
		_ = firstConn.Close()
	}
	connMu.Unlock()

	// Wait for worker to reconnect (dialCount >= 2) and resume lease, then release job completion.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		connMu.Lock()
		n := dialCount
		connMu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	connMu.Lock()
	if dialCount < 2 {
		connMu.Unlock()
		t.Fatalf("expected paired worker to reconnect after tunnel drop, dialCount=%d", dialCount)
	}
	connMu.Unlock()

	close(execStub.releaseCh)

	// Confirm the run completes cleanly with status=succeeded after lease resume!
	waitDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(waitDeadline) {
		runRec, ok, gerr := st.GetRun(ctx, created.Run.ID)
		if gerr == nil && ok && runRec.Status == domain.RunStatusSucceeded {
			if cur := sup.Cursor(); cur.EventLogID != created.Run.ID || cur.Seq == 0 {
				t.Fatalf("expected supervisor cursor advanced for %s, got %+v", created.Run.ID, cur)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	finalRun, _, _ := st.GetRun(ctx, created.Run.ID)
	t.Fatalf("timed out waiting for resumed run to succeed; final state=%+v", finalRun)
}

func TestPairedWorkerCannotClaimReservedWorkerIdentity(t *testing.T) {
	t.Parallel()
	dir := shortUDSTempDir(t)
	st, err := store.OpenSQLite(filepath.Join(dir, "state"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	srv, err := control.NewServer(control.ServerConfig{
		Store:        st,
		AuthToken:    randomBridgeToken(t, "oapop_"),
		WorkerTokens: map[string]string{"gpu-prod-1": randomBridgeToken(t, "oapwk_")},
		WorkerLabels: map[string]map[string]string{"labeled-prod-1": {"tier": "prod"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	ctx := context.Background()
	bridge, err := control.StartPairBridge(ctx, srv, control.PairBridgeConfig{
		BridgeDir: filepath.Join(dir, "bridge"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = bridge.Shutdown(shutCtx)
	}()

	for _, reservedID := range []string{"gpu-prod-1", "labeled-prod-1"} {
		conn, resp, err := websocket.Dial(ctx, "ws://oap-bridge/ws/worker", &websocket.DialOptions{
			HTTPClient: unixHTTPClient(bridge.SocketPath(control.PairScopeWorker)),
		})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err != nil {
			t.Fatalf("dial paired worker bridge for %s: %v", reservedID, err)
		}
		regPayload, _ := json.Marshal(map[string]any{
			"type": "worker.register",
			"worker": map[string]any{
				"id":             reservedID,
				"max_concurrent": 1,
			},
		})
		if err := conn.Write(ctx, websocket.MessageText, regPayload); err != nil {
			t.Fatalf("write register for %s: %v", reservedID, err)
		}
		readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, _, rerr := conn.Read(readCtx)
		cancel()
		_ = conn.Close(websocket.StatusNormalClosure, "")
		if websocket.CloseStatus(rerr) != websocket.StatusPolicyViolation {
			t.Fatalf("expected StatusPolicyViolation when paired worker claims reserved id %q, got err=%v status=%v", reservedID, rerr, websocket.CloseStatus(rerr))
		}
	}
}

package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type resilientJobExec struct {
	runID      string
	events     chan domain.Event
	beforeDrop chan struct{}
	afterDrop  chan struct{}
	finishGate chan struct{}
	patch      []byte
	ctx        context.Context
	closeOnce  sync.Once
}

func (e *resilientJobExec) Events() <-chan domain.Event { return e.events }
func (e *resilientJobExec) SendSteer(context.Context, domain.SteerMessage) error {
	return nil
}

func (e *resilientJobExec) Wait() (int, string, []byte, error) {
	defer e.closeOnce.Do(func() { close(e.events) })
	e.events <- domain.Event{
		ID:        "ev-pre-drop",
		RunID:     e.runID,
		Type:      "progress",
		Timestamp: time.Now().UTC(),
		Summary:   "before-disconnect",
	}
	close(e.beforeDrop)

	select {
	case <-e.afterDrop:
	case <-e.ctx.Done():
		return 130, "cancelled", nil, e.ctx.Err()
	}

	e.events <- domain.Event{
		ID:        "ev-during-drop",
		RunID:     e.runID,
		Type:      "progress",
		Timestamp: time.Now().UTC(),
		Summary:   "emitted-while-disconnected",
	}

	select {
	case <-e.finishGate:
	case <-e.ctx.Done():
		return 130, "cancelled", nil, e.ctx.Err()
	}

	e.events <- domain.Event{
		ID:        "ev-post-reconnect",
		RunID:     e.runID,
		Type:      "progress",
		Timestamp: time.Now().UTC(),
		Summary:   "after-reconnect",
	}
	return 0, "completed-after-reconnect", e.patch, nil
}

type resilientExecutor struct {
	mu         sync.Mutex
	startCount atomic.Int32
	lastExec   *resilientJobExec
	patch      []byte
	startedCh  chan *resilientJobExec
}

func (r *resilientExecutor) StartJob(ctx context.Context, job control.QueuedJob) (control.JobExecution, error) {
	r.startCount.Add(1)
	ex := &resilientJobExec{
		runID:      job.RunID,
		events:     make(chan domain.Event, 8),
		beforeDrop: make(chan struct{}),
		afterDrop:  make(chan struct{}),
		finishGate: make(chan struct{}),
		patch:      r.patch,
		ctx:        ctx,
	}
	r.mu.Lock()
	r.lastExec = ex
	r.mu.Unlock()
	r.startedCh <- ex
	return ex, nil
}

func TestWorkerLeaseSurvivesServerRestartWithoutDuplicateOrLostEvents(t *testing.T) {
	stDir := t.TempDir()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(stDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthControlSecret(t, "oapop_")
	wrkTok := synthControlSecret(t, "oapwrk_")

	// Pick a fixed loopback address so Server 2 restarts on the exact same port.
	ln1, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln1.Addr().String()
	baseURL := "http://" + addr

	srv1, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  wrkTok,
		WorkerLeaseGrace: 10 * time.Second,
		Backstop:         backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv1Ctx, srv1Cancel := context.WithCancel(context.Background())
	srv1Done := make(chan error, 1)
	go func() { srv1Done <- srv1.Start(srv1Ctx, ln1, 0) }()

	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+survived\n")
	exec := &resilientExecutor{
		patch:     patch,
		startedCh: make(chan *resilientJobExec, 4),
	}
	worker, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-resilient",
		ServerURL:         baseURL,
		AuthToken:         wrkTok,
		HeartbeatInterval: 100 * time.Millisecond,
		ReconnectDelay:    50 * time.Millisecond,
		Executor:          exec,
		Backstop:          backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	wCtx, wCancel := context.WithCancel(context.Background())
	wDone := make(chan error, 1)
	go func() { wDone <- worker.Start(wCtx) }()
	defer func() {
		wCancel()
		if werr := <-wDone; werr != nil {
			t.Errorf("worker exited with error: %v", werr)
		}
	}()

	// Enqueue one job through Server 1.
	createBody, _ := json.Marshal(control.FanOutRequest{
		Repos:   []string{"org/resilient"},
		Mode:    domain.RunModeCraft,
		Harness: "exec",
		Command: []string{"echo", "resilient"},
	})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/api/v1/runs", bytes.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+opTok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req) //nolint:gosec // test loopback URL (2026-12-16)
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		Run domain.Run `json:"run"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&created)
	_ = resp.Body.Close()
	runID := created.Run.ID

	var jobExec *resilientJobExec
	select {
	case jobExec = <-exec.startedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for worker to start job")
	}
	<-jobExec.beforeDrop

	// Wait until the pre-drop event is persisted in SQLite.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		evs, lerr := st.ListEvents(context.Background(), runID, 0)
		if lerr == nil && len(evs) >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Shut down Server 1 completely while the job is mid-execution!
	srv1Cancel()
	if serr := <-srv1Done; serr != nil {
		t.Fatalf("srv1 shutdown error: %v", serr)
	}

	// Emit event 2 while control server is completely DOWN!
	close(jobExec.afterDrop)
	time.Sleep(80 * time.Millisecond)

	// Start Server 2 on the EXACT SAME SQLite store and address.
	ln2, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("failed to rebind %s for Server 2: %v", addr, err)
	}
	srv2, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  wrkTok,
		WorkerLeaseGrace: 10 * time.Second,
		Backstop:         backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv2Ctx, srv2Cancel := context.WithCancel(context.Background())
	srv2Done := make(chan error, 1)
	go func() { srv2Done <- srv2.Start(srv2Ctx, ln2, 0) }()
	defer func() {
		srv2Cancel()
		if serr := <-srv2Done; serr != nil {
			t.Errorf("srv2 shutdown error: %v", serr)
		}
	}()

	// Wait for worker to reconnect to Server 2 and flush event 2, then release finishGate.
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		evs, lerr := st.ListEvents(context.Background(), runID, 0)
		if lerr == nil && len(evs) >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	close(jobExec.finishGate)

	// Wait for run to complete cleanly on Server 2.
	var finalRun domain.Run
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		r, found, gerr := st.GetRun(context.Background(), runID)
		if gerr == nil && found && r.Status.IsTerminal() {
			finalRun = r
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalRun.Status != domain.RunStatusSucceeded {
		t.Fatalf("expected run to succeed after server restart, got %+v", finalRun)
	}
	if exec.startCount.Load() != 1 {
		t.Fatalf("job must never be restarted across server restart; startCount=%d", exec.startCount.Load())
	}

	gotEvents, err := st.ListEvents(context.Background(), runID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotEvents) != 3 {
		t.Fatalf("expected exactly 3 deduplicated events, got %d: %+v", len(gotEvents), gotEvents)
	}
	wantSummaries := []string{"before-disconnect", "emitted-while-disconnected", "after-reconnect"}
	for i, want := range wantSummaries {
		if gotEvents[i].Summary != want {
			t.Fatalf("event[%d] summary=%q want %q", i, gotEvents[i].Summary, want)
		}
	}
	gotDiff, hasDiff, err := st.GetDiff(context.Background(), runID)
	if err != nil || !hasDiff || !bytes.Equal(gotDiff, patch) {
		t.Fatalf("expected intact verified diff after server restart, hasDiff=%v err=%v", hasDiff, err)
	}
}

func TestWorkerLeaseGraceExpiryAndSecretBlockedFrameAndRejectedResume(t *testing.T) {
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	auditPath := t.TempDir() + "/audit.jsonl"
	auditLog, err := security.OpenAuditLog(auditPath, backstop)
	if err != nil {
		t.Fatal(err)
	}
	opTok := synthControlSecret(t, "oapop_")
	wrkTok := synthControlSecret(t, "oapwrk_")

	srv, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  wrkTok,
		WorkerLeaseGrace: 180 * time.Millisecond,
		Backstop:         backstop,
		AuditLog:         auditLog,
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

	createRun := func(repo string) string {
		t.Helper()
		body, _ := json.Marshal(control.FanOutRequest{
			Repos:   []string{repo},
			Mode:    domain.RunModeCraft,
			Harness: "exec",
			Command: []string{"echo", "test"},
		})
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/runs", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+opTok)
		req.Header.Set("Content-Type", "application/json")
		resp, derr := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-16)
		if derr != nil {
			t.Fatal(derr)
		}
		var out struct {
			Run domain.Run `json:"run"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return out.Run.ID
	}

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/worker"

	// 1. Disconnected running lease stays alive during grace, then expires cleanly.
	runExpire := createRun("org/expire")
	c1, r1, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + wrkTok}},
	})
	if r1 != nil && r1.Body != nil {
		_ = r1.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	regRaw, _ := json.Marshal(control.WSMessage{
		Type:   "worker_register",
		Worker: &domain.WorkerInfo{ID: "worker-vanish", Status: "online", MaxConcurrent: 1},
	})
	if err := c1.Write(context.Background(), websocket.MessageText, regRaw); err != nil {
		t.Fatal(err)
	}
	_, assignRaw, err := c1.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var assignMsg control.WSMessage
	_ = json.Unmarshal(assignRaw, &assignMsg)
	startRaw, _ := json.Marshal(control.WSMessage{Type: "job_start", RunID: runExpire, LeaseID: assignMsg.LeaseID})
	if err := c1.Write(context.Background(), websocket.MessageText, startRaw); err != nil {
		t.Fatal(err)
	}
	// Wait until run is running, then abruptly disconnect worker-vanish.
	for range 40 {
		r, found, _ := st.GetRun(context.Background(), runExpire)
		if found && r.Status == domain.RunStatusRunning {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = c1.Close(websocket.StatusNormalClosure, "vanished")

	// Immediately after disconnect (inside 180ms grace), run must still be running.
	time.Sleep(40 * time.Millisecond)
	midRun, _, _ := st.GetRun(context.Background(), runExpire)
	if midRun.Status != domain.RunStatusRunning {
		t.Fatalf("expected run to remain running inside grace window, got %q", midRun.Status)
	}

	// After grace elapses, timer reaps lease and fails run cleanly.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r, _, _ := st.GetRun(context.Background(), runExpire)
		if r.Status == domain.RunStatusFailed {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	expiredRun, _, _ := st.GetRun(context.Background(), runExpire)
	if expiredRun.Status != domain.RunStatusFailed {
		t.Fatalf("expected expired vanished worker lease to fail run, got %+v", expiredRun)
	}

	// Reconnecting later claiming the expired lease must receive Rejected in lease_resume_ack.
	c1b, r1b, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + wrkTok}},
	})
	if r1b != nil && r1b.Body != nil {
		_ = r1b.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1b.Close(websocket.StatusNormalClosure, "") }()
	reRegRaw, _ := json.Marshal(control.WSMessage{
		Type:         "worker_register",
		Worker:       &domain.WorkerInfo{ID: "worker-vanish", Status: "online", MaxConcurrent: 1},
		ActiveLeases: []control.ActiveLeaseClaim{{RunID: runExpire, LeaseID: assignMsg.LeaseID}},
	})
	if err := c1b.Write(context.Background(), websocket.MessageText, reRegRaw); err != nil {
		t.Fatal(err)
	}
	_, ackRaw, err := c1b.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var ackMsg control.WSMessage
	_ = json.Unmarshal(ackRaw, &ackMsg)
	if ackMsg.Type != "lease_resume_ack" || ackMsg.ResumeAck == nil || len(ackMsg.ResumeAck.Rejected) != 1 || ackMsg.ResumeAck.Rejected[0] != assignMsg.LeaseID {
		t.Fatalf("expected expired lease to be rejected on reconnect, got %+v", ackMsg)
	}
	_ = c1b.Close(websocket.StatusNormalClosure, "")

	// 2. Inbound worker frame containing a secret marks run blocked (never stuck running) and audits without secret echo.
	runSecret := createRun("org/secret-frame")
	c2, r2, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + wrkTok}},
	})
	if r2 != nil && r2.Body != nil {
		_ = r2.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close(websocket.StatusNormalClosure, "") }()
	reg2, _ := json.Marshal(control.WSMessage{
		Type:   "worker_register",
		Worker: &domain.WorkerInfo{ID: "worker-leaky", Status: "online", MaxConcurrent: 1},
	})
	if err := c2.Write(context.Background(), websocket.MessageText, reg2); err != nil {
		t.Fatal(err)
	}
	_, assign2Raw, err := c2.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var assign2 control.WSMessage
	_ = json.Unmarshal(assign2Raw, &assign2)
	start2, _ := json.Marshal(control.WSMessage{Type: "job_start", RunID: runSecret, LeaseID: assign2.LeaseID})
	if err := c2.Write(context.Background(), websocket.MessageText, start2); err != nil {
		t.Fatal(err)
	}
	for range 40 {
		r, found, _ := st.GetRun(context.Background(), runSecret)
		if found && r.Status == domain.RunStatusRunning {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Synthesize realistic-length GitHub token at runtime (never committed literally).
	leakedToken := "ghp_" + strings.Repeat("Ab12Cd34Ef", 4)
	poisonedResult, _ := json.Marshal(control.WSMessage{
		Type:    "job_result",
		LeaseID: assign2.LeaseID,
		Result: &control.JobResult{
			RunID:      runSecret,
			LeaseID:    assign2.LeaseID,
			Status:     domain.RunStatusSucceeded,
			Summary:    "leaked " + leakedToken,
			DiffPatch:  []byte("+token=" + leakedToken + "\n"),
			FinishedAt: time.Now().UTC(),
		},
	})
	if err := c2.Write(context.Background(), websocket.MessageText, poisonedResult); err != nil {
		t.Fatal(err)
	}

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		r, _, _ := st.GetRun(context.Background(), runSecret)
		if r.Status == domain.RunStatusBlocked {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	blockedRun, _, _ := st.GetRun(context.Background(), runSecret)
	if blockedRun.Status != domain.RunStatusBlocked {
		t.Fatalf("expected secret-rejected worker frame to mark run blocked, got %+v", blockedRun)
	}
	if _, hasDiff, _ := st.GetDiff(context.Background(), runSecret); hasDiff {
		t.Fatal("blocked run must never persist diff artifact")
	}
	if strings.Contains(blockedRun.Summary, leakedToken) {
		t.Fatal("blocked run summary must never echo secret value")
	}

	entries, err := auditLog.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	foundBlockAudit := false
	for _, e := range entries {
		if e.Action == "control.worker.secret_blocked" && e.RunID == runSecret && e.Outcome == "deny" {
			foundBlockAudit = true
		}
		if strings.Contains(e.Detail, leakedToken) {
			t.Fatal("audit log must never contain leaked token")
		}
	}
	if !foundBlockAudit {
		t.Fatalf("expected control.worker.secret_blocked audit entry, got %+v", entries)
	}

	// Confirm API GET /api/v1/runs/{id} returns clean blocked status without leaking secret.
	getReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/runs/"+runSecret, nil)
	getReq.Header.Set("Authorization", "Bearer "+opTok)
	getResp, err := ts.Client().Do(getReq) //nolint:gosec // test loopback URL (2026-12-16)
	if err != nil {
		t.Fatal(err)
	}
	rawBody, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if strings.Contains(string(rawBody), leakedToken) {
		t.Fatal("API response must never contain leaked secret")
	}

	// Blocked runs must also return HTTP 403 on GET /api/v1/runs/{id}/diff.
	diffReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/runs/"+runSecret+"/diff", nil)
	diffReq.Header.Set("Authorization", "Bearer "+opTok)
	diffResp, err := ts.Client().Do(diffReq) //nolint:gosec // test loopback URL (2026-12-16)
	if err != nil {
		t.Fatal(err)
	}
	_ = diffResp.Body.Close()
	if diffResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for blocked run diff, got %d", diffResp.StatusCode)
	}
}

func TestAbruptServerCrashZeroExpiryLeaseSurvivesBootAndLostJobStartAndOfflineSteer(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "op-abrupt-" + strings.Repeat("m", 8)
	workerTok := "wk-abrupt-" + strings.Repeat("n", 8)
	now := time.Now().UTC()

	// 1. Seed a running leased job with lease_expires_at_ns=0 (simulating SIGKILL / abrupt crash
	// before cleanupDisconnectedWorker ever wrote a grace deadline).
	runCrash := domain.Run{
		ID:        "run-abrupt-crash-1",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusPending,
		Repo:      "repo-abrupt",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}
	jobCrash := store.QueuedJobRecord{
		RunID:      runCrash.ID,
		Mode:       domain.RunModeCraft,
		Repo:       "repo-abrupt",
		Harness:    "exec",
		Command:    []string{"true"},
		State:      "queued",
		EnqueuedAt: now,
	}
	if err := st.CreateQueuedRuns(ctx, []domain.Run{runCrash}, []store.QueuedJobRecord{jobCrash}); err != nil {
		t.Fatal(err)
	}
	if _, leased, err := st.LeaseQueuedJob(ctx, runCrash.ID, "worker-abrupt-1", "lease-abrupt-1", now); err != nil || !leased {
		t.Fatalf("LeaseQueuedJob failed: leased=%v err=%v", leased, err)
	}
	if err := st.MarkLeasedRunRunning(ctx, runCrash.ID, "worker-abrupt-1", "lease-abrupt-1", now); err != nil {
		t.Fatal(err)
	}

	// 2. Also seed a pending leased job (simulating lost job_start frame before disconnect).
	runLostStart := domain.Run{
		ID:        "run-lost-start-1",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusPending,
		Repo:      "repo-abrupt",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}
	jobLostStart := store.QueuedJobRecord{
		RunID:      runLostStart.ID,
		Mode:       domain.RunModeCraft,
		Repo:       "repo-abrupt",
		Harness:    "exec",
		Command:    []string{"true"},
		State:      "queued",
		EnqueuedAt: now,
	}
	if err := st.CreateQueuedRuns(ctx, []domain.Run{runLostStart}, []store.QueuedJobRecord{jobLostStart}); err != nil {
		t.Fatal(err)
	}
	if _, leased, err := st.LeaseQueuedJob(ctx, runLostStart.ID, "worker-abrupt-1", "lease-lost-start-1", now); err != nil || !leased {
		t.Fatalf("LeaseQueuedJob lost-start failed: leased=%v err=%v", leased, err)
	}

	// Boot a fresh Server on the crashed DB: zero-expiry leases MUST be armed with grace
	// and MUST NOT be failed or requeued immediately!
	srv, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  workerTok,
		WorkerLeaseGrace: 10 * time.Second,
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

	gotCrash, found, err := st.GetRun(ctx, runCrash.ID)
	if err != nil || !found || gotCrash.Status != domain.RunStatusRunning {
		t.Fatalf("abrupt crash recovery must keep running zero-expiry lease alive during grace, got %+v err=%v", gotCrash, err)
	}

	// Queue an offline steer BEFORE worker reconnects; it must replay upon lease resume!
	steerBody, _ := json.Marshal(map[string]string{"author": "matt", "content": "resume carefully"})
	steerReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs/"+runCrash.ID+"/steer", bytes.NewReader(steerBody))
	steerReq.Header.Set("Authorization", "Bearer "+opTok)
	steerReq.Header.Set("Content-Type", "application/json")
	steerResp, err := ts.Client().Do(steerReq) //nolint:gosec // test loopback URL (2026-12-16)
	if err != nil || steerResp.StatusCode != http.StatusOK {
		t.Fatalf("offline steer failed: err=%v resp=%v", err, steerResp)
	}
	_ = steerResp.Body.Close()

	// Reconnect raw worker claiming both active leases; verify both accepted, offline steer replayed,
	// and completing the pending lost-start run directly succeeds!
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/worker"
	conn, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + workerTok}},
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(websocket.StatusNormalClosure, "done") }()

	regPayload, _ := json.Marshal(control.WSMessage{
		Type: "worker_register",
		Worker: &domain.WorkerInfo{
			ID:            "worker-abrupt-1",
			Status:        "online",
			MaxConcurrent: 2,
		},
		ActiveLeases: []control.ActiveLeaseClaim{
			{RunID: runCrash.ID, LeaseID: "lease-abrupt-1"},
			{RunID: runLostStart.ID, LeaseID: "lease-lost-start-1"},
		},
	})
	if err := conn.Write(ctx, websocket.MessageText, regPayload); err != nil {
		t.Fatal(err)
	}

	var sawResumeAck, sawReplayedSteer bool
	for range 4 {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, raw, rerr := conn.Read(rctx)
		cancel()
		if rerr != nil {
			break
		}
		var m control.WSMessage
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		if m.Type == "lease_resume_ack" && m.ResumeAck != nil {
			if len(m.ResumeAck.Accepted) != 2 || len(m.ResumeAck.Rejected) != 0 {
				t.Fatalf("expected both leases accepted after abrupt crash, got %+v", m.ResumeAck)
			}
			sawResumeAck = true
		}
		if m.Type == "job_steer" && m.Steer != nil && m.Steer.RunID == runCrash.ID && m.Steer.Content == "resume carefully" {
			sawReplayedSteer = true
		}
		if sawResumeAck && sawReplayedSteer {
			break
		}
	}
	if !sawResumeAck {
		t.Fatal("expected lease_resume_ack for both leases after abrupt server crash")
	}
	if !sawReplayedSteer {
		t.Fatal("expected offline steer to replay onto worker on lease resume")
	}

	// Send terminal succeeded results for both runs (including the pending lost-start run).
	for _, tc := range []struct {
		runID, leaseID, diff string
	}{
		{runCrash.ID, "lease-abrupt-1", "diff --git a/c.txt b/c.txt\n+crashed-recovered\n"},
		{runLostStart.ID, "lease-lost-start-1", "diff --git a/l.txt b/l.txt\n+lost-start-ok\n"},
	} {
		resRaw, _ := json.Marshal(control.WSMessage{
			Type:    "job_result",
			LeaseID: tc.leaseID,
			Result: &control.JobResult{
				RunID:      tc.runID,
				LeaseID:    tc.leaseID,
				Status:     domain.RunStatusSucceeded,
				Summary:    "completed",
				DiffPatch:  []byte(tc.diff),
				FinishedAt: time.Now().UTC(),
			},
		})
		if err := conn.Write(ctx, websocket.MessageText, resRaw); err != nil {
			t.Fatal(err)
		}
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		r1, _, _ := st.GetRun(ctx, runCrash.ID)
		r2, _, _ := st.GetRun(ctx, runLostStart.ID)
		if r1.Status == domain.RunStatusSucceeded && r2.Status == domain.RunStatusSucceeded {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	r1, _, _ := st.GetRun(ctx, runCrash.ID)
	r2, _, _ := st.GetRun(ctx, runLostStart.ID)
	if r1.Status != domain.RunStatusSucceeded || r2.Status != domain.RunStatusSucceeded {
		t.Fatalf("expected both abrupt-crash and lost-start runs to succeed, got r1=%s r2=%s", r1.Status, r2.Status)
	}
	if p1, ok, _ := st.GetDiff(ctx, runCrash.ID); !ok || !strings.Contains(string(p1), "crashed-recovered") {
		t.Fatalf("expected recovered diff for crashed run, got ok=%v diff=%q", ok, string(p1))
	}
	if p2, ok, _ := st.GetDiff(ctx, runLostStart.ID); !ok || !strings.Contains(string(p2), "lost-start-ok") {
		t.Fatalf("expected recovered diff for lost-start run, got ok=%v diff=%q", ok, string(p2))
	}
}

package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	t.Parallel()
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
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req) //nolint:gosec // test loopback URL (2026-12-16)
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
	t.Parallel()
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
	t.Parallel()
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

type steerTrackExec struct {
	mu           sync.Mutex
	steers       []domain.SteerMessage
	failFirstSeq int64
	failCount    int
	failedTimes  int
	delayPerSend time.Duration
	doneCh       chan struct{}
	eventsCh     chan domain.Event
}

func (e *steerTrackExec) Events() <-chan domain.Event { return e.eventsCh }
func (e *steerTrackExec) SendSteer(_ context.Context, msg domain.SteerMessage) error {
	if e.delayPerSend > 0 {
		time.Sleep(e.delayPerSend)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	failLimit := e.failCount
	if e.failFirstSeq > 0 && failLimit == 0 {
		failLimit = 1
	}
	if e.failFirstSeq > 0 && msg.Seq == e.failFirstSeq && e.failedTimes < failLimit {
		e.failedTimes++
		return errors.New("transient stdin busy")
	}
	e.steers = append(e.steers, msg)
	return nil
}
func (e *steerTrackExec) Wait() (int, string, []byte, error) {
	<-e.doneCh
	close(e.eventsCh)
	return 0, "done", nil, nil
}
func (e *steerTrackExec) snapshotSteers() []domain.SteerMessage {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]domain.SteerMessage(nil), e.steers...)
}

type steerTrackExecutor struct {
	exec *steerTrackExec
}

func (e *steerTrackExecutor) StartJob(_ context.Context, _ control.QueuedJob) (control.JobExecution, error) {
	return e.exec, nil
}

func TestPreAssignmentOfflineSteerDeliveryAndExecutorConfirmedContiguousAck(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "op-presteer-" + strings.Repeat("p", 8)
	workerTok := "wk-presteer-" + strings.Repeat("q", 8)

	srv1, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  workerTok,
		WorkerLeaseGrace: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln1, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln1.Addr().String()
	baseURL := "http://" + addr
	srv1Ctx, srv1Cancel := context.WithCancel(ctx)
	srv1Done := make(chan error, 1)
	go func() { srv1Done <- srv1.Start(srv1Ctx, ln1, time.Hour) }()

	// 1. Submit a Craft run while NO worker is connected yet.
	createBody, _ := json.Marshal(map[string]any{
		"mode":    "craft",
		"repos":   []string{"repo-presteer"},
		"harness": "exec",
		"command": []string{"true"},
	})
	createReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/runs", bytes.NewReader(createBody))
	createReq.Header.Set("Authorization", "Bearer "+opTok)
	createReq.Header.Set("Content-Type", "application/json")
	httpClient := &http.Client{Timeout: 20 * time.Second}
	createResp, err := httpClient.Do(createReq) //nolint:gosec // test loopback URL (2026-12-16)
	if err != nil || createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create run failed: err=%v resp=%v", err, createResp)
	}
	var createEnv struct {
		Run domain.Run `json:"run"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&createEnv)
	_ = createResp.Body.Close()
	created := createEnv.Run
	if created.ID == "" {
		t.Fatal("expected non-empty created run ID")
	}

	postSteer := func(content string) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"author": "matt", "content": content})
		r, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/runs/"+created.ID+"/steer", bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+opTok)
		r.Header.Set("Content-Type", "application/json")
		resp, derr := httpClient.Do(r) //nolint:gosec // test loopback URL (2026-12-16)
		if derr != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("postSteer(%q) failed: err=%v resp=%v", content, derr, resp)
		}
		_ = resp.Body.Close()
	}

	// 2. Queue Seq=1 steer BEFORE any worker connects (pre-assignment offline steer).
	postSteer("first pre-assignment steer")

	// 3. Connect worker whose executor fails SendSteer ONCE on Seq=2, proving Seq=2 is NOT
	// prematurely acked on receipt and is safely replayed on reconnect without duplicating Seq=1.
	execHandle := &steerTrackExec{
		failFirstSeq: 2,
		doneCh:       make(chan struct{}),
		eventsCh:     make(chan domain.Event, 8),
	}
	wrk, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-presteer-1",
		ServerURL:         baseURL,
		AuthToken:         workerTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 100 * time.Millisecond,
		ReconnectDelay:    40 * time.Millisecond,
		Executor:          &steerTrackExecutor{exec: execHandle},
	})
	if err != nil {
		t.Fatal(err)
	}
	wCtx, wCancel := context.WithCancel(ctx)
	wDone := make(chan error, 1)
	go func() { wDone <- wrk.Start(wCtx) }()
	defer func() {
		select {
		case <-execHandle.doneCh:
		default:
			close(execHandle.doneCh)
		}
		wCancel()
		if werr := <-wDone; werr != nil {
			t.Errorf("worker exit error: %v", werr)
		}
	}()

	// Wait until pre-assignment Seq=1 is delivered to the executor and durably acked on server.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		got := execHandle.snapshotSteers()
		if len(got) == 1 && got[0].Seq == 1 && got[0].Content == "first pre-assignment steer" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := execHandle.snapshotSteers(); len(got) != 1 || got[0].Seq != 1 {
		t.Fatalf("expected pre-assignment steer Seq=1 to be delivered on initial assign, got %+v", got)
	}

	// Send live Seq=2 which fails SendSteer once; verify worker emits steer.failed and does NOT ack Seq=2.
	postSteer("second steer transient failure")
	deadline = time.Now().Add(3 * time.Second)
	sawSteerFailed := false
	for time.Now().Before(deadline) {
		evs, _ := st.ListEvents(ctx, created.ID, 0)
		for _, ev := range evs {
			if ev.Type == "steer.failed" {
				sawSteerFailed = true
				break
			}
		}
		if sawSteerFailed {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawSteerFailed {
		t.Fatal("expected steer.failed event when executor SendSteer failed on Seq=2")
	}

	// Restart server on the exact same address: worker reconnects, server replays ONLY unacked
	// Seq=2 (NOT already-acked Seq=1), and SendSteer now succeeds cleanly!
	srv1Cancel()
	if serr := <-srv1Done; serr != nil {
		t.Fatalf("srv1 shutdown error: %v", serr)
	}

	srv2, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  workerTok,
		WorkerLeaseGrace: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln2, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	srv2Ctx, srv2Cancel := context.WithCancel(ctx)
	srv2Done := make(chan error, 1)
	go func() { srv2Done <- srv2.Start(srv2Ctx, ln2, time.Hour) }()
	defer func() {
		srv2Cancel()
		if serr := <-srv2Done; serr != nil {
			t.Errorf("srv2 shutdown error: %v", serr)
		}
	}()

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got := execHandle.snapshotSteers()
		if len(got) == 2 && got[0].Seq == 1 && got[1].Seq == 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	got := execHandle.snapshotSteers()
	if len(got) != 2 || got[0].Seq != 1 || got[1].Seq != 2 || got[1].Content != "second steer transient failure" {
		t.Fatalf("expected Seq=1 once then replayed Seq=2 on reconnect, got %+v", got)
	}
	close(execHandle.doneCh)
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		r, _, _ := st.GetRun(ctx, created.ID)
		if r.Status == domain.RunStatusSucceeded {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if r, _, _ := st.GetRun(ctx, created.ID); r.Status != domain.RunStatusSucceeded {
		t.Fatalf("expected run to complete succeeded after steer replay, got %+v", r)
	}
}

func TestPreAssignmentSteerReplayExceedingWorkerChannelCapacity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "op-bulksteer-" + strings.Repeat("r", 8)
	workerTok := "wk-bulksteer-" + strings.Repeat("s", 8)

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

	// Submit a Craft run while NO worker is connected yet.
	createBody, _ := json.Marshal(map[string]any{
		"mode":    "craft",
		"repos":   []string{"repo-bulksteer"},
		"harness": "exec",
		"command": []string{"true"},
	})
	createReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs", bytes.NewReader(createBody))
	createReq.Header.Set("Authorization", "Bearer "+opTok)
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := ts.Client().Do(createReq) //nolint:gosec // test loopback URL (2026-12-17)
	if err != nil || createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create run failed: err=%v resp=%v", err, createResp)
	}
	var createEnv struct {
		Run domain.Run `json:"run"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&createEnv)
	_ = createResp.Body.Close()
	runID := createEnv.Run.ID

	// Queue 25 pre-assignment steers (>16 worker steerCh capacity) before connecting the worker.
	const totalSteers = 25
	for i := 1; i <= totalSteers; i++ {
		b, _ := json.Marshal(map[string]string{"author": "matt", "content": fmt.Sprintf("pre-steer-%d", i)})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs/"+runID+"/steer", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+opTok)
		req.Header.Set("Content-Type", "application/json")
		resp, derr := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-17)
		if derr != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("post steer %d failed: err=%v resp=%v", i, derr, resp)
		}
		_ = resp.Body.Close()
	}

	execHandle := &steerTrackExec{
		doneCh:   make(chan struct{}),
		eventsCh: make(chan domain.Event, 8),
	}
	wrk, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-bulksteer-1",
		ServerURL:         ts.URL,
		AuthToken:         workerTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 100 * time.Millisecond,
		ReconnectDelay:    40 * time.Millisecond,
		Executor:          &steerTrackExecutor{exec: execHandle},
	})
	if err != nil {
		t.Fatal(err)
	}
	wCtx, wCancel := context.WithCancel(ctx)
	wDone := make(chan error, 1)
	go func() { wDone <- wrk.Start(wCtx) }()
	defer func() {
		select {
		case <-execHandle.doneCh:
		default:
			close(execHandle.doneCh)
		}
		wCancel()
		if werr := <-wDone; werr != nil {
			t.Errorf("worker exit error: %v", werr)
		}
	}()

	// All 25 steers must be delivered in exact Seq 1..25 order without overflowing steerCh or losing messages.
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if len(execHandle.snapshotSteers()) == totalSteers {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	got := execHandle.snapshotSteers()
	if len(got) != totalSteers {
		t.Fatalf("expected all %d pre-assignment steers delivered, got %d", totalSteers, len(got))
	}
	for i, m := range got {
		wantSeq := int64(i + 1)
		wantContent := fmt.Sprintf("pre-steer-%d", i+1)
		if m.Seq != wantSeq || m.Content != wantContent {
			t.Fatalf("steer[%d] mismatch: got seq=%d content=%q, want seq=%d content=%q", i, m.Seq, m.Content, wantSeq, wantContent)
		}
	}

	close(execHandle.doneCh)
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		r, _, _ := st.GetRun(ctx, runID)
		if r.Status == domain.RunStatusSucceeded {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if r, _, _ := st.GetRun(ctx, runID); r.Status != domain.RunStatusSucceeded {
		t.Fatalf("expected run to complete succeeded, got %+v", r)
	}
	evs, _ := st.ListEvents(ctx, runID, 0)
	for _, ev := range evs {
		if ev.Type == "steer.failed" {
			t.Fatalf("unexpected steer.failed event during bulk pre-assignment replay: %+v", ev)
		}
	}
}

func TestTransientSteerFailureDoesNotStallSubsequentSteersBeyondWindow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "op-stallsteer-" + strings.Repeat("t", 8)
	workerTok := "wk-stallsteer-" + strings.Repeat("u", 8)

	srv1, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  workerTok,
		WorkerLeaseGrace: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln1, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln1.Addr().String()
	baseURL := "http://" + addr
	srv1Ctx, srv1Cancel := context.WithCancel(ctx)
	srv1Done := make(chan error, 1)
	go func() { srv1Done <- srv1.Start(srv1Ctx, ln1, time.Hour) }()

	httpClient := &http.Client{Timeout: 20 * time.Second}
	createBody, _ := json.Marshal(map[string]any{
		"mode":    "craft",
		"repos":   []string{"repo-stallsteer"},
		"harness": "exec",
		"command": []string{"true"},
	})
	createReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/runs", bytes.NewReader(createBody))
	createReq.Header.Set("Authorization", "Bearer "+opTok)
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := httpClient.Do(createReq) //nolint:gosec // test loopback URL (2026-12-17)
	if err != nil || createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create run failed: err=%v resp=%v", err, createResp)
	}
	var createEnv struct {
		Run domain.Run `json:"run"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&createEnv)
	_ = createResp.Body.Close()
	runID := createEnv.Run.ID

	// Queue 12 steers (>8 in-flight window) where Seq=1 fails SendSteer on first attempt.
	const totalSteers = 12
	for i := 1; i <= totalSteers; i++ {
		b, _ := json.Marshal(map[string]string{"author": "matt", "content": fmt.Sprintf("win-steer-%d", i)})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/runs/"+runID+"/steer", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+opTok)
		req.Header.Set("Content-Type", "application/json")
		resp, derr := httpClient.Do(req) //nolint:gosec // test loopback URL (2026-12-17)
		if derr != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("post steer %d failed: err=%v resp=%v", i, derr, resp)
		}
		_ = resp.Body.Close()
	}

	execHandle := &steerTrackExec{
		failFirstSeq: 1,
		doneCh:       make(chan struct{}),
		eventsCh:     make(chan domain.Event, 8),
	}
	wrk, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-stallsteer-1",
		ServerURL:         baseURL,
		AuthToken:         workerTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 100 * time.Millisecond,
		ReconnectDelay:    40 * time.Millisecond,
		Executor:          &steerTrackExecutor{exec: execHandle},
	})
	if err != nil {
		t.Fatal(err)
	}
	wCtx, wCancel := context.WithCancel(ctx)
	wDone := make(chan error, 1)
	go func() { wDone <- wrk.Start(wCtx) }()
	defer func() {
		select {
		case <-execHandle.doneCh:
		default:
			close(execHandle.doneCh)
		}
		wCancel()
		if werr := <-wDone; werr != nil {
			t.Errorf("worker exit error: %v", werr)
		}
	}()

	// Seqs 2..12 MUST all be delivered on the live connection even while Seq 1 failed (no stall at Seq 8!).
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if len(execHandle.snapshotSteers()) == totalSteers-1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	gotBefore := execHandle.snapshotSteers()
	if len(gotBefore) != totalSteers-1 {
		t.Fatalf("expected steers 2..%d delivered on live connection despite Seq 1 failure, got %d: %+v", totalSteers, len(gotBefore), gotBefore)
	}
	for i, m := range gotBefore {
		wantSeq := int64(i + 2)
		if m.Seq != wantSeq {
			t.Fatalf("before reconnect steer[%d]=seq %d, want %d", i, m.Seq, wantSeq)
		}
	}

	// Restart server: worker reconnects, replays Seq 1 without duplicating Seqs 2..12!
	srv1Cancel()
	if serr := <-srv1Done; serr != nil {
		t.Fatalf("srv1 shutdown error: %v", serr)
	}
	srv2, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  workerTok,
		WorkerLeaseGrace: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln2, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	srv2Ctx, srv2Cancel := context.WithCancel(ctx)
	srv2Done := make(chan error, 1)
	go func() { srv2Done <- srv2.Start(srv2Ctx, ln2, time.Hour) }()
	defer func() {
		srv2Cancel()
		if serr := <-srv2Done; serr != nil {
			t.Errorf("srv2 shutdown error: %v", serr)
		}
	}()

	deadline = time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if len(execHandle.snapshotSteers()) == totalSteers {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	gotAfter := execHandle.snapshotSteers()
	if len(gotAfter) != totalSteers || gotAfter[totalSteers-1].Seq != 1 {
		t.Fatalf("expected reconnect to replay ONLY missing Seq 1 without duplicating 2..%d, got %+v", totalSteers, gotAfter)
	}
	close(execHandle.doneCh)
}

func TestReconnectSteerReplayNeverStallsOrOvercreditsAfterJumpAndRepeatFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "op-jumpsteer-" + strings.Repeat("v", 8)
	workerTok := "wk-jumpsteer-" + strings.Repeat("w", 8)

	var lc net.ListenConfig
	startSrv := func(addr string) (string, func()) {
		t.Helper()
		srv, serr := control.NewServer(control.ServerConfig{
			Store:            st,
			AuthToken:        opTok,
			WorkerAuthToken:  workerTok,
			WorkerLeaseGrace: 10 * time.Second,
		})
		if serr != nil {
			t.Fatal(serr)
		}
		ln, lerr := lc.Listen(ctx, "tcp", addr)
		if lerr != nil {
			t.Fatal(lerr)
		}
		actualAddr := ln.Addr().String()
		sCtx, sCancel := context.WithCancel(ctx)
		sDone := make(chan error, 1)
		go func() { sDone <- srv.Start(sCtx, ln, time.Hour) }()
		return actualAddr, func() {
			sCancel()
			if stopErr := <-sDone; stopErr != nil {
				t.Errorf("server shutdown error: %v", stopErr)
			}
		}
	}

	addr, stop1 := startSrv("127.0.0.1:0")
	baseURL := "http://" + addr
	httpClient := &http.Client{Timeout: 20 * time.Second}

	createBody, _ := json.Marshal(map[string]any{
		"mode":    "craft",
		"repos":   []string{"repo-jumpsteer"},
		"harness": "exec",
		"command": []string{"true"},
	})
	createReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/runs", bytes.NewReader(createBody))
	createReq.Header.Set("Authorization", "Bearer "+opTok)
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := httpClient.Do(createReq) //nolint:gosec // test loopback URL (2026-12-17)
	if err != nil || createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create run failed: err=%v resp=%v", err, createResp)
	}
	var createEnv struct {
		Run domain.Run `json:"run"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&createEnv)
	_ = createResp.Body.Close()
	runID := createEnv.Run.ID

	postSteers := func(from, to int) {
		t.Helper()
		for i := from; i <= to; i++ {
			b, _ := json.Marshal(map[string]string{"author": "matt", "content": fmt.Sprintf("jump-steer-%d", i)})
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/runs/"+runID+"/steer", bytes.NewReader(b))
			req.Header.Set("Authorization", "Bearer "+opTok)
			req.Header.Set("Content-Type", "application/json")
			resp, derr := httpClient.Do(req) //nolint:gosec // test loopback URL (2026-12-17)
			if derr != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("post steer %d failed: err=%v resp=%v", i, derr, resp)
			}
			_ = resp.Body.Close()
		}
	}

	// Conn 1: queue Seqs 1..15; Seq 1 fails TWICE (on Conn 1 and Conn 2), while 2..15 succeed on Conn 1.
	postSteers(1, 15)
	execHandle := &steerTrackExec{
		failFirstSeq: 1,
		failCount:    2,
		delayPerSend: 5 * time.Millisecond,
		doneCh:       make(chan struct{}),
		eventsCh:     make(chan domain.Event, 8),
	}
	wrk, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-jumpsteer-1",
		ServerURL:         baseURL,
		AuthToken:         workerTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 100 * time.Millisecond,
		ReconnectDelay:    40 * time.Millisecond,
		Executor:          &steerTrackExecutor{exec: execHandle},
	})
	if err != nil {
		t.Fatal(err)
	}
	wCtx, wCancel := context.WithCancel(ctx)
	wDone := make(chan error, 1)
	go func() { wDone <- wrk.Start(wCtx) }()
	defer func() {
		select {
		case <-execHandle.doneCh:
		default:
			close(execHandle.doneCh)
		}
		wCancel()
		if werr := <-wDone; werr != nil {
			t.Errorf("worker exit error: %v", werr)
		}
	}()

	waitDelivered := func(want int) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if len(execHandle.snapshotSteers()) >= want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %d delivered steers, got %d", want, len(execHandle.snapshotSteers()))
	}

	// Conn 1 delivers Seqs 2..15 (14 steers).
	waitDelivered(14)

	// Conn 2: restart server. Seq 1 fails a SECOND time while Seqs 2..15 are deduplicated;
	// new Seqs 16..22 MUST NOT stall behind deduplicated Seqs 2..9!
	stop1()
	_, stop2 := startSrv(addr)
	postSteers(16, 22)
	waitDelivered(21) // Seqs 2..22 delivered (Seq 1 still pending)

	// Conn 3: restart server. Seq 1 now SUCCEEDS, jumping contiguous watermark 0 -> 22;
	// immediately burst 24 new steers (23..46, >16 steerCh cap) — exact inFlight set must
	// NEVER overcredit the window or emit "steer input queue full"!
	stop2()
	_, stop3 := startSrv(addr)
	defer stop3()
	postSteers(23, 46)
	waitDelivered(46)

	got := execHandle.snapshotSteers()
	if len(got) != 46 {
		t.Fatalf("expected exactly 46 unique delivered steers, got %d", len(got))
	}
	seen := make(map[int64]bool, 46)
	for _, m := range got {
		if seen[m.Seq] {
			t.Fatalf("duplicate delivery of steer seq %d", m.Seq)
		}
		seen[m.Seq] = true
	}
	for seq := int64(1); seq <= 46; seq++ {
		if !seen[seq] {
			t.Fatalf("missing steer seq %d after multi-reconnect replay", seq)
		}
	}
	evs, _ := st.ListEvents(ctx, runID, 0)
	for _, ev := range evs {
		if ev.Type == "steer.failed" && strings.Contains(ev.Summary, "queue full") {
			t.Fatalf("steerCh overflowed during reconnect watermark jump: %+v", ev)
		}
	}
	close(execHandle.doneCh)
}

func TestAbandonedLeaseResumeWakesSSEAndRejectsLateSteer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthControlSecret(t, "oapop_")
	wrkTok := synthControlSecret(t, "oapwrk_")

	srv, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  wrkTok,
		WorkerLeaseGrace: 10 * time.Second,
		Backstop:         backstop,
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

	createBody, _ := json.Marshal(control.FanOutRequest{
		Repos:   []string{"org/abandon-sse"},
		Mode:    domain.RunModeCraft,
		Harness: "exec",
		Command: []string{"echo", "abandon"},
	})
	createReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs", bytes.NewReader(createBody))
	createReq.Header.Set("Authorization", "Bearer "+opTok)
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := ts.Client().Do(createReq) //nolint:gosec // test loopback URL (2026-12-18)
	if err != nil || createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create run failed: err=%v resp=%v", err, createResp)
	}
	var created struct {
		Run domain.Run `json:"run"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&created)
	_ = createResp.Body.Close()
	runID := created.Run.ID

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/worker"
	dialWorker := func() *websocket.Conn {
		t.Helper()
		c, resp, derr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + wrkTok}},
		})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if derr != nil {
			t.Fatalf("worker dial failed: %v", derr)
		}
		return c
	}

	c1 := dialWorker()
	regRaw, _ := json.Marshal(control.WSMessage{
		Type:   "worker_register",
		Worker: &domain.WorkerInfo{ID: "worker-abandon-sse", MaxConcurrent: 1},
	})
	if err := c1.Write(ctx, websocket.MessageText, regRaw); err != nil {
		t.Fatal(err)
	}

	_, assignRaw, err := c1.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var assignMsg control.WSMessage
	if err := json.Unmarshal(assignRaw, &assignMsg); err != nil || assignMsg.Type != "job_assign" || assignMsg.Job == nil {
		t.Fatalf("expected job_assign, got %s", string(assignRaw))
	}
	leaseID := assignMsg.LeaseID

	startRaw, _ := json.Marshal(control.WSMessage{
		Type:    "job_start",
		RunID:   runID,
		LeaseID: leaseID,
	})
	if err := c1.Write(ctx, websocket.MessageText, startRaw); err != nil {
		t.Fatal(err)
	}
	// Wait for job_ack confirming the run is now running.
	_, _, err = c1.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Open an SSE stream while the run is actively running.
	sseCtx, sseCancel := context.WithTimeout(ctx, 15*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/runs/"+runID+"/events?stream=1", nil)
	sseReq.Header.Set("Authorization", "Bearer "+opTok)
	sseReq.Header.Set("Accept", "text/event-stream")
	sseResp, err := (&http.Client{}).Do(sseReq) //nolint:gosec // test loopback URL (2026-12-18)
	if err != nil {
		t.Fatalf("open SSE failed: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("open SSE unexpected status: %d", sseResp.StatusCode)
	}
	sseDone := make(chan error, 1)
	go func() {
		_, rerr := io.ReadAll(sseResp.Body)
		sseDone <- rerr
	}()

	// Simulate worker crash + reconnect claiming ZERO active leases so ResumeWorkerLeases
	// immediately abandons and finalizes the running run as failed.
	_ = c1.CloseNow()
	var c2 *websocket.Conn
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cTry, resp, derr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + wrkTok}},
		})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if derr != nil {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if werr := cTry.Write(ctx, websocket.MessageText, regRaw); werr != nil {
			_ = cTry.CloseNow()
			time.Sleep(20 * time.Millisecond)
			continue
		}
		// Give server a moment to complete registration (or reject duplicate before cleanup completes).
		time.Sleep(40 * time.Millisecond)
		r, found, _ := st.GetRun(ctx, runID)
		if found && r.Status.IsTerminal() {
			c2 = cTry
			break
		}
		_ = cTry.CloseNow()
	}
	if c2 == nil {
		t.Fatal("expected worker reconnect without active lease claims to finalize abandoned running run")
	}
	defer func() { _ = c2.CloseNow() }()

	// Open SSE stream MUST wake and close cleanly to EOF (not hang until client timeout!).
	select {
	case serr := <-sseDone:
		if serr != nil {
			t.Fatalf("expected clean SSE EOF on abandoned lease finalization, got %v", serr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SSE stream hung after ResumeWorkerLeases finalized abandoned run")
	}

	finalRun, found, err := st.GetRun(ctx, runID)
	if err != nil || !found || finalRun.Status != domain.RunStatusFailed {
		t.Fatalf("expected abandoned run to be finalized as failed, got %+v err=%v", finalRun, err)
	}

	// Steering the now-terminal run MUST fail with 409 Conflict.
	steerBody, _ := json.Marshal(map[string]string{"author": "operator", "content": "too late"})
	steerReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs/"+runID+"/steer", bytes.NewReader(steerBody))
	steerReq.Header.Set("Authorization", "Bearer "+opTok)
	steerReq.Header.Set("Content-Type", "application/json")
	steerResp, err := ts.Client().Do(steerReq) //nolint:gosec // test loopback URL (2026-12-18)
	if err != nil {
		t.Fatal(err)
	}
	_ = steerResp.Body.Close()
	if steerResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict steering finalized run, got %d", steerResp.StatusCode)
	}
}

type dispatchFaultStore struct {
	store.Store
	onLease        func(ctx context.Context, runID string)
	failGetRunOnce atomic.Bool
	getRunCalls    atomic.Int32
}

func (f *dispatchFaultStore) LeaseQueuedJob(ctx context.Context, runID, workerID, leaseID string, at time.Time) (store.QueuedJobRecord, bool, error) {
	rec, ok, err := f.Store.LeaseQueuedJob(ctx, runID, workerID, leaseID, at)
	if err == nil && ok && f.onLease != nil {
		f.onLease(ctx, runID)
	}
	return rec, ok, err
}

func (f *dispatchFaultStore) GetRun(ctx context.Context, id string) (domain.Run, bool, error) {
	n := f.getRunCalls.Add(1)
	if n == 2 && f.failGetRunOnce.CompareAndSwap(true, false) {
		return domain.Run{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "injected transient get_run failure")
	}
	return f.Store.GetRun(ctx, id)
}

func TestCancelDuringFailedDispatchWakesSSEAndTransientGetRunClosesSSE(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	baseStore, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = baseStore.Close() }()

	opTok := synthControlSecret(t, "oapop_")
	wrkTok := synthControlSecret(t, "oapwrk_")

	var (
		activeConnMu sync.Mutex
		activeConn   *websocket.Conn
		serverURL    string
	)
	faultStore := &dispatchFaultStore{Store: baseStore}
	faultStore.onLease = func(lctx context.Context, runID string) {
		// Record cancel intent while lease is pending, then abruptly sever the worker socket
		// so tryDispatch observes the closed worker and finalizes cancellation via ReleaseJobLease.
		_, _, _, _, _, _ = baseStore.CancelRunIfUnleased(lctx, runID, "cancelled during dispatch", time.Now().UTC())
		activeConnMu.Lock()
		c := activeConn
		u := serverURL
		activeConnMu.Unlock()
		if c != nil {
			_ = c.CloseNow()
			// Wait for observable state: handleWorkerWS's read loop observes EOF and
			// removes the worker from /api/v1/workers (marking wc.closing=true) before
			// tryDispatch checks curWC != cand.wc || cand.wc.closing.
			client := &http.Client{Timeout: 5 * time.Second}
			waitDeadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(waitDeadline) {
				req, _ := http.NewRequestWithContext(lctx, http.MethodGet, u+"/api/v1/workers", nil)
				req.Header.Set("Authorization", "Bearer "+opTok)
				resp, derr := client.Do(req) //nolint:gosec // test loopback URL (2026-12-22)
				if derr == nil {
					var workers []domain.WorkerInfo
					decErr := json.NewDecoder(resp.Body).Decode(&workers)
					_ = resp.Body.Close()
					if decErr == nil && len(workers) == 0 {
						break
					}
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
	}

	srv, err := control.NewServer(control.ServerConfig{
		Store:            faultStore,
		AuthToken:        opTok,
		WorkerAuthToken:  wrkTok,
		WorkerLeaseGrace: 10 * time.Second,
		Backstop:         backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	activeConnMu.Lock()
	serverURL = ts.URL
	activeConnMu.Unlock()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		ts.Close()
	}()

	// 1. Create a run BEFORE any worker connects and open an SSE stream immediately.
	createRun := func(repo string) string {
		t.Helper()
		body, _ := json.Marshal(control.FanOutRequest{
			Repos:   []string{repo},
			Mode:    domain.RunModeCraft,
			Harness: "exec",
			Command: []string{"true"},
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/runs", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+opTok)
		req.Header.Set("Content-Type", "application/json")
		resp, derr := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-18)
		if derr != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("create run failed: err=%v resp=%v", derr, resp)
		}
		var out struct {
			Run domain.Run `json:"run"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return out.Run.ID
	}

	runID := createRun("org/cancel-dispatch")

	sseCtx, sseCancel := context.WithTimeout(ctx, 15*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/runs/"+runID+"/events?stream=1", nil)
	sseReq.Header.Set("Authorization", "Bearer "+opTok)
	sseReq.Header.Set("Accept", "text/event-stream")
	sseResp, err := (&http.Client{}).Do(sseReq) //nolint:gosec // test loopback URL (2026-12-18)
	if err != nil {
		t.Fatalf("open SSE failed: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("open SSE unexpected status: %d", sseResp.StatusCode)
	}
	sseDone := make(chan error, 1)
	go func() {
		_, rerr := io.ReadAll(sseResp.Body)
		sseDone <- rerr
	}()

	// Connect worker: tryDispatch leases runID -> onLease records cancel_requested & closes WS
	// -> wc.send fails -> releaseDispatchedLease commits cancelled & MUST wake/close SSE!
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/worker"
	c1, resp1, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + wrkTok}},
	})
	if resp1 != nil && resp1.Body != nil {
		_ = resp1.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	activeConnMu.Lock()
	activeConn = c1
	activeConnMu.Unlock()
	defer func() { _ = c1.CloseNow() }()

	regRaw, _ := json.Marshal(control.WSMessage{
		Type:   "worker_register",
		Worker: &domain.WorkerInfo{ID: "worker-cancel-dispatch", MaxConcurrent: 1},
	})
	if err := c1.Write(ctx, websocket.MessageText, regRaw); err != nil {
		t.Fatal(err)
	}

	select {
	case serr := <-sseDone:
		if serr != nil {
			t.Fatalf("expected clean SSE EOF after dispatch cancellation, got %v", serr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("SSE stream hung after ReleaseJobLease finalized cancellation during failed dispatch")
	}

	finalRun, found, err := baseStore.GetRun(ctx, runID)
	if err != nil || !found || finalRun.Status != domain.RunStatusCancelled {
		t.Fatalf("expected run finalized as cancelled during failed dispatch, got %+v err=%v", finalRun, err)
	}

	// 2. Transient GetRun lookup error on SSE terminal check MUST terminate the stream cleanly
	//    instead of hanging indefinitely waiting for another wake.
	faultStore.onLease = nil
	runErrID := createRun("org/sse-getrun-err")
	faultStore.getRunCalls.Store(0)
	faultStore.failGetRunOnce.Store(true)

	sse2Ctx, sse2Cancel := context.WithTimeout(ctx, 15*time.Second)
	defer sse2Cancel()
	sse2Req, _ := http.NewRequestWithContext(sse2Ctx, http.MethodGet, ts.URL+"/api/v1/runs/"+runErrID+"/events?stream=1", nil)
	sse2Req.Header.Set("Authorization", "Bearer "+opTok)
	sse2Req.Header.Set("Accept", "text/event-stream")
	sse2Resp, err := (&http.Client{}).Do(sse2Req) //nolint:gosec // test loopback URL (2026-12-18)
	if err != nil {
		t.Fatalf("open SSE #2 failed: %v", err)
	}
	defer func() { _ = sse2Resp.Body.Close() }()
	if sse2Resp.StatusCode != http.StatusOK {
		t.Fatalf("open SSE #2 unexpected status: %d", sse2Resp.StatusCode)
	}
	sse2Done := make(chan error, 1)
	go func() {
		_, rerr := io.ReadAll(sse2Resp.Body)
		sse2Done <- rerr
	}()
	select {
	case serr := <-sse2Done:
		if serr != nil {
			t.Fatalf("expected clean SSE closure on transient GetRun error, got %v", serr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("SSE stream hung after transient GetRun error in isRunTerminal")
	}
}

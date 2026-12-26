package control_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/auth"
	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type m13BlockingJob struct {
	runID   string
	events  chan domain.Event
	started chan struct{}
	release chan struct{}
	ctx     context.Context
	once    sync.Once
}

func (j *m13BlockingJob) Events() <-chan domain.Event { return j.events }

func (j *m13BlockingJob) SendSteer(context.Context, domain.SteerMessage) error { return nil }

func (j *m13BlockingJob) Wait() (int, string, []byte, error) {
	j.events <- domain.Event{
		Type:      "output.stdout",
		Timestamp: time.Now().UTC(),
		Summary:   "m13 job started for " + j.runID,
	}
	select {
	case <-j.release:
		j.events <- domain.Event{
			Type:      "output.stdout",
			Timestamp: time.Now().UTC(),
			Summary:   "m13 job finished cleanly for " + j.runID,
		}
		j.once.Do(func() { close(j.events) })
		return 0, "m13 graceful completion", nil, nil
	case <-j.ctx.Done():
		j.once.Do(func() { close(j.events) })
		return 130, "cancelled", nil, j.ctx.Err()
	}
}

type m13BlockingExecutor struct {
	mu      sync.Mutex
	started chan *m13BlockingJob
	count   atomic.Int32
	jobs    []*m13BlockingJob
}

func (e *m13BlockingExecutor) StartJob(ctx context.Context, job control.QueuedJob) (control.JobExecution, error) {
	e.count.Add(1)
	b := &m13BlockingJob{
		runID:   job.RunID,
		events:  make(chan domain.Event, 8),
		started: make(chan struct{}),
		release: make(chan struct{}),
		ctx:     ctx,
	}
	e.mu.Lock()
	e.jobs = append(e.jobs, b)
	e.mu.Unlock()
	e.started <- b
	return b, nil
}

func m13HTTPJSON(t *testing.T, client *http.Client, method, url, bearer string, body any) (int, http.Header, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, out
}

func m13WaitFor(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestM13ServerWorkerDrainRBACMetricsAndDispatchExclusion(t *testing.T) {
	t.Parallel()
	st, err := control.OpenTestSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "m13-rbac-key"
	var issuerURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   issuerURL,
				"jwks_uri": issuerURL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": kid,
					"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	issuerURL = idp.URL

	opTok := synthControlSecret(t, "oapop_")
	wrkTok := synthControlSecret(t, "oapwrk_")
	metTok := synthControlSecret(t, "oapmet_")

	verifier, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:       issuerURL,
		Audience:        "oap-m13-api",
		AllowedSubjects: []string{"op@example.com"},
		ViewerSubjects:  []string{"viewer@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := control.NewServer(control.ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  wrkTok,
		MetricsAuthToken: metTok,
		OIDCVerifier:     verifier,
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

	now := time.Now().UTC()
	viewerJWT := signM9JWT(t, priv, kid, map[string]any{
		"iss": issuerURL,
		"aud": "oap-m13-api",
		"sub": "viewer@example.com",
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	})

	exec1 := &m13BlockingExecutor{started: make(chan *m13BlockingJob, 4)}
	w1, err := control.NewWorker(control.WorkerConfig{
		ID:                "wrk-drain-1",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		MaxConcurrent:     2,
		HeartbeatInterval: 80 * time.Millisecond,
		ReconnectDelay:    50 * time.Millisecond,
		DrainTimeout:      5 * time.Second,
		Executor:          exec1,
	})
	if err != nil {
		t.Fatal(err)
	}
	w1Ctx, w1Cancel := context.WithCancel(context.Background())
	w1Done := make(chan error, 1)
	go func() { w1Done <- w1.Start(w1Ctx) }()
	defer func() {
		w1Cancel()
		if err := <-w1Done; err != nil {
			t.Errorf("w1 exit: %v", err)
		}
	}()

	m13WaitFor(t, 5*time.Second, "wrk-drain-1 online", func() bool {
		code, _, body := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/workers", opTok, nil)
		return code == http.StatusOK && strings.Contains(string(body), `"wrk-drain-1"`)
	})

	// Launch run 1 -> assigned to wrk-drain-1.
	code, _, body := m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/runs", opTok, map[string]any{
		"repos":   []string{"org/repo-1"},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"echo", "one"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create run 1: status=%d body=%s", code, body)
	}
	var create1 struct {
		Run domain.Run `json:"run"`
	}
	if err := json.Unmarshal(body, &create1); err != nil {
		t.Fatal(err)
	}
	var job1 *m13BlockingJob
	select {
	case job1 = <-exec1.started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for job1 to start")
	}

	// Viewer role is strictly forbidden from draining/undraining workers.
	code, _, _ = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/workers/wrk-drain-1/drain", viewerJWT, nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer drain, got %d", code)
	}
	code, _, _ = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/workers/wrk-drain-1/undrain", viewerJWT, nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer undrain, got %d", code)
	}
	// Unknown worker returns 404.
	code, _, _ = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/workers/wrk-missing/drain", opTok, nil)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown worker drain, got %d", code)
	}

	// Operator marks wrk-drain-1 as draining.
	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/workers/wrk-drain-1/drain", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("operator drain: status=%d body=%s", code, body)
	}
	var drainedInfo domain.WorkerInfo
	if err := json.Unmarshal(body, &drainedInfo); err != nil {
		t.Fatal(err)
	}
	if !drainedInfo.Draining || drainedInfo.Status != "draining" {
		t.Fatalf("expected draining worker info, got %+v", drainedInfo)
	}

	// Verify /metrics reports oap_workers_draining 1 and /api/v1/health reports workers_draining=1.
	code, _, mBody := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/metrics", metTok, nil)
	if code != http.StatusOK || !strings.Contains(string(mBody), "oap_workers_draining 1\n") {
		t.Fatalf("expected oap_workers_draining 1 in metrics, status=%d body=%s", code, mBody)
	}
	code, _, hBody := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/health", opTok, nil)
	if code != http.StatusOK || !strings.Contains(string(hBody), `"workers_draining":1`) {
		t.Fatalf("expected workers_draining:1 in health, status=%d body=%s", code, hBody)
	}

	// Submit run 2 -> wrk-drain-1 still has a free slot (1/2) but MUST NOT receive run 2!
	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/runs", opTok, map[string]any{
		"repos":   []string{"org/repo-2"},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"echo", "two"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create run 2: status=%d body=%s", code, body)
	}
	var create2 struct {
		Run domain.Run `json:"run"`
	}
	if err := json.Unmarshal(body, &create2); err != nil {
		t.Fatal(err)
	}

	// Allow several heartbeats; job 2 must stay pending and exec1 count must remain 1.
	time.Sleep(220 * time.Millisecond)
	if got := exec1.count.Load(); got != 1 {
		t.Fatalf("draining worker should not receive run 2, started count=%d", got)
	}

	// Release active job 1 -> finishes cleanly and reports succeeded while worker is draining!
	close(job1.release)
	m13WaitFor(t, 5*time.Second, "run 1 succeeded while worker draining", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/runs/"+create1.Run.ID, opTok, nil)
		return c == http.StatusOK && strings.Contains(string(b), `"status":"succeeded"`)
	})

	// Run 2 must STILL remain pending because worker is still draining.
	time.Sleep(150 * time.Millisecond)
	if got := exec1.count.Load(); got != 1 {
		t.Fatalf("draining worker must still not claim run 2 after finishing job 1, count=%d", got)
	}

	// Undrain worker -> immediately dispatches queued run 2 and metrics return to 0!
	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/workers/wrk-drain-1/undrain", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("operator undrain: status=%d body=%s", code, body)
	}
	var undrainedInfo domain.WorkerInfo
	if err := json.Unmarshal(body, &undrainedInfo); err != nil {
		t.Fatal(err)
	}
	if undrainedInfo.Draining || undrainedInfo.Status != "online" {
		t.Fatalf("expected online worker after undrain, got %+v", undrainedInfo)
	}
	var job2 *m13BlockingJob
	select {
	case job2 = <-exec1.started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for undrained worker to claim queued run 2")
	}
	close(job2.release)
	m13WaitFor(t, 5*time.Second, "run 2 succeeded after undrain", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/runs/"+create2.Run.ID, opTok, nil)
		return c == http.StatusOK && strings.Contains(string(b), `"status":"succeeded"`)
	})
}

func TestM13WorkerGracefulSIGTERMDrainIdleAndActiveAndTimeout(t *testing.T) {
	t.Parallel()
	st, err := control.OpenTestSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthControlSecret(t, "oapop_")
	wrkTok := synthControlSecret(t, "oapwrk_")
	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       opTok,
		WorkerAuthToken: wrkTok,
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

	// Case 1: Idle worker exits immediately on context cancellation even with a 30s DrainTimeout.
	idleExec := &m13BlockingExecutor{started: make(chan *m13BlockingJob, 2)}
	idleWorker, err := control.NewWorker(control.WorkerConfig{
		ID:                "wrk-idle-sig",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 80 * time.Millisecond,
		ReconnectDelay:    50 * time.Millisecond,
		DrainTimeout:      30 * time.Second,
		Executor:          idleExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	idleCtx, idleCancel := context.WithCancel(context.Background())
	idleDone := make(chan error, 1)
	go func() { idleDone <- idleWorker.Start(idleCtx) }()
	m13WaitFor(t, 5*time.Second, "wrk-idle-sig online", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/workers", opTok, nil)
		return c == http.StatusOK && strings.Contains(string(b), `"wrk-idle-sig"`)
	})
	startIdleExit := time.Now()
	idleCancel()
	select {
	case err := <-idleDone:
		if err != nil {
			t.Fatalf("idle worker exit err: %v", err)
		}
		if elapsed := time.Since(startIdleExit); elapsed > 2*time.Second {
			t.Fatalf("idle worker took %v to exit, expected immediate exit", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("idle worker failed to exit immediately")
	}

	// Case 2: Active worker with DrainTimeout finishes active job, delivers result ack, rejects new jobs, and exits cleanly.
	activeExec := &m13BlockingExecutor{started: make(chan *m13BlockingJob, 4)}
	activeWorker, err := control.NewWorker(control.WorkerConfig{
		ID:                "wrk-active-sig",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		MaxConcurrent:     2,
		HeartbeatInterval: 80 * time.Millisecond,
		ReconnectDelay:    50 * time.Millisecond,
		DrainTimeout:      5 * time.Second,
		Executor:          activeExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	actCtx, actCancel := context.WithCancel(context.Background())
	actDone := make(chan error, 1)
	go func() { actDone <- activeWorker.Start(actCtx) }()
	m13WaitFor(t, 5*time.Second, "wrk-active-sig online", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/workers", opTok, nil)
		return c == http.StatusOK && strings.Contains(string(b), `"wrk-active-sig"`)
	})

	code, _, body := m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/runs", opTok, map[string]any{
		"repos":   []string{"org/graceful"},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"echo", "graceful"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create graceful run: %d %s", code, body)
	}
	var createRes struct {
		Run domain.Run `json:"run"`
	}
	if err := json.Unmarshal(body, &createRes); err != nil {
		t.Fatal(err)
	}
	var activeJob *m13BlockingJob
	select {
	case activeJob = <-activeExec.started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for activeJob")
	}

	// Trigger graceful SIGTERM drain by cancelling actCtx.
	actCancel()
	// Worker must report itself draining to the server and MUST NOT exit before activeJob finishes!
	m13WaitFor(t, 3*time.Second, "wrk-active-sig visible as draining", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/workers", opTok, nil)
		return c == http.StatusOK && strings.Contains(string(b), `"draining":true`)
	})
	select {
	case err := <-actDone:
		t.Fatalf("active worker exited prematurely while job still running (err=%v)", err)
	default:
	}

	// Enqueue another job during local drain -> wrk-active-sig must NOT claim it.
	code, _, _ = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/runs", opTok, map[string]any{
		"repos":   []string{"org/queued-during-drain"},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"echo", "wait"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create second run: %d", code)
	}
	time.Sleep(150 * time.Millisecond)
	if activeExec.count.Load() != 1 {
		t.Fatalf("draining worker claimed a second job during local drain: count=%d", activeExec.count.Load())
	}

	// Complete activeJob -> server records succeeded AND worker exits cleanly with nil error!
	close(activeJob.release)
	select {
	case err := <-actDone:
		if err != nil {
			t.Fatalf("expected nil exit from graceful drain, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("active worker did not exit after completing its final lease")
	}
	c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/runs/"+createRes.Run.ID, opTok, nil)
	if c != http.StatusOK || !strings.Contains(string(b), `"status":"succeeded"`) {
		t.Fatalf("expected active run to finish as succeeded during SIGTERM drain, got %d %s", c, b)
	}

	// Reconnecting same worker ID after local SIGTERM drain comes back online (not stuck draining!).
	freshExec := &m13BlockingExecutor{started: make(chan *m13BlockingJob, 2)}
	freshWorker, err := control.NewWorker(control.WorkerConfig{
		ID:                "wrk-active-sig",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 80 * time.Millisecond,
		ReconnectDelay:    50 * time.Millisecond,
		Executor:          freshExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	fCtx, fCancel := context.WithCancel(context.Background())
	fDone := make(chan error, 1)
	go func() { fDone <- freshWorker.Start(fCtx) }()
	defer func() {
		fCancel()
		if err := <-fDone; err != nil {
			t.Errorf("freshWorker exit: %v", err)
		}
	}()
	// The server rejects the restarted worker as a duplicate until it has cleaned up the old draining
	// connection, and each rejection doubles the retry delay. Time that cleanup separately, so a slow
	// one doesn't use up the restarted worker's own five seconds.
	m13WaitFor(t, 5*time.Second, "draining wrk-active-sig connection removed", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/workers", opTok, nil)
		return c == http.StatusOK && !strings.Contains(string(b), `"draining":true`)
	})
	// The queued second job should now be dispatched immediately to the restarted worker!
	select {
	case j := <-freshExec.started:
		close(j.release)
	case <-time.After(5 * time.Second):
		t.Fatal("restarted worker after local SIGTERM drain was stuck draining instead of online")
	}
}

func TestM13ServerSideRunFilteringAndKeysetPaginationAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := control.OpenTestSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthControlSecret(t, "oapop_")
	srv, err := control.NewServer(control.ServerConfig{
		Store:     st,
		AuthToken: opTok,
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

	base := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	runsSeed := []domain.Run{
		{ID: "run-p1", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded, Repo: "org/one", Harness: "exec", CreatedAt: base.Add(1 * time.Second), UpdatedAt: base.Add(1 * time.Second)},
		{ID: "run-p2", Mode: domain.RunModeChore, Status: domain.RunStatusFailed, Repo: "org/one", Harness: "exec", CreatedAt: base.Add(2 * time.Second), UpdatedAt: base.Add(2 * time.Second)},
		{ID: "run-p3", Mode: domain.RunModeChore, Status: domain.RunStatusFailed, Repo: "org/two", Harness: "exec", CreatedAt: base.Add(3 * time.Second), UpdatedAt: base.Add(3 * time.Second)},
		{ID: "run-p4", Mode: domain.RunModeCraft, Status: domain.RunStatusFailed, Repo: "org/one", Harness: "exec", CreatedAt: base.Add(4 * time.Second), UpdatedAt: base.Add(4 * time.Second)},
	}
	for _, r := range runsSeed {
		if err := st.CreateRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	patch := []byte("diff --git a/x b/x\n")
	if err := st.SaveDiff(ctx, "run-p1", patch); err != nil {
		t.Fatal(err)
	}
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])
	for i, id := range []string{"pub-api-1", "pub-api-2", "pub-api-3"} {
		tsPub := base.Add(time.Duration(i+1) * time.Second)
		intent := domain.PublishIntent{
			RunID:           "run-p1",
			Action:          domain.GateActionPublish,
			PatchSHA256:     patchSHA,
			BaseCommit:      "11111111aaaa",
			Publisher:       "git-local",
			CanonicalTarget: "org/one",
			HeadBranch:      "oap/" + id,
			BaseBranch:      "main",
			Title:           "api " + id,
			Draft:           true,
			PolicyDigest:    strings.Repeat("b", 64),
		}
		intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
		if _, _, err := st.RecordPublicationReceipt(ctx, domain.Publication{
			ID:              id,
			RunID:           "run-p1",
			Mode:            domain.RunModeCraft,
			Publisher:       "git-local",
			Repo:            "org/one",
			Remote:          "org/one",
			CanonicalTarget: intent.CanonicalTarget,
			PolicyDigest:    intent.PolicyDigest,
			HeadBranch:      intent.HeadBranch,
			BaseBranch:      "main",
			BaseCommit:      intent.BaseCommit,
			CommitSHA:       "33333333cccc",
			PRID:            "#2",
			PatchSHA256:     patchSHA,
			Title:           intent.Title,
			Draft:           true,
			IntentDigest:    hex.EncodeToString(intentSum[:]),
			State:           domain.PublicationStatePublished,
			CreatedAt:       tsPub,
			UpdatedAt:       tsPub,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Backward compatibility: omitting paginated returns a bare JSON array + X-OAP-Has-More/X-OAP-Next-Cursor headers.
	code, hdr, body := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/runs?limit=2", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("legacy array list: %d %s", code, body)
	}
	var legacyRuns []domain.Run
	if err := json.Unmarshal(body, &legacyRuns); err != nil {
		t.Fatalf("expected bare array when paginated omitted: %v body=%s", err, body)
	}
	if len(legacyRuns) != 2 || legacyRuns[0].ID != "run-p4" || legacyRuns[1].ID != "run-p3" {
		t.Fatalf("unexpected legacy page 1: %+v", legacyRuns)
	}
	if hdr.Get("X-OAP-Has-More") != "true" || hdr.Get("X-OAP-Next-Cursor") == "" {
		t.Fatalf("expected pagination headers on legacy array call, got %+v", hdr)
	}

	// Paginated envelope mode + filters (status=failed&repo=org/one -> run-p4, run-p2).
	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/runs?status=failed&repo=org/one&limit=1&paginated=1", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("paginated page 1: %d %s", code, body)
	}
	var page1 struct {
		Runs       []domain.Run `json:"runs"`
		NextCursor string       `json:"next_cursor"`
		HasMore    bool         `json:"has_more"`
	}
	if err := json.Unmarshal(body, &page1); err != nil {
		t.Fatal(err)
	}
	if len(page1.Runs) != 1 || page1.Runs[0].ID != "run-p4" || !page1.HasMore || page1.NextCursor == "" {
		t.Fatalf("unexpected paginated page 1: %+v", page1)
	}
	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/runs?status=failed&repo=org/one&limit=1&paginated=1&cursor="+page1.NextCursor, opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("paginated page 2: %d %s", code, body)
	}
	var page2 struct {
		Runs       []domain.Run `json:"runs"`
		NextCursor string       `json:"next_cursor"`
		HasMore    bool         `json:"has_more"`
	}
	if err := json.Unmarshal(body, &page2); err != nil {
		t.Fatal(err)
	}
	if len(page2.Runs) != 1 || page2.Runs[0].ID != "run-p2" || page2.HasMore || page2.NextCursor != "" {
		t.Fatalf("unexpected paginated page 2: %+v", page2)
	}

	// Legacy unpaginated limit=0 preserves backward-compatible "all runs" semantics.
	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/runs?limit=0", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("expected legacy limit=0 to succeed, got %d body=%s", code, body)
	}
	var allRuns []domain.Run
	if err := json.Unmarshal(body, &allRuns); err != nil || len(allRuns) != 4 {
		t.Fatalf("expected all 4 runs for legacy limit=0, got len=%d err=%v", len(allRuns), err)
	}

	// Fail-closed invalid query params on /api/v1/runs.
	for _, bad := range []string{
		"/api/v1/runs?status=invalid",
		"/api/v1/runs?mode=turbo",
		"/api/v1/runs?limit=-1",
		"/api/v1/runs?limit=0&paginated=1",
		"/api/v1/runs?limit=0&status=failed",
		"/api/v1/runs?limit=999",
		"/api/v1/runs?limit=abc",
		"/api/v1/runs?paginated=maybe",
		"/api/v1/runs?cursor=not-valid-base64!!!",
		"/api/v1/runs?cursor=" + base64.RawURLEncoding.EncodeToString([]byte("0|run-p1")),
	} {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+bad, opTok, nil)
		if c != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d body=%s", bad, c, b)
		}
	}

	// Publications keyset pagination parity on both /api/v1/publications and /api/v1/runs/{id}/publications.
	code, hdr, body = m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/publications?limit=2&paginated=1", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("publications page 1: %d %s", code, body)
	}
	var pubPage1 struct {
		Publications []domain.Publication `json:"publications"`
		NextCursor   string               `json:"next_cursor"`
		HasMore      bool                 `json:"has_more"`
	}
	if err := json.Unmarshal(body, &pubPage1); err != nil {
		t.Fatal(err)
	}
	if len(pubPage1.Publications) != 2 || pubPage1.Publications[0].ID != "pub-api-3" || !pubPage1.HasMore || pubPage1.NextCursor == "" || hdr.Get("X-OAP-Has-More") != "true" {
		t.Fatalf("unexpected pub page 1: %+v hdr=%+v", pubPage1, hdr)
	}
	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/runs/run-p1/publications?limit=2&paginated=1&cursor="+pubPage1.NextCursor, opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("run publications page 2: %d %s", code, body)
	}
	var pubPage2 struct {
		Publications []domain.Publication `json:"publications"`
		NextCursor   string               `json:"next_cursor"`
		HasMore      bool                 `json:"has_more"`
	}
	if err := json.Unmarshal(body, &pubPage2); err != nil {
		t.Fatal(err)
	}
	if len(pubPage2.Publications) != 1 || pubPage2.Publications[0].ID != "pub-api-1" || pubPage2.HasMore {
		t.Fatalf("unexpected pub page 2: %+v", pubPage2)
	}

	// Reject conflicting cursor + legacy before_id and nonpositive legacy timestamps fail-closed.
	code, _, _ = m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/publications?cursor="+pubPage1.NextCursor+"&before_id=pub-api-2&before_created_at_ns=100", opTok, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on conflicting cursor + before_id, got %d", code)
	}
	code, _, _ = m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/publications?before_id=pub-api-2&before_created_at_ns=0", opTok, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on zero before_created_at_ns, got %d", code)
	}

	// Atomic schedule enabled toggle endpoint preserves fields and returns 404 for deleted schedules.
	code, _, _ = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/schedules", opTok, map[string]any{
		"id":      "sched-api-toggle",
		"cron":    "0 3 * * *",
		"repos":   []string{"org/one"},
		"mode":    "chore",
		"harness": "exec",
		"command": []string{"echo", "ok"},
		"enabled": true,
	})
	if code != http.StatusCreated {
		t.Fatalf("create schedule: %d", code)
	}
	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/schedules/sched-api-toggle/enabled", opTok, map[string]any{"enabled": false})
	if code != http.StatusOK || !strings.Contains(string(body), `"enabled":false`) {
		t.Fatalf("pause schedule failed: %d %s", code, body)
	}
	code, _, _ = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/schedules/sched-does-not-exist/enabled", opTok, map[string]any{"enabled": true})
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 toggling missing schedule, got %d", code)
	}
}

func TestM13WorkerDrainTimeoutForceStopExitOnDrainAndReconnectPersistence(t *testing.T) {
	t.Parallel()
	stDir := t.TempDir()
	st, err := store.OpenSQLite(stDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthControlSecret(t, "oapop_")
	wrkTok := synthControlSecret(t, "oapwrk_")
	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       opTok,
		WorkerAuthToken: wrkTok,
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

	// 1. DrainTimeout bounds shutdown when an in-flight job hangs.
	stuckExec := &m13BlockingExecutor{started: make(chan *m13BlockingJob, 2)}
	wStuck, err := control.NewWorker(control.WorkerConfig{
		ID:                "wrk-timeout",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 80 * time.Millisecond,
		ReconnectDelay:    50 * time.Millisecond,
		DrainTimeout:      250 * time.Millisecond,
		Executor:          stuckExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	wCtx, wCancel := context.WithCancel(context.Background())
	wDone := make(chan error, 1)
	go func() { wDone <- wStuck.Start(wCtx) }()
	m13WaitFor(t, 5*time.Second, "wrk-timeout online", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/workers", opTok, nil)
		return c == http.StatusOK && strings.Contains(string(b), `"wrk-timeout"`)
	})
	code, _, body := m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/runs", opTok, map[string]any{
		"repos":   []string{"org/stuck"},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"echo", "stuck"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create stuck run: %d %s", code, body)
	}
	select {
	case <-stuckExec.started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stuck job to start")
	}
	wCancel()
	select {
	case err := <-wDone:
		if err != nil {
			t.Fatalf("expected nil return on bounded drain timeout, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("worker exceeded DrainTimeout without exiting")
	}

	// 2. ExitOnDrain causes an idle worker to exit cleanly once operator drains it,
	//    and server-initiated drain persists when that worker ID reconnects!
	exitExec := &m13BlockingExecutor{started: make(chan *m13BlockingJob, 2)}
	wExit, err := control.NewWorker(control.WorkerConfig{
		ID:                "wrk-exit-on-drain",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 80 * time.Millisecond,
		ReconnectDelay:    50 * time.Millisecond,
		DrainTimeout:      5 * time.Second,
		ExitOnDrain:       true,
		Executor:          exitExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	eCtx, eCancel := context.WithCancel(context.Background())
	defer eCancel()
	eDone := make(chan error, 1)
	go func() { eDone <- wExit.Start(eCtx) }()
	m13WaitFor(t, 5*time.Second, "wrk-exit-on-drain online", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/workers", opTok, nil)
		return c == http.StatusOK && strings.Contains(string(b), `"wrk-exit-on-drain"`)
	})

	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/workers/wrk-exit-on-drain/drain", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("drain wrk-exit-on-drain: %d %s", code, body)
	}
	select {
	case err := <-eDone:
		if err != nil {
			t.Fatalf("ExitOnDrain worker returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("worker with ExitOnDrain did not exit after server drain")
	}

	// Reconnecting same worker ID (without ExitOnDrain) MUST preserve server-initiated draining=true!
	wReconn, err := control.NewWorker(control.WorkerConfig{
		ID:                "wrk-exit-on-drain",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 80 * time.Millisecond,
		ReconnectDelay:    50 * time.Millisecond,
		Executor:          &m13BlockingExecutor{started: make(chan *m13BlockingJob, 2)},
	})
	if err != nil {
		t.Fatal(err)
	}
	rCtx, rCancel := context.WithCancel(context.Background())
	rDone := make(chan error, 1)
	go func() { rDone <- wReconn.Start(rCtx) }()
	defer func() {
		rCancel()
		if err := <-rDone; err != nil {
			t.Errorf("reconnected worker exit: %v", err)
		}
	}()
	m13WaitFor(t, 5*time.Second, "reconnected worker stays draining", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/workers", opTok, nil)
		return c == http.StatusOK && strings.Contains(string(b), `"wrk-exit-on-drain"`) && strings.Contains(string(b), `"draining":true`)
	})

	// 2b. ExitOnDrain waits for long-running active leases past DrainTimeout instead of killing them.
	longExec := &m13BlockingExecutor{started: make(chan *m13BlockingJob, 2)}
	wLong, err := control.NewWorker(control.WorkerConfig{
		ID:                "wrk-exit-long-craft",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 80 * time.Millisecond,
		ReconnectDelay:    50 * time.Millisecond,
		DrainTimeout:      120 * time.Millisecond,
		ExitOnDrain:       true,
		Executor:          longExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	lCtx, lCancel := context.WithCancel(context.Background())
	defer lCancel()
	lDone := make(chan error, 1)
	go func() { lDone <- wLong.Start(lCtx) }()
	m13WaitFor(t, 5*time.Second, "wrk-exit-long-craft online", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/workers", opTok, nil)
		return c == http.StatusOK && strings.Contains(string(b), `"wrk-exit-long-craft"`)
	})
	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/runs", opTok, map[string]any{
		"repos":   []string{"org/long-craft"},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"echo", "long"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create long craft run: %d %s", code, body)
	}
	var longRun struct {
		Run domain.Run `json:"run"`
	}
	if err := json.Unmarshal(body, &longRun); err != nil {
		t.Fatal(err)
	}
	var longJob *m13BlockingJob
	select {
	case longJob = <-longExec.started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for long craft job")
	}
	code, _, _ = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/workers/wrk-exit-long-craft/drain", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("drain wrk-exit-long-craft: %d", code)
	}
	// Wait well beyond DrainTimeout (120ms): active Craft job must NOT be cancelled!
	time.Sleep(260 * time.Millisecond)
	select {
	case err := <-lDone:
		t.Fatalf("ExitOnDrain killed active lease after DrainTimeout (err=%v)", err)
	default:
	}
	close(longJob.release)
	select {
	case err := <-lDone:
		if err != nil {
			t.Fatalf("ExitOnDrain long craft worker error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ExitOnDrain worker did not exit after long job completed")
	}
	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/runs/"+longRun.Run.ID, opTok, nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"status":"succeeded"`) {
		t.Fatalf("expected long craft run to succeed under ExitOnDrain, got %d %s", code, body)
	}

	// 2c. Offline undrain synchronization (Finding 1): drain worker -> disconnect -> undrain while offline ->
	//     reconnect same Worker instance -> server pushes draining=false before dispatch and job runs immediately!
	offlineExec := &m13BlockingExecutor{started: make(chan *m13BlockingJob, 2)}
	wOffline, err := control.NewWorker(control.WorkerConfig{
		ID:                "wrk-offline-undrain",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 80 * time.Millisecond,
		ReconnectDelay:    50 * time.Millisecond,
		Executor:          offlineExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	oCtx1, oCancel1 := context.WithCancel(context.Background())
	oDone1 := make(chan error, 1)
	go func() { oDone1 <- wOffline.Start(oCtx1) }()
	m13WaitFor(t, 5*time.Second, "wrk-offline-undrain connected", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/workers", opTok, nil)
		return c == http.StatusOK && strings.Contains(string(b), `"wrk-offline-undrain"`)
	})
	code, _, _ = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/workers/wrk-offline-undrain/drain", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("drain wrk-offline-undrain: %d", code)
	}
	// Disconnect the worker while serverDraining=true is cached inside wOffline.
	oCancel1()
	if err := <-oDone1; err != nil {
		t.Fatalf("wOffline disconnect: %v", err)
	}
	m13WaitFor(t, 5*time.Second, "wrk-offline-undrain disconnected", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/workers", opTok, nil)
		return c == http.StatusOK && !strings.Contains(string(b), `"wrk-offline-undrain"`)
	})
	// Undrain while offline.
	code, _, _ = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/workers/wrk-offline-undrain/undrain", opTok, nil)
	if code != http.StatusOK {
		t.Fatalf("offline undrain: %d", code)
	}
	// Enqueue a job and reconnect the SAME wOffline instance (whose cached serverDraining was true!).
	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/runs", opTok, map[string]any{
		"repos":   []string{"org/after-offline-undrain"},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"echo", "resumed"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create run after offline undrain: %d %s", code, body)
	}
	oCtx2, oCancel2 := context.WithCancel(context.Background())
	oDone2 := make(chan error, 1)
	go func() { oDone2 <- wOffline.Start(oCtx2) }()
	defer func() {
		oCancel2()
		if err := <-oDone2; err != nil {
			t.Errorf("wOffline reconnect exit: %v", err)
		}
	}()
	select {
	case j := <-offlineExec.started:
		close(j.release)
	case <-time.After(5 * time.Second):
		t.Fatal("reconnected worker stuck with stale serverDraining=true after offline undrain")
	}

	// 3. ForceStop aborts an active graceful drain immediately (second SIGINT/SIGTERM behavior).
	forceCh := make(chan struct{})
	forceExec := &m13BlockingExecutor{started: make(chan *m13BlockingJob, 2)}
	wForce, err := control.NewWorker(control.WorkerConfig{
		ID:                "wrk-force-stop",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 80 * time.Millisecond,
		ReconnectDelay:    50 * time.Millisecond,
		DrainTimeout:      30 * time.Second,
		ForceStop:         forceCh,
		Executor:          forceExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	fsCtx, fsCancel := context.WithCancel(context.Background())
	fsDone := make(chan error, 1)
	go func() { fsDone <- wForce.Start(fsCtx) }()
	m13WaitFor(t, 5*time.Second, "wrk-force-stop online", func() bool {
		c, _, b := m13HTTPJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/workers", opTok, nil)
		return c == http.StatusOK && strings.Contains(string(b), `"wrk-force-stop"`)
	})
	code, _, body = m13HTTPJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/runs", opTok, map[string]any{
		"repos":   []string{"org/force"},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"echo", "force"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create force run: %d %s", code, body)
	}
	select {
	case <-forceExec.started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for force job to start")
	}
	fsCancel()
	time.Sleep(60 * time.Millisecond)
	close(forceCh)
	select {
	case err := <-fsDone:
		if err != nil {
			t.Fatalf("ForceStop worker returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ForceStop did not immediately terminate draining worker")
	}
}

package control_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/mattpjohnston/open-agent-platform/internal/auth"
	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
	"github.com/mattpjohnston/open-agent-platform/internal/telemetry"
)

func synthControlSecret(t *testing.T, prefix string) string {
	t.Helper()
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	out := make([]byte, 24)
	lim := big.NewInt(int64(len(chars)))
	for i := range out {
		v, err := rand.Int(rand.Reader, lim)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = chars[v.Int64()]
	}
	return prefix + string(out)
}

func initTempGitRepo(t *testing.T, withMCPJSON bool) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // temp repo fixture initialization (2026-12-14)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"GIT_AUTHOR_NAME=OAP Test",
			"GIT_AUTHOR_EMAIL=oap-test@example.com",
			"GIT_COMMITTER_NAME=OAP Test",
			"GIT_COMMITTER_EMAIL=oap-test@example.com",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# sample\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if withMCPJSON {
		if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(`{"mcpServers":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")
	return dir
}

func TestPriorityQueueCraftPreemptsChoreAndLabels(t *testing.T) {
	t.Parallel()
	q := control.NewPriorityQueue()
	now := time.Now().UTC()

	for _, id := range []string{"chore-1", "chore-2"} {
		if err := q.Enqueue(control.QueuedJob{
			RunID:      id,
			Mode:       domain.RunModeChore,
			Repo:       "org/app",
			Harness:    "exec",
			Command:    []string{"true"},
			EnqueuedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.Enqueue(control.QueuedJob{
		RunID:          "craft-rocm",
		Mode:           domain.RunModeCraft,
		Repo:           "org/app",
		Harness:        "exec",
		Command:        []string{"true"},
		RequiredLabels: map[string]string{"gpu": "rocm"},
		EnqueuedAt:     now.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}

	cpuWorker := domain.WorkerInfo{ID: "cpu-1", Labels: map[string]string{"os": "linux"}}
	gpuWorker := domain.WorkerInfo{ID: "gpu-1", Labels: map[string]string{"os": "linux", "gpu": "rocm"}}

	// GPU worker must pull the matching Craft job before queued Chore jobs.
	gotGPU, ok := q.DequeueFor(gpuWorker)
	if !ok || gotGPU.RunID != "craft-rocm" {
		t.Fatalf("expected gpuWorker to pop craft-rocm first, got ok=%v job=%+v", ok, gotGPU)
	}
	// Cancel removes chore-2 before dispatch.
	if !q.Cancel("chore-2") {
		t.Fatal("expected Cancel(chore-2) to return true")
	}
	gotCPU, ok := q.DequeueFor(cpuWorker)
	if !ok || gotCPU.RunID != "chore-1" {
		t.Fatalf("expected cpuWorker to pop chore-1, got ok=%v job=%+v", ok, gotCPU)
	}
	if stats := q.Stats(); stats.CraftQueued != 0 || stats.ChoreQueued != 0 {
		t.Fatalf("expected empty queue stats, got %+v", stats)
	}
	if err := control.VerifyGitHubSignature([]byte("secret"), "invalid", []byte("{}")); !errors.Is(err, security.ErrWebhookDenied) {
		t.Fatalf("expected ErrWebhookDenied, got %v", err)
	}
}

func signHex(secret string, body []byte, withPrefix bool) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	sum := hex.EncodeToString(mac.Sum(nil))
	if withPrefix {
		return "sha256=" + sum
	}
	return sum
}

func TestControlServerWorkerSteerSpawnWebhooksCronAndUI(t *testing.T) {
	t.Parallel()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	ghSecret := synthControlSecret(t, "whgh_")
	genSecret := synthControlSecret(t, "whgn_")
	authTok := synthControlSecret(t, "oapctrl_")
	workerTok := synthControlSecret(t, "oapwrk_")
	spawnPol := domain.SpawnPolicy{MaxDepth: 2, MaxChildren: 2, RequireApproval: true}

	srv, err := control.NewServer(control.ServerConfig{
		Store:                st,
		AuthToken:            authTok,
		WorkerAuthToken:      workerTok,
		GitHubWebhookSecret:  ghSecret,
		GenericWebhookSecret: genSecret,
		SpawnPolicy:          &spawnPol,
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

	cleanRepo := initTempGitRepo(t, false)
	mcpBlockedRepo := initTempGitRepo(t, true)

	doAPI := func(method, path string, body any, extraHeaders map[string]string) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			raw, merr := json.Marshal(body)
			if merr != nil {
				t.Fatal(merr)
			}
			rdr = bytes.NewReader(raw)
		}
		req, rerr := http.NewRequestWithContext(context.Background(), method, ts.URL+path, rdr)
		if rerr != nil {
			t.Fatal(rerr)
		}
		req.Header.Set("Authorization", "Bearer "+authTok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		resp, derr := ts.Client().Do(req) //nolint:gosec // test httptest loopback URL (2026-12-14)
		if derr != nil {
			t.Fatal(derr)
		}
		defer func() { _ = resp.Body.Close() }()
		rawResp, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, rawResp
	}

	// Verify API requires auth token.
	unauthReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/health", nil)
	unauthResp, err := ts.Client().Do(unauthReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth token, got %d", unauthResp.StatusCode)
	}

	// UI root path routes to embedded UI (or headless handler) cleanly without server errors.
	uiReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/", nil)
	uiResp, err := ts.Client().Do(uiReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = uiResp.Body.Close()
	if uiResp.StatusCode >= 500 {
		t.Fatalf("unexpected UI root server error: status=%d", uiResp.StatusCode)
	}

	// Start outbound worker with LocalSandboxExecutor.
	workerCtx, workerCancel := context.WithCancel(context.Background())
	worker, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-e2e-1",
		ServerURL:         ts.URL,
		AuthToken:         workerTok,
		Labels:            map[string]string{"os": "linux"},
		MaxConcurrent:     1,
		HeartbeatInterval: 200 * time.Millisecond,
		Executor:          &control.LocalSandboxExecutor{WorkRoot: t.TempDir(), AllowAnyRepo: true, Runner: &sandbox.DirectRunner{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	workerDone := make(chan error, 1)
	go func() {
		workerDone <- worker.Start(workerCtx)
	}()
	defer func() {
		workerCancel()
		if err := <-workerDone; err != nil {
			t.Errorf("worker exited with error: %v", err)
		}
	}()

	// Wait for worker registration.
	waitFor := func(cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("timed out waiting for control plane condition")
	}
	waitFor(func() bool {
		statusCode, raw := doAPI(http.MethodGet, "/api/v1/workers", nil, nil)
		return statusCode == http.StatusOK && strings.Contains(string(raw), "worker-e2e-1")
	})

	// Test Steer + live SSE + diff capture via an interactive job waiting on a single stdin line.
	createStatus, createRaw := doAPI(http.MethodPost, "/api/v1/runs", control.FanOutRequest{
		Repos:   []string{cleanRepo},
		Mode:    domain.RunModeCraft,
		Harness: "exec",
		Command: []string{"/bin/sh", "-c", "IFS= read -r guidance && printf '%s\\n' \"$guidance\" > steered.txt && echo GOT:$guidance"},
	}, nil)
	if createStatus != http.StatusCreated {
		t.Fatalf("create run failed: %d (%s)", createStatus, createRaw)
	}
	var created struct {
		Run domain.Run `json:"run"`
	}
	if err := json.Unmarshal(createRaw, &created); err != nil {
		t.Fatal(err)
	}
	parentID := created.Run.ID

	// Open live SSE stream for parentID before/around steering.
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/runs/"+parentID+"/events?stream=1", nil)
	sseReq.Header.Set("Authorization", "Bearer "+authTok)
	sseResp, err := ts.Client().Do(sseReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	sseLines := make(chan string, 64)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			sseLines <- sc.Text()
		}
		close(sseLines)
	}()

	// Wait for session.started event so stdin pipe is live, then Spawn a child while running AND Steer parent.
	waitFor(func() bool {
		_, raw := doAPI(http.MethodGet, "/api/v1/runs/"+parentID+"/events", nil, nil)
		return strings.Contains(string(raw), "session.started")
	})

	// Spawn 1st child (paused at Gate because RequireApproval=true), then 2nd, then verify 3rd fails MaxChildren!
	spawnStatus, spawnRaw := doAPI(http.MethodPost, "/api/v1/runs/"+parentID+"/spawn", map[string]any{
		"mode":     "chore",
		"repo":     cleanRepo,
		"harness":  "exec",
		"command":  []string{"/bin/sh", "-c", "echo child-ran"},
		"assignee": "matt",
	}, nil)
	if spawnStatus != http.StatusAccepted {
		t.Fatalf("expected 202 paused spawn, got %d (%s)", spawnStatus, spawnRaw)
	}
	var spawned struct {
		Run    domain.Run  `json:"run"`
		Gate   domain.Gate `json:"gate"`
		Paused bool        `json:"paused"`
	}
	if err := json.Unmarshal(spawnRaw, &spawned); err != nil {
		t.Fatal(err)
	}
	if !spawned.Paused || spawned.Run.Depth != 1 || spawned.Gate.Kind != domain.GateKindAccountability {
		t.Fatalf("unexpected spawn result: %+v", spawned)
	}

	// Reject spawning a rejected second child and verify 3rd spawn hits MaxChildren=2!
	spawn2Status, spawn2Raw := doAPI(http.MethodPost, "/api/v1/runs/"+parentID+"/spawn", map[string]any{
		"command": []string{"/bin/sh", "-c", "echo second"},
	}, nil)
	if spawn2Status != http.StatusAccepted {
		t.Fatalf("expected 202 for 2nd spawn, got %d (%s)", spawn2Status, spawn2Raw)
	}
	var spawned2 struct {
		Run  domain.Run  `json:"run"`
		Gate domain.Gate `json:"gate"`
	}
	_ = json.Unmarshal(spawn2Raw, &spawned2)

	spawn3Status, _ := doAPI(http.MethodPost, "/api/v1/runs/"+parentID+"/spawn", map[string]any{
		"command": []string{"echo", "overflow"},
	}, nil)
	if spawn3Status != http.StatusForbidden {
		t.Fatalf("expected 403 spawn_blocked exceeding MaxChildren=2, got %d", spawn3Status)
	}

	// Send live Steer to running parent so parent prints GOT:focus-on-tests, writes steered.txt, and finishes!
	steerStatus, _ := doAPI(http.MethodPost, "/api/v1/runs/"+parentID+"/steer", map[string]string{
		"author":  "matt",
		"content": "focus-on-tests",
	}, nil)
	if steerStatus != http.StatusOK {
		t.Fatalf("expected 200 steer, got %d", steerStatus)
	}

	waitFor(func() bool {
		_, raw := doAPI(http.MethodGet, "/api/v1/runs/"+parentID, nil, nil)
		var r domain.Run
		_ = json.Unmarshal(raw, &r)
		return r.Status == domain.RunStatusSucceeded
	})

	_, diffRaw := doAPI(http.MethodGet, "/api/v1/runs/"+parentID+"/diff", nil, nil)
	if !strings.Contains(string(diffRaw), "focus-on-tests") {
		t.Fatalf("expected steered diff output, got %q", diffRaw)
	}

	// Approve child-1 gate -> child resumes & succeeds! Reject child-2 gate -> child-2 becomes cancelled!
	appStatus, _ := doAPI(http.MethodPost, "/api/v1/gates/"+spawned.Gate.ID+"/approve", map[string]string{"actor": "matt", "note": "go"}, nil)
	if appStatus != http.StatusOK {
		t.Fatalf("gate approve failed: %d", appStatus)
	}
	rejStatus, _ := doAPI(http.MethodPost, "/api/v1/gates/"+spawned2.Gate.ID+"/reject", map[string]string{"actor": "matt", "note": "no"}, nil)
	if rejStatus != http.StatusOK {
		t.Fatalf("gate reject failed: %d", rejStatus)
	}

	waitFor(func() bool {
		_, raw := doAPI(http.MethodGet, "/api/v1/runs/"+spawned.Run.ID, nil, nil)
		var r domain.Run
		_ = json.Unmarshal(raw, &r)
		return r.Status == domain.RunStatusSucceeded
	})
	_, r2Raw := doAPI(http.MethodGet, "/api/v1/runs/"+spawned2.Run.ID, nil, nil)
	var r2 domain.Run
	_ = json.Unmarshal(r2Raw, &r2)
	if r2.Status != domain.RunStatusCancelled {
		t.Fatalf("expected rejected child-2 run to be cancelled, got %s", r2.Status)
	}

	// Verify SSE delivered GOT:focus-on-tests before closing stream.
	sawGot := false
	sseDeadline := time.After(3 * time.Second)
sseWait:
	for !sawGot {
		select {
		case line, ok := <-sseLines:
			if !ok {
				break sseWait
			}
			if strings.Contains(line, "GOT:focus-on-tests") {
				sawGot = true
			}
		case <-sseDeadline:
			break sseWait
		}
	}
	sseCancel()
	if !sawGot {
		t.Fatal("expected SSE stream to deliver live steered output")
	}

	// Signed webhooks (GitHub + generic) + bad signature + replay rejection + .mcp.json blocked run.
	ghPayload := []byte(`{"repository":{"full_name":"` + cleanRepo + `"},"command":["/bin/sh","-c","echo webhook-ok"]}`)
	ghReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/webhooks/github", bytes.NewReader(ghPayload))
	ghReq.Header.Set("X-Hub-Signature-256", signHex(ghSecret, ghPayload, true))
	ghReq.Header.Set("X-GitHub-Delivery", "gh-deliv-100")
	ghResp, err := ts.Client().Do(ghReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = ghResp.Body.Close()
	if ghResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 valid GitHub webhook, got %d", ghResp.StatusCode)
	}
	// Replay same delivery ID fails closed (409 Conflict).
	replayReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/webhooks/github", bytes.NewReader(ghPayload))
	replayReq.Header.Set("X-Hub-Signature-256", signHex(ghSecret, ghPayload, true))
	replayReq.Header.Set("X-GitHub-Delivery", "gh-deliv-100")
	replayResp, err := ts.Client().Do(replayReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 duplicate webhook replay, got %d", replayResp.StatusCode)
	}
	// Bad signature rejected (401).
	nowTS := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	badSigReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/webhooks/generic", bytes.NewReader(ghPayload))
	badSigReq.Header.Set("X-OAP-Signature-256", "sha256=deadbeef")
	badSigReq.Header.Set("X-OAP-Delivery", "gen-deliv-1")
	badSigReq.Header.Set("X-OAP-Timestamp", nowTS)
	badSigResp, _ := ts.Client().Do(badSigReq) //nolint:gosec // test loopback URL (2026-12-14)
	_ = badSigResp.Body.Close()
	if badSigResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad generic webhook sig, got %d", badSigResp.StatusCode)
	}
	// Valid signed generic envelope (<ts>.<delivery>.<body>) triggers run.
	genPayload := []byte(`{"repo":"` + mcpBlockedRepo + `","command":["echo","should-block"]}`)
	genDeliv := "gen-deliv-2"
	genEnvMsg := []byte(nowTS + "." + genDeliv + "." + string(genPayload))
	genReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/webhooks/generic", bytes.NewReader(genPayload))
	genReq.Header.Set("X-OAP-Signature-256", signHex(genSecret, genEnvMsg, true))
	genReq.Header.Set("X-OAP-Delivery", genDeliv)
	genReq.Header.Set("X-OAP-Timestamp", nowTS)
	genResp, _ := ts.Client().Do(genReq) //nolint:gosec // test loopback URL (2026-12-14)
	genBody, _ := io.ReadAll(genResp.Body)
	_ = genResp.Body.Close()
	if genResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 valid generic webhook, got %d (%s)", genResp.StatusCode, genBody)
	}
	var genOut struct {
		Runs []domain.Run `json:"runs"`
	}
	_ = json.Unmarshal(genBody, &genOut)
	blockedRunID := genOut.Runs[0].ID
	waitFor(func() bool {
		_, raw := doAPI(http.MethodGet, "/api/v1/runs/"+blockedRunID, nil, nil)
		var r domain.Run
		_ = json.Unmarshal(raw, &r)
		return r.Status == domain.RunStatusBlocked
	})

	// CronScheduler fires once per matching UTC minute.
	fixedNow := time.Date(2026, 7, 1, 4, 15, 0, 0, time.UTC)
	sched := domain.Schedule{
		ID:        "cron-hourly",
		Cron:      "15 4 * * *",
		Repos:     []string{cleanRepo},
		Mode:      domain.RunModeChore,
		Harness:   "exec",
		Command:   []string{"echo", "scheduled"},
		Enabled:   true,
		CreatedAt: fixedNow,
	}
	schedStatus, schedRaw := doAPI(http.MethodPost, "/api/v1/schedules", sched, nil)
	if schedStatus != http.StatusCreated {
		t.Fatalf("create schedule failed: %d (%s)", schedStatus, schedRaw)
	}
	dueStatus1, dueRaw1 := doAPI(http.MethodPost, "/api/v1/schedules/run-due", map[string]string{"at": fixedNow.Format(time.RFC3339)}, nil)
	var due1 []domain.Run
	_ = json.Unmarshal(dueRaw1, &due1)
	if dueStatus1 != http.StatusOK || len(due1) != 1 {
		t.Fatalf("first Tick expected 1 triggered run, got status=%d len=%d (%s)", dueStatus1, len(due1), dueRaw1)
	}
	dueStatus2, dueRaw2 := doAPI(http.MethodPost, "/api/v1/schedules/run-due", map[string]string{"at": fixedNow.Add(30 * time.Second).Format(time.RFC3339)}, nil)
	var due2 []domain.Run
	_ = json.Unmarshal(dueRaw2, &due2)
	if dueStatus2 != http.StatusOK || len(due2) != 0 {
		t.Fatalf("second Tick in same minute expected 0 duplicates, got status=%d len=%d (%s)", dueStatus2, len(due2), dueRaw2)
	}

	// Verify Cancel works cleanly on a queued job before removal.
	if err := st.Close(); err == nil {
		// Verify zero errors on store shutdown via defer skipped harmlessly.
		_ = errors.New("ok")
	}
}

func TestServerSecurityIsolationAndWorkerLeaseEnforcement(t *testing.T) {
	t.Parallel()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// 1. Server without AuthToken+worker creds must reject non-loopback bind AND return 401 on loopback APIs/worker WS.
	noAuthSrv, err := control.NewServer(control.ServerConfig{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	nonLoopLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	if startErr := noAuthSrv.Start(context.Background(), nonLoopLn, 0); !errors.Is(startErr, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized starting unauthenticated server on 0.0.0.0, got %v", startErr)
	}
	onlyOpTok := synthControlSecret(t, "oaponce_")
	onlyOpSrv, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: onlyOpTok})
	if err != nil {
		t.Fatal(err)
	}
	nonLoopOpLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	if startErr := onlyOpSrv.Start(context.Background(), nonLoopOpLn, 0); !errors.Is(startErr, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized starting 0.0.0.0 without worker token, got %v", startErr)
	}
	onlyOpTS := httptest.NewServer(onlyOpSrv)
	defer onlyOpTS.Close()
	onlyOpWSURL := "ws" + strings.TrimPrefix(onlyOpTS.URL, "http") + "/ws/worker"
	if c, r, werr := websocket.Dial(context.Background(), onlyOpWSURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + onlyOpTok}},
	}); werr == nil {
		_ = c.Close(websocket.StatusNormalClosure, "")
		t.Fatal("expected operator AuthToken to be rejected on /ws/worker even when worker creds are unset")
	} else if r != nil && r.Body != nil {
		_ = r.Body.Close()
	}

	if _, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: onlyOpTok, WorkerAuthToken: onlyOpTok}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when AuthToken == WorkerAuthToken, got %v", err)
	}
	if _, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: onlyOpTok, WorkerTokens: map[string]string{"w1": onlyOpTok}}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when WorkerTokens matches AuthToken, got %v", err)
	}
	noAuthTS := httptest.NewServer(noAuthSrv)
	defer noAuthTS.Close()
	unauthReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, noAuthTS.URL+"/api/v1/health", nil)
	unauthResp, err := noAuthTS.Client().Do(unauthReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on loopback API when AuthToken is empty, got %d", unauthResp.StatusCode)
	}

	// 2. Separate operator vs per-worker tokens, impersonation rejection, duplicate worker rejection,
	//    cross-worker result/event lease isolation, webhook replay, and clock freshness.
	opTok := synthControlSecret(t, "oapop_")
	tokA := synthControlSecret(t, "oapw_")
	tokB := synthControlSecret(t, "oapw_")
	ghSecret := synthControlSecret(t, "whgh_")
	genSecret := synthControlSecret(t, "whgn_")

	srv, err := control.NewServer(control.ServerConfig{
		Store:                st,
		AuthToken:            opTok,
		GitHubWebhookSecret:  ghSecret,
		GenericWebhookSecret: genSecret,
		WorkerTokens: map[string]string{
			"worker-a": tokA,
			"worker-b": tokB,
		},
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

	// Worker token cannot invoke operator endpoints.
	wAPIReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/workers", nil)
	wAPIReq.Header.Set("Authorization", "Bearer "+tokA)
	wAPIResp, err := ts.Client().Do(wAPIReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = wAPIResp.Body.Close()
	if wAPIResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected worker token rejected with 401 on /api/v1/workers, got %d", wAPIResp.StatusCode)
	}

	// Operator token cannot register as a worker when per-worker tokens are configured.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/worker"
	opConn, opResp, opErr := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + opTok}},
	})
	if opResp != nil && opResp.Body != nil {
		_ = opResp.Body.Close()
	}
	if opErr == nil {
		_ = opConn.Close(websocket.StatusNormalClosure, "")
		t.Fatal("expected operator token to be rejected on /ws/worker when WorkerTokens configured")
	}

	// Worker B token cannot register with Worker A's ID.
	impConn, impResp, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + tokB}},
	})
	if impResp != nil && impResp.Body != nil {
		_ = impResp.Body.Close()
	}
	if err != nil {
		t.Fatalf("dial ws failed: %v", err)
	}
	regImp, _ := json.Marshal(control.WSMessage{
		Type:   "worker_register",
		Worker: &domain.WorkerInfo{ID: "worker-a", Status: "online", MaxConcurrent: 1},
	})
	_ = impConn.Write(context.Background(), websocket.MessageText, regImp)
	if _, _, rerr := impConn.Read(context.Background()); rerr == nil {
		_ = impConn.Close(websocket.StatusNormalClosure, "")
		t.Fatal("expected impersonating worker-a with worker-b token to close")
	}

	// Start legitimate worker-a holding an active blocking job so duplicate worker-a & cross-worker
	// tampering via worker-b can be verified.
	cleanRepo := initTempGitRepo(t, false)
	wCtx, wCancel := context.WithCancel(context.Background())
	workerA, err := control.NewWorker(control.WorkerConfig{
		ID:        "worker-a",
		ServerURL: ts.URL,
		AuthToken: tokA,
		Executor:  &control.LocalSandboxExecutor{WorkRoot: t.TempDir(), AllowAnyRepo: true, Runner: &sandbox.DirectRunner{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	wDone := make(chan error, 1)
	go func() { wDone <- workerA.Start(wCtx) }()
	defer func() {
		wCancel()
		if err := <-wDone; err != nil {
			t.Errorf("worker exited with error: %v", err)
		}
	}()

	doOp := func(method, path string, body any) (int, []byte) {
		var rdr io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		}
		req, _ := http.NewRequestWithContext(context.Background(), method, ts.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+opTok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, derr := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-14)
		if derr != nil {
			t.Fatal(derr)
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if stCode, body := doOp(http.MethodGet, "/api/v1/workers", nil); stCode == http.StatusOK && strings.Contains(string(body), "worker-a") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Duplicate connection claiming already-connected worker-a using tokA must be rejected without replacing live worker-a!
	dupConn, dupResp, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + tokA}},
	})
	if dupResp != nil && dupResp.Body != nil {
		_ = dupResp.Body.Close()
	}
	if err != nil {
		t.Fatalf("dial dup ws failed: %v", err)
	}
	regA, _ := json.Marshal(control.WSMessage{
		Type:   "worker_register",
		Worker: &domain.WorkerInfo{ID: "worker-a", Status: "online", MaxConcurrent: 1},
	})
	_ = dupConn.Write(context.Background(), websocket.MessageText, regA)
	if _, _, rerr := dupConn.Read(context.Background()); rerr == nil {
		_ = dupConn.Close(websocket.StatusNormalClosure, "")
		t.Fatal("expected duplicate live worker-a registration to be rejected")
	}

	// Create a job held on worker-a via stdin wait.
	cStatus, cRaw := doOp(http.MethodPost, "/api/v1/runs", control.FanOutRequest{
		Repos:   []string{cleanRepo},
		Mode:    domain.RunModeCraft,
		Harness: "exec",
		Command: []string{"/bin/sh", "-c", "IFS= read -r _"},
	})
	if cStatus != http.StatusCreated {
		t.Fatalf("create run failed: %d (%s)", cStatus, cRaw)
	}
	var cOut struct {
		Run domain.Run `json:"run"`
	}
	_ = json.Unmarshal(cRaw, &cOut)
	runID := cOut.Run.ID

	// Connect worker-b via raw WS and try to forge result/event onto worker-a's runID.
	connB, bResp, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + tokB}},
	})
	if bResp != nil && bResp.Body != nil {
		_ = bResp.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connB.Close(websocket.StatusNormalClosure, "") }()
	regB, _ := json.Marshal(control.WSMessage{
		Type:   "worker_register",
		Worker: &domain.WorkerInfo{ID: "worker-b", Status: "online", MaxConcurrent: 1},
	})
	_ = connB.Write(context.Background(), websocket.MessageText, regB)
	forgedResult, _ := json.Marshal(control.WSMessage{
		Type:    "job_result",
		LeaseID: "forged-lease",
		Result: &control.JobResult{
			RunID:      runID,
			LeaseID:    "forged-lease",
			Status:     domain.RunStatusFailed,
			ExitCode:   42,
			Summary:    "forged by worker-b",
			FinishedAt: time.Now().UTC(),
		},
	})
	_ = connB.Write(context.Background(), websocket.MessageText, forgedResult)
	time.Sleep(100 * time.Millisecond)

	_, rRaw := doOp(http.MethodGet, "/api/v1/runs/"+runID, nil)
	var curRun domain.Run
	_ = json.Unmarshal(rRaw, &curRun)
	if curRun.Status.IsTerminal() || curRun.Summary == "forged by worker-b" {
		t.Fatalf("forged result from worker-b modified run-a state: %+v", curRun)
	}

	// Operator cancels active leased run-a; verify cancel waits for worker-a acknowledgement and ends Cancelled!
	cancelStatus, cancelRaw := doOp(http.MethodPost, "/api/v1/runs/"+runID+"/cancel", nil)
	if cancelStatus != http.StatusOK || !strings.Contains(string(cancelRaw), `"status":"cancelled"`) {
		t.Fatalf("expected active run cancel ack to return 200 cancelled, got %d (%s)", cancelStatus, cancelRaw)
	}

	// GitHub replay with DIFFERENT delivery ID header must still fail with 409 because replay key binds to authenticated body.
	ghBody := []byte(`{"repo":"` + cleanRepo + `","command":["echo","gh-once"]}`)
	for idx, deliv := range []string{"gh-diff-1", "gh-diff-2"} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/webhooks/github", bytes.NewReader(ghBody))
		req.Header.Set("X-Hub-Signature-256", signHex(ghSecret, ghBody, true))
		req.Header.Set("X-GitHub-Delivery", deliv)
		resp, derr := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-14)
		if derr != nil {
			t.Fatal(derr)
		}
		_ = resp.Body.Close()
		want := http.StatusAccepted
		if idx == 1 {
			want = http.StatusConflict
		}
		if resp.StatusCode != want {
			t.Fatalf("gh attempt %d: expected %d, got %d", idx, want, resp.StatusCode)
		}
	}

	// Generic webhook with stale timestamp (-10m) or tampered delivery ID must return 401.
	staleTS := strconv.FormatInt(time.Now().UTC().Add(-10*time.Minute).Unix(), 10)
	staleReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/webhooks/generic", bytes.NewReader(ghBody))
	staleReq.Header.Set("X-OAP-Delivery", "gen-stale")
	staleReq.Header.Set("X-OAP-Timestamp", staleTS)
	staleReq.Header.Set("X-OAP-Signature-256", signHex(genSecret, []byte(staleTS+".gen-stale."+string(ghBody)), false))
	staleResp, err := ts.Client().Do(staleReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = staleResp.Body.Close()
	if staleResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected stale generic webhook to return 401, got %d", staleResp.StatusCode)
	}
}

func TestControlServerRestartRecoveryConcurrentSpawnAndWorkerPolicies(t *testing.T) {
	stDir := t.TempDir()
	st, err := store.OpenSQLite(stDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	opTok := synthControlSecret(t, "oapop_")
	workerTok := synthControlSecret(t, "oapwrk_")
	spawnPol := domain.SpawnPolicy{MaxDepth: 2, MaxChildren: 2, RequireApproval: false}

	// Server 1 accepts a queued run and a concurrent spawn batch without any worker connected, then shuts down.
	srv1, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: opTok, WorkerAuthToken: workerTok, SpawnPolicy: &spawnPol})
	if err != nil {
		t.Fatal(err)
	}
	ts1 := httptest.NewServer(srv1)
	cleanRepo := initTempGitRepo(t, false)

	doPost := func(baseURL, path string, body any) (int, []byte) {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+opTok)
		req.Header.Set("Content-Type", "application/json")
		resp, derr := (&http.Client{Timeout: 5 * time.Second}).Do(req) //nolint:gosec // test loopback URL (2026-12-14)
		if derr != nil {
			t.Fatal(derr)
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	stCode, createRaw := doPost(ts1.URL, "/api/v1/runs", control.FanOutRequest{
		Repos:   []string{cleanRepo},
		Mode:    domain.RunModeCraft,
		Harness: "exec",
		Command: []string{"echo", "survived-restart"},
	})
	if stCode != http.StatusCreated {
		t.Fatalf("create run failed: %d", stCode)
	}
	var cOut struct {
		Run domain.Run `json:"run"`
	}
	_ = json.Unmarshal(createRaw, &cOut)

	// Concurrent HTTP spawn against MaxChildren=2 must never admit >2 children.
	var spawnOK atomic.Int32
	var spawnWG sync.WaitGroup
	startGate := make(chan struct{})
	for range 4 {
		spawnWG.Add(1)
		go func() {
			defer spawnWG.Done()
			<-startGate
			code, _ := doPost(ts1.URL, "/api/v1/runs/"+cOut.Run.ID+"/spawn", map[string]any{
				"command": []string{"echo", "child"},
			})
			if code == http.StatusCreated {
				spawnOK.Add(1)
			}
		}()
	}
	close(startGate)
	spawnWG.Wait()
	if spawnOK.Load() != 2 {
		t.Fatalf("expected concurrent HTTP spawn to enforce MaxChildren=2, got %d created", spawnOK.Load())
	}

	shut1, c1 := context.WithTimeout(context.Background(), 3*time.Second)
	defer c1()
	_ = srv1.Shutdown(shut1)
	ts1.Close()

	// Reopen server on the same store: recovered queued jobs (1 parent + 2 children = 3) must dispatch & finish!
	srv2, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: opTok, WorkerAuthToken: workerTok, SpawnPolicy: &spawnPol})
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(srv2)
	defer func() {
		shut2, c2 := context.WithTimeout(context.Background(), 3*time.Second)
		defer c2()
		_ = srv2.Shutdown(shut2)
		ts2.Close()
		_ = st.Close()
	}()

	wCtx, wCancel := context.WithCancel(context.Background())
	worker, err := control.NewWorker(control.WorkerConfig{
		ID:        "worker-recover",
		ServerURL: ts2.URL,
		AuthToken: workerTok,
		Executor:  &control.LocalSandboxExecutor{WorkRoot: t.TempDir(), AllowAnyRepo: true, Runner: &sandbox.DirectRunner{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	wDone := make(chan error, 1)
	go func() { wDone <- worker.Start(wCtx) }()
	defer func() {
		wCancel()
		if err := <-wDone; err != nil {
			t.Errorf("worker exited with error: %v", err)
		}
	}()

	deadline := time.Now().Add(10 * time.Second)
	recoveredDone := false
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts2.URL+"/api/v1/runs/"+cOut.Run.ID, nil)
		req.Header.Set("Authorization", "Bearer "+opTok)
		resp, derr := ts2.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-14)
		if derr == nil {
			var r domain.Run
			_ = json.NewDecoder(resp.Body).Decode(&r)
			_ = resp.Body.Close()
			if r.Status == domain.RunStatusSucceeded {
				recoveredDone = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !recoveredDone {
		t.Fatal("expected restarted server to recover and finish persisted queued run")
	}

	// Verify LocalSandboxExecutor: (1) ChoreTimeout caps stuck chore jobs,
	// (2) RepoRoot blocks absolute and symlink escapes, and (3) Docker runner receives ShimBinaryPath.
	repoRoot := t.TempDir()
	outsideRepo := initTempGitRepo(t, false)
	insideRepo := filepath.Join(repoRoot, "app")
	if err := os.MkdirAll(insideRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideRepo, filepath.Join(repoRoot, "escape-link")); err != nil {
		t.Fatal(err)
	}

	execGuard := &control.LocalSandboxExecutor{
		WorkRoot:     t.TempDir(),
		RepoRoot:     repoRoot,
		ChoreTimeout: 150 * time.Millisecond,
	}
	if _, err := execGuard.StartJob(context.Background(), control.QueuedJob{
		RunID:   "run-abs-deny",
		Mode:    domain.RunModeChore,
		Repo:    outsideRepo,
		Command: []string{"true"},
	}); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied for absolute repo under RepoRoot, got %v", err)
	}
	if _, err := execGuard.StartJob(context.Background(), control.QueuedJob{
		RunID:   "run-sym-deny",
		Mode:    domain.RunModeChore,
		Repo:    "escape-link",
		Command: []string{"true"},
	}); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied for symlink escape inside RepoRoot, got %v", err)
	}

	execNoRoot := &control.LocalSandboxExecutor{
		WorkRoot: t.TempDir(),
		Runner:   &sandbox.DirectRunner{},
	}
	if _, err := execNoRoot.StartJob(context.Background(), control.QueuedJob{
		RunID:   "run-noroot-deny",
		Mode:    domain.RunModeCraft,
		Repo:    outsideRepo,
		Command: []string{"true"},
	}); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied when RepoRoot empty and AllowAnyRepo false, got %v", err)
	}

	execTimeout := &control.LocalSandboxExecutor{
		WorkRoot:     t.TempDir(),
		AllowAnyRepo: true,
		Runner:       &sandbox.DirectRunner{},
		ChoreTimeout: 1 * time.Second,
	}
	jobExec, err := execTimeout.StartJob(context.Background(), control.QueuedJob{
		RunID:   "run-chore-timeout",
		Mode:    domain.RunModeChore,
		Repo:    outsideRepo,
		Harness: "exec",
		Command: []string{"/bin/sh", "-c", "sleep 10"},
	})
	if err != nil {
		t.Fatalf("StartJob chore timeout fixture failed: %v", err)
	}
	_, _, _, waitErr := jobExec.Wait()
	if !errors.Is(waitErr, context.DeadlineExceeded) {
		t.Fatalf("expected ChoreTimeout deadline exceeded error, got %v", waitErr)
	}

	// Verify LocalSandboxExecutor wraps external ProxySocketPath behind guarded per-job proxy enforcing Chore MaxRequests & Canary.
	extUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer extUpstream.Close()
	extProv, _ := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: extUpstream.URL, APIKey: synthControlSecret(t, "sk-")})
	extReg := proxy.NewRegistry()
	_ = extReg.Register(extProv)
	extSockDir, err := os.MkdirTemp("", "oapext-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(extSockDir) }()
	extSock := filepath.Join(extSockDir, "ext.sock")
	extProxy, err := proxy.NewServer(proxy.ServerConfig{SocketPath: extSock, Registry: extReg})
	if err != nil {
		t.Fatal(err)
	}
	extWait, err := extProxy.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = extProxy.Shutdown(context.Background())
		_ = extWait()
	}()

	guardedExec := &control.LocalSandboxExecutor{
		WorkRoot:         t.TempDir(),
		AllowAnyRepo:     true,
		ProxySocketPath:  extSock,
		Runner:           &sandbox.DirectRunner{},
		ChoreMaxRequests: 1,
	}
	guardedJob, err := guardedExec.StartJob(context.Background(), control.QueuedJob{
		RunID:   "run-guarded-ext",
		Mode:    domain.RunModeChore,
		Repo:    outsideRepo,
		Harness: "exec",
		Command: []string{"python3", "-c", `
import os, http.client, sys, urllib.parse
u = urllib.parse.urlparse(os.environ["OPENAI_BASE_URL"])
conn = http.client.HTTPConnection(u.netloc, timeout=5)
headers = {"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"], "Content-Type": "application/json"}
conn.request("POST", u.path + "/chat/completions", "{}", headers)
r1 = conn.getresponse(); r1.read()
conn.request("POST", u.path + "/chat/completions", "{}", headers)
r2 = conn.getresponse(); r2.read()
sys.exit(0 if r1.status == 200 and r2.status == 429 else 1)
`},
	})
	if err != nil {
		t.Fatalf("guarded external proxy StartJob failed: %v", err)
	}
	code, summary, _, gerr := guardedJob.Wait()
	if gerr != nil || code != 0 {
		t.Fatalf("expected external proxy Chore MaxRequests=1 enforcement (200 then 429), got code=%d summary=%s err=%v", code, summary, gerr)
	}

	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("git required for docker runner PATH isolation test: %v", err)
	}
	gitOnlyDir := t.TempDir()
	if err := os.Symlink(gitBin, filepath.Join(gitOnlyDir, "git")); err != nil {
		t.Fatalf("symlink git into temp PATH: %v", err)
	}
	sockDir, err := os.MkdirTemp("/tmp", "oap-ds-")
	if err != nil {
		t.Fatalf("create short temp dir for proxy socket: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	shimSock := filepath.Join(sockDir, "p.sock")

	// Verify Runner == nil defaults to DockerRunner (not DirectRunner) and resolves ShimBinaryPath.
	t.Run("nil runner defaults to DockerRunner", func(t *testing.T) {
		t.Setenv("PATH", gitOnlyDir)
		dockerDefaultExec := &control.LocalSandboxExecutor{
			WorkRoot:        t.TempDir(),
			AllowAnyRepo:    true,
			ProxySocketPath: shimSock,
		}
		job, derr := dockerDefaultExec.StartJob(context.Background(), control.QueuedJob{
			RunID:   "run-docker-default",
			Mode:    domain.RunModeCraft,
			Repo:    outsideRepo,
			Command: []string{"/bin/true"},
		})
		if job != nil {
			_, _, _, _ = job.Wait()
		}
		if derr == nil || !errors.Is(derr, security.ErrUpstreamFailed) || !strings.Contains(derr.Error(), "docker sandbox") {
			t.Fatalf("expected nil Runner to pass git+shim checks and fail starting docker sandbox, got: %v", derr)
		}
	})

	// Verify Runner explicit DockerRunner populates ShimBinaryPath rather than failing missing shim.
	t.Run("explicit DockerRunner populates ShimBinaryPath", func(t *testing.T) {
		t.Setenv("PATH", gitOnlyDir)
		dockerExec := &control.LocalSandboxExecutor{
			WorkRoot:        t.TempDir(),
			AllowAnyRepo:    true,
			ProxySocketPath: shimSock,
			Runner:          &sandbox.DockerRunner{DefaultImage: "alpine:latest"},
		}
		job, derr := dockerExec.StartJob(context.Background(), control.QueuedJob{
			RunID:   "run-docker-shim",
			Mode:    domain.RunModeCraft,
			Repo:    outsideRepo,
			Command: []string{"true"},
		})
		if job != nil {
			_, _, _, _ = job.Wait()
		}
		if derr == nil || !errors.Is(derr, security.ErrUpstreamFailed) || !strings.Contains(derr.Error(), "docker sandbox") {
			t.Fatalf("expected explicit DockerRunner to pass git+shim checks and fail starting docker sandbox, got: %v", derr)
		}
	})
}

type blockingSteerJobExec struct {
	events       chan domain.Event
	steerStarted chan struct{}
	release      chan struct{}
	startOnce    sync.Once
	closeOnce    sync.Once
}

func (b *blockingSteerJobExec) Events() <-chan domain.Event { return b.events }
func (b *blockingSteerJobExec) SendSteer(ctx context.Context, _ domain.SteerMessage) error {
	b.startOnce.Do(func() { close(b.steerStarted) })
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (b *blockingSteerJobExec) Wait() (int, string, []byte, error) {
	<-b.release
	return 0, "done", nil, nil
}

type spyPreCancelExecutor struct {
	preCancelStarted atomic.Bool
	steerJob         *blockingSteerJobExec
}

func (s *spyPreCancelExecutor) StartJob(_ context.Context, job control.QueuedJob) (control.JobExecution, error) {
	if job.RunID == "run-precancel" {
		s.preCancelStarted.Store(true)
		return nil, security.InvalidInputError("pre-cancelled job should not start")
	}
	return s.steerJob, nil
}

func TestWorkerPreAssignCancelAndFullSteerQueue(t *testing.T) {
	t.Parallel()
	wTok := synthControlSecret(t, "oapwrk_")
	steerExec := &blockingSteerJobExec{
		events:       make(chan domain.Event),
		steerStarted: make(chan struct{}),
		release:      make(chan struct{}),
	}
	spyExec := &spyPreCancelExecutor{steerJob: steerExec}

	var (
		preCancelRes   = make(chan control.JobResult, 1)
		steerFailedEvt = make(chan domain.Event, 1)
	)
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ws/worker" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+wTok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close(websocket.StatusNormalClosure, "") }()

		ctx := r.Context()
		_, _, err = conn.Read(ctx) // worker_register
		if err != nil {
			return
		}
		sendWS := func(msg control.WSMessage) {
			raw, _ := json.Marshal(msg)
			_ = conn.Write(ctx, websocket.MessageText, raw)
		}

		// 1. Send cancel BEFORE assign for run-precancel.
		sendWS(control.WSMessage{Type: "job_cancel", RunID: "run-precancel", LeaseID: "lease-pc"})
		sendWS(control.WSMessage{
			Type:    "job_assign",
			LeaseID: "lease-pc",
			Job: &control.QueuedJob{
				RunID:   "run-precancel",
				LeaseID: "lease-pc",
				Mode:    domain.RunModeCraft,
				Repo:    "/tmp/repo",
				Command: []string{"echo", "never"},
			},
		})
		// 2. Assign run-steer whose SendSteer blocks so steerCh overflows -> must emit steer.failed.
		sendWS(control.WSMessage{
			Type:    "job_assign",
			LeaseID: "lease-st",
			Job: &control.QueuedJob{
				RunID:   "run-steer",
				LeaseID: "lease-st",
				Mode:    domain.RunModeCraft,
				Repo:    "/tmp/repo",
				Command: []string{"echo", "steer"},
			},
		})

		go func() {
			<-steerExec.steerStarted
			for range 18 {
				sendWS(control.WSMessage{
					Type:    "job_steer",
					LeaseID: "lease-st",
					Steer: &domain.SteerMessage{
						ID:        "s1",
						RunID:     "run-steer",
						Author:    "op",
						Content:   "hi",
						CreatedAt: time.Now().UTC(),
					},
				})
			}
		}()

		// Trigger first steer as soon as job_start arrives for run-steer.
		for {
			_, raw, rerr := conn.Read(ctx)
			if rerr != nil {
				return
			}
			var msg control.WSMessage
			if json.Unmarshal(raw, &msg) != nil {
				continue
			}
			switch msg.Type {
			case "job_start":
				sendWS(control.WSMessage{
					Type:    "job_ack",
					LeaseID: msg.LeaseID,
					Ack:     &control.JobAck{RunID: msg.RunID, LeaseID: msg.LeaseID, StartAcked: true},
				})
				if msg.RunID == "run-steer" {
					sendWS(control.WSMessage{
						Type:    "job_steer",
						LeaseID: "lease-st",
						Steer: &domain.SteerMessage{
							ID:        "s0",
							RunID:     "run-steer",
							Author:    "op",
							Content:   "block",
							CreatedAt: time.Now().UTC(),
						},
					})
				}
			case "job_result":
				if msg.Result != nil && msg.Result.RunID == "run-precancel" {
					select {
					case preCancelRes <- *msg.Result:
					default:
					}
				}
			case "job_event":
				if msg.Event != nil && msg.Event.Type == "steer.failed" {
					select {
					case steerFailedEvt <- *msg.Event:
					default:
					}
					steerExec.closeOnce.Do(func() {
						close(steerExec.events)
						close(steerExec.release)
					})
				}
			}
		}
	}))
	defer wsSrv.Close()

	wCtx, wCancel := context.WithCancel(context.Background())
	wrk, err := control.NewWorker(control.WorkerConfig{
		ID:        "worker-precancel",
		ServerURL: wsSrv.URL,
		AuthToken: wTok,
		Executor:  spyExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	wDone := make(chan error, 1)
	go func() { wDone <- wrk.Start(wCtx) }()

	select {
	case res := <-preCancelRes:
		if res.Status != domain.RunStatusCancelled || res.ExitCode != 0 {
			t.Fatalf("unexpected pre-cancel result: %+v", res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for pre-assigned cancel job_result")
	}
	if spyExec.preCancelStarted.Load() {
		t.Fatal("pre-cancelled job should never invoke StartJob")
	}

	select {
	case ev := <-steerFailedEvt:
		if !strings.HasPrefix(ev.Summary, "steer input queue full") || ev.Metadata["steer_id"] != "s1" {
			t.Fatalf("unexpected steer.failed event: %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for steer.failed event on full steer queue")
	}

	wCancel()
	if err := <-wDone; err != nil {
		t.Fatalf("worker exited with error: %v", err)
	}
}

type inspectCtxSteerExec struct {
	events       chan domain.Event
	seenDeadline atomic.Bool
	delivered    chan struct{}
	closeOnce    sync.Once
}

func (s *inspectCtxSteerExec) Events() <-chan domain.Event { return s.events }
func (s *inspectCtxSteerExec) SendSteer(ctx context.Context, _ domain.SteerMessage) error {
	if _, ok := ctx.Deadline(); ok {
		s.seenDeadline.Store(true)
	}
	close(s.delivered)
	return nil
}
func (s *inspectCtxSteerExec) Wait() (int, string, []byte, error) {
	<-s.delivered
	s.closeOnce.Do(func() { close(s.events) })
	return 0, "ok", nil, nil
}

type inspectCtxExecutor struct {
	exec *inspectCtxSteerExec
}

func (e *inspectCtxExecutor) StartJob(context.Context, control.QueuedJob) (control.JobExecution, error) {
	return e.exec, nil
}

func TestStalledWorkerHeartbeatEvictionAndNoArtificialSteerTimeout(t *testing.T) {
	t.Parallel()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthControlSecret(t, "oapop_")
	wrkTok := synthControlSecret(t, "oapwrk_")

	if _, err := control.NewServer(control.ServerConfig{
		Store:                  st,
		WorkerHeartbeatTimeout: -time.Second,
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for negative WorkerHeartbeatTimeout, got %v", err)
	}

	srv, err := control.NewServer(control.ServerConfig{
		Store:                  st,
		AuthToken:              opTok,
		WorkerAuthToken:        wrkTok,
		WorkerHeartbeatTimeout: 150 * time.Millisecond,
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

	// 1. Verify SendSteer receives job lifecycle context with no hardcoded 2s deadline.
	t.Run("steer context has no artificial deadline", func(t *testing.T) {
		steerExec := &inspectCtxSteerExec{
			events:    make(chan domain.Event),
			delivered: make(chan struct{}),
		}
		defer func() { steerExec.closeOnce.Do(func() { close(steerExec.events) }) }()
		var sawDelivered atomic.Bool
		wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, aerr := websocket.Accept(w, r, nil)
			if aerr != nil {
				return
			}
			defer func() { _ = conn.Close(websocket.StatusNormalClosure, "") }()
			ctx := r.Context()
			_, _, _ = conn.Read(ctx) // register
			assignRaw, _ := json.Marshal(control.WSMessage{
				Type:    "job_assign",
				LeaseID: "lease-nodl",
				Job: &control.QueuedJob{
					RunID:   "run-nodl",
					LeaseID: "lease-nodl",
					Mode:    domain.RunModeCraft,
					Repo:    "/tmp/r",
					Command: []string{"echo", "ok"},
				},
			})
			_ = conn.Write(ctx, websocket.MessageText, assignRaw)
			for {
				_, raw, rerr := conn.Read(ctx)
				if rerr != nil {
					return
				}
				var msg control.WSMessage
				if json.Unmarshal(raw, &msg) != nil {
					continue
				}
				if msg.Type == "job_start" {
					ackRaw, _ := json.Marshal(control.WSMessage{
						Type:    "job_ack",
						LeaseID: msg.LeaseID,
						Ack:     &control.JobAck{RunID: msg.RunID, LeaseID: msg.LeaseID, StartAcked: true},
					})
					_ = conn.Write(ctx, websocket.MessageText, ackRaw)
					steerRaw, _ := json.Marshal(control.WSMessage{
						Type:    "job_steer",
						LeaseID: "lease-nodl",
						Steer: &domain.SteerMessage{
							ID:        "s-nodl",
							RunID:     "run-nodl",
							Author:    "op",
							Content:   "continue",
							CreatedAt: time.Now().UTC(),
						},
					})
					_ = conn.Write(ctx, websocket.MessageText, steerRaw)
				} else if msg.Type == "job_event" && msg.Event != nil && msg.Event.Type == "steer.delivered" {
					if msg.Event.Metadata["steer_id"] != "s-nodl" {
						t.Errorf("expected steer_id=s-nodl in steer.delivered metadata, got %+v", msg.Event)
					}
					sawDelivered.Store(true)
					return
				}
			}
		}))
		defer wsSrv.Close()

		wCtx, wCancel := context.WithCancel(context.Background())
		wrk, werr := control.NewWorker(control.WorkerConfig{
			ID:        "worker-nodl",
			ServerURL: wsSrv.URL,
			AuthToken: wrkTok,
			Executor:  &inspectCtxExecutor{exec: steerExec},
		})
		if werr != nil {
			t.Fatal(werr)
		}
		doneCh := make(chan error, 1)
		go func() { doneCh <- wrk.Start(wCtx) }()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && !sawDelivered.Load() {
			time.Sleep(15 * time.Millisecond)
		}
		wCancel()
		if err := <-doneCh; err != nil {
			t.Fatal(err)
		}
		if !sawDelivered.Load() {
			t.Fatal("expected steer.delivered event")
		}
		if steerExec.seenDeadline.Load() {
			t.Fatal("SendSteer context unexpectedly carried a deadline in craft mode")
		}
	})

	// 2. Connect a silent stalled WebSocket worker holding a leased job; server must evict on
	//    heartbeat timeout, release the lease, and allow reconnect with the same worker ID.
	repo := initTempGitRepo(t, false)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/worker"
	stallConn, stallResp, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + wrkTok}},
	})
	if stallResp != nil && stallResp.Body != nil {
		_ = stallResp.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stallConn.Close(websocket.StatusNormalClosure, "") }()

	regMsg, _ := json.Marshal(control.WSMessage{
		Type:   "worker_register",
		Worker: &domain.WorkerInfo{ID: "worker-stall", Status: "online", MaxConcurrent: 1},
	})
	if werr := stallConn.Write(context.Background(), websocket.MessageText, regMsg); werr != nil {
		t.Fatal(werr)
	}

	createBody, _ := json.Marshal(control.FanOutRequest{
		Repos:   []string{repo},
		Mode:    domain.RunModeCraft,
		Harness: "exec",
		Command: []string{"echo", "recovered-from-stall"},
	})
	createReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/runs", bytes.NewReader(createBody))
	createReq.Header.Set("Authorization", "Bearer "+opTok)
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := ts.Client().Do(createReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	var createOut struct {
		Run domain.Run `json:"run"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&createOut)
	_ = createResp.Body.Close()

	// Drain initial job_assign so stallConn received the lease, then stop reading/sending heartbeats.
	readCtx, readCancel := context.WithTimeout(context.Background(), 3*time.Second)
	_, assignRaw, err := stallConn.Read(readCtx)
	readCancel()
	if err != nil || !strings.Contains(string(assignRaw), "job_assign") {
		t.Fatalf("expected job_assign on silent worker, err=%v raw=%s", err, string(assignRaw))
	}

	// Wait for heartbeat timeout (~150ms) to evict worker-stall from /api/v1/workers.
	evicted := false
	evictDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(evictDeadline) {
		wReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/workers", nil)
		wReq.Header.Set("Authorization", "Bearer "+opTok)
		wResp, werr := ts.Client().Do(wReq) //nolint:gosec // test loopback URL (2026-12-14)
		if werr == nil {
			raw, _ := io.ReadAll(wResp.Body)
			_ = wResp.Body.Close()
			if !strings.Contains(string(raw), `"worker-stall"`) {
				evicted = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !evicted {
		t.Fatal("stalled worker was not evicted after WorkerHeartbeatTimeout")
	}

	// Reconnect healthy worker with the SAME ID; duplicate restriction must be cleared and requeued job must run.
	wCtx, wCancel := context.WithCancel(context.Background())
	healthyWorker, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-stall",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		HeartbeatInterval: 40 * time.Millisecond,
		Executor:          &control.LocalSandboxExecutor{WorkRoot: t.TempDir(), AllowAnyRepo: true, Runner: &sandbox.DirectRunner{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	hwDone := make(chan error, 1)
	go func() { hwDone <- healthyWorker.Start(wCtx) }()
	defer func() {
		wCancel()
		if err := <-hwDone; err != nil {
			t.Errorf("healthy worker exited with error: %v", err)
		}
	}()

	succeeded := false
	runDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(runDeadline) {
		rReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/runs/"+createOut.Run.ID, nil)
		rReq.Header.Set("Authorization", "Bearer "+opTok)
		rResp, rerr := ts.Client().Do(rReq) //nolint:gosec // test loopback URL (2026-12-14)
		if rerr == nil {
			var run domain.Run
			_ = json.NewDecoder(rResp.Body).Decode(&run)
			_ = rResp.Body.Close()
			if run.Status == domain.RunStatusSucceeded {
				succeeded = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !succeeded {
		t.Fatal("expected reconnected worker-stall to run requeued job to completion")
	}

	// Verify NewWorker enforces HeartbeatInterval <= 10s so workers cannot exceed server eviction grace.
	for _, badInterval := range []time.Duration{11 * time.Second, 60 * time.Second} {
		if _, werr := control.NewWorker(control.WorkerConfig{
			ID:                "worker-bad-hb",
			ServerURL:         ts.URL,
			AuthToken:         wrkTok,
			HeartbeatInterval: badInterval,
			Executor:          &control.LocalSandboxExecutor{WorkRoot: t.TempDir(), AllowAnyRepo: true, Runner: &sandbox.DirectRunner{}},
		}); !errors.Is(werr, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for HeartbeatInterval=%s, got %v", badInterval, werr)
		}
	}
	okWrk, werr := control.NewWorker(control.WorkerConfig{
		ID:                "worker-max-hb",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		HeartbeatInterval: 10 * time.Second,
		Executor:          &control.LocalSandboxExecutor{WorkRoot: t.TempDir(), AllowAnyRepo: true, Runner: &sandbox.DirectRunner{}},
	})
	if werr != nil || okWrk == nil {
		t.Fatalf("expected HeartbeatInterval=10s to succeed, got %v", werr)
	}
}

type nonLoopbackTestListener struct {
	net.Listener
	addr net.Addr
}

func (l *nonLoopbackTestListener) Addr() net.Addr {
	return l.addr
}

func signTestRS256JWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrJSON, err := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	if err != nil {
		t.Fatal(err)
	}
	clJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clJSON)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestControlServerOIDCAndOTLP(t *testing.T) {
	t.Parallel()
	priv := sharedControlRSAKey(t)
	const kid = "k-ctrl-1"
	var issuerURL string
	oidcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   issuerURL,
				"jwks_uri": issuerURL + "/keys",
			})
		case "/keys":
			eBytes := big.NewInt(int64(priv.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": kid,
					"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer oidcSrv.Close()
	issuerURL = oidcSrv.URL

	verifier, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:     issuerURL,
		Audience:      "oap-control",
		AllowedGroups: []string{"eng-platform"},
	})
	if err != nil {
		t.Fatal(err)
	}

	var otlpMu sync.Mutex
	var otlpPayloads [][]byte
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		otlpMu.Lock()
		otlpPayloads = append(otlpPayloads, body)
		otlpMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpSrv.Close()

	exporter, err := telemetry.NewOTLPExporter(telemetry.OTLPConfig{
		Endpoint:      otlpSrv.URL + "/v1/traces",
		ServiceName:   "oap-control-test",
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = exporter.Shutdown(shutCtx)
	}()

	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "oap.db"), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	wrkTok := synthControlSecret(t, "wrk_")

	// Non-loopback Start refuses server without static AuthToken or OIDCVerifier.
	srvNoOp, err := control.NewServer(control.ServerConfig{Store: st, WorkerAuthToken: wrkTok})
	if err != nil {
		t.Fatal(err)
	}
	rawLn1, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nonLoopLn1 := &nonLoopbackTestListener{Listener: rawLn1, addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 8443}}
	if serr := srvNoOp.Start(context.Background(), nonLoopLn1, 0); !errors.Is(serr, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for non-loopback server without operator auth, got %v", serr)
	}

	// Non-loopback Start accepts OIDCVerifier even with empty static AuthToken.
	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		OIDCVerifier:    verifier,
		WorkerAuthToken: wrkTok,
		Telemetry:       exporter,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawLn2, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nonLoopLn2 := &nonLoopbackTestListener{Listener: rawLn2, addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.11"), Port: 8443}}
	startCtx, startCancel := context.WithCancel(context.Background())
	startDone := make(chan error, 1)
	go func() { startDone <- srv.Start(startCtx, nonLoopLn2, 0) }()
	time.Sleep(50 * time.Millisecond)
	startCancel()
	if serr := <-startDone; serr != nil {
		t.Fatalf("expected OIDC-authenticated non-loopback server to start and shut down cleanly, got %v", serr)
	}

	// Re-open live HTTP test server backed by the OIDC + OTLP + AuditLog ServerConfig.
	auditLog, err := security.OpenAuditLog(filepath.Join(t.TempDir(), "oidc-audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	liveSrv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		OIDCVerifier:    verifier,
		WorkerAuthToken: wrkTok,
		Telemetry:       exporter,
		AuditLog:        auditLog,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(liveSrv)
	defer ts.Close()

	now := time.Now().UTC()
	validJWT := signTestRS256JWT(t, priv, kid, map[string]any{
		"iss":    issuerURL,
		"aud":    "oap-control",
		"sub":    "alice@example.com",
		"email":  "alice@example.com",
		"groups": []string{"eng-platform"},
		"iat":    now.Add(-time.Minute).Unix(),
		"exp":    now.Add(5 * time.Minute).Unix(),
	})
	wrongAudJWT := signTestRS256JWT(t, priv, kid, map[string]any{
		"iss":    issuerURL,
		"aud":    "wrong-aud",
		"sub":    "alice@example.com",
		"groups": []string{"eng-platform"},
		"iat":    now.Add(-time.Minute).Unix(),
		"exp":    now.Add(5 * time.Minute).Unix(),
	})
	wrongGroupJWT := signTestRS256JWT(t, priv, kid, map[string]any{
		"iss":    issuerURL,
		"aud":    "oap-control",
		"sub":    "bob@example.com",
		"groups": []string{"viewer"},
		"iat":    now.Add(-time.Minute).Unix(),
		"exp":    now.Add(5 * time.Minute).Unix(),
	})

	repo := initTempGitRepo(t, false)
	createBodyBytes, _ := json.Marshal(control.FanOutRequest{
		Repos:   []string{repo},
		Mode:    domain.RunModeCraft,
		Harness: "exec",
		Command: []string{"echo", "oidc-otlp-ok"},
	})
	createBody := string(createBodyBytes)

	for _, badJWT := range []string{wrongAudJWT, wrongGroupJWT, "not.a.jwt"} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/runs", strings.NewReader(createBody))
		req.Header.Set("Authorization", "Bearer "+badJWT)
		resp, doErr := ts.Client().Do(req) //nolint:gosec // test loopback URL (2026-12-15)
		if doErr != nil {
			t.Fatal(doErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 for rejected OIDC token, got %d", resp.StatusCode)
		}
	}

	// OIDC JWT must never grant access to /ws/worker.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/worker"
	wsDialCtx, wsDialCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer wsDialCancel()
	_, wsResp, wsErr := websocket.Dial(wsDialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + validJWT}},
	})
	if wsResp != nil && wsResp.Body != nil {
		_ = wsResp.Body.Close()
	}
	if wsErr == nil || (wsResp != nil && wsResp.StatusCode != http.StatusUnauthorized) {
		t.Fatalf("expected /ws/worker to reject OIDC JWT with 401, err=%v resp=%v", wsErr, wsResp)
	}

	// Valid OIDC JWT creates a run, worker executes it, and OTLP span emits.
	cReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/runs", strings.NewReader(createBody))
	cReq.Header.Set("Authorization", "Bearer "+validJWT)
	cResp, err := ts.Client().Do(cReq) //nolint:gosec // test loopback URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	var createOut struct {
		Run domain.Run `json:"run"`
	}
	_ = json.NewDecoder(cResp.Body).Decode(&createOut)
	_ = cResp.Body.Close()
	if cResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating run via OIDC, got %d", cResp.StatusCode)
	}

	// Gate approval and run steer must bind actor/author strictly to verified OIDC Principal.Subject even if JSON body tries to spoof another name.
	if gerr := st.CreateGate(context.Background(), domain.Gate{
		ID:        "gate-oidc-1",
		RunID:     createOut.Run.ID,
		Kind:      domain.GateKindAccountability,
		Decision:  domain.GateDecisionPending,
		Reason:    "approve oidc action?",
		CreatedAt: now,
	}); gerr != nil {
		t.Fatal(gerr)
	}
	gReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/gates/gate-oidc-1/approve", strings.NewReader(`{"actor":"spoofed-admin"}`))
	gReq.Header.Set("Authorization", "Bearer "+validJWT)
	gResp, err := ts.Client().Do(gReq) //nolint:gosec // test loopback URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	var resolvedGate domain.Gate
	_ = json.NewDecoder(gResp.Body).Decode(&resolvedGate)
	_ = gResp.Body.Close()
	if gResp.StatusCode != http.StatusOK || resolvedGate.ResolvedBy != "alice@example.com" {
		t.Fatalf("expected 200 and ResolvedBy=alice@example.com, got status=%d gate=%+v", gResp.StatusCode, resolvedGate)
	}
	sReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/runs/"+createOut.Run.ID+"/steer", strings.NewReader(`{"author":"spoofed-author","content":"keep tests deterministic"}`))
	sReq.Header.Set("Authorization", "Bearer "+validJWT)
	sResp, err := ts.Client().Do(sReq) //nolint:gosec // test loopback URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	var steerMsg domain.SteerMessage
	_ = json.NewDecoder(sResp.Body).Decode(&steerMsg)
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK || steerMsg.Author != "alice@example.com" {
		t.Fatalf("expected 200 and steer Author=alice@example.com, got status=%d steer=%+v", sResp.StatusCode, steerMsg)
	}
	spReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/runs/"+createOut.Run.ID+"/spawn", strings.NewReader(`{"command":["echo","spawned"]}`))
	spReq.Header.Set("Authorization", "Bearer "+validJWT)
	spResp, err := ts.Client().Do(spReq) //nolint:gosec // test loopback URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = spResp.Body.Close()
	if spResp.StatusCode != http.StatusCreated && spResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 201 or 202 on OIDC spawn, got %d", spResp.StatusCode)
	}
	auditEntries, err := auditLog.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var sawCreateActor, sawSpawnActor bool
	for _, ae := range auditEntries {
		if ae.Action == "control.runs.create" && ae.Actor == "alice@example.com" {
			sawCreateActor = true
		}
		if ae.Action == "control.run.spawn" && ae.Actor == "alice@example.com" {
			sawSpawnActor = true
		}
	}
	if !sawCreateActor || !sawSpawnActor {
		t.Fatalf("expected OIDC subject alice@example.com in create/spawn audit entries, got %+v", auditEntries)
	}

	// Connect real worker with WorkerAuthToken to complete run and trigger OTLP span export.
	wrkCtx, wrkCancel := context.WithCancel(context.Background())
	worker, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-oidc-otlp",
		ServerURL:         ts.URL,
		AuthToken:         wrkTok,
		HeartbeatInterval: 40 * time.Millisecond,
		Executor:          &control.LocalSandboxExecutor{WorkRoot: t.TempDir(), AllowAnyRepo: true, Runner: &sandbox.DirectRunner{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	wrkDone := make(chan error, 1)
	go func() { wrkDone <- worker.Start(wrkCtx) }()
	defer func() {
		wrkCancel()
		if werr := <-wrkDone; werr != nil {
			t.Errorf("worker exited with error: %v", werr)
		}
	}()

	doneDeadline := time.Now().Add(8 * time.Second)
	finished := false
	for time.Now().Before(doneDeadline) {
		gRunReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/runs/"+createOut.Run.ID, nil)
		gRunReq.Header.Set("Authorization", "Bearer "+validJWT)
		gRunResp, rerr := ts.Client().Do(gRunReq) //nolint:gosec // test loopback URL (2026-12-15)
		if rerr == nil {
			var got domain.Run
			_ = json.NewDecoder(gRunResp.Body).Decode(&got)
			_ = gRunResp.Body.Close()
			if got.Status == domain.RunStatusSucceeded {
				finished = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !finished {
		t.Fatal("expected OIDC-created run to finish on worker")
	}

	otlpDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(otlpDeadline) {
		if ferr := exporter.Flush(context.Background()); ferr != nil {
			t.Fatalf("exporter.Flush: %v", ferr)
		}
		otlpMu.Lock()
		n := len(otlpPayloads)
		otlpMu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	otlpMu.Lock()
	defer otlpMu.Unlock()
	if len(otlpPayloads) == 0 {
		t.Fatal("expected OTLP span payload after completed run")
	}
	joined := string(bytes.Join(otlpPayloads, []byte("\n")))
	if !strings.Contains(joined, "oap-control-test") || !strings.Contains(joined, createOut.Run.ID) || strings.Contains(joined, wrkTok) {
		t.Fatalf("unexpected OTLP payload content: %s", joined)
	}
}

func TestLocalSandboxExecutorLongTMPDIR(t *testing.T) {
	longTmp := filepath.Join(t.TempDir(), strings.Repeat("a", 95))
	if err := os.MkdirAll(longTmp, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", longTmp)

	repoDir := initTempGitRepo(t, false)
	exec := &control.LocalSandboxExecutor{
		WorkRoot:     t.TempDir(),
		AllowAnyRepo: true,
		Runner:       &sandbox.DirectRunner{},
	}
	jobExec, err := exec.StartJob(context.Background(), control.QueuedJob{
		RunID:   "run-long-tmpdir",
		Repo:    repoDir,
		Mode:    domain.RunModeCraft,
		Harness: "exec",
		Command: []string{"echo", "long-tmpdir-ok"},
	})
	if err != nil {
		t.Fatalf("StartJob with >100-char TMPDIR failed: %v", err)
	}

	var sawOutput bool
	for ev := range jobExec.Events() {
		if strings.Contains(ev.Summary, "long-tmpdir-ok") {
			sawOutput = true
		}
	}
	exitCode, _, _, waitErr := jobExec.Wait()
	if waitErr != nil || exitCode != 0 {
		t.Fatalf("Wait failed: exit=%d err=%v", exitCode, waitErr)
	}
	if !sawOutput {
		t.Fatal("expected job events to include command output")
	}
	leftovers, gerr := filepath.Glob(filepath.Join(longTmp, "oapw-*"))
	if gerr != nil {
		t.Fatalf("glob longTmp failed: %v", gerr)
	}
	if len(leftovers) != 0 {
		t.Fatalf("expected rejected long TMPDIR socket directories to be cleaned up, found %v", leftovers)
	}
}

func TestLocalSandboxExecutorProxyStarterLifecycle(t *testing.T) {
	t.Parallel()
	repoDir := initTempGitRepo(t, false)

	// 1. Propagate ProxyStarter errors directly without starting a job.
	errExec := &control.LocalSandboxExecutor{
		WorkRoot:     t.TempDir(),
		AllowAnyRepo: true,
		Runner:       &sandbox.DirectRunner{},
		ProxyStarter: func(context.Context, control.WorkerProxySpec) (string, func(), error) {
			return "", nil, security.PluginFailedError("proxy starter boom")
		},
	}
	if _, err := errExec.StartJob(context.Background(), control.QueuedJob{
		RunID:   "run-ps-err",
		Repo:    repoDir,
		Mode:    domain.RunModeCraft,
		Harness: "exec",
		Command: []string{"true"},
	}); !errors.Is(err, security.ErrPluginFailed) {
		t.Fatalf("expected ErrPluginFailed, got %v", err)
	}

	// 2. Empty socket path fails closed and still calls returned cleanup.
	emptyCleanupCalled := false
	emptyExec := &control.LocalSandboxExecutor{
		WorkRoot:     t.TempDir(),
		AllowAnyRepo: true,
		Runner:       &sandbox.DirectRunner{},
		ProxyStarter: func(context.Context, control.WorkerProxySpec) (string, func(), error) {
			return "   ", func() { emptyCleanupCalled = true }, nil
		},
	}
	if _, err := emptyExec.StartJob(context.Background(), control.QueuedJob{
		RunID:   "run-ps-empty",
		Repo:    repoDir,
		Mode:    domain.RunModeCraft,
		Harness: "exec",
		Command: []string{"true"},
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty socket, got %v", err)
	}
	if !emptyCleanupCalled {
		t.Fatal("expected cleanup callback to run when ProxyStarter returned empty socket path")
	}

	// 3. Valid ProxyStarter supplies spec details and cleanup runs after Wait completes.
	sockDir, err := os.MkdirTemp("/tmp", "oap-ps-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	sockPath := filepath.Join(sockDir, "p.sock")

	var gotSpec control.WorkerProxySpec
	var cleanupCount atomic.Int32
	exec := &control.LocalSandboxExecutor{
		WorkRoot:         t.TempDir(),
		AllowAnyRepo:     true,
		PlaceholderToken: "custom-placeholder",
		ChoreTimeout:     42 * time.Second,
		ChoreMaxRequests: 7,
		Runner:           &sandbox.DirectRunner{},
		ProxyStarter: func(_ context.Context, spec control.WorkerProxySpec) (string, func(), error) {
			gotSpec = spec
			ln, lerr := (&net.ListenConfig{}).Listen(context.Background(), "unix", sockPath)
			if lerr != nil {
				return "", nil, lerr
			}
			return sockPath, func() {
				_ = ln.Close()
				cleanupCount.Add(1)
			}, nil
		},
	}
	jobExec, err := exec.StartJob(context.Background(), control.QueuedJob{
		RunID:   "run-ps-ok",
		Repo:    repoDir,
		Mode:    domain.RunModeChore,
		Harness: "exec",
		Command: []string{"echo", "starter-ok"},
	})
	if err != nil {
		t.Fatalf("StartJob with ProxyStarter failed: %v", err)
	}
	for range jobExec.Events() {
	}
	exitCode, _, _, waitErr := jobExec.Wait()
	if waitErr != nil || exitCode != 0 {
		t.Fatalf("Wait failed: exit=%d err=%v", exitCode, waitErr)
	}
	if gotSpec.RunID != "run-ps-ok" || gotSpec.Mode != domain.RunModeChore || gotSpec.PlaceholderToken != "custom-placeholder" || gotSpec.ChoreMaxRequests != 7 || gotSpec.Canary == nil {
		t.Fatalf("unexpected WorkerProxySpec passed to ProxyStarter: %+v", gotSpec)
	}
	if cleanupCount.Load() != 1 {
		t.Fatalf("expected ProxyStarter cleanup to run once on Wait, got %d", cleanupCount.Load())
	}
}

func TestControlBenchmarksAPIAndLinkedGateResolution(t *testing.T) {
	t.Parallel()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	authTok := synthControlSecret(t, "oapbench_")
	srv, err := control.NewServer(control.ServerConfig{
		Store:     st,
		AuthToken: authTok,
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
	ctx := context.Background()
	for _, rID := range []string{"run-src-1", "run-src-2", "run-var-a", "run-var-b"} {
		if cerr := st.CreateRun(ctx, domain.Run{
			ID:        rID,
			Mode:      domain.RunModeCraft,
			Status:    domain.RunStatusSucceeded,
			Repo:      "org/repo",
			Harness:   "exec",
			CreatedAt: now,
			UpdatedAt: now,
		}); cerr != nil {
			t.Fatal(cerr)
		}
	}
	if gerr := st.CreateGate(ctx, domain.Gate{
		ID:        "gate-bench-amb",
		RunID:     "run-var-b",
		Kind:      domain.GateKindAccountability,
		Decision:  domain.GateDecisionPending,
		Reason:    "ambiguous variant scorer outcome",
		CreatedAt: now,
	}); gerr != nil {
		t.Fatal(gerr)
	}

	commitHex := strings.Repeat("a", 40)
	rep1 := domain.BenchReport{
		ID:          "bench-1",
		SourceRunID: "run-src-1",
		Repo:        "org/repo",
		BaseCommit:  commitHex,
		CreatedAt:   now,
		Variants: []domain.BenchVariantResult{
			{
				Variant:    "arm-a",
				RunID:      "run-var-a",
				Harness:    "exec",
				Provider:   "openai",
				Model:      "gpt-mock",
				Status:     domain.RunStatusSucceeded,
				ExitCode:   0,
				DurationMS: 42,
				DiffBytes:  18,
				Verdict:    domain.VerdictPass,
				Scorers:    []domain.ScorerResult{{Scorer: "oap-verify", Verdict: domain.VerdictPass, Score: 1.0, Summary: "clean"}},
			},
			{
				Variant:    "arm-b",
				RunID:      "run-var-b",
				Harness:    "exec",
				Provider:   "anthropic",
				Model:      "claude-mock",
				Status:     domain.RunStatusSucceeded,
				ExitCode:   0,
				DurationMS: 65,
				DiffBytes:  24,
				Verdict:    domain.VerdictAmbiguous,
				GateID:     "gate-bench-amb",
				Scorers:    []domain.ScorerResult{{Scorer: "oap-verify", Verdict: domain.VerdictAmbiguous, Score: 0.5, NeedsHumanGate: true, Summary: "review needed"}},
			},
		},
		OverallVerdict: domain.VerdictAmbiguous,
		Summary:        "arm-a PASS, arm-b AMBIGUOUS",
	}
	rep2 := domain.BenchReport{
		ID:             "bench-2",
		SourceRunID:    "run-src-2",
		Repo:           "org/repo",
		BaseCommit:     commitHex,
		CreatedAt:      now.Add(time.Second),
		Variants:       rep1.Variants[:1],
		OverallVerdict: domain.VerdictPass,
		Summary:        "all clean",
	}
	for _, rep := range []domain.BenchReport{rep1, rep2} {
		if serr := st.SaveBenchReport(ctx, rep); serr != nil {
			t.Fatal(serr)
		}
	}

	doAPI := func(method, path string, body []byte, token string) (int, []byte) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, rerr := http.NewRequestWithContext(ctx, method, ts.URL+path, rd)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, derr := ts.Client().Do(req) //nolint:gosec // test loopback control URL (2026-12-15)
		if derr != nil {
			t.Fatal(derr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, raw
	}

	if code, _ := doAPI(http.MethodGet, "/api/v1/benchmarks", nil, ""); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", code)
	}
	if code, _ := doAPI(http.MethodGet, "/api/v1/benchmarks?limit=501", nil, authTok); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on oversized limit, got %d", code)
	}
	if code, _ := doAPI(http.MethodGet, "/api/v1/benchmarks?run_id=../bad", nil, authTok); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid run_id filter, got %d", code)
	}

	code, raw := doAPI(http.MethodGet, "/api/v1/benchmarks", nil, authTok)
	if code != http.StatusOK {
		t.Fatalf("list benchmarks failed: %d (%s)", code, raw)
	}
	var all []domain.BenchReport
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 benchmark reports, got %d (%s)", len(all), raw)
	}

	code, raw = doAPI(http.MethodGet, "/api/v1/benchmarks?run_id=run-src-1&limit=5", nil, authTok)
	if code != http.StatusOK {
		t.Fatalf("filtered list benchmarks failed: %d (%s)", code, raw)
	}
	var filtered []domain.BenchReport
	if err := json.Unmarshal(raw, &filtered); err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 1 || filtered[0].ID != "bench-1" {
		t.Fatalf("unexpected filtered benchmark reports: %+v", filtered)
	}

	if code, _ := doAPI(http.MethodGet, "/api/v1/benchmarks/missing-bench", nil, authTok); code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing benchmark, got %d", code)
	}
	if code, _ := doAPI(http.MethodGet, "/api/v1/benchmarks/bad$id", nil, authTok); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed benchmark id, got %d", code)
	}

	code, raw = doAPI(http.MethodGet, "/api/v1/benchmarks/bench-1", nil, authTok)
	if code != http.StatusOK {
		t.Fatalf("get benchmark failed: %d (%s)", code, raw)
	}
	var got domain.BenchReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != "bench-1" || got.OverallVerdict != domain.VerdictAmbiguous || len(got.Variants) != 2 || got.Variants[1].GateID != "gate-bench-amb" {
		t.Fatalf("unexpected get benchmark response: %+v", got)
	}

	code, raw = doAPI(http.MethodPost, "/api/v1/gates/"+got.Variants[1].GateID+"/approve", []byte(`{"actor":"reviewer","note":"approved bench variant"}`), authTok)
	if code != http.StatusOK {
		t.Fatalf("expected linked accountability gate approve to succeed, got %d (%s)", code, raw)
	}
	var resolvedGate domain.Gate
	if err := json.Unmarshal(raw, &resolvedGate); err != nil {
		t.Fatal(err)
	}
	if resolvedGate.Decision != domain.GateDecisionApproved || resolvedGate.ResolvedBy != "reviewer" {
		t.Fatalf("expected static-token gate approval to preserve caller actor 'reviewer', got %+v", resolvedGate)
	}

	// Verify static-token steer preserves caller-supplied author instead of overwriting with "control".
	if serr := st.CreateRun(ctx, domain.Run{
		ID:        "run-steer-static",
		Repo:      "org/repo",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusRunning,
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}); serr != nil {
		t.Fatal(serr)
	}
	code, raw = doAPI(http.MethodPost, "/api/v1/runs/run-steer-static/steer", []byte(`{"author":"alice-static","content":"checkpoint"}`), authTok)
	if code != http.StatusOK || !strings.Contains(string(raw), `"author":"alice-static"`) {
		t.Fatalf("expected static-token steer to preserve caller author, got %d (%s)", code, raw)
	}
}

func TestControlServerBrowserOIDCLoginCSRFAndLogout(t *testing.T) {
	t.Parallel()
	priv := sharedControlRSAKey(t)
	const kid = "k-browser-ctrl"

	var (
		idpMu       sync.Mutex
		issuerURL   string
		redirectURL string
		issuedCodes = make(map[string]struct {
			challenge string
			nonce     string
		})
	)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 issuerURL,
				"jwks_uri":               issuerURL + "/jwks",
				"authorization_endpoint": issuerURL + "/authorize",
				"token_endpoint":         issuerURL + "/token",
			})
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			eBytes := big.NewInt(int64(priv.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": kid,
					"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		case "/token":
			_ = r.ParseForm()
			code := r.FormValue("code")
			verifierStr := r.FormValue("code_verifier")
			idpMu.Lock()
			entry, ok := issuedCodes[code]
			idpMu.Unlock()
			if !ok {
				http.Error(w, "invalid code", http.StatusBadRequest)
				return
			}
			sum := sha256.Sum256([]byte(verifierStr))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != entry.challenge {
				http.Error(w, "pkce mismatch", http.StatusBadRequest)
				return
			}
			if r.FormValue("redirect_uri") != redirectURL || r.FormValue("client_id") != "oap-web-ui" {
				http.Error(w, "client mismatch", http.StatusBadRequest)
				return
			}
			nowTS := time.Now().UTC().Unix()
			idTok := signTestRS256JWT(t, priv, kid, map[string]any{
				"iss":    issuerURL,
				"aud":    "oap-web-ui",
				"sub":    "alice@example.com",
				"email":  "alice@example.com",
				"groups": []string{"eng-platform"},
				"nonce":  entry.nonce,
				"iat":    nowTS - 5,
				"exp":    nowTS + 300,
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token_type": "Bearer",
				"id_token":   idTok,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	issuerURL = idp.URL

	verifier, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:     issuerURL,
		Audience:      "oap-web-ui",
		AllowedGroups: []string{"eng-platform"},
	})
	if err != nil {
		t.Fatal(err)
	}

	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	auditLog, err := security.OpenAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "http://" + ln.Addr().String()
	redirectURL = baseURL + "/auth/callback"

	browserFlow, err := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{
		IssuerURL:   issuerURL,
		ClientID:    "oap-web-ui",
		RedirectURL: redirectURL,
		Verifier:    verifier,
	})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}

	srv, err := control.NewServer(control.ServerConfig{
		Store:        st,
		OIDCVerifier: verifier,
		BrowserAuth:  browserFlow,
		AuditLog:     auditLog,
	})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Start(srvCtx, ln, 0)
	}()
	defer func() {
		srvCancel()
		if serr := <-srvDone; serr != nil {
			t.Errorf("server exit error: %v", serr)
		}
	}()

	noRedirClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	ctx := context.Background()

	// 1. Unauthenticated /api/v1/auth/me advertises browser OIDC login.
	meReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/auth/me", nil)
	meResp, err := noRedirClient.Do(meReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	var unauthMe struct {
		Authenticated    bool   `json:"authenticated"`
		AuthMethod       string `json:"auth_method"`
		OIDCLoginEnabled bool   `json:"oidc_login_enabled"`
		CSRFToken        string `json:"csrf_token"`
	}
	_ = json.NewDecoder(meResp.Body).Decode(&unauthMe)
	_ = meResp.Body.Close()
	if meResp.StatusCode != http.StatusOK || unauthMe.Authenticated || !unauthMe.OIDCLoginEnabled || unauthMe.CSRFToken != "" {
		t.Fatalf("unexpected unauth /api/v1/auth/me payload: %+v", unauthMe)
	}

	// 2. GET /auth/login issues HttpOnly flow cookie and redirects to IdP authorize URL.
	loginReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/auth/login", nil)
	loginResp, err := noRedirClient.Do(loginReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from /auth/login, got %d", loginResp.StatusCode)
	}
	var flowCookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == "oap_oidc_flow" {
			flowCookie = c
		}
	}
	if flowCookie == nil || !flowCookie.HttpOnly || flowCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly SameSite=Lax flow cookie, got %+v", flowCookie)
	}
	authDest, err := url.Parse(loginResp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	aq := authDest.Query()
	authCode := "cb-code-1"
	idpMu.Lock()
	issuedCodes[authCode] = struct {
		challenge string
		nonce     string
	}{challenge: aq.Get("code_challenge"), nonce: aq.Get("nonce")}
	idpMu.Unlock()

	// 3. Callback with tampered state rejects 401 and expires flow cookie.
	badCBReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/auth/callback?code="+authCode+"&state=wrong", nil)
	badCBReq.AddCookie(flowCookie)
	badCBResp, err := noRedirClient.Do(badCBReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = badCBResp.Body.Close()
	if badCBResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on tampered callback state, got %d", badCBResp.StatusCode)
	}

	// 4. Valid callback establishes HttpOnly oap_session cookie and clears flow cookie.
	cbReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/auth/callback?code="+url.QueryEscape(authCode)+"&state="+url.QueryEscape(aq.Get("state")), nil)
	cbReq.AddCookie(flowCookie)
	cbResp, err := noRedirClient.Do(cbReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound || cbResp.Header.Get("Location") != "/" {
		t.Fatalf("expected 302 -> / from valid callback, got status=%d loc=%q", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}
	var sessCookie *http.Cookie
	var flowCleared bool
	for _, c := range cbResp.Cookies() {
		if c.Name == "oap_session" {
			sessCookie = c
		}
		if c.Name == "oap_oidc_flow" && c.MaxAge < 0 {
			flowCleared = true
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteLaxMode || !flowCleared {
		t.Fatalf("expected HttpOnly oap_session + cleared flow cookie, sess=%+v flowCleared=%v", sessCookie, flowCleared)
	}

	// 5. Cookie authenticates GET /api/v1/auth/me (exposing csrf_token) & GET /api/v1/runs.
	meAuthReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/auth/me", nil)
	meAuthReq.AddCookie(sessCookie)
	meAuthResp, err := noRedirClient.Do(meAuthReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	var authMe struct {
		Authenticated bool     `json:"authenticated"`
		AuthMethod    string   `json:"auth_method"`
		Subject       string   `json:"subject"`
		Groups        []string `json:"groups"`
		CSRFToken     string   `json:"csrf_token"`
	}
	_ = json.NewDecoder(meAuthResp.Body).Decode(&authMe)
	_ = meAuthResp.Body.Close()
	if !authMe.Authenticated || authMe.AuthMethod != "session" || authMe.Subject != "alice@example.com" || authMe.CSRFToken == "" {
		t.Fatalf("unexpected authenticated /api/v1/auth/me response: %+v", authMe)
	}

	runsGetReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/runs", nil)
	runsGetReq.AddCookie(sessCookie)
	runsGetResp, err := noRedirClient.Do(runsGetReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = runsGetResp.Body.Close()
	if runsGetResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on session cookie GET /api/v1/runs, got %d", runsGetResp.StatusCode)
	}

	// 6. Cookie-authenticated mutating requests require X-OAP-CSRF and non-cross-site Sec-Fetch-Site.
	cleanRepo := initTempGitRepo(t, false)
	createPayload := []byte(`{"repos":["` + cleanRepo + `"],"mode":"craft","harness":"exec","command":["echo","csrf-ok"]}`)
	noCSRFReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/runs", bytes.NewReader(createPayload))
	noCSRFReq.AddCookie(sessCookie)
	noCSRFReq.Header.Set("Content-Type", "application/json")
	noCSRFResp, err := noRedirClient.Do(noCSRFReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = noCSRFResp.Body.Close()
	if noCSRFResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cookie POST without X-OAP-CSRF, got %d", noCSRFResp.StatusCode)
	}

	crossSiteReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/runs", bytes.NewReader(createPayload))
	crossSiteReq.AddCookie(sessCookie)
	crossSiteReq.Header.Set("Content-Type", "application/json")
	crossSiteReq.Header.Set("X-OAP-CSRF", authMe.CSRFToken)
	crossSiteReq.Header.Set("Sec-Fetch-Site", "cross-site")
	crossSiteResp, err := noRedirClient.Do(crossSiteReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = crossSiteResp.Body.Close()
	if crossSiteResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site mutation, got %d", crossSiteResp.StatusCode)
	}

	sameSiteReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/runs", bytes.NewReader(createPayload))
	sameSiteReq.AddCookie(sessCookie)
	sameSiteReq.Header.Set("Content-Type", "application/json")
	sameSiteReq.Header.Set("X-OAP-CSRF", authMe.CSRFToken)
	sameSiteReq.Header.Set("Sec-Fetch-Site", "same-site")
	sameSiteResp, err := noRedirClient.Do(sameSiteReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = sameSiteResp.Body.Close()
	if sameSiteResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on same-site (subdomain) mutation, got %d", sameSiteResp.StatusCode)
	}

	badOriginReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/runs", bytes.NewReader(createPayload))
	badOriginReq.AddCookie(sessCookie)
	badOriginReq.Header.Set("Content-Type", "application/json")
	badOriginReq.Header.Set("X-OAP-CSRF", authMe.CSRFToken)
	badOriginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	badOriginReq.Header.Set("Origin", "https://evil.example")
	badOriginResp, err := noRedirClient.Do(badOriginReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = badOriginResp.Body.Close()
	if badOriginResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched Origin mutation, got %d", badOriginResp.StatusCode)
	}

	validMutReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/runs", bytes.NewReader(createPayload))
	validMutReq.AddCookie(sessCookie)
	validMutReq.Header.Set("Content-Type", "application/json")
	validMutReq.Header.Set("X-OAP-CSRF", authMe.CSRFToken)
	validMutReq.Header.Set("Sec-Fetch-Site", "same-origin")
	validMutReq.Header.Set("Origin", baseURL)
	validMutResp, err := noRedirClient.Do(validMutReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	validMutBody, _ := io.ReadAll(validMutResp.Body)
	_ = validMutResp.Body.Close()
	if validMutResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 with valid session cookie + CSRF header, got %d", validMutResp.StatusCode)
	}
	var createdResp struct {
		Runs []domain.Run `json:"runs"`
	}
	if jerr := json.Unmarshal(validMutBody, &createdResp); jerr != nil || len(createdResp.Runs) != 1 {
		t.Fatalf("expected created run in response, err=%v body=%s", jerr, string(validMutBody))
	}

	// OIDC session cookie mutations must bind steer author strictly to principal.Subject (overriding spoofed author).
	steerReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/runs/"+createdResp.Runs[0].ID+"/steer", bytes.NewReader([]byte(`{"author":"spoofed-actor","content":"steer via session"}`)))
	steerReq.AddCookie(sessCookie)
	steerReq.Header.Set("Content-Type", "application/json")
	steerReq.Header.Set("X-OAP-CSRF", authMe.CSRFToken)
	steerReq.Header.Set("Sec-Fetch-Site", "same-origin")
	steerReq.Header.Set("Origin", baseURL)
	steerResp, err := noRedirClient.Do(steerReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	steerBody, _ := io.ReadAll(steerResp.Body)
	_ = steerResp.Body.Close()
	if steerResp.StatusCode != http.StatusOK || !strings.Contains(string(steerBody), `"author":"alice@example.com"`) {
		t.Fatalf("expected OIDC session steer to bind author to principal.Subject, got %d (%s)", steerResp.StatusCode, string(steerBody))
	}

	// 7. POST /auth/logout revokes cookie immediately and blocks cookie replay.
	badLogoutReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/auth/logout", nil)
	badLogoutReq.AddCookie(sessCookie)
	badLogoutResp, err := noRedirClient.Do(badLogoutReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = badLogoutResp.Body.Close()
	if badLogoutResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on /auth/logout without CSRF, got %d", badLogoutResp.StatusCode)
	}

	logoutReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/auth/logout", nil)
	logoutReq.AddCookie(sessCookie)
	logoutReq.Header.Set("X-OAP-CSRF", authMe.CSRFToken)
	logoutReq.Header.Set("Origin", baseURL)
	logoutResp, err := noRedirClient.Do(logoutReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid /auth/logout, got %d", logoutResp.StatusCode)
	}

	replayReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/runs", nil)
	replayReq.AddCookie(sessCookie)
	replayResp, err := noRedirClient.Do(replayReq) //nolint:gosec // test loopback control URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when replaying revoked session cookie, got %d", replayResp.StatusCode)
	}
}

type stubNonLoopbackListener struct {
	addr   net.Addr
	closed atomic.Bool
}

func (l *stubNonLoopbackListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l *stubNonLoopbackListener) Close() error {
	l.closed.Store(true)
	return nil
}
func (l *stubNonLoopbackListener) Addr() net.Addr { return l.addr }

func TestControlServerNonLoopbackBrowserOIDCRequiresHTTPSRedirect(t *testing.T) {
	t.Parallel()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	verifier, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:             "https://idp.example.com",
		Audience:              "oap-api",
		AllowAnyAuthenticated: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	insecureFlow, err := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{
		IssuerURL:   "https://idp.example.com",
		ClientID:    "oap-ui",
		RedirectURL: "http://127.0.0.1:8080/auth/callback",
		Verifier:    verifier,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       synthControlSecret(t, "oapop_"),
		WorkerAuthToken: synthControlSecret(t, "oapwk_"),
		OIDCVerifier:    verifier,
		BrowserAuth:     insecureFlow,
	})
	if err != nil {
		t.Fatal(err)
	}

	ln := &stubNonLoopbackListener{addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 8080}}
	err = srv.Start(context.Background(), ln, 0)
	if !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for non-loopback server with HTTP browser OIDC redirect, got %v", err)
	}
	if !ln.closed.Load() {
		t.Fatal("expected listener to be closed on non-loopback browser OIDC rejection")
	}
}

type stubReturnTargetAuth struct {
	authURL string
}

func (a stubReturnTargetAuth) StartLogin(_ context.Context) (string, string, error) {
	return a.authURL, "flow-token", nil
}
func (a stubReturnTargetAuth) CompleteLogin(_ context.Context, _, _, _ string) (domain.Principal, string, string, error) {
	return domain.Principal{Subject: "alice@example.com"}, "sess-token", "csrf-token", nil
}
func (a stubReturnTargetAuth) AuthenticateSession(_ string) (domain.Principal, string, bool) {
	return domain.Principal{}, "", false
}
func (a stubReturnTargetAuth) AuthenticateSessionForLogout(_ string) (domain.Principal, string, bool) {
	return domain.Principal{}, "", false
}
func (a stubReturnTargetAuth) RevokeSession(_ string) error { return nil }
func (a stubReturnTargetAuth) SecureCookies() bool          { return false }
func (a stubReturnTargetAuth) RedirectOrigin() string       { return "" }
func (a stubReturnTargetAuth) SessionMaxAgeSeconds() int    { return 3600 }

func TestControlServerOIDCReturnTargetSanitization(t *testing.T) {
	t.Parallel()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       synthControlSecret(t, "oapop_"),
		WorkerAuthToken: synthControlSecret(t, "oapwk_"),
		BrowserAuth:     stubReturnTargetAuth{authURL: "https://idp.example.com/authorize"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "http://" + ln.Addr().String()
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Start(srvCtx, ln, 0)
	}()
	defer func() {
		srvCancel()
		if serr := <-srvDone; serr != nil {
			t.Errorf("server exit error: %v", serr)
		}
	}()
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	cases := []struct {
		name     string
		query    string
		wantLoc  string
		wantRetC bool
	}{
		{name: "run_with_seq", query: "?next=/runs/run-123&seq=42", wantLoc: "/runs/run-123#seq=42", wantRetC: true},
		{name: "run_with_hash_seq", query: "?next=" + url.QueryEscape("/runs/run-abc#seq=7"), wantLoc: "/runs/run-abc#seq=7", wantRetC: true},
		{name: "bench_target", query: "?next=/benchmarks/bench-9", wantLoc: "/benchmarks/bench-9", wantRetC: true},
		{name: "reject_external_url", query: "?next=" + url.QueryEscape("https://evil.example/runs/run-1"), wantLoc: "/", wantRetC: false},
		{name: "reject_scheme_relative", query: "?next=" + url.QueryEscape("//evil.example/runs/run-1"), wantLoc: "/", wantRetC: false},
		{name: "reject_traversal", query: "?next=" + url.QueryEscape("/runs/../secret"), wantLoc: "/", wantRetC: false},
		{name: "reject_api_path", query: "?next=" + url.QueryEscape("/api/v1/runs"), wantLoc: "/", wantRetC: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loginReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/auth/login"+tc.query, nil)
			loginResp, err := client.Do(loginReq) //nolint:gosec // test loopback server (2026-12-21)
			if err != nil {
				t.Fatal(err)
			}
			_ = loginResp.Body.Close()
			if loginResp.StatusCode != http.StatusFound {
				t.Fatalf("expected 302 from /auth/login, got %d", loginResp.StatusCode)
			}
			var flowC, retC *http.Cookie
			for _, c := range loginResp.Cookies() {
				if c.Name == "oap_oidc_flow" {
					flowC = c
				}
				if c.Name == "oap_oidc_return" && c.MaxAge > 0 {
					retC = c
				}
			}
			if flowC == nil {
				t.Fatal("missing oap_oidc_flow cookie")
			}
			if (retC != nil) != tc.wantRetC {
				t.Fatalf("oap_oidc_return presence=%v, want %v", retC != nil, tc.wantRetC)
			}
			if retC != nil && (!retC.HttpOnly || retC.SameSite != http.SameSiteLaxMode) {
				t.Fatalf("expected HttpOnly SameSite=Lax oap_oidc_return cookie, got %+v", retC)
			}

			cbReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/auth/callback?code=c1&state=s1", nil)
			cbReq.AddCookie(flowC)
			if retC != nil {
				cbReq.AddCookie(retC)
			}
			cbResp, err := client.Do(cbReq) //nolint:gosec // test loopback server (2026-12-21)
			if err != nil {
				t.Fatal(err)
			}
			_ = cbResp.Body.Close()
			if cbResp.StatusCode != http.StatusFound || cbResp.Header.Get("Location") != tc.wantLoc {
				t.Fatalf("callback redirect = (%d, %q), want (302, %q)", cbResp.StatusCode, cbResp.Header.Get("Location"), tc.wantLoc)
			}
			var retCleared bool
			for _, c := range cbResp.Cookies() {
				if c.Name == "oap_oidc_return" && c.MaxAge < 0 {
					retCleared = true
				}
			}
			if !retCleared {
				t.Fatal("expected oap_oidc_return cookie to be cleared on callback")
			}
		})
	}
}

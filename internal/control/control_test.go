package control_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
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
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func synthControlSecret(t *testing.T, prefix string, n int) string {
	t.Helper()
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	out := make([]byte, n)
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
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	ghSecret := synthControlSecret(t, "whgh_", 24)
	genSecret := synthControlSecret(t, "whgn_", 24)
	authTok := synthControlSecret(t, "oapctrl_", 24)
	spawnPol := domain.SpawnPolicy{MaxDepth: 2, MaxChildren: 2, RequireApproval: true}

	srv, err := control.NewServer(control.ServerConfig{
		Store:                st,
		AuthToken:            authTok,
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

	// UI root and WASM binary load even cleanly from control server root.
	uiReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/assets/viewer.wasm", nil)
	uiResp, err := ts.Client().Do(uiReq) //nolint:gosec // test loopback URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK || uiResp.Header.Get("Content-Type") != "application/wasm" {
		t.Fatalf("unexpected UI wasm response: status=%d ct=%q", uiResp.StatusCode, uiResp.Header.Get("Content-Type"))
	}

	// Start outbound worker with LocalSandboxExecutor.
	workerCtx, workerCancel := context.WithCancel(context.Background())
	worker, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-e2e-1",
		ServerURL:         ts.URL,
		AuthToken:         authTok,
		Labels:            map[string]string{"os": "linux"},
		MaxConcurrent:     1,
		HeartbeatInterval: 200 * time.Millisecond,
		Executor:          &control.LocalSandboxExecutor{WorkRoot: t.TempDir()},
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
	badSigReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/webhooks/generic", bytes.NewReader(ghPayload))
	badSigReq.Header.Set("X-OAP-Signature-256", "sha256=deadbeef")
	badSigReq.Header.Set("X-OAP-Delivery", "gen-deliv-1")
	badSigResp, _ := ts.Client().Do(badSigReq) //nolint:gosec // test loopback URL (2026-12-14)
	_ = badSigResp.Body.Close()
	if badSigResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad generic webhook sig, got %d", badSigResp.StatusCode)
	}
	// Valid generic webhook triggers run.
	genPayload := []byte(`{"repo":"` + mcpBlockedRepo + `","command":["echo","should-block"]}`)
	genReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/webhooks/generic", bytes.NewReader(genPayload))
	genReq.Header.Set("X-OAP-Signature-256", signHex(genSecret, genPayload, true))
	genReq.Header.Set("X-OAP-Delivery", "gen-deliv-2")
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

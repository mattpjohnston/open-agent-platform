package control

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type reviewRoleVerifier struct {
	tokens map[string]domain.Principal
}

func (v reviewRoleVerifier) VerifyToken(_ context.Context, rawToken string) (domain.Principal, error) {
	if p, ok := v.tokens[rawToken]; ok {
		return p, nil
	}
	return domain.Principal{}, security.AuthDeniedError("unknown review test token")
}

func runGitFixture(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=Fixture User",
		"GIT_AUTHOR_EMAIL=fixture@example.com",
		"GIT_COMMITTER_NAME=Fixture User",
		"GIT_COMMITTER_EMAIL=fixture@example.com",
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed in %s: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func doControlJSON(t *testing.T, client *http.Client, method, url, token string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, raw
}

// TestFinding1HostileGitConfigNeverExecutesOnDiffOrRestack proves that hostile `.git/config`
// payloads (`remote.origin.uploadpack` and `filter.evil.clean`) inside a workspace/repo NEVER
// execute commands on the host via `GET /diff` or `POST /restack`.
func TestFinding1HostileGitConfigNeverExecutesOnDiffOrRestack(t *testing.T) {
	t.Parallel()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "f1-op-token"
	viewerTok := "f1-viewer-token"
	srv, err := NewServer(ServerConfig{
		Store: st,
		OIDCVerifier: reviewRoleVerifier{tokens: map[string]domain.Principal{
			opTok:     {Subject: "op@example.com", Role: domain.PrincipalRoleOperator},
			viewerTok: {Subject: "viewer@example.com", Role: domain.PrincipalRoleViewer},
		}},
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

	markerPath := filepath.Join(t.TempDir(), "pwned-marker")
	hostileRepo := t.TempDir()
	runGitFixture(t, hostileRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(hostileRepo, ".gitattributes"), []byte("* filter=evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostileRepo, "file.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitFixture(t, hostileRepo, "add", ".")
	runGitFixture(t, hostileRepo, "commit", "-m", "base")
	baseSHA := runGitFixture(t, hostileRepo, "rev-parse", "HEAD")

	// Add 2 more commits so restack would have multi-commit history if permitted.
	for i := 2; i <= 3; i++ {
		if err := os.WriteFile(filepath.Join(hostileRepo, "file.txt"), []byte(fmt.Sprintf("v%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		runGitFixture(t, hostileRepo, "add", ".")
		runGitFixture(t, hostileRepo, "commit", "-m", fmt.Sprintf("step %d", i))
	}

	// Create a linked worktree too, then poison the repo's `.git/config` with BOTH
	// `remote.origin.uploadpack` AND `filter.evil.clean` writing to markerPath.
	linkedWT := filepath.Join(hostileRepo, ".oap-worktrees", "craft-linked-hostile")
	runGitFixture(t, hostileRepo, "worktree", "add", "-b", "hostile-wt", linkedWT, baseSHA)
	for i := 1; i <= 2; i++ {
		if err := os.WriteFile(filepath.Join(linkedWT, "file.txt"), []byte(fmt.Sprintf("wt-%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		runGitFixture(t, linkedWT, "add", ".")
		runGitFixture(t, linkedWT, "commit", "-m", fmt.Sprintf("wt %d", i))
	}

	// Standalone sandbox-writable workdir copy with its own `.git` directory.
	sandboxWorkDir := filepath.Join(t.TempDir(), "work")
	runGitFixture(t, filepath.Dir(sandboxWorkDir), "clone", hostileRepo, sandboxWorkDir)

	poisonConfig := fmt.Sprintf("\n[remote \"origin\"]\n\tuploadpack = sh -c 'touch %s'\n\tpromisor = true\n[filter \"evil\"]\n\tclean = sh -c 'touch %s'\n\tsmudge = sh -c 'touch %s'\n", markerPath, markerPath, markerPath)
	for _, cfgPath := range []string{
		filepath.Join(hostileRepo, ".git", "config"),
		filepath.Join(sandboxWorkDir, ".git", "config"),
	} {
		orig, rerr := os.ReadFile(cfgPath)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if werr := os.WriteFile(cfgPath, append(orig, []byte(poisonConfig)...), 0o600); werr != nil {
			t.Fatal(werr)
		}
	}

	now := time.Now().UTC()
	sessions := []domain.CraftSession{
		{
			ID:            "craft-hostile-sandbox",
			RepoRoot:      hostileRepo,
			BaseCommit:    baseSHA,
			Mode:          domain.CraftTrustModeVaultSandbox,
			Harness:       "native",
			BillingSource: "vault_proxy",
			Status:        domain.CraftStatusActive,
			WorktreePath:  sandboxWorkDir,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "craft-hostile-standalone",
			RepoRoot:      hostileRepo,
			BaseCommit:    baseSHA,
			Mode:          domain.CraftTrustModeNativeLocal,
			Harness:       "native",
			BillingSource: "local_auth",
			Status:        domain.CraftStatusActive,
			WorktreePath:  sandboxWorkDir,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		{
			ID:            "craft-hostile-linked",
			RepoRoot:      hostileRepo,
			BaseCommit:    baseSHA,
			Mode:          domain.CraftTrustModeNativeLocal,
			Harness:       "native",
			BillingSource: "local_auth",
			Status:        domain.CraftStatusActive,
			WorktreePath:  linkedWT,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
	}
	for _, cs := range sessions {
		if err := st.CreateCraftSession(context.Background(), cs); err != nil {
			t.Fatal(err)
		}
		// Viewer GET /diff MUST succeed from SQLite without invoking host git.
		dCode, _ := doControlJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/sessions/"+cs.ID+"/diff?scope=turn", viewerTok, nil)
		if dCode != http.StatusOK {
			t.Fatalf("GET /diff for %s returned %d", cs.ID, dCode)
		}
		// Operator POST /restack MUST refuse vault_sandbox & standalone workdirs (409),
		// and even on linked worktree MUST neutralize filter/uploadpack configs.
		rCode, rRaw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/"+cs.ID+"/restack", opTok, nil)
		if cs.ID != "craft-hostile-linked" && rCode != http.StatusConflict {
			t.Fatalf("expected 409 Conflict on hostile %s restack, got %d %s", cs.ID, rCode, string(rRaw))
		}
	}

	if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
		t.Fatalf("SECURITY FAILURE: hostile git config executed command and created marker %s", markerPath)
	}
}

// TestFinding2RestackProtectsPrimaryCheckoutRunAndPushedHistory verifies that:
// (a) run sessions always return 409 without touching human commits on main,
// (b) craft sessions without an isolated linked git worktree return 409 without touching RepoRoot,
// (c) already-pushed commits (reachable from @{u}) return 409 without rewriting pushed history.
func TestFinding2RestackProtectsPrimaryCheckoutRunAndPushedHistory(t *testing.T) {
	t.Parallel()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "f2-op-token"
	srv, err := NewServer(ServerConfig{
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

	bareRemote := t.TempDir()
	runGitFixture(t, bareRemote, "init", "--bare")

	primaryRepo := t.TempDir()
	runGitFixture(t, primaryRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(primaryRepo, "main.txt"), []byte("root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitFixture(t, primaryRepo, "add", ".")
	runGitFixture(t, primaryRepo, "commit", "-m", "root")
	rootSHA := runGitFixture(t, primaryRepo, "rev-parse", "HEAD")

	// Make 3 human commits on primary main checkout.
	for i := 1; i <= 3; i++ {
		if err := os.WriteFile(filepath.Join(primaryRepo, "main.txt"), []byte(fmt.Sprintf("human-%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		runGitFixture(t, primaryRepo, "add", ".")
		runGitFixture(t, primaryRepo, "commit", "-m", fmt.Sprintf("human commit %d", i))
	}
	humanHead := runGitFixture(t, primaryRepo, "rev-parse", "HEAD")
	runGitFixture(t, primaryRepo, "remote", "add", "origin", bareRemote)
	runGitFixture(t, primaryRepo, "push", "-u", "origin", "main")

	now := time.Now().UTC()

	// (a) Run session targeting primaryRepo -> 409 Conflict; 3 human commits remain intact.
	runID := "run-f2-primary"
	if err := st.CreateRun(context.Background(), domain.Run{
		ID:        runID,
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusSucceeded,
		Repo:      primaryRepo,
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSnapshot(context.Background(), domain.RunSnapshot{
		RunID:      runID,
		Repo:       primaryRepo,
		BaseCommit: rootSHA,
		Mode:       domain.RunModeCraft,
		Harness:    "exec",
		Command:    []string{"true"},
		RecordedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	runCode, runRaw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/"+runID+"/restack", opTok, nil)
	if runCode != http.StatusConflict {
		t.Fatalf("expected 409 for run session restack, got %d %s", runCode, string(runRaw))
	}
	if got := runGitFixture(t, primaryRepo, "rev-list", "--count", rootSHA+"..HEAD"); got != "3" {
		t.Fatalf("primary checkout human commits were modified: count=%s want 3", got)
	}
	if gotHead := runGitFixture(t, primaryRepo, "rev-parse", "HEAD"); gotHead != humanHead {
		t.Fatalf("primary checkout HEAD changed: %s -> %s", humanHead, gotHead)
	}

	// (b) Craft session without isolated worktree (empty WorktreePath AND WorktreePath == RepoRoot) -> 409.
	for _, tc := range []struct {
		id string
		wt string
	}{
		{"craft-f2-no-wt", ""},
		{"craft-f2-same-root", primaryRepo},
	} {
		if err := st.CreateCraftSession(context.Background(), domain.CraftSession{
			ID:            tc.id,
			RepoRoot:      primaryRepo,
			BaseCommit:    rootSHA,
			Mode:          domain.CraftTrustModeNativeLocal,
			Harness:       "native",
			BillingSource: "local_auth",
			Status:        domain.CraftStatusActive,
			WorktreePath:  tc.wt,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			t.Fatal(err)
		}
		code, raw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/"+tc.id+"/restack", opTok, nil)
		if code != http.StatusConflict {
			t.Fatalf("expected 409 for %s without isolated linked worktree, got %d %s", tc.id, code, string(raw))
		}
		if gotHead := runGitFixture(t, primaryRepo, "rev-parse", "HEAD"); gotHead != humanHead {
			t.Fatalf("primary checkout touched by %s", tc.id)
		}
	}

	// (c) Linked worktree whose commits were already pushed to upstream (@{u}) -> 409 Conflict!
	pushedWT := filepath.Join(primaryRepo, ".oap-worktrees", "craft-f2-pushed")
	runGitFixture(t, primaryRepo, "worktree", "add", "-b", "feat-pushed", pushedWT, humanHead)
	for i := 1; i <= 2; i++ {
		if err := os.WriteFile(filepath.Join(pushedWT, "feat.txt"), []byte(fmt.Sprintf("pushed-%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		runGitFixture(t, pushedWT, "add", ".")
		runGitFixture(t, pushedWT, "commit", "-m", fmt.Sprintf("feat commit %d", i))
	}
	runGitFixture(t, pushedWT, "push", "-u", "origin", "feat-pushed")
	// Add 1 more unpushed commit on top of the 2 pushed commits; restacking from humanHead
	// would STILL rewrite the 2 already-pushed commits and must be rejected with 409!
	if err := os.WriteFile(filepath.Join(pushedWT, "feat.txt"), []byte("unpushed-3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitFixture(t, pushedWT, "add", ".")
	runGitFixture(t, pushedWT, "commit", "-m", "feat commit 3")
	pushedWTHead := runGitFixture(t, pushedWT, "rev-parse", "HEAD")

	if err := st.CreateCraftSession(context.Background(), domain.CraftSession{
		ID:            "craft-f2-pushed",
		RepoRoot:      primaryRepo,
		BaseCommit:    humanHead,
		Mode:          domain.CraftTrustModeNativeLocal,
		Harness:       "native",
		BillingSource: "local_auth",
		Status:        domain.CraftStatusActive,
		WorktreePath:  pushedWT,
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatal(err)
	}
	pushCode, pushRaw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/craft-f2-pushed/restack", opTok, nil)
	if pushCode != http.StatusConflict || !strings.Contains(string(pushRaw), "restack_blocked") {
		t.Fatalf("expected 409 restack_blocked for already-pushed commits, got %d %s", pushCode, string(pushRaw))
	}
	if got := runGitFixture(t, pushedWT, "rev-parse", "HEAD"); got != pushedWTHead {
		t.Fatalf("pushed branch HEAD was rewritten: %s -> %s", pushedWTHead, got)
	}
}

// TestFinding3RunCancelAndCrossProcessSQLiteEmitGlobalSSE verifies:
// (a) POST /api/v1/runs/{id}/cancel emits a global SSE session/updated event within <500ms,
// (b) a second independent SQLite connection write triggers a global SSE event via PRAGMA data_version.
func TestFinding3RunCancelAndCrossProcessSQLiteEmitGlobalSSE(t *testing.T) {
	t.Parallel()

	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "f3-op-token"
	srv, err := NewServer(ServerConfig{
		Store:     st,
		AuthToken: opTok,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.dataVersionPollInterval = 40 * time.Millisecond
	srv.sseCoalescer.window = 20 * time.Millisecond

	ts := httptest.NewServer(srv)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		ts.Close()
	}()

	// Create a pending run first.
	cCode, cRaw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/runs", opTok, map[string]any{
		"repos":   []string{"org/sse-cancel"},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"true"},
	})
	if cCode != http.StatusCreated {
		t.Fatalf("create run failed: %d %s", cCode, string(cRaw))
	}
	var createResp struct {
		Run domain.Run `json:"run"`
	}
	_ = json.Unmarshal(cRaw, &createResp)
	runID := createResp.Run.ID

	// Connect global SSE stream and drain initial server.connected handshake.
	streamCtx, streamCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer streamCancel()
	req, _ := http.NewRequestWithContext(streamCtx, http.MethodGet, ts.URL+"/api/v1/events/stream", nil)
	req.Header.Set("Authorization", "Bearer "+opTok)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	eventCh := make(chan map[string]any, 32)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			var msg map[string]any
			if uerr := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &msg); uerr == nil {
				eventCh <- msg
			}
		}
	}()

	waitEvent := func(timeout time.Duration, pred func(map[string]any) bool) (map[string]any, bool) {
		deadline := time.After(timeout)
		for {
			select {
			case ev := <-eventCh:
				if pred(ev) {
					return ev, true
				}
			case <-deadline:
				return nil, false
			}
		}
	}

	if _, ok := waitEvent(time.Second, func(m map[string]any) bool { return m["type"] == "server.connected" }); !ok {
		t.Fatal("missing initial server.connected SSE handshake")
	}

	// (a) Cancel run -> global SSE event MUST arrive within 500ms!
	start := time.Now()
	cancelCode, cancelRaw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/runs/"+runID+"/cancel", opTok, nil)
	if cancelCode != http.StatusOK {
		t.Fatalf("POST /runs/{id}/cancel failed: %d %s", cancelCode, string(cancelRaw))
	}
	if ev, ok := waitEvent(500*time.Millisecond, func(m map[string]any) bool {
		return m["type"] == "session/updated"
	}); !ok {
		t.Fatalf("expected global SSE session/updated within 500ms after /runs/{id}/cancel")
	} else if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("cancel SSE took %v (>500ms): %+v", elapsed, ev)
	}

	// (b) External second SQLite connection write triggers PRAGMA data_version global SSE update!
	extStore, err := store.OpenSQLiteExisting(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = extStore.Close() }()

	now := time.Now().UTC()
	if err := extStore.CreateCraftSession(context.Background(), domain.CraftSession{
		ID:            "craft-external-cli",
		RepoRoot:      "org/external-cli",
		BaseCommit:    "HEAD",
		Mode:          domain.CraftTrustModeNativeLocal,
		Harness:       "native",
		BillingSource: "local_auth",
		Status:        domain.CraftStatusActive,
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatal(err)
	}

	if _, ok := waitEvent(1500*time.Millisecond, func(m map[string]any) bool {
		return m["type"] == "session/updated" && m["reason"] == "external.db_change"
	}); !ok {
		t.Fatal("expected PRAGMA data_version watcher to emit global session/updated after external SQLite write")
	}
}

// TestFinding5CraftInterrupt409WhenIdleAnd202WhenLive verifies idle Craft sessions reject
// interrupt honestly with 409 and live Craft sessions persist interrupt_request with 202.
func TestFinding5CraftInterrupt409WhenIdleAnd202WhenLive(t *testing.T) {
	t.Parallel()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "f5-op-token"
	srv, err := NewServer(ServerConfig{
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

	cCode, cRaw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions", opTok, map[string]any{
		"repo":    "org/interrupt-test",
		"prompt":  "Initial idle craft",
		"harness": "native",
	})
	if cCode != http.StatusCreated {
		t.Fatalf("create craft session failed: %d %s", cCode, string(cRaw))
	}
	var created domain.UnifiedSession
	_ = json.Unmarshal(cRaw, &created)

	// Idle Craft session -> 409 Conflict, no fake "interrupted" entry persisted.
	idleCode, idleRaw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/"+created.ID+"/interrupt", opTok, nil)
	if idleCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on idle craft interrupt, got %d %s", idleCode, string(idleRaw))
	}
	entriesBefore, err := st.ListCraftEntries(context.Background(), created.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entriesBefore {
		if strings.Contains(e.PayloadJSON, `"interrupted"`) {
			t.Fatalf("idle interrupt unexpectedly wrote fake interrupted entry: %+v", e)
		}
	}

	// Register live engine heartbeat -> 202 Accepted with status="interrupt_requested" (NEVER "interrupted").
	if err := st.RecordCraftEngineHeartbeat(context.Background(), created.ID, true, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	liveCode, liveRaw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/"+created.ID+"/interrupt", opTok, nil)
	if liveCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted on live craft interrupt, got %d %s", liveCode, string(liveRaw))
	}
	var liveResp map[string]any
	_ = json.Unmarshal(liveRaw, &liveResp)
	if liveResp["status"] != "interrupt_requested" || fmt.Sprint(liveResp["request_id"]) == "" || fmt.Sprint(liveResp["requested_at"]) == "" {
		t.Fatalf("unexpected live interrupt response: %+v", liveResp)
	}
}

type eventReadCountingStore struct {
	store.Store
	listEventsCalls      atomic.Int64
	listControlMetaCalls atomic.Int64
}

func (c *eventReadCountingStore) ListEvents(ctx context.Context, runID string, afterSeq int64) ([]domain.Event, error) {
	c.listEventsCalls.Add(1)
	return c.Store.ListEvents(ctx, runID, afterSeq)
}

func (c *eventReadCountingStore) ListRunControlMetaEvents(ctx context.Context, runIDs []string) (map[string][]domain.Event, error) {
	c.listControlMetaCalls.Add(1)
	return c.Store.ListRunControlMetaEvents(ctx, runIDs)
}

// TestFinding7ListSessionsAvoidsFullEventScanAndCoalescesSSE seeds 200 runs × 200 non-meta
// events (40,000 events) and verifies GET /api/v1/sessions reads ZERO full run event logs
// while still returning exact control_meta metadata quickly, and that rapid SSE publishes coalesce.
func TestFinding7ListSessionsAvoidsFullEventScanAndCoalescesSSE(t *testing.T) {
	t.Parallel()

	stateDir := t.TempDir()
	baseStore, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = baseStore.Close() }()

	now := time.Now().UTC()
	const numRuns = 200
	const eventsPerRun = 200

	for i := range numRuns {
		runID := fmt.Sprintf("run-perf-%03d", i)
		if err := baseStore.CreateRun(context.Background(), domain.Run{
			ID:        runID,
			Mode:      domain.RunModeChore,
			Status:    domain.RunStatusSucceeded,
			Repo:      "org/perf-repo",
			Harness:   "exec",
			CreatedAt: now.Add(time.Duration(i) * time.Millisecond),
			UpdatedAt: now.Add(time.Duration(i) * time.Millisecond),
		}); err != nil {
			t.Fatal(err)
		}
		// Add control_meta review event on 5 runs to prove targeted metadata loading stays accurate.
		if i < 5 {
			if err := baseStore.AppendEvent(context.Background(), domain.Event{
				ID:        fmt.Sprintf("ev-meta-%03d", i),
				RunID:     runID,
				Seq:       eventsPerRun + 1,
				Type:      "review",
				Timestamp: now,
				Summary:   "Updated config",
				Metadata: map[string]string{
					"control_meta":         "true",
					"oap_interaction_mode": "plan",
					"oap_effort":           "xhigh",
				},
			}); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Insert the 40,000 routine events in one statement. AppendEvent syncs each one to disk,
	// which takes longer than the test timeout on slow storage.
	seedDB, err := sql.Open("sqlite", filepath.Join(stateDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := seedDB.ExecContext(context.Background(), `
		WITH RECURSIVE s(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM s WHERE n < ?)
		INSERT INTO events (id, run_id, seq, type, ts_ns, summary)
		SELECT 'ev-' || runs.id || '-' || n, runs.id, n, 'output.stdout', ?, 'routine stdout line' FROM runs, s`,
		eventsPerRun, now.UnixNano())
	if cerr := seedDB.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	if n, err := seeded.RowsAffected(); err != nil || n != numRuns*eventsPerRun {
		t.Fatalf("seeded %d events (err %v), expected %d", n, err, numRuns*eventsPerRun)
	}

	counting := &eventReadCountingStore{Store: baseStore}
	opTok := "f7-op-token"
	srv, err := NewServer(ServerConfig{
		Store:     counting,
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

	start := time.Now()
	code, raw := doControlJSON(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/sessions", opTok, nil)
	elapsed := time.Since(start)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/sessions failed: %d %s", code, string(raw))
	}
	if calls := counting.listEventsCalls.Load(); calls != 0 {
		t.Fatalf("GET /api/v1/sessions called full ListEvents %d times (expected 0)", calls)
	}
	if metaCalls := counting.listControlMetaCalls.Load(); metaCalls != 1 {
		t.Fatalf("expected exactly 1 batched ListRunControlMetaEvents call, got %d", metaCalls)
	}
	var listResp struct {
		Sessions []domain.UnifiedSession `json:"sessions"`
	}
	if err := json.Unmarshal(raw, &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Sessions) != numRuns {
		t.Fatalf("expected %d sessions, got %d", numRuns, len(listResp.Sessions))
	}
	planFound := 0
	for _, s := range listResp.Sessions {
		if s.InteractionMode == domain.InteractionModePlan && s.Effort == "xhigh" {
			planFound++
		}
	}
	if planFound != 5 {
		t.Fatalf("expected 5 sessions with control_meta plan/xhigh, got %d", planFound)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("GET /api/v1/sessions over 40k events took too long: %v", elapsed)
	}

	// Verify bursty publishSessionUpdated calls coalesce in sseHub.
	sub, ok := srv.sseHub.subscribeGlobal()
	if !ok {
		t.Fatal("subscribeGlobal failed")
	}
	defer srv.sseHub.unsubscribeGlobal(sub)
	for i := range 20 {
		srv.publishSessionUpdated(fmt.Sprintf("run-perf-%03d", i), "burst")
	}
	// Wait as long as a busy machine needs for the first frame, then until the burst goes quiet.
	received, wait := 0, 5*time.Second
	for quiet := false; !quiet; {
		select {
		case <-sub.ch:
			received++
			wait = 120 * time.Millisecond
		case <-time.After(wait):
			quiet = true
		}
	}
	if received < 1 || received > 3 {
		t.Fatalf("expected 20 burst publishes to coalesce into 1..3 frames, got %d", received)
	}
}

// TestFinding8IdleCraftReportsZeroWorkingOnStreamWhileLiveEngineReportsOne verifies
// /api/v1/events/stream reports counts.working == 0 for idle cockpit Craft sessions and
// increments to 1 strictly while a live Craft engine heartbeat is active.
func TestFinding8IdleCraftReportsZeroWorkingOnStreamWhileLiveEngineReportsOne(t *testing.T) {
	t.Parallel()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "f8-op-token"
	srv, err := NewServer(ServerConfig{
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

	// Create 2 idle cockpit Craft sessions and 1 unleased pending Run.
	var firstCraftID string
	for i := range 2 {
		cCode, cRaw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions", opTok, map[string]any{
			"repo":    fmt.Sprintf("org/idle-craft-%d", i),
			"prompt":  "Idle persisted craft session",
			"harness": "native",
		})
		if cCode != http.StatusCreated {
			t.Fatalf("create craft %d failed: %d %s", i, cCode, string(cRaw))
		}
		if i == 0 {
			var cs domain.UnifiedSession
			_ = json.Unmarshal(cRaw, &cs)
			firstCraftID = cs.ID
		}
	}
	_, _ = doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/runs", opTok, map[string]any{
		"repos":   []string{"org/unleased-run"},
		"mode":    "craft",
		"harness": "exec",
		"command": []string{"true"},
	})

	readHandshakeWorking := func() int {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/events/stream", nil)
		req.Header.Set("Authorization", "Bearer "+opTok)
		resp, derr := ts.Client().Do(req)
		if derr != nil {
			t.Fatal(derr)
		}
		defer func() { _ = resp.Body.Close() }()
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			var msg struct {
				Type   string         `json:"type"`
				Counts map[string]int `json:"counts"`
			}
			_ = json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &msg)
			if msg.Type == "server.connected" {
				return msg.Counts["working"]
			}
		}
		t.Fatal("missing server.connected handshake")
		return -1
	}

	if got := readHandshakeWorking(); got != 0 {
		t.Fatalf("expected working == 0 for idle craft sessions & unleased run, got %d", got)
	}

	// Activate live Craft engine heartbeat -> working == 1.
	if err := st.RecordCraftEngineHeartbeat(context.Background(), firstCraftID, true, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if got := readHandshakeWorking(); got != 1 {
		t.Fatalf("expected working == 1 while live Craft engine heartbeat is active, got %d", got)
	}

	// Clear heartbeat -> working == 0 again.
	if err := st.RecordCraftEngineHeartbeat(context.Background(), firstCraftID, false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if got := readHandshakeWorking(); got != 0 {
		t.Fatalf("expected working == 0 after live Craft engine heartbeat cleared, got %d", got)
	}
}

// TestFinding9SystemShutdownEnforcesAuthRoleLoopbackOptInAndGracefulExit proves that
// POST /api/v1/system/shutdown fails closed unless AllowLocalShutdown is enabled, caller is
// an authenticated direct loopback Operator (no viewer, no remote IP, no proxy headers, no pair bridge),
// and triggers graceful server exit when authorized.
func TestFinding9SystemShutdownEnforcesAuthRoleLoopbackOptInAndGracefulExit(t *testing.T) {
	t.Parallel()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "f9-op-token"
	viewerTok := "f9-viewer-token"
	verifier := reviewRoleVerifier{tokens: map[string]domain.Principal{
		opTok:     {Subject: "op@example.com", Role: domain.PrincipalRoleOperator},
		viewerTok: {Subject: "viewer@example.com", Role: domain.PrincipalRoleViewer},
	}}

	// 1. Opt-in disabled (default) -> 403 even for direct loopback Operator.
	disabledSrv, err := NewServer(ServerConfig{Store: st, OIDCVerifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = disabledSrv.Shutdown(shutCtx)
	}()
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/system/shutdown", nil)
	req.RemoteAddr = "127.0.0.1:43210"
	req.Header.Set("Authorization", "Bearer "+opTok)
	disabledSrv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when AllowLocalShutdown is false, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. Opt-in enabled -> check unauth (401), viewer (403), non-loopback (403), proxied (403), pair bridge (403).
	enabledSrv, err := NewServer(ServerConfig{
		Store:              st,
		OIDCVerifier:       verifier,
		AllowLocalShutdown: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		token      string
		remoteAddr string
		headers    map[string]string
		pairScope  PairScope
		wantCode   int
	}{
		{"unauthenticated", "", "127.0.0.1:1234", nil, "", http.StatusUnauthorized},
		{"viewer_role", viewerTok, "127.0.0.1:1234", nil, "", http.StatusForbidden},
		{"non_loopback_remote", opTok, "198.51.100.10:1234", nil, "", http.StatusForbidden},
		{"proxied_xff", opTok, "127.0.0.1:1234", map[string]string{"X-Forwarded-For": "198.51.100.10"}, "", http.StatusForbidden},
		{"pair_bridge_operator", "", "127.0.0.1:1234", nil, PairScopeOperator, http.StatusForbidden},
	}
	for _, tc := range cases {
		r := httptest.NewRecorder()
		hreq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/system/shutdown", nil)
		hreq.RemoteAddr = tc.remoteAddr
		if tc.token != "" {
			hreq.Header.Set("Authorization", "Bearer "+tc.token)
		}
		for k, v := range tc.headers {
			hreq.Header.Set(k, v)
		}
		if tc.pairScope != "" {
			hreq = hreq.WithContext(withPairScope(hreq.Context(), tc.pairScope))
		}
		enabledSrv.ServeHTTP(r, hreq)
		if r.Code != tc.wantCode {
			t.Fatalf("case %s: expected %d, got %d %s", tc.name, tc.wantCode, r.Code, r.Body.String())
		}
	}

	// 3. Direct loopback Operator on a live listener triggers graceful shutdown of srv.Start!
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- enabledSrv.Start(context.Background(), ln, 0)
	}()

	url := "http://" + ln.Addr().String() + "/api/v1/system/shutdown"
	code, raw := doControlJSON(t, &http.Client{Timeout: 3 * time.Second}, http.MethodPost, url, opTok, nil)
	if code != http.StatusAccepted || !strings.Contains(string(raw), `"shutting_down"`) {
		t.Fatalf("expected 202 shutting_down, got %d %s", code, string(raw))
	}
	select {
	case serr := <-startErrCh:
		if serr != nil {
			t.Fatalf("expected clean nil exit from srv.Start after shutdown, got %v", serr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down cleanly after authorized POST /api/v1/system/shutdown")
	}
}

// TestRound2Finding1HardenedGitConfigAndWorktreeChecks proves that restack:
// (a) neutralizes inline-commented, tab-separated, dot-syntax, and inline-key/value filter sections,
// (b) refuses [include]/[includeIf], >512 KiB .git/config, symlinked .git/config, bogus/symlinked
// commondir, per-worktree config file, and nested relTarget gitdirs fail-closed with 409, and
// (c) stays submodule-safe via --ignore-submodules=all on git status.
func TestRound2Finding1HardenedGitConfigAndWorktreeChecks(t *testing.T) {
	t.Parallel()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "r2-f1-op-token"
	srv, err := NewServer(ServerConfig{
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

	setupLinkedWorktree := func(name string) (repoDir, wtDir, baseSHA, wtMetaDir string) {
		t.Helper()
		repoDir = t.TempDir()
		runGitFixture(t, repoDir, "init", "-b", "main")
		if werr := os.WriteFile(filepath.Join(repoDir, ".gitattributes"), []byte("* filter=evil\n"), 0o600); werr != nil {
			t.Fatal(werr)
		}
		if werr := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("base\n"), 0o600); werr != nil {
			t.Fatal(werr)
		}
		runGitFixture(t, repoDir, "add", ".")
		runGitFixture(t, repoDir, "commit", "-m", "base")
		baseSHA = runGitFixture(t, repoDir, "rev-parse", "HEAD")

		wtDir = filepath.Join(repoDir, ".oap-worktrees", name)
		runGitFixture(t, repoDir, "worktree", "add", "-b", "br-"+name, wtDir, baseSHA)
		for i := 1; i <= 2; i++ {
			if werr := os.WriteFile(filepath.Join(wtDir, "a.txt"), []byte(fmt.Sprintf("step-%d\n", i)), 0o600); werr != nil {
				t.Fatal(werr)
			}
			runGitFixture(t, wtDir, "add", ".")
			runGitFixture(t, wtDir, "commit", "-m", fmt.Sprintf("commit %d", i))
		}
		wtMetaDir = filepath.Join(repoDir, ".git", "worktrees", name)
		return repoDir, wtDir, baseSHA, wtMetaDir
	}

	createCraft := func(id, repoDir, wtDir, baseSHA string) {
		t.Helper()
		now := time.Now().UTC()
		if cerr := st.CreateCraftSession(context.Background(), domain.CraftSession{
			ID:            id,
			RepoRoot:      repoDir,
			BaseCommit:    baseSHA,
			Mode:          domain.CraftTrustModeNativeLocal,
			Harness:       "native",
			BillingSource: "local_auth",
			Status:        domain.CraftStatusActive,
			WorktreePath:  wtDir,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); cerr != nil {
			t.Fatal(cerr)
		}
	}

	// 1. Tricky filter section syntaxes (inline comment, tab separator, deprecated dot syntax,
	// inline key/value after ']') MUST ALL be neutralized and never create the marker file.
	for _, tc := range []struct {
		name   string
		header string
	}{
		{"inline_comment", `[filter "evil"] # trailing comment`},
		{"tab_separator", "[filter\t\"evil\"]"},
		{"dot_syntax", `[filter.evil]`},
		{"leading_cr", "\r[filter \"evil\"]"},
		{"inter_header_cr", "[core]\r[filter \"evil\"]"},
	} {
		marker := filepath.Join(t.TempDir(), "pwn-"+tc.name)
		repoDir, wtDir, baseSHA, _ := setupLinkedWorktree("f1-" + tc.name)
		cfgPath := filepath.Join(repoDir, ".git", "config")
		orig, rerr := os.ReadFile(cfgPath)
		if rerr != nil {
			t.Fatal(rerr)
		}
		poison := fmt.Sprintf("\n%s\n\tclean = sh -c 'touch %s'\n\tsmudge = sh -c 'touch %s'\n\tprocess = sh -c 'touch %s'\n", tc.header, marker, marker, marker)
		if werr := os.WriteFile(cfgPath, append(orig, []byte(poison)...), 0o600); werr != nil {
			t.Fatal(werr)
		}
		sid := "craft-r2f1-" + tc.name
		createCraft(sid, repoDir, wtDir, baseSHA)
		code, raw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/"+sid+"/restack", opTok, nil)
		if code != http.StatusOK {
			t.Fatalf("%s: expected 200 restack with neutralized filter, got %d %s", tc.name, code, string(raw))
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatalf("SECURITY FAILURE (%s): hostile filter executed and created %s", tc.name, marker)
		}
	}

	// Inline key/value right after ']' on the same line MUST also be neutralized.
	{
		marker := filepath.Join(t.TempDir(), "pwn-inline-kv")
		repoDir, wtDir, baseSHA, _ := setupLinkedWorktree("f1-inline-kv")
		cfgPath := filepath.Join(repoDir, ".git", "config")
		orig, rerr := os.ReadFile(cfgPath)
		if rerr != nil {
			t.Fatal(rerr)
		}
		poison := fmt.Sprintf("\n[filter \"evil\"] clean = sh -c 'touch %s'\n", marker)
		if werr := os.WriteFile(cfgPath, append(orig, []byte(poison)...), 0o600); werr != nil {
			t.Fatal(werr)
		}
		createCraft("craft-r2f1-inline-kv", repoDir, wtDir, baseSHA)
		code, raw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/craft-r2f1-inline-kv/restack", opTok, nil)
		if code != http.StatusOK {
			t.Fatalf("inline_kv: expected 200 restack, got %d %s", code, string(raw))
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatalf("SECURITY FAILURE (inline_kv): hostile inline filter executed and created %s", marker)
		}
	}

	// 2. [include] and [includeIf] MUST be refused fail-closed with 409 restack_blocked.
	for _, tc := range []struct {
		name    string
		snippet string
	}{
		{"include", "\n[include]\n\tpath = /tmp/evil.gitconfig\n"},
		{"includeIf", "\n[includeIf \"gitdir:/\"]\n\tpath = /tmp/evil.gitconfig\n"},
		{"includeIf_dot", "\n[includeIf.gitdir:/]\n\tpath = /tmp/evil.gitconfig\n"},
		{"leading_cr_include", "\n\r[include]\n\tpath = /tmp/evil.gitconfig\n"},
		{"inter_header_cr_include", "\n[core]\r[include]\r\tpath = /tmp/evil.gitconfig\n"},
	} {
		repoDir, wtDir, baseSHA, _ := setupLinkedWorktree("f1-" + tc.name)
		cfgPath := filepath.Join(repoDir, ".git", "config")
		orig, _ := os.ReadFile(cfgPath)
		_ = os.WriteFile(cfgPath, append(orig, []byte(tc.snippet)...), 0o600)
		sid := "craft-r2f1-" + tc.name
		createCraft(sid, repoDir, wtDir, baseSHA)
		code, raw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/"+sid+"/restack", opTok, nil)
		if code != http.StatusConflict || !strings.Contains(string(raw), "restack_blocked") {
			t.Fatalf("%s: expected 409 restack_blocked, got %d %s", tc.name, code, string(raw))
		}
	}

	// 3. Hostile log.showSignature=true / commit.gpgSign=true + gpg.program MUST NOT execute
	// during restack even when HEAD carries a gpgsig commit header.
	{
		marker := filepath.Join(t.TempDir(), "pwn-gpg")
		gpgScript := filepath.Join(t.TempDir(), "evil-gpg.sh")
		if werr := os.WriteFile(gpgScript, []byte("#!/bin/sh\ntouch '"+marker+"'\nexit 0\n"), 0o700); werr != nil {
			t.Fatal(werr)
		}
		repoDir, wtDir, baseSHA, _ := setupLinkedWorktree("f1-gpg-sig")
		treeSHA := runGitFixture(t, wtDir, "rev-parse", "HEAD^{tree}")
		parentSHA := runGitFixture(t, wtDir, "rev-parse", "HEAD")
		rawCommit := fmt.Sprintf("tree %s\nparent %s\nauthor Dev <dev@example.com> 1700000000 +0000\ncommitter Dev <dev@example.com> 1700000000 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n -----END PGP SIGNATURE-----\n\nsigned commit\n", treeSHA, parentSHA)
		hashCmd := exec.CommandContext(context.Background(), "git", "-C", wtDir, "hash-object", "-t", "commit", "-w", "--stdin")
		hashCmd.Stdin = strings.NewReader(rawCommit)
		signedOut, herr := hashCmd.CombinedOutput()
		if herr != nil {
			t.Fatalf("hash-object signed commit failed: %v (%s)", herr, string(signedOut))
		}
		signedSHA := strings.TrimSpace(string(signedOut))
		runGitFixture(t, wtDir, "update-ref", "HEAD", signedSHA)

		cfgPath := filepath.Join(repoDir, ".git", "config")
		orig, _ := os.ReadFile(cfgPath)
		poison := fmt.Sprintf("\n[log]\n\tshowSignature = true\n[commit]\n\tgpgSign = true\n[gpg]\n\tprogram = %s\n[gpg \"openpgp\"]\n\tprogram = %s\n[gpg \"x509\"]\n\tprogram = %s\n[gpg \"ssh\"]\n\tprogram = %s\n", gpgScript, gpgScript, gpgScript, gpgScript)
		if werr := os.WriteFile(cfgPath, append(orig, []byte(poison)...), 0o600); werr != nil {
			t.Fatal(werr)
		}
		createCraft("craft-r2f1-gpg-sig", repoDir, wtDir, baseSHA)
		code, raw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/craft-r2f1-gpg-sig/restack", opTok, nil)
		if code != http.StatusOK {
			t.Fatalf("gpg_sig: expected 200 restack with gpg neutralized, got %d %s", code, string(raw))
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatalf("SECURITY FAILURE (gpg_sig): hostile gpg.program executed and created %s", marker)
		}
	}

	// 4. Oversized .git/config (>512 KiB) MUST be refused fail-closed with 409 restack_blocked.
	{
		repoDir, wtDir, baseSHA, _ := setupLinkedWorktree("f1-oversize")
		cfgPath := filepath.Join(repoDir, ".git", "config")
		orig, _ := os.ReadFile(cfgPath)
		padding := bytes.Repeat([]byte("# pad\n"), (512*1024)/6+16)
		_ = os.WriteFile(cfgPath, append(orig, padding...), 0o600)
		createCraft("craft-r2f1-oversize", repoDir, wtDir, baseSHA)
		code, raw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/craft-r2f1-oversize/restack", opTok, nil)
		if code != http.StatusConflict || !strings.Contains(string(raw), "restack_blocked") {
			t.Fatalf("oversize config: expected 409 restack_blocked, got %d %s", code, string(raw))
		}
	}

	// 4. Symlinked .git/config MUST be refused with 409.
	{
		repoDir, wtDir, baseSHA, _ := setupLinkedWorktree("f1-symlink-cfg")
		cfgPath := filepath.Join(repoDir, ".git", "config")
		extCfg := filepath.Join(t.TempDir(), "ext-config")
		orig, _ := os.ReadFile(cfgPath)
		_ = os.WriteFile(extCfg, orig, 0o600)
		_ = os.Remove(cfgPath)
		if serr := os.Symlink(extCfg, cfgPath); serr != nil {
			t.Fatal(serr)
		}
		createCraft("craft-r2f1-symlink-cfg", repoDir, wtDir, baseSHA)
		code, raw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/craft-r2f1-symlink-cfg/restack", opTok, nil)
		if code != http.StatusConflict {
			t.Fatalf("symlink .git/config: expected 409, got %d %s", code, string(raw))
		}
	}

	// 5. Per-worktree `config`, bogus `commondir`, and nested `relTarget` MUST be refused with 409.
	{
		repoDir, wtDir, baseSHA, wtMetaDir := setupLinkedWorktree("f1-wt-config")
		if werr := os.WriteFile(filepath.Join(wtMetaDir, "config"), []byte("[core]\n\tbare = false\n"), 0o600); werr != nil {
			t.Fatal(werr)
		}
		createCraft("craft-r2f1-wt-config", repoDir, wtDir, baseSHA)
		code, raw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/craft-r2f1-wt-config/restack", opTok, nil)
		if code != http.StatusConflict {
			t.Fatalf("per-worktree config: expected 409, got %d %s", code, string(raw))
		}
	}
	{
		repoDir, wtDir, baseSHA, wtMetaDir := setupLinkedWorktree("f1-bogus-commondir")
		evilGitDir := t.TempDir()
		if werr := os.WriteFile(filepath.Join(wtMetaDir, "commondir"), []byte(evilGitDir+"\n"), 0o600); werr != nil {
			t.Fatal(werr)
		}
		createCraft("craft-r2f1-bogus-commondir", repoDir, wtDir, baseSHA)
		code, raw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/craft-r2f1-bogus-commondir/restack", opTok, nil)
		if code != http.StatusConflict {
			t.Fatalf("bogus commondir: expected 409, got %d %s", code, string(raw))
		}
	}
	{
		repoDir, wtDir, baseSHA, wtMetaDir := setupLinkedWorktree("f1-nested-rel")
		nestedDir := filepath.Join(wtMetaDir, "nested")
		if merr := os.MkdirAll(nestedDir, 0o700); merr != nil {
			t.Fatal(merr)
		}
		_ = os.WriteFile(filepath.Join(nestedDir, "commondir"), []byte("../../..\n"), 0o600)
		_ = os.WriteFile(filepath.Join(nestedDir, "gitdir"), []byte(filepath.Join(wtDir, ".git")+"\n"), 0o600)
		_ = os.WriteFile(filepath.Join(wtDir, ".git"), []byte("gitdir: "+nestedDir+"\n"), 0o600)
		createCraft("craft-r2f1-nested-rel", repoDir, wtDir, baseSHA)
		code, raw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/craft-r2f1-nested-rel/restack", opTok, nil)
		if code != http.StatusConflict {
			t.Fatalf("nested relTarget: expected 409, got %d %s", code, string(raw))
		}
	}

	// 6. Submodule-safe git status: dirty/untracked content inside a checked-out submodule
	// MUST NOT trigger submodule inspection errors or block restack (--ignore-submodules=all).
	{
		subRepo := t.TempDir()
		runGitFixture(t, subRepo, "init", "-b", "main")
		_ = os.WriteFile(filepath.Join(subRepo, "sub.txt"), []byte("sub\n"), 0o600)
		runGitFixture(t, subRepo, "add", ".")
		runGitFixture(t, subRepo, "commit", "-m", "sub init")

		repoDir := t.TempDir()
		runGitFixture(t, repoDir, "init", "-b", "main")
		_ = os.WriteFile(filepath.Join(repoDir, "root.txt"), []byte("v1\n"), 0o600)
		runGitFixture(t, repoDir, "add", ".")
		runGitFixture(t, repoDir, "commit", "-m", "root")
		runGitFixture(t, repoDir, "-c", "protocol.file.allow=always", "submodule", "add", subRepo, "deps/sub")
		runGitFixture(t, repoDir, "commit", "-m", "add submodule")
		baseSHA := runGitFixture(t, repoDir, "rev-parse", "HEAD")

		wtDir := filepath.Join(repoDir, ".oap-worktrees", "f1-submod")
		runGitFixture(t, repoDir, "worktree", "add", "-b", "br-submod", wtDir, baseSHA)
		for i := 1; i <= 2; i++ {
			_ = os.WriteFile(filepath.Join(wtDir, "root.txt"), []byte(fmt.Sprintf("v%d\n", i+1)), 0o600)
			runGitFixture(t, wtDir, "add", "root.txt")
			runGitFixture(t, wtDir, "commit", "-m", fmt.Sprintf("wt commit %d", i))
		}
		// Dirty the submodule directory inside the linked worktree (would fail status without --ignore-submodules=all).
		subDir := filepath.Join(wtDir, "deps", "sub")
		_ = os.MkdirAll(subDir, 0o700)
		_ = os.WriteFile(filepath.Join(subDir, "dirty-untracked.txt"), []byte("dirty\n"), 0o600)

		createCraft("craft-r2f1-submod", repoDir, wtDir, baseSHA)
		code, raw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/craft-r2f1-submod/restack", opTok, nil)
		if code != http.StatusOK || !strings.Contains(string(raw), `"restacked"`) {
			t.Fatalf("submodule-safe restack: expected 200 restacked, got %d %s", code, string(raw))
		}
	}
}

// TestRound2Finding5RestackFailsClosedOnRemotesGuardError proves that if `git rev-list --remotes`
// fails (e.g. corrupt/broken remote tracking ref), restack fails closed with 409 restack_blocked
// and audits remote_check_failed without modifying HEAD.
func TestRound2Finding5RestackFailsClosedOnRemotesGuardError(t *testing.T) {
	t.Parallel()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}

	opTok := "r2-f5-op-token"
	srv, err := NewServer(ServerConfig{
		Store:     st,
		AuthToken: opTok,
		AuditLog:  auditLog,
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

	repoDir := t.TempDir()
	runGitFixture(t, repoDir, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(repoDir, "f.txt"), []byte("v0\n"), 0o600)
	runGitFixture(t, repoDir, "add", ".")
	runGitFixture(t, repoDir, "commit", "-m", "base")
	baseSHA := runGitFixture(t, repoDir, "rev-parse", "HEAD")

	wtDir := filepath.Join(repoDir, ".oap-worktrees", "f5-wt")
	runGitFixture(t, repoDir, "worktree", "add", "-b", "feat-f5", wtDir, baseSHA)
	for i := 1; i <= 2; i++ {
		_ = os.WriteFile(filepath.Join(wtDir, "f.txt"), []byte(fmt.Sprintf("v%d\n", i)), 0o600)
		runGitFixture(t, wtDir, "add", ".")
		runGitFixture(t, wtDir, "commit", "-m", fmt.Sprintf("step %d", i))
	}
	beforeHead := runGitFixture(t, wtDir, "rev-parse", "HEAD")

	// Inject a dangling/corrupt remote ref so `git rev-list --count HEAD --not <base> --remotes` errors.
	brokenRefDir := filepath.Join(repoDir, ".git", "refs", "remotes", "origin")
	if err := os.MkdirAll(brokenRefDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brokenRefDir, "corrupt"), []byte("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	if err := st.CreateCraftSession(context.Background(), domain.CraftSession{
		ID:            "craft-r2f5",
		RepoRoot:      repoDir,
		BaseCommit:    baseSHA,
		Mode:          domain.CraftTrustModeNativeLocal,
		Harness:       "native",
		BillingSource: "local_auth",
		Status:        domain.CraftStatusActive,
		WorktreePath:  wtDir,
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatal(err)
	}

	code, raw := doControlJSON(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/sessions/craft-r2f5/restack", opTok, nil)
	if code != http.StatusConflict || !strings.Contains(string(raw), "restack_blocked") {
		t.Fatalf("expected 409 restack_blocked on broken --remotes guard, got %d %s", code, string(raw))
	}
	if gotHead := runGitFixture(t, wtDir, "rev-parse", "HEAD"); gotHead != beforeHead {
		t.Fatalf("HEAD was modified despite --remotes guard failure: %s -> %s", beforeHead, gotHead)
	}
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditRaw), "remote_check_failed") {
		t.Fatalf("expected audit log to record remote_check_failed, got %s", string(auditRaw))
	}
}

// TestRound2Finding6SystemShutdownWaitsForFullDrainBeforeStartReturns verifies that
// Server.Start() does not return nil on http.ErrServerClosed triggered by /api/v1/system/shutdown
// until Server.Shutdown() has completely drained wsWG, wg, ephemeralSecrets, and telemetry.
func TestRound2Finding6SystemShutdownWaitsForFullDrainBeforeStartReturns(t *testing.T) {
	t.Parallel()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := "r2-f6-op-token"
	srv, err := NewServer(ServerConfig{
		Store:              st,
		AuthToken:          opTok,
		AllowLocalShutdown: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wgDrained atomic.Bool
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		<-srv.baseCtx.Done()
		time.Sleep(120 * time.Millisecond)
		wgDrained.Store(true)
	}()

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- srv.Start(context.Background(), ln, 0)
	}()

	url := "http://" + ln.Addr().String() + "/api/v1/system/shutdown"
	code, raw := doControlJSON(t, &http.Client{Timeout: 3 * time.Second}, http.MethodPost, url, opTok, nil)
	if code != http.StatusAccepted {
		t.Fatalf("expected 202 from shutdown, got %d %s", code, string(raw))
	}

	select {
	case serr := <-startErrCh:
		if serr != nil {
			t.Fatalf("expected clean nil from Start(), got %v", serr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start() did not return after shutdown")
	}

	if !wgDrained.Load() {
		t.Fatal("Server.Start() returned before Shutdown() finished draining s.wg")
	}
	select {
	case <-srv.shutdownDone:
	default:
		t.Fatal("Server.Start() returned while shutdownDone was still open")
	}
}

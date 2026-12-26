package control_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestHumanPromptsLifecycleSSEBroadcastAndSmartSnooze(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	const opTok = "oap-test-human-prompt-op-token"
	srv, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: opTok})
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
	// Seed a no-op completed cron run and snooze it with snooze_mode=until_needed.
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-cron-noop", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/cron-repo", Harness: "native", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	// Seed a run with a pre-existing non-empty diff and a pre-existing failed run.
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-cron-diff", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "org/cron-repo", Harness: "native", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-cron-diff", []byte("diff --git a/a.go b/a.go\n+ok\n")); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-cron-failed", Mode: domain.RunModeChore, Status: domain.RunStatusFailed, ExitCode: 1,
		Repo: "org/cron-repo", Harness: "native", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	// Seed a craft session with a pre-existing passing diff checkpoint.
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-old-diff", RepoRoot: t.TempDir(), BaseCommit: "abc123", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		Status: domain.CraftStatusCompleted, CreatedAt: now.Add(-48 * time.Hour), UpdatedAt: now.Add(-48 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-old-1", SessionID: "craft-old-diff", Kind: domain.CraftEntryUser,
		PayloadJSON: `{"text":"initial"}`, CreatedAt: now.Add(-48 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCraftCheckpoint(ctx, domain.CraftCheckpoint{
		ID: "cp-old-1", SessionID: "craft-old-diff", EntryID: "ent-old-1", BaseCommit: "abc123", DiffSHA256: "deadbeef", DiffBytes: 120,
		VerifyStatus: domain.CraftVerifyPassed, CreatedAt: now.Add(-48 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	// Seed a running run that will transition to failed AFTER being snoozed.
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-become-failed", Mode: domain.RunModeChore, Status: domain.RunStatusRunning,
		Repo: "org/cron-repo", Harness: "native", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	doJSON := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+opTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// Snooze all sessions with snooze_mode: "until_needed". Pre-existing diffs/failures MUST stay snoozed!
	code, noopTriage := doJSON(http.MethodPost, "/api/v1/sessions/run-cron-noop/triage", map[string]any{"snooze_mode": "until_needed"})
	if code != http.StatusOK || noopTriage["triage_bucket"] != "snoozed" || noopTriage["snooze_until"] != "until_needed" {
		t.Fatalf("expected no-op cron run to remain snoozed, got code=%d body=%+v", code, noopTriage)
	}
	code, diffTriage := doJSON(http.MethodPost, "/api/v1/sessions/run-cron-diff/triage", map[string]any{"snooze_mode": "until_needed"})
	if code != http.StatusOK || diffTriage["triage_bucket"] != "snoozed" || diffTriage["snooze_until"] != "until_needed" {
		t.Fatalf("expected run with pre-existing diff to stay snoozed until newer activity, got code=%d body=%+v", code, diffTriage)
	}
	code, failedTriage := doJSON(http.MethodPost, "/api/v1/sessions/run-cron-failed/triage", map[string]any{"snooze_mode": "until_needed"})
	if code != http.StatusOK || failedTriage["triage_bucket"] != "snoozed" || failedTriage["snooze_until"] != "until_needed" {
		t.Fatalf("expected already-failed run to stay snoozed until newer activity, got code=%d body=%+v", code, failedTriage)
	}
	code, craftTriage := doJSON(http.MethodPost, "/api/v1/sessions/craft-old-diff/triage", map[string]any{"snooze_mode": "until_needed"})
	if code != http.StatusOK || craftTriage["triage_bucket"] != "snoozed" || craftTriage["snooze_until"] != "until_needed" {
		t.Fatalf("expected craft session with 48h-old diff to stay snoozed until newer activity, got code=%d body=%+v", code, craftTriage)
	}

	// Saving a NEW diff after snooze MUST wake run-cron-diff out of snoozed!
	if err := st.SaveDiff(ctx, "run-cron-diff", []byte("diff --git a/a.go b/a.go\n+after-snooze\n")); err != nil {
		t.Fatal(err)
	}
	code, diffAfter := doJSON(http.MethodGet, "/api/v1/sessions/run-cron-diff", nil)
	diffSess, _ := diffAfter["session"].(map[string]any)
	if code != http.StatusOK || diffSess["triage_bucket"] == "snoozed" {
		t.Fatalf("expected new post-snooze diff to wake run-cron-diff, got code=%d sess=%+v", code, diffSess)
	}

	// Creating a NEW craft checkpoint with diff/failed verify after snooze MUST wake craft-old-diff!
	postTime := time.Now().UTC().Add(time.Second)
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-new-2", SessionID: "craft-old-diff", Kind: domain.CraftEntryUser,
		PayloadJSON: `{"text":"follow-up"}`, CreatedAt: postTime,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCraftCheckpoint(ctx, domain.CraftCheckpoint{
		ID: "cp-new-2", SessionID: "craft-old-diff", EntryID: "ent-new-2", BaseCommit: "abc123", DiffSHA256: "cafebabe", DiffBytes: 64,
		VerifyStatus: domain.CraftVerifyPassed, CreatedAt: postTime,
	}); err != nil {
		t.Fatal(err)
	}
	code, craftAfter := doJSON(http.MethodGet, "/api/v1/sessions/craft-old-diff", nil)
	craftSess, _ := craftAfter["session"].(map[string]any)
	if code != http.StatusOK || craftSess["triage_bucket"] == "snoozed" {
		t.Fatalf("expected new post-snooze checkpoint to wake craft-old-diff, got code=%d sess=%+v", code, craftSess)
	}

	// Snooze a running run and then transition it to failed after snooze -> MUST wake!
	code, runSnoozed := doJSON(http.MethodPost, "/api/v1/sessions/run-become-failed/triage", map[string]any{"snooze_mode": "until_needed"})
	if code != http.StatusOK || runSnoozed["triage_bucket"] != "snoozed" {
		t.Fatalf("expected running run to stay snoozed initially, got code=%d body=%+v", code, runSnoozed)
	}
	if err := st.UpdateRun(ctx, domain.Run{
		ID: "run-become-failed", Mode: domain.RunModeChore, Status: domain.RunStatusFailed, ExitCode: 2,
		Repo: "org/cron-repo", Harness: "native", CreatedAt: now, UpdatedAt: time.Now().UTC().Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	code, failedAfter := doJSON(http.MethodGet, "/api/v1/sessions/run-become-failed", nil)
	failedSess, _ := failedAfter["session"].(map[string]any)
	if code != http.StatusOK || failedSess["triage_bucket"] == "snoozed" {
		t.Fatalf("expected post-snooze failure transition to wake run-become-failed, got code=%d sess=%+v", code, failedSess)
	}

	// Subscribe to global SSE stream to verify serverRequest/resolved broadcast across clients.
	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/events/stream", nil)
	sseReq.Header.Set("Authorization", "Bearer "+opTok)
	sseResp, err := ts.Client().Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	sseCh := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data: ") {
				sseCh <- strings.TrimPrefix(line, "data: ")
			}
		}
	}()

	// Wait for connected event.
	select {
	case <-sseCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for global SSE connect")
	}

	// Creating a HumanPromptRequest on the snoozed run MUST wake it into needs_approval!
	code, created := doJSON(http.MethodPost, "/api/v1/sessions/run-cron-noop/prompts", map[string]any{
		"kind":        "ask_user_choice",
		"title":       "Approve DB schema change?",
		"allow_other": true,
		"options": []map[string]any{
			{"id": "yes", "label": "Approve migration"},
			{"id": "no", "label": "Hold"},
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("expected 201 creating human prompt, got %d body=%+v", code, created)
	}
	promptID, _ := created["id"].(string)

	// Verify session woke up into needs_approval and lists the prompt.
	code, detail := doJSON(http.MethodGet, "/api/v1/sessions/run-cron-noop", nil)
	if code != http.StatusOK {
		t.Fatalf("GET session failed: %d", code)
	}
	sessObj, _ := detail["session"].(map[string]any)
	if sessObj["triage_bucket"] != "needs_approval" {
		t.Fatalf("expected pending prompt to wake snoozed session into needs_approval, got %+v", sessObj)
	}

	// Respond to prompt -> broadcasts serverRequest/resolved with request_kind=human_prompt!
	code, resolved := doJSON(http.MethodPost, "/api/v1/sessions/run-cron-noop/prompts/"+promptID+"/respond", map[string]any{
		"selected": []string{"yes"},
	})
	if code != http.StatusOK || resolved["status"] != "resolved" {
		t.Fatalf("expected 200 resolved prompt, got code=%d body=%+v", code, resolved)
	}

	sawResolved := false
	deadline := time.After(3 * time.Second)
	for !sawResolved {
		select {
		case msg := <-sseCh:
			if strings.Contains(msg, `"serverRequest/resolved"`) && strings.Contains(msg, `"human_prompt"`) && strings.Contains(msg, promptID) {
				sawResolved = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for serverRequest/resolved SSE broadcast for human_prompt")
		}
	}
}

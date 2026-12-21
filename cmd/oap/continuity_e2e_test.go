package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestCLIContinuityRunsShowLogsAndSteer(t *testing.T) {
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ts := time.Date(2026, 12, 21, 14, 0, 0, 0, time.UTC)

	// Pending spawned child run with unassigned worker and pending spawn gate.
	if err := st.CreateRun(ctx, domain.Run{
		ID:          "run-child-1",
		ParentRunID: "run-parent-1",
		Depth:       1,
		Mode:        domain.RunModeCraft,
		Status:      domain.RunStatusPending,
		Repo:        "org/repo",
		Harness:     "exec",
		CreatedAt:   ts,
		UpdatedAt:   ts,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGate(ctx, domain.Gate{
		ID:        "gate-spawn-1",
		RunID:     "run-child-1",
		Kind:      domain.GateKindAccountability,
		Decision:  domain.GateDecisionPending,
		Assignee:  "matt",
		Reason:    "approve spawned child execution",
		Metadata:  map[string]string{"action": "spawn", "child_run_id": "run-child-1"},
		CreatedAt: ts,
	}); err != nil {
		t.Fatal(err)
	}

	// Worker-executed succeeded run with verify.finished exit_code=0 and diff.
	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-parent-1",
		WorkerID:  "worker-fedora-01",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusRunning,
		Repo:      "org/repo",
		Harness:   "exec",
		CreatedAt: ts,
		UpdatedAt: ts,
	}); err != nil {
		t.Fatal(err)
	}
	for _, ev := range []domain.Event{
		{ID: "ev-1", RunID: "run-parent-1", Seq: 1, Type: "output.stdout", Timestamp: ts, Summary: "first"},
		{ID: "ev-2", RunID: "run-parent-1", Seq: 2, Type: "output.stdout", Timestamp: ts.Add(time.Second), Summary: "second"},
		{ID: "ev-3", RunID: "run-parent-1", Seq: 3, Type: "verify.finished", Timestamp: ts.Add(2 * time.Second), Summary: "verify exited with code 0", Metadata: map[string]string{"exit_code": "0"}},
	} {
		if err := st.AppendEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveDiff(ctx, "run-parent-1", []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n")); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateRun(ctx, domain.Run{
		ID:        "run-parent-1",
		WorkerID:  "worker-fedora-01",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusSucceeded,
		Repo:      "org/repo",
		Harness:   "exec",
		ExitCode:  0,
		CreatedAt: ts,
		UpdatedAt: ts.Add(3 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}

	// Blocked run with zero events.
	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-blocked-empty",
		Mode:      domain.RunModeChore,
		Status:    domain.RunStatusBlocked,
		Repo:      "org/repo",
		Harness:   "exec",
		Runner:    "docker",
		Summary:   "policy rejected .mcp.json",
		CreatedAt: ts,
		UpdatedAt: ts,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. oap runs table shows WORKER, '-' for empty RUNNER, and '-' for pending EXIT.
	var out, errOut bytes.Buffer
	if code := run([]string{"runs", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("oap runs failed (%d): %s", code, errOut.String())
	}
	runsText := out.String()
	if !strings.Contains(runsText, "WORKER") || !strings.Contains(runsText, "worker-fedora-01") {
		t.Fatalf("expected WORKER column and worker-fedora-01 in oap runs:\n%s", runsText)
	}
	for _, line := range strings.Split(runsText, "\n") {
		if strings.HasPrefix(line, "run-child-1") {
			fields := strings.Fields(line)
			// RUN_ID MODE STATUS WORKER RUNNER HARNESS EXIT CREATED
			if len(fields) < 7 || fields[3] != "-" || fields[4] != "-" || fields[6] != "-" {
				t.Fatalf("unexpected pending run columns: %q", line)
			}
		}
	}

	// 2. oap logs --after-seq emits only events strictly after cursor.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"logs", "--state-dir", stateDir, "--after-seq", "1", "run-parent-1"}, &out, &errOut); code != 0 {
		t.Fatalf("oap logs --after-seq failed (%d): %s", code, errOut.String())
	}
	if strings.Contains(out.String(), "[1]") || !strings.Contains(out.String(), "[2]") || !strings.Contains(out.String(), "[3]") {
		t.Fatalf("unexpected logs --after-seq output:\n%s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"logs", "--state-dir", stateDir, "--after-seq", "-1", "run-parent-1"}, &out, &errOut); code == 0 {
		t.Fatal("expected negative --after-seq to fail")
	}

	// 3. oap logs -f prints a concise status line on empty blocked runs in human mode.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"logs", "--state-dir", stateDir, "-f", "run-blocked-empty"}, &out, &errOut); code != 0 {
		t.Fatalf("oap logs -f blocked failed (%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "status=blocked") || !strings.Contains(out.String(), "policy rejected .mcp.json") {
		t.Fatalf("expected human blocked notice from logs -f, got %q", out.String())
	}

	// 4. Local oap show handles pending spawn gate, worker/verify evidence, and blocked runs.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"show", "--state-dir", stateDir, "run-child-1"}, &out, &errOut); code != 0 {
		t.Fatalf("oap show child failed (%d): %s", code, errOut.String())
	}
	for _, want := range []string{"Worker        unassigned", "Exit          -", "Approve child execution", "oap gate approve gate-spawn-1 --state-dir " + stateDir, "oap gate reject  gate-spawn-1 --state-dir " + stateDir} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("oap show child missing %q:\n%s", want, out.String())
		}
	}

	// Older pending gate beyond 50 newer resolved gates must still appear in local oap show.
	for i := 0; i < 55; i++ {
		gid := "gate-resolved-" + strconv.Itoa(i)
		if err := st.CreateGate(ctx, domain.Gate{
			ID:        gid,
			RunID:     "run-child-1",
			Kind:      domain.GateKindTaste,
			Decision:  domain.GateDecisionPending,
			Assignee:  "matt",
			Reason:    "resolved filler gate",
			CreatedAt: ts.Add(time.Duration(i+1) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ResolveGate(ctx, gid, domain.GateDecisionApproved, "matt", "ok", ts.Add(time.Duration(i+1)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "show", "--state-dir", stateDir, "run-child-1"}, &out, &errOut); code != 0 {
		t.Fatalf("oap show child with >50 gates failed (%d): %s", code, errOut.String())
	}
	var childInfo runShowInfo
	if err := json.Unmarshal(out.Bytes(), &childInfo); err != nil {
		t.Fatal(err)
	}
	if len(childInfo.PendingGates) != 1 || childInfo.PendingGates[0].ID != "gate-spawn-1" {
		t.Fatalf("expected older pending gate-spawn-1 to survive >50 resolved gates, got %+v", childInfo.PendingGates)
	}

	// Verification status must stop at the latest verify.started (not inherit older passed),
	// and terminal runs with no verify events report unknown rather than not_configured.
	incompleteStatus := deriveVerificationStatus(
		domain.Run{ID: "r1", Status: domain.RunStatusFailed},
		[]domain.Event{
			{Seq: 1, Type: "verify.finished", Metadata: map[string]string{"exit_code": "0"}},
			{Seq: 2, Type: "verify.started"},
		},
	)
	if incompleteStatus != "incomplete" {
		t.Fatalf("expected incomplete after newer verify.started, got %q", incompleteStatus)
	}
	unknownStatus := deriveVerificationStatus(
		domain.Run{ID: "r2", Status: domain.RunStatusFailed},
		[]domain.Event{{Seq: 1, Type: "output.stdout", Summary: "boom"}},
	)
	if unknownStatus != "unknown" {
		t.Fatalf("expected unknown for terminal run with no verify events, got %q", unknownStatus)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "show", "--state-dir", stateDir, "run-blocked-empty"}, &out, &errOut); code != 0 {
		t.Fatalf("oap show blocked --json failed (%d): %s", code, errOut.String())
	}
	var blockedInfo runShowInfo
	if err := json.Unmarshal(out.Bytes(), &blockedInfo); err != nil {
		t.Fatal(err)
	}
	if blockedInfo.ChangesStatus != "blocked" || blockedInfo.VerificationStatus != "blocked" {
		t.Fatalf("unexpected blocked runShowInfo: %+v", blockedInfo)
	}

	// 5. Remote oap show + positional oap steer <run-id> <message>.
	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-live-steer",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusRunning,
		Repo:      "org/repo",
		Harness:   "exec",
		CreatedAt: ts,
		UpdatedAt: ts,
	}); err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const apiTok = "oap-continuity-api-token"
	const workerTok = "oap-continuity-worker-token"
	t.Setenv("OAP_CONT_API_TOK", apiTok)
	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       apiTok,
		WorkerAuthToken: workerTok,
	})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(ctx)
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Start(srvCtx, ln, 0)
	}()
	defer func() {
		srvCancel()
		if serr := <-srvDone; serr != nil {
			t.Errorf("server exit error: %v", serr)
		}
		_ = st.Close()
	}()
	serverURL := "http://" + ln.Addr().String()

	out.Reset()
	errOut.Reset()
	if code := run([]string{"show", "--server", serverURL, "--token-env", "OAP_CONT_API_TOK", "run-parent-1"}, &out, &errOut); code != 0 {
		t.Fatalf("remote oap show failed (%d): %s", code, errOut.String())
	}
	for _, want := range []string{"worker-fedora-01", "Latest seq    3", "Verification  passed", "Viewer URL    " + serverURL + "/runs/run-parent-1#seq=3"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("remote oap show missing %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"steer", "--server", serverURL, "--token-env", "OAP_CONT_API_TOK", "run-live-steer", "check edge cases"}, &out, &errOut); code != 0 {
		t.Fatalf("positional oap steer failed (%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "steer accepted for run run-live-steer") || !strings.Contains(out.String(), "steer.delivered") {
		t.Fatalf("unexpected steer output: %q", out.String())
	}
	if code := run([]string{"steer", "--server", serverURL, "--token-env", "OAP_CONT_API_TOK", "../bad", "msg"}, &out, &errOut); code == 0 {
		t.Fatal("expected invalid positional run id to fail")
	}
	for _, badArgs := range [][]string{
		{"steer", "--server", serverURL, "--token-env", "OAP_CONT_API_TOK", "--run", "run-live-steer", "msg1", "msg2"},
		{"steer", "--server", serverURL, "--token-env", "OAP_CONT_API_TOK", "--run", "run-live-steer", "--message", "msg1", "extra"},
		{"steer", "--server", serverURL, "--token-env", "OAP_CONT_API_TOK", "--message", "msg1"},
		{"steer", "--server", serverURL, "--token-env", "OAP_CONT_API_TOK", "run-live-steer"},
	} {
		if code := run(badArgs, &out, &errOut); code == 0 {
			t.Fatalf("expected ambiguous/surplus steer args %v to fail", badArgs)
		}
	}

	// Remote oap show handles a run transitioning to blocked between GET /runs/{id} and GET /diff (HTTP 403 path_denied).
	raceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/runs/run-race-blocked":
			_ = json.NewEncoder(w).Encode(domain.Run{
				ID:        "run-race-blocked",
				Mode:      domain.RunModeCraft,
				Status:    domain.RunStatusRunning,
				Repo:      "org/repo",
				Harness:   "exec",
				CreatedAt: ts,
				UpdatedAt: ts,
			})
		case "/api/v1/runs/run-race-blocked/events":
			_ = json.NewEncoder(w).Encode([]domain.Event{})
		case "/api/v1/runs/run-race-blocked/diff":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "path_denied", "message": "diff blocked"}})
		case "/api/v1/gates":
			_ = json.NewEncoder(w).Encode([]domain.Gate{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer raceSrv.Close()
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "show", "--server", raceSrv.URL, "run-race-blocked"}, &out, &errOut); code != 0 {
		t.Fatalf("remote oap show blocked race failed (%d): %s", code, errOut.String())
	}
	var raceInfo runShowInfo
	if err := json.Unmarshal(out.Bytes(), &raceInfo); err != nil {
		t.Fatal(err)
	}
	if raceInfo.ChangesStatus != "blocked" {
		t.Fatalf("expected changes_status=blocked on 403 path_denied race, got %+v", raceInfo)
	}
	_ = os.RemoveAll(stateDir)
}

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
	"sync/atomic"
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

	// Queued run cancelled before any worker executed (ExitCode stays 0 -> unknown exit),
	// and a cancelled run that executed and exited with code 130 (known exit).
	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-cancelled-unstarted",
		Mode:      domain.RunModeChore,
		Status:    domain.RunStatusCancelled,
		Repo:      "org/repo",
		Harness:   "exec",
		ExitCode:  0,
		Summary:   "cancelled by operator",
		CreatedAt: ts,
		UpdatedAt: ts,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-cancelled-exec",
		WorkerID:  "worker-fedora-01",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusCancelled,
		Repo:      "org/repo",
		Harness:   "exec",
		ExitCode:  130,
		Summary:   "cancelled",
		CreatedAt: ts,
		UpdatedAt: ts,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. oap runs table shows WORKER, '-' for empty RUNNER, '-' for pending EXIT,
	// '-' for never-started cancelled EXIT, and '130' for executed cancelled EXIT.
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
		if strings.HasPrefix(line, "run-cancelled-unstarted") {
			fields := strings.Fields(line)
			if len(fields) < 7 || fields[6] != "-" {
				t.Fatalf("expected '-' exit for never-started cancelled run, got %q", line)
			}
		}
		if strings.HasPrefix(line, "run-cancelled-exec") {
			fields := strings.Fields(line)
			if len(fields) < 7 || fields[6] != "130" {
				t.Fatalf("expected '130' exit for executed cancelled run, got %q", line)
			}
		}
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"show", "--state-dir", stateDir, "run-cancelled-unstarted"}, &out, &errOut); code != 0 {
		t.Fatalf("oap show unstarted cancelled failed (%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Exit          -") {
		t.Fatalf("expected unknown exit '-' for never-started cancelled run:\n%s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "show", "--state-dir", stateDir, "run-cancelled-unstarted"}, &out, &errOut); code != 0 {
		t.Fatalf("oap show unstarted cancelled --json failed (%d): %s", code, errOut.String())
	}
	var unstartedInfo runShowInfo
	if err := json.Unmarshal(out.Bytes(), &unstartedInfo); err != nil {
		t.Fatal(err)
	}
	if unstartedInfo.ExitKnown {
		t.Fatalf("expected exit_known=false for never-started cancelled run, got %+v", unstartedInfo)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "show", "--state-dir", stateDir, "run-cancelled-exec"}, &out, &errOut); code != 0 {
		t.Fatalf("oap show executed cancelled --json failed (%d): %s", code, errOut.String())
	}
	var execCancelledInfo runShowInfo
	if err := json.Unmarshal(out.Bytes(), &execCancelledInfo); err != nil {
		t.Fatal(err)
	}
	if !execCancelledInfo.ExitKnown || execCancelledInfo.Run.ExitCode != 130 {
		t.Fatalf("expected exit_known=true exit_code=130 for executed cancelled run, got %+v", execCancelledInfo)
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
	for _, want := range []string{"Worker        unassigned", "Exit          -", "Approve child execution", "control server · operator", "oap gate approve gate-spawn-1 --server <url>", "oap gate reject  gate-spawn-1 --server <url>"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("oap show child missing %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "oap gate approve gate-spawn-1 --state-dir") {
		t.Fatalf("local oap show must not suggest --state-dir approval for spawn gate:\n%s", out.String())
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

	// Real control server emits X-OAP-Latest-Seq for both populated and empty event logs.
	for _, tc := range []struct {
		runID string
		want  string
	}{
		{runID: "run-parent-1", want: "3"},
		{runID: "run-cancelled-unstarted", want: "0"},
	} {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/api/v1/runs/"+tc.runID+"/events?after_seq=0&limit=2", nil)
		if rerr != nil {
			t.Fatal(rerr)
		}
		req.Header.Set("Authorization", "Bearer "+os.Getenv("OAP_CONT_API_TOK"))
		resp, derr := http.DefaultClient.Do(req)
		if derr != nil {
			t.Fatal(derr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET events for %s returned HTTP %d", tc.runID, resp.StatusCode)
		}
		if got := resp.Header.Get("X-OAP-Latest-Seq"); got != tc.want {
			t.Fatalf("expected X-OAP-Latest-Seq=%q for %s, got %q", tc.want, tc.runID, got)
		}
	}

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

	// Remote oap show strips userinfo, query params, and fragments from both API requests
	// and displayed viewer links / suggested gate commands.
	credServerURL := "http://alice:s3cr3t@" + ln.Addr().String() + "/?token=leak#frag"
	out.Reset()
	errOut.Reset()
	if code := run([]string{"show", "--server", credServerURL, "--token-env", "OAP_CONT_API_TOK", "run-child-1"}, &out, &errOut); code != 0 {
		t.Fatalf("remote oap show with userinfo/query/fragment failed (%d): %s", code, errOut.String())
	}
	credHuman := out.String()
	for _, forbidden := range []string{"alice", "s3cr3t", "token=leak", "#frag"} {
		if strings.Contains(credHuman, forbidden) {
			t.Fatalf("remote oap show human output leaked %q:\n%s", forbidden, credHuman)
		}
	}
	for _, want := range []string{
		"Viewer URL    " + serverURL + "/runs/run-child-1",
		"oap gate approve gate-spawn-1 --server " + serverURL + " --token-env OAP_CONT_API_TOK",
		"oap gate reject  gate-spawn-1 --server " + serverURL + " --token-env OAP_CONT_API_TOK",
	} {
		if !strings.Contains(credHuman, want) {
			t.Fatalf("expected sanitized server URL %q in human output:\n%s", want, credHuman)
		}
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "show", "--server", credServerURL, "--token-env", "OAP_CONT_API_TOK", "run-child-1"}, &out, &errOut); code != 0 {
		t.Fatalf("remote oap show --json with userinfo/query/fragment failed (%d): %s", code, errOut.String())
	}
	credJSON := out.String()
	for _, forbidden := range []string{"alice", "s3cr3t", "token=leak", "#frag"} {
		if strings.Contains(credJSON, forbidden) {
			t.Fatalf("remote oap show --json output leaked %q:\n%s", forbidden, credJSON)
		}
	}
	var credInfo runShowInfo
	if err := json.Unmarshal(out.Bytes(), &credInfo); err != nil {
		t.Fatal(err)
	}
	if credInfo.ViewerURL != serverURL+"/runs/run-child-1" {
		t.Fatalf("expected sanitized viewer_url %q, got %q", serverURL+"/runs/run-child-1", credInfo.ViewerURL)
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

	// Remote oap show stops paginating on a short page instead of chasing a live producer.
	var livePageCalls int
	liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/runs/run-live-pages":
			_ = json.NewEncoder(w).Encode(domain.Run{
				ID:        "run-live-pages",
				Mode:      domain.RunModeCraft,
				Status:    domain.RunStatusRunning,
				Repo:      "org/repo",
				Harness:   "exec",
				CreatedAt: ts,
				UpdatedAt: ts,
			})
		case "/api/v1/runs/run-live-pages/events":
			livePageCalls++
			base := int64((livePageCalls - 1) * 2)
			_ = json.NewEncoder(w).Encode([]domain.Event{
				{ID: "ev-" + strconv.FormatInt(base+1, 10), RunID: "run-live-pages", Seq: base + 1, Type: "output.stdout", Timestamp: ts, Summary: "tick"},
				{ID: "ev-" + strconv.FormatInt(base+2, 10), RunID: "run-live-pages", Seq: base + 2, Type: "output.stdout", Timestamp: ts, Summary: "tick"},
			})
		case "/api/v1/runs/run-live-pages/diff":
			w.WriteHeader(http.StatusNotFound)
		case "/api/v1/gates":
			_ = json.NewEncoder(w).Encode([]domain.Gate{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer liveSrv.Close()
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "show", "--server", liveSrv.URL, "run-live-pages"}, &out, &errOut); code != 0 {
		t.Fatalf("remote oap show live short-page failed (%d): %s", code, errOut.String())
	}
	if livePageCalls != 1 {
		t.Fatalf("expected remote oap show to stop after 1 short page, got %d requests", livePageCalls)
	}

	// Remote oap show and non-follow logs return all 2,050 events of a stationary running run without truncation.
	const stationaryTotal = 2050
	stationarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/runs/run-stationary-large":
			_ = json.NewEncoder(w).Encode(domain.Run{
				ID:        "run-stationary-large",
				Mode:      domain.RunModeCraft,
				Status:    domain.RunStatusRunning,
				Repo:      "org/repo",
				Harness:   "exec",
				CreatedAt: ts,
				UpdatedAt: ts,
			})
		case "/api/v1/runs/run-stationary-large/events":
			afterSeq, _ := strconv.ParseInt(r.URL.Query().Get("after_seq"), 10, 64)
			lim := remoteEventsDefaultPageSize
			if rawLim := r.URL.Query().Get("limit"); rawLim != "" {
				if parsed, err := strconv.Atoi(rawLim); err == nil && parsed > 0 {
					lim = parsed
				}
			}
			w.Header().Set("X-OAP-Latest-Seq", strconv.Itoa(stationaryTotal))
			page := make([]domain.Event, 0, lim)
			for seq := afterSeq + 1; seq <= stationaryTotal && len(page) < lim; seq++ {
				evType := "output.stdout"
				if seq == 2049 {
					evType = "verify.started"
				}
				page = append(page, domain.Event{
					ID:        "ev-" + strconv.FormatInt(seq, 10),
					RunID:     "run-stationary-large",
					Seq:       seq,
					Type:      evType,
					Timestamp: ts,
					Summary:   "line",
				})
			}
			_ = json.NewEncoder(w).Encode(page)
		case "/api/v1/runs/run-stationary-large/diff":
			w.WriteHeader(http.StatusNotFound)
		case "/api/v1/gates":
			_ = json.NewEncoder(w).Encode([]domain.Gate{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer stationarySrv.Close()
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "show", "--server", stationarySrv.URL, "run-stationary-large"}, &out, &errOut); code != 0 {
		t.Fatalf("remote oap show stationary large failed (%d): %s", code, errOut.String())
	}
	var stationaryInfo runShowInfo
	if err := json.Unmarshal(out.Bytes(), &stationaryInfo); err != nil {
		t.Fatal(err)
	}
	if stationaryInfo.LatestSeq != stationaryTotal || stationaryInfo.VerificationStatus != "running" {
		t.Fatalf("expected stationary show latest_seq=%d verification_status=running, got %+v", stationaryTotal, stationaryInfo)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "logs", "--server", stationarySrv.URL, "run-stationary-large"}, &out, &errOut); code != 0 {
		t.Fatalf("remote oap logs stationary large failed (%d): %s", code, errOut.String())
	}
	var stationaryLogs []domain.Event
	if err := json.Unmarshal(out.Bytes(), &stationaryLogs); err != nil {
		t.Fatal(err)
	}
	if len(stationaryLogs) != stationaryTotal {
		t.Fatalf("expected %d events from stationary logs, got %d", stationaryTotal, len(stationaryLogs))
	}

	// Remote oap show pins X-OAP-Latest-Seq from page 1 even when a live producer grows continuously.
	var liveFullCalls int
	var liveFullSeq int64
	liveFullSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/runs/run-live-full":
			_ = json.NewEncoder(w).Encode(domain.Run{
				ID:        "run-live-full",
				Mode:      domain.RunModeCraft,
				Status:    domain.RunStatusRunning,
				Repo:      "org/repo",
				Harness:   "exec",
				CreatedAt: ts,
				UpdatedAt: ts,
			})
		case "/api/v1/runs/run-live-full/events":
			liveFullCalls++
			w.Header().Set("X-OAP-Latest-Seq", strconv.Itoa(512+(liveFullCalls-1)*256))
			lim := remoteEventsDefaultPageSize
			if rawLim := r.URL.Query().Get("limit"); rawLim != "" {
				if parsed, err := strconv.Atoi(rawLim); err == nil && parsed > 0 {
					lim = parsed
				}
			}
			page := make([]domain.Event, 0, lim)
			for i := 0; i < lim; i++ {
				liveFullSeq++
				page = append(page, domain.Event{
					ID:        "ev-" + strconv.FormatInt(liveFullSeq, 10),
					RunID:     "run-live-full",
					Seq:       liveFullSeq,
					Type:      "output.stdout",
					Timestamp: ts,
					Summary:   "tick",
				})
			}
			_ = json.NewEncoder(w).Encode(page)
		case "/api/v1/runs/run-live-full/diff":
			w.WriteHeader(http.StatusNotFound)
		case "/api/v1/gates":
			_ = json.NewEncoder(w).Encode([]domain.Gate{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer liveFullSrv.Close()
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "show", "--server", liveFullSrv.URL, "run-live-full"}, &out, &errOut); code != 0 {
		t.Fatalf("remote oap show live full-page failed (%d): %s", code, errOut.String())
	}
	var liveFullInfo runShowInfo
	if err := json.Unmarshal(out.Bytes(), &liveFullInfo); err != nil {
		t.Fatal(err)
	}
	if liveFullCalls != 2 {
		t.Fatalf("expected live snapshot pinned at 512 to make exactly 2 requests, got %d", liveFullCalls)
	}
	if liveFullInfo.LatestSeq != 512 {
		t.Fatalf("expected latest_seq=512 from pinned snapshot, got %d", liveFullInfo.LatestSeq)
	}

	// Interrupting oap logs -f during reconnect backoff exits cleanly without running terminal catch-up.
	var catchupCalls atomic.Int64
	streamClosed := make(chan struct{}, 1)
	interruptSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/runs/run-interrupt":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(domain.Run{
				ID:        "run-interrupt",
				Mode:      domain.RunModeCraft,
				Status:    domain.RunStatusRunning,
				Repo:      "org/repo",
				Harness:   "exec",
				CreatedAt: ts,
				UpdatedAt: ts,
			})
		case "/api/v1/runs/run-interrupt/events":
			if r.URL.Query().Get("stream") == "1" {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				select {
				case streamClosed <- struct{}{}:
				default:
				}
				return
			}
			catchupCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]domain.Event{
				{ID: "ev-extra-1", RunID: "run-interrupt", Seq: 1, Type: "output.stdout", Timestamp: ts, Summary: "should-not-emit"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer interruptSrv.Close()
	out.Reset()
	errOut.Reset()
	followTestCtx, cancelFollow := context.WithCancel(context.Background())
	defer cancelFollow()
	go func() {
		<-streamClosed
		time.Sleep(30 * time.Millisecond)
		cancelFollow()
	}()
	rootCmd := newRootCmd(&out, &errOut)
	rootCmd.SetArgs([]string{"--json", "logs", "-f", "--server", interruptSrv.URL, "run-interrupt"})
	if err := rootCmd.ExecuteContext(followTestCtx); err != nil {
		t.Fatalf("interrupted oap logs -f returned error: %v", err)
	}
	if got := catchupCalls.Load(); got != 0 {
		t.Fatalf("expected 0 non-stream catch-up requests after interruption, got %d", got)
	}
	if strings.TrimSpace(out.String()) != "" {
		t.Fatalf("expected no extra events emitted after interruption, got %q", out.String())
	}

	// Interrupting oap logs -f during delayed terminal catch-up cancels immediately and emits nothing.
	var termStatus atomic.Int32
	catchupStarted := make(chan struct{}, 1)
	termCancelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/runs/run-term-cancel":
			status := domain.RunStatusRunning
			if termStatus.Load() == 1 {
				status = domain.RunStatusSucceeded
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(domain.Run{
				ID:        "run-term-cancel",
				Mode:      domain.RunModeCraft,
				Status:    status,
				Repo:      "org/repo",
				Harness:   "exec",
				CreatedAt: ts,
				UpdatedAt: ts,
			})
		case "/api/v1/runs/run-term-cancel/events":
			if r.URL.Query().Get("stream") == "1" {
				termStatus.Store(1)
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				return
			}
			select {
			case catchupStarted <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(2 * time.Second):
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]domain.Event{
				{ID: "ev-late-1", RunID: "run-term-cancel", Seq: 1, Type: "output.stdout", Timestamp: ts, Summary: "late"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer termCancelSrv.Close()
	out.Reset()
	errOut.Reset()
	termCtx, cancelTerm := context.WithCancel(context.Background())
	defer cancelTerm()
	go func() {
		<-catchupStarted
		cancelTerm()
	}()
	startTermCancel := time.Now()
	termCmd := newRootCmd(&out, &errOut)
	termCmd.SetArgs([]string{"--json", "logs", "-f", "--server", termCancelSrv.URL, "run-term-cancel"})
	if err := termCmd.ExecuteContext(termCtx); err != nil {
		t.Fatalf("interrupted terminal catch-up returned error: %v", err)
	}
	if elapsed := time.Since(startTermCancel); elapsed >= 1500*time.Millisecond {
		t.Fatalf("expected terminal catch-up cancellation immediately, took %v", elapsed)
	}
	if strings.TrimSpace(out.String()) != "" {
		t.Fatalf("expected no delayed events emitted after terminal catch-up cancel, got %q", out.String())
	}

	// Failed run whose post-verify workspace check failed must report verification_status=failed
	// even if the last event was verify.finished with exit_code=0.
	verifyMutRun := domain.Run{
		ID:        "run-verify-mut",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusFailed,
		Repo:      "org/repo",
		Harness:   "exec",
		ExitCode:  1,
		Summary:   "verification modified tracked files",
		CreatedAt: ts,
		UpdatedAt: ts,
	}
	verifyMutEvents := []domain.Event{
		{ID: "vm-1", RunID: "run-verify-mut", Seq: 1, Type: "verify.finished", Timestamp: ts, Summary: "verify exited with code 0", Metadata: map[string]string{"exit_code": "0"}},
	}
	if got := deriveVerificationStatus(verifyMutRun, verifyMutEvents); got != "failed" {
		t.Fatalf("expected verification status 'failed' for post-verify tracked-file mutation, got %q", got)
	}

	// Short page with higher pinned X-OAP-Latest-Seq continues fetching until cursor reaches snapshot.
	shortSnapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/runs/run-short-snap":
			_ = json.NewEncoder(w).Encode(domain.Run{
				ID:        "run-short-snap",
				Mode:      domain.RunModeCraft,
				Status:    domain.RunStatusRunning,
				Repo:      "org/repo",
				Harness:   "exec",
				CreatedAt: ts,
				UpdatedAt: ts,
			})
		case "/api/v1/runs/run-short-snap/events":
			w.Header().Set("X-OAP-Latest-Seq", "2")
			if r.URL.Query().Get("after_seq") == "0" {
				_ = json.NewEncoder(w).Encode([]domain.Event{
					{ID: "ss-1", RunID: "run-short-snap", Seq: 1, Type: "output.stdout", Timestamp: ts, Summary: "one"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode([]domain.Event{
				{ID: "ss-2", RunID: "run-short-snap", Seq: 2, Type: "output.stdout", Timestamp: ts, Summary: "two"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer shortSnapSrv.Close()
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "logs", "--server", shortSnapSrv.URL, "run-short-snap"}, &out, &errOut); code != 0 {
		t.Fatalf("remote oap logs short-page snapshot failed (%d): %s", code, errOut.String())
	}
	var shortSnapEvents []domain.Event
	if err := json.Unmarshal(out.Bytes(), &shortSnapEvents); err != nil {
		t.Fatal(err)
	}
	if len(shortSnapEvents) != 2 || shortSnapEvents[1].Seq != 2 {
		t.Fatalf("expected events [1,2] within advertised X-OAP-Latest-Seq=2, got %+v", shortSnapEvents)
	}

	// Interrupting oap logs -f cancels an in-flight fallback terminal status recheck immediately.
	var statusRecheckCalls atomic.Int32
	fallbackStarted := make(chan struct{}, 1)
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/runs/run-fallback-cancel":
			call := statusRecheckCalls.Add(1)
			if call == 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if call == 4 {
				select {
				case fallbackStarted <- struct{}{}:
				default:
				}
				select {
				case <-r.Context().Done():
					return
				case <-time.After(2 * time.Second):
				}
			}
			status := domain.RunStatusRunning
			if call >= 2 {
				status = domain.RunStatusSucceeded
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(domain.Run{
				ID:        "run-fallback-cancel",
				Mode:      domain.RunModeCraft,
				Status:    status,
				Repo:      "org/repo",
				Harness:   "exec",
				CreatedAt: ts,
				UpdatedAt: ts,
			})
		case "/api/v1/runs/run-fallback-cancel/events":
			if r.URL.Query().Get("stream") == "1" {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer fallbackSrv.Close()
	out.Reset()
	errOut.Reset()
	fbCtx, cancelFB := context.WithCancel(context.Background())
	defer cancelFB()
	go func() {
		<-fallbackStarted
		cancelFB()
	}()
	startFBCancel := time.Now()
	fbCmd := newRootCmd(&out, &errOut)
	fbCmd.SetArgs([]string{"--json", "logs", "-f", "--server", fallbackSrv.URL, "run-fallback-cancel"})
	if err := fbCmd.ExecuteContext(fbCtx); err != nil {
		t.Fatalf("interrupted fallback status recheck returned error: %v", err)
	}
	if elapsed := time.Since(startFBCancel); elapsed >= 1500*time.Millisecond {
		t.Fatalf("expected fallback status recheck cancellation immediately, took %v", elapsed)
	}
	_ = os.RemoveAll(stateDir)
}

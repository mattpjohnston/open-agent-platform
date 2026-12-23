package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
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
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestM8RemoteBenchReplayParityAndPublicationsAPI(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	root := t.TempDir()
	reposRoot := filepath.Join(root, "worker-repos")
	workerRepo := filepath.Join(reposRoot, "calc")
	operatorClone := filepath.Join(root, "operator-clone")
	serverState := filepath.Join(root, "server-state")
	workRoot := filepath.Join(root, "worker-work")

	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // test fixture git invocation in temp dir (2026-12-18)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@local",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@local",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	if err := os.MkdirAll(workerRepo, 0o750); err != nil {
		t.Fatal(err)
	}
	runGit(workerRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workerRepo, ".oap.yaml"), []byte(
		"harness: exec\n"+
			"verify: \"grep -q 'FIXED' calc.txt\"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workerRepo, "calc.txt"), []byte("BUG\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(workerRepo, "add", ".")
	runGit(workerRepo, "commit", "-m", "initial")

	// Simulate an operator workstation holding its own local clone at a different path.
	runGit(root, "clone", workerRepo, operatorClone)

	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(serverState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthCLIToken(t, "oapop_", 16)
	wkTok := synthCLIToken(t, "oapwk_", 16)
	t.Setenv("M8_BENCH_OP_TOK", opTok)
	srv, err := control.NewServer(control.ServerConfig{
		Store:           st,
		AuthToken:       opTok,
		WorkerAuthToken: wkTok,
		Backstop:        backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	wk, err := control.NewWorker(control.WorkerConfig{
		ID:                "wk-bench-m8",
		ServerURL:         ts.URL,
		AuthToken:         wkTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 200 * time.Millisecond,
		Backstop:          backstop,
		Executor: &control.LocalSandboxExecutor{
			WorkRoot: workRoot,
			RepoRoot: reposRoot,
			Runner:   &sandbox.DirectRunner{},
			Backstop: backstop,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wkDone := make(chan struct{})
	go func() {
		defer close(wkDone)
		_ = wk.Start(ctx)
	}()
	defer func() {
		cancel()
		<-wkDone
	}()

	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); time.Sleep(40 * time.Millisecond) {
		var wOut, wErr bytes.Buffer
		if run([]string{"--json", "workers", "--server", ts.URL, "--token-env", "M8_BENCH_OP_TOK"}, &wOut, &wErr) == 0 && strings.Contains(wOut.String(), "wk-bench-m8") {
			break
		}
	}

	// 1. Run a fleet job so the worker records a RunSnapshot on oap server.
	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "run",
		"--server", ts.URL,
		"--token-env", "M8_BENCH_OP_TOK",
		"--repo", "calc",
		"--", "sh", "-c", "printf 'FIXED\\n' > calc.txt",
	}, &out, &errOut); code != 0 {
		t.Fatalf("submit fleet run failed: %s", errOut.String())
	}
	var submitResp struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(out.Bytes(), &submitResp); err != nil || submitResp.RunID == "" {
		t.Fatalf("decode run_id: %v out=%s", err, out.String())
	}
	runID := submitResp.RunID

	for dl := time.Now().Add(15 * time.Second); time.Now().Before(dl); time.Sleep(50 * time.Millisecond) {
		r, found, _ := st.GetRun(context.Background(), runID)
		if found && r.Status.IsTerminal() {
			if r.Status != domain.RunStatusSucceeded {
				t.Fatalf("expected worker run succeeded, got %s (%s)", r.Status, r.Summary)
			}
			break
		}
	}

	// 2. Execute `oap bench replay --server` from a separate operator clone via `--repo`,
	//    including an external AMBIGUOUS scorer so the server creates an authoritative accountability gate!
	ambigScorer := filepath.Join(root, "ambig_scorer.py")
	if err := os.WriteFile(ambigScorer, []byte(
		"import json, sys\n"+
			"req = json.loads(sys.stdin.read())\n"+
			"v = (req.get('variant') or {}).get('name', '')\n"+
			"if v == 'arm-ambig':\n"+
			"    print(json.dumps({'protocol':'oap.plugin.v1','verdict':'AMBIGUOUS','score':0.5,'summary':'needs human review','needs_human_gate':True}))\n"+
			"else:\n"+
			"    print(json.dumps({'protocol':'oap.plugin.v1','verdict':'PASS','score':1.0,'summary':'clean fix'}))\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	variantsPath := filepath.Join(root, "variants.yaml")
	if err := os.WriteFile(variantsPath, []byte(
		"variants:\n"+
			"  - name: arm-pass\n"+
			"    harness: exec\n"+
			"    command: [\"sh\", \"-c\", \"printf 'FIXED_A\\n' > calc.txt\"]\n"+
			"  - name: arm-ambig\n"+
			"    harness: exec\n"+
			"    command: [\"sh\", \"-c\", \"printf 'FIXED_B\\n' > calc.txt\"]\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	// Remote replay must refuse host `direct` execution unless `--allow-host-downgrade` is explicitly passed.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "bench", "replay",
		"--server", ts.URL,
		"--token-env", "M8_BENCH_OP_TOK",
		"--run", runID,
		"--repo", operatorClone,
		"--runner", "direct",
		"--variants", variantsPath,
	}, &out, &errOut); code == 0 || !strings.Contains(errOut.String(), "allow-host-downgrade") {
		t.Fatalf("expected remote bench replay with --runner direct to require --allow-host-downgrade, code=%d err=%q", code, errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "bench", "replay",
		"--server", ts.URL,
		"--token-env", "M8_BENCH_OP_TOK",
		"--run", runID,
		"--repo", operatorClone,
		"--runner", "direct",
		"--allow-host-downgrade",
		"--variants", variantsPath,
		"--scorer-cmd", "python3",
		"--scorer-cmd", ambigScorer,
	}, &out, &errOut); code != 0 {
		t.Fatalf("remote bench replay failed (%d): %s\nout=%s", code, errOut.String(), out.String())
	}

	var uploaded domain.BenchReport
	if err := json.Unmarshal(out.Bytes(), &uploaded); err != nil {
		t.Fatalf("decode uploaded bench report: %v\n%s", err, out.String())
	}
	if uploaded.ID == "" || uploaded.SourceRunID != runID || uploaded.OverallVerdict != domain.VerdictAmbiguous {
		t.Fatalf("unexpected uploaded report: %+v", uploaded)
	}
	var ambigGateID string
	for _, v := range uploaded.Variants {
		if v.Variant == "arm-ambig" {
			ambigGateID = v.GateID
		}
	}
	if !strings.HasPrefix(ambigGateID, "gate-") {
		t.Fatalf("expected server to create authoritative accountability gate for AMBIGUOUS arm, got %+v", uploaded.Variants)
	}

	// Verify server serves uploaded report, variant diffs, and created accountability gate.
	reqDiff, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/benchmarks/"+uploaded.ID+"/variants/arm-pass/diff", nil)
	reqDiff.Header.Set("Authorization", "Bearer "+opTok)
	respDiff, err := http.DefaultClient.Do(reqDiff)
	if err != nil {
		t.Fatal(err)
	}
	diffBytes, _ := io.ReadAll(respDiff.Body)
	_ = respDiff.Body.Close()
	if respDiff.StatusCode != http.StatusOK || !strings.Contains(string(diffBytes), "FIXED_A") {
		t.Fatalf("expected uploaded variant diff on server, status=%d body=%q", respDiff.StatusCode, string(diffBytes))
	}

	// Verify POST /api/v1/benchmarks rejects duplicate ID (409), tampered verdicts (400),
	// and JSON-escaped secrets (403) without leaving orphaned pending gates.
	// Fetch second variant diff too so duplicate payload carries valid matching VariantDiffs.
	reqDiffB, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/benchmarks/"+uploaded.ID+"/variants/arm-ambig/diff", nil)
	reqDiffB.Header.Set("Authorization", "Bearer "+opTok)
	respDiffB, err := http.DefaultClient.Do(reqDiffB)
	if err != nil {
		t.Fatal(err)
	}
	diffBytesB, _ := io.ReadAll(respDiffB.Body)
	_ = respDiffB.Body.Close()

	dupPayload, _ := json.Marshal(control.BenchmarkUploadRequest{
		Report: uploaded,
		VariantDiffs: map[string][]byte{
			"arm-pass":  diffBytes,
			"arm-ambig": diffBytesB,
		},
	})
	reqDup, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/benchmarks", bytes.NewReader(dupPayload))
	reqDup.Header.Set("Authorization", "Bearer "+opTok)
	respDup, err := http.DefaultClient.Do(reqDup)
	if err != nil {
		t.Fatal(err)
	}
	_ = respDup.Body.Close()
	if respDup.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on duplicate benchmark upload, got %d", respDup.StatusCode)
	}

	// Concurrent identical upload race test: exactly one 201 Created and one 409 Conflict, with exactly 1 new gate.
	raceRep := uploaded
	raceRep.ID = "bench-race-concurrent"
	racePayload, _ := json.Marshal(control.BenchmarkUploadRequest{
		Report: raceRep,
		VariantDiffs: map[string][]byte{
			"arm-pass":  diffBytes,
			"arm-ambig": diffBytesB,
		},
	})
	raceCodes := make(chan int, 2)
	for range 2 {
		go func() {
			reqR, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/benchmarks", bytes.NewReader(racePayload))
			reqR.Header.Set("Authorization", "Bearer "+opTok)
			respR, rerr := http.DefaultClient.Do(reqR)
			if rerr != nil {
				raceCodes <- 0
				return
			}
			_ = respR.Body.Close()
			raceCodes <- respR.StatusCode
		}()
	}
	c1, c2 := <-raceCodes, <-raceCodes
	if (c1 != http.StatusCreated || c2 != http.StatusConflict) && (c1 != http.StatusConflict || c2 != http.StatusCreated) {
		t.Fatalf("expected concurrent duplicate benchmark uploads to yield (201, 409), got (%d, %d)", c1, c2)
	}

	// Tampered verdict: scorer returned AMBIGUOUS but client claims PASS -> 400.
	tampered := uploaded
	tampered.ID = "bench-tamper-1"
	tampered.OverallVerdict = domain.VerdictPass
	tampered.Variants = append([]domain.BenchVariantResult(nil), uploaded.Variants...)
	for i := range tampered.Variants {
		tampered.Variants[i].Verdict = domain.VerdictPass
		tampered.Variants[i].DiffBytes = 0
	}
	tamperPayload, _ := json.Marshal(control.BenchmarkUploadRequest{Report: tampered})
	reqTamper, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/benchmarks", bytes.NewReader(tamperPayload))
	reqTamper.Header.Set("Authorization", "Bearer "+opTok)
	respTamper, err := http.DefaultClient.Do(reqTamper)
	if err != nil {
		t.Fatal(err)
	}
	_ = respTamper.Body.Close()
	if respTamper.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on tampered verdict, got %d", respTamper.StatusCode)
	}

	// Table-driven verdict/status/exit-code validation regressions:
	// empty scorers cannot declare PASS, failed/cancelled cannot declare PASS/AMBIGUOUS,
	// non-zero exit cannot declare succeeded, and non-terminal status must be rejected.
	verdictCases := []struct {
		name           string
		status         domain.RunStatus
		exitCode       int
		scorers        []domain.ScorerResult
		variantVerdict domain.Verdict
		overallVerdict domain.Verdict
		wantStatus     int
	}{
		{
			name:           "succeeded with empty scorers cannot declare PASS",
			status:         domain.RunStatusSucceeded,
			exitCode:       0,
			scorers:        nil,
			variantVerdict: domain.VerdictPass,
			overallVerdict: domain.VerdictPass,
			wantStatus:     http.StatusBadRequest,
		},
		{
			name:           "failed execution with passing scorer cannot declare PASS",
			status:         domain.RunStatusFailed,
			exitCode:       1,
			scorers:        []domain.ScorerResult{{Scorer: "verify", Verdict: domain.VerdictPass, Score: 1}},
			variantVerdict: domain.VerdictPass,
			overallVerdict: domain.VerdictPass,
			wantStatus:     http.StatusBadRequest,
		},
		{
			name:           "succeeded with nonzero exit and passing scorer rejected",
			status:         domain.RunStatusSucceeded,
			exitCode:       1,
			scorers:        []domain.ScorerResult{{Scorer: "verify", Verdict: domain.VerdictPass, Score: 1}},
			variantVerdict: domain.VerdictPass,
			overallVerdict: domain.VerdictPass,
			wantStatus:     http.StatusBadRequest,
		},
		{
			name:           "nonterminal running status rejected",
			status:         domain.RunStatusRunning,
			exitCode:       0,
			scorers:        []domain.ScorerResult{{Scorer: "verify", Verdict: domain.VerdictPass, Score: 1}},
			variantVerdict: domain.VerdictPass,
			overallVerdict: domain.VerdictPass,
			wantStatus:     http.StatusBadRequest,
		},
		{
			name:           "cancelled variant cannot declare AMBIGUOUS",
			status:         domain.RunStatusCancelled,
			exitCode:       1,
			scorers:        nil,
			variantVerdict: domain.VerdictAmbiguous,
			overallVerdict: domain.VerdictAmbiguous,
			wantStatus:     http.StatusBadRequest,
		},
		{
			name:           "succeeded with empty scorers and AMBIGUOUS accepted with gate",
			status:         domain.RunStatusSucceeded,
			exitCode:       0,
			scorers:        nil,
			variantVerdict: domain.VerdictAmbiguous,
			overallVerdict: domain.VerdictAmbiguous,
			wantStatus:     http.StatusCreated,
		},
	}
	for idx, tc := range verdictCases {
		rep := domain.BenchReport{
			ID:             "bench-vcase-" + string(rune('a'+idx)),
			SourceRunID:    runID,
			Repo:           uploaded.Repo,
			BaseCommit:     uploaded.BaseCommit,
			CreatedAt:      time.Now().UTC(),
			OverallVerdict: tc.overallVerdict,
			Variants: []domain.BenchVariantResult{{
				Variant:  "arm-only",
				RunID:    "bench-vcase-r-" + string(rune('a'+idx)),
				Harness:  "exec",
				Status:   tc.status,
				ExitCode: tc.exitCode,
				Verdict:  tc.variantVerdict,
				Scorers:  tc.scorers,
			}},
		}
		payload, _ := json.Marshal(control.BenchmarkUploadRequest{Report: rep})
		reqC, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/benchmarks", bytes.NewReader(payload))
		reqC.Header.Set("Authorization", "Bearer "+opTok)
		respC, rerr := http.DefaultClient.Do(reqC)
		if rerr != nil {
			t.Fatalf("%s: request error: %v", tc.name, rerr)
		}
		_ = respC.Body.Close()
		if respC.StatusCode != tc.wantStatus {
			t.Fatalf("%s: want HTTP %d, got %d", tc.name, tc.wantStatus, respC.StatusCode)
		}
	}

	// Secret in uploaded diff -> 403.
	secretReport := uploaded
	secretReport.ID = "bench-sec-999999"
	secretDiff := []byte("+token=" + synthCLIToken(t, "ghp_", 36) + "\n")
	secretReport.Variants = append([]domain.BenchVariantResult(nil), uploaded.Variants...)
	secretReport.Variants[0].DiffBytes = len(secretDiff)
	secretReport.Variants[1].DiffBytes = 0
	secretPayload, _ := json.Marshal(control.BenchmarkUploadRequest{
		Report:       secretReport,
		VariantDiffs: map[string][]byte{"arm-pass": secretDiff},
	})
	reqSec, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/benchmarks", bytes.NewReader(secretPayload))
	reqSec.Header.Set("Authorization", "Bearer "+opTok)
	respSec, err := http.DefaultClient.Do(reqSec)
	if err != nil {
		t.Fatal(err)
	}
	_ = respSec.Body.Close()
	if respSec.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on secret in uploaded bench diff, got %d", respSec.StatusCode)
	}

	// JSON unicode-escaped secret inside report.Summary (\u0067hp_...) must fail 403 with ZERO orphaned gates!
	escapedReport := uploaded
	escapedReport.ID = "bench-esc-999999"
	escapedReport.Variants = append([]domain.BenchVariantResult(nil), uploaded.Variants...)
	escapedReport.Variants[0].DiffBytes = 0
	escapedReport.Variants[1].DiffBytes = 0
	escapedReport.Summary = "PLACEHOLDER_ESC_SECRET"
	rawEsc, _ := json.Marshal(control.BenchmarkUploadRequest{Report: escapedReport})
	escSecret := `\u0067` + synthCLIToken(t, "hp_", 36)
	rawEsc = bytes.ReplaceAll(rawEsc, []byte("PLACEHOLDER_ESC_SECRET"), []byte(escSecret))
	reqEsc, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/benchmarks", bytes.NewReader(rawEsc))
	reqEsc.Header.Set("Authorization", "Bearer "+opTok)
	respEsc, err := http.DefaultClient.Do(reqEsc)
	if err != nil {
		t.Fatal(err)
	}
	_ = respEsc.Body.Close()
	if respEsc.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on JSON-escaped secret in benchmark report, got %d", respEsc.StatusCode)
	}
	gatesAfterSec, err := st.ListGates(ctx, store.GateFilter{RunID: runID, Decision: domain.GateDecisionPending})
	if err != nil || len(gatesAfterSec) != 3 {
		t.Fatalf("expected exactly 3 pending gates (1 initial + 1 winning concurrent upload + 1 empty-scorer AMBIGUOUS upload, 0 orphaned), got %d err=%v", len(gatesAfterSec), err)
	}

	// 3. Verify read-only publications API (`GET /api/v1/publications` & `GET /api/v1/runs/{id}/publications`).
	now := time.Now().UTC()
	if err := st.UpsertPublication(ctx, domain.Publication{
		ID:           "pub-m8-test-1",
		RunID:        runID,
		Mode:         domain.RunModeCraft,
		Publisher:    "git-local",
		Repo:         workerRepo,
		Remote:       "/tmp/origin.git",
		HeadBranch:   "oap/" + runID,
		BaseBranch:   "main",
		BaseCommit:   uploaded.BaseCommit,
		CommitSHA:    uploaded.BaseCommit,
		PatchSHA256:  strings.Repeat("a", 64),
		PolicyDigest: strings.Repeat("b", 64),
		IntentDigest: strings.Repeat("c", 64),
		State:        domain.PublicationStatePublished,
		PRID:         "local-pr-1",
		PRURL:        "local://pr/1",
		Draft:        true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}

	// Unauthenticated request rejected with 401.
	reqUnauth, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/runs/"+runID+"/publications", nil)
	respUnauth, err := http.DefaultClient.Do(reqUnauth)
	if err != nil {
		t.Fatal(err)
	}
	_ = respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated publications request, got %d", respUnauth.StatusCode)
	}

	// Authenticated per-run and global publications endpoints return the recorded publication.
	for _, path := range []string{"/api/v1/runs/" + runID + "/publications", "/api/v1/publications?run_id=" + runID} {
		reqPub, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+path, nil)
		reqPub.Header.Set("Authorization", "Bearer "+opTok)
		respPub, err := http.DefaultClient.Do(reqPub)
		if err != nil {
			t.Fatal(err)
		}
		var pubs []domain.Publication
		decErr := json.NewDecoder(respPub.Body).Decode(&pubs)
		_ = respPub.Body.Close()
		if respPub.StatusCode != http.StatusOK || decErr != nil || len(pubs) != 1 || pubs[0].ID != "pub-m8-test-1" {
			t.Fatalf("GET %s failed: status=%d err=%v pubs=%+v", path, respPub.StatusCode, decErr, pubs)
		}
	}

	// 4. Remote replay MUST refuse worker-supplied Docker preparation/verify config that disagrees
	// with the trusted local repository at BaseCommit!
	tamperedSnap, foundSnap, err := st.GetSnapshot(ctx, runID)
	if err != nil || !foundSnap {
		t.Fatalf("GetSnapshot failed: found=%v err=%v", foundSnap, err)
	}
	tamperedRunID := "run-tampered-prep"
	if err := st.CreateRun(ctx, domain.Run{
		ID: tamperedRunID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: tamperedSnap.Repo, Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	tamperedSnap.RunID = tamperedRunID
	tamperedSnap.RepoConfig.Setup = []string{"echo untrusted-prep"}
	if err := st.SaveSnapshot(ctx, tamperedSnap); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"bench", "replay",
		"--server", ts.URL,
		"--token-env", "M8_BENCH_OP_TOK",
		"--run", tamperedRunID,
		"--repo", operatorClone,
		"--runner", "direct",
		"--allow-host-downgrade",
		"--variants", variantsPath,
	}, &out, &errOut); code == 0 {
		t.Fatal("expected remote replay to refuse worker-tampered RepoConfig.Setup without --allow-remote-prep-override")
	}
	if !strings.Contains(errOut.String(), "disagrees with local repository") {
		t.Fatalf("expected local repo prep mismatch error, got: %q", errOut.String())
	}
}

func TestM8BenchVerifyScorerRejectsTrackedMutationAndPostVerifyMCPJson(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	seedRepoSnapshot := func(stateDir, runID, repoDir, verifyCmd string) {
		t.Helper()
		headCmd := exec.CommandContext(ctx, "git", "-C", repoDir, "rev-parse", "HEAD") //nolint:gosec // read-only git rev-parse in temp test repo (2026-12-18)
		headOut, err := headCmd.Output()
		if err != nil {
			t.Fatalf("git rev-parse HEAD failed: %v", err)
		}
		headSHA := strings.TrimSpace(string(headOut))
		st, err := store.OpenSQLite(stateDir, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		now := time.Now().UTC()
		if err := st.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: repoDir, Harness: "exec", Runner: "direct", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveSnapshot(ctx, domain.RunSnapshot{
			RunID: runID, Repo: repoDir, BaseCommit: headSHA, Mode: domain.RunModeCraft,
			Harness: "exec", Runner: "direct", Command: []string{"true"},
			VerifyCmd: verifyCmd, RecordedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	variantsPath := filepath.Join(t.TempDir(), "variants.yaml")
	if err := os.WriteFile(variantsPath, []byte(
		"variants:\n  - name: arm-mut\n    command: [\"sh\", \"-c\", \"printf 'AGENT_FIX\\n' > calc.txt\"]\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 1: Verify command mutates tracked file -> VerifyScorer MUST return FAIL, never PASS!
	mutRepo := initCLITestGitRepo(t, map[string]string{
		".oap.yaml": "harness: exec\nverify: \"printf 'MUTATED_BY_VERIFY\\n' > calc.txt\"\n",
		"calc.txt":  "BASE\n",
	})
	st1 := filepath.Join(t.TempDir(), "state1")
	seedRepoSnapshot(st1, "run-bench-mut-src", mutRepo, "printf 'MUTATED_BY_VERIFY\\n' > calc.txt")
	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "bench", "replay",
		"--state-dir", st1,
		"--run", "run-bench-mut-src",
		"--runner", "direct",
		"--variants", variantsPath,
	}, &out, &errOut); code != 0 {
		t.Fatalf("bench replay failed unexpectedly: %s", errOut.String())
	}
	var mutRep domain.BenchReport
	if err := json.Unmarshal(out.Bytes(), &mutRep); err != nil {
		t.Fatalf("decode mut bench report: %v\n%s", err, out.String())
	}
	if mutRep.OverallVerdict != domain.VerdictFail || len(mutRep.Variants) != 1 || mutRep.Variants[0].Verdict != domain.VerdictFail {
		t.Fatalf("expected bench VerifyScorer to FAIL when verify mutates tracked file, got %+v", mutRep)
	}

	// Case 2: Verify command creates banned .mcp.json -> variant MUST be marked blocked, FAIL, with zero diff persisted!
	mcpRepo := initCLITestGitRepo(t, map[string]string{
		".oap.yaml": "harness: exec\nverify: \"printf '{}' > .mcp.json\"\n",
		"calc.txt":  "BASE\n",
	})
	st2 := filepath.Join(t.TempDir(), "state2")
	seedRepoSnapshot(st2, "run-bench-mcp-src", mcpRepo, "printf '{}' > .mcp.json")
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "bench", "replay",
		"--state-dir", st2,
		"--run", "run-bench-mcp-src",
		"--runner", "direct",
		"--variants", variantsPath,
	}, &out, &errOut); code != 0 {
		t.Fatalf("bench replay (.mcp.json) failed unexpectedly: %s", errOut.String())
	}
	var mcpRep domain.BenchReport
	if err := json.Unmarshal(out.Bytes(), &mcpRep); err != nil {
		t.Fatalf("decode mcp bench report: %v\n%s", err, out.String())
	}
	if len(mcpRep.Variants) != 1 || mcpRep.Variants[0].Status != domain.RunStatusBlocked || mcpRep.Variants[0].Verdict != domain.VerdictFail || mcpRep.Variants[0].DiffBytes != 0 {
		t.Fatalf("expected bench variant creating .mcp.json during verify to be blocked with FAIL and 0 diff_bytes, got %+v", mcpRep)
	}
	// Verify no variant diff was persisted for the blocked variant!
	st2RO, err := store.OpenSQLiteExisting(st2, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2RO.Close() }()
	if _, found, _ := st2RO.GetBenchVariantDiff(ctx, mcpRep.ID, "arm-mut"); found {
		t.Fatal("blocked benchmark variant must not persist a variant diff")
	}
}

func TestM8RemoteBenchReconcilesSubdirectoryMonorepoRepoConfig(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()

	// Monorepo: NO .oap.yaml at git root, project-specific .oap.yaml under services/api/.
	monoRoot := initCLITestGitRepo(t, map[string]string{
		"README.md":              "monorepo\n",
		"services/api/.oap.yaml": "harness: exec\nverify: \"grep -q 'OK' api.txt\"\n",
		"services/api/api.txt":   "OLD\n",
	})
	subDir := filepath.Join(monoRoot, "services", "api")
	headOut, err := exec.CommandContext(ctx, "git", "-C", monoRoot, "rev-parse", "HEAD").Output() //nolint:gosec // test rev-parse in temp repo (2026-12-18)
	if err != nil {
		t.Fatal(err)
	}
	baseSHA := strings.TrimSpace(string(headOut))

	// 1. Snapshot matching services/api/.oap.yaml MUST reconcile cleanly!
	matchingSnap := domain.RunSnapshot{
		RunID:      "run-mono-ok",
		Repo:       subDir,
		BaseCommit: baseSHA,
		Mode:       domain.RunModeCraft,
		Harness:    "exec",
		Command:    []string{"true"},
		VerifyCmd:  "grep -q 'OK' api.txt",
		RecordedAt: time.Now().UTC(),
	}
	if err := reconcileRemoteSnapshotPrepConfig(ctx, &matchingSnap, false, backstop); err != nil {
		t.Fatalf("expected subdirectory .oap.yaml reconciliation to succeed, got %v", err)
	}

	// 2. Snapshot omitting services/api's required verify command MUST fail closed (not fall back to empty root config)!
	tamperedSnap := matchingSnap
	tamperedSnap.VerifyCmd = ""
	if err := reconcileRemoteSnapshotPrepConfig(ctx, &tamperedSnap, false, backstop); err == nil {
		t.Fatal("expected missing subdirectory verify command to be rejected against services/api/.oap.yaml")
	}
}

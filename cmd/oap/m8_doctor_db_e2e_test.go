package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestM8DoctorPreflightDiagnosticsAndZeroSecretEcho(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repoDir := filepath.Join(root, "repo")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".oap.yaml"), []byte(
		"harness: exec\nallowed_paths:\n  - src/**\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	synthKey := synthCLIToken(t, "sk-ant-", 20)
	t.Setenv("M8_DOC_ANTH_KEY", synthKey)
	cfgPath := filepath.Join(root, "oap.yaml")
	if err := os.WriteFile(cfgPath, []byte(
		"providers:\n  anthropic:\n    api_key_env: M8_DOC_ANTH_KEY\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	// Short reachable unix socket under /tmp.
	sockDir, err := os.MkdirTemp("/tmp", "oap-doc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(stateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opTok := synthCLIToken(t, "oapop_", 16)
	t.Setenv("M8_DOC_OP_TOK", opTok)
	srv, err := control.NewServer(control.ServerConfig{
		Store:     st,
		AuthToken: opTok,
		Backstop:  backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Healthy preflight passes with zero secret leakage in output.
	var out, errOut bytes.Buffer
	code := run([]string{
		"--json", "doctor",
		"--config", cfgPath,
		"--repo", repoDir,
		"--state-dir", stateDir,
		"--proxy-sock", sockPath,
		"--server", ts.URL,
		"--token-env", "M8_DOC_OP_TOK",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected healthy doctor exit 0, got %d\nout=%s\nerr=%s", code, out.String(), errOut.String())
	}
	if strings.Contains(out.String(), synthKey) || strings.Contains(errOut.String(), synthKey) ||
		strings.Contains(out.String(), opTok) || strings.Contains(errOut.String(), opTok) {
		t.Fatal("doctor output leaked host secret or bearer token")
	}
	var rep doctorReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor json: %v\n%s", err, out.String())
	}
	if !rep.OK || len(rep.Checks) < 6 {
		t.Fatalf("unexpected healthy doctor report: %+v", rep)
	}

	// 2. Fail-closed on banned .mcp.json in repo and overlong --proxy-sock.
	badRepo := filepath.Join(root, "bad-repo")
	if err := os.MkdirAll(badRepo, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badRepo, ".mcp.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	overlong := filepath.Join("/tmp", strings.Repeat("z", 110)+".sock")

	out.Reset()
	errOut.Reset()
	code = run([]string{
		"--json", "doctor",
		"--repo", badRepo,
		"--proxy-sock", overlong,
		"--state-dir", stateDir,
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected doctor to fail on .mcp.json and overlong proxy-sock, out=%s", out.String())
	}
	var badRep doctorReport
	if err := json.Unmarshal(out.Bytes(), &badRep); err != nil {
		t.Fatalf("decode failed doctor json: %v\n%s", err, out.String())
	}
	if badRep.OK {
		t.Fatalf("expected ok=false, got %+v", badRep)
	}
	checkStatus := map[string]string{}
	for _, c := range badRep.Checks {
		checkStatus[c.Name] = c.Status
	}
	if checkStatus["repo_config"] != "fail" || checkStatus["unix_socket"] != "fail" {
		t.Fatalf("expected repo_config and unix_socket failures, got %+v", checkStatus)
	}
}

func TestM8DBStatusBackupAndSafeRetentionPrune(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	backstop := security.NewSecretBackstop()

	st, err := store.OpenSQLite(stateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}

	oldTS := time.Now().UTC().Add(-60 * 24 * time.Hour)
	recentTS := time.Now().UTC().Add(-1 * time.Hour)

	seedRun := func(id string, status domain.RunStatus, ts time.Time) {
		t.Helper()
		if err := st.CreateRun(ctx, domain.Run{
			ID:        id,
			Mode:      domain.RunModeCraft,
			Status:    status,
			Repo:      "/tmp/demo",
			Harness:   "exec",
			CreatedAt: ts,
			UpdatedAt: ts,
		}); err != nil {
			t.Fatalf("CreateRun %s: %v", id, err)
		}
		if err := st.AppendEvent(ctx, domain.Event{
			ID:        id + "-1",
			RunID:     id,
			Seq:       1,
			Type:      "output.stdout",
			Timestamp: ts,
			Summary:   "log line for " + id,
		}); err != nil {
			t.Fatalf("AppendEvent %s: %v", id, err)
		}
		if err := st.SaveDiff(ctx, id, []byte("diff --git a/a.txt b/a.txt\n+ok\n")); err != nil {
			t.Fatalf("SaveDiff %s: %v", id, err)
		}
		if err := st.AppendSteer(ctx, domain.SteerMessage{
			ID:        "steer-" + id,
			RunID:     id,
			Seq:       1,
			Author:    "matt",
			Content:   "guidance",
			CreatedAt: ts,
		}); err != nil {
			t.Fatalf("AppendSteer %s: %v", id, err)
		}
	}

	// 1. Old prunable terminal local run AND old completed fleet run (queued_jobs.state == 'done')!
	seedRun("run-old-prunable", domain.RunStatusSucceeded, oldTS)
	if err := st.CreateQueuedRuns(ctx, []domain.Run{{
		ID:        "run-old-fleet-done",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusPending,
		Repo:      "/tmp/demo",
		Harness:   "exec",
		CreatedAt: oldTS,
		UpdatedAt: oldTS,
	}}, []store.QueuedJobRecord{{
		RunID:      "run-old-fleet-done",
		Mode:       domain.RunModeCraft,
		Repo:       "/tmp/demo",
		Harness:    "exec",
		Command:    []string{"true"},
		State:      "queued",
		EnqueuedAt: oldTS,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, leased, err := st.LeaseQueuedJob(ctx, "run-old-fleet-done", "wk-1", "lease-done-1", oldTS); err != nil || !leased {
		t.Fatalf("LeaseQueuedJob fleet-done: leased=%v err=%v", leased, err)
	}
	if err := st.AppendEvent(ctx, domain.Event{ID: "run-old-fleet-done-1", RunID: "run-old-fleet-done", Seq: 1, Type: "output.stdout", Timestamp: oldTS, Summary: "fleet done"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CompleteLeasedJob(ctx, "run-old-fleet-done", "wk-1", "lease-done-1", domain.RunStatusSucceeded, 0, "done", []byte("diff --git a/f.txt b/f.txt\n+f\n"), nil, nil, oldTS); err != nil {
		t.Fatalf("CompleteLeasedJob fleet-done: %v", err)
	}
	// 2. Old run protected by pending gate
	seedRun("run-old-pending-gate", domain.RunStatusSucceeded, oldTS)
	if err := st.CreateGate(ctx, domain.Gate{
		ID:        "gate-old-pending",
		RunID:     "run-old-pending-gate",
		Kind:      domain.GateKindAccountability,
		Decision:  domain.GateDecisionPending,
		Reason:    "still pending",
		CreatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	// 3. Old run protected by active leased job
	if err := st.CreateQueuedRuns(ctx, []domain.Run{{
		ID:        "run-old-leased",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusPending,
		Repo:      "/tmp/demo",
		Harness:   "exec",
		CreatedAt: oldTS,
		UpdatedAt: oldTS,
	}}, []store.QueuedJobRecord{{
		RunID:      "run-old-leased",
		Mode:       domain.RunModeCraft,
		Repo:       "/tmp/demo",
		Harness:    "exec",
		Command:    []string{"true"},
		State:      "queued",
		EnqueuedAt: oldTS,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendEvent(ctx, domain.Event{ID: "run-old-leased-1", RunID: "run-old-leased", Seq: 1, Type: "output.stdout", Timestamp: oldTS, Summary: "leased"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-old-leased", []byte("diff --git a/l.txt b/l.txt\n+l\n")); err != nil {
		t.Fatal(err)
	}
	if _, leased, err := st.LeaseQueuedJob(ctx, "run-old-leased", "wk-1", "lease-1", oldTS); err != nil || !leased {
		t.Fatalf("LeaseQueuedJob: leased=%v err=%v", leased, err)
	}

	// 4. Old run protected by reconciliation_required publication AND old run protected by prepared publication
	seedRun("run-old-reconcile", domain.RunStatusSucceeded, oldTS)
	if err := st.UpsertPublication(ctx, domain.Publication{
		ID:           "pub-reconcile-1",
		RunID:        "run-old-reconcile",
		Mode:         domain.RunModeCraft,
		Publisher:    "git-local",
		Repo:         "/tmp/demo",
		Remote:       "/tmp/origin.git",
		HeadBranch:   "oap/run-old-reconcile",
		BaseBranch:   "main",
		BaseCommit:   "1111111111111111111111111111111111111111",
		PatchSHA256:  strings.Repeat("a", 64),
		PolicyDigest: strings.Repeat("b", 64),
		IntentDigest: strings.Repeat("c", 64),
		State:        domain.PublicationStateReconciliationRequired,
		CreatedAt:    oldTS,
		UpdatedAt:    oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	seedRun("run-old-prepared-pub", domain.RunStatusSucceeded, oldTS)
	if err := st.UpsertPublication(ctx, domain.Publication{
		ID:           "pub-prepared-1",
		RunID:        "run-old-prepared-pub",
		Mode:         domain.RunModeCraft,
		Publisher:    "git-local",
		Repo:         "/tmp/demo",
		Remote:       "/tmp/origin.git",
		HeadBranch:   "oap/run-old-prepared-pub",
		BaseBranch:   "main",
		BaseCommit:   "1111111111111111111111111111111111111111",
		PatchSHA256:  strings.Repeat("d", 64),
		PolicyDigest: strings.Repeat("e", 64),
		IntentDigest: strings.Repeat("f", 64),
		State:        domain.PublicationStatePrepared,
		CreatedAt:    oldTS,
		UpdatedAt:    oldTS,
	}); err != nil {
		t.Fatal(err)
	}

	// 5. Recent terminal run (within retention window)
	seedRun("run-recent", domain.RunStatusSucceeded, recentTS)

	// 6. Old benchmark report (prunable) + old benchmark report protected by pending benchmark gate
	makeBench := func(id, srcRun string) domain.BenchReport {
		return domain.BenchReport{
			ID:             id,
			SourceRunID:    srcRun,
			Repo:           "/tmp/demo",
			BaseCommit:     "1111111111111111111111111111111111111111",
			CreatedAt:      oldTS,
			OverallVerdict: domain.VerdictPass,
			Variants: []domain.BenchVariantResult{{
				Variant: "arm-a",
				RunID:   id + "-v0",
				Harness: "exec",
				Status:  domain.RunStatusSucceeded,
				Verdict: domain.VerdictPass,
			}},
		}
	}
	if err := st.SaveBenchReportWithDiffs(ctx, makeBench("bench-old-prunable", "run-old-prunable"), map[string][]byte{"arm-a": []byte("+old\n")}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveBenchReportWithDiffs(ctx, makeBench("bench-old-protected", "run-recent"), map[string][]byte{"arm-a": []byte("+keep\n")}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGate(ctx, domain.Gate{
		ID:        "gate-bench-pending",
		RunID:     "run-recent",
		Kind:      domain.GateKindAccountability,
		Decision:  domain.GateDecisionPending,
		Reason:    "bench review pending",
		Metadata:  map[string]string{"action": "bench", "bench_id": "bench-old-protected"},
		CreatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}

	// 7. Auth revocation record (must survive prune)
	nowUnix := time.Now().UTC().Unix()
	if err := st.RecordAuthRevocation(ctx, "session", "revoked-tok-1", nowUnix+86400, nowUnix); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Missing --state-dir fails closed for status, backup, and prune --dry-run without creating oap.db!
	missingDir := filepath.Join(root, "does-not-exist")
	for _, args := range [][]string{
		{"db", "status", "--state-dir", missingDir},
		{"db", "backup", "--state-dir", missingDir, "--to", filepath.Join(root, "nope.db")},
		{"db", "prune", "--state-dir", missingDir, "--older-than", "30d", "--dry-run"},
	} {
		var mOut, mErr bytes.Buffer
		if code := run(args, &mOut, &mErr); code == 0 {
			t.Fatalf("expected %v on missing state-dir to fail closed", args)
		}
		if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
			t.Fatalf("expected %v not to create missing state-dir", args)
		}
	}

	// Check `oap --json db status`
	var out, errOut bytes.Buffer
	if code := run([]string{"--json", "db", "status", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("db status failed: %s", errOut.String())
	}
	var statusRep store.DBStatusReport
	if err := json.Unmarshal(out.Bytes(), &statusRep); err != nil {
		t.Fatalf("decode db status: %v\n%s", err, out.String())
	}
	if !statusRep.IntegrityOK || statusRep.SchemaVersion != 10 || statusRep.ActiveLeasedJobs != 1 || statusRep.PendingGates != 2 || statusRep.InFlightPubs != 2 {
		t.Fatalf("unexpected db status: %+v", statusRep)
	}

	// Check `oap --json db backup` rejects active WAL/SHM sidecar paths.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"db", "backup", "--state-dir", stateDir, "--to", filepath.Join(stateDir, "oap.db-wal")}, &out, &errOut); code == 0 {
		t.Fatal("expected db backup to reject active oap.db-wal sidecar target")
	}

	// Check `oap --json db backup` creates 0600 restorable snapshot and refuses overwrite.
	backupPath := filepath.Join(root, "backups", "oap-snap.db")
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "db", "backup", "--state-dir", stateDir, "--to", backupPath}, &out, &errOut); code != 0 {
		t.Fatalf("db backup failed: %s", errOut.String())
	}
	var backupRep store.DBBackupReport
	if err := json.Unmarshal(out.Bytes(), &backupRep); err != nil {
		t.Fatalf("decode db backup: %v", err)
	}
	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || backupRep.SizeBytes <= 0 || len(backupRep.SHA256) != 64 {
		t.Fatalf("unexpected backup file perms/metadata: perm=%o rep=%+v", info.Mode().Perm(), backupRep)
	}
	// Refuses overwriting existing backup path.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"db", "backup", "--state-dir", stateDir, "--to", backupPath}, &out, &errOut); code == 0 {
		t.Fatal("expected db backup to refuse overwriting existing file")
	}
	// Verify restored backup opens cleanly with all seeded runs intact!
	restoredState := filepath.Join(root, "restored-state")
	if err := os.MkdirAll(restoredState, 0o700); err != nil {
		t.Fatal(err)
	}
	rawBackup, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoredState, "oap.db"), rawBackup, 0o600); err != nil {
		t.Fatal(err)
	}
	rst, err := store.OpenSQLite(restoredState, backstop)
	if err != nil {
		t.Fatalf("open restored backup failed: %v", err)
	}
	restoredRuns, err := rst.ListRuns(ctx, 20)
	_ = rst.Close()
	if err != nil || len(restoredRuns) != 7 {
		t.Fatalf("expected 7 runs in restored backup, got %d err=%v", len(restoredRuns), err)
	}

	// Check `oap --json db prune --older-than 30d --dry-run` does not mutate state.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "db", "prune", "--state-dir", stateDir, "--older-than", "30d", "--dry-run"}, &out, &errOut); code != 0 {
		t.Fatalf("db prune dry-run failed: %s", errOut.String())
	}
	var dryRep store.DBPruneReport
	if err := json.Unmarshal(out.Bytes(), &dryRep); err != nil {
		t.Fatalf("decode dry-run prune: %v", err)
	}
	if !dryRep.DryRun || dryRep.EligibleRuns != 2 || dryRep.ProtectedRuns != 5 || dryRep.PrunedEvents != 2 || dryRep.PrunedDiffs != 2 || dryRep.PrunedBenchVariantDiffs != 1 {
		t.Fatalf("unexpected dry-run prune report: %+v", dryRep)
	}

	// Check live `oap --json db prune --older-than 30d` prunes BOTH eligible local AND completed fleet ('done') runs!
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "db", "prune", "--state-dir", stateDir, "--older-than", "30d"}, &out, &errOut); code != 0 {
		t.Fatalf("db prune failed: %s", errOut.String())
	}
	var pruneRep store.DBPruneReport
	if err := json.Unmarshal(out.Bytes(), &pruneRep); err != nil {
		t.Fatalf("decode prune report: %v", err)
	}
	if pruneRep.DryRun || pruneRep.EligibleRuns != 2 || pruneRep.ProtectedRuns != 5 || !pruneRep.CheckpointedWAL || pruneRep.PrunedArtifactFiles < 4 {
		t.Fatalf("unexpected live prune report: %+v", pruneRep)
	}

	// Verify exact post-prune state in SQLite AND on disk!
	st2, err := store.OpenSQLite(stateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()

	// Both pruned runs' summary rows remain, while their events & diffs are deleted.
	for _, prunedID := range []string{"run-old-prunable", "run-old-fleet-done"} {
		if _, found, _ := st2.GetRun(ctx, prunedID); !found {
			t.Fatalf("expected run summary row %s to remain after artifact prune", prunedID)
		}
		if evs, _ := st2.ListEvents(ctx, prunedID, 0); len(evs) != 0 {
			t.Fatalf("expected pruned run %s events to be deleted, got %d", prunedID, len(evs))
		}
		if _, found, _ := st2.GetDiff(ctx, prunedID); found {
			t.Fatalf("expected pruned run %s diff to be deleted", prunedID)
		}
	}
	if _, found, _ := st2.GetBenchVariantDiff(ctx, "bench-old-prunable", "arm-a"); found {
		t.Fatal("expected old unreferenced bench variant diff to be pruned")
	}

	// Protected runs (SQLite rows AND on-disk mirror files), protected bench & auth revocation MUST remain 100% intact!
	for _, keepID := range []string{"run-old-pending-gate", "run-old-leased", "run-old-reconcile", "run-old-prepared-pub", "run-recent"} {
		if evs, _ := st2.ListEvents(ctx, keepID, 0); len(evs) != 1 {
			t.Fatalf("protected run %s lost events (%d)", keepID, len(evs))
		}
		if _, found, _ := st2.GetDiff(ctx, keepID); !found {
			t.Fatalf("protected run %s lost diff", keepID)
		}
		if _, err := os.Stat(filepath.Join(stateDir, "runs", keepID, "diff.patch")); err != nil {
			t.Fatalf("protected run %s lost on-disk diff.patch: %v", keepID, err)
		}
	}
	if _, found, _ := st2.GetBenchVariantDiff(ctx, "bench-old-protected", "arm-a"); !found {
		t.Fatal("expected bench variant diff with pending gate to be preserved")
	}
	if revoked, err := st2.IsAuthRevoked(ctx, "session", "revoked-tok-1", time.Now().UTC().Unix()); err != nil || !revoked {
		t.Fatalf("expected auth revocation to survive prune, revoked=%v err=%v", revoked, err)
	}
}

func TestM8SQLiteReadOnlyNonMutationSchemaCompatAndSymlinkedRunsRoot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()

	// 1. Cleanly closed WAL database: doctor, db status, db prune --dry-run, and db backup
	// MUST leave exact directory inventory (zero -wal/-shm sidecars created) and permissions unchanged.
	idleRoot := t.TempDir()
	idleState := filepath.Join(idleRoot, "state")
	st, err := store.OpenSQLite(idleState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-idle-1", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "/tmp/demo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	snapshotDir := func(dir string) map[string]os.FileMode {
		t.Helper()
		ents, rerr := os.ReadDir(dir)
		if rerr != nil {
			t.Fatal(rerr)
		}
		out := make(map[string]os.FileMode, len(ents))
		for _, e := range ents {
			info, ierr := os.Lstat(filepath.Join(dir, e.Name()))
			if ierr != nil {
				t.Fatal(ierr)
			}
			out[e.Name()] = info.Mode()
		}
		return out
	}
	beforeInv := snapshotDir(idleState)
	if _, hasWal := beforeInv["oap.db-wal"]; hasWal {
		t.Fatalf("expected cleanly closed WAL DB to have no -wal sidecar, got %v", beforeInv)
	}

	for _, args := range [][]string{
		{"--json", "doctor", "--state-dir", idleState},
		{"--json", "db", "status", "--state-dir", idleState},
		{"--json", "db", "prune", "--state-dir", idleState, "--older-than", "30d", "--dry-run"},
		{"--json", "db", "backup", "--state-dir", idleState, "--to", filepath.Join(idleRoot, "idle-backup.db")},
	} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 0 {
			t.Fatalf("%v failed: stdout=%s stderr=%s", args, out.String(), errOut.String())
		}
		afterInv := snapshotDir(idleState)
		if len(afterInv) != len(beforeInv) {
			t.Fatalf("read-only command %v mutated stateDir inventory: before=%v after=%v", args, beforeInv, afterInv)
		}
		for k, wantMode := range beforeInv {
			if gotMode, ok := afterInv[k]; !ok || gotMode != wantMode {
				t.Fatalf("read-only command %v altered %s mode: want=%v got=%v", args, k, wantMode, gotMode)
			}
		}
	}

	// 2. Doctor rejects empty DB (user_version=0), newer schema (user_version=99), and missing required table.
	checkDoctorFailsState := func(name, dir string) {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run([]string{"--json", "doctor", "--state-dir", dir}, &out, &errOut); code == 0 {
			t.Fatalf("%s: expected doctor to fail closed, stdout=%s", name, out.String())
		}
		var rep doctorReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("%s: decode doctor report: %v", name, err)
		}
		foundFail := false
		for _, c := range rep.Checks {
			if c.Name == "state_dir" && c.Status == "fail" {
				foundFail = true
			}
		}
		if !foundFail {
			t.Fatalf("%s: expected state_dir check to fail, got %+v", name, rep.Checks)
		}
	}

	emptyDir := filepath.Join(t.TempDir(), "empty-db")
	if err := os.MkdirAll(emptyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rawEmpty, err := sql.Open("sqlite", filepath.Join(emptyDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawEmpty.ExecContext(ctx, `CREATE TABLE unrelated(x INT)`)
	_ = rawEmpty.Close()
	checkDoctorFailsState("empty/uninitialized schema", emptyDir)

	newerDir := filepath.Join(t.TempDir(), "newer-db")
	stNew, err := store.OpenSQLite(newerDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	_ = stNew.Close()
	rawNewer, err := sql.Open("sqlite", filepath.Join(newerDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawNewer.ExecContext(ctx, `PRAGMA user_version = 99`)
	_ = rawNewer.Close()
	checkDoctorFailsState("newer schema v99", newerDir)

	missingTblDir := filepath.Join(t.TempDir(), "missing-tbl-db")
	stMiss, err := store.OpenSQLite(missingTblDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	_ = stMiss.Close()
	rawMiss, err := sql.Open("sqlite", filepath.Join(missingTblDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawMiss.ExecContext(ctx, `DROP TABLE publications`)
	_ = rawMiss.Close()
	checkDoctorFailsState("missing publications table", missingTblDir)

	// 3. Older v1 installation: `oap db backup` succeeds WITHOUT migrating user_version,
	// while live `oap db prune` rejects unmigrated schema without mutating it.
	legacyDir := filepath.Join(t.TempDir(), "legacy-v1")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rawLeg, err := sql.Open("sqlite", filepath.Join(legacyDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawLeg.ExecContext(ctx, `CREATE TABLE runs(id TEXT PRIMARY KEY); INSERT INTO runs VALUES ('r-old'); PRAGMA user_version = 1;`)
	if err != nil {
		t.Fatal(err)
	}
	_ = rawLeg.Close()

	var out, errOut bytes.Buffer
	legacyBak := filepath.Join(t.TempDir(), "legacy-v1-bak.db")
	if code := run([]string{"--json", "db", "backup", "--state-dir", legacyDir, "--to", legacyBak}, &out, &errOut); code != 0 {
		t.Fatalf("expected legacy v1 backup to succeed without migrating: %s", errOut.String())
	}
	// Confirm source DB stayed at user_version = 1 (never mutated/migrated!).
	checkLeg, err := sql.Open("sqlite", filepath.Join(legacyDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	var gotVer int
	if err := checkLeg.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&gotVer); err != nil || gotVer != 1 {
		_ = checkLeg.Close()
		t.Fatalf("expected source DB to remain at user_version=1 after backup, got %d err=%v", gotVer, err)
	}
	_ = checkLeg.Close()
	// Live prune must reject unmigrated v1 DB without mutating it.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"db", "prune", "--state-dir", legacyDir, "--older-than", "30d"}, &out, &errOut); code == 0 {
		t.Fatal("expected live prune to reject unmigrated v1 schema")
	}

	// 4. Symlinked `<state-dir>/runs -> victimDir` MUST fail closed on OpenSQLite, doctor, prune --dry-run, and live prune
	// without mutating victimDir permissions or deleting victim files.
	symRoot := t.TempDir()
	symState := filepath.Join(symRoot, "state")
	victimDir := filepath.Join(symRoot, "victim")
	if err := os.MkdirAll(filepath.Join(victimDir, "run-old-1"), 0o750); err != nil {
		t.Fatal(err)
	}
	victimFile := filepath.Join(victimDir, "run-old-1", "diff.patch")
	if err := os.WriteFile(victimFile, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	stSym, err := store.OpenSQLite(symState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	oldTS := time.Now().UTC().Add(-60 * 24 * time.Hour)
	if err := stSym.CreateRun(ctx, domain.Run{
		ID: "run-old-1", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "/tmp/demo", Harness: "exec", CreatedAt: oldTS, UpdatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	_ = stSym.Close()
	if err := os.RemoveAll(filepath.Join(symState, "runs")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimDir, filepath.Join(symState, "runs")); err != nil {
		t.Fatal(err)
	}

	if _, oerr := store.OpenSQLite(symState, backstop); oerr == nil {
		t.Fatal("expected OpenSQLite to reject symlinked runs artifact directory")
	}
	checkDoctorFailsState("symlinked runs root", symState)
	for _, args := range [][]string{
		{"db", "prune", "--state-dir", symState, "--older-than", "30d", "--dry-run"},
		{"db", "prune", "--state-dir", symState, "--older-than", "30d"},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(args, &out, &errOut); code == 0 {
			t.Fatalf("expected %v to reject symlinked runs directory", args)
		}
	}
	if rawVictim, rerr := os.ReadFile(victimFile); rerr != nil || string(rawVictim) != "precious" {
		t.Fatalf("victim file behind symlinked runs root was disturbed: err=%v raw=%q", rerr, string(rawVictim))
	}

	// 5. Doctor rejects v5 database missing required migrated columns (e.g. publications.lock_owner).
	missingColDir := filepath.Join(t.TempDir(), "missing-col-db")
	stCol, err := store.OpenSQLite(missingColDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	_ = stCol.Close()
	rawCol, err := sql.Open("sqlite", filepath.Join(missingColDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawCol.ExecContext(ctx, `ALTER TABLE publications DROP COLUMN lock_owner`)
	if err != nil {
		_ = rawCol.Close()
		t.Fatalf("drop column lock_owner failed: %v", err)
	}
	_ = rawCol.Close()
	checkDoctorFailsState("missing publications.lock_owner column", missingColDir)

	// 5b. Doctor also rejects v5 database missing an original v1 column (e.g. runs.summary).
	missingOrigColDir := filepath.Join(t.TempDir(), "missing-orig-col-db")
	stOrigCol, err := store.OpenSQLite(missingOrigColDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	_ = stOrigCol.Close()
	rawOrigCol, err := sql.Open("sqlite", filepath.Join(missingOrigColDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawOrigCol.ExecContext(ctx, `ALTER TABLE runs DROP COLUMN summary`); err != nil {
		_ = rawOrigCol.Close()
		t.Fatalf("drop column runs.summary failed: %v", err)
	}
	_ = rawOrigCol.Close()
	checkDoctorFailsState("missing original runs.summary column", missingOrigColDir)

	// 6. Rollback-journal database (`PRAGMA journal_mode=DELETE`): backup uses SQLite-coordinated
	// mode=ro (never immutable=1) and captures committed data safely even while another connection is open.
	rbDir := filepath.Join(t.TempDir(), "rollback-db")
	stRB, err := store.OpenSQLite(rbDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	if err := stRB.CreateRun(ctx, domain.Run{
		ID: "run-rb-1", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "/tmp/demo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = stRB.Close()
	rbConn, err := sql.Open("sqlite", filepath.Join(rbDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rbConn.ExecContext(ctx, `PRAGMA journal_mode=DELETE`); err != nil {
		_ = rbConn.Close()
		t.Fatal(err)
	}
	defer func() { _ = rbConn.Close() }()
	rbBak := filepath.Join(t.TempDir(), "rb-backup.db")
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "db", "backup", "--state-dir", rbDir, "--to", rbBak}, &out, &errOut); code != 0 {
		t.Fatalf("rollback-journal backup failed: %s", errOut.String())
	}
	rbCheck, err := sql.Open("sqlite", rbBak)
	if err != nil {
		t.Fatal(err)
	}
	var rbCnt int
	if err := rbCheck.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE id = 'run-rb-1'`).Scan(&rbCnt); err != nil || rbCnt != 1 {
		_ = rbCheck.Close()
		t.Fatalf("expected rollback backup to contain run-rb-1, cnt=%d err=%v", rbCnt, err)
	}
	_ = rbCheck.Close()

	// 7. Internal relative symlink (`runs/<eligible> -> ../<protected>`) MUST fail closed
	// in both dry-run and live prune and leave `<protected>` files untouched!
	intSymState := filepath.Join(t.TempDir(), "int-sym-state")
	stIS, err := store.OpenSQLite(intSymState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	if err := stIS.CreateRun(ctx, domain.Run{
		ID: "run-old-elig", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "/tmp/demo", Harness: "exec", CreatedAt: oldTS, UpdatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	if err := stIS.CreateRun(ctx, domain.Run{
		ID: "run-new-prot", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "/tmp/demo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := stIS.SaveDiff(ctx, "run-new-prot", []byte("diff --git a/p.txt b/p.txt\n+keep\n")); err != nil {
		t.Fatal(err)
	}
	_ = stIS.Close()
	if err := os.RemoveAll(filepath.Join(intSymState, "runs", "run-old-elig")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("run-new-prot", filepath.Join(intSymState, "runs", "run-old-elig")); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"db", "prune", "--state-dir", intSymState, "--older-than", "30d", "--dry-run"},
		{"db", "prune", "--state-dir", intSymState, "--older-than", "30d"},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(args, &out, &errOut); code == 0 {
			t.Fatalf("expected %v to reject internal symlinked run dir", args)
		}
	}
	if rawProt, perr := os.ReadFile(filepath.Join(intSymState, "runs", "run-new-prot", "diff.patch")); perr != nil || !strings.Contains(string(rawProt), "+keep") {
		t.Fatalf("protected sibling run artifact was disturbed by internal symlink prune: err=%v", perr)
	}

	// 8. Retryable `failed` publication protects run diff from prune, and DBStatus distinguishes
	// leased jobs from pending queued jobs accurately.
	recState := filepath.Join(t.TempDir(), "rec-state")
	stRec, err := store.OpenSQLite(recState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	if err := stRec.CreateRun(ctx, domain.Run{
		ID: "run-failed-pub", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "/tmp/demo", Harness: "exec", CreatedAt: oldTS, UpdatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	if err := stRec.SaveDiff(ctx, "run-failed-pub", []byte("diff --git a/r.txt b/r.txt\n+retry\n")); err != nil {
		t.Fatal(err)
	}
	if err := stRec.UpsertPublication(ctx, domain.Publication{
		ID: "pub-failed-retryable", RunID: "run-failed-pub", Mode: domain.RunModeCraft,
		Publisher: "git-local", Repo: "/tmp/demo", Remote: "/tmp/origin.git",
		HeadBranch: "oap/r", BaseBranch: "main", BaseCommit: "1111111111111111111111111111111111111111",
		PatchSHA256: strings.Repeat("a", 64), PolicyDigest: strings.Repeat("b", 64),
		IntentDigest: strings.Repeat("c", 64), State: domain.PublicationStateFailed,
		CreatedAt: oldTS, UpdatedAt: oldTS,
	}); err != nil {
		t.Fatal(err)
	}
	if err := stRec.CreateQueuedRuns(ctx, []domain.Run{{
		ID: "run-queued-only", Mode: domain.RunModeCraft, Status: domain.RunStatusPending,
		Repo: "/tmp/demo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
	}}, []store.QueuedJobRecord{{
		RunID: "run-queued-only", Mode: domain.RunModeCraft, Repo: "/tmp/demo", Harness: "exec",
		Command: []string{"true"}, State: "queued", EnqueuedAt: now,
	}}); err != nil {
		t.Fatal(err)
	}
	_ = stRec.Close()

	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "db", "status", "--state-dir", recState}, &out, &errOut); code != 0 {
		t.Fatalf("db status failed: %s", errOut.String())
	}
	var recStatus store.DBStatusReport
	if err := json.Unmarshal(out.Bytes(), &recStatus); err != nil {
		t.Fatal(err)
	}
	if recStatus.ActiveLeasedJobs != 0 || recStatus.PendingQueuedJobs != 1 {
		t.Fatalf("expected 0 leased jobs and 1 pending queued job, got leased=%d queued=%d", recStatus.ActiveLeasedJobs, recStatus.PendingQueuedJobs)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "db", "prune", "--state-dir", recState, "--older-than", "30d"}, &out, &errOut); code != 0 {
		t.Fatalf("db prune failed: %s", errOut.String())
	}
	stRecAfter, err := store.OpenSQLiteExisting(recState, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stRecAfter.Close() }()
	if _, found, _ := stRecAfter.GetDiff(ctx, "run-failed-pub"); !found {
		t.Fatal("expected retryable failed publication to protect run diff from prune")
	}
}

func TestM8DBStatusAndDoctorMissingOperationalColumns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	stateDir := filepath.Join(t.TempDir(), "broken-cols-state")

	st, err := store.OpenSQLite(stateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	rawDB, err := sql.Open("sqlite", filepath.Join(stateDir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`DROP INDEX IF EXISTS idx_queued_jobs_state`,
		`ALTER TABLE queued_jobs DROP COLUMN state`,
		`DROP INDEX IF EXISTS idx_gates_decision_assignee`,
		`ALTER TABLE gates DROP COLUMN decision`,
		`ALTER TABLE publications DROP COLUMN state`,
	} {
		if _, err := rawDB.ExecContext(ctx, stmt); err != nil {
			_ = rawDB.Close()
			t.Fatalf("exec %q failed: %v", stmt, err)
		}
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}

	// `oap db status` MUST still succeed and diagnose all missing columns rather than failing
	// with a generic store_read_failed error while querying operational counts.
	var out, errOut bytes.Buffer
	if code := run([]string{"--json", "db", "status", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("expected db status to diagnose missing operational columns cleanly, code=%d stderr=%s", code, errOut.String())
	}
	var statusRep store.DBStatusReport
	if err := json.Unmarshal(out.Bytes(), &statusRep); err != nil {
		t.Fatalf("decode db status failed: %v\n%s", err, out.String())
	}
	if !statusRep.IntegrityOK || statusRep.SchemaCompatible {
		t.Fatalf("expected IntegrityOK=true and SchemaCompatible=false, got %+v", statusRep)
	}
	missingJoined := strings.Join(statusRep.MissingColumns, ",")
	for _, col := range []string{"queued_jobs.state", "gates.decision", "publications.state"} {
		if !strings.Contains(missingJoined, col) {
			t.Fatalf("expected MissingColumns to include %q, got %v", col, statusRep.MissingColumns)
		}
	}

	// `oap doctor` MUST report schema-incompatibility diagnostics (not a generic open/read error).
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "doctor", "--state-dir", stateDir}, &out, &errOut); code == 0 {
		t.Fatalf("expected doctor to fail on missing required SQLite columns, stdout=%s", out.String())
	}
	var docRep doctorReport
	if err := json.Unmarshal(out.Bytes(), &docRep); err != nil {
		t.Fatalf("decode doctor report failed: %v\n%s", err, out.String())
	}
	foundStateDirCheck := false
	for _, chk := range docRep.Checks {
		if chk.Name == "state_dir" {
			foundStateDirCheck = true
			if chk.Status != "fail" || !strings.Contains(chk.Detail, "missing_required_columns") {
				t.Fatalf("expected state_dir check to report missing_required_columns, got %+v", chk)
			}
		}
	}
	if !foundStateDirCheck {
		t.Fatalf("expected state_dir check in doctor output, got %+v", docRep.Checks)
	}
}

func TestM10DoctorHarnessReadinessTableAndNamedAgyOpenCode(t *testing.T) {
	fakeBin := t.TempDir()
	for _, name := range []string{"agy", "opencode"} {
		if err := os.WriteFile(filepath.Join(fakeBin, name), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	stateDir := filepath.Join(t.TempDir(), "state")

	// 1. JSON output exposes all registered Craft harnesses including agy & opencode as ready.
	var out, errOut bytes.Buffer
	if code := run([]string{"--json", "doctor", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("doctor --json failed: code=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep doctorReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor json: %v\n%s", err, out.String())
	}
	var harnessChk *doctorCheck
	for i := range rep.Checks {
		if rep.Checks[i].Name == "harnesses" {
			harnessChk = &rep.Checks[i]
			break
		}
	}
	if harnessChk == nil || harnessChk.Status != "pass" || harnessChk.Metadata == nil {
		t.Fatalf("expected passing harnesses check with metadata, got %+v", rep.Checks)
	}
	rawInfos, err := json.Marshal(harnessChk.Metadata["harnesses"])
	if err != nil {
		t.Fatal(err)
	}
	var infos []struct {
		Name       string   `json:"name"`
		Available  bool     `json:"available"`
		BinaryPath string   `json:"binary_path"`
		Protocols  []string `json:"protocols"`
	}
	if err := json.Unmarshal(rawInfos, &infos); err != nil {
		t.Fatalf("decode harnesses metadata: %v", err)
	}
	byName := make(map[string]struct {
		avail bool
		bin   string
	})
	for _, info := range infos {
		byName[info.Name] = struct {
			avail bool
			bin   string
		}{avail: info.Available, bin: info.BinaryPath}
	}
	for _, want := range []string{"native", "claude", "codex", "pi", "agy", "opencode", "acp", "exec"} {
		if _, ok := byName[want]; !ok {
			t.Fatalf("doctor harnesses table missing %q: %+v", want, infos)
		}
	}
	for _, named := range []string{"agy", "opencode"} {
		got := byName[named]
		if !got.avail || got.bin != filepath.Join(fakeBin, named) {
			t.Fatalf("expected %s ready at %s, got %+v", named, filepath.Join(fakeBin, named), got)
		}
	}

	// 2. Human table renders HARNESS readiness section clearly.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"doctor", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("doctor human output failed: code=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	human := out.String()
	for _, want := range []string{"HARNESS", "native", "agy", "opencode", "acp-jsonrpc-2.0", "ready"} {
		if !strings.Contains(human, want) {
			t.Fatalf("expected human doctor output to contain %q:\n%s", want, human)
		}
	}
}

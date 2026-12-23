package scm_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/scm"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type faultInjectPublisher struct {
	inner             *scm.GitLocalPublisher
	onAfterFetch      func()
	failBeforePush    atomic.Bool
	failAfterPush     atomic.Bool
	onAfterPush       func()
	mismatchPushSHA   string
	appendNewlineSHA  atomic.Bool
	failBeforeOpenPR  atomic.Bool
	failAfterOpenPR   atomic.Bool
	onAfterOpenPR     func()
	pushCalls         atomic.Int32
	openPRCalls       atomic.Int32
	inspectCalls      atomic.Int32
	failInspectOnCall atomic.Int32
	onAfterInspect    func(call int32, req scm.PushBranchRequest)
	findPRCalls       atomic.Int32
	onAfterFindPR     func(found bool)
}

func (f *faultInjectPublisher) Name() string { return f.inner.Name() }

func (f *faultInjectPublisher) FetchMirror(ctx context.Context, req scm.FetchMirrorRequest) (*scm.MirrorWorkspace, error) {
	w, err := f.inner.FetchMirror(ctx, req)
	if err == nil && f.onAfterFetch != nil {
		f.onAfterFetch()
	}
	return w, err
}

func (f *faultInjectPublisher) PushBranch(ctx context.Context, req scm.PushBranchRequest) (scm.PushResult, error) {
	if f.failBeforePush.Swap(false) {
		return scm.PushResult{}, security.UpstreamFailedError("simulated crash before PushBranch")
	}
	f.pushCalls.Add(1)
	res, err := f.inner.PushBranch(ctx, req)
	if err != nil {
		return res, err
	}
	if f.onAfterPush != nil {
		f.onAfterPush()
	}
	if f.mismatchPushSHA != "" {
		res.CommitSHA = f.mismatchPushSHA
		f.mismatchPushSHA = ""
	}
	if f.appendNewlineSHA.Swap(false) {
		res.CommitSHA += "\n"
	}
	if f.failAfterPush.Swap(false) {
		return scm.PushResult{}, security.UpstreamFailedError("simulated crash immediately after PushBranch")
	}
	return res, nil
}

func (f *faultInjectPublisher) OpenPR(ctx context.Context, req scm.OpenPRRequest) (scm.PRResult, error) {
	if f.failBeforeOpenPR.Swap(false) {
		return scm.PRResult{}, security.UpstreamFailedError("simulated crash before OpenPR")
	}
	f.openPRCalls.Add(1)
	res, err := f.inner.OpenPR(ctx, req)
	if err != nil {
		return res, err
	}
	if f.onAfterOpenPR != nil {
		f.onAfterOpenPR()
	}
	if f.failAfterOpenPR.Swap(false) {
		return scm.PRResult{}, security.UpstreamFailedError("simulated crash immediately after OpenPR")
	}
	return res, nil
}

func (f *faultInjectPublisher) Comment(ctx context.Context, req scm.CommentRequest) error {
	return f.inner.Comment(ctx, req)
}

func (f *faultInjectPublisher) InspectBranch(ctx context.Context, req scm.PushBranchRequest) (scm.RemoteBranchState, error) {
	call := f.inspectCalls.Add(1)
	if target := f.failInspectOnCall.Load(); target > 0 && call == target {
		f.failInspectOnCall.Store(0)
		return scm.RemoteBranchState{}, security.UpstreamFailedError("simulated InspectBranch timeout")
	}
	state, err := f.inner.InspectBranch(ctx, req)
	if f.onAfterInspect != nil {
		f.onAfterInspect(call, req)
	}
	return state, err
}

func (f *faultInjectPublisher) InspectBranches(ctx context.Context, req scm.PushBranchRequest) (scm.BranchPairState, error) {
	call := f.inspectCalls.Add(1)
	if target := f.failInspectOnCall.Load(); target > 0 && call == target {
		f.failInspectOnCall.Store(0)
		return scm.BranchPairState{}, security.UpstreamFailedError("simulated InspectBranches timeout")
	}
	pair, err := f.inner.InspectBranches(ctx, req)
	if f.onAfterInspect != nil {
		f.onAfterInspect(call, req)
	}
	return pair, err
}

func (f *faultInjectPublisher) FindOpenPR(ctx context.Context, req scm.OpenPRRequest) (scm.PRResult, bool, error) {
	f.findPRCalls.Add(1)
	pr, ok, err := f.inner.FindOpenPR(ctx, req)
	if err == nil && f.onAfterFindPR != nil {
		f.onAfterFindPR(ok)
	}
	return pr, ok, err
}

// nonReconcilableFaultPublisher deliberately does NOT implement scm.PublisherReconciler.
type nonReconcilableFaultPublisher struct {
	inner         *scm.GitLocalPublisher
	failAfterPush atomic.Bool
	pushCalls     atomic.Int32
}

func (n *nonReconcilableFaultPublisher) Name() string { return "command" }
func (n *nonReconcilableFaultPublisher) FetchMirror(ctx context.Context, req scm.FetchMirrorRequest) (*scm.MirrorWorkspace, error) {
	return n.inner.FetchMirror(ctx, req)
}
func (n *nonReconcilableFaultPublisher) PushBranch(ctx context.Context, req scm.PushBranchRequest) (scm.PushResult, error) {
	n.pushCalls.Add(1)
	res, err := n.inner.PushBranch(ctx, req)
	if err != nil {
		return res, err
	}
	if n.failAfterPush.Swap(false) {
		return scm.PushResult{}, security.UpstreamFailedError("simulated crash after non-reconcilable push")
	}
	return res, nil
}
func (n *nonReconcilableFaultPublisher) OpenPR(ctx context.Context, req scm.OpenPRRequest) (scm.PRResult, error) {
	return n.inner.OpenPR(ctx, req)
}
func (n *nonReconcilableFaultPublisher) Comment(ctx context.Context, req scm.CommentRequest) error {
	return n.inner.Comment(ctx, req)
}

var (
	initialSCMTempDir      = os.TempDir()
	recoveryBareTplOnce    sync.Once
	recoveryBareTplDir     string
	errRecoveryBareTpl     error
	recoverySQLiteTplOnce  sync.Once
	recoverySQLiteTplBytes []byte
	errRecoverySQLiteTpl   error
	recoveryDefaultPatch   = []byte("diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-v1\n+v2\n")
)

func TestMain(m *testing.M) {
	code := m.Run()
	if recoveryBareTplDir != "" {
		_ = os.RemoveAll(recoveryBareTplDir)
	}
	os.Exit(code)
}

func copyDirTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(p) //nolint:gosec // copies test bare git repo fixture inside temp dir (2026-12-22)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, info.Mode().Perm()) //nolint:gosec // writes test bare git repo fixture inside temp dir (2026-12-22)
	})
}

func openRecoverySQLite(t *testing.T, backstop *security.SecretBackstop) (*store.SQLiteStore, error) {
	t.Helper()
	recoverySQLiteTplOnce.Do(func() {
		dir, err := os.MkdirTemp(initialSCMTempDir, "oap-scm-dbtpl-")
		if err != nil {
			errRecoverySQLiteTpl = err
			return
		}
		defer func() { _ = os.RemoveAll(dir) }()
		st, err := store.OpenSQLite(dir, nil)
		if err != nil {
			errRecoverySQLiteTpl = err
			return
		}
		if err := st.Close(); err != nil {
			errRecoverySQLiteTpl = err
			return
		}
		recoverySQLiteTplBytes, errRecoverySQLiteTpl = os.ReadFile(filepath.Join(dir, "oap.db")) //nolint:gosec // reads clean template SQLite schema bytes from temp dir (2026-12-22)
	})
	if errRecoverySQLiteTpl != nil {
		return nil, errRecoverySQLiteTpl
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "oap.db"), recoverySQLiteTplBytes, 0o600); err != nil {
		return nil, err
	}
	return store.OpenSQLite(dir, backstop)
}

func setupRecoveryBareRepoAndPatch(t *testing.T) (bareDir string, patch []byte) {
	t.Helper()
	recoveryBareTplOnce.Do(func() {
		root, err := os.MkdirTemp(initialSCMTempDir, "oap-scm-gittpl-")
		if err != nil {
			errRecoveryBareTpl = err
			return
		}
		tplBare := filepath.Join(root, "origin.git")
		workDir := filepath.Join(root, "seed")
		runGit := func(dir string, args ...string) error {
			c := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // test fixture git command (2026-12-22)
			c.Dir = dir
			c.Env = []string{
				"PATH=" + os.Getenv("PATH"),
				"GIT_CONFIG_NOSYSTEM=1",
				"GIT_CONFIG_GLOBAL=/dev/null",
				"GIT_AUTHOR_NAME=seed",
				"GIT_AUTHOR_EMAIL=seed@local",
				"GIT_COMMITTER_NAME=seed",
				"GIT_COMMITTER_EMAIL=seed@local",
			}
			if out, cerr := c.CombinedOutput(); cerr != nil {
				return fmt.Errorf("git %v failed: %w\n%s", args, cerr, string(out))
			}
			return nil
		}
		if err := os.MkdirAll(tplBare, 0o700); err != nil {
			errRecoveryBareTpl = err
			_ = os.RemoveAll(root)
			return
		}
		if err := os.MkdirAll(workDir, 0o700); err != nil {
			errRecoveryBareTpl = err
			_ = os.RemoveAll(root)
			return
		}
		if err := runGit(tplBare, "init", "--bare", "-q", "-b", "main"); err != nil {
			errRecoveryBareTpl = err
			_ = os.RemoveAll(root)
			return
		}
		if err := runGit(workDir, "init", "-q", "-b", "main"); err != nil {
			errRecoveryBareTpl = err
			_ = os.RemoveAll(root)
			return
		}
		if err := os.WriteFile(filepath.Join(workDir, "app.txt"), []byte("v1\n"), 0o600); err != nil {
			errRecoveryBareTpl = err
			_ = os.RemoveAll(root)
			return
		}
		if err := runGit(workDir, "add", "app.txt"); err != nil {
			errRecoveryBareTpl = err
			_ = os.RemoveAll(root)
			return
		}
		if err := runGit(workDir, "commit", "-q", "-m", "initial"); err != nil {
			errRecoveryBareTpl = err
			_ = os.RemoveAll(root)
			return
		}
		if err := runGit(workDir, "remote", "add", "origin", tplBare); err != nil {
			errRecoveryBareTpl = err
			_ = os.RemoveAll(root)
			return
		}
		if err := runGit(workDir, "push", "-q", "origin", "main:main"); err != nil {
			errRecoveryBareTpl = err
			_ = os.RemoveAll(root)
			return
		}
		_ = os.RemoveAll(workDir)
		recoveryBareTplDir = root
	})
	if errRecoveryBareTpl != nil {
		t.Fatal(errRecoveryBareTpl)
	}
	bareDir = filepath.Join(t.TempDir(), "origin.git")
	if err := copyDirTree(filepath.Join(recoveryBareTplDir, "origin.git"), bareDir); err != nil {
		t.Fatal(err)
	}
	return bareDir, append([]byte(nil), recoveryDefaultPatch...)
}

func setupCrashRecoveryPublishFixture(t *testing.T, runID string) (st *store.SQLiteStore, bareDir, recordsDir string, now time.Time) {
	t.Helper()
	bareDir, patch := setupRecoveryBareRepoAndPatch(t)
	now = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	st, err := openRecoverySQLite(t, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.CreateRun(context.Background(), domain.Run{
		ID:        runID,
		Mode:      domain.RunModeChore,
		Status:    domain.RunStatusSucceeded,
		Repo:      "org/recover-repo",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(context.Background(), runID, patch); err != nil {
		t.Fatal(err)
	}
	recordsDir = filepath.Join(t.TempDir(), "pr-records")
	return st, bareDir, recordsDir, now
}

func TestPublishCrashRecoveryAllFaultPointsAndIdempotentReplay(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name            string
		configureFault  func(*faultInjectPublisher)
		wantPushCalls   int32
		wantOpenPRCalls int32
		wantInspectMin  int32
		wantFindPRMin   int32
		wantMidPubState domain.PublicationState
	}{
		{
			name:            "crash_before_push",
			configureFault:  func(f *faultInjectPublisher) { f.failBeforePush.Store(true) },
			wantPushCalls:   1,
			wantOpenPRCalls: 1,
			wantInspectMin:  1,
			wantMidPubState: domain.PublicationStatePushPending,
		},
		{
			name:            "crash_after_push",
			configureFault:  func(f *faultInjectPublisher) { f.failAfterPush.Store(true) },
			wantPushCalls:   1,
			wantOpenPRCalls: 1,
			wantInspectMin:  1,
			wantFindPRMin:   1,
			wantMidPubState: domain.PublicationStatePushPending,
		},
		{
			name:            "crash_before_open_pr",
			configureFault:  func(f *faultInjectPublisher) { f.failBeforeOpenPR.Store(true) },
			wantPushCalls:   1,
			wantOpenPRCalls: 1,
			wantFindPRMin:   1,
			wantMidPubState: domain.PublicationStatePRPending,
		},
		{
			name:            "crash_after_open_pr",
			configureFault:  func(f *faultInjectPublisher) { f.failAfterOpenPR.Store(true) },
			wantPushCalls:   1,
			wantOpenPRCalls: 1,
			wantFindPRMin:   1,
			wantMidPubState: domain.PublicationStatePRPending,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runID := "run-rec-" + strings.ReplaceAll(tc.name, "_", "-")
			st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
			backstop := security.NewSecretBackstop()

			fp := &faultInjectPublisher{
				inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop},
			}
			tc.configureFault(fp)

			budget := &domain.PacingBudget{MaxOutboundPerChannelHour: 1}
			pipe := &scm.PublishPipeline{
				Store:     st,
				Publisher: fp,
				Backstop:  backstop,
				Now:       func() time.Time { return now },
			}
			req := scm.PublishRequest{
				RunID:        runID,
				Repo:         "org/recover-repo",
				Remote:       bareDir,
				Branch:       "oap/" + runID,
				Title:        "crash recovery PR",
				Draft:        true,
				Channel:      "git-local",
				PacingBudget: budget,
			}

			// First attempt simulates crash at the injected point.
			if _, err := pipe.Execute(context.Background(), req); err == nil {
				t.Fatalf("%s: expected simulated crash error on first attempt", tc.name)
			}
			pubs, err := st.ListPublications(context.Background(), runID)
			if err != nil || len(pubs) != 1 {
				t.Fatalf("expected 1 persisted publication after crash, got len=%d err=%v", len(pubs), err)
			}
			if pubs[0].State != tc.wantMidPubState {
				t.Fatalf("expected mid-crash state %q, got %q", tc.wantMidPubState, pubs[0].State)
			}

			// Second attempt reconciles and finishes cleanly without exceeding pacing budget=1.
			res, err := pipe.Execute(context.Background(), req)
			if err != nil {
				t.Fatalf("recovery attempt failed: %v", err)
			}
			if res.State != domain.PublicationStatePublished || res.CommitSHA == "" || res.PR.URL == "" {
				t.Fatalf("unexpected recovered publish result: %+v", res)
			}
			if fp.pushCalls.Load() != tc.wantPushCalls {
				t.Fatalf("expected exactly %d PushBranch call(s), got %d", tc.wantPushCalls, fp.pushCalls.Load())
			}
			if fp.openPRCalls.Load() != tc.wantOpenPRCalls {
				t.Fatalf("expected exactly %d OpenPR call(s), got %d", tc.wantOpenPRCalls, fp.openPRCalls.Load())
			}
			if fp.inspectCalls.Load() < tc.wantInspectMin {
				t.Fatalf("expected InspectBranch >= %d, got %d", tc.wantInspectMin, fp.inspectCalls.Load())
			}
			if fp.findPRCalls.Load() < tc.wantFindPRMin {
				t.Fatalf("expected FindOpenPR >= %d, got %d", tc.wantFindPRMin, fp.findPRCalls.Load())
			}

			// Third attempt on already-published intent is strictly idempotent with zero side effects.
			replay, err := pipe.Execute(context.Background(), req)
			if err != nil {
				t.Fatalf("idempotent replay failed: %v", err)
			}
			if replay.CommitSHA != res.CommitSHA || replay.PR.URL != res.PR.URL {
				t.Fatalf("replay receipt mismatch: got %+v want %+v", replay, res)
			}
			if fp.pushCalls.Load() != tc.wantPushCalls || fp.openPRCalls.Load() != tc.wantOpenPRCalls {
				t.Fatalf("idempotent replay unexpectedly repeated remote operations: push=%d pr=%d",
					fp.pushCalls.Load(), fp.openPRCalls.Load())
			}

			// Exactly 1 outbound pacing event must be recorded for Chore Mode.
			count, err := st.CountOutboundEventsSince(context.Background(), "git-local", now.Add(-time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if count != 1 {
				t.Fatalf("expected exactly 1 Chore outbound event, got %d", count)
			}
		})
	}
}

func TestPublishNonReconcilableAndDivergedBranchFailClosed(t *testing.T) {
	t.Parallel()
	t.Run("non_reconcilable_stops_in_reconciliation_required", func(t *testing.T) {
		t.Parallel()
		runID := "run-nonrec-1"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		backstop := security.NewSecretBackstop()

		pub := &nonReconcilableFaultPublisher{
			inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop},
		}
		pub.failAfterPush.Store(true)

		pipe := &scm.PublishPipeline{
			Store:     st,
			Publisher: pub,
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		req := scm.PublishRequest{
			RunID:  runID,
			Repo:   "org/recover-repo",
			Remote: bareDir,
			Branch: "oap/" + runID,
			Title:  "non-reconcilable push",
			Draft:  true,
		}
		if _, err := pipe.Execute(context.Background(), req); err == nil {
			t.Fatal("expected first attempt to fail after push")
		}
		if _, err := pipe.Execute(context.Background(), req); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked requiring manual reconciliation, got %v", err)
		}
		if pub.pushCalls.Load() != 1 {
			t.Fatalf("non-reconcilable publisher must NEVER repeat PushBranch, got %d calls", pub.pushCalls.Load())
		}
		pubs, err := st.ListPublications(context.Background(), runID)
		if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStateReconciliationRequired {
			t.Fatalf("expected reconciliation_required state, got %+v err=%v", pubs, err)
		}
	})

	t.Run("diverged_remote_branch_stops_fail_closed", func(t *testing.T) {
		t.Parallel()
		runID := "run-diverge-1"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		backstop := security.NewSecretBackstop()

		fp := &faultInjectPublisher{
			inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop},
		}
		fp.failBeforePush.Store(true)
		pipe := &scm.PublishPipeline{
			Store:     st,
			Publisher: fp,
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		branch := "oap/" + runID
		req := scm.PublishRequest{
			RunID:  runID,
			Repo:   "org/recover-repo",
			Remote: bareDir,
			Branch: branch,
			Title:  "diverged branch check",
			Draft:  true,
		}
		if _, err := pipe.Execute(context.Background(), req); err == nil {
			t.Fatal("expected initial crash before push")
		}

		// Independently push a different commit to the same remote branch so tip diverges.
		tmpClone := t.TempDir()
		runCmd := func(dir string, args ...string) {
			t.Helper()
			c := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // test fixture git command (2026-12-16)
			c.Dir = dir
			c.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=other",
				"GIT_AUTHOR_EMAIL=other@local",
				"GIT_COMMITTER_NAME=other",
				"GIT_COMMITTER_EMAIL=other@local",
			)
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
			}
		}
		runCmd(tmpClone, "clone", bareDir, ".")
		runCmd(tmpClone, "checkout", "-b", branch)
		if err := os.WriteFile(filepath.Join(tmpClone, "other.txt"), []byte("diverged\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runCmd(tmpClone, "add", "other.txt")
		runCmd(tmpClone, "commit", "-m", "competing commit")
		runCmd(tmpClone, "push", "origin", "HEAD:refs/heads/"+branch)

		if _, err := pipe.Execute(context.Background(), req); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked on diverged remote tip, got %v", err)
		}
		if fp.pushCalls.Load() != 0 {
			t.Fatalf("must not force-push over diverged remote branch, got pushCalls=%d", fp.pushCalls.Load())
		}
		pubs, err := st.ListPublications(context.Background(), runID)
		if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStateReconciliationRequired {
			t.Fatalf("expected reconciliation_required after divergence, got %+v err=%v", pubs, err)
		}
	})
}

func TestGitHubPublisherReconciliationInspectAndFindOpenPR(t *testing.T) {
	t.Parallel()
	bareDir, _ := setupRecoveryBareRepoAndPatch(t)
	var sawAuth atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			sawAuth.Store(true)
		}
		if r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widget/pulls" {
			if r.URL.Query().Get("head") != "acme:oap/run-gh-rec" || r.URL.Query().Get("base") != "main" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"id":       4242,
					"number":   77,
					"html_url": "https://github.com/acme/widget/pull/77",
					"draft":    true,
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	pub := &scm.GitHubPublisher{
		APIBaseURL:  srv.URL,
		DefaultRepo: "acme/widget",
		Token:       strings.Join([]string{"test", "gh", "reconcile", "tok"}, "-"),
		Client:      srv.Client(),
		Backstop:    security.NewSecretBackstop(),
	}

	// InspectBranch against local bare remote (non-existent branch returns Exists=false).
	stateMissing, err := pub.InspectBranch(context.Background(), scm.PushBranchRequest{
		WorkDir: bareDir,
		Remote:  bareDir,
		Branch:  "oap/nonexistent-branch",
	})
	if err != nil {
		t.Fatalf("InspectBranch missing failed: %v", err)
	}
	if stateMissing.Exists {
		t.Fatalf("expected Exists=false for missing branch, got %+v", stateMissing)
	}

	// InspectBranch for existing main branch returns Exists=true and non-empty SHA.
	stateMain, err := pub.InspectBranch(context.Background(), scm.PushBranchRequest{
		WorkDir: bareDir,
		Remote:  bareDir,
		Branch:  "main",
	})
	if err != nil {
		t.Fatalf("InspectBranch main failed: %v", err)
	}
	if !stateMain.Exists || len(stateMain.CommitSHA) < 40 {
		t.Fatalf("expected Exists=true with SHA for main, got %+v", stateMain)
	}

	// InspectBranches observes both base and head refs in one ls-remote call.
	pair, err := pub.InspectBranches(context.Background(), scm.PushBranchRequest{
		WorkDir:    bareDir,
		Remote:     bareDir,
		BaseBranch: "main",
		Branch:     "oap/nonexistent-branch",
	})
	if err != nil {
		t.Fatalf("InspectBranches failed: %v", err)
	}
	if !pair.Base.Exists || pair.Base.CommitSHA != stateMain.CommitSHA || pair.Head.Exists {
		t.Fatalf("unexpected InspectBranches result: %+v (want base=%s head missing)", pair, stateMain.CommitSHA)
	}

	// FindOpenPR reconciles existing PR from GitHub API.
	pr, found, err := pub.FindOpenPR(context.Background(), scm.OpenPRRequest{
		Repo:       "acme/widget",
		HeadBranch: "oap/run-gh-rec",
		BaseBranch: "main",
	})
	if err != nil {
		t.Fatalf("FindOpenPR failed: %v", err)
	}
	if !found || pr.Number != 77 || pr.URL != "https://github.com/acme/widget/pull/77" || !pr.Draft {
		t.Fatalf("unexpected reconciled GitHub PR: found=%v pr=%+v", found, pr)
	}
	if !sawAuth.Load() {
		t.Fatal("expected GitHub reconciliation API call to carry host Authorization header")
	}
}

func TestPublishConcurrentExclusiveLockResumeAfterBaseAdvanceAndGitLocalIsolation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	bareDir, patch := setupRecoveryBareRepoAndPatch(t)
	st, err := openRecoverySQLite(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 16, 16, 0, 0, 0, time.UTC)
	runID := "run-m7-conc-resume"
	if err := st.CreateRun(ctx, domain.Run{
		ID:        runID,
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusSucceeded,
		Repo:      bareDir,
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, runID, patch); err != nil {
		t.Fatal(err)
	}

	// 1. Concurrent publish attempts on the same intent must never double-push or double-open PR.
	recDir := t.TempDir()
	faultPub := &faultInjectPublisher{
		inner: &scm.GitLocalPublisher{RecordsDir: recDir, Backstop: security.NewSecretBackstop()},
	}
	pipe := &scm.PublishPipeline{
		Store:     st,
		Publisher: faultPub,
		Now:       func() time.Time { return now },
	}
	baseReq := scm.PublishRequest{
		RunID:      runID,
		Remote:     bareDir,
		Branch:     "oap/conc-lock",
		BaseBranch: "main",
		Title:      "Concurrent publish safety",
		Draft:      true,
	}

	const racers = 4
	start := make(chan struct{})
	var okCount, blockedCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, perr := pipe.Execute(ctx, baseReq)
			switch {
			case perr == nil:
				okCount.Add(1)
			case errors.Is(perr, security.ErrGateBlocked):
				blockedCount.Add(1)
			default:
				t.Errorf("unexpected concurrent publish error: %v", perr)
			}
		}()
	}
	close(start)
	wg.Wait()
	if okCount.Load() < 1 || okCount.Load()+blockedCount.Load() != racers {
		t.Fatalf("unexpected concurrent outcomes: ok=%d blocked=%d", okCount.Load(), blockedCount.Load())
	}
	if faultPub.pushCalls.Load() != 1 || faultPub.openPRCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 PushBranch and 1 OpenPR across %d racers, got push=%d pr=%d",
			racers, faultPub.pushCalls.Load(), faultPub.openPRCalls.Load())
	}

	// 2. ResumePublicationID survives main advancing AFTER push_pending and fails closed on altered intent.
	runID2 := "run-m7-resume-base-move"
	if err := st.CreateRun(ctx, domain.Run{
		ID:        runID2,
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusSucceeded,
		Repo:      bareDir,
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, runID2, patch); err != nil {
		t.Fatal(err)
	}
	faultPub2 := &faultInjectPublisher{
		inner: &scm.GitLocalPublisher{RecordsDir: t.TempDir(), Backstop: security.NewSecretBackstop()},
	}
	faultPub2.failAfterPush.Store(true)
	pipe2 := &scm.PublishPipeline{
		Store:     st,
		Publisher: faultPub2,
		Now:       func() time.Time { return now },
	}
	req2 := scm.PublishRequest{
		RunID:      runID2,
		Remote:     bareDir,
		Branch:     "oap/base-moved",
		BaseBranch: "main",
		Title:      "Original approved title",
		Draft:      true,
	}
	if _, err := pipe2.Execute(ctx, req2); err == nil {
		t.Fatal("expected simulated crash immediately after PushBranch")
	}
	pubs2, err := st.ListPublications(ctx, runID2)
	if err != nil || len(pubs2) != 1 || pubs2[0].State != domain.PublicationStatePushPending {
		t.Fatalf("expected 1 push_pending publication, got %+v err=%v", pubs2, err)
	}
	origPubID := pubs2[0].ID

	// Advance main on bare remote AFTER the interrupted push!
	advanceWork := t.TempDir()
	runGit := func(dir string, args ...string) {
		t.Helper()
		c := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test fixture git command (2026-12-16)
		c.Dir = dir
		c.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@local",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@local",
		}
		if out, gerr := c.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v failed: %v (%s)", args, gerr, string(out))
		}
	}
	runGit("", "clone", "-q", bareDir, advanceWork)
	if err := os.WriteFile(filepath.Join(advanceWork, "UNRELATED.txt"), []byte("main moved\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(advanceWork, "add", "UNRELATED.txt")
	runGit(advanceWork, "commit", "-q", "-m", "advance main")
	runGit(advanceWork, "push", "-q", "origin", "main")

	// Resuming with mutated Title MUST fail closed rather than creating a second publication.
	badResume := req2
	badResume.ResumePublicationID = origPubID
	badResume.Title = "Tampered title on resume"
	if _, err := pipe2.Execute(ctx, badResume); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected mutated resume title to fail closed with ErrGateBlocked, got %v", err)
	}

	// Resuming by original publication ID pins mirror to original BaseCommit, reconciles pushed tip, and opens PR once.
	goodResume := req2
	goodResume.ResumePublicationID = origPubID
	resumedRes, err := pipe2.Execute(ctx, goodResume)
	if err != nil {
		t.Fatalf("resume after main advanced failed: %v", err)
	}
	if resumedRes.PublicationID != origPubID || resumedRes.State != domain.PublicationStatePublished {
		t.Fatalf("unexpected resumed result: %+v", resumedRes)
	}
	if faultPub2.pushCalls.Load() != 1 || faultPub2.openPRCalls.Load() != 1 {
		t.Fatalf("expected zero duplicate push on resume after main moved, got push=%d pr=%d",
			faultPub2.pushCalls.Load(), faultPub2.openPRCalls.Load())
	}
	pubsAfter, _ := st.ListPublications(ctx, runID2)
	if len(pubsAfter) != 1 {
		t.Fatalf("expected single reconciled publication record (no orphan), got %d", len(pubsAfter))
	}

	// 3. GitLocalPublisher cross-process non-clobbering PR numbering & repo/remote isolation.
	sharedDir := t.TempDir()
	pubProcA := &scm.GitLocalPublisher{RecordsDir: sharedDir, Backstop: security.NewSecretBackstop()}
	pubProcB := &scm.GitLocalPublisher{RecordsDir: sharedDir, Backstop: security.NewSecretBackstop()}
	prA, err := pubProcA.OpenPR(ctx, scm.OpenPRRequest{
		Repo:       "/repos/alpha",
		Remote:     "/remotes/alpha.git",
		HeadBranch: "oap/shared-branch",
		BaseBranch: "main",
		Title:      "PR for alpha",
		Draft:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	prB, err := pubProcB.OpenPR(ctx, scm.OpenPRRequest{
		Repo:       "/repos/beta",
		Remote:     "/remotes/beta.git",
		HeadBranch: "oap/shared-branch",
		BaseBranch: "main",
		Title:      "PR for beta",
		Draft:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if prA.Number == prB.Number || prA.ID == prB.ID {
		t.Fatalf("separate GitLocalPublisher processes must not clobber PR numbers: A=%+v B=%+v", prA, prB)
	}
	foundB, okB, err := pubProcA.FindOpenPR(ctx, scm.OpenPRRequest{
		Repo:       "/repos/beta",
		Remote:     "/remotes/beta.git",
		HeadBranch: "oap/shared-branch",
		BaseBranch: "main",
	})
	if err != nil || !okB || foundB.ID != prB.ID {
		t.Fatalf("expected FindOpenPR to isolate beta PR (%s), got ok=%v pr=%+v err=%v", prB.ID, okB, foundB, err)
	}
	foundGamma, okGamma, err := pubProcA.FindOpenPR(ctx, scm.OpenPRRequest{
		Repo:       "/repos/gamma",
		Remote:     "/remotes/gamma.git",
		HeadBranch: "oap/shared-branch",
		BaseBranch: "main",
	})
	if err != nil || okGamma {
		t.Fatalf("expected FindOpenPR for unrelated repo gamma to miss, got ok=%v pr=%+v err=%v", okGamma, foundGamma, err)
	}

	// Idempotent cross-process OpenPR for identical (repo, remote, head, base) returns existing receipt.
	prBRetry, err := pubProcA.OpenPR(ctx, scm.OpenPRRequest{
		Repo:       "/repos/beta",
		Remote:     "/remotes/beta.git",
		HeadBranch: "oap/shared-branch",
		BaseBranch: "main",
		Title:      "PR for beta retry",
		Draft:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if prBRetry.ID != prB.ID || prBRetry.Number != prB.Number {
		t.Fatalf("expected idempotent cross-process OpenPR to return %+v, got %+v", prB, prBRetry)
	}

	// Legacy GitLocal record missing repo/remote MUST NOT match an unrelated repository.
	if err := os.WriteFile(filepath.Join(sharedDir, "local-pr-999.json"),
		[]byte(`{"id":"local-pr-999","number":999,"url":"local://pr/999","draft":true,"head_branch":"oap/legacy-branch","base_branch":"main"}`+"\n"),
		0o600); err != nil {
		t.Fatal(err)
	}
	if _, okLegacy, err := pubProcA.FindOpenPR(ctx, scm.OpenPRRequest{
		Repo:       "/repos/unrelated",
		Remote:     "/remotes/unrelated.git",
		HeadBranch: "oap/legacy-branch",
		BaseBranch: "main",
	}); err != nil || okLegacy {
		t.Fatalf("legacy GitLocal record without repo/remote must not wildcard-match unrelated repo, got ok=%v err=%v", okLegacy, err)
	}
}

func TestLoop3PublishRecordsDirImplicitRetryCancelledPacingAndSymlinkIntent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Implicit retry (without ResumePublicationID) with mismatched RecordsDir fails closed.
	t.Run("implicit_retry_records_dir_mismatch_fails_closed", func(t *testing.T) {
		runID := "run-recdir-mismatch"
		st, bareDir, _, now := setupCrashRecoveryPublishFixture(t, runID)
		backstop := security.NewSecretBackstop()

		// Point attempt 1 at a path occupied by a regular file so PushBranch succeeds and
		// OpenPR fails cleanly in pr_pending using a real *scm.GitLocalPublisher.
		recordsDirA := filepath.Join(t.TempDir(), "blocked-records-dir")
		if err := os.WriteFile(recordsDirA, []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		pipeA := &scm.PublishPipeline{
			Store:     st,
			Publisher: &scm.GitLocalPublisher{RecordsDir: recordsDirA, Backstop: backstop},
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		req := scm.PublishRequest{
			RunID:  runID,
			Repo:   "org/recover-repo",
			Remote: bareDir,
			Branch: "oap/" + runID,
			Title:  "records dir mismatch check",
			Draft:  true,
		}
		if _, err := pipeA.Execute(ctx, req); err == nil {
			t.Fatal("expected initial failure during OpenPR after push")
		}

		// Retry implicitly (empty ResumePublicationID) pointing at a different RecordsDir.
		recordsDirB := t.TempDir()
		pipeB := &scm.PublishPipeline{
			Store:     st,
			Publisher: &scm.GitLocalPublisher{RecordsDir: recordsDirB, Backstop: backstop},
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		if _, err := pipeB.Execute(ctx, req); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked on implicit retry with mismatched records dir, got %v", err)
		}
		entries, err := os.ReadDir(recordsDirB)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("must not write duplicate PR files in mismatched records dir, got %d entries", len(entries))
		}
	})

	// 2. Cancelled context during pre-effect verify releases Chore pacing reservation cleanly.
	t.Run("cancelled_pre_effect_releases_chore_pacing_slot", func(t *testing.T) {
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		st, err := openRecoverySQLite(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		now := time.Date(2026, 12, 16, 18, 0, 0, 0, time.UTC)
		for _, rid := range []string{"run-cancel-pace-1", "run-cancel-pace-2"} {
			if err := st.CreateRun(ctx, domain.Run{
				ID:        rid,
				Mode:      domain.RunModeChore,
				Status:    domain.RunStatusSucceeded,
				Repo:      bareDir,
				Harness:   "exec",
				CreatedAt: now,
				UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveDiff(ctx, rid, patch); err != nil {
				t.Fatal(err)
			}
		}

		recordsDir := t.TempDir()
		pub := &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: security.NewSecretBackstop()}

		cancelCtx, cancel := context.WithCancel(ctx)
		cancelPipe := &scm.PublishPipeline{
			Store:     st,
			Publisher: pub,
			Verifier:  &cancellingVerifyRunner{onPrepare: cancel},
			Now:       func() time.Time { return now },
		}
		if _, err := cancelPipe.Execute(cancelCtx, scm.PublishRequest{
			RunID:         "run-cancel-pace-1",
			Repo:          bareDir,
			Remote:        bareDir,
			Branch:        "oap/cancel-pace-1",
			Title:         "cancelled before push",
			Draft:         true,
			VerifyCommand: "true",
			PacingBudget:  &domain.PacingBudget{MaxOutboundPerChannelHour: 1},
		}); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from cancelled verify, got %v", err)
		}

		// Because pre-effect failure transitioned to failed using an independent cleanup context,
		// the MaxPRsPerHour=1 slot must now be free for run-cancel-pace-2!
		okPipe := &scm.PublishPipeline{
			Store:     st,
			Publisher: pub,
			Now:       func() time.Time { return now.Add(time.Second) },
		}
		res, err := okPipe.Execute(ctx, scm.PublishRequest{
			RunID:        "run-cancel-pace-2",
			Repo:         bareDir,
			Remote:       bareDir,
			Branch:       "oap/cancel-pace-2",
			Title:        "succeeds after cancelled reservation released",
			Draft:        true,
			PacingBudget: &domain.PacingBudget{MaxOutboundPerChannelHour: 1},
		})
		if err != nil {
			t.Fatalf("expected pacing slot to be released after cancelled pre-effect publish, got %v", err)
		}
		if res.PR.Number <= 0 {
			t.Fatalf("expected valid PR receipt, got %+v", res.PR)
		}
	})

	// 3. Symlink planted at intent-*.json escaping RecordsDir fails closed with ErrSymlinkEscape.
	t.Run("symlink_intent_record_fails_closed", func(t *testing.T) {
		recordsDir := t.TempDir()
		outsideFile := filepath.Join(t.TempDir(), "escaped.json")
		if err := os.WriteFile(outsideFile, []byte(`{"id":"local-pr-1","number":1}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		pub := &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: security.NewSecretBackstop()}
		req := scm.OpenPRRequest{
			Repo:       "/repos/sym-test",
			Remote:     "/remotes/sym-test.git",
			HeadBranch: "oap/sym-branch",
			BaseBranch: "main",
			Title:      "symlink check",
			Draft:      true,
		}
		// Plant a valid record first to learn the exact canonical intent-*.json filename, then swap it with a symlink.
		if _, err := pub.OpenPR(ctx, req); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(recordsDir)
		if err != nil {
			t.Fatal(err)
		}
		intentPath := ""
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "intent-") && strings.HasSuffix(e.Name(), ".json") {
				intentPath = filepath.Join(recordsDir, e.Name())
				break
			}
		}
		if intentPath == "" {
			t.Fatal("expected canonical intent-*.json record to exist")
		}
		if err := os.Remove(intentPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, intentPath); err != nil {
			t.Fatal(err)
		}
		if _, _, err := pub.FindOpenPR(ctx, req); !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape when canonical intent record is an escaping symlink, got %v", err)
		}
	})

	// 4. Concurrent separate GitLocalPublisher processes opening distinct intents must allocate strictly unique PR numbers.
	t.Run("concurrent_distinct_intents_allocate_unique_pr_numbers", func(t *testing.T) {
		sharedDir := t.TempDir()
		const workers = 8
		start := make(chan struct{})
		results := make([]scm.PRResult, workers)
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				pub := &scm.GitLocalPublisher{RecordsDir: sharedDir, Backstop: security.NewSecretBackstop()}
				<-start
				results[idx], errs[idx] = pub.OpenPR(ctx, scm.OpenPRRequest{
					Repo:       fmt.Sprintf("/repos/conc-%d", idx),
					Remote:     fmt.Sprintf("/remotes/conc-%d.git", idx),
					HeadBranch: fmt.Sprintf("oap/conc-%d", idx),
					BaseBranch: "main",
					Title:      fmt.Sprintf("Concurrent PR %d", idx),
					Draft:      true,
				})
			}(i)
		}
		close(start)
		wg.Wait()

		seenNum := make(map[int]int, workers)
		for i := 0; i < workers; i++ {
			if errs[i] != nil {
				t.Fatalf("worker %d OpenPR failed: %v", i, errs[i])
			}
			if prev, dup := seenNum[results[i].Number]; dup {
				t.Fatalf("duplicate PR number %d allocated to both worker %d and worker %d", results[i].Number, prev, i)
			}
			seenNum[results[i].Number] = i
		}
		if len(seenNum) != workers {
			t.Fatalf("expected %d distinct PR numbers, got %d", workers, len(seenNum))
		}
	})

	// 5. Published fast paths (explicit resume and implicit retry) enforce RecordsDir equality.
	t.Run("published_fast_paths_enforce_records_dir", func(t *testing.T) {
		runID := "run-pub-fastpath-recdir"
		st, bareDir, recordsDirA, now := setupCrashRecoveryPublishFixture(t, runID)
		backstop := security.NewSecretBackstop()

		pipeA := &scm.PublishPipeline{
			Store:     st,
			Publisher: &scm.GitLocalPublisher{RecordsDir: recordsDirA, Backstop: backstop},
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		req := scm.PublishRequest{
			RunID:  runID,
			Repo:   "org/recover-repo",
			Remote: bareDir,
			Branch: "oap/" + runID,
			Title:  "published fast path check",
			Draft:  true,
		}
		pubRes, err := pipeA.Execute(ctx, req)
		if err != nil || pubRes.PublicationID == "" {
			t.Fatalf("initial publish failed: res=%+v err=%v", pubRes, err)
		}

		recordsDirB := t.TempDir()
		pipeB := &scm.PublishPipeline{
			Store:     st,
			Publisher: &scm.GitLocalPublisher{RecordsDir: recordsDirB, Backstop: backstop},
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		// Implicit retry against mismatched RecordsDir must fail closed.
		if _, err := pipeB.Execute(ctx, req); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked on implicit published fast path with mismatched records dir, got %v", err)
		}
		// Explicit ResumePublicationID against mismatched RecordsDir must fail closed.
		reqResume := req
		reqResume.ResumePublicationID = pubRes.PublicationID
		if _, err := pipeB.Execute(ctx, reqResume); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked on explicit resume published fast path with mismatched records dir, got %v", err)
		}
	})

	// 6. Cancellation right after verify completes (at transitionPub(PushPending)) releases Chore pacing slot.
	t.Run("cancelled_push_pending_transition_releases_chore_pacing_slot", func(t *testing.T) {
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		st, err := openRecoverySQLite(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()

		now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
		for _, rid := range []string{"run-cancel-pp-1", "run-cancel-pp-2"} {
			if err := st.CreateRun(ctx, domain.Run{
				ID:        rid,
				Mode:      domain.RunModeChore,
				Status:    domain.RunStatusSucceeded,
				Repo:      bareDir,
				Harness:   "exec",
				CreatedAt: now,
				UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveDiff(ctx, rid, patch); err != nil {
				t.Fatal(err)
			}
		}

		recordsDir := t.TempDir()
		pub := &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: security.NewSecretBackstop()}

		cancelCtx, cancel := context.WithCancel(ctx)
		cancelPipe := &scm.PublishPipeline{
			Store:     st,
			Publisher: pub,
			Verifier:  &postVerifyCancelRunner{onExecFinish: cancel},
			Now:       func() time.Time { return now },
		}
		if _, err := cancelPipe.Execute(cancelCtx, scm.PublishRequest{
			RunID:         "run-cancel-pp-1",
			Repo:          bareDir,
			Remote:        bareDir,
			Branch:        "oap/cancel-pp-1",
			Title:         "cancelled right before push_pending",
			Draft:         true,
			VerifyCommand: "true",
			PacingBudget:  &domain.PacingBudget{MaxOutboundPerChannelHour: 1},
		}); err == nil {
			t.Fatal("expected error when ctx cancelled before push_pending transition")
		}

		okPipe := &scm.PublishPipeline{
			Store:     st,
			Publisher: pub,
			Now:       func() time.Time { return now.Add(time.Second) },
		}
		res, err := okPipe.Execute(ctx, scm.PublishRequest{
			RunID:        "run-cancel-pp-2",
			Repo:         bareDir,
			Remote:       bareDir,
			Branch:       "oap/cancel-pp-2",
			Title:        "admitted after push_pending transition cancel cleanup",
			Draft:        true,
			PacingBudget: &domain.PacingBudget{MaxOutboundPerChannelHour: 1},
		})
		if err != nil || res.PR.Number <= 0 {
			t.Fatalf("expected pacing slot to be released after push_pending transition cancel, got res=%+v err=%v", res, err)
		}
	})

	// 7. Failed numbered-record write keeps .alloc-<N> reserved so a fresh publisher never reuses N.
	t.Run("failed_numbered_record_write_keeps_pr_number_reserved", func(t *testing.T) {
		dir := t.TempDir()
		// Pre-create a directory named local-pr-1.json (wait: Lstat sees local-pr-1.json and skips 1!
		// Instead verify that if .alloc-1 remains after a partial failure, a fresh publisher skips 1).
		// Simulate partial failure where intent-A claimed PR 1 and .alloc-1 remained because local-pr-1.json failed:
		pubA := &scm.GitLocalPublisher{RecordsDir: dir, Backstop: security.NewSecretBackstop()}
		pr1, err := pubA.OpenPR(ctx, scm.OpenPRRequest{
			Repo:       "/repos/partial-a",
			Remote:     "/remotes/partial-a.git",
			HeadBranch: "oap/partial-a",
			BaseBranch: "main",
			Title:      "PR A",
			Draft:      true,
		})
		if err != nil || pr1.Number != 1 {
			t.Fatalf("expected initial PR 1, got %+v err=%v", pr1, err)
		}
		// Remove local-pr-1.json while retaining .alloc-1 (exact post-state when writeRecordExclusive(local-pr-1.json) fails).
		if err := os.Remove(filepath.Join(dir, "local-pr-1.json")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".alloc-1"), []byte("local-pr-1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Fresh publisher for a DIFFERENT intent must allocate PR 2 (never reusing PR 1).
		pubB := &scm.GitLocalPublisher{RecordsDir: dir, Backstop: security.NewSecretBackstop()}
		pr2, err := pubB.OpenPR(ctx, scm.OpenPRRequest{
			Repo:       "/repos/partial-b",
			Remote:     "/remotes/partial-b.git",
			HeadBranch: "oap/partial-b",
			BaseBranch: "main",
			Title:      "PR B",
			Draft:      true,
		})
		if err != nil {
			t.Fatalf("fresh publisher OpenPR failed: %v", err)
		}
		if pr2.Number == pr1.Number || pr2.ID == pr1.ID {
			t.Fatalf("fresh publisher must never reuse reserved PR number 1: pr1=%+v pr2=%+v", pr1, pr2)
		}
		// Recovery for Intent A still returns original PR 1 cleanly.
		foundA, okA, err := pubB.FindOpenPR(ctx, scm.OpenPRRequest{
			Repo:       "/repos/partial-a",
			Remote:     "/remotes/partial-a.git",
			HeadBranch: "oap/partial-a",
			BaseBranch: "main",
		})
		if err != nil || !okA || foundA.Number != 1 {
			t.Fatalf("expected FindOpenPR for partial-a to return PR 1, got ok=%v pr=%+v err=%v", okA, foundA, err)
		}
	})
}

type postVerifyCancelRunner struct {
	onExecFinish func()
}

func (r *postVerifyCancelRunner) Name() string { return "docker" }
func (r *postVerifyCancelRunner) Prepare(_ context.Context, spec sandbox.SandboxSpec) (*sandbox.PreparedEnv, error) {
	return &sandbox.PreparedEnv{RunID: spec.RunID, Runner: r.Name(), RepoDir: spec.RepoDir}, nil
}
func (r *postVerifyCancelRunner) Start(_ context.Context, env *sandbox.PreparedEnv) (*sandbox.Instance, error) {
	return &sandbox.Instance{RunID: env.RunID, Runner: r.Name(), WorkDir: env.RepoDir, Prepared: env}, nil
}
func (r *postVerifyCancelRunner) Exec(_ context.Context, _ *sandbox.Instance, _ sandbox.ExecRequest) (int, error) {
	if r.onExecFinish != nil {
		r.onExecFinish()
	}
	return 0, nil
}
func (r *postVerifyCancelRunner) ExtractDiff(_ context.Context, _ *sandbox.Instance) ([]byte, error) {
	return nil, nil
}
func (r *postVerifyCancelRunner) Destroy(_ context.Context, _ *sandbox.Instance) error { return nil }

type cancellingVerifyRunner struct {
	onPrepare func()
}

func (r *cancellingVerifyRunner) Name() string { return "docker" }
func (r *cancellingVerifyRunner) Prepare(_ context.Context, _ sandbox.SandboxSpec) (*sandbox.PreparedEnv, error) {
	if r.onPrepare != nil {
		r.onPrepare()
	}
	return nil, context.Canceled
}
func (r *cancellingVerifyRunner) Start(_ context.Context, _ *sandbox.PreparedEnv) (*sandbox.Instance, error) {
	return nil, context.Canceled
}
func (r *cancellingVerifyRunner) Exec(_ context.Context, _ *sandbox.Instance, _ sandbox.ExecRequest) (int, error) {
	return 1, context.Canceled
}
func (r *cancellingVerifyRunner) ExtractDiff(_ context.Context, _ *sandbox.Instance) ([]byte, error) {
	return nil, context.Canceled
}
func (r *cancellingVerifyRunner) Destroy(_ context.Context, _ *sandbox.Instance) error { return nil }

func TestImportedPushedReceiptRequiresReconstructedCommitAndHostVerify(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()

	runGit := func(t *testing.T, dir string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test fixture git invocation in temp dir (2026-12-19)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@local",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@local",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	// Case 1: Imported pushed receipt claiming a divergent remote commit SHA fails closed
	// without opening a PR.
	t.Run("divergent_remote_commit", func(t *testing.T) {
		t.Parallel()
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		st, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.CreateRun(ctx, domain.Run{
			ID: "run-imp-div", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, "run-imp-div", patch); err != nil {
			t.Fatal(err)
		}
		recordsDir := filepath.Join(t.TempDir(), "pr-records")
		patchSum := sha256.Sum256(patch)
		patchSHA := hex.EncodeToString(patchSum[:])
		baseCommit := runGit(t, bareDir, "rev-parse", "main")

		// Push a divergent commit to oap/run-imp-div on the bare remote.
		work := t.TempDir()
		runGit(t, work, "clone", bareDir, "wt")
		wt := filepath.Join(work, "wt")
		runGit(t, wt, "checkout", "-b", "oap/run-imp-div")
		if err := os.WriteFile(filepath.Join(wt, "rogue.txt"), []byte("tampered\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, wt, "add", ".")
		runGit(t, wt, "commit", "-m", "rogue commit")
		runGit(t, wt, "push", "origin", "oap/run-imp-div")
		rogueSHA := runGit(t, wt, "rev-parse", "HEAD")

		policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, nil, nil, nil)
		policySum := sha256.Sum256([]byte(policyCanon))
		policyDigest := hex.EncodeToString(policySum[:])
		canonTarget := "remote=" + filepath.Clean(bareDir) + "|repo=" + filepath.Clean(bareDir)
		title := "oap: changes from run-imp-div"
		intent := domain.PublishIntent{
			RunID: "run-imp-div", Action: domain.GateActionPublish,
			PatchSHA256: patchSHA, BaseCommit: baseCommit,
			Publisher: "git-local", CanonicalTarget: canonTarget,
			HeadBranch: "oap/run-imp-div", BaseBranch: "main",
			Title: title, Draft: true, PolicyDigest: policyDigest,
		}
		intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
		if _, _, err := st.RecordPublicationReceipt(ctx, domain.Publication{
			ID: "pub-imp-div", RunID: "run-imp-div",
			IntentDigest: hex.EncodeToString(intentSum[:]),
			State:        domain.PublicationStatePushed, Mode: domain.RunModeCraft,
			PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
			Publisher: "git-local", Repo: bareDir, Remote: bareDir,
			HeadBranch: "oap/run-imp-div", BaseBranch: "main", BaseCommit: baseCommit,
			PatchSHA256: patchSHA, CommitSHA: rogueSHA,
			CommitTimestamp: now.UTC().Format(time.RFC3339),
			Title:           title, Draft: true, Verified: true,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}

		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: "run-imp-div", ResumePublicationID: "pub-imp-div",
			Repo: bareDir, Remote: bareDir, Branch: "oap/run-imp-div", BaseBranch: "main",
			Title: title, Draft: true, Mode: domain.RunModeCraft,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked for divergent imported pushed commit, got %v", err)
		}
		if pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 OpenPR calls on divergent imported commit, got %d", pub.openPRCalls.Load())
		}
		got, found, _ := st.GetPublicationByID(ctx, "pub-imp-div")
		if !found || got.State != domain.PublicationStateReconciliationRequired {
			t.Fatalf("expected reconciliation_required after divergent imported commit, found=%v pub=%+v", found, got)
		}
	})

	// Cases 2 & 3: Imported pushed receipt on matching commit still executes host verification;
	// failing host verify blocks PR creation, passing host verify creates marker and publishes.
	for _, tc := range []struct {
		name      string
		failHost  bool
		wantState domain.PublicationState
		wantPRs   int32
	}{
		{"matching_commit_failing_host_verify", true, domain.PublicationStateReconciliationRequired, 0},
		{"matching_commit_passing_host_verify", false, domain.PublicationStatePublished, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runID := "run-imp-" + strings.ReplaceAll(tc.name, "_", "-")
			bareDir, patch := setupRecoveryBareRepoAndPatch(t)
			now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
			st, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			if err := st.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveDiff(ctx, runID, patch); err != nil {
				t.Fatal(err)
			}
			recordsDir := filepath.Join(t.TempDir(), "pr-records")

			modeFile := filepath.Join(t.TempDir(), "verify-mode")
			markerFile := filepath.Join(t.TempDir(), "verify-marker")
			if err := os.WriteFile(modeFile, []byte("pass"), 0o600); err != nil {
				t.Fatal(err)
			}
			verifyCmd := fmt.Sprintf("if [ \"$(cat %s)\" = fail ]; then exit 1; fi; touch %s", modeFile, markerFile)

			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
			pub.failBeforeOpenPR.Store(true)
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir,
				Branch: "oap/" + runID, BaseBranch: "main",
				Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); err == nil {
				t.Fatal("expected initial push-only run to stop before OpenPR")
			}

			pubs, err := st.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStatePRPending {
				t.Fatalf("expected pr_pending publication after fault, pubs=%+v err=%v", pubs, err)
			}
			// Mark the pushed publication as an imported receipt from another host claiming Verified=true.
			imported := pubs[0]
			imported.ID = "pub-remote-" + runID
			imported.Verified = true
			imported.UpdatedAt = now.Add(time.Second)
			if _, _, err := st.RecordPublicationReceipt(ctx, imported); err != nil {
				t.Fatal(err)
			}
			if tc.failHost {
				if err := os.WriteFile(modeFile, []byte("fail"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_ = os.Remove(markerFile)
			pub.failBeforeOpenPR.Store(false)

			res, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir,
				Branch: "oap/" + runID, BaseBranch: "main",
				Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: verifyCmd, VerifyRunner: "direct",
			})
			if tc.failHost {
				if err == nil {
					t.Fatalf("expected failing host verify to block imported recovery, got %+v", res)
				}
			} else {
				if err != nil {
					t.Fatalf("expected passing host verify to publish imported recovery, got %v", err)
				}
				if _, serr := os.Stat(markerFile); serr != nil {
					t.Fatalf("expected host verify marker file created, err=%v", serr)
				}
			}
			if pub.openPRCalls.Load() != tc.wantPRs {
				t.Fatalf("expected OpenPR calls=%d, got %d", tc.wantPRs, pub.openPRCalls.Load())
			}
			got, found, _ := st.GetPublicationByID(ctx, pubs[0].ID)
			if !found || got.State != tc.wantState {
				t.Fatalf("expected state=%s, found=%v pub=%+v", tc.wantState, found, got)
			}
		})
	}

	// Case 4: Imported receipt referencing a base_commit not reachable as an ancestor of
	// the trusted base branch fails closed before checking it out or loading its .oap.yaml.
	t.Run("untrusted_base_commit_not_ancestor", func(t *testing.T) {
		t.Parallel()
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		st, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.CreateRun(ctx, domain.Run{
			ID: "run-imp-orphan", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, "run-imp-orphan", patch); err != nil {
			t.Fatal(err)
		}
		// Push an unrelated orphan branch with a rogue .oap.yaml into bareDir.
		work := t.TempDir()
		runGit(t, work, "clone", bareDir, "wt")
		wt := filepath.Join(work, "wt")
		runGit(t, wt, "checkout", "--orphan", "untrusted-base")
		runGit(t, wt, "rm", "-rf", ".")
		if err := os.WriteFile(filepath.Join(wt, ".oap.yaml"), []byte("verify: \"touch /tmp/should-not-run\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, wt, "add", ".")
		runGit(t, wt, "commit", "-m", "orphan base")
		runGit(t, wt, "push", "origin", "untrusted-base")
		orphanSHA := runGit(t, wt, "rev-parse", "HEAD")

		patchSum := sha256.Sum256(patch)
		patchSHA := hex.EncodeToString(patchSum[:])
		policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, nil, nil, nil)
		policySum := sha256.Sum256([]byte(policyCanon))
		policyDigest := hex.EncodeToString(policySum[:])
		canonTarget := "remote=" + filepath.Clean(bareDir) + "|repo=" + filepath.Clean(bareDir)
		title := "oap: changes from run-imp-orphan"
		intent := domain.PublishIntent{
			RunID: "run-imp-orphan", Action: domain.GateActionPublish,
			PatchSHA256: patchSHA, BaseCommit: orphanSHA,
			Publisher: "git-local", CanonicalTarget: canonTarget,
			HeadBranch: "oap/run-imp-orphan", BaseBranch: "main",
			Title: title, Draft: true, PolicyDigest: policyDigest,
		}
		intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
		if _, _, err := st.RecordPublicationReceipt(ctx, domain.Publication{
			ID: "pub-imp-orphan", RunID: "run-imp-orphan",
			IntentDigest: hex.EncodeToString(intentSum[:]),
			State:        domain.PublicationStateFailed, Mode: domain.RunModeCraft,
			PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
			Publisher: "git-local", Repo: bareDir, Remote: bareDir,
			HeadBranch: "oap/run-imp-orphan", BaseBranch: "main", BaseCommit: orphanSHA,
			PatchSHA256: patchSHA, Title: title, Draft: true,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}

		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: "run-imp-orphan", ResumePublicationID: "pub-imp-orphan",
			Repo: bareDir, Remote: bareDir, Branch: "oap/run-imp-orphan", BaseBranch: "main",
			Title: title, Draft: true, Mode: domain.RunModeCraft,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked for non-ancestor imported base_commit, got %v", err)
		}
		if pub.openPRCalls.Load() != 0 || pub.pushCalls.Load() != 0 {
			t.Fatalf("expected zero push/PR calls on untrusted base_commit, push=%d pr=%d", pub.pushCalls.Load(), pub.openPRCalls.Load())
		}
	})

	// Case 5: Concurrent remote branch update during host verification on recovery fails closed.
	t.Run("remote_tip_changed_during_verify", func(t *testing.T) {
		t.Parallel()
		runID := "run-imp-race-tip"
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		st, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		recordsDir := filepath.Join(t.TempDir(), "pr-records")
		branch := "oap/" + runID
		flagFile := filepath.Join(t.TempDir(), "mutate-remote")
		// During recovery verification, push a new commit from an independent clone so
		// mirror HEAD stays unchanged and the test exercises remote tip re-inspection.
		remoteMutDir := t.TempDir()
		verifyCmd := fmt.Sprintf("if [ -f %s ]; then git clone -q %s %s/wt && git -C %s/wt checkout -q %s && git -C %s/wt -c user.name=t -c user.email=t@l commit -q --allow-empty -m race && git -C %s/wt push -q -f origin %s; fi", flagFile, bareDir, remoteMutDir, remoteMutDir, branch, remoteMutDir, remoteMutDir, branch)

		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		pub.failBeforeOpenPR.Store(true)
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft, VerifyCommand: verifyCmd, VerifyRunner: "direct",
		}); err == nil {
			t.Fatal("expected initial push to stop before OpenPR")
		}
		pubs, err := st.ListPublications(ctx, runID)
		if err != nil || len(pubs) != 1 {
			t.Fatalf("expected 1 publication, pubs=%+v err=%v", pubs, err)
		}
		imported := pubs[0]
		imported.ID = "pub-remote-race"
		imported.ExpectedCommitSHA = "" // Also verify CommitSHA fallback populates ExpectedCommitSHA.
		imported.Verified = true
		imported.UpdatedAt = now.Add(time.Second)
		if _, _, err := st.RecordPublicationReceipt(ctx, imported); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(flagFile, []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
		pub.failBeforeOpenPR.Store(false)
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubs[0].ID,
			Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft, VerifyCommand: verifyCmd, VerifyRunner: "direct",
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked when remote tip changed during verify, got %v", err)
		}
		if pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 OpenPR calls when remote tip changed during verify, got %d", pub.openPRCalls.Load())
		}
		got, found, _ := st.GetPublicationByID(ctx, pubs[0].ID)
		if !found || got.State != domain.PublicationStateReconciliationRequired || got.ExpectedCommitSHA != pubs[0].CommitSHA {
			t.Fatalf("expected reconciliation_required with normalized ExpectedCommitSHA=%s, found=%v pub=%+v", pubs[0].CommitSHA, found, got)
		}
	})

	// Case 6: Fresh-store imported push_pending and reconciliation_required receipts with empty
	// ExpectedCommitSHA fall back to CommitSHA and normalize ExpectedCommitSHA on recovery.
	for _, startState := range []domain.PublicationState{domain.PublicationStatePushPending, domain.PublicationStateReconciliationRequired} {
		t.Run("fresh_store_commit_sha_fallback_"+string(startState), func(t *testing.T) {
			t.Parallel()
			runID := "run-imp-fb-" + strings.ReplaceAll(string(startState), "_", "-")
			bareDir, patch := setupRecoveryBareRepoAndPatch(t)
			now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
			srcSt, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = srcSt.Close() }()
			if err := srcSt.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := srcSt.SaveDiff(ctx, runID, patch); err != nil {
				t.Fatal(err)
			}
			branch := "oap/" + runID
			srcPub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "src-pr"), Backstop: backstop}}
			srcPub.failBeforeOpenPR.Store(true)
			srcPipe := &scm.PublishPipeline{Store: srcSt, Publisher: srcPub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := srcPipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Draft: true, Mode: domain.RunModeCraft,
			}); err == nil {
				t.Fatal("expected initial push to stop before OpenPR")
			}
			srcPubs, err := srcSt.ListPublications(ctx, runID)
			if err != nil || len(srcPubs) != 1 || srcPubs[0].CommitSHA == "" {
				t.Fatalf("expected pushed publication with CommitSHA, pubs=%+v err=%v", srcPubs, err)
			}

			// Ingest into a completely fresh store with ExpectedCommitSHA explicitly empty.
			freshSt, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = freshSt.Close() }()
			if err := freshSt.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := freshSt.SaveDiff(ctx, runID, patch); err != nil {
				t.Fatal(err)
			}
			imp := srcPubs[0]
			imp.ID = "pub-fresh-" + string(startState)
			imp.State = startState
			imp.ExpectedCommitSHA = ""
			imp.Verified = false
			imp.VerifyEvidence = domain.VerifyEvidence{}
			imp.UpdatedAt = now.Add(time.Second)
			if _, created, err := freshSt.RecordPublicationReceipt(ctx, imp); err != nil || !created {
				t.Fatalf("expected fresh receipt created, created=%v err=%v", created, err)
			}
			checkPre, found, _ := freshSt.GetPublicationByID(ctx, imp.ID)
			if !found || checkPre.ExpectedCommitSHA != "" || checkPre.CommitSHA != srcPubs[0].CommitSHA {
				t.Fatalf("expected empty ExpectedCommitSHA precondition before resume, found=%v pub=%+v", found, checkPre)
			}

			dstPub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "dst-pr"), Backstop: backstop}}
			dstPipe := &scm.PublishPipeline{Store: freshSt, Publisher: dstPub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := dstPipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: imp.ID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Draft: true, Mode: domain.RunModeCraft,
			}); err != nil {
				t.Fatalf("expected CommitSHA fallback recovery to succeed for %s, got %v", startState, err)
			}
			after, found, _ := freshSt.GetPublicationByID(ctx, imp.ID)
			if !found || after.State != domain.PublicationStatePublished || after.ExpectedCommitSHA != srcPubs[0].CommitSHA {
				t.Fatalf("expected published with normalized ExpectedCommitSHA, found=%v pub=%+v", found, after)
			}
		})
	}

	// Case 7: Recovery of existing pushed commit missing CommitTimestamp fails closed
	// WITHOUT fabricating or persisting a replacement timestamp.
	t.Run("missing_timestamp_does_not_fabricate", func(t *testing.T) {
		t.Parallel()
		runID := "run-imp-no-ts"
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		srcSt, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srcSt.Close() }()
		if err := srcSt.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := srcSt.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		branch := "oap/" + runID
		srcPub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "src-pr"), Backstop: backstop}}
		srcPub.failBeforeOpenPR.Store(true)
		srcPipe := &scm.PublishPipeline{Store: srcSt, Publisher: srcPub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := srcPipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft,
		}); err == nil {
			t.Fatal("expected initial push to stop before OpenPR")
		}
		srcPubs, err := srcSt.ListPublications(ctx, runID)
		if err != nil || len(srcPubs) != 1 {
			t.Fatalf("expected 1 publication, pubs=%+v err=%v", srcPubs, err)
		}
		freshSt, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = freshSt.Close() }()
		if err := freshSt.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := freshSt.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		noTS := srcPubs[0]
		noTS.ID = "pub-imp-no-ts"
		noTS.State = domain.PublicationStatePushed
		noTS.CommitTimestamp = ""
		noTS.UpdatedAt = now.Add(time.Second)
		if _, _, err := freshSt.RecordPublicationReceipt(ctx, noTS); err != nil {
			t.Fatal(err)
		}
		dstPub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "dst-pr"), Backstop: backstop}}
		dstPipe := &scm.PublishPipeline{Store: freshSt, Publisher: dstPub, Backstop: backstop, Now: func() time.Time { return now.Add(time.Hour) }}
		if _, err := dstPipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: noTS.ID,
			Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked for missing CommitTimestamp on recovery, got %v", err)
		}
		got, found, _ := freshSt.GetPublicationByID(ctx, noTS.ID)
		if !found || got.State != domain.PublicationStateReconciliationRequired || got.CommitTimestamp != "" {
			t.Fatalf("expected reconciliation_required with empty CommitTimestamp preserved, found=%v pub=%+v", found, got)
		}
	})

	// Case 8: Imported receipt pointing at an ancestor commit before a base-branch .oap.yaml
	// policy tightening must enforce the trusted base-branch tip policy, not the ancestor's.
	t.Run("ancestor_before_policy_tightening", func(t *testing.T) {
		t.Parallel()
		runID := "run-imp-tip-policy"
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		work := t.TempDir()
		runGit := func(dir string, args ...string) string {
			t.Helper()
			cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test fixture git invocation in temp dir (2026-12-19)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=oap-test", "GIT_AUTHOR_EMAIL=test@local",
				"GIT_COMMITTER_NAME=oap-test", "GIT_COMMITTER_EMAIL=test@local",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
			}
			return strings.TrimSpace(string(out))
		}
		runGit(work, "clone", "-q", bareDir, "wt")
		wt := filepath.Join(work, "wt")
		ancestorSHA := runGit(wt, "rev-parse", "HEAD")
		// Tighten main tip .oap.yaml to deny the file modified by patch (app.txt).
		if err := os.WriteFile(filepath.Join(wt, ".oap.yaml"), []byte("denied_paths:\n  - \"app.txt\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(wt, "add", ".oap.yaml")
		runGit(wt, "commit", "-m", "tighten denied_paths")
		runGit(wt, "push", "origin", "main")

		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		st, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		patchSum := sha256.Sum256(patch)
		patchSHA := hex.EncodeToString(patchSum[:])
		canonTarget := "remote=" + filepath.Clean(bareDir) + "|repo=" + filepath.Clean(bareDir)
		title := "oap: changes from " + runID

		// Even if an imported receipt carries the tightened tip's PolicyDigest while referencing
		// the permissive ancestor BaseCommit, the trusted tip's denied_paths must block it.
		for _, tc := range []struct {
			name   string
			denied []string
		}{
			{"ancestor_policy_digest", nil},
			{"tip_policy_digest", []string{"app.txt"}},
		} {
			policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, tc.denied, nil, nil, nil)
			policySum := sha256.Sum256([]byte(policyCanon))
			policyDigest := hex.EncodeToString(policySum[:])
			intent := domain.PublishIntent{
				RunID: runID, Action: domain.GateActionPublish,
				PatchSHA256: patchSHA, BaseCommit: ancestorSHA,
				Publisher: "git-local", CanonicalTarget: canonTarget,
				HeadBranch: "oap/" + runID + "-" + tc.name, BaseBranch: "main",
				Title: title, Draft: true, PolicyDigest: policyDigest,
			}
			intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
			pubID := "pub-tip-" + tc.name
			if _, _, err := st.RecordPublicationReceipt(ctx, domain.Publication{
				ID: pubID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
				State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
				PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
				Publisher: "git-local", Repo: bareDir, Remote: bareDir,
				HeadBranch: intent.HeadBranch, BaseBranch: "main", BaseCommit: ancestorSHA,
				PatchSHA256: patchSHA, Title: title, Draft: true,
				CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubID,
				Repo: bareDir, Remote: bareDir, Branch: intent.HeadBranch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft,
			}); !errors.Is(err, security.ErrPathDenied) {
				t.Fatalf("%s: expected ErrPathDenied from tightened tip policy, got %v", tc.name, err)
			}
			if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
				t.Fatalf("%s: expected 0 push/PR calls, push=%d pr=%d", tc.name, pub.pushCalls.Load(), pub.openPRCalls.Load())
			}
		}
	})

	// Case 9: Published imported receipts retain remote verification evidence in the store
	// for inspection, but both explicit resume and implicit intent lookup return
	// ImportedReceipt=true with Verified=false and empty VerifyEvidence.
	t.Run("published_imported_receipt_clears_host_verified", func(t *testing.T) {
		t.Parallel()
		runID := "run-imp-pub-fast"
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		srcSt, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srcSt.Close() }()
		if err := srcSt.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := srcSt.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		branch := "oap/" + runID
		srcPub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "src-pr"), Backstop: backstop}}
		srcPipe := &scm.PublishPipeline{Store: srcSt, Publisher: srcPub, Backstop: backstop, Now: func() time.Time { return now }}
		srcRes, err := srcPipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft,
		})
		if err != nil {
			t.Fatalf("seed publish failed: %v", err)
		}
		origPub, found, err := srcSt.GetPublicationByID(ctx, srcRes.PublicationID)
		if err != nil || !found {
			t.Fatalf("missing seed publication: found=%v err=%v", found, err)
		}

		// Ingest as a published imported receipt claiming Verified=true with VerifyEvidence.
		freshSt, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = freshSt.Close() }()
		if err := freshSt.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := freshSt.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		imp := origPub
		imp.ID = "pub-imp-published-fast"
		imp.Verified = true
		imp.VerifyEvidence = domain.VerifyEvidence{
			Runner:      "direct",
			BaseCommit:  origPub.BaseCommit,
			PatchSHA256: origPub.PatchSHA256,
			Verified:    true,
			Command:     "echo remote-only",
		}
		imp.UpdatedAt = now.Add(time.Second)
		if _, created, err := freshSt.RecordPublicationReceipt(ctx, imp); err != nil || !created {
			t.Fatalf("expected published imported receipt stored, created=%v err=%v", created, err)
		}

		dstPub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "dst-pr"), Backstop: backstop}}
		dstPipe := &scm.PublishPipeline{Store: freshSt, Publisher: dstPub, Backstop: backstop, Now: func() time.Time { return now }}

		// Explicit resume fast path.
		resExplicit, err := dstPipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: imp.ID,
			Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft,
		})
		if err != nil {
			t.Fatalf("explicit resume fast path failed: %v", err)
		}
		if !resExplicit.ImportedReceipt || resExplicit.Verified || resExplicit.VerifyEvidence.Command != "" || resExplicit.VerifyEvidence.Verified {
			t.Fatalf("expected explicit imported published result to clear host verification, got %+v", resExplicit)
		}

		// Implicit intent lookup fast path.
		resImplicit, err := dstPipe.Execute(ctx, scm.PublishRequest{
			RunID: runID,
			Repo:  bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft,
		})
		if err != nil {
			t.Fatalf("implicit intent lookup fast path failed: %v", err)
		}
		if !resImplicit.ImportedReceipt || resImplicit.Verified || resImplicit.VerifyEvidence.Command != "" || resImplicit.VerifyEvidence.Verified {
			t.Fatalf("expected implicit imported published result to clear host verification, got %+v", resImplicit)
		}

		// Stored receipt retains remote verification metadata for inspection.
		stored, found, err := freshSt.GetPublicationByID(ctx, imp.ID)
		if err != nil || !found || !stored.Verified || !stored.VerifyEvidence.Verified || stored.VerifyEvidence.Command != "echo remote-only" {
			t.Fatalf("expected stored imported receipt to preserve remote verify metadata, found=%v pub=%+v err=%v", found, stored, err)
		}
	})

	// Case 10: After an imported publication is adopted and interrupted before push
	// (clearing OriginPublicationID), a subsequent retry must still enforce trusted-tip
	// .oap.yaml policy: tightening main blocks the retry, and an unchanged tip policy
	// differing from the ancestor preserves the intent digest across retries.
	t.Run("post_adoption_retry_enforces_trusted_tip_policy", func(t *testing.T) {
		t.Parallel()
		runGit := func(t *testing.T, dir string, args ...string) string {
			t.Helper()
			cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test fixture git invocation in temp dir (2026-12-19)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=oap-test", "GIT_AUTHOR_EMAIL=test@local",
				"GIT_COMMITTER_NAME=oap-test", "GIT_COMMITTER_EMAIL=test@local",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
			}
			return strings.TrimSpace(string(out))
		}

		// Subcase A: interrupt before push -> tighten main to deny app.txt -> retry blocked.
		t.Run("tightened_after_interrupt", func(t *testing.T) {
			t.Parallel()
			runID := "run-imp-retry-tight"
			bareDir, patch := setupRecoveryBareRepoAndPatch(t)
			work := t.TempDir()
			runGit(t, work, "clone", "-q", bareDir, "wt")
			wt := filepath.Join(work, "wt")
			baseSHA := runGit(t, wt, "rev-parse", "HEAD")

			now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
			st, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			if err := st.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveDiff(ctx, runID, patch); err != nil {
				t.Fatal(err)
			}
			patchSum := sha256.Sum256(patch)
			patchSHA := hex.EncodeToString(patchSum[:])
			policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, nil, nil, nil)
			policySum := sha256.Sum256([]byte(policyCanon))
			policyDigest := hex.EncodeToString(policySum[:])
			canonTarget := "remote=" + filepath.Clean(bareDir) + "|repo=" + filepath.Clean(bareDir)
			title := "oap: changes from " + runID
			branch := "oap/" + runID
			intent := domain.PublishIntent{
				RunID: runID, Action: domain.GateActionPublish,
				PatchSHA256: patchSHA, BaseCommit: baseSHA,
				Publisher: "git-local", CanonicalTarget: canonTarget,
				HeadBranch: branch, BaseBranch: "main",
				Title: title, Draft: true, PolicyDigest: policyDigest,
			}
			intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
			pubID := "pub-retry-tight"
			if _, _, err := st.RecordPublicationReceipt(ctx, domain.Publication{
				ID: pubID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
				State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
				PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
				Publisher: "git-local", Repo: bareDir, Remote: bareDir,
				HeadBranch: branch, BaseBranch: "main", BaseCommit: baseSHA,
				PatchSHA256: patchSHA, Title: title, Draft: true,
				CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}

			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
			pub.failBeforePush.Store(true)
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft,
			}); err == nil {
				t.Fatal("expected simulated interruption before PushBranch")
			}

			// Now tighten main tip to deny app.txt and retry the adopted publication.
			if err := os.WriteFile(filepath.Join(wt, ".oap.yaml"), []byte("denied_paths:\n  - \"app.txt\"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			runGit(t, wt, "add", ".oap.yaml")
			runGit(t, wt, "commit", "-m", "tighten after interrupt")
			runGit(t, wt, "push", "origin", "main")

			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft,
			}); !errors.Is(err, security.ErrPathDenied) {
				t.Fatalf("expected ErrPathDenied after tightening main post-adoption, got %v", err)
			}
			if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
				t.Fatalf("expected 0 push/PR calls, push=%d pr=%d", pub.pushCalls.Load(), pub.openPRCalls.Load())
			}
		})

		t.Run("rewound_base_after_adoption_blocked", func(t *testing.T) {
			t.Parallel()
			runID := "run-imp-retry-rewind"
			bareDir, patch := setupRecoveryBareRepoAndPatch(t)
			work := t.TempDir()
			runGit(t, work, "clone", "-q", bareDir, "wt")
			wt := filepath.Join(work, "wt")
			common := runGit(t, wt, "rev-parse", "HEAD")
			if err := os.WriteFile(filepath.Join(wt, "extra.txt"), []byte("historical\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			runGit(t, wt, "add", "extra.txt")
			runGit(t, wt, "commit", "-m", "historical")
			runGit(t, wt, "push", "origin", "main", "HEAD:refs/heads/saved")
			baseSHA := runGit(t, wt, "rev-parse", "HEAD")

			backstop := security.NewSecretBackstop()
			st, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
			if err := st.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: bareDir, Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveDiff(ctx, runID, patch); err != nil {
				t.Fatal(err)
			}
			patchSum := sha256.Sum256(patch)
			patchSHA := hex.EncodeToString(patchSum[:])
			branch := "oap/" + runID
			title := "rewind post adoption"
			policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, nil, nil, nil)
			policySum := sha256.Sum256([]byte(policyCanon))
			policyDigest := hex.EncodeToString(policySum[:])
			canonTarget := "remote=" + filepath.Clean(bareDir) + "|repo=" + filepath.Clean(bareDir)
			intent := domain.PublishIntent{
				RunID: runID, Action: domain.GateActionPublish,
				PatchSHA256: patchSHA, BaseCommit: baseSHA,
				Publisher: "git-local", CanonicalTarget: canonTarget,
				HeadBranch: branch, BaseBranch: "main",
				Title: title, Draft: true, PolicyDigest: policyDigest,
			}
			intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
			const pubID = "pub-imp-rewind-1"
			if _, _, err := st.RecordPublicationReceipt(ctx, domain.Publication{
				ID: pubID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
				State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
				PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
				Publisher: "git-local", Repo: bareDir, Remote: bareDir,
				HeadBranch: branch, BaseBranch: "main", BaseCommit: baseSHA,
				PatchSHA256: patchSHA, Title: title, Draft: true,
				CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
			pub.failBeforePush.Store(true)
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft,
			}); err == nil {
				t.Fatal("expected simulated interruption before PushBranch")
			}
			// Rewind main so the adopted publication's base_commit is no longer an ancestor.
			runGit(t, bareDir, "update-ref", "refs/heads/main", common)
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft,
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked after rewinding base branch post-adoption, got %v", err)
			}
			if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
				t.Fatalf("expected 0 push/PR calls after base rewind, push=%d pr=%d", pub.pushCalls.Load(), pub.openPRCalls.Load())
			}
		})

		t.Run("base_branch_deleted_with_same_named_tag_blocked", func(t *testing.T) {
			t.Parallel()
			runID := "run-imp-base-tag"
			bareDir, patch := setupRecoveryBareRepoAndPatch(t)
			work := t.TempDir()
			runGit(t, work, "clone", "-q", bareDir, "wt")
			wt := filepath.Join(work, "wt")
			baseSHA := runGit(t, wt, "rev-parse", "HEAD")

			now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
			st, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			if err := st.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: bareDir, Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveDiff(ctx, runID, patch); err != nil {
				t.Fatal(err)
			}
			patchSum := sha256.Sum256(patch)
			patchSHA := hex.EncodeToString(patchSum[:])
			branch := "oap/" + runID
			title := "base tag spoof"
			policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, nil, nil, nil)
			policySum := sha256.Sum256([]byte(policyCanon))
			policyDigest := hex.EncodeToString(policySum[:])
			canonTarget := "remote=" + filepath.Clean(bareDir) + "|repo=" + filepath.Clean(bareDir)
			intent := domain.PublishIntent{
				RunID: runID, Action: domain.GateActionPublish,
				PatchSHA256: patchSHA, BaseCommit: baseSHA,
				Publisher: "git-local", CanonicalTarget: canonTarget,
				HeadBranch: branch, BaseBranch: "main",
				Title: title, Draft: true, PolicyDigest: policyDigest,
			}
			intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
			const pubID = "pub-imp-base-tag"
			if _, _, err := st.RecordPublicationReceipt(ctx, domain.Publication{
				ID: pubID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
				State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
				PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
				Publisher: "git-local", Repo: bareDir, Remote: bareDir,
				HeadBranch: branch, BaseBranch: "main", BaseCommit: baseSHA,
				PatchSHA256: patchSHA, Title: title, Draft: true,
				CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			// Create refs/tags/main at baseSHA and delete refs/heads/main so clone --branch main detaches on the tag.
			runGit(t, bareDir, "tag", "main", baseSHA)
			runGit(t, bareDir, "update-ref", "-d", "refs/heads/main")
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft,
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked when refs/heads/main deleted leaving refs/tags/main, got %v", err)
			}
			if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
				t.Fatalf("expected 0 push/PR calls when base ref is a tag, push=%d pr=%d", pub.pushCalls.Load(), pub.openPRCalls.Load())
			}
		})

		t.Run("base_branch_changed_during_verify_blocked", func(t *testing.T) {
			t.Parallel()
			const runID = "run-base-changed-verify"
			st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
			branch := "oap/" + runID
			srcDiff, hasDiff, err := st.GetDiff(ctx, runID)
			if err != nil || !hasDiff {
				t.Fatalf("expected fixture diff, hasDiff=%v err=%v", hasDiff, err)
			}
			craftSt, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = craftSt.Close() })
			if err := craftSt.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := craftSt.SaveDiff(ctx, runID, srcDiff); err != nil {
				t.Fatal(err)
			}
			otherWork := t.TempDir()
			runGit(t, otherWork, "clone", "-q", bareDir, "wt")
			wt := filepath.Join(otherWork, "wt")
			if err := os.WriteFile(filepath.Join(wt, "other.txt"), []byte("unrelated\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			runGit(t, wt, "add", "other.txt")
			runGit(t, wt, "commit", "-q", "-m", "unrelated")
			otherSHA := runGit(t, wt, "rev-parse", "HEAD")
			runGit(t, wt, "push", "-q", "origin", "HEAD:refs/heads/unrelated")

			flagFile := filepath.Join(t.TempDir(), "flip-base")
			verifyCmd := fmt.Sprintf("if [ -f %s ]; then git -C %s update-ref refs/heads/main %s; fi", flagFile, bareDir, otherSHA)
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
			pub.failAfterPush.Store(true)
			pipe := &scm.PublishPipeline{Store: craftSt, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "base moved verify", Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); err == nil {
				t.Fatal("expected initial publish to fail after push")
			}
			pubs, err := craftSt.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 {
				t.Fatalf("expected 1 push_pending publication, pubs=%+v err=%v", pubs, err)
			}
			pubs[0].Verified = false
			pubs[0].VerifyEvidence = domain.VerifyEvidence{}
			if err := craftSt.UpsertPublication(ctx, pubs[0]); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(flagFile, []byte("1"), 0o600); err != nil {
				t.Fatal(err)
			}
			pub.failAfterPush.Store(false)
			pub.openPRCalls.Store(0)
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "base moved verify", Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked when base branch changed during recovery verify, got %v", err)
			}
			after, found, err := craftSt.GetPublicationByID(ctx, pubs[0].ID)
			if err != nil || !found || after.State != domain.PublicationStateReconciliationRequired || after.LastError != "base_branch_changed" {
				t.Fatalf("expected reconciliation_required (base_branch_changed), found=%v pub=%+v err=%v", found, after, err)
			}
			if pub.openPRCalls.Load() != 0 {
				t.Fatalf("expected 0 PR calls after base branch changed during verify, got %d", pub.openPRCalls.Load())
			}
		})

		// Subcase B: tip policy differs from ancestor -> interrupt before push -> retry succeeds
		// without spurious intent-digest mismatch.
		t.Run("unchanged_tip_policy_preserves_digest", func(t *testing.T) {
			t.Parallel()
			runID := "run-imp-retry-digest"
			bareDir, patch := setupRecoveryBareRepoAndPatch(t)
			work := t.TempDir()
			runGit(t, work, "clone", "-q", bareDir, "wt")
			wt := filepath.Join(work, "wt")
			ancestorSHA := runGit(t, wt, "rev-parse", "HEAD")
			if err := os.WriteFile(filepath.Join(wt, ".oap.yaml"), []byte("denied_paths:\n  - \"other.txt\"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			runGit(t, wt, "add", ".oap.yaml")
			runGit(t, wt, "commit", "-m", "tip policy denies unrelated file")
			runGit(t, wt, "push", "origin", "main")

			now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
			st, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			if err := st.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveDiff(ctx, runID, patch); err != nil {
				t.Fatal(err)
			}
			patchSum := sha256.Sum256(patch)
			patchSHA := hex.EncodeToString(patchSum[:])
			policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, []string{"other.txt"}, nil, nil, nil)
			policySum := sha256.Sum256([]byte(policyCanon))
			policyDigest := hex.EncodeToString(policySum[:])
			canonTarget := "remote=" + filepath.Clean(bareDir) + "|repo=" + filepath.Clean(bareDir)
			title := "oap: changes from " + runID
			branch := "oap/" + runID
			intent := domain.PublishIntent{
				RunID: runID, Action: domain.GateActionPublish,
				PatchSHA256: patchSHA, BaseCommit: ancestorSHA,
				Publisher: "git-local", CanonicalTarget: canonTarget,
				HeadBranch: branch, BaseBranch: "main",
				Title: title, Draft: true, PolicyDigest: policyDigest,
			}
			intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
			pubID := "pub-retry-digest"
			if _, _, err := st.RecordPublicationReceipt(ctx, domain.Publication{
				ID: pubID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
				State: domain.PublicationStateFailed, Mode: domain.RunModeCraft,
				PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
				Publisher: "git-local", Repo: bareDir, Remote: bareDir,
				HeadBranch: branch, BaseBranch: "main", BaseCommit: ancestorSHA,
				PatchSHA256: patchSHA, Title: title, Draft: true,
				CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}

			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
			pub.failBeforePush.Store(true)
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft,
			}); err == nil {
				t.Fatal("expected simulated interruption before PushBranch")
			}

			res, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft,
			})
			if err != nil {
				t.Fatalf("expected retry with unchanged tip policy to succeed, got %v", err)
			}
			if res.State != domain.PublicationStatePublished || pub.pushCalls.Load() != 1 || pub.openPRCalls.Load() != 1 {
				t.Fatalf("unexpected retry outcome: res=%+v push=%d pr=%d", res, pub.pushCalls.Load(), pub.openPRCalls.Load())
			}
		})

		// Subcase C: interrupted verified attempt -> trusted tip requires a different
		// Dockerfile (same verify command) -> retry must NOT reuse stale Verified state.
		t.Run("verify_env_change_rejected", func(t *testing.T) {
			t.Parallel()
			runID := "run-imp-retry-env"
			bareDir, patch := setupRecoveryBareRepoAndPatch(t)
			work := t.TempDir()
			runGit(t, work, "clone", "-q", bareDir, "wt")
			wt := filepath.Join(work, "wt")

			now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
			st, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			if err := st.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveDiff(ctx, runID, patch); err != nil {
				t.Fatal(err)
			}
			branch := "oap/" + runID
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
			pub.failBeforeOpenPR.Store(true)
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Draft: true, Mode: domain.RunModeCraft, VerifyCommand: "true", VerifyRunner: "direct",
			}); err == nil {
				t.Fatal("expected initial verified publish to stop before OpenPR")
			}
			pubs, err := st.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || !pubs[0].Verified {
				t.Fatalf("expected 1 verified publication before env change, pubs=%+v err=%v", pubs, err)
			}

			// Change trusted main tip to require a missing Dockerfile while keeping verify command identical.
			if err := os.WriteFile(filepath.Join(wt, ".oap.yaml"), []byte("dockerfile: Dockerfile.missing\nverify: \"true\"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			runGit(t, wt, "add", ".oap.yaml")
			runGit(t, wt, "commit", "-m", "require missing dockerfile for verify")
			runGit(t, wt, "push", "origin", "main")

			pub.failBeforeOpenPR.Store(false)
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Draft: true, Mode: domain.RunModeCraft, VerifyCommand: "true", VerifyRunner: "direct",
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked when verify env (dockerfile/setup/image) changed on tip, got %v", err)
			}
			if pub.openPRCalls.Load() != 0 {
				t.Fatalf("expected 0 OpenPR calls after verify env change, got %d", pub.openPRCalls.Load())
			}
		})
	})

	// Case 11: Absent remote branch during push_pending recovery must NEVER overwrite a
	// pinned commit SHA when CommitTimestamp is missing or the reconstructed SHA mismatches.
	for _, tc := range []struct {
		name            string
		commitTimestamp string
		expectedSHA     string
	}{
		{"absent_remote_missing_timestamp_with_pin", "", strings.Repeat("a", 40)},
		{"absent_remote_mismatched_pin", "2026-12-16T12:00:00Z", strings.Repeat("b", 40)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runID := "run-pin-" + strings.ReplaceAll(tc.name, "_", "-")
			bareDir, patch := setupRecoveryBareRepoAndPatch(t)
			now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
			st, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			if err := st.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveDiff(ctx, runID, patch); err != nil {
				t.Fatal(err)
			}
			baseCmd := exec.CommandContext(ctx, "git", "--git-dir", bareDir, "rev-parse", "main") //nolint:gosec // test fixture git invocation in temp dir (2026-12-19)
			baseOut, err := baseCmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			baseSHA := strings.TrimSpace(string(baseOut))
			patchSum := sha256.Sum256(patch)
			patchSHA := hex.EncodeToString(patchSum[:])
			policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, nil, nil, nil)
			policySum := sha256.Sum256([]byte(policyCanon))
			policyDigest := hex.EncodeToString(policySum[:])
			canonTarget := "remote=" + filepath.Clean(bareDir) + "|repo=" + filepath.Clean(bareDir)
			branch := "oap/" + runID
			title := "oap: changes from " + runID
			intent := domain.PublishIntent{
				RunID: runID, Action: domain.GateActionPublish,
				PatchSHA256: patchSHA, BaseCommit: baseSHA,
				Publisher: "git-local", CanonicalTarget: canonTarget,
				HeadBranch: branch, BaseBranch: "main",
				Title: title, Draft: true, PolicyDigest: policyDigest,
			}
			intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
			pubID := "pub-pin-" + strings.ReplaceAll(tc.name, "_", "-")
			if _, _, err := st.RecordPublicationReceipt(ctx, domain.Publication{
				ID: pubID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
				State: domain.PublicationStatePushPending, Mode: domain.RunModeCraft,
				PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
				Publisher: "git-local", Repo: bareDir, Remote: bareDir,
				HeadBranch: branch, BaseBranch: "main", BaseCommit: baseSHA,
				PatchSHA256: patchSHA, ExpectedCommitSHA: tc.expectedSHA,
				CommitTimestamp: tc.commitTimestamp,
				Title:           title, Draft: true,
				CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now.Add(time.Hour) }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft,
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked for %s, got %v", tc.name, err)
			}
			if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
				t.Fatalf("expected 0 push/PR calls for %s, push=%d pr=%d", tc.name, pub.pushCalls.Load(), pub.openPRCalls.Load())
			}
			after, found, _ := st.GetPublicationByID(ctx, pubID)
			if !found || after.State != domain.PublicationStateReconciliationRequired || after.ExpectedCommitSHA != tc.expectedSHA {
				t.Fatalf("expected reconciliation_required preserving pinned ExpectedCommitSHA=%s, found=%v pub=%+v", tc.expectedSHA, found, after)
			}
		})
	}

	// Case 12: Existing inconsistent pre-effect rows (prepared, reserved, failed) carrying
	// either commit pin or any PR coordinate must be rejected before reservation/timestamp/push/PR.
	for _, preState := range []domain.PublicationState{
		domain.PublicationStatePrepared,
		domain.PublicationStateReserved,
		domain.PublicationStateFailed,
	} {
		for _, pinField := range []string{"expected_commit_sha", "commit_sha", "pr_id", "pr_url", "pr_number"} {
			t.Run(fmt.Sprintf("pre_effect_%s_%s_blocked", preState, pinField), func(t *testing.T) {
				t.Parallel()
				runID := fmt.Sprintf("run-pe-%s-%s", preState, strings.ReplaceAll(pinField, "_", "-"))
				bareDir, patch := setupRecoveryBareRepoAndPatch(t)
				now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
				st, err := openRecoverySQLite(t, backstop)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = st.Close() }()
				if err := st.CreateRun(ctx, domain.Run{
					ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
					Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
				}); err != nil {
					t.Fatal(err)
				}
				if err := st.SaveDiff(ctx, runID, patch); err != nil {
					t.Fatal(err)
				}
				baseOut, err := exec.CommandContext(ctx, "git", "--git-dir", bareDir, "rev-parse", "main").Output() //nolint:gosec // test fixture git invocation in temp dir (2026-12-19)
				if err != nil {
					t.Fatal(err)
				}
				baseSHA := strings.TrimSpace(string(baseOut))
				patchSum := sha256.Sum256(patch)
				patchSHA := hex.EncodeToString(patchSum[:])
				policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, nil, nil, nil)
				policySum := sha256.Sum256([]byte(policyCanon))
				policyDigest := hex.EncodeToString(policySum[:])
				canonTarget := "remote=" + filepath.Clean(bareDir) + "|repo=" + filepath.Clean(bareDir)
				branch := "oap/" + runID
				title := "oap: changes from " + runID
				intent := domain.PublishIntent{
					RunID: runID, Action: domain.GateActionPublish,
					PatchSHA256: patchSHA, BaseCommit: baseSHA,
					Publisher: "git-local", CanonicalTarget: canonTarget,
					HeadBranch: branch, BaseBranch: "main",
					Title: title, Draft: true, PolicyDigest: policyDigest,
				}
				intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
				pubRec := domain.Publication{
					ID: "pub-pe-" + runID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
					State: preState, Mode: domain.RunModeCraft,
					PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
					Publisher: "git-local", Repo: bareDir, Remote: bareDir,
					HeadBranch: branch, BaseBranch: "main", BaseCommit: baseSHA,
					PatchSHA256: patchSHA, Title: title, Draft: true,
					CreatedAt: now, UpdatedAt: now,
				}
				switch pinField {
				case "expected_commit_sha":
					pubRec.ExpectedCommitSHA = strings.Repeat("a", 40)
				case "commit_sha":
					pubRec.CommitSHA = strings.Repeat("b", 40)
				case "pr_id":
					pubRec.PRID = "prior-pr"
				case "pr_url":
					pubRec.PRURL = "https://example.invalid/pr/123"
				case "pr_number":
					pubRec.PRNumber = 123
				}
				if err := st.UpsertPublication(ctx, pubRec); err != nil {
					t.Fatal(err)
				}
				pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
				pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
				if _, err := pipe.Execute(ctx, scm.PublishRequest{
					RunID: runID, ResumePublicationID: pubRec.ID,
					Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
					Title: title, Draft: true, Mode: domain.RunModeCraft,
				}); !errors.Is(err, security.ErrGateBlocked) {
					t.Fatalf("expected ErrGateBlocked for pre-effect %s with %s, got %v", preState, pinField, err)
				}
				if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
					t.Fatalf("expected 0 push/PR calls for pre-effect %s with %s, push=%d pr=%d", preState, pinField, pub.pushCalls.Load(), pub.openPRCalls.Load())
				}
			})
		}
	}

	// Case 13: Existing pinned push_pending row with malformed non-empty CommitTimestamp
	// in real SQLite transitions to reconciliation_required (clearing only the malformed
	// timestamp and preserving both pins) before invoking Git.
	t.Run("absent_remote_malformed_timestamp_with_pin", func(t *testing.T) {
		t.Parallel()
		runID := "run-bad-ts-pin"
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		stateDir := t.TempDir()
		baseSt, err := store.OpenSQLite(stateDir, backstop)
		if err != nil {
			t.Fatal(err)
		}
		if err := baseSt.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			_ = baseSt.Close()
			t.Fatal(err)
		}
		if err := baseSt.SaveDiff(ctx, runID, patch); err != nil {
			_ = baseSt.Close()
			t.Fatal(err)
		}
		baseOut, err := exec.CommandContext(ctx, "git", "--git-dir", bareDir, "rev-parse", "main").Output() //nolint:gosec // test fixture git invocation in temp dir (2026-12-19)
		if err != nil {
			_ = baseSt.Close()
			t.Fatal(err)
		}
		baseSHA := strings.TrimSpace(string(baseOut))
		patchSum := sha256.Sum256(patch)
		patchSHA := hex.EncodeToString(patchSum[:])
		policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, nil, nil, nil)
		policySum := sha256.Sum256([]byte(policyCanon))
		policyDigest := hex.EncodeToString(policySum[:])
		canonTarget := "remote=" + filepath.Clean(bareDir) + "|repo=" + filepath.Clean(bareDir)
		branch := "oap/" + runID
		title := "oap: changes from " + runID
		intent := domain.PublishIntent{
			RunID: runID, Action: domain.GateActionPublish,
			PatchSHA256: patchSHA, BaseCommit: baseSHA,
			Publisher: "git-local", CanonicalTarget: canonTarget,
			HeadBranch: branch, BaseBranch: "main",
			Title: title, Draft: true, PolicyDigest: policyDigest,
		}
		intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
		pinSHA := strings.Repeat("c", 40)
		pubID := "pub-bad-ts-pin"
		if err := baseSt.UpsertPublication(ctx, domain.Publication{
			ID: pubID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
			State: domain.PublicationStatePushPending, Mode: domain.RunModeCraft,
			PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
			Publisher: "git-local", Repo: bareDir, Remote: bareDir,
			HeadBranch: branch, BaseBranch: "main", BaseCommit: baseSHA,
			PatchSHA256: patchSHA, ExpectedCommitSHA: pinSHA, CommitSHA: pinSHA,
			CommitTimestamp: "2026-12-16T12:00:00Z", Title: title, Draft: true,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			_ = baseSt.Close()
			t.Fatal(err)
		}
		_ = baseSt.Close()

		// Corrupt commit_timestamp directly in the real SQLite database to simulate a legacy row.
		pyCmd := exec.CommandContext(ctx, "python3", "-c", //nolint:gosec // test fixture SQLite update via python3 stdlib (2026-12-19)
			"import sqlite3, sys; c=sqlite3.connect(sys.argv[1]); c.execute('UPDATE publications SET commit_timestamp=? WHERE id=?', (sys.argv[2], sys.argv[3])); c.commit(); c.close()",
			filepath.Join(stateDir, "oap.db"), "invalid-date", pubID)
		if out, perr := pyCmd.CombinedOutput(); perr != nil {
			t.Fatalf("failed to corrupt legacy commit_timestamp in SQLite: %v\n%s", perr, string(out))
		}

		reopened, err := store.OpenSQLiteExisting(stateDir, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = reopened.Close() }()
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
		pipe := &scm.PublishPipeline{Store: reopened, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubID,
			Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Title: title, Draft: true, Mode: domain.RunModeCraft,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked for malformed commit_timestamp, got %v", err)
		}
		if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 push/PR calls for malformed commit_timestamp, push=%d pr=%d", pub.pushCalls.Load(), pub.openPRCalls.Load())
		}
		after, found, err := reopened.GetPublicationByID(ctx, pubID)
		if err != nil || !found ||
			after.State != domain.PublicationStateReconciliationRequired ||
			after.LastError != "invalid_commit_timestamp" ||
			after.CommitTimestamp != "" ||
			after.ExpectedCommitSHA != pinSHA ||
			after.CommitSHA != pinSHA {
			t.Fatalf("expected persisted reconciliation_required preserving both pins and cleared timestamp, found=%v pub=%+v err=%v", found, after, err)
		}
	})

	// Case 14: A transient failure persisting push_pending before any external effect must
	// restore pre-effect commit pins before marking failed so retrying the same intent succeeds.
	t.Run("push_pending_transition_failure_allows_same_intent_retry", func(t *testing.T) {
		t.Parallel()
		runID := "run-push-pend-retry"
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		st, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		wrapped := &failOncePushPendingStore{Store: st}
		wrapped.failNext.Store(true)
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
		pipe := &scm.PublishPipeline{Store: wrapped, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		req := scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft,
		}
		if _, err := pipe.Execute(ctx, req); err == nil {
			t.Fatal("expected first publish attempt to fail on transient push_pending write error")
		}
		pubs, err := st.ListPublications(ctx, runID)
		if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStateFailed || pubs[0].ExpectedCommitSHA != "" || pubs[0].CommitSHA != "" {
			t.Fatalf("expected failed pre-effect row with empty commit pins, pubs=%+v err=%v", pubs, err)
		}
		res, err := pipe.Execute(ctx, req)
		if err != nil || res.State != domain.PublicationStatePublished || pub.pushCalls.Load() != 1 || pub.openPRCalls.Load() != 1 {
			t.Fatalf("expected same-intent retry after transient push_pending failure to publish, res=%+v push=%d pr=%d err=%v", res, pub.pushCalls.Load(), pub.openPRCalls.Load(), err)
		}
	})

	// Case 15: Whitespace-only commit_timestamp on a matching remote branch tip must be
	// cleared so real SQLite persists reconciliation_required (preserving both pins).
	t.Run("matching_remote_whitespace_timestamp_with_pin", func(t *testing.T) {
		t.Parallel()
		runID := "run-ws-ts-pin"
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		stateDir := t.TempDir()
		baseSt, err := store.OpenSQLite(stateDir, backstop)
		if err != nil {
			t.Fatal(err)
		}
		if err := baseSt.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			_ = baseSt.Close()
			t.Fatal(err)
		}
		if err := baseSt.SaveDiff(ctx, runID, patch); err != nil {
			_ = baseSt.Close()
			t.Fatal(err)
		}
		branch := "oap/" + runID
		seedPub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "seed-pr"), Backstop: backstop}}
		seedPub.failBeforeOpenPR.Store(true)
		seedPipe := &scm.PublishPipeline{Store: baseSt, Publisher: seedPub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := seedPipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft,
		}); err == nil {
			_ = baseSt.Close()
			t.Fatal("expected initial push to stop before OpenPR")
		}
		pubs, err := baseSt.ListPublications(ctx, runID)
		_ = baseSt.Close()
		if err != nil || len(pubs) != 1 || pubs[0].CommitSHA == "" {
			t.Fatalf("expected 1 pushed publication with CommitSHA, pubs=%+v err=%v", pubs, err)
		}
		pubID := pubs[0].ID
		pinSHA := pubs[0].CommitSHA
		pyCmd := exec.CommandContext(ctx, "python3", "-c", //nolint:gosec // test fixture SQLite update via python3 stdlib (2026-12-19)
			"import sqlite3, sys; c=sqlite3.connect(sys.argv[1]); c.execute('UPDATE publications SET state=?, commit_timestamp=?, expected_commit_sha=? WHERE id=?', ('push_pending', '   ', sys.argv[2], sys.argv[3])); c.commit(); c.close()",
			filepath.Join(stateDir, "oap.db"), pinSHA, pubID)
		if out, perr := pyCmd.CombinedOutput(); perr != nil {
			t.Fatalf("failed to write whitespace commit_timestamp in SQLite: %v\n%s", perr, string(out))
		}
		reopened, err := store.OpenSQLiteExisting(stateDir, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = reopened.Close() }()
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
		pipe := &scm.PublishPipeline{Store: reopened, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubID,
			Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked for whitespace commit_timestamp on matching tip, got %v", err)
		}
		if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 push/PR calls for whitespace commit_timestamp, push=%d pr=%d", pub.pushCalls.Load(), pub.openPRCalls.Load())
		}
		after, found, err := reopened.GetPublicationByID(ctx, pubID)
		if err != nil || !found ||
			after.State != domain.PublicationStateReconciliationRequired ||
			after.LastError != "invalid_commit_timestamp" ||
			after.CommitTimestamp != "" ||
			after.ExpectedCommitSHA != pinSHA ||
			after.CommitSHA != pinSHA {
			t.Fatalf("expected persisted reconciliation_required with cleared whitespace timestamp and preserved pins, found=%v pub=%+v err=%v", found, after, err)
		}
	})

	// Case 16: Whitespace-only commit_timestamp on a DIVERGENT remote branch tip must still
	// clear the malformed timestamp and persist reconciliation_required before divergence exit.
	t.Run("divergent_remote_whitespace_timestamp_with_pin", func(t *testing.T) {
		t.Parallel()
		runID := "run-div-ws-ts-pin"
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		stateDir := t.TempDir()
		baseSt, err := store.OpenSQLite(stateDir, backstop)
		if err != nil {
			t.Fatal(err)
		}
		if err := baseSt.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			_ = baseSt.Close()
			t.Fatal(err)
		}
		if err := baseSt.SaveDiff(ctx, runID, patch); err != nil {
			_ = baseSt.Close()
			t.Fatal(err)
		}
		branch := "oap/" + runID
		seedPub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "seed-pr"), Backstop: backstop}}
		seedPub.failBeforeOpenPR.Store(true)
		seedPipe := &scm.PublishPipeline{Store: baseSt, Publisher: seedPub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := seedPipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft,
		}); err == nil {
			_ = baseSt.Close()
			t.Fatal("expected initial push to stop before OpenPR")
		}
		pubs, err := baseSt.ListPublications(ctx, runID)
		_ = baseSt.Close()
		if err != nil || len(pubs) != 1 || pubs[0].CommitSHA == "" {
			t.Fatalf("expected 1 pushed publication with CommitSHA, pubs=%+v err=%v", pubs, err)
		}
		pubID := pubs[0].ID
		pinSHA := pubs[0].CommitSHA
		// Move the remote branch back to main so the remote tip diverges from pinSHA.
		moveCmd := exec.CommandContext(ctx, "git", "--git-dir", bareDir, "update-ref", "refs/heads/"+branch, pubs[0].BaseCommit) //nolint:gosec // test fixture git invocation in temp dir (2026-12-19)
		if out, merr := moveCmd.CombinedOutput(); merr != nil {
			t.Fatalf("failed to diverge remote branch: %v\n%s", merr, string(out))
		}
		pyCmd := exec.CommandContext(ctx, "python3", "-c", //nolint:gosec // test fixture SQLite update via python3 stdlib (2026-12-19)
			"import sqlite3, sys; c=sqlite3.connect(sys.argv[1]); c.execute('UPDATE publications SET state=?, commit_timestamp=?, expected_commit_sha=? WHERE id=?', ('push_pending', '   ', sys.argv[2], sys.argv[3])); c.commit(); c.close()",
			filepath.Join(stateDir, "oap.db"), pinSHA, pubID)
		if out, perr := pyCmd.CombinedOutput(); perr != nil {
			t.Fatalf("failed to write whitespace commit_timestamp in SQLite: %v\n%s", perr, string(out))
		}
		reopened, err := store.OpenSQLiteExisting(stateDir, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = reopened.Close() }()
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
		pipe := &scm.PublishPipeline{Store: reopened, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubID,
			Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked for whitespace commit_timestamp on divergent tip, got %v", err)
		}
		if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 push/PR calls on divergent tip, push=%d pr=%d", pub.pushCalls.Load(), pub.openPRCalls.Load())
		}
		after, found, err := reopened.GetPublicationByID(ctx, pubID)
		if err != nil || !found ||
			after.State != domain.PublicationStateReconciliationRequired ||
			after.LastError != "invalid_commit_timestamp" ||
			after.CommitTimestamp != "" ||
			after.ExpectedCommitSHA != pinSHA ||
			after.CommitSHA != pinSHA {
			t.Fatalf("expected persisted reconciliation_required with cleared whitespace timestamp and preserved pins on divergent tip, found=%v pub=%+v err=%v", found, after, err)
		}
	})
}

type failOncePushPendingStore struct {
	store.Store
	failNext atomic.Bool
}

func (f *failOncePushPendingStore) TransitionPublication(ctx context.Context, pub domain.Publication, ownerID string, expectedState domain.PublicationState, lockTTL time.Duration, now time.Time) error {
	if pub.State == domain.PublicationStatePushPending && f.failNext.Swap(false) {
		return security.UpstreamFailedError("transient push_pending persistence error")
	}
	return f.Store.TransitionPublication(ctx, pub, ownerID, expectedState, lockTTL, now)
}

type countingDirectRunner struct {
	inner     sandbox.DirectRunner
	execCalls atomic.Int32
}

func (c *countingDirectRunner) Name() string { return "counting-direct" }

func (c *countingDirectRunner) Prepare(ctx context.Context, spec sandbox.SandboxSpec) (*sandbox.PreparedEnv, error) {
	return c.inner.Prepare(ctx, spec)
}

func (c *countingDirectRunner) Start(ctx context.Context, env *sandbox.PreparedEnv) (*sandbox.Instance, error) {
	return c.inner.Start(ctx, env)
}

func (c *countingDirectRunner) Exec(ctx context.Context, inst *sandbox.Instance, req sandbox.ExecRequest) (int, error) {
	c.execCalls.Add(1)
	return c.inner.Exec(ctx, inst, req)
}

func (c *countingDirectRunner) ExtractDiff(ctx context.Context, inst *sandbox.Instance) ([]byte, error) {
	return c.inner.ExtractDiff(ctx, inst)
}

func (c *countingDirectRunner) Destroy(ctx context.Context, inst *sandbox.Instance) error {
	return c.inner.Destroy(ctx, inst)
}

func TestVerifyRunnerBindingAndLegacyV5IntentRecovery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()

	runGit := func(t *testing.T, dir string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test fixture git invocation in temp dir (2026-12-19)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=oap-test", "GIT_AUTHOR_EMAIL=test@local",
			"GIT_COMMITTER_NAME=oap-test", "GIT_COMMITTER_EMAIL=test@local",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	t.Run("injected_command_runner_swap_rejected", func(t *testing.T) {
		t.Parallel()
		runID := "run-cmd-swap"
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		work := t.TempDir()
		runGit(t, work, "clone", "-q", bareDir, "wt")
		baseSHA := runGit(t, filepath.Join(work, "wt"), "rev-parse", "HEAD")
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		st, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		patchSum := sha256.Sum256(patch)
		patchSHA := hex.EncodeToString(patchSum[:])
		branch := "oap/" + runID
		title := "oap: changes from " + runID
		canonTarget := "remote=" + filepath.Clean(bareDir) + "|repo=" + filepath.Clean(bareDir)
		policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, []string{"true"}, nil, nil) +
			`verify.runner="command"` + "\n" +
			`verify.runner_cmd.1="/bin/true"` + "\n"
		policySum := sha256.Sum256([]byte(policyCanon))
		policyDigest := hex.EncodeToString(policySum[:])
		intent := domain.PublishIntent{
			RunID: runID, Action: domain.GateActionPublish,
			PatchSHA256: patchSHA, BaseCommit: baseSHA,
			Publisher: "git-local", CanonicalTarget: canonTarget,
			HeadBranch: branch, BaseBranch: "main",
			Title: title, Draft: true, PolicyDigest: policyDigest,
		}
		intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
		pubID := "pub-cmd-swap"
		if err := st.UpsertPublication(ctx, domain.Publication{
			ID: pubID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
			State: domain.PublicationStatePRPending, Mode: domain.RunModeCraft,
			PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
			Publisher: "git-local", Repo: bareDir, Remote: bareDir,
			HeadBranch: branch, BaseBranch: "main", BaseCommit: baseSHA,
			PatchSHA256: patchSHA, Title: title, Draft: true,
			Verified: true, VerifyCommands: []string{"true"}, VerifyRunner: "auto",
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
		pipe := &scm.PublishPipeline{
			Store:     st,
			Publisher: pub,
			Verifier:  &sandbox.CommandRunner{Command: []string{"/bin/false"}},
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubID,
			Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Title: title, Draft: true, Mode: domain.RunModeCraft, VerifyCommand: "true",
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked when injected CommandRunner changed, got %v", err)
		}
		if pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 OpenPR calls on swapped CommandRunner, got %d", pub.openPRCalls.Load())
		}
	})

	t.Run("injected_docker_default_image_change_rejected", func(t *testing.T) {
		t.Parallel()
		runID := "run-docker-img-swap"
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		work := t.TempDir()
		runGit(t, work, "clone", "-q", bareDir, "wt")
		baseSHA := runGit(t, filepath.Join(work, "wt"), "rev-parse", "HEAD")
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		st, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		patchSum := sha256.Sum256(patch)
		patchSHA := hex.EncodeToString(patchSum[:])
		branch := "oap/" + runID
		title := "oap: changes from " + runID
		canonTarget := "remote=" + filepath.Clean(bareDir) + "|repo=" + filepath.Clean(bareDir)
		policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, []string{"true"}, nil, nil) +
			`verify.runner="docker"` + "\n" +
			`verify.docker_default_image="img:v1"` + "\n"
		policySum := sha256.Sum256([]byte(policyCanon))
		policyDigest := hex.EncodeToString(policySum[:])
		intent := domain.PublishIntent{
			RunID: runID, Action: domain.GateActionPublish,
			PatchSHA256: patchSHA, BaseCommit: baseSHA,
			Publisher: "git-local", CanonicalTarget: canonTarget,
			HeadBranch: branch, BaseBranch: "main",
			Title: title, Draft: true, PolicyDigest: policyDigest,
		}
		intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
		pubID := "pub-docker-swap"
		if err := st.UpsertPublication(ctx, domain.Publication{
			ID: pubID, RunID: runID, IntentDigest: hex.EncodeToString(intentSum[:]),
			State: domain.PublicationStatePRPending, Mode: domain.RunModeCraft,
			PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
			Publisher: "git-local", Repo: bareDir, Remote: bareDir,
			HeadBranch: branch, BaseBranch: "main", BaseCommit: baseSHA,
			PatchSHA256: patchSHA, Title: title, Draft: true,
			Verified: true, VerifyCommands: []string{"true"}, VerifyRunner: "auto",
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
		pipe := &scm.PublishPipeline{
			Store:     st,
			Publisher: pub,
			Verifier:  &sandbox.DockerRunner{DefaultImage: "img:v2"},
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubID,
			Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Title: title, Draft: true, Mode: domain.RunModeCraft, VerifyCommand: "true",
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked when injected DockerRunner DefaultImage changed, got %v", err)
		}
		if pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 OpenPR calls on changed Docker DefaultImage, got %d", pub.openPRCalls.Load())
		}
	})

	t.Run("opaque_custom_runner_forces_reverify", func(t *testing.T) {
		t.Parallel()
		runID := "run-opaque-reverify"
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		st, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		verifier := &countingDirectRunner{}
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
		pub.failBeforeOpenPR.Store(true)
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Verifier: verifier, Backstop: backstop, Now: func() time.Time { return now }}
		branch := "oap/" + runID
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft, VerifyCommand: "true",
		}); err == nil {
			t.Fatal("expected initial publish to stop before OpenPR")
		}
		before := verifier.execCalls.Load()
		pubs, err := st.ListPublications(ctx, runID)
		if err != nil || len(pubs) != 1 || !pubs[0].Verified {
			t.Fatalf("expected 1 verified pr_pending publication, pubs=%+v err=%v", pubs, err)
		}
		pub.failBeforeOpenPR.Store(false)
		res, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubs[0].ID,
			Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
			Draft: true, Mode: domain.RunModeCraft, VerifyCommand: "true",
		})
		if err != nil || res.State != domain.PublicationStatePublished {
			t.Fatalf("expected opaque runner resume to succeed after re-verify, res=%+v err=%v", res, err)
		}
		if verifier.execCalls.Load() <= before {
			t.Fatalf("expected opaque custom runner to re-run verification on resume (before=%d after=%d)", before, verifier.execCalls.Load())
		}
	})

	t.Run("legacy_v5_interrupted_pr_pending_recovery", func(t *testing.T) {
		t.Parallel()
		seedLegacy := func(t *testing.T, runID string, verifyCmd string) (*store.SQLiteStore, string, string, string, string, time.Time) {
			t.Helper()
			bareDir, patch := setupRecoveryBareRepoAndPatch(t)
			now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
			seedSt, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = seedSt.Close() }()
			if err := seedSt.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := seedSt.SaveDiff(ctx, runID, patch); err != nil {
				t.Fatal(err)
			}
			branch := "oap/" + runID
			title := "oap: changes from " + runID
			seedPub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "seed-pr"), Backstop: backstop}}
			seedPub.failBeforeOpenPR.Store(true)
			seedPipe := &scm.PublishPipeline{Store: seedSt, Publisher: seedPub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := seedPipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft, VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); err == nil {
				t.Fatal("expected seed push to stop before OpenPR")
			}
			pubs, err := seedSt.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || !pubs[0].Verified {
				t.Fatalf("expected 1 verified publication, pubs=%+v err=%v", pubs, err)
			}
			// Populate a fresh store with ONLY the v5 legacy PolicyDigest/IntentDigest row
			// (without verify.* lines), mirroring a real upgraded database.
			st, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			if err := st.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveDiff(ctx, runID, patch); err != nil {
				t.Fatal(err)
			}
			legacyPolicyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, []string{verifyCmd}, nil, nil)
			legacyPolicySum := sha256.Sum256([]byte(legacyPolicyCanon))
			legacyPolicyDigest := hex.EncodeToString(legacyPolicySum[:])
			legacyIntent := domain.PublishIntent{
				RunID: runID, Action: domain.GateActionPublish,
				PatchSHA256: pubs[0].PatchSHA256, BaseCommit: pubs[0].BaseCommit,
				Publisher: "git-local", CanonicalTarget: pubs[0].CanonicalTarget,
				HeadBranch: branch, BaseBranch: "main",
				Title: title, Draft: true, PolicyDigest: legacyPolicyDigest,
			}
			legacyIntentSum := sha256.Sum256([]byte(legacyIntent.CanonicalString()))
			legacyID := "pub-legacy-" + runID
			legacyPub := pubs[0]
			legacyPub.ID = legacyID
			legacyPub.PolicyDigest = legacyPolicyDigest
			legacyPub.IntentDigest = hex.EncodeToString(legacyIntentSum[:])
			legacyPub.State = domain.PublicationStatePRPending
			legacyPub.ReservationID = ""
			if err := st.UpsertPublication(ctx, legacyPub); err != nil {
				t.Fatal(err)
			}
			return st, bareDir, branch, title, legacyID, now
		}

		for _, explicit := range []bool{true, false} {
			modeName := "implicit"
			if explicit {
				modeName = "explicit"
			}
			t.Run(modeName+"_reverify_succeeds", func(t *testing.T) {
				t.Parallel()
				marker := filepath.Join(t.TempDir(), "reverified")
				verifyCmd := "touch " + marker
				st, bareDir, branch, title, legacyID, now := seedLegacy(t, "run-v5-"+modeName, verifyCmd)
				_ = os.Remove(marker)
				pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
				pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
				resumeID := ""
				if explicit {
					resumeID = legacyID
				}
				res, err := pipe.Execute(ctx, scm.PublishRequest{
					RunID: "run-v5-" + modeName, ResumePublicationID: resumeID,
					Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
					Title: title, Draft: true, Mode: domain.RunModeCraft, VerifyCommand: verifyCmd, VerifyRunner: "direct",
				})
				if err != nil || res.State != domain.PublicationStatePublished || res.PublicationID != legacyID {
					t.Fatalf("expected legacy %s resume to publish reusing %s, res=%+v err=%v", modeName, legacyID, res, err)
				}
				if _, serr := os.Stat(marker); serr != nil {
					t.Fatalf("expected legacy %s recovery to re-run verification command, statErr=%v", modeName, serr)
				}
			})
		}

		t.Run("failing_reverify_persists_unverified", func(t *testing.T) {
			t.Parallel()
			flag := filepath.Join(t.TempDir(), "fail-now")
			verifyCmd := "test ! -f " + flag
			st, bareDir, branch, title, legacyID, now := seedLegacy(t, "run-v5-fail", verifyCmd)
			if err := os.WriteFile(flag, []byte("1"), 0o600); err != nil {
				t.Fatal(err)
			}
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: "run-v5-fail", ResumePublicationID: legacyID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft, VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); !errors.Is(err, security.ErrVerifyFailed) {
				t.Fatalf("expected ErrVerifyFailed when legacy re-verification fails, got %v", err)
			}
			if pub.openPRCalls.Load() != 0 {
				t.Fatalf("expected 0 OpenPR calls on failed legacy re-verification, got %d", pub.openPRCalls.Load())
			}
			after, found, _ := st.GetPublicationByID(ctx, legacyID)
			if !found || after.State != domain.PublicationStateReconciliationRequired || after.Verified {
				t.Fatalf("expected reconciliation_required with verified=false after failed legacy re-verify, found=%v pub=%+v", found, after)
			}
		})

		t.Run("chore_legacy_reservation_and_gate_enforced", func(t *testing.T) {
			t.Parallel()
			runID := "run-v5-chore-res"
			bareDir, patch := setupRecoveryBareRepoAndPatch(t)
			now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
			budget := &domain.PacingBudget{MaxOutboundPerChannelHour: 1}
			verifyCmd := "true"
			branch := "oap/" + runID
			title := "oap: changes from " + runID

			seedSt, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = seedSt.Close() }()
			if err := seedSt.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := seedSt.SaveDiff(ctx, runID, patch); err != nil {
				t.Fatal(err)
			}
			seedVerifier := &countingDirectRunner{}
			seedPub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "seed-pr"), Backstop: backstop}}
			seedPub.failBeforeOpenPR.Store(true)
			seedPipe := &scm.PublishPipeline{Store: seedSt, Publisher: seedPub, Verifier: seedVerifier, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := seedPipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeChore, VerifyCommand: verifyCmd,
				PacingBudget: budget,
			}); err == nil {
				t.Fatal("expected seed chore publish to stop before OpenPR")
			}
			seedPubs, err := seedSt.ListPublications(ctx, runID)
			if err != nil || len(seedPubs) != 1 || !seedPubs[0].Verified {
				t.Fatalf("expected 1 verified seed chore publication, pubs=%+v err=%v", seedPubs, err)
			}

			setupStore := func(t *testing.T, idSuffix string) (*store.SQLiteStore, string, string, string) {
				t.Helper()
				st, err := openRecoverySQLite(t, backstop)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = st.Close() })
				if err := st.CreateRun(ctx, domain.Run{
					ID: runID, Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
					Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
				}); err != nil {
					t.Fatal(err)
				}
				if err := st.SaveDiff(ctx, runID, patch); err != nil {
					t.Fatal(err)
				}
				legacyPolicyCanon := domain.CanonicalPublishPolicyString(domain.RunModeChore, nil, nil, []string{verifyCmd}, nil, budget)
				legacyPolicySum := sha256.Sum256([]byte(legacyPolicyCanon))
				legacyPolicyDigest := hex.EncodeToString(legacyPolicySum[:])
				legacyIntent := domain.PublishIntent{
					RunID: runID, Action: domain.GateActionPublish, GateKind: domain.GateKindAccountability,
					PatchSHA256: seedPubs[0].PatchSHA256, BaseCommit: seedPubs[0].BaseCommit,
					Publisher: "git-local", CanonicalTarget: seedPubs[0].CanonicalTarget,
					HeadBranch: branch, BaseBranch: "main",
					Title: title, Draft: true, PolicyDigest: legacyPolicyDigest,
				}
				legacyIntentSum := sha256.Sum256([]byte(legacyIntent.CanonicalString()))
				legacyIntentDigest := hex.EncodeToString(legacyIntentSum[:])
				resID := "res-v5-chore-" + idSuffix
				// Seed reservation 10m before recovery so CountOutboundEventsSince(now-5m)
				// strictly measures the committed outbound event rather than a leaked reservation.
				if err := st.ReservePublish(ctx, resID, runID, "git-local", legacyIntentDigest, domain.RunModeChore, budget, now.Add(-10*time.Minute)); err != nil {
					t.Fatal(err)
				}
				legacyID := "pub-legacy-" + runID + "-" + idSuffix
				legacyPub := seedPubs[0]
				legacyPub.ID = legacyID
				legacyPub.Mode = domain.RunModeChore
				legacyPub.GateKind = domain.GateKindAccountability
				legacyPub.Channel = "git-local"
				legacyPub.PolicyDigest = legacyPolicyDigest
				legacyPub.IntentDigest = legacyIntentDigest
				legacyPub.State = domain.PublicationStatePRPending
				legacyPub.ReservationID = resID
				if err := st.UpsertPublication(ctx, legacyPub); err != nil {
					t.Fatal(err)
				}
				return st, legacyID, resID, legacyIntentDigest
			}

			// Subcase 1: missing approval MUST enqueue a real BlockedGateID (not hit pacing
			// limit against its own reservation); approving that gate via ResolveGate permits
			// fresh verification, reuses the original reservation, and emits 1 outbound event.
			st, legacyID, resID, _ := setupStore(t, "enqueue")
			verifier := &countingDirectRunner{}
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Verifier: verifier, Backstop: backstop, Now: func() time.Time { return now }}
			req := scm.PublishRequest{
				RunID: runID, ResumePublicationID: legacyID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeChore, VerifyCommand: verifyCmd,
				PacingBudget: budget, RequireApprovedGate: true, GateKind: domain.GateKindAccountability,
			}
			blockedRes, err := pipe.Execute(ctx, req)
			if !errors.Is(err, security.ErrGateBlocked) || blockedRes.BlockedGateID == "" {
				t.Fatalf("expected ErrGateBlocked with non-empty BlockedGateID (not pacing limit), res=%+v err=%v", blockedRes, err)
			}
			if verifier.execCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
				t.Fatalf("expected 0 verify/PR calls before gate approval, verify=%d pr=%d", verifier.execCalls.Load(), pub.openPRCalls.Load())
			}
			if _, err := st.ResolveGate(ctx, blockedRes.BlockedGateID, domain.GateDecisionApproved, "reviewer", "ok", now); err != nil {
				t.Fatal(err)
			}
			res, err := pipe.Execute(ctx, req)
			if err != nil || res.State != domain.PublicationStatePublished || res.PublicationID != legacyID {
				t.Fatalf("expected approved legacy chore resume to publish reusing %s, res=%+v err=%v", legacyID, res, err)
			}
			if verifier.execCalls.Load() == 0 {
				t.Fatalf("expected fresh verification on legacy chore recovery, got 0 exec calls")
			}
			after, found, err := st.GetPublicationByID(ctx, legacyID)
			if err != nil || !found || after.ReservationID != resID {
				t.Fatalf("expected original reservation %s reused, found=%v pub=%+v err=%v", resID, found, after, err)
			}
			outbound, err := st.CountOutboundEventsSince(ctx, "git-local", now.Add(-5*time.Minute))
			if err != nil || outbound != 1 {
				t.Fatalf("expected exactly 1 committed outbound event after legacy chore recovery, got %d err=%v", outbound, err)
			}

			// Subcase 2: pre-existing legacy-intent approval also permits fresh verification,
			// reuses the original reservation, and emits exactly 1 outbound event.
			stPre, legacyPreID, resPreID, legacyPreDigest := setupStore(t, "pre")
			if err := stPre.CreateGate(ctx, domain.Gate{
				ID: "gate-legacy-v5-pre", RunID: runID, Kind: domain.GateKindAccountability,
				Reason: "approve legacy publish", Decision: domain.GateDecisionPending,
				Metadata:  map[string]string{"action": string(domain.GateActionPublish), "intent_digest": legacyPreDigest},
				CreatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := stPre.ResolveGate(ctx, "gate-legacy-v5-pre", domain.GateDecisionApproved, "reviewer", "ok", now); err != nil {
				t.Fatal(err)
			}
			verifierPre := &countingDirectRunner{}
			pubPre := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr-pre"), Backstop: backstop}}
			pipePre := &scm.PublishPipeline{Store: stPre, Publisher: pubPre, Verifier: verifierPre, Backstop: backstop, Now: func() time.Time { return now }}
			reqPre := req
			reqPre.ResumePublicationID = legacyPreID
			resPre, err := pipePre.Execute(ctx, reqPre)
			if err != nil || resPre.State != domain.PublicationStatePublished || resPre.PublicationID != legacyPreID {
				t.Fatalf("expected pre-approved legacy chore resume to publish reusing %s, res=%+v err=%v", legacyPreID, resPre, err)
			}
			if verifierPre.execCalls.Load() == 0 {
				t.Fatalf("expected fresh verification on pre-approved legacy chore recovery, got 0 exec calls")
			}
			afterPre, found, err := stPre.GetPublicationByID(ctx, legacyPreID)
			if err != nil || !found || afterPre.ReservationID != resPreID {
				t.Fatalf("expected original reservation %s reused on pre-approved recovery, found=%v pub=%+v err=%v", resPreID, found, afterPre, err)
			}
			outboundPre, err := stPre.CountOutboundEventsSince(ctx, "git-local", now.Add(-5*time.Minute))
			if err != nil || outboundPre != 1 {
				t.Fatalf("expected exactly 1 committed outbound event after pre-approved legacy chore recovery, got %d err=%v", outboundPre, err)
			}
		})

		for _, preEffectState := range []domain.PublicationState{domain.PublicationStatePrepared, domain.PublicationStateFailed} {
			t.Run("legacy_"+string(preEffectState)+"_explicit_resume_rejected", func(t *testing.T) {
				t.Parallel()
				runID := "run-v5-pre-" + string(preEffectState)
				srcSt, bareDir, branch, title, legacyID, now := seedLegacy(t, runID, "true")
				legacyRow, found, err := srcSt.GetPublicationByID(ctx, legacyID)
				if err != nil || !found {
					t.Fatalf("expected seeded legacy row %s, found=%v err=%v", legacyID, found, err)
				}
				srcDiff, hasDiff, err := srcSt.GetDiff(ctx, runID)
				if err != nil || !hasDiff {
					t.Fatalf("expected seeded diff for %s, hasDiff=%v err=%v", runID, hasDiff, err)
				}
				st, err := openRecoverySQLite(t, backstop)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = st.Close() })
				if err := st.CreateRun(ctx, domain.Run{
					ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
					Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
				}); err != nil {
					t.Fatal(err)
				}
				if err := st.SaveDiff(ctx, runID, srcDiff); err != nil {
					t.Fatal(err)
				}
				legacyRow.State = preEffectState
				legacyRow.ExpectedCommitSHA = ""
				legacyRow.CommitSHA = ""
				legacyRow.ReservationID = ""
				if err := st.UpsertPublication(ctx, legacyRow); err != nil {
					t.Fatal(err)
				}
				pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
				pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
				if _, err := pipe.Execute(ctx, scm.PublishRequest{
					RunID: runID, ResumePublicationID: legacyRow.ID,
					Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
					Title: title, Draft: true, Mode: domain.RunModeCraft, VerifyCommand: "true", VerifyRunner: "direct",
				}); !errors.Is(err, security.ErrGateBlocked) {
					t.Fatalf("expected ErrGateBlocked resuming legacy %s row, got %v", preEffectState, err)
				}
				if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
					t.Fatalf("expected zero remote calls when legacy %s resume rejected, push=%d pr=%d", preEffectState, pub.pushCalls.Load(), pub.openPRCalls.Load())
				}
				// Ordinary publish must succeed cleanly under the current intent digest without colliding locks.
				res, err := pipe.Execute(ctx, scm.PublishRequest{
					RunID: runID,
					Repo:  bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
					Title: title, Draft: true, Mode: domain.RunModeCraft, VerifyCommand: "true", VerifyRunner: "direct",
				})
				if err != nil || res.State != domain.PublicationStatePublished || res.PublicationID == legacyRow.ID {
					t.Fatalf("expected fresh publish under current digest (distinct from %s), res=%+v err=%v", legacyRow.ID, res, err)
				}
			})
		}

		t.Run("stale_pre_fetch_clock_does_not_expire_initial_lock", func(t *testing.T) {
			t.Parallel()
			const srcRunID = "run-lock-fresh-src"
			const runID = "run-lock-fresh-craft"
			st, bareDir, recordsDir, baseNow := setupCrashRecoveryPublishFixture(t, srcRunID)
			srcDiff, hasDiff, err := st.GetDiff(ctx, srcRunID)
			if err != nil || !hasDiff {
				t.Fatalf("expected fixture diff, hasDiff=%v err=%v", hasDiff, err)
			}
			if err := st.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: baseNow, UpdatedAt: baseNow,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveDiff(ctx, runID, srcDiff); err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			calls := 0
			curNow := baseNow
			clockNow := func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				calls++
				// Advance past the 5m publicationLockTTL after initial Execute timestamp capture
				// to simulate a slow mirror fetch before BeginPublicationAttempt.
				if calls == 2 {
					curNow = baseNow.Add(6 * time.Minute)
				}
				return curNow
			}
			var lockErr error
			lockChecked := false
			verifier := &hookDirectRunner{
				onExec: func() {
					pubs, lerr := st.ListPublications(ctx, runID)
					if lerr != nil || len(pubs) != 1 {
						lockErr = fmt.Errorf("expected 1 active publication during verify, len=%d err=%w", len(pubs), lerr)
						return
					}
					mu.Lock()
					checkAt := curNow
					mu.Unlock()
					if !checkAt.After(baseNow.Add(5 * time.Minute)) {
						checkAt = baseNow.Add(6 * time.Minute)
					}
					_, _, lockErr = st.BeginPublicationAttempt(ctx, pubs[0], "res-rival", "owner-rival", 5*time.Minute, nil, checkAt)
					lockChecked = true
				},
			}
			pipe := &scm.PublishPipeline{
				Store:     st,
				Publisher: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop},
				Verifier:  verifier,
				Backstop:  backstop,
				Now:       clockNow,
			}
			res, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "oap/lock-fresh",
				BaseBranch: "main", Title: "fresh lock", Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: "true",
			})
			if err != nil || res.State != domain.PublicationStatePublished {
				t.Fatalf("expected publish to succeed, res=%+v err=%v", res, err)
			}
			if !lockChecked || !errors.Is(lockErr, security.ErrGateBlocked) {
				t.Fatalf("expected rival owner blocked while initial lock is active after slow fetch, checked=%v err=%v", lockChecked, lockErr)
			}
		})

		t.Run("chore_publish_window_enforced_after_slow_fetch_and_verify", func(t *testing.T) {
			t.Parallel()
			window := &domain.PublishWindow{
				Timezone: "UTC",
				Days:     []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"},
				Start:    "16:00",
				End:      "17:00",
			}
			for _, tc := range []struct {
				name       string
				closeAtReq int
			}{
				{name: "closes_during_fetch", closeAtReq: 3},
				{name: "closes_before_push", closeAtReq: 5},
			} {
				t.Run(tc.name, func(t *testing.T) {
					runID := "run-win-" + tc.name
					st, bareDir, recordsDir, dayBase := setupCrashRecoveryPublishFixture(t, runID)
					beforeClose := time.Date(dayBase.Year(), dayBase.Month(), dayBase.Day(), 16, 59, 0, 0, time.UTC)
					afterClose := time.Date(dayBase.Year(), dayBase.Month(), dayBase.Day(), 17, 5, 0, 0, time.UTC)
					var mu sync.Mutex
					curNow := beforeClose
					calls := 0
					clockNow := func() time.Time {
						mu.Lock()
						defer mu.Unlock()
						calls++
						if calls >= tc.closeAtReq {
							curNow = afterClose
						}
						return curNow
					}
					pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
					pipe := &scm.PublishPipeline{
						Store:     st,
						Publisher: pub,
						Backstop:  backstop,
						Now:       clockNow,
					}
					_, err := pipe.Execute(ctx, scm.PublishRequest{
						RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
						BaseBranch: "main", Title: "window test", Draft: true, Mode: domain.RunModeChore,
						PublishWindow: window,
					})
					if !errors.Is(err, security.ErrGateBlocked) {
						t.Fatalf("expected ErrGateBlocked when chore publish_window closed (%s), got %v", tc.name, err)
					}
					if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
						t.Fatalf("expected zero push/pr calls after window closed (%s), push=%d pr=%d", tc.name, pub.pushCalls.Load(), pub.openPRCalls.Load())
					}
				})
			}
			for _, tc := range []struct {
				name       string
				closeState domain.PublicationState
				wantPushes int32
			}{
				{name: "closes_during_push_pending_tx", closeState: domain.PublicationStatePushPending, wantPushes: 0},
				{name: "closes_during_pr_pending_tx", closeState: domain.PublicationStatePRPending, wantPushes: 1},
			} {
				t.Run(tc.name, func(t *testing.T) {
					runID := "run-win-" + tc.name
					st, bareDir, recordsDir, dayBase := setupCrashRecoveryPublishFixture(t, runID)
					beforeClose := time.Date(dayBase.Year(), dayBase.Month(), dayBase.Day(), 16, 59, 0, 0, time.UTC)
					afterClose := time.Date(dayBase.Year(), dayBase.Month(), dayBase.Day(), 17, 5, 0, 0, time.UTC)
					var mu sync.Mutex
					curNow := beforeClose
					hookSt := &transitionHookStore{
						Store: st,
						onAfterTransition: func(state domain.PublicationState) {
							if state == tc.closeState {
								mu.Lock()
								curNow = afterClose
								mu.Unlock()
							}
						},
					}
					pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
					pipe := &scm.PublishPipeline{
						Store:     hookSt,
						Publisher: pub,
						Backstop:  backstop,
						Now: func() time.Time {
							mu.Lock()
							defer mu.Unlock()
							return curNow
						},
					}
					_, err := pipe.Execute(ctx, scm.PublishRequest{
						RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
						BaseBranch: "main", Title: "window tx test", Draft: true, Mode: domain.RunModeChore,
						PublishWindow: window,
					})
					if !errors.Is(err, security.ErrGateBlocked) {
						t.Fatalf("expected ErrGateBlocked when window closed during %s, got %v", tc.closeState, err)
					}
					if pub.pushCalls.Load() != tc.wantPushes || pub.openPRCalls.Load() != 0 {
						t.Fatalf("unexpected external calls for %s: push=%d (want %d) pr=%d (want 0)", tc.name, pub.pushCalls.Load(), tc.wantPushes, pub.openPRCalls.Load())
					}
				})
			}
		})

		t.Run("legacy_reserved_to_failed_race_blocks_stale_resume", func(t *testing.T) {
			t.Parallel()
			const runID = "run-v5-race-stale"
			srcSt, bareDir, branch, title, legacyID, now := seedLegacy(t, runID, "true")
			legacyRow, found, err := srcSt.GetPublicationByID(ctx, legacyID)
			if err != nil || !found {
				t.Fatalf("expected seeded legacy row %s, found=%v err=%v", legacyID, found, err)
			}
			srcDiff, hasDiff, err := srcSt.GetDiff(ctx, runID)
			if err != nil || !hasDiff {
				t.Fatalf("expected seeded diff for %s, hasDiff=%v err=%v", runID, hasDiff, err)
			}
			st, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			if err := st.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.SaveDiff(ctx, runID, srcDiff); err != nil {
				t.Fatal(err)
			}
			legacyRow.State = domain.PublicationStateReserved
			legacyRow.ExpectedCommitSHA = ""
			legacyRow.CommitSHA = ""
			legacyRow.ReservationID = ""
			if err := st.UpsertPublication(ctx, legacyRow); err != nil {
				t.Fatal(err)
			}
			// Another worker transitions the legacy row to failed, then ordinary publish wins under current digest.
			legacyRow.State = domain.PublicationStateFailed
			if err := st.UpsertPublication(ctx, legacyRow); err != nil {
				t.Fatal(err)
			}
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			curRes, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft, VerifyCommand: "true", VerifyRunner: "direct",
			})
			if err != nil || curRes.State != domain.PublicationStatePublished {
				t.Fatalf("expected current publish to succeed, res=%+v err=%v", curRes, err)
			}
			// Stale explicit resume against the legacy row must be rejected with zero extra push/PR calls.
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: legacyRow.ID,
				Repo: bareDir, Remote: bareDir, Branch: branch, BaseBranch: "main",
				Title: title, Draft: true, Mode: domain.RunModeCraft, VerifyCommand: "true", VerifyRunner: "direct",
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected stale legacy resume rejected after current publish, got %v", err)
			}
			if pub.pushCalls.Load() != 1 || pub.openPRCalls.Load() != 1 {
				t.Fatalf("expected exactly 1 push and 1 PR, got push=%d pr=%d", pub.pushCalls.Load(), pub.openPRCalls.Load())
			}
		})

		t.Run("deleted_remote_branch_after_confirmed_push_never_recreated_on_second_retry", func(t *testing.T) {
			t.Parallel()
			const runID = "run-deleted-after-push"
			st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
			branch := "oap/" + runID
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
			pub.failBeforeOpenPR.Store(true)
			pipe := &scm.PublishPipeline{
				Store:     st,
				Publisher: pub,
				Backstop:  backstop,
				Now:       func() time.Time { return now },
			}
			req := scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "delete branch test", Draft: true, Mode: domain.RunModeChore,
			}
			if _, err := pipe.Execute(ctx, req); err == nil {
				t.Fatal("expected initial publish to stop before OpenPR")
			}
			pubs, err := st.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || pubs[0].CommitSHA == "" || pubs[0].State != domain.PublicationStatePRPending {
				t.Fatalf("expected 1 pr_pending publication with CommitSHA, pubs=%+v err=%v", pubs, err)
			}
			pinCommit := pubs[0].CommitSHA
			pub.failBeforeOpenPR.Store(false)
			pub.pushCalls.Store(0)
			pub.openPRCalls.Store(0)

			// Delete the pushed remote branch out of band.
			delCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "branch", "-D", branch) //nolint:gosec // test repo path (2026-12-19)
			if out, derr := delCmd.CombinedOutput(); derr != nil {
				t.Fatalf("delete remote branch failed: %v (%s)", derr, string(out))
			}

			// First retry from pr_pending transitions to reconciliation_required without pushing or opening a PR.
			if _, err := pipe.Execute(ctx, req); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked on first retry after branch deletion, got %v", err)
			}
			afterFirst, found, err := st.GetPublicationByID(ctx, pubs[0].ID)
			if err != nil || !found || afterFirst.State != domain.PublicationStateReconciliationRequired || afterFirst.CommitSHA != pinCommit {
				t.Fatalf("expected reconciliation_required preserving CommitSHA=%s, found=%v pub=%+v err=%v", pinCommit, found, afterFirst, err)
			}
			if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
				t.Fatalf("expected 0 push/PR calls on first retry, push=%d pr=%d", pub.pushCalls.Load(), pub.openPRCalls.Load())
			}

			// Second retry from reconciliation_required must ALSO fail closed and never recreate the deleted branch.
			if _, err := pipe.Execute(ctx, req); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked on second retry after branch deletion, got %v", err)
			}
			afterSecond, found, err := st.GetPublicationByID(ctx, pubs[0].ID)
			if err != nil || !found || afterSecond.State != domain.PublicationStateReconciliationRequired || afterSecond.CommitSHA != pinCommit {
				t.Fatalf("expected reconciliation_required preserving CommitSHA=%s on second retry, found=%v pub=%+v err=%v", pinCommit, found, afterSecond, err)
			}
			if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
				t.Fatalf("expected 0 push/PR calls on second retry, push=%d pr=%d", pub.pushCalls.Load(), pub.openPRCalls.Load())
			}
		})

		t.Run("branch_deleted_during_push_pending_verify_persists_commit_sha_and_blocks_retry", func(t *testing.T) {
			t.Parallel()
			const runID = "run-deleted-during-verify"
			st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
			branch := "oap/" + runID
			// Make it a Craft run so direct verifyCmd can delete the remote branch mid-verify.
			srcDiff, hasDiff, err := st.GetDiff(ctx, runID)
			if err != nil || !hasDiff {
				t.Fatalf("expected fixture diff, hasDiff=%v err=%v", hasDiff, err)
			}
			craftSt, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = craftSt.Close() })
			if err := craftSt.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := craftSt.SaveDiff(ctx, runID, srcDiff); err != nil {
				t.Fatal(err)
			}
			flagFile := filepath.Join(t.TempDir(), "delete-once")
			verifyCmd := fmt.Sprintf("if [ -f %s ]; then git -C %s branch -D %s && exit 1; fi", flagFile, bareDir, branch)
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
			pub.failAfterPush.Store(true)
			pipe := &scm.PublishPipeline{Store: craftSt, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "del during verify", Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); err == nil {
				t.Fatal("expected initial publish to fail after push")
			}
			pubs, err := craftSt.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || pubs[0].ExpectedCommitSHA == "" {
				t.Fatalf("expected 1 push_pending publication with ExpectedCommitSHA, pubs=%+v err=%v", pubs, err)
			}
			// Mark unverified so the first recovery executes verifyCmd (which deletes the pushed branch).
			pubs[0].Verified = false
			pubs[0].VerifyEvidence = domain.VerifyEvidence{}
			if err := craftSt.UpsertPublication(ctx, pubs[0]); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(flagFile, []byte("1"), 0o600); err != nil {
				t.Fatal(err)
			}
			expectedSHA := pubs[0].ExpectedCommitSHA
			pub.failAfterPush.Store(false)
			pub.pushCalls.Store(0)
			// First recovery sees remote branch matching expectedSHA, runs verifyCmd which deletes branch,
			// and must persist CommitSHA before transitioning to reconciliation_required.
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "del during verify", Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); !errors.Is(err, security.ErrVerifyFailed) {
				t.Fatalf("expected ErrVerifyFailed when branch deleted and verify exited 1, got %v", err)
			}
			afterFirst, found, err := craftSt.GetPublicationByID(ctx, pubs[0].ID)
			if err != nil || !found || afterFirst.State != domain.PublicationStateReconciliationRequired || afterFirst.CommitSHA != expectedSHA {
				t.Fatalf("expected reconciliation_required with persisted CommitSHA=%s, found=%v pub=%+v err=%v", expectedSHA, found, afterFirst, err)
			}
			if err := os.Remove(flagFile); err != nil {
				t.Fatal(err)
			}
			pub.pushCalls.Store(0)
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "del during verify", Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked on retry after branch deletion during verify, got %v", err)
			}
			if pub.pushCalls.Load() != 0 {
				t.Fatalf("expected 0 pushes on retry after branch deleted during verify, got %d", pub.pushCalls.Load())
			}
		})

		t.Run("branch_deleted_during_push_pending_verify_then_inspect_timeout_persists_commit_sha_and_blocks_retry", func(t *testing.T) {
			t.Parallel()
			const runID = "run-deleted-inspect-timeout"
			st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
			branch := "oap/" + runID
			srcDiff, hasDiff, err := st.GetDiff(ctx, runID)
			if err != nil || !hasDiff {
				t.Fatalf("expected fixture diff, hasDiff=%v err=%v", hasDiff, err)
			}
			craftSt, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = craftSt.Close() })
			if err := craftSt.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := craftSt.SaveDiff(ctx, runID, srcDiff); err != nil {
				t.Fatal(err)
			}
			flagFile := filepath.Join(t.TempDir(), "delete-once")
			verifyCmd := fmt.Sprintf("if [ -f %s ]; then git -C %s branch -D %s; fi", flagFile, bareDir, branch)
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
			pub.failAfterPush.Store(true)
			pipe := &scm.PublishPipeline{Store: craftSt, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "del inspect timeout", Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); err == nil {
				t.Fatal("expected initial publish to fail after push")
			}
			pubs, err := craftSt.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || pubs[0].ExpectedCommitSHA == "" {
				t.Fatalf("expected 1 push_pending publication with ExpectedCommitSHA, pubs=%+v err=%v", pubs, err)
			}
			pubs[0].Verified = false
			pubs[0].VerifyEvidence = domain.VerifyEvidence{}
			if err := craftSt.UpsertPublication(ctx, pubs[0]); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(flagFile, []byte("1"), 0o600); err != nil {
				t.Fatal(err)
			}
			expectedSHA := pubs[0].ExpectedCommitSHA
			pub.failAfterPush.Store(false)
			pub.pushCalls.Store(0)
			pub.inspectCalls.Store(0)
			// Fail the post-verify InspectBranch call (call #2); verify exits 0 after deleting the branch.
			pub.failInspectOnCall.Store(2)
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "del inspect timeout", Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); !errors.Is(err, security.ErrUpstreamFailed) {
				t.Fatalf("expected ErrUpstreamFailed on post-verify InspectBranch timeout, got %v", err)
			}
			afterFirst, found, err := craftSt.GetPublicationByID(ctx, pubs[0].ID)
			if err != nil || !found || afterFirst.State != domain.PublicationStatePushPending || afterFirst.CommitSHA != expectedSHA {
				t.Fatalf("expected push_pending with persisted CommitSHA=%s, found=%v pub=%+v err=%v", expectedSHA, found, afterFirst, err)
			}
			if err := os.Remove(flagFile); err != nil {
				t.Fatal(err)
			}
			pub.pushCalls.Store(0)
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "del inspect timeout", Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked on retry after branch deletion and InspectBranch timeout, got %v", err)
			}
			if pub.pushCalls.Load() != 0 {
				t.Fatalf("expected 0 pushes on retry after branch deleted and InspectBranch timed out, got %d", pub.pushCalls.Load())
			}
		})

		t.Run("commit_sha_persist_failure_aborts_before_verify", func(t *testing.T) {
			t.Parallel()
			const runID = "run-commit-sha-persist-fail"
			st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
			branch := "oap/" + runID
			srcDiff, hasDiff, err := st.GetDiff(ctx, runID)
			if err != nil || !hasDiff {
				t.Fatalf("expected fixture diff, hasDiff=%v err=%v", hasDiff, err)
			}
			craftSt, err := openRecoverySQLite(t, backstop)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = craftSt.Close() })
			if err := craftSt.CreateRun(ctx, domain.Run{
				ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
				Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := craftSt.SaveDiff(ctx, runID, srcDiff); err != nil {
				t.Fatal(err)
			}
			markerFile := filepath.Join(t.TempDir(), "verify-ran")
			verifyCmd := fmt.Sprintf("touch %s", markerFile)
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
			pub.failAfterPush.Store(true)
			pipe := &scm.PublishPipeline{Store: craftSt, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "persist fail", Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); err == nil {
				t.Fatal("expected initial publish to fail after push")
			}
			pubs, err := craftSt.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || pubs[0].ExpectedCommitSHA == "" {
				t.Fatalf("expected 1 push_pending publication with ExpectedCommitSHA, pubs=%+v err=%v", pubs, err)
			}
			pubs[0].Verified = false
			pubs[0].VerifyEvidence = domain.VerifyEvidence{}
			if err := craftSt.UpsertPublication(ctx, pubs[0]); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(markerFile); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			injectedErr := security.GateBlockedError("injected commit_sha persist failure")
			hookSt := &transitionHookStore{
				Store: craftSt,
				onBeforeTransition: func(p domain.Publication) error {
					if p.State == domain.PublicationStatePushPending && p.CommitSHA != "" {
						return injectedErr
					}
					return nil
				},
			}
			pub.failAfterPush.Store(false)
			pipe.Store = hookSt
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "persist fail", Draft: true, Mode: domain.RunModeCraft,
				VerifyCommand: verifyCmd, VerifyRunner: "direct",
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked when persisting CommitSHA fails before verify, got %v", err)
			}
			if _, statErr := os.Stat(markerFile); statErr == nil {
				t.Fatal("verify command must not run when persisting CommitSHA fails")
			}
		})

		t.Run("mirror_checkout_failure_during_recovery_persists_commit_sha_and_blocks_retry", func(t *testing.T) {
			t.Parallel()
			const runID = "run-checkout-fail-persists-sha"
			st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
			branch := "oap/" + runID
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
			pub.failAfterPush.Store(true)
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "checkout fail", Draft: true, Mode: domain.RunModeChore,
			}); err == nil {
				t.Fatal("expected initial publish to fail after push")
			}
			pubs, err := st.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || pubs[0].ExpectedCommitSHA == "" || pubs[0].CommitSHA != "" {
				t.Fatalf("expected 1 push_pending publication with ExpectedCommitSHA and empty CommitSHA, pubs=%+v err=%v", pubs, err)
			}
			expectedSHA := pubs[0].ExpectedCommitSHA
			pub.failAfterPush.Store(false)
			pub.pushCalls.Store(0)
			pub.inspectCalls.Store(0)
			// Inject .git/index.lock right after InspectBranch confirms remoteSHA == expectedSHA
			// so reconstructExpectedCommit fails with mirror_checkout_failed.
			pub.onAfterInspect = func(call int32, req scm.PushBranchRequest) {
				if call == 1 {
					if werr := os.WriteFile(filepath.Join(req.WorkDir, ".git", "index.lock"), nil, 0o600); werr != nil {
						t.Errorf("cannot inject index.lock: %v", werr)
					}
				}
			}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "checkout fail", Draft: true, Mode: domain.RunModeChore,
			}); !errors.Is(err, security.ErrUpstreamFailed) {
				t.Fatalf("expected ErrUpstreamFailed on mirror checkout failure during recovery, got %v", err)
			}
			afterFirst, found, err := st.GetPublicationByID(ctx, pubs[0].ID)
			if err != nil || !found || afterFirst.State != domain.PublicationStateReconciliationRequired || afterFirst.LastError != "mirror_checkout_failed" || afterFirst.CommitSHA != expectedSHA {
				t.Fatalf("expected reconciliation_required (mirror_checkout_failed) with CommitSHA=%s, found=%v pub=%+v err=%v", expectedSHA, found, afterFirst, err)
			}
			// Simulate remote branch deletion; retry must refuse to recreate the branch.
			delCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "branch", "-D", branch) //nolint:gosec // test repo path (2026-12-19)
			if out, derr := delCmd.CombinedOutput(); derr != nil {
				t.Fatalf("git branch -D failed: %v\n%s", derr, string(out))
			}
			pub.onAfterInspect = nil
			pub.pushCalls.Store(0)
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "checkout fail", Draft: true, Mode: domain.RunModeChore,
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked on retry after branch deletion following mirror_checkout_failed, got %v", err)
			}
			if pub.pushCalls.Load() != 0 {
				t.Fatalf("expected 0 pushes on retry after mirror_checkout_failed persisted CommitSHA, got %d", pub.pushCalls.Load())
			}
		})

		t.Run("cancel_after_inspect_still_persists_commit_sha_and_blocks_retry", func(t *testing.T) {
			t.Parallel()
			const runID = "run-cancel-after-inspect"
			st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
			branch := "oap/" + runID
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
			pub.failAfterPush.Store(true)
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "cancel inspect", Draft: true, Mode: domain.RunModeChore,
			}); err == nil {
				t.Fatal("expected initial publish to fail after push")
			}
			pubs, err := st.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || pubs[0].ExpectedCommitSHA == "" || pubs[0].CommitSHA != "" {
				t.Fatalf("expected 1 push_pending publication with ExpectedCommitSHA and empty CommitSHA, pubs=%+v err=%v", pubs, err)
			}
			expectedSHA := pubs[0].ExpectedCommitSHA
			cancelCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			pub.failAfterPush.Store(false)
			pub.pushCalls.Store(0)
			pub.inspectCalls.Store(0)
			pub.onAfterInspect = func(call int32, _ scm.PushBranchRequest) {
				if call == 1 {
					cancel()
				}
			}
			if _, err := pipe.Execute(cancelCtx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "cancel inspect", Draft: true, Mode: domain.RunModeChore,
			}); err == nil {
				t.Fatal("expected cancelled recovery attempt to fail")
			}
			afterCancel, found, err := st.GetPublicationByID(ctx, pubs[0].ID)
			if err != nil || !found || afterCancel.CommitSHA != expectedSHA {
				t.Fatalf("expected CommitSHA=%s persisted despite cancellation after InspectBranch, found=%v pub=%+v err=%v", expectedSHA, found, afterCancel, err)
			}
			delCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "branch", "-D", branch) //nolint:gosec // test repo path (2026-12-19)
			if out, derr := delCmd.CombinedOutput(); derr != nil {
				t.Fatalf("git branch -D failed: %v\n%s", derr, string(out))
			}
			pub.onAfterInspect = nil
			pub.pushCalls.Store(0)
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "cancel inspect", Draft: true, Mode: domain.RunModeChore,
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked on retry after cancellation and branch deletion, got %v", err)
			}
			if pub.pushCalls.Load() != 0 {
				t.Fatalf("expected 0 pushes on retry after cancellation persisted CommitSHA, got %d", pub.pushCalls.Load())
			}
		})

		t.Run("cancel_after_push_still_persists_commit_sha_and_blocks_retry", func(t *testing.T) {
			t.Parallel()
			const runID = "run-cancel-after-push"
			st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
			branch := "oap/" + runID
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
			cancelCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			pub.onAfterPush = cancel
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			_, _ = pipe.Execute(cancelCtx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "cancel push", Draft: true, Mode: domain.RunModeChore,
			})
			pubs, err := st.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStatePushed || pubs[0].CommitSHA == "" {
				t.Fatalf("expected pushed publication with persisted CommitSHA despite cancellation after PushBranch, pubs=%+v err=%v", pubs, err)
			}
			delCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "branch", "-D", branch) //nolint:gosec // test repo path (2026-12-19)
			if out, derr := delCmd.CombinedOutput(); derr != nil {
				t.Fatalf("git branch -D failed: %v\n%s", derr, string(out))
			}
			pub.onAfterPush = nil
			pub.pushCalls.Store(0)
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "cancel push", Draft: true, Mode: domain.RunModeChore,
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked on retry after PushBranch cancel and branch deletion, got %v", err)
			}
			if pub.pushCalls.Load() != 0 {
				t.Fatalf("expected 0 pushes on retry after PushBranch cancel persisted CommitSHA, got %d", pub.pushCalls.Load())
			}
		})

		t.Run("pushed_sha_mismatch_persists_commit_sha_and_blocks_retry", func(t *testing.T) {
			t.Parallel()
			const runID = "run-push-sha-mismatch"
			st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
			branch := "oap/" + runID
			const mismatchedSHA = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
			pub := &faultInjectPublisher{
				inner:           &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop},
				mismatchPushSHA: mismatchedSHA,
			}
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "sha mismatch", Draft: true, Mode: domain.RunModeChore,
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked on pushed SHA mismatch, got %v", err)
			}
			pubs, err := st.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStateReconciliationRequired || pubs[0].LastError != "pushed_sha_mismatch" || pubs[0].CommitSHA != mismatchedSHA {
				t.Fatalf("expected reconciliation_required (pushed_sha_mismatch) with CommitSHA=%s, pubs=%+v err=%v", mismatchedSHA, pubs, err)
			}
			delCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "branch", "-D", branch) //nolint:gosec // test repo path (2026-12-19)
			if out, derr := delCmd.CombinedOutput(); derr != nil {
				t.Fatalf("git branch -D failed: %v\n%s", derr, string(out))
			}
			pub.pushCalls.Store(0)
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "sha mismatch", Draft: true, Mode: domain.RunModeChore,
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked on retry after pushed_sha_mismatch and branch deletion, got %v", err)
			}
			if pub.pushCalls.Load() != 0 {
				t.Fatalf("expected 0 pushes on retry after pushed_sha_mismatch, got %d", pub.pushCalls.Load())
			}
		})

		t.Run("cancel_after_open_pr_still_persists_published_receipt", func(t *testing.T) {
			t.Parallel()
			const runID = "run-cancel-after-open-pr"
			st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
			branch := "oap/" + runID
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
			cancelCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			pub.onAfterOpenPR = cancel
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(cancelCtx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "cancel open pr", Draft: true, Mode: domain.RunModeChore,
			}); err != nil {
				t.Fatalf("expected published receipt to persist cleanly despite cancellation after OpenPR, got %v", err)
			}
			pubs, err := st.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStatePublished || pubs[0].PRURL == "" || pubs[0].CommitSHA == "" {
				t.Fatalf("expected published publication with PR receipt after OpenPR cancel, pubs=%+v err=%v", pubs, err)
			}
		})

		t.Run("trailing_newline_commit_sha_persists_trimmed_and_blocks_retry", func(t *testing.T) {
			t.Parallel()
			const runID = "run-push-sha-newline"
			st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
			branch := "oap/" + runID
			pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
			pub.appendNewlineSHA.Store(true)
			pub.failBeforeOpenPR.Store(true)
			pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "sha newline", Draft: true, Mode: domain.RunModeChore,
			}); err == nil {
				t.Fatal("expected publish to fail before OpenPR")
			}
			pubs, err := st.ListPublications(ctx, runID)
			if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStatePRPending || pubs[0].CommitSHA == "" || strings.ContainsAny(pubs[0].CommitSHA, "\r\n") {
				t.Fatalf("expected pr_pending with trimmed CommitSHA persisted, pubs=%+v err=%v", pubs, err)
			}
			delCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "branch", "-D", branch) //nolint:gosec // test repo path (2026-12-19)
			if out, derr := delCmd.CombinedOutput(); derr != nil {
				t.Fatalf("git branch -D failed: %v\n%s", derr, string(out))
			}
			pub.failBeforeOpenPR.Store(false)
			pub.pushCalls.Store(0)
			if _, err := pipe.Execute(ctx, scm.PublishRequest{
				RunID: runID, ResumePublicationID: pubs[0].ID,
				Repo: bareDir, Remote: bareDir, Branch: branch,
				BaseBranch: "main", Title: "sha newline", Draft: true, Mode: domain.RunModeChore,
			}); !errors.Is(err, security.ErrGateBlocked) {
				t.Fatalf("expected ErrGateBlocked on retry after branch deletion, got %v", err)
			}
			if pub.pushCalls.Load() != 0 {
				t.Fatalf("expected 0 pushes on retry after newline-trimmed CommitSHA persisted, got %d", pub.pushCalls.Load())
			}
		})
	})
}

type transitionHookStore struct {
	store.Store
	onBeforeTransition func(domain.Publication) error
	onAfterTransition  func(domain.PublicationState)
}

func (s *transitionHookStore) TransitionPublication(ctx context.Context, pub domain.Publication, ownerID string, expectedState domain.PublicationState, lockTTL time.Duration, now time.Time) error {
	if s.onBeforeTransition != nil {
		if err := s.onBeforeTransition(pub); err != nil {
			return err
		}
	}
	if err := s.Store.TransitionPublication(ctx, pub, ownerID, expectedState, lockTTL, now); err != nil {
		return err
	}
	if s.onAfterTransition != nil {
		s.onAfterTransition(pub.State)
	}
	return nil
}

type hookDirectRunner struct {
	inner  sandbox.DirectRunner
	onExec func()
}

func (h *hookDirectRunner) Name() string { return "hook-direct" }

func (h *hookDirectRunner) Prepare(ctx context.Context, spec sandbox.SandboxSpec) (*sandbox.PreparedEnv, error) {
	return h.inner.Prepare(ctx, spec)
}

func (h *hookDirectRunner) Start(ctx context.Context, env *sandbox.PreparedEnv) (*sandbox.Instance, error) {
	return h.inner.Start(ctx, env)
}

func (h *hookDirectRunner) Exec(ctx context.Context, inst *sandbox.Instance, req sandbox.ExecRequest) (int, error) {
	if h.onExec != nil {
		h.onExec()
	}
	return h.inner.Exec(ctx, inst, req)
}

func (h *hookDirectRunner) ExtractDiff(ctx context.Context, inst *sandbox.Instance) ([]byte, error) {
	return h.inner.ExtractDiff(ctx, inst)
}

func (h *hookDirectRunner) Destroy(ctx context.Context, inst *sandbox.Instance) error {
	return h.inner.Destroy(ctx, inst)
}

func TestPreOpenPRBranchAndWindowGuards(t *testing.T) {
	ctx := context.Background()
	backstop := security.NewSecretBackstop()

	t.Run("head_equals_base_rejected", func(t *testing.T) {
		const runID = "run-head-eq-base"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "main",
			BaseBranch: "main", Title: "direct main push", Draft: true, Mode: domain.RunModeChore,
		}); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput when head equals base branch, got %v", err)
		}
		if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 push/PR calls, push=%d pr=%d", pub.pushCalls.Load(), pub.openPRCalls.Load())
		}
	})

	t.Run("fresh_base_deleted_after_push_blocks_open_pr", func(t *testing.T) {
		const runID = "run-fresh-base-deleted"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		branch := "oap/" + runID
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		pub.onAfterPush = func() {
			delCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "update-ref", "-d", "refs/heads/main") //nolint:gosec // test repo path (2026-12-20)
			if out, err := delCmd.CombinedOutput(); err != nil {
				t.Errorf("delete main failed: %v\n%s", err, string(out))
			}
		}
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
			BaseBranch: "main", Title: "fresh base deleted", Draft: true, Mode: domain.RunModeChore,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked when base branch deleted after fresh push, got %v", err)
		}
		if pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 OpenPR calls, got %d", pub.openPRCalls.Load())
		}
		if got := pub.inspectCalls.Load(); got != 2 {
			t.Fatalf("expected 2 inspect calls (1 pre-push InspectBranch + 1 atomic pre-OpenPR InspectBranches), got %d", got)
		}
	})

	t.Run("fresh_base_deleted_after_fetch_blocks_push", func(t *testing.T) {
		const runID = "run-fresh-base-deleted-fetch"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		branch := "oap/" + runID
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		pub.onAfterFetch = func() {
			delCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "update-ref", "-d", "refs/heads/main") //nolint:gosec // test repo path (2026-12-20)
			if out, err := delCmd.CombinedOutput(); err != nil {
				t.Errorf("delete main failed: %v\n%s", err, string(out))
			}
		}
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
			BaseBranch: "main", Title: "fresh base deleted after fetch", Draft: true, Mode: domain.RunModeChore,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked when base branch deleted after FetchMirror without verify, got %v", err)
		}
		if pub.pushCalls.Load() != 0 || pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 push/PR calls, push=%d pr=%d", pub.pushCalls.Load(), pub.openPRCalls.Load())
		}
		pubs, err := st.ListPublications(ctx, runID)
		if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStateFailed || pubs[0].LastError != "base_branch_changed" {
			t.Fatalf("expected failed (base_branch_changed), pubs=%+v err=%v", pubs, err)
		}
	})

	t.Run("recovery_head_deleted_after_find_open_pr_blocked", func(t *testing.T) {
		const runID = "run-recovery-head-del-find-pr"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		branch := "oap/" + runID
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		pub.failAfterOpenPR.Store(true)
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
			BaseBranch: "main", Title: "head deleted after find pr", Draft: true, Mode: domain.RunModeChore,
		}); err == nil {
			t.Fatal("expected initial publish to simulate crash after OpenPR")
		}
		pubs, err := st.ListPublications(ctx, runID)
		if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStatePRPending {
			t.Fatalf("expected 1 pr_pending publication, pubs=%+v err=%v", pubs, err)
		}
		pub.onAfterFindPR = func(found bool) {
			if found {
				delCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "update-ref", "-d", "refs/heads/"+branch) //nolint:gosec // test repo path (2026-12-20)
				if out, derr := delCmd.CombinedOutput(); derr != nil {
					t.Errorf("delete head branch failed: %v\n%s", derr, string(out))
				}
			}
		}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubs[0].ID,
			Repo: bareDir, Remote: bareDir, Branch: branch,
			BaseBranch: "main", Title: "head deleted after find pr", Draft: true, Mode: domain.RunModeChore,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked when remote head deleted before marking published, got %v", err)
		}
		after, found, err := st.GetPublicationByID(ctx, pubs[0].ID)
		if err != nil || !found || after.State != domain.PublicationStateReconciliationRequired || after.LastError != "remote_head_changed" {
			t.Fatalf("expected reconciliation_required (remote_head_changed), found=%v pub=%+v err=%v", found, after, err)
		}
	})

	t.Run("git_local_inspect_branches_pair_snapshot", func(t *testing.T) {
		bareDir, _ := setupRecoveryBareRepoAndPatch(t)
		local := &scm.GitLocalPublisher{Backstop: backstop}
		headCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "rev-parse", "refs/heads/main") //nolint:gosec // test repo path (2026-12-20)
		mainOut, err := headCmd.Output()
		if err != nil {
			t.Fatalf("rev-parse main failed: %v", err)
		}
		mainSHA := strings.TrimSpace(string(mainOut))
		mkBranch := exec.CommandContext(ctx, "git", "-C", bareDir, "update-ref", "refs/heads/oap/feat", mainSHA) //nolint:gosec // test repo path (2026-12-20)
		if out, mErr := mkBranch.CombinedOutput(); mErr != nil {
			t.Fatalf("create feat failed: %v\n%s", mErr, string(out))
		}
		both, err := local.InspectBranches(ctx, scm.PushBranchRequest{WorkDir: bareDir, Remote: bareDir, BaseBranch: "main", Branch: "oap/feat"})
		if err != nil || !both.Base.Exists || both.Base.CommitSHA != mainSHA || !both.Head.Exists || both.Head.CommitSHA != mainSHA {
			t.Fatalf("expected both branches present at %s, got %+v err=%v", mainSHA, both, err)
		}
		delMain := exec.CommandContext(ctx, "git", "-C", bareDir, "update-ref", "-d", "refs/heads/main") //nolint:gosec // test repo path (2026-12-20)
		if out, dErr := delMain.CombinedOutput(); dErr != nil {
			t.Fatalf("delete main failed: %v\n%s", dErr, string(out))
		}
		baseMissing, err := local.InspectBranches(ctx, scm.PushBranchRequest{WorkDir: bareDir, Remote: bareDir, BaseBranch: "main", Branch: "oap/feat"})
		if err != nil || baseMissing.Base.Exists || !baseMissing.Head.Exists || baseMissing.Head.CommitSHA != mainSHA {
			t.Fatalf("expected base missing and head present, got %+v err=%v", baseMissing, err)
		}
	})

	t.Run("resumed_head_changed_before_open_pr_blocked", func(t *testing.T) {
		const runID = "run-resumed-head-changed"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		branch := "oap/" + runID
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		pub.failBeforeOpenPR.Store(true)
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
			BaseBranch: "main", Title: "head changed before pr", Draft: true, Mode: domain.RunModeChore,
		}); err == nil {
			t.Fatal("expected initial publish to fail before OpenPR")
		}
		pubs, err := st.ListPublications(ctx, runID)
		if err != nil || len(pubs) != 1 {
			t.Fatalf("expected 1 pr_pending publication, pubs=%+v err=%v", pubs, err)
		}
		pub.failBeforeOpenPR.Store(false)
		pub.inspectCalls.Store(0)
		pub.onAfterInspect = func(call int32, _ scm.PushBranchRequest) {
			if call == 1 {
				delCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "update-ref", "-d", "refs/heads/"+branch) //nolint:gosec // test repo path (2026-12-20)
				if out, derr := delCmd.CombinedOutput(); derr != nil {
					t.Errorf("delete head branch failed: %v\n%s", derr, string(out))
				}
			}
		}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubs[0].ID,
			Repo: bareDir, Remote: bareDir, Branch: branch,
			BaseBranch: "main", Title: "head changed before pr", Draft: true, Mode: domain.RunModeChore,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked when remote head deleted before OpenPR, got %v", err)
		}
		if pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 OpenPR calls, got %d", pub.openPRCalls.Load())
		}
	})

	t.Run("chore_window_closes_during_pre_open_pr_inspect_blocked", func(t *testing.T) {
		const runID = "run-window-during-inspect"
		st, bareDir, recordsDir, baseNow := setupCrashRecoveryPublishFixture(t, runID)
		branch := "oap/" + runID
		curNow := baseNow
		var mu sync.Mutex
		nowFn := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return curNow
		}
		// Window allows 12:00-12:59 UTC only.
		win := domain.PublishWindow{Start: "12:00", End: "13:00"}
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		pub.onAfterInspect = func(_ int32, req scm.PushBranchRequest) {
			if req.Branch == branch {
				mu.Lock()
				curNow = baseNow.Add(time.Hour)
				mu.Unlock()
			}
		}
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: nowFn}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
			BaseBranch: "main", Title: "window close inspect", Draft: true, Mode: domain.RunModeChore,
			PublishWindow: &win,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked when Chore publish_window closes during pre-OpenPR inspection, got %v", err)
		}
		if pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 OpenPR calls after window closed, got %d", pub.openPRCalls.Load())
		}
	})

	t.Run("default_branch_with_same_named_tag_allowed", func(t *testing.T) {
		const runID = "run-default-branch-same-tag"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		headCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "rev-parse", "refs/heads/main") //nolint:gosec // test repo path (2026-12-20)
		mainOut, err := headCmd.Output()
		if err != nil {
			t.Fatalf("rev-parse main failed: %v", err)
		}
		mainSHA := strings.TrimSpace(string(mainOut))
		tagCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "update-ref", "refs/tags/main", mainSHA) //nolint:gosec // test repo path (2026-12-20)
		if out, terr := tagCmd.CombinedOutput(); terr != nil {
			t.Fatalf("create tag main failed: %v\n%s", terr, string(out))
		}
		pub := &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		res, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
			Title: "default branch with same-named tag", Draft: true, Mode: domain.RunModeChore,
		})
		if err != nil {
			t.Fatalf("expected publish without --base to succeed when tag shares default branch name, got %v", err)
		}
		if res.State != domain.PublicationStatePublished || res.PR.BaseBranch != "main" {
			t.Fatalf("expected published against main, got %+v", res)
		}
	})

	t.Run("head_moved_between_pre_open_pr_inspect_and_open_pr_blocked", func(t *testing.T) {
		const runID = "run-head-moved-after-inspect"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		branch := "oap/" + runID
		otherWork := t.TempDir()
		runGit := func(dir string, args ...string) string {
			t.Helper()
			cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test fixture git invocation (2026-12-20)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=rival", "GIT_AUTHOR_EMAIL=rival@local",
				"GIT_COMMITTER_NAME=rival", "GIT_COMMITTER_EMAIL=rival@local",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
			}
			return strings.TrimSpace(string(out))
		}
		runGit(otherWork, "clone", "-q", bareDir, "wt")
		wt := filepath.Join(otherWork, "wt")
		if err := os.WriteFile(filepath.Join(wt, "rival.txt"), []byte("moved\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(wt, "add", "rival.txt")
		runGit(wt, "commit", "-q", "-m", "rival commit")
		rivalSHA := runGit(wt, "rev-parse", "HEAD")
		runGit(wt, "push", "-q", "origin", "HEAD:refs/heads/rival-ref")

		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		moved := false
		pub.onAfterInspect = func(_ int32, req scm.PushBranchRequest) {
			if !moved && req.Branch == branch {
				moved = true
				runGit(bareDir, "update-ref", "refs/heads/"+branch, rivalSHA)
			}
		}
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
			BaseBranch: "main", Title: "head moved after inspect", Draft: true, Mode: domain.RunModeChore,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked when head moved between pre-OpenPR inspect and OpenPR, got %v", err)
		}
		pubs, err := st.ListPublications(ctx, runID)
		if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStateReconciliationRequired || pubs[0].LastError != "remote_head_changed" {
			t.Fatalf("expected reconciliation_required (remote_head_changed), pubs=%+v err=%v", pubs, err)
		}
		if pubs[0].PRURL == "" || pubs[0].CommitSHA == rivalSHA {
			t.Fatalf("expected PR metadata preserved with verified CommitSHA != rivalSHA, got %+v", pubs[0])
		}
	})

	t.Run("rev_parse_head_failure_after_push_does_not_lose_commit_sha", func(t *testing.T) {
		const runID = "run-revparse-fail-post-push"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		branch := "oap/" + runID
		realGit, err := exec.LookPath("git")
		if err != nil {
			t.Fatal(err)
		}
		shimDir := t.TempDir()
		marker := filepath.Join(shimDir, "pushed")
		// Allow git push to succeed and fail any subsequent git rev-parse --verify HEAD call.
		script := fmt.Sprintf("#!/bin/sh\ncase \" $* \" in\n  *' push --no-verify '*)\n    %q \"$@\" && touch %q\n    exit $?\n    ;;\n  *' rev-parse --verify HEAD '*)\n    if test -f %q; then exit 1; fi\n    ;;\nesac\nexec %q \"$@\"\n",
			realGit, marker, marker, realGit)
		if err := os.WriteFile(filepath.Join(shimDir, "git"), []byte(script), 0o700); err != nil { //nolint:gosec // test PATH shim script (2026-12-20)
			t.Fatal(err)
		}
		t.Setenv("PATH", shimDir+":"+os.Getenv("PATH"))

		pub := &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		res, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
			BaseBranch: "main", Title: "post push revparse fail", Draft: true, Mode: domain.RunModeChore,
		})
		if err != nil {
			t.Fatalf("expected publish to succeed without post-push rev-parse, got %v", err)
		}
		if res.State != domain.PublicationStatePublished || res.CommitSHA == "" {
			t.Fatalf("expected published result with CommitSHA, got %+v", res)
		}
		pubs, lerr := st.ListPublications(ctx, runID)
		if lerr != nil || len(pubs) != 1 || pubs[0].CommitSHA != res.CommitSHA {
			t.Fatalf("expected persisted CommitSHA=%q, pubs=%+v err=%v", res.CommitSHA, pubs, lerr)
		}
	})

	t.Run("sha_named_tag_does_not_shadow_push_head", func(t *testing.T) {
		bareDir := filepath.Join(t.TempDir(), "origin.git")
		workDir := filepath.Join(t.TempDir(), "seed")
		runGit := func(dir string, args ...string) string {
			t.Helper()
			cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test fixture git command (2026-12-20)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=seed", "GIT_AUTHOR_EMAIL=seed@local",
				"GIT_COMMITTER_NAME=seed", "GIT_COMMITTER_EMAIL=seed@local",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
			}
			return strings.TrimSpace(string(out))
		}
		if err := os.MkdirAll(bareDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(workDir, 0o700); err != nil {
			t.Fatal(err)
		}
		runGit(bareDir, "init", "--bare", "-q", "-b", "main")
		runGit(workDir, "init", "-q", "-b", "main")
		if err := os.WriteFile(filepath.Join(workDir, "f.txt"), []byte("v1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(workDir, "add", "f.txt")
		runGit(workDir, "commit", "-q", "-m", "first")
		sha1 := runGit(workDir, "rev-parse", "HEAD")
		if err := os.WriteFile(filepath.Join(workDir, "f.txt"), []byte("v2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(workDir, "add", "f.txt")
		runGit(workDir, "commit", "-q", "-m", "second")
		sha2 := runGit(workDir, "rev-parse", "HEAD")
		// Tag commit 1 with the exact full 40-hex SHA of commit 2.
		runGit(workDir, "tag", sha2, sha1)
		runGit(workDir, "remote", "add", "origin", bareDir)
		runGit(workDir, "push", "-q", "origin", "main:main", "--tags")

		pub := &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}
		mirror, err := pub.FetchMirror(ctx, scm.FetchMirrorRequest{Repo: bareDir, Remote: bareDir, BaseRef: "main"})
		if err != nil {
			t.Fatalf("FetchMirror failed: %v", err)
		}
		defer func() { _ = mirror.Cleanup() }()
		pushRes, err := pub.PushBranch(ctx, scm.PushBranchRequest{
			WorkDir: mirror.Dir, Remote: bareDir, Branch: "oap/sha-tag", BaseBranch: "main",
		})
		if err != nil {
			t.Fatalf("PushBranch failed: %v", err)
		}
		if pushRes.CommitSHA != sha2 {
			t.Fatalf("expected PushBranch CommitSHA=%s, got %s", sha2, pushRes.CommitSHA)
		}
		remoteTip := runGit(bareDir, "rev-parse", "refs/heads/oap/sha-tag")
		if remoteTip != sha2 {
			t.Fatalf("expected remote branch tip %s (commit 2), got %s (tag shadowed push)", sha2, remoteTip)
		}
	})

	t.Run("github_pr_head_sha_mismatch_and_missing_blocked", func(t *testing.T) {
		const otherSHA = "0123456789abcdef0123456789abcdef01234567"
		for _, tc := range []struct {
			name    string
			findPR  bool
			headSHA string
			wantErr string
		}{
			{name: "open_pr_mismatched_head_sha", headSHA: otherSHA, wantErr: "remote_head_changed"},
			{name: "open_pr_missing_head_sha", headSHA: "", wantErr: "remote_head_changed"},
			{name: "find_open_pr_mismatched_head_sha", findPR: true, headSHA: otherSHA, wantErr: "remote_head_changed"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				runID := "run-gh-sha-" + tc.name
				if len(runID) > 32 {
					runID = runID[:32]
				}
				st, bareDir, _, now := setupCrashRecoveryPublishFixture(t, runID)
				branch := "oap/" + runID
				mainOut, err := exec.CommandContext(ctx, "git", "-C", bareDir, "rev-parse", "refs/heads/main").Output() //nolint:gosec // test fixture git repo (2026-12-20)
				if err != nil {
					t.Fatal(err)
				}
				mainSHA := strings.TrimSpace(string(mainOut))
				var apiPhase atomic.Int32
				ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/repos/org/repo-b/pulls":
						if tc.findPR && apiPhase.Load() == 1 {
							_ = json.NewEncoder(w).Encode([]map[string]any{{
								"id": 201, "number": 201, "html_url": "https://github.com/org/repo-b/pull/201", "draft": true,
								"head": map[string]string{"sha": tc.headSHA},
								"base": map[string]string{"sha": mainSHA},
							}})
							return
						}
						_, _ = w.Write([]byte(`[]`))
					case r.Method == http.MethodPost && r.URL.Path == "/repos/org/repo-b/pulls":
						if tc.findPR && apiPhase.Load() == 0 {
							apiPhase.Store(1)
							w.WriteHeader(http.StatusInternalServerError)
							return
						}
						w.WriteHeader(http.StatusCreated)
						_ = json.NewEncoder(w).Encode(map[string]any{
							"id": 202, "number": 202, "html_url": "https://github.com/org/repo-b/pull/202", "draft": true,
							"head": map[string]string{"sha": tc.headSHA},
							"base": map[string]string{"sha": mainSHA},
						})
					default:
						http.NotFound(w, r)
					}
				}))
				defer ghSrv.Close()

				ghPub := &scm.GitHubPublisher{
					APIBaseURL:  ghSrv.URL,
					DefaultRepo: "org/repo-b",
					Token:       strings.Join([]string{"test", "gh", "mismatch", "tok"}, "-"),
					Client:      ghSrv.Client(),
					Backstop:    backstop,
				}
				pipe := &scm.PublishPipeline{Store: st, Publisher: ghPub, Backstop: backstop, Now: func() time.Time { return now }}
				if tc.findPR {
					if _, err := pipe.Execute(ctx, scm.PublishRequest{
						RunID: runID, Repo: "org/repo-b", Remote: bareDir, Branch: branch,
						BaseBranch: "main", Title: "mismatch pr", Draft: true, Mode: domain.RunModeChore,
					}); err == nil {
						t.Fatal("expected initial OpenPR 500 error")
					}
					pubs, _ := st.ListPublications(ctx, runID)
					if len(pubs) != 1 {
						t.Fatalf("expected 1 pr_pending pub, got %+v", pubs)
					}
					if _, err := pipe.Execute(ctx, scm.PublishRequest{
						RunID: runID, ResumePublicationID: pubs[0].ID,
						Repo: "org/repo-b", Remote: bareDir, Branch: branch,
						BaseBranch: "main", Title: "mismatch pr", Draft: true, Mode: domain.RunModeChore,
					}); !errors.Is(err, security.ErrGateBlocked) {
						t.Fatalf("expected ErrGateBlocked on mismatched FindOpenPR head SHA, got %v", err)
					}
				} else {
					if _, err := pipe.Execute(ctx, scm.PublishRequest{
						RunID: runID, Repo: "org/repo-b", Remote: bareDir, Branch: branch,
						BaseBranch: "main", Title: "mismatch pr", Draft: true, Mode: domain.RunModeChore,
					}); !errors.Is(err, security.ErrGateBlocked) {
						t.Fatalf("expected ErrGateBlocked on mismatched/missing OpenPR head SHA, got %v", err)
					}
				}
				pubs, lerr := st.ListPublications(ctx, runID)
				if lerr != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStateReconciliationRequired || pubs[0].LastError != tc.wantErr || pubs[0].PRURL == "" {
					t.Fatalf("expected reconciliation_required (%s) with PRURL preserved, pubs=%+v err=%v", tc.wantErr, pubs, lerr)
				}
			})
		}
	})

	t.Run("post_open_pr_inspect_timeout_preserves_pr_receipt", func(t *testing.T) {
		const runID = "run-post-pr-inspect-timeout"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		// Call 1: pre-push InspectBranch; call 2: pre-OpenPR InspectBranches; call 3: post-OpenPR InspectBranches.
		pub.failInspectOnCall.Store(3)
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
			BaseBranch: "main", Title: "post pr inspect timeout", Draft: true, Mode: domain.RunModeChore,
		}); !errors.Is(err, security.ErrUpstreamFailed) {
			t.Fatalf("expected ErrUpstreamFailed on post-OpenPR inspection timeout, got %v", err)
		}
		pubs, lerr := st.ListPublications(ctx, runID)
		if lerr != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStatePRPending || pubs[0].PRID == "" || pubs[0].PRURL == "" {
			t.Fatalf("expected pr_pending with confirmed PRID/PRURL persisted, pubs=%+v err=%v", pubs, lerr)
		}
		pub.failInspectOnCall.Store(0)
		res, rerr := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubs[0].ID,
			Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
			BaseBranch: "main", Title: "post pr inspect timeout", Draft: true, Mode: domain.RunModeChore,
		})
		if rerr != nil {
			t.Fatalf("expected resume after post-OpenPR inspect timeout to reconcile existing PR, got %v", rerr)
		}
		if res.State != domain.PublicationStatePublished || res.PR.ID != pubs[0].PRID || res.PR.URL != pubs[0].PRURL || pub.openPRCalls.Load() != 1 {
			t.Fatalf("unexpected reconciled result=%+v openPRCalls=%d", res, pub.openPRCalls.Load())
		}
	})

	t.Run("recorded_pr_closed_before_retry_blocks_duplicate_pr", func(t *testing.T) {
		const runID = "run-recorded-pr-closed"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		pub.failInspectOnCall.Store(3)
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
			BaseBranch: "main", Title: "recorded pr closed", Draft: true, Mode: domain.RunModeChore,
		}); !errors.Is(err, security.ErrUpstreamFailed) {
			t.Fatalf("expected ErrUpstreamFailed on post-OpenPR inspection timeout, got %v", err)
		}
		pubs, lerr := st.ListPublications(ctx, runID)
		if lerr != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStatePRPending || pubs[0].PRID == "" || pubs[0].PRURL == "" {
			t.Fatalf("expected pr_pending with confirmed PRID/PRURL persisted, pubs=%+v err=%v", pubs, lerr)
		}
		if err := os.RemoveAll(recordsDir); err != nil {
			t.Fatal(err)
		}
		// Use a fresh publisher instance (simulating a process restart) so in-memory openedPRs
		// does not mask the deleted/closed remote PR record.
		pubRetry := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		pipeRetry := &scm.PublishPipeline{Store: st, Publisher: pubRetry, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipeRetry.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubs[0].ID,
			Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
			BaseBranch: "main", Title: "recorded pr closed", Draft: true, Mode: domain.RunModeChore,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked when recorded PR is no longer open, got %v", err)
		}
		after, aerr := st.ListPublications(ctx, runID)
		if aerr != nil || len(after) != 1 || after[0].State != domain.PublicationStateReconciliationRequired || after[0].LastError != "recorded_pr_not_open" {
			t.Fatalf("expected reconciliation_required (recorded_pr_not_open), pubs=%+v err=%v", after, aerr)
		}
		if pub.openPRCalls.Load() != 1 || pubRetry.openPRCalls.Load() != 0 {
			t.Fatalf("expected no duplicate OpenPR call after recorded PR disappeared, first=%d retry=%d", pub.openPRCalls.Load(), pubRetry.openPRCalls.Load())
		}
	})

	t.Run("find_open_pr_inspect_timeout_preserves_pr_receipt", func(t *testing.T) {
		const runID = "run-find-pr-inspect-timeout"
		st, bareDir, recordsDir, now := setupCrashRecoveryPublishFixture(t, runID)
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		pub.failAfterOpenPR.Store(true)
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
			BaseBranch: "main", Title: "find pr inspect timeout", Draft: true, Mode: domain.RunModeChore,
		}); !errors.Is(err, security.ErrUpstreamFailed) {
			t.Fatalf("expected ErrUpstreamFailed on simulated crash after OpenPR, got %v", err)
		}
		pubs1, lerr := st.ListPublications(ctx, runID)
		if lerr != nil || len(pubs1) != 1 || pubs1[0].State != domain.PublicationStatePRPending || pubs1[0].PRID != "" {
			t.Fatalf("expected pr_pending without persisted PRID after lost OpenPR response, pubs=%+v err=%v", pubs1, lerr)
		}

		// On retry: call 1 is InspectBranch (succeeds), FindOpenPR rediscovers the PR,
		// and call 2 is post-discovery InspectBranches (fails). Discovered PRID/PRURL must persist.
		pub.inspectCalls.Store(0)
		pub.failInspectOnCall.Store(2)
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubs1[0].ID,
			Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
			BaseBranch: "main", Title: "find pr inspect timeout", Draft: true, Mode: domain.RunModeChore,
		}); !errors.Is(err, security.ErrUpstreamFailed) {
			t.Fatalf("expected ErrUpstreamFailed on post-FindOpenPR inspection timeout, got %v", err)
		}
		pubs2, lerr2 := st.ListPublications(ctx, runID)
		if lerr2 != nil || len(pubs2) != 1 || pubs2[0].State != domain.PublicationStatePRPending || pubs2[0].PRID == "" || pubs2[0].PRURL == "" {
			t.Fatalf("expected discovered PRID/PRURL persisted before inspection failure, pubs=%+v err=%v", pubs2, lerr2)
		}

		// Simulate PR being closed/removed and process restart; must block duplicate OpenPR.
		if err := os.RemoveAll(recordsDir); err != nil {
			t.Fatal(err)
		}
		pubRestart := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: recordsDir, Backstop: backstop}}
		pipeRestart := &scm.PublishPipeline{Store: st, Publisher: pubRestart, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipeRestart.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubs2[0].ID,
			Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
			BaseBranch: "main", Title: "find pr inspect timeout", Draft: true, Mode: domain.RunModeChore,
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked when rediscovered PR is no longer open, got %v", err)
		}
		pubs3, lerr3 := st.ListPublications(ctx, runID)
		if lerr3 != nil || len(pubs3) != 1 || pubs3[0].State != domain.PublicationStateReconciliationRequired || pubs3[0].LastError != "recorded_pr_not_open" {
			t.Fatalf("expected reconciliation_required (recorded_pr_not_open), pubs=%+v err=%v", pubs3, lerr3)
		}
		if pub.openPRCalls.Load() != 1 || pubRestart.openPRCalls.Load() != 0 {
			t.Fatalf("expected no duplicate OpenPR call, initial=%d restart=%d", pub.openPRCalls.Load(), pubRestart.openPRCalls.Load())
		}
	})

	t.Run("verify_setup_trailing_whitespace_changes_policy_digest", func(t *testing.T) {
		const runID = "run-setup-ws-digest"
		bareDir, patch := setupRecoveryBareRepoAndPatch(t)
		work := t.TempDir()
		runGit := func(dir string, args ...string) {
			t.Helper()
			cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // test fixture git command (2026-12-20)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=seed", "GIT_AUTHOR_EMAIL=seed@local",
				"GIT_COMMITTER_NAME=seed", "GIT_COMMITTER_EMAIL=seed@local",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
			}
		}
		runGit(work, "clone", "-q", bareDir, "wt")
		wt := filepath.Join(work, "wt")
		if err := os.WriteFile(filepath.Join(wt, ".oap.yaml"), []byte("setup:\n  - \"echo ok \"\nverify: \"true\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(wt, "add", ".oap.yaml")
		runGit(wt, "commit", "-m", "setup with trailing space")
		runGit(wt, "push", "origin", "main")

		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		st, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/recover-repo", Harness: "exec", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		branch := "oap/" + runID
		pub := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "pr"), Backstop: backstop}}
		pub.failBeforeOpenPR.Store(true)
		pipe := &scm.PublishPipeline{Store: st, Publisher: pub, Backstop: backstop, Now: func() time.Time { return now }}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
			BaseBranch: "main", Title: "setup ws", Draft: true, Mode: domain.RunModeCraft,
			VerifyCommand: "true", VerifyRunner: "direct",
		}); err == nil {
			t.Fatal("expected initial verified publish to stop before OpenPR")
		}
		pubs1, err := st.ListPublications(ctx, runID)
		if err != nil || len(pubs1) != 1 || !pubs1[0].Verified {
			t.Fatalf("expected 1 verified publication before setup whitespace change, pubs=%+v err=%v", pubs1, err)
		}
		if err := os.WriteFile(filepath.Join(wt, ".oap.yaml"), []byte("setup:\n  - \"echo ok\"\nverify: \"true\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(wt, "add", ".oap.yaml")
		runGit(wt, "commit", "-m", "setup without trailing space")
		runGit(wt, "push", "origin", "main")

		pub.failBeforeOpenPR.Store(false)
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubs1[0].ID,
			Repo: bareDir, Remote: bareDir, Branch: branch,
			BaseBranch: "main", Title: "setup ws", Draft: true, Mode: domain.RunModeCraft,
			VerifyCommand: "true", VerifyRunner: "direct",
		}); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked when setup trailing whitespace changes policy digest, got %v", err)
		}
		if pub.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 OpenPR calls after setup whitespace change, got %d", pub.openPRCalls.Load())
		}
	})

	t.Run("git_local_default_empty_records_dir_recovers_after_published_write_failure", func(t *testing.T) {
		const runID = "run-git-local-empty-rec"
		st, bareDir, _, now := setupCrashRecoveryPublishFixture(t, runID)
		faultStore := &failPublishedOnceStore{Store: st}
		faultStore.armed.Store(true)
		pipe := &scm.PublishPipeline{
			Store:     faultStore,
			Publisher: &scm.GitLocalPublisher{Backstop: backstop},
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		if _, err := pipe.Execute(ctx, scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
			BaseBranch: "main", Title: "default empty records dir", Draft: true, Mode: domain.RunModeChore,
		}); err == nil {
			t.Fatal("expected simulated transient sqlite failure on final Published transition")
		}
		pubs, lerr := st.ListPublications(ctx, runID)
		if lerr != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStatePRPending || pubs[0].PRID != "" || pubs[0].PRURL != "" || pubs[0].PRNumber != 0 {
			t.Fatalf("expected pr_pending without synthetic in-memory PR coords, pubs=%+v err=%v", pubs, lerr)
		}

		// Restart with a fresh default GitLocalPublisher (empty RecordsDir) and healthy store.
		pipeRestart := &scm.PublishPipeline{
			Store:     st,
			Publisher: &scm.GitLocalPublisher{Backstop: backstop},
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		res, rerr := pipeRestart.Execute(ctx, scm.PublishRequest{
			RunID: runID, ResumePublicationID: pubs[0].ID,
			Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
			BaseBranch: "main", Title: "default empty records dir", Draft: true, Mode: domain.RunModeChore,
		})
		if rerr != nil {
			t.Fatalf("expected restart recovery for default empty RecordsDir git-local to succeed, got %v", rerr)
		}
		if res.State != domain.PublicationStatePublished || res.PR.ID == "" || res.PR.URL == "" {
			t.Fatalf("expected published result with PR receipt, got %+v", res)
		}
	})

	t.Run("recorded_pr_number_only_blocks_duplicate_pr_and_mismatch", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			seedOpenPR  bool
			wantLastErr string
		}{
			{"not_open", false, "recorded_pr_not_open"},
			{"mismatch", true, "recorded_pr_mismatch"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				runID := "run-pr-num-only-" + tc.name
				st, bareDir, _, now := setupCrashRecoveryPublishFixture(t, runID)
				faultStore := &failPublishedOnceStore{Store: st}
				faultStore.armed.Store(true)
				req := scm.PublishRequest{
					RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
					BaseBranch: "main", Title: "pr number only", Draft: true, Mode: domain.RunModeChore,
				}
				pipe := &scm.PublishPipeline{
					Store:     faultStore,
					Publisher: &scm.GitLocalPublisher{Backstop: backstop},
					Backstop:  backstop,
					Now:       func() time.Time { return now },
				}
				if _, err := pipe.Execute(ctx, req); err == nil {
					t.Fatal("expected initial publish to stop in pr_pending")
				}
				pubs, err := st.ListPublications(ctx, runID)
				if err != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStatePRPending {
					t.Fatalf("expected 1 pr_pending pub, pubs=%+v err=%v", pubs, err)
				}

				remote, err := openRecoverySQLite(t, backstop)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = remote.Close() }()
				runRec, found, err := st.GetRun(ctx, runID)
				if err != nil || !found {
					t.Fatalf("load run failed: found=%v err=%v", found, err)
				}
				patch, found, err := st.GetDiff(ctx, runID)
				if err != nil || !found {
					t.Fatalf("load diff failed: found=%v err=%v", found, err)
				}
				if err := remote.CreateRun(ctx, runRec); err != nil {
					t.Fatal(err)
				}
				if err := remote.SaveDiff(ctx, runID, patch); err != nil {
					t.Fatal(err)
				}
				receipt := pubs[0]
				receipt.PRID = ""
				receipt.PRURL = ""
				receipt.PRNumber = 7
				ingested, _, err := remote.RecordPublicationReceipt(ctx, receipt)
				if err != nil {
					t.Fatalf("RecordPublicationReceipt with PRNumber only failed: %v", err)
				}
				recDir := filepath.Join(t.TempDir(), "records")
				localPub := &scm.GitLocalPublisher{RecordsDir: recDir, Backstop: backstop}
				if tc.seedOpenPR {
					if _, oerr := localPub.OpenPR(ctx, scm.OpenPRRequest{
						Repo: bareDir, Remote: bareDir, HeadBranch: req.Branch,
						BaseBranch: req.BaseBranch, Title: req.Title, Draft: req.Draft,
					}); oerr != nil {
						t.Fatalf("seed mismatched local PR #1 failed: %v", oerr)
					}
				}
				pubWrap := &faultInjectPublisher{inner: localPub}
				pipeRemote := &scm.PublishPipeline{
					Store:     remote,
					Publisher: pubWrap,
					Backstop:  backstop,
					Now:       func() time.Time { return now },
				}
				req.ResumePublicationID = ingested.ID
				if _, err := pipeRemote.Execute(ctx, req); !errors.Is(err, security.ErrGateBlocked) {
					t.Fatalf("expected ErrGateBlocked for PRNumber-only %s, got %v", tc.name, err)
				}
				after, aerr := remote.ListPublications(ctx, runID)
				if aerr != nil || len(after) != 1 || after[0].State != domain.PublicationStateReconciliationRequired || after[0].LastError != tc.wantLastErr {
					t.Fatalf("expected reconciliation_required (%s), pubs=%+v err=%v", tc.wantLastErr, after, aerr)
				}
				if pubWrap.openPRCalls.Load() != 0 {
					t.Fatalf("expected 0 OpenPR calls, got %d", pubWrap.openPRCalls.Load())
				}
			})
		}
	})

	t.Run("reconciliation_required_pr_coords_without_commit_sha_blocks_push_and_pr", func(t *testing.T) {
		const runID = "run-recon-pr-no-sha"
		st, bareDir, _, now := setupCrashRecoveryPublishFixture(t, runID)
		faultStore := &failPublishedOnceStore{Store: st}
		faultStore.armed.Store(true)
		req := scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
			BaseBranch: "main", Title: "recon pr no sha", Draft: true, Mode: domain.RunModeChore,
		}
		// Compute a valid intent digest by running an initial attempt stopped before publish.
		initPipe := &scm.PublishPipeline{
			Store:     faultStore,
			Publisher: &scm.GitLocalPublisher{Backstop: backstop},
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		if _, err := initPipe.Execute(ctx, req); err == nil {
			t.Fatal("expected initial publish to stop before Published")
		}
		pubs, err := st.ListPublications(ctx, runID)
		if err != nil || len(pubs) != 1 {
			t.Fatalf("expected 1 publication, pubs=%+v err=%v", pubs, err)
		}

		remote, err := openRecoverySQLite(t, backstop)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = remote.Close() }()
		runRec, found, err := st.GetRun(ctx, runID)
		if err != nil || !found {
			t.Fatalf("load run failed: found=%v err=%v", found, err)
		}
		patch, found, err := st.GetDiff(ctx, runID)
		if err != nil || !found {
			t.Fatalf("load diff failed: found=%v err=%v", found, err)
		}
		if err := remote.CreateRun(ctx, runRec); err != nil {
			t.Fatal(err)
		}
		if err := remote.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
		// Import a reconciliation_required receipt carrying PRNumber=7 with no CommitSHA/ExpectedCommitSHA.
		receipt := pubs[0]
		receipt.State = domain.PublicationStateReconciliationRequired
		receipt.CommitSHA = ""
		receipt.ExpectedCommitSHA = ""
		receipt.PRID = ""
		receipt.PRURL = ""
		receipt.PRNumber = 7
		ingested, _, err := remote.RecordPublicationReceipt(ctx, receipt)
		if err != nil {
			t.Fatalf("RecordPublicationReceipt failed: %v", err)
		}

		// Delete the pushed head branch to simulate a missing remote branch while preserving
		// bareDir as Remote so canonical_target matches the recorded intent digest.
		pubWrap := &faultInjectPublisher{inner: &scm.GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "rec"), Backstop: backstop}}
		pipeRemote := &scm.PublishPipeline{
			Store:     remote,
			Publisher: pubWrap,
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		req.ResumePublicationID = ingested.ID
		delCmd := exec.CommandContext(ctx, "git", "-C", bareDir, "branch", "-D", req.Branch) //nolint:gosec // test fixture git repo (2026-12-20)
		if out, derr := delCmd.CombinedOutput(); derr != nil {
			t.Fatalf("delete remote branch failed: %v\n%s", derr, string(out))
		}
		if _, err := pipeRemote.Execute(ctx, req); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked for reconciliation_required PR without CommitSHA, got %v", err)
		}
		after, aerr := remote.ListPublications(ctx, runID)
		if aerr != nil || len(after) != 1 || after[0].State != domain.PublicationStateReconciliationRequired || after[0].LastError != "recorded_pr_missing_remote_branch" {
			t.Fatalf("expected reconciliation_required (recorded_pr_missing_remote_branch), pubs=%+v err=%v", after, aerr)
		}
		if pubWrap.pushCalls.Load() != 0 || pubWrap.openPRCalls.Load() != 0 {
			t.Fatalf("expected 0 push and 0 OpenPR calls, got push=%d openPR=%d", pubWrap.pushCalls.Load(), pubWrap.openPRCalls.Load())
		}
	})

	t.Run("git_local_empty_records_dir_post_pr_base_change_recovers", func(t *testing.T) {
		const runID = "run-git-local-empty-base-chg"
		st, bareDir, _, now := setupCrashRecoveryPublishFixture(t, runID)
		origPath := os.Getenv("PATH")
		gitBin, err := exec.LookPath("git")
		if err != nil {
			t.Fatal(err)
		}
		shimDir := t.TempDir()
		seenFile := filepath.Join(shimDir, "seen")
		branch := "oap/" + runID
		shimScript := fmt.Sprintf(`#!/bin/sh
case "$*" in
  *"ls-remote --heads "*" refs/heads/main refs/heads/%s")
    if [ -f %q ]; then
      export GIT_AUTHOR_NAME=test GIT_COMMITTER_NAME=test GIT_AUTHOR_EMAIL=test@example.org GIT_COMMITTER_EMAIL=test@example.org
      new=$(%q -C %q commit-tree 'main^{tree}' -p main -m advance) || exit 1
      %q -C %q update-ref refs/heads/main "$new" || exit 1
    fi
    touch %q ;;
esac
exec %q "$@"
`, branch, seenFile, gitBin, bareDir, gitBin, bareDir, seenFile, gitBin)
		if err := os.WriteFile(filepath.Join(shimDir, "git"), []byte(shimScript), 0o700); err != nil { //nolint:gosec // test shim script in temp dir (2026-12-20)
			t.Fatal(err)
		}
		t.Setenv("PATH", shimDir+string(os.PathListSeparator)+origPath)

		req := scm.PublishRequest{
			RunID: runID, Repo: bareDir, Remote: bareDir, Branch: branch,
			BaseBranch: "main", Title: "empty rec base change", Draft: true, Mode: domain.RunModeChore,
		}
		pipe1 := &scm.PublishPipeline{
			Store:     st,
			Publisher: &scm.GitLocalPublisher{Backstop: backstop},
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		if _, err := pipe1.Execute(ctx, req); !errors.Is(err, security.ErrGateBlocked) {
			t.Fatalf("expected ErrGateBlocked on post-OpenPR base branch change, got %v", err)
		}
		pubs, lerr := st.ListPublications(ctx, runID)
		if lerr != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStateReconciliationRequired || pubs[0].PRID != "" || pubs[0].PRURL != "" || pubs[0].PRNumber != 0 {
			t.Fatalf("expected reconciliation_required without synthetic in-memory PR coords, pubs=%+v err=%v", pubs, lerr)
		}

		t.Setenv("PATH", origPath)
		req.ResumePublicationID = pubs[0].ID
		pipe2 := &scm.PublishPipeline{
			Store:     st,
			Publisher: &scm.GitLocalPublisher{Backstop: backstop},
			Backstop:  backstop,
			Now:       func() time.Time { return now },
		}
		res, rerr := pipe2.Execute(ctx, req)
		if rerr != nil {
			t.Fatalf("expected restart recovery for default empty RecordsDir git-local after base change to succeed, got %v", rerr)
		}
		if res.State != domain.PublicationStatePublished || res.PR.ID == "" || res.PR.URL == "" {
			t.Fatalf("expected published result with PR receipt, got %+v", res)
		}
	})

	t.Run("command_publisher_named_github_honors_optional_shas", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			shaMode string
			wantErr error
		}{
			{"matching_shas", "match", nil},
			{"omitted_shas", "omit", nil},
			{"mismatched_head_sha", "mismatch", security.ErrGateBlocked},
		} {
			t.Run(tc.name, func(t *testing.T) {
				runID := "run-cmd-gh-" + strings.ReplaceAll(tc.name, "_", "-")
				st, bareDir, _, now := setupCrashRecoveryPublishFixture(t, runID)
				scriptPath := filepath.Join(t.TempDir(), "gh_plugin.py")
				script := `#!/usr/bin/env python3
import json, subprocess, sys
req = json.load(sys.stdin)
op = req.get("op")
if op == "fetch_mirror":
    dest = req["dest_dir"]
    subprocess.run(["git", "clone", "--no-local", "-q", req["remote"], dest], check=True)
    print(json.dumps({"protocol": "oap.plugin.v1", "work_dir": dest, "remote": req["remote"], "base_branch": "main"}))
elif op == "push_branch":
    wd = req["work_dir"]
    subprocess.run(["git", "push", "-q", req["remote"], f"HEAD:refs/heads/{req['branch']}"], cwd=wd, check=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=wd, text=True).strip()
    print(json.dumps({"protocol": "oap.plugin.v1", "remote": req["remote"], "branch": req["branch"], "commit_sha": sha}))
elif op == "open_pr":
    out = {"protocol": "oap.plugin.v1", "id": "plug-9", "number": 9, "url": "local://plugin-pr/9", "draft": req.get("draft", True)}
    mode = "` + tc.shaMode + `"
    if mode == "match":
        out["head_sha"] = subprocess.check_output(["git", "-C", req["remote"], "rev-parse", f"refs/heads/{req['head_branch']}"], text=True).strip()
        out["base_sha"] = subprocess.check_output(["git", "-C", req["remote"], "rev-parse", f"refs/heads/{req['base_branch']}"], text=True).strip()
    elif mode == "mismatch":
        out["head_sha"] = "f" * 40
        out["base_sha"] = subprocess.check_output(["git", "-C", req["remote"], "rev-parse", f"refs/heads/{req['base_branch']}"], text=True).strip()
    print(json.dumps(out))
else:
    print(json.dumps({"protocol": "oap.plugin.v1", "error": "unknown op"}))
`
				if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil { //nolint:gosec // test fixture plugin script requires 0700 (2026-12-20)
					t.Fatal(err)
				}
				pipe := &scm.PublishPipeline{
					Store: st,
					Publisher: &scm.CommandPublisher{
						PublisherName: "github",
						Command:       []string{scriptPath},
						Backstop:      backstop,
					},
					Backstop: backstop,
					Now:      func() time.Time { return now },
				}
				res, err := pipe.Execute(ctx, scm.PublishRequest{
					RunID: runID, Repo: bareDir, Remote: bareDir, Branch: "oap/" + runID,
					BaseBranch: "main", Title: "cmd github plugin", Draft: true, Mode: domain.RunModeChore,
				})
				if tc.wantErr != nil {
					if !errors.Is(err, tc.wantErr) {
						t.Fatalf("expected %v, got %v", tc.wantErr, err)
					}
					pubs, lerr := st.ListPublications(ctx, runID)
					if lerr != nil || len(pubs) != 1 || pubs[0].State != domain.PublicationStateReconciliationRequired || pubs[0].LastError != "remote_head_changed" {
						t.Fatalf("expected reconciliation_required (remote_head_changed), pubs=%+v err=%v", pubs, lerr)
					}
					return
				}
				if err != nil {
					t.Fatalf("expected CommandPublisher named github (%s) to succeed, got %v", tc.name, err)
				}
				if res.State != domain.PublicationStatePublished || res.PR.ID != "plug-9" {
					t.Fatalf("unexpected publish result: %+v", res)
				}
			})
		}
	})

	t.Run("unicode_nbsp_branch_name_inspected", func(t *testing.T) {
		bareDir, _ := setupRecoveryBareRepoAndPatch(t)
		const nbspBranch = "feature\u00a0one"
		out, err := exec.CommandContext(ctx, "git", "-C", bareDir, "rev-parse", "refs/heads/main").Output() //nolint:gosec // test fixture git repo (2026-12-20)
		if err != nil {
			t.Fatal(err)
		}
		mainSHA := strings.TrimSpace(string(out))
		if uout, uerr := exec.CommandContext(ctx, "git", "-C", bareDir, "update-ref", "refs/heads/"+nbspBranch, mainSHA).CombinedOutput(); uerr != nil { //nolint:gosec // test fixture git repo (2026-12-20)
			t.Fatalf("update-ref failed: %v\n%s", uerr, string(uout))
		}
		pub := &scm.GitLocalPublisher{Backstop: backstop}
		pair, ierr := pub.InspectBranches(ctx, scm.PushBranchRequest{
			WorkDir:    t.TempDir(),
			Remote:     bareDir,
			Branch:     nbspBranch,
			BaseBranch: "main",
		})
		if ierr != nil {
			t.Fatalf("InspectBranches failed for unicode nbsp branch: %v", ierr)
		}
		if !pair.Base.Exists || pair.Base.CommitSHA != mainSHA || !pair.Head.Exists || pair.Head.CommitSHA != mainSHA {
			t.Fatalf("expected both main and %q found at %s, got %+v", nbspBranch, mainSHA, pair)
		}
	})
}

type failPublishedOnceStore struct {
	store.Store
	armed atomic.Bool
}

func (s *failPublishedOnceStore) TransitionPublication(ctx context.Context, pub domain.Publication, ownerID string, expectedState domain.PublicationState, lockTTL time.Duration, now time.Time) error {
	if pub.State == domain.PublicationStatePublished && s.armed.Swap(false) {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "simulated transient sqlite write failure")
	}
	return s.Store.TransitionPublication(ctx, pub, ownerID, expectedState, lockTTL, now)
}

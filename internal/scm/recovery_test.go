package scm_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	inner            *scm.GitLocalPublisher
	failBeforePush   atomic.Bool
	failAfterPush    atomic.Bool
	failBeforeOpenPR atomic.Bool
	failAfterOpenPR  atomic.Bool
	pushCalls        atomic.Int32
	openPRCalls      atomic.Int32
	inspectCalls     atomic.Int32
	findPRCalls      atomic.Int32
}

func (f *faultInjectPublisher) Name() string { return f.inner.Name() }

func (f *faultInjectPublisher) FetchMirror(ctx context.Context, req scm.FetchMirrorRequest) (*scm.MirrorWorkspace, error) {
	return f.inner.FetchMirror(ctx, req)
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
	if f.failAfterOpenPR.Swap(false) {
		return scm.PRResult{}, security.UpstreamFailedError("simulated crash immediately after OpenPR")
	}
	return res, nil
}

func (f *faultInjectPublisher) Comment(ctx context.Context, req scm.CommentRequest) error {
	return f.inner.Comment(ctx, req)
}

func (f *faultInjectPublisher) InspectBranch(ctx context.Context, req scm.PushBranchRequest) (scm.RemoteBranchState, error) {
	f.inspectCalls.Add(1)
	return f.inner.InspectBranch(ctx, req)
}

func (f *faultInjectPublisher) FindOpenPR(ctx context.Context, req scm.OpenPRRequest) (scm.PRResult, bool, error) {
	f.findPRCalls.Add(1)
	return f.inner.FindOpenPR(ctx, req)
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

func setupRecoveryBareRepoAndPatch(t *testing.T) (bareDir string, patch []byte) {
	t.Helper()
	bareDir = filepath.Join(t.TempDir(), "origin.git")
	workDir := filepath.Join(t.TempDir(), "seed")
	runGit := func(dir string, args ...string) {
		t.Helper()
		c := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // test fixture git command (2026-12-16)
		c.Dir = dir
		c.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=seed",
			"GIT_AUTHOR_EMAIL=seed@local",
			"GIT_COMMITTER_NAME=seed",
			"GIT_COMMITTER_EMAIL=seed@local",
		)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	if err := os.MkdirAll(bareDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(bareDir, "init", "--bare", "-q", "-b", "main")
	runGit(workDir, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "app.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", "app.txt")
	runGit(workDir, "commit", "-q", "-m", "initial")
	runGit(workDir, "remote", "add", "origin", bareDir)
	runGit(workDir, "push", "-q", "origin", "main:main")
	patch = []byte("diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-v1\n+v2\n")
	return bareDir, patch
}

func setupCrashRecoveryPublishFixture(t *testing.T, runID string) (st *store.SQLiteStore, bareDir, recordsDir string, now time.Time) {
	t.Helper()
	bareDir, patch := setupRecoveryBareRepoAndPatch(t)
	now = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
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
	t.Run("non_reconcilable_stops_in_reconciliation_required", func(t *testing.T) {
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
	ctx := context.Background()
	bareDir, patch := setupRecoveryBareRepoAndPatch(t)
	st, err := store.OpenSQLite(t.TempDir(), nil)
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
		st, err := store.OpenSQLite(t.TempDir(), nil)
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
		st, err := store.OpenSQLite(t.TempDir(), nil)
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

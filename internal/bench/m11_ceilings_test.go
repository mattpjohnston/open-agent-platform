package bench_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/bench"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestReplayerAppliesHostResourceCeilingsToVerifyScorerWithoutCappingCraft(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	repoDir := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.name", "Test"},
		{"config", "user.email", "test@example.com"},
	} {
		if out, err := exec.CommandContext(ctx, "git", append([]string{"-C", repoDir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(repoDir, "app.txt"), []byte("seed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".oap.yaml"), []byte("verify: \"sleep 10\"\nverify_timeout: 30s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"add", "."},
		{"commit", "-q", "-m", "seed"},
	} {
		if out, err := exec.CommandContext(ctx, "git", append([]string{"-C", repoDir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	headOut, err := exec.CommandContext(ctx, "git", "-C", repoDir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	baseCommit := strings.TrimSpace(string(headOut))

	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	snap := domain.RunSnapshot{
		RunID:      "run-bench-ceil",
		Repo:       repoDir,
		BaseCommit: baseCommit,
		Mode:       domain.RunModeCraft,
		Harness:    "exec",
		Runner:     "direct",
		Command:    []string{"sh", "-c", "echo changed >> app.txt"},
		VerifyCmd:  "sleep 10",
		RepoConfig: domain.RepoConfig{
			Verify:        "sleep 10",
			VerifyTimeout: "30s",
		},
		RecordedAt: time.Now().UTC(),
	}

	replayer, err := bench.NewReplayer(bench.ReplayerConfig{
		Store:           st,
		Runner:          &sandbox.DirectRunner{},
		SkipGateEnqueue: true,
		ResourceCeilings: domain.SandboxResourceCaps{
			MemoryMB:      256,
			CPUs:          1.0,
			VerifyTimeout: 250 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewReplayer failed: %v", err)
	}

	start := time.Now()
	report, err := replayer.Replay(ctx, bench.ReplayRequest{
		BenchID:     "bench-ceil-1",
		SourceRunID: snap.RunID,
		Snapshot:    &snap,
		Variants: []domain.BenchVariant{
			{Name: "arm-a", Harness: "exec"},
		},
	})
	if err != nil {
		t.Fatalf("Replay failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("expected verify_timeout ceiling 250ms to bound VerifyScorer, took %v", elapsed)
	}
	if len(report.Variants) != 1 || report.Variants[0].Verdict != domain.VerdictFail {
		t.Fatalf("expected timed-out verify scorer to yield FAIL verdict, got %+v", report.Variants)
	}

	// Regression 2: A verify command that traps SIGTERM and exits 0 after deadline expiry MUST STILL FAIL (never PASS).
	trapSnap := snap
	trapSnap.RunID = "run-bench-trap"
	trapSnap.VerifyCmd = "trap 'exit 0' TERM; sleep 10; exit 1"
	trapSnap.RepoConfig.Verify = trapSnap.VerifyCmd
	trapRep, err := replayer.Replay(ctx, bench.ReplayRequest{
		BenchID:     "bench-trap-1",
		SourceRunID: trapSnap.RunID,
		Snapshot:    &trapSnap,
		Variants:    []domain.BenchVariant{{Name: "arm-trap", Harness: "exec"}},
	})
	if err != nil {
		t.Fatalf("Replay(trap) failed: %v", err)
	}
	if len(trapRep.Variants) != 1 || trapRep.Variants[0].Verdict != domain.VerdictFail {
		t.Fatalf("expected SIGTERM-trapping expired verify to yield FAIL, got %+v", trapRep.Variants)
	}

	// Regression 3: Long VariantTimeout (25h) succeeds cleanly when snapshot has no verify command.
	noVerifySnap := snap
	noVerifySnap.RunID = "run-bench-longvar"
	noVerifySnap.VerifyCmd = ""
	noVerifySnap.RepoConfig.Verify = ""
	noVerifySnap.RepoConfig.VerifyTimeout = ""
	longRep, err := replayer.Replay(ctx, bench.ReplayRequest{
		BenchID:        "bench-longvar-1",
		SourceRunID:    noVerifySnap.RunID,
		Snapshot:       &noVerifySnap,
		VariantTimeout: 25 * time.Hour,
		Variants:       []domain.BenchVariant{{Name: "arm-long", Harness: "exec"}},
	})
	if err != nil {
		t.Fatalf("Replay with 25h VariantTimeout and no verify cmd failed: %v", err)
	}
	if len(longRep.Variants) != 1 || longRep.Variants[0].Status != domain.RunStatusSucceeded {
		t.Fatalf("expected 25h variant without verify to succeed, got %+v", longRep.Variants)
	}
}

type slowQuiesceRunner struct {
	sandbox.Runner
	delay time.Duration
}

func (r *slowQuiesceRunner) WithQuiesced(_ context.Context, _ *sandbox.Instance, fn func() error) error {
	time.Sleep(r.delay)
	return fn()
}

type benchDeadlineSpyRunner struct {
	sandbox.Runner
	verifyRemaining time.Duration
}

func (r *benchDeadlineSpyRunner) Exec(ctx context.Context, inst *sandbox.Instance, req sandbox.ExecRequest) (int, error) {
	if len(req.Argv) >= 3 && req.Argv[0] == "sh" && req.Argv[1] == "-c" && req.Argv[2] == "true" {
		if dl, ok := ctx.Deadline(); ok {
			r.verifyRemaining = time.Until(dl)
		}
	}
	return r.Runner.Exec(ctx, inst, req)
}

func TestVerifyScorerDoesNotTimeoutDuringPostVerifyWorkspaceInspection(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	repoDir := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.name", "Test"},
		{"config", "user.email", "test@example.com"},
	} {
		if out, err := exec.CommandContext(ctx, "git", append([]string{"-C", repoDir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(repoDir, "app.txt"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "app.txt"}, {"commit", "-q", "-m", "init"}} {
		if out, err := exec.CommandContext(ctx, "git", append([]string{"-C", repoDir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runner := &slowQuiesceRunner{Runner: &sandbox.DirectRunner{}, delay: 180 * time.Millisecond}
	env, err := runner.Prepare(ctx, sandbox.SandboxSpec{
		RunID:    "run-verify-quiesce",
		RepoDir:  repoDir,
		WorkRoot: t.TempDir(),
		NoProxy:  true,
	})
	if err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	inst, err := runner.Start(ctx, env)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(func() { _ = runner.Destroy(context.Background(), inst) })

	// Fast verify command completes well within 120ms, while post-verify quiesce takes 180ms (> 120ms).
	// VerifyScorer MUST classify based on command execution completion (PASS), not post-verify latency.
	res, err := (bench.VerifyScorer{Timeout: 120 * time.Millisecond}).Score(ctx, bench.ScoreInput{
		Snapshot: domain.RunSnapshot{VerifyCmd: "true"},
		Runner:   runner,
		Instance: inst,
		WorkDir:  inst.WorkDir,
	})
	if err != nil {
		t.Fatalf("VerifyScorer returned unexpected error: %v", err)
	}
	if res.Verdict != domain.VerdictPass {
		t.Fatalf("expected PASS when verify finishes before timeout despite slow post-verify quiesce, got %+v", res)
	}

	// Explicit parent cancellation during verify execution must return context.Canceled cleanly.
	pCtx, pCancel := context.WithCancel(ctx)
	go func() {
		time.Sleep(50 * time.Millisecond)
		pCancel()
	}()
	_, err = (bench.VerifyScorer{Timeout: 5 * time.Second}).Score(pCtx, bench.ScoreInput{
		Snapshot: domain.RunSnapshot{VerifyCmd: "sleep 5"},
		Runner:   &sandbox.DirectRunner{},
		Instance: inst,
		WorkDir:  inst.WorkDir,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled when parent context is canceled during verify, got %v", err)
	}

	// Regressions (with a 15m parent context so parent deadline never masks scorer deadlines):
	//  (a) Host ceiling 1h with unset repo/variant timeout stays at ~2m default (never extended to 1h).
	//  (b) Explicit VariantTimeout 10m with unset repo/host ceiling stays at ~10m (never shortened to 2m).
	//  (c) Host ceiling 3m monotonically tightens VariantTimeout 10m to ~3m.
	longCtx, longCancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer longCancel()
	headOut, err := exec.CommandContext(longCtx, "git", "-C", repoDir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("git rev-parse HEAD failed: %v", err)
	}
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	runDeadlineCase := func(benchID string, hostCeil, variantTimeout time.Duration) time.Duration {
		t.Helper()
		spy := &benchDeadlineSpyRunner{Runner: &sandbox.DirectRunner{}}
		rep, rerr := bench.NewReplayer(bench.ReplayerConfig{
			Store:            st,
			Runner:           spy,
			WorkRoot:         t.TempDir(),
			ResourceCeilings: domain.SandboxResourceCaps{VerifyTimeout: hostCeil},
		})
		if rerr != nil {
			t.Fatal(rerr)
		}
		s := domain.RunSnapshot{
			RunID:      "run-" + benchID,
			Repo:       repoDir,
			BaseCommit: strings.TrimSpace(string(headOut)),
			Mode:       domain.RunModeCraft,
			Harness:    "exec",
			Runner:     "direct",
			Command:    []string{"true"},
			VerifyCmd:  "true",
			RecordedAt: time.Now().UTC(),
		}
		if _, rerr := rep.Replay(longCtx, bench.ReplayRequest{
			BenchID:        benchID,
			SourceRunID:    s.RunID,
			Snapshot:       &s,
			VariantTimeout: variantTimeout,
			Variants:       []domain.BenchVariant{{Name: "arm", Harness: "exec"}},
		}); rerr != nil {
			t.Fatalf("Replay(%s) failed: %v", benchID, rerr)
		}
		return spy.verifyRemaining
	}

	remDefault := runDeadlineCase("bench-high-ceil-default", time.Hour, 0)
	if remDefault < 90*time.Second || remDefault > 2*time.Minute+time.Second {
		t.Fatalf("expected ~2m VerifyScorer deadline under 1h host ceiling with unset timeout, got %v", remDefault)
	}
	remExplicitVar := runDeadlineCase("bench-explicit-10m", 0, 10*time.Minute)
	if remExplicitVar < 9*time.Minute || remExplicitVar > 10*time.Minute+time.Second {
		t.Fatalf("expected ~10m VerifyScorer deadline for explicit VariantTimeout=10m, got %v", remExplicitVar)
	}
	remClampedVar := runDeadlineCase("bench-clamped-3m", 3*time.Minute, 10*time.Minute)
	if remClampedVar < 2*time.Minute+30*time.Second || remClampedVar > 3*time.Minute+time.Second {
		t.Fatalf("expected ~3m VerifyScorer deadline when 3m host ceiling tightens 10m VariantTimeout, got %v", remClampedVar)
	}
}

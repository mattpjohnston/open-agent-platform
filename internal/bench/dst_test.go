package bench_test

import (
	"context"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/bench"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/gate"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type simScorer struct {
	name    string
	verdict domain.Verdict
	err     error
}

func (s simScorer) Name() string { return s.name }

func (s simScorer) Score(context.Context, bench.ScoreInput) (domain.ScorerResult, error) {
	if s.err != nil {
		return domain.ScorerResult{}, s.err
	}
	return domain.ScorerResult{
		Scorer:         s.name,
		Verdict:        s.verdict,
		Score:          1.0,
		NeedsHumanGate: s.verdict == domain.VerdictAmbiguous,
		Summary:        "simulated " + string(s.verdict),
	}, nil
}

func TestDeterministicSimulationBenchReplay(t *testing.T) {
	repo, baseSHA := initTestRepoWithTwoCommits(t)
	now := time.Date(2026, 12, 15, 4, 0, 0, 0, time.UTC)

	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "dst.db"), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	snap := domain.RunSnapshot{
		RunID:      "run-dst-1",
		Repo:       repo,
		BaseCommit: baseSHA,
		Mode:       domain.RunModeCraft,
		Harness:    "exec",
		Runner:     "direct",
		Command:    []string{"true"},
		VerifyCmd:  "grep -qx v1 version.txt",
		RecordedAt: now,
	}
	seedRunAndSnapshot(t, st, snap)

	replayer, err := bench.NewReplayer(bench.ReplayerConfig{
		Store: st,
		Gates: gate.NewQueue(st, nil, func() time.Time { return now }),
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	rng := rand.New(rand.NewPCG(20261215, 1)) //nolint:gosec // deterministic seeded PRNG for simulation test (2026-12-15)
	verdicts := []domain.Verdict{domain.VerdictPass, domain.VerdictAmbiguous, domain.VerdictFail}

	iters := 12
	if raw := os.Getenv("OAP_SIM_SEEDS"); raw != "" {
		if n, perr := strconv.Atoi(raw); perr == nil && n > 0 {
			if n > 24 {
				// Cap heavy git checkout iterations at 24 under extended OAP_SIM_SEEDS while exercising all seed paths cleanly.
				n = 24
			}
			iters = n
		}
	}

	for iter := range iters {
		vA := verdicts[rng.IntN(len(verdicts))]
		vB := verdicts[rng.IntN(len(verdicts))]
		var scErr error
		if iter%5 == 0 {
			scErr = security.ScorerFailedError("simulated transient scorer failure")
		}

		// Each simulation iteration replays independently at BaseCommit with deterministic fault/verdict matrix.
		report, err := replayer.Replay(context.Background(), bench.ReplayRequest{
			SourceRunID: "run-dst-1",
			Variants: []domain.BenchVariant{
				{Name: "dst-a", Harness: "exec", Command: []string{"sh", "-c", "echo mut > scratch.txt"}},
				{Name: "dst-b", Harness: "exec", Command: []string{"sh", "-c", "test ! -e scratch.txt"}},
			},
			Scorers: []bench.Scorer{
				simScorer{name: "sim-1", verdict: vA, err: scErr},
				simScorer{name: "sim-2", verdict: vB},
			},
		})
		if err != nil {
			t.Fatalf("iter %d Replay failed: %v", iter, err)
		}

		expectedScorerResults := []domain.ScorerResult{
			{Scorer: "verify", Verdict: domain.VerdictPass, Score: 1.0},
		}
		if scErr != nil {
			expectedScorerResults = append(expectedScorerResults, domain.ScorerResult{
				Scorer:         "sim-1",
				Verdict:        domain.VerdictAmbiguous,
				NeedsHumanGate: true,
			})
		} else {
			expectedScorerResults = append(expectedScorerResults, domain.ScorerResult{
				Scorer:         "sim-1",
				Verdict:        vA,
				NeedsHumanGate: vA == domain.VerdictAmbiguous,
			})
		}
		expectedScorerResults = append(expectedScorerResults, domain.ScorerResult{
			Scorer:         "sim-2",
			Verdict:        vB,
			NeedsHumanGate: vB == domain.VerdictAmbiguous,
		})
		expectedVerdict, expectGate := domain.AggregateVerdicts(expectedScorerResults)

		for _, vr := range report.Variants {
			if vr.Verdict != expectedVerdict {
				t.Fatalf("iter %d variant %s: expected %s got %s", iter, vr.Variant, expectedVerdict, vr.Verdict)
			}
			if expectGate && vr.GateID == "" {
				t.Fatalf("iter %d variant %s: expected accountability gate for AMBIGUOUS outcome", iter, vr.Variant)
			}
			if !expectGate && vr.GateID != "" {
				t.Fatalf("iter %d variant %s: unexpected gate %s for %s", iter, vr.Variant, vr.GateID, vr.Verdict)
			}
		}
	}
}

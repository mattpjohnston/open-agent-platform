package gate

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestEvaluateDiffScopeContracts(t *testing.T) {
	t.Parallel()
	patch := []byte(`diff --git a/internal/app/main.go b/internal/app/main.go
new file mode 100644
--- /dev/null
+++ b/internal/app/main.go
@@ -0,0 +1,2 @@
+package app
+func ok() {}
diff --git a/internal/app/helper.go b/internal/app/helper.go
--- a/internal/app/helper.go
+++ b/internal/app/helper.go
@@ -1 +1 @@
-old
+new
`)

	rep, err := EvaluateDiffScope(patch, []string{"internal/**/*.go"}, []string{".github/**"})
	if err != nil {
		t.Fatalf("expected valid patch in allowed_paths, got %v", err)
	}
	if !rep.Allowed || len(rep.Files) != 2 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// Denied path strictly overrides allowed_paths even with broad allowlists.
	deniedPatch := []byte("diff --git a/internal/secret/cfg.yaml b/internal/secret/cfg.yaml\n--- /dev/null\n+++ b/internal/secret/cfg.yaml\n@@ -0,0 +1 @@\n+x: 1\n")
	rep, err = EvaluateDiffScope(deniedPatch, []string{"internal/**"}, []string{"**/secret/**"})
	if !errors.Is(err, security.ErrPathDenied) || rep.Allowed || len(rep.Denied) != 1 {
		t.Fatalf("expected ErrPathDenied for denied path override, got err=%v rep=%+v", err, rep)
	}

	// Out-of-scope file must fail closed.
	outPatch := []byte("diff --git a/cmd/oap/main.go b/cmd/oap/main.go\n--- a/cmd/oap/main.go\n+++ b/cmd/oap/main.go\n@@ -1 +1 @@\n-a\n+b\n")
	rep, err = EvaluateDiffScope(outPatch, []string{"internal/**"}, nil)
	if !errors.Is(err, security.ErrPathDenied) || rep.Allowed || len(rep.OutOfScope) != 1 {
		t.Fatalf("expected ErrPathDenied for out-of-scope patch, got err=%v rep=%+v", err, rep)
	}

	// Traditional unified timestamp header must not slip a denied path past denied_paths.
	tsBypass := []byte("--- /dev/null\n+++ b/internal/secret.txt 2026-12-10\n@@ -0,0 +1 @@\n+x\n")
	if _, err := EvaluateDiffScope(tsBypass, []string{"internal/**"}, []string{"internal/secret.txt"}); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected timestamped unified path to trigger deny check, got %v", err)
	}

	// Canonical git diff filenames with spaces remain supported.
	spaced := []byte("diff --git a/docs/my note.md b/docs/my note.md\n--- /dev/null\n+++ b/docs/my note.md\n@@ -0,0 +1 @@\n+# hi\n")
	if rep, err := EvaluateDiffScope(spaced, []string{"docs/*.md"}, nil); err != nil || !rep.Allowed {
		t.Fatalf("expected valid spaced filename under diff --git, got err=%v rep=%+v", err, rep)
	}

	// Unsafe structural artifacts fail closed even when allowlists are empty.
	unsafeDiffs := []struct {
		name string
		raw  string
		want error
	}{
		{"empty", "   ", security.ErrInvalidInput},
		{"nul", "--- /dev/null\n+++ b/a.txt\n@@ -0,0 +1 @@\n+\x00\n", security.ErrPathDenied},
		{"symlink_mode", "diff --git a/l b/l\nnew file mode 120000\n--- /dev/null\n+++ b/l\n@@ -0,0 +1 @@\n+/etc/passwd\n", security.ErrSymlinkEscape},
		{"git_dir", "diff --git a/.git/config b/.git/config\n--- /dev/null\n+++ b/.git/config\n@@ -0,0 +1 @@\n+x\n", security.ErrPathDenied},
		{"mcp_json", "--- /dev/null\n+++ b/sub/.mcp.json\n@@ -0,0 +1 @@\n+{}\n", security.ErrPathDenied},
		{"binary", "GIT binary patch\nliteral 1\n", security.ErrPathDenied},
		{"p1_escape", "--- /dev/null\n+++ x/../etc/passwd\n@@ -0,0 +1 @@\n+x\n", security.ErrPathDenied},
	}
	for _, tc := range unsafeDiffs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EvaluateDiffScope([]byte(tc.raw), nil, nil); !errors.Is(err, tc.want) {
				t.Fatalf("case %s: expected %v, got %v", tc.name, tc.want, err)
			}
		})
	}

	// Repeated ** segments must execute in sub-millisecond polynomial time.
	start := time.Now()
	if matchGlob("a/**/**/**/**/**/**/**/b", "a/1/2/3/4/5/6/7/8/9/c") {
		t.Fatal("non-matching pathological glob unexpectedly matched")
	}
	if time.Since(start) > 25*time.Millisecond {
		t.Fatalf("glob matching took unexpectedly long: %v", time.Since(start))
	}

	t.Run("pattern_validation_and_glob_edges", func(t *testing.T) {
		validPatch := []byte("--- /dev/null\n+++ b/cmd/oap/a.go\n@@ -0,0 +1 @@\n+package main\n")
		badPatterns := []string{
			"cmd/\x01*",
			"   ",
			"/abs/*",
			"cmd\\oap\\*.go",
			"cmd//oap/*.go",
			"cmd/../oap/*.go",
			".",
			"../outside",
		}
		for _, pat := range badPatterns {
			if _, err := EvaluateDiffScope(validPatch, []string{pat}, nil); !errors.Is(err, security.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for bad allowed pattern %q, got %v", pat, err)
			}
			if _, err := EvaluateDiffScope(validPatch, nil, []string{pat}); !errors.Is(err, security.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for bad denied pattern %q, got %v", pat, err)
			}
		}

		// ? single-char wildcard and * backtracking assertions.
		repQ, err := EvaluateDiffScope(validPatch, []string{"cmd/oap/?.go"}, nil)
		if err != nil || !repQ.Allowed || !reflect.DeepEqual(repQ.Files, []string{"cmd/oap/a.go"}) {
			t.Fatalf("expected ? single-char glob to match cmd/oap/a.go, got rep=%+v err=%v", repQ, err)
		}
		repQMiss, err := EvaluateDiffScope([]byte("--- /dev/null\n+++ b/cmd/oap/ab.go\n@@ -0,0 +1 @@\n+x\n"), []string{"cmd/oap/?.go"}, nil)
		if !errors.Is(err, security.ErrPathDenied) || repQMiss.Allowed || !reflect.DeepEqual(repQMiss.OutOfScope, []string{"cmd/oap/ab.go"}) {
			t.Fatalf("expected ? glob not to match 2-char basename, got rep=%+v err=%v", repQMiss, err)
		}

		repStar, err := EvaluateDiffScope([]byte("--- /dev/null\n+++ b/pkg/pre_foo_foo.go\n@@ -0,0 +1 @@\n+x\n"), []string{"**/pre*foo.go"}, nil)
		if err != nil || !repStar.Allowed {
			t.Fatalf("expected backtracking * glob to match, got rep=%+v err=%v", repStar, err)
		}
		repTrailingStarStar, err := EvaluateDiffScope([]byte("--- /dev/null\n+++ b/a/b/c.go\n@@ -0,0 +1 @@\n+x\n"), []string{"a/**"}, nil)
		if err != nil || !repTrailingStarStar.Allowed {
			t.Fatalf("expected trailing ** glob to match nested path, got rep=%+v err=%v", repTrailingStarStar, err)
		}

		// Multi-file sorted Denied and OutOfScope reporting.
		multi := []byte("diff --git a/z/bad.go b/z/bad.go\n--- /dev/null\n+++ b/z/bad.go\n@@ -0,0 +1 @@\n+x\ndiff --git a/a/secret.go b/a/secret.go\n--- /dev/null\n+++ b/a/secret.go\n@@ -0,0 +1 @@\n+x\n")
		repMulti, err := EvaluateDiffScope(multi, []string{"ok/**"}, []string{"a/secret.go"})
		if !errors.Is(err, security.ErrPathDenied) || repMulti.Allowed || !reflect.DeepEqual(repMulti.Denied, []string{"a/secret.go"}) || !reflect.DeepEqual(repMulti.OutOfScope, []string{"z/bad.go"}) {
			t.Fatalf("unexpected multi-violation report: rep=%+v err=%v", repMulti, err)
		}

		// Oversized patch and header-only zero-file diff both return ErrInvalidInput.
		oversized := bytes.Repeat([]byte("a"), maxScopePatchBytes+1)
		if _, err := EvaluateDiffScope(oversized, nil, nil); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for oversized patch, got %v", err)
		}
		noFiles := []byte("--- /dev/null\n+++ /dev/null\n")
		if _, err := EvaluateDiffScope(noFiles, nil, nil); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for zero-file diff, got %v", err)
		}

		// P0 regression checks: -p1 arbitrary prefix spoof, a/b/ double-strip,
		// rename b/ prefix preservation, and activeGitPaths reset across sections.
		p1Spoof := []byte("--- /dev/null\n+++ internal/.github/workflows/pwn.yml\n@@ -0,0 +1 @@\n+name: pwn\n")
		if _, err := EvaluateDiffScope(p1Spoof, []string{"internal/**"}, []string{".github/**"}); !errors.Is(err, security.ErrPathDenied) {
			t.Fatalf("expected arbitrary -p1 prefix spoof to fail closed, got %v", err)
		}
		abDelete := []byte("--- a/b/secret.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-secret\n")
		if _, err := EvaluateDiffScope(abDelete, []string{"**"}, []string{"b/**"}); !errors.Is(err, security.ErrPathDenied) {
			t.Fatalf("expected a/b/secret.txt deletion to match denied b/**, got %v", err)
		}
		staleGitPaths := []byte("diff --git \"a/internal/secret.txt 2026-12-10\" \"b/internal/secret.txt 2026-12-10\"\n" +
			"--- /dev/null\n" +
			"+++ \"b/internal/secret.txt 2026-12-10\"\n" +
			"@@ -0,0 +1 @@\n+ok\n\n" +
			"--- /dev/null\n" +
			"+++ b/internal/secret.txt 2026-12-10\n" +
			"@@ -0,0 +1 @@\n+pwn\n")
		if _, err := EvaluateDiffScope(staleGitPaths, []string{"internal/**"}, []string{"internal/secret.txt"}); !errors.Is(err, security.ErrPathDenied) {
			t.Fatalf("expected second section space-timestamped unified diff to trigger deny rule, got %v", err)
		}
	})
}

func TestEvaluatePublishWindow(t *testing.T) {
	t.Parallel()
	// Friday 2026-12-11 10:00 UTC -> 02:00 PST (America/Los_Angeles).
	friMorningUTC := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	winWork := domain.PublishWindow{
		Timezone: "America/Los_Angeles",
		Days:     []string{"mon", "tue", "wed", "thu", "fri"},
		Start:    "09:00",
		End:      "17:00",
	}
	dec, err := EvaluatePublishWindow(winWork, friMorningUTC)
	if err != nil {
		t.Fatalf("EvaluatePublishWindow failed: %v", err)
	}
	if dec.Allowed || dec.NextOpenAt.IsZero() {
		t.Fatalf("expected closed at 02:00 PST with NextOpenAt populated, got %+v", dec)
	}
	wantOpen := time.Date(2026, 12, 11, 17, 0, 0, 0, time.UTC) // 09:00 PST == 17:00 UTC
	if !dec.NextOpenAt.Equal(wantOpen) {
		t.Fatalf("expected NextOpenAt %v, got %v", wantOpen, dec.NextOpenAt)
	}

	// 18:00 UTC == 10:00 PST -> open.
	friOpenUTC := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	decOpen, err := EvaluatePublishWindow(winWork, friOpenUTC)
	if err != nil || !decOpen.Allowed {
		t.Fatalf("expected open during active hours, got dec=%+v err=%v", decOpen, err)
	}

	// Overnight Friday 22:00..06:00 UTC+05:30 continues Saturday 02:00 IST.
	overnight := domain.PublishWindow{
		Timezone: "UTC+05:30",
		Days:     []string{"fri"},
		Start:    "22:00",
		End:      "06:00",
	}
	sat02IST := time.Date(2026, 12, 11, 20, 30, 0, 0, time.UTC) // 2026-12-12 02:00 IST (Saturday morning)
	decNight, err := EvaluatePublishWindow(overnight, sat02IST)
	if err != nil || !decNight.Allowed {
		t.Fatalf("expected Friday overnight window open at Saturday 02:00 IST, got dec=%+v err=%v", decNight, err)
	}
	sat23IST := time.Date(2026, 12, 12, 17, 30, 0, 0, time.UTC) // Saturday 23:00 IST
	decClosedNight, err := EvaluatePublishWindow(overnight, sat23IST)
	if err != nil || decClosedNight.Allowed || decClosedNight.NextOpenAt.IsZero() || !decClosedNight.NextOpenAt.After(sat23IST) {
		t.Fatalf("expected Saturday 23:00 IST closed with NextOpenAt strictly after query time, got %+v err=%v", decClosedNight, err)
	}

	// Verify DST fall-back and spring-forward NextOpenAt transitions in America/Los_Angeles.
	dstWinFall := domain.PublishWindow{
		Timezone: "America/Los_Angeles",
		Days:     []string{"sun"},
		Start:    "01:30",
		End:      "05:00",
	}
	// 2026-11-01T09:15:00Z is 01:15 PST (after clocks fell back from 01:59 PDT -> 01:00 PST).
	fallNow := time.Date(2026, 11, 1, 9, 15, 0, 0, time.UTC)
	decFall, err := EvaluatePublishWindow(dstWinFall, fallNow)
	if err != nil {
		t.Fatalf("DST fall-back EvaluatePublishWindow failed: %v", err)
	}
	wantFallOpen := time.Date(2026, 11, 1, 9, 30, 0, 0, time.UTC)
	if decFall.Allowed || !decFall.NextOpenAt.Equal(wantFallOpen) {
		t.Fatalf("expected fall-back NextOpenAt=%v, got %+v", wantFallOpen, decFall)
	}

	dstWinSpring := domain.PublishWindow{
		Timezone: "America/Los_Angeles",
		Days:     []string{"sun"},
		Start:    "02:30",
		End:      "03:15",
	}
	// 2026-03-08T09:00:00Z is 01:00 PST (before 02:00 PST -> 03:00 PDT spring-forward).
	springNow := time.Date(2026, 3, 8, 9, 0, 0, 0, time.UTC)
	decSpring, err := EvaluatePublishWindow(dstWinSpring, springNow)
	if err != nil {
		t.Fatalf("DST spring-forward EvaluatePublishWindow failed: %v", err)
	}
	wantSpringOpen := time.Date(2026, 3, 8, 10, 0, 0, 0, time.UTC) // 03:00 PDT
	if decSpring.Allowed || !decSpring.NextOpenAt.Equal(wantSpringOpen) {
		t.Fatalf("expected spring-forward NextOpenAt=%v, got %+v", wantSpringOpen, decSpring)
	}

	// Verify zero/invalid inputs and unrecognized tzdb zone.
	if _, err := EvaluatePublishWindow(domain.PublishWindow{Timezone: "UTC", Start: "09:00", End: "09:00"}, friOpenUTC); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on equal Start/End, got %v", err)
	}
	if _, err := EvaluatePublishWindow(domain.PublishWindow{Timezone: "Mars/Olympus_Mons"}, friOpenUTC); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on unknown timezone, got %v", err)
	}
	if decZero, err := EvaluatePublishWindow(domain.PublishWindow{Timezone: "UTC"}, time.Time{}); err != nil || !decZero.Allowed {
		t.Fatalf("expected unrestricted window with zero time to allow, got dec=%+v err=%v", decZero, err)
	}
}

func TestPacingBudgetAndQueue(t *testing.T) {
	t.Parallel()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-q1",
		Mode:      domain.RunModeChore,
		Status:    domain.RunStatusRunning,
		Repo:      "mattpjohnston/open-agent-platform",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	q := NewQueue(st, nil, func() time.Time { return now })
	budget := &domain.PacingBudget{
		MaxPendingPerHuman:        1,
		MaxOutboundPerChannelHour: 1,
	}

	g1, err := q.Enqueue(ctx, EnqueueRequest{
		RunID:        "run-q1",
		Kind:         domain.GateKindMeatProxy,
		Assignee:     "matt",
		Channel:      "github",
		Reason:       "manual approval needed for missing staging fixture",
		Mode:         domain.RunModeChore,
		PacingBudget: budget,
	})
	if err != nil {
		t.Fatalf("first chore enqueue failed: %v", err)
	}

	// Second pending gate for matt hits MaxPendingPerHuman=1 in Chore Mode.
	if _, err := q.Enqueue(ctx, EnqueueRequest{
		RunID:        "run-q1",
		Kind:         domain.GateKindAccountability,
		Assignee:     "matt",
		Channel:      "github",
		Reason:       "extra review",
		Mode:         domain.RunModeChore,
		PacingBudget: budget,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when chore pacing saturated, got %v", err)
	}

	// Craft Mode bypasses PacingBudget throttling.
	if _, err := q.Enqueue(ctx, EnqueueRequest{
		RunID:        "run-q1",
		Kind:         domain.GateKindTaste,
		Assignee:     "matt",
		Channel:      "github",
		Reason:       "interactive check",
		Mode:         domain.RunModeCraft,
		PacingBudget: budget,
	}); err != nil {
		t.Fatalf("craft enqueue must not be throttled by pacing_budget: %v", err)
	}

	// Record 1 outbound event -> CheckPacing saturates on channel hourly limit after pending cleared.
	if _, err := q.Approve(ctx, g1.ID, "matt", "ok"); err != nil {
		t.Fatalf("Approve failed: %v", err)
	}
	listed, err := q.List(ctx, store.GateFilter{RunID: "run-q1", Kind: domain.GateKindMeatProxy})
	if err != nil || len(listed) != 1 || listed[0].Decision != domain.GateDecisionApproved {
		t.Fatalf("unexpected List output: %+v err=%v", listed, err)
	}
	stats, err := q.Stats(ctx, "run-q1")
	if err != nil || stats.Total != 2 || stats.MeatProxyCount != 1 {
		t.Fatalf("unexpected queue stats: %+v err=%v", stats, err)
	}

	if err := st.RecordOutboundEvent(ctx, "github", "open_pr", "run-q1", now); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckPacing(ctx, st, domain.PacingBudget{MaxOutboundPerChannelHour: 1}, "", "github", now); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when outbound channel rate saturated, got %v", err)
	}

	// Reject test on second gate.
	pendingGates, err := q.List(ctx, store.GateFilter{Decision: domain.GateDecisionPending})
	if err != nil || len(pendingGates) != 1 {
		t.Fatalf("expected 1 pending gate remaining, got %+v err=%v", pendingGates, err)
	}
	rej, err := q.Reject(ctx, pendingGates[0].ID, "matt", "needs refactor")
	if err != nil || rej.Decision != domain.GateDecisionRejected || !strings.Contains(rej.ResolutionNote, "refactor") {
		t.Fatalf("Reject failed: %+v err=%v", rej, err)
	}

	t.Run("pacing_and_queue_boundaries", func(t *testing.T) {
		if _, err := CheckPacing(ctx, nil, domain.PacingBudget{}, "matt", "github", now); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for nil store, got %v", err)
		}
		if _, err := CheckPacing(ctx, st, domain.PacingBudget{MaxPendingPerHuman: -1}, "matt", "github", now); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for negative budget, got %v", err)
		}
		decZeroNow, err := CheckPacing(ctx, st, domain.PacingBudget{}, "matt", "", time.Time{})
		if err != nil || !decZeroNow.Allowed || decZeroNow.MaxPendingPerHuman != 0 || decZeroNow.MaxOutboundPerHour != 0 {
			t.Fatalf("expected uncapped budget with zero time to allow, got dec=%+v err=%v", decZeroNow, err)
		}

		// Create 1 pending gate for "alice" and check exact boundary MaxPendingPerHuman=2 vs =1 vs =0.
		if _, err := q.Enqueue(ctx, EnqueueRequest{
			RunID:    "run-q1",
			Kind:     domain.GateKindTaste,
			Assignee: "alice",
			Channel:  "cli",
			Reason:   "need eye check",
			Mode:     domain.RunModeChore,
		}); err != nil {
			t.Fatalf("expected uncapped chore enqueue to pass: %v", err)
		}
		decUncappedPending, err := CheckPacing(ctx, st, domain.PacingBudget{MaxPendingPerHuman: 0}, "alice", "cli", now)
		if err != nil || !decUncappedPending.Allowed {
			t.Fatalf("expected MaxPendingPerHuman=0 to remain uncapped, got dec=%+v err=%v", decUncappedPending, err)
		}
		decBelowPending, err := CheckPacing(ctx, st, domain.PacingBudget{MaxPendingPerHuman: 2}, "alice", "cli", now)
		if err != nil || !decBelowPending.Allowed || decBelowPending.PendingForHuman != 1 || decBelowPending.MaxPendingPerHuman != 2 {
			t.Fatalf("expected pending=1 < max=2 to pass with exact counts, got dec=%+v err=%v", decBelowPending, err)
		}
		decAtPending, err := CheckPacing(ctx, st, domain.PacingBudget{MaxPendingPerHuman: 1}, "alice", "cli", now)
		if !errors.Is(err, security.ErrGateBlocked) || decAtPending.Allowed || decAtPending.Reason != "pending_per_human_saturated" {
			t.Fatalf("expected pending=1 == max=1 to block with reason, got dec=%+v err=%v", decAtPending, err)
		}

		// Record 1 outbound event on implicit "default" channel and verify boundary < max vs == max.
		if err := st.RecordOutboundEvent(ctx, "default", "notify", "run-q1", now); err != nil {
			t.Fatal(err)
		}
		decBelowOut, err := CheckPacing(ctx, st, domain.PacingBudget{MaxOutboundPerChannelHour: 2}, "alice", "   ", now)
		if err != nil || !decBelowOut.Allowed || decBelowOut.OutboundInLastHour != 1 || decBelowOut.MaxOutboundPerHour != 2 {
			t.Fatalf("expected outbound=1 < max=2 on empty->default channel to pass, got dec=%+v err=%v", decBelowOut, err)
		}
		decAtOut, err := CheckPacing(ctx, st, domain.PacingBudget{MaxOutboundPerChannelHour: 1}, "alice", "   ", now)
		if !errors.Is(err, security.ErrGateBlocked) || decAtOut.Allowed || decAtOut.Reason != "outbound_channel_rate_saturated" {
			t.Fatalf("expected outbound=1 == max=1 on empty->default channel to block, got dec=%+v err=%v", decAtOut, err)
		}

		// Queue validation error branches.
		nilQueue := NewQueue(nil, nil, nil)
		if _, err := nilQueue.Enqueue(ctx, EnqueueRequest{RunID: "run-q1", Kind: domain.GateKindTaste, Reason: "x"}); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected nil store Enqueue error, got %v", err)
		}
		if _, err := q.Enqueue(ctx, EnqueueRequest{RunID: "", Kind: domain.GateKindTaste, Reason: "x"}); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected empty RunID Enqueue error, got %v", err)
		}
		if _, err := q.Enqueue(ctx, EnqueueRequest{RunID: "run-q1", Kind: domain.GateKind("bad"), Reason: "x"}); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected invalid Kind Enqueue error, got %v", err)
		}
		if _, err := q.Enqueue(ctx, EnqueueRequest{RunID: "run-q1", Kind: domain.GateKindTaste, Mode: domain.RunMode("bad"), Reason: "x"}); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected invalid Mode Enqueue error, got %v", err)
		}
		if _, err := q.Enqueue(ctx, EnqueueRequest{RunID: "run-q1", Kind: domain.GateKindTaste, Reason: "bad\x00"}); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected NUL Reason Enqueue error, got %v", err)
		}
	})
}

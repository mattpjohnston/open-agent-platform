package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestCraftSessionTreeContextEditForkRewindAndCheckpoints(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t0 := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC)
	sess := domain.CraftSession{
		ID:            "craft-root-1",
		RepoRoot:      "/workspace/repo",
		BaseCommit:    "1111111111111111111111111111111111111111",
		Mode:          domain.CraftTrustModeNativeLocal,
		Harness:       "claude",
		Model:         "claude-sonnet",
		BillingSource: "local_auth",
		Status:        domain.CraftStatusActive,
		WorktreePath:  "/tmp/snap/work",
		CreatedAt:     t0,
		UpdatedAt:     t0,
	}
	if err := st.CreateCraftSession(ctx, sess); err != nil {
		t.Fatalf("CreateCraftSession: %v", err)
	}

	got, found, err := st.GetCraftSession(ctx, sess.ID)
	if err != nil || !found || got.ID != sess.ID || got.Mode != domain.CraftTrustModeNativeLocal {
		t.Fatalf("GetCraftSession: got=%+v found=%v err=%v", got, found, err)
	}

	// Build initial trunk: e1 (user) -> e2 (assistant) -> e3 (tool_result).
	e1, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID:          "e1",
		SessionID:   sess.ID,
		Kind:        domain.CraftEntryUser,
		PayloadJSON: `{"text":"implement feature X"}`,
		CreatedAt:   t0.Add(1 * time.Second),
	})
	if err != nil || e1.Seq != 1 || e1.ParentID != "" {
		t.Fatalf("AppendCraftEntry e1: %+v err=%v", e1, err)
	}
	e2, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID:          "e2",
		SessionID:   sess.ID,
		Kind:        domain.CraftEntryAssistant,
		PayloadJSON: `{"text":"original verbose output"}`,
		CreatedAt:   t0.Add(2 * time.Second),
	})
	if err != nil || e2.Seq != 2 || e2.ParentID != "e1" {
		t.Fatalf("AppendCraftEntry e2: %+v err=%v", e2, err)
	}
	e3, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID:          "e3",
		SessionID:   sess.ID,
		Kind:        domain.CraftEntryToolResult,
		PayloadJSON: `{"output":"huge noisy build log"}`,
		CreatedAt:   t0.Add(3 * time.Second),
	})
	if err != nil || e3.Seq != 3 || e3.ParentID != "e2" {
		t.Fatalf("AppendCraftEntry e3: %+v err=%v", e3, err)
	}

	// Branch A: append context_edit replacing e2 and omitting e3.
	e4, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID:                  "e4-replace",
		SessionID:           sess.ID,
		ParentID:            "e3",
		Kind:                domain.CraftEntryContextEdit,
		ContextEditTargetID: "e2",
		PayloadJSON:         `{"op":"replace","replacement":{"text":"concise edited summary"}}`,
		CreatedAt:           t0.Add(4 * time.Second),
	})
	if err != nil || e4.Seq != 4 {
		t.Fatalf("AppendCraftEntry e4: %+v err=%v", e4, err)
	}
	e5, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID:                  "e5-omit",
		SessionID:           sess.ID,
		ParentID:            "e4-replace",
		Kind:                domain.CraftEntryContextEdit,
		ContextEditTargetID: "e3",
		PayloadJSON:         `{"op":"omit","reason":"trimmed noisy build log"}`,
		CreatedAt:           t0.Add(5 * time.Second),
	})
	if err != nil || e5.Seq != 5 {
		t.Fatalf("AppendCraftEntry e5: %+v err=%v", e5, err)
	}

	// Projected branch A must contain e1 and replaced e2, with e3 omitted and context_edit nodes folded.
	branchA, err := st.GetCraftBranch(ctx, sess.ID, "")
	if err != nil {
		t.Fatalf("GetCraftBranch(head): %v", err)
	}
	if len(branchA) != 2 || branchA[0].ID != "e1" || branchA[1].ID != "e2" {
		t.Fatalf("unexpected projected branchA: %+v", branchA)
	}
	if !strings.Contains(branchA[1].PayloadJSON, "concise edited summary") {
		t.Fatalf("expected replaced payload on branchA e2, got %q", branchA[1].PayloadJSON)
	}

	// Raw immutable history MUST remain untouched (all 5 entries, original e2 payload intact!).
	rawAll, err := st.ListCraftEntries(ctx, sess.ID)
	if err != nil {
		t.Fatalf("ListCraftEntries: %v", err)
	}
	if len(rawAll) != 5 {
		t.Fatalf("expected 5 raw immutable entries, got %d", len(rawAll))
	}
	if !strings.Contains(rawAll[1].PayloadJSON, "original verbose output") {
		t.Fatalf("raw history e2 was mutated! got %q", rawAll[1].PayloadJSON)
	}

	// Rewind session non-destructively to e3 and branch off into Branch B (without context edits!).
	rewound, err := st.RewindCraftSession(ctx, sess.ID, "e3", t0.Add(6*time.Second))
	if err != nil || rewound.HeadEntryID != "e3" {
		t.Fatalf("RewindCraftSession: %+v err=%v", rewound, err)
	}
	e6, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID:          "e6-branchB",
		SessionID:   sess.ID,
		Kind:        domain.CraftEntryUser,
		PayloadJSON: `{"text":"alternative direction"}`,
		CreatedAt:   t0.Add(7 * time.Second),
	})
	if err != nil || e6.ParentID != "e3" || e6.Seq != 6 {
		t.Fatalf("AppendCraftEntry e6: %+v err=%v", e6, err)
	}

	// Branch B MUST see original unmodified e2 and e3 (branch-relative isolation!).
	branchB, err := st.GetCraftBranch(ctx, sess.ID, "e6-branchB")
	if err != nil {
		t.Fatalf("GetCraftBranch(branchB): %v", err)
	}
	if len(branchB) != 4 || branchB[1].ID != "e2" || !strings.Contains(branchB[1].PayloadJSON, "original verbose output") || branchB[2].ID != "e3" || branchB[3].ID != "e6-branchB" {
		t.Fatalf("branch-relative isolation violated on branchB: %+v", branchB)
	}
	// Branch A is STILL preserved and queryable by its leaf e5-omit!
	branchAAgain, err := st.GetCraftBranch(ctx, sess.ID, "e5-omit")
	if err != nil || len(branchAAgain) != 2 || !strings.Contains(branchAAgain[1].PayloadJSON, "concise edited summary") {
		t.Fatalf("branchA lost after rewind/branchB: %+v err=%v", branchAAgain, err)
	}

	// Non-destructive ForkCraftSession from e2 creates an isolated new session without touching source.
	forked, err := st.ForkCraftSession(ctx, sess.ID, "e2", "craft-fork-1", t0.Add(8*time.Second))
	if err != nil {
		t.Fatalf("ForkCraftSession: %v", err)
	}
	if forked.SourceSessionID != sess.ID || forked.SourceEntryID != "e2" || forked.HeadEntryID != "e2" {
		t.Fatalf("unexpected forked metadata: %+v", forked)
	}
	forkBranch, err := st.GetCraftBranch(ctx, forked.ID, "")
	if err != nil || len(forkBranch) != 2 || forkBranch[1].ID != "e2" {
		t.Fatalf("unexpected forked branch: %+v err=%v", forkBranch, err)
	}
	// Appending to fork does not mutate source.
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID:          "fork-e3",
		SessionID:   forked.ID,
		Kind:        domain.CraftEntryUser,
		PayloadJSON: `{"text":"fork follow-up"}`,
		CreatedAt:   t0.Add(9 * time.Second),
	}); err != nil {
		t.Fatalf("AppendCraftEntry on fork: %v", err)
	}
	srcEntriesAfterFork, err := st.ListCraftEntries(ctx, sess.ID)
	if err != nil || len(srcEntriesAfterFork) != 6 {
		t.Fatalf("source session mutated by fork: len=%d err=%v", len(srcEntriesAfterFork), err)
	}

	// ListCraftSessions returns most-recently-updated first.
	sessions, err := st.ListCraftSessions(ctx, 10)
	if err != nil || len(sessions) != 2 || sessions[0].ID != forked.ID || sessions[1].ID != sess.ID {
		t.Fatalf("unexpected ListCraftSessions order: %+v err=%v", sessions, err)
	}

	// Checkpoints & secret backstop enforcement.
	cp := domain.CraftCheckpoint{
		ID:           "cp-1",
		SessionID:    sess.ID,
		EntryID:      "e6-branchB",
		BaseCommit:   sess.BaseCommit,
		DiffSHA256:   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		DiffBytes:    12,
		Patch:        []byte("diff --git\n"),
		VerifyStatus: domain.CraftVerifyPassed,
		StagnationFP: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedAt:    t0.Add(10 * time.Second),
	}
	if err := st.SaveCraftCheckpoint(ctx, cp); err != nil {
		t.Fatalf("SaveCraftCheckpoint: %v", err)
	}
	cps, err := st.ListCraftCheckpoints(ctx, sess.ID)
	if err != nil || len(cps) != 1 || cps[0].ID != "cp-1" || string(cps[0].Patch) != "diff --git\n" {
		t.Fatalf("ListCraftCheckpoints: %+v err=%v", cps, err)
	}

	// Secret backstop rejects secret-bearing entry payload and checkpoint patch fail-closed.
	secretTok := "ghp_" + strings.Repeat("A1b2C3", 6)
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID:          "e-sec",
		SessionID:   sess.ID,
		Kind:        domain.CraftEntryAssistant,
		PayloadJSON: `{"text":"` + secretTok + `"}`,
		CreatedAt:   t0.Add(11 * time.Second),
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected on entry payload, got %v", err)
	}
	badCP := cp
	badCP.ID = "cp-sec"
	badCP.Patch = []byte("+" + secretTok + "\n")
	if err := st.SaveCraftCheckpoint(ctx, badCP); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected on checkpoint patch, got %v", err)
	}
}

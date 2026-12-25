package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestWave2ArtifactsCASConflictAndComments(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC().Truncate(time.Millisecond)
	art := domain.SessionArtifact{
		ID:        "art-1",
		SessionID: "craft-1",
		Title:     "Architecture RFC",
		Kind:      domain.ArtifactKindMarkdown,
		Content:   "line1\nline2\nline3",
		Revision:  1,
		UpdatedBy: "operator",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := st.CreateSessionArtifact(ctx, art); err != nil {
		t.Fatalf("CreateSessionArtifact: %v", err)
	}

	// Clean CAS update rev 1 -> 2.
	updated, conflict, found, err := st.UpdateSessionArtifactCAS(
		ctx, "craft-1", "art-1", "Architecture RFC", "line1\nline2-server\nline3", "agent", 1, now.Add(time.Second),
	)
	if err != nil || !found || conflict != nil || updated.Revision != 2 {
		t.Fatalf("expected clean rev 2 update, got updated=%+v conflict=%+v found=%v err=%v", updated, conflict, found, err)
	}

	// Stale client based on rev 1 edits line 3 (non-overlapping) -> conflict payload with clean 3-way auto-merge!
	_, conflict, found, err = st.UpdateSessionArtifactCAS(
		ctx, "craft-1", "art-1", "Architecture RFC", "line1\nline2\nline3-client", "operator", 1, now.Add(2*time.Second),
	)
	if err != nil || !found || conflict == nil {
		t.Fatalf("expected CAS conflict payload, got conflict=%+v found=%v err=%v", conflict, found, err)
	}
	if conflict.ServerRevision != 2 || conflict.HasConflict || conflict.MergedContent != "line1\nline2-server\nline3-client" {
		t.Fatalf("unexpected non-overlapping merge payload: %+v", conflict)
	}

	// Stale client based on rev 1 edits line 2 (overlapping) -> conflict markers emitted.
	_, conflict2, found, err := st.UpdateSessionArtifactCAS(
		ctx, "craft-1", "art-1", "Architecture RFC", "line1\nline2-client\nline3", "operator", 1, now.Add(3*time.Second),
	)
	if err != nil || !found || conflict2 == nil || !conflict2.HasConflict || conflict2.ConflictBlocks != 1 {
		t.Fatalf("expected overlapping conflict markers, got %+v err=%v", conflict2, err)
	}

	comment := domain.ArtifactComment{
		ID:         "ac-1",
		ArtifactID: "art-1",
		SessionID:  "craft-1",
		StartLine:  2,
		EndLine:    2,
		Quote:      "line2-server",
		Body:       "Looks solid",
		Author:     "operator",
		CreatedAt:  now.Add(4 * time.Second),
	}
	if err := st.CreateArtifactComment(ctx, comment); err != nil {
		t.Fatalf("CreateArtifactComment: %v", err)
	}
	comments, err := st.ListArtifactComments(ctx, "craft-1", "art-1")
	if err != nil || len(comments) != 1 || comments[0].Body != "Looks solid" {
		t.Fatalf("unexpected comments: %+v err=%v", comments, err)
	}
}

func TestWave2HumanPromptsAndToolboxApprovals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC().Truncate(time.Millisecond)
	prompt := domain.HumanPromptRequest{
		ID:        "hp-1",
		SessionID: "craft-1",
		Kind:      domain.HumanPromptKindChoice,
		Title:     "Select verification profile",
		Options: []domain.HumanPromptOption{
			{ID: "fast", Label: "Fast"},
			{ID: "full", Label: "Full"},
		},
		Status:    domain.HumanPromptStatusPending,
		CreatedAt: now,
	}
	if err := st.CreateHumanPrompt(ctx, prompt); err != nil {
		t.Fatalf("CreateHumanPrompt: %v", err)
	}

	counts, err := st.ListPendingHumanPromptCounts(ctx)
	if err != nil || counts["craft-1"] != 1 {
		t.Fatalf("expected 1 pending prompt, got %+v err=%v", counts, err)
	}

	resolved, found, err := st.ResolveHumanPrompt(ctx, "craft-1", "hp-1", domain.HumanPromptStatusResolved, `{"selected":["full"]}`, "operator", now.Add(time.Second))
	if err != nil || !found || resolved.Status != domain.HumanPromptStatusResolved {
		t.Fatalf("ResolveHumanPrompt failed: %+v found=%v err=%v", resolved, found, err)
	}
	// Second resolve must fail closed.
	if _, _, err := st.ResolveHumanPrompt(ctx, "craft-1", "hp-1", domain.HumanPromptStatusCancelled, "", "operator", now.Add(2*time.Second)); err == nil {
		t.Fatal("expected double resolve to fail closed")
	}

	approval := domain.ToolboxApproval{
		Name:       "check-env",
		ScriptPath: "/tmp/toolboxes/check-env",
		SHA256:     strings.Repeat("b", 64),
		ApprovedBy: "operator",
		ApprovedAt: now,
	}
	if err := st.UpsertToolboxApproval(ctx, approval); err != nil {
		t.Fatalf("UpsertToolboxApproval: %v", err)
	}
	got, ok, err := st.GetToolboxApproval(ctx, "check-env")
	if err != nil || !ok || got.SHA256 != approval.SHA256 {
		t.Fatalf("GetToolboxApproval mismatch: %+v ok=%v err=%v", got, ok, err)
	}
	all, err := st.ListToolboxApprovals(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("ListToolboxApprovals mismatch: %+v err=%v", all, err)
	}
}

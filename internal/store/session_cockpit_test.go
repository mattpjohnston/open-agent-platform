package store_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestSessionCockpitStoreCRUDMigrationAndSecretBackstop(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()

	st, err := store.OpenSQLite(dir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)

	// Triage CRUD & Baro attachment with SecretBackstop enforcement.
	triage := domain.SessionTriageState{
		SessionID:    "craft-107",
		ManualBucket: domain.TriageSnoozed,
		PinnedSkills: []string{"go-craft", "frontend-craft"},
		BaroReport: &domain.BaroIncidentSummary{
			Schema:     domain.BaroIncidentSchemaV1,
			IncidentID: "baro-1",
			Host:       "build-host",
			Summary:    "High memory pressure during parallel build",
			Metrics:    map[string]string{"rss_mb": "2048"},
		},
		UpdatedAt: now,
	}
	if err := st.UpsertSessionTriage(ctx, triage); err != nil {
		t.Fatalf("UpsertSessionTriage: %v", err)
	}
	gotTriage, found, err := st.GetSessionTriage(ctx, "craft-107")
	if err != nil || !found || gotTriage.ManualBucket != domain.TriageSnoozed || len(gotTriage.PinnedSkills) != 2 || gotTriage.BaroReport == nil || gotTriage.BaroReport.IncidentID != "baro-1" {
		t.Fatalf("GetSessionTriage mismatch: got=%+v found=%v err=%v", gotTriage, found, err)
	}
	allTriages, err := st.ListSessionTriages(ctx)
	if err != nil || len(allTriages) != 1 {
		t.Fatalf("ListSessionTriages: %+v err=%v", allTriages, err)
	}

	// SecretBackstop rejects unredacted secrets in Baro attachment and review comments.
	secretTok := "ghp_" + strings.Repeat("Z9y8X7", 6)
	badTriage := triage
	badTriage.BaroReport = &domain.BaroIncidentSummary{
		Schema:  domain.BaroIncidentSchemaV1,
		Summary: "leaked " + secretTok,
	}
	if err := st.UpsertSessionTriage(ctx, badTriage); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected on baro attachment, got %v", err)
	}

	// Inline diff review comments CRUD + consume.
	c1 := domain.SessionReviewComment{
		ID:         "rc-1",
		SessionID:  "craft-107",
		DiffScope:  domain.DiffScopeTurn,
		FilePath:   "internal/control/sessions.go",
		LineStart:  42,
		LineEnd:    45,
		HunkHeader: "@@ -40,6 +42,9 @@",
		Body:       "Avoid logging token metadata here.",
		CreatedAt:  now,
	}
	if err := st.CreateSessionReviewComment(ctx, c1); err != nil {
		t.Fatalf("CreateSessionReviewComment: %v", err)
	}
	badComment := c1
	badComment.ID = "rc-secret"
	badComment.Body = "token=" + secretTok
	if err := st.CreateSessionReviewComment(ctx, badComment); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected on review comment, got %v", err)
	}
	if err := st.MarkSessionReviewCommentsConsumed(ctx, "craft-107", []string{"rc-1"}, "entry-99"); err != nil {
		t.Fatalf("MarkSessionReviewCommentsConsumed: %v", err)
	}
	comments, err := st.ListSessionReviewComments(ctx, "craft-107")
	if err != nil || len(comments) != 1 || comments[0].ConsumedByEntryID != "entry-99" {
		t.Fatalf("ListSessionReviewComments: %+v err=%v", comments, err)
	}
	deleted, err := st.DeleteSessionReviewComment(ctx, "craft-107", "rc-1")
	if err != nil || !deleted {
		t.Fatalf("DeleteSessionReviewComment: deleted=%v err=%v", deleted, err)
	}

	// Tool permission request lifecycle.
	perm := domain.ToolPermissionRequest{
		ID:                "perm-1",
		SessionID:         "craft-107",
		ToolName:          "exec_shell",
		Summary:           "Run go test ./internal/control",
		ArgumentsRedacted: `{"cmd":"go test ./internal/control"}`,
		Decision:          domain.ToolPermissionPending,
		CreatedAt:         now,
	}
	if err := st.CreateToolPermission(ctx, perm); err != nil {
		t.Fatalf("CreateToolPermission: %v", err)
	}
	resolvedPerm, ok, err := st.ResolveToolPermission(ctx, "craft-107", "perm-1", domain.ToolPermissionApproved, "operator", now.Add(time.Second))
	if err != nil || !ok || resolvedPerm.Decision != domain.ToolPermissionApproved || resolvedPerm.DecidedBy != "operator" {
		t.Fatalf("ResolveToolPermission: %+v ok=%v err=%v", resolvedPerm, ok, err)
	}
	// Double resolve must fail closed.
	if _, _, err := st.ResolveToolPermission(ctx, "craft-107", "perm-1", domain.ToolPermissionRejected, "operator", now.Add(2*time.Second)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked on double resolve, got %v", err)
	}

	// Secret prompt lifecycle + schema check proving NO value column exists in session_secret_prompts.
	sp := domain.SecretPromptRequest{
		ID:        "sec-1",
		SessionID: "craft-107",
		KeyName:   "DEPLOY_API_KEY",
		Purpose:   "Authenticate staging dry-run",
		Status:    domain.SecretPromptPending,
		CreatedAt: now,
	}
	if err := st.CreateSecretPrompt(ctx, sp); err != nil {
		t.Fatalf("CreateSecretPrompt: %v", err)
	}
	resolvedSP, ok, err := st.ResolveSecretPrompt(ctx, "craft-107", "sec-1", domain.SecretPromptProvided, now.Add(time.Second))
	if err != nil || !ok || resolvedSP.Status != domain.SecretPromptProvided {
		t.Fatalf("ResolveSecretPrompt: %+v ok=%v err=%v", resolvedSP, ok, err)
	}
	rawDB, err := sql.Open("sqlite", filepath.Join(dir, "oap.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawDB.Close() }()
	rows, err := rawDB.QueryContext(ctx, `PRAGMA table_info(session_secret_prompts)`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var (
			cid      int
			name, ty string
			nn, pk   int
			dflt     sql.NullString
		)
		if err := rows.Scan(&cid, &name, &ty, &nn, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(name), "value") || strings.Contains(strings.ToLower(name), "secret") {
			t.Fatalf("session_secret_prompts must NEVER have a value/secret column, found %q", name)
		}
	}
	_ = rows.Close()

	// Push subscription CRUD.
	sub := domain.PushSubscriptionRecord{
		ID:           "push-1",
		EndpointHash: strings.Repeat("b", 64),
		Endpoint:     "https://push.example.org/sub/1",
		P256DH:       "BEl62iUYgUivxIkv69yViEuiBIa-Ib9-SkvMeAtA3LFgDzkrxZJjSgSnfckjBJuBkr3qBUYIHBQFLXYp5Nksh8U",
		Auth:         "tBHItJI5svbpez7KI4CCXg",
		CreatedAt:    now,
	}
	if err := st.UpsertPushSubscription(ctx, sub); err != nil {
		t.Fatalf("UpsertPushSubscription: %v", err)
	}
	subs, err := st.ListPushSubscriptions(ctx)
	if err != nil || len(subs) != 1 || subs[0].EndpointHash != sub.EndpointHash {
		t.Fatalf("ListPushSubscriptions: %+v err=%v", subs, err)
	}
	removed, err := st.DeletePushSubscriptionByHash(ctx, sub.EndpointHash)
	if err != nil || !removed {
		t.Fatalf("DeletePushSubscriptionByHash: removed=%v err=%v", removed, err)
	}
}

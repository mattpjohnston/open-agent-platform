package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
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

type guidanceTestRoleVerifier struct {
	tokens map[string]domain.Principal
}

func (v guidanceTestRoleVerifier) VerifyToken(_ context.Context, raw string) (domain.Principal, error) {
	if p, ok := v.tokens[raw]; ok {
		return p, nil
	}
	return domain.Principal{}, security.AuthDeniedError("unknown test token")
}

func TestTwoStepEditableHandoffAPIAndGuidanceInspection(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), []byte("Always keep edits minimal.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	skillDir := filepath.Join(repo, ".agents", "skills", "sql-craft")
	if err := os.MkdirAll(skillDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(`---
name: sql-craft
description: SQLite WAL safety
mcp_servers:
  - github
  - rogue-server
---
Use BEGIN IMMEDIATE transactions.
`), 0o644); err != nil {
		t.Fatal(err)
	}
	checksDir := filepath.Join(repo, ".agents", "checks")
	if err := os.MkdirAll(checksDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checksDir, "store-check.md"), []byte(`---
name: store-check
globs:
  - "internal/store/**/*.go"
severity: high
---
Ensure all queries are parameterized.
`), 0o644); err != nil {
		t.Fatal(err)
	}

	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	const parentID = "craft-parent-ho"
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: parentID, RepoRoot: repo, BaseCommit: "deadbeef1234", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "claude", Model: "claude-opus-4-6", BillingSource: "local_auth",
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-1", SessionID: parentID, Kind: domain.CraftEntryUser,
		PayloadJSON: `{"text":"Add FTS5 session memory index"}`, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-2", SessionID: parentID, Kind: domain.CraftEntryAssistant,
		PayloadJSON: `{"text":"Implemented sqliteMigrationV11 and search helpers."}`, CreatedAt: now.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordSessionTouchedFiles(ctx, parentID, repo, "deadbeef1234", []string{"internal/store/sqlite.go"}, now); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSessionTriage(ctx, domain.SessionTriageState{
		SessionID: parentID, PinnedSkills: []string{"sql-craft"}, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSessionReviewComment(ctx, domain.SessionReviewComment{
		ID: "rc-1", SessionID: parentID, DiffScope: domain.DiffScopeTurn,
		FilePath: "internal/store/sqlite.go", LineStart: 42, LineEnd: 42,
		Body: "Verify backfill handles legacy secrets.", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	const (
		operatorTok = "op-token-123"
		viewerTok   = "view-token-456"
	)
	srv, err := control.NewServer(control.ServerConfig{
		Store: st,
		OIDCVerifier: guidanceTestRoleVerifier{tokens: map[string]domain.Principal{
			operatorTok: {Subject: "alice", Role: domain.PrincipalRoleOperator},
			viewerTok:   {Subject: "bob", Role: domain.PrincipalRoleViewer},
		}},
		Canary:            canary,
		AllowedMCPServers: []string{"github", "postgres"},
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	doReq := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequestWithContext(ctx, method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. Viewer CAN inspect GET /api/v1/sessions/{id}/guidance.
	gRec := doReq(http.MethodGet, "/api/v1/sessions/"+parentID+"/guidance", viewerTok, nil)
	if gRec.Code != http.StatusOK {
		t.Fatalf("GET guidance expected 200 for viewer, got %d: %s", gRec.Code, gRec.Body.String())
	}
	var gResp struct {
		RepoAccessible      bool     `json:"repo_accessible"`
		PinnedSkills        []string `json:"pinned_skills"`
		EffectiveMCPServers []string `json:"effective_mcp_servers"`
		GuidanceDocs        []any    `json:"guidance_docs"`
		ActiveSkills        []any    `json:"active_skills"`
		MatchedChecks       []any    `json:"matched_checks"`
	}
	if err := json.Unmarshal(gRec.Body.Bytes(), &gResp); err != nil {
		t.Fatal(err)
	}
	if !gResp.RepoAccessible || len(gResp.GuidanceDocs) != 1 || len(gResp.ActiveSkills) != 1 || len(gResp.MatchedChecks) != 1 {
		t.Fatalf("unexpected guidance payload: %+v", gResp)
	}
	if len(gResp.EffectiveMCPServers) != 1 || gResp.EffectiveMCPServers[0] != "github" {
		t.Fatalf("expected skill-narrowed MCP allowlist [github], got %+v", gResp.EffectiveMCPServers)
	}

	// 2. Viewer is DENIED POST /handoff/draft and POST /handoff/launch (403 Forbidden).
	if rec := doReq(http.MethodPost, "/api/v1/sessions/"+parentID+"/handoff/draft", viewerTok, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer on handoff/draft, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/sessions/"+parentID+"/handoff/launch", viewerTok, map[string]any{"goal": "x", "draft_markdown": "y"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer on handoff/launch, got %d", rec.Code)
	}

	// 3. Operator calls Step 1: POST /handoff/draft (deterministic, zero external API calls).
	dRec := doReq(http.MethodPost, "/api/v1/sessions/"+parentID+"/handoff/draft", operatorTok, nil)
	if dRec.Code != http.StatusOK {
		t.Fatalf("POST handoff/draft expected 200, got %d: %s", dRec.Code, dRec.Body.String())
	}
	var draft control.HandoffDraft
	if err := json.Unmarshal(dRec.Body.Bytes(), &draft); err != nil {
		t.Fatal(err)
	}
	if draft.Goal != "Add FTS5 session memory index" || len(draft.TouchedFiles) != 1 || len(draft.OpenQuestions) != 1 || !strings.Contains(draft.DraftMarkdown, "## Touched Files") {
		t.Fatalf("unexpected synthesized draft: %+v", draft)
	}

	// 4. Operator edits draft and calls Step 2: POST /handoff/launch.
	editedMD := draft.DraftMarkdown + "\n\n## Operator Note\nSwitch to Codex for final audit."
	lRec := doReq(http.MethodPost, "/api/v1/sessions/"+parentID+"/handoff/launch", operatorTok, map[string]any{
		"goal":           "Audit FTS5 memory index on Codex",
		"draft_markdown": editedMD,
		"harness":        "codex",
		"model":          "gpt-5.4",
		"effort":         "high",
		"pinned_skills":  []string{"sql-craft"},
		"touched_files":  draft.TouchedFiles,
	})
	if lRec.Code != http.StatusCreated {
		t.Fatalf("POST handoff/launch expected 201, got %d: %s", lRec.Code, lRec.Body.String())
	}
	var launchResp struct {
		SessionID       string                `json:"session_id"`
		ParentSessionID string                `json:"parent_session_id"`
		HandoffEntryID  string                `json:"handoff_entry_id"`
		Session         domain.UnifiedSession `json:"session"`
	}
	if err := json.Unmarshal(lRec.Body.Bytes(), &launchResp); err != nil {
		t.Fatal(err)
	}
	if launchResp.SessionID == "" || launchResp.ParentSessionID != parentID || launchResp.Session.Harness != "codex" || launchResp.Session.Effort != "high" {
		t.Fatalf("unexpected handoff launch response: %+v", launchResp)
	}

	// Confirm linked child session + edited handoff entry persisted cleanly.
	childSess, found, err := st.GetCraftSession(ctx, launchResp.SessionID)
	if err != nil || !found || childSess.SourceSessionID != parentID {
		t.Fatalf("expected linked child craft session, got found=%v sess=%+v err=%v", found, childSess, err)
	}
	childEntries, err := st.ListCraftEntries(ctx, launchResp.SessionID)
	if err != nil || len(childEntries) != 1 || !strings.Contains(childEntries[0].PayloadJSON, "Operator Note") {
		t.Fatalf("expected seeded edited handoff entry, got %+v err=%v", childEntries, err)
	}

	// 5. Canary leak or secret in handoff launch fails closed (403 Forbidden)!
	if rec := doReq(http.MethodPost, "/api/v1/sessions/"+parentID+"/handoff/launch", operatorTok, map[string]any{
		"goal":           "bad",
		"draft_markdown": "leak " + canary.Token(),
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on canary leak in handoff launch, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. HandoffSynthesizer receives pre-scrubbed draft (never unredacted secret/canary)
	// and /guidance blocks outbound canary even when repo_accessible is false.
	var synthSawDraft control.HandoffDraft
	srv2, err := control.NewServer(control.ServerConfig{
		Store: st,
		OIDCVerifier: guidanceTestRoleVerifier{tokens: map[string]domain.Principal{
			operatorTok: {Subject: "alice", Role: domain.PrincipalRoleOperator},
		}},
		Canary: canary,
		HandoffSynthesizer: func(_ context.Context, in control.HandoffDraftSynthesisInput) (control.HandoffDraft, error) {
			synthSawDraft = in.DeterministicDraft
			return in.DeterministicDraft, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Shutdown(context.Background()) }()

	// Seed a session whose repo path embeds canary and is not a local dir (repo_accessible=false).
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-canary-repo", RepoRoot: "/nonexistent/" + canary.Token(), BaseCommit: "abc1234",
		Mode: domain.CraftTrustModeNativeLocal, Harness: "native", BillingSource: "local_auth",
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	reqC := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/sessions/craft-canary-repo/guidance", nil)
	reqC.Header.Set("Authorization", "Bearer "+operatorTok)
	recC := httptest.NewRecorder()
	srv2.ServeHTTP(recC, reqC)
	if recC.Code != http.StatusForbidden {
		t.Fatalf("expected 403 canary_leak on /guidance with canary in inaccessible repo_root, got %d: %s", recC.Code, recC.Body.String())
	}

	reqS := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/sessions/"+parentID+"/handoff/draft", nil)
	reqS.Header.Set("Authorization", "Bearer "+operatorTok)
	recS := httptest.NewRecorder()
	srv2.ServeHTTP(recS, reqS)
	if recS.Code != http.StatusOK || synthSawDraft.Goal == "" {
		t.Fatalf("expected HandoffSynthesizer called with scrubbed draft, code=%d draft=%+v", recS.Code, synthSawDraft)
	}

	// 7. HandoffSynthesizer MUST NOT be invoked when RepoRoot contains runtime canary,
	// AND /handoff/launch MUST fail closed before persisting an orphaned child session!
	synthCalledOnCanary := false
	srv3, err := control.NewServer(control.ServerConfig{
		Store: st,
		OIDCVerifier: guidanceTestRoleVerifier{tokens: map[string]domain.Principal{
			operatorTok: {Subject: "alice", Role: domain.PrincipalRoleOperator},
		}},
		Canary: canary,
		HandoffSynthesizer: func(_ context.Context, in control.HandoffDraftSynthesisInput) (control.HandoffDraft, error) {
			synthCalledOnCanary = true
			return in.DeterministicDraft, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv3.Shutdown(context.Background()) }()

	reqCanaryDraft := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/sessions/craft-canary-repo/handoff/draft", nil)
	reqCanaryDraft.Header.Set("Authorization", "Bearer "+operatorTok)
	recCanaryDraft := httptest.NewRecorder()
	srv3.ServeHTTP(recCanaryDraft, reqCanaryDraft)
	if recCanaryDraft.Code != http.StatusForbidden || synthCalledOnCanary {
		t.Fatalf("expected 403 and zero synthesizer calls on canary RepoRoot, code=%d called=%v body=%s", recCanaryDraft.Code, synthCalledOnCanary, recCanaryDraft.Body.String())
	}

	beforeSessions, err := st.ListCraftSessions(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	launchCanaryBody, _ := json.Marshal(map[string]any{
		"goal":           "launch from canary parent",
		"draft_markdown": "## Goal\nSafe body",
	})
	reqCanaryLaunch := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/sessions/craft-canary-repo/handoff/launch", bytes.NewReader(launchCanaryBody))
	reqCanaryLaunch.Header.Set("Authorization", "Bearer "+operatorTok)
	reqCanaryLaunch.Header.Set("Content-Type", "application/json")
	recCanaryLaunch := httptest.NewRecorder()
	srv3.ServeHTTP(recCanaryLaunch, reqCanaryLaunch)
	if recCanaryLaunch.Code != http.StatusForbidden {
		t.Fatalf("expected 403 canary_leak on /handoff/launch from canary parent, got %d: %s", recCanaryLaunch.Code, recCanaryLaunch.Body.String())
	}
	afterSessions, err := st.ListCraftSessions(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterSessions) != len(beforeSessions) {
		t.Fatalf("expected zero orphaned child session persisted on canary abort: before=%d after=%d", len(beforeSessions), len(afterSessions))
	}

	// 8. Assistant progress straddling byte 240 with a runtime canary MUST be caught before truncation!
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-straddle-draft", RepoRoot: repo, BaseCommit: "abc1234",
		Mode: domain.CraftTrustModeNativeLocal, Harness: "native", BillingSource: "local_auth",
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	straddlePayload, _ := json.Marshal(map[string]any{
		"text": strings.Repeat("a", 232) + canary.Token() + " tail",
	})
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-straddle-240", SessionID: "craft-straddle-draft", Kind: domain.CraftEntryAssistant,
		PayloadJSON: string(straddlePayload), CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	reqStraddle := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/sessions/craft-straddle-draft/handoff/draft", nil)
	reqStraddle.Header.Set("Authorization", "Bearer "+operatorTok)
	recStraddle := httptest.NewRecorder()
	srv3.ServeHTTP(recStraddle, reqStraddle)
	if recStraddle.Code != http.StatusForbidden {
		t.Fatalf("expected 403 canary_leak when canary straddles 240-byte snippet boundary, got %d: %s", recStraddle.Code, recStraddle.Body.String())
	}

	// 9. Server MUST accept its own unedited handoff draft even when review comments are 6,000 bytes
	// and total rendered draft markdown exceeds 64 KiB!
	bigSessID := "craft-big-draft"
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: bigSessID, RepoRoot: repo, BaseCommit: "abc1234",
		Mode: domain.CraftTrustModeNativeLocal, Harness: "native", BillingSource: "local_auth",
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 18; i++ {
		if err := st.CreateSessionReviewComment(ctx, domain.SessionReviewComment{
			ID:         "rc-big-" + string(rune('a'+i)),
			SessionID:  bigSessID,
			DiffScope:  domain.DiffScopeTurn,
			FilePath:   "internal/auth/verify.go",
			LineStart:  10 + i,
			LineEnd:    10 + i,
			HunkHeader: "@@ -10,1 +10,1 @@",
			Body:       strings.Repeat("é", 3000), // 6,000 UTF-8 bytes (>4,096 byte handoff open_questions limit)
			CreatedAt:  now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	bigDraftRec := doReq(http.MethodPost, "/api/v1/sessions/"+bigSessID+"/handoff/draft", operatorTok, nil)
	if bigDraftRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on large handoff draft, got %d: %s", bigDraftRec.Code, bigDraftRec.Body.String())
	}
	var bigDraft control.HandoffDraft
	if err := json.Unmarshal(bigDraftRec.Body.Bytes(), &bigDraft); err != nil {
		t.Fatal(err)
	}
	if len(bigDraft.OpenQuestions) == 0 || len(bigDraft.OpenQuestions[0]) > 4096 {
		t.Fatalf("expected open_questions truncated <= 4096 bytes, got count=%d len0=%d", len(bigDraft.OpenQuestions), len(bigDraft.OpenQuestions[0]))
	}
	if len(bigDraft.DraftMarkdown) > 64<<10 {
		t.Fatalf("expected draft_markdown truncated <= 65536 bytes, got %d", len(bigDraft.DraftMarkdown))
	}
	bigLaunchRec := doReq(http.MethodPost, "/api/v1/sessions/"+bigSessID+"/handoff/launch", operatorTok, map[string]any{
		"goal":           bigDraft.Goal,
		"summary":        bigDraft.Summary,
		"draft_markdown": bigDraft.DraftMarkdown,
		"harness":        bigDraft.RecommendedHarness,
		"model":          bigDraft.RecommendedModel,
		"effort":         bigDraft.Effort,
		"pinned_skills":  bigDraft.PinnedSkills,
		"touched_files":  bigDraft.TouchedFiles,
		"open_questions": bigDraft.OpenQuestions,
	})
	if bigLaunchRec.Code != http.StatusCreated {
		t.Fatalf("expected server to accept its own unedited large handoff draft (201), got %d: %s", bigLaunchRec.Code, bigLaunchRec.Body.String())
	}

	// 10. Explicit empty pinned_skills: [] on /handoff/launch clears inherited parent skills,
	// and legacy /handoff rejects canary tokens with 403.
	skillsArr := []string{"go-craft"}
	if _, err := st.UpdateSessionTriageFields(ctx, bigSessID, nil, &skillsArr, now); err != nil {
		t.Fatal(err)
	}
	clearLaunchRec := doReq(http.MethodPost, "/api/v1/sessions/"+bigSessID+"/handoff/launch", operatorTok, map[string]any{
		"goal":           "clear skills",
		"draft_markdown": "## Goal\nClear pins",
		"pinned_skills":  []string{},
	})
	if clearLaunchRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 clearing pinned skills, got %d: %s", clearLaunchRec.Code, clearLaunchRec.Body.String())
	}
	var clearResp struct {
		Session domain.UnifiedSession `json:"session"`
	}
	if err := json.Unmarshal(clearLaunchRec.Body.Bytes(), &clearResp); err != nil {
		t.Fatal(err)
	}
	if len(clearResp.Session.PinnedSkills) != 0 {
		t.Fatalf("expected empty pinned_skills after explicit [], got %+v", clearResp.Session.PinnedSkills)
	}

	legacyCanaryBody, _ := json.Marshal(map[string]any{
		"harness": "native",
		"summary": "leak " + canary.Token(),
	})
	reqLegacyCanary := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/sessions/"+bigSessID+"/handoff", bytes.NewReader(legacyCanaryBody))
	reqLegacyCanary.Header.Set("Authorization", "Bearer "+operatorTok)
	reqLegacyCanary.Header.Set("Content-Type", "application/json")
	recLegacyCanary := httptest.NewRecorder()
	srv3.ServeHTTP(recLegacyCanary, reqLegacyCanary)
	if recLegacyCanary.Code != http.StatusForbidden {
		t.Fatalf("expected 403 canary_leak on legacy /handoff, got %d: %s", recLegacyCanary.Code, recLegacyCanary.Body.String())
	}
}

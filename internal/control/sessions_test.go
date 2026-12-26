package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type cockpitRoleVerifier struct {
	tokens map[string]domain.Principal
}

func (v cockpitRoleVerifier) VerifyToken(_ context.Context, raw string) (domain.Principal, error) {
	if p, ok := v.tokens[raw]; ok {
		return p, nil
	}
	return domain.Principal{}, context.Canceled
}

func doJSONReq(t *testing.T, client *http.Client, method, url, token string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rawResp, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, rawResp
}

func TestUnifiedSessionCockpitAPILifecycleSecretIsolationAndRBAC(t *testing.T) {
	t.Parallel()
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	const (
		opToken     = "test-operator-cockpit-token"
		viewerToken = "test-viewer-cockpit-token"
	)
	var (
		consumedKey   string
		consumedValue string
	)
	srv, err := control.NewServer(control.ServerConfig{
		Store: st,
		OIDCVerifier: cockpitRoleVerifier{tokens: map[string]domain.Principal{
			opToken:     {Subject: "op@example.com", Role: domain.PrincipalRoleOperator},
			viewerToken: {Subject: "viewer@example.com", Role: domain.PrincipalRoleViewer},
		}},
		SecretConsumer: func(_, _, keyName string, value []byte) {
			consumedKey = keyName
			consumedValue = string(value)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		ts.Close()
	}()

	client := ts.Client()

	// 1. Create canonical Craft session (operator succeeds, viewer is 403).
	vStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions", viewerToken, map[string]any{
		"repo": "org/cockpit", "prompt": "blocked viewer create",
	})
	if vStatus != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST /api/v1/sessions, got %d", vStatus)
	}

	createStatus, createRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions", opToken, map[string]any{
		"repo":             "org/cockpit",
		"prompt":           "Build Solid 2.0 cockpit",
		"harness":          "native",
		"model":            "claude-sonnet",
		"trust_mode":       "native_local",
		"worktree_isolate": true,
		"pinned_skills":    []string{"frontend-craft", "go-craft"},
	})
	if createStatus != http.StatusCreated {
		t.Fatalf("POST /api/v1/sessions failed: status=%d body=%s", createStatus, string(createRaw))
	}
	var sess domain.UnifiedSession
	if err := json.Unmarshal(createRaw, &sess); err != nil {
		t.Fatal(err)
	}
	if sess.Kind != domain.SessionKindCraft || sess.TrustMode != domain.CraftTrustModeNativeLocal || sess.TriageBucket != domain.TriageWorking || len(sess.PinnedSkills) != 2 {
		t.Fatalf("unexpected created session: %+v", sess)
	}

	// 2. Seed two checkpoints to verify Turn-only diff excludes rebase base-drift while Branch includes it.
	rebasePatch := "diff --git a/rebase-base.txt b/rebase-base.txt\n--- a/rebase-base.txt\n+++ b/rebase-base.txt\n@@ -1,1 +1,2 @@\n base\n+rebase noise\n"
	turnPatch := rebasePatch + "diff --git a/web/src/App.tsx b/web/src/App.tsx\n--- a/web/src/App.tsx\n+++ b/web/src/App.tsx\n@@ -1,1 +1,2 @@\n export function App() {}\n+// turn edit\n"

	t1Status, t1Raw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/turns", opToken, map[string]any{
		"delivery": "steer",
		"content":  "Baseline rebase sync",
		"kind":     "checkpoint",
		"checkpoint": map[string]any{
			"patch":         rebasePatch,
			"verify_status": "passed",
		},
	})
	if t1Status != http.StatusCreated {
		t.Fatalf("turn 1 failed: %d %s", t1Status, string(t1Raw))
	}
	t2Status, t2Raw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/turns", opToken, map[string]any{
		"delivery": "queue",
		"content":  "Implemented cockpit view",
		"kind":     "assistant",
		"checkpoint": map[string]any{
			"patch":         turnPatch,
			"verify_status": "passed",
		},
	})
	if t2Status != http.StatusCreated {
		t.Fatalf("turn 2 failed: %d %s", t2Status, string(t2Raw))
	}

	turnDiffStatus, turnDiffRaw := doJSONReq(t, client, http.MethodGet, ts.URL+"/api/v1/sessions/"+sess.ID+"/diff?scope=turn", viewerToken, nil)
	if turnDiffStatus != http.StatusOK {
		t.Fatalf("GET turn diff failed: %d %s", turnDiffStatus, string(turnDiffRaw))
	}
	var diffPayload struct {
		Scope                  string   `json:"scope"`
		Patch                  string   `json:"patch"`
		ExcludedBaseDriftFiles []string `json:"excluded_base_drift_files"`
		ReviewGuide            []any    `json:"review_guide"`
	}
	if err := json.Unmarshal(turnDiffRaw, &diffPayload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(diffPayload.Patch, "rebase-base.txt") || !strings.Contains(diffPayload.Patch, "web/src/App.tsx") || len(diffPayload.ExcludedBaseDriftFiles) != 1 {
		t.Fatalf("turn-only diff failed to strip rebase noise: %+v", diffPayload)
	}

	branchDiffStatus, branchDiffRaw := doJSONReq(t, client, http.MethodGet, ts.URL+"/api/v1/sessions/"+sess.ID+"/diff?scope=branch", viewerToken, nil)
	if branchDiffStatus != http.StatusOK || !strings.Contains(string(branchDiffRaw), "rebase-base.txt") {
		t.Fatalf("branch diff should contain full branch patch: status=%d body=%s", branchDiffStatus, string(branchDiffRaw))
	}

	// 3. Inline review comment attached and consumed on next turn.
	cStatus, cRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/comments", opToken, map[string]any{
		"diff_scope":  "turn",
		"file_path":   "web/src/App.tsx",
		"line_start":  2,
		"line_end":    2,
		"hunk_header": "@@ -1,1 +1,2 @@",
		"body":        "Keep focus ring visible in forced colors.",
	})
	if cStatus != http.StatusCreated {
		t.Fatalf("POST comment failed: %d %s", cStatus, string(cRaw))
	}
	var comment domain.SessionReviewComment
	_ = json.Unmarshal(cRaw, &comment)

	t3Status, t3Raw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/turns", opToken, map[string]any{
		"delivery":           "steer",
		"content":            "Address attached review comment",
		"attach_comment_ids": []string{comment.ID},
	})
	if t3Status != http.StatusCreated {
		t.Fatalf("turn with attached comment failed: %d %s", t3Status, string(t3Raw))
	}
	// Regression (Finding 8): attached review comment text must be delivered inside the persisted turn entry.
	if !strings.Contains(string(t3Raw), "Keep focus ring visible in forced colors.") || !strings.Contains(string(t3Raw), "web/src/App.tsx:2") {
		t.Fatalf("expected attached review comment body delivered in turn entry, got %s", string(t3Raw))
	}

	// Regression (Finding 14): rejected turn (invalid verify_status) must NOT leave a partial entry behind.
	entriesBeforeBadTurn, err := st.ListCraftEntries(context.Background(), sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	badTurnStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/turns", opToken, map[string]any{
		"delivery": "steer",
		"content":  "Must roll back atomically",
		"checkpoint": map[string]any{
			"patch":         turnPatch,
			"verify_status": "not_a_valid_status",
		},
	})
	if badTurnStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid checkpoint verify_status, got %d", badTurnStatus)
	}
	entriesAfterBadTurn, err := st.ListCraftEntries(context.Background(), sess.ID)
	if err != nil || len(entriesAfterBadTurn) != len(entriesBeforeBadTurn) {
		t.Fatalf("rejected turn persisted partial entry! before=%d after=%d", len(entriesBeforeBadTurn), len(entriesAfterBadTurn))
	}

	// 4. Interactive tool permission + host-bound request_secret (NEVER persisted to DB or transcript!).
	permStatus, permRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/permissions", opToken, map[string]any{
		"tool_name":          "run_tests",
		"summary":            "Run Playwright E2E suite",
		"arguments_redacted": `{"cmd":"pnpm test:e2e"}`,
	})
	if permStatus != http.StatusCreated {
		t.Fatalf("create permission failed: %d %s", permStatus, string(permRaw))
	}
	var perm domain.ToolPermissionRequest
	_ = json.Unmarshal(permRaw, &perm)

	secStatus, secRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/secrets", opToken, map[string]any{
		"key_name": "HOST_DEPLOY_KEY",
		"purpose":  "Sign local test artifact",
	})
	if secStatus != http.StatusCreated {
		t.Fatalf("create secret prompt failed: %d %s", secStatus, string(secRaw))
	}
	var secPrompt domain.SecretPromptRequest
	_ = json.Unmarshal(secRaw, &secPrompt)

	// Verify session moved automatically to needs_approval while perm & secret are pending.
	listStatus, listRaw := doJSONReq(t, client, http.MethodGet, ts.URL+"/api/v1/sessions", viewerToken, nil)
	if listStatus != http.StatusOK || !strings.Contains(string(listRaw), `"needs_approval"`) {
		t.Fatalf("expected session in needs_approval bucket: status=%d body=%s", listStatus, string(listRaw))
	}

	// Viewer cannot approve permission or resolve secret.
	vPermStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/permissions/"+perm.ID+"/approve", viewerToken, nil)
	if vPermStatus != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer approve permission, got %d", vPermStatus)
	}
	vSecStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/secrets/"+secPrompt.ID, viewerToken, map[string]any{"value": "nope"})
	if vSecStatus != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer resolve secret, got %d", vSecStatus)
	}

	// Operator approves permission and resolves secret with a synthetic sentinel string.
	ephemeralMarker := strings.Join([]string{"OAP", "EPHEMERAL", "MARKER", "9876543210", "NOPERSIST"}, "_")
	appStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/permissions/"+perm.ID+"/approve", opToken, nil)
	if appStatus != http.StatusOK {
		t.Fatalf("approve permission failed: %d", appStatus)
	}
	resSecStatus, resSecRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/secrets/"+secPrompt.ID, opToken, map[string]any{
		"value": ephemeralMarker,
	})
	if resSecStatus != http.StatusOK {
		t.Fatalf("resolve secret failed: %d %s", resSecStatus, string(resSecRaw))
	}
	if strings.Contains(string(resSecRaw), ephemeralMarker) || !strings.Contains(string(resSecRaw), `"stored_in_transcript":false`) {
		t.Fatalf("secret resolution response violated isolation contract: %s", string(resSecRaw))
	}
	// Regression (Finding 10): host-side SecretConsumer receives the secret once and sink zeroizes it immediately.
	if consumedKey != "HOST_DEPLOY_KEY" || consumedValue != ephemeralMarker {
		t.Fatalf("expected host SecretConsumer to receive secret once, got key=%q val_match=%v", consumedKey, consumedValue == ephemeralMarker)
	}

	// Confirm the secret plaintext NEVER appears in GET /sessions/{id}, GET /sessions/{id}/events, or SQLite oap.db files!
	_, detailRaw := doJSONReq(t, client, http.MethodGet, ts.URL+"/api/v1/sessions/"+sess.ID, opToken, nil)
	_, eventsRaw := doJSONReq(t, client, http.MethodGet, ts.URL+"/api/v1/sessions/"+sess.ID+"/events", opToken, nil)
	if strings.Contains(string(detailRaw), ephemeralMarker) || strings.Contains(string(eventsRaw), ephemeralMarker) {
		t.Fatal("secret plaintext leaked into session detail or events API!")
	}
	for _, fname := range []string{"oap.db", "oap.db-wal", "oap.db-shm"} {
		if rawBytes, rerr := os.ReadFile(filepath.Join(stateDir, fname)); rerr == nil {
			if bytes.Contains(rawBytes, []byte(ephemeralMarker)) {
				t.Fatalf("secret plaintext was persisted to SQLite file %s!", fname)
			}
		}
	}

	// 5. Snooze triage never deletes history, Baro attachment rejects secrets, Handoff forks cleanly, Publish succeeds, Push hides auth keys.
	snStatus, snRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/triage", opToken, map[string]any{"bucket": "snoozed"})
	if snStatus != http.StatusOK || !strings.Contains(string(snRaw), `"triage_bucket":"snoozed"`) {
		t.Fatalf("triage snooze failed: %d %s", snStatus, string(snRaw))
	}
	entriesAfterSnooze, err := st.ListCraftEntries(context.Background(), sess.ID)
	if err != nil || len(entriesAfterSnooze) < 4 {
		t.Fatalf("snooze mutated or deleted entries: len=%d err=%v", len(entriesAfterSnooze), err)
	}

	baroBadStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/attachments/baro", opToken, map[string]any{
		"schema":  domain.BaroIncidentSchemaV1,
		"summary": "leaked ghp_" + strings.Repeat("aB1cD2", 6),
	})
	if baroBadStatus != http.StatusForbidden {
		t.Fatalf("expected 403 secret_detected for unredacted baro report, got %d", baroBadStatus)
	}
	baroOKStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/attachments/baro", opToken, map[string]any{
		"schema":      domain.BaroIncidentSchemaV1,
		"incident_id": "inc-7",
		"host":        "build-host",
		"summary":     "Latency spike observed during compile",
	})
	if baroOKStatus != http.StatusOK {
		t.Fatalf("valid baro attach failed: %d", baroOKStatus)
	}
	// Regression (Finding 19): Baro attach must preserve snoozed manual_bucket without clobbering.
	triageAfterBaro, okTriage, err := st.GetSessionTriage(context.Background(), sess.ID)
	if err != nil || !okTriage || triageAfterBaro.ManualBucket != domain.TriageSnoozed || triageAfterBaro.BaroReport == nil {
		t.Fatalf("expected snoozed bucket preserved after baro attach, got %+v ok=%v err=%v", triageAfterBaro, okTriage, err)
	}

	// Regression: invalid pinned_skills on handoff must fail 400 before creating any orphan child craft session.
	beforeCrafts, err := st.ListCraftSessions(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	badHOStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/handoff", opToken, map[string]any{
		"harness":       "codex",
		"pinned_skills": []string{""},
	})
	if badHOStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid handoff pinned_skills, got %d", badHOStatus)
	}
	afterCrafts, err := st.ListCraftSessions(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterCrafts) != len(beforeCrafts) {
		t.Fatalf("expected no orphan craft session on invalid pinned_skills: before=%d after=%d", len(beforeCrafts), len(afterCrafts))
	}

	hoStatus, hoRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/handoff", opToken, map[string]any{
		"harness":    "codex",
		"model":      "gpt-5-codex",
		"trust_mode": "vault_sandbox",
		"summary":    "Cross-family review handoff",
	})
	if hoStatus != http.StatusCreated {
		t.Fatalf("handoff failed: %d %s", hoStatus, string(hoRaw))
	}
	var child domain.UnifiedSession
	_ = json.Unmarshal(hoRaw, &child)
	if child.ID == sess.ID || child.SourceSessionID != sess.ID || child.Harness != "codex" || child.TrustMode != domain.CraftTrustModeVaultSandbox {
		t.Fatalf("unexpected handoff child session: %+v", child)
	}

	pubStatus, pubRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/publish", opToken, map[string]any{
		"base_branch": "main",
		"title":       "Ship cockpit",
		"draft":       true,
	})
	if pubStatus != http.StatusCreated {
		t.Fatalf("session publish failed: %d %s", pubStatus, string(pubRaw))
	}

	// Regression (Finding 2): Checkpoint with omitted verify_status defaults to pending and fails closed on publish (409).
	unverifiedSessStatus, unverifiedSessRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions", opToken, map[string]any{
		"repo": "org/unverified", "prompt": "Unverified work", "harness": "native",
	})
	if unverifiedSessStatus != http.StatusCreated {
		t.Fatalf("create unverified session failed: %d", unverifiedSessStatus)
	}
	var unverifiedSess domain.UnifiedSession
	_ = json.Unmarshal(unverifiedSessRaw, &unverifiedSess)
	unvTurnStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+unverifiedSess.ID+"/turns", opToken, map[string]any{
		"delivery":   "steer",
		"content":    "Checkpoint without explicit verify_status",
		"checkpoint": map[string]any{"patch": turnPatch},
	})
	if unvTurnStatus != http.StatusCreated {
		t.Fatalf("unverified turn failed: %d", unvTurnStatus)
	}
	unvPubStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+unverifiedSess.ID+"/publish", opToken, map[string]any{
		"base_branch": "main", "title": "Should block unverified",
	})
	if unvPubStatus != http.StatusConflict {
		t.Fatalf("expected 409 blocking publish of unverified checkpoint, got %d", unvPubStatus)
	}

	// Regression (Round 2 Finding 7): Craft publish binds to checkpoint BaseCommit when checkpoint overrides session BaseCommit.
	rebasedSessStatus, rebasedSessRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions", opToken, map[string]any{
		"repo": "org/rebased", "prompt": "Rebased checkpoint", "harness": "native",
	})
	if rebasedSessStatus != http.StatusCreated {
		t.Fatalf("create rebased session failed: %d", rebasedSessStatus)
	}
	var rebasedSess domain.UnifiedSession
	_ = json.Unmarshal(rebasedSessRaw, &rebasedSess)
	const checkpointBase = "deadbeef0123456789abcdef0123456789abcdef"
	rebasedTurnStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+rebasedSess.ID+"/turns", opToken, map[string]any{
		"delivery":   "steer",
		"content":    "Rebased verified checkpoint",
		"checkpoint": map[string]any{"patch": turnPatch, "base_commit": checkpointBase, "verify_status": "passed"},
	})
	if rebasedTurnStatus != http.StatusCreated {
		t.Fatalf("rebased turn failed: %d", rebasedTurnStatus)
	}
	rebasedPubStatus, rebasedPubRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+rebasedSess.ID+"/publish", opToken, map[string]any{
		"base_branch": "main", "title": "Publish rebased checkpoint",
	})
	if rebasedPubStatus != http.StatusCreated {
		t.Fatalf("rebased publish failed: %d %s", rebasedPubStatus, string(rebasedPubRaw))
	}
	var rebasedPub domain.Publication
	if err := json.Unmarshal(rebasedPubRaw, &rebasedPub); err != nil {
		t.Fatalf("decode rebased publish response: %v", err)
	}
	if rebasedPub.BaseCommit != checkpointBase {
		t.Fatalf("expected publication base_commit=%q from checkpoint, got %q", checkpointBase, rebasedPub.BaseCommit)
	}

	// Regression (Finding 3): Republishing a different diff while an active publication exists must fail closed (409) without clobbering stored diff.
	newPatch := turnPatch + "diff --git a/extra.txt b/extra.txt\n--- /dev/null\n+++ b/extra.txt\n@@ -0,0 +1,1 @@\n+new\n"
	_, _ = doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/turns", opToken, map[string]any{
		"delivery":   "steer",
		"content":    "Second verified checkpoint",
		"checkpoint": map[string]any{"patch": newPatch, "verify_status": "passed"},
	})
	repubStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/publish", opToken, map[string]any{
		"base_branch": "main", "title": "Second publish conflicts with active prepared pub",
	})
	if repubStatus != http.StatusConflict {
		t.Fatalf("expected 409 blocking diff overwrite while active publication exists, got %d", repubStatus)
	}

	pushAuthSentinel := strings.Join([]string{"PUSH", "AUTH", "NEVER", "ECHOED"}, "_")
	pushStatus, pushRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/push/subscribe", opToken, map[string]any{
		"endpoint": "https://push.example.com/u/123",
		"keys": map[string]string{
			"p256dh": "BEl62iUYgUivxIkv69yViEuiBIa-Ib9-SkvMeAtA3LFgDzkrxZJjSgSnfckjBJuBkr3qBUYIHBQFLXYp5Nksh8U",
			"auth":   pushAuthSentinel,
		},
	})
	if pushStatus != http.StatusCreated || strings.Contains(string(pushRaw), pushAuthSentinel) {
		t.Fatalf("push subscribe failed or echoed auth key: %d %s", pushStatus, string(pushRaw))
	}
	pushListStatus, pushListRaw := doJSONReq(t, client, http.MethodGet, ts.URL+"/api/v1/push/subscriptions", viewerToken, nil)
	if pushListStatus != http.StatusOK || strings.Contains(string(pushListRaw), pushAuthSentinel) || strings.Contains(string(pushListRaw), "push.example.com") {
		t.Fatalf("push list must never expose raw endpoint or auth keys: %d %s", pushListStatus, string(pushListRaw))
	}
	delPushStatus, _ := doJSONReq(t, client, http.MethodDelete, ts.URL+"/api/v1/push/subscribe", opToken, map[string]any{
		"endpoint": "https://push.example.com/u/123",
	})
	if delPushStatus != http.StatusOK {
		t.Fatalf("push unsubscribe failed: %d", delPushStatus)
	}
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=OAP Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=OAP Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestCockpitV2RoutingOptionsConfigQueueRestackAndFanout(t *testing.T) {
	t.Parallel()

	st, err := control.OpenTestSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opToken := "v2-op-" + t.Name()
	viewerToken := "v2-viewer-" + t.Name()
	srv, err := control.NewServer(control.ServerConfig{
		Store: st,
		OIDCVerifier: cockpitRoleVerifier{tokens: map[string]domain.Principal{
			opToken:     {Subject: "op@example.com", Role: domain.PrincipalRoleOperator},
			viewerToken: {Subject: "viewer@example.com", Role: domain.PrincipalRoleViewer},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		ts.Close()
	}()
	client := ts.Client()

	// 1. GET /api/v1/routing/options lists all 7 harnesses including agy & opencode, efforts, and cache warning.
	optStatus, optRaw := doJSONReq(t, client, http.MethodGet, ts.URL+"/api/v1/routing/options", viewerToken, nil)
	if optStatus != http.StatusOK {
		t.Fatalf("GET /api/v1/routing/options failed: %d %s", optStatus, string(optRaw))
	}
	var optBody struct {
		EffortLevels []string `json:"effort_levels"`
		Harnesses    []struct {
			ID string `json:"id"`
		} `json:"harnesses"`
		CacheWarning string `json:"cache_invalidation_warning"`
	}
	if err := json.Unmarshal(optRaw, &optBody); err != nil {
		t.Fatal(err)
	}
	seenH := make(map[string]bool)
	for _, h := range optBody.Harnesses {
		seenH[h.ID] = true
	}
	for _, want := range []string{"agy", "claude", "codex", "pi", "opencode", "acp", "native"} {
		if !seenH[want] {
			t.Fatalf("routing/options missing harness %q: %+v", want, optBody.Harnesses)
		}
	}
	if len(optBody.EffortLevels) != 4 || optBody.CacheWarning == "" {
		t.Fatalf("unexpected routing options: %+v", optBody)
	}

	// 2. Create session with agy harness + plan mode, toggle config, edit/steer/cancel queued chips, and interrupt.
	cStatus, cRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions", opToken, map[string]any{
		"repo":             "org/cockpit-v2",
		"prompt":           "Plan architecture first",
		"harness":          "agy",
		"model":            "gemini-4-neon",
		"effort":           "xhigh",
		"interaction_mode": "plan",
	})
	if cStatus != http.StatusCreated {
		t.Fatalf("create agy session failed: %d %s", cStatus, string(cRaw))
	}
	var sess domain.UnifiedSession
	_ = json.Unmarshal(cRaw, &sess)
	if sess.Harness != "acp" || sess.HarnessAlias != "agy" || sess.InteractionMode != domain.InteractionModePlan || sess.Effort != "xhigh" {
		t.Fatalf("unexpected agy plan session: %+v", sess)
	}

	// Toggle to build + claude via /config (viewer 403, operator 200).
	if stCode, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/config", viewerToken, map[string]any{"interaction_mode": "build"}); stCode != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer /config, got %d", stCode)
	}
	cfgStatus, cfgRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/config", opToken, map[string]any{
		"interaction_mode": "build",
		"harness":          "claude",
		"model":            "claude-opus-4-6",
		"effort":           "high",
	})
	if cfgStatus != http.StatusOK {
		t.Fatalf("POST /config failed: %d %s", cfgStatus, string(cfgRaw))
	}
	var updated domain.UnifiedSession
	_ = json.Unmarshal(cfgRaw, &updated)
	if updated.InteractionMode != domain.InteractionModeBuild || updated.Harness != "claude" || updated.Model != "claude-opus-4-6" || updated.Effort != "high" {
		t.Fatalf("unexpected configured session: %+v", updated)
	}

	// Queue two follow-up turns, edit one, steer one, cancel the second.
	_, q1Raw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/turns", opToken, map[string]any{
		"delivery": "queue",
		"content":  "Follow-up one",
	})
	var q1Resp struct {
		Entry domain.CraftEntry `json:"entry"`
	}
	_ = json.Unmarshal(q1Raw, &q1Resp)
	_, q2Raw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/turns", opToken, map[string]any{
		"delivery": "queue",
		"content":  "Follow-up two",
	})
	var q2Resp struct {
		Entry domain.CraftEntry `json:"entry"`
	}
	_ = json.Unmarshal(q2Raw, &q2Resp)

	editStatus, editRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/queue/"+q1Resp.Entry.ID, opToken, map[string]any{
		"action":  "edit",
		"content": "Follow-up one (edited)",
	})
	if editStatus != http.StatusOK || !strings.Contains(string(editRaw), "Follow-up one (edited)") {
		t.Fatalf("queue edit failed: %d %s", editStatus, string(editRaw))
	}
	steerStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/queue/"+q1Resp.Entry.ID, opToken, map[string]any{
		"action": "steer",
	})
	if steerStatus != http.StatusOK {
		t.Fatalf("queue steer failed: %d", steerStatus)
	}
	cancelStatus, cancelRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/queue/"+q2Resp.Entry.ID, opToken, map[string]any{
		"action": "cancel",
	})
	if cancelStatus != http.StatusOK {
		t.Fatalf("queue cancel failed: %d %s", cancelStatus, string(cancelRaw))
	}
	var afterQueue domain.UnifiedSession
	_ = json.Unmarshal(cancelRaw, &afterQueue)
	if len(afterQueue.QueuedTurns) != 0 {
		t.Fatalf("expected 0 remaining queued turns, got %+v", afterQueue.QueuedTurns)
	}

	// Interrupt on an idle Craft session (no live engine heartbeat) MUST fail closed with 409;
	// once a live Craft engine heartbeat is recorded, it returns 202 Accepted with interrupt_requested.
	idleIntStatus, idleIntRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/interrupt", opToken, nil)
	if idleIntStatus != http.StatusConflict || !strings.Contains(string(idleIntRaw), `"session_not_running"`) {
		t.Fatalf("expected 409 session_not_running on idle craft interrupt, got %d %s", idleIntStatus, string(idleIntRaw))
	}
	if err := st.RecordCraftEngineHeartbeat(context.Background(), sess.ID, true, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	intStatus, intRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/interrupt", opToken, nil)
	if intStatus != http.StatusAccepted || !strings.Contains(string(intRaw), `"interrupt_requested"`) {
		t.Fatalf("expected 202 interrupt_requested on live craft interrupt, got %d %s", intStatus, string(intRaw))
	}
	_ = st.RecordCraftEngineHeartbeat(context.Background(), sess.ID, false, time.Now().UTC())

	// 3. Restack: non-worktree session returns 409 Conflict; real 3-commit isolated linked git worktree restacks with verified tree equality!
	if stCode, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/restack", viewerToken, nil); stCode != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer /restack, got %d", stCode)
	}
	noWTStatus, noWTRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/restack", opToken, nil)
	if noWTStatus != http.StatusConflict || !strings.Contains(string(noWTRaw), `"worktree_required"`) {
		t.Fatalf("expected 409 worktree_required without isolated linked worktree, got %d %s", noWTStatus, string(noWTRaw))
	}

	gitRepo := t.TempDir()
	runTestGit(t, gitRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(gitRepo, "app.txt"), []byte("v0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, gitRepo, "add", ".")
	runTestGit(t, gitRepo, "commit", "-m", "base commit")
	baseSHA := runTestGit(t, gitRepo, "rev-parse", "HEAD")

	_, gitSessRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions", opToken, map[string]any{
		"repo":             gitRepo,
		"base_commit":      baseSHA,
		"worktree_isolate": true,
		"prompt":           "Restack test repo",
		"harness":          "native",
	})
	var gitSess domain.UnifiedSession
	_ = json.Unmarshal(gitSessRaw, &gitSess)
	wtAbs := filepath.Join(gitRepo, gitSess.WorktreePath)
	runTestGit(t, gitRepo, "worktree", "add", "-b", "craft-restack-test", wtAbs, baseSHA)

	for i := 1; i <= 3; i++ {
		if err := os.WriteFile(filepath.Join(wtAbs, "app.txt"), []byte(strings.Repeat("line\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		runTestGit(t, wtAbs, "add", ".")
		runTestGit(t, wtAbs, "commit", "-m", "wip step")
	}
	expectedTree := runTestGit(t, wtAbs, "rev-parse", "HEAD^{tree}")

	restackStatus, restackRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+gitSess.ID+"/restack", opToken, nil)
	if restackStatus != http.StatusOK {
		t.Fatalf("git restack failed: %d %s", restackStatus, string(restackRaw))
	}
	var restackRes domain.RestackResult
	_ = json.Unmarshal(restackRaw, &restackRes)
	if restackRes.Status != "restacked" || !restackRes.TreeVerified || restackRes.BeforeTree != expectedTree || restackRes.AfterTree != expectedTree || restackRes.CommitsBefore != 3 || restackRes.CommitsAfter != 1 {
		t.Fatalf("unexpected restack result: %+v", restackRes)
	}
	if countAfter := runTestGit(t, wtAbs, "rev-list", "--count", baseSHA+"..HEAD"); countAfter != "1" {
		t.Fatalf("expected 1 commit after restack, got %s", countAfter)
	}
	// Primary checkout main branch must remain completely untouched at baseSHA!
	if primaryHead := runTestGit(t, gitRepo, "rev-parse", "HEAD"); primaryHead != baseSHA {
		t.Fatalf("primary checkout mutated during linked worktree restack: got %s want %s", primaryHead, baseSHA)
	}

	// 4. Multi-harness fan-out creates parallel sessions AND persists linked /api/v1/benchmarks report!
	fanStatus, fanRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/fanout", opToken, map[string]any{
		"repo":             "org/fanout-repo",
		"prompt":           "Compare harness implementations",
		"worktree_isolate": true,
		"arms": []map[string]any{
			{"harness": "claude", "model": "claude-sonnet-4-6", "effort": "high"},
			{"harness": "codex", "model": "gpt-5-codex", "effort": "high"},
			{"harness": "agy", "model": "gemini-4-neon", "effort": "xhigh"},
		},
	})
	if fanStatus != http.StatusCreated {
		t.Fatalf("fanout failed: %d %s", fanStatus, string(fanRaw))
	}
	var fanResp struct {
		BenchmarkID string                  `json:"benchmark_id"`
		Sessions    []domain.UnifiedSession `json:"sessions"`
	}
	_ = json.Unmarshal(fanRaw, &fanResp)
	if fanResp.BenchmarkID == "" || len(fanResp.Sessions) != 3 {
		t.Fatalf("unexpected fanout response: %+v", fanResp)
	}

	bStatus, bRaw := doJSONReq(t, client, http.MethodGet, ts.URL+"/api/v1/benchmarks", viewerToken, nil)
	if bStatus != http.StatusOK || !strings.Contains(string(bRaw), fanResp.BenchmarkID) {
		t.Fatalf("expected fanout benchmark %s listed in /api/v1/benchmarks: %d %s", fanResp.BenchmarkID, bStatus, string(bRaw))
	}

	// 5. Security & safety regressions from adversarial review:
	// (a) Restack with default base_commit="HEAD" refuses to squash branch to root commit.
	_, headSessRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions", opToken, map[string]any{
		"repo":             gitRepo,
		"worktree_isolate": true,
		"prompt":           "Session without explicit base_commit",
		"harness":          "native",
	})
	var headSess domain.UnifiedSession
	_ = json.Unmarshal(headSessRaw, &headSess)
	headWT := filepath.Join(gitRepo, headSess.WorktreePath)
	runTestGit(t, gitRepo, "worktree", "add", "-b", "craft-head-base-test", headWT, baseSHA)
	headBefore := runTestGit(t, headWT, "rev-parse", "HEAD")
	rsHeadStatus, rsHeadRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+headSess.ID+"/restack", opToken, nil)
	if rsHeadStatus != http.StatusOK {
		t.Fatalf("expected 200 no_multi_commit_history for HEAD base_commit, got %d %s", rsHeadStatus, string(rsHeadRaw))
	}
	var rsHeadRes domain.RestackResult
	_ = json.Unmarshal(rsHeadRaw, &rsHeadRes)
	if rsHeadRes.Status != "no_multi_commit_history" {
		t.Fatalf("expected no_multi_commit_history for HEAD base_commit, got %+v", rsHeadRes)
	}
	if headAfter := runTestGit(t, headWT, "rev-parse", "HEAD"); headAfter != headBefore {
		t.Fatalf("HEAD was mutated unexpectedly when base_commit was HEAD: %s -> %s", headBefore, headAfter)
	}

	// (b) Restack rejects option-like base_commit flags (--all).
	rsFlagStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+gitSess.ID+"/restack", opToken, map[string]any{
		"base_commit": "--all",
	})
	if rsFlagStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 for flag-like base_commit, got %d", rsFlagStatus)
	}

	// (c) Restack with configured missing relative worktree MUST fail closed (409) and NOT fall back to mutating repoRoot.
	_, wtSessRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions", opToken, map[string]any{
		"repo":             gitRepo,
		"base_commit":      baseSHA,
		"worktree_isolate": true,
		"prompt":           "Isolated worktree session",
		"harness":          "native",
	})
	var wtSess domain.UnifiedSession
	_ = json.Unmarshal(wtSessRaw, &wtSess)
	rsWtStatus, rsWtRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+wtSess.ID+"/restack", opToken, nil)
	if rsWtStatus != http.StatusConflict {
		t.Fatalf("missing isolated worktree must return 409 Conflict without mutating repoRoot: %d %s", rsWtStatus, string(rsWtRaw))
	}

	// (d) Config change attempting to switch trust_mode fails closed (409 handoff_required), and clearing effort persists.
	tmStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/config", opToken, map[string]any{
		"trust_mode": "vault_sandbox",
	})
	if tmStatus != http.StatusConflict {
		t.Fatalf("expected 409 handoff_required when changing trust_mode, got %d", tmStatus)
	}
	clearEffStatus, clearEffRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sess.ID+"/config", opToken, map[string]any{
		"effort": "",
	})
	if clearEffStatus != http.StatusOK {
		t.Fatalf("expected 200 clearing effort, got %d %s", clearEffStatus, string(clearEffRaw))
	}
	var clearedSess domain.UnifiedSession
	_ = json.Unmarshal(clearEffRaw, &clearedSess)
	if clearedSess.Effort != "" {
		t.Fatalf("expected cleared effort to persist as empty, got %q", clearedSess.Effort)
	}

	// (e) Interrupt on SessionKindRun actually cancels an unleased run (not a no-op).
	runCreateStatus, runCreateRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions", opToken, map[string]any{
		"kind":    "run",
		"repo":    "org/run-interrupt",
		"prompt":  "Run session to interrupt",
		"harness": "native",
		"mode":    "execute",
	})
	if runCreateStatus != http.StatusCreated {
		t.Fatalf("create run session failed: %d %s", runCreateStatus, string(runCreateRaw))
	}
	var runSess domain.UnifiedSession
	_ = json.Unmarshal(runCreateRaw, &runSess)
	runIntStatus, runIntRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+runSess.ID+"/interrupt", opToken, nil)
	if runIntStatus != http.StatusOK {
		t.Fatalf("interrupt run failed: %d %s", runIntStatus, string(runIntRaw))
	}
	gotRun, foundRun, gerr := st.GetRun(context.Background(), runSess.ID)
	if gerr != nil || !foundRun || gotRun.Status != domain.RunStatusCancelled {
		t.Fatalf("expected run %s to be cancelled in store, got found=%v status=%v raw=%s", runSess.ID, foundRun, gotRun.Status, string(runIntRaw))
	}

	// (f) Fan-out with invalid second arm pre-validates and persists zero partial craft sessions.
	beforeList, _ := st.ListCraftSessions(context.Background(), 200)
	badFanStatus, _ := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/fanout", opToken, map[string]any{
		"repo":   "org/bad-fanout",
		"prompt": "Should fail atomically",
		"arms": []map[string]any{
			{"harness": "claude", "model": "claude-sonnet-4-6"},
			{"harness": "codex", "model": "bad\x00model"},
		},
	})
	if badFanStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid fanout arm model, got %d", badFanStatus)
	}
	afterList, _ := st.ListCraftSessions(context.Background(), 200)
	if len(afterList) != len(beforeList) {
		t.Fatalf("invalid fanout leaked partial sessions: before=%d after=%d", len(beforeList), len(afterList))
	}

	// (g) Terminal Run snooze_until persists across reload via append-only run control event.
	futureSnooze := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	snzStatus, snzRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+runSess.ID+"/triage", opToken, map[string]any{
		"bucket":       "snoozed",
		"snooze_until": futureSnooze,
	})
	if snzStatus != http.StatusOK {
		t.Fatalf("expected 200 snoozing terminal run, got %d %s", snzStatus, string(snzRaw))
	}
	getRunStatus, getRunRaw := doJSONReq(t, client, http.MethodGet, ts.URL+"/api/v1/sessions/"+runSess.ID, viewerToken, nil)
	if getRunStatus != http.StatusOK {
		t.Fatalf("get snoozed terminal run failed: %d %s", getRunStatus, string(getRunRaw))
	}
	var gotDet struct {
		Session domain.UnifiedSession `json:"session"`
	}
	_ = json.Unmarshal(getRunRaw, &gotDet)
	if gotDet.Session.SnoozeUntil != futureSnooze || gotDet.Session.TriageBucket != domain.TriageSnoozed {
		t.Fatalf("expected terminal run snooze_until=%s snoozed bucket, got %+v", futureSnooze, gotDet.Session)
	}

	// (h) Restack refuses non-ancestor sibling branch base_commit AND refuses merge commits in base..HEAD.
	sibRepo := t.TempDir()
	runTestGit(t, sibRepo, "init", "-q")
	runTestGit(t, sibRepo, "config", "user.email", "test@example.com")
	runTestGit(t, sibRepo, "config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(sibRepo, "f.txt"), []byte("root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, sibRepo, "add", ".")
	runTestGit(t, sibRepo, "commit", "-m", "root")
	rootSHA := runTestGit(t, sibRepo, "rev-parse", "HEAD")

	// Create sibling branch commit (not an ancestor of main).
	runTestGit(t, sibRepo, "checkout", "-q", "-b", "sibling")
	if err := os.WriteFile(filepath.Join(sibRepo, "sib.txt"), []byte("sib\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, sibRepo, "add", ".")
	runTestGit(t, sibRepo, "commit", "-m", "sibling commit")
	sibSHA := runTestGit(t, sibRepo, "rev-parse", "HEAD")

	// Create an isolated linked git worktree on a branch with 2 commits ahead of root.
	_, sibSessRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions", opToken, map[string]any{
		"repo":             sibRepo,
		"base_commit":      sibSHA,
		"worktree_isolate": true,
		"prompt":           "Sibling base test",
		"harness":          "native",
	})
	var sibSess domain.UnifiedSession
	_ = json.Unmarshal(sibSessRaw, &sibSess)
	sibWT := filepath.Join(sibRepo, sibSess.WorktreePath)
	runTestGit(t, sibRepo, "worktree", "add", "-b", "craft-sib-wt", sibWT, rootSHA)
	for i := 1; i <= 2; i++ {
		if err := os.WriteFile(filepath.Join(sibWT, "f.txt"), []byte(strings.Repeat("x\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		runTestGit(t, sibWT, "add", ".")
		runTestGit(t, sibWT, "commit", "-m", "wt step")
	}
	wtBefore := runTestGit(t, sibWT, "rev-parse", "HEAD")

	rsSibStatus, rsSibRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sibSess.ID+"/restack", opToken, nil)
	if rsSibStatus != http.StatusOK || !strings.Contains(string(rsSibRaw), "no_multi_commit_history") {
		t.Fatalf("non-ancestor base_commit must skip restack cleanly, got %d %s", rsSibStatus, string(rsSibRaw))
	}
	if wtAfter := runTestGit(t, sibWT, "rev-parse", "HEAD"); wtAfter != wtBefore {
		t.Fatalf("non-ancestor restack mutated HEAD: %s -> %s", wtBefore, wtAfter)
	}

	// Merge sibling into linked worktree -> restacking from rootSHA across a merge commit must return 409 restack_blocked.
	runTestGit(t, sibWT, "merge", "--no-ff", "-m", "merge sibling", "sibling")
	rsMergeStatus, rsMergeRaw := doJSONReq(t, client, http.MethodPost, ts.URL+"/api/v1/sessions/"+sibSess.ID+"/restack", opToken, map[string]any{
		"base_commit": rootSHA,
	})
	if rsMergeStatus != http.StatusConflict || !strings.Contains(string(rsMergeRaw), "restack_blocked") {
		t.Fatalf("expected 409 restack_blocked across merge commit, got %d %s", rsMergeStatus, string(rsMergeRaw))
	}
}

package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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

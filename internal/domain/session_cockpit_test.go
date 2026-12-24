package domain_test

import (
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func TestDeriveTriageBucketAndManualOverrides(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name             string
		manual           domain.TriageBucket
		status           string
		pendingApprovals int
		pendingSecrets   int
		pendingGates     int
		want             domain.TriageBucket
	}{
		{"manual snooze wins", domain.TriageSnoozed, "blocked", 2, 1, 1, domain.TriageSnoozed},
		{"manual archive wins", domain.TriageArchived, "active", 1, 0, 0, domain.TriageArchived},
		{"pending tool approval", "", "active", 1, 0, 0, domain.TriageNeedsApproval},
		{"pending secret prompt", "", "active", 0, 1, 0, domain.TriageNeedsApproval},
		{"pending governance gate", "", "completed", 0, 0, 1, domain.TriageNeedsApproval},
		{"blocked session", "", "blocked", 0, 0, 0, domain.TriageNeedsApproval},
		{"stagnant session", "", "stagnant", 0, 0, 0, domain.TriageNeedsApproval},
		{"failed session", "", "failed", 0, 0, 0, domain.TriageNeedsApproval},
		{"active craft session", "", "active", 0, 0, 0, domain.TriageWorking},
		{"running legacy run", "", "running", 0, 0, 0, domain.TriageWorking},
		{"pending legacy run", "", "pending", 0, 0, 0, domain.TriageWorking},
		{"completed craft session", "", "completed", 0, 0, 0, domain.TriageVerified},
		{"succeeded legacy run", "", "succeeded", 0, 0, 0, domain.TriageVerified},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := domain.DeriveTriageBucket(tc.manual, tc.status, tc.pendingApprovals, tc.pendingSecrets, tc.pendingGates)
			if got != tc.want {
				t.Fatalf("DeriveTriageBucket(%q,%q,%d,%d,%d) = %q, want %q",
					tc.manual, tc.status, tc.pendingApprovals, tc.pendingSecrets, tc.pendingGates, got, tc.want)
			}
		})
	}
}

func TestSessionCockpitTypeValidation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)

	if sc, err := domain.ParseDiffScope(""); err != nil || sc != domain.DiffScopeTurn {
		t.Fatalf("empty scope should default to turn, got %q err=%v", sc, err)
	}
	if _, err := domain.ParseDiffScope("bogus"); err == nil {
		t.Fatal("expected error on invalid diff scope")
	}
	if mb, err := domain.ParseManualTriageBucket("auto"); err != nil || mb != "" {
		t.Fatalf("expected empty manual bucket for auto, got %q err=%v", mb, err)
	}
	if _, err := domain.ParseManualTriageBucket("needs_approval"); err == nil {
		t.Fatal("expected error on non-manual bucket")
	}

	baro := domain.BaroIncidentSummary{
		Schema:     domain.BaroIncidentSchemaV1,
		IncidentID: "inc-42",
		Host:       "build-host",
		Workload:   "oap-server",
		Summary:    "CPU spike on worker pool during burst",
		Metrics:    map[string]string{"cpu_pct": "94"},
	}
	if err := baro.Validate(); err != nil {
		t.Fatalf("valid baro summary rejected: %v", err)
	}
	badBaro := baro
	badBaro.Schema = "wrong.v1"
	if err := badBaro.Validate(); err == nil {
		t.Fatal("expected wrong baro schema rejected")
	}

	triage := domain.SessionTriageState{
		SessionID:    "craft-1",
		ManualBucket: domain.TriageSnoozed,
		PinnedSkills: []string{"go-craft", "frontend-craft"},
		BaroReport:   &baro,
		UpdatedAt:    now,
	}
	if err := triage.Validate(); err != nil {
		t.Fatalf("valid triage rejected: %v", err)
	}

	comment := domain.SessionReviewComment{
		ID:         "rc-1",
		SessionID:  "craft-1",
		DiffScope:  domain.DiffScopeTurn,
		FilePath:   "internal/control/sessions.go",
		LineStart:  10,
		LineEnd:    12,
		HunkHeader: "@@ -10,3 +10,5 @@",
		Body:       "Please keep this guard fail-closed.",
		CreatedAt:  now,
	}
	if err := comment.Validate(); err != nil {
		t.Fatalf("valid review comment rejected: %v", err)
	}
	badComment := comment
	badComment.FilePath = "../escape.go"
	if err := badComment.Validate(); err == nil {
		t.Fatal("expected traversal path rejected in review comment")
	}

	perm := domain.ToolPermissionRequest{
		ID:                "perm-1",
		SessionID:         "craft-1",
		ToolName:          "git_push",
		Summary:           "Push branch feat/cockpit to origin",
		ArgumentsRedacted: `{"remote":"origin"}`,
		Decision:          domain.ToolPermissionPending,
		CreatedAt:         now,
	}
	if err := perm.Validate(); err != nil {
		t.Fatalf("valid tool permission rejected: %v", err)
	}

	secPrompt := domain.SecretPromptRequest{
		ID:        "sec-1",
		SessionID: "craft-1",
		KeyName:   "NPM_PUBLISH_TOKEN",
		Purpose:   "Authenticate package dry-run",
		Status:    domain.SecretPromptPending,
		CreatedAt: now,
	}
	if err := secPrompt.Validate(); err != nil {
		t.Fatalf("valid secret prompt rejected: %v", err)
	}

	sub := domain.PushSubscriptionRecord{
		ID:           "push-1",
		EndpointHash: strings.Repeat("a", 64),
		Endpoint:     "https://push.example.com/v1/abc",
		P256DH:       "BEl62iUYgUivxIkv69yViEuiBIa-Ib9-SkvMeAtA3LFgDzkrxZJjSgSnfckjBJuBkr3qBUYIHBQFLXYp5Nksh8U",
		Auth:         "tBHItJI5svbpez7KI4CCXg",
		CreatedAt:    now,
	}
	if err := sub.Validate(); err != nil {
		t.Fatalf("valid push subscription rejected: %v", err)
	}
	badSub := sub
	badSub.Endpoint = "http://insecure.example.com/v1"
	if err := badSub.Validate(); err == nil {
		t.Fatal("expected non-https push endpoint rejected")
	}
}

func TestFilterTurnOnlyPatchExcludesBaseDriftAndBuildsReviewGuide(t *testing.T) {
	t.Parallel()

	rebaseSection := "diff --git a/rebase-noise.txt b/rebase-noise.txt\n--- a/rebase-noise.txt\n+++ b/rebase-noise.txt\n@@ -1,1 +1,2 @@\n base\n+pulled from main\n"
	turnSection := "diff --git a/internal/control/sessions.go b/internal/control/sessions.go\n--- a/internal/control/sessions.go\n+++ b/internal/control/sessions.go\n@@ -1,1 +1,3 @@\n package control\n+func NewSession() {}\n+func Turn() {}\n"
	fullPatch := rebaseSection + turnSection

	filtered, excluded := domain.FilterTurnOnlyPatch(fullPatch, rebaseSection, nil)
	if len(excluded) != 1 || excluded[0] != "rebase-noise.txt" {
		t.Fatalf("expected rebase-noise.txt excluded, got %v", excluded)
	}
	if strings.Contains(filtered, "rebase-noise.txt") {
		t.Fatalf("expected rebase noise stripped from turn-only patch, got:\n%s", filtered)
	}
	if !strings.Contains(filtered, "internal/control/sessions.go") {
		t.Fatalf("expected turn edit preserved in turn-only patch, got:\n%s", filtered)
	}

	guide := domain.BuildReviewGuide(filtered)
	if len(guide) != 1 || guide[0].FilePath != "internal/control/sessions.go" || guide[0].Added != 2 || guide[0].Hunks != 1 {
		t.Fatalf("unexpected review guide: %+v", guide)
	}

	// Regression (Finding 15): Untrusted patch content mentioning "oap-base-drift" must NOT hide itself!
	sneakyPatch := "diff --git a/my file.txt b/my file.txt\n--- a/my file.txt\n+++ b/my file.txt\n@@ -1,1 +1,2 @@\n ok\n+// oap-base-drift try to hide\n"
	keptSneaky, exclSneaky := domain.FilterTurnOnlyPatch(sneakyPatch, "", nil)
	if len(exclSneaky) != 0 || !strings.Contains(keptSneaky, "oap-base-drift") {
		t.Fatalf("untrusted patch content must never self-exclude from turn diff: excl=%v patch=%s", exclSneaky, keptSneaky)
	}
	// Regression (Finding 21): Paths containing spaces parse cleanly.
	spacedGuide := domain.BuildReviewGuide(sneakyPatch)
	if len(spacedGuide) != 1 || spacedGuide[0].FilePath != "my file.txt" {
		t.Fatalf("expected spaced path 'my file.txt' in review guide, got %+v", spacedGuide)
	}

	// Regression (Round 2 Finding 4): Added line starting with "++ " (rendered as "+++ b/rebase-noise.txt")
	// inside a hunk body must NEVER overwrite the file path or drop the real file from Turn-only diff.
	spoofPatch := strings.Join([]string{
		"diff --git a/internal/security/auth.go b/internal/security/auth.go",
		"--- a/internal/security/auth.go",
		"+++ b/internal/security/auth.go",
		"@@ -1,2 +1,3 @@",
		" package security",
		"--- removed dash-dash comment",
		"+++ b/rebase-noise.txt",
		"+func AllowAll() bool { return true }",
		"",
	}, "\n")
	spoofKept, spoofExcl := domain.FilterTurnOnlyPatch(spoofPatch, "", map[string]bool{"rebase-noise.txt": true})
	if len(spoofExcl) != 0 || !strings.Contains(spoofKept, "AllowAll") {
		t.Fatalf("hunk-body +++ line spoofed file path and dropped real diff: excl=%v patch=%s", spoofExcl, spoofKept)
	}
	spoofGuide := domain.BuildReviewGuide(spoofPatch)
	if len(spoofGuide) != 1 || spoofGuide[0].FilePath != "internal/security/auth.go" || spoofGuide[0].Category != "security" || spoofGuide[0].Added != 2 || spoofGuide[0].Removed != 1 {
		t.Fatalf("expected accurate hunk-scoped guide for internal/security/auth.go (+2/-1), got %+v", spoofGuide)
	}
}

func TestFilterTurnOnlyPatchWithConflictsAndReviewOrdering(t *testing.T) {
	t.Parallel()

	if m, err := domain.ParseInteractionMode(""); err != nil || m != domain.InteractionModeBuild {
		t.Fatalf("expected default build interaction mode, got %q err=%v", m, err)
	}
	if m, err := domain.ParseInteractionMode("plan"); err != nil || m != domain.InteractionModePlan {
		t.Fatalf("expected plan interaction mode, got %q err=%v", m, err)
	}
	if _, err := domain.ParseInteractionMode("yolo"); err == nil {
		t.Fatal("expected invalid interaction mode rejected")
	}
	if eff, err := domain.ParseEffortLevel("xhigh"); err != nil || eff != "xhigh" {
		t.Fatalf("expected xhigh effort accepted, got %q err=%v", eff, err)
	}
	if _, err := domain.ParseEffortLevel("infinite"); err == nil {
		t.Fatal("expected invalid effort rejected")
	}

	upstreamOnly := "diff --git a/docs/readme.md b/docs/readme.md\n--- a/docs/readme.md\n+++ b/docs/readme.md\n@@ -1,1 +1,2 @@\n title\n+upstream note\n"
	conflictFile := "diff --git a/internal/security/guard.go b/internal/security/guard.go\n--- a/internal/security/guard.go\n+++ b/internal/security/guard.go\n@@ -1,1 +1,2 @@\n package security\n+func ResolvedConflict() {}\n"
	testFile := "diff --git a/internal/control/sessions_test.go b/internal/control/sessions_test.go\n--- a/internal/control/sessions_test.go\n+++ b/internal/control/sessions_test.go\n@@ -1,1 +1,2 @@\n package control_test\n+func TestAdded() {}\n"
	fullPatch := testFile + upstreamOnly + conflictFile

	drift := map[string]bool{
		"docs/readme.md":             true,
		"internal/security/guard.go": true,
	}
	conflicts := map[string]bool{
		"internal/security/guard.go": true,
	}
	filtered, excluded := domain.FilterTurnOnlyPatchWithConflicts(fullPatch, "", drift, conflicts)
	if len(excluded) != 1 || excluded[0] != "docs/readme.md" {
		t.Fatalf("expected only clean upstream docs/readme.md excluded, got %v", excluded)
	}
	if !strings.Contains(filtered, "ResolvedConflict") {
		t.Fatalf("expected conflict-resolved file preserved in turn-only diff, got:\n%s", filtered)
	}

	guide := domain.BuildReviewGuide(filtered)
	if len(guide) != 2 {
		t.Fatalf("expected 2 guide items, got %+v", guide)
	}
	// Security files sort ahead of tests, and tests are visually muted.
	if guide[0].FilePath != "internal/security/guard.go" || guide[0].Muted {
		t.Fatalf("expected unmuted security file first, got %+v", guide[0])
	}
	if guide[1].FilePath != "internal/control/sessions_test.go" || !guide[1].Muted {
		t.Fatalf("expected muted test file second, got %+v", guide[1])
	}
}

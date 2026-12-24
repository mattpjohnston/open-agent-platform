package domain_test

import (
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func TestCraftRefinementsModesAndValidation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	if id, err := domain.NewCraftSessionID("craft-abc_1.2"); err != nil || id.String() != "craft-abc_1.2" {
		t.Fatalf("unexpected NewCraftSessionID: id=%q err=%v", id, err)
	}
	if _, err := domain.NewCraftSessionID("../escape"); err == nil {
		t.Fatal("expected invalid CraftSessionID rejection")
	}
	if id, err := domain.NewCraftEntryID("ent-1"); err != nil || id.String() != "ent-1" {
		t.Fatalf("unexpected NewCraftEntryID: id=%q err=%v", id, err)
	}
	if _, err := domain.NewCraftEntryID(""); err == nil {
		t.Fatal("expected empty CraftEntryID rejection")
	}
	if id, err := domain.NewCraftCheckpointID("cp-1"); err != nil || id.String() != "cp-1" {
		t.Fatalf("unexpected NewCraftCheckpointID: id=%q err=%v", id, err)
	}
	if _, err := domain.NewCraftCheckpointID("bad/id"); err == nil {
		t.Fatal("expected slash CraftCheckpointID rejection")
	}

	modeCases := []struct {
		raw     string
		want    domain.CraftTrustMode
		billing string
		wantErr bool
	}{
		{"", domain.CraftTrustModeNativeLocal, "local_auth", false},
		{"native-local", domain.CraftTrustModeNativeLocal, "local_auth", false},
		{"native_local", domain.CraftTrustModeNativeLocal, "local_auth", false},
		{"vault-sandbox", domain.CraftTrustModeVaultSandbox, "vault_proxy", false},
		{"vault_sandbox", domain.CraftTrustModeVaultSandbox, "vault_proxy", false},
		{"hybrid", "", "", true},
	}
	for _, tc := range modeCases {
		got, err := domain.ParseCraftTrustMode(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseCraftTrustMode(%q) expected error", tc.raw)
			}
			continue
		}
		if err != nil || got != tc.want || !got.Valid() || got.DefaultBillingSource() != tc.billing || got.HeaderLabel() == "" {
			t.Fatalf("ParseCraftTrustMode(%q) = %q (%v), want %q/%q", tc.raw, got, err, tc.want, tc.billing)
		}
	}
	if domain.CraftTrustMode("invalid").Valid() {
		t.Fatal("invalid trust mode should not validate")
	}

	for _, h := range []string{"native", "claude", "codex", "pi", "agy", "opencode", "acp", "exec"} {
		if !domain.ValidCraftHarnessName(h) {
			t.Fatalf("expected harness %q to be valid", h)
		}
	}
	if domain.ValidCraftHarnessName("unknown") {
		t.Fatal("unknown harness must be rejected")
	}

	for _, tc := range []struct {
		raw     string
		want    domain.NativeProfile
		wantErr bool
	}{
		{"", domain.NativeProfileAuto, false},
		{"auto", domain.NativeProfileAuto, false},
		{"frontier", domain.NativeProfileFrontier, false},
		{"ASSISTED", domain.NativeProfileAssisted, false},
		{"invalid", "", true},
	} {
		got, err := domain.ParseNativeProfile(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseNativeProfile(%q) expected error", tc.raw)
			}
			continue
		}
		if err != nil || got != tc.want || !got.Valid() {
			t.Fatalf("ParseNativeProfile(%q) = %q (%v), want %q", tc.raw, got, err, tc.want)
		}
	}
	if domain.NativeProfile("invalid").Valid() {
		t.Fatal("invalid native profile should not validate")
	}

	for _, e := range []domain.CraftHookEvent{domain.CraftHookPreToolUse, domain.CraftHookPostVerify, domain.CraftHookPrePublish} {
		if !e.Valid() {
			t.Fatalf("expected hook event %q valid", e)
		}
	}
	if domain.CraftHookEvent("PostToolUse").Valid() {
		t.Fatal("unrecognized hook event must fail validation")
	}

	sess := domain.CraftSession{
		ID:            "craft-1",
		RepoRoot:      "/repo",
		BaseCommit:    "abc1234",
		Mode:          domain.CraftTrustModeNativeLocal,
		Harness:       "claude",
		BillingSource: "local_auth",
		Status:        domain.CraftStatusActive,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := sess.Validate(); err != nil {
		t.Fatalf("valid CraftSession rejected: %v", err)
	}
	badSelfSrc := sess
	badSelfSrc.SourceSessionID = sess.ID
	if err := badSelfSrc.Validate(); err == nil {
		t.Fatal("self-referencing source_session_id must fail validation")
	}

	entry := domain.CraftEntry{
		ID:          "ent-1",
		SessionID:   "craft-1",
		Seq:         1,
		Kind:        domain.CraftEntryUser,
		PayloadJSON: `{"text":"hello"}`,
		CreatedAt:   now,
	}
	if err := entry.Validate(); err != nil {
		t.Fatalf("valid CraftEntry rejected: %v", err)
	}
	badEdit := entry
	badEdit.Kind = domain.CraftEntryContextEdit
	if err := badEdit.Validate(); err == nil {
		t.Fatal("context_edit without target id must fail validation")
	}
	badEdit.ContextEditTargetID = badEdit.ID
	if err := badEdit.Validate(); err == nil {
		t.Fatal("self-targeting context_edit must fail validation")
	}
	goodEdit := badEdit
	goodEdit.ID = "ent-2"
	goodEdit.ParentID = "ent-1"
	goodEdit.ContextEditTargetID = "ent-1"
	if err := goodEdit.Validate(); err != nil {
		t.Fatalf("valid context_edit rejected: %v", err)
	}
	badTargetOnUser := entry
	badTargetOnUser.ContextEditTargetID = "ent-0"
	if err := badTargetOnUser.Validate(); err == nil {
		t.Fatal("non-context_edit entry with context_edit_target_id must fail validation")
	}

	cp := domain.CraftCheckpoint{
		ID:           "cp-1",
		SessionID:    "craft-1",
		EntryID:      "ent-1",
		BaseCommit:   "abc1234",
		DiffSHA256:   "deadbeef",
		DiffBytes:    42,
		VerifyStatus: domain.CraftVerifyPassed,
		CreatedAt:    now,
	}
	if err := cp.Validate(); err != nil {
		t.Fatalf("valid CraftCheckpoint rejected: %v", err)
	}
	badCP := cp
	badCP.DiffBytes = -1
	if err := badCP.Validate(); err == nil {
		t.Fatal("negative DiffBytes must fail validation")
	}
}

package domain_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func TestPublicationStateLifecycleTransitions(t *testing.T) {
	allStates := []domain.PublicationState{
		domain.PublicationStatePrepared,
		domain.PublicationStateReserved,
		domain.PublicationStatePushPending,
		domain.PublicationStatePushed,
		domain.PublicationStatePRPending,
		domain.PublicationStatePublished,
		domain.PublicationStateReconciliationRequired,
		domain.PublicationStateFailed,
	}
	for _, s := range allStates {
		if !s.Valid() {
			t.Fatalf("expected state %q to be valid", s)
		}
		if s.IsTerminal() != (s == domain.PublicationStatePublished) {
			t.Fatalf("unexpected IsTerminal(%q) = %v", s, s.IsTerminal())
		}
		// Published is strictly terminal: zero outgoing transitions (including self).
		if domain.PublicationStatePublished.CanTransitionTo(s) {
			t.Fatalf("published must never transition to %q", s)
		}
	}
	if domain.PublicationState("bogus").Valid() {
		t.Fatal("expected unknown publication state to be invalid")
	}

	legal := [][2]domain.PublicationState{
		{domain.PublicationStatePrepared, domain.PublicationStateReserved},
		{domain.PublicationStatePrepared, domain.PublicationStateFailed},
		{domain.PublicationStateReserved, domain.PublicationStatePushPending},
		{domain.PublicationStateReserved, domain.PublicationStateFailed},
		{domain.PublicationStatePushPending, domain.PublicationStatePushed},
		{domain.PublicationStatePushPending, domain.PublicationStateReconciliationRequired},
		{domain.PublicationStatePushPending, domain.PublicationStateFailed},
		{domain.PublicationStatePushed, domain.PublicationStatePRPending},
		{domain.PublicationStatePushed, domain.PublicationStatePublished},
		{domain.PublicationStatePRPending, domain.PublicationStatePublished},
		{domain.PublicationStatePRPending, domain.PublicationStateReconciliationRequired},
		{domain.PublicationStateReconciliationRequired, domain.PublicationStatePushPending},
		{domain.PublicationStateReconciliationRequired, domain.PublicationStatePushed},
		{domain.PublicationStateReconciliationRequired, domain.PublicationStatePublished},
		{domain.PublicationStateFailed, domain.PublicationStatePrepared},
		{domain.PublicationStateFailed, domain.PublicationStateReserved},
	}
	for _, pair := range legal {
		if !pair[0].CanTransitionTo(pair[1]) {
			t.Fatalf("expected legal transition %q -> %q", pair[0], pair[1])
		}
	}

	illegal := [][2]domain.PublicationState{
		{domain.PublicationStatePrepared, domain.PublicationStatePublished},
		{domain.PublicationStatePrepared, domain.PublicationStatePushPending},
		{domain.PublicationStateReserved, domain.PublicationStatePublished},
		{domain.PublicationStatePushPending, domain.PublicationStatePublished},
		{domain.PublicationStateFailed, domain.PublicationStatePublished},
		{domain.PublicationStatePublished, domain.PublicationStateFailed},
	}
	for _, pair := range illegal {
		if pair[0].CanTransitionTo(pair[1]) {
			t.Fatalf("expected illegal transition %q -> %q to be rejected", pair[0], pair[1])
		}
	}
}

func TestPublicationValidate(t *testing.T) {
	now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	validHex := strings.Repeat("a", 64)
	base := domain.Publication{
		ID:           "pub-1",
		RunID:        "run-1",
		IntentDigest: validHex,
		State:        domain.PublicationStatePrepared,
		Mode:         domain.RunModeChore,
		Publisher:    "git-local",
		HeadBranch:   "oap/run-1",
		BaseBranch:   "main",
		BaseCommit:   strings.Repeat("b", 40),
		PatchSHA256:  validHex,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("expected valid publication, got %v", err)
	}

	badDigest := base
	badDigest.IntentDigest = "short"
	if err := badDigest.Validate(); err == nil {
		t.Fatal("expected invalid intent_digest error")
	}

	badCtrl := base
	badCtrl.HeadBranch = "oap/bad\nbranch"
	if err := badCtrl.Validate(); err == nil {
		t.Fatal("expected control character rejection")
	}

	incompletePublished := base
	incompletePublished.State = domain.PublicationStatePublished
	if err := incompletePublished.Validate(); err == nil {
		t.Fatal("expected published state without commit_sha/pr_url to fail validation")
	}

	completePublished := incompletePublished
	completePublished.CommitSHA = strings.Repeat("c", 40)
	completePublished.PRURL = "https://github.com/org/repo/pull/7"
	completePublished.Draft = true
	completePublished.PRDraft = false
	if err := completePublished.Validate(); err != nil {
		t.Fatalf("expected complete published record to validate, got %v", err)
	}
	raw, err := json.Marshal(completePublished)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	if !strings.Contains(string(raw), `"pr_draft":false`) {
		t.Fatalf("expected serialized published record to include explicit pr_draft:false, got %s", string(raw))
	}

	unknownCommit := completePublished
	unknownCommit.CommitSHA = "unknown"
	if err := unknownCommit.Validate(); err == nil {
		t.Fatal("expected non-hex CommitSHA 'unknown' to fail validation")
	}

	badExpected := completePublished
	badExpected.ExpectedCommitSHA = "not-hex!"
	if err := badExpected.Validate(); err == nil {
		t.Fatal("expected non-hex ExpectedCommitSHA to fail validation")
	}

	negPR := base
	negPR.PRNumber = -1
	if err := negPR.Validate(); err == nil {
		t.Fatal("expected negative PRNumber to fail validation")
	}

	badEvPatch := completePublished
	badEvPatch.VerifyEvidence = domain.VerifyEvidence{
		Runner:      "docker",
		BaseCommit:  completePublished.BaseCommit,
		PatchSHA256: strings.Repeat("9", 64),
		Command:     "go test ./...",
		Verified:    true,
	}
	if err := badEvPatch.Validate(); err == nil {
		t.Fatal("expected mismatched VerifyEvidence.PatchSHA256 to fail validation")
	}

	badEvBase := completePublished
	badEvBase.VerifyEvidence = domain.VerifyEvidence{
		Runner:      "docker",
		BaseCommit:  strings.Repeat("9", 40),
		PatchSHA256: completePublished.PatchSHA256,
		Command:     "go test ./...",
		Verified:    true,
	}
	if err := badEvBase.Validate(); err == nil {
		t.Fatal("expected mismatched VerifyEvidence.BaseCommit to fail validation")
	}
}

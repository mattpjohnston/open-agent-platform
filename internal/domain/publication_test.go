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
		{domain.PublicationStatePrepared, domain.PublicationStatePrepared},
		{domain.PublicationStatePrepared, domain.PublicationStateReserved},
		{domain.PublicationStatePrepared, domain.PublicationStateFailed},
		{domain.PublicationStateReserved, domain.PublicationStateReserved},
		{domain.PublicationStateReserved, domain.PublicationStatePushPending},
		{domain.PublicationStateReserved, domain.PublicationStateFailed},
		{domain.PublicationStatePushPending, domain.PublicationStatePushPending},
		{domain.PublicationStatePushPending, domain.PublicationStatePushed},
		{domain.PublicationStatePushPending, domain.PublicationStateReconciliationRequired},
		{domain.PublicationStatePushPending, domain.PublicationStateFailed},
		{domain.PublicationStatePushed, domain.PublicationStatePushed},
		{domain.PublicationStatePushed, domain.PublicationStatePRPending},
		{domain.PublicationStatePushed, domain.PublicationStatePublished},
		{domain.PublicationStatePushed, domain.PublicationStateReconciliationRequired},
		{domain.PublicationStatePushed, domain.PublicationStateFailed},
		{domain.PublicationStatePRPending, domain.PublicationStatePRPending},
		{domain.PublicationStatePRPending, domain.PublicationStatePublished},
		{domain.PublicationStatePRPending, domain.PublicationStateReconciliationRequired},
		{domain.PublicationStatePRPending, domain.PublicationStateFailed},
		{domain.PublicationStateReconciliationRequired, domain.PublicationStateReconciliationRequired},
		{domain.PublicationStateReconciliationRequired, domain.PublicationStatePushPending},
		{domain.PublicationStateReconciliationRequired, domain.PublicationStatePushed},
		{domain.PublicationStateReconciliationRequired, domain.PublicationStatePRPending},
		{domain.PublicationStateReconciliationRequired, domain.PublicationStatePublished},
		{domain.PublicationStateReconciliationRequired, domain.PublicationStateFailed},
		{domain.PublicationStateFailed, domain.PublicationStateFailed},
		{domain.PublicationStateFailed, domain.PublicationStatePrepared},
		{domain.PublicationStateFailed, domain.PublicationStateReserved},
	}
	legalSet := make(map[[2]domain.PublicationState]bool, len(legal))
	for _, pair := range legal {
		legalSet[pair] = true
		if !pair[0].CanTransitionTo(pair[1]) {
			t.Fatalf("expected legal transition %q -> %q", pair[0], pair[1])
		}
	}
	// Exhaustively verify every non-legal (from, to) pair in the 8x8 matrix is rejected.
	for _, from := range allStates {
		for _, to := range allStates {
			if legalSet[[2]domain.PublicationState{from, to}] {
				continue
			}
			if from.CanTransitionTo(to) {
				t.Fatalf("expected illegal transition %q -> %q to be rejected", from, to)
			}
		}
	}
	// Invalid source or destination states must always fail closed.
	if domain.PublicationState("bogus").CanTransitionTo(domain.PublicationStatePrepared) {
		t.Fatal("expected invalid source state transition to fail")
	}
	if domain.PublicationStatePrepared.CanTransitionTo(domain.PublicationState("bogus")) {
		t.Fatal("expected invalid target state transition to fail")
	}
	if domain.PublicationState("bogus").CanTransitionTo(domain.PublicationState("bogus")) {
		t.Fatal("expected invalid self-transition to fail")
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

	// Published with PRID-only (empty PRURL) is valid; missing both PRID and PRURL fails;
	// missing CommitSHA with PRURL present also fails.
	prIDOnly := completePublished
	prIDOnly.PRURL = ""
	prIDOnly.PRID = "pr-7"
	if err := prIDOnly.Validate(); err != nil {
		t.Fatalf("expected published record with PRID-only to pass, got %v", err)
	}
	noCommit := completePublished
	noCommit.CommitSHA = ""
	if err := noCommit.Validate(); err == nil {
		t.Fatal("expected published record with empty CommitSHA to fail")
	}
	noPR := completePublished
	noPR.PRURL = ""
	noPR.PRID = ""
	if err := noPR.Validate(); err == nil {
		t.Fatal("expected published record without PRURL or PRID to fail")
	}

	// Hex commit SHA exact length bounds (7 and 64 valid; 6 and 65 invalid) and char bounds.
	for _, validSHA := range []string{
		"09afAF7",
		strings.Repeat("09afAF", 10) + "09af",
	} {
		p := completePublished
		p.CommitSHA = validSHA
		p.ExpectedCommitSHA = validSHA
		if err := p.Validate(); err != nil {
			t.Fatalf("expected valid hex SHA %q (len=%d) to pass, got %v", validSHA, len(validSHA), err)
		}
	}
	for _, badSHA := range []string{
		"123456",
		strings.Repeat("a", 65),
		"123456/",
		"123456:",
		"123456`",
		"123456g",
		"123456@",
		"123456G",
	} {
		p := completePublished
		p.CommitSHA = badSHA
		if err := p.Validate(); err == nil {
			t.Fatalf("expected invalid hex CommitSHA %q to fail", badSHA)
		}
	}

	// Invalid source or destination states must never transition.
	if domain.PublicationState("bogus").CanTransitionTo(domain.PublicationStatePrepared) {
		t.Fatal("invalid source state must not transition to valid state")
	}
	if domain.PublicationStatePrepared.CanTransitionTo(domain.PublicationState("bogus")) {
		t.Fatal("valid source state must not transition to invalid state")
	}

	// Valid RFC3339 CommitTimestamp passes; malformed fails.
	goodTS := completePublished
	goodTS.CommitTimestamp = "2026-12-23T12:00:00Z"
	if err := goodTS.Validate(); err != nil {
		t.Fatalf("expected RFC3339 CommitTimestamp to pass, got %v", err)
	}
	badTS := completePublished
	badTS.CommitTimestamp = "not-a-timestamp"
	if err := badTS.Validate(); err == nil {
		t.Fatal("expected malformed CommitTimestamp to fail")
	}

	// Every control-character, NUL-byte, empty required field, and timestamp guard must fail closed.
	badCases := []struct {
		name string
		edit func(*domain.Publication)
	}{
		{"empty_publisher", func(p *domain.Publication) { p.Publisher = "   " }},
		{"ctrl_publisher", func(p *domain.Publication) { p.Publisher = "git\x01" }},
		{"empty_head_branch", func(p *domain.Publication) { p.HeadBranch = "   " }},
		{"empty_base_branch", func(p *domain.Publication) { p.BaseBranch = "   " }},
		{"ctrl_base_branch", func(p *domain.Publication) { p.BaseBranch = "main\n" }},
		{"empty_base_commit", func(p *domain.Publication) { p.BaseCommit = "   " }},
		{"ctrl_base_commit", func(p *domain.Publication) { p.BaseCommit = "abc\x01" }},
		{"ctrl_channel", func(p *domain.Publication) { p.Channel = "ch\x01" }},
		{"ctrl_repo", func(p *domain.Publication) { p.Repo = "org/repo\x01" }},
		{"ctrl_remote", func(p *domain.Publication) { p.Remote = "origin\x01" }},
		{"ctrl_api_base_url", func(p *domain.Publication) { p.APIBaseURL = "https://api\x01" }},
		{"ctrl_records_dir", func(p *domain.Publication) { p.RecordsDir = "/tmp\x01" }},
		{"ctrl_canonical_target", func(p *domain.Publication) { p.CanonicalTarget = "repo=x\x01" }},
		{"ctrl_verify_runner", func(p *domain.Publication) { p.VerifyRunner = "direct\x01" }},
		{"ctrl_expected_commit", func(p *domain.Publication) { p.ExpectedCommitSHA = "abcdef0\x01" }},
		{"ctrl_commit_sha", func(p *domain.Publication) { p.CommitSHA = "abcdef0\x01" }},
		{"ctrl_commit_ts", func(p *domain.Publication) { p.CommitTimestamp = "2026-12-23T00:00:00Z\x01" }},
		{"ctrl_reservation_id", func(p *domain.Publication) { p.ReservationID = "res\x01" }},
		{"ctrl_pr_id", func(p *domain.Publication) { p.PRID = "pr\x01" }},
		{"ctrl_pr_url", func(p *domain.Publication) { p.PRURL = "https://host/pr/1\x01" }},
		{"nul_verify_cmd", func(p *domain.Publication) { p.VerifyCommands = []string{"go\x00test"} }},
		{"nul_title", func(p *domain.Publication) { p.Title = "fix\x00bug" }},
		{"nul_body", func(p *domain.Publication) { p.Body = "desc\x00" }},
		{"nul_last_error", func(p *domain.Publication) { p.LastError = "err\x00" }},
		{"zero_created_at", func(p *domain.Publication) { p.CreatedAt = time.Time{} }},
		{"zero_updated_at", func(p *domain.Publication) { p.UpdatedAt = time.Time{} }},
		{"bad_gate_kind", func(p *domain.Publication) { p.GateKind = "unknown" }},
		{"bad_policy_digest", func(p *domain.Publication) { p.PolicyDigest = "short" }},
	}
	for _, tc := range badCases {
		p := base
		tc.edit(&p)
		if err := p.Validate(); err == nil {
			t.Fatalf("expected case %s to fail Validate", tc.name)
		}
	}

	// ValidateReceiptTargets boundary checks for non-URL remotes (embedded creds and git remote helpers).
	for _, okRemote := range []string{
		"@host/repo.git",
		"git@github.com:org/repo.git",
		"host/user:pass@repo.git",
		"/abs/path/a::b.git",
		"./rel/path/a::b.git",
		"../parent/a::b.git",
		"dir/sub::name.git",
	} {
		p := base
		p.Remote = okRemote
		if err := p.ValidateReceiptTargets(); err != nil {
			t.Fatalf("expected non-URL remote %q to pass ValidateReceiptTargets, got %v", okRemote, err)
		}
	}
	for _, badRemote := range []string{
		":pass@host/repo.git",
		"user:pass@host/repo.git",
		"user:pass@host:org/repo.git",
		"::helper/repo.git",
		"ext::git-cmd",
		"ext::git-cmd/repo",
	} {
		p := base
		p.Remote = badRemote
		if err := p.ValidateReceiptTargets(); err == nil {
			t.Fatalf("expected non-URL remote %q to fail ValidateReceiptTargets", badRemote)
		}
	}
}

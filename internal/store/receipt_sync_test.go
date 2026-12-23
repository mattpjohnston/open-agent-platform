package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestRecordPublicationReceiptBoundaryContracts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	baseTime := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n")
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])

	for _, runID := range []string{"run-rs-1", "run-rs-ws", "run-rs-res1", "run-rs-res2", "run-rs-lock", "run-rs-eq"} {
		if err := st.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: "org/repo", Harness: "exec", CreatedAt: baseTime, UpdatedAt: baseTime,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, runID := range []string{"run-rs-1", "run-rs-res1", "run-rs-res2", "run-rs-lock", "run-rs-eq"} {
		if err := st.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
	}
	// Whitespace-only stored diff must be treated as absent for non-published new receipts.
	if err := st.SaveDiff(ctx, "run-rs-ws", []byte("   \n\t  ")); err != nil {
		t.Fatal(err)
	}

	makePub := func(id, runID, head string, state domain.PublicationState) domain.Publication {
		p := domain.Publication{
			ID:              id,
			RunID:           runID,
			State:           state,
			Mode:            domain.RunModeCraft,
			PolicyDigest:    strings.Repeat("d", 64),
			CanonicalTarget: "remote=https://github.com/org/repo.git",
			Publisher:       "github",
			APIBaseURL:      "https://api.github.com",
			Channel:         "main",
			Repo:            "org/repo",
			Remote:          "https://github.com/org/repo.git",
			HeadBranch:      head,
			BaseBranch:      "main",
			BaseCommit:      "abc1234",
			PatchSHA256:     patchSHA,
			Title:           "chore: sync receipt",
			Body:            "body",
			CreatedAt:       baseTime,
			UpdatedAt:       baseTime,
		}
		intent := domain.PublishIntent{
			RunID:           p.RunID,
			Action:          domain.GateActionPublish,
			GateKind:        p.GateKind,
			PatchSHA256:     p.PatchSHA256,
			BaseCommit:      p.BaseCommit,
			Publisher:       p.Publisher,
			CanonicalTarget: p.CanonicalTarget,
			HeadBranch:      p.HeadBranch,
			BaseBranch:      p.BaseBranch,
			Title:           p.Title,
			Body:            p.Body,
			Draft:           p.Draft,
			PolicyDigest:    p.PolicyDigest,
		}
		if verr := intent.Validate(); verr != nil {
			t.Fatalf("fixture intent invalid: %v", verr)
		}
		sum := sha256.Sum256([]byte(intent.CanonicalString()))
		p.IntentDigest = hex.EncodeToString(sum[:])
		return p
	}

	assertRejected := func(name string, target *store.SQLiteStore, pub domain.Publication, wantErr error) {
		t.Helper()
		_, created, rerr := target.RecordPublicationReceipt(ctx, pub)
		if rerr == nil {
			t.Fatalf("%s: expected error, got nil", name)
		}
		if created {
			t.Fatalf("%s: expected created=false on error %v", name, rerr)
		}
		if wantErr != nil && !errors.Is(rerr, wantErr) {
			t.Fatalf("%s: expected error %v, got %v", name, wantErr, rerr)
		}
	}

	// 1. Nil and uninitialized stores reject with created=false.
	base := makePub("pub-rs-base", "run-rs-1", "oap/rs-base", domain.PublicationStatePrepared)
	assertRejected("nil_store", nil, base, security.ErrInvalidInput)
	assertRejected("uninit_store", &store.SQLiteStore{}, base, security.ErrInvalidInput)

	// 2. Stateless validation, timestamp bounds, secret backstop, and diff binding guards.
	badVal := base
	badVal.ID = ""
	assertRejected("invalid_validate", st, badVal, security.ErrInvalidInput)

	missingSHAPushed := base
	missingSHAPushed.State = domain.PublicationStatePushed
	assertRejected("pushed_missing_sha", st, missingSHAPushed, security.ErrInvalidInput)

	missingSHAPR := base
	missingSHAPR.State = domain.PublicationStatePRPending
	assertRejected("pr_pending_missing_sha", st, missingSHAPR, security.ErrInvalidInput)

	outRangeCreated := base
	outRangeCreated.CreatedAt = time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC)
	assertRejected("created_before_min_unix_nano", st, outRangeCreated, security.ErrInvalidInput)

	outRangeUpdated := base
	outRangeUpdated.UpdatedAt = time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC)
	assertRejected("updated_after_max_unix_nano", st, outRangeUpdated, security.ErrInvalidInput)

	backwardsTS := base
	backwardsTS.UpdatedAt = base.CreatedAt.Add(-time.Second)
	assertRejected("updated_before_created", st, backwardsTS, security.ErrInvalidInput)

	leakedPayload := base
	leakedPayload.Body = "leak ghp_" + strings.Repeat("a", 36)
	leakedPayload.IntentDigest = func() string {
		p := makePub(leakedPayload.ID, leakedPayload.RunID, leakedPayload.HeadBranch, leakedPayload.State)
		return p.IntentDigest
	}()
	assertRejected("secret_in_body", st, leakedPayload, security.ErrSecretDetected)

	wsDiffPub := makePub("pub-rs-ws", "run-rs-ws", "oap/rs-ws", domain.PublicationStatePrepared)
	assertRejected("whitespace_diff_non_published", st, wsDiffPub, security.ErrGateBlocked)

	// Terminal published receipt still succeeds even when stored diff is whitespace-only/pruned.
	wsPublished := wsDiffPub
	wsPublished.State = domain.PublicationStatePublished
	wsPublished.CommitSHA = "1111111"
	wsPublished.PRURL = "https://github.com/org/repo/pull/7"
	wsPublished.PRNumber = 7
	wsPublished.PRID = "PR_ws7"
	if _, created, rerr := st.RecordPublicationReceipt(ctx, wsPublished); rerr != nil || !created {
		t.Fatalf("expected published receipt with whitespace diff to insert, created=%v err=%v", created, rerr)
	}

	// Mismatched PatchSHA256 against non-empty stored diff fails with created=false.
	wrongPatch := base
	wrongPatch.PatchSHA256 = strings.Repeat("e", 64)
	assertRejected("patch_sha_mismatch", st, wrongPatch, security.ErrGateBlocked)

	// New pre-effect receipt with commit pins or PR coords rejected; mismatched pins on non-reconciliation rejected.
	preEffectPin := base
	preEffectPin.ExpectedCommitSHA = "1111111"
	assertRejected("new_pre_effect_with_pin", st, preEffectPin, security.ErrInvalidInput)

	newPinMismatch := base
	newPinMismatch.State = domain.PublicationStatePushed
	newPinMismatch.ExpectedCommitSHA = "1111111"
	newPinMismatch.CommitSHA = "2222222"
	assertRejected("new_commit_sha_mismatch", st, newPinMismatch, security.ErrGateBlocked)

	wrongDigest := base
	wrongDigest.IntentDigest = strings.Repeat("f", 64)
	assertRejected("wrong_intent_digest", st, wrongDigest, security.ErrInvalidInput)

	// 3. Insert base receipt and test duplicate pub.ID across distinct intents.
	if _, created, rerr := st.RecordPublicationReceipt(ctx, base); rerr != nil || !created {
		t.Fatalf("insert base failed: created=%v err=%v", created, rerr)
	}
	dupIDOtherIntent := makePub(base.ID, "run-rs-1", "oap/rs-other-branch", domain.PublicationStatePrepared)
	assertRejected("duplicate_pub_id_different_intent", st, dupIDOtherIntent, security.ErrInvalidInput)

	// Intent metadata conflict on existing intent_digest fails with created=false.
	metaConflict := base
	metaConflict.Title = "altered title"
	metaConflict.UpdatedAt = baseTime.Add(time.Minute)
	assertRejected("intent_metadata_conflict", st, metaConflict, security.ErrGateBlocked)

	// 4. Advance base -> pr_pending with full PR & commit coordinates, then exhaustively test
	// isIdenticalLocalReceiptReplay, PR coordinate conflicts, and PRDraft preservation.
	prRec := base
	prRec.State = domain.PublicationStatePRPending
	prRec.ExpectedCommitSHA = "aaaaaaa"
	prRec.CommitSHA = "aaaaaaa"
	prRec.CommitTimestamp = "2026-12-19T12:01:00Z"
	prRec.PRID = "PR_42"
	prRec.PRURL = "https://github.com/org/repo/pull/42"
	prRec.PRNumber = 42
	prRec.PRDraft = true
	prRec.Verified = true
	prRec.VerifyRunner = "direct"
	prRec.VerifyCommands = []string{"go test ./..."}
	prRec.VerifyEvidence = domain.VerifyEvidence{
		Runner:      "direct",
		BaseCommit:  "abc1234",
		PatchSHA256: patchSHA,
		Command:     "go test ./...",
		Verified:    true,
	}
	prRec.LastError = "transient"
	prRec.UpdatedAt = baseTime.Add(2 * time.Minute)
	storedPR, created, err := st.RecordPublicationReceipt(ctx, prRec)
	if err != nil || created {
		t.Fatalf("advance to pr_pending failed: created=%v err=%v", created, err)
	}
	if !storedPR.PRDraft || storedPR.PRNumber != 42 {
		t.Fatalf("unexpected stored pr_pending: %+v", storedPR)
	}

	// Exact identical local replay succeeds (created=false).
	if _, created, rerr := st.RecordPublicationReceipt(ctx, prRec); rerr != nil || created {
		t.Fatalf("exact identical replay failed: created=%v err=%v", created, rerr)
	}

	// Identical local replay omitting optional pins and PR fields (so !incomingHasPR ignores PRDraft=false) succeeds.
	omittedReplay := prRec
	omittedReplay.ExpectedCommitSHA = ""
	omittedReplay.CommitTimestamp = ""
	omittedReplay.PRID = ""
	omittedReplay.PRURL = ""
	omittedReplay.PRNumber = 0
	omittedReplay.PRDraft = false
	if _, created, rerr := st.RecordPublicationReceipt(ctx, omittedReplay); rerr != nil || created {
		t.Fatalf("omitted-optional identical replay failed: created=%v err=%v", created, rerr)
	}

	// Mutating any single field at equal UpdatedAt breaks isIdenticalLocalReceiptReplay and is rejected.
	replayDiffs := []struct {
		name string
		edit func(*domain.Publication)
	}{
		{"diff_origin_id", func(p *domain.Publication) { p.ID = "pub-other-host" }},
		{"diff_api_base", func(p *domain.Publication) { p.APIBaseURL = "https://ghe.example/api" }},
		{"diff_channel", func(p *domain.Publication) { p.Channel = "release" }},
		{"diff_repo", func(p *domain.Publication) { p.Repo = "org/other" }},
		{"diff_remote", func(p *domain.Publication) { p.Remote = "https://github.com/org/other.git" }},
		{"diff_expected_sha", func(p *domain.Publication) { p.ExpectedCommitSHA = "bbbbbbb" }},
		{"diff_commit_sha", func(p *domain.Publication) { p.CommitSHA = "bbbbbbb" }},
		{"diff_commit_ts", func(p *domain.Publication) { p.CommitTimestamp = "2026-12-19T12:02:00Z" }},
		{"diff_pr_id", func(p *domain.Publication) { p.PRID = "PR_99" }},
		{"diff_pr_url", func(p *domain.Publication) { p.PRURL = "https://github.com/org/repo/pull/99" }},
		{"diff_pr_number", func(p *domain.Publication) { p.PRNumber = 99 }},
		{"diff_pr_draft_with_prid", func(p *domain.Publication) { p.PRURL = ""; p.PRNumber = 0; p.PRDraft = false }},
		{"diff_pr_draft_with_prurl", func(p *domain.Publication) { p.PRID = ""; p.PRNumber = 0; p.PRDraft = false }},
		{"diff_pr_draft_with_prnum", func(p *domain.Publication) { p.PRID = ""; p.PRURL = ""; p.PRDraft = false }},
		{"diff_verified", func(p *domain.Publication) { p.Verified = false }},
		{"diff_verify_runner", func(p *domain.Publication) { p.VerifyRunner = "docker" }},
		{"diff_verify_cmds", func(p *domain.Publication) { p.VerifyCommands = []string{"go vet ./..."} }},
		{"diff_verify_evidence", func(p *domain.Publication) { p.VerifyEvidence.Verified = false }},
		{"diff_last_error", func(p *domain.Publication) { p.LastError = "different" }},
	}
	for _, tc := range replayDiffs {
		p := prRec
		tc.edit(&p)
		assertRejected("replay_"+tc.name, st, p, security.ErrGateBlocked)
	}

	// Stale UpdatedAt and illegal state regressions fail with created=false.
	stale := prRec
	stale.UpdatedAt = prRec.UpdatedAt.Add(-time.Second)
	assertRejected("stale_updated_at", st, stale, security.ErrGateBlocked)

	for _, badNext := range []domain.PublicationState{
		domain.PublicationStatePrepared,
		domain.PublicationStateReserved,
		domain.PublicationStatePushPending,
		domain.PublicationStatePushed,
		domain.PublicationStateFailed,
	} {
		reg := prRec
		reg.State = badNext
		reg.UpdatedAt = prRec.UpdatedAt.Add(time.Minute)
		assertRejected("regress_pr_pending_to_"+string(badNext), st, reg, security.ErrGateBlocked)
	}

	// Commit pins, CommitTimestamp, and PR coordinate conflicts on newer timestamp fail with created=false.
	conflictTS := prRec.UpdatedAt.Add(time.Minute)
	for _, tc := range []struct {
		name string
		edit func(*domain.Publication)
	}{
		{"expected_sha_conflict", func(p *domain.Publication) { p.ExpectedCommitSHA = "ccccccc" }},
		{"commit_sha_conflict", func(p *domain.Publication) { p.CommitSHA = "ccccccc" }},
		{"commit_ts_conflict", func(p *domain.Publication) { p.CommitTimestamp = "2026-12-19T12:59:00Z" }},
		{"pr_id_conflict", func(p *domain.Publication) { p.PRID = "PR_999" }},
		{"pr_url_conflict", func(p *domain.Publication) { p.PRURL = "https://github.com/org/repo/pull/999" }},
		{"pr_num_conflict", func(p *domain.Publication) { p.PRNumber = 999 }},
	} {
		p := prRec
		p.UpdatedAt = conflictTS
		tc.edit(&p)
		assertRejected("update_"+tc.name, st, p, security.ErrGateBlocked)
	}

	// Updating without PR fields preserves existing PRDraft=true; updating with any single PR field applies PRDraft.
	noPRUpd := prRec
	noPRUpd.PRID = ""
	noPRUpd.PRURL = ""
	noPRUpd.PRNumber = 0
	noPRUpd.PRDraft = false
	noPRUpd.UpdatedAt = baseTime.Add(3 * time.Minute)
	gotNoPR, created, err := st.RecordPublicationReceipt(ctx, noPRUpd)
	if err != nil || created || !gotNoPR.PRDraft || gotNoPR.PRID != "PR_42" || gotNoPR.PRURL != prRec.PRURL || gotNoPR.PRNumber != 42 {
		t.Fatalf("expected PR coords and PRDraft=true preserved when omitted, got %+v created=%v err=%v", gotNoPR, created, err)
	}

	onlyPRID := noPRUpd
	onlyPRID.PRID = "PR_42"
	onlyPRID.PRDraft = false
	onlyPRID.UpdatedAt = baseTime.Add(4 * time.Minute)
	gotPRID, _, err := st.RecordPublicationReceipt(ctx, onlyPRID)
	if err != nil || gotPRID.PRDraft {
		t.Fatalf("expected PRID-only update to set PRDraft=false, got draft=%v err=%v", gotPRID.PRDraft, err)
	}

	onlyPRURL := noPRUpd
	onlyPRURL.PRURL = prRec.PRURL
	onlyPRURL.PRDraft = true
	onlyPRURL.UpdatedAt = baseTime.Add(5 * time.Minute)
	gotPRURL, _, err := st.RecordPublicationReceipt(ctx, onlyPRURL)
	if err != nil || !gotPRURL.PRDraft {
		t.Fatalf("expected PRURL-only update to set PRDraft=true, got draft=%v err=%v", gotPRURL.PRDraft, err)
	}

	onlyPRNum := noPRUpd
	onlyPRNum.PRNumber = 42
	onlyPRNum.PRDraft = false
	onlyPRNum.UpdatedAt = baseTime.Add(6 * time.Minute)
	gotPRNum, _, err := st.RecordPublicationReceipt(ctx, onlyPRNum)
	if err != nil || gotPRNum.PRDraft {
		t.Fatalf("expected PRNumber-only update to set PRDraft=false, got draft=%v err=%v", gotPRNum.PRDraft, err)
	}

	// 5. Advance to Published and verify immutable published replay rules.
	pubFinal := prRec
	pubFinal.State = domain.PublicationStatePublished
	pubFinal.ExpectedCommitSHA = "" // existing ExpectedCommitSHA stays preserved
	pubFinal.UpdatedAt = baseTime.Add(7 * time.Minute)
	if _, created, rerr := st.RecordPublicationReceipt(ctx, pubFinal); rerr != nil || created {
		t.Fatalf("advance to published failed: created=%v err=%v", created, rerr)
	}

	// Idempotent replay against Published with omitted optional PRID/PRNumber/CommitTimestamp succeeds.
	pubReplay := pubFinal
	pubReplay.PRID = ""
	pubReplay.PRNumber = 0
	pubReplay.CommitTimestamp = ""
	if _, created, rerr := st.RecordPublicationReceipt(ctx, pubReplay); rerr != nil || created {
		t.Fatalf("idempotent published replay failed: created=%v err=%v", created, rerr)
	}

	// Published replay against wsPublished (where existing.ExpectedCommitSHA == "") with ExpectedCommitSHA == CommitSHA succeeds.
	wsReplay := wsPublished
	wsReplay.ExpectedCommitSHA = wsPublished.CommitSHA
	wsReplay.CommitTimestamp = "2026-12-19T12:10:00Z"
	if _, created, rerr := st.RecordPublicationReceipt(ctx, wsReplay); rerr != nil || created {
		t.Fatalf("expected published replay with ExpectedCommitSHA==CommitSHA to succeed, created=%v err=%v", created, rerr)
	}

	// Mutating any immutable field of Published fails with created=false.
	for _, tc := range []struct {
		name string
		edit func(*domain.Publication)
	}{
		{"state_change", func(p *domain.Publication) { p.State = domain.PublicationStateReconciliationRequired }},
		{"commit_sha", func(p *domain.Publication) { p.CommitSHA = "9999999" }},
		{"expected_sha", func(p *domain.Publication) { p.ExpectedCommitSHA = "9999999" }},
		{"commit_ts", func(p *domain.Publication) { p.CommitTimestamp = "2026-12-19T13:00:00Z" }},
		{"pr_id", func(p *domain.Publication) { p.PRID = "PR_other" }},
		{"pr_url", func(p *domain.Publication) { p.PRURL = "https://github.com/org/repo/pull/999" }},
		{"pr_number", func(p *domain.Publication) { p.PRNumber = 999 }},
	} {
		p := pubFinal
		p.UpdatedAt = baseTime.Add(8 * time.Minute)
		tc.edit(&p)
		assertRejected("immutable_published_"+tc.name, st, p, security.ErrGateBlocked)
	}

	// 6. Active local lock blocks non-identical update, while exact local replay (OriginPublicationID=="") succeeds.
	lockPub := makePub("pub-rs-lock", "run-rs-lock", "oap/rs-lock", domain.PublicationStatePrepared)
	lockPub.UpdatedAt = time.Now().UTC().Truncate(time.Second)
	lockPub.CreatedAt = lockPub.UpdatedAt
	locked, _, err := st.BeginPublicationAttempt(ctx, lockPub, "res-lock-1", "owner-live", 10*time.Minute, nil, lockPub.UpdatedAt)
	if err != nil {
		t.Fatalf("BeginPublicationAttempt failed: %v", err)
	}
	// Exact local replay matches existing.ID when OriginPublicationID == "".
	localReplay := lockPub
	localReplay.State = locked.State
	localReplay.UpdatedAt = locked.UpdatedAt
	if _, created, rerr := st.RecordPublicationReceipt(ctx, localReplay); rerr != nil || created {
		t.Fatalf("expected identical local replay with empty OriginPublicationID to pass even when locked, created=%v err=%v", created, rerr)
	}
	// Different host/update while locked fails with created=false.
	blockedByLock := localReplay
	blockedByLock.UpdatedAt = locked.UpdatedAt.Add(time.Second)
	blockedByLock.State = domain.PublicationStatePushPending
	assertRejected("blocked_by_active_lock", st, blockedByLock, security.ErrGateBlocked)

	// 7. Equal-timestamp strict-forward boundary: failed -> prepared rejected, failed -> published accepted.
	eqFailed := makePub("pub-rs-eq", "run-rs-eq", "oap/rs-eq", domain.PublicationStateFailed)
	if _, created, rerr := st.RecordPublicationReceipt(ctx, eqFailed); rerr != nil || !created {
		t.Fatalf("insert failed receipt failed: created=%v err=%v", created, rerr)
	}
	eqToPrepared := eqFailed
	eqToPrepared.State = domain.PublicationStatePrepared
	assertRejected("equal_ts_failed_to_prepared", st, eqToPrepared, security.ErrGateBlocked)

	// Pre-effect update carrying commit pin rejected.
	preEffectUpd := eqFailed
	preEffectUpd.State = domain.PublicationStatePrepared
	preEffectUpd.UpdatedAt = baseTime.Add(time.Second)
	preEffectUpd.CommitSHA = "1234567"
	assertRejected("update_pre_effect_with_commit_sha", st, preEffectUpd, security.ErrInvalidInput)

	// Equal-timestamp failed -> published is allowed (pub.State == Published strict forward).
	eqToPublished := eqFailed
	eqToPublished.State = domain.PublicationStatePublished
	eqToPublished.CommitSHA = "1234567"
	eqToPublished.PRURL = "https://github.com/org/repo/pull/88"
	if _, created, rerr := st.RecordPublicationReceipt(ctx, eqToPublished); rerr != nil || created {
		t.Fatalf("expected equal-timestamp failed -> published to succeed, created=%v err=%v", created, rerr)
	}

	// 8. Reserved publication with expired lock: conflicting channel rejected, failed releases reservation, published commits reservation.
	budget := &domain.PacingBudget{MaxPendingPerHuman: 10, MaxOutboundPerChannelHour: 50}
	expiredAt := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)

	res1 := makePub("pub-rs-res1", "run-rs-res1", "oap/rs-res1", domain.PublicationStatePrepared)
	res1.CreatedAt = expiredAt
	res1.UpdatedAt = expiredAt
	beg1, _, err := st.BeginPublicationAttempt(ctx, res1, "res-rs-1", "owner-old", time.Minute, budget, expiredAt)
	if err != nil {
		t.Fatalf("BeginPublicationAttempt res1 failed: %v", err)
	}
	badChan := res1
	badChan.State = domain.PublicationStateFailed
	badChan.Channel = "other-channel"
	badChan.UpdatedAt = beg1.UpdatedAt.Add(time.Minute)
	assertRejected("reserved_channel_conflict", st, badChan, security.ErrGateBlocked)

	failRes1 := res1
	failRes1.State = domain.PublicationStateFailed
	failRes1.UpdatedAt = beg1.UpdatedAt.Add(time.Minute)
	if _, created, rerr := st.RecordPublicationReceipt(ctx, failRes1); rerr != nil || created {
		t.Fatalf("reserved -> failed release failed: created=%v err=%v", created, rerr)
	}

	res2 := makePub("pub-rs-res2", "run-rs-res2", "oap/rs-res2", domain.PublicationStatePrepared)
	res2.CreatedAt = expiredAt
	res2.UpdatedAt = expiredAt
	beg2, _, err := st.BeginPublicationAttempt(ctx, res2, "res-rs-2", "owner-old", time.Minute, budget, expiredAt)
	if err != nil {
		t.Fatalf("BeginPublicationAttempt res2 failed: %v", err)
	}
	pubRes2 := res2
	pubRes2.State = domain.PublicationStatePublished
	pubRes2.CommitSHA = "7654321"
	pubRes2.PRURL = "https://github.com/org/repo/pull/91"
	pubRes2.UpdatedAt = beg2.UpdatedAt.Add(time.Minute)
	if _, created, rerr := st.RecordPublicationReceipt(ctx, pubRes2); rerr != nil || created {
		t.Fatalf("reserved -> published finalize failed: created=%v err=%v", created, rerr)
	}
}

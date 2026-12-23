package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func FuzzRecordPublicationReceipt(f *testing.F) {
	ctx := context.Background()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(f.TempDir(), backstop)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = st.Close() })

	baseTime := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	patch := []byte("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n")
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])

	if err := st.CreateRun(ctx, domain.Run{
		ID: "run-fuzz-rcpt", Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
		Repo: "org/repo", Harness: "exec", CreatedAt: baseTime, UpdatedAt: baseTime,
	}); err != nil {
		f.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-fuzz-rcpt", patch); err != nil {
		f.Fatal(err)
	}

	makeBase := func(id, head string, state domain.PublicationState) domain.Publication {
		p := domain.Publication{
			ID:              id,
			RunID:           "run-fuzz-rcpt",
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
			Title:           "fuzz receipt",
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
		sum := sha256.Sum256([]byte(intent.CanonicalString()))
		p.IntentDigest = hex.EncodeToString(sum[:])
		return p
	}

	immutablePub := makeBase("pub-fuzz-imm", "oap/fuzz-imm", domain.PublicationStatePublished)
	immutablePub.CommitSHA = "1111111"
	immutablePub.PRURL = "https://github.com/org/repo/pull/1"
	immutablePub.PRID = "PR_1"
	immutablePub.PRNumber = 1
	if _, _, err := st.RecordPublicationReceipt(ctx, immutablePub); err != nil {
		f.Fatalf("seed immutable receipt failed: %v", err)
	}

	initStates := []domain.PublicationState{
		domain.PublicationStatePrepared,
		domain.PublicationStateReserved,
		domain.PublicationStatePushPending,
		domain.PublicationStatePushed,
		domain.PublicationStatePRPending,
		domain.PublicationStateReconciliationRequired,
		domain.PublicationStateFailed,
	}
	nextStates := []domain.PublicationState{
		domain.PublicationStatePrepared,
		domain.PublicationStateReserved,
		domain.PublicationStatePushPending,
		domain.PublicationStatePushed,
		domain.PublicationStatePRPending,
		domain.PublicationStatePublished,
		domain.PublicationStateReconciliationRequired,
		domain.PublicationStateFailed,
		domain.PublicationState("invalid"),
	}

	// Seed corpus includes a valid mutable transition (prepared -> pushed),
	// a valid mutable promotion to published, a conflict, and adversarial inputs.
	f.Add(uint8(0), uint8(3), "1111111", "1111111", "", "", 0, false, int64(60), "")
	f.Add(uint8(0), uint8(5), "1111111", "1111111", "PR_1", "https://github.com/org/repo/pull/1", 1, true, int64(60), "ok")
	f.Add(uint8(4), uint8(5), "2222222", "1111111", "PR_2", "https://github.com/org/repo/pull/2", 2, false, int64(-10), "conflict")
	f.Add(uint8(5), uint8(6), "", "aaaaaaa", "", "https://user:pass@github.com/org/repo/pull/3", -1, false, int64(0), "ghp_"+strings.Repeat("a", 36))
	f.Add(uint8(6), uint8(8), "not-hex", "", "PR_x\x00", "javascript:alert(1)", 0, true, int64(1<<50), "")

	var seq atomic.Uint64
	f.Fuzz(func(t *testing.T, initIdx, nextIdx uint8, commitSHA, expectedSHA, prID, prURL string, prNum int, prDraft bool, deltaSec int64, lastErr string) {
		if len(commitSHA) > 128 || len(expectedSHA) > 128 || len(prID) > 128 || len(prURL) > 256 || len(lastErr) > 256 {
			return
		}
		// Allocate a fresh intent_digest and publication ID per invocation so mutable
		// transition tests never share state across inputs while avoiding per-call DB creation.
		idNum := seq.Add(1)
		seedMut := makeBase(
			fmt.Sprintf("pub-fuzz-%d", idNum),
			fmt.Sprintf("oap/fuzz-%d", idNum),
			initStates[int(initIdx)%len(initStates)],
		)
		switch seedMut.State {
		case domain.PublicationStatePushPending:
			seedMut.ExpectedCommitSHA = "1111111"
		case domain.PublicationStatePushed:
			seedMut.ExpectedCommitSHA = "1111111"
			seedMut.CommitSHA = "1111111"
		case domain.PublicationStatePRPending:
			seedMut.ExpectedCommitSHA = "1111111"
			seedMut.CommitSHA = "1111111"
			seedMut.PRID = "PR_1"
			seedMut.PRURL = "https://github.com/org/repo/pull/1"
			seedMut.PRNumber = 1
		case domain.PublicationStateReconciliationRequired:
			seedMut.ExpectedCommitSHA = "1111111"
			seedMut.CommitSHA = "2222222"
		case domain.PublicationStatePrepared, domain.PublicationStateReserved, domain.PublicationStateFailed, domain.PublicationStatePublished:
		}
		if _, created, err := st.RecordPublicationReceipt(ctx, seedMut); err != nil || !created {
			t.Fatalf("seed mutable receipt (%s) failed: created=%v err=%v", seedMut.State, created, err)
		}

		stVal := nextStates[int(nextIdx)%len(nextStates)]
		if deltaSec > 1e9 {
			deltaSec = 1e9
		} else if deltaSec < -1e9 {
			deltaSec = -1e9
		}
		updAt := baseTime.Add(time.Duration(deltaSec) * time.Second)

		// 1. Probe mutable intent transition: must never panic, never report created=true
		// on update or error, and never leak host-local ReservationID or RecordsDir.
		cand := seedMut
		cand.State = stVal
		cand.CommitSHA = commitSHA
		cand.ExpectedCommitSHA = expectedSHA
		cand.PRID = prID
		cand.PRURL = prURL
		cand.PRNumber = prNum
		cand.PRDraft = prDraft
		cand.LastError = lastErr
		cand.ReservationID = "host-res-should-strip"
		cand.RecordsDir = "/host/records-should-strip"
		cand.UpdatedAt = updAt
		got, created, rerr := st.RecordPublicationReceipt(ctx, cand)
		if created {
			t.Fatalf("existing mutable receipt update must report created=false (err=%v)", rerr)
		}
		if rerr == nil && (got.ReservationID != "" || got.RecordsDir != "") {
			t.Fatalf("returned receipt leaked host-local fields: res=%q dir=%q", got.ReservationID, got.RecordsDir)
		}

		// 2. Probe immutable Published intent: terminal CommitSHA/PR coordinates must never mutate.
		imm := immutablePub
		imm.State = stVal
		imm.CommitSHA = commitSHA
		imm.ExpectedCommitSHA = expectedSHA
		imm.PRID = prID
		imm.PRURL = prURL
		imm.PRNumber = prNum
		imm.PRDraft = prDraft
		imm.LastError = lastErr
		imm.UpdatedAt = updAt
		gotImm, createdImm, immErr := st.RecordPublicationReceipt(ctx, imm)
		if createdImm {
			t.Fatalf("immutable published receipt must report created=false (err=%v)", immErr)
		}
		if immErr == nil {
			if gotImm.State != domain.PublicationStatePublished ||
				gotImm.CommitSHA != immutablePub.CommitSHA ||
				gotImm.PRURL != immutablePub.PRURL ||
				gotImm.PRID != immutablePub.PRID ||
				gotImm.PRNumber != immutablePub.PRNumber {
				t.Fatalf("immutable published receipt was mutated: got %+v", gotImm)
			}
		}
	})
}

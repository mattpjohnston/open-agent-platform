package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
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

	// Seed one immutable terminal Published receipt and one mutable receipt.
	immutablePub := makeBase("pub-fuzz-imm", "oap/fuzz-imm", domain.PublicationStatePublished)
	immutablePub.CommitSHA = "1111111"
	immutablePub.PRURL = "https://github.com/org/repo/pull/1"
	immutablePub.PRID = "PR_1"
	immutablePub.PRNumber = 1
	if _, _, err := st.RecordPublicationReceipt(ctx, immutablePub); err != nil {
		f.Fatalf("seed immutable receipt failed: %v", err)
	}

	mutablePub := makeBase("pub-fuzz-mut", "oap/fuzz-mut", domain.PublicationStatePrepared)
	if _, _, err := st.RecordPublicationReceipt(ctx, mutablePub); err != nil {
		f.Fatalf("seed mutable receipt failed: %v", err)
	}

	states := []domain.PublicationState{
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

	f.Add(uint8(0), "1111111", "1111111", "PR_1", "https://github.com/org/repo/pull/1", 1, true, int64(60), "last err")
	f.Add(uint8(5), "2222222", "1111111", "PR_2", "https://github.com/org/repo/pull/2", 2, false, int64(-10), "conflict")
	f.Add(uint8(6), "", "aaaaaaa", "", "https://user:pass@github.com/org/repo/pull/3", -1, false, int64(0), "ghp_"+strings.Repeat("a", 36))
	f.Add(uint8(8), "not-hex", "", "PR_x\x00", "javascript:alert(1)", 0, true, int64(1<<50), "")

	f.Fuzz(func(t *testing.T, stateIdx uint8, commitSHA, expectedSHA, prID, prURL string, prNum int, prDraft bool, deltaSec int64, lastErr string) {
		if len(commitSHA) > 128 || len(expectedSHA) > 128 || len(prID) > 128 || len(prURL) > 256 || len(lastErr) > 256 {
			return
		}
		stVal := states[int(stateIdx)%len(states)]
		// Clamp deltaSec so time.Add avoids absurd wall-clock values while still exercising negative/zero/positive deltas.
		if deltaSec > 1e9 {
			deltaSec = 1e9
		} else if deltaSec < -1e9 {
			deltaSec = -1e9
		}
		updAt := baseTime.Add(time.Duration(deltaSec) * time.Second)

		// 1. Probe mutable intent: must never panic, never return created=true on error,
		// and never echo host-local ReservationID or RecordsDir.
		cand := mutablePub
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
		if rerr != nil {
			if created {
				t.Fatalf("mutable receipt returned created=true on error: %v", rerr)
			}
		} else {
			if got.ReservationID != "" || got.RecordsDir != "" {
				t.Fatalf("returned receipt leaked host-local fields: res=%q dir=%q", got.ReservationID, got.RecordsDir)
			}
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
		if immErr != nil {
			if createdImm {
				t.Fatalf("immutable receipt returned created=true on error: %v", immErr)
			}
		} else {
			if createdImm {
				t.Fatal("immutable published receipt must never report created=true")
			}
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

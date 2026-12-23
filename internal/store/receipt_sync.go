package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// RecordPublicationReceipt ingests a credential-free cross-host publication lifecycle receipt
// keyed by intent_digest inside one IMMEDIATE transaction. It validates run diff binding
// atomically against concurrent pruning, refuses to clobber an active local publication lock,
// preserves existing host-local lock/reservation/records_dir metadata in SQLite while omitting
// them from the returned receipt, enforces immutable published receipts and monotonic
// updated_at timestamps, and applies SecretBackstop checks.
func (s *SQLiteStore) RecordPublicationReceipt(ctx context.Context, pub domain.Publication) (domain.Publication, bool, error) {
	if s == nil || s.db == nil {
		return domain.Publication{}, false, security.InvalidInputError("store is not initialized")
	}
	pub.ReservationID = ""
	pub.RecordsDir = ""
	if err := pub.Validate(); err != nil {
		return domain.Publication{}, false, security.InvalidInputError("invalid publication record")
	}
	if (pub.State == domain.PublicationStatePushed || pub.State == domain.PublicationStatePRPending) &&
		strings.TrimSpace(pub.CommitSHA) == "" {
		return domain.Publication{}, false, security.InvalidInputError("pushed or pr_pending publication receipt must record commit_sha")
	}
	if !isRepresentableUnixNano(pub.CreatedAt) || !isRepresentableUnixNano(pub.UpdatedAt) {
		return domain.Publication{}, false, security.InvalidInputError("publication timestamp out of representable range")
	}
	if pub.UpdatedAt.Before(pub.CreatedAt) {
		return domain.Publication{}, false, security.InvalidInputError("publication updated_at must not precede created_at")
	}
	incomingID := pub.ID
	if err := s.checkPublicationSecrets(pub); err != nil {
		return domain.Publication{}, false, err
	}
	verifyCmdsJSON, evJSON, err := s.encodePublicationJSON(pub)
	if err != nil {
		return domain.Publication{}, false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin publication receipt write")
	}
	defer func() { _ = tx.Rollback() }()

	const sel = `SELECT ` + publicationSelectColumns + `, lock_owner, lock_expires_at_ns FROM publications WHERE intent_digest=?`
	existing, lockOwner, lockExpNs, scanErr := scanPublicationWithLock(tx.QueryRowContext(ctx, sel, pub.IntentDigest))
	if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect existing publication")
	}

	// Atomically verify run diff binding inside this IMMEDIATE transaction so concurrent
	// retention pruning cannot race between validation and insert/update. Terminal published
	// receipts may still be recorded after server diff pruning because they require no diff
	// for further execution or pruning protection.
	var storedPatch []byte
	diffErr := tx.QueryRowContext(ctx, `SELECT patch FROM diffs WHERE run_id=?`, pub.RunID).Scan(&storedPatch)
	if diffErr != nil && !errors.Is(diffErr, sql.ErrNoRows) {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot verify stored run diff for publication receipt")
	}
	if diffErr == nil && len(bytes.TrimSpace(storedPatch)) > 0 {
		sum := sha256.Sum256(storedPatch)
		if hex.EncodeToString(sum[:]) != pub.PatchSHA256 {
			return domain.Publication{}, false, security.GateBlockedError("publication patch digest does not match run diff")
		}
	} else if scanErr != nil && pub.State != domain.PublicationStatePublished {
		return domain.Publication{}, false, security.GateBlockedError("run has no verified diff for new publication receipt")
	}

	if scanErr == nil {
		if existing.RunID != pub.RunID ||
			existing.Mode != pub.Mode ||
			existing.GateKind != pub.GateKind ||
			existing.PolicyDigest != pub.PolicyDigest ||
			existing.CanonicalTarget != pub.CanonicalTarget ||
			existing.Publisher != pub.Publisher ||
			existing.HeadBranch != pub.HeadBranch ||
			existing.BaseBranch != pub.BaseBranch ||
			existing.BaseCommit != pub.BaseCommit ||
			existing.PatchSHA256 != pub.PatchSHA256 ||
			existing.Title != pub.Title ||
			existing.Body != pub.Body ||
			existing.Draft != pub.Draft {
			return domain.Publication{}, false, security.GateBlockedError("publication receipt conflicts with existing intent metadata")
		}
		if existing.State == domain.PublicationStatePublished {
			if pub.State == domain.PublicationStatePublished &&
				pub.CommitSHA == existing.CommitSHA &&
				(strings.TrimSpace(pub.PRURL) == "" || pub.PRURL == existing.PRURL) &&
				(strings.TrimSpace(pub.PRID) == "" || pub.PRID == existing.PRID) &&
				(pub.PRNumber == 0 || pub.PRNumber == existing.PRNumber) &&
				(pub.ExpectedCommitSHA == "" || pub.ExpectedCommitSHA == existing.ExpectedCommitSHA || (existing.ExpectedCommitSHA == "" && pub.ExpectedCommitSHA == existing.CommitSHA)) &&
				(pub.CommitTimestamp == "" || existing.CommitTimestamp == "" || pub.CommitTimestamp == existing.CommitTimestamp) {
				if secErr := s.checkPublicationSecrets(existing); secErr != nil {
					return domain.Publication{}, false, secErr
				}
				if cerr := tx.Commit(); cerr != nil {
					return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit idempotent publication receipt")
				}
				existing.ReservationID = ""
				existing.RecordsDir = ""
				return existing, false, nil
			}
			return domain.Publication{}, false, security.GateBlockedError("published publication receipt is immutable")
		}
		if !isExternalEffectPublicationState(existing.State) &&
			(strings.TrimSpace(existing.ExpectedCommitSHA) != "" || strings.TrimSpace(existing.CommitSHA) != "" || hasPublicationPRCoords(existing)) {
			return domain.Publication{}, false, security.InvalidInputError("pre-effect publication record must not carry commit pins or PR receipt")
		}
		if isIdenticalLocalReceiptReplay(existing, pub, incomingID) {
			if secErr := s.checkPublicationSecrets(existing); secErr != nil {
				return domain.Publication{}, false, secErr
			}
			if cerr := tx.Commit(); cerr != nil {
				return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit idempotent local publication receipt")
			}
			existing.ReservationID = ""
			existing.RecordsDir = ""
			return existing, false, nil
		}
		localNow := time.Now().UTC()
		if lockOwner != "" && lockExpNs > localNow.UnixNano() {
			return domain.Publication{}, false, security.GateBlockedError("publication is currently locked by another active publish attempt")
		}
		if pub.UpdatedAt.Before(existing.UpdatedAt) {
			return domain.Publication{}, false, security.GateBlockedError("stale publication receipt update rejected")
		}
		if !canAdvanceReceiptState(existing.State, pub.State) {
			return domain.Publication{}, false, security.GateBlockedError("cannot regress publication receipt state")
		}
		if pub.UpdatedAt.Equal(existing.UpdatedAt) {
			strictForward := (publicationReceiptRank(existing.State) > 0 && publicationReceiptRank(pub.State) > publicationReceiptRank(existing.State)) ||
				pub.State == domain.PublicationStatePublished
			if !strictForward {
				return domain.Publication{}, false, security.GateBlockedError("stale or conflicting equal-timestamp publication receipt rejected")
			}
		}
		if !isExternalEffectPublicationState(pub.State) &&
			pub.State != domain.PublicationStatePublished &&
			(strings.TrimSpace(pub.ExpectedCommitSHA) != "" || strings.TrimSpace(pub.CommitSHA) != "" || hasPublicationPRCoords(pub)) {
			return domain.Publication{}, false, security.InvalidInputError("pre-effect publication receipt must not carry commit pins or PR receipt")
		}
		if existing.ExpectedCommitSHA != "" {
			if pub.ExpectedCommitSHA == "" {
				pub.ExpectedCommitSHA = existing.ExpectedCommitSHA
			} else if pub.ExpectedCommitSHA != existing.ExpectedCommitSHA {
				return domain.Publication{}, false, security.GateBlockedError("publication receipt conflicts with existing expected_commit_sha")
			}
		}
		if existing.CommitSHA != "" {
			if pub.CommitSHA == "" {
				pub.CommitSHA = existing.CommitSHA
			} else if pub.CommitSHA != existing.CommitSHA {
				// Allow replacing an observed mismatched CommitSHA in reconciliation_required
				// strictly with the pinned ExpectedCommitSHA when staying in reconciliation_required
				// (e.g. verification failed after confirming remoteSHA == expectedSHA) or advancing
				// to pushed, pr_pending, or published (never push_pending).
				validRecoveryDest := pub.State == domain.PublicationStateReconciliationRequired ||
					pub.State == domain.PublicationStatePushed ||
					pub.State == domain.PublicationStatePRPending ||
					pub.State == domain.PublicationStatePublished
				recoveringMismatch := existing.State == domain.PublicationStateReconciliationRequired &&
					validRecoveryDest &&
					existing.ExpectedCommitSHA != "" &&
					existing.CommitSHA != existing.ExpectedCommitSHA &&
					pub.CommitSHA == existing.ExpectedCommitSHA
				if !recoveringMismatch {
					return domain.Publication{}, false, security.GateBlockedError("publication receipt conflicts with existing commit_sha")
				}
			}
		}
		if existing.CommitTimestamp != "" {
			hasPinnedCommit := isExternalEffectPublicationState(existing.State) || existing.ExpectedCommitSHA != "" || existing.CommitSHA != ""
			if hasPinnedCommit {
				if pub.CommitTimestamp == "" {
					pub.CommitTimestamp = existing.CommitTimestamp
				} else if pub.CommitTimestamp != existing.CommitTimestamp {
					return domain.Publication{}, false, security.GateBlockedError("publication receipt conflicts with existing commit_timestamp")
				}
			}
		}
		if pub.State != domain.PublicationStateReconciliationRequired &&
			pub.ExpectedCommitSHA != "" && pub.CommitSHA != "" && pub.ExpectedCommitSHA != pub.CommitSHA {
			return domain.Publication{}, false, security.GateBlockedError("publication receipt commit_sha does not match expected_commit_sha")
		}
		incomingHasPR := strings.TrimSpace(pub.PRID) != "" || strings.TrimSpace(pub.PRURL) != "" || pub.PRNumber != 0
		if existing.PRID != "" {
			if strings.TrimSpace(pub.PRID) == "" {
				pub.PRID = existing.PRID
			} else if pub.PRID != existing.PRID {
				return domain.Publication{}, false, security.GateBlockedError("publication receipt conflicts with existing pr_id")
			}
		}
		if existing.PRURL != "" {
			if strings.TrimSpace(pub.PRURL) == "" {
				pub.PRURL = existing.PRURL
			} else if pub.PRURL != existing.PRURL {
				return domain.Publication{}, false, security.GateBlockedError("publication receipt conflicts with existing pr_url")
			}
		}
		if existing.PRNumber != 0 {
			if pub.PRNumber == 0 {
				pub.PRNumber = existing.PRNumber
			} else if pub.PRNumber != existing.PRNumber {
				return domain.Publication{}, false, security.GateBlockedError("publication receipt conflicts with existing pr_number")
			}
		}
		if !incomingHasPR && (existing.PRID != "" || existing.PRURL != "" || existing.PRNumber != 0) {
			pub.PRDraft = existing.PRDraft
		}
		if existing.ReservationID != "" && pub.Channel != existing.Channel {
			return domain.Publication{}, false, security.GateBlockedError("publication receipt conflicts with existing reserved channel")
		}
		releaseRes := pub.State == domain.PublicationStateFailed && existing.ReservationID != "" && !isExternalEffectPublicationState(existing.State)
		if releaseRes {
			if rerr := releaseReservationTx(ctx, tx, existing.ReservationID, localNow); rerr != nil {
				return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release failed publication reservation")
			}
		}
		if pub.State == domain.PublicationStatePublished && existing.ReservationID != "" {
			if ferr := finalizeReservationCommittedTx(ctx, tx, existing.ReservationID, localNow); ferr != nil {
				if errors.Is(ferr, security.ErrGateBlocked) {
					return domain.Publication{}, false, ferr
				}
				return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize published reservation")
			}
		}
		persistedResID := existing.ReservationID
		if releaseRes {
			persistedResID = ""
		}
		pub.ID = existing.ID
		pub.OriginPublicationID = incomingID
		pub.CreatedAt = existing.CreatedAt
		pub.ReservationID = ""
		pub.RecordsDir = ""
		// Any lock still present at this point is already expired; clear ownership so a
		// former owner cannot renew an expired lock and overwrite this newer receipt.
		// Digest-bound intent columns are intentionally excluded from UPDATE.
		const upd = `
UPDATE publications
SET origin_publication_id=?, state=?, api_base_url=?, channel=?, repo=?, remote=?, reservation_id=?,
    expected_commit_sha=?, commit_sha=?, commit_timestamp=?,
    pr_id=?, pr_number=?, pr_url=?, pr_draft=?,
    verified=?, verify_commands_json=?, verify_runner=?, verify_evidence_json=?, last_error=?,
    lock_owner='', lock_expires_at_ns=0, updated_at_ns=?
WHERE intent_digest=?`
		if _, uerr := tx.ExecContext(ctx, upd,
			pub.OriginPublicationID, string(pub.State), pub.APIBaseURL, pub.Channel, pub.Repo, pub.Remote, persistedResID,
			pub.ExpectedCommitSHA, pub.CommitSHA, pub.CommitTimestamp,
			pub.PRID, pub.PRNumber, pub.PRURL, boolToInt(pub.PRDraft),
			boolToInt(pub.Verified), verifyCmdsJSON, pub.VerifyRunner, evJSON, pub.LastError,
			pub.UpdatedAt.UTC().UnixNano(), pub.IntentDigest,
		); uerr != nil {
			return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update publication receipt")
		}
		if cerr := tx.Commit(); cerr != nil {
			return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit publication receipt update")
		}
		return pub, false, nil
	}

	if !isExternalEffectPublicationState(pub.State) &&
		pub.State != domain.PublicationStatePublished &&
		(strings.TrimSpace(pub.ExpectedCommitSHA) != "" || strings.TrimSpace(pub.CommitSHA) != "" || hasPublicationPRCoords(pub)) {
		return domain.Publication{}, false, security.InvalidInputError("pre-effect publication receipt must not carry commit pins or PR receipt")
	}
	if pub.State != domain.PublicationStateReconciliationRequired &&
		pub.ExpectedCommitSHA != "" && pub.CommitSHA != "" && pub.ExpectedCommitSHA != pub.CommitSHA {
		return domain.Publication{}, false, security.GateBlockedError("publication receipt commit_sha does not match expected_commit_sha")
	}

	intent := domain.PublishIntent{
		RunID:           pub.RunID,
		Action:          domain.GateActionPublish,
		GateKind:        pub.GateKind,
		PatchSHA256:     pub.PatchSHA256,
		BaseCommit:      pub.BaseCommit,
		Publisher:       pub.Publisher,
		CanonicalTarget: pub.CanonicalTarget,
		HeadBranch:      pub.HeadBranch,
		BaseBranch:      pub.BaseBranch,
		Title:           pub.Title,
		Body:            pub.Body,
		Draft:           pub.Draft,
		PolicyDigest:    pub.PolicyDigest,
	}
	if ierr := intent.Validate(); ierr != nil {
		return domain.Publication{}, false, security.InvalidInputError("publication receipt intent metadata is invalid")
	}
	intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
	if hex.EncodeToString(intentSum[:]) != pub.IntentDigest {
		return domain.Publication{}, false, security.InvalidInputError("publication receipt intent_digest does not match canonical intent metadata")
	}

	var existingIntentForID string
	idErr := tx.QueryRowContext(ctx, `SELECT intent_digest FROM publications WHERE id=?`, pub.ID).Scan(&existingIntentForID)
	if idErr == nil && existingIntentForID != pub.IntentDigest {
		return domain.Publication{}, false, security.InvalidInputError("publication id already exists for another intent")
	}
	if idErr != nil && !errors.Is(idErr, sql.ErrNoRows) {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect publication id uniqueness")
	}

	pub.OriginPublicationID = incomingID
	const ins = `
INSERT INTO publications (
	id, origin_publication_id, run_id, intent_digest, state, mode, gate_kind, policy_digest, canonical_target,
	publisher, api_base_url, records_dir, channel, repo, remote, head_branch, base_branch, base_commit, patch_sha256,
	expected_commit_sha, commit_sha, commit_timestamp, title, body, draft, reservation_id,
	pr_id, pr_number, pr_url, pr_draft, verified, verify_commands_json, verify_runner,
	verify_evidence_json, last_error, lock_owner, lock_expires_at_ns, created_at_ns, updated_at_ns
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, ?, ?)`
	if _, ierr := tx.ExecContext(ctx, ins,
		pub.ID, pub.OriginPublicationID, pub.RunID, pub.IntentDigest, string(pub.State), string(pub.Mode),
		string(pub.GateKind), pub.PolicyDigest, pub.CanonicalTarget,
		pub.Publisher, pub.APIBaseURL, pub.Channel, pub.Repo, pub.Remote,
		pub.HeadBranch, pub.BaseBranch, pub.BaseCommit, pub.PatchSHA256,
		pub.ExpectedCommitSHA, pub.CommitSHA, pub.CommitTimestamp,
		pub.Title, pub.Body, boolToInt(pub.Draft),
		pub.PRID, pub.PRNumber, pub.PRURL, boolToInt(pub.PRDraft),
		boolToInt(pub.Verified), verifyCmdsJSON, pub.VerifyRunner, evJSON, pub.LastError,
		pub.CreatedAt.UTC().UnixNano(), pub.UpdatedAt.UTC().UnixNano(),
	); ierr != nil {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert publication receipt")
	}

	if cerr := tx.Commit(); cerr != nil {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit publication receipt insert")
	}
	return pub, true, nil
}

func isIdenticalLocalReceiptReplay(existing, pub domain.Publication, incomingID string) bool {
	sameOrigin := (existing.OriginPublicationID == "" && incomingID == existing.ID) ||
		(existing.OriginPublicationID != "" && incomingID == existing.OriginPublicationID)
	incomingHasPR := strings.TrimSpace(pub.PRID) != "" || strings.TrimSpace(pub.PRURL) != "" || pub.PRNumber != 0
	sameCommitPins := (pub.ExpectedCommitSHA == "" || pub.ExpectedCommitSHA == existing.ExpectedCommitSHA) &&
		(pub.CommitSHA == "" || pub.CommitSHA == existing.CommitSHA) &&
		(pub.CommitTimestamp == "" || pub.CommitTimestamp == existing.CommitTimestamp)
	samePR := (strings.TrimSpace(pub.PRID) == "" || pub.PRID == existing.PRID) &&
		(strings.TrimSpace(pub.PRURL) == "" || pub.PRURL == existing.PRURL) &&
		(pub.PRNumber == 0 || pub.PRNumber == existing.PRNumber) &&
		(!incomingHasPR || pub.PRDraft == existing.PRDraft)
	return sameOrigin &&
		pub.State == existing.State &&
		pub.UpdatedAt.Equal(existing.UpdatedAt) &&
		pub.APIBaseURL == existing.APIBaseURL &&
		pub.Channel == existing.Channel &&
		pub.Repo == existing.Repo &&
		pub.Remote == existing.Remote &&
		sameCommitPins &&
		samePR &&
		pub.Verified == existing.Verified &&
		pub.VerifyRunner == existing.VerifyRunner &&
		pub.VerifyEvidence == existing.VerifyEvidence &&
		slices.Equal(pub.VerifyCommands, existing.VerifyCommands) &&
		pub.LastError == existing.LastError
}

func isRepresentableUnixNano(t time.Time) bool {
	if t.IsZero() {
		return false
	}
	utc := t.UTC()
	minT := time.Unix(0, math.MinInt64).UTC()
	maxT := time.Unix(0, math.MaxInt64).UTC()
	return !utc.Before(minT) && !utc.After(maxT)
}

func canAdvanceReceiptState(cur, next domain.PublicationState) bool {
	if cur == next {
		return cur != domain.PublicationStatePublished
	}
	if cur == domain.PublicationStatePublished {
		return false
	}
	if next == domain.PublicationStateReconciliationRequired || next == domain.PublicationStatePublished {
		return true
	}
	if cur == domain.PublicationStateReconciliationRequired {
		return next == domain.PublicationStatePushPending ||
			next == domain.PublicationStatePushed ||
			next == domain.PublicationStatePRPending
	}
	if cur == domain.PublicationStateFailed {
		return true
	}
	if next == domain.PublicationStateFailed {
		return !isExternalEffectPublicationState(cur)
	}
	return publicationReceiptRank(next) > publicationReceiptRank(cur)
}

func publicationReceiptRank(s domain.PublicationState) int {
	switch s {
	case domain.PublicationStatePrepared:
		return 1
	case domain.PublicationStateReserved:
		return 2
	case domain.PublicationStatePushPending:
		return 3
	case domain.PublicationStatePushed:
		return 4
	case domain.PublicationStatePRPending:
		return 5
	case domain.PublicationStatePublished:
		return 6
	case domain.PublicationStateReconciliationRequired, domain.PublicationStateFailed:
		return 0
	default:
		return 0
	}
}

func isExternalEffectPublicationState(s domain.PublicationState) bool {
	return s == domain.PublicationStatePushPending ||
		s == domain.PublicationStatePushed ||
		s == domain.PublicationStatePRPending ||
		s == domain.PublicationStateReconciliationRequired
}

func hasPublicationPRCoords(pub domain.Publication) bool {
	return strings.TrimSpace(pub.PRID) != "" || strings.TrimSpace(pub.PRURL) != "" || pub.PRNumber != 0
}

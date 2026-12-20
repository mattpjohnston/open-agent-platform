package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	publishReservationReserved  = "reserved"
	publishReservationCommitted = "committed"
	publishReservationReleased  = "released"
)

// CreateGateIfCapacity atomically deduplicates pending intent-bound gates and enforces
// Chore Mode PacingBudget limits inside a single SQLite IMMEDIATE write transaction.
// Craft Mode retains zero pacing caps per platform invariant.
func (s *SQLiteStore) CreateGateIfCapacity(
	ctx context.Context,
	g domain.Gate,
	mode domain.RunMode,
	budget *domain.PacingBudget,
	now time.Time,
	exclude *GateReservationExclusion,
) (domain.Gate, error) {
	if s == nil || s.db == nil {
		return domain.Gate{}, security.InvalidInputError("store is not initialized")
	}
	if mode != "" && !mode.Valid() {
		return domain.Gate{}, security.InvalidInputError("invalid run mode for gate enqueue")
	}
	if budget != nil {
		if err := budget.Validate(); err != nil {
			return domain.Gate{}, security.InvalidInputError("invalid pacing_budget configuration")
		}
	}
	if err := g.Validate(); err != nil {
		return domain.Gate{}, security.InvalidInputError("invalid gate record")
	}
	var excludeResID, excludeIntentDigest string
	if exclude != nil {
		excludeResID = strings.TrimSpace(exclude.ReservationID)
		excludeIntentDigest = strings.TrimSpace(exclude.IntentDigest)
		if excludeResID != "" {
			if _, err := domain.NewRunID(excludeResID); err != nil {
				return domain.Gate{}, security.InvalidInputError("invalid excluded publish reservation id")
			}
		}
		if excludeIntentDigest != "" && !domain.IsHexSHA256(excludeIntentDigest) {
			return domain.Gate{}, security.InvalidInputError("invalid excluded publish intent digest")
		}
		if _, serr := s.checkFieldsAndMapSecrets([]string{excludeResID, excludeIntentDigest}, nil); serr != nil {
			return domain.Gate{}, serr
		}
	}
	if _, serr := s.checkGateSecrets(g); serr != nil {
		return domain.Gate{}, serr
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var metaJSON string
	if len(g.Metadata) > 0 {
		raw, err := json.Marshal(g.Metadata)
		if err != nil {
			return domain.Gate{}, security.InvalidInputError("cannot encode gate metadata")
		}
		metaJSON = string(raw)
	}

	wantAction := strings.TrimSpace(g.Metadata["action"])
	wantDigest := strings.TrimSpace(g.Metadata["intent_digest"])
	wantPatchSHA := strings.TrimSpace(g.Metadata["patch_sha256"])

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.Gate{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin gate admission transaction")
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	// For publish-intent approval gates, atomically revalidate that the run's stored diff still
	// exists and matches patch_sha256 inside this IMMEDIATE transaction (closing any prune race).
	if wantAction == string(domain.GateActionPublish) && wantPatchSHA != "" {
		if derr := verifyStoredDiffMatchesTx(ctx, tx, g.RunID, wantPatchSHA); derr != nil {
			return domain.Gate{}, derr
		}
	}

	// Idempotently reuse an existing pending gate for the exact same (run, kind, action, intent_digest).
	if wantAction != "" && wantDigest != "" {
		existing, ok, derr := findPendingGateByIntentTx(ctx, tx, g.RunID, g.Kind, wantAction, wantDigest)
		if derr != nil {
			return domain.Gate{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect existing pending gates")
		}
		if ok {
			if _, serr := s.checkGateSecrets(existing); serr != nil {
				return domain.Gate{}, serr
			}
			return existing, nil
		}
	}

	if mode == domain.RunModeChore && budget != nil {
		if budget.MaxPendingPerHuman > 0 {
			pending, perr := countPendingGatesTx(ctx, tx, strings.TrimSpace(g.Assignee))
			if perr != nil {
				return domain.Gate{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count pending gates")
			}
			if pending >= budget.MaxPendingPerHuman {
				return domain.Gate{}, security.GateBlockedError("pending human gates reached pacing_budget limit")
			}
		}
		if budget.MaxOutboundPerChannelHour > 0 {
			ch := strings.TrimSpace(g.Channel)
			if ch == "" {
				ch = "default"
			}
			var (
				count int
				oerr  error
			)
			since := now.UTC().Add(-time.Hour)
			if excludeResID != "" && excludeIntentDigest != "" && wantAction == string(domain.GateActionPublish) {
				count, oerr = countOutboundAndReservedExcludingTx(ctx, tx, ch, since, g.RunID, excludeResID, excludeIntentDigest)
			} else {
				count, oerr = countOutboundAndReservedSinceTx(ctx, tx, ch, since)
			}
			if oerr != nil {
				return domain.Gate{}, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count outbound events")
			}
			if count >= budget.MaxOutboundPerChannelHour {
				return domain.Gate{}, security.GateBlockedError("hourly outbound channel rate reached pacing_budget limit")
			}
		}
	}

	var resolvedNs int64
	if !g.ResolvedAt.IsZero() {
		resolvedNs = g.ResolvedAt.UTC().UnixNano()
	}
	const q = `
INSERT INTO gates (id, run_id, kind, decision, assignee, channel, reason, resolution_note, metadata_json, created_at_ns, resolved_at_ns, resolved_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := tx.ExecContext(ctx, q,
		g.ID,
		g.RunID,
		string(g.Kind),
		string(g.Decision),
		g.Assignee,
		g.Channel,
		g.Reason,
		g.ResolutionNote,
		metaJSON,
		g.CreatedAt.UTC().UnixNano(),
		resolvedNs,
		g.ResolvedBy,
	); err != nil {
		return domain.Gate{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist gate record")
	}

	if err := tx.Commit(); err != nil {
		return domain.Gate{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit gate admission")
	}
	tx = nil
	return g, nil
}

// ReservePublish atomically checks Chore hourly outbound pacing (committed events plus
// active in-flight reservations) and reserves a publish slot inside one IMMEDIATE write
// transaction. Craft Mode reserves without pacing limits.
func (s *SQLiteStore) ReservePublish(
	ctx context.Context,
	reservationID, runID, channel, intentDigest string,
	mode domain.RunMode,
	budget *domain.PacingBudget,
	now time.Time,
) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewRunID(reservationID); err != nil {
		return security.InvalidInputError("invalid publish reservation id")
	}
	if err := validateRunID(runID); err != nil {
		return err
	}
	if !mode.Valid() {
		return security.InvalidInputError("invalid run mode for publish reservation")
	}
	if budget != nil {
		if err := budget.Validate(); err != nil {
			return security.InvalidInputError("invalid pacing_budget configuration")
		}
	}
	channel = strings.TrimSpace(channel)
	if channel == "" {
		channel = "default"
	}
	intentDigest = strings.TrimSpace(intentDigest)
	if intentDigest != "" && !domain.IsHexSHA256(intentDigest) {
		return security.InvalidInputError("invalid publish intent digest")
	}
	if _, serr := s.checkFieldsAndMapSecrets([]string{reservationID, runID, channel, intentDigest}, nil); serr != nil {
		return serr
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin publish reservation transaction")
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	if mode == domain.RunModeChore && budget != nil && budget.MaxOutboundPerChannelHour > 0 {
		count, cerr := countOutboundAndReservedSinceTx(ctx, tx, channel, now.UTC().Add(-time.Hour))
		if cerr != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count outbound events")
		}
		if count >= budget.MaxOutboundPerChannelHour {
			return security.GateBlockedError("hourly outbound channel rate reached pacing_budget limit")
		}
	}

	nowNs := now.UTC().UnixNano()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO publish_reservations (id, run_id, channel, intent_digest, status, created_at_ns, updated_at_ns) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		reservationID, runID, channel, intentDigest, publishReservationReserved, nowNs, nowNs,
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist publish reservation")
	}

	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit publish reservation")
	}
	tx = nil
	return nil
}

// FinalizePublishReservation atomically commits a reserved publish slot into
// outbound_events (when committed=true) or releases it cleanly on pre-side-effect failure.
func (s *SQLiteStore) FinalizePublishReservation(ctx context.Context, reservationID string, committed bool, at time.Time) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewRunID(reservationID); err != nil {
		return security.InvalidInputError("invalid publish reservation id")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin reservation finalization")
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	var runID, channel, status string
	err = tx.QueryRowContext(ctx,
		`SELECT run_id, channel, status FROM publish_reservations WHERE id=?`,
		reservationID,
	).Scan(&runID, &channel, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read publish reservation")
	}
	if status == publishReservationCommitted {
		// Already committed idempotently.
		return nil
	}
	if status == publishReservationReleased {
		if committed {
			return security.GateBlockedError("cannot commit an already released publish reservation")
		}
		return nil
	}
	if status != publishReservationReserved {
		return security.InvalidInputError("unknown publish reservation status")
	}

	nextStatus := publishReservationReleased
	if committed {
		nextStatus = publishReservationCommitted
	}
	atNs := at.UTC().UnixNano()
	if _, err := tx.ExecContext(ctx,
		`UPDATE publish_reservations SET status=?, updated_at_ns=? WHERE id=?`,
		nextStatus, atNs, reservationID,
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update publish reservation")
	}
	if committed {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outbound_events (channel, kind, run_id, ts_ns) VALUES (?, ?, ?, ?)`,
			channel, "publish", runID, atNs,
		); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot record committed outbound event")
		}
	}

	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit reservation finalization")
	}
	tx = nil
	return nil
}

func findPendingGateByIntentTx(ctx context.Context, tx *sql.Tx, runID string, kind domain.GateKind, action, digest string) (domain.Gate, bool, error) {
	const q = `SELECT id, run_id, kind, decision, assignee, channel, reason, resolution_note, metadata_json, created_at_ns, resolved_at_ns, resolved_by
FROM gates WHERE run_id=? AND kind=? AND decision=? ORDER BY created_at_ns DESC, id DESC`
	rows, err := tx.QueryContext(ctx, q, runID, string(kind), string(domain.GateDecisionPending))
	if err != nil {
		return domain.Gate{}, false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		g, serr := scanGate(rows)
		if serr != nil {
			return domain.Gate{}, false, serr
		}
		if strings.TrimSpace(g.Metadata["action"]) == action && strings.TrimSpace(g.Metadata["intent_digest"]) == digest {
			return g, true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return domain.Gate{}, false, err
	}
	return domain.Gate{}, false, nil
}

func countPendingGatesTx(ctx context.Context, tx *sql.Tx, assignee string) (int, error) {
	var count int
	if assignee == "" {
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM gates WHERE decision=?`, string(domain.GateDecisionPending)).Scan(&count)
		return count, err
	}
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM gates WHERE decision=? AND assignee=?`, string(domain.GateDecisionPending), assignee).Scan(&count)
	return count, err
}

func countOutboundAndReservedSinceTx(ctx context.Context, tx *sql.Tx, channel string, since time.Time) (int, error) {
	sinceNs := since.UTC().UnixNano()
	var eventsCount, reservedCount int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM outbound_events WHERE channel=? AND ts_ns>?`,
		channel, sinceNs,
	).Scan(&eventsCount); err != nil {
		return 0, err
	}
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM publish_reservations WHERE channel=? AND status=? AND created_at_ns>?`,
		channel, publishReservationReserved, sinceNs,
	).Scan(&reservedCount); err != nil {
		return 0, err
	}
	return eventsCount + reservedCount, nil
}

func countOutboundAndReservedExcludingTx(
	ctx context.Context,
	tx *sql.Tx,
	channel string,
	since time.Time,
	runID, excludeResID, excludeIntentDigest string,
) (int, error) {
	sinceNs := since.UTC().UnixNano()
	var eventsCount, reservedCount int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM outbound_events WHERE channel=? AND ts_ns>?`,
		channel, sinceNs,
	).Scan(&eventsCount); err != nil {
		return 0, err
	}
	const reservedSQL = `
SELECT COUNT(*) FROM publish_reservations pr
WHERE pr.channel=? AND pr.status=? AND pr.created_at_ns>?
  AND NOT (
    pr.id=? AND pr.run_id=? AND pr.intent_digest=?
    AND EXISTS (
      SELECT 1 FROM publications p
      WHERE p.reservation_id=pr.id
        AND p.run_id=pr.run_id
        AND p.intent_digest=pr.intent_digest
        AND p.state IN ('reserved','push_pending','pushed','pr_pending','reconciliation_required')
    )
  )`
	if err := tx.QueryRowContext(ctx, reservedSQL,
		channel, publishReservationReserved, sinceNs,
		excludeResID, runID, excludeIntentDigest,
	).Scan(&reservedCount); err != nil {
		return 0, err
	}
	return eventsCount + reservedCount, nil
}

const publicationSelectColumns = `id, origin_publication_id, run_id, intent_digest, state, mode, gate_kind, policy_digest, canonical_target,
       publisher, api_base_url, records_dir, channel, repo, remote, head_branch, base_branch, base_commit, patch_sha256,
       expected_commit_sha, commit_sha, commit_timestamp, title, body, draft, reservation_id,
       pr_id, pr_number, pr_url, pr_draft, verified, verify_commands_json, verify_runner,
       verify_evidence_json, last_error, created_at_ns, updated_at_ns`

func (s *SQLiteStore) encodePublicationJSON(pub domain.Publication) (verifyCmdsJSON, evJSON string, err error) {
	if len(pub.VerifyCommands) > 0 {
		raw, merr := json.Marshal(pub.VerifyCommands)
		if merr != nil {
			return "", "", security.InvalidInputError("cannot encode publication verify commands")
		}
		if berr := s.backstop.Check(raw); berr != nil {
			return "", "", berr
		}
		verifyCmdsJSON = string(raw)
	}
	evRaw, err := json.Marshal(pub.VerifyEvidence)
	if err != nil {
		return "", "", security.InvalidInputError("cannot encode publication verify evidence")
	}
	if err := s.backstop.Check(evRaw); err != nil {
		return "", "", err
	}
	return verifyCmdsJSON, string(evRaw), nil
}

func finalizeReservationCommittedTx(ctx context.Context, tx *sql.Tx, reservationID string, at time.Time) error {
	if strings.TrimSpace(reservationID) == "" {
		return nil
	}
	var runID, channel, status string
	err := tx.QueryRowContext(ctx,
		`SELECT run_id, channel, status FROM publish_reservations WHERE id=?`,
		reservationID,
	).Scan(&runID, &channel, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if status == publishReservationCommitted {
		return nil
	}
	if status == publishReservationReleased {
		return security.GateBlockedError("cannot commit an already released publish reservation")
	}
	if status != publishReservationReserved {
		return security.InvalidInputError("unknown publish reservation status")
	}
	atNs := at.UTC().UnixNano()
	if _, err := tx.ExecContext(ctx,
		`UPDATE publish_reservations SET status=?, updated_at_ns=? WHERE id=?`,
		publishReservationCommitted, atNs, reservationID,
	); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO outbound_events (channel, kind, run_id, ts_ns) VALUES (?, ?, ?, ?)`,
		channel, "publish", runID, atNs,
	)
	return err
}

func releaseReservationTx(ctx context.Context, tx *sql.Tx, reservationID string, at time.Time) error {
	if strings.TrimSpace(reservationID) == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx,
		`UPDATE publish_reservations SET status=?, updated_at_ns=? WHERE id=? AND status=?`,
		publishReservationReleased, at.UTC().UnixNano(), reservationID, publishReservationReserved,
	)
	return err
}

// BeginPublicationAttempt atomically acquires an exclusive durable lock on the publication
// keyed by pub.IntentDigest and ensures an active Chore pacing reservation exists in the
// same SQLite IMMEDIATE transaction, eliminating duplicate external side effects and
// reservation/publication crash windows.
func (s *SQLiteStore) BeginPublicationAttempt(
	ctx context.Context,
	pub domain.Publication,
	candidateReservationID string,
	ownerID string,
	lockTTL time.Duration,
	budget *domain.PacingBudget,
	now time.Time,
	opts ...BeginPublicationOptions,
) (domain.Publication, bool, error) {
	var opt BeginPublicationOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	if s == nil || s.db == nil {
		return domain.Publication{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := pub.Validate(); err != nil {
		return domain.Publication{}, false, security.InvalidInputError("invalid publication record")
	}
	if _, err := domain.NewRunID(candidateReservationID); err != nil {
		return domain.Publication{}, false, security.InvalidInputError("invalid publish reservation id")
	}
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return domain.Publication{}, false, security.InvalidInputError("publication lock owner must not be empty")
	}
	if err := s.checkPublicationSecrets(pub); err != nil {
		return domain.Publication{}, false, err
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{candidateReservationID, ownerID}, nil); err != nil {
		return domain.Publication{}, false, err
	}
	if lockTTL <= 0 {
		lockTTL = 5 * time.Minute
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	nowNs := now.UnixNano()

	verifyCmdsJSON, evJSON, err := s.encodePublicationJSON(pub)
	if err != nil {
		return domain.Publication{}, false, err
	}

	waitStart := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin publication attempt")
	}
	defer func() { _ = tx.Rollback() }()

	// Advance lock timing by any mutex or SQLite write-lock wait so a stalled backup
	// or sibling writer can never cause a new lock to be inserted already expired.
	lockNow := now
	if waited := time.Since(waitStart); waited > 0 {
		lockNow = now.Add(waited)
	}
	lockNowNs := lockNow.UnixNano()
	lockExpNs := lockNow.Add(lockTTL).UnixNano()

	if altDigest := strings.TrimSpace(opt.ConflictingIntentDigest); altDigest != "" && altDigest != pub.IntentDigest {
		var altStateStr string
		altErr := tx.QueryRowContext(ctx, `SELECT state FROM publications WHERE intent_digest=?`, altDigest).Scan(&altStateStr)
		if altErr == nil {
			altState := domain.PublicationState(altStateStr)
			if opt.RequireExistingRecoverable {
				return domain.Publication{}, false, security.GateBlockedError("publication already superseded by current policy intent")
			}
			if altState != domain.PublicationStatePrepared && altState != domain.PublicationStateFailed {
				return domain.Publication{}, false, security.GateBlockedError("recoverable legacy publication exists for this intent")
			}
		} else if !errors.Is(altErr, sql.ErrNoRows) {
			return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect conflicting publication intent")
		}
	}

	const sel = `SELECT ` + publicationSelectColumns + `, lock_owner, lock_expires_at_ns FROM publications WHERE intent_digest=?`
	existing, lockOwner, lockExp, scanErr := scanPublicationWithLock(tx.QueryRowContext(ctx, sel, pub.IntentDigest))
	if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect existing publication")
	}
	if opt.RequireExistingRecoverable && errors.Is(scanErr, sql.ErrNoRows) {
		return domain.Publication{}, false, security.GateBlockedError("legacy publication no longer exists")
	}

	if scanErr == nil {
		if secErr := s.checkPublicationSecrets(existing); secErr != nil {
			return domain.Publication{}, false, secErr
		}
		if existing.RecordsDir != pub.RecordsDir && (existing.OriginPublicationID == "" || existing.RecordsDir != "") {
			return domain.Publication{}, false, security.GateBlockedError("publish records_dir does not match existing publication")
		}
		if existing.State == domain.PublicationStatePublished {
			if existing.ReservationID != "" {
				if ferr := finalizeReservationCommittedTx(ctx, tx, existing.ReservationID, now); ferr != nil {
					return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize published reservation")
				}
			}
			if cerr := tx.Commit(); cerr != nil {
				return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit published receipt read")
			}
			return existing, true, nil
		}
		if opt.RequireExistingRecoverable && (existing.State == domain.PublicationStatePrepared || existing.State == domain.PublicationStateFailed) {
			return domain.Publication{}, false, security.GateBlockedError("legacy publication is no longer in a recoverable state")
		}
		if !isExternalEffectPublicationState(existing.State) &&
			(strings.TrimSpace(existing.ExpectedCommitSHA) != "" || strings.TrimSpace(existing.CommitSHA) != "" || hasPublicationPRCoords(existing)) {
			return domain.Publication{}, false, security.GateBlockedError("pre-effect publication unexpectedly carries commit pins or PR receipt")
		}
		if lockOwner != "" && lockOwner != ownerID && lockExp > lockNowNs {
			return domain.Publication{}, false, security.GateBlockedError("publication is currently locked by another active publish attempt")
		}
		if derr := verifyStoredDiffMatchesTx(ctx, tx, existing.RunID, existing.PatchSHA256); derr != nil {
			return domain.Publication{}, false, derr
		}

		// Verify whether a FRESH (<1h) 'reserved' reservation exists for this intent using lockNow
		// so SQLite write-lock wait time cannot let an expired reservation pass reacquisition.
		windowStartNs := lockNow.Add(-time.Hour).UnixNano()
		activeResID := ""
		activeResCreatedNs := int64(0)
		if existing.ReservationID != "" {
			var (
				status    string
				createdNs int64
			)
			rerr := tx.QueryRowContext(ctx, `SELECT status, created_at_ns FROM publish_reservations WHERE id=?`, existing.ReservationID).Scan(&status, &createdNs)
			if rerr == nil && status == publishReservationReserved {
				if createdNs > windowStartNs {
					activeResID = existing.ReservationID
					activeResCreatedNs = createdNs
				} else if uerr := releaseReservationTx(ctx, tx, existing.ReservationID, lockNow); uerr != nil {
					return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release aged publish reservation")
				}
			} else if rerr != nil && !errors.Is(rerr, sql.ErrNoRows) {
				return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot verify publish reservation")
			}
		}
		if activeResID == "" {
			var (
				foundResID string
				createdNs  int64
			)
			rerr := tx.QueryRowContext(ctx,
				`SELECT id, created_at_ns FROM publish_reservations WHERE intent_digest=? AND status=? LIMIT 1`,
				existing.IntentDigest, publishReservationReserved,
			).Scan(&foundResID, &createdNs)
			if rerr == nil {
				if createdNs > windowStartNs {
					activeResID = foundResID
					activeResCreatedNs = createdNs
				} else if uerr := releaseReservationTx(ctx, tx, foundResID, lockNow); uerr != nil {
					return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release aged intent reservation")
				}
			} else if !errors.Is(rerr, sql.ErrNoRows) {
				return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query active intent reservation")
			}
		}
		if activeResID == "" {
			if existing.OriginPublicationID != "" {
				existing.Channel = pub.Channel
			}
			if existing.Mode == domain.RunModeChore && budget != nil && budget.MaxOutboundPerChannelHour > 0 {
				count, cerr := countOutboundAndReservedSinceTx(ctx, tx, existing.Channel, lockNow.Add(-time.Hour))
				if cerr != nil {
					return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count outbound events")
				}
				if count >= budget.MaxOutboundPerChannelHour {
					return domain.Publication{}, false, security.GateBlockedError("hourly outbound channel rate reached pacing_budget limit")
				}
			}
			if _, ierr := tx.ExecContext(ctx,
				`INSERT INTO publish_reservations (id, run_id, channel, intent_digest, status, created_at_ns, updated_at_ns) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				candidateReservationID, existing.RunID, existing.Channel, existing.IntentDigest, publishReservationReserved, lockNowNs, lockNowNs,
			); ierr != nil {
				return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist publish reservation")
			}
			activeResID = candidateReservationID
		} else if lockNowNs > activeResCreatedNs {
			// Refresh a reused fresh reservation on reacquisition so a nearly expired slot
			// does not expire before the first transition or periodic renewal.
			if _, uerr := tx.ExecContext(ctx,
				`UPDATE publish_reservations SET created_at_ns=?, updated_at_ns=? WHERE id=? AND status=?`,
				lockNowNs, lockNowNs, activeResID, publishReservationReserved,
			); uerr != nil {
				return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot refresh publish reservation")
			}
		}

		existing.ReservationID = activeResID
		if existing.State == domain.PublicationStatePrepared || existing.State == domain.PublicationStateFailed {
			existing.State = domain.PublicationStateReserved
			existing.LastError = ""
		}
		if existing.GateKind == "" && pub.GateKind != "" {
			existing.GateKind = pub.GateKind
		}
		if existing.PolicyDigest == "" && pub.PolicyDigest != "" {
			existing.PolicyDigest = pub.PolicyDigest
		}
		if existing.CanonicalTarget == "" && pub.CanonicalTarget != "" {
			existing.CanonicalTarget = pub.CanonicalTarget
		}
		if existing.APIBaseURL == "" && pub.APIBaseURL != "" {
			existing.APIBaseURL = pub.APIBaseURL
		}
		if existing.OriginPublicationID != "" {
			existing.Verified = false
			existing.VerifyEvidence = domain.VerifyEvidence{}
			existing.VerifyCommands = append([]string(nil), pub.VerifyCommands...)
			existing.VerifyRunner = pub.VerifyRunner
			existing.Repo = pub.Repo
			existing.Remote = pub.Remote
			existing.APIBaseURL = pub.APIBaseURL
			if existing.RecordsDir == "" {
				existing.RecordsDir = pub.RecordsDir
			}
			existing.OriginPublicationID = ""
		} else {
			if len(existing.VerifyCommands) == 0 && len(pub.VerifyCommands) > 0 {
				existing.VerifyCommands = append([]string(nil), pub.VerifyCommands...)
			}
			if existing.VerifyRunner == "" && pub.VerifyRunner != "" {
				existing.VerifyRunner = pub.VerifyRunner
			}
		}
		updatedAt := now
		if !updatedAt.After(existing.UpdatedAt) {
			if exNs := existing.UpdatedAt.UnixNano(); exNs < math.MaxInt64 {
				updatedAt = time.Unix(0, exNs+1).UTC()
			} else {
				updatedAt = existing.UpdatedAt
			}
		}
		existing.UpdatedAt = updatedAt
		exCmdsJSON, exEvJSON, eerr := s.encodePublicationJSON(existing)
		if eerr != nil {
			return domain.Publication{}, false, eerr
		}
		const upd = `
UPDATE publications
SET origin_publication_id='', state=?, gate_kind=?, policy_digest=?, canonical_target=?, api_base_url=?, channel=?, repo=?, remote=?, records_dir=?, reservation_id=?,
    verified=?, verify_commands_json=?, verify_runner=?, verify_evidence_json=?, last_error=?,
    lock_owner=?, lock_expires_at_ns=?, updated_at_ns=?
WHERE id=?`
		if _, uerr := tx.ExecContext(ctx, upd,
			string(existing.State), string(existing.GateKind), existing.PolicyDigest, existing.CanonicalTarget,
			existing.APIBaseURL, existing.Channel, existing.Repo, existing.Remote, existing.RecordsDir, existing.ReservationID,
			boolToInt(existing.Verified), exCmdsJSON, existing.VerifyRunner, exEvJSON, existing.LastError,
			ownerID, lockExpNs, updatedAt.UnixNano(), existing.ID,
		); uerr != nil {
			return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot lock publication record")
		}
		if cerr := tx.Commit(); cerr != nil {
			return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit publication lock")
		}
		return existing, false, nil
	}

	// Brand-new publication: atomically revalidate that the run's stored diff still exists
	// and matches pub.PatchSHA256 inside this IMMEDIATE transaction (closing any prune race),
	// then reserve fresh pacing slot and create publication in one transaction.
	if derr := verifyStoredDiffMatchesTx(ctx, tx, pub.RunID, pub.PatchSHA256); derr != nil {
		return domain.Publication{}, false, derr
	}
	windowStartNs := lockNow.Add(-time.Hour).UnixNano()
	activeResID := ""
	var (
		existingResID string
		existingCreNs int64
	)
	rerr := tx.QueryRowContext(ctx,
		`SELECT id, created_at_ns FROM publish_reservations WHERE intent_digest=? AND status=? LIMIT 1`,
		pub.IntentDigest, publishReservationReserved,
	).Scan(&existingResID, &existingCreNs)
	if rerr == nil {
		if existingCreNs > windowStartNs {
			activeResID = existingResID
		} else if uerr := releaseReservationTx(ctx, tx, existingResID, lockNow); uerr != nil {
			return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release aged intent reservation")
		}
	} else if !errors.Is(rerr, sql.ErrNoRows) {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect intent reservation")
	}
	if activeResID == "" {
		if pub.Mode == domain.RunModeChore && budget != nil && budget.MaxOutboundPerChannelHour > 0 {
			count, cerr := countOutboundAndReservedSinceTx(ctx, tx, pub.Channel, lockNow.Add(-time.Hour))
			if cerr != nil {
				return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count outbound events")
			}
			if count >= budget.MaxOutboundPerChannelHour {
				return domain.Publication{}, false, security.GateBlockedError("hourly outbound channel rate reached pacing_budget limit")
			}
		}
		if _, ierr := tx.ExecContext(ctx,
			`INSERT INTO publish_reservations (id, run_id, channel, intent_digest, status, created_at_ns, updated_at_ns) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			candidateReservationID, pub.RunID, pub.Channel, pub.IntentDigest, publishReservationReserved, lockNowNs, lockNowNs,
		); ierr != nil {
			return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist publish reservation")
		}
		activeResID = candidateReservationID
	} else if lockNowNs > existingCreNs {
		// Refresh a reused standalone reservation on admission so a nearly expired slot
		// does not expire before the first transition or periodic renewal.
		if _, uerr := tx.ExecContext(ctx,
			`UPDATE publish_reservations SET created_at_ns=?, updated_at_ns=? WHERE id=? AND status=?`,
			lockNowNs, lockNowNs, activeResID, publishReservationReserved,
		); uerr != nil {
			return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot refresh publish reservation")
		}
	}

	pub.ReservationID = activeResID
	pub.State = domain.PublicationStateReserved
	pub.CreatedAt = now
	pub.UpdatedAt = now

	const ins = `
INSERT INTO publications (
	id, run_id, intent_digest, state, mode, gate_kind, policy_digest, canonical_target,
	publisher, api_base_url, records_dir, channel, repo, remote, head_branch, base_branch, base_commit, patch_sha256,
	expected_commit_sha, commit_sha, commit_timestamp, title, body, draft, reservation_id,
	pr_id, pr_number, pr_url, pr_draft, verified, verify_commands_json, verify_runner,
	verify_evidence_json, last_error, lock_owner, lock_expires_at_ns, created_at_ns, updated_at_ns
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if _, ierr := tx.ExecContext(ctx, ins,
		pub.ID, pub.RunID, pub.IntentDigest, string(pub.State), string(pub.Mode),
		string(pub.GateKind), pub.PolicyDigest, pub.CanonicalTarget,
		pub.Publisher, pub.APIBaseURL, pub.RecordsDir, pub.Channel, pub.Repo, pub.Remote,
		pub.HeadBranch, pub.BaseBranch, pub.BaseCommit, pub.PatchSHA256,
		pub.ExpectedCommitSHA, pub.CommitSHA, pub.CommitTimestamp,
		pub.Title, pub.Body, boolToInt(pub.Draft), pub.ReservationID,
		pub.PRID, pub.PRNumber, pub.PRURL, boolToInt(pub.PRDraft),
		boolToInt(pub.Verified), verifyCmdsJSON, pub.VerifyRunner,
		evJSON, pub.LastError, ownerID, lockExpNs, nowNs, nowNs,
	); ierr != nil {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert publication record")
	}

	if cerr := tx.Commit(); cerr != nil {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit publication attempt")
	}
	return pub, false, nil
}

// TransitionPublication atomically verifies exclusive lock ownership and expected previous
// PublicationState (CAS) before advancing a publication record, preventing concurrent pushes
// or duplicate PR creation across racing processes.
func (s *SQLiteStore) TransitionPublication(
	ctx context.Context,
	pub domain.Publication,
	ownerID string,
	expectedState domain.PublicationState,
	lockTTL time.Duration,
	now time.Time,
) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := pub.Validate(); err != nil {
		return security.InvalidInputError("invalid publication record")
	}
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return security.InvalidInputError("publication lock owner must not be empty")
	}
	if !expectedState.Valid() {
		return security.InvalidInputError("invalid expected publication state")
	}
	if err := s.checkPublicationSecrets(pub); err != nil {
		return err
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{ownerID}, nil); err != nil {
		return err
	}
	verifyCmdsJSON, evJSON, err := s.encodePublicationJSON(pub)
	if err != nil {
		return err
	}
	if lockTTL <= 0 {
		lockTTL = 5 * time.Minute
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	waitStart := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin publication transition")
	}
	defer func() { _ = tx.Rollback() }()

	lockNow := now
	if waited := time.Since(waitStart); waited > 0 {
		lockNow = now.Add(waited)
	}

	var (
		curIntent            string
		curStateStr          string
		curModeStr           string
		curResID             string
		curOwner             string
		curLockExpNs         int64
		curExpectedCommitSHA string
		curCommitSHA         string
		curPRID              string
		curPRNumber          int
		curPRURL             string
		curVerified          int
		curLastError         string
		curUpdatedAtNs       int64
	)
	err = tx.QueryRowContext(ctx,
		`SELECT intent_digest, state, mode, reservation_id, lock_owner, lock_expires_at_ns, expected_commit_sha, commit_sha, pr_id, pr_number, pr_url, verified, last_error, updated_at_ns FROM publications WHERE id=?`,
		pub.ID,
	).Scan(&curIntent, &curStateStr, &curModeStr, &curResID, &curOwner, &curLockExpNs, &curExpectedCommitSHA, &curCommitSHA, &curPRID, &curPRNumber, &curPRURL, &curVerified, &curLastError, &curUpdatedAtNs)
	if errors.Is(err, sql.ErrNoRows) {
		return security.InvalidInputError("publication record not found")
	}
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect publication for transition")
	}
	if curIntent != pub.IntentDigest || curOwner != ownerID {
		return security.GateBlockedError("publication lock ownership lost")
	}
	curState := domain.PublicationState(curStateStr)
	if curState != expectedState || !curState.CanTransitionTo(pub.State) {
		return security.GateBlockedError("illegal or conflicting publication state transition")
	}
	if curResID != pub.ReservationID {
		return security.GateBlockedError("publication reservation_id cannot be modified during transition")
	}

	// Recording an already-confirmed remote CommitSHA without changing state,
	// upgrading verification, mutating an existing ExpectedCommitSHA pin, or
	// changing last_error or reservation_id is a monotonic durability write; it
	// must succeed even if a Chore pacing reservation expired (without refreshing
	// the reservation or extending the lock) so later retries never treat a
	// deleted remote branch as never pushed. Allowing Verified true -> false
	// accommodates forced re-verification on legacy/binding-change resume.
	isRecordingConfirmedCommit := curState == pub.State &&
		strings.TrimSpace(curCommitSHA) == "" &&
		strings.TrimSpace(pub.CommitSHA) != "" &&
		(strings.TrimSpace(curExpectedCommitSHA) == "" || curExpectedCommitSHA == pub.ExpectedCommitSHA) &&
		boolToInt(pub.Verified) <= curVerified &&
		curLastError == pub.LastError &&
		curResID == pub.ReservationID
	isRecordingConfirmedPR := (curState == domain.PublicationStatePushed || curState == domain.PublicationStatePRPending) &&
		pub.State == domain.PublicationStatePRPending &&
		(strings.TrimSpace(pub.PRID) != "" || strings.TrimSpace(pub.PRURL) != "" || pub.PRNumber != 0) &&
		(strings.TrimSpace(curPRID) == "" || curPRID == pub.PRID) &&
		(strings.TrimSpace(curPRURL) == "" || curPRURL == pub.PRURL) &&
		(curPRNumber == 0 || curPRNumber == pub.PRNumber) &&
		(curPRID != pub.PRID || curPRURL != pub.PRURL || curPRNumber != pub.PRNumber) &&
		curExpectedCommitSHA == pub.ExpectedCommitSHA &&
		curCommitSHA == pub.CommitSHA &&
		boolToInt(pub.Verified) <= curVerified &&
		curLastError == pub.LastError &&
		curResID == pub.ReservationID
	choreResExpired := false
	if pub.State != domain.PublicationStatePublished && pub.State != domain.PublicationStateFailed {
		if resID := strings.TrimSpace(curResID); resID != "" {
			var (
				resStatus    string
				resCreatedNs int64
			)
			rerr := tx.QueryRowContext(ctx, `SELECT status, created_at_ns FROM publish_reservations WHERE id=?`, resID).Scan(&resStatus, &resCreatedNs)
			if rerr != nil && !errors.Is(rerr, sql.ErrNoRows) {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect publish reservation")
			}
			windowStartNs := lockNow.Add(-time.Hour).UnixNano()
			if domain.RunMode(curModeStr) == domain.RunModeChore {
				if errors.Is(rerr, sql.ErrNoRows) || resStatus != publishReservationReserved || resCreatedNs <= windowStartNs {
					if (pub.State == domain.PublicationStatePushPending || pub.State == domain.PublicationStatePRPending) && !isRecordingConfirmedCommit && !isRecordingConfirmedPR {
						return security.GateBlockedError("chore publish pacing reservation expired")
					}
					choreResExpired = true
				}
			}
			if !choreResExpired && rerr == nil && resStatus == publishReservationReserved && resCreatedNs > windowStartNs && lockNow.UnixNano() > resCreatedNs {
				if _, uerr := tx.ExecContext(ctx,
					`UPDATE publish_reservations SET created_at_ns=?, updated_at_ns=? WHERE id=? AND status=?`,
					lockNow.UnixNano(), lockNow.UnixNano(), resID, publishReservationReserved,
				); uerr != nil {
					return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot refresh publish reservation")
				}
			}
		}
	}

	updatedAt := pub.UpdatedAt.UTC()
	if updatedAt.Before(now) {
		updatedAt = now
	}
	if curUpdatedAtNs > 0 && updatedAt.UnixNano() <= curUpdatedAtNs {
		if curUpdatedAtNs < math.MaxInt64 {
			updatedAt = time.Unix(0, curUpdatedAtNs+1).UTC()
		} else {
			updatedAt = time.Unix(0, curUpdatedAtNs).UTC()
		}
	}
	nextOwner := ownerID
	// Lock expiry and reservation/pacing timestamps strictly use the host's local clock
	// so positive skew on imported metadata can never inflate locks or pacing windows.
	nextExpNs := lockNow.Add(lockTTL).UnixNano()
	if choreResExpired {
		// Do not extend the lock when only recording a confirmed CommitSHA past reservation expiry.
		nextExpNs = curLockExpNs
	}
	switch pub.State {
	case domain.PublicationStatePublished:
		if pub.ReservationID != "" {
			if ferr := finalizeReservationCommittedTx(ctx, tx, pub.ReservationID, now); ferr != nil {
				if errors.Is(ferr, security.ErrGateBlocked) || errors.Is(ferr, security.ErrInvalidInput) {
					return ferr
				}
				return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit publication reservation")
			}
		}
		nextOwner = ""
		nextExpNs = 0
	case domain.PublicationStateFailed:
		// Atomically release the pacing reservation strictly inside the owner-verified
		// pre-effect failure transaction so an expired owner can never release a successor's slot.
		if (expectedState == domain.PublicationStatePrepared || expectedState == domain.PublicationStateReserved) && pub.ReservationID != "" {
			if rerr := releaseReservationTx(ctx, tx, pub.ReservationID, now); rerr != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release failed publication reservation")
			}
			pub.ReservationID = ""
		}
		nextOwner = ""
		nextExpNs = 0
	case domain.PublicationStatePrepared,
		domain.PublicationStateReserved,
		domain.PublicationStatePushPending,
		domain.PublicationStatePushed,
		domain.PublicationStatePRPending,
		domain.PublicationStateReconciliationRequired:
	}

	const upd = `
UPDATE publications
SET state=?, mode=?, gate_kind=?, policy_digest=?, canonical_target=?,
    publisher=?, api_base_url=?, records_dir=?, channel=?, repo=?, remote=?, head_branch=?, base_branch=?,
    base_commit=?, patch_sha256=?, expected_commit_sha=?, commit_sha=?, commit_timestamp=?,
    title=?, body=?, draft=?, reservation_id=?, pr_id=?, pr_number=?, pr_url=?, pr_draft=?,
    verified=?, verify_commands_json=?, verify_runner=?, verify_evidence_json=?, last_error=?,
    lock_owner=?, lock_expires_at_ns=?, updated_at_ns=?
WHERE id=? AND lock_owner=? AND state=?`
	res, uerr := tx.ExecContext(ctx, upd,
		string(pub.State), string(pub.Mode), string(pub.GateKind), pub.PolicyDigest, pub.CanonicalTarget,
		pub.Publisher, pub.APIBaseURL, pub.RecordsDir, pub.Channel, pub.Repo, pub.Remote,
		pub.HeadBranch, pub.BaseBranch, pub.BaseCommit, pub.PatchSHA256,
		pub.ExpectedCommitSHA, pub.CommitSHA, pub.CommitTimestamp,
		pub.Title, pub.Body, boolToInt(pub.Draft), pub.ReservationID,
		pub.PRID, pub.PRNumber, pub.PRURL, boolToInt(pub.PRDraft),
		boolToInt(pub.Verified), verifyCmdsJSON, pub.VerifyRunner, evJSON, pub.LastError,
		nextOwner, nextExpNs, updatedAt.UnixNano(),
		pub.ID, ownerID, string(expectedState),
	)
	if uerr != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update publication record")
	}
	affected, aerr := res.RowsAffected()
	if aerr != nil || affected != 1 {
		return security.GateBlockedError("publication transition compare-and-swap failed")
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit publication transition")
	}
	return nil
}

// RenewPublicationLock extends the exclusive lock expiry for ownerID while a long verify or
// remote operation is executing, returning ErrGateBlocked if ownership has already been lost.
func (s *SQLiteStore) RenewPublicationLock(ctx context.Context, pubID, ownerID string, lockTTL time.Duration, now time.Time) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewRunID(pubID); err != nil {
		return security.InvalidInputError("invalid publication id")
	}
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return security.InvalidInputError("publication lock owner must not be empty")
	}
	if lockTTL <= 0 {
		lockTTL = 5 * time.Minute
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	waitStart := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin publication lock renewal")
	}
	defer func() { _ = tx.Rollback() }()

	// Include SQLite write-lock wait time so contention cannot produce an already-expired renewal.
	lockNow := now.UTC()
	if waited := time.Since(waitStart); waited > 0 {
		lockNow = lockNow.Add(waited)
	}

	var (
		curStateStr string
		curModeStr  string
		curResID    string
	)
	if err := tx.QueryRowContext(ctx,
		`SELECT state, mode, reservation_id FROM publications WHERE id=? AND lock_owner=?`,
		pubID, ownerID,
	).Scan(&curStateStr, &curModeStr, &curResID); errors.Is(err, sql.ErrNoRows) {
		return security.GateBlockedError("publication lock ownership lost")
	} else if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect publication for lock renewal")
	}
	if resID := strings.TrimSpace(curResID); resID != "" {
		var (
			resStatus    string
			resCreatedNs int64
		)
		rerr := tx.QueryRowContext(ctx, `SELECT status, created_at_ns FROM publish_reservations WHERE id=?`, resID).Scan(&resStatus, &resCreatedNs)
		if rerr != nil && !errors.Is(rerr, sql.ErrNoRows) {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect publish reservation")
		}
		windowStartNs := lockNow.Add(-time.Hour).UnixNano()
		if domain.RunMode(curModeStr) == domain.RunModeChore &&
			domain.PublicationState(curStateStr) != domain.PublicationStatePublished &&
			domain.PublicationState(curStateStr) != domain.PublicationStateFailed {
			if errors.Is(rerr, sql.ErrNoRows) || resStatus != publishReservationReserved || resCreatedNs <= windowStartNs {
				return security.GateBlockedError("chore publish pacing reservation expired")
			}
		}
		if rerr == nil && resStatus == publishReservationReserved && resCreatedNs > windowStartNs && lockNow.UnixNano() > resCreatedNs {
			if _, uerr := tx.ExecContext(ctx,
				`UPDATE publish_reservations SET created_at_ns=?, updated_at_ns=? WHERE id=? AND status=?`,
				lockNow.UnixNano(), lockNow.UnixNano(), resID, publishReservationReserved,
			); uerr != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot refresh publish reservation")
			}
		}
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE publications SET lock_expires_at_ns=? WHERE id=? AND lock_owner=?`,
		lockNow.Add(lockTTL).UnixNano(), pubID, ownerID,
	)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot renew publication lock")
	}
	affected, aerr := res.RowsAffected()
	if aerr != nil || affected != 1 {
		return security.GateBlockedError("publication lock ownership lost")
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit publication lock renewal")
	}
	return nil
}

// ReleasePublicationLock releases an exclusive publication lock held by ownerID.
func (s *SQLiteStore) ReleasePublicationLock(ctx context.Context, pubID, ownerID string) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewRunID(pubID); err != nil {
		return security.InvalidInputError("invalid publication id")
	}
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.db.ExecContext(ctx,
		`UPDATE publications SET lock_owner='', lock_expires_at_ns=0 WHERE id=? AND lock_owner=?`,
		pubID, ownerID,
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release publication lock")
	}
	return nil
}

// UpsertPublication persists or transitions a durable Publication record keyed by intent_digest,
// enforcing monotonic PublicationState transitions and SecretBackstop checks on every field.
func (s *SQLiteStore) UpsertPublication(ctx context.Context, pub domain.Publication) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := pub.Validate(); err != nil {
		return security.InvalidInputError("invalid publication record")
	}
	if err := s.checkPublicationSecrets(pub); err != nil {
		return err
	}
	verifyCmdsJSON, evJSON, err := s.encodePublicationJSON(pub)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin publication upsert")
	}
	defer func() { _ = tx.Rollback() }()

	var existingID, existingStateStr string
	err = tx.QueryRowContext(ctx, `SELECT id, state FROM publications WHERE intent_digest=?`, pub.IntentDigest).Scan(&existingID, &existingStateStr)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect existing publication")
	}
	if err == nil {
		curState := domain.PublicationState(existingStateStr)
		if !curState.CanTransitionTo(pub.State) {
			return security.GateBlockedError("illegal publication state transition")
		}
		pub.ID = existingID
		const upd = `
UPDATE publications
SET origin_publication_id=?, state=?, mode=?, gate_kind=?, policy_digest=?, canonical_target=?,
    publisher=?, api_base_url=?, records_dir=?, channel=?, repo=?, remote=?, head_branch=?, base_branch=?,
    base_commit=?, patch_sha256=?, expected_commit_sha=?, commit_sha=?, commit_timestamp=?,
    title=?, body=?, draft=?, reservation_id=?, pr_id=?, pr_number=?, pr_url=?, pr_draft=?,
    verified=?, verify_commands_json=?, verify_runner=?, verify_evidence_json=?, last_error=?, updated_at_ns=?
WHERE intent_digest=?`
		if _, uerr := tx.ExecContext(ctx, upd,
			pub.OriginPublicationID, string(pub.State), string(pub.Mode), string(pub.GateKind), pub.PolicyDigest, pub.CanonicalTarget,
			pub.Publisher, pub.APIBaseURL, pub.RecordsDir, pub.Channel, pub.Repo, pub.Remote,
			pub.HeadBranch, pub.BaseBranch, pub.BaseCommit, pub.PatchSHA256,
			pub.ExpectedCommitSHA, pub.CommitSHA, pub.CommitTimestamp,
			pub.Title, pub.Body, boolToInt(pub.Draft), pub.ReservationID,
			pub.PRID, pub.PRNumber, pub.PRURL, boolToInt(pub.PRDraft),
			boolToInt(pub.Verified), verifyCmdsJSON, pub.VerifyRunner, evJSON, pub.LastError,
			pub.UpdatedAt.UTC().UnixNano(), pub.IntentDigest,
		); uerr != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update publication record")
		}
	} else {
		const ins = `
INSERT INTO publications (
	id, origin_publication_id, run_id, intent_digest, state, mode, gate_kind, policy_digest, canonical_target,
	publisher, api_base_url, records_dir, channel, repo, remote, head_branch, base_branch, base_commit, patch_sha256,
	expected_commit_sha, commit_sha, commit_timestamp, title, body, draft, reservation_id,
	pr_id, pr_number, pr_url, pr_draft, verified, verify_commands_json, verify_runner,
	verify_evidence_json, last_error, created_at_ns, updated_at_ns
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		if _, ierr := tx.ExecContext(ctx, ins,
			pub.ID, pub.OriginPublicationID, pub.RunID, pub.IntentDigest, string(pub.State), string(pub.Mode),
			string(pub.GateKind), pub.PolicyDigest, pub.CanonicalTarget,
			pub.Publisher, pub.APIBaseURL, pub.RecordsDir, pub.Channel, pub.Repo, pub.Remote,
			pub.HeadBranch, pub.BaseBranch, pub.BaseCommit, pub.PatchSHA256,
			pub.ExpectedCommitSHA, pub.CommitSHA, pub.CommitTimestamp,
			pub.Title, pub.Body, boolToInt(pub.Draft), pub.ReservationID,
			pub.PRID, pub.PRNumber, pub.PRURL, boolToInt(pub.PRDraft),
			boolToInt(pub.Verified), verifyCmdsJSON, pub.VerifyRunner, evJSON, pub.LastError,
			pub.CreatedAt.UTC().UnixNano(), pub.UpdatedAt.UTC().UnixNano(),
		); ierr != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert publication record")
		}
	}

	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit publication record")
	}
	return nil
}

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

// GetPublicationByID loads a persisted Publication keyed by its durable ID.
func (s *SQLiteStore) GetPublicationByID(ctx context.Context, pubID string) (domain.Publication, bool, error) {
	if s == nil || s.db == nil {
		return domain.Publication{}, false, security.InvalidInputError("store is not initialized")
	}
	pubID = strings.TrimSpace(pubID)
	if _, err := domain.NewRunID(pubID); err != nil {
		return domain.Publication{}, false, security.InvalidInputError("invalid publication id")
	}
	const q = `SELECT ` + publicationSelectColumns + ` FROM publications WHERE id=?`
	pub, err := scanPublication(s.db.QueryRowContext(ctx, q, pubID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Publication{}, false, nil
	}
	if err != nil {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read publication record")
	}
	if err := s.checkPublicationSecrets(pub); err != nil {
		return domain.Publication{}, false, err
	}
	return pub, true, nil
}

// GetPublicationByIntent loads a persisted Publication keyed by canonical PublishIntent digest.
func (s *SQLiteStore) GetPublicationByIntent(ctx context.Context, intentDigest string) (domain.Publication, bool, error) {
	if s == nil || s.db == nil {
		return domain.Publication{}, false, security.InvalidInputError("store is not initialized")
	}
	intentDigest = strings.TrimSpace(intentDigest)
	if !domain.IsHexSHA256(intentDigest) {
		return domain.Publication{}, false, security.InvalidInputError("invalid publication intent_digest")
	}
	const q = `SELECT ` + publicationSelectColumns + ` FROM publications WHERE intent_digest=?`
	pub, err := scanPublication(s.db.QueryRowContext(ctx, q, intentDigest))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Publication{}, false, nil
	}
	if err != nil {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read publication record")
	}
	if err := s.checkPublicationSecrets(pub); err != nil {
		return domain.Publication{}, false, err
	}
	return pub, true, nil
}

// ListPublications returns persisted publications for runID (or the newest 100 across all runs if empty), ordered by updated_at_ns DESC, id DESC.
func (s *SQLiteStore) ListPublications(ctx context.Context, runID string) ([]domain.Publication, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	runID = strings.TrimSpace(runID)
	if runID != "" {
		if err := validateRunID(runID); err != nil {
			return nil, err
		}
	}
	const baseSelect = `SELECT ` + publicationSelectColumns + ` FROM publications`
	var (
		rows *sql.Rows
		err  error
	)
	if runID != "" {
		rows, err = s.db.QueryContext(ctx, baseSelect+` WHERE run_id=? ORDER BY updated_at_ns DESC, id DESC`, runID)
	} else {
		rows, err = s.db.QueryContext(ctx, baseSelect+` ORDER BY updated_at_ns DESC, id DESC LIMIT 100`)
	}
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query publications")
	}
	return s.scanPublicationRows(rows)
}

// ListPublicationsPage returns one keyset-paginated slice of publications ordered by immutable created_at_ns DESC, id DESC.
func (s *SQLiteStore) ListPublicationsPage(ctx context.Context, runID string, limit int, hasCursor bool, beforeCreatedAtNs int64, beforeID string) ([]domain.Publication, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if limit < 1 || limit > 100 {
		return nil, security.InvalidInputError("publication page limit must be between 1 and 100")
	}
	runID = strings.TrimSpace(runID)
	if runID != "" {
		if err := validateRunID(runID); err != nil {
			return nil, err
		}
	}
	if hasCursor {
		beforeID = strings.TrimSpace(beforeID)
		if _, err := domain.NewRunID(beforeID); err != nil {
			return nil, security.InvalidInputError("invalid publication cursor id")
		}
	}

	const baseSelect = `SELECT ` + publicationSelectColumns + ` FROM publications`
	var (
		rows *sql.Rows
		err  error
	)
	switch {
	case runID != "" && hasCursor:
		rows, err = s.db.QueryContext(ctx, baseSelect+` WHERE run_id=? AND (created_at_ns, id) < (?, ?) ORDER BY created_at_ns DESC, id DESC LIMIT ?`,
			runID, beforeCreatedAtNs, beforeID, limit)
	case runID != "":
		rows, err = s.db.QueryContext(ctx, baseSelect+` WHERE run_id=? ORDER BY created_at_ns DESC, id DESC LIMIT ?`, runID, limit)
	case hasCursor:
		rows, err = s.db.QueryContext(ctx, baseSelect+` WHERE (created_at_ns, id) < (?, ?) ORDER BY created_at_ns DESC, id DESC LIMIT ?`,
			beforeCreatedAtNs, beforeID, limit)
	default:
		rows, err = s.db.QueryContext(ctx, baseSelect+` ORDER BY created_at_ns DESC, id DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query publications")
	}
	return s.scanPublicationRows(rows)
}

func (s *SQLiteStore) scanPublicationRows(rows *sql.Rows) ([]domain.Publication, error) {
	defer func() { _ = rows.Close() }()

	var out []domain.Publication
	for rows.Next() {
		pub, serr := scanPublication(rows)
		if serr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode publication record")
		}
		if secErr := s.checkPublicationSecrets(pub); secErr != nil {
			return nil, secErr
		}
		out = append(out, pub)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate publications")
	}
	return out, nil
}

func (s *SQLiteStore) checkPublicationSecrets(pub domain.Publication) error {
	fields := []string{
		pub.ID, pub.OriginPublicationID, pub.RunID, pub.IntentDigest, string(pub.State), string(pub.GateKind),
		pub.PolicyDigest, pub.CanonicalTarget, pub.Publisher, pub.APIBaseURL, pub.RecordsDir,
		pub.Channel, pub.Repo, pub.Remote, pub.HeadBranch, pub.BaseBranch,
		pub.BaseCommit, pub.PatchSHA256, pub.ExpectedCommitSHA, pub.CommitSHA,
		pub.CommitTimestamp, pub.Title, pub.Body, pub.ReservationID,
		pub.PRID, pub.PRURL, pub.VerifyRunner, pub.LastError,
		pub.VerifyEvidence.Runner, pub.VerifyEvidence.Command,
	}
	fields = append(fields, pub.VerifyCommands...)
	_, err := s.checkFieldsAndMapSecrets(fields, nil)
	return err
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func scanPublication(rs rowScanner) (domain.Publication, error) {
	var (
		pub            domain.Publication
		stateStr       string
		modeStr        string
		gateKindStr    string
		draftInt       int
		prDraftInt     int
		verifiedInt    int
		verifyCmdsJSON string
		evJSON         string
		createdNs      int64
		updatedNs      int64
	)
	if err := rs.Scan(
		&pub.ID, &pub.OriginPublicationID, &pub.RunID, &pub.IntentDigest, &stateStr, &modeStr,
		&gateKindStr, &pub.PolicyDigest, &pub.CanonicalTarget,
		&pub.Publisher, &pub.APIBaseURL, &pub.RecordsDir, &pub.Channel, &pub.Repo, &pub.Remote,
		&pub.HeadBranch, &pub.BaseBranch, &pub.BaseCommit, &pub.PatchSHA256,
		&pub.ExpectedCommitSHA, &pub.CommitSHA, &pub.CommitTimestamp,
		&pub.Title, &pub.Body, &draftInt, &pub.ReservationID,
		&pub.PRID, &pub.PRNumber, &pub.PRURL, &prDraftInt,
		&verifiedInt, &verifyCmdsJSON, &pub.VerifyRunner, &evJSON, &pub.LastError,
		&createdNs, &updatedNs,
	); err != nil {
		return domain.Publication{}, err
	}
	pub.State = domain.PublicationState(stateStr)
	pub.Mode = domain.RunMode(modeStr)
	pub.GateKind = domain.GateKind(gateKindStr)
	pub.Draft = draftInt != 0
	pub.PRDraft = prDraftInt != 0
	pub.Verified = verifiedInt != 0
	pub.CreatedAt = time.Unix(0, createdNs).UTC()
	pub.UpdatedAt = time.Unix(0, updatedNs).UTC()
	if strings.TrimSpace(verifyCmdsJSON) != "" {
		if err := json.Unmarshal([]byte(verifyCmdsJSON), &pub.VerifyCommands); err != nil {
			return domain.Publication{}, err
		}
	}
	if strings.TrimSpace(evJSON) != "" {
		if err := json.Unmarshal([]byte(evJSON), &pub.VerifyEvidence); err != nil {
			return domain.Publication{}, err
		}
	}
	return pub, nil
}

func scanPublicationWithLock(rs rowScanner) (domain.Publication, string, int64, error) {
	var (
		pub            domain.Publication
		stateStr       string
		modeStr        string
		gateKindStr    string
		draftInt       int
		prDraftInt     int
		verifiedInt    int
		verifyCmdsJSON string
		evJSON         string
		createdNs      int64
		updatedNs      int64
		lockOwner      string
		lockExpNs      int64
	)
	if err := rs.Scan(
		&pub.ID, &pub.OriginPublicationID, &pub.RunID, &pub.IntentDigest, &stateStr, &modeStr,
		&gateKindStr, &pub.PolicyDigest, &pub.CanonicalTarget,
		&pub.Publisher, &pub.APIBaseURL, &pub.RecordsDir, &pub.Channel, &pub.Repo, &pub.Remote,
		&pub.HeadBranch, &pub.BaseBranch, &pub.BaseCommit, &pub.PatchSHA256,
		&pub.ExpectedCommitSHA, &pub.CommitSHA, &pub.CommitTimestamp,
		&pub.Title, &pub.Body, &draftInt, &pub.ReservationID,
		&pub.PRID, &pub.PRNumber, &pub.PRURL, &prDraftInt,
		&verifiedInt, &verifyCmdsJSON, &pub.VerifyRunner, &evJSON, &pub.LastError,
		&createdNs, &updatedNs, &lockOwner, &lockExpNs,
	); err != nil {
		return domain.Publication{}, "", 0, err
	}
	pub.State = domain.PublicationState(stateStr)
	pub.Mode = domain.RunMode(modeStr)
	pub.GateKind = domain.GateKind(gateKindStr)
	pub.Draft = draftInt != 0
	pub.PRDraft = prDraftInt != 0
	pub.Verified = verifiedInt != 0
	pub.CreatedAt = time.Unix(0, createdNs).UTC()
	pub.UpdatedAt = time.Unix(0, updatedNs).UTC()
	if strings.TrimSpace(verifyCmdsJSON) != "" {
		if err := json.Unmarshal([]byte(verifyCmdsJSON), &pub.VerifyCommands); err != nil {
			return domain.Publication{}, "", 0, err
		}
	}
	if strings.TrimSpace(evJSON) != "" {
		if err := json.Unmarshal([]byte(evJSON), &pub.VerifyEvidence); err != nil {
			return domain.Publication{}, "", 0, err
		}
	}
	return pub, lockOwner, lockExpNs, nil
}

func verifyStoredDiffMatchesTx(ctx context.Context, tx *sql.Tx, runID, expectedPatchSHA string) error {
	var storedPatch []byte
	err := tx.QueryRowContext(ctx, `SELECT patch FROM diffs WHERE run_id=?`, runID).Scan(&storedPatch)
	if errors.Is(err, sql.ErrNoRows) || len(bytes.TrimSpace(storedPatch)) == 0 {
		return security.InvalidInputError("run has no verified diff to publish")
	}
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot verify stored run diff for publication")
	}
	sum := sha256.Sum256(storedPatch)
	if hex.EncodeToString(sum[:]) != expectedPatchSHA {
		return security.GateBlockedError("stored run diff digest does not match publication intent")
	}
	return nil
}

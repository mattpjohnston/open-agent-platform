package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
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
			count, oerr := countOutboundAndReservedSinceTx(ctx, tx, ch, now.UTC().Add(-time.Hour))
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

const publicationSelectColumns = `id, run_id, intent_digest, state, mode, gate_kind, policy_digest, canonical_target,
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
) (domain.Publication, bool, error) {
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
	lockExpNs := now.Add(lockTTL).UnixNano()

	verifyCmdsJSON, evJSON, err := s.encodePublicationJSON(pub)
	if err != nil {
		return domain.Publication{}, false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin publication attempt")
	}
	defer func() { _ = tx.Rollback() }()

	const sel = `SELECT ` + publicationSelectColumns + `, lock_owner, lock_expires_at_ns FROM publications WHERE intent_digest=?`
	existing, lockOwner, lockExp, scanErr := scanPublicationWithLock(tx.QueryRowContext(ctx, sel, pub.IntentDigest))
	if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect existing publication")
	}

	if scanErr == nil {
		if secErr := s.checkPublicationSecrets(existing); secErr != nil {
			return domain.Publication{}, false, secErr
		}
		if existing.RecordsDir != pub.RecordsDir {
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
		if lockOwner != "" && lockOwner != ownerID && lockExp > nowNs {
			return domain.Publication{}, false, security.GateBlockedError("publication is currently locked by another active publish attempt")
		}
		if derr := verifyStoredDiffMatchesTx(ctx, tx, existing.RunID, existing.PatchSHA256); derr != nil {
			return domain.Publication{}, false, derr
		}

		// Verify whether a FRESH (<1h) 'reserved' reservation exists for this intent.
		// Aged reservations (>1h) no longer count in countOutboundAndReservedSinceTx, so
		// they MUST be released and re-admitted against Chore pacing_budget before reuse.
		windowStartNs := now.Add(-time.Hour).UnixNano()
		activeResID := ""
		if existing.ReservationID != "" {
			var (
				status    string
				createdNs int64
			)
			rerr := tx.QueryRowContext(ctx, `SELECT status, created_at_ns FROM publish_reservations WHERE id=?`, existing.ReservationID).Scan(&status, &createdNs)
			if rerr == nil && status == publishReservationReserved {
				if createdNs > windowStartNs {
					activeResID = existing.ReservationID
				} else if uerr := releaseReservationTx(ctx, tx, existing.ReservationID, now); uerr != nil {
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
				} else if uerr := releaseReservationTx(ctx, tx, foundResID, now); uerr != nil {
					return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release aged intent reservation")
				}
			} else if !errors.Is(rerr, sql.ErrNoRows) {
				return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query active intent reservation")
			}
		}
		if activeResID == "" {
			if existing.Mode == domain.RunModeChore && budget != nil && budget.MaxOutboundPerChannelHour > 0 {
				count, cerr := countOutboundAndReservedSinceTx(ctx, tx, existing.Channel, now.Add(-time.Hour))
				if cerr != nil {
					return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count outbound events")
				}
				if count >= budget.MaxOutboundPerChannelHour {
					return domain.Publication{}, false, security.GateBlockedError("hourly outbound channel rate reached pacing_budget limit")
				}
			}
			if _, ierr := tx.ExecContext(ctx,
				`INSERT INTO publish_reservations (id, run_id, channel, intent_digest, status, created_at_ns, updated_at_ns) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				candidateReservationID, existing.RunID, existing.Channel, existing.IntentDigest, publishReservationReserved, nowNs, nowNs,
			); ierr != nil {
				return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist publish reservation")
			}
			activeResID = candidateReservationID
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
		if len(existing.VerifyCommands) == 0 && len(pub.VerifyCommands) > 0 {
			existing.VerifyCommands = append([]string(nil), pub.VerifyCommands...)
		}
		if existing.VerifyRunner == "" && pub.VerifyRunner != "" {
			existing.VerifyRunner = pub.VerifyRunner
		}
		existing.UpdatedAt = now

		exCmdsJSON, exEvJSON, eerr := s.encodePublicationJSON(existing)
		if eerr != nil {
			return domain.Publication{}, false, eerr
		}
		const upd = `
UPDATE publications
SET state=?, gate_kind=?, policy_digest=?, canonical_target=?, api_base_url=?, records_dir=?, reservation_id=?,
    verify_commands_json=?, verify_runner=?, verify_evidence_json=?, last_error=?,
    lock_owner=?, lock_expires_at_ns=?, updated_at_ns=?
WHERE id=?`
		if _, uerr := tx.ExecContext(ctx, upd,
			string(existing.State), string(existing.GateKind), existing.PolicyDigest, existing.CanonicalTarget,
			existing.APIBaseURL, existing.RecordsDir, existing.ReservationID,
			exCmdsJSON, existing.VerifyRunner, exEvJSON, existing.LastError,
			ownerID, lockExpNs, nowNs, existing.ID,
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
	windowStartNs := now.Add(-time.Hour).UnixNano()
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
		} else if uerr := releaseReservationTx(ctx, tx, existingResID, now); uerr != nil {
			return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release aged intent reservation")
		}
	} else if !errors.Is(rerr, sql.ErrNoRows) {
		return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect intent reservation")
	}
	if activeResID == "" {
		if pub.Mode == domain.RunModeChore && budget != nil && budget.MaxOutboundPerChannelHour > 0 {
			count, cerr := countOutboundAndReservedSinceTx(ctx, tx, pub.Channel, now.Add(-time.Hour))
			if cerr != nil {
				return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count outbound events")
			}
			if count >= budget.MaxOutboundPerChannelHour {
				return domain.Publication{}, false, security.GateBlockedError("hourly outbound channel rate reached pacing_budget limit")
			}
		}
		if _, ierr := tx.ExecContext(ctx,
			`INSERT INTO publish_reservations (id, run_id, channel, intent_digest, status, created_at_ns, updated_at_ns) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			candidateReservationID, pub.RunID, pub.Channel, pub.IntentDigest, publishReservationReserved, nowNs, nowNs,
		); ierr != nil {
			return domain.Publication{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist publish reservation")
		}
		activeResID = candidateReservationID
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

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin publication transition")
	}
	defer func() { _ = tx.Rollback() }()

	var curIntent, curStateStr, curOwner string
	err = tx.QueryRowContext(ctx,
		`SELECT intent_digest, state, lock_owner FROM publications WHERE id=?`,
		pub.ID,
	).Scan(&curIntent, &curStateStr, &curOwner)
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

	nextOwner := ownerID
	nextExpNs := pub.UpdatedAt.UTC().Add(lockTTL).UnixNano()
	switch pub.State {
	case domain.PublicationStatePublished:
		if pub.ReservationID != "" {
			if ferr := finalizeReservationCommittedTx(ctx, tx, pub.ReservationID, pub.UpdatedAt.UTC()); ferr != nil {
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
			if rerr := releaseReservationTx(ctx, tx, pub.ReservationID, pub.UpdatedAt.UTC()); rerr != nil {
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
		nextOwner, nextExpNs, pub.UpdatedAt.UTC().UnixNano(),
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

	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.ExecContext(ctx,
		`UPDATE publications SET lock_expires_at_ns=? WHERE id=? AND lock_owner=?`,
		now.UTC().Add(lockTTL).UnixNano(), pubID, ownerID,
	)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot renew publication lock")
	}
	affected, aerr := res.RowsAffected()
	if aerr != nil || affected != 1 {
		return security.GateBlockedError("publication lock ownership lost")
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
SET state=?, mode=?, gate_kind=?, policy_digest=?, canonical_target=?,
    publisher=?, api_base_url=?, records_dir=?, channel=?, repo=?, remote=?, head_branch=?, base_branch=?,
    base_commit=?, patch_sha256=?, expected_commit_sha=?, commit_sha=?, commit_timestamp=?,
    title=?, body=?, draft=?, reservation_id=?, pr_id=?, pr_number=?, pr_url=?, pr_draft=?,
    verified=?, verify_commands_json=?, verify_runner=?, verify_evidence_json=?, last_error=?, updated_at_ns=?
WHERE intent_digest=?`
		if _, uerr := tx.ExecContext(ctx, upd,
			string(pub.State), string(pub.Mode), string(pub.GateKind), pub.PolicyDigest, pub.CanonicalTarget,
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
	id, run_id, intent_digest, state, mode, gate_kind, policy_digest, canonical_target,
	publisher, api_base_url, records_dir, channel, repo, remote, head_branch, base_branch, base_commit, patch_sha256,
	expected_commit_sha, commit_sha, commit_timestamp, title, body, draft, reservation_id,
	pr_id, pr_number, pr_url, pr_draft, verified, verify_commands_json, verify_runner,
	verify_evidence_json, last_error, created_at_ns, updated_at_ns
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		if _, ierr := tx.ExecContext(ctx, ins,
			pub.ID, pub.RunID, pub.IntentDigest, string(pub.State), string(pub.Mode),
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

// ListPublications returns persisted publications for runID (or all runs if empty), newest first.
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
		pub.ID, pub.RunID, pub.IntentDigest, string(pub.State), string(pub.GateKind),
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
		&pub.ID, &pub.RunID, &pub.IntentDigest, &stateStr, &modeStr,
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
		&pub.ID, &pub.RunID, &pub.IntentDigest, &stateStr, &modeStr,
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

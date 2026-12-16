package store

import (
	"context"
	"database/sql"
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

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Gate{}, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin gate admission transaction")
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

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
	if status != publishReservationReserved {
		// Already finalized idempotently.
		return nil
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
		`SELECT COUNT(*) FROM outbound_events WHERE channel=? AND ts_ns>=?`,
		channel, sinceNs,
	).Scan(&eventsCount); err != nil {
		return 0, err
	}
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM publish_reservations WHERE channel=? AND status=? AND created_at_ns>=?`,
		channel, publishReservationReserved, sinceNs,
	).Scan(&reservedCount); err != nil {
		return 0, err
	}
	return eventsCount + reservedCount, nil
}

package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// routingClaimTimeFormat uses fixed-width 9-digit UTC nanoseconds so SQLite TEXT
// lexicographical comparisons (`expires_at <= ?` and `expires_at > ?`) are strictly
// identical to chronological ordering.
const routingClaimTimeFormat = "2006-01-02T15:04:05.000000000Z"

func formatRoutingClaimTime(t time.Time) string {
	return t.UTC().Format(routingClaimTimeFormat)
}

func parseRoutingClaimTime(raw string) (time.Time, error) {
	if t, err := time.Parse(routingClaimTimeFormat, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

// AcquireRoutingClaim atomically prunes expired claims, verifies active claims for
// claim.ProviderKey are strictly below maxActive, and inserts claim inside one
// SQLite BEGIN IMMEDIATE transaction.
func (s *SQLiteStore) AcquireRoutingClaim(ctx context.Context, claim domain.RoutingClaim, maxActive int, now time.Time) (bool, int, error) {
	if s == nil || s.db == nil {
		return false, 0, security.InvalidInputError("store is not initialized")
	}
	if maxActive <= 0 {
		return false, 0, security.InvalidInputError("routing claim max_active must be positive")
	}
	if err := claim.Validate(); err != nil {
		return false, 0, security.InvalidInputError("invalid routing claim")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{
		claim.ClaimID,
		claim.ProviderKey,
		claim.RunID,
		claim.Role,
	}, nil); err != nil {
		return false, 0, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatRoutingClaimTime(now)
	expStr := formatRoutingClaimTime(claim.ExpiresAt)
	createdStr := formatRoutingClaimTime(claim.CreatedAt)

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return false, 0, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin routing claim transaction")
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE expires_at <= ?`, nowStr); err != nil {
		return false, 0, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prune expired routing claims")
	}

	var active int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM routing_claims WHERE provider_key = ? AND expires_at > ?`,
		claim.ProviderKey, nowStr,
	).Scan(&active); err != nil {
		return false, 0, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count active routing claims")
	}

	if active >= maxActive {
		if err := tx.Commit(); err != nil {
			return false, 0, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit expired claim cleanup")
		}
		return false, active, nil
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO routing_claims (claim_id, provider_key, run_id, role, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		claim.ClaimID,
		claim.ProviderKey,
		claim.RunID,
		claim.Role,
		expStr,
		createdStr,
	); err != nil {
		return false, 0, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert routing claim")
	}

	if err := tx.Commit(); err != nil {
		return false, 0, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit routing claim")
	}
	return true, active + 1, nil
}

// ReleaseRoutingClaim deletes claimID from routing_claims (idempotent if already absent).
func (s *SQLiteStore) ReleaseRoutingClaim(ctx context.Context, claimID string) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewRoutingClaimID(claimID); err != nil {
		return security.InvalidInputError("invalid routing claim id")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.db.ExecContext(ctx, `DELETE FROM routing_claims WHERE claim_id = ?`, claimID); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release routing claim")
	}
	return nil
}

// ReleaseRunRoutingClaims deletes any routing claims associated with runID.
func (s *SQLiteStore) ReleaseRunRoutingClaims(ctx context.Context, runID string) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.db.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id = ?`, runID); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release run routing claims")
	}
	return nil
}

// ListActiveRoutingClaims returns all unexpired routing claims ordered oldest-first.
func (s *SQLiteStore) ListActiveRoutingClaims(ctx context.Context, now time.Time) ([]domain.RoutingClaim, error) {
	if s == nil || (!s.readOnly && s.db == nil) {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatRoutingClaimTime(now)

	var out []domain.RoutingClaim
	err := s.withReadOnlyConn(ctx, false, func(db *sql.DB) error {
		if s.readOnly {
			var tblCount int
			if terr := db.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='routing_claims'`,
			).Scan(&tblCount); terr != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect sqlite schema for routing claims")
			}
			if tblCount == 0 {
				return nil
			}
		}
		rows, qerr := db.QueryContext(ctx,
			`SELECT claim_id, provider_key, run_id, role, expires_at, created_at
			 FROM routing_claims
			 WHERE expires_at > ?
			 ORDER BY created_at ASC, claim_id ASC`,
			nowStr,
		)
		if qerr != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query active routing claims")
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var (
				c          domain.RoutingClaim
				runIDNull  sql.NullString
				expStr     string
				createdStr string
			)
			if serr := rows.Scan(&c.ClaimID, &c.ProviderKey, &runIDNull, &c.Role, &expStr, &createdStr); serr != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode routing claim")
			}
			c.RunID = strings.TrimSpace(runIDNull.String)
			expT, perr := parseRoutingClaimTime(expStr)
			if perr != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot parse routing claim expiry")
			}
			creT, perr := parseRoutingClaimTime(createdStr)
			if perr != nil {
				return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot parse routing claim timestamp")
			}
			c.ExpiresAt = expT
			c.CreatedAt = creT
			if _, serr := s.checkFieldsAndMapSecrets([]string{c.ClaimID, c.ProviderKey, c.RunID, c.Role}, nil); serr != nil {
				return serr
			}
			out = append(out, c)
		}
		if rerr := rows.Err(); rerr != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate routing claims")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

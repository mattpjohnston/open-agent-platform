package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// IsAuthRevoked reports whether tokenKey in namespace is durably revoked and unexpired at nowUnix.
func (s *SQLiteStore) IsAuthRevoked(ctx context.Context, namespace, tokenKey string, nowUnix int64) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	namespace = strings.TrimSpace(namespace)
	tokenKey = strings.TrimSpace(tokenKey)
	if namespace == "" || tokenKey == "" {
		return false, security.InvalidInputError("auth revocation namespace and key must not be empty")
	}
	var expUnix int64
	err := s.db.QueryRowContext(ctx,
		`SELECT exp_unix FROM auth_revocations WHERE namespace=? AND token_key=?`,
		namespace, tokenKey,
	).Scan(&expUnix)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query auth revocations")
	}
	return expUnix > nowUnix, nil
}

// RecordAuthRevocation durably records a revoked token/session digest until expUnix
// and prunes expired entries in the same namespace.
func (s *SQLiteStore) RecordAuthRevocation(ctx context.Context, namespace, tokenKey string, expUnix, nowUnix int64) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	namespace = strings.TrimSpace(namespace)
	tokenKey = strings.TrimSpace(tokenKey)
	if namespace == "" || tokenKey == "" {
		return security.InvalidInputError("auth revocation namespace and key must not be empty")
	}
	if expUnix <= nowUnix {
		return nil
	}
	if _, serr := s.checkFieldsAndMapSecrets([]string{namespace, tokenKey}, nil); serr != nil {
		return serr
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin auth revocation write")
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM auth_revocations WHERE namespace=? AND exp_unix<=?`,
		namespace, nowUnix,
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prune expired auth revocations")
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT OR REPLACE INTO auth_revocations (namespace, token_key, exp_unix) VALUES (?, ?, ?)`,
		namespace, tokenKey, expUnix,
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist auth revocation")
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit auth revocation")
	}
	tx = nil
	return nil
}

// ConsumeAuthOnce atomically marks tokenKey in namespace as consumed until expUnix.
// It returns true if tokenKey was unseen, and false if it was already consumed (replay).
func (s *SQLiteStore) ConsumeAuthOnce(ctx context.Context, namespace, tokenKey string, expUnix, nowUnix int64) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	namespace = strings.TrimSpace(namespace)
	tokenKey = strings.TrimSpace(tokenKey)
	if namespace == "" || tokenKey == "" {
		return false, security.InvalidInputError("auth replay namespace and key must not be empty")
	}
	if expUnix <= nowUnix {
		return false, nil
	}
	if _, serr := s.checkFieldsAndMapSecrets([]string{namespace, tokenKey}, nil); serr != nil {
		return false, serr
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin auth replay check")
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM auth_revocations WHERE namespace=? AND exp_unix<=?`,
		namespace, nowUnix,
	); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prune expired auth flows")
	}
	res, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO auth_revocations (namespace, token_key, exp_unix) VALUES (?, ?, ?)`,
		namespace, tokenKey, expUnix,
	)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist consumed auth flow")
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot verify consumed auth flow")
	}
	if err := tx.Commit(); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit consumed auth flow")
	}
	tx = nil
	return affected == 1, nil
}

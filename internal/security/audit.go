package security

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

const maxAuditLineBytes = 4 << 20

// AuditLog maintains an append-only JSONL boundary audit trail verified by SecretBackstop.
type AuditLog struct {
	mu       sync.Mutex
	path     string
	backstop *SecretBackstop
}

// OpenAuditLog opens or initializes an append-only JSONL AuditLog at path.
func OpenAuditLog(path string, backstop *SecretBackstop) (*AuditLog, error) {
	if strings.TrimSpace(path) == "" {
		return nil, InvalidInputError("audit log path must not be empty")
	}
	if backstop == nil {
		backstop = NewSecretBackstop()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, NewBoundaryError(ErrInvalidInput, "audit_open_failed", "cannot prepare audit log directory")
	}
	return &AuditLog{
		path:     path,
		backstop: backstop,
	}, nil
}

func checkEntryFields(backstop *SecretBackstop, entry domain.AuditEntry) error {
	for _, field := range []string{
		entry.RunID,
		entry.Actor,
		entry.Action,
		entry.Resource,
		entry.Outcome,
		entry.Provider,
		entry.Path,
		entry.Detail,
	} {
		if field == "" {
			continue
		}
		if err := backstop.Check([]byte(field)); err != nil {
			return err
		}
	}
	return nil
}

// Append validates entry, checks raw field values and marshaled JSON with SecretBackstop
// before disk I/O, and appends one JSON line.
func (l *AuditLog) Append(entry domain.AuditEntry) error {
	if l == nil {
		return InvalidInputError("audit log is nil")
	}
	if err := entry.Validate(); err != nil {
		return InvalidInputError("invalid audit entry")
	}
	if err := checkEntryFields(l.backstop, entry); err != nil {
		return err
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return InvalidInputError("cannot marshal audit entry")
	}
	if err := l.backstop.Check(line); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // user-configured audit path at host boundary (2026-12-08)
	if err != nil {
		return NewBoundaryError(ErrInvalidInput, "audit_write_failed", "cannot open audit log")
	}

	writeErr := func() error {
		if _, werr := f.Write(append(line, '\n')); werr != nil {
			return NewBoundaryError(ErrInvalidInput, "audit_write_failed", "cannot write audit entry")
		}
		if serr := f.Sync(); serr != nil {
			return NewBoundaryError(ErrInvalidInput, "audit_write_failed", "cannot sync audit log")
		}
		return nil
	}()
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return NewBoundaryError(ErrInvalidInput, "audit_write_failed", "cannot close audit log")
	}
	return nil
}

// ReadAll reads and validates every entry from the JSONL audit log, failing closed if
// any line exceeds maxAuditLineBytes, triggers SecretBackstop, or fails JSON decoding.
func (l *AuditLog) ReadAll() ([]domain.AuditEntry, error) {
	if l == nil {
		return nil, InvalidInputError("audit log is nil")
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.Open(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, NewBoundaryError(ErrInvalidInput, "audit_read_failed", "cannot open audit log")
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), maxAuditLineBytes)
	var entries []domain.AuditEntry
	for scanner.Scan() {
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed == "" {
			continue
		}
		raw := []byte(trimmed)
		if err := l.backstop.Check(raw); err != nil {
			return nil, err
		}
		var entry domain.AuditEntry
		if err := json.Unmarshal(raw, &entry); err != nil {
			return nil, InvalidInputError("corrupt audit log line")
		}
		if err := entry.Validate(); err != nil {
			return nil, InvalidInputError("invalid audit entry in log")
		}
		if err := checkEntryFields(l.backstop, entry); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, InvalidInputError("audit log line exceeds size limit")
		}
		return nil, NewBoundaryError(ErrInvalidInput, "audit_read_failed", "cannot read audit log")
	}
	return entries, nil
}

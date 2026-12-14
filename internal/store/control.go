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

func (s *SQLiteStore) checkScheduleSecrets(sched domain.Schedule) (string, string, string, error) {
	fields := make([]string, 0, 3+len(sched.Repos)+len(sched.Command))
	fields = append(fields, sched.ID, sched.Cron, sched.Harness)
	fields = append(fields, sched.Repos...)
	fields = append(fields, sched.Command...)
	labelsJSON, err := s.checkFieldsAndMapSecrets(fields, sched.Labels)
	if err != nil {
		return "", "", "", err
	}
	reposRaw, err := json.Marshal(sched.Repos)
	if err != nil {
		return "", "", "", security.InvalidInputError("cannot encode schedule repos")
	}
	cmdRaw, err := json.Marshal(sched.Command)
	if err != nil {
		return "", "", "", security.InvalidInputError("cannot encode schedule command")
	}
	return string(reposRaw), string(cmdRaw), labelsJSON, nil
}

func (s *SQLiteStore) checkSteerSecrets(msg domain.SteerMessage) error {
	_, err := s.checkFieldsAndMapSecrets([]string{msg.ID, msg.RunID, msg.Author, msg.Content}, nil)
	return err
}

// ListChildRuns returns all child runs directly spawned under parentRunID oldest-first.
func (s *SQLiteStore) ListChildRuns(ctx context.Context, parentRunID string) ([]domain.Run, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(parentRunID); err != nil {
		return nil, err
	}

	const q = `SELECT id, parent_run_id, depth, worker_id, mode, status, repo, harness, runner, exit_code, summary, created_at_ns, updated_at_ns, labels_json
FROM runs WHERE parent_run_id=? ORDER BY created_at_ns ASC, id ASC`
	rows, err := s.db.QueryContext(ctx, q, parentRunID)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query child runs")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.Run
	for rows.Next() {
		r, scanErr := scanRun(rows)
		if scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode child run")
		}
		if _, serr := s.checkRunSecrets(r); serr != nil {
			return nil, serr
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate child runs")
	}
	return out, nil
}

// UpsertSchedule persists or updates a validated recurring chore schedule.
func (s *SQLiteStore) UpsertSchedule(ctx context.Context, sched domain.Schedule) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := sched.Validate(); err != nil {
		return security.InvalidInputError("invalid schedule record")
	}
	reposJSON, cmdJSON, labelsJSON, err := s.checkScheduleSecrets(sched)
	if err != nil {
		return err
	}

	var enabledInt int
	if sched.Enabled {
		enabledInt = 1
	}
	var lastRunNs int64
	if !sched.LastRunAt.IsZero() {
		lastRunNs = sched.LastRunAt.UTC().UnixNano()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO schedules (id, cron, repos_json, mode, harness, command_json, labels_json, enabled, last_run_at_ns, created_at_ns)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	cron=excluded.cron,
	repos_json=excluded.repos_json,
	mode=excluded.mode,
	harness=excluded.harness,
	command_json=excluded.command_json,
	labels_json=excluded.labels_json,
	enabled=excluded.enabled,
	last_run_at_ns=excluded.last_run_at_ns`
	if _, err := s.db.ExecContext(ctx, q,
		sched.ID,
		sched.Cron,
		reposJSON,
		string(sched.Mode),
		sched.Harness,
		cmdJSON,
		labelsJSON,
		enabledInt,
		lastRunNs,
		sched.CreatedAt.UTC().UnixNano(),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot upsert schedule record")
	}
	return nil
}

// GetSchedule fetches one recurring schedule by ID, checking secrets on read.
func (s *SQLiteStore) GetSchedule(ctx context.Context, scheduleID string) (domain.Schedule, bool, error) {
	if s == nil || s.db == nil {
		return domain.Schedule{}, false, security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewScheduleID(scheduleID); err != nil {
		return domain.Schedule{}, false, security.InvalidInputError("invalid schedule id")
	}

	const q = `SELECT id, cron, repos_json, mode, harness, command_json, labels_json, enabled, last_run_at_ns, created_at_ns FROM schedules WHERE id=?`
	sched, err := scanSchedule(s.db.QueryRowContext(ctx, q, scheduleID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Schedule{}, false, nil
	}
	if err != nil {
		return domain.Schedule{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read schedule record")
	}
	if _, _, _, serr := s.checkScheduleSecrets(sched); serr != nil {
		return domain.Schedule{}, false, serr
	}
	return sched, true, nil
}

// ListSchedules returns all stored schedules sorted oldest-first.
func (s *SQLiteStore) ListSchedules(ctx context.Context) ([]domain.Schedule, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}

	const q = `SELECT id, cron, repos_json, mode, harness, command_json, labels_json, enabled, last_run_at_ns, created_at_ns FROM schedules ORDER BY created_at_ns ASC, id ASC`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query schedules")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.Schedule
	for rows.Next() {
		sched, scanErr := scanSchedule(rows)
		if scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode schedule record")
		}
		if _, _, _, serr := s.checkScheduleSecrets(sched); serr != nil {
			return nil, serr
		}
		out = append(out, sched)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate schedules")
	}
	return out, nil
}

// DeleteSchedule deletes one schedule by ID.
func (s *SQLiteStore) DeleteSchedule(ctx context.Context, scheduleID string) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewScheduleID(scheduleID); err != nil {
		return security.InvalidInputError("invalid schedule id")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.ExecContext(ctx, `DELETE FROM schedules WHERE id=?`, scheduleID)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot delete schedule record")
	}
	affected, err := res.RowsAffected()
	if err != nil || affected == 0 {
		return security.InvalidInputError("schedule not found")
	}
	return nil
}

// AppendSteer appends one validated, secret-checked mid-run guidance message.
func (s *SQLiteStore) AppendSteer(ctx context.Context, msg domain.SteerMessage) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := msg.Validate(); err != nil {
		return security.InvalidInputError("invalid steer message")
	}
	if err := s.checkSteerSecrets(msg); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO steer_messages (id, run_id, seq, author, content, created_at_ns) VALUES (?, ?, ?, ?, ?, ?)`
	if _, err := s.db.ExecContext(ctx, q,
		msg.ID,
		msg.RunID,
		msg.Seq,
		msg.Author,
		msg.Content,
		msg.CreatedAt.UTC().UnixNano(),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert steer message")
	}
	return nil
}

// ListSteer returns chronological mid-run guidance messages for runID strictly after afterSeq.
func (s *SQLiteStore) ListSteer(ctx context.Context, runID string, afterSeq int64) ([]domain.SteerMessage, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return nil, err
	}

	const q = `SELECT id, run_id, seq, author, content, created_at_ns FROM steer_messages WHERE run_id=? AND seq>? ORDER BY seq ASC`
	rows, err := s.db.QueryContext(ctx, q, runID, afterSeq)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query steer messages")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.SteerMessage
	for rows.Next() {
		var (
			msg       domain.SteerMessage
			createdNs int64
		)
		if scanErr := rows.Scan(&msg.ID, &msg.RunID, &msg.Seq, &msg.Author, &msg.Content, &createdNs); scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode steer message")
		}
		msg.CreatedAt = time.Unix(0, createdNs).UTC()
		if serr := s.checkSteerSecrets(msg); serr != nil {
			return nil, serr
		}
		out = append(out, msg)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate steer messages")
	}
	return out, nil
}

// RecordDeliveryIfNew atomically records a webhook delivery ID and returns false on replay.
func (s *SQLiteStore) RecordDeliveryIfNew(ctx context.Context, source, deliveryID string, at time.Time) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	source = strings.TrimSpace(source)
	if source == "" {
		return false, security.InvalidInputError("webhook source must not be empty")
	}
	if _, err := domain.NewTriggerID(deliveryID); err != nil {
		return false, security.InvalidInputError("invalid webhook delivery id")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{source, deliveryID}, nil); err != nil {
		return false, err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO webhook_deliveries (source, delivery_id, received_at_ns) VALUES (?, ?, ?)`,
		source, deliveryID, at.UTC().UnixNano(),
	)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot record webhook delivery")
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot inspect webhook delivery result")
	}
	return affected > 0, nil
}

func scanSchedule(rs rowScanner) (domain.Schedule, error) {
	var (
		sched      domain.Schedule
		reposJSON  string
		modeStr    string
		cmdJSON    string
		labelsJSON string
		enabledInt int
		lastRunNs  int64
		createdNs  int64
	)
	if err := rs.Scan(
		&sched.ID,
		&sched.Cron,
		&reposJSON,
		&modeStr,
		&sched.Harness,
		&cmdJSON,
		&labelsJSON,
		&enabledInt,
		&lastRunNs,
		&createdNs,
	); err != nil {
		return domain.Schedule{}, err
	}
	sched.Mode = domain.RunMode(modeStr)
	sched.Enabled = enabledInt != 0
	sched.CreatedAt = time.Unix(0, createdNs).UTC()
	if lastRunNs > 0 {
		sched.LastRunAt = time.Unix(0, lastRunNs).UTC()
	}
	if err := json.Unmarshal([]byte(reposJSON), &sched.Repos); err != nil {
		return domain.Schedule{}, err
	}
	if err := json.Unmarshal([]byte(cmdJSON), &sched.Command); err != nil {
		return domain.Schedule{}, err
	}
	if labelsJSON != "" {
		if err := json.Unmarshal([]byte(labelsJSON), &sched.Labels); err != nil {
			return domain.Schedule{}, err
		}
	}
	return sched, nil
}

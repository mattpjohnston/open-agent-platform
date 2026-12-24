package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"os"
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

	const q = `SELECT ` + runSelectColumns + `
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
		if _, _, _, serr := s.checkRunSecrets(r); serr != nil {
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

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO schedules (id, cron, repos_json, mode, harness, command_json, labels_json, enabled, last_run_at_ns, created_at_ns)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
ON CONFLICT(id) DO UPDATE SET
	cron=excluded.cron,
	repos_json=excluded.repos_json,
	mode=excluded.mode,
	harness=excluded.harness,
	command_json=excluded.command_json,
	labels_json=excluded.labels_json,
	enabled=excluded.enabled`
	if _, err := s.db.ExecContext(ctx, q,
		sched.ID,
		sched.Cron,
		reposJSON,
		string(sched.Mode),
		sched.Harness,
		cmdJSON,
		labelsJSON,
		enabledInt,
		sched.CreatedAt.UTC().UnixNano(),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot upsert schedule record")
	}
	return nil
}

// SetScheduleEnabled atomically updates only the enabled state of an existing schedule
// without overwriting concurrent edits or resurrecting a deleted schedule.
func (s *SQLiteStore) SetScheduleEnabled(ctx context.Context, scheduleID string, enabled bool) (domain.Schedule, bool, error) {
	if s == nil || s.db == nil {
		return domain.Schedule{}, false, security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewScheduleID(scheduleID); err != nil {
		return domain.Schedule{}, false, security.InvalidInputError("invalid schedule id")
	}
	var enabledInt int
	if enabled {
		enabledInt = 1
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.Schedule{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin schedule toggle transaction")
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `UPDATE schedules SET enabled=? WHERE id=?`, enabledInt, scheduleID)
	if err != nil {
		return domain.Schedule{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update schedule enabled state")
	}
	affected, err := res.RowsAffected()
	if err != nil || affected == 0 {
		return domain.Schedule{}, false, nil
	}
	const selQ = `SELECT id, cron, repos_json, mode, harness, command_json, labels_json, enabled, last_run_at_ns, created_at_ns FROM schedules WHERE id=?`
	sched, err := scanSchedule(tx.QueryRowContext(ctx, selQ, scheduleID))
	if err != nil {
		return domain.Schedule{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read updated schedule record")
	}
	if _, _, _, serr := s.checkScheduleSecrets(sched); serr != nil {
		return domain.Schedule{}, false, serr
	}
	if err := tx.Commit(); err != nil {
		return domain.Schedule{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit schedule toggle")
	}
	return sched, true, nil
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

func (s *SQLiteStore) validateAndCheckQueuedJob(job QueuedJobRecord) (string, string, string, error) {
	if err := validateRunID(job.RunID); err != nil {
		return "", "", "", err
	}
	if !job.Mode.Valid() {
		return "", "", "", security.InvalidInputError("queued job mode must be craft or chore")
	}
	if strings.TrimSpace(job.Repo) == "" {
		return "", "", "", security.InvalidInputError("queued job repo must not be empty")
	}
	if len(job.Command) == 0 || strings.TrimSpace(job.Command[0]) == "" {
		return "", "", "", security.InvalidInputError("queued job command must not be empty")
	}
	switch job.State {
	case "queued", "paused", "leased", "done":
	default:
		return "", "", "", security.InvalidInputError("invalid queued job state")
	}
	if job.WorkerID != "" {
		if _, err := domain.NewWorkerID(job.WorkerID); err != nil {
			return "", "", "", security.InvalidInputError("invalid queued job worker id")
		}
	}
	fields := make([]string, 0, 6+len(job.Command))
	fields = append(fields, job.RunID, job.Repo, job.Harness, job.Prompt, job.State, job.LeaseID, job.WorkerID)
	fields = append(fields, job.Command...)
	reqLabelsJSON, err := s.checkFieldsAndMapSecrets(fields, job.RequiredLabels)
	if err != nil {
		return "", "", "", err
	}
	envJSON, err := s.checkFieldsAndMapSecrets(nil, job.Env)
	if err != nil {
		return "", "", "", err
	}
	cmdRaw, err := json.Marshal(job.Command)
	if err != nil {
		return "", "", "", security.InvalidInputError("cannot encode queued job command")
	}
	return string(cmdRaw), reqLabelsJSON, envJSON, nil
}

func (s *SQLiteStore) checkQueuedJobSecrets(job QueuedJobRecord) error {
	_, _, _, err := s.validateAndCheckQueuedJob(job)
	return err
}

func scanQueuedJob(rs rowScanner) (QueuedJobRecord, error) {
	var (
		job           QueuedJobRecord
		modeStr       string
		cmdJSON       string
		reqLabelsJSON string
		envJSON       string
		enqueuedNs    int64
		leasedNs      int64
	)
	if err := rs.Scan(
		&job.RunID,
		&modeStr,
		&job.Repo,
		&job.Harness,
		&cmdJSON,
		&job.Prompt,
		&reqLabelsJSON,
		&envJSON,
		&job.State,
		&job.LeaseID,
		&job.WorkerID,
		&enqueuedNs,
		&leasedNs,
	); err != nil {
		return QueuedJobRecord{}, err
	}
	job.Mode = domain.RunMode(modeStr)
	job.EnqueuedAt = time.Unix(0, enqueuedNs).UTC()
	if leasedNs > 0 {
		job.LeasedAt = time.Unix(0, leasedNs).UTC()
	}
	if err := json.Unmarshal([]byte(cmdJSON), &job.Command); err != nil {
		return QueuedJobRecord{}, err
	}
	if reqLabelsJSON != "" {
		if err := json.Unmarshal([]byte(reqLabelsJSON), &job.RequiredLabels); err != nil {
			return QueuedJobRecord{}, err
		}
	}
	if envJSON != "" {
		if err := json.Unmarshal([]byte(envJSON), &job.Env); err != nil {
			return QueuedJobRecord{}, err
		}
	}
	return job, nil
}

type preparedRunJob struct {
	run           domain.Run
	labelsJSON    string
	usageJSON     string
	routingJSON   string
	job           QueuedJobRecord
	cmdJSON       string
	reqLabelsJSON string
	envJSON       string
}

func (s *SQLiteStore) prepareRunsAndJobs(runs []domain.Run, jobs []QueuedJobRecord) ([]preparedRunJob, error) {
	if len(runs) == 0 || len(runs) != len(jobs) {
		return nil, security.InvalidInputError("runs and queued jobs must be matching non-empty slices")
	}
	out := make([]preparedRunJob, len(runs))
	for i := range runs {
		run := runs[i]
		job := jobs[i]
		if err := validateRunID(run.ID); err != nil {
			return nil, err
		}
		if run.ID != job.RunID {
			return nil, security.InvalidInputError("queued job run_id mismatch")
		}
		if err := run.Validate(); err != nil {
			return nil, security.InvalidInputError("invalid run record")
		}
		if run.UpdatedAt.IsZero() {
			run.UpdatedAt = run.CreatedAt
		}
		if job.EnqueuedAt.IsZero() {
			job.EnqueuedAt = run.CreatedAt
		}
		labelsJSON, usageJSON, routingJSON, err := s.checkRunSecrets(run)
		if err != nil {
			return nil, err
		}
		cmdJSON, reqLabelsJSON, envJSON, err := s.validateAndCheckQueuedJob(job)
		if err != nil {
			return nil, err
		}
		out[i] = preparedRunJob{
			run:           run,
			labelsJSON:    labelsJSON,
			usageJSON:     usageJSON,
			routingJSON:   routingJSON,
			job:           job,
			cmdJSON:       cmdJSON,
			reqLabelsJSON: reqLabelsJSON,
			envJSON:       envJSON,
		}
	}
	return out, nil
}

func (s *SQLiteStore) insertPreparedRunJobsTx(ctx context.Context, tx *sql.Tx, items []preparedRunJob) error {
	const insRun = `INSERT INTO runs (id, parent_run_id, depth, worker_id, mode, status, repo, harness, runner, exit_code, summary, created_at_ns, updated_at_ns, labels_json, usage_json, routing_decision_json)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	const insJob = `INSERT INTO queued_jobs (run_id, mode, repo, harness, command_json, prompt, required_labels_json, env_json, state, lease_id, worker_id, enqueued_at_ns, leased_at_ns)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	for _, item := range items {
		if err := os.MkdirAll(s.runArtifactDir(item.run.ID), 0o700); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot prepare run artifact directory")
		}
		if _, err := tx.ExecContext(ctx, insRun,
			item.run.ID,
			item.run.ParentRunID,
			item.run.Depth,
			item.run.WorkerID,
			string(item.run.Mode),
			string(item.run.Status),
			item.run.Repo,
			item.run.Harness,
			item.run.Runner,
			item.run.ExitCode,
			item.run.Summary,
			item.run.CreatedAt.UTC().UnixNano(),
			item.run.UpdatedAt.UTC().UnixNano(),
			item.labelsJSON,
			item.usageJSON,
			item.routingJSON,
		); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert run record")
		}
		var leasedNs int64
		if !item.job.LeasedAt.IsZero() {
			leasedNs = item.job.LeasedAt.UTC().UnixNano()
		}
		if _, err := tx.ExecContext(ctx, insJob,
			item.job.RunID,
			string(item.job.Mode),
			item.job.Repo,
			item.job.Harness,
			item.cmdJSON,
			item.job.Prompt,
			item.reqLabelsJSON,
			item.envJSON,
			item.job.State,
			item.job.LeaseID,
			item.job.WorkerID,
			item.job.EnqueuedAt.UTC().UnixNano(),
			leasedNs,
		); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert queued job record")
		}
	}
	return nil
}

// CreateQueuedRuns atomically persists pending Run records and their durable queue jobs.
func (s *SQLiteStore) CreateQueuedRuns(ctx context.Context, runs []domain.Run, jobs []QueuedJobRecord) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	items, err := s.prepareRunsAndJobs(runs, jobs)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin queued runs transaction")
	}
	defer func() { _ = tx.Rollback() }()

	if err := s.insertPreparedRunJobsTx(ctx, tx, items); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit queued runs")
	}
	return nil
}

// CreateWebhookRuns atomically records authenticated webhook replay key(s) and persists durable jobs.
// If any supplied replay key (delivery ID or authenticated body digest) was already seen, the
// entire transaction rolls back and returns (false, nil).
func (s *SQLiteStore) CreateWebhookRuns(ctx context.Context, source, deliveryKey string, receivedAt time.Time, runs []domain.Run, jobs []QueuedJobRecord, extraReplayKeys ...string) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	source = strings.TrimSpace(source)
	deliveryKey = strings.TrimSpace(deliveryKey)
	if source == "" || deliveryKey == "" {
		return false, security.InvalidInputError("webhook source and delivery key must not be empty")
	}
	keys := make([]string, 0, 1+len(extraReplayKeys))
	seenKeys := make(map[string]struct{}, 1+len(extraReplayKeys))
	addKey := func(raw string) error {
		k := strings.TrimSpace(raw)
		if k == "" {
			return security.InvalidInputError("webhook delivery key must not be empty")
		}
		if _, err := domain.NewTriggerID(k); err != nil {
			return security.InvalidInputError("invalid webhook delivery key")
		}
		if _, dup := seenKeys[k]; dup {
			return nil
		}
		seenKeys[k] = struct{}{}
		keys = append(keys, k)
		return nil
	}
	if err := addKey(deliveryKey); err != nil {
		return false, err
	}
	for _, extra := range extraReplayKeys {
		if strings.TrimSpace(extra) == "" {
			continue
		}
		if err := addKey(extra); err != nil {
			return false, err
		}
	}
	secretFields := make([]string, 0, 1+len(keys))
	secretFields = append(secretFields, source)
	secretFields = append(secretFields, keys...)
	if _, err := s.checkFieldsAndMapSecrets(secretFields, nil); err != nil {
		return false, err
	}
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}
	items, err := s.prepareRunsAndJobs(runs, jobs)
	if err != nil {
		return false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin webhook transaction")
	}
	defer func() { _ = tx.Rollback() }()

	receivedNs := receivedAt.UTC().UnixNano()
	for _, k := range keys {
		res, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO webhook_deliveries (source, delivery_id, received_at_ns) VALUES (?, ?, ?)`,
			source, k, receivedNs,
		)
		if err != nil {
			return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot record webhook delivery")
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot inspect webhook delivery result")
		}
		if affected == 0 {
			return false, nil
		}
	}

	if err := s.insertPreparedRunJobsTx(ctx, tx, items); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit webhook runs")
	}
	return true, nil
}

// ClaimScheduleRuns atomically claims one UTC minute execution slot for scheduleID and creates its durable runs.
func (s *SQLiteStore) ClaimScheduleRuns(ctx context.Context, scheduleID string, minute time.Time, runs []domain.Run, jobs []QueuedJobRecord) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewScheduleID(scheduleID); err != nil {
		return false, security.InvalidInputError("invalid schedule id")
	}
	if minute.IsZero() {
		minute = time.Now().UTC()
	}
	minSlot := minute.UTC().Truncate(time.Minute)
	minUnix := minSlot.Unix()

	items, err := s.prepareRunsAndJobs(runs, jobs)
	if err != nil {
		return false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin schedule claim transaction")
	}
	defer func() { _ = tx.Rollback() }()

	var enabledInt int
	err = tx.QueryRowContext(ctx, `SELECT enabled FROM schedules WHERE id=?`, scheduleID).Scan(&enabledInt)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && enabledInt == 0) {
		return false, nil
	}
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot check schedule state")
	}

	res, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO schedule_claims (schedule_id, minute_unix, claimed_at_ns) VALUES (?, ?, ?)`,
		scheduleID, minUnix, minSlot.UnixNano(),
	)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot claim schedule minute")
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot inspect schedule claim result")
	}
	if affected == 0 {
		return false, nil
	}

	if err := s.insertPreparedRunJobsTx(ctx, tx, items); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE schedules SET last_run_at_ns=? WHERE id=?`, minSlot.UnixNano(), scheduleID); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update schedule timestamp")
	}
	if err := tx.Commit(); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit schedule claim")
	}
	return true, nil
}

// CreateSpawnChild atomically enforces parent state, depth, and fanout caps before persisting child, queued job, and gate.
func (s *SQLiteStore) CreateSpawnChild(ctx context.Context, parentRunID string, pol domain.SpawnPolicy, child domain.Run, job QueuedJobRecord, approvalGate *domain.Gate) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(parentRunID); err != nil {
		return err
	}
	if err := pol.Validate(); err != nil {
		return security.InvalidInputError("invalid spawn policy")
	}
	if pol.RequireApproval && approvalGate == nil {
		return security.InvalidInputError("spawn requires approval gate")
	}
	if approvalGate != nil {
		job.State = "paused"
		if err := approvalGate.Validate(); err != nil || approvalGate.RunID != child.ID {
			return security.InvalidInputError("invalid spawn approval gate")
		}
	} else {
		job.State = "queued"
	}

	items, err := s.prepareRunsAndJobs([]domain.Run{child}, []QueuedJobRecord{job})
	if err != nil {
		return err
	}
	var gateMetaJSON string
	if approvalGate != nil {
		gateMetaJSON, err = s.checkGateSecrets(*approvalGate)
		if err != nil {
			return err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin spawn transaction")
	}
	defer func() { _ = tx.Rollback() }()

	var (
		parentStatusStr string
		parentDepth     int
	)
	err = tx.QueryRowContext(ctx, `SELECT status, depth FROM runs WHERE id=?`, parentRunID).Scan(&parentStatusStr, &parentDepth)
	if errors.Is(err, sql.ErrNoRows) {
		return security.InvalidInputError("parent run not found")
	}
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read parent run")
	}
	if domain.RunStatus(parentStatusStr).IsTerminal() {
		return security.SpawnBlockedError("cannot spawn child under finished parent run")
	}
	if child.ParentRunID != parentRunID || child.Depth != parentDepth+1 {
		return security.InvalidInputError("child depth or parent reference mismatch")
	}

	var existingChildren int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE parent_run_id=?`, parentRunID).Scan(&existingChildren); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot count child runs")
	}
	boundCheck := pol
	boundCheck.RequireApproval = false
	if err := boundCheck.CanSpawn(parentDepth, existingChildren, true); err != nil {
		return security.SpawnBlockedError("spawn depth or fanout limit exceeded")
	}

	if err := s.insertPreparedRunJobsTx(ctx, tx, items); err != nil {
		return err
	}
	if approvalGate != nil {
		const insGate = `INSERT INTO gates (id, run_id, kind, decision, assignee, channel, reason, resolution_note, metadata_json, created_at_ns, resolved_at_ns, resolved_by)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		var resolvedNs int64
		if !approvalGate.ResolvedAt.IsZero() {
			resolvedNs = approvalGate.ResolvedAt.UTC().UnixNano()
		}
		if _, err := tx.ExecContext(ctx, insGate,
			approvalGate.ID,
			approvalGate.RunID,
			string(approvalGate.Kind),
			string(approvalGate.Decision),
			approvalGate.Assignee,
			approvalGate.Channel,
			approvalGate.Reason,
			approvalGate.ResolutionNote,
			gateMetaJSON,
			approvalGate.CreatedAt.UTC().UnixNano(),
			resolvedNs,
			approvalGate.ResolvedBy,
		); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert spawn gate")
		}
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit spawn child")
	}
	return nil
}

// ResolveGateAndResumeSpawn atomically resolves a gate and either promotes a paused child job to queued or cancels it.
func (s *SQLiteStore) ResolveGateAndResumeSpawn(ctx context.Context, gateID string, decision domain.GateDecision, actor, note string, at time.Time) (domain.Gate, *QueuedJobRecord, error) {
	if s == nil || s.db == nil {
		return domain.Gate{}, nil, security.InvalidInputError("store is not initialized")
	}
	if err := validateGateID(gateID); err != nil {
		return domain.Gate{}, nil, err
	}
	if decision != domain.GateDecisionApproved && decision != domain.GateDecisionRejected {
		return domain.Gate{}, nil, security.InvalidInputError("gate resolution must be approved or rejected")
	}
	if strings.TrimSpace(actor) == "" {
		return domain.Gate{}, nil, security.InvalidInputError("gate resolver must not be empty")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	if _, serr := s.checkFieldsAndMapSecrets([]string{actor, note}, nil); serr != nil {
		return domain.Gate{}, nil, serr
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return domain.Gate{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin gate resolution transaction")
	}
	defer func() { _ = tx.Rollback() }()

	const selGate = `SELECT id, run_id, kind, decision, assignee, channel, reason, resolution_note, metadata_json, created_at_ns, resolved_at_ns, resolved_by FROM gates WHERE id=?`
	cur, err := scanGate(tx.QueryRowContext(ctx, selGate, gateID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Gate{}, nil, security.InvalidInputError("gate not found")
	}
	if err != nil {
		return domain.Gate{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read gate record")
	}
	if _, serr := s.checkGateSecrets(cur); serr != nil {
		return domain.Gate{}, nil, serr
	}
	if err := security.CheckInvariant(cur.Decision.CanTransitionTo(decision), "illegal gate decision transition"); err != nil {
		return domain.Gate{}, nil, err
	}
	if err := cur.Resolve(decision, actor, note, at); err != nil {
		return domain.Gate{}, nil, security.InvalidInputError("invalid gate resolution")
	}

	const updGate = `UPDATE gates SET decision=?, resolved_at_ns=?, resolved_by=?, resolution_note=? WHERE id=?`
	if _, err := tx.ExecContext(ctx, updGate,
		string(cur.Decision),
		cur.ResolvedAt.UTC().UnixNano(),
		cur.ResolvedBy,
		cur.ResolutionNote,
		cur.ID,
	); err != nil {
		return domain.Gate{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update gate record")
	}

	var resumedJob *QueuedJobRecord
	if cur.Metadata["action"] == "spawn" {
		childID := cur.Metadata["child_run_id"]
		if childID == "" {
			childID = cur.RunID
		}
		const selJob = `SELECT run_id, mode, repo, harness, command_json, prompt, required_labels_json, env_json, state, lease_id, worker_id, enqueued_at_ns, leased_at_ns FROM queued_jobs WHERE run_id=?`
		job, jerr := scanQueuedJob(tx.QueryRowContext(ctx, selJob, childID))
		if jerr == nil {
			if serr := s.checkQueuedJobSecrets(job); serr != nil {
				return domain.Gate{}, nil, serr
			}
			var runStatusStr string
			if rerr := tx.QueryRowContext(ctx, `SELECT status FROM runs WHERE id=?`, childID).Scan(&runStatusStr); rerr != nil {
				return domain.Gate{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read child run state")
			}
			runStatus := domain.RunStatus(runStatusStr)
			if job.State == "paused" {
				if decision == domain.GateDecisionApproved {
					if runStatus == domain.RunStatusPending {
						if _, uerr := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='queued' WHERE run_id=? AND state='paused'`, childID); uerr != nil {
							return domain.Gate{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot resume spawned job")
						}
						job.State = "queued"
						cp := job
						resumedJob = &cp
					} else {
						if _, uerr := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done' WHERE run_id=?`, childID); uerr != nil {
							return domain.Gate{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize paused job")
						}
					}
				} else {
					if _, uerr := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done' WHERE run_id=?`, childID); uerr != nil {
						return domain.Gate{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize rejected job")
					}
					if !runStatus.IsTerminal() && runStatus.CanTransitionTo(domain.RunStatusCancelled) {
						if _, uerr := tx.ExecContext(ctx, `UPDATE runs SET status=?, summary=?, updated_at_ns=? WHERE id=?`,
							string(domain.RunStatusCancelled), "spawn rejected at gate", at.UTC().UnixNano(), childID,
						); uerr != nil {
							return domain.Gate{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot cancel rejected child run")
						}
					}
				}
			}
		} else if !errors.Is(jerr, sql.ErrNoRows) {
			return domain.Gate{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read paused spawn job")
		}
	}

	if err := tx.Commit(); err != nil {
		return domain.Gate{}, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit gate resolution")
	}
	return cur, resumedJob, nil
}

// ListRecoverableJobs finalizes stale running/terminal leases and returns pending queued/leased jobs for recovery.
func (s *SQLiteStore) ListRecoverableJobs(ctx context.Context) ([]QueuedJobRecord, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin recovery transaction")
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`UPDATE queued_jobs SET state='done'
		 WHERE state != 'done' AND EXISTS (
			SELECT 1 FROM runs r WHERE r.id = queued_jobs.run_id
			AND r.status IN (?, ?, ?, ?)
		 )`,
		string(domain.RunStatusSucceeded),
		string(domain.RunStatusFailed),
		string(domain.RunStatusCancelled),
		string(domain.RunStatusBlocked),
	); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot close terminal queued jobs")
	}

	nowNs := time.Now().UTC().UnixNano()
	if _, err := tx.ExecContext(ctx,
		`UPDATE runs SET status=?, summary=?, updated_at_ns=?
		 WHERE status=? AND EXISTS (
			SELECT 1 FROM queued_jobs j WHERE j.run_id = runs.id AND j.state='leased' AND j.cancel_requested=1 AND j.lease_expires_at_ns > 0 AND j.lease_expires_at_ns <= ?
		 )`,
		string(domain.RunStatusCancelled), "cancelled before server restart", nowNs,
		string(domain.RunStatusPending), nowNs,
	); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize cancelled leased jobs")
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE runs SET status=?, summary=?, updated_at_ns=?
		 WHERE status=? AND EXISTS (
			SELECT 1 FROM queued_jobs j WHERE j.run_id = runs.id AND j.state='leased' AND j.cancel_requested=1 AND j.lease_expires_at_ns > 0 AND j.lease_expires_at_ns <= ?
		 )`,
		string(domain.RunStatusCancelled), "cancelled by operator", nowNs,
		string(domain.RunStatusRunning), nowNs,
	); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize cancelled running jobs")
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE runs SET status=?, summary=?, updated_at_ns=?
		 WHERE status=? AND EXISTS (
			SELECT 1 FROM queued_jobs j WHERE j.run_id = runs.id AND j.state='leased' AND j.cancel_requested=0 AND j.lease_expires_at_ns > 0 AND j.lease_expires_at_ns <= ?
		 )`,
		string(domain.RunStatusFailed), "server restarted before run completed", nowNs,
		string(domain.RunStatusRunning), nowNs,
	); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize interrupted running jobs")
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE queued_jobs SET state='done'
		 WHERE state='leased' AND EXISTS (
			SELECT 1 FROM runs r WHERE r.id = queued_jobs.run_id AND r.status != ?
		 ) AND lease_expires_at_ns > 0 AND lease_expires_at_ns <= ?`,
		string(domain.RunStatusPending), nowNs,
	); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot close stale leases")
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE queued_jobs SET state='queued', lease_id='', worker_id='', leased_at_ns=0, lease_expires_at_ns=0, last_worker_event_seq=0, last_delivered_steer_seq=0
		 WHERE state='leased' AND lease_expires_at_ns > 0 AND lease_expires_at_ns <= ? AND EXISTS (
			SELECT 1 FROM runs r WHERE r.id = queued_jobs.run_id AND r.status=?
		 )`,
		nowNs, string(domain.RunStatusPending),
	); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot reset pending leased jobs")
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE runs SET worker_id=''
		 WHERE status=? AND worker_id != '' AND NOT EXISTS (
			SELECT 1 FROM queued_jobs j WHERE j.run_id = runs.id AND j.state='leased' AND (j.lease_expires_at_ns = 0 OR j.lease_expires_at_ns > ?)
		 )`,
		string(domain.RunStatusPending), nowNs,
	); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot clear stale pending worker assignment")
	}

	// Reclaim any routing claims left behind by runs finalized during crash/restart recovery.
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM routing_claims
		 WHERE run_id != '' AND EXISTS (
			SELECT 1 FROM runs r WHERE r.id = routing_claims.run_id
			AND r.status IN (?, ?, ?, ?)
		 )`,
		string(domain.RunStatusSucceeded),
		string(domain.RunStatusFailed),
		string(domain.RunStatusCancelled),
		string(domain.RunStatusBlocked),
	); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release terminal run routing claims during recovery")
	}

	const sel = `SELECT j.run_id, j.mode, j.repo, j.harness, j.command_json, j.prompt, j.required_labels_json, j.env_json, j.state, j.lease_id, j.worker_id, j.enqueued_at_ns, j.leased_at_ns
FROM queued_jobs j
JOIN runs r ON r.id = j.run_id
WHERE j.state='queued' AND r.status=?
ORDER BY j.enqueued_at_ns ASC, j.run_id ASC`
	rows, err := tx.QueryContext(ctx, sel, string(domain.RunStatusPending))
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query recoverable jobs")
	}
	var out []QueuedJobRecord
	for rows.Next() {
		job, serr := scanQueuedJob(rows)
		if serr != nil {
			_ = rows.Close()
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode recoverable job")
		}
		if secErr := s.checkQueuedJobSecrets(job); secErr != nil {
			_ = rows.Close()
			return nil, secErr
		}
		out = append(out, job)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate recoverable jobs")
	}
	_ = rows.Close()

	if err := tx.Commit(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit recovery query")
	}
	return out, nil
}

// LeaseQueuedJob atomically transitions a pending queued job to leased for workerID/leaseID.
func (s *SQLiteStore) LeaseQueuedJob(ctx context.Context, runID, workerID, leaseID string, at time.Time) (QueuedJobRecord, bool, error) {
	if s == nil || s.db == nil {
		return QueuedJobRecord{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return QueuedJobRecord{}, false, err
	}
	if _, err := domain.NewWorkerID(workerID); err != nil {
		return QueuedJobRecord{}, false, security.InvalidInputError("invalid worker id")
	}
	if strings.TrimSpace(leaseID) == "" {
		return QueuedJobRecord{}, false, security.InvalidInputError("lease id must not be empty")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{leaseID}, nil); err != nil {
		return QueuedJobRecord{}, false, err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin lease transaction")
	}
	defer func() { _ = tx.Rollback() }()

	var statusStr string
	err = tx.QueryRowContext(ctx, `SELECT status FROM runs WHERE id=?`, runID).Scan(&statusStr)
	if errors.Is(err, sql.ErrNoRows) {
		return QueuedJobRecord{}, false, nil
	}
	if err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read run state for lease")
	}
	status := domain.RunStatus(statusStr)
	if status != domain.RunStatusPending {
		if status.IsTerminal() {
			_, _ = tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done' WHERE run_id=?`, runID)
			_ = tx.Commit()
		}
		return QueuedJobRecord{}, false, nil
	}

	const selJob = `SELECT run_id, mode, repo, harness, command_json, prompt, required_labels_json, env_json, state, lease_id, worker_id, enqueued_at_ns, leased_at_ns FROM queued_jobs WHERE run_id=?`
	job, err := scanQueuedJob(tx.QueryRowContext(ctx, selJob, runID))
	if errors.Is(err, sql.ErrNoRows) || (err == nil && job.State != "queued") {
		return QueuedJobRecord{}, false, nil
	}
	if err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read queued job")
	}
	if serr := s.checkQueuedJobSecrets(job); serr != nil {
		return QueuedJobRecord{}, false, serr
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE queued_jobs SET state='leased', worker_id=?, lease_id=?, leased_at_ns=?, lease_expires_at_ns=0, last_worker_event_seq=0, last_delivered_steer_seq=0 WHERE run_id=? AND state='queued'`,
		workerID, leaseID, at.UTC().UnixNano(), runID,
	)
	if err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot lease queued job")
	}
	affected, err := res.RowsAffected()
	if err != nil || affected == 0 {
		return QueuedJobRecord{}, false, nil
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE runs SET worker_id=?, updated_at_ns=? WHERE id=? AND status=?`,
		workerID, at.UTC().UnixNano(), runID, string(domain.RunStatusPending),
	); err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot assign worker to pending run")
	}

	if err := tx.Commit(); err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit job lease")
	}
	job.State = "leased"
	job.WorkerID = workerID
	job.LeaseID = leaseID
	job.LeasedAt = at.UTC()
	return job, true, nil
}

// ReleaseJobLease returns an unstarted pending leased job back to queued if workerID/leaseID matches.
func (s *SQLiteStore) ReleaseJobLease(ctx context.Context, runID, workerID, leaseID string, at time.Time) (QueuedJobRecord, bool, error) {
	if s == nil || s.db == nil {
		return QueuedJobRecord{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return QueuedJobRecord{}, false, err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin lease release transaction")
	}
	defer func() { _ = tx.Rollback() }()

	var statusStr string
	err = tx.QueryRowContext(ctx, `SELECT status FROM runs WHERE id=?`, runID).Scan(&statusStr)
	if errors.Is(err, sql.ErrNoRows) {
		return QueuedJobRecord{}, false, nil
	}
	if err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read run state for release")
	}
	if domain.RunStatus(statusStr) != domain.RunStatusPending {
		return QueuedJobRecord{}, false, nil
	}

	const selJob = `SELECT run_id, mode, repo, harness, command_json, prompt, required_labels_json, env_json, state, lease_id, worker_id, enqueued_at_ns, leased_at_ns FROM queued_jobs WHERE run_id=?`
	job, err := scanQueuedJob(tx.QueryRowContext(ctx, selJob, runID))
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (job.State != "leased" || job.WorkerID != workerID || job.LeaseID != leaseID)) {
		return QueuedJobRecord{}, false, nil
	}
	if err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read leased job")
	}
	if serr := s.checkQueuedJobSecrets(job); serr != nil {
		return QueuedJobRecord{}, false, serr
	}

	var cancelReq int
	if err := tx.QueryRowContext(ctx, `SELECT cancel_requested FROM queued_jobs WHERE run_id=?`, runID).Scan(&cancelReq); err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot check lease cancel state")
	}
	if cancelReq != 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE runs SET status=?, summary=?, updated_at_ns=? WHERE id=? AND status=?`,
			string(domain.RunStatusCancelled), "cancelled during dispatch", at.UTC().UnixNano(), runID, string(domain.RunStatusPending),
		); err != nil {
			return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot cancel released run")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done', lease_expires_at_ns=0 WHERE run_id=?`, runID); err != nil {
			return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot close cancelled lease")
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, runID); err != nil {
			return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release cancelled run routing claims")
		}
		if err := tx.Commit(); err != nil {
			return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit cancelled lease release")
		}
		return QueuedJobRecord{}, false, nil
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE queued_jobs SET state='queued', worker_id='', lease_id='', leased_at_ns=0, lease_expires_at_ns=0, last_worker_event_seq=0, last_delivered_steer_seq=0 WHERE run_id=? AND worker_id=? AND lease_id=? AND state='leased'`,
		runID, workerID, leaseID,
	); err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release job lease")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE runs SET worker_id='', updated_at_ns=? WHERE id=? AND status=?`, at.UTC().UnixNano(), runID, string(domain.RunStatusPending)); err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot clear worker assignment")
	}
	if err := tx.Commit(); err != nil {
		return QueuedJobRecord{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit lease release")
	}
	job.State = "queued"
	job.WorkerID = ""
	job.LeaseID = ""
	job.LeasedAt = time.Time{}
	return job, true, nil
}

// MarkLeasedRunRunning transitions a pending run with a valid active lease to running.
func (s *SQLiteStore) MarkLeasedRunRunning(ctx context.Context, runID, workerID, leaseID string, at time.Time) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin run start transaction")
	}
	defer func() { _ = tx.Rollback() }()

	var (
		state, gotWorker, gotLease, statusStr string
		cancelReq                             int
	)
	err = tx.QueryRowContext(ctx,
		`SELECT j.state, j.worker_id, j.lease_id, j.cancel_requested, r.status FROM queued_jobs j JOIN runs r ON r.id = j.run_id WHERE j.run_id=?`,
		runID,
	).Scan(&state, &gotWorker, &gotLease, &cancelReq, &statusStr)
	if errors.Is(err, sql.ErrNoRows) {
		return security.InvalidInputError("run lease not found")
	}
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read run lease")
	}
	if state != "leased" || gotWorker != workerID || gotLease != leaseID {
		return security.AuthDeniedError("worker lease does not match active assignment")
	}
	if cancelReq != 0 {
		return security.InvalidInputError("run cancellation already requested")
	}
	curStatus := domain.RunStatus(statusStr)
	if curStatus != domain.RunStatusPending {
		return security.CheckInvariant(curStatus == domain.RunStatusRunning, "run is no longer pending")
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE runs SET status=?, worker_id=?, updated_at_ns=? WHERE id=? AND status=?`,
		string(domain.RunStatusRunning), workerID, at.UTC().UnixNano(), runID, string(domain.RunStatusPending),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot mark leased run running")
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit run start")
	}
	return nil
}

// VerifyWorkerLease reports whether workerID and leaseID hold the active non-terminal lease for runID.
func (s *SQLiteStore) VerifyWorkerLease(ctx context.Context, runID, workerID, leaseID string) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return false, err
	}
	if strings.TrimSpace(workerID) == "" || strings.TrimSpace(leaseID) == "" {
		return false, nil
	}

	var state, gotWorker, gotLease, statusStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT j.state, j.worker_id, j.lease_id, r.status FROM queued_jobs j JOIN runs r ON r.id = j.run_id WHERE j.run_id=?`,
		runID,
	).Scan(&state, &gotWorker, &gotLease, &statusStr)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot verify worker lease")
	}
	st := domain.RunStatus(statusStr)
	return state == "leased" && gotWorker == workerID && gotLease == leaseID && !st.IsTerminal(), nil
}

// CompleteLeasedJob atomically verifies the active lease, persists diff, usage, and snapshot
// artifacts, and commits terminal run state + lease closure in a single SQLite IMMEDIATE transaction.
func (s *SQLiteStore) CompleteLeasedJob(
	ctx context.Context,
	runID, workerID, leaseID string,
	status domain.RunStatus,
	exitCode int,
	summary string,
	diff []byte,
	usage *domain.UsageSummary,
	snap *domain.RunSnapshot,
	at time.Time,
) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return err
	}
	if !status.IsTerminal() {
		return security.InvalidInputError("job completion status must be terminal")
	}
	if status == domain.RunStatusBlocked {
		diff = nil
	}
	if len(diff) > MaxDiffBytes {
		return security.InvalidInputError("diff patch exceeds size limit")
	}
	if err := s.backstop.Check(diff); err != nil {
		return err
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{workerID, leaseID, summary}, nil); err != nil {
		return err
	}
	var usageJSON string
	if usage != nil && !usage.IsEmpty() {
		if err := usage.Validate(); err != nil {
			return security.InvalidInputError("invalid run usage summary")
		}
		raw, merr := json.Marshal(usage)
		if merr != nil {
			return security.InvalidInputError("cannot encode run usage summary")
		}
		if berr := s.backstop.Check(raw); berr != nil {
			return berr
		}
		usageJSON = string(raw)
	}
	var (
		hasSnap     bool
		snapCmdJSON string
		snapCfgJSON string
	)
	if snap != nil {
		if snap.RunID != runID {
			return security.InvalidInputError("snapshot run_id does not match completed run")
		}
		if err := snap.Validate(); err != nil {
			return security.InvalidInputError("invalid run snapshot")
		}
		var serr error
		snapCmdJSON, snapCfgJSON, serr = s.checkSnapshotSecrets(*snap)
		if serr != nil {
			return serr
		}
		hasSnap = true
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin job completion transaction")
	}
	defer func() { _ = tx.Rollback() }()

	var state, gotWorker, gotLease, statusStr string
	err = tx.QueryRowContext(ctx,
		`SELECT j.state, j.worker_id, j.lease_id, r.status FROM queued_jobs j JOIN runs r ON r.id = j.run_id WHERE j.run_id=?`,
		runID,
	).Scan(&state, &gotWorker, &gotLease, &statusStr)
	if errors.Is(err, sql.ErrNoRows) {
		return security.InvalidInputError("run lease not found")
	}
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read run lease")
	}
	if state != "leased" || gotWorker != workerID || gotLease != leaseID {
		return security.AuthDeniedError("worker lease does not match active assignment")
	}
	curStatus := domain.RunStatus(statusStr)
	if curStatus.IsTerminal() {
		return security.InvalidInputError("run is already terminal")
	}
	// A verified active worker lease may deliver terminal completion directly even if
	// an earlier job_start frame was dropped during a transient disconnect.
	allowedTransition := curStatus.CanTransitionTo(status) || (curStatus == domain.RunStatusPending && status == domain.RunStatusSucceeded)
	if err := security.CheckInvariant(allowedTransition, "illegal run status transition"); err != nil {
		return err
	}

	if len(diff) > 0 {
		if err := s.saveDiffRowTx(ctx, tx, runID, diff, at); err != nil {
			return err
		}
	}
	if hasSnap {
		const snapQ = `INSERT INTO run_snapshots (run_id, repo, base_commit, mode, harness, runner, command_json, prompt, verify_cmd, repo_config_json, recorded_at_ns)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(run_id) DO UPDATE SET
	repo=excluded.repo,
	base_commit=excluded.base_commit,
	mode=excluded.mode,
	harness=excluded.harness,
	runner=excluded.runner,
	command_json=excluded.command_json,
	prompt=excluded.prompt,
	verify_cmd=excluded.verify_cmd,
	repo_config_json=excluded.repo_config_json,
	recorded_at_ns=excluded.recorded_at_ns`
		if _, err := tx.ExecContext(ctx, snapQ,
			snap.RunID, snap.Repo, snap.BaseCommit, string(snap.Mode), snap.Harness, snap.Runner,
			snapCmdJSON, snap.Prompt, snap.VerifyCmd, snapCfgJSON, snap.RecordedAt.UTC().UnixNano(),
		); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot save run snapshot")
		}
	}

	if usageJSON != "" {
		if _, err := tx.ExecContext(ctx,
			`UPDATE runs SET status=?, exit_code=?, summary=?, worker_id=?, usage_json=?, updated_at_ns=? WHERE id=?`,
			string(status), exitCode, summary, workerID, usageJSON, at.UTC().UnixNano(), runID,
		); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update run completion")
		}
	} else {
		if _, err := tx.ExecContext(ctx,
			`UPDATE runs SET status=?, exit_code=?, summary=?, worker_id=?, updated_at_ns=? WHERE id=?`,
			string(status), exitCode, summary, workerID, at.UTC().UnixNano(), runID,
		); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update run completion")
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done', lease_expires_at_ns=0 WHERE run_id=?`, runID); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot close completed job lease")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, runID); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release completed run routing claims")
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit job completion")
	}
	if len(diff) > 0 {
		// Materialize filesystem mirror strictly AFTER authoritative SQLite commit so a
		// rolled-back transaction never exposes an uncommitted diff.patch artifact.
		_ = s.materializeDiffArtifact(runID, diff)
	}
	return nil
}

// AckWorkerSteer durably advances last_delivered_steer_seq for an active worker lease after
// the worker confirms acceptance of a steer message.
func (s *SQLiteStore) AckWorkerSteer(ctx context.Context, runID, workerID, leaseID string, steerSeq int64) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return err
	}
	if steerSeq <= 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.db.ExecContext(ctx,
		`UPDATE queued_jobs SET last_delivered_steer_seq = CASE WHEN last_delivered_steer_seq < ? THEN ? ELSE last_delivered_steer_seq END
		 WHERE run_id=? AND worker_id=? AND lease_id=? AND state='leased'`,
		steerSeq, steerSeq, runID, workerID, leaseID,
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot record steer delivery watermark")
	}
	return nil
}

// GetLeasedDeliveredSteerSeq returns the durable highest steer sequence acknowledged by workerID/leaseID.
func (s *SQLiteStore) GetLeasedDeliveredSteerSeq(ctx context.Context, runID, workerID, leaseID string) (int64, error) {
	if s == nil || s.db == nil {
		return 0, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return 0, err
	}
	var seq int64
	err := s.db.QueryRowContext(ctx,
		`SELECT last_delivered_steer_seq FROM queued_jobs WHERE run_id=? AND worker_id=? AND lease_id=? AND state='leased'`,
		runID, workerID, leaseID,
	).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read steer delivery watermark")
	}
	return seq, nil
}

// CancelRunIfUnleased cancels non-leased runs atomically or returns the active worker/lease holding the run.
func (s *SQLiteStore) CancelRunIfUnleased(ctx context.Context, runID, summary string, at time.Time) (bool, string, string, domain.Run, bool, error) {
	if s == nil || s.db == nil {
		return false, "", "", domain.Run{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return false, "", "", domain.Run{}, false, err
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{summary}, nil); err != nil {
		return false, "", "", domain.Run{}, false, err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return false, "", "", domain.Run{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin cancel transaction")
	}
	defer func() { _ = tx.Rollback() }()

	const selRun = `SELECT ` + runSelectColumns + ` FROM runs WHERE id=?`
	cur, err := scanRun(tx.QueryRowContext(ctx, selRun, runID))
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", "", domain.Run{}, false, nil
	}
	if err != nil {
		return false, "", "", domain.Run{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read run record")
	}
	if _, _, _, serr := s.checkRunSecrets(cur); serr != nil {
		return false, "", "", domain.Run{}, false, serr
	}
	if cur.Status.IsTerminal() {
		return false, "", "", cur, true, nil
	}

	var jobState, workerID, leaseID string
	jerr := tx.QueryRowContext(ctx, `SELECT state, worker_id, lease_id FROM queued_jobs WHERE run_id=?`, runID).Scan(&jobState, &workerID, &leaseID)
	if jerr != nil && !errors.Is(jerr, sql.ErrNoRows) {
		return false, "", "", domain.Run{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect queued job lease")
	}
	if jerr == nil && jobState == "leased" {
		if _, uerr := tx.ExecContext(ctx, `UPDATE queued_jobs SET cancel_requested=1 WHERE run_id=? AND state='leased'`, runID); uerr != nil {
			return false, "", "", domain.Run{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot record run cancellation intent")
		}
		if cerr := tx.Commit(); cerr != nil {
			return false, "", "", domain.Run{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit run cancellation intent")
		}
		return false, workerID, leaseID, cur, true, nil
	}

	if err := security.CheckInvariant(cur.Status.CanTransitionTo(domain.RunStatusCancelled), "illegal run status transition"); err != nil {
		return false, "", "", domain.Run{}, false, err
	}
	cur.Status = domain.RunStatusCancelled
	cur.Summary = summary
	cur.UpdatedAt = at.UTC()
	if _, err := tx.ExecContext(ctx,
		`UPDATE runs SET status=?, summary=?, updated_at_ns=? WHERE id=?`,
		string(cur.Status), cur.Summary, cur.UpdatedAt.UnixNano(), cur.ID,
	); err != nil {
		return false, "", "", domain.Run{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot cancel run record")
	}
	if jerr == nil {
		if _, err := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done', cancel_requested=1 WHERE run_id=?`, runID); err != nil {
			return false, "", "", domain.Run{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot close cancelled job")
		}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE gates SET decision=?, resolved_at_ns=?, resolved_by=?, resolution_note=? WHERE run_id=? AND decision=?`,
		string(domain.GateDecisionRejected), cur.UpdatedAt.UnixNano(), "system", "run cancelled", runID, string(domain.GateDecisionPending),
	); err != nil {
		return false, "", "", domain.Run{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot cancel pending gates for cancelled run")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, runID); err != nil {
		return false, "", "", domain.Run{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release cancelled run routing claims")
	}
	if err := tx.Commit(); err != nil {
		return false, "", "", domain.Run{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit run cancellation")
	}
	return true, "", "", cur, true, nil
}

// CleanupWorkerLeases resolves strictly the specified disconnected lease IDs held by workerID
// and returns pending non-cancelled jobs eligible to re-queue.
func (s *SQLiteStore) CleanupWorkerLeases(ctx context.Context, workerID string, leaseIDs []string, at time.Time) ([]QueuedJobRecord, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewWorkerID(workerID); err != nil {
		return nil, security.InvalidInputError("invalid worker id")
	}
	if len(leaseIDs) == 0 {
		return nil, nil
	}
	leaseSet := make(map[string]bool, len(leaseIDs))
	for _, lid := range leaseIDs {
		if strings.TrimSpace(lid) != "" {
			leaseSet[lid] = true
		}
	}
	if len(leaseSet) == 0 {
		return nil, nil
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin worker cleanup transaction")
	}
	defer func() { _ = tx.Rollback() }()

	const sel = `SELECT j.run_id, j.mode, j.repo, j.harness, j.command_json, j.prompt, j.required_labels_json, j.env_json, j.state, j.lease_id, j.worker_id, j.enqueued_at_ns, j.leased_at_ns, j.cancel_requested, r.status
FROM queued_jobs j
JOIN runs r ON r.id = j.run_id
WHERE j.worker_id=? AND j.state='leased'`
	rows, err := tx.QueryContext(ctx, sel, workerID)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query worker leases")
	}
	type leasedRow struct {
		job             QueuedJobRecord
		cancelRequested bool
		runStatus       domain.RunStatus
	}
	var items []leasedRow
	for rows.Next() {
		var (
			job           QueuedJobRecord
			modeStr       string
			cmdJSON       string
			reqLabelsJSON string
			envJSON       string
			enqueuedNs    int64
			leasedNs      int64
			cancelReqInt  int
			runStatusStr  string
		)
		if serr := rows.Scan(
			&job.RunID, &modeStr, &job.Repo, &job.Harness, &cmdJSON, &job.Prompt,
			&reqLabelsJSON, &envJSON, &job.State, &job.LeaseID, &job.WorkerID,
			&enqueuedNs, &leasedNs, &cancelReqInt, &runStatusStr,
		); serr != nil {
			_ = rows.Close()
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode leased job")
		}
		if !leaseSet[job.LeaseID] {
			continue
		}
		job.Mode = domain.RunMode(modeStr)
		job.EnqueuedAt = time.Unix(0, enqueuedNs).UTC()
		if leasedNs > 0 {
			job.LeasedAt = time.Unix(0, leasedNs).UTC()
		}
		if err := json.Unmarshal([]byte(cmdJSON), &job.Command); err != nil {
			_ = rows.Close()
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode leased command")
		}
		if reqLabelsJSON != "" {
			_ = json.Unmarshal([]byte(reqLabelsJSON), &job.RequiredLabels)
		}
		if envJSON != "" {
			_ = json.Unmarshal([]byte(envJSON), &job.Env)
		}
		items = append(items, leasedRow{
			job:             job,
			cancelRequested: cancelReqInt != 0,
			runStatus:       domain.RunStatus(runStatusStr),
		})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate worker leases")
	}
	_ = rows.Close()

	var requeued []QueuedJobRecord
	for _, item := range items {
		switch item.runStatus {
		case domain.RunStatusPending:
			if item.cancelRequested {
				if _, err := tx.ExecContext(ctx,
					`UPDATE runs SET status=?, summary=?, updated_at_ns=? WHERE id=? AND status=?`,
					string(domain.RunStatusCancelled), "cancelled before disconnected execution started", at.UTC().UnixNano(), item.job.RunID, string(domain.RunStatusPending),
				); err != nil {
					return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot cancel disconnected pending job")
				}
				if _, err := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done' WHERE run_id=? AND lease_id=?`, item.job.RunID, item.job.LeaseID); err != nil {
					return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize cancelled disconnected lease")
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, item.job.RunID); err != nil {
					return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release cancelled disconnected run routing claims")
				}
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE queued_jobs SET state='queued', worker_id='', lease_id='', leased_at_ns=0, lease_expires_at_ns=0, last_worker_event_seq=0, last_delivered_steer_seq=0 WHERE run_id=? AND worker_id=? AND lease_id=? AND state='leased'`,
				item.job.RunID, workerID, item.job.LeaseID,
			); err != nil {
				return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot requeue disconnected pending job")
			}
			if _, err := tx.ExecContext(ctx, `UPDATE runs SET worker_id='', updated_at_ns=? WHERE id=? AND status=?`, at.UTC().UnixNano(), item.job.RunID, string(domain.RunStatusPending)); err != nil {
				return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot clear disconnected pending run worker")
			}
			cp := item.job
			cp.State = "queued"
			cp.WorkerID = ""
			cp.LeaseID = ""
			cp.LeasedAt = time.Time{}
			cp.Command = append([]string(nil), item.job.Command...)
			cp.RequiredLabels = maps.Clone(item.job.RequiredLabels)
			cp.Env = maps.Clone(item.job.Env)
			if serr := s.checkQueuedJobSecrets(cp); serr != nil {
				return nil, serr
			}
			requeued = append(requeued, cp)
		case domain.RunStatusRunning:
			if _, err := tx.ExecContext(ctx,
				`UPDATE runs SET status=?, summary=?, updated_at_ns=? WHERE id=? AND status=?`,
				string(domain.RunStatusFailed), "assigned worker disconnected", at.UTC().UnixNano(), item.job.RunID, string(domain.RunStatusRunning),
			); err != nil {
				return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot fail disconnected running job")
			}
			if _, err := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done' WHERE run_id=? AND lease_id=?`, item.job.RunID, item.job.LeaseID); err != nil {
				return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize failed disconnected lease")
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, item.job.RunID); err != nil {
				return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release failed disconnected run routing claims")
			}
		case domain.RunStatusSucceeded, domain.RunStatusFailed, domain.RunStatusCancelled, domain.RunStatusBlocked:
			if _, err := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done' WHERE run_id=? AND lease_id=?`, item.job.RunID, item.job.LeaseID); err != nil {
				return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize terminal disconnected lease")
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, item.job.RunID); err != nil {
				return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release terminal disconnected run routing claims")
			}
		default:
			if _, err := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done' WHERE run_id=? AND lease_id=?`, item.job.RunID, item.job.LeaseID); err != nil {
				return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize unknown disconnected lease")
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, item.job.RunID); err != nil {
				return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release disconnected run routing claims")
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit worker lease cleanup")
	}
	return requeued, nil
}

// SetWorkerLeasesExpiry sets lease_expires_at_ns on active leases owned by workerID so
// transient disconnects and server restarts preserve running work during the grace window.
func (s *SQLiteStore) SetWorkerLeasesExpiry(ctx context.Context, workerID string, leaseIDs []string, expiresAt time.Time) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewWorkerID(workerID); err != nil {
		return security.InvalidInputError("invalid worker id")
	}
	if len(leaseIDs) == 0 {
		return nil
	}
	expNs := expiresAt.UTC().UnixNano()
	if expiresAt.IsZero() {
		expNs = 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin lease expiry update")
	}
	defer func() { _ = tx.Rollback() }()

	for _, lid := range leaseIDs {
		lid = strings.TrimSpace(lid)
		if lid == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE queued_jobs SET lease_expires_at_ns=? WHERE worker_id=? AND lease_id=? AND state='leased'`,
			expNs, workerID, lid,
		); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update worker lease expiry")
		}
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit worker lease expiry")
	}
	return nil
}

// ResumeWorkerLeases reconciles leases claimed by a reconnecting worker against SQLite:
// valid unexpired leases are renewed and returned in accepted; invalid/expired claims are
// returned in rejected; unclaimed old leases previously held by workerID are immediately
// finalized or re-queued.
func (s *SQLiteStore) ResumeWorkerLeases(
	ctx context.Context,
	workerID string,
	claimedLeaseIDs []string,
	newExpiresAt, now time.Time,
) (accepted []QueuedJobRecord, rejected []string, requeued []QueuedJobRecord, finalizedRunIDs []string, err error) {
	if s == nil || s.db == nil {
		return nil, nil, nil, nil, security.InvalidInputError("store is not initialized")
	}
	if _, verr := domain.NewWorkerID(workerID); verr != nil {
		return nil, nil, nil, nil, security.InvalidInputError("invalid worker id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNs := now.UTC().UnixNano()
	newExpNs := newExpiresAt.UTC().UnixNano()
	if newExpiresAt.IsZero() {
		newExpNs = 0
	}

	claimedSet := make(map[string]bool, len(claimedLeaseIDs))
	var orderedClaims []string
	for _, lid := range claimedLeaseIDs {
		lid = strings.TrimSpace(lid)
		if lid == "" || claimedSet[lid] {
			continue
		}
		claimedSet[lid] = true
		orderedClaims = append(orderedClaims, lid)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin lease resume transaction")
	}
	defer func() { _ = tx.Rollback() }()

	const sel = `SELECT j.run_id, j.mode, j.repo, j.harness, j.command_json, j.prompt, j.required_labels_json, j.env_json, j.state, j.lease_id, j.worker_id, j.enqueued_at_ns, j.leased_at_ns, j.lease_expires_at_ns, j.cancel_requested, r.status
FROM queued_jobs j
JOIN runs r ON r.id = j.run_id
WHERE j.worker_id=? AND j.state='leased'`
	rows, err := tx.QueryContext(ctx, sel, workerID)
	if err != nil {
		return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query worker leases for resume")
	}
	type leasedRow struct {
		job             QueuedJobRecord
		expiresAtNs     int64
		cancelRequested bool
		runStatus       domain.RunStatus
	}
	var dbRows []leasedRow
	for rows.Next() {
		var (
			job           QueuedJobRecord
			modeStr       string
			cmdJSON       string
			reqLabelsJSON string
			envJSON       string
			enqueuedNs    int64
			leasedNs      int64
			expiresAtNs   int64
			cancelReqInt  int
			runStatusStr  string
		)
		if serr := rows.Scan(
			&job.RunID, &modeStr, &job.Repo, &job.Harness, &cmdJSON, &job.Prompt,
			&reqLabelsJSON, &envJSON, &job.State, &job.LeaseID, &job.WorkerID,
			&enqueuedNs, &leasedNs, &expiresAtNs, &cancelReqInt, &runStatusStr,
		); serr != nil {
			_ = rows.Close()
			return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode leased job for resume")
		}
		job.Mode = domain.RunMode(modeStr)
		job.EnqueuedAt = time.Unix(0, enqueuedNs).UTC()
		if leasedNs > 0 {
			job.LeasedAt = time.Unix(0, leasedNs).UTC()
		}
		if uerr := json.Unmarshal([]byte(cmdJSON), &job.Command); uerr != nil {
			_ = rows.Close()
			return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode leased command for resume")
		}
		if reqLabelsJSON != "" {
			_ = json.Unmarshal([]byte(reqLabelsJSON), &job.RequiredLabels)
		}
		if envJSON != "" {
			_ = json.Unmarshal([]byte(envJSON), &job.Env)
		}
		dbRows = append(dbRows, leasedRow{
			job:             job,
			expiresAtNs:     expiresAtNs,
			cancelRequested: cancelReqInt != 0,
			runStatus:       domain.RunStatus(runStatusStr),
		})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate worker leases for resume")
	}
	_ = rows.Close()

	acceptedSet := make(map[string]bool)
	for _, item := range dbRows {
		isClaimed := claimedSet[item.job.LeaseID]
		expired := item.expiresAtNs > 0 && item.expiresAtNs <= nowNs
		if isClaimed && !expired && !item.runStatus.IsTerminal() && !item.cancelRequested {
			if _, uerr := tx.ExecContext(ctx,
				`UPDATE queued_jobs SET lease_expires_at_ns=? WHERE run_id=? AND worker_id=? AND lease_id=? AND state='leased'`,
				newExpNs, item.job.RunID, workerID, item.job.LeaseID,
			); uerr != nil {
				return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot renew resumed worker lease")
			}
			acceptedSet[item.job.LeaseID] = true
			accepted = append(accepted, item.job)
			continue
		}

		// Reclaim unclaimed, cancelled, expired, or already-terminal old leases for this worker.
		switch item.runStatus {
		case domain.RunStatusPending:
			if item.cancelRequested {
				if _, uerr := tx.ExecContext(ctx,
					`UPDATE runs SET status=?, summary=?, updated_at_ns=? WHERE id=? AND status=?`,
					string(domain.RunStatusCancelled), "cancelled before worker resumed", nowNs, item.job.RunID, string(domain.RunStatusPending),
				); uerr != nil {
					return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot cancel unclaimed pending job")
				}
				if _, uerr := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done', lease_expires_at_ns=0 WHERE run_id=? AND lease_id=?`, item.job.RunID, item.job.LeaseID); uerr != nil {
					return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize cancelled lease")
				}
				if _, uerr := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, item.job.RunID); uerr != nil {
					return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release cancelled lease routing claims")
				}
				finalizedRunIDs = append(finalizedRunIDs, item.job.RunID)
			} else {
				if _, uerr := tx.ExecContext(ctx,
					`UPDATE queued_jobs SET state='queued', worker_id='', lease_id='', leased_at_ns=0, lease_expires_at_ns=0, last_worker_event_seq=0, last_delivered_steer_seq=0 WHERE run_id=? AND worker_id=? AND lease_id=? AND state='leased'`,
					item.job.RunID, workerID, item.job.LeaseID,
				); uerr != nil {
					return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot requeue unclaimed pending job")
				}
				if _, uerr := tx.ExecContext(ctx, `UPDATE runs SET worker_id='', updated_at_ns=? WHERE id=? AND status=?`, nowNs, item.job.RunID, string(domain.RunStatusPending)); uerr != nil {
					return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot clear unclaimed pending run worker")
				}
				cp := item.job
				cp.State = "queued"
				cp.WorkerID = ""
				cp.LeaseID = ""
				cp.LeasedAt = time.Time{}
				cp.Command = append([]string(nil), item.job.Command...)
				cp.RequiredLabels = maps.Clone(item.job.RequiredLabels)
				cp.Env = maps.Clone(item.job.Env)
				if serr := s.checkQueuedJobSecrets(cp); serr != nil {
					return nil, nil, nil, nil, serr
				}
				requeued = append(requeued, cp)
			}
		case domain.RunStatusRunning:
			reason := "assigned worker restarted without active lease"
			if item.cancelRequested {
				reason = "cancelled by operator"
			} else if expired {
				reason = "assigned worker lease expired"
			}
			nextStatus := domain.RunStatusFailed
			if item.cancelRequested {
				nextStatus = domain.RunStatusCancelled
			}
			if _, uerr := tx.ExecContext(ctx,
				`UPDATE runs SET status=?, summary=?, updated_at_ns=? WHERE id=? AND status=?`,
				string(nextStatus), reason, nowNs, item.job.RunID, string(domain.RunStatusRunning),
			); uerr != nil {
				return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize unclaimed running job")
			}
			if _, uerr := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done', lease_expires_at_ns=0 WHERE run_id=? AND lease_id=?`, item.job.RunID, item.job.LeaseID); uerr != nil {
				return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot close unclaimed running lease")
			}
			if _, uerr := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, item.job.RunID); uerr != nil {
				return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release unclaimed running lease routing claims")
			}
			finalizedRunIDs = append(finalizedRunIDs, item.job.RunID)
		case domain.RunStatusSucceeded, domain.RunStatusFailed, domain.RunStatusCancelled, domain.RunStatusBlocked:
			if _, uerr := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done', lease_expires_at_ns=0 WHERE run_id=? AND lease_id=?`, item.job.RunID, item.job.LeaseID); uerr != nil {
				return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot close terminal lease")
			}
			if _, uerr := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, item.job.RunID); uerr != nil {
				return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release terminal lease routing claims")
			}
			finalizedRunIDs = append(finalizedRunIDs, item.job.RunID)
		default:
			if _, uerr := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done', lease_expires_at_ns=0 WHERE run_id=? AND lease_id=?`, item.job.RunID, item.job.LeaseID); uerr != nil {
				return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot close terminal lease")
			}
			if _, uerr := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, item.job.RunID); uerr != nil {
				return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release terminal lease routing claims")
			}
		}
	}

	for _, lid := range orderedClaims {
		if !acceptedSet[lid] {
			rejected = append(rejected, lid)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit worker lease resume")
	}
	return accepted, rejected, requeued, finalizedRunIDs, nil
}

// ExpireStaleLeases reaps leased jobs whose grace window (lease_expires_at_ns) has elapsed,
// re-queuing pending uncancelled jobs and failing expired running jobs.
func (s *SQLiteStore) ExpireStaleLeases(ctx context.Context, now time.Time) (requeued []QueuedJobRecord, expiredRunIDs []string, err error) {
	if s == nil || s.db == nil {
		return nil, nil, security.InvalidInputError("store is not initialized")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowNs := now.UTC().UnixNano()

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin stale lease expiry")
	}
	defer func() { _ = tx.Rollback() }()

	const sel = `SELECT j.run_id, j.mode, j.repo, j.harness, j.command_json, j.prompt, j.required_labels_json, j.env_json, j.state, j.lease_id, j.worker_id, j.enqueued_at_ns, j.leased_at_ns, j.cancel_requested, r.status
FROM queued_jobs j
JOIN runs r ON r.id = j.run_id
WHERE j.state='leased' AND j.lease_expires_at_ns > 0 AND j.lease_expires_at_ns <= ?`
	rows, err := tx.QueryContext(ctx, sel, nowNs)
	if err != nil {
		return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot query expired worker leases")
	}
	type expItem struct {
		job             QueuedJobRecord
		cancelRequested bool
		runStatus       domain.RunStatus
	}
	var items []expItem
	for rows.Next() {
		var (
			job           QueuedJobRecord
			modeStr       string
			cmdJSON       string
			reqLabelsJSON string
			envJSON       string
			enqueuedNs    int64
			leasedNs      int64
			cancelReqInt  int
			runStatusStr  string
		)
		if serr := rows.Scan(
			&job.RunID, &modeStr, &job.Repo, &job.Harness, &cmdJSON, &job.Prompt,
			&reqLabelsJSON, &envJSON, &job.State, &job.LeaseID, &job.WorkerID,
			&enqueuedNs, &leasedNs, &cancelReqInt, &runStatusStr,
		); serr != nil {
			_ = rows.Close()
			return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode expired worker lease")
		}
		job.Mode = domain.RunMode(modeStr)
		job.EnqueuedAt = time.Unix(0, enqueuedNs).UTC()
		if leasedNs > 0 {
			job.LeasedAt = time.Unix(0, leasedNs).UTC()
		}
		if uerr := json.Unmarshal([]byte(cmdJSON), &job.Command); uerr != nil {
			_ = rows.Close()
			return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode expired job command")
		}
		if reqLabelsJSON != "" {
			_ = json.Unmarshal([]byte(reqLabelsJSON), &job.RequiredLabels)
		}
		if envJSON != "" {
			_ = json.Unmarshal([]byte(envJSON), &job.Env)
		}
		items = append(items, expItem{
			job:             job,
			cancelRequested: cancelReqInt != 0,
			runStatus:       domain.RunStatus(runStatusStr),
		})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate expired worker leases")
	}
	_ = rows.Close()

	for _, item := range items {
		expiredRunIDs = append(expiredRunIDs, item.job.RunID)
		switch item.runStatus {
		case domain.RunStatusPending:
			if item.cancelRequested {
				if _, uerr := tx.ExecContext(ctx,
					`UPDATE runs SET status=?, summary=?, updated_at_ns=? WHERE id=? AND status=?`,
					string(domain.RunStatusCancelled), "cancelled before disconnected lease expired", nowNs, item.job.RunID, string(domain.RunStatusPending),
				); uerr != nil {
					return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot cancel expired pending lease")
				}
				if _, uerr := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done', lease_expires_at_ns=0 WHERE run_id=? AND lease_id=?`, item.job.RunID, item.job.LeaseID); uerr != nil {
					return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot finalize cancelled expired lease")
				}
				if _, uerr := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, item.job.RunID); uerr != nil {
					return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release cancelled expired lease routing claims")
				}
			} else {
				if _, uerr := tx.ExecContext(ctx,
					`UPDATE queued_jobs SET state='queued', worker_id='', lease_id='', leased_at_ns=0, lease_expires_at_ns=0, last_worker_event_seq=0, last_delivered_steer_seq=0 WHERE run_id=? AND lease_id=? AND state='leased'`,
					item.job.RunID, item.job.LeaseID,
				); uerr != nil {
					return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot requeue expired pending lease")
				}
				if _, uerr := tx.ExecContext(ctx, `UPDATE runs SET worker_id='', updated_at_ns=? WHERE id=? AND status=?`, nowNs, item.job.RunID, string(domain.RunStatusPending)); uerr != nil {
					return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot clear expired pending run worker")
				}
				cp := item.job
				cp.State = "queued"
				cp.WorkerID = ""
				cp.LeaseID = ""
				cp.LeasedAt = time.Time{}
				cp.Command = append([]string(nil), item.job.Command...)
				cp.RequiredLabels = maps.Clone(item.job.RequiredLabels)
				cp.Env = maps.Clone(item.job.Env)
				if serr := s.checkQueuedJobSecrets(cp); serr != nil {
					return nil, nil, serr
				}
				requeued = append(requeued, cp)
			}
		case domain.RunStatusRunning:
			nextStatus := domain.RunStatusFailed
			reason := "assigned worker lease expired"
			if item.cancelRequested {
				nextStatus = domain.RunStatusCancelled
				reason = "cancelled by operator"
			}
			if _, uerr := tx.ExecContext(ctx,
				`UPDATE runs SET status=?, summary=?, updated_at_ns=? WHERE id=? AND status=?`,
				string(nextStatus), reason, nowNs, item.job.RunID, string(domain.RunStatusRunning),
			); uerr != nil {
				return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot fail expired running lease")
			}
			if _, uerr := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done', lease_expires_at_ns=0 WHERE run_id=? AND lease_id=?`, item.job.RunID, item.job.LeaseID); uerr != nil {
				return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot close expired running lease")
			}
			if _, uerr := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, item.job.RunID); uerr != nil {
				return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release expired running lease routing claims")
			}
		case domain.RunStatusSucceeded, domain.RunStatusFailed, domain.RunStatusCancelled, domain.RunStatusBlocked:
			if _, uerr := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done', lease_expires_at_ns=0 WHERE run_id=? AND lease_id=?`, item.job.RunID, item.job.LeaseID); uerr != nil {
				return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot close expired terminal lease")
			}
			if _, uerr := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, item.job.RunID); uerr != nil {
				return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release expired terminal lease routing claims")
			}
		default:
			if _, uerr := tx.ExecContext(ctx, `UPDATE queued_jobs SET state='done', lease_expires_at_ns=0 WHERE run_id=? AND lease_id=?`, item.job.RunID, item.job.LeaseID); uerr != nil {
				return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot close expired terminal lease")
			}
			if _, uerr := tx.ExecContext(ctx, `DELETE FROM routing_claims WHERE run_id=?`, item.job.RunID); uerr != nil {
				return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot release expired terminal lease routing claims")
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit stale lease expiry")
	}
	return requeued, expiredRunIDs, nil
}

// AppendWorkerEventDedup atomically verifies the active worker lease, suppresses replayed
// workerSeq values across reconnects, assigns the next monotonic run event sequence, and persists
// the secret-checked event.
func (s *SQLiteStore) AppendWorkerEventDedup(ctx context.Context, runID, workerID, leaseID string, workerSeq int64, event domain.Event) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return false, err
	}
	event.RunID = runID
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	if event.Type == "" {
		event.Type = "worker.event"
	}
	if event.ID == "" {
		event.ID = "ev-" + runID
	}
	if _, serr := s.checkFieldsAndMapSecrets([]string{event.ID, event.RunID, event.Type, event.Summary}, event.Metadata); serr != nil {
		return false, serr
	}

	var metaJSON string
	if len(event.Metadata) > 0 {
		raw, err := json.Marshal(event.Metadata)
		if err != nil {
			return false, security.InvalidInputError("cannot encode event metadata")
		}
		metaJSON = string(raw)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin worker event transaction")
	}
	defer func() { _ = tx.Rollback() }()

	var (
		state, gotWorker, gotLease, statusStr string
		lastWorkerSeq                         int64
	)
	err = tx.QueryRowContext(ctx,
		`SELECT j.state, j.worker_id, j.lease_id, j.last_worker_event_seq, r.status FROM queued_jobs j JOIN runs r ON r.id = j.run_id WHERE j.run_id=?`,
		runID,
	).Scan(&state, &gotWorker, &gotLease, &lastWorkerSeq, &statusStr)
	if errors.Is(err, sql.ErrNoRows) {
		return false, security.InvalidInputError("run lease not found")
	}
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot verify worker event lease")
	}
	if state != "leased" || gotWorker != workerID || gotLease != leaseID || domain.RunStatus(statusStr).IsTerminal() {
		return false, security.AuthDeniedError("worker lease does not match active assignment")
	}
	if workerSeq > 0 && workerSeq <= lastWorkerSeq {
		// Exact duplicate re-sent during reconnect; suppress idempotently.
		return false, nil
	}

	var maxSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM events WHERE run_id=?`, runID).Scan(&maxSeq); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot inspect event sequence")
	}
	event.Seq = maxSeq + 1
	if err := event.Validate(); err != nil {
		return false, security.InvalidInputError("invalid worker event record")
	}

	line, merr := json.Marshal(event)
	if merr != nil {
		return false, security.InvalidInputError("cannot marshal worker event")
	}
	if berr := s.backstop.Check(line); berr != nil {
		return false, berr
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO events (id, run_id, seq, type, ts_ns, summary, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		event.ID, event.RunID, event.Seq, event.Type, event.Timestamp.UTC().UnixNano(), event.Summary, metaJSON,
	); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot persist worker event")
	}
	if workerSeq > lastWorkerSeq {
		if _, err := tx.ExecContext(ctx,
			`UPDATE queued_jobs SET last_worker_event_seq=? WHERE run_id=? AND lease_id=?`,
			workerSeq, runID, leaseID,
		); err != nil {
			return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot advance worker event sequence")
		}
	}
	// Commit authoritative SQLite event + worker dedup watermark before appending JSONL
	// transcript mirror so a crash before commit never duplicates lines on replay.
	if err := tx.Commit(); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit worker event")
	}
	_ = s.appendTranscriptLine(event.RunID, line)
	return true, nil
}

// ArmUnboundedLeases assigns a bounded grace deadline to any active leased job left with
// lease_expires_at_ns=0 after an abrupt server crash so workers can reconnect cleanly.
func (s *SQLiteStore) ArmUnboundedLeases(ctx context.Context, expiresAt time.Time) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if expiresAt.IsZero() {
		return security.InvalidInputError("lease grace deadline must not be zero")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin boot lease arming transaction")
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`UPDATE queued_jobs SET lease_expires_at_ns=? WHERE state='leased' AND lease_expires_at_ns=0`,
		expiresAt.UTC().UnixNano(),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot arm unbounded worker leases")
	}
	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit boot lease arming")
	}
	return nil
}

// BlockLeasedRun transitions an active leased run to blocked without persisting any diff,
// used when inbound worker frames are rejected by SecretBackstop.
func (s *SQLiteStore) BlockLeasedRun(ctx context.Context, runID, workerID, leaseID, summary string, at time.Time) error {
	return s.CompleteLeasedJob(ctx, runID, workerID, leaseID, domain.RunStatusBlocked, 1, summary, nil, nil, nil, at)
}

// RecordWorkerSeen records that workerID registered with the control server without clearing
// any persisted operator drain flag, and returns the current durable draining state.
func (s *SQLiteStore) RecordWorkerSeen(ctx context.Context, workerID string, at time.Time) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewWorkerID(workerID); err != nil {
		return false, security.InvalidInputError("invalid worker id")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{workerID}, nil); err != nil {
		return false, err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	atNs := at.UTC().UnixNano()

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin worker state transaction")
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO worker_states (worker_id, draining, updated_at_ns) VALUES (?, 0, ?)
ON CONFLICT(worker_id) DO UPDATE SET updated_at_ns=excluded.updated_at_ns`,
		workerID, atNs,
	); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot record worker state")
	}
	var drainingInt int
	if err := tx.QueryRowContext(ctx, `SELECT draining FROM worker_states WHERE worker_id=?`, workerID).Scan(&drainingInt); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read worker drain state")
	}
	if err := tx.Commit(); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit worker state")
	}
	return drainingInt != 0, nil
}

// SetWorkerDraining updates the durable operator drain flag for workerID. When createIfMissing
// is false and workerID has never registered, it returns (false, nil) without inserting a row.
func (s *SQLiteStore) SetWorkerDraining(ctx context.Context, workerID string, draining bool, createIfMissing bool, at time.Time) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewWorkerID(workerID); err != nil {
		return false, security.InvalidInputError("invalid worker id")
	}
	if _, err := s.checkFieldsAndMapSecrets([]string{workerID}, nil); err != nil {
		return false, err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	atNs := at.UTC().UnixNano()
	drainInt := boolToInt(draining)

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin worker drain update")
	}
	defer func() { _ = tx.Rollback() }()

	if createIfMissing {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO worker_states (worker_id, draining, updated_at_ns) VALUES (?, ?, ?)
ON CONFLICT(worker_id) DO UPDATE SET draining=excluded.draining, updated_at_ns=excluded.updated_at_ns`,
			workerID, drainInt, atNs,
		); err != nil {
			return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot upsert worker drain state")
		}
		if err := tx.Commit(); err != nil {
			return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit worker drain state")
		}
		return true, nil
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE worker_states SET draining=?, updated_at_ns=? WHERE worker_id=?`,
		drainInt, atNs, workerID,
	)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot update worker drain state")
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot inspect worker drain update")
	}
	if affected == 0 {
		return false, nil
	}
	if err := tx.Commit(); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit worker drain update")
	}
	return true, nil
}

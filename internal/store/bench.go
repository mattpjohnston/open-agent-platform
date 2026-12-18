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

func (s *SQLiteStore) checkSnapshotSecrets(snap domain.RunSnapshot) (string, string, error) {
	fields := make([]string, 0, 7+len(snap.Command))
	fields = append(fields, snap.RunID, snap.Repo, snap.BaseCommit, snap.Harness, snap.Runner, snap.Prompt, snap.VerifyCmd)
	fields = append(fields, snap.Command...)
	if _, err := s.checkFieldsAndMapSecrets(fields, nil); err != nil {
		return "", "", err
	}
	cmdRaw, err := json.Marshal(snap.Command)
	if err != nil {
		return "", "", security.InvalidInputError("cannot encode snapshot command")
	}
	cfgRaw, err := json.Marshal(snap.RepoConfig)
	if err != nil {
		return "", "", security.InvalidInputError("cannot encode snapshot repo config")
	}
	if err := s.backstop.Check(cfgRaw); err != nil {
		return "", "", err
	}
	return string(cmdRaw), string(cfgRaw), nil
}

// SaveSnapshot persists or replaces a validated, secret-checked historical RunSnapshot.
func (s *SQLiteStore) SaveSnapshot(ctx context.Context, snap domain.RunSnapshot) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := snap.Validate(); err != nil {
		return security.InvalidInputError("invalid run snapshot")
	}
	cmdJSON, repoCfgJSON, err := s.checkSnapshotSecrets(snap)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO run_snapshots (run_id, repo, base_commit, mode, harness, runner, command_json, prompt, verify_cmd, repo_config_json, recorded_at_ns)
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
	if _, err := s.db.ExecContext(ctx, q,
		snap.RunID,
		snap.Repo,
		snap.BaseCommit,
		string(snap.Mode),
		snap.Harness,
		snap.Runner,
		cmdJSON,
		snap.Prompt,
		snap.VerifyCmd,
		repoCfgJSON,
		snap.RecordedAt.UTC().UnixNano(),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot save run snapshot")
	}
	return nil
}

// GetSnapshot loads a RunSnapshot by runID after scanning fields with SecretBackstop.
func (s *SQLiteStore) GetSnapshot(ctx context.Context, runID string) (domain.RunSnapshot, bool, error) {
	if s == nil || s.db == nil {
		return domain.RunSnapshot{}, false, security.InvalidInputError("store is not initialized")
	}
	if err := validateRunID(runID); err != nil {
		return domain.RunSnapshot{}, false, err
	}

	const q = `SELECT run_id, repo, base_commit, mode, harness, runner, command_json, prompt, verify_cmd, repo_config_json, recorded_at_ns FROM run_snapshots WHERE run_id=?`
	var (
		snap        domain.RunSnapshot
		modeStr     string
		cmdJSON     string
		repoCfgJSON string
		recordedNs  int64
	)
	err := s.db.QueryRowContext(ctx, q, runID).Scan(
		&snap.RunID,
		&snap.Repo,
		&snap.BaseCommit,
		&modeStr,
		&snap.Harness,
		&snap.Runner,
		&cmdJSON,
		&snap.Prompt,
		&snap.VerifyCmd,
		&repoCfgJSON,
		&recordedNs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.RunSnapshot{}, false, nil
	}
	if err != nil {
		return domain.RunSnapshot{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read run snapshot")
	}
	snap.Mode = domain.RunMode(modeStr)
	snap.RecordedAt = time.Unix(0, recordedNs).UTC()
	if err := json.Unmarshal([]byte(cmdJSON), &snap.Command); err != nil {
		return domain.RunSnapshot{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode snapshot command")
	}
	if strings.TrimSpace(repoCfgJSON) != "" {
		if err := json.Unmarshal([]byte(repoCfgJSON), &snap.RepoConfig); err != nil {
			return domain.RunSnapshot{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode snapshot repo config")
		}
	}
	if _, _, serr := s.checkSnapshotSecrets(snap); serr != nil {
		return domain.RunSnapshot{}, false, serr
	}
	if verr := snap.Validate(); verr != nil {
		return domain.RunSnapshot{}, false, security.InvalidInputError("stored run snapshot failed validation")
	}
	return snap, true, nil
}

// SaveBenchReport persists a validated, secret-checked A/B BenchReport.
func (s *SQLiteStore) SaveBenchReport(ctx context.Context, report domain.BenchReport) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := report.Validate(); err != nil {
		return security.InvalidInputError("invalid bench report")
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return security.InvalidInputError("cannot encode bench report")
	}
	if err := s.backstop.Check(raw); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO bench_reports (id, source_run_id, repo, base_commit, overall_verdict, report_json, created_at_ns)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	source_run_id=excluded.source_run_id,
	repo=excluded.repo,
	base_commit=excluded.base_commit,
	overall_verdict=excluded.overall_verdict,
	report_json=excluded.report_json,
	created_at_ns=excluded.created_at_ns`
	if _, err := s.db.ExecContext(ctx, q,
		report.ID,
		report.SourceRunID,
		report.Repo,
		report.BaseCommit,
		string(report.OverallVerdict),
		string(raw),
		report.CreatedAt.UTC().UnixNano(),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot save bench report")
	}
	return nil
}

// GetBenchReport loads one BenchReport by benchID after SecretBackstop verification.
func (s *SQLiteStore) GetBenchReport(ctx context.Context, benchID string) (domain.BenchReport, bool, error) {
	if s == nil || s.db == nil {
		return domain.BenchReport{}, false, security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewBenchID(benchID); err != nil {
		return domain.BenchReport{}, false, security.InvalidInputError("invalid bench id")
	}

	var reportJSON string
	err := s.db.QueryRowContext(ctx, `SELECT report_json FROM bench_reports WHERE id=?`, benchID).Scan(&reportJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.BenchReport{}, false, nil
	}
	if err != nil {
		return domain.BenchReport{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read bench report")
	}
	if err := s.backstop.Check([]byte(reportJSON)); err != nil {
		return domain.BenchReport{}, false, err
	}
	var report domain.BenchReport
	if err := json.Unmarshal([]byte(reportJSON), &report); err != nil {
		return domain.BenchReport{}, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode bench report")
	}
	if err := report.Validate(); err != nil {
		return domain.BenchReport{}, false, security.InvalidInputError("stored bench report failed validation")
	}
	return report, true, nil
}

// ListBenchReports returns up to limit recent BenchReports newest-first, optionally filtered in SQL by sourceRunID.
func (s *SQLiteStore) ListBenchReports(ctx context.Context, sourceRunID string, limit int) ([]domain.BenchReport, error) {
	if s == nil || s.db == nil {
		return nil, security.InvalidInputError("store is not initialized")
	}
	trimmedRun := strings.TrimSpace(sourceRunID)
	if trimmedRun != "" {
		if _, err := domain.NewRunID(trimmedRun); err != nil {
			return nil, security.InvalidInputError("invalid source run_id filter")
		}
	}
	if limit < 0 || limit > 1000 {
		return nil, security.InvalidInputError("bench list limit must be between 0 and 1000")
	}
	if limit == 0 {
		limit = 50
	}

	query := `SELECT report_json FROM bench_reports`
	var args []any
	if trimmedRun != "" {
		query += ` WHERE source_run_id=?`
		args = append(args, trimmedRun)
	}
	query += ` ORDER BY created_at_ns DESC, id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot list bench reports")
	}
	defer func() { _ = rows.Close() }()

	var out []domain.BenchReport
	for rows.Next() {
		var reportJSON string
		if scanErr := rows.Scan(&reportJSON); scanErr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode bench report row")
		}
		if serr := s.backstop.Check([]byte(reportJSON)); serr != nil {
			return nil, serr
		}
		var rep domain.BenchReport
		if uerr := json.Unmarshal([]byte(reportJSON), &rep); uerr != nil {
			return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot decode bench report")
		}
		if verr := rep.Validate(); verr != nil {
			return nil, security.InvalidInputError("stored bench report failed validation")
		}
		out = append(out, rep)
	}
	if err := rows.Err(); err != nil {
		return nil, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot iterate bench reports")
	}
	return out, nil
}

// SaveBenchVariantDiff persists a SecretBackstop-checked patch for a specific A/B benchmark variant arm.
func (s *SQLiteStore) SaveBenchVariantDiff(ctx context.Context, benchID, variant string, patch []byte) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewBenchID(benchID); err != nil {
		return security.InvalidInputError("invalid bench id")
	}
	if err := (domain.BenchVariant{Name: variant}).Validate(); err != nil {
		return security.InvalidInputError("invalid bench variant name")
	}
	if len(patch) > MaxDiffBytes {
		return security.InvalidInputError("bench variant diff exceeds size limit")
	}
	if err := s.backstop.Check(patch); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `INSERT INTO bench_variant_diffs (bench_id, variant, patch, updated_at_ns)
VALUES (?, ?, ?, ?)
ON CONFLICT(bench_id, variant) DO UPDATE SET
	patch=excluded.patch,
	updated_at_ns=excluded.updated_at_ns`
	if _, err := s.db.ExecContext(ctx, q, benchID, variant, patch, time.Now().UTC().UnixNano()); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot save bench variant diff")
	}
	return nil
}

// GetBenchVariantDiff retrieves a persisted A/B benchmark variant patch after SecretBackstop verification.
func (s *SQLiteStore) GetBenchVariantDiff(ctx context.Context, benchID, variant string) ([]byte, bool, error) {
	if s == nil || s.db == nil {
		return nil, false, security.InvalidInputError("store is not initialized")
	}
	if _, err := domain.NewBenchID(benchID); err != nil {
		return nil, false, security.InvalidInputError("invalid bench id")
	}
	if err := (domain.BenchVariant{Name: variant}).Validate(); err != nil {
		return nil, false, security.InvalidInputError("invalid bench variant name")
	}

	var patch []byte
	err := s.db.QueryRowContext(ctx, `SELECT patch FROM bench_variant_diffs WHERE bench_id=? AND variant=?`, benchID, variant).Scan(&patch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot read bench variant diff")
	}
	if err := s.backstop.Check(patch); err != nil {
		return nil, false, err
	}
	return patch, true, nil
}

// SaveBenchReportWithDiffs atomically upserts report and replaces the complete set of
// variant diffs for report.ID in a single SQLite IMMEDIATE transaction, removing any
// obsolete variant patches from a prior report with the same BenchID.
func (s *SQLiteStore) SaveBenchReportWithDiffs(ctx context.Context, report domain.BenchReport, variantDiffs map[string][]byte) error {
	if s == nil || s.db == nil {
		return security.InvalidInputError("store is not initialized")
	}
	if err := report.Validate(); err != nil {
		return security.InvalidInputError("invalid bench report")
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return security.InvalidInputError("cannot encode bench report")
	}
	if err := s.backstop.Check(raw); err != nil {
		return err
	}

	validVariants := make(map[string]domain.RunStatus, len(report.Variants))
	for _, v := range report.Variants {
		validVariants[v.Variant] = v.Status
	}
	cleanDiffs := make(map[string][]byte, len(variantDiffs))
	for variant, patch := range variantDiffs {
		status, ok := validVariants[variant]
		if !ok || status == domain.RunStatusBlocked || len(patch) == 0 {
			continue
		}
		if err := (domain.BenchVariant{Name: variant}).Validate(); err != nil {
			return security.InvalidInputError("invalid bench variant name")
		}
		if len(patch) > MaxDiffBytes {
			return security.InvalidInputError("bench variant diff exceeds size limit")
		}
		if err := s.backstop.Check(patch); err != nil {
			return err
		}
		cleanDiffs[variant] = patch
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin bench report transaction")
	}
	defer func() { _ = tx.Rollback() }()

	const upsertReport = `INSERT INTO bench_reports (
	id, source_run_id, repo, base_commit, overall_verdict, report_json, created_at_ns
) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	source_run_id=excluded.source_run_id,
	repo=excluded.repo,
	base_commit=excluded.base_commit,
	overall_verdict=excluded.overall_verdict,
	report_json=excluded.report_json,
	created_at_ns=excluded.created_at_ns`
	if _, err := tx.ExecContext(ctx, upsertReport,
		report.ID,
		report.SourceRunID,
		report.Repo,
		report.BaseCommit,
		string(report.OverallVerdict),
		string(raw),
		report.CreatedAt.UTC().UnixNano(),
	); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot save bench report")
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM bench_variant_diffs WHERE bench_id=?`, report.ID); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot clear prior bench variant diffs")
	}

	nowNs := time.Now().UTC().UnixNano()
	const insDiff = `INSERT INTO bench_variant_diffs (bench_id, variant, patch, updated_at_ns) VALUES (?, ?, ?, ?)`
	for _, v := range report.Variants {
		patch, ok := cleanDiffs[v.Variant]
		if !ok {
			continue
		}
		if _, err := tx.ExecContext(ctx, insDiff, report.ID, v.Variant, patch, nowNs); err != nil {
			return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot save bench variant diff")
		}
	}

	if err := tx.Commit(); err != nil {
		return security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit bench report and diffs")
	}
	return nil
}

// CreateBenchReportWithDiffsAndGates atomically inserts a new BenchReport, its variant diffs,
// and any server-generated accountability gates in a single IMMEDIATE transaction.
// Returns (false, nil) if a report with report.ID already exists (preventing duplicate overwrites
// or orphaned gates under concurrency).
func (s *SQLiteStore) CreateBenchReportWithDiffsAndGates(
	ctx context.Context,
	report domain.BenchReport,
	variantDiffs map[string][]byte,
	gates []domain.Gate,
) (bool, error) {
	if s == nil || s.db == nil {
		return false, security.InvalidInputError("store is not initialized")
	}
	if err := report.Validate(); err != nil {
		return false, security.InvalidInputError("invalid bench report")
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return false, security.InvalidInputError("cannot encode bench report")
	}
	if err := s.backstop.Check(raw); err != nil {
		return false, err
	}

	validVariants := make(map[string]domain.RunStatus, len(report.Variants))
	for _, v := range report.Variants {
		validVariants[v.Variant] = v.Status
	}
	cleanDiffs := make(map[string][]byte, len(variantDiffs))
	for variant, patch := range variantDiffs {
		status, ok := validVariants[variant]
		if !ok || status == domain.RunStatusBlocked || len(patch) == 0 {
			continue
		}
		if err := (domain.BenchVariant{Name: variant}).Validate(); err != nil {
			return false, security.InvalidInputError("invalid bench variant name")
		}
		if len(patch) > MaxDiffBytes {
			return false, security.InvalidInputError("bench variant diff exceeds size limit")
		}
		if err := s.backstop.Check(patch); err != nil {
			return false, err
		}
		cleanDiffs[variant] = patch
	}

	encodedGates := make([]string, len(gates))
	for i, g := range gates {
		if err := g.Validate(); err != nil {
			return false, security.InvalidInputError("invalid benchmark gate")
		}
		metaRaw := ""
		if len(g.Metadata) > 0 {
			b, merr := json.Marshal(g.Metadata)
			if merr != nil {
				return false, security.InvalidInputError("cannot encode benchmark gate metadata")
			}
			metaRaw = string(b)
		}
		checkBuf := g.Reason + "\n" + g.Assignee + "\n" + g.Channel + "\n" + metaRaw
		if err := s.backstop.Check([]byte(checkBuf)); err != nil {
			return false, err
		}
		encodedGates[i] = metaRaw
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.beginImmediateTx(ctx)
	if err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot begin bench create transaction")
	}
	defer func() { _ = tx.Rollback() }()

	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM bench_reports WHERE id = ?`, report.ID).Scan(&existing); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_read_failed", "cannot check existing bench report")
	}
	if existing > 0 {
		return false, nil
	}

	const insReport = `INSERT INTO bench_reports (
	id, source_run_id, repo, base_commit, overall_verdict, report_json, created_at_ns
) VALUES (?, ?, ?, ?, ?, ?, ?)`
	if _, err := tx.ExecContext(ctx, insReport,
		report.ID,
		report.SourceRunID,
		report.Repo,
		report.BaseCommit,
		string(report.OverallVerdict),
		string(raw),
		report.CreatedAt.UTC().UnixNano(),
	); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert bench report")
	}

	nowNs := time.Now().UTC().UnixNano()
	const insDiff = `INSERT INTO bench_variant_diffs (bench_id, variant, patch, updated_at_ns) VALUES (?, ?, ?, ?)`
	for _, v := range report.Variants {
		patch, ok := cleanDiffs[v.Variant]
		if !ok {
			continue
		}
		if _, err := tx.ExecContext(ctx, insDiff, report.ID, v.Variant, patch, nowNs); err != nil {
			return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert bench variant diff")
		}
	}

	const insGate = `INSERT INTO gates (
	id, run_id, kind, decision, assignee, channel, reason, resolution_note, metadata_json, created_at_ns, resolved_at_ns, resolved_by
) VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, ?, 0, '')`
	for i, g := range gates {
		createdAt := g.CreatedAt
		if createdAt.IsZero() {
			createdAt = time.Now().UTC()
		}
		if _, err := tx.ExecContext(ctx, insGate,
			g.ID,
			g.RunID,
			string(g.Kind),
			string(g.Decision),
			g.Assignee,
			g.Channel,
			g.Reason,
			encodedGates[i],
			createdAt.UTC().UnixNano(),
		); err != nil {
			return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot insert benchmark accountability gate")
		}
	}

	if err := tx.Commit(); err != nil {
		return false, security.NewBoundaryError(security.ErrInvalidInput, "store_write_failed", "cannot commit bench report and gates")
	}
	return true, nil
}

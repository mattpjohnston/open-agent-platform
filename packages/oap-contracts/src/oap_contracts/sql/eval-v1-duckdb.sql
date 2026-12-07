-- OAP Eval V1 Canonical Analytical Tables (DuckDB-Compatible DDL)
-- Source of truth: unified-plan-v3-core.md (plan 4.2, plan 5 week 3)
-- Scope: Phase 1 Eval V1 run history in local DuckDB + Parquet. No charts, no alerts.
-- Note: All 134 plan 4.2 column names match verbatim. eval_configs adds 2 PROPOSAL
-- reconciliation columns (max_iterations, max_output_tokens) from plan 4.3 RunConfig
-- so one unified config_id covers all five identity dimensions. Concrete SQL data
-- types, PRIMARY KEY definitions, CHECK constraints, and idempotent MERGE keys are
-- PROPOSAL items documented in design/contracts-v1.md.

CREATE TABLE IF NOT EXISTS eval_tasks (
    task_id           VARCHAR     NOT NULL,
    task_version      VARCHAR     NOT NULL, -- SHA-256 hex (plan 4.2)
    plane             VARCHAR     NOT NULL, -- ExecutionPlane (plan 4.3)
    suite_type        VARCHAR     NOT NULL,
    domain_id         VARCHAR,
    difficulty        VARCHAR     NOT NULL,
    is_anchor_task    BOOLEAN     NOT NULL,
    introduced_epoch  VARCHAR     NOT NULL,
    retired_epoch     VARCHAR,
    oracle_diff_loc   INTEGER,
    dockerfile_digest VARCHAR,
    verifier_sha      VARCHAR     NOT NULL,
    oracle_sha        VARCHAR,
    created_at        TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (task_id, task_version) -- PROPOSAL composite key
);

CREATE TABLE IF NOT EXISTS eval_configs (
    config_id              VARCHAR     NOT NULL PRIMARY KEY, -- SHA-256 hex (plan 4.2)
    logged_model_id        VARCHAR,
    runtime_name           VARCHAR     NOT NULL,
    runtime_version        VARCHAR     NOT NULL,
    model_family           VARCHAR     NOT NULL,
    model_id               VARCHAR     NOT NULL,
    model_snapshot         VARCHAR     NOT NULL,
    reasoning_effort       VARCHAR     NOT NULL,
    thinking_budget_tokens INTEGER,
    api_protocol           VARCHAR     NOT NULL,
    retain_reasoning       BOOLEAN     NOT NULL,
    context_compaction     VARCHAR     NOT NULL,
    temperature            DOUBLE,
    gateway_endpoint       VARCHAR,
    auth_mode              VARCHAR     NOT NULL,
    activation_mode        VARCHAR     NOT NULL,
    prompt_sha256          VARCHAR     NOT NULL,
    skills_overlay_hash    VARCHAR     NOT NULL,
    skills_json            JSON        NOT NULL,
    context_files_json     JSON        NOT NULL,
    mcp_servers_json       JSON        NOT NULL,
    max_iterations         INTEGER     NOT NULL CHECK (max_iterations >= 1), -- PROPOSAL reconciliation from plan 4.3 RunConfig
    max_output_tokens      INTEGER     NOT NULL CHECK (max_output_tokens >= 1), -- PROPOSAL reconciliation from plan 4.3 RunConfig
    timeout_s              INTEGER     NOT NULL CHECK (timeout_s >= 1),
    cpu_limit              DOUBLE      NOT NULL CHECK (cpu_limit > 0),
    memory_mb              INTEGER     NOT NULL CHECK (memory_mb >= 1),
    network_mode           VARCHAR     NOT NULL CHECK (network_mode = 'none') -- PROPOSAL Phase 1 SQL alignment
);

CREATE TABLE IF NOT EXISTS eval_runs (
    run_id           VARCHAR     NOT NULL PRIMARY KEY,
    plane            VARCHAR     NOT NULL,
    suite_id         VARCHAR     NOT NULL,
    suite_version    VARCHAR     NOT NULL,
    suite_type       VARCHAR     NOT NULL,
    git_sha          VARCHAR     NOT NULL,
    trigger_source   VARCHAR     NOT NULL,
    runner_backend   VARCHAR     NOT NULL,
    trace_backend    VARCHAR     NOT NULL,
    runner_host_spec VARCHAR     NOT NULL,
    started_at       TIMESTAMPTZ NOT NULL,
    finished_at      TIMESTAMPTZ,
    status           VARCHAR     NOT NULL,
    CHECK (finished_at IS NULL OR finished_at >= started_at) -- PROPOSAL
);

CREATE TABLE IF NOT EXISTS eval_trials (
    trial_id                   VARCHAR     NOT NULL PRIMARY KEY, -- sha256(run_id, config_id, task_id, trial_index) (plan 4.2)
    run_id                     VARCHAR     NOT NULL REFERENCES eval_runs(run_id),
    config_id                  VARCHAR     NOT NULL REFERENCES eval_configs(config_id),
    task_id                    VARCHAR     NOT NULL,
    task_version               VARCHAR     NOT NULL,
    trial_index                INTEGER     NOT NULL CHECK (trial_index >= 0),
    trace_id                   VARCHAR,
    verifier_passed            BOOLEAN     NOT NULL,
    claimed_done               BOOLEAN     NOT NULL,
    false_done                 BOOLEAN     NOT NULL CHECK (false_done = (claimed_done AND NOT verifier_passed)),
    exit_reason                VARCHAR     NOT NULL,
    duration_s                 DOUBLE      NOT NULL CHECK (duration_s >= 0),
    gateway_turn0_input_tokens BIGINT      CHECK (gateway_turn0_input_tokens IS NULL OR gateway_turn0_input_tokens >= 0),
    total_input_tokens         BIGINT      NOT NULL CHECK (total_input_tokens >= 0),
    cached_input_tokens        BIGINT      NOT NULL CHECK (cached_input_tokens >= 0),
    cache_write_tokens         BIGINT      NOT NULL CHECK (cache_write_tokens >= 0),
    reasoning_tokens           BIGINT      NOT NULL CHECK (reasoning_tokens >= 0),
    output_tokens              BIGINT      NOT NULL CHECK (output_tokens >= 0),
    subagent_tokens            BIGINT      NOT NULL CHECK (subagent_tokens >= 0),
    token_source               VARCHAR     NOT NULL,
    billed_cost_usd            DOUBLE      CHECK (billed_cost_usd IS NULL OR billed_cost_usd >= 0),
    estimated_list_usd         DOUBLE      NOT NULL CHECK (estimated_list_usd >= 0),
    patch_bloat_ratio          DOUBLE      CHECK (patch_bloat_ratio IS NULL OR patch_bloat_ratio >= 0),
    out_of_scope_files         INTEGER     CHECK (out_of_scope_files IS NULL OR out_of_scope_files >= 0),
    lint_clean                 BOOLEAN,
    tool_calls_total           INTEGER     NOT NULL CHECK (tool_calls_total >= 0),
    tool_errors_total          INTEGER     NOT NULL CHECK (tool_errors_total >= 0),
    triggered_skills           VARCHAR[]   NOT NULL,
    container_image_digest     VARCHAR,
    atif_artifact_uri          VARCHAR,
    diff_artifact_uri          VARCHAR,
    suite_date                 DATE        NOT NULL,
    created_at                 TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (task_id, task_version) REFERENCES eval_tasks(task_id, task_version)
);

CREATE TABLE IF NOT EXISTS eval_grades (
    grade_id          VARCHAR     NOT NULL PRIMARY KEY,
    assessment_id     VARCHAR,
    trial_id          VARCHAR     NOT NULL REFERENCES eval_trials(trial_id),
    trace_id          VARCHAR,
    grader_name       VARCHAR     NOT NULL,
    grader_type       VARCHAR     NOT NULL,
    grader_version    VARCHAR     NOT NULL,
    judge_model_id    VARCHAR,
    judge_cost_usd    DOUBLE      CHECK (judge_cost_usd IS NULL OR judge_cost_usd >= 0),
    criterion         VARCHAR     NOT NULL,
    passed            BOOLEAN     NOT NULL,
    triage_tag        VARCHAR,
    raw_score         DOUBLE,
    rationale         VARCHAR,
    mast_failure_mode VARCHAR,
    ppi_audit_flag    BOOLEAN     NOT NULL,
    calibration_id    VARCHAR,
    judge_tpr         DOUBLE      CHECK (judge_tpr IS NULL OR (judge_tpr >= 0 AND judge_tpr <= 1)),
    judge_tnr         DOUBLE      CHECK (judge_tnr IS NULL OR (judge_tnr >= 0 AND judge_tnr <= 1)),
    graded_at         TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS model_pricing_history (
    model_snapshot         VARCHAR     NOT NULL,
    effective_from         TIMESTAMPTZ NOT NULL,
    effective_to           TIMESTAMPTZ,
    input_per_1m_usd       DOUBLE      NOT NULL CHECK (input_per_1m_usd >= 0),
    cache_read_per_1m_usd  DOUBLE      NOT NULL CHECK (cache_read_per_1m_usd >= 0),
    cache_write_per_1m_usd DOUBLE      NOT NULL CHECK (cache_write_per_1m_usd >= 0),
    reasoning_per_1m_usd   DOUBLE      NOT NULL CHECK (reasoning_per_1m_usd >= 0),
    output_per_1m_usd      DOUBLE      NOT NULL CHECK (output_per_1m_usd >= 0),
    PRIMARY KEY (model_snapshot, effective_from), -- PROPOSAL composite key
    CHECK (effective_to IS NULL OR effective_to > effective_from)
);

CREATE TABLE IF NOT EXISTS eval_summary_metrics (
    run_id                         VARCHAR NOT NULL REFERENCES eval_runs(run_id),
    suite_id                       VARCHAR NOT NULL,
    suite_version                  VARCHAR NOT NULL,
    is_anchor_task                 BOOLEAN NOT NULL,
    domain_id                      VARCHAR CHECK (domain_id IS NULL OR length(domain_id) > 0), -- NULL = suite-wide aggregate; non-empty check prevents '' collision with NULL in COALESCE index (PROPOSAL)
    config_id                      VARCHAR NOT NULL REFERENCES eval_configs(config_id),
    n_tasks                        INTEGER NOT NULL CHECK (n_tasks >= 1),
    operational_pass_at_1          DOUBLE  NOT NULL CHECK (operational_pass_at_1 >= 0 AND operational_pass_at_1 <= 1),
    operational_pass_pow_3         DOUBLE  CHECK (operational_pass_pow_3 IS NULL OR (operational_pass_pow_3 >= 0 AND operational_pass_pow_3 <= 1)),
    ci95_low                       DOUBLE  CHECK (ci95_low IS NULL OR (ci95_low >= 0 AND ci95_low <= 1)),
    ci95_high                      DOUBLE  CHECK (ci95_high IS NULL OR (ci95_high >= 0 AND ci95_high <= 1)),
    infra_crash_rate               DOUBLE  NOT NULL CHECK (infra_crash_rate >= 0 AND infra_crash_rate <= 1),
    false_done_rate                DOUBLE  NOT NULL CHECK (false_done_rate >= 0 AND false_done_rate <= 1),
    as_run_cpvs_usd                DOUBLE  CHECK (as_run_cpvs_usd IS NULL OR as_run_cpvs_usd >= 0),
    constant_rate_cpvs_usd         DOUBLE  CHECK (constant_rate_cpvs_usd IS NULL OR constant_rate_cpvs_usd >= 0),
    rg_corrected_rate              DOUBLE  CHECK (rg_corrected_rate IS NULL OR (rg_corrected_rate >= 0 AND rg_corrected_rate <= 1)),
    ppi_ci_low                     DOUBLE  CHECK (ppi_ci_low IS NULL OR (ppi_ci_low >= 0 AND ppi_ci_low <= 1)),
    ppi_ci_high                    DOUBLE  CHECK (ppi_ci_high IS NULL OR (ppi_ci_high >= 0 AND ppi_ci_high <= 1)),
    expected_error_cost_per_1k_usd DOUBLE  CHECK (expected_error_cost_per_1k_usd IS NULL OR expected_error_cost_per_1k_usd >= 0),
    cross_model_skill_delta          DOUBLE,
    avg_patch_bloat_ratio          DOUBLE  CHECK (avg_patch_bloat_ratio IS NULL OR avg_patch_bloat_ratio >= 0),
    CHECK (ci95_low IS NULL OR ci95_high IS NULL OR ci95_low <= ci95_high), -- PROPOSAL
    CHECK (ppi_ci_low IS NULL OR ppi_ci_high IS NULL OR ppi_ci_low <= ppi_ci_high) -- PROPOSAL
);

-- PROPOSAL: unique expression index handles nullable domain_id while preventing
-- duplicate summary rows on double-sync (plan 5 exit gate).
CREATE UNIQUE INDEX IF NOT EXISTS eval_summary_metrics_uniq_idx
    ON eval_summary_metrics (run_id, suite_id, suite_version, is_anchor_task, COALESCE(domain_id, ''), config_id);

# OAP v2 deterministic outer loops and idle-fallback verification spike

- **Status:** Partially superseded historical architecture spike (2026-12-31). The core rigid 5-stage `Loop` / `WorkItem` / `Attempt` / `WorkspaceLease` engine in Sections 1–4 (`loops.yaml`, cross-platform resource monitoring, Quick review configuration, retired `oap loop` CLI, and Section 5 Decision #1) — and the intermediate generalized Watcher/Claim daemon proposal — are **superseded** by Stage 3 `#158`'s single deduplicated external run-request trigger (`oap run-request`) paired with conditional expected-OID Git pushes and zero-token `git merge-tree` replay in user scripts (see [VISION.md](VISION.md), [ROADMAP.md](ROADMAP.md), and [ARCHITECTURE.md](ARCHITECTURE.md)).
- **Surviving invariants retained in Stage 2/3 (`#150`, `#151`, `#157`, `#158`):** persisted `Interactive > Background` priority preemption, optional fresh-context teardown (`native_session_id = None`), default local-branch-only publication with permanent refusal of auto-merge, double-enforced positive-only recursive `**` `sensitive_path_globs` (rejecting `!` negation), `OutcomeUncertain` crash recovery + dual-key fencing (`#149`), deferral-vs-failure separation, 3-layer `ExecutionAccess::ReadOnly` enforcement, mandatory independent-family review, optional `Cede` exit-75 receipt disambiguation and `Pace` stdout-only `monthly`-before-`weekly` parsing, single SQLite WAL store, Z3 formal proofs (`formal/smt/background_policy.smt2`), foreground `Esc` isolation, and instant global/per-project pause kill switches. Stage 1 (`#148`) remains untouched.
- **Related specs:** [VISION.md](VISION.md), [ROADMAP.md](ROADMAP.md), [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [PROTOCOL.md](PROTOCOL.md)
- **Reference patterns:**
  - Deterministic outer loop with fresh context per iteration (`x.com/mitchellh/status/2136156145714950246`): a deterministic controller selects one bounded unit of work, runs one fresh-context attempt in an isolated worktree, verifies against deterministic gates, writes an immutable receipt, and tears down the context before the next iteration.
  - Idle-fallback continuous verification (`x.com/mitchellh/status/2135740151490109537`): when the host is quiet (`load < threshold` for `N` minutes and `0` active interactive threads), run zero-token local fuzzers, benchmarks, or invariant suites under `Cede`, promoting only genuine minimized failures into queued fix attempts.
- **Evidence base:**
  - Direct inspection of OAP v2 (`crates/oap-domain`, `crates/oap-store`, `crates/oap-server`, `crates/oap-harness`, `crates/oap-guidance/src/glob.rs`, `crates/oap-worktree`, `formal/smt/*.smt2`, and `web/src/`).
  - Open GitHub issues `#148`, `#149`, `#150`, `#151`, `#152`, `#153`, `#156`, `#157`, and `#108` under Project #2.
  - Sibling CLI contracts inspected live and via docs: `cede` (receipt schema 3), `pace` (`schema_version: 2`, `docs/allowance-json-contract.md`), `passdown` (`ProposalEnvelope` v1), `latis` (`verify-step`, `proof`, `agent-policy`), and `proofrig` (`oap.plugin.v1`, `run-record/v1`).
  - Failure modes observed in a temporary prototype loop controller: exit-75 deferral ambiguity, exit-0 structured failure reports, multi-window monthly-before-weekly quota parsing, recursive `**` sensitive-path matching, concurrent queue update races, permissive local auto-approve configs bypassing read-only reviews, and per-repo circuit breakers.

---

## Executive summary

OAP v2 can make deterministic outer loops and idle-fallback continuous verification first-class capabilities in **Stage 3** without enlarging Stage 1 (`#147`, `#148`, `#113`, `#156`, or the 2-week daily-driver gate), without turning OAP into a DAG workflow engine, and without hard dependencies on sibling CLIs.

Four verified findings shape this design:

1. **Pull `PriorityClass` forward into Stage 3 (`#151`) and adopt `Loop` + `WorkItem` + `Attempt` + `WorkspaceLease`.** Today `PriorityClass` (`Craft | Chore`) lives only in RAM in `crates/oap-server/src/state.rs:94` and is absent from SQLite and `PROTOCOL.md`. Persisting a 3-level `PriorityClass` (`Interactive > Background > IdleFallback`) in Stage 3 avoids wire migration debt and ensures daemon restarts never weaken `SecretBackstop` fail-closed aborts on unattended work.
2. **Disambiguate `Cede` exit code `75` strictly by receipt inspection.** Live `cede` documentation confirms that both a `Cede` deferral and a child process exiting `75` return exit code `75`. OAP must capture `cede: receipt <id>` from `stderr`, run `cede inspect <id> --json`, and branch on `outcome.kind` and `termination.cause`.
3. **Fix `Pace` live payload traps before gating unattended quota.** Live `pace status --format json` writes provider timeout warnings to `stderr` before JSON on `stdout`, and `chat_gpt_plus` can emit `kind: "rolling_5h"` with `window_secs: 604800` (observed). OAP must parse `stdout` only, classify `monthly` before `weekly` before `rolling_5h` using both `kind` and `window_secs`, apply the 3-state caller model (`Current`, `Stale/Degraded`, `Unknown`), and fail closed when subscription allowance is stale or unknown.
4. **Close verified `oap-harness` read-only gaps before Stage 2 `#157` reviews and Stage 3 loops.** Today `crates/oap-harness/src/acp.rs:138` hardcodes `"writeTextFile": true` and `"terminal": true`, `crates/oap-domain/src/types.rs:180-198` marks `supports_plan_mode: false` for `Codex`, `Acp`, and `Pi`, and `crates/oap-harness/src/codex.rs` passes no read-only sandbox flag in `NativeLocal`. Read-only attempts require 3-layer enforcement: harness lock, detached worktree, and post-attempt host zero-diff check.

---

## 1. Domain model and lifecycle fit (`oap-domain` / `oap-store` / `oap-server`)

### 1.1 Entity naming and composition options

This spike evaluated three options against [VISION.md](VISION.md) single-name discipline and `#151` lifecycle separation:

| Option | Model | Assessment |
| --- | --- | --- |
| **1A (Recommended)** | `Loop` + `WorkItem` + `Attempt` + `WorkspaceLease` | Separates durable controller identity (`Loop`), bounded queued work (`WorkItem`), fresh-context execution (`Attempt` backed by an ephemeral `Thread`), and single-writer git lock (`WorkspaceLease`). Unifies `#151` named scheduled and queued bots without introducing a second concept. |
| **1B (Rejected)** | Reuse `Thread` with synthetic `reset_context` turns | Violates `#151` lifecycle separation. Risks `native_session_id` context carryover across iterations and crowds interactive thread triage with idle sweep runs. |
| **1C (Rejected)** | Name the entity `Chore` | Collides with `PriorityClass::Chore` in `crates/oap-domain/src/types.rs:208` and blurs LLM background loops with zero-token `IdleFallback` compute sweeps. |

**Recommended entity definitions (Option 1A):**

- **`Loop` (`LoopId`, prefix `loop_`).** Durable outer controller identity, desired armed or paused state, policy configuration, trigger (`queue`, `schedule`, `idle_fallback`, or `manual`), monotonic `fence`, and circuit-breaker state.
- **`WorkItem` (`WorkItemId`, prefix `wi_`).** One bounded unit of work owned by a `Loop`, carrying optional linear chain coordinates (`chain_id`, `stage_index`, `parent_item_id`), `target_paths`, `sensitive`, `author_family`, `failure_fingerprint`, and `replay_policy`.
- **`Attempt` (`AttemptId`, prefix `att_`).** One fresh-context execution of a `WorkItem` or synthetic idle sweep. Each LLM-backed `Attempt` creates an ephemeral `Thread` with `loop_attempt_id` set and `native_session_id` forced to `None` on start. OAP closes the harness session unconditionally in teardown before allowing `attempt_seq + 1` to start.
- **`WorkspaceLease` (`LeaseId`, prefix `lse_`).** Exclusive lock record for `(project_id, worktree_path)` with `owner_kind`, `owner_id`, `access_mode`, TTL, monotonic `lease_fence`, and explicit teardown status (`active`, `released`, `retained_dirty`, or `expired`).

**Takeover bridge:** Selecting **Take over in interactive thread** converts or attaches a normal `Interactive` `Thread` to the preserved worktree and branch of an `Attempt`. This keeps stateless outer loops cleanly separated from stateful interactive work while preserving one-action continuation.

### 1.2 Composition on Stage 2 (`#149`, `#150`, `#157`) and Stage 3 (`#151`)

- **Durable execution (`#149`).** Handover-before-call `unknown` send state and `"outcome uncertain"` govern crash recovery. If `oap-server` restarts during a `replay: "unsafe"` attempt, recovery marks the attempt `OutcomeUncertain`, does not auto-retry, does not silently increment the circuit breaker, retains any dirty worktree under `#148` safety checks, and wakes **Needs Attention**. `replay` defaults to `"unsafe"` and never upgrades after restart. Only read-only stages (`idle-fuzz`, `idle-bench`, `radar-fetch`, `review`) may declare `replay: "safe"`, still capped at `restartLimit = 5`. Dual-key fencing `(loop_fence, attempt_launch_fence)` drops stale callbacks from killed or replaced subprocesses. First-writer-wins task `memo` prevents duplicate PR creation or duplicate approval prompts across restarts.
- **Native harness, `oap.yaml`, and integer cost accounting (`#150`).** Pinned base-branch `oap.yaml` supplies declarative repo gates, `Cede` memory bounds, and additive sensitive-path globs. Each `AttemptReceipt` records integer `cost_usd_ticks` (`10^-10` USD) and `cost_is_partial`. Zero-token `IdleFallback` attempts record `cost_usd_ticks = 0` and `cost_is_partial = false`. Open-weight `NativeHarness` handles off-peak bulk builds and radar fetches alongside BYO CLI and ACP harnesses.
- **Cross-family review and `/best-of-n` (`#157`).** Build receipts persist `model_family` as `author_family`. Review stages run `oap review --base <ref> --depth quick|deep --exclude-family <author_family> --json` and write cited `P0` to `P3` findings into `#152` SQLite review comments. Tier 2 innovation spikes reuse compare-only `/best-of-n` worktree fan-out.
- **Suspendable parked tasks and lifecycle ownership (`#151`).** Parked loops (`IdleWaiting`, `Deferred`, `Paused`, `BreakerOpen`, `NeedsAttention`) hold zero live harness sessions and emit zero LLM calls. Their `wake()` descriptor returns `{ active: false, at: next_due_ms }`. `snooze_until_needed` keeps clean no-op runs quiet; only diffs, minimized failures, open breakers, or `OutcomeUncertain` wake the operator. Foreground `Esc` cancels only foreground `Interactive` work and leaves `Background` and `IdleFallback` loops untouched.

### 1.3 `PriorityClass` pull-forward analysis (`#151` Stage 3 versus `#108` Stage 4)

**Observed baseline:**
- `crates/oap-domain/src/types.rs:208` defines `PriorityClass { Craft, Chore }`.
- `formal/smt/orchestrator_tx.smt2:348-452` proves `Craft > Chore` preemption and uncapped `Craft`.
- `crates/oap-server/src/worker.rs:1421,1736,1780,1828,2904` already fails closed on `SecretBackstop` hits when `priority == PriorityClass::Chore`.
- `crates/oap-server/src/state.rs:94` stores `thread_priorities` in memory only. Neither `crates/oap-store/src/schema.rs` nor `docs/v2/PROTOCOL.md` persists or exposes `PriorityClass` yet.

| Option | Trade-off | Verdict |
| --- | --- | --- |
| **Wait for `#108` (Stage 4)** | If Loops ship in Stage 3 while `PriorityClass` stays in memory, any daemon restart resets running loop threads back to `Craft`, losing fail-closed `SecretBackstop` enforcement and priority preemption. Two levels also fail to separate LLM `Background` work from zero-token `IdleFallback` compute. | Rejected |
| **Pull into `#151` (Stage 3)** | Replace in-memory `Craft | Chore` with persisted 3-level `PriorityClass { Interactive, Background, IdleFallback }` before `PriorityClass` enters `PROTOCOL.md` or SQLite (zero wire migration cost). Stage 4 (`#108`) keeps org policy locks, multi-tenant budgets, and fleet scheduling. | **Recommended** |

**3-level `PriorityClass` rules (rank `0 < 1 < 2`):**

- **`Interactive` (rank 0).** Strictly unlimited. Never blocked by loop concurrency caps, host deferrals, `Pace` limits, peak windows, or circuit breakers. `SecretBackstop` redacts ordinary secrets; canary hits abort fail-closed.
- **`Background` (rank 1).** Bounded by `max_concurrent_background` (default `1`), host admission, `Pace` caps, peak windows, sensitive-path fences, and per-repo circuit breakers. `SecretBackstop` aborts fail-closed. Never acquires a write lease on a dirty or interactively leased workspace.
- **`IdleFallback` (rank 2).** Zero-token compute only (`uses_llm == false`). Admitted only when `active_interactive == 0`, `active_background == 0`, `load1 < idle_load_threshold` sustained for at least `idle_minutes`, and host admission passes. Configurable `preempt_idle_on_interactive` supports `"cancel"` (default, issuing `cede cancel` or `SIGTERM` so interactive work gets CPU and RAM immediately) or `"deprioritize"`.

### 1.4 Loop and attempt state machines

```mermaid
stateDiagram-v2
    [*] --> IdleWaiting
    IdleWaiting --> Running: "eligible item or idle window ready"
    IdleWaiting --> Deferred: "infra/quota/peak/dirty deferral"
    Deferred --> IdleWaiting: "retry_after_ms reached"
    Running --> IdleWaiting: "CompletedClean (snooze)"
    Running --> NeedsAttention: "ReadyForReview or OutcomeUncertain or SecurityBlocked"
    Running --> Deferred: "DeferredInfra (no breaker increment)"
    Running --> BreakerOpen: "consecutive_failures >= max"
    Running --> IdleWaiting: "Cancelled (no breaker increment)"
    BreakerOpen --> IdleWaiting: "human reset-breaker"
    NeedsAttention --> IdleWaiting: "human approve/discard/snooze"
    IdleWaiting --> Paused: "loop or global pause"
    Deferred --> Paused: "loop or global pause"
    Running --> Paused: "pause (drain or cancel-running)"
    Paused --> IdleWaiting: "resume"
```

**Attempt lifecycle:** `Admitting` -> `Leased` -> `Executing` -> `Verifying` -> `TearingDown` -> `Terminal(AttemptOutcome)`.

| `AttemptOutcome` | Breaker delta | Work item next status | Alert behavior |
| --- | --- | --- | --- |
| `CompletedClean` | Reset to `0` | `done` (synthetic idle creates no queue row) | Quiet (`snooze_until_needed`) |
| `ReadyForReview` | Reset to `0` | `awaiting_approval` (or advance linear chain) | Wake **Needs Attention** |
| `DeferredInfra(reason)` | `0` (unchanged) | `pending` | Quiet status update (`deferred: <reason>`) |
| `Cancelled` | `0` (unchanged) | `pending` if preempted, `killed` if user-killed | Quiet unless operator-triggered |
| `FailedGate` / `FailedHarness` / `TimedOut` / `SecurityBlocked` | `+1` | `failed` | Wake on Tier 4 repro promotion, `SecurityBlocked`, or `BreakerOpen` |
| `OutcomeUncertain` | `0` (halt auto-retry) | `uncertain` | Wake **Needs Attention** immediately |

### 1.5 SQLite schema (additive migration on `crates/oap-store/src/schema.rs`)

All loop state lives in OAP's existing single SQLite WAL database under one `EventSink` `BEGIN IMMEDIATE` transaction (never a second database). Existing `events`, `command_receipts`, and `outbox_effects` tables are reused verbatim.

```sql
-- Additive columns on existing `threads` table (via apply_additive_migrations):
--   priority_class TEXT NOT NULL DEFAULT 'interactive'
--       CHECK(priority_class IN ('interactive', 'background', 'idle_fallback'))
--   loop_attempt_id TEXT REFERENCES loop_attempts(id)

CREATE TABLE IF NOT EXISTS loop_global_state (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    global_paused INTEGER NOT NULL DEFAULT 0 CHECK(global_paused IN (0, 1)),
    paused_at_ms INTEGER,
    paused_reason TEXT,
    idle_since_ms INTEGER,
    last_host_probe_ms INTEGER
);

CREATE TABLE IF NOT EXISTS loops (
    id TEXT PRIMARY KEY,
    project_id TEXT REFERENCES projects(id),
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK(kind IN ('queue', 'schedule', 'idle_fallback', 'manual')),
    priority_class TEXT NOT NULL CHECK(priority_class IN ('background', 'idle_fallback')),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    desired_state TEXT NOT NULL DEFAULT 'armed' CHECK(desired_state IN ('armed', 'paused')),
    policy_json TEXT NOT NULL,
    config_digest TEXT NOT NULL,
    next_wake_at_ms INTEGER,
    breaker_open INTEGER NOT NULL DEFAULT 0 CHECK(breaker_open IN (0, 1)),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    breaker_reset_at_ms INTEGER,
    fence INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS loop_work_items (
    id TEXT PRIMARY KEY,
    loop_id TEXT NOT NULL REFERENCES loops(id),
    chain_id TEXT,
    stage_index INTEGER NOT NULL DEFAULT 0,
    parent_item_id TEXT REFERENCES loop_work_items(id),
    tier INTEGER NOT NULL CHECK(tier BETWEEN 1 AND 5),
    stage TEXT NOT NULL,
    project_id TEXT REFERENCES projects(id),
    title TEXT NOT NULL,
    brief TEXT NOT NULL,
    target_paths_json TEXT NOT NULL DEFAULT '[]',
    sensitive INTEGER NOT NULL DEFAULT 0 CHECK(sensitive IN (0, 1)),
    author_family TEXT,
    failure_fingerprint TEXT,
    replay_policy TEXT NOT NULL DEFAULT 'unsafe' CHECK(replay_policy IN ('safe', 'unsafe')),
    timeout_s INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'pending', 'leased', 'awaiting_approval', 'done', 'failed', 'killed', 'uncertain'
    )),
    attempt_count INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_loop_work_items_active_fingerprint
    ON loop_work_items(project_id, failure_fingerprint)
    WHERE failure_fingerprint IS NOT NULL
      AND status IN ('pending', 'leased', 'awaiting_approval', 'uncertain');

CREATE TABLE IF NOT EXISTS workspace_leases (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    workspace_id TEXT REFERENCES workspaces(id),
    owner_kind TEXT NOT NULL CHECK(owner_kind IN ('interactive_thread', 'loop_attempt')),
    owner_id TEXT NOT NULL,
    access_mode TEXT NOT NULL CHECK(access_mode IN ('read_only', 'write')),
    lease_fence INTEGER NOT NULL,
    worktree_path TEXT NOT NULL,
    branch TEXT,
    status TEXT NOT NULL CHECK(status IN ('active', 'released', 'retained_dirty', 'expired')),
    acquired_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER,
    released_at_ms INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_workspace_leases_single_writer
    ON workspace_leases(project_id, worktree_path)
    WHERE status = 'active' AND access_mode = 'write';

CREATE TABLE IF NOT EXISTS loop_attempts (
    id TEXT PRIMARY KEY,
    loop_id TEXT NOT NULL REFERENCES loops(id),
    work_item_id TEXT REFERENCES loop_work_items(id),
    attempt_seq INTEGER NOT NULL,
    thread_id TEXT REFERENCES threads(id),
    workspace_lease_id TEXT REFERENCES workspace_leases(id),
    launch_fence INTEGER NOT NULL,
    stage TEXT NOT NULL,
    priority_class TEXT NOT NULL CHECK(priority_class IN ('background', 'idle_fallback')),
    access_mode TEXT NOT NULL CHECK(access_mode IN ('read_only', 'write')),
    trust_mode TEXT NOT NULL CHECK(trust_mode IN ('native_local', 'vault_sandbox')),
    harness_id TEXT,
    model TEXT,
    model_family TEXT,
    replay_policy TEXT NOT NULL CHECK(replay_policy IN ('safe', 'unsafe')),
    status TEXT NOT NULL CHECK(status IN (
        'admitting', 'leased', 'executing', 'verifying', 'tearing_down', 'terminal'
    )),
    outcome TEXT CHECK(outcome IN (
        'completed_clean', 'ready_for_review', 'deferred_infra', 'cancelled',
        'failed_gate', 'failed_harness', 'timed_out', 'security_blocked', 'outcome_uncertain'
    )),
    deferral_reason TEXT,
    exit_code INTEGER,
    cede_receipt_id TEXT,
    gate_command TEXT,
    gate_exit_code INTEGER,
    diff_sha256 TEXT,
    checkpoint_ref TEXT,
    cost_usd_ticks INTEGER NOT NULL DEFAULT 0,
    cost_is_partial INTEGER NOT NULL DEFAULT 0 CHECK(cost_is_partial IN (0, 1)),
    summary TEXT,
    started_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    UNIQUE(loop_id, attempt_seq)
);
```

### 1.6 Z3 formal invariants (`formal/smt/loop_outer_control.smt2` and `orchestrator_tx.smt2`)

Add a dedicated `formal/smt/loop_outer_control.smt2` file and extend Model 3 in `formal/smt/orchestrator_tx.smt2` so every negated safety obligation returns `unsat`:

1. **Fresh-context guarantee.** Every `LoopAttempt` starts with `native_session_id == None` and `inherited_turns == 0`. Attempt `attempt_seq + 1` on the same `Loop` cannot admit while `attempt_seq` has `session_closed == false`.
2. **3-level priority preemption.** `Interactive > Background > IdleFallback`. `Interactive` is never blocked by loop concurrency, host deferrals, quota caps, or breakers. `IdleFallback` requires `interactive_active == 0`, `background_active == 0`, `idle_elapsed >= idle_minutes`, and `uses_llm == false`.
3. **Single-writer workspace lease exclusion.** No two distinct active leases hold `access_mode == Write` on the same `(project_id, worktree_path)`. No `LoopAttempt` acquires a write lease on a dirty or interactively leased worktree.
4. **Circuit breaker monotonicity and deferral immunity.** Only `FailedGate`, `FailedHarness`, `TimedOut`, and `SecurityBlocked` increment `consecutive_failures`. `DeferredInfra` and `Cancelled` leave `consecutive_failures` unchanged. When `consecutive_failures >= max_consecutive_failures`, admission is denied until an authorized human `ResetBreaker`. `OutcomeUncertain` halts automatic retry without silently tripping or resetting the breaker.
5. **Zero-token parked state.** While a loop is in `Paused`, `IdleWaiting`, `Deferred`, `BreakerOpen`, or `NeedsAttention`, `active_harness_sessions == 0` and `llm_tokens_dispatched == 0`.
6. **Crash recovery and dual-key fencing.** Daemon restart transitions any in-flight `replay == Unsafe` attempt to `OutcomeUncertain` and forbids automatic replay even if policy later declares `Safe`. Any callback with `cb_fence < launch_fence` is dropped with zero state mutation.
7. **Read-only enforcement and `TrustMode` non-downgrade.** Any `access_mode == ReadOnly` attempt requires `perm_allows_write == false` and `post_diff_file_count == 0`, and any `review` stage requires `reviewer_family != author_family` regardless of local CLI auto-approve configuration. A child attempt never downgrades `VaultSandbox` to `NativeLocal`.

---

## 2. Sibling boundaries (`Cede`, `Pace`, `Passdown`, `Latis`, `ProofRig`)

OAP remains fully standalone with zero shared databases, zero compulsory daemons, and zero hard sibling CLI dependencies. Every sibling integration runs behind an optional, bounded CLI/`--json` adapter.

| Sibling | Contract consumed (optional) | Missing / fallback behavior | Deferral versus failure rule |
| --- | --- | --- | --- |
| **Cede** | `cede status --json`, `cede run --need-mib M --limit-mib L --wait 0 -- <cmd>`, `cede inspect <id> --json` (receipt schema 3) | Pure-Rust `/proc/loadavg`, `/proc/meminfo`, `/proc/pressure/{memory,io}` on Linux; OS load/mem on macOS and Windows (`cgroup_enforced: false`) | Disambiguate exit `75` via `cede inspect <id> --json` `outcome.kind` and `termination.cause` |
| **Pace** | `pace status --format json` (`schema_version: 2`, `PACE_NO_BACKGROUND_REFRESH=1` in dry-runs/tests) | Consumer pools report `Unknown`; BYOK/local models gated by OAP integer `cost_usd_ticks` budgets | State 2 (stale) and State 3 (no reading) map to `DeferredInfra` for subscription loops by default |
| **Passdown** | `passdown search --format json --limit 5`, `passdown pr-check --diff - --format json`, `passdown guard check`, Tier 5 `passdown draft add --json -` | Skipped cleanly; live `/handoff` stays owned by OAP | Corrupt/missing optional Passdown stays fail-open for pointer lookup; never writes `.passdown/notes/` directly |
| **Latis** | `latis diff . --pack agent-sec --range <base>..HEAD --json`, `latis verify-step ... --receipt <path>`, `latis proof ...` | Optional gate skipped unless `oap.yaml` explicitly marks it required | `unknown` (`checker_unavailable`) maps to `DeferredInfra`; `failed` / `review_required` fails the gate |
| **ProofRig** | `oap.plugin.v1` stdio scorer (`proofrig oap-score`) | Optional scorer in `oap bench` and Tier 2/4 gates | `PASS` (`P0`) passes; `FAIL` (`A1..A8`) fails; `AMBIGUOUS` (`G1..G3`, `H1..H3`) maps to `DeferredInfra` / **Needs Attention** |

### 2.1 `Cede` contract and exit-75 disambiguation

Verified against live `cede` (receipt schema 3):

- **Admission probe:** Run `cede status --json` with a 3-second timeout and parse `stdout` only. Read `service_state` (`"running"`, `"stopped"`, or `"unreachable"`), `stale`, `host_checks.{memory_pressure_avg10, disk_pressure_avg10, state_disk_available_bytes, state_disk_floor_bytes}`, `binding_limit.limit_bytes`, `total_reserved_bytes`, `running_jobs`, and `max_running`.
- **Execution:** Launch deterministic gates and Tier 4 sweeps with `cede run --need-mib <M> --limit-mib <L> --wait 0 -- <cmd...>`. Using `--wait 0` keeps OAP's scheduler non-blocking.
- **Mandatory receipt disambiguation:** Both a `Cede` deferral and a child command exiting `75` return exit code `75`. OAP captures `cede: receipt <id>` from `stderr`, invokes `cede inspect <id> --json`, and classifies strictly by the receipt:
  - `outcome.kind == "deferred"` (`reason` in `memory`, `busy`, `queue`, `timeout`, optional `hold`) -> `DeferredInfra(CedeDeferred)`. Zero breaker increment, zero repro task.
  - `outcome.kind == "cancelled"` or `termination.cause == "cancelled"` -> `Cancelled`.
  - `outcome.kind == "exited"` with `termination.cause == "job_limit"` -> `FailedGate(OomJobLimit)`. Increments breaker so OOM loops stop; surfaces `--limit-mib` diagnostic.
  - `outcome.kind == "exited"` with `code != 0` (including `code == 75`) -> genuine `FailedGate`. Eligible for Tier 4 repro promotion.
  - Missing or unreadable receipt after exit `75` -> fail closed as `DeferredInfra(CedeReceiptUnverifiable)`. Never file a repro task without proof the command ran.
- **Standalone fallback:** Default `host.require_cede: false` keeps OAP portable on hosts without `Cede`, falling back to `/proc` + PSI on Linux and OS load/memory APIs on macOS and Windows. Receipts record `admission_mode: "native_fallback"` and `cgroup_enforced: false`. Operators on Linux workstations can set `host.require_cede: true` to fail closed whenever `cede` is stopped, unreachable, or stale.

### 2.2 `Pace` contract and standalone fallback

Verified against `pace/docs/allowance-json-contract.md` (`schema_version: 2`) and a live `pace status --format json` probe:

- **Stdout-only parsing:** Live `pace` writes provider timeout warnings to `stderr` (observed for `grok` and `agy` timeouts) while emitting clean JSON on `stdout`. OAP parses `stdout` strictly and never merges `stderr` into JSON parsing.
- **Three-state caller model:**
  - *State 1 (Current reading):* `state.status == "active"`, `source_health` in `{"live_local", "web_session", "browser_extension"}`, oldest window `age_secs < 600` (`ref_now = evaluated_at_unix_secs ?? captured_at_unix_secs`), and `last_attempt` omitted or `kind == "ok"`.
  - *State 2 (Stale, retained, or degraded attempt):* `source_health == "snapshot_cache"`, or `age_secs >= 600`, or failing `last_attempt.kind`. Unattended loops default to `stale_policy: "defer"` (`DeferredInfra(QuotaStale)`).
  - *State 3 (No reading):* `state.status` is `"degraded"` or `"unconfigured"` (no `windows`). Treated strictly as `Unknown`, never `0%` used.
- **Multi-window classification order:** Live `chat_gpt_plus` output emitted `window_kind: "rolling_5h"` alongside `resets_in_secs: 540511` (~6.25 days, observed). OAP must classify `monthly` (`kind == "monthly"` or `window_secs >= 2_000_000`) before `weekly` (`kind == "weekly_7d"` or `window_secs >= 500_000`) before `rolling_5h`. Take `max()` within each class, filter cross-family sub-pools (such as `pool_label` containing `"claude"` on `google_ultra`), and gate on `monthly >= 100%`, `pace.kind == "exhausted"`, `five_hour >= cap_pct`, or `weekly >= cap_pct`.
- **Peak-window ownership:** OAP owns `routing.peak_windows` in host `loops.yaml` (for example, skipping 2x peak UTC windows for high-volume bulk routes). `Pace` stays a pure allowance reporter with zero routing or dispatch logic.
- **Standalone fallback:** When `pace` is absent, consumer subscription pools report `Unknown`. Metered BYOK and local models (`NativeHarness`, Ollama, llama.cpp) are gated by OAP's own integer `cost_usd_ticks` daily and per-attempt caps (`#150`). Subscription-backed unattended loops defer under `unknown_quota_policy: "defer"` unless the operator explicitly enables `allow_without_pace: true`. OAP never reads unrelated ad-hoc quota cache files.

### 2.3 Infrastructure deferral versus genuine failure taxonomy

| Classification | Examples | Breaker impact | Work item status | Tier 4 repro? |
| --- | --- | --- | --- | --- |
| `DeferredInfra` | `Cede` `outcome.kind == "deferred"`; `Cede` stopped/stale when `require_cede: true`; missing/unreadable `Cede` receipt on exit `75`; native PSI/RAM/swap pressure; `Pace` capped, State 2 stale, or State 3 unknown; peak window; dirty repo; active interactive lease; harness unavailable or HTTP `429`; `ProofRig` `AMBIGUOUS`; `Latis` `checker_unavailable` | `0` (unchanged) | `pending` | No |
| `FailedGate` | Verified child `outcome.kind == "exited"` with `code != 0` (including child exit `75`); `Cede` `termination.cause == "job_limit"`; `Latis` `failed` or `review_required`; `ProofRig` `FAIL` (`A1..A8`) | `+1` | `failed` | Yes (deduplicated by `failure_fingerprint`) |
| `FailedHarness` | Nonzero harness exit; exit `0` with missing, invalid, or non-completed structured report | `+1` | `failed` | No |
| `TimedOut` | Exceeded attempt `timeout_s` | `+1` | `failed` | No |
| `SecurityBlocked` | `SecretBackstop` hit in `Background`/`IdleFallback`; canary hit in any mode; sensitive-path violation in post-diff scan; non-empty diff on `ReadOnly` attempt | `+1` | `failed` | No |
| `Cancelled` | Operator kill or `Interactive` preemption of `IdleFallback` | `0` (unchanged) | `pending` (preempted) or `killed` (user) | No |
| `OutcomeUncertain` | Daemon crash or unverifiable liveness during `replay: "unsafe"` attempt | `0` (halt auto-retry) | `uncertain` | No |

### 2.4 Declarative `oap.yaml`, recursive `**` sensitive-path fences, and read-only enforcement

**Two-layer monotonic configuration:**
- Host config at `$XDG_CONFIG_HOME/oap/loops.yaml` (tolerating read-only configs and refusing group/world-writable or symlinked files/dirs per `#148`) defines host admission limits, `Pace` caps, `peak_windows`, model chains, and global `sensitive_path_globs`.
- Repository `oap.yaml` is loaded strictly from the pinned base branch via `git show <base_sha>:oap.yaml` for unattended loops, never from an untrusted branch head. Repo overrides are monotonic downgrade-only: they can add positive sensitive globs, lower concurrency, narrow harnesses, or tighten `publish_mode`, never weaken host rules.

```yaml
# Example repository oap.yaml snippet (Stage 2 #150 base, Stage 3 loop block)
loops:
  check_cmd: "./scripts/check"
  fuzz_cmd: "cargo test --workspace"
  cede:
    need_mib: 4096
    limit_mib: 6144
  sensitive_path_globs:
    - "crates/providers/**"
    - "crates/auth/**"
  publish_mode: "local_branch_only" # or explicit opt-in "draft_pr"; never auto-merge
  review:
    depth: "quick"
    require_cross_family: true
  max_consecutive_failures: 2
```

**Double-enforced recursive `**` sensitive-path fences:**
- Reuse OAP's existing linear-time DP matcher in `crates/oap-guidance/src/glob.rs` (`GlobMatcher` with `StarStar`, `StarStarSlash`, and `normalize_rel_path` rejecting `..`). Reject negated `!` patterns inside `sensitive_path_globs` so a repository cannot punch holes in host-level globs.
- Default host globs: `**/providers/**`, `**/*billing*`, `**/*stripe*`, `**/*payment*`, `**/*checkout*`, `**/*webhook*`, `**/*oauth*`, `**/*auth*`, `**/migrations/**`, `**/*.sql`.
- *Pre-dispatch fence:* matches `work_item.target_paths`, `work_item.sensitive`, and `repo.sensitive_only` to exclude restricted or bulk model families before spawning.
- *Post-diff fence:* scans every changed path in OAP's host-extracted `--diff-merges=remerge` diff against the union of host and base-branch repo globs. If an excluded family modified any sensitive file, OAP fails the attempt with `SecurityBlocked(SensitivePathViolation)`, retains the diff for audit, and blocks PR creation.

**3-layer mechanical read-only enforcement (fixing observed `oap-harness` gaps):**

Direct inspection of `crates/oap-harness` revealed three gaps that would let permissive local auto-approve configs mutate files during a read-only review:
- `crates/oap-harness/src/acp.rs:138` hardcodes `"fs": { "readTextFile": true, "writeTextFile": true }` and `"terminal": true`.
- `crates/oap-domain/src/types.rs:180-198` sets `supports_plan_mode: false` on `Codex`, `Acp`, and `Pi`.
- `crates/oap-harness/src/codex.rs` omits a read-only sandbox override under `NativeLocal`.

To close these gaps across both `#157` reviews and Stage 3 loops:
1. **Layer 1 (Adapter `ExecutionAccess::ReadOnly` lock):**
   - `native`: expose only `tool.is_read_only() == true` tools (already enforced in `crates/oap-harness/src/native/agent.rs:194,813`).
   - `claude`: pass `--permission-mode plan` plus an explicit write-tool disallow list that overrides local auto-approve settings.
   - `codex`: pass an explicit read-only sandbox flag and host-mediated write-rejection policy on `thread/start` and `turn/start`, overriding local user config.
   - `acp`: advertise `"fs": { "readTextFile": true, "writeTextFile": false }, "terminal": false` in `encode_acp_initialize`, and reject every mutating `session/request_permission` request inside OAP's host mediator regardless of local YOLO settings.
   - `pi`: pass an explicit read-only tool allowlist (`--tools read,grep,find,ls`) or fail closed.
   - **Fail closed:** any harness or custom ACP descriptor unable to enforce `ReadOnly` returns `DomainError::UnsupportedCapability` for read-only loop stages and `#157` reviews.
2. **Layer 2 (Detached worktree isolation):** Run every read-only review and radar attempt inside a clean detached worktree pinned to `<target_sha>`, never the live checkout.
3. **Layer 3 (Post-attempt host zero-diff check):** Inspect `git status --porcelain` and tree hash after completion. Any added, modified, or deleted path triggers `SecurityBlocked(ReadOnlyViolation)` and discards the tainted worktree.

---

## 3. Five-tier product RSI / R&D workflow support

**Workflow shape options:**
- *Arbitrary DAG engine (rejected):* introduces cycles, graph editors, complex failure propagation, and LLM-controlled branching.
- *Flat 1-stage queue only (rejected):* forces external glue scripts between `build`, `gate`, `review`, and `draft_pr`, dropping `author_family` provenance.
- *Fixed linear stage recipes (recommended):* each `WorkItem` carries a bounded linear sequence (`max 5` stages, shared `chain_id`). Host code advances `stage_index` strictly when the previous stage's deterministic predicate passes. Zero cycles, zero LLM-controlled branching. Parallel `/best-of-n` fan-out (`N <= 3`) is confined strictly to Tier 2 spikes.

| Tier | Linear recipe | Priority | Access | Replay | Completion rule |
| --- | --- | --- | --- | --- | --- |
| **1. Research radar** | `radar-fetch` -> `radar-synth` | `Background` | `ReadOnly` | `Safe` | Writes scrubbed `fetch.md` and `digest.md` into Morning Digest; never modifies repo |
| **2. Innovation spike** | `spike` (`1..=3` worktrees via `/best-of-n`) -> `verdict` (`oap bench` / `ProofRig`) | `Background` | `Write` (isolated) + host `ReadOnly` verdict | `Unsafe` | Loss/regress removes worktree safely and retains receipt; win enters **Needs Attention** |
| **3. Feature / fix delivery** | `[spec]` -> `build` -> `gate` (`repair <= 2`) -> `review` (`#157`) -> `[publish_draft_pr]` | `Background` | `ReadOnly` (`spec`, `review`), `Write` (`build`), host (`gate`, `publish_draft_pr`) | `Unsafe` (`build`), `Safe` (`spec`, `review`) | `publish_draft_pr` requires green gate, zero `P0`/`P1` findings, zero sensitive-path violation, and `publish_mode: "draft_pr"` (default `"local_branch_only"`) |
| **4. Idle verification** | `idle-fuzz` or `idle-bench` under `Cede` -> auto-enqueue Tier 3 repro on genuine `FailedGate` | `IdleFallback` | Host `ReadOnly` (`uses_llm: false`) | `Safe` | Clean pass stays snoozed; `Cede` deferral stays quiet; genuine failure enqueues 1 deduplicated Tier 3 `build` item |
| **5. Harness self-improvement** | `harness-improve` (receipt/breaker/bench audit) | `Background` | `ReadOnly` (Passdown draft) or isolated `Write` (`local_branch_only`) | `Unsafe` | Emits `passdown draft add` proposal or branch diff hard-locked to `requires_human_approval: true`; never edits live `oap.yaml`, hooks, CI, or `AGENTS.md` |

In Tier 3, optional bounded repair (`repair <= 2`) spawns a **fresh-context** attempt fed only the failing gate receipt and current diff, never the prior attempt's transcript.

---

## 4. UX optimization spike (Desktop, Web/PWA, Mobile over Tailscale, Foldables, CLI)

All views extend OAP's existing Solid 2.0 components (`WorkspaceRail.tsx`, `CockpitChrome.tsx`, `ThreadView.tsx`, `DiffPane.tsx`, and `app.css`), using Instrument Sans for prose and self-hosted Paper Mono for readings, timestamps, IDs, commands, and diffs. Healthy rows remain neutral; exceptions pair semantic styling with explicit text labels.

### 4.1 Desktop and Web/PWA Loop Index and Attempt Scrubber

A compact collapsible **Loops** section sits inside `WorkspaceRail` between **Needs Attention** and **Projects**, keeping interactive threads unobstructed and eliminating oversized hero cards or dead subtitles.

```text
+-----------------------------------+---------------------------------------------------+---------------------------------+
| WorkspaceRail                     | Loop Detail: oap-idle-fuzz                        | DiffPane (paired to #2)         |
|-----------------------------------|---------------------------------------------------|---------------------------------|
| NEEDS ATTENTION (2)               | Attempts: [#1 fail] -> [*#2 ready*] -> [#3 ...]   | crates/oap-worktree/src/git.rs  |
|  oap-fix-18  ready-for-review     | Keys: [ / ] scrub  a approve  t takeover  p pause | +12 -3  sha256:9f3c...          |
|  latis-rev   breaker-open (2)     |---------------------------------------------------|                                 |
|-----------------------------------| Receipt #2  (fresh ctx · native_local · write)    | @@ -644,9 +644,18 @@            |
| LOOPS             [Pause all]     | Stopped:   gate passed, diff ready for review     |  fn cleanup_tainted(...) {      |
|  oap-build   running   #4         | Model:     deepseek-v4.1-flash (off-peak)         | +  verify_unfiltered_tree()?    |
|    deepseek · $0.04   [Pause]     | Review:    codex / gpt-6.3-astra  0 P0, 0 P1      |                                 |
|  oap-fuzz    idle-wait #12        | Gate:      ./scripts/check  exit 0 (41.2s)        |                                 |
|    0 tok · cede       [Pause]     | Cede:      receipt cede-8a2a... (enforced 6 GiB)  |                                 |
|  pace-sync   defer:quota #3       | Cost:      38,400,000 ticks ($0.0038, exact)      |                                 |
|    pace 91% (2m ago)  [Resume]    | [> Show sanitized output tail (40 lines max)]     |                                 |
|  latis-rev   breaker-open #2      |---------------------------------------------------|                                 |
|    2 fails            [Reset]     | [a Approve draft PR] [t Takeover] [s Snooze] [x]  |                                 |
|-----------------------------------|                                                   |                                 |
| PROJECTS                          |                                                   |                                 |
|  open-agent-platform (3 threads)  |                                                   |                                 |
+-----------------------------------+---------------------------------------------------+---------------------------------+
```

- **Atomic scrubber synchronization.** Pressing `[` / `]` or `←` / `→` scrubs across fresh attempts (`#1 -> #2 -> #3`), updating the Receipt Card, `#152` anchored review comments, and `DiffPane` atomically so a receipt and diff never disagree.
- **Morning Digest view (`Digest`).** Three compact blocks:
  1. *Needs your decision* (draft PR approvals, open circuit breakers, `OutcomeUncertain` attempts, Tier 5 proposals).
  2. *Quietly verified* (collapsed single line, for example `14 idle sweeps clean · 0 repros · 0 tokens`).
  3. *Host and quota summary* (`Cede` mode/PSI snapshot age, `Pace` readings with freshness age and caller state, total integer `cost_usd_ticks` with partial indicator).

### 4.2 Phone over Tailscale (376 px) and Foldable 2-segment layout

`MobileTabBar` keeps its existing 4 tabs (`Rail`, `Thread`, `Diff`, `Terminal`). No fifth tab is added.

```text
Phone (376 px): 3-tap morning triage          Foldable (horizontal-viewport-segments: 2)
+-----------------------------------+          +---------------------------| |---------------------------+
| Loops & Threads   [Pause all]     |          | Seg 0: Loop & Receipt     | | Seg 1: DiffPane           |
|-----------------------------------|          |---------------------------| |---------------------------|
| NEEDS ATTENTION (2)               |          | [Pause all loops]         | | git.rs  +12 -3            |
|  oap-fix-18  ready-for-review   > |          | #1 fail -> [*#2 ready*]   | | @@ -644,9 +644,18 @@      |
|  latis-rev   breaker-open (2)   > |          | Stopped: gate exit 0      | | + verify_unfiltered()?    |
|-----------------------------------|          | Review: 0 P0, 0 P1        | |                           |
| LOOPS                             |          | Cede: cede-8a2a (6 GiB)   | | (zero controls cross      |
|  oap-fuzz    idle-wait  0 tok     |          | [Approve] [Takeover] [x]  | |  the hinge gap)           |
+-----------------------------------+          +---------------------------| |---------------------------+
| [Rail 2] [Thread] [Diff] [Term]   |
+-----------------------------------+
```

- **Phone tap targets:** Sticky **Pause all** button in the mobile rail drawer header uses at least `44x44px` (`(pointer: coarse)`).
- **3-tap triage over Tailscale:** (1) Open PWA (`Needs Attention` first). (2) Tap `oap-fix-18`. (3) Tap **Approve draft PR** (or switch to **Diff** tab, or tap **Pause all**).
- **Foldable CSS reuse:** Reuse `--oap-seg0-w` and `--oap-seg1-w` from `web/src/styles/app.css:437-467` with zero interactive controls crossing the hinge.

### 4.3 Global and per-loop kill switches and `Esc` isolation

- **Global `Pause all loops`:** Instant, zero confirmation modal. Persists `loop_global_state.global_paused = 1`, cancels running `IdleFallback` sweeps immediately via `cede cancel` / `SIGTERM`, and lets active `Background` attempts finish cleanly unless `--cancel-running` (or **Stop running now**) is selected.
- **Per-loop pause:** Sets `loops.desired_state = 'paused'` for one loop without affecting sibling loops.
- **Strict `Esc` isolation:** `Esc` and `Esc Esc` continue to close modals/drawers or interrupt only foreground `Interactive` turns. `Esc` never pauses, cancels, or modifies `Background` or `IdleFallback` loops.

### 4.4 CLI-first parity (`oap loop ... --json`)

All commands support bounded output, `--json`, and unambiguous exit codes: `0` (ok), `1` (operational or gate failure), `2` (invalid arguments or config), `3` (`OutcomeUncertain` / indeterminate), and `75` (explicit `--once` tick deferred by host, quota, peak window, or `Cede`).

| Command | Purpose |
| --- | --- |
| `oap loop status [--json]` | Global pause state, idle timer duration, active counts, host admission (`cede` or `native_fallback`), `Pace` 3-state readings, and open breakers. |
| `oap loop list [--state ...] [--project ...] [--json]` | Lean list of configured loops with status, attempt `#`, cost ticks, and breaker count. |
| `oap loop inspect <loop-id> [--attempt <seq\|latest>] [--json]` | Full receipt, gate command/exit, `Cede` receipt ID, `diff_sha256`, checkpoint ref, and bounded sanitized output tail. |
| `oap loop pause (<loop-id> \| --all) [--cancel-running] [--reason <text>] [--json]` | Instant per-loop or global kill switch. |
| `oap loop resume (<loop-id> \| --all) [--reset-breaker] [--json]` | Re-arm paused loops; optionally clear open breakers in one explicit operator step. |
| `oap loop dry-run [<loop-id>] [--force-idle] [--json]` | Strictly read-only routing and admission preview. Creates zero prompt files and does not mutate `idle_since_ms`. |
| `oap loop tick [--loop <loop-id>] [--force-idle] [--once] [--json]` | Run one deterministic controller tick (for debugging, CI, or optional external timers). Returns `75` if `--once` deferred. |
| `oap loop digest [--since <duration\|YYYY-MM-DD>] [--write <path>] [--json]` | Render structured Morning Digest (Markdown or JSON). |
| `oap loop reset-breaker <loop-id\|project> [--reason <text>] [--json]` | Record timestamped human reset clearing an open circuit breaker. |
| `oap loop queue (list \| add \| cancel) ... [--json]` | Inspect, enqueue, or cancel bounded `WorkItem` rows with ID validation (`^[A-Za-z0-9_-]{1,64}$`). |
| `oap loop takeover <loop-id> [--attempt <seq\|latest>] [--json]` | Attach or open an `Interactive` `Thread` bound to the attempt's preserved worktree and branch. |

### 4.5 Zero-trust-regression audit checklist

| Threat | Mechanical enforcement |
| --- | --- |
| Silent `TrustMode` downgrade | `VaultSandbox` loops never execute on `NativeLocal`. `NativeLocal` loops check SHA-256 `workspace.grant_trust` before every attempt and fail closed on config drift or truncation. |
| Read-only review writes under local YOLO config | 3-layer enforcement (adapter `ExecutionAccess::ReadOnly` lock + detached worktree + host post-attempt zero-diff check). Harnesses lacking mechanical read-only lock fail closed. |
| Unapproved push or auto-merge | `publish_mode` defaults to `"local_branch_only"`. `"draft_pr"` requires explicit base-branch opt-in, green gate, zero `P0`/`P1` cross-family review findings, and zero sensitive-path violations. Auto-merge is permanently refused. |
| Blind exit-`0` or exit-`75` trust | Harness attempts require valid structured completion plus host diff/gate checks. `Cede` exit `75` requires `cede inspect <id> --json` classification (`outcome.kind`). |
| Untrusted repo config loosening host rules | Repo `oap.yaml` loads strictly from `git show <base_sha>:oap.yaml`, rejects `!` negation prefixes in `sensitive_path_globs`, and allows downgrade-only overrides. |
| Credential or secret leakage in unattended runs | `SecretBackstop` aborts fail-closed on `Background` and `IdleFallback`; `OAP_CANARY_TOKEN` aborts in all modes; `env_remove("OAP_AUTH_TOKEN")` applies to every subprocess. |

---

## 5. Historical design decisions (partially superseded)

> **Supersession note:** Sections 1–4 implementation designs (`Loop` / `WorkItem` / `Attempt` / `WorkspaceLease`, `loops.yaml`, cross-platform resource monitoring, Quick review configuration, retired `oap loop` CLI), Decision #1, the `IdleFallback` scheduling class in Decision #2, and the `oap loop tick --once` CLI subcommand in Decision #6 are **superseded** by `#158`'s single deduplicated external run-request trigger (`oap run-request`) and `#151`'s persisted `Interactive > Background` priority. Decisions #3–#5 (default `"cancel"` preemption, default `"local_branch_only"` publication with permanent refusal of auto-merge, fail-closed handling when configured `Pace` is stale/unknown), the in-daemon `wake()` scheduling invariant from Decision #6, and all Section 4 security invariants **survive**.

| # | Decision | Options | Historical decision (superseded status) |
| --- | --- | --- | --- |
| 1 | Entity naming | `Loop` + `Attempt` vs `Bot` / `Chore` | **Superseded by `#158` (deduplicated `oap run-request` + ordinary `Thread` execution).** |
| 2 | `PriorityClass` timing | Wait for `#108` (Stage 4) vs pull into `#151` (Stage 3) | **Partially superseded:** persisted `Interactive > Background` survives in `#151`; `IdleFallback` cut. |
| 3 | Preempting background work on `Interactive` start | `"cancel"` vs `"deprioritize"` | **Default `"cancel"`** (`cede cancel` / `SIGTERM` on idempotent sweeps) to reclaim CPU and RAM immediately. |
| 4 | Default Tier 3 `publish_mode` | `"local_branch_only"` vs `"draft_pr"` | **Default `"local_branch_only"`** with explicit per-repo opt-in `"draft_pr"` in base-branch `oap.yaml`; auto-merge permanently refused. |
| 5 | Default `Pace` stale/unknown policy | `"defer"` vs `"allow"` | **Default `"defer"`** for consumer subscription pools on State 2 (stale) or State 3 (unknown); allow BYOK/local models gated by `cost_usd_ticks`. |
| 6 | Primary scheduler trigger | In-daemon `oap-server` `wake()` vs external systemd timer | **In-daemon `wake()` survives** (zero idle workers, zero extra setup); historical `oap loop tick --once` CLI is superseded by external `oap run-request` in `#158`. |

---

## 6. Historical roadmap, vision, and architecture edits (superseded)

> **Historical record:** The inline diffs below record the original 2026-12-31 spike proposal prior to the Stage 2/3 primitives alignment. Canonical current specs live in [VISION.md](VISION.md), [ROADMAP.md](ROADMAP.md), [ARCHITECTURE.md](ARCHITECTURE.md), and [DESIGN.md](DESIGN.md).

### Summary by horizon

- **Now (spike/spec only).** Approve this spike document and the 6 decisions above. Stage 1 (`#147`, `#148`, `#113`, `#156`, and the 2-week daily-driver exit gate) is untouched.
- **Stage 2 dependencies.** Reserve base-branch `oap.yaml` loop/sensitive-path/peak-window fields and 3-state `Pace` parsing in `#150`, and close adapter `ExecutionAccess::ReadOnly` gaps in `#157`.
- **Stage 3 native loop MVP.** Pull `PriorityClass` persistence (`Interactive > Background > IdleFallback`) into `#151`, and track the Stage 3 Loop implementation under `#158` (milestone `#13`) for the state machine, SQLite tables, Z3 proofs, optional sibling contracts, 5-tier linear recipes, supervision UX, kill switches, and `oap loop ... --json`.
- **Non-goals.** No arbitrary DAG workflow engine, no LLM-controlled outer loop, no auto-merge, no hard sibling CLI dependencies, no second SQLite database, and no Stage 1 gate bypass.

### Proposed diff for `docs/v2/ROADMAP.md`

```diff
--- a/docs/v2/ROADMAP.md
+++ b/docs/v2/ROADMAP.md
@@ -29,14 +29,14 @@ GitHub milestones track all remaining work under Project #2 (`Open Agent Platfor
 ### Stage 2. Cross-family review, durable native harness, and open models (milestone #12)
 
 - **Line-and-quote anchored draft review comments, plan comments, and progressive diff loading (`#152`).** Promoted from Stage 3 into Stage 2 to pair with `#157`. Move review comments from `localStorage` into SQLite (`source: human | check`), reuse the table for `plan.md` line comments, keep human comments as drafts until bulk-sent as one `<review-comments>` block, mark comments `Outdated` when lines shift or leave the range, and cap patch loading at 4 concurrent requests and 1 MiB per file patch.
-- **Base-branch cross-family review checks, `Quick`/`Deep` depth, `/best-of-n`, and safe cache GC (`#157`).** Load `.agents/checks/*.md` (plus read-only `BUGBOT.md` and `.grok/SECURITY_REVIEW.md` / `.grok/security_review/*.md` compatibility; no `.oap/review-rules.md`) strictly from the pinned base branch with 64 KB / 100,000 char caps, `linguist-generated` skipping, monotonic downgrade-only `autofix.mode`, strict cross-family enforcement, and `oap review --base <ref> --depth quick|deep --json` writing cited `P0` to `P3` findings into `#152`. Add compare-only `/best-of-n` worktree fan-out and explicit opt-in dry-run-first `oap worktree gc --caches-only` (`CACHEDIR.TAG` and whole-dir ignored `node_modules` at least 50 MB, no nested `.git`, never `.env`).
+- **Base-branch cross-family review checks, `Quick`/`Deep` depth, `/best-of-n`, and safe cache GC (`#157`).** Load `.agents/checks/*.md` (plus read-only `BUGBOT.md` and `.grok/SECURITY_REVIEW.md` / `.grok/security_review/*.md` compatibility; no `.oap/review-rules.md`) strictly from the pinned base branch with 64 KB / 100,000 char caps, `linguist-generated` skipping, monotonic downgrade-only `autofix.mode`, mechanical `ExecutionAccess::ReadOnly` enforcement across harnesses (overriding permissive local auto-approve configs plus detached worktree and post-attempt host zero-diff verification, failing closed if unsupported), strict cross-family enforcement, and `oap review --base <ref> --depth quick|deep --json` writing cited `P0` to `P3` findings into `#152`. Add compare-only `/best-of-n` worktree fan-out and explicit opt-in dry-run-first `oap worktree gc --caches-only` (`CACHEDIR.TAG` and whole-dir ignored `node_modules` at least 50 MB, no nested `.git`, never `.env`).
 - **Durable execution, handover, fencing, and liveness semantics (`#149`).** Unify MIT patterns from `earendil-works/pi` `packages/durable`, the `"outcome uncertain"` state from `pi-roam-browser`, and Orca invariants atop `command_receipts`: handover-before-call `unknown` send state (never auto-retry; return queued prompt only on proven non-delivery), dual-key fencing (record fence vs process launch fence), three-state `PtyLivenessVerdict` (`live`, `exited`, `unverifiable`), `replay: "safe" | "unsafe"` defaulting to `"unsafe"` (never upgraded on restart), `restartLimit = 5`, first-writer-wins task `memo` for approvals and typed `HumanPromptRequest` prompts, and atomic `fork: "asOf"` conversation-scoped documents.
 - **Open-weight models in `NativeHarness`, usage ticks, compaction, Passdown boundary, and lazy Code Mode discovery (`#150`).**
   - Keep `frontier`/`assisted`, Hashline v2, 11-tier skills, and `oap.toolbox.v1` permanently dropped.
   - Promote open-weight models in pure-Rust `NativeHarness` (BYO keys plus optional OpenRouter with fail-closed ZDR and local retention disclosure).
-  - Wire dropped `reply.usage` and `KeepaliveReport` into integer `cost_usd_ticks` (`10^-10` USD) and `cost_is_partial` (`oap usage --details --json`, read-only alongside Pace, never emitting `$0.00` when partial).
+  - Wire dropped `reply.usage` and `KeepaliveReport` into integer `cost_usd_ticks` (`10^-10` USD) and `cost_is_partial` (`oap usage --details --json`, read-only alongside `Pace` `schema_version: 2` 3-state parsing with `monthly`-before-`weekly` classification and `stdout`-only reads, never emitting `$0.00` when partial).
   - Replace `NoRecovery` with HTTP 413 and `backgroundTokens` pre-compaction, wire existing `crates/oap-guidance` helpers (`on_file_touched`, `expand_draft`, `resolve_lazy_mcp_tools`) plus optional MCP per-tool `allow | ask | deny` policy, and keep live `/handoff` separate from Passdown.
-  - Add bounded quoted FTS5 `search`/`read` (`oap read --json`) with Amp's three anti-first-hit rules, declarative `oap.yaml` plus `exit 2` hooks and content-addressed destructive confirmations, and `oap bench --json` with Orca-style CLI refusal fixtures.
+  - Add bounded quoted FTS5 `search`/`read` (`oap read --json`) with Amp's three anti-first-hit rules, declarative base-branch `oap.yaml` (reserving Stage 3 loop, positive-only recursive `**` sensitive-path glob, and peak-window fields) plus `exit 2` hooks and content-addressed destructive confirmations, and `oap bench --json` with Orca-style CLI refusal fixtures.
 - **Exit gate.** Equal or higher pass rate at equal or lower total cost per accepted change than Pi and OpenCode on identical held-out repositories in `oap bench`.
 
 ### Stage 3. Suspendable work, multi-surface collaboration, and post-quantum relay (milestone #13)
 
-- **Suspendable parked tasks, lifecycle separation, metadata separation, coordinator side chats, and bounded inbox (`#151`).** Zero live worker invocation while parked (`wake()` returning `{ active, at }`), buffered typed signals, `policy: "any"` (`JoinPolicy`), immediate abort, foreground vs background task ownership (`Esc` kills foreground bottom-up and leaves background alive), separate bot identity / execution attempt / workspace lease lifetimes, desired-vs-observed metadata with incarnation/sequence fencing, `RuntimeHostContact` (`live`, `unverifiable`, `refused`, `retired`), host-recorded `actsFor` and `botOfToken` auth, bounded `open` vs `replies` agent-to-agent inboxes (private defaults to `replies`, one-shot reply grant spent before placement, no existence oracle), untrusted read-only teammate coordinator side chats with separate personal/project stores, server-owned inactivity and merged-PR settlement timer plus `snooze_until_needed`, strict separation of `archived` vs any future `thread.deleted`, and lean named persistent bots with running/blocked counts.
+- **Suspendable parked tasks, lifecycle separation, `PriorityClass` persistence, metadata separation, coordinator side chats, and bounded inbox (`#151`).** Zero live worker invocation while parked (`wake()` returning `{ active, at }`), buffered typed signals, `policy: "any"` (`JoinPolicy`), immediate abort, persisted 3-level `PriorityClass` (`Interactive > Background > IdleFallback`, pulled forward from Stage 4 `#108` before wire/SQLite persistence), foreground vs background task ownership (`Esc` kills foreground bottom-up and leaves background/idle loops alive), separate bot/loop identity / execution attempt / workspace lease lifetimes, desired-vs-observed metadata with incarnation/sequence fencing, `RuntimeHostContact` (`live`, `unverifiable`, `refused`, `retired`), host-recorded `actsFor` and `botOfToken` auth, bounded `open` vs `replies` agent-to-agent inboxes (private defaults to `replies`, one-shot reply grant spent before placement, no existence oracle), untrusted read-only teammate coordinator side chats with separate personal/project stores, server-owned inactivity and merged-PR settlement timer plus `snooze_until_needed`, strict separation of `archived` vs any future `thread.deleted`, and lean named persistent bots with running/blocked counts.
+- **Deterministic outer loops, idle-fallback continuous verification, and calm supervision (`#158`; see [DETERMINISTIC-LOOPS-SPIKE.md](DETERMINISTIC-LOOPS-SPIKE.md)).** Add `Loop`, `WorkItem`, `Attempt`, and single-writer `WorkspaceLease` tables inside the single SQLite WAL store, Z3 invariants in `formal/smt/loop_outer_control.smt2`, fresh-context teardown per attempt, crash recovery via `#149` `OutcomeUncertain`, optional sibling CLI adapters (`Cede` with `cede inspect` exit-75 receipt disambiguation and `/proc` fallback; `Pace` 3-state allowance gating with standalone `Unknown` fallback; `Passdown`, `Latis`, `ProofRig`), fixed 5-tier linear recipes (radar, `/best-of-n` spikes, spec-build-gate-review-draft-PR, zero-token idle sweeps with deduplicated repro promotion, human-approved Tier 5 proposals), double-enforced positive-only recursive `**` sensitive-path fences, Loop Index + Attempt Scrubber + Morning Digest UX (Desktop, Web/PWA, Phone over Tailscale, Foldables), instant global/per-loop pause kill switches, and `oap loop ... --json` CLI parity.
 - **Post-quantum `oap-pair` relay rules, fail-closed RPC callers, native mobile validation/push, browser takeover, and strict HTML widgets (`#153`).**
   - Re-enable `crates/oap-pair` (`X25519MLKEM768` once `pair-core` is published or vendored) with host-decides/relay-mirrors access reporting (Rule 1), channel-bound relayed session tokens (Rule 2), GET-safe invite links, and zero existence oracle.
   - Add compile-time fail-closed `callers: { phone, teammate }` RPC declarations plus `isMethodMissing` vs `isRefusedByHost`, and the header-vs-ticket WebSocket cancel-on-network-change guard.
@@ -47,7 +47,7 @@ GitHub milestones track all remaining work under Project #2 (`Open Agent Platfor
 
 - **Conditional per-key SQLite group commit and freelist caching (`#154`).** Evaluate overlapping SQLite group commit with per-commit `seq`, prefix-only durability (no savepoints), and per-key unpublished-write read barriers (for example `task:<id>`, `conv:<id>`, `entry-append:<conv>`, `doc:<addr>`, `intent` guarding cancellation checks, `owned:<node>`, `roots`, `entry:<id>`, `sub:<id>`, `req:<conv>:<requestId>`, `docscope:<scope>`, and `*`), plus incremental-vacuum freelist page caching, only if Stage 4 multi-worker benchmarks confirm contention.
 - **Enterprise governance and open Orb/Gantry boundary (`#108`).**
-  - Team Spaces with `Viewer`/`Operator`/`Admin` RBAC, `Thread Model` lock, and visibility-mismatch warnings; SAML 2.0, SCIM 2.0, and OIDC JWT/JWKS; signed org policy locks; outbound zero-port `oap worker` fleets (`--discover-dirs`, extending Stage 3 `#153`'s `oap sync [--apply]` to org fleets); SIEM/audit compliance bundles; `PriorityClass` persistence before unattended Chores.
+  - Team Spaces with `Viewer`/`Operator`/`Admin` RBAC, `Thread Model` lock, and visibility-mismatch warnings; SAML 2.0, SCIM 2.0, and OIDC JWT/JWKS; signed org policy locks (including org-wide loop policy locks and multi-worker fleet loop scheduling, building on Stage 3 `#151` `PriorityClass` persistence); outbound zero-port `oap worker` fleets (`--discover-dirs`, extending Stage 3 `#153`'s `oap sync [--apply]` to org fleets); SIEM/audit compliance bundles.
   - HTTP token scopes (`threads:write`, `threads.meta:read`, `threads.contents:read`); webhook `Idempotency-Key` body-mismatch `422`, fork-PR refusal except merged-commit events on the trusted merge commit, and signed `github replay` fixtures.
   - Cloud-agent and Orb VM architecture (including VM/isolation topology and whether or how it integrates with Gantry) remains open and undecided, with no `oap.runner.v2` commitment or second hypervisor yet. Non-binding Orb constraints record Amp's 7-day idle TTL, 3-day warning, and git-plus-backup-dir restore (self-hosted idle deletion off by default). Cloud-hosted agent loops over self-hosted workers are permanently refused.
 - **Empirical routing classifier (`#98`).** Test whether a classifier beats the ordered role table using `#150` `oap bench` receipts (`cost_usd_ticks` and `cost_is_partial`) plus CLI refusal eval fixtures, advice-only first.
@@ -57,6 +57,7 @@ GitHub milestones track all remaining work under Project #2 (`Open Agent Platfor
 
 - **Passdown boundary.** OAP owns live session-compaction and `/handoff` prompts. OAP consumes Passdown for durable, code-pinned repository lessons and maps.
 - **CLI-first and inspectable state.** Every feature ships CLI-first (`--json`, bounded output, clear exit codes, optional MCP) and persists inspectable files and receipts.
+- **Deterministic loops and non-goals.** Stage 3 outer loops use deterministic host controllers over fixed linear stage recipes (max 5 stages). Non-goals: arbitrary DAG workflow engines, LLM-controlled outer loops, auto-merging pull requests, hard sibling CLI dependencies, a second SQLite database, and any expansion of Stage 1 (`#148`).
 - **Open architecture decision.** Cloud-agent, Orb VM, and Gantry integration stays open until Stage 3/4 design begins.
 - **Ongoing competitor research.** Primary-source tracking of Amp, Cursor/Grok Build, Pi Roam, Pi Durable, Orca, and T3 Code continues alongside implementation without gating Stage 1 daily-driver work.
```

### Proposed diff for `docs/v2/VISION.md`

```diff
--- a/docs/v2/VISION.md
+++ b/docs/v2/VISION.md
@@ -20,6 +20,8 @@ Use one exact name per concept across CLI output, UI copy, wire schemas, and doc
 | `Workspace` | A working directory or isolated Git worktree belonging to a `Project`. |
 | `Thread` | One persistent, event-sourced conversation and task stream inside a `Workspace`. |
 | `Turn` | One agent execution step inside a `Thread`, producing events, optional approvals, and a hidden-ref checkpoint on Git workspaces (non-Git turns skip checkpoints). |
+| `Loop` | (Stage 3) One durable deterministic outer controller managing queued work, schedules, or idle-fallback verification for a `Project`, with explicit policy and circuit-breaker state. |
+| `Attempt` | (Stage 3) One fresh-context execution of a `Loop` work item or idle sweep under an exclusive `WorkspaceLease`, producing an immutable receipt and torn down before the next attempt. |
 | `Harness` | The pluggable adapter that runs a coding agent CLI or runtime (`claude`, `codex`, `pi`, `acp`, `mock`, or Stage 2 `native`). |
 
 ## Positioning
@@ -44,8 +46,8 @@ Each sibling tool owns one job behind narrow, versioned contracts. No shared dat
 
 - **Passdown.** OAP owns live session-compaction and `/handoff` prompts for session-to-session and cross-provider transfers. OAP consumes Passdown for durable, code-pinned repository lessons and maps instead of duplicating repo memory inside live compaction prompts.
-- **Pace.** Owns account-wide allowance tracking and local spend accounting. OAP reads Pace allowance status read-only and treats missing or stale readings as unknown.
-- **Cede.** Owns host usability, Linux cgroup v2 memory caps, and bounded admission queues. Cede stays network-free.
+- **Pace.** Owns account-wide allowance tracking and local spend accounting. OAP reads `pace status --format json` (`schema_version: 2`, `stdout` only) read-only under a 3-state caller model, treats missing or stale readings as unknown, and falls back to OAP integer `cost_usd_ticks` limits for metered BYOK/local runs when `Pace` is absent.
+- **Cede.** Owns host usability, Linux cgroup v2 memory caps, and bounded admission queues. Cede stays network-free. OAP optionally runs gates and idle sweeps through `cede run --wait 0`, disambiguating exit `75` via `cede inspect <id> --json`, and falls back to `/proc` + PSI or OS load/memory checks when `Cede` is absent.
 - **Baro.** Owns host performance investigation and redacted incident reports attached to slow or failed runs.
 - **Latis.** Owns CycloneDX CBOM and SARIF post-quantum verification and revision-bound review receipts.
 - **ProofRig.** Owns offline held-out failure scenarios and mutant grading consumed externally by `oap bench`.
```

### Proposed diff for `docs/v2/ARCHITECTURE.md`

```diff
--- a/docs/v2/ARCHITECTURE.md
+++ b/docs/v2/ARCHITECTURE.md
@@ -106,7 +106,7 @@ Owns every core value type, state machine, and decision rule with zero I/O:
   - `ActivityVerbosity`: `All` | `HideSuccessful` | `HideAll` | `Zen`
   - `DeliveryMode`: `Steer` | `Queue`
   - `InteractionMode`: `Build` | `Plan`
-  - `PriorityClass`: `Craft` | `Chore` (enforcing `Craft > Chore`: interactive craft threads are strictly unlimited and never blocked by chore budgets or concurrency slots).
+  - `PriorityClass`: `Craft` | `Chore` in Stage 1/2 (in-memory only), planned to become persisted 3-level `Interactive` > `Background` > `IdleFallback` in Stage 3 (`#151`) alongside pure `Loop` / `WorkItem` / `Attempt` / `WorkspaceLease` state machines (see [DETERMINISTIC-LOOPS-SPIKE.md](DETERMINISTIC-LOOPS-SPIKE.md)).
 - **Pure synchronous decision engine:**
   - `DomainCommand`: typed command inputs for all mutations and internal effect completions (`RegisterProject`, `CreateWorkspace`, `CreateThread`, `SendPrompt`, `SteerThread`, `MutateQueue`, `InterruptThread`, `SetTriage`, `ResolveApproval`, `RecordTurnCompleted`, `RecordCheckpointCaptured`, `CommitGit`, `OpenPr`, `AppendContextEdit`).
   - `DomainEvent`: immutable facts emitted upon acceptance (matching `PROTOCOL.md` Section 5).
@@ -220,6 +220,7 @@ Single binary exposing human-friendly and `--json` scriptable subcommands (see *Co
     2. **`provider_turn` lane:** Harness spawn, turn execution, steering, and approval resolution forwarding. Effects bound to a dead process after server restart are retired cleanly on recovery rather than replayed blindly.
     3. **`checkpoint` lane:** Post-turn hidden-ref checkpoint capture (writes the hidden ref first, scans candidate diff bytes before recording acceptance, and attempts ref deletion on block or scan error, logging cleanup failures to stderr) and `--diff-merges=remerge` turn diff computation. `git.commit` and `git.open_pr` execute inside `rpc.rs` handlers while `worker.rs` acknowledges those effects. Provider turn completion commits before checkpoint capture so late diff work never inflates provider duration, while new turns and steers line up behind the thread's pending checkpoint barrier.
 - **Server-owned settlement (planned in Stage 3, `#151`):** Not yet running in Stage 1 `oap-server`. A planned background timer will evaluate inactivity settlement and merged-PR settlement server-side (even with zero clients connected), honoring guards (`pinned`, pending approval, active turn, or active PTY subprocess).
+- **In-daemon deterministic loop scheduler (planned in Stage 3; see [DETERMINISTIC-LOOPS-SPIKE.md](DETERMINISTIC-LOOPS-SPIKE.md)):** Shares `EventSink`, `EffectWorker`, and `wake()` scheduling without a second SQLite DB or idle harness sessions. Enforces fresh-context teardown, single-writer `workspace_leases`, optional `Cede`/`Pace` adapters with standalone fallbacks, and global/per-loop pause kill switches (`oap loop tick --once` stays available for debugging and optional external timers).
 - **Security enforcement:** Wraps harness/tool outputs in linear-time `SecretBackstop` + honey-token canary scanning before persistence or broadcast. In-process `oap-pair` PQ QUIC pairing is excluded until Stage 3.
 
 ### 2.9 `crates/oap-cli`, single static CLI (`clap`)
@@ -270,10 +271,10 @@ Every interactive coding session, background chore, `Task` subagent (`parent_thr
 
 | Layer | Stage 1 T3 replacement and Stage 1b (`#147`, `#148`, `#113`, `#156`) | Stage 2 review, durable native harness, and open models (`#152`, `#157`, `#149`, `#150`) | Stage 3 suspendable work, collaboration, and PQ relay (`#151`, `#153`) | Stage 4 scale, Orbs, and enterprise cloud (`#154`, `#108`, `#98`) |
 | --- | --- | --- | --- | --- |
-| Domain and store | `Project -> Workspace -> Thread -> Turn`, atomic `EventSink`, `context_edits`, `command_receipts`, persisted `(harness_id, native_session_id)`, digest-keyed trust grants, 13-state triage, planned `"Saved for later"` shelf (`#147`), alpha `session.*` to `thread.*` cutover (`#148`) | Anchored review drafts + `plan.md` comments (`#152`), handover-before-call `unknown` send, dual-key fence, `PtyLivenessVerdict`, `replay: "safe" \| "unsafe"` (default `"unsafe"`), `restartLimit = 5`, `"outcome uncertain"`, task `memo`, `fork: "asOf"` docs (`#149`), integer `cost_usd_ticks` + `cost_is_partial` (`#150`) | Suspendable parked tasks + buffered signals, foreground/background task tree, separate bot/attempt/lease lifetimes, desired-vs-observed metadata, `RuntimeHostContact`, `actsFor` (`#151`), `archived` vs `thread.deleted` separation | Persist `PriorityClass` (`Craft > Chore`), conditional per-key SQLite group commit and freelist caching (`#154`), Team Spaces, `CallerContext` RBAC, scoped replay cursors, SIEM audit |
+| Domain and store | `Project -> Workspace -> Thread -> Turn`, atomic `EventSink`, `context_edits`, `command_receipts`, persisted `(harness_id, native_session_id)`, digest-keyed trust grants, 13-state triage, planned `"Saved for later"` shelf (`#147`), alpha `session.*` to `thread.*` cutover (`#148`) | Anchored review drafts + `plan.md` comments (`#152`), handover-before-call `unknown` send, dual-key fence, `PtyLivenessVerdict`, `replay: "safe" \| "unsafe"` (default `"unsafe"`), `restartLimit = 5`, `"outcome uncertain"`, task `memo`, `fork: "asOf"` docs (`#149`), integer `cost_usd_ticks` + `cost_is_partial` (`#150`), base-branch `oap.yaml` schema reservation | Persisted 3-level `PriorityClass` (`Interactive > Background > IdleFallback`), `loops` / `loop_work_items` / `loop_attempts` / `workspace_leases`, `loop_outer_control.smt2` Z3 proofs, suspendable parked tasks + buffered signals, foreground/background task tree, desired-vs-observed metadata, `RuntimeHostContact`, `actsFor` (`#151`), `archived` vs `thread.deleted` separation | Org-wide loop policy locks, multi-worker fleet loop scheduling, conditional per-key SQLite group commit and freelist caching (`#154`), Team Spaces, `CallerContext` RBAC, scoped replay cursors, SIEM audit |
 | Workspace runtime | `LocalDir`, `GitWorktree`, hidden checkpoint refs, `--diff-merges=remerge` turn diffs, commit/PR, fork/revert, hardened rollback removal proofs (`#148`); Stage 1b `workspace.remove`, `detach`, `salvage` (`#156`) | Progressive diff patch loading (`#152`), compare-only `/best-of-n`, opt-in `oap worktree gc --caches-only` (`#157`) | Isolated shared browser takeover (fresh per-workspace profile, default-deny egress, `Pause` quarantine) (`#153`); cloud/Orb/Gantry architecture open | Future remote and Orb workspace runtimes (open architecture; see *Context boundaries and surface policy*) |
-| Harness | `MockHarness` + stock BYO (`claude`, `codex`, `pi`, `acp`: `opencode`, `agy`, `copilot`) + custom ACP descriptors; Stage 1b `grok agent stdio` probe + ACP `authenticate`/drain (`#156`); `native/` quarantined out of defaults | Base-branch `.agents/checks/*.md` cross-family review (`#157`), pure-Rust native harness with open-weight models, BYO keys + OpenRouter (fail-closed ZDR), `oap-guidance` wiring, background compaction, live `/handoff`, optional MCP per-tool policy + lazy Code Mode, `oap bench` (`#150`) | Bounded `replies`-by-default agent-to-agent inboxes + untrusted coordinator side chats (`#151`), lean named persistent bots + schedules, optional strict-CSP HTML widgets (`#153`); no unconfirmed JS plugins | Role routing (empirical classifier `#98`), checked cross-family automation |
-| Transport and clients | Axum HTTP/WS (`HttpOnly` cookie auth, `?token=` rejected `401`, scoped fan-out), embedded `web/` + shell-only PWA, Desktop + Tailscale/LAN, planned `oap thread saved` (`#147`) and `oap paths --json` (`#148`); Stage 1b Amp Files pane + `Needs Attention` peek (`#156`) | `oap review --json`, `oap read --json`, `oap usage --details --json`, `oap receipt show` (`#149`, `#150`, `#157`); `oap-tui` frozen | In-process `oap-pair` PQ QUIC (`X25519MLKEM768`, Rules 1 & 2, GET-safe invites), fail-closed `callers: { phone, teammate }`, native iOS/Android phones/tablets/foldables/iPhone Duo + APNs/FCM push (`#153`), optional Local Portals + `oap sync [--apply]` | Outbound-only zero-port `oap worker` fleets, HTTP token scopes, enterprise governance (`#108`; VM/isolation topology undecided) |
+| Harness | `MockHarness` + stock BYO (`claude`, `codex`, `pi`, `acp`: `opencode`, `agy`, `copilot`) + custom ACP descriptors; Stage 1b `grok agent stdio` probe + ACP `authenticate`/drain (`#156`); `native/` quarantined out of defaults | Base-branch `.agents/checks/*.md` cross-family review with 3-layer `ExecutionAccess::ReadOnly` (`#157`), pure-Rust native harness with open-weight models, BYO keys + OpenRouter (fail-closed ZDR), `oap-guidance` wiring, background compaction, live `/handoff`, optional MCP per-tool policy + lazy Code Mode, `oap bench` (`#150`) | Bounded `replies`-by-default agent-to-agent inboxes + untrusted coordinator side chats (`#151`), lean named persistent loops/schedules + optional `Cede`/`Pace`/`Passdown`/`Latis`/`ProofRig` adapters, optional strict-CSP HTML widgets (`#153`); no unconfirmed JS plugins | Role routing (empirical classifier `#98`), checked cross-family automation |
+| Transport and clients | Axum HTTP/WS (`HttpOnly` cookie auth, `?token=` rejected `401`, scoped fan-out), embedded `web/` + shell-only PWA, Desktop + Tailscale/LAN, planned `oap thread saved` (`#147`) and `oap paths --json` (`#148`); Stage 1b Amp Files pane + `Needs Attention` peek (`#156`) | `oap review --json`, `oap read --json`, `oap usage --details --json`, `oap receipt show` (`#149`, `#150`, `#157`); `oap-tui` frozen | `oap loop ... --json`, Loop Index + Attempt Scrubber + Morning Digest + kill switches (Desktop/PWA/Mobile/Foldables), in-process `oap-pair` PQ QUIC (`X25519MLKEM768`, Rules 1 & 2, GET-safe invites), fail-closed `callers: { phone, teammate }`, native iOS/Android phones/tablets/foldables/iPhone Duo + APNs/FCM push (`#153`), optional Local Portals + `oap sync [--apply]` | Outbound-only zero-port `oap worker` fleets, HTTP token scopes, enterprise governance (`#108`; VM/isolation topology undecided) |
```

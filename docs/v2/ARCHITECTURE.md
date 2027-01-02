# OAP v2 architecture

- **Status:** Normative architecture specification for OAP v2 (Rust + Solid 2.0)
- **Related specs:** [VISION.md](VISION.md), [ROADMAP.md](ROADMAP.md), [PROTOCOL.md](PROTOCOL.md), [DESIGN.md](DESIGN.md), [SECURITY.md](SECURITY.md)

Open Agent Platform v2 (`oap`) is a local-first, event-sourced Rust workspace paired with a zero-framework Solid 2.0 coding cockpit and an optional thin Tauri 2 desktop and mobile shell (`macOS`, `Windows`, `Linux`, `iOS`, `Android`). It unifies interactive coding sessions, multi-worktree execution, BYO CLI/ACP harnesses, interactive terminals, and (in Stage 3) post-quantum remote pairing under a single model, `Project -> Workspace -> Thread -> Turn`.

---

## 1. Cargo Workspace Layout and Toolchain Policy

The Rust core is a single Cargo workspace using Rust Edition 2024 and Cargo dependency resolver v3.

### 1.1 Root `Cargo.toml` Baseline

```toml
[workspace]
resolver = "3"
members = [
    "crates/oap-domain",
    "crates/oap-guidance",
    "crates/oap-protocol",
    "crates/oap-store",
    "crates/oap-worktree",
    "crates/oap-pty",
    "crates/oap-harness",
    "crates/oap-server",
    "crates/oap-tui",
    "crates/oap-cli",
]
exclude = ["crates/oap-pair", "apps/desktop/src-tauri"]

[workspace.package]
version = "2.0.0-alpha.1"
edition = "2024"
rust-version = "1.91"
license = "Apache-2.0"

[workspace.lints.rust]
unsafe_code = "forbid"
missing_debug_implementations = "warn"
unreachable_pub = "warn"

[workspace.lints.clippy]
all = { level = "deny", priority = -1 }
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
module_name_repetitions = "allow"
missing_errors_doc = "allow"
missing_panics_doc = "allow"
must_use_candidate = "allow"
```

Every crate inherits `[lints] workspace = true`. Production code has zero `unsafe`, zero `.unwrap()`, zero `.expect()`, and zero `panic!()`. Test modules may assert via explicit test helpers or scoped `#[cfg(test)]` attributes without relaxing production targets.

### 1.2 Acyclic Crate Dependency DAG

```mermaid
flowchart TD
    domain["crates/oap-domain (pure, zero-I/O, sync)"]
    guidance["crates/oap-guidance (AGENTS/SKILL/MCP discovery)"]
    protocol["crates/oap-protocol (serde + ts-rs)"]
    store["crates/oap-store (rusqlite WAL + FTS5)"]
    worktree["crates/oap-worktree (Git + WorkspaceRuntime)"]
    pty["crates/oap-pty (portable-pty + CommandOutputHub)"]
    harness["crates/oap-harness (BYO CLI/ACP + Mock; native quarantined)"]
    server["crates/oap-server (Axum + Orchestrator + EffectWorker)"]
    tui["crates/oap-tui (frozen Ratatui SSH client)"]
    cli["crates/oap-cli (clap single binary)"]
    pair["crates/oap-pair (excluded until Stage 3)"]

    guidance --> domain
    protocol --> domain
    store --> domain
    worktree --> domain
    pty --> domain
    harness --> domain
    pair -. "Stage 3" .-> domain
    server --> domain
    server --> guidance
    server --> protocol
    server --> store
    server --> worktree
    server --> pty
    server --> harness
    tui --> protocol
    cli --> server
    cli --> guidance
    cli --> tui
    cli --> store
    cli --> domain
```

**Hard boundary rules:**
- `crates/oap-domain` depends on **zero I/O crates, zero database drivers, zero HTTP/WebSocket libraries, and zero async runtimes** (`tokio` is forbidden in `oap-domain`).
- Leaf adapter crates (`oap-guidance`, `oap-store`, `oap-worktree`, `oap-pty`, `oap-harness`) depend on `oap-domain` and **never** import each other. Wiring lives exclusively in `oap-server` and `oap-cli`. `crates/oap-pair` is excluded from the default workspace until Stage 3 (`pair-core` publish/vendor), and `crates/oap-tools` has been deleted.
- All wire schemas live once in `crates/oap-protocol`, which generates `web/src/generated/` via `ts-rs`.

---

## 2. Crate-by-Crate Design

### 2.1 `crates/oap-domain`, pure domain model and synchronous orchestrator

Owns every core value type, state machine, and decision rule with zero I/O:

- **Validated refinement IDs:** `ProjectId`, `WorkspaceId`, `ThreadId`, `TurnId`, `ApprovalId`, `CommandId`, `PtyId`, and `EventLogId`. Constructors validate ASCII `[A-Za-z0-9_-]`, length `1..=64`, rejecting empty strings, whitespace, control characters, and path separators. Illegal IDs cannot exist past the boundary.
- **Core enums:**
  - `TrustMode`: `NativeLocal` | `VaultSandbox`
  - `WorkspaceKind`: `LocalDir` | `GitWorktree` | `ContainerSandbox` | `CloudOrb`
  - `ThreadStatus` (13 states in strict precedence): `Approval` > `Input` > `Action` > `Request` > `Connecting` > `Reconnecting` > `Offline` > `Waiting` > `Preparing` > `Working` > `Failed` > `Limited` > `Ready`
    - Includes pure `resolve_row_status(...)` (preserving honest `Failed` status when seen rather than mutating it to `Ready`) and `should_recede_row(...)` implementing **visual receding** for busy (`Preparing`/`Working`/`Waiting`), `Ready`, seen `Failed`, and `Approval` rows when `!is_selected && !is_unread && !is_woke`.
  - `ThreadSection`: `Pinned` | `Active` | `Working` | `Snoozed` | `Settled` | `Archived` (precedence: `Archived` → `Snoozed` → `Settled` → `Pinned` → `Working` [when working shelf enabled and ungrouped] → `Active`).
  - `ActivityVerbosity`: `All` | `HideSuccessful` | `HideAll` | `Zen`
  - `DeliveryMode`: `Steer` | `Queue`
  - `InteractionMode`: `Build` | `Plan`
  - `PriorityClass`: `Craft` | `Chore` in Stage 1/2 (in-memory only), planned to become persisted `Interactive` > `Background` in Stage 3 (`#151`) alongside deduplicated external run requests (`#158`).
- **Core projections and Stage 2 review layer:**
  - `Project -> Workspace -> Thread -> Turn` remains the sole execution aggregate. Stage 2 (`#152`) projects first-class `ReviewState` (reviewed checkpoint/revision markers, anchored diff comments, and stale-comment tracking) and `VerificationReceipt` records in `oap-domain`/`oap-store` directly atop `oap-worktree`'s hidden checkpoint refs rather than introducing a parallel review subsystem.
- **Pure synchronous decision engine:**
  - `DomainCommand`: typed command inputs for all mutations and internal effect completions (`RegisterProject`, `CreateWorkspace`, `CreateThread`, `SendPrompt`, `SteerThread`, `MutateQueue`, `InterruptThread`, `SetTriage`, `ResolveApproval`, `RecordTurnCompleted`, `RecordCheckpointCaptured`, `CommitGit`, `OpenPr`, `AppendContextEdit`).
  - `DomainEvent`: immutable facts emitted upon acceptance (matching `PROTOCOL.md` Section 5).
  - `OutboxEffect`: post-commit side effects tagged with an explicit `OutboxLane` (`cancel`, `provider_turn`, `checkpoint`) and `ThreadId` ordering key.
  - `Orchestrator::decide(state: &DomainSnapshot, cmd: DomainCommand, now_ms: u64) -> Result<Decision, DomainError>`
    - Strictly pure and synchronous: performs zero filesystem, network, process, or SQLite I/O.
    - Returns `Decision { events: Vec<DomainEvent>, effects: Vec<OutboxEffect>, receipt: DecisionReceipt }`.
    - Enforces key invariants before commit: archived threads reject prompts; threads with pending approvals reject `SendPrompt` with `DomainError::ApprovalPending` (powering race-safe `approvalRedirectNotice`); `VaultSandbox` rejects `NativeLocal` credentials; turn-end checkpoint barriers hold subsequent turns/steers/reverts until the pending checkpoint commits.

### 2.2 `crates/oap-protocol`, wire contract and `ts-rs` codegen

- Defines the exact JSON wire structs and enums documented in [PROTOCOL.md](PROTOCOL.md): `HealthResponse`, `ClientFrame`, `ServerFrame`, `DomainEvent`, `RpcMethod` (35 RPC methods in `crates/oap-protocol/src/rpc.rs`), and `RpcErrorCode`.
- Derives `serde::{Serialize, Deserialize}` and `ts_rs::TS` on every exported wire type.
- Annotates every wire `u64` (`seq`, `latest_seq`, `last_seq`, `*_ms`) with `#[ts(type = "number")]` and optional fields with `#[serde(default, skip_serializing_if = "Option::is_none")]` + `#[ts(optional)]`.
- Verifies generated TypeScript definitions in `web/src/generated/` via `cargo run -p oap-protocol --bin export-ts -- --out-dir web/src/generated --check` (run in `scripts/check`). Omit `--check` to regenerate bindings.

### 2.3 `crates/oap-store`, atomic SQLite WAL `EventSink` and FTS5

- Built on `rusqlite` with `features = ["bundled", "modern_sqlite"]` so SQLite + FTS5 compile statically into `oap` with zero host `libsqlite3` version drift.
- Opens every database with:
  - `PRAGMA journal_mode = WAL;`
  - `PRAGMA foreign_keys = ON;`
  - `PRAGMA synchronous = FULL;` *(plus `PRAGMA fullfsync = ON;` on macOS for `F_FULLFSYNC` drive-cache flushes, requesting full storage sync on commit for externally consequential receipts and outbox intents; clean close runs a best-effort `PRAGMA wal_checkpoint(TRUNCATE)` without waiting for busy locks)*
  - `PRAGMA busy_timeout = 5000;`
- **Atomic `EventSink` (`BEGIN IMMEDIATE`):** Each accepted `Orchestrator::decide` output commits in a **single** SQLite write transaction:
  1. Checks `command_receipts` by `command_id`: if present with matching `(method, payload_sha256)`, returns the cached receipt without inserting events or effects; if payload differs, returns `Conflict`.
  2. Inserts `command_receipts(command_id, method, payload_sha256, response_json, committed_at_ms)`.
  3. Appends each `DomainEvent` into `events(seq INTEGER PRIMARY KEY AUTOINCREMENT, event_log_id TEXT, thread_id TEXT, kind TEXT, payload_json TEXT, created_at_ms INTEGER)` with strictly monotonic `seq` scoped to the database's immutable `event_log_id` (stored in `meta`).
  4. Applies materialized projection updates into `projects`, `workspaces`, `threads` (including queued items inside `threads.payload_json`; a dedicated per-thread shelf table is planned for `#147`), and `approvals`.
  5. Enqueues post-commit `outbox_effects(id, thread_id, lane, status, payload_json, created_at_ms)`.
  6. Appends non-destructive `context_edits(id, thread_id, branch_id, target_item_id, op, replacement_text, created_at_ms)`. Historical transcript rows are strictly append-only and never mutated or deleted in place.
  7. Updates FTS5 virtual index (`thread_fts`) for instant full-text and file-path search (`thread.find` / `thread.read`).
- **Bounded replay window & step retention:** `events` retains a configurable replay tail (`min_retained_seq` tracked in `meta`); projections remain authoritative so `subscribe` gap recovery falls back cleanly to `snapshot` whenever `last_seq < min_retained_seq - 1` or `event_log_id` mismatches. Noisy live shell stdout never enters SQLite.

### 2.4 `crates/oap-pair`, post-quantum pairing (excluded until Stage 3)

- **Stage 1 status:** Excluded from the default Cargo workspace (`exclude = ["crates/oap-pair", "apps/desktop/src-tauri"]`) because Cargo resolves *all* `[dependencies]` path entries even when gated behind an off-by-default optional feature. This keeps clean clones and GitHub Actions CI building without the sibling `../../../../pair-transport` checkout. Stage 1 remote access uses Tailscale or LAN with `--token` bearer auth for CLI clients and `HttpOnly; SameSite=Strict` cookie auth via `POST /api/v1/auth/exchange` for browsers (shipped in Wave 3c); `oap pair` reports `deferred_stage3` honestly.
- **Stage 3 activation.** Once `pair-core` is published or vendored, `oap-pair` re-enters the workspace, linking `pair-core` directly in-process and eliminating any Go-era sidecar binary or local socket hop.
  ```toml
  # Workspace development path (sibling checkout):
  pair-core = { path = "../../../../pair-transport/crates/pair-core" }

  # Future release pin (replace path once tagged/published):
  # pair-core = { git = "https://github.com/mattpjohnston/pair-transport.git", rev = "<pinned-commit-sha>" }
  # or: pair-core = "0.1"
  ```
- **Toolchain and runtime alignment.** `pair-core` targets `edition = "2024"`, `rust-version = "1.91"`, enforces strict clippy lints (`unwrap_used`/`expect_used`/`panic` = `deny`), and has **zero async runtime requirement**, compiling identically on native hosts and `wasm32-unknown-unknown` (shared with the browser PWA's `pair-wasm`).
- **In-process transport wiring:** `oap-pair` combines `pair-core`'s pure primitives (`IdentityKeypair`, `EndpointId`, `PairInvite`, `strict_pq_provider()`, `verify_strict_pq_provider()`, `SasCode`, `HostInviteStore`, `PendingJoin`, `TrustedPeerStore`, `KnownHostStore`, `DevicePolicy`, `ConnectionSupervisor`, `TokenKeyring`) with `iroh` (`1.7.0`, `tls-ring-ml-kem`) inside `oap-server` and `oap-cli`.
- **Route preference & lifecycle:** Drives `ConnectionSupervisor` for last-working-route-first reconnection, probe-before-reconnect on wake/network change, make-before-break route upgrades (`Tailscale` / `LanDirect` / `DirectUdp` over `Relay`), and `always_on: false` laptop sleep discipline.
- **Authorization bridge:** Authenticates incoming PQ QUIC streams by Ed25519 `EndpointId` + active `PeerGrant` (`OapViewer` | `OapOperator` | `OapWorker`) and bridges directly into `oap-server`'s WebSocket/RPC router without opening any inbound TCP port on workers or hosts behind NAT.

### 2.5 `crates/oap-worktree`, `WorkspaceRuntime` and turn-only Git engine

- Defines the `WorkspaceRuntime` trait:
  - Shipped methods: `kind`, `provision`, `capture_checkpoint`, `extract_diff`, `commit`, `open_pr`, and `archive`.
- **Stage 1 implementations:** `LocalDir` (zero-config existing folder) and `GitWorktree` (isolated sibling worktrees via `git worktree add`, with full dirty/unmerged and rollback removal proof hardening tracked in `#148`). Stage 1b (`#156`) adds RPC/CLI operations (`workspace.remove`, creation provenance, `oap worktree list|detach|salvage --out <dir> --json`, and `oap thread create|handoff`).
- **Sandbox and future cloud extension seams:** Today `ContainerSandbox` and `CloudOrb` remain unimplemented (`rpc.rs` and `worker.rs` reject both kinds in Stage 1). Local OS confinement (`VaultSandbox` via Seatbelt / Landlock+seccomp / local microVM) is promoted into early Stage 2, while Stage 4 remote/cloud VM and Gantry integration stays open and undecided. See *Context boundaries and surface policy* below.
- **Hidden checkpoint refs.** Snapshots workspace state with `git write-tree` + `git commit-tree` into `refs/oap/checkpoints/<thread_id>/<turn_id>` (first parent = `HEAD`, optional synthetic `turn_start` second parent on branch switches). It never creates commits on the user's branch or clobbers `FETCH_HEAD`. `worker.rs` creates the hidden ref first, scans candidate diff bytes before recording acceptance, and attempts to delete the ref on a block or scan error (logging cleanup failures to stderr). See [SECURITY.md](SECURITY.md) section 2.3.
- **Turn-only diff algorithm (`--diff-merges=remerge`):**
  1. When `start_head == end_head`, every changed path belongs to the turn.
  2. When `HEAD` moved mid-turn (pull, merge, rebase), identifies imported commits via chunked `git for-each-ref --contains ... refs/remotes` (256-commit chunks, avoiding quadratic `--all` reflog walks on large repos) minus local creation evidence across worktree `HEAD` reflogs.
  3. Collects authored paths from pre-turn delta + post-turn delta + local commits using `git log --diff-merges=remerge` (retaining manual merge-conflict resolutions while excluding clean upstream merge imports).
  4. Filters `numstat` **before** generating unified patches so huge upstream merges never exhaust diff size budgets, reporting excluded paths in `excluded_base_drift_files`.
- **Host-trusted extraction (future Mode B requirement):** Under planned `VaultSandbox` support, host code will extract diffs from a host-trusted staging tree and never invoke host `git` on untrusted `WorkDir/.git`.

### 2.6 `crates/oap-pty`, `portable-pty` and live `CommandOutputHub`

- **`PtyManager`:** Manages interactive PTY sessions via `portable-pty` (spawn bound to workspace path, `pty_input` write, `pty_resize` clamped to `1..=1000`, bounded scrollback ring, clean process-group shutdown on `pty.close`, active-subprocess detection for server-owned settlement and desktop Quit Guard, and `command_id` deduplication).
- **`CommandOutputHub`:** Lightweight `tokio::sync::broadcast` fan-out keyed by `(ThreadId, TurnId)` delivering ephemeral `ServerFrame::command_output` chunks directly to WebSocket clients subscribed to that thread. Live shell stdout/stderr bypasses SQLite `events` completely so noisy test/build output never bloats the durable event log or slows reconnect replay.

### 2.7 `crates/oap-harness`, capabilities-driven harness adapters

- **Traits:**
  - `Harness`: `kind()`, `capabilities() -> HarnessCapabilities`, `detect() -> HarnessProbe`, `start(cfg) -> Result<Box<dyn HarnessSession>, HarnessError>`.
  - `HarnessSession`: `native_session_id()`, `is_closed()`, `interaction_mode()`, `supports_steering()`, `send_turn(req)`, `steer(expected_turn_id, prompt)`, `interrupt(expected_turn_id, reason)`, `resolve_approval(approval_id, decision, feedback)`, `events()`, `close()`.
  - Orchestration and UI inspect `HarnessCapabilities` (`supports_steer`, `supports_resume`, `supports_fork`, `supports_permission_mediation`, `supports_plan_mode`), never hardcoding vendor names.
- **Strict LF-only (`0x0A`) JSONL framing:** All stdio NDJSON adapters read frames using byte-level `read_until(b'\n')` (never Unicode line splitters), preserving literal UTF-8 `U+2028` and `U+2029` inside strings without splitting JSON frames.
- **Adapters shipped in Phase 1 (and targeted Stage 1b fixes in `#156`):**
  1. `MockHarness`: deterministic scripted turns, streaming deltas, approval prompts, and failure/limit injection for zero-network tests.
  2. `claude`: `-p --input-format stream-json --output-format stream-json --verbose`, adding `--bare --strict-mcp-config` strictly under `VaultSandbox` (while `NativeLocal` preserves stock user CLI OAuth/configs once trusted by SHA-256 digest via `workspace.grant_trust`), and always passing an explicit `--permission-mode` on host-direct runs. Stage 1b (`#156`) wires `--permission-prompts host` (`can_use_tool` / `AskUserQuestion` interactive mediation).
  3. `codex`: persistent `codex app-server --listen stdio://`. Its parser dispatches on `id`/`method` and **tolerates missing `"jsonrpc": "2.0"` envelope fields**, mapping `thread/{start,resume}`, `turn/{start,steer,interrupt}`, and `item/*/requestApproval` mediation (fork and revert are orchestrated in `crates/oap-domain`, with revert clearing `native_session_id`). Stage 1b (`#156`) adds `-c thread_unload_delay_secs=0` and `--forced-login-method chatgpt` strictly under `NativeLocal` subscription mode (never overriding explicit API-key configurations); live dual-client `--remote` co-attach is deferred.
  4. `pi`: `pi --mode rpc` over strict LF-only JSONL (`prompt`, `steer`, `follow_up`, `abort`, settling on `agent_settled` with `agent_end` fallback).
  5. `acp`: strict JSON-RPC 2.0 ACP over stdio keeping stdin open (`opencode acp`, `agy acp --process-per-session`, `copilot --acp`, `freehand acp`) with real workspace `cwd`, capability-checked `session/load` resume, `_meta.steering`, fail-closed server-offered `session/request_permission` option-ID mapping, and truthful per-variant `freehand acp` capabilities (shipped in `#184`). Stage 1b (`#156`) advertises ACP `elicitation` for `agy` and conditionally registers `AcpAgentVariant::Grok` (`grok agent stdio` / `grok agent --leader stdio` / `grok agent serve`, gated on live auth and trailing chunk-ordering verification). Dedicated `opencode serve` and `amp` adapters remain deferred unless ACP fails a concrete daily-driver gate.
- **Singular writable ownership on native terminal handoff (planned in `#156` / `#149`):** Stage 1 "Open in terminal" opens a PTY via `web/src/runtime/actions.ts` → `pty.open` and renders it inside `PtyDrawer` (distinct from `thread.attach`, which creates a new thread). `#156` / `#149` adds exclusive writable ownership transfer, `ownerEpoch` fencing, and workspace state reconciliation on hand-back.
- **Plan-mode hygiene & KV-cache preservation:** Switching from `Plan` to `Build` injects a symmetric reset instruction in the appended tail without mutating static tool schemas or system prefixes mid-session.
- **Optional experimental native harness (`native/`):** The pure-Rust `crates/oap-harness/src/native/` crate stays quarantined out of defaults as an optional experimental side project rather than a Stage 2 delivery commitment.

### 2.8 `crates/oap-server`, Axum control plane, broadcast hub, and multi-lane `EffectWorker`

- **HTTP & WebSocket router (Axum):**
  - `GET /api/v1/health` → `HealthResponse` JSON.
  - `GET /ws` → authenticated WebSocket handler sending `ServerFrame::connected` first, then dispatching `ClientFrame` (`rpc`, `subscribe`, `unsubscribe`, `pty_input`, `pty_resize`, `ping`).
  - Static asset handler serving `web/dist` with strict CSP headers (`default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self' ws: wss:; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and immutable caching for hashed bundles.
- **Single-encode broadcast fan-out:**
  - Serializes each committed `ServerFrame::event` **once** into `Arc<str>` (zero work when 0 subscribers are connected).
  - Delivers `Arc::clone(&encoded)` via non-blocking `try_send` to each connection's bounded `mpsc` queue (`1024` frames).
  - Overflow drops **only** the lagging client with WebSocket close code `4008` (`slow_consumer_lagged`); healthy clients and `EventSink` never stall.
- **Multi-lane `EffectWorker`:**
  - Consumes committed `outbox_effects` asynchronously after SQLite commit and submits outcomes back through `Orchestrator::decide` as commands (never performing external I/O inside `decide()` or the DB transaction).
  - Three independent lanes prevent head-of-line blocking while preserving per-thread sequential ordering where required:
    1. **`cancel` lane:** Immediate `thread.interrupt` and harness turn abort (leaving a pending cancellation for dispatch when needed). Separate `pty.close` RPCs call `PtyManager::close` directly to shut down terminal children. Never blocked by a hung provider turn or slow git diff.
    2. **`provider_turn` lane:** Harness spawn, turn execution, steering, and approval resolution forwarding. Effects bound to a dead process after server restart are retired cleanly on recovery rather than replayed blindly.
    3. **`checkpoint` lane:** Post-turn hidden-ref checkpoint capture (writes the hidden ref first, scans candidate diff bytes before recording acceptance, and attempts ref deletion on block or scan error, logging cleanup failures to stderr) and `--diff-merges=remerge` turn diff computation. `git.commit` and `git.open_pr` execute inside `rpc.rs` handlers while `worker.rs` acknowledges those effects. Provider turn completion commits before checkpoint capture so late diff work never inflates provider duration, while new turns and steers line up behind the thread's pending checkpoint barrier.
- **Local OS confinement & host-bound egress proxy (planned early Stage 2):** Default-on local `VaultSandbox` launcher (Seatbelt / Landlock+seccomp / microVM) isolating workspace writes, denying sensitive `$HOME` credential paths, and enforcing immutable `(secret_id -> host + SNI + path)` bindings with zero-redirect header stripping. Promoting this ahead of Stage 3 remote pairing directly closes the Stage 1 investment inversion where harness adapter code outpaces host-side confinement.
- **Deduplicated external run-request trigger (planned in Stage 3, `#158`):** Shares `EventSink`, `EffectWorker`, and `wake()` scheduling inside the single SQLite WAL store without idle harness sessions, a bespoke 5-stage loop engine, or a generalized cron/file/lease daemon. Accepts deduplicated external run requests (`oap run-request`) under host policy with global/per-project pause kill switches, foreground `Esc` isolation, double-enforced positive-only `sensitive_path_globs`, and SHA-256 content-digest operator approval for any unattended script execution (invalidated fail-closed on edit).
- **Security enforcement:** Wraps harness/tool outputs in linear-time `SecretBackstop` + honey-token canary scanning for log/trace hygiene (actual exfiltration prevention comes from zero-secrets OS confinement + host-bound egress proxy). In-process `oap-pair` PQ QUIC pairing stays excluded until Stage 3 after local confinement ships.

### 2.9 `crates/oap-cli`, single static CLI (`clap`)

Single binary exposing human-friendly and `--json` scriptable subcommands (see *Context Boundaries and Surface Policy* below):

- `oap up [path]`. Zero-config daily driver registering directory and `local_dir` workspace, launching `oap-server` on loopback (`127.0.0.1`), and opening the Solid 2.0 cockpit.
- `oap server`. Runs the HTTP/WS daemon (enforcing mandatory `--token` bearer auth on non-loopback binds).
- `oap tui`. Frozen Ratatui terminal client connected to a running `oap server`. `crates/oap-tui` is frozen as a retirement candidate — terminal-first workflows live in native CLI panes (such as Rex) rather than maintaining a second full-screen TUI cockpit alongside `web/`.
- `oap export`. Exports a thread's durable transcript and turns as redacted Markdown or JSON.
- `oap pair`. Reports `deferred_stage3` status in Stage 1 and rejects `invite`, `peers`, and `revoke` until `oap-pair` re-enters the workspace in Stage 3.
- `oap doctor`. Checks Git, SQLite WAL/FTS5, installed agent CLIs, and `.mcp.json` workspace hygiene (`pq_pairing` is reported as `skipped_deferred_stage3` with `ok: null`, excluded from aggregate health) (`--json`).
- `oap inspect`. Inspects discovered `AGENTS.md` guidance, `SKILL.md` index, and `.mcp.json` policy.
- `oap find`. Searches durable FTS5 thread memory with structured filters.
- `oap restack`. Reorganizes a linear commit range with host-verified byte-equal tree equality.
- `oap import`. Imports a foreign CLI JSONL session rollout as a secret-scrubbed thread record.
- `oap paths`. Reports every config, data, state, cache, guidance, and skill path used by `oap` (`--json`) with read-only user config tolerance.
- `oap db`. Database maintenance commands (epoch rotation after backup restore).
- Planned in Stage 1 (`#147`): `oap thread draft ... --json` (collapsed `Draft | Queued | Sent` lifecycle).
- Planned in Stage 1b (`#156`): `oap worktree list|detach|salvage --out <dir> --json`, `oap thread create --local|--worktree`, and `oap thread handoff --json`.
- Planned in Stage 2 (`#149`, `#150`, `#152`, `#157`, `#162`): `oap receipt show --json`, `oap status --json`, `oap usage --details --json`, `oap review --json`, `oap materialize`, and `oap project charter` / `oap thread export-charter --json`.
- Planned in Stage 3 (`#158`, `#153`): `oap run-request --json` (deduplicated external trigger) and `oap pair`.

### 2.10 `web/`, Solid 2.0 and Vite 8 cockpit

- **Stack:** Solid 2.0 (`solid-js`, `@solidjs/web`), Vite 8 (Rolldown, `build.sourcemap = false`), TypeScript, `oxlint`, `oxfmt`, Vitest.
- **Styling and framing:** Modern native CSS (`@layer`, `light-dark()`, `oklch()`, container queries); Stage 1 ships static tokens in `web/src/styles/app.css` and Stage 1b/2 (`#156`, `#152`) adopts [DESIGN.md](DESIGN.md)'s verified contrast tokens, 2-tier density (`Compact` | `Standard`), and shifts the cockpit's top-level framing away from chat-first chrome + modal sprawl toward *"What changed since I last looked?"* (Verification & Risk Brief, revision-delta diff review, and anchored comments). Self-hosted Paper Mono (`/fonts/paper.woff2`) for timestamps, IDs, commands, logs, and diffs, paired with Instrument Sans (`/fonts/sans.woff2`) for prose; zero external CDNs, zero inline scripts/styles, zero runtime CSS-in-JS.
- **Structure (modular; no monolith `App.tsx`):**
  - `web/src/generated/`. `ts-rs` exported protocol types (`protocol.ts`).
  - `web/src/runtime/`. `connection.ts` (`connected` handshake gate, `10 ms` coalesced micro-batching via Solid 2.0 single-microtask batching / `flush()`, `45 s` stall watchdog, `20 s` `visibilitychange`/`online` foreground resync, `(seq, event_log_id)` dual cursor, zero mutation auto-replay), `store.ts` (fine-grained Solid store + O(1) ID `Map` indexes + 13-state `ThreadStatus` precedence + seen-failure attention separation + `shouldRecedeThreadListRow` + `approval.resolved` cross-client dismissal), `drafts.ts` (per-thread `localStorage` drafts with 3-way cross-tab merge and `composerDraftClearedKeys` guard), `snoozeClock.ts` (exact-deadline coalesced wake timer).
  - `web/src/components/`. Focused components (`WorkspaceRail`, `ThreadView`, `DiffPane`, `PtyDrawer`, `CommandPalette`).

### 2.11 `apps/desktop/`, unified thin Tauri 2 desktop and mobile shell contract

Isolated thin wrapper (`~400 LOC` Rust, `< 40 MB` desktop memory/footprint budget) using OS native WebViews (zero bundled Chromium or Electron), targeting **both Desktop (`macOS`, `Windows`, `Linux`) and Native Mobile (`iOS`, `Android` covering phones, tablets, foldables, and iPhone Duo)**:

- **Desktop shared daemon attach:** Connects to an already-running local `oap server` when present, or spawns `oap` as a managed loopback sidecar authenticated with an ephemeral `getrandom` bearer token held strictly in memory.
- **Native Mobile targets (`tauri ios` / `tauri android`, deferred behind PWA):** Wraps the exact same Solid 2.0 cockpit with adaptive layouts and hinge-safe CSS Viewport Segments (`@media (horizontal-viewport-segments: 2)`, `env(viewport-segment-*)`). Stage 1–2 remote mobile access uses the Tailscale/LAN PWA with cookie auth; Stage 3 adds PQ `oap-pair` E2EE relay and zero-account PWA Web Push (VAPID) (`#153`), while native iOS/Android app-store builds and a stateless opaque-wake APNs/FCM push relay stay deferred until the PWA hits a concrete daily limitation. One app connects to either a self-hosted daemon or Stage 4 `OAP Cloud`.
- **Native OS integration (planned shell polish):** Standard macOS menu bar, Dock badge and system tray count bound to pending `Needs Attention` approvals, and clickable native OS notifications routing to a specific thread or approval. Today's `apps/desktop/src-tauri/src/lib.rs` emits a WebView event with a title and body only.
- **`oap://` deep links:** Opens a thread or prefills a new composer draft without auto-executing mutations or bypassing approvals.
- **Window & power lifecycle:** Persists desktop window geometry in `window-state.json`, enables `powerSaveBlocker` only while active turns are running, and enforces an **Active-Run Quit Guard** prompting confirmation before quitting while turns or active PTY subprocesses are running.

---

## 3. Unified Phase 1 → Phase 2 → Phase 3 Evolution (Zero Legacy Split)

Legacy OAP v1 maintained two parallel execution aggregates (`runs` and `craft_sessions`), forcing `craft_turns` to allocate synthetic `runs(id)` rows to share transcripts and diffs. **OAP v2 eliminates that split permanently.**

Every interactive coding session, background chore, `Task` subagent (`parent_thread_id`), and benchmark replay is a **`Thread`** inside a **`Workspace`** inside a **`Project`**, differing only by orthogonal value properties (`PriorityClass`, `TrustMode`, `WorkspaceKind`, `HarnessKind`).

| Layer | Stage 1 daily-driver parity and Stage 1b (`#148`, `#161`, `#147`, `#113`, `#156`) | Stage 2 durability, local confinement, verification-first review, and handoffs (`#149`, `#152`, `#157`, `#150`, `#162`) | Stage 3 parked work, external triggers, and PQ relay (`#151`, `#158`, `#153`) | Stage 4 demand-gated scale and enterprise (`#154`, `#108`) |
| --- | --- | --- | --- | --- |
| Domain and store | `Project -> Workspace -> Thread -> Turn`, atomic `EventSink`, `context_edits`, `command_receipts`, persisted `(harness_id, native_session_id)`, digest-keyed trust grants, `thread.*` RPC cutover (`#148`), `#161` correctness fixes (Seen≠Failed, ACP option IDs, PTY receipt durability), lean `Draft \| Queued \| Sent` (`#147`) | Handover-before-call `unknown` send, started-tool-call truthfulness, `ownerEpoch`/`turnToken` fencing, `PtyLivenessVerdict`, `replay: "safe" \| "unsafe"`, `"outcome uncertain"`, partial-effect recovery, settled-thread Markdown+JSON mirror (`#149`), SQLite anchored review + revision-delta tracking (`#152`), story-stripped evidence-bound decisions (`#157`), integer `cost_usd_ticks` (`#150`), narrow external charter interop + typed `handoff.md` (`#162`) | Persisted `Interactive > Background` priority, suspendable parked wakes + signal dedup, foreground `Esc` isolation, desired-vs-observed metadata + incarnation fencing, `RuntimeHostContact`, multi-host daemon supervision from one PWA, `actsFor`, `archived` vs `thread.deleted` (`#151`), deduplicated external `oap run-request` + bounded disjoint worker dispatch + Z3 proofs (`#158`) | Conditional per-key SQLite group commit (`#154`), optional PostgreSQL HA `EventSink` (`OAP Cloud` multi-tenant + Enterprise HA), accounts/Stripe billing/GitHub App, Team Workspaces, `CallerContext` RBAC, scoped replay cursors, SIEM audit (`#108`) |
| Workspace runtime | `LocalDir`, `GitWorktree`, hidden checkpoint refs, `--diff-merges=remerge` turn diffs, commit/PR, fork/revert, hardened rollback proofs (`#148`); Stage 1b `MERGE_RR`/`fsmonitor` fixes, `workspace.remove`, `detach`, `salvage`, hardened `pty.open` handoff (`#156`) | **Default-on local OS confinement** (Seatbelt/Landlock/microVM + host-bound egress proxy), `AGENTS.md`/`SKILL.md` SHA-256 trust digests, `openat`/`O_NOFOLLOW` host I/O, progressive diff loading (`#152`), narrow `oap materialize` (`--strip-git-meta`, `--strip-narrative`, `--paths`) (`#157`) | Conditional expected-OID integration + zero-token `git merge-tree` replay in opt-in user scripts/helpers (supporting ephemeral batch coalescing up to `max_batch_size = 4` with binary bisection) (`#158`); cloud/Gantry VM architecture stays open | Isolated per-tenant `OAP Cloud` sandboxes and remote workspace runtimes (underlying VM/Gantry substrate open) |
| Harness | `MockHarness` + 4 principal families (`claude`, `codex`, `pi`, `acp`: `opencode`, `agy`, `copilot`, `freehand`); Stage 1b truthful capability badges, `claude` host permission mediation, `codex` `thread_unload_delay_secs=0` + subscription-mode `--forced-login-method chatgpt`, `agy` ACP `elicitation`, conditional `grok` ACP (`#156`); `native/` optional/experimental | Mechanically read-only `1+1` independent-family `Find → Verify` review (`#157`), base-branch `oap.yaml` + positive-only `sensitive_path_globs` + `exit 2` hooks, optional read-only `Pace`/`Passdown` (`#150`); `native/` remains optional/experimental | SHA-256-approved unattended user scripts triggered via `oap run-request`, declarative role profiles (`coordinator`/`implementer`/distinct-family `reviewer`), + optional `Cede` exit-75 disambiguation (`#158`); no agent-to-agent chat inboxes, no HTML widgets, no browser takeover | Customer-driven checked cross-family automation (`#108`) |
| Transport and clients | Axum HTTP/WS (`HttpOnly` cookie auth, `?token=` rejected `401`, scoped fan-out), embedded `web/` + shell-only PWA, Desktop + Tailscale/LAN, `oap paths --json` (`#148`), `oap thread draft` (`#147`); Stage 1b deterministic file jump + `DESIGN.md` contrast & 2-tier density (`#156`) | Verification & Risk Brief + "What changed since I last looked?" diff UI (`#152`), `oap receipt show`, `oap status --json`, `oap usage --details --json`, `oap review --json`, `oap materialize`, `oap project charter` / `export-charter` (`#149`, `#150`, `#157`, `#162`); `oap-tui` stays frozen | `oap run-request --json` + pause kill switches (`#158`), in-process `oap-pair` PQ QUIC (`X25519MLKEM768`, Rules 1 & 2, GET-safe invites), zero-account PWA Web Push (VAPID) + outbound webhooks, fail-closed `callers: { phone, teammate }`, network-change WS cancel guard (`#153`); native mobile/push relay deferred behind PWA | Hosted `OAP Cloud` control plane, outbound-only zero-port `oap worker` fleets, HTTP token scopes, enterprise governance (`#108`) |

Because every Phase 2 and Phase 3 capability builds on existing Phase 1 traits (`WorkspaceRuntime`, `Harness`, `HarnessSession`, `EventSink`, `DomainEvent`) and flows over the single `PROTOCOL.md` WebSocket/QUIC contract, later phases add depth without schema rewrites or duplicate state models.

### Context boundaries and surface policy

- **Naming and concept clarity.** OAP means the platform, daemon, CLI, and cockpit (never an individual agent). Use one plain-English name per concept (`Project`, `Workspace`, `Thread`, `Turn`, `Harness`) with zero legacy route aliases. See [VISION.md](VISION.md).
- **Core purity and zero hard sibling dependencies.** Zero workflow- or factory-specific concepts in core; `rex-projects` shares only the narrow external charter / typed `handoff.md` / evidence JSON contract (`#162`), while Passdown, Pace, Cede, Baro, Latis, and ProofRig remain strictly optional external integrations.
- **Stage 4 cloud-agent and VM isolation architecture.** The cloud-agent and VM isolation execution design (including whether or how it integrates with **Gantry**) is explicitly open and undecided. Do not commit to `oap.runner.v2` or build a second hypervisor yet.
- **CLI-first surfaces and inspectable state.** Surfaces stay CLI-first (`--json`, bounded output, clear exit codes, and minimal optional MCP). Persist inspectable files and receipts (diffs, hidden-ref checkpoints, command receipts, scrubbed transcripts, and audit logs).

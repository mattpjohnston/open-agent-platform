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
    - Includes pure `resolve_row_status(...)` implementing **seen-failure settling** (`Failed` with `!has_unseen_failure` settles visually to `Ready`) and `should_recede_row(...)` implementing **visual receding** for busy (`Preparing`/`Working`/`Waiting`) and already-read (`Ready`/`Approval` with `!is_unread && !is_woke`) rows.
  - `ThreadSection`: `Pinned` | `Active` | `Working` | `Snoozed` | `Settled` | `Archived` (precedence: `Archived` → `Snoozed` → `Settled` → `Pinned` → `Working` [when working shelf enabled and ungrouped] → `Active`).
  - `ActivityVerbosity`: `All` | `HideSuccessful` | `HideAll` | `Zen`
  - `DeliveryMode`: `Steer` | `Queue`
  - `InteractionMode`: `Build` | `Plan`
  - `PriorityClass`: `Craft` | `Chore` in Stage 1/2 (in-memory only), planned to become persisted 3-level `Interactive` > `Background` > `IdleFallback` in Stage 3 (`#151`) alongside durable named resource claims (`oap claim`) and Watchers (`oap watch`, `#158`).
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
  - `PRAGMA synchronous = NORMAL;`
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
- **Future extension seams (open architecture):** Illustrative targets such as `ContainerSandbox` or `CloudOrb` remain unimplemented (`rpc.rs` and `worker.rs` reject both kinds today). Any future trait or integration changes touching `oap-domain` or `oap-server` stay open until Stage 3/4 design begins. See *Context boundaries and surface policy* below for the open Stage 3/4 cloud, Orb VM, and Gantry decision.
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
- **Adapters shipped in Phase 1 (and Stage 1b upgrades in `#156`):**
  1. `MockHarness`: deterministic scripted turns, streaming deltas, approval prompts, and failure/limit injection for zero-network tests.
  2. `claude`: `-p --input-format stream-json --output-format stream-json --verbose`, adding `--bare --strict-mcp-config` strictly under `VaultSandbox` (while `NativeLocal` preserves stock user CLI OAuth/configs once trusted by SHA-256 digest via `workspace.grant_trust`), and always passing an explicit `--permission-mode` on host-direct runs. Stage 1b (`#156`) wires `--permission-prompts host` (`can_use_tool` / `AskUserQuestion` interactive mediation).
  3. `codex`: persistent `codex app-server --listen stdio://`. Its parser dispatches on `id`/`method` and **tolerates missing `"jsonrpc": "2.0"` envelope fields**, mapping `thread/{start,resume}`, `turn/{start,steer,interrupt}`, and `item/*/requestApproval` mediation (fork and revert are orchestrated in `crates/oap-domain`, with revert clearing `native_session_id`). Stage 1b (`#156`) adds `-c thread_unload_delay_secs=0`, `--forced-login-method chatgpt` under `NativeLocal` subscription mode (never overriding explicit API-key configurations), and upgrades the local server transport to a loopback WebSocket or Unix-domain socket listener to enable live `codex resume --remote` co-attach.
  4. `pi`: `pi --mode rpc` over strict LF-only JSONL (`prompt`, `steer`, `follow_up`, `abort`, settling on `agent_settled` with `agent_end` fallback).
  5. `opencode` & `acp`: Stage 1 ships strict JSON-RPC 2.0 ACP over stdio keeping stdin open (`opencode acp`, `agy acp --process-per-session`, `copilot --acp`, `freehand acp`) with real workspace `cwd`, capability-checked `session/load` resume, `_meta.steering`, and `session/request_permission`. Stage 1b (`#156`) promotes a native `opencode serve` adapter (v2 HTTP+SSE + live `opencode --server` co-attach), advertises ACP `elicitation` for `agy` so `ask_question` stays structured, conditionally registers `AcpAgentVariant::Grok` (`grok agent stdio` / `grok agent --leader stdio` / `grok agent serve`, gated on live auth and trailing chunk-ordering verification), and adds an optional `amp` adapter (`amp --execute --stream-json --no-archive-after-execute`).
- **One Writable Owner native CLI escape hatch (planned in Stage 1b `#156`):** Pressing `O` opens the live native CLI on an existing thread via `pty.open` inside `PtyDrawer` on the exact persisted session ID (keeping `thread.attach` for creating a new thread from an existing native session) — live co-attach (cockpit drops to observational read-only) for server-backed `codex` (once upgraded to loopback WS/UDS) and `opencode`, and atomic turn-boundary detach → resume → reload for process-backed `claude`, `pi`, `agy`, `grok`, and `amp`, fenced by monotonic ownership generation.
- **Plan-mode hygiene:** Switching from `Plan` to `Build` injects a symmetric unselected-mode reset instruction alongside updating tool permissions so models do not stay stuck refusing edits.
- **Stage 2 native harness seam:** The pure-Rust Host-Brain / Sandbox-Hands reference harness (`native`, quarantined out of defaults and not yet exposed on `oap-cli`) implements `Harness` and `HarnessSession` for promotion in Stage 2 (`#150`).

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
- **Server-owned settlement (planned in Stage 3, `#151`):** Not yet running in Stage 1 `oap-server`. A planned background timer will evaluate inactivity settlement and merged-PR settlement server-side (even with zero clients connected), honoring guards (`pinned`, pending approval, active turn, or active PTY subprocess).
- **In-daemon Watchers & Resource Claims engine (planned in Stage 3, `#158`):** Shares `EventSink`, `EffectWorker`, and `wake()` scheduling inside the single SQLite WAL store without idle harness sessions or a bespoke 5-stage loop engine. Provides general **`oap claim`** fenced resource leases and **`oap watch`** cron/Git/file/PR/completion triggers with **Mute Until Changed** filtering, liveness deadlines, global/per-watcher pause kill switches, double-enforced positive-only `sensitive_path_globs`, standalone OS/cgroup guards (optional `Cede`/`Pace`/`Passdown`/`Latis`/`ProofRig` adapters remain plug-in evidence only), and SHA-256 content-digest operator approval for any unattended script execution (invalidated fail-closed on edit). Multi-head factories, blinded reviews, ABBA benchmarks, serialized landing, and skill evals run purely as user-space templates (`templates/factory/`) calling `oap ... --json`.
- **Security enforcement:** Wraps harness/tool outputs in linear-time `SecretBackstop` + honey-token canary scanning before persistence or broadcast. In-process `oap-pair` PQ QUIC pairing is excluded until Stage 3.

### 2.9 `crates/oap-cli`, single static CLI (`clap`)

Single binary exposing human-friendly and `--json` scriptable subcommands (see *Context Boundaries and Surface Policy* below):

- `oap up [path]`. Zero-config daily driver registering directory and `local_dir` workspace, launching `oap-server` on loopback (`127.0.0.1`), and opening the Solid 2.0 cockpit.
- `oap server`. Runs the HTTP/WS daemon (enforcing mandatory `--token` bearer auth on non-loopback binds).
- `oap tui`. Frozen Ratatui terminal client connected to a running `oap server`.
- `oap export`. Exports a thread's durable transcript and turns as redacted Markdown or JSON.
- `oap pair`. Reports `deferred_stage3` status in Stage 1 and rejects `invite`, `peers`, and `revoke` until `oap-pair` re-enters the workspace in Stage 3.
- `oap doctor`. Checks Git, SQLite WAL/FTS5, installed agent CLIs, and `.mcp.json` workspace hygiene (`pq_pairing` is reported as `skipped_deferred_stage3` with `ok: null`, excluded from aggregate health) (`--json`).
- `oap inspect`. Inspects discovered `AGENTS.md` guidance, `SKILL.md` index, and `.mcp.json` policy.
- `oap find`. Searches durable FTS5 thread memory with structured filters.
- `oap restack`. Reorganizes a linear commit range with host-verified byte-equal tree equality.
- `oap import`. Imports a foreign CLI JSONL session rollout as a secret-scrubbed thread record.
- `oap paths`. Reports every config, data, state, cache, guidance, and skill path used by `oap` (`--json`) with read-only user config tolerance.
- `oap db`. Database maintenance commands (epoch rotation after backup restore).
- Planned in Stage 1 (`#147`): `oap thread saved ... --json`.
- Planned in Stage 1b (`#156`): `oap worktree list|detach|salvage --out <dir> --json`, `oap thread create --local|--worktree`, and `oap thread handoff --json`.
- Planned in Stage 2 (`#150`, `#157`, `#162`): `oap status --json`, `oap directive set|list|clear --json`, `oap project charter|init|template --json`, `oap materialize`, and `oap ask`.
- Planned in Stage 3 (`#151`, `#158`): `oap claim` (fenced resource leases) and `oap watch` (Watchers & Schedules with Mute Until Changed).

### 2.10 `web/`, Solid 2.0 and Vite 8 cockpit

- **Stack:** Solid 2.0 (`solid-js`, `@solidjs/web`), Vite 8 (Rolldown, `build.sourcemap = false`), TypeScript, `oxlint`, `oxfmt`, Vitest.
- **Styling:** Modern native CSS (`@layer`, `light-dark()`, `oklch()`, container queries); Stage 1 ships static tokens in `web/src/styles/app.css` and transitions to the derived OKLab palette ramp and quiet workbench grammar in [DESIGN.md](DESIGN.md) in Stage 1b (`#156`). Self-hosted Paper Mono (`/fonts/paper.woff2`) for timestamps, IDs, commands, logs, and diffs, paired with Instrument Sans (`/fonts/sans.woff2`) for prose; zero external CDNs, zero inline scripts/styles, zero runtime CSS-in-JS.
- **Structure (modular; no monolith `App.tsx`):**
  - `web/src/generated/`. `ts-rs` exported protocol types (`protocol.ts`).
  - `web/src/runtime/`. `connection.ts` (`connected` handshake gate, `10 ms` coalesced micro-batching via Solid 2.0 single-microtask batching / `flush()`, `45 s` stall watchdog, `20 s` `visibilitychange`/`online` foreground resync, `(seq, event_log_id)` dual cursor, zero mutation auto-replay), `store.ts` (fine-grained Solid store + O(1) ID `Map` indexes + 13-state `ThreadStatus` precedence + seen-failure settling + `shouldRecedeThreadListRow` + `approval.resolved` cross-client dismissal), `drafts.ts` (per-thread `localStorage` drafts with 3-way cross-tab merge and `composerDraftClearedKeys` guard), `snoozeClock.ts` (exact-deadline coalesced wake timer).
  - `web/src/components/`. Focused components (`WorkspaceRail`, `ThreadView`, `DiffPane`, `PtyDrawer`, `CommandPalette`).

### 2.11 `apps/desktop/`, unified thin Tauri 2 desktop and mobile shell contract

Isolated thin wrapper (`~400 LOC` Rust, `< 40 MB` desktop memory/footprint budget) using OS native WebViews (zero bundled Chromium or Electron), targeting **both Desktop (`macOS`, `Windows`, `Linux`) and Native Mobile (`iOS`, `Android` covering phones, tablets, foldables, and iPhone Duo)**:

- **Desktop shared daemon attach:** Connects to an already-running local `oap server` when present, or spawns `oap` as a managed loopback sidecar authenticated with an ephemeral `getrandom` bearer token held strictly in memory.
- **Native Mobile targets (`tauri ios` / `tauri android`):** Wraps the exact same Solid 2.0 cockpit with adaptive 1/2/3-pane layouts and CSS Viewport Segments (`@media (horizontal-viewport-segments: 2)`, `env(viewport-segment-*)`) so phones, tablets, foldables, and iPhone Duo render hinge-aware panes with zero interactive controls crossing the fold. Connects as a thin client over Tailscale/LAN cookie auth in Stage 1 and PQ `oap-pair` E2EE relay + native APNs/FCM push in Stage 3, flushing state on background/resume transitions.
- **Native OS integration (planned shell polish):** Standard macOS menu bar, Dock badge and system tray count bound to pending `Needs Attention` approvals, and clickable native OS notifications routing to a specific thread or approval. Today's `apps/desktop/src-tauri/src/lib.rs` emits a WebView event with a title and body only.
- **`oap://` deep links:** Opens a thread or prefills a new composer draft without auto-executing mutations or bypassing approvals.
- **Window & power lifecycle:** Persists desktop window geometry in `window-state.json`, enables `powerSaveBlocker` only while active turns are running, and enforces an **Active-Run Quit Guard** prompting confirmation before quitting while turns or active PTY subprocesses are running.

---

## 3. Unified Phase 1 → Phase 2 → Phase 3 Evolution (Zero Legacy Split)

Legacy OAP v1 maintained two parallel execution aggregates (`runs` and `craft_sessions`), forcing `craft_turns` to allocate synthetic `runs(id)` rows to share transcripts and diffs. **OAP v2 eliminates that split permanently.**

Every interactive coding session, background chore, `Task` subagent (`parent_thread_id`), and benchmark replay is a **`Thread`** inside a **`Workspace`** inside a **`Project`**, differing only by orthogonal value properties (`PriorityClass`, `TrustMode`, `WorkspaceKind`, `HarnessKind`).

| Layer | Stage 1 daily-driver parity and Stage 1b (`#147`, `#148`, `#113`, `#156`) | Stage 2 portable projects, review, durable execution, and open models (`#162`, `#152`, `#157`, `#149`, `#150`) | Stage 3 watchers, resource claims, collaboration, and PQ relay (`#151`, `#158`, `#153`) | Stage 4 scale, cloud workspaces, and enterprise governance (`#154`, `#108`, `#98`) |
| --- | --- | --- | --- | --- |
| Domain and store | `Project -> Workspace -> Thread -> Turn`, atomic `EventSink`, `context_edits`, `command_receipts`, persisted `(harness_id, native_session_id)`, digest-keyed trust grants, 13-state triage, `thread.*` RPC cutover and default-off `OAP-Thread-ID` trailers (`#148`), planned `"Saved for later"` shelf (`#147`) | Portable Project Store, Coordinator Threads & Templates (`#162`), anchored review drafts + `plan.md` comments (`#152`), `oap materialize` + `oap ask` Decision Cards (`#157`), handover-before-call `unknown` send, dual-key `ownerEpoch`/`turnToken` fencing, `PtyLivenessVerdict`, `replay: "safe" \| "unsafe"`, `"outcome uncertain"`, task `memo`, `fork: "asOf"` (`#149`), integer `cost_usd_ticks` (`#150`) | Persisted 3-level `PriorityClass` (`Interactive > Background > IdleFallback`), durable fenced `resource_claims` (`oap claim`) + `watchers` (`oap watch`, Mute Until Changed) + Z3 proofs (`#158`), suspendable parked tasks + buffered signals, foreground/background task tree, desired-vs-observed metadata, `RuntimeHostContact`, `actsFor`, Unified Attention Queue (`#151`), `archived` vs `thread.deleted` separation | Org-wide policy locks, multi-worker fleet scheduling, conditional per-key SQLite group commit and freelist caching (`#154`), Team Workspaces, `CallerContext` RBAC, scoped replay cursors, SIEM audit |
| Workspace runtime | `LocalDir`, `GitWorktree`, hidden checkpoint refs, `--diff-merges=remerge` turn diffs, commit/PR, fork/revert, hardened rollback removal proofs (`#148`); Stage 1b `workspace.remove`, `detach`, `salvage`, One Writable Owner `O` escape hatch (`#156`) | Progressive diff patch loading (`#152`), `oap materialize` scoped isolated exports, opt-in `oap worktree gc --caches-only` (`#157`) | Isolated shared browser takeover (fresh per-workspace profile, default-deny egress, `Pause` quarantine) (`#153`); cloud/Gantry architecture open | Future remote and cloud workspace runtimes (open architecture; see *Context boundaries and surface policy*) |
| Harness | `MockHarness` + stock BYO (`claude`, `codex`, `pi`, `acp`); Stage 1b `claude` host permission mediation, `codex` `thread_unload_delay_secs=0` + subscription-mode `--forced-login-method chatgpt` + WS/UDS listener, native `opencode serve`, `agy` ACP `elicitation`, conditional `grok agent stdio\|serve`, optional `amp` (`#156`); `native/` quarantined out of defaults | Base-branch `.agents/checks/*.md` cross-family review with 3-layer `ExecutionAccess::ReadOnly` (`#157`), pure-Rust native harness with open-weight models, BYO keys + OpenRouter (fail-closed ZDR), `oap-guidance` wiring, background compaction, live `/handoff`, optional MCP per-tool policy + lazy Code Mode, `oap bench` (`#150`) | Bounded `replies`-by-default agent-to-agent inboxes + untrusted coordinator side chats (`#151`), SHA-256-approved user-space `templates/factory/` over `oap watch`/`claim`/`materialize` + optional `Cede`/`Pace`/`Passdown`/`Latis`/`ProofRig` probes (`#158`), optional strict-CSP HTML widgets (`#153`); no unconfirmed JS plugins | Role routing (empirical classifier `#98`), checked cross-family automation |
| Transport and clients | Axum HTTP/WS (`HttpOnly` cookie auth, `?token=` rejected `401`, scoped fan-out), embedded `web/` + shell-only PWA, Desktop + Tailscale/LAN, `oap paths --json` (`#148`), planned `oap thread saved` (`#147`); Stage 1b Files pane + Blocking-Card 1s guard + Subagent Pager + `/side` + Live Port Bar + `DESIGN.md` OKLab tokens (`#156`) | `oap project`, `oap materialize`, `oap ask`, `oap review --json`, `oap read --json`, `oap usage --details --json`, `oap receipt show` (`#149`, `#150`, `#157`, `#162`); `oap-tui` aligned to `DESIGN.md` | `oap claim`, `oap watch` + kill switches (Desktop/PWA/Mobile/Foldables) (`#158`), in-process `oap-pair` PQ QUIC (`X25519MLKEM768`, Rules 1 & 2, GET-safe invites), fail-closed `callers: { phone, teammate }`, native iOS/Android phones/tablets/foldables/iPhone Duo + APNs/FCM push (`#153`), Local Portals + `oap sync [--apply]` | Outbound-only zero-port `oap worker` fleets, HTTP token scopes, enterprise governance (`#108`; VM/isolation topology undecided) |

Because every Phase 2 and Phase 3 capability builds on existing Phase 1 traits (`WorkspaceRuntime`, `Harness`, `HarnessSession`, `EventSink`, `DomainEvent`) and flows over the single `PROTOCOL.md` WebSocket/QUIC contract, later phases add depth without schema rewrites or duplicate state models.

### Context boundaries and surface policy

- **Naming and concept clarity.** OAP means the platform, daemon, CLI, and cockpit (never an individual agent). Use one plain-English name per concept (`Project`, `Workspace`, `Thread`, `Coordinator`, `Turn`, `Watcher`, `Decision Card`, `Harness`) with zero legacy route aliases. See [VISION.md](VISION.md).
- **Core purity and zero hard sibling dependencies.** Deleting any template leaves zero workflow- or factory-specific concepts in core; `rex-projects` targets a shared proposed Stage 2 portable on-disk Project/Template contract (`#162`, read-only external charters by default with explicit export authorization), while Passdown, Pace, Cede, Baro, Latis, and ProofRig remain strictly optional external integrations.
- **Stage 3 and Stage 4 cloud-agent and VM isolation architecture.** The cloud-agent and VM isolation execution design (including whether or how it integrates with **Gantry**) is explicitly open and undecided. Do not commit to `oap.runner.v2` or build a second hypervisor yet.
- **CLI-first surfaces and inspectable state.** Surfaces stay CLI-first (`--json`, bounded output, clear exit codes, and MCP strictly optional). Persist inspectable files and receipts (diffs, hidden-ref checkpoints, command receipts, scrubbed transcripts, and audit logs).

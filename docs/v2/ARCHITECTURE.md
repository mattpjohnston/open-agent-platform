# OAP v2 Architecture

- **Status:** Normative architecture specification for OAP v2 (Rust + Solid 2.0)
- **Related specs:** [VISION.md](VISION.md), [ROADMAP.md](ROADMAP.md), [PROTOCOL.md](PROTOCOL.md), [SECURITY.md](SECURITY.md)

Open Agent Platform v2 (`oap`) is a local-first, event-sourced Rust workspace paired with a zero-framework Solid 2.0 coding cockpit and an optional thin Tauri 2 desktop & mobile shell (`macOS`, `Windows`, `Linux`, `iOS`, `Android`). It unifies interactive coding sessions, multi-worktree execution, BYO CLI/ACP harnesses, interactive terminals, and (in Stage 3) post-quantum remote pairing under a single clean model: **`Project → Workspace → Thread → Turn`**.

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

### 2.1 `crates/oap-domain` — Pure Domain Model & Synchronous Orchestrator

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
  - `PriorityClass`: `Craft` | `Chore` (enforcing `Craft > Chore`: interactive craft threads are strictly unlimited and never blocked by chore budgets or concurrency slots).
- **Pure synchronous decision engine:**
  - `DomainCommand`: typed command inputs for all mutations and internal effect completions (`RegisterProject`, `CreateWorkspace`, `CreateThread`, `SendPrompt`, `SteerThread`, `MutateQueue`, `InterruptThread`, `SetTriage`, `ResolveApproval`, `RecordTurnCompleted`, `RecordCheckpointCaptured`, `CommitGit`, `OpenPr`, `AppendContextEdit`).
  - `DomainEvent`: immutable facts emitted upon acceptance (matching `PROTOCOL.md` Section 5).
  - `OutboxEffect`: post-commit side effects tagged with an explicit `EffectLane` (`CancelInterrupt` | `ProviderTurn` | `CheckpointDiff`) and `ThreadId` ordering key.
  - `Orchestrator::decide(state: &DomainSnapshot, cmd: DomainCommand, now_ms: u64) -> Result<Decision, DomainError>`
    - Strictly pure and synchronous: performs zero filesystem, network, process, or SQLite I/O.
    - Returns `Decision { events: Vec<DomainEvent>, effects: Vec<OutboxEffect>, receipt: CommandReceiptPayload }`.
    - Enforces key invariants before commit: archived threads reject prompts; threads with pending approvals reject `SendPrompt` with `DomainError::ApprovalPending` (powering race-safe `approvalRedirectNotice`); `VaultSandbox` rejects `NativeLocal` credentials; turn-end checkpoint barriers hold subsequent turns/steers/reverts until the pending checkpoint commits.

### 2.2 `crates/oap-protocol` — Wire Contract & `ts-rs` Codegen

- Defines the exact JSON wire structs and enums documented in [PROTOCOL.md](PROTOCOL.md): `HealthResponse`, `ClientFrame`, `ServerFrame`, `DomainEvent`, `RpcMethod`, `RpcErrorCode`, and all 18 Phase 1 RPC parameter and result structs.
- Derives `serde::{Serialize, Deserialize}` and `ts_rs::TS` on every exported wire type.
- Annotates every wire `u64` (`seq`, `latest_seq`, `last_seq`, `*_ms`) with `#[ts(type = "number")]` and optional fields with `#[serde(default, skip_serializing_if = "Option::is_none")]` + `#[ts(optional)]`.
- Exports generated TypeScript definitions into `web/src/generated/` via `cargo test -p oap-protocol -- export_bindings`, verified in CI with `git diff --exit-code web/src/generated/`.

### 2.3 `crates/oap-store` — Atomic SQLite WAL `EventSink` & FTS5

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
  4. Applies materialized projection updates into `projects`, `workspaces`, `threads`, `approvals`, and `thread_queue_items`.
  5. Enqueues post-commit `outbox_effects(id, thread_id, lane, status, payload_json, created_at_ms)`.
  6. Appends non-destructive `context_edits(id, thread_id, branch_id, target_item_id, op, replacement_text, created_at_ms)` — strictly append-only; historical transcript rows are never mutated or deleted in place.
  7. Updates FTS5 virtual index (`thread_fts`) for instant full-text and file-path search (`find_session` / `read_session`).
- **Bounded replay window & step retention:** `events` retains a configurable replay tail (`min_retained_seq` tracked in `meta`); projections remain authoritative so `subscribe` gap recovery falls back cleanly to `snapshot` whenever `last_seq < min_retained_seq - 1` or `event_log_id` mismatches. Noisy live shell stdout never enters SQLite.

### 2.4 `crates/oap-pair` — Post-Quantum Pairing (Excluded Until Stage 3)

- **Stage 1 status:** Excluded from the default Cargo workspace (`exclude = ["crates/oap-pair", "apps/desktop/src-tauri"]`) because Cargo resolves *all* `[dependencies]` path entries even when gated behind an off-by-default optional feature. This keeps clean clones and GitHub Actions CI building without the sibling `../../../../pair-transport` checkout. Stage 1 remote access uses Tailscale or LAN with `--token` bearer auth for CLI clients and `HttpOnly; SameSite=Strict` cookie auth via `POST /api/v1/auth/exchange` for browsers (shipped in Wave 3c); `oap pair` reports `deferred_stage3` honestly.
- **Stage 3 activation:** Once `pair-core` is published or vendored, `oap-pair` re-enters the workspace, linking `pair-core` directly in-process — eliminating any Go-era sidecar binary or local socket hop:
  ```toml
  # Workspace development path (sibling checkout):
  pair-core = { path = "../../../../pair-transport/crates/pair-core" }

  # Future release pin (replace path once tagged/published):
  # pair-core = { git = "https://github.com/mattpjohnston/pair-transport.git", rev = "<pinned-commit-sha>" }
  # or: pair-core = "0.1"
  ```
- **Toolchain & runtime alignment:** `pair-core` targets `edition = "2024"`, `rust-version = "1.91"`, enforces strict clippy lints (`unwrap_used`/`expect_used`/`panic` = `deny`), and has **zero async runtime requirement** — compiling identically on native hosts and `wasm32-unknown-unknown` (shared with the browser PWA's `pair-wasm`).
- **In-process transport wiring:** `oap-pair` combines `pair-core`'s pure primitives (`IdentityKeypair`, `EndpointId`, `PairInvite`, `strict_pq_provider()`, `verify_strict_pq_provider()`, `SasCode`, `HostInviteStore`, `PendingJoin`, `TrustedPeerStore`, `KnownHostStore`, `DevicePolicy`, `ConnectionSupervisor`, `TokenKeyring`) with `iroh` (`1.7.0`, `tls-ring-ml-kem`) inside `oap-server` and `oap-cli`.
- **Route preference & lifecycle:** Drives `ConnectionSupervisor` for last-working-route-first reconnection, probe-before-reconnect on wake/network change, make-before-break route upgrades (`Tailscale` / `LanDirect` / `DirectUdp` over `Relay`), and `always_on: false` laptop sleep discipline.
- **Authorization bridge:** Authenticates incoming PQ QUIC streams by Ed25519 `EndpointId` + active `PeerGrant` (`OapViewer` | `OapOperator` | `OapWorker`) and bridges directly into `oap-server`'s WebSocket/RPC router without opening any inbound TCP port on workers or hosts behind NAT.

### 2.5 `crates/oap-worktree` — `WorkspaceRuntime` & Turn-Only Git Engine

- Defines the `WorkspaceRuntime` trait:
  - `provision(project, spec) -> WorkspaceHandle`
  - `capture_checkpoint(workspace, thread_id, turn_id) -> CheckpointRef`
  - `extract_diff(workspace, scope, checkpoint_range) -> DiffPayload`
  - `commit(workspace, opts)` / `open_pr(workspace, opts)`
  - `move_to_worktree(...)` / `move_to_local(...)`
  - `archive(workspace, force)` / `cleanup(workspace)`
- **Phase 1 implementations:** `LocalDir` (zero-config existing folder) and `GitWorktree` (isolated sibling worktrees via `git worktree add`, safe archive refusing dirty/unmerged worktrees unless explicitly forced, and checking shared-worktree references before running cleanup scripts).
- **Phase 3 extension seams (open architecture):** `ContainerSandbox` (rootless Podman/Docker `--network none`) and `CloudOrb` (warm `spawn|pause|delete` snapshot runners executing `.oap/setup` vs `.oap/resume`) fit behind the `WorkspaceRuntime` trait with zero changes to `oap-domain` or `oap-server`. See *Context Boundaries and Surface Policy* below for the open Stage 3/4 cloud, Orb VM, and Gantry decision.
- **Hidden checkpoint refs:** Snapshots workspace state with `git write-tree` + `git commit-tree` into `refs/oap/checkpoints/<thread_id>/<turn_id>` (first parent = `HEAD`, optional synthetic `turn_start` second parent on branch switches) — never creating commits on the user's branch or clobbering `FETCH_HEAD`.
- **Turn-only diff algorithm (`--diff-merges=remerge`):**
  1. When `start_head == end_head`, every changed path belongs to the turn.
  2. When `HEAD` moved mid-turn (pull, merge, rebase), identifies imported commits via chunked `git for-each-ref --contains ... refs/remotes` (256-commit chunks, avoiding quadratic `--all` reflog walks on large repos) minus local creation evidence across worktree `HEAD` reflogs.
  3. Collects authored paths from pre-turn delta + post-turn delta + local commits using `git log --diff-merges=remerge` (retaining manual merge-conflict resolutions while excluding clean upstream merge imports).
  4. Filters `numstat` **before** generating unified patches so huge upstream merges never exhaust diff size budgets, reporting excluded paths in `excluded_base_drift_files`.
- **Host-trusted extraction:** Under `VaultSandbox`, host extracts diffs from a host-trusted staging tree and never runs host `git` on untrusted `WorkDir/.git`.

### 2.6 `crates/oap-pty` — `portable-pty` & Live `CommandOutputHub`

- **`PtyManager`:** Manages interactive PTY sessions via `portable-pty` (spawn bound to workspace path, `pty_input` write, `pty_resize` clamped to `1..=1000`, bounded scrollback ring, clean process-group shutdown on `pty.close`, active-subprocess detection for server-owned settlement and desktop Quit Guard, and `command_id` deduplication).
- **`CommandOutputHub`:** Lightweight `tokio::sync::broadcast` fan-out keyed by `(ThreadId, TurnId)` delivering ephemeral `ServerFrame::command_output` chunks directly to WebSocket clients subscribed to that thread. Live shell stdout/stderr bypasses SQLite `events` completely so noisy test/build output never bloats the durable event log or slows reconnect replay.

### 2.7 `crates/oap-harness` — Capabilities-Driven Harness Adapters

- **Traits:**
  - `Harness`: `kind()`, `capabilities() -> HarnessCapabilities`, `detect() -> Result<HarnessProbe, HarnessError>`, `open(cfg) -> Result<Box<dyn HarnessSession>, HarnessError>`.
  - `HarnessSession`: `native_session_id()`, `run_turn(input, output_tx)`, `steer(prompt)`, `interrupt()`, `resolve_permission(id, decision, feedback)`, `close()`.
  - Orchestration and UI inspect `HarnessCapabilities` (`supports_steer`, `supports_resume`, `supports_fork`, `supports_permission_mediation`, `supports_plan_mode`), never hardcoding vendor names.
- **Strict LF-only (`0x0A`) JSONL framing:** All stdio NDJSON adapters read frames using byte-level `read_until(b'\n')` (never Unicode line splitters), preserving literal UTF-8 `U+2028` and `U+2029` inside strings without splitting JSON frames.
- **Adapters shipped in Phase 1:**
  1. `MockHarness`: deterministic scripted turns, streaming deltas, approval prompts, and failure/limit injection for zero-network tests.
  2. `claude`: `-p --input-format stream-json --output-format stream-json --verbose`, adding `--bare --strict-mcp-config` strictly under `VaultSandbox` (while `NativeLocal` preserves stock user CLI configs once trusted by SHA-256 digest via `workspace.grant_trust`), and always passing an explicit `--permission-mode` on host-direct runs (never letting `--permission-prompts none` silently escalate to `bypassPermissions`).
  3. `codex`: persistent `codex app-server --listen stdio://` — parser dispatches on `id`/`method` and **tolerates missing `"jsonrpc": "2.0"` envelope fields**, mapping `thread/{start,resume,fork,revert}`, `turn/{start,steer,interrupt}`, and `item/*/requestApproval` mediation.
  4. `pi`: `pi --mode rpc` over strict LF-only JSONL (`prompt`, `steer`, `follow_up`, `abort`, settling on `agent_settled` with `agent_end` fallback).
  5. `acp`: strict JSON-RPC 2.0 over stdio keeping stdin open (`opencode acp`, `agy acp --process-per-session`, `copilot --acp`, `freehand acp`) with real workspace `cwd`, capability-checked `session/load` resume, `_meta.steering`, and explicit `session/request_permission` mediation.
- **Plan-mode hygiene:** Switching from `Plan` to `Build` injects a symmetric unselected-mode reset instruction alongside updating tool permissions so models do not stay stuck refusing edits.
- **Phase 2 native harness seam:** The pure-Rust Host-Brain / Sandbox-Hands reference harness (`--harness native`) plugs straight into `Harness` + `HarnessSession` without changing orchestration, storage, or UI.

### 2.8 `crates/oap-server` — Axum Control Plane, Broadcast Hub & Multi-Lane `EffectWorker`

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
    1. **`cancel_interrupt` lane:** Immediate `thread.interrupt` / harness abort / PTY teardown. Never blocked by a hung provider turn or slow git diff.
    2. **`provider_turn` lane:** Harness spawn, turn execution, steering, approval resolution forwarding. Effects bound to a dead process after server restart are retired cleanly on recovery rather than replayed blindly.
    3. **`checkpoint_diff` lane:** Post-turn hidden-ref checkpoint capture, `--diff-merges=remerge` turn diff computation, `git.commit`, `git.open_pr`, and settlement cleanup. Provider turn completion commits before checkpoint capture so late diff work never inflates provider duration, while new turns/steers line up behind the thread's pending checkpoint barrier.
- **Server-owned settlement:** Background timer evaluates inactivity settlement and merged-PR settlement server-side (even with zero clients connected), honoring guards (`pinned`, pending approval, active turn, or active PTY subprocess).
- **Security enforcement:** Wraps harness/tool outputs in linear-time `SecretBackstop` + honey-token canary scanning before persistence or broadcast. In-process `oap-pair` PQ QUIC pairing is excluded until Stage 3.

### 2.9 `crates/oap-cli` — Single Static CLI (`clap`)

Single binary exposing human-friendly and `--json` scriptable subcommands (see *Context Boundaries and Surface Policy* below):

- `oap up [path]` — zero-config daily driver: registers directory + `local_dir` workspace, launches `oap-server` on loopback (`127.0.0.1`), and opens the Solid 2.0 cockpit.
- `oap server` — runs the HTTP/WS daemon (enforcing mandatory `--token` bearer auth on non-loopback binds).
- `oap tui` — frozen Ratatui terminal client connected to a running `oap server`.
- `oap export` — exports a thread's durable transcript and turns as redacted Markdown or JSON.
- `oap pair` — reports `deferred_stage3` status in Stage 1 and rejects `invite`, `peers`, and `revoke` until `oap-pair` re-enters the workspace in Stage 3.
- `oap doctor` — checks Git, SQLite WAL/FTS5, installed agent CLIs, and `.mcp.json` workspace hygiene (`pq_pairing` is reported as `skipped_deferred_stage3` with `ok: null`, excluded from aggregate health) (`--json`).
- `oap inspect` — inspects discovered `AGENTS.md` guidance, `SKILL.md` index, and `.mcp.json` policy.
- `oap find` — searches durable FTS5 session memory with structured filters.
- `oap restack` — reorganizes a linear commit range with host-verified byte-equal tree equality.
- `oap import` — imports a foreign CLI JSONL session rollout as a secret-scrubbed thread record.
- `oap db` — database maintenance commands (epoch rotation after backup restore).
- Planned in Stage 1 (`#148`): `oap paths --json` exposing config/data/state/cache directories and strict read-only user config tolerance.

### 2.10 `web/` — Solid 2.0 + Vite 8 Cockpit

- **Stack:** Solid 2.0 (`solid-js`, `@solidjs/web`), Vite 8 (Rolldown, `build.sourcemap = false`), TypeScript, `oxlint`, `oxfmt`, Vitest.
- **Styling:** Modern native CSS (`@layer`, `light-dark()`, `oklch()`, container queries); self-hosted Paper Mono (`/fonts/paper.woff2`) for timestamps, IDs, commands, logs, and diffs, paired with Instrument Sans (`/fonts/sans.woff2`) for prose; zero external CDNs, zero inline scripts/styles, zero runtime CSS-in-JS.
- **Structure (modular; no monolith `App.tsx`):**
  - `web/src/generated/` — `ts-rs` exported protocol types (`protocol.ts`).
  - `web/src/runtime/` — `connection.ts` (`connected` handshake gate, `10 ms` coalesced micro-batching via Solid 2.0 single-microtask batching / `flush()`, `45 s` stall watchdog, `20 s` `visibilitychange`/`online` foreground resync, `(seq, event_log_id)` dual cursor, zero mutation auto-replay), `store.ts` (fine-grained Solid store + O(1) ID `Map` indexes + 13-state `ThreadStatus` precedence + seen-failure settling + `shouldRecedeThreadListRow` + `approval.resolved` cross-client dismissal), `drafts.ts` (per-thread `localStorage` drafts with 3-way cross-tab merge and `composerDraftClearedKeys` guard), `snoozeClock.ts` (exact-deadline coalesced wake timer).
  - `web/src/components/` — focused components (`WorkspaceRail`, `ThreadView`, `DiffPane`, `PtyDrawer`, `CommandPalette`, each `< 300` LOC).

### 2.11 `apps/desktop/` — Unified Thin Tauri 2 Desktop & Mobile Shell Contract

Isolated thin wrapper (`~400 LOC` Rust, `< 40 MB` desktop memory/footprint budget) using OS native WebViews — zero bundled Chromium/Electron — targeting **both Desktop (`macOS`, `Windows`, `Linux`) and Native Mobile (`iOS`, `Android` covering phones, tablets, foldables, and iPhone Duo)**:

- **Desktop shared daemon attach:** Connects to an already-running local `oap server` when present, or spawns `oap` as a managed loopback sidecar authenticated with an ephemeral `getrandom` bearer token held strictly in memory.
- **Native Mobile targets (`tauri ios` / `tauri android`):** Wraps the exact same Solid 2.0 cockpit with adaptive 1/2/3-pane layouts and CSS Viewport Segments (`@media (horizontal-viewport-segments: 2)`, `env(viewport-segment-*)`) so phones, tablets, foldables, and iPhone Duo render hinge-aware panes with zero interactive controls crossing the fold. Connects as a thin client over Tailscale/LAN cookie auth in Stage 1 and PQ `oap-pair` E2EE relay + native APNs/FCM push in Stage 3, flushing state on background/resume transitions.
- **Native OS integration:** Standard macOS menu bar, Dock badge / system tray count bound to pending `Needs Attention` approvals, and clickable native OS notifications focusing the exact thread/approval.
- **`oap://` deep links:** Opens a thread or prefills a new composer draft without auto-executing mutations or bypassing approvals.
- **Window & power lifecycle:** Persists desktop window geometry in `window-state.json`, enables `powerSaveBlocker` only while active turns are running, and enforces an **Active-Run Quit Guard** prompting confirmation before quitting while turns or active PTY subprocesses are running.

---

## 3. Unified Phase 1 → Phase 2 → Phase 3 Evolution (Zero Legacy Split)

Legacy OAP v1 maintained two parallel execution aggregates (`runs` and `craft_sessions`), forcing `craft_turns` to allocate synthetic `runs(id)` rows to share transcripts and diffs. **OAP v2 eliminates that split permanently.**

Every interactive coding session, background chore, `Task` subagent (`parent_thread_id`), and benchmark replay is a **`Thread`** inside a **`Workspace`** inside a **`Project`**, differing only by orthogonal value properties (`PriorityClass`, `TrustMode`, `WorkspaceKind`, `HarnessKind`).

| Layer | Stage 1 — Full T3 Replacement (Waves 3–4, `#147`, `#148`, `#113`) | Stage 2 — Durable Native Harness & Open Models (`#149`, `#150`) | Stage 3 — Suspendable Work, Collaboration & PQ Relay (`#151`, `#152`, `#153`) | Stage 4 — Scale, Orbs & Enterprise Cloud (`#154`, `#108`, `#98`) |
| --- | --- | --- | --- | --- |
| **Domain & Store** | `Project → Workspace → Thread → Turn`, atomic `EventSink`, `context_edits`, `command_receipts`, persisted `(harness_id, native_session_id)`, digest-keyed trust grants, 13-state triage, planned `"Saved for later"` shelf (`#147`) | Durable `replay: "safe" \| "unsafe"` (default `"unsafe"`), `restartLimit = 5`, `"outcome uncertain"` state, task `memo`, `fork: "asOf"` docs (`#149`), cache usage accounting | Suspendable parked tasks + buffered signals, foreground/background task tree, separate bot/attempt/lease lifetimes, desired-vs-observed metadata (`#151`), anchored review drafts (`#152`) | Persist `PriorityClass` (`Craft > Chore`), conditional per-key SQLite group commit (`#154`), Team Spaces, `CallerContext` RBAC, scoped replay cursors, SIEM audit |
| **WorkspaceRuntime** | `LocalDir`, `GitWorktree`, hidden checkpoint refs, `--diff-merges=remerge` turn diffs, commit/PR, fork/revert | Optional `Restack` & `session.import` (attach-by-CLI-ID) wired in Wave 4 | Isolated shared browser takeover (fresh per-workspace profile, default-deny egress, `Pause` quarantine) (`#153`); progressive patch loading (`#152`); cloud/Orb/Gantry architecture open | Remote `WorkspaceRuntime`, `ContainerSandbox`, `CloudOrb` (see *Context Boundaries and Surface Policy*) |
| **Harness** | `MockHarness` + stock BYO (`claude`, `codex`, `pi`, `acp`: `opencode`, `agy`, `copilot`) + custom ACP descriptors (open-weight models via Pi/OpenCode/ACP); `native/` quarantined out of defaults | Pure-Rust native harness with open-weight models, BYO keys + OpenRouter (fail-closed ZDR), background compaction, live `/handoff`, lazy Code Mode discovery (`#150`) | Bounded `replies`-by-default agent-to-agent inboxes (`#151`), lean named persistent bots + schedules, optional strict-CSP HTML widgets (`#153`); no unconfirmed JS plugins | Role routing (empirical classifier `#98`), clean-room `oap bench`, checked cross-family automation |
| **Transport & Clients** | Axum HTTP/WS (`HttpOnly` cookie auth, `?token=` rejected `401`, scoped fan-out), embedded `web/` + shell-only PWA, Tauri 2 desktop & mobile (`apps/desktop`), Tailscale/LAN, planned `oap paths --json` (`#148`) | `Cmd+K` `session.find`, `session.read`, `guidance.inspect` (Wave 4); bounded agent history `search`/`read` (`#150`); `oap-tui` frozen | In-process `oap-pair` PQ QUIC (`X25519MLKEM768`, Rules 1 & 2, GET-safe invites) + native APNs/FCM push (`#153`) | Outbound-only zero-port `oap worker` fleets, enterprise governance (`#108`; VM/isolation topology undecided) |

Because every Phase 2 and Phase 3 capability implements existing Phase 1 traits (`WorkspaceRuntime`, `Harness`, `HarnessSession`, `EventSink`, `DomainEvent`) and flows over the single `PROTOCOL.md` WebSocket/QUIC contract, later phases add depth without schema rewrites or duplicate state models.

### Context Boundaries and Surface Policy

- **Naming and concept clarity:** OAP means the platform, daemon, CLI, and cockpit (never an individual agent). Use one name per concept (`Project`, `Workspace`, `Thread`, `Turn`, `Harness`) with zero legacy route aliases. See [VISION.md](VISION.md).
- **Handoffs and Passdown:** OAP owns live session-compaction and `/handoff` prompts for session-to-session and cross-provider transfers. OAP consumes **Passdown** for durable, code-pinned repository lessons and maps.
- **Stage 3 and Stage 4 cloud-agent and Orb VM architecture:** The cloud-agent and Orb VM execution design, including VM/isolation topology and whether or how it integrates with **Gantry**, is explicitly open and undecided. Do not commit to `oap.runner.v2` or build a second hypervisor yet.
- **CLI-first surfaces and inspectable state:** Surfaces stay CLI-first (`--json`, bounded output, clear exit codes, and MCP strictly optional). Persist inspectable files and receipts (diffs, hidden-ref checkpoints, command receipts, scrubbed transcripts, and audit logs) rather than elaborate model scaffolding.

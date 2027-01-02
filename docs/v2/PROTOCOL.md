# OAP v2 Wire Protocol Specification

- **Status:** Normative Phase 1 wire contract
- **Owners:** `crates/oap-protocol` (source of truth, `ts-rs` codegen) → `web/src/generated/protocol.ts`
- **Transport:** HTTP/1.1 + WebSocket over loopback (default `127.0.0.1:47319`), TLS, or in-process `pair-transport` post-quantum QUIC (`X25519MLKEM768`)

This specification defines the exact typed wire contract implemented verbatim by the Rust backend (`crates/oap-protocol`, `crates/oap-server`) and the Solid 2.0 web client (`web/src/generated/protocol.ts`, `web/src/runtime/connection.ts`).

---

## 1. Conventions and Type Mapping

1. **Encoding:** UTF-8 JSON text frames over WebSocket (`GET /ws`) and UTF-8 JSON over HTTP (`GET /api/v1/health`).
2. **Tagging:**
   - `ClientFrame` and `ServerFrame` use internally tagged enums with `"type"` in `snake_case`: `#[serde(tag = "type", rename_all = "snake_case")]`.
   - `DomainEvent` uses an internally tagged enum with `"kind"` in dot-namespaced `snake_case` (for example, `"approval.resolved"`, `"turn.queue_updated"`): `#[serde(tag = "kind")]` with explicit `#[serde(rename = "...")]` on each variant.
   - All value enums (`TrustMode`, `WorkspaceKind`, `ThreadStatus`, `ThreadSection`, `ActivityVerbosity`, `DeliveryMode`, `InteractionMode`, `HarnessKind`, `ApprovalKind`, `ApprovalStatus`, `ApprovalDecision`, `DiffScope`, `CommandOutputStream`, `RpcErrorCode`) use `#[serde(rename_all = "snake_case")]`.
3. **Optional fields:** Optional wire fields use `#[serde(default, skip_serializing_if = "Option::is_none")]` and `#[ts(optional)]`, generating `field?: T` in TypeScript. Missing and `null` are both accepted on input for optional fields; serialized server responses omit `None` fields.
4. **64-bit integer rule (`ts-rs` safety):** All monotonic sequence numbers (`seq`, `latest_seq`, `last_seq`, `after_seq`, `before_seq`, `oldest_seq`, `newest_seq`, `scrollback_seq`) and epoch timestamps in milliseconds (`ts_ms`, `server_time_ms`, `created_at_ms`, `updated_at_ms`, `snoozed_until_ms`, `last_visited_at_ms`, `started_at_ms`, `completed_at_ms`, `resolved_at_ms`, `captured_at_ms`, `occurred_at_ms`, `committed_at_ms`, `opened_at_ms`, `duration_ms`) are Rust `u64` values strictly within IEEE-754 safe integer bounds (`< 2^53`). In `crates/oap-protocol`, every wire `u64` field MUST carry `#[ts(type = "number")]` so `ts-rs` generates TypeScript `number` (matching `JSON.parse`) rather than `bigint`.
5. **Refinement IDs:** `ProjectId`, `WorkspaceId`, `ThreadId`, `TurnId`, `ApprovalId`, `CommandId`, and `PtyId` serialize transparently as non-empty ASCII strings (`^[A-Za-z0-9_-]{1,64}$`). Recommended prefixes are `proj_`, `ws_`, `thr_`, `trn_`, `apr_`, `cmd_`, `pty_`, and `log_` for `event_log_id`.
6. **Value-free errors:** Wire error messages (`rpc_error.message`) and `security.*` events MUST NEVER echo raw credentials, bearer tokens, canary strings, or secret values.

---

## 2. HTTP Endpoints

### 2.1 `GET /api/v1/health`

Unauthenticated liveness and log-epoch endpoint (safe for local probes and Tauri sidecar readiness checks; returns no secrets, paths, or session content).

**Response (`200 OK`, `application/json`):**

```json
{
  "status": "ok",
  "version": "2.0.0-alpha.1",
  "event_log_id": "log_01JFAKE0000000000000000000",
  "latest_seq": 42
}
```

| Field | Type | Description |
| --- | --- | --- |
| `status` | `"ok"` \| `"degraded"` | Server readiness state. |
| `version` | `string` | Semver build string of `oap-server`. |
| `event_log_id` | `string` | Immutable identifier of the active SQLite event log epoch. |
| `latest_seq` | `number` (`u64`) | Highest committed monotonic event sequence number (`0` when empty). |

### 2.2 `GET /ws`

Upgrades to a bidirectional JSON WebSocket carrying `ClientFrame` (client → server) and `ServerFrame` (server → client).

- **Authentication & anti-CSWSH checks:**
  - Loopback binds (default `127.0.0.1:47319`, or `::1`): optional bearer token unless `--token` / configured auth is enabled (the Tauri desktop shell always supplies an ephemeral per-launch bearer token). All loopback HTTP requests validate the `Host` header against loopback addresses, and `GET /ws` validates `Origin` against allowed loopback / Tauri origins (rejecting cross-origin browser pages with HTTP `403 Forbidden`; see [SECURITY.md](SECURITY.md)).
  - Non-loopback binds: **authentication is mandatory**; server refuses to bind non-loopback without configured auth, and `GET /ws` rejects unauthenticated upgrades with HTTP `401 Unauthorized`.
  - Accepted credential transport:
    1. `Authorization: Bearer <token>` HTTP upgrade header (preferred for native/CLI/desktop clients).
    2. `oap_session` cookie (`HttpOnly; SameSite=Strict`, adding `Secure` on HTTPS), issued by exchanging a bearer token at `POST /api/v1/auth/exchange` (with `GET /api/v1/auth/status` and `POST /api/v1/auth/logout` alongside it).
  - Query-string rejection: `GET /ws?token=<token>` is **unconditionally rejected with HTTP `401 Unauthorized`**, even when server auth is unset, so credentials never appear in URLs or logs (see [SECURITY.md](SECURITY.md) Section 3.2).
  - Over in-process `pair-transport` QUIC streams (`oap-pair`), the peer's authenticated Ed25519 `EndpointId` and active `PeerGrant` scope (`oap_viewer` | `oap_operator` | `oap_worker`) authorize the stream directly; `oap_viewer` sessions are restricted to read-only RPCs and `subscribe`/`unsubscribe`/`ping`.
- **Handshake invariant:** Immediately after accepting the WebSocket upgrade, the server MUST send a `ServerFrame::connected` frame before any `snapshot`, `event`, or `rpc_result`. Clients MUST NOT mark the transport live until `connected` arrives.
- **Heartbeat:** Clients send `ping` frames and enforce a `45_000 ms` stall watchdog reset on **any** incoming frame. The server responds immediately with `pong` and emits server-initiated WebSocket Ping control frames every `15_000 ms`.
- **Frame size limit:** Inbound `ClientFrame` payloads are capped at `1 MiB` (`1_048_576` bytes); oversized frames close the connection with WebSocket close code `1009` (`Message Too Big`).

---

## 3. Shared Domain Value Types

```ts
export type ProjectId = string;
export type WorkspaceId = string;
export type ThreadId = string;
export type TurnId = string;
export type ApprovalId = string;
export type CommandId = string;
export type PtyId = string;

export type TrustMode = "native_local" | "vault_sandbox";

export type WorkspaceKind =
  | "local_dir"
  | "git_worktree"
  | "container_sandbox"
  | "cloud_orb";

export type HarnessKind =
  | "mock"
  | "claude"
  | "codex"
  | "pi"
  | "acp"
  | "native";

export interface HarnessCapabilities {
  supports_steer: boolean;
  supports_plan_mode: boolean;
}

export type ThreadStatus =
  | "approval"
  | "input"
  | "action"
  | "request"
  | "connecting"
  | "reconnecting"
  | "offline"
  | "waiting"
  | "preparing"
  | "working"
  | "failed"
  | "limited"
  | "ready";

export type ThreadSection =
  | "pinned"
  | "active"
  | "working"
  | "snoozed"
  | "settled"
  | "archived";

export type ActivityVerbosity =
  | "all"
  | "hide_successful"
  | "hide_all"
  | "zen";

export type DeliveryMode = "steer" | "queue";

export type InteractionMode = "build" | "plan";

export type ApprovalKind =
  | "command"
  | "file_edit"
  | "permission"
  | "hook"
  | "mcp_tool"
  | "user_input";

export type ApprovalStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "expired"
  | "cancelled";

export type ApprovalDecision = "allow_once" | "allow_always" | "reject";

export type CommandOutputStream = "stdout" | "stderr";

export type DiffScope = "turn" | "uncommitted" | "branch";

export type RpcErrorCode =
  | "invalid_frame"
  | "invalid_params"
  | "unauthorized"
  | "forbidden"
  | "not_found"
  | "conflict"
  | "approval_pending"
  | "harness_unavailable"
  | "trust_boundary_violation"
  | "rate_limited"
  | "internal_error";
```

### 3.1 Materialized Projection Entities

```ts
export interface Project {
  id: ProjectId;
  name: string;
  root_path: string;
  default_branch?: string;
  default_trust_mode: TrustMode;
  default_harness: HarnessKind;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface Workspace {
  id: WorkspaceId;
  project_id: ProjectId;
  name: string;
  kind: WorkspaceKind;
  trust_mode: TrustMode;
  path: string;
  branch?: string;
  base_ref?: string;
  archived: boolean;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface QueuedTurn {
  queue_item_id: string;
  prompt: string;
  delivery_mode: DeliveryMode;
  interaction_mode?: InteractionMode;
  harness?: HarnessKind;
  harness_id?: string;
  model?: string;
  clear_model?: boolean;
  state: "starting" | "steering" | "queued" | "stranded";
  created_at_ms: number;
}

export interface Thread {
  id: ThreadId;
  project_id: ProjectId;
  workspace_id: WorkspaceId;
  parent_thread_id?: ThreadId;
  group_id?: string;
  title: string;
  harness: HarnessKind;
  model?: string;
  trust_mode: TrustMode;
  status: ThreadStatus;
  section: ThreadSection;
  interaction_mode: InteractionMode;
  activity_verbosity: ActivityVerbosity;
  pinned: boolean;
  settled: boolean;
  archived: boolean;
  snoozed: boolean;
  snoozed_until_ms?: number;
  woke: boolean;
  has_pending_approval: boolean;
  has_unseen_completion: boolean;
  has_unseen_failure: boolean;
  latest_turn_quiet: boolean;
  latest_turn_id?: TurnId;
  turn_count: number;
  queue: QueuedTurn[];
  last_visited_at_ms?: number;
  last_completed_at_ms?: number;
  last_failure_at_ms?: number;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface ApprovalRequest {
  id: ApprovalId;
  thread_id: ThreadId;
  turn_id?: TurnId;
  kind: ApprovalKind;
  status: ApprovalStatus;
  title: string;
  summary: string;
  arguments_redacted?: string;
  patch_preview?: string;
  proposed_always_patterns?: string[];
  decision?: ApprovalDecision;
  feedback?: string;
  created_at_ms: number;
  resolved_at_ms?: number;
}

export interface DiffHunkSummary {
  header: string;
  old_start: number;
  old_lines: number;
  new_start: number;
  new_lines: number;
}

export interface DiffFile {
  path: string;
  old_path?: string;
  status: "added" | "modified" | "deleted" | "renamed" | "binary";
  insertions: number;
  deletions: number;
  patch?: string;
  hunks: DiffHunkSummary[];
}

export interface SequencedEvent {
  seq: number;
  event_log_id: string;
  event: DomainEvent;
}
```

### 3.2 `ThreadStatus` Precedence, Seen-Failure Settling, and Section Placement

Both `crates/oap-domain` and `web/src/runtime/store.ts` enforce identical deterministic derivation rules:

1. **13-state `ThreadStatus` precedence (highest to lowest):**
   1. `approval` (thread or child subagent has pending approval)
   2. `input` (structured user question pending)
   3. `action` (waiting solely on external user action)
   4. `request` (remote peer/guest request pending)
   5. `connecting` → `reconnecting` → `offline` (connection state overlay)
   6. `waiting` (blocked on child subagent, wait handle, or post-turn checkpoint finalization)
   7. `preparing` (workspace/worktree or harness startup in progress)
   8. `working` (provider turn actively executing)
   9. `failed` (latest turn failed)
   10. `limited` (provider quota or rate limit reached)
   11. `ready` (idle)
2. **Seen-failure attention separation:** Visiting a failed thread sets `has_unseen_failure = false` (attention state) without overwriting `status: "failed"` (execution outcome). Seen failures leave the `Needs Attention` strip and switch from loud danger styling to a muted `Failed` badge while keeping `status === "failed"`.
3. **Visual receding (`shouldRecedeThreadListRow`):** A thread row recedes in contrast when it is NOT selected, NOT unread (`!has_unseen_completion && !has_unseen_failure`), NOT `woke`, and its resolved row status is one of `preparing`, `working`, `waiting`, `ready`, seen `failed`, or `approval`. Unseen failures (`has_unseen_failure === true`) remain high contrast, and pending approvals remain prominently surfaced in the top `Needs Attention` strip until resolved.
4. **Section precedence (`ThreadSection`):** `archived` → `snoozed` → `settled` → `pinned` → `working` (only when `workingShelfEnabled && group_id == null && status ∈ {preparing, working, waiting}`) → `active`.

---

## 4. WebSocket Wire Frames

### 4.1 `ClientFrame` (Client → Server)

Tagged with `"type"` in `snake_case`.

```ts
export type ClientFrame =
  | {
      type: "rpc";
      id: string;
      method: RpcMethod;
      params: unknown;
    }
  | {
      type: "subscribe";
      last_seq?: number;
      event_log_id?: string;
      thread_id?: ThreadId;
    }
  | {
      type: "unsubscribe";
      thread_id?: ThreadId;
    }
  | {
      type: "pty_input";
      pty_id: PtyId;
      data: string;
    }
  | {
      type: "pty_resize";
      pty_id: PtyId;
      cols: number;
      rows: number;
    }
  | {
      type: "ping";
      ts_ms: number;
    };
```

- `rpc.id`: Client-unique correlation ID (e.g. `"req-1"` or UUID). Echoed in `rpc_result.id` or `rpc_error.id`. Distinct from `command_id` (which is the durable server-side idempotency key inside mutating RPC `params`).
- `subscribe`:
  - Omitting `thread_id` subscribes to the global shell stream (projects, workspaces, threads, approvals, and thread-level status events).
  - Specifying `thread_id` subscribes to detailed streaming events (`turn.delta`, `tool.*`, `command_output`) for that thread in addition to shell updates.
- `unsubscribe`:
  - Specifying `thread_id` detaches live `command_output` and detail streaming for that thread.
  - Omitting `thread_id` detaches all subscriptions on this socket.
- `pty_input.data`: UTF-8 terminal input bytes encoded as a string (raw keystrokes / ANSI escape sequences).
- `pty_resize`: `cols` and `rows` MUST be integers in `1..=1000`.

### 4.2 `ServerFrame` (Server → Client)

Tagged with `"type"` in `snake_case`.

```ts
export type ServerFrame =
  | {
      type: "connected";
      version: string;
      event_log_id: string;
      latest_seq: number;
      server_time_ms: number;
    }
  | {
      type: "rpc_result";
      id: string;
      result: unknown;
    }
  | {
      type: "rpc_error";
      id: string;
      code: RpcErrorCode;
      message: string;
    }
  | {
      type: "snapshot";
      event_log_id: string;
      latest_seq: number;
      projects: Project[];
      workspaces: Workspace[];
      threads: Thread[];
      approvals: ApprovalRequest[];
    }
  | {
      type: "event";
      seq: number;
      event_log_id: string;
      event: DomainEvent;
    }
  | {
      type: "pty_output";
      pty_id: PtyId;
      seq: number;
      data: string;
      closed?: boolean;
      exit_code?: number;
    }
  | {
      type: "pty_error";
      pty_id: PtyId;
      code: RpcErrorCode;
      message: string;
    }
  | {
      type: "command_output";
      thread_id: ThreadId;
      turn_id: TurnId;
      stream: CommandOutputStream;
      data: string;
    }
  | {
      type: "pong";
      ts_ms: number;
    };
```

**Ephemeral vs. durable frames:**
- `event` frames are strictly durable, assigned a monotonic `seq` inside `oap-store`'s `BEGIN IMMEDIATE` transaction, and eligible for `(seq, event_log_id)` replay.
- `command_output` frames stream live stdout/stderr from `oap-pty`'s `CommandOutputHub` directly to clients subscribed to `thread_id`. They **bypass durable SQLite**, consume **no `seq`**, and never bloat replay logs.
- `pty_output` frames stream interactive terminal bytes from `oap-pty` and never touch SQLite. Each chunk carries a strictly monotonic per-PTY `seq`; clients pair it with `scrollback_seq` from `pty.open` / `pty.attach` and drop live `pty_output` chunks with `seq <= scrollback_seq` to avoid duplicate output on attach/reconnect.
- `pty_error` frames surface explicit ephemeral PTY errors (such as input writer backpressure `code: "rate_limited"` when the bounded PTY input queue is full) without terminating the WebSocket connection.

---

## 5. `DomainEvent` Catalog

Tagged with `"kind"` using dot-namespaced `snake_case`.

```ts
export type DomainEvent =
  | {
      kind: "project.registered";
      project: Project;
    }
  | {
      kind: "workspace.created";
      workspace: Workspace;
    }
  | {
      kind: "workspace.updated";
      workspace: Workspace;
    }
  | {
      kind: "thread.created";
      thread: Thread;
    }
  | {
      kind: "thread.updated";
      thread: Thread;
    }
  | {
      kind: "turn.started";
      thread_id: ThreadId;
      turn_id: TurnId;
      prompt: string;
      delivery_mode: DeliveryMode;
      interaction_mode: InteractionMode;
      harness: HarnessKind;
      model?: string;
      started_at_ms: number;
    }
  | {
      kind: "turn.delta";
      thread_id: ThreadId;
      turn_id: TurnId;
      item_id: string;
      channel: "text" | "reasoning";
      delta: string;
    }
  | {
      kind: "turn.message";
      thread_id: ThreadId;
      turn_id: TurnId;
      item_id: string;
      role: "user" | "assistant" | "system";
      content: string;
      created_at_ms: number;
    }
  | {
      kind: "tool.started";
      thread_id: ThreadId;
      turn_id: TurnId;
      item_id: string;
      tool_name: string;
      summary: string;
      arguments_redacted?: string;
      started_at_ms: number;
    }
  | {
      kind: "tool.completed";
      thread_id: ThreadId;
      turn_id: TurnId;
      item_id: string;
      tool_name: string;
      status: "succeeded" | "failed" | "blocked";
      summary: string;
      output_preview?: string;
      duration_ms: number;
      completed_at_ms: number;
    }
  | {
      kind: "turn.queued";
      thread_id: ThreadId;
      queue_item_id: string;
      prompt: string;
      delivery_mode: DeliveryMode;
      position: number;
      created_at_ms: number;
    }
  | {
      kind: "turn.queue_updated";
      thread_id: ThreadId;
      queue: QueuedTurn[];
    }
  | {
      kind: "turn.completed";
      thread_id: ThreadId;
      turn_id: TurnId;
      status: "succeeded" | "failed" | "interrupted" | "blocked" | "limited";
      summary?: string;
      error_code?: RpcErrorCode;
      quiet: boolean;
      duration_ms: number;
      completed_at_ms: number;
    }
  | {
      kind: "approval.requested";
      approval: ApprovalRequest;
    }
  | {
      kind: "approval.resolved";
      approval_id: ApprovalId;
      thread_id: ThreadId;
      turn_id?: TurnId;
      decision: ApprovalDecision;
      feedback?: string;
      resolved_by?: string;
      resolved_at_ms: number;
    }
  | {
      kind: "checkpoint.captured";
      thread_id: ThreadId;
      turn_id: TurnId;
      git_ref: string;
      diff_sha256: string;
      files_changed: number;
      insertions: number;
      deletions: number;
      excluded_base_drift_files: string[];
      skipped_non_git?: boolean;
      captured_at_ms: number;
    }
  | {
      kind: "checkpoint.failed";
      thread_id: ThreadId;
      turn_id: TurnId;
      error_code: RpcErrorCode;
      message: string;
      failed_at_ms: number;
    }
  | {
      kind: "context_edit.appended";
      thread_id: ThreadId;
      edit_id: string;
      target_item_id: string;
      op: "omit" | "replace";
      replacement_text?: string;
      created_at_ms: number;
    }
  | {
      kind: "security.redacted";
      thread_id: ThreadId;
      turn_id?: TurnId;
      reason_code: string;
      detail_summary: string;
      occurred_at_ms: number;
    }
  | {
      kind: "security.blocked";
      thread_id: ThreadId;
      turn_id?: TurnId;
      reason_code: string;
      detail_summary: string;
      occurred_at_ms: number;
    }
  | {
      kind: "git.committed";
      thread_id?: ThreadId;
      workspace_id: WorkspaceId;
      commit_sha: string;
      branch: string;
      summary: string;
      committed_at_ms: number;
    }
  | {
      kind: "git.pr_opened";
      thread_id?: ThreadId;
      workspace_id: WorkspaceId;
      pr_number: number;
      pr_url: string;
      branch: string;
      base_branch: string;
      opened_at_ms: number;
    };
```

### 5.1 Cross-Client Approval Dismissal (`approval.resolved`)

When any client resolves an approval via `approval.resolve`, the server atomically updates the `approvals` and `threads` projections and broadcasts a `DomainEvent` with `kind: "approval.resolved"` (mirroring Codex `serverRequest/resolved` semantics). Every connected desktop, web, mobile PWA, and CLI client MUST immediately dismiss the approval card for `approval_id` and recompute the thread's `ThreadStatus` and `Needs Attention` count upon receiving `approval.resolved`.

---

## 6. Phase 1 RPC Method Catalog (24 Methods)

```ts
export type RpcMethod =
  | "system.health"
  | "project.register"
  | "project.list"
  | "workspace.create"
  | "thread.create"
  | "thread.list"
  | "thread.get"
  | "thread.send"
  | "thread.steer"
  | "thread.queue"
  | "thread.interrupt"
  | "thread.set_triage"
  | "thread.retry_checkpoint"
  | "thread.fork"
  | "thread.revert"
  | "thread.export"
  | "approval.resolve"
  | "pty.open"
  | "pty.close"
  | "pty.attach"
  | "pty.list"
  | "diff.get"
  | "git.commit"
  | "git.open_pr";
```

### 6.1 Idempotency Contract (`command_id`)

All mutating RPCs (**16** in the Phase 1 catalog above; **20** across the full Phase 1 + Phase 2 catalog in `crates/oap-protocol/src/rpc.rs`) require a client-generated `command_id: CommandId`:

- On first execution, `oap-store` commits the `command_receipts` row (`command_id`, `method`, `payload_sha256`, `response_json`, `committed_at_ms`), decided `events`, materialized projections, and `outbox_effects` inside a single `BEGIN IMMEDIATE` transaction.
- If the same `command_id` arrives again with the same `method` and `payload_sha256`, the server returns the stored `response_json` directly with **zero duplicate events and zero duplicate outbox effects**.
- If the same `command_id` is reused with a different `method` or `payload_sha256`, the server returns `rpc_error` with `code: "conflict"`.
- PTY mutations (`pty.open`, `pty.close`) enforce identical `command_id` deduplication durably in SQLite `command_receipts` alongside persisted `pty_sessions` metadata (while live terminal byte streams remain ephemeral in memory). Replaying a completed `pty.open` returns live scrollback/subscription while the PTY is still in memory, or persisted closed metadata (`closed: true`, `scrollback: ""`, `scrollback_seq: 0`, known `exit_code`) after daemon restart or closed-history eviction without spawning a duplicate PTY.

### 6.2 Method Definitions

#### 1. `system.health` (Read-only)
- **Params:** `{}`
- **Result:**
  ```ts
  export interface SystemHealthResult {
    status: "ok" | "degraded";
    version: string;
    event_log_id: string;
    latest_seq: number;
    server_time_ms: number;
  }
  ```

#### 2. `project.register` (Mutating)
Registers a local repository/folder and automatically ensures its default `local_dir` workspace exists.
- **Params:**
  ```ts
  export interface ProjectRegisterParams {
    command_id: CommandId;
    root_path: string;
    name?: string;
    default_trust_mode?: TrustMode;
    default_harness?: HarnessKind;
  }
  ```
- **Result:**
  ```ts
  export interface ProjectRegisterResult {
    project: Project;
    default_workspace: Workspace;
    already_registered: boolean;
  }
  ```

#### 3. `project.list` (Read-only)
- **Params:** `{}`
- **Result:**
  ```ts
  export interface ProjectListResult {
    projects: Project[];
    workspaces: Workspace[];
  }
  ```

#### 4. `workspace.create` (Mutating)
Creates a new workspace (`local_dir` or `git_worktree` in Phase 1; `container_sandbox` and `cloud_orb` extension variants in Phase 3).
- **Params:**
  ```ts
  export interface WorkspaceCreateParams {
    command_id: CommandId;
    project_id: ProjectId;
    kind: WorkspaceKind;
    name?: string;
    branch?: string;
    base_ref?: string;
    trust_mode?: TrustMode;
  }
  ```
- **Result:**
  ```ts
  export interface WorkspaceCreateResult {
    workspace: Workspace;
  }
  ```

#### 5. `thread.create` (Mutating)
Creates a thread inside a workspace, optionally starting its first turn atomically.
- **Params:**
  ```ts
  export interface ThreadCreateParams {
    command_id: CommandId;
    workspace_id: WorkspaceId;
    title?: string;
    harness?: HarnessKind;
    model?: string;
    interaction_mode?: InteractionMode;
    activity_verbosity?: ActivityVerbosity;
    parent_thread_id?: ThreadId;
    group_id?: string;
    initial_prompt?: string;
  }
  ```
- **Result:**
  ```ts
  export interface ThreadCreateResult {
    thread: Thread;
    turn_id?: TurnId;
  }
  ```

#### 6. `thread.list` (Read-only)
- **Params:**
  ```ts
  export interface ThreadListParams {
    project_id?: ProjectId;
    workspace_id?: WorkspaceId;
    include_archived?: boolean;
    limit?: number;
  }
  ```
- **Result:**
  ```ts
  export interface ThreadListResult {
    event_log_id: string;
    latest_seq: number;
    threads: Thread[];
  }
  ```

#### 7. `thread.get` (Read-only)
Loads a thread's projection, pending approvals, and a bounded page of sequenced events without subscribing the socket. Events are always returned in ascending `seq` order. When both `after_seq` and `before_seq` are omitted (or when `tail: true`), the server returns the newest tail page (`ORDER BY seq DESC LIMIT N`, reversed to ascending `seq` order); pass `before_seq: oldest_seq` to paginate backward through older history, or `after_seq` (or `tail: false`) to paginate forward.
- **Params:**
  ```ts
  export interface ThreadGetParams {
    thread_id: ThreadId;
    after_seq?: number;
    before_seq?: number;
    tail?: boolean;
    limit?: number;
  }
  ```
- **Result:**
  ```ts
  export interface ThreadGetResult {
    event_log_id: string;
    latest_seq: number;
    thread: Thread;
    workspace: Workspace;
    project: Project;
    approvals: ApprovalRequest[];
    events: SequencedEvent[];
    oldest_seq?: number;
    newest_seq?: number;
    has_more: boolean;
  }
  ```

#### 8. `thread.send` (Mutating)
Submits a user prompt to a thread. If idle, starts a new turn; if active, steers or queues according to `delivery_mode` (default `"steer"`). If a blocking approval is pending on the thread, fails closed with `rpc_error` `code: "approval_pending"` so the UI displays `approvalRedirectNotice` rather than colliding.
- **Capability enforcement:** Selecting `interaction_mode: "plan"` on a harness with `supports_plan_mode: false` (`codex`, `pi`, `acp`), or submitting `delivery_mode: "steer"` while a turn is active on a harness with `supports_steer: false` (`claude`), fails closed with `rpc_error` `code: "invalid_params"` (instructing the caller to use `"queue"` when mid-turn steering is unsupported).
- **Validation note (`review_comment_ids`):** Reserved for Phase 2 durable diff review comments. In Phase 1, any non-empty `review_comment_ids` array MUST fail closed with `rpc_error` `code: "invalid_params"` until durable comment storage lands (never silently accepted or dropped).
- **Validation note (`clear_model`):** `clear_model: true` clears any persisted thread model override so the CLI default applies, and starts a fresh native session if a pinned model had an active native session. Passing both `clear_model: true` and a non-empty `model` fails closed with `rpc_error` `code: "invalid_params"`.
- **Params:**
  ```ts
  export interface ThreadSendParams {
    command_id: CommandId;
    thread_id: ThreadId;
    prompt: string;
    delivery_mode?: DeliveryMode;
    interaction_mode?: InteractionMode;
    harness?: HarnessKind;
    harness_id?: string;
    model?: string;
    clear_model?: boolean;
    review_comment_ids?: string[];
  }
  ```
- **Result:**
  ```ts
  export interface ThreadSendResult {
    thread_id: ThreadId;
    turn_id?: TurnId;
    queue_item_id?: string;
    disposition: "started" | "steered" | "queued";
  }
  ```

#### 9. `thread.steer` (Mutating)
Injects an immediate mid-turn steering instruction (or promotes an existing queued chip via `queue_item_id`).
- **Params:**
  ```ts
  export interface ThreadSteerParams {
    command_id: CommandId;
    thread_id: ThreadId;
    prompt: string;
    queue_item_id?: string;
  }
  ```
- **Result:**
  ```ts
  export interface ThreadSteerResult {
    thread_id: ThreadId;
    accepted: boolean;
    promoted_queue_item_id?: string;
  }
  ```

#### 10. `thread.queue` (Mutating)
Manages the thread's pending follow-up queue (enqueue, edit text, remove chip, or reorder).
- **Params:**
  ```ts
  export interface ThreadQueueParams {
    command_id: CommandId;
    thread_id: ThreadId;
    op: "enqueue" | "edit" | "remove" | "reorder";
    prompt?: string;
    queue_item_id?: string;
    target_index?: number;
  }
  ```
- **Result:**
  ```ts
  export interface ThreadQueueResult {
    thread_id: ThreadId;
    queue: QueuedTurn[];
  }
  ```

#### 11. `thread.interrupt` (Mutating)
Requests immediate cancellation of the active turn (`Esc Esc` in UI). Dispatched to the dedicated high-priority `cancel/interrupt` effect lane so a stalled provider turn cannot head-of-line block cancellation.
- **Params:**
  ```ts
  export interface ThreadInterruptParams {
    command_id: CommandId;
    thread_id: ThreadId;
    reason?: string;
  }
  ```
- **Result:**
  ```ts
  export interface ThreadInterruptResult {
    thread_id: ThreadId;
    interrupted_turn_id?: TurnId;
    accepted: boolean;
  }
  ```

#### 12. `thread.set_triage` (Mutating)
Updates thread triage, snooze, visit state, title, `interaction_mode` (`build`/`plan`), or `activity_verbosity`. Setting `snoozed: false` clears `snoozed_until_ms`. Setting `mark_visited: true` updates `last_visited_at_ms` to server time, clearing `has_unseen_completion` and `has_unseen_failure` without erasing a `failed` execution status. Setting `interaction_mode: "plan"` fails closed with `invalid_params` if the thread's harness does not support plan mode.
- **Params:**
  ```ts
  export interface ThreadSetTriageParams {
    command_id: CommandId;
    thread_id: ThreadId;
    pinned?: boolean;
    settled?: boolean;
    archived?: boolean;
    snoozed?: boolean;
    snoozed_until_ms?: number;
    mark_visited?: boolean;
    interaction_mode?: InteractionMode;
    activity_verbosity?: ActivityVerbosity;
    title?: string;
  }
  ```
- **Result:**
  ```ts
  export interface ThreadSetTriageResult {
    thread: Thread;
  }
  ```

#### 13. `thread.retry_checkpoint` (Mutating)
Re-enqueues post-turn checkpoint capture for a turn in `CheckpointFailed` state, clearing `checkpoint_error`, transitioning the turn back to `AwaitingCheckpoint`, updating thread status to `waiting` (or `approval` if an approval is pending), and scheduling `CaptureCheckpoint` on the `checkpoint` outbox lane. Fails closed with `conflict` if the target turn is not in `CheckpointFailed` state.
- **Params:**
  ```ts
  export interface ThreadRetryCheckpointParams {
    command_id: CommandId;
    thread_id: ThreadId;
    turn_id?: TurnId;
  }
  ```
- **Result:**
  ```ts
  export interface ThreadRetryCheckpointResult {
    thread_id: ThreadId;
    turn_id: TurnId;
    thread: Thread;
  }
  ```

#### 14. `approval.resolve` (Mutating)
Resolves a pending approval request and emits `approval.resolved` to dismiss the approval across all connected clients.
- **Params:**
  ```ts
  export interface ApprovalResolveParams {
    command_id: CommandId;
    approval_id: ApprovalId;
    decision: ApprovalDecision;
    feedback?: string;
    rule_patterns?: string[];
  }
  ```
- **Result:**
  ```ts
  export interface ApprovalResolveResult {
    approval: ApprovalRequest;
  }
  ```

#### 15. `pty.open` (Mutating)
Spawns an interactive `portable-pty` session bound to a workspace directory (or replays a durable `command_id` receipt). When the session is active in memory, subscribes this WebSocket to its `pty_output` frames; when replayed after daemon restart or closed-history eviction, returns persisted closed metadata (`closed: true`, `scrollback: ""`, `scrollback_seq: 0`, known `exit_code`) without spawning a duplicate PTY or subscribing to live output.
- **Params:**
  ```ts
  export interface PtyOpenParams {
    command_id: CommandId;
    workspace_id: WorkspaceId;
    thread_id?: ThreadId;
    cols: number;
    rows: number;
    shell?: string;
    attach_thread_id?: ThreadId;
    resume_native_session?: boolean;
  }
  ```
- **Result:**
  ```ts
  export interface PtyOpenResult {
    pty_id: PtyId;
    workspace_id: WorkspaceId;
    thread_id?: ThreadId;
    purpose: "shell" | "agent";
    cols: number;
    rows: number;
    scrollback_seq: number;
    scrollback?: string;
    closed?: boolean;
    exit_code?: number;
  }
  ```

#### 16. `pty.close` (Mutating)
Terminates a running PTY session, drains its output and durable close metadata in SQLite `pty_sessions`, and persists its `command_id` receipt in `command_receipts`.
- **Params:**
  ```ts
  export interface PtyCloseParams {
    command_id: CommandId;
    pty_id: PtyId;
  }
  ```
- **Result:**
  ```ts
  export interface PtyCloseResult {
    pty_id: PtyId;
    closed: boolean;
  }
  ```

#### 17. `pty.attach` (Read-only)
Attaches the current WebSocket connection to an existing PTY session and returns its bounded UTF-8 scrollback buffer snapshot alongside `scrollback_seq` and lifecycle status. When a closed PTY is no longer in memory (after daemon restart or closed-history eviction), falls back to durable SQLite `pty_sessions` metadata (`closed: true`, `scrollback: ""`, `scrollback_seq: 0`, known `exit_code`) instead of `not_found`.
- **Params:**
  ```ts
  export interface PtyAttachParams {
    pty_id: PtyId;
  }
  ```
- **Result:**
  ```ts
  export interface PtyAttachResult {
    pty_id: PtyId;
    workspace_id: WorkspaceId;
    thread_id?: ThreadId;
    purpose: "shell" | "agent";
    scrollback: string;
    scrollback_seq: number;
    closed: boolean;
    exit_code?: number;
  }
  ```

#### 18. `pty.list` (Read-only)
Lists active PTY sessions merged with bounded recent closed PTY metadata from memory and SQLite `pty_sessions`, optionally filtered by `workspace_id`.
- **Params:**
  ```ts
  export interface PtySummary {
    pty_id: PtyId;
    workspace_id: WorkspaceId;
    thread_id?: ThreadId;
    purpose: "shell" | "agent";
    cols: number;
    rows: number;
    closed: boolean;
    exit_code?: number;
  }

  export interface PtyListParams {
    workspace_id?: WorkspaceId;
  }
  ```
- **Result:**
  ```ts
  export interface PtyListResult {
    sessions: PtySummary[];
  }
  ```

#### 19. `diff.get` (Read-only)
Returns host-extracted diff files for a thread. Default `scope` is `"turn"` (excluding upstream merge/pull/rebase drift via `--diff-merges=remerge` and reporting omitted files in `excluded_base_drift_files`).
- **Params:**
  ```ts
  export interface DiffGetParams {
    thread_id: ThreadId;
    scope?: DiffScope;
    turn_id?: TurnId;
    include_patch?: boolean;
  }
  ```
- **Result:**
  ```ts
  export interface DiffGetResult {
    thread_id: ThreadId;
    workspace_id: WorkspaceId;
    scope: DiffScope;
    turn_id?: TurnId;
    base_ref: string;
    head_ref: string;
    diff_sha256: string;
    excluded_base_drift_files: string[];
    files: DiffFile[];
    truncated: boolean;
  }
  ```

#### 20. `git.commit` (Mutating)
Commits changes in the workspace (optionally pushing via host credentials — never passing push tokens into sandboxes).
- **Params:**
  ```ts
  export interface GitCommitParams {
    command_id: CommandId;
    workspace_id: WorkspaceId;
    thread_id?: ThreadId;
    message: string;
    stage_all?: boolean;
    paths?: string[];
    push?: boolean;
  }
  ```
- **Result:**
  ```ts
  export interface GitCommitResult {
    workspace_id: WorkspaceId;
    branch: string;
    commit_sha: string;
    pushed: boolean;
    remote_ref?: string;
  }
  ```

#### 21. `git.open_pr` (Mutating)
Pushes the workspace branch (when `push_first` is true or omitted) and opens a pull request via host-side SCM credentials.
- **Params:**
  ```ts
  export interface GitOpenPrParams {
    command_id: CommandId;
    workspace_id: WorkspaceId;
    thread_id?: ThreadId;
    title: string;
    body: string;
    base_branch?: string;
    draft?: boolean;
    push_first?: boolean;
  }
  ```
- **Result:**
  ```ts
  export interface GitOpenPrResult {
    workspace_id: WorkspaceId;
    branch: string;
    base_branch: string;
    pr_number: number;
    pr_url: string;
    draft: boolean;
  }
  ```

---

## 7. Replay, Gap Recovery, Broadcast Fan-Out, and Reconnect Rules

### 7.1 Dual-Key Replay Cursor `(seq, event_log_id)`

Every durable event carries a pair `(seq, event_log_id)` where `seq` strictly increases (`1, 2, 3, ...`) within a single SQLite database's `event_log_id`. A restored backup or reset database generates a new `event_log_id` even if its sequence numbers overlap an old history.

When a client sends `{ "type": "subscribe", "last_seq": N, "event_log_id": L, "thread_id": T? }`:

| Condition | Server Behavior | Client Behavior |
| --- | --- | --- |
| `last_seq` or `event_log_id` omitted | Emit `snapshot` at `latest_seq`, then stream live `event` frames with `seq > snapshot.latest_seq`. | Replace store state from `snapshot`; commit cursor `(snapshot.latest_seq, snapshot.event_log_id)`. |
| `L !== server.event_log_id` | Emit `snapshot` with server's current `event_log_id` and `latest_seq`. | Discard stale cached projections; replace store from `snapshot`; reset cursor to `(snapshot.latest_seq, snapshot.event_log_id)`. |
| `N > server.latest_seq` | Treat as log mismatch; emit full `snapshot`. | Replace store from `snapshot`; reset cursor. |
| `N < min_retained_seq - 1` or `(latest_seq - N) > 2000` | Retained replay window gap exceeded; emit full `snapshot`. | Replace store from `snapshot`; reset cursor. |
| `L === server.event_log_id` and contiguous within retained window | Replay all events with `seq > N` in ascending order, then transition seamlessly to live fan-out without gaps or duplicates. | Apply each replayed event in order; advance cursor only after each event (or micro-batch) is applied. |

Clients MUST commit cached projections and their `(seq, event_log_id)` cursor together after applying updates; a cancelled fetch or superseded snapshot MUST NEVER advance the cursor past applied state.

### 7.2 Single-Encode Broadcast Fan-Out and Lagging-Client Close

1. **Single serialization:** After `oap-store` commits a `DomainEvent`, `oap-server`'s broadcast hub serializes `ServerFrame::event` to JSON **once** into a shared `Arc<str>` (skipping serialization entirely when zero subscribers are connected).
2. **Independent bounded queues:** Each WebSocket client writer owns a bounded `mpsc` queue (`PER_CLIENT_QUEUE_CAPACITY = 1024` frames). Fan-out pushes `Arc::clone(&encoded)` using non-blocking `try_send`.
3. **Slow-consumer isolation:** If a client's outbound queue is full, the server MUST NOT block the orchestrator, `EventSink`, or other healthy subscribers. Instead, the server drops that lagging client by closing its WebSocket with application close code **`4008`** and reason **`"slow_consumer_lagged"`**.
4. **Client recovery on `4008`:** The client supervisor reconnects cleanly, waits for `connected`, and re-subscribes with its last committed `(seq, event_log_id)` (receiving either contiguous replay or a fresh `snapshot`).

### 7.3 Zero Mutation Auto-Replay Rule

1. **Never auto-replay mutations on reconnect:** The WebSocket connection supervisor MUST NEVER automatically re-send in-flight mutating RPCs (`thread.send`, `thread.steer`, `thread.queue`, `thread.interrupt`, `thread.set_triage`, `thread.retry_checkpoint`, `thread.fork`, `thread.revert`, `approval.resolve`, `project.register`, `workspace.create`, `thread.create`, `pty.open`, `pty.close`, `git.commit`, `git.open_pr`) when a socket drops and reconnects.
2. **Explicit failure & opt-in retry:** Any pending RPC whose transport closes before `rpc_result` or `rpc_error` is received rejects with a local transport-interrupted error. Only an explicit user or caller retry re-submits the mutation, reusing the same `command_id` so `command_receipts` guarantees idempotent at-most-once execution.
3. **Client liveness & foreground resync:**
   - Transport transitions to `"connected"` ONLY after receiving `ServerFrame::connected`.
   - Incoming `event` frames are coalesced into a `10 ms` micro-batch on the client, relying on Solid 2.0's automatic single-microtask batching (and `flush()` only when synchronous observation is required).
   - Any received frame resets the client's `45 s` stall watchdog.
   - On `visibilitychange` (tab foreground) or `online` after `>= 20 s` of silence, the client immediately probes/resyncs without waiting for exponential backoff.

---

## 8. TypeScript Codegen & Drift Check

`crates/oap-protocol` is the single normative Rust definition of every type in Sections 2–6. Exporting and drift-checking runs in CI:

```bash
cargo run -p oap-protocol --bin export-ts -- --out-dir web/src/generated --check
```

Any wire change updates `crates/oap-protocol`, regenerates `web/src/generated/protocol.ts`, and fails CI immediately if `web/` drifts from the Rust contract.

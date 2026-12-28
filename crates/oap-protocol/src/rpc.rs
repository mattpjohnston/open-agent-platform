//! All 24 Phase 1 RPC method definitions, request parameter structs, and response structs.
//!
//! All 16 mutating RPCs require a validated [`CommandId`] for durable server-side idempotency.

use oap_domain::{
    ActivityVerbosity, ApprovalDecision, ApprovalId, ApprovalRequest, CommandId, DeliveryMode,
    DiffFile, DiffScope, EventEnvelope, EventLogId, HarnessKind, InteractionMode, Project,
    ProjectId, PtyId, QueueOp, QueuedTurn, Thread, ThreadId, TrustMode, TurnId, Workspace,
    WorkspaceId, WorkspaceKind,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::frames::HealthStatus;

/// Complete Phase 1 RPC method catalog (24 methods: 8 read-only, 16 mutating).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
pub enum RpcMethod {
    /// Read-only server health and event log epoch.
    #[serde(rename = "system.health")]
    SystemHealth,
    /// Mutating: register a project and its default `local_dir` workspace.
    #[serde(rename = "project.register")]
    ProjectRegister,
    /// Read-only: list all projects and workspaces.
    #[serde(rename = "project.list")]
    ProjectList,
    /// Mutating: create a workspace in a project.
    #[serde(rename = "workspace.create")]
    WorkspaceCreate,
    /// Mutating: create a thread in a workspace.
    #[serde(rename = "thread.create")]
    ThreadCreate,
    /// Read-only: list threads matching optional filters.
    #[serde(rename = "thread.list")]
    ThreadList,
    /// Read-only: fetch a thread projection, approvals, and bounded event page.
    #[serde(rename = "thread.get")]
    ThreadGet,
    /// Mutating: submit a prompt to start, steer, or queue on a thread.
    #[serde(rename = "thread.send")]
    ThreadSend,
    /// Mutating: inject an immediate steer into an active turn.
    #[serde(rename = "thread.steer")]
    ThreadSteer,
    /// Mutating: enqueue, edit, remove, or reorder pending follow-up chips.
    #[serde(rename = "thread.queue")]
    ThreadQueue,
    /// Mutating: request immediate cancellation of an active turn.
    #[serde(rename = "thread.interrupt")]
    ThreadInterrupt,
    /// Mutating: update triage flags, visit state, snooze, title, mode, or verbosity.
    #[serde(rename = "thread.set_triage")]
    ThreadSetTriage,
    /// Mutating: retry post-turn checkpoint capture for a turn in `CheckpointFailed` state.
    #[serde(rename = "thread.retry_checkpoint")]
    ThreadRetryCheckpoint,
    /// Mutating: fork an existing thread into a new child thread (`parent_thread_id`).
    #[serde(rename = "thread.fork")]
    ThreadFork,
    /// Mutating: revert a thread to a target turn (chat-only or restoring checkpoint files).
    #[serde(rename = "thread.revert")]
    ThreadRevert,
    /// Read-only: export a thread transcript as secret-scrubbed Markdown or JSON.
    #[serde(rename = "thread.export")]
    ThreadExport,
    /// Mutating: resolve a pending approval request across all clients.
    #[serde(rename = "approval.resolve")]
    ApprovalResolve,
    /// Mutating: open an interactive workspace PTY session.
    #[serde(rename = "pty.open")]
    PtyOpen,
    /// Mutating: close an interactive PTY session.
    #[serde(rename = "pty.close")]
    PtyClose,
    /// Read-only: attach this WebSocket to an existing PTY and fetch buffered scrollback.
    #[serde(rename = "pty.attach")]
    PtyAttach,
    /// Read-only: list active/recent PTY sessions optionally filtered by workspace.
    #[serde(rename = "pty.list")]
    PtyList,
    /// Read-only: fetch host-extracted diff files for a thread.
    #[serde(rename = "diff.get")]
    DiffGet,
    /// Mutating: commit workspace changes via host Git credentials.
    #[serde(rename = "git.commit")]
    GitCommit,
    /// Mutating: push branch and open a pull request via host SCM credentials.
    #[serde(rename = "git.open_pr")]
    GitOpenPr,
}

impl RpcMethod {
    /// All 24 Phase 1 RPC methods in canonical catalog order.
    pub const ALL: [Self; 24] = [
        Self::SystemHealth,
        Self::ProjectRegister,
        Self::ProjectList,
        Self::WorkspaceCreate,
        Self::ThreadCreate,
        Self::ThreadList,
        Self::ThreadGet,
        Self::ThreadSend,
        Self::ThreadSteer,
        Self::ThreadQueue,
        Self::ThreadInterrupt,
        Self::ThreadSetTriage,
        Self::ThreadRetryCheckpoint,
        Self::ThreadFork,
        Self::ThreadRevert,
        Self::ThreadExport,
        Self::ApprovalResolve,
        Self::PtyOpen,
        Self::PtyClose,
        Self::PtyAttach,
        Self::PtyList,
        Self::DiffGet,
        Self::GitCommit,
        Self::GitOpenPr,
    ];

    /// All 16 mutating RPC methods requiring `command_id` and forbidden from auto-replay.
    pub const MUTATING: [Self; 16] = [
        Self::ProjectRegister,
        Self::WorkspaceCreate,
        Self::ThreadCreate,
        Self::ThreadSend,
        Self::ThreadSteer,
        Self::ThreadQueue,
        Self::ThreadInterrupt,
        Self::ThreadSetTriage,
        Self::ThreadRetryCheckpoint,
        Self::ThreadFork,
        Self::ThreadRevert,
        Self::ApprovalResolve,
        Self::PtyOpen,
        Self::PtyClose,
        Self::GitCommit,
        Self::GitOpenPr,
    ];

    /// Returns the exact dot-namespaced wire method string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemHealth => "system.health",
            Self::ProjectRegister => "project.register",
            Self::ProjectList => "project.list",
            Self::WorkspaceCreate => "workspace.create",
            Self::ThreadCreate => "thread.create",
            Self::ThreadList => "thread.list",
            Self::ThreadGet => "thread.get",
            Self::ThreadSend => "thread.send",
            Self::ThreadSteer => "thread.steer",
            Self::ThreadQueue => "thread.queue",
            Self::ThreadInterrupt => "thread.interrupt",
            Self::ThreadSetTriage => "thread.set_triage",
            Self::ThreadRetryCheckpoint => "thread.retry_checkpoint",
            Self::ThreadFork => "thread.fork",
            Self::ThreadRevert => "thread.revert",
            Self::ThreadExport => "thread.export",
            Self::ApprovalResolve => "approval.resolve",
            Self::PtyOpen => "pty.open",
            Self::PtyClose => "pty.close",
            Self::PtyAttach => "pty.attach",
            Self::PtyList => "pty.list",
            Self::DiffGet => "diff.get",
            Self::GitCommit => "git.commit",
            Self::GitOpenPr => "git.open_pr",
        }
    }

    /// Returns `true` for the 16 mutating RPC methods requiring `command_id`.
    pub const fn is_mutating(self) -> bool {
        !matches!(
            self,
            Self::SystemHealth
                | Self::ProjectList
                | Self::ThreadList
                | Self::ThreadGet
                | Self::ThreadExport
                | Self::PtyAttach
                | Self::PtyList
                | Self::DiffGet
        )
    }
}

/// 1. Params for `system.health`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SystemHealthParams {}

/// 1. Result for `system.health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SystemHealthResult {
    /// Server readiness state.
    pub status: HealthStatus,
    /// Semver build string.
    pub version: String,
    /// Active event log epoch identifier.
    pub event_log_id: EventLogId,
    /// Highest committed monotonic sequence number.
    #[ts(type = "number")]
    pub latest_seq: u64,
    /// Server wall-clock time in Unix milliseconds.
    #[ts(type = "number")]
    pub server_time_ms: u64,
}

/// 2. Params for `project.register` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ProjectRegisterParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Local host directory path.
    pub root_path: String,
    /// Optional project display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub name: Option<String>,
    /// Optional default trust mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub default_trust_mode: Option<TrustMode>,
    /// Optional default harness backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub default_harness: Option<HarnessKind>,
}

/// 2. Result for `project.register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ProjectRegisterResult {
    /// Registered project projection.
    pub project: Project,
    /// Default `local_dir` workspace projection.
    pub default_workspace: Workspace,
    /// Whether this root path had already been registered.
    pub already_registered: bool,
}

/// 3. Params for `project.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ProjectListParams {}

/// 3. Result for `project.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ProjectListResult {
    /// All registered projects.
    pub projects: Vec<Project>,
    /// All workspaces across registered projects.
    pub workspaces: Vec<Workspace>,
}

/// 4. Params for `workspace.create` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct WorkspaceCreateParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Owning project identifier.
    pub project_id: ProjectId,
    /// Workspace runtime kind.
    pub kind: WorkspaceKind,
    /// Optional workspace display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub name: Option<String>,
    /// Optional Git branch name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub branch: Option<String>,
    /// Optional Git base ref.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub base_ref: Option<String>,
    /// Optional explicit trust mode (validated against `kind`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub trust_mode: Option<TrustMode>,
}

/// 4. Result for `workspace.create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct WorkspaceCreateResult {
    /// Created workspace projection.
    pub workspace: Workspace,
}

/// 5. Params for `thread.create` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadCreateParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional thread title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub title: Option<String>,
    /// Optional harness backend override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub harness: Option<HarnessKind>,
    /// Optional model identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub model: Option<String>,
    /// Optional interaction mode (`build` / `plan`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub interaction_mode: Option<InteractionMode>,
    /// Optional activity verbosity filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub activity_verbosity: Option<ActivityVerbosity>,
    /// Optional parent thread identifier for subagents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub parent_thread_id: Option<ThreadId>,
    /// Optional group identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub group_id: Option<String>,
    /// Optional initial prompt to launch immediately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub initial_prompt: Option<String>,
}

/// 5. Result for `thread.create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadCreateResult {
    /// Created thread projection.
    pub thread: Thread,
    /// Started initial turn identifier if `initial_prompt` was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub turn_id: Option<TurnId>,
}

/// 6. Params for `thread.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadListParams {
    /// Optional project filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub project_id: Option<ProjectId>,
    /// Optional workspace filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub workspace_id: Option<WorkspaceId>,
    /// Whether to include archived threads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub include_archived: Option<bool>,
    /// Maximum number of threads returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub limit: Option<u32>,
}

/// 6. Result for `thread.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadListResult {
    /// Active event log epoch identifier.
    pub event_log_id: EventLogId,
    /// Highest committed sequence number.
    #[ts(type = "number")]
    pub latest_seq: u64,
    /// Matching thread projections.
    pub threads: Vec<Thread>,
}

/// 7. Params for `thread.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadGetParams {
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Optional cursor to return events strictly after this sequence number (ascending page).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub after_seq: Option<u64>,
    /// Optional cursor to return older events strictly before this sequence number (backward page).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub before_seq: Option<u64>,
    /// When `true` (or when both `after_seq` and `before_seq` are omitted), fetches the newest
    /// tail page returned in ascending `seq` order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub tail: Option<bool>,
    /// Optional maximum number of events returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub limit: Option<u32>,
}

/// 7. Result for `thread.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadGetResult {
    /// Active event log epoch identifier.
    pub event_log_id: EventLogId,
    /// Highest committed sequence number.
    #[ts(type = "number")]
    pub latest_seq: u64,
    /// Requested thread projection.
    pub thread: Thread,
    /// Owning workspace projection.
    pub workspace: Workspace,
    /// Owning project projection.
    pub project: Project,
    /// Approvals associated with this thread.
    pub approvals: Vec<ApprovalRequest>,
    /// Bounded page of sequenced events (always ordered ascending by `seq`).
    pub events: Vec<EventEnvelope>,
    /// Lowest `seq` present in `events` (pass as `before_seq` to paginate older history).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub oldest_seq: Option<u64>,
    /// Highest `seq` present in `events` (pass as `after_seq` to paginate newer history).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub newest_seq: Option<u64>,
    /// True when additional events exist beyond this page in the queried direction
    /// (older events for tail/`before_seq` queries; newer events for `after_seq` queries).
    pub has_more: bool,
}

/// Outcome disposition returned by `thread.send`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ThreadSendDisposition {
    /// Started a new turn immediately.
    Started,
    /// Steered the currently active turn.
    Steered,
    /// Appended to the thread's pending follow-up queue.
    Queued,
}

/// 8. Params for `thread.send` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadSendParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Operator prompt text.
    pub prompt: String,
    /// Optional delivery mode (`steer` default when a turn is active).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub delivery_mode: Option<DeliveryMode>,
    /// Optional interaction mode override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub interaction_mode: Option<InteractionMode>,
    /// Optional harness override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub harness: Option<HarnessKind>,
    /// Optional model override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub model: Option<String>,
    /// Reserved for Phase 2 durable diff review comment references.
    ///
    /// **Phase 1 fail-closed contract:** supplying a non-empty `review_comment_ids` list MUST
    /// be rejected by the server with `RpcErrorCode::InvalidParams` until durable review
    /// comment storage lands (never silently accepted or ignored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub review_comment_ids: Option<Vec<String>>,
}

/// 8. Result for `thread.send`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadSendResult {
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Started turn identifier if `disposition == Started`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub turn_id: Option<TurnId>,
    /// Enqueued item identifier if `disposition == Queued`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub queue_item_id: Option<String>,
    /// Accepted disposition.
    pub disposition: ThreadSendDisposition,
}

/// 9. Params for `thread.steer` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadSteerParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Immediate steering instruction.
    pub prompt: String,
    /// Optional queued item promoted into this steer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub queue_item_id: Option<String>,
}

/// 9. Result for `thread.steer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadSteerResult {
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// True if steering was accepted.
    pub accepted: bool,
    /// Queue item promoted if specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub promoted_queue_item_id: Option<String>,
}

/// 10. Params for `thread.queue` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadQueueParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Queue operation (`enqueue`, `edit`, `remove`, `reorder`).
    pub op: QueueOp,
    /// Prompt text for `enqueue` or `edit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub prompt: Option<String>,
    /// Target queue item identifier for `edit`, `remove`, or `reorder`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub queue_item_id: Option<String>,
    /// Destination zero-based index for `reorder`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub target_index: Option<u32>,
}

/// 10. Result for `thread.queue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadQueueResult {
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Full updated queue.
    pub queue: Vec<QueuedTurn>,
}

/// 11. Params for `thread.interrupt` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadInterruptParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Optional operator reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub reason: Option<String>,
}

/// 11. Result for `thread.interrupt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadInterruptResult {
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Interrupted turn identifier if one was active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub interrupted_turn_id: Option<TurnId>,
    /// True if an active turn interrupt was scheduled.
    pub accepted: bool,
}

/// 12. Params for `thread.set_triage` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadSetTriageParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Optional pinned flag update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub pinned: Option<bool>,
    /// Optional settled flag update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub settled: Option<bool>,
    /// Optional archived flag update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub archived: Option<bool>,
    /// Optional snoozed flag update (`false` clears `snoozed_until_ms`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub snoozed: Option<bool>,
    /// Optional snooze wake deadline in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub snoozed_until_ms: Option<u64>,
    /// When `true`, marks the thread visited at server time, clearing unseen badges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub mark_visited: Option<bool>,
    /// Optional interaction mode update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub interaction_mode: Option<InteractionMode>,
    /// Optional activity verbosity update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub activity_verbosity: Option<ActivityVerbosity>,
    /// Optional title update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub title: Option<String>,
}

/// 12. Result for `thread.set_triage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadSetTriageResult {
    /// Updated thread projection.
    pub thread: Thread,
}

/// 13. Params for `thread.retry_checkpoint` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadRetryCheckpointParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Optional turn identifier (defaults to `thread.latest_turn_id` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub turn_id: Option<TurnId>,
}

/// 13. Result for `thread.retry_checkpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadRetryCheckpointResult {
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Turn identifier whose checkpoint capture was re-enqueued.
    pub turn_id: TurnId,
    /// Updated thread projection.
    pub thread: Thread,
}

/// Params for `thread.fork` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadForkParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Source thread identifier to fork from.
    pub thread_id: ThreadId,
    /// Optional turn identifier in the source thread marking the fork point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub at_turn_id: Option<TurnId>,
    /// Optional custom title for the forked thread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub title: Option<String>,
}

/// Result for `thread.fork`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadForkResult {
    /// Newly created forked thread projection (`parent_thread_id == Some(source_thread_id)`).
    pub thread: Thread,
    /// Source thread identifier that was forked.
    pub source_thread_id: ThreadId,
    /// Branch-point turn identifier if specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub at_turn_id: Option<TurnId>,
}

/// Params for `thread.revert` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadRevertParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Target turn identifier within `thread_id` to revert to.
    pub target_turn_id: TurnId,
    /// When `true`, restores tracked/authored files from `refs/oap/checkpoints/<thread>/<turn>`
    /// while strictly preserving `.gitignore`d files; when `false`, performs a chat-only revert.
    pub restore_files: bool,
}

/// Result for `thread.revert`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadRevertResult {
    /// Updated thread projection.
    pub thread: Thread,
    /// Target turn identifier reverted to.
    pub target_turn_id: TurnId,
    /// Whether workspace files were restored from the hidden checkpoint ref.
    pub restore_files: bool,
    /// Hidden checkpoint Git ref restored from when `restore_files == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub checkpoint_ref: Option<String>,
    /// Relative file paths restored when `restore_files == true`.
    pub restored_files: Vec<String>,
}

/// Output format for `thread.export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ThreadExportFormat {
    /// Human-readable secret-scrubbed Markdown transcript.
    #[default]
    Markdown,
    /// Structured secret-scrubbed JSON transcript.
    Json,
}

/// Params for `thread.export` (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadExportParams {
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Export format (`"markdown"` or `"json"`).
    pub format: ThreadExportFormat,
}

/// Result for `thread.export`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadExportResult {
    /// Exported thread identifier.
    pub thread_id: ThreadId,
    /// Export format used.
    pub format: ThreadExportFormat,
    /// Secret-scrubbed export payload (`markdown` or serialized `json`).
    pub content: String,
}

/// 13. Params for `approval.resolve` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ApprovalResolveParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Pending approval identifier.
    pub approval_id: ApprovalId,
    /// Operator decision (`allow_once`, `allow_always`, `reject`).
    pub decision: ApprovalDecision,
    /// Optional operator feedback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub feedback: Option<String>,
    /// Optional allow-always rule patterns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub rule_patterns: Option<Vec<String>>,
}

/// 13. Result for `approval.resolve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ApprovalResolveResult {
    /// Resolved approval record.
    pub approval: ApprovalRequest,
}

/// 14. Params for `pty.open` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PtyOpenParams {
    /// Client idempotency key deduplicated in `PtyManager`.
    pub command_id: CommandId,
    /// Workspace directory to bind the PTY working directory.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub thread_id: Option<ThreadId>,
    /// Initial terminal columns (`1..=1000`).
    pub cols: u16,
    /// Initial terminal rows (`1..=1000`).
    pub rows: u16,
    /// Optional shell executable override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub shell: Option<String>,
}

/// 14. Result for `pty.open`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PtyOpenResult {
    /// Allocated PTY session identifier.
    pub pty_id: PtyId,
    /// Bound workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub thread_id: Option<ThreadId>,
    /// Active terminal columns.
    pub cols: u16,
    /// Active terminal rows.
    pub rows: u16,
    /// Highest per-PTY output chunk sequence number captured at open time (`0` before output).
    #[ts(type = "number")]
    pub scrollback_seq: u64,
    /// Bounded UTF-8 scrollback captured so far (populated on idempotent `pty.open` replay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub scrollback: Option<String>,
    /// Present when reporting current closure state (for example on idempotent `pty.open` replay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub closed: Option<bool>,
    /// Process exit code once closed, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub exit_code: Option<i32>,
}

/// 15. Params for `pty.close` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PtyCloseParams {
    /// Client idempotency key deduplicated in `PtyManager`.
    pub command_id: CommandId,
    /// Target PTY session identifier.
    pub pty_id: PtyId,
}

/// 15. Result for `pty.close`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PtyCloseResult {
    /// Closed PTY session identifier.
    pub pty_id: PtyId,
    /// True if the session is now closed.
    pub closed: bool,
}

/// Summary metadata for an interactive PTY session returned by `pty.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PtySummary {
    /// Interactive PTY session identifier.
    pub pty_id: PtyId,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub thread_id: Option<ThreadId>,
    /// Current terminal columns.
    pub cols: u16,
    /// Current terminal rows.
    pub rows: u16,
    /// True once the PTY session has exited.
    pub closed: bool,
    /// Process exit code once closed, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub exit_code: Option<i32>,
}

/// 16. Params for `pty.attach` (read-only reattach + scrollback snapshot).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PtyAttachParams {
    /// Target PTY session identifier.
    pub pty_id: PtyId,
}

/// 16. Result for `pty.attach`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PtyAttachResult {
    /// Interactive PTY session identifier.
    pub pty_id: PtyId,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub thread_id: Option<ThreadId>,
    /// Bounded UTF-8 scrollback buffer captured so far.
    pub scrollback: String,
    /// Highest per-PTY output chunk sequence number included in `scrollback`;
    /// clients drop live `pty_output` frames with `seq <= scrollback_seq`.
    #[ts(type = "number")]
    pub scrollback_seq: u64,
    /// True once the PTY session has exited.
    pub closed: bool,
    /// Process exit code once closed, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub exit_code: Option<i32>,
}

/// 17. Params for `pty.list` (read-only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PtyListParams {
    /// Optional workspace filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub workspace_id: Option<WorkspaceId>,
}

/// 17. Result for `pty.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PtyListResult {
    /// Matching active and recent PTY sessions.
    pub sessions: Vec<PtySummary>,
}

/// 16. Params for `diff.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct DiffGetParams {
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Optional diff scope (defaults to `turn`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub scope: Option<DiffScope>,
    /// Optional turn identifier when `scope == turn`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub turn_id: Option<TurnId>,
    /// Whether to include unified patch bodies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub include_patch: Option<bool>,
}

/// 16. Result for `diff.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct DiffGetResult {
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Evaluated diff scope.
    pub scope: DiffScope,
    /// Evaluated turn identifier when `scope == turn`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub turn_id: Option<TurnId>,
    /// Base Git ref used for comparison.
    pub base_ref: String,
    /// Head Git ref used for comparison.
    pub head_ref: String,
    /// SHA-256 hex digest of the diff payload.
    pub diff_sha256: String,
    /// Paths excluded as upstream base drift (`--diff-merges=remerge`).
    pub excluded_base_drift_files: Vec<String>,
    /// Changed files and hunk summaries.
    pub files: Vec<DiffFile>,
    /// True when patch output hit size budget limits.
    pub truncated: bool,
    /// Current checked-out branch name (`None` on detached HEAD), populated for branch diffs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub current_branch: Option<String>,
    /// Whether opening a pull request from this branch is currently eligible (branch diffs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub pr_eligible: Option<bool>,
    /// Operator-facing reason when `pr_eligible == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub pr_ineligible_reason: Option<String>,
}

/// 17. Params for `git.commit` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GitCommitParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub thread_id: Option<ThreadId>,
    /// Commit message.
    pub message: String,
    /// Stage all changes when `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub stage_all: Option<bool>,
    /// Explicit relative paths to stage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub paths: Option<Vec<String>>,
    /// Require the exact candidate changes to match this reviewed diff digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub expected_diff_sha256: Option<String>,
    /// Push using host credentials after committing when `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub push: Option<bool>,
}

/// 17. Result for `git.commit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GitCommitResult {
    /// Workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Branch committed to.
    pub branch: String,
    /// Resulting commit SHA.
    pub commit_sha: String,
    /// Whether the commit was pushed to a remote.
    pub pushed: bool,
    /// Remote ref updated when pushed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub remote_ref: Option<String>,
}

/// 18. Params for `git.open_pr` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GitOpenPrParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub thread_id: Option<ThreadId>,
    /// Pull request title.
    pub title: String,
    /// Pull request body markdown.
    pub body: String,
    /// Optional target base branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub base_branch: Option<String>,
    /// Open as a draft PR when `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub draft: Option<bool>,
    /// Push branch before opening PR (defaults to `true` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub push_first: Option<bool>,
}

/// 18. Result for `git.open_pr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GitOpenPrResult {
    /// Workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Head branch name.
    pub branch: String,
    /// Base target branch name.
    pub base_branch: String,
    /// Created pull request number.
    pub pr_number: u32,
    /// Created pull request URL.
    pub pr_url: String,
    /// Whether the PR was created as a draft.
    pub draft: bool,
}

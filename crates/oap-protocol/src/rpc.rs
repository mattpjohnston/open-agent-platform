//! All 35 RPC method definitions (24 Phase 1 + 6 Phase 2 + 5 Wave 3/4), request parameter structs,
//! and response structs.
//!
//! All 20 mutating RPCs require a validated [`CommandId`] for durable server-side idempotency.

use oap_domain::{
    ActivityVerbosity, ApprovalDecision, ApprovalId, ApprovalRequest, CommandId, ContextEditOp,
    DeliveryMode, DiffFile, DiffScope, DomainEvent, EventEnvelope, EventLogId, HarnessDescriptor,
    HarnessKind, InteractionMode, Project, ProjectId, PtyId, PtyPurpose, QueueOp, QueuedTurn,
    RpcErrorCode, Thread, ThreadId, TrustMode, TurnId, Workspace, WorkspaceId, WorkspaceKind,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::frames::HealthStatus;

/// Complete RPC method catalog (35 methods: 15 read-only, 20 mutating).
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
    /// Read-only: search threads via FTS5 and structured filters.
    #[serde(rename = "thread.find")]
    ThreadFind,
    /// Read-only: read full thread transcript, turns, and append-only context edits.
    #[serde(rename = "thread.read")]
    ThreadRead,
    /// Read-only: inspect discovered guidance, skill index, and `.mcp.json` fail-closed policy.
    #[serde(rename = "guidance.inspect")]
    GuidanceInspect,
    /// Mutating: reorganize a linear commit range with byte-equal tree verification.
    #[serde(rename = "git.restack")]
    GitRestack,
    /// Mutating: import a foreign CLI JSONL session rollout as a scrubbed thread record.
    #[serde(rename = "thread.import")]
    ThreadImport,
    /// Mutating: attach an existing external CLI session by native session ID into a thread.
    #[serde(rename = "thread.attach")]
    ThreadAttach,
    /// Read-only: list commits in `base_ref..HEAD` with linearity and cleanliness metadata.
    #[serde(rename = "git.list_commits")]
    GitListCommits,
    /// Read-only: build an editable, secret-scrubbed handoff synthesis draft prompt.
    #[serde(rename = "thread.handoff_draft")]
    ThreadHandoffDraft,
    /// Read-only: list built-in CLI and custom ACP harness descriptors with capabilities.
    #[serde(rename = "harness.list")]
    HarnessList,
    /// Read-only: inspect detected repo config files, SHA-256 digest, and trust grant status.
    #[serde(rename = "workspace.trust_status")]
    WorkspaceTrustStatus,
    /// Mutating: record a digest-keyed trust grant for a workspace's repo configs.
    #[serde(rename = "workspace.grant_trust")]
    WorkspaceGrantTrust,
}

impl RpcMethod {
    /// All 35 RPC methods in canonical catalog order.
    pub const ALL: [Self; 35] = [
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
        Self::ThreadFind,
        Self::ThreadRead,
        Self::GuidanceInspect,
        Self::GitRestack,
        Self::ThreadImport,
        Self::ThreadAttach,
        Self::GitListCommits,
        Self::ThreadHandoffDraft,
        Self::HarnessList,
        Self::WorkspaceTrustStatus,
        Self::WorkspaceGrantTrust,
    ];

    /// All 20 mutating RPC methods requiring `command_id` and forbidden from auto-replay.
    pub const MUTATING: [Self; 20] = [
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
        Self::GitRestack,
        Self::ThreadImport,
        Self::ThreadAttach,
        Self::WorkspaceGrantTrust,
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
            Self::ThreadFind => "thread.find",
            Self::ThreadRead => "thread.read",
            Self::GuidanceInspect => "guidance.inspect",
            Self::GitRestack => "git.restack",
            Self::ThreadImport => "thread.import",
            Self::ThreadAttach => "thread.attach",
            Self::GitListCommits => "git.list_commits",
            Self::ThreadHandoffDraft => "thread.handoff_draft",
            Self::HarnessList => "harness.list",
            Self::WorkspaceTrustStatus => "workspace.trust_status",
            Self::WorkspaceGrantTrust => "workspace.grant_trust",
        }
    }

    /// Returns `true` for the 20 mutating RPC methods requiring `command_id`.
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
                | Self::ThreadFind
                | Self::ThreadRead
                | Self::GuidanceInspect
                | Self::GitListCommits
                | Self::ThreadHandoffDraft
                | Self::HarnessList
                | Self::WorkspaceTrustStatus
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
    /// Optional explicit default harness descriptor ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub harness_id: Option<String>,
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
    /// Optional explicit harness descriptor ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub harness_id: Option<String>,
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
    /// Optional explicit harness descriptor ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub harness_id: Option<String>,
    /// Optional model override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub model: Option<String>,
    /// Clear any persisted thread model override and return to the CLI default.
    /// Mutually exclusive with a non-empty `model`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub clear_model: Option<bool>,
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
    /// Client idempotency key deduplicated durably in SQLite `command_receipts`.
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
    /// Optional thread whose native CLI session should be opened safely by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub attach_thread_id: Option<ThreadId>,
    /// When attaching a thread, resume its persisted `native_session_id` (defaults to `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub resume_native_session: Option<bool>,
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
    /// Discriminator separating operator shell PTYs from thread-attached agent PTYs.
    #[serde(default)]
    pub purpose: PtyPurpose,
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
    /// Client idempotency key deduplicated durably in SQLite `command_receipts`.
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
    /// Discriminator separating operator shell PTYs from thread-attached agent PTYs.
    #[serde(default)]
    pub purpose: PtyPurpose,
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
    /// Discriminator separating operator shell PTYs from thread-attached agent PTYs.
    #[serde(default)]
    pub purpose: PtyPurpose,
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

/// 25. Params for `thread.find` (read-only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadFindParams {
    /// Literal keywords and optional `project:`, `repo:`, `commit:`, `pr:`, `after:`, `--file` filters.
    #[serde(default)]
    pub query: String,
    /// Optional project ID or display name filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub project: Option<String>,
    /// Optional basename filter for the registered project root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub repo: Option<String>,
    /// Optional full or abbreviated Git commit SHA filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub commit: Option<String>,
    /// Optional pull request number filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub pr: Option<u32>,
    /// Optional lower bound timestamp in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub after_ms: Option<u64>,
    /// Optional exact repository-relative file path filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub file: Option<String>,
    /// Optional maximum number of hits returned (server caps at 200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub limit: Option<u32>,
}

/// Single secret-scrubbed hit returned by `thread.find`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
pub struct ThreadSearchHitItem {
    /// Matching thread identifier.
    pub thread_id: ThreadId,
    /// Owning project identifier.
    pub project_id: ProjectId,
    /// Secret-scrubbed thread title.
    pub title: String,
    /// Secret-scrubbed FTS5 match snippet or fallback label.
    pub snippet: String,
    /// FTS5 BM25 rank (lower is better; filter-only hits have rank `0.0`).
    pub rank: f64,
    /// Matched repository-relative file paths.
    pub matched_paths: Vec<String>,
    /// Latest relevant timestamp in Unix milliseconds.
    #[ts(type = "number")]
    pub latest_at_ms: u64,
}

/// 25. Result for `thread.find`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
pub struct ThreadFindResult {
    /// Secret-scrubbed search hits ordered by BM25 rank and recency.
    pub hits: Vec<ThreadSearchHitItem>,
}

/// 26. Params for `thread.read` (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadReadParams {
    /// Target thread identifier.
    pub thread_id: ThreadId,
    /// Optional branch identifier scoping append-only context edits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub branch_id: Option<String>,
}

/// Wire projection of a turn returned by `thread.read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadTurnItem {
    /// Turn identifier.
    pub id: TurnId,
    /// Owning thread identifier.
    pub thread_id: ThreadId,
    /// Secret-scrubbed user prompt that started the turn.
    pub prompt: String,
    /// Delivery mode used to start the turn.
    pub delivery_mode: DeliveryMode,
    /// Interaction mode active at turn start.
    pub interaction_mode: InteractionMode,
    /// Harness executing the turn.
    pub harness: HarnessKind,
    /// Optional model identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub model: Option<String>,
    /// Lifecycle status (`running`, `awaiting_checkpoint`, `checkpoint_failed`, `succeeded`, etc.).
    pub status: String,
    /// Whether completion stayed quiet.
    pub quiet: bool,
    /// Optional secret-scrubbed completion summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub summary: Option<String>,
    /// Optional structured error code on failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub error_code: Option<RpcErrorCode>,
    /// Start timestamp in Unix milliseconds.
    #[ts(type = "number")]
    pub started_at_ms: u64,
    /// Completion timestamp in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub completed_at_ms: Option<u64>,
    /// Duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub duration_ms: Option<u64>,
    /// Persisted Git start ref, if captured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub start_ref: Option<String>,
    /// Hidden checkpoint Git ref, if captured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub checkpoint_git_ref: Option<String>,
    /// SHA-256 digest of captured turn diff, if captured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub checkpoint_diff_sha256: Option<String>,
    /// Secret-scrubbed checkpoint failure summary, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub checkpoint_error: Option<String>,
}

/// Wire projection of an original transcript event returned by `thread.read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadRecordItem {
    /// Monotonic event sequence number.
    #[ts(type = "number")]
    pub seq: u64,
    /// Secret-scrubbed original domain event.
    pub event: DomainEvent,
    /// Edit identifier superseding this item on the requested branch, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub superseded_by_edit_id: Option<String>,
}

/// Wire projection of an append-only context edit returned by `thread.read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadContextEditItem {
    /// Unique edit identifier.
    pub edit_id: String,
    /// Owning thread identifier.
    pub thread_id: ThreadId,
    /// Optional branch scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub branch_id: Option<String>,
    /// Target transcript item identifier.
    pub target_item_id: String,
    /// Edit operation (`omit` or `replace`).
    pub op: ContextEditOp,
    /// Secret-scrubbed replacement text when `op == replace`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub replacement_text: Option<String>,
    /// Creation timestamp in Unix milliseconds.
    #[ts(type = "number")]
    pub created_at_ms: u64,
}

/// 26. Result for `thread.read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadReadResult {
    /// Read thread identifier.
    pub thread_id: ThreadId,
    /// Ordered secret-scrubbed turns.
    pub turns: Vec<ThreadTurnItem>,
    /// Ordered secret-scrubbed transcript records.
    pub records: Vec<ThreadRecordItem>,
    /// Append-only secret-scrubbed context edits.
    pub context_edits: Vec<ThreadContextEditItem>,
}

/// 27. Params for `guidance.inspect` (read-only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GuidanceInspectParams {
    /// Optional registered workspace identifier to inspect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub workspace_id: Option<WorkspaceId>,
    /// Optional directory or subdirectory path to inspect (validated against `workspace_id` or
    /// an enclosing Git repository root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub path: Option<String>,
}

/// 27. Result for `guidance.inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GuidanceInspectResult {
    /// Discovered repository root directory path.
    pub repo_root: String,
    /// Target directory inspected (equal to or nested beneath `repo_root`).
    pub target_path: String,
    /// Serialized `oap_guidance::GuidanceInspection` JSON payload.
    #[ts(type = "Record<string, unknown>")]
    pub inspection: serde_json::Value,
}

/// One operator-specified commit group for `git.restack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GitRestackGroupParam {
    /// Commit message for the reorganized commit created from this group.
    pub message: String,
    /// Full or abbreviated commit SHAs from `base_ref..HEAD` folded into this group, in order.
    pub commits: Vec<String>,
    /// When `true` on a single-commit group, preserves the original commit's verbatim message
    /// (including multiline body and trailers) instead of rewriting it from `message`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub preserve_original_message: Option<bool>,
}

/// 28. Params for `git.restack` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GitRestackParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier for security event attribution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub thread_id: Option<ThreadId>,
    /// Base Git ref or commit SHA bounding the linear range `base_ref..HEAD`.
    pub base_ref: String,
    /// Optional expected `HEAD` commit SHA for compare-and-swap verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub expected_head: Option<String>,
    /// Optional expected checked-out branch name (`Some("")` requires detached `HEAD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub expected_branch: Option<String>,
    /// Disjoint ordered partition covering every commit in `base_ref..HEAD`.
    pub groups: Vec<GitRestackGroupParam>,
}

/// 28. Result for `git.restack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GitRestackResult {
    /// Workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Resolved base commit SHA.
    pub base_sha: String,
    /// Original `HEAD` commit SHA before restack.
    pub original_head: String,
    /// New `HEAD` commit SHA after restack.
    pub new_head: String,
    /// Verified tree SHA (byte-for-byte identical before and after restack).
    pub tree_sha: String,
    /// Newly created commit SHAs in group order.
    pub new_commits: Vec<String>,
}

/// Supported foreign CLI JSONL rollout formats for `thread.import`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ForeignSessionFormatWire {
    /// Claude Code JSONL rollout.
    Claude,
    /// Codex JSONL rollout.
    Codex,
    /// Pi JSONL session.
    Pi,
}

/// 29. Params for `thread.import` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadImportParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Workspace that will own the imported thread record.
    pub workspace_id: WorkspaceId,
    /// Explicit rollout format; auto-detected when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub format: Option<ForeignSessionFormatWire>,
    /// Raw LF-delimited JSONL rollout bytes encoded as UTF-8 (bounded server-side).
    pub raw_jsonl: String,
    /// Optional title override (scrubbed before persistence).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub title: Option<String>,
}

/// 29. Result for `thread.import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadImportResult {
    /// Persisted (or deduplicated existing) thread projection.
    pub thread: Thread,
    /// Deterministic SHA-256 content-hash deduplication identifier.
    pub dedup_id: String,
    /// Detected or explicit source rollout format.
    pub source_format: ForeignSessionFormatWire,
    /// Optional source native session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub source_session_id: Option<String>,
    /// Number of imported messages persisted in the thread.
    pub imported_message_count: u32,
    /// Sorted deduplicated workspace file paths recorded from the rollout.
    pub touched_files: Vec<String>,
    /// True when an identical import already existed in the target workspace.
    pub already_imported: bool,
}

/// 30. Params for `thread.handoff_draft` (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadHandoffDraftParams {
    /// Source thread identifier to draft a handoff from.
    pub thread_id: ThreadId,
    /// Operator's new goal text (verbatim; never truncated).
    pub goal: String,
    /// Target harness backend for the follow-up thread.
    pub target_harness: HarnessKind,
    /// Optional target model identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub target_model: Option<String>,
    /// Optional relevant workspace-relative file paths carried into the draft.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub relevant_files: Option<Vec<String>>,
    /// Optional branch identifier scoping append-only context edits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub branch_id: Option<String>,
    /// Optional token budget override (defaults to `16_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub max_tokens: Option<u32>,
}

/// 30. Result for `thread.handoff_draft`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadHandoffDraftResult {
    /// Source thread identifier.
    pub thread_id: ThreadId,
    /// Fixed system instruction for an optional synthesizer model.
    pub system_instruction: String,
    /// Secret-scrubbed editable draft prompt containing verbatim `goal`.
    pub prompt: String,
    /// Included relevant workspace-relative file paths.
    pub relevant_files: Vec<String>,
    /// Target harness backend.
    pub target_harness: HarnessKind,
    /// Optional target model identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub target_model: Option<String>,
    /// Trust boundary inherited from the source thread.
    pub target_trust_mode: TrustMode,
    /// Effective token budget applied.
    pub token_budget: u32,
    /// Estimated total tokens (`ceil(bytes / 4)`).
    pub estimated_tokens: u32,
    /// Number of source messages included.
    pub included_messages: u32,
    /// Number of older source messages dropped to fit the budget.
    pub omitted_messages: u32,
    /// True if any message or file entry was omitted or trimmed.
    pub context_truncated: bool,
    /// True if `goal` + fixed framing alone exceeded `token_budget`.
    pub goal_exceeds_budget: bool,
}

/// 31. Params for `harness.list` (read-only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct HarnessListParams {}

/// 31. Result for `harness.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct HarnessListResult {
    /// Available built-in CLI and custom ACP harness descriptors.
    pub harnesses: Vec<HarnessDescriptor>,
}

/// 32. Params for `workspace.trust_status` (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct WorkspaceTrustStatusParams {
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
}

/// 32. Result for `workspace.trust_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct WorkspaceTrustStatusResult {
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Enforced trust mode for this workspace.
    pub trust_mode: TrustMode,
    /// Detected repo-level agent/MCP config files and directories.
    pub detected_configs: Vec<String>,
    /// Deterministic SHA-256 hex digest over detected repo config files/dirs.
    pub config_digest: String,
    /// `true` when no configs were detected or a grant matches `config_digest` (and scan was not truncated).
    pub trusted: bool,
    /// `true` when fingerprinting exceeded the 4,096-entry or 16 MiB verification cap; fails closed.
    #[serde(default)]
    pub truncated: bool,
    /// Timestamp when the matching grant was recorded, if trusted by grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub granted_at_ms: Option<u64>,
}

/// 33. Params for `workspace.grant_trust` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct WorkspaceGrantTrustParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Expected SHA-256 digest from `workspace.trust_status` (TOCTOU protection).
    pub expected_digest: String,
}

/// 33. Result for `workspace.grant_trust`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct WorkspaceGrantTrustResult {
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Enforced trust mode for this workspace.
    pub trust_mode: TrustMode,
    /// Granted SHA-256 digest matching live workspace configs.
    pub config_digest: String,
    /// `true` after grant persistence.
    pub trusted: bool,
    /// Timestamp when trust was granted in Unix milliseconds.
    #[ts(type = "number")]
    pub granted_at_ms: u64,
}

/// 34. Params for `thread.attach` (mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadAttachParams {
    /// Durable client idempotency key.
    pub command_id: CommandId,
    /// Target workspace that will own the attached thread record.
    pub workspace_id: WorkspaceId,
    /// External CLI harness kind backing `native_session_id` (must not be `mock` or `native`).
    pub harness: HarnessKind,
    /// Optional explicit harness descriptor ID matching `harness`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub harness_id: Option<String>,
    /// Existing native CLI session identifier to resume on future turns or terminal attach.
    pub native_session_id: String,
    /// Optional model override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub model: Option<String>,
    /// Optional thread title override (scrubbed before persistence).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub title: Option<String>,
}

/// 34. Result for `thread.attach`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ThreadAttachResult {
    /// Newly created thread projection bound to `native_session_id`.
    pub thread: Thread,
}

/// 35. Params for `git.list_commits` (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GitListCommitsParams {
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional base Git ref or commit SHA bounding `base_ref..HEAD`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub base_ref: Option<String>,
    /// Optional maximum number of commits returned (server clamps to `1..=100`, default `50`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub limit: Option<u32>,
}

/// Summary of one commit in `base_ref..HEAD` returned by `git.list_commits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GitCommitSummary {
    /// Full commit SHA.
    pub sha: String,
    /// Abbreviated commit SHA.
    pub short_sha: String,
    /// Secret-scrubbed commit subject line.
    pub subject: String,
    /// Secret-scrubbed full commit message (subject, body, and trailers).
    pub message: String,
    /// `true` when `message` was altered by secret redaction before returning.
    pub message_redacted: bool,
    /// Secret-scrubbed author display name.
    pub author_name: String,
    /// Author timestamp formatted as strict ISO 8601.
    pub authored_at_iso: String,
    /// Optional thread ID parsed from an `OAP-Thread-ID` or historical `OAP-Session-ID` trailer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub trailer_thread_id: Option<ThreadId>,
}

/// 35. Result for `git.list_commits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct GitListCommitsResult {
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Effective base ref evaluated.
    pub base_ref: String,
    /// Resolved base commit SHA.
    pub base_sha: String,
    /// Current `HEAD` commit SHA.
    pub head_sha: String,
    /// Current checked-out branch name (`None` when detached).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub branch: Option<String>,
    /// `true` when `base_ref..HEAD` is a complete, un-truncated, linear single-parent chain.
    pub linear: bool,
    /// `true` when the working tree and index have zero uncommitted or untracked changes.
    pub clean: bool,
    /// Ordered commits from oldest to newest within `base_ref..HEAD`.
    pub commits: Vec<GitCommitSummary>,
}

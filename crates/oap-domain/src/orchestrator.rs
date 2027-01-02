//! Pure synchronous domain orchestrator enforcing state invariants, idempotency,
//! `Craft > Chore` precedence, approval guards, checkpoint barriers, and outbox lanes.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::event::DomainEvent;
use crate::id::{ApprovalId, CommandId, IdError, ProjectId, ThreadId, TurnId, WorkspaceId};
use crate::types::{
    ActivityVerbosity, ApprovalDecision, ApprovalRequest, ApprovalStatus, ContextEditOp,
    DeliveryMode, HarnessKind, InteractionMode, MessageRole, PriorityClass, Project, QueueOp,
    QueuedTurn, QueuedTurnState, RpcErrorCode, Thread, ThreadSection, ThreadStatus, TrustMode,
    Turn, TurnCompletionStatus, TurnLifecycleStatus, Workspace, WorkspaceKind,
};

/// Independent execution lanes for post-commit outbox side effects.
///
/// Separating `Cancel` from `ProviderTurn` and `Checkpoint` prevents a stalled provider
/// turn or slow diff computation from head-of-line blocking cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxLane {
    /// Immediate interrupt/abort/teardown lane (never blocked by `ProviderTurn` or `Checkpoint`).
    Cancel,
    /// Harness turn execution, steering, and approval resolution forwarding.
    ProviderTurn,
    /// Post-turn checkpoint capture, diff calculation, and host Git/PR actions.
    Checkpoint,
}

impl OutboxLane {
    /// Returns the canonical database/wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cancel => "cancel",
            Self::ProviderTurn => "provider_turn",
            Self::Checkpoint => "checkpoint",
        }
    }

    /// Parses a lane from its canonical string representation.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "cancel" => Some(Self::Cancel),
            "provider_turn" => Some(Self::ProviderTurn),
            "checkpoint" => Some(Self::Checkpoint),
            _ => None,
        }
    }
}

/// Typed post-commit side-effect payload enqueued into an [`OutboxLane`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum OutboxEffectPayload {
    /// Launch a turn on the thread's harness.
    StartTurn {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Prompt text.
        prompt: String,
        /// Harness backend.
        harness: HarnessKind,
        /// Optional explicit harness descriptor ID.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        harness_id: Option<String>,
        /// Optional model override.
        model: Option<String>,
        /// Interaction mode (`build` or `plan`).
        interaction_mode: InteractionMode,
    },
    /// Inject a steering prompt into an actively running turn.
    SteerTurn {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Target turn identifier captured at steer acceptance so stale steers never hit a later turn.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        turn_id: Option<TurnId>,
        /// Steering prompt.
        prompt: String,
    },
    /// Immediately interrupt an active turn on the high-priority `Cancel` lane.
    InterruptTurn {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Interrupted turn identifier if active.
        turn_id: Option<TurnId>,
        /// Optional operator reason.
        reason: Option<String>,
        /// Wall-clock timestamp in Unix milliseconds when cancellation intent was recorded.
        requested_at_ms: u64,
    },
    /// Forward an operator approval resolution to the waiting harness session.
    ForwardApprovalResolution {
        /// Approval identifier.
        approval_id: ApprovalId,
        /// Thread identifier.
        thread_id: ThreadId,
        /// Operator decision.
        decision: ApprovalDecision,
        /// Optional feedback.
        feedback: Option<String>,
    },
    /// Capture a hidden Git checkpoint ref and compute the turn-only diff.
    CaptureCheckpoint {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Workspace identifier.
        workspace_id: WorkspaceId,
    },
    /// Commit workspace changes on the host using host-owned credentials.
    CommitGit {
        /// Workspace identifier.
        workspace_id: WorkspaceId,
        /// Optional thread identifier.
        thread_id: Option<ThreadId>,
        /// Commit message.
        message: String,
        /// Stage all changes when true.
        stage_all: bool,
        /// Explicit file paths to stage.
        paths: Vec<String>,
        /// Push after commit when true.
        push: bool,
    },
    /// Open a pull request via host-side SCM credentials.
    OpenPr {
        /// Workspace identifier.
        workspace_id: WorkspaceId,
        /// Optional thread identifier.
        thread_id: Option<ThreadId>,
        /// PR title.
        title: String,
        /// PR body.
        body: String,
        /// Optional base branch override.
        base_branch: Option<String>,
        /// Open as draft PR when true.
        draft: bool,
        /// Push branch before opening PR.
        push_first: bool,
    },
}

/// Post-commit side effect emitted alongside durable [`DomainEvent`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEffect {
    /// Target execution lane.
    pub lane: OutboxLane,
    /// Optional per-thread ordering key.
    pub thread_id: Option<ThreadId>,
    /// Typed side-effect payload.
    pub payload: OutboxEffectPayload,
}

/// Value-free domain decision error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    /// Missing or invalid command parameter.
    #[error("invalid command parameter: {0}")]
    InvalidParams(&'static str),
    /// Requested capability or interaction mode is not supported by the target harness.
    #[error("unsupported harness capability: {0}")]
    UnsupportedCapability(&'static str),
    /// Referenced entity does not exist.
    #[error("referenced {entity} not found")]
    NotFound {
        /// Entity category name.
        entity: &'static str,
    },
    /// State conflict prevented command execution.
    #[error("state conflict: {0}")]
    Conflict(&'static str),
    /// Thread has a pending approval blocking prompt submission.
    #[error("thread has a pending approval; resolve approval before sending a prompt")]
    ApprovalPending,
    /// Dual-Mode trust boundary invariant was violated.
    #[error("trust boundary violation: {0}")]
    TrustBoundaryViolation(&'static str),
    /// Background Chore concurrency or budget cap reached (Craft threads are never affected).
    #[error("chore concurrency or budget capacity exceeded")]
    ChoreCapacityExceeded,
    /// Post-turn checkpoint capture is still in flight for this thread.
    #[error("turn-end checkpoint barrier is still pending for this thread")]
    CheckpointBarrierPending,
    /// Same `CommandId` was reused with a different method or payload.
    #[error("command_id reused with conflicting method or payload")]
    IdempotencyConflict,
    /// Invalid refinement identifier.
    #[error(transparent)]
    Id(#[from] IdError),
}

/// Alias matching command-oriented error naming.
pub type CommandError = DomainError;

impl DomainError {
    /// Maps this domain error to its canonical wire [`RpcErrorCode`].
    pub const fn rpc_code(&self) -> RpcErrorCode {
        match self {
            Self::InvalidParams(_) | Self::UnsupportedCapability(_) | Self::Id(_) => {
                RpcErrorCode::InvalidParams
            }
            Self::NotFound { .. } => RpcErrorCode::NotFound,
            Self::Conflict(_) | Self::CheckpointBarrierPending | Self::IdempotencyConflict => {
                RpcErrorCode::Conflict
            }
            Self::ApprovalPending => RpcErrorCode::ApprovalPending,
            Self::TrustBoundaryViolation(_) => RpcErrorCode::TrustBoundaryViolation,
            Self::ChoreCapacityExceeded => RpcErrorCode::RateLimited,
        }
    }
}

/// Disposition returned when `SendPrompt` is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptDisposition {
    /// Started a new turn immediately.
    Started,
    /// Injected as a steer into the active turn.
    Steered,
    /// Added to the thread's pending follow-up queue.
    Queued,
}

/// Summary receipt returned by [`Orchestrator::decide`] and cached per [`CommandId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "receipt", rename_all = "snake_case")]
pub enum DecisionReceipt {
    /// Project registration receipt.
    ProjectRegistered {
        /// Project entity.
        project: Project,
        /// Default workspace entity.
        default_workspace: Workspace,
        /// True when the root path was already registered.
        already_registered: bool,
    },
    /// Workspace creation receipt.
    WorkspaceCreated {
        /// Created workspace.
        workspace: Workspace,
    },
    /// Thread creation receipt.
    ThreadCreated {
        /// Created thread.
        thread: Thread,
        /// Initial turn ID if an initial prompt started a turn.
        turn_id: Option<TurnId>,
    },
    /// Thread fork receipt (`thread.fork`).
    ThreadForked {
        /// Newly forked child thread (`parent_thread_id == Some(source_thread_id)`).
        thread: Thread,
        /// Source thread identifier that was forked.
        source_thread_id: ThreadId,
        /// Optional branch-point turn identifier in `source_thread_id`.
        at_turn_id: Option<TurnId>,
    },
    /// Thread revert receipt (`thread.revert`).
    ThreadReverted {
        /// Updated thread projection after revert.
        thread: Thread,
        /// Target turn identifier reverted to.
        target_turn_id: TurnId,
        /// Whether workspace files were restored from the hidden checkpoint ref.
        restore_files: bool,
        /// Hidden checkpoint Git ref restored from when `restore_files == true`.
        checkpoint_ref: Option<String>,
        /// Restored relative file paths when `restore_files == true`.
        restored_files: Vec<String>,
    },
    /// Prompt submission receipt.
    PromptAccepted {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Started turn identifier if disposition is `Started`.
        turn_id: Option<TurnId>,
        /// Created queue item identifier if disposition is `Queued`.
        queue_item_id: Option<String>,
        /// Accepted disposition.
        disposition: PromptDisposition,
    },
    /// Steer acceptance receipt.
    ThreadSteered {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Whether steering was accepted.
        accepted: bool,
        /// Queue item promoted to steer if specified.
        promoted_queue_item_id: Option<String>,
    },
    /// Queue mutation receipt.
    QueueUpdated {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Updated queue items.
        queue: Vec<QueuedTurn>,
    },
    /// Thread interrupt receipt.
    ThreadInterrupted {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Active turn interrupted if any.
        interrupted_turn_id: Option<TurnId>,
        /// Whether an interrupt effect was dispatched.
        accepted: bool,
    },
    /// Triage update receipt.
    TriageUpdated {
        /// Updated thread projection.
        thread: Thread,
    },
    /// Approval requested receipt.
    ApprovalRequested {
        /// Created pending approval.
        approval: ApprovalRequest,
    },
    /// Approval resolution receipt.
    ApprovalResolved {
        /// Resolved approval record.
        approval: ApprovalRequest,
    },
    /// Turn completion receipt.
    TurnCompleted {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Completed turn identifier.
        turn_id: TurnId,
    },
    /// Checkpoint capture receipt.
    CheckpointCaptured {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Automatically dequeued and started next turn identifier, if any.
        started_next_turn_id: Option<TurnId>,
    },
    /// Checkpoint failure receipt (barrier stays active).
    CheckpointFailed {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Turn identifier whose checkpoint failed.
        turn_id: TurnId,
        /// Machine-readable error code.
        error_code: RpcErrorCode,
    },
    /// Checkpoint retry acceptance receipt.
    CheckpointRetried {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Turn identifier whose checkpoint capture was re-enqueued.
        turn_id: TurnId,
        /// Updated thread projection.
        thread: Thread,
    },
    /// Append-only context edit receipt.
    ContextEditAppended {
        /// Thread identifier.
        thread_id: ThreadId,
        /// Created edit identifier.
        edit_id: String,
    },
    /// Git commit dispatch receipt.
    GitCommitQueued {
        /// Workspace identifier.
        workspace_id: WorkspaceId,
    },
    /// Pull request open dispatch receipt.
    GitPrQueued {
        /// Workspace identifier.
        workspace_id: WorkspaceId,
    },
}

/// Recorded idempotency receipt cached in [`DomainSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedReceipt {
    /// Canonical command method name.
    pub method: &'static str,
    /// Deterministic structural fingerprint of the command payload.
    pub fingerprint: String,
    /// Cached receipt returned on replay.
    pub receipt: DecisionReceipt,
}

/// Output of a pure [`Orchestrator::decide`] transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Command idempotency key.
    pub command_id: CommandId,
    /// Canonical command method name.
    pub method: &'static str,
    /// Durable events to append atomically.
    pub events: Vec<DomainEvent>,
    /// Post-commit outbox side effects.
    pub effects: Vec<OutboxEffect>,
    /// Receipt returned to the caller (and stored in `command_receipts`).
    pub receipt: DecisionReceipt,
    /// True when satisfied from an existing idempotency receipt with zero new writes.
    pub replayed: bool,
}

/// Typed mutation commands accepted by [`Orchestrator::decide`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainCommand {
    /// Register a local repository/folder and its default `local_dir` workspace.
    RegisterProject {
        /// Client idempotency key.
        command_id: CommandId,
        /// Allocated project identifier (used when registering a new root path).
        project_id: ProjectId,
        /// Allocated default workspace identifier.
        default_workspace_id: WorkspaceId,
        /// Host root path.
        root_path: String,
        /// Optional display name.
        name: Option<String>,
        /// Default trust mode (defaults to `NativeLocal`).
        default_trust_mode: Option<TrustMode>,
        /// Default harness backend (defaults to `Mock`).
        default_harness: Option<HarnessKind>,
        /// Optional explicit default harness descriptor ID.
        harness_id: Option<String>,
    },
    /// Create a workspace within an existing project.
    CreateWorkspace {
        /// Client idempotency key.
        command_id: CommandId,
        /// Allocated workspace identifier.
        workspace_id: WorkspaceId,
        /// Parent project identifier.
        project_id: ProjectId,
        /// Workspace runtime kind.
        kind: WorkspaceKind,
        /// Optional display name.
        name: Option<String>,
        /// Filesystem path for the workspace.
        path: String,
        /// Optional branch name.
        branch: Option<String>,
        /// Optional base ref.
        base_ref: Option<String>,
        /// Optional explicit trust mode (validated against `kind.required_trust_mode()`).
        trust_mode: Option<TrustMode>,
    },
    /// Create a new thread inside an existing workspace, optionally starting its first turn.
    CreateThread {
        /// Client idempotency key.
        command_id: CommandId,
        /// Allocated thread identifier.
        thread_id: ThreadId,
        /// Allocated initial turn identifier (used when `initial_prompt` is `Some`).
        initial_turn_id: Option<TurnId>,
        /// Parent workspace identifier.
        workspace_id: WorkspaceId,
        /// Optional title.
        title: Option<String>,
        /// Optional harness override.
        harness: Option<HarnessKind>,
        /// Optional explicit harness descriptor ID.
        harness_id: Option<String>,
        /// Optional model override.
        model: Option<String>,
        /// Optional interaction mode (`build` / `plan`).
        interaction_mode: Option<InteractionMode>,
        /// Optional activity verbosity.
        activity_verbosity: Option<ActivityVerbosity>,
        /// Optional parent thread for subagents.
        parent_thread_id: Option<ThreadId>,
        /// Optional group label.
        group_id: Option<String>,
        /// Optional first prompt to start atomically.
        initial_prompt: Option<String>,
        /// Priority class (`Craft` by default; `Chore` subject to chore slot/budget caps).
        priority_class: PriorityClass,
    },
    /// Fork an existing thread into a new child thread (`parent_thread_id = Some(source_thread_id)`),
    /// preserving project, workspace, harness, model, and trust mode atomically.
    ForkThread {
        /// Client idempotency key.
        command_id: CommandId,
        /// Source thread identifier to fork from.
        source_thread_id: ThreadId,
        /// Allocated child thread identifier.
        new_thread_id: ThreadId,
        /// Optional turn identifier in `source_thread_id` marking the branch point.
        at_turn_id: Option<TurnId>,
        /// Optional custom title for the forked thread.
        title: Option<String>,
    },
    /// Revert a thread to `target_turn_id` (chat-only when `restore_files == false`, or with
    /// host-verified checkpoint restoration when `restore_files == true`).
    RevertThread {
        /// Client idempotency key.
        command_id: CommandId,
        /// Target thread identifier.
        thread_id: ThreadId,
        /// Target turn identifier within `thread_id` to revert to.
        target_turn_id: TurnId,
        /// Whether workspace files were restored from the hidden checkpoint ref.
        restore_files: bool,
        /// Hidden checkpoint Git ref restored from when `restore_files == true`.
        checkpoint_ref: Option<String>,
        /// Relative file paths restored when `restore_files == true`.
        restored_files: Vec<String>,
    },
    /// Submit a prompt to a thread (starts, steers, or queues depending on state).
    SendPrompt {
        /// Client idempotency key.
        command_id: CommandId,
        /// Target thread identifier.
        thread_id: ThreadId,
        /// Allocated turn identifier (used if starting a new turn).
        turn_id: TurnId,
        /// Allocated queue item identifier (used if queuing).
        queue_item_id: String,
        /// Prompt text.
        prompt: String,
        /// Delivery mode when a turn is active (`steer` default).
        delivery_mode: DeliveryMode,
        /// Optional interaction mode switch.
        interaction_mode: Option<InteractionMode>,
        /// Optional harness switch.
        harness: Option<HarnessKind>,
        /// Optional explicit harness descriptor ID.
        harness_id: Option<String>,
        /// Optional model override.
        model: Option<String>,
        /// When `true`, clears any persisted thread model override and returns to the CLI default.
        clear_model: bool,
    },
    /// Inject a steering prompt into an actively running turn.
    SteerThread {
        /// Client idempotency key.
        command_id: CommandId,
        /// Target thread identifier.
        thread_id: ThreadId,
        /// Steering prompt.
        prompt: String,
        /// Optional queued item to promote into this steer.
        queue_item_id: Option<String>,
    },
    /// Mutate the thread's pending follow-up queue.
    MutateQueue {
        /// Client idempotency key.
        command_id: CommandId,
        /// Target thread identifier.
        thread_id: ThreadId,
        /// Queue operation.
        op: QueueOp,
        /// Prompt text (required for `Enqueue` and `Edit`).
        prompt: Option<String>,
        /// Queue item identifier (required for `Edit`, `Remove`, `Reorder`; allocated ID for `Enqueue`).
        queue_item_id: Option<String>,
        /// Target zero-based index (required for `Reorder`).
        target_index: Option<usize>,
    },
    /// Request immediate interruption of the thread's active turn on the `Cancel` lane.
    InterruptThread {
        /// Client idempotency key.
        command_id: CommandId,
        /// Target thread identifier.
        thread_id: ThreadId,
        /// Optional operator reason.
        reason: Option<String>,
    },
    /// Update thread triage flags, visit state, snooze, title, interaction mode, or verbosity.
    SetTriage {
        /// Client idempotency key.
        command_id: CommandId,
        /// Target thread identifier.
        thread_id: ThreadId,
        /// Optional pinned flag update.
        pinned: Option<bool>,
        /// Optional settled flag update.
        settled: Option<bool>,
        /// Optional archived flag update.
        archived: Option<bool>,
        /// Optional snoozed flag update (`Some(false)` clears `snoozed_until_ms`).
        snoozed: Option<bool>,
        /// Optional snooze wake timestamp.
        snoozed_until_ms: Option<u64>,
        /// Marks the thread visited at `now_ms`, clearing unseen completion/failure flags.
        mark_visited: bool,
        /// Optional interaction mode update.
        interaction_mode: Option<InteractionMode>,
        /// Optional activity verbosity update.
        activity_verbosity: Option<ActivityVerbosity>,
        /// Optional title update.
        title: Option<String>,
    },
    /// Record an approval request raised by a running harness or host guard.
    RequestApproval {
        /// Idempotency key.
        command_id: CommandId,
        /// Pending approval request payload.
        approval: ApprovalRequest,
    },
    /// Resolve a pending approval request, broadcasting `approval.resolved`.
    ResolveApproval {
        /// Client idempotency key.
        command_id: CommandId,
        /// Approval identifier.
        approval_id: ApprovalId,
        /// Operator decision.
        decision: ApprovalDecision,
        /// Optional feedback message.
        feedback: Option<String>,
        /// Optional actor label.
        resolved_by: Option<String>,
    },
    /// Record completion of an active provider turn (enqueuing checkpoint capture on success).
    RecordTurnCompleted {
        /// Effect idempotency key.
        command_id: CommandId,
        /// Thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Terminal outcome.
        status: TurnCompletionStatus,
        /// Optional completion summary.
        summary: Option<String>,
        /// Optional structured RPC error code.
        error_code: Option<RpcErrorCode>,
        /// Whether completion should remain quiet.
        quiet: bool,
        /// Execution duration in milliseconds.
        duration_ms: u64,
    },
    /// Record completion of post-turn hidden-ref checkpoint capture, lifting the barrier
    /// and automatically dequeuing the oldest eligible queued prompt when unblocked.
    RecordCheckpointCaptured {
        /// Effect idempotency key.
        command_id: CommandId,
        /// Thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Hidden Git ref name (empty when `skipped_non_git` is `true`).
        git_ref: String,
        /// Diff SHA-256 hex digest.
        diff_sha256: String,
        /// Changed file count.
        files_changed: u32,
        /// Inserted lines.
        insertions: u32,
        /// Deleted lines.
        deletions: u32,
        /// Paths excluded as upstream drift.
        excluded_base_drift_files: Vec<String>,
        /// True when checkpointing was intentionally skipped for a non-Git workspace.
        skipped_non_git: bool,
        /// Allocated turn identifier used if an eligible queued prompt auto-starts immediately.
        next_turn_id: Option<TurnId>,
    },
    /// Record an explicit post-turn checkpoint failure while keeping the barrier active.
    RecordCheckpointFailed {
        /// Effect idempotency key.
        command_id: CommandId,
        /// Thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Structured error code.
        error_code: RpcErrorCode,
        /// Value-free failure summary.
        message: String,
        /// Failure timestamp in Unix milliseconds.
        failed_at_ms: u64,
    },
    /// Re-enqueue post-turn checkpoint capture for a turn in `CheckpointFailed` state.
    RetryCheckpoint {
        /// Client idempotency key.
        command_id: CommandId,
        /// Thread identifier.
        thread_id: ThreadId,
        /// Turn identifier whose checkpoint failed.
        turn_id: TurnId,
        /// Wall-clock timestamp in Unix milliseconds when retry was requested.
        requested_at_ms: u64,
    },
    /// Append a non-destructive context edit (`omit` or `replace`) without mutating history.
    AppendContextEdit {
        /// Client idempotency key.
        command_id: CommandId,
        /// Target thread identifier.
        thread_id: ThreadId,
        /// Unique edit identifier.
        edit_id: String,
        /// Target transcript item identifier.
        target_item_id: String,
        /// Edit operation.
        op: ContextEditOp,
        /// Replacement text (required for `Replace`).
        replacement_text: Option<String>,
    },
    /// Request a host-side Git commit on a workspace.
    CommitGit {
        /// Client idempotency key.
        command_id: CommandId,
        /// Target workspace identifier.
        workspace_id: WorkspaceId,
        /// Optional associated thread identifier.
        thread_id: Option<ThreadId>,
        /// Commit message.
        message: String,
        /// Stage all tracked/untracked files.
        stage_all: bool,
        /// Explicit paths to stage.
        paths: Vec<String>,
        /// Push after committing.
        push: bool,
    },
    /// Request opening a pull request via host SCM credentials.
    OpenPr {
        /// Client idempotency key.
        command_id: CommandId,
        /// Target workspace identifier.
        workspace_id: WorkspaceId,
        /// Optional associated thread identifier.
        thread_id: Option<ThreadId>,
        /// PR title.
        title: String,
        /// PR body.
        body: String,
        /// Optional base branch override.
        base_branch: Option<String>,
        /// Open as draft PR.
        draft: bool,
        /// Push branch before creating PR.
        push_first: bool,
    },
}

impl DomainCommand {
    /// Returns the command's idempotency [`CommandId`].
    pub const fn command_id(&self) -> &CommandId {
        match self {
            Self::RegisterProject { command_id, .. }
            | Self::CreateWorkspace { command_id, .. }
            | Self::CreateThread { command_id, .. }
            | Self::ForkThread { command_id, .. }
            | Self::RevertThread { command_id, .. }
            | Self::SendPrompt { command_id, .. }
            | Self::SteerThread { command_id, .. }
            | Self::MutateQueue { command_id, .. }
            | Self::InterruptThread { command_id, .. }
            | Self::SetTriage { command_id, .. }
            | Self::RequestApproval { command_id, .. }
            | Self::ResolveApproval { command_id, .. }
            | Self::RecordTurnCompleted { command_id, .. }
            | Self::RecordCheckpointCaptured { command_id, .. }
            | Self::RecordCheckpointFailed { command_id, .. }
            | Self::RetryCheckpoint { command_id, .. }
            | Self::AppendContextEdit { command_id, .. }
            | Self::CommitGit { command_id, .. }
            | Self::OpenPr { command_id, .. } => command_id,
        }
    }

    /// Returns the canonical wire/internal method name for this command.
    pub const fn method(&self) -> &'static str {
        match self {
            Self::RegisterProject { .. } => "project.register",
            Self::CreateWorkspace { .. } => "workspace.create",
            Self::CreateThread { .. } => "thread.create",
            Self::ForkThread { .. } => "thread.fork",
            Self::RevertThread { .. } => "thread.revert",
            Self::SendPrompt { .. } => "thread.send",
            Self::SteerThread { .. } => "thread.steer",
            Self::MutateQueue { .. } => "thread.queue",
            Self::InterruptThread { .. } => "thread.interrupt",
            Self::SetTriage { .. } => "thread.set_triage",
            Self::RequestApproval { .. } => "internal.approval_request",
            Self::ResolveApproval { .. } => "approval.resolve",
            Self::RecordTurnCompleted { .. } => "internal.turn_completed",
            Self::RecordCheckpointCaptured { .. } => "internal.checkpoint_captured",
            Self::RecordCheckpointFailed { .. } => "internal.checkpoint_failed",
            Self::RetryCheckpoint { .. } => "thread.retry_checkpoint",
            Self::AppendContextEdit { .. } => "internal.context_edit_append",
            Self::CommitGit { .. } => "git.commit",
            Self::OpenPr { .. } => "git.open_pr",
        }
    }

    fn fingerprint(&self) -> String {
        format!("{self:?}")
    }
}

/// Pure in-memory snapshot of domain projections passed to [`Orchestrator::decide`].
#[derive(Debug, Clone)]
pub struct DomainSnapshot {
    /// Registered projects keyed by [`ProjectId`].
    pub projects: BTreeMap<ProjectId, Project>,
    /// Workspaces keyed by [`WorkspaceId`].
    pub workspaces: BTreeMap<WorkspaceId, Workspace>,
    /// Threads keyed by [`ThreadId`].
    pub threads: BTreeMap<ThreadId, Thread>,
    /// Approval requests keyed by [`ApprovalId`].
    pub approvals: BTreeMap<ApprovalId, ApprovalRequest>,
    /// Turns keyed by [`TurnId`].
    pub turns: BTreeMap<TurnId, Turn>,
    /// Priority class per thread (defaults to [`PriorityClass::Craft`] if absent).
    pub thread_priorities: BTreeMap<ThreadId, PriorityClass>,
    /// Threads whose latest completed turn is awaiting checkpoint finalization.
    pub pending_checkpoints: BTreeSet<ThreadId>,
    /// Recorded idempotency receipts keyed by [`CommandId`].
    pub receipts: BTreeMap<CommandId, RecordedReceipt>,
    /// Maximum concurrent active Chore turns (Craft threads are strictly unlimited).
    pub chore_max_concurrent: usize,
    /// Whether Chore pacing budget is currently exhausted (never blocks Craft).
    pub chore_budget_exhausted: bool,
    /// Whether the UI working shelf section is enabled.
    pub working_shelf_enabled: bool,
}

impl Default for DomainSnapshot {
    fn default() -> Self {
        Self {
            projects: BTreeMap::new(),
            workspaces: BTreeMap::new(),
            threads: BTreeMap::new(),
            approvals: BTreeMap::new(),
            turns: BTreeMap::new(),
            thread_priorities: BTreeMap::new(),
            pending_checkpoints: BTreeSet::new(),
            receipts: BTreeMap::new(),
            chore_max_concurrent: 2,
            chore_budget_exhausted: false,
            working_shelf_enabled: false,
        }
    }
}

impl DomainSnapshot {
    /// Returns the priority class for `thread_id`, defaulting to [`PriorityClass::Craft`].
    pub fn priority_of(&self, thread_id: &ThreadId) -> PriorityClass {
        self.thread_priorities
            .get(thread_id)
            .copied()
            .unwrap_or(PriorityClass::Craft)
    }

    /// Counts currently running Chore turns.
    pub fn active_chore_turns(&self) -> usize {
        self.turns
            .values()
            .filter(|turn| {
                turn.status == TurnLifecycleStatus::Running
                    && self.priority_of(&turn.thread_id) == PriorityClass::Chore
            })
            .count()
    }

    /// Returns `true` if `thread_id` has any pending approval request.
    pub fn has_pending_approval(&self, thread_id: &ThreadId) -> bool {
        self.approvals
            .values()
            .any(|a| a.thread_id == *thread_id && a.status == ApprovalStatus::Pending)
    }

    /// Returns the currently running turn for `thread_id`, if any.
    pub fn active_turn_for(&self, thread_id: &ThreadId) -> Option<&Turn> {
        self.turns
            .values()
            .find(|t| t.thread_id == *thread_id && t.status == TurnLifecycleStatus::Running)
    }

    /// Deterministically folds a committed [`DomainEvent`] into this in-memory snapshot.
    pub fn apply_event(&mut self, event: &DomainEvent) {
        match event {
            DomainEvent::ProjectRegistered { project } => {
                self.projects.insert(project.id.clone(), project.clone());
            }
            DomainEvent::WorkspaceCreated { workspace }
            | DomainEvent::WorkspaceUpdated { workspace } => {
                self.workspaces
                    .insert(workspace.id.clone(), workspace.clone());
            }
            DomainEvent::ThreadCreated { thread } | DomainEvent::ThreadUpdated { thread } => {
                self.threads.insert(thread.id.clone(), thread.clone());
            }
            DomainEvent::TurnQueueUpdated { thread_id, queue } => {
                if let Some(thread) = self.threads.get_mut(thread_id) {
                    thread.queue.clone_from(queue);
                }
            }
            DomainEvent::TurnStarted { .. }
            | DomainEvent::TurnCompleted { .. }
            | DomainEvent::CheckpointCaptured { .. }
            | DomainEvent::CheckpointFailed { .. } => self.apply_turn_or_checkpoint_event(event),
            DomainEvent::ApprovalRequested { .. } | DomainEvent::ApprovalResolved { .. } => {
                self.apply_approval_event(event);
            }
            DomainEvent::TurnDelta { .. }
            | DomainEvent::TurnMessage { .. }
            | DomainEvent::ToolStarted { .. }
            | DomainEvent::ToolCompleted { .. }
            | DomainEvent::TurnQueued { .. }
            | DomainEvent::ContextEditAppended { .. }
            | DomainEvent::SecurityRedacted { .. }
            | DomainEvent::SecurityBlocked { .. }
            | DomainEvent::GitCommitted { .. }
            | DomainEvent::GitPrOpened { .. } => {}
        }
    }

    fn apply_turn_or_checkpoint_event(&mut self, event: &DomainEvent) {
        match event {
            DomainEvent::TurnStarted {
                thread_id,
                turn_id,
                prompt,
                delivery_mode,
                interaction_mode,
                harness,
                model,
                started_at_ms,
            } => {
                self.turns.insert(
                    turn_id.clone(),
                    Turn {
                        id: turn_id.clone(),
                        thread_id: thread_id.clone(),
                        prompt: prompt.clone(),
                        delivery_mode: *delivery_mode,
                        interaction_mode: *interaction_mode,
                        harness: *harness,
                        model: model.clone(),
                        status: TurnLifecycleStatus::Running,
                        quiet: false,
                        summary: None,
                        error_code: None,
                        started_at_ms: *started_at_ms,
                        completed_at_ms: None,
                        duration_ms: None,
                        start_ref: None,
                        cancel_requested_at_ms: None,
                        checkpoint_git_ref: None,
                        checkpoint_diff_sha256: None,
                        checkpoint_error: None,
                    },
                );
            }
            DomainEvent::TurnCompleted {
                thread_id,
                turn_id,
                status,
                summary,
                error_code,
                quiet,
                duration_ms,
                completed_at_ms,
            } => {
                if let Some(turn) = self.turns.get_mut(turn_id) {
                    turn.status = if *status == TurnCompletionStatus::Succeeded {
                        TurnLifecycleStatus::AwaitingCheckpoint
                    } else {
                        TurnLifecycleStatus::from_completion(*status)
                    };
                    turn.summary.clone_from(summary);
                    turn.error_code = *error_code;
                    turn.quiet = *quiet;
                    turn.duration_ms = Some(*duration_ms);
                    turn.completed_at_ms = Some(*completed_at_ms);
                }
                if *status == TurnCompletionStatus::Succeeded {
                    self.pending_checkpoints.insert(thread_id.clone());
                }
            }
            DomainEvent::CheckpointCaptured {
                thread_id,
                turn_id,
                git_ref,
                diff_sha256,
                ..
            } => {
                self.pending_checkpoints.remove(thread_id);
                if let Some(turn) = self.turns.get_mut(turn_id) {
                    turn.checkpoint_git_ref = Some(git_ref.clone());
                    turn.checkpoint_diff_sha256 = Some(diff_sha256.clone());
                    turn.checkpoint_error = None;
                    if turn.status.holds_checkpoint_barrier() {
                        turn.status = TurnLifecycleStatus::Succeeded;
                    }
                }
            }
            DomainEvent::CheckpointFailed {
                thread_id,
                turn_id,
                error_code,
                message,
                ..
            } => {
                self.pending_checkpoints.insert(thread_id.clone());
                if let Some(turn) = self.turns.get_mut(turn_id) {
                    turn.status = TurnLifecycleStatus::CheckpointFailed;
                    turn.error_code = Some(*error_code);
                    turn.checkpoint_error = Some(message.clone());
                }
            }
            _ => {}
        }
    }

    fn apply_approval_event(&mut self, event: &DomainEvent) {
        match event {
            DomainEvent::ApprovalRequested { approval } => {
                self.approvals.insert(approval.id.clone(), approval.clone());
            }
            DomainEvent::ApprovalResolved {
                approval_id,
                decision,
                feedback,
                resolved_at_ms,
                ..
            } => {
                if let Some(approval) = self.approvals.get_mut(approval_id) {
                    approval.status = match decision {
                        ApprovalDecision::AllowOnce | ApprovalDecision::AllowAlways => {
                            ApprovalStatus::Approved
                        }
                        ApprovalDecision::Reject => ApprovalStatus::Rejected,
                    };
                    approval.decision = Some(*decision);
                    approval.feedback.clone_from(feedback);
                    approval.resolved_at_ms = Some(*resolved_at_ms);
                }
            }
            _ => {}
        }
    }

    /// Applies an entire [`Decision`] (events plus idempotency receipt) to this snapshot.
    pub fn apply_decision(&mut self, cmd: &DomainCommand, decision: &Decision) {
        match cmd {
            DomainCommand::CreateThread {
                thread_id,
                priority_class,
                ..
            } => {
                self.thread_priorities
                    .insert(thread_id.clone(), *priority_class);
            }
            DomainCommand::ForkThread {
                source_thread_id,
                new_thread_id,
                ..
            } => {
                let inherited = self.priority_of(source_thread_id);
                self.thread_priorities
                    .insert(new_thread_id.clone(), inherited);
            }
            _ => {}
        }
        if !decision.replayed {
            for event in &decision.events {
                self.apply_event(event);
            }
            for effect in &decision.effects {
                match &effect.payload {
                    OutboxEffectPayload::InterruptTurn {
                        turn_id: Some(turn_id),
                        requested_at_ms,
                        ..
                    } => {
                        if let Some(turn) = self.turns.get_mut(turn_id)
                            && turn.cancel_requested_at_ms.is_none()
                        {
                            turn.cancel_requested_at_ms = Some(*requested_at_ms);
                        }
                    }
                    OutboxEffectPayload::CaptureCheckpoint {
                        thread_id, turn_id, ..
                    } => {
                        self.pending_checkpoints.insert(thread_id.clone());
                        if let Some(turn) = self.turns.get_mut(turn_id)
                            && turn.status == TurnLifecycleStatus::CheckpointFailed
                        {
                            turn.status = TurnLifecycleStatus::AwaitingCheckpoint;
                            turn.checkpoint_error = None;
                            turn.error_code = None;
                        }
                    }
                    _ => {}
                }
            }
            self.receipts.insert(
                decision.command_id.clone(),
                RecordedReceipt {
                    method: decision.method,
                    fingerprint: cmd.fingerprint(),
                    receipt: decision.receipt.clone(),
                },
            );
        }
    }
}

/// Pure synchronous command decision engine with zero I/O.
#[derive(Debug, Default, Clone, Copy)]
pub struct Orchestrator;

impl Orchestrator {
    /// Evaluates `cmd` against `state` at `now_ms`, returning durable events and outbox effects.
    pub fn decide(
        state: &DomainSnapshot,
        cmd: DomainCommand,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let method = cmd.method();
        let command_id = cmd.command_id().clone();
        let fingerprint = cmd.fingerprint();

        if let Some(recorded) = state.receipts.get(&command_id) {
            if recorded.method == method && recorded.fingerprint == fingerprint {
                return Ok(Decision {
                    command_id,
                    method,
                    events: Vec::new(),
                    effects: Vec::new(),
                    receipt: recorded.receipt.clone(),
                    replayed: true,
                });
            }
            return Err(DomainError::IdempotencyConflict);
        }

        match cmd {
            DomainCommand::RegisterProject { .. }
            | DomainCommand::CreateWorkspace { .. }
            | DomainCommand::CreateThread { .. } => {
                Self::dispatch_setup_command(state, cmd, now_ms)
            }
            DomainCommand::ForkThread { .. } | DomainCommand::RevertThread { .. } => {
                Self::dispatch_branch_command(state, cmd, now_ms)
            }
            DomainCommand::SendPrompt { .. }
            | DomainCommand::SteerThread { .. }
            | DomainCommand::MutateQueue { .. }
            | DomainCommand::InterruptThread { .. }
            | DomainCommand::SetTriage { .. } => Self::dispatch_thread_command(state, cmd, now_ms),
            DomainCommand::RequestApproval { .. }
            | DomainCommand::ResolveApproval { .. }
            | DomainCommand::RecordTurnCompleted { .. }
            | DomainCommand::RecordCheckpointCaptured { .. }
            | DomainCommand::RecordCheckpointFailed { .. }
            | DomainCommand::RetryCheckpoint { .. }
            | DomainCommand::AppendContextEdit { .. }
            | DomainCommand::CommitGit { .. }
            | DomainCommand::OpenPr { .. } => Self::dispatch_lifecycle_command(state, cmd, now_ms),
        }
    }

    fn dispatch_setup_command(
        state: &DomainSnapshot,
        cmd: DomainCommand,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        match cmd {
            DomainCommand::RegisterProject {
                command_id,
                project_id,
                default_workspace_id,
                root_path,
                name,
                default_trust_mode,
                default_harness,
                harness_id,
            } => Self::decide_register_project(
                state,
                command_id,
                project_id,
                default_workspace_id,
                &root_path,
                name.as_deref(),
                default_trust_mode,
                default_harness,
                harness_id,
                now_ms,
            ),
            DomainCommand::CreateWorkspace {
                command_id,
                workspace_id,
                project_id,
                kind,
                name,
                path,
                branch,
                base_ref,
                trust_mode,
            } => Self::decide_create_workspace(
                state,
                command_id,
                workspace_id,
                project_id,
                kind,
                name.as_deref(),
                &path,
                branch,
                base_ref,
                trust_mode,
                now_ms,
            ),
            DomainCommand::CreateThread {
                command_id,
                thread_id,
                initial_turn_id,
                workspace_id,
                title,
                harness,
                harness_id,
                model,
                interaction_mode,
                activity_verbosity,
                parent_thread_id,
                group_id,
                initial_prompt,
                priority_class,
            } => Self::decide_create_thread(
                state,
                CreateThreadArgs {
                    command_id,
                    thread_id,
                    initial_turn_id,
                    workspace_id,
                    title,
                    harness,
                    harness_id,
                    model,
                    interaction_mode,
                    activity_verbosity,
                    parent_thread_id,
                    group_id,
                    initial_prompt,
                    priority_class,
                },
                now_ms,
            ),
            _ => Err(DomainError::InvalidParams("unexpected command dispatch")),
        }
    }

    fn dispatch_branch_command(
        state: &DomainSnapshot,
        cmd: DomainCommand,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        match cmd {
            DomainCommand::ForkThread {
                command_id,
                source_thread_id,
                new_thread_id,
                at_turn_id,
                title,
            } => Self::decide_fork_thread(
                state,
                command_id,
                source_thread_id,
                new_thread_id,
                at_turn_id,
                title.as_deref(),
                now_ms,
            ),
            DomainCommand::RevertThread {
                command_id,
                thread_id,
                target_turn_id,
                restore_files,
                checkpoint_ref,
                restored_files,
            } => Self::decide_revert_thread(
                state,
                RevertThreadArgs {
                    command_id,
                    thread_id,
                    target_turn_id,
                    restore_files,
                    checkpoint_ref,
                    restored_files,
                },
                now_ms,
            ),
            _ => Err(DomainError::InvalidParams("unexpected command dispatch")),
        }
    }

    fn dispatch_thread_command(
        state: &DomainSnapshot,
        cmd: DomainCommand,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        match cmd {
            DomainCommand::SendPrompt {
                command_id,
                thread_id,
                turn_id,
                queue_item_id,
                prompt,
                delivery_mode,
                interaction_mode,
                harness,
                harness_id,
                model,
                clear_model,
            } => Self::decide_send_prompt(
                state,
                SendPromptArgs {
                    command_id,
                    thread_id,
                    turn_id,
                    queue_item_id,
                    prompt,
                    delivery_mode,
                    interaction_mode,
                    harness,
                    harness_id,
                    model,
                    clear_model,
                },
                now_ms,
            ),
            DomainCommand::SteerThread {
                command_id,
                thread_id,
                prompt,
                queue_item_id,
            } => Self::decide_steer_thread(
                state,
                command_id,
                thread_id,
                &prompt,
                queue_item_id.as_deref(),
                now_ms,
            ),
            DomainCommand::MutateQueue {
                command_id,
                thread_id,
                op,
                prompt,
                queue_item_id,
                target_index,
            } => Self::decide_mutate_queue(
                state,
                command_id,
                thread_id,
                op,
                prompt.as_deref(),
                queue_item_id,
                target_index,
                now_ms,
            ),
            DomainCommand::InterruptThread {
                command_id,
                thread_id,
                reason,
            } => Self::decide_interrupt_thread(state, command_id, thread_id, reason, now_ms),
            DomainCommand::SetTriage {
                command_id,
                thread_id,
                pinned,
                settled,
                archived,
                snoozed,
                snoozed_until_ms,
                mark_visited,
                interaction_mode,
                activity_verbosity,
                title,
            } => Self::decide_set_triage(
                state,
                SetTriageArgs {
                    command_id,
                    thread_id,
                    pinned,
                    settled,
                    archived,
                    snoozed,
                    snoozed_until_ms,
                    mark_visited,
                    interaction_mode,
                    activity_verbosity,
                    title,
                },
                now_ms,
            ),
            _ => Err(DomainError::InvalidParams("unexpected command dispatch")),
        }
    }

    fn dispatch_lifecycle_command(
        state: &DomainSnapshot,
        cmd: DomainCommand,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        match cmd {
            DomainCommand::RequestApproval {
                command_id,
                approval,
            } => Self::decide_request_approval(state, command_id, approval, now_ms),
            DomainCommand::ResolveApproval {
                command_id,
                approval_id,
                decision,
                feedback,
                resolved_by,
            } => Self::decide_resolve_approval(
                state,
                command_id,
                approval_id,
                decision,
                feedback,
                resolved_by,
                now_ms,
            ),
            DomainCommand::RecordTurnCompleted {
                command_id,
                thread_id,
                turn_id,
                status,
                summary,
                error_code,
                quiet,
                duration_ms,
            } => Self::decide_record_turn_completed(
                state,
                RecordTurnCompletedArgs {
                    command_id,
                    thread_id,
                    turn_id,
                    status,
                    summary,
                    error_code,
                    quiet,
                    duration_ms,
                },
                now_ms,
            ),
            DomainCommand::RecordCheckpointCaptured { .. }
            | DomainCommand::RecordCheckpointFailed { .. }
            | DomainCommand::RetryCheckpoint { .. } => {
                Self::dispatch_checkpoint_command(state, cmd, now_ms)
            }
            DomainCommand::AppendContextEdit { .. }
            | DomainCommand::CommitGit { .. }
            | DomainCommand::OpenPr { .. } => {
                Self::dispatch_vcs_and_edit_command(state, cmd, now_ms)
            }
            _ => Err(DomainError::InvalidParams("unexpected command dispatch")),
        }
    }

    fn dispatch_checkpoint_command(
        state: &DomainSnapshot,
        cmd: DomainCommand,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        match cmd {
            DomainCommand::RecordCheckpointCaptured {
                command_id,
                thread_id,
                turn_id,
                git_ref,
                diff_sha256,
                files_changed,
                insertions,
                deletions,
                excluded_base_drift_files,
                skipped_non_git,
                next_turn_id,
            } => Self::decide_record_checkpoint_captured(
                state,
                RecordCheckpointArgs {
                    command_id,
                    thread_id,
                    turn_id,
                    git_ref,
                    diff_sha256,
                    files_changed,
                    insertions,
                    deletions,
                    excluded_base_drift_files,
                    skipped_non_git,
                    next_turn_id,
                },
                now_ms,
            ),
            DomainCommand::RecordCheckpointFailed {
                command_id,
                thread_id,
                turn_id,
                error_code,
                message,
                failed_at_ms,
            } => Self::decide_record_checkpoint_failed(
                state,
                command_id,
                thread_id,
                turn_id,
                error_code,
                &message,
                failed_at_ms,
            ),
            DomainCommand::RetryCheckpoint {
                command_id,
                thread_id,
                turn_id,
                requested_at_ms,
            } => Self::decide_retry_checkpoint(
                state,
                command_id,
                thread_id,
                turn_id,
                requested_at_ms,
            ),
            _ => Err(DomainError::InvalidParams("unexpected command dispatch")),
        }
    }

    fn dispatch_vcs_and_edit_command(
        state: &DomainSnapshot,
        cmd: DomainCommand,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        match cmd {
            DomainCommand::AppendContextEdit {
                command_id,
                thread_id,
                edit_id,
                target_item_id,
                op,
                replacement_text,
            } => Self::decide_append_context_edit(
                state,
                command_id,
                thread_id,
                edit_id,
                target_item_id,
                op,
                replacement_text,
                now_ms,
            ),
            DomainCommand::CommitGit {
                command_id,
                workspace_id,
                thread_id,
                message,
                stage_all,
                paths,
                push,
            } => Self::decide_commit_git(
                state,
                command_id,
                workspace_id,
                thread_id,
                message,
                stage_all,
                paths,
                push,
            ),
            DomainCommand::OpenPr {
                command_id,
                workspace_id,
                thread_id,
                title,
                body,
                base_branch,
                draft,
                push_first,
            } => Self::decide_open_pr(
                state,
                command_id,
                workspace_id,
                thread_id,
                title,
                body,
                base_branch,
                draft,
                push_first,
            ),
            _ => Err(DomainError::InvalidParams("unexpected command dispatch")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_register_project(
        state: &DomainSnapshot,
        command_id: CommandId,
        project_id: ProjectId,
        default_workspace_id: WorkspaceId,
        root_path: &str,
        name: Option<&str>,
        default_trust_mode: Option<TrustMode>,
        default_harness: Option<HarnessKind>,
        harness_id: Option<String>,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let trimmed_root = root_path.trim();
        if trimmed_root.is_empty() {
            return Err(DomainError::InvalidParams("root_path must not be empty"));
        }
        let harness_id = normalize_harness_id(harness_id)?;

        if let Some(existing) = state
            .projects
            .values()
            .find(|p| p.root_path == trimmed_root)
            && let Some(ws) = state
                .workspaces
                .values()
                .find(|w| w.project_id == existing.id && w.kind == WorkspaceKind::LocalDir)
        {
            return Ok(Decision {
                command_id,
                method: "project.register",
                events: Vec::new(),
                effects: Vec::new(),
                receipt: DecisionReceipt::ProjectRegistered {
                    project: existing.clone(),
                    default_workspace: ws.clone(),
                    already_registered: true,
                },
                replayed: false,
            });
        }

        if state.projects.contains_key(&project_id) {
            return Err(DomainError::Conflict("project_id already exists"));
        }

        let derived_name = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| default_name_from_path(trimmed_root), ToOwned::to_owned);

        let project = Project {
            id: project_id.clone(),
            name: derived_name.clone(),
            root_path: trimmed_root.to_owned(),
            default_branch: None,
            default_trust_mode: default_trust_mode.unwrap_or(TrustMode::NativeLocal),
            default_harness: default_harness.unwrap_or(HarnessKind::Mock),
            harness_id,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        let default_workspace = Workspace {
            id: default_workspace_id,
            project_id,
            name: derived_name,
            kind: WorkspaceKind::LocalDir,
            trust_mode: WorkspaceKind::LocalDir.required_trust_mode(),
            path: trimmed_root.to_owned(),
            branch: None,
            base_ref: None,
            archived: false,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        Ok(Decision {
            command_id,
            method: "project.register",
            events: vec![
                DomainEvent::ProjectRegistered {
                    project: project.clone(),
                },
                DomainEvent::WorkspaceCreated {
                    workspace: default_workspace.clone(),
                },
            ],
            effects: Vec::new(),
            receipt: DecisionReceipt::ProjectRegistered {
                project,
                default_workspace,
                already_registered: false,
            },
            replayed: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_create_workspace(
        state: &DomainSnapshot,
        command_id: CommandId,
        workspace_id: WorkspaceId,
        project_id: ProjectId,
        kind: WorkspaceKind,
        name: Option<&str>,
        path: &str,
        branch: Option<String>,
        base_ref: Option<String>,
        trust_mode: Option<TrustMode>,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        if !state.projects.contains_key(&project_id) {
            return Err(DomainError::NotFound { entity: "project" });
        }
        if state.workspaces.contains_key(&workspace_id) {
            return Err(DomainError::Conflict("workspace_id already exists"));
        }
        let trimmed_path = path.trim();
        if trimmed_path.is_empty() {
            return Err(DomainError::InvalidParams(
                "workspace path must not be empty",
            ));
        }

        let required = kind.required_trust_mode();
        let resolved_trust = trust_mode.unwrap_or(required);
        if resolved_trust != required {
            return Err(DomainError::TrustBoundaryViolation(
                "workspace kind does not permit requested trust_mode",
            ));
        }

        let ws_name = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| branch.clone())
            .unwrap_or_else(|| default_name_from_path(trimmed_path));

        let workspace = Workspace {
            id: workspace_id,
            project_id,
            name: ws_name,
            kind,
            trust_mode: resolved_trust,
            path: trimmed_path.to_owned(),
            branch,
            base_ref,
            archived: false,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        Ok(Decision {
            command_id,
            method: "workspace.create",
            events: vec![DomainEvent::WorkspaceCreated {
                workspace: workspace.clone(),
            }],
            effects: Vec::new(),
            receipt: DecisionReceipt::WorkspaceCreated { workspace },
            replayed: false,
        })
    }

    fn decide_create_thread(
        state: &DomainSnapshot,
        args: CreateThreadArgs,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let workspace = state
            .workspaces
            .get(&args.workspace_id)
            .ok_or(DomainError::NotFound {
                entity: "workspace",
            })?;
        if workspace.archived {
            return Err(DomainError::Conflict("workspace is archived"));
        }
        if state.threads.contains_key(&args.thread_id) {
            return Err(DomainError::Conflict("thread_id already exists"));
        }
        if let Some(ref parent_id) = args.parent_thread_id
            && !state.threads.contains_key(parent_id)
        {
            return Err(DomainError::NotFound {
                entity: "parent_thread",
            });
        }
        let project = state
            .projects
            .get(&workspace.project_id)
            .ok_or(DomainError::NotFound { entity: "project" })?;

        let harness_id = resolve_thread_harness_id(project, args.harness, args.harness_id)?;
        let harness = harness_id.as_deref().map_or_else(
            || args.harness.unwrap_or(project.default_harness),
            HarnessKind::from_harness_id,
        );
        let interaction_mode = args.interaction_mode.unwrap_or_default();
        check_interaction_mode_support(harness, harness_id.as_deref(), interaction_mode)?;
        let activity_verbosity = args.activity_verbosity.unwrap_or_default();
        let initial_prompt = args
            .initial_prompt
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());

        if initial_prompt.is_some() {
            check_priority_admission(state, args.priority_class)?;
        }

        let start_turn = match (&initial_prompt, args.initial_turn_id) {
            (Some(prompt), Some(turn_id)) => Some((prompt.clone(), turn_id)),
            (Some(_), None) => {
                return Err(DomainError::InvalidParams(
                    "initial_turn_id is required when initial_prompt is provided",
                ));
            }
            (None, _) => None,
        };

        let title = args
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || {
                    initial_prompt
                        .as_deref()
                        .map_or_else(|| "New thread".to_owned(), title_from_prompt)
                },
                ToOwned::to_owned,
            );

        let thread = build_new_thread(
            state.working_shelf_enabled,
            workspace,
            args.thread_id.clone(),
            args.parent_thread_id,
            args.group_id,
            title,
            harness,
            harness_id,
            args.model.clone(),
            interaction_mode,
            activity_verbosity,
            start_turn.as_ref().map(|(_, id)| id.clone()),
            now_ms,
        );

        let mut events = vec![DomainEvent::ThreadCreated {
            thread: thread.clone(),
        }];
        let mut effects = Vec::new();
        let started_turn_id = attach_initial_turn(
            &mut events,
            &mut effects,
            &thread,
            start_turn,
            harness,
            args.model,
            interaction_mode,
            now_ms,
        );

        Ok(Decision {
            command_id: args.command_id,
            method: "thread.create",
            events,
            effects,
            receipt: DecisionReceipt::ThreadCreated {
                thread,
                turn_id: started_turn_id,
            },
            replayed: false,
        })
    }

    fn decide_fork_thread(
        state: &DomainSnapshot,
        command_id: CommandId,
        source_thread_id: ThreadId,
        new_thread_id: ThreadId,
        at_turn_id: Option<TurnId>,
        title: Option<&str>,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let source = state
            .threads
            .get(&source_thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;
        let workspace =
            state
                .workspaces
                .get(&source.workspace_id)
                .ok_or(DomainError::NotFound {
                    entity: "workspace",
                })?;
        if workspace.archived {
            return Err(DomainError::Conflict("workspace is archived"));
        }
        if state.threads.contains_key(&new_thread_id) {
            return Err(DomainError::Conflict("thread_id already exists"));
        }
        if let Some(ref turn_id) = at_turn_id {
            let turn_belongs = state
                .turns
                .get(turn_id)
                .is_some_and(|t| t.thread_id == source_thread_id);
            if !turn_belongs {
                return Err(DomainError::NotFound { entity: "turn" });
            }
        }

        let resolved_title = title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("Fork of {}", source.title), ToOwned::to_owned);

        let mut forked = build_new_thread(
            state.working_shelf_enabled,
            workspace,
            new_thread_id,
            Some(source_thread_id.clone()),
            source.group_id.clone(),
            resolved_title,
            source.harness,
            source.harness_id.clone(),
            source.model.clone(),
            source.interaction_mode,
            source.activity_verbosity,
            None,
            now_ms,
        );
        forked.project_id.clone_from(&source.project_id);
        forked.trust_mode = source.trust_mode;

        let mut events = vec![DomainEvent::ThreadCreated {
            thread: forked.clone(),
        }];
        if let Some(point) = at_turn_id.as_ref().or(source.latest_turn_id.as_ref()) {
            events.push(DomainEvent::TurnMessage {
                thread_id: forked.id.clone(),
                turn_id: point.clone(),
                item_id: format!("fork_{command_id}"),
                role: MessageRole::System,
                content: format!("Forked from thread {source_thread_id} at turn {point}"),
                created_at_ms: now_ms,
            });
        }
        Ok(Decision {
            command_id,
            method: "thread.fork",
            events,
            effects: Vec::new(),
            receipt: DecisionReceipt::ThreadForked {
                thread: forked,
                source_thread_id,
                at_turn_id,
            },
            replayed: false,
        })
    }

    fn decide_revert_thread(
        state: &DomainSnapshot,
        args: RevertThreadArgs,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let existing = state
            .threads
            .get(&args.thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;
        if existing.archived {
            return Err(DomainError::Conflict("cannot revert archived thread"));
        }
        if state.active_turn_for(&args.thread_id).is_some() {
            return Err(DomainError::Conflict(
                "cannot revert thread while a turn is active",
            ));
        }
        if state.pending_checkpoints.contains(&args.thread_id) {
            return Err(DomainError::CheckpointBarrierPending);
        }
        if existing.has_pending_approval || state.has_pending_approval(&args.thread_id) {
            return Err(DomainError::ApprovalPending);
        }
        let target_turn = state
            .turns
            .get(&args.target_turn_id)
            .filter(|t| t.thread_id == args.thread_id)
            .ok_or(DomainError::NotFound { entity: "turn" })?;
        if args.restore_files
            && args
                .checkpoint_ref
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
        {
            return Err(DomainError::InvalidParams(
                "checkpoint_ref is required when restore_files is true",
            ));
        }

        let (events, updated) = build_revert_events(state, existing, target_turn, &args, now_ms);

        Ok(Decision {
            command_id: args.command_id,
            method: "thread.revert",
            events,
            effects: Vec::new(),
            receipt: DecisionReceipt::ThreadReverted {
                thread: updated,
                target_turn_id: args.target_turn_id,
                restore_files: args.restore_files,
                checkpoint_ref: args.checkpoint_ref,
                restored_files: args.restored_files,
            },
            replayed: false,
        })
    }

    fn decide_send_prompt(
        state: &DomainSnapshot,
        args: SendPromptArgs,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let existing = state
            .threads
            .get(&args.thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;
        if existing.archived {
            return Err(DomainError::Conflict(
                "cannot send prompt to archived thread",
            ));
        }
        let prompt = args.prompt.trim().to_owned();
        if prompt.is_empty() {
            return Err(DomainError::InvalidParams("prompt must not be empty"));
        }
        if existing.has_pending_approval || state.has_pending_approval(&args.thread_id) {
            return Err(DomainError::ApprovalPending);
        }

        let normalized_harness_id = normalize_harness_id(args.harness_id.clone())?;
        let effective_harness = normalized_harness_id.as_deref().map_or_else(
            || args.harness.unwrap_or(existing.harness),
            HarnessKind::from_harness_id,
        );
        let effective_interaction_mode = args.interaction_mode.unwrap_or(existing.interaction_mode);
        let effective_harness_id =
            resolve_effective_harness_id(existing, args.harness, normalized_harness_id.as_deref());
        check_interaction_mode_support(
            effective_harness,
            effective_harness_id,
            effective_interaction_mode,
        )?;

        let normalized_model = args
            .model
            .clone()
            .map(|m| m.trim().to_owned())
            .filter(|m| !m.is_empty());
        if args.clear_model && normalized_model.is_some() {
            return Err(DomainError::InvalidParams(
                "cannot set both model and clear_model",
            ));
        }

        let queued_harness = args.harness.or_else(|| {
            normalized_harness_id
                .as_deref()
                .map(HarnessKind::from_harness_id)
        });

        if state.pending_checkpoints.contains(&args.thread_id)
            || state.active_turn_for(&args.thread_id).is_some()
        {
            return decide_busy_send_prompt(
                state,
                existing,
                BusySendPrompt {
                    command_id: args.command_id,
                    thread_id: args.thread_id,
                    queue_item_id: args.queue_item_id,
                    prompt,
                    delivery_mode: args.delivery_mode,
                    effective_interaction_mode,
                    queued_harness,
                    harness_id: normalized_harness_id,
                    model: normalized_model,
                    clear_model: args.clear_model,
                },
                now_ms,
            );
        }

        check_priority_admission(state, state.priority_of(&args.thread_id))?;
        let args = SendPromptArgs {
            harness: Some(effective_harness),
            harness_id: normalized_harness_id,
            model: normalized_model,
            ..args
        };
        Ok(start_turn_on_thread(state, existing, args, prompt, now_ms))
    }

    fn decide_steer_thread(
        state: &DomainSnapshot,
        command_id: CommandId,
        thread_id: ThreadId,
        prompt: &str,
        queue_item_id: Option<&str>,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let existing = state
            .threads
            .get(&thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;
        if existing.archived {
            return Err(DomainError::Conflict("cannot steer archived thread"));
        }
        if existing.has_pending_approval || state.has_pending_approval(&thread_id) {
            return Err(DomainError::ApprovalPending);
        }
        if state.pending_checkpoints.contains(&thread_id) {
            return Err(DomainError::CheckpointBarrierPending);
        }
        let prompt = prompt.trim().to_owned();
        if prompt.is_empty() {
            return Err(DomainError::InvalidParams("steer prompt must not be empty"));
        }
        if !existing
            .harness
            .capabilities_for(existing.harness_id.as_deref())
            .supports_steer
        {
            return Err(DomainError::UnsupportedCapability(
                "harness does not support mid-turn steering; use 'thread.queue' or delivery_mode 'queue' instead",
            ));
        }
        let Some(active_turn) = state.active_turn_for(&thread_id) else {
            return Err(DomainError::Conflict("thread has no active turn to steer"));
        };
        if !active_turn
            .harness
            .capabilities_for(existing.harness_id.as_deref())
            .supports_steer
        {
            return Err(DomainError::UnsupportedCapability(
                "active harness does not support mid-turn steering; use 'thread.queue' or delivery_mode 'queue' instead",
            ));
        }

        let mut events = Vec::new();
        let mut promoted = None;

        if let Some(item_id) = queue_item_id {
            let mut updated = existing.clone();
            let before = updated.queue.len();
            updated.queue.retain(|item| item.queue_item_id != item_id);
            if updated.queue.len() == before {
                return Err(DomainError::NotFound {
                    entity: "queue_item",
                });
            }
            updated.updated_at_ms = now_ms;
            let queue = updated.queue.clone();
            events.push(DomainEvent::TurnQueueUpdated {
                thread_id: thread_id.clone(),
                queue,
            });
            events.push(DomainEvent::ThreadUpdated { thread: updated });
            promoted = Some(item_id.to_owned());
        }

        events.push(steer_message(active_turn, &command_id, &prompt, now_ms));
        Ok(Decision {
            command_id,
            method: "thread.steer",
            events,
            effects: vec![OutboxEffect {
                lane: OutboxLane::ProviderTurn,
                thread_id: Some(thread_id.clone()),
                payload: OutboxEffectPayload::SteerTurn {
                    thread_id: thread_id.clone(),
                    turn_id: Some(active_turn.id.clone()),
                    prompt,
                },
            }],
            receipt: DecisionReceipt::ThreadSteered {
                thread_id,
                accepted: true,
                promoted_queue_item_id: promoted,
            },
            replayed: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_mutate_queue(
        state: &DomainSnapshot,
        command_id: CommandId,
        thread_id: ThreadId,
        op: QueueOp,
        prompt: Option<&str>,
        queue_item_id: Option<String>,
        target_index: Option<usize>,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let existing = state
            .threads
            .get(&thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;
        if existing.archived {
            return Err(DomainError::Conflict(
                "cannot mutate queue on archived thread",
            ));
        }

        if op == QueueOp::Enqueue {
            check_interaction_mode_support(
                existing.harness,
                existing.harness_id.as_deref(),
                existing.interaction_mode,
            )?;
        }

        let mut updated = existing.clone();
        let mut events = apply_queue_op(
            &mut updated.queue,
            &thread_id,
            op,
            prompt,
            queue_item_id,
            target_index,
            existing.interaction_mode,
            existing.harness_id.clone(),
            now_ms,
        )?;

        updated.updated_at_ms = now_ms;
        let queue = updated.queue.clone();
        events.push(DomainEvent::TurnQueueUpdated {
            thread_id: thread_id.clone(),
            queue: queue.clone(),
        });
        events.push(DomainEvent::ThreadUpdated { thread: updated });

        Ok(Decision {
            command_id,
            method: "thread.queue",
            events,
            effects: Vec::new(),
            receipt: DecisionReceipt::QueueUpdated { thread_id, queue },
            replayed: false,
        })
    }

    fn decide_interrupt_thread(
        state: &DomainSnapshot,
        command_id: CommandId,
        thread_id: ThreadId,
        reason: Option<String>,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let existing = state
            .threads
            .get(&thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;
        if existing.archived {
            return Err(DomainError::Conflict("cannot interrupt archived thread"));
        }

        let active_turn_id = state.active_turn_for(&thread_id).map(|t| t.id.clone());
        let accepted = active_turn_id.is_some();
        let effects = if accepted {
            vec![OutboxEffect {
                lane: OutboxLane::Cancel,
                thread_id: Some(thread_id.clone()),
                payload: OutboxEffectPayload::InterruptTurn {
                    thread_id: thread_id.clone(),
                    turn_id: active_turn_id.clone(),
                    reason,
                    requested_at_ms: now_ms,
                },
            }]
        } else {
            Vec::new()
        };

        Ok(Decision {
            command_id,
            method: "thread.interrupt",
            events: Vec::new(),
            effects,
            receipt: DecisionReceipt::ThreadInterrupted {
                thread_id,
                interrupted_turn_id: active_turn_id,
                accepted,
            },
            replayed: false,
        })
    }

    fn decide_set_triage(
        state: &DomainSnapshot,
        args: SetTriageArgs,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let existing = state
            .threads
            .get(&args.thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;
        let mut updated = existing.clone();

        if let Some(pinned) = args.pinned {
            updated.pinned = pinned;
        }
        if let Some(settled) = args.settled {
            updated.settled = settled;
        }
        if let Some(archived) = args.archived {
            updated.archived = archived;
        }
        if let Some(snoozed) = args.snoozed {
            updated.snoozed = snoozed;
            if !snoozed {
                updated.snoozed_until_ms = None;
            }
        }
        if let Some(until) = args.snoozed_until_ms {
            updated.snoozed = true;
            updated.snoozed_until_ms = Some(until);
        }
        if updated.snoozed || updated.archived {
            updated.woke = false;
        } else if existing.snoozed
            && args.settled != Some(true)
            && args.pinned != Some(true)
            && !args.mark_visited
        {
            updated.woke = true;
        }
        if args.mark_visited {
            updated.last_visited_at_ms = Some(now_ms);
            updated.has_unseen_completion = false;
            updated.has_unseen_failure = false;
            updated.woke = false;
        }
        if let Some(mode) = args.interaction_mode {
            check_interaction_mode_support(updated.harness, updated.harness_id.as_deref(), mode)?;
            updated.interaction_mode = mode;
        }
        if let Some(verbosity) = args.activity_verbosity {
            updated.activity_verbosity = verbosity;
        }
        if let Some(title) = args.title {
            let trimmed = title.trim();
            if trimmed.is_empty() {
                return Err(DomainError::InvalidParams("title must not be empty"));
            }
            trimmed.clone_into(&mut updated.title);
        }

        updated.updated_at_ms = now_ms;
        updated.recompute_section(state.working_shelf_enabled);

        Ok(Decision {
            command_id: args.command_id,
            method: "thread.set_triage",
            events: vec![DomainEvent::ThreadUpdated {
                thread: updated.clone(),
            }],
            effects: Vec::new(),
            receipt: DecisionReceipt::TriageUpdated { thread: updated },
            replayed: false,
        })
    }

    fn decide_request_approval(
        state: &DomainSnapshot,
        command_id: CommandId,
        mut approval: ApprovalRequest,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let existing = state
            .threads
            .get(&approval.thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;
        if state.approvals.contains_key(&approval.id) {
            return Err(DomainError::Conflict("approval_id already exists"));
        }
        approval.status = ApprovalStatus::Pending;
        approval.decision = None;
        approval.resolved_at_ms = None;

        let mut updated = existing.clone();
        updated.has_pending_approval = true;
        updated.status = ThreadStatus::Approval;
        updated.settled = false;
        updated.updated_at_ms = now_ms;
        updated.recompute_section(state.working_shelf_enabled);

        Ok(Decision {
            command_id,
            method: "internal.approval_request",
            events: vec![
                DomainEvent::ApprovalRequested {
                    approval: approval.clone(),
                },
                DomainEvent::ThreadUpdated { thread: updated },
            ],
            effects: Vec::new(),
            receipt: DecisionReceipt::ApprovalRequested { approval },
            replayed: false,
        })
    }

    fn decide_resolve_approval(
        state: &DomainSnapshot,
        command_id: CommandId,
        approval_id: ApprovalId,
        decision: ApprovalDecision,
        feedback: Option<String>,
        resolved_by: Option<String>,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let existing_approval = state
            .approvals
            .get(&approval_id)
            .ok_or(DomainError::NotFound { entity: "approval" })?;
        if existing_approval.status != ApprovalStatus::Pending {
            return Err(DomainError::Conflict("approval is already resolved"));
        }

        let existing_thread = state
            .threads
            .get(&existing_approval.thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;

        let mut resolved = existing_approval.clone();
        resolved.status = match decision {
            ApprovalDecision::AllowOnce | ApprovalDecision::AllowAlways => ApprovalStatus::Approved,
            ApprovalDecision::Reject => ApprovalStatus::Rejected,
        };
        resolved.decision = Some(decision);
        resolved.feedback.clone_from(&feedback);
        resolved.resolved_at_ms = Some(now_ms);

        let still_has_pending = state.approvals.values().any(|a| {
            a.thread_id == existing_thread.id
                && a.id != approval_id
                && a.status == ApprovalStatus::Pending
        });

        let mut updated_thread = existing_thread.clone();
        updated_thread.has_pending_approval = still_has_pending;
        updated_thread.status = if still_has_pending {
            ThreadStatus::Approval
        } else if state.active_turn_for(&existing_thread.id).is_some() {
            ThreadStatus::Working
        } else if state.pending_checkpoints.contains(&existing_thread.id) {
            ThreadStatus::Waiting
        } else {
            ThreadStatus::Ready
        };
        updated_thread.updated_at_ms = now_ms;
        updated_thread.recompute_section(state.working_shelf_enabled);

        Ok(Decision {
            command_id,
            method: "approval.resolve",
            events: vec![
                DomainEvent::ApprovalResolved {
                    approval_id: approval_id.clone(),
                    thread_id: existing_thread.id.clone(),
                    turn_id: resolved.turn_id.clone(),
                    decision,
                    feedback: feedback.clone(),
                    resolved_by,
                    resolved_at_ms: now_ms,
                },
                DomainEvent::ThreadUpdated {
                    thread: updated_thread,
                },
            ],
            effects: vec![OutboxEffect {
                lane: OutboxLane::ProviderTurn,
                thread_id: Some(existing_thread.id.clone()),
                payload: OutboxEffectPayload::ForwardApprovalResolution {
                    approval_id,
                    thread_id: existing_thread.id.clone(),
                    decision,
                    feedback,
                },
            }],
            receipt: DecisionReceipt::ApprovalResolved { approval: resolved },
            replayed: false,
        })
    }

    fn decide_record_turn_completed(
        state: &DomainSnapshot,
        args: RecordTurnCompletedArgs,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let existing_thread = state
            .threads
            .get(&args.thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;
        let existing_turn = state
            .turns
            .get(&args.turn_id)
            .ok_or(DomainError::NotFound { entity: "turn" })?;
        if existing_turn.thread_id != args.thread_id {
            return Err(DomainError::Conflict("turn does not belong to thread"));
        }
        if !existing_turn.status.is_active() {
            return Err(DomainError::Conflict("turn is already completed"));
        }

        let mut updated_thread = existing_thread.clone();
        updated_thread.latest_turn_quiet = args.quiet;
        updated_thread.last_completed_at_ms = Some(now_ms);
        updated_thread.updated_at_ms = now_ms;

        let mut effects = Vec::new();

        match args.status {
            TurnCompletionStatus::Succeeded => {
                if !args.quiet {
                    updated_thread.has_unseen_completion = true;
                }
                updated_thread.status = if updated_thread.has_pending_approval {
                    ThreadStatus::Approval
                } else {
                    ThreadStatus::Waiting
                };
                effects.push(OutboxEffect {
                    lane: OutboxLane::Checkpoint,
                    thread_id: Some(args.thread_id.clone()),
                    payload: OutboxEffectPayload::CaptureCheckpoint {
                        thread_id: args.thread_id.clone(),
                        turn_id: args.turn_id.clone(),
                        workspace_id: existing_thread.workspace_id.clone(),
                    },
                });
            }
            TurnCompletionStatus::Failed | TurnCompletionStatus::Blocked => {
                updated_thread.has_unseen_failure = true;
                updated_thread.last_failure_at_ms = Some(now_ms);
                updated_thread.status = if updated_thread.has_pending_approval {
                    ThreadStatus::Approval
                } else {
                    ThreadStatus::Failed
                };
            }
            TurnCompletionStatus::Limited => {
                updated_thread.status = if updated_thread.has_pending_approval {
                    ThreadStatus::Approval
                } else {
                    ThreadStatus::Limited
                };
            }
            TurnCompletionStatus::Interrupted => {
                updated_thread.status = if updated_thread.has_pending_approval {
                    ThreadStatus::Approval
                } else {
                    ThreadStatus::Ready
                };
            }
        }

        updated_thread.recompute_section(state.working_shelf_enabled);

        Ok(Decision {
            command_id: args.command_id,
            method: "internal.turn_completed",
            events: vec![
                DomainEvent::TurnCompleted {
                    thread_id: args.thread_id.clone(),
                    turn_id: args.turn_id.clone(),
                    status: args.status,
                    summary: args.summary,
                    error_code: args.error_code,
                    quiet: args.quiet,
                    duration_ms: args.duration_ms,
                    completed_at_ms: now_ms,
                },
                DomainEvent::ThreadUpdated {
                    thread: updated_thread,
                },
            ],
            effects,
            receipt: DecisionReceipt::TurnCompleted {
                thread_id: args.thread_id,
                turn_id: args.turn_id,
            },
            replayed: false,
        })
    }

    fn decide_record_checkpoint_captured(
        state: &DomainSnapshot,
        args: RecordCheckpointArgs,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        let existing_thread = state
            .threads
            .get(&args.thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;
        let turn = state
            .turns
            .get(&args.turn_id)
            .ok_or(DomainError::NotFound { entity: "turn" })?;
        if turn.thread_id != args.thread_id {
            return Err(DomainError::Conflict("turn does not belong to thread"));
        }
        if !turn.status.holds_checkpoint_barrier() {
            return Err(DomainError::Conflict(
                "turn is not awaiting checkpoint capture",
            ));
        }

        let mut updated_thread = existing_thread.clone();
        if turn.status == TurnLifecycleStatus::CheckpointFailed {
            updated_thread.has_unseen_failure = false;
        }
        if matches!(
            updated_thread.status,
            ThreadStatus::Waiting | ThreadStatus::Failed
        ) {
            updated_thread.status = if updated_thread.has_pending_approval {
                ThreadStatus::Approval
            } else {
                ThreadStatus::Ready
            };
        }
        updated_thread.updated_at_ms = now_ms;

        let mut events = vec![DomainEvent::CheckpointCaptured {
            thread_id: args.thread_id.clone(),
            turn_id: args.turn_id.clone(),
            git_ref: args.git_ref,
            diff_sha256: args.diff_sha256,
            files_changed: args.files_changed,
            insertions: args.insertions,
            deletions: args.deletions,
            excluded_base_drift_files: args.excluded_base_drift_files,
            skipped_non_git: args.skipped_non_git.then_some(true),
            captured_at_ms: now_ms,
        }];
        let mut effects = Vec::new();

        let started_next_turn_id = progress_queued_turn_after_checkpoint(
            state,
            &mut updated_thread,
            args.next_turn_id,
            now_ms,
            &mut events,
            &mut effects,
        );

        updated_thread.recompute_section(state.working_shelf_enabled);
        events.push(DomainEvent::ThreadUpdated {
            thread: updated_thread,
        });

        Ok(Decision {
            command_id: args.command_id,
            method: "internal.checkpoint_captured",
            events,
            effects,
            receipt: DecisionReceipt::CheckpointCaptured {
                thread_id: args.thread_id,
                turn_id: args.turn_id,
                started_next_turn_id,
            },
            replayed: false,
        })
    }

    fn decide_record_checkpoint_failed(
        state: &DomainSnapshot,
        command_id: CommandId,
        thread_id: ThreadId,
        turn_id: TurnId,
        error_code: RpcErrorCode,
        message: &str,
        failed_at_ms: u64,
    ) -> Result<Decision, DomainError> {
        let existing_thread = state
            .threads
            .get(&thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;
        let turn = state
            .turns
            .get(&turn_id)
            .ok_or(DomainError::NotFound { entity: "turn" })?;
        if turn.thread_id != thread_id {
            return Err(DomainError::Conflict("turn does not belong to thread"));
        }
        if !turn.status.holds_checkpoint_barrier() {
            return Err(DomainError::Conflict(
                "turn is not awaiting checkpoint capture",
            ));
        }

        let trimmed_msg = message.trim();
        let clean_msg = if trimmed_msg.is_empty() {
            "checkpoint capture failed".to_owned()
        } else {
            trimmed_msg.to_owned()
        };

        let mut updated_thread = existing_thread.clone();
        updated_thread.has_unseen_failure = true;
        updated_thread.last_failure_at_ms = Some(failed_at_ms);
        updated_thread.status = if updated_thread.has_pending_approval {
            ThreadStatus::Approval
        } else {
            ThreadStatus::Failed
        };
        updated_thread.updated_at_ms = failed_at_ms;
        updated_thread.recompute_section(state.working_shelf_enabled);

        Ok(Decision {
            command_id,
            method: "internal.checkpoint_failed",
            events: vec![
                DomainEvent::CheckpointFailed {
                    thread_id: thread_id.clone(),
                    turn_id: turn_id.clone(),
                    error_code,
                    message: clean_msg,
                    failed_at_ms,
                },
                DomainEvent::ThreadUpdated {
                    thread: updated_thread,
                },
            ],
            effects: Vec::new(),
            receipt: DecisionReceipt::CheckpointFailed {
                thread_id,
                turn_id,
                error_code,
            },
            replayed: false,
        })
    }

    fn decide_retry_checkpoint(
        state: &DomainSnapshot,
        command_id: CommandId,
        thread_id: ThreadId,
        turn_id: TurnId,
        requested_at_ms: u64,
    ) -> Result<Decision, DomainError> {
        let existing_thread = state
            .threads
            .get(&thread_id)
            .ok_or(DomainError::NotFound { entity: "thread" })?;
        if existing_thread.archived {
            return Err(DomainError::Conflict(
                "cannot retry checkpoint on archived thread",
            ));
        }
        let turn = state
            .turns
            .get(&turn_id)
            .ok_or(DomainError::NotFound { entity: "turn" })?;
        if turn.thread_id != thread_id {
            return Err(DomainError::Conflict("turn does not belong to thread"));
        }
        if !turn.status.holds_checkpoint_barrier() {
            return Err(DomainError::Conflict(
                "turn is not awaiting or failed checkpoint capture",
            ));
        }

        let mut updated_thread = existing_thread.clone();
        updated_thread.has_unseen_failure = false;
        updated_thread.status = if updated_thread.has_pending_approval {
            ThreadStatus::Approval
        } else {
            ThreadStatus::Waiting
        };
        updated_thread.updated_at_ms = requested_at_ms;
        updated_thread.recompute_section(state.working_shelf_enabled);

        Ok(Decision {
            command_id,
            method: "thread.retry_checkpoint",
            events: vec![DomainEvent::ThreadUpdated {
                thread: updated_thread.clone(),
            }],
            effects: vec![OutboxEffect {
                lane: OutboxLane::Checkpoint,
                thread_id: Some(thread_id.clone()),
                payload: OutboxEffectPayload::CaptureCheckpoint {
                    thread_id: thread_id.clone(),
                    turn_id: turn_id.clone(),
                    workspace_id: existing_thread.workspace_id.clone(),
                },
            }],
            receipt: DecisionReceipt::CheckpointRetried {
                thread_id,
                turn_id,
                thread: updated_thread,
            },
            replayed: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_append_context_edit(
        state: &DomainSnapshot,
        command_id: CommandId,
        thread_id: ThreadId,
        edit_id: String,
        target_item_id: String,
        op: ContextEditOp,
        replacement_text: Option<String>,
        now_ms: u64,
    ) -> Result<Decision, DomainError> {
        if !state.threads.contains_key(&thread_id) {
            return Err(DomainError::NotFound { entity: "thread" });
        }
        if edit_id.trim().is_empty() || target_item_id.trim().is_empty() {
            return Err(DomainError::InvalidParams(
                "edit_id and target_item_id must not be empty",
            ));
        }
        if op == ContextEditOp::Replace && replacement_text.is_none() {
            return Err(DomainError::InvalidParams(
                "replacement_text required for replace context edit",
            ));
        }

        Ok(Decision {
            command_id,
            method: "internal.context_edit_append",
            events: vec![DomainEvent::ContextEditAppended {
                thread_id: thread_id.clone(),
                edit_id: edit_id.clone(),
                target_item_id,
                op,
                replacement_text,
                created_at_ms: now_ms,
            }],
            effects: Vec::new(),
            receipt: DecisionReceipt::ContextEditAppended { thread_id, edit_id },
            replayed: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_commit_git(
        state: &DomainSnapshot,
        command_id: CommandId,
        workspace_id: WorkspaceId,
        thread_id: Option<ThreadId>,
        message: String,
        stage_all: bool,
        paths: Vec<String>,
        push: bool,
    ) -> Result<Decision, DomainError> {
        if !state.workspaces.contains_key(&workspace_id) {
            return Err(DomainError::NotFound {
                entity: "workspace",
            });
        }
        if message.trim().is_empty() {
            return Err(DomainError::InvalidParams(
                "commit message must not be empty",
            ));
        }

        Ok(Decision {
            command_id,
            method: "git.commit",
            events: Vec::new(),
            effects: vec![OutboxEffect {
                lane: OutboxLane::Checkpoint,
                thread_id: thread_id.clone(),
                payload: OutboxEffectPayload::CommitGit {
                    workspace_id: workspace_id.clone(),
                    thread_id,
                    message,
                    stage_all,
                    paths,
                    push,
                },
            }],
            receipt: DecisionReceipt::GitCommitQueued { workspace_id },
            replayed: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_open_pr(
        state: &DomainSnapshot,
        command_id: CommandId,
        workspace_id: WorkspaceId,
        thread_id: Option<ThreadId>,
        title: String,
        body: String,
        base_branch: Option<String>,
        draft: bool,
        push_first: bool,
    ) -> Result<Decision, DomainError> {
        if !state.workspaces.contains_key(&workspace_id) {
            return Err(DomainError::NotFound {
                entity: "workspace",
            });
        }
        if title.trim().is_empty() {
            return Err(DomainError::InvalidParams("PR title must not be empty"));
        }

        Ok(Decision {
            command_id,
            method: "git.open_pr",
            events: Vec::new(),
            effects: vec![OutboxEffect {
                lane: OutboxLane::Checkpoint,
                thread_id: thread_id.clone(),
                payload: OutboxEffectPayload::OpenPr {
                    workspace_id: workspace_id.clone(),
                    thread_id,
                    title,
                    body,
                    base_branch,
                    draft,
                    push_first,
                },
            }],
            receipt: DecisionReceipt::GitPrQueued { workspace_id },
            replayed: false,
        })
    }
}

struct CreateThreadArgs {
    command_id: CommandId,
    thread_id: ThreadId,
    initial_turn_id: Option<TurnId>,
    workspace_id: WorkspaceId,
    title: Option<String>,
    harness: Option<HarnessKind>,
    harness_id: Option<String>,
    model: Option<String>,
    interaction_mode: Option<InteractionMode>,
    activity_verbosity: Option<ActivityVerbosity>,
    parent_thread_id: Option<ThreadId>,
    group_id: Option<String>,
    initial_prompt: Option<String>,
    priority_class: PriorityClass,
}

struct SendPromptArgs {
    command_id: CommandId,
    thread_id: ThreadId,
    turn_id: TurnId,
    queue_item_id: String,
    prompt: String,
    delivery_mode: DeliveryMode,
    interaction_mode: Option<InteractionMode>,
    harness: Option<HarnessKind>,
    harness_id: Option<String>,
    model: Option<String>,
    clear_model: bool,
}

struct SetTriageArgs {
    command_id: CommandId,
    thread_id: ThreadId,
    pinned: Option<bool>,
    settled: Option<bool>,
    archived: Option<bool>,
    snoozed: Option<bool>,
    snoozed_until_ms: Option<u64>,
    mark_visited: bool,
    interaction_mode: Option<InteractionMode>,
    activity_verbosity: Option<ActivityVerbosity>,
    title: Option<String>,
}

struct RevertThreadArgs {
    command_id: CommandId,
    thread_id: ThreadId,
    target_turn_id: TurnId,
    restore_files: bool,
    checkpoint_ref: Option<String>,
    restored_files: Vec<String>,
}

fn build_revert_events(
    state: &DomainSnapshot,
    existing: &Thread,
    target_turn: &Turn,
    args: &RevertThreadArgs,
    now_ms: u64,
) -> (Vec<DomainEvent>, Thread) {
    let mut later_turns: Vec<&Turn> = state
        .turns
        .values()
        .filter(|turn| {
            turn.thread_id == args.thread_id
                && (turn.started_at_ms, turn.id.as_str())
                    > (target_turn.started_at_ms, target_turn.id.as_str())
        })
        .collect();
    later_turns.sort_by(|a, b| {
        a.started_at_ms
            .cmp(&b.started_at_ms)
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });

    let mut events = Vec::with_capacity(later_turns.len() + 2);
    for later in later_turns {
        events.push(DomainEvent::ContextEditAppended {
            thread_id: args.thread_id.clone(),
            edit_id: format!("revert_{}_{}", args.command_id, later.id),
            target_item_id: format!("turn:{}", later.id),
            op: ContextEditOp::Omit,
            replacement_text: None,
            created_at_ms: now_ms,
        });
    }

    let summary = if args.restore_files {
        let ckpt = args.checkpoint_ref.as_deref().unwrap_or("checkpoint");
        format!(
            "Reverted thread to turn {} and restored {} file(s) from {ckpt}",
            args.target_turn_id,
            args.restored_files.len(),
        )
    } else {
        format!(
            "Reverted thread to turn {} (chat only; workspace files unchanged)",
            args.target_turn_id,
        )
    };
    events.push(DomainEvent::TurnMessage {
        thread_id: args.thread_id.clone(),
        turn_id: args.target_turn_id.clone(),
        item_id: format!("revert_{}", args.command_id),
        role: MessageRole::System,
        content: summary,
        created_at_ms: now_ms,
    });

    let mut updated = existing.clone();
    updated.latest_turn_id = Some(args.target_turn_id.clone());
    // Clear the persisted native session ID so the next turn starts fresh rather than resuming
    // discarded post-revert provider context.
    updated.native_session_id = None;
    updated.has_unseen_failure = false;
    updated.status = ThreadStatus::Ready;
    updated.updated_at_ms = now_ms;
    updated.recompute_section(state.working_shelf_enabled);

    events.push(DomainEvent::ThreadUpdated {
        thread: updated.clone(),
    });
    (events, updated)
}

struct RecordTurnCompletedArgs {
    command_id: CommandId,
    thread_id: ThreadId,
    turn_id: TurnId,
    status: TurnCompletionStatus,
    summary: Option<String>,
    error_code: Option<RpcErrorCode>,
    quiet: bool,
    duration_ms: u64,
}

struct RecordCheckpointArgs {
    command_id: CommandId,
    thread_id: ThreadId,
    turn_id: TurnId,
    git_ref: String,
    diff_sha256: String,
    files_changed: u32,
    insertions: u32,
    deletions: u32,
    excluded_base_drift_files: Vec<String>,
    skipped_non_git: bool,
    next_turn_id: Option<TurnId>,
}

fn resolve_queued_harness(thread: &Thread, queued: &QueuedTurn) -> (HarnessKind, Option<String>) {
    let item_harness = queued
        .harness_id
        .as_deref()
        .map(HarnessKind::from_harness_id)
        .or(queued.harness)
        .unwrap_or(thread.harness);
    let item_harness_id = if let Some(hid) = queued.harness_id.clone() {
        Some(hid)
    } else if queued.harness.is_some_and(|h| h != thread.harness) {
        item_harness.canonical_id().map(str::to_owned)
    } else {
        thread.harness_id.clone()
    };
    (item_harness, item_harness_id)
}

fn apply_turn_model_and_session(
    thread: &mut Thread,
    next_harness: HarnessKind,
    next_harness_id: Option<String>,
    model: Option<String>,
    clear_model: bool,
) -> bool {
    let harness_changed = !HarnessKind::same_identity(
        thread.harness,
        thread.harness_id.as_deref(),
        next_harness,
        next_harness_id.as_deref(),
    );
    let model_reset_session = !harness_changed
        && clear_model
        && thread.model.is_some()
        && thread.native_session_id.is_some();
    if harness_changed {
        thread.native_session_id = None;
        // Never leak the previous harness's model name into a different provider when switching.
        thread.model = if clear_model { None } else { model };
    } else if clear_model {
        // Start a fresh native session so resumed CLIs cannot remain pinned to the prior model.
        if thread.model.is_some() {
            thread.native_session_id = None;
        }
        thread.model = None;
    } else if let Some(m) = model {
        thread.model = Some(m);
    }
    thread.harness = next_harness;
    thread.harness_id = next_harness_id;
    model_reset_session
}

fn model_reset_notice(thread_id: &ThreadId, turn_id: &TurnId, now_ms: u64) -> DomainEvent {
    DomainEvent::TurnMessage {
        thread_id: thread_id.clone(),
        turn_id: turn_id.clone(),
        item_id: format!("sys_model_reset_{turn_id}"),
        role: MessageRole::System,
        content: "Model reset to CLI default; started a fresh session.".to_owned(),
        created_at_ms: now_ms,
    }
}

fn progress_queued_turn_after_checkpoint(
    state: &DomainSnapshot,
    updated_thread: &mut Thread,
    next_turn_id: Option<TurnId>,
    now_ms: u64,
    events: &mut Vec<DomainEvent>,
    effects: &mut Vec<OutboxEffect>,
) -> Option<TurnId> {
    let eligible_idx = updated_thread
        .queue
        .iter()
        .position(|q| matches!(q.state, QueuedTurnState::Queued | QueuedTurnState::Starting))?;

    let queued = &updated_thread.queue[eligible_idx];
    let (item_harness, item_harness_id) = resolve_queued_harness(updated_thread, queued);
    let effective_mode = queued
        .interaction_mode
        .unwrap_or(updated_thread.interaction_mode);
    let mode_supported =
        check_interaction_mode_support(item_harness, item_harness_id.as_deref(), effective_mode)
            .is_ok();

    let can_start = mode_supported
        && !updated_thread.archived
        && !updated_thread.has_pending_approval
        && !state.has_pending_approval(&updated_thread.id)
        && check_priority_admission(state, state.priority_of(&updated_thread.id)).is_ok();

    if let (true, Some(next_tid)) = (can_start, next_turn_id) {
        let item = updated_thread.queue.remove(eligible_idx);
        let item_mode = item
            .interaction_mode
            .unwrap_or(updated_thread.interaction_mode);
        let model_reset_session = apply_turn_model_and_session(
            updated_thread,
            item_harness,
            item_harness_id,
            item.model,
            item.clear_model == Some(true),
        );
        updated_thread.interaction_mode = item_mode;
        updated_thread.status = ThreadStatus::Working;
        updated_thread.settled = false;
        updated_thread.snoozed = false;
        updated_thread.snoozed_until_ms = None;
        updated_thread.woke = false;
        updated_thread.latest_turn_id = Some(next_tid.clone());
        updated_thread.turn_count = updated_thread.turn_count.saturating_add(1);

        events.push(DomainEvent::TurnQueueUpdated {
            thread_id: updated_thread.id.clone(),
            queue: updated_thread.queue.clone(),
        });
        events.push(DomainEvent::TurnStarted {
            thread_id: updated_thread.id.clone(),
            turn_id: next_tid.clone(),
            prompt: item.prompt.clone(),
            delivery_mode: item.delivery_mode,
            interaction_mode: item_mode,
            harness: updated_thread.harness,
            model: updated_thread.model.clone(),
            started_at_ms: now_ms,
        });
        if model_reset_session {
            events.push(model_reset_notice(&updated_thread.id, &next_tid, now_ms));
        }
        effects.push(OutboxEffect {
            lane: OutboxLane::ProviderTurn,
            thread_id: Some(updated_thread.id.clone()),
            payload: OutboxEffectPayload::StartTurn {
                thread_id: updated_thread.id.clone(),
                turn_id: next_tid.clone(),
                prompt: item.prompt,
                harness: updated_thread.harness,
                harness_id: updated_thread.harness_id.clone(),
                model: updated_thread.model.clone(),
                interaction_mode: item_mode,
            },
        });
        Some(next_tid)
    } else {
        // Explicit stranded flag so queued work is never silently stuck after barrier clears.
        if mode_supported {
            for item in &mut updated_thread.queue {
                if matches!(
                    item.state,
                    QueuedTurnState::Queued | QueuedTurnState::Starting
                ) {
                    item.state = QueuedTurnState::Stranded;
                }
            }
        } else {
            updated_thread.queue[eligible_idx].state = QueuedTurnState::Stranded;
        }
        events.push(DomainEvent::TurnQueueUpdated {
            thread_id: updated_thread.id.clone(),
            queue: updated_thread.queue.clone(),
        });
        None
    }
}

struct BusySendPrompt {
    command_id: CommandId,
    thread_id: ThreadId,
    queue_item_id: String,
    prompt: String,
    delivery_mode: DeliveryMode,
    effective_interaction_mode: InteractionMode,
    queued_harness: Option<HarnessKind>,
    harness_id: Option<String>,
    model: Option<String>,
    clear_model: bool,
}

fn resolve_effective_harness_id<'a>(
    existing: &'a Thread,
    requested_harness: Option<HarnessKind>,
    normalized_harness_id: Option<&'a str>,
) -> Option<&'a str> {
    normalized_harness_id.or_else(|| {
        requested_harness
            .is_none_or(|h| h == existing.harness)
            .then_some(existing.harness_id.as_deref())
            .flatten()
    })
}

fn decide_busy_send_prompt(
    state: &DomainSnapshot,
    existing: &Thread,
    busy: BusySendPrompt,
    now_ms: u64,
) -> Result<Decision, DomainError> {
    if state.pending_checkpoints.contains(&busy.thread_id) {
        return match busy.delivery_mode {
            DeliveryMode::Steer => Err(DomainError::CheckpointBarrierPending),
            DeliveryMode::Queue => enqueue_prompt_on_thread(
                state,
                existing,
                EnqueuePromptArgs {
                    command_id: busy.command_id,
                    queue_item_id: busy.queue_item_id,
                    prompt: busy.prompt,
                    delivery_mode: busy.delivery_mode,
                    effective_interaction_mode: busy.effective_interaction_mode,
                    harness: busy.queued_harness,
                    harness_id: busy.harness_id,
                    model: busy.model,
                    clear_model: busy.clear_model,
                },
                now_ms,
            ),
        };
    }

    if let Some(active_turn) = state.active_turn_for(&busy.thread_id) {
        return match busy.delivery_mode {
            DeliveryMode::Steer => {
                if !active_turn
                    .harness
                    .capabilities_for(existing.harness_id.as_deref())
                    .supports_steer
                {
                    return Err(DomainError::UnsupportedCapability(
                        "active harness does not support mid-turn steering; submit with delivery_mode 'queue' instead",
                    ));
                }
                Ok(steer_active_send_decision(
                    busy.command_id,
                    active_turn,
                    busy.prompt,
                    now_ms,
                ))
            }
            DeliveryMode::Queue => enqueue_prompt_on_thread(
                state,
                existing,
                EnqueuePromptArgs {
                    command_id: busy.command_id,
                    queue_item_id: busy.queue_item_id,
                    prompt: busy.prompt,
                    delivery_mode: busy.delivery_mode,
                    effective_interaction_mode: busy.effective_interaction_mode,
                    harness: busy.queued_harness,
                    harness_id: busy.harness_id,
                    model: busy.model,
                    clear_model: busy.clear_model,
                },
                now_ms,
            ),
        };
    }

    Err(DomainError::Conflict("thread is not busy"))
}

fn check_interaction_mode_support(
    harness: HarnessKind,
    harness_id: Option<&str>,
    interaction_mode: InteractionMode,
) -> Result<(), DomainError> {
    if interaction_mode == InteractionMode::Plan
        && !harness.capabilities_for(harness_id).supports_plan_mode
    {
        return Err(DomainError::UnsupportedCapability(
            "selected harness does not support plan interaction mode",
        ));
    }
    Ok(())
}

fn check_priority_admission(
    state: &DomainSnapshot,
    priority: PriorityClass,
) -> Result<(), DomainError> {
    match priority {
        // Craft Mode is strictly unlimited and never blocked by Chore caps or budgets.
        PriorityClass::Craft => Ok(()),
        PriorityClass::Chore => {
            if state.chore_budget_exhausted
                || state.active_chore_turns() >= state.chore_max_concurrent
            {
                return Err(DomainError::ChoreCapacityExceeded);
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn attach_initial_turn(
    events: &mut Vec<DomainEvent>,
    effects: &mut Vec<OutboxEffect>,
    thread: &Thread,
    start_turn: Option<(String, TurnId)>,
    harness: HarnessKind,
    model: Option<String>,
    interaction_mode: InteractionMode,
    now_ms: u64,
) -> Option<TurnId> {
    let (prompt, turn_id) = start_turn?;
    events.push(DomainEvent::TurnStarted {
        thread_id: thread.id.clone(),
        turn_id: turn_id.clone(),
        prompt: prompt.clone(),
        delivery_mode: DeliveryMode::Steer,
        interaction_mode,
        harness,
        model: model.clone(),
        started_at_ms: now_ms,
    });
    effects.push(OutboxEffect {
        lane: OutboxLane::ProviderTurn,
        thread_id: Some(thread.id.clone()),
        payload: OutboxEffectPayload::StartTurn {
            thread_id: thread.id.clone(),
            turn_id: turn_id.clone(),
            prompt,
            harness,
            harness_id: thread.harness_id.clone(),
            model,
            interaction_mode,
        },
    });
    Some(turn_id)
}

fn resolve_thread_harness_id(
    project: &Project,
    explicit_harness: Option<HarnessKind>,
    explicit_harness_id: Option<String>,
) -> Result<Option<String>, DomainError> {
    match normalize_harness_id(explicit_harness_id)? {
        Some(hid) => Ok(Some(hid)),
        None if explicit_harness.is_some_and(|h| h != project.default_harness) => Ok(None),
        None => Ok(project.harness_id.clone()),
    }
}

fn normalize_harness_id(raw: Option<String>) -> Result<Option<String>, DomainError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 64
        || trimmed.starts_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DomainError::InvalidParams(
            "harness_id must be 1..=64 ASCII alphanumeric, '-', or '_' characters",
        ));
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

#[allow(clippy::too_many_arguments)]
fn build_new_thread(
    working_shelf_enabled: bool,
    workspace: &Workspace,
    thread_id: ThreadId,
    parent_thread_id: Option<ThreadId>,
    group_id: Option<String>,
    title: String,
    harness: HarnessKind,
    harness_id: Option<String>,
    model: Option<String>,
    interaction_mode: InteractionMode,
    activity_verbosity: ActivityVerbosity,
    initial_turn_id: Option<TurnId>,
    now_ms: u64,
) -> Thread {
    let has_initial = initial_turn_id.is_some();
    let mut thread = Thread {
        id: thread_id,
        project_id: workspace.project_id.clone(),
        workspace_id: workspace.id.clone(),
        parent_thread_id,
        group_id,
        title,
        harness,
        harness_id,
        native_session_id: None,
        model,
        trust_mode: workspace.trust_mode,
        status: if has_initial {
            ThreadStatus::Working
        } else {
            ThreadStatus::Ready
        },
        section: ThreadSection::Active,
        interaction_mode,
        activity_verbosity,
        pinned: false,
        settled: false,
        archived: false,
        snoozed: false,
        snoozed_until_ms: None,
        woke: false,
        has_pending_approval: false,
        has_unseen_completion: false,
        has_unseen_failure: false,
        latest_turn_quiet: false,
        latest_turn_id: initial_turn_id,
        turn_count: u32::from(has_initial),
        queue: Vec::new(),
        last_visited_at_ms: Some(now_ms),
        last_completed_at_ms: None,
        last_failure_at_ms: None,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    };
    thread.recompute_section(working_shelf_enabled);
    thread
}

fn steer_message(turn: &Turn, command_id: &CommandId, prompt: &str, now_ms: u64) -> DomainEvent {
    DomainEvent::TurnMessage {
        thread_id: turn.thread_id.clone(),
        turn_id: turn.id.clone(),
        item_id: format!("steer_{command_id}"),
        role: MessageRole::User,
        content: prompt.to_owned(),
        created_at_ms: now_ms,
    }
}

fn steer_active_send_decision(
    command_id: CommandId,
    active_turn: &Turn,
    prompt: String,
    now_ms: u64,
) -> Decision {
    let thread_id = active_turn.thread_id.clone();
    Decision {
        events: vec![steer_message(active_turn, &command_id, &prompt, now_ms)],
        command_id,
        method: "thread.send",
        effects: vec![OutboxEffect {
            lane: OutboxLane::ProviderTurn,
            thread_id: Some(thread_id.clone()),
            payload: OutboxEffectPayload::SteerTurn {
                thread_id: thread_id.clone(),
                turn_id: Some(active_turn.id.clone()),
                prompt,
            },
        }],
        receipt: DecisionReceipt::PromptAccepted {
            thread_id,
            turn_id: None,
            queue_item_id: None,
            disposition: PromptDisposition::Steered,
        },
        replayed: false,
    }
}

fn start_turn_on_thread(
    state: &DomainSnapshot,
    existing: &Thread,
    args: SendPromptArgs,
    prompt: String,
    now_ms: u64,
) -> Decision {
    let mut updated = existing.clone();
    if let Some(mode) = args.interaction_mode {
        updated.interaction_mode = mode;
    }
    let next_harness_id = if let Some(hid) = args.harness_id {
        Some(hid)
    } else if args.harness.is_some_and(|h| h != existing.harness) {
        None
    } else {
        existing.harness_id.clone()
    };
    let next_harness = args.harness.unwrap_or(existing.harness);
    let model_reset_session = apply_turn_model_and_session(
        &mut updated,
        next_harness,
        next_harness_id,
        args.model,
        args.clear_model,
    );
    updated.status = ThreadStatus::Working;
    updated.settled = false;
    updated.snoozed = false;
    updated.snoozed_until_ms = None;
    updated.woke = false;
    updated.latest_turn_id = Some(args.turn_id.clone());
    updated.turn_count = updated.turn_count.saturating_add(1);
    updated.updated_at_ms = now_ms;
    updated.recompute_section(state.working_shelf_enabled);

    let harness = updated.harness;
    let harness_id = updated.harness_id.clone();
    let model = updated.model.clone();
    let interaction_mode = updated.interaction_mode;

    let mut events = vec![
        DomainEvent::ThreadUpdated { thread: updated },
        DomainEvent::TurnStarted {
            thread_id: args.thread_id.clone(),
            turn_id: args.turn_id.clone(),
            prompt: prompt.clone(),
            delivery_mode: args.delivery_mode,
            interaction_mode,
            harness,
            model: model.clone(),
            started_at_ms: now_ms,
        },
    ];
    if model_reset_session {
        events.push(model_reset_notice(&args.thread_id, &args.turn_id, now_ms));
    }

    Decision {
        command_id: args.command_id,
        method: "thread.send",
        events,
        effects: vec![OutboxEffect {
            lane: OutboxLane::ProviderTurn,
            thread_id: Some(args.thread_id.clone()),
            payload: OutboxEffectPayload::StartTurn {
                thread_id: args.thread_id.clone(),
                turn_id: args.turn_id.clone(),
                prompt,
                harness,
                harness_id,
                model,
                interaction_mode,
            },
        }],
        receipt: DecisionReceipt::PromptAccepted {
            thread_id: args.thread_id,
            turn_id: Some(args.turn_id),
            queue_item_id: None,
            disposition: PromptDisposition::Started,
        },
        replayed: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_queue_op(
    queue: &mut Vec<QueuedTurn>,
    thread_id: &ThreadId,
    op: QueueOp,
    prompt: Option<&str>,
    queue_item_id: Option<String>,
    target_index: Option<usize>,
    effective_interaction_mode: InteractionMode,
    harness_id: Option<String>,
    now_ms: u64,
) -> Result<Vec<DomainEvent>, DomainError> {
    let mut events = Vec::new();
    match op {
        QueueOp::Enqueue => {
            let text = prompt
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(DomainError::InvalidParams("prompt required for enqueue"))?
                .to_owned();
            let item_id = queue_item_id.filter(|s| !s.trim().is_empty()).ok_or(
                DomainError::InvalidParams("queue_item_id required for enqueue"),
            )?;
            let position = u32::try_from(queue.len()).unwrap_or(u32::MAX);
            queue.push(QueuedTurn {
                queue_item_id: item_id.clone(),
                prompt: text.clone(),
                delivery_mode: DeliveryMode::Queue,
                interaction_mode: Some(effective_interaction_mode),
                harness: None,
                harness_id,
                model: None,
                clear_model: None,
                state: QueuedTurnState::Queued,
                created_at_ms: now_ms,
            });
            events.push(DomainEvent::TurnQueued {
                thread_id: thread_id.clone(),
                queue_item_id: item_id,
                prompt: text,
                delivery_mode: DeliveryMode::Queue,
                position,
                created_at_ms: now_ms,
            });
        }
        QueueOp::Edit => {
            let item_id = queue_item_id.ok_or(DomainError::InvalidParams(
                "queue_item_id required for edit",
            ))?;
            let text = prompt
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(DomainError::InvalidParams("prompt required for edit"))?;
            let item = queue
                .iter_mut()
                .find(|q| q.queue_item_id == item_id)
                .ok_or(DomainError::NotFound {
                    entity: "queue_item",
                })?;
            text.clone_into(&mut item.prompt);
        }
        QueueOp::Remove => {
            let item_id = queue_item_id.ok_or(DomainError::InvalidParams(
                "queue_item_id required for remove",
            ))?;
            let before = queue.len();
            queue.retain(|q| q.queue_item_id != item_id);
            if queue.len() == before {
                return Err(DomainError::NotFound {
                    entity: "queue_item",
                });
            }
        }
        QueueOp::Reorder => {
            let item_id = queue_item_id.ok_or(DomainError::InvalidParams(
                "queue_item_id required for reorder",
            ))?;
            let dest = target_index.ok_or(DomainError::InvalidParams(
                "target_index required for reorder",
            ))?;
            let src = queue
                .iter()
                .position(|q| q.queue_item_id == item_id)
                .ok_or(DomainError::NotFound {
                    entity: "queue_item",
                })?;
            if dest >= queue.len() {
                return Err(DomainError::InvalidParams("target_index out of bounds"));
            }
            let item = queue.remove(src);
            queue.insert(dest, item);
        }
    }
    Ok(events)
}

struct EnqueuePromptArgs {
    command_id: CommandId,
    queue_item_id: String,
    prompt: String,
    delivery_mode: DeliveryMode,
    effective_interaction_mode: InteractionMode,
    harness: Option<HarnessKind>,
    harness_id: Option<String>,
    model: Option<String>,
    clear_model: bool,
}

fn enqueue_prompt_on_thread(
    state: &DomainSnapshot,
    existing: &Thread,
    args: EnqueuePromptArgs,
    now_ms: u64,
) -> Result<Decision, DomainError> {
    if args.queue_item_id.trim().is_empty() {
        return Err(DomainError::InvalidParams(
            "queue_item_id must not be empty",
        ));
    }
    let mut updated = existing.clone();
    let position = u32::try_from(updated.queue.len()).unwrap_or(u32::MAX);
    updated.queue.push(QueuedTurn {
        queue_item_id: args.queue_item_id.clone(),
        prompt: args.prompt.clone(),
        delivery_mode: args.delivery_mode,
        interaction_mode: Some(args.effective_interaction_mode),
        harness: args.harness,
        harness_id: args.harness_id,
        model: args.model,
        clear_model: args.clear_model.then_some(true),
        state: QueuedTurnState::Queued,
        created_at_ms: now_ms,
    });
    updated.updated_at_ms = now_ms;
    updated.recompute_section(state.working_shelf_enabled);
    let queue = updated.queue.clone();

    Ok(Decision {
        command_id: args.command_id,
        method: "thread.send",
        events: vec![
            DomainEvent::TurnQueued {
                thread_id: existing.id.clone(),
                queue_item_id: args.queue_item_id.clone(),
                prompt: args.prompt,
                delivery_mode: args.delivery_mode,
                position,
                created_at_ms: now_ms,
            },
            DomainEvent::TurnQueueUpdated {
                thread_id: existing.id.clone(),
                queue,
            },
            DomainEvent::ThreadUpdated { thread: updated },
        ],
        effects: Vec::new(),
        receipt: DecisionReceipt::PromptAccepted {
            thread_id: existing.id.clone(),
            turn_id: None,
            queue_item_id: Some(args.queue_item_id),
            disposition: PromptDisposition::Queued,
        },
        replayed: false,
    })
}

fn default_name_from_path(path: &str) -> String {
    let trimmed = path.trim_end_matches(['/', '\\']);
    trimmed
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("project")
        .to_owned()
}

fn title_from_prompt(prompt: &str) -> String {
    let first_line = prompt.lines().next().unwrap_or(prompt).trim();
    let mut title: String = first_line.chars().take(72).collect();
    if first_line.chars().count() > 72 {
        title.push_str("...");
    }
    title
}

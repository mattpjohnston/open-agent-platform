//! Immutable durable domain events (all 22 variants) and sequenced envelopes.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::id::{ApprovalId, EventLogId, ThreadId, TurnId, WorkspaceId};
use crate::types::{
    ApprovalDecision, ApprovalRequest, ContextEditOp, DeliveryMode, HarnessKind, InteractionMode,
    MessageRole, Project, QueuedTurn, RpcErrorCode, Thread, ToolStatus, TurnCompletionStatus,
    TurnDeltaChannel, Workspace,
};

/// Sequenced durable event envelope scoped to an immutable [`EventLogId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct EventEnvelope {
    /// Strictly monotonic event sequence number within `event_log_id`.
    #[ts(type = "number")]
    pub seq: u64,
    /// Immutable identifier of the event log epoch.
    pub event_log_id: EventLogId,
    /// Committed domain event payload.
    pub event: DomainEvent,
}

/// Immutable durable domain facts emitted by [`crate::Orchestrator::decide`].
///
/// Tagged internally with `"kind"` using dot-namespaced `snake_case` matching
/// `docs/v2/PROTOCOL.md` Section 5 verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind")]
pub enum DomainEvent {
    /// A local project folder was registered.
    #[serde(rename = "project.registered")]
    ProjectRegistered {
        /// Registered project entity.
        project: Project,
    },
    /// A workspace was created inside a project.
    #[serde(rename = "workspace.created")]
    WorkspaceCreated {
        /// Created workspace entity.
        workspace: Workspace,
    },
    /// A workspace's metadata or archive state changed.
    #[serde(rename = "workspace.updated")]
    WorkspaceUpdated {
        /// Updated workspace entity.
        workspace: Workspace,
    },
    /// A thread was created inside a workspace.
    #[serde(rename = "thread.created")]
    ThreadCreated {
        /// Created thread projection.
        thread: Thread,
    },
    /// A thread projection changed (status, triage, queue, or metadata).
    #[serde(rename = "thread.updated")]
    ThreadUpdated {
        /// Updated thread projection.
        thread: Thread,
    },
    /// A turn started executing on a thread.
    #[serde(rename = "turn.started")]
    TurnStarted {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Prompt submitted to the harness.
        prompt: String,
        /// Delivery mode used.
        delivery_mode: DeliveryMode,
        /// Interaction mode (`build` or `plan`).
        interaction_mode: InteractionMode,
        /// Harness backend.
        harness: HarnessKind,
        /// Optional model override.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        model: Option<String>,
        /// Start timestamp in Unix milliseconds.
        #[ts(type = "number")]
        started_at_ms: u64,
    },
    /// Streaming text or reasoning delta emitted during a turn.
    #[serde(rename = "turn.delta")]
    TurnDelta {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Transcript item identifier.
        item_id: String,
        /// Output channel (`text` or `reasoning`).
        channel: TurnDeltaChannel,
        /// Incremental UTF-8 text chunk.
        delta: String,
    },
    /// Completed durable message item within a turn.
    #[serde(rename = "turn.message")]
    TurnMessage {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Transcript item identifier.
        item_id: String,
        /// Speaker role.
        role: MessageRole,
        /// Message text content.
        content: String,
        /// Creation timestamp in Unix milliseconds.
        #[ts(type = "number")]
        created_at_ms: u64,
    },
    /// A tool invocation started during a turn.
    #[serde(rename = "tool.started")]
    ToolStarted {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Transcript item identifier.
        item_id: String,
        /// Tool name.
        tool_name: String,
        /// Human-readable activity summary.
        summary: String,
        /// Optional redacted arguments preview.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        arguments_redacted: Option<String>,
        /// Start timestamp in Unix milliseconds.
        #[ts(type = "number")]
        started_at_ms: u64,
    },
    /// A tool invocation completed during a turn.
    #[serde(rename = "tool.completed")]
    ToolCompleted {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Transcript item identifier.
        item_id: String,
        /// Tool name.
        tool_name: String,
        /// Tool outcome.
        status: ToolStatus,
        /// Human-readable summary.
        summary: String,
        /// Optional redacted output preview.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        output_preview: Option<String>,
        /// Execution duration in milliseconds.
        #[ts(type = "number")]
        duration_ms: u64,
        /// Completion timestamp in Unix milliseconds.
        #[ts(type = "number")]
        completed_at_ms: u64,
    },
    /// A follow-up prompt was enqueued on a thread.
    #[serde(rename = "turn.queued")]
    TurnQueued {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Queue item identifier.
        queue_item_id: String,
        /// Queued prompt text.
        prompt: String,
        /// Delivery mode.
        delivery_mode: DeliveryMode,
        /// Zero-based queue position.
        position: u32,
        /// Creation timestamp in Unix milliseconds.
        #[ts(type = "number")]
        created_at_ms: u64,
    },
    /// The thread's follow-up queue state changed.
    #[serde(rename = "turn.queue_updated")]
    TurnQueueUpdated {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Full updated queue.
        queue: Vec<QueuedTurn>,
    },
    /// A turn reached a terminal completion state.
    #[serde(rename = "turn.completed")]
    TurnCompleted {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Terminal turn status.
        status: TurnCompletionStatus,
        /// Optional short summary.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        summary: Option<String>,
        /// Optional structured RPC error code.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        error_code: Option<RpcErrorCode>,
        /// Whether completion should remain visually quiet.
        quiet: bool,
        /// Total execution duration in milliseconds.
        #[ts(type = "number")]
        duration_ms: u64,
        /// Completion timestamp in Unix milliseconds.
        #[ts(type = "number")]
        completed_at_ms: u64,
    },
    /// A harness or host boundary requested operator approval.
    #[serde(rename = "approval.requested")]
    ApprovalRequested {
        /// Approval request entity.
        approval: ApprovalRequest,
    },
    /// An approval was resolved; broadcasts cross-client dismissal.
    #[serde(rename = "approval.resolved")]
    ApprovalResolved {
        /// Resolved approval identifier.
        approval_id: ApprovalId,
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Optional turn identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        turn_id: Option<TurnId>,
        /// Operator decision.
        decision: ApprovalDecision,
        /// Optional operator feedback.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        feedback: Option<String>,
        /// Optional actor label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        resolved_by: Option<String>,
        /// Resolution timestamp in Unix milliseconds.
        #[ts(type = "number")]
        resolved_at_ms: u64,
    },
    /// A hidden Git checkpoint ref and turn-only diff summary were captured.
    #[serde(rename = "checkpoint.captured")]
    CheckpointCaptured {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Turn identifier.
        turn_id: TurnId,
        /// Hidden Git checkpoint ref name.
        git_ref: String,
        /// SHA-256 hex digest of the turn diff.
        diff_sha256: String,
        /// Changed file count.
        files_changed: u32,
        /// Total inserted lines.
        insertions: u32,
        /// Total deleted lines.
        deletions: u32,
        /// Paths excluded as upstream base drift.
        excluded_base_drift_files: Vec<String>,
        /// Present and `true` when checkpoint capture was intentionally skipped for a non-Git workspace.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        skipped_non_git: Option<bool>,
        /// Capture timestamp in Unix milliseconds.
        #[ts(type = "number")]
        captured_at_ms: u64,
    },
    /// Post-turn checkpoint capture failed; checkpoint barrier remains active.
    #[serde(rename = "checkpoint.failed")]
    CheckpointFailed {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Turn identifier whose checkpoint failed.
        turn_id: TurnId,
        /// Machine-readable error code.
        error_code: RpcErrorCode,
        /// Value-free failure summary.
        message: String,
        /// Failure timestamp in Unix milliseconds.
        #[ts(type = "number")]
        failed_at_ms: u64,
    },
    /// An append-only non-destructive context edit was recorded.
    #[serde(rename = "context_edit.appended")]
    ContextEditAppended {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Unique edit identifier.
        edit_id: String,
        /// Target transcript item identifier.
        target_item_id: String,
        /// Edit operation (`omit` or `replace`).
        op: ContextEditOp,
        /// Optional replacement text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        replacement_text: Option<String>,
        /// Creation timestamp in Unix milliseconds.
        #[ts(type = "number")]
        created_at_ms: u64,
    },
    /// A secret pattern was redacted without echoing secret material.
    #[serde(rename = "security.redacted")]
    SecurityRedacted {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Optional turn identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        turn_id: Option<TurnId>,
        /// Machine-readable redaction reason code.
        reason_code: String,
        /// Value-free summary.
        detail_summary: String,
        /// Occurrence timestamp in Unix milliseconds.
        #[ts(type = "number")]
        occurred_at_ms: u64,
    },
    /// Execution was blocked fail-closed by a security boundary or canary hit.
    #[serde(rename = "security.blocked")]
    SecurityBlocked {
        /// Owning thread identifier.
        thread_id: ThreadId,
        /// Optional turn identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        turn_id: Option<TurnId>,
        /// Machine-readable block reason code.
        reason_code: String,
        /// Value-free summary.
        detail_summary: String,
        /// Occurrence timestamp in Unix milliseconds.
        #[ts(type = "number")]
        occurred_at_ms: u64,
    },
    /// A host-owned Git commit succeeded on a workspace.
    #[serde(rename = "git.committed")]
    GitCommitted {
        /// Optional associated thread identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        thread_id: Option<ThreadId>,
        /// Workspace identifier.
        workspace_id: WorkspaceId,
        /// Resulting Git commit SHA.
        commit_sha: String,
        /// Branch name.
        branch: String,
        /// Commit subject summary.
        summary: String,
        /// Commit timestamp in Unix milliseconds.
        #[ts(type = "number")]
        committed_at_ms: u64,
    },
    /// A pull request was opened via host SCM credentials.
    #[serde(rename = "git.pr_opened")]
    GitPrOpened {
        /// Optional associated thread identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        thread_id: Option<ThreadId>,
        /// Workspace identifier.
        workspace_id: WorkspaceId,
        /// Pull request number.
        pr_number: u32,
        /// Pull request URL.
        pr_url: String,
        /// Head branch name.
        branch: String,
        /// Base target branch name.
        base_branch: String,
        /// Creation timestamp in Unix milliseconds.
        #[ts(type = "number")]
        opened_at_ms: u64,
    },
}

impl DomainEvent {
    /// Returns the exact dot-namespaced `snake_case` wire `"kind"` tag.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::ProjectRegistered { .. } => "project.registered",
            Self::WorkspaceCreated { .. } => "workspace.created",
            Self::WorkspaceUpdated { .. } => "workspace.updated",
            Self::ThreadCreated { .. } => "thread.created",
            Self::ThreadUpdated { .. } => "thread.updated",
            Self::TurnStarted { .. } => "turn.started",
            Self::TurnDelta { .. } => "turn.delta",
            Self::TurnMessage { .. } => "turn.message",
            Self::ToolStarted { .. } => "tool.started",
            Self::ToolCompleted { .. } => "tool.completed",
            Self::TurnQueued { .. } => "turn.queued",
            Self::TurnQueueUpdated { .. } => "turn.queue_updated",
            Self::TurnCompleted { .. } => "turn.completed",
            Self::ApprovalRequested { .. } => "approval.requested",
            Self::ApprovalResolved { .. } => "approval.resolved",
            Self::CheckpointCaptured { .. } => "checkpoint.captured",
            Self::CheckpointFailed { .. } => "checkpoint.failed",
            Self::ContextEditAppended { .. } => "context_edit.appended",
            Self::SecurityRedacted { .. } => "security.redacted",
            Self::SecurityBlocked { .. } => "security.blocked",
            Self::GitCommitted { .. } => "git.committed",
            Self::GitPrOpened { .. } => "git.pr_opened",
        }
    }

    /// Returns the owning [`ThreadId`] when the event is scoped to a thread.
    pub const fn thread_id(&self) -> Option<&ThreadId> {
        match self {
            Self::ProjectRegistered { .. }
            | Self::WorkspaceCreated { .. }
            | Self::WorkspaceUpdated { .. } => None,
            Self::ThreadCreated { thread } | Self::ThreadUpdated { thread } => Some(&thread.id),
            Self::ApprovalRequested { approval } => Some(&approval.thread_id),
            Self::TurnStarted { thread_id, .. }
            | Self::TurnDelta { thread_id, .. }
            | Self::TurnMessage { thread_id, .. }
            | Self::ToolStarted { thread_id, .. }
            | Self::ToolCompleted { thread_id, .. }
            | Self::TurnQueued { thread_id, .. }
            | Self::TurnQueueUpdated { thread_id, .. }
            | Self::TurnCompleted { thread_id, .. }
            | Self::ApprovalResolved { thread_id, .. }
            | Self::CheckpointCaptured { thread_id, .. }
            | Self::CheckpointFailed { thread_id, .. }
            | Self::ContextEditAppended { thread_id, .. }
            | Self::SecurityRedacted { thread_id, .. }
            | Self::SecurityBlocked { thread_id, .. } => Some(thread_id),
            Self::GitCommitted { thread_id, .. } | Self::GitPrOpened { thread_id, .. } => {
                thread_id.as_ref()
            }
        }
    }
}

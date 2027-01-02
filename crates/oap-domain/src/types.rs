//! Core pure value types, status state machines, and projection entities for OAP v2.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::id::{ApprovalId, ProjectId, ThreadId, TurnId, WorkspaceId};

/// Non-downgradable execution trust boundary on a workspace or thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum TrustMode {
    /// Mode A: official local CLIs on host directories or git worktrees.
    NativeLocal,
    /// Mode B: isolated container or cloud sandbox with zero direct egress and host-owned keys.
    VaultSandbox,
}

/// Workspace runtime kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceKind {
    /// Existing local directory.
    LocalDir,
    /// Isolated sibling Git worktree.
    GitWorktree,
    /// Rootless container sandbox (`--network none`).
    ContainerSandbox,
    /// Warm snapshot remote runner.
    CloudOrb,
}

impl WorkspaceKind {
    /// Returns the mandatory [`TrustMode`] required for this workspace kind.
    pub const fn required_trust_mode(self) -> TrustMode {
        match self {
            Self::LocalDir | Self::GitWorktree => TrustMode::NativeLocal,
            Self::ContainerSandbox | Self::CloudOrb => TrustMode::VaultSandbox,
        }
    }
}

/// Supported harness backend kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKind {
    /// Deterministic local mock harness for offline testing.
    Mock,
    /// Claude CLI adapter.
    Claude,
    /// Codex app-server adapter.
    Codex,
    /// Pi RPC adapter.
    Pi,
    /// Agent Client Protocol stdio adapter.
    Acp,
    /// Pure-Rust native reference harness.
    Native,
}

/// Declarative orchestration capabilities supported by a harness backend.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
pub struct HarnessCapabilities {
    /// Whether the harness supports immediate mid-turn steering (`thread.steer` or active `steer` send).
    pub supports_steer: bool,
    /// Whether the harness supports resuming an existing native session ID.
    pub supports_resume: bool,
    /// Whether the harness supports forking an existing native session ID.
    pub supports_fork: bool,
    /// Whether the harness supports host-mediated approval/permission callbacks.
    pub supports_permission_mediation: bool,
    /// Whether the harness supports read-only `InteractionMode::Plan`.
    pub supports_plan_mode: bool,
}

/// Discovery descriptor describing a built-in CLI or custom ACP harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct HarnessDescriptor {
    /// Stable harness identifier (for example `"claude"`, `"opencode"`, or custom ACP ID).
    pub id: String,
    /// Underlying adapter protocol kind.
    pub kind: HarnessKind,
    /// Human-readable display label.
    pub display_name: String,
    /// Executable name probed on `PATH` (or custom executable path).
    pub binary_name: String,
    /// `true` when the harness runtime or CLI binary is available locally.
    pub available: bool,
    /// Resolved executable path when detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub binary_path: Option<String>,
    /// Reported version string when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub version: Option<String>,
    /// `true` for user-defined ACP descriptors loaded from `harnesses.json`.
    pub is_custom: bool,
    /// Optional default model identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub default_model: Option<String>,
    /// Optional advertised model identifiers.
    pub models: Vec<String>,
    /// Declarative orchestration capabilities.
    pub capabilities: HarnessCapabilities,
}

impl HarnessKind {
    /// Resolves the adapter protocol kind matching a normalized explicit `harness_id`.
    ///
    /// Built-in non-ACP IDs map to their dedicated variants; built-in ACP variants
    /// (`"opencode"`, `"agy"`, `"copilot"`, `"freehand"`) and user-defined custom descriptors
    /// map to [`Self::Acp`].
    pub fn from_harness_id(id: &str) -> Self {
        match id.trim().to_ascii_lowercase().as_str() {
            "mock" => Self::Mock,
            "claude" => Self::Claude,
            "codex" => Self::Codex,
            "pi" => Self::Pi,
            "native" => Self::Native,
            _ => Self::Acp,
        }
    }

    /// Returns the canonical built-in `harness_id` for non-ACP harness kinds.
    pub const fn canonical_id(self) -> Option<&'static str> {
        match self {
            Self::Mock => Some("mock"),
            Self::Claude => Some("claude"),
            Self::Codex => Some("codex"),
            Self::Pi => Some("pi"),
            Self::Native => Some("native"),
            Self::Acp => None,
        }
    }

    /// Returns `true` when two `(kind, harness_id)` pairs identify the same concrete harness
    /// (treating `(Claude, None)` and `(Claude, Some("claude"))` as equivalent while keeping
    /// distinct ACP variants such as `"opencode"` and `"agy"` separate).
    pub fn same_identity(
        a_kind: Self,
        a_id: Option<&str>,
        b_kind: Self,
        b_id: Option<&str>,
    ) -> bool {
        let norm_a = a_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| a_kind.canonical_id());
        let norm_b = b_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| b_kind.canonical_id());
        let ids_match = match (norm_a, norm_b) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            (None, None) => true,
            _ => false,
        };
        a_kind == b_kind && ids_match
    }

    /// Returns the declarative orchestration capabilities for this harness backend.
    pub const fn capabilities(self) -> HarnessCapabilities {
        match self {
            Self::Mock => HarnessCapabilities {
                supports_steer: true,
                supports_resume: true,
                supports_fork: true,
                supports_permission_mediation: true,
                supports_plan_mode: true,
            },
            Self::Native => HarnessCapabilities {
                supports_steer: true,
                supports_resume: false,
                supports_fork: false,
                supports_permission_mediation: false,
                supports_plan_mode: true,
            },
            Self::Claude => HarnessCapabilities {
                supports_steer: false,
                supports_resume: true,
                supports_fork: true,
                supports_permission_mediation: false,
                supports_plan_mode: true,
            },
            Self::Codex | Self::Acp => HarnessCapabilities {
                supports_steer: true,
                supports_resume: true,
                supports_fork: true,
                supports_permission_mediation: true,
                supports_plan_mode: false,
            },
            Self::Pi => HarnessCapabilities {
                supports_steer: true,
                supports_resume: true,
                supports_fork: true,
                supports_permission_mediation: false,
                supports_plan_mode: false,
            },
        }
    }

    /// Returns the declarative orchestration capabilities for this harness backend, refined by
    /// explicit `harness_id` when a specific ACP variant exposes narrower capabilities (such as
    /// `"freehand"`).
    pub fn capabilities_for(self, harness_id: Option<&str>) -> HarnessCapabilities {
        if self == Self::Acp
            && harness_id.is_some_and(|id| id.trim().eq_ignore_ascii_case("freehand"))
        {
            return HarnessCapabilities {
                supports_steer: false,
                supports_resume: true,
                supports_fork: false,
                supports_permission_mediation: false,
                supports_plan_mode: false,
            };
        }
        self.capabilities()
    }
}

/// Execution priority class enforcing strict `Craft > Chore` precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum PriorityClass {
    /// Interactive operator session: strictly unlimited and never blocked by chore budgets.
    #[default]
    Craft,
    /// Background automation chore: bounded by concurrency slots and budgets.
    Chore,
}

impl PriorityClass {
    /// Returns `true` when `self` has strictly higher priority than `other`.
    pub const fn preempts(self, other: Self) -> bool {
        matches!((self, other), (Self::Craft, Self::Chore))
    }
}

/// Connection overlay state used when deriving [`ThreadStatus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ConnectionOverlay {
    /// Transport is connected.
    #[default]
    Connected,
    /// Establishing initial connection.
    Connecting,
    /// Reconnecting after drop.
    Reconnecting,
    /// Transport offline.
    Offline,
}

/// 13-state thread status in strict precedence order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ThreadStatus {
    /// Pending approval on this thread or a child subagent (highest precedence).
    Approval,
    /// Structured user input question pending.
    Input,
    /// Waiting solely on external user action.
    Action,
    /// Remote peer or guest request pending.
    Request,
    /// Connecting to runtime transport.
    Connecting,
    /// Reconnecting to runtime transport.
    Reconnecting,
    /// Runtime transport offline.
    Offline,
    /// Waiting on child subagent, wait handle, or post-turn checkpoint finalization.
    Waiting,
    /// Workspace or harness preparation in progress.
    Preparing,
    /// Provider turn actively running.
    Working,
    /// Latest turn failed.
    Failed,
    /// Provider quota or rate limit reached.
    Limited,
    /// Idle and ready (lowest precedence).
    Ready,
}

/// Inputs used to derive a thread's raw [`ThreadStatus`] in deterministic 13-state order.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThreadStatusSignals {
    /// Thread or child subagent has an unresolved approval request.
    pub has_pending_approval: bool,
    /// Thread has a pending structured user input prompt.
    pub has_pending_input: bool,
    /// Thread requires an external operator action.
    pub needs_user_action: bool,
    /// Thread has a pending remote peer/guest request.
    pub has_pending_request: bool,
    /// Active transport connection overlay.
    pub connection: ConnectionOverlay,
    /// Thread is waiting on a child subagent or checkpoint finalization barrier.
    pub is_waiting: bool,
    /// Workspace or harness is preparing to run.
    pub is_preparing: bool,
    /// Provider turn is actively executing.
    pub is_working: bool,
    /// Latest turn ended in failure.
    pub last_turn_failed: bool,
    /// Latest turn hit provider quota or rate limiting.
    pub is_rate_limited: bool,
}

impl ThreadStatus {
    /// All 13 statuses ordered strictly from highest precedence (`0`) to lowest (`12`).
    pub const ALL_BY_PRECEDENCE: [Self; 13] = [
        Self::Approval,
        Self::Input,
        Self::Action,
        Self::Request,
        Self::Connecting,
        Self::Reconnecting,
        Self::Offline,
        Self::Waiting,
        Self::Preparing,
        Self::Working,
        Self::Failed,
        Self::Limited,
        Self::Ready,
    ];

    /// Numeric precedence rank where `0` (`Approval`) is highest and `12` (`Ready`) is lowest.
    pub const fn precedence(self) -> u8 {
        match self {
            Self::Approval => 0,
            Self::Input => 1,
            Self::Action => 2,
            Self::Request => 3,
            Self::Connecting => 4,
            Self::Reconnecting => 5,
            Self::Offline => 6,
            Self::Waiting => 7,
            Self::Preparing => 8,
            Self::Working => 9,
            Self::Failed => 10,
            Self::Limited => 11,
            Self::Ready => 12,
        }
    }

    /// Returns the highest-precedence status among `statuses`, defaulting to [`Self::Ready`].
    pub fn highest(statuses: impl IntoIterator<Item = Self>) -> Self {
        statuses
            .into_iter()
            .min_by_key(|status| status.precedence())
            .unwrap_or(Self::Ready)
    }

    /// Derives the raw [`ThreadStatus`] from domain signals in strict 13-state precedence order.
    pub const fn derive(signals: ThreadStatusSignals) -> Self {
        if signals.has_pending_approval {
            return Self::Approval;
        }
        if signals.has_pending_input {
            return Self::Input;
        }
        if signals.needs_user_action {
            return Self::Action;
        }
        if signals.has_pending_request {
            return Self::Request;
        }
        match signals.connection {
            ConnectionOverlay::Connecting => return Self::Connecting,
            ConnectionOverlay::Reconnecting => return Self::Reconnecting,
            ConnectionOverlay::Offline => return Self::Offline,
            ConnectionOverlay::Connected => {}
        }
        if signals.is_waiting {
            return Self::Waiting;
        }
        if signals.is_preparing {
            return Self::Preparing;
        }
        if signals.is_working {
            return Self::Working;
        }
        if signals.last_turn_failed {
            return Self::Failed;
        }
        if signals.is_rate_limited {
            return Self::Limited;
        }
        Self::Ready
    }

    /// Returns the execution row status without overwriting a `Failed` outcome when seen.
    ///
    /// Seen attention state (`!has_unseen_failure`) quiets visual emphasis via
    /// [`Self::should_recede_row`] while preserving the honest `Failed` status.
    pub const fn resolve_row_status(raw: Self, _has_unseen_failure: bool) -> Self {
        raw
    }

    /// Returns `true` when a thread list row should recede in visual contrast.
    ///
    /// A row recedes when it is neither selected, unread (`has_unseen_completion ||
    /// has_unseen_failure`), nor woke, and its resolved status is busy (`Preparing`, `Working`,
    /// `Waiting`), `Ready`, seen `Failed`, or `Approval` (pending approvals remain surfaced in
    /// the top Needs Attention strip). Unseen failures remain high contrast because `is_unread`
    /// is `true`.
    pub const fn should_recede_row(
        resolved_status: Self,
        is_selected: bool,
        is_unread: bool,
        is_woke: bool,
    ) -> bool {
        if is_selected || is_unread || is_woke {
            return false;
        }
        matches!(
            resolved_status,
            Self::Preparing
                | Self::Working
                | Self::Waiting
                | Self::Ready
                | Self::Failed
                | Self::Approval
        )
    }
}

/// Sidebar triage section placement for a thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ThreadSection {
    /// Pinned above active threads.
    Pinned,
    /// Primary active workspace list.
    Active,
    /// Dedicated working shelf (when enabled and ungrouped).
    Working,
    /// Snoozed until a deadline or wake trigger.
    Snoozed,
    /// Automatically or manually settled inactive thread.
    Settled,
    /// Archived thread.
    Archived,
}

/// Inputs for deterministic [`ThreadSection::derive`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadSectionInput<'a> {
    /// Whether the thread is archived.
    pub archived: bool,
    /// Whether the thread is snoozed.
    pub snoozed: bool,
    /// Whether the thread is settled.
    pub settled: bool,
    /// Whether the thread is pinned.
    pub pinned: bool,
    /// Whether the working shelf is enabled.
    pub working_shelf_enabled: bool,
    /// Optional thread group identifier.
    pub group_id: Option<&'a str>,
    /// Current resolved thread status.
    pub status: ThreadStatus,
}

impl ThreadSection {
    /// Derives section placement in strict precedence:
    /// `Archived` > `Snoozed` > `Settled` > `Pinned` > `Working` (if enabled & ungrouped) > `Active`.
    pub const fn derive(input: ThreadSectionInput<'_>) -> Self {
        if input.archived {
            return Self::Archived;
        }
        if input.snoozed {
            return Self::Snoozed;
        }
        if input.settled {
            return Self::Settled;
        }
        if input.pinned {
            return Self::Pinned;
        }
        if input.working_shelf_enabled
            && input.group_id.is_none()
            && matches!(
                input.status,
                ThreadStatus::Preparing | ThreadStatus::Working | ThreadStatus::Waiting
            )
        {
            return Self::Working;
        }
        Self::Active
    }
}

/// Tool/activity display verbosity inside a thread view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ActivityVerbosity {
    /// Show every tool call and activity item.
    #[default]
    All,
    /// Show running tools, collapse succeeded tools upon completion.
    HideSuccessful,
    /// Hide non-error tool details.
    HideAll,
    /// Minimal distraction-free prose view.
    Zen,
}

/// Prompt submission delivery mode when a turn is already active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryMode {
    /// Steer the active turn immediately.
    #[default]
    Steer,
    /// Append to the thread's pending follow-up queue.
    Queue,
}

/// Agent interaction mode for a thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum InteractionMode {
    /// Full edit/build execution mode.
    #[default]
    Build,
    /// Read-only planning mode.
    Plan,
}

/// Kind of operator approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    /// Shell command execution.
    Command,
    /// File modification.
    FileEdit,
    /// Harness permission escalation.
    Permission,
    /// Repository or user hook.
    Hook,
    /// Host-mediated MCP tool invocation.
    McpTool,
    /// Structured user input prompt.
    UserInput,
}

/// Lifecycle state of an approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    /// Awaiting operator decision.
    Pending,
    /// Approved (`allow_once` or `allow_always`).
    Approved,
    /// Rejected by operator.
    Rejected,
    /// Expired before resolution.
    Expired,
    /// Cancelled because the parent turn ended or was interrupted.
    Cancelled,
}

/// Operator resolution decision for an approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    /// Allow this single invocation.
    AllowOnce,
    /// Allow matching future invocations according to rule patterns.
    AllowAlways,
    /// Reject the requested action.
    Reject,
}

/// Live ephemeral command output stream channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum CommandOutputStream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// Scope for host-extracted Git diffs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum DiffScope {
    /// Turn-only authored diff excluding upstream merge drift.
    #[default]
    Turn,
    /// Uncommitted working-tree changes.
    Uncommitted,
    /// Full branch diff relative to base ref.
    Branch,
}

/// Structured wire RPC error codes (value-free).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum RpcErrorCode {
    /// Malformed or unsupported WebSocket frame.
    InvalidFrame,
    /// Missing or invalid RPC parameters.
    InvalidParams,
    /// Missing or invalid authentication credential.
    Unauthorized,
    /// Authenticated caller lacks capability or attempted a local-only action remotely.
    Forbidden,
    /// Requested entity does not exist.
    NotFound,
    /// State conflict (for example, idempotency payload mismatch or already-resolved approval).
    Conflict,
    /// Thread has a pending approval blocking prompt submission.
    ApprovalPending,
    /// Configured harness binary or runtime is unavailable.
    HarnessUnavailable,
    /// Dual-Mode trust boundary violation.
    TrustBoundaryViolation,
    /// Capacity or rate limit exceeded (for example, Chore concurrency cap).
    RateLimited,
    /// Unexpected internal error.
    InternalError,
}

/// Lifecycle state of a queued follow-up turn chip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum QueuedTurnState {
    /// Launching as the next turn.
    Starting,
    /// Injecting into the active turn as a steer.
    Steering,
    /// Waiting in queue order.
    Queued,
    /// Held after a turn error or interruption until operator acts.
    Stranded,
}

/// Output channel for streaming turn deltas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum TurnDeltaChannel {
    /// Assistant response text.
    Text,
    /// Reasoning/thinking stream.
    Reasoning,
}

/// Role of a durable turn transcript message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum MessageRole {
    /// Operator message.
    User,
    /// Assistant message.
    Assistant,
    /// System note.
    System,
}

/// Outcome of a completed tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    /// Tool completed cleanly.
    Succeeded,
    /// Tool returned an error.
    Failed,
    /// Tool was blocked by approval or security guard.
    Blocked,
}

/// Terminal outcome of a completed turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum TurnCompletionStatus {
    /// Turn completed successfully.
    Succeeded,
    /// Turn failed with an error.
    Failed,
    /// Turn was interrupted by operator.
    Interrupted,
    /// Turn was blocked by security or approval policy.
    Blocked,
    /// Turn hit provider quota or rate limit.
    Limited,
}

/// Non-destructive append-only context edit operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ContextEditOp {
    /// Omit the target transcript item when projecting prompt context.
    Omit,
    /// Replace the target transcript item's text in projected prompt context.
    Replace,
}

/// File change classification inside a Git diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum DiffFileStatus {
    /// Newly added file.
    Added,
    /// Modified existing file.
    Modified,
    /// Deleted file.
    Deleted,
    /// Renamed file.
    Renamed,
    /// Binary file change.
    Binary,
}

/// Queue mutation operation for `thread.queue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum QueueOp {
    /// Append a new queued prompt.
    Enqueue,
    /// Edit an existing queued prompt's text.
    Edit,
    /// Remove a queued item.
    Remove,
    /// Move a queued item to `target_index`.
    Reorder,
}

/// Registered repository or local project folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Project {
    /// Unique project identifier.
    pub id: ProjectId,
    /// Display name.
    pub name: String,
    /// Host filesystem root path.
    pub root_path: String,
    /// Default Git branch if detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub default_branch: Option<String>,
    /// Default trust mode for new workspaces in this project.
    pub default_trust_mode: TrustMode,
    /// Default harness backend for new threads in this project.
    pub default_harness: HarnessKind,
    /// Optional explicit harness descriptor ID (for example `"opencode"`, `"agy"`, or custom ACP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub harness_id: Option<String>,
    /// Creation timestamp in Unix milliseconds.
    #[ts(type = "number")]
    pub created_at_ms: u64,
    /// Last update timestamp in Unix milliseconds.
    #[ts(type = "number")]
    pub updated_at_ms: u64,
}

/// Materialized execution workspace belonging to a [`Project`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Workspace {
    /// Unique workspace identifier.
    pub id: WorkspaceId,
    /// Owning project identifier.
    pub project_id: ProjectId,
    /// Display name.
    pub name: String,
    /// Runtime kind (`local_dir`, `git_worktree`, `container_sandbox`, `cloud_orb`).
    pub kind: WorkspaceKind,
    /// Non-downgradable trust mode matching [`WorkspaceKind::required_trust_mode`].
    pub trust_mode: TrustMode,
    /// Filesystem path for this workspace.
    pub path: String,
    /// Checked-out Git branch if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub branch: Option<String>,
    /// Base Git ref for diffing and PR creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub base_ref: Option<String>,
    /// Whether this workspace has been archived.
    pub archived: bool,
    /// Creation timestamp in Unix milliseconds.
    #[ts(type = "number")]
    pub created_at_ms: u64,
    /// Last update timestamp in Unix milliseconds.
    #[ts(type = "number")]
    pub updated_at_ms: u64,
}

/// Purpose discriminator for interactive PTY sessions returned by `pty.*` RPCs so reload and
/// reattach never route shell commands into an interactive agent terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum PtyPurpose {
    /// Operator shell session opened with the host shell.
    #[default]
    Shell,
    /// Thread-attached CLI agent session opened via `attach_thread_id`.
    Agent,
}

/// Queued follow-up prompt chip attached to a [`Thread`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct QueuedTurn {
    /// Unique identifier for this queue item.
    pub queue_item_id: String,
    /// Prompt text.
    pub prompt: String,
    /// Intended delivery mode.
    pub delivery_mode: DeliveryMode,
    /// Optional interaction mode override captured when this prompt was queued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub interaction_mode: Option<InteractionMode>,
    /// Optional explicit harness kind override when queueing a provider switch without `harness_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub harness: Option<HarnessKind>,
    /// Optional explicit harness identifier override captured when this prompt was queued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub harness_id: Option<String>,
    /// Optional explicit model override captured when this prompt was queued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub model: Option<String>,
    /// When `Some(true)`, clears the thread's persisted model override on dequeue so the CLI default applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub clear_model: Option<bool>,
    /// Current lifecycle state.
    pub state: QueuedTurnState,
    /// Enqueue timestamp in Unix milliseconds.
    #[ts(type = "number")]
    pub created_at_ms: u64,
}

/// Materialized thread projection matching `PROTOCOL.md` verbatim.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Thread {
    /// Unique thread identifier.
    pub id: ThreadId,
    /// Owning project identifier.
    pub project_id: ProjectId,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional parent thread identifier for subagent tasks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub parent_thread_id: Option<ThreadId>,
    /// Optional group identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub group_id: Option<String>,
    /// Human-readable title.
    pub title: String,
    /// Harness backend executing turns on this thread.
    pub harness: HarnessKind,
    /// Optional explicit harness descriptor ID (for example `"opencode"`, `"agy"`, or custom ACP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub harness_id: Option<String>,
    /// Optional persisted native CLI session identifier used for resume continuity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub native_session_id: Option<String>,
    /// Optional model identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub model: Option<String>,
    /// Inherited non-downgradable trust mode.
    pub trust_mode: TrustMode,
    /// Derived 13-state status.
    pub status: ThreadStatus,
    /// Derived sidebar section placement.
    pub section: ThreadSection,
    /// Current Build/Plan interaction mode.
    pub interaction_mode: InteractionMode,
    /// Current activity verbosity filter.
    pub activity_verbosity: ActivityVerbosity,
    /// Whether pinned by operator.
    pub pinned: bool,
    /// Whether settled by operator or inactivity timer.
    pub settled: bool,
    /// Whether archived.
    pub archived: bool,
    /// Whether snoozed.
    pub snoozed: bool,
    /// Optional snooze wake deadline in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub snoozed_until_ms: Option<u64>,
    /// Whether freshly woken from snooze.
    pub woke: bool,
    /// Whether at least one approval is currently pending on this thread.
    pub has_pending_approval: bool,
    /// Whether a non-quiet completion occurred since last visit.
    pub has_unseen_completion: bool,
    /// Whether a failure occurred since last visit.
    pub has_unseen_failure: bool,
    /// Whether the most recent turn finished quietly.
    pub latest_turn_quiet: bool,
    /// Identifier of the most recent turn if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub latest_turn_id: Option<TurnId>,
    /// Total number of turns started on this thread.
    pub turn_count: u32,
    /// Ordered pending follow-up queue items.
    pub queue: Vec<QueuedTurn>,
    /// Last timestamp when the operator viewed this thread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub last_visited_at_ms: Option<u64>,
    /// Timestamp of last completed turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub last_completed_at_ms: Option<u64>,
    /// Timestamp of last failed turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub last_failure_at_ms: Option<u64>,
    /// Thread creation timestamp in Unix milliseconds.
    #[ts(type = "number")]
    pub created_at_ms: u64,
    /// Last thread update timestamp in Unix milliseconds.
    #[ts(type = "number")]
    pub updated_at_ms: u64,
}

impl Thread {
    /// Returns `true` if the thread has an unseen completion or unseen failure.
    pub const fn is_unread(&self) -> bool {
        self.has_unseen_completion || self.has_unseen_failure
    }

    /// Returns the visual row status applying seen-failure settling.
    pub const fn resolved_row_status(&self) -> ThreadStatus {
        ThreadStatus::resolve_row_status(self.status, self.has_unseen_failure)
    }

    /// Returns whether this thread's list row should visually recede.
    pub const fn should_recede_row(&self, is_selected: bool) -> bool {
        ThreadStatus::should_recede_row(
            self.resolved_row_status(),
            is_selected,
            self.is_unread(),
            self.woke,
        )
    }

    /// Recomputes `section` using canonical [`ThreadSection::derive`] rules.
    pub fn recompute_section(&mut self, working_shelf_enabled: bool) {
        self.section = ThreadSection::derive(ThreadSectionInput {
            archived: self.archived,
            snoozed: self.snoozed,
            settled: self.settled,
            pinned: self.pinned,
            working_shelf_enabled,
            group_id: self.group_id.as_deref(),
            status: self.resolved_row_status(),
        });
    }
}

/// Pending or resolved operator approval request matching `PROTOCOL.md` verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ApprovalRequest {
    /// Unique approval identifier.
    pub id: ApprovalId,
    /// Thread requesting approval.
    pub thread_id: ThreadId,
    /// Associated turn identifier if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub turn_id: Option<TurnId>,
    /// Approval kind.
    pub kind: ApprovalKind,
    /// Current approval lifecycle status.
    pub status: ApprovalStatus,
    /// Short title displayed in the approval card.
    pub title: String,
    /// Concise summary of the requested action.
    pub summary: String,
    /// Redacted command/tool arguments (never raw secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub arguments_redacted: Option<String>,
    /// Optional unified patch preview.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub patch_preview: Option<String>,
    /// Optional rule patterns suggested for `allow_always`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub proposed_always_patterns: Option<Vec<String>>,
    /// Operator decision once resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub decision: Option<ApprovalDecision>,
    /// Optional operator feedback attached to the resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub feedback: Option<String>,
    /// Creation timestamp in Unix milliseconds.
    #[ts(type = "number")]
    pub created_at_ms: u64,
    /// Resolution timestamp in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub resolved_at_ms: Option<u64>,
}

/// Domain alias for [`ApprovalRequest`].
pub type Approval = ApprovalRequest;

/// Lifecycle state of a materialized [`Turn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnLifecycleStatus {
    /// Turn is actively running on the harness.
    Running,
    /// Provider turn completed and awaits checkpoint capture.
    AwaitingCheckpoint,
    /// Post-turn checkpoint capture failed; barrier remains active until resolved.
    CheckpointFailed,
    /// Turn completed successfully.
    Succeeded,
    /// Turn failed.
    Failed,
    /// Turn was interrupted.
    Interrupted,
    /// Turn was blocked by security or approval policy.
    Blocked,
    /// Turn hit provider quota/rate limits.
    Limited,
}

impl TurnLifecycleStatus {
    /// Returns `true` while the turn has not yet reached a terminal state.
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Running | Self::AwaitingCheckpoint)
    }

    /// Returns `true` while the post-turn checkpoint barrier remains active.
    pub const fn holds_checkpoint_barrier(self) -> bool {
        matches!(self, Self::AwaitingCheckpoint | Self::CheckpointFailed)
    }

    /// Maps a [`TurnCompletionStatus`] to its corresponding [`TurnLifecycleStatus`].
    pub const fn from_completion(status: TurnCompletionStatus) -> Self {
        match status {
            TurnCompletionStatus::Succeeded => Self::Succeeded,
            TurnCompletionStatus::Failed => Self::Failed,
            TurnCompletionStatus::Interrupted => Self::Interrupted,
            TurnCompletionStatus::Blocked => Self::Blocked,
            TurnCompletionStatus::Limited => Self::Limited,
        }
    }
}

/// Materialized turn record stored in projections and orchestrator state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Turn {
    /// Unique turn identifier.
    pub id: TurnId,
    /// Owning thread identifier.
    pub thread_id: ThreadId,
    /// User prompt that started the turn.
    pub prompt: String,
    /// Delivery mode used to start the turn.
    pub delivery_mode: DeliveryMode,
    /// Interaction mode active at turn start.
    pub interaction_mode: InteractionMode,
    /// Harness executing the turn.
    pub harness: HarnessKind,
    /// Optional model name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Current turn lifecycle status.
    pub status: TurnLifecycleStatus,
    /// Whether completion should stay quiet.
    pub quiet: bool,
    /// Optional completion summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Optional structured error code on failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<RpcErrorCode>,
    /// Turn start timestamp in Unix milliseconds.
    pub started_at_ms: u64,
    /// Turn completion timestamp in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_ms: Option<u64>,
    /// Total execution duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Persisted Git `HEAD` SHA/ref captured when the turn started for exact turn-only diffs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_ref: Option<String>,
    /// Timestamp when turn-specific operator cancellation was requested (survives lane races).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_requested_at_ms: Option<u64>,
    /// Hidden checkpoint Git ref once captured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_git_ref: Option<String>,
    /// SHA-256 digest of the captured turn diff.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_diff_sha256: Option<String>,
    /// Value-free failure summary recorded when checkpoint capture fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_error: Option<String>,
}

/// Append-only non-destructive edit layered onto a thread's projected prompt context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextEdit {
    /// Unique edit identifier.
    pub edit_id: String,
    /// Owning thread identifier.
    pub thread_id: ThreadId,
    /// Optional branch identifier scoping the edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
    /// Target transcript item identifier.
    pub target_item_id: String,
    /// Edit operation (`omit` or `replace`).
    pub op: ContextEditOp,
    /// Replacement text when `op == ContextEditOp::Replace`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_text: Option<String>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

/// Summary metadata for a single unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct DiffHunkSummary {
    /// Unified diff hunk header (`@@ -a,b +c,d @@`).
    pub header: String,
    /// Starting line in the old file.
    pub old_start: u32,
    /// Line count in the old file.
    pub old_lines: u32,
    /// Starting line in the new file.
    pub new_start: u32,
    /// Line count in the new file.
    pub new_lines: u32,
}

/// Diff metadata and optional unified patch for one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct DiffFile {
    /// Current relative path.
    pub path: String,
    /// Previous path when renamed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub old_path: Option<String>,
    /// File change status.
    pub status: DiffFileStatus,
    /// Inserted line count.
    pub insertions: u32,
    /// Deleted line count.
    pub deletions: u32,
    /// Optional unified patch body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub patch: Option<String>,
    /// Hunk header summaries.
    pub hunks: Vec<DiffHunkSummary>,
}

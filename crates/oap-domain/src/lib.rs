//! Pure zero-I/O domain model and synchronous orchestrator for Open Agent Platform v2.
//!
//! This crate intentionally depends on zero I/O crates, zero database drivers, and zero
//! async runtimes.

pub mod event;
pub mod id;
pub mod orchestrator;
pub mod types;

pub use event::{DomainEvent, EventEnvelope};
pub use id::{
    ApprovalId, CommandId, EventLogId, IdError, MAX_ID_LEN, ProjectId, PtyId, ThreadId, TurnId,
    WorkspaceId, validate_id,
};
pub use orchestrator::{
    CommandError, Decision, DecisionReceipt, DomainCommand, DomainError, DomainSnapshot,
    Orchestrator, OutboxEffect, OutboxEffectPayload, OutboxLane, PromptDisposition,
    RecordedReceipt,
};
pub use types::{
    ActivityVerbosity, Approval, ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalStatus,
    CommandOutputStream, ConnectionOverlay, ContextEdit, ContextEditOp, DeliveryMode, DiffFile,
    DiffFileStatus, DiffHunkSummary, DiffScope, HarnessCapabilities, HarnessDescriptor,
    HarnessKind, InteractionMode, MessageRole, PriorityClass, Project, PtyPurpose, QueueOp,
    QueuedTurn, QueuedTurnState, RpcErrorCode, Thread, ThreadSection, ThreadSectionInput,
    ThreadStatus, ThreadStatusSignals, ToolStatus, TrustMode, Turn, TurnCompletionStatus,
    TurnDeltaChannel, TurnLifecycleStatus, Workspace, WorkspaceKind,
};

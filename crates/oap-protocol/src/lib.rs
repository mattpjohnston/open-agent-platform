//! Normative OAP v2 wire protocol structs, WebSocket frames, 35 RPCs, and `ts-rs` codegen.

pub mod export;
pub mod frames;
pub mod rpc;

pub use export::{
    ExportBundleError, ExportReport, PROTOCOL_TS_FILENAME, export_typescript,
    render_typescript_bundle,
};
pub use frames::{
    ClientFrame, CommandOutputFrame, DEFAULT_REPLAY_WINDOW_MAX_GAP, HealthResponse, HealthStatus,
    MAX_CLIENT_FRAME_BYTES, PTY_DIM_MAX, PTY_DIM_MIN, PtyErrorOp, PtyOutputFrame, SequencedEvent,
    ServerFrame, TurnDeltaFrame, WS_CLOSE_SLOW_CONSUMER, WS_CLOSE_SLOW_CONSUMER_REASON,
    validate_pty_dimensions,
};
pub use oap_domain::{
    ActivityVerbosity, ApprovalDecision, ApprovalId, ApprovalKind, ApprovalRequest, ApprovalStatus,
    CommandId, CommandOutputStream, ContextEditOp, DeliveryMode, DiffFile, DiffFileStatus,
    DiffHunkSummary, DiffScope, DomainEvent, EventEnvelope, EventLogId, HarnessCapabilities,
    HarnessDescriptor, HarnessKind, InteractionMode, MessageRole, Project, ProjectId, PtyId,
    QueueOp, QueuedTurn, QueuedTurnState, RpcErrorCode, Thread, ThreadId, ThreadSection,
    ThreadStatus, ToolStatus, TrustMode, TurnCompletionStatus, TurnDeltaChannel, TurnId, Workspace,
    WorkspaceId, WorkspaceKind,
};
pub use rpc::{
    ApprovalResolveParams, ApprovalResolveResult, DiffGetParams, DiffGetResult, FindSessionParams,
    FindSessionResult, ForeignSessionFormatWire, GitCommitParams, GitCommitResult,
    GitCommitSummary, GitListCommitsParams, GitListCommitsResult, GitOpenPrParams, GitOpenPrResult,
    GitRestackGroupParam, GitRestackParams, GitRestackResult, GuidanceInspectParams,
    GuidanceInspectResult, HarnessListParams, HarnessListResult, ProjectListParams,
    ProjectListResult, ProjectRegisterParams, ProjectRegisterResult, PtyAttachParams,
    PtyAttachResult, PtyCloseParams, PtyCloseResult, PtyListParams, PtyListResult, PtyOpenParams,
    PtyOpenResult, PtySummary, ReadSessionParams, ReadSessionResult, RpcMethod,
    SessionAttachParams, SessionAttachResult, SessionContextEditItem, SessionHandoffDraftParams,
    SessionHandoffDraftResult, SessionImportParams, SessionImportResult, SessionRecordItem,
    SessionSearchHitItem, SessionTurnItem, SystemHealthParams, SystemHealthResult,
    ThreadCreateParams, ThreadCreateResult, ThreadExportFormat, ThreadExportParams,
    ThreadExportResult, ThreadForkParams, ThreadForkResult, ThreadGetParams, ThreadGetResult,
    ThreadInterruptParams, ThreadInterruptResult, ThreadListParams, ThreadListResult,
    ThreadQueueParams, ThreadQueueResult, ThreadRetryCheckpointParams, ThreadRetryCheckpointResult,
    ThreadRevertParams, ThreadRevertResult, ThreadSendDisposition, ThreadSendParams,
    ThreadSendResult, ThreadSetTriageParams, ThreadSetTriageResult, ThreadSteerParams,
    ThreadSteerResult, WorkspaceCreateParams, WorkspaceCreateResult, WorkspaceGrantTrustParams,
    WorkspaceGrantTrustResult, WorkspaceTrustStatusParams, WorkspaceTrustStatusResult,
};

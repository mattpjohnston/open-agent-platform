//! Deterministic single-file TypeScript bundle exporter powered by `ts-rs`.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use oap_domain::{
    ActivityVerbosity, ApprovalDecision, ApprovalId, ApprovalKind, ApprovalRequest, ApprovalStatus,
    CommandId, CommandOutputStream, ContextEditOp, DeliveryMode, DiffFile, DiffFileStatus,
    DiffHunkSummary, DiffScope, DomainEvent, EventEnvelope, EventLogId, HarnessCapabilities,
    HarnessDescriptor, HarnessKind, InteractionMode, MessageRole, Project, ProjectId, PtyId,
    PtyPurpose, QueueOp, QueuedTurn, QueuedTurnState, RpcErrorCode, Thread, ThreadId,
    ThreadSection, ThreadStatus, ToolStatus, TrustMode, TurnCompletionStatus, TurnDeltaChannel,
    TurnId, Workspace, WorkspaceId, WorkspaceKind,
};
use thiserror::Error;
use ts_rs::{Config, TS};

use crate::frames::{
    ClientFrame, CommandOutputFrame, HealthResponse, HealthStatus, PtyErrorOp, PtyOutputFrame,
    ServerFrame, TurnDeltaFrame,
};
use crate::rpc::{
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

/// Canonical output filename inside the target generated directory.
pub const PROTOCOL_TS_FILENAME: &str = "protocol.ts";

/// Errors returned while exporting or drift-checking generated TypeScript bindings.
#[derive(Debug, Error)]
pub enum ExportBundleError {
    /// Target file is missing during `--check`.
    #[error("generated TypeScript file is missing: {path}")]
    MissingFile {
        /// Expected file path.
        path: PathBuf,
    },
    /// Target file contents differ from freshly generated TypeScript bindings.
    #[error("generated TypeScript drift detected in {path}; run export-ts to regenerate")]
    DriftDetected {
        /// Drifted file path.
        path: PathBuf,
    },
    /// Filesystem I/O failure.
    #[error("I/O error on {path}: {source}")]
    Io {
        /// File or directory path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}

/// Summary returned by [`export_typescript`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReport {
    /// Written or checked file path (`<out_dir>/protocol.ts`).
    pub path: PathBuf,
    /// Exact UTF-8 byte length of the generated TypeScript file.
    pub bytes: usize,
    /// Whether this invocation ran in `--check` mode without modifying disk.
    pub check_only: bool,
}

fn push_decl<T: TS>(out: &mut String, cfg: &Config) {
    let decl = T::decl(cfg);
    out.push_str("export ");
    for (idx, line) in decl.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(line.trim_end_matches([' ', '\t']));
    }
    out.push_str("\n\n");
}

fn push_domain_and_frame_decls(out: &mut String, cfg: &Config) {
    // 1. Refinement IDs
    push_decl::<ProjectId>(out, cfg);
    push_decl::<WorkspaceId>(out, cfg);
    push_decl::<ThreadId>(out, cfg);
    push_decl::<TurnId>(out, cfg);
    push_decl::<ApprovalId>(out, cfg);
    push_decl::<CommandId>(out, cfg);
    push_decl::<PtyId>(out, cfg);
    push_decl::<EventLogId>(out, cfg);

    // 2. Shared value enums
    push_decl::<HealthStatus>(out, cfg);
    push_decl::<TrustMode>(out, cfg);
    push_decl::<WorkspaceKind>(out, cfg);
    push_decl::<HarnessKind>(out, cfg);
    push_decl::<HarnessCapabilities>(out, cfg);
    push_decl::<HarnessDescriptor>(out, cfg);
    push_decl::<ThreadStatus>(out, cfg);
    push_decl::<ThreadSection>(out, cfg);
    push_decl::<ActivityVerbosity>(out, cfg);
    push_decl::<DeliveryMode>(out, cfg);
    push_decl::<InteractionMode>(out, cfg);
    push_decl::<ApprovalKind>(out, cfg);
    push_decl::<ApprovalStatus>(out, cfg);
    push_decl::<ApprovalDecision>(out, cfg);
    push_decl::<CommandOutputStream>(out, cfg);
    push_decl::<PtyPurpose>(out, cfg);
    push_decl::<DiffScope>(out, cfg);
    push_decl::<RpcErrorCode>(out, cfg);
    push_decl::<QueuedTurnState>(out, cfg);
    push_decl::<TurnDeltaChannel>(out, cfg);
    push_decl::<MessageRole>(out, cfg);
    push_decl::<ToolStatus>(out, cfg);
    push_decl::<TurnCompletionStatus>(out, cfg);
    push_decl::<ContextEditOp>(out, cfg);
    push_decl::<DiffFileStatus>(out, cfg);
    push_decl::<QueueOp>(out, cfg);
    push_decl::<ThreadSendDisposition>(out, cfg);
    push_decl::<ThreadExportFormat>(out, cfg);
    push_decl::<ForeignSessionFormatWire>(out, cfg);

    // 3. Health & projection entities
    push_decl::<HealthResponse>(out, cfg);
    push_decl::<Project>(out, cfg);
    push_decl::<Workspace>(out, cfg);
    push_decl::<QueuedTurn>(out, cfg);
    push_decl::<Thread>(out, cfg);
    push_decl::<ApprovalRequest>(out, cfg);
    push_decl::<DiffHunkSummary>(out, cfg);
    push_decl::<DiffFile>(out, cfg);

    // 4. Domain events & sequenced envelope
    push_decl::<DomainEvent>(out, cfg);
    push_decl::<EventEnvelope>(out, cfg);
    out.push_str("export type SequencedEvent = EventEnvelope;\n\n");

    // 5. Ephemeral streaming payloads & WebSocket frames
    push_decl::<PtyErrorOp>(out, cfg);
    push_decl::<PtyOutputFrame>(out, cfg);
    push_decl::<CommandOutputFrame>(out, cfg);
    push_decl::<TurnDeltaFrame>(out, cfg);
    push_decl::<RpcMethod>(out, cfg);
    push_decl::<ClientFrame>(out, cfg);
    push_decl::<ServerFrame>(out, cfg);
}

fn push_rpc_decls(out: &mut String, cfg: &Config) {
    // 6. All 24 Phase 1 RPC parameter & result types
    push_decl::<SystemHealthParams>(out, cfg);
    push_decl::<SystemHealthResult>(out, cfg);
    push_decl::<ProjectRegisterParams>(out, cfg);
    push_decl::<ProjectRegisterResult>(out, cfg);
    push_decl::<ProjectListParams>(out, cfg);
    push_decl::<ProjectListResult>(out, cfg);
    push_decl::<WorkspaceCreateParams>(out, cfg);
    push_decl::<WorkspaceCreateResult>(out, cfg);
    push_decl::<ThreadCreateParams>(out, cfg);
    push_decl::<ThreadCreateResult>(out, cfg);
    push_decl::<ThreadListParams>(out, cfg);
    push_decl::<ThreadListResult>(out, cfg);
    push_decl::<ThreadGetParams>(out, cfg);
    push_decl::<ThreadGetResult>(out, cfg);
    push_decl::<ThreadSendParams>(out, cfg);
    push_decl::<ThreadSendResult>(out, cfg);
    push_decl::<ThreadSteerParams>(out, cfg);
    push_decl::<ThreadSteerResult>(out, cfg);
    push_decl::<ThreadQueueParams>(out, cfg);
    push_decl::<ThreadQueueResult>(out, cfg);
    push_decl::<ThreadInterruptParams>(out, cfg);
    push_decl::<ThreadInterruptResult>(out, cfg);
    push_decl::<ThreadSetTriageParams>(out, cfg);
    push_decl::<ThreadSetTriageResult>(out, cfg);
    push_decl::<ThreadRetryCheckpointParams>(out, cfg);
    push_decl::<ThreadRetryCheckpointResult>(out, cfg);
    push_decl::<ThreadForkParams>(out, cfg);
    push_decl::<ThreadForkResult>(out, cfg);
    push_decl::<ThreadRevertParams>(out, cfg);
    push_decl::<ThreadRevertResult>(out, cfg);
    push_decl::<ThreadExportParams>(out, cfg);
    push_decl::<ThreadExportResult>(out, cfg);
    push_decl::<ApprovalResolveParams>(out, cfg);
    push_decl::<ApprovalResolveResult>(out, cfg);
    push_decl::<PtyOpenParams>(out, cfg);
    push_decl::<PtyOpenResult>(out, cfg);
    push_decl::<PtyCloseParams>(out, cfg);
    push_decl::<PtyCloseResult>(out, cfg);
    push_decl::<PtySummary>(out, cfg);
    push_decl::<PtyAttachParams>(out, cfg);
    push_decl::<PtyAttachResult>(out, cfg);
    push_decl::<PtyListParams>(out, cfg);
    push_decl::<PtyListResult>(out, cfg);
    push_decl::<DiffGetParams>(out, cfg);
    push_decl::<DiffGetResult>(out, cfg);
    push_decl::<GitCommitParams>(out, cfg);
    push_decl::<GitCommitResult>(out, cfg);
    push_decl::<GitOpenPrParams>(out, cfg);
    push_decl::<GitOpenPrResult>(out, cfg);
    // 6b. 6 Phase 2 RPC parameter, DTO, and result types
    push_decl::<FindSessionParams>(out, cfg);
    push_decl::<SessionSearchHitItem>(out, cfg);
    push_decl::<FindSessionResult>(out, cfg);
    push_decl::<ReadSessionParams>(out, cfg);
    push_decl::<SessionTurnItem>(out, cfg);
    push_decl::<SessionRecordItem>(out, cfg);
    push_decl::<SessionContextEditItem>(out, cfg);
    push_decl::<ReadSessionResult>(out, cfg);
    push_decl::<GuidanceInspectParams>(out, cfg);
    push_decl::<GuidanceInspectResult>(out, cfg);
    push_decl::<GitRestackGroupParam>(out, cfg);
    push_decl::<GitRestackParams>(out, cfg);
    push_decl::<GitRestackResult>(out, cfg);
    push_decl::<SessionImportParams>(out, cfg);
    push_decl::<SessionImportResult>(out, cfg);
    push_decl::<SessionHandoffDraftParams>(out, cfg);
    push_decl::<SessionHandoffDraftResult>(out, cfg);
    push_decl::<HarnessListParams>(out, cfg);
    push_decl::<HarnessListResult>(out, cfg);
    push_decl::<WorkspaceTrustStatusParams>(out, cfg);
    push_decl::<WorkspaceTrustStatusResult>(out, cfg);
    push_decl::<WorkspaceGrantTrustParams>(out, cfg);
    push_decl::<WorkspaceGrantTrustResult>(out, cfg);
    push_decl::<SessionAttachParams>(out, cfg);
    push_decl::<SessionAttachResult>(out, cfg);
    push_decl::<GitListCommitsParams>(out, cfg);
    push_decl::<GitCommitSummary>(out, cfg);
    push_decl::<GitListCommitsResult>(out, cfg);
}

/// Renders the complete, self-contained `protocol.ts` TypeScript contract from `ts-rs`.
pub fn render_typescript_bundle() -> String {
    let cfg = Config::new();
    let mut out = String::with_capacity(24 * 1024);

    out.push_str(
        "// GENERATED BY `cargo run -p oap-protocol --bin export-ts` via `ts-rs`.\n\
         // Source of truth: `crates/oap-domain` + `crates/oap-protocol` (`docs/v2/PROTOCOL.md`).\n\
         // Do not edit this file manually.\n\n",
    );

    push_domain_and_frame_decls(&mut out, &cfg);
    push_rpc_decls(&mut out, &cfg);

    // 7. Typed RPC dispatch map & mutating method set for TypeScript clients
    out.push_str(
        "export interface RpcMethodMap {\n\
         \x20 \"system.health\": { params: SystemHealthParams; result: SystemHealthResult };\n\
         \x20 \"project.register\": { params: ProjectRegisterParams; result: ProjectRegisterResult };\n\
         \x20 \"project.list\": { params: ProjectListParams; result: ProjectListResult };\n\
         \x20 \"workspace.create\": { params: WorkspaceCreateParams; result: WorkspaceCreateResult };\n\
         \x20 \"thread.create\": { params: ThreadCreateParams; result: ThreadCreateResult };\n\
         \x20 \"thread.list\": { params: ThreadListParams; result: ThreadListResult };\n\
         \x20 \"thread.get\": { params: ThreadGetParams; result: ThreadGetResult };\n\
         \x20 \"thread.send\": { params: ThreadSendParams; result: ThreadSendResult };\n\
         \x20 \"thread.steer\": { params: ThreadSteerParams; result: ThreadSteerResult };\n\
         \x20 \"thread.queue\": { params: ThreadQueueParams; result: ThreadQueueResult };\n\
         \x20 \"thread.interrupt\": { params: ThreadInterruptParams; result: ThreadInterruptResult };\n\
         \x20 \"thread.set_triage\": { params: ThreadSetTriageParams; result: ThreadSetTriageResult };\n\
         \x20 \"thread.retry_checkpoint\": { params: ThreadRetryCheckpointParams; result: ThreadRetryCheckpointResult };\n\
         \x20 \"thread.fork\": { params: ThreadForkParams; result: ThreadForkResult };\n\
         \x20 \"thread.revert\": { params: ThreadRevertParams; result: ThreadRevertResult };\n\
         \x20 \"thread.export\": { params: ThreadExportParams; result: ThreadExportResult };\n\
         \x20 \"approval.resolve\": { params: ApprovalResolveParams; result: ApprovalResolveResult };\n\
         \x20 \"pty.open\": { params: PtyOpenParams; result: PtyOpenResult };\n\
         \x20 \"pty.close\": { params: PtyCloseParams; result: PtyCloseResult };\n\
         \x20 \"pty.attach\": { params: PtyAttachParams; result: PtyAttachResult };\n\
         \x20 \"pty.list\": { params: PtyListParams; result: PtyListResult };\n\
         \x20 \"diff.get\": { params: DiffGetParams; result: DiffGetResult };\n\
         \x20 \"git.commit\": { params: GitCommitParams; result: GitCommitResult };\n\
         \x20 \"git.open_pr\": { params: GitOpenPrParams; result: GitOpenPrResult };\n\
         \x20 \"session.find\": { params: FindSessionParams; result: FindSessionResult };\n\
         \x20 \"session.read\": { params: ReadSessionParams; result: ReadSessionResult };\n\
         \x20 \"guidance.inspect\": { params: GuidanceInspectParams; result: GuidanceInspectResult };\n\
         \x20 \"git.restack\": { params: GitRestackParams; result: GitRestackResult };\n\
         \x20 \"session.import\": { params: SessionImportParams; result: SessionImportResult };\n\
         \x20 \"session.attach\": { params: SessionAttachParams; result: SessionAttachResult };\n\
         \x20 \"git.list_commits\": { params: GitListCommitsParams; result: GitListCommitsResult };\n\
         \x20 \"session.handoff_draft\": { params: SessionHandoffDraftParams; result: SessionHandoffDraftResult };\n\
         \x20 \"harness.list\": { params: HarnessListParams; result: HarnessListResult };\n\
         \x20 \"workspace.trust_status\": { params: WorkspaceTrustStatusParams; result: WorkspaceTrustStatusResult };\n\
         \x20 \"workspace.grant_trust\": { params: WorkspaceGrantTrustParams; result: WorkspaceGrantTrustResult };\n\
         }\n\n",
    );

    out.push_str(
        "export const MUTATING_RPC_METHODS: ReadonlySet<RpcMethod> = new Set<RpcMethod>([\n",
    );
    for method in RpcMethod::MUTATING {
        let _ = writeln!(out, "  \"{}\",", method.as_str());
    }
    out.push_str("]);\n");

    out
}

/// Writes or drift-checks `<out_dir>/protocol.ts`.
pub fn export_typescript(
    out_dir: impl AsRef<Path>,
    check_only: bool,
) -> Result<ExportReport, ExportBundleError> {
    let out_dir = out_dir.as_ref();
    let path = out_dir.join(PROTOCOL_TS_FILENAME);
    let expected = render_typescript_bundle();

    if check_only {
        let actual = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(ExportBundleError::MissingFile { path });
            }
            Err(source) => return Err(ExportBundleError::Io { path, source }),
        };
        if actual != expected {
            return Err(ExportBundleError::DriftDetected { path });
        }
        return Ok(ExportReport {
            path,
            bytes: expected.len(),
            check_only: true,
        });
    }

    fs::create_dir_all(out_dir).map_err(|source| ExportBundleError::Io {
        path: out_dir.to_path_buf(),
        source,
    })?;
    fs::write(&path, expected.as_bytes()).map_err(|source| ExportBundleError::Io {
        path: path.clone(),
        source,
    })?;

    Ok(ExportReport {
        path,
        bytes: expected.len(),
        check_only: false,
    })
}

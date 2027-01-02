//! Dispatcher for all 35 RPC methods backed by durable `SQLite`
//! receipts/reservations, `Orchestrator::decide`, `oap-guidance`, `oap-worktree`, `oap-harness`,
//! and `oap-pty`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use oap_domain::{
    ActivityVerbosity, CommandId, ContextEditOp, Decision, DecisionReceipt, DeliveryMode,
    DiffScope, DomainCommand, DomainEvent, HarnessKind, InteractionMode, MessageRole,
    PriorityClass, ProjectId, PromptDisposition, PtyId, RpcErrorCode, Thread, ThreadId,
    ThreadStatus, TrustMode, TurnCompletionStatus, TurnDeltaChannel, TurnId, WorkspaceId,
    WorkspaceKind,
};
use oap_guidance::{
    GuidanceBundle, GuidanceSessionTracker, SkillIndex, build_inspection,
    check_repo_mcp_json_policy,
};
use oap_harness::{
    EditableHandoffDraft, ForeignSessionFormat, HandoffRequest, ImportedMessage,
    MAX_HANDOFF_DRAFT_BYTES, detect_foreign_session_format, import_foreign_session,
    scan_workspace_config_fingerprint,
};
use oap_protocol::{
    ApprovalResolveParams, ApprovalResolveResult, DiffGetParams, DiffGetResult,
    ForeignSessionFormatWire, GitCommitParams, GitCommitResult, GitCommitSummary,
    GitListCommitsParams, GitListCommitsResult, GitOpenPrParams, GitOpenPrResult, GitRestackParams,
    GitRestackResult, GuidanceInspectParams, GuidanceInspectResult, HarnessListResult,
    HealthStatus, ProjectListResult, ProjectRegisterParams, ProjectRegisterResult, PtyAttachParams,
    PtyAttachResult, PtyCloseParams, PtyCloseResult, PtyListParams, PtyListResult, PtyOpenParams,
    PtyOpenResult, PtySummary, RpcMethod, SystemHealthResult, ThreadAttachParams,
    ThreadAttachResult, ThreadContextEditItem, ThreadCreateParams, ThreadCreateResult,
    ThreadExportParams, ThreadFindParams, ThreadFindResult, ThreadForkParams, ThreadForkResult,
    ThreadGetParams, ThreadGetResult, ThreadHandoffDraftParams, ThreadHandoffDraftResult,
    ThreadImportParams, ThreadImportResult, ThreadInterruptParams, ThreadInterruptResult,
    ThreadListParams, ThreadListResult, ThreadQueueParams, ThreadQueueResult, ThreadReadParams,
    ThreadReadResult, ThreadRecordItem, ThreadRetryCheckpointParams, ThreadRetryCheckpointResult,
    ThreadRevertParams, ThreadRevertResult, ThreadSearchHitItem, ThreadSendDisposition,
    ThreadSendParams, ThreadSendResult, ThreadSetTriageParams, ThreadSetTriageResult,
    ThreadSteerParams, ThreadSteerResult, ThreadTurnItem, WorkspaceCreateParams,
    WorkspaceCreateResult, WorkspaceGrantTrustParams, WorkspaceGrantTrustResult,
    WorkspaceTrustStatusParams, WorkspaceTrustStatusResult,
};
use oap_pty::{PtyAttachInfo, PtyError, PtyOpenRequest, PtyOutputEvent};
use oap_store::{
    CommandReceiptStatus, CommandReservationOutcome, CommitRequest, EventSink, FindSessionQuery,
    PersistedPtySession, ReadSessionRequest, SqliteEventStore, StoreError, ThreadEventCursor,
};
use oap_worktree::git::{
    prepare_checkpoint_restore, release_revert_tree, rollback_checkpoint_restore,
};
use oap_worktree::{
    CommitOptions, DEFAULT_MAX_PATCH_BYTES, DiffOptions, GitWorktreeRuntime, LocalDirRuntime,
    OpenPrOptions, OpenPrResult, PreparedRestack, RestackGroup, RestackOptions,
    RollbackBranchState, WorkspaceRuntime, WorkspaceSpec, WorktreeError, WorktreeHead,
    WorktreeIdentity, apply_prepared_restack, apply_restack_recovery_cas, checkpoint_ref_name,
    commit_local_changes, create_pull_request_on_remote_with_gh, current_branch, current_head,
    extract_diff, list_restack_commits, preflight_pull_request_with_gh,
    prepare_validated_restack_plan, push_commit_sha, remote_branch_matches_pinned_sha,
    rollback_worktree_checked, scan_outgoing_push_bytes, scan_workspace_candidate_bytes,
    validate_restack_plan,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;

use crate::export::{ExportThreadError, export_thread_scrubbed};
use crate::paths::{OapPaths, build_workspace_guidance_configs};
use crate::security::{ScanOutcome, SecretBackstop};
use crate::state::{
    AppState, CommandDispatchError, generate_prefixed_id, hash_canonical_rpc_payload_v2,
    hash_rpc_payload, sha256_hex,
};

/// Value-free RPC failure returned as `ServerFrame::RpcError`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcCallError {
    /// Structured wire error code.
    pub code: RpcErrorCode,
    /// Value-free summary message.
    pub message: String,
}

impl RpcCallError {
    fn new(code: RpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn to_json_string(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            r#"{"code":"internal_error","message":"failed to encode error"}"#.to_owned()
        })
    }

    fn from_stored_error(raw: Option<String>) -> Self {
        raw.and_then(|s| serde_json::from_str::<Self>(&s).ok())
            .unwrap_or_else(|| {
                Self::new(
                    RpcErrorCode::Conflict,
                    "command_id previously failed terminally",
                )
            })
    }
}

impl From<CommandDispatchError> for RpcCallError {
    fn from(err: CommandDispatchError) -> Self {
        match err {
            CommandDispatchError::PreviousFailure(raw) => Self::from_stored_error(raw),
            other => Self::new(other.rpc_code(), other.to_string()),
        }
    }
}

/// Dispatches any of the 35 RPC methods for a WebSocket client.
pub async fn dispatch_rpc(
    state: &Arc<AppState>,
    client_id: u64,
    method: RpcMethod,
    params: Value,
) -> Result<Value, RpcCallError> {
    match method {
        RpcMethod::SystemHealth => handle_system_health(state),
        RpcMethod::ProjectRegister => handle_project_register(state, params),
        RpcMethod::ProjectList => handle_project_list(state),
        RpcMethod::WorkspaceCreate => handle_workspace_create(state, params).await,
        RpcMethod::ThreadCreate => handle_thread_create(state, params),
        RpcMethod::ThreadList => handle_thread_list(state, params),
        RpcMethod::ThreadGet => handle_thread_get(state, params),
        RpcMethod::ThreadSend => handle_thread_send(state, params),
        RpcMethod::ThreadSteer => handle_thread_steer(state, params),
        RpcMethod::ThreadQueue => handle_thread_queue(state, params),
        RpcMethod::ThreadInterrupt => handle_thread_interrupt(state, params),
        RpcMethod::ThreadSetTriage => handle_thread_set_triage(state, params),
        RpcMethod::ThreadRetryCheckpoint => handle_thread_retry_checkpoint(state, params),
        RpcMethod::ThreadFork => handle_thread_fork(state, params),
        RpcMethod::ThreadRevert => handle_thread_revert(state, params).await,
        RpcMethod::ThreadExport => handle_thread_export(state, params),
        RpcMethod::ApprovalResolve => handle_approval_resolve(state, params),
        RpcMethod::PtyOpen => handle_pty_open(state, client_id, params),
        RpcMethod::PtyClose => handle_pty_close(state, params),
        RpcMethod::PtyAttach => handle_pty_attach(state, client_id, params),
        RpcMethod::PtyList => handle_pty_list(state, params),
        RpcMethod::DiffGet => handle_diff_get(state, params).await,
        RpcMethod::GitCommit => handle_git_commit(state, params).await,
        RpcMethod::GitOpenPr => handle_git_open_pr(state, params).await,
        RpcMethod::ThreadFind => handle_session_find(state, params),
        RpcMethod::ThreadRead => handle_session_read(state, params),
        RpcMethod::GuidanceInspect => handle_guidance_inspect(state, params).await,
        RpcMethod::GitRestack => handle_git_restack(state, params).await,
        RpcMethod::ThreadImport => handle_session_import(state, params),
        RpcMethod::ThreadAttach => handle_session_attach(state, params),
        RpcMethod::GitListCommits => handle_git_list_commits(state, params).await,
        RpcMethod::ThreadHandoffDraft => handle_session_handoff_draft(state, params),
        RpcMethod::HarnessList => handle_harness_list(state).await,
        RpcMethod::WorkspaceTrustStatus => handle_workspace_trust_status(state, params).await,
        RpcMethod::WorkspaceGrantTrust => handle_workspace_grant_trust(state, params).await,
    }
}

fn parse_params<T: DeserializeOwned>(params: Value) -> Result<T, RpcCallError> {
    serde_json::from_value(params)
        .map_err(|_| RpcCallError::new(RpcErrorCode::InvalidParams, "invalid RPC parameters"))
}

fn to_value<T: Serialize>(value: &T) -> Result<Value, RpcCallError> {
    serde_json::to_value(value).map_err(|_| {
        RpcCallError::new(
            RpcErrorCode::InternalError,
            "failed to serialize RPC result",
        )
    })
}

fn reserve_durable_command(
    state: &Arc<AppState>,
    command_id: &CommandId,
    method: RpcMethod,
    payload_sha256: &str,
) -> Result<CommandReservationOutcome, RpcCallError> {
    let now_ms = AppState::now_ms();
    let mut store = state
        .store
        .lock()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
    store
        .reserve_command(command_id, method.as_str(), payload_sha256, now_ms)
        .map_err(|err| match err {
            StoreError::IdempotencyConflict => RpcCallError::new(
                RpcErrorCode::Conflict,
                "command_id reused with conflicting method or payload",
            ),
            other => RpcCallError::new(RpcErrorCode::InternalError, other.to_string()),
        })
}

fn persist_reservation_intermediate<T: Serialize>(
    state: &Arc<AppState>,
    command_id: &CommandId,
    intermediate: &T,
) -> Result<(), RpcCallError> {
    let inter_json = serde_json::to_string(intermediate).map_err(|_| {
        RpcCallError::new(
            RpcErrorCode::InternalError,
            "failed to encode intermediate reservation state",
        )
    })?;
    let mut store = state
        .store
        .lock()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
    store
        .update_reservation_intermediate(command_id, &inter_json, AppState::now_ms())
        .map_err(|err| RpcCallError::new(RpcErrorCode::InternalError, err.to_string()))
}

fn try_mark_reservation_failed(
    state: &Arc<AppState>,
    command_id: &CommandId,
    err: &RpcCallError,
) -> Result<(), String> {
    if state.take_reservation_fail_failure() {
        return Err("simulated SQLite fail_reservation failure".to_owned());
    }
    let mut store = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_owned())?;
    store
        .fail_reservation(command_id, &err.to_json_string(), AppState::now_ms())
        .map_err(|store_err| store_err.to_string())
}

fn mark_reservation_failed(state: &Arc<AppState>, command_id: &CommandId, err: &RpcCallError) {
    let _ = try_mark_reservation_failed(state, command_id, err);
}

fn check_workspace_configs_fail_closed(
    state: &Arc<AppState>,
    workspace_id: &WorkspaceId,
    workspace_path: &Path,
) -> Result<(), RpcCallError> {
    let fp = scan_workspace_config_fingerprint(workspace_path);
    if fp.truncated {
        return Err(RpcCallError::new(
            RpcErrorCode::Forbidden,
            "workspace config scan exceeded 4,096-entry or 16 MiB verification cap; remove oversized config entries (such as node_modules) before trusting or launching",
        ));
    }
    if fp.detected_configs.is_empty() {
        return Ok(());
    }
    let (trust_mode, grant) = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let snap = store
            .load_domain_snapshot()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store read error"))?;
        let mode = snap
            .workspaces
            .get(workspace_id)
            .map_or(TrustMode::NativeLocal, |w| w.trust_mode);
        let grant = store
            .get_workspace_trust_grant(workspace_id)
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store read error"))?;
        (mode, grant)
    };
    if trust_mode == TrustMode::NativeLocal
        && matches!(grant, Some((ref d, _)) if d == &fp.config_digest)
    {
        return Ok(());
    }
    Err(RpcCallError::new(
        RpcErrorCode::Forbidden,
        format!(
            "workspace config trust required (digest {}): {}",
            fp.config_digest,
            fp.detected_configs.join(", ")
        ),
    ))
}

async fn handle_harness_list(state: &Arc<AppState>) -> Result<Value, RpcCallError> {
    let descriptors = state
        .list_harness_descriptors()
        .await
        .map_err(|msg| RpcCallError::new(RpcErrorCode::InternalError, msg))?;
    to_value(&HarnessListResult {
        harnesses: descriptors,
    })
}

async fn handle_workspace_trust_status(
    state: &Arc<AppState>,
    params: Value,
) -> Result<Value, RpcCallError> {
    let req: WorkspaceTrustStatusParams = parse_params(params)?;
    let (trust_mode, ws_path, grant) = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let snap = store
            .load_domain_snapshot()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store read error"))?;
        let ws = snap
            .workspaces
            .get(&req.workspace_id)
            .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "workspace not found"))?;
        let grant = store
            .get_workspace_trust_grant(&req.workspace_id)
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store read error"))?;
        (ws.trust_mode, PathBuf::from(&ws.path), grant)
    };

    let fp = tokio::task::spawn_blocking(move || scan_workspace_config_fingerprint(&ws_path))
        .await
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "config scan task panicked"))?;
    let granted_at_ms = if fp.truncated {
        None
    } else {
        grant.and_then(|(digest, ts)| (digest == fp.config_digest).then_some(ts))
    };
    let trusted = !fp.truncated && (fp.detected_configs.is_empty() || granted_at_ms.is_some());

    to_value(&WorkspaceTrustStatusResult {
        workspace_id: req.workspace_id,
        trust_mode,
        detected_configs: fp.detected_configs,
        config_digest: fp.config_digest,
        trusted,
        truncated: fp.truncated,
        granted_at_ms,
    })
}

async fn handle_workspace_grant_trust(
    state: &Arc<AppState>,
    params: Value,
) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::WorkspaceGrantTrust.as_str(), &params);
    let req: WorkspaceGrantTrustParams = parse_params(params)?;
    let expected_digest = req.expected_digest.trim().to_ascii_lowercase();
    if expected_digest.len() != 64 || !expected_digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "expected_digest must be a 64-character lowercase SHA-256 hex digest",
        ));
    }

    match reserve_durable_command(
        state,
        &req.command_id,
        RpcMethod::WorkspaceGrantTrust,
        &payload_sha256,
    )? {
        CommandReservationOutcome::AlreadyCompleted { response_json } => {
            return parse_stored_json(&response_json);
        }
        CommandReservationOutcome::AlreadyFailed { error_json } => {
            return Err(RpcCallError::from_stored_error(error_json));
        }
        CommandReservationOutcome::AlreadyInFlight { .. } => {
            return Err(RpcCallError::new(
                RpcErrorCode::Conflict,
                "workspace.grant_trust command_id is already in flight",
            ));
        }
        CommandReservationOutcome::Reserved => {}
    }

    let res = execute_workspace_grant_trust(state, &req, &expected_digest).await;
    if let Err(ref err) = res {
        mark_reservation_failed(state, &req.command_id, err);
    }
    res
}

async fn execute_workspace_grant_trust(
    state: &Arc<AppState>,
    req: &WorkspaceGrantTrustParams,
    expected_digest: &str,
) -> Result<Value, RpcCallError> {
    use subtle::ConstantTimeEq;

    let (trust_mode, ws_path) = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let snap = store
            .load_domain_snapshot()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store read error"))?;
        let ws = snap
            .workspaces
            .get(&req.workspace_id)
            .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "workspace not found"))?;
        (ws.trust_mode, PathBuf::from(&ws.path))
    };

    let fp = tokio::task::spawn_blocking(move || scan_workspace_config_fingerprint(&ws_path))
        .await
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "config scan task panicked"))?;

    if fp.truncated {
        return Err(RpcCallError::new(
            RpcErrorCode::Forbidden,
            "workspace config scan exceeded 4,096-entry or 16 MiB verification cap; remove oversized config entries (such as node_modules) before granting trust",
        ));
    }

    let matches = bool::from(
        fp.config_digest
            .as_bytes()
            .ct_eq(expected_digest.as_bytes()),
    );
    if !matches {
        return Err(RpcCallError::new(
            RpcErrorCode::Conflict,
            "workspace config digest mismatch; inspect updated configs before granting trust",
        ));
    }

    let now_ms = AppState::now_ms();
    let result = WorkspaceGrantTrustResult {
        workspace_id: req.workspace_id.clone(),
        trust_mode,
        config_digest: fp.config_digest.clone(),
        trusted: true,
        granted_at_ms: now_ms,
    };
    let response_json = serde_json::to_string(&result)
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "serialization failed"))?;

    {
        let mut store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        store
            .complete_workspace_trust_grant(
                &req.command_id,
                &req.workspace_id,
                &fp.config_digest,
                &response_json,
                now_ms,
            )
            .map_err(|_| {
                RpcCallError::new(
                    RpcErrorCode::InternalError,
                    "failed to atomically persist workspace trust grant and receipt",
                )
            })?;
    }

    parse_stored_json(&response_json)
}

fn handle_system_health(state: &Arc<AppState>) -> Result<Value, RpcCallError> {
    let latest_seq = state
        .latest_seq()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store read error"))?;
    to_value(&SystemHealthResult {
        status: HealthStatus::Ok,
        version: state.version.clone(),
        event_log_id: state.event_log_id.clone(),
        latest_seq,
        server_time_ms: AppState::now_ms(),
    })
}

fn handle_project_register(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::ProjectRegister.as_str(), &params);
    let req: ProjectRegisterParams = parse_params(params)?;

    let project_id = new_project_id()?;
    let default_workspace_id = new_workspace_id()?;
    let cmd = DomainCommand::RegisterProject {
        command_id: req.command_id,
        project_id,
        default_workspace_id,
        root_path: req.root_path,
        name: req.name,
        default_trust_mode: req.default_trust_mode,
        default_harness: Some(req.default_harness.unwrap_or(state.config.default_harness)),
        harness_id: req.harness_id,
    };

    let (outcome, _) = state.decide_and_commit(cmd, payload_sha256, |receipt| match receipt {
        DecisionReceipt::ProjectRegistered {
            project,
            default_workspace,
            already_registered,
        } => Ok(serde_json::to_string(&ProjectRegisterResult {
            project: project.clone(),
            default_workspace: default_workspace.clone(),
            already_registered: *already_registered,
        })?),
        _ => Err(CommandDispatchError::Internal("unexpected receipt type")),
    })?;

    parse_stored_json(&outcome.response_json)
}

fn handle_project_list(state: &Arc<AppState>) -> Result<Value, RpcCallError> {
    let snap = state
        .store
        .lock()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?
        .load_snapshot()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "failed to load snapshot"))?;
    to_value(&ProjectListResult {
        projects: snap.projects,
        workspaces: snap.workspaces,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "sha", rename_all = "snake_case")]
enum PendingWorktreeHead {
    Unborn,
    Commit(String),
}

impl PendingWorktreeHead {
    fn from_head_sha(head_sha: Option<String>) -> Self {
        match WorktreeHead::from_option(head_sha) {
            WorktreeHead::Unborn => Self::Unborn,
            WorktreeHead::Commit(sha) => Self::Commit(sha),
        }
    }

    fn into_worktree_head(self) -> WorktreeHead {
        match self {
            Self::Unborn => WorktreeHead::Unborn,
            Self::Commit(sha) => WorktreeHead::Commit(sha),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PendingWorkspaceProvision {
    workspace_id: WorkspaceId,
    path: String,
    branch: Option<String>,
    #[serde(default)]
    head_state: Option<PendingWorktreeHead>,
    #[serde(default)]
    created_branch: Option<String>,
}

struct ResolvedWorkspaceProvision {
    workspace_id: WorkspaceId,
    path: String,
    branch: Option<String>,
    expected_head: Option<WorktreeHead>,
    created_branch: Option<String>,
}

struct ProvisionedWorkspace {
    path: String,
    branch: Option<String>,
    head_sha: Option<String>,
    created_branch: Option<String>,
}

/// Durably reserves `command_id` BEFORE creating a Git worktree on disk, strictly serializes
/// provisioning/commit/ownership-check/rollback via `AppState::workspace_provision_mu`, propagates
/// intermediate reservation errors, and fails closed on ownership verification errors so an owned
/// worktree/branch is never deleted by a losing concurrent caller.
async fn handle_workspace_create(
    state: &Arc<AppState>,
    params: Value,
) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::WorkspaceCreate.as_str(), &params);
    let req: WorkspaceCreateParams = parse_params(params)?;
    let _provision_guard = state.workspace_provision_mu.lock().await;

    let resumed: Option<PendingWorkspaceProvision> = match reserve_durable_command(
        state,
        &req.command_id,
        RpcMethod::WorkspaceCreate,
        &payload_sha256,
    )? {
        CommandReservationOutcome::AlreadyCompleted { response_json } => {
            return parse_stored_json(&response_json);
        }
        CommandReservationOutcome::AlreadyFailed { error_json } => {
            return Err(RpcCallError::from_stored_error(error_json));
        }
        CommandReservationOutcome::AlreadyInFlight { intermediate_json } => {
            if let Some(raw) = intermediate_json
                && let Ok(pending) = serde_json::from_str::<PendingWorkspaceProvision>(&raw)
            {
                Some(pending)
            } else {
                return Err(RpcCallError::new(
                    RpcErrorCode::Conflict,
                    "workspace.create command_id is already in flight",
                ));
            }
        }
        CommandReservationOutcome::Reserved => None,
    };

    let res = execute_reserved_workspace_create(state, req.clone(), payload_sha256, resumed).await;
    if let Err(ref err) = res {
        mark_reservation_failed(state, &req.command_id, err);
    }
    res
}

async fn provision_or_resume_workspace(
    state: &Arc<AppState>,
    project_root: &Path,
    req: &WorkspaceCreateParams,
    resumed: Option<PendingWorkspaceProvision>,
) -> Result<ResolvedWorkspaceProvision, RpcCallError> {
    if let Some(prev) = resumed {
        if !Path::new(&prev.path).is_dir() {
            return Err(RpcCallError::new(
                RpcErrorCode::NotFound,
                "previously provisioned workspace directory is missing",
            ));
        }
        return Ok(ResolvedWorkspaceProvision {
            workspace_id: prev.workspace_id,
            path: prev.path,
            branch: prev.branch,
            expected_head: prev.head_state.map(PendingWorktreeHead::into_worktree_head),
            created_branch: prev.created_branch,
        });
    }

    let workspace_id = new_workspace_id()?;
    let provisioned = provision_workspace_dir(
        project_root.to_path_buf(),
        workspace_id.clone(),
        req.kind,
        req.name.clone(),
        req.branch.clone(),
        req.base_ref.clone(),
    )
    .await?;

    let head_state = PendingWorktreeHead::from_head_sha(provisioned.head_sha);
    let expected_head = head_state.clone().into_worktree_head();
    let expected_identity = WorktreeIdentity {
        branch: provisioned.branch.clone(),
        head: expected_head.clone(),
    };
    let pending = PendingWorkspaceProvision {
        workspace_id: workspace_id.clone(),
        path: provisioned.path.clone(),
        branch: provisioned.branch.clone(),
        head_state: Some(head_state),
        created_branch: provisioned.created_branch.clone(),
    };
    if let Err(inter_err) = persist_reservation_intermediate(state, &req.command_id, &pending) {
        if req.kind == WorkspaceKind::GitWorktree
            && let Err(rb_msg) = rollback_created_worktree(
                project_root.to_path_buf(),
                PathBuf::from(&provisioned.path),
                provisioned.created_branch,
                Some(expected_identity),
            )
            .await
        {
            return Err(RpcCallError::new(
                inter_err.code,
                format!(
                    "{}; worktree rollback also failed: {rb_msg}",
                    inter_err.message
                ),
            ));
        }
        return Err(inter_err);
    }

    Ok(ResolvedWorkspaceProvision {
        workspace_id,
        path: provisioned.path,
        branch: provisioned.branch,
        expected_head: Some(expected_head),
        created_branch: provisioned.created_branch,
    })
}

async fn execute_reserved_workspace_create(
    state: &Arc<AppState>,
    req: WorkspaceCreateParams,
    payload_sha256: String,
    resumed: Option<PendingWorkspaceProvision>,
) -> Result<Value, RpcCallError> {
    let project_root = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let snap = store.load_domain_snapshot().map_err(|_| {
            RpcCallError::new(
                RpcErrorCode::InternalError,
                "failed to load domain snapshot",
            )
        })?;
        snap.projects
            .get(&req.project_id)
            .map(|p| PathBuf::from(&p.root_path))
            .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "project not found"))?
    };

    let required_trust = req.kind.required_trust_mode();
    if let Some(explicit) = req.trust_mode
        && explicit != required_trust
    {
        return Err(RpcCallError::new(
            RpcErrorCode::TrustBoundaryViolation,
            "workspace kind does not permit requested trust_mode",
        ));
    }

    let resolved = provision_or_resume_workspace(state, &project_root, &req, resumed).await?;
    let expected_identity = resolved.expected_head.map(|head| WorktreeIdentity {
        branch: resolved.branch.clone(),
        head,
    });

    let created_git_worktree =
        (req.kind == WorkspaceKind::GitWorktree).then(|| PathBuf::from(&resolved.path));
    let workspace_id_for_check = resolved.workspace_id.clone();
    let path_for_check = resolved.path.clone();

    let cmd = DomainCommand::CreateWorkspace {
        command_id: req.command_id.clone(),
        workspace_id: resolved.workspace_id,
        project_id: req.project_id,
        kind: req.kind,
        name: req.name,
        path: resolved.path,
        branch: resolved.branch.or(req.branch),
        base_ref: req.base_ref,
        trust_mode: req.trust_mode,
    };

    match commit_reserved_workspace_decision(state, cmd, payload_sha256.clone()) {
        Ok(val) => Ok(val),
        Err(err) => {
            // Astra H1: Before ever rolling back a worktree/branch, verify ownership in SQLite.
            // If SQLite verification itself fails, fail closed (NEVER delete the worktree!).
            match check_workspace_already_owned(
                state,
                &req.command_id,
                &payload_sha256,
                &workspace_id_for_check,
                &path_for_check,
            ) {
                Ok(WorkspaceOwnershipCheck::CompletedByPeer(val)) => return Ok(val),
                Ok(WorkspaceOwnershipCheck::OwnedInStore) => return Err(err),
                Err(check_err) => {
                    return Err(RpcCallError::new(
                        err.code,
                        format!(
                            "{}; skipped worktree rollback because ownership verification failed: {check_err}",
                            err.message
                        ),
                    ));
                }
                Ok(WorkspaceOwnershipCheck::NotOwned) => {}
            }

            if let Some(wt_path) = created_git_worktree
                && let Err(rb_msg) = rollback_created_worktree(
                    project_root,
                    wt_path,
                    resolved.created_branch,
                    expected_identity,
                )
                .await
            {
                return Err(RpcCallError::new(
                    err.code,
                    format!("{}; worktree rollback also failed: {rb_msg}", err.message),
                ));
            }
            Err(err)
        }
    }
}

enum WorkspaceOwnershipCheck {
    CompletedByPeer(Value),
    OwnedInStore,
    NotOwned,
}

fn check_workspace_already_owned(
    state: &Arc<AppState>,
    command_id: &CommandId,
    payload_sha256: &str,
    workspace_id: &WorkspaceId,
    path: &str,
) -> Result<WorkspaceOwnershipCheck, String> {
    if state.take_workspace_ownership_check_failure() {
        return Err("simulated SQLite ownership verification failure".to_owned());
    }
    let store = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_owned())?;
    if let Some(existing) = store
        .lookup_receipt(command_id)
        .map_err(|err| format!("failed to query command receipt: {err}"))?
        && existing.status == CommandReceiptStatus::Completed
        && existing.matches_payload(RpcMethod::WorkspaceCreate.as_str(), payload_sha256)
        && let Some(resp) = existing.response_json
    {
        let val = parse_stored_json(&resp).map_err(|err| {
            format!(
                "failed to decode completed receipt response: {}",
                err.message
            )
        })?;
        return Ok(WorkspaceOwnershipCheck::CompletedByPeer(val));
    }
    let snap = store
        .load_domain_snapshot()
        .map_err(|err| format!("failed to load workspace snapshot: {err}"))?;
    if snap.workspaces.contains_key(workspace_id)
        || snap.workspaces.values().any(|w| w.path == path)
    {
        return Ok(WorkspaceOwnershipCheck::OwnedInStore);
    }
    Ok(WorkspaceOwnershipCheck::NotOwned)
}

fn format_rollback_path_message(
    wt_display: &str,
    branch_display: Option<&str>,
    path_meta: Result<(), std::io::ErrorKind>,
    detail: &str,
) -> String {
    match path_meta {
        Ok(()) => {
            format!("retained worktree at {wt_display} (branch={branch_display:?}): {detail}")
        }
        Err(std::io::ErrorKind::NotFound) => format!(
            "worktree at {wt_display} is no longer present (branch={branch_display:?}): {detail}"
        ),
        Err(kind) => format!(
            "worktree state at {wt_display} could not be verified ({kind:?}) (branch={branch_display:?}): {detail}"
        ),
    }
}

fn format_rollback_failure(
    wt_display: &str,
    branch_display: Option<&str>,
    path_meta: Result<(), std::io::ErrorKind>,
    err: &WorktreeError,
) -> String {
    match err {
        WorktreeError::RollbackBranchCleanupFailed { state, source } => match state {
            RollbackBranchState::Retained => format!(
                "worktree at {wt_display} was removed, but created branch {branch_display:?} was retained: {source}"
            ),
            RollbackBranchState::Absent => format!(
                "worktree at {wt_display} was removed; created branch cleanup failed and branch {branch_display:?} is no longer present: {source}"
            ),
            RollbackBranchState::Unknown => format!(
                "worktree at {wt_display} was removed; created branch cleanup failed and state of branch {branch_display:?} could not be verified: {source}"
            ),
        },
        other => {
            format_rollback_path_message(wt_display, branch_display, path_meta, &other.to_string())
        }
    }
}

async fn rollback_created_worktree(
    repo_root: PathBuf,
    wt_path: PathBuf,
    created_branch: Option<String>,
    expected_identity: Option<WorktreeIdentity>,
) -> Result<(), String> {
    let wt_display = wt_path.display().to_string();
    let branch_display = created_branch.clone();
    let Some(expected_identity) = expected_identity else {
        let path_meta = std::fs::symlink_metadata(&wt_path)
            .map(|_| ())
            .map_err(|e| e.kind());
        let msg = format_rollback_path_message(
            &wt_display,
            branch_display.as_deref(),
            path_meta,
            "missing recorded HEAD state; refusing automatic rollback",
        );
        eprintln!("oap-server workspace rollback refused: {msg}");
        return Err(msg);
    };
    let wt_path_for_check = wt_path.clone();
    match tokio::task::spawn_blocking(move || {
        rollback_worktree_checked(
            &repo_root,
            &wt_path,
            created_branch.as_deref(),
            Some(&expected_identity),
        )
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(rb_err)) => {
            let path_meta = std::fs::symlink_metadata(&wt_path_for_check)
                .map(|_| ())
                .map_err(|e| e.kind());
            let msg =
                format_rollback_failure(&wt_display, branch_display.as_deref(), path_meta, &rb_err);
            eprintln!("oap-server workspace rollback failed: {msg}");
            Err(msg)
        }
        Err(join_err) => {
            let path_meta = std::fs::symlink_metadata(&wt_path_for_check)
                .map(|_| ())
                .map_err(|e| e.kind());
            let detail = format!("rollback task panicked: {join_err}");
            let msg = format_rollback_path_message(
                &wt_display,
                branch_display.as_deref(),
                path_meta,
                &detail,
            );
            eprintln!("oap-server workspace rollback task panicked: {msg}");
            Err(msg)
        }
    }
}

fn commit_reserved_workspace_decision(
    state: &Arc<AppState>,
    cmd: DomainCommand,
    payload_sha256: String,
) -> Result<Value, RpcCallError> {
    if state.take_workspace_commit_failure() {
        if let Some(hook) = state.take_workspace_commit_failure_hook()
            && let DomainCommand::CreateWorkspace { ref path, .. } = cmd
        {
            hook(Path::new(path));
        }
        return Err(RpcCallError::new(
            RpcErrorCode::InternalError,
            "simulated workspace SQLite commit failure",
        ));
    }

    let now_ms = AppState::now_ms();
    let response_json = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        if let Some(existing) = store
            .lookup_receipt(cmd.command_id())
            .map_err(CommandDispatchError::from)?
            && existing.status == CommandReceiptStatus::Completed
            && existing.matches_payload(cmd.method(), &payload_sha256)
            && let Some(resp) = existing.response_json
        {
            return parse_stored_json(&resp);
        }
        let snapshot = store
            .load_domain_snapshot()
            .map_err(CommandDispatchError::from)?;
        let decision = oap_domain::Orchestrator::decide(&snapshot, cmd, now_ms)
            .map_err(CommandDispatchError::from)?;
        let response_json = match &decision.receipt {
            DecisionReceipt::WorkspaceCreated { workspace } => {
                serde_json::to_string(&WorkspaceCreateResult {
                    workspace: workspace.clone(),
                })
                .map_err(|_| {
                    RpcCallError::new(RpcErrorCode::InternalError, "serialization failed")
                })?
            }
            _ => {
                return Err(RpcCallError::new(
                    RpcErrorCode::InternalError,
                    "unexpected receipt type",
                ));
            }
        };
        let outcome = store
            .commit_decision(CommitRequest {
                decision,
                payload_sha256,
                response_json,
                now_ms,
            })
            .map_err(CommandDispatchError::from)?;
        for ev in &outcome.committed_events {
            state.hub.broadcast_event(ev);
        }
        outcome.response_json
    };

    parse_stored_json(&response_json)
}

async fn provision_workspace_dir(
    project_root: PathBuf,
    workspace_id: WorkspaceId,
    kind: WorkspaceKind,
    name: Option<String>,
    branch: Option<String>,
    base_ref: Option<String>,
) -> Result<ProvisionedWorkspace, RpcCallError> {
    let spec = WorkspaceSpec {
        project_root,
        workspace_id,
        kind,
        name,
        branch,
        base_ref,
        worktrees_root: None,
    };
    match kind {
        WorkspaceKind::LocalDir => {
            let handle = tokio::task::spawn_blocking(move || LocalDirRuntime.provision(&spec))
                .await
                .map_err(|_| {
                    RpcCallError::new(RpcErrorCode::InternalError, "workspace task failed")
                })?
                .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;
            Ok(ProvisionedWorkspace {
                path: handle.path.to_string_lossy().into_owned(),
                branch: handle.branch,
                head_sha: handle.head_sha,
                created_branch: handle.created_branch,
            })
        }
        WorkspaceKind::GitWorktree => {
            let handle = tokio::task::spawn_blocking(move || GitWorktreeRuntime.provision(&spec))
                .await
                .map_err(|_| {
                    RpcCallError::new(RpcErrorCode::InternalError, "worktree task failed")
                })?
                .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;
            Ok(ProvisionedWorkspace {
                path: handle.path.to_string_lossy().into_owned(),
                branch: handle.branch,
                head_sha: handle.head_sha,
                created_branch: handle.created_branch,
            })
        }
        WorkspaceKind::ContainerSandbox | WorkspaceKind::CloudOrb => Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "sandbox workspace runtimes are enabled in Phase 3",
        )),
    }
}

fn handle_thread_create(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::ThreadCreate.as_str(), &params);
    let req: ThreadCreateParams = parse_params(params)?;

    let has_initial_prompt = req
        .initial_prompt
        .as_deref()
        .map(str::trim)
        .is_some_and(|p| !p.is_empty());

    // Fail closed before dispatching an initial turn if untrusted workspace configs exist.
    if has_initial_prompt {
        let ws_path = lookup_workspace_path(state, &req.workspace_id)?;
        check_workspace_configs_fail_closed(state, &req.workspace_id, &ws_path)?;
    }

    let thread_id = new_thread_id()?;
    let initial_turn_id = if has_initial_prompt {
        Some(new_turn_id()?)
    } else {
        None
    };

    let cmd = DomainCommand::CreateThread {
        command_id: req.command_id,
        thread_id,
        initial_turn_id,
        workspace_id: req.workspace_id,
        title: req.title,
        harness: req.harness,
        harness_id: req.harness_id,
        model: req.model,
        interaction_mode: req.interaction_mode,
        activity_verbosity: req.activity_verbosity,
        parent_thread_id: req.parent_thread_id,
        group_id: req.group_id,
        initial_prompt: req.initial_prompt,
        priority_class: PriorityClass::Craft,
    };

    let (outcome, _) = state.decide_and_commit(cmd, payload_sha256, |receipt| match receipt {
        DecisionReceipt::ThreadCreated { thread, turn_id } => {
            Ok(serde_json::to_string(&ThreadCreateResult {
                thread: thread.clone(),
                turn_id: turn_id.clone(),
            })?)
        }
        _ => Err(CommandDispatchError::Internal("unexpected receipt type")),
    })?;

    parse_stored_json(&outcome.response_json)
}

fn handle_thread_list(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let req: ThreadListParams = if params.is_null() {
        ThreadListParams::default()
    } else {
        parse_params(params)?
    };
    let snap = state
        .store
        .lock()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?
        .load_snapshot()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "failed to load snapshot"))?;

    let include_archived = req.include_archived.unwrap_or(false);
    let mut threads: Vec<_> = snap
        .threads
        .into_iter()
        .filter(|t| include_archived || !t.archived)
        .filter(|t| {
            req.project_id
                .as_ref()
                .is_none_or(|pid| &t.project_id == pid)
        })
        .filter(|t| {
            req.workspace_id
                .as_ref()
                .is_none_or(|wid| &t.workspace_id == wid)
        })
        .collect();
    if let Some(limit) = req.limit {
        threads.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    }

    to_value(&ThreadListResult {
        event_log_id: snap.event_log_id,
        latest_seq: snap.latest_seq,
        threads,
    })
}

fn handle_thread_get(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let req: ThreadGetParams = parse_params(params)?;
    let limit = usize::try_from(req.limit.unwrap_or(200).min(2000)).unwrap_or(200);
    let cursor = ThreadEventCursor::from_params(req.after_seq, req.before_seq, req.tail)
        .map_err(|msg| RpcCallError::new(RpcErrorCode::InvalidParams, msg))?;

    let (snap, page) = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let snap = store
            .load_snapshot()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store read error"))?;
        let page = store
            .list_thread_events_page(&req.thread_id, cursor, limit)
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "event query failed"))?;
        (snap, page)
    };

    let thread = snap
        .threads
        .into_iter()
        .find(|t| t.id == req.thread_id)
        .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "thread not found"))?;
    let workspace = snap
        .workspaces
        .into_iter()
        .find(|w| w.id == thread.workspace_id)
        .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "workspace not found"))?;
    let project = snap
        .projects
        .into_iter()
        .find(|p| p.id == thread.project_id)
        .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "project not found"))?;
    let approvals = snap
        .approvals
        .into_iter()
        .filter(|a| a.thread_id == thread.id)
        .collect();

    to_value(&ThreadGetResult {
        event_log_id: snap.event_log_id,
        latest_seq: snap.latest_seq,
        thread,
        workspace,
        project,
        approvals,
        events: page.events,
        oldest_seq: page.oldest_seq,
        newest_seq: page.newest_seq,
        has_more: page.has_more,
    })
}

fn handle_thread_send(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::ThreadSend.as_str(), &params);
    let req: ThreadSendParams = parse_params(params)?;

    // Fail closed on non-empty review_comment_ids until durable comment storage lands.
    if req
        .review_comment_ids
        .as_ref()
        .is_some_and(|ids| !ids.is_empty())
    {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "review_comment_ids are not yet supported until durable review comment storage is enabled",
        ));
    }

    // Fail closed before dispatching a harness turn if untrusted workspace configs exist.
    if let Some((ws_id, ws_path)) = lookup_thread_workspace(state, &req.thread_id)? {
        check_workspace_configs_fail_closed(state, &ws_id, &ws_path)?;
    }

    let turn_id = new_turn_id()?;
    let queue_item_id = generate_prefixed_id("qi")
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "id generation failed"))?;

    let cmd = DomainCommand::SendPrompt {
        command_id: req.command_id,
        thread_id: req.thread_id,
        turn_id,
        queue_item_id,
        prompt: req.prompt,
        delivery_mode: req.delivery_mode.unwrap_or(DeliveryMode::Steer),
        interaction_mode: req.interaction_mode,
        harness: req.harness,
        harness_id: req.harness_id,
        model: req.model,
        clear_model: req.clear_model.unwrap_or(false),
    };

    let (outcome, _) = state.decide_and_commit(cmd, payload_sha256, |receipt| match receipt {
        DecisionReceipt::PromptAccepted {
            thread_id,
            turn_id,
            queue_item_id,
            disposition,
        } => {
            let wire_disp = match disposition {
                PromptDisposition::Started => ThreadSendDisposition::Started,
                PromptDisposition::Steered => ThreadSendDisposition::Steered,
                PromptDisposition::Queued => ThreadSendDisposition::Queued,
            };
            Ok(serde_json::to_string(&ThreadSendResult {
                thread_id: thread_id.clone(),
                turn_id: turn_id.clone(),
                queue_item_id: queue_item_id.clone(),
                disposition: wire_disp,
            })?)
        }
        _ => Err(CommandDispatchError::Internal("unexpected receipt type")),
    })?;

    parse_stored_json(&outcome.response_json)
}

fn handle_thread_steer(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::ThreadSteer.as_str(), &params);
    let req: ThreadSteerParams = parse_params(params)?;

    let cmd = DomainCommand::SteerThread {
        command_id: req.command_id,
        thread_id: req.thread_id,
        prompt: req.prompt,
        queue_item_id: req.queue_item_id,
    };

    let (outcome, _) = state.decide_and_commit(cmd, payload_sha256, |receipt| match receipt {
        DecisionReceipt::ThreadSteered {
            thread_id,
            accepted,
            promoted_queue_item_id,
        } => Ok(serde_json::to_string(&ThreadSteerResult {
            thread_id: thread_id.clone(),
            accepted: *accepted,
            promoted_queue_item_id: promoted_queue_item_id.clone(),
        })?),
        _ => Err(CommandDispatchError::Internal("unexpected receipt type")),
    })?;

    parse_stored_json(&outcome.response_json)
}

fn handle_thread_queue(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::ThreadQueue.as_str(), &params);
    let req: ThreadQueueParams = parse_params(params)?;

    let queue_item_id = match req.op {
        oap_domain::QueueOp::Enqueue => Some(req.queue_item_id.unwrap_or(
            generate_prefixed_id("qi").map_err(|_| {
                RpcCallError::new(RpcErrorCode::InternalError, "id generation failed")
            })?,
        )),
        _ => req.queue_item_id,
    };

    let cmd = DomainCommand::MutateQueue {
        command_id: req.command_id,
        thread_id: req.thread_id,
        op: req.op,
        prompt: req.prompt,
        queue_item_id,
        target_index: req
            .target_index
            .map(|i| usize::try_from(i).unwrap_or(usize::MAX)),
    };

    let (outcome, _) = state.decide_and_commit(cmd, payload_sha256, |receipt| match receipt {
        DecisionReceipt::QueueUpdated { thread_id, queue } => {
            Ok(serde_json::to_string(&ThreadQueueResult {
                thread_id: thread_id.clone(),
                queue: queue.clone(),
            })?)
        }
        _ => Err(CommandDispatchError::Internal("unexpected receipt type")),
    })?;

    parse_stored_json(&outcome.response_json)
}

fn handle_thread_interrupt(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::ThreadInterrupt.as_str(), &params);
    let req: ThreadInterruptParams = parse_params(params)?;

    let cmd = DomainCommand::InterruptThread {
        command_id: req.command_id,
        thread_id: req.thread_id,
        reason: req.reason,
    };

    let (outcome, _) = state.decide_and_commit(cmd, payload_sha256, |receipt| match receipt {
        DecisionReceipt::ThreadInterrupted {
            thread_id,
            interrupted_turn_id,
            accepted,
        } => Ok(serde_json::to_string(&ThreadInterruptResult {
            thread_id: thread_id.clone(),
            interrupted_turn_id: interrupted_turn_id.clone(),
            accepted: *accepted,
        })?),
        _ => Err(CommandDispatchError::Internal("unexpected receipt type")),
    })?;

    parse_stored_json(&outcome.response_json)
}

fn handle_thread_set_triage(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::ThreadSetTriage.as_str(), &params);
    let req: ThreadSetTriageParams = parse_params(params)?;

    let cmd = DomainCommand::SetTriage {
        command_id: req.command_id,
        thread_id: req.thread_id,
        pinned: req.pinned,
        settled: req.settled,
        archived: req.archived,
        snoozed: req.snoozed,
        snoozed_until_ms: req.snoozed_until_ms,
        mark_visited: req.mark_visited.unwrap_or(false),
        interaction_mode: req.interaction_mode,
        activity_verbosity: req.activity_verbosity,
        title: req.title,
    };

    let (outcome, _) = state.decide_and_commit(cmd, payload_sha256, |receipt| match receipt {
        DecisionReceipt::TriageUpdated { thread } => {
            Ok(serde_json::to_string(&ThreadSetTriageResult {
                thread: thread.clone(),
            })?)
        }
        _ => Err(CommandDispatchError::Internal("unexpected receipt type")),
    })?;

    parse_stored_json(&outcome.response_json)
}

fn handle_thread_retry_checkpoint(
    state: &Arc<AppState>,
    params: Value,
) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::ThreadRetryCheckpoint.as_str(), &params);
    let req: ThreadRetryCheckpointParams = parse_params(params)?;

    let turn_id = if let Some(explicit_tid) = req.turn_id {
        explicit_tid
    } else {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let snap = store.load_domain_snapshot().map_err(|_| {
            RpcCallError::new(
                RpcErrorCode::InternalError,
                "failed to load domain snapshot",
            )
        })?;
        let thread = snap
            .threads
            .get(&req.thread_id)
            .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "thread not found"))?;
        thread.latest_turn_id.clone().ok_or_else(|| {
            RpcCallError::new(
                RpcErrorCode::Conflict,
                "thread has no turn checkpoint to retry",
            )
        })?
    };

    let cmd = DomainCommand::RetryCheckpoint {
        command_id: req.command_id,
        thread_id: req.thread_id,
        turn_id,
        requested_at_ms: AppState::now_ms(),
    };

    let (outcome, _) = state.decide_and_commit(cmd, payload_sha256, |receipt| match receipt {
        DecisionReceipt::CheckpointRetried {
            thread_id,
            turn_id,
            thread,
        } => Ok(serde_json::to_string(&ThreadRetryCheckpointResult {
            thread_id: thread_id.clone(),
            turn_id: turn_id.clone(),
            thread: thread.clone(),
        })?),
        _ => Err(CommandDispatchError::Internal("unexpected receipt type")),
    })?;

    parse_stored_json(&outcome.response_json)
}

fn handle_thread_fork(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::ThreadFork.as_str(), &params);
    let req: ThreadForkParams = parse_params(params)?;
    let new_thread_id = new_thread_id()?;

    let cmd = DomainCommand::ForkThread {
        command_id: req.command_id,
        source_thread_id: req.thread_id,
        new_thread_id,
        at_turn_id: req.at_turn_id,
        title: req.title,
    };

    let (outcome, _) = state.decide_and_commit(cmd, payload_sha256, |receipt| match receipt {
        DecisionReceipt::ThreadForked {
            thread,
            source_thread_id,
            at_turn_id,
        } => Ok(serde_json::to_string(&ThreadForkResult {
            thread: thread.clone(),
            source_thread_id: source_thread_id.clone(),
            at_turn_id: at_turn_id.clone(),
        })?),
        _ => Err(CommandDispatchError::Internal("unexpected receipt type")),
    })?;

    parse_stored_json(&outcome.response_json)
}

#[derive(Debug, Serialize, Deserialize)]
struct RevertUndo {
    workspace_id: WorkspaceId,
    before_tree: String,
    target_commit: String,
}

impl RevertUndo {
    fn rollback(&self, path: &Path) -> Result<(), RpcCallError> {
        rollback_checkpoint_restore(path, &self.before_tree, &self.target_commit).map_err(|_| {
            RpcCallError::new(
                RpcErrorCode::Conflict,
                "revert rollback blocked by workspace changes; recovery tree retained",
            )
        })
    }
}

async fn handle_thread_revert(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let hash = hash_rpc_payload(RpcMethod::ThreadRevert.as_str(), &params);
    let req: ThreadRevertParams = parse_params(params)?;
    let state = Arc::clone(state);
    // A disconnected caller must not cancel the rollback or release the guard mid-restore.
    let (response, close) = tokio::task::spawn_blocking(move || {
        let _guard = req
            .restore_files
            .then(|| state.workspace_provision_mu.blocking_lock());
        execute_revert(&state, &req, &hash)
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "revert task failed"))??;
    if let Some(task) = close {
        let _ = task.await;
    }
    parse_stored_json(&response)
}

type RevertOutcome = (String, Option<tokio::task::JoinHandle<()>>);

fn execute_revert(
    state: &Arc<AppState>,
    req: &ThreadRevertParams,
    hash: &str,
) -> Result<RevertOutcome, RpcCallError> {
    let id = &req.command_id;
    let legacy = match reserve_durable_command(state, id, RpcMethod::ThreadRevert, hash)? {
        CommandReservationOutcome::AlreadyCompleted { response_json } => {
            return Ok((response_json, None));
        }
        CommandReservationOutcome::AlreadyFailed { error_json } => {
            return Err(RpcCallError::from_stored_error(error_json));
        }
        CommandReservationOutcome::AlreadyInFlight { intermediate_json } => {
            // Older receipts recorded the paths only after finishing the restore.
            let paths = intermediate_json
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                .and_then(|value| serde_json::from_value(value["restored_files"].clone()).ok())
                .ok_or_else(|| {
                    RpcCallError::new(RpcErrorCode::Conflict, "revert already in flight")
                })?;
            Some(paths)
        }
        CommandReservationOutcome::Reserved => None,
    };

    let mut undo: Option<(PathBuf, RevertUndo)> = None;
    let mut revert_guard = None;
    let replay = legacy.is_some();
    let result = commit_revert(state, req, hash, legacy, &mut undo, &mut revert_guard);
    if let Err(err) = &result {
        if replay {
            return result;
        }
        // Roll back filesystem state WITHOUT holding `state.store`.
        if let Some((path, plan)) = &undo {
            plan.rollback(path)?;
        }
        let mut store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        store
            .fail_reservation(id, &err.to_json_string(), AppState::now_ms())
            .map_err(CommandDispatchError::from)?;
        drop(store);
    }
    if let Some((path, plan)) = undo {
        let _ = release_revert_tree(&path, hash, &plan.before_tree);
    }
    drop(revert_guard);
    result
}

fn ensure_no_active_turn_in_workspace(
    snapshot: &oap_domain::DomainSnapshot,
    thread_id: &ThreadId,
) -> Result<WorkspaceId, RpcCallError> {
    let workspace_id = snapshot
        .threads
        .get(thread_id)
        .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "thread not found"))?
        .workspace_id
        .clone();
    if snapshot.turns.values().any(|turn| {
        turn.status.is_active()
            && snapshot
                .threads
                .get(&turn.thread_id)
                .is_some_and(|thread| thread.workspace_id == workspace_id)
    }) {
        return Err(RpcCallError::new(
            RpcErrorCode::Conflict,
            "another turn is active in this workspace",
        ));
    }
    Ok(workspace_id)
}

struct RevertCtx<'a, 'b> {
    state: &'a AppState,
    req: &'b ThreadRevertParams,
    hash: &'b str,
    now_ms: u64,
}

fn restore_revert_files<'a>(
    ctx: &RevertCtx<'a, '_>,
    checkpoint: &str,
    build_cmd: impl Fn(Vec<String>) -> DomainCommand,
    undo: &mut Option<(PathBuf, RevertUndo)>,
    revert_guard: &mut Option<crate::state::WorkspaceRevertGuard<'a>>,
) -> Result<Vec<String>, RpcCallError> {
    let RevertCtx {
        state,
        req,
        hash,
        now_ms,
    } = *ctx;
    // Lock Scope 1: validate state, check active turns, and mark workspace reverting.
    let (workspace_id, path) = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let snapshot = store
            .load_domain_snapshot_with_thread_turns(&req.thread_id)
            .map_err(CommandDispatchError::from)?;
        let _ = oap_domain::Orchestrator::decide(&snapshot, build_cmd(Vec::new()), now_ms)
            .map_err(CommandDispatchError::from)?;
        let workspace_id = ensure_no_active_turn_in_workspace(&snapshot, &req.thread_id)?;
        let workspace = snapshot
            .workspaces
            .get(&workspace_id)
            .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "workspace not found"))?;
        let guard = state
            .begin_workspace_revert(workspace_id.clone())
            .map_err(|code| RpcCallError::new(code, "workspace revert in progress"))?;
        *revert_guard = Some(guard);
        (workspace_id, PathBuf::from(&workspace.path))
    };

    // Filesystem Phase A (store lock NOT held).
    let git_error = |err: WorktreeError| RpcCallError::new(err.rpc_code(), err.to_string());
    let restore = prepare_checkpoint_restore(&path, checkpoint).map_err(git_error)?;
    let record = RevertUndo {
        workspace_id,
        before_tree: restore.before_tree.clone(),
        target_commit: restore.target_commit.clone(),
    };
    let raw = serde_json::to_string(&record).map_err(CommandDispatchError::from)?;

    // Lock Scope 2: persist undo metadata before mutating files on disk.
    {
        let mut store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        store
            .update_reservation_intermediate(&req.command_id, &raw, now_ms)
            .map_err(CommandDispatchError::from)?;
    }

    // Filesystem Phase B (store lock NOT held).
    restore.pin(hash).map_err(git_error)?;
    *undo = Some((path, record));
    if let Some(barrier) = state.take_revert_apply_barrier() {
        barrier.wait();
        barrier.wait();
    }
    let restored = restore.apply().map_err(git_error)?;
    if state.take_revert_commit_failure() {
        return Err(RpcCallError::new(
            RpcErrorCode::InternalError,
            "revert commit failed",
        ));
    }
    Ok(restored)
}

fn commit_revert<'a>(
    state: &'a AppState,
    req: &ThreadRevertParams,
    hash: &str,
    legacy: Option<Vec<String>>,
    undo: &mut Option<(PathBuf, RevertUndo)>,
    revert_guard: &mut Option<crate::state::WorkspaceRevertGuard<'a>>,
) -> Result<RevertOutcome, RpcCallError> {
    let now_ms = AppState::now_ms();
    let checkpoint = req
        .restore_files
        .then(|| checkpoint_ref_name(&req.thread_id, &req.target_turn_id));
    let build_cmd = |restored_files| DomainCommand::RevertThread {
        command_id: req.command_id.clone(),
        thread_id: req.thread_id.clone(),
        target_turn_id: req.target_turn_id.clone(),
        restore_files: req.restore_files,
        checkpoint_ref: checkpoint.clone(),
        restored_files,
    };
    let fresh = legacy.is_none();

    let files = if fresh && let Some(checkpoint) = &checkpoint {
        let ctx = RevertCtx {
            state,
            req,
            hash,
            now_ms,
        };
        restore_revert_files(&ctx, checkpoint, build_cmd, undo, revert_guard)?
    } else {
        legacy.unwrap_or_default()
    };

    // Lock Scope 3: reload snapshot, decide, commit receipt + events, and evict session.
    let mut store = state
        .store
        .lock()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
    let snapshot = store
        .load_domain_snapshot_with_thread_turns(&req.thread_id)
        .map_err(CommandDispatchError::from)?;
    if fresh && checkpoint.is_some() {
        let _ = ensure_no_active_turn_in_workspace(&snapshot, &req.thread_id)?;
    }
    let decision = oap_domain::Orchestrator::decide(&snapshot, build_cmd(files), now_ms)
        .map_err(CommandDispatchError::from)?;
    let response_json = encode_thread_revert_receipt(&decision.receipt)?;
    let outcome = store
        .commit_decision(CommitRequest {
            decision,
            payload_sha256: hash.to_owned(),
            response_json,
            now_ms,
        })
        .map_err(CommandDispatchError::from)?;
    // Evict under the same store guard that admits the next prompt.
    let close = state
        .active_sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&req.thread_id)
        .map(|entry| {
            tokio::spawn(async move {
                let _ = entry.session.close().await;
            })
        });
    for event in &outcome.committed_events {
        state.hub.broadcast_event(event);
    }
    Ok((outcome.response_json, close))
}

pub(crate) fn recover_reverts(
    store: &mut oap_store::SqliteEventStore,
    reconciliation: &mut oap_store::StartupReconciliation,
) -> Result<(), StoreError> {
    let pending = &mut reconciliation.recoverable_in_flight_commands;
    for receipt in pending.iter_mut() {
        if receipt.method != RpcMethod::ThreadRevert.as_str() {
            continue;
        }
        let Some(raw) = receipt.intermediate_json.as_deref() else {
            continue;
        };
        let Ok(plan) = serde_json::from_str::<RevertUndo>(raw) else {
            // A legacy post-restore receipt is finalized on an exact caller retry.
            continue;
        };
        let snapshot = store.load_domain_snapshot()?;
        let (ws_path, rollback_err) =
            if let Some(workspace) = snapshot.workspaces.get(&plan.workspace_id) {
                let path = Path::new(&workspace.path);
                match plan.rollback(path) {
                    Ok(()) => (Some(workspace.path.clone()), None),
                    Err(err) => (
                        Some(workspace.path.clone()),
                        Some(format!("rollback failed: {}", err.message)),
                    ),
                }
            } else {
                (None, Some("workspace no longer exists".to_owned()))
            };
        if let Some(reason) = rollback_err {
            // Keep the pinned recovery tree and mark only this command failed so one conflicted
            // revert never blocks server startup for every other project.
            eprintln!(
                "oap-server startup reconciliation: revert recovery conflict for command {} (workspace={:?}, tree={}): {reason}; original tree retained",
                receipt.command_id, ws_path, plan.before_tree
            );
            let err = RpcCallError::new(
                RpcErrorCode::Conflict,
                format!(
                    "revert recovery conflict; original tree {} retained ({reason})",
                    plan.before_tree
                ),
            );
            store.fail_reservation(
                &receipt.command_id,
                &err.to_json_string(),
                AppState::now_ms(),
            )?;
            receipt.status = CommandReceiptStatus::Failed;
            receipt.error_json = Some(err.to_json_string());
            reconciliation
                .failed_abandoned_commands
                .push(receipt.clone());
            continue;
        }
        let err = RpcCallError::new(RpcErrorCode::Conflict, "interrupted revert rolled back");
        store.fail_reservation(
            &receipt.command_id,
            &err.to_json_string(),
            AppState::now_ms(),
        )?;
        if let Some(ref p) = ws_path {
            let _ = release_revert_tree(Path::new(p), &receipt.payload_sha256, &plan.before_tree);
        }
        receipt.status = CommandReceiptStatus::Failed;
        receipt.error_json = Some(err.to_json_string());
        reconciliation
            .failed_abandoned_commands
            .push(receipt.clone());
    }
    pending.retain(|receipt| receipt.status == CommandReceiptStatus::InFlight);
    Ok(())
}

fn encode_thread_revert_receipt(receipt: &DecisionReceipt) -> Result<String, CommandDispatchError> {
    match receipt {
        DecisionReceipt::ThreadReverted {
            thread,
            target_turn_id,
            restore_files,
            checkpoint_ref,
            restored_files,
        } => Ok(serde_json::to_string(&ThreadRevertResult {
            thread: thread.clone(),
            target_turn_id: target_turn_id.clone(),
            restore_files: *restore_files,
            checkpoint_ref: checkpoint_ref.clone(),
            restored_files: restored_files.clone(),
        })?),
        _ => Err(CommandDispatchError::Internal("unexpected receipt type")),
    }
}

fn handle_thread_export(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let req: ThreadExportParams = parse_params(params)?;
    let thread_canary = state.thread_canary(&req.thread_id);

    let export_res = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        export_thread_scrubbed(
            &store,
            &state.secret_backstop,
            &req.thread_id,
            req.format,
            thread_canary.as_deref(),
        )
    };

    match export_res {
        Ok(result) => to_value(&result),
        Err(ExportThreadError::CanaryBlocked { reason_code }) => {
            let _ = state.append_and_broadcast_event(DomainEvent::SecurityBlocked {
                thread_id: req.thread_id,
                turn_id: None,
                reason_code: reason_code.to_owned(),
                detail_summary: "Canary token detected in thread export; export withheld"
                    .to_owned(),
                occurred_at_ms: AppState::now_ms(),
            });
            Err(RpcCallError::new(
                RpcErrorCode::Forbidden,
                "thread export blocked by security boundary",
            ))
        }
        Err(err) => Err(RpcCallError::new(err.rpc_code(), err.to_string())),
    }
}

fn handle_approval_resolve(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::ApprovalResolve.as_str(), &params);
    let req: ApprovalResolveParams = parse_params(params)?;

    let cmd = DomainCommand::ResolveApproval {
        command_id: req.command_id,
        approval_id: req.approval_id,
        decision: req.decision,
        feedback: req.feedback,
        resolved_by: Some("operator".to_owned()),
    };

    let (outcome, _) = state.decide_and_commit(cmd, payload_sha256, |receipt| match receipt {
        DecisionReceipt::ApprovalResolved { approval } => {
            Ok(serde_json::to_string(&ApprovalResolveResult {
                approval: approval.clone(),
            })?)
        }
        _ => Err(CommandDispatchError::Internal("unexpected receipt type")),
    })?;

    parse_stored_json(&outcome.response_json)
}

/// Atomically prepared `pty.open` response carrying wire result, live broadcast receiver,
/// and authoritative current closure state for gapless handoff in `ws.rs`.
pub(crate) struct PreparedPtyOpen {
    pub wire: Value,
    pub pty_id: PtyId,
    pub scrollback_seq: u64,
    pub closed: bool,
    pub live_rx: broadcast::Receiver<PtyOutputEvent>,
}

/// Maximum number of historical closed PTY sessions merged from SQLite into `pty.list`.
const MAX_PERSISTED_LIST_CLOSED_PTYS: usize = 128;

/// Atomically opens a PTY session AND subscribes its live broadcast receiver BEFORE the stdout
/// reader thread begins, ensuring zero initial shell bytes are lost in `ws.rs` while persisting
/// durable `command_receipts` and `pty_sessions` metadata across daemon restarts and cache eviction.
pub(crate) fn prepare_pty_open(
    state: &Arc<AppState>,
    params: Value,
) -> Result<PreparedPtyOpen, RpcCallError> {
    let payload_sha256 = hash_canonical_rpc_payload_v2(RpcMethod::PtyOpen.as_str(), &params);
    let req: PtyOpenParams = parse_params(params)?;
    let _flight_guard = state
        .try_acquire_pty_command_flight(&req.command_id)
        .ok_or_else(|| {
            RpcCallError::new(
                RpcErrorCode::Conflict,
                "pty.open command_id is already in flight",
            )
        })?;

    match reserve_durable_command(state, &req.command_id, RpcMethod::PtyOpen, &payload_sha256)? {
        CommandReservationOutcome::AlreadyCompleted { response_json } => {
            return replay_completed_pty_open(state, &response_json);
        }
        CommandReservationOutcome::AlreadyFailed { error_json } => {
            return Err(RpcCallError::from_stored_error(error_json));
        }
        CommandReservationOutcome::AlreadyInFlight { .. } => {
            return Err(RpcCallError::new(
                RpcErrorCode::Conflict,
                "pty.open command_id is already in flight",
            ));
        }
        CommandReservationOutcome::Reserved => {}
    }

    match execute_fresh_pty_open(state, &req) {
        Ok(prepared) => Ok(prepared),
        Err(err) => {
            mark_reservation_failed(state, &req.command_id, &err);
            Err(err)
        }
    }
}

fn replay_completed_pty_open(
    state: &Arc<AppState>,
    response_json: &str,
) -> Result<PreparedPtyOpen, RpcCallError> {
    let stored: PtyOpenResult = serde_json::from_str(response_json).map_err(|_| {
        RpcCallError::new(
            RpcErrorCode::InternalError,
            "stored pty.open command receipt is corrupt",
        )
    })?;

    match state.pty_manager.attach_and_snapshot(&stored.pty_id) {
        Ok((snap, live_rx)) => {
            let live_dims = state
                .pty_manager
                .list(Some(&stored.workspace_id))
                .into_iter()
                .find(|s| s.pty_id == stored.pty_id)
                .map(|s| (s.cols, s.rows));
            let (cols, rows) = live_dims.unwrap_or((stored.cols, stored.rows));
            let wire = to_value(&PtyOpenResult {
                pty_id: stored.pty_id.clone(),
                workspace_id: stored.workspace_id,
                thread_id: stored.thread_id,
                purpose: stored.purpose,
                cols,
                rows,
                scrollback_seq: snap.scrollback_seq,
                scrollback: Some(snap.scrollback),
                closed: Some(snap.closed),
                exit_code: snap.exit_code,
            })?;
            Ok(PreparedPtyOpen {
                wire,
                pty_id: stored.pty_id,
                scrollback_seq: snap.scrollback_seq,
                closed: snap.closed,
                live_rx,
            })
        }
        Err(PtyError::NotFound) => {
            let persisted = {
                let store = state.store.lock().map_err(|_| {
                    RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned")
                })?;
                store.get_pty_session(&stored.pty_id).map_err(|err| {
                    RpcCallError::new(RpcErrorCode::InternalError, err.to_string())
                })?
            };
            let cols = persisted.as_ref().map_or(stored.cols, |p| p.cols);
            let rows = persisted.as_ref().map_or(stored.rows, |p| p.rows);
            let exit_code = persisted.and_then(|p| p.exit_code).or(stored.exit_code);
            let wire = to_value(&PtyOpenResult {
                pty_id: stored.pty_id.clone(),
                workspace_id: stored.workspace_id,
                thread_id: stored.thread_id,
                purpose: stored.purpose,
                cols,
                rows,
                scrollback_seq: 0,
                scrollback: Some(String::new()),
                closed: Some(true),
                exit_code,
            })?;
            Ok(PreparedPtyOpen {
                wire,
                pty_id: stored.pty_id,
                scrollback_seq: 0,
                closed: true,
                live_rx: state.pty_manager.subscribe(),
            })
        }
        Err(err) => Err(RpcCallError::new(err.rpc_code(), err.to_string())),
    }
}

fn execute_fresh_pty_open(
    state: &Arc<AppState>,
    req: &PtyOpenParams,
) -> Result<PreparedPtyOpen, RpcCallError> {
    let cwd = lookup_workspace_path(state, &req.workspace_id)?;

    let explicit_cmd = if let Some(ref attach_tid) = req.attach_thread_id {
        if req.shell.is_some() {
            return Err(RpcCallError::new(
                RpcErrorCode::InvalidParams,
                "shell override cannot be combined with attach_thread_id",
            ));
        }
        check_workspace_configs_fail_closed(state, &req.workspace_id, &cwd)?;
        let resume_native = req.resume_native_session.unwrap_or(true);
        Some(build_safe_thread_terminal_argv(
            state,
            &req.workspace_id,
            &cwd,
            attach_tid,
            resume_native,
        )?)
    } else {
        None
    };

    // SQLite `command_receipts` is the single owner of `command_id` idempotency in `oap-server`.
    let open_req = PtyOpenRequest {
        command_id: None,
        workspace_id: req.workspace_id.clone(),
        thread_id: req
            .thread_id
            .clone()
            .or_else(|| req.attach_thread_id.clone()),
        cwd,
        cols: req.cols,
        rows: req.rows,
        shell: req.shell.clone(),
    };

    let (opened, initial_rx) = if let Some((program, args)) = explicit_cmd {
        state
            .pty_manager
            .open_staged_and_subscribe_with_args(&open_req, program, &args)
            .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?
    } else {
        state
            .pty_manager
            .open_staged_and_subscribe(&open_req)
            .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?
    };

    persist_fresh_pty_open(state, &req.command_id, &opened)?;

    build_fresh_pty_open_result(state, opened, initial_rx)
}

fn persist_fresh_pty_open(
    state: &Arc<AppState>,
    command_id: &CommandId,
    opened: &oap_pty::PtyOpenResponse,
) -> Result<(), RpcCallError> {
    let now_ms = AppState::now_ms();
    let initial_snap = state
        .pty_manager
        .attach_staged_and_snapshot(&opened.pty_id)
        .ok()
        .map(|(info, _)| info);
    let initially_closed = initial_snap.as_ref().is_some_and(|s| s.closed);
    let initial_exit_code = initial_snap.as_ref().and_then(|s| s.exit_code);
    let receipt_payload = PtyOpenResult {
        pty_id: opened.pty_id.clone(),
        workspace_id: opened.workspace_id.clone(),
        thread_id: opened.thread_id.clone(),
        purpose: opened.purpose,
        cols: opened.cols,
        rows: opened.rows,
        scrollback_seq: 0,
        scrollback: Some(String::new()),
        closed: Some(initially_closed),
        exit_code: initial_exit_code,
    };
    let receipt_json = serde_json::to_string(&receipt_payload).map_err(|_| {
        RpcCallError::new(
            RpcErrorCode::InternalError,
            "failed to encode pty.open command receipt",
        )
    })?;
    let session_row = PersistedPtySession {
        pty_id: opened.pty_id.clone(),
        workspace_id: opened.workspace_id.clone(),
        thread_id: opened.thread_id.clone(),
        purpose: opened.purpose,
        cols: opened.cols,
        rows: opened.rows,
        closed: initially_closed,
        exit_code: initial_exit_code,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
        closed_at_ms: initially_closed.then_some(now_ms),
    };

    let persist_res = if state.take_pty_open_complete_failure() {
        Err(RpcCallError::new(
            RpcErrorCode::InternalError,
            "simulated pty.open SQLite completion failure",
        ))
    } else {
        let mut store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let res = store
            .complete_pty_open_reservation(command_id, &receipt_json, &session_row, now_ms)
            .map_err(|err| RpcCallError::new(RpcErrorCode::InternalError, err.to_string()));
        if res.is_ok() {
            // Reconcile fast-exiting child and flip `published = true` BEFORE releasing
            // `store.lock()` so no concurrent `pty.list` / `pty.attach` can read the newly
            // committed SQLite row while `pty_manager` still hides it as unpublished.
            if !initially_closed
                && let Ok((post_snap, _)) =
                    state.pty_manager.attach_staged_and_snapshot(&opened.pty_id)
                && post_snap.closed
            {
                let _ = store.mark_pty_session_closed(
                    &opened.pty_id,
                    None,
                    post_snap.exit_code,
                    AppState::now_ms(),
                );
            }
            state.pty_manager.publish(&opened.pty_id);
        }
        res
    };
    if let Err(err) = persist_res {
        // Kill, drain, wait for finalization, and scrub `closed_history` so a failed receipt
        // commit never exposes or resurrects a phantom session (on_close is UPDATE-only, so
        // SQLite never receives a row when `complete_pty_open_reservation` fails).
        state.pty_manager.abort_and_forget(&opened.pty_id);
        return Err(err);
    }
    Ok(())
}

fn build_fresh_pty_open_result(
    state: &Arc<AppState>,
    opened: oap_pty::PtyOpenResponse,
    initial_rx: broadcast::Receiver<PtyOutputEvent>,
) -> Result<PreparedPtyOpen, RpcCallError> {
    let is_fresh_running = opened.scrollback_seq == 0
        && opened.scrollback.is_empty()
        && state
            .pty_manager
            .list(Some(&opened.workspace_id))
            .iter()
            .any(|s| s.pty_id == opened.pty_id && !s.closed);

    let (scrollback, scrollback_seq, closed, exit_code, live_rx) = if is_fresh_running {
        (String::new(), 0, false, None, initial_rx)
    } else if let Ok((snap, snap_rx)) = state.pty_manager.attach_and_snapshot(&opened.pty_id) {
        (
            snap.scrollback,
            snap.scrollback_seq,
            snap.closed,
            snap.exit_code,
            snap_rx,
        )
    } else {
        (
            opened.scrollback,
            opened.scrollback_seq,
            true,
            None,
            initial_rx,
        )
    };

    let wire = to_value(&PtyOpenResult {
        pty_id: opened.pty_id.clone(),
        workspace_id: opened.workspace_id,
        thread_id: opened.thread_id,
        purpose: opened.purpose,
        cols: opened.cols,
        rows: opened.rows,
        scrollback_seq,
        scrollback: Some(scrollback),
        closed: Some(closed),
        exit_code,
    })?;
    Ok(PreparedPtyOpen {
        wire,
        pty_id: opened.pty_id,
        scrollback_seq,
        closed,
        live_rx,
    })
}

fn handle_pty_open(
    state: &Arc<AppState>,
    client_id: u64,
    params: Value,
) -> Result<Value, RpcCallError> {
    let prepared = prepare_pty_open(state, params)?;
    if !prepared.closed {
        state
            .hub
            .subscribe_pty(client_id, prepared.pty_id, prepared.scrollback_seq);
    }
    Ok(prepared.wire)
}

fn handle_pty_close(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_canonical_rpc_payload_v2(RpcMethod::PtyClose.as_str(), &params);
    let req: PtyCloseParams = parse_params(params)?;
    let _flight_guard = state
        .try_acquire_pty_command_flight(&req.command_id)
        .ok_or_else(|| {
            RpcCallError::new(
                RpcErrorCode::Conflict,
                "pty.close command_id is already in flight",
            )
        })?;

    match reserve_durable_command(state, &req.command_id, RpcMethod::PtyClose, &payload_sha256)? {
        CommandReservationOutcome::AlreadyCompleted { response_json } => {
            return parse_stored_json(&response_json);
        }
        CommandReservationOutcome::AlreadyFailed { error_json } => {
            return Err(RpcCallError::from_stored_error(error_json));
        }
        CommandReservationOutcome::AlreadyInFlight { .. } => {
            return Err(RpcCallError::new(
                RpcErrorCode::Conflict,
                "pty.close command_id is already in flight",
            ));
        }
        CommandReservationOutcome::Reserved => {}
    }

    let closed = match state.pty_manager.close(None, &req.pty_id) {
        Ok(closed) => closed,
        Err(err) => {
            let rpc_err = RpcCallError::new(err.rpc_code(), err.to_string());
            mark_reservation_failed(state, &req.command_id, &rpc_err);
            return Err(rpc_err);
        }
    };

    let closed_summary = state
        .pty_manager
        .list(None)
        .into_iter()
        .find(|s| s.pty_id == req.pty_id);
    let closed_dims_with_seq = closed_summary
        .as_ref()
        .map(|s| (s.cols, s.rows, s.resize_seq));
    let closed_exit_code = closed_summary.and_then(|s| s.exit_code);

    let result = PtyCloseResult {
        pty_id: req.pty_id.clone(),
        closed,
    };
    let response_json = serde_json::to_string(&result).map_err(|_| {
        RpcCallError::new(
            RpcErrorCode::InternalError,
            "failed to encode pty.close result",
        )
    })?;
    let complete_res = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        store
            .complete_pty_close_reservation(
                &req.command_id,
                &req.pty_id,
                closed_dims_with_seq,
                closed_exit_code,
                &response_json,
                AppState::now_ms(),
            )
            .map_err(|err| RpcCallError::new(RpcErrorCode::InternalError, err.to_string()))
    };
    if let Err(err) = complete_res {
        mark_reservation_failed(state, &req.command_id, &err);
        return Err(err);
    }

    to_value(&result)
}

/// Atomically snapshots a PTY session's scrollback and live broadcast subscription for
/// gapless WebSocket attach handoff in `ws.rs`, falling back to durable SQLite metadata when
/// a closed PTY is no longer in memory (after restart or closed-history eviction).
pub(crate) fn prepare_pty_attach(
    state: &Arc<AppState>,
    params: Value,
) -> Result<(Value, PtyAttachInfo, broadcast::Receiver<PtyOutputEvent>), RpcCallError> {
    let req: PtyAttachParams = parse_params(params)?;
    let (info, live_rx) = match state.pty_manager.attach_and_snapshot(&req.pty_id) {
        Ok(found) => found,
        Err(PtyError::NotFound) => {
            let persisted = {
                let store = state.store.lock().map_err(|_| {
                    RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned")
                })?;
                store.get_pty_session(&req.pty_id).map_err(|err| {
                    RpcCallError::new(RpcErrorCode::InternalError, err.to_string())
                })?
            };
            let Some(persisted) = persisted else {
                return Err(RpcCallError::new(
                    RpcErrorCode::NotFound,
                    PtyError::NotFound.to_string(),
                ));
            };
            // Re-check `pty_manager` after observing the committed SQLite row in case `publish()`
            // ran between our first probe and the SQLite read.
            if let Ok(live) = state.pty_manager.attach_and_snapshot(&req.pty_id) {
                live
            } else {
                (
                    PtyAttachInfo {
                        pty_id: persisted.pty_id,
                        workspace_id: persisted.workspace_id,
                        thread_id: persisted.thread_id,
                        purpose: persisted.purpose,
                        scrollback: String::new(),
                        scrollback_seq: 0,
                        closed: true,
                        exit_code: persisted.exit_code,
                    },
                    state.pty_manager.subscribe(),
                )
            }
        }
        Err(err) => return Err(RpcCallError::new(err.rpc_code(), err.to_string())),
    };
    let wire = to_value(&PtyAttachResult {
        pty_id: info.pty_id.clone(),
        workspace_id: info.workspace_id.clone(),
        thread_id: info.thread_id.clone(),
        purpose: info.purpose,
        scrollback: info.scrollback.clone(),
        scrollback_seq: info.scrollback_seq,
        closed: info.closed,
        exit_code: info.exit_code,
    })?;
    Ok((wire, info, live_rx))
}

fn handle_pty_attach(
    state: &Arc<AppState>,
    client_id: u64,
    params: Value,
) -> Result<Value, RpcCallError> {
    let (wire, info, _live_rx) = prepare_pty_attach(state, params)?;
    if !info.closed {
        state
            .hub
            .subscribe_pty(client_id, info.pty_id, info.scrollback_seq);
    }
    Ok(wire)
}

fn handle_pty_list(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let req: PtyListParams = if params.is_null() {
        PtyListParams::default()
    } else {
        parse_params(params)?
    };
    let persisted = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        store
            .list_pty_sessions(req.workspace_id.as_ref(), MAX_PERSISTED_LIST_CLOSED_PTYS)
            .map_err(|err| RpcCallError::new(RpcErrorCode::InternalError, err.to_string()))?
    };

    let mut merged: HashMap<PtyId, PtySummary> = HashMap::new();
    for s in persisted {
        merged.insert(
            s.pty_id.clone(),
            PtySummary {
                pty_id: s.pty_id,
                workspace_id: s.workspace_id,
                thread_id: s.thread_id,
                purpose: s.purpose,
                cols: s.cols,
                rows: s.rows,
                // Sessions absent from `pty_manager` cannot be live in this process; any active
                // session is immediately overwritten below with authoritative live state.
                closed: true,
                exit_code: s.exit_code,
            },
        );
    }
    for s in state.pty_manager.list(req.workspace_id.as_ref()) {
        merged.insert(
            s.pty_id.clone(),
            PtySummary {
                pty_id: s.pty_id,
                workspace_id: s.workspace_id,
                thread_id: s.thread_id,
                purpose: s.purpose,
                cols: s.cols,
                rows: s.rows,
                closed: s.closed,
                exit_code: s.exit_code,
            },
        );
    }
    let mut sessions: Vec<PtySummary> = merged.into_values().collect();
    sessions.sort_by(|a, b| a.pty_id.cmp(&b.pty_id));
    to_value(&PtyListResult { sessions })
}

/// Strictly verifies `turn_id` belongs to `thread_id`, passes persisted `turn.start_ref` into
/// `DiffOptions`, and routes all returned diff patches and hunk headers through `SecretBackstop`
/// (with the thread's honey-token canary) before transmitting them to any client.
async fn handle_diff_get(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let req: DiffGetParams = parse_params(params)?;
    let scope = req.scope.unwrap_or(DiffScope::Turn);

    let (workspace_id, workspace_path, base_ref, turn_id, start_ref, checkpoint_ref) = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let snap = store.load_domain_snapshot().map_err(|_| {
            RpcCallError::new(RpcErrorCode::InternalError, "failed to load snapshot")
        })?;
        let thread = snap
            .threads
            .get(&req.thread_id)
            .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "thread not found"))?;
        let workspace = snap
            .workspaces
            .get(&thread.workspace_id)
            .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "workspace not found"))?;

        let target_turn_id = req
            .turn_id
            .clone()
            .or_else(|| thread.latest_turn_id.clone());
        let turn_record = if let Some(ref explicit_tid) = req.turn_id {
            let owned = store
                .get_turn_for_thread(&req.thread_id, explicit_tid)
                .map_err(|_| {
                    RpcCallError::new(RpcErrorCode::InternalError, "turn lookup failed")
                })?;
            Some(owned.ok_or_else(|| {
                RpcCallError::new(RpcErrorCode::NotFound, "turn not found for thread")
            })?)
        } else if let Some(ref latest_tid) = target_turn_id {
            store
                .get_turn_for_thread(&req.thread_id, latest_tid)
                .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "turn lookup failed"))?
        } else {
            None
        };

        let persisted_start_ref = turn_record.as_ref().and_then(|t| t.start_ref.clone());
        let ckpt_ref = turn_record
            .as_ref()
            .and_then(|t| t.checkpoint_git_ref.clone())
            .filter(|r| !r.is_empty());

        (
            workspace.id.clone(),
            PathBuf::from(&workspace.path),
            workspace.base_ref.clone(),
            target_turn_id,
            persisted_start_ref,
            ckpt_ref,
        )
    };

    let include_patch = req.include_patch.unwrap_or(true);
    let mut diff = tokio::task::spawn_blocking(move || {
        extract_diff(
            &workspace_path,
            &DiffOptions {
                scope,
                start_ref,
                end_ref: checkpoint_ref,
                base_ref,
                include_patch,
                max_patch_bytes: DEFAULT_MAX_PATCH_BYTES,
            },
        )
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "diff task failed"))?
    .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;

    let thread_canary = state.thread_canary(&req.thread_id);
    scrub_diff_files(
        state,
        &req.thread_id,
        turn_id.as_ref(),
        thread_canary.as_deref(),
        &mut diff.files,
        &mut diff.excluded_base_drift_files,
    )?;

    to_value(&DiffGetResult {
        thread_id: req.thread_id,
        workspace_id,
        scope,
        turn_id,
        base_ref: diff.base_ref,
        head_ref: diff.head_ref,
        diff_sha256: diff.diff_sha256,
        excluded_base_drift_files: diff.excluded_base_drift_files,
        files: diff.files,
        truncated: diff.truncated,
        current_branch: diff.current_branch,
        pr_eligible: diff.pr_eligible,
        pr_ineligible_reason: diff.pr_ineligible_reason,
    })
}

fn scrub_diff_text_field(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    turn_id: Option<&TurnId>,
    canary: Option<&str>,
    value: &mut String,
    redacted_code: &mut Option<&'static str>,
    block_detail: &'static str,
) -> Result<(), RpcCallError> {
    match state.secret_backstop.scan(value, canary) {
        ScanOutcome::Clean => Ok(()),
        ScanOutcome::Redacted {
            scrubbed,
            reason_code,
        } => {
            redacted_code.get_or_insert(reason_code);
            *value = scrubbed;
            Ok(())
        }
        ScanOutcome::CanaryBlocked { reason_code } => {
            let _ = state.append_and_broadcast_event(DomainEvent::SecurityBlocked {
                thread_id: thread_id.clone(),
                turn_id: turn_id.cloned(),
                reason_code: reason_code.to_owned(),
                detail_summary: block_detail.to_owned(),
                occurred_at_ms: AppState::now_ms(),
            });
            Err(RpcCallError::new(
                RpcErrorCode::Forbidden,
                "diff blocked by security boundary",
            ))
        }
    }
}

fn scrub_diff_files(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    turn_id: Option<&TurnId>,
    canary: Option<&str>,
    files: &mut [oap_domain::DiffFile],
    excluded_base_drift_files: &mut [String],
) -> Result<(), RpcCallError> {
    let mut redacted_code: Option<&'static str> = None;

    for drift_path in excluded_base_drift_files.iter_mut() {
        scrub_diff_text_field(
            state,
            thread_id,
            turn_id,
            canary,
            drift_path,
            &mut redacted_code,
            "Canary token detected in diff path; diff withheld",
        )?;
    }

    for file in files.iter_mut() {
        scrub_diff_text_field(
            state,
            thread_id,
            turn_id,
            canary,
            &mut file.path,
            &mut redacted_code,
            "Canary token detected in diff path; diff withheld",
        )?;
        if let Some(ref mut old_path) = file.old_path {
            scrub_diff_text_field(
                state,
                thread_id,
                turn_id,
                canary,
                old_path,
                &mut redacted_code,
                "Canary token detected in diff path; diff withheld",
            )?;
        }
        if let Some(ref mut patch) = file.patch {
            scrub_diff_text_field(
                state,
                thread_id,
                turn_id,
                canary,
                patch,
                &mut redacted_code,
                "Canary token detected in diff; diff withheld",
            )?;
        }
        for hunk in &mut file.hunks {
            scrub_diff_text_field(
                state,
                thread_id,
                turn_id,
                canary,
                &mut hunk.header,
                &mut redacted_code,
                "Canary token detected in diff hunk; diff withheld",
            )?;
        }
    }

    if let Some(reason_code) = redacted_code {
        let _ = state.append_and_broadcast_event(DomainEvent::SecurityRedacted {
            thread_id: thread_id.clone(),
            turn_id: turn_id.cloned(),
            reason_code: reason_code.to_owned(),
            detail_summary: "SecretBackstop scrubbed sensitive token from diff output".to_owned(),
            occurred_at_ms: AppState::now_ms(),
        });
    }

    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct PendingLocalCommit {
    branch: String,
    commit_sha: String,
}

/// Durably reserves `command_id` BEFORE creating a Git commit, persists intermediate local
/// commit SHA before pushing (propagating persistence errors), and pushes ONLY the exact reserved
/// commit SHA via [`push_commit_sha`] (rejecting branch drift with `Conflict`) on both initial
/// push and push retry.
async fn handle_git_commit(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::GitCommit.as_str(), &params);
    let req: GitCommitParams = parse_params(params)?;

    let resumed_commit: Option<PendingLocalCommit> = match reserve_durable_command(
        state,
        &req.command_id,
        RpcMethod::GitCommit,
        &payload_sha256,
    )? {
        CommandReservationOutcome::AlreadyCompleted { response_json } => {
            return parse_stored_json(&response_json);
        }
        CommandReservationOutcome::AlreadyFailed { error_json } => {
            return Err(RpcCallError::from_stored_error(error_json));
        }
        CommandReservationOutcome::AlreadyInFlight { intermediate_json } => {
            if let Some(raw) = intermediate_json
                && let Ok(pending) = serde_json::from_str::<PendingLocalCommit>(&raw)
            {
                Some(pending)
            } else {
                return Err(RpcCallError::new(
                    RpcErrorCode::Conflict,
                    "git.commit command_id is already in flight",
                ));
            }
        }
        CommandReservationOutcome::Reserved => None,
    };

    if req.message.trim().is_empty() {
        let err = RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "commit message must not be empty",
        );
        if resumed_commit.is_none() {
            mark_reservation_failed(state, &req.command_id, &err);
        }
        return Err(err);
    }

    if state.is_workspace_reverting(&req.workspace_id) {
        let err = RpcCallError::new(RpcErrorCode::Conflict, "workspace revert in progress");
        if resumed_commit.is_none() {
            mark_reservation_failed(state, &req.command_id, &err);
        }
        return Err(err);
    }

    let workspace_path = match lookup_workspace_path(state, &req.workspace_id) {
        Ok(p) => p,
        Err(err) => {
            if resumed_commit.is_none() {
                mark_reservation_failed(state, &req.command_id, &err);
            }
            return Err(err);
        }
    };

    let pending_commit = if let Some(existing) = resumed_commit {
        existing
    } else {
        let _guard = state.workspace_provision_mu.lock().await;
        execute_local_commit_and_checkpoint_intermediate(state, &req, &workspace_path).await?
    };

    let (pushed, remote_ref) = if req.push.unwrap_or(false) {
        let remote =
            scan_and_push_reserved_commit(state, &workspace_path, &pending_commit, &req).await?;
        (true, Some(remote))
    } else {
        (false, None)
    };

    finalize_git_commit_receipt(
        state,
        req,
        payload_sha256,
        pending_commit,
        pushed,
        remote_ref,
    )
}

async fn scan_and_push_reserved_commit(
    state: &Arc<AppState>,
    workspace_path: &Path,
    pending_commit: &PendingLocalCommit,
    req: &GitCommitParams,
) -> Result<String, RpcCallError> {
    // Opus M5: scan ALL outgoing commits/blobs (including pre-committed ancestors) before BOTH
    // initial push and push retry so an agent-committed canary can never be pushed, and pin the
    // exact scanned push URL into `push_commit_sha`.
    let scanned_push_url = scan_outgoing_push_for_canaries(
        state,
        workspace_path,
        "origin",
        &pending_commit.commit_sha,
        &pending_commit.branch,
        req.thread_id.clone(),
        "outgoing push blocked by canary guard",
    )
    .await?;

    let branch_for_push = pending_commit.branch.clone();
    let sha_for_push = pending_commit.commit_sha.clone();
    let path_for_push = workspace_path.to_path_buf();
    // Push ONLY the exact reserved commit SHA to the exact scanned push URL (rejecting branch
    // drift with `Conflict` and URL drift with `Forbidden`). On push failure, keep the
    // reservation `in_flight` with its intermediate commit SHA so retrying the exact
    // `command_id` never creates a duplicate commit.
    tokio::task::spawn_blocking(move || {
        push_commit_sha(
            &path_for_push,
            "origin",
            &sha_for_push,
            &branch_for_push,
            Some(scanned_push_url.as_str()),
        )
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git push task failed"))?
    .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))
}

fn scan_bytes_for_canary_closure(
    state: &AppState,
    label: &str,
    chunk: &[u8],
    canaries: &[String],
) -> Result<(), String> {
    if let Some(code) = state
        .secret_backstop
        .scan_bytes_for_canary(label.as_bytes(), canaries)
        .or_else(|| state.secret_backstop.scan_bytes_for_canary(chunk, canaries))
    {
        return Err(code.to_owned());
    }
    Ok(())
}

async fn scan_commit_candidates_for_canaries(
    state: &Arc<AppState>,
    req: &GitCommitParams,
    workspace_path: &Path,
) -> Result<(), RpcCallError> {
    let canaries = state.all_active_canaries();
    if state
        .secret_backstop
        .scan_bytes_for_canary(req.message.as_bytes(), &canaries)
        .is_some()
    {
        return Err(emit_canary_blocked_rpc_error(
            state,
            req.thread_id.clone(),
            "candidate commit blocked by canary guard",
        ));
    }

    let stage_all = req.stage_all.unwrap_or(false);
    let scan_paths = if stage_all {
        None
    } else {
        let paths = req.paths.clone().unwrap_or_default();
        if paths.is_empty() {
            return Err(RpcCallError::new(
                RpcErrorCode::InvalidParams,
                "at least one path is required when stage_all is false",
            ));
        }
        Some(paths)
    };

    let path_clone = workspace_path.to_path_buf();
    let state_clone = Arc::clone(state);
    let scan_res = tokio::task::spawn_blocking(move || {
        let mut scanner = |label: &str, chunk: &[u8]| -> Result<(), String> {
            scan_bytes_for_canary_closure(&state_clone, label, chunk, &canaries)
        };
        if let Some(branch) = current_branch(&path_clone)? {
            let label = format!("branch:{branch}");
            scanner(&label, branch.as_bytes()).map_err(WorktreeError::ContentBlocked)?;
        }
        scan_workspace_candidate_bytes(&path_clone, scan_paths.as_deref(), &mut scanner)
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git canary scan task failed"))?;

    match scan_res {
        Ok(()) => Ok(()),
        Err(WorktreeError::ContentBlocked(_)) => Err(emit_canary_blocked_rpc_error(
            state,
            req.thread_id.clone(),
            "candidate commit blocked by canary guard",
        )),
        Err(WorktreeError::Io(err))
            if req.expected_diff_sha256.is_some() && err.kind() == std::io::ErrorKind::NotFound =>
        {
            let drift = WorktreeError::DiffDrifted;
            Err(RpcCallError::new(drift.rpc_code(), drift.to_string()))
        }
        Err(err) => Err(RpcCallError::new(err.rpc_code(), err.to_string())),
    }
}

async fn scan_outgoing_push_for_canaries(
    state: &Arc<AppState>,
    workspace_path: &Path,
    remote: &str,
    commit_sha: &str,
    branch: &str,
    thread_id: Option<ThreadId>,
    block_message: &'static str,
) -> Result<String, RpcCallError> {
    let canaries = state.all_active_canaries();
    let path_clone = workspace_path.to_path_buf();
    let remote_owned = remote.to_owned();
    let sha_owned = commit_sha.to_owned();
    let branch_owned = branch.to_owned();
    let state_clone = Arc::clone(state);

    let scan_res = tokio::task::spawn_blocking(move || {
        let mut scanner = |label: &str, chunk: &[u8]| -> Result<(), String> {
            scan_bytes_for_canary_closure(&state_clone, label, chunk, &canaries)
        };
        scan_outgoing_push_bytes(
            &path_clone,
            &remote_owned,
            &sha_owned,
            &branch_owned,
            &mut scanner,
        )
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git push scan task failed"))?;

    match scan_res {
        Ok(Some(push_url)) => Ok(push_url),
        Ok(None) => Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "git remote is not configured",
        )),
        Err(WorktreeError::ContentBlocked(_)) => Err(emit_canary_blocked_rpc_error(
            state,
            thread_id,
            block_message,
        )),
        Err(err) => Err(RpcCallError::new(err.rpc_code(), err.to_string())),
    }
}

type ScannedPr = (String, String, Option<String>);

async fn scan_open_pr_for_canaries(
    state: &Arc<AppState>,
    req: &GitOpenPrParams,
    workspace_path: &Path,
) -> Result<(String, String, Option<String>), RpcCallError> {
    scan_pr_text_metadata_for_canaries(state, req, &[])?;
    let canaries = state.all_active_canaries();

    let path_clone = workspace_path.to_path_buf();
    let state_clone = Arc::clone(state);
    let scan_res = tokio::task::spawn_blocking(move || -> Result<ScannedPr, WorktreeError> {
        let mut scanner = |label: &str, chunk: &[u8]| -> Result<(), String> {
            scan_bytes_for_canary_closure(&state_clone, label, chunk, &canaries)
        };
        let branch = current_branch(&path_clone)?.ok_or(WorktreeError::InvalidRef(
            "cannot open PR from detached HEAD",
        ))?;
        if branch == "HEAD" {
            return Err(WorktreeError::InvalidRef(
                "cannot open PR from detached HEAD",
            ));
        }
        let label = format!("branch:{branch}");
        scanner(&label, branch.as_bytes()).map_err(WorktreeError::ContentBlocked)?;
        let head_sha = current_head(&path_clone)?.ok_or(WorktreeError::InvalidRef(
            "cannot open pull request before an initial commit exists on HEAD",
        ))?;
        let scanned_push_url =
            scan_outgoing_push_bytes(&path_clone, "origin", &head_sha, &branch, &mut scanner)?;
        Ok((head_sha, branch, scanned_push_url))
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git open_pr scan task failed"))?;

    match scan_res {
        Ok((head_sha, branch, scanned_push_url)) => {
            if req.push_first.unwrap_or(true) && scanned_push_url.is_none() {
                return Err(RpcCallError::new(
                    RpcErrorCode::InvalidParams,
                    "git remote 'origin' is not configured for push",
                ));
            }
            Ok((head_sha, branch, scanned_push_url))
        }
        Err(WorktreeError::ContentBlocked(_)) => Err(emit_canary_blocked_rpc_error(
            state,
            req.thread_id.clone(),
            "candidate pull request blocked by canary guard",
        )),
        Err(err) => Err(RpcCallError::new(err.rpc_code(), err.to_string())),
    }
}

fn emit_canary_blocked_rpc_error(
    state: &Arc<AppState>,
    thread_id: Option<ThreadId>,
    message: &'static str,
) -> RpcCallError {
    if let Some(tid) = thread_id {
        let _ = state.append_and_broadcast_event(DomainEvent::SecurityBlocked {
            thread_id: tid,
            turn_id: None,
            reason_code: "canary_exfiltration".to_owned(),
            detail_summary: message.to_owned(),
            occurred_at_ms: AppState::now_ms(),
        });
    }
    RpcCallError::new(RpcErrorCode::Forbidden, message)
}

async fn execute_local_commit_and_checkpoint_intermediate(
    state: &Arc<AppState>,
    req: &GitCommitParams,
    workspace_path: &Path,
) -> Result<PendingLocalCommit, RpcCallError> {
    if let Err(err) = scan_commit_candidates_for_canaries(state, req, workspace_path).await {
        mark_reservation_failed(state, &req.command_id, &err);
        return Err(err);
    }

    let message = req.message.clone();
    let trailer_enabled = state.config.thread_trailer_enabled;
    if let Err(err) = oap_store::validate_commit_message_trailer(&message, trailer_enabled) {
        let rpc_err = RpcCallError::new(RpcErrorCode::InvalidParams, err.to_string());
        mark_reservation_failed(state, &req.command_id, &rpc_err);
        return Err(rpc_err);
    }
    let thread_trailer = if trailer_enabled
        && let Some(ref tid) = req.thread_id
        && let Some(trailer) = oap_store::format_thread_trailer(tid, true)
    {
        let has_trailer = message.split(['\r', '\n']).any(|line| {
            line.split_once(':').is_some_and(|(key, _)| {
                key.trim()
                    .eq_ignore_ascii_case(oap_store::THREAD_TRAILER_KEY)
            })
        });
        (!has_trailer).then_some(trailer)
    } else {
        None
    };

    let mut opts = CommitOptions {
        message,
        stage_all: req.stage_all.unwrap_or(false),
        paths: req.paths.clone().unwrap_or_default(),
        expected_diff_sha256: req.expected_diff_sha256.clone(),
        push: false,
        allow_hooks: false,
    };
    let path_clone = workspace_path.to_path_buf();
    let local_res = tokio::task::spawn_blocking(move || {
        if let Some(trailer) = thread_trailer {
            opts.message =
                oap_worktree::append_git_trailers(&path_clone, &opts.message, &[trailer])?;
        }
        commit_local_changes(&path_clone, &opts)
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git commit task failed"))
    .and_then(|r| r.map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string())));

    let local = match local_res {
        Ok(c) => c,
        Err(err) => {
            mark_reservation_failed(state, &req.command_id, &err);
            return Err(err);
        }
    };
    let pending = PendingLocalCommit {
        branch: local.branch,
        commit_sha: local.commit_sha,
    };
    let inter_res = if state.take_git_commit_intermediate_failure() {
        Err(RpcCallError::new(
            RpcErrorCode::InternalError,
            "simulated git.commit intermediate persistence failure",
        ))
    } else {
        persist_reservation_intermediate(state, &req.command_id, &pending)
    };
    if let Err(inter_err) = inter_res {
        // Astra M1 / #7: local commit ALREADY exists on disk; fail the reservation with the
        // created commit SHA embedded, and if `fail_reservation` ALSO fails, log a clear operator
        // recovery line and return an error naming `commit_sha` + SQLite persistence failure.
        let err = RpcCallError::new(
            RpcErrorCode::InternalError,
            format!(
                "local git commit {} created on branch '{}' but failed to persist recovery checkpoint: {}",
                pending.commit_sha, pending.branch, inter_err.message
            ),
        );
        if let Err(fail_err) = try_mark_reservation_failed(state, &req.command_id, &err) {
            eprintln!(
                "oap-server git.commit recovery required: command_id={} commit_sha={} branch={} sqlite reservation persistence failed (intermediate_err={}; fail_reservation_err={})",
                req.command_id, pending.commit_sha, pending.branch, inter_err.message, fail_err
            );
            return Err(RpcCallError::new(
                RpcErrorCode::InternalError,
                format!(
                    "local git commit {} created on branch '{}' for command_id '{}', and SQLite reservation persistence failed (intermediate: {}; fail_reservation: {})",
                    pending.commit_sha, pending.branch, req.command_id, inter_err.message, fail_err
                ),
            ));
        }
        return Err(err);
    }
    Ok(pending)
}

fn finalize_git_commit_receipt(
    state: &Arc<AppState>,
    req: GitCommitParams,
    payload_sha256: String,
    pending_commit: PendingLocalCommit,
    pushed: bool,
    remote_ref: Option<String>,
) -> Result<Value, RpcCallError> {
    let wire_res = GitCommitResult {
        workspace_id: req.workspace_id.clone(),
        branch: pending_commit.branch.clone(),
        commit_sha: pending_commit.commit_sha.clone(),
        pushed,
        remote_ref,
    };
    let response_json = serde_json::to_string(&wire_res)
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "serialization failed"))?;

    let now_ms = AppState::now_ms();
    let event = DomainEvent::GitCommitted {
        thread_id: req.thread_id,
        workspace_id: req.workspace_id.clone(),
        commit_sha: pending_commit.commit_sha,
        branch: pending_commit.branch,
        summary: req.message.lines().next().unwrap_or("commit").to_owned(),
        committed_at_ms: now_ms,
    };
    let decision = Decision {
        command_id: req.command_id,
        method: RpcMethod::GitCommit.as_str(),
        events: vec![event],
        effects: Vec::new(),
        receipt: DecisionReceipt::GitCommitQueued {
            workspace_id: req.workspace_id,
        },
        replayed: false,
    };

    {
        let mut store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let outcome = store
            .commit_decision(CommitRequest {
                decision,
                payload_sha256,
                response_json,
                now_ms,
            })
            .map_err(CommandDispatchError::from)?;
        for ev in &outcome.committed_events {
            state.hub.broadcast_event(ev);
        }
    }

    to_value(&wire_res)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
enum PendingPrCheckpoint {
    /// Push intent persisted BEFORE invoking `git push`. On restart/retry, checks remote ref via
    /// `git ls-remote` first: if already at `pushed_sha`, skips push and advances directly to
    /// `ReadyToCreate`; otherwise re-scans and executes the push.
    PushPlanned {
        branch: String,
        pushed_sha: String,
        base_branch: String,
        remote_url_sha256: String,
    },
    /// Branch preflight (and optional push) confirmed; ready to reconcile or create the remote PR.
    ReadyToCreate {
        branch: String,
        pushed_sha: String,
        base_branch: String,
        remote_url_sha256: String,
        pushed: bool,
        create_attempted: bool,
    },
    /// Remote PR was created and returned `(pr_number, pr_url)`, awaiting final SQLite commit.
    PrCreated {
        branch: String,
        pushed_sha: String,
        base_branch: String,
        pr_number: u32,
        pr_url: String,
        draft: bool,
    },
}

struct PlannedPrPush {
    branch: String,
    pushed_sha: String,
    base_branch: String,
    remote_url_sha256: String,
}

struct ReadyPrExecution {
    branch: String,
    pushed_sha: String,
    base_branch: String,
    remote_url_sha256: String,
    pushed: bool,
    reconcile_existing: bool,
}

fn scan_pr_text_metadata_for_canaries(
    state: &Arc<AppState>,
    req: &GitOpenPrParams,
    extra_branches: &[&str],
) -> Result<(), RpcCallError> {
    let canaries = state.all_active_canaries();
    let base_branch_canary = req.base_branch.as_deref().is_some_and(|b| {
        state
            .secret_backstop
            .scan_bytes_for_canary(b.as_bytes(), &canaries)
            .is_some()
    });
    let extra_branch_canary = extra_branches.iter().any(|b| {
        state
            .secret_backstop
            .scan_bytes_for_canary(b.as_bytes(), &canaries)
            .is_some()
    });
    if state
        .secret_backstop
        .scan_bytes_for_canary(req.title.as_bytes(), &canaries)
        .is_some()
        || state
            .secret_backstop
            .scan_bytes_for_canary(req.body.as_bytes(), &canaries)
            .is_some()
        || base_branch_canary
        || extra_branch_canary
    {
        return Err(emit_canary_blocked_rpc_error(
            state,
            req.thread_id.clone(),
            "candidate pull request blocked by canary guard",
        ));
    }
    Ok(())
}

/// Durably reserves `command_id` under an active-flight guard BEFORE pushing or creating a pull
/// request, persists a [`PendingPrCheckpoint`] before `gh pr create` (for both `push_first=true`
/// and `push_first=false`), verifies local and remote branch tips plus remote repo digest on
/// resume, reconciles existing open PRs via `gh pr list` after any attempted creation, and
/// preserves `PrCreated` if final SQLite commit fails so retrying the exact `command_id` never
/// double-pushes or loses a created PR.
async fn handle_git_open_pr(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::GitOpenPr.as_str(), &params);
    let req: GitOpenPrParams = parse_params(params)?;

    // Acquire per-command active-flight guard BEFORE reading SQLite so two concurrent retries can
    // never observe a stale `PendingPrCheckpoint` and race `gh pr create`.
    let Some(_flight_guard) = state.try_acquire_git_open_pr_flight(&req.command_id) else {
        return Err(RpcCallError::new(
            RpcErrorCode::Conflict,
            "git.open_pr command_id is already in flight",
        ));
    };

    let resumed_checkpoint = match reserve_durable_command(
        state,
        &req.command_id,
        RpcMethod::GitOpenPr,
        &payload_sha256,
    )? {
        CommandReservationOutcome::AlreadyCompleted { response_json } => {
            return parse_stored_json(&response_json);
        }
        CommandReservationOutcome::AlreadyFailed { error_json } => {
            return Err(RpcCallError::from_stored_error(error_json));
        }
        CommandReservationOutcome::AlreadyInFlight { intermediate_json } => {
            if let Some(raw) = intermediate_json
                && let Ok(pending) = serde_json::from_str::<PendingPrCheckpoint>(&raw)
            {
                Some(pending)
            } else {
                return Err(RpcCallError::new(
                    RpcErrorCode::Conflict,
                    "git.open_pr command_id is already in flight",
                ));
            }
        }
        CommandReservationOutcome::Reserved => None,
    };

    if let Some(PendingPrCheckpoint::PrCreated {
        branch,
        pushed_sha,
        base_branch,
        pr_number,
        pr_url,
        draft,
    }) = resumed_checkpoint
    {
        return finalize_git_open_pr_with_recovery(
            state,
            &req.command_id,
            req.workspace_id,
            req.thread_id,
            payload_sha256,
            pushed_sha,
            &OpenPrResult {
                branch,
                base_branch,
                pr_number,
                pr_url,
                draft,
            },
        );
    }

    let gh_override = state.gh_binary_override();
    let (workspace_path, opts, ready_state) =
        prepare_open_pr_execution(state, &req, resumed_checkpoint, gh_override.clone()).await?;

    let opened = execute_remote_pr_create(
        state,
        &req.command_id,
        &req.workspace_id,
        &workspace_path,
        &opts,
        &ready_state,
        gh_override,
    )
    .await?;

    finalize_git_open_pr_with_recovery(
        state,
        &req.command_id,
        req.workspace_id,
        req.thread_id,
        payload_sha256,
        ready_state.pushed_sha,
        &opened,
    )
}

async fn lookup_open_pr_workspace(
    state: &Arc<AppState>,
    req: &GitOpenPrParams,
    is_resumed: bool,
) -> Result<std::path::PathBuf, RpcCallError> {
    let _ws_guard = state.workspace_provision_mu.lock().await;
    if state.is_workspace_reverting(&req.workspace_id) {
        let err = RpcCallError::new(RpcErrorCode::Conflict, "workspace revert in progress");
        if !is_resumed {
            mark_reservation_failed(state, &req.command_id, &err);
        }
        return Err(err);
    }
    match lookup_workspace_path(state, &req.workspace_id) {
        Ok(p) => Ok(p),
        Err(err) => {
            if !is_resumed {
                mark_reservation_failed(state, &req.command_id, &err);
            }
            Err(err)
        }
    }
}

fn build_resumed_pr_opts(
    req: &GitOpenPrParams,
    branch: &str,
    pushed_sha: &str,
    base_branch: &str,
) -> OpenPrOptions {
    OpenPrOptions {
        title: req.title.clone(),
        body: req.body.clone(),
        base_branch: Some(base_branch.to_owned()),
        draft: req.draft.unwrap_or(false),
        push_first: false,
        pinned_sha: pushed_sha.to_owned(),
        pinned_branch: branch.to_owned(),
        pinned_push_url: None,
    }
}

async fn prepare_open_pr_execution(
    state: &Arc<AppState>,
    req: &GitOpenPrParams,
    resumed_checkpoint: Option<PendingPrCheckpoint>,
    gh_override: Option<std::path::PathBuf>,
) -> Result<(std::path::PathBuf, OpenPrOptions, ReadyPrExecution), RpcCallError> {
    let workspace_path = lookup_open_pr_workspace(state, req, resumed_checkpoint.is_some()).await?;

    if let Some(PendingPrCheckpoint::ReadyToCreate {
        branch,
        pushed_sha,
        base_branch,
        remote_url_sha256,
        pushed,
        create_attempted,
    }) = resumed_checkpoint
    {
        scan_pr_text_metadata_for_canaries(state, req, &[branch.as_str(), base_branch.as_str()])?;
        let opts = build_resumed_pr_opts(req, &branch, &pushed_sha, &base_branch);
        return Ok((
            workspace_path,
            opts,
            ReadyPrExecution {
                branch,
                pushed_sha,
                base_branch,
                remote_url_sha256,
                pushed,
                reconcile_existing: create_attempted,
            },
        ));
    }

    if let Some(PendingPrCheckpoint::PushPlanned {
        branch,
        pushed_sha,
        base_branch,
        remote_url_sha256,
    }) = resumed_checkpoint
    {
        let planned = PlannedPrPush {
            branch,
            pushed_sha,
            base_branch,
            remote_url_sha256,
        };
        return resume_planned_pr_push(state, req, workspace_path, planned, gh_override).await;
    }

    let (scanned_head_sha, scanned_branch, scanned_push_url) =
        match scan_open_pr_for_canaries(state, req, &workspace_path).await {
            Ok(scanned) => scanned,
            Err(err) => {
                mark_reservation_failed(state, &req.command_id, &err);
                return Err(err);
            }
        };
    if let Err(err) = revalidate_local_pr_workspace(
        state,
        &req.workspace_id,
        &workspace_path,
        &scanned_branch,
        &scanned_head_sha,
    )
    .await
    {
        mark_reservation_failed(state, &req.command_id, &err);
        return Err(err);
    }

    let opts = OpenPrOptions {
        title: req.title.clone(),
        body: req.body.clone(),
        base_branch: req.base_branch.clone(),
        draft: req.draft.unwrap_or(false),
        push_first: req.push_first.unwrap_or(true),
        pinned_sha: scanned_head_sha,
        pinned_branch: scanned_branch,
        pinned_push_url: scanned_push_url,
    };
    let prepared =
        execute_pr_preflight_and_push(state, &req.command_id, &workspace_path, &opts, gh_override)
            .await?;
    Ok((
        workspace_path,
        opts,
        ReadyPrExecution {
            branch: prepared.branch,
            pushed_sha: prepared.pushed_sha,
            base_branch: prepared.base_branch,
            remote_url_sha256: prepared.remote_url_sha256,
            pushed: prepared.pushed,
            reconcile_existing: false,
        },
    ))
}

async fn execute_resumed_planned_push(
    state: &Arc<AppState>,
    req: &GitOpenPrParams,
    workspace_path: &Path,
    planned: &PlannedPrPush,
    gh_override: Option<std::path::PathBuf>,
) -> Result<(), RpcCallError> {
    let scanned_push_url = scan_outgoing_push_for_canaries(
        state,
        workspace_path,
        "origin",
        &planned.pushed_sha,
        &planned.branch,
        req.thread_id.clone(),
        "candidate pull request blocked by canary guard",
    )
    .await?;
    if sha256_hex(scanned_push_url.as_bytes()) != planned.remote_url_sha256 {
        return Err(RpcCallError::new(
            RpcErrorCode::Forbidden,
            "unsafe repository git config: remote push URL changed after outgoing scan",
        ));
    }
    revalidate_local_pr_workspace(
        state,
        &req.workspace_id,
        workspace_path,
        &planned.branch,
        &planned.pushed_sha,
    )
    .await?;
    let opts_for_pre = OpenPrOptions {
        title: req.title.clone(),
        body: req.body.clone(),
        base_branch: Some(planned.base_branch.clone()),
        draft: req.draft.unwrap_or(false),
        push_first: true,
        pinned_sha: planned.pushed_sha.clone(),
        pinned_branch: planned.branch.clone(),
        pinned_push_url: Some(scanned_push_url.clone()),
    };
    let path_pre = workspace_path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        preflight_pull_request_with_gh(&path_pre, &opts_for_pre, gh_override.as_deref())
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git open_pr preflight failed"))?
    .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;

    state.record_git_open_pr_push_attempt();
    let path_push = workspace_path.to_path_buf();
    let sha_push = planned.pushed_sha.clone();
    let branch_push = planned.branch.clone();
    tokio::task::spawn_blocking(move || {
        push_commit_sha(
            &path_push,
            "origin",
            &sha_push,
            &branch_push,
            Some(&scanned_push_url),
        )
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git push task failed"))?
    .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;
    Ok(())
}

async fn resume_planned_pr_push(
    state: &Arc<AppState>,
    req: &GitOpenPrParams,
    workspace_path: std::path::PathBuf,
    planned: PlannedPrPush,
    gh_override: Option<std::path::PathBuf>,
) -> Result<(std::path::PathBuf, OpenPrOptions, ReadyPrExecution), RpcCallError> {
    scan_pr_text_metadata_for_canaries(
        state,
        req,
        &[planned.branch.as_str(), planned.base_branch.as_str()],
    )?;
    let path_for_check = workspace_path.clone();
    let branch_for_check = planned.branch.clone();
    let sha_for_check = planned.pushed_sha.clone();
    let digest_for_check = planned.remote_url_sha256.clone();
    let already_pushed = tokio::task::spawn_blocking(move || {
        remote_branch_matches_pinned_sha(
            &path_for_check,
            &branch_for_check,
            &sha_for_check,
            Some(&digest_for_check),
        )
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git ls-remote task failed"))?
    .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;

    if !already_pushed {
        execute_resumed_planned_push(state, req, &workspace_path, &planned, gh_override).await?;
    }

    let ready_cp = PendingPrCheckpoint::ReadyToCreate {
        branch: planned.branch.clone(),
        pushed_sha: planned.pushed_sha.clone(),
        base_branch: planned.base_branch.clone(),
        remote_url_sha256: planned.remote_url_sha256.clone(),
        pushed: true,
        create_attempted: false,
    };
    persist_reservation_intermediate(state, &req.command_id, &ready_cp)?;

    let opts = OpenPrOptions {
        title: req.title.clone(),
        body: req.body.clone(),
        base_branch: Some(planned.base_branch.clone()),
        draft: req.draft.unwrap_or(false),
        push_first: false,
        pinned_sha: planned.pushed_sha.clone(),
        pinned_branch: planned.branch.clone(),
        pinned_push_url: None,
    };
    Ok((
        workspace_path,
        opts,
        ReadyPrExecution {
            branch: planned.branch,
            pushed_sha: planned.pushed_sha,
            base_branch: planned.base_branch,
            remote_url_sha256: planned.remote_url_sha256,
            pushed: true,
            reconcile_existing: false,
        },
    ))
}

async fn revalidate_local_pr_workspace(
    state: &Arc<AppState>,
    workspace_id: &WorkspaceId,
    workspace_path: &Path,
    expected_branch: &str,
    expected_sha: &str,
) -> Result<(), RpcCallError> {
    let _ws_guard = state.workspace_provision_mu.lock().await;
    if state.is_workspace_reverting(workspace_id) {
        return Err(RpcCallError::new(
            RpcErrorCode::Conflict,
            "workspace revert in progress",
        ));
    }
    let path = workspace_path.to_path_buf();
    let exp_branch = expected_branch.to_owned();
    let exp_sha = expected_sha.to_owned();
    tokio::task::spawn_blocking(move || -> Result<(), WorktreeError> {
        let live_branch = current_branch(&path)?.ok_or(WorktreeError::BranchDrifted)?;
        if live_branch != exp_branch {
            return Err(WorktreeError::BranchDrifted);
        }
        let live_head = current_head(&path)?.ok_or(WorktreeError::BranchDrifted)?;
        if !live_head.eq_ignore_ascii_case(&exp_sha) {
            return Err(WorktreeError::BranchDrifted);
        }
        Ok(())
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "workspace validation failed"))?
    .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))
}

async fn execute_remote_pr_create(
    state: &Arc<AppState>,
    command_id: &CommandId,
    workspace_id: &WorkspaceId,
    workspace_path: &Path,
    opts: &OpenPrOptions,
    ready: &ReadyPrExecution,
    gh_override: Option<std::path::PathBuf>,
) -> Result<OpenPrResult, RpcCallError> {
    revalidate_local_pr_workspace(
        state,
        workspace_id,
        workspace_path,
        &ready.branch,
        &ready.pushed_sha,
    )
    .await?;

    if !ready.reconcile_existing {
        let attempting = PendingPrCheckpoint::ReadyToCreate {
            branch: ready.branch.clone(),
            pushed_sha: ready.pushed_sha.clone(),
            base_branch: ready.base_branch.clone(),
            remote_url_sha256: ready.remote_url_sha256.clone(),
            pushed: ready.pushed,
            create_attempted: true,
        };
        if let Err(inter_err) = persist_reservation_intermediate(state, command_id, &attempting) {
            if ready.pushed {
                return Err(RpcCallError::new(
                    RpcErrorCode::InternalError,
                    format!(
                        "branch '{}' ({}) was pushed to 'origin' but failed to update PR attempt checkpoint: {}",
                        ready.branch, ready.pushed_sha, inter_err.message
                    ),
                ));
            }
            mark_reservation_failed(state, command_id, &inter_err);
            return Err(inter_err);
        }
    }

    let path_for_create = workspace_path.to_path_buf();
    let opts_for_create = opts.clone();
    let base_for_create = ready.base_branch.clone();
    let digest_for_create = ready.remote_url_sha256.clone();
    let reconcile_existing = ready.reconcile_existing;
    tokio::task::spawn_blocking(move || {
        create_pull_request_on_remote_with_gh(
            &path_for_create,
            &opts_for_create,
            &base_for_create,
            Some(digest_for_create.as_str()),
            reconcile_existing,
            gh_override.as_deref(),
        )
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git open_pr task failed"))
    .and_then(|r| {
        r.map_err(|err| {
            if matches!(err, WorktreeError::PrAlreadyFinalizedOnRemote { .. }) {
                return RpcCallError::new(err.rpc_code(), err.to_string());
            }
            if ready.pushed {
                let wrapped = WorktreeError::PrCreationFailedAfterPush {
                    branch: ready.branch.clone(),
                    pushed_sha: ready.pushed_sha.clone(),
                    source: Box::new(err),
                };
                RpcCallError::new(
                    wrapped.rpc_code(),
                    format!(
                        "{wrapped}; retry with the same command_id to resume PR creation without re-pushing"
                    ),
                )
            } else {
                RpcCallError::new(err.rpc_code(), err.to_string())
            }
        })
    })
}

async fn execute_pr_preflight_and_push(
    state: &Arc<AppState>,
    command_id: &CommandId,
    workspace_path: &Path,
    opts: &OpenPrOptions,
    gh_override: Option<std::path::PathBuf>,
) -> Result<oap_worktree::PreparedPrPush, RpcCallError> {
    let path_for_pre = workspace_path.to_path_buf();
    let opts_for_pre = opts.clone();
    let pre_res = tokio::task::spawn_blocking(move || {
        preflight_pull_request_with_gh(&path_for_pre, &opts_for_pre, gh_override.as_deref())
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git open_pr preflight failed"))
    .and_then(|r| r.map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string())));

    let mut prepared = match pre_res {
        Ok(p) => p,
        Err(err) => {
            mark_reservation_failed(state, command_id, &err);
            return Err(err);
        }
    };

    // Persist push intent BEFORE invoking `git push` so a crash mid-push or right after push
    // leaves a durable `PushPlanned` checkpoint (never `abandoned_before_external_commit`).
    let initial_cp = if opts.push_first {
        PendingPrCheckpoint::PushPlanned {
            branch: prepared.branch.clone(),
            pushed_sha: prepared.pushed_sha.clone(),
            base_branch: prepared.base_branch.clone(),
            remote_url_sha256: prepared.remote_url_sha256.clone(),
        }
    } else {
        PendingPrCheckpoint::ReadyToCreate {
            branch: prepared.branch.clone(),
            pushed_sha: prepared.pushed_sha.clone(),
            base_branch: prepared.base_branch.clone(),
            remote_url_sha256: prepared.remote_url_sha256.clone(),
            pushed: false,
            create_attempted: false,
        }
    };
    let pre_persist_res = if state.take_git_open_pr_intermediate_failure() {
        Err(RpcCallError::new(
            RpcErrorCode::InternalError,
            "simulated git.open_pr intermediate persistence failure",
        ))
    } else {
        persist_reservation_intermediate(state, command_id, &initial_cp)
    };
    if let Err(inter_err) = pre_persist_res {
        // No remote push has occurred yet: fail cleanly without leaving an orphaned remote effect.
        mark_reservation_failed(state, command_id, &inter_err);
        return Err(inter_err);
    }

    if opts.push_first {
        let pinned_url = opts.pinned_push_url.clone().ok_or_else(|| {
            RpcCallError::new(RpcErrorCode::InvalidParams, "missing pinned push URL")
        })?;
        state.record_git_open_pr_push_attempt();
        let path_push = workspace_path.to_path_buf();
        let sha_push = prepared.pushed_sha.clone();
        let branch_push = prepared.branch.clone();
        let push_res = tokio::task::spawn_blocking(move || {
            push_commit_sha(
                &path_push,
                "origin",
                &sha_push,
                &branch_push,
                Some(&pinned_url),
            )
        })
        .await
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git open_pr push task failed"))
        .and_then(|r| r.map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string())));

        // Keep `PushPlanned` in_flight on push failure so retry checks `ls-remote` in case the push
        // landed before an ambiguous transport error.
        push_res?;
        prepared.pushed = true;

        let ready_cp = PendingPrCheckpoint::ReadyToCreate {
            branch: prepared.branch.clone(),
            pushed_sha: prepared.pushed_sha.clone(),
            base_branch: prepared.base_branch.clone(),
            remote_url_sha256: prepared.remote_url_sha256.clone(),
            pushed: true,
            create_attempted: false,
        };
        if let Err(inter_err) = persist_reservation_intermediate(state, command_id, &ready_cp) {
            // `PushPlanned` is already durably persisted in SQLite, so retrying the same
            // `command_id` will detect via `ls-remote` that `pushed_sha` landed without re-pushing.
            return Err(RpcCallError::new(
                RpcErrorCode::InternalError,
                format!(
                    "branch '{}' ({}) was pushed to 'origin' but failed to advance PR recovery checkpoint: {}; retry with the same command_id to resume without re-pushing",
                    prepared.branch, prepared.pushed_sha, inter_err.message
                ),
            ));
        }
    }

    Ok(prepared)
}

fn finalize_git_open_pr_with_recovery(
    state: &Arc<AppState>,
    command_id: &CommandId,
    workspace_id: WorkspaceId,
    thread_id: Option<ThreadId>,
    payload_sha256: String,
    pushed_sha: String,
    opened: &OpenPrResult,
) -> Result<Value, RpcCallError> {
    let finalize_res = if state.take_git_open_pr_finalize_failure() {
        Err(RpcCallError::new(
            RpcErrorCode::InternalError,
            "simulated git.open_pr final SQLite commit failure",
        ))
    } else {
        finalize_git_open_pr_receipt(
            state,
            command_id.clone(),
            workspace_id,
            thread_id,
            payload_sha256,
            opened.clone(),
        )
    };
    if let Err(fin_err) = finalize_res {
        let created = PendingPrCheckpoint::PrCreated {
            branch: opened.branch.clone(),
            pushed_sha,
            base_branch: opened.base_branch.clone(),
            pr_number: opened.pr_number,
            pr_url: opened.pr_url.clone(),
            draft: opened.draft,
        };
        if let Err(cp_err) = persist_reservation_intermediate(state, command_id, &created) {
            eprintln!(
                "oap-server git.open_pr finalization recovery required: command_id={} pr_number={} pr_url={} finalize_err={} checkpoint_err={}",
                command_id, opened.pr_number, opened.pr_url, fin_err.message, cp_err.message
            );
        }
        return Err(RpcCallError::new(
            RpcErrorCode::InternalError,
            format!(
                "pull request #{} ({}) was created on branch '{}' but failed to commit receipt: {}; retry with the same command_id to finalize without recreating the PR",
                opened.pr_number, opened.pr_url, opened.branch, fin_err.message
            ),
        ));
    }
    finalize_res
}

fn finalize_git_open_pr_receipt(
    state: &Arc<AppState>,
    command_id: CommandId,
    workspace_id: WorkspaceId,
    thread_id: Option<ThreadId>,
    payload_sha256: String,
    opened: OpenPrResult,
) -> Result<Value, RpcCallError> {
    let wire_res = GitOpenPrResult {
        workspace_id: workspace_id.clone(),
        branch: opened.branch.clone(),
        base_branch: opened.base_branch.clone(),
        pr_number: opened.pr_number,
        pr_url: opened.pr_url.clone(),
        draft: opened.draft,
    };
    let response_json = serde_json::to_string(&wire_res)
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "serialization failed"))?;

    let now_ms = AppState::now_ms();
    let event = DomainEvent::GitPrOpened {
        thread_id,
        workspace_id: workspace_id.clone(),
        pr_number: opened.pr_number,
        pr_url: opened.pr_url,
        branch: opened.branch,
        base_branch: opened.base_branch,
        opened_at_ms: now_ms,
    };
    let decision = Decision {
        command_id,
        method: RpcMethod::GitOpenPr.as_str(),
        events: vec![event],
        effects: Vec::new(),
        receipt: DecisionReceipt::GitPrQueued { workspace_id },
        replayed: false,
    };

    {
        let mut store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let outcome = store
            .commit_decision(CommitRequest {
                decision,
                payload_sha256,
                response_json,
                now_ms,
            })
            .map_err(CommandDispatchError::from)?;
        for ev in &outcome.committed_events {
            state.hub.broadcast_event(ev);
        }
    }

    to_value(&wire_res)
}

fn lookup_workspace_path(
    state: &Arc<AppState>,
    workspace_id: &WorkspaceId,
) -> Result<PathBuf, RpcCallError> {
    let store = state
        .store
        .lock()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
    let snap = store.load_domain_snapshot().map_err(|_| {
        RpcCallError::new(
            RpcErrorCode::InternalError,
            "failed to load domain snapshot",
        )
    })?;
    snap.workspaces
        .get(workspace_id)
        .map(|w| PathBuf::from(&w.path))
        .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "workspace not found"))
}

fn lookup_thread_workspace(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
) -> Result<Option<(WorkspaceId, PathBuf)>, RpcCallError> {
    let store = state
        .store
        .lock()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
    let snap = store.load_domain_snapshot().map_err(|_| {
        RpcCallError::new(
            RpcErrorCode::InternalError,
            "failed to load domain snapshot",
        )
    })?;
    Ok(snap.threads.get(thread_id).and_then(|t| {
        snap.workspaces
            .get(&t.workspace_id)
            .map(|w| (w.id.clone(), PathBuf::from(&w.path)))
    }))
}

fn validate_native_session_id(raw: &str, reject_whitespace: bool) -> Result<String, RpcCallError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "native_session_id must not be empty",
        ));
    }
    if trimmed.starts_with('-')
        || trimmed.len() > 256
        || trimmed.bytes().any(|b| {
            b == 0 || b.is_ascii_control() || (reject_whitespace && b.is_ascii_whitespace())
        })
    {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "native_session_id is not safe for CLI invocation",
        ));
    }
    Ok(trimmed.to_owned())
}

fn build_safe_thread_terminal_argv(
    state: &Arc<AppState>,
    expected_workspace_id: &WorkspaceId,
    workspace_path: &Path,
    thread_id: &ThreadId,
    resume_native_session: bool,
) -> Result<(&'static str, Vec<String>), RpcCallError> {
    let (harness, harness_id, native_session_id) = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let snap = store.load_domain_snapshot().map_err(|_| {
            RpcCallError::new(
                RpcErrorCode::InternalError,
                "failed to load domain snapshot",
            )
        })?;
        let thread = snap
            .threads
            .get(thread_id)
            .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "thread not found"))?;
        if &thread.workspace_id != expected_workspace_id {
            return Err(RpcCallError::new(
                RpcErrorCode::Forbidden,
                "attached thread does not belong to requested workspace",
            ));
        }
        (
            thread.harness,
            thread.harness_id.clone(),
            thread.native_session_id.clone(),
        )
    };

    let effective_id = harness_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(match harness {
            HarnessKind::Claude => Some("claude"),
            HarnessKind::Codex => Some("codex"),
            HarnessKind::Pi => Some("pi"),
            HarnessKind::Acp | HarnessKind::Mock | HarnessKind::Native => None,
        });

    let (program, resume_args): (&'static str, &[&str]) = match effective_id {
        Some("claude") => ("claude", &["--resume"]),
        Some("codex") => ("codex", &["resume"]),
        Some("pi") => ("pi", &["--session"]),
        Some("opencode") => ("opencode", &["-s"]),
        Some("agy") => ("agy", &["--resume"]),
        _ => {
            return Err(RpcCallError::new(
                RpcErrorCode::InvalidParams,
                "terminal attach is only supported for claude, codex, pi, opencode, and agy threads",
            ));
        }
    };

    let mut args = Vec::new();
    if resume_native_session
        && let Some(ref sid) = native_session_id
        && !sid.trim().is_empty()
    {
        let safe_sid = validate_native_session_id(sid, false).map_err(|_| {
            RpcCallError::new(
                RpcErrorCode::InvalidParams,
                "persisted native_session_id is not safe for CLI invocation",
            )
        })?;
        let session_arg = if effective_id == Some("pi") {
            if !oap_harness::is_valid_pi_session_id(&safe_sid) {
                return Err(RpcCallError::new(
                    RpcErrorCode::InvalidParams,
                    "pi native_session_id must be a valid session ID (alphanumeric, '-', '_', '.') and not a file path",
                ));
            }
            // Pass the exact workspace-local .jsonl path so Pi 1.12.0 takes its direct-path
            // branch instead of falling back to prefix matching or cross-workspace prompts.
            match oap_harness::resolve_exact_pi_workspace_session_path(workspace_path, &safe_sid) {
                oap_harness::PiSessionLookup::Found(exact_path) => {
                    exact_path.to_string_lossy().into_owned()
                }
                oap_harness::PiSessionLookup::NotFound => {
                    return Err(RpcCallError::new(
                        RpcErrorCode::NotFound,
                        "Pi session was not found in this workspace; cannot open terminal for a missing or cross-workspace Pi session",
                    ));
                }
                oap_harness::PiSessionLookup::IoError(msg) => {
                    return Err(RpcCallError::new(RpcErrorCode::InternalError, msg));
                }
            }
        } else {
            safe_sid
        };
        for flag in resume_args {
            args.push((*flag).to_owned());
        }
        args.push(session_arg);
    }
    Ok((program, args))
}

fn parse_stored_json(raw: &str) -> Result<Value, RpcCallError> {
    serde_json::from_str(raw).map_err(|_| {
        RpcCallError::new(
            RpcErrorCode::InternalError,
            "failed to decode stored RPC result",
        )
    })
}

fn new_project_id() -> Result<ProjectId, RpcCallError> {
    let raw = generate_prefixed_id("proj")
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "id generation failed"))?;
    ProjectId::new(raw)
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "invalid generated id"))
}

fn new_workspace_id() -> Result<WorkspaceId, RpcCallError> {
    let raw = generate_prefixed_id("ws")
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "id generation failed"))?;
    WorkspaceId::new(raw)
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "invalid generated id"))
}

fn new_thread_id() -> Result<ThreadId, RpcCallError> {
    let raw = generate_prefixed_id("thr")
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "id generation failed"))?;
    ThreadId::new(raw)
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "invalid generated id"))
}

fn new_turn_id() -> Result<TurnId, RpcCallError> {
    let raw = generate_prefixed_id("trn")
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "id generation failed"))?;
    TurnId::new(raw)
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "invalid generated id"))
}

// ---------------------------------------------------------------------------
// Phase 2 RPCs: thread.find, thread.read, guidance.inspect, git.restack,
// thread.import, thread.handoff_draft
// ---------------------------------------------------------------------------

/// Maximum inbound JSONL rollout byte size accepted by `thread.import` (`512 KiB`).
pub const MAX_SESSION_IMPORT_BYTES: usize = 512 * 1024;

/// Maximum number of hits returned by `thread.find`.
const MAX_SESSION_FIND_LIMIT: usize = 200;

/// Default number of hits returned by `thread.find` when `limit` is omitted.
const DEFAULT_SESSION_FIND_LIMIT: usize = 50;

/// Shared input for persisting a foreign JSONL session rollout via RPC or `oap import`.
#[derive(Debug, Clone)]
pub struct ImportSessionRequest<'a> {
    /// Durable idempotency key (`CommandId`).
    pub command_id: CommandId,
    /// Target workspace owning the imported thread record.
    pub workspace_id: WorkspaceId,
    /// Optional explicit rollout format; auto-detected when `None`.
    pub format: Option<ForeignSessionFormat>,
    /// Raw UTF-8 LF-delimited JSONL rollout bytes.
    pub raw_bytes: &'a [u8],
    /// Maximum allowed input size in bytes.
    pub max_bytes: usize,
    /// Optional scrubbed title override.
    pub title_override: Option<&'a str>,
    /// Payload SHA-256 hex digest recorded in `command_receipts`.
    pub payload_sha256: String,
    /// Current wall-clock timestamp in Unix milliseconds.
    pub now_ms: u64,
}

/// Result returned by [`import_session_into_store`].
#[derive(Debug, Clone)]
pub struct ImportSessionOutcome {
    /// Serialized wire result (`ThreadImportResult`).
    pub result: ThreadImportResult,
    /// Newly committed domain events to broadcast (empty on idempotent/dedup hit).
    pub committed_events: Vec<oap_domain::EventEnvelope>,
}

/// Walks upward from `target` to locate the enclosing Git repository root (supporting both
/// `.git` directories and worktree `.git` files).
pub fn find_repo_root(target: &Path) -> PathBuf {
    let mut cursor = if target.is_file() {
        target.parent().unwrap_or(target)
    } else {
        target
    };
    loop {
        if cursor.join(".git").exists() {
            return cursor.to_path_buf();
        }
        match cursor.parent() {
            Some(parent) => cursor = parent,
            None => return target.to_path_buf(),
        }
    }
}

fn has_git_root(target: &Path) -> Option<PathBuf> {
    let mut cursor = if target.is_file() {
        target.parent().unwrap_or(target)
    } else {
        target
    };
    loop {
        if cursor.join(".git").exists() {
            return Some(cursor.to_path_buf());
        }
        cursor = cursor.parent()?;
    }
}

fn wire_format_to_harness(fmt: ForeignSessionFormatWire) -> ForeignSessionFormat {
    match fmt {
        ForeignSessionFormatWire::Claude => ForeignSessionFormat::Claude,
        ForeignSessionFormatWire::Codex => ForeignSessionFormat::Codex,
        ForeignSessionFormatWire::Pi => ForeignSessionFormat::Pi,
    }
}

fn harness_format_to_wire(fmt: ForeignSessionFormat) -> ForeignSessionFormatWire {
    match fmt {
        ForeignSessionFormat::Claude => ForeignSessionFormatWire::Claude,
        ForeignSessionFormat::Codex => ForeignSessionFormatWire::Codex,
        ForeignSessionFormat::Pi => ForeignSessionFormatWire::Pi,
    }
}

fn scrub_string(
    raw: &str,
    backstop: &SecretBackstop,
    canary: Option<&str>,
) -> Result<String, RpcCallError> {
    match backstop.scan(raw, canary) {
        ScanOutcome::Clean => Ok(raw.to_owned()),
        ScanOutcome::Redacted { scrubbed, .. } => Ok(scrubbed),
        ScanOutcome::CanaryBlocked { .. } => Err(RpcCallError::new(
            RpcErrorCode::Forbidden,
            "response blocked by canary guard",
        )),
    }
}

fn scrub_json_tree(
    value: &mut Value,
    backstop: &SecretBackstop,
    canary: Option<&str>,
) -> Result<(), RpcCallError> {
    match value {
        Value::String(s) => {
            *s = scrub_string(s, backstop, canary)?;
        }
        Value::Array(items) => {
            for item in items {
                scrub_json_tree(item, backstop, canary)?;
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                scrub_json_tree(val, backstop, canary)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

fn scrub_records_split_deltas(
    records: &mut [ThreadRecordItem],
    backstop: &SecretBackstop,
    canary: Option<&str>,
) -> Result<(), RpcCallError> {
    let mut grouped: HashMap<(TurnId, String, TurnDeltaChannel), Vec<usize>> = HashMap::new();
    for (idx, rec) in records.iter().enumerate() {
        if let DomainEvent::TurnDelta {
            turn_id,
            item_id,
            channel,
            ..
        } = &rec.event
        {
            grouped
                .entry((turn_id.clone(), item_id.clone(), *channel))
                .or_default()
                .push(idx);
        }
    }
    for indices in grouped.into_values() {
        if indices.len() <= 1 {
            continue;
        }
        let mut combined = String::new();
        for &idx in &indices {
            if let DomainEvent::TurnDelta { delta, .. } = &records[idx].event {
                combined.push_str(delta);
            }
        }
        match backstop.scan(&combined, canary) {
            ScanOutcome::Clean => {}
            ScanOutcome::CanaryBlocked { .. } => {
                return Err(RpcCallError::new(
                    RpcErrorCode::Forbidden,
                    "thread content blocked by canary guard",
                ));
            }
            ScanOutcome::Redacted { scrubbed, .. } => {
                for (pos, &idx) in indices.iter().enumerate() {
                    if let DomainEvent::TurnDelta { delta, .. } = &mut records[idx].event {
                        if pos == 0 {
                            delta.clone_from(&scrubbed);
                        } else {
                            delta.clear();
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn scrub_or_block(
    state: &Arc<AppState>,
    thread_id: Option<&ThreadId>,
    raw: &str,
    canary: Option<&str>,
    block_message: &'static str,
) -> Result<String, RpcCallError> {
    match scrub_string(raw, &state.secret_backstop, canary) {
        Ok(v) => Ok(v),
        Err(err) if err.code == RpcErrorCode::Forbidden => Err(emit_canary_blocked_rpc_error(
            state,
            thread_id.cloned(),
            block_message,
        )),
        Err(err) => Err(err),
    }
}

const DEFAULT_SESSION_FIND_SNIPPET_TOKENS: usize = 18;
const MAX_IMPORT_TITLE_CHARS: usize = 80;

fn has_literal_query_terms(query: &str) -> bool {
    let mut words = query.split_whitespace();
    while let Some(word) = words.next() {
        if word == "--file" {
            let _ = words.next();
            continue;
        }
        if let Some((name, _)) = word.split_once(':')
            && matches!(
                name,
                "project" | "repo" | "commit" | "pr" | "after" | "file"
            )
        {
            continue;
        }
        if word.chars().any(char::is_alphanumeric) {
            return true;
        }
    }
    false
}

/// Builds a bounded, FTS5-highlighted snippet from ALREADY canary-checked and secret-scrubbed text.
///
/// Callers must canary-check and redact the full `title` and `body` before calling this function
/// so truncation and `[` `]` highlighting can never break secret or canary patterns.
pub fn build_scrubbed_snippet(
    scrubbed_title: &str,
    scrubbed_body: &str,
    query: &str,
    matched_paths: &[String],
    max_tokens: usize,
) -> String {
    if max_tokens == 0 {
        return String::new();
    }
    if let Ok(Some(snippet)) =
        oap_store::fts5_snippet_for_scrubbed_text(scrubbed_title, scrubbed_body, query, max_tokens)
    {
        return snippet;
    }
    if !has_literal_query_terms(query) {
        return matched_paths
            .first()
            .cloned()
            .unwrap_or_else(|| scrubbed_title.to_owned());
    }
    // Search term matched something that redaction replaced (e.g. `[REDACTED]`): show a bounded
    // prefix of the already-scrubbed text without leaking or fabricating a highlight.
    let source = if scrubbed_body.trim().is_empty() {
        scrubbed_title
    } else {
        scrubbed_body
    };
    let tokens: Vec<&str> = source.split_whitespace().collect();
    if tokens.is_empty() {
        return String::new();
    }
    let end = tokens.len().min(max_tokens);
    let mut out = tokens[..end].join(" ");
    if end < tokens.len() {
        out.push_str("...");
    }
    out
}

fn handle_session_find(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let req: ThreadFindParams = if params.is_null() {
        ThreadFindParams::default()
    } else {
        parse_params(params)?
    };
    let limit = req.limit.map_or(DEFAULT_SESSION_FIND_LIMIT, |n| {
        usize::try_from(n)
            .unwrap_or(MAX_SESSION_FIND_LIMIT)
            .min(MAX_SESSION_FIND_LIMIT)
    });
    let query = FindSessionQuery {
        query: req.query,
        project: req.project,
        repo: req.repo,
        commit: req.commit,
        pr: req.pr,
        after_ms: req.after_ms,
        file: req.file,
        limit: Some(limit),
    };

    let raw_hits = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let found = store.find_session(&query).map_err(|err| match err {
            StoreError::InvalidSessionQuery(msg) => {
                RpcCallError::new(RpcErrorCode::InvalidParams, msg)
            }
            other => RpcCallError::new(RpcErrorCode::InternalError, other.to_string()),
        })?;
        let mut with_text = Vec::with_capacity(found.len());
        for hit in found {
            let (full_title, full_body) = store
                .load_thread_search_text(&hit.thread_id)
                .map_err(|err| RpcCallError::new(RpcErrorCode::InternalError, err.to_string()))?;
            with_text.push((hit, full_title, full_body));
        }
        with_text
    };

    let block_msg = "thread search result blocked by canary guard";
    let mut hits = Vec::with_capacity(raw_hits.len());
    for (hit, full_title, full_body) in raw_hits {
        let canary = state.thread_canary(&hit.thread_id);
        let tid = Some(&hit.thread_id);
        // Check canaries and scrub Secrets on the FULL un-truncated title/body BEFORE building
        // any token window or `[match]` highlight markers.
        let title = scrub_or_block(state, tid, &full_title, canary.as_deref(), block_msg)?;
        let body = scrub_or_block(state, tid, &full_body, canary.as_deref(), block_msg)?;
        let mut matched_paths = Vec::with_capacity(hit.matched_paths.len());
        for p in hit.matched_paths {
            matched_paths.push(scrub_or_block(
                state,
                tid,
                &p,
                canary.as_deref(),
                block_msg,
            )?);
        }
        let snippet = build_scrubbed_snippet(
            &title,
            &body,
            &query.query,
            &matched_paths,
            DEFAULT_SESSION_FIND_SNIPPET_TOKENS,
        );
        hits.push(ThreadSearchHitItem {
            thread_id: hit.thread_id,
            project_id: hit.project_id,
            title,
            snippet,
            rank: hit.rank,
            matched_paths,
            latest_at_ms: hit.latest_at_ms,
        });
    }

    to_value(&ThreadFindResult { hits })
}

fn turn_lifecycle_to_str(status: oap_domain::TurnLifecycleStatus) -> String {
    serde_json::to_value(status)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned())
}

fn map_session_turns(turns: Vec<oap_domain::Turn>) -> Vec<ThreadTurnItem> {
    turns
        .into_iter()
        .map(|t| ThreadTurnItem {
            id: t.id,
            thread_id: t.thread_id,
            prompt: t.prompt,
            delivery_mode: t.delivery_mode,
            interaction_mode: t.interaction_mode,
            harness: t.harness,
            model: t.model,
            status: turn_lifecycle_to_str(t.status),
            quiet: t.quiet,
            summary: t.summary,
            error_code: t.error_code,
            started_at_ms: t.started_at_ms,
            completed_at_ms: t.completed_at_ms,
            duration_ms: t.duration_ms,
            start_ref: t.start_ref,
            checkpoint_git_ref: t.checkpoint_git_ref,
            checkpoint_diff_sha256: t.checkpoint_diff_sha256,
            checkpoint_error: t.checkpoint_error,
        })
        .collect()
}

fn handle_session_read(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let req: ThreadReadParams = parse_params(params)?;
    let canary = state.thread_canary(&req.thread_id);
    let view = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        store
            .read_session(&ReadSessionRequest {
                thread_id: req.thread_id.clone(),
                branch_id: req.branch_id,
            })
            .map_err(|err| match err {
                StoreError::SessionNotFound => {
                    RpcCallError::new(RpcErrorCode::NotFound, "thread not found")
                }
                other => RpcCallError::new(RpcErrorCode::InternalError, other.to_string()),
            })?
    };

    let turns = map_session_turns(view.turns);
    let mut records: Vec<ThreadRecordItem> = view
        .records
        .into_iter()
        .map(|r| ThreadRecordItem {
            seq: r.seq,
            event: r.event,
            superseded_by_edit_id: r.superseded_by_edit_id,
        })
        .collect();

    if let Err(err) =
        scrub_records_split_deltas(&mut records, &state.secret_backstop, canary.as_deref())
    {
        if err.code == RpcErrorCode::Forbidden {
            return Err(emit_canary_blocked_rpc_error(
                state,
                Some(req.thread_id),
                "thread read blocked by canary guard",
            ));
        }
        return Err(err);
    }

    let context_edits = view
        .context_edits
        .into_iter()
        .map(|e| ThreadContextEditItem {
            edit_id: e.edit_id,
            thread_id: e.thread_id,
            branch_id: e.branch_id,
            target_item_id: e.target_item_id,
            op: e.op,
            replacement_text: e.replacement_text,
            created_at_ms: e.created_at_ms,
        })
        .collect();

    let mut payload = to_value(&ThreadReadResult {
        thread_id: req.thread_id.clone(),
        turns,
        records,
        context_edits,
    })?;

    if let Err(err) = scrub_json_tree(&mut payload, &state.secret_backstop, canary.as_deref()) {
        if err.code == RpcErrorCode::Forbidden {
            return Err(emit_canary_blocked_rpc_error(
                state,
                Some(req.thread_id),
                "thread read blocked by canary guard",
            ));
        }
        return Err(err);
    }
    Ok(payload)
}

fn load_guidance_roots(
    state: &Arc<AppState>,
    workspace_id: Option<&WorkspaceId>,
) -> Result<(Option<PathBuf>, Vec<PathBuf>), RpcCallError> {
    let store = state
        .store
        .lock()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
    let snap = store.load_domain_snapshot().map_err(|_| {
        RpcCallError::new(
            RpcErrorCode::InternalError,
            "failed to load domain snapshot",
        )
    })?;
    let ws_path = match workspace_id {
        Some(wid) => Some(
            snap.workspaces
                .get(wid)
                .map(|w| PathBuf::from(&w.path))
                .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "workspace not found"))?,
        ),
        None => None,
    };
    let mut roots = Vec::with_capacity(snap.workspaces.len() + snap.projects.len());
    for w in snap.workspaces.values() {
        roots.push(PathBuf::from(&w.path));
    }
    for p in snap.projects.values() {
        roots.push(PathBuf::from(&p.root_path));
    }
    Ok((ws_path, roots))
}

fn resolve_guidance_target(
    state: &Arc<AppState>,
    req: &GuidanceInspectParams,
) -> Result<(PathBuf, PathBuf), RpcCallError> {
    if req.workspace_id.is_none() && req.path.is_none() {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "either workspace_id or path is required",
        ));
    }
    let (registered_ws_path, registered_roots) =
        load_guidance_roots(state, req.workspace_id.as_ref())?;

    if let Some(ref raw_path) = req.path
        && (raw_path.trim().is_empty() || raw_path.contains('\0'))
    {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "invalid guidance inspection path",
        ));
    }

    let raw_target = match (registered_ws_path.as_ref(), req.path.as_deref()) {
        (Some(ws), Some(p)) => {
            let candidate = Path::new(p);
            if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                if candidate
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
                {
                    return Err(RpcCallError::new(
                        RpcErrorCode::Forbidden,
                        "inspection path escapes registered workspace",
                    ));
                }
                ws.join(candidate)
            }
        }
        (Some(ws), None) => ws.clone(),
        (None, Some(p)) => PathBuf::from(p),
        (None, None) => {
            return Err(RpcCallError::new(
                RpcErrorCode::InvalidParams,
                "either workspace_id or path is required",
            ));
        }
    };

    let canonical_target = raw_target
        .canonicalize()
        .map_err(|_| RpcCallError::new(RpcErrorCode::NotFound, "inspection path not found"))?;
    if !canonical_target.is_dir() {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "inspection path must be a directory",
        ));
    }

    if let Some(ref ws_path) = registered_ws_path {
        let canonical_ws = ws_path.canonicalize().unwrap_or_else(|_| ws_path.clone());
        if !canonical_target.starts_with(&canonical_ws) {
            return Err(RpcCallError::new(
                RpcErrorCode::Forbidden,
                "inspection path escapes registered workspace",
            ));
        }
        let repo_root = find_repo_root(&canonical_target);
        let safe_root =
            if repo_root.starts_with(&canonical_ws) || has_git_root(&canonical_target).is_some() {
                repo_root
            } else {
                canonical_ws
            };
        return Ok((safe_root, canonical_target));
    }

    let inside_registered = registered_roots.iter().any(|root| {
        let canon = root.canonicalize().unwrap_or_else(|_| root.clone());
        canonical_target.starts_with(&canon)
    });
    if let Some(git_root) = has_git_root(&canonical_target) {
        return Ok((git_root, canonical_target));
    }
    if inside_registered {
        return Ok((canonical_target.clone(), canonical_target));
    }
    Err(RpcCallError::new(
        RpcErrorCode::InvalidParams,
        "path is not inside a registered workspace or git repository",
    ))
}

async fn handle_guidance_inspect(
    state: &Arc<AppState>,
    params: Value,
) -> Result<Value, RpcCallError> {
    let req: GuidanceInspectParams = parse_params(params)?;
    let (repo_root, target_path) = resolve_guidance_target(state, &req)?;
    let root_for_task = repo_root.clone();
    let target_for_task = target_path.clone();
    let paths = state.config.paths.clone().unwrap_or_else(OapPaths::resolve);

    let mut inspection = tokio::task::spawn_blocking(move || -> Result<Value, RpcCallError> {
        let (discovery_cfg, skill_cfg) =
            build_workspace_guidance_configs(&paths, &root_for_task, &target_for_task);
        let bundle = GuidanceBundle::discover(&discovery_cfg).map_err(|err| {
            RpcCallError::new(
                RpcErrorCode::InternalError,
                format!("failed to discover guidance: {err}"),
            )
        })?;
        let tracker = GuidanceSessionTracker::new(bundle);
        let skills = SkillIndex::discover(&skill_cfg).map_err(|err| {
            RpcCallError::new(
                RpcErrorCode::InternalError,
                format!("failed to discover skills: {err}"),
            )
        })?;
        let mcp_policy = check_repo_mcp_json_policy(&root_for_task);
        let report = build_inspection(&tracker, Some(&skills), Some(mcp_policy));
        serde_json::to_value(report).map_err(|_| {
            RpcCallError::new(
                RpcErrorCode::InternalError,
                "failed to encode guidance inspection",
            )
        })
    })
    .await
    .map_err(|_| {
        RpcCallError::new(RpcErrorCode::InternalError, "guidance inspect task failed")
    })??;

    let canaries = state.all_active_canaries();
    let encoded = serde_json::to_vec(&inspection).map_err(|_| {
        RpcCallError::new(
            RpcErrorCode::InternalError,
            "failed to encode guidance inspection",
        )
    })?;
    if state
        .secret_backstop
        .scan_bytes_for_canary(&encoded, &canaries)
        .is_some()
    {
        return Err(RpcCallError::new(
            RpcErrorCode::Forbidden,
            "guidance inspection blocked by canary guard",
        ));
    }
    scrub_json_tree(&mut inspection, &state.secret_backstop, None)?;

    to_value(&GuidanceInspectResult {
        repo_root: repo_root.to_string_lossy().into_owned(),
        target_path: target_path.to_string_lossy().into_owned(),
        inspection,
    })
}

fn scan_restack_request_for_canaries(
    state: &Arc<AppState>,
    req: &GitRestackParams,
) -> Result<(), RpcCallError> {
    let canaries = state.all_active_canaries();
    let mut hit = state
        .secret_backstop
        .scan_bytes_for_canary(req.base_ref.as_bytes(), &canaries)
        .is_some();
    if let Some(ref exp) = req.expected_head {
        hit |= state
            .secret_backstop
            .scan_bytes_for_canary(exp.as_bytes(), &canaries)
            .is_some();
    }
    if let Some(ref exp_branch) = req.expected_branch {
        hit |= state
            .secret_backstop
            .scan_bytes_for_canary(exp_branch.as_bytes(), &canaries)
            .is_some();
    }
    for group in &req.groups {
        hit |= state
            .secret_backstop
            .scan_bytes_for_canary(group.message.as_bytes(), &canaries)
            .is_some();
        for sha in &group.commits {
            hit |= state
                .secret_backstop
                .scan_bytes_for_canary(sha.as_bytes(), &canaries)
                .is_some();
        }
    }
    if hit {
        return Err(emit_canary_blocked_rpc_error(
            state,
            req.thread_id.clone(),
            "restack request blocked by canary guard",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingRestack {
    workspace_id: WorkspaceId,
    base_sha: String,
    original_head: String,
    new_head: String,
    tree_sha: String,
    new_commits: Vec<String>,
    expected_branch: Option<String>,
}

impl PendingRestack {
    fn to_wire_result(&self) -> GitRestackResult {
        GitRestackResult {
            workspace_id: self.workspace_id.clone(),
            base_sha: self.base_sha.clone(),
            original_head: self.original_head.clone(),
            new_head: self.new_head.clone(),
            tree_sha: self.tree_sha.clone(),
            new_commits: self.new_commits.clone(),
        }
    }
}

pub(crate) fn recover_restacks(
    store: &mut oap_store::SqliteEventStore,
    reconciliation: &mut oap_store::StartupReconciliation,
) -> Result<(), StoreError> {
    let pending = &mut reconciliation.recoverable_in_flight_commands;
    for receipt in pending.iter_mut() {
        if receipt.method != RpcMethod::GitRestack.as_str() {
            continue;
        }
        let Some(raw) = receipt.intermediate_json.as_deref() else {
            continue;
        };
        let Ok(plan) = serde_json::from_str::<PendingRestack>(raw) else {
            let err = RpcCallError::new(
                RpcErrorCode::Conflict,
                "restack recovery record is corrupted",
            );
            let err_json = err.to_json_string();
            store.fail_reservation(&receipt.command_id, &err_json, AppState::now_ms())?;
            receipt.status = CommandReceiptStatus::Failed;
            receipt.error_json = Some(err_json);
            reconciliation
                .failed_abandoned_commands
                .push(receipt.clone());
            continue;
        };
        let snapshot = store.load_domain_snapshot()?;
        let head_state = snapshot
            .workspaces
            .get(&plan.workspace_id)
            .map(|ws| current_head(Path::new(&ws.path)));
        match head_state {
            Some(Ok(Some(head))) if head == plan.new_head => {
                let response_json = serde_json::to_string(&plan.to_wire_result())
                    .unwrap_or_else(|_| "{}".to_owned());
                store.complete_reservation(
                    &receipt.command_id,
                    &response_json,
                    AppState::now_ms(),
                )?;
                receipt.status = CommandReceiptStatus::Completed;
                receipt.response_json = Some(response_json);
            }
            Some(Ok(Some(head))) if head == plan.original_head => {
                // Leave `in_flight` so exact caller retry runs CAS apply + completion.
            }
            other => {
                let reason = match other {
                    None => "workspace no longer exists".to_owned(),
                    Some(Ok(Some(_))) => "HEAD drifted away from recorded restack refs".to_owned(),
                    Some(Ok(None)) => "HEAD is unborn".to_owned(),
                    Some(Err(err)) => format!("unable to inspect HEAD: {err}"),
                };
                let err = RpcCallError::new(
                    RpcErrorCode::Conflict,
                    format!("restack recovery conflict ({reason})"),
                );
                let err_json = err.to_json_string();
                store.fail_reservation(&receipt.command_id, &err_json, AppState::now_ms())?;
                receipt.status = CommandReceiptStatus::Failed;
                receipt.error_json = Some(err_json);
                reconciliation
                    .failed_abandoned_commands
                    .push(receipt.clone());
            }
        }
    }
    pending.retain(|receipt| receipt.status == CommandReceiptStatus::InFlight);
    Ok(())
}

async fn handle_git_restack(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::GitRestack.as_str(), &params);
    let req: GitRestackParams = parse_params(params)?;

    let resumed = match reserve_durable_command(
        state,
        &req.command_id,
        RpcMethod::GitRestack,
        &payload_sha256,
    )? {
        CommandReservationOutcome::AlreadyCompleted { response_json } => {
            return parse_stored_json(&response_json);
        }
        CommandReservationOutcome::AlreadyFailed { error_json } => {
            return Err(RpcCallError::from_stored_error(error_json));
        }
        CommandReservationOutcome::AlreadyInFlight { intermediate_json } => {
            if let Some(raw) = intermediate_json
                && let Ok(pending) = serde_json::from_str::<PendingRestack>(&raw)
            {
                Some(pending)
            } else {
                return Err(RpcCallError::new(
                    RpcErrorCode::Conflict,
                    "git.restack command_id is already in flight",
                ));
            }
        }
        CommandReservationOutcome::Reserved => None,
    };

    let res = match resumed {
        Some(_pending) => resume_reserved_git_restack(state, &req, &payload_sha256).await,
        None => execute_reserved_git_restack(state, &req, &payload_sha256).await,
    };
    match res {
        Ok(value) => Ok(value),
        Err((err, mark_failed)) => {
            if mark_failed {
                mark_reservation_failed(state, &req.command_id, &err);
            }
            Err(err)
        }
    }
}

fn complete_restack_reservation(
    state: &Arc<AppState>,
    command_id: &CommandId,
    payload_sha256: &str,
    wire_res: &GitRestackResult,
) -> Result<Value, RpcCallError> {
    let response_json = serde_json::to_string(wire_res)
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "serialization failed"))?;
    let mut store = state
        .store
        .lock()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
    match store.complete_reservation(command_id, &response_json, AppState::now_ms()) {
        Ok(()) => {
            drop(store);
            to_value(wire_res)
        }
        Err(StoreError::ReservationNotFound) => {
            let outcome = store
                .reserve_command(
                    command_id,
                    RpcMethod::GitRestack.as_str(),
                    payload_sha256,
                    AppState::now_ms(),
                )
                .map_err(|err| RpcCallError::new(RpcErrorCode::InternalError, err.to_string()))?;
            match outcome {
                CommandReservationOutcome::AlreadyCompleted { response_json } => {
                    drop(store);
                    parse_stored_json(&response_json)
                }
                CommandReservationOutcome::AlreadyFailed { error_json } => {
                    drop(store);
                    Err(RpcCallError::from_stored_error(error_json))
                }
                CommandReservationOutcome::Reserved => {
                    let err = RpcCallError::new(
                        RpcErrorCode::InternalError,
                        format!(
                            "git restack moved HEAD to {} but reservation was missing",
                            wire_res.new_head
                        ),
                    );
                    let _ = store.fail_reservation(
                        command_id,
                        &err.to_json_string(),
                        AppState::now_ms(),
                    );
                    Err(err)
                }
                CommandReservationOutcome::AlreadyInFlight { .. } => Err(RpcCallError::new(
                    RpcErrorCode::InternalError,
                    format!(
                        "git restack moved HEAD to {} but reservation state could not be finalized",
                        wire_res.new_head
                    ),
                )),
            }
        }
        Err(err) => Err(RpcCallError::new(
            RpcErrorCode::InternalError,
            format!(
                "git restack moved HEAD to {} but failed to persist command receipt: {err}",
                wire_res.new_head
            ),
        )),
    }
}

async fn resume_reserved_git_restack(
    state: &Arc<AppState>,
    req: &GitRestackParams,
    payload_sha256: &str,
) -> Result<Value, (RpcCallError, bool)> {
    // Do not destroy a recoverable restack receipt during a transient workspace revert.
    if state.is_workspace_reverting(&req.workspace_id) {
        return Err((
            RpcCallError::new(RpcErrorCode::Conflict, "workspace revert in progress"),
            false,
        ));
    }
    let _guard = state.workspace_provision_mu.lock().await;
    if state.is_workspace_reverting(&req.workspace_id) {
        return Err((
            RpcCallError::new(RpcErrorCode::Conflict, "workspace revert in progress"),
            false,
        ));
    }

    let fail_locked = |err: RpcCallError| {
        mark_reservation_failed(state, &req.command_id, &err);
        (err, false)
    };

    // Re-read the receipt under `workspace_provision_mu` so concurrent identical retries cannot
    // apply a cached `PendingRestack` after an earlier attempt already transitioned it to `Failed`
    // or `Completed`.
    let pending = match reserve_durable_command(
        state,
        &req.command_id,
        RpcMethod::GitRestack,
        payload_sha256,
    )
    .map_err(|e| (e, false))?
    {
        CommandReservationOutcome::AlreadyCompleted { response_json } => {
            return parse_stored_json(&response_json).map_err(|e| (e, false));
        }
        CommandReservationOutcome::AlreadyFailed { error_json } => {
            return Err((RpcCallError::from_stored_error(error_json), false));
        }
        CommandReservationOutcome::AlreadyInFlight {
            intermediate_json: Some(raw),
        } => serde_json::from_str::<PendingRestack>(&raw).map_err(|_| {
            fail_locked(RpcCallError::new(
                RpcErrorCode::Conflict,
                "git.restack recovery record is corrupted",
            ))
        })?,
        _ => {
            return Err((
                RpcCallError::new(
                    RpcErrorCode::Conflict,
                    "git.restack reservation state changed",
                ),
                false,
            ));
        }
    };

    let workspace_path = lookup_workspace_path(state, &req.workspace_id).map_err(fail_locked)?;
    let pending_for_task = pending.clone();
    let path_for_task = workspace_path;
    tokio::task::spawn_blocking(move || -> Result<(), RpcCallError> {
        let head = current_head(&path_for_task)
            .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;
        match head {
            Some(ref sha) if sha == &pending_for_task.new_head => Ok(()),
            Some(ref sha) if sha == &pending_for_task.original_head => apply_restack_recovery_cas(
                &path_for_task,
                pending_for_task.expected_branch.as_deref(),
                &pending_for_task.original_head,
                &pending_for_task.new_head,
                &pending_for_task.tree_sha,
            )
            .map_err(|err| RpcCallError::new(RpcErrorCode::Conflict, err.to_string())),
            _ => Err(RpcCallError::new(
                RpcErrorCode::Conflict,
                "HEAD drifted away from recorded restack refs",
            )),
        }
    })
    .await
    .map_err(|_| {
        fail_locked(RpcCallError::new(
            RpcErrorCode::InternalError,
            "git restack recovery failed",
        ))
    })?
    .map_err(fail_locked)?;

    let wire_res = pending.to_wire_result();
    // Never mark failed after HEAD is confirmed at `new_head`.
    complete_restack_reservation(state, &req.command_id, payload_sha256, &wire_res)
        .map_err(|e| (e, false))
}

fn persist_pending_restack(
    state: &Arc<AppState>,
    command_id: &CommandId,
    workspace_id: &WorkspaceId,
    prepared: &oap_worktree::PreparedRestack,
) -> Result<(), (RpcCallError, bool)> {
    let pending = PendingRestack {
        workspace_id: workspace_id.clone(),
        base_sha: prepared.base_sha.clone(),
        original_head: prepared.original_head.clone(),
        new_head: prepared.new_head.clone(),
        tree_sha: prepared.tree_sha.clone(),
        new_commits: prepared.new_commits.clone(),
        expected_branch: prepared.before_branch.clone(),
    };
    let pending_json = serde_json::to_string(&pending).map_err(|_| {
        (
            RpcCallError::new(RpcErrorCode::InternalError, "serialization failed"),
            true,
        )
    })?;
    let mut store = state.store.lock().map_err(|_| {
        (
            RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"),
            true,
        )
    })?;
    store
        .update_reservation_intermediate(command_id, &pending_json, AppState::now_ms())
        .map_err(|err| {
            (
                RpcCallError::new(
                    RpcErrorCode::InternalError,
                    format!("failed to persist restack recovery record: {err}"),
                ),
                true,
            )
        })
}

fn prepare_restack_with_trailer_policy(
    workspace_path: &Path,
    opts: &RestackOptions,
    trailer_enabled: bool,
) -> Result<PreparedRestack, RpcCallError> {
    let plan = validate_restack_plan(workspace_path, opts)
        .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;
    if !trailer_enabled {
        for (idx, group) in opts.groups.iter().enumerate() {
            if group.preserve_original_message {
                continue;
            }
            if oap_store::validate_commit_message_trailer(&group.message, false).is_err() {
                let source_messages = plan
                    .read_group_source_messages(idx)
                    .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;
                oap_store::validate_commit_message_trailer_with_existing(
                    &group.message,
                    false,
                    &source_messages,
                )
                .map_err(|err| RpcCallError::new(RpcErrorCode::InvalidParams, err.to_string()))?;
            }
        }
    }
    prepare_validated_restack_plan(plan)
        .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))
}

async fn execute_reserved_git_restack(
    state: &Arc<AppState>,
    req: &GitRestackParams,
    payload_sha256: &str,
) -> Result<Value, (RpcCallError, bool)> {
    // Check revert status BEFORE acquiring `workspace_provision_mu` so concurrent restack calls
    // return `Conflict` immediately instead of blocking behind `thread.revert`.
    if state.is_workspace_reverting(&req.workspace_id) {
        return Err((
            RpcCallError::new(RpcErrorCode::Conflict, "workspace revert in progress"),
            true,
        ));
    }

    scan_restack_request_for_canaries(state, req).map_err(|e| (e, true))?;

    let workspace_path = lookup_workspace_path(state, &req.workspace_id).map_err(|e| (e, true))?;

    let _guard = state.workspace_provision_mu.lock().await;
    let fail_locked = |err: RpcCallError| {
        mark_reservation_failed(state, &req.command_id, &err);
        (err, false)
    };
    if state.is_workspace_reverting(&req.workspace_id) {
        return Err(fail_locked(RpcCallError::new(
            RpcErrorCode::Conflict,
            "workspace revert in progress",
        )));
    }

    let opts = RestackOptions {
        base_ref: req.base_ref.clone(),
        expected_head: req.expected_head.clone(),
        expected_branch: req.expected_branch.clone(),
        groups: req
            .groups
            .iter()
            .map(|g| RestackGroup {
                message: g.message.clone(),
                commits: g.commits.clone(),
                preserve_original_message: g.preserve_original_message.unwrap_or(false),
            })
            .collect(),
    };
    let trailer_enabled = state.config.thread_trailer_enabled;
    let path_for_prep = workspace_path.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        prepare_restack_with_trailer_policy(&path_for_prep, &opts, trailer_enabled)
    })
    .await
    .map_err(|_| {
        fail_locked(RpcCallError::new(
            RpcErrorCode::InternalError,
            "git restack task failed",
        ))
    })?
    .map_err(fail_locked)?;

    persist_pending_restack(state, &req.command_id, &req.workspace_id, &prepared)
        .map_err(|(err, _)| fail_locked(err))?;

    let outcome = tokio::task::spawn_blocking(move || apply_prepared_restack(&prepared))
        .await
        .map_err(|_| {
            fail_locked(RpcCallError::new(
                RpcErrorCode::InternalError,
                "git restack task failed",
            ))
        })?
        .map_err(|err| fail_locked(RpcCallError::new(err.rpc_code(), err.to_string())))?;

    let wire_res = GitRestackResult {
        workspace_id: req.workspace_id.clone(),
        base_sha: outcome.base_sha,
        original_head: outcome.original_head,
        new_head: outcome.new_head,
        tree_sha: outcome.tree_sha,
        new_commits: outcome.new_commits,
    };
    // Never mark failed after `apply_prepared_restack` moved HEAD to `new_head`.
    complete_restack_reservation(state, &req.command_id, payload_sha256, &wire_res)
        .map_err(|e| (e, false))
}

fn handle_session_import(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::ThreadImport.as_str(), &params);
    let req: ThreadImportParams = parse_params(params)?;

    match reserve_durable_command(
        state,
        &req.command_id,
        RpcMethod::ThreadImport,
        &payload_sha256,
    )? {
        CommandReservationOutcome::AlreadyCompleted { response_json } => {
            return parse_stored_json(&response_json);
        }
        CommandReservationOutcome::AlreadyFailed { error_json } => {
            return Err(RpcCallError::from_stored_error(error_json));
        }
        CommandReservationOutcome::AlreadyInFlight { .. } => {
            return Err(RpcCallError::new(
                RpcErrorCode::Conflict,
                "thread.import command_id is already in flight",
            ));
        }
        CommandReservationOutcome::Reserved => {}
    }

    let canaries = state.all_active_canaries();
    let title_hit = req.title.as_deref().is_some_and(|t| {
        state
            .secret_backstop
            .scan_bytes_for_canary(t.as_bytes(), &canaries)
            .is_some()
    });
    if state
        .secret_backstop
        .scan_bytes_for_canary(req.raw_jsonl.as_bytes(), &canaries)
        .is_some()
        || title_hit
    {
        let err = RpcCallError::new(
            RpcErrorCode::Forbidden,
            "imported session blocked by canary guard",
        );
        mark_reservation_failed(state, &req.command_id, &err);
        return Err(err);
    }

    let import_req = ImportSessionRequest {
        command_id: req.command_id.clone(),
        workspace_id: req.workspace_id,
        format: req.format.map(wire_format_to_harness),
        raw_bytes: req.raw_jsonl.as_bytes(),
        max_bytes: MAX_SESSION_IMPORT_BYTES,
        title_override: req.title.as_deref(),
        payload_sha256,
        now_ms: AppState::now_ms(),
    };

    let outcome = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        match import_session_into_store(&mut store, &state.secret_backstop, &import_req) {
            Ok(out) => {
                for ev in &out.committed_events {
                    state.hub.broadcast_event(ev);
                }
                out
            }
            Err(err) => {
                drop(store);
                mark_reservation_failed(state, &req.command_id, &err);
                return Err(err);
            }
        }
    };

    to_value(&outcome.result)
}

struct PreparedImport {
    format: ForeignSessionFormat,
    dedup_id: String,
    source_session_id: Option<String>,
    title: String,
    model: Option<String>,
    messages: Vec<(MessageRole, String)>,
    touched_files: Vec<String>,
}

fn parse_and_scrub_import(
    backstop: &SecretBackstop,
    req: &ImportSessionRequest<'_>,
) -> Result<PreparedImport, RpcCallError> {
    if req.raw_bytes.is_empty() {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "imported session payload must not be empty",
        ));
    }
    if req.raw_bytes.len() > req.max_bytes {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            format!(
                "imported session exceeds maximum size of {} bytes",
                req.max_bytes
            ),
        ));
    }
    let format = match req.format {
        Some(f) => f,
        None => detect_foreign_session_format(req.raw_bytes).ok_or_else(|| {
            RpcCallError::new(
                RpcErrorCode::InvalidParams,
                "unable to auto-detect foreign session format; specify claude, codex, or pi",
            )
        })?,
    };
    let imported = import_foreign_session(format, req.raw_bytes)
        .map_err(|err| RpcCallError::new(RpcErrorCode::InvalidParams, err.to_string()))?;

    let raw_title = req
        .title_override
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or(imported.title.as_str());
    let scrubbed_title = scrub_string(raw_title, backstop, None)?;
    // Truncate only AFTER secret redaction so credentials spanning the 80-char boundary are
    // scrubbed completely instead of leaking a trailing fragment.
    let title: String = scrubbed_title
        .chars()
        .take(MAX_IMPORT_TITLE_CHARS)
        .collect();
    let model = imported
        .model
        .as_deref()
        .map(|m| scrub_string(m, backstop, None))
        .transpose()?;
    let source_session_id = imported
        .source_session_id
        .as_deref()
        .map(|sid| scrub_string(sid, backstop, None))
        .transpose()?;
    let mut messages = Vec::with_capacity(imported.messages.len());
    for msg in &imported.messages {
        messages.push((msg.role, scrub_string(&msg.content, backstop, None)?));
    }
    let mut touched_files = Vec::with_capacity(imported.touched_files.len());
    for path in &imported.touched_files {
        let safe = scrub_string(path, backstop, None)?;
        if !safe.is_empty() && !safe.contains('\0') {
            touched_files.push(safe);
        }
    }
    Ok(PreparedImport {
        format,
        dedup_id: imported.dedup_id,
        source_session_id,
        title,
        model,
        messages,
        touched_files,
    })
}

fn build_imported_thread_and_events(
    workspace: &oap_domain::Workspace,
    thread_id: &ThreadId,
    turn_id: &TurnId,
    prepared: PreparedImport,
    now_ms: u64,
) -> (Thread, Vec<DomainEvent>, ThreadImportResult) {
    let harness = prepared.format.harness_kind();
    let imported_message_count = u32::try_from(prepared.messages.len()).unwrap_or(u32::MAX);
    let initial_thread = Thread {
        id: thread_id.clone(),
        project_id: workspace.project_id.clone(),
        workspace_id: workspace.id.clone(),
        parent_thread_id: None,
        group_id: None,
        title: prepared.title.clone(),
        harness,
        harness_id: None,
        native_session_id: None,
        model: prepared.model.clone(),
        trust_mode: workspace.trust_mode,
        status: ThreadStatus::Ready,
        section: oap_domain::ThreadSection::Active,
        interaction_mode: InteractionMode::Build,
        activity_verbosity: ActivityVerbosity::All,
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
        latest_turn_id: None,
        turn_count: 0,
        queue: Vec::new(),
        last_visited_at_ms: Some(now_ms),
        last_completed_at_ms: None,
        last_failure_at_ms: None,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    };
    let mut thread = initial_thread.clone();
    thread.settled = true;
    thread.latest_turn_quiet = true;
    thread.latest_turn_id = Some(turn_id.clone());
    thread.turn_count = 1;
    thread.last_completed_at_ms = Some(now_ms);
    thread.recompute_section(false);

    let first_user_prompt = prepared
        .messages
        .iter()
        .find(|(role, _)| *role == MessageRole::User)
        .map_or_else(|| thread.title.clone(), |(_, c)| c.clone());

    let mut events = Vec::with_capacity(prepared.messages.len() + 4);
    events.push(DomainEvent::ThreadCreated {
        thread: initial_thread,
    });
    events.push(DomainEvent::TurnStarted {
        thread_id: thread_id.clone(),
        turn_id: turn_id.clone(),
        prompt: first_user_prompt,
        delivery_mode: DeliveryMode::Queue,
        interaction_mode: InteractionMode::Build,
        harness,
        model: prepared.model,
        started_at_ms: now_ms,
    });
    for (idx, (role, content)) in prepared.messages.into_iter().enumerate() {
        events.push(DomainEvent::TurnMessage {
            thread_id: thread_id.clone(),
            turn_id: turn_id.clone(),
            item_id: format!("imp_msg_{idx}"),
            role,
            content,
            created_at_ms: now_ms,
        });
    }
    events.push(DomainEvent::TurnCompleted {
        thread_id: thread_id.clone(),
        turn_id: turn_id.clone(),
        status: TurnCompletionStatus::Interrupted,
        summary: Some("Imported foreign session history".to_owned()),
        error_code: None,
        quiet: true,
        duration_ms: 0,
        completed_at_ms: now_ms,
    });
    // Emit authoritative final projection so live reducers converge with the persisted thread.
    events.push(DomainEvent::ThreadUpdated {
        thread: thread.clone(),
    });

    let result = ThreadImportResult {
        thread: thread.clone(),
        dedup_id: prepared.dedup_id,
        source_format: harness_format_to_wire(prepared.format),
        source_session_id: prepared.source_session_id,
        imported_message_count,
        touched_files: prepared.touched_files,
        already_imported: false,
    };
    (thread, events, result)
}

/// Parses, secret-scrubs, deduplicates, and atomically persists a foreign JSONL session rollout
/// into `store` (shared between `thread.import` RPC and `oap import` CLI).
pub fn import_session_into_store(
    store: &mut SqliteEventStore,
    backstop: &SecretBackstop,
    req: &ImportSessionRequest<'_>,
) -> Result<ImportSessionOutcome, RpcCallError> {
    let prepared = parse_and_scrub_import(backstop, req)?;
    let snapshot = store.load_domain_snapshot().map_err(|_| {
        RpcCallError::new(
            RpcErrorCode::InternalError,
            "failed to load domain snapshot",
        )
    })?;
    let workspace = snapshot
        .workspaces
        .get(&req.workspace_id)
        .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "workspace not found"))?;

    let dedup_key = format!("{}:{}", workspace.id.as_str(), prepared.dedup_id);
    let digest = sha256_hex(dedup_key.as_bytes());
    let short_hex = &digest[..24];
    let thread_id = ThreadId::new(format!("thr_imp_{short_hex}"))
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "invalid import thread id"))?;
    let turn_id = TurnId::new(format!("trn_imp_{short_hex}"))
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "invalid import turn id"))?;

    if let Some(existing) = snapshot.threads.get(&thread_id) {
        let imported_message_count = u32::try_from(prepared.messages.len()).unwrap_or(u32::MAX);
        let result = ThreadImportResult {
            thread: existing.clone(),
            dedup_id: prepared.dedup_id,
            source_format: harness_format_to_wire(prepared.format),
            source_session_id: prepared.source_session_id,
            imported_message_count,
            touched_files: prepared.touched_files,
            already_imported: true,
        };
        let response_json = serde_json::to_string(&result)
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "serialization failed"))?;
        if let Err(err) = store.complete_reservation(&req.command_id, &response_json, req.now_ms)
            && !matches!(err, StoreError::ReservationNotFound)
        {
            return Err(RpcCallError::new(
                RpcErrorCode::InternalError,
                err.to_string(),
            ));
        }
        return Ok(ImportSessionOutcome {
            result,
            committed_events: Vec::new(),
        });
    }

    let (thread, events, result) =
        build_imported_thread_and_events(workspace, &thread_id, &turn_id, prepared, req.now_ms);
    let response_json = serde_json::to_string(&result)
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "serialization failed"))?;

    let decision = Decision {
        command_id: req.command_id.clone(),
        method: RpcMethod::ThreadImport.as_str(),
        events,
        effects: Vec::new(),
        receipt: DecisionReceipt::ThreadCreated {
            thread,
            turn_id: Some(turn_id.clone()),
        },
        replayed: false,
    };
    let touched = (!result.touched_files.is_empty()).then_some((
        &thread_id,
        &turn_id,
        result.touched_files.as_slice(),
    ));
    let outcome = store
        .commit_decision_with_touched_files(
            CommitRequest {
                decision,
                payload_sha256: req.payload_sha256.clone(),
                response_json,
                now_ms: req.now_ms,
            },
            touched,
        )
        .map_err(CommandDispatchError::from)?;

    Ok(ImportSessionOutcome {
        result,
        committed_events: outcome.committed_events,
    })
}

fn validate_relative_handoff_path(raw: &str) -> Result<(), RpcCallError> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "relevant_files contains an empty or NUL path",
        ));
    }
    let path = Path::new(raw);
    if path.is_absolute()
        || path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "relevant_files entries must be workspace-relative paths",
        ));
    }
    Ok(())
}

fn collect_handoff_messages(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    branch_id: Option<&String>,
    view: &oap_store::SessionTranscriptView,
    canary: Option<&str>,
) -> Result<Vec<ImportedMessage>, RpcCallError> {
    let block_msg = "handoff draft blocked by canary guard";
    let edits_by_id: BTreeMap<&str, (ContextEditOp, Option<&str>)> = view
        .context_edits
        .iter()
        .filter(|e| e.branch_id.is_none() || e.branch_id.as_ref() == branch_id)
        .map(|e| (e.edit_id.as_str(), (e.op, e.replacement_text.as_deref())))
        .collect();

    let mut turn_start_prompts: HashMap<&TurnId, &str> = HashMap::new();
    for rec in &view.records {
        if let DomainEvent::TurnStarted {
            turn_id, prompt, ..
        } = &rec.event
        {
            turn_start_prompts.insert(turn_id, prompt.trim());
        }
    }

    // Match `web/src/runtime/timeline.ts`: only non-steer user messages matching the opening
    // prompt suppress `TurnStarted.prompt`, so steered turns keep their original task.
    let mut echoed_opening_turns: HashSet<&TurnId> = HashSet::new();
    for rec in &view.records {
        if let DomainEvent::TurnMessage {
            turn_id,
            item_id,
            role: MessageRole::User,
            content,
            ..
        } = &rec.event
            && !item_id.starts_with("steer_")
            && turn_start_prompts
                .get(turn_id)
                .is_some_and(|opening| *opening == content.trim())
        {
            echoed_opening_turns.insert(turn_id);
        }
    }

    let mut messages = Vec::new();
    for rec in &view.records {
        let (role, raw_text, ts) = match &rec.event {
            DomainEvent::TurnStarted {
                turn_id,
                prompt,
                started_at_ms,
                ..
            } if !echoed_opening_turns.contains(turn_id) => {
                (MessageRole::User, prompt.as_str(), *started_at_ms)
            }
            DomainEvent::TurnMessage {
                role,
                content,
                created_at_ms,
                ..
            } => (*role, content.as_str(), *created_at_ms),
            _ => continue,
        };
        let text = match rec
            .superseded_by_edit_id
            .as_deref()
            .and_then(|id| edits_by_id.get(id))
        {
            Some((ContextEditOp::Omit, _)) => continue,
            Some((ContextEditOp::Replace, rep)) => rep.unwrap_or(""),
            None => raw_text,
        };
        let scrubbed = scrub_or_block(state, Some(thread_id), text, canary, block_msg)?;
        messages.push(ImportedMessage {
            role,
            content: scrubbed,
            timestamp: Some(ts.to_string()),
            tool_calls: Vec::new(),
        });
    }
    Ok(messages)
}

fn load_handoff_thread_and_view(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    branch_id: Option<String>,
) -> Result<(oap_domain::TrustMode, oap_store::SessionTranscriptView), RpcCallError> {
    let store = state
        .store
        .lock()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
    let snap = store.load_domain_snapshot().map_err(|_| {
        RpcCallError::new(
            RpcErrorCode::InternalError,
            "failed to load domain snapshot",
        )
    })?;
    let trust_mode = snap
        .threads
        .get(thread_id)
        .map(|t| t.trust_mode)
        .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "thread not found"))?;
    let view = store
        .read_session(&ReadSessionRequest {
            thread_id: thread_id.clone(),
            branch_id,
        })
        .map_err(|err| match err {
            StoreError::SessionNotFound => {
                RpcCallError::new(RpcErrorCode::NotFound, "thread not found")
            }
            other => RpcCallError::new(RpcErrorCode::InternalError, other.to_string()),
        })?;
    Ok((trust_mode, view))
}

fn handle_session_handoff_draft(
    state: &Arc<AppState>,
    params: Value,
) -> Result<Value, RpcCallError> {
    let req: ThreadHandoffDraftParams = parse_params(params)?;
    if req.goal.trim().is_empty() {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "handoff goal must not be empty",
        ));
    }
    if req.goal.len() > MAX_HANDOFF_DRAFT_BYTES {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "handoff goal exceeds maximum byte limit",
        ));
    }
    let relevant_files = req.relevant_files.unwrap_or_default();
    if relevant_files.len() > oap_harness::MAX_IMPORTED_FILES {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "relevant_files exceeds maximum count",
        ));
    }
    for file in &relevant_files {
        validate_relative_handoff_path(file)?;
    }

    let canary = state.thread_canary(&req.thread_id);
    let (trust_mode, view) =
        load_handoff_thread_and_view(state, &req.thread_id, req.branch_id.clone())?;

    let block_msg = "handoff draft blocked by canary guard";
    let tid = Some(&req.thread_id);
    let canary_ref = canary.as_deref();
    let messages = collect_handoff_messages(
        state,
        &req.thread_id,
        req.branch_id.as_ref(),
        &view,
        canary_ref,
    )?;
    let safe_goal = scrub_or_block(state, tid, &req.goal, canary_ref, block_msg)?;
    let safe_model = req
        .target_model
        .as_deref()
        .map(|m| scrub_or_block(state, tid, m, canary_ref, block_msg))
        .transpose()?;
    let mut safe_files = Vec::with_capacity(relevant_files.len());
    for f in &relevant_files {
        safe_files.push(scrub_or_block(state, tid, f, canary_ref, block_msg)?);
    }

    let built = oap_harness::build_handoff_synthesis_prompt(&HandoffRequest {
        goal: safe_goal,
        messages,
        relevant_files: safe_files,
        target_harness: req.target_harness,
        target_model: safe_model.clone(),
        source_session_id: Some(req.thread_id.as_str().to_owned()),
        max_tokens: req.max_tokens.and_then(|n| usize::try_from(n).ok()),
    });

    let safe_system = scrub_or_block(state, tid, &built.system_instruction, canary_ref, block_msg)?;
    let safe_prompt = scrub_or_block(state, tid, &built.user_prompt, canary_ref, block_msg)?;

    let draft = EditableHandoffDraft {
        prompt: safe_prompt.clone(),
        relevant_files: built.included_files.clone(),
        target_harness: req.target_harness,
        target_model: safe_model.clone(),
        target_trust_mode: trust_mode,
        source_session_id: Some(req.thread_id.as_str().to_owned()),
    };
    draft
        .validate()
        .map_err(|err| RpcCallError::new(RpcErrorCode::InvalidParams, err.to_string()))?;

    to_value(&ThreadHandoffDraftResult {
        thread_id: req.thread_id,
        system_instruction: safe_system,
        prompt: safe_prompt,
        relevant_files: built.included_files,
        target_harness: req.target_harness,
        target_model: safe_model,
        target_trust_mode: trust_mode,
        token_budget: u32::try_from(built.token_budget).unwrap_or(u32::MAX),
        estimated_tokens: u32::try_from(built.estimated_tokens).unwrap_or(u32::MAX),
        included_messages: u32::try_from(built.included_messages).unwrap_or(u32::MAX),
        omitted_messages: u32::try_from(built.omitted_messages).unwrap_or(u32::MAX),
        context_truncated: built.context_truncated,
        goal_exceeds_budget: built.goal_exceeds_budget,
    })
}

fn harness_display_label(kind: HarnessKind, harness_id: Option<&str>) -> &str {
    if let Some(id) = harness_id.map(str::trim).filter(|s| !s.is_empty()) {
        return id;
    }
    match kind {
        HarnessKind::Claude => "claude",
        HarnessKind::Codex => "codex",
        HarnessKind::Pi => "pi",
        HarnessKind::Acp => "acp",
        HarnessKind::Mock => "mock",
        HarnessKind::Native => "native",
    }
}

struct PreparedSessionAttach {
    native_session_id: String,
    harness: HarnessKind,
    harness_id: Option<String>,
    title: String,
    model: Option<String>,
}

fn prepare_session_attach(
    state: &Arc<AppState>,
    req: &ThreadAttachParams,
) -> Result<PreparedSessionAttach, RpcCallError> {
    let validated_sid = validate_native_session_id(&req.native_session_id, true)?;
    if matches!(req.harness, HarnessKind::Mock | HarnessKind::Native) {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "cannot attach external CLI session to mock or native harness",
        ));
    }
    if req.harness == HarnessKind::Pi && !oap_harness::is_valid_pi_session_id(&validated_sid) {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "pi native_session_id must be a valid session ID (alphanumeric, '-', '_', '.') and not a file path",
        ));
    }

    let normalized_harness_id = req
        .harness_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    if req.harness == HarnessKind::Acp && normalized_harness_id.is_none() {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "harness_id is required when attaching an ACP CLI session",
        ));
    }
    if let Some(ref hid) = normalized_harness_id {
        let resolved = state
            .harnesses
            .resolve(req.harness, Some(hid))
            .map_err(|err| RpcCallError::new(RpcErrorCode::InvalidParams, err.to_string()))?;
        if resolved.kind() != req.harness {
            return Err(RpcCallError::new(
                RpcErrorCode::InvalidParams,
                "harness_id does not match requested harness kind",
            ));
        }
    }

    let canaries = state.all_active_canaries();
    let canary_hit = [
        Some(validated_sid.as_str()),
        req.title.as_deref(),
        req.model.as_deref(),
        normalized_harness_id.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|field| {
        state
            .secret_backstop
            .scan_bytes_for_canary(field.as_bytes(), &canaries)
            .is_some()
    });
    if canary_hit {
        return Err(RpcCallError::new(
            RpcErrorCode::Forbidden,
            "session attach request blocked by canary guard",
        ));
    }
    if scrub_string(&validated_sid, &state.secret_backstop, None)? != validated_sid {
        return Err(RpcCallError::new(
            RpcErrorCode::InvalidParams,
            "native_session_id contains secret-like material and cannot be persisted",
        ));
    }

    let short_sid: String = validated_sid.chars().take(36).collect();
    let default_title = format!(
        "Attached ({}): {short_sid}",
        harness_display_label(req.harness, normalized_harness_id.as_deref())
    );
    let raw_title = req
        .title
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or(default_title.as_str());
    let scrubbed_title = scrub_string(raw_title, &state.secret_backstop, None)?;
    let title: String = scrubbed_title
        .chars()
        .take(MAX_IMPORT_TITLE_CHARS)
        .collect();
    let model = req
        .model
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(|m| scrub_string(m, &state.secret_backstop, None))
        .transpose()?;

    Ok(PreparedSessionAttach {
        native_session_id: validated_sid,
        harness: req.harness,
        harness_id: normalized_harness_id,
        title,
        model,
    })
}

fn commit_attached_thread(
    state: &Arc<AppState>,
    command_id: &CommandId,
    workspace_id: &WorkspaceId,
    payload_sha256: String,
    prepared: PreparedSessionAttach,
) -> Result<ThreadAttachResult, RpcCallError> {
    let thread_id = new_thread_id()?;
    let now_ms = AppState::now_ms();
    let mut store = state
        .store
        .lock()
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
    let Ok(snap) = store.load_domain_snapshot() else {
        return Err(RpcCallError::new(
            RpcErrorCode::InternalError,
            "failed to load domain snapshot",
        ));
    };
    let Some(workspace) = snap.workspaces.get(workspace_id).cloned() else {
        return Err(RpcCallError::new(
            RpcErrorCode::NotFound,
            "workspace not found",
        ));
    };
    let thread = Thread {
        id: thread_id,
        project_id: workspace.project_id,
        workspace_id: workspace.id,
        parent_thread_id: None,
        group_id: None,
        title: prepared.title,
        harness: prepared.harness,
        harness_id: prepared.harness_id,
        native_session_id: Some(prepared.native_session_id),
        model: prepared.model,
        trust_mode: workspace.trust_mode,
        status: ThreadStatus::Ready,
        section: oap_domain::ThreadSection::Active,
        interaction_mode: InteractionMode::Build,
        activity_verbosity: ActivityVerbosity::HideSuccessful,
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
        latest_turn_id: None,
        turn_count: 0,
        queue: Vec::new(),
        last_visited_at_ms: Some(now_ms),
        last_completed_at_ms: None,
        last_failure_at_ms: None,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    };
    let wire_res = ThreadAttachResult {
        thread: thread.clone(),
    };
    let Ok(response_json) = serde_json::to_string(&wire_res) else {
        return Err(RpcCallError::new(
            RpcErrorCode::InternalError,
            "serialization failed",
        ));
    };
    let decision = Decision {
        command_id: command_id.clone(),
        method: RpcMethod::ThreadAttach.as_str(),
        events: vec![DomainEvent::ThreadCreated {
            thread: thread.clone(),
        }],
        effects: Vec::new(),
        receipt: DecisionReceipt::ThreadCreated {
            thread,
            turn_id: None,
        },
        replayed: false,
    };
    let outcome = store
        .commit_decision(CommitRequest {
            decision,
            payload_sha256,
            response_json,
            now_ms,
        })
        .map_err(|err| RpcCallError::from(CommandDispatchError::from(err)))?;
    for ev in &outcome.committed_events {
        state.hub.broadcast_event(ev);
    }
    Ok(wire_res)
}

fn handle_session_attach(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::ThreadAttach.as_str(), &params);
    let req: ThreadAttachParams = parse_params(params)?;

    match reserve_durable_command(
        state,
        &req.command_id,
        RpcMethod::ThreadAttach,
        &payload_sha256,
    )? {
        CommandReservationOutcome::AlreadyCompleted { response_json } => {
            return parse_stored_json(&response_json);
        }
        CommandReservationOutcome::AlreadyFailed { error_json } => {
            return Err(RpcCallError::from_stored_error(error_json));
        }
        CommandReservationOutcome::AlreadyInFlight { .. } => {
            return Err(RpcCallError::new(
                RpcErrorCode::Conflict,
                "thread.attach command_id is already in flight",
            ));
        }
        CommandReservationOutcome::Reserved => {}
    }

    let prepared = match prepare_session_attach(state, &req) {
        Ok(p) => p,
        Err(err) => {
            mark_reservation_failed(state, &req.command_id, &err);
            return Err(err);
        }
    };
    let result = match commit_attached_thread(
        state,
        &req.command_id,
        &req.workspace_id,
        payload_sha256,
        prepared,
    ) {
        Ok(out) => out,
        Err(err) => {
            mark_reservation_failed(state, &req.command_id, &err);
            return Err(err);
        }
    };

    to_value(&result)
}

async fn handle_git_list_commits(
    state: &Arc<AppState>,
    params: Value,
) -> Result<Value, RpcCallError> {
    let req: GitListCommitsParams = parse_params(params)?;
    let (workspace_path, base_ref) = {
        let store = state
            .store
            .lock()
            .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "store lock poisoned"))?;
        let snap = store.load_domain_snapshot().map_err(|_| {
            RpcCallError::new(
                RpcErrorCode::InternalError,
                "failed to load domain snapshot",
            )
        })?;
        let workspace = snap
            .workspaces
            .get(&req.workspace_id)
            .ok_or_else(|| RpcCallError::new(RpcErrorCode::NotFound, "workspace not found"))?;
        let project = snap.projects.get(&workspace.project_id);
        let chosen_base = req
            .base_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                workspace
                    .base_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                project
                    .and_then(|p| p.default_branch.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("main")
            .to_owned();
        (PathBuf::from(&workspace.path), chosen_base)
    };

    let limit = req
        .limit
        .map_or(50, |n| usize::try_from(n).unwrap_or(100).clamp(1, 100));
    let base_for_task = base_ref.clone();
    let list = tokio::task::spawn_blocking(move || {
        list_restack_commits(&workspace_path, &base_for_task, limit)
    })
    .await
    .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git list commits task failed"))?
    .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;

    let result = scrub_git_commit_list(state, req.workspace_id, &base_ref, list)?;
    to_value(&result)
}

fn scrub_git_commit_list(
    state: &Arc<AppState>,
    workspace_id: WorkspaceId,
    base_ref: &str,
    list: oap_worktree::RestackCommitList,
) -> Result<GitListCommitsResult, RpcCallError> {
    let canaries = state.all_active_canaries();
    let header_canary_hit = state
        .secret_backstop
        .scan_bytes_for_canary(base_ref.as_bytes(), &canaries)
        .is_some()
        || list.branch.as_deref().is_some_and(|b| {
            state
                .secret_backstop
                .scan_bytes_for_canary(b.as_bytes(), &canaries)
                .is_some()
        });
    if header_canary_hit {
        return Err(RpcCallError::new(
            RpcErrorCode::Forbidden,
            "commit listing blocked by canary guard",
        ));
    }
    let scrubbed_base_ref = scrub_string(base_ref, &state.secret_backstop, None)?;
    let scrubbed_branch = list
        .branch
        .as_deref()
        .map(|b| scrub_string(b, &state.secret_backstop, None))
        .transpose()?;
    let mut commits = Vec::with_capacity(list.commits.len());
    for c in list.commits {
        let hit = state
            .secret_backstop
            .scan_bytes_for_canary(c.subject.as_bytes(), &canaries)
            .is_some()
            || state
                .secret_backstop
                .scan_bytes_for_canary(c.message.as_bytes(), &canaries)
                .is_some()
            || state
                .secret_backstop
                .scan_bytes_for_canary(c.author_name.as_bytes(), &canaries)
                .is_some()
            || state
                .secret_backstop
                .scan_bytes_for_canary(c.authored_at_iso.as_bytes(), &canaries)
                .is_some();
        if hit {
            return Err(RpcCallError::new(
                RpcErrorCode::Forbidden,
                "commit listing blocked by canary guard",
            ));
        }
        let subject = scrub_string(&c.subject, &state.secret_backstop, None)?;
        let message = scrub_string(&c.message, &state.secret_backstop, None)?;
        let message_redacted = message != c.message;
        let author_name = scrub_string(&c.author_name, &state.secret_backstop, None)?;
        let authored_at_iso = scrub_string(&c.authored_at_iso, &state.secret_backstop, None)?;
        let trailer_thread_id = oap_store::extract_thread_id_from_commit_message(&message);
        commits.push(GitCommitSummary {
            sha: c.sha,
            short_sha: c.short_sha,
            subject,
            message,
            message_redacted,
            author_name,
            authored_at_iso,
            trailer_thread_id,
        });
    }

    Ok(GitListCommitsResult {
        workspace_id,
        base_ref: scrubbed_base_ref,
        base_sha: list.base_sha,
        head_sha: list.head_sha,
        branch: scrubbed_branch,
        linear: list.linear,
        clean: list.clean,
        commits,
    })
}

#[cfg(test)]
mod rollback_format_tests {
    use super::*;

    #[test]
    fn rollback_failure_messages_report_exact_branch_and_path_states() {
        let base_err = |state| WorktreeError::RollbackBranchCleanupFailed {
            state,
            source: Box::new(WorktreeError::UnsafeRemoval("boom")),
        };
        let retained = format_rollback_failure(
            "/tmp/wt",
            Some("feat/a"),
            Err(std::io::ErrorKind::NotFound),
            &base_err(RollbackBranchState::Retained),
        );
        assert!(retained.contains("was removed, but created branch Some(\"feat/a\") was retained"));

        let absent = format_rollback_failure(
            "/tmp/wt",
            Some("feat/a"),
            Err(std::io::ErrorKind::NotFound),
            &base_err(RollbackBranchState::Absent),
        );
        assert!(absent.contains(
            "created branch cleanup failed and branch Some(\"feat/a\") is no longer present"
        ));
        assert!(!absent.contains("was retained"));

        let unknown = format_rollback_failure(
            "/tmp/wt",
            Some("feat/a"),
            Err(std::io::ErrorKind::NotFound),
            &base_err(RollbackBranchState::Unknown),
        );
        assert!(unknown.contains("state of branch Some(\"feat/a\") could not be verified"));
        assert!(!unknown.contains("was retained"));

        let other = WorktreeError::DirtyWorktree;
        assert!(
            format_rollback_failure("/tmp/wt", Some("feat/a"), Ok(()), &other)
                .contains("retained worktree at /tmp/wt")
        );
        assert!(
            format_rollback_failure(
                "/tmp/wt",
                Some("feat/a"),
                Err(std::io::ErrorKind::NotFound),
                &other
            )
            .contains("worktree at /tmp/wt is no longer present")
        );
        assert!(
            format_rollback_failure(
                "/tmp/wt",
                Some("feat/a"),
                Err(std::io::ErrorKind::PermissionDenied),
                &other
            )
            .contains("worktree state at /tmp/wt could not be verified (PermissionDenied)")
        );
    }
}

//! Dispatcher for all 24 Phase 1 RPC methods backed by durable `SQLite` receipts/reservations,
//! `Orchestrator::decide`, `oap-worktree`, `oap-harness` untrusted-config scanning, and `oap-pty`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oap_domain::{
    CommandId, Decision, DecisionReceipt, DeliveryMode, DiffScope, DomainCommand, DomainEvent,
    PriorityClass, ProjectId, PromptDisposition, PtyId, RpcErrorCode, ThreadId, TurnId,
    WorkspaceId, WorkspaceKind,
};
use oap_harness::scan_untrusted_workspace_configs;
use oap_protocol::{
    ApprovalResolveParams, ApprovalResolveResult, DiffGetParams, DiffGetResult, GitCommitParams,
    GitCommitResult, GitOpenPrParams, GitOpenPrResult, HealthStatus, ProjectListResult,
    ProjectRegisterParams, ProjectRegisterResult, PtyAttachParams, PtyAttachResult, PtyCloseParams,
    PtyCloseResult, PtyListParams, PtyListResult, PtyOpenParams, PtyOpenResult, PtySummary,
    RpcMethod, SystemHealthResult, ThreadCreateParams, ThreadCreateResult, ThreadExportParams,
    ThreadForkParams, ThreadForkResult, ThreadGetParams, ThreadGetResult, ThreadInterruptParams,
    ThreadInterruptResult, ThreadListParams, ThreadListResult, ThreadQueueParams,
    ThreadQueueResult, ThreadRetryCheckpointParams, ThreadRetryCheckpointResult,
    ThreadRevertParams, ThreadRevertResult, ThreadSendDisposition, ThreadSendParams,
    ThreadSendResult, ThreadSetTriageParams, ThreadSetTriageResult, ThreadSteerParams,
    ThreadSteerResult, WorkspaceCreateParams, WorkspaceCreateResult,
};
use oap_pty::{PtyAttachInfo, PtyOpenRequest, PtyOutputEvent};
use oap_store::{
    CommandReceiptStatus, CommandReservationOutcome, CommitRequest, EventSink, StoreError,
    ThreadEventCursor,
};
use oap_worktree::git::{
    prepare_checkpoint_restore, release_revert_tree, rollback_checkpoint_restore,
};
use oap_worktree::{
    CommitOptions, DEFAULT_MAX_PATCH_BYTES, DiffOptions, GitWorktreeRuntime, LocalDirRuntime,
    OpenPrOptions, OpenPrResult, WorkspaceRuntime, WorkspaceSpec, WorktreeError,
    checkpoint_ref_name, commit_local_changes, current_branch, current_head, extract_diff,
    open_pull_request, push_commit_sha, rollback_worktree, scan_outgoing_push_bytes,
    scan_workspace_candidate_bytes,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;

use crate::export::{ExportThreadError, export_thread_scrubbed};
use crate::security::ScanOutcome;
use crate::state::{AppState, CommandDispatchError, generate_prefixed_id, hash_rpc_payload};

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

/// Dispatches any of the 24 Phase 1 RPC methods for a WebSocket client.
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

fn check_workspace_configs_fail_closed(workspace_path: &Path) -> Result<(), RpcCallError> {
    let detected = scan_untrusted_workspace_configs(workspace_path);
    if !detected.is_empty() {
        return Err(RpcCallError::new(
            RpcErrorCode::Forbidden,
            format!(
                "refused to dispatch turn: untrusted workspace config files detected ({})",
                detected.join(", ")
            ),
        ));
    }
    Ok(())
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

#[derive(Debug, Serialize, Deserialize)]
struct PendingWorkspaceProvision {
    workspace_id: WorkspaceId,
    path: String,
    branch: Option<String>,
    #[serde(default)]
    created_branch: Option<String>,
}

struct ProvisionedWorkspace {
    path: String,
    branch: Option<String>,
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
) -> Result<(WorkspaceId, String, Option<String>, Option<String>), RpcCallError> {
    if let Some(prev) = resumed {
        if !Path::new(&prev.path).is_dir() {
            return Err(RpcCallError::new(
                RpcErrorCode::NotFound,
                "previously provisioned workspace directory is missing",
            ));
        }
        return Ok((
            prev.workspace_id,
            prev.path,
            prev.branch,
            prev.created_branch,
        ));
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

    let pending = PendingWorkspaceProvision {
        workspace_id: workspace_id.clone(),
        path: provisioned.path.clone(),
        branch: provisioned.branch.clone(),
        created_branch: provisioned.created_branch.clone(),
    };
    if let Err(inter_err) = persist_reservation_intermediate(state, &req.command_id, &pending) {
        if req.kind == WorkspaceKind::GitWorktree
            && let Err(rb_msg) = rollback_created_worktree(
                project_root.to_path_buf(),
                PathBuf::from(&provisioned.path),
                provisioned.created_branch,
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

    Ok((
        workspace_id,
        provisioned.path,
        provisioned.branch,
        provisioned.created_branch,
    ))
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

    let (workspace_id, path_str, resolved_branch, created_branch) =
        provision_or_resume_workspace(state, &project_root, &req, resumed).await?;

    let created_git_worktree =
        (req.kind == WorkspaceKind::GitWorktree).then(|| PathBuf::from(&path_str));
    let workspace_id_for_check = workspace_id.clone();
    let path_for_check = path_str.clone();

    let cmd = DomainCommand::CreateWorkspace {
        command_id: req.command_id.clone(),
        workspace_id,
        project_id: req.project_id,
        kind: req.kind,
        name: req.name,
        path: path_str,
        branch: resolved_branch.or(req.branch),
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
                && let Err(rb_msg) =
                    rollback_created_worktree(project_root, wt_path, created_branch).await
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

async fn rollback_created_worktree(
    repo_root: PathBuf,
    wt_path: PathBuf,
    created_branch: Option<String>,
) -> Result<(), String> {
    let wt_display = wt_path.display().to_string();
    let branch_display = created_branch.clone();
    match tokio::task::spawn_blocking(move || {
        rollback_worktree(&repo_root, &wt_path, created_branch.as_deref())
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(rb_err)) => {
            let msg = format!("{rb_err}");
            eprintln!(
                "oap-server workspace rollback failed (path={wt_display}, branch={branch_display:?}): {msg}"
            );
            Err(msg)
        }
        Err(join_err) => {
            let msg = format!("rollback task panicked: {join_err}");
            eprintln!(
                "oap-server workspace rollback task panicked (path={wt_display}): {join_err}"
            );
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
        check_workspace_configs_fail_closed(&ws_path)?;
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
    if let Some(ws_path) = lookup_thread_workspace_path(state, &req.thread_id)? {
        check_workspace_configs_fail_closed(&ws_path)?;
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
        model: req.model,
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
            .load_domain_snapshot()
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
        .load_domain_snapshot()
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

/// Atomically opens a PTY session AND subscribes its live broadcast receiver BEFORE the stdout
/// reader thread begins, ensuring zero initial shell bytes are lost in `ws.rs` while returning
/// current `scrollback`, `closed`, and `exit_code` on idempotent replays or fast-exiting shells.
pub(crate) fn prepare_pty_open(
    state: &Arc<AppState>,
    params: Value,
) -> Result<PreparedPtyOpen, RpcCallError> {
    let req: PtyOpenParams = parse_params(params)?;
    let cwd = lookup_workspace_path(state, &req.workspace_id)?;

    let open_req = PtyOpenRequest {
        command_id: Some(req.command_id),
        workspace_id: req.workspace_id,
        thread_id: req.thread_id,
        cwd,
        cols: req.cols,
        rows: req.rows,
        shell: req.shell,
    };

    let (opened, initial_rx) = state
        .pty_manager
        .open_and_subscribe(&open_req)
        .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;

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
    let req: PtyCloseParams = parse_params(params)?;
    let closed = state
        .pty_manager
        .close(Some(&req.command_id), &req.pty_id)
        .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;
    to_value(&PtyCloseResult {
        pty_id: req.pty_id,
        closed,
    })
}

/// Atomically snapshots a PTY session's scrollback and live broadcast subscription for
/// gapless WebSocket attach handoff in `ws.rs`.
pub(crate) fn prepare_pty_attach(
    state: &Arc<AppState>,
    params: Value,
) -> Result<(Value, PtyAttachInfo, broadcast::Receiver<PtyOutputEvent>), RpcCallError> {
    let req: PtyAttachParams = parse_params(params)?;
    let (info, live_rx) = state
        .pty_manager
        .attach_and_snapshot(&req.pty_id)
        .map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string()))?;
    let wire = to_value(&PtyAttachResult {
        pty_id: info.pty_id.clone(),
        workspace_id: info.workspace_id.clone(),
        thread_id: info.thread_id.clone(),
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
    let sessions: Vec<PtySummary> = state
        .pty_manager
        .list(req.workspace_id.as_ref())
        .into_iter()
        .map(|s| PtySummary {
            pty_id: s.pty_id,
            workspace_id: s.workspace_id,
            thread_id: s.thread_id,
            cols: s.cols,
            rows: s.rows,
            closed: s.closed,
            exit_code: s.exit_code,
        })
        .collect();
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
    let canaries = state.all_active_canaries();
    let base_branch_canary = req.base_branch.as_deref().is_some_and(|b| {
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
    {
        return Err(emit_canary_blocked_rpc_error(
            state,
            req.thread_id.clone(),
            "candidate pull request blocked by canary guard",
        ));
    }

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

fn has_git_trailer_block(message: &str) -> bool {
    let normalized = message.replace("\r\n", "\n");
    let mut paragraphs = Vec::new();
    let mut current = Vec::new();
    for line in normalized.split('\n') {
        if line.trim().is_empty() {
            if !current.is_empty() {
                paragraphs.push(std::mem::take(&mut current));
            }
        } else {
            current.push(line);
        }
    }
    if !current.is_empty() {
        paragraphs.push(current);
    }
    if paragraphs.len() < 2 {
        return false;
    }
    let Some(last) = paragraphs.last() else {
        return false;
    };
    let Some((first, rest)) = last.split_first() else {
        return false;
    };
    is_git_trailer_line(first)
        && rest
            .iter()
            .all(|line| is_git_trailer_line(line) || line.starts_with([' ', '\t']))
}

fn is_git_trailer_line(line: &str) -> bool {
    let Some((token, value)) = line.split_once(':') else {
        return false;
    };
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && value.starts_with([' ', '\t'])
        && !value.trim().is_empty()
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

    let mut message = req.message.clone();
    let trailer_enabled = state.config.session_trailer_enabled;
    if let Err(err) = oap_store::validate_commit_message_trailer(&message, trailer_enabled) {
        let rpc_err = RpcCallError::new(RpcErrorCode::InvalidParams, err.to_string());
        mark_reservation_failed(state, &req.command_id, &rpc_err);
        return Err(rpc_err);
    }
    if trailer_enabled
        && let Some(ref tid) = req.thread_id
        && let Some(trailer) = oap_store::format_session_trailer(tid, true)
    {
        let has_trailer = message.split(['\r', '\n']).any(|line| {
            line.split_once(':')
                .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("OAP-Session-ID"))
        });
        if !has_trailer {
            let trimmed = message.trim_end();
            let sep = if has_git_trailer_block(trimmed) {
                "\n"
            } else {
                "\n\n"
            };
            message = format!("{trimmed}{sep}{trailer}\n");
        }
    }

    let opts = CommitOptions {
        message,
        stage_all: req.stage_all.unwrap_or(false),
        paths: req.paths.clone().unwrap_or_default(),
        expected_diff_sha256: req.expected_diff_sha256.clone(),
        push: false,
        allow_hooks: false,
    };
    let path_clone = workspace_path.to_path_buf();
    let local_res = tokio::task::spawn_blocking(move || commit_local_changes(&path_clone, &opts))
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

async fn handle_git_open_pr(state: &Arc<AppState>, params: Value) -> Result<Value, RpcCallError> {
    let payload_sha256 = hash_rpc_payload(RpcMethod::GitOpenPr.as_str(), &params);
    let req: GitOpenPrParams = parse_params(params)?;

    match reserve_durable_command(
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
        CommandReservationOutcome::AlreadyInFlight { .. } => {
            return Err(RpcCallError::new(
                RpcErrorCode::Conflict,
                "git.open_pr command_id is already in flight",
            ));
        }
        CommandReservationOutcome::Reserved => {}
    }

    if state.is_workspace_reverting(&req.workspace_id) {
        let err = RpcCallError::new(RpcErrorCode::Conflict, "workspace revert in progress");
        mark_reservation_failed(state, &req.command_id, &err);
        return Err(err);
    }

    let workspace_path = match lookup_workspace_path(state, &req.workspace_id) {
        Ok(p) => p,
        Err(err) => {
            mark_reservation_failed(state, &req.command_id, &err);
            return Err(err);
        }
    };
    let (scanned_head_sha, scanned_branch, scanned_push_url) =
        match scan_open_pr_for_canaries(state, &req, &workspace_path).await {
            Ok(scanned) => scanned,
            Err(err) => {
                mark_reservation_failed(state, &req.command_id, &err);
                return Err(err);
            }
        };
    let opts = OpenPrOptions {
        title: req.title,
        body: req.body,
        base_branch: req.base_branch,
        draft: req.draft.unwrap_or(false),
        push_first: req.push_first.unwrap_or(true),
        pinned_sha: scanned_head_sha,
        pinned_branch: scanned_branch,
        pinned_push_url: scanned_push_url,
    };

    let opened_res = tokio::task::spawn_blocking(move || open_pull_request(&workspace_path, &opts))
        .await
        .map_err(|_| RpcCallError::new(RpcErrorCode::InternalError, "git open_pr task failed"))
        .and_then(|r| r.map_err(|err| RpcCallError::new(err.rpc_code(), err.to_string())));

    let opened = match opened_res {
        Ok(o) => o,
        Err(err) => {
            mark_reservation_failed(state, &req.command_id, &err);
            return Err(err);
        }
    };

    finalize_git_open_pr_receipt(
        state,
        req.command_id,
        req.workspace_id,
        req.thread_id,
        payload_sha256,
        opened,
    )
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

fn lookup_thread_workspace_path(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
) -> Result<Option<PathBuf>, RpcCallError> {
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
            .map(|w| PathBuf::from(&w.path))
    }))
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

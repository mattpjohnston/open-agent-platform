//! Multi-lane asynchronous `EffectWorker` and ephemeral PTY / `CommandOutputHub` forwarders.
//!
//! Three independent Tokio tasks drain `Cancel`, `ProviderTurn`, and `Checkpoint` lanes so an
//! active provider turn or slow Git diff NEVER head-of-line blocks `thread.interrupt`.
//!
//! Enforces:
//! - Pre-dispatch cancellation checks (`is_turn_cancelled`) and exact `expected_turn_id` interrupts.
//! - Untrusted workspace config fail-closed pre-spawn scan (`scan_untrusted_workspace_configs`).
//! - Fail-closed `start_ref` capture & persistence before launching turns on any Git workspace.
//! - Automatic eviction & replacement of closed, harness-mismatched, or mode-mismatched sessions.
//! - Per-session OS-entropy honey-token canary (`oap_canary_<32hex>`), streaming overlap secret
//!   redaction across deltas/command output, full-field scrubbing, and immediate fail-closed abort
//!   on canary hits (any mode) or secret detections in `PriorityClass::Chore`.
//! - Atomic checkpoint completion/failure with outbox acknowledgment in one SQLite transaction,
//!   and strict `WorkspaceKind` verification before emitting `skipped_non_git: true`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oap_domain::{
    ApprovalRequest, ApprovalStatus, CommandId, CommandOutputStream, DomainCommand, DomainError,
    DomainEvent, HarnessKind, InteractionMode, MessageRole, OutboxEffectPayload, OutboxLane,
    PriorityClass, RpcErrorCode, ThreadId, TrustMode, TurnCompletionStatus, TurnDeltaChannel,
    TurnId, WorkspaceId, WorkspaceKind,
};
use oap_harness::{
    HarnessError, HarnessEvent, HarnessSession, HarnessSessionConfig, TurnRequest,
    scan_workspace_config_fingerprint,
};
use oap_protocol::{CommandOutputFrame, PtyOutputFrame, TurnDeltaFrame};
use oap_pty::CommandOutputChunk;
use oap_store::{EventSink, OutboxRecord};
use oap_worktree::{
    GitProbe, WorktreeError, capture_hidden_checkpoint, current_head, delete_checkpoint_ref,
    probe_git_repo, scan_commit_ref_bytes,
};
use tokio::sync::{Notify, Semaphore, broadcast, watch};
use tokio::task::JoinSet;

use crate::security::{
    ScanOutcome, StreamScanOutcome, StreamingSecretBackstop, generate_canary_token,
};
use crate::state::{
    ActiveHarnessEntry, AppState, CommandDispatchError, generate_prefixed_id, sha256_hex,
};

const FALLBACK_POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_CONCURRENT_PROVIDER_TASKS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboxExecutionOutcome {
    /// Handler succeeded; lane loop should mark the outbox row completed.
    Completed,
    /// Handler already atomically marked the outbox row completed inside its SQLite commit tx.
    AlreadyAcked,
    /// Handler failed; lane loop should mark the outbox row failed (never completed).
    Failed,
}

/// Spawns all 3 outbox lane workers plus the ephemeral PTY and `CommandOutputHub` bridge tasks.
pub fn spawn_background_workers(
    state: Arc<AppState>,
    shutdown_rx: watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    vec![
        tokio::spawn(run_lane_loop(
            Arc::clone(&state),
            OutboxLane::Cancel,
            Arc::clone(&state.cancel_notify),
            shutdown_rx.clone(),
        )),
        tokio::spawn(run_provider_lane_loop(
            Arc::clone(&state),
            Arc::clone(&state.provider_notify),
            shutdown_rx.clone(),
        )),
        tokio::spawn(run_lane_loop(
            Arc::clone(&state),
            OutboxLane::Checkpoint,
            Arc::clone(&state.checkpoint_notify),
            shutdown_rx.clone(),
        )),
        tokio::spawn(run_pty_output_bridge(
            Arc::clone(&state),
            shutdown_rx.clone(),
        )),
        tokio::spawn(run_command_output_bridge(state, shutdown_rx)),
    ]
}

async fn run_provider_lane_loop(
    state: Arc<AppState>,
    notify: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_PROVIDER_TASKS));
    let mut in_flight: JoinSet<()> = JoinSet::new();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        // Reap finished provider tasks eagerly without blocking claim dispatch.
        while in_flight.try_join_next().is_some() {}

        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            tokio::select! {
                _ = in_flight.join_next() => {}
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
            continue;
        };

        let claimed = {
            let now_ms = AppState::now_ms();
            state.store.lock().ok().and_then(|mut s| {
                s.claim_next_outbox(OutboxLane::ProviderTurn, now_ms)
                    .ok()
                    .flatten()
            })
        };

        if let Some(record) = claimed {
            let starting_guard = match record.payload {
                OutboxEffectPayload::StartTurn { ref thread_id, .. } => {
                    Some(StartingSessionGuard::register(&state, thread_id.clone()))
                }
                _ => None,
            };
            let task_state = Arc::clone(&state);
            in_flight.spawn(async move {
                let _permit = permit;
                let outbox_id = record.id;
                let outcome =
                    execute_outbox_record(Arc::clone(&task_state), record, starting_guard).await;
                finalize_outbox_outcome(&task_state, outbox_id, outcome);
            });
            continue;
        }
        drop(permit);

        tokio::select! {
            () = notify.notified() => {}
            () = tokio::time::sleep(FALLBACK_POLL_INTERVAL) => {}
            Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {}
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    while in_flight.join_next().await.is_some() {}
}

fn finalize_outbox_outcome(state: &Arc<AppState>, outbox_id: i64, outcome: OutboxExecutionOutcome) {
    match outcome {
        OutboxExecutionOutcome::AlreadyAcked => {}
        OutboxExecutionOutcome::Completed => {
            let now_ms = AppState::now_ms();
            if let Ok(mut s) = state.store.lock() {
                let _ = s.complete_outbox(outbox_id, now_ms);
            }
        }
        OutboxExecutionOutcome::Failed => {
            let now_ms = AppState::now_ms();
            if let Ok(mut s) = state.store.lock() {
                let _ = s.fail_outbox(outbox_id, now_ms);
            }
        }
    }
}

async fn run_lane_loop(
    state: Arc<AppState>,
    lane: OutboxLane,
    notify: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let claimed = {
            let now_ms = AppState::now_ms();
            state
                .store
                .lock()
                .ok()
                .and_then(|mut s| s.claim_next_outbox(lane, now_ms).ok().flatten())
        };

        if let Some(record) = claimed {
            let outbox_id = record.id;
            let outcome = execute_outbox_record(Arc::clone(&state), record, None).await;
            finalize_outbox_outcome(&state, outbox_id, outcome);
            continue;
        }

        tokio::select! {
            () = notify.notified() => {}
            () = tokio::time::sleep(FALLBACK_POLL_INTERVAL) => {}
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

/// RAII registration keeping `starting_sessions[thread_id]` populated while `StartTurn` is
/// preparing/starting a harness session so concurrent `SteerTurn` waits instead of failing.
struct StartingSessionGuard {
    state: Arc<AppState>,
    thread_id: ThreadId,
    notify: Arc<Notify>,
}

impl StartingSessionGuard {
    fn register(state: &Arc<AppState>, thread_id: ThreadId) -> Self {
        let notify = Arc::new(Notify::new());
        if let Ok(mut guard) = state.starting_sessions.lock() {
            guard.insert(thread_id.clone(), Arc::clone(&notify));
        }
        Self {
            state: Arc::clone(state),
            thread_id,
            notify,
        }
    }
}

impl Drop for StartingSessionGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.starting_sessions.lock()
            && guard
                .get(&self.thread_id)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.notify))
        {
            guard.remove(&self.thread_id);
        }
        self.notify.notify_waiters();
    }
}

async fn execute_outbox_record(
    state: Arc<AppState>,
    record: OutboxRecord,
    starting_guard: Option<StartingSessionGuard>,
) -> OutboxExecutionOutcome {
    let outbox_id = record.id;
    match record.payload {
        OutboxEffectPayload::InterruptTurn {
            thread_id,
            turn_id,
            reason,
            ..
        } => {
            if handle_interrupt_turn(&state, &thread_id, turn_id.as_ref(), reason).await {
                OutboxExecutionOutcome::Completed
            } else {
                OutboxExecutionOutcome::Failed
            }
        }
        OutboxEffectPayload::StartTurn {
            thread_id,
            turn_id,
            prompt,
            harness,
            harness_id,
            model,
            interaction_mode,
        } => {
            if handle_start_turn(
                state,
                thread_id,
                turn_id,
                prompt,
                harness,
                harness_id,
                model,
                interaction_mode,
                starting_guard,
            )
            .await
            {
                OutboxExecutionOutcome::Completed
            } else {
                OutboxExecutionOutcome::Failed
            }
        }
        OutboxEffectPayload::SteerTurn {
            thread_id,
            turn_id,
            prompt,
        } => handle_steer_turn(&state, &thread_id, turn_id.as_ref(), prompt).await,
        OutboxEffectPayload::ForwardApprovalResolution {
            approval_id,
            thread_id,
            decision,
            feedback,
        } => {
            let session = state.active_sessions.lock().ok().and_then(|m| {
                m.get(&thread_id)
                    .filter(|e| !e.session.is_closed())
                    .map(|e| Arc::clone(&e.session))
            });
            if let Some(sess) = session {
                if sess
                    .resolve_approval(approval_id, decision, feedback)
                    .await
                    .is_ok()
                {
                    OutboxExecutionOutcome::Completed
                } else {
                    OutboxExecutionOutcome::Failed
                }
            } else {
                OutboxExecutionOutcome::Failed
            }
        }
        OutboxEffectPayload::CaptureCheckpoint {
            thread_id,
            turn_id,
            workspace_id,
        } => handle_capture_checkpoint(state, outbox_id, thread_id, turn_id, workspace_id).await,
        OutboxEffectPayload::CommitGit { .. } | OutboxEffectPayload::OpenPr { .. } => {
            OutboxExecutionOutcome::Completed
        }
    }
}

fn is_expected_turn_inactive(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    expected_turn_id: Option<&TurnId>,
) -> bool {
    let Some(expected) = expected_turn_id else {
        return false;
    };
    if is_turn_cancelled_durable(state, expected) {
        return true;
    }
    state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_turn_for_thread(thread_id, expected).ok().flatten())
        .is_some_and(|t| !t.status.is_active())
}

const DEFAULT_STARTING_SESSION_WAIT: Duration =
    Duration::from_secs(oap_harness::DEFAULT_ACP_HANDSHAKE_TIMEOUT.as_secs() * 2 + 10);

async fn wait_for_starting_session(state: &Arc<AppState>, thread_id: &ThreadId) -> bool {
    // Allow enough time for a failed resume + single fresh-session retry to finish startup.
    let wait_deadline = tokio::time::Instant::now() + DEFAULT_STARTING_SESSION_WAIT;
    loop {
        let waiting = state
            .starting_sessions
            .lock()
            .ok()
            .and_then(|m| m.get(thread_id).cloned());
        let Some(notify) = waiting else {
            return false;
        };
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let still_starting = state.starting_sessions.lock().is_ok_and(|m| {
            m.get(thread_id)
                .is_some_and(|cur| Arc::ptr_eq(cur, &notify))
        });
        if !still_starting {
            return false;
        }
        if tokio::time::timeout_at(wait_deadline, notified)
            .await
            .is_err()
        {
            return true;
        }
    }
}

/// Astra M3: Checks live `session.supports_steering()` (reflecting negotiated ACP capabilities)
/// before calling `session.steer(...)`, emitting an explicit notice if unsupported or failed so
/// operator steering input is never silently dropped. Enforces exact `expected_turn_id` matching
/// so a delayed steer for a finished turn can never land on a subsequent turn.
async fn handle_steer_turn(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    expected_turn_id: Option<&TurnId>,
    prompt: String,
) -> OutboxExecutionOutcome {
    if is_expected_turn_inactive(state, thread_id, expected_turn_id) {
        emit_steer_failure_notice(
            state,
            thread_id,
            expected_turn_id.cloned(),
            "Steer skipped: target turn already finished before steer was dispatched.",
        );
        return OutboxExecutionOutcome::Failed;
    }

    if wait_for_starting_session(state, thread_id).await {
        emit_steer_failure_notice(
            state,
            thread_id,
            expected_turn_id.cloned(),
            "Steer failed: harness session is still starting; retry once the turn begins.",
        );
        return OutboxExecutionOutcome::Failed;
    }

    let active = state.active_sessions.lock().ok().and_then(|m| {
        m.get(thread_id)
            .filter(|e| !e.session.is_closed() && e.active_turn_id.is_some())
            .map(|e| (Arc::clone(&e.session), e.active_turn_id.clone()))
    });

    let Some((sess, active_turn_id)) = active else {
        emit_steer_failure_notice(
            state,
            thread_id,
            expected_turn_id.cloned(),
            "Steer failed: no active harness session is running for this thread.",
        );
        return OutboxExecutionOutcome::Failed;
    };

    if let Some(expected) = expected_turn_id
        && (active_turn_id.as_ref() != Some(expected) || is_turn_cancelled_durable(state, expected))
    {
        emit_steer_failure_notice(
            state,
            thread_id,
            Some(expected.clone()),
            "Steer skipped: target turn already finished before steer was dispatched.",
        );
        return OutboxExecutionOutcome::Failed;
    }

    if !sess.supports_steering() {
        emit_steer_failure_notice(
            state,
            thread_id,
            active_turn_id,
            "Steer rejected: active harness session did not advertise mid-turn steering support; use queue instead.",
        );
        return OutboxExecutionOutcome::Failed;
    }

    match sess.steer(expected_turn_id, prompt).await {
        Ok(true) => OutboxExecutionOutcome::Completed,
        Ok(false) => {
            emit_steer_failure_notice(
                state,
                thread_id,
                expected_turn_id.cloned(),
                "Steer skipped: target turn already finished before steer was dispatched.",
            );
            OutboxExecutionOutcome::Failed
        }
        Err(err) => {
            emit_steer_failure_notice(
                state,
                thread_id,
                active_turn_id,
                &format!("Steer failed: {err}"),
            );
            OutboxExecutionOutcome::Failed
        }
    }
}

fn emit_steer_failure_notice(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    active_turn_id: Option<TurnId>,
    message: &str,
) {
    let turn_id = active_turn_id.or_else(|| {
        state.store.lock().ok().and_then(|s| {
            s.load_domain_snapshot().ok().and_then(|snap| {
                snap.threads
                    .get(thread_id)
                    .and_then(|t| t.latest_turn_id.clone())
            })
        })
    });
    let Some(tid) = turn_id else {
        return;
    };
    state.command_output_hub.publish(CommandOutputChunk {
        thread_id: thread_id.clone(),
        turn_id: tid.clone(),
        stream: CommandOutputStream::Stderr,
        data: format!("{message}\n"),
    });
    let item_id = generate_prefixed_id("steer_err").unwrap_or_else(|_| "steer_err".to_owned());
    let _ = state.append_and_broadcast_event(DomainEvent::TurnMessage {
        thread_id: thread_id.clone(),
        turn_id: tid,
        item_id,
        role: MessageRole::System,
        content: message.to_owned(),
        created_at_ms: AppState::now_ms(),
    });
}

/// Enforces exact `(thread_id, active_turn_id == target_turn_id)` matching before calling
/// `session.interrupt(target_tid, reason)`. Never interrupts a newer turn on a stale cancel
/// request and waits briefly if the turn is still being spawned so startup races are caught.
async fn handle_interrupt_turn(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    target_turn_id: Option<&TurnId>,
    reason: Option<String>,
) -> bool {
    let Some(target_tid) = target_turn_id else {
        return true;
    };

    for attempt in 0..6 {
        let session_match = state.active_sessions.lock().ok().and_then(|map| {
            map.get(thread_id)
                .map(|entry| (entry.active_turn_id.clone(), Arc::clone(&entry.session)))
        });

        match session_match {
            Some((Some(ref active_tid), session)) if active_tid == target_tid => {
                return session.interrupt(target_tid, reason).await.is_ok();
            }
            Some((Some(_newer_or_other_tid), _)) => {
                // Stale interrupt targeting an older turn: MUST NOT interrupt the active newer turn.
                return true;
            }
            _ => {
                let turn_active = state
                    .store
                    .lock()
                    .ok()
                    .and_then(|s| s.get_turn_for_thread(thread_id, target_tid).ok().flatten())
                    .is_some_and(|t| t.status.is_active());
                if !turn_active {
                    return true;
                }
                if attempt < 5 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }

    // Turn is not yet running on any session; durable `cancel_requested_at_ms` remains set on
    // `turns` so `ProviderTurn` will abort it cleanly prior to dispatch.
    true
}

struct TurnWorkspaceContext {
    workspace_id: WorkspaceId,
    path: PathBuf,
    kind: WorkspaceKind,
    trust_mode: TrustMode,
    has_git_metadata: bool,
    thread_harness: HarnessKind,
    thread_harness_id: Option<String>,
    persisted_native_session_id: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn handle_start_turn(
    state: Arc<AppState>,
    thread_id: ThreadId,
    turn_id: TurnId,
    prompt: String,
    harness_kind: HarnessKind,
    harness_id: Option<String>,
    model: Option<String>,
    interaction_mode: InteractionMode,
    starting_guard: Option<StartingSessionGuard>,
) -> bool {
    if is_turn_cancelled_durable(&state, &turn_id) {
        drop(starting_guard);
        complete_turn_cancelled_pre_dispatch(&state, thread_id, turn_id);
        return true;
    }

    let Some(ws_ctx) = prepare_turn_workspace(&state, &thread_id, &turn_id).await else {
        drop(starting_guard);
        return false;
    };

    if is_turn_cancelled_durable(&state, &turn_id) {
        drop(starting_guard);
        complete_turn_cancelled_pre_dispatch(&state, thread_id, turn_id);
        return true;
    }

    let matching_native_sid = HarnessKind::same_identity(
        ws_ctx.thread_harness,
        ws_ctx.thread_harness_id.as_deref(),
        harness_kind,
        harness_id.as_deref(),
    )
    .then(|| ws_ctx.persisted_native_session_id.clone())
    .flatten();
    let is_attached_resume = matching_native_sid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|sid| is_explicitly_attached_session(&state, &thread_id, sid));
    let retry_ctx = if is_attached_resume {
        None
    } else {
        ResumeRetryContext::maybe_new(
            matching_native_sid.as_deref(),
            &prompt,
            harness_kind,
            harness_id.as_deref(),
            &ws_ctx,
            interaction_mode,
            model.as_deref(),
        )
    };

    let (session, canary, resumed_fresh) = match acquire_or_replace_session(
        &state,
        &thread_id,
        harness_kind,
        harness_id.clone(),
        ws_ctx.path,
        ws_ctx.trust_mode,
        interaction_mode,
        model.clone(),
        matching_native_sid,
    )
    .await
    {
        Ok(triple) => triple,
        Err((code, detail)) => {
            drop(starting_guard);
            let msg = if is_attached_resume {
                match code {
                    RpcErrorCode::NotFound => {
                        "Attached CLI session was not found in this workspace; attach an existing session or start a new thread".to_owned()
                    }
                    RpcErrorCode::InvalidParams => {
                        "Attached CLI session cannot be resumed by this harness; start a new thread or use a harness that supports resume".to_owned()
                    }
                    _ if !detail.is_empty() => format!("Harness failed to start session: {detail}"),
                    _ => "Harness failed to start session".to_owned(),
                }
            } else if !detail.is_empty() {
                format!("Harness failed to start session: {detail}")
            } else {
                "Harness failed to start session".to_owned()
            };
            complete_turn_with_error(&state, thread_id, turn_id, code, &msg);
            return false;
        }
    };

    if resumed_fresh {
        emit_fresh_session_notice(&state, &thread_id, &turn_id);
    }

    dispatch_turn_on_session(
        state,
        thread_id,
        turn_id,
        prompt,
        harness_kind,
        harness_id,
        model,
        interaction_mode,
        session,
        canary,
        (!resumed_fresh).then_some(retry_ctx).flatten(),
        starting_guard,
    )
    .await
}

async fn prepare_turn_workspace(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    turn_id: &TurnId,
) -> Option<TurnWorkspaceContext> {
    let Some(ws_ctx) = load_turn_workspace_context(state, thread_id) else {
        complete_turn_with_error(
            state,
            thread_id.clone(),
            turn_id.clone(),
            RpcErrorCode::NotFound,
            "Workspace not found for turn",
        );
        return None;
    };
    if !check_untrusted_workspace_before_turn(
        state,
        thread_id,
        turn_id,
        &ws_ctx.workspace_id,
        ws_ctx.trust_mode,
        &ws_ctx.path,
    )
    .await
    {
        return None;
    }
    if let Err((code, msg)) = capture_and_persist_start_ref(state, &ws_ctx, turn_id).await {
        complete_turn_with_error(state, thread_id.clone(), turn_id.clone(), code, &msg);
        return None;
    }
    Some(ws_ctx)
}

fn emit_fresh_session_notice(state: &Arc<AppState>, thread_id: &ThreadId, turn_id: &TurnId) {
    let _ = state.append_and_broadcast_event(DomainEvent::TurnMessage {
        thread_id: thread_id.clone(),
        turn_id: turn_id.clone(),
        item_id: format!("sys_resume_reset_{turn_id}"),
        role: MessageRole::System,
        content: "Previous native session could not be resumed; started a fresh session."
            .to_owned(),
        created_at_ms: AppState::now_ms(),
    });
}

fn load_turn_workspace_context(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
) -> Option<TurnWorkspaceContext> {
    let store = state.store.lock().ok()?;
    let snap = store.load_domain_snapshot().ok()?;
    snap.threads.get(thread_id).and_then(|t| {
        snap.workspaces
            .get(&t.workspace_id)
            .map(|ws| TurnWorkspaceContext {
                workspace_id: ws.id.clone(),
                path: PathBuf::from(&ws.path),
                kind: ws.kind,
                trust_mode: ws.trust_mode,
                has_git_metadata: ws.branch.is_some() || ws.base_ref.is_some(),
                thread_harness: t.harness,
                thread_harness_id: t.harness_id.clone(),
                persisted_native_session_id: t.native_session_id.clone(),
            })
    })
}

async fn check_untrusted_workspace_before_turn(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    turn_id: &TurnId,
    workspace_id: &WorkspaceId,
    trust_mode: TrustMode,
    workspace_path: &Path,
) -> bool {
    let path_for_scan = workspace_path.to_path_buf();
    let fp = tokio::task::spawn_blocking(move || scan_workspace_config_fingerprint(&path_for_scan))
        .await;
    let Ok(fp) = fp else {
        let detail = "Workspace config fingerprint scan failed".to_owned();
        let _ = state.append_and_broadcast_event(DomainEvent::SecurityBlocked {
            thread_id: thread_id.clone(),
            turn_id: Some(turn_id.clone()),
            reason_code: "untrusted_workspace_config".to_owned(),
            detail_summary: detail.clone(),
            occurred_at_ms: AppState::now_ms(),
        });
        complete_turn_with_error(
            state,
            thread_id.clone(),
            turn_id.clone(),
            RpcErrorCode::Forbidden,
            &detail,
        );
        return false;
    };
    if fp.truncated {
        let detail = "Workspace config scan exceeded 4,096-entry or 16 MiB verification cap; remove oversized config entries (such as node_modules) before running turns".to_owned();
        let _ = state.append_and_broadcast_event(DomainEvent::SecurityBlocked {
            thread_id: thread_id.clone(),
            turn_id: Some(turn_id.clone()),
            reason_code: "untrusted_workspace_config".to_owned(),
            detail_summary: detail.clone(),
            occurred_at_ms: AppState::now_ms(),
        });
        complete_turn_with_error(
            state,
            thread_id.clone(),
            turn_id.clone(),
            RpcErrorCode::Forbidden,
            &detail,
        );
        return false;
    }
    if fp.detected_configs.is_empty() {
        return true;
    }

    if trust_mode == TrustMode::NativeLocal {
        let granted = state
            .store
            .lock()
            .ok()
            .and_then(|s| s.get_workspace_trust_grant(workspace_id).ok().flatten());
        if matches!(granted, Some((ref d, _)) if d == &fp.config_digest) {
            return true;
        }
    }

    let detail = format!(
        "Workspace config trust required (digest {}): {}",
        fp.config_digest,
        fp.detected_configs.join(", ")
    );
    let _ = state.append_and_broadcast_event(DomainEvent::SecurityBlocked {
        thread_id: thread_id.clone(),
        turn_id: Some(turn_id.clone()),
        reason_code: "untrusted_workspace_config".to_owned(),
        detail_summary: detail.clone(),
        occurred_at_ms: AppState::now_ms(),
    });
    complete_turn_with_error(
        state,
        thread_id.clone(),
        turn_id.clone(),
        RpcErrorCode::Forbidden,
        &detail,
    );
    false
}

struct ResumeRetryContext {
    resume_session_id: String,
    prompt: String,
    harness_kind: HarnessKind,
    harness_id: Option<String>,
    workspace_path: PathBuf,
    trust_mode: TrustMode,
    interaction_mode: InteractionMode,
    model: Option<String>,
}

impl ResumeRetryContext {
    fn maybe_new(
        native_session_id: Option<&str>,
        prompt: &str,
        harness_kind: HarnessKind,
        harness_id: Option<&str>,
        ws_ctx: &TurnWorkspaceContext,
        interaction_mode: InteractionMode,
        model: Option<&str>,
    ) -> Option<Self> {
        native_session_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|sid| Self {
                resume_session_id: sid.to_owned(),
                prompt: prompt.to_owned(),
                harness_kind,
                harness_id: harness_id.map(ToOwned::to_owned),
                workspace_path: ws_ctx.path.clone(),
                trust_mode: ws_ctx.trust_mode,
                interaction_mode,
                model: model.map(ToOwned::to_owned),
            })
    }
}

fn is_explicitly_attached_session(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    resume_id: &str,
) -> bool {
    state
        .store
        .lock()
        .ok()
        .and_then(|store| {
            store
                .is_thread_explicitly_attached(thread_id, resume_id)
                .ok()
        })
        .unwrap_or(true)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_turn_on_session(
    state: Arc<AppState>,
    thread_id: ThreadId,
    turn_id: TurnId,
    prompt: String,
    harness_kind: HarnessKind,
    harness_id: Option<String>,
    model: Option<String>,
    interaction_mode: InteractionMode,
    session: Arc<dyn HarnessSession>,
    canary: String,
    retry_ctx: Option<ResumeRetryContext>,
    starting_guard: Option<StartingSessionGuard>,
) -> bool {
    if is_turn_cancelled_durable(&state, &turn_id) {
        if let Ok(mut guard) = state.active_sessions.lock() {
            guard.insert(
                thread_id.clone(),
                ActiveHarnessEntry {
                    harness: harness_kind,
                    harness_id,
                    model,
                    session,
                    canary,
                    active_turn_id: None,
                },
            );
        }
        drop(starting_guard);
        complete_turn_cancelled_pre_dispatch(&state, thread_id, turn_id);
        return true;
    }

    if let Ok(mut guard) = state.active_sessions.lock() {
        guard.insert(
            thread_id.clone(),
            ActiveHarnessEntry {
                harness: harness_kind,
                harness_id,
                model: model.clone(),
                session: Arc::clone(&session),
                canary: canary.clone(),
                active_turn_id: Some(turn_id.clone()),
            },
        );
    }

    // Subscribe BEFORE sending the turn so zero emitted events can be missed.
    // `dispatch_turn_on_session` exclusively owns `retry_ctx` until `send_turn` returns `Ok(())`,
    // then hands it to `pump_turn_events` over `send_done_tx` (zero dual-retry race).
    let rx = session.events();
    let priority = state.thread_priority(&thread_id);
    let (send_done_tx, send_done_rx) =
        tokio::sync::oneshot::channel::<Option<ResumeRetryContext>>();
    let pump_handle = tokio::spawn(pump_turn_events(
        Arc::clone(&state),
        thread_id.clone(),
        turn_id.clone(),
        Arc::clone(&session),
        canary,
        priority,
        Some(send_done_rx),
        rx,
    ));

    let req = TurnRequest {
        turn_id: turn_id.clone(),
        prompt,
        interaction_mode,
        model,
    };
    let send_res = session.send_turn(req).await;
    if let Err(err) = send_res {
        // Drop `send_done_tx` before aborting and awaiting the pump so zero concurrent retry or
        // terminal commit can race `dispatch_turn_on_session`.
        drop(send_done_tx);
        pump_handle.abort();
        let _ = pump_handle.await;
        if matches!(err, HarnessError::SessionNotFound(_))
            && let Some(ctx) = retry_ctx
        {
            return retry_on_send_turn_not_found(
                state,
                thread_id,
                turn_id,
                session,
                ctx,
                priority,
                starting_guard,
            )
            .await;
        }
        // Hold `starting_guard` until AFTER `send_turn` and any immediate stale-resume retry
        // finish so queued steers never overtake initial dispatch.
        drop(starting_guard);
        let evicted = remove_active_session_if_match(&state, &thread_id, &session);
        if let Some(entry) = evicted {
            let _ = entry.session.close().await;
        } else {
            let _ = session.close().await;
        }
        complete_turn_with_error(
            &state,
            thread_id,
            turn_id,
            err.rpc_code(),
            "Harness failed to dispatch turn",
        );
        return false;
    }
    let _ = send_done_tx.send(retry_ctx);
    drop(starting_guard);

    // Close the micro-race window if Cancel arrived concurrently with `send_turn`.
    if is_turn_cancelled_durable(&state, &turn_id) {
        let _ = session.interrupt(&turn_id, None).await;
    }

    true
}

async fn retry_on_send_turn_not_found(
    state: Arc<AppState>,
    thread_id: ThreadId,
    turn_id: TurnId,
    dead_session: Arc<dyn HarnessSession>,
    ctx: ResumeRetryContext,
    priority: PriorityClass,
    starting_guard: Option<StartingSessionGuard>,
) -> bool {
    let outcome =
        retry_turn_with_fresh_session(&state, &thread_id, &turn_id, &dead_session, ctx).await;
    drop(starting_guard);
    match outcome {
        Ok(RetryFreshOutcome::Started {
            session: new_session,
            canary: new_canary,
            rx: new_rx,
        }) => {
            tokio::spawn(pump_turn_events(
                state,
                thread_id,
                turn_id,
                new_session,
                new_canary,
                priority,
                None,
                new_rx,
            ));
            true
        }
        Ok(RetryFreshOutcome::Cancelled) => {
            clear_active_turn_if_match(&state, &thread_id, &turn_id);
            complete_turn_cancelled_pre_dispatch(&state, thread_id, turn_id);
            true
        }
        Err(code) => {
            fail_after_resume_retry(&state, thread_id, turn_id, code);
            false
        }
    }
}

/// Captures and persists `turns.start_ref` BEFORE dispatching a turn on any Git workspace.
/// Non-Git `LocalDir` workspaces without Git metadata or `.git` skip `start_ref`; all Git
/// workspaces fail closed if `HEAD` cannot be resolved or persisted to SQLite.
async fn capture_and_persist_start_ref(
    state: &Arc<AppState>,
    ws: &TurnWorkspaceContext,
    turn_id: &TurnId,
) -> Result<(), (RpcErrorCode, String)> {
    let path = ws.path.clone();
    let kind = ws.kind;
    let has_git_metadata = ws.has_git_metadata;

    let head_lookup =
        tokio::task::spawn_blocking(move || -> Result<Option<String>, (RpcErrorCode, String)> {
            if !path.is_dir() {
                return Err((
                    RpcErrorCode::NotFound,
                    "workspace directory does not exist".to_owned(),
                ));
            }

            let expects_git = match kind {
                WorkspaceKind::GitWorktree => match probe_git_repo(&path) {
                    GitProbe::Repo { .. } => true,
                    GitProbe::NotRepo => {
                        return Err((
                            RpcErrorCode::Conflict,
                            "git_worktree workspace is not inside a git repository".to_owned(),
                        ));
                    }
                    GitProbe::Error(msg) => {
                        return Err((git_probe_error_code(&msg), msg));
                    }
                },
                WorkspaceKind::LocalDir => match probe_git_repo(&path) {
                    GitProbe::Repo { .. } => true,
                    GitProbe::NotRepo => {
                        if has_git_metadata || path.join(".git").exists() {
                            return Err((
                                RpcErrorCode::Conflict,
                                "expected git repository metadata (.git) is missing or corrupted"
                                    .to_owned(),
                            ));
                        }
                        false
                    }
                    GitProbe::Error(msg) => {
                        return Err((git_probe_error_code(&msg), msg));
                    }
                },
                WorkspaceKind::ContainerSandbox | WorkspaceKind::CloudOrb => {
                    return Err((
                        RpcErrorCode::InvalidParams,
                        "sandbox workspace runtimes are enabled in Phase 3".to_owned(),
                    ));
                }
            };

            if !expects_git {
                return Ok(None);
            }

            match current_head(&path) {
                Ok(Some(sha)) => Ok(Some(sha)),
                Ok(None) => Err((
                    RpcErrorCode::Conflict,
                    "git workspace has no resolvable HEAD commit for turn start_ref".to_owned(),
                )),
                Err(err) => Err((
                    err.rpc_code(),
                    format!("failed to resolve starting git HEAD: {err}"),
                )),
            }
        })
        .await
        .map_err(|_| {
            (
                RpcErrorCode::InternalError,
                "git start_ref lookup task panicked".to_owned(),
            )
        })??;

    if let Some(head_sha) = head_lookup {
        let mut store = state.store.lock().map_err(|_| {
            (
                RpcErrorCode::InternalError,
                "store lock poisoned while persisting turn start_ref".to_owned(),
            )
        })?;
        store
            .set_turn_start_ref(turn_id, &head_sha)
            .map_err(|err| {
                (
                    RpcErrorCode::InternalError,
                    format!("failed to persist turn start_ref: {err}"),
                )
            })?;
    }

    Ok(())
}

fn harness_start_error_message(err: &HarnessError) -> &'static str {
    match err {
        HarnessError::Unavailable(msg)
        | HarnessError::SessionNotFound(msg)
        | HarnessError::InvalidConfig(msg)
        | HarnessError::Protocol(msg)
        | HarnessError::Unsupported(msg) => msg,
        HarnessError::Closed => "harness session closed before starting",
        HarnessError::Io(_) => "harness process I/O error while starting session",
    }
}

#[allow(clippy::too_many_arguments)]
async fn acquire_or_replace_session(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    harness_kind: HarnessKind,
    harness_id: Option<String>,
    workspace_path: PathBuf,
    trust_mode: TrustMode,
    interaction_mode: InteractionMode,
    model: Option<String>,
    persisted_native_session_id: Option<String>,
) -> Result<(Arc<dyn HarnessSession>, String, bool), (RpcErrorCode, String)> {
    let (reusable, stale_to_close, fallback_native_id) = match state.active_sessions.lock() {
        Ok(mut guard) => match guard.get(thread_id) {
            Some(entry)
                if !entry.session.is_closed()
                    && HarnessKind::same_identity(
                        entry.harness,
                        entry.harness_id.as_deref(),
                        harness_kind,
                        harness_id.as_deref(),
                    )
                    && entry.model == model
                    && entry.session.interaction_mode() == interaction_mode =>
            {
                (
                    Some((Arc::clone(&entry.session), entry.canary.clone())),
                    None,
                    None,
                )
            }
            Some(_) => {
                let removed = guard.remove(thread_id);
                let live_sid = removed.as_ref().and_then(|e| {
                    let model_cleared = e.model.is_some() && model.is_none();
                    (!model_cleared
                        && HarnessKind::same_identity(
                            e.harness,
                            e.harness_id.as_deref(),
                            harness_kind,
                            harness_id.as_deref(),
                        ))
                    .then(|| e.session.native_session_id())
                    .flatten()
                });
                (None, removed, live_sid)
            }
            None => (None, None, None),
        },
        Err(_) => return Err((RpcErrorCode::InternalError, String::new())),
    };

    if let Some(old_entry) = stale_to_close {
        let _ = old_entry.session.close().await;
    }

    if let Some((sess, canary)) = reusable {
        return Ok((sess, canary, false));
    }

    let resume_session_id = persisted_native_session_id.or(fallback_native_id);
    let canary =
        generate_canary_token().map_err(|_| (RpcErrorCode::InternalError, String::new()))?;
    let adapter = state
        .harnesses
        .resolve(harness_kind, harness_id.as_deref())
        .map_err(|err| (err.rpc_code(), harness_start_error_message(&err).to_owned()))?;
    let (boxed, resumed_fresh) = start_with_resume_fallback(
        state,
        thread_id,
        adapter,
        workspace_path,
        trust_mode,
        interaction_mode,
        model,
        resume_session_id,
        canary.clone(),
    )
    .await?;
    if let Some(sid) = boxed.native_session_id()
        && let Ok(mut store) = state.store.lock()
    {
        let _ = store.set_thread_native_session_id(thread_id, &sid);
    }
    state.set_thread_canary(thread_id.clone(), canary.clone());
    Ok((Arc::from(boxed), canary, resumed_fresh))
}

#[allow(clippy::too_many_arguments)]
async fn start_with_resume_fallback(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    adapter: Arc<dyn oap_harness::Harness>,
    workspace_path: PathBuf,
    trust_mode: TrustMode,
    interaction_mode: InteractionMode,
    model: Option<String>,
    resume_session_id: Option<String>,
    canary: String,
) -> Result<(Box<dyn HarnessSession>, bool), (RpcErrorCode, String)> {
    let resume_id_for_check = resume_session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let had_resume_id = resume_id_for_check.is_some();
    let cfg = HarnessSessionConfig {
        thread_id: thread_id.clone(),
        workspace_path: workspace_path.clone(),
        trust_mode,
        interaction_mode,
        model: model.clone(),
        native_session_id: resume_session_id,
        canary_token: Some(canary.clone()),
    };
    match adapter.start(cfg).await {
        Ok(sess) => Ok((sess, false)),
        // Only clear persisted native session continuity on explicit session-not-found errors,
        // or on Unsupported resume for legacy non-attached threads whose prior build saved an ID
        // before loadSession gating existed. Explicitly attached threads MUST fail closed.
        Err(err)
            if had_resume_id
                && matches!(
                    err,
                    HarnessError::SessionNotFound(_) | HarnessError::Unsupported(_)
                ) =>
        {
            let explicitly_attached = match resume_id_for_check.as_deref() {
                Some(resume_id) => is_explicitly_attached_session(state, thread_id, resume_id),
                None => true,
            };
            if explicitly_attached {
                return Err((err.rpc_code(), harness_start_error_message(&err).to_owned()));
            }
            if let Ok(mut store) = state.store.lock() {
                let _ = store.clear_thread_native_session_id(thread_id);
            }
            let fresh_cfg = HarnessSessionConfig {
                thread_id: thread_id.clone(),
                workspace_path,
                trust_mode,
                interaction_mode,
                model,
                native_session_id: None,
                canary_token: Some(canary),
            };
            let sess = adapter
                .start(fresh_cfg)
                .await
                .map_err(|e| (e.rpc_code(), harness_start_error_message(&e).to_owned()))?;
            Ok((sess, true))
        }
        Err(err) => Err((err.rpc_code(), harness_start_error_message(&err).to_owned())),
    }
}

fn is_turn_cancelled_durable(state: &Arc<AppState>, turn_id: &TurnId) -> bool {
    state
        .store
        .lock()
        .ok()
        .and_then(|s| s.is_turn_cancelled(turn_id).ok())
        .unwrap_or(false)
}

fn clear_active_turn_if_match(state: &Arc<AppState>, thread_id: &ThreadId, turn_id: &TurnId) {
    if let Ok(mut guard) = state.active_sessions.lock()
        && let Some(entry) = guard.get_mut(thread_id)
        && entry.active_turn_id.as_ref() == Some(turn_id)
    {
        entry.active_turn_id = None;
    }
}

fn remove_active_session_if_match(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    session: &Arc<dyn HarnessSession>,
) -> Option<ActiveHarnessEntry> {
    let mut guard = state.active_sessions.lock().ok()?;
    let matches = guard
        .get(thread_id)
        .is_some_and(|entry| Arc::ptr_eq(&entry.session, session));
    if matches {
        guard.remove(thread_id)
    } else {
        None
    }
}

struct FinalizedAssistantMessage {
    content: String,
    created_at_ms: u64,
}

struct DeltaSegment {
    key: (String, TurnDeltaChannel),
    scanner: Option<StreamingSecretBackstop>,
    buffered: String,
    finalized_message: Option<FinalizedAssistantMessage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessEventError {
    Security(&'static str),
    Persist,
}

struct TurnStreamScanners {
    canary: String,
    priority: PriorityClass,
    /// Single insertion-ordered list uniting per-item scanners and buffered output so scanner
    /// holdbacks (e.g. single-byte `"B"` before `"Final answer."`) never reorder durable output.
    segments: Vec<DeltaSegment>,
    /// Trailing `'-'` count (0..=4) carried across soft tool-call flushes per `(item_id, channel)`
    /// so split opening PEM headers still redact without duplicating emitted dashes.
    carried_pem_dashes: HashMap<(String, TurnDeltaChannel), usize>,
    stdout_scanner: StreamingSecretBackstop,
    stderr_scanner: StreamingSecretBackstop,
}

impl TurnStreamScanners {
    fn new(canary: String, priority: PriorityClass) -> Self {
        Self {
            segments: Vec::new(),
            carried_pem_dashes: HashMap::new(),
            stdout_scanner: StreamingSecretBackstop::new(Some(canary.clone())),
            stderr_scanner: StreamingSecretBackstop::new(Some(canary.clone())),
            canary,
            priority,
        }
    }

    fn scan_text(
        &self,
        state: &Arc<AppState>,
        thread_id: &ThreadId,
        turn_id: &TurnId,
        text: String,
    ) -> Result<String, &'static str> {
        match state.secret_backstop.scan(&text, Some(&self.canary)) {
            ScanOutcome::Clean => Ok(text),
            ScanOutcome::Redacted {
                scrubbed,
                reason_code,
            } => {
                if self.priority == PriorityClass::Chore {
                    return Err(reason_code);
                }
                emit_security_redacted(state, thread_id, turn_id, reason_code);
                Ok(scrubbed)
            }
            ScanOutcome::CanaryBlocked { reason_code } => Err(reason_code),
        }
    }

    fn scan_opt_text(
        &self,
        state: &Arc<AppState>,
        thread_id: &ThreadId,
        turn_id: &TurnId,
        opt: Option<String>,
    ) -> Result<Option<String>, &'static str> {
        match opt {
            Some(s) => self.scan_text(state, thread_id, turn_id, s).map(Some),
            None => Ok(None),
        }
    }

    fn ensure_segment_idx(&mut self, key: &(String, TurnDeltaChannel)) -> usize {
        if let Some(idx) = self
            .segments
            .iter()
            .position(|s| &s.key == key && s.finalized_message.is_none())
        {
            idx
        } else {
            let idx = self.segments.len();
            let carried = self.carried_pem_dashes.remove(key).unwrap_or(0);
            self.segments.push(DeltaSegment {
                key: key.clone(),
                scanner: Some(StreamingSecretBackstop::with_carried_pem_dashes(
                    Some(self.canary.clone()),
                    carried,
                )),
                buffered: String::new(),
                finalized_message: None,
            });
            idx
        }
    }

    fn push_delta(
        &mut self,
        state: &Arc<AppState>,
        thread_id: &ThreadId,
        turn_id: &TurnId,
        item_id: String,
        channel: TurnDeltaChannel,
        delta: &str,
    ) -> Result<(), &'static str> {
        let key = (item_id, channel);
        let idx = self.ensure_segment_idx(&key);
        let scanner = self.segments[idx].scanner.get_or_insert_with(|| {
            let carried = self.carried_pem_dashes.remove(&key).unwrap_or(0);
            StreamingSecretBackstop::with_carried_pem_dashes(Some(self.canary.clone()), carried)
        });
        let outcome = scanner.push(&state.secret_backstop, delta);
        handle_stream_delta_outcome(
            state,
            thread_id,
            turn_id,
            self.priority,
            Some(key),
            outcome,
            &mut self.segments[idx].buffered,
        )
    }

    fn flush_segment_scanner(
        &mut self,
        idx: usize,
        state: &Arc<AppState>,
        thread_id: &ThreadId,
        turn_id: &TurnId,
    ) -> Result<(), &'static str> {
        let Some(mut scanner) = self.segments[idx].scanner.take() else {
            return Ok(());
        };
        let key = self.segments[idx].key.clone();
        let outcome = scanner.flush(&state.secret_backstop);
        handle_stream_delta_outcome(
            state,
            thread_id,
            turn_id,
            self.priority,
            Some(key),
            outcome,
            &mut self.segments[idx].buffered,
        )
    }

    /// Flushes and removes ONLY scanners belonging to `item_id` so concurrent items/tools keep
    /// their independent overlap tails and open-PEM-block state intact.
    fn flush_item(
        &mut self,
        state: &Arc<AppState>,
        thread_id: &ThreadId,
        turn_id: &TurnId,
        item_id: &str,
    ) -> Result<(), &'static str> {
        for idx in 0..self.segments.len() {
            if self.segments[idx].key.0 == item_id {
                self.flush_segment_scanner(idx, state, thread_id, turn_id)?;
            }
        }
        Ok(())
    }

    /// Records a finalized authoritative `AssistantMessage` in FIFO order without flushing any
    /// earlier concurrent item's open scanner (preserving split-secret and open-PEM state), then
    /// drains only the contiguous ready prefix at index `0`.
    fn record_and_drain_assistant_message(
        &mut self,
        state: &Arc<AppState>,
        thread_id: &ThreadId,
        turn_id: &TurnId,
        item_id: &str,
        safe_content: String,
        created_at_ms: u64,
    ) -> Result<(), ProcessEventError> {
        let finalized = FinalizedAssistantMessage {
            content: safe_content,
            created_at_ms,
        };
        self.carried_pem_dashes.retain(|k, _| k.0 != item_id);
        if let Some(seg) = self.segments.iter_mut().find(|s| {
            s.key.0 == item_id && s.key.1 == TurnDeltaChannel::Text && s.finalized_message.is_none()
        }) {
            seg.scanner = None;
            seg.buffered.clear();
            seg.finalized_message = Some(finalized);
        } else {
            self.segments.push(DeltaSegment {
                key: (item_id.to_owned(), TurnDeltaChannel::Text),
                scanner: None,
                buffered: String::new(),
                finalized_message: Some(finalized),
            });
        }

        let mut idx = 0;
        while idx < self.segments.len() {
            if self.segments[idx].key.1 == TurnDeltaChannel::Reasoning {
                if self.segments[idx].scanner.is_none() && self.segments[idx].key.0 == item_id {
                    self.persist_segment_at(idx, state, thread_id, turn_id)?;
                    continue;
                }
                idx += 1;
                continue;
            }
            if self.segments[idx].finalized_message.is_some() {
                self.persist_segment_at(idx, state, thread_id, turn_id)?;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn persist_segment_at(
        &mut self,
        idx: usize,
        state: &Arc<AppState>,
        thread_id: &ThreadId,
        turn_id: &TurnId,
    ) -> Result<(), ProcessEventError> {
        let event = if let Some(ref msg) = self.segments[idx].finalized_message {
            Some(DomainEvent::TurnMessage {
                thread_id: thread_id.clone(),
                turn_id: turn_id.clone(),
                item_id: self.segments[idx].key.0.clone(),
                role: MessageRole::Assistant,
                content: msg.content.clone(),
                created_at_ms: msg.created_at_ms,
            })
        } else if !self.segments[idx].buffered.is_empty() {
            Some(DomainEvent::TurnDelta {
                thread_id: thread_id.clone(),
                turn_id: turn_id.clone(),
                item_id: self.segments[idx].key.0.clone(),
                channel: self.segments[idx].key.1,
                delta: self.segments[idx].buffered.clone(),
            })
        } else {
            None
        };
        if let Some(ev) = event
            && let Err(err) = state.append_and_broadcast_event(ev)
        {
            eprintln!(
                "oap-server: failed to persist buffered turn output for {thread_id}/{turn_id}: {err}"
            );
            return Err(ProcessEventError::Persist);
        }
        self.segments.remove(idx);
        Ok(())
    }

    /// Flushes and durably persists pending non-PEM text segments in exact insertion order right
    /// before emitting a tool call so interleaved `text -> tool -> text` transcripts reload in
    /// chronological order without breaking another concurrent item's open PEM scanner state.
    fn flush_before_tool(
        &mut self,
        state: &Arc<AppState>,
        thread_id: &ThreadId,
        turn_id: &TurnId,
    ) -> Result<(), ProcessEventError> {
        for idx in 0..self.segments.len() {
            if self.segments[idx].key.1 == TurnDeltaChannel::Text
                && self.segments[idx].scanner.is_some()
                && !self.segments[idx]
                    .scanner
                    .as_ref()
                    .is_some_and(StreamingSecretBackstop::has_open_pem_state)
            {
                let carry = self.segments[idx]
                    .scanner
                    .as_ref()
                    .map_or(0, StreamingSecretBackstop::trailing_pem_dashes_for_carry);
                let key = self.segments[idx].key.clone();
                self.flush_segment_scanner(idx, state, thread_id, turn_id)
                    .map_err(ProcessEventError::Security)?;
                if carry > 0 {
                    self.carried_pem_dashes.insert(key, carry);
                } else {
                    self.carried_pem_dashes.remove(&key);
                }
            }
        }
        self.persist_segments(state, thread_id, turn_id, true, true)
    }

    /// Flushes all remaining delta and command output scanners at turn end or stream EOF and
    /// persists one durable `DomainEvent::TurnDelta` per unfinalized `(item_id, channel)` in exact
    /// insertion order. Entries are removed only AFTER persistence succeeds.
    fn flush_all(
        &mut self,
        state: &Arc<AppState>,
        thread_id: &ThreadId,
        turn_id: &TurnId,
    ) -> Result<(), ProcessEventError> {
        self.carried_pem_dashes.clear();
        for idx in 0..self.segments.len() {
            self.flush_segment_scanner(idx, state, thread_id, turn_id)
                .map_err(ProcessEventError::Security)?;
        }
        for (stream, scanner) in [
            (CommandOutputStream::Stdout, &mut self.stdout_scanner),
            (CommandOutputStream::Stderr, &mut self.stderr_scanner),
        ] {
            let outcome = scanner.flush(&state.secret_backstop);
            handle_stream_cmd_outcome(state, thread_id, turn_id, self.priority, stream, outcome)
                .map_err(ProcessEventError::Security)?;
        }
        self.persist_segments(state, thread_id, turn_id, false, false)
    }

    fn persist_segments(
        &mut self,
        state: &Arc<AppState>,
        thread_id: &ThreadId,
        turn_id: &TurnId,
        text_only: bool,
        skip_open_pem: bool,
    ) -> Result<(), ProcessEventError> {
        let mut idx = 0;
        while idx < self.segments.len() {
            if (text_only && self.segments[idx].key.1 != TurnDeltaChannel::Text)
                || (skip_open_pem
                    && self.segments[idx]
                        .scanner
                        .as_ref()
                        .is_some_and(StreamingSecretBackstop::has_open_pem_state))
            {
                idx += 1;
                continue;
            }
            self.persist_segment_at(idx, state, thread_id, turn_id)?;
        }
        Ok(())
    }
}

fn handle_stream_delta_outcome(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    turn_id: &TurnId,
    priority: PriorityClass,
    key: Option<(String, TurnDeltaChannel)>,
    outcome: StreamScanOutcome,
    buffered: &mut String,
) -> Result<(), &'static str> {
    match outcome {
        StreamScanOutcome::Clean { emit } => {
            if !emit.is_empty()
                && let Some((item_id, channel)) = key
            {
                state.hub.broadcast_turn_delta(&TurnDeltaFrame {
                    thread_id: thread_id.clone(),
                    turn_id: turn_id.clone(),
                    item_id,
                    channel,
                    delta: emit.clone(),
                    created_at_ms: AppState::now_ms(),
                });
                buffered.push_str(&emit);
            }
            Ok(())
        }
        StreamScanOutcome::Redacted { emit, reason_code } => {
            if priority == PriorityClass::Chore {
                return Err(reason_code);
            }
            emit_security_redacted(state, thread_id, turn_id, reason_code);
            if !emit.is_empty()
                && let Some((item_id, channel)) = key
            {
                state.hub.broadcast_turn_delta(&TurnDeltaFrame {
                    thread_id: thread_id.clone(),
                    turn_id: turn_id.clone(),
                    item_id,
                    channel,
                    delta: emit.clone(),
                    created_at_ms: AppState::now_ms(),
                });
                buffered.push_str(&emit);
            }
            Ok(())
        }
        StreamScanOutcome::CanaryBlocked { reason_code } => Err(reason_code),
    }
}

fn handle_stream_cmd_outcome(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    turn_id: &TurnId,
    priority: PriorityClass,
    stream: CommandOutputStream,
    outcome: StreamScanOutcome,
) -> Result<(), &'static str> {
    match outcome {
        StreamScanOutcome::Clean { emit } => {
            if !emit.is_empty() {
                state.command_output_hub.publish(CommandOutputChunk {
                    thread_id: thread_id.clone(),
                    turn_id: turn_id.clone(),
                    stream,
                    data: emit,
                });
            }
            Ok(())
        }
        StreamScanOutcome::Redacted { emit, reason_code } => {
            if priority == PriorityClass::Chore {
                return Err(reason_code);
            }
            emit_security_redacted(state, thread_id, turn_id, reason_code);
            if !emit.is_empty() {
                state.command_output_hub.publish(CommandOutputChunk {
                    thread_id: thread_id.clone(),
                    turn_id: turn_id.clone(),
                    stream,
                    data: emit,
                });
            }
            Ok(())
        }
        StreamScanOutcome::CanaryBlocked { reason_code } => Err(reason_code),
    }
}

fn emit_security_redacted(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    turn_id: &TurnId,
    reason_code: &'static str,
) {
    let _ = state.append_and_broadcast_event(DomainEvent::SecurityRedacted {
        thread_id: thread_id.clone(),
        turn_id: Some(turn_id.clone()),
        reason_code: reason_code.to_owned(),
        detail_summary: "SecretBackstop scrubbed sensitive token from output".to_owned(),
        occurred_at_ms: AppState::now_ms(),
    });
}

async fn abort_turn_for_security(
    state: &Arc<AppState>,
    session: &Arc<dyn HarnessSession>,
    thread_id: &ThreadId,
    turn_id: &TurnId,
    reason_code: &'static str,
    priority: PriorityClass,
) {
    let _ = session
        .interrupt(turn_id, Some(format!("security_blocked:{reason_code}")))
        .await;
    clear_active_turn_if_match(state, thread_id, turn_id);

    let detail = if reason_code == "canary_exfiltration" {
        "Honey-token canary detected; turn aborted fail-closed".to_owned()
    } else if priority == PriorityClass::Chore {
        "Sensitive secret detected during Chore execution; turn aborted fail-closed".to_owned()
    } else {
        "Execution blocked by security boundary".to_owned()
    };

    let _ = state.append_and_broadcast_event(DomainEvent::SecurityBlocked {
        thread_id: thread_id.clone(),
        turn_id: Some(turn_id.clone()),
        reason_code: reason_code.to_owned(),
        detail_summary: detail,
        occurred_at_ms: AppState::now_ms(),
    });

    // Committing `TurnCompletionStatus::Failed` with `RpcErrorCode::Forbidden` marks the turn
    // terminally failed and emits ZERO `CaptureCheckpoint` outbox effects (skipping tainted
    // patch capture cleanly).
    complete_turn_with_error(
        state,
        thread_id.clone(),
        turn_id.clone(),
        RpcErrorCode::Forbidden,
        "Turn aborted by security boundary",
    );
}

async fn await_send_handoff(
    send_done_rx: &mut Option<tokio::sync::oneshot::Receiver<Option<ResumeRetryContext>>>,
    retry_ctx: &mut Option<ResumeRetryContext>,
) -> bool {
    if let Some(rx) = send_done_rx.take() {
        if let Ok(ctx) = rx.await {
            *retry_ctx = ctx;
            true
        } else {
            false
        }
    } else {
        true
    }
}

#[allow(clippy::too_many_arguments)]
async fn pump_turn_events(
    state: Arc<AppState>,
    thread_id: ThreadId,
    expected_turn_id: TurnId,
    mut session: Arc<dyn HarnessSession>,
    canary: String,
    priority: PriorityClass,
    mut send_done_rx: Option<tokio::sync::oneshot::Receiver<Option<ResumeRetryContext>>>,
    mut rx: broadcast::Receiver<HarnessEvent>,
) {
    let mut scanners = TurnStreamScanners::new(canary, priority);
    let mut retry_ctx: Option<ResumeRetryContext> = None;
    let mut saw_turn_progress = false;
    let mut persist_failed = false;

    loop {
        match rx.recv().await {
            Ok(event) => {
                if !event_matches_turn(&event, &expected_turn_id) {
                    continue;
                }
                if !matches!(event, HarnessEvent::TurnCompleted { .. }) {
                    saw_turn_progress = true;
                }
                let is_terminal = matches!(event, HarnessEvent::TurnCompleted { .. });
                if is_terminal && !await_send_handoff(&mut send_done_rx, &mut retry_ctx).await {
                    break;
                }
                let is_pre_init_not_found = is_not_found_failure(&event);
                if is_pre_init_not_found
                    && !saw_turn_progress
                    && let Some(ctx) = retry_ctx.take()
                {
                    if let Some((new_session, new_rx, new_scanners)) = attempt_fresh_session_retry(
                        &state,
                        &thread_id,
                        &expected_turn_id,
                        &session,
                        ctx,
                        priority,
                    )
                    .await
                    {
                        session = new_session;
                        rx = new_rx;
                        scanners = new_scanners;
                        continue;
                    }
                    break;
                }
                if is_terminal {
                    if !is_pre_init_not_found {
                        persist_live_native_session_id(&state, &thread_id, &session);
                    }
                    clear_active_turn_if_match(&state, &thread_id, &expected_turn_id);
                }
                match process_harness_event(
                    &state,
                    &thread_id,
                    &expected_turn_id,
                    &mut scanners,
                    &mut persist_failed,
                    event,
                ) {
                    Err(ProcessEventError::Security(reason_code)) => {
                        abort_turn_for_security(
                            &state,
                            &session,
                            &thread_id,
                            &expected_turn_id,
                            reason_code,
                            priority,
                        )
                        .await;
                        break;
                    }
                    Err(ProcessEventError::Persist) => {
                        persist_failed = true;
                    }
                    Ok(()) => {}
                }
                if is_terminal {
                    break;
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {}
            Err(broadcast::error::RecvError::Closed) => {
                if !await_send_handoff(&mut send_done_rx, &mut retry_ctx).await {
                    break;
                }
                handle_pump_channel_closed(
                    &state,
                    &session,
                    &thread_id,
                    &expected_turn_id,
                    &mut scanners,
                    &mut persist_failed,
                    priority,
                )
                .await;
                break;
            }
        }
    }
}

fn is_not_found_failure(event: &HarnessEvent) -> bool {
    matches!(
        event,
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Failed,
            error_code: Some(RpcErrorCode::NotFound),
            ..
        }
    )
}

fn persist_live_native_session_id(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    session: &Arc<dyn HarnessSession>,
) {
    if let Some(sid) = session.native_session_id()
        && let Ok(mut store) = state.store.lock()
    {
        let _ = store.set_thread_native_session_id(thread_id, &sid);
    }
}

async fn attempt_fresh_session_retry(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    expected_turn_id: &TurnId,
    session: &Arc<dyn HarnessSession>,
    ctx: ResumeRetryContext,
    priority: PriorityClass,
) -> Option<(
    Arc<dyn HarnessSession>,
    broadcast::Receiver<HarnessEvent>,
    TurnStreamScanners,
)> {
    match retry_turn_with_fresh_session(state, thread_id, expected_turn_id, session, ctx).await {
        Ok(RetryFreshOutcome::Started {
            session: new_session,
            canary: new_canary,
            rx: new_rx,
        }) => Some((
            new_session,
            new_rx,
            TurnStreamScanners::new(new_canary, priority),
        )),
        Ok(RetryFreshOutcome::Cancelled) => {
            clear_active_turn_if_match(state, thread_id, expected_turn_id);
            complete_turn_cancelled_pre_dispatch(
                state,
                thread_id.clone(),
                expected_turn_id.clone(),
            );
            None
        }
        Err(code) => {
            fail_after_resume_retry(state, thread_id.clone(), expected_turn_id.clone(), code);
            None
        }
    }
}

fn fail_after_resume_retry(
    state: &Arc<AppState>,
    thread_id: ThreadId,
    expected_turn_id: TurnId,
    code: RpcErrorCode,
) {
    clear_active_turn_if_match(state, &thread_id, &expected_turn_id);
    complete_turn_with_error(
        state,
        thread_id,
        expected_turn_id,
        code,
        "Harness failed to start fresh session after stale resume",
    );
}

async fn handle_pump_channel_closed(
    state: &Arc<AppState>,
    session: &Arc<dyn HarnessSession>,
    thread_id: &ThreadId,
    expected_turn_id: &TurnId,
    scanners: &mut TurnStreamScanners,
    persist_failed: &mut bool,
    priority: PriorityClass,
) {
    if let Some(sid) = session.native_session_id()
        && let Ok(mut store) = state.store.lock()
    {
        let _ = store.set_thread_native_session_id(thread_id, &sid);
    }
    clear_active_turn_if_match(state, thread_id, expected_turn_id);
    match scanners.flush_all(state, thread_id, expected_turn_id) {
        Err(ProcessEventError::Security(reason_code)) => {
            abort_turn_for_security(
                state,
                session,
                thread_id,
                expected_turn_id,
                reason_code,
                priority,
            )
            .await;
            return;
        }
        Err(ProcessEventError::Persist) => {
            *persist_failed = true;
        }
        Ok(()) => {}
    }
    // Belt-and-suspenders: if the session event channel closed before `TurnCompleted`,
    // finalize any still-active turn as Failed so it is never stranded.
    let still_active = state
        .store
        .lock()
        .ok()
        .and_then(|s| {
            s.get_turn_for_thread(thread_id, expected_turn_id)
                .ok()
                .flatten()
        })
        .is_some_and(|t| t.status.is_active());
    if still_active {
        let msg = if *persist_failed {
            "Failed to persist assistant output to SQLite"
        } else {
            "Harness event stream closed before turn completed"
        };
        complete_turn_with_error(
            state,
            thread_id.clone(),
            expected_turn_id.clone(),
            RpcErrorCode::InternalError,
            msg,
        );
    }
}

enum RetryFreshOutcome {
    Started {
        session: Arc<dyn HarnessSession>,
        canary: String,
        rx: broadcast::Receiver<HarnessEvent>,
    },
    Cancelled,
}

async fn retry_turn_with_fresh_session(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    turn_id: &TurnId,
    dead_session: &Arc<dyn HarnessSession>,
    ctx: ResumeRetryContext,
) -> Result<RetryFreshOutcome, RpcErrorCode> {
    if is_explicitly_attached_session(state, thread_id, &ctx.resume_session_id) {
        return Err(RpcErrorCode::NotFound);
    }
    if let Ok(mut store) = state.store.lock() {
        let _ = store.clear_thread_native_session_id(thread_id);
    }
    if let Some(old_entry) = remove_active_session_if_match(state, thread_id, dead_session) {
        let _ = old_entry.session.close().await;
    } else {
        let _ = dead_session.close().await;
    }
    if is_turn_cancelled_durable(state, turn_id) {
        return Ok(RetryFreshOutcome::Cancelled);
    }
    let (new_session, new_canary, _) = acquire_or_replace_session(
        state,
        thread_id,
        ctx.harness_kind,
        ctx.harness_id.clone(),
        ctx.workspace_path,
        ctx.trust_mode,
        ctx.interaction_mode,
        ctx.model.clone(),
        None,
    )
    .await
    .map_err(|(code, _)| code)?;
    if is_turn_cancelled_durable(state, turn_id) {
        let _ = new_session.close().await;
        return Ok(RetryFreshOutcome::Cancelled);
    }
    emit_fresh_session_notice(state, thread_id, turn_id);
    if let Ok(mut guard) = state.active_sessions.lock() {
        guard.insert(
            thread_id.clone(),
            ActiveHarnessEntry {
                harness: ctx.harness_kind,
                harness_id: ctx.harness_id,
                model: ctx.model.clone(),
                session: Arc::clone(&new_session),
                canary: new_canary.clone(),
                active_turn_id: Some(turn_id.clone()),
            },
        );
    }
    let new_rx = new_session.events();
    let req = TurnRequest {
        turn_id: turn_id.clone(),
        prompt: ctx.prompt,
        interaction_mode: ctx.interaction_mode,
        model: ctx.model,
    };
    if let Err(err) = new_session.send_turn(req).await {
        let _ = remove_active_session_if_match(state, thread_id, &new_session);
        let _ = new_session.close().await;
        return Err(err.rpc_code());
    }
    if is_turn_cancelled_durable(state, turn_id) {
        let _ = new_session.interrupt(turn_id, None).await;
    }
    Ok(RetryFreshOutcome::Started {
        session: new_session,
        canary: new_canary,
        rx: new_rx,
    })
}

fn event_matches_turn(event: &HarnessEvent, expected: &TurnId) -> bool {
    let tid = match event {
        HarnessEvent::TurnStarted { turn_id, .. }
        | HarnessEvent::AssistantDelta { turn_id, .. }
        | HarnessEvent::AssistantMessage { turn_id, .. }
        | HarnessEvent::ToolCall { turn_id, .. }
        | HarnessEvent::ToolResult { turn_id, .. }
        | HarnessEvent::CommandOutput { turn_id, .. }
        | HarnessEvent::ApprovalRequested { turn_id, .. }
        | HarnessEvent::TurnCompleted { turn_id, .. } => turn_id,
    };
    tid == expected
}

fn process_harness_event(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    expected_turn_id: &TurnId,
    scanners: &mut TurnStreamScanners,
    persist_failed: &mut bool,
    event: HarnessEvent,
) -> Result<(), ProcessEventError> {
    let now_ms = AppState::now_ms();
    match event {
        HarnessEvent::TurnStarted {
            native_session_id: Some(ref sid),
            ..
        } => {
            if !sid.trim().is_empty()
                && let Ok(mut store) = state.store.lock()
            {
                let _ = store.set_thread_native_session_id(thread_id, sid);
            }
            Ok(())
        }
        HarnessEvent::TurnStarted { .. } => Ok(()),
        HarnessEvent::AssistantDelta {
            turn_id,
            item_id,
            channel,
            delta,
        } => scanners
            .push_delta(state, thread_id, &turn_id, item_id, channel, &delta)
            .map_err(ProcessEventError::Security),
        HarnessEvent::AssistantMessage {
            turn_id,
            item_id,
            content,
        } => {
            scanners
                .flush_item(state, thread_id, &turn_id, &item_id)
                .map_err(ProcessEventError::Security)?;
            let safe_content = scanners
                .scan_text(state, thread_id, &turn_id, content)
                .map_err(ProcessEventError::Security)?;
            if let Err(err) = scanners.record_and_drain_assistant_message(
                state,
                thread_id,
                &turn_id,
                &item_id,
                safe_content,
                now_ms,
            ) {
                if matches!(err, ProcessEventError::Persist) {
                    *persist_failed = true;
                }
                return Err(err);
            }
            Ok(())
        }
        HarnessEvent::ToolCall { .. } | HarnessEvent::ToolResult { .. } => {
            process_tool_harness_event(state, thread_id, scanners, persist_failed, event, now_ms)
        }
        HarnessEvent::CommandOutput {
            turn_id,
            stream,
            data,
        } => {
            let outcome = match stream {
                CommandOutputStream::Stdout => {
                    scanners.stdout_scanner.push(&state.secret_backstop, &data)
                }
                CommandOutputStream::Stderr => {
                    scanners.stderr_scanner.push(&state.secret_backstop, &data)
                }
            };
            handle_stream_cmd_outcome(
                state,
                thread_id,
                &turn_id,
                scanners.priority,
                stream,
                outcome,
            )
            .map_err(ProcessEventError::Security)
        }
        HarnessEvent::ApprovalRequested { .. } | HarnessEvent::TurnCompleted { .. } => {
            process_lifecycle_harness_event(
                state,
                thread_id,
                expected_turn_id,
                scanners,
                persist_failed,
                event,
                now_ms,
            )
        }
    }
}

fn process_tool_harness_event(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    scanners: &mut TurnStreamScanners,
    persist_failed: &mut bool,
    event: HarnessEvent,
    now_ms: u64,
) -> Result<(), ProcessEventError> {
    match event {
        HarnessEvent::ToolCall {
            turn_id,
            item_id,
            tool_name,
            summary,
            arguments_redacted,
        } => {
            // Flush pending text segments BEFORE persisting the tool call so transcripts preserve
            // exact chronological order (`text -> tool -> text`). On persist error, record
            // `persist_failed` and STILL persist `ToolStarted` rather than silently dropping it.
            let mut flush_err = Ok(());
            if let Err(err) = scanners.flush_before_tool(state, thread_id, &turn_id) {
                match err {
                    ProcessEventError::Security(code) => {
                        return Err(ProcessEventError::Security(code));
                    }
                    ProcessEventError::Persist => {
                        *persist_failed = true;
                        flush_err = Err(ProcessEventError::Persist);
                    }
                }
            }
            let safe_name = scanners
                .scan_text(state, thread_id, &turn_id, tool_name)
                .map_err(ProcessEventError::Security)?;
            let safe_summary = scanners
                .scan_text(state, thread_id, &turn_id, summary)
                .map_err(ProcessEventError::Security)?;
            let safe_args = scanners
                .scan_opt_text(state, thread_id, &turn_id, arguments_redacted)
                .map_err(ProcessEventError::Security)?;
            if let Err(err) = state.append_and_broadcast_event(DomainEvent::ToolStarted {
                thread_id: thread_id.clone(),
                turn_id: turn_id.clone(),
                item_id,
                tool_name: safe_name,
                summary: safe_summary,
                arguments_redacted: safe_args,
                started_at_ms: now_ms,
            }) {
                eprintln!(
                    "oap-server: failed to persist tool started for {thread_id}/{turn_id}: {err}"
                );
                *persist_failed = true;
                return Err(ProcessEventError::Persist);
            }
            flush_err
        }
        HarnessEvent::ToolResult {
            turn_id,
            item_id,
            tool_name,
            status,
            summary,
            output_preview,
            duration_ms,
        } => {
            scanners
                .flush_item(state, thread_id, &turn_id, &item_id)
                .map_err(ProcessEventError::Security)?;
            let safe_name = scanners
                .scan_text(state, thread_id, &turn_id, tool_name)
                .map_err(ProcessEventError::Security)?;
            let safe_summary = scanners
                .scan_text(state, thread_id, &turn_id, summary)
                .map_err(ProcessEventError::Security)?;
            let safe_preview = scanners
                .scan_opt_text(state, thread_id, &turn_id, output_preview)
                .map_err(ProcessEventError::Security)?;
            if let Err(err) = state.append_and_broadcast_event(DomainEvent::ToolCompleted {
                thread_id: thread_id.clone(),
                turn_id: turn_id.clone(),
                item_id,
                tool_name: safe_name,
                status,
                summary: safe_summary,
                output_preview: safe_preview,
                duration_ms,
                completed_at_ms: now_ms,
            }) {
                eprintln!(
                    "oap-server: failed to persist tool completed for {thread_id}/{turn_id}: {err}"
                );
                *persist_failed = true;
                return Err(ProcessEventError::Persist);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn process_lifecycle_harness_event(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    expected_turn_id: &TurnId,
    scanners: &mut TurnStreamScanners,
    persist_failed: &mut bool,
    event: HarnessEvent,
    now_ms: u64,
) -> Result<(), ProcessEventError> {
    match event {
        HarnessEvent::ApprovalRequested { .. } => {
            process_approval_requested_event(state, thread_id, scanners, event, now_ms)
        }
        HarnessEvent::TurnCompleted {
            turn_id,
            status,
            summary,
            error_code,
            quiet,
            duration_ms,
        } => {
            let flush_res = scanners.flush_all(state, thread_id, expected_turn_id);
            match flush_res {
                Err(ProcessEventError::Security(code)) => {
                    return Err(ProcessEventError::Security(code));
                }
                Err(ProcessEventError::Persist) => {
                    *persist_failed = true;
                }
                Ok(()) => {}
            }
            let safe_summary = scanners
                .scan_opt_text(state, thread_id, &turn_id, summary)
                .map_err(ProcessEventError::Security)?;
            // Never report `Succeeded` if durable assistant output failed to persist to SQLite.
            let (final_status, final_error_code, final_summary) = if *persist_failed {
                (
                    TurnCompletionStatus::Failed,
                    Some(RpcErrorCode::InternalError),
                    Some("Failed to persist assistant output to SQLite".to_owned()),
                )
            } else {
                (status, error_code, safe_summary)
            };

            let Ok(raw_cid) = generate_prefixed_id("cmd_done") else {
                return flush_res;
            };
            let Ok(command_id) = CommandId::new(raw_cid) else {
                return flush_res;
            };
            let hash = sha256_hex(format!("{thread_id}:{turn_id}:{final_status:?}").as_bytes());
            let _ = state.decide_and_commit(
                DomainCommand::RecordTurnCompleted {
                    command_id,
                    thread_id: thread_id.clone(),
                    turn_id,
                    status: final_status,
                    summary: final_summary,
                    error_code: final_error_code,
                    quiet,
                    duration_ms,
                },
                hash,
                |r| Ok(serde_json::to_string(r)?),
            );
            flush_res
        }
        _ => Ok(()),
    }
}

fn process_approval_requested_event(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    scanners: &mut TurnStreamScanners,
    event: HarnessEvent,
    now_ms: u64,
) -> Result<(), ProcessEventError> {
    let HarnessEvent::ApprovalRequested {
        turn_id,
        approval_id,
        kind,
        title,
        summary,
        arguments_redacted,
        patch_preview,
        proposed_always_patterns,
    } = event
    else {
        return Ok(());
    };
    let safe_title = scanners
        .scan_text(state, thread_id, &turn_id, title)
        .map_err(ProcessEventError::Security)?;
    let safe_summary = scanners
        .scan_text(state, thread_id, &turn_id, summary)
        .map_err(ProcessEventError::Security)?;
    let safe_args = scanners
        .scan_opt_text(state, thread_id, &turn_id, arguments_redacted)
        .map_err(ProcessEventError::Security)?;
    let safe_patch = scanners
        .scan_opt_text(state, thread_id, &turn_id, patch_preview)
        .map_err(ProcessEventError::Security)?;
    let safe_patterns = match proposed_always_patterns {
        Some(pats) => {
            let mut out = Vec::with_capacity(pats.len());
            for pat in pats {
                out.push(
                    scanners
                        .scan_text(state, thread_id, &turn_id, pat)
                        .map_err(ProcessEventError::Security)?,
                );
            }
            Some(out)
        }
        None => None,
    };

    let Ok(raw_cid) = generate_prefixed_id("cmd_apr") else {
        return Ok(());
    };
    let Ok(command_id) = CommandId::new(raw_cid) else {
        return Ok(());
    };
    let approval = ApprovalRequest {
        id: approval_id,
        thread_id: thread_id.clone(),
        turn_id: Some(turn_id),
        kind,
        status: ApprovalStatus::Pending,
        title: safe_title,
        summary: safe_summary,
        arguments_redacted: safe_args,
        patch_preview: safe_patch,
        proposed_always_patterns: safe_patterns,
        decision: None,
        feedback: None,
        created_at_ms: now_ms,
        resolved_at_ms: None,
    };
    let hash = sha256_hex(approval.id.as_str().as_bytes());
    let _ = state.decide_and_commit(
        DomainCommand::RequestApproval {
            command_id,
            approval,
        },
        hash,
        |r| Ok(serde_json::to_string(r)?),
    );
    Ok(())
}

fn complete_turn_cancelled_pre_dispatch(
    state: &Arc<AppState>,
    thread_id: ThreadId,
    turn_id: TurnId,
) {
    let Ok(raw_cid) = generate_prefixed_id("cmd_can") else {
        return;
    };
    let Ok(command_id) = CommandId::new(raw_cid) else {
        return;
    };
    let hash = sha256_hex(format!("{thread_id}:{turn_id}:pre_cancel").as_bytes());
    let _ = state.decide_and_commit(
        DomainCommand::RecordTurnCompleted {
            command_id,
            thread_id,
            turn_id,
            status: TurnCompletionStatus::Interrupted,
            summary: Some("Turn cancelled before provider dispatch".to_owned()),
            error_code: None,
            quiet: false,
            duration_ms: 0,
        },
        hash,
        |r| Ok(serde_json::to_string(r)?),
    );
}

fn complete_turn_with_error(
    state: &Arc<AppState>,
    thread_id: ThreadId,
    turn_id: TurnId,
    code: RpcErrorCode,
    summary: &str,
) {
    let Ok(raw_cid) = generate_prefixed_id("cmd_err") else {
        return;
    };
    let Ok(command_id) = CommandId::new(raw_cid) else {
        return;
    };
    let hash = sha256_hex(format!("{thread_id}:{turn_id}:err:{code:?}").as_bytes());
    let _ = state.decide_and_commit(
        DomainCommand::RecordTurnCompleted {
            command_id,
            thread_id,
            turn_id,
            status: TurnCompletionStatus::Failed,
            summary: Some(summary.to_owned()),
            error_code: Some(code),
            quiet: false,
            duration_ms: 0,
        },
        hash,
        |r| Ok(serde_json::to_string(r)?),
    );
}

enum CheckpointWorkResult {
    SkippedNonGit,
    Captured(oap_worktree::CheckpointRef),
    SecurityBlocked { reason_code: String },
    Failed { code: RpcErrorCode, message: String },
}

struct CheckpointWorkspaceInfo {
    path: PathBuf,
    kind: WorkspaceKind,
    has_git_metadata: bool,
}

enum CheckpointContext {
    Ready {
        ws: Option<CheckpointWorkspaceInfo>,
        start_ref: Option<String>,
    },
    AlreadyFinalized,
    TurnMissing,
}

fn load_checkpoint_context(
    state: &Arc<AppState>,
    thread_id: &ThreadId,
    turn_id: &TurnId,
    workspace_id: &WorkspaceId,
) -> Result<CheckpointContext, String> {
    let store = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_owned())?;
    let turn = store
        .get_turn_for_thread(thread_id, turn_id)
        .map_err(|err| format!("failed to load turn for checkpoint capture: {err}"))?;
    let Some(turn) = turn else {
        return Ok(CheckpointContext::TurnMissing);
    };
    if !turn.status.holds_checkpoint_barrier() {
        return Ok(CheckpointContext::AlreadyFinalized);
    }
    let snap = store
        .load_domain_snapshot()
        .map_err(|err| format!("failed to load snapshot for checkpoint capture: {err}"))?;
    let ws = snap
        .workspaces
        .get(workspace_id)
        .map(|w| CheckpointWorkspaceInfo {
            path: PathBuf::from(&w.path),
            kind: w.kind,
            has_git_metadata: w.branch.is_some() || w.base_ref.is_some(),
        });
    Ok(CheckpointContext::Ready {
        ws,
        start_ref: turn.start_ref,
    })
}

/// Captures a post-turn hidden Git checkpoint (or fails explicitly on broken/missing `.git`),
/// scans candidate diffs against session canaries (and secrets in `Chore` mode), and commits the
/// resulting `RecordCheckpointCaptured` or `RecordCheckpointFailed` decision atomically together
/// with the outbox acknowledgment in one SQLite `BEGIN IMMEDIATE` transaction.
///
/// Acknowledges duplicate outbox items cleanly as a no-op if the target turn is already finalized
/// (`!turn.status.holds_checkpoint_barrier()`) WITHOUT touching or overwriting the Git ref.
async fn handle_capture_checkpoint(
    state: Arc<AppState>,
    outbox_id: i64,
    thread_id: ThreadId,
    turn_id: TurnId,
    workspace_id: WorkspaceId,
) -> OutboxExecutionOutcome {
    let _guard = state.workspace_provision_mu.lock().await;
    let (ws_info, start_ref) =
        match load_checkpoint_context(&state, &thread_id, &turn_id, &workspace_id) {
            Ok(CheckpointContext::Ready { ws, start_ref }) => (ws, start_ref),
            Ok(CheckpointContext::AlreadyFinalized) => {
                // Astra #2: turn is already finalized; acknowledge duplicate outbox row cleanly
                // without invoking Git or overwriting the existing hidden checkpoint ref.
                return OutboxExecutionOutcome::Completed;
            }
            Ok(CheckpointContext::TurnMissing) => {
                return record_checkpoint_failed(
                    &state,
                    outbox_id,
                    thread_id,
                    turn_id,
                    RpcErrorCode::NotFound,
                    "turn missing during checkpoint capture".to_owned(),
                );
            }
            Err(msg) => {
                return record_checkpoint_failed(
                    &state,
                    outbox_id,
                    thread_id,
                    turn_id,
                    RpcErrorCode::InternalError,
                    msg,
                );
            }
        };

    let Some(ws) = ws_info else {
        return record_checkpoint_failed(
            &state,
            outbox_id,
            thread_id,
            turn_id,
            RpcErrorCode::NotFound,
            "workspace path missing during checkpoint capture".to_owned(),
        );
    };

    let ws_path_for_cleanup = ws.path.clone();
    let state_for_work = Arc::clone(&state);
    let tid_clone = thread_id.clone();
    let turn_clone = turn_id.clone();
    let priority = state.thread_priority(&thread_id);
    let thread_canary = state.thread_canary(&thread_id);
    let work = tokio::task::spawn_blocking(move || {
        execute_checkpoint_work(
            &state_for_work,
            &ws,
            &tid_clone,
            &turn_clone,
            start_ref.as_deref(),
            thread_canary.as_deref(),
            priority,
        )
    })
    .await;

    let Ok(work_result) = work else {
        return record_checkpoint_failed(
            &state,
            outbox_id,
            thread_id,
            turn_id,
            RpcErrorCode::InternalError,
            "checkpoint worker task panicked".to_owned(),
        );
    };

    commit_checkpoint_work_result(
        &state,
        &ws_path_for_cleanup,
        outbox_id,
        thread_id,
        turn_id,
        work_result,
    )
    .await
}

fn cleanup_checkpoint_ref(ws_path: &Path, ref_name: &str) {
    if let Err(err) = delete_checkpoint_ref(ws_path, ref_name) {
        eprintln!(
            "oap-server checkpoint ref cleanup failed (path={}, ref={ref_name}): {err}",
            ws_path.display()
        );
    }
}

async fn commit_checkpoint_work_result(
    state: &Arc<AppState>,
    ws_path: &Path,
    outbox_id: i64,
    thread_id: ThreadId,
    turn_id: TurnId,
    work_result: CheckpointWorkResult,
) -> OutboxExecutionOutcome {
    let (capture_res, created_git_ref) = match work_result {
        CheckpointWorkResult::SecurityBlocked { reason_code } => {
            let _ = state.append_and_broadcast_event(DomainEvent::SecurityBlocked {
                thread_id: thread_id.clone(),
                turn_id: Some(turn_id.clone()),
                reason_code,
                detail_summary: "candidate diff blocked by secret/canary guard".to_owned(),
                occurred_at_ms: AppState::now_ms(),
            });
            return record_checkpoint_failed(
                state,
                outbox_id,
                thread_id,
                turn_id,
                RpcErrorCode::Forbidden,
                "candidate diff blocked by secret/canary guard".to_owned(),
            );
        }
        CheckpointWorkResult::Failed { code, message } => {
            return record_checkpoint_failed(state, outbox_id, thread_id, turn_id, code, message);
        }
        CheckpointWorkResult::SkippedNonGit => (
            record_checkpoint_captured(
                state,
                outbox_id,
                thread_id.clone(),
                turn_id.clone(),
                String::new(),
                sha256_hex(b""),
                0,
                0,
                0,
                Vec::new(),
                true,
            ),
            None,
        ),
        CheckpointWorkResult::Captured(ckpt) => {
            let ref_copy = ckpt.git_ref.clone();
            let res = record_checkpoint_captured(
                state,
                outbox_id,
                thread_id.clone(),
                turn_id.clone(),
                ckpt.git_ref,
                ckpt.diff_sha256,
                ckpt.files_changed,
                ckpt.insertions,
                ckpt.deletions,
                ckpt.excluded_base_drift_files,
                false,
            );
            (res, Some(ref_copy))
        }
    };

    match capture_res {
        Ok(()) => OutboxExecutionOutcome::AlreadyAcked,
        Err(CommandDispatchError::Domain(DomainError::Conflict(_))) => {
            // Turn already resolved / no longer holds checkpoint barrier.
            OutboxExecutionOutcome::Failed
        }
        Err(err) => {
            // Opus L3: delete the newly created hidden checkpoint ref when persisting
            // `RecordCheckpointCaptured` fails so dangling refs never remain reachable.
            if let Some(ref_name) = created_git_ref {
                let path_clone = ws_path.to_path_buf();
                let _ = tokio::task::spawn_blocking(move || {
                    cleanup_checkpoint_ref(&path_clone, &ref_name);
                })
                .await;
            }
            // Astra H2: convert recoverable/internal checkpoint commit failures into durable
            // `CheckpointFailed` so operators can click Retry; if that also fails, returning
            // `Failed` leaves the turn recoverable via `reconcile_startup` or `thread.retry_checkpoint`.
            record_checkpoint_failed(
                state,
                outbox_id,
                thread_id,
                turn_id,
                err.rpc_code(),
                format!("failed to commit checkpoint capture: {err}"),
            )
        }
    }
}

fn git_probe_error_code(msg: &str) -> RpcErrorCode {
    if msg.to_ascii_lowercase().contains("unsafe git config")
        || msg.to_ascii_lowercase().contains("hook")
        || msg.to_ascii_lowercase().contains("filter")
    {
        RpcErrorCode::Forbidden
    } else {
        RpcErrorCode::Conflict
    }
}

fn scan_checkpoint_chunk(
    state: &AppState,
    label: &str,
    chunk: &[u8],
    canaries: &[String],
    priority: PriorityClass,
) -> Result<(), String> {
    if let Some(code) = state
        .secret_backstop
        .scan_bytes_for_canary(label.as_bytes(), canaries)
        .or_else(|| state.secret_backstop.scan_bytes_for_canary(chunk, canaries))
    {
        return Err(code.to_owned());
    }
    if priority == PriorityClass::Chore {
        match state.secret_backstop.scan(label, None) {
            ScanOutcome::CanaryBlocked { reason_code }
            | ScanOutcome::Redacted { reason_code, .. } => return Err(reason_code.to_owned()),
            ScanOutcome::Clean => {}
        }
        let lossy = String::from_utf8_lossy(chunk);
        match state.secret_backstop.scan(&lossy, None) {
            ScanOutcome::CanaryBlocked { reason_code }
            | ScanOutcome::Redacted { reason_code, .. } => return Err(reason_code.to_owned()),
            ScanOutcome::Clean => {}
        }
    }
    Ok(())
}

fn scan_checkpoint_diff_for_security(
    state: &AppState,
    path: &Path,
    start_ref: &str,
    checkpoint_ref: &str,
    thread_canary: Option<&str>,
    priority: PriorityClass,
) -> Result<Option<String>, (RpcErrorCode, String)> {
    let mut canaries = state.all_active_canaries();
    if let Some(c) = thread_canary
        && !c.is_empty()
        && !canaries.iter().any(|existing| existing == c)
    {
        canaries.push(c.to_owned());
    }

    let mut scanner = |label: &str, chunk: &[u8]| -> Result<(), String> {
        scan_checkpoint_chunk(state, label, chunk, &canaries, priority)
    };
    match scan_commit_ref_bytes(path, Some(start_ref), checkpoint_ref, &mut scanner) {
        Ok(()) => Ok(None),
        Err(WorktreeError::ContentBlocked(reason)) => Ok(Some(reason)),
        Err(err) => Err((err.rpc_code(), err.to_string())),
    }
}

fn execute_checkpoint_work(
    state: &AppState,
    ws: &CheckpointWorkspaceInfo,
    thread_id: &ThreadId,
    turn_id: &TurnId,
    start_ref: Option<&str>,
    thread_canary: Option<&str>,
    priority: PriorityClass,
) -> CheckpointWorkResult {
    let path: &Path = &ws.path;
    if !path.is_dir() {
        return CheckpointWorkResult::Failed {
            code: RpcErrorCode::NotFound,
            message: "workspace directory does not exist".to_owned(),
        };
    }

    match ws.kind {
        WorkspaceKind::GitWorktree => match probe_git_repo(path) {
            GitProbe::Repo { .. } => {}
            GitProbe::NotRepo => {
                return CheckpointWorkResult::Failed {
                    code: RpcErrorCode::Conflict,
                    message: "expected git repository metadata (.git) is missing or corrupted"
                        .to_owned(),
                };
            }
            GitProbe::Error(msg) => {
                return CheckpointWorkResult::Failed {
                    code: git_probe_error_code(&msg),
                    message: msg,
                };
            }
        },
        WorkspaceKind::LocalDir => match probe_git_repo(path) {
            GitProbe::Repo { .. } => {}
            GitProbe::NotRepo => {
                if ws.has_git_metadata || start_ref.is_some() || path.join(".git").exists() {
                    return CheckpointWorkResult::Failed {
                        code: RpcErrorCode::Conflict,
                        message: "expected git repository metadata (.git) is missing or corrupted"
                            .to_owned(),
                    };
                }
                return CheckpointWorkResult::SkippedNonGit;
            }
            GitProbe::Error(msg) => {
                return CheckpointWorkResult::Failed {
                    code: git_probe_error_code(&msg),
                    message: msg,
                };
            }
        },
        WorkspaceKind::ContainerSandbox | WorkspaceKind::CloudOrb => {
            return CheckpointWorkResult::Failed {
                code: RpcErrorCode::InvalidParams,
                message: "sandbox checkpoint capture is enabled in Phase 3".to_owned(),
            };
        }
    }

    let Some(persisted_start_ref) = start_ref else {
        return CheckpointWorkResult::Failed {
            code: RpcErrorCode::Conflict,
            message: "turn start_ref missing for git workspace checkpoint".to_owned(),
        };
    };

    let ckpt = match capture_hidden_checkpoint(path, thread_id, turn_id, Some(persisted_start_ref))
    {
        Ok(ckpt) => ckpt,
        Err(err) => {
            return CheckpointWorkResult::Failed {
                code: err.rpc_code(),
                message: err.to_string(),
            };
        }
    };

    // Opus M3/M4/L3: stream raw candidate bytes (binary, >4 MiB, non-ASCII, subdirs) through
    // the canary/Chore guard BEFORE committing `RecordCheckpointCaptured`, and immediately delete
    // the hidden checkpoint ref if blocked or unscannable.
    match scan_checkpoint_diff_for_security(
        state,
        path,
        persisted_start_ref,
        &ckpt.git_ref,
        thread_canary,
        priority,
    ) {
        Ok(Some(reason_code)) => {
            cleanup_checkpoint_ref(path, &ckpt.git_ref);
            CheckpointWorkResult::SecurityBlocked { reason_code }
        }
        Ok(None) => CheckpointWorkResult::Captured(ckpt),
        Err((code, message)) => {
            cleanup_checkpoint_ref(path, &ckpt.git_ref);
            CheckpointWorkResult::Failed { code, message }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_checkpoint_captured(
    state: &Arc<AppState>,
    outbox_id: i64,
    thread_id: ThreadId,
    turn_id: TurnId,
    git_ref: String,
    diff_sha256: String,
    files_changed: u32,
    insertions: u32,
    deletions: u32,
    excluded_base_drift_files: Vec<String>,
    skipped_non_git: bool,
) -> Result<(), CommandDispatchError> {
    let raw_cid = generate_prefixed_id("cmd_ckpt")?;
    let command_id = CommandId::new(raw_cid).map_err(DomainError::from)?;
    let next_turn_id = generate_prefixed_id("trn")
        .ok()
        .and_then(|raw| TurnId::new(raw).ok());
    let hash =
        sha256_hex(format!("{thread_id}:{turn_id}:{diff_sha256}:{skipped_non_git}").as_bytes());
    let _ = state.decide_and_commit_with_outbox_ack(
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
        },
        hash,
        Some(outbox_id),
        |r| Ok(serde_json::to_string(r)?),
    )?;
    Ok(())
}

fn record_checkpoint_failed(
    state: &Arc<AppState>,
    outbox_id: i64,
    thread_id: ThreadId,
    turn_id: TurnId,
    error_code: RpcErrorCode,
    message: String,
) -> OutboxExecutionOutcome {
    let Ok(raw_cid) = generate_prefixed_id("cmd_ckf") else {
        return OutboxExecutionOutcome::Failed;
    };
    let Ok(command_id) = CommandId::new(raw_cid) else {
        return OutboxExecutionOutcome::Failed;
    };
    let hash = sha256_hex(format!("{thread_id}:{turn_id}:failed:{error_code:?}").as_bytes());
    match state.decide_and_commit_with_outbox_ack(
        DomainCommand::RecordCheckpointFailed {
            command_id,
            thread_id,
            turn_id,
            error_code,
            message,
            failed_at_ms: AppState::now_ms(),
        },
        hash,
        Some(outbox_id),
        |r| Ok(serde_json::to_string(r)?),
    ) {
        Ok(_) => OutboxExecutionOutcome::AlreadyAcked,
        Err(_) => OutboxExecutionOutcome::Failed,
    }
}

async fn run_pty_output_bridge(state: Arc<AppState>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut rx = state.pty_manager.subscribe();
    loop {
        tokio::select! {
            res = rx.recv() => {
                match res {
                    Ok(ev) => {
                        let frame = PtyOutputFrame {
                            pty_id: ev.pty_id,
                            seq: ev.seq,
                            data: ev.data,
                            closed: ev.closed.then_some(true),
                            exit_code: ev.exit_code,
                        };
                        state.hub.broadcast_pty_output(&frame);
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        state.hub.broadcast_pty_lagged(skipped);
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

async fn run_command_output_bridge(state: Arc<AppState>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut rx = state.command_output_hub.subscribe();
    loop {
        tokio::select! {
            res = rx.recv() => {
                match res {
                    Ok(chunk) => {
                        let frame = CommandOutputFrame {
                            thread_id: chunk.thread_id,
                            turn_id: chunk.turn_id,
                            stream: chunk.stream,
                            data: chunk.data,
                        };
                        state.hub.broadcast_command_output(&frame);
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DEFAULT_STARTING_SESSION_WAIT;

    #[test]
    fn starting_session_wait_covers_two_acp_handshakes() {
        assert!(DEFAULT_STARTING_SESSION_WAIT > oap_harness::DEFAULT_ACP_HANDSHAKE_TIMEOUT * 2);
    }
}

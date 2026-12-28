#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use oap_domain::{
    ApprovalDecision, ApprovalId, CommandId, CommandOutputStream, DomainCommand, DomainEvent,
    HarnessKind, InteractionMode, MessageRole, OutboxLane, PriorityClass, ProjectId, RpcErrorCode,
    ThreadId, ToolStatus, TurnCompletionStatus, TurnDeltaChannel, TurnId, WorkspaceId,
    WorkspaceKind,
};
use oap_harness::{
    ClaudeHarness, Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe,
    HarnessRegistry, HarnessSession, HarnessSessionConfig, TurnRequest,
};
use oap_protocol::{
    ClientFrame, GitCommitParams, ProjectRegisterParams, ProjectRegisterResult, PtyErrorOp,
    PtyOpenParams, PtyOpenResult, RpcMethod, ServerFrame, ThreadCreateParams, ThreadCreateResult,
    ThreadSteerParams, WorkspaceCreateParams, WorkspaceCreateResult,
};
use oap_server::state::hash_rpc_payload;
use oap_server::{OapServer, ServerConfig};
use oap_store::{CommandReceiptStatus, CommitRequest, EventSink, SqliteEventStore};
use oap_worktree::list_worktrees;
use tempfile::TempDir;
use tokio::sync::broadcast;
use tokio_tungstenite::tungstenite::Message;

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("git should execute");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_git_repo() -> TempDir {
    let dir = TempDir::new().unwrap();
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "Test Author"]);
    git(dir.path(), &["config", "user.email", "test@example.com"]);
    fs::write(dir.path().join("README.md"), "# initial\n").unwrap();
    git(dir.path(), &["add", "-A"]);
    git(dir.path(), &["commit", "-m", "init"]);
    dir
}

async fn send_frame(ws: &mut WsStream, frame: &ClientFrame) {
    let json = serde_json::to_string(frame).unwrap();
    ws.send(Message::Text(json.into())).await.unwrap();
}

async fn recv_frame(ws: &mut WsStream) -> ServerFrame {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("WS recv timeout")
            .expect("WS closed")
            .expect("WS error");
        if let Message::Text(txt) = msg {
            return serde_json::from_str(&txt).expect("valid ServerFrame");
        }
    }
}

async fn rpc_call_full(
    ws: &mut WsStream,
    id: &str,
    method: RpcMethod,
    params: serde_json::Value,
) -> Result<serde_json::Value, (RpcErrorCode, String)> {
    send_frame(
        ws,
        &ClientFrame::Rpc {
            id: id.to_owned(),
            method,
            params,
        },
    )
    .await;
    loop {
        match recv_frame(ws).await {
            ServerFrame::RpcResult { id: rid, result } if rid == id => return Ok(result),
            ServerFrame::RpcError {
                id: rid,
                code,
                message,
            } if rid == id => return Err((code, message)),
            _ => {}
        }
    }
}

#[derive(Debug)]
struct ConcurrentPemHarness;

#[derive(Debug)]
struct ConcurrentPemSession {
    mode: InteractionMode,
    tx: broadcast::Sender<HarnessEvent>,
}

#[async_trait]
impl Harness for ConcurrentPemHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Mock
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            supports_steer: true,
            supports_resume: false,
            supports_fork: false,
            supports_permission_mediation: false,
            supports_plan_mode: true,
        }
    }

    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Mock,
            binary_name: "concurrent_pem".to_owned(),
            available: true,
            binary_path: None,
            version: None,
            capabilities: self.capabilities(),
        }
    }

    async fn start(
        &self,
        cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(ConcurrentPemSession {
            mode: cfg.interaction_mode,
            tx,
        }))
    }
}

#[async_trait]
impl HarnessSession for ConcurrentPemSession {
    fn native_session_id(&self) -> Option<String> {
        None
    }

    fn is_closed(&self) -> bool {
        false
    }

    fn interaction_mode(&self) -> InteractionMode {
        self.mode
    }

    fn supports_steering(&self) -> bool {
        true
    }

    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let tid = req.turn_id;
            // Item B opens a PEM private key block.
            let _ = tx.send(HarnessEvent::AssistantDelta {
                turn_id: tid.clone(),
                item_id: "item_b".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "start_b\n-----BEGIN PRIVATE KEY-----\nSECRET_LINE_ONE\n".to_owned(),
            });
            // Concurrent Item A emits and completes via ToolResult + AssistantMessage while Item B is mid-PEM!
            let _ = tx.send(HarnessEvent::AssistantDelta {
                turn_id: tid.clone(),
                item_id: "item_a".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "clean_a".to_owned(),
            });
            let _ = tx.send(HarnessEvent::ToolResult {
                turn_id: tid.clone(),
                item_id: "item_a".to_owned(),
                tool_name: "check".to_owned(),
                status: ToolStatus::Succeeded,
                summary: "item A done".to_owned(),
                output_preview: Some("ok".to_owned()),
                duration_ms: 2,
            });
            let _ = tx.send(HarnessEvent::AssistantMessage {
                turn_id: tid.clone(),
                item_id: "item_a".to_owned(),
                content: "clean_a".to_owned(),
            });
            // Item B continues its PEM key body and closes it: SECRET_LINE_TWO MUST remain redacted!
            let _ = tx.send(HarnessEvent::AssistantDelta {
                turn_id: tid.clone(),
                item_id: "item_b".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "SECRET_LINE_TWO\n-----END PRIVATE KEY-----\nafter_b".to_owned(),
            });
            let _ = tx.send(HarnessEvent::TurnCompleted {
                turn_id: tid,
                status: TurnCompletionStatus::Succeeded,
                summary: Some("done".to_owned()),
                error_code: None,
                quiet: false,
                duration_ms: 5,
            });
        });
        Ok(())
    }

    async fn steer(
        &self,
        _expected_turn_id: Option<&TurnId>,
        _prompt: String,
    ) -> Result<bool, HarnessError> {
        Ok(true)
    }

    async fn interrupt(
        &self,
        _expected_turn_id: &TurnId,
        _reason: Option<String>,
    ) -> Result<bool, HarnessError> {
        Ok(false)
    }

    async fn resolve_approval(
        &self,
        _approval_id: ApprovalId,
        _decision: ApprovalDecision,
        _feedback: Option<String>,
    ) -> Result<(), HarnessError> {
        Ok(())
    }

    fn events(&self) -> broadcast::Receiver<HarnessEvent> {
        self.tx.subscribe()
    }

    async fn close(&self) -> Result<(), HarnessError> {
        Ok(())
    }
}

#[tokio::test]
async fn opus_5_concurrent_item_pem_streams_keep_independent_scanner_state() {
    let dir = TempDir::new().unwrap();
    let mut reg_harnesses = HarnessRegistry::default();
    reg_harnesses.register(Arc::new(ConcurrentPemHarness));

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        harness_registry: Some(reg_harnesses),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws).await;
    send_frame(
        &mut ws,
        &ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        },
    )
    .await;
    let _ = recv_frame(&mut ws).await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_pem_reg").unwrap(),
                root_path: dir.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    let created: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_pem_thr").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: None,
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("interleaved pem".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let tid = created.turn_id.unwrap();

    let mut item_b_deltas = String::new();
    let mut all_events = String::new();
    let mut done = false;
    for _ in 0..80 {
        match recv_frame(&mut ws).await {
            ServerFrame::TurnDelta(td) => {
                all_events.push_str(&td.delta);
                if td.item_id == "item_b" {
                    item_b_deltas.push_str(&td.delta);
                }
            }
            ServerFrame::Event(env) => {
                all_events.push_str(&serde_json::to_string(&env.event).unwrap());
                match &env.event {
                    DomainEvent::TurnDelta { item_id, delta, .. } if item_id == "item_b" => {
                        item_b_deltas.push_str(delta);
                    }
                    DomainEvent::CheckpointCaptured { turn_id, .. } if *turn_id == tid => {
                        done = true;
                        break;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    assert!(done);
    assert!(!all_events.contains("SECRET_LINE_ONE"));
    assert!(
        !all_events.contains("SECRET_LINE_TWO"),
        "completing item_a must never flush/reset item_b's open PEM state"
    );
    assert!(item_b_deltas.contains("[REDACTED]"));
    assert!(item_b_deltas.contains("after_b"));

    srv.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn opus_6_real_subprocess_receives_oap_canary_token_and_leaking_aborts_without_checkpoint() {
    let repo = init_git_repo();
    let script_dir = TempDir::new().unwrap();
    let script_path = script_dir.path().join("fake-claude-canary.sh");
    let script = r#"#!/bin/sh
read line
printf '{"type":"system","subtype":"init","session_id":"sess_can_1"}\n'
printf '{"type":"assistant","message":{"content":[{"type":"text","text":"env_canary=%s"}]}}\n' "$OAP_CANARY_TOKEN"
printf '{"type":"result","subtype":"success","is_error":false,"duration_ms":5,"result":"ok"}\n'
"#;
    fs::write(&script_path, script).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    let mut reg_harnesses = HarnessRegistry::default();
    reg_harnesses.register(Arc::new(ClaudeHarness::with_binary(
        script_path.to_string_lossy().into_owned(),
    )));

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        harness_registry: Some(reg_harnesses),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws).await;
    send_frame(
        &mut ws,
        &ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        },
    )
    .await;
    let _ = recv_frame(&mut ws).await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_can_sub_reg").unwrap(),
                root_path: repo.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Claude),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    let created: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_can_sub_thr").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: None,
                harness: Some(HarnessKind::Claude),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("echo env".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn_id = created.turn_id.unwrap();

    let mut saw_blocked = false;
    let mut saw_failed = false;
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await {
            let json = serde_json::to_string(&env.event).unwrap();
            assert!(!json.contains("oap_canary_"), "raw canary must never leak");
            match env.event {
                DomainEvent::SecurityBlocked {
                    turn_id: Some(tid),
                    reason_code,
                    ..
                } if tid == turn_id => {
                    assert_eq!(reason_code, "canary_exfiltration");
                    saw_blocked = true;
                }
                DomainEvent::TurnCompleted {
                    turn_id: tid,
                    status,
                    error_code,
                    ..
                } if tid == turn_id => {
                    assert_eq!(status, TurnCompletionStatus::Failed);
                    assert_eq!(error_code, Some(RpcErrorCode::Forbidden));
                    saw_failed = true;
                    break;
                }
                DomainEvent::CheckpointCaptured { turn_id: tid, .. } if tid == turn_id => {
                    panic!("canary-aborted subprocess turn must not capture checkpoint");
                }
                _ => {}
            }
        }
    }
    assert!(saw_blocked && saw_failed);

    srv.shutdown().await;
}

#[tokio::test]
async fn astra_h1_m8_workspace_create_preserves_owned_worktree_and_surfaces_rollback_error() {
    let repo = init_git_repo();
    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws).await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_h1w_reg").unwrap(),
                root_path: repo.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    // 1. Create a real GitWorktree owned by winning Caller A.
    let winner: WorkspaceCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "wc_win",
            RpcMethod::WorkspaceCreate,
            serde_json::to_value(WorkspaceCreateParams {
                command_id: CommandId::new("cmd_h1w_win").unwrap(),
                project_id: reg.project.id.clone(),
                kind: WorkspaceKind::GitWorktree,
                name: Some("owned-wt".to_owned()),
                branch: Some("feat/owned-wt".to_owned()),
                base_ref: Some("main".to_owned()),
                trust_mode: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let owned_path = std::path::PathBuf::from(&winner.workspace.path);
    assert!(owned_path.is_dir());

    // 2. Astra H1: Simulate a concurrent/resumed reservation colliding on the SAME owned workspace_id.
    let loser_cmd = CommandId::new("cmd_h1w_loser").unwrap();
    let loser_params = serde_json::to_value(WorkspaceCreateParams {
        command_id: loser_cmd.clone(),
        project_id: reg.project.id.clone(),
        kind: WorkspaceKind::GitWorktree,
        name: Some("owned-wt".to_owned()),
        branch: Some("feat/owned-wt".to_owned()),
        base_ref: Some("main".to_owned()),
        trust_mode: None,
    })
    .unwrap();
    let loser_hash = hash_rpc_payload(RpcMethod::WorkspaceCreate.as_str(), &loser_params);
    {
        let state = srv.state();
        let mut store = state.store.lock().unwrap();
        let _ = store
            .reserve_command(
                &loser_cmd,
                RpcMethod::WorkspaceCreate.as_str(),
                &loser_hash,
                100,
            )
            .unwrap();
        let inter = serde_json::json!({
            "workspace_id": winner.workspace.id,
            "path": winner.workspace.path,
            "branch": "feat/owned-wt",
            "created_branch": "feat/owned-wt"
        })
        .to_string();
        store
            .update_reservation_intermediate(&loser_cmd, &inter, 101)
            .unwrap();
    }

    let (loser_code, _) =
        rpc_call_full(&mut ws, "wc_lose", RpcMethod::WorkspaceCreate, loser_params)
            .await
            .unwrap_err();
    assert_eq!(loser_code, RpcErrorCode::Conflict);
    // Owned worktree directory AND branch MUST still exist untouched!
    assert!(owned_path.is_dir());
    assert_eq!(list_worktrees(repo.path()).unwrap().len(), 2);
    assert_ne!(git(repo.path(), &["branch", "--list", "feat/owned-wt"]), "");

    // 3. Astra M8: When rollback fails on an unowned worktree path, rollback error MUST be surfaced
    //    in the returned RPC error message rather than swallowed!
    let stray_dir = TempDir::new().unwrap();
    let rb_cmd = CommandId::new("cmd_m8_rb_err").unwrap();
    let rb_params = serde_json::to_value(WorkspaceCreateParams {
        command_id: rb_cmd.clone(),
        project_id: reg.project.id,
        kind: WorkspaceKind::GitWorktree,
        name: Some("stray".to_owned()),
        branch: Some("feat/stray".to_owned()),
        base_ref: Some("main".to_owned()),
        trust_mode: None,
    })
    .unwrap();
    let rb_hash = hash_rpc_payload(RpcMethod::WorkspaceCreate.as_str(), &rb_params);
    {
        let state = srv.state();
        let mut store = state.store.lock().unwrap();
        let _ = store
            .reserve_command(&rb_cmd, RpcMethod::WorkspaceCreate.as_str(), &rb_hash, 200)
            .unwrap();
        let inter = serde_json::json!({
            "workspace_id": "ws_unowned_stray",
            "path": stray_dir.path().to_string_lossy(),
            "branch": "feat/stray",
            "created_branch": "feat/stray"
        })
        .to_string();
        store
            .update_reservation_intermediate(&rb_cmd, &inter, 201)
            .unwrap();
    }
    srv.state().inject_workspace_commit_failure_once();

    let (m8_code, m8_msg) = rpc_call_full(&mut ws, "wc_m8", RpcMethod::WorkspaceCreate, rb_params)
        .await
        .unwrap_err();
    assert_eq!(m8_code, RpcErrorCode::InternalError);
    assert!(
        m8_msg.contains("worktree rollback also failed"),
        "expected surfaced rollback error, got: {m8_msg}"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn astra_h2_failed_checkpoint_outbox_for_awaiting_turn_recovers_on_restart() {
    let db_dir = TempDir::new().unwrap();
    let db_path = db_dir.path().join("h2_await.db");
    let work_dir = TempDir::new().unwrap();
    let tid = ThreadId::new("thr_h2_rec").unwrap();
    let turn_id = TurnId::new("trn_h2_rec").unwrap();

    // Seed an AwaitingCheckpoint turn whose CaptureCheckpoint outbox row was marked `failed`.
    {
        let mut store = SqliteEventStore::open(&db_path).unwrap();
        let pid = ProjectId::new("proj_h2r").unwrap();
        let wid = WorkspaceId::new("ws_h2r").unwrap();

        let snap = store.load_domain_snapshot().unwrap();
        let d_reg = oap_domain::Orchestrator::decide(
            &snap,
            DomainCommand::RegisterProject {
                command_id: CommandId::new("cmd_h2r_reg").unwrap(),
                project_id: pid,
                default_workspace_id: wid.clone(),
                root_path: work_dir.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            },
            10,
        )
        .unwrap();
        store
            .commit_decision(CommitRequest::from_decision(d_reg, b"reg", 10).unwrap())
            .unwrap();

        let snap = store.load_domain_snapshot().unwrap();
        let d_thr = oap_domain::Orchestrator::decide(
            &snap,
            DomainCommand::CreateThread {
                command_id: CommandId::new("cmd_h2r_thr").unwrap(),
                thread_id: tid.clone(),
                initial_turn_id: Some(turn_id.clone()),
                workspace_id: wid,
                title: None,
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("prompt".to_owned()),
                priority_class: PriorityClass::Craft,
                harness_id: None,
            },
            11,
        )
        .unwrap();
        store
            .commit_decision(CommitRequest::from_decision(d_thr, b"thr", 11).unwrap())
            .unwrap();

        let pt = store
            .claim_next_outbox(OutboxLane::ProviderTurn, 12)
            .unwrap()
            .unwrap();
        store.complete_outbox(pt.id, 12).unwrap();

        let snap = store.load_domain_snapshot().unwrap();
        let d_done = oap_domain::Orchestrator::decide(
            &snap,
            DomainCommand::RecordTurnCompleted {
                command_id: CommandId::new("cmd_h2r_done").unwrap(),
                thread_id: tid.clone(),
                turn_id,
                status: TurnCompletionStatus::Succeeded,
                summary: Some("ok".to_owned()),
                error_code: None,
                quiet: false,
                duration_ms: 5,
            },
            13,
        )
        .unwrap();
        store
            .commit_decision(CommitRequest::from_decision(d_done, b"done", 13).unwrap())
            .unwrap();

        // Simulate checkpoint outbox failure while turn remains AwaitingCheckpoint!
        let ck = store
            .claim_next_outbox(OutboxLane::Checkpoint, 14)
            .unwrap()
            .unwrap();
        store.fail_outbox(ck.id, 15).unwrap();
    }

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path: Some(db_path),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    assert_eq!(
        srv.startup_reconciliation()
            .reset_checkpoint_outbox_ids
            .len(),
        1
    );

    let mut cleared = false;
    for _ in 0..40 {
        {
            let state = srv.state();
            let store = state.store.lock().unwrap();
            let snap = store.load_domain_snapshot().unwrap();
            if !snap.pending_checkpoints.contains(&tid) {
                cleared = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        cleared,
        "recovered AwaitingCheckpoint turn must finish checkpointing and clear barrier"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn astra_m1_git_commit_intermediate_failure_records_sha_and_prevents_in_flight_spin() {
    let repo = init_git_repo();
    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws).await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_m1_reg").unwrap(),
                root_path: repo.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    fs::write(repo.path().join("m1.txt"), "hello m1\n").unwrap();
    srv.state().inject_git_commit_intermediate_failure_once();

    let commit_cmd = CommandId::new("cmd_m1_gc").unwrap();
    let commit_params = serde_json::to_value(GitCommitParams {
        command_id: commit_cmd.clone(),
        workspace_id: reg.default_workspace.id,
        thread_id: None,
        message: "feat: m1 commit".to_owned(),
        stage_all: Some(true),
        paths: None,
        expected_diff_sha256: None,
        push: Some(false),
    })
    .unwrap();

    let (code1, msg1) = rpc_call_full(&mut ws, "gc1", RpcMethod::GitCommit, commit_params.clone())
        .await
        .unwrap_err();
    assert_eq!(code1, RpcErrorCode::InternalError);

    let created_sha = git(repo.path(), &["rev-parse", "HEAD"]);
    assert!(
        msg1.contains(&created_sha),
        "error must surface created commit SHA {created_sha}, got: {msg1}"
    );
    assert_eq!(git(repo.path(), &["rev-list", "--count", "HEAD"]), "2");

    // Reservation must be `Failed` (NOT stuck `InFlight` with NULL intermediate_json).
    {
        let state = srv.state();
        let store = state.store.lock().unwrap();
        let rec = store.lookup_receipt(&commit_cmd).unwrap().unwrap();
        assert_eq!(rec.status, CommandReceiptStatus::Failed);
        assert!(
            rec.error_json
                .as_deref()
                .is_some_and(|e| e.contains(&created_sha))
        );
    }

    // Retrying same command_id immediately surfaces the exact SHA without creating a duplicate commit!
    let (code2, msg2) = rpc_call_full(&mut ws, "gc2", RpcMethod::GitCommit, commit_params)
        .await
        .unwrap_err();
    assert_eq!(code2, RpcErrorCode::InternalError);
    assert!(msg2.contains(&created_sha));
    assert_eq!(git(repo.path(), &["rev-list", "--count", "HEAD"]), "2");

    srv.shutdown().await;
}

#[tokio::test]
async fn astra_m2_git_subdir_captures_real_checkpoint_and_corrupt_dot_git_fails_closed() {
    let repo = init_git_repo();
    let subdir = repo.path().join("packages").join("app");
    fs::create_dir_all(&subdir).unwrap();

    let corrupt_dir = TempDir::new().unwrap();
    fs::write(
        corrupt_dir.path().join(".git"),
        "gitdir: /nonexistent/corrupt/gitdir\n",
    )
    .unwrap();

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws).await;
    send_frame(
        &mut ws,
        &ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        },
    )
    .await;
    let _ = recv_frame(&mut ws).await;

    // 1. Register Git subdirectory as LocalDir: MUST detect enclosing repo, persist start_ref,
    //    and capture a real hidden Git checkpoint (NEVER skipped_non_git: true)!
    let sub_reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "reg_sub",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_m2_sub_reg").unwrap(),
                root_path: subdir.to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    fs::write(subdir.join("sub.txt"), "subdir edit\n").unwrap();
    let sub_thr: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "tc_sub",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_m2_sub_thr").unwrap(),
                workspace_id: sub_reg.default_workspace.id,
                title: None,
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("run inside subdir".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let sub_turn = sub_thr.turn_id.unwrap();

    let mut saw_real_ckpt = false;
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await
            && let DomainEvent::CheckpointCaptured {
                turn_id,
                git_ref,
                skipped_non_git,
                ..
            } = env.event
            && turn_id == sub_turn
        {
            assert_ne!(skipped_non_git, Some(true));
            assert!(git_ref.starts_with("refs/oap/checkpoints/"));
            saw_real_ckpt = true;
            break;
        }
    }
    assert!(saw_real_ckpt);

    // 2. Register corrupt `.git` dir: `probe_git_repo` returns `GitProbe::Error` -> fail closed!
    let bad_reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "reg_bad",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_m2_bad_reg").unwrap(),
                root_path: corrupt_dir.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let bad_thr: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "tc_bad",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_m2_bad_thr").unwrap(),
                workspace_id: bad_reg.default_workspace.id,
                title: None,
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("must fail on corrupt dot git".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let bad_turn = bad_thr.turn_id.unwrap();

    let mut saw_failed = false;
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await
            && let DomainEvent::TurnCompleted {
                turn_id, status, ..
            } = env.event
            && turn_id == bad_turn
        {
            assert_eq!(status, TurnCompletionStatus::Failed);
            saw_failed = true;
            break;
        }
    }
    assert!(saw_failed);

    srv.shutdown().await;
}

#[derive(Debug)]
struct NoSteerAcpHarness {
    steer_calls: Arc<AtomicUsize>,
}

#[derive(Debug)]
struct NoSteerAcpSession {
    mode: InteractionMode,
    steer_calls: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    tx: broadcast::Sender<HarnessEvent>,
}

#[async_trait]
impl Harness for NoSteerAcpHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Acp
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            supports_steer: true,
            supports_resume: false,
            supports_fork: false,
            supports_permission_mediation: true,
            supports_plan_mode: false,
        }
    }

    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Acp,
            binary_name: "acp-nosteer".to_owned(),
            available: true,
            binary_path: None,
            version: None,
            capabilities: self.capabilities(),
        }
    }

    async fn start(
        &self,
        cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(NoSteerAcpSession {
            mode: cfg.interaction_mode,
            steer_calls: Arc::clone(&self.steer_calls),
            closed: Arc::new(AtomicBool::new(false)),
            tx,
        }))
    }
}

#[async_trait]
impl HarnessSession for NoSteerAcpSession {
    fn native_session_id(&self) -> Option<String> {
        None
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn interaction_mode(&self) -> InteractionMode {
        self.mode
    }

    fn supports_steering(&self) -> bool {
        false
    }

    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let _ = tx.send(HarnessEvent::AssistantDelta {
                turn_id: req.turn_id.clone(),
                item_id: "acp_1".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "working ".to_owned(),
            });
            tokio::time::sleep(Duration::from_millis(250)).await;
            let _ = tx.send(HarnessEvent::TurnCompleted {
                turn_id: req.turn_id,
                status: TurnCompletionStatus::Succeeded,
                summary: Some("acp done".to_owned()),
                error_code: None,
                quiet: false,
                duration_ms: 250,
            });
        });
        Ok(())
    }

    async fn steer(
        &self,
        _expected_turn_id: Option<&TurnId>,
        _prompt: String,
    ) -> Result<bool, HarnessError> {
        self.steer_calls.fetch_add(1, Ordering::SeqCst);
        Err(HarnessError::Unsupported("steering not negotiated"))
    }

    async fn interrupt(
        &self,
        _expected_turn_id: &TurnId,
        _reason: Option<String>,
    ) -> Result<bool, HarnessError> {
        Ok(false)
    }

    async fn resolve_approval(
        &self,
        _approval_id: ApprovalId,
        _decision: ApprovalDecision,
        _feedback: Option<String>,
    ) -> Result<(), HarnessError> {
        Ok(())
    }

    fn events(&self) -> broadcast::Receiver<HarnessEvent> {
        self.tx.subscribe()
    }

    async fn close(&self) -> Result<(), HarnessError> {
        self.closed.store(true, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn astra_m3_non_steering_acp_session_surfaces_explicit_notice_without_calling_steer() {
    let dir = TempDir::new().unwrap();
    let steer_calls = Arc::new(AtomicUsize::new(0));
    let mut reg_harnesses = HarnessRegistry::default();
    reg_harnesses.register(Arc::new(NoSteerAcpHarness {
        steer_calls: Arc::clone(&steer_calls),
    }));

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        harness_registry: Some(reg_harnesses),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws).await;
    send_frame(
        &mut ws,
        &ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        },
    )
    .await;
    let _ = recv_frame(&mut ws).await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_m3_reg").unwrap(),
                root_path: dir.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Acp),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_m3_thr").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: None,
                harness: Some(HarnessKind::Acp),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("start acp".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn_id = thr.turn_id.unwrap();

    // Wait for turn to be active on session.
    for _ in 0..40 {
        if let ServerFrame::TurnDelta(td) = recv_frame(&mut ws).await
            && td.turn_id == thr.thread.latest_turn_id.clone().unwrap()
        {
            break;
        }
    }

    let _ = rpc_call_full(
        &mut ws,
        "st",
        RpcMethod::ThreadSteer,
        serde_json::to_value(ThreadSteerParams {
            command_id: CommandId::new("cmd_m3_steer").unwrap(),
            thread_id: thr.thread.id,
            prompt: "pivot mid-turn".to_owned(),
            queue_item_id: None,
        })
        .unwrap(),
    )
    .await
    .unwrap();

    let mut saw_stderr_notice = false;
    let mut saw_system_msg = false;
    for _ in 0..40 {
        match recv_frame(&mut ws).await {
            ServerFrame::CommandOutput(out)
                if out.turn_id == turn_id && out.stream == CommandOutputStream::Stderr =>
            {
                assert!(out.data.contains("steering"));
                saw_stderr_notice = true;
            }
            ServerFrame::Event(env) => {
                if let DomainEvent::TurnMessage {
                    turn_id: tid,
                    role,
                    content,
                    ..
                } = env.event
                    && tid == turn_id
                    && role == MessageRole::System
                    && content.contains("steering")
                {
                    saw_system_msg = true;
                }
            }
            _ => {}
        }
        if saw_stderr_notice && saw_system_msg {
            break;
        }
    }
    assert!(saw_stderr_notice && saw_system_msg);
    assert_eq!(steer_calls.load(Ordering::SeqCst), 0);

    srv.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn astra_m5_m6_l1_pty_open_captures_early_output_and_lag_emits_stream_pty_error() {
    let dir = TempDir::new().unwrap();
    let script_path = dir.path().join("fast-banner.sh");
    fs::write(&script_path, "#!/bin/sh\necho early-banner-123\nsleep 2\n").unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws).await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_m5_reg").unwrap(),
                root_path: dir.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    // Astra M5: `pty.open` subscribes BEFORE the reader thread starts, capturing immediate output!
    let opened: PtyOpenResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "po",
            RpcMethod::PtyOpen,
            serde_json::to_value(PtyOpenParams {
                command_id: CommandId::new("cmd_m5_open").unwrap(),
                workspace_id: reg.default_workspace.id,
                thread_id: None,
                cols: 80,
                rows: 24,
                shell: Some(script_path.to_string_lossy().into_owned()),
                attach_thread_id: None,
                resume_native_session: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    let mut received = String::new();
    for _ in 0..30 {
        if let ServerFrame::PtyOutput(frame) = recv_frame(&mut ws).await
            && frame.pty_id == opened.pty_id
        {
            received.push_str(&frame.data);
            if received.contains("early-banner-123") {
                break;
            }
        }
    }
    assert!(
        received.contains("early-banner-123"),
        "pty.open must capture initial output without dropping early bytes; got {received:?}"
    );

    // Astra M6 + L1: Broadcast lag emits explicit ServerFrame::PtyError(operation: Stream, RateLimited)!
    let notified = srv.state().hub.broadcast_pty_lagged(42);
    assert!(notified >= 1);

    let mut saw_lag_err = false;
    for _ in 0..20 {
        if let ServerFrame::PtyError {
            pty_id,
            operation,
            code,
            message,
        } = recv_frame(&mut ws).await
            && pty_id == opened.pty_id
        {
            assert_eq!(operation, PtyErrorOp::Stream);
            assert_eq!(code, RpcErrorCode::RateLimited);
            assert!(message.contains("42"));
            assert!(message.contains("reattach"));
            saw_lag_err = true;
            break;
        }
    }
    assert!(saw_lag_err);

    srv.shutdown().await;
}

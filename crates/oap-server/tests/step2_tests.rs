#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use oap_domain::{
    ApprovalDecision, CommandId, Decision, DecisionReceipt, DeliveryMode, DiffScope, DomainCommand,
    DomainEvent, HarnessKind, InteractionMode, OutboxEffect, OutboxEffectPayload, OutboxLane,
    PriorityClass, ProjectId, RpcErrorCode, ThreadId, TurnCompletionStatus, TurnId, WorkspaceId,
    WorkspaceKind,
};
use oap_harness::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessRegistry,
    HarnessSession, HarnessSessionConfig, MockHarnessConfig, TurnRequest,
};
use oap_protocol::{
    ApprovalResolveParams, ApprovalResolveResult, ClientFrame, DiffGetParams, DiffGetResult,
    GitCommitParams, GitCommitResult, ProjectRegisterParams, ProjectRegisterResult,
    PtyAttachParams, PtyAttachResult, PtyListParams, PtyListResult, PtyOpenParams, PtyOpenResult,
    RpcMethod, ServerFrame, SessionAttachParams, ThreadCreateParams, ThreadCreateResult,
    ThreadSendParams, ThreadSendResult, WorkspaceCreateParams,
};
use oap_server::{OapServer, ServerConfig};
use oap_store::{CommitRequest, EventSink, SqliteEventStore};
use oap_worktree::list_worktrees;
use tempfile::TempDir;
use tokio::sync::broadcast;
use tokio_tungstenite::tungstenite::Message;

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

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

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

async fn rpc_call(
    ws: &mut WsStream,
    id: &str,
    method: RpcMethod,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcErrorCode> {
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
            ServerFrame::RpcError { id: rid, code, .. } if rid == id => return Err(code),
            _ => {}
        }
    }
}

#[tokio::test]
async fn h1_m5_crash_restart_replays_resolved_approval_and_git_commit_push_without_duplicate() {
    let db_dir = TempDir::new().unwrap();
    let db_path = db_dir.path().join("state.db");
    let repo = init_git_repo();
    let bare_remote = TempDir::new().unwrap();
    git(bare_remote.path(), &["init", "--bare"]);

    // Boot #1: register repo, run [approve] turn, resolve approval, attempt git.commit(push=true) before remote exists.
    let srv1 = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path: Some(db_path.clone()),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let (mut ws1, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv1.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws1).await;
    send_frame(
        &mut ws1,
        &ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        },
    )
    .await;
    let _ = recv_frame(&mut ws1).await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws1,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_h1_reg").unwrap(),
                root_path: repo.path().to_string_lossy().into_owned(),
                name: Some("h1repo".to_owned()),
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
    let ws_id = reg.default_workspace.id.clone();

    let created: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws1,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_h1_thr").unwrap(),
                workspace_id: ws_id.clone(),
                title: None,
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("please [approve]".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    let approval_id = loop {
        if let ServerFrame::Event(env) = recv_frame(&mut ws1).await
            && let DomainEvent::ApprovalRequested { approval } = env.event
        {
            break approval.id;
        }
    };

    let resolve_params = serde_json::to_value(ApprovalResolveParams {
        command_id: CommandId::new("cmd_m5_apr_res").unwrap(),
        approval_id,
        decision: ApprovalDecision::AllowOnce,
        feedback: None,
        rule_patterns: None,
    })
    .unwrap();
    let resolved1: ApprovalResolveResult = serde_json::from_value(
        rpc_call(
            &mut ws1,
            "apr1",
            RpcMethod::ApprovalResolve,
            resolve_params.clone(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    // Wait for checkpoint so turn finishes cleanly.
    loop {
        if let ServerFrame::Event(env) = recv_frame(&mut ws1).await
            && matches!(env.event, DomainEvent::CheckpointCaptured { .. })
        {
            break;
        }
    }

    // Create a file and invoke git.commit(push=true) while `origin` remote is NOT configured yet.
    fs::write(repo.path().join("feature.txt"), "hello\n").unwrap();
    let commit_params = serde_json::to_value(GitCommitParams {
        command_id: CommandId::new("cmd_h1_commit_push").unwrap(),
        workspace_id: ws_id,
        thread_id: Some(created.thread.id),
        message: "feat: atomic commit+push".to_owned(),
        stage_all: Some(true),
        paths: None,
        expected_diff_sha256: None,
        push: Some(true),
    })
    .unwrap();
    let push_err = rpc_call(&mut ws1, "gc1", RpcMethod::GitCommit, commit_params.clone())
        .await
        .unwrap_err();
    assert_eq!(push_err, RpcErrorCode::InvalidParams);

    // Local commit ALREADY landed (2 commits total: init + feature).
    assert_eq!(git(repo.path(), &["rev-list", "--count", "HEAD"]), "2");
    let first_sha = git(repo.path(), &["rev-parse", "HEAD"]);

    // Shutdown server (simulating process restart!) and add `origin` bare remote.
    srv1.shutdown().await;
    git(
        repo.path(),
        &[
            "remote",
            "add",
            "origin",
            bare_remote.path().to_str().unwrap(),
        ],
    );

    // Boot #2 on the EXACT same SQLite DB file!
    let srv2 = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path: Some(db_path),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let (mut ws2, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv2.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws2).await;

    // M5: Replaying resolved approval command_id after restart returns cached receipt instead of Conflict!
    let seq_before_replay = srv2.state().latest_seq().unwrap();
    let resolved2: ApprovalResolveResult = serde_json::from_value(
        rpc_call(&mut ws2, "apr2", RpcMethod::ApprovalResolve, resolve_params)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(resolved2.approval.id, resolved1.approval.id);
    assert_eq!(srv2.state().latest_seq().unwrap(), seq_before_replay);

    // H1: Retrying git.commit(push=true) with same command_id pushes EXISTING commit (still 2 commits, exact SHA!).
    let committed: GitCommitResult = serde_json::from_value(
        rpc_call(&mut ws2, "gc2", RpcMethod::GitCommit, commit_params.clone())
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(committed.commit_sha, first_sha);
    assert!(committed.pushed);
    assert_eq!(git(repo.path(), &["rev-list", "--count", "HEAD"]), "2");
    assert_eq!(
        git(bare_remote.path(), &["rev-parse", "refs/heads/main"]),
        first_sha
    );

    // Replaying completed git.commit returns exact cached receipt with zero duplicate commits/events.
    let seq_after_commit = srv2.state().latest_seq().unwrap();
    let committed_replay: GitCommitResult = serde_json::from_value(
        rpc_call(&mut ws2, "gc3", RpcMethod::GitCommit, commit_params)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(committed_replay.commit_sha, first_sha);
    assert_eq!(srv2.state().latest_seq().unwrap(), seq_after_commit);

    srv2.shutdown().await;
}

#[tokio::test]
async fn git_commit_checks_the_reviewed_diff_before_committing_a_scoped_rename() {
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
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::json!({"command_id": "cmd_reg", "root_path": repo.path()}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let created: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "create",
            RpcMethod::ThreadCreate,
            serde_json::json!({
                "command_id": "cmd_create", "workspace_id": reg.default_workspace.id,
                "harness": HarnessKind::Mock, "title": "Review",
            }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let new_path = " new.md ";
    git(repo.path(), &["mv", "README.md", new_path]);
    let review: DiffGetResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "review",
            RpcMethod::DiffGet,
            serde_json::json!({"thread_id": created.thread.id, "scope": DiffScope::Uncommitted}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let mut params = serde_json::json!({
        "command_id": "cmd_stale", "workspace_id": reg.default_workspace.id,
        "message": "rename", "expected_diff_sha256": review.diff_sha256,
        "paths": [review.files[0].old_path, review.files[0].path],
    });
    let head = git(repo.path(), &["rev-parse", "HEAD"]);
    fs::write(repo.path().join(new_path), "# changed\n").unwrap();
    let code = rpc_call(&mut ws, "stale", RpcMethod::GitCommit, params.clone())
        .await
        .unwrap_err();
    assert_eq!(code, RpcErrorCode::Conflict);
    assert_eq!(git(repo.path(), &["rev-parse", "HEAD"]), head);

    fs::write(repo.path().join(new_path), "# initial\n").unwrap();
    params["command_id"] = "cmd_reviewed".into();
    rpc_call(&mut ws, "commit", RpcMethod::GitCommit, params)
        .await
        .unwrap();
    assert_eq!(git(repo.path(), &["show", "HEAD: new.md "]), "# initial");
    assert_eq!(git(repo.path(), &["status", "--porcelain"]), "");
    srv.shutdown().await;
}

#[tokio::test]
async fn m6_workspace_create_rolls_back_git_worktree_when_sqlite_commit_fails() {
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
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_m6_reg").unwrap(),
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

    assert_eq!(list_worktrees(repo.path()).unwrap().len(), 1);
    srv.state().inject_workspace_commit_failure_once();

    let err = rpc_call(
        &mut ws,
        "wc",
        RpcMethod::WorkspaceCreate,
        serde_json::to_value(WorkspaceCreateParams {
            command_id: CommandId::new("cmd_m6_wc").unwrap(),
            project_id: reg.project.id,
            kind: WorkspaceKind::GitWorktree,
            name: Some("rollback-wt".to_owned()),
            branch: Some("feat/rollback-check".to_owned()),
            base_ref: Some("main".to_owned()),
            trust_mode: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(err, RpcErrorCode::InternalError);

    // Worktree created on disk AND its newly created branch must both have been rolled back!
    assert_eq!(list_worktrees(repo.path()).unwrap().len(), 1);
    assert!(
        git(repo.path(), &["branch", "--list", "feat/rollback-check"]).is_empty(),
        "rollback_worktree must also delete the newly created branch"
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn h2_startup_reconciliation_interrupts_orphaned_turns_and_recovers_checkpoints() {
    let db_dir = TempDir::new().unwrap();
    let db_path = db_dir.path().join("crash.db");
    let work_dir = TempDir::new().unwrap();

    // Seed an orphaned active turn + claimed ProviderTurn outbox + claimed Checkpoint outbox.
    {
        let mut store = SqliteEventStore::open(&db_path).unwrap();
        let pid = ProjectId::new("proj_h2").unwrap();
        let wid = WorkspaceId::new("ws_h2").unwrap();
        let tid = ThreadId::new("thr_h2").unwrap();
        let turn1 = TurnId::new("trn_h2_active").unwrap();
        let turn_ckpt = TurnId::new("trn_h2_ckpt").unwrap();

        let snap = store.load_domain_snapshot().unwrap();
        let d_reg = oap_domain::Orchestrator::decide(
            &snap,
            DomainCommand::RegisterProject {
                command_id: CommandId::new("cmd_h2_reg").unwrap(),
                project_id: pid,
                default_workspace_id: wid.clone(),
                root_path: work_dir.path().to_string_lossy().into_owned(),
                name: Some("h2".to_owned()),
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            },
            100,
        )
        .unwrap();
        store
            .commit_decision(CommitRequest::from_decision(d_reg, b"reg", 100).unwrap())
            .unwrap();

        let snap = store.load_domain_snapshot().unwrap();
        let d_thr = oap_domain::Orchestrator::decide(
            &snap,
            DomainCommand::CreateThread {
                command_id: CommandId::new("cmd_h2_thr").unwrap(),
                thread_id: tid.clone(),
                initial_turn_id: Some(turn1.clone()),
                workspace_id: wid.clone(),
                title: Some("Orphaned".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("orphan prompt".to_owned()),
                priority_class: PriorityClass::Craft,
                harness_id: None,
            },
            101,
        )
        .unwrap();
        store
            .commit_decision(CommitRequest::from_decision(d_thr, b"thr", 101).unwrap())
            .unwrap();

        // Claim the ProviderTurn outbox row (simulating crash mid-turn).
        let claimed_pt = store
            .claim_next_outbox(OutboxLane::ProviderTurn, 102)
            .unwrap();
        assert!(claimed_pt.is_some());

        // Also seed a second thread with a claimed Checkpoint outbox row to verify recovery reset!
        let tid2 = ThreadId::new("thr_h2_ck").unwrap();
        let snap = store.load_domain_snapshot().unwrap();
        let d_t2 = oap_domain::Orchestrator::decide(
            &snap,
            DomainCommand::CreateThread {
                command_id: CommandId::new("cmd_h2_t2").unwrap(),
                thread_id: tid2.clone(),
                initial_turn_id: Some(turn_ckpt.clone()),
                workspace_id: wid,
                title: Some("CheckpointRecover".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("ckpt prompt".to_owned()),
                priority_class: PriorityClass::Craft,
                harness_id: None,
            },
            103,
        )
        .unwrap();
        store
            .commit_decision(CommitRequest::from_decision(d_t2, b"t2", 103).unwrap())
            .unwrap();
        let claimed_pt2 = store
            .claim_next_outbox(OutboxLane::ProviderTurn, 103)
            .unwrap()
            .unwrap();
        store.complete_outbox(claimed_pt2.id, 103).unwrap();
        let snap = store.load_domain_snapshot().unwrap();
        let d_done = oap_domain::Orchestrator::decide(
            &snap,
            DomainCommand::RecordTurnCompleted {
                command_id: CommandId::new("cmd_h2_done").unwrap(),
                thread_id: tid2,
                turn_id: turn_ckpt,
                status: TurnCompletionStatus::Succeeded,
                summary: Some("ok".to_owned()),
                error_code: None,
                quiet: false,
                duration_ms: 5,
            },
            104,
        )
        .unwrap();
        store
            .commit_decision(CommitRequest::from_decision(d_done, b"done", 104).unwrap())
            .unwrap();
        let claimed_ck = store
            .claim_next_outbox(OutboxLane::Checkpoint, 105)
            .unwrap();
        assert!(claimed_ck.is_some());
    }

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path: Some(db_path),
        ..ServerConfig::default()
    })
    .await
    .unwrap();

    let rec = srv.startup_reconciliation();
    assert_eq!(rec.interrupted_turn_ids.len(), 1);
    assert_eq!(rec.interrupted_turn_ids[0].as_str(), "trn_h2_active");
    assert_eq!(rec.retired_provider_outbox_ids.len(), 1);
    assert_eq!(rec.reset_checkpoint_outbox_ids.len(), 1);

    // Wait briefly for the reset Checkpoint outbox row to run and clear thr_h2_ck's barrier!
    let mut ckpt_done = false;
    for _ in 0..30 {
        {
            let state = srv.state();
            let store = state.store.lock().unwrap();
            let snap = store.load_domain_snapshot().unwrap();
            if !snap
                .pending_checkpoints
                .contains(&ThreadId::new("thr_h2_ck").unwrap())
            {
                ckpt_done = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ckpt_done, "recovered checkpoint outbox must complete");
    srv.shutdown().await;
}

#[derive(Debug)]
struct CountingHarness {
    kind: HarnessKind,
    send_count: Arc<AtomicUsize>,
    interrupt_count: Arc<AtomicUsize>,
    close_count: Arc<AtomicUsize>,
    delay: Duration,
}

#[derive(Debug)]
struct CountingSession {
    send_count: Arc<AtomicUsize>,
    interrupt_count: Arc<AtomicUsize>,
    close_count: Arc<AtomicUsize>,
    delay: Duration,
    interaction_mode: InteractionMode,
    closed: Arc<AtomicBool>,
    interrupted: Arc<AtomicBool>,
    current_turn_id: Arc<std::sync::Mutex<Option<TurnId>>>,
    tx: broadcast::Sender<HarnessEvent>,
}

#[async_trait]
impl Harness for CountingHarness {
    fn kind(&self) -> HarnessKind {
        self.kind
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
            kind: self.kind,
            binary_name: "counting".to_owned(),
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
        Ok(Box::new(CountingSession {
            send_count: Arc::clone(&self.send_count),
            interrupt_count: Arc::clone(&self.interrupt_count),
            close_count: Arc::clone(&self.close_count),
            delay: self.delay,
            interaction_mode: cfg.interaction_mode,
            closed: Arc::new(AtomicBool::new(false)),
            interrupted: Arc::new(AtomicBool::new(false)),
            current_turn_id: Arc::new(std::sync::Mutex::new(None)),
            tx,
        }))
    }
}

#[async_trait]
impl HarnessSession for CountingSession {
    fn native_session_id(&self) -> Option<String> {
        None
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn interaction_mode(&self) -> InteractionMode {
        self.interaction_mode
    }

    fn supports_steering(&self) -> bool {
        true
    }

    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(HarnessError::Closed);
        }
        self.send_count.fetch_add(1, Ordering::SeqCst);
        self.interrupted.store(false, Ordering::SeqCst);
        *self.current_turn_id.lock().unwrap() = Some(req.turn_id.clone());
        let tx = self.tx.clone();
        let delay = self.delay;
        let interrupted = Arc::clone(&self.interrupted);
        let current_turn_id = Arc::clone(&self.current_turn_id);
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let status = if interrupted.load(Ordering::SeqCst) {
                TurnCompletionStatus::Interrupted
            } else {
                TurnCompletionStatus::Succeeded
            };
            {
                let mut guard = current_turn_id.lock().unwrap();
                if guard.as_ref() == Some(&req.turn_id) {
                    *guard = None;
                }
            }
            let _ = tx.send(HarnessEvent::TurnCompleted {
                turn_id: req.turn_id,
                status,
                summary: Some("counting done".to_owned()),
                error_code: None,
                quiet: false,
                duration_ms: 1,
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
        expected_turn_id: &TurnId,
        _reason: Option<String>,
    ) -> Result<bool, HarnessError> {
        let matches = self.current_turn_id.lock().unwrap().as_ref() == Some(expected_turn_id);
        if !matches {
            return Ok(false);
        }
        self.interrupt_count.fetch_add(1, Ordering::SeqCst);
        self.interrupted.store(true, Ordering::SeqCst);
        Ok(true)
    }

    async fn resolve_approval(
        &self,
        _approval_id: oap_domain::ApprovalId,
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
        self.close_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn h3_pre_dispatch_cancel_and_stale_turn_interrupt_and_m7_harness_switch() {
    let work_dir = TempDir::new().unwrap();
    let mock_sends = Arc::new(AtomicUsize::new(0));
    let mock_interrupts = Arc::new(AtomicUsize::new(0));
    let mock_closes = Arc::new(AtomicUsize::new(0));
    let pi_sends = Arc::new(AtomicUsize::new(0));
    let pi_interrupts = Arc::new(AtomicUsize::new(0));
    let pi_closes = Arc::new(AtomicUsize::new(0));

    let mut reg_harnesses = HarnessRegistry::default();
    reg_harnesses.register(Arc::new(CountingHarness {
        kind: HarnessKind::Mock,
        send_count: Arc::clone(&mock_sends),
        interrupt_count: Arc::clone(&mock_interrupts),
        close_count: Arc::clone(&mock_closes),
        delay: Duration::from_millis(80),
    }));
    reg_harnesses.register(Arc::new(CountingHarness {
        kind: HarnessKind::Pi,
        send_count: Arc::clone(&pi_sends),
        interrupt_count: Arc::clone(&pi_interrupts),
        close_count: Arc::clone(&pi_closes),
        delay: Duration::from_millis(20),
    }));

    // (a) Pre-dispatch cancel: seed Turn + durable cancel intent BEFORE server/workers boot,
    // verify adapter.send_turn is NEVER invoked and turn finalizes Interrupted!
    let db_dir = TempDir::new().unwrap();
    let db_path = db_dir.path().join("h3.db");
    let pre_cancel_thread = ThreadId::new("thr_pre").unwrap();
    let pre_cancel_turn = TurnId::new("trn_pre").unwrap();
    {
        let mut store = SqliteEventStore::open(&db_path).unwrap();
        let pid = ProjectId::new("proj_h3").unwrap();
        let wid = WorkspaceId::new("ws_h3").unwrap();
        let snap = store.load_domain_snapshot().unwrap();
        let d_reg = oap_domain::Orchestrator::decide(
            &snap,
            DomainCommand::RegisterProject {
                command_id: CommandId::new("cmd_h3_reg").unwrap(),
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
                command_id: CommandId::new("cmd_h3_thr").unwrap(),
                thread_id: pre_cancel_thread.clone(),
                initial_turn_id: None,
                workspace_id: wid,
                title: None,
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: None,
                priority_class: PriorityClass::Craft,
                harness_id: None,
            },
            11,
        )
        .unwrap();
        store
            .commit_decision(CommitRequest::from_decision(d_thr, b"thr", 11).unwrap())
            .unwrap();
    }

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path: Some(db_path),
        harness_registry: Some(reg_harnesses),
        ..ServerConfig::default()
    })
    .await
    .unwrap();

    // Atomically enqueue StartTurn AND InterruptThread BEFORE waking ProviderTurn lane!
    {
        let state = srv.state();
        let mut store = state.store.lock().unwrap();
        let snap = store.load_domain_snapshot().unwrap();
        let d_send = oap_domain::Orchestrator::decide(
            &snap,
            DomainCommand::SendPrompt {
                command_id: CommandId::new("cmd_h3_pre_send").unwrap(),
                thread_id: pre_cancel_thread.clone(),
                turn_id: pre_cancel_turn.clone(),
                queue_item_id: "qi_1".to_owned(),
                prompt: "should never reach provider".to_owned(),
                delivery_mode: DeliveryMode::Steer,
                interaction_mode: None,
                harness: None,
                model: None,
                harness_id: None,
            },
            20,
        )
        .unwrap();
        store
            .commit_decision(CommitRequest::from_decision(d_send, b"send", 20).unwrap())
            .unwrap();
        let snap2 = store.load_domain_snapshot().unwrap();
        let d_int = oap_domain::Orchestrator::decide(
            &snap2,
            DomainCommand::InterruptThread {
                command_id: CommandId::new("cmd_h3_pre_int").unwrap(),
                thread_id: pre_cancel_thread.clone(),
                reason: Some("cancelled pre-dispatch".to_owned()),
            },
            21,
        )
        .unwrap();
        store
            .commit_decision(CommitRequest::from_decision(d_int, b"int", 21).unwrap())
            .unwrap();
    }
    srv.state()
        .wake_lanes(&[OutboxLane::ProviderTurn, OutboxLane::Cancel]);

    let mut pre_interrupted = false;
    for _ in 0..40 {
        {
            let state = srv.state();
            let store = state.store.lock().unwrap();
            if let Some(turn) = store
                .get_turn_for_thread(&pre_cancel_thread, &pre_cancel_turn)
                .unwrap()
                && turn.status == oap_domain::TurnLifecycleStatus::Interrupted
            {
                pre_interrupted = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(pre_interrupted);
    assert_eq!(
        mock_sends.load(Ordering::SeqCst),
        0,
        "pre-cancelled turn must NEVER be dispatched to adapter"
    );

    // (b) Stale-turn interrupt + M7 harness switch!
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

    // Launch real Turn 2 on MockHarness.
    let send2: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "s2",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_h3_turn2").unwrap(),
                thread_id: pre_cancel_thread.clone(),
                prompt: "turn 2 must finish".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: Some(HarnessKind::Mock),
                model: None,
                review_comment_ids: None,
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn2_id = send2.turn_id.unwrap();

    // Inject a STALE Cancel outbox targeting `pre_cancel_turn` while `turn2_id` is active!
    {
        let state = srv.state();
        let mut store = state.store.lock().unwrap();
        let stale_decision = Decision {
            command_id: CommandId::new("cmd_stale_cancel").unwrap(),
            method: "internal.stale_cancel",
            events: Vec::new(),
            effects: vec![OutboxEffect {
                lane: OutboxLane::Cancel,
                thread_id: Some(pre_cancel_thread.clone()),
                payload: OutboxEffectPayload::InterruptTurn {
                    thread_id: pre_cancel_thread.clone(),
                    turn_id: Some(pre_cancel_turn),
                    reason: Some("stale".to_owned()),
                    requested_at_ms: 25,
                },
            }],
            receipt: DecisionReceipt::ThreadInterrupted {
                thread_id: pre_cancel_thread.clone(),
                interrupted_turn_id: None,
                accepted: true,
            },
            replayed: false,
        };
        store
            .commit_decision(CommitRequest::from_decision(stale_decision, b"stale", 25).unwrap())
            .unwrap();
    }
    srv.state().wake_lanes(&[OutboxLane::Cancel]);

    // Turn 2 MUST succeed un-interrupted!
    let mut turn2_succeeded = false;
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await {
            match env.event {
                DomainEvent::TurnCompleted {
                    turn_id, status, ..
                } if turn_id == turn2_id => {
                    assert_eq!(status, TurnCompletionStatus::Succeeded);
                }
                DomainEvent::CheckpointCaptured { turn_id, .. } if turn_id == turn2_id => {
                    turn2_succeeded = true;
                    break;
                }
                _ => {}
            }
        }
    }
    assert!(turn2_succeeded);
    assert_eq!(
        mock_interrupts.load(Ordering::SeqCst),
        0,
        "stale interrupt must never interrupt newer Turn 2"
    );

    // M7: Switch thread harness to `Pi` on Turn 3 -> old `Mock` session MUST be closed and replaced!
    let send3: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "s3",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_m7_switch_pi").unwrap(),
                thread_id: pre_cancel_thread,
                prompt: "turn 3 on pi".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: Some(HarnessKind::Pi),
                model: None,
                review_comment_ids: None,
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn3_id = send3.turn_id.unwrap();
    loop {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await
            && let DomainEvent::CheckpointCaptured { turn_id, .. } = env.event
            && turn_id == turn3_id
        {
            break;
        }
    }
    assert_eq!(
        mock_closes.load(Ordering::SeqCst),
        1,
        "old Mock session must close on switch"
    );
    assert_eq!(
        pi_sends.load(Ordering::SeqCst),
        1,
        "new Pi session must run Turn 3"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn h4_m3_replay_1500_events_and_concurrent_commits_stay_ordered_without_4008() {
    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        per_client_queue_capacity: 64,
        ..ServerConfig::default()
    })
    .await
    .unwrap();

    // Seed 1,500 durable events directly (> 1,024 hub queue AND > 64 per-client queue!).
    let tid = ThreadId::new("thr_bulk").unwrap();
    for i in 1..=1500u64 {
        srv.state()
            .append_and_broadcast_event(DomainEvent::SecurityRedacted {
                thread_id: tid.clone(),
                turn_id: None,
                reason_code: format!("r{i}"),
                detail_summary: "bulk".to_owned(),
                occurred_at_ms: i,
            })
            .unwrap();
    }
    let repo_for_attach = init_git_repo();
    let mut rpc_ws = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap()
        .0;
    let _ = recv_frame(&mut rpc_ws).await;
    let reg_res: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut rpc_ws,
            "reg_ord",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_reg_ord").unwrap(),
                root_path: repo_for_attach.path().to_string_lossy().into_owned(),
                name: Some("ord-attach".to_owned()),
                default_harness: None,
                harness_id: None,
                default_trust_mode: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let seeded_seq = srv.state().latest_seq().unwrap();

    let log_id = srv.state().event_log_id.clone();

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws).await;

    // Subscribe from seq=0 while concurrently committing live events and session.attach RPCs!
    send_frame(
        &mut ws,
        &ClientFrame::Subscribe {
            last_seq: Some(0),
            event_log_id: Some(log_id.clone()),
            thread_id: None,
        },
    )
    .await;

    let live_state = srv.state();
    let live_tid = tid.clone();
    let committer = tokio::spawn(async move {
        for i in 1501..=1510u64 {
            live_state
                .append_and_broadcast_event(DomainEvent::SecurityRedacted {
                    thread_id: live_tid.clone(),
                    turn_id: None,
                    reason_code: format!("live{i}"),
                    detail_summary: "concurrent".to_owned(),
                    occurred_at_ms: i,
                })
                .unwrap();
            tokio::task::yield_now().await;
        }
    });
    let attach_ws_id = reg_res.default_workspace.id;
    let attacher = tokio::spawn(async move {
        for i in 0..5u64 {
            let _ = rpc_call(
                &mut rpc_ws,
                &format!("att_ord_{i}"),
                RpcMethod::SessionAttach,
                serde_json::to_value(SessionAttachParams {
                    command_id: CommandId::new(format!("cmd_att_ord_{i}")).unwrap(),
                    workspace_id: attach_ws_id.clone(),
                    harness: HarnessKind::Claude,
                    harness_id: Some("claude".to_owned()),
                    native_session_id: format!("sess-ord-{i}"),
                    model: None,
                    title: None,
                })
                .unwrap(),
            )
            .await
            .unwrap();
            tokio::task::yield_now().await;
        }
    });

    let total_expected = seeded_seq + 10 + 5;
    let mut expected_seq = 1u64;
    let mut saw_attached = 0usize;
    while expected_seq <= total_expected {
        match recv_frame(&mut ws).await {
            ServerFrame::Event(env) => {
                assert_eq!(env.event_log_id, log_id);
                assert_eq!(
                    env.seq, expected_seq,
                    "events must arrive strictly contiguous without gaps or duplicates"
                );
                if let DomainEvent::ThreadCreated { thread } = &env.event
                    && thread
                        .native_session_id
                        .as_deref()
                        .is_some_and(|sid| sid.starts_with("sess-ord-"))
                {
                    saw_attached += 1;
                }
                expected_seq += 1;
            }
            other => panic!("unexpected frame during concurrent replay: {other:?}"),
        }
    }
    committer.await.unwrap();
    attacher.await.unwrap();
    assert_eq!(
        saw_attached, 5,
        "all session.attach events must arrive in-order"
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn h6_m1_m2_l1_checkpoint_failed_queued_auto_start_turn_diff_and_review_comments() {
    let repo = init_git_repo();
    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        mock_harness_config: MockHarnessConfig {
            step_delay: Duration::from_millis(5),
            slow_turn_delay: Duration::from_millis(120),
        },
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
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_all_reg").unwrap(),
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
    let ws_id = reg.default_workspace.id.clone();

    let t1: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "t1",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_all_t1").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("Primary".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: None,
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let t2: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "t2",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_all_t2").unwrap(),
                workspace_id: ws_id,
                title: Some("Sibling".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: None,
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    // L1: Non-empty review_comment_ids MUST fail closed with InvalidParams.
    let rc_err = rpc_call(
        &mut ws,
        "rc_bad",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_l1_rc").unwrap(),
            thread_id: t1.thread.id.clone(),
            prompt: "apply review".to_owned(),
            delivery_mode: None,
            interaction_mode: None,
            harness: None,
            model: None,
            review_comment_ids: Some(vec!["rc_1".to_owned()]),
            harness_id: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(rc_err, RpcErrorCode::InvalidParams);

    // M1 + M2: Start slow Turn 1, edit `turn1.txt` during Turn 1, AND queue Turn 2!
    let send1: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "s1",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_m1_s1").unwrap(),
                thread_id: t1.thread.id.clone(),
                prompt: "[slow] turn one".to_owned(),
                delivery_mode: Some(DeliveryMode::Steer),
                interaction_mode: None,
                harness: None,
                model: None,
                review_comment_ids: None,
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn1_id = send1.turn_id.unwrap();
    fs::write(repo.path().join("turn1.txt"), "authored in turn 1\n").unwrap();

    let queued: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "s2_q",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_m1_q").unwrap(),
                thread_id: t1.thread.id.clone(),
                prompt: "queued turn two".to_owned(),
                delivery_mode: Some(DeliveryMode::Queue),
                interaction_mode: None,
                harness: None,
                model: None,
                review_comment_ids: None,
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(queued.queue_item_id.is_some());

    // Wait for Turn 1 checkpoint AND automatic execution + completion of queued Turn 2!
    let mut saw_t1_ckpt = false;
    let mut turn2_id: Option<TurnId> = None;
    let mut saw_t2_ckpt = false;
    for _ in 0..80 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await {
            match env.event {
                DomainEvent::CheckpointCaptured {
                    turn_id,
                    skipped_non_git,
                    ..
                } if turn_id == turn1_id => {
                    assert_ne!(skipped_non_git, Some(true));
                    saw_t1_ckpt = true;
                }
                DomainEvent::TurnStarted {
                    turn_id, prompt, ..
                } if prompt == "queued turn two" => {
                    turn2_id = Some(turn_id);
                }
                DomainEvent::CheckpointCaptured { turn_id, .. }
                    if turn2_id.as_ref() == Some(&turn_id) =>
                {
                    saw_t2_ckpt = true;
                    break;
                }
                _ => {}
            }
        }
    }
    assert!(saw_t1_ckpt && turn2_id.is_some() && saw_t2_ckpt);

    // M2: Commit unrelated later work on branch; Turn 1 diff MUST still contain ONLY `turn1.txt`!
    fs::write(repo.path().join("after_turn1.txt"), "later commit\n").unwrap();
    git(repo.path(), &["add", "after_turn1.txt"]);
    git(repo.path(), &["commit", "-m", "unrelated later commit"]);

    let diff1: DiffGetResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "dg1",
            RpcMethod::DiffGet,
            serde_json::to_value(DiffGetParams {
                thread_id: t1.thread.id.clone(),
                scope: Some(DiffScope::Turn),
                turn_id: Some(turn1_id.clone()),
                include_patch: Some(true),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let paths: Vec<&str> = diff1.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, vec!["turn1.txt"]);

    // M2: Asking for Thread 1's turn_id on Thread 2 MUST fail with NotFound!
    let ownership_err = rpc_call(
        &mut ws,
        "dg_bad",
        RpcMethod::DiffGet,
        serde_json::to_value(DiffGetParams {
            thread_id: t2.thread.id.clone(),
            scope: Some(DiffScope::Turn),
            turn_id: Some(turn1_id),
            include_patch: Some(false),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(ownership_err, RpcErrorCode::NotFound);

    // H6: Start a slow turn on Thread 2 while `.git/HEAD` is valid (so `start_ref` persists),
    // then corrupt `.git/HEAD` mid-turn so Git checkpoint fails -> MUST emit `checkpoint.failed`
    // (never fake `checkpoint.captured`) and keep checkpoint barrier active!
    let send_broken: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "s_h6",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_h6_send").unwrap(),
                thread_id: t2.thread.id.clone(),
                prompt: "[slow] trigger broken git checkpoint".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                model: None,
                review_comment_ids: None,
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let broken_turn_id = send_broken.turn_id.unwrap();

    // Wait until the turn begins streaming (after `start_ref` was captured), then corrupt `.git/HEAD`.
    for _ in 0..40 {
        if let ServerFrame::TurnDelta(td) = recv_frame(&mut ws).await
            && td.turn_id == broken_turn_id
        {
            break;
        }
    }
    fs::write(
        repo.path().join(".git/HEAD"),
        "ref: refs/heads/nonexistent-broken\n",
    )
    .unwrap();

    let mut saw_failed = false;
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await {
            match env.event {
                DomainEvent::CheckpointCaptured { turn_id, .. } if turn_id == broken_turn_id => {
                    panic!("broken git workspace must NOT emit fake CheckpointCaptured");
                }
                DomainEvent::CheckpointFailed { turn_id, .. } if turn_id == broken_turn_id => {
                    saw_failed = true;
                    break;
                }
                _ => {}
            }
        }
    }
    assert!(saw_failed);

    // Barrier remains active so a subsequent prompt on Thread 2 is blocked cleanly with Conflict.
    let barrier_err = rpc_call(
        &mut ws,
        "s_h6_blocked",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_h6_after").unwrap(),
            thread_id: t2.thread.id,
            prompt: "blocked by failed checkpoint barrier".to_owned(),
            delivery_mode: Some(DeliveryMode::Steer),
            interaction_mode: None,
            harness: None,
            model: None,
            review_comment_ids: None,
            harness_id: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(barrier_err, RpcErrorCode::Conflict);

    srv.shutdown().await;
}

#[tokio::test]
async fn m9_ws_reconnect_pty_list_and_attach_restores_scrollback_and_live_stream() {
    let work_dir = TempDir::new().unwrap();
    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();

    // Connection 1 opens a PTY and runs a command, then disconnects.
    let (mut ws1, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws1).await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws1,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_m9_reg").unwrap(),
                root_path: work_dir.path().to_string_lossy().into_owned(),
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
    let ws_id = reg.default_workspace.id;

    let opened: PtyOpenResult = serde_json::from_value(
        rpc_call(
            &mut ws1,
            "po",
            RpcMethod::PtyOpen,
            serde_json::to_value(PtyOpenParams {
                command_id: CommandId::new("cmd_m9_open").unwrap(),
                workspace_id: ws_id.clone(),
                thread_id: None,
                cols: 80,
                rows: 24,
                shell: Some("/bin/sh".to_owned()),
                attach_thread_id: None,
                resume_native_session: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    send_frame(
        &mut ws1,
        &ClientFrame::PtyInput {
            pty_id: opened.pty_id.clone(),
            data: "echo before-reconnect\n".to_owned(),
        },
    )
    .await;

    let mut seen_before = String::new();
    for _ in 0..30 {
        if let ServerFrame::PtyOutput(frame) = recv_frame(&mut ws1).await
            && frame.pty_id == opened.pty_id
        {
            seen_before.push_str(&frame.data);
            if seen_before.contains("before-reconnect") {
                break;
            }
        }
    }
    assert!(seen_before.contains("before-reconnect"));
    let _ = ws1.close(None).await;

    // Connection 2 reconnects cleanly, lists PTYs, attaches, gets scrollback, and streams live!
    let (mut ws2, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws2).await;

    let listed: PtyListResult = serde_json::from_value(
        rpc_call(
            &mut ws2,
            "pl",
            RpcMethod::PtyList,
            serde_json::to_value(PtyListParams {
                workspace_id: Some(ws_id.clone()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(listed.sessions.len(), 1);
    assert_eq!(listed.sessions[0].pty_id, opened.pty_id);

    let attached: PtyAttachResult = serde_json::from_value(
        rpc_call(
            &mut ws2,
            "pa",
            RpcMethod::PtyAttach,
            serde_json::to_value(PtyAttachParams {
                pty_id: opened.pty_id.clone(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(attached.workspace_id, ws_id);
    assert!(!attached.closed);
    assert!(attached.scrollback.contains("before-reconnect"));

    send_frame(
        &mut ws2,
        &ClientFrame::PtyInput {
            pty_id: opened.pty_id.clone(),
            data: "echo after-reconnect\n".to_owned(),
        },
    )
    .await;

    let mut seen_after = String::new();
    for _ in 0..30 {
        if let ServerFrame::PtyOutput(frame) = recv_frame(&mut ws2).await
            && frame.pty_id == opened.pty_id
        {
            seen_after.push_str(&frame.data);
            if seen_after.contains("after-reconnect") {
                break;
            }
        }
    }
    assert!(seen_after.contains("after-reconnect"));

    srv.shutdown().await;
}

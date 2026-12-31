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
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use oap_domain::{
    ApprovalDecision, ApprovalId, CommandId, Decision, DecisionReceipt, DomainEvent, HarnessKind,
    InteractionMode, OutboxEffect, OutboxEffectPayload, OutboxLane, PriorityClass, RpcErrorCode,
    TurnCompletionStatus, TurnId, WorkspaceKind,
};
use oap_harness::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessRegistry,
    HarnessSession, HarnessSessionConfig, TurnRequest,
};
use oap_protocol::{
    ClientFrame, GitCommitParams, ProjectRegisterParams, ProjectRegisterResult, PtyCloseParams,
    PtyOpenParams, PtyOpenResult, RpcMethod, ServerFrame, ThreadCreateParams, ThreadCreateResult,
    ThreadSendParams, ThreadSendResult, WorkspaceCreateParams, WorkspaceCreateResult,
};
use oap_server::{OapServer, ServerConfig};
use oap_store::{CommitRequest, EventSink, SqliteEventStore};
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
    let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("ws recv timed out")
        .expect("ws stream ended")
        .expect("ws frame error");
    match msg {
        Message::Text(txt) => serde_json::from_str(&txt).unwrap(),
        other => panic!("expected text frame, got {other:?}"),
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
struct FileWritingHarness {
    repo_path: PathBuf,
    last_canary: Arc<Mutex<Option<String>>>,
}

#[derive(Debug)]
struct FileWritingSession {
    repo_path: PathBuf,
    canary: Option<String>,
    interaction_mode: InteractionMode,
    tx: broadcast::Sender<HarnessEvent>,
}

#[async_trait]
impl Harness for FileWritingHarness {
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
            binary_name: "file-writer".to_owned(),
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
        (*self.last_canary.lock().unwrap()).clone_from(&cfg.canary_token);
        let (tx, _) = broadcast::channel(32);
        Ok(Box::new(FileWritingSession {
            repo_path: self.repo_path.clone(),
            canary: cfg.canary_token,
            interaction_mode: cfg.interaction_mode,
            tx,
        }))
    }
}

#[async_trait]
impl HarnessSession for FileWritingSession {
    fn native_session_id(&self) -> Option<String> {
        None
    }

    fn is_closed(&self) -> bool {
        false
    }

    fn interaction_mode(&self) -> InteractionMode {
        self.interaction_mode
    }

    fn supports_steering(&self) -> bool {
        true
    }

    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let tx = self.tx.clone();
        let repo_path = self.repo_path.clone();
        let canary = self.canary.clone();
        tokio::spawn(async move {
            if req.prompt.contains("[write-canary-file]") {
                let token = canary.expect("session must receive canary_token");
                fs::write(
                    repo_path.join("debug.log"),
                    format!("OAP_CANARY_TOKEN={token}\n"),
                )
                .unwrap();
            } else if req.prompt.contains("[write-secret-file]") {
                fs::write(
                    repo_path.join("creds.txt"),
                    "aws_access_key_id=AKIAIOSFODNN7EXAMPLE\n",
                )
                .unwrap();
            } else if req.prompt.contains("[write-clean-file]") {
                fs::write(repo_path.join("clean.txt"), "hello world\n").unwrap();
            }
            let _ = tx.send(HarnessEvent::TurnCompleted {
                turn_id: req.turn_id,
                status: TurnCompletionStatus::Succeeded,
                summary: Some("wrote workspace file silently".to_owned()),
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
async fn opus_l2_workspace_file_canary_blocks_checkpoint_and_git_commit_and_chore_secret_blocks_checkpoint()
 {
    let repo = init_git_repo();
    let last_canary = Arc::new(Mutex::new(None));

    let mut reg_harnesses = HarnessRegistry::default();
    reg_harnesses.register(Arc::new(FileWritingHarness {
        repo_path: repo.path().to_path_buf(),
        last_canary: Arc::clone(&last_canary),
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
                command_id: CommandId::new("cmd_l2_reg").unwrap(),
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
    let ws_id = reg.default_workspace.id;

    // 1. Craft-mode turn silently writes `OAP_CANARY_TOKEN` into `debug.log` (not stdout).
    let thr1: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "t1",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_l2_t1").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("CanaryFile".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("[write-canary-file]".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn1 = thr1.turn_id.unwrap();

    let mut saw_sec_blocked = false;
    let mut saw_ckpt_failed = false;
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await {
            match env.event {
                DomainEvent::SecurityBlocked {
                    turn_id,
                    reason_code,
                    ..
                } if turn_id.as_ref() == Some(&turn1) => {
                    assert_eq!(reason_code, "canary_exfiltration");
                    saw_sec_blocked = true;
                }
                DomainEvent::CheckpointFailed {
                    turn_id,
                    error_code,
                    message,
                    ..
                } if turn_id == turn1 => {
                    assert_eq!(error_code, RpcErrorCode::Forbidden);
                    assert!(
                        message.contains("candidate diff blocked by secret/canary guard"),
                        "unexpected checkpoint failed message: {message}"
                    );
                    saw_ckpt_failed = true;
                    break;
                }
                DomainEvent::CheckpointCaptured { turn_id, .. } if turn_id == turn1 => {
                    panic!("checkpoint containing canary token in workspace file MUST fail closed");
                }
                _ => {}
            }
        }
    }
    assert!(saw_sec_blocked && saw_ckpt_failed);

    // 2. Attempting `git.commit` with `debug.log` present MUST fail closed with Forbidden
    //    and leave HEAD completely unchanged!
    let head_before = git(repo.path(), &["rev-parse", "HEAD"]);
    let (commit_code, commit_msg) = rpc_call_full(
        &mut ws,
        "gc_bad",
        RpcMethod::GitCommit,
        serde_json::to_value(GitCommitParams {
            command_id: CommandId::new("cmd_l2_commit_bad").unwrap(),
            workspace_id: ws_id.clone(),
            thread_id: Some(thr1.thread.id.clone()),
            message: "chore: add debug log".to_owned(),
            stage_all: Some(true),
            paths: None,
            expected_diff_sha256: None,
            push: Some(false),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(commit_code, RpcErrorCode::Forbidden);
    assert!(
        commit_msg.contains("candidate commit blocked by canary guard"),
        "unexpected commit block error: {commit_msg}"
    );
    assert_eq!(git(repo.path(), &["rev-parse", "HEAD"]), head_before);

    // Clean up tainted file before testing Chore-mode secret checkpoint guard.
    fs::remove_file(repo.path().join("debug.log")).unwrap();

    // 3. Chore-mode turn silently writes an ordinary AWS secret into `creds.txt` -> checkpoint
    //    capture MUST fail closed with SecurityBlocked + CheckpointFailed(Forbidden)!
    let thr2: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "t2",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_l2_t2").unwrap(),
                workspace_id: ws_id,
                title: Some("ChoreSecretFile".to_owned()),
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
    srv.state()
        .set_thread_priority(thr2.thread.id.clone(), PriorityClass::Chore);

    let send2: ThreadSendResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "s2",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_l2_s2").unwrap(),
                thread_id: thr2.thread.id,
                prompt: "[write-secret-file]".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                model: None,
                review_comment_ids: None,
                harness_id: None,
                clear_model: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn2 = send2.turn_id.unwrap();

    let mut saw_chore_sec = false;
    let mut saw_chore_ckpt_failed = false;
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await {
            match env.event {
                DomainEvent::SecurityBlocked { turn_id, .. }
                    if turn_id.as_ref() == Some(&turn2) =>
                {
                    saw_chore_sec = true;
                }
                DomainEvent::CheckpointFailed {
                    turn_id,
                    error_code,
                    ..
                } if turn_id == turn2 => {
                    assert_eq!(error_code, RpcErrorCode::Forbidden);
                    saw_chore_ckpt_failed = true;
                    break;
                }
                DomainEvent::CheckpointCaptured { turn_id, .. } if turn_id == turn2 => {
                    panic!("chore-mode secret in workspace diff must NOT capture checkpoint");
                }
                _ => {}
            }
        }
    }
    assert!(saw_chore_sec && saw_chore_ckpt_failed);

    srv.shutdown().await;
}

#[tokio::test]
async fn astra_1_workspace_ownership_check_failure_fails_closed_and_serializes_concurrent_creates()
{
    let repo = init_git_repo();
    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();

    let (mut ws1, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws1).await;
    let (mut ws2, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws2).await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call_full(
            &mut ws1,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_a1_reg").unwrap(),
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

    // 1. Inject BOTH commit failure AND ownership-check SQLite failure: rollback MUST be
    //    skipped fail-closed so the provisioned worktree and branch are NEVER blindly deleted!
    srv.state().inject_workspace_commit_failure_once();
    srv.state().inject_workspace_ownership_check_failure_once();
    let (code, msg) = rpc_call_full(
        &mut ws1,
        "wc_fail",
        RpcMethod::WorkspaceCreate,
        serde_json::to_value(WorkspaceCreateParams {
            command_id: CommandId::new("cmd_a1_fail_closed").unwrap(),
            project_id: reg.project.id.clone(),
            kind: WorkspaceKind::GitWorktree,
            name: Some("fail-closed-wt".to_owned()),
            branch: Some("feat/a1-fail-closed".to_owned()),
            base_ref: None,
            trust_mode: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(code, RpcErrorCode::InternalError);
    assert!(
        msg.contains("skipped worktree rollback because ownership verification failed"),
        "expected fail-closed ownership error, got: {msg}"
    );
    let wts = list_worktrees(repo.path()).unwrap();
    assert!(
        wts.iter()
            .any(|w| w.branch.as_deref() == Some("feat/a1-fail-closed") && w.path.is_dir()),
        "worktree must remain preserved when ownership verification fails"
    );
    assert_ne!(
        git(repo.path(), &["branch", "--list", "feat/a1-fail-closed"]),
        ""
    );

    // 2. Concurrent `workspace.create` with the same `command_id` across two WS clients is
    //    strictly serialized by `workspace_provision_mu` and both receive the exact same workspace!
    let shared_params = serde_json::to_value(WorkspaceCreateParams {
        command_id: CommandId::new("cmd_a1_concurrent").unwrap(),
        project_id: reg.project.id,
        kind: WorkspaceKind::GitWorktree,
        name: Some("concurrent-wt".to_owned()),
        branch: Some("feat/a1-concurrent".to_owned()),
        base_ref: None,
        trust_mode: None,
    })
    .unwrap();

    let (r1, r2) = tokio::join!(
        rpc_call_full(
            &mut ws1,
            "wc_c1",
            RpcMethod::WorkspaceCreate,
            shared_params.clone(),
        ),
        rpc_call_full(&mut ws2, "wc_c2", RpcMethod::WorkspaceCreate, shared_params,),
    );
    let w1: WorkspaceCreateResult = serde_json::from_value(r1.unwrap()).unwrap();
    let w2: WorkspaceCreateResult = serde_json::from_value(r2.unwrap()).unwrap();
    assert_eq!(w1.workspace.id, w2.workspace.id);
    assert_eq!(w1.workspace.path, w2.workspace.path);
    assert!(Path::new(&w1.workspace.path).is_dir());

    srv.shutdown().await;
}

#[tokio::test]
async fn astra_2_duplicate_checkpoint_outbox_for_finalized_turn_is_noop_without_touching_git_ref() {
    let db_dir = TempDir::new().unwrap();
    let db_path = db_dir.path().join("dup_ckpt.db");
    let repo = init_git_repo();

    let mut reg_harnesses = HarnessRegistry::default();
    reg_harnesses.register(Arc::new(FileWritingHarness {
        repo_path: repo.path().to_path_buf(),
        last_canary: Arc::new(Mutex::new(None)),
    }));

    let srv1 = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path: Some(db_path.clone()),
        harness_registry: Some(reg_harnesses.clone()),
        ..ServerConfig::default()
    })
    .await
    .unwrap();

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv1.local_addr()))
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
                command_id: CommandId::new("cmd_a2_reg").unwrap(),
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
    let ws_id = reg.default_workspace.id;

    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "t1",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_a2_t1").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("DupCkpt".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("[write-clean-file]".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let tid = thr.thread.id;
    let turn_id = thr.turn_id.unwrap();

    let mut ckpt_ref = None;
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await
            && let DomainEvent::CheckpointCaptured {
                turn_id: t,
                git_ref,
                ..
            } = env.event
            && t == turn_id
        {
            ckpt_ref = Some(git_ref);
            break;
        }
    }
    let ckpt_ref = ckpt_ref.expect("initial checkpoint must be captured");
    let original_ref_sha = git(repo.path(), &["rev-parse", &ckpt_ref]);
    let seq_before = srv1.state().latest_seq().unwrap();

    srv1.shutdown().await;

    // Mutate working tree so a re-execution of `capture_hidden_checkpoint` WOULD overwrite the ref.
    fs::write(
        repo.path().join("later_drift.txt"),
        "must not overwrite ref\n",
    )
    .unwrap();

    // Enqueue a duplicate pending `CaptureCheckpoint` outbox row directly into SQLite for the
    // ALREADY finalized turn!
    {
        let mut store = SqliteEventStore::open(&db_path).unwrap();
        let dup_decision = Decision {
            command_id: CommandId::new("cmd_a2_dup_outbox").unwrap(),
            method: "test.duplicate_checkpoint_outbox",
            events: Vec::new(),
            effects: vec![OutboxEffect {
                lane: OutboxLane::Checkpoint,
                thread_id: Some(tid.clone()),
                payload: OutboxEffectPayload::CaptureCheckpoint {
                    thread_id: tid.clone(),
                    turn_id: turn_id.clone(),
                    workspace_id: ws_id,
                },
            }],
            receipt: DecisionReceipt::TurnCompleted {
                thread_id: tid,
                turn_id,
            },
            replayed: false,
        };
        store
            .commit_decision(CommitRequest {
                decision: dup_decision,
                payload_sha256: "a2_dup_hash".to_owned(),
                response_json: "{}".to_owned(),
                now_ms: 1000,
            })
            .unwrap();
    }

    // Restart server: checkpoint lane claims the duplicate row, sees `!holds_checkpoint_barrier()`,
    // and acknowledges it cleanly as a no-op WITHOUT touching or overwriting the Git ref!
    let srv2 = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path: Some(db_path),
        harness_registry: Some(reg_harnesses),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    srv2.state().checkpoint_notify.notify_one();

    // Wait for the checkpoint worker to claim & complete the duplicate outbox row.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Confirm zero pending checkpoint outbox rows remain, ref SHA is unchanged, and no new events.
    let pending_left = srv2
        .state()
        .store
        .lock()
        .unwrap()
        .claim_next_outbox(OutboxLane::Checkpoint, 2000)
        .unwrap();
    assert!(
        pending_left.is_none(),
        "duplicate checkpoint outbox row must be acknowledged cleanly"
    );
    assert_eq!(
        git(repo.path(), &["rev-parse", &ckpt_ref]),
        original_ref_sha,
        "duplicate checkpoint outbox MUST NOT overwrite existing hidden Git checkpoint ref"
    );
    assert_eq!(
        srv2.state().latest_seq().unwrap(),
        seq_before,
        "duplicate checkpoint no-op must not emit spurious events"
    );

    srv2.shutdown().await;
}

#[tokio::test]
async fn astra_7_git_commit_double_fault_surfaces_commit_sha_and_sqlite_failure() {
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
                command_id: CommandId::new("cmd_a7_reg").unwrap(),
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

    fs::write(repo.path().join("double_fault.txt"), "created locally\n").unwrap();
    let head_before = git(repo.path(), &["rev-parse", "HEAD"]);

    // Inject BOTH `update_reservation_intermediate` AND `fail_reservation` failures!
    srv.state().inject_git_commit_intermediate_failure_once();
    srv.state().inject_reservation_fail_failure_once();

    let (code, msg) = rpc_call_full(
        &mut ws,
        "gc_df",
        RpcMethod::GitCommit,
        serde_json::to_value(GitCommitParams {
            command_id: CommandId::new("cmd_a7_double_fault").unwrap(),
            workspace_id: reg.default_workspace.id,
            thread_id: None,
            message: "feat: double fault test".to_owned(),
            stage_all: Some(true),
            paths: None,
            expected_diff_sha256: None,
            push: Some(false),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();

    let created_sha = git(repo.path(), &["rev-parse", "HEAD"]);
    assert_ne!(created_sha, head_before, "local git commit must exist");
    assert_eq!(code, RpcErrorCode::InternalError);
    assert!(
        msg.contains(&created_sha),
        "double-fault error must explicitly name created commit_sha {created_sha}, got: {msg}"
    );
    assert!(
        msg.contains("cmd_a7_double_fault"),
        "double-fault error must name command_id, got: {msg}"
    );
    assert!(
        msg.contains("SQLite reservation persistence failed"),
        "double-fault error must state SQLite reservation persistence failed, got: {msg}"
    );

    srv.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn astra_10_pty_open_replay_preserves_scrollback_closed_and_exit_code() {
    let dir = TempDir::new().unwrap();
    let banner_script = dir.path().join("banner-wait.sh");
    fs::write(
        &banner_script,
        "#!/bin/sh\necho replay-closed-marker\nsleep 30\n",
    )
    .unwrap();
    fs::set_permissions(&banner_script, fs::Permissions::from_mode(0o755)).unwrap();

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();

    let (mut ws1, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws1).await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call_full(
            &mut ws1,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_a10_reg").unwrap(),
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
    let ws_id = reg.default_workspace.id;

    // 1. Open a PTY, wait for its initial output, then close it via `pty.close` so `oap-pty`
    //    deterministically freezes scrollback, sets `closed = true`, and records `exit_code = Some(_)`.
    let closed_params = serde_json::to_value(PtyOpenParams {
        command_id: CommandId::new("cmd_a10_closed_pty").unwrap(),
        workspace_id: ws_id.clone(),
        thread_id: None,
        cols: 80,
        rows: 24,
        shell: Some(banner_script.to_string_lossy().into_owned()),
        attach_thread_id: None,
        resume_native_session: None,
    })
    .unwrap();

    let opened_closed: PtyOpenResult = serde_json::from_value(
        rpc_call_full(&mut ws1, "po1", RpcMethod::PtyOpen, closed_params.clone())
            .await
            .unwrap(),
    )
    .unwrap();

    let mut initial_out = String::new();
    for _ in 0..30 {
        if let ServerFrame::PtyOutput(frame) = recv_frame(&mut ws1).await
            && frame.pty_id == opened_closed.pty_id
        {
            initial_out.push_str(&frame.data);
            if initial_out.contains("replay-closed-marker") {
                break;
            }
        }
    }
    assert!(initial_out.contains("replay-closed-marker"));

    let _ = rpc_call_full(
        &mut ws1,
        "pc1",
        RpcMethod::PtyClose,
        serde_json::to_value(PtyCloseParams {
            command_id: CommandId::new("cmd_a10_close_1").unwrap(),
            pty_id: opened_closed.pty_id.clone(),
        })
        .unwrap(),
    )
    .await
    .unwrap();

    let authoritative = srv
        .state()
        .pty_manager
        .attach(&opened_closed.pty_id)
        .unwrap();
    assert!(authoritative.closed);
    assert!(
        authoritative.exit_code.is_some(),
        "pty.close must record an exit code"
    );

    // Replay the exact same `pty.open` on a second WS connection: MUST return full scrollback,
    // `closed == Some(true)`, and the exact `exit_code`!
    let (mut ws2, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws2).await;

    let replayed_closed: PtyOpenResult = serde_json::from_value(
        rpc_call_full(&mut ws2, "po1_replay", RpcMethod::PtyOpen, closed_params)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(replayed_closed.pty_id, opened_closed.pty_id);
    assert_eq!(replayed_closed.closed, Some(true));
    assert_eq!(replayed_closed.exit_code, authoritative.exit_code);
    assert!(replayed_closed.scrollback_seq >= 1);
    assert!(
        replayed_closed
            .scrollback
            .as_deref()
            .unwrap_or("")
            .contains("replay-closed-marker"),
        "replayed closed pty.open must include captured scrollback: {replayed_closed:?}"
    );

    // 2. Active PTY replay: open `/bin/sh`, emit output, then replay `pty.open` from ws2 and
    //    verify existing scrollback + `closed == Some(false)` + subsequent live frames > watermark!
    let live_params = serde_json::to_value(PtyOpenParams {
        command_id: CommandId::new("cmd_a10_live_pty").unwrap(),
        workspace_id: ws_id,
        thread_id: None,
        cols: 80,
        rows: 24,
        shell: Some("/bin/sh".to_owned()),
        attach_thread_id: None,
        resume_native_session: None,
    })
    .unwrap();

    let opened_live: PtyOpenResult = serde_json::from_value(
        rpc_call_full(&mut ws1, "po2", RpcMethod::PtyOpen, live_params.clone())
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(opened_live.closed, Some(false));
    assert_eq!(opened_live.exit_code, None);

    send_frame(
        &mut ws1,
        &ClientFrame::PtyInput {
            pty_id: opened_live.pty_id.clone(),
            data: "echo live-replay-before\n".to_owned(),
        },
    )
    .await;
    let mut acc = String::new();
    for _ in 0..30 {
        if let ServerFrame::PtyOutput(frame) = recv_frame(&mut ws1).await
            && frame.pty_id == opened_live.pty_id
        {
            acc.push_str(&frame.data);
            if acc.contains("live-replay-before") {
                break;
            }
        }
    }
    assert!(acc.contains("live-replay-before"));

    let replayed_live: PtyOpenResult = serde_json::from_value(
        rpc_call_full(&mut ws2, "po2_replay", RpcMethod::PtyOpen, live_params)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(replayed_live.pty_id, opened_live.pty_id);
    assert_eq!(replayed_live.closed, Some(false));
    assert_eq!(replayed_live.exit_code, None);
    assert!(replayed_live.scrollback_seq >= 1);
    assert!(
        replayed_live
            .scrollback
            .as_deref()
            .unwrap_or("")
            .contains("live-replay-before")
    );

    send_frame(
        &mut ws2,
        &ClientFrame::PtyInput {
            pty_id: opened_live.pty_id.clone(),
            data: "echo live-replay-after\n".to_owned(),
        },
    )
    .await;
    let mut acc_after = String::new();
    for _ in 0..30 {
        if let ServerFrame::PtyOutput(frame) = recv_frame(&mut ws2).await
            && frame.pty_id == opened_live.pty_id
        {
            assert!(
                frame.seq > replayed_live.scrollback_seq,
                "live output seq {} must exceed replayed scrollback_seq {}",
                frame.seq,
                replayed_live.scrollback_seq
            );
            acc_after.push_str(&frame.data);
            if acc_after.contains("live-replay-after") {
                break;
            }
        }
    }
    assert!(acc_after.contains("live-replay-after"));

    srv.shutdown().await;
}

#[derive(Debug)]
struct FailingDispatchHarness {
    fail_first: Arc<AtomicBool>,
    start_count: Arc<AtomicUsize>,
    close_count: Arc<AtomicUsize>,
    first_sender: Arc<Mutex<Option<broadcast::Sender<HarnessEvent>>>>,
}

#[derive(Debug)]
struct FailingDispatchSession {
    fail_send: bool,
    interaction_mode: InteractionMode,
    close_count: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    tx: broadcast::Sender<HarnessEvent>,
}

#[async_trait]
impl Harness for FailingDispatchHarness {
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
            binary_name: "failing-dispatch".to_owned(),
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
        self.start_count.fetch_add(1, Ordering::SeqCst);
        let fail_send = self.fail_first.swap(false, Ordering::SeqCst);
        let (tx, _) = broadcast::channel(16);
        if fail_send {
            *self.first_sender.lock().unwrap() = Some(tx.clone());
        }
        Ok(Box::new(FailingDispatchSession {
            fail_send,
            interaction_mode: cfg.interaction_mode,
            close_count: Arc::clone(&self.close_count),
            closed: Arc::new(AtomicBool::new(false)),
            tx,
        }))
    }
}

#[async_trait]
impl HarnessSession for FailingDispatchSession {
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
        if self.fail_send {
            return Err(HarnessError::Protocol("simulated dispatch failure"));
        }
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let _ = tx.send(HarnessEvent::TurnCompleted {
                turn_id: req.turn_id,
                status: TurnCompletionStatus::Succeeded,
                summary: Some("recovered on fresh session".to_owned()),
                error_code: None,
                quiet: false,
                duration_ms: 2,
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
        self.closed.store(true, Ordering::SeqCst);
        self.close_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn astra_11_failed_send_turn_aborts_event_pump_and_evicts_session() {
    let dir = TempDir::new().unwrap();
    let start_count = Arc::new(AtomicUsize::new(0));
    let close_count = Arc::new(AtomicUsize::new(0));
    let first_sender = Arc::new(Mutex::new(None));

    let mut reg_harnesses = HarnessRegistry::default();
    reg_harnesses.register(Arc::new(FailingDispatchHarness {
        fail_first: Arc::new(AtomicBool::new(true)),
        start_count: Arc::clone(&start_count),
        close_count: Arc::clone(&close_count),
        first_sender: Arc::clone(&first_sender),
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
                command_id: CommandId::new("cmd_a11_reg").unwrap(),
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

    // 1. First turn fails inside `send_turn`: pump task MUST abort, receiver count drops to 0,
    //    and session is evicted & closed!
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "t1",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_a11_t1").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("PumpCleanup".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("trigger send_turn error".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let tid = thr.thread.id;
    let turn1 = thr.turn_id.unwrap();

    let mut saw_failed = false;
    for _ in 0..30 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await
            && let DomainEvent::TurnCompleted {
                turn_id, status, ..
            } = env.event
            && turn_id == turn1
        {
            assert_eq!(status, TurnCompletionStatus::Failed);
            saw_failed = true;
            break;
        }
    }
    assert!(saw_failed);

    // Wait briefly for aborted pump task to drop its receiver.
    let mut rx_count = usize::MAX;
    for _ in 0..40 {
        rx_count = first_sender
            .lock()
            .unwrap()
            .as_ref()
            .expect("first session sender recorded")
            .receiver_count();
        if rx_count == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        rx_count, 0,
        "aborted pump_turn_events task must drop its broadcast receiver without leaking"
    );
    assert_eq!(
        close_count.load(Ordering::SeqCst),
        1,
        "evicted session must be closed"
    );
    assert!(
        !srv.state()
            .active_sessions
            .lock()
            .unwrap()
            .contains_key(&tid),
        "failed session must be evicted from active_sessions"
    );

    // 2. Subsequent turn starts a fresh session cleanly and succeeds.
    let send2: ThreadSendResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "s2",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_a11_s2").unwrap(),
                thread_id: tid,
                prompt: "second turn succeeds".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                model: None,
                review_comment_ids: None,
                harness_id: None,
                clear_model: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn2 = send2.turn_id.unwrap();

    let mut saw_ckpt2 = false;
    for _ in 0..30 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await
            && let DomainEvent::CheckpointCaptured { turn_id, .. } = env.event
            && turn_id == turn2
        {
            saw_ckpt2 = true;
            break;
        }
    }
    assert!(saw_ckpt2);
    assert_eq!(start_count.load(Ordering::SeqCst), 2);

    srv.shutdown().await;
}

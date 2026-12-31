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
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use oap_domain::{
    CommandId, DomainEvent, HarnessKind, MessageRole, RpcErrorCode, ThreadId, TrustMode, TurnId,
};
use oap_harness::MockHarnessConfig;
use oap_protocol::{
    ClientFrame, ProjectRegisterParams, ProjectRegisterResult, RpcMethod, ServerFrame,
    ThreadCreateParams, ThreadCreateResult, ThreadExportFormat, ThreadExportParams,
    ThreadExportResult, ThreadForkParams, ThreadForkResult, ThreadRevertParams, ThreadRevertResult,
    ThreadSendParams, ThreadSendResult,
};
use oap_server::{OapServer, SecretBackstop, ServerConfig, export_thread_scrubbed};
use oap_store::{CommandReceiptStatus, EventSink};
use tempfile::TempDir;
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
        .expect("git command should spawn");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_temp_repo() -> TempDir {
    let dir = TempDir::new().unwrap();
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "Test Author"]);
    git(dir.path(), &["config", "user.email", "test@example.com"]);
    fs::write(dir.path().join(".gitignore"), "*.ignored\n.env.local\n").unwrap();
    fs::write(dir.path().join("README.md"), "# initial\n").unwrap();
    git(dir.path(), &["add", "-A"]);
    git(dir.path(), &["commit", "-m", "initial commit"]);
    dir
}

async fn recv_frame(ws: &mut WsStream) -> ServerFrame {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timed out waiting for WS frame")
            .expect("WS stream ended")
            .expect("WS error");
        if let Message::Text(txt) = msg {
            return serde_json::from_str(&txt).expect("valid ServerFrame JSON");
        }
    }
}

async fn send_frame(ws: &mut WsStream, frame: &ClientFrame) {
    let json = serde_json::to_string(frame).unwrap();
    ws.send(Message::Text(json.into())).await.unwrap();
}

async fn rpc_call(
    ws: &mut WsStream,
    req_id: &str,
    method: RpcMethod,
    params: serde_json::Value,
) -> Result<serde_json::Value, (RpcErrorCode, String)> {
    send_frame(
        ws,
        &ClientFrame::Rpc {
            id: req_id.to_owned(),
            method,
            params,
        },
    )
    .await;
    loop {
        match recv_frame(ws).await {
            ServerFrame::RpcResult { id, result } if id == req_id => return Ok(result),
            ServerFrame::RpcError { id, code, message } if id == req_id => {
                return Err((code, message));
            }
            _ => {}
        }
    }
}

async fn wait_for_checkpoint(ws: &mut WsStream, target_turn_id: &TurnId) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let ServerFrame::Event(env) = recv_frame(ws).await
            && let DomainEvent::CheckpointCaptured { ref turn_id, .. } = env.event
            && turn_id == target_turn_id
        {
            return;
        }
    }
    panic!("timed out waiting for CheckpointCaptured for {target_turn_id}");
}

#[tokio::test]
async fn thread_fork_rpc_creates_child_thread_and_enforces_idempotency() {
    let repo = init_temp_repo();
    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        mock_harness_config: MockHarnessConfig {
            step_delay: Duration::from_millis(2),
            slow_turn_delay: Duration::from_millis(50),
        },
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let addr = server.local_addr();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();
    assert!(matches!(
        recv_frame(&mut ws).await,
        ServerFrame::Connected { .. }
    ));
    send_frame(
        &mut ws,
        &ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        },
    )
    .await;
    assert!(matches!(
        recv_frame(&mut ws).await,
        ServerFrame::Snapshot { .. }
    ));

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_fk_reg").unwrap(),
                root_path: repo.path().to_string_lossy().into_owned(),
                name: Some("ForkRepo".to_owned()),
                default_trust_mode: Some(TrustMode::NativeLocal),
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
        rpc_call(
            &mut ws,
            "t1",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_fk_create").unwrap(),
                workspace_id: reg.default_workspace.id.clone(),
                title: Some("Parent thread".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: Some("mock-v2".to_owned()),
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: Some("grp_tree".to_owned()),
                initial_prompt: Some("Explore options".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn1 = created.turn_id.clone().unwrap();
    wait_for_checkpoint(&mut ws, &turn1).await;

    let fork_params = serde_json::to_value(ThreadForkParams {
        command_id: CommandId::new("cmd_fk_fork1").unwrap(),
        thread_id: created.thread.id.clone(),
        at_turn_id: Some(turn1.clone()),
        title: Some("Pi /tree branch".to_owned()),
    })
    .unwrap();
    let forked: ThreadForkResult = serde_json::from_value(
        rpc_call(&mut ws, "fk1", RpcMethod::ThreadFork, fork_params.clone())
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(forked.source_thread_id, created.thread.id);
    assert_eq!(forked.at_turn_id, Some(turn1.clone()));
    assert_eq!(
        forked.thread.parent_thread_id,
        Some(created.thread.id.clone())
    );
    assert_eq!(forked.thread.project_id, reg.project.id);
    assert_eq!(forked.thread.workspace_id, reg.default_workspace.id);
    assert_eq!(forked.thread.harness, HarnessKind::Mock);
    assert_eq!(forked.thread.trust_mode, TrustMode::NativeLocal);
    assert_eq!(forked.thread.title, "Pi /tree branch");

    // Idempotent replay with same command_id returns identical forked thread without duplicating.
    let replayed: ThreadForkResult = serde_json::from_value(
        rpc_call(&mut ws, "fk1_replay", RpcMethod::ThreadFork, fork_params)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(replayed.thread.id, forked.thread.id);

    // Same command_id with conflicting payload fails with Conflict.
    let conflict = rpc_call(
        &mut ws,
        "fk1_conflict",
        RpcMethod::ThreadFork,
        serde_json::to_value(ThreadForkParams {
            command_id: CommandId::new("cmd_fk_fork1").unwrap(),
            thread_id: created.thread.id,
            at_turn_id: Some(turn1),
            title: Some("Different title".to_owned()),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(conflict.0, RpcErrorCode::Conflict);

    server.shutdown().await;
}

#[tokio::test]
async fn thread_revert_rpc_supports_chat_only_and_checkpoint_file_restore_preserving_ignored() {
    let repo = init_temp_repo();
    fs::write(repo.path().join(".env.local"), "KEEP_ME=1\n").unwrap();
    fs::write(repo.path().join("notes.ignored"), "ignored data\n").unwrap();

    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        mock_harness_config: MockHarnessConfig {
            step_delay: Duration::from_millis(2),
            slow_turn_delay: Duration::from_millis(50),
        },
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let addr = server.local_addr();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();
    assert!(matches!(
        recv_frame(&mut ws).await,
        ServerFrame::Connected { .. }
    ));
    send_frame(
        &mut ws,
        &ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        },
    )
    .await;
    assert!(matches!(
        recv_frame(&mut ws).await,
        ServerFrame::Snapshot { .. }
    ));

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_rv_reg").unwrap(),
                root_path: repo.path().to_string_lossy().into_owned(),
                name: Some("RevertRepo".to_owned()),
                default_trust_mode: Some(TrustMode::NativeLocal),
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    // Turn 1: write `README.md` v1 before turn 1 checkpoint captures.
    fs::write(repo.path().join("README.md"), "# turn 1 state\n").unwrap();
    let created: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "t1",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_rv_t1").unwrap(),
                workspace_id: reg.default_workspace.id.clone(),
                title: Some("Revert test".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("Turn 1".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn1 = created.turn_id.clone().unwrap();
    wait_for_checkpoint(&mut ws, &turn1).await;

    // Turn 2: mutate tracked file + add extra non-ignored file + modify ignored file.
    fs::write(repo.path().join("README.md"), "# turn 2 state\n").unwrap();
    fs::write(repo.path().join("extra_turn2.txt"), "remove on restore\n").unwrap();
    fs::write(repo.path().join("notes.ignored"), "ignored data v2\n").unwrap();
    let sent2: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "s2",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_rv_t2").unwrap(),
                thread_id: created.thread.id.clone(),
                prompt: "Turn 2".to_owned(),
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
    let turn2 = sent2.turn_id.clone().unwrap();
    wait_for_checkpoint(&mut ws, &turn2).await;

    let state = server.state();
    let session = state.active_sessions.lock().unwrap()[&created.thread.id]
        .session
        .clone();
    assert_eq!(
        state.command_output_hub.snapshot(
            &created.thread.id,
            &turn2,
            oap_domain::CommandOutputStream::Stdout,
        ),
        None
    );

    // Fail after files change but before the thread/receipt transaction commits.
    state.inject_revert_commit_failure_once();
    let failed_id = CommandId::new("cmd_rv_rollback").unwrap();
    let failure = rpc_call(
        &mut ws,
        "rev_rollback",
        RpcMethod::ThreadRevert,
        serde_json::to_value(ThreadRevertParams {
            command_id: failed_id.clone(),
            thread_id: created.thread.id.clone(),
            target_turn_id: turn1.clone(),
            restore_files: true,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(failure.0, RpcErrorCode::InternalError);
    assert_eq!(
        fs::read_to_string(repo.path().join("README.md")).unwrap(),
        "# turn 2 state\n"
    );
    assert_eq!(
        fs::read_to_string(repo.path().join("extra_turn2.txt")).unwrap(),
        "remove on restore\n"
    );
    {
        let store = state.store.lock().unwrap();
        let receipt = store.lookup_receipt(&failed_id).unwrap().unwrap();
        assert_eq!(receipt.status, CommandReceiptStatus::Failed);
        assert!(receipt.intermediate_json.unwrap().contains("before_tree"));
        let snap = store.load_domain_snapshot().unwrap();
        assert_eq!(
            snap.threads[&created.thread.id].latest_turn_id,
            Some(turn2.clone())
        );
    }
    assert!(!session.is_closed());

    // 1. Chat-only revert (`restore_files: false`) updates thread pointer while leaving files untouched.
    let chat_rev: ThreadRevertResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "rev_chat",
            RpcMethod::ThreadRevert,
            serde_json::to_value(ThreadRevertParams {
                command_id: CommandId::new("cmd_rv_chat").unwrap(),
                thread_id: created.thread.id.clone(),
                target_turn_id: turn1.clone(),
                restore_files: false,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(session.is_closed());
    assert!(
        !state
            .active_sessions
            .lock()
            .unwrap()
            .contains_key(&created.thread.id)
    );
    assert!(!chat_rev.restore_files);
    assert_eq!(chat_rev.checkpoint_ref, None);
    assert_eq!(chat_rev.restored_files, Vec::<String>::new());
    assert_eq!(chat_rev.thread.latest_turn_id, Some(turn1.clone()));
    assert_eq!(
        fs::read_to_string(repo.path().join("README.md")).unwrap(),
        "# turn 2 state\n"
    );

    // 2. Full file revert (`restore_files: true`) restores turn 1 files while keeping `.gitignore`d files!
    let file_rev_params = serde_json::to_value(ThreadRevertParams {
        command_id: CommandId::new("cmd_rv_files").unwrap(),
        thread_id: created.thread.id.clone(),
        target_turn_id: turn1.clone(),
        restore_files: true,
    })
    .unwrap();
    let file_rev: ThreadRevertResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "rev_files",
            RpcMethod::ThreadRevert,
            file_rev_params.clone(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(file_rev.restore_files);
    assert_eq!(
        file_rev.checkpoint_ref.as_deref(),
        Some(format!("refs/oap/checkpoints/{}/{turn1}", created.thread.id).as_str())
    );
    assert!(file_rev.restored_files.contains(&"README.md".to_owned()));
    assert!(
        file_rev
            .restored_files
            .contains(&"extra_turn2.txt".to_owned())
    );
    assert_eq!(
        fs::read_to_string(repo.path().join("README.md")).unwrap(),
        "# turn 1 state\n"
    );
    assert!(!repo.path().join("extra_turn2.txt").exists());
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.local")).unwrap(),
        "KEEP_ME=1\n"
    );
    assert_eq!(
        fs::read_to_string(repo.path().join("notes.ignored")).unwrap(),
        "ignored data v2\n"
    );

    // 3. Idempotent replay of `cmd_rv_files` returns cached receipt WITHOUT re-running git restore!
    fs::write(repo.path().join("README.md"), "# post-revert edit\n").unwrap();
    let replayed: ThreadRevertResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "rev_files_replay",
            RpcMethod::ThreadRevert,
            file_rev_params,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(replayed.restored_files, file_rev.restored_files);
    assert_eq!(
        fs::read_to_string(repo.path().join("README.md")).unwrap(),
        "# post-revert edit\n",
        "idempotent replay must not re-overwrite workspace files"
    );

    // 4. Missing hidden checkpoint ref fails closed with NotFound!
    git(
        repo.path(),
        &[
            "update-ref",
            "-d",
            &format!("refs/oap/checkpoints/{}/{turn1}", created.thread.id),
        ],
    );
    let missing = rpc_call(
        &mut ws,
        "rev_missing",
        RpcMethod::ThreadRevert,
        serde_json::to_value(ThreadRevertParams {
            command_id: CommandId::new("cmd_rv_missing").unwrap(),
            thread_id: created.thread.id.clone(),
            target_turn_id: turn1.clone(),
            restore_files: true,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(missing.0, RpcErrorCode::NotFound);

    // 5. Disallowed repo-local git config fails closed with Forbidden!
    git(
        repo.path(),
        &["config", "--local", "core.sshCommand", "echo pwned"],
    );
    let forbidden = rpc_call(
        &mut ws,
        "rev_unsafe_cfg",
        RpcMethod::ThreadRevert,
        serde_json::to_value(ThreadRevertParams {
            command_id: CommandId::new("cmd_rv_unsafe").unwrap(),
            thread_id: created.thread.id,
            target_turn_id: turn2,
            restore_files: true,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(forbidden.0, RpcErrorCode::Forbidden);

    server.shutdown().await;
}

#[tokio::test]
async fn thread_export_rpc_and_helper_scrub_all_secrets_and_block_canaries() {
    let repo = init_temp_repo();
    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        mock_harness_config: MockHarnessConfig {
            step_delay: Duration::from_millis(2),
            slow_turn_delay: Duration::from_millis(50),
        },
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let addr = server.local_addr();
    let state = server.state();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();
    assert!(matches!(
        recv_frame(&mut ws).await,
        ServerFrame::Connected { .. }
    ));
    send_frame(
        &mut ws,
        &ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        },
    )
    .await;
    assert!(matches!(
        recv_frame(&mut ws).await,
        ServerFrame::Snapshot { .. }
    ));

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_ex_reg").unwrap(),
                root_path: repo.path().to_string_lossy().into_owned(),
                name: Some("ExportRepo".to_owned()),
                default_trust_mode: Some(TrustMode::NativeLocal),
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    let fake_openai = "sk-proj-abcdefghijklmnopqrstuvwxyz123456";
    let fake_ghp = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
    let created: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "t1",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_ex_t1").unwrap(),
                workspace_id: reg.default_workspace.id.clone(),
                title: Some(format!("Investigate key {fake_openai}")),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some(format!("Check token {fake_ghp} safely")),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn1 = created.turn_id.clone().unwrap();
    wait_for_checkpoint(&mut ws, &turn1).await;

    // 1. Export Markdown via RPC -> every secret scrubbed!
    let md_res: ThreadExportResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "exp_md",
            RpcMethod::ThreadExport,
            serde_json::to_value(ThreadExportParams {
                thread_id: created.thread.id.clone(),
                format: ThreadExportFormat::Markdown,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(md_res.thread_id, created.thread.id);
    assert_eq!(md_res.format, ThreadExportFormat::Markdown);
    assert!(md_res.content.contains("[REDACTED]"));
    assert!(!md_res.content.contains(fake_openai));
    assert!(!md_res.content.contains(fake_ghp));

    // 2. Export JSON via RPC -> valid JSON, every secret scrubbed!
    let json_res: ThreadExportResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "exp_json",
            RpcMethod::ThreadExport,
            serde_json::to_value(ThreadExportParams {
                thread_id: created.thread.id.clone(),
                format: ThreadExportFormat::Json,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(json_res.format, ThreadExportFormat::Json);
    assert!(!json_res.content.contains(fake_openai));
    assert!(!json_res.content.contains(fake_ghp));
    assert!(json_res.content.contains("[REDACTED]"));
    let parsed: serde_json::Value = serde_json::from_str(&json_res.content).unwrap();
    assert_eq!(
        parsed.get("thread_id").and_then(serde_json::Value::as_str),
        Some(created.thread.id.as_str())
    );

    // 3. Direct reusable helper `oap_server::export_thread_scrubbed` works identically.
    let helper_res = {
        let store = state.store.lock().unwrap();
        let backstop = SecretBackstop::new();
        export_thread_scrubbed(
            &store,
            &backstop,
            &created.thread.id,
            ThreadExportFormat::Markdown,
            None,
        )
        .unwrap()
    };
    assert!(!helper_res.content.contains(fake_openai));
    assert!(!helper_res.content.contains(fake_ghp));

    // 4. Honey-token canary in thread transcript fails closed with Forbidden!
    let canary_thread_id: ThreadId = created.thread.id.clone();
    state
        .append_and_broadcast_event(DomainEvent::TurnMessage {
            thread_id: canary_thread_id.clone(),
            turn_id: turn1,
            item_id: "canary_msg".to_owned(),
            role: MessageRole::System,
            content: "leak oap_canary_0123456789abcdef0123456789abcdef here".to_owned(),
            created_at_ms: 9_999,
        })
        .unwrap();
    let blocked = rpc_call(
        &mut ws,
        "exp_canary",
        RpcMethod::ThreadExport,
        serde_json::to_value(ThreadExportParams {
            thread_id: canary_thread_id,
            format: ThreadExportFormat::Json,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(blocked.0, RpcErrorCode::Forbidden);

    server.shutdown().await;
}

#[tokio::test]
async fn startup_undoes_partial_revert_and_preserves_unrelated_edits()
-> Result<(), Box<dyn std::error::Error>> {
    use oap_server::rpc::dispatch_rpc;
    use oap_worktree::{capture_hidden_checkpoint, git::prepare_checkpoint_restore};

    let repo = init_temp_repo();
    let db = TempDir::new()?;
    let config = ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path: Some(db.path().join("restart.db")),
        ..ServerConfig::default()
    };
    let server = OapServer::start(config.clone()).await?;
    let registration = dispatch_rpc(
        &server.state(),
        1,
        RpcMethod::ProjectRegister,
        serde_json::to_value(ProjectRegisterParams {
            command_id: CommandId::new("cmd_restart_project")?,
            root_path: repo.path().to_string_lossy().into_owned(),
            name: None,
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        })?,
    )
    .await
    .map_err(|err| err.message)?;
    let project: ProjectRegisterResult = serde_json::from_value(registration)?;
    let checkpoint = capture_hidden_checkpoint(
        repo.path(),
        &ThreadId::new("thr_restart")?,
        &TurnId::new("trn_restart")?,
        None,
    )?;
    let readme = repo.path().join("README.md");
    fs::write(&readme, "working copy")?;
    fs::write(repo.path().join("extra"), "also working")?;
    let plan = prepare_checkpoint_restore(repo.path(), &checkpoint.git_ref)?;
    let id = CommandId::new("cmd_restart_restore")?;
    let hash = "a".repeat(64);
    let raw = serde_json::json!({
        "workspace_id": project.default_workspace.id,
        "before_tree": plan.before_tree,
        "target_commit": plan.target_commit,
    });
    {
        let state = server.state();
        let mut store = state.store.lock().unwrap();
        store.reserve_command(&id, "thread.revert", &hash, 1)?;
        store.update_reservation_intermediate(&id, &raw.to_string(), 2)?;
    }
    plan.pin(&hash)?;
    fs::remove_file(repo.path().join("extra"))?;
    fs::write(repo.path().join("new"), "later edit")?;
    server.shutdown().await;
    let restarted = OapServer::start(config).await?;
    assert_eq!(fs::read_to_string(readme)?, "working copy");
    assert_eq!(
        fs::read_to_string(repo.path().join("extra"))?,
        "also working"
    );
    assert_eq!(fs::read_to_string(repo.path().join("new"))?, "later edit");
    assert!(
        restarted
            .startup_reconciliation()
            .failed_abandoned_commands
            .iter()
            .any(|receipt| receipt.command_id == id
                && receipt.status == CommandReceiptStatus::Failed)
    );
    restarted.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn conflicted_revert_recovery_fails_command_and_allows_server_startup()
-> Result<(), Box<dyn std::error::Error>> {
    use oap_server::rpc::dispatch_rpc;
    use oap_worktree::{capture_hidden_checkpoint, git::prepare_checkpoint_restore};

    let repo = init_temp_repo();
    let db_dir = TempDir::new()?;
    let config = ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path: Some(db_dir.path().join("oap.db")),
        default_harness: HarnessKind::Mock,
        ..ServerConfig::default()
    };
    let server = OapServer::start(config.clone()).await?;
    let registration = dispatch_rpc(
        &server.state(),
        1,
        RpcMethod::ProjectRegister,
        serde_json::to_value(ProjectRegisterParams {
            command_id: CommandId::new("cmd_conflict_proj")?,
            root_path: repo.path().to_string_lossy().into_owned(),
            name: None,
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        })?,
    )
    .await
    .map_err(|err| err.message)?;
    let project: ProjectRegisterResult = serde_json::from_value(registration)?;
    let checkpoint = capture_hidden_checkpoint(
        repo.path(),
        &ThreadId::new("thr_conflict")?,
        &TurnId::new("trn_conflict")?,
        None,
    )?;
    let readme = repo.path().join("README.md");
    fs::write(&readme, "before revert")?;
    let plan = prepare_checkpoint_restore(repo.path(), &checkpoint.git_ref)?;
    let id = CommandId::new("cmd_conflict_revert")?;
    let hash = "b".repeat(64);
    let raw = serde_json::json!({
        "workspace_id": project.default_workspace.id,
        "before_tree": plan.before_tree,
        "target_commit": plan.target_commit,
    });
    {
        let state = server.state();
        let mut store = state.store.lock().unwrap();
        store.reserve_command(&id, "thread.revert", &hash, 1)?;
        store.update_reservation_intermediate(&id, &raw.to_string(), 2)?;
    }
    plan.pin(&hash)?;
    // Mutate the file so rollback detects drift and conflicts.
    fs::write(&readme, "manual user edit")?;
    server.shutdown().await;

    // Server MUST still start cleanly while marking the conflicted revert Failed.
    let restarted = OapServer::start(config).await?;
    assert_eq!(fs::read_to_string(&readme)?, "manual user edit");
    assert!(
        restarted
            .startup_reconciliation()
            .failed_abandoned_commands
            .iter()
            .any(|receipt| receipt.command_id == id
                && receipt.status == CommandReceiptStatus::Failed)
    );
    restarted.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn thread_revert_releases_store_lock_during_restore_and_blocks_same_workspace_send()
-> Result<(), Box<dyn std::error::Error>> {
    use oap_server::rpc::dispatch_rpc;
    use std::sync::{Arc, Barrier};

    let repo_a = init_temp_repo();
    let repo_b = init_temp_repo();
    let config = ServerConfig {
        listen_addr: loopback_ephemeral(),
        default_harness: HarnessKind::Mock,
        ..ServerConfig::default()
    };
    let server = OapServer::start(config).await?;
    let state = server.state();

    let proj_a: ProjectRegisterResult = serde_json::from_value(
        dispatch_rpc(
            &state,
            1,
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_rvl_pa")?,
                root_path: repo_a.path().to_string_lossy().into_owned(),
                name: Some("Repo A".to_owned()),
                default_trust_mode: None,
                default_harness: None,
                harness_id: None,
            })?,
        )
        .await
        .map_err(|err| err.message)?,
    )?;
    let proj_b: ProjectRegisterResult = serde_json::from_value(
        dispatch_rpc(
            &state,
            1,
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_rvl_pb")?,
                root_path: repo_b.path().to_string_lossy().into_owned(),
                name: Some("Repo B".to_owned()),
                default_trust_mode: None,
                default_harness: None,
                harness_id: None,
            })?,
        )
        .await
        .map_err(|err| err.message)?,
    )?;

    let addr = server.local_addr();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await?;
    assert!(matches!(
        recv_frame(&mut ws).await,
        ServerFrame::Connected { .. }
    ));
    send_frame(
        &mut ws,
        &ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        },
    )
    .await;
    assert!(matches!(
        recv_frame(&mut ws).await,
        ServerFrame::Snapshot { .. }
    ));

    let thr_a: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "ca",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_rvl_ta")?,
                workspace_id: proj_a.default_workspace.id.clone(),
                title: Some("Thread A".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                initial_prompt: Some("Turn 1".to_owned()),
                group_id: None,
                parent_thread_id: None,
                harness_id: None,
            })?,
        )
        .await
        .map_err(|err| err.1)?,
    )?;
    let turn1 = thr_a.turn_id.clone().unwrap();
    wait_for_checkpoint(&mut ws, &turn1).await;

    fs::write(repo_a.path().join("README.md"), "# modified in turn 2\n")?;
    let sent2: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "sa2",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_rvl_sa2")?,
                thread_id: thr_a.thread.id.clone(),
                prompt: "Turn 2".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                model: None,
                review_comment_ids: None,
                harness_id: None,
                clear_model: None,
            })?,
        )
        .await
        .map_err(|err| err.1)?,
    )?;
    wait_for_checkpoint(&mut ws, sent2.turn_id.as_ref().unwrap()).await;

    let thr_b: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "cb",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_rvl_tb")?,
                workspace_id: proj_b.default_workspace.id.clone(),
                title: Some("Thread B".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                initial_prompt: None,
                group_id: None,
                parent_thread_id: None,
                harness_id: None,
            })?,
        )
        .await
        .map_err(|err| err.1)?,
    )?;

    let barrier = Arc::new(Barrier::new(2));
    state.set_revert_apply_barrier(Arc::clone(&barrier));
    let revert_state = Arc::clone(&state);
    let thr_a_id = thr_a.thread.id.clone();
    let revert_task = tokio::spawn(async move {
        dispatch_rpc(
            &revert_state,
            2,
            RpcMethod::ThreadRevert,
            serde_json::to_value(ThreadRevertParams {
                command_id: CommandId::new("cmd_rvl_rev").unwrap(),
                thread_id: thr_a_id,
                target_turn_id: turn1,
                restore_files: true,
            })
            .unwrap(),
        )
        .await
    });

    // Wait until revert is parked inside the unlocked filesystem restore phase.
    let enter = Arc::clone(&barrier);
    tokio::task::spawn_blocking(move || {
        enter.wait();
    })
    .await?;

    // Unrelated RPCs and sends on Workspace B MUST complete while revert is parked.
    let _projects = dispatch_rpc(&state, 3, RpcMethod::ProjectList, serde_json::json!({}))
        .await
        .map_err(|err| err.message)?;
    let _sent_b = dispatch_rpc(
        &state,
        3,
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_rvl_sb")?,
            thread_id: thr_b.thread.id.clone(),
            prompt: "Concurrent on repo B".to_owned(),
            delivery_mode: None,
            interaction_mode: None,
            harness: None,
            model: None,
            review_comment_ids: None,
            harness_id: None,
            clear_model: None,
        })?,
    )
    .await
    .map_err(|err| err.message)?;

    // Send on the SAME reverting workspace MUST fail closed with Conflict.
    let conflict = dispatch_rpc(
        &state,
        3,
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_rvl_sa_conflict")?,
            thread_id: thr_a.thread.id.clone(),
            prompt: "Should conflict".to_owned(),
            delivery_mode: None,
            interaction_mode: None,
            harness: None,
            model: None,
            review_comment_ids: None,
            harness_id: None,
            clear_model: None,
        })?,
    )
    .await
    .unwrap_err();
    assert_eq!(conflict.code, RpcErrorCode::Conflict);

    // Release revert and assert it finishes cleanly.
    tokio::task::spawn_blocking(move || {
        barrier.wait();
    })
    .await?;
    let revert_res = revert_task.await?;
    assert!(revert_res.is_ok(), "revert failed: {revert_res:?}");

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn git_commit_appends_thread_trailer_when_enabled_defaults_off_and_reads_historical_session_trailer()
-> Result<(), Box<dyn std::error::Error>> {
    use oap_domain::ThreadId;
    use oap_protocol::{GitCommitParams, GitListCommitsParams, GitListCommitsResult};
    use oap_server::rpc::dispatch_rpc;

    assert!(!ServerConfig::default().thread_trailer_enabled);

    let repo_on = init_temp_repo();
    std::fs::write(repo_on.path().join("a.txt"), "alpha\n")?;
    let srv_on = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        default_harness: HarnessKind::Mock,
        thread_trailer_enabled: true,
        ..ServerConfig::default()
    })
    .await?;
    let st_on = srv_on.state();
    let proj_on: ProjectRegisterResult = serde_json::from_value(
        dispatch_rpc(
            &st_on,
            1,
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_tr_on_p")?,
                root_path: repo_on.path().to_string_lossy().into_owned(),
                name: Some("Trailer On".to_owned()),
                default_trust_mode: None,
                default_harness: None,
                harness_id: None,
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let thr_on: ThreadCreateResult = serde_json::from_value(
        dispatch_rpc(
            &st_on,
            2,
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_tr_on_t")?,
                workspace_id: proj_on.default_workspace.id.clone(),
                title: Some("Trailer thread".to_owned()),
                harness: None,
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                initial_prompt: None,
                group_id: None,
                parent_thread_id: None,
                harness_id: None,
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    dispatch_rpc(
        &st_on,
        3,
        RpcMethod::GitCommit,
        serde_json::to_value(GitCommitParams {
            command_id: CommandId::new("cmd_tr_on_c")?,
            workspace_id: proj_on.default_workspace.id.clone(),
            thread_id: Some(thr_on.thread.id.clone()),
            message: "feat: add alpha".to_owned(),
            stage_all: Some(true),
            paths: None,
            expected_diff_sha256: None,
            push: Some(false),
        })?,
    )
    .await
    .map_err(|e| e.message)?;
    let subject = std::process::Command::new("git")
        .current_dir(repo_on.path())
        .args(["log", "-1", "--format=%s"])
        .output()?;
    assert_eq!(
        String::from_utf8_lossy(&subject.stdout).trim(),
        "feat: add alpha"
    );
    let trailers = std::process::Command::new("git")
        .current_dir(repo_on.path())
        .args(["log", "-1", "--format=%(trailers)"])
        .output()?;
    let trailers_text = String::from_utf8_lossy(&trailers.stdout);
    let expected_trailer = format!("OAP-Thread-ID: {}", thr_on.thread.id);
    assert!(
        trailers_text.contains(&expected_trailer),
        "trailers={trailers_text:?}"
    );
    std::fs::write(repo_on.path().join("a2.txt"), "alpha2\n")?;
    dispatch_rpc(
        &st_on,
        4,
        RpcMethod::GitCommit,
        serde_json::to_value(GitCommitParams {
            command_id: CommandId::new("cmd_tr_on_mixed")?,
            workspace_id: proj_on.default_workspace.id.clone(),
            thread_id: Some(thr_on.thread.id.clone()),
            message: "feat: mixed\n\nSigned-off-by: Alice <alice@example.com>\nFixes:#123"
                .to_owned(),
            stage_all: Some(true),
            paths: None,
            expected_diff_sha256: None,
            push: Some(false),
        })?,
    )
    .await
    .map_err(|e| e.message)?;
    let mixed_trailers = std::process::Command::new("git")
        .current_dir(repo_on.path())
        .args(["log", "-1", "--format=%(trailers)"])
        .output()?;
    let mixed_trailers_text = String::from_utf8_lossy(&mixed_trailers.stdout);
    for expected in [
        "Signed-off-by: Alice <alice@example.com>",
        "Fixes: #123",
        expected_trailer.as_str(),
    ] {
        assert!(
            mixed_trailers_text.contains(expected),
            "missing {expected:?} in trailers={mixed_trailers_text:?}"
        );
    }
    let parent_on = String::from_utf8(
        std::process::Command::new("git")
            .current_dir(repo_on.path())
            .args(["rev-parse", "HEAD~1"])
            .output()?
            .stdout,
    )?
    .trim()
    .to_owned();
    let listed_on: GitListCommitsResult = serde_json::from_value(
        dispatch_rpc(
            &st_on,
            5,
            RpcMethod::GitListCommits,
            serde_json::to_value(GitListCommitsParams {
                workspace_id: proj_on.default_workspace.id,
                base_ref: Some(parent_on),
                limit: Some(10),
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    assert_eq!(listed_on.commits.len(), 1);
    assert_eq!(
        listed_on.commits[0].trailer_thread_id.as_ref(),
        Some(&thr_on.thread.id)
    );
    srv_on.shutdown().await;

    let repo_off = init_temp_repo();
    std::fs::write(repo_off.path().join("b.txt"), "beta\n")?;
    let srv_off = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        default_harness: HarnessKind::Mock,
        ..ServerConfig::default()
    })
    .await?;
    let st_off = srv_off.state();
    let proj_off: ProjectRegisterResult = serde_json::from_value(
        dispatch_rpc(
            &st_off,
            1,
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_tr_off_p")?,
                root_path: repo_off.path().to_string_lossy().into_owned(),
                name: Some("Trailer Off".to_owned()),
                default_trust_mode: None,
                default_harness: None,
                harness_id: None,
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let thr_off: ThreadCreateResult = serde_json::from_value(
        dispatch_rpc(
            &st_off,
            2,
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_tr_off_t")?,
                workspace_id: proj_off.default_workspace.id.clone(),
                title: Some("Trailer off thread".to_owned()),
                harness: None,
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                initial_prompt: None,
                group_id: None,
                parent_thread_id: None,
                harness_id: None,
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    for (idx, (expected_key, spoof_msg)) in [
        ("OAP-Thread-ID", "feat: spoof\n\nOAP-Thread-ID: thr_spoof"),
        ("OAP-Session-ID", "feat: spoof\n\nOAP-Session-ID: thr_spoof"),
    ]
    .into_iter()
    .enumerate()
    {
        let rejected = dispatch_rpc(
            &st_off,
            3 + idx as u64,
            RpcMethod::GitCommit,
            serde_json::to_value(GitCommitParams {
                command_id: CommandId::new(format!("cmd_tr_off_manual_{idx}"))?,
                workspace_id: proj_off.default_workspace.id.clone(),
                thread_id: None,
                message: spoof_msg.to_owned(),
                stage_all: Some(true),
                paths: None,
                expected_diff_sha256: None,
                push: Some(false),
            })?,
        )
        .await
        .unwrap_err();
        assert_eq!(rejected.code, RpcErrorCode::InvalidParams);
        assert!(
            rejected.message.contains(expected_key),
            "{}",
            rejected.message
        );
        assert!(
            rejected
                .message
                .contains(&format!("remove the {expected_key} line")),
            "{}",
            rejected.message
        );
        assert!(
            rejected.message.contains("--thread-trailer"),
            "{}",
            rejected.message
        );
    }
    dispatch_rpc(
        &st_off,
        5,
        RpcMethod::GitCommit,
        serde_json::to_value(GitCommitParams {
            command_id: CommandId::new("cmd_tr_off_ok")?,
            workspace_id: proj_off.default_workspace.id.clone(),
            thread_id: Some(thr_off.thread.id),
            message: "feat: add beta".to_owned(),
            stage_all: Some(true),
            paths: None,
            expected_diff_sha256: None,
            push: Some(false),
        })?,
    )
    .await
    .map_err(|e| e.message)?;
    let body_off = std::process::Command::new("git")
        .current_dir(repo_off.path())
        .args(["log", "-1", "--format=%B"])
        .output()?;
    let body_off_text = String::from_utf8_lossy(&body_off.stdout);
    assert!(
        !body_off_text.contains("OAP-Thread-ID:") && !body_off_text.contains("OAP-Session-ID:"),
        "{body_off_text}"
    );

    // Historical commit with OAP-Session-ID remains readable via git.list_commits.
    std::fs::write(repo_off.path().join("legacy.txt"), "legacy\n")?;
    let add_ok = std::process::Command::new("git")
        .current_dir(repo_off.path())
        .args(["add", "-A"])
        .status()?;
    assert!(add_ok.success());
    let commit_ok = std::process::Command::new("git")
        .current_dir(repo_off.path())
        .args([
            "commit",
            "-m",
            "feat: legacy\n\nOAP-Session-ID: thr_hist_legacy",
        ])
        .status()?;
    assert!(commit_ok.success());
    let parent_off = String::from_utf8(
        std::process::Command::new("git")
            .current_dir(repo_off.path())
            .args(["rev-parse", "HEAD~1"])
            .output()?
            .stdout,
    )?
    .trim()
    .to_owned();
    let listed_off: GitListCommitsResult = serde_json::from_value(
        dispatch_rpc(
            &st_off,
            6,
            RpcMethod::GitListCommits,
            serde_json::to_value(GitListCommitsParams {
                workspace_id: proj_off.default_workspace.id,
                base_ref: Some(parent_off),
                limit: Some(10),
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    assert_eq!(listed_off.commits.len(), 1);
    assert_eq!(
        listed_off.commits[0].trailer_thread_id,
        Some(ThreadId::new("thr_hist_legacy")?)
    );
    srv_off.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn git_restack_allows_existing_trailers_and_rejects_new_ones_when_disabled()
-> Result<(), Box<dyn std::error::Error>> {
    use oap_protocol::{GitRestackGroupParam, GitRestackParams, GitRestackResult};
    use oap_server::rpc::dispatch_rpc;

    assert!(!ServerConfig::default().thread_trailer_enabled);
    let repo = init_temp_repo();
    let base_sha = git(repo.path(), &["rev-parse", "HEAD"]);
    let write_commit = |file: &str, content: &str, msg: &str| {
        fs::write(repo.path().join(file), content).unwrap();
        git(repo.path(), &["add", "-A"]);
        git(repo.path(), &["commit", "-m", msg]);
        git(repo.path(), &["rev-parse", "HEAD"])
    };
    let c1 = write_commit(
        "a.txt",
        "alpha\n",
        "feat: historical one\n\nOAP-Session-ID: thr_hist_1",
    );
    let c2 = write_commit(
        "b.txt",
        "beta\n",
        "feat: historical two\n\nOAP-Session-ID: thr_hist_2",
    );
    let c3 = write_commit(
        "c.txt",
        "gamma\n",
        "feat: modern trailer\n\nOAP-Thread-ID: thr_mod_3",
    );

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        default_harness: HarnessKind::Mock,
        ..ServerConfig::default()
    })
    .await?;
    let st = srv.state();
    let proj: ProjectRegisterResult = serde_json::from_value(
        dispatch_rpc(
            &st,
            1,
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_rst_proj")?,
                root_path: repo.path().to_string_lossy().into_owned(),
                name: Some("restack-trailer".to_owned()),
                default_trust_mode: Some(TrustMode::NativeLocal),
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let ws_id = proj.default_workspace.id;

    // A: Rewording a historical OAP-Session-ID commit while keeping its trailer succeeds.
    let reworded: GitRestackResult = serde_json::from_value(
        dispatch_rpc(
            &st,
            2,
            RpcMethod::GitRestack,
            serde_json::to_value(GitRestackParams {
                command_id: CommandId::new("cmd_rst_reword")?,
                workspace_id: ws_id.clone(),
                thread_id: None,
                base_ref: base_sha.clone(),
                expected_head: Some(c3.clone()),
                expected_branch: Some("main".to_owned()),
                groups: vec![
                    GitRestackGroupParam {
                        message: "feat: reworded one\n\nOAP-Session-ID: thr_hist_1".to_owned(),
                        commits: vec![c1],
                        preserve_original_message: None,
                    },
                    GitRestackGroupParam {
                        message: String::new(),
                        commits: vec![c2],
                        preserve_original_message: Some(true),
                    },
                    GitRestackGroupParam {
                        message: String::new(),
                        commits: vec![c3],
                        preserve_original_message: Some(true),
                    },
                ],
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    assert_eq!(reworded.new_commits.len(), 3);
    let r0_body = git(
        repo.path(),
        &["show", "-s", "--format=%B", &reworded.new_commits[0]],
    );
    assert!(r0_body.contains("feat: reworded one"), "{r0_body:?}");
    assert!(
        r0_body.contains("OAP-Session-ID: thr_hist_1"),
        "{r0_body:?}"
    );

    // B: Squashing two historical commits preserves both OAP-Session-ID lines, and rewording c3
    // preserves its OAP-Thread-ID line.
    let squashed: GitRestackResult = serde_json::from_value(
        dispatch_rpc(
            &st,
            3,
            RpcMethod::GitRestack,
            serde_json::to_value(GitRestackParams {
                command_id: CommandId::new("cmd_rst_squash")?,
                workspace_id: ws_id.clone(),
                thread_id: None,
                base_ref: base_sha.clone(),
                expected_head: Some(reworded.new_head.clone()),
                expected_branch: Some("main".to_owned()),
                groups: vec![
                    GitRestackGroupParam {
                        message: "feat: squashed historical\n\nOAP-Session-ID: thr_hist_1\nOAP-Session-ID: thr_hist_2".to_owned(),
                        commits: vec![
                            reworded.new_commits[0].clone(),
                            reworded.new_commits[1].clone(),
                        ],
                        preserve_original_message: None,
                    },
                    GitRestackGroupParam {
                        message: "feat: reworded modern\n\nOAP-Thread-ID: thr_mod_3".to_owned(),
                        commits: vec![reworded.new_commits[2].clone()],
                        preserve_original_message: None,
                    },
                ],
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    assert_eq!(squashed.new_commits.len(), 2);
    let sq0_body = git(
        repo.path(),
        &["show", "-s", "--format=%B", &squashed.new_commits[0]],
    );
    assert!(
        sq0_body.contains("OAP-Session-ID: thr_hist_1")
            && sq0_body.contains("OAP-Session-ID: thr_hist_2"),
        "{sq0_body:?}"
    );
    let sq1_body = git(
        repo.path(),
        &["show", "-s", "--format=%B", &squashed.new_commits[1]],
    );
    assert!(sq1_body.contains("feat: reworded modern"), "{sq1_body:?}");
    assert!(
        sq1_body.contains("OAP-Thread-ID: thr_mod_3"),
        "{sq1_body:?}"
    );

    // C: Newly added, altered, or cross-group copied trailers fail closed and leave HEAD intact.
    for (idx, expected_key, bad_group0_msg) in [
        (
            0u64,
            "OAP-Thread-ID",
            "feat: invent\n\nOAP-Session-ID: thr_hist_1\nOAP-Thread-ID: thr_new",
        ),
        (
            1u64,
            "OAP-Session-ID",
            "feat: alter\n\nOAP-Session-ID: thr_spoof",
        ),
        (
            2u64,
            "OAP-Thread-ID",
            "feat: cross-group\n\nOAP-Thread-ID: thr_mod_3",
        ),
    ] {
        let rejected = dispatch_rpc(
            &st,
            10 + idx,
            RpcMethod::GitRestack,
            serde_json::to_value(GitRestackParams {
                command_id: CommandId::new(format!("cmd_rst_bad_{idx}"))?,
                workspace_id: ws_id.clone(),
                thread_id: None,
                base_ref: base_sha.clone(),
                expected_head: Some(squashed.new_head.clone()),
                expected_branch: Some("main".to_owned()),
                groups: vec![
                    GitRestackGroupParam {
                        message: bad_group0_msg.to_owned(),
                        commits: vec![squashed.new_commits[0].clone()],
                        preserve_original_message: None,
                    },
                    GitRestackGroupParam {
                        message: String::new(),
                        commits: vec![squashed.new_commits[1].clone()],
                        preserve_original_message: Some(true),
                    },
                ],
            })?,
        )
        .await
        .unwrap_err();
        assert_eq!(rejected.code, RpcErrorCode::InvalidParams);
        assert!(
            rejected.message.contains(expected_key),
            "{}",
            rejected.message
        );
        assert!(
            rejected
                .message
                .contains(&format!("remove the {expected_key} line")),
            "{}",
            rejected.message
        );
        assert!(
            rejected.message.contains("--thread-trailer"),
            "{}",
            rejected.message
        );
        assert_eq!(git(repo.path(), &["rev-parse", "HEAD"]), squashed.new_head);
    }

    // E: Rewording a commit whose original message uses CRLF preserves its OAP-Session-ID trailer.
    let crlf_commit = write_commit(
        "d.txt",
        "delta\n",
        "feat: crlf legacy\r\n\r\nOAP-Session-ID: thr_hist_crlf\r\n",
    );

    // D (N5): Replaying the rejected command_id *after* HEAD advanced past `squashed.new_head`
    // returns the cached InvalidParams receipt rather than failing with Conflict/BranchDrifted.
    let replayed = dispatch_rpc(
        &st,
        20,
        RpcMethod::GitRestack,
        serde_json::to_value(GitRestackParams {
            command_id: CommandId::new("cmd_rst_bad_0")?,
            workspace_id: ws_id.clone(),
            thread_id: None,
            base_ref: base_sha.clone(),
            expected_head: Some(squashed.new_head.clone()),
            expected_branch: Some("main".to_owned()),
            groups: vec![
                GitRestackGroupParam {
                    message: "feat: invent\n\nOAP-Session-ID: thr_hist_1\nOAP-Thread-ID: thr_new"
                        .to_owned(),
                    commits: vec![squashed.new_commits[0].clone()],
                    preserve_original_message: None,
                },
                GitRestackGroupParam {
                    message: String::new(),
                    commits: vec![squashed.new_commits[1].clone()],
                    preserve_original_message: Some(true),
                },
            ],
        })?,
    )
    .await
    .unwrap_err();
    assert_eq!(replayed.code, RpcErrorCode::InvalidParams);
    assert!(
        replayed.message.contains("OAP-Thread-ID"),
        "{}",
        replayed.message
    );
    assert_eq!(git(repo.path(), &["rev-parse", "HEAD"]), crlf_commit);

    let crlf_res: GitRestackResult = serde_json::from_value(
        dispatch_rpc(
            &st,
            21,
            RpcMethod::GitRestack,
            serde_json::to_value(GitRestackParams {
                command_id: CommandId::new("cmd_rst_crlf")?,
                workspace_id: ws_id,
                thread_id: None,
                base_ref: base_sha.clone(),
                expected_head: Some(crlf_commit.clone()),
                expected_branch: Some("main".to_owned()),
                groups: vec![
                    GitRestackGroupParam {
                        message: String::new(),
                        commits: vec![squashed.new_commits[0].clone()],
                        preserve_original_message: Some(true),
                    },
                    GitRestackGroupParam {
                        message: String::new(),
                        commits: vec![squashed.new_commits[1].clone()],
                        preserve_original_message: Some(true),
                    },
                    GitRestackGroupParam {
                        message: "feat: crlf reworded\n\nOAP-Session-ID: thr_hist_crlf".to_owned(),
                        commits: vec![crlf_commit],
                        preserve_original_message: None,
                    },
                ],
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let crlf_body = git(
        repo.path(),
        &["show", "-s", "--format=%B", &crlf_res.new_commits[2]],
    );
    assert!(
        crlf_body.contains("OAP-Session-ID: thr_hist_crlf"),
        "{crlf_body:?}"
    );
    srv.shutdown().await;

    // F: With thread_trailer_enabled = true, git.restack accepts adding a new OAP-Thread-ID trailer.
    let srv_on = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        default_harness: HarnessKind::Mock,
        thread_trailer_enabled: true,
        ..ServerConfig::default()
    })
    .await?;
    let st_on = srv_on.state();
    let proj_on: ProjectRegisterResult = serde_json::from_value(
        dispatch_rpc(
            &st_on,
            1,
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_rst_on_proj")?,
                root_path: repo.path().to_string_lossy().into_owned(),
                name: Some("restack-trailer-on".to_owned()),
                default_trust_mode: Some(TrustMode::NativeLocal),
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let enabled_res: GitRestackResult = serde_json::from_value(
        dispatch_rpc(
            &st_on,
            2,
            RpcMethod::GitRestack,
            serde_json::to_value(GitRestackParams {
                command_id: CommandId::new("cmd_rst_on_add")?,
                workspace_id: proj_on.default_workspace.id,
                thread_id: None,
                base_ref: base_sha,
                expected_head: Some(crlf_res.new_head),
                expected_branch: Some("main".to_owned()),
                groups: vec![
                    GitRestackGroupParam {
                        message: String::new(),
                        commits: vec![crlf_res.new_commits[0].clone()],
                        preserve_original_message: Some(true),
                    },
                    GitRestackGroupParam {
                        message: String::new(),
                        commits: vec![crlf_res.new_commits[1].clone()],
                        preserve_original_message: Some(true),
                    },
                    GitRestackGroupParam {
                        message: "feat: added trailer\n\nOAP-Thread-ID: thr_enabled_add".to_owned(),
                        commits: vec![crlf_res.new_commits[2].clone()],
                        preserve_original_message: None,
                    },
                ],
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let enabled_body = git(
        repo.path(),
        &["show", "-s", "--format=%B", &enabled_res.new_commits[2]],
    );
    assert!(
        enabled_body.contains("OAP-Thread-ID: thr_enabled_add"),
        "{enabled_body:?}"
    );

    srv_on.shutdown().await;
    Ok(())
}

#[cfg(unix)]
fn write_exec_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn thread_send_clear_model_resets_native_session_and_starts_fresh()
-> Result<(), Box<dyn std::error::Error>> {
    use oap_harness::{AcpAgentVariant, AcpHarness, HarnessRegistry, MockHarnessConfig};
    use oap_protocol::ThreadSteerParams;
    use oap_server::rpc::dispatch_rpc;

    let _ = std::mem::size_of::<ThreadSteerParams>();
    let repo = init_temp_repo();
    let tmp = TempDir::new()?;
    let log_path = tmp.path().join("acp_clear_model.log");
    let script_path = tmp.path().join("acp_clear_model.sh");
    write_exec_script(
        &script_path,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{}'
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true}}}}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"acp_old"}}}}'
      ;;
    *'"method":"session/load"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"acp_old"}}}}'
      ;;
    *'"method":"session/prompt"'*)
      req_id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '%s\n' '{{"jsonrpc":"2.0","method":"session/update","params":{{"update":{{"sessionUpdate":"agent_message_chunk","content":{{"type":"text","text":"ok"}}}}}}}}'
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"stopReason":"end_turn"}}}}\n' "$req_id"
      ;;
  esac
done
"#,
            log_path.display()
        ),
    );

    let mut registry = HarnessRegistry::with_mock_and_custom(MockHarnessConfig::default(), vec![]);
    registry.register_named(
        "acp-cm",
        std::sync::Arc::new(AcpHarness::with_binary(
            AcpAgentVariant::OpenCode,
            script_path.to_string_lossy(),
        )),
    );
    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        default_harness: HarnessKind::Acp,
        harness_registry: Some(registry),
        ..ServerConfig::default()
    })
    .await?;
    let st = srv.state();
    let proj: ProjectRegisterResult = serde_json::from_value(
        dispatch_rpc(
            &st,
            1,
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_cm_srv_proj")?,
                root_path: repo.path().to_string_lossy().into_owned(),
                name: Some("clear-model".to_owned()),
                default_trust_mode: Some(TrustMode::NativeLocal),
                default_harness: Some(HarnessKind::Acp),
                harness_id: Some("acp-cm".to_owned()),
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let thr: ThreadCreateResult = serde_json::from_value(
        dispatch_rpc(
            &st,
            2,
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_cm_srv_thr")?,
                workspace_id: proj.default_workspace.id,
                title: Some("clear model test".to_owned()),
                harness: Some(HarnessKind::Acp),
                harness_id: Some("acp-cm".to_owned()),
                model: Some("ollama/qwen3-coder".to_owned()),
                interaction_mode: None,
                activity_verbosity: None,
                initial_prompt: None,
                group_id: None,
                parent_thread_id: None,
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let tid = thr.thread.id;

    let sent1: oap_protocol::ThreadSendResult = serde_json::from_value(
        dispatch_rpc(
            &st,
            3,
            RpcMethod::ThreadSend,
            serde_json::to_value(oap_protocol::ThreadSendParams {
                command_id: CommandId::new("cmd_cm_srv_s1")?,
                thread_id: tid.clone(),
                prompt: "turn 1".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                clear_model: None,
                review_comment_ids: None,
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let t1 = sent1.turn_id.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let done = st
            .store
            .lock()
            .unwrap()
            .get_turn_for_thread(&tid, &t1)?
            .is_some_and(|t| !t.status.is_active());
        if done {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "turn 1 timed out");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let sent2: oap_protocol::ThreadSendResult = serde_json::from_value(
        dispatch_rpc(
            &st,
            4,
            RpcMethod::ThreadSend,
            serde_json::to_value(oap_protocol::ThreadSendParams {
                command_id: CommandId::new("cmd_cm_srv_s2")?,
                thread_id: tid.clone(),
                prompt: "turn 2".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                clear_model: Some(true),
                review_comment_ids: None,
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let t2 = sent2.turn_id.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let done = st
            .store
            .lock()
            .unwrap()
            .get_turn_for_thread(&tid, &t2)?
            .is_some_and(|t| !t.status.is_active());
        if done {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "turn 2 timed out");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let snap = st.store.lock().unwrap().load_snapshot()?;
    let thread_after = snap.threads.into_iter().find(|t| t.id == tid).unwrap();
    assert_eq!(thread_after.model, None);
    let wire = fs::read_to_string(&log_path)?;
    assert_eq!(
        wire.matches(r#""method":"session/new""#).count(),
        2,
        "turn 2 after clear_model must open a fresh session, got: {wire}"
    );
    assert!(
        !wire.contains(r#""method":"session/load""#),
        "turn 2 after clear_model must not resume old session, got: {wire}"
    );
    let prompt2 = wire
        .lines()
        .filter(|l| l.contains(r#""method":"session/prompt""#))
        .nth(1)
        .unwrap();
    assert!(
        !prompt2.contains(r#""model":"#),
        "turn 2 prompt must omit _meta.model after clear_model, got: {prompt2}"
    );

    srv.shutdown().await;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn thread_steer_waits_across_delayed_resume_and_fresh_start()
-> Result<(), Box<dyn std::error::Error>> {
    use oap_harness::{AcpAgentVariant, AcpHarness, HarnessRegistry, MockHarnessConfig};
    use oap_server::rpc::dispatch_rpc;

    let repo = init_temp_repo();
    let tmp = TempDir::new()?;
    let log_path = tmp.path().join("acp_steer_wait.log");
    let script_path = tmp.path().join("acp_steer_wait.sh");
    write_exec_script(
        &script_path,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{}'
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true}},"_meta":{{"steering":{{"supported":true}}}}}}}}'
      ;;
    *'"method":"session/load"'*)
      sleep 0.3
      req_id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{{"jsonrpc":"2.0","id":%s,"error":{{"code":-32002,"message":"session not found"}}}}\n' "$req_id"
      ;;
    *'"method":"session/new"'*)
      sleep 0.3
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"fresh_steer_1"}}}}'
      ;;
    *'"method":"session/prompt"'*)
      case "$line" in
        *'"steering":true'*)
          req_id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
          printf '{{"jsonrpc":"2.0","id":%s,"result":{{"stopReason":"end_turn"}}}}\n' "$req_id"
          ;;
        *)
          sleep 0.6
          req_id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
          printf '{{"jsonrpc":"2.0","id":%s,"result":{{"stopReason":"end_turn"}}}}\n' "$req_id"
          ;;
      esac
      ;;
  esac
done
"#,
            log_path.display()
        ),
    );

    let mut registry = HarnessRegistry::with_mock_and_custom(MockHarnessConfig::default(), vec![]);
    registry.register_named(
        "acp-sw",
        std::sync::Arc::new(AcpHarness::with_binary(
            AcpAgentVariant::OpenCode,
            script_path.to_string_lossy(),
        )),
    );
    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        default_harness: HarnessKind::Acp,
        harness_registry: Some(registry),
        ..ServerConfig::default()
    })
    .await?;
    let st = srv.state();
    let proj: ProjectRegisterResult = serde_json::from_value(
        dispatch_rpc(
            &st,
            1,
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_sw_proj")?,
                root_path: repo.path().to_string_lossy().into_owned(),
                name: Some("steer-wait".to_owned()),
                default_trust_mode: Some(TrustMode::NativeLocal),
                default_harness: Some(HarnessKind::Acp),
                harness_id: Some("acp-sw".to_owned()),
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let thr: ThreadCreateResult = serde_json::from_value(
        dispatch_rpc(
            &st,
            2,
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_sw_thr")?,
                workspace_id: proj.default_workspace.id,
                title: Some("steer wait test".to_owned()),
                harness: Some(HarnessKind::Acp),
                harness_id: Some("acp-sw".to_owned()),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                initial_prompt: None,
                group_id: None,
                parent_thread_id: None,
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let tid = thr.thread.id;
    st.store
        .lock()
        .unwrap()
        .set_thread_native_session_id(&tid, "missing_old_sid")?;

    let sent: oap_protocol::ThreadSendResult = serde_json::from_value(
        dispatch_rpc(
            &st,
            3,
            RpcMethod::ThreadSend,
            serde_json::to_value(oap_protocol::ThreadSendParams {
                command_id: CommandId::new("cmd_sw_send")?,
                thread_id: tid.clone(),
                prompt: "initial delayed turn".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                clear_model: None,
                review_comment_ids: None,
            })?,
        )
        .await
        .map_err(|e| e.message)?,
    )?;
    let t1 = sent.turn_id.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    dispatch_rpc(
        &st,
        4,
        RpcMethod::ThreadSteer,
        serde_json::to_value(oap_protocol::ThreadSteerParams {
            command_id: CommandId::new("cmd_sw_steer")?,
            thread_id: tid.clone(),
            prompt: "steer during startup".to_owned(),
            queue_item_id: None,
        })?,
    )
    .await
    .map_err(|e| e.message)?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let done = st
            .store
            .lock()
            .unwrap()
            .get_turn_for_thread(&tid, &t1)?
            .is_some_and(|t| !t.status.is_active());
        if done {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "turn timed out");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let wire = fs::read_to_string(&log_path)?;
    assert!(wire.contains(r#""method":"session/load""#), "{wire}");
    assert!(wire.contains(r#""method":"session/new""#), "{wire}");
    assert!(
        wire.contains("steer during startup") && wire.contains(r#""steering":true"#),
        "expected pending steer to land after delayed resume + fresh start, got: {wire}"
    );
    srv.shutdown().await;
    Ok(())
}

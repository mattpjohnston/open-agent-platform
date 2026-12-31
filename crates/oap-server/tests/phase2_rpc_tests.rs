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
use std::sync::{Arc, Barrier};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use oap_domain::{
    CommandId, ContextEditOp, Decision, DecisionReceipt, DomainEvent, HarnessKind, MessageRole,
    RpcErrorCode, ThreadSection, ThreadStatus, TurnId,
};
use oap_harness::{MAX_HANDOFF_DRAFT_BYTES, MockHarnessConfig};
use oap_protocol::{
    ClientFrame, ForeignSessionFormatWire, GitListCommitsParams, GitListCommitsResult,
    GitRestackGroupParam, GitRestackParams, GitRestackResult, GuidanceInspectParams,
    GuidanceInspectResult, ProjectRegisterParams, ProjectRegisterResult, PtyCloseParams,
    PtyOpenParams, PtyOpenResult, RpcMethod, ServerFrame, ThreadAttachParams, ThreadAttachResult,
    ThreadCreateParams, ThreadCreateResult, ThreadFindParams, ThreadFindResult,
    ThreadHandoffDraftParams, ThreadHandoffDraftResult, ThreadImportParams, ThreadImportResult,
    ThreadReadParams, ThreadReadResult, ThreadRevertParams, ThreadSendParams, ThreadSendResult,
    WorkspaceGrantTrustParams, WorkspaceTrustStatusParams, WorkspaceTrustStatusResult,
};
use oap_server::state::hash_rpc_payload;
use oap_server::{
    MAX_SESSION_IMPORT_BYTES, OapServer, RestackGroup, RestackOptions, ServerConfig,
    apply_prepared_restack, prepare_restack_plan,
};
use oap_store::{CommandReceiptStatus, CommitRequest, EventSink, SqliteEventStore};
use tempfile::TempDir;
use tokio_tungstenite::tungstenite::Message;

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

const FAKE_GH_SECRET: &str = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
const FAKE_CANARY: &str = "oap_canary_0123456789abcdef0123456789abcdef";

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
    fs::write(dir.path().join(".gitignore"), "*.ignored\n").unwrap();
    fs::write(dir.path().join("README.md"), "# initial\n").unwrap();
    git(dir.path(), &["add", "-A"]);
    git(dir.path(), &["commit", "-m", "initial commit"]);
    dir
}

async fn connect_ws(addr: SocketAddr) -> WsStream {
    let url = format!("ws://{addr}/ws");
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    send_frame(
        &mut ws,
        &ClientFrame::Subscribe {
            event_log_id: None,
            last_seq: Some(0),
            thread_id: None,
        },
    )
    .await;
    // Wait until initial Snapshot arrives so subsequent RPCs share a live subscription.
    loop {
        if matches!(recv_frame(&mut ws).await, ServerFrame::Snapshot { .. }) {
            return ws;
        }
    }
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

async fn wait_for_turn_completed(
    ws: &mut WsStream,
    thread_id: &oap_domain::ThreadId,
    target_turn_id: &TurnId,
) -> oap_protocol::ThreadGetResult {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let tg: oap_protocol::ThreadGetResult = serde_json::from_value(
            rpc_call(
                ws,
                "pi_r7_poll_tg",
                RpcMethod::ThreadGet,
                serde_json::to_value(oap_protocol::ThreadGetParams {
                    thread_id: thread_id.clone(),
                    after_seq: None,
                    before_seq: None,
                    tail: Some(true),
                    limit: Some(50),
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        if tg.events.iter().any(|e| {
            matches!(
                &e.event,
                DomainEvent::TurnCompleted { turn_id, .. } if turn_id == target_turn_id
            )
        }) {
            return tg;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for TurnCompleted for {target_turn_id}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn start_test_server(db_path: Option<std::path::PathBuf>) -> oap_server::RunningServer {
    OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path,
        default_harness: HarnessKind::Mock,
        mock_harness_config: MockHarnessConfig::default(),
        ..ServerConfig::default()
    })
    .await
    .unwrap()
}

async fn register_project(ws: &mut WsStream, cmd: &str, root: &Path) -> ProjectRegisterResult {
    serde_json::from_value(
        rpc_call(
            ws,
            cmd,
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new(cmd).unwrap(),
                root_path: root.to_string_lossy().into_owned(),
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
    .unwrap()
}

async fn create_thread(
    ws: &mut WsStream,
    cmd: &str,
    workspace_id: &oap_domain::WorkspaceId,
    initial_prompt: Option<&str>,
) -> ThreadCreateResult {
    serde_json::from_value(
        rpc_call(
            ws,
            cmd,
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new(cmd).unwrap(),
                workspace_id: workspace_id.clone(),
                title: Some("Phase 2 test thread".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: initial_prompt.map(str::to_owned),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap()
}

fn claude_rollout_with_secret() -> String {
    let l1 = serde_json::json!({
        "type": "summary",
        "summary": "Fix oauth callback"
    });
    let l2 = serde_json::json!({
        "type": "user",
        "sessionId": "claude-sess-42",
        "message": {
            "role": "user",
            "content": format!("Investigate quuximport token {FAKE_GH_SECRET}")
        }
    });
    let l3 = serde_json::json!({
        "type": "assistant",
        "message": {
            "role": "assistant",
            "model": "claude-sonnet-4",
            "content": [
                {
                    "type": "tool_use",
                    "name": "Write",
                    "input": { "file_path": "src/auth.rs" }
                },
                {
                    "type": "text",
                    "text": "Updated OAuth callback validation."
                }
            ]
        }
    });
    format!("{l1}\n{l2}\n{l3}\n")
}

#[tokio::test]
async fn session_find_and_read_scrub_secrets_and_block_canaries() {
    let repo = init_temp_repo();
    let server = start_test_server(None).await;
    let state = server.state();
    let mut ws = connect_ws(server.local_addr()).await;

    let proj = register_project(&mut ws, "cmd_p2_sr_proj", repo.path()).await;
    let thr = create_thread(
        &mut ws,
        "cmd_p2_sr_thr",
        &proj.default_workspace.id,
        Some(&format!("Track quuxneedle with secret {FAKE_GH_SECRET}")),
    )
    .await;
    wait_for_checkpoint(&mut ws, thr.turn_id.as_ref().unwrap()).await;

    // thread.find returns scrubbed snippet and title.
    let found: ThreadFindResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "sf1",
            RpcMethod::ThreadFind,
            serde_json::to_value(ThreadFindParams {
                query: "quuxneedle".to_owned(),
                project: Some(proj.project.id.as_str().to_owned()),
                ..ThreadFindParams::default()
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(found.hits.len(), 1);
    assert_eq!(found.hits[0].thread_id, thr.thread.id);
    assert!(!found.hits[0].snippet.contains(FAKE_GH_SECRET));
    assert!(found.hits[0].snippet.contains("[REDACTED]"));

    // thread.read returns scrubbed turns and records.
    let read: ThreadReadResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "sr1",
            RpcMethod::ThreadRead,
            serde_json::to_value(ThreadReadParams {
                thread_id: thr.thread.id.clone(),
                branch_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let read_json = serde_json::to_string(&read).unwrap();
    assert!(!read_json.contains(FAKE_GH_SECRET));
    assert!(read_json.contains("[REDACTED]"));
    assert_eq!(read.turns.len(), 1);
    assert!(
        read.records
            .iter()
            .any(|r| matches!(r.event, DomainEvent::TurnStarted { .. }))
    );

    // Missing session returns NotFound.
    let (missing_code, _) = rpc_call(
        &mut ws,
        "sr_missing",
        RpcMethod::ThreadRead,
        serde_json::json!({ "thread_id": "thr_does_not_exist" }),
    )
    .await
    .unwrap_err();
    assert_eq!(missing_code, RpcErrorCode::NotFound);

    // Injecting an active canary blocks both thread.find and thread.read fail-closed.
    state.set_thread_canary(thr.thread.id.clone(), FAKE_CANARY.to_owned());
    state
        .append_and_broadcast_event(DomainEvent::TurnMessage {
            thread_id: thr.thread.id.clone(),
            turn_id: thr.turn_id.unwrap(),
            item_id: "canary_msg".to_owned(),
            role: MessageRole::Assistant,
            content: format!("leaked canaryneedle {FAKE_CANARY}"),
            created_at_ms: 1_700_000_000_000,
        })
        .unwrap();

    let (find_block, _) = rpc_call(
        &mut ws,
        "sf_canary",
        RpcMethod::ThreadFind,
        serde_json::json!({ "query": "canaryneedle" }),
    )
    .await
    .unwrap_err();
    assert_eq!(find_block, RpcErrorCode::Forbidden);

    let (read_block, _) = rpc_call(
        &mut ws,
        "sr_canary",
        RpcMethod::ThreadRead,
        serde_json::json!({ "thread_id": thr.thread.id }),
    )
    .await
    .unwrap_err();
    assert_eq!(read_block, RpcErrorCode::Forbidden);

    server.shutdown().await;
}

#[tokio::test]
async fn guidance_inspect_discovers_git_root_skills_and_mcp_policy() {
    let repo = init_temp_repo();
    let subdir = repo.path().join("pkg").join("nested");
    let skill_dir = repo.path().join(".oap").join("skills").join("demo");
    fs::create_dir_all(&subdir).unwrap();
    fs::create_dir_all(&skill_dir).unwrap();
    fs::write(repo.path().join("AGENTS.md"), "# Root guidance\n").unwrap();
    fs::write(subdir.join("AGENTS.md"), "# Subdir guidance\n").unwrap();
    fs::write(
        skill_dir.join("SKILL.md"),
        "---\nname: demo\ndescription: Demo skill\n---\nBody\n",
    )
    .unwrap();
    fs::write(repo.path().join(".mcp.json"), r#"{"mcpServers":{}}"#).unwrap();

    let non_git = TempDir::new().unwrap();
    let server = start_test_server(None).await;
    let mut ws = connect_ws(server.local_addr()).await;

    // Missing both workspace_id and path -> InvalidParams.
    let (code, _) = rpc_call(
        &mut ws,
        "gi_empty",
        RpcMethod::GuidanceInspect,
        serde_json::json!({}),
    )
    .await
    .unwrap_err();
    assert_eq!(code, RpcErrorCode::InvalidParams);

    // Unregistered non-git directory -> InvalidParams.
    let (code, _) = rpc_call(
        &mut ws,
        "gi_nongit",
        RpcMethod::GuidanceInspect,
        serde_json::to_value(GuidanceInspectParams {
            workspace_id: None,
            path: Some(non_git.path().to_string_lossy().into_owned()),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(code, RpcErrorCode::InvalidParams);

    // Unregistered subdir discovers enclosing git repo root and fail-closed `.mcp.json` policy.
    let res: GuidanceInspectResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "gi_sub",
            RpcMethod::GuidanceInspect,
            serde_json::to_value(GuidanceInspectParams {
                workspace_id: None,
                path: Some(subdir.to_string_lossy().into_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let canon_root = repo.path().canonicalize().unwrap();
    assert_eq!(Path::new(&res.repo_root), canon_root);
    assert_eq!(Path::new(&res.target_path), subdir.canonicalize().unwrap());
    assert_eq!(res.inspection["mcp_policy"]["detected"], true);
    assert_eq!(
        res.inspection["mcp_policy"]["policy"],
        "fail_closed_ignored"
    );
    let entries = res.inspection["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| {
        e["source"]
            .as_str()
            .is_some_and(|s| s.contains("AGENTS.md"))
    }));
    assert!(entries.iter().any(|e| e["trigger"] == "skill"));

    // Registered workspace works and blocks escaping relative path.
    let proj = register_project(&mut ws, "cmd_p2_gi_proj", repo.path()).await;
    let ws_res: GuidanceInspectResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "gi_ws",
            RpcMethod::GuidanceInspect,
            serde_json::to_value(GuidanceInspectParams {
                workspace_id: Some(proj.default_workspace.id.clone()),
                path: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(Path::new(&ws_res.repo_root), canon_root);

    let (esc_code, _) = rpc_call(
        &mut ws,
        "gi_esc",
        RpcMethod::GuidanceInspect,
        serde_json::to_value(GuidanceInspectParams {
            workspace_id: Some(proj.default_workspace.id),
            path: Some("../../etc".to_owned()),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(esc_code, RpcErrorCode::Forbidden);

    server.shutdown().await;
}

#[tokio::test]
async fn git_restack_idempotency_conflict_canary_and_revert_guard() {
    let repo = init_temp_repo();
    let base_sha = git(repo.path(), &["rev-parse", "HEAD"]);
    fs::write(repo.path().join("a.txt"), "alpha\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "add alpha"]);
    let c1 = git(repo.path(), &["rev-parse", "HEAD"]);
    fs::write(repo.path().join("b.txt"), "beta\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "add beta"]);
    let c2 = git(repo.path(), &["rev-parse", "HEAD"]);
    let original_tree = git(repo.path(), &["rev-parse", "HEAD^{tree}"]);

    let server = start_test_server(None).await;
    let state = server.state();
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_p2_gr_proj", repo.path()).await;

    let params = serde_json::to_value(GitRestackParams {
        command_id: CommandId::new("cmd_p2_gr_1").unwrap(),
        workspace_id: proj.default_workspace.id.clone(),
        thread_id: None,
        base_ref: base_sha.clone(),
        expected_head: Some(c2.clone()),
        expected_branch: None,
        groups: vec![GitRestackGroupParam {
            message: "combined alpha and beta".to_owned(),
            commits: vec![c1.clone(), c2.clone()],
            preserve_original_message: None,
        }],
    })
    .unwrap();

    let first: GitRestackResult = serde_json::from_value(
        rpc_call(&mut ws, "gr1", RpcMethod::GitRestack, params.clone())
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(first.tree_sha, original_tree);
    assert_eq!(first.original_head, c2);
    assert_eq!(first.new_commits.len(), 1);
    assert_eq!(git(repo.path(), &["rev-parse", "HEAD"]), first.new_head);

    // Exact replay returns stored receipt idempotently.
    let replay: GitRestackResult = serde_json::from_value(
        rpc_call(&mut ws, "gr1_re", RpcMethod::GitRestack, params)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(replay, first);

    // Same command_id with conflicting payload -> Conflict.
    let (conflict_code, _) = rpc_call(
        &mut ws,
        "gr1_bad",
        RpcMethod::GitRestack,
        serde_json::to_value(GitRestackParams {
            command_id: CommandId::new("cmd_p2_gr_1").unwrap(),
            workspace_id: proj.default_workspace.id.clone(),
            thread_id: None,
            base_ref: base_sha.clone(),
            expected_head: Some(first.new_head.clone()),
            expected_branch: None,
            groups: vec![GitRestackGroupParam {
                message: "conflicting message".to_owned(),
                commits: vec![first.new_head.clone()],
                preserve_original_message: None,
            }],
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(conflict_code, RpcErrorCode::Conflict);

    // Canary in restack message is rejected fail-closed with Forbidden.
    let thr = create_thread(
        &mut ws,
        "cmd_p2_gr_thr",
        &proj.default_workspace.id,
        Some("turn 1"),
    )
    .await;
    let turn1 = thr.turn_id.unwrap();
    wait_for_checkpoint(&mut ws, &turn1).await;
    state.set_thread_canary(thr.thread.id.clone(), FAKE_CANARY.to_owned());

    let (canary_code, _) = rpc_call(
        &mut ws,
        "gr_canary",
        RpcMethod::GitRestack,
        serde_json::to_value(GitRestackParams {
            command_id: CommandId::new("cmd_p2_gr_can").unwrap(),
            workspace_id: proj.default_workspace.id.clone(),
            thread_id: Some(thr.thread.id.clone()),
            base_ref: base_sha.clone(),
            expected_head: Some(first.new_head.clone()),
            expected_branch: None,
            groups: vec![GitRestackGroupParam {
                message: format!("leak {FAKE_CANARY}"),
                commits: vec![first.new_head.clone()],
                preserve_original_message: None,
            }],
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(canary_code, RpcErrorCode::Forbidden);

    // Prepare a second checkpoint so thread.revert can park in its unlocked restore phase.
    fs::write(repo.path().join("README.md"), "# modified in turn 2\n").unwrap();
    let sent2: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "gr_s2",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_p2_gr_s2").unwrap(),
                thread_id: thr.thread.id.clone(),
                prompt: "turn 2".to_owned(),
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
    wait_for_checkpoint(&mut ws, sent2.turn_id.as_ref().unwrap()).await;

    let barrier = Arc::new(Barrier::new(2));
    state.set_revert_apply_barrier(Arc::clone(&barrier));
    let revert_state = Arc::clone(&state);
    let revert_thr = thr.thread.id.clone();
    let revert_task = tokio::spawn(async move {
        oap_server::rpc::dispatch_rpc(
            &revert_state,
            99,
            RpcMethod::ThreadRevert,
            serde_json::to_value(ThreadRevertParams {
                command_id: CommandId::new("cmd_p2_gr_rev").unwrap(),
                thread_id: revert_thr,
                target_turn_id: turn1,
                restore_files: true,
            })
            .unwrap(),
        )
        .await
    });

    let enter = Arc::clone(&barrier);
    tokio::task::spawn_blocking(move || {
        enter.wait();
    })
    .await
    .unwrap();

    // Concurrent git.restack on the reverting workspace fails immediately with Conflict.
    let (rev_code, rev_msg) = rpc_call(
        &mut ws,
        "gr_blocked",
        RpcMethod::GitRestack,
        serde_json::to_value(GitRestackParams {
            command_id: CommandId::new("cmd_p2_gr_revblock").unwrap(),
            workspace_id: proj.default_workspace.id,
            thread_id: None,
            base_ref: base_sha,
            expected_head: None,
            expected_branch: None,
            groups: vec![GitRestackGroupParam {
                message: "should block".to_owned(),
                commits: vec![first.new_head],
                preserve_original_message: None,
            }],
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(rev_code, RpcErrorCode::Conflict);
    assert!(rev_msg.contains("revert"), "unexpected message: {rev_msg}");

    let exit = Arc::clone(&barrier);
    tokio::task::spawn_blocking(move || {
        exit.wait();
    })
    .await
    .unwrap();
    revert_task.await.unwrap().unwrap();

    server.shutdown().await;
}

#[tokio::test]
async fn session_import_and_handoff_draft_over_ws() {
    let repo = init_temp_repo();
    let server = start_test_server(None).await;
    let state = server.state();
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_p2_si_proj", repo.path()).await;
    let rollout = claude_rollout_with_secret();

    // Auto-detect Claude rollout, scrub secrets, and index touched files.
    let imp_params = serde_json::to_value(ThreadImportParams {
        command_id: CommandId::new("cmd_p2_si_1").unwrap(),
        workspace_id: proj.default_workspace.id.clone(),
        format: None,
        raw_jsonl: rollout.clone(),
        title: None,
    })
    .unwrap();
    let imported: ThreadImportResult = serde_json::from_value(
        rpc_call(&mut ws, "si1", RpcMethod::ThreadImport, imp_params.clone())
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(imported.source_format, ForeignSessionFormatWire::Claude);
    assert!(!imported.already_imported);
    assert_eq!(imported.imported_message_count, 2);
    assert_eq!(imported.touched_files, vec!["src/auth.rs".to_owned()]);
    assert!(!imported.thread.title.contains(FAKE_GH_SECRET));

    // Exact CommandId replay returns stored result.
    let replay: ThreadImportResult = serde_json::from_value(
        rpc_call(&mut ws, "si1_re", RpcMethod::ThreadImport, imp_params)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(replay, imported);

    // Same CommandId with different payload -> Conflict.
    let (conflict_code, _) = rpc_call(
        &mut ws,
        "si1_bad",
        RpcMethod::ThreadImport,
        serde_json::to_value(ThreadImportParams {
            command_id: CommandId::new("cmd_p2_si_1").unwrap(),
            workspace_id: proj.default_workspace.id.clone(),
            format: Some(ForeignSessionFormatWire::Claude),
            raw_jsonl: rollout.clone(),
            title: Some("different title".to_owned()),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(conflict_code, RpcErrorCode::Conflict);

    // New CommandId with identical rollout deduplicates onto the existing thread.
    let dedup: ThreadImportResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "si_dedup",
            RpcMethod::ThreadImport,
            serde_json::to_value(ThreadImportParams {
                command_id: CommandId::new("cmd_p2_si_2").unwrap(),
                workspace_id: proj.default_workspace.id.clone(),
                format: None,
                raw_jsonl: rollout,
                title: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(dedup.already_imported);
    assert_eq!(dedup.thread.id, imported.thread.id);

    // Oversized payload (> MAX_SESSION_IMPORT_BYTES) is rejected over real WS.
    let oversized = "x".repeat(MAX_SESSION_IMPORT_BYTES + 1);
    let (size_code, _) = rpc_call(
        &mut ws,
        "si_big",
        RpcMethod::ThreadImport,
        serde_json::to_value(ThreadImportParams {
            command_id: CommandId::new("cmd_p2_si_big").unwrap(),
            workspace_id: proj.default_workspace.id.clone(),
            format: Some(ForeignSessionFormatWire::Claude),
            raw_jsonl: oversized,
            title: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(size_code, RpcErrorCode::InvalidParams);

    // Canary in imported rollout fails closed with Forbidden.
    let (can_code, _) = rpc_call(
        &mut ws,
        "si_can",
        RpcMethod::ThreadImport,
        serde_json::to_value(ThreadImportParams {
            command_id: CommandId::new("cmd_p2_si_can").unwrap(),
            workspace_id: proj.default_workspace.id,
            format: Some(ForeignSessionFormatWire::Claude),
            raw_jsonl: format!(
                "{}\n",
                serde_json::json!({ "type": "user", "message": { "role": "user", "content": FAKE_CANARY } })
            ),
            title: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(can_code, RpcErrorCode::Forbidden);

    // Imported thread is searchable via both keyword and touched file filter.
    let found: ThreadFindResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "si_find",
            RpcMethod::ThreadFind,
            serde_json::to_value(ThreadFindParams {
                query: "quuximport".to_owned(),
                file: Some("src/auth.rs".to_owned()),
                ..ThreadFindParams::default()
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(found.hits.len(), 1);
    assert_eq!(found.hits[0].thread_id, imported.thread.id);
    assert!(!found.hits[0].snippet.contains(FAKE_GH_SECRET));

    // Append a non-destructive context edit replacing `imp_msg_1` before drafting handoff.
    state
        .append_and_broadcast_event(DomainEvent::ContextEditAppended {
            thread_id: imported.thread.id.clone(),
            edit_id: "edit_rep_1".to_owned(),
            target_item_id: "imp_msg_1".to_owned(),
            op: ContextEditOp::Replace,
            replacement_text: Some("Replaced summary for handoff.".to_owned()),
            created_at_ms: 1_700_000_000_123,
        })
        .unwrap();

    // thread.handoff_draft preserves goal verbatim, applies context edit, and scrubs secrets.
    let draft: ThreadHandoffDraftResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "hd1",
            RpcMethod::ThreadHandoffDraft,
            serde_json::to_value(ThreadHandoffDraftParams {
                thread_id: imported.thread.id.clone(),
                goal: "Finish OAuth verification tests".to_owned(),
                target_harness: HarnessKind::Codex,
                target_model: Some("gpt-5".to_owned()),
                relevant_files: Some(vec!["src/auth.rs".to_owned()]),
                branch_id: None,
                max_tokens: Some(4_000),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(draft.prompt.contains("Finish OAuth verification tests"));
    assert!(draft.prompt.contains("Replaced summary for handoff."));
    assert!(!draft.prompt.contains("Updated OAuth callback validation."));
    assert!(!draft.prompt.contains(FAKE_GH_SECRET));
    assert!(draft.prompt.contains("[REDACTED]"));
    assert_eq!(draft.relevant_files, vec!["src/auth.rs".to_owned()]);
    assert_eq!(draft.target_trust_mode, imported.thread.trust_mode);

    // Path traversal in relevant_files is rejected.
    let (bad_path_code, _) = rpc_call(
        &mut ws,
        "hd_badpath",
        RpcMethod::ThreadHandoffDraft,
        serde_json::to_value(ThreadHandoffDraftParams {
            thread_id: imported.thread.id.clone(),
            goal: "Test".to_owned(),
            target_harness: HarnessKind::Codex,
            target_model: None,
            relevant_files: Some(vec!["../outside.rs".to_owned()]),
            branch_id: None,
            max_tokens: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_path_code, RpcErrorCode::InvalidParams);

    // Canary in handoff goal is blocked fail-closed.
    let (hd_can_code, _) = rpc_call(
        &mut ws,
        "hd_can",
        RpcMethod::ThreadHandoffDraft,
        serde_json::to_value(ThreadHandoffDraftParams {
            thread_id: imported.thread.id,
            goal: format!("Leak {FAKE_CANARY}"),
            target_harness: HarnessKind::Codex,
            target_model: None,
            relevant_files: None,
            branch_id: None,
            max_tokens: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(hd_can_code, RpcErrorCode::Forbidden);

    server.shutdown().await;
}

#[tokio::test]
async fn opus_b1_session_find_and_import_title_redact_full_text_before_windowing() {
    let repo = init_temp_repo();
    let server = start_test_server(None).await;
    let state = server.state();
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_b1_proj", repo.path()).await;

    let fake_rsa = "-----BEGIN RSA PRIVATE KEY-----\nFAKE10abc/def+ghi/jkl+mno0123456789abcdefghijklmnopqrstuvwxyz\n-----END RSA PRIVATE KEY-----\nfor staging deploy";
    let fake_bearer = "Authorization: Bearer FAKEabcdef0123456789abcdef01234567890123";
    let fake_ghp = "ghp_FAKE0123456789abcdefghijklmnopqrstuvwxyz";

    let t_rsa = create_thread(
        &mut ws,
        "cmd_b1_rsa",
        &proj.default_workspace.id,
        Some(fake_rsa),
    )
    .await;
    wait_for_checkpoint(&mut ws, t_rsa.turn_id.as_ref().unwrap()).await;

    let rsa_hits: ThreadFindResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "b1_rsa",
            RpcMethod::ThreadFind,
            serde_json::json!({ "query": "staging" }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(rsa_hits.hits.len(), 1);
    assert!(!rsa_hits.hits[0].snippet.contains("FAKE10abc"));
    assert!(!rsa_hits.hits[0].snippet.contains("END RSA PRIVATE KEY"));
    assert!(rsa_hits.hits[0].snippet.contains("[staging]"));

    let t_bearer = create_thread(
        &mut ws,
        "cmd_b1_bearer",
        &proj.default_workspace.id,
        Some(fake_bearer),
    )
    .await;
    wait_for_checkpoint(&mut ws, t_bearer.turn_id.as_ref().unwrap()).await;

    let bearer_hits: ThreadFindResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "b1_bearer",
            RpcMethod::ThreadFind,
            serde_json::json!({ "query": "bearer" }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(bearer_hits.hits.len(), 1);
    assert!(!bearer_hits.hits[0].snippet.contains("FAKEabcdef"));

    let t_ghp = create_thread(
        &mut ws,
        "cmd_b1_ghp",
        &proj.default_workspace.id,
        Some(fake_ghp),
    )
    .await;
    wait_for_checkpoint(&mut ws, t_ghp.turn_id.as_ref().unwrap()).await;

    let ghp_hits: ThreadFindResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "b1_ghp",
            RpcMethod::ThreadFind,
            serde_json::json!({ "query": "ghp" }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(ghp_hits.hits.len(), 1);
    assert!(!ghp_hits.hits[0].snippet.contains("FAKE0123456789"));

    // Querying "oap" against a canary-containing prompt must still trigger Forbidden (not "[oap]_canary_...").
    let t_can = create_thread(
        &mut ws,
        "cmd_b1_can",
        &proj.default_workspace.id,
        Some("clean canary setup"),
    )
    .await;
    let can_turn_id = t_can.turn_id.unwrap();
    wait_for_checkpoint(&mut ws, &can_turn_id).await;
    state.set_thread_canary(t_can.thread.id.clone(), FAKE_CANARY.to_owned());
    state
        .append_and_broadcast_event(DomainEvent::TurnMessage {
            thread_id: t_can.thread.id.clone(),
            turn_id: can_turn_id,
            item_id: "b1_canary_msg".to_owned(),
            role: MessageRole::Assistant,
            content: format!("token is {FAKE_CANARY}"),
            created_at_ms: 1_700_000_000_000,
        })
        .unwrap();

    let (can_code, _) = rpc_call(
        &mut ws,
        "b1_can",
        RpcMethod::ThreadFind,
        serde_json::json!({ "query": "oap" }),
    )
    .await
    .unwrap_err();
    assert_eq!(can_code, RpcErrorCode::Forbidden);

    // Imported title spanning the 80-char boundary must redact before truncation.
    let prefix = "p".repeat(68);
    let long_rollout = format!(
        "{}\n",
        serde_json::json!({
            "type": "user",
            "message": { "role": "user", "content": format!("{prefix} {fake_ghp}") }
        })
    );
    let imported: ThreadImportResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "b1_imp",
            RpcMethod::ThreadImport,
            serde_json::to_value(ThreadImportParams {
                command_id: CommandId::new("cmd_b1_imp").unwrap(),
                workspace_id: proj.default_workspace.id,
                format: Some(ForeignSessionFormatWire::Claude),
                raw_jsonl: long_rollout,
                title: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(!imported.thread.title.contains("ghp_FAKE"));
    assert!(!imported.thread.title.contains("FAKE0123"));
    assert!(imported.thread.title.contains("[REDACTED]"));

    server.shutdown().await;
}

#[tokio::test]
async fn c1_restack_recovery_completes_moved_head_resumes_original_and_rejects_drift() {
    let repo = init_temp_repo();
    let base_sha = git(repo.path(), &["rev-parse", "HEAD"]);
    fs::write(repo.path().join("a.txt"), "alpha\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "c1"]);
    let c1 = git(repo.path(), &["rev-parse", "HEAD"]);
    fs::write(repo.path().join("b.txt"), "beta\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "c2"]);
    let c2 = git(repo.path(), &["rev-parse", "HEAD"]);

    let db_dir = TempDir::new().unwrap();
    let db_path = db_dir.path().join("oap.db");

    // 1. Register workspace via initial server, then shut down to inject crash states.
    let server = start_test_server(Some(db_path.clone())).await;
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_c1_proj", repo.path()).await;
    server.shutdown().await;

    let opts = RestackOptions {
        base_ref: base_sha.clone(),
        expected_head: Some(c2.clone()),
        expected_branch: None,
        groups: vec![RestackGroup {
            message: "combined c1+c2".to_owned(),
            commits: vec![c1.clone(), c2.clone()],
            preserve_original_message: false,
        }],
    };
    let prepared = prepare_restack_plan(repo.path(), &opts).unwrap();
    let moved_cmd = CommandId::new("cmd_c1_moved").unwrap();
    let orig_cmd = CommandId::new("cmd_c1_orig").unwrap();
    let drift_cmd = CommandId::new("cmd_c1_drift").unwrap();

    let params_moved = serde_json::to_value(GitRestackParams {
        command_id: moved_cmd.clone(),
        workspace_id: proj.default_workspace.id.clone(),
        thread_id: None,
        base_ref: base_sha.clone(),
        expected_head: Some(c2.clone()),
        expected_branch: None,
        groups: vec![GitRestackGroupParam {
            message: "combined c1+c2".to_owned(),
            commits: vec![c1.clone(), c2.clone()],
            preserve_original_message: None,
        }],
    })
    .unwrap();
    let params_orig = serde_json::to_value(GitRestackParams {
        command_id: orig_cmd.clone(),
        workspace_id: proj.default_workspace.id.clone(),
        thread_id: None,
        base_ref: base_sha.clone(),
        expected_head: Some(c2.clone()),
        expected_branch: None,
        groups: vec![GitRestackGroupParam {
            message: "combined c1+c2".to_owned(),
            commits: vec![c1.clone(), c2.clone()],
            preserve_original_message: None,
        }],
    })
    .unwrap();
    let params_drift = serde_json::to_value(GitRestackParams {
        command_id: drift_cmd.clone(),
        workspace_id: proj.default_workspace.id.clone(),
        thread_id: None,
        base_ref: base_sha.clone(),
        expected_head: None,
        expected_branch: None,
        groups: vec![GitRestackGroupParam {
            message: "drift".to_owned(),
            commits: vec![c1.clone(), c2.clone()],
            preserve_original_message: None,
        }],
    })
    .unwrap();

    let pending_json = serde_json::json!({
        "workspace_id": proj.default_workspace.id,
        "base_sha": prepared.base_sha,
        "original_head": prepared.original_head,
        "new_head": prepared.new_head,
        "tree_sha": prepared.tree_sha,
        "new_commits": prepared.new_commits,
        "expected_branch": prepared.before_branch,
    })
    .to_string();

    // Case A: HEAD already moved to new_head before crash -> startup marks completed!
    apply_prepared_restack(&prepared).unwrap();
    {
        let mut store = SqliteEventStore::open_exclusive(&db_path).unwrap();
        let h_moved = hash_rpc_payload(RpcMethod::GitRestack.as_str(), &params_moved);
        store
            .reserve_command(&moved_cmd, RpcMethod::GitRestack.as_str(), &h_moved, 100)
            .unwrap();
        store
            .update_reservation_intermediate(&moved_cmd, &pending_json, 101)
            .unwrap();
        let h_drift = hash_rpc_payload(RpcMethod::GitRestack.as_str(), &params_drift);
        store
            .reserve_command(&drift_cmd, RpcMethod::GitRestack.as_str(), &h_drift, 102)
            .unwrap();
        let drift_json = serde_json::json!({
            "workspace_id": proj.default_workspace.id,
            "base_sha": base_sha,
            "original_head": "1111111111111111111111111111111111111111",
            "new_head": "2222222222222222222222222222222222222222",
            "tree_sha": prepared.tree_sha,
            "new_commits": ["2222222222222222222222222222222222222222"],
            "expected_branch": prepared.before_branch,
        })
        .to_string();
        store
            .update_reservation_intermediate(&drift_cmd, &drift_json, 103)
            .unwrap();
    }

    let server_a = start_test_server(Some(db_path.clone())).await;
    assert!(
        server_a
            .startup_reconciliation()
            .failed_abandoned_commands
            .iter()
            .any(|r| r.command_id == drift_cmd && r.status == CommandReceiptStatus::Failed)
    );
    let mut ws_a = connect_ws(server_a.local_addr()).await;
    let recovered: GitRestackResult = serde_json::from_value(
        rpc_call(&mut ws_a, "c1_a", RpcMethod::GitRestack, params_moved)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(recovered.new_head, prepared.new_head);
    let (drift_code, _) = rpc_call(&mut ws_a, "c1_d", RpcMethod::GitRestack, params_drift)
        .await
        .unwrap_err();
    assert_eq!(drift_code, RpcErrorCode::Conflict);
    server_a.shutdown().await;

    // Case B: HEAD still at original_head -> preserved on startup, resumed by caller retry!
    git(repo.path(), &["reset", "--hard", &c2]);
    {
        let mut store = SqliteEventStore::open_exclusive(&db_path).unwrap();
        let h_orig = hash_rpc_payload(RpcMethod::GitRestack.as_str(), &params_orig);
        store
            .reserve_command(&orig_cmd, RpcMethod::GitRestack.as_str(), &h_orig, 200)
            .unwrap();
        store
            .update_reservation_intermediate(&orig_cmd, &pending_json, 201)
            .unwrap();
    }
    let server_b = start_test_server(Some(db_path)).await;
    assert!(
        server_b
            .startup_reconciliation()
            .recoverable_in_flight_commands
            .iter()
            .any(|r| r.command_id == orig_cmd)
    );
    let mut ws_b = connect_ws(server_b.local_addr()).await;
    let resumed: GitRestackResult = serde_json::from_value(
        rpc_call(&mut ws_b, "c1_b", RpcMethod::GitRestack, params_orig)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(resumed.new_head, prepared.new_head);
    assert_eq!(git(repo.path(), &["rev-parse", "HEAD"]), prepared.new_head);
    server_b.shutdown().await;
}

#[tokio::test]
async fn c2_atomic_touched_files_and_c3_import_emits_thread_updated() {
    let repo = init_temp_repo();
    let server = start_test_server(None).await;
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_c23_proj", repo.path()).await;

    // C3: observe live WebSocket events for thread.import and verify final ThreadUpdated.
    send_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "c3_imp".to_owned(),
            method: RpcMethod::ThreadImport,
            params: serde_json::to_value(ThreadImportParams {
                command_id: CommandId::new("cmd_c3_imp").unwrap(),
                workspace_id: proj.default_workspace.id.clone(),
                format: Some(ForeignSessionFormatWire::Claude),
                raw_jsonl: claude_rollout_with_secret(),
                title: None,
            })
            .unwrap(),
        },
    )
    .await;
    let mut seen_events = Vec::new();
    let import_res: ThreadImportResult = loop {
        match recv_frame(&mut ws).await {
            ServerFrame::Event(env) => seen_events.push(env.event),
            ServerFrame::RpcResult { id, result } if id == "c3_imp" => {
                break serde_json::from_value(result).unwrap();
            }
            ServerFrame::RpcError { id, code, message } if id == "c3_imp" => {
                panic!("import failed unexpectedly: {code:?} {message}");
            }
            _ => {}
        }
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline
        && !seen_events
            .iter()
            .any(|ev| matches!(ev, DomainEvent::ThreadUpdated { .. }))
    {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await {
            seen_events.push(env.event);
        }
    }
    let thread_events: Vec<&DomainEvent> = seen_events
        .iter()
        .filter(|ev| match ev {
            DomainEvent::ThreadCreated { thread } | DomainEvent::ThreadUpdated { thread } => {
                thread.id == import_res.thread.id
            }
            DomainEvent::TurnStarted { thread_id, .. }
            | DomainEvent::TurnMessage { thread_id, .. }
            | DomainEvent::TurnCompleted { thread_id, .. } => *thread_id == import_res.thread.id,
            _ => false,
        })
        .collect();
    assert!(matches!(
        thread_events.first(),
        Some(DomainEvent::ThreadCreated { thread })
            if thread.turn_count == 0 && !thread.settled && thread.section == ThreadSection::Active
    ));
    assert!(matches!(
        thread_events.last(),
        Some(DomainEvent::ThreadUpdated { thread })
            if thread.id == import_res.thread.id
                && thread.turn_count == 1
                && thread.settled
                && thread.status == ThreadStatus::Ready
                && thread.section == ThreadSection::Settled
    ));

    // C2: verify touched-file failure rolls back receipt + thread atomically.
    let mut store = SqliteEventStore::open_in_memory().unwrap();
    let cmd_proj = CommandId::new("cmd_c2_p").unwrap();
    let snap = store.load_domain_snapshot().unwrap();
    let d_proj = oap_domain::Orchestrator::decide(
        &snap,
        oap_domain::DomainCommand::RegisterProject {
            command_id: cmd_proj,
            project_id: oap_domain::ProjectId::new("proj_c2").unwrap(),
            default_workspace_id: oap_domain::WorkspaceId::new("ws_c2").unwrap(),
            root_path: repo.path().to_string_lossy().into_owned(),
            name: None,
            default_trust_mode: None,
            default_harness: Some(HarnessKind::Mock),
            harness_id: None,
        },
        100,
    )
    .unwrap();
    store
        .commit_decision(CommitRequest {
            decision: d_proj,
            payload_sha256: "aa".repeat(32),
            response_json: "{}".to_owned(),
            now_ms: 100,
        })
        .unwrap();
    let ws_id = oap_domain::WorkspaceId::new("ws_c2").unwrap();
    let snap2 = store.load_domain_snapshot().unwrap();
    let workspace = snap2.workspaces.get(&ws_id).unwrap();
    let thr_id = oap_domain::ThreadId::new("thr_c2_fail").unwrap();
    let turn_id = TurnId::new("trn_c2_fail").unwrap();
    let mut thread = oap_domain::Thread {
        id: thr_id.clone(),
        project_id: workspace.project_id.clone(),
        workspace_id: workspace.id.clone(),
        parent_thread_id: None,
        group_id: None,
        title: "Atomic rollback".to_owned(),
        harness: HarnessKind::Claude,
        model: None,
        trust_mode: workspace.trust_mode,
        status: ThreadStatus::Ready,
        section: ThreadSection::Settled,
        interaction_mode: oap_domain::InteractionMode::Build,
        activity_verbosity: oap_domain::ActivityVerbosity::All,
        pinned: false,
        settled: true,
        archived: false,
        snoozed: false,
        snoozed_until_ms: None,
        woke: false,
        has_pending_approval: false,
        has_unseen_completion: false,
        has_unseen_failure: false,
        latest_turn_quiet: true,
        latest_turn_id: Some(turn_id.clone()),
        turn_count: 1,
        queue: Vec::new(),
        last_visited_at_ms: Some(100),
        last_completed_at_ms: Some(100),
        last_failure_at_ms: None,
        created_at_ms: 100,
        updated_at_ms: 100,
        harness_id: None,
        native_session_id: None,
    };
    thread.recompute_section(false);
    let decision = Decision {
        command_id: CommandId::new("cmd_c2_fail").unwrap(),
        method: RpcMethod::ThreadImport.as_str(),
        events: vec![
            DomainEvent::ThreadCreated {
                thread: thread.clone(),
            },
            DomainEvent::TurnStarted {
                thread_id: thr_id.clone(),
                turn_id: turn_id.clone(),
                prompt: "hi".to_owned(),
                delivery_mode: oap_domain::DeliveryMode::Queue,
                interaction_mode: oap_domain::InteractionMode::Build,
                harness: HarnessKind::Claude,
                model: None,
                started_at_ms: 100,
            },
        ],
        effects: Vec::new(),
        receipt: DecisionReceipt::ThreadCreated {
            thread,
            turn_id: Some(turn_id.clone()),
        },
        replayed: false,
    };
    let bad_paths = vec!["bad\0path".to_owned()];
    let err = store.commit_decision_with_touched_files(
        CommitRequest {
            decision,
            payload_sha256: "bb".repeat(32),
            response_json: "{}".to_owned(),
            now_ms: 100,
        },
        Some((&thr_id, &turn_id, bad_paths.as_slice())),
    );
    assert!(err.is_err());
    assert!(
        !store
            .load_domain_snapshot()
            .unwrap()
            .threads
            .contains_key(&thr_id),
        "thread must roll back when touched-file index insert fails"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn c4_and_c7_handoff_preserves_opening_prompt_and_enforces_goal_limit() {
    let repo = init_temp_repo();
    let server = start_test_server(None).await;
    let state = server.state();
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_c47_proj", repo.path()).await;
    let thr = create_thread(
        &mut ws,
        "cmd_c47_thr",
        &proj.default_workspace.id,
        Some("Implement OAuth"),
    )
    .await;
    let turn_id = thr.turn_id.unwrap();
    wait_for_checkpoint(&mut ws, &turn_id).await;

    state
        .append_and_broadcast_event(DomainEvent::TurnMessage {
            thread_id: thr.thread.id.clone(),
            turn_id,
            item_id: "steer_1".to_owned(),
            role: MessageRole::User,
            content: "Include tests".to_owned(),
            created_at_ms: 1_700_000_000_001,
        })
        .unwrap();

    let draft: ThreadHandoffDraftResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "c4_hd",
            RpcMethod::ThreadHandoffDraft,
            serde_json::to_value(ThreadHandoffDraftParams {
                thread_id: thr.thread.id.clone(),
                goal: "Wrap up PR".to_owned(),
                target_harness: HarnessKind::Codex,
                target_model: None,
                relevant_files: None,
                branch_id: None,
                max_tokens: Some(4_000),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(
        draft.prompt.contains("Implement OAuth"),
        "opening prompt dropped on steered turn: {}",
        draft.prompt
    );
    assert!(
        draft.prompt.contains("Include tests"),
        "steer message missing: {}",
        draft.prompt
    );

    let (oversized_code, _) = rpc_call(
        &mut ws,
        "c7_hd",
        RpcMethod::ThreadHandoffDraft,
        serde_json::to_value(ThreadHandoffDraftParams {
            thread_id: thr.thread.id,
            goal: "g".repeat(MAX_HANDOFF_DRAFT_BYTES + 1),
            target_harness: HarnessKind::Codex,
            target_model: None,
            relevant_files: None,
            branch_id: None,
            max_tokens: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(oversized_code, RpcErrorCode::InvalidParams);

    server.shutdown().await;
}

#[tokio::test]
async fn astra_r2_concurrent_restack_retry_checks_receipt_under_workspace_lock() {
    let repo = init_temp_repo();
    let base_sha = git(repo.path(), &["rev-parse", "HEAD"]);
    fs::write(repo.path().join("x.txt"), "x\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "c1"]);
    let c1 = git(repo.path(), &["rev-parse", "HEAD"]);
    fs::write(repo.path().join("y.txt"), "y\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "c2"]);
    let c2 = git(repo.path(), &["rev-parse", "HEAD"]);

    let server = start_test_server(None).await;
    let state = server.state();
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_r2c1_proj", repo.path()).await;

    let opts = RestackOptions {
        base_ref: base_sha.clone(),
        expected_head: Some(c2.clone()),
        expected_branch: None,
        groups: vec![RestackGroup {
            message: "combined".to_owned(),
            commits: vec![c1.clone(), c2.clone()],
            preserve_original_message: false,
        }],
    };
    let prepared = prepare_restack_plan(repo.path(), &opts).unwrap();
    let race_cmd = CommandId::new("cmd_r2c1_race").unwrap();
    let params = serde_json::to_value(GitRestackParams {
        command_id: race_cmd.clone(),
        workspace_id: proj.default_workspace.id.clone(),
        thread_id: None,
        base_ref: base_sha.clone(),
        expected_head: Some(c2.clone()),
        expected_branch: None,
        groups: vec![GitRestackGroupParam {
            message: "combined".to_owned(),
            commits: vec![c1, c2.clone()],
            preserve_original_message: None,
        }],
    })
    .unwrap();
    let hash = hash_rpc_payload(RpcMethod::GitRestack.as_str(), &params);
    let pending_json = serde_json::json!({
        "workspace_id": proj.default_workspace.id,
        "base_sha": base_sha,
        "original_head": prepared.original_head,
        "new_head": prepared.new_head,
        "tree_sha": prepared.tree_sha,
        "new_commits": prepared.new_commits,
        "expected_branch": prepared.before_branch,
    })
    .to_string();
    {
        let mut store = state.store.lock().unwrap();
        store
            .reserve_command(&race_cmd, RpcMethod::GitRestack.as_str(), &hash, 100)
            .unwrap();
        store
            .update_reservation_intermediate(&race_cmd, &pending_json, 101)
            .unwrap();
    }

    // Hold `workspace_provision_mu` so the spawned retry reads `InFlight` before acquiring the
    // mutex, then transition the receipt to `Failed` while holding the mutex.
    let ws_guard = state.lock_workspace_provision_for_test().await;
    let state_retry = Arc::clone(&state);
    let params_retry = params.clone();
    let retry_task = tokio::spawn(async move {
        oap_server::rpc::dispatch_rpc(&state_retry, 7, RpcMethod::GitRestack, params_retry).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let mut store = state.store.lock().unwrap();
        store
            .fail_reservation(
                &race_cmd,
                r#"{"code":"conflict","message":"earlier attempt failed"}"#,
                102,
            )
            .unwrap();
    }
    drop(ws_guard);

    let err = retry_task.await.unwrap().unwrap_err();
    assert_eq!(err.code, RpcErrorCode::Conflict);
    assert!(err.message.contains("earlier attempt failed"));
    assert_eq!(
        git(repo.path(), &["rev-parse", "HEAD"]),
        c2,
        "retry must not move HEAD after receipt transitioned to Failed"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn astra_r2_fts5_snippet_matches_whole_tokens_and_unicode_folding() {
    let repo = init_temp_repo();
    let server = start_test_server(None).await;
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_r2fts_proj", repo.path()).await;

    let filler = (1..=24)
        .map(|i| format!("w{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let t_cat = create_thread(
        &mut ws,
        "cmd_r2fts_cat",
        &proj.default_workspace.id,
        Some(&format!("catalog {filler} cat")),
    )
    .await;
    wait_for_checkpoint(&mut ws, t_cat.turn_id.as_ref().unwrap()).await;

    let cat_hits: ThreadFindResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "r2_cat",
            RpcMethod::ThreadFind,
            serde_json::json!({ "query": "cat" }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(cat_hits.hits.len(), 1);
    assert!(
        cat_hits.hits[0].snippet.contains("[cat]"),
        "expected [cat] highlight, got: {}",
        cat_hits.hits[0].snippet
    );
    assert!(
        !cat_hits.hits[0].snippet.contains("[catalog]"),
        "must not highlight unrelated substring [catalog]: {}",
        cat_hits.hits[0].snippet
    );

    let t_cafe = create_thread(
        &mut ws,
        "cmd_r2fts_cafe",
        &proj.default_workspace.id,
        Some("visit café today"),
    )
    .await;
    wait_for_checkpoint(&mut ws, t_cafe.turn_id.as_ref().unwrap()).await;

    let cafe_hits: ThreadFindResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "r2_cafe",
            RpcMethod::ThreadFind,
            serde_json::json!({ "query": "cafe" }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(cafe_hits.hits.len(), 1);
    assert!(
        cafe_hits.hits[0].snippet.contains("[café]"),
        "expected unicode-folded [café] highlight, got: {}",
        cafe_hits.hits[0].snippet
    );

    server.shutdown().await;
}

#[tokio::test]
async fn session_attach_validates_idempotency_persistence_and_canaries() {
    let repo = init_temp_repo();
    let db_path = repo.path().join("attach_test.sqlite");
    let server = start_test_server(Some(db_path.clone())).await;
    let state = server.state();
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_att_proj", repo.path()).await;

    // Happy path: attach external Claude CLI session ID.
    let attach_params = serde_json::to_value(ThreadAttachParams {
        command_id: CommandId::new("cmd_att_1").unwrap(),
        workspace_id: proj.default_workspace.id.clone(),
        harness: HarnessKind::Claude,
        harness_id: None,
        native_session_id: "claude-sess-attach-99".to_owned(),
        model: Some("sonnet-4".to_owned()),
        title: Some(format!("Resume me {FAKE_GH_SECRET}")),
    })
    .unwrap();
    let attached: ThreadAttachResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "att1",
            RpcMethod::ThreadAttach,
            attach_params.clone(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(attached.thread.harness, HarnessKind::Claude);
    assert_eq!(
        attached.thread.native_session_id.as_deref(),
        Some("claude-sess-attach-99")
    );
    assert_eq!(attached.thread.model.as_deref(), Some("sonnet-4"));
    assert!(!attached.thread.title.contains(FAKE_GH_SECRET));
    assert!(attached.thread.title.contains("[REDACTED]"));

    // Idempotent replay returns identical result.
    let replay: ThreadAttachResult = serde_json::from_value(
        rpc_call(&mut ws, "att1_re", RpcMethod::ThreadAttach, attach_params)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(replay.thread.id, attached.thread.id);

    // Same command_id with different payload conflicts.
    let (conflict_code, _) = rpc_call(
        &mut ws,
        "att1_bad",
        RpcMethod::ThreadAttach,
        serde_json::to_value(ThreadAttachParams {
            command_id: CommandId::new("cmd_att_1").unwrap(),
            workspace_id: proj.default_workspace.id.clone(),
            harness: HarnessKind::Codex,
            harness_id: None,
            native_session_id: "other-sid".to_owned(),
            model: None,
            title: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(conflict_code, RpcErrorCode::Conflict);

    // Rejects leading dash, whitespace, and Mock/Native harnesses.
    for (req_id, harness, sid) in [
        ("att_dash", HarnessKind::Claude, "--evil-flag"),
        ("att_ws", HarnessKind::Codex, "bad session id"),
        ("att_mock", HarnessKind::Mock, "valid_sid"),
        ("att_native", HarnessKind::Native, "valid_sid"),
    ] {
        let (code, _) = rpc_call(
            &mut ws,
            req_id,
            RpcMethod::ThreadAttach,
            serde_json::to_value(ThreadAttachParams {
                command_id: CommandId::new(format!("cmd_{req_id}")).unwrap(),
                workspace_id: proj.default_workspace.id.clone(),
                harness,
                harness_id: None,
                native_session_id: sid.to_owned(),
                model: None,
                title: None,
            })
            .unwrap(),
        )
        .await
        .unwrap_err();
        assert_eq!(code, RpcErrorCode::InvalidParams, "case {req_id}");
    }

    // Rejects canary tokens fail-closed.
    state.set_thread_canary(attached.thread.id.clone(), FAKE_CANARY.to_owned());
    let (canary_code, _) = rpc_call(
        &mut ws,
        "att_canary",
        RpcMethod::ThreadAttach,
        serde_json::to_value(ThreadAttachParams {
            command_id: CommandId::new("cmd_att_can").unwrap(),
            workspace_id: proj.default_workspace.id.clone(),
            harness: HarnessKind::Claude,
            harness_id: None,
            native_session_id: format!("sid_{FAKE_CANARY}"),
            model: None,
            title: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(canary_code, RpcErrorCode::Forbidden);

    // Persists across server restart.
    drop(ws);
    drop(state);
    server.shutdown().await;
    let restarted = start_test_server(Some(db_path)).await;
    let mut ws2 = connect_ws(restarted.local_addr()).await;
    let list_val = rpc_call(
        &mut ws2,
        "tl_after",
        RpcMethod::ThreadList,
        serde_json::json!({}),
    )
    .await
    .unwrap();
    let list: oap_protocol::ThreadListResult = serde_json::from_value(list_val).unwrap();
    let persisted = list
        .threads
        .iter()
        .find(|t| t.id == attached.thread.id)
        .expect("attached thread must survive restart");
    assert_eq!(
        persisted.native_session_id.as_deref(),
        Some("claude-sess-attach-99")
    );
    restarted.shutdown().await;
}

#[tokio::test]
async fn git_list_commits_scrubs_secrets_blocks_canaries_and_reports_state() {
    let repo = init_temp_repo();
    let base_sha = git(repo.path(), &["rev-parse", "HEAD"]);
    fs::write(repo.path().join("a.txt"), "alpha\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(
        repo.path(),
        &["commit", "-m", &format!("add alpha {FAKE_GH_SECRET}")],
    );
    fs::write(repo.path().join("b.txt"), "beta\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "add beta"]);

    let server = start_test_server(None).await;
    let state = server.state();
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_glc_proj", repo.path()).await;

    let res: GitListCommitsResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "glc1",
            RpcMethod::GitListCommits,
            serde_json::to_value(GitListCommitsParams {
                workspace_id: proj.default_workspace.id.clone(),
                base_ref: Some(base_sha.clone()),
                limit: Some(50),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(res.linear);
    assert!(res.clean);
    assert_eq!(res.commits.len(), 2);
    assert!(!res.commits[0].subject.contains(FAKE_GH_SECRET));
    assert!(res.commits[0].subject.contains("[REDACTED]"));
    assert_eq!(res.commits[1].subject, "add beta");

    // Dirty worktree sets clean = false.
    fs::write(repo.path().join("dirty.tmp"), "untracked\n").unwrap();
    let dirty: GitListCommitsResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "glc_dirty",
            RpcMethod::GitListCommits,
            serde_json::to_value(GitListCommitsParams {
                workspace_id: proj.default_workspace.id.clone(),
                base_ref: Some(base_sha.clone()),
                limit: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(dirty.linear);
    assert!(!dirty.clean);
    fs::remove_file(repo.path().join("dirty.tmp")).unwrap();

    // Canary inside commit message blocks response fail-closed.
    let thr = create_thread(&mut ws, "cmd_glc_thr", &proj.default_workspace.id, None).await;
    state.set_thread_canary(thr.thread.id, FAKE_CANARY.to_owned());
    fs::write(repo.path().join("c.txt"), "gamma\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(
        repo.path(),
        &["commit", "-m", &format!("leak {FAKE_CANARY}")],
    );
    let (canary_code, _) = rpc_call(
        &mut ws,
        "glc_can",
        RpcMethod::GitListCommits,
        serde_json::to_value(GitListCommitsParams {
            workspace_id: proj.default_workspace.id.clone(),
            base_ref: Some(base_sha),
            limit: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(canary_code, RpcErrorCode::Forbidden);

    // Canary inside checked-out branch name blocks response even on empty range (base == HEAD).
    let head_sha = git(repo.path(), &["rev-parse", "HEAD"]);
    git(
        repo.path(),
        &["checkout", "-q", "-b", &format!("branch-{FAKE_CANARY}")],
    );
    let (branch_canary_code, _) = rpc_call(
        &mut ws,
        "glc_bcan",
        RpcMethod::GitListCommits,
        serde_json::to_value(GitListCommitsParams {
            workspace_id: proj.default_workspace.id,
            base_ref: Some(head_sha),
            limit: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(branch_canary_code, RpcErrorCode::Forbidden);

    server.shutdown().await;
}

#[tokio::test]
async fn session_attach_blocks_secrets_and_requires_acp_harness_id() {
    let repo = init_temp_repo();
    let server = start_test_server(None).await;
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_sa_sec_proj", repo.path()).await;

    // Secret-bearing native_session_id must be rejected before persistence.
    let (sec_code, _) = rpc_call(
        &mut ws,
        "sa_sec",
        RpcMethod::ThreadAttach,
        serde_json::to_value(ThreadAttachParams {
            command_id: CommandId::new("cmd_sa_sec").unwrap(),
            workspace_id: proj.default_workspace.id.clone(),
            harness: HarnessKind::Claude,
            harness_id: Some("claude".to_owned()),
            native_session_id: format!("sess-{FAKE_GH_SECRET}"),
            model: None,
            title: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(sec_code, RpcErrorCode::InvalidParams);

    // ACP attach without explicit harness_id must be rejected.
    let (acp_code, _) = rpc_call(
        &mut ws,
        "sa_acp",
        RpcMethod::ThreadAttach,
        serde_json::to_value(ThreadAttachParams {
            command_id: CommandId::new("cmd_sa_acp").unwrap(),
            workspace_id: proj.default_workspace.id,
            harness: HarnessKind::Acp,
            harness_id: None,
            native_session_id: "acp-sess-123".to_owned(),
            model: None,
            title: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(acp_code, RpcErrorCode::InvalidParams);

    let list: oap_protocol::ThreadListResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "sa_tl",
            RpcMethod::ThreadList,
            serde_json::json!({}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(list.threads, []);

    server.shutdown().await;
}

#[tokio::test]
async fn git_list_marks_redacted_message_and_restack_preserves_original_body() {
    let repo = init_temp_repo();
    let base_sha = git(repo.path(), &["rev-parse", "HEAD"]);
    let body_with_secret = format!(
        "chore: keep body\n\nSecret note: {FAKE_GH_SECRET}\n\nSigned-off-by: Dev <dev@example.com>"
    );
    fs::write(repo.path().join("s1.txt"), "s1\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", &body_with_secret]);
    fs::write(repo.path().join("s2.txt"), "s2\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "chore: second"]);

    let server = start_test_server(None).await;
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_r2_rs_proj", repo.path()).await;

    let listed: GitListCommitsResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "r2_glc",
            RpcMethod::GitListCommits,
            serde_json::to_value(GitListCommitsParams {
                workspace_id: proj.default_workspace.id.clone(),
                base_ref: Some(base_sha.clone()),
                limit: Some(100),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(listed.commits.len(), 2);
    assert!(listed.commits[0].message_redacted);
    assert!(listed.commits[0].message.contains("[REDACTED]"));
    assert!(!listed.commits[0].message.contains(FAKE_GH_SECRET));
    assert!(!listed.commits[1].message_redacted);

    // Restack keeping commit 0 untouched must preserve exact raw message bytes (no [REDACTED], no extra LF).
    let raw_cat_msg = |sha: &str| -> Vec<u8> {
        let out = std::process::Command::new("git")
            .current_dir(repo.path())
            .args(["cat-file", "commit", sha])
            .output()
            .unwrap()
            .stdout;
        let pos = out
            .windows(2)
            .position(|w| w == b"\n\n")
            .expect("commit header separator");
        out[pos + 2..].to_vec()
    };
    let orig_msg_bytes = raw_cat_msg(&listed.commits[0].sha);

    let restacked: GitRestackResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "r2_gr",
            RpcMethod::GitRestack,
            serde_json::to_value(GitRestackParams {
                command_id: CommandId::new("cmd_r2_preserve").unwrap(),
                workspace_id: proj.default_workspace.id.clone(),
                thread_id: None,
                base_ref: base_sha.clone(),
                expected_head: Some(listed.head_sha),
                expected_branch: Some("main".to_owned()),
                groups: vec![
                    GitRestackGroupParam {
                        message: String::new(),
                        commits: vec![listed.commits[0].sha.clone()],
                        preserve_original_message: Some(true),
                    },
                    GitRestackGroupParam {
                        message: "chore: renamed second".to_owned(),
                        commits: vec![listed.commits[1].sha.clone()],
                        preserve_original_message: None,
                    },
                ],
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let kept_bytes = raw_cat_msg(&restacked.new_commits[0]);
    assert_eq!(kept_bytes, orig_msg_bytes);
    assert!(!String::from_utf8_lossy(&kept_bytes).contains("[REDACTED]"));

    // Mismatched expected_branch on the same HEAD returns Conflict.
    git(repo.path(), &["checkout", "-q", "-b", "other-branch"]);
    let (branch_err, _) = rpc_call(
        &mut ws,
        "r3_branch_drift",
        RpcMethod::GitRestack,
        serde_json::to_value(GitRestackParams {
            command_id: CommandId::new("cmd_r3_branch_drift").unwrap(),
            workspace_id: proj.default_workspace.id,
            thread_id: None,
            base_ref: base_sha,
            expected_head: Some(restacked.new_head),
            expected_branch: Some("main".to_owned()),
            groups: vec![
                GitRestackGroupParam {
                    message: String::new(),
                    commits: vec![restacked.new_commits[0].clone()],
                    preserve_original_message: Some(true),
                },
                GitRestackGroupParam {
                    message: "should fail".to_owned(),
                    commits: vec![restacked.new_commits[1].clone()],
                    preserve_original_message: None,
                },
            ],
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(branch_err, RpcErrorCode::Conflict);

    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn legacy_acp_thread_recovers_without_load_session_while_attached_fails_closed() {
    let repo = init_temp_repo();
    let tmp_dir = TempDir::new().unwrap();
    let log_path = tmp_dir.path().join("acp_r4.log");
    let script_path = tmp_dir.path().join("acp_r4.sh");
    let script_body = format!(
        r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> "{}"
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":false}}}}}}' ;;
    *'"method":"session/new"'*) printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"fresh_acp_1"}}}}' ;;
    *'"method":"session/prompt"'*)
      req_id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '%s\n' '{{"jsonrpc":"2.0","method":"session/update","params":{{"update":{{"sessionUpdate":"agent_message_chunk","content":{{"type":"text","text":"recovered ok"}}}}}}}}'
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"stopReason":"end_turn"}}}}\n' "$req_id"
      ;;
  esac
done
"#,
        log_path.display()
    );
    let mut writer = std::process::Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(&script_path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        writer
            .stdin
            .as_mut()
            .unwrap()
            .write_all(script_body.as_bytes())
            .unwrap();
    }
    assert!(writer.wait().unwrap().success());

    let mut registry = oap_harness::HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register_named(
        "opencode",
        Arc::new(oap_harness::AcpHarness::with_binary(
            oap_harness::AcpAgentVariant::OpenCode,
            script_path.to_string_lossy(),
        )),
    );
    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        harness_registry: Some(registry),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let state = server.state();
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_acp_r4_proj", repo.path()).await;

    // 1. Legacy ordinary ACP thread with a pre-Round-3 persisted native_session_id MUST recover via session/new.
    let legacy: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "acp_leg_create",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_acp_leg_create").unwrap(),
                workspace_id: proj.default_workspace.id.clone(),
                harness: Some(HarnessKind::Acp),
                harness_id: Some("opencode".to_owned()),
                model: None,
                title: Some("legacy acp".to_owned()),
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    {
        let mut store = state.store.lock().unwrap();
        store
            .set_thread_native_session_id(&legacy.thread.id, "stale_pre_r3_id")
            .unwrap();
    }
    let _send_leg: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "acp_leg_send",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_acp_leg_send").unwrap(),
                thread_id: legacy.thread.id.clone(),
                prompt: "hello legacy".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                review_comment_ids: None,
                clear_model: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let log = fs::read_to_string(&log_path).unwrap_or_default();
            if log.contains("\"method\":\"session/new\"") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("legacy ordinary ACP thread should recover via session/new");

    // 2. Explicitly attached ACP thread MUST fail closed and retain its attached native_session_id.
    let attached: ThreadAttachResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "acp_att_create",
            RpcMethod::ThreadAttach,
            serde_json::to_value(ThreadAttachParams {
                command_id: CommandId::new("cmd_acp_att_create").unwrap(),
                workspace_id: proj.default_workspace.id,
                harness: HarnessKind::Acp,
                harness_id: Some("opencode".to_owned()),
                native_session_id: "attached_explicit_99".to_owned(),
                model: None,
                title: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let count_before = fs::read_to_string(&log_path)
        .unwrap_or_default()
        .matches("\"method\":\"session/new\"")
        .count();
    let _send_att: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "acp_att_send",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_acp_att_send").unwrap(),
                thread_id: attached.thread.id.clone(),
                prompt: "should fail closed".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                review_comment_ids: None,
                clear_model: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let tg: oap_protocol::ThreadGetResult = serde_json::from_value(
                rpc_call(
                    &mut ws,
                    "acp_att_tg",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(oap_protocol::ThreadGetParams {
                        thread_id: attached.thread.id.clone(),
                        after_seq: None,
                        before_seq: None,
                        tail: Some(true),
                        limit: Some(50),
                    })
                    .unwrap(),
                )
                .await
                .unwrap(),
            )
            .unwrap();
            if tg.events.iter().any(|e| {
                matches!(
                    &e.event,
                    DomainEvent::TurnCompleted {
                        status: oap_domain::TurnCompletionStatus::Failed,
                        ..
                    }
                )
            }) {
                assert_eq!(
                    tg.thread.native_session_id.as_deref(),
                    Some("attached_explicit_99")
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("attached ACP thread without loadSession must fail closed");
    let count_after = fs::read_to_string(&log_path)
        .unwrap_or_default()
        .matches("\"method\":\"session/new\"")
        .count();
    assert_eq!(count_after, count_before);

    drop(state);
    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn acp_load_session_not_found_recovers_ordinary_while_attached_fails_closed() {
    let repo = init_temp_repo();
    let tmp_dir = TempDir::new().unwrap();
    let log_path = tmp_dir.path().join("acp_r5_snf.log");
    let script_path = tmp_dir.path().join("acp_r5_snf.sh");
    let script_body = format!(
        r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> "{}"
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true}}}}}}' ;;
    *'"method":"session/load"'*)
      req_id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{{"jsonrpc":"2.0","id":%s,"error":{{"code":-32002,"message":"session not found"}}}}\n' "$req_id"
      ;;
    *'"method":"session/new"'*) printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"fresh_r5_1"}}}}' ;;
    *'"method":"session/prompt"'*)
      req_id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '%s\n' '{{"jsonrpc":"2.0","method":"session/update","params":{{"update":{{"sessionUpdate":"agent_message_chunk","content":{{"type":"text","text":"recovered r5"}}}}}}}}'
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"stopReason":"end_turn"}}}}\n' "$req_id"
      ;;
  esac
done
"#,
        log_path.display()
    );
    let mut writer = std::process::Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(&script_path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        writer
            .stdin
            .as_mut()
            .unwrap()
            .write_all(script_body.as_bytes())
            .unwrap();
    }
    assert!(writer.wait().unwrap().success());

    let mut registry = oap_harness::HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register_named(
        "opencode",
        Arc::new(oap_harness::AcpHarness::with_binary(
            oap_harness::AcpAgentVariant::OpenCode,
            script_path.to_string_lossy(),
        )),
    );
    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        harness_registry: Some(registry),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let state = server.state();
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_acp_r5_proj", repo.path()).await;

    // 1. Ordinary thread with stale native_session_id MUST recover via session/new.
    let ordinary: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "acp_r5_ord_create",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_acp_r5_ord_create").unwrap(),
                workspace_id: proj.default_workspace.id.clone(),
                harness: Some(HarnessKind::Acp),
                harness_id: Some("opencode".to_owned()),
                model: None,
                title: Some("ordinary acp".to_owned()),
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    {
        let mut store = state.store.lock().unwrap();
        store
            .set_thread_native_session_id(&ordinary.thread.id, "stale_ord_sid")
            .unwrap();
    }
    let _: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "acp_r5_ord_send",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_acp_r5_ord_send").unwrap(),
                thread_id: ordinary.thread.id,
                prompt: "recover ordinary".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                review_comment_ids: None,
                clear_model: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let log = fs::read_to_string(&log_path).unwrap_or_default();
            if log.contains("\"method\":\"session/new\"") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("ordinary ACP thread should recover via session/new on SessionNotFound");

    // 2. Explicitly attached thread MUST fail closed and keep its native_session_id.
    let attached: ThreadAttachResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "acp_r5_att_create",
            RpcMethod::ThreadAttach,
            serde_json::to_value(ThreadAttachParams {
                command_id: CommandId::new("cmd_acp_r5_att_create").unwrap(),
                workspace_id: proj.default_workspace.id,
                harness: HarnessKind::Acp,
                harness_id: Some("opencode".to_owned()),
                native_session_id: "attached_snf_77".to_owned(),
                model: None,
                title: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let count_before = fs::read_to_string(&log_path)
        .unwrap_or_default()
        .matches("\"method\":\"session/new\"")
        .count();
    let _: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "acp_r5_att_send",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_acp_r5_att_send").unwrap(),
                thread_id: attached.thread.id.clone(),
                prompt: "must fail closed".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                review_comment_ids: None,
                clear_model: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let tg: oap_protocol::ThreadGetResult = serde_json::from_value(
                rpc_call(
                    &mut ws,
                    "acp_r5_att_tg",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(oap_protocol::ThreadGetParams {
                        thread_id: attached.thread.id.clone(),
                        after_seq: None,
                        before_seq: None,
                        tail: Some(true),
                        limit: Some(50),
                    })
                    .unwrap(),
                )
                .await
                .unwrap(),
            )
            .unwrap();
            if tg.events.iter().any(|e| {
                matches!(
                    &e.event,
                    DomainEvent::TurnCompleted {
                        status: oap_domain::TurnCompletionStatus::Failed,
                        ..
                    }
                )
            }) {
                assert_eq!(
                    tg.thread.native_session_id.as_deref(),
                    Some("attached_snf_77")
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("attached ACP thread must fail closed on SessionNotFound");
    let count_after = fs::read_to_string(&log_path)
        .unwrap_or_default()
        .matches("\"method\":\"session/new\"")
        .count();
    assert_eq!(count_after, count_before);

    drop(state);
    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn pi_attach_rejects_paths_and_fails_closed_when_missing_in_workspace() {
    let repo = init_temp_repo();
    let tmp_dir = TempDir::new().unwrap();
    let log_path = tmp_dir.path().join("pi_r6.log");
    let script_path = tmp_dir.path().join("pi_r6.sh");
    let script_body = format!(
        r#"#!/bin/sh
printf '%s\n' "$*" >> "{}"
case "$*" in
  *"--session "*)
    sid=""
    prev=""
    for arg in "$@"; do
      if [ "$prev" = "--session" ]; then sid="$arg"; break; fi
      prev="$arg"
    done
    printf '%s\n' "No session found matching '$sid'" >&2
    exit 1
    ;;
  *)
    while IFS= read -r line; do
      case "$line" in
        *'"get_state"'*) printf '%s\n' '{{"type":"response","command":"get_state","success":true,"data":{{"sessionId":"fresh_pi_r6"}}}}' ;;
        *'"prompt"'*)
          printf '%s\n' '{{"type":"message_update","assistantMessageEvent":{{"type":"text_delta","delta":"ok"}}}}'
          printf '%s\n' '{{"type":"agent_settled","stopReason":"stop"}}'
          ;;
      esac
    done
    ;;
esac
"#,
        log_path.display()
    );
    let mut writer = std::process::Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(&script_path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        writer
            .stdin
            .as_mut()
            .unwrap()
            .write_all(script_body.as_bytes())
            .unwrap();
    }
    assert!(writer.wait().unwrap().success());

    let mut registry = oap_harness::HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(oap_harness::PiHarness::with_binary(
        script_path.to_string_lossy(),
    )));
    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        harness_registry: Some(registry),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let state = server.state();
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_pi_r6_proj", repo.path()).await;

    for (idx, bad_sid) in ["../foo.jsonl", "a/b"].iter().enumerate() {
        let (code, _) = rpc_call(
            &mut ws,
            &format!("pi_bad_{idx}"),
            RpcMethod::ThreadAttach,
            serde_json::to_value(ThreadAttachParams {
                command_id: CommandId::new(format!("cmd_pi_bad_{idx}")).unwrap(),
                workspace_id: proj.default_workspace.id.clone(),
                harness: HarnessKind::Pi,
                harness_id: Some("pi".to_owned()),
                native_session_id: (*bad_sid).to_owned(),
                model: None,
                title: None,
            })
            .unwrap(),
        )
        .await
        .unwrap_err();
        assert_eq!(code, RpcErrorCode::InvalidParams);
    }

    // Explicitly attached Pi thread fails closed with clear message and zero fresh spawns.
    let attached: ThreadAttachResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pi_att_r6",
            RpcMethod::ThreadAttach,
            serde_json::to_value(ThreadAttachParams {
                command_id: CommandId::new("cmd_pi_att_r6").unwrap(),
                workspace_id: proj.default_workspace.id.clone(),
                harness: HarnessKind::Pi,
                harness_id: Some("pi".to_owned()),
                native_session_id: "missing-pi-77".to_owned(),
                model: None,
                title: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let _: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pi_att_send_r6",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_pi_att_send_r6").unwrap(),
                thread_id: attached.thread.id.clone(),
                prompt: "resume missing pi".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                review_comment_ids: None,
                clear_model: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let tg: oap_protocol::ThreadGetResult = serde_json::from_value(
                rpc_call(
                    &mut ws,
                    "pi_att_tg_r6",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(oap_protocol::ThreadGetParams {
                        thread_id: attached.thread.id.clone(),
                        after_seq: None,
                        before_seq: None,
                        tail: Some(true),
                        limit: Some(50),
                    })
                    .unwrap(),
                )
                .await
                .unwrap(),
            )
            .unwrap();
            if let Some(DomainEvent::TurnCompleted {
                status: oap_domain::TurnCompletionStatus::Failed,
                summary,
                ..
            }) = tg
                .events
                .iter()
                .find(|e| matches!(e.event, DomainEvent::TurnCompleted { .. }))
                .map(|e| &e.event)
            {
                assert!(
                    summary
                        .as_deref()
                        .unwrap_or("")
                        .contains("Attached CLI session was not found"),
                    "got {summary:?}"
                );
                assert_eq!(
                    tg.thread.native_session_id.as_deref(),
                    Some("missing-pi-77")
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("attached Pi thread must fail closed");
    let log_after_att = fs::read_to_string(&log_path).unwrap_or_default();
    assert_eq!(log_after_att.lines().count(), 1);
    assert!(log_after_att.contains("--session missing-pi-77"));

    // Ordinary Pi thread with stale persisted ID still recovers fresh.
    let ordinary: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pi_ord_r6",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_pi_ord_r6").unwrap(),
                workspace_id: proj.default_workspace.id,
                harness: Some(HarnessKind::Pi),
                harness_id: Some("pi".to_owned()),
                model: None,
                title: Some("ordinary pi".to_owned()),
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    {
        let mut store = state.store.lock().unwrap();
        store
            .set_thread_native_session_id(&ordinary.thread.id, "stale-ord-pi")
            .unwrap();
    }
    let _: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pi_ord_send_r6",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_pi_ord_send_r6").unwrap(),
                thread_id: ordinary.thread.id,
                prompt: "recover pi".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                review_comment_ids: None,
                clear_model: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let log = fs::read_to_string(&log_path).unwrap_or_default();
            if log.lines().count() >= 3 {
                assert!(log.contains("--session stale-ord-pi"));
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("ordinary Pi thread should recover fresh");

    drop(state);
    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn pi_unrelated_startup_error_and_timeout_preserve_session_id() {
    let repo = init_temp_repo();
    let tmp_dir = TempDir::new().unwrap();
    let flag_path = tmp_dir.path().join("mode.txt");
    let log_path = tmp_dir.path().join("pi_r7.log");
    let script_path = tmp_dir.path().join("pi_r7.sh");
    fs::write(&flag_path, "ok").unwrap();
    let script_body = format!(
        r#"#!/bin/sh
mode=$(cat "{}")
printf '%s %s\n' "$mode" "$*" >> "{}"
if [ "$mode" = "fail" ]; then
  printf '%s\n' "Model 'bad-model' not found" >&2
  exit 1
fi
if [ "$mode" = "quoted_model" ]; then
  printf '%s\n' 'Error: Model "no session found matching" not found. Use --list-models to see available models.' >&2
  exit 1
fi
if [ "$mode" = "ext_phrase" ]; then
  printf '%s\n' "Extension failed to load: no session found matching profile 'qa'" >&2
  exit 1
fi
if [ "$mode" = "case_mismatch" ]; then
  printf '%s\n' "No session found matching 'PI_R7_SAVED'" >&2
  exit 1
fi
if [ "$mode" = "slow" ]; then
  sleep 2
  exit 0
fi
while IFS= read -r line; do
  case "$line" in
    *'"get_state"'*) printf '%s\n' '{{"type":"response","command":"get_state","success":true,"data":{{"sessionId":"pi_r7_saved"}}}}' ;;
    *'"prompt"'*)
      printf '%s\n' '{{"type":"message_update","assistantMessageEvent":{{"type":"text_delta","delta":"ok"}}}}'
      printf '%s\n' '{{"type":"agent_settled","stopReason":"stop"}}'
      ;;
  esac
done
"#,
        flag_path.display(),
        log_path.display()
    );
    let mut writer = std::process::Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(&script_path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        writer
            .stdin
            .as_mut()
            .unwrap()
            .write_all(script_body.as_bytes())
            .unwrap();
    }
    assert!(writer.wait().unwrap().success());

    let mut registry = oap_harness::HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(
        oap_harness::PiHarness::with_binary(script_path.to_string_lossy())
            .with_resume_get_state_timeout(Duration::from_millis(250)),
    ));
    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        harness_registry: Some(registry),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let mut ws = connect_ws(server.local_addr()).await;
    let proj = register_project(&mut ws, "cmd_pi_r7_proj", repo.path()).await;

    let ord: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pi_r7_ord",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_pi_r7_ord").unwrap(),
                workspace_id: proj.default_workspace.id.clone(),
                harness: Some(HarnessKind::Pi),
                harness_id: Some("pi".to_owned()),
                model: None,
                title: Some("ordinary pi r7".to_owned()),
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    // Seed an active persisted session ID on the ordinary thread.
    {
        let state = server.state();
        let mut store = state.store.lock().unwrap();
        store
            .set_thread_native_session_id(&ord.thread.id, "pi_r7_saved")
            .unwrap();
    }

    // Turn 1: unrelated exit 1 with "Model 'bad-model' not found" preserves native_session_id.
    fs::write(&flag_path, "fail").unwrap();
    let t1: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pi_r7_t1",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_pi_r7_t1").unwrap(),
                thread_id: ord.thread.id.clone(),
                prompt: "turn 1 fails".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                review_comment_ids: None,
                clear_model: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let tg1 = wait_for_turn_completed(&mut ws, &ord.thread.id, t1.turn_id.as_ref().unwrap()).await;
    assert_eq!(tg1.thread.native_session_id.as_deref(), Some("pi_r7_saved"));
    let fail_summary_1 = tg1
        .events
        .iter()
        .find_map(|e| match &e.event {
            DomainEvent::TurnCompleted {
                turn_id, summary, ..
            } if Some(turn_id) == t1.turn_id.as_ref() => summary.clone(),
            _ => None,
        })
        .unwrap();
    assert!(
        fail_summary_1.contains("exited before confirming resumed session state"),
        "got {fail_summary_1}"
    );
    assert_eq!(fs::read_to_string(&log_path).unwrap().lines().count(), 1);

    // Quoted model name and prefixed extension error containing "no session found matching"
    // must still preserve native_session_id with zero fresh retry.
    for (idx, mode) in ["quoted_model", "ext_phrase", "case_mismatch"]
        .iter()
        .enumerate()
    {
        fs::write(&flag_path, mode).unwrap();
        let tr: ThreadSendResult = serde_json::from_value(
            rpc_call(
                &mut ws,
                &format!("pi_r8_neg_{idx}"),
                RpcMethod::ThreadSend,
                serde_json::to_value(ThreadSendParams {
                    command_id: CommandId::new(format!("cmd_pi_r8_neg_{idx}")).unwrap(),
                    thread_id: ord.thread.id.clone(),
                    prompt: format!("turn neg {mode}"),
                    delivery_mode: None,
                    interaction_mode: None,
                    harness: None,
                    harness_id: None,
                    model: None,
                    review_comment_ids: None,
                    clear_model: None,
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let tg_neg =
            wait_for_turn_completed(&mut ws, &ord.thread.id, tr.turn_id.as_ref().unwrap()).await;
        assert_eq!(
            tg_neg.thread.native_session_id.as_deref(),
            Some("pi_r7_saved"),
            "mode={mode} must keep session ID"
        );
    }
    assert_eq!(fs::read_to_string(&log_path).unwrap().lines().count(), 4);

    // Turn 2: timeout preserves native_session_id and names timeout.
    fs::write(&flag_path, "slow").unwrap();
    let t2: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pi_r7_t2",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_pi_r7_t2").unwrap(),
                thread_id: ord.thread.id.clone(),
                prompt: "turn 2 times out".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                review_comment_ids: None,
                clear_model: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let tg2 = wait_for_turn_completed(&mut ws, &ord.thread.id, t2.turn_id.as_ref().unwrap()).await;
    assert_eq!(tg2.thread.native_session_id.as_deref(), Some("pi_r7_saved"));
    let fail_summary_2 = tg2
        .events
        .iter()
        .find_map(|e| match &e.event {
            DomainEvent::TurnCompleted {
                turn_id, summary, ..
            } if Some(turn_id) == t2.turn_id.as_ref() => summary.clone(),
            _ => None,
        })
        .unwrap();
    assert!(fail_summary_2.contains("timed out"), "got {fail_summary_2}");

    // Turn 3: once error clears, ordinary thread resumes the original session ID.
    fs::write(&flag_path, "ok").unwrap();
    let t3: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pi_r7_t3",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_pi_r7_t3").unwrap(),
                thread_id: ord.thread.id.clone(),
                prompt: "turn 3 recovers".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                review_comment_ids: None,
                clear_model: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let _ = wait_for_turn_completed(&mut ws, &ord.thread.id, t3.turn_id.as_ref().unwrap()).await;
    let log = fs::read_to_string(&log_path).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(
        lines.len(),
        6,
        "expected 6 invocations without fresh retry: {log}"
    );
    assert!(lines[5].contains("--session pi_r7_saved"), "got {log}");

    // Attached thread unrelated startup failure reports startup reason, not "not found".
    let attached: ThreadAttachResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pi_r7_att",
            RpcMethod::ThreadAttach,
            serde_json::to_value(ThreadAttachParams {
                command_id: CommandId::new("cmd_pi_r7_att").unwrap(),
                workspace_id: proj.default_workspace.id,
                harness: HarnessKind::Pi,
                harness_id: Some("pi".to_owned()),
                native_session_id: "pi_r7_saved".to_owned(),
                model: None,
                title: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    fs::write(&flag_path, "fail").unwrap();
    let t_att: ThreadSendResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pi_r7_att_send",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_pi_r7_att_send").unwrap(),
                thread_id: attached.thread.id.clone(),
                prompt: "attached unrelated error".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                harness_id: None,
                model: None,
                review_comment_ids: None,
                clear_model: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let attached_state = wait_for_turn_completed(
        &mut ws,
        &attached.thread.id,
        t_att.turn_id.as_ref().unwrap(),
    )
    .await;
    let att_summary = attached_state
        .events
        .iter()
        .find_map(|e| match &e.event {
            DomainEvent::TurnCompleted {
                turn_id, summary, ..
            } if Some(turn_id) == t_att.turn_id.as_ref() => summary.clone(),
            _ => None,
        })
        .unwrap();
    assert!(
        !att_summary.contains("was not found"),
        "attached unrelated error should not claim missing session: {att_summary}"
    );
    assert!(
        att_summary.contains("exited before confirming resumed session state"),
        "got {att_summary}"
    );

    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn pi_terminal_attach_rejects_prefix_and_cross_workspace_sessions() {
    let repo_a = init_temp_repo();
    let repo_b = init_temp_repo();
    let sessions_dir = TempDir::new().unwrap();
    fs::create_dir_all(repo_a.path().join(".pi")).unwrap();
    fs::write(
        repo_a.path().join(".pi").join("settings.json"),
        serde_json::json!({ "sessionDir": sessions_dir.path() }).to_string(),
    )
    .unwrap();
    fs::write(
        sessions_dir.path().join("prefix.jsonl"),
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "sess_abc-extra", "cwd": repo_a.path() })
        ),
    )
    .unwrap();
    fs::write(
        sessions_dir.path().join("other.jsonl"),
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "sess_other_ws", "cwd": repo_b.path() })
        ),
    )
    .unwrap();

    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let mut ws = connect_ws(server.local_addr()).await;
    let proj_a = register_project(&mut ws, "cmd_pi_term_proj", repo_a.path()).await;
    let trust_status: WorkspaceTrustStatusResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pi_term_ts",
            RpcMethod::WorkspaceTrustStatus,
            serde_json::to_value(WorkspaceTrustStatusParams {
                workspace_id: proj_a.default_workspace.id.clone(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let _ = rpc_call(
        &mut ws,
        "pi_term_gt",
        RpcMethod::WorkspaceGrantTrust,
        serde_json::to_value(WorkspaceGrantTrustParams {
            command_id: CommandId::new("cmd_pi_term_gt").unwrap(),
            workspace_id: proj_a.default_workspace.id.clone(),
            expected_digest: trust_status.config_digest,
        })
        .unwrap(),
    )
    .await
    .unwrap();

    for (idx, sid) in ["sess_abc", "sess_other_ws"].iter().enumerate() {
        let attached: ThreadAttachResult = serde_json::from_value(
            rpc_call(
                &mut ws,
                &format!("pi_term_att_{idx}"),
                RpcMethod::ThreadAttach,
                serde_json::to_value(ThreadAttachParams {
                    command_id: CommandId::new(format!("cmd_pi_term_att_{idx}")).unwrap(),
                    workspace_id: proj_a.default_workspace.id.clone(),
                    harness: HarnessKind::Pi,
                    harness_id: Some("pi".to_owned()),
                    native_session_id: (*sid).to_owned(),
                    model: None,
                    title: None,
                })
                .unwrap(),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let (code, msg) = rpc_call(
            &mut ws,
            &format!("pi_term_open_{idx}"),
            RpcMethod::PtyOpen,
            serde_json::to_value(PtyOpenParams {
                command_id: CommandId::new(format!("cmd_pi_term_open_{idx}")).unwrap(),
                workspace_id: proj_a.default_workspace.id.clone(),
                thread_id: None,
                cols: 80,
                rows: 24,
                shell: None,
                attach_thread_id: Some(attached.thread.id),
                resume_native_session: Some(true),
            })
            .unwrap(),
        )
        .await
        .unwrap_err();
        assert_eq!(code, RpcErrorCode::NotFound, "sid={sid} msg={msg}");
    }

    // Exact workspace-local Pi session passes exact lookup (does not return NotFound).
    let exact: ThreadAttachResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pi_term_att_exact",
            RpcMethod::ThreadAttach,
            serde_json::to_value(ThreadAttachParams {
                command_id: CommandId::new("cmd_pi_term_att_exact").unwrap(),
                workspace_id: proj_a.default_workspace.id.clone(),
                harness: HarnessKind::Pi,
                harness_id: Some("pi".to_owned()),
                native_session_id: "sess_abc-extra".to_owned(),
                model: None,
                title: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let opened = rpc_call(
        &mut ws,
        "pi_term_open_exact",
        RpcMethod::PtyOpen,
        serde_json::to_value(PtyOpenParams {
            command_id: CommandId::new("cmd_pi_term_open_exact").unwrap(),
            workspace_id: proj_a.default_workspace.id,
            thread_id: None,
            cols: 80,
            rows: 24,
            shell: None,
            attach_thread_id: Some(exact.thread.id),
            resume_native_session: Some(true),
        })
        .unwrap(),
    )
    .await;
    match opened {
        Ok(val) => {
            let res: PtyOpenResult = serde_json::from_value(val).unwrap();
            let _ = rpc_call(
                &mut ws,
                "pi_term_close_exact",
                RpcMethod::PtyClose,
                serde_json::to_value(PtyCloseParams {
                    command_id: CommandId::new("cmd_pi_term_close_exact").unwrap(),
                    pty_id: res.pty_id,
                })
                .unwrap(),
            )
            .await;
        }
        Err((code, msg)) => {
            assert_ne!(
                code,
                RpcErrorCode::NotFound,
                "exact session must pass lookup: {msg}"
            );
        }
    }

    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn guidance_inspect_and_harness_list_honor_readonly_and_fail_closed_on_insecure_configs() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use oap_protocol::HarnessListResult;
    use oap_server::{OapPaths, ScopedPathDirs};

    struct RestoreModes(Vec<(std::path::PathBuf, u32)>);
    impl Drop for RestoreModes {
        fn drop(&mut self) {
            for (path, mode) in self.0.drain(..).rev() {
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(mode));
            }
        }
    }

    let tmp = TempDir::new().unwrap();
    let mut restore = RestoreModes(Vec::new());
    let repo = init_temp_repo();
    fs::write(repo.path().join("AGENTS.md"), "REPO_ONLY_RULE").unwrap();

    // 1. Read-only 0o555/0o444 system & user config dirs + harnesses.json.
    let sys_ro = tmp.path().join("sys-ro");
    let user_ro = tmp.path().join("user-ro");
    fs::create_dir_all(sys_ro.join("skills/sys-skill")).unwrap();
    fs::create_dir_all(user_ro.join("skills/usr-skill")).unwrap();
    fs::write(sys_ro.join("AGENTS.md"), "SYS_GUIDANCE_RO").unwrap();
    fs::write(user_ro.join("AGENTS.md"), "USER_GUIDANCE_RO").unwrap();
    fs::write(
        sys_ro.join("skills/sys-skill/SKILL.md"),
        "---\nname: sys-skill\ndescription: ro system skill\n---\nsys\n",
    )
    .unwrap();
    fs::write(
        user_ro.join("skills/usr-skill/SKILL.md"),
        "---\nname: usr-skill\ndescription: ro user skill\n---\nusr\n",
    )
    .unwrap();
    let harnesses_ro = user_ro.join("harnesses.json");
    fs::write(
        &harnesses_ro,
        r#"[{"id":"custom-rpc-ro","display_name":"Custom RPC RO","binary":"sh","args":[],"models":[]}]"#,
    )
    .unwrap();
    for f in [
        sys_ro.join("AGENTS.md"),
        user_ro.join("AGENTS.md"),
        sys_ro.join("skills/sys-skill/SKILL.md"),
        user_ro.join("skills/usr-skill/SKILL.md"),
        harnesses_ro.clone(),
    ] {
        fs::set_permissions(&f, fs::Permissions::from_mode(0o444)).unwrap();
    }
    for d in [
        sys_ro.join("skills/sys-skill"),
        sys_ro.join("skills"),
        sys_ro.clone(),
        user_ro.join("skills/usr-skill"),
        user_ro.join("skills"),
        user_ro.clone(),
    ] {
        restore.0.push((d.clone(), 0o700));
        fs::set_permissions(&d, fs::Permissions::from_mode(0o555)).unwrap();
    }

    let ro_paths = OapPaths {
        config_dir: Some(user_ro.clone()),
        data_dir: None,
        state_dir: None,
        cache_dir: None,
        system_config_dirs: vec![sys_ro.clone()],
        db_path: None,
        harnesses_config_path: Some(harnesses_ro),
        device_policy_path: None,
        guidance_dirs: ScopedPathDirs {
            system: vec![sys_ro.clone()],
            user: vec![user_ro.clone()],
        },
        skill_dirs: ScopedPathDirs {
            system: vec![sys_ro.join("skills")],
            user: vec![user_ro.join("skills")],
        },
    };
    let ro_server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        paths: Some(ro_paths),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let mut ro_ws = connect_ws(ro_server.local_addr()).await;

    let ro_inspect: GuidanceInspectResult = serde_json::from_value(
        rpc_call(
            &mut ro_ws,
            "gi_ro",
            RpcMethod::GuidanceInspect,
            serde_json::to_value(GuidanceInspectParams {
                workspace_id: None,
                path: Some(repo.path().to_string_lossy().into_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let entries = ro_inspect.inspection["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["tier"] == "system"));
    assert!(entries.iter().any(|e| e["tier"] == "global"));
    assert!(entries.iter().any(|e| {
        e["trigger"] == "skill"
            && e["source"]
                .as_str()
                .is_some_and(|s| s.contains("sys-skill"))
    }));
    assert!(entries.iter().any(|e| {
        e["trigger"] == "skill"
            && e["source"]
                .as_str()
                .is_some_and(|s| s.contains("usr-skill"))
    }));

    let ro_harnesses: HarnessListResult = serde_json::from_value(
        rpc_call(
            &mut ro_ws,
            "hl_ro",
            RpcMethod::HarnessList,
            serde_json::json!({}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(
        ro_harnesses
            .harnesses
            .iter()
            .any(|h| h.id == "custom-rpc-ro")
    );
    ro_server.shutdown().await;

    // 2. Group-writable (0o775 / 0o664) and symlinked user/system dirs & harnesses.json fail closed.
    let bad_sys = tmp.path().join("bad-sys");
    fs::create_dir_all(bad_sys.join("skills/evil-sys")).unwrap();
    fs::write(bad_sys.join("AGENTS.md"), "EVIL_SYS").unwrap();
    fs::write(
        bad_sys.join("skills/evil-sys/SKILL.md"),
        "---\nname: evil-sys\ndescription: evil\n---\nEVIL\n",
    )
    .unwrap();
    fs::set_permissions(&bad_sys, fs::Permissions::from_mode(0o775)).unwrap();

    let bad_user_link = tmp.path().join("bad-user-link");
    symlink(&user_ro, &bad_user_link).unwrap();

    let bad_paths = OapPaths {
        config_dir: Some(bad_user_link.clone()),
        data_dir: None,
        state_dir: None,
        cache_dir: None,
        system_config_dirs: vec![bad_sys.clone()],
        db_path: None,
        harnesses_config_path: Some(bad_user_link.join("harnesses.json")),
        device_policy_path: None,
        guidance_dirs: ScopedPathDirs {
            system: vec![bad_sys.clone()],
            user: vec![bad_user_link.clone()],
        },
        skill_dirs: ScopedPathDirs {
            system: vec![bad_sys.join("skills")],
            user: vec![bad_user_link.join("skills")],
        },
    };
    let bad_server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        paths: Some(bad_paths),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let mut bad_ws = connect_ws(bad_server.local_addr()).await;

    let bad_inspect: GuidanceInspectResult = serde_json::from_value(
        rpc_call(
            &mut bad_ws,
            "gi_bad",
            RpcMethod::GuidanceInspect,
            serde_json::to_value(GuidanceInspectParams {
                workspace_id: None,
                path: Some(repo.path().to_string_lossy().into_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let skipped = bad_inspect.inspection["skipped"].as_array().unwrap();
    assert!(
        skipped
            .iter()
            .any(|s| s["reason"] == "insecure_permissions")
    );
    assert!(skipped.iter().any(|s| s["reason"] == "symlink_rejected"));

    let bad_harnesses: HarnessListResult = serde_json::from_value(
        rpc_call(
            &mut bad_ws,
            "hl_bad",
            RpcMethod::HarnessList,
            serde_json::json!({}),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(
        !bad_harnesses
            .harnesses
            .iter()
            .any(|h| h.id == "custom-rpc-ro")
    );
    bad_server.shutdown().await;
}

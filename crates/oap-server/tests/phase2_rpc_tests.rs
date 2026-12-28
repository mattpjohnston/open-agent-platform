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
    CommandId, ContextEditOp, DomainEvent, HarnessKind, MessageRole, RpcErrorCode, TurnId,
};
use oap_harness::MockHarnessConfig;
use oap_protocol::{
    ClientFrame, FindSessionParams, FindSessionResult, ForeignSessionFormatWire,
    GitRestackGroupParam, GitRestackParams, GitRestackResult, GuidanceInspectParams,
    GuidanceInspectResult, ProjectRegisterParams, ProjectRegisterResult, ReadSessionParams,
    ReadSessionResult, RpcMethod, ServerFrame, SessionHandoffDraftParams,
    SessionHandoffDraftResult, SessionImportParams, SessionImportResult, ThreadCreateParams,
    ThreadCreateResult, ThreadRevertParams, ThreadSendParams, ThreadSendResult,
};
use oap_server::{MAX_SESSION_IMPORT_BYTES, OapServer, ServerConfig};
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

    // session.find returns scrubbed snippet and title.
    let found: FindSessionResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "sf1",
            RpcMethod::SessionFind,
            serde_json::to_value(FindSessionParams {
                query: "quuxneedle".to_owned(),
                project: Some(proj.project.id.as_str().to_owned()),
                ..FindSessionParams::default()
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

    // session.read returns scrubbed turns and records.
    let read: ReadSessionResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "sr1",
            RpcMethod::SessionRead,
            serde_json::to_value(ReadSessionParams {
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
        RpcMethod::SessionRead,
        serde_json::json!({ "thread_id": "thr_does_not_exist" }),
    )
    .await
    .unwrap_err();
    assert_eq!(missing_code, RpcErrorCode::NotFound);

    // Injecting an active canary blocks both session.find and session.read fail-closed.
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
        RpcMethod::SessionFind,
        serde_json::json!({ "query": "canaryneedle" }),
    )
    .await
    .unwrap_err();
    assert_eq!(find_block, RpcErrorCode::Forbidden);

    let (read_block, _) = rpc_call(
        &mut ws,
        "sr_canary",
        RpcMethod::SessionRead,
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
        groups: vec![GitRestackGroupParam {
            message: "combined alpha and beta".to_owned(),
            commits: vec![c1.clone(), c2.clone()],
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
            groups: vec![GitRestackGroupParam {
                message: "conflicting message".to_owned(),
                commits: vec![first.new_head.clone()],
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
            groups: vec![GitRestackGroupParam {
                message: format!("leak {FAKE_CANARY}"),
                commits: vec![first.new_head.clone()],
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
            groups: vec![GitRestackGroupParam {
                message: "should block".to_owned(),
                commits: vec![first.new_head],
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
    let imp_params = serde_json::to_value(SessionImportParams {
        command_id: CommandId::new("cmd_p2_si_1").unwrap(),
        workspace_id: proj.default_workspace.id.clone(),
        format: None,
        raw_jsonl: rollout.clone(),
        title: None,
    })
    .unwrap();
    let imported: SessionImportResult = serde_json::from_value(
        rpc_call(&mut ws, "si1", RpcMethod::SessionImport, imp_params.clone())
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
    let replay: SessionImportResult = serde_json::from_value(
        rpc_call(&mut ws, "si1_re", RpcMethod::SessionImport, imp_params)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(replay, imported);

    // Same CommandId with different payload -> Conflict.
    let (conflict_code, _) = rpc_call(
        &mut ws,
        "si1_bad",
        RpcMethod::SessionImport,
        serde_json::to_value(SessionImportParams {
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
    let dedup: SessionImportResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "si_dedup",
            RpcMethod::SessionImport,
            serde_json::to_value(SessionImportParams {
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
        RpcMethod::SessionImport,
        serde_json::to_value(SessionImportParams {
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
        RpcMethod::SessionImport,
        serde_json::to_value(SessionImportParams {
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
    let found: FindSessionResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "si_find",
            RpcMethod::SessionFind,
            serde_json::to_value(FindSessionParams {
                query: "quuximport".to_owned(),
                file: Some("src/auth.rs".to_owned()),
                ..FindSessionParams::default()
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

    // session.handoff_draft preserves goal verbatim, applies context edit, and scrubs secrets.
    let draft: SessionHandoffDraftResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "hd1",
            RpcMethod::SessionHandoffDraft,
            serde_json::to_value(SessionHandoffDraftParams {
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
        RpcMethod::SessionHandoffDraft,
        serde_json::to_value(SessionHandoffDraftParams {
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
        RpcMethod::SessionHandoffDraft,
        serde_json::to_value(SessionHandoffDraftParams {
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

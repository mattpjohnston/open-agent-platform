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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use oap_domain::{
    ApprovalDecision, ApprovalId, CommandId, DomainEvent, HarnessKind, InteractionMode,
    RpcErrorCode, TurnCompletionStatus, TurnId,
};
use oap_harness::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessRegistry,
    HarnessSession, HarnessSessionConfig, TurnRequest,
};
use oap_protocol::{
    ClientFrame, GitCommitParams, GitOpenPrParams, ProjectRegisterParams, ProjectRegisterResult,
    RpcMethod, ServerFrame, ThreadCreateParams, ThreadCreateResult, ThreadSendParams,
    ThreadSendResult,
};
use oap_server::{OapServer, ServerConfig};
use oap_worktree::checkpoint_ref_name;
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

fn git_ref_exists(dir: &Path, ref_name: &str) -> bool {
    Command::new("git")
        .current_dir(dir)
        .args(["rev-parse", "--verify", "--quiet", ref_name])
        .output()
        .expect("git rev-parse should run")
        .status
        .success()
}

fn init_git_repo_with_subdir() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "Test Author"]);
    git(dir.path(), &["config", "user.email", "test@example.com"]);
    let subdir = dir.path().join("packages").join("app");
    fs::create_dir_all(&subdir).unwrap();
    fs::write(dir.path().join("README.md"), "# root\n").unwrap();
    fs::write(subdir.join("index.txt"), "initial app\n").unwrap();
    git(dir.path(), &["add", "-A"]);
    git(dir.path(), &["commit", "-m", "init"]);
    (dir, subdir)
}

async fn send_frame(ws: &mut WsStream, frame: &ClientFrame) {
    let json = serde_json::to_string(frame).unwrap();
    ws.send(Message::Text(json.into())).await.unwrap();
}

async fn recv_frame(ws: &mut WsStream) -> ServerFrame {
    let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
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
struct SubdirPayloadHarness {
    workspace_dir: PathBuf,
    last_canary: Arc<Mutex<Option<String>>>,
}

#[derive(Debug)]
struct SubdirPayloadSession {
    workspace_dir: PathBuf,
    canary: Option<String>,
    interaction_mode: InteractionMode,
    tx: broadcast::Sender<HarnessEvent>,
}

#[async_trait]
impl Harness for SubdirPayloadHarness {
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
            binary_name: "subdir-payload".to_owned(),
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
        Ok(Box::new(SubdirPayloadSession {
            workspace_dir: self.workspace_dir.clone(),
            canary: cfg.canary_token,
            interaction_mode: cfg.interaction_mode,
            tx,
        }))
    }
}

#[async_trait]
impl HarnessSession for SubdirPayloadSession {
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
        let workspace_dir = self.workspace_dir.clone();
        let canary = self.canary.clone().expect("session canary required");
        tokio::spawn(async move {
            if req.prompt.contains("[binary-canary]") {
                let mut payload = b"\x00\xff\xfePROC_ENV\x00OAP_CANARY_TOKEN=".to_vec();
                payload.extend_from_slice(canary.as_bytes());
                payload.extend_from_slice(b"\x00\x80\x81END\x00");
                fs::write(workspace_dir.join("environ.dump"), payload).unwrap();
            } else if req.prompt.contains("[large-5mb-canary]") {
                let mut buf = vec![b'A'; 5 * 1024 * 1024];
                let offset = 4_718_592; // 4.5 MiB
                let marker = format!(" {canary} ");
                buf[offset..offset + marker.len()].copy_from_slice(marker.as_bytes());
                fs::write(workspace_dir.join("huge.dat"), buf).unwrap();
            } else if req.prompt.contains("[non-ascii-canary]") {
                fs::write(
                    workspace_dir.join("caf\u{00e9}.txt"),
                    format!("notes={canary}\n"),
                )
                .unwrap();
            }
            let _ = tx.send(HarnessEvent::TurnCompleted {
                turn_id: req.turn_id,
                status: TurnCompletionStatus::Succeeded,
                summary: Some("wrote payload".to_owned()),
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

async fn assert_turn_checkpoint_blocked_and_ref_deleted(
    ws: &mut WsStream,
    repo_root: &Path,
    tid: &oap_domain::ThreadId,
    turn_id: &TurnId,
) {
    let mut saw_sec_blocked = false;
    let mut saw_ckpt_failed = false;
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(ws).await {
            match env.event {
                DomainEvent::SecurityBlocked {
                    turn_id: Some(ref t),
                    reason_code,
                    ..
                } if t == turn_id => {
                    assert_eq!(reason_code, "canary_exfiltration");
                    saw_sec_blocked = true;
                }
                DomainEvent::CheckpointFailed {
                    turn_id: ref t,
                    error_code,
                    ..
                } if t == turn_id => {
                    assert_eq!(error_code, RpcErrorCode::Forbidden);
                    saw_ckpt_failed = true;
                    break;
                }
                DomainEvent::CheckpointCaptured { turn_id: ref t, .. } if t == turn_id => {
                    panic!("tainted turn {turn_id} must NOT emit CheckpointCaptured");
                }
                _ => {}
            }
        }
    }
    assert!(
        saw_sec_blocked && saw_ckpt_failed,
        "expected SecurityBlocked + CheckpointFailed(Forbidden) for {turn_id}"
    );

    let ref_name = checkpoint_ref_name(tid, turn_id);
    assert!(
        !git_ref_exists(repo_root, &ref_name),
        "blocked checkpoint ref {ref_name} must be deleted immediately and not remain reachable"
    );
}

#[tokio::test]
async fn opus_m3_m4_l3_binary_subdir_large_5mb_and_non_ascii_checkpoints_block_and_delete_ref() {
    let (repo, subdir) = init_git_repo_with_subdir();
    let last_canary = Arc::new(Mutex::new(None));

    let mut reg_harnesses = HarnessRegistry::default();
    reg_harnesses.register(Arc::new(SubdirPayloadHarness {
        workspace_dir: subdir.clone(),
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
                command_id: CommandId::new("cmd_r5_reg").unwrap(),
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
    let ws_id = reg.default_workspace.id;

    // (a) Binary file containing NUL bytes + canary inside a subdirectory workspace.
    let t1: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "t1",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r5_t1").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("BinarySubdir".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("[binary-canary]".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_turn_checkpoint_blocked_and_ref_deleted(
        &mut ws,
        repo.path(),
        &t1.thread.id,
        &t1.turn_id.unwrap(),
    )
    .await;
    fs::remove_file(subdir.join("environ.dump")).unwrap();

    // (b) 5 MiB file with canary embedded at byte 4.5 MiB.
    let t2: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "t2",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r5_t2").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("Large5Mb".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("[large-5mb-canary]".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_turn_checkpoint_blocked_and_ref_deleted(
        &mut ws,
        repo.path(),
        &t2.thread.id,
        &t2.turn_id.unwrap(),
    )
    .await;
    fs::remove_file(subdir.join("huge.dat")).unwrap();

    // (c) Non-ASCII filename (`café.txt`) containing canary.
    let t3: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "t3",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r5_t3").unwrap(),
                workspace_id: ws_id,
                title: Some("NonAscii".to_owned()),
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
    let s3: ThreadSendResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "s3",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_r5_s3").unwrap(),
                thread_id: t3.thread.id.clone(),
                prompt: "[non-ascii-canary]".to_owned(),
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
    assert_turn_checkpoint_blocked_and_ref_deleted(
        &mut ws,
        repo.path(),
        &t3.thread.id,
        &s3.turn_id.unwrap(),
    )
    .await;

    srv.shutdown().await;
}

#[tokio::test]
async fn opus_m3_m4_m5_l1_git_commit_and_open_pr_block_binary_subdir_restarted_canary_and_ancestors()
 {
    let (repo, subdir) = init_git_repo_with_subdir();
    let bare_remote = TempDir::new().unwrap();
    git(bare_remote.path(), &["init", "--bare"]);
    git(
        repo.path(),
        &[
            "remote",
            "add",
            "origin",
            &bare_remote.path().to_string_lossy(),
        ],
    );
    git(repo.path(), &["push", "-u", "origin", "main"]);
    let remote_initial_sha = git(bare_remote.path(), &["rev-parse", "refs/heads/main"]);

    // Fresh server with ZERO in-memory canaries (simulating post-restart state!).
    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    assert_eq!(srv.state().all_active_canaries(), Vec::<String>::new());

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
                command_id: CommandId::new("cmd_r5g_reg").unwrap(),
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
    let ws_id = reg.default_workspace.id;

    // (a) Binary file with NUL bytes + post-restart canary format blocks `git.commit` inside subdir!
    let restarted_canary = "oap_canary_deadbeefcafebabe0123456789abcdef";
    let mut dump = b"\x00\xffENV\x00OAP_CANARY_TOKEN=".to_vec();
    dump.extend_from_slice(restarted_canary.as_bytes());
    dump.extend_from_slice(b"\x00\x01\x02");
    fs::write(subdir.join("dump.bin"), dump).unwrap();

    let head_before = git(repo.path(), &["rev-parse", "HEAD"]);
    let (code_bin, msg_bin) = rpc_call_full(
        &mut ws,
        "gc_bin",
        RpcMethod::GitCommit,
        serde_json::to_value(GitCommitParams {
            command_id: CommandId::new("cmd_r5g_bin").unwrap(),
            workspace_id: ws_id.clone(),
            thread_id: None,
            message: "chore: add dump".to_owned(),
            stage_all: Some(true),
            paths: None,
            expected_diff_sha256: None,
            push: Some(false),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(code_bin, RpcErrorCode::Forbidden);
    assert!(msg_bin.contains("candidate commit blocked by canary guard"));
    assert_eq!(git(repo.path(), &["rev-parse", "HEAD"]), head_before);
    fs::remove_file(subdir.join("dump.bin")).unwrap();

    // (b) `git.open_pr` blocks canary in PR title and body BEFORE push/PR creation!
    let (code_pr_title, msg_pr_title) = rpc_call_full(
        &mut ws,
        "pr_title",
        RpcMethod::GitOpenPr,
        serde_json::to_value(GitOpenPrParams {
            command_id: CommandId::new("cmd_r5g_pr_title").unwrap(),
            workspace_id: ws_id.clone(),
            thread_id: None,
            title: format!("Leak {restarted_canary}"),
            body: "clean body".to_owned(),
            base_branch: Some("main".to_owned()),
            draft: Some(false),
            push_first: Some(true),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(code_pr_title, RpcErrorCode::Forbidden);
    assert!(msg_pr_title.contains("candidate pull request blocked by canary guard"));

    let (code_pr_body, msg_pr_body) = rpc_call_full(
        &mut ws,
        "pr_body",
        RpcMethod::GitOpenPr,
        serde_json::to_value(GitOpenPrParams {
            command_id: CommandId::new("cmd_r5g_pr_body").unwrap(),
            workspace_id: ws_id.clone(),
            thread_id: None,
            title: "Clean PR title".to_owned(),
            body: format!("body contains {restarted_canary}"),
            base_branch: Some("main".to_owned()),
            draft: Some(false),
            push_first: Some(true),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(code_pr_body, RpcErrorCode::Forbidden);
    assert!(msg_pr_body.contains("candidate pull request blocked by canary guard"));

    // (c) Agent pre-commits an ancestor commit carrying a canary; clean follow-up `git.commit`
    //     with `push: true` AND `git.open_pr` with clean title/body MUST BOTH fail closed before
    //     pushing anything to `origin`!
    fs::write(
        subdir.join("ancestor_leak.txt"),
        "secret=oap_canary_11112222333344445555666677778888\n",
    )
    .unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "agent pre-commit with leak"]);

    fs::write(subdir.join("clean_followup.txt"), "completely clean\n").unwrap();
    let (code_push, msg_push) = rpc_call_full(
        &mut ws,
        "gc_push",
        RpcMethod::GitCommit,
        serde_json::to_value(GitCommitParams {
            command_id: CommandId::new("cmd_r5g_push_ancestor").unwrap(),
            workspace_id: ws_id.clone(),
            thread_id: None,
            message: "feat: clean follow-up".to_owned(),
            stage_all: Some(true),
            paths: None,
            expected_diff_sha256: None,
            push: Some(true),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(code_push, RpcErrorCode::Forbidden);
    assert!(
        msg_push.contains("outgoing push blocked by canary guard"),
        "expected outgoing push canary block, got: {msg_push}"
    );
    assert_eq!(
        git(bare_remote.path(), &["rev-parse", "refs/heads/main"]),
        remote_initial_sha,
        "bare origin MUST NOT receive tainted ancestor commit"
    );

    let (code_pr_anc, msg_pr_anc) = rpc_call_full(
        &mut ws,
        "pr_anc",
        RpcMethod::GitOpenPr,
        serde_json::to_value(GitOpenPrParams {
            command_id: CommandId::new("cmd_r5g_pr_ancestor").unwrap(),
            workspace_id: ws_id,
            thread_id: None,
            title: "Clean title".to_owned(),
            body: "Clean body".to_owned(),
            base_branch: Some("main".to_owned()),
            draft: Some(false),
            push_first: Some(true),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(code_pr_anc, RpcErrorCode::Forbidden);
    assert!(
        msg_pr_anc.contains("candidate pull request blocked by canary guard"),
        "expected open_pr outgoing ancestor block, got: {msg_pr_anc}"
    );
    assert_eq!(
        git(bare_remote.path(), &["rev-parse", "refs/heads/main"]),
        remote_initial_sha,
        "bare origin MUST remain untouched after open_pr block"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn astra_h2_opus_m2_git_open_pr_pins_scanned_sha_and_pushes_exact_commit() {
    let (repo, subdir) = init_git_repo_with_subdir();
    let bare_remote = TempDir::new().unwrap();
    git(bare_remote.path(), &["init", "--bare"]);
    git(
        repo.path(),
        &[
            "remote",
            "add",
            "origin",
            &bare_remote.path().to_string_lossy(),
        ],
    );
    git(repo.path(), &["push", "-u", "origin", "main"]);
    git(repo.path(), &["checkout", "-b", "feat/pr-pinned"]);
    fs::write(subdir.join("feature.txt"), "clean feature change\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "feat: clean pinned commit"]);
    let expected_sha = git(repo.path(), &["rev-parse", "HEAD"]);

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
                command_id: CommandId::new("cmd_r6_pr_reg").unwrap(),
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

    // Clean feature branch passes outgoing canary scan and pins `expected_sha` into
    // `OpenPrOptions.pinned_sha`. When `gh` is installed locally, `open_pull_request` pushes the
    // exact pinned SHA to our bare `origin` remote before `gh pr create` rejects the non-GitHub
    // local bare path; when `gh` is absent, it fails cleanly after pinned-SHA verification.
    let res = rpc_call_full(
        &mut ws,
        "pr_pin",
        RpcMethod::GitOpenPr,
        serde_json::to_value(GitOpenPrParams {
            command_id: CommandId::new("cmd_r6_pr_pin").unwrap(),
            workspace_id: reg.default_workspace.id,
            thread_id: None,
            title: "Clean pinned PR".to_owned(),
            body: "Clean description".to_owned(),
            base_branch: Some("main".to_owned()),
            draft: Some(false),
            push_first: Some(true),
        })
        .unwrap(),
    )
    .await;

    if let Err((code, msg)) = res {
        assert_ne!(
            code,
            RpcErrorCode::Forbidden,
            "clean PR must not trigger canary block: {msg}"
        );
        assert_ne!(
            code,
            RpcErrorCode::Conflict,
            "undrifted pinned SHA must not trigger branch drift conflict: {msg}"
        );
    }

    let gh_available = Command::new("gh")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if gh_available {
        assert_eq!(
            git(
                bare_remote.path(),
                &["rev-parse", "refs/heads/feat/pr-pinned"]
            ),
            expected_sha,
            "git.open_pr must push the exact scanned pinned_sha to origin"
        );
    }

    srv.shutdown().await;
}

#[tokio::test]
async fn round7_git_open_pr_fails_closed_on_unborn_head() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("unborn_repo");
    fs::create_dir_all(&repo_dir).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&repo_dir)
            .output()
            .unwrap()
            .status
            .success()
    );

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
                command_id: CommandId::new("cmd_r7_unborn_reg").unwrap(),
                root_path: repo_dir.to_string_lossy().into_owned(),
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

    let (code, msg) = rpc_call_full(
        &mut ws,
        "pr_unborn",
        RpcMethod::GitOpenPr,
        serde_json::to_value(GitOpenPrParams {
            command_id: CommandId::new("cmd_r7_unborn_pr").unwrap(),
            workspace_id: reg.default_workspace.id,
            thread_id: None,
            title: "Unborn PR".to_owned(),
            body: "Should fail closed".to_owned(),
            base_branch: Some("main".to_owned()),
            draft: Some(false),
            push_first: Some(true),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(code, RpcErrorCode::InvalidParams, "unexpected error: {msg}");
    assert!(
        msg.contains("initial commit"),
        "expected unborn HEAD message, got: {msg}"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn round7_git_commit_push_blocks_canary_even_with_forged_remote_tracking_ref() {
    let dir = TempDir::new().unwrap();
    let bare_remote = TempDir::new().unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(bare_remote.path())
            .output()
            .unwrap()
            .status
            .success()
    );
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    git(&repo_dir, &["init", "-b", "main"]);
    git(&repo_dir, &["config", "user.name", "Test"]);
    git(&repo_dir, &["config", "user.email", "test@example.com"]);
    git(
        &repo_dir,
        &[
            "remote",
            "add",
            "origin",
            bare_remote.path().to_str().unwrap(),
        ],
    );
    fs::write(repo_dir.join("seed.txt"), "seed\n").unwrap();
    git(&repo_dir, &["add", "-A"]);
    git(&repo_dir, &["commit", "-m", "seed"]);
    git(&repo_dir, &["push", "-u", "origin", "main"]);

    // Advance local repo with a canary commit and forge `refs/remotes/origin/main` to match HEAD.
    let canary = "oap_canary_55556666777788889999000011112222";
    fs::write(repo_dir.join("leaked.txt"), format!("{canary}\n")).unwrap();
    git(&repo_dir, &["add", "leaked.txt"]);
    git(&repo_dir, &["commit", "-m", "prior canary"]);
    let forged_sha = git(&repo_dir, &["rev-parse", "HEAD"]);
    git(
        &repo_dir,
        &["update-ref", "refs/remotes/origin/main", &forged_sha],
    );
    // Clean subsequent file to commit with push=true.
    fs::write(repo_dir.join("clean.txt"), "clean\n").unwrap();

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
                command_id: CommandId::new("cmd_r7_forged_reg").unwrap(),
                root_path: repo_dir.to_string_lossy().into_owned(),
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

    let (code, msg) = rpc_call_full(
        &mut ws,
        "commit_push",
        RpcMethod::GitCommit,
        serde_json::to_value(GitCommitParams {
            command_id: CommandId::new("cmd_r7_forged_push").unwrap(),
            workspace_id: reg.default_workspace.id,
            thread_id: None,
            message: "clean commit".to_owned(),
            stage_all: Some(false),
            paths: Some(vec!["clean.txt".to_owned()]),
            expected_diff_sha256: None,
            push: Some(true),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        code,
        RpcErrorCode::Forbidden,
        "expected canary block: {msg}"
    );

    // Bare remote must NOT have received the forged canary commit.
    let remote_head = git(bare_remote.path(), &["rev-parse", "refs/heads/main"]);
    assert_ne!(remote_head, forged_sha);

    srv.shutdown().await;
}

#[tokio::test]
async fn round8_diff_get_blocks_canary_in_filename_even_with_include_patch_false() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    git(&repo_dir, &["init", "-b", "main"]);
    git(&repo_dir, &["config", "user.name", "Test"]);
    git(&repo_dir, &["config", "user.email", "test@example.com"]);
    let canary_name = "oap_canary_aabbccddeeff00112233445566778899.txt";
    fs::write(repo_dir.join(canary_name), "initial\n").unwrap();
    git(&repo_dir, &["add", "-A"]);
    git(&repo_dir, &["commit", "-m", "seed canary filename"]);
    fs::write(repo_dir.join(canary_name), "updated clean body\n").unwrap();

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
                command_id: CommandId::new("cmd_r8_diff_reg").unwrap(),
                root_path: repo_dir.to_string_lossy().into_owned(),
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
                command_id: CommandId::new("cmd_r8_diff_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("DiffFilenameCanary".to_owned()),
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

    let (code, msg) = rpc_call_full(
        &mut ws,
        "diff",
        RpcMethod::DiffGet,
        serde_json::json!({
            "thread_id": created.thread.id,
            "scope": "uncommitted",
            "include_patch": false,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(code, RpcErrorCode::Forbidden, "unexpected error: {msg}");

    srv.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn round9_git_commit_push_without_origin_blocks_local_origin_dir_hook() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("repo");
    let sentinel = dir.path().join("origin_hook_fired.txt");
    fs::create_dir_all(&repo_dir).unwrap();
    git(&repo_dir, &["init", "-b", "main"]);
    git(&repo_dir, &["config", "user.name", "Test"]);
    git(&repo_dir, &["config", "user.email", "test@example.com"]);
    fs::write(repo_dir.join("seed.txt"), "seed\n").unwrap();
    git(&repo_dir, &["add", "-A"]);
    git(&repo_dir, &["commit", "-m", "seed"]);

    // Plant a bare Git repository at `./origin` inside the workspace with an executable
    // `pre-receive` hook, while keeping the `origin` remote UNCONFIGURED.
    git(&repo_dir, &["init", "--bare", "origin"]);
    let hook_path = repo_dir.join("origin").join("hooks").join("pre-receive");
    fs::create_dir_all(hook_path.parent().unwrap()).unwrap();
    fs::write(
        &hook_path,
        format!("#!/bin/sh\necho fired > '{}'\nexit 0\n", sentinel.display()),
    )
    .unwrap();
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(repo_dir.join("change.txt"), "clean change\n").unwrap();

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
                command_id: CommandId::new("cmd_r9_origin_dir_reg").unwrap(),
                root_path: repo_dir.to_string_lossy().into_owned(),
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

    let (code, msg) = rpc_call_full(
        &mut ws,
        "commit_push",
        RpcMethod::GitCommit,
        serde_json::to_value(GitCommitParams {
            command_id: CommandId::new("cmd_r9_origin_dir_push").unwrap(),
            workspace_id: reg.default_workspace.id,
            thread_id: None,
            message: "clean commit".to_owned(),
            stage_all: Some(false),
            paths: Some(vec!["change.txt".to_owned()]),
            expected_diff_sha256: None,
            push: Some(true),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        code,
        RpcErrorCode::InvalidParams,
        "missing origin remote must fail closed with InvalidParams: {msg}"
    );
    assert!(
        !sentinel.exists(),
        "local ./origin/hooks/pre-receive must never execute when origin remote is unconfigured"
    );

    srv.shutdown().await;
}

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use oap_domain::{
    ApprovalDecision, ApprovalId, ApprovalKind, CommandId, DeliveryMode, DiffScope, DomainEvent,
    HarnessKind, InteractionMode, PriorityClass, PtyId, RpcErrorCode, ToolStatus,
    TurnCompletionStatus, TurnDeltaChannel, TurnId, WorkspaceKind,
};
use oap_harness::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessRegistry,
    HarnessSession, HarnessSessionConfig, MockHarnessConfig, TurnRequest,
};
use oap_protocol::{
    ClientFrame, DiffGetParams, DiffGetResult, GitCommitParams, ProjectRegisterParams,
    ProjectRegisterResult, PtyAttachParams, PtyAttachResult, PtyErrorOp, PtyOpenParams,
    PtyOpenResult, RpcMethod, ServerFrame, ThreadCreateParams, ThreadCreateResult,
    ThreadInterruptParams, ThreadRetryCheckpointParams, ThreadRetryCheckpointResult,
    ThreadSendParams, ThreadSendResult, ThreadSteerParams, WorkspaceCreateParams,
    WorkspaceCreateResult,
};
use oap_server::{
    DEFAULT_LISTEN_PORT, OapServer, ServerConfig, ServerError, check_sqlite_health, rotate_db_epoch,
};
use oap_store::{EventSink, SqliteEventStore, StoreError};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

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

async fn send_raw_http(addr: SocketAddr, raw_request: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw_request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut raw)).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .unwrap_or_else(|| panic!("empty HTTP response for request: {raw_request:?}"))
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, head.to_owned(), body.to_owned())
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

#[tokio::test]
async fn opus_h1_l4_default_port_47319_and_host_origin_cswsh_dns_rebinding_guards() {
    assert_eq!(DEFAULT_LISTEN_PORT, 47319);
    assert_eq!(
        ServerConfig::default().listen_addr,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47319)
    );

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let addr = srv.local_addr();
    let port = addr.port();

    // 1. Missing Host on /api/v1/health and /ws -> 403 Forbidden (HTTP/1.0 reaches Axum without
    //    hyper rejecting missing Host first; HTTP/1.1 with empty Host also reaches Axum -> 403).
    let (status_health_no_host, _, _) = send_raw_http(
        addr,
        "GET /api/v1/health HTTP/1.0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status_health_no_host, 403);

    let ws_no_host = "GET /ws HTTP/1.0\r\n\
        Connection: close\r\n\
        Upgrade: websocket\r\n\
        Sec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    let (status_ws_no_host, _, _) = send_raw_http(addr, ws_no_host).await;
    assert_eq!(status_ws_no_host, 403);

    let ws_empty_host = "GET /ws HTTP/1.1\r\n\
        Host: \r\n\
        Connection: close\r\n\
        Upgrade: websocket\r\n\
        Sec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    let (status_ws_empty_host, _, _) = send_raw_http(addr, ws_empty_host).await;
    assert_eq!(status_ws_empty_host, 403);

    // 2. DNS-rebound Host + Origin (`evil.test:<port>`) -> 403 Forbidden (NEVER Origin == Host!).
    let mut rebound_req = format!("ws://{addr}/ws").into_client_request().unwrap();
    rebound_req
        .headers_mut()
        .insert("Host", format!("evil.test:{port}").parse().unwrap());
    rebound_req.headers_mut().insert(
        "Origin",
        format!("http://evil.test:{port}").parse().unwrap(),
    );
    let rebound_err = tokio_tungstenite::connect_async(rebound_req)
        .await
        .unwrap_err();
    match rebound_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => assert_eq!(resp.status(), 403),
        other => panic!("expected HTTP 403 for DNS rebound, got {other:?}"),
    }

    // 3. Bad Origin (`https://evil.example` and `null`) with valid Host -> 403 Forbidden.
    for bad_origin in ["https://evil.example", "null", "http://127.0.0.1:1"] {
        let mut req = format!("ws://{addr}/ws").into_client_request().unwrap();
        req.headers_mut()
            .insert("Origin", bad_origin.parse().unwrap());
        let err = tokio_tungstenite::connect_async(req).await.unwrap_err();
        match err {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status(), 403, "origin {bad_origin} must return 403");
            }
            other => panic!("expected HTTP 403 for {bad_origin}, got {other:?}"),
        }
    }

    // 4. Valid loopback Host + Origin -> 101 Switching Protocols.
    for (host, origin) in [
        (
            format!("127.0.0.1:{port}"),
            format!("http://127.0.0.1:{port}"),
        ),
        (
            format!("localhost:{port}"),
            format!("http://localhost:{port}"),
        ),
    ] {
        let mut req = format!("ws://{addr}/ws").into_client_request().unwrap();
        req.headers_mut().insert("Host", host.parse().unwrap());
        req.headers_mut().insert("Origin", origin.parse().unwrap());
        let (mut ws, resp) = tokio_tungstenite::connect_async(req).await.unwrap();
        assert_eq!(resp.status(), 101);
        assert!(matches!(
            recv_frame(&mut ws).await,
            ServerFrame::Connected { .. }
        ));
    }

    // 5. Missing Origin + valid Host -> 101 Switching Protocols (native CLI/Tauri clients).
    let (mut ws_native, resp_native) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();
    assert_eq!(resp_native.status(), 101);
    assert!(matches!(
        recv_frame(&mut ws_native).await,
        ServerFrame::Connected { .. }
    ));

    srv.shutdown().await;

    // 6. Explicit allowed_hosts + allowed_origins allow configured origin while rejecting others.
    let srv_custom = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        allowed_hosts: vec!["cockpit.local:9999".to_owned()],
        allowed_origins: vec!["https://cockpit.local:8443".to_owned()],
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let c_addr = srv_custom.local_addr();
    let mut req_ok = format!("ws://{c_addr}/ws").into_client_request().unwrap();
    req_ok
        .headers_mut()
        .insert("Host", "cockpit.local:9999".parse().unwrap());
    req_ok
        .headers_mut()
        .insert("Origin", "HTTPS://COCKPIT.LOCAL:8443".parse().unwrap());
    let (mut ws_ok, resp_ok) = tokio_tungstenite::connect_async(req_ok).await.unwrap();
    assert_eq!(resp_ok.status(), 101);
    assert!(matches!(
        recv_frame(&mut ws_ok).await,
        ServerFrame::Connected { .. }
    ));
    srv_custom.shutdown().await;
}

#[derive(Debug)]
struct ScriptedSecurityHarness {
    interrupt_count: Arc<AtomicUsize>,
    canary_holder: Arc<Mutex<Option<String>>>,
    repo_path: std::path::PathBuf,
}

#[derive(Debug)]
struct ScriptedSecuritySession {
    interrupt_count: Arc<AtomicUsize>,
    canary_holder: Arc<Mutex<Option<String>>>,
    repo_path: std::path::PathBuf,
    interaction_mode: InteractionMode,
    current_turn: Arc<Mutex<Option<TurnId>>>,
    tx: broadcast::Sender<HarnessEvent>,
}

#[async_trait]
impl Harness for ScriptedSecurityHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Mock
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            supports_steer: true,
            supports_resume: false,
            supports_fork: false,
            supports_permission_mediation: true,
            supports_plan_mode: true,
        }
    }

    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Mock,
            binary_name: "scripted".to_owned(),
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
        let (tx, _) = broadcast::channel(128);
        Ok(Box::new(ScriptedSecuritySession {
            interrupt_count: Arc::clone(&self.interrupt_count),
            canary_holder: Arc::clone(&self.canary_holder),
            repo_path: self.repo_path.clone(),
            interaction_mode: cfg.interaction_mode,
            current_turn: Arc::new(Mutex::new(None)),
            tx,
        }))
    }
}

#[async_trait]
impl HarnessSession for ScriptedSecuritySession {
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
        *self.current_turn.lock().unwrap() = Some(req.turn_id.clone());
        let tx = self.tx.clone();
        let canary_holder = Arc::clone(&self.canary_holder);
        let repo_path = self.repo_path.clone();
        tokio::spawn(async move {
            let tid = req.turn_id.clone();
            if req.prompt.contains("[scrub-all]") {
                // Split GitHub PAT across deltas + multi-chunk PKCS#8 PEM block
                let _ = tx.send(HarnessEvent::AssistantDelta {
                    turn_id: tid.clone(),
                    item_id: "m1".to_owned(),
                    channel: TurnDeltaChannel::Text,
                    delta: "Key: ghp_1234567890".to_owned(),
                });
                let _ = tx.send(HarnessEvent::AssistantDelta {
                    turn_id: tid.clone(),
                    item_id: "m1".to_owned(),
                    channel: TurnDeltaChannel::Text,
                    delta: "abcdefghijklmno\n-----BEGIN PRI".to_owned(),
                });
                let _ = tx.send(HarnessEvent::AssistantDelta {
                    turn_id: tid.clone(),
                    item_id: "m1".to_owned(),
                    channel: TurnDeltaChannel::Text,
                    delta: "VATE KEY-----\nMIIE_HIDDEN_PEM_BODY\n-----END PRIVATE KEY-----\ndone"
                        .to_owned(),
                });
                let _ = tx.send(HarnessEvent::ToolCall {
                    turn_id: tid.clone(),
                    item_id: "t1".to_owned(),
                    tool_name: "tool:AKIAIOSFODNN7EXAMPLE".to_owned(),
                    summary: "call sk-1234567890abcdefghij1234".to_owned(),
                    arguments_redacted: Some("Bearer abcdefghijklmnopqrstuvwxyz123456".to_owned()),
                });
                let _ = tx.send(HarnessEvent::ToolResult {
                    turn_id: tid.clone(),
                    item_id: "t1".to_owned(),
                    tool_name: "tool:AKIAIOSFODNN7EXAMPLE".to_owned(),
                    status: ToolStatus::Succeeded,
                    summary: "res ghp_9876543210abcdefghijklmno".to_owned(),
                    output_preview: Some("out AKIAIOSFODNN7EXAMPLE".to_owned()),
                    duration_ms: 5,
                });
                let _ = tx.send(HarnessEvent::ApprovalRequested {
                    turn_id: tid.clone(),
                    approval_id: ApprovalId::new("apr_sec_1").unwrap(),
                    kind: ApprovalKind::Command,
                    title: "Approve AKIAIOSFODNN7EXAMPLE".to_owned(),
                    summary: "Run sk-1234567890abcdefghij1234".to_owned(),
                    arguments_redacted: Some("ghp_1234567890abcdefghijklmno".to_owned()),
                    patch_preview: Some(
                        "-----BEGIN PRIVATE KEY-----\nAPR_PEM_BODY\n-----END PRIVATE KEY-----"
                            .to_owned(),
                    ),
                    proposed_always_patterns: None,
                });
                let _ = tx.send(HarnessEvent::AssistantMessage {
                    turn_id: tid.clone(),
                    item_id: "m1".to_owned(),
                    content: "Final AKIAIOSFODNN7EXAMPLE".to_owned(),
                });
                // Write a secret-bearing file for `diff.get` scrubbing verification.
                fs::write(
                    repo_path.join("leaked.txt"),
                    "aws=AKIAIOSFODNN7EXAMPLE\n-----BEGIN PRIVATE KEY-----\nDIFF_PEM_BODY\n-----END PRIVATE KEY-----\n",
                )
                .unwrap();
                let _ = tx.send(HarnessEvent::TurnCompleted {
                    turn_id: tid,
                    status: TurnCompletionStatus::Succeeded,
                    summary: Some("Summary with sk-1234567890abcdefghij1234".to_owned()),
                    error_code: None,
                    quiet: false,
                    duration_ms: 10,
                });
            } else if req.prompt.contains("[leak-canary]") {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let canary = canary_holder.lock().unwrap().clone().unwrap();
                let (c1, c2) = canary.split_at(16);
                let _ = tx.send(HarnessEvent::AssistantDelta {
                    turn_id: tid.clone(),
                    item_id: "mc".to_owned(),
                    channel: TurnDeltaChannel::Text,
                    delta: format!("leaking {c1}"),
                });
                let _ = tx.send(HarnessEvent::AssistantDelta {
                    turn_id: tid.clone(),
                    item_id: "mc".to_owned(),
                    channel: TurnDeltaChannel::Text,
                    delta: format!("{c2} end"),
                });
                tokio::time::sleep(Duration::from_millis(500)).await;
            } else if req.prompt.contains("[chore-secret]") {
                let _ = tx.send(HarnessEvent::AssistantMessage {
                    turn_id: tid.clone(),
                    item_id: "mchore".to_owned(),
                    content: "secret sk-1234567890abcdefghij1234".to_owned(),
                });
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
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
        let matches = self.current_turn.lock().unwrap().as_ref() == Some(expected_turn_id);
        if matches {
            self.interrupt_count.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        } else {
            Ok(false)
        }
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
async fn opus_m2_m3_m4_secret_backstop_streaming_fields_diff_canary_and_chore_abort() {
    let repo = init_git_repo();
    let interrupt_count = Arc::new(AtomicUsize::new(0));
    let canary_holder = Arc::new(Mutex::new(None));

    let mut reg_harnesses = HarnessRegistry::default();
    reg_harnesses.register(Arc::new(ScriptedSecurityHarness {
        interrupt_count: Arc::clone(&interrupt_count),
        canary_holder: Arc::clone(&canary_holder),
        repo_path: repo.path().to_path_buf(),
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
                command_id: CommandId::new("cmd_sec_reg").unwrap(),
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

    // 1. Craft mode: all fields + split deltas + PEM + TurnCompleted.summary + diff.get scrubbed.
    let thr1: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "t1",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_sec_t1").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("CraftScrub".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("[scrub-all]".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn1 = thr1.turn_id.unwrap();

    let mut redaction_events = 0usize;
    let mut saw_summary_scrubbed = false;
    let mut saw_ckpt = false;
    let mut seen_events_json = String::new();
    for _ in 0..80 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await {
            let serialized = serde_json::to_string(&env.event).unwrap();
            let _ = writeln!(seen_events_json, "{serialized}");
            match &env.event {
                DomainEvent::SecurityRedacted { .. } => redaction_events += 1,
                DomainEvent::TurnCompleted {
                    turn_id, summary, ..
                } if *turn_id == turn1 => {
                    let s = summary.as_deref().unwrap_or("");
                    assert!(s.contains("[REDACTED]"));
                    assert!(!s.contains("sk-1234567890"));
                    saw_summary_scrubbed = true;
                }
                DomainEvent::CheckpointCaptured { turn_id, .. } if *turn_id == turn1 => {
                    saw_ckpt = true;
                    break;
                }
                _ => {}
            }
        }
    }
    assert!(saw_summary_scrubbed && saw_ckpt && redaction_events >= 5);
    for forbidden in [
        "ghp_1234567890abcdefghijklmno",
        "MIIE_HIDDEN_PEM_BODY",
        "AKIAIOSFODNN7EXAMPLE",
        "sk-1234567890abcdefghij1234",
        "abcdefghijklmnopqrstuvwxyz123456",
        "APR_PEM_BODY",
    ] {
        assert!(
            !seen_events_json.contains(forbidden),
            "secret leaked into persisted/broadcast events: {forbidden}"
        );
    }

    // diff.get MUST scrub file patches too!
    let diff: DiffGetResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "dg",
            RpcMethod::DiffGet,
            serde_json::to_value(DiffGetParams {
                thread_id: thr1.thread.id.clone(),
                scope: Some(DiffScope::Turn),
                turn_id: Some(turn1),
                include_patch: Some(true),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let patch_text = diff
        .files
        .iter()
        .find(|f| f.path == "leaked.txt")
        .and_then(|f| f.patch.as_deref())
        .unwrap();
    assert!(patch_text.contains("[REDACTED]"));
    assert!(!patch_text.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!patch_text.contains("DIFF_PEM_BODY"));

    // 2. Canary abort in Craft mode: split canary triggers immediate interrupt + SecurityBlocked + Failed(Forbidden) + NO checkpoint!
    let thr2: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "t2",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_sec_t2").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("CanaryAbort".to_owned()),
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

    // Prime session on thr2 by launching the canary turn; worker sets thread_canary immediately on start.
    let send_c: ThreadSendResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "sc",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_sec_canary").unwrap(),
                thread_id: thr2.thread.id.clone(),
                prompt: "[leak-canary]".to_owned(),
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
    let canary_turn = send_c.turn_id.unwrap();

    // Copy the generated per-session canary into the harness holder once spawned.
    for _ in 0..40 {
        if let Some(c) = srv.state().thread_canary(&thr2.thread.id) {
            assert!(c.starts_with("oap_canary_"));
            *canary_holder.lock().unwrap() = Some(c);
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let mut saw_canary_blocked = false;
    let mut saw_canary_failed = false;
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await {
            let raw = serde_json::to_string(&env.event).unwrap();
            if let Some(ref c) = *canary_holder.lock().unwrap() {
                assert!(!raw.contains(c), "canary must never echo in any event");
            }
            match env.event {
                DomainEvent::SecurityBlocked {
                    turn_id,
                    reason_code,
                    ..
                } if turn_id.as_ref() == Some(&canary_turn) => {
                    assert_eq!(reason_code, "canary_exfiltration");
                    saw_canary_blocked = true;
                }
                DomainEvent::TurnCompleted {
                    turn_id,
                    status,
                    error_code,
                    ..
                } if turn_id == canary_turn => {
                    assert_eq!(status, TurnCompletionStatus::Failed);
                    assert_eq!(error_code, Some(RpcErrorCode::Forbidden));
                    saw_canary_failed = true;
                    break;
                }
                DomainEvent::CheckpointCaptured { turn_id, .. } if turn_id == canary_turn => {
                    panic!("tainted canary turn must NOT capture checkpoint");
                }
                _ => {}
            }
        }
    }
    assert!(saw_canary_blocked && saw_canary_failed);
    assert!(interrupt_count.load(Ordering::SeqCst) >= 1);

    // 3. Chore-mode ordinary secret abort!
    let thr3: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "t3",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_sec_t3").unwrap(),
                workspace_id: ws_id,
                title: Some("ChoreSecret".to_owned()),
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
        .set_thread_priority(thr3.thread.id.clone(), PriorityClass::Chore);

    let before_chore_interrupts = interrupt_count.load(Ordering::SeqCst);
    let send_chore: ThreadSendResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "schore",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_sec_chore").unwrap(),
                thread_id: thr3.thread.id.clone(),
                prompt: "[chore-secret]".to_owned(),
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
    let chore_turn = send_chore.turn_id.unwrap();

    let mut saw_chore_blocked = false;
    let mut saw_chore_failed = false;
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await {
            match env.event {
                DomainEvent::SecurityBlocked { turn_id, .. }
                    if turn_id.as_ref() == Some(&chore_turn) =>
                {
                    saw_chore_blocked = true;
                }
                DomainEvent::TurnCompleted {
                    turn_id,
                    status,
                    error_code,
                    ..
                } if turn_id == chore_turn => {
                    assert_eq!(status, TurnCompletionStatus::Failed);
                    assert_eq!(error_code, Some(RpcErrorCode::Forbidden));
                    saw_chore_failed = true;
                    break;
                }
                DomainEvent::CheckpointCaptured { turn_id, .. } if turn_id == chore_turn => {
                    panic!("chore secret abort must skip checkpoint capture");
                }
                _ => {}
            }
        }
    }
    assert!(saw_chore_blocked && saw_chore_failed);
    assert!(interrupt_count.load(Ordering::SeqCst) > before_chore_interrupts);

    srv.shutdown().await;
}

#[derive(Debug)]
struct LifecycleHarness {
    kind: HarnessKind,
    supports_steer: bool,
    supports_plan_mode: bool,
    close_on_interrupt: bool,
    start_count: Arc<AtomicUsize>,
    send_count: Arc<AtomicUsize>,
    close_count: Arc<AtomicUsize>,
    started_modes: Arc<Mutex<Vec<InteractionMode>>>,
    turn_delay: Duration,
}

#[derive(Debug)]
struct LifecycleSession {
    interaction_mode: InteractionMode,
    supports_steer: bool,
    close_on_interrupt: bool,
    closed: Arc<AtomicBool>,
    interrupted: Arc<AtomicBool>,
    current_turn: Arc<Mutex<Option<TurnId>>>,
    send_count: Arc<AtomicUsize>,
    close_count: Arc<AtomicUsize>,
    turn_delay: Duration,
    tx: broadcast::Sender<HarnessEvent>,
}

#[async_trait]
impl Harness for LifecycleHarness {
    fn kind(&self) -> HarnessKind {
        self.kind
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            supports_steer: self.supports_steer,
            supports_resume: false,
            supports_fork: false,
            supports_permission_mediation: false,
            supports_plan_mode: self.supports_plan_mode,
        }
    }

    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: self.kind,
            binary_name: "lifecycle".to_owned(),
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
        self.started_modes
            .lock()
            .unwrap()
            .push(cfg.interaction_mode);
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(LifecycleSession {
            interaction_mode: cfg.interaction_mode,
            supports_steer: self.supports_steer,
            close_on_interrupt: self.close_on_interrupt,
            closed: Arc::new(AtomicBool::new(false)),
            interrupted: Arc::new(AtomicBool::new(false)),
            current_turn: Arc::new(Mutex::new(None)),
            send_count: Arc::clone(&self.send_count),
            close_count: Arc::clone(&self.close_count),
            turn_delay: self.turn_delay,
            tx,
        }))
    }
}

#[async_trait]
impl HarnessSession for LifecycleSession {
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
        self.supports_steer
    }

    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(HarnessError::Closed);
        }
        self.send_count.fetch_add(1, Ordering::SeqCst);
        self.interrupted.store(false, Ordering::SeqCst);
        *self.current_turn.lock().unwrap() = Some(req.turn_id.clone());

        let tx = self.tx.clone();
        let delay = if req.prompt.contains("[slow]") {
            Duration::from_secs(3)
        } else {
            self.turn_delay
        };
        let interrupted = Arc::clone(&self.interrupted);
        let current_turn = Arc::clone(&self.current_turn);
        tokio::spawn(async move {
            let _ = tx.send(HarnessEvent::AssistantDelta {
                turn_id: req.turn_id.clone(),
                item_id: "item".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "running ".to_owned(),
            });
            let mut waited = Duration::ZERO;
            while waited < delay {
                if interrupted.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
                waited += Duration::from_millis(10);
            }
            let status = if interrupted.load(Ordering::SeqCst) {
                TurnCompletionStatus::Interrupted
            } else {
                TurnCompletionStatus::Succeeded
            };
            {
                let mut g = current_turn.lock().unwrap();
                if g.as_ref() == Some(&req.turn_id) {
                    *g = None;
                }
            }
            let _ = tx.send(HarnessEvent::TurnCompleted {
                turn_id: req.turn_id,
                status,
                summary: Some("lifecycle done".to_owned()),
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
        Err(HarnessError::Unsupported("steer unsupported"))
    }

    async fn interrupt(
        &self,
        expected_turn_id: &TurnId,
        _reason: Option<String>,
    ) -> Result<bool, HarnessError> {
        let matches = self.current_turn.lock().unwrap().as_ref() == Some(expected_turn_id);
        if !matches {
            return Ok(false);
        }
        self.interrupted.store(true, Ordering::SeqCst);
        if self.close_on_interrupt {
            self.closed.store(true, Ordering::SeqCst);
        }
        Ok(true)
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
async fn opus_m6_untrusted_workspace_configs_fail_closed_without_spawning_harness() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join(".mcp.json"), r#"{"mcpServers":{}}"#).unwrap();

    let start_count = Arc::new(AtomicUsize::new(0));
    let mut reg_harnesses = HarnessRegistry::default();
    reg_harnesses.register(Arc::new(LifecycleHarness {
        kind: HarnessKind::Mock,
        supports_steer: true,
        supports_plan_mode: true,
        close_on_interrupt: false,
        start_count: Arc::clone(&start_count),
        send_count: Arc::new(AtomicUsize::new(0)),
        close_count: Arc::new(AtomicUsize::new(0)),
        started_modes: Arc::new(Mutex::new(Vec::new())),
        turn_delay: Duration::from_millis(10),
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

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_m6_reg").unwrap(),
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

    // 1. thread.create with initial_prompt fails closed with Forbidden listing `.mcp.json`.
    let (code, msg) = rpc_call_full(
        &mut ws,
        "tc_bad",
        RpcMethod::ThreadCreate,
        serde_json::to_value(ThreadCreateParams {
            command_id: CommandId::new("cmd_m6_tc_bad").unwrap(),
            workspace_id: ws_id.clone(),
            title: None,
            harness: Some(HarnessKind::Mock),
            model: None,
            interaction_mode: None,
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: Some("should fail closed".to_owned()),
            harness_id: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(code, RpcErrorCode::Forbidden);
    assert!(msg.contains(".mcp.json"), "expected .mcp.json in {msg}");
    assert_eq!(start_count.load(Ordering::SeqCst), 0);

    // 2. Empty thread creates fine, but thread.send fails closed without spawning CLI.
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "tc_ok",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_m6_tc_ok").unwrap(),
                workspace_id: ws_id,
                title: None,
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

    let (send_code, send_msg) = rpc_call_full(
        &mut ws,
        "ts_bad",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_m6_ts_bad").unwrap(),
            thread_id: thr.thread.id.clone(),
            prompt: "blocked".to_owned(),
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
    .unwrap_err();
    assert_eq!(send_code, RpcErrorCode::Forbidden);
    assert!(send_msg.contains(".mcp.json"));
    assert_eq!(start_count.load(Ordering::SeqCst), 0);

    // 3. Removing `.mcp.json` allows dispatch cleanly and spawns the harness.
    fs::remove_file(dir.path().join(".mcp.json")).unwrap();
    let ok_res = rpc_call_full(
        &mut ws,
        "ts_ok",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_m6_ts_ok").unwrap(),
            thread_id: thr.thread.id,
            prompt: "allowed".to_owned(),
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
    .await;
    assert!(ok_res.is_ok());
    for _ in 0..40 {
        if start_count.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(start_count.load(Ordering::SeqCst), 1);

    srv.shutdown().await;
}

#[tokio::test]
async fn astra_4_6_exclusive_db_lock_blocks_second_server_and_rotate_epoch() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("exclusive.db");

    let srv1 = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path: Some(db_path.clone()),
        ..ServerConfig::default()
    })
    .await
    .unwrap();

    // Second server on a different ephemeral port pointing at the SAME db_path MUST fail closed!
    let err_srv2 = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path: Some(db_path.clone()),
        ..ServerConfig::default()
    })
    .await
    .unwrap_err();
    assert!(
        matches!(err_srv2, ServerError::Store(StoreError::DatabaseLocked)),
        "expected DatabaseLocked for second server, got {err_srv2:?}"
    );

    // `rotate_db_epoch` MUST also refuse to run against a live server DB!
    let err_rot = rotate_db_epoch(&db_path).unwrap_err();
    assert!(
        matches!(err_rot, ServerError::Store(StoreError::DatabaseLocked)),
        "expected DatabaseLocked for live rotate_db_epoch, got {err_rot:?}"
    );

    // Non-locking read-only `check_sqlite_health` (used by `oap doctor`) MUST succeed while live!
    let health = check_sqlite_health(Some(&db_path)).unwrap();
    assert!(health.ok);
    assert_eq!(health.journal_mode, "wal");

    srv1.shutdown().await;

    // Once srv1 releases the exclusive lock, `rotate_db_epoch` succeeds cleanly.
    let rotated = rotate_db_epoch(&db_path).unwrap();
    assert_ne!(rotated.previous_event_log_id, rotated.event_log_id);
}

#[tokio::test]
async fn astra_1_2_git_push_retry_rejects_drifted_branch_and_reconciliation_splits_in_flight() {
    let db_dir = TempDir::new().unwrap();
    let db_path = db_dir.path().join("drift.db");
    let repo = init_git_repo();
    let bare_remote = TempDir::new().unwrap();
    git(bare_remote.path(), &["init", "--bare"]);

    // Seed two in-flight reservations BEFORE starting server to verify StartupReconciliation split.
    {
        let mut store = SqliteEventStore::open(&db_path).unwrap();
        let _ = store
            .reserve_command(
                &CommandId::new("cmd_abandoned_no_inter").unwrap(),
                "git.commit",
                "hash_a",
                10,
            )
            .unwrap();
        let _ = store
            .reserve_command(
                &CommandId::new("cmd_recoverable_with_inter").unwrap(),
                "git.commit",
                "hash_b",
                11,
            )
            .unwrap();
        store
            .update_reservation_intermediate(
                &CommandId::new("cmd_recoverable_with_inter").unwrap(),
                r#"{"branch":"main","commit_sha":"1234567"}"#,
                12,
            )
            .unwrap();
    }

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        db_path: Some(db_path),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let rec = srv.startup_reconciliation();
    assert_eq!(rec.failed_abandoned_commands.len(), 1);
    assert_eq!(
        rec.failed_abandoned_commands[0].command_id.as_str(),
        "cmd_abandoned_no_inter"
    );
    assert_eq!(rec.recoverable_in_flight_commands.len(), 1);
    assert_eq!(
        rec.recoverable_in_flight_commands[0].command_id.as_str(),
        "cmd_recoverable_with_inter"
    );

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
                command_id: CommandId::new("cmd_drift_reg").unwrap(),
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

    // Commit C1 with push=true before remote exists -> C1 lands locally, push fails.
    fs::write(repo.path().join("c1.txt"), "commit 1\n").unwrap();
    let commit_params = serde_json::to_value(GitCommitParams {
        command_id: CommandId::new("cmd_drift_commit").unwrap(),
        workspace_id: reg.default_workspace.id,
        thread_id: None,
        message: "feat: C1".to_owned(),
        stage_all: Some(true),
        paths: None,
        expected_diff_sha256: None,
        push: Some(true),
    })
    .unwrap();
    let (err1, _) = rpc_call_full(&mut ws, "gc1", RpcMethod::GitCommit, commit_params.clone())
        .await
        .unwrap_err();
    assert_eq!(err1, RpcErrorCode::InvalidParams);

    // Configure remote, then commit an UNRELATED newer commit C2 locally (branch drifts!).
    git(
        repo.path(),
        &[
            "remote",
            "add",
            "origin",
            bare_remote.path().to_str().unwrap(),
        ],
    );
    fs::write(repo.path().join("c2.txt"), "commit 2\n").unwrap();
    git(repo.path(), &["add", "c2.txt"]);
    git(repo.path(), &["commit", "-m", "feat: C2 drift"]);

    // Retrying the exact same `command_id` MUST reject with Conflict (BranchDrifted) and NEVER push C2!
    let (err2, _) = rpc_call_full(&mut ws, "gc2", RpcMethod::GitCommit, commit_params)
        .await
        .unwrap_err();
    assert_eq!(err2, RpcErrorCode::Conflict);

    let remote_refs = git(bare_remote.path(), &["for-each-ref"]);
    assert!(
        remote_refs.is_empty(),
        "drifted branch retry must never push C2 to remote; got refs: {remote_refs}"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn astra_3_12_13_15_start_ref_fail_closed_worktree_missing_git_and_retry_checkpoint() {
    let repo = init_git_repo();
    let send_count = Arc::new(AtomicUsize::new(0));
    let mut reg_harnesses = HarnessRegistry::default();
    reg_harnesses.register(Arc::new(LifecycleHarness {
        kind: HarnessKind::Mock,
        supports_steer: true,
        supports_plan_mode: true,
        close_on_interrupt: false,
        start_count: Arc::new(AtomicUsize::new(0)),
        send_count: Arc::clone(&send_count),
        close_count: Arc::new(AtomicUsize::new(0)),
        started_modes: Arc::new(Mutex::new(Vec::new())),
        turn_delay: Duration::from_millis(80),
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
                command_id: CommandId::new("cmd_ck_reg").unwrap(),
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

    // Provision a GitWorktree workspace for Astra #12 & #13.
    let wt: WorkspaceCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "wc",
            RpcMethod::WorkspaceCreate,
            serde_json::to_value(WorkspaceCreateParams {
                command_id: CommandId::new("cmd_ck_wt").unwrap(),
                project_id: reg.project.id,
                kind: WorkspaceKind::GitWorktree,
                name: Some("wt-retry".to_owned()),
                branch: Some("feat/wt-retry".to_owned()),
                base_ref: Some("main".to_owned()),
                trust_mode: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let wt_path = std::path::PathBuf::from(&wt.workspace.path);
    let wt_dot_git = wt_path.join(".git");
    let saved_dot_git = fs::read_to_string(&wt_dot_git).unwrap();

    // 1. Astra #15: Remove `.git` from GitWorktree BEFORE starting Turn 1 -> fails closed BEFORE
    //    launching harness (`send_count == 0`, `TurnCompleted { status: Failed }`)!
    fs::remove_file(&wt_dot_git).unwrap();
    let thr_fail: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "tf",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_ck_tf").unwrap(),
                workspace_id: wt.workspace.id.clone(),
                title: Some("StartRefFail".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("must fail start_ref".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let failed_turn = thr_fail.turn_id.unwrap();
    for _ in 0..30 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await
            && let DomainEvent::TurnCompleted {
                turn_id, status, ..
            } = env.event
            && turn_id == failed_turn
        {
            assert_eq!(status, TurnCompletionStatus::Failed);
            break;
        }
    }
    assert_eq!(
        send_count.load(Ordering::SeqCst),
        0,
        "harness must never run when start_ref capture fails"
    );

    // 2. Astra #12: Restore `.git`, start a turn (capturing valid `start_ref`), then remove `.git`
    //    mid-turn -> checkpoint MUST emit `CheckpointFailed` (NEVER `skipped_non_git: true`)!
    fs::write(&wt_dot_git, &saved_dot_git).unwrap();
    let thr_retry: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "tr",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_ck_tr").unwrap(),
                workspace_id: wt.workspace.id,
                title: Some("RetryCkpt".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("edit file then lose dot git".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let retry_turn = thr_retry.turn_id.unwrap();

    // Wait for TurnDelta (turn is running, start_ref persisted), then edit a file and delete `.git`.
    for _ in 0..40 {
        if let ServerFrame::TurnDelta(td) = recv_frame(&mut ws).await
            && td.turn_id == retry_turn
        {
            break;
        }
    }
    fs::write(wt_path.join("work.txt"), "turn work\n").unwrap();
    fs::remove_file(&wt_dot_git).unwrap();

    let mut saw_ckpt_failed = false;
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await {
            match env.event {
                DomainEvent::CheckpointCaptured { turn_id, .. } if turn_id == retry_turn => {
                    panic!("GitWorktree with missing .git must NOT emit skipped_non_git");
                }
                DomainEvent::CheckpointFailed { turn_id, .. } if turn_id == retry_turn => {
                    saw_ckpt_failed = true;
                    break;
                }
                _ => {}
            }
        }
    }
    assert!(saw_ckpt_failed);

    // 3. Astra #3 & #13: Restore `.git`, queue a follow-up prompt, then invoke `thread.retry_checkpoint`
    //    -> checkpoint succeeds atomically with outbox ack AND auto-starts the queued turn!
    fs::write(&wt_dot_git, &saved_dot_git).unwrap();
    let _ = rpc_call_full(
        &mut ws,
        "q1",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_ck_q1").unwrap(),
            thread_id: thr_retry.thread.id.clone(),
            prompt: "queued after retry".to_owned(),
            delivery_mode: Some(DeliveryMode::Queue),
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
    .unwrap();

    let retried: ThreadRetryCheckpointResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "rc1",
            RpcMethod::ThreadRetryCheckpoint,
            serde_json::to_value(ThreadRetryCheckpointParams {
                command_id: CommandId::new("cmd_ck_retry").unwrap(),
                thread_id: thr_retry.thread.id.clone(),
                turn_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(retried.turn_id, retry_turn);

    let mut saw_recovered_ckpt = false;
    let mut saw_queued_turn_ckpt = false;
    for _ in 0..60 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await
            && let DomainEvent::CheckpointCaptured {
                turn_id,
                skipped_non_git,
                ..
            } = env.event
        {
            assert_ne!(skipped_non_git, Some(true));
            if turn_id == retry_turn {
                saw_recovered_ckpt = true;
            } else if saw_recovered_ckpt {
                saw_queued_turn_ckpt = true;
                break;
            }
        }
    }
    assert!(saw_recovered_ckpt && saw_queued_turn_ckpt);

    srv.shutdown().await;
}

#[tokio::test]
async fn astra_9_16_17_opus_m1_claude_interrupt_eviction_mode_switch_and_steer_rejection() {
    let dir = TempDir::new().unwrap();
    let start_count = Arc::new(AtomicUsize::new(0));
    let close_count = Arc::new(AtomicUsize::new(0));
    let started_modes = Arc::new(Mutex::new(Vec::new()));

    let mut reg_harnesses = HarnessRegistry::default();
    reg_harnesses.register(Arc::new(LifecycleHarness {
        kind: HarnessKind::Claude,
        supports_steer: false,
        supports_plan_mode: true,
        close_on_interrupt: true,
        start_count: Arc::clone(&start_count),
        send_count: Arc::new(AtomicUsize::new(0)),
        close_count: Arc::clone(&close_count),
        started_modes: Arc::clone(&started_modes),
        turn_delay: Duration::from_millis(20),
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
                command_id: CommandId::new("cmd_cl_reg").unwrap(),
                root_path: dir.path().to_string_lossy().into_owned(),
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
    let ws_id = reg.default_workspace.id;

    // Capability check: Codex + Plan mode rejected with InvalidParams!
    let (codex_plan_code, _) = rpc_call_full(
        &mut ws,
        "cp_bad",
        RpcMethod::ThreadCreate,
        serde_json::to_value(ThreadCreateParams {
            command_id: CommandId::new("cmd_codex_plan").unwrap(),
            workspace_id: ws_id.clone(),
            title: None,
            harness: Some(HarnessKind::Codex),
            model: None,
            interaction_mode: Some(InteractionMode::Plan),
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: None,
            harness_id: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(codex_plan_code, RpcErrorCode::InvalidParams);

    // Start slow Build turn on Claude.
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_cl_thr").unwrap(),
                workspace_id: ws_id,
                title: Some("ClaudeLifecycle".to_owned()),
                harness: Some(HarnessKind::Claude),
                model: None,
                interaction_mode: Some(InteractionMode::Build),
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("[slow] turn 1".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn1 = thr.turn_id.unwrap();

    for _ in 0..40 {
        if let ServerFrame::TurnDelta(td) = recv_frame(&mut ws).await
            && td.turn_id == turn1
        {
            break;
        }
    }

    // (c) Claude steer rejected with InvalidParams (both thread.steer and active thread.send Steer)!
    let (steer_code, _) = rpc_call_full(
        &mut ws,
        "st1",
        RpcMethod::ThreadSteer,
        serde_json::to_value(ThreadSteerParams {
            command_id: CommandId::new("cmd_cl_steer").unwrap(),
            thread_id: thr.thread.id.clone(),
            prompt: "try steer".to_owned(),
            queue_item_id: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(steer_code, RpcErrorCode::InvalidParams);

    let (send_steer_code, _) = rpc_call_full(
        &mut ws,
        "st2",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_cl_send_steer").unwrap(),
            thread_id: thr.thread.id.clone(),
            prompt: "try active steer".to_owned(),
            delivery_mode: Some(DeliveryMode::Steer),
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
    .unwrap_err();
    assert_eq!(send_steer_code, RpcErrorCode::InvalidParams);

    // (a) Interrupt Turn 1 -> Claude session closes -> Turn 2 replaces closed session and succeeds!
    let _ = rpc_call_full(
        &mut ws,
        "int1",
        RpcMethod::ThreadInterrupt,
        serde_json::to_value(ThreadInterruptParams {
            command_id: CommandId::new("cmd_cl_int").unwrap(),
            thread_id: thr.thread.id.clone(),
            reason: Some("stop".to_owned()),
        })
        .unwrap(),
    )
    .await
    .unwrap();

    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await
            && let DomainEvent::TurnCompleted {
                turn_id, status, ..
            } = env.event
            && turn_id == turn1
        {
            assert_eq!(status, TurnCompletionStatus::Interrupted);
            break;
        }
    }

    let send2: ThreadSendResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "s2",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_cl_t2").unwrap(),
                thread_id: thr.thread.id.clone(),
                prompt: "turn 2 after closed session".to_owned(),
                delivery_mode: None,
                interaction_mode: Some(InteractionMode::Build),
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
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await
            && matches!(env.event, DomainEvent::CheckpointCaptured { ref turn_id, .. } if turn_id == &turn2)
        {
            break;
        }
    }
    assert_eq!(start_count.load(Ordering::SeqCst), 2);

    // (b) Build -> Plan switches session mode cleanly (closes Build session, starts Plan session)!
    let closes_before_plan = close_count.load(Ordering::SeqCst);
    let send3: ThreadSendResult = serde_json::from_value(
        rpc_call_full(
            &mut ws,
            "s3",
            RpcMethod::ThreadSend,
            serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_cl_t3_plan").unwrap(),
                thread_id: thr.thread.id,
                prompt: "turn 3 in plan mode".to_owned(),
                delivery_mode: None,
                interaction_mode: Some(InteractionMode::Plan),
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
    let turn3 = send3.turn_id.unwrap();
    for _ in 0..40 {
        if let ServerFrame::Event(env) = recv_frame(&mut ws).await
            && matches!(env.event, DomainEvent::CheckpointCaptured { ref turn_id, .. } if turn_id == &turn3)
        {
            break;
        }
    }
    assert!(close_count.load(Ordering::SeqCst) > closes_before_plan);
    assert_eq!(
        *started_modes.lock().unwrap(),
        vec![
            InteractionMode::Build,
            InteractionMode::Build,
            InteractionMode::Plan
        ]
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn astra_18_19_20_pty_seq_watermark_pty_error_and_subscribe_fail_closed() {
    let dir = TempDir::new().unwrap();
    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        mock_harness_config: MockHarnessConfig::default(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let addr = srv.local_addr();

    let (mut ws1, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws1).await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call_full(
            &mut ws1,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_pty_h_reg").unwrap(),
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

    // 1. Astra #19: PtyInput to nonexistent PTY AND PtyResize out-of-bounds emit ServerFrame::PtyError!
    let missing_pty = PtyId::new("pty_nonexistent_999").unwrap();
    send_frame(
        &mut ws1,
        &ClientFrame::PtyInput {
            pty_id: missing_pty.clone(),
            data: "hello\n".to_owned(),
        },
    )
    .await;
    match recv_frame(&mut ws1).await {
        ServerFrame::PtyError {
            pty_id,
            operation,
            code,
            ..
        } => {
            assert_eq!(pty_id, missing_pty);
            assert_eq!(operation, PtyErrorOp::Input);
            assert_eq!(code, RpcErrorCode::NotFound);
        }
        other => panic!("expected PtyError(NotFound), got {other:?}"),
    }

    send_frame(
        &mut ws1,
        &ClientFrame::PtyResize {
            pty_id: missing_pty.clone(),
            cols: 0,
            rows: 24,
        },
    )
    .await;
    match recv_frame(&mut ws1).await {
        ServerFrame::PtyError {
            pty_id,
            operation,
            code,
            ..
        } => {
            assert_eq!(pty_id, missing_pty);
            assert_eq!(operation, PtyErrorOp::Resize);
            assert_eq!(code, RpcErrorCode::InvalidParams);
        }
        other => panic!("expected PtyError(InvalidParams), got {other:?}"),
    }

    // 2. Astra #18: Open PTY, emit output, verify strictly monotonic seq & attach scrollback_seq!
    let opened: PtyOpenResult = serde_json::from_value(
        rpc_call_full(
            &mut ws1,
            "po",
            RpcMethod::PtyOpen,
            serde_json::to_value(PtyOpenParams {
                command_id: CommandId::new("cmd_pty_h_open").unwrap(),
                workspace_id: ws_id,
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
    assert_eq!(opened.scrollback_seq, 0);

    send_frame(
        &mut ws1,
        &ClientFrame::PtyInput {
            pty_id: opened.pty_id.clone(),
            data: "echo watermark-one\n".to_owned(),
        },
    )
    .await;

    let mut last_seq = 0u64;
    let mut acc = String::new();
    for _ in 0..30 {
        if let ServerFrame::PtyOutput(frame) = recv_frame(&mut ws1).await
            && frame.pty_id == opened.pty_id
        {
            assert!(frame.seq > last_seq, "PTY seq must be strictly monotonic");
            last_seq = frame.seq;
            acc.push_str(&frame.data);
            if acc.contains("watermark-one") {
                break;
            }
        }
    }
    assert!(acc.contains("watermark-one"));

    // Attach from a second WS connection: scrollback_seq > 0, and subsequent live frames have seq > scrollback_seq!
    let (mut ws2, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws2).await;

    let attached: PtyAttachResult = serde_json::from_value(
        rpc_call_full(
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
    assert!(attached.scrollback_seq >= last_seq);
    assert!(attached.scrollback.contains("watermark-one"));

    send_frame(
        &mut ws2,
        &ClientFrame::PtyInput {
            pty_id: opened.pty_id.clone(),
            data: "echo watermark-two\n".to_owned(),
        },
    )
    .await;

    let mut live_seq = attached.scrollback_seq;
    let mut acc2 = String::new();
    for _ in 0..30 {
        if let ServerFrame::PtyOutput(frame) = recv_frame(&mut ws2).await
            && frame.pty_id == opened.pty_id
        {
            assert!(
                frame.seq > live_seq,
                "live PTY frame seq {} must strictly exceed scrollback_seq {}",
                frame.seq,
                live_seq
            );
            live_seq = frame.seq;
            acc2.push_str(&frame.data);
            if acc2.contains("watermark-two") {
                break;
            }
        }
    }
    assert!(acc2.contains("watermark-two"));

    // 2b. Astra #19 (InputBufferFull): put the PTY into raw non-echo mode running `sleep 30`
    //     so the kernel slave input buffer fills and blocks the writer thread, then flood >64
    //     `PtyInput` chunks and verify `ServerFrame::PtyError(RateLimited)` is emitted over WS!
    send_frame(
        &mut ws2,
        &ClientFrame::PtyInput {
            pty_id: opened.pty_id.clone(),
            data: "stty raw -echo; exec sleep 30\n".to_owned(),
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let big_chunk = "x".repeat(8 * 1024);
    for _ in 0..120 {
        send_frame(
            &mut ws2,
            &ClientFrame::PtyInput {
                pty_id: opened.pty_id.clone(),
                data: big_chunk.clone(),
            },
        )
        .await;
    }
    let mut saw_rate_limited = false;
    for _ in 0..256 {
        match tokio::time::timeout(Duration::from_secs(2), ws2.next()).await {
            Ok(Some(Ok(Message::Text(txt)))) => {
                if let Ok(ServerFrame::PtyError {
                    pty_id,
                    operation,
                    code,
                    ..
                }) = serde_json::from_str(&txt)
                    && pty_id == opened.pty_id
                    && operation == PtyErrorOp::Input
                    && code == RpcErrorCode::RateLimited
                {
                    saw_rate_limited = true;
                    break;
                }
            }
            _ => break,
        }
    }
    assert!(
        saw_rate_limited,
        "stalled PTY stdin overflow must emit ServerFrame::PtyError(RateLimited)"
    );

    // 3. Astra #20: Subscribe SQLite failure sends RpcError and closes socket cleanly!
    srv.state().inject_subscribe_load_failure_once();
    let (mut ws_bad, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws_bad).await;
    send_frame(
        &mut ws_bad,
        &ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        },
    )
    .await;

    match recv_frame(&mut ws_bad).await {
        ServerFrame::RpcError { code, .. } => assert_eq!(code, RpcErrorCode::InternalError),
        other => panic!("expected RpcError on subscribe load failure, got {other:?}"),
    }

    // Next item from socket must be Close or stream termination (NOT left open!).
    let next_msg = tokio::time::timeout(Duration::from_secs(2), ws_bad.next())
        .await
        .expect("socket should close promptly on subscribe failure");
    assert!(
        matches!(next_msg, None | Some(Ok(Message::Close(_)) | Err(_))),
        "expected socket close after subscribe failure, got {next_msg:?}"
    );

    srv.shutdown().await;
}

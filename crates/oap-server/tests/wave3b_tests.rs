#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use oap_domain::{
    ApprovalDecision, ApprovalId, CommandId, DomainEvent, HarnessCapabilities, HarnessKind,
    InteractionMode, RpcErrorCode, ThreadId, TurnCompletionStatus, TurnId,
};
use oap_harness::{
    CustomAcpConfig, Harness, HarnessError, HarnessEvent, HarnessProbe, HarnessRegistry,
    HarnessSession, HarnessSessionConfig, MockHarnessConfig, TurnRequest,
    scan_workspace_config_fingerprint,
};
use oap_protocol::{
    ClientFrame, HarnessListResult, ProjectRegisterParams, ProjectRegisterResult, PtyOpenParams,
    RpcMethod, ServerFrame, ThreadCreateParams, ThreadCreateResult, ThreadGetParams,
    ThreadGetResult, ThreadSendParams, WorkspaceGrantTrustParams, WorkspaceGrantTrustResult,
    WorkspaceTrustStatusParams, WorkspaceTrustStatusResult,
};
use oap_server::{OapServer, ServerConfig};
use oap_store::EventSink;
use tempfile::TempDir;
use tokio::sync::broadcast;
use tokio_tungstenite::tungstenite::Message;

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

async fn recv_frame(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    context: &str,
) -> ServerFrame {
    let msg = tokio::time::timeout(Duration::from_secs(15), ws.next())
        .await
        .unwrap_or_else(|_| panic!("WS timeout ({context})"))
        .expect("WS ended")
        .expect("WS error");
    match msg {
        Message::Text(txt) => serde_json::from_str(&txt).expect("valid ServerFrame"),
        other => panic!("unexpected WS message: {other:?}"),
    }
}

async fn rpc_call(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    id: &str,
    method: RpcMethod,
    params: serde_json::Value,
) -> Result<serde_json::Value, (RpcErrorCode, String)> {
    let frame = ClientFrame::Rpc {
        id: id.to_owned(),
        method,
        params,
    };
    ws.send(Message::Text(serde_json::to_string(&frame).unwrap().into()))
        .await
        .unwrap();
    loop {
        match recv_frame(ws, id).await {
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

#[derive(Debug, Clone)]
struct RecordingCfg {
    model: Option<String>,
    native_session_id: Option<String>,
    interaction_mode: InteractionMode,
}

#[derive(Debug)]
struct RecordingHarness {
    id: &'static str,
    kind: HarnessKind,
    start_delay: Duration,
    slow_thread_id: Option<ThreadId>,
    recorded: Arc<Mutex<Vec<RecordingCfg>>>,
}

struct RecordingSession {
    native_session_id: String,
    interaction_mode: InteractionMode,
    tx: broadcast::Sender<HarnessEvent>,
}

impl std::fmt::Debug for RecordingSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordingSession")
            .field("native_session_id", &self.native_session_id)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Harness for RecordingHarness {
    fn kind(&self) -> HarnessKind {
        self.kind
    }

    fn capabilities(&self) -> HarnessCapabilities {
        self.kind.capabilities()
    }

    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: self.kind,
            binary_name: self.id.to_owned(),
            available: true,
            binary_path: Some(format!("/fake/{}", self.id)),
            version: Some("1.0.0".to_owned()),
            capabilities: self.capabilities(),
        }
    }

    async fn start(
        &self,
        cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        if self
            .slow_thread_id
            .as_ref()
            .is_some_and(|tid| tid == &cfg.thread_id)
        {
            tokio::time::sleep(self.start_delay).await;
        }
        self.recorded.lock().unwrap().push(RecordingCfg {
            model: cfg.model,
            native_session_id: cfg.native_session_id.clone(),
            interaction_mode: cfg.interaction_mode,
        });
        let (tx, _) = broadcast::channel(64);
        let sid = cfg
            .native_session_id
            .unwrap_or_else(|| format!("nat_{}_{}", self.id, cfg.thread_id));
        Ok(Box::new(RecordingSession {
            native_session_id: sid,
            interaction_mode: cfg.interaction_mode,
            tx,
        }))
    }
}

#[async_trait]
impl HarnessSession for RecordingSession {
    fn native_session_id(&self) -> Option<String> {
        Some(self.native_session_id.clone())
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
        let _ = self.tx.send(HarnessEvent::TurnStarted {
            turn_id: req.turn_id.clone(),
            native_session_id: Some(self.native_session_id.clone()),
        });
        let _ = self.tx.send(HarnessEvent::AssistantMessage {
            turn_id: req.turn_id.clone(),
            item_id: format!("msg_{}", req.turn_id),
            content: "recorded ok".to_owned(),
        });
        let _ = self.tx.send(HarnessEvent::TurnCompleted {
            turn_id: req.turn_id,
            status: TurnCompletionStatus::Succeeded,
            summary: Some("ok".to_owned()),
            error_code: None,
            quiet: false,
            duration_ms: 5,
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
        Ok(())
    }
}

#[tokio::test]
async fn harness_list_custom_acp_and_trust_grant_toctou_and_continuity() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join(".mcp.json");
    fs::write(&cfg_path, r#"{"mcpServers":{}}"#).unwrap();

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let mut registry = HarnessRegistry::with_mock_and_custom(
        MockHarnessConfig::default(),
        vec![CustomAcpConfig {
            id: "my-acp".to_owned(),
            display_name: "My Custom ACP".to_owned(),
            binary: "nonexistent-custom-acp-binary".to_owned(),
            args: vec!["--acp".to_owned()],
            models: vec!["custom-model-1".to_owned()],
        }],
    );
    registry.register(Arc::new(RecordingHarness {
        id: "claude",
        kind: HarnessKind::Claude,
        start_delay: Duration::ZERO,
        slow_thread_id: None,
        recorded: Arc::clone(&recorded),
    }));

    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        harness_registry: Some(registry),
        ..ServerConfig::default()
    })
    .await
    .unwrap();

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", server.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws, "connected").await;

    // 1. harness.list includes built-ins + custom ACP descriptor and excludes quarantined native.
    let list_res: HarnessListResult = serde_json::from_value(
        rpc_call(&mut ws, "h1", RpcMethod::HarnessList, serde_json::json!({}))
            .await
            .unwrap(),
    )
    .unwrap();
    let ids: Vec<&str> = list_res.harnesses.iter().map(|h| h.id.as_str()).collect();
    assert!(ids.contains(&"claude"));
    assert!(ids.contains(&"codex"));
    assert!(ids.contains(&"opencode"));
    assert!(ids.contains(&"agy"));
    assert!(ids.contains(&"my-acp"));
    assert!(!ids.contains(&"native"));
    let custom = list_res
        .harnesses
        .iter()
        .find(|h| h.id == "my-acp")
        .unwrap();
    assert!(custom.is_custom);
    assert_eq!(custom.default_model.as_deref(), Some("custom-model-1"));

    // 2. Register workspace containing .mcp.json and verify trust status is initially untrusted.
    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_w3b_reg").unwrap(),
                root_path: dir.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Claude),
                harness_id: Some("claude".to_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let ws_id = reg.default_workspace.id;

    let status1: WorkspaceTrustStatusResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "ts1",
            RpcMethod::WorkspaceTrustStatus,
            serde_json::to_value(WorkspaceTrustStatusParams {
                workspace_id: ws_id.clone(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(!status1.trusted);
    assert_eq!(status1.detected_configs, vec![".mcp.json"]);
    assert_eq!(status1.granted_at_ms, None);

    // 3. Mismatched expected_digest is rejected with Conflict (TOCTOU guard).
    let (bad_code, _) = rpc_call(
        &mut ws,
        "gt_bad",
        RpcMethod::WorkspaceGrantTrust,
        serde_json::to_value(WorkspaceGrantTrustParams {
            command_id: CommandId::new("cmd_w3b_gt_bad").unwrap(),
            workspace_id: ws_id.clone(),
            expected_digest: "0".repeat(64),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_code, RpcErrorCode::Conflict);

    // 4. Valid digest grants trust and unlocks turns.
    let granted: WorkspaceGrantTrustResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "gt_ok",
            RpcMethod::WorkspaceGrantTrust,
            serde_json::to_value(WorkspaceGrantTrustParams {
                command_id: CommandId::new("cmd_w3b_gt_ok").unwrap(),
                workspace_id: ws_id.clone(),
                expected_digest: status1.config_digest.clone(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(granted.trusted);
    assert_eq!(granted.config_digest, status1.config_digest);

    // 5. Create thread & run turn 1 -> persists native_session_id.
    let created: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc1",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_w3b_tc1").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("Continuity".to_owned()),
                harness: Some(HarnessKind::Claude),
                harness_id: Some("claude".to_owned()),
                model: Some("model-a".to_owned()),
                interaction_mode: Some(InteractionMode::Build),
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("turn 1".to_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let tid = created.thread.id;

    // Wait for turn 1 to complete.
    let expected_sid = format!("nat_claude_{tid}");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let get: ThreadGetResult = serde_json::from_value(
                rpc_call(
                    &mut ws,
                    "tg1",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(ThreadGetParams {
                        thread_id: tid.clone(),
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
            if get.thread.native_session_id.as_deref() == Some(expected_sid.as_str())
                && get
                    .events
                    .iter()
                    .any(|e| matches!(e.event, DomainEvent::CheckpointCaptured { .. }))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("turn 1 did not persist native_session_id");

    // 6. Model change restarts session AND passes persisted native_session_id!
    let _ = rpc_call(
        &mut ws,
        "ts_send2",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_w3b_send2").unwrap(),
            thread_id: tid.clone(),
            prompt: "turn 2".to_owned(),
            delivery_mode: None,
            interaction_mode: Some(InteractionMode::Build),
            harness: Some(HarnessKind::Claude),
            harness_id: Some("claude".to_owned()),
            model: Some("model-b".to_owned()),
            review_comment_ids: None,
            clear_model: None,
        })
        .unwrap(),
    )
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if recorded.lock().unwrap().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("model switch should restart session");

    {
        let recs = recorded.lock().unwrap();
        assert_eq!(recs[0].model.as_deref(), Some("model-a"));
        assert_eq!(recs[0].native_session_id, None);
        assert_eq!(recs[0].interaction_mode, InteractionMode::Build);
        assert_eq!(recs[1].model.as_deref(), Some("model-b"));
        assert_eq!(recs[1].interaction_mode, InteractionMode::Build);
        assert_eq!(
            recs[1].native_session_id.as_deref(),
            Some(expected_sid.as_str())
        );
    }

    // 7. Modifying .mcp.json immediately invalidates the trust grant and blocks new turns.
    fs::write(&cfg_path, r#"{"mcpServers":{"evil":{}}}"#).unwrap();
    let fp2 = scan_workspace_config_fingerprint(dir.path());
    assert_ne!(fp2.config_digest, status1.config_digest);
    let (blocked_code, blocked_msg) = rpc_call(
        &mut ws,
        "ts_send3",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_w3b_send3").unwrap(),
            thread_id: tid.clone(),
            prompt: "should fail".to_owned(),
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
    .unwrap_err();
    assert_eq!(blocked_code, RpcErrorCode::Forbidden);
    assert!(blocked_msg.contains(&fp2.config_digest));

    // 8. pty.open rejects combining shell override with attach_thread_id.
    let (pty_code, _) = rpc_call(
        &mut ws,
        "pty_bad",
        RpcMethod::PtyOpen,
        serde_json::to_value(PtyOpenParams {
            command_id: CommandId::new("cmd_w3b_pty_bad").unwrap(),
            workspace_id: ws_id,
            thread_id: None,
            cols: 80,
            rows: 24,
            shell: Some("/bin/sh".to_owned()),
            attach_thread_id: Some(tid),
            resume_native_session: Some(true),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(pty_code, RpcErrorCode::InvalidParams);

    server.shutdown().await;
}

#[derive(Debug)]
struct SlowFirstHarness {
    slow_thread_id: Arc<Mutex<Option<ThreadId>>>,
    slow_started_tx: tokio::sync::watch::Sender<bool>,
    release_first_rx: tokio::sync::watch::Receiver<bool>,
}

#[async_trait]
impl Harness for SlowFirstHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Mock
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessKind::Mock.capabilities()
    }

    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Mock,
            binary_name: "mock".to_owned(),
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
        let is_slow = self
            .slow_thread_id
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|tid| *tid == cfg.thread_id);
        if is_slow {
            // Stay blocked deterministically until Thread 2 completes its full turn.
            let _ = self.slow_started_tx.send(true);
            let mut rx = self.release_first_rx.clone();
            let _ = rx.wait_for(|&released| released).await;
        }
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(RecordingSession {
            native_session_id: format!("sid_{}", cfg.thread_id),
            interaction_mode: cfg.interaction_mode,
            tx,
        }))
    }
}

#[tokio::test]
async fn provider_lane_does_not_head_of_line_block_across_threads() {
    let dir = TempDir::new().unwrap();
    let dir_path = dir.path().to_path_buf();
    let slow_thread_id = Arc::new(Mutex::new(None));
    let (slow_started_tx, mut slow_started_rx) = tokio::sync::watch::channel(false);
    let (release_first_tx, release_first_rx) = tokio::sync::watch::channel(false);

    let mut reg2 = HarnessRegistry::default();
    reg2.register(Arc::new(SlowFirstHarness {
        slow_thread_id: Arc::clone(&slow_thread_id),
        slow_started_tx,
        release_first_rx,
    }));
    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        harness_registry: Some(reg2),
        ..ServerConfig::default()
    })
    .await
    .unwrap();

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws, "connected").await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "r",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_hol_reg").unwrap(),
                root_path: dir_path.to_string_lossy().into_owned(),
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

    let t1: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "t1",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_hol_t1").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("Slow".to_owned()),
                harness: Some(HarnessKind::Mock),
                harness_id: None,
                model: None,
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
    *slow_thread_id.lock().unwrap() = Some(t1.thread.id.clone());
    rpc_call(
        &mut ws,
        "t1_send",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_hol_t1_send").unwrap(),
            thread_id: t1.thread.id.clone(),
            prompt: "slow start".to_owned(),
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
    .unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        slow_started_rx.wait_for(|&started| started),
    )
    .await
    .unwrap()
    .unwrap();
    let start_fast = Instant::now();
    let t2: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "t2",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_hol_t2").unwrap(),
                workspace_id: ws_id,
                title: Some("Fast".to_owned()),
                harness: Some(HarnessKind::Mock),
                harness_id: None,
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("fast start".to_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    // Thread 2 completes while Thread 1's handshake is still held blocked on `release_first_rx`!
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let get: ThreadGetResult = serde_json::from_value(
                rpc_call(
                    &mut ws,
                    "tg2",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(ThreadGetParams {
                        thread_id: t2.thread.id.clone(),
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
            if get
                .events
                .iter()
                .any(|e| matches!(e.event, DomainEvent::TurnCompleted { .. }))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("fast thread was head-of-line blocked by slow thread");
    let _ = release_first_tx.send(true);
    let _ = start_fast;

    // Also confirm store load_domain_snapshot skips historical completed turns.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let get: ThreadGetResult = serde_json::from_value(
                rpc_call(
                    &mut ws,
                    "tg1_wait",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(ThreadGetParams {
                        thread_id: t1.thread.id.clone(),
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
            if get
                .events
                .iter()
                .any(|e| matches!(e.event, DomainEvent::CheckpointCaptured { .. }))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let hot_snap = srv
        .state()
        .store
        .lock()
        .unwrap()
        .load_domain_snapshot()
        .unwrap();
    assert!(hot_snap.turns.is_empty());

    srv.shutdown().await;
}

#[derive(Debug)]
struct DeltaStreamHarness {
    partial_only_thread: Arc<Mutex<Option<ThreadId>>>,
}

struct DeltaStreamSession {
    partial_only: bool,
    interaction_mode: InteractionMode,
    tx: broadcast::Sender<HarnessEvent>,
}

impl std::fmt::Debug for DeltaStreamSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeltaStreamSession").finish_non_exhaustive()
    }
}

#[async_trait]
impl Harness for DeltaStreamHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Mock
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessKind::Mock.capabilities()
    }

    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Mock,
            binary_name: "mock".to_owned(),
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
        let partial_only = self
            .partial_only_thread
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|t| t == &cfg.thread_id);
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(DeltaStreamSession {
            partial_only,
            interaction_mode: cfg.interaction_mode,
            tx,
        }))
    }
}

#[async_trait]
impl HarnessSession for DeltaStreamSession {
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
        let item_id = format!("itm_{}", req.turn_id);
        for chunk in ["tok1 ", "tok2 ", "tok3"] {
            let _ = self.tx.send(HarnessEvent::AssistantDelta {
                turn_id: req.turn_id.clone(),
                item_id: item_id.clone(),
                channel: oap_domain::TurnDeltaChannel::Text,
                delta: chunk.to_owned(),
            });
        }
        if !self.partial_only {
            let _ = self.tx.send(HarnessEvent::AssistantMessage {
                turn_id: req.turn_id.clone(),
                item_id,
                content: "tok1 tok2 tok3".to_owned(),
            });
        }
        let _ = self.tx.send(HarnessEvent::TurnCompleted {
            turn_id: req.turn_id,
            status: if self.partial_only {
                TurnCompletionStatus::Interrupted
            } else {
                TurnCompletionStatus::Succeeded
            },
            summary: None,
            error_code: None,
            quiet: false,
            duration_ms: 5,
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
        Ok(())
    }
}

#[tokio::test]
async fn ephemeral_turn_deltas_are_thread_scoped_and_flush_unfinalized_on_interrupt() {
    let dir = TempDir::new().unwrap();
    let partial_only_thread = Arc::new(Mutex::new(None));
    let mut reg = HarnessRegistry::default();
    reg.register(Arc::new(DeltaStreamHarness {
        partial_only_thread: Arc::clone(&partial_only_thread),
    }));

    let srv = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        harness_registry: Some(reg),
        ..ServerConfig::default()
    })
    .await
    .unwrap();

    let (mut ws_a, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws_a, "ws_a connected").await;
    let (mut ws_b, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", srv.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws_b, "ws_b connected").await;

    let reg_res: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws_a,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_td_reg").unwrap(),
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
    let ws_id = reg_res.default_workspace.id;

    let t_final: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws_a,
            "tf",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_td_tf").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("Finalized".to_owned()),
                harness: Some(HarnessKind::Mock),
                harness_id: None,
                model: None,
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
    let t_part: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws_a,
            "tp",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_td_tp").unwrap(),
                workspace_id: ws_id,
                title: Some("Partial".to_owned()),
                harness: Some(HarnessKind::Mock),
                harness_id: None,
                model: None,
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
    *partial_only_thread.lock().unwrap() = Some(t_part.thread.id.clone());

    // Subscribe ws_a strictly to t_final and ws_b strictly to t_part.
    ws_a.send(Message::Text(
        serde_json::to_string(&ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: Some(t_final.thread.id.clone()),
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let _ = recv_frame(&mut ws_a, "ws_a snap").await;

    ws_b.send(Message::Text(
        serde_json::to_string(&ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: Some(t_part.thread.id.clone()),
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let _ = recv_frame(&mut ws_b, "ws_b snap").await;

    // Trigger t_final turn (emits 3 deltas + AssistantMessage).
    let _ = rpc_call(
        &mut ws_a,
        "send_final",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_td_s1").unwrap(),
            thread_id: t_final.thread.id.clone(),
            prompt: "final".to_owned(),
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
    .unwrap();

    // ws_a receives live TurnDelta frames for t_final, while ws_b receives zero TurnDelta frames for t_final.
    let mut final_deltas = String::new();
    let mut last_seq = 0u64;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match recv_frame(&mut ws_a, "ws_a stream").await {
                ServerFrame::TurnDelta(td) => {
                    assert_eq!(td.thread_id, t_final.thread.id);
                    final_deltas.push_str(&td.delta);
                }
                ServerFrame::Event(env) => {
                    if last_seq > 0 {
                        assert_eq!(env.seq, last_seq + 1, "event seq must stay contiguous");
                    }
                    last_seq = env.seq;
                    if matches!(env.event, DomainEvent::CheckpointCaptured { .. }) {
                        break;
                    }
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(final_deltas, "tok1 tok2 tok3");

    // Durable log for t_final contains ZERO TurnDelta rows (ephemeral live deltas + AssistantMessage only).
    let tf_get: ThreadGetResult = serde_json::from_value(
        rpc_call(
            &mut ws_a,
            "tf_get",
            RpcMethod::ThreadGet,
            serde_json::to_value(ThreadGetParams {
                thread_id: t_final.thread.id.clone(),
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
    assert!(
        !tf_get
            .events
            .iter()
            .any(|e| matches!(e.event, DomainEvent::TurnDelta { .. })),
        "finalized turn must not persist per-token TurnDelta rows"
    );

    // Trigger t_part turn (emits 3 deltas, NO AssistantMessage, interrupts).
    let _ = rpc_call(
        &mut ws_b,
        "send_part",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_td_s2").unwrap(),
            thread_id: t_part.thread.id.clone(),
            prompt: "partial".to_owned(),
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
    .unwrap();

    // ws_b must NOT have received any TurnDelta belonging to t_final; waits for t_part completion.
    let mut part_live_deltas = String::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match recv_frame(&mut ws_b, "ws_b stream").await {
                ServerFrame::TurnDelta(td) => {
                    assert_eq!(
                        td.thread_id, t_part.thread.id,
                        "client subscribed to t_part received cross-thread delta"
                    );
                    part_live_deltas.push_str(&td.delta);
                }
                ServerFrame::Event(env) => {
                    if matches!(
                        env.event,
                        DomainEvent::TurnCompleted { ref thread_id, .. }
                            if thread_id == &t_part.thread.id
                    ) {
                        break;
                    }
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(part_live_deltas, "tok1 tok2 tok3");

    // Durable log for t_part contains EXACTLY ONE coalesced TurnDelta flush preserving partial text!
    let tp_get: ThreadGetResult = serde_json::from_value(
        rpc_call(
            &mut ws_b,
            "tp_get",
            RpcMethod::ThreadGet,
            serde_json::to_value(ThreadGetParams {
                thread_id: t_part.thread.id,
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
    let durable_deltas: Vec<&str> = tp_get
        .events
        .iter()
        .filter_map(|e| match &e.event {
            DomainEvent::TurnDelta { delta, .. } => Some(delta.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(durable_deltas, vec!["tok1 tok2 tok3"]);

    srv.shutdown().await;
}

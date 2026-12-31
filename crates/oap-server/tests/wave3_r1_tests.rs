#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use oap_domain::{
    ApprovalDecision, ApprovalId, CommandId, DeliveryMode, DomainEvent, HarnessCapabilities,
    HarnessKind, InteractionMode, MessageRole, RpcErrorCode, ToolStatus, TurnCompletionStatus,
    TurnDeltaChannel, TurnId,
};
use oap_harness::{
    Harness, HarnessError, HarnessEvent, HarnessProbe, HarnessRegistry, HarnessSession,
    HarnessSessionConfig, MockHarnessConfig, TurnRequest,
};
use oap_protocol::{
    ClientFrame, ProjectRegisterParams, ProjectRegisterResult, PtyOpenParams, RpcMethod,
    ServerFrame, ThreadCreateParams, ThreadCreateResult, ThreadGetParams, ThreadGetResult,
    ThreadRevertParams, ThreadSendParams,
};
use oap_server::{OapServer, ServerConfig};
use tempfile::TempDir;
use tokio::sync::{Notify, broadcast};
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
struct RecordedStart {
    harness: &'static str,
    native_session_id: Option<String>,
}

struct FlexibleHarness {
    id: &'static str,
    kind: HarnessKind,
    starts: Arc<Mutex<Vec<RecordedStart>>>,
    steers: Arc<Mutex<Vec<String>>>,
    fail_resume_once: Arc<AtomicUsize>,
    start_entered: Option<Arc<Notify>>,
    start_release: Option<Arc<Notify>>,
    hold_turn_release: Option<Arc<Notify>>,
    turn_started: Option<Arc<Notify>>,
    interleaved_segments: bool,
}

impl std::fmt::Debug for FlexibleHarness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlexibleHarness")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

struct FlexibleSession {
    native_session_id: String,
    interaction_mode: InteractionMode,
    steers: Arc<Mutex<Vec<String>>>,
    hold_turn_release: Option<Arc<Notify>>,
    turn_started: Option<Arc<Notify>>,
    interleaved_segments: bool,
    tx: broadcast::Sender<HarnessEvent>,
}

impl std::fmt::Debug for FlexibleSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlexibleSession")
            .field("native_session_id", &self.native_session_id)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Harness for FlexibleHarness {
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
            binary_path: None,
            version: Some("test-1.0".to_owned()),
            capabilities: self.capabilities(),
        }
    }

    async fn start(
        &self,
        cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        self.starts.lock().unwrap().push(RecordedStart {
            harness: self.id,
            native_session_id: cfg.native_session_id.clone(),
        });
        if let Some(ref entered) = self.start_entered {
            entered.notify_waiters();
        }
        if let Some(ref release) = self.start_release {
            release.notified().await;
        }
        if cfg.native_session_id.is_some() && self.fail_resume_once.swap(0, Ordering::SeqCst) > 0 {
            return Err(HarnessError::SessionNotFound(
                "stale native session rejected",
            ));
        }
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(FlexibleSession {
            native_session_id: format!("nat_{}_{}", self.id, cfg.thread_id),
            interaction_mode: cfg.interaction_mode,
            steers: Arc::clone(&self.steers),
            hold_turn_release: self.hold_turn_release.clone(),
            turn_started: self.turn_started.clone(),
            interleaved_segments: self.interleaved_segments,
            tx,
        }))
    }
}

#[async_trait]
impl HarnessSession for FlexibleSession {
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
        self.steers
            .lock()
            .unwrap()
            .push(format!("send_turn:{}", req.prompt));
        let _ = self.tx.send(HarnessEvent::TurnStarted {
            turn_id: req.turn_id.clone(),
            native_session_id: Some(self.native_session_id.clone()),
        });
        if let Some(ref started) = self.turn_started {
            started.notify_waiters();
        }
        if self.interleaved_segments {
            let _ = self.tx.send(HarnessEvent::AssistantDelta {
                turn_id: req.turn_id.clone(),
                item_id: "acp_seg_1".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "first segment".to_owned(),
            });
            let _ = self.tx.send(HarnessEvent::ToolCall {
                turn_id: req.turn_id.clone(),
                item_id: "tool_1".to_owned(),
                tool_name: "read".to_owned(),
                summary: "Read file".to_owned(),
                arguments_redacted: None,
            });
            let _ = self.tx.send(HarnessEvent::ToolResult {
                turn_id: req.turn_id.clone(),
                item_id: "tool_1".to_owned(),
                tool_name: "read".to_owned(),
                status: ToolStatus::Succeeded,
                summary: "ok".to_owned(),
                output_preview: None,
                duration_ms: 5,
            });
            let _ = self.tx.send(HarnessEvent::AssistantDelta {
                turn_id: req.turn_id.clone(),
                item_id: "acp_seg_2".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "final answer".to_owned(),
            });
            let _ = self.tx.send(HarnessEvent::TurnCompleted {
                turn_id: req.turn_id,
                status: TurnCompletionStatus::Succeeded,
                summary: None,
                error_code: None,
                quiet: false,
                duration_ms: 10,
            });
            return Ok(());
        }
        if let Some(release) = self.hold_turn_release.clone() {
            let tx = self.tx.clone();
            let tid = req.turn_id;
            tokio::spawn(async move {
                release.notified().await;
                let _ = tx.send(HarnessEvent::AssistantMessage {
                    turn_id: tid.clone(),
                    item_id: format!("msg_{tid}"),
                    content: "done after hold".to_owned(),
                });
                let _ = tx.send(HarnessEvent::TurnCompleted {
                    turn_id: tid,
                    status: TurnCompletionStatus::Succeeded,
                    summary: None,
                    error_code: None,
                    quiet: false,
                    duration_ms: 5,
                });
            });
            return Ok(());
        }
        let _ = self.tx.send(HarnessEvent::AssistantMessage {
            turn_id: req.turn_id.clone(),
            item_id: format!("msg_{}", req.turn_id),
            content: "ok".to_owned(),
        });
        let _ = self.tx.send(HarnessEvent::TurnCompleted {
            turn_id: req.turn_id,
            status: TurnCompletionStatus::Succeeded,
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
        prompt: String,
    ) -> Result<bool, HarnessError> {
        self.steers.lock().unwrap().push(format!("steer:{prompt}"));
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

async fn wait_for_turn_checkpoint(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    thread_id: &oap_domain::ThreadId,
    expected_checkpoints: usize,
) -> ThreadGetResult {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let get: ThreadGetResult = serde_json::from_value(
                rpc_call(
                    ws,
                    "tg_wait",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(ThreadGetParams {
                        thread_id: thread_id.clone(),
                        after_seq: None,
                        before_seq: None,
                        tail: Some(true),
                        limit: Some(100),
                    })
                    .unwrap(),
                )
                .await
                .unwrap(),
            )
            .unwrap();
            let count = get
                .events
                .iter()
                .filter(|e| matches!(e.event, DomainEvent::CheckpointCaptured { .. }))
                .count();
            if count >= expected_checkpoints {
                return get;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("timed out waiting for checkpoint")
}

#[tokio::test]
async fn harness_switch_validates_target_capabilities_clears_session_id_and_preserves_queue_harness()
 {
    let dir = TempDir::new().unwrap();
    let starts = Arc::new(Mutex::new(Vec::new()));
    let hold_release = Arc::new(Notify::new());
    let turn_started = Arc::new(Notify::new());

    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(FlexibleHarness {
        id: "claude",
        kind: HarnessKind::Claude,
        starts: Arc::clone(&starts),
        steers: Arc::new(Mutex::new(Vec::new())),
        fail_resume_once: Arc::new(AtomicUsize::new(0)),
        start_entered: None,
        start_release: None,
        hold_turn_release: Some(Arc::clone(&hold_release)),
        turn_started: Some(Arc::clone(&turn_started)),
        interleaved_segments: false,
    }));
    registry.register(Arc::new(FlexibleHarness {
        id: "codex",
        kind: HarnessKind::Codex,
        starts: Arc::clone(&starts),
        steers: Arc::new(Mutex::new(Vec::new())),
        fail_resume_once: Arc::new(AtomicUsize::new(0)),
        start_entered: None,
        start_release: None,
        hold_turn_release: None,
        turn_started: None,
        interleaved_segments: false,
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

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_r1_reg").unwrap(),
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

    // 1. Empty Claude thread in Plan mode rejects switching to Codex (Codex lacks Plan mode).
    let plan_thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc_plan",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r1_tc_plan").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("Plan thread".to_owned()),
                harness: Some(HarnessKind::Claude),
                harness_id: Some("claude".to_owned()),
                model: None,
                interaction_mode: Some(InteractionMode::Plan),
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
    let (code, msg) = rpc_call(
        &mut ws,
        "send_plan_codex",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r1_plan_switch").unwrap(),
            thread_id: plan_thr.thread.id,
            prompt: "switch to codex in plan mode".to_owned(),
            delivery_mode: Some(DeliveryMode::Steer),
            interaction_mode: None,
            harness: None,
            harness_id: Some("codex".to_owned()),
            model: None,
            review_comment_ids: None,
            clear_model: None,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(code, RpcErrorCode::InvalidParams);
    assert!(msg.contains("plan"), "unexpected error message: {msg}");

    // 2. Build thread on Claude holds turn 1; queueing a prompt with `harness_id: "codex"`
    // preserves `harness_id` on `QueuedTurn` and switches cleanly to Codex with `native_session_id: None`.
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc_build",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r1_tc_build").unwrap(),
                workspace_id: ws_id,
                title: Some("Switch thread".to_owned()),
                harness: Some(HarnessKind::Claude),
                harness_id: Some("claude".to_owned()),
                model: None,
                interaction_mode: Some(InteractionMode::Build),
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("claude turn 1".to_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let tid = thr.thread.id;
    tokio::time::timeout(Duration::from_secs(5), turn_started.notified())
        .await
        .unwrap();

    rpc_call(
        &mut ws,
        "send_q_codex",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r1_q_codex").unwrap(),
            thread_id: tid.clone(),
            prompt: "queued codex turn 2".to_owned(),
            delivery_mode: Some(DeliveryMode::Queue),
            interaction_mode: None,
            harness: None,
            harness_id: Some("codex".to_owned()),
            model: None,
            review_comment_ids: None,
            clear_model: None,
        })
        .unwrap(),
    )
    .await
    .unwrap();

    let mid: ThreadGetResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tg_mid",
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
    assert_eq!(
        mid.thread
            .queue
            .first()
            .and_then(|q| q.harness_id.as_deref()),
        Some("codex")
    );

    hold_release.notify_waiters();
    let after = wait_for_turn_checkpoint(&mut ws, &tid, 2).await;
    assert_eq!(after.thread.harness, HarnessKind::Codex);
    assert_eq!(after.thread.harness_id.as_deref(), Some("codex"));
    assert_eq!(
        after.thread.native_session_id.as_deref(),
        Some(format!("nat_codex_{tid}").as_str())
    );

    let recorded = starts.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].harness, "claude");
    assert_eq!(recorded[0].native_session_id, None);
    assert_eq!(recorded[1].harness, "codex");
    assert_eq!(
        recorded[1].native_session_id, None,
        "switching from claude to codex must NEVER leak claude's native_session_id"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn revert_clears_native_session_id_and_stale_resume_retries_fresh_with_system_note() {
    let dir = TempDir::new().unwrap();
    let starts = Arc::new(Mutex::new(Vec::new()));
    let fail_resume_once = Arc::new(AtomicUsize::new(0));

    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(FlexibleHarness {
        id: "claude",
        kind: HarnessKind::Claude,
        starts: Arc::clone(&starts),
        steers: Arc::new(Mutex::new(Vec::new())),
        fail_resume_once: Arc::clone(&fail_resume_once),
        start_entered: None,
        start_release: None,
        hold_turn_release: None,
        turn_started: None,
        interleaved_segments: false,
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

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_r1_rev_reg").unwrap(),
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

    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r1_rev_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Revert test".to_owned()),
                harness: Some(HarnessKind::Claude),
                harness_id: Some("claude".to_owned()),
                model: None,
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
    let tid = thr.thread.id;
    let t1_state = wait_for_turn_checkpoint(&mut ws, &tid, 1).await;
    let t1_id = t1_state.thread.latest_turn_id.clone().unwrap();
    assert!(t1_state.thread.native_session_id.is_some());

    // Chat-only revert clears `native_session_id`.
    rpc_call(
        &mut ws,
        "rev",
        RpcMethod::ThreadRevert,
        serde_json::to_value(ThreadRevertParams {
            command_id: CommandId::new("cmd_r1_rev").unwrap(),
            thread_id: tid.clone(),
            target_turn_id: t1_id,
            restore_files: false,
        })
        .unwrap(),
    )
    .await
    .unwrap();

    let after_rev: ThreadGetResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tg_rev",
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
    assert_eq!(after_rev.thread.native_session_id, None);

    // Send turn 2 (starts fresh because revert cleared `native_session_id`), then force a stale
    // resume failure on turn 3 via model switch (which restarts the live session with saved ID).
    rpc_call(
        &mut ws,
        "send2",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r1_rev_t2").unwrap(),
            thread_id: tid.clone(),
            prompt: "turn 2".to_owned(),
            delivery_mode: Some(DeliveryMode::Steer),
            interaction_mode: None,
            harness: None,
            harness_id: None,
            model: Some("model-a".to_owned()),
            review_comment_ids: None,
            clear_model: None,
        })
        .unwrap(),
    )
    .await
    .unwrap();
    let _ = wait_for_turn_checkpoint(&mut ws, &tid, 2).await;

    fail_resume_once.store(1, Ordering::SeqCst);
    rpc_call(
        &mut ws,
        "send3",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r1_rev_t3").unwrap(),
            thread_id: tid.clone(),
            prompt: "turn 3 stale fallback".to_owned(),
            delivery_mode: Some(DeliveryMode::Steer),
            interaction_mode: None,
            harness: None,
            harness_id: None,
            model: Some("model-b".to_owned()),
            review_comment_ids: None,
            clear_model: None,
        })
        .unwrap(),
    )
    .await
    .unwrap();
    let after_t3 = wait_for_turn_checkpoint(&mut ws, &tid, 3).await;
    assert!(
        after_t3.events.iter().any(|e| matches!(
            &e.event,
            DomainEvent::TurnMessage {
                role: MessageRole::System,
                content,
                ..
            } if content.contains("fresh session")
        )),
        "expected system notice after stale resume fallback, got: {:?}",
        after_t3.events
    );
    let recorded = starts.lock().unwrap().clone();
    assert_eq!(recorded[1].native_session_id, None);
    assert!(recorded[2].native_session_id.is_some());
    assert_eq!(recorded[3].native_session_id, None);

    server.shutdown().await;
}

#[tokio::test]
async fn interleaved_acp_text_tool_text_persists_in_chronological_order() {
    let dir = TempDir::new().unwrap();
    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register_named(
        "opencode",
        Arc::new(FlexibleHarness {
            id: "opencode",
            kind: HarnessKind::Acp,
            starts: Arc::new(Mutex::new(Vec::new())),
            steers: Arc::new(Mutex::new(Vec::new())),
            fail_resume_once: Arc::new(AtomicUsize::new(0)),
            start_entered: None,
            start_release: None,
            hold_turn_release: None,
            turn_started: None,
            interleaved_segments: true,
        }),
    );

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

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_r1_acp_reg").unwrap(),
                root_path: dir.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Acp),
                harness_id: Some("opencode".to_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r1_acp_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("ACP order".to_owned()),
                harness: Some(HarnessKind::Acp),
                harness_id: Some("opencode".to_owned()),
                model: None,
                interaction_mode: Some(InteractionMode::Build),
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("go".to_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    let done = wait_for_turn_checkpoint(&mut ws, &thr.thread.id, 1).await;
    let pos_seg1 = done
        .events
        .iter()
        .position(|e| matches!(&e.event, DomainEvent::TurnDelta { item_id, .. } if item_id == "acp_seg_1"))
        .expect("missing acp_seg_1");
    let pos_tool = done
        .events
        .iter()
        .position(
            |e| matches!(&e.event, DomainEvent::ToolStarted { item_id, .. } if item_id == "tool_1"),
        )
        .expect("missing tool_1");
    let pos_seg2 = done
        .events
        .iter()
        .position(|e| matches!(&e.event, DomainEvent::TurnDelta { item_id, .. } if item_id == "acp_seg_2"))
        .expect("missing acp_seg_2");
    assert!(
        pos_seg1 < pos_tool && pos_tool < pos_seg2,
        "expected seg1 ({pos_seg1}) < tool ({pos_tool}) < seg2 ({pos_seg2})"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn steer_during_session_startup_waits_and_succeeds() {
    let dir = TempDir::new().unwrap();
    let steers = Arc::new(Mutex::new(Vec::new()));
    let start_entered = Arc::new(Notify::new());
    let start_release = Arc::new(Notify::new());
    let hold_release = Arc::new(Notify::new());

    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(FlexibleHarness {
        id: "codex",
        kind: HarnessKind::Codex,
        starts: Arc::new(Mutex::new(Vec::new())),
        steers: Arc::clone(&steers),
        fail_resume_once: Arc::new(AtomicUsize::new(0)),
        start_entered: Some(Arc::clone(&start_entered)),
        start_release: Some(Arc::clone(&start_release)),
        hold_turn_release: Some(Arc::clone(&hold_release)),
        turn_started: None,
        interleaved_segments: false,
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

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_r1_st_reg").unwrap(),
                root_path: dir.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Codex),
                harness_id: Some("codex".to_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r1_st_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Steer startup".to_owned()),
                harness: Some(HarnessKind::Codex),
                harness_id: Some("codex".to_owned()),
                model: None,
                interaction_mode: Some(InteractionMode::Build),
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("start slow".to_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();

    // Wait deterministically until `adapter.start()` is blocked inside startup.
    tokio::time::timeout(Duration::from_secs(5), start_entered.notified())
        .await
        .unwrap();

    // Queue a steer while startup is still in flight.
    rpc_call(
        &mut ws,
        "steer",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r1_st_steer").unwrap(),
            thread_id: thr.thread.id.clone(),
            prompt: "correction while starting".to_owned(),
            delivery_mode: Some(DeliveryMode::Steer),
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

    // Release startup and verify the steer arrives instead of failing permanently.
    tokio::task::yield_now().await;
    start_release.notify_waiters();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if steers
                .lock()
                .unwrap()
                .iter()
                .any(|s| s == "steer:correction while starting")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("steer must wait for startup and be delivered");
    let order = steers.lock().unwrap().clone();
    let send_pos = order
        .iter()
        .position(|s| s == "send_turn:start slow")
        .expect("send_turn must be recorded");
    let steer_pos = order
        .iter()
        .position(|s| s == "steer:correction while starting")
        .expect("steer must be recorded");
    assert!(
        send_pos < steer_pos,
        "send_turn ({send_pos}) must precede steer ({steer_pos}): {order:?}"
    );
    hold_release.notify_waiters();

    server.shutdown().await;
}

#[tokio::test]
async fn pty_open_attach_thread_fails_closed_on_untrusted_pi_mcp_config() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join(".pi")).unwrap();
    fs::write(dir.path().join(".pi/mcp.json"), r#"{"mcpServers":{}}"#).unwrap();

    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ws", server.local_addr()))
        .await
        .unwrap();
    let _ = recv_frame(&mut ws, "connected").await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_r1_pty_reg").unwrap(),
                root_path: dir.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Pi),
                harness_id: Some("pi".to_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r1_pty_tc").unwrap(),
                workspace_id: reg.default_workspace.id.clone(),
                title: Some("Pi thread".to_owned()),
                harness: Some(HarnessKind::Pi),
                harness_id: Some("pi".to_owned()),
                model: None,
                interaction_mode: Some(InteractionMode::Build),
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

    let (code, msg) = rpc_call(
        &mut ws,
        "pty_attach",
        RpcMethod::PtyOpen,
        serde_json::to_value(PtyOpenParams {
            command_id: CommandId::new("cmd_r1_pty_open").unwrap(),
            workspace_id: reg.default_workspace.id,
            thread_id: None,
            cols: 80,
            rows: 24,
            shell: None,
            attach_thread_id: Some(thr.thread.id),
            resume_native_session: Some(true),
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(code, RpcErrorCode::Forbidden);
    assert!(msg.contains(".pi/mcp.json"), "got: {msg}");

    server.shutdown().await;
}

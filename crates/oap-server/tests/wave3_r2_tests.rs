#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use oap_domain::{
    ApprovalDecision, ApprovalId, CommandId, DeliveryMode, DomainEvent, HarnessCapabilities,
    HarnessKind, InteractionMode, MessageRole, PtyPurpose, RpcErrorCode, ToolStatus,
    TurnCompletionStatus, TurnDeltaChannel, TurnId,
};
use oap_harness::{
    ClaudeHarness, Harness, HarnessError, HarnessEvent, HarnessProbe, HarnessRegistry,
    HarnessSession, HarnessSessionConfig, MockHarnessConfig, TurnRequest,
};
use oap_protocol::{
    ClientFrame, ProjectRegisterParams, ProjectRegisterResult, PtyAttachParams, PtyAttachResult,
    PtyListParams, PtyListResult, PtyOpenParams, PtyOpenResult, RpcMethod, ServerFrame,
    ThreadCreateParams, ThreadCreateResult, ThreadGetParams, ThreadGetResult, ThreadSendParams,
    WorkspaceGrantTrustParams, WorkspaceTrustStatusParams, WorkspaceTrustStatusResult,
};
use oap_server::{OapServer, ServerConfig};
use tempfile::TempDir;
use tokio::sync::{Notify, broadcast};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::http::StatusCode;

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

#[cfg(unix)]
fn write_exec_script(path: &std::path::Path, body: &str) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "--"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn script writer");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    let status = child.wait().expect("wait script writer");
    assert!(
        status.success(),
        "write_exec_script failed for {}",
        path.display()
    );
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
    model: Option<String>,
    native_session_id: Option<String>,
}

struct R2Harness {
    id: &'static str,
    kind: HarnessKind,
    starts: Arc<Mutex<Vec<RecordedStart>>>,
    transient_fail_resume: bool,
    holdback_order_test: bool,
    hold_turn_release: Option<Arc<Notify>>,
    hold_consumed: Arc<std::sync::atomic::AtomicBool>,
    turn_started: Option<Arc<Notify>>,
}

impl std::fmt::Debug for R2Harness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R2Harness")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

struct R2Session {
    native_session_id: String,
    interaction_mode: InteractionMode,
    holdback_order_test: bool,
    hold_turn_release: Option<Arc<Notify>>,
    hold_consumed: Arc<std::sync::atomic::AtomicBool>,
    turn_started: Option<Arc<Notify>>,
    tx: broadcast::Sender<HarnessEvent>,
}

impl std::fmt::Debug for R2Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R2Session")
            .field("native_session_id", &self.native_session_id)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Harness for R2Harness {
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
            version: Some("r2-1.0".to_owned()),
            capabilities: self.capabilities(),
        }
    }

    async fn start(
        &self,
        cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        self.starts.lock().unwrap().push(RecordedStart {
            harness: self.id,
            model: cfg.model.clone(),
            native_session_id: cfg.native_session_id.clone(),
        });
        if self.transient_fail_resume && cfg.native_session_id.is_some() {
            return Err(HarnessError::Protocol("temporary startup timeout"));
        }
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(R2Session {
            native_session_id: format!("r2_{}_{}", self.id, cfg.thread_id),
            interaction_mode: cfg.interaction_mode,
            holdback_order_test: self.holdback_order_test,
            hold_turn_release: self.hold_turn_release.clone(),
            hold_consumed: Arc::clone(&self.hold_consumed),
            turn_started: self.turn_started.clone(),
            tx,
        }))
    }
}

#[async_trait]
impl HarnessSession for R2Session {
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
        if let Some(ref started) = self.turn_started {
            started.notify_waiters();
        }
        if self.holdback_order_test {
            // Single char "B" is held back by StreamingSecretBackstop overlap buffer while
            // "Final answer." emits immediately as a later segment.
            let _ = self.tx.send(HarnessEvent::AssistantDelta {
                turn_id: req.turn_id.clone(),
                item_id: "seg_b".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "B".to_owned(),
            });
            let _ = self.tx.send(HarnessEvent::AssistantDelta {
                turn_id: req.turn_id.clone(),
                item_id: "seg_final".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "Final answer.".to_owned(),
            });
            let _ = self.tx.send(HarnessEvent::TurnCompleted {
                turn_id: req.turn_id,
                status: TurnCompletionStatus::Succeeded,
                summary: None,
                error_code: None,
                quiet: false,
                duration_ms: 5,
            });
            return Ok(());
        }
        if let Some(release) = self.hold_turn_release.clone()
            && !self
                .hold_consumed
                .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let tx = self.tx.clone();
            let tid = req.turn_id;
            tokio::spawn(async move {
                release.notified().await;
                let _ = tx.send(HarnessEvent::AssistantMessage {
                    turn_id: tid.clone(),
                    item_id: format!("msg_{tid}"),
                    content: "ok".to_owned(),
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

async fn wait_for_checkpoints(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    thread_id: &oap_domain::ThreadId,
    expected: usize,
) -> ThreadGetResult {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let get: ThreadGetResult = serde_json::from_value(
                rpc_call(
                    ws,
                    "tg_w",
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
            if count >= expected {
                return get;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("timed out waiting for checkpoint")
}

#[tokio::test]
async fn harness_switch_clears_old_model_and_queue_preserves_model() {
    let dir = TempDir::new().unwrap();
    let starts = Arc::new(Mutex::new(Vec::new()));
    let hold_release = Arc::new(Notify::new());
    let turn_started = Arc::new(Notify::new());

    let hold_consumed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(R2Harness {
        id: "claude",
        kind: HarnessKind::Claude,
        starts: Arc::clone(&starts),
        transient_fail_resume: false,
        holdback_order_test: false,
        hold_turn_release: Some(Arc::clone(&hold_release)),
        hold_consumed: Arc::clone(&hold_consumed),
        turn_started: Some(Arc::clone(&turn_started)),
    }));
    registry.register(Arc::new(R2Harness {
        id: "codex",
        kind: HarnessKind::Codex,
        starts: Arc::clone(&starts),
        transient_fail_resume: false,
        holdback_order_test: false,
        hold_turn_release: None,
        hold_consumed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        turn_started: None,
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
                command_id: CommandId::new("cmd_r2_m_reg").unwrap(),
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

    // 1. Thread created on Claude with `claude-sonnet`. Queue switch to Codex with `gpt-5`.
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r2_m_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Model switch".to_owned()),
                harness: Some(HarnessKind::Claude),
                harness_id: Some("claude".to_owned()),
                model: Some("claude-sonnet".to_owned()),
                interaction_mode: Some(InteractionMode::Build),
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("t1".to_owned()),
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
        "q_codex",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r2_m_q").unwrap(),
            thread_id: tid.clone(),
            prompt: "t2".to_owned(),
            delivery_mode: Some(DeliveryMode::Queue),
            interaction_mode: None,
            harness: None,
            harness_id: Some("codex".to_owned()),
            model: Some("gpt-5".to_owned()),
            review_comment_ids: None,
            clear_model: None,
        })
        .unwrap(),
    )
    .await
    .unwrap();

    hold_release.notify_waiters();
    let after_t2 = wait_for_checkpoints(&mut ws, &tid, 2).await;
    assert_eq!(after_t2.thread.model.as_deref(), Some("gpt-5"));

    // 2. Immediate switch back to Claude WITHOUT specifying a model clears `gpt-5` to `None`.
    rpc_call(
        &mut ws,
        "s_claude",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r2_m_s").unwrap(),
            thread_id: tid.clone(),
            prompt: "t3".to_owned(),
            delivery_mode: Some(DeliveryMode::Steer),
            interaction_mode: None,
            harness: None,
            harness_id: Some("claude".to_owned()),
            model: None,
            review_comment_ids: None,
            clear_model: None,
        })
        .unwrap(),
    )
    .await
    .unwrap();
    let after_t3 = wait_for_checkpoints(&mut ws, &tid, 3).await;
    assert_eq!(after_t3.thread.model, None);

    let recorded = starts.lock().unwrap().clone();
    assert_eq!(recorded[0].harness, "claude");
    assert_eq!(recorded[0].model.as_deref(), Some("claude-sonnet"));
    assert_eq!(recorded[1].harness, "codex");
    assert_eq!(recorded[1].model.as_deref(), Some("gpt-5"));
    assert_eq!(recorded[2].harness, "claude");
    assert_eq!(recorded[2].model, None);

    server.shutdown().await;
}

#[tokio::test]
async fn transient_resume_error_preserves_native_session_id() {
    let dir = TempDir::new().unwrap();
    let starts = Arc::new(Mutex::new(Vec::new()));
    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(R2Harness {
        id: "codex",
        kind: HarnessKind::Codex,
        starts: Arc::clone(&starts),
        transient_fail_resume: true,
        holdback_order_test: false,
        hold_turn_release: None,
        hold_consumed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        turn_started: None,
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
                command_id: CommandId::new("cmd_r2_tr_reg").unwrap(),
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
                command_id: CommandId::new("cmd_r2_tr_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Transient".to_owned()),
                harness: Some(HarnessKind::Codex),
                harness_id: Some("codex".to_owned()),
                model: Some("m1".to_owned()),
                interaction_mode: Some(InteractionMode::Build),
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("t1".to_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let tid = thr.thread.id;
    let t1 = wait_for_checkpoints(&mut ws, &tid, 1).await;
    let saved_sid = t1.thread.native_session_id.clone().unwrap();

    // Change model to force restart with saved `native_session_id`; transient Protocol error MUST
    // NOT wipe `native_session_id` or retry with `None`.
    rpc_call(
        &mut ws,
        "send2",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r2_tr_s2").unwrap(),
            thread_id: tid.clone(),
            prompt: "t2".to_owned(),
            delivery_mode: Some(DeliveryMode::Steer),
            interaction_mode: None,
            harness: None,
            harness_id: None,
            model: Some("m2".to_owned()),
            review_comment_ids: None,
            clear_model: None,
        })
        .unwrap(),
    )
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let g: ThreadGetResult = serde_json::from_value(
                rpc_call(
                    &mut ws,
                    "tg_f",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(ThreadGetParams {
                        thread_id: tid.clone(),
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
            let failed = g.events.iter().any(|e| {
                matches!(
                    &e.event,
                    DomainEvent::TurnCompleted {
                        status: TurnCompletionStatus::Failed,
                        ..
                    }
                )
            });
            if failed {
                assert_eq!(
                    g.thread.native_session_id.as_deref(),
                    Some(saved_sid.as_str())
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let recs = starts.lock().unwrap().clone();
    assert_eq!(recs.len(), 2, "must NOT retry fresh on transient error");
    assert_eq!(
        recs[1].native_session_id.as_deref(),
        Some(saved_sid.as_str())
    );
    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn claude_post_spawn_pre_init_resume_failure_retries_fresh_once() {
    let dir = TempDir::new().unwrap();
    let script = dir.path().join("claude-stale.sh");
    let log_path = dir.path().join("claude_args.log");
    write_exec_script(
        &script,
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{}'
case "$*" in
  *"--resume stale_claude_id"*)
    read -r _line
    printf '%s\n' 'No conversation found with session ID: stale_claude_id' >&2
    exit 1
    ;;
  *)
    read -r _line
    printf '%s\n' '{{"type":"system","subtype":"init","session_id":"fresh_claude_id"}}'
    printf '%s\n' '{{"type":"assistant","message":{{"content":[{{"type":"text","text":"recovered fresh"}}]}}}}'
    printf '%s\n' '{{"type":"result","subtype":"success","is_error":false,"duration_ms":3}}'
    ;;
esac
"#,
            log_path.display()
        ),
    );

    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(ClaudeHarness::with_binary(
        script.to_string_lossy(),
    )));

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
                command_id: CommandId::new("cmd_r2_cl_reg").unwrap(),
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
                command_id: CommandId::new("cmd_r2_cl_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Claude stale".to_owned()),
                harness: Some(HarnessKind::Claude),
                harness_id: Some("claude".to_owned()),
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
    let tid = thr.thread.id;
    // Seed stale `native_session_id` directly in SQLite.
    {
        use oap_store::EventSink;
        server
            .state()
            .store
            .lock()
            .unwrap()
            .set_thread_native_session_id(&tid, "stale_claude_id")
            .unwrap();
    }

    rpc_call(
        &mut ws,
        "send1",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r2_cl_s1").unwrap(),
            thread_id: tid.clone(),
            prompt: "hello".to_owned(),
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

    let done = wait_for_checkpoints(&mut ws, &tid, 1).await;
    assert_eq!(
        done.thread.native_session_id.as_deref(),
        Some("fresh_claude_id")
    );
    assert!(done.events.iter().any(|e| matches!(
        &e.event,
        DomainEvent::TurnMessage {
            role: MessageRole::System,
            content,
            ..
        } if content.contains("fresh session")
    )));
    assert!(done.events.iter().any(|e| matches!(
        &e.event,
        DomainEvent::TurnMessage {
            role: MessageRole::Assistant,
            content,
            ..
        } if content == "recovered fresh"
    )));
    let args_log = fs::read_to_string(&log_path).unwrap();
    assert_eq!(args_log.lines().count(), 2);

    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn claude_post_spawn_pre_init_transient_failure_preserves_native_session_id() {
    let dir = TempDir::new().unwrap();
    let script = dir.path().join("claude-transient.sh");
    let log_path = dir.path().join("claude_transient.log");
    write_exec_script(
        &script,
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{}'
read -r _line
printf '%s\n' 'temporary network timeout while contacting API' >&2
exit 1
"#,
            log_path.display()
        ),
    );

    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(ClaudeHarness::with_binary(
        script.to_string_lossy(),
    )));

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
                command_id: CommandId::new("cmd_r4_cl_tr_reg").unwrap(),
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
                command_id: CommandId::new("cmd_r4_cl_tr_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Claude transient".to_owned()),
                harness: Some(HarnessKind::Claude),
                harness_id: Some("claude".to_owned()),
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
    let tid = thr.thread.id;
    {
        use oap_store::EventSink;
        server
            .state()
            .store
            .lock()
            .unwrap()
            .set_thread_native_session_id(&tid, "keep_claude_id")
            .unwrap();
    }

    rpc_call(
        &mut ws,
        "send_tr",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r4_cl_tr_s1").unwrap(),
            thread_id: tid.clone(),
            prompt: "hello".to_owned(),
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

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let g: ThreadGetResult = serde_json::from_value(
                rpc_call(
                    &mut ws,
                    "tg_tr",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(ThreadGetParams {
                        thread_id: tid.clone(),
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
            let failed = g.events.iter().any(|e| {
                matches!(
                    &e.event,
                    DomainEvent::TurnCompleted {
                        status: TurnCompletionStatus::Failed,
                        ..
                    }
                )
            });
            if failed {
                assert_eq!(
                    g.thread.native_session_id.as_deref(),
                    Some("keep_claude_id"),
                    "transient pre-init Claude failure must preserve native_session_id"
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let args_log = fs::read_to_string(&log_path).unwrap();
    assert_eq!(
        args_log.lines().count(),
        1,
        "must NOT spawn a fresh retry on transient pre-init failure"
    );
    server.shutdown().await;
}

#[derive(Debug)]
struct MixedOrderHarness;
struct MixedOrderSession {
    tx: broadcast::Sender<HarnessEvent>,
}
impl std::fmt::Debug for MixedOrderSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MixedOrderSession").finish()
    }
}
#[async_trait]
impl Harness for MixedOrderHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Mock
    }
    fn capabilities(&self) -> HarnessCapabilities {
        HarnessKind::Mock.capabilities()
    }
    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Mock,
            binary_name: "mixed".to_owned(),
            available: true,
            binary_path: None,
            version: Some("1.0".to_owned()),
            capabilities: self.capabilities(),
        }
    }
    async fn start(
        &self,
        _cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(MixedOrderSession { tx }))
    }
}
#[async_trait]
impl HarnessSession for MixedOrderSession {
    fn native_session_id(&self) -> Option<String> {
        Some("mixed_sid".to_owned())
    }
    fn is_closed(&self) -> bool {
        false
    }
    fn interaction_mode(&self) -> InteractionMode {
        InteractionMode::Build
    }
    fn supports_steering(&self) -> bool {
        true
    }
    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let _ = self.tx.send(HarnessEvent::TurnStarted {
            turn_id: req.turn_id.clone(),
            native_session_id: Some("mixed_sid".to_owned()),
        });
        let _ = self.tx.send(HarnessEvent::AssistantDelta {
            turn_id: req.turn_id.clone(),
            item_id: "item_a".to_owned(),
            channel: TurnDeltaChannel::Text,
            delta: "B".to_owned(),
        });
        let _ = self.tx.send(HarnessEvent::AssistantMessage {
            turn_id: req.turn_id.clone(),
            item_id: "item_b".to_owned(),
            content: "Final answer.".to_owned(),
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
        _prompt: String,
    ) -> Result<bool, HarnessError> {
        Ok(true)
    }
    async fn interrupt(&self, _t: &TurnId, _r: Option<String>) -> Result<bool, HarnessError> {
        Ok(true)
    }
    async fn resolve_approval(
        &self,
        _a: ApprovalId,
        _d: ApprovalDecision,
        _f: Option<String>,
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

#[derive(Debug)]
struct ToolPersistHarness;
struct ToolPersistSession {
    tx: broadcast::Sender<HarnessEvent>,
}
impl std::fmt::Debug for ToolPersistSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolPersistSession").finish()
    }
}
#[async_trait]
impl Harness for ToolPersistHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Mock
    }
    fn capabilities(&self) -> HarnessCapabilities {
        HarnessKind::Mock.capabilities()
    }
    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Mock,
            binary_name: "toolfail".to_owned(),
            available: true,
            binary_path: None,
            version: Some("1.0".to_owned()),
            capabilities: self.capabilities(),
        }
    }
    async fn start(
        &self,
        _cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(ToolPersistSession { tx }))
    }
}
#[async_trait]
impl HarnessSession for ToolPersistSession {
    fn native_session_id(&self) -> Option<String> {
        Some("tool_sid".to_owned())
    }
    fn is_closed(&self) -> bool {
        false
    }
    fn interaction_mode(&self) -> InteractionMode {
        InteractionMode::Build
    }
    fn supports_steering(&self) -> bool {
        true
    }
    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let _ = self.tx.send(HarnessEvent::TurnStarted {
            turn_id: req.turn_id.clone(),
            native_session_id: Some("tool_sid".to_owned()),
        });
        let _ = self.tx.send(HarnessEvent::ToolCall {
            turn_id: req.turn_id.clone(),
            item_id: "tool_1".to_owned(),
            tool_name: "bash".to_owned(),
            summary: "run ls".to_owned(),
            arguments_redacted: None,
        });
        let _ = self.tx.send(HarnessEvent::ToolResult {
            turn_id: req.turn_id.clone(),
            item_id: "tool_1".to_owned(),
            tool_name: "bash".to_owned(),
            status: ToolStatus::Succeeded,
            summary: "ok".to_owned(),
            output_preview: Some("file.txt".to_owned()),
            duration_ms: 2,
        });
        let _ = self.tx.send(HarnessEvent::AssistantMessage {
            turn_id: req.turn_id.clone(),
            item_id: "msg_after_tool".to_owned(),
            content: "done".to_owned(),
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
        _prompt: String,
    ) -> Result<bool, HarnessError> {
        Ok(true)
    }
    async fn interrupt(&self, _t: &TurnId, _r: Option<String>) -> Result<bool, HarnessError> {
        Ok(true)
    }
    async fn resolve_approval(
        &self,
        _a: ApprovalId,
        _d: ApprovalDecision,
        _f: Option<String>,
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
async fn assistant_message_flushes_earlier_held_back_delta_in_order() {
    let dir = TempDir::new().unwrap();
    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(MixedOrderHarness));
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
                command_id: CommandId::new("cmd_r4_mo_reg").unwrap(),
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
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r4_mo_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Mixed order".to_owned()),
                harness: Some(HarnessKind::Mock),
                harness_id: None,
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
    let done = wait_for_checkpoints(&mut ws, &thr.thread.id, 1).await;
    let pos_a = done
        .events
        .iter()
        .position(
            |e| matches!(&e.event, DomainEvent::TurnDelta { item_id, .. } if item_id == "item_a"),
        )
        .expect("missing item_a delta");
    let pos_b = done
        .events
        .iter()
        .position(
            |e| matches!(&e.event, DomainEvent::TurnMessage { item_id, content, .. } if item_id == "item_b" && content == "Final answer."),
        )
        .expect("missing item_b message");
    assert!(
        pos_a < pos_b,
        "held-back item_a ({pos_a}) must precede authoritative item_b ({pos_b})"
    );
    server.shutdown().await;
}

#[tokio::test]
async fn tool_event_persistence_failure_marks_turn_failed() {
    let dir = TempDir::new().unwrap();
    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(ToolPersistHarness));
    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        harness_registry: Some(registry),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    server.state().inject_tool_event_persist_failure_once();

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
                command_id: CommandId::new("cmd_r4_tp_reg").unwrap(),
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
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r4_tp_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Tool fail".to_owned()),
                harness: Some(HarnessKind::Mock),
                harness_id: None,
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

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let g: ThreadGetResult = serde_json::from_value(
                rpc_call(
                    &mut ws,
                    "tg_tp",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(ThreadGetParams {
                        thread_id: thr.thread.id.clone(),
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
            if let Some(ev) = g.events.iter().find_map(|e| match &e.event {
                DomainEvent::TurnCompleted {
                    status, summary, ..
                } => Some((*status, summary.clone())),
                _ => None,
            }) {
                assert_eq!(ev.0, TurnCompletionStatus::Failed);
                assert_eq!(
                    ev.1.as_deref(),
                    Some("Failed to persist assistant output to SQLite")
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    server.shutdown().await;
}

#[tokio::test]
async fn scanner_holdback_preserves_chronological_segment_order() {
    let dir = TempDir::new().unwrap();
    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register_named(
        "opencode",
        Arc::new(R2Harness {
            id: "opencode",
            kind: HarnessKind::Acp,
            starts: Arc::new(Mutex::new(Vec::new())),
            transient_fail_resume: false,
            holdback_order_test: true,
            hold_turn_release: None,
            hold_consumed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            turn_started: None,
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
                command_id: CommandId::new("cmd_r2_hb_reg").unwrap(),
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
                command_id: CommandId::new("cmd_r2_hb_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Holdback".to_owned()),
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

    let done = wait_for_checkpoints(&mut ws, &thr.thread.id, 1).await;
    let pos_b = done
        .events
        .iter()
        .position(
            |e| matches!(&e.event, DomainEvent::TurnDelta { item_id, .. } if item_id == "seg_b"),
        )
        .expect("missing seg_b");
    let pos_final = done
        .events
        .iter()
        .position(|e| matches!(&e.event, DomainEvent::TurnDelta { item_id, .. } if item_id == "seg_final"))
        .expect("missing seg_final");
    assert!(
        pos_b < pos_final,
        "held-back segment B ({pos_b}) must precede Final answer ({pos_final})"
    );
    server.shutdown().await;
}

#[tokio::test]
async fn unauth_query_token_rejected_pty_purpose_exposed_and_truncated_trust_fails_closed() {
    let dir = TempDir::new().unwrap();
    let big_dir = dir.path().join(".opencode/lots");
    fs::create_dir_all(&big_dir).unwrap();
    for i in 0..4100 {
        fs::write(big_dir.join(format!("x{i}")), "1").unwrap();
    }

    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        ..ServerConfig::default()
    })
    .await
    .unwrap();

    // Unconditional ?token= rejection even when server auth_token is unset.
    match tokio_tungstenite::connect_async(format!(
        "ws://{}/ws?token=anything",
        server.local_addr()
    ))
    .await
    {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected HTTP 401 for ?token= even without auth, got {other:?}"),
    }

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
                command_id: CommandId::new("cmd_r2_trc_reg").unwrap(),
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
    let ws_id = reg.default_workspace.id;

    // Truncated trust status reports `trusted: false, truncated: true`, and grant fails closed.
    let status: WorkspaceTrustStatusResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "ts",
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
    assert!(!status.trusted);
    assert!(status.truncated);
    assert_eq!(status.granted_at_ms, None);

    let (grant_code, _) = rpc_call(
        &mut ws,
        "gt",
        RpcMethod::WorkspaceGrantTrust,
        serde_json::to_value(WorkspaceGrantTrustParams {
            command_id: CommandId::new("cmd_r2_trc_gt").unwrap(),
            workspace_id: ws_id.clone(),
            expected_digest: status.config_digest,
        })
        .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(grant_code, RpcErrorCode::Forbidden);

    // PTY shell open/list/attach expose `purpose: Shell`.
    let opened: PtyOpenResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pty_open",
            RpcMethod::PtyOpen,
            serde_json::to_value(PtyOpenParams {
                command_id: CommandId::new("cmd_r2_pty_open").unwrap(),
                workspace_id: ws_id.clone(),
                thread_id: None,
                cols: 80,
                rows: 24,
                shell: None,
                attach_thread_id: None,
                resume_native_session: None,
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(opened.purpose, PtyPurpose::Shell);

    let listed: PtyListResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pty_list",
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
    assert_eq!(listed.sessions[0].purpose, PtyPurpose::Shell);

    let attached: PtyAttachResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "pty_attach",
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
    assert_eq!(attached.purpose, PtyPurpose::Shell);

    // Truncated workspace also rejects `pty.open(attach_thread_id)` fail-closed.
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r2_trc_tc").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("Truncated".to_owned()),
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
    let (pty_err_code, _) = rpc_call(
        &mut ws,
        "pty_attach_agent",
        RpcMethod::PtyOpen,
        serde_json::to_value(PtyOpenParams {
            command_id: CommandId::new("cmd_r2_pty_agent").unwrap(),
            workspace_id: ws_id,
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
    assert_eq!(pty_err_code, RpcErrorCode::Forbidden);

    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn slow_harness_list_never_blocks_ws_subscribe() {
    use oap_harness::CustomAcpConfig;

    let dir = TempDir::new().unwrap();
    let entered_path = dir.path().join("probe_entered");
    let release_path = dir.path().join("probe_release");
    let slow_bin = dir.path().join("slow-acp-probe.sh");
    write_exec_script(
        &slow_bin,
        &format!(
            "#!/bin/sh\ntouch '{}'\nwhile [ ! -f '{}' ]; do sleep 0.02; done\necho 'slow-acp 1.0'\n",
            entered_path.display(),
            release_path.display(),
        ),
    );

    let registry = HarnessRegistry::with_mock_and_custom(
        MockHarnessConfig::default(),
        vec![CustomAcpConfig {
            id: "slow-acp".to_owned(),
            display_name: "Slow ACP".to_owned(),
            binary: slow_bin.to_string_lossy().into_owned(),
            args: Vec::new(),
            models: Vec::new(),
        }],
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

    // Issue `harness.list` (blocks inside subprocess `--version` probe) followed immediately by `Subscribe`.
    let hl = ClientFrame::Rpc {
        id: "slow_hl".to_owned(),
        method: RpcMethod::HarnessList,
        params: serde_json::json!({}),
    };
    let sub = ClientFrame::Subscribe {
        last_seq: None,
        event_log_id: None,
        thread_id: None,
    };
    ws.send(Message::Text(serde_json::to_string(&hl).unwrap().into()))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !entered_path.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    ws.send(Message::Text(serde_json::to_string(&sub).unwrap().into()))
        .await
        .unwrap();

    // `Snapshot` MUST arrive while `harness.list` is still blocked!
    let mut got_snapshot = false;
    for _ in 0..4 {
        match recv_frame(&mut ws, "sub_before_hl").await {
            ServerFrame::Snapshot { .. } => {
                got_snapshot = true;
                break;
            }
            ServerFrame::RpcResult { ref id, .. } if id == "slow_hl" => {
                panic!("harness.list completed before release!");
            }
            _ => {}
        }
    }
    assert!(got_snapshot);

    fs::write(&release_path, "go").unwrap();
    loop {
        if matches!(
            recv_frame(&mut ws, "hl_finish").await,
            ServerFrame::RpcResult { ref id, .. } if id == "slow_hl"
        ) {
            break;
        }
    }
    server.shutdown().await;
}

#[tokio::test]
async fn tool_completed_persistence_failure_marks_turn_failed() {
    let dir = TempDir::new().unwrap();
    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(ToolPersistHarness));
    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        harness_registry: Some(registry),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    server.state().inject_tool_completed_persist_failure_once();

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
                command_id: CommandId::new("cmd_r5_tc_reg").unwrap(),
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
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r5_tc_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("ToolCompleted fail".to_owned()),
                harness: Some(HarnessKind::Mock),
                harness_id: None,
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

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let g: ThreadGetResult = serde_json::from_value(
                rpc_call(
                    &mut ws,
                    "tg_tc",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(ThreadGetParams {
                        thread_id: thr.thread.id.clone(),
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
            if let Some(ev) = g.events.iter().find_map(|e| match &e.event {
                DomainEvent::TurnCompleted {
                    status, summary, ..
                } => Some((*status, summary.clone())),
                _ => None,
            }) {
                assert_eq!(ev.0, TurnCompletionStatus::Failed);
                assert_eq!(
                    ev.1.as_deref(),
                    Some("Failed to persist assistant output to SQLite")
                );
                assert!(
                    g.events
                        .iter()
                        .any(|e| matches!(e.event, DomainEvent::ToolStarted { .. })),
                    "ToolStarted should have committed before ToolCompleted fault triggered"
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    server.shutdown().await;
}

#[derive(Debug)]
struct PemToolHarness;
struct PemToolSession {
    tx: broadcast::Sender<HarnessEvent>,
}
impl std::fmt::Debug for PemToolSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PemToolSession").finish()
    }
}
#[async_trait]
impl Harness for PemToolHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Mock
    }
    fn capabilities(&self) -> HarnessCapabilities {
        HarnessKind::Mock.capabilities()
    }
    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Mock,
            binary_name: "pemtool".to_owned(),
            available: true,
            binary_path: None,
            version: Some("1.0".to_owned()),
            capabilities: self.capabilities(),
        }
    }
    async fn start(
        &self,
        _cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(PemToolSession { tx }))
    }
}
#[async_trait]
impl HarnessSession for PemToolSession {
    fn native_session_id(&self) -> Option<String> {
        Some("pemtool_sid".to_owned())
    }
    fn is_closed(&self) -> bool {
        false
    }
    fn interaction_mode(&self) -> InteractionMode {
        InteractionMode::Build
    }
    fn supports_steering(&self) -> bool {
        true
    }
    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let tx = self.tx.clone();
        let tid = req.turn_id;
        tokio::spawn(async move {
            let _ = tx.send(HarnessEvent::TurnStarted {
                turn_id: tid.clone(),
                native_session_id: Some("pemtool_sid".to_owned()),
            });
            let _ = tx.send(HarnessEvent::AssistantDelta {
                turn_id: tid.clone(),
                item_id: "item_b".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "start_b\n-----BEGIN PRIVATE KEY-----\nSECRET_LINE_ONE\n".to_owned(),
            });
            let _ = tx.send(HarnessEvent::ToolCall {
                turn_id: tid.clone(),
                item_id: "tool_1".to_owned(),
                tool_name: "bash".to_owned(),
                summary: "inspect".to_owned(),
                arguments_redacted: None,
            });
            let _ = tx.send(HarnessEvent::ToolResult {
                turn_id: tid.clone(),
                item_id: "tool_1".to_owned(),
                tool_name: "bash".to_owned(),
                status: ToolStatus::Succeeded,
                summary: "ok".to_owned(),
                output_preview: Some("done".to_owned()),
                duration_ms: 1,
            });
            let _ = tx.send(HarnessEvent::AssistantDelta {
                turn_id: tid.clone(),
                item_id: "item_b".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "SECRET_LINE_TWO\n-----END PRIVATE KEY-----\nafter_b".to_owned(),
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
        Ok(())
    }
    async fn steer(
        &self,
        _expected_turn_id: Option<&TurnId>,
        _prompt: String,
    ) -> Result<bool, HarnessError> {
        Ok(true)
    }
    async fn interrupt(&self, _t: &TurnId, _r: Option<String>) -> Result<bool, HarnessError> {
        Ok(true)
    }
    async fn resolve_approval(
        &self,
        _a: ApprovalId,
        _d: ApprovalDecision,
        _f: Option<String>,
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
async fn tool_call_never_resets_concurrent_item_open_pem_scanner() {
    let dir = TempDir::new().unwrap();
    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(PemToolHarness));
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
    ws.send(Message::Text(
        serde_json::to_string(&ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let _ = recv_frame(&mut ws, "snapshot").await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_r5_pt_reg").unwrap(),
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
    let _thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r5_pt_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("PEM tool".to_owned()),
                harness: Some(HarnessKind::Mock),
                harness_id: None,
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

    let mut all_frames = String::new();
    let mut item_b_deltas = String::new();
    let mut done = false;
    for _ in 0..80 {
        let frame = recv_frame(&mut ws, "pem_tool").await;
        all_frames.push_str(&serde_json::to_string(&frame).unwrap());
        match frame {
            ServerFrame::TurnDelta(td) if td.item_id == "item_b" => {
                item_b_deltas.push_str(&td.delta);
            }
            ServerFrame::Event(env) => match env.event {
                DomainEvent::TurnDelta { item_id, delta, .. } if item_id == "item_b" => {
                    item_b_deltas.push_str(&delta);
                }
                DomainEvent::CheckpointCaptured { .. } => {
                    done = true;
                    break;
                }
                _ => {}
            },
            _ => {}
        }
    }
    assert!(done);
    assert!(!all_frames.contains("SECRET_LINE_ONE"));
    assert!(
        !all_frames.contains("SECRET_LINE_TWO"),
        "intervening ToolCall must not reset item_b's open PEM scanner state"
    );
    assert!(item_b_deltas.contains("[REDACTED]"));
    assert!(item_b_deltas.contains("after_b"));
    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn claude_immediate_pre_stdin_stale_resume_exit_retries_fresh_once() {
    let dir = TempDir::new().unwrap();
    let script = dir.path().join("claude-early-exit.sh");
    let log_path = dir.path().join("claude_early.log");
    write_exec_script(
        &script,
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{}'
case "$*" in
  *"--resume stale_early_id"*)
    printf '%s\n' 'No conversation found with session ID: stale_early_id' >&2
    exit 1
    ;;
  *)
    read -r _line
    printf '%s\n' '{{"type":"system","subtype":"init","session_id":"fresh_early_id"}}'
    printf '%s\n' '{{"type":"assistant","message":{{"content":[{{"type":"text","text":"recovered early"}}]}}}}'
    printf '%s\n' '{{"type":"result","subtype":"success","is_error":false,"duration_ms":3}}'
    ;;
esac
"#,
            log_path.display()
        ),
    );

    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(ClaudeHarness::with_binary(
        script.to_string_lossy(),
    )));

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
                command_id: CommandId::new("cmd_r5_ce_reg").unwrap(),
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
                command_id: CommandId::new("cmd_r5_ce_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Claude early exit".to_owned()),
                harness: Some(HarnessKind::Claude),
                harness_id: Some("claude".to_owned()),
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
    let tid = thr.thread.id;
    {
        use oap_store::EventSink;
        server
            .state()
            .store
            .lock()
            .unwrap()
            .set_thread_native_session_id(&tid, "stale_early_id")
            .unwrap();
    }

    rpc_call(
        &mut ws,
        "send_early",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r5_ce_s1").unwrap(),
            thread_id: tid.clone(),
            prompt: "hello".to_owned(),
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

    let done = wait_for_checkpoints(&mut ws, &tid, 1).await;
    assert_eq!(
        done.thread.native_session_id.as_deref(),
        Some("fresh_early_id")
    );
    assert!(done.events.iter().any(|e| matches!(
        &e.event,
        DomainEvent::TurnMessage {
            role: MessageRole::Assistant,
            content,
            ..
        } if content == "recovered early"
    )));
    assert_eq!(fs::read_to_string(&log_path).unwrap().lines().count(), 2);
    server.shutdown().await;
}

#[derive(Debug)]
struct SteerRecordHarness {
    steers: Arc<Mutex<Vec<String>>>,
    hold_turn_2: Arc<Notify>,
    turn_2_started: Arc<Notify>,
    turn_count: Arc<std::sync::atomic::AtomicUsize>,
}
struct SteerRecordSession {
    steers: Arc<Mutex<Vec<String>>>,
    hold_turn_2: Arc<Notify>,
    turn_2_started: Arc<Notify>,
    turn_count: Arc<std::sync::atomic::AtomicUsize>,
    tx: broadcast::Sender<HarnessEvent>,
}
impl std::fmt::Debug for SteerRecordSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SteerRecordSession").finish()
    }
}
#[async_trait]
impl Harness for SteerRecordHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Mock
    }
    fn capabilities(&self) -> HarnessCapabilities {
        HarnessKind::Mock.capabilities()
    }
    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Mock,
            binary_name: "steerrec".to_owned(),
            available: true,
            binary_path: None,
            version: Some("1.0".to_owned()),
            capabilities: self.capabilities(),
        }
    }
    async fn start(
        &self,
        _cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(SteerRecordSession {
            steers: Arc::clone(&self.steers),
            hold_turn_2: Arc::clone(&self.hold_turn_2),
            turn_2_started: Arc::clone(&self.turn_2_started),
            turn_count: Arc::clone(&self.turn_count),
            tx,
        }))
    }
}
#[async_trait]
impl HarnessSession for SteerRecordSession {
    fn native_session_id(&self) -> Option<String> {
        Some("sr_sid".to_owned())
    }
    fn is_closed(&self) -> bool {
        false
    }
    fn interaction_mode(&self) -> InteractionMode {
        InteractionMode::Build
    }
    fn supports_steering(&self) -> bool {
        true
    }
    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let n = self
            .turn_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _ = self.tx.send(HarnessEvent::TurnStarted {
            turn_id: req.turn_id.clone(),
            native_session_id: Some("sr_sid".to_owned()),
        });
        if n == 0 {
            let _ = self.tx.send(HarnessEvent::AssistantMessage {
                turn_id: req.turn_id.clone(),
                item_id: "t1_msg".to_owned(),
                content: "t1 done".to_owned(),
            });
            let _ = self.tx.send(HarnessEvent::TurnCompleted {
                turn_id: req.turn_id,
                status: TurnCompletionStatus::Succeeded,
                summary: None,
                error_code: None,
                quiet: false,
                duration_ms: 2,
            });
        } else {
            self.turn_2_started.notify_waiters();
            let hold = Arc::clone(&self.hold_turn_2);
            let tx = self.tx.clone();
            let tid = req.turn_id;
            tokio::spawn(async move {
                hold.notified().await;
                let _ = tx.send(HarnessEvent::AssistantMessage {
                    turn_id: tid.clone(),
                    item_id: "t2_msg".to_owned(),
                    content: "t2 done".to_owned(),
                });
                let _ = tx.send(HarnessEvent::TurnCompleted {
                    turn_id: tid,
                    status: TurnCompletionStatus::Succeeded,
                    summary: None,
                    error_code: None,
                    quiet: false,
                    duration_ms: 2,
                });
            });
        }
        Ok(())
    }
    async fn steer(
        &self,
        _expected_turn_id: Option<&TurnId>,
        prompt: String,
    ) -> Result<bool, HarnessError> {
        self.steers.lock().unwrap().push(prompt);
        Ok(true)
    }
    async fn interrupt(&self, _t: &TurnId, _r: Option<String>) -> Result<bool, HarnessError> {
        Ok(true)
    }
    async fn resolve_approval(
        &self,
        _a: ApprovalId,
        _d: ApprovalDecision,
        _f: Option<String>,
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
async fn stale_steer_bound_to_finished_turn_never_hits_later_turn() {
    use oap_domain::{Decision, DecisionReceipt, OutboxEffect, OutboxEffectPayload, OutboxLane};
    use oap_store::{CommitRequest, EventSink};

    let dir = TempDir::new().unwrap();
    let steers = Arc::new(Mutex::new(Vec::new()));
    let hold_turn_2 = Arc::new(Notify::new());
    let turn_2_started = Arc::new(Notify::new());
    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(SteerRecordHarness {
        steers: Arc::clone(&steers),
        hold_turn_2: Arc::clone(&hold_turn_2),
        turn_2_started: Arc::clone(&turn_2_started),
        turn_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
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
                command_id: CommandId::new("cmd_r5_st_reg").unwrap(),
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
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r5_st_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Stale steer".to_owned()),
                harness: Some(HarnessKind::Mock),
                harness_id: None,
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
    let turn_1_id = thr.turn_id.unwrap();
    let _ = wait_for_checkpoints(&mut ws, &tid, 1).await;

    rpc_call(
        &mut ws,
        "send2",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r5_st_s2").unwrap(),
            thread_id: tid.clone(),
            prompt: "turn 2".to_owned(),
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
    tokio::time::timeout(Duration::from_secs(5), turn_2_started.notified())
        .await
        .unwrap();

    // Enqueue a delayed steer bound strictly to already-finished `turn_1_id` while `turn_2` is active.
    {
        let state = server.state();
        let mut store = state.store.lock().unwrap();
        store
            .commit_decision(CommitRequest {
                decision: Decision {
                    command_id: CommandId::new("cmd_r5_st_stale_outbox").unwrap(),
                    method: "thread.steer",
                    events: Vec::new(),
                    effects: vec![OutboxEffect {
                        lane: OutboxLane::ProviderTurn,
                        thread_id: Some(tid.clone()),
                        payload: OutboxEffectPayload::SteerTurn {
                            thread_id: tid.clone(),
                            turn_id: Some(turn_1_id),
                            prompt: "stale steer for turn 1".to_owned(),
                        },
                    }],
                    receipt: DecisionReceipt::ThreadSteered {
                        thread_id: tid.clone(),
                        accepted: true,
                        promoted_queue_item_id: None,
                    },
                    replayed: false,
                },
                payload_sha256: "stale_steer_r5".to_owned(),
                response_json: "{}".to_owned(),
                now_ms: 9_999,
            })
            .unwrap();
    }
    server.state().provider_notify.notify_waiters();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let g: ThreadGetResult = serde_json::from_value(
                rpc_call(
                    &mut ws,
                    "tg_st",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(ThreadGetParams {
                        thread_id: tid.clone(),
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
            if g.events.iter().any(|e| {
                matches!(
                    &e.event,
                    DomainEvent::TurnMessage {
                        role: MessageRole::System,
                        content,
                        ..
                    } if content.contains("target turn already finished")
                )
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        steers.lock().unwrap().is_empty(),
        "stale steer bound to turn_1 must NEVER hit active turn_2"
    );
    hold_turn_2.notify_waiters();
    let _ = wait_for_checkpoints(&mut ws, &tid, 2).await;
    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_large_prompt_broken_pipe_stale_resume_retries_fresh_once() {
    let dir = TempDir::new().unwrap();
    let script = dir.path().join("claude-big-stale.sh");
    let log_path = dir.path().join("claude_big.log");
    write_exec_script(
        &script,
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{}'
case "$*" in
  *"--resume stale_big_id"*)
    printf '%s\n' 'No conversation found with session ID: stale_big_id' >&2
    exit 1
    ;;
  *)
    IFS= read -r _line
    printf '%s\n' '{{"type":"system","subtype":"init","session_id":"fresh_big_id"}}'
    printf '%s\n' '{{"type":"assistant","message":{{"content":[{{"type":"text","text":"recovered big prompt"}}]}}}}'
    printf '%s\n' '{{"type":"result","subtype":"success","is_error":false,"duration_ms":3}}'
    ;;
esac
"#,
            log_path.display()
        ),
    );

    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(ClaudeHarness::with_binary(
        script.to_string_lossy(),
    )));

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
                command_id: CommandId::new("cmd_r6_cb_reg").unwrap(),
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
                command_id: CommandId::new("cmd_r6_cb_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Claude big prompt".to_owned()),
                harness: Some(HarnessKind::Claude),
                harness_id: Some("claude".to_owned()),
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
    let tid = thr.thread.id;
    {
        use oap_store::EventSink;
        server
            .state()
            .store
            .lock()
            .unwrap()
            .set_thread_native_session_id(&tid, "stale_big_id")
            .unwrap();
    }

    let big_prompt = "x".repeat(131_072);
    rpc_call(
        &mut ws,
        "send_big",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r6_cb_s1").unwrap(),
            thread_id: tid.clone(),
            prompt: big_prompt,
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

    let done = wait_for_checkpoints(&mut ws, &tid, 1).await;
    assert_eq!(
        done.thread.native_session_id.as_deref(),
        Some("fresh_big_id")
    );
    assert!(done.events.iter().any(|e| matches!(
        &e.event,
        DomainEvent::TurnMessage {
            role: MessageRole::Assistant,
            content,
            ..
        } if content == "recovered big prompt"
    )));
    assert_eq!(fs::read_to_string(&log_path).unwrap().lines().count(), 2);
    server.shutdown().await;
}

#[derive(Debug)]
struct HyphenToolHarness;
struct HyphenToolSession {
    tx: broadcast::Sender<HarnessEvent>,
}
impl std::fmt::Debug for HyphenToolSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HyphenToolSession").finish()
    }
}
#[async_trait]
impl Harness for HyphenToolHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Mock
    }
    fn capabilities(&self) -> HarnessCapabilities {
        HarnessKind::Mock.capabilities()
    }
    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Mock,
            binary_name: "hyphentool".to_owned(),
            available: true,
            binary_path: None,
            version: Some("1.0".to_owned()),
            capabilities: self.capabilities(),
        }
    }
    async fn start(
        &self,
        _cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(HyphenToolSession { tx }))
    }
}
#[async_trait]
impl HarnessSession for HyphenToolSession {
    fn native_session_id(&self) -> Option<String> {
        Some("ht_sid".to_owned())
    }
    fn is_closed(&self) -> bool {
        false
    }
    fn interaction_mode(&self) -> InteractionMode {
        InteractionMode::Build
    }
    fn supports_steering(&self) -> bool {
        true
    }
    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let tx = self.tx.clone();
        let tid = req.turn_id;
        tokio::spawn(async move {
            let _ = tx.send(HarnessEvent::TurnStarted {
                turn_id: tid.clone(),
                native_session_id: Some("ht_sid".to_owned()),
            });
            let _ = tx.send(HarnessEvent::AssistantDelta {
                turn_id: tid.clone(),
                item_id: "seg_dash".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "Step one -".to_owned(),
            });
            let _ = tx.send(HarnessEvent::ToolCall {
                turn_id: tid.clone(),
                item_id: "tool_dash".to_owned(),
                tool_name: "bash".to_owned(),
                summary: "run".to_owned(),
                arguments_redacted: None,
            });
            let _ = tx.send(HarnessEvent::ToolResult {
                turn_id: tid.clone(),
                item_id: "tool_dash".to_owned(),
                tool_name: "bash".to_owned(),
                status: ToolStatus::Succeeded,
                summary: "ok".to_owned(),
                output_preview: None,
                duration_ms: 1,
            });
            let _ = tx.send(HarnessEvent::AssistantDelta {
                turn_id: tid.clone(),
                item_id: "seg_after".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "Step two".to_owned(),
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
        Ok(())
    }
    async fn steer(
        &self,
        _expected_turn_id: Option<&TurnId>,
        _prompt: String,
    ) -> Result<bool, HarnessError> {
        Ok(true)
    }
    async fn interrupt(&self, _t: &TurnId, _r: Option<String>) -> Result<bool, HarnessError> {
        Ok(true)
    }
    async fn resolve_approval(
        &self,
        _a: ApprovalId,
        _d: ApprovalDecision,
        _f: Option<String>,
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
async fn trailing_hyphen_text_flushes_before_tool_call() {
    let dir = TempDir::new().unwrap();
    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(HyphenToolHarness));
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
                command_id: CommandId::new("cmd_r6_ht_reg").unwrap(),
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
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r6_ht_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Hyphen tool".to_owned()),
                harness: Some(HarnessKind::Mock),
                harness_id: None,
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

    let done = wait_for_checkpoints(&mut ws, &thr.thread.id, 1).await;
    let pos_dash = done
        .events
        .iter()
        .position(|e| matches!(&e.event, DomainEvent::TurnDelta { item_id, delta, .. } if item_id == "seg_dash" && delta == "Step one -"))
        .expect("missing seg_dash");
    let pos_tool = done
        .events
        .iter()
        .position(|e| matches!(&e.event, DomainEvent::ToolStarted { item_id, .. } if item_id == "tool_dash"))
        .expect("missing tool_dash");
    let pos_after = done
        .events
        .iter()
        .position(|e| matches!(&e.event, DomainEvent::TurnDelta { item_id, .. } if item_id == "seg_after"))
        .expect("missing seg_after");
    assert!(
        pos_dash < pos_tool && pos_tool < pos_after,
        "expected seg_dash ({pos_dash}) < tool ({pos_tool}) < seg_after ({pos_after})"
    );
    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_stdout_only_stale_resume_with_broken_pipe_retries_fresh_once() {
    let dir = TempDir::new().unwrap();
    let script = dir.path().join("claude-stdout-stale.sh");
    let log_path = dir.path().join("claude_stdout_stale.log");
    write_exec_script(
        &script,
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{}'
case "$*" in
  *"--resume stale_stdout_id"*)
    printf '%s\n' '{{"type":"result","subtype":"error","is_error":true,"result":"No conversation found with session ID: stale_stdout_id"}}'
    exit 1
    ;;
  *)
    IFS= read -r _line
    printf '%s\n' '{{"type":"system","subtype":"init","session_id":"fresh_stdout_id"}}'
    printf '%s\n' '{{"type":"assistant","message":{{"content":[{{"type":"text","text":"recovered stdout stale"}}]}}}}'
    printf '%s\n' '{{"type":"result","subtype":"success","is_error":false,"duration_ms":3}}'
    ;;
esac
"#,
            log_path.display()
        ),
    );

    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(ClaudeHarness::with_binary(
        script.to_string_lossy(),
    )));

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
                command_id: CommandId::new("cmd_r7_cs_reg").unwrap(),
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
                command_id: CommandId::new("cmd_r7_cs_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Claude stdout stale".to_owned()),
                harness: Some(HarnessKind::Claude),
                harness_id: Some("claude".to_owned()),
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
    let tid = thr.thread.id;
    {
        use oap_store::EventSink;
        server
            .state()
            .store
            .lock()
            .unwrap()
            .set_thread_native_session_id(&tid, "stale_stdout_id")
            .unwrap();
    }

    let big_prompt = "y".repeat(131_072);
    rpc_call(
        &mut ws,
        "send_big_stdout",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r7_cs_s1").unwrap(),
            thread_id: tid.clone(),
            prompt: big_prompt,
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

    let done = wait_for_checkpoints(&mut ws, &tid, 1).await;
    assert_eq!(
        done.thread.native_session_id.as_deref(),
        Some("fresh_stdout_id")
    );
    assert!(done.events.iter().any(|e| matches!(
        &e.event,
        DomainEvent::TurnMessage {
            role: MessageRole::Assistant,
            content,
            ..
        } if content == "recovered stdout stale"
    )));
    assert_eq!(fs::read_to_string(&log_path).unwrap().lines().count(), 2);
    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_stdout_stale_resume_with_lingering_stdout_and_broken_pipe_retries_fresh_once() {
    let dir = TempDir::new().unwrap();
    let script = dir.path().join("claude-stdout-linger.sh");
    let log_path = dir.path().join("claude_stdout_linger.log");
    write_exec_script(
        &script,
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{}'
case "$*" in
  *"--resume stale_linger_id"*)
    printf '%s\n' '{{"type":"result","subtype":"error","is_error":true,"result":"No conversation found with session ID: stale_linger_id"}}'
    exec 0<&-
    sleep 4
    exit 1
    ;;
  *)
    IFS= read -r _line
    printf '%s\n' '{{"type":"system","subtype":"init","session_id":"fresh_linger_id"}}'
    printf '%s\n' '{{"type":"assistant","message":{{"content":[{{"type":"text","text":"recovered linger stale"}}]}}}}'
    printf '%s\n' '{{"type":"result","subtype":"success","is_error":false,"duration_ms":3}}'
    ;;
esac
"#,
            log_path.display()
        ),
    );

    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(ClaudeHarness::with_binary(
        script.to_string_lossy(),
    )));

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
                command_id: CommandId::new("cmd_r8_cl_reg").unwrap(),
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
                command_id: CommandId::new("cmd_r8_cl_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Claude stdout linger".to_owned()),
                harness: Some(HarnessKind::Claude),
                harness_id: Some("claude".to_owned()),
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
    let tid = thr.thread.id;
    {
        use oap_store::EventSink;
        server
            .state()
            .store
            .lock()
            .unwrap()
            .set_thread_native_session_id(&tid, "stale_linger_id")
            .unwrap();
    }

    let big_prompt = "z".repeat(131_072);
    rpc_call(
        &mut ws,
        "send_big_linger",
        RpcMethod::ThreadSend,
        serde_json::to_value(ThreadSendParams {
            command_id: CommandId::new("cmd_r8_cl_s1").unwrap(),
            thread_id: tid.clone(),
            prompt: big_prompt,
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

    let done = wait_for_checkpoints(&mut ws, &tid, 1).await;
    assert_eq!(
        done.thread.native_session_id.as_deref(),
        Some("fresh_linger_id")
    );
    assert!(done.events.iter().any(|e| matches!(
        &e.event,
        DomainEvent::TurnMessage {
            role: MessageRole::Assistant,
            content,
            ..
        } if content == "recovered linger stale"
    )));
    assert_eq!(fs::read_to_string(&log_path).unwrap().lines().count(), 2);
    server.shutdown().await;
}

#[derive(Debug)]
struct SplitPemToolHarness;
struct SplitPemToolSession {
    tx: broadcast::Sender<HarnessEvent>,
}
impl std::fmt::Debug for SplitPemToolSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SplitPemToolSession").finish()
    }
}
#[async_trait]
impl Harness for SplitPemToolHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Mock
    }
    fn capabilities(&self) -> HarnessCapabilities {
        HarnessKind::Mock.capabilities()
    }
    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Mock,
            binary_name: "splitpemtool".to_owned(),
            available: true,
            binary_path: None,
            version: Some("1.0".to_owned()),
            capabilities: self.capabilities(),
        }
    }
    async fn start(
        &self,
        _cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(SplitPemToolSession { tx }))
    }
}
#[async_trait]
impl HarnessSession for SplitPemToolSession {
    fn native_session_id(&self) -> Option<String> {
        Some("spt_sid".to_owned())
    }
    fn is_closed(&self) -> bool {
        false
    }
    fn interaction_mode(&self) -> InteractionMode {
        InteractionMode::Build
    }
    fn supports_steering(&self) -> bool {
        true
    }
    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let tx = self.tx.clone();
        let tid = req.turn_id;
        tokio::spawn(async move {
            let _ = tx.send(HarnessEvent::TurnStarted {
                turn_id: tid.clone(),
                native_session_id: Some("spt_sid".to_owned()),
            });
            let _ = tx.send(HarnessEvent::AssistantDelta {
                turn_id: tid.clone(),
                item_id: "item_split".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "Intro ---".to_owned(),
            });
            let _ = tx.send(HarnessEvent::ToolCall {
                turn_id: tid.clone(),
                item_id: "tool_split".to_owned(),
                tool_name: "bash".to_owned(),
                summary: "inspect".to_owned(),
                arguments_redacted: None,
            });
            let _ = tx.send(HarnessEvent::ToolResult {
                turn_id: tid.clone(),
                item_id: "tool_split".to_owned(),
                tool_name: "bash".to_owned(),
                status: ToolStatus::Succeeded,
                summary: "ok".to_owned(),
                output_preview: None,
                duration_ms: 1,
            });
            let _ = tx.send(HarnessEvent::AssistantDelta {
                turn_id: tid.clone(),
                item_id: "item_split".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "--BEGIN PRIVATE KEY-----\nTOP_SECRET_ACROSS_TOOL\n-----END PRIVATE KEY-----\ndone".to_owned(),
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
        Ok(())
    }
    async fn steer(
        &self,
        _expected_turn_id: Option<&TurnId>,
        _prompt: String,
    ) -> Result<bool, HarnessError> {
        Ok(true)
    }
    async fn interrupt(&self, _t: &TurnId, _r: Option<String>) -> Result<bool, HarnessError> {
        Ok(true)
    }
    async fn resolve_approval(
        &self,
        _a: ApprovalId,
        _d: ApprovalDecision,
        _f: Option<String>,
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
async fn pem_header_split_across_tool_call_still_redacts_while_flushing_dashes() {
    let dir = TempDir::new().unwrap();
    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(SplitPemToolHarness));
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
    ws.send(Message::Text(
        serde_json::to_string(&ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let _ = recv_frame(&mut ws, "snapshot").await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_r7_sp_reg").unwrap(),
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
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_r7_sp_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Split PEM across tool".to_owned()),
                harness: Some(HarnessKind::Mock),
                harness_id: None,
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

    let mut all_frames = String::new();
    let mut saw_checkpoint = false;
    for _ in 0..80 {
        let frame = recv_frame(&mut ws, "split_pem").await;
        all_frames.push_str(&serde_json::to_string(&frame).unwrap());
        if matches!(
            frame,
            ServerFrame::Event(ref env) if matches!(env.event, DomainEvent::CheckpointCaptured { .. })
        ) {
            saw_checkpoint = true;
            break;
        }
    }
    assert!(saw_checkpoint);
    assert!(
        !all_frames.contains("TOP_SECRET_ACROSS_TOOL"),
        "split PEM header across tool call must still redact body in live frames"
    );

    let done = wait_for_checkpoints(&mut ws, &thr.thread.id, 1).await;
    let persisted_json = serde_json::to_string(&done.events).unwrap();
    assert!(!persisted_json.contains("TOP_SECRET_ACROSS_TOOL"));
    let pos_intro = done
        .events
        .iter()
        .position(|e| {
            matches!(
                &e.event,
                DomainEvent::TurnDelta { item_id, delta, .. }
                    if item_id == "item_split" && delta == "Intro ---"
            )
        })
        .expect("missing flushed Intro --- delta");
    let pos_tool = done
        .events
        .iter()
        .position(|e| matches!(&e.event, DomainEvent::ToolStarted { item_id, .. } if item_id == "tool_split"))
        .expect("missing tool_split");
    let pos_tool_done = done
        .events
        .iter()
        .position(|e| matches!(&e.event, DomainEvent::ToolCompleted { item_id, .. } if item_id == "tool_split"))
        .expect("missing tool_split completion");
    let after_delta = done
        .events
        .iter()
        .enumerate()
        .find_map(|(i, e)| match &e.event {
            DomainEvent::TurnDelta { item_id, delta, .. }
                if i > pos_tool_done && item_id == "item_split" =>
            {
                Some(delta.as_str())
            }
            _ => None,
        })
        .expect("missing post-tool delta");
    assert!(
        pos_intro < pos_tool,
        "expected Intro --- ({pos_intro}) < ToolStarted ({pos_tool})"
    );
    assert_eq!(after_delta, "[REDACTED]\ndone");
    server.shutdown().await;
}

#[derive(Debug)]
struct SteerFalseHarness {
    started: Arc<Notify>,
    release: Arc<Notify>,
    steer_called: Arc<Notify>,
}

#[derive(Debug)]
struct SteerFalseSession {
    tx: broadcast::Sender<HarnessEvent>,
    started: Arc<Notify>,
    release: Arc<Notify>,
    steer_called: Arc<Notify>,
}

#[async_trait]
impl Harness for SteerFalseHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Mock
    }
    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            supports_steer: true,
            ..HarnessKind::Mock.capabilities()
        }
    }
    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Mock,
            binary_name: "steerfalse".to_owned(),
            available: true,
            binary_path: Some("builtin://steerfalse".to_owned()),
            version: None,
            capabilities: self.capabilities(),
        }
    }
    async fn start(
        &self,
        _cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let (tx, _) = broadcast::channel(64);
        Ok(Box::new(SteerFalseSession {
            tx,
            started: Arc::clone(&self.started),
            release: Arc::clone(&self.release),
            steer_called: Arc::clone(&self.steer_called),
        }))
    }
}

#[async_trait]
impl HarnessSession for SteerFalseSession {
    fn native_session_id(&self) -> Option<String> {
        Some("sf_sid".to_owned())
    }
    fn is_closed(&self) -> bool {
        false
    }
    fn interaction_mode(&self) -> InteractionMode {
        InteractionMode::Build
    }
    fn supports_steering(&self) -> bool {
        true
    }
    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let tx = self.tx.clone();
        let started = Arc::clone(&self.started);
        let release = Arc::clone(&self.release);
        let tid = req.turn_id;
        tokio::spawn(async move {
            let _ = tx.send(HarnessEvent::TurnStarted {
                turn_id: tid.clone(),
                native_session_id: Some("sf_sid".to_owned()),
            });
            started.notify_one();
            release.notified().await;
            let _ = tx.send(HarnessEvent::TurnCompleted {
                turn_id: tid,
                status: TurnCompletionStatus::Succeeded,
                summary: None,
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
        self.steer_called.notify_one();
        Ok(false)
    }
    async fn interrupt(&self, _t: &TurnId, _r: Option<String>) -> Result<bool, HarnessError> {
        Ok(true)
    }
    async fn resolve_approval(
        &self,
        _a: ApprovalId,
        _d: ApprovalDecision,
        _f: Option<String>,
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
async fn worker_steer_ok_false_emits_skipped_notice_and_marks_outbox_failed() {
    use oap_domain::{Decision, DecisionReceipt, OutboxEffect, OutboxEffectPayload, OutboxLane};
    use oap_store::{CommitRequest, EventSink};

    let dir = TempDir::new().unwrap();
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let steer_called = Arc::new(Notify::new());
    let mut registry = HarnessRegistry::with_mock_config(MockHarnessConfig::default());
    registry.register(Arc::new(SteerFalseHarness {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
        steer_called: Arc::clone(&steer_called),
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
    ws.send(Message::Text(
        serde_json::to_string(&ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        })
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let _ = recv_frame(&mut ws, "snapshot").await;

    let reg: ProjectRegisterResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "reg",
            RpcMethod::ProjectRegister,
            serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_sf_reg").unwrap(),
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
    let thr: ThreadCreateResult = serde_json::from_value(
        rpc_call(
            &mut ws,
            "tc",
            RpcMethod::ThreadCreate,
            serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_sf_tc").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: Some("Steer false worker".to_owned()),
                harness: Some(HarnessKind::Mock),
                harness_id: None,
                model: None,
                interaction_mode: Some(InteractionMode::Build),
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("hold".to_owned()),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let turn_id = thr.turn_id.unwrap();
    tokio::time::timeout(Duration::from_secs(5), started.notified())
        .await
        .unwrap();

    let steer_outbox_id = {
        let state = server.state();
        let mut store = state.store.lock().unwrap();
        let outcome = store
            .commit_decision(CommitRequest {
                decision: Decision {
                    command_id: CommandId::new("cmd_sf_steer_outbox").unwrap(),
                    method: "thread.steer",
                    events: Vec::new(),
                    effects: vec![OutboxEffect {
                        lane: OutboxLane::ProviderTurn,
                        thread_id: Some(thr.thread.id.clone()),
                        payload: OutboxEffectPayload::SteerTurn {
                            thread_id: thr.thread.id.clone(),
                            turn_id: Some(turn_id),
                            prompt: "steer returning false".to_owned(),
                        },
                    }],
                    receipt: DecisionReceipt::ThreadSteered {
                        thread_id: thr.thread.id.clone(),
                        accepted: true,
                        promoted_queue_item_id: None,
                    },
                    replayed: false,
                },
                payload_sha256: "sf_steer_ok_false".to_owned(),
                response_json: "{}".to_owned(),
                now_ms: 10_000,
            })
            .unwrap();
        outcome.enqueued_outbox_ids[0]
    };
    server.state().provider_notify.notify_waiters();
    tokio::time::timeout(Duration::from_secs(5), steer_called.notified())
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let g: ThreadGetResult = serde_json::from_value(
                rpc_call(
                    &mut ws,
                    "tg_sf",
                    RpcMethod::ThreadGet,
                    serde_json::to_value(ThreadGetParams {
                        thread_id: thr.thread.id.clone(),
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
            if g.events.iter().any(|e| {
                matches!(
                    &e.event,
                    DomainEvent::TurnMessage {
                        role: MessageRole::System,
                        content,
                        ..
                    } if content.contains("Steer skipped: target turn already finished before steer was dispatched.")
                )
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let status = {
                let state = server.state();
                let store = state.store.lock().unwrap();
                store.outbox_status(steer_outbox_id).unwrap()
            };
            if status.as_deref() == Some("failed") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("steer outbox row returning Ok(false) must be marked failed");
    release.notify_waiters();
    let _ = wait_for_checkpoints(&mut ws, &thr.thread.id, 1).await;
    server.shutdown().await;
}

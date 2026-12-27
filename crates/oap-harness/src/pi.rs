//! Pi (`pi --mode rpc`) strict LF-only JSONL framing and real stdio subprocess adapter.
//!
//! Maps `prompt`, `steer`, `follow_up`, `abort`, and settles on `agent_settled` with `agent_end`
//! fallback while preserving literal UTF-8 `U+2028` and `U+2029` inside JSONL frames.

use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use oap_domain::{
    ApprovalDecision, ApprovalId, HarnessKind, InteractionMode, RpcErrorCode, ToolStatus,
    TurnCompletionStatus, TurnDeltaChannel, TurnId,
};
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex as AsyncMutex, broadcast};

use crate::framing::LfLineReader;
use crate::traits::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessSession,
    HarnessSessionConfig, SessionTurnState, TurnRequest, apply_canary_env,
    clear_state_turn_if_match, mark_closed_and_take_turn, probe_binary, wait_exit_summary,
};

/// Returns the canonical command arguments for launching `pi --no-extensions --no-mcp --mode rpc`.
pub fn pi_rpc_args() -> Vec<String> {
    vec![
        "--no-extensions".to_owned(),
        "--no-mcp".to_owned(),
        "--mode".to_owned(),
        "rpc".to_owned(),
    ]
}

/// Encodes a `pi --mode rpc` prompt command frame (terminated with LF by caller).
pub fn encode_pi_prompt(prompt: &str) -> Result<String, HarnessError> {
    serde_json::to_string(&json!({ "type": "prompt", "message": prompt }))
        .map_err(|_| HarnessError::Protocol("failed to encode pi prompt"))
}

/// Encodes a `pi --mode rpc` immediate mid-turn steer frame.
pub fn encode_pi_steer(prompt: &str) -> Result<String, HarnessError> {
    serde_json::to_string(&json!({ "type": "steer", "message": prompt }))
        .map_err(|_| HarnessError::Protocol("failed to encode pi steer"))
}

/// Encodes a `pi --mode rpc` queued follow-up frame.
pub fn encode_pi_follow_up(prompt: &str) -> Result<String, HarnessError> {
    serde_json::to_string(&json!({ "type": "follow_up", "message": prompt }))
        .map_err(|_| HarnessError::Protocol("failed to encode pi follow_up"))
}

/// Encodes a `pi --mode rpc` abort frame.
pub fn encode_pi_abort() -> Result<String, HarnessError> {
    serde_json::to_string(&json!({ "type": "abort" }))
        .map_err(|_| HarnessError::Protocol("failed to encode pi abort"))
}

/// Parses one LF-delimited JSONL line emitted by `pi --mode rpc`.
///
/// Recognizes `agent_settled` as the authoritative completion signal and supports `agent_end`
/// as fallback. Preserves literal UTF-8 `U+2028` and `U+2029` inside strings intact.
pub fn parse_pi_line(turn_id: &TurnId, line: &str) -> Result<Vec<HarnessEvent>, HarnessError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|_| HarnessError::Protocol("invalid pi JSON"))?;
    let kind = val
        .get("type")
        .and_then(Value::as_str)
        .ok_or(HarnessError::Protocol("pi frame missing 'type'"))?;

    match kind {
        "agent_start" => Ok(vec![HarnessEvent::TurnStarted {
            turn_id: turn_id.clone(),
            native_session_id: val
                .get("sessionId")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        }]),
        "message_update" => Ok(parse_pi_delta(turn_id, &val)),
        "message_end" => Ok(parse_pi_message_end(turn_id, &val)),
        "tool_execution_start" => Ok(vec![parse_pi_tool_start(turn_id, &val)]),
        "tool_execution_end" => Ok(vec![parse_pi_tool_end(turn_id, &val)]),
        "agent_settled" | "agent_end" => Ok(vec![parse_pi_completed(turn_id, &val)]),
        _ => Ok(Vec::new()),
    }
}

fn parse_pi_delta(turn_id: &TurnId, val: &Value) -> Vec<HarnessEvent> {
    let delta = val
        .get("assistantMessageEvent")
        .and_then(|e| e.get("delta"))
        .or_else(|| val.get("delta"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if delta.is_empty() {
        return Vec::new();
    }
    let item_id = val
        .get("itemId")
        .and_then(Value::as_str)
        .map_or_else(|| format!("pi_{turn_id}"), ToOwned::to_owned);
    vec![HarnessEvent::AssistantDelta {
        turn_id: turn_id.clone(),
        item_id,
        channel: TurnDeltaChannel::Text,
        delta: delta.to_owned(),
    }]
}

fn parse_pi_message_end(turn_id: &TurnId, val: &Value) -> Vec<HarnessEvent> {
    let content = val
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .or_else(|| val.get("text").and_then(Value::as_str))
        .unwrap_or("");
    if content.is_empty() {
        return Vec::new();
    }
    vec![HarnessEvent::AssistantMessage {
        turn_id: turn_id.clone(),
        item_id: format!("pi_msg_{turn_id}"),
        content: content.to_owned(),
    }]
}

fn parse_pi_tool_start(turn_id: &TurnId, val: &Value) -> HarnessEvent {
    let tool_name = val
        .get("toolName")
        .and_then(Value::as_str)
        .unwrap_or("tool")
        .to_owned();
    let item_id = val
        .get("toolCallId")
        .and_then(Value::as_str)
        .map_or_else(|| format!("pi_tool_{turn_id}"), ToOwned::to_owned);
    HarnessEvent::ToolCall {
        turn_id: turn_id.clone(),
        item_id,
        summary: format!("Running {tool_name}"),
        tool_name,
        arguments_redacted: None,
    }
}

fn parse_pi_tool_end(turn_id: &TurnId, val: &Value) -> HarnessEvent {
    let tool_name = val
        .get("toolName")
        .and_then(Value::as_str)
        .unwrap_or("tool")
        .to_owned();
    let item_id = val
        .get("toolCallId")
        .and_then(Value::as_str)
        .map_or_else(|| format!("pi_tool_{turn_id}"), ToOwned::to_owned);
    let is_error = val.get("isError").and_then(Value::as_bool).unwrap_or(false);
    HarnessEvent::ToolResult {
        turn_id: turn_id.clone(),
        item_id,
        summary: if is_error {
            format!("{tool_name} failed")
        } else {
            format!("{tool_name} succeeded")
        },
        tool_name,
        status: if is_error {
            ToolStatus::Failed
        } else {
            ToolStatus::Succeeded
        },
        output_preview: val
            .get("result")
            .and_then(Value::as_str)
            .map(|s| s.chars().take(240).collect()),
        duration_ms: 0,
    }
}

fn parse_pi_completed(turn_id: &TurnId, val: &Value) -> HarnessEvent {
    let aborted = val.get("aborted").and_then(Value::as_bool).unwrap_or(false);
    let is_error = val.get("isError").and_then(Value::as_bool).unwrap_or(false);
    let status = if aborted {
        TurnCompletionStatus::Interrupted
    } else if is_error {
        TurnCompletionStatus::Failed
    } else {
        TurnCompletionStatus::Succeeded
    };
    HarnessEvent::TurnCompleted {
        turn_id: turn_id.clone(),
        status,
        summary: val
            .get("summary")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        error_code: None,
        quiet: false,
        duration_ms: val.get("durationMs").and_then(Value::as_u64).unwrap_or(0),
    }
}

/// Pi BYO harness adapter spawning real `pi --mode rpc` stdio subprocesses.
#[derive(Debug, Clone)]
pub struct PiHarness {
    binary: String,
}

impl Default for PiHarness {
    fn default() -> Self {
        Self::new()
    }
}

impl PiHarness {
    /// Creates a new [`PiHarness`] targeting `"pi"` on `PATH`.
    pub fn new() -> Self {
        Self {
            binary: "pi".to_owned(),
        }
    }

    /// Creates a [`PiHarness`] targeting a custom executable path (for offline script tests).
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
        }
    }
}

struct PiSession {
    stdin: AsyncMutex<Option<ChildStdin>>,
    child: Arc<AsyncMutex<Child>>,
    turn_state: Arc<StdMutex<SessionTurnState>>,
    native_session_id: Arc<StdMutex<Option<String>>>,
    interaction_mode: InteractionMode,
    events_tx: broadcast::Sender<HarnessEvent>,
}

impl std::fmt::Debug for PiSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PiSession")
            .field("interaction_mode", &self.interaction_mode)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Harness for PiHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Pi
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            supports_steer: true,
            supports_resume: true,
            supports_fork: true,
            supports_permission_mediation: false,
            supports_plan_mode: false,
        }
    }

    async fn detect(&self) -> HarnessProbe {
        probe_binary(HarnessKind::Pi, &self.binary, self.capabilities())
    }

    async fn start(
        &self,
        cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let mut cmd = Command::new(&self.binary);
        cmd.args(pi_rpc_args())
            .current_dir(&cfg.workspace_path)
            .env_remove("OAP_AUTH_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        apply_canary_env(&mut cmd, cfg.canary_token.as_deref());

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                HarnessError::Unavailable("pi CLI not found on PATH")
            } else {
                HarnessError::Io(err)
            }
        })?;

        let stdin = child
            .stdin
            .take()
            .ok_or(HarnessError::Protocol("failed to capture pi stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or(HarnessError::Protocol("failed to capture pi stdout"))?;

        let (events_tx, _) = broadcast::channel(1024);
        let child_arc = Arc::new(AsyncMutex::new(child));
        let turn_state = Arc::new(StdMutex::new(SessionTurnState::default()));
        let native_session_id = Arc::new(StdMutex::new(cfg.native_session_id));

        let reader_child = Arc::clone(&child_arc);
        let reader_state = Arc::clone(&turn_state);
        let reader_native = Arc::clone(&native_session_id);
        let reader_tx = events_tx.clone();
        tokio::spawn(async move {
            let mut reader = LfLineReader::new(BufReader::new(stdout));
            let read_err = loop {
                match reader.next_line().await {
                    Ok(Some(line)) => {
                        let turn_opt = reader_state
                            .lock()
                            .ok()
                            .and_then(|g| g.active_turn_id.clone());
                        let Some(turn_id) = turn_opt else {
                            continue;
                        };
                        if let Ok(events) = parse_pi_line(&turn_id, &line) {
                            for ev in events {
                                if let HarnessEvent::TurnStarted {
                                    native_session_id: Some(ref sid),
                                    ..
                                } = ev
                                    && let Ok(mut g) = reader_native.lock()
                                {
                                    *g = Some(sid.clone());
                                }
                                if matches!(ev, HarnessEvent::TurnCompleted { .. }) {
                                    clear_state_turn_if_match(&reader_state, &turn_id);
                                }
                                let _ = reader_tx.send(ev);
                            }
                        }
                    }
                    Ok(None) => break None,
                    Err(err) => break Some(err.to_string()),
                }
            };

            if let Some(turn_id) = mark_closed_and_take_turn(&reader_state) {
                let summary = wait_exit_summary(&reader_child, "pi", read_err.as_deref()).await;
                let _ = reader_tx.send(HarnessEvent::TurnCompleted {
                    turn_id,
                    status: TurnCompletionStatus::Failed,
                    summary: Some(summary),
                    error_code: Some(RpcErrorCode::InternalError),
                    quiet: false,
                    duration_ms: 0,
                });
            }
        });

        Ok(Box::new(PiSession {
            stdin: AsyncMutex::new(Some(stdin)),
            child: child_arc,
            turn_state,
            native_session_id,
            interaction_mode: cfg.interaction_mode,
            events_tx,
        }))
    }
}

impl PiSession {
    async fn write_line(&self, line: &str) -> Result<(), HarnessError> {
        let mut guard = self.stdin.lock().await;
        if self.is_closed() {
            return Err(HarnessError::Closed);
        }
        let stdin = guard.as_mut().ok_or(HarnessError::Closed)?;
        stdin.write_all(line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
        Ok(())
    }
}

#[async_trait]
impl HarnessSession for PiSession {
    fn native_session_id(&self) -> Option<String> {
        self.native_session_id.lock().ok().and_then(|g| g.clone())
    }

    fn is_closed(&self) -> bool {
        self.turn_state.lock().map_or(true, |g| g.closed)
    }

    fn interaction_mode(&self) -> InteractionMode {
        self.interaction_mode
    }

    fn supports_steering(&self) -> bool {
        true
    }

    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let line = encode_pi_prompt(&req.prompt)?;
        let mut guard = self.stdin.lock().await;
        {
            let mut state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
            if state.closed {
                return Err(HarnessError::Closed);
            }
            state.active_turn_id = Some(req.turn_id.clone());
        }
        let Some(stdin) = guard.as_mut() else {
            clear_state_turn_if_match(&self.turn_state, &req.turn_id);
            return Err(HarnessError::Closed);
        };
        if let Err(err) = async {
            stdin.write_all(line.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.flush().await
        }
        .await
        {
            clear_state_turn_if_match(&self.turn_state, &req.turn_id);
            return Err(HarnessError::Io(err));
        }
        Ok(())
    }

    async fn steer(&self, prompt: String) -> Result<(), HarnessError> {
        let line = encode_pi_steer(&prompt)?;
        self.write_line(&line).await
    }

    async fn interrupt(
        &self,
        expected_turn_id: &TurnId,
        _reason: Option<String>,
    ) -> Result<bool, HarnessError> {
        let mut guard = self.stdin.lock().await;
        {
            let state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
            if state.active_turn_id.as_ref() != Some(expected_turn_id) {
                return Ok(false);
            }
            if state.closed {
                return Err(HarnessError::Closed);
            }
        }
        let stdin = guard.as_mut().ok_or(HarnessError::Closed)?;
        let line = encode_pi_abort()?;
        stdin.write_all(line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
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
        self.events_tx.subscribe()
    }

    async fn close(&self) -> Result<(), HarnessError> {
        let _ = mark_closed_and_take_turn(&self.turn_state);
        {
            let mut guard = self.stdin.lock().await;
            guard.take();
        }
        let mut child = self.child.lock().await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        Ok(())
    }
}

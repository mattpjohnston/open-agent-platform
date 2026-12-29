//! Pi (`pi --mode rpc`) strict LF-only JSONL framing and real stdio subprocess adapter.
//!
//! Maps `prompt`, `steer`, `follow_up`, `abort`, and settles on `agent_settled` with `agent_end`
//! fallback while preserving literal UTF-8 `U+2028` and `U+2029` inside JSONL frames.

use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use oap_domain::{
    ApprovalDecision, ApprovalId, HarnessKind, InteractionMode, RpcErrorCode, ToolStatus,
    TrustMode, TurnCompletionStatus, TurnDeltaChannel, TurnId,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex as AsyncMutex, broadcast};
use tokio::time::Instant;

use crate::framing::LfLineReader;
use crate::tools::{ToolCalls, argument_preview, text_preview};
use crate::traits::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessSession,
    HarnessSessionConfig, SessionTurnState, TurnRequest, apply_canary_env,
    clear_state_turn_if_match, format_detached_pipe_holder_diagnostic, mark_closed_and_take_turn,
    probe_binary, wait_exit_summary,
};

const DEFAULT_PI_PIPE_HOLDER_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_PI_GET_STATE_TIMEOUT: Duration = Duration::from_secs(3);
const PI_EXIT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const PI_SETTLE_GRACE: Duration = Duration::from_millis(250);

#[derive(Default)]
struct PiStream {
    message_index: u64,
    tools: ToolCalls,
    fallback: Option<(Instant, HarnessEvent)>,
}

impl PiStream {
    fn finish_pending(
        &mut self,
        state: &Arc<StdMutex<SessionTurnState>>,
        tx: &broadcast::Sender<HarnessEvent>,
    ) {
        if let Some((_, mut event)) = self.fallback.take()
            && let HarnessEvent::TurnCompleted { turn_id, .. } = &event
            && clear_state_turn_if_match(state, turn_id)
        {
            self.tools.observe(&mut event);
            let _ = tx.send(event);
        }
    }
}

/// Returns strict sandbox isolation arguments for `pi --no-extensions --no-mcp --mode rpc`.
pub fn pi_rpc_args() -> Vec<String> {
    vec![
        "--no-extensions".to_owned(),
        "--no-mcp".to_owned(),
        "--mode".to_owned(),
        "rpc".to_owned(),
    ]
}

/// Returns `true` when `raw` matches Pi 1.12.0's strict session ID syntax and cannot trigger
/// Pi's `--session <path|id>` file-path branch (rejects `/`, `\`, `.jsonl` suffixes, whitespace,
/// and leading/trailing punctuation).
pub fn is_valid_pi_session_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() != raw.len() || trimmed.len() > 256 {
        return false;
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    !trimmed.to_ascii_lowercase().ends_with(".jsonl")
}

/// Returns session-aware CLI arguments for `pi --mode rpc`.
///
/// Enforces `--no-extensions --no-mcp` strictly in `TrustMode::VaultSandbox`; preserves stock user
/// extensions and MCP configuration in `TrustMode::NativeLocal` (gated by digest-keyed trust
/// grants). Passes `--session <id>` (existing-session-only) and `--model <model>` when configured.
pub fn pi_rpc_args_for_session(cfg: &HarnessSessionConfig) -> Vec<String> {
    let mut args = if cfg.trust_mode == TrustMode::VaultSandbox {
        pi_rpc_args()
    } else {
        vec!["--mode".to_owned(), "rpc".to_owned()]
    };
    if let Some(ref model) = cfg.model
        && !model.trim().is_empty()
    {
        args.push("--model".to_owned());
        args.push(model.trim().to_owned());
    }
    if let Some(ref sid) = cfg.native_session_id
        && !sid.trim().is_empty()
    {
        args.push("--session".to_owned());
        args.push(sid.trim().to_owned());
    }
    args
}

/// Encodes a `pi --mode rpc` `get_state` query frame (terminated with LF by caller).
pub fn encode_pi_get_state() -> Result<String, HarnessError> {
    serde_json::to_string(&json!({ "type": "get_state" }))
        .map_err(|_| HarnessError::Protocol("failed to encode pi get_state"))
}

/// Extracts `data.sessionId` from a Pi `response` frame for `command: "get_state"`.
fn extract_pi_get_state_session_id(line: &str) -> Option<String> {
    let val: Value = serde_json::from_str(line.trim()).ok()?;
    if val.get("type").and_then(Value::as_str) != Some("response") {
        return None;
    }
    if val.get("command").and_then(Value::as_str) != Some("get_state") {
        return None;
    }
    if val.get("success").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    val.pointer("/data/sessionId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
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
    // A standalone frame has no subsequent input, equivalent to EOF.
    let mut stream = PiStream::default();
    let mut events = parse_pi_frame(turn_id, line, &mut stream)?;
    if let Some((_, fallback)) = stream.fallback {
        events.push(fallback);
    }
    Ok(events)
}

fn parse_pi_frame(
    turn_id: &TurnId,
    line: &str,
    stream: &mut PiStream,
) -> Result<Vec<HarnessEvent>, HarnessError> {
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
        "agent_start" => {
            stream.fallback = None;
            Ok(vec![HarnessEvent::TurnStarted {
                turn_id: turn_id.clone(),
                native_session_id: val
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            }])
        }
        "auto_retry_start" | "compaction_start" => {
            stream.fallback = None;
            Ok(Vec::new())
        }
        "message_update" | "message_end"
            if val
                .pointer("/message/role")
                .and_then(Value::as_str)
                .is_some_and(|role| role != "assistant") =>
        {
            stream.fallback = None;
            Ok(Vec::new())
        }
        "message_update" => {
            stream.fallback = None;
            Ok(parse_pi_delta(turn_id, &val, stream.message_index))
        }
        "message_end" => {
            stream.fallback = None;
            let events = parse_pi_message_end(turn_id, &val, stream.message_index);
            stream.message_index += 1;
            Ok(events)
        }
        "tool_execution_start" => {
            stream.fallback = None;
            Ok(vec![parse_pi_tool_start(turn_id, &val)])
        }
        "tool_execution_end" => {
            stream.fallback = None;
            Ok(vec![parse_pi_tool_end(turn_id, &val)])
        }
        "agent_end" => {
            if val.get("willRetry").and_then(Value::as_bool) == Some(true) {
                stream.fallback = None;
            } else {
                stream.fallback.get_or_insert_with(|| {
                    (
                        Instant::now() + PI_SETTLE_GRACE,
                        parse_pi_completed(turn_id, &val),
                    )
                });
            }
            Ok(Vec::new())
        }
        "agent_settled" => {
            stream.fallback = None;
            Ok(vec![parse_pi_completed(turn_id, &val)])
        }
        _ => Ok(Vec::new()),
    }
}

fn parse_pi_delta(turn_id: &TurnId, val: &Value, message_index: u64) -> Vec<HarnessEvent> {
    let nested = val.get("assistantMessageEvent");
    let event = nested.unwrap_or(val);
    let channel = match event.get("type").and_then(Value::as_str) {
        Some("text_delta") => TurnDeltaChannel::Text,
        Some("thinking_delta") => TurnDeltaChannel::Reasoning,
        Some("message_update") if nested.is_none() => TurnDeltaChannel::Text,
        _ => return Vec::new(),
    };
    let delta = event.get("delta").and_then(Value::as_str).unwrap_or("");
    if delta.is_empty() {
        return Vec::new();
    }
    vec![HarnessEvent::AssistantDelta {
        turn_id: turn_id.clone(),
        item_id: format!("pi_{turn_id}_{message_index}"),
        channel,
        delta: delta.to_owned(),
    }]
}

fn parse_pi_message_end(turn_id: &TurnId, val: &Value, message_index: u64) -> Vec<HarnessEvent> {
    let content = match val.pointer("/message/content") {
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter(|block| block["type"] == "text")
            .filter_map(|block| block.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        Some(Value::String(text)) => text.clone(),
        _ => val
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
    };
    if content.is_empty() {
        return Vec::new();
    }
    vec![HarnessEvent::AssistantMessage {
        turn_id: turn_id.clone(),
        item_id: format!("pi_{turn_id}_{message_index}"),
        content,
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
        arguments_redacted: argument_preview(val.get("args")),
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
        output_preview: val.get("result").and_then(text_preview),
        duration_ms: val.get("durationMs").and_then(Value::as_u64).unwrap_or(0),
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
    pipe_holder_timeout: Duration,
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
            pipe_holder_timeout: DEFAULT_PI_PIPE_HOLDER_TIMEOUT,
        }
    }

    /// Creates a [`PiHarness`] targeting a custom executable path (for offline script tests).
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
            pipe_holder_timeout: DEFAULT_PI_PIPE_HOLDER_TIMEOUT,
        }
    }

    /// Overrides how long the reader waits for stdout EOF after the `pi` subprocess has exited
    /// before failing closed with a detached-pipe-holder diagnostic (`G-29`).
    #[must_use]
    pub const fn with_pipe_holder_timeout(mut self, timeout: Duration) -> Self {
        self.pipe_holder_timeout = timeout;
        self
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
        let requested_sid = cfg
            .native_session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(ref sid) = requested_sid
            && !is_valid_pi_session_id(sid)
        {
            return Err(HarnessError::SessionNotFound(
                "pi session ID is not valid for exact workspace resume",
            ));
        }
        let mut cmd = Command::new(&self.binary);
        cmd.args(pi_rpc_args_for_session(&cfg))
            .current_dir(&cfg.workspace_path)
            .env_remove("OAP_AUTH_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(if requested_sid.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .kill_on_drop(true);
        apply_canary_env(&mut cmd, cfg.canary_token.as_deref());

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                HarnessError::Unavailable("pi CLI not found on PATH")
            } else {
                HarnessError::Io(err)
            }
        })?;

        let stderr_task = child.stderr.take().map(spawn_bounded_stderr_drain);
        let mut stdin = child
            .stdin
            .take()
            .ok_or(HarnessError::Protocol("failed to capture pi stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or(HarnessError::Protocol("failed to capture pi stdout"))?;

        let mut reader = LfLineReader::new(BufReader::new(stdout));
        let mut initial_session_id = requested_sid.clone();
        // Pi 1.12.0 emits `agent_start` without `sessionId`; query `get_state` on startup so
        // `native_session_id()` is populated immediately for model-change and restart continuity.
        let get_state_line = encode_pi_get_state()?;
        let write_ok = stdin.write_all(get_state_line.as_bytes()).await.is_ok()
            && stdin.write_all(b"\n").await.is_ok()
            && stdin.flush().await.is_ok();
        let (probed_sid, stdout_diag) = if write_ok {
            probe_pi_startup_state(&mut reader).await
        } else {
            (None, String::new())
        };
        if let Some(expected_sid) = requested_sid.as_deref() {
            verify_pi_resume_startup(
                &mut child,
                stderr_task,
                expected_sid,
                probed_sid.as_deref(),
                &stdout_diag,
            )
            .await?;
            initial_session_id = Some(expected_sid.to_owned());
        } else if let Some(sid) = probed_sid {
            initial_session_id = Some(sid);
        }

        let (events_tx, _) = broadcast::channel(1024);
        let child_arc = Arc::new(AsyncMutex::new(child));
        let turn_state = Arc::new(StdMutex::new(SessionTurnState::default()));
        let native_session_id = Arc::new(StdMutex::new(initial_session_id));

        spawn_pi_reader(
            reader,
            Arc::clone(&child_arc),
            Arc::clone(&turn_state),
            Arc::clone(&native_session_id),
            events_tx.clone(),
            self.pipe_holder_timeout,
        );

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

const MAX_PI_STARTUP_DIAG_BYTES: usize = 4096;

fn spawn_bounded_stderr_drain(
    mut stderr: tokio::process::ChildStderr,
) -> tokio::task::JoinHandle<String> {
    tokio::spawn(async move {
        let mut collected = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(n) = stderr.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if collected.len() < MAX_PI_STARTUP_DIAG_BYTES {
                let take = (MAX_PI_STARTUP_DIAG_BYTES - collected.len()).min(n);
                collected.extend_from_slice(&buf[..take]);
            }
        }
        String::from_utf8_lossy(&collected).into_owned()
    })
}

async fn probe_pi_startup_state(
    reader: &mut LfLineReader<BufReader<tokio::process::ChildStdout>>,
) -> (Option<String>, String) {
    let deadline = Instant::now() + DEFAULT_PI_GET_STATE_TIMEOUT;
    let mut diag = String::new();
    loop {
        match tokio::time::timeout_at(deadline, reader.next_line()).await {
            Ok(Ok(Some(line))) => {
                if let Some(sid) = extract_pi_get_state_session_id(&line) {
                    return (Some(sid), diag);
                }
                if diag.len() < MAX_PI_STARTUP_DIAG_BYTES && !line.trim_start().starts_with('{') {
                    let remaining = MAX_PI_STARTUP_DIAG_BYTES - diag.len();
                    let snippet: String = line.chars().take(remaining).collect();
                    diag.push_str(&snippet);
                    diag.push('\n');
                }
            }
            Ok(Ok(None) | Err(_)) | Err(_) => return (None, diag),
        }
    }
}

async fn verify_pi_resume_startup(
    child: &mut Child,
    stderr_task: Option<tokio::task::JoinHandle<String>>,
    expected_sid: &str,
    probed_sid: Option<&str>,
    stdout_diag: &str,
) -> Result<(), HarnessError> {
    if let Some(actual_sid) = probed_sid {
        if actual_sid == expected_sid {
            return Ok(());
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(HarnessError::SessionNotFound(
            "pi resolved a different session ID than requested",
        ));
    }
    let exited = match child.try_wait() {
        Ok(Some(_)) => true,
        _ => tokio::time::timeout(Duration::from_millis(150), child.wait())
            .await
            .is_ok(),
    };
    if !exited {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    let stderr_diag = match stderr_task {
        Some(handle) => tokio::time::timeout(Duration::from_millis(150), handle)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default(),
        None => String::new(),
    };
    let combined_lower = format!("{stdout_diag}\n{stderr_diag}").to_ascii_lowercase();
    let missing_hint = [
        "no session found",
        "different project",
        "aborted",
        "enoent",
        "not found",
    ]
    .iter()
    .any(|needle| combined_lower.contains(needle));
    if missing_hint || exited {
        Err(HarnessError::SessionNotFound(
            "pi session not found in workspace",
        ))
    } else {
        Err(HarnessError::Protocol(
            "pi did not confirm resumed session state before timeout",
        ))
    }
}

fn spawn_pi_reader(
    mut reader: LfLineReader<BufReader<tokio::process::ChildStdout>>,
    reader_child: Arc<AsyncMutex<Child>>,
    reader_state: Arc<StdMutex<SessionTurnState>>,
    reader_native: Arc<StdMutex<Option<String>>>,
    reader_tx: broadcast::Sender<HarnessEvent>,
    pipe_holder_timeout: Duration,
) {
    tokio::spawn(async move {
        let mut detached_pipe_holder_exit = None;
        let mut stream = PiStream::default();
        let mut exit_poll = tokio::time::interval(PI_EXIT_POLL_INTERVAL);
        let mut exit_deadline: Option<(Option<i32>, Instant)> = None;
        let read_err = loop {
            // Keep the partial line pinned across timer ticks. Neither deadline restarts on data.
            let line_fut = reader.next_line();
            tokio::pin!(line_fut);
            let outcome = loop {
                let fallback_at = stream.fallback.as_ref().map(|(at, _)| *at);
                tokio::select! {
                    biased;
                    () = wait_for_deadline(exit_deadline.map(|(_, at)| at)) => {
                        break Err(exit_deadline.and_then(|(code, _)| code));
                    }
                    () = wait_for_deadline(fallback_at) => {
                        stream.finish_pending(&reader_state, &reader_tx);
                    }
                    _ = exit_poll.tick(), if exit_deadline.is_none() => {
                        if let Ok(Some(status)) = reader_child.lock().await.try_wait() {
                            exit_deadline = Some((status.code(), Instant::now() + pipe_holder_timeout));
                        }
                    }
                    res = &mut line_fut => break Ok(res),
                }
            };

            match outcome {
                Ok(Ok(Some(line))) => {
                    dispatch_pi_line(
                        &line,
                        &mut stream,
                        &reader_state,
                        &reader_native,
                        &reader_tx,
                    );
                }
                Ok(Ok(None)) => break None,
                Ok(Err(err)) => break Some(err.to_string()),
                Err(exit_code) => {
                    detached_pipe_holder_exit = Some(exit_code);
                    break None;
                }
            }
        };

        stream.finish_pending(&reader_state, &reader_tx);
        if let Some(turn_id) = mark_closed_and_take_turn(&reader_state) {
            let summary = if let Some(exit_code) = detached_pipe_holder_exit {
                format_detached_pipe_holder_diagnostic("pi", exit_code, pipe_holder_timeout)
            } else {
                wait_exit_summary(&reader_child, "pi", read_err.as_deref()).await
            };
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
}

async fn wait_for_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(at) if at <= Instant::now() => (),
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

fn dispatch_pi_line(
    line: &str,
    stream: &mut PiStream,
    reader_state: &Arc<StdMutex<SessionTurnState>>,
    reader_native: &Arc<StdMutex<Option<String>>>,
    reader_tx: &broadcast::Sender<HarnessEvent>,
) {
    if let Some(sid) = extract_pi_get_state_session_id(line)
        && let Ok(mut g) = reader_native.lock()
    {
        *g = Some(sid);
        return;
    }
    let turn_opt = reader_state
        .lock()
        .ok()
        .and_then(|g| g.active_turn_id.clone());
    let Some(turn_id) = turn_opt else {
        return;
    };
    if let Ok(events) = parse_pi_frame(&turn_id, line, stream) {
        for mut ev in events {
            stream.tools.observe(&mut ev);
            if let HarnessEvent::TurnStarted {
                native_session_id: Some(ref sid),
                ..
            } = ev
                && let Ok(mut g) = reader_native.lock()
            {
                *g = Some(sid.clone());
            }
            if matches!(ev, HarnessEvent::TurnCompleted { .. }) {
                clear_state_turn_if_match(reader_state, &turn_id);
            }
            let _ = reader_tx.send(ev);
        }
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

    async fn steer(
        &self,
        expected_turn_id: Option<&TurnId>,
        prompt: String,
    ) -> Result<bool, HarnessError> {
        let line = encode_pi_steer(&prompt)?;
        let mut guard = self.stdin.lock().await;
        {
            let state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
            if expected_turn_id.is_some_and(|exp| state.active_turn_id.as_ref() != Some(exp)) {
                return Ok(false);
            }
            if state.closed {
                return Err(HarnessError::Closed);
            }
        }
        let stdin = guard.as_mut().ok_or(HarnessError::Closed)?;
        stdin.write_all(line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
        Ok(true)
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

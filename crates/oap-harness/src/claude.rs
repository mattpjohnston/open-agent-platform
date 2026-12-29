//! Claude Code (`claude -p --input-format stream-json --output-format stream-json --verbose`)
//! protocol framing and real stdio subprocess adapter.
//!
//! Enforces explicit `--permission-mode` on host-direct runs. Strict `--bare --strict-mcp-config`
//! isolation flags are enforced in `TrustMode::VaultSandbox`; `TrustMode::NativeLocal` preserves
//! stock user configuration behind digest-keyed workspace trust grants.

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
use tokio::process::{Child, ChildStderr, ChildStdin, Command};
use tokio::sync::{Mutex as AsyncMutex, broadcast};

use crate::framing::LfLineReader;
use crate::tools::{ToolCalls, argument_preview, text_preview};
use crate::traits::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessSession,
    HarnessSessionConfig, SessionTurnState, TurnRequest, apply_canary_env,
    clear_state_turn_if_match, is_session_not_found_message, mark_closed_and_take_turn,
    probe_binary, wait_exit_summary,
};

const MAX_STDERR_CAPTURE_BYTES: usize = 8192;

/// Explicit Claude permission mode passed via `--permission-mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaudePermissionMode {
    /// Default interactive permission prompting.
    Default,
    /// Accept file edits while still mediating commands.
    AcceptEdits,
    /// Read-only planning mode.
    Plan,
    /// Only permitted inside isolated `VaultSandbox` containers (`--network none`).
    BypassPermissionsSandboxOnly,
}

impl ClaudePermissionMode {
    /// Returns the exact CLI flag value for `--permission-mode`.
    pub const fn as_flag(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::AcceptEdits => "acceptEdits",
            Self::Plan => "plan",
            Self::BypassPermissionsSandboxOnly => "bypassPermissions",
        }
    }
}

/// Validated argument builder for `claude` headless streaming invocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaudeArgsConfig {
    /// Execution trust boundary (prevents `bypassPermissions` on host-direct runs).
    pub trust_mode: TrustMode,
    /// Explicit permission mode.
    pub permission_mode: ClaudePermissionMode,
    /// Optional model override.
    pub model: Option<String>,
    /// Optional native session ID to resume.
    pub resume_session_id: Option<String>,
    /// Include partial streaming messages when true.
    pub include_partial_messages: bool,
}

impl ClaudeArgsConfig {
    /// Builds validated `claude` CLI arguments matching `SPIKE-DAY1-HARNESS-CONTRACT.md`.
    pub fn build_args(&self) -> Result<Vec<String>, HarnessError> {
        if self.trust_mode == TrustMode::NativeLocal
            && self.permission_mode == ClaudePermissionMode::BypassPermissionsSandboxOnly
        {
            return Err(HarnessError::InvalidConfig(
                "bypassPermissions is forbidden on NativeLocal host-direct runs",
            ));
        }

        let mut args = Vec::with_capacity(14);
        if self.trust_mode == TrustMode::VaultSandbox {
            args.push("--bare".to_owned());
        }
        args.extend([
            "-p".to_owned(),
            "--input-format".to_owned(),
            "stream-json".to_owned(),
            "--output-format".to_owned(),
            "stream-json".to_owned(),
            "--verbose".to_owned(),
        ]);
        if self.trust_mode == TrustMode::VaultSandbox {
            args.push("--strict-mcp-config".to_owned());
        }
        args.extend([
            "--permission-mode".to_owned(),
            self.permission_mode.as_flag().to_owned(),
        ]);

        if self.include_partial_messages {
            args.push("--include-partial-messages".to_owned());
        }
        if let Some(ref model) = self.model
            && !model.trim().is_empty()
        {
            args.push("--model".to_owned());
            args.push(model.trim().to_owned());
        }
        if let Some(ref sid) = self.resume_session_id
            && !sid.trim().is_empty()
        {
            args.push("--resume".to_owned());
            args.push(sid.trim().to_owned());
        }
        Ok(args)
    }
}

/// Encodes a single user prompt frame for `claude --input-format stream-json`.
pub fn encode_claude_user_turn(prompt: &str) -> Result<String, HarnessError> {
    let payload = json!({
        "type": "user",
        "message": {
            "role": "user",
            "content": prompt,
        }
    });
    serde_json::to_string(&payload)
        .map_err(|_| HarnessError::Protocol("failed to encode claude turn"))
}

/// Parses one LF-delimited NDJSON line emitted by `claude --output-format stream-json`.
pub fn parse_claude_ndjson_line(
    turn_id: &TurnId,
    line: &str,
) -> Result<Vec<HarnessEvent>, HarnessError> {
    parse_claude_frame(turn_id, line, &mut 0)
}

fn parse_claude_frame(
    turn_id: &TurnId,
    line: &str,
    message_index: &mut u64,
) -> Result<Vec<HarnessEvent>, HarnessError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|_| HarnessError::Protocol("invalid claude JSON"))?;
    if val
        .get("parent_tool_use_id")
        .is_some_and(|id| !id.is_null())
    {
        return Ok(Vec::new());
    }
    let event_type = val
        .get("type")
        .and_then(Value::as_str)
        .ok_or(HarnessError::Protocol("claude frame missing 'type'"))?;

    match event_type {
        "system" => {
            let subtype = val.get("subtype").and_then(Value::as_str).unwrap_or("");
            if subtype == "init" {
                let session_id = val
                    .get("session_id")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                return Ok(vec![HarnessEvent::TurnStarted {
                    turn_id: turn_id.clone(),
                    native_session_id: session_id,
                }]);
            }
            Ok(Vec::new())
        }
        "stream_event" => Ok(parse_stream_event(turn_id, &val, *message_index)),
        "assistant" => {
            let events = parse_assistant_message(turn_id, &val, *message_index);
            *message_index += 1;
            Ok(events)
        }
        "user" => Ok(parse_tool_results_in_user_frame(turn_id, &val)),
        "result" => Ok(vec![parse_result_frame(turn_id, &val)]),
        _ => Ok(Vec::new()),
    }
}

fn parse_stream_event(turn_id: &TurnId, val: &Value, message_index: u64) -> Vec<HarnessEvent> {
    let Some(ev) = val.get("event") else {
        return Vec::new();
    };
    if ev.get("type").and_then(Value::as_str) != Some("content_block_delta") {
        return Vec::new();
    }
    let Some(delta) = ev.get("delta") else {
        return Vec::new();
    };
    let delta_type = delta.get("type").and_then(Value::as_str).unwrap_or("");
    let (channel, text) = match delta_type {
        "text_delta" => (
            TurnDeltaChannel::Text,
            delta.get("text").and_then(Value::as_str).unwrap_or(""),
        ),
        "thinking_delta" => (
            TurnDeltaChannel::Reasoning,
            delta.get("thinking").and_then(Value::as_str).unwrap_or(""),
        ),
        _ => return Vec::new(),
    };
    if text.is_empty() {
        return Vec::new();
    }
    vec![HarnessEvent::AssistantDelta {
        turn_id: turn_id.clone(),
        item_id: format!("claude_{turn_id}_{message_index}"),
        channel,
        delta: text.to_owned(),
    }]
}

fn parse_assistant_message(turn_id: &TurnId, val: &Value, message_index: u64) -> Vec<HarnessEvent> {
    let mut events = Vec::new();
    let item_base = format!("claude_{turn_id}_{message_index}");

    let Some(blocks) = val
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(Value::as_array)
    else {
        return events;
    };

    let mut text_parts = Vec::new();
    for (idx, block) in blocks.iter().enumerate() {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(t) = block.get("text").and_then(Value::as_str)
                    && !t.is_empty()
                {
                    text_parts.push(t);
                }
            }
            Some("tool_use") => {
                let tool_name = block
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_owned();
                let item_id = block
                    .get("id")
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("{item_base}_tool_{idx}"), ToOwned::to_owned);
                events.push(HarnessEvent::ToolCall {
                    turn_id: turn_id.clone(),
                    item_id,
                    summary: format!("Invoke {tool_name}"),
                    tool_name,
                    arguments_redacted: argument_preview(block.get("input")),
                });
            }
            _ => {}
        }
    }

    if !text_parts.is_empty() {
        events.push(HarnessEvent::AssistantMessage {
            turn_id: turn_id.clone(),
            item_id: item_base,
            content: text_parts.join("\n"),
        });
    }

    events
}

fn parse_tool_results_in_user_frame(turn_id: &TurnId, val: &Value) -> Vec<HarnessEvent> {
    let mut events = Vec::new();
    let Some(blocks) = val
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(Value::as_array)
    else {
        return events;
    };
    for (idx, block) in blocks.iter().enumerate() {
        if block.get("type").and_then(Value::as_str) == Some("tool_result") {
            let item_id = block
                .get("tool_use_id")
                .and_then(Value::as_str)
                .map_or_else(|| format!("claude_res_{turn_id}_{idx}"), ToOwned::to_owned);
            let is_error = block
                .get("is_error")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let preview = block.get("content").and_then(text_preview);
            events.push(HarnessEvent::ToolResult {
                turn_id: turn_id.clone(),
                item_id,
                tool_name: "tool".to_owned(),
                status: if is_error {
                    ToolStatus::Failed
                } else {
                    ToolStatus::Succeeded
                },
                summary: if is_error {
                    "Tool returned error".to_owned()
                } else {
                    "Tool succeeded".to_owned()
                },
                output_preview: preview,
                duration_ms: 0,
            });
        }
    }
    events
}

fn parse_result_status_and_summary(val: &Value) -> (TurnCompletionStatus, Option<String>) {
    let is_error = val
        .get("is_error")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let subtype = val.get("subtype").and_then(Value::as_str).unwrap_or("");
    let denials = val
        .get("permission_denials")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let status = if denials > 0 && is_error {
        TurnCompletionStatus::Blocked
    } else if is_error || subtype.starts_with("error") {
        TurnCompletionStatus::Failed
    } else {
        TurnCompletionStatus::Succeeded
    };
    let summary = val
        .get("result")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            val.get("errors")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .filter(|s| !s.trim().is_empty())
        });
    (status, summary)
}

fn parse_result_frame(turn_id: &TurnId, val: &Value) -> HarnessEvent {
    let (status, summary) = parse_result_status_and_summary(val);
    let duration_ms = val.get("duration_ms").and_then(Value::as_u64).unwrap_or(0);

    HarnessEvent::TurnCompleted {
        turn_id: turn_id.clone(),
        status,
        summary,
        error_code: None,
        quiet: false,
        duration_ms,
    }
}

/// Claude Code BYO harness adapter spawning real stdio `stream-json` subprocesses.
#[derive(Debug, Clone)]
pub struct ClaudeHarness {
    binary: String,
}

impl Default for ClaudeHarness {
    fn default() -> Self {
        Self::new()
    }
}

impl ClaudeHarness {
    /// Creates a new [`ClaudeHarness`] targeting the `"claude"` CLI on `PATH`.
    pub fn new() -> Self {
        Self {
            binary: "claude".to_owned(),
        }
    }

    /// Creates a [`ClaudeHarness`] targeting a custom executable path (for offline script tests).
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Computes validated CLI arguments for a session config.
    pub fn args_for_session(cfg: &HarnessSessionConfig) -> Result<Vec<String>, HarnessError> {
        let permission_mode = match cfg.interaction_mode {
            InteractionMode::Plan => ClaudePermissionMode::Plan,
            InteractionMode::Build => ClaudePermissionMode::AcceptEdits,
        };
        let args_cfg = ClaudeArgsConfig {
            trust_mode: cfg.trust_mode,
            permission_mode,
            model: cfg.model.clone(),
            resume_session_id: cfg.native_session_id.clone(),
            include_partial_messages: true,
        };
        args_cfg.build_args()
    }
}

struct ClaudeSession {
    stdin: AsyncMutex<Option<ChildStdin>>,
    child: Arc<AsyncMutex<Child>>,
    turn_state: Arc<StdMutex<SessionTurnState>>,
    native_session_id: Arc<StdMutex<Option<String>>>,
    exit_stale_rx: tokio::sync::watch::Receiver<Option<bool>>,
    interaction_mode: InteractionMode,
    events_tx: broadcast::Sender<HarnessEvent>,
}

impl std::fmt::Debug for ClaudeSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaudeSession")
            .field("interaction_mode", &self.interaction_mode)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Harness for ClaudeHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Claude
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            supports_steer: false,
            supports_resume: true,
            supports_fork: true,
            supports_permission_mediation: false,
            supports_plan_mode: true,
        }
    }

    async fn detect(&self) -> HarnessProbe {
        probe_binary(HarnessKind::Claude, &self.binary, self.capabilities())
    }

    async fn start(
        &self,
        cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let args = Self::args_for_session(&cfg)?;
        let mut cmd = Command::new(&self.binary);
        cmd.args(&args)
            .current_dir(&cfg.workspace_path)
            .env_remove("OAP_AUTH_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        apply_canary_env(&mut cmd, cfg.canary_token.as_deref());

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                HarnessError::Unavailable("claude CLI not found on PATH")
            } else {
                HarnessError::Io(err)
            }
        })?;

        let stdin = child
            .stdin
            .take()
            .ok_or(HarnessError::Protocol("failed to capture claude stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or(HarnessError::Protocol("failed to capture claude stdout"))?;
        let stderr = child.stderr.take();
        let stderr_buf = Arc::new(StdMutex::new(Vec::new()));
        let stderr_task =
            stderr.map(|err| spawn_claude_stderr_reader(err, Arc::clone(&stderr_buf)));

        let (events_tx, _) = broadcast::channel(1024);
        let child_arc = Arc::new(AsyncMutex::new(child));
        let turn_state = Arc::new(StdMutex::new(SessionTurnState::default()));
        let had_resume_id = cfg
            .native_session_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let native_session_id = Arc::new(StdMutex::new(cfg.native_session_id));
        let (exit_stale_tx, exit_stale_rx) = tokio::sync::watch::channel::<Option<bool>>(None);

        spawn_claude_reader(
            stdout,
            stderr_buf,
            stderr_task,
            Arc::clone(&child_arc),
            Arc::clone(&turn_state),
            Arc::clone(&native_session_id),
            exit_stale_tx,
            had_resume_id,
            events_tx.clone(),
        );

        Ok(Box::new(ClaudeSession {
            stdin: AsyncMutex::new(Some(stdin)),
            child: child_arc,
            turn_state,
            native_session_id,
            exit_stale_rx,
            interaction_mode: cfg.interaction_mode,
            events_tx,
        }))
    }
}

fn spawn_claude_stderr_reader(
    mut stderr: ChildStderr,
    buf: Arc<StdMutex<Vec<u8>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut chunk = [0u8; 4096];
        loop {
            match stderr.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Ok(mut g) = buf.lock() {
                        let remaining = MAX_STDERR_CAPTURE_BYTES.saturating_sub(g.len());
                        if remaining > 0 {
                            g.extend_from_slice(&chunk[..n.min(remaining)]);
                        }
                    }
                }
            }
        }
    })
}

fn captured_stderr_text(buf: &Arc<StdMutex<Vec<u8>>>) -> String {
    buf.lock()
        .map(|g| String::from_utf8_lossy(&g).into_owned())
        .unwrap_or_default()
}

async fn is_claude_stale_resume(
    summary: Option<&str>,
    stderr_buf: &Arc<StdMutex<Vec<u8>>>,
    stderr_task: &mut Option<tokio::task::JoinHandle<()>>,
) -> bool {
    if summary.is_some_and(is_session_not_found_message)
        || is_session_not_found_message(&captured_stderr_text(stderr_buf))
    {
        return true;
    }
    if let Some(handle) = stderr_task.take() {
        // Dropping `handle` on timeout detaches the stderr drain task so a live child never hits SIGPIPE.
        let _ = tokio::time::timeout(Duration::from_millis(250), handle).await;
        return is_session_not_found_message(&captured_stderr_text(stderr_buf));
    }
    false
}

fn observe_pre_init_stdout_line(
    line: &str,
    had_resume_id: bool,
    saw_init: &mut bool,
    saw_stale_resume: &mut bool,
    reader_native: &Arc<StdMutex<Option<String>>>,
    exit_stale_tx: &tokio::sync::watch::Sender<Option<bool>>,
) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return;
    };
    if val
        .get("parent_tool_use_id")
        .is_some_and(|id| !id.is_null())
    {
        return;
    }
    match val.get("type").and_then(Value::as_str) {
        Some("system") if val.get("subtype").and_then(Value::as_str) == Some("init") => {
            *saw_init = true;
            if let Some(sid) = val.get("session_id").and_then(Value::as_str)
                && let Ok(mut g) = reader_native.lock()
            {
                *g = Some(sid.to_owned());
            }
        }
        Some("result") if had_resume_id && !*saw_init => {
            let (status, summary) = parse_result_status_and_summary(&val);
            if status == TurnCompletionStatus::Failed
                && summary.as_deref().is_some_and(is_session_not_found_message)
            {
                *saw_stale_resume = true;
                if let Ok(mut g) = reader_native.lock() {
                    *g = None;
                }
                let _ = exit_stale_tx.send(Some(true));
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn classify_pre_init_turn_completed(
    had_resume_id: bool,
    saw_init: bool,
    status: TurnCompletionStatus,
    summary: Option<&str>,
    error_code: &mut Option<RpcErrorCode>,
    stderr_buf: &Arc<StdMutex<Vec<u8>>>,
    stderr_task: &mut Option<tokio::task::JoinHandle<()>>,
    saw_stale_resume: &mut bool,
    reader_native: &Arc<StdMutex<Option<String>>>,
    exit_stale_tx: &tokio::sync::watch::Sender<Option<bool>>,
) {
    // Claude spawns lazily and reports stale `--resume` failures only after spawning, before
    // emitting `system/init`. Classify as `NotFound` ONLY when stdout/stderr matches a real
    // missing session error so transient failures preserve `native_session_id`.
    if !had_resume_id || saw_init || status != TurnCompletionStatus::Failed {
        return;
    }
    if is_claude_stale_resume(summary, stderr_buf, stderr_task).await {
        *saw_stale_resume = true;
        *error_code = Some(RpcErrorCode::NotFound);
        if let Ok(mut g) = reader_native.lock() {
            *g = None;
        }
        let _ = exit_stale_tx.send(Some(true));
    } else if error_code.is_none() {
        *error_code = Some(RpcErrorCode::InternalError);
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_claude_reader(
    stdout: tokio::process::ChildStdout,
    stderr_buf: Arc<StdMutex<Vec<u8>>>,
    mut stderr_task: Option<tokio::task::JoinHandle<()>>,
    reader_child: Arc<AsyncMutex<Child>>,
    reader_state: Arc<StdMutex<SessionTurnState>>,
    reader_native: Arc<StdMutex<Option<String>>>,
    exit_stale_tx: tokio::sync::watch::Sender<Option<bool>>,
    had_resume_id: bool,
    reader_tx: broadcast::Sender<HarnessEvent>,
) {
    tokio::spawn(async move {
        let mut reader = LfLineReader::new(BufReader::new(stdout));
        // Block indices restart in each reply, and frame UUIDs are not shared with deltas.
        let mut message_index = 0;
        let mut saw_init = false;
        let mut saw_stale_resume = false;
        let mut tools = ToolCalls::default();
        let read_err = loop {
            match reader.next_line().await {
                Ok(Some(line)) => {
                    observe_pre_init_stdout_line(
                        &line,
                        had_resume_id,
                        &mut saw_init,
                        &mut saw_stale_resume,
                        &reader_native,
                        &exit_stale_tx,
                    );
                    let turn_opt = reader_state
                        .lock()
                        .ok()
                        .and_then(|g| g.active_turn_id.clone());
                    let Some(turn_id) = turn_opt else {
                        continue;
                    };
                    if let Ok(events) = parse_claude_frame(&turn_id, &line, &mut message_index) {
                        for mut ev in events {
                            tools.observe(&mut ev);
                            if let HarnessEvent::TurnStarted {
                                native_session_id: ref sid,
                                ..
                            } = ev
                            {
                                saw_init = true;
                                if let Some(sid) = sid
                                    && let Ok(mut g) = reader_native.lock()
                                {
                                    *g = Some(sid.clone());
                                }
                            }
                            if let HarnessEvent::TurnCompleted {
                                status,
                                ref summary,
                                ref mut error_code,
                                ..
                            } = ev
                            {
                                classify_pre_init_turn_completed(
                                    had_resume_id,
                                    saw_init,
                                    status,
                                    summary.as_deref(),
                                    error_code,
                                    &stderr_buf,
                                    &mut stderr_task,
                                    &mut saw_stale_resume,
                                    &reader_native,
                                    &exit_stale_tx,
                                )
                                .await;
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

        let active_turn = mark_closed_and_take_turn(&reader_state);
        let summary = wait_exit_summary(&reader_child, "claude", read_err.as_deref()).await;
        let is_stale = saw_stale_resume
            || (had_resume_id
                && !saw_init
                && is_claude_stale_resume(Some(&summary), &stderr_buf, &mut stderr_task).await);
        if is_stale && let Ok(mut g) = reader_native.lock() {
            *g = None;
        }
        // Always publish exit classification before returning so `send_turn` racing an
        // immediate pre-stdin exit (or BrokenPipe on large prompts) detects stale `--resume`.
        let _ = exit_stale_tx.send(Some(is_stale));
        if let Some(turn_id) = active_turn {
            let error_code = if is_stale {
                RpcErrorCode::NotFound
            } else {
                RpcErrorCode::InternalError
            };
            let _ = reader_tx.send(HarnessEvent::TurnCompleted {
                turn_id,
                status: TurnCompletionStatus::Failed,
                summary: Some(summary),
                error_code: Some(error_code),
                quiet: false,
                duration_ms: 0,
            });
        }
    });
}

impl ClaudeSession {
    async fn classify_send_failure(&self, fallback: HarnessError) -> HarnessError {
        let mut rx = self.exit_stale_rx.clone();
        if let Ok(Ok(val)) =
            tokio::time::timeout(Duration::from_secs(2), rx.wait_for(Option::is_some)).await
            && *val == Some(true)
        {
            return HarnessError::SessionNotFound("claude rejected stale --resume session");
        }
        fallback
    }
}

#[async_trait]
impl HarnessSession for ClaudeSession {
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
        false
    }

    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let line = encode_claude_user_turn(&req.prompt)?;
        let mut stdin_guard = self.stdin.lock().await;
        let closed = {
            let mut state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
            if state.closed {
                true
            } else {
                state.active_turn_id = Some(req.turn_id.clone());
                false
            }
        };
        if closed {
            drop(stdin_guard);
            return Err(self.classify_send_failure(HarnessError::Closed).await);
        }
        let Some(stdin) = stdin_guard.as_mut() else {
            clear_state_turn_if_match(&self.turn_state, &req.turn_id);
            drop(stdin_guard);
            return Err(self.classify_send_failure(HarnessError::Closed).await);
        };
        if let Err(err) = async {
            stdin.write_all(line.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.flush().await
        }
        .await
        {
            clear_state_turn_if_match(&self.turn_state, &req.turn_id);
            drop(stdin_guard);
            return Err(self.classify_send_failure(HarnessError::Io(err)).await);
        }
        Ok(())
    }

    async fn steer(
        &self,
        _expected_turn_id: Option<&TurnId>,
        _prompt: String,
    ) -> Result<bool, HarnessError> {
        Err(HarnessError::Unsupported(
            "claude stream-json does not support live mid-turn steer",
        ))
    }

    async fn interrupt(
        &self,
        expected_turn_id: &TurnId,
        reason: Option<String>,
    ) -> Result<bool, HarnessError> {
        let matched = {
            let _stdin_guard = self.stdin.lock().await;
            let mut state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
            if state.active_turn_id.as_ref() == Some(expected_turn_id) {
                state.closed = true;
                state.active_turn_id.take()
            } else {
                None
            }
        };
        let Some(tid) = matched else {
            return Ok(false);
        };
        {
            let mut child = self.child.lock().await;
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
        let _ = self.events_tx.send(HarnessEvent::TurnCompleted {
            turn_id: tid,
            status: TurnCompletionStatus::Interrupted,
            summary: reason.or_else(|| Some("Claude subprocess interrupted".to_owned())),
            error_code: None,
            quiet: false,
            duration_ms: 0,
        });
        Ok(true)
    }

    async fn resolve_approval(
        &self,
        _approval_id: ApprovalId,
        _decision: ApprovalDecision,
        _feedback: Option<String>,
    ) -> Result<(), HarnessError> {
        Err(HarnessError::Unsupported(
            "claude stream-json does not support host permission mediation",
        ))
    }

    fn events(&self) -> broadcast::Receiver<HarnessEvent> {
        self.events_tx.subscribe()
    }

    async fn close(&self) -> Result<(), HarnessError> {
        let _ = mark_closed_and_take_turn(&self.turn_state);
        {
            let mut stdin_guard = self.stdin.lock().await;
            stdin_guard.take();
        }
        let mut child = self.child.lock().await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        Ok(())
    }
}

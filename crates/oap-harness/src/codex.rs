//! Codex CLI (`codex app-server --listen stdio://`) protocol framing and real stdio adapter.
//!
//! Per `SPIKE-DAY1-HARNESS-CONTRACT.md`, `codex app-server` omits the `"jsonrpc": "2.0"` envelope
//! field on responses and notifications, so this parser dispatches strictly on `id` and `method`.

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use oap_domain::{
    ApprovalDecision, ApprovalId, ApprovalKind, CommandOutputStream, HarnessKind, InteractionMode,
    RpcErrorCode, ToolStatus, TrustMode, TurnCompletionStatus, TurnDeltaChannel, TurnId,
};
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex as AsyncMutex, broadcast};

use crate::framing::LfLineReader;
use crate::traits::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessSession,
    HarnessSessionConfig, SessionTurnState, TurnRequest, apply_canary_env,
    clear_state_turn_if_match, extract_jsonrpc_error_summary, generate_session_approval_tag,
    hash_request_id_hex16, is_session_not_found_message, mark_closed_and_take_turn, probe_binary,
    wait_exit_summary,
};

const DEFAULT_CODEX_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Returns strict sandbox isolation arguments for `codex app-server`.
pub fn codex_app_server_args() -> Vec<String> {
    vec![
        "app-server".to_owned(),
        "--disable".to_owned(),
        "hooks".to_owned(),
        "--disable".to_owned(),
        "plugins".to_owned(),
        "-c".to_owned(),
        "mcp_servers={}".to_owned(),
        "--listen".to_owned(),
        "stdio://".to_owned(),
    ]
}

/// Returns trust-aware arguments for `codex app-server`.
///
/// Enforces `--disable hooks --disable plugins -c mcp_servers={}` strictly in
/// `TrustMode::VaultSandbox`; preserves stock user config in `TrustMode::NativeLocal` (gated by
/// digest-keyed workspace trust grants).
pub fn codex_app_server_args_for_trust(trust_mode: TrustMode) -> Vec<String> {
    if trust_mode == TrustMode::VaultSandbox {
        codex_app_server_args()
    } else {
        vec![
            "app-server".to_owned(),
            "--listen".to_owned(),
            "stdio://".to_owned(),
        ]
    }
}

/// Decoded inbound message from `codex app-server --listen stdio://`.
#[derive(Debug, Clone, PartialEq)]
pub enum CodexInboundFrame {
    /// Response matching a client request `id`.
    Response {
        /// Request identifier (`u64` or stringified JSON id).
        id: Value,
        /// Result payload if succeeded.
        result: Option<Value>,
        /// Error payload if failed.
        error: Option<Value>,
    },
    /// Server-initiated request (for example, `item/commandExecution/requestApproval`) needing a reply.
    ServerRequest {
        /// Server request correlation ID.
        id: Value,
        /// Method name.
        method: String,
        /// Mapped approval event if this is an approval request.
        event: Option<HarnessEvent>,
    },
    /// Server notification (with or without `"jsonrpc": "2.0"`).
    Notification {
        /// Notification method name.
        method: String,
        /// Normalized harness events extracted from this notification.
        events: Vec<HarnessEvent>,
    },
}

/// Encodes `initialize` request for `codex app-server`.
pub fn encode_codex_initialize(id: u64, client_version: &str) -> Result<String, HarnessError> {
    serde_json::to_string(&json!({
        "id": id,
        "method": "initialize",
        "params": {
            "clientInfo": {
                "name": "oap",
                "version": client_version,
            }
        }
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode codex initialize"))
}

/// Encodes `thread/start` request for `codex app-server`.
pub fn encode_codex_thread_start(id: u64, cwd: &str) -> Result<String, HarnessError> {
    encode_codex_thread_start_with_model(id, cwd, None)
}

/// Encodes `thread/start` request for `codex app-server` with an optional effective `model`.
pub fn encode_codex_thread_start_with_model(
    id: u64,
    cwd: &str,
    model: Option<&str>,
) -> Result<String, HarnessError> {
    let mut params = json!({ "cwd": cwd });
    if let Some(m) = model.map(str::trim).filter(|s| !s.is_empty()) {
        params["model"] = Value::String(m.to_owned());
    }
    serde_json::to_string(&json!({
        "id": id,
        "method": "thread/start",
        "params": params
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode codex thread/start"))
}

/// Encodes `thread/resume` request for `codex app-server` with an optional effective `model`.
pub fn encode_codex_thread_resume(
    id: u64,
    native_thread_id: &str,
    cwd: &str,
    model: Option<&str>,
) -> Result<String, HarnessError> {
    let mut params = json!({
        "threadId": native_thread_id,
        "cwd": cwd,
    });
    if let Some(m) = model.map(str::trim).filter(|s| !s.is_empty()) {
        params["model"] = Value::String(m.to_owned());
    }
    serde_json::to_string(&json!({
        "id": id,
        "method": "thread/resume",
        "params": params
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode codex thread/resume"))
}

/// Encodes `turn/start` request for `codex app-server`.
pub fn encode_codex_turn_start(
    id: u64,
    native_thread_id: &str,
    prompt: &str,
) -> Result<String, HarnessError> {
    encode_codex_turn_start_with_model(id, native_thread_id, prompt, None)
}

/// Encodes `turn/start` request for `codex app-server` with an optional effective `model`.
pub fn encode_codex_turn_start_with_model(
    id: u64,
    native_thread_id: &str,
    prompt: &str,
    model: Option<&str>,
) -> Result<String, HarnessError> {
    let mut params = json!({
        "threadId": native_thread_id,
        "input": [{ "type": "text", "text": prompt }]
    });
    if let Some(m) = model.map(str::trim).filter(|s| !s.is_empty()) {
        params["model"] = Value::String(m.to_owned());
    }
    serde_json::to_string(&json!({
        "id": id,
        "method": "turn/start",
        "params": params
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode codex turn/start"))
}

/// Encodes `turn/steer` request for `codex app-server`.
pub fn encode_codex_turn_steer(
    id: u64,
    native_thread_id: &str,
    prompt: &str,
) -> Result<String, HarnessError> {
    serde_json::to_string(&json!({
        "id": id,
        "method": "turn/steer",
        "params": {
            "threadId": native_thread_id,
            "input": [{ "type": "text", "text": prompt }]
        }
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode codex turn/steer"))
}

/// Encodes `turn/interrupt` request for `codex app-server`.
pub fn encode_codex_turn_interrupt(
    id: u64,
    native_thread_id: &str,
) -> Result<String, HarnessError> {
    serde_json::to_string(&json!({
        "id": id,
        "method": "turn/interrupt",
        "params": { "threadId": native_thread_id }
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode codex turn/interrupt"))
}

/// Encodes a JSON-RPC reply to a Codex server-initiated approval request.
pub fn encode_codex_approval_response(
    request_id: &Value,
    decision: ApprovalDecision,
    feedback: Option<&str>,
) -> Result<String, HarnessError> {
    let decision_str = match decision {
        ApprovalDecision::AllowOnce => "accept",
        ApprovalDecision::AllowAlways => "acceptForSession",
        ApprovalDecision::Reject => "decline",
    };
    serde_json::to_string(&json!({
        "id": request_id,
        "result": {
            "decision": decision_str,
            "feedback": feedback,
        }
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode codex approval response"))
}

/// Parses one LF-delimited line from `codex app-server`, explicitly tolerating an omitted
/// `"jsonrpc": "2.0"` field and dispatching strictly on `id` and `method`.
pub fn parse_codex_line(
    turn_id: &TurnId,
    line: &str,
) -> Result<Option<CodexInboundFrame>, HarnessError> {
    parse_codex_line_with_session(turn_id, line, "")
}

/// Parses one LF-delimited JSON-RPC frame, scoping provider-local approval IDs with `session_tag`
/// so concurrent Codex sessions cannot collide on identical request numbers.
pub fn parse_codex_line_with_session(
    turn_id: &TurnId,
    line: &str,
    session_tag: &str,
) -> Result<Option<CodexInboundFrame>, HarnessError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|_| HarnessError::Protocol("invalid codex JSON"))?;

    let id = val.get("id").cloned();
    let method = val
        .get("method")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let params = val.get("params").cloned().unwrap_or(Value::Null);

    match (id, method) {
        (Some(req_id), Some(method_name)) => {
            let event =
                map_codex_server_request(turn_id, &req_id, &method_name, &params, session_tag);
            Ok(Some(CodexInboundFrame::ServerRequest {
                id: req_id,
                method: method_name,
                event,
            }))
        }
        (Some(resp_id), None) => Ok(Some(CodexInboundFrame::Response {
            id: resp_id,
            result: val.get("result").cloned(),
            error: val.get("error").cloned(),
        })),
        (None, Some(method_name)) => {
            let events = map_codex_notification(turn_id, &method_name, &params);
            Ok(Some(CodexInboundFrame::Notification {
                method: method_name,
                events,
            }))
        }
        (None, None) => Err(HarnessError::Protocol(
            "codex frame missing both 'id' and 'method'",
        )),
    }
}

fn map_codex_server_request(
    turn_id: &TurnId,
    req_id: &Value,
    method: &str,
    params: &Value,
    session_tag: &str,
) -> Option<HarnessEvent> {
    let kind = match method {
        "item/commandExecution/requestApproval" => ApprovalKind::Command,
        "item/fileChange/requestApproval" => ApprovalKind::FileEdit,
        "item/permissions/requestApproval" => ApprovalKind::Permission,
        "item/tool/requestUserInput" => ApprovalKind::UserInput,
        _ => return None,
    };

    let req_hash = hash_request_id_hex16(req_id);
    let raw_id = if session_tag.is_empty() {
        format!("apr_codex_{req_hash}")
    } else {
        format!("apr_codex_{session_tag}_{req_hash}")
    };
    let approval_id = ApprovalId::new(raw_id).ok()?;

    let summary = params
        .get("reason")
        .or_else(|| params.get("command"))
        .and_then(Value::as_str)
        .unwrap_or(method)
        .to_owned();
    let arguments_redacted = params
        .get("command")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    Some(HarnessEvent::ApprovalRequested {
        turn_id: turn_id.clone(),
        approval_id,
        kind,
        title: format!("Codex approval: {method}"),
        summary,
        arguments_redacted,
        patch_preview: params
            .get("patch")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        proposed_always_patterns: None,
    })
}

fn map_codex_notification(turn_id: &TurnId, method: &str, params: &Value) -> Vec<HarnessEvent> {
    match method {
        "turn/started" | "thread/started" => {
            let native_session_id = params
                .get("threadId")
                .or_else(|| params.get("thread").and_then(|t| t.get("id")))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            vec![HarnessEvent::TurnStarted {
                turn_id: turn_id.clone(),
                native_session_id,
            }]
        }
        "item/agentMessage/delta" => map_codex_delta(turn_id, params),
        "item/commandExecution/outputDelta" => map_codex_command_output(turn_id, params),
        "item/started" | "item/completed" => {
            map_codex_item(turn_id, &params["item"], method == "item/completed")
        }
        "turn/completed" => map_codex_turn_completed(turn_id, params),
        _ => Vec::new(),
    }
}

fn map_codex_delta(turn_id: &TurnId, params: &Value) -> Vec<HarnessEvent> {
    let delta = params
        .get("delta")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if delta.is_empty() {
        return Vec::new();
    }
    let item_id = params
        .get("itemId")
        .and_then(Value::as_str)
        .map_or_else(|| format!("codex_{turn_id}"), ToOwned::to_owned);
    vec![HarnessEvent::AssistantDelta {
        turn_id: turn_id.clone(),
        item_id,
        channel: TurnDeltaChannel::Text,
        delta,
    }]
}

fn map_codex_command_output(turn_id: &TurnId, params: &Value) -> Vec<HarnessEvent> {
    let data = params
        .get("delta")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if data.is_empty() {
        return Vec::new();
    }
    let stream = match params.get("stream").and_then(Value::as_str) {
        Some("stderr") => CommandOutputStream::Stderr,
        _ => CommandOutputStream::Stdout,
    };
    vec![HarnessEvent::CommandOutput {
        turn_id: turn_id.clone(),
        stream,
        data,
    }]
}

fn map_codex_item(turn_id: &TurnId, item: &Value, completed: bool) -> Vec<HarnessEvent> {
    let (Some(kind), Some(id)) = (item["type"].as_str(), item["id"].as_str()) else {
        return Vec::new();
    };
    let tool_name = match kind {
        "agentMessage" if completed => {
            let Some(content) = item["text"].as_str().filter(|text| !text.is_empty()) else {
                return Vec::new();
            };
            return vec![HarnessEvent::AssistantMessage {
                turn_id: turn_id.clone(),
                item_id: id.to_owned(),
                content: content.to_owned(),
            }];
        }
        "commandExecution" | "fileChange" | "webSearch" | "imageView" | "imageGeneration" => kind,
        "mcpToolCall" | "dynamicToolCall" | "collabAgentToolCall" => {
            item["tool"].as_str().unwrap_or(kind)
        }
        _ => return Vec::new(),
    };
    let command = item["command"].as_str();
    if !completed {
        return vec![HarnessEvent::ToolCall {
            turn_id: turn_id.clone(),
            item_id: id.to_owned(),
            summary: command.unwrap_or(tool_name).to_owned(),
            tool_name: tool_name.to_owned(),
            arguments_redacted: crate::tools::argument_preview(item.get("arguments")),
        }];
    }
    let failed = item["exitCode"].as_i64().is_some_and(|code| code != 0)
        || item["success"].as_bool() == Some(false)
        || item["result"]["isError"].as_bool() == Some(true)
        || !item["error"].is_null();
    let status = match item["status"].as_str() {
        Some("blocked" | "declined" | "denied") => ToolStatus::Blocked,
        Some("completed" | "succeeded" | "success") if !failed => ToolStatus::Succeeded,
        None if !failed
            && (item["success"].as_bool() == Some(true)
                || matches!(kind, "webSearch" | "imageView")) =>
        {
            ToolStatus::Succeeded
        }
        _ => ToolStatus::Failed,
    };
    let output_preview = ["aggregatedOutput", "output", "result", "contentItems"]
        .iter()
        .find_map(|key| crate::tools::text_preview(&item[*key]));
    vec![HarnessEvent::ToolResult {
        turn_id: turn_id.clone(),
        item_id: id.to_owned(),
        tool_name: tool_name.to_owned(),
        status,
        summary: command.unwrap_or(tool_name).to_owned(),
        output_preview,
        duration_ms: item["durationMs"].as_u64().unwrap_or(0),
    }]
}

fn map_codex_turn_completed(turn_id: &TurnId, params: &Value) -> Vec<HarnessEvent> {
    let turn_obj = params.get("turn");
    let raw_status = turn_obj
        .and_then(|t| t.get("status"))
        .or_else(|| params.get("status"))
        .and_then(Value::as_str);

    let (status, error_code) = match raw_status {
        Some("completed" | "succeeded" | "success" | "ok") => {
            (TurnCompletionStatus::Succeeded, None)
        }
        Some("interrupted" | "cancelled" | "canceled") => (TurnCompletionStatus::Interrupted, None),
        Some("limited" | "rate_limited") => (
            TurnCompletionStatus::Limited,
            Some(RpcErrorCode::RateLimited),
        ),
        Some("blocked") => (TurnCompletionStatus::Blocked, None),
        Some(_) | None => (
            TurnCompletionStatus::Failed,
            Some(RpcErrorCode::InternalError),
        ),
    };

    let summary = turn_obj
        .and_then(|t| {
            t.get("error")
                .and_then(|e| e.get("message"))
                .or_else(|| t.get("summary"))
        })
        .or_else(|| params.get("summary"))
        .or_else(|| params.get("error").and_then(|e| e.get("message")))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let duration_ms = turn_obj
        .and_then(|t| t.get("durationMs"))
        .or_else(|| params.get("durationMs"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    vec![HarnessEvent::TurnCompleted {
        turn_id: turn_id.clone(),
        status,
        summary,
        error_code,
        quiet: false,
        duration_ms,
    }]
}

/// Codex CLI BYO harness adapter spawning `codex app-server --listen stdio://`.
#[derive(Debug, Clone)]
pub struct CodexHarness {
    binary: String,
    startup_timeout: Duration,
}

impl Default for CodexHarness {
    fn default() -> Self {
        Self::new()
    }
}

impl CodexHarness {
    /// Creates a new [`CodexHarness`] targeting `"codex"` on `PATH`.
    pub fn new() -> Self {
        Self {
            binary: "codex".to_owned(),
            startup_timeout: DEFAULT_CODEX_STARTUP_TIMEOUT,
        }
    }

    /// Creates a [`CodexHarness`] targeting a custom executable path (for offline script tests).
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
            startup_timeout: DEFAULT_CODEX_STARTUP_TIMEOUT,
        }
    }

    /// Overrides the bounded timeout waiting for the native `thread/start` handshake response.
    #[must_use]
    pub const fn with_startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingCodexRequest {
    ThreadStart,
    TurnStart(TurnId),
    Steer(TurnId),
    Interrupt(TurnId),
}

struct CodexSession {
    stdin: AsyncMutex<Option<ChildStdin>>,
    child: Arc<AsyncMutex<Child>>,
    next_req_id: AtomicU64,
    turn_state: Arc<StdMutex<SessionTurnState>>,
    native_thread_id: Arc<StdMutex<String>>,
    pending_requests: Arc<StdMutex<HashMap<u64, PendingCodexRequest>>>,
    pending_approvals: Arc<StdMutex<HashMap<ApprovalId, Value>>>,
    interaction_mode: InteractionMode,
    session_model: Option<String>,
    events_tx: broadcast::Sender<HarnessEvent>,
}

impl std::fmt::Debug for CodexSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodexSession")
            .field("interaction_mode", &self.interaction_mode)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Harness for CodexHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Codex
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            supports_steer: true,
            supports_resume: true,
            supports_fork: true,
            supports_permission_mediation: true,
            supports_plan_mode: false,
        }
    }

    async fn detect(&self) -> HarnessProbe {
        probe_binary(HarnessKind::Codex, &self.binary, self.capabilities())
    }

    async fn start(
        &self,
        cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let mut cmd = Command::new(&self.binary);
        cmd.args(codex_app_server_args_for_trust(cfg.trust_mode))
            .current_dir(&cfg.workspace_path)
            .env_remove("OAP_AUTH_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        apply_canary_env(&mut cmd, cfg.canary_token.as_deref());

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                HarnessError::Unavailable("codex CLI not found on PATH")
            } else {
                HarnessError::Io(err)
            }
        })?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or(HarnessError::Protocol("failed to capture codex stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or(HarnessError::Protocol("failed to capture codex stdout"))?;

        let init_line = encode_codex_initialize(1, env!("CARGO_PKG_VERSION"))?;
        let cwd_str = cfg.workspace_path.to_string_lossy().into_owned();
        let is_resume = cfg
            .native_session_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let thread_line = if let Some(ref sid) = cfg.native_session_id
            && !sid.trim().is_empty()
        {
            encode_codex_thread_resume(2, sid.trim(), &cwd_str, cfg.model.as_deref())?
        } else {
            encode_codex_thread_start_with_model(2, &cwd_str, cfg.model.as_deref())?
        };
        stdin.write_all(init_line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.write_all(thread_line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;

        let pending_requests = Arc::new(StdMutex::new(HashMap::new()));
        if let Ok(mut map) = pending_requests.lock() {
            map.insert(2, PendingCodexRequest::ThreadStart);
        }

        let mut reader = LfLineReader::new(BufReader::new(stdout));
        let resolved_thread_id = match await_codex_thread_start(
            &mut reader,
            &pending_requests,
            self.startup_timeout,
            is_resume,
        )
        .await
        {
            Ok(tid) => tid,
            Err(err) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(err);
            }
        };

        let (events_tx, _) = broadcast::channel(1024);
        let child_arc = Arc::new(AsyncMutex::new(child));
        let turn_state = Arc::new(StdMutex::new(SessionTurnState::default()));
        let native_thread_id = Arc::new(StdMutex::new(resolved_thread_id));
        let pending_approvals = Arc::new(StdMutex::new(HashMap::new()));
        let session_tag = generate_session_approval_tag();

        spawn_codex_reader(
            reader,
            Arc::clone(&child_arc),
            Arc::clone(&turn_state),
            Arc::clone(&native_thread_id),
            Arc::clone(&pending_requests),
            Arc::clone(&pending_approvals),
            session_tag,
            events_tx.clone(),
        );

        Ok(Box::new(CodexSession {
            stdin: AsyncMutex::new(Some(stdin)),
            child: child_arc,
            next_req_id: AtomicU64::new(3),
            turn_state,
            native_thread_id,
            pending_requests,
            pending_approvals,
            interaction_mode: cfg.interaction_mode,
            session_model: cfg.model,
            events_tx,
        }))
    }
}

async fn await_codex_thread_start(
    reader: &mut LfLineReader<BufReader<ChildStdout>>,
    pending_requests: &Arc<StdMutex<HashMap<u64, PendingCodexRequest>>>,
    timeout: Duration,
    is_resume: bool,
) -> Result<String, HarnessError> {
    let init_turn = TurnId::new("trn_codex_init")
        .map_err(|_| HarnessError::Protocol("failed to create codex init turn id"))?;
    let init_id = Value::from(1u64);
    let thread_start_id = Value::from(2u64);

    let handshake = async {
        loop {
            let line = match reader.next_line().await {
                Ok(Some(line)) => line,
                Ok(None) => {
                    return Err(HarnessError::Protocol(
                        "codex subprocess exited before thread/start completed",
                    ));
                }
                Err(_) => {
                    return Err(HarnessError::Protocol(
                        "codex stdout framing error during thread/start",
                    ));
                }
            };
            let Some(frame) = parse_codex_line(&init_turn, &line)? else {
                continue;
            };
            if let CodexInboundFrame::Response { id, result, error } = frame {
                if id == init_id {
                    if error.is_some() {
                        return Err(HarnessError::Protocol(
                            "codex initialize returned JSON-RPC error",
                        ));
                    }
                    continue;
                }
                if id == thread_start_id {
                    if let Ok(mut map) = pending_requests.lock() {
                        let _ = map.remove(&2);
                    }
                    if let Some(ref err) = error {
                        if is_resume {
                            let summary = extract_jsonrpc_error_summary(err, "");
                            if is_session_not_found_message(&summary) {
                                return Err(HarnessError::SessionNotFound(
                                    "codex thread/resume session not found",
                                ));
                            }
                        }
                        return Err(HarnessError::Protocol(
                            "codex thread/start returned JSON-RPC error",
                        ));
                    }
                    let tid = result
                        .as_ref()
                        .and_then(|res| {
                            res.get("thread")
                                .and_then(|t| t.get("id"))
                                .or_else(|| res.get("threadId"))
                                .and_then(Value::as_str)
                        })
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or(HarnessError::Protocol(
                            "codex thread/start response missing native thread id",
                        ))?;
                    return Ok(tid.to_owned());
                }
            }
        }
    };

    tokio::time::timeout(timeout, handshake)
        .await
        .map_err(|_| HarnessError::Protocol("codex thread/start handshake timed out"))?
}

fn handle_codex_rpc_error(
    pending: Option<PendingCodexRequest>,
    err: &Value,
    turn_state: &Arc<StdMutex<SessionTurnState>>,
    events_tx: &broadcast::Sender<HarnessEvent>,
) {
    match pending {
        Some(PendingCodexRequest::TurnStart(req_turn_id)) => {
            if clear_state_turn_if_match(turn_state, &req_turn_id) {
                let summary = extract_jsonrpc_error_summary(err, "codex turn/start JSON-RPC error");
                let _ = events_tx.send(HarnessEvent::TurnCompleted {
                    turn_id: req_turn_id,
                    status: TurnCompletionStatus::Failed,
                    summary: Some(summary),
                    error_code: Some(RpcErrorCode::InternalError),
                    quiet: false,
                    duration_ms: 0,
                });
            }
        }
        Some(PendingCodexRequest::Steer(req_turn_id)) => {
            let is_current = turn_state
                .lock()
                .is_ok_and(|g| g.active_turn_id.as_ref() == Some(&req_turn_id));
            if is_current {
                let summary = extract_jsonrpc_error_summary(err, "codex steer rejected");
                let _ = events_tx.send(HarnessEvent::CommandOutput {
                    turn_id: req_turn_id,
                    stream: CommandOutputStream::Stderr,
                    data: format!("codex steer error: {summary}\n"),
                });
            }
        }
        Some(PendingCodexRequest::Interrupt(req_turn_id)) => {
            let is_current = turn_state
                .lock()
                .is_ok_and(|g| g.active_turn_id.as_ref() == Some(&req_turn_id));
            if is_current {
                let summary = extract_jsonrpc_error_summary(err, "codex interrupt rejected");
                let _ = events_tx.send(HarnessEvent::CommandOutput {
                    turn_id: req_turn_id,
                    stream: CommandOutputStream::Stderr,
                    data: format!("codex interrupt error: {summary}\n"),
                });
            }
        }
        Some(PendingCodexRequest::ThreadStart) | None => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_codex_reader(
    mut reader: LfLineReader<BufReader<ChildStdout>>,
    child: Arc<AsyncMutex<Child>>,
    turn_state: Arc<StdMutex<SessionTurnState>>,
    native_thread_id: Arc<StdMutex<String>>,
    pending_requests: Arc<StdMutex<HashMap<u64, PendingCodexRequest>>>,
    pending_approvals: Arc<StdMutex<HashMap<ApprovalId, Value>>>,
    session_tag: String,
    events_tx: broadcast::Sender<HarnessEvent>,
) {
    tokio::spawn(async move {
        let fallback_turn = TurnId::new("trn_init").ok();
        let read_err = loop {
            let line = match reader.next_line().await {
                Ok(Some(line)) => line,
                Ok(None) => break None,
                Err(err) => break Some(err.to_string()),
            };
            let real_active_turn = turn_state
                .lock()
                .ok()
                .and_then(|g| g.active_turn_id.clone());
            let Some(parse_turn_id) = real_active_turn.or_else(|| fallback_turn.clone()) else {
                continue;
            };
            let Ok(Some(frame)) =
                parse_codex_line_with_session(&parse_turn_id, &line, &session_tag)
            else {
                continue;
            };
            match frame {
                CodexInboundFrame::Response {
                    id, result, error, ..
                } => {
                    let pending = id
                        .as_u64()
                        .and_then(|k| pending_requests.lock().ok().and_then(|mut m| m.remove(&k)));
                    if let Some(ref err) = error {
                        handle_codex_rpc_error(pending, err, &turn_state, &events_tx);
                    } else if matches!(pending, Some(PendingCodexRequest::ThreadStart))
                        && let Some(ref res) = result
                        && let Some(tid) = res
                            .get("thread")
                            .and_then(|t| t.get("id"))
                            .or_else(|| res.get("threadId"))
                            .and_then(Value::as_str)
                        && !tid.trim().is_empty()
                        && let Ok(mut g) = native_thread_id.lock()
                    {
                        tid.clone_into(&mut g);
                    }
                }
                CodexInboundFrame::ServerRequest { id, event, .. } => {
                    if let Some(ev) = event {
                        if let HarnessEvent::ApprovalRequested {
                            ref approval_id, ..
                        } = ev
                            && let Ok(mut map) = pending_approvals.lock()
                        {
                            map.insert(approval_id.clone(), id);
                        }
                        let _ = events_tx.send(ev);
                    }
                }
                CodexInboundFrame::Notification { events, .. } => {
                    for ev in events {
                        if let HarnessEvent::TurnCompleted { ref turn_id, .. } = ev {
                            clear_state_turn_if_match(&turn_state, turn_id);
                        }
                        let _ = events_tx.send(ev);
                    }
                }
            }
        };

        if let Some(turn_id) = mark_closed_and_take_turn(&turn_state) {
            let summary = wait_exit_summary(&child, "codex", read_err.as_deref()).await;
            let _ = events_tx.send(HarnessEvent::TurnCompleted {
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

impl CodexSession {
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

    fn thread_key(&self) -> String {
        self.native_thread_id
            .lock()
            .map_or_else(|_| "codex_thread".to_owned(), |g| g.clone())
    }
}

#[async_trait]
impl HarnessSession for CodexSession {
    fn native_session_id(&self) -> Option<String> {
        Some(self.thread_key())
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
        let id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let effective_model = req.model.as_deref().or(self.session_model.as_deref());
        let line = encode_codex_turn_start_with_model(
            id,
            &self.thread_key(),
            &req.prompt,
            effective_model,
        )?;
        let mut guard = self.stdin.lock().await;
        {
            let mut state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
            if state.closed {
                return Err(HarnessError::Closed);
            }
            state.active_turn_id = Some(req.turn_id.clone());
        }
        if let Ok(mut map) = self.pending_requests.lock() {
            map.insert(id, PendingCodexRequest::TurnStart(req.turn_id.clone()));
        }
        let Some(stdin) = guard.as_mut() else {
            if let Ok(mut map) = self.pending_requests.lock() {
                map.remove(&id);
            }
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
            if let Ok(mut map) = self.pending_requests.lock() {
                map.remove(&id);
            }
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
        let mut guard = self.stdin.lock().await;
        let active_turn_id = {
            let state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
            if expected_turn_id.is_some_and(|exp| state.active_turn_id.as_ref() != Some(exp)) {
                return Ok(false);
            }
            if state.closed {
                return Err(HarnessError::Closed);
            }
            state.active_turn_id.clone()
        };
        let id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let line = encode_codex_turn_steer(id, &self.thread_key(), &prompt)?;
        if let Some(tid) = active_turn_id
            && let Ok(mut map) = self.pending_requests.lock()
        {
            map.insert(id, PendingCodexRequest::Steer(tid));
        }
        let Some(stdin) = guard.as_mut() else {
            if let Ok(mut map) = self.pending_requests.lock() {
                map.remove(&id);
            }
            return Err(HarnessError::Closed);
        };
        if let Err(err) = async {
            stdin.write_all(line.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.flush().await
        }
        .await
        {
            if let Ok(mut map) = self.pending_requests.lock() {
                map.remove(&id);
            }
            return Err(HarnessError::Io(err));
        }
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
        let id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let line = encode_codex_turn_interrupt(id, &self.thread_key())?;
        if let Ok(mut map) = self.pending_requests.lock() {
            map.insert(id, PendingCodexRequest::Interrupt(expected_turn_id.clone()));
        }
        let Some(stdin) = guard.as_mut() else {
            if let Ok(mut map) = self.pending_requests.lock() {
                map.remove(&id);
            }
            return Err(HarnessError::Closed);
        };
        if let Err(err) = async {
            stdin.write_all(line.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.flush().await
        }
        .await
        {
            if let Ok(mut map) = self.pending_requests.lock() {
                map.remove(&id);
            }
            return Err(HarnessError::Io(err));
        }
        Ok(true)
    }

    async fn resolve_approval(
        &self,
        approval_id: ApprovalId,
        decision: ApprovalDecision,
        feedback: Option<String>,
    ) -> Result<(), HarnessError> {
        let req_id = self
            .pending_approvals
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&approval_id));
        let Some(id) = req_id else {
            return Ok(());
        };
        let line = encode_codex_approval_response(&id, decision, feedback.as_deref())?;
        self.write_line(&line).await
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

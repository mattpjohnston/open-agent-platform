//! Upgraded Agent Client Protocol (ACP) JSON-RPC 2.0 stdio framing and real subprocess adapter
//! for `agy`, `opencode`, `copilot`, and `freehand`.
//!
//! Improvements over legacy ACP:
//! - Passes real workspace `cwd` and current `oap` package version (never hardcoded `"."`).
//! - Checks `agentCapabilities.loadSession` to call `session/load` when resuming.
//! - Supports `_meta.steering: true` mid-turn steering when advertised.
//! - Mediates server-initiated `session/request_permission` calls via `ApprovalRequested` /
//!   `encode_acp_permission_response`.

use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use oap_domain::{
    ApprovalDecision, ApprovalId, ApprovalKind, HarnessKind, InteractionMode, RpcErrorCode,
    ToolStatus, TrustMode, TurnCompletionStatus, TurnDeltaChannel, TurnId,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex as AsyncMutex, Notify, broadcast};

use crate::framing::LfLineReader;
use crate::tools::{ToolCalls, argument_preview, text_preview};
use crate::traits::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessSession,
    HarnessSessionConfig, TurnRequest, apply_canary_env, extract_jsonrpc_error_summary,
    format_detached_pipe_holder_diagnostic, generate_session_approval_tag, hash_request_id_hex16,
    is_session_not_found_message, probe_binary, wait_exit_summary,
};

const DEFAULT_ACP_CANCEL_TIMEOUT: Duration = Duration::from_millis(500);
/// Default deadline across ACP `initialize`, `session/new|load`, and model configuration.
/// Cold `opencode acp` / `agy acp` startup loads plugins and skill directories and can exceed 10s.
pub const DEFAULT_ACP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Supported ACP agent CLI variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpAgentVariant {
    /// Antigravity (`agy acp --process-per-session`).
    Agy,
    /// `OpenCode` (`opencode acp`).
    OpenCode,
    /// GitHub Copilot (`copilot --acp`).
    Copilot,
    /// `FreeHand` (`freehand acp`).
    FreeHand,
}

impl AcpAgentVariant {
    /// Executable binary name on `PATH`.
    pub const fn binary(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::OpenCode => "opencode",
            Self::Copilot => "copilot",
            Self::FreeHand => "freehand",
        }
    }

    /// Canonical CLI arguments to start this variant's stdio ACP server (stdin kept open).
    pub fn args(self) -> Vec<String> {
        match self {
            Self::Agy => vec!["acp".to_owned(), "--process-per-session".to_owned()],
            Self::OpenCode | Self::FreeHand => vec!["acp".to_owned()],
            Self::Copilot => vec!["--acp".to_owned()],
        }
    }

    /// Static capability profile advertised by this ACP CLI variant before session handshake.
    pub fn capabilities(self) -> HarnessCapabilities {
        HarnessKind::Acp.capabilities_for(Some(self.binary()))
    }
}

/// One server-offered option inside an ACP `session/request_permission` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpPermissionOption {
    /// Server-assigned `optionId` echoed verbatim in `result.outcome.optionId`.
    pub option_id: String,
    /// Optional ACP semantic kind (`allow_once`, `allow_always`, `reject_once`, `reject_always`).
    pub kind: Option<String>,
}

/// Negotiated capabilities parsed from an ACP `initialize` result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AcpCapabilitiesSummary {
    /// Agent supports `session/load` resume.
    pub load_session: bool,
    /// Agent supports `_meta.steering: true` mid-turn steering.
    pub supports_steering: bool,
    /// Agent supports `session/set_model` for selecting a session model.
    pub set_model: bool,
}

/// Decoded inbound JSON-RPC 2.0 frame from an ACP server.
#[derive(Debug, Clone, PartialEq)]
pub enum AcpInboundFrame {
    /// Response to a client request `id`.
    Response {
        /// Request identifier.
        id: Value,
        /// Result object if succeeded.
        result: Option<Value>,
        /// Error object if failed.
        error: Option<Value>,
        /// Extracted negotiated capabilities if this was an `initialize` response.
        capabilities: Option<AcpCapabilitiesSummary>,
    },
    /// Server-initiated request such as `session/request_permission`.
    ServerRequest {
        /// Server request correlation ID.
        id: Value,
        /// Method name.
        method: String,
        /// Mapped approval event when `method == "session/request_permission"`.
        event: Option<HarnessEvent>,
        /// Server-offered permission options parsed from `params.options`.
        ///
        /// `None` means the server omitted `params.options` altogether; `Some(vec)` means
        /// `params.options` was explicitly present (even if empty or malformed), so allow
        /// decisions must never invent fallback option IDs.
        permission_options: Option<Vec<AcpPermissionOption>>,
    },
    /// Server notification such as `session/update`.
    Notification {
        /// Method name.
        method: String,
        /// Mapped harness events.
        events: Vec<HarnessEvent>,
    },
}

/// Encodes ACP `initialize` request with current `oap` version and real `cwd` metadata.
pub fn encode_acp_initialize(id: u64, cwd: &Path) -> Result<String, HarnessError> {
    let cwd_str = cwd
        .to_str()
        .ok_or(HarnessError::InvalidConfig("workspace cwd is not UTF-8"))?;
    if cwd_str.trim().is_empty() || cwd_str == "." {
        return Err(HarnessError::InvalidConfig(
            "ACP initialize requires a real workspace cwd, not '.'",
        ));
    }
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": 1,
            "clientInfo": {
                "name": "oap",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "clientCapabilities": {
                "fs": { "readTextFile": true, "writeTextFile": true },
                "terminal": true
            },
            "_meta": {
                "cwd": cwd_str,
                "steering": { "supported": true }
            }
        }
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode ACP initialize"))
}

/// Encodes either `session/load` (when resuming with `load_session == true`) or `session/new`
/// with real workspace `cwd`.
pub fn encode_acp_session_open(
    id: u64,
    cwd: &Path,
    native_session_id: Option<&str>,
    caps: AcpCapabilitiesSummary,
) -> Result<String, HarnessError> {
    encode_acp_session_open_with_model(id, cwd, native_session_id, caps, None)
}

/// Encodes `session/load` or `session/new`, forwarding an optional model override in `_meta.model`.
pub fn encode_acp_session_open_with_model(
    id: u64,
    cwd: &Path,
    native_session_id: Option<&str>,
    caps: AcpCapabilitiesSummary,
    model: Option<&str>,
) -> Result<String, HarnessError> {
    let cwd_str = cwd
        .to_str()
        .ok_or(HarnessError::InvalidConfig("workspace cwd is not UTF-8"))?;
    if cwd_str.trim().is_empty() || cwd_str == "." {
        return Err(HarnessError::InvalidConfig(
            "ACP session open requires a real workspace cwd, not '.'",
        ));
    }
    let clean_model = model.map(str::trim).filter(|s| !s.is_empty());
    let (method, mut params) = if let Some(sid) = native_session_id
        && caps.load_session
        && !sid.trim().is_empty()
    {
        (
            "session/load",
            json!({
                "sessionId": sid,
                "cwd": cwd_str,
                "mcpServers": []
            }),
        )
    } else {
        (
            "session/new",
            json!({
                "cwd": cwd_str,
                "mcpServers": []
            }),
        )
    };
    if let Some(m) = clean_model {
        params["_meta"] = json!({ "model": m });
    }
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode ACP session open"))
}

/// Encodes `session/set_model` for agents advertising model selection support.
pub fn encode_acp_set_model(
    id: u64,
    session_id: &str,
    model_id: &str,
) -> Result<String, HarnessError> {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "session/set_model",
        "params": {
            "sessionId": session_id,
            "modelId": model_id
        }
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode ACP session/set_model"))
}

/// Encodes `session/set_config_option` for agents exposing standard ACP `configOptions`
/// (for example a model selector with `category == "model"` or `id == "model"`).
pub fn encode_acp_set_config_option(
    id: u64,
    session_id: &str,
    config_id: &str,
    value: &str,
) -> Result<String, HarnessError> {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "session/set_config_option",
        "params": {
            "sessionId": session_id,
            "configId": config_id,
            "value": value
        }
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode ACP session/set_config_option"))
}

fn extract_acp_model_config_option_id(result: &Value) -> Option<String> {
    result
        .get("configOptions")
        .and_then(Value::as_array)?
        .iter()
        .find(|opt| {
            opt.get("category").and_then(Value::as_str) == Some("model")
                || opt.get("id").and_then(Value::as_str) == Some("model")
        })
        .and_then(|opt| opt.get("id").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn has_acp_session_models(result: &Value) -> bool {
    result
        .get("models")
        .and_then(Value::as_object)
        .is_some_and(|m| m.contains_key("availableModels") || m.contains_key("currentModelId"))
}

/// Encodes `session/prompt` (optionally tagging `_meta.steering: true` for mid-turn steering).
pub fn encode_acp_prompt(
    id: u64,
    session_id: &str,
    prompt: &str,
    is_steering: bool,
) -> Result<String, HarnessError> {
    encode_acp_prompt_with_model(id, session_id, prompt, is_steering, None)
}

/// Encodes `session/prompt` with optional `_meta.steering` and `_meta.model` fields.
pub fn encode_acp_prompt_with_model(
    id: u64,
    session_id: &str,
    prompt: &str,
    is_steering: bool,
    model: Option<&str>,
) -> Result<String, HarnessError> {
    let mut params = json!({
        "sessionId": session_id,
        "prompt": [{ "type": "text", "text": prompt }]
    });
    let clean_model = model.map(str::trim).filter(|s| !s.is_empty());
    if is_steering || clean_model.is_some() {
        let mut meta = serde_json::Map::new();
        if is_steering {
            meta.insert("steering".to_owned(), Value::Bool(true));
        }
        if let Some(m) = clean_model {
            meta.insert("model".to_owned(), Value::String(m.to_owned()));
        }
        params["_meta"] = Value::Object(meta);
    }
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "session/prompt",
        "params": params
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode ACP session/prompt"))
}

/// Encodes a JSON-RPC 2.0 response to a server-initiated `session/request_permission` request
/// using legacy default ACP option IDs (`allow_once` / `allow_always`) when the server omitted
/// `params.options`.
pub fn encode_acp_permission_response(
    request_id: &Value,
    decision: ApprovalDecision,
    feedback: Option<&str>,
) -> Result<String, HarnessError> {
    encode_acp_permission_response_with_options(request_id, decision, feedback, None)
}

fn find_option_id_by_kind<'a>(
    options: &'a [AcpPermissionOption],
    expected_kind: &str,
) -> Option<&'a str> {
    options.iter().find_map(|opt| {
        opt.kind
            .as_deref()
            .filter(|k| k.eq_ignore_ascii_case(expected_kind))
            .map(|_| opt.option_id.as_str())
    })
}

/// Encodes a JSON-RPC 2.0 response to a server-initiated `session/request_permission` request,
/// mapping `decision` to the server-offered `optionId` matching its ACP semantic `kind`.
///
/// Safety invariants:
/// - When `options` is `Some(supplied)` (the server included `params.options`, even if empty or
///   malformed), never invent fallback IDs (`allow_once` / `allow_always`); if no compatible
///   semantic `kind` exists, fail closed with `outcome: "cancelled"`.
/// - Only when `options` is `None` (the server omitted `params.options` altogether) do allow
///   decisions fall back to legacy `"allow_once"` / `"allow_always"` IDs.
/// - Never map one-shot `Reject` onto persistent `reject_always`, and never drop non-empty
///   operator `feedback` by encoding a reason-less `selected` outcome.
pub fn encode_acp_permission_response_with_options(
    request_id: &Value,
    decision: ApprovalDecision,
    feedback: Option<&str>,
    options: Option<&[AcpPermissionOption]>,
) -> Result<String, HarnessError> {
    let clean_feedback = feedback.map(str::trim).filter(|s| !s.is_empty());
    let outcome = match decision {
        ApprovalDecision::AllowOnce => match options {
            None => json!({ "outcome": "selected", "optionId": "allow_once" }),
            Some(supplied) => {
                if let Some(option_id) = find_option_id_by_kind(supplied, "allow_once") {
                    json!({ "outcome": "selected", "optionId": option_id })
                } else {
                    json!({
                        "outcome": "cancelled",
                        "reason": "no_compatible_allow_once_option"
                    })
                }
            }
        },
        ApprovalDecision::AllowAlways => match options {
            None => json!({ "outcome": "selected", "optionId": "allow_always" }),
            Some(supplied) => {
                if let Some(option_id) = find_option_id_by_kind(supplied, "allow_always")
                    .or_else(|| find_option_id_by_kind(supplied, "allow_once"))
                {
                    // Narrowing to `allow_once` when `allow_always` is absent never escalates scope.
                    json!({ "outcome": "selected", "optionId": option_id })
                } else {
                    json!({
                        "outcome": "cancelled",
                        "reason": "no_compatible_allow_option"
                    })
                }
            }
        },
        ApprovalDecision::Reject => {
            if clean_feedback.is_none()
                && let Some(supplied) = options
                && let Some(option_id) = find_option_id_by_kind(supplied, "reject_once")
            {
                json!({ "outcome": "selected", "optionId": option_id })
            } else {
                json!({
                    "outcome": "cancelled",
                    "reason": clean_feedback.unwrap_or("rejected_by_operator")
                })
            }
        }
    };
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "result": { "outcome": outcome }
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode ACP permission response"))
}

fn parse_acp_permission_options(params: &Value) -> Option<Vec<AcpPermissionOption>> {
    let raw_value = params.get("options")?;
    let Some(raw_options) = raw_value.as_array() else {
        // Explicit non-array `options` field is malformed: preserve `Some([])` so allow
        // decisions fail closed instead of inventing fallback option IDs.
        return Some(Vec::new());
    };
    Some(
        raw_options
            .iter()
            .filter_map(|item| {
                // Preserve opaque server-assigned `optionId` verbatim without trimming.
                let raw_option_id = item.get("optionId").and_then(Value::as_str)?;
                if raw_option_id.trim().is_empty() {
                    return None;
                }
                let option_id = raw_option_id.to_owned();
                let kind = item
                    .get("kind")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                Some(AcpPermissionOption { option_id, kind })
            })
            .collect(),
    )
}

/// Parses one LF-delimited JSON-RPC 2.0 line emitted by an ACP server.
pub fn parse_acp_json_line(
    turn_id: &TurnId,
    line: &str,
) -> Result<Option<AcpInboundFrame>, HarnessError> {
    parse_acp_json_line_with_session(turn_id, line, "")
}

/// Parses one LF-delimited JSON-RPC 2.0 line, scoping provider-local approval IDs with
/// `session_tag` so concurrent ACP sessions cannot collide on identical request IDs.
pub fn parse_acp_json_line_with_session(
    turn_id: &TurnId,
    line: &str,
    session_tag: &str,
) -> Result<Option<AcpInboundFrame>, HarnessError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|_| HarnessError::Protocol("invalid ACP JSON"))?;

    let id = val.get("id").cloned();
    let method = val
        .get("method")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let params = val.get("params").cloned().unwrap_or(Value::Null);

    match (id, method) {
        (Some(req_id), Some(method_name)) => {
            let (event, permission_options) = if method_name == "session/request_permission" {
                (
                    map_acp_permission_request(turn_id, &req_id, &params, session_tag),
                    parse_acp_permission_options(&params),
                )
            } else {
                (None, None)
            };
            Ok(Some(AcpInboundFrame::ServerRequest {
                id: req_id,
                method: method_name,
                event,
                permission_options,
            }))
        }
        (Some(resp_id), None) => {
            let result = val.get("result").cloned();
            let capabilities = result.as_ref().and_then(extract_acp_capabilities);
            Ok(Some(AcpInboundFrame::Response {
                id: resp_id,
                result,
                error: val.get("error").cloned(),
                capabilities,
            }))
        }
        (None, Some(method_name)) => {
            let events = if method_name == "session/update" {
                map_acp_session_update(turn_id, &params)
            } else {
                Vec::new()
            };
            Ok(Some(AcpInboundFrame::Notification {
                method: method_name,
                events,
            }))
        }
        (None, None) => Err(HarnessError::Protocol(
            "ACP JSON-RPC frame missing both 'id' and 'method'",
        )),
    }
}

fn extract_acp_capabilities(result: &Value) -> Option<AcpCapabilitiesSummary> {
    let agent_caps = result.get("agentCapabilities")?;
    let load_session = agent_caps
        .get("loadSession")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let supports_steering = result
        .get("_meta")
        .or_else(|| agent_caps.get("_meta"))
        .and_then(|m| m.get("steering"))
        .and_then(|s| s.get("supported"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let set_model = agent_caps
        .get("setModel")
        .and_then(Value::as_bool)
        .or_else(|| {
            agent_caps
                .get("_meta")
                .and_then(|m| m.get("setModel"))
                .and_then(|s| s.get("supported"))
                .and_then(Value::as_bool)
        })
        .unwrap_or_else(|| agent_caps.get("models").is_some());
    Some(AcpCapabilitiesSummary {
        load_session,
        supports_steering,
        set_model,
    })
}

fn map_acp_permission_request(
    turn_id: &TurnId,
    req_id: &Value,
    params: &Value,
    session_tag: &str,
) -> Option<HarnessEvent> {
    let req_hash = hash_request_id_hex16(req_id);
    let raw_id = if session_tag.is_empty() {
        format!("apr_acp_{req_hash}")
    } else {
        format!("apr_acp_{session_tag}_{req_hash}")
    };
    let approval_id = ApprovalId::new(raw_id).ok()?;

    let tool_call = params.get("toolCall");
    let title = tool_call
        .and_then(|tc| tc.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("ACP permission request")
        .to_owned();
    let kind = match tool_call
        .and_then(|tc| tc.get("kind"))
        .and_then(Value::as_str)
    {
        Some("edit" | "write") => ApprovalKind::FileEdit,
        Some("execute" | "shell" | "bash") => ApprovalKind::Command,
        _ => ApprovalKind::Permission,
    };
    let summary = params
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or(&title)
        .to_owned();

    Some(HarnessEvent::ApprovalRequested {
        turn_id: turn_id.clone(),
        approval_id,
        kind,
        title,
        summary,
        arguments_redacted: None,
        patch_preview: None,
        proposed_always_patterns: None,
    })
}

fn map_acp_assistant_update(
    turn_id: &TurnId,
    update_type: &str,
    update: &Value,
) -> Vec<HarnessEvent> {
    let item_id = update
        .get("messageId")
        .or_else(|| update.pointer("/message/id"))
        .and_then(Value::as_str)
        .map_or_else(|| format!("acp_{turn_id}"), ToOwned::to_owned);
    if update_type == "agent_message_chunk" {
        let text = update
            .get("content")
            .and_then(|c| c.get("text"))
            .or_else(|| update.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if text.is_empty() {
            return Vec::new();
        }
        let is_ended = update
            .get("ended")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || update
                .get("final")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            || matches!(
                update.get("status").and_then(Value::as_str),
                Some("ended" | "completed" | "final")
            );
        let ev = if is_ended {
            HarnessEvent::AssistantMessage {
                turn_id: turn_id.clone(),
                item_id,
                content: text.to_owned(),
            }
        } else {
            HarnessEvent::AssistantDelta {
                turn_id: turn_id.clone(),
                item_id,
                channel: TurnDeltaChannel::Text,
                delta: text.to_owned(),
            }
        };
        return vec![ev];
    }

    let text = update
        .get("content")
        .and_then(|c| c.get("text"))
        .or_else(|| update.get("message").and_then(|m| m.get("content")))
        .or_else(|| update.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if text.is_empty() {
        return Vec::new();
    }
    vec![HarnessEvent::AssistantMessage {
        turn_id: turn_id.clone(),
        item_id,
        content: text.to_owned(),
    }]
}

fn map_acp_session_update(turn_id: &TurnId, params: &Value) -> Vec<HarnessEvent> {
    let Some(update) = params.get("update") else {
        return Vec::new();
    };
    let update_type = update
        .get("sessionUpdate")
        .and_then(Value::as_str)
        .unwrap_or("");
    match update_type {
        "agent_message_chunk" | "agent_message" | "agent_message_end" | "message_end" => {
            map_acp_assistant_update(turn_id, update_type, update)
        }
        "tool_call" => {
            let item_id = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .map_or_else(|| format!("acp_tool_{turn_id}"), ToOwned::to_owned);
            let title = update
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_owned();
            vec![HarnessEvent::ToolCall {
                turn_id: turn_id.clone(),
                item_id,
                tool_name: title.clone(),
                summary: title,
                arguments_redacted: argument_preview(update.get("rawInput")),
            }]
        }
        "tool_call_update" => {
            let status_str = update.get("status").and_then(Value::as_str).unwrap_or("");
            let status = match status_str {
                "completed" | "succeeded" => ToolStatus::Succeeded,
                "failed" | "error" => ToolStatus::Failed,
                "cancelled" | "blocked" => ToolStatus::Blocked,
                _ => return Vec::new(),
            };
            let item_id = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .map_or_else(|| format!("acp_tool_{turn_id}"), ToOwned::to_owned);
            vec![HarnessEvent::ToolResult {
                turn_id: turn_id.clone(),
                item_id,
                tool_name: "tool".to_owned(),
                status,
                summary: format!("ACP tool {status_str}"),
                output_preview: update
                    .get("rawOutput")
                    .or_else(|| update.get("content"))
                    .and_then(text_preview),
                duration_ms: update
                    .get("durationMs")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            }]
        }
        // Uncorrelated `session/update` `turn_completed` notifications are ignored; turn
        // completion MUST be driven by the matching JSON-RPC `session/prompt` response `id`.
        _ => Vec::new(),
    }
}

/// ACP BYO harness adapter spawning real stdio JSON-RPC 2.0 servers (`opencode`, `agy`, `copilot`, `freehand`, or custom).
#[derive(Debug, Clone)]
pub struct AcpHarness {
    variant: AcpAgentVariant,
    binary_override: Option<String>,
    args_override: Option<Vec<String>>,
    cancel_timeout: Duration,
    handshake_timeout: Duration,
}

impl Default for AcpHarness {
    fn default() -> Self {
        Self::new(AcpAgentVariant::OpenCode)
    }
}

impl AcpHarness {
    /// Creates an [`AcpHarness`] targeting `variant`.
    pub const fn new(variant: AcpAgentVariant) -> Self {
        Self {
            variant,
            binary_override: None,
            args_override: None,
            cancel_timeout: DEFAULT_ACP_CANCEL_TIMEOUT,
            handshake_timeout: DEFAULT_ACP_HANDSHAKE_TIMEOUT,
        }
    }

    /// Creates an [`AcpHarness`] targeting a custom executable path (for offline script tests).
    pub fn with_binary(variant: AcpAgentVariant, binary: impl Into<String>) -> Self {
        Self {
            variant,
            binary_override: Some(binary.into()),
            args_override: None,
            cancel_timeout: DEFAULT_ACP_CANCEL_TIMEOUT,
            handshake_timeout: DEFAULT_ACP_HANDSHAKE_TIMEOUT,
        }
    }

    /// Creates an [`AcpHarness`] for a user-defined custom ACP server binary and arguments.
    pub fn custom(binary: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            variant: AcpAgentVariant::OpenCode,
            binary_override: Some(binary.into()),
            args_override: Some(args),
            cancel_timeout: DEFAULT_ACP_CANCEL_TIMEOUT,
            handshake_timeout: DEFAULT_ACP_HANDSHAKE_TIMEOUT,
        }
    }

    /// Overrides how long `interrupt()` waits for `session/prompt` cancellation settlement before
    /// closing and killing the subprocess to prevent delayed `stopReason` leakage.
    #[must_use]
    pub const fn with_cancel_timeout(mut self, timeout: Duration) -> Self {
        self.cancel_timeout = timeout;
        self
    }

    /// Overrides the shared deadline covering ACP `initialize`, `session/new|load`, and initial
    /// model configuration.
    #[must_use]
    pub const fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Returns the configured [`AcpAgentVariant`].
    pub const fn variant(&self) -> AcpAgentVariant {
        self.variant
    }

    fn executable(&self) -> &str {
        self.binary_override
            .as_deref()
            .unwrap_or_else(|| self.variant.binary())
    }

    fn args(&self) -> Vec<String> {
        self.args_override
            .clone()
            .unwrap_or_else(|| self.variant.args())
    }
}

/// Deduplicates ACP assistant text emissions within an active turn so finalized frames
/// (`ended: true`, `agent_message_end`, or `session/prompt` response text) forward cleanly when
/// no delta preceded them, emit only missing tail suffixes when partial deltas streamed, and
/// suppress exact duplicates of already-streamed deltas.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AcpAssistantTextTracker {
    item: Option<String>,
    segment: u64,
    streamed: String,
    final_emitted: bool,
}

impl AcpAssistantTextTracker {
    /// Creates an empty tracker for a new ACP turn.
    pub const fn new() -> Self {
        Self {
            item: None,
            segment: 0,
            streamed: String::new(),
            final_emitted: false,
        }
    }

    /// Resets accumulated state for a new turn or post-tool assistant message segment.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    fn begin_segment(&mut self) {
        self.streamed.clear();
        self.final_emitted = false;
        self.item = None;
        self.segment += 1;
    }

    fn message_id(&mut self, item_id: String) -> String {
        if self.item.as_ref().is_some_and(|id| id != &item_id) {
            self.begin_segment();
        }
        self.item.get_or_insert_with(|| item_id.clone());
        if self.segment == 0 {
            item_id
        } else {
            format!("{item_id}_{}", self.segment)
        }
    }

    /// Filters and deduplicates a normalized [`HarnessEvent`] for the active turn.
    pub fn filter_event(&mut self, event: HarnessEvent) -> Option<HarnessEvent> {
        match event {
            HarnessEvent::AssistantDelta {
                turn_id,
                item_id,
                channel: TurnDeltaChannel::Text,
                delta,
            } => {
                if delta.is_empty() {
                    return None;
                }
                if self.final_emitted {
                    self.begin_segment();
                }
                let item_id = self.message_id(item_id);
                self.streamed.push_str(&delta);
                Some(HarnessEvent::AssistantDelta {
                    turn_id,
                    item_id,
                    channel: TurnDeltaChannel::Text,
                    delta,
                })
            }
            HarnessEvent::AssistantMessage {
                turn_id,
                item_id,
                content,
            } => self.dedup_finalized(turn_id, item_id, content),
            HarnessEvent::ToolCall { .. } => {
                self.begin_segment();
                Some(event)
            }
            other => Some(other),
        }
    }

    fn dedup_finalized(
        &mut self,
        turn_id: TurnId,
        item_id: String,
        content: String,
    ) -> Option<HarnessEvent> {
        if content.is_empty() {
            return None;
        }
        let item_id = self.message_id(item_id);
        if self.streamed.is_empty() {
            self.streamed.push_str(&content);
            self.final_emitted = true;
            return Some(HarnessEvent::AssistantMessage {
                turn_id,
                item_id,
                content,
            });
        }
        if content == self.streamed {
            self.final_emitted = true;
            return None;
        }
        if let Some(suffix) = content.strip_prefix(&self.streamed) {
            self.final_emitted = true;
            if suffix.is_empty() {
                return None;
            }
            self.streamed.push_str(suffix);
            return Some(HarnessEvent::AssistantDelta {
                turn_id,
                item_id,
                channel: TurnDeltaChannel::Text,
                delta: suffix.to_owned(),
            });
        }
        self.streamed.push_str(&content);
        self.final_emitted = true;
        Some(HarnessEvent::AssistantMessage {
            turn_id,
            item_id,
            content,
        })
    }
}

fn extract_acp_response_text(result: &Value) -> Option<&str> {
    result
        .get("content")
        .and_then(|c| c.get("text"))
        .or_else(|| result.get("message").and_then(|m| m.get("content")))
        .or_else(|| result.get("text"))
        .or_else(|| result.get("output"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

#[derive(Debug, Default)]
struct AcpTurnState {
    closed: bool,
    active_turn_id: Option<TurnId>,
    pending_prompt: Option<(u64, TurnId)>,
    cancel_requested_turn_id: Option<TurnId>,
    assistant_text: AcpAssistantTextTracker,
    tools: ToolCalls,
}

#[derive(Debug, Clone)]
struct PendingAcpPermission {
    request_id: Value,
    options: Option<Vec<AcpPermissionOption>>,
}

struct AcpSession {
    stdin: AsyncMutex<Option<ChildStdin>>,
    child: Arc<AsyncMutex<Child>>,
    next_req_id: AtomicU64,
    turn_state: Arc<StdMutex<AcpTurnState>>,
    cancel_settled: Arc<Notify>,
    cancel_timeout: Duration,
    native_session_id: Arc<StdMutex<String>>,
    negotiated_caps: AcpCapabilitiesSummary,
    pending_requests: Arc<StdMutex<HashMap<ApprovalId, PendingAcpPermission>>>,
    interaction_mode: InteractionMode,
    session_model: Option<String>,
    events_tx: broadcast::Sender<HarnessEvent>,
    _isolated_xdg: Option<TempDir>,
}

impl std::fmt::Debug for AcpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcpSession")
            .field("interaction_mode", &self.interaction_mode)
            .field("negotiated_caps", &self.negotiated_caps)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Harness for AcpHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Acp
    }

    fn capabilities(&self) -> HarnessCapabilities {
        self.variant.capabilities()
    }

    async fn detect(&self) -> HarnessProbe {
        probe_binary(HarnessKind::Acp, self.executable(), self.capabilities())
    }

    async fn start(
        &self,
        cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let cwd = cfg
            .workspace_path
            .canonicalize()
            .unwrap_or_else(|_| cfg.workspace_path.clone());
        let init_line = encode_acp_initialize(1, &cwd)?;

        let mut cmd = Command::new(self.executable());
        cmd.args(self.args())
            .current_dir(&cwd)
            .env_remove("OAP_AUTH_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        apply_canary_env(&mut cmd, cfg.canary_token.as_deref());
        let isolated_xdg = if cfg.trust_mode == TrustMode::VaultSandbox {
            apply_acp_xdg_isolation(&mut cmd)?
        } else {
            None
        };

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                HarnessError::Unavailable("ACP agent binary not found on PATH")
            } else {
                HarnessError::Io(err)
            }
        })?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or(HarnessError::Protocol("failed to capture ACP stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or(HarnessError::Protocol("failed to capture ACP stdout"))?;

        let mut reader = LfLineReader::new(BufReader::new(stdout));
        let (resolved_session_id, negotiated_caps, next_req_id) = match perform_acp_handshake(
            &mut stdin,
            &mut reader,
            AcpHandshakeRequest {
                cwd: &cwd,
                init_line: &init_line,
                thread_id: &cfg.thread_id,
                native_session_id: cfg.native_session_id.as_deref(),
                model: cfg.model.as_deref(),
                timeout: self.handshake_timeout,
            },
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(err);
            }
        };

        let (events_tx, _) = broadcast::channel(1024);
        let child_arc = Arc::new(AsyncMutex::new(child));
        let turn_state = Arc::new(StdMutex::new(AcpTurnState::default()));
        let cancel_settled = Arc::new(Notify::new());
        let native_session_id = Arc::new(StdMutex::new(resolved_session_id));
        let pending_requests = Arc::new(StdMutex::new(HashMap::new()));
        let session_tag = generate_session_approval_tag();

        spawn_acp_reader(
            reader,
            Arc::clone(&child_arc),
            Arc::clone(&turn_state),
            Arc::clone(&cancel_settled),
            Arc::clone(&pending_requests),
            session_tag,
            events_tx.clone(),
        );

        Ok(Box::new(AcpSession {
            stdin: AsyncMutex::new(Some(stdin)),
            child: child_arc,
            next_req_id: AtomicU64::new(next_req_id),
            turn_state,
            cancel_settled,
            cancel_timeout: self.cancel_timeout,
            native_session_id,
            negotiated_caps,
            pending_requests,
            interaction_mode: cfg.interaction_mode,
            session_model: cfg.model,
            events_tx,
            _isolated_xdg: isolated_xdg,
        }))
    }
}

fn apply_acp_xdg_isolation(cmd: &mut Command) -> Result<Option<TempDir>, HarnessError> {
    let need_xdg_config = std::env::var_os("XDG_CONFIG_HOME").is_none_or(|v| v.is_empty());
    let need_xdg_data = std::env::var_os("XDG_DATA_HOME").is_none_or(|v| v.is_empty());
    if !need_xdg_config && !need_xdg_data {
        return Ok(None);
    }
    let dir = tempfile::Builder::new().prefix("oap-acp-xdg-").tempdir()?;
    let cfg_dir = dir.path().join("config");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&cfg_dir)?;
    std::fs::create_dir_all(&data_dir)?;
    if need_xdg_config {
        cmd.env("XDG_CONFIG_HOME", &cfg_dir);
    }
    if need_xdg_data {
        cmd.env("XDG_DATA_HOME", &data_dir);
    }
    Ok(Some(dir))
}

#[allow(clippy::too_many_arguments)]
async fn read_acp_handshake_response(
    reader: &mut LfLineReader<BufReader<tokio::process::ChildStdout>>,
    init_turn: &TurnId,
    expected_id: u64,
    deadline: tokio::time::Instant,
    exit_err: &'static str,
    rpc_err: &'static str,
    timeout_err: &'static str,
    check_not_found: bool,
) -> Result<(Option<Value>, Option<AcpCapabilitiesSummary>), HarnessError> {
    loop {
        match tokio::time::timeout_at(deadline, reader.next_line()).await {
            Ok(Ok(Some(line))) => match parse_acp_json_line(init_turn, &line) {
                Ok(Some(AcpInboundFrame::Response {
                    id,
                    result,
                    error,
                    capabilities,
                })) if id.as_u64() == Some(expected_id) => {
                    if let Some(ref err) = error {
                        if check_not_found {
                            let summary = extract_jsonrpc_error_summary(err, "");
                            if is_session_not_found_message(&summary) {
                                return Err(HarnessError::SessionNotFound(
                                    "ACP session/load session not found",
                                ));
                            }
                        }
                        return Err(HarnessError::Protocol(rpc_err));
                    }
                    return Ok((result, capabilities));
                }
                // Drain replay `session/update` notifications and unrelated frames until the
                // matching handshake response arrives so historical turns never leak into new ones.
                Ok(
                    Some(
                        AcpInboundFrame::Notification { .. }
                        | AcpInboundFrame::ServerRequest { .. }
                        | AcpInboundFrame::Response { .. },
                    )
                    | None,
                )
                | Err(_) => {}
            },
            Ok(Ok(None) | Err(_)) => return Err(HarnessError::Protocol(exit_err)),
            Err(_) => return Err(HarnessError::Protocol(timeout_err)),
        }
    }
}

fn ensure_acp_resume_supported(
    native_session_id: Option<&str>,
    negotiated_caps: AcpCapabilitiesSummary,
) -> Result<bool, HarnessError> {
    let has_resume_id = native_session_id.is_some_and(|s| !s.trim().is_empty());
    if has_resume_id && !negotiated_caps.load_session {
        return Err(HarnessError::Unsupported(
            "ACP agent does not advertise loadSession capability; cannot resume attached session",
        ));
    }
    Ok(has_resume_id)
}

struct AcpModelSetup<'a> {
    session_id: &'a str,
    open_result: Option<&'a Value>,
    caps: AcpCapabilitiesSummary,
    model: &'a str,
    next_req_id: u64,
}

async fn apply_acp_session_model(
    stdin: &mut ChildStdin,
    reader: &mut LfLineReader<BufReader<tokio::process::ChildStdout>>,
    init_turn: &TurnId,
    deadline: tokio::time::Instant,
    mut setup: AcpModelSetup<'_>,
) -> Result<u64, HarnessError> {
    let mut used_config_option = false;
    if let Some(config_id) = setup
        .open_result
        .and_then(extract_acp_model_config_option_id)
    {
        let opt_line = encode_acp_set_config_option(
            setup.next_req_id,
            setup.session_id,
            &config_id,
            setup.model,
        )?;
        stdin.write_all(opt_line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
        let _ = read_acp_handshake_response(
            reader,
            init_turn,
            setup.next_req_id,
            deadline,
            "ACP subprocess exited before session/set_config_option completed",
            "ACP rejected requested model via session/set_config_option; check the model name",
            "ACP session/set_config_option timed out",
            false,
        )
        .await?;
        setup.next_req_id += 1;
        used_config_option = true;
    }
    let has_session_models =
        !used_config_option && setup.open_result.is_some_and(has_acp_session_models);
    if setup.caps.set_model || has_session_models {
        let set_model_line =
            encode_acp_set_model(setup.next_req_id, setup.session_id, setup.model)?;
        stdin.write_all(set_model_line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
        let _ = read_acp_handshake_response(
            reader,
            init_turn,
            setup.next_req_id,
            deadline,
            "ACP subprocess exited before session/set_model completed",
            "ACP rejected requested model via session/set_model; check the model name",
            "ACP session/set_model timed out",
            false,
        )
        .await?;
        setup.next_req_id += 1;
    }
    Ok(setup.next_req_id)
}

struct AcpHandshakeRequest<'a> {
    cwd: &'a Path,
    init_line: &'a str,
    thread_id: &'a oap_domain::ThreadId,
    native_session_id: Option<&'a str>,
    model: Option<&'a str>,
    timeout: Duration,
}

async fn perform_acp_handshake(
    stdin: &mut ChildStdin,
    reader: &mut LfLineReader<BufReader<tokio::process::ChildStdout>>,
    req: AcpHandshakeRequest<'_>,
) -> Result<(String, AcpCapabilitiesSummary, u64), HarnessError> {
    // Keep stdin open across initialize -> session/load|new -> optional session/set_model -> prompt!
    let deadline = tokio::time::Instant::now() + req.timeout;
    stdin.write_all(req.init_line.as_bytes()).await?;
    stdin.write_all(b"\n").await?;
    stdin.flush().await?;

    let init_turn = TurnId::new("trn_acp_init")
        .map_err(|_| HarnessError::Protocol("failed to create init turn id"))?;

    let (_, init_caps) = read_acp_handshake_response(
        reader,
        &init_turn,
        1,
        deadline,
        "ACP subprocess exited before initialize completed",
        "ACP initialize returned JSON-RPC error",
        "ACP initialize timed out",
        false,
    )
    .await?;
    let negotiated_caps = init_caps.unwrap_or_default();
    let is_resume = ensure_acp_resume_supported(req.native_session_id, negotiated_caps)?;
    let open_line = encode_acp_session_open_with_model(
        2,
        req.cwd,
        req.native_session_id,
        negotiated_caps,
        req.model,
    )?;
    stdin.write_all(open_line.as_bytes()).await?;
    stdin.write_all(b"\n").await?;
    stdin.flush().await?;

    let mut resolved_session_id = req
        .native_session_id
        .map_or_else(|| format!("acp_{}", req.thread_id), ToOwned::to_owned);
    let (open_result, _) = read_acp_handshake_response(
        reader,
        &init_turn,
        2,
        deadline,
        "ACP subprocess exited before session open completed",
        "ACP session open returned JSON-RPC error",
        "ACP session open timed out",
        is_resume,
    )
    .await?;
    if let Some(sid) = open_result
        .as_ref()
        .and_then(|res| res.get("sessionId"))
        .and_then(Value::as_str)
        && !sid.trim().is_empty()
    {
        sid.clone_into(&mut resolved_session_id);
    }

    let mut next_req_id = 3u64;
    if let Some(clean_model) = req.model.map(str::trim).filter(|s| !s.is_empty()) {
        next_req_id = apply_acp_session_model(
            stdin,
            reader,
            &init_turn,
            deadline,
            AcpModelSetup {
                session_id: &resolved_session_id,
                open_result: open_result.as_ref(),
                caps: negotiated_caps,
                model: clean_model,
                next_req_id,
            },
        )
        .await?;
    }

    Ok((resolved_session_id, negotiated_caps, next_req_id))
}

fn handle_acp_prompt_response(
    id: &Value,
    result: Option<&Value>,
    error: Option<&Value>,
    turn_state: &Arc<StdMutex<AcpTurnState>>,
    cancel_settled: &Arc<Notify>,
    events_tx: &broadcast::Sender<HarnessEvent>,
) {
    let resp_id = id.as_u64();
    let (final_text_event, completion_event) = {
        let Ok(mut state) = turn_state.lock() else {
            return;
        };
        let Some(tid) = (match (&state.pending_prompt, resp_id) {
            (Some((expected_id, tid)), Some(actual_id)) if *expected_id == actual_id => {
                Some(tid.clone())
            }
            _ => None,
        }) else {
            return;
        };

        let final_text_event = if error.is_none()
            && let Some(text) = result.and_then(extract_acp_response_text)
        {
            let item_id = state
                .assistant_text
                .item
                .clone()
                .unwrap_or_else(|| format!("acp_{tid}"));
            state
                .assistant_text
                .filter_event(HarnessEvent::AssistantMessage {
                    turn_id: tid.clone(),
                    item_id,
                    content: text.to_owned(),
                })
        } else {
            None
        };

        // Validate `error` / `stopReason` BEFORE clearing `active_turn_id` / `pending_prompt`
        // or waking cancellation waiters so malformed responses fail cleanly without stranding.
        let was_cancelled = state.cancel_requested_turn_id.as_ref() == Some(&tid);
        let event = if was_cancelled {
            HarnessEvent::TurnCompleted {
                turn_id: tid.clone(),
                status: TurnCompletionStatus::Interrupted,
                summary: None,
                error_code: None,
                quiet: false,
                duration_ms: 0,
            }
        } else if let Some(err) = error {
            let summary = extract_jsonrpc_error_summary(err, "ACP JSON-RPC error");
            HarnessEvent::TurnCompleted {
                turn_id: tid.clone(),
                status: TurnCompletionStatus::Failed,
                summary: Some(summary),
                error_code: Some(RpcErrorCode::InternalError),
                quiet: false,
                duration_ms: 0,
            }
        } else if let Some(stop_reason) = result
            .and_then(|res| res.get("stopReason"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let status = match stop_reason {
                "cancelled" | "canceled" | "interrupted" => TurnCompletionStatus::Interrupted,
                "failed" | "error" => TurnCompletionStatus::Failed,
                _ => TurnCompletionStatus::Succeeded,
            };
            HarnessEvent::TurnCompleted {
                turn_id: tid.clone(),
                status,
                summary: None,
                error_code: (status == TurnCompletionStatus::Failed)
                    .then_some(RpcErrorCode::InternalError),
                quiet: false,
                duration_ms: 0,
            }
        } else {
            HarnessEvent::TurnCompleted {
                turn_id: tid.clone(),
                status: TurnCompletionStatus::Failed,
                summary: Some("malformed ACP prompt response: missing stopReason".to_owned()),
                error_code: Some(RpcErrorCode::InternalError),
                quiet: false,
                duration_ms: 0,
            }
        };

        state.pending_prompt = None;
        if state.active_turn_id.as_ref() == Some(&tid) {
            state.active_turn_id = None;
        }
        if state.cancel_requested_turn_id.as_ref() == Some(&tid) {
            state.cancel_requested_turn_id = None;
        }
        state.assistant_text.reset();
        (final_text_event, event)
    };

    if let Some(text_ev) = final_text_event {
        let _ = events_tx.send(text_ev);
    }
    let _ = events_tx.send(completion_event);
    cancel_settled.notify_waiters();
}

fn handle_acp_server_request(
    id: Value,
    event: Option<HarnessEvent>,
    permission_options: Option<Vec<AcpPermissionOption>>,
    pending_requests: &Arc<StdMutex<HashMap<ApprovalId, PendingAcpPermission>>>,
    events_tx: &broadcast::Sender<HarnessEvent>,
) {
    let Some(ev) = event else {
        return;
    };
    if let HarnessEvent::ApprovalRequested {
        ref approval_id, ..
    } = ev
        && let Ok(mut map) = pending_requests.lock()
    {
        map.insert(
            approval_id.clone(),
            PendingAcpPermission {
                request_id: id,
                options: permission_options,
            },
        );
    }
    let _ = events_tx.send(ev);
}

#[allow(clippy::too_many_arguments)]
fn spawn_acp_reader(
    mut reader: LfLineReader<BufReader<tokio::process::ChildStdout>>,
    child: Arc<AsyncMutex<Child>>,
    turn_state: Arc<StdMutex<AcpTurnState>>,
    cancel_settled: Arc<Notify>,
    pending_requests: Arc<StdMutex<HashMap<ApprovalId, PendingAcpPermission>>>,
    session_tag: String,
    events_tx: broadcast::Sender<HarnessEvent>,
) {
    tokio::spawn(async move {
        let read_err = loop {
            let line = match reader.next_line().await {
                Ok(Some(line)) => line,
                Ok(None) => break None,
                Err(err) => break Some(err.to_string()),
            };
            let turn_opt = turn_state
                .lock()
                .ok()
                .and_then(|g| g.active_turn_id.clone());
            let Some(turn_id) = turn_opt else {
                continue;
            };
            let Ok(Some(frame)) = parse_acp_json_line_with_session(&turn_id, &line, &session_tag)
            else {
                continue;
            };
            match frame {
                AcpInboundFrame::Response {
                    id, result, error, ..
                } => {
                    handle_acp_prompt_response(
                        &id,
                        result.as_ref(),
                        error.as_ref(),
                        &turn_state,
                        &cancel_settled,
                        &events_tx,
                    );
                }
                AcpInboundFrame::ServerRequest {
                    id,
                    event,
                    permission_options,
                    ..
                } => {
                    handle_acp_server_request(
                        id,
                        event,
                        permission_options,
                        &pending_requests,
                        &events_tx,
                    );
                }
                AcpInboundFrame::Notification { events, .. } => {
                    for mut ev in events {
                        // Never finalize turns, clear `pending_prompt`, or wake cancel waiters on
                        // uncorrelated notifications; require matching JSON-RPC response `id`.
                        if matches!(ev, HarnessEvent::TurnCompleted { .. }) {
                            continue;
                        }
                        let filtered = turn_state.lock().ok().and_then(|mut s| {
                            s.tools.observe(&mut ev);
                            s.assistant_text.filter_event(ev)
                        });
                        if let Some(emit) = filtered {
                            let _ = events_tx.send(emit);
                        }
                    }
                }
            }
        };

        let (stranded, was_cancelled) = if let Ok(mut state) = turn_state.lock() {
            state.closed = true;
            state.pending_prompt = None;
            state.assistant_text.reset();
            let active = state.active_turn_id.take();
            let cancelled = state.cancel_requested_turn_id.take();
            let was_cancelled = active.is_some() && cancelled.as_ref() == active.as_ref();
            (active, was_cancelled)
        } else {
            (None, false)
        };
        cancel_settled.notify_waiters();
        if let Some(turn_id) = stranded {
            let (status, summary, error_code) = if was_cancelled {
                (TurnCompletionStatus::Interrupted, None, None)
            } else {
                let summary = wait_exit_summary(&child, "acp", read_err.as_deref()).await;
                (
                    TurnCompletionStatus::Failed,
                    Some(summary),
                    Some(RpcErrorCode::InternalError),
                )
            };
            let _ = events_tx.send(HarnessEvent::TurnCompleted {
                turn_id,
                status,
                summary,
                error_code,
                quiet: false,
                duration_ms: 0,
            });
        }
    });
}

impl AcpSession {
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

    fn session_key(&self) -> String {
        self.native_session_id
            .lock()
            .map_or_else(|_| "acp_session".to_owned(), |g| g.clone())
    }

    async fn await_cancel_settlement(&self, expected_turn_id: &TurnId) -> bool {
        let deadline = tokio::time::Instant::now() + self.cancel_timeout;
        let settled_fut = self.cancel_settled.notified();
        tokio::pin!(settled_fut);
        settled_fut.as_mut().enable();
        loop {
            let still_pending = self.turn_state.lock().is_ok_and(|s| {
                s.active_turn_id.as_ref() == Some(expected_turn_id)
                    || s.pending_prompt
                        .as_ref()
                        .is_some_and(|(_, tid)| tid == expected_turn_id)
            });
            if !still_pending {
                return true;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            if tokio::time::timeout(remaining, settled_fut.as_mut())
                .await
                .is_err()
            {
                return false;
            }
            settled_fut.set(self.cancel_settled.notified());
            settled_fut.as_mut().enable();
        }
    }
}

#[async_trait]
impl HarnessSession for AcpSession {
    fn native_session_id(&self) -> Option<String> {
        if self.negotiated_caps.load_session {
            Some(self.session_key())
        } else {
            None
        }
    }

    fn is_closed(&self) -> bool {
        self.turn_state.lock().map_or(true, |g| g.closed)
    }

    fn interaction_mode(&self) -> InteractionMode {
        self.interaction_mode
    }

    fn supports_steering(&self) -> bool {
        self.negotiated_caps.supports_steering
    }

    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let effective_model = req.model.as_deref().or(self.session_model.as_deref());
        let line = encode_acp_prompt_with_model(
            id,
            &self.session_key(),
            &req.prompt,
            false,
            effective_model,
        )?;
        let mut guard = self.stdin.lock().await;
        {
            let mut state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
            if state.closed || state.pending_prompt.is_some() {
                return Err(HarnessError::Closed);
            }
            state.active_turn_id = Some(req.turn_id.clone());
            state.pending_prompt = Some((id, req.turn_id.clone()));
            state.cancel_requested_turn_id = None;
            state.assistant_text.reset();
            state.tools = ToolCalls::default();
        }
        let Some(stdin) = guard.as_mut() else {
            if let Ok(mut state) = self.turn_state.lock()
                && state.active_turn_id.as_ref() == Some(&req.turn_id)
            {
                state.active_turn_id = None;
                state.pending_prompt = None;
                state.cancel_requested_turn_id = None;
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
            if let Ok(mut state) = self.turn_state.lock()
                && state.active_turn_id.as_ref() == Some(&req.turn_id)
            {
                state.active_turn_id = None;
                state.pending_prompt = None;
                state.cancel_requested_turn_id = None;
            }
            return Err(HarnessError::Io(err));
        }
        Ok(())
    }

    async fn steer(
        &self,
        expected_turn_id: Option<&TurnId>,
        prompt: String,
    ) -> Result<bool, HarnessError> {
        if !self.supports_steering() {
            return Err(HarnessError::Unsupported(
                "ACP agent did not advertise _meta.steering.supported",
            ));
        }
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
        let id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let line = encode_acp_prompt(id, &self.session_key(), &prompt, true)?;
        let stdin = guard.as_mut().ok_or(HarnessError::Closed)?;
        stdin.write_all(line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
        Ok(true)
    }

    async fn interrupt(
        &self,
        expected_turn_id: &TurnId,
        reason: Option<String>,
    ) -> Result<bool, HarnessError> {
        let cancel_msg = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "method": "session/cancel",
            "params": { "sessionId": self.session_key() }
        }))
        .map_err(|_| HarnessError::Protocol("failed to encode ACP cancel"))?;

        {
            let mut stdin_guard = self.stdin.lock().await;
            let matches = {
                let mut state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
                if state.active_turn_id.as_ref() == Some(expected_turn_id) {
                    state.cancel_requested_turn_id = Some(expected_turn_id.clone());
                    true
                } else {
                    false
                }
            };
            if !matches {
                return Ok(false);
            }
            if !self.is_closed()
                && let Some(stdin) = stdin_guard.as_mut()
            {
                let _ = stdin.write_all(cancel_msg.as_bytes()).await;
                let _ = stdin.write_all(b"\n").await;
                let _ = stdin.flush().await;
            }
        }

        if self.await_cancel_settlement(expected_turn_id).await {
            return Ok(true);
        }

        // Original `session/prompt` remained unresolved: close and kill subprocess so a delayed
        // `stopReason` response can NEVER leak into a subsequent turn.
        let force_emit = {
            let mut state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
            let still_matches = state.active_turn_id.as_ref() == Some(expected_turn_id)
                || state
                    .pending_prompt
                    .as_ref()
                    .is_some_and(|(_, tid)| tid == expected_turn_id);
            if still_matches {
                state.closed = true;
                state.active_turn_id = None;
                state.pending_prompt = None;
                state.cancel_requested_turn_id = None;
                state.assistant_text.reset();
                true
            } else {
                false
            }
        };

        if force_emit {
            {
                let mut stdin_guard = self.stdin.lock().await;
                stdin_guard.take();
            }
            let already_exited = {
                let mut child = self.child.lock().await;
                let exited = child.try_wait().ok().flatten().map(|s| s.code());
                let _ = child.start_kill();
                let _ = child.wait().await;
                exited
            };
            let summary = if let Some(code) = already_exited {
                Some(format_detached_pipe_holder_diagnostic(
                    "acp",
                    code,
                    self.cancel_timeout,
                ))
            } else {
                reason.or_else(|| {
                    Some(format_detached_pipe_holder_diagnostic(
                        "acp",
                        None,
                        self.cancel_timeout,
                    ))
                })
            };
            let _ = self.events_tx.send(HarnessEvent::TurnCompleted {
                turn_id: expected_turn_id.clone(),
                status: TurnCompletionStatus::Interrupted,
                summary,
                error_code: None,
                quiet: false,
                duration_ms: 0,
            });
        }
        Ok(true)
    }

    async fn resolve_approval(
        &self,
        approval_id: ApprovalId,
        decision: ApprovalDecision,
        feedback: Option<String>,
    ) -> Result<(), HarnessError> {
        let pending = self
            .pending_requests
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&approval_id));
        let Some(pending) = pending else {
            return Ok(());
        };
        let line = encode_acp_permission_response_with_options(
            &pending.request_id,
            decision,
            feedback.as_deref(),
            pending.options.as_deref(),
        )?;
        self.write_line(&line).await
    }

    fn events(&self) -> broadcast::Receiver<HarnessEvent> {
        self.events_tx.subscribe()
    }

    async fn close(&self) -> Result<(), HarnessError> {
        if let Ok(mut state) = self.turn_state.lock() {
            state.closed = true;
            state.active_turn_id = None;
            state.pending_prompt = None;
        }
        self.cancel_settled.notify_waiters();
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

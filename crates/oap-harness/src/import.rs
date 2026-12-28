//! Foreign CLI session importers and portable handoff synthesis builder (`P2-05`).
//!
//! Parses Claude Code JSONL rollouts, Codex rollouts, and Pi JSONL sessions using strict LF-only
//! (`0x0A`) framing via [`crate::framing::split_lf_lines`] so literal UTF-8 `U+2028` and `U+2029`
//! remain intact inside messages. Produces normalized [`ImportedThread`] values tagged with a
//! deterministic SHA-256 content-hash deduplication ID.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Component, Path};

use oap_domain::{HarnessKind, MessageRole, TrustMode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::framing::{DEFAULT_MAX_LINE_BYTES, FramingError, split_lf_lines};

/// Default token budget allocated to handoff synthesis prompts (`16k` tokens).
pub const DEFAULT_HANDOFF_TOKEN_BUDGET: usize = 16_000;

/// Conservative bytes-per-token estimate used by the pure handoff prompt builder.
const BYTES_PER_TOKEN: usize = 4;

/// Maximum distinct file paths retained on an [`ImportedThread`] or [`EditableHandoffDraft`].
pub const MAX_IMPORTED_FILES: usize = 200;

/// Maximum operator-edited handoff prompt byte size (`256 KiB`).
pub const MAX_HANDOFF_DRAFT_BYTES: usize = 256 * 1024;

/// Maximum metadata string length (`model` / `source_session_id`) on [`EditableHandoffDraft`].
const MAX_DRAFT_METADATA_BYTES: usize = 128;

/// Maximum derived thread title length in Unicode scalar values.
const MAX_TITLE_CHARS: usize = 80;

/// Supported foreign session rollout formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForeignSessionFormat {
    /// Claude Code JSONL rollout.
    Claude,
    /// Codex JSONL rollout.
    Codex,
    /// Pi JSONL session.
    Pi,
}

impl ForeignSessionFormat {
    /// Canonical lowercase format tag used for dedup hashing and display.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Pi => "pi",
        }
    }

    /// Corresponding OAP [`HarnessKind`].
    pub const fn harness_kind(self) -> HarnessKind {
        match self {
            Self::Claude => HarnessKind::Claude,
            Self::Codex => HarnessKind::Codex,
            Self::Pi => HarnessKind::Pi,
        }
    }
}

/// Normalized message extracted from a foreign session rollout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedMessage {
    /// Message speaker role.
    pub role: MessageRole,
    /// Message text preserving literal UTF-8 `U+2028` and `U+2029`.
    pub content: String,
    /// Optional source timestamp string.
    pub timestamp: Option<String>,
    /// Tool names recorded on this message (metadata only; never executed).
    pub tool_calls: Vec<String>,
}

/// Normalized, deduplicable thread extracted from a foreign session rollout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedThread {
    /// Deterministic SHA-256 content-hash deduplication identifier (`imp_<64 lowercase hex>`).
    pub dedup_id: String,
    /// Source rollout format.
    pub source_format: ForeignSessionFormat,
    /// Source native session ID if present in rollout metadata.
    pub source_session_id: Option<String>,
    /// Derived or metadata-supplied thread title.
    pub title: String,
    /// Recorded working directory, if present.
    pub cwd: Option<String>,
    /// Recorded model identifier, if present.
    pub model: Option<String>,
    /// Ordered normalized conversation messages.
    pub messages: Vec<ImportedMessage>,
    /// Sorted, deduplicated file paths referenced by tool calls (bounded to [`MAX_IMPORTED_FILES`]).
    pub touched_files: Vec<String>,
    /// Count of non-empty LF-delimited frames parsed.
    pub raw_line_count: usize,
}

/// Value-free errors returned by session importers and handoff draft validation.
#[derive(Debug, Error)]
pub enum ImportError {
    /// Raw bytes failed strict LF-only UTF-8 framing or exceeded line bounds.
    #[error("session framing failed: {0}")]
    Framing(#[from] FramingError),
    /// A JSONL frame could not be parsed as valid JSON (raw line contents are never echoed).
    #[error("malformed JSON at line {line}")]
    MalformedJson {
        /// 1-based non-empty frame number.
        line: usize,
    },
    /// Input contained no importable user, assistant, or system messages.
    #[error("foreign session contained no importable messages")]
    EmptySession,
    /// An [`EditableHandoffDraft`] failed boundary validation.
    #[error("invalid handoff draft: {0}")]
    InvalidHandoffDraft(&'static str),
}

/// Input to [`build_handoff_synthesis_prompt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffRequest {
    /// Operator's new goal text (NEVER truncated regardless of token budget).
    pub goal: String,
    /// Ordered conversation messages from the source thread.
    pub messages: Vec<ImportedMessage>,
    /// Relevant workspace file paths from the source thread.
    pub relevant_files: Vec<String>,
    /// Target harness backend for the follow-up thread.
    pub target_harness: HarnessKind,
    /// Optional target model identifier.
    pub target_model: Option<String>,
    /// Optional source session ID recorded for provenance.
    pub source_session_id: Option<String>,
    /// Optional token budget override; defaults to [`DEFAULT_HANDOFF_TOKEN_BUDGET`] (`16_000`).
    pub max_tokens: Option<usize>,
}

/// Pure output returned by [`build_handoff_synthesis_prompt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffPrompt {
    /// Fixed system instruction directing the fast synthesizer model.
    pub system_instruction: String,
    /// Assembled user prompt containing verbatim `req.goal` and budgeted history.
    pub user_prompt: String,
    /// Effective token budget applied.
    pub token_budget: usize,
    /// Estimated total tokens (`ceil(bytes / 4)`) across system and user prompt.
    pub estimated_tokens: usize,
    /// Number of source messages included in full or tail-trimmed form.
    pub included_messages: usize,
    /// Number of older source messages dropped to fit the token budget.
    pub omitted_messages: usize,
    /// Relevant file paths included in the prompt.
    pub included_files: Vec<String>,
    /// `true` if any message or file entry was omitted or trimmed to fit `token_budget`.
    pub context_truncated: bool,
    /// `true` if the non-truncatable operator goal + fixed framing alone exceeded `token_budget`.
    pub goal_exceeds_budget: bool,
}

/// Operator-editable handoff draft validated before dispatching into a target harness/trust mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditableHandoffDraft {
    /// Focused handoff prompt text edited or approved by the operator.
    pub prompt: String,
    /// Workspace-relative file paths carried into the target thread.
    pub relevant_files: Vec<String>,
    /// Target harness backend.
    pub target_harness: HarnessKind,
    /// Optional target model identifier.
    pub target_model: Option<String>,
    /// Trust boundary enforced for the new thread.
    pub target_trust_mode: TrustMode,
    /// Optional source session identifier for provenance.
    pub source_session_id: Option<String>,
}

impl EditableHandoffDraft {
    /// Validates prompt bounds, metadata strings, and workspace-relative file paths.
    pub fn validate(&self) -> Result<(), ImportError> {
        if self.prompt.trim().is_empty() {
            return Err(ImportError::InvalidHandoffDraft(
                "handoff prompt must not be empty",
            ));
        }
        if self.prompt.len() > MAX_HANDOFF_DRAFT_BYTES {
            return Err(ImportError::InvalidHandoffDraft(
                "handoff prompt exceeds maximum byte limit",
            ));
        }
        if self.relevant_files.len() > MAX_IMPORTED_FILES {
            return Err(ImportError::InvalidHandoffDraft(
                "relevant_files exceeds maximum count",
            ));
        }
        for file in &self.relevant_files {
            validate_relative_draft_path(file)?;
        }
        validate_optional_metadata(self.target_model.as_deref(), "target_model")?;
        validate_optional_metadata(self.source_session_id.as_deref(), "source_session_id")?;
        Ok(())
    }
}

/// Attempts to sniff the [`ForeignSessionFormat`] by scanning a bounded prefix of non-empty
/// LF-delimited JSONL frames without mutating or executing anything.
pub fn detect_foreign_session_format(bytes: &[u8]) -> Option<ForeignSessionFormat> {
    const MAX_DETECT_LINES: usize = 64;
    let lines = split_lf_lines(bytes).ok()?;
    for line in lines.iter().take(MAX_DETECT_LINES) {
        let Ok(val) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        let detected = match val.get("type").and_then(Value::as_str) {
            Some("session_meta" | "turn_context" | "response_item" | "event_msg") => {
                Some(ForeignSessionFormat::Codex)
            }
            Some("session" | "model_change" | "session_info") => Some(ForeignSessionFormat::Pi),
            Some(
                "summary"
                | "user"
                | "assistant"
                | "system"
                | "last-prompt"
                | "session-owner"
                | "file-history-snapshot"
                | "queue-operation"
                | "progress",
            ) => Some(ForeignSessionFormat::Claude),
            Some("message") => {
                if val.get("message").is_some() {
                    Some(ForeignSessionFormat::Pi)
                } else {
                    Some(ForeignSessionFormat::Codex)
                }
            }
            _ => None,
        };
        if detected.is_some() {
            return detected;
        }
    }
    None
}

/// Imports a Claude Code JSONL rollout into a normalized [`ImportedThread`].
pub fn import_claude_session(bytes: &[u8]) -> Result<ImportedThread, ImportError> {
    import_foreign_session(ForeignSessionFormat::Claude, bytes)
}

/// Imports a Codex JSONL rollout into a normalized [`ImportedThread`].
pub fn import_codex_session(bytes: &[u8]) -> Result<ImportedThread, ImportError> {
    import_foreign_session(ForeignSessionFormat::Codex, bytes)
}

/// Imports a Pi JSONL session into a normalized [`ImportedThread`].
pub fn import_pi_session(bytes: &[u8]) -> Result<ImportedThread, ImportError> {
    import_foreign_session(ForeignSessionFormat::Pi, bytes)
}

/// Imports a foreign JSONL session rollout using strict LF-only (`0x0A`) framing.
pub fn import_foreign_session(
    format: ForeignSessionFormat,
    bytes: &[u8],
) -> Result<ImportedThread, ImportError> {
    let lines = split_lf_lines(bytes)?;
    let mut parsed_frames = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        if line.len() > DEFAULT_MAX_LINE_BYTES {
            return Err(ImportError::Framing(FramingError::LineTooLong {
                max_bytes: DEFAULT_MAX_LINE_BYTES,
            }));
        }
        let val: Value = serde_json::from_str(line.trim())
            .map_err(|_| ImportError::MalformedJson { line: idx + 1 })?;
        parsed_frames.push(val);
    }

    let mut acc = SessionAccumulator::default();
    match format {
        ForeignSessionFormat::Claude => parse_claude_frames(&parsed_frames, &mut acc),
        ForeignSessionFormat::Codex => parse_codex_frames(&parsed_frames, &mut acc),
        ForeignSessionFormat::Pi => parse_pi_frames(&parsed_frames, &mut acc),
    }

    if acc.messages.is_empty() {
        return Err(ImportError::EmptySession);
    }

    let touched_files: Vec<String> = acc
        .touched_files
        .into_iter()
        .take(MAX_IMPORTED_FILES)
        .collect();
    let title = acc
        .title
        .filter(|s| !s.trim().is_empty())
        .or_else(|| derive_title_from_messages(&acc.messages))
        .unwrap_or_else(|| format!("Imported {} session", format.as_str()));
    let dedup_id = compute_content_dedup_id(format, &acc.messages, &touched_files);

    Ok(ImportedThread {
        dedup_id,
        source_format: format,
        source_session_id: acc.source_session_id,
        title,
        cwd: acc.cwd,
        model: acc.model,
        messages: acc.messages,
        touched_files,
        raw_line_count: parsed_frames.len(),
    })
}

/// Builds a pure, token-budgeted handoff synthesis prompt (defaulting to `16k` tokens) without
/// ever truncating `req.goal`.
pub fn build_handoff_synthesis_prompt(req: &HandoffRequest) -> HandoffPrompt {
    let token_budget = match req.max_tokens {
        Some(limit) if limit > 0 => limit,
        _ => DEFAULT_HANDOFF_TOKEN_BUDGET,
    };
    let budget_bytes = token_budget.saturating_mul(BYTES_PER_TOKEN);

    let system_instruction = "Synthesize a concise, actionable handoff brief for the next \
coding agent session. Preserve verified facts, decisions, modified files, remaining risks, and \
exact test outcomes. Do not drop or rewrite the operator's new goal."
        .to_owned();

    let target_label = format!("{:?}", req.target_harness).to_ascii_lowercase();
    let mut header = format!("Target harness: {target_label}\n");
    if let Some(ref model) = req.target_model
        && !model.trim().is_empty()
    {
        let _ = writeln!(header, "Target model: {}", model.trim());
    }
    if let Some(ref sid) = req.source_session_id
        && !sid.trim().is_empty()
    {
        let _ = writeln!(header, "Source session: {}", sid.trim());
    }

    let goal_section = format!("\n## New Operator Goal (verbatim)\n{}\n", req.goal);
    let fixed_bytes = system_instruction.len() + header.len() + goal_section.len();
    let goal_exceeds_budget = fixed_bytes > budget_bytes;
    let remaining_bytes = budget_bytes.saturating_sub(fixed_bytes);

    let mut context_truncated = false;
    let (included_files, files_section) =
        pack_handoff_files(&req.relevant_files, remaining_bytes, &mut context_truncated);
    let msg_budget = remaining_bytes.saturating_sub(files_section.len());

    let (msg_section, included_messages, omitted_messages, msgs_truncated) =
        pack_handoff_messages(&req.messages, msg_budget);
    context_truncated |= msgs_truncated;

    let mut user_prompt = header;
    user_prompt.push_str(&goal_section);
    if !files_section.is_empty() {
        user_prompt.push_str(&files_section);
    }
    if !msg_section.is_empty() {
        user_prompt.push_str(&msg_section);
    }

    let estimated_tokens = (system_instruction.len() + user_prompt.len()).div_ceil(BYTES_PER_TOKEN);

    HandoffPrompt {
        system_instruction,
        user_prompt,
        token_budget,
        estimated_tokens,
        included_messages,
        omitted_messages,
        included_files,
        context_truncated,
        goal_exceeds_budget,
    }
}

#[derive(Default)]
struct SessionAccumulator {
    source_session_id: Option<String>,
    title: Option<String>,
    cwd: Option<String>,
    model: Option<String>,
    messages: Vec<ImportedMessage>,
    touched_files: BTreeSet<String>,
}

fn parse_claude_frames(frames: &[Value], acc: &mut SessionAccumulator) {
    for val in frames {
        if acc.source_session_id.is_none() {
            acc.source_session_id = non_empty_str(val.get("sessionId"))
                .or_else(|| non_empty_str(val.get("session_id")));
        }
        if acc.cwd.is_none() {
            acc.cwd = non_empty_str(val.get("cwd"));
        }
        if val.get("isMeta").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let timestamp = non_empty_str(val.get("timestamp"));
        match val.get("type").and_then(Value::as_str) {
            Some("summary") => {
                if acc.title.is_none() {
                    acc.title = non_empty_str(val.get("summary"));
                }
            }
            Some("user") => {
                let raw_content = val
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .or_else(|| val.get("content"));
                let (text, tools) = extract_content_blocks(raw_content, &mut acc.touched_files);
                if !text.is_empty() {
                    acc.messages.push(ImportedMessage {
                        role: MessageRole::User,
                        content: text,
                        timestamp,
                        tool_calls: tools,
                    });
                }
            }
            Some("assistant") => {
                if acc.model.is_none() {
                    acc.model = val
                        .pointer("/message/model")
                        .and_then(|v| non_empty_str(Some(v)));
                }
                let raw_content = val
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .or_else(|| val.get("content"));
                let (text, tools) = extract_content_blocks(raw_content, &mut acc.touched_files);
                if !text.is_empty() || !tools.is_empty() {
                    acc.messages.push(ImportedMessage {
                        role: MessageRole::Assistant,
                        content: text,
                        timestamp,
                        tool_calls: tools,
                    });
                }
            }
            Some("system") => {
                if let Some(text) = non_empty_str(val.get("content")) {
                    acc.messages.push(ImportedMessage {
                        role: MessageRole::System,
                        content: text,
                        timestamp,
                        tool_calls: Vec::new(),
                    });
                }
            }
            _ => {}
        }
    }
}

fn parse_codex_frames(frames: &[Value], acc: &mut SessionAccumulator) {
    let mut fallback_events = Vec::new();
    let mut legacy_messages = Vec::new();

    for val in frames {
        let timestamp = non_empty_str(val.get("timestamp"));
        let payload = val.get("payload").unwrap_or(&Value::Null);
        match val.get("type").and_then(Value::as_str) {
            Some("session_meta") => {
                capture_opt(&mut acc.source_session_id, non_empty_str(payload.get("id")));
                capture_opt(&mut acc.cwd, non_empty_str(payload.get("cwd")));
                capture_opt(&mut acc.model, non_empty_str(payload.get("model")));
            }
            Some("turn_context") => {
                capture_opt(&mut acc.cwd, non_empty_str(payload.get("cwd")));
                capture_opt(&mut acc.model, non_empty_str(payload.get("model")));
            }
            Some("response_item") => {
                parse_codex_response_item(payload, timestamp, acc);
            }
            Some("event_msg") => {
                if let Some(msg) = parse_codex_event_msg(payload, timestamp) {
                    fallback_events.push(msg);
                }
            }
            Some("message") | None => {
                if let Some(msg) =
                    parse_generic_role_message(val, timestamp, &mut acc.touched_files)
                {
                    legacy_messages.push(msg);
                }
            }
            _ => {}
        }
    }

    if acc.messages.is_empty() {
        if fallback_events.is_empty() {
            acc.messages = legacy_messages;
        } else {
            acc.messages = fallback_events;
        }
    }
}

fn parse_codex_response_item(
    payload: &Value,
    timestamp: Option<String>,
    acc: &mut SessionAccumulator,
) {
    match payload.get("type").and_then(Value::as_str) {
        Some("message") => {
            let role = match payload.get("role").and_then(Value::as_str) {
                Some("user") => MessageRole::User,
                Some("assistant") => MessageRole::Assistant,
                Some("system" | "developer") => MessageRole::System,
                _ => return,
            };
            let (text, tools) =
                extract_content_blocks(payload.get("content"), &mut acc.touched_files);
            if !text.is_empty() || !tools.is_empty() {
                acc.messages.push(ImportedMessage {
                    role,
                    content: text,
                    timestamp,
                    tool_calls: tools,
                });
            }
        }
        Some("function_call" | "custom_tool_call") => {
            if let Some(name) = non_empty_str(payload.get("name")) {
                extract_paths_from_codex_args(payload.get("arguments"), &mut acc.touched_files);
                if let Some(last) = acc
                    .messages
                    .last_mut()
                    .filter(|m| m.role == MessageRole::Assistant)
                {
                    last.tool_calls.push(name);
                } else {
                    acc.messages.push(ImportedMessage {
                        role: MessageRole::Assistant,
                        content: String::new(),
                        timestamp,
                        tool_calls: vec![name],
                    });
                }
            }
        }
        _ => {}
    }
}

fn parse_codex_event_msg(payload: &Value, timestamp: Option<String>) -> Option<ImportedMessage> {
    let role = match payload.get("type").and_then(Value::as_str) {
        Some("user_message") => MessageRole::User,
        Some("agent_message") => MessageRole::Assistant,
        _ => return None,
    };
    let text = non_empty_str(payload.get("message"))?;
    Some(ImportedMessage {
        role,
        content: text,
        timestamp,
        tool_calls: Vec::new(),
    })
}

fn parse_pi_frames(frames: &[Value], acc: &mut SessionAccumulator) {
    for val in frames {
        let timestamp = non_empty_str(val.get("timestamp"));
        match val.get("type").and_then(Value::as_str) {
            Some("session") => {
                capture_opt(&mut acc.source_session_id, non_empty_str(val.get("id")));
                capture_opt(&mut acc.cwd, non_empty_str(val.get("cwd")));
            }
            Some("model_change") => {
                capture_opt(
                    &mut acc.model,
                    non_empty_str(val.get("modelId")).or_else(|| non_empty_str(val.get("model"))),
                );
            }
            Some("session_info") => {
                capture_opt(&mut acc.title, non_empty_str(val.get("name")));
            }
            Some("message") => {
                let Some(msg) = val.get("message") else {
                    continue;
                };
                if acc.model.is_none() {
                    acc.model = non_empty_str(msg.get("model"));
                }
                if let Some(parsed) =
                    parse_generic_role_message(msg, timestamp, &mut acc.touched_files)
                {
                    acc.messages.push(parsed);
                }
            }
            _ => {}
        }
    }
}

fn parse_generic_role_message(
    msg: &Value,
    timestamp: Option<String>,
    touched_files: &mut BTreeSet<String>,
) -> Option<ImportedMessage> {
    let role = match msg.get("role").and_then(Value::as_str) {
        Some("user") => MessageRole::User,
        Some("assistant") => MessageRole::Assistant,
        Some("system" | "developer") => MessageRole::System,
        _ => return None,
    };
    let (text, tools) = extract_content_blocks(msg.get("content"), touched_files);
    if text.is_empty() && tools.is_empty() {
        return None;
    }
    Some(ImportedMessage {
        role,
        content: text,
        timestamp,
        tool_calls: tools,
    })
}

fn extract_content_blocks(
    raw: Option<&Value>,
    touched_files: &mut BTreeSet<String>,
) -> (String, Vec<String>) {
    let mut text_parts = Vec::new();
    let mut tools = Vec::new();
    match raw {
        Some(Value::String(s)) => {
            if !s.is_empty() {
                text_parts.push(s.clone());
            }
        }
        Some(Value::Array(blocks)) => {
            for block in blocks {
                match block.get("type").and_then(Value::as_str) {
                    Some("text" | "input_text" | "output_text") => {
                        if let Some(t) = block.get("text").and_then(Value::as_str)
                            && !t.is_empty()
                        {
                            text_parts.push(t.to_owned());
                        }
                    }
                    Some("tool_use" | "toolCall") => {
                        if let Some(name) = non_empty_str(block.get("name")) {
                            tools.push(name);
                        }
                        let args = block.get("input").or_else(|| block.get("arguments"));
                        extract_paths_from_obj(args, touched_files);
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    (text_parts.join("\n"), tools)
}

fn extract_paths_from_codex_args(args: Option<&Value>, touched_files: &mut BTreeSet<String>) {
    match args {
        Some(Value::Object(_)) => extract_paths_from_obj(args, touched_files),
        Some(Value::String(raw)) => {
            if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
                extract_paths_from_obj(Some(&parsed), touched_files);
            }
        }
        _ => {}
    }
}

fn extract_paths_from_obj(args: Option<&Value>, touched_files: &mut BTreeSet<String>) {
    let Some(obj) = args.and_then(Value::as_object) else {
        return;
    };
    for key in ["file_path", "path"] {
        if let Some(val) = non_empty_str(obj.get(key)) {
            touched_files.insert(val);
        }
    }
}

fn pack_handoff_files(
    files: &[String],
    remaining_bytes: usize,
    truncated: &mut bool,
) -> (Vec<String>, String) {
    if files.is_empty() || remaining_bytes < 32 {
        if !files.is_empty() {
            *truncated = true;
        }
        return (Vec::new(), String::new());
    }
    let cap_bytes = (remaining_bytes / 4).max(128).min(remaining_bytes);
    let mut section = String::from("\n## Relevant Files\n");
    let mut included = Vec::new();
    let mut seen = BTreeSet::new();

    for file in files {
        let trimmed = file.trim();
        if trimmed.is_empty() || !seen.insert(trimmed) {
            continue;
        }
        let line = format!("- {trimmed}\n");
        if section.len() + line.len() > cap_bytes {
            *truncated = true;
            break;
        }
        section.push_str(&line);
        included.push(trimmed.to_owned());
    }

    if included.is_empty() {
        (Vec::new(), String::new())
    } else {
        (included, section)
    }
}

fn pack_handoff_messages(
    messages: &[ImportedMessage],
    msg_budget: usize,
) -> (String, usize, usize, bool) {
    if messages.is_empty() {
        return (String::new(), 0, 0, false);
    }
    let header = "\n## Recent Source Transcript\n";
    if msg_budget <= header.len() + 16 {
        return (String::new(), 0, messages.len(), true);
    }

    let usable = msg_budget - header.len();
    let mut used = 0usize;
    let mut chosen_rev = Vec::new();
    let mut truncated = false;

    for msg in messages.iter().rev() {
        let role = match msg.role {
            MessageRole::User => "User",
            MessageRole::Assistant => "Assistant",
            MessageRole::System => "System",
        };
        let entry = format!("[{role}]\n{}\n\n", msg.content);
        if used + entry.len() <= usable {
            used += entry.len();
            chosen_rev.push(entry);
            continue;
        }
        truncated = true;
        if chosen_rev.is_empty() {
            let prefix = format!("[{role}]\n...");
            if usable > prefix.len() + 4 {
                let tail_budget = usable - prefix.len() - 2;
                let tail = utf8_tail_slice(&msg.content, tail_budget);
                chosen_rev.push(format!("{prefix}{tail}\n\n"));
            }
        }
        break;
    }

    let included = chosen_rev.len();
    let omitted = messages.len().saturating_sub(included);
    if omitted > 0 {
        truncated = true;
    }
    if included == 0 {
        return (String::new(), 0, omitted, truncated);
    }

    let mut out = String::from(header);
    for entry in chosen_rev.into_iter().rev() {
        out.push_str(&entry);
    }
    (out, included, omitted, truncated)
}

fn utf8_tail_slice(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len() - max_bytes;
    while !s.is_char_boundary(start) && start < s.len() {
        start += 1;
    }
    &s[start..]
}

fn validate_relative_draft_path(raw: &str) -> Result<(), ImportError> {
    if raw.trim().is_empty() {
        return Err(ImportError::InvalidHandoffDraft(
            "relevant file path must not be empty",
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(ImportError::InvalidHandoffDraft(
            "relevant file path contains control characters",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ImportError::InvalidHandoffDraft(
            "relevant file path must be workspace-relative",
        ));
    }
    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(ImportError::InvalidHandoffDraft(
            "relevant file path must not contain '..' traversal",
        ));
    }
    for component in Path::new(raw).components() {
        if matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(ImportError::InvalidHandoffDraft(
                "relevant file path escapes workspace",
            ));
        }
    }
    Ok(())
}

fn validate_optional_metadata(val: Option<&str>, _label: &str) -> Result<(), ImportError> {
    if let Some(s) = val {
        if s.trim().is_empty() {
            return Err(ImportError::InvalidHandoffDraft(
                "optional metadata field must not be blank",
            ));
        }
        if s.len() > MAX_DRAFT_METADATA_BYTES {
            return Err(ImportError::InvalidHandoffDraft(
                "optional metadata field exceeds maximum length",
            ));
        }
        if s.chars().any(char::is_control) {
            return Err(ImportError::InvalidHandoffDraft(
                "optional metadata field contains control characters",
            ));
        }
    }
    Ok(())
}

fn derive_title_from_messages(messages: &[ImportedMessage]) -> Option<String> {
    let source = messages
        .iter()
        .find(|m| m.role == MessageRole::User && !m.content.trim().is_empty())
        .or_else(|| messages.iter().find(|m| !m.content.trim().is_empty()))?;
    let first_line = source
        .content
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())?;
    let title: String = first_line.chars().take(MAX_TITLE_CHARS).collect();
    (!title.is_empty()).then_some(title)
}

fn non_empty_str(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn capture_opt(slot: &mut Option<String>, candidate: Option<String>) {
    if slot.is_none() {
        *slot = candidate;
    }
}

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

fn compute_content_dedup_id(
    format: ForeignSessionFormat,
    messages: &[ImportedMessage],
    touched_files: &[String],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oap-import-v1\0");
    hash_len_prefixed(&mut hasher, format.as_str().as_bytes());
    let msg_count = u64::try_from(messages.len()).unwrap_or(u64::MAX);
    hasher.update(msg_count.to_be_bytes());
    for msg in messages {
        let role = match msg.role {
            MessageRole::User => "user",
            MessageRole::Assistant => "assistant",
            MessageRole::System => "system",
        };
        hash_len_prefixed(&mut hasher, role.as_bytes());
        hash_len_prefixed(&mut hasher, msg.content.as_bytes());
        let tool_count = u64::try_from(msg.tool_calls.len()).unwrap_or(u64::MAX);
        hasher.update(tool_count.to_be_bytes());
        for tool in &msg.tool_calls {
            hash_len_prefixed(&mut hasher, tool.as_bytes());
        }
    }
    let file_count = u64::try_from(touched_files.len()).unwrap_or(u64::MAX);
    hasher.update(file_count.to_be_bytes());
    for file in touched_files {
        hash_len_prefixed(&mut hasher, file.as_bytes());
    }
    format!("imp_{}", HEXLOWER.encode(&hasher.finalize()))
}

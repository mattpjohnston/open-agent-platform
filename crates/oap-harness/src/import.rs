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

/// Attempts to sniff the [`ForeignSessionFormat`] from the first non-empty LF-delimited JSONL
/// frame without mutating or executing anything.
pub fn detect_foreign_session_format(bytes: &[u8]) -> Option<ForeignSessionFormat> {
    let lines = split_lf_lines(bytes).ok()?;
    let first = lines.first()?;
    let val: Value = serde_json::from_str(first.trim()).ok()?;
    match val.get("type").and_then(Value::as_str) {
        Some("session_meta" | "turn_context" | "response_item" | "event_msg") => {
            Some(ForeignSessionFormat::Codex)
        }
        Some("session" | "model_change" | "session_info") => Some(ForeignSessionFormat::Pi),
        Some("summary" | "user" | "assistant" | "system") => Some(ForeignSessionFormat::Claude),
        Some("message") => {
            if val.get("message").is_some() {
                Some(ForeignSessionFormat::Pi)
            } else {
                Some(ForeignSessionFormat::Codex)
            }
        }
        _ => None,
    }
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

fn hash_len_prefixed(hasher: &mut Sha256State, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_be_bytes());
    hasher.update(bytes);
}

fn compute_content_dedup_id(
    format: ForeignSessionFormat,
    messages: &[ImportedMessage],
    touched_files: &[String],
) -> String {
    let mut hasher = Sha256State::new();
    hasher.update(b"oap-import-v1\0");
    hash_len_prefixed(&mut hasher, format.as_str().as_bytes());
    let msg_count = u64::try_from(messages.len()).unwrap_or(u64::MAX);
    hasher.update(&msg_count.to_be_bytes());
    for msg in messages {
        let role = match msg.role {
            MessageRole::User => "user",
            MessageRole::Assistant => "assistant",
            MessageRole::System => "system",
        };
        hash_len_prefixed(&mut hasher, role.as_bytes());
        hash_len_prefixed(&mut hasher, msg.content.as_bytes());
        let tool_count = u64::try_from(msg.tool_calls.len()).unwrap_or(u64::MAX);
        hasher.update(&tool_count.to_be_bytes());
        for tool in &msg.tool_calls {
            hash_len_prefixed(&mut hasher, tool.as_bytes());
        }
    }
    let file_count = u64::try_from(touched_files.len()).unwrap_or(u64::MAX);
    hasher.update(&file_count.to_be_bytes());
    for file in touched_files {
        hash_len_prefixed(&mut hasher, file.as_bytes());
    }
    format!("imp_{}", encode_hex_lower(&hasher.finalize()))
}

// Self-contained FIPS 180-4 SHA-256 implementation so `oap-harness` needs zero extra Cargo deps.
const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256State {
    const fn new() -> Self {
        Self {
            h: SHA256_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self
            .total_len
            .wrapping_add(u64::try_from(data.len()).unwrap_or(0));
        while !data.is_empty() {
            let space = 64 - self.buf_len;
            let take = data.len().min(space);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                compress_sha256_block(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            compress_sha256_block(&mut self.h, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress_sha256_block(&mut self.h, &block);

        let mut digest = [0u8; 32];
        let (words, _) = digest.as_chunks_mut::<4>();
        for (word, slot) in self.h.iter().zip(words.iter_mut()) {
            slot.copy_from_slice(&word.to_be_bytes());
        }
        digest
    }
}

fn compress_sha256_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut sched = [0u32; 64];
    let (chunks, _) = block.as_chunks::<4>();
    for (slot, chunk) in sched[..16].iter_mut().zip(chunks.iter()) {
        *slot = u32::from_be_bytes(*chunk);
    }
    for idx in 16..64 {
        let s0 = sched[idx - 15].rotate_right(7)
            ^ sched[idx - 15].rotate_right(18)
            ^ (sched[idx - 15] >> 3);
        let s1 = sched[idx - 2].rotate_right(17)
            ^ sched[idx - 2].rotate_right(19)
            ^ (sched[idx - 2] >> 10);
        sched[idx] = sched[idx - 16]
            .wrapping_add(s0)
            .wrapping_add(sched[idx - 7])
            .wrapping_add(s1);
    }

    let [
        mut reg_a,
        mut reg_b,
        mut reg_c,
        mut reg_d,
        mut reg_e,
        mut reg_f,
        mut reg_g,
        mut reg_h,
    ] = *state;
    for idx in 0..64 {
        let s1 = reg_e.rotate_right(6) ^ reg_e.rotate_right(11) ^ reg_e.rotate_right(25);
        let ch = (reg_e & reg_f) ^ ((!reg_e) & reg_g);
        let temp1 = reg_h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[idx])
            .wrapping_add(sched[idx]);
        let s0 = reg_a.rotate_right(2) ^ reg_a.rotate_right(13) ^ reg_a.rotate_right(22);
        let maj = (reg_a & reg_b) ^ (reg_a & reg_c) ^ (reg_b & reg_c);
        let temp2 = s0.wrapping_add(maj);

        reg_h = reg_g;
        reg_g = reg_f;
        reg_f = reg_e;
        reg_e = reg_d.wrapping_add(temp1);
        reg_d = reg_c;
        reg_c = reg_b;
        reg_b = reg_a;
        reg_a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(reg_a);
    state[1] = state[1].wrapping_add(reg_b);
    state[2] = state[2].wrapping_add(reg_c);
    state[3] = state[3].wrapping_add(reg_d);
    state[4] = state[4].wrapping_add(reg_e);
    state[5] = state[5].wrapping_add(reg_f);
    state[6] = state[6].wrapping_add(reg_g);
    state[7] = state[7].wrapping_add(reg_h);
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_hex(input: &[u8]) -> String {
        let mut s = Sha256State::new();
        s.update(input);
        encode_hex_lower(&s.finalize())
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
}

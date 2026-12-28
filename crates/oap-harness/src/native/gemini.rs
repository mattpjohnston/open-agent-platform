//! Gemini `streamGenerateContent` wire format.

use std::time::SystemTime;

use serde_json::{Value, json};

use super::catalog::ModelConfig;
use super::types::{
    AssistantTurn, Conversation, DecodedTurn, Effort, EventSink, Message, Progress, ProviderError,
    ProviderKind, StopReason, StreamEvent, ToolCall, ToolInput, TruncatedToolCall, TurnDecoder,
    Usage, count, text,
};

/// Marks call IDs made up here because the API sent none; they are never echoed back.
const LOCAL_CALL_PREFIX: &str = "oap-gemini-";

/// Builds a `streamGenerateContent` request.
pub(super) fn build_request(
    model: &str,
    caps: &ModelConfig,
    effort: Effort,
    conversation: &Conversation,
) -> Value {
    let mut contents: Vec<(&'static str, Vec<Value>)> = Vec::new();
    for message in conversation.messages() {
        let (role, parts) = match message {
            Message::User(content) => ("user", vec![json!({ "text": content })]),
            Message::Assistant(turn) if turn.origin == ProviderKind::Gemini => {
                ("model", turn.native.clone())
            }
            Message::Assistant(turn) => ("model", translate_turn(turn)),
            Message::ToolResult {
                call_id,
                tool_name,
                output,
                is_error,
            } => {
                let key = if *is_error { "error" } else { "output" };
                let mut response = json!({ "name": tool_name, "response": { key: output } });
                if !call_id.starts_with(LOCAL_CALL_PREFIX) {
                    response["id"] = json!(call_id);
                }
                ("user", vec![json!({ "functionResponse": response })])
            }
        };
        match contents.last_mut() {
            _ if parts.is_empty() => {}
            Some((last, existing)) if *last == role => existing.extend(parts),
            _ => contents.push((role, parts)),
        }
    }
    let mut body = json!({
        "contents": contents
            .into_iter()
            .map(|(role, parts)| json!({ "role": role, "parts": parts }))
            .collect::<Vec<_>>(),
        "generationConfig": { "maxOutputTokens": caps.max_output },
    });
    if let Some(thinking) = thinking_config(model, caps, effort) {
        body["generationConfig"]["thinkingConfig"] = thinking;
    }
    if !conversation.system.trim().is_empty() {
        body["systemInstruction"] = json!({ "parts": [{ "text": conversation.system }] });
    }
    if !conversation.tools.is_empty() {
        let declarations: Vec<Value> = conversation
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "parametersJsonSchema": tool.input_schema,
                })
            })
            .collect();
        body["tools"] = json!([{ "functionDeclarations": declarations }]);
    }
    body
}

/// Gemini 2.x takes a token budget; later families take a level and reject budgets of zero.
fn thinking_config(model: &str, caps: &ModelConfig, effort: Effort) -> Option<Value> {
    if !caps.adaptive_thinking {
        return None;
    }
    let effective = if effort == Effort::Off {
        Effort::Off
    } else {
        match caps.wire_effort(effort) {
            "none" => Effort::Off,
            "low" => Effort::Low,
            "medium" => Effort::Medium,
            _ => Effort::High,
        }
    };
    let name = model.rsplit('/').next().unwrap_or(model);
    if name.starts_with("gemini-2") {
        let budget = match effective {
            Effort::Off if name.contains("flash") => {
                return Some(json!({ "thinkingBudget": 0 }));
            }
            // Pro cannot turn thinking off; 128 is its minimum.
            Effort::Off => 128,
            Effort::Low => 2_048,
            Effort::Medium => 8_192,
            Effort::High | Effort::Xhigh | Effort::Max => 24_576,
        };
        return Some(json!({ "thinkingBudget": budget, "includeThoughts": true }));
    }
    let level = match effective {
        Effort::Off | Effort::Low => "LOW",
        Effort::Medium => "MEDIUM",
        Effort::High | Effort::Xhigh | Effort::Max => "HIGH",
    };
    Some(json!({ "thinkingLevel": level, "includeThoughts": true }))
}

fn parse_usage(metadata: &Value) -> Usage {
    let prompt = count(metadata, "/promptTokenCount");
    let cache_read = count(metadata, "/cachedContentTokenCount").min(prompt);
    Usage {
        input: prompt - cache_read,
        cache_read,
        cache_write: 0,
        output: count(metadata, "/candidatesTokenCount") + count(metadata, "/thoughtsTokenCount"),
    }
}

fn translate_turn(turn: &AssistantTurn) -> Vec<Value> {
    let mut parts = Vec::new();
    if !turn.text.is_empty() {
        parts.push(json!({ "text": turn.text }));
    }
    for call in &turn.tool_calls {
        parts.push(json!({
            "functionCall": { "id": call.id, "name": call.name, "args": call.input.to_object() },
        }));
    }
    parts
}

/// Decodes `streamGenerateContent` chunks, from SSE frames or a JSON body.
#[derive(Debug, Default)]
pub(super) struct Decoder {
    parts: Vec<Value>,
    finish_reason: Option<String>,
    blocked: bool,
    usage: Usage,
}

impl Decoder {
    fn push_part(&mut self, part: &Value, emit: EventSink<'_>) {
        let content = text(part, "text");
        // Thought summaries are display-only. Replay needs signatures, which ride on other parts.
        if part.get("thought").and_then(Value::as_bool) == Some(true) {
            emit(StreamEvent::ReasoningDelta(content.to_owned()));
            return;
        }
        if !content.is_empty() {
            emit(StreamEvent::TextDelta(content.to_owned()));
        }
        // Only bare text may merge: a signature belongs to the exact part that carried it.
        let bare_text = |part: &Value| {
            part.as_object().is_some_and(|p| p.len() == 1) && part["text"].is_string()
        };
        if bare_text(part)
            && let Some(last) = self.parts.last_mut().filter(|last| bare_text(last))
        {
            let joined = format!("{}{content}", text(last, "text"));
            last["text"] = json!(joined);
            return;
        }
        self.parts.push(part.clone());
    }
}

impl TurnDecoder for Decoder {
    fn on_frame(&mut self, frame: &Value, emit: EventSink<'_>) -> Progress {
        if let Some(chunks) = frame.as_array() {
            for chunk in chunks {
                self.on_frame(chunk, emit);
            }
            return Progress::Complete;
        }
        self.blocked |= frame.pointer("/promptFeedback/blockReason").is_some();
        let parts = frame
            .pointer("/candidates/0/content/parts")
            .and_then(Value::as_array);
        for part in parts.into_iter().flatten() {
            self.push_part(part, emit);
        }
        let reason = frame
            .pointer("/candidates/0/finishReason")
            .and_then(Value::as_str);
        if let Some(reason) = reason {
            self.finish_reason = Some(reason.to_owned());
        }
        if let Some(metadata) = frame.get("usageMetadata").filter(|v| v.is_object()) {
            self.usage = parse_usage(metadata);
            if self.finish_reason.is_some() {
                return Progress::Complete;
            }
        }
        Progress::Continue
    }

    fn observe_error_usage(&mut self, frame: &Value) {
        if let Some(metadata) = frame.get("usageMetadata").filter(|v| v.is_object()) {
            self.usage = parse_usage(metadata);
        }
    }

    fn usage(&self) -> Usage {
        self.usage
    }

    fn finish(self: Box<Self>) -> Result<DecodedTurn, ProviderError> {
        let mut stop = match self.finish_reason.as_deref() {
            None if self.blocked => StopReason::Refusal,
            None => {
                return Err(ProviderError::Interrupted(
                    "stream ended without a finishReason",
                ));
            }
            Some("STOP") => StopReason::EndTurn,
            Some("MAX_TOKENS") => StopReason::MaxTokens,
            Some("SAFETY" | "RECITATION" | "BLOCKLIST" | "PROHIBITED_CONTENT" | "SPII") => {
                StopReason::Refusal
            }
            Some(other) => StopReason::Other(other.to_owned()),
        };
        // Unique across the session, since another provider may later see these IDs.
        let turn_stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |now| now.as_nanos());
        let mut native = Vec::with_capacity(self.parts.len());
        let mut reply = String::new();
        let mut tool_calls = Vec::new();
        let mut truncated_calls = Vec::new();
        for part in self.parts {
            if let Some(call) = part.get("functionCall") {
                let name = text(call, "name").to_owned();
                let args = call.get("args").cloned().unwrap_or_else(|| json!({}));
                if stop != StopReason::EndTurn {
                    truncated_calls.push(TruncatedToolCall {
                        name,
                        partial_input: args.to_string(),
                    });
                    continue;
                }
                let id = match text(call, "id") {
                    "" => format!("{LOCAL_CALL_PREFIX}{turn_stamp:x}-{}", tool_calls.len()),
                    id => id.to_owned(),
                };
                let input = if args.is_object() {
                    ToolInput::Valid(args)
                } else {
                    ToolInput::Malformed(args.to_string())
                };
                tool_calls.push(ToolCall { id, name, input });
            }
            reply.push_str(text(&part, "text"));
            native.push(part);
        }
        if !tool_calls.is_empty() {
            stop = StopReason::ToolUse;
        }
        Ok(DecodedTurn {
            turn: AssistantTurn::new(ProviderKind::Gemini, native, reply, tool_calls),
            truncated_calls,
            stop,
            usage: self.usage,
        })
    }
}

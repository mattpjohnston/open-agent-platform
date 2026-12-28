//! Anthropic Messages wire format.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::catalog::ModelConfig;
use super::types::{
    AssistantTurn, Conversation, DecodedTurn, Effort, EventSink, Message, Progress, ProviderError,
    ProviderKind, StopReason, StreamEvent, ToolCall, ToolInput, TruncatedToolCall, TurnDecoder,
    Usage, count, text,
};

/// API version sent with every request.
pub(super) const API_VERSION: &str = "2026-10-21";
/// Breakpoints the API accepts per request, one of which is the automatic one.
const MAX_BREAKPOINTS: usize = 4;

/// Builds a streaming `/v1/messages` request.
///
/// Cache breakpoints sit on the ends of the last three requests, plus the top-level automatic one on
/// the current end. While fewer than three requests exist, a spare one marks the system prompt so
/// sibling sessions can share it.
pub(super) fn build_request(
    model: &str,
    caps: &ModelConfig,
    effort: Effort,
    conversation: &Conversation,
) -> Value {
    let mut wire = WireMessages::default();
    let last_blocks: Vec<Option<(usize, usize)>> = conversation
        .messages()
        .iter()
        .map(|message| wire.push(message))
        .collect();
    let marks: Vec<(usize, usize)> = conversation
        .request_ends()
        .iter()
        .filter_map(|end| *last_blocks.get(end.checked_sub(1)?)?)
        .collect();
    for (message, block) in &marks {
        wire.0[*message].1[*block]["cache_control"] = ephemeral(caps.cache_ttl_s);
    }

    let mut body = json!({
        "model": model,
        "max_tokens": caps.max_output,
        "stream": true,
        "cache_control": ephemeral(caps.cache_ttl_s),
        "messages": wire
            .0
            .into_iter()
            .map(|(role, content)| json!({ "role": role, "content": content }))
            .collect::<Vec<_>>(),
    });
    if !conversation.system.trim().is_empty() {
        let mut system = json!({ "type": "text", "text": conversation.system });
        if marks.len() + 1 < MAX_BREAKPOINTS {
            system["cache_control"] = ephemeral(caps.cache_ttl_s);
        }
        body["system"] = json!([system]);
    }
    if !conversation.tools.is_empty() {
        body["tools"] = conversation
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": tool.input_schema,
                    "eager_input_streaming": true,
                })
            })
            .collect();
    }
    set_thinking(&mut body, caps, effort);
    body
}

fn ephemeral(cache_ttl_s: u64) -> Value {
    if cache_ttl_s == 3600 {
        json!({ "type": "ephemeral", "ttl": "1h" })
    } else {
        json!({ "type": "ephemeral" })
    }
}

fn set_thinking(body: &mut Value, caps: &ModelConfig, effort: Effort) {
    if caps.adaptive_thinking {
        if effort == Effort::Off && !caps.thinking_always_on {
            body["thinking"] = json!({ "type": "disabled" });
        } else {
            body["thinking"] = json!({ "type": "adaptive" });
            body["output_config"] = json!({ "effort": caps.wire_effort(effort) });
        }
        return;
    }
    let budget: u64 = match effort {
        Effort::Off => return,
        Effort::Low => 4_096,
        Effort::Medium => 10_240,
        Effort::High | Effort::Xhigh | Effort::Max => 31_999,
    };
    // The budget is spent out of max_tokens and must leave room for the reply.
    let budget = budget.min(caps.max_output / 2);
    body["thinking"] = json!({ "type": "enabled", "budget_tokens": budget });
}

/// Role-coalesced messages, tracking where each transcript entry's last block landed.
#[derive(Default)]
struct WireMessages(Vec<(&'static str, Vec<Value>)>);

impl WireMessages {
    fn push(&mut self, message: &Message) -> Option<(usize, usize)> {
        let (role, blocks) = match message {
            // The API rejects blank text blocks.
            Message::User(content) if content.trim().is_empty() => ("user", Vec::new()),
            Message::User(content) => ("user", vec![json!({ "type": "text", "text": content })]),
            Message::Assistant(turn) if turn.origin == ProviderKind::AnthropicMessages => {
                ("assistant", sendable(&turn.native))
            }
            Message::Assistant(turn) => ("assistant", translate_turn(turn)),
            Message::ToolResult {
                call_id,
                output,
                is_error,
                ..
            } => {
                let mut block = json!({
                    "type": "tool_result",
                    "tool_use_id": call_id,
                    "content": output,
                });
                if *is_error {
                    block["is_error"] = json!(true);
                }
                ("user", vec![block])
            }
        };
        if blocks.is_empty() {
            return None;
        }
        match self.0.last_mut() {
            Some((last, content)) if *last == role => content.extend(blocks),
            _ => self.0.push((role, blocks)),
        }
        let message = self.0.len().checked_sub(1)?;
        Some((message, self.0[message].1.len().checked_sub(1)?))
    }
}

/// Content blocks the API accepts back: signed thinking, redacted thinking with data, and text that
/// is not empty.
fn sendable(blocks: &[Value]) -> Vec<Value> {
    blocks
        .iter()
        .filter(|block| match text(block, "type") {
            "thinking" => !text(block, "signature").is_empty(),
            "redacted_thinking" => !text(block, "data").is_empty(),
            "text" => !text(block, "text").trim().is_empty(),
            _ => true,
        })
        .cloned()
        .collect()
}

fn translate_turn(turn: &AssistantTurn) -> Vec<Value> {
    let mut blocks = Vec::new();
    if !turn.text.trim().is_empty() {
        blocks.push(json!({ "type": "text", "text": turn.text }));
    }
    for call in &turn.tool_calls {
        blocks.push(json!({
            "type": "tool_use",
            "id": call.id,
            "name": call.name,
            "input": call.input.to_object(),
        }));
    }
    blocks
}

#[derive(Debug)]
struct Block {
    value: Value,
    input_json: String,
}

/// Decodes a `/v1/messages` event stream.
#[derive(Debug, Default)]
pub(super) struct Decoder {
    blocks: BTreeMap<u64, Block>,
    stop_reason: Option<String>,
    usage: Usage,
}

impl Decoder {
    fn on_delta(&mut self, index: u64, delta: &Value, emit: EventSink<'_>) {
        let Some(block) = self.blocks.get_mut(&index) else {
            return;
        };
        match text(delta, "type") {
            "text_delta" => {
                append(&mut block.value, "text", text(delta, "text"));
                emit(StreamEvent::TextDelta(text(delta, "text").to_owned()));
            }
            "thinking_delta" => {
                append(&mut block.value, "thinking", text(delta, "thinking"));
                emit(StreamEvent::ReasoningDelta(
                    text(delta, "thinking").to_owned(),
                ));
            }
            "signature_delta" => {
                append(&mut block.value, "signature", text(delta, "signature"));
            }
            "input_json_delta" => block.input_json.push_str(text(delta, "partial_json")),
            _ => {}
        }
    }
}

fn append(value: &mut Value, key: &str, delta: &str) {
    match value.get_mut(key) {
        Some(Value::String(existing)) => existing.push_str(delta),
        _ => value[key] = json!(delta),
    }
}

impl TurnDecoder for Decoder {
    fn on_frame(&mut self, frame: &Value, emit: EventSink<'_>) -> Progress {
        let index = count(frame, "/index");
        match text(frame, "type") {
            "message_start" => {
                self.usage = usage(frame.pointer("/message/usage").unwrap_or(&Value::Null));
            }
            "content_block_start" => {
                if let Some(value) = frame.get("content_block").filter(|value| value.is_object()) {
                    let block = Block {
                        value: value.clone(),
                        input_json: String::new(),
                    };
                    self.blocks.insert(index, block);
                }
            }
            "content_block_delta" => {
                if let Some(delta) = frame.get("delta") {
                    self.on_delta(index, delta, emit);
                }
            }
            "message_delta" => {
                if let Some(reason) = frame.pointer("/delta/stop_reason").and_then(Value::as_str) {
                    self.stop_reason = Some(reason.to_owned());
                }
                // Counts here are cumulative.
                self.usage.output = self.usage.output.max(count(frame, "/usage/output_tokens"));
            }
            "message_stop" => return Progress::Complete,
            _ => {}
        }
        Progress::Continue
    }

    fn usage(&self) -> Usage {
        self.usage
    }

    fn finish(self: Box<Self>) -> Result<DecodedTurn, ProviderError> {
        let stop = match self.stop_reason.as_deref() {
            None => {
                return Err(ProviderError::Interrupted(
                    "stream ended without a stop_reason",
                ));
            }
            Some("end_turn" | "stop_sequence") => StopReason::EndTurn,
            Some("tool_use") => StopReason::ToolUse,
            Some("max_tokens") => StopReason::MaxTokens,
            Some("refusal") => StopReason::Refusal,
            Some(other) => StopReason::Other(other.to_owned()),
        };
        let mut native = Vec::with_capacity(self.blocks.len());
        let mut reply = String::new();
        let mut tool_calls = Vec::new();
        let mut truncated_calls = Vec::new();
        for mut block in self.blocks.into_values() {
            match text(&block.value, "type") {
                // Tool input is only final under stop_reason tool_use. Under any other reason even
                // input that happens to parse may be cut short.
                "tool_use" if stop != StopReason::ToolUse => {
                    truncated_calls.push(TruncatedToolCall {
                        name: text(&block.value, "name").to_owned(),
                        partial_input: block.input_json,
                    });
                    continue;
                }
                "tool_use" => {
                    let input = if block.input_json.is_empty() {
                        ToolInput::Valid(json!({}))
                    } else {
                        ToolInput::parse(&block.input_json)
                    };
                    block.value["input"] = input.to_object();
                    tool_calls.push(ToolCall {
                        id: text(&block.value, "id").to_owned(),
                        name: text(&block.value, "name").to_owned(),
                        input,
                    });
                }
                "text" => reply.push_str(text(&block.value, "text")),
                _ => {}
            }
            native.push(block.value);
        }
        Ok(DecodedTurn {
            turn: AssistantTurn::new(ProviderKind::AnthropicMessages, native, reply, tool_calls),
            truncated_calls,
            stop,
            usage: self.usage,
        })
    }
}

pub(super) fn usage(value: &Value) -> Usage {
    Usage {
        input: count(value, "/input_tokens"),
        cache_read: count(value, "/cache_read_input_tokens"),
        cache_write: count(value, "/cache_creation_input_tokens"),
        output: count(value, "/output_tokens"),
    }
}

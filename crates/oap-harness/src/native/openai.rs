//! `OpenAI` Responses wire format.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::catalog::ModelConfig;
use super::types::{
    AssistantTurn, Conversation, DecodedTurn, Effort, EventSink, Message, Progress, ProviderError,
    ProviderKind, StopReason, StreamEvent, ToolCall, ToolInput, TruncatedToolCall, TurnDecoder,
    Usage, count, text,
};

/// Builds a stateless `/v1/responses` request.
pub(super) fn build_request(
    model: &str,
    caps: &ModelConfig,
    effort: Effort,
    conversation: &Conversation,
) -> Value {
    let mut input = Vec::new();
    for message in conversation.messages() {
        match message {
            Message::User(content) => input.push(json!({
                "type": "message",
                "role": "user",
                "content": [{ "type": "input_text", "text": content }],
            })),
            Message::Assistant(turn) if turn.origin == ProviderKind::OpenAiResponses => {
                input.extend(sendable(&turn.native));
            }
            Message::Assistant(turn) => input.extend(translate_turn(turn)),
            Message::ToolResult {
                call_id, output, ..
            } => input.push(json!({
                "type": "function_call_output",
                "call_id": call_id,
                "output": output,
            })),
        }
    }
    let mut body = json!({
        "model": model,
        "instructions": conversation.system,
        "input": input,
        "stream": true,
        "store": false,
        "include": ["reasoning.encrypted_content"],
        "parallel_tool_calls": true,
        "prompt_cache_key": conversation.session_id,
        "max_output_tokens": caps.max_output,
    });
    if caps.adaptive_thinking {
        body["reasoning"] = json!({ "effort": caps.wire_effort(effort) });
    }
    if !conversation.tools.is_empty() {
        body["tools"] = conversation
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "type": "function",
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.input_schema,
                    // The API otherwise tightens schemas, making optional parameters required.
                    "strict": false,
                })
            })
            .collect();
    }
    body
}

/// Output items that can be replayed with `store: false`.
///
/// Item IDs name server-side state that was never stored, so they are stripped. A reasoning item is
/// dropped when it has no encrypted content, was cut off, or lost the item it reasoned about.
pub fn sendable(items: &[Value]) -> Vec<Value> {
    let is_reasoning = |item: &Value| text(item, "type") == "reasoning";
    let mut kept = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let Some(fields) = item.as_object() else {
            continue;
        };
        if text(item, "status") == "incomplete" {
            continue;
        }
        let followed = items[index + 1..]
            .iter()
            .any(|next| !is_reasoning(next) && text(next, "status") != "incomplete");
        if is_reasoning(item) && (text(item, "encrypted_content").is_empty() || !followed) {
            continue;
        }
        let mut fields: Map<String, Value> = fields
            .iter()
            .filter(|(key, value)| !matches!(key.as_str(), "id" | "status") && !value.is_null())
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        if is_reasoning(item) {
            fields.entry("summary").or_insert_with(|| json!([]));
        }
        kept.push(Value::Object(fields));
    }
    kept
}

fn translate_turn(turn: &AssistantTurn) -> Vec<Value> {
    let mut items = Vec::new();
    if !turn.text.is_empty() {
        items.push(json!({
            "type": "message",
            "role": "assistant",
            "content": [{ "type": "output_text", "text": turn.text }],
        }));
    }
    for call in &turn.tool_calls {
        items.push(json!({
            "type": "function_call",
            "call_id": call.id,
            "name": call.name,
            "arguments": call.input.to_object().to_string(),
        }));
    }
    items
}

#[derive(Debug, Default)]
struct OpenCall {
    name: String,
    arguments: String,
}

/// Decodes a `/v1/responses` event stream.
#[derive(Debug, Default)]
pub(super) struct Decoder {
    items: BTreeMap<u64, Value>,
    open_calls: BTreeMap<u64, OpenCall>,
    stop: Option<StopReason>,
    usage: Usage,
}

impl Decoder {
    fn finish_response(&mut self, response: &Value, stop: StopReason) -> Progress {
        self.usage = usage(response);
        // Some proxies only fill the final snapshot.
        if self.items.is_empty()
            && let Some(output) = response.get("output").and_then(Value::as_array)
        {
            self.items = (0..).zip(output.iter().cloned()).collect();
        }
        self.stop = Some(stop);
        Progress::Complete
    }
}

impl TurnDecoder for Decoder {
    fn on_frame(&mut self, frame: &Value, emit: EventSink<'_>) -> Progress {
        let index = count(frame, "/output_index");
        let item = frame.get("item").unwrap_or(&Value::Null);
        let response = frame.get("response").unwrap_or(&Value::Null);
        match text(frame, "type") {
            "response.output_text.delta" => {
                emit(StreamEvent::TextDelta(text(frame, "delta").to_owned()));
            }
            "response.reasoning_summary_text.delta" => {
                emit(StreamEvent::ReasoningDelta(text(frame, "delta").to_owned()));
            }
            "response.output_item.added" if text(item, "type") == "function_call" => {
                let call = OpenCall {
                    name: text(item, "name").to_owned(),
                    arguments: String::new(),
                };
                self.open_calls.insert(index, call);
            }
            "response.function_call_arguments.delta" => {
                if let Some(call) = self.open_calls.get_mut(&index) {
                    call.arguments.push_str(text(frame, "delta"));
                }
            }
            "response.output_item.done" => {
                self.open_calls.remove(&index);
                self.items.insert(index, item.clone());
            }
            "response.completed" => return self.finish_response(response, StopReason::EndTurn),
            "response.incomplete" => {
                let reason = response
                    .pointer("/incomplete_details/reason")
                    .and_then(Value::as_str);
                let stop = match reason {
                    Some("max_output_tokens") => StopReason::MaxTokens,
                    Some("content_filter") => StopReason::Refusal,
                    other => StopReason::Other(other.unwrap_or("incomplete").to_owned()),
                };
                return self.finish_response(response, stop);
            }
            _ => {}
        }
        Progress::Continue
    }

    fn observe_error_usage(&mut self, frame: &Value) {
        if let Some(response) = frame.get("response").filter(|r| r.get("usage").is_some()) {
            self.usage = usage(response);
        }
    }

    fn usage(&self) -> Usage {
        self.usage
    }

    fn finish(self: Box<Self>) -> Result<DecodedTurn, ProviderError> {
        let Some(mut stop) = self.stop else {
            return Err(ProviderError::Interrupted(
                "stream ended before response.completed",
            ));
        };
        let complete = stop == StopReason::EndTurn;
        let mut native = Vec::new();
        let mut reply = String::new();
        let mut tool_calls = Vec::new();
        let mut truncated_calls: Vec<TruncatedToolCall> = self
            .open_calls
            .into_values()
            .map(|call| TruncatedToolCall {
                name: call.name,
                partial_input: call.arguments,
            })
            .collect();
        for item in self.items.into_values() {
            match text(&item, "type") {
                "function_call" if !complete || text(&item, "status") == "incomplete" => {
                    truncated_calls.push(TruncatedToolCall {
                        name: text(&item, "name").to_owned(),
                        partial_input: text(&item, "arguments").to_owned(),
                    });
                    continue;
                }
                "function_call" => tool_calls.push(ToolCall {
                    id: text(&item, "call_id").to_owned(),
                    name: text(&item, "name").to_owned(),
                    input: ToolInput::parse(text(&item, "arguments")),
                }),
                "message" => {
                    let parts = item.get("content").and_then(Value::as_array);
                    for part in parts.into_iter().flatten() {
                        if text(part, "type") == "refusal" {
                            stop = StopReason::Refusal;
                            reply.push_str(text(part, "refusal"));
                        } else {
                            reply.push_str(text(part, "text"));
                        }
                    }
                }
                _ => {}
            }
            native.push(item);
        }
        if stop == StopReason::EndTurn && !tool_calls.is_empty() {
            stop = StopReason::ToolUse;
        }
        Ok(DecodedTurn {
            turn: AssistantTurn::new(ProviderKind::OpenAiResponses, native, reply, tool_calls),
            truncated_calls,
            stop,
            usage: self.usage,
        })
    }
}

fn usage(response: &Value) -> Usage {
    let total = count(response, "/usage/input_tokens");
    let cache_read = count(response, "/usage/input_tokens_details/cached_tokens").min(total);
    let cache_write =
        count(response, "/usage/input_tokens_details/cache_write_tokens").min(total - cache_read);
    Usage {
        input: total - cache_read - cache_write,
        cache_read,
        cache_write,
        output: count(response, "/usage/output_tokens"),
    }
}

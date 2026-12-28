//! Failure classification, the two-layer retry loop and the transcript recovery ladder.

use std::collections::HashSet;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde_json::Value;

use super::types::{
    Completion, Conversation, DecodedTurn, EventSink, Message, ProviderError, StopReason,
    StreamEvent, Usage, text,
};
use super::{NativeClient, cache};

/// Retries after a reply with neither text nor tool calls.
pub const MAX_EMPTY_REPLY_RETRIES: u32 = 3;
/// Emergency compactions per turn.
const MAX_OVERFLOW_COMPACTIONS: u32 = 2;
const EMPTY_REPLY_NUDGE: &str =
    "[oap] The last reply was empty. Continue the task or give your concise final answer.";
const UNPAIRED_RESULT: &str =
    "[oap] This call was interrupted before a result was recorded. It may have run partially.";

/// Limits of both retry layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Retries of requests that failed before a stream began.
    pub max_request_retries: u32,
    /// Retries of streams that stalled, broke or reported a transient error.
    pub max_stream_retries: u32,
    /// First backoff step.
    pub base_delay: Duration,
    /// Longest backoff step.
    pub max_delay: Duration,
    /// Longest provider-requested delay worth waiting for. Past it the error goes to the caller.
    pub max_retry_after: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_request_retries: 4,
            max_stream_retries: 5,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(30),
            max_retry_after: Duration::from_secs(120),
        }
    }
}

impl RetryPolicy {
    /// Delay before retry number `used + 1`, or `None` when the provider asked for too long a wait.
    fn delay(&self, used: u32, retry_after: Option<Duration>) -> Option<Duration> {
        if let Some(asked) = retry_after {
            return (asked <= self.max_retry_after).then_some(asked);
        }
        let step = self
            .base_delay
            .saturating_mul(1_u32.checked_shl(used).unwrap_or(u32::MAX))
            .min(self.max_delay);
        // Clock noise is enough to keep parallel subagents from retrying in lockstep.
        let noise = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |now| now.subsec_nanos() % 1_000);
        Some(step / 2 + step.saturating_mul(noise) / 2_000)
    }
}

/// Transcript repairs only the session owner can make. `None` means the repair is unavailable, and
/// the original error is returned.
#[async_trait]
pub trait RecoveryHooks: Send {
    /// Returns a shorter transcript after a context overflow (HTTP 413 or equivalent).
    async fn compact_overflow(&mut self, _messages: &[Message]) -> Option<Vec<Message>> {
        None
    }

    /// Returns the transcript without its latest context edit after the provider rejected it.
    async fn rollback_transcript_edit(&mut self, _messages: &[Message]) -> Option<Vec<Message>> {
        None
    }
}

/// Hooks for a session that can neither compact nor roll back.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRecovery;

impl RecoveryHooks for NoRecovery {}

enum Layer {
    Request,
    Stream,
}

fn retry_layer(error: &ProviderError) -> Option<(Layer, Option<Duration>)> {
    match error {
        ProviderError::Connect(_) => Some((Layer::Request, None)),
        ProviderError::Http {
            retryable: true,
            retry_after,
            ..
        } => Some((Layer::Request, *retry_after)),
        ProviderError::Stalled { .. }
        | ProviderError::Interrupted(_)
        | ProviderError::Stream {
            retryable: true, ..
        } => Some((Layer::Stream, None)),
        _ => None,
    }
}

impl NativeClient {
    /// The recovery ladder around one model turn. See [`NativeClient::run_turn`].
    pub(super) async fn recover_turn(
        &self,
        conversation: &mut Conversation,
        hooks: &mut dyn RecoveryHooks,
        emit: EventSink<'_>,
    ) -> Result<Completion, ProviderError> {
        let mut usage = Usage::default();
        let mut empty_replies = 0;
        let mut compactions = 0;
        let mut rolled_back = false;
        loop {
            repair_unpaired_calls(conversation);
            if matches!(
                conversation.messages().last(),
                None | Some(Message::Assistant(_))
            ) {
                return Err(ProviderError::InvalidRequest(
                    "the transcript must end with user text or a tool result",
                ));
            }
            let body = self.build_body(conversation);
            let mut emitted_before_recovery = false;
            let decoded = match self
                .stream_with_retries(
                    &body,
                    conversation,
                    &mut usage,
                    &mut emitted_before_recovery,
                    emit,
                )
                .await
            {
                Ok(decoded) => decoded,
                Err(ProviderError::ContextOverflow) if compactions < MAX_OVERFLOW_COMPACTIONS => {
                    compactions += 1;
                    let Some(shorter) = hooks.compact_overflow(conversation.messages()).await
                    else {
                        return Err(ProviderError::ContextOverflow);
                    };
                    if emitted_before_recovery {
                        emit(StreamEvent::Restarted);
                    }
                    conversation.replace_messages(shorter);
                    continue;
                }
                Err(error @ ProviderError::TranscriptRejected { .. }) if !rolled_back => {
                    rolled_back = true;
                    let restored = hooks
                        .rollback_transcript_edit(conversation.messages())
                        .await;
                    let Some(restored) = restored else {
                        return Err(error);
                    };
                    if emitted_before_recovery {
                        emit(StreamEvent::Restarted);
                    }
                    conversation.replace_messages(restored);
                    continue;
                }
                Err(error) => return Err(error),
            };

            let DecodedReply { started, decoded } = decoded;
            conversation.record_request_end();
            if is_empty_reply(&decoded) {
                if empty_replies == MAX_EMPTY_REPLY_RETRIES {
                    return Err(ProviderError::EmptyReply {
                        attempts: empty_replies + 1,
                    });
                }
                empty_replies += 1;
                // Appended for good: dropping it later would edit history that signed reasoning
                // and the prompt cache both depend on.
                conversation.push(Message::User(EMPTY_REPLY_NUDGE.to_owned()));
                continue;
            }
            let cache_anchor = cache::CacheAnchor::new(self, body, started, decoded.usage);
            let replayable = !decoded.turn.text.is_empty() || !decoded.turn.tool_calls.is_empty();
            if replayable && decoded.stop != StopReason::Refusal {
                conversation.push(Message::Assistant(decoded.turn.clone()));
            }
            return Ok(Completion {
                turn: decoded.turn,
                truncated_calls: decoded.truncated_calls,
                stop: decoded.stop,
                usage,
                cache_anchor,
            });
        }
    }

    async fn stream_with_retries(
        &self,
        body: &Value,
        conversation: &Conversation,
        total_usage: &mut Usage,
        emitted_on_error: &mut bool,
        emit: EventSink<'_>,
    ) -> Result<DecodedReply, ProviderError> {
        let policy = &self.config.retry;
        let (mut request_retries, mut stream_retries) = (0, 0);
        loop {
            let mut emitted = false;
            let mut attempt_usage = Usage::default();
            let started = SystemTime::now();
            let attempt = self
                .attempt(body, conversation, &mut attempt_usage, &mut |event| {
                    emitted |= event != StreamEvent::Started;
                    emit(event);
                })
                .await;
            total_usage.add(attempt_usage);
            let error = match attempt {
                Ok(decoded) => return Ok(DecodedReply { started, decoded }),
                Err(error) => error,
            };
            *emitted_on_error = emitted;
            let Some((layer, retry_after)) = retry_layer(&error) else {
                return Err(error);
            };
            let (used, limit) = match layer {
                Layer::Request => (&mut request_retries, policy.max_request_retries),
                Layer::Stream => (&mut stream_retries, policy.max_stream_retries),
            };
            if *used >= limit {
                return Err(error);
            }
            let Some(delay) = policy.delay(*used, retry_after) else {
                return Err(error);
            };
            *used += 1;
            if emitted {
                emit(StreamEvent::Restarted);
            }
            tokio::time::sleep(delay).await;
        }
    }
}

struct DecodedReply {
    started: SystemTime,
    decoded: DecodedTurn,
}

fn is_empty_reply(decoded: &DecodedTurn) -> bool {
    decoded.turn.text.trim().is_empty()
        && decoded.turn.tool_calls.is_empty()
        && decoded.truncated_calls.is_empty()
        && !matches!(decoded.stop, StopReason::Refusal | StopReason::MaxTokens)
}

/// Gives every tool call exactly one result, directly after its turn, and drops results without a
/// call. Providers reject a transcript where the two do not pair up.
pub fn repair_unpaired_calls(conversation: &mut Conversation) {
    let messages = conversation.messages();
    let mut repaired: Vec<Message> = Vec::with_capacity(messages.len());
    let mut rest = messages.iter().peekable();
    let mut calls: &[super::ToolCall] = &[];
    loop {
        let mut results = Vec::new();
        let mut others = Vec::new();
        while let Some(message) = rest.next_if(|message| !matches!(message, Message::Assistant(_)))
        {
            match message {
                Message::ToolResult { call_id, .. } => results.push((call_id, message)),
                _ => others.push(message.clone()),
            }
        }
        let mut answered = HashSet::new();
        let mut by_call = std::collections::HashMap::new();
        for (call_id, message) in &results {
            if answered.insert(call_id.as_str()) {
                by_call.insert(call_id.as_str(), *message);
            }
        }
        // Emit results in original call order so providers that match unnamed responses
        // positionally (e.g. Gemini parallel calls to the same function) never swap outputs.
        for call in calls {
            if let Some(message) = by_call.get(call.id.as_str()) {
                repaired.push((*message).clone());
            } else {
                repaired.push(Message::ToolResult {
                    call_id: call.id.clone(),
                    tool_name: call.name.clone(),
                    output: UNPAIRED_RESULT.to_owned(),
                    is_error: true,
                });
            }
        }
        repaired.extend(others);
        let Some(Message::Assistant(turn)) = rest.next() else {
            break;
        };
        calls = &turn.tool_calls;
        repaired.push(Message::Assistant(turn.clone()));
    }
    let intact = messages
        .iter()
        .zip(&repaired)
        .take_while(|(before, after)| before == after)
        .count();
    if intact < messages.len() || intact < repaired.len() {
        let tail = repaired.split_off(intact);
        conversation.splice_tail(intact, tail);
    }
}

/// Provider error details, normalized across the three wire formats.
#[derive(Debug, Default)]
pub(super) struct ErrorInfo {
    kind: String,
    code: String,
    message: String,
}

impl ErrorInfo {
    /// Reads an error out of a response body or stream frame, if it is one.
    pub(super) fn from_payload(payload: &Value) -> Option<Self> {
        let frame = text(payload, "type");
        let error = [payload.get("error"), payload.pointer("/response/error")]
            .into_iter()
            .flatten()
            .find(|error| !error.is_null())
            .or_else(|| matches!(frame, "error" | "response.failed").then_some(payload))?;
        let code = error
            .pointer("/details/error_code")
            .or_else(|| error.get("code"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let kind = [text(error, "type"), text(error, "status"), code]
            .into_iter()
            .find(|kind| !kind.is_empty() && *kind != "error")
            .unwrap_or("unknown_error");
        Some(Self {
            kind: kind.to_owned(),
            code: code.to_owned(),
            message: error
                .as_str()
                .unwrap_or_else(|| text(error, "message"))
                .to_ascii_lowercase(),
        })
    }

    /// Error type safe to show: identifier characters only, so it cannot carry prompt text.
    fn label(&self) -> String {
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
        if self.kind.len() <= 64 && !self.kind.is_empty() && self.kind.chars().all(plain) {
            self.kind.clone()
        } else {
            "unknown_error".to_owned()
        }
    }

    fn is(&self, names: &[&str]) -> bool {
        names
            .iter()
            .any(|name| self.kind.eq_ignore_ascii_case(name) || self.code == *name)
    }

    fn mentions(&self, needles: &[&str]) -> bool {
        needles.iter().any(|needle| self.message.contains(needle))
    }

    fn is_overflow(&self) -> bool {
        self.is(&["context_length_exceeded", "request_too_large"])
            || self.mentions(&[
                "prompt is too long",
                "maximum context length",
                "context window",
                "input token count",
                "too many input tokens",
            ])
    }

    /// Spend caps answer 429 but stay in force until someone acts.
    fn is_spend_cap(&self) -> bool {
        self.is(&["enforced_spend_limit_reached", "insufficient_quota"])
    }

    /// Whether the provider refused the transcript's shape or content.
    ///
    /// Requires the error payload to identify transcript history (indexed fields/tool calls/
    /// signatures) and rejects parameter/model-configuration errors so unrelated HTTP 400
    /// failures never roll back valid context edits.
    fn rejects_transcript_edit(&self, status: u16) -> bool {
        if !matches!(status, 200 | 400 | 422) {
            return false;
        }
        if status == 200
            && !self.is(&[
                "invalid_request_error",
                "validation_error",
                "invalid_prompt",
                "invalid_encrypted_content",
                "invalid_argument",
            ])
        {
            return false;
        }
        if self.mentions(&[
            "unsupported parameter",
            "unknown parameter",
            "unknown model",
            "model not found",
            "invalid model",
        ]) {
            return false;
        }
        let has_indexed = has_indexed_field(&self.message, "messages")
            || has_indexed_field(&self.message, "input")
            || has_indexed_field(&self.message, "contents");
        if !has_indexed && self.mentions(&["does not support", "not supported"]) {
            return false;
        }
        self.is(&["invalid_prompt", "invalid_encrypted_content"])
            || has_indexed
            || self.mentions(&[
                "messages:",
                "'messages'",
                "\"messages\"",
                "'contents'",
                "\"contents\"",
                "no tool call found",
                "no tool output found",
                "tool_use_id",
                "tool_use",
                "tool_result",
                "call_id",
                "function call output",
                "function_call_output",
                "function response",
                "reasoning item",
                "reasoning_content",
                "encrypted_content",
                "encrypted content",
                "thinking block",
                "redacted_thinking",
                "signature",
                "context_edit",
                "context edit",
            ])
    }

    /// Classifies an error event inside an HTTP 200 stream.
    pub(super) fn into_stream_error(self) -> ProviderError {
        if self.is_overflow() {
            return ProviderError::ContextOverflow;
        }
        let kind = self.label();
        if self.rejects_transcript_edit(200) {
            return ProviderError::TranscriptRejected { kind };
        }
        let retryable = !self.is_spend_cap()
            && self.is(&[
                "overloaded_error",
                "rate_limit_error",
                "api_error",
                "timeout_error",
                "server_error",
                "internal_server_error",
                "rate_limit_exceeded",
                "server_is_overloaded",
                "slow_down",
                "unavailable",
                "resource_exhausted",
                "internal",
                "deadline_exceeded",
            ]);
        ProviderError::Stream { kind, retryable }
    }
}

fn has_indexed_field(haystack: &str, field: &str) -> bool {
    let bracket = format!("{field}[");
    if haystack.contains(&bracket) {
        return true;
    }
    let dot = format!("{field}.");
    haystack.match_indices(&dot).any(|(idx, matched)| {
        haystack
            .as_bytes()
            .get(idx + matched.len())
            .is_some_and(u8::is_ascii_digit)
    })
}

/// Classifies a non-success HTTP response.
pub(super) fn classify_status(
    status: u16,
    body: &[u8],
    retry_after: Option<Duration>,
) -> ProviderError {
    let payload: Value = serde_json::from_slice(body).unwrap_or_default();
    // Gemini wraps errors in an array when the request did not ask for SSE.
    let info = ErrorInfo::from_payload(payload.get(0).unwrap_or(&payload)).unwrap_or_default();
    if status == 413 || (matches!(status, 400 | 422) && info.is_overflow()) {
        return ProviderError::ContextOverflow;
    }
    if matches!(status, 401 | 403) {
        return ProviderError::Unauthorized { status };
    }
    if info.rejects_transcript_edit(status) {
        return ProviderError::TranscriptRejected { kind: info.label() };
    }
    ProviderError::Http {
        status,
        kind: info.label(),
        retryable: (matches!(status, 408 | 409 | 429) || status >= 500) && !info.is_spend_cap(),
        retry_after,
    }
}

/// Parses `Retry-After` as delay seconds or as any HTTP date form.
///
/// A date is measured against the response's own `Date` when it has one, so a skewed local clock
/// neither hammers the provider nor sleeps for hours. A date in the past means "retry now".
pub fn parse_retry_after(
    value: &str,
    response_date: Option<&str>,
    now: SystemTime,
) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<f64>() {
        return Duration::try_from_secs_f64(seconds).ok();
    }
    let until = httpdate::parse_http_date(value).ok()?;
    let from = response_date
        .and_then(|date| httpdate::parse_http_date(date).ok())
        .unwrap_or(now);
    Some(until.duration_since(from).unwrap_or_default())
}

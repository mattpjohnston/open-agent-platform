//! Provider-neutral conversation, completion and error types shared by the wire engines.

use std::fmt;
use std::time::Duration;

use serde_json::Value;
use thiserror::Error;

use super::cache::CacheAnchor;

/// Wire protocol spoken by an inference endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProviderKind {
    /// `POST /v1/responses`.
    OpenAiResponses,
    /// `POST /v1/messages`.
    AnthropicMessages,
    /// `POST /v1beta/models/{model}:streamGenerateContent`.
    Gemini,
}

/// Requested reasoning depth, ascending. Clamped per model by the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effort {
    /// No reasoning where the model allows it, otherwise the least it accepts.
    Off,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Between high and max.
    Xhigh,
    /// Highest.
    Max,
}

impl Effort {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Xhigh => "xhigh",
            Self::Max => "max",
        }
    }
}

/// Host credential for a provider, never shown in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl ApiKey {
    /// Wraps a credential.
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    pub(super) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey([redacted])")
    }
}

/// Function tool offered to the model.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolDefinition {
    /// Tool name.
    pub name: String,
    /// What the tool does.
    pub description: String,
    /// JSON Schema of the input object.
    pub input_schema: Value,
}

/// Input of a tool call the model finished writing.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolInput {
    /// A complete JSON object.
    Valid(Value),
    /// Finished, but not a JSON object. Answer the call with an error result; never run it.
    Malformed(String),
}

impl ToolInput {
    pub(super) fn parse(raw: &str) -> Self {
        match serde_json::from_str::<Value>(raw) {
            Ok(value) if value.is_object() => Self::Valid(value),
            _ => Self::Malformed(raw.to_owned()),
        }
    }

    /// Object form for wire formats that carry the input as JSON rather than text.
    pub(super) fn to_object(&self) -> Value {
        match self {
            Self::Valid(value) => value.clone(),
            Self::Malformed(raw) => serde_json::json!({ "INVALID_JSON": raw }),
        }
    }
}

/// Tool call from a turn the provider reported complete.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    /// Provider call identifier, echoed in the result.
    pub id: String,
    /// Tool name.
    pub name: String,
    /// Tool input.
    pub input: ToolInput,
}

/// Tool call cut off before the turn finished. It has no runnable input by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TruncatedToolCall {
    /// Tool name.
    pub name: String,
    /// Input text received before the cut.
    pub partial_input: String,
}

/// One assistant reply.
#[derive(Debug, Clone, PartialEq)]
pub struct AssistantTurn {
    pub(super) origin: ProviderKind,
    /// Provider-native items, replayed verbatim to the same provider so signed reasoning, block
    /// order and unknown item types survive.
    pub(super) native: Vec<Value>,
    /// Visible text.
    pub text: String,
    /// Tool calls that need a result.
    pub tool_calls: Vec<ToolCall>,
}

impl AssistantTurn {
    /// Builds a turn from its native items.
    pub fn new(
        origin: ProviderKind,
        native: Vec<Value>,
        text: String,
        tool_calls: Vec<ToolCall>,
    ) -> Self {
        Self {
            origin,
            native,
            text,
            tool_calls,
        }
    }
}

/// Transcript entry.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    /// Operator or harness text.
    User(String),
    /// Model reply.
    Assistant(AssistantTurn),
    /// Outcome of one tool call.
    ToolResult {
        /// Identifier of the answered call.
        call_id: String,
        /// Tool name.
        tool_name: String,
        /// Output text.
        output: String,
        /// Whether the tool failed.
        is_error: bool,
    },
}

/// Append-only model conversation plus the positions of its recent requests.
#[derive(Debug, Clone, PartialEq)]
pub struct Conversation {
    /// Stable session identifier, used for provider cache routing.
    pub session_id: String,
    /// System prompt.
    pub system: String,
    /// Tools offered on every request.
    pub tools: Vec<ToolDefinition>,
    messages: Vec<Message>,
    request_ends: Vec<usize>,
}

/// Prior requests whose ends carry an explicit cache breakpoint.
const ROLLING_REQUEST_ENDS: usize = 3;

impl Conversation {
    /// Starts an empty conversation.
    pub fn new(
        session_id: impl Into<String>,
        system: impl Into<String>,
        tools: Vec<ToolDefinition>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            system: system.into(),
            tools,
            messages: Vec::new(),
            request_ends: Vec::new(),
        }
    }

    /// Transcript entries in order.
    pub fn messages(&self) -> &[Message] {
        &self.messages
    }

    /// Message counts of the last successful requests, oldest first.
    pub fn request_ends(&self) -> &[usize] {
        &self.request_ends
    }

    /// Appends an entry.
    pub fn push(&mut self, message: Message) {
        self.messages.push(message);
    }

    /// Replaces the transcript, for example after compaction. Cache positions no longer apply.
    pub fn replace_messages(&mut self, messages: Vec<Message>) {
        self.messages = messages;
        self.request_ends.clear();
    }

    /// Replaces the transcript from `from` on, keeping the cache positions before it.
    pub(super) fn splice_tail(&mut self, from: usize, tail: Vec<Message>) {
        self.messages.truncate(from);
        self.messages.extend(tail);
        self.request_ends.retain(|end| *end <= from);
    }

    pub(super) fn record_request_end(&mut self) {
        self.request_ends.push(self.messages.len());
        let excess = self.request_ends.len().saturating_sub(ROLLING_REQUEST_ENDS);
        self.request_ends.drain(..excess);
    }
}

/// Token counts of one or more requests. The four parts never overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Usage {
    /// Uncached input.
    pub input: u64,
    /// Input read from the prompt cache.
    pub cache_read: u64,
    /// Input written to the prompt cache.
    pub cache_write: u64,
    /// Output, including reasoning.
    pub output: u64,
}

impl Usage {
    /// Whole prompt size.
    pub fn prompt_tokens(self) -> u64 {
        self.input
            .saturating_add(self.cache_read)
            .saturating_add(self.cache_write)
    }

    pub(super) fn add(&mut self, other: Self) {
        self.input = self.input.saturating_add(other.input);
        self.cache_read = self.cache_read.saturating_add(other.cache_read);
        self.cache_write = self.cache_write.saturating_add(other.cache_write);
        self.output = self.output.saturating_add(other.output);
    }
}

/// Why the model stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// The reply is finished.
    EndTurn,
    /// The model is waiting for tool results.
    ToolUse,
    /// The output cap cut the reply off.
    MaxTokens,
    /// A classifier declined or cut the reply.
    Refusal,
    /// Any other provider-specific reason. Tool calls from such a turn never run.
    Other(String),
}

/// Outcome of [`NativeClient::run_turn`](super::NativeClient::run_turn).
#[derive(Debug, Clone, PartialEq)]
pub struct Completion {
    /// The reply. Its tool calls are complete and need a result each.
    pub turn: AssistantTurn,
    /// Calls the provider cut off. They are reported, never runnable.
    pub truncated_calls: Vec<TruncatedToolCall>,
    /// Why the model stopped.
    pub stop: StopReason,
    /// Tokens across every request this turn made.
    pub usage: Usage,
    /// Request prefix a keepalive can refresh while a tool runs.
    pub cache_anchor: Option<CacheAnchor>,
}

/// Live progress of a turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    /// The provider began a reply, so its prompt cache entry is readable.
    Started,
    /// Visible text.
    TextDelta(String),
    /// Reasoning summary text.
    ReasoningDelta(String),
    /// The attempt failed after emitting deltas and is starting over: discard them.
    Restarted,
}

/// Consumer of [`StreamEvent`]s.
pub type EventSink<'a> = &'a mut (dyn FnMut(StreamEvent) + Send);

/// Provider failure. Messages never quote provider bodies, which can echo the prompt.
#[derive(Debug, Error)]
pub enum ProviderError {
    /// The caller cancelled the turn.
    #[error("provider turn cancelled")]
    Cancelled,
    /// The endpoint or credential cannot be used safely.
    #[error("invalid provider configuration: {0}")]
    InvalidConfig(&'static str),
    /// The conversation cannot be sent as it stands.
    #[error("invalid provider request: {0}")]
    InvalidRequest(&'static str),
    /// The endpoint could not be reached or dropped the connection before replying.
    #[error("provider connection failed: {0}")]
    Connect(#[source] std::io::Error),
    /// The provider rejected the host credential.
    #[error("provider rejected host credentials (http {status})")]
    Unauthorized {
        /// HTTP status.
        status: u16,
    },
    /// The prompt exceeds the context window or the request size limit.
    #[error("provider context window exceeded")]
    ContextOverflow,
    /// The provider rejected the transcript itself, as after a bad context edit.
    #[error("provider rejected the transcript ({kind})")]
    TranscriptRejected {
        /// Provider error type.
        kind: String,
    },
    /// Any other error status.
    #[error("provider returned http {status} ({kind})")]
    Http {
        /// HTTP status.
        status: u16,
        /// Provider error type.
        kind: String,
        /// Whether the same request may succeed later.
        retryable: bool,
        /// Delay the provider asked for.
        retry_after: Option<Duration>,
    },
    /// An error event inside an HTTP 200 stream.
    #[error("provider stream reported {kind}")]
    Stream {
        /// Provider error type.
        kind: String,
        /// Whether the same request may succeed later.
        retryable: bool,
    },
    /// No reply data arrived in time, whatever keepalives did.
    #[error("provider stream stalled for {}ms without reply data", idle.as_millis())]
    Stalled {
        /// Idle limit that expired.
        idle: Duration,
    },
    /// The stream ended or broke before the reply finished.
    #[error("provider stream interrupted: {0}")]
    Interrupted(&'static str),
    /// Every attempt returned a reply with neither text nor tool calls.
    #[error("provider returned {attempts} consecutive empty replies")]
    EmptyReply {
        /// Requests made.
        attempts: u32,
    },
}

/// Reply decoded from a stream.
#[derive(Debug)]
pub(super) struct DecodedTurn {
    pub turn: AssistantTurn,
    pub truncated_calls: Vec<TruncatedToolCall>,
    pub stop: StopReason,
    pub usage: Usage,
}

/// Whether a decoder needs more frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Progress {
    Continue,
    Complete,
}

/// Assembles one provider's frames into a reply.
pub(super) trait TurnDecoder: Send {
    fn on_frame(&mut self, frame: &Value, emit: EventSink<'_>) -> Progress;
    fn observe_error_usage(&mut self, _frame: &Value) {}
    fn usage(&self) -> Usage;
    fn finish(self: Box<Self>) -> Result<DecodedTurn, ProviderError>;
}

/// String field of a JSON object, or `""`.
pub(super) fn text<'v>(value: &'v Value, key: &str) -> &'v str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// Count at a JSON pointer, or 0.
pub(super) fn count(value: &Value, pointer: &str) -> u64 {
    value
        .pointer(pointer)
        .and_then(Value::as_u64)
        .unwrap_or_default()
}

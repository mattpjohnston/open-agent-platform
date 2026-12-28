//! Native reference harness: provider wire engines, opt-in prompt-cache economics, stream recovery,
//! the fuzzy file-edit helper, and the agent loop that runs built-in tools in a workspace.

pub mod agent;
pub mod cache;
pub mod catalog;
pub mod edit;
pub mod retry;
pub mod sse;
pub mod stall_watch;
pub mod types;

mod anthropic;
mod gemini;
mod http;
mod openai;

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ::http::header::{AUTHORIZATION, CONTENT_TYPE, DATE, HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use cache::PromptCacheFanout;
use catalog::ModelConfig;
use http::{Endpoint, Response};
use retry::{ErrorInfo, RecoveryHooks, RetryPolicy, classify_status, parse_retry_after};
use sse::SseDecoder;
use stall_watch::StallWatch;
use types::{DecodedTurn, Progress, TurnDecoder};

pub use agent::NativeHarness;
pub use http::TlsRoots;
pub use openai::sendable;
pub use types::{
    ApiKey, AssistantTurn, Completion, Conversation, Effort, EventSink, Message, ProviderError,
    ProviderKind, StopReason, StreamEvent, ToolCall, ToolDefinition, ToolInput, TruncatedToolCall,
    Usage,
};

/// Reasoning can run for minutes with nothing but pings on the wire, so the default is generous.
const DEFAULT_STALL_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_JSON_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Everything needed to reach one model.
#[derive(Debug, Clone)]
pub struct NativeConfig {
    /// Wire protocol.
    pub provider: ProviderKind,
    /// Provider or proxy base URL.
    pub base_url: String,
    /// Model name, sent verbatim.
    pub model: String,
    /// Host credential.
    pub api_key: ApiKey,
    /// Reasoning depth.
    pub effort: Effort,
    /// Longest wait without reply data.
    pub stall_timeout: Duration,
    /// Retry limits.
    pub retry: RetryPolicy,
    /// Optional explicit model config override (`None` uses conservative provider defaults).
    pub model_config: Option<ModelConfig>,
    /// Trust roots for `https://` endpoints. Without them only loopback `http://` is accepted.
    pub tls_roots: Option<TlsRoots>,
}

impl NativeConfig {
    /// Configuration with default effort, stall limit, retry policy, and provider defaults.
    pub fn new(
        provider: ProviderKind,
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: ApiKey,
    ) -> Self {
        Self {
            provider,
            base_url: base_url.into(),
            model: model.into(),
            api_key,
            effort: Effort::High,
            stall_timeout: DEFAULT_STALL_TIMEOUT,
            retry: RetryPolicy::default(),
            model_config: None,
            tls_roots: None,
        }
    }

    /// Overrides provider-level model defaults (e.g. from `oap.yaml`).
    #[must_use]
    pub fn with_model_config(mut self, model_config: ModelConfig) -> Self {
        self.model_config = Some(model_config);
        self
    }

    /// Enables `https://` endpoints, verified against `roots`.
    #[must_use]
    pub fn with_tls_roots(mut self, roots: TlsRoots) -> Self {
        self.tls_roots = Some(roots);
        self
    }
}

/// Client for one model behind one endpoint.
#[derive(Clone)]
pub struct NativeClient {
    config: NativeConfig,
    endpoint: Endpoint,
    path: String,
    headers: HeaderMap,
    caps: ModelConfig,
    fanout: Option<Arc<PromptCacheFanout>>,
}

impl fmt::Debug for NativeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl NativeClient {
    /// Validates the configuration. No connection is made.
    pub fn new(config: NativeConfig) -> Result<Self, ProviderError> {
        let endpoint = Endpoint::parse(&config.base_url, config.tls_roots.as_ref())?;
        let plain = |c: char| c.is_ascii_alphanumeric() || "-_.:/@".contains(c);
        if config.model.is_empty() || !config.model.chars().all(plain) {
            return Err(ProviderError::InvalidConfig("model name is not valid"));
        }
        let key = config.api_key.expose();
        let mut headers = HeaderMap::new();
        let path = match config.provider {
            ProviderKind::OpenAiResponses => {
                headers.insert(AUTHORIZATION, secret(&format!("Bearer {key}"))?);
                "/v1/responses".to_owned()
            }
            ProviderKind::AnthropicMessages => {
                headers.insert(HeaderName::from_static("x-api-key"), secret(key)?);
                headers.insert(
                    HeaderName::from_static("anthropic-version"),
                    HeaderValue::from_static(anthropic::API_VERSION),
                );
                "/v1/messages".to_owned()
            }
            ProviderKind::Gemini => {
                headers.insert(HeaderName::from_static("x-goog-api-key"), secret(key)?);
                format!(
                    "/v1beta/models/{}:streamGenerateContent?alt=sse",
                    config.model
                )
            }
        };
        let caps = config
            .model_config
            .unwrap_or_else(|| ModelConfig::defaults_for(config.provider, &config.model));
        if config.provider == ProviderKind::AnthropicMessages
            && !matches!(caps.cache_ttl_s, 300 | 3600)
        {
            return Err(ProviderError::InvalidConfig(
                "anthropic cache_ttl_s must be 300 or 3600",
            ));
        }
        Ok(Self {
            caps,
            config,
            endpoint,
            path,
            headers,
            fanout: None,
        })
    }

    /// Shares prompt-cache warm-up with other clients of the same model.
    #[must_use]
    pub fn with_fanout(mut self, fanout: Arc<PromptCacheFanout>) -> Self {
        self.fanout = Some(fanout);
        self
    }

    /// Effective configuration for the configured model.
    pub fn capabilities(&self) -> &ModelConfig {
        &self.caps
    }

    /// Runs one model turn and appends the reply to the conversation.
    ///
    /// The transcript must end with user text or tool results. Transient failures are retried,
    /// unpaired tool calls repaired, and overflow or a rejected transcript handed to `hooks`.
    /// Cancelling drops the connection at once and leaves the conversation valid for another turn.
    pub async fn run_turn(
        &self,
        conversation: &mut Conversation,
        hooks: &mut dyn RecoveryHooks,
        cancel: &CancellationToken,
        emit: EventSink<'_>,
    ) -> Result<Completion, ProviderError> {
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(ProviderError::Cancelled),
            result = self.recover_turn(conversation, hooks, emit) => result,
        }
    }

    fn build_body(&self, conversation: &Conversation) -> Value {
        let build = match self.config.provider {
            ProviderKind::OpenAiResponses => openai::build_request,
            ProviderKind::AnthropicMessages => anthropic::build_request,
            ProviderKind::Gemini => gemini::build_request,
        };
        build(
            &self.config.model,
            &self.caps,
            self.config.effort,
            conversation,
        )
    }

    async fn post(&self, body: &Value, session_id: &str) -> Result<Response, ProviderError> {
        let mut headers = self.headers.clone();
        if self.config.provider == ProviderKind::OpenAiResponses {
            let value = HeaderValue::from_str(session_id).map_err(|_| {
                ProviderError::InvalidRequest("session identifier is not a valid header value")
            })?;
            headers.insert(HeaderName::from_static("session_id"), value);
        }
        let body = serde_json::to_vec(body)
            .map_err(|_| ProviderError::InvalidRequest("request is not serializable"))?;
        http::post(&self.endpoint, &self.path, &headers, &body).await
    }

    /// One request, from connect to decoded reply. Records any observed provider usage in
    /// `attempt_usage` even when the stream fails partway through.
    async fn attempt(
        &self,
        body: &Value,
        conversation: &Conversation,
        attempt_usage: &mut Usage,
        emit: EventSink<'_>,
    ) -> Result<DecodedTurn, ProviderError> {
        // Only a first request shares its prefix; later ones extend an entry this session wrote.
        let mut lease = match &self.fanout {
            Some(fanout) if conversation.request_ends().is_empty() => {
                fanout
                    .enter(self.prefix_key(conversation), &self.caps)
                    .await
            }
            _ => None,
        };
        let mut watch = StallWatch::new(self.config.stall_timeout);
        let mut response = watch
            .guard(self.post(body, &conversation.session_id))
            .await??;
        if !(200..300).contains(&response.status) {
            let detail = watch
                .guard(response.body.collect(MAX_ERROR_BODY_BYTES))
                .await
                .unwrap_or_default();
            return Err(classify_status(
                response.status,
                &detail,
                requested_delay(&response),
            ));
        }
        let mut decoder: Box<dyn TurnDecoder> = match self.config.provider {
            ProviderKind::OpenAiResponses => Box::new(openai::Decoder::default()),
            ProviderKind::AnthropicMessages => Box::new(anthropic::Decoder::default()),
            ProviderKind::Gemini => Box::new(gemini::Decoder::default()),
        };
        let json_body = response
            .header(CONTENT_TYPE.as_str())
            .is_some_and(|kind| kind.starts_with("application/json"));
        if json_body {
            let bytes = watch
                .guard(response.body.collect(MAX_JSON_BODY_BYTES))
                .await?;
            let payload: Value = serde_json::from_slice(&bytes)
                .map_err(|_| ProviderError::Interrupted("malformed response body"))?;
            if let Some(error) = ErrorInfo::from_payload(&payload) {
                decoder.observe_error_usage(&payload);
                *attempt_usage = decoder.usage();
                return Err(error.into_stream_error());
            }
            if let Some(lease) = lease.take() {
                lease.mark_warm();
            }
            emit(StreamEvent::Started);
            decoder.on_frame(&payload, emit);
            *attempt_usage = decoder.usage();
            return decoder.finish();
        }

        let mut sse = SseDecoder::default();
        let mut started = false;
        loop {
            let chunk = watch
                .guard(response.body.chunk())
                .await?
                .map_err(|_| ProviderError::Interrupted("connection lost"))?;
            let Some(chunk) = chunk else {
                *attempt_usage = decoder.usage();
                return decoder.finish();
            };
            for frame in sse.push(&chunk)? {
                if frame.data == "[DONE]" {
                    *attempt_usage = decoder.usage();
                    return decoder.finish();
                }
                let parsed = serde_json::from_str::<Value>(&frame.data);
                if !watch.observe(&frame, parsed.as_ref().unwrap_or(&Value::Null)) {
                    continue;
                }
                let payload =
                    parsed.map_err(|_| ProviderError::Interrupted("malformed stream event"))?;
                if let Some(error) = ErrorInfo::from_payload(&payload) {
                    decoder.observe_error_usage(&payload);
                    *attempt_usage = decoder.usage();
                    return Err(error.into_stream_error());
                }
                if !started {
                    started = true;
                    // A cache entry becomes readable when the reply that wrote it begins.
                    if let Some(lease) = lease.take() {
                        lease.mark_warm();
                    }
                    emit(StreamEvent::Started);
                }
                let progress = decoder.on_frame(&payload, emit);
                *attempt_usage = decoder.usage();
                if progress == Progress::Complete {
                    return decoder.finish();
                }
            }
        }
    }
}

fn secret(value: &str) -> Result<HeaderValue, ProviderError> {
    let mut value = HeaderValue::from_str(value).map_err(|_| {
        ProviderError::InvalidConfig("host credential contains characters HTTP does not allow")
    })?;
    value.set_sensitive(true);
    Ok(value)
}

fn requested_delay(response: &Response) -> Option<Duration> {
    if let Some(value) = response.header("retry-after-ms") {
        return value.trim().parse().ok().map(Duration::from_millis);
    }
    parse_retry_after(
        response.header("retry-after")?,
        response.header(DATE.as_str()),
        SystemTime::now(),
    )
}

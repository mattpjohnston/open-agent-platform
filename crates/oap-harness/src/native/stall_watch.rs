//! Idle limit counted in reply data, so keepalive traffic cannot hide a wedged stream.

use std::future::Future;
use std::time::Duration;

use serde_json::Value;
use tokio::time::Instant;

use super::sse::SseFrame;
use super::types::ProviderError;

/// Fails a stream once no reply data has arrived for the idle limit.
///
/// Received bytes do not move the deadline. Only [`StallWatch::observe`] does, and it ignores SSE
/// comments (which never become frames) and ping or keepalive events.
#[derive(Debug)]
pub struct StallWatch {
    idle: Duration,
    deadline: Instant,
}

impl StallWatch {
    /// Starts the clock.
    pub fn new(idle: Duration) -> Self {
        Self {
            idle,
            deadline: Instant::now() + idle,
        }
    }

    /// Runs one read against the current deadline. Dropping the read aborts it.
    pub async fn guard<F: Future>(&self, read: F) -> Result<F::Output, ProviderError> {
        tokio::time::timeout_at(self.deadline, read)
            .await
            .map_err(|_| ProviderError::Stalled { idle: self.idle })
    }

    /// Resets the clock if `frame` belongs to the reply, and reports whether it does.
    pub fn observe(&mut self, frame: &SseFrame, payload: &Value) -> bool {
        let keepalive = |name: &str| matches!(name, "ping" | "keepalive" | "heartbeat");
        let kind = payload.get("type").and_then(Value::as_str);
        if keepalive(&frame.event) || kind.is_some_and(keepalive) {
            return false;
        }
        self.deadline = Instant::now() + self.idle;
        true
    }
}

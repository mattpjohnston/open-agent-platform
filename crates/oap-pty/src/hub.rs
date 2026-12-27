//! Ephemeral live command stdout/stderr broadcast hub bypassing durable SQLite.

use oap_domain::{CommandOutputStream, ThreadId, TurnId};
use tokio::sync::broadcast;

const DEFAULT_HUB_CAPACITY: usize = 2048;

/// Live ephemeral command stdout/stderr chunk routed straight to subscribed WebSocket clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutputChunk {
    /// Owning thread identifier.
    pub thread_id: ThreadId,
    /// Owning turn identifier.
    pub turn_id: TurnId,
    /// Output stream (`stdout` or `stderr`).
    pub stream: CommandOutputStream,
    /// UTF-8 output chunk.
    pub data: String,
}

/// Broadcast fan-out hub for ephemeral live command output (never persisted to SQLite).
#[derive(Debug, Clone)]
pub struct CommandOutputHub {
    tx: broadcast::Sender<CommandOutputChunk>,
}

impl Default for CommandOutputHub {
    fn default() -> Self {
        Self::new(DEFAULT_HUB_CAPACITY)
    }
}

impl CommandOutputHub {
    /// Creates a new [`CommandOutputHub`] with bounded broadcast channel capacity.
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    /// Publishes an ephemeral output chunk to active subscribers (no-op when none are connected).
    pub fn publish(&self, chunk: CommandOutputChunk) -> usize {
        if self.tx.receiver_count() == 0 {
            return 0;
        }
        self.tx.send(chunk).unwrap_or(0)
    }

    /// Subscribes to live command output chunks.
    pub fn subscribe(&self) -> broadcast::Receiver<CommandOutputChunk> {
        self.tx.subscribe()
    }

    /// Returns the number of currently active subscribers.
    pub fn subscriber_count(&self) -> usize {
        self.tx.receiver_count()
    }
}

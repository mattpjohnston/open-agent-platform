//! Single-encode WebSocket broadcast fan-out hub with per-client bounded queues and slow-consumer
//! isolation (closing lagging readers with WebSocket close code `4008` `slow_consumer_lagged`).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use oap_domain::{EventEnvelope, PtyId, RpcErrorCode, ThreadId};
use oap_protocol::{CommandOutputFrame, PtyErrorOp, PtyOutputFrame, ServerFrame, TurnDeltaFrame};
use tokio::sync::{mpsc, oneshot};

/// Default bounded per-client outbound frame queue capacity (`PROTOCOL.md` Section 7.2).
pub const DEFAULT_PER_CLIENT_QUEUE_CAPACITY: usize = 1024;

/// Registered WebSocket client handle receiving pre-encoded frames and lag notifications.
#[derive(Debug)]
pub struct ClientHandle {
    /// Unique connection identifier.
    pub client_id: u64,
    /// Bounded outbound JSON text frame receiver.
    pub rx: mpsc::Receiver<Arc<str>>,
    /// Fired immediately (non-blocking) if this client's outbound queue overflows.
    pub lagged_rx: oneshot::Receiver<()>,
}

struct SubscriberEntry {
    tx: mpsc::Sender<Arc<str>>,
    lagged_tx: Option<oneshot::Sender<()>>,
    subscribed_global: bool,
    subscribed_threads: HashSet<ThreadId>,
    /// Subscribed PTYs mapped to their `scrollback_seq` watermark (only `seq > watermark` forwarded).
    subscribed_ptys: HashMap<PtyId, u64>,
}

/// Single-encode fan-out hub isolating healthy clients from slow consumers.
pub struct BroadcastHub {
    next_id: AtomicU64,
    queue_capacity: usize,
    subscribers: Mutex<HashMap<u64, SubscriberEntry>>,
}

impl std::fmt::Debug for BroadcastHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BroadcastHub")
            .field("queue_capacity", &self.queue_capacity)
            .field("client_count", &self.client_count())
            .finish_non_exhaustive()
    }
}

impl Default for BroadcastHub {
    fn default() -> Self {
        Self::new(DEFAULT_PER_CLIENT_QUEUE_CAPACITY)
    }
}

impl BroadcastHub {
    /// Creates a new [`BroadcastHub`] with explicit per-client bounded queue capacity.
    pub fn new(queue_capacity: usize) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            queue_capacity: queue_capacity.max(1),
            subscribers: Mutex::new(HashMap::new()),
        }
    }

    /// Registers a newly connected WebSocket client.
    pub fn register(&self) -> ClientHandle {
        let client_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(self.queue_capacity);
        let (lagged_tx, lagged_rx) = oneshot::channel();
        if let Ok(mut map) = self.subscribers.lock() {
            map.insert(
                client_id,
                SubscriberEntry {
                    tx,
                    lagged_tx: Some(lagged_tx),
                    subscribed_global: false,
                    subscribed_threads: HashSet::new(),
                    subscribed_ptys: HashMap::new(),
                },
            );
        }
        ClientHandle {
            client_id,
            rx,
            lagged_rx,
        }
    }

    /// Removes a disconnected client from the hub.
    pub fn unregister(&self, client_id: u64) {
        if let Ok(mut map) = self.subscribers.lock() {
            map.remove(&client_id);
        }
    }

    /// Disconnects all registered subscribers during graceful server shutdown.
    pub fn close_all(&self) {
        if let Ok(mut map) = self.subscribers.lock() {
            map.clear();
        }
    }

    /// Marks `client_id` subscribed to the global shell event stream and optionally `thread_id`.
    pub fn subscribe(&self, client_id: u64, thread_id: Option<ThreadId>) {
        if let Ok(mut map) = self.subscribers.lock()
            && let Some(entry) = map.get_mut(&client_id)
        {
            entry.subscribed_global = true;
            if let Some(tid) = thread_id {
                entry.subscribed_threads.insert(tid);
            }
        }
    }

    /// Removes a thread subscription, or clears all subscriptions when `thread_id` is `None`.
    pub fn unsubscribe(&self, client_id: u64, thread_id: Option<&ThreadId>) {
        if let Ok(mut map) = self.subscribers.lock()
            && let Some(entry) = map.get_mut(&client_id)
        {
            if let Some(tid) = thread_id {
                entry.subscribed_threads.remove(tid);
            } else {
                entry.subscribed_global = false;
                entry.subscribed_threads.clear();
            }
        }
    }

    /// Subscribes `client_id` to ephemeral output frames for `pty_id` strictly after
    /// `scrollback_seq` (`frame.seq > scrollback_seq`).
    pub fn subscribe_pty(&self, client_id: u64, pty_id: PtyId, scrollback_seq: u64) {
        if let Ok(mut map) = self.subscribers.lock()
            && let Some(entry) = map.get_mut(&client_id)
        {
            entry.subscribed_ptys.insert(pty_id, scrollback_seq);
        }
    }

    /// Sends a pre-encoded direct frame (`connected`, `rpc_result`, `snapshot`, `pong`) to one client.
    pub fn send_direct(&self, client_id: u64, frame: &ServerFrame) -> bool {
        let Ok(json) = serde_json::to_string(frame) else {
            return false;
        };
        let encoded: Arc<str> = Arc::from(json);
        let Ok(mut map) = self.subscribers.lock() else {
            return false;
        };
        let Some(entry) = map.get_mut(&client_id) else {
            return false;
        };
        match entry.tx.try_send(encoded) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                if let Some(mut dropped) = map.remove(&client_id)
                    && let Some(lag_tx) = dropped.lagged_tx.take()
                {
                    let _ = lag_tx.send(());
                }
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                map.remove(&client_id);
                false
            }
        }
    }

    /// Encodes a durable [`EventEnvelope`] **once** into `Arc<str>` (skipping serialization when
    /// zero clients are subscribed) and fans out via non-blocking `try_send`.
    ///
    /// Any lagging client whose bounded queue overflows is immediately evicted and signaled to
    /// close with WebSocket code `4008` (`slow_consumer_lagged`).
    pub fn broadcast_event(&self, envelope: &EventEnvelope) -> usize {
        self.fan_out(
            |entry| entry.subscribed_global || !entry.subscribed_threads.is_empty(),
            || ServerFrame::Event(Box::new(envelope.clone())),
        )
    }

    /// Encodes an ephemeral [`CommandOutputFrame`] **once** into `Arc<str>` and fans out to
    /// clients subscribed to `frame.thread_id` (or global subscribers).
    pub fn broadcast_command_output(&self, frame: &CommandOutputFrame) -> usize {
        let tid = &frame.thread_id;
        self.fan_out(
            |entry| entry.subscribed_threads.contains(tid) || entry.subscribed_global,
            || ServerFrame::CommandOutput(frame.clone()),
        )
    }

    /// Encodes an ephemeral [`TurnDeltaFrame`] **once** into `Arc<str>` and routes strictly to
    /// clients subscribed to `frame.thread_id` (or global subscribers that have set no thread
    /// filter), preventing cross-thread delta spam.
    pub fn broadcast_turn_delta(&self, frame: &TurnDeltaFrame) -> usize {
        let tid = &frame.thread_id;
        self.fan_out(
            |entry| {
                entry.subscribed_threads.contains(tid)
                    || (entry.subscribed_global && entry.subscribed_threads.is_empty())
            },
            || ServerFrame::TurnDelta(frame.clone()),
        )
    }

    /// Encodes an ephemeral [`PtyOutputFrame`] **once** into `Arc<str>` and fans out to clients
    /// subscribed to `frame.pty_id` whose `scrollback_seq` watermark is strictly below `frame.seq`.
    pub fn broadcast_pty_output(&self, frame: &PtyOutputFrame) -> usize {
        let pty_id = &frame.pty_id;
        let seq = frame.seq;
        self.fan_out(
            |entry| {
                entry
                    .subscribed_ptys
                    .get(pty_id)
                    .is_some_and(|&watermark| seq > watermark)
            },
            || ServerFrame::PtyOutput(frame.clone()),
        )
    }

    /// Notifies every client subscribed to any PTY that the server-side PTY output broadcast
    /// lagged and dropped `skipped` events, signaling that a fresh `pty.attach` is required.
    pub fn broadcast_pty_lagged(&self, skipped: u64) -> usize {
        let targets: Vec<(u64, Vec<PtyId>)> = {
            let Ok(map) = self.subscribers.lock() else {
                return 0;
            };
            map.iter()
                .filter(|(_, entry)| !entry.subscribed_ptys.is_empty())
                .map(|(&id, entry)| {
                    (
                        id,
                        entry.subscribed_ptys.keys().cloned().collect::<Vec<_>>(),
                    )
                })
                .collect()
        };

        let mut sent = 0usize;
        for (client_id, pty_ids) in targets {
            for pty_id in pty_ids {
                let frame = ServerFrame::PtyError {
                    pty_id,
                    operation: PtyErrorOp::Stream,
                    code: RpcErrorCode::RateLimited,
                    message: format!(
                        "PTY output lagged ({skipped} events dropped); reattach required"
                    ),
                };
                if self.send_direct(client_id, &frame) {
                    sent += 1;
                }
            }
        }
        sent
    }

    /// Returns the count of currently connected WebSocket clients.
    pub fn client_count(&self) -> usize {
        self.subscribers.lock().map_or(0, |m| m.len())
    }

    fn fan_out<F, B>(&self, predicate: F, build_frame: B) -> usize
    where
        F: Fn(&SubscriberEntry) -> bool,
        B: FnOnce() -> ServerFrame,
    {
        let Ok(mut map) = self.subscribers.lock() else {
            return 0;
        };

        let target_ids: Vec<u64> = map
            .iter()
            .filter_map(|(&id, entry)| predicate(entry).then_some(id))
            .collect();
        if target_ids.is_empty() {
            return 0;
        }

        // Single JSON serialization shared via Arc<str> across every matching subscriber.
        let Ok(json) = serde_json::to_string(&build_frame()) else {
            return 0;
        };
        let encoded: Arc<str> = Arc::from(json);

        let mut delivered = 0usize;
        let mut to_evict_lagged = Vec::new();
        let mut to_evict_closed = Vec::new();

        for id in target_ids {
            if let Some(entry) = map.get(&id) {
                match entry.tx.try_send(Arc::clone(&encoded)) {
                    Ok(()) => delivered += 1,
                    Err(mpsc::error::TrySendError::Full(_)) => to_evict_lagged.push(id),
                    Err(mpsc::error::TrySendError::Closed(_)) => to_evict_closed.push(id),
                }
            }
        }

        for id in to_evict_closed {
            map.remove(&id);
        }
        for id in to_evict_lagged {
            if let Some(mut entry) = map.remove(&id)
                && let Some(lag_tx) = entry.lagged_tx.take()
            {
                let _ = lag_tx.send(());
            }
        }

        delivered
    }
}

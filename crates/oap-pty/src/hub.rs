//! Ephemeral live command stdout/stderr broadcast hub bypassing durable `SQLite`, with
//! OMP-style bounded spill (`3 MiB` head + `13 MiB` rolling tail, `G-29`).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use oap_domain::{CommandOutputStream, ThreadId, TurnId};
use tokio::sync::broadcast;

const DEFAULT_HUB_CAPACITY: usize = 2048;
const MAX_TRACKED_SPILL_STREAMS: usize = 64;

/// Default head byte budget preserved verbatim before rolling-tail truncation (`3 MiB`, `G-29`).
pub const DEFAULT_HEAD_SPILL_BYTES: usize = 3 * 1024 * 1024;

/// Default rolling-tail byte budget retained after the head budget fills (`13 MiB`, `G-29`).
pub const DEFAULT_TAIL_SPILL_BYTES: usize = 13 * 1024 * 1024;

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

/// Bounded `head + rolling-tail` spill buffer enforcing `G-29` (`3 MiB` head + `13 MiB` tail by
/// default) with an explicit truncation marker when exceeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedSpillBuffer {
    head_budget: usize,
    tail_budget: usize,
    head: Vec<u8>,
    tail: VecDeque<u8>,
    truncated_bytes: u64,
}

impl BoundedSpillBuffer {
    /// Creates a new [`BoundedSpillBuffer`] with explicit `head_budget` and `tail_budget` in bytes.
    pub const fn new(head_budget: usize, tail_budget: usize) -> Self {
        Self {
            head_budget,
            tail_budget,
            head: Vec::new(),
            tail: VecDeque::new(),
            truncated_bytes: 0,
        }
    }

    /// Appends raw bytes, preserving up to `head_budget` leading bytes and `tail_budget` trailing
    /// bytes. Returns the number of bytes dropped during this push.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> usize {
        let head_rem = self.head_budget.saturating_sub(self.head.len());
        let head_take = head_rem.min(bytes.len());
        if head_take > 0 {
            self.head.extend_from_slice(&bytes[..head_take]);
        }
        let rest = &bytes[head_take..];
        if rest.is_empty() {
            return 0;
        }
        if self.tail_budget == 0 {
            let dropped = rest.len();
            self.truncated_bytes = self
                .truncated_bytes
                .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
            return dropped;
        }
        if rest.len() >= self.tail_budget {
            let dropped = self
                .tail
                .len()
                .saturating_add(rest.len().saturating_sub(self.tail_budget));
            self.tail.clear();
            let keep_start = rest.len().saturating_sub(self.tail_budget);
            self.tail.extend(&rest[keep_start..]);
            self.truncated_bytes = self
                .truncated_bytes
                .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
            return dropped;
        }

        let total = self.tail.len().saturating_add(rest.len());
        let dropped = total.saturating_sub(self.tail_budget);
        if dropped > 0 {
            let _ = self.tail.drain(..dropped);
            self.truncated_bytes = self
                .truncated_bytes
                .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
        }
        self.tail.extend(rest);
        dropped
    }

    /// Returns `true` if any middle bytes were dropped due to exceeding `head + tail` budget.
    pub const fn is_truncated(&self) -> bool {
        self.truncated_bytes > 0
    }

    /// Returns the total number of dropped middle bytes.
    pub const fn truncated_bytes(&self) -> u64 {
        self.truncated_bytes
    }

    /// Returns the total retained bytes currently held across head and rolling tail.
    pub fn retained_len(&self) -> usize {
        self.head.len().saturating_add(self.tail.len())
    }

    /// Renders retained UTF-8 text, inserting an explicit truncation marker between head and
    /// rolling tail when output exceeded the configured budget.
    pub fn render(&self) -> String {
        if !self.is_truncated() {
            let mut combined = Vec::with_capacity(self.retained_len());
            combined.extend_from_slice(&self.head);
            combined.extend(self.tail.iter().copied());
            return String::from_utf8_lossy(&combined).into_owned();
        }
        let head_str = lossy_utf8_trim_trailing_incomplete(&self.head);
        let tail_bytes: Vec<u8> = self.tail.iter().copied().collect();
        let tail_str = lossy_utf8_trim_leading_continuation(&tail_bytes);
        format!(
            "{head_str}{}{tail_str}",
            format_truncation_marker(self.truncated_bytes)
        )
    }
}

fn format_truncation_marker(dropped_bytes: u64) -> String {
    format!("\n... [oap: {dropped_bytes} bytes truncated; preserved head + rolling tail] ...\n")
}

fn lossy_utf8_trim_trailing_incomplete(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(valid) => valid.to_owned(),
        Err(err) => {
            if err.error_len().is_none() {
                let prefix = &bytes[..err.valid_up_to()];
                String::from_utf8_lossy(prefix).into_owned()
            } else {
                String::from_utf8_lossy(bytes).into_owned()
            }
        }
    }
}

fn lossy_utf8_trim_leading_continuation(bytes: &[u8]) -> String {
    let mut start = 0usize;
    while start < bytes.len() && start < 3 && (bytes[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

type SpillKey = (ThreadId, TurnId, CommandOutputStream);

#[derive(Debug)]
struct SpillEntry {
    buffer: BoundedSpillBuffer,
    marker_announced: bool,
}

#[derive(Debug, Default)]
struct SpillRegistry {
    order: VecDeque<SpillKey>,
    entries: HashMap<SpillKey, SpillEntry>,
    retired: VecDeque<(ThreadId, TurnId)>,
}

impl SpillRegistry {
    fn get_or_insert_mut(
        &mut self,
        key: SpillKey,
        head_budget: usize,
        tail_budget: usize,
    ) -> &mut SpillEntry {
        if !self.entries.contains_key(&key) {
            if self.order.len() >= MAX_TRACKED_SPILL_STREAMS
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
            }
            self.order.push_back(key.clone());
            self.entries.insert(
                key.clone(),
                SpillEntry {
                    buffer: BoundedSpillBuffer::new(head_budget, tail_budget),
                    marker_announced: false,
                },
            );
        }
        self.entries.entry(key).or_insert_with(|| SpillEntry {
            buffer: BoundedSpillBuffer::new(head_budget, tail_budget),
            marker_announced: false,
        })
    }

    fn clear_turn(&mut self, thread_id: &ThreadId, turn_id: &TurnId) {
        if self.retired.len() == MAX_TRACKED_SPILL_STREAMS {
            self.retired.pop_front();
        }
        self.retired.push_back((thread_id.clone(), turn_id.clone()));
        self.order
            .retain(|(tid, turn, _)| !(tid == thread_id && turn == turn_id));
        self.entries
            .retain(|(tid, turn, _), _| !(tid == thread_id && turn == turn_id));
    }
}

/// Broadcast fan-out hub for ephemeral live command output (never persisted to `SQLite`) with
/// bounded `3 MiB` head + `13 MiB` rolling-tail spill protection (`G-29`).
#[derive(Debug, Clone)]
pub struct CommandOutputHub {
    tx: broadcast::Sender<CommandOutputChunk>,
    head_budget: usize,
    tail_budget: usize,
    spills: Arc<Mutex<SpillRegistry>>,
}

impl Default for CommandOutputHub {
    fn default() -> Self {
        Self::new(DEFAULT_HUB_CAPACITY)
    }
}

impl CommandOutputHub {
    /// Creates a new [`CommandOutputHub`] with bounded broadcast channel capacity and default
    /// `3 MiB` head + `13 MiB` rolling-tail spill budgets.
    pub fn new(capacity: usize) -> Self {
        Self::with_spill_limits(capacity, DEFAULT_HEAD_SPILL_BYTES, DEFAULT_TAIL_SPILL_BYTES)
    }

    /// Creates a new [`CommandOutputHub`] with explicit head and rolling-tail spill byte budgets.
    pub fn with_spill_limits(capacity: usize, head_bytes: usize, tail_bytes: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self {
            tx,
            head_budget: head_bytes,
            tail_budget: tail_bytes,
            spills: Arc::new(Mutex::new(SpillRegistry::default())),
        }
    }

    /// Publishes an ephemeral output chunk to active subscribers while enforcing the bounded
    /// `head + rolling-tail` spill budget (`no-op` send when zero subscribers are connected).
    pub fn publish(&self, mut chunk: CommandOutputChunk) -> usize {
        let total_budget = self.head_budget.saturating_add(self.tail_budget);
        if let Ok(mut reg) = self.spills.lock() {
            // A late steer diagnostic can reach subscribers after the turn has retired.
            let retired = reg
                .retired
                .iter()
                .any(|(thread, turn)| thread == &chunk.thread_id && turn == &chunk.turn_id);
            let key = (chunk.thread_id.clone(), chunk.turn_id.clone(), chunk.stream);
            let mut transient = SpillEntry {
                buffer: BoundedSpillBuffer::new(self.head_budget, self.tail_budget),
                marker_announced: false,
            };
            let entry = if retired {
                &mut transient
            } else {
                reg.get_or_insert_mut(key, self.head_budget, self.tail_budget)
            };
            let dropped = entry.buffer.push_bytes(chunk.data.as_bytes());
            if chunk.data.len() > total_budget {
                chunk.data = entry.buffer.render();
                entry.marker_announced = true;
            } else if dropped > 0 && !entry.marker_announced {
                let marker = format_truncation_marker(entry.buffer.truncated_bytes());
                chunk.data = format!("{marker}{}", chunk.data);
                entry.marker_announced = true;
            }
        }
        if self.tx.receiver_count() == 0 {
            return 0;
        }
        self.tx.send(chunk).unwrap_or(0)
    }

    /// Returns the bounded `head + rolling-tail` snapshot accumulated for `(thread_id, turn_id, stream)`.
    pub fn snapshot(
        &self,
        thread_id: &ThreadId,
        turn_id: &TurnId,
        stream: CommandOutputStream,
    ) -> Option<String> {
        let key = (thread_id.clone(), turn_id.clone(), stream);
        self.spills
            .lock()
            .ok()
            .and_then(|reg| reg.entries.get(&key).map(|entry| entry.buffer.render()))
    }

    /// Clears retained spill buffers for a completed turn.
    pub fn clear_turn(&self, thread_id: &ThreadId, turn_id: &TurnId) {
        if let Ok(mut reg) = self.spills.lock() {
            reg.clear_turn(thread_id, turn_id);
        }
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

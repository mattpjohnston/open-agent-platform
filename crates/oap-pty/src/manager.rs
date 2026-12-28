//! Interactive `portable-pty` session manager with non-blocking per-PTY writer threads,
//! bounded scrollback reattach, clean child teardown, and `command_id` dedup.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use oap_domain::{CommandId, PtyId, PtyPurpose, RpcErrorCode, ThreadId, WorkspaceId};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use thiserror::Error;
use tokio::sync::broadcast;

/// Minimum allowed PTY terminal dimension (columns or rows).
pub const PTY_DIM_MIN: u16 = 1;

/// Maximum allowed PTY terminal dimension (columns or rows).
pub const PTY_DIM_MAX: u16 = 1000;

const DEFAULT_OUTPUT_BROADCAST_CAPACITY: usize = 2048;
const MAX_SCROLLBACK_BYTES: usize = 64 * 1024;
const MAX_CACHED_RECEIPTS: usize = 1024;
const MAX_CLOSED_SESSIONS: usize = 128;
const PER_PTY_WRITE_QUEUE_CAPACITY: usize = 64;
const PTY_READER_CHANNEL_CAPACITY: usize = 64;
const PTY_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
const PTY_COALESCE_WINDOW: Duration = Duration::from_millis(4);
const PTY_COALESCE_IDLE_GAP: Duration = Duration::from_millis(20);
const PTY_COALESCE_SINGLE_KEY_MAX_BYTES: usize = 64;
const PTY_COALESCE_MAX_BYTES: usize = 16 * 1024;

/// Typed errors returned by [`PtyManager`].
#[derive(Debug, Error)]
pub enum PtyError {
    /// Requested terminal dimensions fell outside `1..=1000`.
    #[error("pty dimensions out of range ({min}..={max})")]
    InvalidDimensions {
        /// Minimum allowed value.
        min: u16,
        /// Maximum allowed value.
        max: u16,
    },
    /// Workspace working directory does not exist or is not a directory.
    #[error("pty working directory does not exist")]
    InvalidWorkingDir,
    /// Referenced PTY session does not exist or already closed.
    #[error("pty session not found")]
    NotFound,
    /// `CommandId` was reused with conflicting parameters.
    #[error("command_id reused with conflicting pty parameters")]
    IdempotencyConflict,
    /// Target PTY's bounded stdin writer queue is full (child is stalled reading stdin).
    #[error("pty input queue full; child is not consuming input")]
    InputBufferFull,
    /// Failed to allocate or interact with the OS PTY subsystem.
    #[error("pty operation failed: {0}")]
    Runtime(String),
    /// Internal lock error.
    #[error("pty manager state lock poisoned")]
    LockPoisoned,
}

impl PtyError {
    /// Maps this error to its canonical wire [`RpcErrorCode`].
    pub const fn rpc_code(&self) -> RpcErrorCode {
        match self {
            Self::InvalidDimensions { .. } | Self::InvalidWorkingDir => RpcErrorCode::InvalidParams,
            Self::NotFound => RpcErrorCode::NotFound,
            Self::IdempotencyConflict => RpcErrorCode::Conflict,
            Self::InputBufferFull => RpcErrorCode::RateLimited,
            Self::Runtime(_) | Self::LockPoisoned => RpcErrorCode::InternalError,
        }
    }
}

/// Request to spawn an interactive PTY session bound to a workspace directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyOpenRequest {
    /// Optional client idempotency key deduplicated in memory.
    pub command_id: Option<CommandId>,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    pub thread_id: Option<ThreadId>,
    /// Working directory where the shell starts.
    pub cwd: PathBuf,
    /// Initial terminal columns (`1..=1000`).
    pub cols: u16,
    /// Initial terminal rows (`1..=1000`).
    pub rows: u16,
    /// Optional shell executable override.
    pub shell: Option<String>,
}

/// Builds a hardened [`CommandBuilder`] for a PTY shell, setting `TERM` and stripping
/// `OAP_AUTH_TOKEN` (so interactive shells never inherit server credentials) and `VTE_VERSION`
/// (preventing nested TUIs from misdetecting host VTE terminal capabilities).
pub fn build_pty_command(shell_bin: &str, cwd: &Path) -> CommandBuilder {
    build_pty_command_with_args(shell_bin, &[], cwd)
}

/// Builds a hardened [`CommandBuilder`] for an explicit executable and argv slice (zero shell
/// interpolation), preserving `TERM=xterm-256color` and stripping `OAP_AUTH_TOKEN`/`VTE_VERSION`.
pub fn build_pty_command_with_args(program: &str, args: &[String], cwd: &Path) -> CommandBuilder {
    let mut cmd = CommandBuilder::new(program);
    for arg in args {
        cmd.arg(arg);
    }
    cmd.cwd(cwd);
    cmd.env("TERM", "xterm-256color");
    cmd.env_remove("OAP_AUTH_TOKEN");
    cmd.env_remove("VTE_VERSION");
    cmd
}

/// Metadata returned when opening a PTY session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyOpenResponse {
    /// Allocated PTY session identifier.
    pub pty_id: PtyId,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    pub thread_id: Option<ThreadId>,
    /// Discriminator separating operator shell PTYs from thread-attached agent PTYs.
    pub purpose: PtyPurpose,
    /// Active columns.
    pub cols: u16,
    /// Active rows.
    pub rows: u16,
    /// Captured UTF-8 scrollback at open time (empty on fresh open before reader starts).
    pub scrollback: String,
    /// Per-PTY monotonic output sequence watermark at open time (`0` before any output).
    pub scrollback_seq: u64,
}

/// Summary metadata for an active or recently closed PTY session (`pty.list`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtySessionSummary {
    /// Interactive PTY session identifier.
    pub pty_id: PtyId,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    pub thread_id: Option<ThreadId>,
    /// Discriminator separating operator shell PTYs from thread-attached agent PTYs.
    pub purpose: PtyPurpose,
    /// Current terminal columns.
    pub cols: u16,
    /// Current terminal rows.
    pub rows: u16,
    /// True once the child shell has exited or been closed.
    pub closed: bool,
    /// Process exit code once closed, if available.
    pub exit_code: Option<i32>,
}

/// Reattach snapshot returned by [`PtyManager::attach`] and [`PtyManager::attach_and_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyAttachInfo {
    /// Interactive PTY session identifier.
    pub pty_id: PtyId,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    pub thread_id: Option<ThreadId>,
    /// Discriminator separating operator shell PTYs from thread-attached agent PTYs.
    pub purpose: PtyPurpose,
    /// Bounded UTF-8 scrollback captured so far.
    pub scrollback: String,
    /// Highest per-PTY monotonic sequence number included in `scrollback`; live events with
    /// `seq <= scrollback_seq` can be skipped without losing a byte.
    pub scrollback_seq: u64,
    /// True once the child shell has exited or been closed.
    pub closed: bool,
    /// Process exit code once closed, if available.
    pub exit_code: Option<i32>,
}

/// Ephemeral PTY output event delivered to subscribed WebSocket clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyOutputEvent {
    /// Source PTY session identifier.
    pub pty_id: PtyId,
    /// Strictly monotonic per-PTY output chunk sequence number (`1, 2, ...`).
    pub seq: u64,
    /// UTF-8 output chunk.
    pub data: String,
    /// `true` once the child shell has exited or been closed.
    pub closed: bool,
    /// Optional process exit code once closed.
    pub exit_code: Option<i32>,
}

#[derive(Debug, Default)]
struct ScrollbackState {
    drain_deadline: Option<Instant>,
    bytes: Vec<u8>,
    output_seq: u64,
    closed: bool,
    exit_code: Option<i32>,
}

struct PtySession {
    workspace_id: WorkspaceId,
    thread_id: Option<ThreadId>,
    purpose: PtyPurpose,
    cols: u16,
    rows: u16,
    master: Box<dyn MasterPty + Send>,
    write_tx: Option<SyncSender<Vec<u8>>>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
    scrollback: Arc<Mutex<ScrollbackState>>,
    drained: Arc<Condvar>,
    pid: Option<u32>,
}

impl PtySession {
    fn summary(&self, pty_id: &PtyId) -> PtySessionSummary {
        PtySessionSummary {
            pty_id: pty_id.clone(),
            workspace_id: self.workspace_id.clone(),
            thread_id: self.thread_id.clone(),
            purpose: self.purpose,
            cols: self.cols,
            rows: self.rows,
            closed: false,
            exit_code: None,
        }
    }

    fn shutdown(&mut self) -> Option<i32> {
        // Drop write sender immediately so the dedicated writer thread stops accepting input.
        self.write_tx.take();
        shutdown_child(&self.child)
    }
}

fn shutdown_child(child_arc: &Arc<Mutex<Box<dyn Child + Send + Sync>>>) -> Option<i32> {
    let mut exit_code = None;
    if let Ok(mut child) = child_arc.lock() {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = i32::try_from(status.exit_code()).ok();
            }
            Ok(None) => {
                let _ = child.kill();
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            exit_code = i32::try_from(status.exit_code()).ok();
                            break;
                        }
                        Err(_) => break,
                        Ok(None) => {
                            if Instant::now() >= deadline {
                                let _ = child.kill();
                                if let Ok(status) = child.wait() {
                                    exit_code = i32::try_from(status.exit_code()).ok();
                                }
                                break;
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            }
            Err(_) => {}
        }
    }
    exit_code
}

impl Drop for PtySession {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[derive(Debug, Clone)]
struct ClosedPtyRecord {
    summary: PtySessionSummary,
    scrollback: String,
    scrollback_seq: u64,
}

#[derive(Default)]
struct ClosedHistory {
    order: VecDeque<PtyId>,
    entries: HashMap<PtyId, ClosedPtyRecord>,
}

impl ClosedHistory {
    fn record(&mut self, summary: PtySessionSummary, scrollback: String, scrollback_seq: u64) {
        let id = summary.pty_id.clone();
        if !self.entries.contains_key(&id) {
            if self.order.len() >= MAX_CLOSED_SESSIONS
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
            }
            self.order.push_back(id.clone());
        }
        self.entries.insert(
            id,
            ClosedPtyRecord {
                summary,
                scrollback,
                scrollback_seq,
            },
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CachedPtyReceipt {
    Open {
        fingerprint: String,
        response: PtyOpenResponse,
    },
    Close {
        pty_id: PtyId,
        closed: bool,
    },
}

struct ReceiptCache {
    order: VecDeque<CommandId>,
    entries: HashMap<CommandId, CachedPtyReceipt>,
}

impl ReceiptCache {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    fn get(&self, id: &CommandId) -> Option<&CachedPtyReceipt> {
        self.entries.get(id)
    }

    fn insert(&mut self, id: CommandId, receipt: CachedPtyReceipt) {
        if !self.entries.contains_key(&id) {
            if self.order.len() >= MAX_CACHED_RECEIPTS
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
            }
            self.order.push_back(id.clone());
        }
        self.entries.insert(id, receipt);
    }
}

/// Manages active `portable-pty` sessions with isolated non-blocking writer threads and clean
/// child teardown on close or drop.
pub struct PtyManager {
    sessions: Arc<Mutex<HashMap<PtyId, PtySession>>>,
    closed_history: Arc<Mutex<ClosedHistory>>,
    receipts: Mutex<ReceiptCache>,
    output_tx: broadcast::Sender<PtyOutputEvent>,
}

impl std::fmt::Debug for PtyManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtyManager")
            .field("active_sessions", &self.active_count())
            .finish_non_exhaustive()
    }
}

impl Default for PtyManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PtyManager {
    /// Creates a new [`PtyManager`].
    pub fn new() -> Self {
        let (output_tx, _) = broadcast::channel(DEFAULT_OUTPUT_BROADCAST_CAPACITY);
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            closed_history: Arc::new(Mutex::new(ClosedHistory::default())),
            receipts: Mutex::new(ReceiptCache::new()),
            output_tx,
        }
    }

    /// Subscribes to ephemeral [`PtyOutputEvent`] frames from all managed PTY sessions.
    pub fn subscribe(&self) -> broadcast::Receiver<PtyOutputEvent> {
        self.output_tx.subscribe()
    }

    /// Returns the number of currently active PTY sessions.
    pub fn active_count(&self) -> usize {
        self.sessions.lock().map_or(0, |m| m.len())
    }

    /// Returns `true` when at least one PTY session is currently active.
    pub fn has_active_sessions(&self) -> bool {
        self.active_count() > 0
    }

    /// Returns the OS process ID of an active PTY session if known.
    pub fn process_id(&self, pty_id: &PtyId) -> Option<u32> {
        self.sessions
            .lock()
            .ok()
            .and_then(|m| m.get(pty_id).and_then(|s| s.pid))
    }

    /// Returns a UTF-8 snapshot of the session's bounded scrollback buffer.
    pub fn scrollback(&self, pty_id: &PtyId) -> Option<String> {
        let active_buf = self
            .sessions
            .lock()
            .ok()
            .and_then(|g| g.get(pty_id).map(|s| Arc::clone(&s.scrollback)));
        if let Some(buf) = active_buf {
            let state = buf.lock().ok()?;
            return Some(String::from_utf8_lossy(&state.bytes).into_owned());
        }
        self.closed_history
            .lock()
            .ok()
            .and_then(|h| h.entries.get(pty_id).map(|r| r.scrollback.clone()))
    }

    /// Atomically subscribes to the live PTY broadcast channel AND captures the session's
    /// `(scrollback, scrollback_seq, closed, exit_code)` snapshot under the same scrollback mutex
    /// so zero output bytes can be lost or misordered across the snapshot-to-live handoff.
    pub fn attach_and_snapshot(
        &self,
        pty_id: &PtyId,
    ) -> Result<(PtyAttachInfo, broadcast::Receiver<PtyOutputEvent>), PtyError> {
        let active_meta = {
            let guard = self.sessions.lock().map_err(|_| PtyError::LockPoisoned)?;
            guard.get(pty_id).map(|s| {
                (
                    s.workspace_id.clone(),
                    s.thread_id.clone(),
                    s.purpose,
                    Arc::clone(&s.scrollback),
                )
            })
        };

        if let Some((workspace_id, thread_id, purpose, scrollback_arc)) = active_meta {
            let state = scrollback_arc.lock().map_err(|_| PtyError::LockPoisoned)?;
            let rx = self.output_tx.subscribe();
            let info = PtyAttachInfo {
                pty_id: pty_id.clone(),
                workspace_id,
                thread_id,
                purpose,
                scrollback: String::from_utf8_lossy(&state.bytes).into_owned(),
                scrollback_seq: state.output_seq,
                closed: state.closed,
                exit_code: state.exit_code,
            };
            drop(state);
            return Ok((info, rx));
        }

        let history = self
            .closed_history
            .lock()
            .map_err(|_| PtyError::LockPoisoned)?;
        let closed = history.entries.get(pty_id).ok_or(PtyError::NotFound)?;
        let rx = self.output_tx.subscribe();
        Ok((
            PtyAttachInfo {
                pty_id: closed.summary.pty_id.clone(),
                workspace_id: closed.summary.workspace_id.clone(),
                thread_id: closed.summary.thread_id.clone(),
                purpose: closed.summary.purpose,
                scrollback: closed.scrollback.clone(),
                scrollback_seq: closed.scrollback_seq,
                closed: true,
                exit_code: closed.summary.exit_code,
            },
            rx,
        ))
    }

    /// Returns reattach metadata and bounded scrollback for an active or recently closed PTY.
    pub fn attach(&self, pty_id: &PtyId) -> Result<PtyAttachInfo, PtyError> {
        self.attach_and_snapshot(pty_id).map(|(info, _)| info)
    }

    /// Lists active and recently closed PTY sessions, optionally filtered by `workspace_id`.
    pub fn list(&self, workspace_id: Option<&WorkspaceId>) -> Vec<PtySessionSummary> {
        let mut results = Vec::new();
        if let Ok(guard) = self.sessions.lock() {
            for (pty_id, session) in guard.iter() {
                if workspace_id.is_none_or(|wid| &session.workspace_id == wid) {
                    results.push(session.summary(pty_id));
                }
            }
        }
        if let Ok(history) = self.closed_history.lock() {
            for record in history.entries.values() {
                if workspace_id.is_none_or(|wid| &record.summary.workspace_id == wid) {
                    results.push(record.summary.clone());
                }
            }
        }
        results.sort_by(|a, b| a.pty_id.cmp(&b.pty_id));
        results
    }

    fn lookup_open_receipt(
        &self,
        command_id: Option<&CommandId>,
        fingerprint: &str,
    ) -> Result<Option<PtyOpenResponse>, PtyError> {
        let Some(cid) = command_id else {
            return Ok(None);
        };
        let receipts = self.receipts.lock().map_err(|_| PtyError::LockPoisoned)?;
        let Some(existing) = receipts.get(cid) else {
            return Ok(None);
        };
        match existing {
            CachedPtyReceipt::Open {
                fingerprint: prev,
                response,
            } if prev == fingerprint => Ok(Some(response.clone())),
            _ => Err(PtyError::IdempotencyConflict),
        }
    }

    /// Opens a new interactive PTY session and atomically subscribes a live broadcast receiver
    /// **before** starting the PTY stdout reader thread so zero initial shell bytes are lost.
    ///
    /// On an idempotent `command_id` replay, returns the current atomic snapshot `(scrollback,
    /// scrollback_seq)` together with a live receiver cut at that watermark.
    pub fn open_and_subscribe(
        &self,
        req: &PtyOpenRequest,
    ) -> Result<(PtyOpenResponse, broadcast::Receiver<PtyOutputEvent>), PtyError> {
        self.open_and_subscribe_inner(req, None)
    }

    /// Opens a new interactive PTY executing an explicit `(program, args)` argv directly without
    /// invoking a shell interpreter, preserving atomic live-subscription semantics.
    pub fn open_and_subscribe_with_args(
        &self,
        req: &PtyOpenRequest,
        program: &str,
        args: &[String],
    ) -> Result<(PtyOpenResponse, broadcast::Receiver<PtyOutputEvent>), PtyError> {
        self.open_and_subscribe_inner(req, Some((program, args)))
    }

    fn open_and_subscribe_inner(
        &self,
        req: &PtyOpenRequest,
        explicit_command: Option<(&str, &[String])>,
    ) -> Result<(PtyOpenResponse, broadcast::Receiver<PtyOutputEvent>), PtyError> {
        validate_dims(req.cols, req.rows)?;
        if !req.cwd.is_dir() {
            return Err(PtyError::InvalidWorkingDir);
        }

        let fingerprint = format!(
            "open:{}:{:?}:{}:{}:{}:{:?}:{:?}",
            req.workspace_id,
            req.thread_id,
            req.cwd.display(),
            req.cols,
            req.rows,
            req.shell,
            explicit_command
        );
        if let Some(mut cached) = self.lookup_open_receipt(req.command_id.as_ref(), &fingerprint)? {
            if let Ok((snap, rx)) = self.attach_and_snapshot(&cached.pty_id) {
                cached.scrollback = snap.scrollback;
                cached.scrollback_seq = snap.scrollback_seq;
                return Ok((cached, rx));
            }
            return Ok((cached, self.output_tx.subscribe()));
        }

        let spawned = spawn_pty_io(req, explicit_command)?;
        let pty_id = generate_pty_id()?;
        let child_arc: Arc<Mutex<Box<dyn Child + Send + Sync>>> =
            Arc::new(Mutex::new(spawned.child));
        let scrollback = Arc::new(Mutex::new(ScrollbackState::default()));

        let (write_tx, write_rx) = mpsc::sync_channel::<Vec<u8>>(PER_PTY_WRITE_QUEUE_CAPACITY);
        spawn_writer_thread(&pty_id, spawned.writer, write_rx);

        let purpose = if explicit_command.is_some() {
            PtyPurpose::Agent
        } else {
            PtyPurpose::Shell
        };
        let session = PtySession {
            workspace_id: req.workspace_id.clone(),
            thread_id: req.thread_id.clone(),
            purpose,
            cols: req.cols,
            rows: req.rows,
            master: spawned.master,
            write_tx: Some(write_tx),
            child: Arc::clone(&child_arc),
            scrollback: Arc::clone(&scrollback),
            drained: Arc::new(Condvar::new()),
            pid: spawned.pid,
        };
        self.sessions
            .lock()
            .map_err(|_| PtyError::LockPoisoned)?
            .insert(pty_id.clone(), session);

        // Subscribe BEFORE spawning the stdout reader thread so zero initial output bytes can
        // escape prior to subscription.
        let rx = self.output_tx.subscribe();

        let response = PtyOpenResponse {
            pty_id: pty_id.clone(),
            workspace_id: req.workspace_id.clone(),
            thread_id: req.thread_id.clone(),
            purpose,
            cols: req.cols,
            rows: req.rows,
            scrollback: String::new(),
            scrollback_seq: 0,
        };
        if let Some(ref cid) = req.command_id {
            self.receipts
                .lock()
                .map_err(|_| PtyError::LockPoisoned)?
                .insert(
                    cid.clone(),
                    CachedPtyReceipt::Open {
                        fingerprint,
                        response: response.clone(),
                    },
                );
        }

        spawn_reader_thread(
            pty_id,
            spawned.reader,
            child_arc,
            scrollback,
            Arc::clone(&self.sessions),
            Arc::clone(&self.closed_history),
            self.output_tx.clone(),
        );

        Ok((response, rx))
    }

    /// Opens a new interactive PTY session (or returns a cached receipt for a replayed `command_id`).
    pub fn open(&self, req: &PtyOpenRequest) -> Result<PtyOpenResponse, PtyError> {
        self.open_and_subscribe(req).map(|(resp, _)| resp)
    }

    /// Enqueues UTF-8 terminal input bytes onto the session's dedicated writer thread without
    /// ever holding the global session mutex during blocking `write_all`/`flush`.
    pub fn write(&self, pty_id: &PtyId, data: &[u8]) -> Result<(), PtyError> {
        let sender = {
            let guard = self.sessions.lock().map_err(|_| PtyError::LockPoisoned)?;
            let session = guard.get(pty_id).ok_or(PtyError::NotFound)?;
            session.write_tx.clone().ok_or(PtyError::NotFound)?
        };
        match sender.try_send(data.to_vec()) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(PtyError::InputBufferFull),
            Err(TrySendError::Disconnected(_)) => Err(PtyError::NotFound),
        }
    }

    /// Resizes an active PTY session within `1..=1000`.
    pub fn resize(&self, pty_id: &PtyId, cols: u16, rows: u16) -> Result<(), PtyError> {
        validate_dims(cols, rows)?;
        let mut guard = self.sessions.lock().map_err(|_| PtyError::LockPoisoned)?;
        let session = guard.get_mut(pty_id).ok_or(PtyError::NotFound)?;
        session
            .master
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|err| PtyError::Runtime(err.to_string()))?;
        session.cols = cols;
        session.rows = rows;
        Ok(())
    }

    /// Closes an active PTY session, killing and reaping its child process cleanly without
    /// blocking on a stalled stdin pipe.
    pub fn close(&self, command_id: Option<&CommandId>, pty_id: &PtyId) -> Result<bool, PtyError> {
        if let Some(cid) = command_id {
            let receipts = self.receipts.lock().map_err(|_| PtyError::LockPoisoned)?;
            if let Some(existing) = receipts.get(cid) {
                return match existing {
                    CachedPtyReceipt::Close {
                        pty_id: prev_id,
                        closed,
                    } if prev_id == pty_id => Ok(*closed),
                    _ => Err(PtyError::IdempotencyConflict),
                };
            }
        }

        let target = {
            let mut guard = self.sessions.lock().map_err(|_| PtyError::LockPoisoned)?;
            guard.get_mut(pty_id).map(|session| {
                // Stop accepting new stdin immediately without blocking global session map.
                session.write_tx.take();
                (
                    Arc::clone(&session.child),
                    Arc::clone(&session.scrollback),
                    Arc::clone(&session.drained),
                )
            })
        };

        let closed = if let Some((child, scrollback, drained)) = target {
            let exit_code = shutdown_child(&child);
            let mut state = scrollback.lock().map_err(|_| PtyError::LockPoisoned)?;
            state
                .drain_deadline
                .get_or_insert(Instant::now() + PTY_DRAIN_TIMEOUT);
            state.exit_code = exit_code.or(state.exit_code);
            // Only the coalescer can certify that the final read has been published.
            let (state, _) = drained
                .wait_timeout_while(state, PTY_DRAIN_TIMEOUT * 2, |s| !s.closed)
                .map_err(|_| PtyError::LockPoisoned)?;
            if !state.closed {
                return Err(PtyError::Runtime(
                    "timed out draining PTY output".to_owned(),
                ));
            }
            true
        } else {
            false
        };

        if let Some(cid) = command_id {
            let mut receipts = self.receipts.lock().map_err(|_| PtyError::LockPoisoned)?;
            receipts.insert(
                cid.clone(),
                CachedPtyReceipt::Close {
                    pty_id: pty_id.clone(),
                    closed,
                },
            );
        }

        Ok(closed)
    }

    /// Terminates and reaps every active PTY session (used during graceful server shutdown).
    pub fn close_all(&self) {
        let ids: Vec<_> = match self.sessions.lock() {
            Ok(guard) => guard.keys().cloned().collect(),
            Err(_) => return,
        };
        for id in ids {
            let _ = self.close(None, &id);
        }
    }
}

impl Drop for PtyManager {
    fn drop(&mut self) {
        self.close_all();
    }
}

struct SpawnedPtyIo {
    master: Box<dyn MasterPty + Send>,
    child: Box<dyn Child + Send + Sync>,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    pid: Option<u32>,
}

fn spawn_pty_io(
    req: &PtyOpenRequest,
    explicit_command: Option<(&str, &[String])>,
) -> Result<SpawnedPtyIo, PtyError> {
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: req.rows,
            cols: req.cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|err| PtyError::Runtime(err.to_string()))?;

    let cmd = if let Some((program, args)) = explicit_command {
        build_pty_command_with_args(program, args, &req.cwd)
    } else {
        let shell_bin = req
            .shell
            .clone()
            .or_else(|| std::env::var("SHELL").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "/bin/sh".to_owned());
        build_pty_command(&shell_bin, &req.cwd)
    };
    let child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|err| PtyError::Runtime(err.to_string()))?;
    let pid = child.process_id();
    drop(pair.slave);

    let reader = pair
        .master
        .try_clone_reader()
        .map_err(|err| PtyError::Runtime(err.to_string()))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|err| PtyError::Runtime(err.to_string()))?;

    Ok(SpawnedPtyIo {
        master: pair.master,
        child,
        reader,
        writer,
        pid,
    })
}

fn spawn_writer_thread(
    pty_id: &PtyId,
    mut writer: Box<dyn Write + Send>,
    rx: mpsc::Receiver<Vec<u8>>,
) {
    let _ = thread::Builder::new()
        .name(format!("oap-pty-wr-{}", pty_id.as_str()))
        .spawn(move || {
            while let Ok(chunk) = rx.recv() {
                if writer.write_all(&chunk).is_err() || writer.flush().is_err() {
                    break;
                }
            }
        });
}

fn finalize_closed_session(
    pty_id: &PtyId,
    session: &PtySession,
    exit_code: Option<i32>,
    history: &mut ClosedHistory,
    output_tx: &broadcast::Sender<PtyOutputEvent>,
) {
    let mut summary = session.summary(pty_id);
    summary.closed = true;

    let (scroll_text, scroll_seq) = if let Ok(mut state) = session.scrollback.lock() {
        if !state.closed {
            state.closed = true;
            state.exit_code = state.exit_code.or(exit_code);
            summary.exit_code = state.exit_code;
            state.output_seq = state.output_seq.saturating_add(1);
            let close_seq = state.output_seq;
            let _ = output_tx.send(PtyOutputEvent {
                pty_id: pty_id.clone(),
                seq: close_seq,
                data: String::new(),
                closed: true,
                exit_code: state.exit_code,
            });
        }
        (
            String::from_utf8_lossy(&state.bytes).into_owned(),
            state.output_seq,
        )
    } else {
        (String::new(), 0)
    };

    history.record(summary, scroll_text, scroll_seq);
    session.drained.notify_all();
}

fn spawn_reader_thread(
    pty_id: PtyId,
    mut reader: Box<dyn Read + Send>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
    scrollback: Arc<Mutex<ScrollbackState>>,
    sessions: Arc<Mutex<HashMap<PtyId, PtySession>>>,
    closed_history: Arc<Mutex<ClosedHistory>>,
    output_tx: broadcast::Sender<PtyOutputEvent>,
) {
    let (chunk_tx, chunk_rx) = mpsc::sync_channel::<Vec<u8>>(PTY_READER_CHANNEL_CAPACITY);
    let rd_name = format!("oap-pty-rd-{}", pty_id.as_str());
    let _ = thread::Builder::new().name(rd_name).spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if chunk_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let coal_name = format!("oap-pty-coal-{}", pty_id.as_str());
    let _ = thread::Builder::new().name(coal_name).spawn(move || {
        let mut last_flush: Option<Instant> = None;
        loop {
            // Descendants may hold the slave open after the shell is reaped.
            let deadline = scrollback.lock().ok().and_then(|s| s.drain_deadline);
            let wait = deadline.map_or(PTY_DRAIN_TIMEOUT / 2, |end| {
                end.saturating_duration_since(Instant::now())
            });
            if wait.is_zero() {
                for chunk in chunk_rx.try_iter().take(PTY_READER_CHANNEL_CAPACITY) {
                    flush_pty_batch(&pty_id, &chunk, &scrollback, &output_tx);
                }
                break;
            }
            let mut batch = match chunk_rx.recv_timeout(wait) {
                Ok(batch) => batch,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let eof = collect_coalesced_burst(&chunk_rx, &mut batch, last_flush);
            if !flush_pty_batch(&pty_id, &batch, &scrollback, &output_tx) {
                break;
            }
            last_flush = Some(Instant::now());
            if eof {
                break;
            }
        }

        let exit_code = child
            .lock()
            .ok()
            .and_then(|mut c| c.try_wait().ok().flatten())
            .and_then(|status| i32::try_from(status.exit_code()).ok());

        if let Ok(mut guard) = sessions.lock()
            && let Some(session) = guard.remove(&pty_id)
            && let Ok(mut history) = closed_history.lock()
        {
            finalize_closed_session(&pty_id, &session, exit_code, &mut history, &output_tx);
        }
    });
}

fn collect_coalesced_burst(
    chunk_rx: &mpsc::Receiver<Vec<u8>>,
    batch: &mut Vec<u8>,
    last_flush: Option<Instant>,
) -> bool {
    let mut eof = false;
    while batch.len() < PTY_COALESCE_MAX_BYTES {
        match chunk_rx.try_recv() {
            Ok(next) => batch.extend_from_slice(&next),
            Err(mpsc::TryRecvError::Empty) => break,
            Err(mpsc::TryRecvError::Disconnected) => {
                eof = true;
                break;
            }
        }
    }
    if eof || batch.len() >= PTY_COALESCE_MAX_BYTES {
        return eof;
    }

    // Flush isolated single keystrokes after idle immediately (zero added echo latency);
    // coalesce rapid tiny bursts within a <= 4 ms window.
    let isolated_keystroke = batch.len() <= PTY_COALESCE_SINGLE_KEY_MAX_BYTES
        && last_flush.is_none_or(|t| t.elapsed() >= PTY_COALESCE_IDLE_GAP);
    if isolated_keystroke {
        return false;
    }

    let deadline = Instant::now() + PTY_COALESCE_WINDOW;
    while batch.len() < PTY_COALESCE_MAX_BYTES {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match chunk_rx.recv_timeout(remaining) {
            Ok(next) => batch.extend_from_slice(&next),
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                eof = true;
                break;
            }
        }
    }
    eof
}

fn flush_pty_batch(
    pty_id: &PtyId,
    chunk: &[u8],
    scrollback: &Arc<Mutex<ScrollbackState>>,
    output_tx: &broadcast::Sender<PtyOutputEvent>,
) -> bool {
    let text = String::from_utf8_lossy(chunk).into_owned();
    let Ok(mut state) = scrollback.lock() else {
        return false;
    };
    // Never append, advance output_seq, or broadcast once closed.
    if state.closed {
        return false;
    }
    state.bytes.extend_from_slice(chunk);
    if state.bytes.len() > MAX_SCROLLBACK_BYTES {
        let excess = state.bytes.len() - MAX_SCROLLBACK_BYTES;
        state.bytes.drain(..excess);
    }
    state.output_seq = state.output_seq.saturating_add(1);
    let seq = state.output_seq;
    // Send while holding `scrollback` so `attach_and_snapshot` sees a
    // strictly linearizable `(scrollback, scrollback_seq, rx)` cut.
    let _ = output_tx.send(PtyOutputEvent {
        pty_id: pty_id.clone(),
        seq,
        data: text,
        closed: false,
        exit_code: None,
    });
    true
}

const fn validate_dims(cols: u16, rows: u16) -> Result<(), PtyError> {
    if cols < PTY_DIM_MIN || cols > PTY_DIM_MAX || rows < PTY_DIM_MIN || rows > PTY_DIM_MAX {
        return Err(PtyError::InvalidDimensions {
            min: PTY_DIM_MIN,
            max: PTY_DIM_MAX,
        });
    }
    Ok(())
}

fn generate_pty_id() -> Result<PtyId, PtyError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|err| PtyError::Runtime(err.to_string()))?;
    PtyId::new(format!("pty_{}", HEXLOWER.encode(&bytes)))
        .map_err(|err| PtyError::Runtime(err.to_string()))
}

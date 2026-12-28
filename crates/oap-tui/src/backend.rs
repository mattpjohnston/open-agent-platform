//! Narrow [`TuiBackend`] trait, real [`WsTuiBackend`] WebSocket client with dual-cursor replay,
//! and deterministic [`MockTuiBackend`] test double.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use oap_domain::{
    ApprovalRequest, CommandId, EventEnvelope, EventLogId, IdError, Project, RpcErrorCode, Thread,
    ThreadId, Workspace,
};
use oap_protocol::{
    ApprovalResolveParams, ApprovalResolveResult, ClientFrame, CommandOutputFrame, DiffGetParams,
    DiffGetResult, RpcMethod, ServerFrame, ThreadCreateParams, ThreadCreateResult, ThreadGetParams,
    ThreadGetResult, ThreadInterruptParams, ThreadInterruptResult, ThreadSendParams,
    ThreadSendResult, ThreadSetTriageParams, ThreadSetTriageResult, ThreadSteerParams,
    ThreadSteerResult,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, HeaderValue};

const OUTBOUND_CHANNEL_CAPACITY: usize = 256;
const INBOUND_EVENT_CAPACITY: usize = 1024;
const CLIENT_PING_INTERVAL: Duration = Duration::from_secs(20);
const RPC_TIMEOUT: Duration = Duration::from_secs(15);

static CMD_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Typed errors returned by `oap-tui` transport, RPC, and terminal operations.
#[derive(Debug, Error)]
pub enum TuiError {
    /// Underlying WebSocket transport error (boxed to keep `Result` compact).
    #[error("websocket error: {0}")]
    WebSocket(#[from] Box<tokio_tungstenite::tungstenite::Error>),
    /// Invalid WebSocket URL or authentication header value.
    #[error("invalid websocket URL or header: {0}")]
    InvalidUrl(String),
    /// JSON wire serialization or deserialization failure.
    #[error("protocol JSON error: {0}")]
    Serialization(#[from] serde_json::Error),
    /// Value-free RPC error returned by `oap-server`.
    #[error("RPC error ({code:?}): {message}")]
    Rpc {
        /// Structured server RPC error code.
        code: RpcErrorCode,
        /// Value-free error description.
        message: String,
    },
    /// Invalid domain refinement identifier.
    #[error(transparent)]
    Id(#[from] IdError),
    /// WebSocket transport disconnected before completing a request.
    #[error("backend connection closed")]
    Disconnected,
    /// Terminal or local I/O failure.
    #[error("terminal I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Interactive terminal (TTY) required for `oap tui`.
    #[error("oap tui requires an interactive terminal (TTY)")]
    NotATty,
    /// Outbound RPC timed out waiting for server reply.
    #[error("RPC `{0}` timed out")]
    Timeout(&'static str),
}

/// Generates a unique, valid [`CommandId`] using an atomic counter, process ID, and Unix
/// timestamp (zero RNG dependency).
pub fn generate_command_id(prefix: &str) -> Result<CommandId, TuiError> {
    let seq = CMD_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let ts_lo = u64::try_from(nanos & u128::from(u64::MAX)).unwrap_or(0);
    let safe_prefix: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(12)
        .collect();
    let head = if safe_prefix.is_empty() {
        "cmd"
    } else {
        &safe_prefix
    };
    let raw = format!("{head}_{pid:x}_{ts_lo:x}_{seq:x}");
    CommandId::new(raw).map_err(TuiError::from)
}

/// Dual cursor `(last_seq, event_log_id)` tracked across subscriptions and reconnects.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplayCursor {
    /// Active server event log epoch identifier.
    pub event_log_id: Option<EventLogId>,
    /// Highest contiguously observed sequence number within `event_log_id`.
    pub last_seq: Option<u64>,
}

/// Inbound server frames forwarded from [`WsTuiBackend`] to the TUI event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendEvent {
    /// Initial handshake received (`ServerFrame::Connected`).
    Connected {
        /// Server version string.
        version: String,
        /// Active event log epoch identifier.
        event_log_id: EventLogId,
        /// Highest committed sequence number on the server.
        latest_seq: u64,
    },
    /// Full materialized projection snapshot (`ServerFrame::Snapshot`).
    Snapshot {
        /// Active event log epoch identifier.
        event_log_id: EventLogId,
        /// Sequence number represented by this snapshot.
        latest_seq: u64,
        /// Registered projects.
        projects: Vec<Project>,
        /// Materialized workspaces.
        workspaces: Vec<Workspace>,
        /// Materialized threads.
        threads: Vec<Thread>,
        /// Pending and recent approval requests.
        approvals: Vec<ApprovalRequest>,
    },
    /// Sequenced durable domain event (`ServerFrame::Event`).
    Event(Box<EventEnvelope>),
    /// Ephemeral live command stdout/stderr chunk (`ServerFrame::CommandOutput`).
    CommandOutput(CommandOutputFrame),
    /// Uncorrelated server RPC error frame.
    ServerError {
        /// Structured error code.
        code: RpcErrorCode,
        /// Value-free summary.
        message: String,
    },
    /// WebSocket stream closed or errored.
    Disconnected {
        /// Value-free disconnect summary.
        reason: String,
    },
}

/// Narrow asynchronous backend boundary for `oap-tui` wired against baseline OAP v2 RPCs.
#[async_trait]
pub trait TuiBackend: Send + Sync {
    /// Subscribes to global or thread-scoped event streaming with optional dual cursor replay.
    async fn subscribe(
        &self,
        last_seq: Option<u64>,
        event_log_id: Option<EventLogId>,
        thread_id: Option<ThreadId>,
    ) -> Result<(), TuiError>;

    /// Fetches a thread projection, approvals, and bounded event history (`thread.get`).
    async fn get_thread(&self, params: ThreadGetParams) -> Result<ThreadGetResult, TuiError>;

    /// Creates a new thread or forks from `parent_thread_id` (`thread.create`).
    async fn create_thread(
        &self,
        params: ThreadCreateParams,
    ) -> Result<ThreadCreateResult, TuiError>;

    /// Submits a prompt to start, steer, or queue on a thread (`thread.send`).
    async fn send_prompt(&self, params: ThreadSendParams) -> Result<ThreadSendResult, TuiError>;

    /// Injects an immediate steer into an active turn (`thread.steer`).
    async fn steer_thread(&self, params: ThreadSteerParams) -> Result<ThreadSteerResult, TuiError>;

    /// Requests immediate interruption of an active turn (`thread.interrupt`).
    async fn interrupt_thread(
        &self,
        params: ThreadInterruptParams,
    ) -> Result<ThreadInterruptResult, TuiError>;

    /// Updates thread triage metadata, interaction mode, or visited state (`thread.set_triage`).
    async fn set_triage(
        &self,
        params: ThreadSetTriageParams,
    ) -> Result<ThreadSetTriageResult, TuiError>;

    /// Resolves a pending operator approval request (`approval.resolve`).
    async fn resolve_approval(
        &self,
        params: ApprovalResolveParams,
    ) -> Result<ApprovalResolveResult, TuiError>;

    /// Fetches host-extracted Git diffs for a thread (`diff.get`).
    async fn get_diff(&self, params: DiffGetParams) -> Result<DiffGetResult, TuiError>;
}

type PendingMap = HashMap<String, oneshot::Sender<Result<serde_json::Value, TuiError>>>;

/// Real WebSocket [`TuiBackend`] speaking `ClientFrame`/`ServerFrame` JSON over
/// `tokio-tungstenite` with dual cursor `(seq, event_log_id)` tracking and optional Bearer auth.
pub struct WsTuiBackend {
    url: String,
    out_tx: mpsc::Sender<ClientFrame>,
    pending: Arc<Mutex<PendingMap>>,
    cursor: Arc<Mutex<ReplayCursor>>,
    next_rpc_id: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
    io_task: Mutex<Option<JoinHandle<()>>>,
}

impl WsTuiBackend {
    /// Connects to an `oap server` WebSocket endpoint (for example `ws://127.0.0.1:47319/ws`)
    /// with an optional Bearer authentication token, returning the backend handle and a bounded
    /// stream of inbound [`BackendEvent`]s.
    pub async fn connect(
        url: &str,
        token: Option<&str>,
    ) -> Result<(Self, mpsc::Receiver<BackendEvent>), TuiError> {
        let mut request = url
            .into_client_request()
            .map_err(|err| TuiError::InvalidUrl(err.to_string()))?;

        if let Some(raw_token) = token.map(str::trim).filter(|t| !t.is_empty()) {
            let header_val = HeaderValue::from_str(&format!("Bearer {raw_token}"))
                .map_err(|err| TuiError::InvalidUrl(err.to_string()))?;
            request.headers_mut().insert(AUTHORIZATION, header_val);
        }

        let (ws_stream, _) = tokio_tungstenite::connect_async(request)
            .await
            .map_err(|err| TuiError::WebSocket(Box::new(err)))?;

        let (out_tx, out_rx) = mpsc::channel::<ClientFrame>(OUTBOUND_CHANNEL_CAPACITY);
        let (event_tx, event_rx) = mpsc::channel::<BackendEvent>(INBOUND_EVENT_CAPACITY);
        let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(HashMap::new()));
        let cursor: Arc<Mutex<ReplayCursor>> = Arc::new(Mutex::new(ReplayCursor::default()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task_pending = Arc::clone(&pending);
        let task_cursor = Arc::clone(&cursor);
        let io_task = tokio::spawn(run_ws_io_loop(
            ws_stream,
            out_rx,
            event_tx,
            task_pending,
            task_cursor,
            shutdown_rx,
        ));

        Ok((
            Self {
                url: url.to_owned(),
                out_tx,
                pending,
                cursor,
                next_rpc_id: AtomicU64::new(1),
                shutdown_tx,
                io_task: Mutex::new(Some(io_task)),
            },
            event_rx,
        ))
    }

    /// Returns the configured WebSocket URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the current tracked dual replay cursor `(last_seq, event_log_id)`.
    pub fn cursor(&self) -> ReplayCursor {
        self.cursor
            .lock()
            .map_or_else(|_| ReplayCursor::default(), |guard| guard.clone())
    }

    /// Re-subscribes using the currently tracked `(last_seq, event_log_id)` dual cursor.
    pub async fn resubscribe(&self, thread_id: Option<ThreadId>) -> Result<(), TuiError> {
        let snapshot = self.cursor();
        self.subscribe(snapshot.last_seq, snapshot.event_log_id, thread_id)
            .await
    }

    /// Signals graceful teardown of the background WebSocket I/O task and awaits completion.
    pub async fn close(&self) {
        let _ = self.shutdown_tx.send(true);
        let handle = self.io_task.lock().ok().and_then(|mut guard| guard.take());
        if let Some(task) = handle {
            let _ = task.await;
        }
    }

    async fn call_rpc<P, R>(&self, method: RpcMethod, params: &P) -> Result<R, TuiError>
    where
        P: Serialize + Sync,
        R: DeserializeOwned,
    {
        let rpc_seq = self.next_rpc_id.fetch_add(1, Ordering::Relaxed);
        let id = format!("tui_rpc_{rpc_seq}");
        let params_val = serde_json::to_value(params)?;
        let (tx, rx) = oneshot::channel();

        if let Ok(mut map) = self.pending.lock() {
            map.insert(id.clone(), tx);
        }

        let frame = ClientFrame::Rpc {
            id: id.clone(),
            method,
            params: params_val,
        };
        if self.out_tx.send(frame).await.is_err() {
            remove_pending(&self.pending, &id);
            return Err(TuiError::Disconnected);
        }

        let raw = match tokio::time::timeout(RPC_TIMEOUT, rx).await {
            Ok(Ok(res)) => res?,
            Ok(Err(_)) => return Err(TuiError::Disconnected),
            Err(_) => {
                remove_pending(&self.pending, &id);
                return Err(TuiError::Timeout(method.as_str()));
            }
        };

        serde_json::from_value(raw).map_err(TuiError::from)
    }
}

impl Drop for WsTuiBackend {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl fmt::Debug for WsTuiBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsTuiBackend")
            .field("url", &self.url)
            .field("cursor", &self.cursor())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl TuiBackend for WsTuiBackend {
    async fn subscribe(
        &self,
        last_seq: Option<u64>,
        event_log_id: Option<EventLogId>,
        thread_id: Option<ThreadId>,
    ) -> Result<(), TuiError> {
        let frame = ClientFrame::Subscribe {
            last_seq,
            event_log_id,
            thread_id,
        };
        self.out_tx
            .send(frame)
            .await
            .map_err(|_| TuiError::Disconnected)
    }

    async fn get_thread(&self, params: ThreadGetParams) -> Result<ThreadGetResult, TuiError> {
        self.call_rpc(RpcMethod::ThreadGet, &params).await
    }

    async fn create_thread(
        &self,
        params: ThreadCreateParams,
    ) -> Result<ThreadCreateResult, TuiError> {
        self.call_rpc(RpcMethod::ThreadCreate, &params).await
    }

    async fn send_prompt(&self, params: ThreadSendParams) -> Result<ThreadSendResult, TuiError> {
        self.call_rpc(RpcMethod::ThreadSend, &params).await
    }

    async fn steer_thread(&self, params: ThreadSteerParams) -> Result<ThreadSteerResult, TuiError> {
        self.call_rpc(RpcMethod::ThreadSteer, &params).await
    }

    async fn interrupt_thread(
        &self,
        params: ThreadInterruptParams,
    ) -> Result<ThreadInterruptResult, TuiError> {
        self.call_rpc(RpcMethod::ThreadInterrupt, &params).await
    }

    async fn set_triage(
        &self,
        params: ThreadSetTriageParams,
    ) -> Result<ThreadSetTriageResult, TuiError> {
        self.call_rpc(RpcMethod::ThreadSetTriage, &params).await
    }

    async fn resolve_approval(
        &self,
        params: ApprovalResolveParams,
    ) -> Result<ApprovalResolveResult, TuiError> {
        self.call_rpc(RpcMethod::ApprovalResolve, &params).await
    }

    async fn get_diff(&self, params: DiffGetParams) -> Result<DiffGetResult, TuiError> {
        self.call_rpc(RpcMethod::DiffGet, &params).await
    }
}

async fn run_ws_io_loop(
    ws_stream: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    mut out_rx: mpsc::Receiver<ClientFrame>,
    event_tx: mpsc::Sender<BackendEvent>,
    pending: Arc<Mutex<PendingMap>>,
    cursor: Arc<Mutex<ReplayCursor>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (mut ws_sink, mut ws_read) = ws_stream.split();
    let mut ping_timer = tokio::time::interval(CLIENT_PING_INTERVAL);
    ping_timer.tick().await;

    let disconnect_reason: String = loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    let _ = ws_sink.send(Message::Close(None)).await;
                    break "client shutdown".to_owned();
                }
            }
            maybe_out = out_rx.recv() => {
                let Some(frame) = maybe_out else {
                    break "outbound channel closed".to_owned();
                };
                if let Ok(json) = serde_json::to_string(&frame)
                    && ws_sink.send(Message::Text(json.into())).await.is_err()
                {
                    break "websocket send failed".to_owned();
                }
            }
            maybe_in = ws_read.next() => {
                match maybe_in {
                    Some(Ok(Message::Text(txt))) => {
                        if !handle_server_text(&txt, &pending, &cursor, &event_tx).await {
                            break "event consumer dropped".to_owned();
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if ws_sink.send(Message::Pong(payload)).await.is_err() {
                            break "pong send failed".to_owned();
                        }
                    }
                    Some(Ok(Message::Close(frame))) => {
                        let reason = frame.map_or_else(
                            || "server closed connection".to_owned(),
                            |cf| format!("closed ({}): {}", cf.code, cf.reason),
                        );
                        break reason;
                    }
                    Some(Ok(Message::Binary(_) | Message::Pong(_) | Message::Frame(_))) => {}
                    Some(Err(err)) => break format!("transport error: {err}"),
                    None => break "stream ended".to_owned(),
                }
            }
            _ = ping_timer.tick() => {
                let ping = ClientFrame::Ping { ts_ms: now_unix_ms() };
                if let Ok(json) = serde_json::to_string(&ping)
                    && ws_sink.send(Message::Text(json.into())).await.is_err()
                {
                    break "heartbeat failed".to_owned();
                }
            }
        }
    };

    fail_all_pending(&pending);
    let _ = event_tx
        .send(BackendEvent::Disconnected {
            reason: disconnect_reason,
        })
        .await;
}

async fn handle_server_text(
    raw: &str,
    pending: &Arc<Mutex<PendingMap>>,
    cursor: &Arc<Mutex<ReplayCursor>>,
    event_tx: &mpsc::Sender<BackendEvent>,
) -> bool {
    let Ok(frame) = serde_json::from_str::<ServerFrame>(raw) else {
        return true;
    };

    match frame {
        ServerFrame::Connected {
            version,
            event_log_id,
            latest_seq,
            ..
        } => {
            if let Ok(mut guard) = cursor.lock()
                && guard.event_log_id.as_ref() != Some(&event_log_id)
            {
                guard.event_log_id = Some(event_log_id.clone());
                guard.last_seq = None;
            }
            event_tx
                .send(BackendEvent::Connected {
                    version,
                    event_log_id,
                    latest_seq,
                })
                .await
                .is_ok()
        }
        ServerFrame::Snapshot {
            event_log_id,
            latest_seq,
            projects,
            workspaces,
            threads,
            approvals,
        } => {
            if let Ok(mut guard) = cursor.lock() {
                guard.event_log_id = Some(event_log_id.clone());
                guard.last_seq = Some(latest_seq);
            }
            event_tx
                .send(BackendEvent::Snapshot {
                    event_log_id,
                    latest_seq,
                    projects,
                    workspaces,
                    threads,
                    approvals,
                })
                .await
                .is_ok()
        }
        ServerFrame::Event(envelope) => {
            if let Ok(mut guard) = cursor.lock() {
                guard.event_log_id = Some(envelope.event_log_id.clone());
                guard.last_seq = Some(envelope.seq);
            }
            event_tx.send(BackendEvent::Event(envelope)).await.is_ok()
        }
        ServerFrame::CommandOutput(output) => event_tx
            .send(BackendEvent::CommandOutput(output))
            .await
            .is_ok(),
        ServerFrame::RpcResult { id, result } => {
            if let Some(tx) = remove_pending(pending, &id) {
                let _ = tx.send(Ok(result));
            }
            true
        }
        ServerFrame::RpcError { id, code, message } => {
            if let Some(tx) = remove_pending(pending, &id) {
                let _ = tx.send(Err(TuiError::Rpc { code, message }));
                true
            } else {
                event_tx
                    .send(BackendEvent::ServerError { code, message })
                    .await
                    .is_ok()
            }
        }
        ServerFrame::Pong { .. }
        | ServerFrame::PtyOutput(_)
        | ServerFrame::PtyError { .. }
        | ServerFrame::TurnDelta(_) => true,
    }
}

fn remove_pending(
    pending: &Arc<Mutex<PendingMap>>,
    id: &str,
) -> Option<oneshot::Sender<Result<serde_json::Value, TuiError>>> {
    pending.lock().ok().and_then(|mut map| map.remove(id))
}

fn fail_all_pending(pending: &Arc<Mutex<PendingMap>>) {
    if let Ok(mut map) = pending.lock() {
        for (_, tx) in map.drain() {
            let _ = tx.send(Err(TuiError::Disconnected));
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Recorded invocation captured by [`MockTuiBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockCall {
    /// Recorded `subscribe` frame.
    Subscribe {
        /// Optional last applied sequence number.
        last_seq: Option<u64>,
        /// Optional event log epoch identifier.
        event_log_id: Option<EventLogId>,
        /// Optional thread scope.
        thread_id: Option<ThreadId>,
    },
    /// Recorded `thread.get` call.
    GetThread(ThreadGetParams),
    /// Recorded `thread.create` call.
    CreateThread(ThreadCreateParams),
    /// Recorded `thread.send` call.
    SendPrompt(ThreadSendParams),
    /// Recorded `thread.steer` call.
    SteerThread(ThreadSteerParams),
    /// Recorded `thread.interrupt` call.
    InterruptThread(ThreadInterruptParams),
    /// Recorded `thread.set_triage` call.
    SetTriage(ThreadSetTriageParams),
    /// Recorded `approval.resolve` call.
    ResolveApproval(ApprovalResolveParams),
    /// Recorded `diff.get` call.
    GetDiff(DiffGetParams),
}

#[derive(Debug, Default)]
struct MockState {
    calls: Vec<MockCall>,
    thread_get_response: Option<ThreadGetResult>,
    thread_create_response: Option<ThreadCreateResult>,
    thread_send_response: Option<ThreadSendResult>,
    approval_resolve_response: Option<ApprovalResolveResult>,
    diff_response: Option<DiffGetResult>,
    triage_response: Option<ThreadSetTriageResult>,
}

/// Deterministic in-memory [`TuiBackend`] double for headless TUI tests.
#[derive(Debug, Default)]
pub struct MockTuiBackend {
    inner: Mutex<MockState>,
}

impl MockTuiBackend {
    /// Creates an empty [`MockTuiBackend`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of all calls recorded so far.
    pub fn recorded_calls(&self) -> Vec<MockCall> {
        self.inner
            .lock()
            .map_or_else(|_| Vec::new(), |state| state.calls.clone())
    }

    /// Configures the response returned by `get_thread`.
    pub fn set_thread_get_response(&self, response: ThreadGetResult) {
        if let Ok(mut state) = self.inner.lock() {
            state.thread_get_response = Some(response);
        }
    }

    /// Configures the response returned by `create_thread`.
    pub fn set_thread_create_response(&self, response: ThreadCreateResult) {
        if let Ok(mut state) = self.inner.lock() {
            state.thread_create_response = Some(response);
        }
    }

    /// Configures the response returned by `send_prompt`.
    pub fn set_thread_send_response(&self, response: ThreadSendResult) {
        if let Ok(mut state) = self.inner.lock() {
            state.thread_send_response = Some(response);
        }
    }

    /// Configures the response returned by `resolve_approval`.
    pub fn set_approval_resolve_response(&self, response: ApprovalResolveResult) {
        if let Ok(mut state) = self.inner.lock() {
            state.approval_resolve_response = Some(response);
        }
    }

    /// Configures the response returned by `get_diff`.
    pub fn set_diff_response(&self, response: DiffGetResult) {
        if let Ok(mut state) = self.inner.lock() {
            state.diff_response = Some(response);
        }
    }

    /// Configures the response returned by `set_triage`.
    pub fn set_triage_response(&self, response: ThreadSetTriageResult) {
        if let Ok(mut state) = self.inner.lock() {
            state.triage_response = Some(response);
        }
    }
}

#[async_trait]
impl TuiBackend for MockTuiBackend {
    async fn subscribe(
        &self,
        last_seq: Option<u64>,
        event_log_id: Option<EventLogId>,
        thread_id: Option<ThreadId>,
    ) -> Result<(), TuiError> {
        if let Ok(mut state) = self.inner.lock() {
            state.calls.push(MockCall::Subscribe {
                last_seq,
                event_log_id,
                thread_id,
            });
        }
        Ok(())
    }

    async fn get_thread(&self, params: ThreadGetParams) -> Result<ThreadGetResult, TuiError> {
        let mut state = self.inner.lock().map_err(|_| TuiError::Disconnected)?;
        state.calls.push(MockCall::GetThread(params));
        state
            .thread_get_response
            .clone()
            .ok_or_else(|| TuiError::Rpc {
                code: RpcErrorCode::NotFound,
                message: "mock thread_get_response not configured".to_owned(),
            })
    }

    async fn create_thread(
        &self,
        params: ThreadCreateParams,
    ) -> Result<ThreadCreateResult, TuiError> {
        let mut state = self.inner.lock().map_err(|_| TuiError::Disconnected)?;
        state.calls.push(MockCall::CreateThread(params));
        state
            .thread_create_response
            .clone()
            .ok_or_else(|| TuiError::Rpc {
                code: RpcErrorCode::NotFound,
                message: "mock thread_create_response not configured".to_owned(),
            })
    }

    async fn send_prompt(&self, params: ThreadSendParams) -> Result<ThreadSendResult, TuiError> {
        let mut state = self.inner.lock().map_err(|_| TuiError::Disconnected)?;
        let thread_id = params.thread_id.clone();
        state.calls.push(MockCall::SendPrompt(params));
        if let Some(resp) = state.thread_send_response.clone() {
            return Ok(resp);
        }
        Ok(ThreadSendResult {
            thread_id,
            turn_id: None,
            queue_item_id: None,
            disposition: oap_protocol::ThreadSendDisposition::Started,
        })
    }

    async fn steer_thread(&self, params: ThreadSteerParams) -> Result<ThreadSteerResult, TuiError> {
        let mut state = self.inner.lock().map_err(|_| TuiError::Disconnected)?;
        let thread_id = params.thread_id.clone();
        let promoted = params.queue_item_id.clone();
        state.calls.push(MockCall::SteerThread(params));
        Ok(ThreadSteerResult {
            thread_id,
            accepted: true,
            promoted_queue_item_id: promoted,
        })
    }

    async fn interrupt_thread(
        &self,
        params: ThreadInterruptParams,
    ) -> Result<ThreadInterruptResult, TuiError> {
        let mut state = self.inner.lock().map_err(|_| TuiError::Disconnected)?;
        let thread_id = params.thread_id.clone();
        state.calls.push(MockCall::InterruptThread(params));
        Ok(ThreadInterruptResult {
            thread_id,
            interrupted_turn_id: None,
            accepted: true,
        })
    }

    async fn set_triage(
        &self,
        params: ThreadSetTriageParams,
    ) -> Result<ThreadSetTriageResult, TuiError> {
        let mut state = self.inner.lock().map_err(|_| TuiError::Disconnected)?;
        state.calls.push(MockCall::SetTriage(params));
        state.triage_response.clone().ok_or_else(|| TuiError::Rpc {
            code: RpcErrorCode::NotFound,
            message: "mock triage_response not configured".to_owned(),
        })
    }

    async fn resolve_approval(
        &self,
        params: ApprovalResolveParams,
    ) -> Result<ApprovalResolveResult, TuiError> {
        let mut state = self.inner.lock().map_err(|_| TuiError::Disconnected)?;
        state.calls.push(MockCall::ResolveApproval(params));
        state
            .approval_resolve_response
            .clone()
            .ok_or_else(|| TuiError::Rpc {
                code: RpcErrorCode::NotFound,
                message: "mock approval_resolve_response not configured".to_owned(),
            })
    }

    async fn get_diff(&self, params: DiffGetParams) -> Result<DiffGetResult, TuiError> {
        let mut state = self.inner.lock().map_err(|_| TuiError::Disconnected)?;
        state.calls.push(MockCall::GetDiff(params));
        state.diff_response.clone().ok_or_else(|| TuiError::Rpc {
            code: RpcErrorCode::NotFound,
            message: "mock diff_response not configured".to_owned(),
        })
    }
}

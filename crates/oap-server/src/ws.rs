//! WebSocket session handler implementing the mandatory `connected` handshake, all 6
//! `ClientFrame` variants, gapless subscribe-before-read async replay/snapshot streaming,
//! gapless PTY attach handoff, explicit `pty_error` frames, server heartbeats, and `4008`
//! slow-consumer eviction.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use oap_domain::{EventLogId, PtyId, RpcErrorCode, ThreadId};
use oap_protocol::{
    ClientFrame, MAX_CLIENT_FRAME_BYTES, PtyErrorOp, PtyOutputFrame, RpcMethod, ServerFrame,
    WS_CLOSE_SLOW_CONSUMER, WS_CLOSE_SLOW_CONSUMER_REASON, validate_pty_dimensions,
};
use oap_pty::PtyOutputEvent;
use oap_store::{EventSink, ReplayResult, StoreError};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::rpc::{dispatch_rpc, prepare_pty_attach, prepare_pty_open};
use crate::state::{AppState, WsTaskGuard};

const SERVER_PING_INTERVAL: Duration = Duration::from_secs(15);
const WRITER_CMD_CHANNEL_CAPACITY: usize = 256;
const REPLAY_DRAIN_STRIDE: usize = 32;
const WS_CLOSE_INTERNAL_ERROR: u16 = 1011;

enum WriterCommand {
    SendDirect(Arc<str>),
    SubscribeReplay {
        last_seq: Option<u64>,
        event_log_id: Option<EventLogId>,
        thread_id: Option<ThreadId>,
    },
    AttachPty {
        result_frame: Arc<str>,
        pty_id: PtyId,
        scrollback_seq: u64,
        closed: bool,
        live_rx: broadcast::Receiver<PtyOutputEvent>,
    },
}

/// Handles a single authenticated WebSocket connection lifecycle using a pre-acquired
/// [`WsTaskGuard`] from the HTTP upgrade handler so pending upgrades cannot slip past shutdown.
pub(crate) async fn handle_socket_with_guard(
    socket: WebSocket,
    state: Arc<AppState>,
    ws_guard: WsTaskGuard,
) {
    handle_socket_inner(socket, state).await;
    drop(ws_guard);
}

async fn handle_socket_inner(socket: WebSocket, state: Arc<AppState>) {
    if state.is_ws_shutting_down() {
        return;
    }
    let mut shutdown_rx = state.subscribe_ws_shutdown();
    if *shutdown_rx.borrow() {
        return;
    }

    let handle = state.hub.register();
    let client_id = handle.client_id;
    let outbound_rx = handle.rx;
    let lagged_rx = handle.lagged_rx;

    let (mut ws_sink, mut ws_stream) = socket.split();

    // Handshake invariant (`PROTOCOL.md` Section 2.2): `ServerFrame::Connected` MUST be first.
    let latest_seq = state.latest_seq().unwrap_or(0);
    let connected = ServerFrame::Connected {
        version: state.version.clone(),
        event_log_id: state.event_log_id.clone(),
        latest_seq,
        server_time_ms: AppState::now_ms(),
    };
    let Ok(connected_json) = serde_json::to_string(&connected) else {
        state.hub.unregister(client_id);
        return;
    };
    if ws_sink
        .send(Message::Text(connected_json.into()))
        .await
        .is_err()
    {
        state.hub.unregister(client_id);
        return;
    }

    let (cmd_tx, cmd_rx) = mpsc::channel::<WriterCommand>(WRITER_CMD_CHANNEL_CAPACITY);
    let writer_state = Arc::clone(&state);
    let writer_shutdown_rx = state.subscribe_ws_shutdown();
    let writer_task = tokio::spawn(run_writer_loop(
        writer_state,
        client_id,
        ws_sink,
        outbound_rx,
        lagged_rx,
        cmd_rx,
        writer_shutdown_rx,
    ));

    loop {
        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            maybe_msg = ws_stream.next() => {
                let Some(Ok(msg)) = maybe_msg else {
                    break;
                };
                match msg {
                    Message::Text(text) => {
                        if text.len() > MAX_CLIENT_FRAME_BYTES {
                            break;
                        }
                        if !handle_text_frame(&state, client_id, &cmd_tx, text.as_str()).await {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    Message::Ping(_) | Message::Pong(_) | Message::Binary(_) => {}
                }
            }
        }
    }

    state.hub.unregister(client_id);
    drop(cmd_tx);
    let _ = writer_task.await;
}

async fn wait_ws_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    while !*shutdown_rx.borrow() {
        if shutdown_rx.changed().await.is_err() {
            break;
        }
    }
}

async fn run_writer_loop(
    state: Arc<AppState>,
    client_id: u64,
    ws_sink: futures_util::stream::SplitSink<WebSocket, Message>,
    outbound_rx: mpsc::Receiver<Arc<str>>,
    lagged_rx: oneshot::Receiver<()>,
    cmd_rx: mpsc::Receiver<WriterCommand>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::select! {
        biased;
        () = wait_ws_shutdown(&mut shutdown_rx) => {}
        () = run_writer_loop_inner(state, client_id, ws_sink, outbound_rx, lagged_rx, cmd_rx) => {}
    }
}

async fn run_writer_loop_inner(
    state: Arc<AppState>,
    client_id: u64,
    mut ws_sink: futures_util::stream::SplitSink<WebSocket, Message>,
    mut outbound_rx: mpsc::Receiver<Arc<str>>,
    mut lagged_rx: oneshot::Receiver<()>,
    mut cmd_rx: mpsc::Receiver<WriterCommand>,
) {
    let mut ping_interval = tokio::time::interval(SERVER_PING_INTERVAL);
    ping_interval.tick().await;
    let mut last_sent_cursor: Option<(EventLogId, u64)> = None;
    let mut last_sent_pty_seq: HashMap<PtyId, u64> = HashMap::new();

    loop {
        tokio::select! {
            biased;
            _ = &mut lagged_rx => {
                let close = CloseFrame {
                    code: WS_CLOSE_SLOW_CONSUMER,
                    reason: WS_CLOSE_SLOW_CONSUMER_REASON.into(),
                };
                let _ = ws_sink.send(Message::Close(Some(close))).await;
                let _ = ws_sink.flush().await;
                break;
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                match cmd {
                    WriterCommand::SendDirect(text) => {
                        if ws_sink.send(Message::Text(text.as_ref().into())).await.is_err() {
                            break;
                        }
                    }
                    WriterCommand::SubscribeReplay {
                        last_seq,
                        event_log_id,
                        thread_id,
                    } => {
                        if !stream_subscribe_and_catchup(
                            &state,
                            client_id,
                            last_seq,
                            event_log_id.as_ref(),
                            thread_id,
                            &mut ws_sink,
                            &mut outbound_rx,
                            &mut last_sent_cursor,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    WriterCommand::AttachPty {
                        result_frame,
                        pty_id,
                        scrollback_seq,
                        closed,
                        live_rx,
                    } => {
                        if !stream_pty_attach_handoff(
                            &state,
                            client_id,
                            result_frame,
                            pty_id,
                            scrollback_seq,
                            closed,
                            live_rx,
                            &mut ws_sink,
                            &mut last_sent_pty_seq,
                        )
                        .await
                        {
                            break;
                        }
                    }
                }
            }
            maybe_msg = outbound_rx.recv() => {
                let Some(text) = maybe_msg else {
                    break;
                };
                if should_forward_live_frame(&text, &mut last_sent_cursor)
                    && should_forward_pty_frame(&text, &mut last_sent_pty_seq)
                    && ws_sink.send(Message::Text(text.as_ref().into())).await.is_err()
                {
                    break;
                }
            }
            _ = ping_interval.tick() => {
                if ws_sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Sends `RpcResult(PtyAttachResult)` first, subscribes on `BroadcastHub` with `scrollback_seq`,
/// drains any chunks that arrived on the atomic `live_rx` during the attach handoff strictly above
/// `scrollback_seq`, and records the monotonic watermark in `last_sent_pty_seq` so zero bytes are
/// lost or duplicated.
#[allow(clippy::too_many_arguments)]
async fn stream_pty_attach_handoff(
    state: &Arc<AppState>,
    client_id: u64,
    result_frame: Arc<str>,
    pty_id: PtyId,
    scrollback_seq: u64,
    closed: bool,
    mut live_rx: broadcast::Receiver<PtyOutputEvent>,
    ws_sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    last_sent_pty_seq: &mut HashMap<PtyId, u64>,
) -> bool {
    if ws_sink
        .send(Message::Text(result_frame.as_ref().into()))
        .await
        .is_err()
    {
        return false;
    }

    if closed {
        last_sent_pty_seq.insert(pty_id, scrollback_seq);
        return true;
    }

    // Subscribe on BroadcastHub BEFORE draining `live_rx` so future frames cannot be missed.
    state
        .hub
        .subscribe_pty(client_id, pty_id.clone(), scrollback_seq);

    let mut cursor = scrollback_seq;
    loop {
        match live_rx.try_recv() {
            Ok(ev) => {
                if ev.pty_id != pty_id || ev.seq <= cursor {
                    continue;
                }
                cursor = ev.seq;
                let frame = ServerFrame::PtyOutput(PtyOutputFrame {
                    pty_id: ev.pty_id,
                    seq: ev.seq,
                    data: ev.data,
                    closed: ev.closed.then_some(true),
                    exit_code: ev.exit_code,
                });
                if let Ok(json) = serde_json::to_string(&frame)
                    && ws_sink.send(Message::Text(json.into())).await.is_err()
                {
                    return false;
                }
            }
            Err(broadcast::error::TryRecvError::Lagged(skipped)) => {
                // Never silently advance the watermark over dropped PTY chunks: notify client
                // explicitly so it knows a fresh `pty.attach` is required.
                let err_frame = ServerFrame::PtyError {
                    pty_id: pty_id.clone(),
                    operation: PtyErrorOp::Stream,
                    code: RpcErrorCode::RateLimited,
                    message: format!(
                        "PTY output lagged ({skipped} events dropped); reattach required"
                    ),
                };
                if let Ok(json) = serde_json::to_string(&err_frame)
                    && ws_sink.send(Message::Text(json.into())).await.is_err()
                {
                    return false;
                }
                break;
            }
            Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => {
                break;
            }
        }
    }

    last_sent_pty_seq.insert(pty_id, cursor);
    true
}

/// Registers the client on `BroadcastHub` BEFORE reading SQLite snapshot/replay,
/// streams snapshot/replay directly onto `ws_sink` with real async backpressure, periodically
/// drains arrived live frames into a local buffer, and then forwards only strictly newer live
/// events. Fails closed with `ServerFrame::RpcError` + close `1011` on any SQLite read error
/// rather than leaving the client open and unsynchronized.
#[allow(clippy::too_many_arguments)]
async fn stream_subscribe_and_catchup(
    state: &Arc<AppState>,
    client_id: u64,
    last_seq: Option<u64>,
    event_log_id: Option<&EventLogId>,
    thread_id: Option<ThreadId>,
    ws_sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    outbound_rx: &mut mpsc::Receiver<Arc<str>>,
    last_sent_cursor: &mut Option<(EventLogId, u64)>,
) -> bool {
    // 1. Register subscriber BEFORE inspecting SQLite so concurrent commits cannot be missed.
    state.hub.subscribe(client_id, thread_id);

    // 2. Read snapshot or contiguous delta under the same `store` lock that serializes commits.
    let loaded = if state.take_subscribe_load_failure() {
        Err(StoreError::InvalidState(
            "simulated subscription snapshot/replay load failure",
        ))
    } else {
        let Ok(store) = state.store.lock() else {
            return fail_closed_subscribe(state, client_id, ws_sink).await;
        };
        let active_epoch = store.event_log_id().clone();
        match store.latest_seq() {
            Ok(active_latest) => match store.replay(last_seq, event_log_id, None) {
                Ok(ReplayResult::Delta(events)) => {
                    let watermark = events
                        .last()
                        .map_or_else(|| last_seq.unwrap_or(active_latest), |ev| ev.seq);
                    Ok((ReplayPayload::Delta(events), active_epoch, watermark))
                }
                Ok(ReplayResult::SnapshotRequired { .. }) => store.load_snapshot().map(|snap| {
                    let epoch = snap.event_log_id.clone();
                    let seq = snap.latest_seq;
                    (ReplayPayload::Snapshot(snap), epoch, seq)
                }),
                Err(err) => Err(err),
            },
            Err(err) => Err(err),
        }
    };

    let Ok((payload, watermark_epoch, mut watermark_seq)) = loaded else {
        return fail_closed_subscribe(state, client_id, ws_sink).await;
    };

    let mut buffered_live: Vec<Arc<str>> = Vec::new();
    drain_outbound_nonblocking(outbound_rx, &mut buffered_live);

    // 3. Stream snapshot/replay directly onto the async WebSocket sink with real backpressure.
    match payload {
        ReplayPayload::Snapshot(snap) => {
            let frame = ServerFrame::Snapshot {
                event_log_id: snap.event_log_id,
                latest_seq: snap.latest_seq,
                projects: snap.projects,
                workspaces: snap.workspaces,
                threads: snap.threads,
                approvals: snap.approvals,
            };
            if let Ok(json) = serde_json::to_string(&frame)
                && ws_sink.send(Message::Text(json.into())).await.is_err()
            {
                return false;
            }
        }
        ReplayPayload::Delta(events) => {
            for (idx, ev) in events.into_iter().enumerate() {
                if let Ok(json) = serde_json::to_string(&ServerFrame::Event(Box::new(ev)))
                    && ws_sink.send(Message::Text(json.into())).await.is_err()
                {
                    return false;
                }
                if idx % REPLAY_DRAIN_STRIDE == REPLAY_DRAIN_STRIDE - 1 {
                    drain_outbound_nonblocking(outbound_rx, &mut buffered_live);
                }
            }
        }
    }

    // 4. Drain any live frames buffered during replay and forward strictly newer events only.
    drain_outbound_nonblocking(outbound_rx, &mut buffered_live);
    *last_sent_cursor = Some((watermark_epoch.clone(), watermark_seq));

    for live_text in buffered_live {
        if let Some((ev_epoch, ev_seq)) = parse_event_frame_cursor(&live_text) {
            if ev_epoch != watermark_epoch || ev_seq <= watermark_seq {
                continue;
            }
            watermark_seq = ev_seq;
            *last_sent_cursor = Some((watermark_epoch.clone(), watermark_seq));
        }
        if ws_sink
            .send(Message::Text(live_text.as_ref().into()))
            .await
            .is_err()
        {
            return false;
        }
    }

    true
}

async fn fail_closed_subscribe(
    state: &Arc<AppState>,
    client_id: u64,
    ws_sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
) -> bool {
    state.hub.unsubscribe(client_id, None);
    let err_frame = ServerFrame::RpcError {
        id: String::new(),
        code: RpcErrorCode::InternalError,
        message: "failed to synchronize subscription snapshot or replay".to_owned(),
    };
    if let Ok(json) = serde_json::to_string(&err_frame) {
        let _ = ws_sink.send(Message::Text(json.into())).await;
    }
    let _ = ws_sink
        .send(Message::Close(Some(CloseFrame {
            code: WS_CLOSE_INTERNAL_ERROR,
            reason: "subscription_sync_failed".into(),
        })))
        .await;
    let _ = ws_sink.flush().await;
    false
}

fn drain_outbound_nonblocking(outbound_rx: &mut mpsc::Receiver<Arc<str>>, buf: &mut Vec<Arc<str>>) {
    while let Ok(frame) = outbound_rx.try_recv() {
        buf.push(frame);
    }
}

fn should_forward_live_frame(
    text: &Arc<str>,
    last_sent_cursor: &mut Option<(EventLogId, u64)>,
) -> bool {
    let Some((ev_epoch, ev_seq)) = parse_event_frame_cursor(text) else {
        return true;
    };
    if let Some((ref cur_epoch, cur_seq)) = *last_sent_cursor
        && cur_epoch == &ev_epoch
        && ev_seq <= cur_seq
    {
        return false;
    }
    *last_sent_cursor = Some((ev_epoch, ev_seq));
    true
}

fn should_forward_pty_frame(text: &Arc<str>, last_sent_pty_seq: &mut HashMap<PtyId, u64>) -> bool {
    let Some((pty_id, seq)) = parse_pty_frame_cursor(text) else {
        return true;
    };
    if let Some(&last_seq) = last_sent_pty_seq.get(&pty_id)
        && seq <= last_seq
    {
        return false;
    }
    last_sent_pty_seq.insert(pty_id, seq);
    true
}

fn parse_event_frame_cursor(raw: &str) -> Option<(EventLogId, u64)> {
    #[derive(serde::Deserialize)]
    struct MinimalEventFrame {
        #[serde(rename = "type")]
        kind: String,
        #[serde(default)]
        seq: Option<u64>,
        #[serde(default)]
        event_log_id: Option<EventLogId>,
    }
    let parsed: MinimalEventFrame = serde_json::from_str(raw).ok()?;
    if parsed.kind == "event"
        && let (Some(epoch), Some(seq)) = (parsed.event_log_id, parsed.seq)
    {
        return Some((epoch, seq));
    }
    None
}

fn parse_pty_frame_cursor(raw: &str) -> Option<(PtyId, u64)> {
    #[derive(serde::Deserialize)]
    struct MinimalPtyFrame {
        #[serde(rename = "type")]
        kind: String,
        #[serde(default)]
        pty_id: Option<PtyId>,
        #[serde(default)]
        seq: Option<u64>,
    }
    let parsed: MinimalPtyFrame = serde_json::from_str(raw).ok()?;
    if parsed.kind == "pty_output"
        && let (Some(pty_id), Some(seq)) = (parsed.pty_id, parsed.seq)
    {
        return Some((pty_id, seq));
    }
    None
}

async fn handle_text_frame(
    state: &Arc<AppState>,
    client_id: u64,
    cmd_tx: &mpsc::Sender<WriterCommand>,
    raw: &str,
) -> bool {
    let Ok(frame) = serde_json::from_str::<ClientFrame>(raw) else {
        return send_direct_frame(
            cmd_tx,
            &ServerFrame::RpcError {
                id: String::new(),
                code: RpcErrorCode::InvalidFrame,
                message: "malformed WebSocket client frame".to_owned(),
            },
        )
        .await;
    };

    match frame {
        ClientFrame::Ping { ts_ms } => {
            send_direct_frame(cmd_tx, &ServerFrame::Pong { ts_ms }).await
        }
        ClientFrame::Subscribe {
            last_seq,
            event_log_id,
            thread_id,
        } => cmd_tx
            .send(WriterCommand::SubscribeReplay {
                last_seq,
                event_log_id,
                thread_id,
            })
            .await
            .is_ok(),
        ClientFrame::Unsubscribe { thread_id } => {
            state.hub.unsubscribe(client_id, thread_id.as_ref());
            true
        }
        ClientFrame::PtyInput { pty_id, data } => {
            if let Err(err) = state.pty_manager.write(&pty_id, data.as_bytes()) {
                return send_direct_frame(
                    cmd_tx,
                    &ServerFrame::PtyError {
                        pty_id,
                        operation: PtyErrorOp::Input,
                        code: err.rpc_code(),
                        message: err.to_string(),
                    },
                )
                .await;
            }
            true
        }
        ClientFrame::PtyResize { pty_id, cols, rows } => {
            if !validate_pty_dimensions(cols, rows) {
                return send_direct_frame(
                    cmd_tx,
                    &ServerFrame::PtyError {
                        pty_id,
                        operation: PtyErrorOp::Resize,
                        code: RpcErrorCode::InvalidParams,
                        message: "pty dimensions out of range (1..=1000)".to_owned(),
                    },
                )
                .await;
            }
            let resize_seq = match state.pty_manager.resize_with_seq(&pty_id, cols, rows) {
                Ok(seq) => seq,
                Err(err) => {
                    return send_direct_frame(
                        cmd_tx,
                        &ServerFrame::PtyError {
                            pty_id,
                            operation: PtyErrorOp::Resize,
                            code: err.rpc_code(),
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            };
            if let Ok(mut store) = state.store.lock() {
                let _ = store.update_pty_session_dimensions(
                    &pty_id,
                    cols,
                    rows,
                    resize_seq,
                    AppState::now_ms(),
                );
            }
            true
        }
        ClientFrame::Rpc { id, method, params } => {
            handle_rpc_frame(state, client_id, cmd_tx, id, method, params).await
        }
    }
}

async fn handle_rpc_frame(
    state: &Arc<AppState>,
    client_id: u64,
    cmd_tx: &mpsc::Sender<WriterCommand>,
    id: String,
    method: RpcMethod,
    params: serde_json::Value,
) -> bool {
    if method == RpcMethod::HarnessList {
        // Offload cold CLI version probes off the WS reader task so `Subscribe` and other frames
        // never stall behind `harness.list`, while tracking the task under `ws_drain` so
        // `RunningServer::shutdown` waits until its `Arc<AppState>` is dropped.
        let task_guard = state.enter_ws_task();
        if state.is_ws_shutting_down() {
            return false;
        }
        let task_state = Arc::clone(state);
        let task_tx = cmd_tx.clone();
        let task_shutdown_rx = state.subscribe_ws_shutdown();
        tokio::spawn(async move {
            run_harness_list_rpc(task_state, task_tx, id, task_shutdown_rx).await;
            drop(task_guard);
        });
        return true;
    }

    if method == RpcMethod::PtyOpen {
        return match prepare_pty_open(state, params) {
            Ok(prepared) => {
                let Ok(json) = serde_json::to_string(&ServerFrame::RpcResult {
                    id,
                    result: prepared.wire,
                }) else {
                    return true;
                };
                cmd_tx
                    .send(WriterCommand::AttachPty {
                        result_frame: Arc::from(json),
                        pty_id: prepared.pty_id,
                        scrollback_seq: prepared.scrollback_seq,
                        closed: prepared.closed,
                        live_rx: prepared.live_rx,
                    })
                    .await
                    .is_ok()
            }
            Err(err) => {
                send_direct_frame(
                    cmd_tx,
                    &ServerFrame::RpcError {
                        id,
                        code: err.code,
                        message: err.message,
                    },
                )
                .await
            }
        };
    }

    if method == RpcMethod::PtyAttach {
        return match prepare_pty_attach(state, params) {
            Ok((result, info, live_rx)) => {
                let Ok(json) = serde_json::to_string(&ServerFrame::RpcResult { id, result }) else {
                    return true;
                };
                cmd_tx
                    .send(WriterCommand::AttachPty {
                        result_frame: Arc::from(json),
                        pty_id: info.pty_id,
                        scrollback_seq: info.scrollback_seq,
                        closed: info.closed,
                        live_rx,
                    })
                    .await
                    .is_ok()
            }
            Err(err) => {
                send_direct_frame(
                    cmd_tx,
                    &ServerFrame::RpcError {
                        id,
                        code: err.code,
                        message: err.message,
                    },
                )
                .await
            }
        };
    }

    let reply = match dispatch_rpc(state, client_id, method, params).await {
        Ok(result) => ServerFrame::RpcResult { id, result },
        Err(err) => ServerFrame::RpcError {
            id,
            code: err.code,
            message: err.message,
        },
    };
    send_direct_frame(cmd_tx, &reply).await
}

async fn run_harness_list_rpc(
    state: Arc<AppState>,
    cmd_tx: mpsc::Sender<WriterCommand>,
    id: String,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // Cancel promptly on server shutdown so a hung CLI `--version` probe inside `spawn_blocking`
    // (which only owns `Arc<HarnessRegistry>`, not `AppState`) can never delay `AppState` drop or
    // SQLite lock release.
    let res = tokio::select! {
        biased;
        () = wait_ws_shutdown(&mut shutdown_rx) => return,
        res = state.list_harness_descriptors() => res,
    };
    let reply = match res {
        Ok(harnesses) => {
            match serde_json::to_value(oap_protocol::HarnessListResult { harnesses }) {
                Ok(result) => ServerFrame::RpcResult { id, result },
                Err(_) => ServerFrame::RpcError {
                    id,
                    code: RpcErrorCode::InternalError,
                    message: "failed to encode harness.list result".to_owned(),
                },
            }
        }
        Err(msg) => ServerFrame::RpcError {
            id,
            code: RpcErrorCode::InternalError,
            message: msg.to_owned(),
        },
    };
    let _ = send_direct_frame(&cmd_tx, &reply).await;
}

async fn send_direct_frame(cmd_tx: &mpsc::Sender<WriterCommand>, frame: &ServerFrame) -> bool {
    let Ok(json) = serde_json::to_string(frame) else {
        return true;
    };
    cmd_tx
        .send(WriterCommand::SendDirect(Arc::from(json)))
        .await
        .is_ok()
}

enum ReplayPayload {
    Delta(Vec<oap_domain::EventEnvelope>),
    Snapshot(oap_store::StoredSnapshot),
}

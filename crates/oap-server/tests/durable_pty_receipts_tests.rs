use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use oap_domain::{CommandId, HarnessKind, PtyId, RpcErrorCode, WorkspaceId};
use oap_protocol::{
    ClientFrame, ProjectRegisterParams, ProjectRegisterResult, PtyAttachParams, PtyAttachResult,
    PtyCloseParams, PtyCloseResult, PtyListParams, PtyListResult, PtyOpenParams, PtyOpenResult,
    RpcMethod, ServerFrame,
};
use oap_server::{OapServer, RunningServer, ServerConfig};
use oap_store::EventSink;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tempfile::TempDir;
use tokio_tungstenite::tungstenite::Message;

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn loopback_config(db_path: Option<PathBuf>) -> ServerConfig {
    ServerConfig {
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path,
        ..ServerConfig::default()
    }
}

async fn send_frame(ws: &mut WsStream, frame: &ClientFrame) -> TestResult {
    let json = serde_json::to_string(frame)?;
    ws.send(Message::Text(json.into())).await?;
    Ok(())
}

async fn recv_frame(ws: &mut WsStream) -> TestResult<ServerFrame> {
    let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await?
        .ok_or("ws stream ended unexpectedly")??;
    match msg {
        Message::Text(txt) => Ok(serde_json::from_str(&txt)?),
        other => Err(format!("expected text frame, got {other:?}").into()),
    }
}

async fn rpc_raw(
    ws: &mut WsStream,
    id: &str,
    method: RpcMethod,
    params: serde_json::Value,
) -> TestResult<Result<serde_json::Value, (RpcErrorCode, String)>> {
    send_frame(
        ws,
        &ClientFrame::Rpc {
            id: id.to_owned(),
            method,
            params,
        },
    )
    .await?;
    loop {
        match recv_frame(ws).await? {
            ServerFrame::RpcResult { id: rid, result } if rid == id => return Ok(Ok(result)),
            ServerFrame::RpcError {
                id: rid,
                code,
                message,
            } if rid == id => return Ok(Err((code, message))),
            _ => {}
        }
    }
}

async fn rpc_ok<P: Serialize, R: DeserializeOwned>(
    ws: &mut WsStream,
    id: &str,
    method: RpcMethod,
    params: &P,
) -> TestResult<R> {
    let raw = rpc_raw(ws, id, method, serde_json::to_value(params)?).await?;
    let value = raw.map_err(|(code, msg)| format!("unexpected rpc error {code:?}: {msg}"))?;
    Ok(serde_json::from_value(value)?)
}

async fn rpc_err<P: Serialize>(
    ws: &mut WsStream,
    id: &str,
    method: RpcMethod,
    params: &P,
) -> TestResult<RpcErrorCode> {
    let raw = rpc_raw(ws, id, method, serde_json::to_value(params)?).await?;
    match raw {
        Ok(val) => Err(format!("expected rpc error, got ok: {val}").into()),
        Err((code, _)) => Ok(code),
    }
}

async fn connect_ws(addr: SocketAddr) -> TestResult<WsStream> {
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await?;
    let _ = recv_frame(&mut ws).await?;
    Ok(ws)
}

async fn register_workspace(
    ws: &mut WsStream,
    cmd_id: &str,
    root: &std::path::Path,
    name: &str,
) -> TestResult<WorkspaceId> {
    let reg: ProjectRegisterResult = rpc_ok(
        ws,
        "reg",
        RpcMethod::ProjectRegister,
        &ProjectRegisterParams {
            command_id: CommandId::new(cmd_id)?,
            root_path: root.to_string_lossy().into_owned(),
            name: Some(name.to_owned()),
            default_trust_mode: None,
            default_harness: Some(HarnessKind::Mock),
            harness_id: None,
        },
    )
    .await?;
    Ok(reg.default_workspace.id)
}

fn pty_open_params(
    cmd_id: &str,
    workspace_id: &WorkspaceId,
    cols: u16,
    rows: u16,
    shell: &str,
) -> TestResult<PtyOpenParams> {
    Ok(PtyOpenParams {
        command_id: CommandId::new(cmd_id)?,
        workspace_id: workspace_id.clone(),
        thread_id: None,
        cols,
        rows,
        shell: Some(shell.to_owned()),
        attach_thread_id: None,
        resume_native_session: None,
    })
}

async fn wait_for_pty_dims(
    ws: &mut WsStream,
    ws_id: &WorkspaceId,
    pty_id: &PtyId,
    cols: u16,
    rows: u16,
) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let listed: PtyListResult = rpc_ok(
            ws,
            "list_after_resize",
            RpcMethod::PtyList,
            &PtyListParams {
                workspace_id: Some(ws_id.clone()),
            },
        )
        .await?;
        if listed
            .sessions
            .iter()
            .any(|s| &s.pty_id == pty_id && s.cols == cols && s.rows == rows)
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err("timed out waiting for pty resize to apply".into())
}

async fn wait_for_natural_exit(
    ws: &mut WsStream,
    pty_id: &PtyId,
    expected_code: i32,
) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let attached: PtyAttachResult = rpc_ok(
            ws,
            "attach_c_wait",
            RpcMethod::PtyAttach,
            &PtyAttachParams {
                pty_id: pty_id.clone(),
            },
        )
        .await?;
        if attached.closed {
            assert_eq!(attached.exit_code, Some(expected_code));
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err("natural exit PTY did not close in time".into())
}

struct Boot1Snapshot {
    ws_id: WorkspaceId,
    explicit_open: PtyOpenParams,
    explicit_opened: PtyOpenResult,
    explicit_close: PtyCloseParams,
    explicit_exit_code: Option<i32>,
    orphaned_open: PtyOpenParams,
    orphaned_opened: PtyOpenResult,
    natural_open: PtyOpenParams,
    natural_opened: PtyOpenResult,
    bad_dims_open: PtyOpenParams,
}

async fn populate_boot1_sessions(
    srv: &RunningServer,
    ws: &mut WsStream,
    workspace_dir: &TempDir,
    exit42_script: &std::path::Path,
) -> TestResult<Boot1Snapshot> {
    let ws_id =
        register_workspace(ws, "cmd_pty_restart_reg", workspace_dir.path(), "pty-proj").await?;

    let explicit_open = pty_open_params("cmd_pty_open_a", &ws_id, 80, 24, "/bin/sh")?;
    let explicit_opened: PtyOpenResult =
        rpc_ok(ws, "open_a", RpcMethod::PtyOpen, &explicit_open).await?;
    assert_eq!(explicit_opened.closed, Some(false));

    send_frame(
        ws,
        &ClientFrame::PtyResize {
            pty_id: explicit_opened.pty_id.clone(),
            cols: 120,
            rows: 40,
        },
    )
    .await?;
    wait_for_pty_dims(ws, &ws_id, &explicit_opened.pty_id, 120, 40).await?;

    let explicit_close = PtyCloseParams {
        command_id: CommandId::new("cmd_pty_close_a")?,
        pty_id: explicit_opened.pty_id.clone(),
    };
    let closed_explicit: PtyCloseResult =
        rpc_ok(ws, "close_a", RpcMethod::PtyClose, &explicit_close).await?;
    assert!(closed_explicit.closed);
    let closed_info = srv.state().pty_manager.attach(&explicit_opened.pty_id)?;
    assert!(closed_info.closed);

    let orphaned_open = pty_open_params("cmd_pty_open_b", &ws_id, 90, 30, "/bin/sh")?;
    let orphaned_opened: PtyOpenResult =
        rpc_ok(ws, "open_b", RpcMethod::PtyOpen, &orphaned_open).await?;
    assert_eq!(orphaned_opened.closed, Some(false));

    let script_str = exit42_script.to_string_lossy().into_owned();
    let natural_open = pty_open_params("cmd_pty_open_c", &ws_id, 80, 24, &script_str)?;
    let natural_opened: PtyOpenResult =
        rpc_ok(ws, "open_c", RpcMethod::PtyOpen, &natural_open).await?;
    wait_for_natural_exit(ws, &natural_opened.pty_id, 42).await?;

    let bad_dims_open = pty_open_params("cmd_pty_bad_dims", &ws_id, 0, 24, "/bin/sh")?;
    let bad_code = rpc_err(ws, "bad_dims_1", RpcMethod::PtyOpen, &bad_dims_open).await?;
    assert_eq!(bad_code, RpcErrorCode::InvalidParams);

    Ok(Boot1Snapshot {
        ws_id,
        explicit_open,
        explicit_opened,
        explicit_close,
        explicit_exit_code: closed_info.exit_code,
        orphaned_open,
        orphaned_opened,
        natural_open,
        natural_opened,
        bad_dims_open,
    })
}

async fn verify_boot2_replays(
    srv: &RunningServer,
    ws: &mut WsStream,
    snap: &Boot1Snapshot,
) -> TestResult {
    let replayed_explicit: PtyOpenResult =
        rpc_ok(ws, "replay_open_a", RpcMethod::PtyOpen, &snap.explicit_open).await?;
    assert_eq!(replayed_explicit.pty_id, snap.explicit_opened.pty_id);
    assert_eq!((replayed_explicit.cols, replayed_explicit.rows), (120, 40));
    assert_eq!(replayed_explicit.closed, Some(true));
    assert_eq!(replayed_explicit.exit_code, snap.explicit_exit_code);
    assert_eq!(replayed_explicit.scrollback_seq, 0);
    assert_eq!(srv.state().pty_manager.active_count(), 0);

    let replayed_orphaned: PtyOpenResult =
        rpc_ok(ws, "replay_open_b", RpcMethod::PtyOpen, &snap.orphaned_open).await?;
    assert_eq!(replayed_orphaned.pty_id, snap.orphaned_opened.pty_id);
    assert_eq!((replayed_orphaned.cols, replayed_orphaned.rows), (90, 30));
    assert_eq!(replayed_orphaned.closed, Some(true));

    let replayed_natural: PtyOpenResult =
        rpc_ok(ws, "replay_open_c", RpcMethod::PtyOpen, &snap.natural_open).await?;
    assert_eq!(replayed_natural.pty_id, snap.natural_opened.pty_id);
    assert_eq!(replayed_natural.closed, Some(true));
    assert_eq!(replayed_natural.exit_code, Some(42));
    assert_eq!(srv.state().pty_manager.active_count(), 0);

    let conflict_open = pty_open_params("cmd_pty_open_a", &snap.ws_id, 99, 24, "/bin/sh")?;
    assert_eq!(
        rpc_err(ws, "conflict_open_a", RpcMethod::PtyOpen, &conflict_open).await?,
        RpcErrorCode::Conflict
    );

    let replayed_close: PtyCloseResult = rpc_ok(
        ws,
        "replay_close_a",
        RpcMethod::PtyClose,
        &snap.explicit_close,
    )
    .await?;
    assert_eq!(replayed_close.pty_id, snap.explicit_opened.pty_id);
    assert!(replayed_close.closed);

    assert_eq!(
        rpc_err(
            ws,
            "conflict_close_a",
            RpcMethod::PtyClose,
            &PtyCloseParams {
                command_id: CommandId::new("cmd_pty_close_a")?,
                pty_id: snap.orphaned_opened.pty_id.clone(),
            },
        )
        .await?,
        RpcErrorCode::Conflict
    );
    assert_eq!(
        rpc_err(
            ws,
            "cross_method_conflict",
            RpcMethod::PtyClose,
            &PtyCloseParams {
                command_id: CommandId::new("cmd_pty_open_a")?,
                pty_id: snap.explicit_opened.pty_id.clone(),
            },
        )
        .await?,
        RpcErrorCode::Conflict
    );
    assert_eq!(
        rpc_err(
            ws,
            "bad_dims_replay",
            RpcMethod::PtyOpen,
            &snap.bad_dims_open
        )
        .await?,
        RpcErrorCode::InvalidParams
    );
    assert_eq!(srv.state().pty_manager.active_count(), 0);
    Ok(())
}

async fn verify_boot2_attach_and_list(ws: &mut WsStream, snap: &Boot1Snapshot) -> TestResult {
    let post_attach: PtyAttachResult = rpc_ok(
        ws,
        "post_attach_c",
        RpcMethod::PtyAttach,
        &PtyAttachParams {
            pty_id: snap.natural_opened.pty_id.clone(),
        },
    )
    .await?;
    assert_eq!(post_attach.pty_id, snap.natural_opened.pty_id);
    assert!(post_attach.closed);
    assert_eq!(post_attach.exit_code, Some(42));
    assert_eq!(post_attach.scrollback_seq, 0);

    assert_eq!(
        rpc_err(
            ws,
            "attach_unknown",
            RpcMethod::PtyAttach,
            &PtyAttachParams {
                pty_id: PtyId::new("pty_definitely_missing")?,
            },
        )
        .await?,
        RpcErrorCode::NotFound
    );

    let listed_after: PtyListResult = rpc_ok(
        ws,
        "list_after_restart",
        RpcMethod::PtyList,
        &PtyListParams {
            workspace_id: Some(snap.ws_id.clone()),
        },
    )
    .await?;
    assert_eq!(listed_after.sessions.len(), 3);
    assert!(listed_after.sessions.iter().all(|s| s.closed));
    let listed_explicit = listed_after
        .sessions
        .iter()
        .find(|s| s.pty_id == snap.explicit_opened.pty_id)
        .ok_or("missing explicit PTY in post-restart pty.list")?;
    assert_eq!((listed_explicit.cols, listed_explicit.rows), (120, 40));
    let listed_natural = listed_after
        .sessions
        .iter()
        .find(|s| s.pty_id == snap.natural_opened.pty_id)
        .ok_or("missing natural-exit PTY in post-restart pty.list")?;
    assert_eq!(listed_natural.exit_code, Some(42));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn pty_receipts_and_session_metadata_survive_daemon_restart_without_duplicate_spawn()
-> TestResult {
    let workspace_dir = TempDir::new()?;
    let db_dir = TempDir::new()?;
    let db_path = db_dir.path().join("oap_pty_restart.db");

    let exit42_script = workspace_dir.path().join("exit42.sh");
    fs::write(&exit42_script, "#!/bin/sh\necho natural-exit-42\nexit 42\n")?;
    fs::set_permissions(&exit42_script, fs::Permissions::from_mode(0o755))?;

    let srv1 = OapServer::start(loopback_config(Some(db_path.clone()))).await?;
    let mut ws1 = connect_ws(srv1.local_addr()).await?;
    let snap = populate_boot1_sessions(&srv1, &mut ws1, &workspace_dir, &exit42_script).await?;
    let _ = ws1.close(None).await;
    srv1.shutdown().await;

    let srv2 = OapServer::start(loopback_config(Some(db_path))).await?;
    assert_eq!(srv2.state().pty_manager.active_count(), 0);
    let mut ws2 = connect_ws(srv2.local_addr()).await?;
    verify_boot2_replays(&srv2, &mut ws2, &snap).await?;
    verify_boot2_attach_and_list(&mut ws2, &snap).await?;

    let _ = ws2.close(None).await;
    srv2.shutdown().await;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn pty_open_sqlite_commit_failure_kills_spawned_child_and_leaves_no_phantom_session()
-> TestResult {
    let workspace_dir = TempDir::new()?;
    let srv = OapServer::start(loopback_config(None)).await?;
    let mut ws = connect_ws(srv.local_addr()).await?;

    let ws_id =
        register_workspace(&mut ws, "cmd_pty_rollback_reg", workspace_dir.path(), "rb").await?;
    srv.state().inject_pty_open_complete_failure_once();

    let params = pty_open_params("cmd_pty_commit_fail", &ws_id, 80, 24, "/bin/sh")?;
    assert_eq!(
        rpc_err(&mut ws, "open_fail_1", RpcMethod::PtyOpen, &params).await?,
        RpcErrorCode::InternalError
    );
    assert_eq!(srv.state().pty_manager.active_count(), 0);

    let listed: PtyListResult = rpc_ok(
        &mut ws,
        "list_after_rollback",
        RpcMethod::PtyList,
        &PtyListParams {
            workspace_id: Some(ws_id),
        },
    )
    .await?;
    assert_eq!(listed.sessions.len(), 0);

    let db_rows = srv
        .state()
        .store
        .lock()
        .map_err(|_| "store lock poisoned")?
        .list_pty_sessions(None, 128)?;
    assert_eq!(db_rows.len(), 0);

    assert_eq!(
        rpc_err(&mut ws, "open_fail_replay", RpcMethod::PtyOpen, &params).await?,
        RpcErrorCode::InternalError
    );
    assert_eq!(srv.state().pty_manager.active_count(), 0);

    let _ = ws.close(None).await;
    srv.shutdown().await;
    Ok(())
}

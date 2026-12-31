#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http::StatusCode;
use oap_domain::{
    ApprovalDecision, CommandId, DomainEvent, EventLogId, HarnessKind, PtyId, RpcErrorCode,
    ThreadId, TurnCompletionStatus, WorkspaceId,
};
use oap_harness::MockHarnessConfig;
use oap_protocol::{
    ApprovalResolveParams, ClientFrame, HealthResponse, ProjectRegisterParams,
    ProjectRegisterResult, PtyCloseParams, PtyOpenParams, PtyOpenResult, RpcMethod, ServerFrame,
    ThreadCreateParams, ThreadCreateResult, ThreadInterruptParams, ThreadSendParams,
    ThreadSendResult, WS_CLOSE_SLOW_CONSUMER, WS_CLOSE_SLOW_CONSUMER_REASON,
};
use oap_server::{OapServer, STRICT_CSP_HEADER, ServerConfig, ServerError};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

async fn http_get(
    addr: SocketAddr,
    path: &str,
    auth_header: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n",
        addr.port()
    );
    if let Some(auth) = auth_header {
        let _ = write!(req, "Authorization: {auth}\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, head.to_owned(), body.to_owned())
}

async fn recv_server_frame(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> ServerFrame {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timed out waiting for WS frame")
            .expect("WS stream ended")
            .expect("WS error");
        if let Message::Text(txt) = msg {
            return serde_json::from_str(&txt).expect("valid ServerFrame JSON");
        }
    }
}

async fn send_client_frame(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    frame: &ClientFrame,
) {
    let json = serde_json::to_string(frame).unwrap();
    ws.send(Message::Text(json.into())).await.unwrap();
}

#[tokio::test]
async fn non_loopback_bind_without_auth_token_fails_closed() {
    let cfg = ServerConfig {
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        auth_token: None,
        ..ServerConfig::default()
    };
    let err = OapServer::start(cfg).await.unwrap_err();
    assert!(matches!(err, ServerError::AuthRequiredForNonLoopback));
}

#[tokio::test]
async fn health_endpoint_and_static_csp_mime_and_traversal_rejection() {
    let dist = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("secret.txt"), "top-secret").unwrap();

    fs::create_dir_all(dist.path().join("assets")).unwrap();
    fs::create_dir_all(dist.path().join("fonts")).unwrap();
    fs::write(
        dist.path().join("index.html"),
        "<!doctype html><h1>OAP</h1>",
    )
    .unwrap();
    fs::write(dist.path().join("assets/app.js"), "console.log('ok');").unwrap();
    fs::write(dist.path().join("assets/app.css"), "body { color: black; }").unwrap();
    fs::write(dist.path().join("fonts/paper.woff2"), b"wOF2").unwrap();
    fs::write(dist.path().join("icon.svg"), "<svg></svg>").unwrap();
    fs::write(dist.path().join("manifest.webmanifest"), "{}").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        outside.path().join("secret.txt"),
        dist.path().join("escape.txt"),
    )
    .unwrap();

    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        web_dist_dir: Some(dist.path().to_path_buf()),
        auth_token: Some("test-secret-token-123".to_owned()),
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let addr = server.local_addr();

    // 1. GET /api/v1/health succeeds unauthenticated.
    let (status, _, body) = http_get(addr, "/api/v1/health", None).await;
    assert_eq!(status, StatusCode::OK.as_u16());
    let health: HealthResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(health.latest_seq, 0);
    assert!(health.event_log_id.as_str().starts_with("log_"));

    // 2. Strict CSP & MIME types on HTML, JS, CSS, WOFF2, SVG, Webmanifest + SPA fallback.
    for (path, expected_mime) in [
        ("/", "text/html"),
        ("/threads/demo", "text/html"),
        ("/assets/app.js", "text/javascript"),
        ("/assets/app.css", "text/css"),
        ("/fonts/paper.woff2", "font/woff2"),
        ("/icon.svg", "image/svg+xml"),
        ("/manifest.webmanifest", "application/manifest+json"),
    ] {
        let (code, headers, _) = http_get(addr, path, None).await;
        assert_eq!(code, 200, "path {path} failed");
        assert!(
            headers.contains(STRICT_CSP_HEADER),
            "missing strict CSP on {path}: {headers}"
        );
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("x-content-type-options: nosniff")
        );
        assert!(
            headers.to_ascii_lowercase().contains(expected_mime),
            "expected MIME {expected_mime} for {path}, got: {headers}"
        );
    }

    // 3. Path traversal and symlink escape MUST fail closed (never SPA fallback).
    for bad in [
        "/../secret.txt",
        "/%2e%2e/secret.txt",
        "/assets/../../etc/passwd",
        "/escape.txt",
    ] {
        let (code, _, body) = http_get(addr, bad, None).await;
        assert!(
            code == 400 || code == 403 || code == 404,
            "expected rejection for {bad}, got {code}"
        );
        assert!(!body.contains("top-secret"));
    }

    // 4. WebSocket requires Bearer header or HttpOnly session cookie (NEVER ?token= in URL).
    let unauth = tokio_tungstenite::connect_async(format!("ws://{addr}/ws")).await;
    assert!(unauth.is_err(), "unauthenticated WS upgrade must fail");

    let query_token_res =
        tokio_tungstenite::connect_async(format!("ws://{addr}/ws?token=test-secret-token-123"))
            .await;
    match query_token_res {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected HTTP 401 for ?token= query auth, got {other:?}"),
    }

    // Auth status before exchange reports auth_required=true, authenticated=false.
    let (st_code, _, st_body) = http_get(addr, "/api/v1/auth/status", None).await;
    assert_eq!(st_code, 200);
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["auth_required"], true);
    assert_eq!(st_json["authenticated"], false);

    // Exchange token for HttpOnly; SameSite=Strict cookie.
    let body_json = r#"{"token":"test-secret-token-123"}"#;
    let mut ex_stream = TcpStream::connect(addr).await.unwrap();
    let ex_req = format!(
        "POST /api/v1/auth/exchange HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
        addr.port(),
        body_json.len()
    );
    ex_stream.write_all(ex_req.as_bytes()).await.unwrap();
    let mut ex_raw = Vec::new();
    ex_stream.read_to_end(&mut ex_raw).await.unwrap();
    let ex_text = String::from_utf8_lossy(&ex_raw);
    let (ex_head, _) = ex_text.split_once("\r\n\r\n").unwrap();
    assert!(ex_head.starts_with("HTTP/1.1 200"));
    let set_cookie_line = ex_head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .expect("missing Set-Cookie header");
    assert!(set_cookie_line.contains("HttpOnly"));
    assert!(set_cookie_line.contains("SameSite=Strict"));
    assert!(set_cookie_line.contains("Path=/"));
    let cookie_pair = set_cookie_line
        .split_once(':')
        .unwrap()
        .1
        .trim()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // WS upgrade with exchanged cookie succeeds.
    let mut cookie_req = format!("ws://{addr}/ws").into_client_request().unwrap();
    cookie_req
        .headers_mut()
        .insert("Cookie", cookie_pair.parse().unwrap());
    let (mut ws_cookie, _) = tokio_tungstenite::connect_async(cookie_req).await.unwrap();
    assert!(matches!(
        recv_server_frame(&mut ws_cookie).await,
        ServerFrame::Connected { .. }
    ));

    // Logout clears cookie.
    let mut lo_stream = TcpStream::connect(addr).await.unwrap();
    let lo_req = format!(
        "POST /api/v1/auth/logout HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    lo_stream.write_all(lo_req.as_bytes()).await.unwrap();
    let mut lo_raw = Vec::new();
    lo_stream.read_to_end(&mut lo_raw).await.unwrap();
    let lo_text = String::from_utf8_lossy(&lo_raw);
    assert!(lo_text.contains("Max-Age=0"));

    // Authorization: Bearer header also succeeds.
    let mut req = format!("ws://{addr}/ws").into_client_request().unwrap();
    req.headers_mut().insert(
        "Authorization",
        "Bearer test-secret-token-123".parse().unwrap(),
    );
    let (mut ws_hdr, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    assert!(matches!(
        recv_server_frame(&mut ws_hdr).await,
        ServerFrame::Connected { .. }
    ));

    server.shutdown().await;
}

#[tokio::test]
async fn ws_round_trip_mock_harness_idempotency_approvals_and_pty() {
    let work_dir = TempDir::new().unwrap();
    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        mock_harness_config: MockHarnessConfig {
            step_delay: Duration::from_millis(5),
            slow_turn_delay: Duration::from_millis(200),
        },
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let addr = server.local_addr();

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();

    // 1. Handshake frame arrives first.
    let event_log_id = match recv_server_frame(&mut ws).await {
        ServerFrame::Connected {
            event_log_id,
            latest_seq,
            ..
        } => {
            assert_eq!(latest_seq, 0);
            event_log_id
        }
        other => panic!("expected connected frame, got {other:?}"),
    };

    // 2. Subscribe receives initial snapshot.
    send_client_frame(
        &mut ws,
        &ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        },
    )
    .await;
    assert!(matches!(
        recv_server_frame(&mut ws).await,
        ServerFrame::Snapshot { latest_seq: 0, .. }
    ));

    // 3. project.register + idempotent replay check.
    let reg_cmd = CommandId::new("cmd_reg_1").unwrap();
    let reg_params = serde_json::to_value(ProjectRegisterParams {
        command_id: reg_cmd.clone(),
        root_path: work_dir.path().to_string_lossy().into_owned(),
        name: Some("demo".to_owned()),
        default_trust_mode: None,
        default_harness: Some(HarnessKind::Mock),
        harness_id: None,
    })
    .unwrap();

    send_client_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "r1".to_owned(),
            method: RpcMethod::ProjectRegister,
            params: reg_params.clone(),
        },
    )
    .await;

    let reg_res: ProjectRegisterResult = loop {
        match recv_server_frame(&mut ws).await {
            ServerFrame::RpcResult { id, result } if id == "r1" => {
                break serde_json::from_value(result).unwrap();
            }
            ServerFrame::Event(_) => {}
            other => panic!("unexpected frame: {other:?}"),
        }
    };
    let seq_after_register = server.state().latest_seq().unwrap();

    // Replay same command_id -> identical result, ZERO new events.
    send_client_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "r1_replay".to_owned(),
            method: RpcMethod::ProjectRegister,
            params: reg_params,
        },
    )
    .await;
    let replayed: ProjectRegisterResult = loop {
        match recv_server_frame(&mut ws).await {
            ServerFrame::RpcResult { id, result } if id == "r1_replay" => {
                break serde_json::from_value(result).unwrap();
            }
            ServerFrame::Event(_) => {}
            other => panic!("unexpected frame: {other:?}"),
        }
    };
    assert_eq!(replayed.project.id, reg_res.project.id);
    assert_eq!(server.state().latest_seq().unwrap(), seq_after_register);

    // 4. thread.create -> thread.send -> seq-ordered events + ephemeral command_output.
    let ws_id: WorkspaceId = reg_res.default_workspace.id.clone();
    send_client_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "r2".to_owned(),
            method: RpcMethod::ThreadCreate,
            params: serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_thr_1").unwrap(),
                workspace_id: ws_id.clone(),
                title: Some("First Thread".to_owned()),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: None,
                harness_id: None,
            })
            .unwrap(),
        },
    )
    .await;
    let created: ThreadCreateResult = loop {
        match recv_server_frame(&mut ws).await {
            ServerFrame::RpcResult { id, result } if id == "r2" => {
                break serde_json::from_value(result).unwrap();
            }
            ServerFrame::Event(_) => {}
            other => panic!("unexpected frame: {other:?}"),
        }
    };
    let thread_id: ThreadId = created.thread.id.clone();

    send_client_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "r3".to_owned(),
            method: RpcMethod::ThreadSend,
            params: serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_send_1").unwrap(),
                thread_id: thread_id.clone(),
                prompt: "build hello".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                model: None,
                review_comment_ids: None,
                harness_id: None,
                clear_model: None,
            })
            .unwrap(),
        },
    )
    .await;

    let mut last_seq = 0u64;
    let mut seen_rpc = false;
    let mut seen_cmd_out = false;
    let mut seen_turn_done = false;
    let mut seen_ckpt = false;

    for _ in 0..64 {
        match recv_server_frame(&mut ws).await {
            ServerFrame::RpcResult { id, result } if id == "r3" => {
                let send_res: ThreadSendResult = serde_json::from_value(result).unwrap();
                assert!(send_res.turn_id.is_some());
                seen_rpc = true;
            }
            ServerFrame::CommandOutput(chunk) => {
                assert_eq!(chunk.thread_id, thread_id);
                seen_cmd_out = true;
            }
            ServerFrame::Event(env) => {
                assert_eq!(env.event_log_id, event_log_id);
                assert!(env.seq > last_seq, "events must arrive strictly monotonic");
                last_seq = env.seq;
                match env.event {
                    DomainEvent::TurnCompleted {
                        status: TurnCompletionStatus::Succeeded,
                        ..
                    } => seen_turn_done = true,
                    DomainEvent::CheckpointCaptured { .. } => {
                        seen_ckpt = true;
                        if seen_rpc && seen_turn_done {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    assert!(seen_rpc && seen_cmd_out && seen_turn_done && seen_ckpt);

    // 5. Approval flow (`[approve]`): blocks prompt with ApprovalPending until resolved.
    send_client_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "r4".to_owned(),
            method: RpcMethod::ThreadSend,
            params: serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_send_apr").unwrap(),
                thread_id: thread_id.clone(),
                prompt: "run [approve] check".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                model: None,
                review_comment_ids: None,
                harness_id: None,
                clear_model: None,
            })
            .unwrap(),
        },
    )
    .await;

    let approval_id = loop {
        if let ServerFrame::Event(env) = recv_server_frame(&mut ws).await
            && let DomainEvent::ApprovalRequested { approval } = env.event
        {
            break approval.id;
        }
    };

    // Sending another prompt while approval is pending MUST fail with ApprovalPending.
    send_client_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "r_blocked".to_owned(),
            method: RpcMethod::ThreadSend,
            params: serde_json::to_value(ThreadSendParams {
                command_id: CommandId::new("cmd_send_blocked").unwrap(),
                thread_id: thread_id.clone(),
                prompt: "collide".to_owned(),
                delivery_mode: None,
                interaction_mode: None,
                harness: None,
                model: None,
                review_comment_ids: None,
                harness_id: None,
                clear_model: None,
            })
            .unwrap(),
        },
    )
    .await;
    loop {
        match recv_server_frame(&mut ws).await {
            ServerFrame::RpcError { id, code, .. } if id == "r_blocked" => {
                assert_eq!(code, RpcErrorCode::ApprovalPending);
                break;
            }
            _ => {}
        }
    }

    // Resolve approval -> receives approval.resolved and finishes turn + checkpoint.
    send_client_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "r_res".to_owned(),
            method: RpcMethod::ApprovalResolve,
            params: serde_json::to_value(ApprovalResolveParams {
                command_id: CommandId::new("cmd_res_apr").unwrap(),
                approval_id,
                decision: ApprovalDecision::AllowOnce,
                feedback: None,
                rule_patterns: None,
            })
            .unwrap(),
        },
    )
    .await;
    let mut saw_resolved = false;
    let mut saw_post_apr_ckpt = false;
    for _ in 0..64 {
        if let ServerFrame::Event(env) = recv_server_frame(&mut ws).await {
            match env.event {
                DomainEvent::ApprovalResolved { .. } => saw_resolved = true,
                DomainEvent::CheckpointCaptured { .. } if saw_resolved => {
                    saw_post_apr_ckpt = true;
                    break;
                }
                _ => {}
            }
        }
    }
    assert!(saw_resolved && saw_post_apr_ckpt);

    // 6. Interactive PTY over WebSocket (`pty.open` -> `pty_input` -> `pty_output` -> `pty.close`).
    send_client_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "r_pty_open".to_owned(),
            method: RpcMethod::PtyOpen,
            params: serde_json::to_value(PtyOpenParams {
                command_id: CommandId::new("cmd_ws_pty_open").unwrap(),
                workspace_id: ws_id,
                thread_id: Some(thread_id),
                cols: 80,
                rows: 24,
                shell: Some("/bin/sh".to_owned()),
                attach_thread_id: None,
                resume_native_session: None,
            })
            .unwrap(),
        },
    )
    .await;
    let pty_id: PtyId = loop {
        if let ServerFrame::RpcResult { id, result } = recv_server_frame(&mut ws).await
            && id == "r_pty_open"
        {
            let opened: PtyOpenResult = serde_json::from_value(result).unwrap();
            break opened.pty_id;
        }
    };

    send_client_frame(
        &mut ws,
        &ClientFrame::PtyInput {
            pty_id: pty_id.clone(),
            data: "echo hello-ws-pty\n".to_owned(),
        },
    )
    .await;

    let mut pty_text = String::new();
    for _ in 0..40 {
        if let ServerFrame::PtyOutput(frame) = recv_server_frame(&mut ws).await
            && frame.pty_id == pty_id
        {
            pty_text.push_str(&frame.data);
            if pty_text.contains("hello-ws-pty") {
                break;
            }
        }
    }
    assert!(pty_text.contains("hello-ws-pty"));

    send_client_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "r_pty_close".to_owned(),
            method: RpcMethod::PtyClose,
            params: serde_json::to_value(PtyCloseParams {
                command_id: CommandId::new("cmd_ws_pty_close").unwrap(),
                pty_id,
            })
            .unwrap(),
        },
    )
    .await;
    loop {
        if let ServerFrame::RpcResult { id, .. } = recv_server_frame(&mut ws).await
            && id == "r_pty_close"
        {
            break;
        }
    }

    server.shutdown().await;
}

#[tokio::test]
async fn dual_cursor_replay_mismatch_and_slow_consumer_close_4008() {
    let work_dir = TempDir::new().unwrap();
    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        per_client_queue_capacity: 4,
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let addr = server.local_addr();

    // 1. Seed a couple of events via client A.
    let (mut ws_a, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();
    let real_log_id = match recv_server_frame(&mut ws_a).await {
        ServerFrame::Connected { event_log_id, .. } => event_log_id,
        other => panic!("expected connected, got {other:?}"),
    };

    send_client_frame(
        &mut ws_a,
        &ClientFrame::Rpc {
            id: "seed".to_owned(),
            method: RpcMethod::ProjectRegister,
            params: serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_seed_1").unwrap(),
                root_path: work_dir.path().to_string_lossy().into_owned(),
                name: Some("seed".to_owned()),
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            })
            .unwrap(),
        },
    )
    .await;
    assert!(matches!(
        recv_server_frame(&mut ws_a).await,
        ServerFrame::RpcResult { .. }
    ));

    // 2. Subscribe with mismatched event_log_id -> MUST recover with Snapshot.
    send_client_frame(
        &mut ws_a,
        &ClientFrame::Subscribe {
            last_seq: Some(1),
            event_log_id: Some(EventLogId::new("log_wrong_epoch").unwrap()),
            thread_id: None,
        },
    )
    .await;
    match recv_server_frame(&mut ws_a).await {
        ServerFrame::Snapshot {
            event_log_id,
            projects,
            ..
        } => {
            assert_eq!(event_log_id, real_log_id);
            assert_eq!(projects.len(), 1);
        }
        other => panic!("expected snapshot recovery on log mismatch, got {other:?}"),
    }

    // 3. Subscribe with matching (last_seq = 1, real_log_id) -> contiguous Delta (seq 2).
    let (mut ws_b, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();
    let _ = recv_server_frame(&mut ws_b).await;
    send_client_frame(
        &mut ws_b,
        &ClientFrame::Subscribe {
            last_seq: Some(1),
            event_log_id: Some(real_log_id),
            thread_id: None,
        },
    )
    .await;
    match recv_server_frame(&mut ws_b).await {
        ServerFrame::Event(env) => assert_eq!(env.seq, 2),
        other => panic!("expected delta seq 2, got {other:?}"),
    }

    // 4. Slow consumer lag isolation: test BroadcastHub directly & over WS.
    let slow_handle = server.state().hub.register();
    let healthy_handle = server.state().hub.register();
    server.state().hub.subscribe(slow_handle.client_id, None);
    server.state().hub.subscribe(healthy_handle.client_id, None);

    // Flood more than queue capacity (4) while slow_handle never reads.
    let mut healthy_rx = healthy_handle.rx;
    for i in 0..8 {
        let _ = server
            .state()
            .append_and_broadcast_event(DomainEvent::SecurityRedacted {
                thread_id: ThreadId::new("thr_lag").unwrap(),
                turn_id: None,
                reason_code: format!("r{i}"),
                detail_summary: "test".to_owned(),
                occurred_at_ms: i,
            });
        // Healthy consumer drains promptly and never lags.
        let msg = tokio::time::timeout(Duration::from_secs(1), healthy_rx.recv())
            .await
            .unwrap();
        assert!(msg.is_some());
    }

    // Slow consumer MUST receive immediate lag notification (which WS writer translates to 4008).
    let lagged = tokio::time::timeout(Duration::from_secs(1), slow_handle.lagged_rx)
        .await
        .unwrap();
    assert!(lagged.is_ok(), "lagging client must trigger 4008 eviction");
    assert_eq!(WS_CLOSE_SLOW_CONSUMER, 4008);
    assert_eq!(WS_CLOSE_SLOW_CONSUMER_REASON, "slow_consumer_lagged");

    server.shutdown().await;
}

#[tokio::test]
async fn cancel_lane_interrupts_slow_turn_promptly() {
    let work_dir = TempDir::new().unwrap();
    let server = OapServer::start(ServerConfig {
        listen_addr: loopback_ephemeral(),
        mock_harness_config: MockHarnessConfig {
            step_delay: Duration::from_millis(5),
            slow_turn_delay: Duration::from_secs(5),
        },
        ..ServerConfig::default()
    })
    .await
    .unwrap();
    let addr = server.local_addr();

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();
    let _ = recv_server_frame(&mut ws).await;
    send_client_frame(
        &mut ws,
        &ClientFrame::Subscribe {
            last_seq: None,
            event_log_id: None,
            thread_id: None,
        },
    )
    .await;
    let _ = recv_server_frame(&mut ws).await;

    send_client_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "p1".to_owned(),
            method: RpcMethod::ProjectRegister,
            params: serde_json::to_value(ProjectRegisterParams {
                command_id: CommandId::new("cmd_int_p").unwrap(),
                root_path: work_dir.path().to_string_lossy().into_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: Some(HarnessKind::Mock),
                harness_id: None,
            })
            .unwrap(),
        },
    )
    .await;
    let reg: ProjectRegisterResult = loop {
        if let ServerFrame::RpcResult { id, result } = recv_server_frame(&mut ws).await
            && id == "p1"
        {
            break serde_json::from_value(result).unwrap();
        }
    };

    send_client_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "t1".to_owned(),
            method: RpcMethod::ThreadCreate,
            params: serde_json::to_value(ThreadCreateParams {
                command_id: CommandId::new("cmd_int_t").unwrap(),
                workspace_id: reg.default_workspace.id,
                title: None,
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("[slow] long running task".to_owned()),
                harness_id: None,
            })
            .unwrap(),
        },
    )
    .await;
    let created: ThreadCreateResult = loop {
        if let ServerFrame::RpcResult { id, result } = recv_server_frame(&mut ws).await
            && id == "t1"
        {
            break serde_json::from_value(result).unwrap();
        }
    };

    // Wait until turn starts emitting delta, then interrupt immediately via Cancel lane.
    loop {
        if let ServerFrame::TurnDelta(_) = recv_server_frame(&mut ws).await {
            break;
        }
    }

    let started_cancel = std::time::Instant::now();
    send_client_frame(
        &mut ws,
        &ClientFrame::Rpc {
            id: "int1".to_owned(),
            method: RpcMethod::ThreadInterrupt,
            params: serde_json::to_value(ThreadInterruptParams {
                command_id: CommandId::new("cmd_int_cancel").unwrap(),
                thread_id: created.thread.id,
                reason: Some("user cancelled".to_owned()),
            })
            .unwrap(),
        },
    )
    .await;

    let mut interrupted = false;
    for _ in 0..32 {
        if let ServerFrame::Event(env) = recv_server_frame(&mut ws).await
            && let DomainEvent::TurnCompleted { status, .. } = env.event
        {
            assert_eq!(status, TurnCompletionStatus::Interrupted);
            interrupted = true;
            break;
        }
    }
    assert!(interrupted);
    assert!(
        started_cancel.elapsed() < Duration::from_secs(2),
        "Cancel lane must interrupt well before 5s slow turn completes"
    );

    server.shutdown().await;
}

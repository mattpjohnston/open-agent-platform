#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Black-box tests of the native harness: sessions driven through the public traits against local
//! HTTP and TLS stub servers, with tools working on real files.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use data_encoding::BASE64;
use oap_domain::{
    HarnessKind, InteractionMode, RpcErrorCode, ThreadId, ToolStatus, TrustMode,
    TurnCompletionStatus, TurnId,
};
use oap_harness::native::retry::RetryPolicy;
use oap_harness::native::{ApiKey, NativeConfig, NativeHarness, ProviderKind, TlsRoots};
use oap_harness::{
    Harness, HarnessError, HarnessEvent, HarnessRegistry, HarnessSession, HarnessSessionConfig,
    TurnRequest,
};
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, broadcast};
use tokio_rustls::TlsAcceptor;

// ---------------------------------------------------------------------------------------------
// Stub server
// ---------------------------------------------------------------------------------------------

// Throwaway self-signed certificates for `localhost`, valid until 2126 and used nowhere else:
// openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 36500 \
//   -subj "/CN=oap test" -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE
const SERVER_CERT: &str = "MIIBbzCCARWgAwIBAgIUdzyAQHGaXtcwo97A+cHaUGeGjLYwCgYIKoZIzj0EAwIwEzERMA8GA1UEAwwIb2FwIHRlc3QwIBcNMjYxMjI4MTUzNTM5WhgPMjEyNjEyMDQxNTM1MzlaMBMxETAPBgNVBAMMCG9hcCB0ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExz5SY5R/yQny6S+VRFmYWiNlXvkdl345sAJ3L1AcIHuGMw4dQhR94FSqencRO9C5E3nky9F2tKormqCEn46G9qNFMEMwHQYDVR0OBBYEFOK0ezkelRpLwge+t1cY9UKXfnHuMBQGA1UdEQQNMAuCCWxvY2FsaG9zdDAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAMCA0gAMEUCIBS6zmMNnFQshxqb2/3OyTC/0YVGLq+7gw/Ol8ImU9dCAiEAupcT7dD2V9yuylJuvfqpvq7Gcq7mBAekOtucVntRANE=";
const SERVER_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgUauecIZ1in0YoMRnggLEVYCIs099zQ84H/k035JPPVKhRANCAATHPlJjlH/JCfLpL5VEWZhaI2Ve+R2XfjmwAncvUBwge4YzDh1CFH3gVKp6dxE70LkTeeTL0Xa0qiuaoISfjob2";
const OTHER_CERT: &str = "MIIBbzCCARWgAwIBAgIUZmdM1L1h+iRfi/Q4+EBPGBoQK3YwCgYIKoZIzj0EAwIwEzERMA8GA1UEAwwIb2FwIHRlc3QwIBcNMjYxMjI4MTUzNTM5WhgPMjEyNjEyMDQxNTM1MzlaMBMxETAPBgNVBAMMCG9hcCB0ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbu2TuRaCMaAri5cGjMv2S9uk/2O0xQARMHIfTBLL9ViLTAH+GM1OwIuDSIOPF29QgIcTp9ncJmpTRVSwXlJnMaNFMEMwHQYDVR0OBBYEFDylUzaKr8qp4t8AFp0c85qh0HTlMBQGA1UdEQQNMAuCCWxvY2FsaG9zdDAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAMCA0gAMEUCIGkEv7HdyQCQgljz/hXLPI4GcrLqfkkENx+grDTIbcLCAiEAgnpVU503A9TtsVhigyStgQZgGvpGhp2n56OaTVd4Q3s=";

const KEY: &str = "stub-credential";

fn certificate(encoded: &str) -> CertificateDer<'static> {
    BASE64.decode(encoded.as_bytes()).unwrap().into()
}

fn trusting(encoded: &str) -> TlsRoots {
    let mut roots = RootCertStore::empty();
    roots.add(certificate(encoded)).unwrap();
    TlsRoots::custom(roots)
}

#[derive(Debug, Clone)]
struct Request {
    server_name: Option<String>,
    headers: HashMap<String, String>,
    body: Value,
}

#[derive(Clone)]
enum Reply {
    Now(String),
    /// Sent once the gate opens.
    After(Arc<Notify>, String),
    /// Sent, then the connection is held open until the client leaves.
    Hang(String),
}

struct Stub {
    port: u16,
    requests: Arc<Mutex<Vec<Request>>>,
    connections: Arc<Mutex<usize>>,
    /// Signalled when the client leaves a [`Reply::Hang`].
    client_left: Arc<Notify>,
}

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

impl Stub {
    async fn http(replies: Vec<Reply>) -> Self {
        Self::start(None, replies).await
    }

    async fn tls(replies: Vec<Reply>) -> Self {
        // Reason (2026-12-28): the same ring provider the client uses, see native/http.rs.
        #[allow(deprecated)]
        let ring = Arc::new(rustls::crypto::ring::default_provider());
        let key = BASE64.decode(SERVER_KEY.as_bytes()).unwrap();
        let config = ServerConfig::builder_with_provider(ring)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate(SERVER_CERT)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
            )
            .unwrap();
        Self::start(Some(TlsAcceptor::from(Arc::new(config))), replies).await
    }

    /// Answers request N with reply N, repeating the last one.
    async fn start(tls: Option<TlsAcceptor>, replies: Vec<Reply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stub = Self {
            port: listener.local_addr().unwrap().port(),
            requests: Arc::default(),
            connections: Arc::default(),
            client_left: Arc::default(),
        };
        let (requests, connections, client_left) = (
            Arc::clone(&stub.requests),
            Arc::clone(&stub.connections),
            Arc::clone(&stub.client_left),
        );
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                *connections.lock().unwrap() += 1;
                let (tls, replies) = (tls.clone(), replies.clone());
                let (requests, client_left) = (Arc::clone(&requests), Arc::clone(&client_left));
                tokio::spawn(async move {
                    let mut name = None;
                    let mut socket: Box<dyn Io> = match tls {
                        None => Box::new(socket),
                        Some(tls) => {
                            let Ok(stream) = tls.accept(socket).await else {
                                return;
                            };
                            name = stream.get_ref().1.server_name().map(ToOwned::to_owned);
                            Box::new(stream)
                        }
                    };
                    let Some(request) = read_request(&mut socket, name).await else {
                        return;
                    };
                    let number = {
                        let mut requests = requests.lock().unwrap();
                        requests.push(request);
                        requests.len() - 1
                    };
                    let (text, hang) = match replies[number.min(replies.len() - 1)].clone() {
                        Reply::Now(text) => (text, false),
                        Reply::After(gate, text) => {
                            gate.notified().await;
                            (text, false)
                        }
                        Reply::Hang(text) => (text, true),
                    };
                    let _ = socket.write_all(text.as_bytes()).await;
                    let _ = socket.flush().await;
                    if hang {
                        let mut scratch = [0; 64];
                        while matches!(socket.read(&mut scratch).await, Ok(read) if read > 0) {}
                        client_left.notify_one();
                    }
                    let _ = socket.shutdown().await;
                });
            }
        });
        stub
    }

    fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    fn config(&self) -> NativeConfig {
        config(&format!("http://127.0.0.1:{}", self.port))
    }
}

async fn read_request(socket: &mut Box<dyn Io>, server_name: Option<String>) -> Option<Request> {
    let mut raw = Vec::new();
    let head_end = loop {
        if socket.read_buf(&mut raw).await.ok()? == 0 {
            return None;
        }
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let head = String::from_utf8(raw[..head_end].to_vec()).ok()?;
    let headers: HashMap<String, String> = head
        .lines()
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
        .collect();
    let length: usize = headers.get("content-length")?.parse().ok()?;
    while raw.len() < head_end + length {
        if socket.read_buf(&mut raw).await.ok()? == 0 {
            return None;
        }
    }
    Some(Request {
        server_name,
        headers,
        body: serde_json::from_slice(&raw[head_end..]).ok()?,
    })
}

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

fn sse(frames: &[Value]) -> String {
    let mut reply = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n".to_owned();
    for frame in frames {
        write!(reply, "data: {frame}\n\n").unwrap();
    }
    reply
}

fn text_frames(text: &str) -> Vec<Value> {
    vec![
        json!({ "type": "message_start", "message": { "usage": { "input_tokens": 3 } } }),
        json!({ "type": "content_block_start", "index": 0, "content_block": { "type": "text", "text": "" } }),
        json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "text_delta", "text": text } }),
    ]
}

fn stop(reason: &str) -> [Value; 2] {
    [
        json!({ "type": "message_delta", "delta": { "stop_reason": reason } }),
        json!({ "type": "message_stop" }),
    ]
}

fn says(text: &str) -> String {
    let mut frames = text_frames(text);
    frames.extend(stop("end_turn"));
    sse(&frames)
}

/// A reply calling tools, with IDs `call_0`, `call_1` and so on.
fn calls(tools: &[(&str, Value)], reason: &str) -> String {
    let mut frames = vec![json!({ "type": "message_start", "message": {} })];
    for (index, (name, input)) in tools.iter().enumerate() {
        frames.extend([
            json!({ "type": "content_block_start", "index": index, "content_block": { "type": "tool_use", "id": format!("call_{index}"), "name": name, "input": {} } }),
            json!({ "type": "content_block_delta", "index": index, "delta": { "type": "input_json_delta", "partial_json": input.to_string() } }),
        ]);
    }
    frames.extend(stop(reason));
    sse(&frames)
}

fn config(url: &str) -> NativeConfig {
    let key = ApiKey::new(KEY);
    let mut config =
        NativeConfig::new(ProviderKind::AnthropicMessages, url, "claude-opus-5-6", key);
    config.stall_timeout = Duration::from_secs(10);
    config.retry = RetryPolicy {
        base_delay: Duration::from_millis(1),
        ..RetryPolicy::default()
    };
    config
}

fn session_config(workspace: &Path, mode: InteractionMode) -> HarnessSessionConfig {
    HarnessSessionConfig {
        thread_id: ThreadId::new("thr_native").unwrap(),
        workspace_path: workspace.to_owned(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: mode,
        model: None,
        native_session_id: None,
        canary_token: Some("canary-value".to_owned()),
    }
}

async fn open(
    config: NativeConfig,
    workspace: &Path,
    mode: InteractionMode,
) -> Box<dyn HarnessSession> {
    NativeHarness::new(config)
        .start(session_config(workspace, mode))
        .await
        .unwrap()
}

fn turn(id: &str) -> TurnRequest {
    TurnRequest {
        turn_id: TurnId::new(id).unwrap(),
        prompt: format!("prompt of {id}"),
        interaction_mode: InteractionMode::Build,
        model: None,
    }
}

type Events = broadcast::Receiver<HarnessEvent>;

/// Collects events up to and including the first that matches.
async fn until(events: &mut Events, stop: impl Fn(&HarnessEvent) -> bool) -> Vec<HarnessEvent> {
    let collect = async {
        let mut seen = Vec::new();
        loop {
            seen.push(events.recv().await.unwrap());
            if stop(seen.last().unwrap()) {
                return seen;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), collect)
        .await
        .expect("the expected event never came")
}

const fn is_end(event: &HarnessEvent) -> bool {
    matches!(event, HarnessEvent::TurnCompleted { .. })
}

async fn run(session: &dyn HarnessSession, id: &str) -> Vec<HarnessEvent> {
    let mut events = session.events();
    session.send_turn(turn(id)).await.unwrap();
    until(&mut events, is_end).await
}

fn end(events: &[HarnessEvent]) -> (TurnCompletionStatus, Option<RpcErrorCode>, String) {
    match events.last() {
        Some(HarnessEvent::TurnCompleted {
            status,
            error_code,
            summary,
            ..
        }) => (*status, *error_code, summary.clone().unwrap_or_default()),
        other => panic!("not a terminal event: {other:?}"),
    }
}

fn statuses(events: &[HarnessEvent]) -> Vec<(&str, ToolStatus)> {
    events
        .iter()
        .filter_map(|event| match event {
            HarnessEvent::ToolResult {
                tool_name, status, ..
            } => Some((tool_name.as_str(), *status)),
            _ => None,
        })
        .collect()
}

/// Content blocks of a request's last message.
fn last_blocks(body: &Value) -> Vec<Value> {
    let last = body["messages"].as_array().unwrap().last().unwrap();
    assert_eq!(last["role"], "user");
    last["content"].as_array().unwrap().clone()
}

/// Failure flag and text of a tool result block.
fn outcome(block: &Value) -> (bool, String) {
    assert_eq!(block["type"], "tool_result", "{block}");
    let content = &block["content"];
    let text = content
        .as_str()
        .or_else(|| content[0]["text"].as_str())
        .unwrap_or_else(|| panic!("no text in {block}"));
    (block["is_error"] == json!(true), text.to_owned())
}

/// Has the model call `tools` in one reply, and returns what it was told about each.
async fn use_tools(
    workspace: &Path,
    mode: InteractionMode,
    tools: &[(&str, Value)],
) -> Vec<(bool, String)> {
    let replies = vec![
        Reply::Now(calls(tools, "tool_use")),
        Reply::Now(says("done")),
    ];
    let stub = Stub::http(replies).await;
    let session = open(stub.config(), workspace, mode).await;
    let events = run(session.as_ref(), "turn_tools").await;
    assert_eq!(end(&events).0, TurnCompletionStatus::Succeeded);
    let results = last_blocks(&stub.requests()[1].body);
    assert_eq!(results.len(), tools.len());
    results.iter().map(outcome).collect()
}

// ---------------------------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn tls_reaches_a_server_whose_root_was_supplied() {
    let stub = Stub::tls(vec![Reply::Now(says("over tls"))]).await;
    let url = format!("https://localhost:{}", stub.port);
    let workspace = tempfile::tempdir().unwrap();
    let session = open(
        config(&url).with_tls_roots(trusting(SERVER_CERT)),
        workspace.path(),
        InteractionMode::Build,
    )
    .await;

    let events = run(session.as_ref(), "turn_tls").await;
    assert_eq!(end(&events).0, TurnCompletionStatus::Succeeded);
    assert!(events.iter().any(
        |event| matches!(event, HarnessEvent::AssistantMessage { content, .. } if content == "over tls")
    ));
    let request = &stub.requests()[0];
    assert_eq!(request.server_name.as_deref(), Some("localhost"));
    assert_eq!(request.headers["x-api-key"], KEY);
}

#[tokio::test]
async fn an_untrusted_certificate_fails_closed_without_retries() {
    let workspace = tempfile::tempdir().unwrap();
    let cases = [
        ("another root", "localhost", trusting(OTHER_CERT)),
        ("public roots only", "localhost", TlsRoots::webpki()),
        (
            "no roots",
            "localhost",
            TlsRoots::custom(RootCertStore::empty()),
        ),
        ("wrong host name", "127.0.0.1", trusting(SERVER_CERT)),
    ];
    for (case, host, roots) in cases {
        let stub = Stub::tls(vec![Reply::Now(says("must not arrive"))]).await;
        let url = format!("https://{host}:{}", stub.port);
        let session = open(
            config(&url).with_tls_roots(roots),
            workspace.path(),
            InteractionMode::Build,
        )
        .await;
        let (status, code, summary) = end(&run(session.as_ref(), "turn_untrusted").await);
        assert_eq!(status, TurnCompletionStatus::Failed, "{case}");
        assert_eq!(code, Some(RpcErrorCode::HarnessUnavailable), "{case}");
        assert!(summary.contains("not trusted"), "{case}: {summary}");
        assert!(stub.requests().is_empty(), "{case}: a request was sent");
        assert_eq!(*stub.connections.lock().unwrap(), 1, "{case}: retried");
    }
}

#[tokio::test]
async fn interrupting_a_stream_closes_the_tls_connection() {
    let stub = Stub::tls(vec![
        Reply::Hang(sse(&text_frames("partial"))),
        Reply::Now(says("again")),
    ])
    .await;
    let url = format!("https://localhost:{}", stub.port);
    let workspace = tempfile::tempdir().unwrap();
    let session = open(
        config(&url).with_tls_roots(trusting(SERVER_CERT)),
        workspace.path(),
        InteractionMode::Build,
    )
    .await;
    let mut events = session.events();
    let request = turn("turn_cut");
    session.send_turn(request.clone()).await.unwrap();
    until(&mut events, |event| {
        matches!(event, HarnessEvent::AssistantDelta { .. })
    })
    .await;

    let other = TurnId::new("turn_other").unwrap();
    assert!(!session.interrupt(&other, None).await.unwrap());
    assert!(session.interrupt(&request.turn_id, None).await.unwrap());
    let status = end(&until(&mut events, is_end).await).0;
    assert_eq!(status, TurnCompletionStatus::Interrupted);
    tokio::time::timeout(Duration::from_secs(5), stub.client_left.notified())
        .await
        .expect("the connection was left open");

    // The session is still usable, and nothing is left to interrupt.
    assert!(!session.interrupt(&request.turn_id, None).await.unwrap());
    let status = end(&run(session.as_ref(), "turn_next").await).0;
    assert_eq!(status, TurnCompletionStatus::Succeeded);
}

#[tokio::test]
async fn unsafe_endpoints_are_refused_before_any_connection() {
    let workspace = tempfile::tempdir().unwrap();
    let refused = [
        "http://api.anthropic.com",
        "http://192.168.0.10:8080",
        "http://localhost.example.com",
        "http://user:hunter2@127.0.0.1:1",
        "https://user:hunter2@api.anthropic.com",
        "https://user@api.anthropic.com",
        "ftp://127.0.0.1",
    ];
    let start = async |config: NativeConfig| {
        NativeHarness::new(config)
            .start(session_config(workspace.path(), InteractionMode::Build))
            .await
    };
    for url in refused {
        let error = start(config(url).with_tls_roots(TlsRoots::webpki()))
            .await
            .unwrap_err();
        assert!(matches!(error, HarnessError::InvalidConfig(_)), "{url}");
        assert!(!error.to_string().contains("hunter2"), "{error}");
        assert!(!error.to_string().contains(KEY), "{error}");
    }
    let error = start(config("https://api.anthropic.com"))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("trust roots"), "{error}");
    for url in [
        "https://api.anthropic.com",
        "http://localhost:1",
        "http://[::1]:1",
    ] {
        let session = start(config(url).with_tls_roots(TlsRoots::webpki()))
            .await
            .unwrap();
        assert!(!format!("{session:?}").contains(KEY));
    }
}

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_registry_quarantines_native_and_only_opt_in_configuration_makes_it_available() {
    assert!(matches!(
        HarnessRegistry::default().get(HarnessKind::Native),
        Err(HarnessError::Unavailable(_))
    ));
    let native = HarnessRegistry::default()
        .with_native(NativeHarness::from_env())
        .get(HarnessKind::Native)
        .unwrap();
    assert_eq!(native.kind(), HarnessKind::Native);
    let promised = HarnessKind::Native.capabilities();
    assert_eq!(
        native.capabilities().supports_steer,
        promised.supports_steer
    );
    assert_eq!(
        native.capabilities().supports_plan_mode,
        promised.supports_plan_mode
    );

    let workspace = tempfile::tempdir().unwrap();
    let cfg = || session_config(workspace.path(), InteractionMode::Build);
    let harness = |vars: &[(&str, &str)]| {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        NativeHarness::from_vars(|name| vars.get(name).cloned())
    };
    let provider = ("OAP_NATIVE_PROVIDER", "openai");
    let key = ("OAP_NATIVE_API_KEY", KEY);
    for vars in [&[][..], &[provider], &[key, ("OAP_NATIVE_PROVIDER", "x")]] {
        let harness = harness(vars);
        assert!(!harness.detect().await.available, "{vars:?}");
        let error = harness.start(cfg()).await.unwrap_err();
        assert!(matches!(error, HarnessError::Unavailable(_)), "{error}");
    }

    let harness = harness(&[provider, key]);
    assert!(harness.detect().await.available);
    let no_model = harness.start(cfg()).await.unwrap_err();
    assert!(matches!(no_model, HarnessError::InvalidConfig(_)));
    let model = Some("some-model".to_owned());
    let chosen = HarnessSessionConfig { model, ..cfg() };
    harness.start(chosen.clone()).await.unwrap();
    let sandboxed = HarnessSessionConfig {
        trust_mode: TrustMode::VaultSandbox,
        ..chosen
    };
    let error = harness.start(sandboxed).await.unwrap_err();
    assert!(matches!(error, HarnessError::Unsupported(_)), "{error}");
}

// ---------------------------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_turn_reads_edits_and_answers() {
    let workspace = tempfile::tempdir().unwrap();
    let file = workspace.path().join("greeting.txt");
    std::fs::write(&file, "hello\nworld\n").unwrap();
    let edit =
        json!({ "path": "greeting.txt", "edits": [{ "old_text": "world", "new_text": "oap" }] });
    let stub = Stub::http(vec![
        Reply::Now(calls(
            &[("read", json!({ "path": "greeting.txt" }))],
            "tool_use",
        )),
        Reply::Now(calls(&[("edit", edit)], "tool_use")),
        Reply::Now(says("Changed the greeting.")),
    ])
    .await;
    let session = open(stub.config(), workspace.path(), InteractionMode::Build).await;
    let events = run(session.as_ref(), "turn_loop").await;

    assert_eq!(
        end(&events),
        (TurnCompletionStatus::Succeeded, None, String::new())
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "hello\noap\n");
    assert_eq!(
        statuses(&events),
        [
            ("read", ToolStatus::Succeeded),
            ("edit", ToolStatus::Succeeded)
        ]
    );
    assert!(matches!(events[0], HarnessEvent::TurnStarted { .. }));
    assert_eq!(events.iter().filter(|event| is_end(event)).count(), 1);

    let requests = stub.requests();
    assert_eq!(requests.len(), 3);
    let read = last_blocks(&requests[1].body);
    assert_eq!(outcome(&read[0]), (false, "hello\nworld\n".to_owned()));
    let edited = last_blocks(&requests[2].body);
    assert!(!outcome(&edited[0]).0);
    let offered: Vec<&str> = requests[0].body["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(offered, ["read", "glob", "grep", "edit", "write", "bash"]);
}

#[tokio::test]
async fn plan_mode_refuses_every_mutating_tool() {
    let workspace = tempfile::tempdir().unwrap();
    let file = workspace.path().join("kept.txt");
    std::fs::write(&file, "before\n").unwrap();
    let mutations = [
        (
            "edit",
            json!({ "path": "kept.txt", "edits": [{ "old_text": "before", "new_text": "after" }] }),
        ),
        ("write", json!({ "path": "new.txt", "content": "x" })),
        ("bash", json!({ "command": "touch made-by-bash" })),
        ("read", json!({ "path": "kept.txt" })),
    ];
    let blocked = [
        ("edit", ToolStatus::Blocked),
        ("write", ToolStatus::Blocked),
        ("bash", ToolStatus::Blocked),
        ("read", ToolStatus::Succeeded),
    ];
    // The lock holds when either the session or just this turn is in Plan mode.
    for (session_mode, turn_mode) in [
        (InteractionMode::Plan, InteractionMode::Build),
        (InteractionMode::Build, InteractionMode::Plan),
    ] {
        let stub = Stub::http(vec![
            Reply::Now(calls(&mutations, "tool_use")),
            Reply::Now(says("the plan")),
        ])
        .await;
        let session = open(stub.config(), workspace.path(), session_mode).await;
        let mut events = session.events();
        let request = TurnRequest {
            interaction_mode: turn_mode,
            ..turn("turn_plan")
        };
        session.send_turn(request).await.unwrap();
        let events = until(&mut events, is_end).await;
        assert_eq!(statuses(&events), blocked);
        assert_eq!(end(&events).0, TurnCompletionStatus::Succeeded);
        for result in &last_blocks(&stub.requests()[1].body)[..3] {
            let (failed, text) = outcome(result);
            assert!(failed && text.contains("Plan mode"), "{text}");
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "before\n");
        assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 1);
    }
}

#[tokio::test]
async fn file_tools_cannot_leave_the_workspace() {
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, "outside secret\n").unwrap();
    let workspace = tempfile::tempdir().unwrap();
    symlink(&secret, workspace.path().join("file_link")).unwrap();
    symlink(outside.path(), workspace.path().join("dir_link")).unwrap();
    symlink(
        outside.path().join("absent.txt"),
        workspace.path().join("dangling"),
    )
    .unwrap();
    let up = format!(
        "../{}/secret.txt",
        outside.path().file_name().unwrap().to_str().unwrap()
    );
    let existing = [
        "file_link",
        "dir_link/secret.txt",
        up.as_str(),
        secret.to_str().unwrap(),
    ];

    let mut tools = Vec::new();
    for path in existing {
        tools.push(("read", json!({ "path": path })));
        tools.push(("write", json!({ "path": path, "content": "overwritten" })));
        tools.push((
            "edit",
            json!({ "path": path, "edits": [{ "old_text": "outside", "new_text": "changed" }] }),
        ));
        tools.push(("grep", json!({ "pattern": "secret", "path": path })));
    }
    for path in ["dir_link/new.txt", "dangling", "missing/../../new.txt"] {
        tools.push(("write", json!({ "path": path, "content": "created" })));
    }
    tools.push(("glob", json!({ "pattern": "*", "path": "dir_link" })));
    let results = use_tools(workspace.path(), InteractionMode::Build, &tools).await;
    for ((name, input), (failed, text)) in tools.iter().zip(&results) {
        assert!(failed, "{name} {input} was allowed: {text}");
        assert!(!text.contains("outside secret"), "{name} {input}: {text}");
    }
    assert_eq!(
        std::fs::read_to_string(&secret).unwrap(),
        "outside secret\n"
    );
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 1);

    // A search of the workspace itself does not follow the links either.
    let searches = [
        ("grep", json!({ "pattern": "secret" })),
        ("glob", json!({ "pattern": "**/*.txt" })),
    ];
    for (failed, text) in use_tools(workspace.path(), InteractionMode::Build, &searches).await {
        assert_eq!((failed, text.as_str()), (false, "[oap] No matches."));
    }
}

#[tokio::test]
async fn file_tools_work_within_the_workspace() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    std::fs::create_dir_all(root.join("src/deep")).unwrap();
    std::fs::create_dir_all(root.join("target")).unwrap();
    std::fs::write(root.join("src/deep/[id].rs"), "fn needle() {}\n").unwrap();
    std::fs::write(root.join("src/run.sh"), "one\ntwo\nthree\n").unwrap();
    std::fs::set_permissions(
        root.join("src/run.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::write(root.join("target/built.rs"), "needle\n").unwrap();
    std::fs::write(root.join("binary"), b"\xff\x00needle").unwrap();
    symlink("src", root.join("inner_link")).unwrap();

    let results = use_tools(
        root,
        InteractionMode::Build,
        &[
            ("glob", json!({ "pattern": "*.rs" })),
            ("glob", json!({ "pattern": "src/*.{sh,rs}" })),
            ("grep", json!({ "pattern": "need.e" })),
            (
                "read",
                json!({ "path": "inner_link/run.sh", "offset": 2, "limit": 1 }),
            ),
            ("read", json!({ "path": "src" })),
            ("read", json!({ "path": "binary" })),
            (
                "write",
                json!({ "path": "a/b/new.txt", "content": "fresh" }),
            ),
            (
                "write",
                json!({ "path": "src/run.sh", "content": "replaced" }),
            ),
            ("write", json!({ "content": "no path" })),
            ("fly", json!({})),
        ],
    )
    .await;
    let ok = |text: &str| (false, text.to_owned());
    assert_eq!(results[0], ok("src/deep/[id].rs"));
    assert_eq!(results[1], ok("src/run.sh"));
    assert_eq!(results[2], ok("src/deep/[id].rs:1:fn needle() {}"));
    assert_eq!(
        results[3],
        ok("two\n[oap] Lines 2 to 2 of 3. Continue with offset 3.")
    );
    let failed: Vec<bool> = results.iter().map(|(failed, _)| *failed).collect();
    assert_eq!(
        failed[4..],
        [true, true, false, false, true, true],
        "{results:?}"
    );
    let read = |path: &str| std::fs::read_to_string(root.join(path)).unwrap();
    let mode = |path: &str| root.join(path).metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!(read("a/b/new.txt"), "fresh");
    assert_ne!(mode("a/b/new.txt") & 0o044, 0, "a new file is private");
    assert_eq!(read("src/run.sh"), "replaced");
    assert_eq!(mode("src/run.sh"), 0o755);
}

#[tokio::test]
async fn bash_reports_failure_bounds_output_and_cleans_up() {
    let workspace = tempfile::tempdir().unwrap();
    let results = use_tools(
        workspace.path(),
        InteractionMode::Build,
        &[
            ("bash", json!({ "command": "pwd -P; echo oops >&2; exit 3" })),
            ("bash", json!({ "command": "echo first; head -c 300000 /dev/zero | tr '\\0' x; echo last" })),
            ("bash", json!({ "command": "sleep 300", "timeout_s": 1 })),
            ("bash", json!({ "command": "sleep 300 & echo $! > background" })),
        ],
    )
    .await;
    let root = workspace.path().canonicalize().unwrap();
    let (failed, text) = &results[0];
    assert!(*failed && text.contains("exit status: 3"), "{text}");
    assert!(text.contains(root.to_str().unwrap()) && text.contains("oops"));
    let (failed, text) = &results[1];
    assert!(!failed && text.len() < 60_000, "{} bytes", text.len());
    assert!(text.starts_with("first") && text.ends_with("last\n") && text.contains("omitted"));
    assert!(results[2].0 && results[2].1.contains("killed after 1 seconds"));
    assert!(!results[3].0);
    assert_process_ends(&workspace.path().join("background")).await;
}

/// Waits for the process whose ID is in `pid_file` to be gone.
async fn assert_process_ends(pid_file: &Path) {
    let pid = std::fs::read_to_string(pid_file).unwrap();
    let gone = async {
        loop {
            let alive = std::process::Command::new("sh")
                .args(["-c", "kill -0 \"$0\" 2>/dev/null", pid.trim()])
                .status()
                .unwrap();
            if !alive.success() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), gone)
        .await
        .expect("the process outlived its command");
}

#[tokio::test]
async fn commands_never_see_host_credentials() {
    const INNER: &str = "OAP_NATIVE_API_KEY";
    if std::env::var_os(INNER).is_none() {
        // Changing this process's environment is unsafe, so the check runs in a copy of it.
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "commands_never_see_host_credentials"])
            .env(INNER, "host-key")
            .env("OAP_AUTH_TOKEN", "host-token")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let tools = [("bash", json!({ "command": "env" }))];
    let results = use_tools(workspace.path(), InteractionMode::Build, &tools).await;
    let (failed, text) = &results[0];
    assert!(!failed);
    assert!(!text.contains("host-key") && !text.contains("host-token"));
    assert!(text.contains("OAP_CANARY_TOKEN=canary-value"));
}

// ---------------------------------------------------------------------------------------------
// Steering, interruption and recovery
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn steers_join_at_the_next_boundary_without_splitting_tool_results() {
    let workspace = tempfile::tempdir().unwrap();
    let gate = Arc::new(Notify::new());
    let wait = "touch started; until [ -e go ]; do sleep 0.02; done";
    let stub = Stub::http(vec![
        Reply::Now(calls(
            &[
                ("bash", json!({ "command": wait })),
                ("read", json!({ "path": "started" })),
            ],
            "tool_use",
        )),
        Reply::After(Arc::clone(&gate), says("first answer")),
        Reply::Now(says("second answer")),
    ])
    .await;
    let session = open(stub.config(), workspace.path(), InteractionMode::Build).await;
    assert!(session.steer(None, "too early".to_owned()).await.is_err());

    let mut events = session.events();
    session.send_turn(turn("turn_steer")).await.unwrap();
    until(&mut events, |event| {
        matches!(event, HarnessEvent::ToolCall { .. })
    })
    .await;
    session
        .steer(None, "steer during a tool".to_owned())
        .await
        .unwrap();
    std::fs::write(workspace.path().join("go"), "").unwrap();

    // The model is already writing its final answer when the second steer arrives.
    while stub.requests().len() < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    session
        .steer(None, "steer during the answer".to_owned())
        .await
        .unwrap();
    gate.notify_one();
    let events = until(&mut events, is_end).await;
    assert_eq!(end(&events).0, TurnCompletionStatus::Succeeded);
    assert!(session.steer(None, "too late".to_owned()).await.is_err());

    let requests = stub.requests();
    assert_eq!(requests.len(), 3);
    let after_tools = last_blocks(&requests[1].body);
    let shape: Vec<&str> = after_tools
        .iter()
        .map(|block| block["type"].as_str().unwrap())
        .collect();
    assert_eq!(shape, ["tool_result", "tool_result", "text"]);
    assert_eq!(after_tools[0]["tool_use_id"], "call_0");
    assert_eq!(after_tools[1]["tool_use_id"], "call_1");
    assert_eq!(after_tools[2]["text"], "steer during a tool");
    let after_answer = last_blocks(&requests[2].body);
    assert_eq!(after_answer.len(), 1);
    assert_eq!(after_answer[0]["text"], "steer during the answer");
}

#[tokio::test]
async fn interrupting_a_command_kills_its_processes_and_keeps_the_session_valid() {
    let workspace = tempfile::tempdir().unwrap();
    let command = "sleep 300 & echo $! > child.tmp; mv child.tmp child; echo ready; wait";
    let stub = Stub::http(vec![
        Reply::Now(calls(
            &[
                ("bash", json!({ "command": command })),
                ("write", json!({ "path": "late.txt", "content": "x" })),
            ],
            "tool_use",
        )),
        Reply::Now(says("recovered")),
    ])
    .await;
    let session = open(stub.config(), workspace.path(), InteractionMode::Build).await;
    let mut events = session.events();
    let request = turn("turn_kill");
    session.send_turn(request.clone()).await.unwrap();
    until(
        &mut events,
        |event| matches!(event, HarnessEvent::CommandOutput { data, .. } if data.contains("ready")),
    )
    .await;
    assert!(session.send_turn(turn("turn_overlap")).await.is_err());
    session.interrupt(&request.turn_id, None).await.unwrap();
    // A successor may arrive before the interrupted turn has unwound.
    session.send_turn(turn("turn_after")).await.unwrap();

    let first = until(&mut events, is_end).await;
    let second = until(&mut events, is_end).await;
    let mut ends = [end(&first).0, end(&second).0];
    ends.sort_by_key(|status| *status == TurnCompletionStatus::Succeeded);
    assert_eq!(
        ends,
        [
            TurnCompletionStatus::Interrupted,
            TurnCompletionStatus::Succeeded
        ]
    );
    assert_process_ends(&workspace.path().join("child")).await;
    assert!(!workspace.path().join("late.txt").exists());

    let requests = stub.requests();
    assert_eq!(requests.len(), 2, "the interrupted turn went on");
    let blocks = last_blocks(&requests[1].body);
    assert_eq!(blocks.len(), 3);
    let (failed, text) = outcome(&blocks[0]);
    assert!(failed && text.contains("ready") && text.contains("interrupted"));
    assert!(outcome(&blocks[1]).1.contains("not run"));
    assert_eq!(blocks[2]["text"], "prompt of turn_after");
}

#[tokio::test]
async fn closing_a_session_ends_its_turn_and_its_command() {
    let workspace = tempfile::tempdir().unwrap();
    let command = "echo $$ > shell.tmp; mv shell.tmp shell; echo ready; sleep 300";
    let call = calls(&[("bash", json!({ "command": command }))], "tool_use");
    let stub = Stub::http(vec![Reply::Now(call)]).await;
    let session = open(stub.config(), workspace.path(), InteractionMode::Build).await;
    let mut events = session.events();
    session.send_turn(turn("turn_close")).await.unwrap();
    until(&mut events, |event| {
        matches!(event, HarnessEvent::CommandOutput { .. })
    })
    .await;
    session.close().await.unwrap();
    assert!(session.is_closed());
    assert_process_ends(&workspace.path().join("shell")).await;
    let status = end(&until(&mut events, is_end).await).0;
    assert_eq!(status, TurnCompletionStatus::Interrupted);
    let error = session.send_turn(turn("turn_closed")).await.unwrap_err();
    assert!(matches!(error, HarnessError::Closed));
}

#[tokio::test]
async fn a_cut_off_tool_call_never_runs_and_the_turn_continues() {
    let workspace = tempfile::tempdir().unwrap();
    let write = json!({ "path": "cut.txt", "content": "half" });
    let stub = Stub::http(vec![
        Reply::Now(calls(&[("write", write)], "max_tokens")),
        Reply::Now(says("finished")),
    ])
    .await;
    let session = open(stub.config(), workspace.path(), InteractionMode::Build).await;
    let events = run(session.as_ref(), "turn_cutoff").await;
    assert_eq!(end(&events).0, TurnCompletionStatus::Succeeded);
    assert_eq!(statuses(&events), []);
    assert!(!workspace.path().join("cut.txt").exists());
    let blocks = last_blocks(&stub.requests()[1].body);
    let nudge = blocks.last().unwrap()["text"].as_str().unwrap();
    assert!(nudge.contains("output limit"), "{nudge}");
}

#[tokio::test]
async fn provider_failures_end_the_turn_without_quoting_the_provider() {
    let workspace = tempfile::tempdir().unwrap();
    let body = json!({ "error": { "type": "authentication_error", "message": "leaked prompt" } });
    let reply = |status: u16| {
        let body = body.to_string();
        format!(
            "HTTP/1.1 {status} Stub\r\ncontent-length: {}\r\nretry-after: 3600\r\n\r\n{body}",
            body.len()
        )
    };
    let cases = [
        (
            401,
            TurnCompletionStatus::Failed,
            RpcErrorCode::HarnessUnavailable,
        ),
        (
            429,
            TurnCompletionStatus::Limited,
            RpcErrorCode::RateLimited,
        ),
        (
            400,
            TurnCompletionStatus::Failed,
            RpcErrorCode::InternalError,
        ),
    ];
    for (http, status, code) in cases {
        let stub = Stub::http(vec![Reply::Now(reply(http))]).await;
        let session = open(stub.config(), workspace.path(), InteractionMode::Build).await;
        let ended = end(&run(session.as_ref(), "turn_error").await);
        assert_eq!((ended.0, ended.1), (status, Some(code)), "{http}");
        assert!(!ended.2.contains("leaked"), "{}", ended.2);
        assert!(!ended.2.contains(KEY), "{}", ended.2);
    }
}

#[tokio::test]
async fn a1_and_a5_write_and_edit_share_queue_and_observe_cancellation() {
    use oap_harness::native::edit::{EditError, FileMutationQueues, Replacement};
    use tokio_util::sync::CancellationToken;

    let workspace = tempfile::tempdir().unwrap();
    let path = workspace.path().join("shared.txt");
    std::fs::write(&path, "alpha\nbeta\n").unwrap();

    // Cancelled tokens abort both edit and write without modifying the file.
    let queues = FileMutationQueues::default();
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let edit_err = queues
        .edit_file_cancellable(
            &path,
            &[Replacement {
                old_text: "alpha".to_owned(),
                new_text: "ALPHA".to_owned(),
            }],
            &cancelled,
        )
        .await
        .unwrap_err();
    assert!(matches!(edit_err, EditError::Cancelled), "{edit_err:?}");
    let write_err = queues
        .write_file(&path, "overwritten\n".to_owned(), &cancelled)
        .await
        .unwrap_err();
    assert!(matches!(write_err, EditError::Cancelled), "{write_err:?}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "alpha\nbeta\n");

    // Concurrent edit + write through two sessions sharing a workspace serialize on the queue.
    let mut edits = Vec::new();
    for _ in 0..20 {
        let q1 = queues.clone();
        let q2 = queues.clone();
        let p1 = path.clone();
        let p2 = path.clone();
        std::fs::write(&path, "v0\n").unwrap();
        let t1 = tokio::spawn(async move {
            q1.write_file(&p1, "v1\n".to_owned(), &CancellationToken::new())
                .await
        });
        let t2 = tokio::spawn(async move {
            q2.edit_file_cancellable(
                &p2,
                &[Replacement {
                    old_text: "v1".to_owned(),
                    new_text: "v2".to_owned(),
                }],
                &CancellationToken::new(),
            )
            .await
        });
        let (r1, r2) = tokio::join!(t1, t2);
        edits.push((r1.unwrap().is_ok(), r2.unwrap().is_ok()));
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            matches!(content.as_str(), "v1\n" | "v2\n"),
            "unexpected interleaved content: {content:?}"
        );
    }
    assert!(edits.iter().all(|(w, _)| *w));
}

#[tokio::test]
async fn a2_accepted_steer_survives_interrupt_and_immediate_successor() {
    let workspace = tempfile::tempdir().unwrap();
    let stub = Stub::http(vec![
        Reply::Now(calls(
            &[
                ("bash", json!({ "command": "echo ready; sleep 300" })),
                ("bash", json!({ "command": "echo skipped" })),
            ],
            "tool_use",
        )),
        Reply::Now(says("successor finished")),
    ])
    .await;
    let session = open(stub.config(), workspace.path(), InteractionMode::Build).await;
    let mut events = session.events();
    let request = turn("turn_steered_kill");
    session.send_turn(request.clone()).await.unwrap();
    until(
        &mut events,
        |event| matches!(event, HarnessEvent::CommandOutput { data, .. } if data.contains("ready")),
    )
    .await;

    // Accept a steer BEFORE interrupting and immediately dispatching the successor turn.
    session
        .steer(None, "accepted steer message".to_owned())
        .await
        .unwrap();
    assert!(session.interrupt(&request.turn_id, None).await.unwrap());
    session.send_turn(turn("turn_after_steer")).await.unwrap();

    let first = until(&mut events, is_end).await;
    let second = until(&mut events, is_end).await;
    let mut ends = [end(&first).0, end(&second).0];
    ends.sort_by_key(|status| *status == TurnCompletionStatus::Succeeded);
    assert_eq!(
        ends,
        [
            TurnCompletionStatus::Interrupted,
            TurnCompletionStatus::Succeeded
        ]
    );

    let requests = stub.requests();
    assert_eq!(requests.len(), 2);
    let body_text = requests[1].body.to_string();
    assert!(
        body_text.contains("accepted steer message"),
        "accepted steer was dropped during interrupt replacement: {body_text}"
    );
    assert!(
        body_text.contains("prompt of turn_after_steer"),
        "successor prompt missing: {body_text}"
    );
}

#[tokio::test]
async fn a3_acknowledged_interrupt_never_reports_succeeded() {
    let workspace = tempfile::tempdir().unwrap();
    let stub = Stub::http(vec![Reply::Now(says("done"))]).await;
    let session = open(stub.config(), workspace.path(), InteractionMode::Build).await;
    for i in 0..80 {
        let mut events = session.events();
        let req = turn(&format!("turn_race_{i}"));
        session.send_turn(req.clone()).await.unwrap();
        let ack = session.interrupt(&req.turn_id, None).await.unwrap();
        let finished = until(&mut events, is_end).await;
        let status = end(&finished).0;
        if ack {
            assert_ne!(
                status,
                TurnCompletionStatus::Succeeded,
                "interrupt returned true for turn_race_{i} yet terminal status was Succeeded"
            );
        }
    }
}

#[tokio::test]
async fn a4_refusal_with_tool_calls_never_dispatches_tools() {
    let workspace = tempfile::tempdir().unwrap();
    let write = json!({ "path": "refused.txt", "content": "should not exist" });
    let stub = Stub::http(vec![Reply::Now(calls(&[("write", write)], "refusal"))]).await;
    let session = open(stub.config(), workspace.path(), InteractionMode::Build).await;
    let events = run(session.as_ref(), "turn_refusal").await;
    assert_eq!(end(&events).0, TurnCompletionStatus::Failed);
    assert_eq!(statuses(&events), []);
    assert!(!workspace.path().join("refused.txt").exists());
}

#[tokio::test]
async fn a6_single_file_grep_with_glob_matches_file_name() {
    let workspace = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(workspace.path().join("src")).unwrap();
    std::fs::write(workspace.path().join("src/main.rs"), "fn needle_a6() {}\n").unwrap();
    let stub = Stub::http(vec![
        Reply::Now(calls(
            &[(
                "grep",
                json!({
                    "pattern": "needle_a6",
                    "path": "src/main.rs",
                    "glob": "*.rs"
                }),
            )],
            "tool_use",
        )),
        Reply::Now(says("found it")),
    ])
    .await;
    let session = open(stub.config(), workspace.path(), InteractionMode::Build).await;
    let events = run(session.as_ref(), "turn_grep_a6").await;
    assert_eq!(end(&events).0, TurnCompletionStatus::Succeeded);
    assert_eq!(statuses(&events), [("grep", ToolStatus::Succeeded)]);
    let blocks = last_blocks(&stub.requests()[1].body);
    let text = outcome(&blocks[0]).1;
    assert!(
        text.contains("src/main.rs:1:fn needle_a6() {}"),
        "single-file grep failed to match glob: {text}"
    );
}

#[tokio::test]
async fn astra_r2_immediate_successor_preserves_fifo_transcript_order() {
    let workspace = tempfile::tempdir().unwrap();
    let stub = Stub::http(vec![Reply::Now(says("ok"))]).await;
    let session = open(stub.config(), workspace.path(), InteractionMode::Build).await;
    for i in 0..25 {
        let mut events = session.events();
        let first_req = turn(&format!("turn_fifo_a_{i}"));
        let second_req = turn(&format!("turn_fifo_b_{i}"));
        session.send_turn(first_req.clone()).await.unwrap();
        let steer_msg = format!("steer_fifo_{i}");
        let steered = session.steer(None, steer_msg.clone()).await.is_ok();
        let _ = session.interrupt(&first_req.turn_id, None).await.unwrap();
        // Immediately enqueue successor without waiting for Turn A's task to run first.
        session.send_turn(second_req).await.unwrap();
        let _ = until(&mut events, is_end).await;
        let _ = until(&mut events, is_end).await;

        let marker_a = format!("prompt of turn_fifo_a_{i}");
        let marker_b = format!("prompt of turn_fifo_b_{i}");
        let reqs = stub.requests();
        let last_body = reqs.last().unwrap().body.to_string();
        let pos_a = last_body
            .find(&marker_a)
            .expect("predecessor prompt must precede successor");
        let pos_b = last_body
            .find(&marker_b)
            .expect("successor prompt must appear");
        assert!(
            pos_a < pos_b,
            "iteration {i}: successor {marker_b} entered transcript before predecessor {marker_a}"
        );
        if steered {
            let pos_s = last_body
                .find(&steer_msg)
                .expect("accepted steer from predecessor must be preserved");
            assert!(
                pos_a < pos_s && pos_s < pos_b,
                "iteration {i}: accepted steer {steer_msg} out of order"
            );
        }
    }
}

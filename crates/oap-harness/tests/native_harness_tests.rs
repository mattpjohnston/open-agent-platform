#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

//! Black-box tests of the native harness core against local HTTP/SSE stub servers and real files.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use oap_harness::native::cache::{
    KeepaliveTiming, PromptCacheFanout, expected_savings_ticks, is_cache_warming_replayable,
};
use oap_harness::native::catalog::{Tier, lookup};
use oap_harness::native::edit::{
    EditError, FileMutationQueues, MatchTier, Replacement, TextReplacement, apply_edits, miss_hint,
    widen_replacements_to_lines,
};
use oap_harness::native::hashline::{
    HashlineEditor, HashlineError, NOOP_HARD_LIMIT, content_tag, xxh32,
};
use oap_harness::native::retry::{
    MAX_EMPTY_REPLY_RETRIES, NoRecovery, RecoveryHooks, RetryPolicy, parse_retry_after,
    repair_unpaired_calls,
};
use oap_harness::native::sse::SseDecoder;
use oap_harness::native::{
    ApiKey, AssistantTurn, Completion, Conversation, Effort, Message, NativeClient, NativeConfig,
    ProviderError, ProviderKind, StopReason, StreamEvent, ToolCall, ToolDefinition, ToolInput,
    Usage, sendable,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------------------------
// Stub server
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Request {
    target: String,
    headers: HashMap<String, String>,
    body: Value,
    at: Instant,
}

struct Stub {
    url: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Stub {
    /// Serves every connection with `handler(request number from 0, request, socket)`.
    async fn start<F, Fut>(handler: F) -> Self
    where
        F: Fn(usize, Request, TcpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (log, handler) = (Arc::clone(&log), Arc::clone(&handler));
                tokio::spawn(async move {
                    let Some(request) = read_request(&mut socket).await else {
                        return;
                    };
                    let number = {
                        let mut log = log.lock().unwrap();
                        log.push(request.clone());
                        log.len() - 1
                    };
                    handler(number, request, socket).await;
                });
            }
        });
        Self { url, requests }
    }

    /// Answers request N with response N, repeating the last one.
    async fn scripted(responses: Vec<String>) -> Self {
        let responses = Arc::new(responses);
        Self::start(move |number, _, mut socket| {
            let response = responses[number.min(responses.len() - 1)].clone();
            async move {
                let _ = socket.write_all(response.as_bytes()).await;
            }
        })
        .await
    }

    fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    fn bodies(&self) -> Vec<Value> {
        self.requests().into_iter().map(|r| r.body).collect()
    }
}

async fn read_request(socket: &mut TcpStream) -> Option<Request> {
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
    let mut lines = head.lines();
    let target = lines.next()?.split(' ').nth(1)?.to_owned();
    let headers: HashMap<String, String> = lines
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
        target,
        headers,
        body: serde_json::from_slice(&raw[head_end..]).ok()?,
        at: Instant::now(),
    })
}

fn respond(status: u16, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} Stub\r\ncontent-length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
}

const SSE_HEAD: &str = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n";

fn sse(frames: &[Value]) -> String {
    let mut response = SSE_HEAD.to_owned();
    for frame in frames {
        let event = frame["type"].as_str().unwrap_or("message");
        write!(response, "event: {event}\ndata: {frame}\n\n").unwrap();
    }
    response
}

/// Resolves once the client has closed its end.
async fn client_gone(socket: &mut TcpStream) {
    let mut scratch = [0; 64];
    while matches!(socket.read(&mut scratch).await, Ok(read) if read > 0) {}
}

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

const OPUS: &str = "claude-opus-5-5";

fn fast_retry() -> RetryPolicy {
    RetryPolicy {
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(5),
        ..RetryPolicy::default()
    }
}

fn config(provider: ProviderKind, url: &str, model: &str) -> NativeConfig {
    let mut config = NativeConfig::new(provider, url, model, ApiKey::new("stub-credential"));
    config.retry = fast_retry();
    config.stall_timeout = Duration::from_secs(10);
    config
}

fn anthropic(stub: &Stub) -> NativeClient {
    NativeClient::new(config(ProviderKind::AnthropicMessages, &stub.url, OPUS)).unwrap()
}

fn openai(stub: &Stub) -> NativeClient {
    NativeClient::new(config(
        ProviderKind::OpenAiResponses,
        &stub.url,
        "gpt-6-astra",
    ))
    .unwrap()
}

fn read_tool() -> ToolDefinition {
    ToolDefinition {
        name: "read".to_owned(),
        description: "Read a file".to_owned(),
        input_schema: json!({ "type": "object", "properties": { "path": { "type": "string" } } }),
    }
}

fn conversation(prompt: &str) -> Conversation {
    let mut conversation = Conversation::new("session-7", "You are a harness.", vec![read_tool()]);
    conversation.push(Message::User(prompt.to_owned()));
    conversation
}

fn tool_result(call: &ToolCall, output: &str) -> Message {
    Message::ToolResult {
        call_id: call.id.clone(),
        tool_name: call.name.clone(),
        output: output.to_owned(),
        is_error: false,
    }
}

async fn run(
    client: &NativeClient,
    conversation: &mut Conversation,
) -> Result<Completion, ProviderError> {
    run_with(client, conversation, &mut NoRecovery).await
}

async fn run_with(
    client: &NativeClient,
    conversation: &mut Conversation,
    hooks: &mut dyn RecoveryHooks,
) -> Result<Completion, ProviderError> {
    let cancel = CancellationToken::new();
    let mut ignore = |_| {};
    let turn = client.run_turn(conversation, hooks, &cancel, &mut ignore);
    tokio::time::timeout(Duration::from_secs(20), turn)
        .await
        .expect("the turn hung")
}

fn message_start(cache_read: u64, cache_write: u64) -> Value {
    json!({ "type": "message_start", "message": { "usage": {
        "input_tokens": 3,
        "cache_read_input_tokens": cache_read,
        "cache_creation_input_tokens": cache_write,
        "output_tokens": 1,
    }}})
}

fn message_end(stop_reason: &str) -> [Value; 2] {
    [
        json!({ "type": "message_delta", "delta": { "stop_reason": stop_reason }, "usage": { "output_tokens": 9 } }),
        json!({ "type": "message_stop" }),
    ]
}

fn text_block(index: u64, text: &str) -> [Value; 3] {
    [
        json!({ "type": "content_block_start", "index": index, "content_block": { "type": "text", "text": "" } }),
        json!({ "type": "content_block_delta", "index": index, "delta": { "type": "text_delta", "text": text } }),
        json!({ "type": "content_block_stop", "index": index }),
    ]
}

fn tool_block(index: u64, id: &str, input: &str) -> Vec<Value> {
    let (head, tail) = input.split_at(input.len() / 2);
    vec![
        json!({ "type": "content_block_start", "index": index, "content_block": { "type": "tool_use", "id": id, "name": "read", "input": {} } }),
        json!({ "type": "content_block_delta", "index": index, "delta": { "type": "input_json_delta", "partial_json": head } }),
        json!({ "type": "content_block_delta", "index": index, "delta": { "type": "input_json_delta", "partial_json": tail } }),
        json!({ "type": "content_block_stop", "index": index }),
    ]
}

fn anthropic_reply(blocks: Vec<Vec<Value>>, stop_reason: &str) -> String {
    let mut frames = vec![message_start(0, 50_000)];
    frames.extend(blocks.into_iter().flatten());
    frames.extend(message_end(stop_reason));
    sse(&frames)
}

fn anthropic_text(text: &str) -> String {
    anthropic_reply(vec![text_block(0, text).to_vec()], "end_turn")
}

fn openai_reply(output: &[Value], terminal: &str, details: &Value) -> String {
    let mut frames = vec![json!({ "type": "response.created", "response": { "error": null } })];
    for (index, item) in output.iter().enumerate() {
        frames.push(
            json!({ "type": "response.output_item.added", "output_index": index, "item": item }),
        );
        frames.push(
            json!({ "type": "response.output_item.done", "output_index": index, "item": item }),
        );
    }
    frames.push(json!({ "type": terminal, "response": {
        "error": null,
        "incomplete_details": details,
        "usage": {
            "input_tokens": 100,
            "input_tokens_details": { "cached_tokens": 60, "cache_write_tokens": 30 },
            "output_tokens": 5,
        },
    }}));
    sse(&frames)
}

fn openai_message(text: &str) -> Value {
    json!({
        "type": "message", "id": "msg_1", "status": "completed", "role": "assistant", "phase": "final_answer",
        "content": [{ "type": "output_text", "text": text, "annotations": [] }],
    })
}

// ---------------------------------------------------------------------------------------------
// OpenAI Responses
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn openai_replays_are_stateless_and_carry_only_sendable_items() {
    let first = openai_reply(
        &[
            json!({ "type": "reasoning", "id": "rs_unsigned", "summary": [] }),
            json!({ "type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "sealed" }),
            json!({ "type": "function_call", "id": "fc_1", "status": "completed", "call_id": "call_1", "name": "read", "arguments": "{\"path\":\"a\"}" }),
        ],
        "response.completed",
        &Value::Null,
    );
    let second = openai_reply(
        &[openai_message("done")],
        "response.completed",
        &Value::Null,
    );
    let stub = Stub::scripted(vec![first, second]).await;
    let client = openai(&stub);
    let mut conversation = conversation("read a");

    let completion = run(&client, &mut conversation).await.unwrap();
    assert_eq!(completion.stop, StopReason::ToolUse);
    assert_eq!(
        completion.usage,
        Usage {
            input: 10,
            cache_read: 60,
            cache_write: 30,
            output: 5
        }
    );
    let call = &completion.turn.tool_calls[0];
    assert_eq!(call.input, ToolInput::Valid(json!({ "path": "a" })));
    conversation.push(tool_result(call, "contents"));
    let completion = run(&client, &mut conversation).await.unwrap();
    assert_eq!(completion.turn.text, "done");

    let requests = stub.requests();
    for request in &requests {
        assert_eq!(request.target, "/v1/responses");
        assert_eq!(request.headers["session_id"], "session-7");
        assert_eq!(request.headers["authorization"], "Bearer stub-credential");
        assert_eq!(request.body["prompt_cache_key"], "session-7");
        assert_eq!(request.body["store"], false);
        assert_eq!(
            request.body["include"],
            json!(["reasoning.encrypted_content"])
        );
        assert_eq!(request.body["parallel_tool_calls"], true);
        assert_eq!(request.body["max_output_tokens"], 128_000);
        assert_eq!(request.body["reasoning"], json!({ "effort": "high" }));
        assert_eq!(request.body["tools"][0]["strict"], false);
    }
    assert_eq!(
        requests[1].body["input"].as_array().unwrap()[1..],
        [
            json!({ "type": "reasoning", "summary": [], "encrypted_content": "sealed" }),
            json!({ "type": "function_call", "call_id": "call_1", "name": "read", "arguments": "{\"path\":\"a\"}" }),
            json!({ "type": "function_call_output", "call_id": "call_1", "output": "contents" }),
        ]
    );
}

#[test]
fn openai_sendable_drops_reasoning_the_api_would_reject() {
    let signed = |id: &str| json!({ "type": "reasoning", "id": id, "encrypted_content": "sealed" });
    let items = [
        json!({ "type": "reasoning", "id": "a", "encrypted_content": null }),
        json!({ "type": "reasoning", "id": "b", "encrypted_content": "cut", "status": "incomplete" }),
        signed("c"),
        openai_message("hello"),
        json!({ "type": "message", "id": "m2", "status": "incomplete", "content": [] }),
        signed("trailing"),
    ];
    let kept = sendable(&items);
    assert_eq!(kept.len(), 2);
    assert_eq!(
        kept[0],
        json!({ "type": "reasoning", "encrypted_content": "sealed", "summary": [] })
    );
    assert_eq!(kept[1]["phase"], "final_answer");
    assert!(kept.iter().all(|item| item.get("id").is_none()));
}

#[tokio::test]
async fn openai_truncated_tool_call_is_reported_but_not_runnable_or_replayed() {
    let call = json!({ "type": "function_call", "id": "fc", "status": "completed", "call_id": "c", "name": "read", "arguments": "{\"path\":\"a\"}" });
    let stub = Stub::scripted(vec![
        openai_reply(
            &[openai_message("partial"), call],
            "response.incomplete",
            &json!({ "reason": "max_output_tokens" }),
        ),
        openai_reply(&[openai_message("ok")], "response.completed", &Value::Null),
    ])
    .await;
    let client = openai(&stub);
    let mut conversation = conversation("go");
    let completion = run(&client, &mut conversation).await.unwrap();
    assert_eq!(completion.stop, StopReason::MaxTokens);
    assert_eq!(completion.turn.tool_calls, [] as [ToolCall; 0]);
    assert_eq!(completion.truncated_calls[0].name, "read");

    conversation.push(Message::User("continue".to_owned()));
    run(&client, &mut conversation).await.unwrap();
    assert!(
        !stub.bodies()[1]["input"]
            .to_string()
            .contains("function_call")
    );
}

// ---------------------------------------------------------------------------------------------
// Anthropic Messages
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn anthropic_request_defaults_and_thinking_replay() {
    let thinking = vec![
        json!({ "type": "content_block_start", "index": 0, "content_block": { "type": "thinking", "thinking": "", "signature": "" } }),
        json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "signature_delta", "signature": "sig" } }),
        json!({ "type": "content_block_stop", "index": 0 }),
    ];
    let stub = Stub::scripted(vec![
        anthropic_reply(
            vec![thinking, tool_block(1, "toolu_1", "{\"path\":\"a\"}")],
            "tool_use",
        ),
        anthropic_text("done"),
    ])
    .await;
    let client = anthropic(&stub);
    let mut conversation = conversation("read a");
    let completion = run(&client, &mut conversation).await.unwrap();
    let call = &completion.turn.tool_calls[0];
    assert_eq!(call.input, ToolInput::Valid(json!({ "path": "a" })));
    conversation.push(tool_result(call, "contents"));
    run(&client, &mut conversation).await.unwrap();

    let requests = stub.requests();
    let body = &requests[0].body;
    assert_eq!(requests[0].target, "/v1/messages");
    assert_eq!(requests[0].headers["x-api-key"], "stub-credential");
    assert_eq!(body["max_tokens"], 128_000);
    assert_eq!(body["thinking"], json!({ "type": "adaptive" }));
    assert_eq!(body["output_config"], json!({ "effort": "high" }));
    assert_eq!(body["tools"][0]["eager_input_streaming"], true);
    assert_eq!(body["stream"], true);
    assert_eq!(
        requests[1].body["messages"][1]["content"],
        json!([
            { "type": "thinking", "thinking": "", "signature": "sig" },
            { "type": "tool_use", "id": "toolu_1", "name": "read", "input": { "path": "a" } },
        ])
    );
}

#[tokio::test]
async fn anthropic_tool_input_is_runnable_only_under_stop_reason_tool_use() {
    // The input parses in every case, so only the stop reason can tell that it was cut short.
    for (reason, stop) in [
        ("max_tokens", StopReason::MaxTokens),
        ("refusal", StopReason::Refusal),
        (
            "model_context_window_exceeded",
            StopReason::Other("model_context_window_exceeded".to_owned()),
        ),
    ] {
        let reply = anthropic_reply(
            vec![
                text_block(0, "x").to_vec(),
                tool_block(1, "toolu_1", "{\"path\":\"/\"}"),
            ],
            reason,
        );
        let stub = Stub::scripted(vec![reply]).await;
        let mut conversation = conversation("go");
        let completion = run(&anthropic(&stub), &mut conversation).await.unwrap();
        assert_eq!(completion.stop, stop);
        assert!(completion.turn.tool_calls.is_empty(), "{reason}");
        assert_eq!(
            completion.truncated_calls[0].partial_input,
            "{\"path\":\"/\"}"
        );
        assert!(
            !format!("{:?}", conversation.messages()).contains("toolu_1"),
            "{reason}"
        );
    }
}

#[tokio::test]
async fn anthropic_malformed_tool_input_is_flagged_and_stays_replayable() {
    let stub = Stub::scripted(vec![
        anthropic_reply(
            vec![tool_block(0, "toolu_1", "{\"path\": oops")],
            "tool_use",
        ),
        anthropic_text("done"),
    ])
    .await;
    let client = anthropic(&stub);
    let mut conversation = conversation("go");
    let completion = run(&client, &mut conversation).await.unwrap();
    let call = &completion.turn.tool_calls[0];
    assert_eq!(
        call.input,
        ToolInput::Malformed("{\"path\": oops".to_owned())
    );
    conversation.push(tool_result(call, "invalid JSON"));
    run(&client, &mut conversation).await.unwrap();
    assert_eq!(
        stub.bodies()[1]["messages"][1]["content"][0]["input"],
        json!({ "INVALID_JSON": "{\"path\": oops" })
    );
}

#[tokio::test]
async fn anthropic_breakpoints_roll_over_the_last_three_request_ends() {
    let stub = Stub::scripted(vec![anthropic_text("reply")]).await;
    let client = anthropic(&stub);
    let mut conversation = conversation("turn 0");
    for turn in 1..=5 {
        run(&client, &mut conversation).await.unwrap();
        conversation.push(Message::User(format!("turn {turn}")));
    }
    run(&client, &mut conversation).await.unwrap();

    for (turn, body) in stub.bodies().iter().enumerate() {
        assert_eq!(body["cache_control"], json!({ "type": "ephemeral" }));
        let marked: Vec<&str> = body["messages"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|message| message["content"].as_array().unwrap())
            .filter(|block| block.get("cache_control").is_some())
            .map(|block| block["text"].as_str().unwrap())
            .collect();
        let expected: Vec<String> = (turn.saturating_sub(3)..turn)
            .map(|end| format!("turn {end}"))
            .collect();
        assert_eq!(marked, expected, "request {turn}");
        let total = body.to_string().matches("cache_control").count();
        assert!(total <= 4, "request {turn} has {total} breakpoints");
    }
}

// ---------------------------------------------------------------------------------------------
// Keepalive and fanout
// ---------------------------------------------------------------------------------------------

const QUICK: KeepaliveTiming = KeepaliveTiming {
    ttl: Duration::from_secs(60),
    refresh_after: Duration::from_millis(50),
};

fn refreshed(cache_read: u64, cache_write: u64) -> String {
    let body = json!({ "content": [], "stop_reason": "max_tokens", "usage": {
        "input_tokens": 0, "output_tokens": 0,
        "cache_read_input_tokens": cache_read, "cache_creation_input_tokens": cache_write,
    }});
    respond(200, "content-type: application/json\r\n", &body.to_string())
}

#[tokio::test]
async fn keepalive_replays_the_prefix_without_output_until_the_tool_exits() {
    let stub = Stub::scripted(vec![anthropic_text("running"), refreshed(50_000, 0)]).await;
    let client = anthropic(&stub);
    let mut conversation = conversation("run the build");
    let mut anchor = run(&client, &mut conversation)
        .await
        .unwrap()
        .cache_anchor
        .unwrap();
    assert_eq!(anchor.timing.ttl, Duration::from_secs(300));
    anchor.timing = QUICK;
    let bash = tokio::time::sleep(Duration::from_millis(400));
    let ((), report) = client.keep_warm_while(Some(&anchor), bash).await;
    assert!(report.refreshes >= 2, "{report:?}");
    assert_eq!(
        report.usage.cache_read,
        50_000 * u64::from(report.refreshes)
    );

    let mut bodies = stub.bodies();
    let mut expected = bodies.remove(0);
    expected["max_tokens"] = json!(0);
    expected["stream"] = json!(false);
    assert!(bodies.iter().all(|body| *body == expected));
}

#[tokio::test]
async fn keepalive_request_is_dropped_the_moment_the_tool_exits() {
    let (gone, mut gone_at) = mpsc::unbounded_channel();
    let (asked, mut refresh_open) = mpsc::unbounded_channel();
    let stub = Stub::start(move |number, _, mut socket| {
        let (gone, asked) = (gone.clone(), asked.clone());
        async move {
            if number == 0 {
                let _ = socket.write_all(anthropic_text("x").as_bytes()).await;
            } else {
                asked.send(()).unwrap();
                client_gone(&mut socket).await;
                gone.send(Instant::now()).unwrap();
            }
        }
    })
    .await;
    let client = anthropic(&stub);
    let mut anchor = run(&client, &mut conversation("go"))
        .await
        .unwrap()
        .cache_anchor
        .unwrap();
    anchor.timing = QUICK;
    let bash = async {
        refresh_open.recv().await.unwrap();
        Instant::now()
    };
    let (exited, report) = client.keep_warm_while(Some(&anchor), bash).await;
    assert!(exited.elapsed() < Duration::from_secs(2));
    assert_eq!(report.refreshes, 0);
    let gone = tokio::time::timeout(Duration::from_secs(5), gone_at.recv());
    assert!(gone.await.unwrap().unwrap() - exited < Duration::from_secs(2));
}

#[tokio::test]
async fn keepalive_stops_after_a_miss_and_skips_a_late_timer() {
    let stub = Stub::scripted(vec![anthropic_text("x"), refreshed(0, 50_000)]).await;
    let client = anthropic(&stub);
    let mut anchor = run(&client, &mut conversation("go"))
        .await
        .unwrap()
        .cache_anchor
        .unwrap();
    let bash = || tokio::time::sleep(Duration::from_millis(300));

    anchor.timing = QUICK;
    let ((), report) = client.keep_warm_while(Some(&anchor), bash()).await;
    assert_eq!(
        report.refreshes, 1,
        "a cache write means the entry was gone"
    );

    // Due long ago, as after a suspend: the entry is probably gone, so nothing is sent.
    anchor.timing = KeepaliveTiming {
        ttl: Duration::from_millis(60),
        refresh_after: Duration::from_millis(20),
    };
    let ((), report) = client.keep_warm_while(Some(&anchor), bash()).await;
    assert_eq!(report.refreshes, 0);
    assert_eq!(stub.requests().len(), 2);
}

#[tokio::test]
async fn budget_thinking_claude_gets_no_keepalive() {
    let stub = Stub::scripted(vec![anthropic_text("x")]).await;
    let sonnet = config(
        ProviderKind::AnthropicMessages,
        &stub.url,
        "claude-sonnet-4-5",
    );
    let client = NativeClient::new(sonnet).unwrap();
    let completion = run(&client, &mut conversation("go")).await.unwrap();
    assert!(completion.cache_anchor.is_none());
    let body = &stub.bodies()[0];
    assert_eq!(body["thinking"]["type"], "enabled");
    assert!(body["thinking"]["budget_tokens"].as_u64() < body["max_tokens"].as_u64());
    assert!(!is_cache_warming_replayable(body));
    assert!(is_cache_warming_replayable(
        &json!({ "thinking": { "type": "adaptive" } })
    ));
}

#[test]
fn keepalive_break_even_and_timing() {
    // Per token: read 2,000 ticks, write 50,000. One refresh nets 46,000 per cached token.
    let price = lookup(OPUS).price;
    assert_eq!(expected_savings_ticks(price, 10_000, 0), None);
    assert_eq!(expected_savings_ticks(price, 10_870, 0), Some(500_020_000));
    // Refreshes add up until they cost as much as the rewrite they avoid.
    let affordable = (0..).take_while(|n| expected_savings_ticks(price, 1_000_000, *n).is_some());
    assert_eq!(affordable.count(), 23);
    // Nothing to save where a write costs no more than a read.
    let flat = oap_harness::native::catalog::Price {
        cache_write: 2_000,
        ..price
    };
    assert_eq!(expected_savings_ticks(flat, 1_000_000, 0), None);

    let timing = KeepaliveTiming::for_ttl(Duration::from_secs(300)).unwrap();
    assert_eq!(timing.refresh_after, Duration::from_secs(270));
    let due = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    assert_eq!(
        timing.refresh_deadline_at(due),
        due + Duration::from_secs(15)
    );
    assert_eq!(KeepaliveTiming::for_ttl(Duration::from_secs(10)), None);
}

/// Anthropic stub with a prompt cache: an entry is readable once the reply that wrote it has begun.
async fn caching_stub(fail_first: bool) -> (Stub, Arc<Mutex<Vec<&'static str>>>) {
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&outcomes);
    let readable = Arc::new(Mutex::new(false));
    let stub = Stub::start(move |number, _, mut socket| {
        let (log, readable) = (Arc::clone(&log), Arc::clone(&readable));
        async move {
            let hit = *readable.lock().unwrap();
            log.lock().unwrap().push(if hit { "read" } else { "write" });
            tokio::time::sleep(Duration::from_millis(150)).await;
            if fail_first && number == 0 {
                let _ = socket.write_all(respond(500, "", "{}").as_bytes()).await;
                return;
            }
            *readable.lock().unwrap() = true;
            let start = if hit {
                message_start(50_000, 10)
            } else {
                message_start(0, 50_000)
            };
            let _ = socket.write_all(sse(&[start]).as_bytes()).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut rest = text_block(0, "ok").to_vec();
            rest.extend(message_end("end_turn"));
            let rest = sse(&rest).replace(SSE_HEAD, "");
            let _ = socket.write_all(rest.as_bytes()).await;
        }
    })
    .await;
    (stub, outcomes)
}

async fn fan_out(stub: &Stub, agents: usize) -> Vec<Usage> {
    let client = anthropic(stub).with_fanout(Arc::new(PromptCacheFanout::default()));
    let mut running = tokio::task::JoinSet::new();
    for agent in 0..agents {
        let client = client.clone();
        running.spawn(async move {
            let mut conversation = conversation(&format!("subagent {agent}"));
            run(&client, &mut conversation).await.unwrap().usage
        });
    }
    running.join_all().await
}

#[tokio::test]
async fn four_parallel_subagents_cause_one_cache_write() {
    let (stub, outcomes) = caching_stub(false).await;
    let usage = fan_out(&stub, 4).await;
    assert_eq!(*outcomes.lock().unwrap(), ["write", "read", "read", "read"]);
    assert_eq!(
        usage
            .iter()
            .filter(|usage| usage.cache_write >= 50_000)
            .count(),
        1
    );
    // The followers waited for the first reply frame, not for the whole reply.
    let requests = stub.requests();
    assert!(requests[3].at - requests[0].at < Duration::from_secs(1));
}

#[tokio::test]
async fn a_failed_fanout_leader_hands_over_instead_of_blocking() {
    let (stub, outcomes) = caching_stub(true).await;
    fan_out(&stub, 4).await;
    let outcomes = outcomes.lock().unwrap();
    assert_eq!(
        outcomes[..2],
        ["write", "write"],
        "the failed write is redone once"
    );
    assert_eq!(outcomes[2..], ["read", "read", "read"]);
}

// ---------------------------------------------------------------------------------------------
// Stall watch, retry and recovery
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn pings_and_comments_do_not_keep_a_wedged_stream_alive() {
    let (gone, mut closed) = mpsc::unbounded_channel();
    let stub = Stub::start(move |_, _, mut socket| {
        let gone = gone.clone();
        async move {
            let _ = socket
                .write_all(sse(&[message_start(0, 1)]).as_bytes())
                .await;
            let keepalives = b": keepalive\n\nevent: ping\ndata: {\"type\":\"ping\"}\n\n";
            while socket.write_all(keepalives).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = gone.send(());
        }
    })
    .await;
    let mut config = config(ProviderKind::AnthropicMessages, &stub.url, OPUS);
    config.stall_timeout = Duration::from_millis(250);
    config.retry.max_stream_retries = 1;
    let client = NativeClient::new(config).unwrap();
    let began = Instant::now();
    let error = run(&client, &mut conversation("go")).await.unwrap_err();
    assert!(matches!(error, ProviderError::Stalled { .. }), "{error}");
    assert!(began.elapsed() < Duration::from_secs(3));
    assert_eq!(
        stub.requests().len(),
        2,
        "a stall is retried within its budget"
    );
    let closed = tokio::time::timeout(Duration::from_secs(5), closed.recv());
    closed.await.expect("the wedged connection was left open");
}

#[tokio::test]
async fn slow_reply_data_resets_the_stall_clock() {
    let stub = Stub::start(|_, _, mut socket| async move {
        let reply = anthropic_reply(
            (0..6).map(|i| text_block(i, "a").to_vec()).collect(),
            "end_turn",
        );
        for frame in reply.split_inclusive("\n\n") {
            let _ = socket.write_all(frame.as_bytes()).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let mut config = config(ProviderKind::AnthropicMessages, &stub.url, OPUS);
    config.stall_timeout = Duration::from_secs(1);
    let client = NativeClient::new(config).unwrap();
    let began = Instant::now();
    let completion = run(&client, &mut conversation("go")).await.unwrap();
    assert_eq!(completion.turn.text, "aaaaaa");
    assert!(began.elapsed() > Duration::from_secs(1));
    assert_eq!(stub.requests().len(), 1);
}

#[tokio::test]
async fn retry_after_is_waited_out_in_seconds_and_as_a_date() {
    let dated =
        "date: Mon, 28 Dec 2026 10:00:00 GMT\r\nretry-after: Mon, 28 Dec 2026 10:00:01 GMT\r\n";
    for header in ["retry-after: 1\r\n", dated] {
        let stub = Stub::scripted(vec![respond(429, header, "{}"), anthropic_text("ok")]).await;
        run(&anthropic(&stub), &mut conversation("go"))
            .await
            .unwrap();
        let requests = stub.requests();
        let waited = requests[1].at - requests[0].at;
        assert!(waited >= Duration::from_millis(990), "{header}: {waited:?}");
        assert!(waited < Duration::from_secs(5), "{header}: {waited:?}");
    }
}

#[test]
fn retry_after_parsing() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(784_111_770);
    let parse = |value, date| parse_retry_after(value, date, now);
    assert_eq!(parse(" 7 ", None), Some(Duration::from_secs(7)));
    assert_eq!(parse("0.25", None), Some(Duration::from_millis(250)));
    // All three HTTP date forms name the same instant, 7 seconds from now.
    for date in [
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
    ] {
        assert_eq!(parse(date, None), Some(Duration::from_secs(7)), "{date}");
    }
    let date = "Sun, 06 Nov 1994 08:49:37 GMT";
    let server_now = Some("Sun, 06 Nov 1994 08:49:35 GMT");
    assert_eq!(parse(date, server_now), Some(Duration::from_secs(2)));
    assert_eq!(
        parse("Sun, 06 Nov 1994 00:00:00 GMT", None),
        Some(Duration::ZERO)
    );
    for junk in ["soon", "-1", "NaN", "inf", ""] {
        assert_eq!(parse(junk, None), None, "{junk}");
    }
}

#[tokio::test]
async fn retries_are_bounded_and_skip_errors_that_cannot_heal() {
    let spend_cap = json!({ "error": { "type": "rate_limit_error", "details": { "error_code": "enforced_spend_limit_reached" } } });
    let cases = [
        (respond(529, "", "{}"), 5),
        (respond(429, "retry-after: 3600\r\n", "{}"), 1),
        (respond(429, "", &spend_cap.to_string()), 1),
        (respond(401, "", "{}"), 1),
        (respond(404, "", "{}"), 1),
    ];
    for (response, attempts) in cases {
        let stub = Stub::scripted(vec![response.clone()]).await;
        run(&anthropic(&stub), &mut conversation("go"))
            .await
            .unwrap_err();
        assert_eq!(stub.requests().len(), attempts, "{response}");
    }
}

#[tokio::test]
async fn a_broken_stream_restarts_and_tells_the_consumer_to_discard() {
    let overloaded =
        json!({ "type": "error", "error": { "type": "overloaded_error", "message": "busy" } });
    let mut broken = vec![message_start(0, 1)];
    broken.extend(text_block(0, "half"));
    let mut failing = broken.clone();
    failing.push(overloaded);
    let stub = Stub::scripted(vec![sse(&broken), sse(&failing), anthropic_text("whole")]).await;
    let client = anthropic(&stub);
    let mut events = Vec::new();
    let mut conversation = conversation("go");
    let completion = client
        .run_turn(
            &mut conversation,
            &mut NoRecovery,
            &CancellationToken::new(),
            &mut |event| {
                events.push(event);
            },
        )
        .await
        .unwrap();
    assert_eq!(completion.turn.text, "whole");
    let half = StreamEvent::TextDelta("half".to_owned());
    assert_eq!(
        events,
        [
            StreamEvent::Started,
            half.clone(),
            StreamEvent::Restarted,
            StreamEvent::Started,
            half,
            StreamEvent::Restarted,
            StreamEvent::Started,
            StreamEvent::TextDelta("whole".to_owned()),
        ]
    );
    assert_eq!(conversation.messages().len(), 2);
}

#[derive(Default)]
struct Hooks {
    compactions: usize,
    rollbacks: usize,
}

#[async_trait]
impl RecoveryHooks for Hooks {
    async fn compact_overflow(&mut self, _messages: &[Message]) -> Option<Vec<Message>> {
        self.compactions += 1;
        Some(vec![Message::User("compacted".to_owned())])
    }

    async fn rollback_transcript_edit(&mut self, _messages: &[Message]) -> Option<Vec<Message>> {
        self.rollbacks += 1;
        Some(vec![Message::User("restored".to_owned())])
    }
}

#[tokio::test]
async fn overflow_runs_emergency_compaction_and_resends() {
    let too_long = json!({ "error": { "type": "invalid_request_error", "message": "prompt is too long: 1200000 tokens > 1000000 maximum" } });
    for overflow in [
        respond(413, "", ""),
        respond(400, "", &too_long.to_string()),
    ] {
        let stub = Stub::scripted(vec![overflow.clone(), anthropic_text("ok")]).await;
        let mut hooks = Hooks::default();
        run_with(&anthropic(&stub), &mut conversation("huge"), &mut hooks)
            .await
            .unwrap();
        assert_eq!((hooks.compactions, hooks.rollbacks), (1, 0));
        assert_eq!(
            stub.bodies()[1]["messages"][0]["content"][0]["text"],
            "compacted"
        );

        // Compaction that does not help is bounded, and a session without the hook gets the error.
        let stub = Stub::scripted(vec![overflow]).await;
        let mut hooks = Hooks::default();
        let error = run_with(&anthropic(&stub), &mut conversation("huge"), &mut hooks).await;
        assert!(matches!(error, Err(ProviderError::ContextOverflow)));
        assert_eq!(hooks.compactions, 2);
        let error = run(&anthropic(&stub), &mut conversation("huge")).await;
        assert!(matches!(error, Err(ProviderError::ContextOverflow)));
    }
}

#[tokio::test]
async fn an_early_413_is_read_while_the_body_is_still_being_sent() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((mut socket, _)) = listener.accept().await {
            socket
                .write_all(respond(413, "", "").as_bytes())
                .await
                .unwrap();
            open.push(socket);
        }
    });
    let client = NativeClient::new(config(ProviderKind::AnthropicMessages, &url, OPUS)).unwrap();
    let error = run(&client, &mut conversation(&"x".repeat(32 << 20))).await;
    assert!(
        matches!(error, Err(ProviderError::ContextOverflow)),
        "{error:?}"
    );
}

#[tokio::test]
async fn rejected_transcript_edits_roll_back_once() {
    let error =
        |kind: &str, message: &str| json!({ "error": { "type": kind, "message": message } });
    let streamed = |error: Value| sse(&[json!({ "type": "response.failed", "response": error })]);
    let invalid = "invalid_request_error";
    let unpaired = "No tool call found for function call output with call_id call_9.";
    let rejected = [
        respond(400, "", &error(invalid, "bad item").to_string()),
        respond(
            422,
            "",
            &error("unprocessable", "input[3].content: missing field").to_string(),
        ),
        streamed(error(invalid, unpaired)),
    ];
    for response in rejected {
        let done = openai_reply(&[openai_message("ok")], "response.completed", &Value::Null);
        let stub = Stub::scripted(vec![response.clone(), done]).await;
        let mut hooks = Hooks::default();
        run_with(&openai(&stub), &mut conversation("edited"), &mut hooks)
            .await
            .unwrap();
        assert_eq!((hooks.compactions, hooks.rollbacks), (0, 1), "{response}");
        assert_eq!(
            stub.bodies()[1]["input"][0]["content"][0]["text"],
            "restored"
        );

        let stub = Stub::scripted(vec![response]).await;
        let mut hooks = Hooks::default();
        let error = run_with(&openai(&stub), &mut conversation("edited"), &mut hooks).await;
        assert!(matches!(
            error,
            Err(ProviderError::TranscriptRejected { .. })
        ));
        assert_eq!((hooks.rollbacks, stub.requests().len()), (1, 2));
    }

    let unrelated = [
        respond(
            422,
            "",
            &error("unprocessable", "unknown model").to_string(),
        ),
        streamed(error(invalid, "unsupported parameter")),
    ];
    for response in unrelated {
        let stub = Stub::scripted(vec![response.clone()]).await;
        let mut hooks = Hooks::default();
        let error = run_with(&openai(&stub), &mut conversation("go"), &mut hooks).await;
        assert!(
            !matches!(error, Err(ProviderError::TranscriptRejected { .. })),
            "{response}"
        );
        assert_eq!(
            (hooks.rollbacks, stub.requests().len()),
            (0, 1),
            "{response}"
        );
    }
}

#[tokio::test]
async fn empty_replies_are_nudged_three_times() {
    let empty = anthropic_reply(Vec::new(), "end_turn");
    let blank = anthropic_text("  \n");
    let script = vec![
        empty.clone(),
        blank,
        empty.clone(),
        anthropic_text("finally"),
    ];
    let stub = Stub::scripted(script).await;
    let mut transcript = conversation("go");
    let completion = run(&anthropic(&stub), &mut transcript).await.unwrap();
    assert_eq!(completion.turn.text, "finally");
    assert_eq!(completion.usage.output, 4 * 9);
    // Later requests extend earlier ones, so signed reasoning and the cache stay valid.
    let texts = |body: &Value| body["messages"][0]["content"].as_array().unwrap().len();
    assert_eq!(
        stub.bodies().iter().map(texts).collect::<Vec<_>>(),
        [1, 2, 3, 4]
    );

    let stub = Stub::scripted(vec![empty]).await;
    let error = run(&anthropic(&stub), &mut conversation("go"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, ProviderError::EmptyReply { attempts: 4 }),
        "{error}"
    );
    assert_eq!(stub.requests().len(), 1 + MAX_EMPTY_REPLY_RETRIES as usize);
}

#[test]
fn unpaired_tool_calls_are_repaired_in_place() {
    let call = |id: &str| ToolCall {
        id: id.to_owned(),
        name: "read".to_owned(),
        input: ToolInput::Valid(json!({})),
    };
    let turn = |calls: Vec<ToolCall>| {
        Message::Assistant(AssistantTurn::new(
            ProviderKind::AnthropicMessages,
            Vec::new(),
            "t".to_owned(),
            calls,
        ))
    };
    let mut transcript = conversation("go");
    transcript.push(turn(vec![call("a"), call("b")]));
    transcript.push(Message::User("steer".to_owned()));
    transcript.push(tool_result(&call("b"), "late"));
    transcript.push(tool_result(&call("b"), "twice"));
    transcript.push(tool_result(&call("ghost"), "orphan"));
    transcript.push(turn(Vec::new()));
    repair_unpaired_calls(&mut transcript);
    let summary: Vec<String> = transcript
        .messages()
        .iter()
        .map(|message| match message {
            Message::User(text) => text.clone(),
            Message::Assistant(_) => "assistant".to_owned(),
            Message::ToolResult {
                call_id, is_error, ..
            } => format!("{call_id}:{is_error}"),
        })
        .collect();
    assert_eq!(
        summary,
        ["go", "assistant", "b:false", "a:true", "steer", "assistant"]
    );

    let repaired = transcript.clone();
    repair_unpaired_calls(&mut transcript);
    assert_eq!(transcript, repaired);
}

#[tokio::test]
async fn cancelling_drops_the_connection_and_leaves_the_transcript_usable() {
    let (gone, mut closed) = mpsc::unbounded_channel();
    let stub = Stub::start(move |_, _, mut socket| {
        let gone = gone.clone();
        async move {
            let _ = socket
                .write_all(sse(&[message_start(0, 1)]).as_bytes())
                .await;
            client_gone(&mut socket).await;
            let _ = gone.send(());
        }
    })
    .await;
    let client = anthropic(&stub);
    let cancel = CancellationToken::new();
    let mut transcript = conversation("go");
    let before = transcript.clone();
    let result = client
        .run_turn(&mut transcript, &mut NoRecovery, &cancel, &mut |_| {
            cancel.cancel();
        })
        .await;
    assert!(matches!(result, Err(ProviderError::Cancelled)));
    assert_eq!(transcript, before);
    let closed = tokio::time::timeout(Duration::from_secs(5), closed.recv());
    closed.await.expect("the connection was left open");
}

#[test]
fn credentials_never_leave_the_machine_in_the_clear_or_in_debug_output() {
    let client = |url: &str| NativeClient::new(config(ProviderKind::AnthropicMessages, url, OPUS));
    for url in [
        "https://api.anthropic.com",
        "http://api.anthropic.com",
        "http://127.0.0.1.example.com",
        "http://user:pass@127.0.0.1:1",
        "127.0.0.1:80",
        "",
    ] {
        assert!(
            matches!(client(url), Err(ProviderError::InvalidConfig(_))),
            "{url}"
        );
    }
    for url in [
        "http://localhost:1",
        "http://127.0.0.1:1/v1",
        "http://[::1]:1",
    ] {
        assert!(!format!("{:?}", client(url).unwrap()).contains("stub-credential"));
    }
}

// ---------------------------------------------------------------------------------------------
// SSE and Gemini
// ---------------------------------------------------------------------------------------------

#[test]
fn sse_frames_survive_any_chunk_boundary() {
    let stream = "\u{feff}: hi\r\nevent: a\r\ndata: {\"t\":\"é\"}\r\n\r\n: ping\n\ndata: one\ndata:two\n\nevent: none\n\ndata: cut";
    let whole = SseDecoder::default().push(stream.as_bytes()).unwrap();
    let shape: Vec<_> = whole
        .iter()
        .map(|f| (f.event.as_str(), f.data.as_str()))
        .collect();
    assert_eq!(shape, [("a", "{\"t\":\"é\"}"), ("", "one\ntwo")]);
    let mut decoder = SseDecoder::default();
    let bytewise: Vec<_> = stream
        .bytes()
        .flat_map(|byte| decoder.push(&[byte]).unwrap())
        .collect();
    assert_eq!(bytewise, whole);
}

#[tokio::test]
async fn gemini_streams_text_thoughts_and_signed_calls() {
    let chunk = |parts: Value, finish: Value| json!({ "candidates": [{ "content": { "parts": parts }, "finishReason": finish }] });
    let mut last = chunk(
        json!([{ "functionCall": { "name": "read", "args": { "path": "a" } }, "thoughtSignature": "sig" }]),
        json!("STOP"),
    );
    last["usageMetadata"] = json!({ "promptTokenCount": 100, "cachedContentTokenCount": 40, "candidatesTokenCount": 5, "thoughtsTokenCount": 7 });
    let frames = [
        chunk(
            json!([{ "text": "hmm", "thought": true }, { "text": "He" }]),
            Value::Null,
        ),
        chunk(json!([{ "text": "llo" }]), Value::Null),
        last,
    ];
    let json_body = respond(
        200,
        "content-type: application/json\r\n",
        &json!(frames).to_string(),
    );
    for reply in [sse(&frames), json_body] {
        let stub = Stub::scripted(vec![reply]).await;
        let mut config = config(ProviderKind::Gemini, &stub.url, "gemini-4-pro");
        config.effort = Effort::Max;
        let client = NativeClient::new(config).unwrap();
        let mut conversation = conversation("go");
        let completion = run(&client, &mut conversation).await.unwrap();
        assert_eq!(completion.turn.text, "Hello");
        assert_eq!(completion.stop, StopReason::ToolUse);
        assert_eq!(
            completion.usage,
            Usage {
                input: 60,
                cache_read: 40,
                cache_write: 0,
                output: 12
            }
        );
        conversation.push(tool_result(&completion.turn.tool_calls[0], "contents"));
        run(&client, &mut conversation).await.unwrap();

        let requests = stub.requests();
        assert_eq!(
            requests[0].target,
            "/v1beta/models/gemini-4-pro:streamGenerateContent?alt=sse"
        );
        assert_eq!(requests[0].headers["x-goog-api-key"], "stub-credential");
        assert_eq!(
            requests[0].body["generationConfig"],
            json!({ "maxOutputTokens": 65_536, "thinkingConfig": { "thinkingLevel": "HIGH", "includeThoughts": true } })
        );
        assert_eq!(
            requests[1].body["contents"].as_array().unwrap()[1..],
            [
                json!({ "role": "model", "parts": [
                    { "text": "Hello" },
                    { "functionCall": { "name": "read", "args": { "path": "a" } }, "thoughtSignature": "sig" },
                ]}),
                json!({ "role": "user", "parts": [{ "functionResponse": { "name": "read", "response": { "output": "contents" } } }] }),
            ]
        );
    }
}

#[tokio::test]
async fn gemini_two_takes_a_thinking_budget() {
    let done = json!({ "candidates": [{ "content": { "parts": [{ "text": "x" }] }, "finishReason": "STOP" }] });
    let stub = Stub::scripted(vec![sse(&[done])]).await;
    let mut config = config(ProviderKind::Gemini, &stub.url, "gemini-2.5-pro");
    config.effort = Effort::Low;
    run(&NativeClient::new(config).unwrap(), &mut conversation("go"))
        .await
        .unwrap();
    assert_eq!(
        stub.bodies()[0]["generationConfig"]["thinkingConfig"],
        json!({ "thinkingBudget": 2_048, "includeThoughts": true })
    );
}

#[tokio::test]
async fn switching_provider_translates_the_transcript() {
    let claude = Stub::scripted(vec![anthropic_reply(
        vec![
            text_block(0, "looking").to_vec(),
            tool_block(1, "toolu_1", "{}"),
        ],
        "tool_use",
    )])
    .await;
    let gpt = Stub::scripted(vec![openai_reply(
        &[openai_message("ok")],
        "response.completed",
        &Value::Null,
    )])
    .await;
    let mut conversation = conversation("go");
    let completion = run(&anthropic(&claude), &mut conversation).await.unwrap();
    conversation.push(tool_result(&completion.turn.tool_calls[0], "out"));
    run(&openai(&gpt), &mut conversation).await.unwrap();
    assert_eq!(
        gpt.bodies()[0]["input"].as_array().unwrap()[1..],
        [
            json!({ "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "looking" }] }),
            json!({ "type": "function_call", "call_id": "toolu_1", "name": "read", "arguments": "{}" }),
            json!({ "type": "function_call_output", "call_id": "toolu_1", "output": "out" }),
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------------------------

#[test]
fn catalog_routes_models_and_prices_in_integer_ticks() {
    for (model, tier, max_output) in [
        ("claude-opus-5-5", Tier::Frontier, 128_000),
        ("anthropic/claude-opus-5.6", Tier::Frontier, 128_000),
        ("gpt-6-astra", Tier::Frontier, 128_000),
        ("gemini-4-pro", Tier::Frontier, 65_536),
        ("gpt-6-sol", Tier::Assisted, 64_000),
        ("claude-sonnet-5-5", Tier::Assisted, 128_000),
        ("some-local-model", Tier::Assisted, 32_768),
    ] {
        let caps = lookup(model);
        assert_eq!((caps.tier, caps.max_output), (tier, max_output), "{model}");
        assert_eq!(caps.cache_ttl_s, 300);
    }
    assert!(lookup("claude-opus-5-5").adaptive_thinking);
    assert!(!lookup("claude-haiku-4-5").adaptive_thinking);

    let caps = lookup("gpt-6-astra");
    assert_eq!(caps.long_context_above(), Some(272_000));
    let usage = |input| Usage {
        input,
        cache_read: 0,
        cache_write: 0,
        output: 1_000,
    };
    // $5 and $20 per million tokens, then 2x input and 1.5x output past the threshold.
    assert_eq!(
        caps.cost_ticks(usage(272_000)),
        272_000 * 50_000 + 1_000 * 200_000
    );
    assert_eq!(
        caps.cost_ticks(usage(272_001)),
        272_001 * 100_000 + 1_000 * 300_000
    );
}

// ---------------------------------------------------------------------------------------------
// Fuzzy multi-edit
// ---------------------------------------------------------------------------------------------

fn swap(old: &str, new: &str) -> Replacement {
    Replacement {
        old_text: old.to_owned(),
        new_text: new.to_owned(),
    }
}

#[test]
fn fuzzy_edits_match_in_three_tiers_and_leave_other_bytes_alone() {
    let cases = [
        // (file, old, new, result, tier)
        ("a\nb\nc\n", "b", "B", "a\nB\nc\n", MatchTier::Exact),
        (
            "\u{feff}a\r\nb\r\nc",
            "a\nb\n",
            "a\nx\ny\n",
            "\u{feff}a\r\nx\r\ny\r\nc",
            MatchTier::Exact,
        ),
        (
            "say(“hi”)\u{a0}– ok\nkeep “this”\n",
            "say(\"hi\") - ok",
            "bye()",
            "bye()\nkeep “this”\n",
            MatchTier::Unicode,
        ),
        // The unchanged context line keeps its typography although only a loose match found it.
        (
            "x = “q”  \ny = 1\t\nz\n",
            "x = \"q\"\ny = 1\n",
            "x = \"q\"\ny = 2\n",
            "x = “q”  \ny = 2\nz\n",
            MatchTier::TrailingWhitespace,
        ),
        (
            "one\ntwo",
            "two",
            "two\nthree",
            "one\ntwo\nthree",
            MatchTier::Exact,
        ),
    ];
    for (file, old, new, expected, tier) in cases {
        let applied = apply_edits(file, &[swap(old, new)]).unwrap();
        assert_eq!(
            (applied.content.as_str(), applied.tier),
            (expected, tier),
            "{old:?}"
        );
    }
    // Trailing whitespace in old_text must not turn into a prefix match.
    let error = apply_edits("foobar\n", &[swap("foo \t", "x")]).unwrap_err();
    assert!(matches!(error, EditError::NotFound { .. }));
}

#[test]
fn multi_edits_apply_against_the_original_or_not_at_all() {
    let file = "a = 1\nb = 2\nc = 3\n";
    let applied = apply_edits(file, &[swap("c = 3", "c = 4"), swap("a = 1", "b = 2")]).unwrap();
    assert_eq!(applied.content, "b = 2\nb = 2\nc = 4\n");
    let fails = |edits: &[Replacement]| apply_edits(file, edits).unwrap_err();
    assert!(matches!(fails(&[]), EditError::NoEdits));
    assert!(matches!(
        fails(&[swap("", "x")]),
        EditError::EmptyOldText { index: 1 }
    ));
    assert!(matches!(
        fails(&[swap("a", "a")]),
        EditError::NoChange { index: 1 }
    ));
    assert!(matches!(
        fails(&[swap(" = ", "=")]),
        EditError::Ambiguous { index: 1, count: 3 }
    ));
    assert!(matches!(
        fails(&[swap("b = 2\nc", "x"), swap("a = 1\nb", "y")]),
        EditError::Overlap {
            first: 1,
            second: 2
        }
    ));
}

#[test]
fn replacements_widen_to_merged_whole_lines() {
    let file = "let a = 1;\nlet b = 2;\nlet c = 3;\n";
    let at = |needle: &str, text: &str| {
        let start = file.find(needle).unwrap();
        TextReplacement {
            range: start..start + needle.len(),
            text: text.to_owned(),
        }
    };
    let hunks =
        widen_replacements_to_lines(file, &[at("a", "x"), at("1", "10"), at("3;\n", "30;\n")]);
    let shape: Vec<_> = hunks
        .iter()
        .map(|h| (&file[h.range.clone()], h.text.as_str()))
        .collect();
    assert_eq!(
        shape,
        [
            ("let a = 1;\n", "let x = 10;\n"),
            ("let c = 3;\n", "let c = 30;\n")
        ]
    );
}

#[test]
fn a_missed_edit_explains_itself() {
    let file = "fn alpha() {}\nfn beta(x: u32) {}\nfn gamma() {}\n";
    let hint = miss_hint(file, "fn beta() {}", "fn beta(x: u32) {}");
    assert!(hint.contains("already present at line 2"), "{hint}");
    let hint = miss_hint(file, "fn beta(x: u64) {}\n", "fn delta() {}\n");
    assert!(hint.contains("\n2:fn beta(x: u32) {}"), "{hint}");
    assert!(!hint.contains("gamma"), "{hint}");
    assert!(miss_hint(file, "SELECT * FROM t", "x y z").starts_with("No similar lines"));
    let error = apply_edits(file, &[swap("fn beta() {}", "fn beta(x: u32) {}")]).unwrap_err();
    assert!(error.to_string().contains("already"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_edits_of_one_file_all_land() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("counters.txt");
    let lines: Vec<String> = (0..32).map(|n| format!("slot {n:02} = 0\n")).collect();
    std::fs::write(&path, lines.concat()).unwrap();
    // Half of the edits arrive through an alias of the same file.
    let alias = dir.path().join("alias.txt");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o750)).unwrap();
        std::os::unix::fs::symlink(&path, &alias).unwrap();
    }
    #[cfg(not(unix))]
    std::fs::hard_link(&path, &alias).unwrap();

    let queues = FileMutationQueues::default();
    let mut running = tokio::task::JoinSet::new();
    for n in 0..32 {
        let queues = queues.clone();
        let path = if n % 2 == 0 {
            path.clone()
        } else {
            alias.clone()
        };
        running.spawn(async move {
            let edit = swap(&format!("slot {n:02} = 0"), &format!("slot {n:02} = 1"));
            queues.edit_file(&path, &[edit]).await.unwrap();
        });
    }
    running.join_all().await;
    let content = std::fs::read_to_string(&path).unwrap();
    assert_eq!(content.matches(" = 1\n").count(), 32, "{content}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert!(std::fs::symlink_metadata(&alias).unwrap().is_symlink());
    }
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        2,
        "no staging files are left"
    );
}

// ---------------------------------------------------------------------------------------------
// Hashline
// ---------------------------------------------------------------------------------------------

struct Workspace {
    dir: tempfile::TempDir,
    editor: HashlineEditor,
}

impl Workspace {
    fn new(name: &str, content: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(name), content).unwrap();
        let editor = HashlineEditor::new(dir.path(), FileMutationQueues::default());
        Self { dir, editor }
    }

    fn write(&self, name: &str, content: &str) {
        std::fs::write(self.dir.path().join(name), content).unwrap();
    }

    fn text(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.path().join(name)).unwrap()
    }

    /// Reads the whole file and returns its header line.
    async fn header(&mut self, name: &str) -> String {
        let shown = self.editor.read(name, None).await.unwrap();
        shown.lines().next().unwrap().to_owned()
    }

    async fn patch(&mut self, header: &str, ops: &str) -> Result<String, HashlineError> {
        let applied = self.editor.apply(&format!("{header}\n{ops}\n")).await?;
        Ok(applied[0].display.clone())
    }
}

#[test]
fn xxh32_matches_the_reference_vectors() {
    for (input, seed, hash) in [
        ("", 0, 0x02CC_5D05),
        ("a", 0, 0x550D_7456),
        ("abc", 0, 0x32D1_53FF),
        ("Nobody inspects the spammish repetition", 0, 0xE229_3B2F),
    ] {
        assert_eq!(xxh32(input.as_bytes(), seed), hash, "{input:?}");
    }
    assert_eq!(content_tag(""), "5D05");
    assert_eq!(content_tag("\u{feff}a  \r\nb\t\r\n"), content_tag("a\nb\n"));
    assert_ne!(content_tag("a\nb\n"), content_tag("a\nb"));
}

#[tokio::test]
async fn hashline_operations_use_the_numbers_of_the_read() {
    let mut ws = Workspace::new("a.rs", "one\ntwo\nthree\nfn f() {\n    body();\n}\nlast\n");
    let shown = ws.editor.read("a.rs", None).await.unwrap();
    let tag = content_tag(&ws.text("a.rs"));
    assert!(
        shown.starts_with(&format!("[a.rs#{tag}]\n1:one\n2:two\n")),
        "{shown}"
    );
    let ops =
        "PUT 1.=2:\n+ONE\n+\n+TWO\nPUT <3:\n+before three\nCUT 4* @f\nPUT >$ @f\nPUT <1:\n+top";
    let display = ws.patch(&format!("[a.rs#{tag}]"), ops).await.unwrap();
    assert_eq!(
        ws.text("a.rs"),
        "top\nONE\n\nTWO\nbefore three\nthree\nlast\nfn f() {\n    body();\n}\n"
    );
    let new_tag = content_tag(&ws.text("a.rs"));
    assert!(
        display.starts_with(&format!("[a.rs#{new_tag}]\n1:top\n2:ONE\n")),
        "{display}"
    );

    // The reply's header and the named register both serve the next patch.
    let ops = "PUT 7* @f";
    let error = ws
        .patch(&format!("[a.rs#{new_tag}]"), ops)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("does not start a block"),
        "{error}"
    );
    ws.patch(&format!("[a.rs#{new_tag}]"), "PUT 1 @f")
        .await
        .unwrap();
    assert!(
        ws.text("a.rs")
            .starts_with("fn f() {\n    body();\n}\nONE\n")
    );
}

#[tokio::test]
async fn hashline_blocks_resolve_only_when_their_end_is_clear() {
    let rust = "fn a(\n    x: u8,\n) -> u8 {\n    if x > 0 { \"}\" } else { \"{\" };\n    x\n}\nfn b() {}\n";
    let python = "def f(\n    x,\n):\n    if x:\n        g()\n\n    return x\n\nh()\n";
    let markdown = "# T\n## A\ntext\n```\n## not a heading\n```\n### A.1\nmore\n\n## B\n";
    let skewed = "call(a,\n     b)\nnext\n";
    for (name, content, line, expected) in [
        ("a.rs", rust, 1, Some("X\nfn b() {}\n")),
        ("a.py", python, 1, Some("X\n\nh()\n")),
        ("a.md", markdown, 2, Some("# T\nX\n\n## B\n")),
        ("a.rs", rust, 5, None),
        ("a.rs", rust, 7, None),
        ("a.rs", skewed, 1, None),
    ] {
        let mut ws = Workspace::new(name, content);
        let header = ws.header(name).await;
        let result = ws.patch(&header, &format!("PUT {line}*:\n+X")).await;
        assert_eq!(result.is_ok(), expected.is_some(), "{name}:{line}");
        assert_eq!(ws.text(name), expected.unwrap_or(content), "{name}:{line}");
    }
}

#[tokio::test]
async fn hashline_keeps_line_endings_bom_and_a_missing_final_newline() {
    let mut ws = Workspace::new("w.txt", "\u{feff}a\r\nb\r\nc");
    let header = ws.header("w.txt").await;
    ws.patch(&header, "PUT 2.=2:\n+B\nPUT >3:\n+d")
        .await
        .unwrap();
    assert_eq!(ws.text("w.txt"), "\u{feff}a\r\nB\r\nc\r\nd");
}

#[tokio::test]
async fn hashline_stale_tags_relocate_only_when_neighbours_agree() {
    let base = "alpha\n}\nbeta\ngamma\n}\ndelta\n";
    let mut ws = Workspace::new("s.txt", base);
    let header = ws.header("s.txt").await;

    // Lines above moved everything down: a unique line follows.
    ws.write("s.txt", "new 1\nnew 2\nalpha\n}\nbeta\ngamma\n}\ndelta\n");
    let applied = ws
        .editor
        .apply(&format!("{header}\nPUT 4.=4:\n+GAMMA\n"))
        .await
        .unwrap();
    assert!(applied[0].relocated);
    assert_eq!(
        ws.text("s.txt"),
        "new 1\nnew 2\nalpha\n}\nbeta\nGAMMA\n}\ndelta\n"
    );

    // A repeated line needs every neighbour in place. Here "gamma" above it changed.
    let error = ws.patch(&header, "PUT 5.=5:\n+]").await.unwrap_err();
    assert!(matches!(error, HashlineError::Stale { .. }), "{error}");
    // The other brace still sits between the same neighbours.
    ws.patch(&header, "PUT 2.=2:\n+]").await.unwrap();
    assert_eq!(
        ws.text("s.txt"),
        "new 1\nnew 2\nalpha\n]\nbeta\nGAMMA\n}\ndelta\n"
    );

    // An anchor whose own line changed never relocates, nor does an unknown tag.
    let before = ws.text("s.txt");
    for stale in [header.as_str(), "[s.txt#0000]"] {
        let error = ws.patch(stale, "PUT 4.=4:\n+x").await.unwrap_err();
        assert!(error.to_string().contains(&content_tag(&before)), "{error}");
    }
    assert_eq!(ws.text("s.txt"), before);
}

#[tokio::test]
async fn hashline_refuses_lines_it_never_displayed() {
    let lines: Vec<String> = (1..=20).map(|n| format!("line {n}\n")).collect();
    let content = lines.concat();
    let mut ws = Workspace::new("long.txt", &content);
    let shown = ws.editor.read("long.txt", Some((1, 3))).await.unwrap();
    let header = shown.lines().next().unwrap().to_owned();
    let error = ws.patch(&header, "PUT 3.=5:\n+x").await.unwrap_err();
    let HashlineError::Unseen { lines, .. } = &error else {
        panic!("{error}");
    };
    assert_eq!(lines, "4:line 4\n5:line 5\n");
    assert_eq!(ws.text("long.txt"), content);
    // The refusal displayed them, so the same patch now stands.
    ws.patch(&header, "PUT 3.=5:\n+x").await.unwrap();
    assert!(
        ws.text("long.txt")
            .starts_with("line 1\nline 2\nx\nline 6\n")
    );
}

#[tokio::test]
async fn hashline_refuses_the_third_identical_no_op() {
    assert_eq!(NOOP_HARD_LIMIT, 3);
    let mut ws = Workspace::new("n.txt", "a\nb\n");
    let header = ws.header("n.txt").await;
    let same = "PUT 1.=1:\n+a";
    for _ in 0..2 {
        assert!(ws.patch(&header, same).await.unwrap().contains("No change"));
    }
    let error = ws.patch(&header, same).await.unwrap_err();
    assert!(
        matches!(error, HashlineError::NoopLimit { count: 3, .. }),
        "{error}"
    );
    // A different patch starts a new count.
    ws.patch(&header, "PUT 2.=2:\n+b").await.unwrap();
    ws.patch(&header, same).await.unwrap();
    ws.patch(&header, "PUT 1.=1:\n+A").await.unwrap();
    assert_eq!(ws.text("n.txt"), "A\nb\n");
}

#[tokio::test]
async fn hashline_checks_the_whole_patch_before_writing() {
    let mut ws = Workspace::new("a.txt", "a\nb\nc\n");
    ws.write("b.txt", "x\n");
    let (a, b) = (ws.header("a.txt").await, ws.header("b.txt").await);
    for (patch, reason) in [
        (
            format!("{a}\nPUT 1.=1:\n+A\n{b}\nPUT 9.=9:\n+Y"),
            "the file has 1 lines",
        ),
        (format!("{a}\nPUT 1.=2:\n+A\nCUT 2.=3"), "overlaps"),
        (format!("{a}\nPUT 1.=3:\n+A\nPUT >1:\n+B"), "overlaps"),
        (format!("{a}\nPUT 1.=1 @missing"), "register is empty"),
        (format!("{a}\nPUT 1.=1:"), "use CUT"),
        (format!("{a}\nPUT 1.=1:\n+A\n\n+B"), "lone '+'"),
        (format!("{a}\nPUT 1.=1:\n-a\n+A"), "never repeated"),
        (format!("{a}\nPUT 3.=1:\n+A"), "ends before it starts"),
        (
            format!("{a}\nPUT 1.=1:\n+A\n[./{}\nCUT 1", &a[1..]),
            "same file",
        ),
        ("PUT 1.=1:\n+A".to_owned(), "header"),
        (String::new(), "empty"),
    ] {
        let error = ws.editor.apply(&patch).await.unwrap_err().to_string();
        assert!(error.contains(reason), "{patch:?}: {error}");
        assert_eq!(ws.text("a.txt"), "a\nb\nc\n", "{patch:?}");
    }
    // A register moves lines between files, atomically with the rest of the patch.
    ws.editor
        .apply(&format!("{a}\nCUT 2.=3 @moved\n{b}\nPUT >1 @moved"))
        .await
        .unwrap();
    assert_eq!(
        (ws.text("a.txt").as_str(), ws.text("b.txt").as_str()),
        ("a\n", "x\nb\nc\n")
    );
    assert_eq!(std::fs::read_dir(ws.dir.path()).unwrap().count(), 2);
}

/// Small deterministic generator, so a failure names a seed that reproduces it.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % sides
    }
}

#[tokio::test]
async fn generated_hashline_relocations_hit_the_right_line_or_nothing() {
    let mut relocated = 0;
    for seed in 0..300 {
        let mut dice = Dice(seed);
        // Unique lines between many identical ones, which is what misleads a line diff.
        let base: Vec<String> = (0..20)
            .map(|n| {
                if dice.roll(3) == 0 {
                    "}".to_owned()
                } else {
                    format!("item {n}")
                }
            })
            .collect();
        let mut now = Vec::new();
        for line in &base {
            match dice.roll(8) {
                0 => {}
                1 => now.extend(["}".to_owned(), line.clone()]),
                2 => now.extend([format!("new {}", dice.roll(100)), line.clone()]),
                _ => now.push(line.clone()),
            }
        }
        let unique: Vec<usize> = (0..base.len()).filter(|n| base[*n] != "}").collect();
        let target = unique[usize::try_from(dice.roll(unique.len() as u64)).unwrap()];

        let mut ws = Workspace::new("g.txt", &(base.join("\n") + "\n"));
        let header = ws.header("g.txt").await;
        let before = now.join("\n") + "\n";
        ws.write("g.txt", &before);
        let result = ws
            .patch(&header, &format!("PUT {0}.={0}:\n+HIT", target + 1))
            .await;
        let expected = if result.is_ok() {
            relocated += 1;
            before.replace(&format!("{}\n", base[target]), "HIT\n")
        } else {
            before
        };
        assert_eq!(ws.text("g.txt"), expected, "seed {seed}");
        assert!(result.is_err() || expected.contains("HIT"), "seed {seed}");
    }
    assert!(relocated > 150, "only {relocated} of 300 relocated");
}

#[test]
fn generated_multi_edits_equal_plain_replacement() {
    for seed in 0..300 {
        let mut dice = Dice(seed);
        let mut file = String::new();
        for n in 0..12 {
            write!(file, "<{n}>").unwrap();
            file += ["", " ", "\n", "\r\n", "\n\n"][usize::try_from(dice.roll(5)).unwrap()];
        }
        let mut edits = Vec::new();
        let mut expected = file.clone();
        for n in 0..12 {
            if dice.roll(3) == 0 {
                let new = ["", "x", "x y"][usize::try_from(dice.roll(3)).unwrap()];
                edits.push(swap(&format!("<{n}>"), new));
                expected = expected.replace(&format!("<{n}>"), new);
            }
        }
        if !edits.is_empty() {
            assert_eq!(
                apply_edits(&file, &edits).unwrap().content,
                expected,
                "seed {seed}: {file:?}"
            );
        }
    }
}

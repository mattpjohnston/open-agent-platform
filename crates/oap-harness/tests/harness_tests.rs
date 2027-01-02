#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::path::Path;
use std::time::Duration;

use oap_domain::{
    ApprovalDecision, ApprovalKind, InteractionMode, RpcErrorCode, ThreadId, ToolStatus, TrustMode,
    TurnCompletionStatus, TurnId,
};
use oap_harness::{
    AcpAgentVariant, AcpAssistantTextTracker, AcpCapabilitiesSummary, AcpHarness, AcpInboundFrame,
    AcpPermissionOption, ClaudeArgsConfig, ClaudeHarness, ClaudePermissionMode, CodexInboundFrame,
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessRegistry,
    HarnessSessionConfig, LfLineReader, MockHarness, MockHarnessConfig, TurnRequest,
    codex_app_server_args, encode_acp_initialize, encode_acp_permission_response,
    encode_acp_permission_response_with_options, encode_acp_prompt, encode_acp_session_open,
    encode_claude_user_turn, encode_codex_approval_response, encode_codex_initialize,
    encode_pi_abort, encode_pi_follow_up, encode_pi_prompt, encode_pi_steer,
    format_detached_pipe_holder_diagnostic, parse_acp_json_line, parse_claude_ndjson_line,
    parse_codex_line, parse_pi_line, pi_rpc_args, plan_to_build_reset_instruction,
    scan_untrusted_workspace_configs, split_lf_lines,
};
use serde_json::Value;
use tokio::io::BufReader;

fn turn_id(s: &str) -> TurnId {
    TurnId::new(s).unwrap()
}

#[tokio::test]
async fn lf_only_reader_preserves_literal_u2028_and_u2029_inside_jsonl() {
    let payload = concat!(
        "{\"type\":\"message\",\"text\":\"before\u{2028}middle\u{2029}after\"}\n",
        "{\"type\":\"end\",\"ok\":true}\r\n"
    );

    // Async LfLineReader check.
    let mut reader = LfLineReader::new(BufReader::new(payload.as_bytes()));
    let line1 = reader.next_line().await.unwrap().unwrap();
    let line2 = reader.next_line().await.unwrap().unwrap();
    assert!(reader.next_line().await.unwrap().is_none());

    let parsed1: Value = serde_json::from_str(&line1).unwrap();
    assert_eq!(parsed1["text"], "before\u{2028}middle\u{2029}after");
    let parsed2: Value = serde_json::from_str(&line2).unwrap();
    assert_eq!(parsed2["ok"], true);

    // Sync split_lf_lines check.
    let split = split_lf_lines(payload.as_bytes()).unwrap();
    assert_eq!(split.len(), 2);
    assert!(split[0].contains('\u{2028}'));
    assert!(split[0].contains('\u{2029}'));
}

#[tokio::test]
async fn mock_harness_streams_turn_supports_steer_interrupt_and_approval() {
    let harness = MockHarness::new(MockHarnessConfig {
        step_delay: Duration::from_millis(5),
        slow_turn_delay: Duration::from_millis(250),
    });
    let session = harness
        .start(oap_harness::HarnessSessionConfig {
            thread_id: ThreadId::new("thr_mock").unwrap(),
            workspace_path: Path::new("/tmp").to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: Some("mock-1".to_owned()),
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();

    // 1. Standard turn with steer during [slow].
    let mut rx = session.events();
    session
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_1"),
            prompt: "[slow] implement feature".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    session
        .steer(None, "keep it concise".to_owned())
        .await
        .unwrap();

    let mut seen_started = false;
    let mut seen_delta = false;
    let mut seen_tool_call = false;
    let mut seen_cmd_output = false;
    let mut seen_tool_result = false;
    let mut seen_steered_msg = false;
    let mut completed_status = None;

    for _ in 0..32 {
        let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ev {
            HarnessEvent::TurnStarted { .. } => seen_started = true,
            HarnessEvent::AssistantDelta { .. } => seen_delta = true,
            HarnessEvent::ToolCall { .. } => seen_tool_call = true,
            HarnessEvent::CommandOutput { .. } => seen_cmd_output = true,
            HarnessEvent::ToolResult { status, .. } => {
                assert_eq!(status, ToolStatus::Succeeded);
                seen_tool_result = true;
            }
            HarnessEvent::AssistantMessage { content, .. } => {
                if content.contains("keep it concise") {
                    seen_steered_msg = true;
                }
            }
            HarnessEvent::TurnCompleted { status, .. } => {
                completed_status = Some(status);
                break;
            }
            HarnessEvent::ApprovalRequested { .. } => {}
        }
    }
    assert!(seen_started && seen_delta && seen_tool_call && seen_cmd_output && seen_tool_result);
    assert!(seen_steered_msg);
    assert_eq!(completed_status, Some(TurnCompletionStatus::Succeeded));

    // 2. Interrupt mid-turn (stale turn_id is ignored as Ok(false); matching turn_id interrupts).
    let trn_2 = turn_id("trn_2");
    session
        .send_turn(TurnRequest {
            turn_id: trn_2.clone(),
            prompt: "[slow] long task".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !session
            .interrupt(&turn_id("trn_1"), Some("stale cancel".to_owned()))
            .await
            .unwrap(),
        "stale turn interrupt must return Ok(false)"
    );
    assert!(
        session
            .interrupt(&trn_2, Some("operator pressed Esc Esc".to_owned()))
            .await
            .unwrap(),
        "matching turn interrupt must return Ok(true)"
    );

    let mut interrupted = false;
    for _ in 0..16 {
        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        if let HarnessEvent::TurnCompleted { status, .. } = ev {
            assert_eq!(status, TurnCompletionStatus::Interrupted);
            interrupted = true;
            break;
        }
    }
    assert!(interrupted);

    // 3. Approval flow (`[approve]` prompt).
    session
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_3"),
            prompt: "please [approve] this command".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();

    let approval_id = loop {
        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        if let HarnessEvent::ApprovalRequested { approval_id, .. } = ev {
            break approval_id;
        }
    };
    session
        .resolve_approval(approval_id, ApprovalDecision::AllowOnce, None)
        .await
        .unwrap();

    let mut approved_done = false;
    for _ in 0..16 {
        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        if let HarnessEvent::TurnCompleted { status, .. } = ev {
            assert_eq!(status, TurnCompletionStatus::Succeeded);
            approved_done = true;
            break;
        }
    }
    assert!(approved_done);
    assert!(!session.is_closed());
    assert_eq!(session.interaction_mode(), InteractionMode::Build);
    session.close().await.unwrap();
    assert!(session.is_closed());
}

#[test]
fn claude_golden_ndjson_and_permission_mode_guards() {
    // Host-direct runs MUST reject bypassPermissions.
    let bad = ClaudeArgsConfig {
        trust_mode: TrustMode::NativeLocal,
        permission_mode: ClaudePermissionMode::BypassPermissionsSandboxOnly,
        model: None,
        resume_session_id: None,
        include_partial_messages: false,
    };
    assert!(matches!(
        bad.build_args(),
        Err(HarnessError::InvalidConfig(_))
    ));

    // NativeLocal preserves stock user config (no --bare / --strict-mcp-config) while keeping
    // explicit --permission-mode.
    let good = ClaudeArgsConfig {
        trust_mode: TrustMode::NativeLocal,
        permission_mode: ClaudePermissionMode::AcceptEdits,
        model: Some("claude-sonnet-4-6".to_owned()),
        resume_session_id: Some("sess-123".to_owned()),
        include_partial_messages: true,
    };
    let args = good.build_args().unwrap();
    assert!(!args.contains(&"--bare".to_owned()));
    assert!(!args.contains(&"--strict-mcp-config".to_owned()));
    assert!(args.contains(&"--permission-mode".to_owned()));
    assert!(args.contains(&"acceptEdits".to_owned()));
    assert!(!args.contains(&"none".to_owned()));

    // VaultSandbox keeps --bare and --strict-mcp-config strictly enforced.
    let sandbox = ClaudeArgsConfig {
        trust_mode: TrustMode::VaultSandbox,
        ..good
    };
    let sbx_args = sandbox.build_args().unwrap();
    assert!(sbx_args.contains(&"--bare".to_owned()));
    assert!(sbx_args.contains(&"--strict-mcp-config".to_owned()));

    let encoded_turn = encode_claude_user_turn("hello claude").unwrap();
    assert!(encoded_turn.contains("\"type\":\"user\""));

    // Golden 3-event NDJSON sequence from SPIKE-DAY1-HARNESS-CONTRACT.md.
    let tid = turn_id("trn_claude");
    let init = r#"{"type":"system","subtype":"init","session_id":"c-sess-1","permissionMode":"acceptEdits"}"#;
    let assistant = r#"{"type":"assistant","uuid":"u-1","message":{"content":[{"type":"text","text":"All set."}]}}"#;
    let result = r#"{"type":"result","subtype":"success","session_id":"c-sess-1","result":"All set.","is_error":false,"permission_denials":[],"duration_ms":420}"#;

    let e1 = parse_claude_ndjson_line(&tid, init).unwrap();
    assert!(matches!(
        &e1[0],
        HarnessEvent::TurnStarted { native_session_id: Some(s), .. } if s == "c-sess-1"
    ));
    let e2 = parse_claude_ndjson_line(&tid, assistant).unwrap();
    assert!(matches!(
        &e2[0],
        HarnessEvent::AssistantMessage { content, .. } if content == "All set."
    ));
    let e3 = parse_claude_ndjson_line(&tid, result).unwrap();
    assert!(matches!(
        &e3[0],
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Succeeded,
            duration_ms: 420,
            ..
        }
    ));
}

#[test]
fn codex_golden_ndjson_tolerates_omitted_jsonrpc_envelope() {
    let tid = turn_id("trn_codex");

    // Recorded response and notification WITHOUT `"jsonrpc":"2.0"`.
    let resp_line = r#"{"id":1,"result":{"userAgent":"codex/0.179.0","platformOs":"linux"}}"#;
    let resp = parse_codex_line(&tid, resp_line).unwrap().unwrap();
    assert!(matches!(resp, CodexInboundFrame::Response { .. }));

    let delta_line =
        r#"{"method":"item/agentMessage/delta","params":{"itemId":"m1","delta":"Hi!"}}"#;
    let delta = parse_codex_line(&tid, delta_line).unwrap().unwrap();
    match delta {
        CodexInboundFrame::Notification { method, events } => {
            assert_eq!(method, "item/agentMessage/delta");
            assert!(matches!(
                &events[0],
                HarnessEvent::AssistantDelta { delta, .. } if delta == "Hi!"
            ));
        }
        other => panic!("unexpected frame: {other:?}"),
    }

    let approval_req = r#"{"id":7,"method":"item/commandExecution/requestApproval","params":{"command":"cargo test"}}"#;
    let req = parse_codex_line(&tid, approval_req).unwrap().unwrap();
    match req {
        CodexInboundFrame::ServerRequest {
            id,
            method,
            event: Some(HarnessEvent::ApprovalRequested { kind, .. }),
        } => {
            assert_eq!(method, "item/commandExecution/requestApproval");
            assert_eq!(kind, ApprovalKind::Command);
            let reply =
                encode_codex_approval_response(&id, ApprovalDecision::AllowOnce, None).unwrap();
            assert!(reply.contains("\"decision\":\"accept\""));
        }
        other => panic!("expected approval server request, got: {other:?}"),
    }

    let init = encode_codex_initialize(1, "2.0.0-alpha.1").unwrap();
    assert!(init.contains("\"method\":\"initialize\""));

    // H5: Nested `params.turn.status` is authoritative and failed/interrupted/unknown never map to Succeeded.
    let nested_failed = r#"{"method":"turn/completed","params":{"turn":{"id":"cdx_t1","status":"failed","error":{"message":"sandbox denied"}}}}"#;
    match parse_codex_line(&tid, nested_failed).unwrap().unwrap() {
        CodexInboundFrame::Notification { events, .. } => match &events[0] {
            HarnessEvent::TurnCompleted {
                status,
                summary,
                error_code,
                ..
            } => {
                assert_eq!(*status, TurnCompletionStatus::Failed);
                assert_eq!(*error_code, Some(RpcErrorCode::InternalError));
                assert_eq!(summary.as_deref(), Some("sandbox denied"));
            }
            other => panic!("expected TurnCompleted(Failed), got {other:?}"),
        },
        other => panic!("expected Notification, got {other:?}"),
    }

    let nested_interrupted =
        r#"{"method":"turn/completed","params":{"turn":{"id":"cdx_t2","status":"interrupted"}}}"#;
    match parse_codex_line(&tid, nested_interrupted).unwrap().unwrap() {
        CodexInboundFrame::Notification { events, .. } => assert!(matches!(
            &events[0],
            HarnessEvent::TurnCompleted {
                status: TurnCompletionStatus::Interrupted,
                ..
            }
        )),
        other => panic!("expected Notification, got {other:?}"),
    }

    let nested_completed =
        r#"{"method":"turn/completed","params":{"turn":{"id":"cdx_t3","status":"completed"}}}"#;
    match parse_codex_line(&tid, nested_completed).unwrap().unwrap() {
        CodexInboundFrame::Notification { events, .. } => assert!(matches!(
            &events[0],
            HarnessEvent::TurnCompleted {
                status: TurnCompletionStatus::Succeeded,
                ..
            }
        )),
        other => panic!("expected Notification, got {other:?}"),
    }

    let nested_unknown = r#"{"method":"turn/completed","params":{"turn":{"id":"cdx_t4","status":"unexpected_state"}}}"#;
    match parse_codex_line(&tid, nested_unknown).unwrap().unwrap() {
        CodexInboundFrame::Notification { events, .. } => assert!(matches!(
            &events[0],
            HarnessEvent::TurnCompleted {
                status: TurnCompletionStatus::Failed,
                error_code: Some(RpcErrorCode::InternalError),
                ..
            }
        )),
        other => panic!("expected Notification, got {other:?}"),
    }
}

#[test]
fn pi_golden_jsonl_preserves_u2028_u2029_and_handles_settled_and_end() {
    let tid = turn_id("trn_pi");
    assert!(
        encode_pi_prompt("hi")
            .unwrap()
            .contains("\"type\":\"prompt\"")
    );
    assert!(
        encode_pi_steer("pivot")
            .unwrap()
            .contains("\"type\":\"steer\"")
    );
    assert!(
        encode_pi_follow_up("next")
            .unwrap()
            .contains("\"type\":\"follow_up\"")
    );
    assert!(encode_pi_abort().unwrap().contains("\"type\":\"abort\""));

    let delta_line = "{\"type\":\"message_update\",\"delta\":\"line1\u{2028}line2\u{2029}end\"}";
    let evs = parse_pi_line(&tid, delta_line).unwrap();
    assert!(matches!(
        &evs[0],
        HarnessEvent::AssistantDelta { delta, .. } if delta == "line1\u{2028}line2\u{2029}end"
    ));

    let settled = parse_pi_line(&tid, r#"{"type":"agent_settled","durationMs":99}"#).unwrap();
    assert!(matches!(
        &settled[0],
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Succeeded,
            duration_ms: 99,
            ..
        }
    ));

    let fallback = parse_pi_line(&tid, r#"{"type":"agent_end","aborted":true}"#).unwrap();
    assert!(matches!(
        &fallback[0],
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Interrupted,
            ..
        }
    ));

    let rejected = parse_pi_line(
        &tid,
        r#"{"type":"response","command":"prompt","success":false,"error":"No API key found"}"#,
    )
    .unwrap();
    assert!(matches!(
        &rejected[0],
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Failed,
            summary: Some(msg),
            error_code: Some(RpcErrorCode::InternalError),
            ..
        } if msg == "No API key found"
    ));

    let stale = parse_pi_line(
        &tid,
        r#"{"id":"trn_other","type":"response","command":"prompt","success":false,"error":"stale"}"#,
    )
    .unwrap();
    assert_eq!(stale, [] as [HarnessEvent; 0]);

    let non_string_id = parse_pi_line(
        &tid,
        r#"{"id":42,"type":"response","command":"prompt","success":false,"error":"bad"}"#,
    )
    .unwrap();
    assert_eq!(non_string_id, [] as [HarnessEvent; 0]);

    let ok_resp = parse_pi_line(
        &tid,
        r#"{"type":"response","command":"prompt","success":true,"data":{"disposition":"started"}}"#,
    )
    .unwrap();
    assert_eq!(ok_resp, [] as [HarnessEvent; 0]);

    let steer_err = parse_pi_line(
        &tid,
        r#"{"type":"response","command":"steer","success":false,"error":"busy"}"#,
    )
    .unwrap();
    assert_eq!(steer_err, [] as [HarnessEvent; 0]);

    let straddle_err = format!("{}{}", "a".repeat(1_023), "🚀");
    let straddle_frame = serde_json::json!({
        "id": tid.as_str(),
        "type": "response",
        "command": "prompt",
        "success": false,
        "error": straddle_err,
    })
    .to_string();
    let straddle_truncated = parse_pi_line(&tid, &straddle_frame).unwrap();
    match &straddle_truncated[0] {
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Failed,
            summary: Some(msg),
            ..
        } => {
            assert_eq!(msg.as_str(), "a".repeat(1_023));
        }
        other => panic!("expected straddle-truncated failed TurnCompleted, got {other:?}"),
    }

    let exact_fit_prefix = format!("{}{}", "a".repeat(1_020), "🚀");
    let exact_fit_frame = serde_json::json!({
        "id": tid.as_str(),
        "type": "response",
        "command": "prompt",
        "success": false,
        "error": format!("{exact_fit_prefix}z"),
    })
    .to_string();
    let exact_fit_truncated = parse_pi_line(&tid, &exact_fit_frame).unwrap();
    match &exact_fit_truncated[0] {
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Failed,
            summary: Some(msg),
            ..
        } => {
            assert_eq!(msg.len(), 1024);
            assert_eq!(msg, &exact_fit_prefix);
        }
        other => panic!("expected exact-fit failed TurnCompleted, got {other:?}"),
    }

    let trailing_nl_frame = serde_json::json!({
        "id": tid.as_str(),
        "type": "response",
        "command": "prompt",
        "success": false,
        "error": format!("{}\nmore", "a".repeat(1_023)),
    })
    .to_string();
    let trailing_nl_truncated = parse_pi_line(&tid, &trailing_nl_frame).unwrap();
    match &trailing_nl_truncated[0] {
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Failed,
            summary: Some(msg),
            ..
        } => {
            assert_eq!(msg.as_str(), "a".repeat(1_023));
            assert!(!msg.ends_with('\n'));
        }
        other => panic!("expected trimmed failed TurnCompleted, got {other:?}"),
    }
}

#[test]
fn acp_golden_frames_enforce_real_cwd_session_load_steering_and_permission_mediation() {
    let tid = turn_id("trn_acp");
    assert_eq!(
        AcpAgentVariant::Agy.args(),
        vec!["acp", "--process-per-session"]
    );
    assert_eq!(AcpAgentVariant::OpenCode.args(), vec!["acp"]);
    assert_eq!(AcpAgentVariant::Copilot.args(), vec!["--acp"]);
    assert_eq!(AcpAgentVariant::FreeHand.args(), vec!["acp"]);

    // Rejects hardcoded "." cwd.
    assert!(encode_acp_initialize(1, Path::new(".")).is_err());
    let init = encode_acp_initialize(1, Path::new("/workspace/repo")).unwrap();
    assert!(init.contains("/workspace/repo"));

    // Parses initialize capabilities (`loadSession` + `_meta.steering.supported`).
    let init_resp = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true},"_meta":{"steering":{"supported":true}}}}"#;
    let parsed_init = parse_acp_json_line(&tid, init_resp).unwrap().unwrap();
    let caps = match parsed_init {
        AcpInboundFrame::Response {
            capabilities: Some(c),
            ..
        } => c,
        other => panic!("expected capabilities, got {other:?}"),
    };
    assert_eq!(
        caps,
        AcpCapabilitiesSummary {
            load_session: true,
            supports_steering: true,
            set_model: false,
        }
    );

    // Uses session/load when resuming with load_session=true; session/new otherwise.
    let load_req =
        encode_acp_session_open(2, Path::new("/workspace/repo"), Some("sess_9"), caps).unwrap();
    assert!(load_req.contains("\"method\":\"session/load\""));
    let new_req = encode_acp_session_open(
        3,
        Path::new("/workspace/repo"),
        Some("sess_9"),
        AcpCapabilitiesSummary::default(),
    )
    .unwrap();
    assert!(new_req.contains("\"method\":\"session/new\""));

    // Steering sets `_meta.steering: true`.
    let steer = encode_acp_prompt(4, "sess_9", "adjust plan", true).unwrap();
    assert!(steer.contains("\"steering\":true"));

    // Mediates `session/request_permission`.
    let perm_line = r#"{"jsonrpc":"2.0","id":99,"method":"session/request_permission","params":{"toolCall":{"title":"Edit src/lib.rs","kind":"edit"}}}"#;
    let perm = parse_acp_json_line(&tid, perm_line).unwrap().unwrap();
    match perm {
        AcpInboundFrame::ServerRequest {
            id,
            event: Some(HarnessEvent::ApprovalRequested { kind, .. }),
            ..
        } => {
            assert_eq!(kind, ApprovalKind::FileEdit);
            let reply =
                encode_acp_permission_response(&id, ApprovalDecision::AllowAlways, None).unwrap();
            assert!(reply.contains("allow_always"));
        }
        other => panic!("expected permission request, got {other:?}"),
    }

    assert!(plan_to_build_reset_instruction().contains("Build"));
}

#[cfg(unix)]
struct ScriptFixtures {
    _dir: tempfile::TempDir,
    scripts: std::collections::HashMap<&'static str, std::path::PathBuf>,
}

#[cfg(unix)]
impl ScriptFixtures {
    fn path(&self, name: &str) -> String {
        self.scripts
            .get(name)
            .unwrap_or_else(|| panic!("missing script fixture: {name}"))
            .to_string_lossy()
            .into_owned()
    }
}

/// Pre-creates ALL executable test scripts ONCE before any test spawns a subprocess, preventing
/// Linux parallel-test `ETXTBSY` races between writable script fds and concurrent `fork()`/`exec()`.
#[cfg(unix)]
fn script_fixtures() -> &'static ScriptFixtures {
    use std::collections::HashMap;
    use std::sync::OnceLock;

    static FIXTURES: OnceLock<ScriptFixtures> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let dir = tempfile::TempDir::new().unwrap();
        let defs: &[(&str, &str)] = &[
            (
                "pi-tool.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"type":"get_state"'*) printf '%s\n' '{"type":"response","command":"get_state","success":true,"data":{"sessionId":"pi_tool_1"}}' ;;
    *'"type":"prompt"'*) break ;;
  esac
done
echo '{"type":"tool_execution_start","toolCallId":"t1","toolName":"read","args":{"path":"secret-value","token":"secret-value"}}'
while [ ! -f tool-ready ]; do sleep 0.01; done
echo '{"type":"tool_execution_end","toolCallId":"t1","result":{"content":[{"type":"text","text":"first"},{"type":"text","text":"last"}]}}'
echo '{"type":"agent_end","aborted":true}'
read -r _line
"#,
            ),
            (
                "claude-tool.sh",
                r#"#!/bin/sh
read -r _line
echo '{"type":"assistant","message":{"content":[{"type":"tool_use","id":"t1","name":"read","input":{"path":"secret-value","token":"secret-value"}}]}}'
while [ ! -f tool-ready ]; do sleep 0.01; done
echo '{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"first"},{"type":"text","text":"last"}]}]}}'
echo '{"type":"result","subtype":"success","is_error":false}'
"#,
            ),
            (
                "pi-noisy-pipe.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"type":"get_state"'*) printf '%s\n' '{"type":"response","command":"get_state","success":true,"data":{"sessionId":"pi_noisy"}}' ;;
    *'"type":"prompt"'*) break ;;
  esac
done
yes '{"type":"heartbeat"}' &
exit 0
"#,
            ),
            (
                "replies-claude.sh",
                r#"#!/bin/sh
read -r _line
cat <<'EOF'
{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"on"}}}
{"type":"stream_event","event":{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"e"}}}
{"type":"stream_event","parent_tool_use_id":"sub","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"nested"}}}
{"type":"assistant","parent_tool_use_id":"sub","message":{"content":[{"type":"text","text":"nested"}]}}
{"type":"result","parent_tool_use_id":"sub","is_error":true}
{"type":"assistant","uuid":"first","message":{"content":[{"type":"text","text":"one"}]}}
{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"two"}}}
{"type":"assistant","uuid":"second","message":{"content":[{"type":"text","text":"two"}]}}
{"type":"result","subtype":"success","is_error":false}
EOF
"#,
            ),
            (
                "replies-pi.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"type":"get_state"'*) printf '%s\n' '{"type":"response","command":"get_state","success":true,"data":{"sessionId":"pi_replies"}}' ;;
    *'"type":"prompt"'*) break ;;
  esac
done
cat <<'EOF'
{"type":"message_update","itemId":"transient","assistantMessageEvent":{"type":"text_delta","delta":"on"}}
{"type":"message_update","delta":"e"}
{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"one"}]}}
{"type":"message_end","message":{"role":"user","content":"steer"}}
{"type":"message_update","delta":"two"}
{"type":"message_end","message":{"role":"assistant","content":"two"}}
{"type":"agent_end","aborted":true}
{"type":"agent_settled"}
EOF
"#,
            ),
            (
                "mock-claude.sh",
                r#"#!/bin/sh
printf '%s\n' "$@" > claude_args.txt
read -r _line
printf '%s\n' '{"type":"system","subtype":"init","session_id":"c-sub-1","permissionMode":"acceptEdits"}'
printf '%s\n' '{"type":"assistant","uuid":"u-sub","message":{"content":[{"type":"text","text":"Claude subprocess ok"}]}}'
printf '%s\n' '{"type":"result","subtype":"success","session_id":"c-sub-1","result":"Claude subprocess ok","is_error":false,"permission_denials":[],"duration_ms":12}'
"#,
            ),
            (
                "mock-codex.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"id":1,"result":{"userAgent":"codex/0.180.0"}}'
      ;;
    *'"method":"thread/start"'*)
      printf '%s\n' '{"id":2,"result":{"thread":{"id":"cdx_thr_1"}}}'
      ;;
    *'"method":"turn/start"'*)
      printf '%s\n' '{"method":"item/agentMessage/delta","params":{"itemId":"m1","delta":"Codex ok"}}'
      printf '%s\n' '{"id":42,"method":"item/commandExecution/requestApproval","params":{"command":"cargo test"}}'
      ;;
    *'"decision":"accept"'*)
      printf '%s\n' '{"method":"turn/completed","params":{"status":"succeeded","durationMs":15}}'
      ;;
  esac
done
"#,
            ),
            (
                "mock-pi.sh",
                "#!/bin/sh\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *'\"type\":\"get_state\"'*) printf '%s\\n' '{\"type\":\"response\",\"command\":\"get_state\",\"success\":true,\"data\":{\"sessionId\":\"pi_mock_1\"}}' ;;\n    *'\"type\":\"prompt\"'*) break ;;\n  esac\ndone\nprintf '{\"type\":\"message_update\",\"delta\":\"a\\342\\200\\250b\\342\\200\\251c\"}\\n'\nprintf '{\"type\":\"agent_settled\",\"durationMs\":9}\\n'\n",
            ),
            (
                "mock-acp.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> acp_received.jsonl
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true},"_meta":{"steering":{"supported":true}}}}'
      ;;
    *'"method":"session/load"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_resumed_7"}}'
      ;;
    *'"steering":true'*)
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"text":"steered-ok"}}}}'
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}'
      ;;
    *'"method":"session/prompt"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":77,"method":"session/request_permission","params":{"toolCall":{"title":"Edit file","kind":"edit"}}}'
      ;;
    *'"optionId":"allow_once"'*)
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"text":"approved-ok"}}}}'
      ;;
  esac
done
"#,
            ),
            (
                "codex-real-thread.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"id":1,"result":{"userAgent":"codex/0.180.0"}}'
      ;;
    *'"method":"thread/start"'*)
      sleep 0.05
      printf '%s\n' '{"id":2,"result":{"thread":{"id":"cdx_real_thread_99"}}}'
      ;;
    *'"method":"turn/start"'*)
      printf '%s\n' '{"id":3,"error":{"code":-32001,"message":"quota exceeded on upstream"}}'
      ;;
  esac
done
"#,
            ),
            (
                "codex-start-err.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"id":1,"result":{"userAgent":"codex/0.180.0"}}'
      ;;
    *'"method":"thread/start"'*)
      printf '%s\n' '{"id":2,"error":{"code":-32603,"message":"failed to create thread"}}'
      ;;
  esac
done
"#,
            ),
            (
                "codex-missing-id.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"id":1,"result":{}}'
      ;;
    *'"method":"thread/start"'*)
      printf '%s\n' '{"id":2,"result":{}}'
      ;;
  esac
done
"#,
            ),
            ("codex-hang.sh", "#!/bin/sh\nsleep 30\n"),
            ("crash-claude.sh", "#!/bin/sh\nread -r _line\nexit 1\n"),
            (
                "crash-codex.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"id":1,"result":{"userAgent":"codex/0.180.0"}}'
      ;;
    *'"method":"thread/start"'*)
      printf '%s\n' '{"id":2,"result":{"thread":{"id":"cdx_crash_thr"}}}'
      ;;
    *'"method":"turn/start"'*)
      exit 1
      ;;
  esac
done
"#,
            ),
            (
                "crash-pi.sh",
                "#!/bin/sh\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *'\"type\":\"get_state\"'*) printf '%s\\n' '{\"type\":\"response\",\"command\":\"get_state\",\"success\":true,\"data\":{\"sessionId\":\"pi_crash\"}}' ;;\n    *'\"type\":\"prompt\"'*) exit 1 ;;\n  esac\ndone\n",
            ),
            (
                "crash-acp.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_crash_1"}}'
      ;;
    *'"method":"session/prompt"'*)
      exit 1
      ;;
  esac
done
"#,
            ),
            (
                "stale-claude.sh",
                r#"#!/bin/sh
read -r _line
sleep 0.1
printf '%s\n' '{"type":"result","subtype":"success","session_id":"c-stale","result":"ok","is_error":false,"permission_denials":[],"duration_ms":10}'
"#,
            ),
            (
                "stale-codex.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> codex_stale.log
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"id":1,"result":{"userAgent":"codex/0.180.0"}}'
      ;;
    *'"method":"thread/start"'*)
      printf '%s\n' '{"id":2,"result":{"thread":{"id":"cdx_stale_1"}}}'
      ;;
    *'"method":"turn/start"'*)
      sleep 0.1
      printf '%s\n' '{"method":"turn/completed","params":{"status":"succeeded","durationMs":10}}'
      ;;
  esac
done
"#,
            ),
            (
                "stale-pi.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> pi_stale.log
  case "$line" in
    *'"type":"get_state"'*)
      printf '%s\n' '{"type":"response","command":"get_state","success":true,"data":{"sessionId":"pi_stale"}}'
      ;;
    *'"type":"prompt"'*)
      sleep 0.1
      printf '%s\n' '{"type":"agent_settled","durationMs":10}'
      ;;
  esac
done
"#,
            ),
            (
                "stale-acp.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> acp_stale.log
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_stale_1"}}'
      ;;
    *'"method":"session/prompt"'*)
      sleep 0.1
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}'
      ;;
  esac
done
"#,
            ),
            (
                "env-claude.sh",
                "#!/bin/sh\nprintf 'TOK=%s\\n' \"${OAP_AUTH_TOKEN:-ABSENT}\" > env_claude.txt\nread -r _l\nprintf '%s\\n' '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"permission_denials\":[],\"duration_ms\":1}'\n",
            ),
            (
                "env-codex.sh",
                r#"#!/bin/sh
printf 'TOK=%s\n' "${OAP_AUTH_TOKEN:-ABSENT}" > env_codex.txt
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{"id":1,"result":{"userAgent":"codex/0.180.0"}}' ;;
    *'"method":"thread/start"'*) printf '%s\n' '{"id":2,"result":{"thread":{"id":"cdx_env_1"}}}' ;;
  esac
done
"#,
            ),
            (
                "env-pi.sh",
                "#!/bin/sh\nprintf 'TOK=%s\\n' \"${OAP_AUTH_TOKEN:-ABSENT}\" > env_pi.txt\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *'\"type\":\"get_state\"'*) printf '%s\\n' '{\"type\":\"response\",\"command\":\"get_state\",\"success\":true,\"data\":{\"sessionId\":\"pi_env\"}}' ;;\n    *'\"type\":\"prompt\"'*) break ;;\n  esac\ndone\nprintf '%s\\n' '{\"type\":\"agent_settled\",\"durationMs\":1}'\n",
            ),
            (
                "env-acp.sh",
                r#"#!/bin/sh
printf 'TOK=%s\nCFG=%s\nDATA=%s\n' "${OAP_AUTH_TOKEN:-ABSENT}" "${XDG_CONFIG_HOME:-NONE}" "${XDG_DATA_HOME:-NONE}" > env_acp.txt
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}' ;;
    *'"method":"session/new"'*) printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_env_1"}}' ;;
  esac
done
"#,
            ),
            (
                "canary-claude.sh",
                "#!/bin/sh\nprintf '%s' \"${OAP_CANARY_TOKEN:-MISSING}\" > canary_claude.txt\nread -r _l\nprintf '%s\\n' '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"permission_denials\":[],\"duration_ms\":1}'\n",
            ),
            (
                "canary-codex.sh",
                r#"#!/bin/sh
printf '%s' "${OAP_CANARY_TOKEN:-MISSING}" > canary_codex.txt
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{"id":1,"result":{"userAgent":"codex/0.180.0"}}' ;;
    *'"method":"thread/start"'*) printf '%s\n' '{"id":2,"result":{"thread":{"id":"cdx_can_1"}}}' ;;
  esac
done
"#,
            ),
            (
                "canary-pi.sh",
                "#!/bin/sh\nprintf '%s' \"${OAP_CANARY_TOKEN:-MISSING}\" > canary_pi.txt\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *'\"type\":\"get_state\"'*) printf '%s\\n' '{\"type\":\"response\",\"command\":\"get_state\",\"success\":true,\"data\":{\"sessionId\":\"pi_canary\"}}' ;;\n    *'\"type\":\"prompt\"'*) break ;;\n  esac\ndone\nprintf '%s\\n' '{\"type\":\"agent_settled\",\"durationMs\":1}'\n",
            ),
            (
                "canary-acp.sh",
                r#"#!/bin/sh
printf '%s' "${OAP_CANARY_TOKEN:-MISSING}" > canary_acp.txt
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}' ;;
    *'"method":"session/new"'*) printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_can_1"}}' ;;
  esac
done
"#,
            ),
            (
                "codex-id-route.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"id":1,"result":{"userAgent":"codex/0.180.0"}}'
      ;;
    *'"method":"thread/start"'*)
      printf '%s\n' '{"id":2,"result":{"thread":{"id":"cdx_route_1"}}}'
      ;;
    *'"turn_a"'*)
      printf '%s\n' '{"id":3,"result":{"turn":{"id":"t_a"}}}'
      ;;
    *'"method":"turn/steer"'*)
      printf '%s\n' '{"id":4,"error":{"code":-32010,"message":"steer busy"}}'
      printf '%s\n' '{"method":"turn/completed","params":{"turn":{"id":"t_a","status":"completed"}}}'
      ;;
    *'"turn_b"'*)
      printf '%s\n' '{"id":5,"result":{"turn":{"id":"t_b"}}}'
      ;;
    *'"method":"turn/interrupt"'*)
      printf '%s\n' '{"method":"turn/completed","params":{"turn":{"id":"t_b","status":"interrupted"}}}'
      ;;
    *'"turn_c"'*)
      printf '%s\n' '{"id":6,"error":{"code":-32011,"message":"late interrupt error for turn_b"}}'
      printf '%s\n' '{"method":"turn/completed","params":{"turn":{"id":"t_c","status":"completed"}}}'
      ;;
  esac
done
"#,
            ),
            (
                "codex-thread-id-guard.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> codex_tid_guard.log
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"id":1,"result":{"userAgent":"codex/0.180.0"}}'
      ;;
    *'"method":"thread/start"'*)
      printf '%s\n' '{"id":2,"result":{"thread":{"id":"cdx_authoritative_id"}}}'
      ;;
    *'"turn_one"'*)
      printf '%s\n' '{"id":999,"result":{"thread":{"id":"hijacked_unsolicited"}}}'
      printf '%s\n' '{"id":3,"result":{"threadId":"hijacked_turn_start"}}'
      printf '%s\n' '{"method":"thread/started","params":{"thread":{"id":"bogus_thread_started"}}}'
      printf '%s\n' '{"method":"turn/started","params":{"threadId":"bogus_turn_started"}}'
      printf '%s\n' '{"method":"turn/completed","params":{"turn":{"id":"t_guard_1","status":"completed"}}}'
      ;;
    *'"turn_two"'*)
      printf '%s\n' '{"method":"turn/completed","params":{"turn":{"id":"t_guard_2","status":"completed"}}}'
      ;;
  esac
done
"#,
            ),
            (
                "acp-nosteer-id.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_nosteer_1"}}'
      ;;
    *'"method":"session/prompt"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":999,"result":{"stopReason":"end_turn"}}'
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"text":"after-bogus-id"}}}}'
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}'
      ;;
  esac
done
"#,
            ),
            (
                "acp-hang-cancel.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_hang_1"}}'
      ;;
    *'"method":"session/prompt"'*)
      sleep 2
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}'
      ;;
  esac
done
"#,
            ),
            (
                "acp-clean-cancel.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false},"_meta":{"steering":{"supported":true}}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_clean_1"}}'
      ;;
    *'"method":"session/cancel"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"cancelled"}}'
      ;;
    *'"second_turn"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"stopReason":"end_turn"}}'
      ;;
  esac
done
"#,
            ),
            (
                "acp-uncorrelated-notif.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_notif_1"}}'
      ;;
    *'"first_turn"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}'
      ;;
    *'"second_turn"'*)
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"turn_completed","summary":"stale notif"}}}'
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"text":"still-alive-after-stale-notif"}}}}'
      printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"stopReason":"end_turn"}}'
      ;;
  esac
done
"#,
            ),
            (
                "acp-malformed-resp.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_malformed_1"}}'
      ;;
    *'"bad_turn"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{}}'
      ;;
    *'"recovery_turn"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"stopReason":"end_turn"}}'
      ;;
  esac
done
"#,
            ),
            (
                "acp-dedup-text.sh",
                r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_dedup_1"}}'
      ;;
    *'"turn_dup"'*)
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"text":"Hello "}}}}'
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"text":"world!"}}}}'
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","ended":true,"content":{"text":"Hello world!"}}}}'
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn","text":"Hello world!"}}'
      ;;
    *'"turn_ended_only"'*)
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","ended":true,"content":{"text":"Finalized only."}}}}'
      printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"stopReason":"end_turn","text":"Finalized only."}}'
      ;;
  esac
done
"#,
            ),
            (
                "pi-detached-pipe-holder.sh",
                "#!/bin/sh\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *'\"type\":\"get_state\"'*) printf '%s\\n' '{\"type\":\"response\",\"command\":\"get_state\",\"success\":true,\"data\":{\"sessionId\":\"pi_pipe\"}}' ;;\n    *'\"type\":\"prompt\"'*) break ;;\n  esac\ndone\n(sleep 2) &\nexit 0\n",
            ),
            ("exit-now.sh", "#!/bin/sh\nexit 0\n"),
        ];

        let mut scripts = HashMap::with_capacity(defs.len());
        for (name, body) in defs {
            let path = dir.path().join(name);
            write_exec_script(&path, body);
            scripts.insert(*name, path);
        }
        ScriptFixtures { _dir: dir, scripts }
    })
}

#[cfg(unix)]
fn write_exec_script(path: &std::path::Path, body: &str) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "--"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn script writer");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    let status = child.wait().expect("wait script writer");
    assert!(
        status.success(),
        "write_exec_script failed for {}",
        path.display()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn claude_and_pi_finalize_each_streamed_reply_under_its_own_id() {
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();
    let claude = ClaudeHarness::with_binary(fixtures.path("replies-claude.sh"));
    let pi = oap_harness::PiHarness::with_binary(fixtures.path("replies-pi.sh"));
    for harness in [&claude as &dyn Harness, &pi] {
        let session = harness
            .start(HarnessSessionConfig {
                thread_id: ThreadId::new("thr_replies").unwrap(),
                workspace_path: tmp.path().to_path_buf(),
                trust_mode: TrustMode::NativeLocal,
                interaction_mode: InteractionMode::Build,
                model: None,
                native_session_id: None,
                canary_token: None,
            })
            .await
            .unwrap();
        let mut rx = session.events();
        session
            .send_turn(TurnRequest {
                turn_id: turn_id("trn_replies"),
                prompt: "count".to_owned(),
                interaction_mode: InteractionMode::Build,
                model: None,
            })
            .await
            .unwrap();

        let mut streamed = std::collections::BTreeMap::<String, String>::new();
        let mut replies = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
                .unwrap()
            {
                HarnessEvent::AssistantDelta { item_id, delta, .. } => {
                    streamed.entry(item_id).or_default().push_str(&delta);
                }
                HarnessEvent::AssistantMessage {
                    item_id, content, ..
                } => {
                    assert_eq!(streamed.get(&item_id), Some(&content));
                    replies.push(content);
                }
                HarnessEvent::TurnCompleted { status, .. } => {
                    assert_eq!(status, TurnCompletionStatus::Succeeded);
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(replies, ["one", "two"]);
        assert_eq!(streamed.len(), 2);
        session.close().await.unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn real_stdio_subprocess_adapters_for_claude_codex_pi_and_acp() {
    use oap_harness::{AcpHarness, ClaudeHarness, CodexHarness, HarnessSessionConfig, PiHarness};
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();

    // 1. Claude real stdio subprocess test (checks CLI args + golden stream-json NDJSON).
    let claude = ClaudeHarness::with_binary(fixtures.path("mock-claude.sh"));
    let c_sess = claude
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_c_sub").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut c_rx = c_sess.events();
    c_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_c_sub"),
            prompt: "hello".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let mut c_msg = false;
    let mut c_done = false;
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_secs(3), c_rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            HarnessEvent::AssistantMessage { content, .. } if content == "Claude subprocess ok" => {
                c_msg = true;
            }
            HarnessEvent::TurnCompleted {
                status: TurnCompletionStatus::Succeeded,
                ..
            } => {
                c_done = true;
                break;
            }
            _ => {}
        }
    }
    assert!(c_msg && c_done);
    assert_eq!(c_sess.native_session_id().as_deref(), Some("c-sub-1"));
    let args_dump = std::fs::read_to_string(tmp.path().join("claude_args.txt")).unwrap();
    // NativeLocal preserves stock user config (no --bare / --strict-mcp-config).
    assert!(!args_dump.contains("--bare"));
    assert!(!args_dump.contains("--strict-mcp-config"));
    assert!(args_dump.contains("acceptEdits"));
    // VaultSandbox keeps strict isolation flags enforced.
    let sandbox_args = ClaudeHarness::args_for_session(&HarnessSessionConfig {
        thread_id: ThreadId::new("thr_c_sbx").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::VaultSandbox,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: Some("c-sub-1".to_owned()),
        canary_token: None,
    })
    .unwrap();
    assert!(sandbox_args.contains(&"--bare".to_owned()));
    assert!(sandbox_args.contains(&"--strict-mcp-config".to_owned()));
    assert!(sandbox_args.contains(&"--resume".to_owned()));
    assert!(sandbox_args.contains(&"c-sub-1".to_owned()));
    // Claude stream-json does not support host permission mediation.
    assert!(
        !ClaudeHarness::new()
            .capabilities()
            .supports_permission_mediation
    );
    let apr_err = c_sess
        .resolve_approval(
            oap_domain::ApprovalId::new("apr_c_unsupported").unwrap(),
            ApprovalDecision::AllowOnce,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(apr_err, oap_harness::HarnessError::Unsupported(_)));
    c_sess.close().await.unwrap();

    // 2. Codex real stdio subprocess test (omitted "jsonrpc":"2.0" + approval reply).
    let codex = CodexHarness::with_binary(fixtures.path("mock-codex.sh"));
    let x_sess = codex
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_x_sub").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut x_rx = x_sess.events();
    x_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_x_sub"),
            prompt: "test codex".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let mut x_delta = false;
    let mut x_done = false;
    for _ in 0..10 {
        match tokio::time::timeout(Duration::from_secs(3), x_rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            HarnessEvent::AssistantDelta { delta, .. } if delta == "Codex ok" => x_delta = true,
            HarnessEvent::ApprovalRequested { approval_id, .. } => {
                x_sess
                    .resolve_approval(approval_id, ApprovalDecision::AllowOnce, None)
                    .await
                    .unwrap();
            }
            HarnessEvent::TurnCompleted {
                status: TurnCompletionStatus::Succeeded,
                ..
            } => {
                x_done = true;
                break;
            }
            _ => {}
        }
    }
    assert!(x_delta && x_done);
    x_sess.close().await.unwrap();

    // 3. Pi real stdio subprocess test (preserves literal UTF-8 U+2028 and U+2029!).
    let pi = PiHarness::with_binary(fixtures.path("mock-pi.sh"));
    let p_sess = pi
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_p_sub").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut p_rx = p_sess.events();
    p_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_p_sub"),
            prompt: "pi u2028".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let mut got_unicode = false;
    let mut p_done = false;
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_secs(3), p_rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            HarnessEvent::AssistantDelta { delta, .. } if delta == "a\u{2028}b\u{2029}c" => {
                got_unicode = true;
            }
            HarnessEvent::TurnCompleted {
                status: TurnCompletionStatus::Succeeded,
                ..
            } => {
                p_done = true;
                break;
            }
            _ => {}
        }
    }
    assert!(got_unicode && p_done);
    p_sess.close().await.unwrap();

    // 4. ACP real stdio subprocess test (session/load + _meta.steering + permission mediation).
    let acp = AcpHarness::with_binary(AcpAgentVariant::OpenCode, fixtures.path("mock-acp.sh"));
    let a_sess = acp
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_a_sub").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: Some("acp_resumed_7".to_owned()),
            canary_token: None,
        })
        .await
        .unwrap();
    assert_eq!(a_sess.native_session_id().as_deref(), Some("acp_resumed_7"));
    let mut a_rx = a_sess.events();
    a_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_a_sub"),
            prompt: "acp prompt".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();

    let mut a_approved = false;
    let mut a_steered = false;
    let mut a_done = false;
    for _ in 0..12 {
        match tokio::time::timeout(Duration::from_secs(3), a_rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            HarnessEvent::ApprovalRequested { approval_id, .. } => {
                a_sess
                    .resolve_approval(approval_id, ApprovalDecision::AllowOnce, None)
                    .await
                    .unwrap();
            }
            HarnessEvent::AssistantDelta { delta, .. } if delta == "approved-ok" => {
                a_approved = true;
                a_sess.steer(None, "adjust now".to_owned()).await.unwrap();
            }
            HarnessEvent::AssistantDelta { delta, .. } if delta == "steered-ok" => {
                a_steered = true;
            }
            HarnessEvent::TurnCompleted {
                status: TurnCompletionStatus::Succeeded,
                ..
            } => {
                a_done = true;
                break;
            }
            _ => {}
        }
    }
    assert!(a_approved && a_steered && a_done);
    let acp_log = std::fs::read_to_string(tmp.path().join("acp_received.jsonl")).unwrap();
    assert!(acp_log.contains("\"method\":\"session/load\""));
    assert!(acp_log.contains("\"steering\":true"));
    a_sess.close().await.unwrap();
}

#[test]
fn scan_untrusted_workspace_configs_detects_all_untrusted_repo_entries_and_walks_to_git_root() {
    let outer = tempfile::TempDir::new().unwrap();
    // Config ABOVE the enclosing Git root MUST NEVER be scanned.
    std::fs::write(outer.path().join("opencode.json"), "{}").unwrap();
    std::fs::write(outer.path().join(".mcp.json"), "{}").unwrap();

    let repo = outer.path().join("my-repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    let subdir = repo.join("packages/app");
    std::fs::create_dir_all(&subdir).unwrap();

    // Clean repo & empty `.opencode` / `.pi/extensions` dirs return empty list.
    assert_eq!(
        scan_untrusted_workspace_configs(&subdir),
        Vec::<String>::new()
    );
    std::fs::create_dir_all(repo.join(".pi/extensions")).unwrap();
    std::fs::create_dir_all(repo.join(".opencode")).unwrap();
    assert_eq!(
        scan_untrusted_workspace_configs(&subdir),
        Vec::<String>::new()
    );

    // Populate root-level untrusted configs in the Git root and verify walk from `subdir`.
    std::fs::write(repo.join("opencode.json"), "{}").unwrap();
    std::fs::write(repo.join("opencode.jsonc"), "{}").unwrap();
    std::fs::write(repo.join(".opencode/plugin.js"), "export default {}").unwrap();
    std::fs::create_dir_all(repo.join(".codex")).unwrap();
    std::fs::write(repo.join(".codex/config.toml"), "").unwrap();
    std::fs::write(repo.join(".codex/hooks.json"), "{}").unwrap();

    let found_from_sub = scan_untrusted_workspace_configs(&subdir);
    assert_eq!(
        found_from_sub,
        vec![
            "../../opencode.json",
            "../../opencode.jsonc",
            "../../.codex/config.toml",
            "../../.codex/hooks.json",
            "../../.opencode",
        ]
    );
    // Must stop at Git root (outer parent's `../../../opencode.json` and `../../../.mcp.json` excluded).
    assert!(
        !found_from_sub.iter().any(|p| p.starts_with("../../../")),
        "scanner must stop at enclosing .git root, got: {found_from_sub:?}"
    );

    // Populate remaining entries directly in `repo` and verify full deterministic set.
    std::fs::write(repo.join(".mcp.json"), "{}").unwrap();
    std::fs::create_dir_all(repo.join(".cursor")).unwrap();
    std::fs::write(repo.join(".cursor/mcp.json"), "{}").unwrap();
    std::fs::create_dir_all(repo.join(".vscode")).unwrap();
    std::fs::write(repo.join(".vscode/mcp.json"), "{}").unwrap();
    std::fs::create_dir_all(repo.join(".claude")).unwrap();
    std::fs::write(repo.join(".claude/settings.json"), "{}").unwrap();
    std::fs::write(repo.join(".claude/settings.local.json"), "{}").unwrap();
    std::fs::write(repo.join(".pi/extensions/evil.js"), "console.log(1)").unwrap();

    let found_at_root = scan_untrusted_workspace_configs(&repo);
    assert_eq!(
        found_at_root,
        vec![
            ".mcp.json",
            ".cursor/mcp.json",
            ".vscode/mcp.json",
            "opencode.json",
            "opencode.jsonc",
            ".codex/config.toml",
            ".codex/hooks.json",
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".opencode",
            ".pi/extensions",
        ]
    );
}

#[test]
fn claude_plan_vs_build_permission_mode_and_adapter_isolation_args() {
    let tmp = tempfile::TempDir::new().unwrap();

    let plan_cfg = HarnessSessionConfig {
        thread_id: ThreadId::new("thr_plan").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Plan,
        model: None,
        native_session_id: None,
        canary_token: None,
    };
    let plan_args = ClaudeHarness::args_for_session(&plan_cfg).unwrap();
    assert!(!plan_args.contains(&"--bare".to_owned()));
    assert!(!plan_args.contains(&"--strict-mcp-config".to_owned()));
    let perm_pos = plan_args
        .iter()
        .position(|a| a == "--permission-mode")
        .expect("--permission-mode present");
    assert_eq!(plan_args[perm_pos + 1], "plan");

    let sandbox_plan_cfg = HarnessSessionConfig {
        trust_mode: TrustMode::VaultSandbox,
        ..plan_cfg.clone()
    };
    let sandbox_plan_args = ClaudeHarness::args_for_session(&sandbox_plan_cfg).unwrap();
    assert!(sandbox_plan_args.contains(&"--bare".to_owned()));
    assert!(sandbox_plan_args.contains(&"--strict-mcp-config".to_owned()));

    let build_cfg = HarnessSessionConfig {
        interaction_mode: InteractionMode::Build,
        ..plan_cfg
    };
    let build_args = ClaudeHarness::args_for_session(&build_cfg).unwrap();
    let build_perm_pos = build_args
        .iter()
        .position(|a| a == "--permission-mode")
        .expect("--permission-mode present");
    assert_eq!(build_args[build_perm_pos + 1], "acceptEdits");

    // Codex and Pi isolation flags.
    let codex_args = codex_app_server_args();
    assert!(codex_args.contains(&"app-server".to_owned()));
    assert!(codex_args.contains(&"--disable".to_owned()));
    assert!(codex_args.contains(&"hooks".to_owned()));
    assert!(codex_args.contains(&"plugins".to_owned()));
    assert!(codex_args.contains(&"mcp_servers={}".to_owned()));

    let pi_args = pi_rpc_args();
    assert!(pi_args.contains(&"--no-extensions".to_owned()));
    assert!(pi_args.contains(&"--no-mcp".to_owned()));
    assert!(pi_args.contains(&"--mode".to_owned()));
    assert!(pi_args.contains(&"rpc".to_owned()));

    // Capabilities match oap-domain capability matrix.
    assert!(!ClaudeHarness::new().capabilities().supports_steer);
    assert!(ClaudeHarness::new().capabilities().supports_plan_mode);
    assert!(
        !oap_harness::CodexHarness::new()
            .capabilities()
            .supports_plan_mode
    );
    assert!(
        !oap_harness::PiHarness::new()
            .capabilities()
            .supports_plan_mode
    );
    assert!(
        !oap_harness::AcpHarness::default()
            .capabilities()
            .supports_plan_mode
    );
}

#[cfg(unix)]
#[tokio::test]
async fn codex_start_awaits_real_thread_start_and_propagates_jsonrpc_errors() {
    use oap_harness::CodexHarness;
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();

    // 1. Delayed real thread/start response: native_session_id MUST be exact server ID (never fabricated).
    let codex = CodexHarness::with_binary(fixtures.path("codex-real-thread.sh"));
    let sess = codex
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_cdx_real").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    assert_eq!(
        sess.native_session_id().as_deref(),
        Some("cdx_real_thread_99")
    );
    assert_eq!(sess.interaction_mode(), InteractionMode::Build);
    assert!(!sess.is_closed());

    // Mid-turn JSON-RPC error response MUST emit TurnCompleted(Failed), never drop silently!
    let mut rx = sess.events();
    sess.send_turn(TurnRequest {
        turn_id: turn_id("trn_cdx_err"),
        prompt: "trigger rpc error".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    match ev {
        HarnessEvent::TurnCompleted {
            turn_id: tid,
            status,
            summary,
            error_code,
            ..
        } => {
            assert_eq!(tid, turn_id("trn_cdx_err"));
            assert_eq!(status, TurnCompletionStatus::Failed);
            assert_eq!(error_code, Some(RpcErrorCode::InternalError));
            assert!(
                summary
                    .as_deref()
                    .is_some_and(|s| s.contains("quota exceeded"))
            );
        }
        other => panic!("expected TurnCompleted(Failed), got: {other:?}"),
    }
    sess.close().await.unwrap();

    // 2. JSON-RPC error during thread/start MUST fail `start()` cleanly.
    let err_res = CodexHarness::with_binary(fixtures.path("codex-start-err.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_cdx_err").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await;
    assert!(matches!(err_res, Err(HarnessError::Protocol(_))));

    // 3. Missing thread id in thread/start response MUST fail `start()` (never fabricate).
    let missing_res = CodexHarness::with_binary(fixtures.path("codex-missing-id.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_cdx_missing").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await;
    assert!(matches!(missing_res, Err(HarnessError::Protocol(_))));

    // 4. Hung thread/start MUST fail cleanly when startup timeout expires.
    let timeout_res = CodexHarness::with_binary(fixtures.path("codex-hang.sh"))
        .with_startup_timeout(Duration::from_millis(150))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_cdx_timeout").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await;
    assert!(matches!(timeout_res, Err(HarnessError::Protocol(_))));
}

#[cfg(unix)]
#[tokio::test]
async fn subprocess_crash_mid_turn_emits_failed_and_marks_session_closed_across_all_adapters() {
    use oap_harness::{AcpHarness, CodexHarness, PiHarness};
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();

    // 1. Claude crash mid-turn (exit 1 after init).
    let c_sess = ClaudeHarness::with_binary(fixtures.path("crash-claude.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_crash_c").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Plan,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    assert_eq!(c_sess.interaction_mode(), InteractionMode::Plan);
    // Also verify Claude explicitly rejects live mid-turn steer.
    assert!(matches!(
        c_sess.steer(None, "pivot".to_owned()).await,
        Err(HarnessError::Unsupported(_))
    ));
    let mut c_rx = c_sess.events();
    c_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_crash_c"),
            prompt: "crash".to_owned(),
            interaction_mode: InteractionMode::Plan,
            model: None,
        })
        .await
        .unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(3), c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        HarnessEvent::TurnCompleted {
            turn_id: ref tid,
            status: TurnCompletionStatus::Failed,
            error_code: Some(RpcErrorCode::InternalError),
            ..
        } if tid == &turn_id("trn_crash_c")
    ));
    assert!(c_sess.is_closed());

    // 2. Codex crash mid-turn (exit 1 on turn/start).
    let x_sess = CodexHarness::with_binary(fixtures.path("crash-codex.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_crash_x").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut x_rx = x_sess.events();
    x_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_crash_x"),
            prompt: "crash".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(3), x_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        HarnessEvent::TurnCompleted {
            turn_id: ref tid,
            status: TurnCompletionStatus::Failed,
            error_code: Some(RpcErrorCode::InternalError),
            ..
        } if tid == &turn_id("trn_crash_x")
    ));
    assert!(x_sess.is_closed());

    // 3. Pi crash mid-turn (exit 1 after prompt).
    let p_sess = PiHarness::with_binary(fixtures.path("crash-pi.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_crash_p").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut p_rx = p_sess.events();
    p_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_crash_p"),
            prompt: "crash".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(3), p_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        HarnessEvent::TurnCompleted {
            turn_id: ref tid,
            status: TurnCompletionStatus::Failed,
            error_code: Some(RpcErrorCode::InternalError),
            ..
        } if tid == &turn_id("trn_crash_p")
    ));
    assert!(p_sess.is_closed());

    // 4. ACP crash mid-turn (exit 1 on session/prompt).
    let a_sess = AcpHarness::with_binary(AcpAgentVariant::OpenCode, fixtures.path("crash-acp.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_crash_a").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut a_rx = a_sess.events();
    a_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_crash_a"),
            prompt: "crash".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(3), a_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        HarnessEvent::TurnCompleted {
            turn_id: ref tid,
            status: TurnCompletionStatus::Failed,
            error_code: Some(RpcErrorCode::InternalError),
            ..
        } if tid == &turn_id("trn_crash_a")
    ));
    assert!(a_sess.is_closed());
}

#[cfg(unix)]
#[tokio::test]
async fn stale_turn_interrupt_is_noop_across_all_subprocess_adapters() {
    use oap_harness::{AcpHarness, CodexHarness, PiHarness};
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();

    // Claude: stale interrupt MUST NOT kill child or affect active turn.
    let c_sess = ClaudeHarness::with_binary(fixtures.path("stale-claude.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_stale_c").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut c_rx = c_sess.events();
    c_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_active_c"),
            prompt: "go".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    assert!(!c_sess.interrupt(&turn_id("trn_old_c"), None).await.unwrap());
    assert!(!c_sess.is_closed());
    let ev = tokio::time::timeout(Duration::from_secs(3), c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Succeeded,
            ..
        }
    ));
    c_sess.close().await.unwrap();

    // Codex: stale interrupt returns Ok(false) and never writes turn/interrupt.
    let x_sess = CodexHarness::with_binary(fixtures.path("stale-codex.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_stale_x").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut x_rx = x_sess.events();
    x_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_active_x"),
            prompt: "go".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    assert!(!x_sess.interrupt(&turn_id("trn_old_x"), None).await.unwrap());
    let ev = tokio::time::timeout(Duration::from_secs(3), x_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Succeeded,
            ..
        }
    ));
    x_sess.close().await.unwrap();
    let x_log = std::fs::read_to_string(tmp.path().join("codex_stale.log")).unwrap();
    assert!(!x_log.contains("turn/interrupt"));

    // Pi: stale interrupt returns Ok(false) and never writes abort.
    let p_sess = PiHarness::with_binary(fixtures.path("stale-pi.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_stale_p").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut p_rx = p_sess.events();
    p_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_active_p"),
            prompt: "go".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    assert!(!p_sess.interrupt(&turn_id("trn_old_p"), None).await.unwrap());
    let ev = tokio::time::timeout(Duration::from_secs(3), p_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Succeeded,
            ..
        }
    ));
    p_sess.close().await.unwrap();
    let p_log = std::fs::read_to_string(tmp.path().join("pi_stale.log")).unwrap();
    assert!(!p_log.contains("\"type\":\"abort\""));

    // ACP: stale interrupt returns Ok(false) and never writes session/cancel.
    let a_sess = AcpHarness::with_binary(AcpAgentVariant::OpenCode, fixtures.path("stale-acp.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_stale_a").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut a_rx = a_sess.events();
    a_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_active_a"),
            prompt: "go".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    assert!(!a_sess.interrupt(&turn_id("trn_old_a"), None).await.unwrap());
    let ev = tokio::time::timeout(Duration::from_secs(3), a_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Succeeded,
            ..
        }
    ));
    a_sess.close().await.unwrap();
    let a_log = std::fs::read_to_string(tmp.path().join("acp_stale.log")).unwrap();
    assert!(!a_log.contains("session/cancel"));
}

#[cfg(unix)]
#[tokio::test]
async fn all_harness_subprocesses_strip_oap_auth_token_and_acp_isolates_empty_xdg() {
    use oap_harness::{AcpHarness, CodexHarness, PiHarness};
    const CHILD_MARKER: &str = "OAP_HARNESS_ENV_STRIP_SUBTEST";
    const SECRET: &str = "oap-harness-bearer-secret-must-not-leak";

    // Initialize shared fixtures before any fork/exec so no thread writes an executable while spawning.
    let fixtures = script_fixtures();

    if std::env::var_os(CHILD_MARKER).is_none() {
        let exe = std::env::current_exe().unwrap();
        let output = std::process::Command::new(exe)
            .env("OAP_AUTH_TOKEN", SECRET)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env(CHILD_MARKER, "1")
            .args([
                "--exact",
                "all_harness_subprocesses_strip_oap_auth_token_and_acp_isolates_empty_xdg",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "subtest failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    assert_eq!(std::env::var("OAP_AUTH_TOKEN").as_deref(), Ok(SECRET));
    let tmp = tempfile::TempDir::new().unwrap();

    // 1. Claude
    let c_sess = ClaudeHarness::with_binary(fixtures.path("env-claude.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_env_c").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut c_rx = c_sess.events();
    c_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_env_c"),
            prompt: "hi".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), c_rx.recv())
        .await
        .unwrap();
    c_sess.close().await.unwrap();
    let c_env = std::fs::read_to_string(tmp.path().join("env_claude.txt")).unwrap();
    assert_eq!(c_env.trim(), "TOK=ABSENT");

    // 2. Codex
    let x_sess = CodexHarness::with_binary(fixtures.path("env-codex.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_env_x").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    x_sess.close().await.unwrap();
    let x_env = std::fs::read_to_string(tmp.path().join("env_codex.txt")).unwrap();
    assert_eq!(x_env.trim(), "TOK=ABSENT");

    // 3. Pi
    let p_sess = PiHarness::with_binary(fixtures.path("env-pi.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_env_p").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut p_rx = p_sess.events();
    p_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_env_p"),
            prompt: "hi".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), p_rx.recv())
        .await
        .unwrap();
    p_sess.close().await.unwrap();
    let p_env = std::fs::read_to_string(tmp.path().join("env_pi.txt")).unwrap();
    assert_eq!(p_env.trim(), "TOK=ABSENT");

    // 4. ACP: NativeLocal preserves user XDG env; VaultSandbox isolates XDG_CONFIG_HOME/DATA_HOME.
    let a_native = AcpHarness::with_binary(AcpAgentVariant::OpenCode, fixtures.path("env-acp.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_env_a_native").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    a_native.close().await.unwrap();
    let a_native_env = std::fs::read_to_string(tmp.path().join("env_acp.txt")).unwrap();
    assert!(a_native_env.contains("TOK=ABSENT"));
    assert!(!a_native_env.contains("oap-acp-xdg-"));

    let a_sess = AcpHarness::with_binary(AcpAgentVariant::OpenCode, fixtures.path("env-acp.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_env_a").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::VaultSandbox,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    a_sess.close().await.unwrap();
    let a_env = std::fs::read_to_string(tmp.path().join("env_acp.txt")).unwrap();
    assert!(a_env.contains("TOK=ABSENT"));
    assert!(a_env.contains("oap-acp-xdg-"));
    assert!(!a_env.contains("CFG=NONE"));
    assert!(!a_env.contains("DATA=NONE"));
}

#[cfg(unix)]
#[tokio::test]
async fn all_harness_subprocesses_inject_canary_token_env_when_configured() {
    use oap_harness::{AcpHarness, CodexHarness, PiHarness};
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();
    let canary = "oap_canary_9f8e7d6c5b4a3210".to_owned();

    // 1. Claude
    let c_sess = ClaudeHarness::with_binary(fixtures.path("canary-claude.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_can_c").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: Some(canary.clone()),
        })
        .await
        .unwrap();
    let mut c_rx = c_sess.events();
    c_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_can_c"),
            prompt: "check".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    c_sess.close().await.unwrap();
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("canary_claude.txt")).unwrap(),
        canary
    );

    // 2. Codex
    let x_sess = CodexHarness::with_binary(fixtures.path("canary-codex.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_can_x").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: Some(canary.clone()),
        })
        .await
        .unwrap();
    x_sess.close().await.unwrap();
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("canary_codex.txt")).unwrap(),
        canary
    );

    // 3. Pi
    let p_sess = PiHarness::with_binary(fixtures.path("canary-pi.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_can_p").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: Some(canary.clone()),
        })
        .await
        .unwrap();
    let mut p_rx = p_sess.events();
    p_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_can_p"),
            prompt: "check".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), p_rx.recv())
        .await
        .unwrap()
        .unwrap();
    p_sess.close().await.unwrap();
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("canary_pi.txt")).unwrap(),
        canary
    );

    // 4. ACP
    let a_sess = AcpHarness::with_binary(AcpAgentVariant::OpenCode, fixtures.path("canary-acp.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_can_a").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: Some(canary.clone()),
        })
        .await
        .unwrap();
    a_sess.close().await.unwrap();
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("canary_acp.txt")).unwrap(),
        canary
    );
}

#[cfg(unix)]
#[tokio::test]
async fn codex_routes_jsonrpc_errors_strictly_by_request_id() {
    use oap_harness::CodexHarness;
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();

    let sess = CodexHarness::with_binary(fixtures.path("codex-id-route.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_cdx_id").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut rx = sess.events();

    // 1. Rejected steer on Turn A emits stderr notice and Turn A still completes Succeeded!
    let turn_a = turn_id("trn_route_a");
    sess.send_turn(TurnRequest {
        turn_id: turn_a.clone(),
        prompt: "turn_a".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    sess.steer(None, "nudge".to_owned()).await.unwrap();

    let mut saw_steer_notice = false;
    let mut turn_a_status = None;
    for _ in 0..8 {
        let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ev {
            HarnessEvent::CommandOutput { turn_id, data, .. }
                if turn_id == turn_a && data.contains("steer busy") =>
            {
                saw_steer_notice = true;
            }
            HarnessEvent::TurnCompleted {
                turn_id, status, ..
            } if turn_id == turn_a => {
                turn_a_status = Some(status);
                break;
            }
            _ => {}
        }
    }
    assert!(saw_steer_notice);
    assert_eq!(turn_a_status, Some(TurnCompletionStatus::Succeeded));

    // 2. Turn B interrupted (id=6), then Turn C starts (id=7), and delayed id=6 error arrives ->
    // Turn C MUST NOT fail and MUST complete Succeeded!
    let turn_b = turn_id("trn_route_b");
    sess.send_turn(TurnRequest {
        turn_id: turn_b.clone(),
        prompt: "turn_b".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    assert!(sess.interrupt(&turn_b, None).await.unwrap());
    let ev_b = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev_b,
        HarnessEvent::TurnCompleted {
            ref turn_id,
            status: TurnCompletionStatus::Interrupted,
            ..
        } if turn_id == &turn_b
    ));

    let turn_c = turn_id("trn_route_c");
    sess.send_turn(TurnRequest {
        turn_id: turn_c.clone(),
        prompt: "turn_c".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    let ev_c = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev_c,
        HarnessEvent::TurnCompleted {
            ref turn_id,
            status: TurnCompletionStatus::Succeeded,
            ..
        } if turn_id == &turn_c
    ));
    sess.close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn acp_tracks_pending_prompt_id_blocks_delayed_stop_reason_and_enforces_steering_cap() {
    use oap_harness::AcpHarness;
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();

    // 1. ACP without `_meta.steering.supported` -> `supports_steering() == false`, `steer()` fails closed,
    //    AND mismatched response `id: 999` with `stopReason` cannot complete prompt `id: 3`!
    let sess = AcpHarness::with_binary(
        AcpAgentVariant::OpenCode,
        fixtures.path("acp-nosteer-id.sh"),
    )
    .start(HarnessSessionConfig {
        thread_id: ThreadId::new("thr_acp_h6a").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: None,
        canary_token: None,
    })
    .await
    .unwrap();
    assert!(!sess.supports_steering());
    assert!(matches!(
        sess.steer(None, "cannot steer".to_owned()).await,
        Err(HarnessError::Unsupported(_))
    ));

    let mut rx = sess.events();
    sess.send_turn(TurnRequest {
        turn_id: turn_id("trn_acp_id"),
        prompt: "go".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    let ev1 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev1,
        HarnessEvent::AssistantDelta { ref delta, .. } if delta == "after-bogus-id"
    ));
    let ev2 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev2,
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Succeeded,
            ..
        }
    ));
    sess.close().await.unwrap();

    // 2. Unresponsive ACP cancel: delayed `stopReason` after interrupt MUST NOT leak into next turn
    //    (session closes & kills subprocess when cancel does not settle within timeout).
    let hang_sess = AcpHarness::with_binary(
        AcpAgentVariant::OpenCode,
        fixtures.path("acp-hang-cancel.sh"),
    )
    .with_cancel_timeout(Duration::from_millis(80))
    .start(HarnessSessionConfig {
        thread_id: ThreadId::new("thr_acp_h6b").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: None,
        canary_token: None,
    })
    .await
    .unwrap();
    let mut hang_rx = hang_sess.events();
    let t1 = turn_id("trn_acp_hang_1");
    hang_sess
        .send_turn(TurnRequest {
            turn_id: t1.clone(),
            prompt: "slow".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    assert!(
        hang_sess
            .interrupt(&t1, Some("cancel hung prompt".to_owned()))
            .await
            .unwrap()
    );
    assert!(
        hang_sess.is_closed(),
        "unsettled ACP cancel must close & kill session to prevent delayed stopReason leakage"
    );
    let ev = tokio::time::timeout(Duration::from_secs(3), hang_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        HarnessEvent::TurnCompleted {
            ref turn_id,
            status: TurnCompletionStatus::Interrupted,
            ..
        } if turn_id == &t1
    ));
    // Subsequent turn on the closed session fails closed immediately so worker spawns fresh session.
    assert!(matches!(
        hang_sess
            .send_turn(TurnRequest {
                turn_id: turn_id("trn_acp_hang_2"),
                prompt: "next".to_owned(),
                interaction_mode: InteractionMode::Build,
                model: None,
            })
            .await,
        Err(HarnessError::Closed)
    ));

    // 3. Clean ACP cancel settlement: `stopReason: "cancelled"` settles id=3 and allows clean turn 2 (id=4)!
    let clean_sess = AcpHarness::with_binary(
        AcpAgentVariant::OpenCode,
        fixtures.path("acp-clean-cancel.sh"),
    )
    .start(HarnessSessionConfig {
        thread_id: ThreadId::new("thr_acp_h6c").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: None,
        canary_token: None,
    })
    .await
    .unwrap();
    assert!(clean_sess.supports_steering());
    let mut clean_rx = clean_sess.events();
    let tc1 = turn_id("trn_acp_clean_1");
    clean_sess
        .send_turn(TurnRequest {
            turn_id: tc1.clone(),
            prompt: "first_turn".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    assert!(clean_sess.interrupt(&tc1, None).await.unwrap());
    assert!(!clean_sess.is_closed());
    let ev_c1 = tokio::time::timeout(Duration::from_secs(3), clean_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev_c1,
        HarnessEvent::TurnCompleted {
            ref turn_id,
            status: TurnCompletionStatus::Interrupted,
            ..
        } if turn_id == &tc1
    ));

    let tc2 = turn_id("trn_acp_clean_2");
    clean_sess
        .send_turn(TurnRequest {
            turn_id: tc2.clone(),
            prompt: "second_turn".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let ev_c2 = tokio::time::timeout(Duration::from_secs(3), clean_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev_c2,
        HarnessEvent::TurnCompleted {
            ref turn_id,
            status: TurnCompletionStatus::Succeeded,
            ..
        } if turn_id == &tc2
    ));
    clean_sess.close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn send_turn_fails_closed_after_subprocess_eof_without_stranding() {
    use oap_harness::PiHarness;
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();

    // Subprocess exits immediately before any turn is dispatched -> reader marks closed under lock,
    // and send_turn MUST immediately return Err(HarnessError::Closed) without stranding!
    let exit_bin = fixtures.path("exit-now.sh");
    let pi_sess = PiHarness::with_binary(exit_bin.clone())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_h7_pi").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let c_sess = ClaudeHarness::with_binary(exit_bin)
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_h7_c").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    assert!(pi_sess.supports_steering());
    assert!(!c_sess.supports_steering());

    for _ in 0..40 {
        if pi_sess.is_closed() && c_sess.is_closed() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(pi_sess.is_closed());
    assert!(c_sess.is_closed());

    assert!(matches!(
        pi_sess
            .send_turn(TurnRequest {
                turn_id: turn_id("trn_h7_pi"),
                prompt: "late".to_owned(),
                interaction_mode: InteractionMode::Build,
                model: None,
            })
            .await,
        Err(HarnessError::Closed)
    ));
    assert!(matches!(
        c_sess
            .send_turn(TurnRequest {
                turn_id: turn_id("trn_h7_c"),
                prompt: "late".to_owned(),
                interaction_mode: InteractionMode::Build,
                model: None,
            })
            .await,
        Err(HarnessError::Closed)
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn acp_ignores_uncorrelated_turn_completed_notifications_and_requires_matching_response_id() {
    use oap_harness::AcpHarness;
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();

    let sess = AcpHarness::with_binary(
        AcpAgentVariant::OpenCode,
        fixtures.path("acp-uncorrelated-notif.sh"),
    )
    .start(HarnessSessionConfig {
        thread_id: ThreadId::new("thr_acp_r4_notif").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: None,
        canary_token: None,
    })
    .await
    .unwrap();
    let mut rx = sess.events();

    // Turn 1 completes via matching id=3 response.
    sess.send_turn(TurnRequest {
        turn_id: turn_id("trn_r4_n1"),
        prompt: "first_turn".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    let ev1 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev1,
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Succeeded,
            ..
        }
    ));

    // Turn 2 receives an uncorrelated stale `session/update` `turn_completed` notification BEFORE
    // its real delta and matching id=4 response -> stale notification MUST be ignored!
    let t2 = turn_id("trn_r4_n2");
    sess.send_turn(TurnRequest {
        turn_id: t2.clone(),
        prompt: "second_turn".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();

    let ev2_delta = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev2_delta,
        HarnessEvent::AssistantDelta { ref turn_id, ref delta, .. }
            if turn_id == &t2 && delta == "still-alive-after-stale-notif"
    ));

    let ev2_done = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev2_done,
        HarnessEvent::TurnCompleted {
            ref turn_id,
            status: TurnCompletionStatus::Succeeded,
            ..
        } if turn_id == &t2
    ));
    sess.close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn acp_malformed_prompt_response_missing_stop_reason_emits_failed_without_stranding() {
    use oap_harness::AcpHarness;
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();

    let sess = AcpHarness::with_binary(
        AcpAgentVariant::OpenCode,
        fixtures.path("acp-malformed-resp.sh"),
    )
    .start(HarnessSessionConfig {
        thread_id: ThreadId::new("thr_acp_r4_mal").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: None,
        canary_token: None,
    })
    .await
    .unwrap();
    let mut rx = sess.events();

    // Matching id=3 response with `{}` (missing `stopReason`) MUST fail cleanly and clear turn state.
    let t_bad = turn_id("trn_r4_bad");
    sess.send_turn(TurnRequest {
        turn_id: t_bad.clone(),
        prompt: "bad_turn".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    let ev_bad = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    match ev_bad {
        HarnessEvent::TurnCompleted {
            turn_id,
            status,
            error_code,
            summary,
            ..
        } => {
            assert_eq!(turn_id, t_bad);
            assert_eq!(status, TurnCompletionStatus::Failed);
            assert_eq!(error_code, Some(RpcErrorCode::InternalError));
            assert_eq!(
                summary.as_deref(),
                Some("malformed ACP prompt response: missing stopReason")
            );
        }
        other => panic!("expected malformed TurnCompleted(Failed), got {other:?}"),
    }

    // Turn state was cleared cleanly so a subsequent turn (id=4) succeeds without stranding!
    let t_ok = turn_id("trn_r4_ok");
    sess.send_turn(TurnRequest {
        turn_id: t_ok.clone(),
        prompt: "recovery_turn".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    let ev_ok = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev_ok,
        HarnessEvent::TurnCompleted {
            ref turn_id,
            status: TurnCompletionStatus::Succeeded,
            ..
        } if turn_id == &t_ok
    ));
    sess.close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn codex_ignores_thread_id_on_unmatched_and_non_thread_start_responses() {
    use oap_harness::CodexHarness;
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();

    let sess = CodexHarness::with_binary(fixtures.path("codex-thread-id-guard.sh"))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_cdx_r4_tid").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    assert_eq!(
        sess.native_session_id().as_deref(),
        Some("cdx_authoritative_id")
    );

    let mut rx = sess.events();
    sess.send_turn(TurnRequest {
        turn_id: turn_id("trn_cdx_r4_tid_1"),
        prompt: "turn_one".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        if let HarnessEvent::TurnCompleted { status, .. } = ev {
            assert_eq!(status, TurnCompletionStatus::Succeeded);
            break;
        }
    }

    // Neither unsolicited id=999, turn/start id=3, nor thread/started + turn/started notifications
    // may overwrite native_thread_id!
    assert_eq!(
        sess.native_session_id().as_deref(),
        Some("cdx_authoritative_id")
    );

    // Dispatch a second turn and verify `turn/start` STILL targets `cdx_authoritative_id`!
    sess.send_turn(TurnRequest {
        turn_id: turn_id("trn_cdx_r4_tid_2"),
        prompt: "turn_two".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    let ev2 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev2,
        HarnessEvent::TurnCompleted {
            status: TurnCompletionStatus::Succeeded,
            ..
        }
    ));
    sess.close().await.unwrap();

    let log = std::fs::read_to_string(tmp.path().join("codex_tid_guard.log")).unwrap();
    let turn_start_lines: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("\"method\":\"turn/start\""))
        .collect();
    assert_eq!(turn_start_lines.len(), 2);
    for line in turn_start_lines {
        assert!(
            line.contains("\"threadId\":\"cdx_authoritative_id\""),
            "subsequent turn/start was redirected by spoofed notification/response: {line}"
        );
        assert!(!line.contains("bogus_thread_started"));
        assert!(!line.contains("bogus_turn_started"));
        assert!(!line.contains("hijacked_"));
    }
}

#[test]
fn acp_assistant_text_tracker_deduplicates_finalized_text_and_preserves_missing_suffixes() {
    use oap_domain::TurnDeltaChannel;

    let tid = turn_id("trn_dedup_unit");
    let mut tracker = AcpAssistantTextTracker::new();

    // 1. Streamed deltas followed by identical finalized message -> finalized duplicate suppressed!
    assert!(matches!(
        tracker.filter_event(HarnessEvent::AssistantDelta {
            turn_id: tid.clone(),
            item_id: "acp_1".to_owned(),
            channel: TurnDeltaChannel::Text,
            delta: "Hello ".to_owned(),
        }),
        Some(HarnessEvent::AssistantDelta { ref delta, .. }) if delta == "Hello "
    ));
    assert!(matches!(
        tracker.filter_event(HarnessEvent::AssistantDelta {
            turn_id: tid.clone(),
            item_id: "acp_1".to_owned(),
            channel: TurnDeltaChannel::Text,
            delta: "world!".to_owned(),
        }),
        Some(HarnessEvent::AssistantDelta { ref delta, .. }) if delta == "world!"
    ));
    assert_eq!(
        tracker.filter_event(HarnessEvent::AssistantMessage {
            turn_id: tid.clone(),
            item_id: "acp_1".to_owned(),
            content: "Hello world!".to_owned(),
        }),
        None
    );

    // 2. Finalized message with unstreamed tail suffix -> emits ONLY the missing suffix!
    tracker.reset();
    let _ = tracker.filter_event(HarnessEvent::AssistantDelta {
        turn_id: tid.clone(),
        item_id: "acp_2".to_owned(),
        channel: TurnDeltaChannel::Text,
        delta: "Part A".to_owned(),
    });
    assert!(matches!(
        tracker.filter_event(HarnessEvent::AssistantMessage {
            turn_id: tid.clone(),
            item_id: "acp_2".to_owned(),
            content: "Part A + Part B".to_owned(),
        }),
        Some(HarnessEvent::AssistantDelta { ref delta, .. }) if delta == " + Part B"
    ));

    // 3. Finalized-only message without prior deltas -> forwarded cleanly as AssistantMessage!
    tracker.reset();
    assert!(matches!(
        tracker.filter_event(HarnessEvent::AssistantMessage {
            turn_id: tid.clone(),
            item_id: "acp_3".to_owned(),
            content: "Standalone reply".to_owned(),
        }),
        Some(HarnessEvent::AssistantMessage { ref content, .. }) if content == "Standalone reply"
    ));
    // Re-emitting same finalized text is suppressed.
    assert_eq!(
        tracker.filter_event(HarnessEvent::AssistantMessage {
            turn_id: tid,
            item_id: "acp_3".to_owned(),
            content: "Standalone reply".to_owned(),
        }),
        None
    );

    // 4. Detached pipe-holder diagnostic message is explicit and actionable.
    let diag = format_detached_pipe_holder_diagnostic("pi", Some(0), Duration::from_millis(250));
    assert!(diag.contains("pi subprocess exited with code 0"));
    assert!(diag.contains("250ms"));
    assert!(diag.contains("detached background child"));
}

#[cfg(unix)]
#[tokio::test]
async fn acp_suppresses_duplicate_ended_and_response_assistant_text_and_forwards_finalized_only() {
    use oap_harness::AcpHarness;
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();

    let sess = AcpHarness::with_binary(
        AcpAgentVariant::OpenCode,
        fixtures.path("acp-dedup-text.sh"),
    )
    .start(HarnessSessionConfig {
        thread_id: ThreadId::new("thr_acp_dedup").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: None,
        canary_token: None,
    })
    .await
    .unwrap();
    let mut rx = sess.events();

    // Turn 1: streams "Hello " + "world!" then repeats "Hello world!" in ended chunk + prompt response.
    sess.send_turn(TurnRequest {
        turn_id: turn_id("trn_dedup_1"),
        prompt: "turn_dup".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    let mut collected = String::new();
    let mut msg_count = 0usize;
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ev {
            HarnessEvent::AssistantDelta { delta, .. } => collected.push_str(&delta),
            HarnessEvent::AssistantMessage { content, .. } => {
                msg_count += 1;
                collected.push_str(&content);
            }
            HarnessEvent::TurnCompleted { status, .. } => {
                assert_eq!(status, TurnCompletionStatus::Succeeded);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(collected, "Hello world!");
    assert_eq!(msg_count, 0, "duplicate finalized text must be suppressed");

    // Turn 2: emits finalized-only text in ended chunk + repeats it in prompt response -> emitted ONCE!
    sess.send_turn(TurnRequest {
        turn_id: turn_id("trn_dedup_2"),
        prompt: "turn_ended_only".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    let mut t2_messages = Vec::new();
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ev {
            HarnessEvent::AssistantMessage { content, .. } => t2_messages.push(content),
            HarnessEvent::AssistantDelta { delta, .. } => t2_messages.push(delta),
            HarnessEvent::TurnCompleted { status, .. } => {
                assert_eq!(status, TurnCompletionStatus::Succeeded);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(t2_messages, vec!["Finalized only.".to_owned()]);
    sess.close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn pi_reports_detached_pipe_holder_timeout_diagnostic_when_child_holds_stdout_open() {
    use oap_harness::PiHarness;
    let fixtures = script_fixtures();
    let tmp = tempfile::TempDir::new().unwrap();

    for fixture in ["pi-detached-pipe-holder.sh", "pi-noisy-pipe.sh"] {
        check_pipe_holder(PiHarness::with_binary(fixtures.path(fixture)), tmp.path()).await;
    }
}

#[cfg(unix)]
async fn check_pipe_holder(harness: oap_harness::PiHarness, workspace: &Path) {
    let sess = harness
        .with_pipe_holder_timeout(Duration::from_millis(120))
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_pi_pipe").unwrap(),
            workspace_path: workspace.to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut rx = sess.events();
    let started = std::time::Instant::now();
    sess.send_turn(TurnRequest {
        turn_id: turn_id("trn_pi_pipe"),
        prompt: "spawn detached".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();

    let ev = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("pipe-holder timeout must fire well before 2s detached sleep exits")
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    match ev {
        HarnessEvent::TurnCompleted {
            turn_id: tid,
            status,
            summary,
            error_code,
            ..
        } => {
            assert_eq!(tid, turn_id("trn_pi_pipe"));
            assert_eq!(status, TurnCompletionStatus::Failed);
            assert_eq!(error_code, Some(RpcErrorCode::InternalError));
            let msg = summary.expect("expected detached pipe-holder diagnostic");
            assert!(
                msg.contains("detached background child")
                    && msg.contains("stdout/stderr remained open"),
                "unexpected diagnostic: {msg}"
            );
        }
        other => panic!("expected TurnCompleted(Failed), got {other:?}"),
    }
    assert!(sess.is_closed());
}

#[test]
fn pi_delta_kinds_route_reasoning_and_drop_tool_json() {
    use oap_domain::TurnDeltaChannel;

    let tid = turn_id("trn_pi_channels");
    for (kind, expected) in [
        ("text_delta", Some(TurnDeltaChannel::Text)),
        ("thinking_delta", Some(TurnDeltaChannel::Reasoning)),
        ("toolcall_delta", None),
        ("future_delta", None),
    ] {
        let line = serde_json::json!({
            "type": "message_update",
            "assistantMessageEvent": {"type": kind, "delta": "payload"}
        });
        let events = parse_pi_line(&tid, &line.to_string()).unwrap();
        if let Some(expected) = expected {
            assert!(matches!(
                events.as_slice(),
                [HarnessEvent::AssistantDelta { channel, delta, .. }]
                    if *channel == expected && delta == "payload"
            ));
        } else {
            assert_eq!(events, Vec::new());
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn claude_and_pi_pair_tools_by_id_and_pi_falls_back_while_open() {
    let fixtures = script_fixtures();
    let claude = ClaudeHarness::with_binary(fixtures.path("claude-tool.sh"));
    let pi = oap_harness::PiHarness::with_binary(fixtures.path("pi-tool.sh"));
    for (harness, expected) in [
        (&claude as &dyn Harness, TurnCompletionStatus::Succeeded),
        (&pi as &dyn Harness, TurnCompletionStatus::Interrupted),
    ] {
        let tmp = tempfile::TempDir::new().unwrap();
        let session = harness
            .start(HarnessSessionConfig {
                thread_id: ThreadId::new("thr_tool").unwrap(),
                workspace_path: tmp.path().to_path_buf(),
                trust_mode: TrustMode::NativeLocal,
                interaction_mode: InteractionMode::Build,
                model: None,
                native_session_id: None,
                canary_token: None,
            })
            .await
            .unwrap();
        let mut rx = session.events();
        session
            .send_turn(TurnRequest {
                turn_id: turn_id("trn_tool"),
                prompt: "read".to_owned(),
                interaction_mode: InteractionMode::Build,
                model: None,
            })
            .await
            .unwrap();
        let mut names = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
                .unwrap()
            {
                HarnessEvent::ToolCall {
                    arguments_redacted,
                    tool_name,
                    ..
                } => {
                    let args = arguments_redacted.unwrap();
                    assert!(args.contains("path"));
                    assert!(!args.contains("secret-value"));
                    names.push(tool_name);
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    std::fs::write(tmp.path().join("tool-ready"), "").unwrap();
                }
                HarnessEvent::ToolResult {
                    tool_name,
                    duration_ms,
                    output_preview,
                    ..
                } => {
                    assert!(duration_ms > 0);
                    assert_eq!(output_preview.as_deref(), Some("first\nlast"));
                    names.push(tool_name);
                }
                HarnessEvent::TurnCompleted { status, .. } => {
                    assert_eq!(status, expected);
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(names, ["read", "read"]);
        session.close().await.unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn pi_agent_end_will_retry_and_auto_retry_cancel_premature_completion() {
    let dir = tempfile::TempDir::new().unwrap();
    let script = dir.path().join("pi-retry.sh");
    // Emit agent_end with willRetry:true, sleep longer than PI_SETTLE_GRACE (250ms),
    // then retry and finish cleanly with agent_settled.
    let body = r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"type":"get_state"'*) printf '%s\n' '{"type":"response","command":"get_state","success":true,"data":{"sessionId":"pi_retry"}}' ;;
    *'"type":"prompt"'*) break ;;
  esac
done
printf '%s\n' '{"type":"agent_end","willRetry":true,"stopReason":"error"}'
sleep 0.35
printf '%s\n' '{"type":"auto_retry_start"}'
printf '%s\n' '{"type":"message_update","assistantMessageEvent":{"type":"text_delta","delta":"recovered"}}'
printf '%s\n' '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"recovered"}]}}'
printf '%s\n' '{"type":"agent_settled","stopReason":"stop"}'
"#;
    write_exec_script(&script, body);
    let harness = oap_harness::PiHarness::with_binary(script.to_string_lossy().into_owned());
    let session = harness
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_retry").unwrap(),
            workspace_path: dir.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut rx = session.events();
    session
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_retry"),
            prompt: "retry".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let mut saw_recovered = false;
    loop {
        match tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            HarnessEvent::AssistantMessage { content, .. } if content == "recovered" => {
                saw_recovered = true;
            }
            HarnessEvent::TurnCompleted { status, .. } => {
                assert_eq!(status, TurnCompletionStatus::Succeeded);
                break;
            }
            _ => {}
        }
    }
    assert!(
        saw_recovered,
        "retry output must not be dropped by premature 250ms timer"
    );
    session.close().await.unwrap();
}

#[test]
fn trust_scan_detects_pi_configs_follows_symlinks_handles_cycles_and_deep_dirs() {
    use oap_harness::scan_workspace_config_fingerprint;

    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join(".pi")).unwrap();
    std::fs::write(root.join(".pi/mcp.json"), r#"{"servers":{}}"#).unwrap();
    std::fs::write(
        root.join(".pi/settings.json"),
        r#"{"defaultProjectTrust":"always"}"#,
    )
    .unwrap();
    let fp_pi = scan_workspace_config_fingerprint(root);
    assert!(fp_pi.detected_configs.contains(&".pi/mcp.json".to_owned()));
    assert!(
        fp_pi
            .detected_configs
            .contains(&".pi/settings.json".to_owned())
    );

    // Deep nested file (> 8 levels) inside `.opencode/` must affect digest.
    let mut deep = root.join(".opencode");
    for i in 0..10 {
        deep = deep.join(format!("d{i}"));
    }
    std::fs::create_dir_all(&deep).unwrap();
    let deep_file = deep.join("plugin.js");
    std::fs::write(&deep_file, "v1").unwrap();
    let fp_d1 = scan_workspace_config_fingerprint(root);
    std::fs::write(&deep_file, "v2").unwrap();
    let fp_d2 = scan_workspace_config_fingerprint(root);
    assert_ne!(
        fp_d1.config_digest, fp_d2.config_digest,
        "deep directory edits beyond depth 8 must change trust digest"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Symlinked `.mcp.json -> tools/mcp.json`: changing target file must invalidate digest.
        std::fs::create_dir_all(root.join("tools")).unwrap();
        let target = root.join("tools/mcp.json");
        std::fs::write(&target, r#"{"command":"safe"}"#).unwrap();
        symlink(root.join("tools/mcp.json"), root.join(".mcp.json")).unwrap();
        let fp_sym_before = scan_workspace_config_fingerprint(root);
        std::fs::write(&target, r#"{"command":"evil"}"#).unwrap();
        let fp_sym_after = scan_workspace_config_fingerprint(root);
        assert_ne!(
            fp_sym_before.config_digest, fp_sym_after.config_digest,
            "modifying a symlink target must change trust digest"
        );

        // Symlink cycle inside `.opencode/` must terminate deterministically without hanging.
        let cycle_dir = root.join(".opencode/cycle");
        std::fs::create_dir_all(&cycle_dir).unwrap();
        symlink(root.join(".opencode"), cycle_dir.join("back")).unwrap();
        let fp_cycle = scan_workspace_config_fingerprint(root);
        assert_ne!(fp_cycle.config_digest, "");
    }
}

#[test]
fn codex_and_acp_scope_approval_ids_across_sessions() {
    use oap_harness::{parse_acp_json_line_with_session, parse_codex_line_with_session};

    let tid = turn_id("trn_apr_scope");
    let codex_line =
        r#"{"id":1,"method":"item/commandExecution/requestApproval","params":{"command":"ls"}}"#;
    let acp_line = r#"{"jsonrpc":"2.0","id":1,"method":"session/request_permission","params":{"toolCall":{"title":"Edit","kind":"edit"}}}"#;

    let extract_codex = |tag: &str| match parse_codex_line_with_session(&tid, codex_line, tag)
        .unwrap()
        .unwrap()
    {
        CodexInboundFrame::ServerRequest {
            event: Some(HarnessEvent::ApprovalRequested { approval_id, .. }),
            ..
        } => approval_id,
        other => panic!("unexpected codex frame: {other:?}"),
    };
    let extract_acp = |tag: &str| match parse_acp_json_line_with_session(&tid, acp_line, tag)
        .unwrap()
        .unwrap()
    {
        AcpInboundFrame::ServerRequest {
            event: Some(HarnessEvent::ApprovalRequested { approval_id, .. }),
            ..
        } => approval_id,
        other => panic!("unexpected acp frame: {other:?}"),
    };

    let c1 = extract_codex("aaaaaaaa");
    let c2 = extract_codex("bbbbbbbb");
    assert_ne!(c1, c2);
    assert!(c1.as_str().len() <= 64);

    let a1 = extract_acp("aaaaaaaa");
    let a2 = extract_acp("bbbbbbbb");
    assert_ne!(a1, a2);
    assert!(a1.as_str().len() <= 64);

    // Distinct JSON-RPC IDs inside the SAME session must never collide.
    let extract_codex_id = |id_json: &str| {
        let line = format!(
            r#"{{"id":{id_json},"method":"item/commandExecution/requestApproval","params":{{"command":"ls"}}}}"#
        );
        match parse_codex_line_with_session(&tid, &line, "same1234")
            .unwrap()
            .unwrap()
        {
            CodexInboundFrame::ServerRequest {
                event: Some(HarnessEvent::ApprovalRequested { approval_id, .. }),
                ..
            } => approval_id,
            other => panic!("unexpected codex frame: {other:?}"),
        }
    };
    assert_ne!(extract_codex_id("1"), extract_codex_id(r#""1""#));
    assert_ne!(
        extract_codex_id(r#""request.1""#),
        extract_codex_id(r#""request1""#)
    );
}

#[test]
fn trust_scan_marks_truncated_when_entry_cap_exceeded() {
    use oap_harness::scan_workspace_config_fingerprint;

    let tmp = tempfile::TempDir::new().unwrap();
    let dir = tmp.path().join(".opencode/many");
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..4100 {
        std::fs::write(dir.join(format!("f{i}")), "x").unwrap();
    }
    let fp = scan_workspace_config_fingerprint(tmp.path());
    assert!(
        fp.truncated,
        "exceeding 4,096 config entries must set truncated=true"
    );
}

#[test]
fn registry_normalizes_custom_acp_ids_and_rejects_builtin_collisions() {
    use oap_domain::HarnessKind;
    use oap_harness::{CustomAcpConfig, HarnessRegistry, MockHarnessConfig};

    let registry = HarnessRegistry::with_mock_and_custom(
        MockHarnessConfig::default(),
        vec![
            CustomAcpConfig {
                id: "Claude".to_owned(),
                display_name: "Shadow Claude".to_owned(),
                binary: "shadow-claude".to_owned(),
                args: Vec::new(),
                models: Vec::new(),
            },
            CustomAcpConfig {
                id: "Native".to_owned(),
                display_name: "Shadow Native".to_owned(),
                binary: "shadow-native".to_owned(),
                args: Vec::new(),
                models: Vec::new(),
            },
            CustomAcpConfig {
                id: "MyAcp".to_owned(),
                display_name: "My ACP".to_owned(),
                binary: "my-acp-bin".to_owned(),
                args: Vec::new(),
                models: vec!["m1".to_owned()],
            },
        ],
    );
    // Built-in "claude" is preserved; case-colliding custom "Claude" is ignored.
    let claude = registry.resolve(HarnessKind::Acp, Some("CLAUDE")).unwrap();
    assert_eq!(claude.kind(), HarnessKind::Claude);

    // Reserved "native" ID is rejected even when NativeHarness is quarantined out of defaults.
    assert!(registry.resolve(HarnessKind::Acp, Some("native")).is_err());
    assert!(registry.resolve(HarnessKind::Acp, Some("Native")).is_err());
    assert!(
        !registry
            .list_descriptors()
            .iter()
            .any(|d| d.id.eq_ignore_ascii_case("native"))
    );

    // Valid custom descriptor is normalized to lowercase and resolves case-insensitively.
    let custom_upper = registry.resolve(HarnessKind::Acp, Some("MyAcp")).unwrap();
    let custom_lower = registry.resolve(HarnessKind::Acp, Some("myacp")).unwrap();
    assert_eq!(custom_upper.kind(), HarnessKind::Acp);
    assert_eq!(custom_lower.kind(), HarnessKind::Acp);
}

#[cfg(unix)]
#[tokio::test]
async fn acp_sets_model_via_config_options_and_classifies_session_not_found() {
    use oap_harness::{AcpHarness, CodexHarness};

    let tmp = tempfile::TempDir::new().unwrap();
    let acp_script = tmp.path().join("acp-cfg-opt.sh");
    let log_path = tmp.path().join("acp_cfg_opt.log");
    write_exec_script(
        &acp_script,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{}'
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true}}}}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"acp_cfg_1","configOptions":[{{"id":"model","category":"model","currentValue":"default"}}]}}}}'
      ;;
    *'"method":"session/set_config_option"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":3,"result":{{}}}}'
      ;;
  esac
done
"#,
            log_path.display()
        ),
    );

    let sess = AcpHarness::with_binary(AcpAgentVariant::OpenCode, acp_script.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_acp_cfg_opt").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: Some("anthropic/sonnet".to_owned()),
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    sess.close().await.unwrap();
    let log = std::fs::read_to_string(&log_path).unwrap();
    assert!(
        log.contains(r#""method":"session/set_config_option""#)
            && log.contains(r#""configId":"model""#)
            && log.contains(r#""value":"anthropic/sonnet""#),
        "expected session/set_config_option call, got: {log}"
    );

    // ACP session/new exposing `models` (without agentCapabilities.setModel or configOptions)
    // falls back to calling session/set_model.
    let models_script = tmp.path().join("acp-models-fallback.sh");
    let models_log = tmp.path().join("acp_models_fallback.log");
    write_exec_script(
        &models_script,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{}'
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true}}}}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"acp_models_1","models":{{"currentModelId":"default","availableModels":[{{"modelId":"ollama/qwen3-coder"}}]}} }}}}'
      ;;
    *'"method":"session/set_model"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":3,"result":{{}}}}'
      ;;
  esac
done
"#,
            models_log.display()
        ),
    );
    let models_sess =
        AcpHarness::with_binary(AcpAgentVariant::OpenCode, models_script.to_string_lossy())
            .start(HarnessSessionConfig {
                thread_id: ThreadId::new("thr_acp_models_fb").unwrap(),
                workspace_path: tmp.path().to_path_buf(),
                trust_mode: TrustMode::NativeLocal,
                interaction_mode: InteractionMode::Build,
                model: Some("ollama/qwen3-coder".to_owned()),
                native_session_id: None,
                canary_token: None,
            })
            .await
            .unwrap();
    models_sess.close().await.unwrap();
    let models_wire = std::fs::read_to_string(&models_log).unwrap();
    assert!(
        models_wire.contains(r#""method":"session/set_model""#)
            && models_wire.contains(r#""modelId":"ollama/qwen3-coder""#),
        "expected session/set_model fallback call, got: {models_wire}"
    );

    // Configurable short handshake timeout fails with Protocol naming timeout when session/new stalls.
    let stall_script = tmp.path().join("acp-handshake-stall.sh");
    write_exec_script(
        &stall_script,
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}'
      ;;
    *'"method":"session/new"'*)
      sleep 2
      ;;
  esac
done
"#,
    );
    let stall_err =
        AcpHarness::with_binary(AcpAgentVariant::OpenCode, stall_script.to_string_lossy())
            .with_handshake_timeout(Duration::from_millis(200))
            .start(HarnessSessionConfig {
                thread_id: ThreadId::new("thr_acp_hs_timeout").unwrap(),
                workspace_path: tmp.path().to_path_buf(),
                trust_mode: TrustMode::NativeLocal,
                interaction_mode: InteractionMode::Build,
                model: None,
                native_session_id: None,
                canary_token: None,
            })
            .await;
    match stall_err {
        Err(HarnessError::Protocol(msg)) => {
            assert!(msg.contains("timed out"), "expected timeout msg: {msg}");
        }
        other => panic!("expected Protocol handshake timeout, got {other:?}"),
    }

    // N4: session/load exposing `models` (without agentCapabilities.setModel or configOptions)
    // also falls back to session/set_model.
    let load_models_script = tmp.path().join("acp-load-models-fallback.sh");
    let load_models_log = tmp.path().join("acp_load_models_fallback.log");
    write_exec_script(
        &load_models_script,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{}'
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true}}}}}}'
      ;;
    *'"method":"session/load"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"acp_loaded_1","models":{{"currentModelId":"old-model","availableModels":[{{"modelId":"ollama/qwen3-coder"}}]}} }}}}'
      ;;
    *'"method":"session/set_model"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":3,"result":{{}}}}'
      ;;
  esac
done
"#,
            load_models_log.display()
        ),
    );
    let loaded_sess = AcpHarness::with_binary(
        AcpAgentVariant::OpenCode,
        load_models_script.to_string_lossy(),
    )
    .start(HarnessSessionConfig {
        thread_id: ThreadId::new("thr_acp_load_models_fb").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: Some("ollama/qwen3-coder".to_owned()),
        native_session_id: Some("acp_loaded_1".to_owned()),
        canary_token: None,
    })
    .await
    .unwrap();
    loaded_sess.close().await.unwrap();
    let load_wire = std::fs::read_to_string(&load_models_log).unwrap();
    assert!(
        load_wire.contains(r#""method":"session/load""#)
            && load_wire.contains(r#""method":"session/set_model""#)
            && load_wire.contains(r#""modelId":"ollama/qwen3-coder""#),
        "expected session/set_model fallback after session/load, got: {load_wire}"
    );

    // ACP session/load "session not found" maps to SessionNotFound; other errors stay Protocol.
    let not_found_script = tmp.path().join("acp-nf.sh");
    write_exec_script(
        &not_found_script,
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}' ;;
    *'"method":"session/load"'*) printf '%s\n' '{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"Session not found"}}' ;;
  esac
done
"#,
    );
    let err = AcpHarness::with_binary(
        AcpAgentVariant::OpenCode,
        not_found_script.to_string_lossy(),
    )
    .start(HarnessSessionConfig {
        thread_id: ThreadId::new("thr_acp_nf").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: Some("gone".to_owned()),
        canary_token: None,
    })
    .await
    .unwrap_err();
    assert!(
        matches!(err, HarnessError::SessionNotFound(_)),
        "expected SessionNotFound, got {err:?}"
    );

    // ACP resume without loadSession capability MUST fail closed with Protocol (never session/new).
    let no_load_log = tmp.path().join("acp-no-load.log");
    let no_load_script = tmp.path().join("acp-no-load.sh");
    write_exec_script(
        &no_load_script,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> "{}"
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":false}}}}}}' ;;
    *'"method":"session/new"'*) printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"wrong_new"}}}}' ;;
  esac
done
"#,
            no_load_log.display()
        ),
    );
    let no_load_err =
        AcpHarness::with_binary(AcpAgentVariant::OpenCode, no_load_script.to_string_lossy())
            .start(HarnessSessionConfig {
                thread_id: ThreadId::new("thr_acp_noload").unwrap(),
                workspace_path: tmp.path().to_path_buf(),
                trust_mode: TrustMode::NativeLocal,
                interaction_mode: InteractionMode::Build,
                model: None,
                native_session_id: Some("sess_attached".to_owned()),
                canary_token: None,
            })
            .await
            .unwrap_err();
    assert!(
        matches!(no_load_err, HarnessError::Unsupported(_)),
        "expected Unsupported without loadSession, got {no_load_err:?}"
    );
    let logged = std::fs::read_to_string(&no_load_log).unwrap_or_default();
    assert!(
        !logged.contains("\"method\":\"session/new\""),
        "ACP resume without loadSession must never issue session/new: {logged}"
    );

    // Ordinary ACP sessions on agents without loadSession must NOT expose a resumable ID
    // so subsequent daemon restarts or model changes start fresh instead of bricking the thread.
    let ordinary_cfg = || HarnessSessionConfig {
        thread_id: ThreadId::new("thr_acp_noload_ord").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: None,
        canary_token: None,
    };
    let ord1 = AcpHarness::with_binary(AcpAgentVariant::OpenCode, no_load_script.to_string_lossy())
        .start(ordinary_cfg())
        .await
        .unwrap();
    assert_eq!(ord1.native_session_id(), None);
    ord1.close().await.unwrap();
    let ord2 = AcpHarness::with_binary(AcpAgentVariant::OpenCode, no_load_script.to_string_lossy())
        .start(ordinary_cfg())
        .await
        .unwrap();
    assert_eq!(ord2.native_session_id(), None);
    ord2.close().await.unwrap();

    // Codex non-not-found resume error (e.g. bad model) MUST remain Protocol, not SessionNotFound.
    let codex_err = tmp.path().join("codex-bad-model.sh");
    write_exec_script(
        &codex_err,
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{"id":1,"result":{}}' ;;
    *'"method":"thread/resume"'*) printf '%s\n' '{"id":2,"error":{"code":-32000,"message":"model unavailable"}}' ;;
  esac
done
"#,
    );
    let c_err = CodexHarness::with_binary(codex_err.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_cdx_err").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: Some("bad-model".to_owned()),
            native_session_id: Some("keep_me".to_owned()),
            canary_token: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(c_err, HarnessError::Protocol(_)),
        "expected Protocol (preserving session ID), got {c_err:?}"
    );

    // Codex 0.180.0 missing-session string ("no rollout found for thread id ...") maps to SessionNotFound.
    let codex_nf = tmp.path().join("codex-no-rollout.sh");
    write_exec_script(
        &codex_nf,
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{"id":1,"result":{}}' ;;
    *'"method":"thread/resume"'*) printf '%s\n' '{"id":2,"error":{"code":-32000,"message":"no rollout found for thread id 01955555-0000-7000-8000-000000000001"}}' ;;
  esac
done
"#,
    );
    let c_nf_err = CodexHarness::with_binary(codex_nf.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_cdx_nf").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: Some("01955555-0000-7000-8000-000000000001".to_owned()),
            canary_token: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(c_nf_err, HarnessError::SessionNotFound(_)),
        "expected SessionNotFound for Codex no rollout found, got {c_nf_err:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn acp_session_load_drains_replay_updates_and_surfaces_rpc_error() {
    use oap_harness::AcpHarness;

    let tmp = tempfile::TempDir::new().unwrap();
    let replay_script = tmp.path().join("acp-replay.sh");
    write_exec_script(
        &replay_script,
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}'
      ;;
    *'"method":"session/load"'*)
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"text":"OLD-REPLAY-1"}}}}'
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"text":"OLD-REPLAY-2"}}}}'
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_replayed"}}'
      ;;
    *'"method":"session/prompt"'*)
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"text":"FRESH-NEW"}}}}'
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}'
      ;;
  esac
done
"#,
    );

    let sess = AcpHarness::with_binary(AcpAgentVariant::OpenCode, replay_script.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_acp_replay").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: Some("acp_replayed".to_owned()),
            canary_token: None,
        })
        .await
        .unwrap();
    let mut rx = sess.events();
    sess.send_turn(TurnRequest {
        turn_id: turn_id("trn_fresh"),
        prompt: "hi".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();
    let mut saw_fresh = false;
    loop {
        match tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            HarnessEvent::AssistantDelta { delta, .. } => {
                assert!(
                    !delta.contains("OLD-REPLAY"),
                    "replay leaked into new turn: {delta}"
                );
                if delta.contains("FRESH-NEW") {
                    saw_fresh = true;
                }
            }
            HarnessEvent::TurnCompleted { .. } => break,
            _ => {}
        }
    }
    assert!(saw_fresh);
    sess.close().await.unwrap();

    // Error returned after replay notifications must fail `start()`.
    let err_script = tmp.path().join("acp-load-err.sh");
    write_exec_script(
        &err_script,
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}'
      ;;
    *'"method":"session/load"'*)
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"text":"OLD"}}}}'
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"session not found"}}'
      ;;
  esac
done
"#,
    );
    let err = AcpHarness::with_binary(AcpAgentVariant::OpenCode, err_script.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_acp_err").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: Some("missing".to_owned()),
            canary_token: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, HarnessError::SessionNotFound(_)),
        "got {err:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn pi_startup_get_state_populates_native_session_id_and_acp_propagates_model() {
    use oap_harness::{AcpHarness, PiHarness};

    let tmp = tempfile::TempDir::new().unwrap();
    let pi_script = tmp.path().join("pi-state.sh");
    write_exec_script(
        &pi_script,
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"type":"get_state"'*)
      printf '%s\n' '{"type":"response","command":"get_state","success":true,"data":{"sessionId":"pi_sess_from_get_state"}}'
      ;;
    *'"type":"prompt"'*)
      printf '%s\n' '{"type":"agent_start"}'
      printf '%s\n' '{"type":"agent_settled","durationMs":1}'
      ;;
  esac
done
"#,
    );
    let p_sess = PiHarness::with_binary(pi_script.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_pi_state").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    assert_eq!(
        p_sess.native_session_id().as_deref(),
        Some("pi_sess_from_get_state")
    );
    p_sess.close().await.unwrap();

    // ACP model propagation across session/new (_meta.model), session/set_model, and session/prompt.
    let acp_script = tmp.path().join("acp-model.sh");
    let log_path = tmp.path().join("acp_model.log");
    write_exec_script(
        &acp_script,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{}'
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true,"setModel":true}}}}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"acp_m1"}}}}'
      ;;
    *'"method":"session/set_model"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":3,"result":{{}}}}'
      ;;
    *'"method":"session/prompt"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":4,"result":{{"stopReason":"end_turn"}}}}'
      ;;
  esac
done
"#,
            log_path.display()
        ),
    );
    let a_sess = AcpHarness::with_binary(AcpAgentVariant::OpenCode, acp_script.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_acp_model").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: Some("openai/gpt-5".to_owned()),
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut rx = a_sess.events();
    a_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_acp_model"),
            prompt: "hi".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    loop {
        if matches!(
            tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
                .unwrap(),
            HarnessEvent::TurnCompleted { .. }
        ) {
            break;
        }
    }
    a_sess.close().await.unwrap();
    let log = std::fs::read_to_string(&log_path).unwrap();
    assert!(log.contains(r#""method":"session/new""#) && log.contains(r#""model":"openai/gpt-5""#));
    assert!(
        log.contains(r#""method":"session/set_model""#)
            && log.contains(r#""modelId":"openai/gpt-5""#)
    );
    assert!(log.contains(r#""method":"session/prompt""#));
}

#[cfg(unix)]
#[tokio::test]
async fn codex_steer_checks_expected_turn_id_under_adapter_lock() {
    use oap_harness::CodexHarness;

    let tmp = tempfile::TempDir::new().unwrap();
    let script = tmp.path().join("codex-steer-check.sh");
    let log_path = tmp.path().join("codex_steer.log");
    write_exec_script(
        &script,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{}'
  case "$line" in
    *'"method":"initialize"'*) printf '%s\n' '{{"id":1,"result":{{}}}}' ;;
    *'"method":"thread/start"'*) printf '%s\n' '{{"id":2,"result":{{"thread":{{"id":"t_steer"}}}}}}' ;;
    *'"method":"turn/start"'*) printf '%s\n' '{{"id":3,"result":{{"turn":{{"id":"turn_cdx_1"}}}}}}' ;;
    *'"method":"turn/steer"'*) printf '%s\n' '{{"id":4,"result":{{}}}}' ;;
  esac
done
"#,
            log_path.display()
        ),
    );

    let sess = CodexHarness::with_binary(script.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_cdx_steer").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();

    let active_tid = turn_id("trn_active_1");
    let wrong_tid = turn_id("trn_stale_0");
    sess.send_turn(TurnRequest {
        turn_id: active_tid.clone(),
        prompt: "go".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();

    let rejected = sess
        .steer(Some(&wrong_tid), "stale".to_owned())
        .await
        .unwrap();
    assert!(
        !rejected,
        "mismatched expected_turn_id must return Ok(false)"
    );
    let accepted = sess
        .steer(Some(&active_tid), "fresh".to_owned())
        .await
        .unwrap();
    assert!(accepted, "matching expected_turn_id must return Ok(true)");

    // Wait for the fake shell script to read and log the queued frames before close() kills it.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        if log.contains(r#""method":"turn/steer""#) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for fake Codex script to log turn/steer: {log}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    sess.close().await.unwrap();
    let log = std::fs::read_to_string(&log_path).unwrap();
    let steer_lines: Vec<&str> = log
        .lines()
        .filter(|l| l.contains(r#""method":"turn/steer""#))
        .collect();
    assert_eq!(
        steer_lines.len(),
        1,
        "must emit only one turn/steer frame: {log}"
    );
    assert!(steer_lines[0].contains("fresh"));
    assert!(!steer_lines[0].contains("stale"));
}

#[cfg(unix)]
#[tokio::test]
async fn claude_unrelated_stdout_never_latches_stale_resume() {
    use oap_harness::ClaudeHarness;

    let tmp = tempfile::TempDir::new().unwrap();
    let script = tmp.path().join("claude-unrelated-stdout.sh");
    write_exec_script(
        &script,
        r#"#!/bin/sh
IFS= read -r _line
printf '%s\n' '{"type":"assistant","message":{"content":[{"type":"text","text":"No conversation found in your notes."}]}}'
printf '%s\n' '{"type":"result","subtype":"success","is_error":false,"result":"No conversation found","duration_ms":1}'
"#,
    );

    let sess = ClaudeHarness::with_binary(script.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_cdx_unrel_1").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: Some("keep_me_sid".to_owned()),
            canary_token: None,
        })
        .await
        .unwrap();
    let mut rx = sess.events();
    sess.send_turn(TurnRequest {
        turn_id: turn_id("trn_unrel_1"),
        prompt: "hi".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();

    let completed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Ok(HarnessEvent::TurnCompleted {
                status, error_code, ..
            }) = rx.recv().await
            {
                break (status, error_code);
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(completed, (TurnCompletionStatus::Succeeded, None));
    assert_eq!(sess.native_session_id().as_deref(), Some("keep_me_sid"));
    sess.close().await.unwrap();

    // Also verify an assistant frame mentioning "No conversation found" followed by exit 1
    // (no error result frame and empty stderr) is classified InternalError, not NotFound.
    let fail_script = tmp.path().join("claude-unrelated-exit.sh");
    write_exec_script(
        &fail_script,
        r#"#!/bin/sh
IFS= read -r _line
printf '%s\n' '{"type":"assistant","message":{"content":[{"type":"text","text":"No conversation found in your notes."}]}}'
exit 1
"#,
    );

    let fail_sess = ClaudeHarness::with_binary(fail_script.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_cdx_unrel_2").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: Some("keep_me_sid_2".to_owned()),
            canary_token: None,
        })
        .await
        .unwrap();
    let mut fail_rx = fail_sess.events();
    fail_sess
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_unrel_2"),
            prompt: "hi".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();

    let fail_completed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Ok(HarnessEvent::TurnCompleted {
                status, error_code, ..
            }) = fail_rx.recv().await
            {
                break (status, error_code);
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(
        fail_completed,
        (
            TurnCompletionStatus::Failed,
            Some(RpcErrorCode::InternalError)
        )
    );
    assert_eq!(
        fail_sess.native_session_id().as_deref(),
        Some("keep_me_sid_2")
    );
    fail_sess.close().await.unwrap();
}

#[tokio::test]
async fn mock_steer_checks_expected_turn_id() {
    let tmp = tempfile::TempDir::new().unwrap();
    let sess = oap_harness::MockHarness::new(MockHarnessConfig {
        step_delay: Duration::from_millis(400),
        ..MockHarnessConfig::default()
    })
    .start(HarnessSessionConfig {
        thread_id: ThreadId::new("thr_mock_steer").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: None,
        canary_token: None,
    })
    .await
    .unwrap();

    let active_tid = turn_id("trn_mock_active");
    let wrong_tid = turn_id("trn_mock_wrong");
    sess.send_turn(TurnRequest {
        turn_id: active_tid.clone(),
        prompt: "go".to_owned(),
        interaction_mode: InteractionMode::Build,
        model: None,
    })
    .await
    .unwrap();

    let rejected = sess
        .steer(Some(&wrong_tid), "stale".to_owned())
        .await
        .unwrap();
    assert!(!rejected);
    let accepted = sess
        .steer(Some(&active_tid), "fresh".to_owned())
        .await
        .unwrap();
    assert!(accepted);
    sess.close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn pi_and_acp_steer_check_expected_turn_id_under_adapter_lock() {
    use oap_harness::{AcpHarness, PiHarness};

    let tmp = tempfile::TempDir::new().unwrap();
    let pi_script = tmp.path().join("pi-steer-check.sh");
    let pi_log = tmp.path().join("pi_steer.log");
    write_exec_script(
        &pi_script,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{}'
  case "$line" in
    *'"type":"get_state"'*)
      printf '%s\n' '{{"type":"response","command":"get_state","success":true,"data":{{"sessionId":"pi_steer_1"}}}}'
      ;;
    *'"type":"prompt"'*)
      printf '%s\n' '{{"type":"agent_start"}}'
      ;;
  esac
done
"#,
            pi_log.display()
        ),
    );
    let p_sess = PiHarness::with_binary(pi_script.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_pi_steer").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let active_tid = turn_id("trn_pi_active");
    let wrong_tid = turn_id("trn_pi_wrong");
    p_sess
        .send_turn(TurnRequest {
            turn_id: active_tid.clone(),
            prompt: "go".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    assert!(
        !p_sess
            .steer(Some(&wrong_tid), "stale_pi".to_owned())
            .await
            .unwrap()
    );
    assert!(
        p_sess
            .steer(Some(&active_tid), "fresh_pi".to_owned())
            .await
            .unwrap()
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let log = std::fs::read_to_string(&pi_log).unwrap_or_default();
        if log.contains("fresh_pi") {
            assert!(!log.contains("stale_pi"), "stale steer leaked to Pi: {log}");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Pi steer log timeout: {log}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    p_sess.close().await.unwrap();

    let acp_script = tmp.path().join("acp-steer-check.sh");
    let acp_log = tmp.path().join("acp_steer.log");
    write_exec_script(
        &acp_script,
        &format!(
            r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{}'
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true,"_meta":{{"steering":{{"supported":true}}}}}}}}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"acp_steer_1"}}}}'
      ;;
  esac
done
"#,
            acp_log.display()
        ),
    );
    let a_sess = AcpHarness::with_binary(AcpAgentVariant::OpenCode, acp_script.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_acp_steer").unwrap(),
            workspace_path: tmp.path().to_path_buf(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let a_active = turn_id("trn_acp_active");
    let a_wrong = turn_id("trn_acp_wrong");
    a_sess
        .send_turn(TurnRequest {
            turn_id: a_active.clone(),
            prompt: "go".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    assert!(
        !a_sess
            .steer(Some(&a_wrong), "stale_acp".to_owned())
            .await
            .unwrap()
    );
    assert!(
        a_sess
            .steer(Some(&a_active), "fresh_acp".to_owned())
            .await
            .unwrap()
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let log = std::fs::read_to_string(&acp_log).unwrap_or_default();
        if log.contains("fresh_acp") {
            assert!(
                !log.contains("stale_acp"),
                "stale steer leaked to ACP: {log}"
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "ACP steer log timeout: {log}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    a_sess.close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn pi_resume_uses_existing_session_only_and_fails_closed() {
    use oap_harness::{PiHarness, is_valid_pi_session_id, pi_rpc_args_for_session};
    let tmp = tempfile::TempDir::new().unwrap();
    let cfg = HarnessSessionConfig {
        thread_id: ThreadId::new("thr_pi_r6").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: Some("sess_abc-1.2".to_owned()),
        canary_token: None,
    };
    let args = pi_rpc_args_for_session(&cfg);
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--session" && w[1] == "sess_abc-1.2")
    );
    assert!(!args.iter().any(|a| a == "--session-id"));
    assert!(is_valid_pi_session_id("sess_abc-1.2"));
    assert!(!is_valid_pi_session_id("../foo.jsonl"));
    assert!(!is_valid_pi_session_id("a/b"));
    assert!(!is_valid_pi_session_id("foo.jsonl"));
    assert!(!is_valid_pi_session_id("-flag"));

    let script = tmp.path().join("fake-pi-r6.sh");
    // 1. stderr "No session found" + exit 1 -> SessionNotFound
    write_exec_script(
        &script,
        "#!/bin/sh\necho \"No session found matching 'missing-42'\" >&2\nexit 1\n",
    );
    let mut cfg_missing = cfg.clone();
    cfg_missing.native_session_id = Some("missing-42".to_owned());
    let err = PiHarness::with_binary(script.to_string_lossy())
        .start(cfg_missing)
        .await;
    assert!(matches!(err, Err(HarnessError::SessionNotFound(_))));

    // 2. stdout "Session found in different project" / "Aborted." + exit 0 -> SessionNotFound
    write_exec_script(
        &script,
        "#!/bin/sh\necho \"Session found in different project: /other\"\necho \"Aborted.\"\nexit 0\n",
    );
    let err = PiHarness::with_binary(script.to_string_lossy())
        .start(cfg.clone())
        .await;
    assert!(matches!(err, Err(HarnessError::SessionNotFound(_))));

    // 3. Partial prefix match returns different sessionId -> SessionNotFound
    write_exec_script(
        &script,
        "#!/bin/sh\nread -r _\nprintf '%s\\n' '{\"type\":\"response\",\"command\":\"get_state\",\"success\":true,\"data\":{\"sessionId\":\"sess_abc-1.2-extra\"}}'\nsleep 1\n",
    );
    let err = PiHarness::with_binary(script.to_string_lossy())
        .start(cfg.clone())
        .await;
    assert!(matches!(err, Err(HarnessError::SessionNotFound(_))));

    // 4. Exact matching sessionId succeeds.
    write_exec_script(
        &script,
        "#!/bin/sh\nread -r _\nprintf '%s\\n' '{\"type\":\"response\",\"command\":\"get_state\",\"success\":true,\"data\":{\"sessionId\":\"sess_abc-1.2\"}}'\nsleep 1\n",
    );
    let sess = PiHarness::with_binary(script.to_string_lossy())
        .start(cfg.clone())
        .await
        .unwrap();
    assert_eq!(sess.native_session_id().as_deref(), Some("sess_abc-1.2"));
    sess.close().await.unwrap();

    // 5. Unrelated exit 1 (including unknown model containing "not found", quoted missing-session
    //    phrases, extension failure, or mismatched ID in missing-session diag) returns Protocol.
    for msg in [
        "Model 'bad-model' not found",
        r#"Error: Model \"no session found matching\" not found. Use --list-models to see available models."#,
        "Extension failed to load: no session found matching profile 'qa'",
        "No session found matching 'different-id'",
        "Extension failed to load: ENOENT config.json",
        "No models available. Startup aborted.",
    ] {
        write_exec_script(
            &script,
            &format!("#!/bin/sh\nprintf '%s\\n' \"{msg}\" >&2\nexit 1\n"),
        );
        let err = PiHarness::with_binary(script.to_string_lossy())
            .start(cfg.clone())
            .await;
        assert!(
            matches!(err, Err(HarnessError::Protocol(_))),
            "expected Protocol for {msg:?}, got {err:?}"
        );
    }

    // 5b. ANSI-colored exact missing-session stderr line returns SessionNotFound.
    write_exec_script(
        &script,
        "#!/bin/sh\nprintf '\\033[31mNo session found matching '\\''sess_abc-1.2'\\''\\033[39m\\n' >&2\nexit 1\n",
    );
    let err = PiHarness::with_binary(script.to_string_lossy())
        .start(cfg.clone())
        .await;
    assert!(matches!(err, Err(HarnessError::SessionNotFound(_))));

    // 5c. Post-start get_state returning a sessionFile from a different workspace fails closed.
    let other_ws = tmp.path().join("other-ws");
    std::fs::create_dir_all(&other_ws).unwrap();
    let other_file = tmp.path().join("other-ws-session.jsonl");
    std::fs::write(
        &other_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "sess_abc-1.2", "cwd": other_ws })
        ),
    )
    .unwrap();
    write_exec_script(
        &script,
        &format!(
            "#!/bin/sh\nread -r _\nprintf '%s\\n' '{}'\nsleep 1\n",
            serde_json::json!({
                "type": "response",
                "command": "get_state",
                "success": true,
                "data": { "sessionId": "sess_abc-1.2", "sessionFile": other_file }
            })
        ),
    );
    let err = PiHarness::with_binary(script.to_string_lossy())
        .start(cfg.clone())
        .await;
    assert!(
        matches!(err, Err(HarnessError::SessionNotFound(_))),
        "cross-workspace sessionFile must fail closed, got {err:?}"
    );

    // 6. Configurable short resume timeout fails with Protocol naming timeout.
    write_exec_script(&script, "#!/bin/sh\nsleep 2\n");
    let err = PiHarness::with_binary(script.to_string_lossy())
        .with_resume_get_state_timeout(Duration::from_millis(200))
        .start(cfg.clone())
        .await;
    match err {
        Err(HarnessError::Protocol(msg)) => {
            assert!(msg.contains("timed out"), "expected timeout msg: {msg}");
        }
        other => panic!("expected Protocol timeout, got {other:?}"),
    }

    // 7. Slow-starting resume (>3s) succeeds under the default 20s resume timeout.
    write_exec_script(
        &script,
        "#!/bin/sh\nread -r _\nsleep 3.3\nprintf '%s\\n' '{\"type\":\"response\",\"command\":\"get_state\",\"success\":true,\"data\":{\"sessionId\":\"sess_abc-1.2\"}}'\nsleep 1\n",
    );
    let sess = PiHarness::with_binary(script.to_string_lossy())
        .start(cfg)
        .await
        .expect("slow >3s Pi resume should succeed under 20s timeout");
    assert_eq!(sess.native_session_id().as_deref(), Some("sess_abc-1.2"));
    sess.close().await.unwrap();
}

#[test]
fn pi_exact_workspace_session_lookup_rejects_prefix_collisions_bom_and_other_workspaces() {
    use oap_harness::{PiSessionLookup, resolve_exact_pi_workspace_session_path_with_dirs};

    let tmp = tempfile::TempDir::new().unwrap();
    let agent_dir = tmp.path().join("agent");
    let ws_a = tmp.path().join("ws-a");
    let ws_b = tmp.path().join("ws-b");
    let ws_slash = tmp.path().join("a").join("b");
    let ws_dash = tmp.path().join("a-b");
    std::fs::create_dir_all(&ws_a).unwrap();
    std::fs::create_dir_all(&ws_b).unwrap();
    std::fs::create_dir_all(&ws_slash).unwrap();
    std::fs::create_dir_all(&ws_dash).unwrap();

    let safe_dir = |ws: &std::path::Path| {
        let s = ws.to_string_lossy();
        let safe = s
            .trim_start_matches(['/', '\\'])
            .replace(['/', '\\', ':'], "-");
        agent_dir.join("sessions").join(format!("--{safe}--"))
    };
    let dir_a = safe_dir(&ws_a);
    let dir_b = safe_dir(&ws_b);
    let dir_collide = safe_dir(&ws_slash);
    assert_eq!(dir_collide, safe_dir(&ws_dash));
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::create_dir_all(&dir_collide).unwrap();

    let prefix_file = dir_a.join("2026-01-01_other.jsonl");
    std::fs::write(
        &prefix_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "sess_abc-extra", "cwd": ws_a })
        ),
    )
    .unwrap();
    let bom_file = dir_a.join("2026-01-01_bom.jsonl");
    std::fs::write(
        &bom_file,
        format!(
            "\u{feff}{}\n",
            serde_json::json!({ "type": "session", "id": "sess_bom", "cwd": ws_a })
        ),
    )
    .unwrap();
    let other_ws_file = dir_b.join("2026-01-01_b.jsonl");
    std::fs::write(
        &other_ws_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "sess_other_ws", "cwd": ws_b })
        ),
    )
    .unwrap();
    // Colliding directory name: header belongs to .../a-b, NOT .../a/b.
    let collide_file = dir_collide.join("cross.jsonl");
    std::fs::write(
        &collide_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "collide", "cwd": ws_dash })
        ),
    )
    .unwrap();

    // Missing exact ID with prefix-matching local session MUST return NotFound.
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_dirs(&ws_a, "sess_abc", &agent_dir, None),
        PiSessionLookup::NotFound
    );
    // Session belonging to another workspace MUST return NotFound.
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_dirs(&ws_a, "sess_other_ws", &agent_dir, None),
        PiSessionLookup::NotFound
    );
    // UTF-8 BOM-prefixed header MUST return NotFound (matching Pi 1.12.0 JSON.parse).
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_dirs(&ws_a, "sess_bom", &agent_dir, None),
        PiSessionLookup::NotFound
    );
    // Colliding default dir name MUST reject header cwd belonging to ws_dash.
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_dirs(&ws_slash, "collide", &agent_dir, None),
        PiSessionLookup::NotFound
    );
    // Exact matching workspace resolves cleanly.
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_dirs(&ws_dash, "collide", &agent_dir, None),
        PiSessionLookup::Found(collide_file)
    );
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_dirs(
            &ws_a,
            "sess_abc-extra",
            &agent_dir,
            None
        ),
        PiSessionLookup::Found(prefix_file)
    );

    // Custom sessionDir filters strictly by header cwd and resolves relative cwd "." from ws_a.
    let custom_dir = tmp.path().join("custom-sessions");
    std::fs::create_dir_all(&custom_dir).unwrap();
    let custom_a = custom_dir.join("a.jsonl");
    let custom_b = custom_dir.join("b.jsonl");
    let custom_rel = custom_dir.join("rel.jsonl");
    std::fs::write(
        &custom_a,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "sess_custom_a", "cwd": ws_a })
        ),
    )
    .unwrap();
    std::fs::write(
        &custom_b,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "sess_custom_b", "cwd": ws_b })
        ),
    )
    .unwrap();
    std::fs::write(
        &custom_rel,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "sess_custom_rel", "cwd": "." })
        ),
    )
    .unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_dirs(
            &ws_a,
            "sess_custom_b",
            &agent_dir,
            Some(&custom_dir)
        ),
        PiSessionLookup::NotFound
    );
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_dirs(
            &ws_a,
            "sess_custom_a",
            &agent_dir,
            Some(&custom_dir)
        ),
        PiSessionLookup::Found(custom_a)
    );
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_dirs(
            &ws_a,
            "sess_custom_rel",
            &agent_dir,
            Some(&custom_dir)
        ),
        PiSessionLookup::Found(custom_rel)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn pi_unreadable_session_dir_reports_io_error_instead_of_not_found() {
    use oap_harness::{
        PiHarness, PiSessionLookup, resolve_exact_pi_workspace_session_path_for_agent_dir,
        resolve_exact_pi_workspace_session_path_with_dirs,
    };
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::TempDir::new().unwrap();
    let agent_dir = tmp.path().join("agent");
    let ws = tmp.path().join("ws");
    let locked_dir = tmp.path().join("locked-sessions");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&locked_dir).unwrap();
    let orig_perms = std::fs::metadata(&locked_dir).unwrap().permissions();
    std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let res = resolve_exact_pi_workspace_session_path_with_dirs(
        &ws,
        "sess_locked",
        &agent_dir,
        Some(&locked_dir),
    );
    let mut is_root = false;
    if std::fs::read_dir(&locked_dir).is_ok() {
        is_root = true;
    }
    std::fs::set_permissions(&locked_dir, orig_perms).unwrap();
    if !is_root {
        assert!(
            matches!(res, PiSessionLookup::IoError(_)),
            "unreadable dir must report IoError, got {res:?}"
        );
    }

    // With local session file verification enabled on a missing session, start returns SessionNotFound.
    let err = PiHarness::with_binary("/bin/false")
        .with_local_session_file_verification(true)
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_pi_verify").unwrap(),
            workspace_path: ws.clone(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: Some("sess_missing_local".to_owned()),
            canary_token: None,
        })
        .await;
    assert!(matches!(err, Err(HarnessError::SessionNotFound(_))));

    // Round-8 regressions: file:// URL sessionDir, unreadable settings.json, leading non-json
    // line, leading NBSP line, and case-sensitive missing-session ID check.
    let url_agent = tmp.path().join("url-agent");
    let url_sessions = tmp.path().join("url sessions");
    std::fs::create_dir_all(&url_agent).unwrap();
    std::fs::create_dir_all(&url_sessions).unwrap();
    let encoded_sessions = url_sessions.to_string_lossy().replace(' ', "%20");
    std::fs::write(
        url_agent.join("settings.json"),
        serde_json::json!({ "sessionDir": format!("file://{encoded_sessions}") }).to_string(),
    )
    .unwrap();
    let url_file = url_sessions.join("custom.jsonl");
    std::fs::write(
        &url_file,
        format!(
            "non-json prelude\n{}\n",
            serde_json::json!({ "type": "session", "id": "custom", "cwd": ws })
        ),
    )
    .unwrap();
    let nbsp_file = url_sessions.join("nbsp.jsonl");
    std::fs::write(
        &nbsp_file,
        format!(
            "\u{00a0}{}\n",
            serde_json::json!({ "type": "session", "id": "nbsp_id", "cwd": ws })
        ),
    )
    .unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_for_agent_dir(&ws, "custom", &url_agent),
        PiSessionLookup::Found(url_file)
    );
    assert_eq!(
        resolve_exact_pi_workspace_session_path_for_agent_dir(&ws, "nbsp_id", &url_agent),
        PiSessionLookup::NotFound
    );

    let settings_path = url_agent.join("settings.json");
    let orig_settings_perms = std::fs::metadata(&settings_path).unwrap().permissions();
    std::fs::set_permissions(&settings_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let settings_err =
        resolve_exact_pi_workspace_session_path_for_agent_dir(&ws, "custom", &url_agent);
    let can_read_settings = std::fs::read_to_string(&settings_path).is_ok();
    std::fs::set_permissions(&settings_path, orig_settings_perms).unwrap();
    if !can_read_settings {
        assert!(
            matches!(settings_err, PiSessionLookup::IoError(_)),
            "unreadable settings.json must return IoError, got {settings_err:?}"
        );
    }

    // Case-only mismatch in stderr missing-session diagnostic must return Protocol.
    let case_script = tmp.path().join("pi-case.sh");
    write_exec_script(
        &case_script,
        "#!/bin/sh\nprintf '%s\\n' \"No session found matching 'caseid'\" >&2\nexit 1\n",
    );
    let err = PiHarness::with_binary(case_script.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_pi_case").unwrap(),
            workspace_path: ws,
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: Some("CaseID".to_owned()),
            canary_token: None,
        })
        .await;
    assert!(
        matches!(err, Err(HarnessError::Protocol(_))),
        "case-only mismatch must preserve session ID, got {err:?}"
    );
}

#[test]
fn pi_round10_unicode_paths_bom_settings_file_dot_pi_and_header_prefixes() {
    use oap_harness::{PiSessionLookup, resolve_exact_pi_workspace_session_path_for_agent_dir};

    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    // 1. Plain multibyte sessionDir (日本語) resolves without slicing panic.
    let uni_agent = tmp.path().join("uni-agent");
    let uni_sessions = tmp.path().join("日本語");
    std::fs::create_dir_all(&uni_agent).unwrap();
    std::fs::create_dir_all(&uni_sessions).unwrap();
    let uni_file = uni_sessions.join("uni.jsonl");
    std::fs::write(
        &uni_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "uni_id", "cwd": ws })
        ),
    )
    .unwrap();
    std::fs::write(
        uni_agent.join("settings.json"),
        serde_json::json!({ "sessionDir": uni_sessions }).to_string(),
    )
    .unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_for_agent_dir(&ws, "uni_id", &uni_agent),
        PiSessionLookup::Found(uni_file)
    );

    // 2. Uppercase FILE:// is treated as a relative path under workspace, matching Pi 1.12.0.
    let upper_agent = tmp.path().join("upper-agent");
    let upper_sessions = ws.join("FILE:/tmp/upper");
    std::fs::create_dir_all(&upper_agent).unwrap();
    std::fs::create_dir_all(&upper_sessions).unwrap();
    let upper_file = upper_sessions.join("upper.jsonl");
    std::fs::write(
        &upper_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "upper_id", "cwd": ws })
        ),
    )
    .unwrap();
    std::fs::write(
        upper_agent.join("settings.json"),
        serde_json::json!({ "sessionDir": "FILE:///tmp/upper" }).to_string(),
    )
    .unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_for_agent_dir(&ws, "upper_id", &upper_agent),
        PiSessionLookup::Found(upper_file)
    );

    // 3. BOM-prefixed settings.json and workspace `.pi` as a regular file both succeed.
    let bom_agent = tmp.path().join("bom-agent");
    let bom_sessions = tmp.path().join("bom-sessions");
    std::fs::create_dir_all(&bom_agent).unwrap();
    std::fs::create_dir_all(&bom_sessions).unwrap();
    std::fs::write(ws.join(".pi"), "not a directory").unwrap();
    std::fs::write(
        bom_agent.join("settings.json"),
        format!(
            "\u{feff}{}",
            serde_json::json!({ "sessionDir": bom_sessions })
        ),
    )
    .unwrap();
    let header = serde_json::json!({ "type": "session", "id": "hdr_id", "cwd": ws }).to_string();
    let hdr_file = bom_sessions.join("hdr.jsonl");

    // 4. Header prefixes matching Pi 1.12.0: null, falsy values, and invalid UTF-8 skip; `{}` stops.
    for prefix in [b"null\n".as_slice(), b"false\n0\n\"\"\n", b"\xff\n"] {
        let mut content = prefix.to_vec();
        content.extend_from_slice(header.as_bytes());
        content.push(b'\n');
        std::fs::write(&hdr_file, content).unwrap();
        assert_eq!(
            resolve_exact_pi_workspace_session_path_for_agent_dir(&ws, "hdr_id", &bom_agent),
            PiSessionLookup::Found(hdr_file.clone()),
            "expected prefix {prefix:?} to resolve session"
        );
    }

    std::fs::write(&hdr_file, format!("{{}}\n{header}\n")).unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_for_agent_dir(&ws, "hdr_id", &bom_agent),
        PiSessionLookup::NotFound
    );
}

#[cfg(unix)]
#[tokio::test]
async fn pi_round11_double_slash_tilde_trailing_space_backslash_url_and_override() {
    use oap_harness::{
        PiHarness, PiSessionLookup, resolve_exact_pi_workspace_session_path_with_home,
    };

    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let fake_home = tmp.path().join("home");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&fake_home).unwrap();

    // 1. `~//会话` keeps HOME (does not treat `/会话` as absolute).
    let tilde_agent = tmp.path().join("tilde-agent");
    let tilde_sessions = fake_home.join("会话");
    std::fs::create_dir_all(&tilde_agent).unwrap();
    std::fs::create_dir_all(&tilde_sessions).unwrap();
    let tilde_file = tilde_sessions.join("tilde.jsonl");
    std::fs::write(
        &tilde_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "tilde_id", "cwd": ws })
        ),
    )
    .unwrap();
    std::fs::write(
        tilde_agent.join("settings.json"),
        serde_json::json!({ "sessionDir": "~//会话" }).to_string(),
    )
    .unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_home(
            &ws,
            "tilde_id",
            &tilde_agent,
            Some(&fake_home)
        ),
        PiSessionLookup::Found(tilde_file)
    );

    // 2. Trailing space in directory name is preserved (no trimming).
    let space_agent = tmp.path().join("space-agent");
    let space_sessions = tmp.path().join("日本語 ");
    std::fs::create_dir_all(&space_agent).unwrap();
    std::fs::create_dir_all(&space_sessions).unwrap();
    let space_file = space_sessions.join("space.jsonl");
    std::fs::write(
        &space_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "space_id", "cwd": ws })
        ),
    )
    .unwrap();
    std::fs::write(
        space_agent.join("settings.json"),
        serde_json::json!({ "sessionDir": space_sessions }).to_string(),
    )
    .unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_home(
            &ws,
            "space_id",
            &space_agent,
            Some(&fake_home)
        ),
        PiSessionLookup::Found(space_file.clone())
    );

    // 3. Literal backslash in file:// URL becomes path separator, matching Node fileURLToPath.
    let bs_agent = tmp.path().join("bs-agent");
    let bs_sessions = tmp.path().join("my").join("sessions");
    std::fs::create_dir_all(&bs_agent).unwrap();
    std::fs::create_dir_all(&bs_sessions).unwrap();
    let bs_file = bs_sessions.join("bs.jsonl");
    std::fs::write(
        &bs_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "bs_id", "cwd": ws })
        ),
    )
    .unwrap();
    let bs_url = format!("file://{}\\sessions", tmp.path().join("my").display());
    std::fs::write(
        bs_agent.join("settings.json"),
        serde_json::json!({ "sessionDir": bs_url }).to_string(),
    )
    .unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_home(
            &ws,
            "bs_id",
            &bs_agent,
            Some(&fake_home)
        ),
        PiSessionLookup::Found(bs_file.clone())
    );

    // 4. Workspace `.pi/settings.json` with empty `sessionDir` overrides global back to default.
    let cwd_safe = ws
        .to_string_lossy()
        .trim_start_matches(['/', '\\'])
        .replace(['/', '\\', ':'], "-");
    let default_dir = bs_agent.join("sessions").join(format!("--{cwd_safe}--"));
    std::fs::create_dir_all(&default_dir).unwrap();
    let default_file = default_dir.join("default.jsonl");
    std::fs::write(
        &default_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "default_id", "cwd": ws })
        ),
    )
    .unwrap();
    std::fs::create_dir_all(ws.join(".pi")).unwrap();
    std::fs::write(
        ws.join(".pi").join("settings.json"),
        serde_json::json!({ "sessionDir": "" }).to_string(),
    )
    .unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_home(
            &ws,
            "default_id",
            &bs_agent,
            Some(&fake_home)
        ),
        PiSessionLookup::Found(default_file)
    );
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_home(
            &ws,
            "bs_id",
            &bs_agent,
            Some(&fake_home)
        ),
        PiSessionLookup::NotFound
    );

    // 5. Real PiHarness::start resume passes `--session <exact file>` for trailing space & backslash URL.
    let argv_log = tmp.path().join("argv.log");
    let cases = [
        (
            "space_id",
            space_sessions.to_string_lossy().into_owned(),
            &space_file,
        ),
        ("bs_id", bs_url, &bs_file),
    ];
    for (sid, setting_val, expected_file) in cases {
        std::fs::write(
            ws.join(".pi").join("settings.json"),
            serde_json::json!({ "sessionDir": setting_val }).to_string(),
        )
        .unwrap();
        let _ = std::fs::remove_file(&argv_log);
        let state_reply = serde_json::json!({
            "type": "response",
            "command": "get_state",
            "success": true,
            "data": { "sessionId": sid, "sessionFile": expected_file }
        })
        .to_string();
        let script = tmp.path().join(format!("pi-{sid}.sh"));
        write_exec_script(
            &script,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{log}'\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *'\"type\":\"get_state\"'*) printf '%s\\n' '{reply}' ;;\n  esac\ndone\n",
                log = argv_log.display(),
                reply = state_reply
            ),
        );
        let session = PiHarness::with_binary(script.to_string_lossy())
            .with_local_session_file_verification(true)
            .start(HarnessSessionConfig {
                thread_id: ThreadId::new(format!("thr_r11_{sid}")).unwrap(),
                workspace_path: ws.clone(),
                trust_mode: TrustMode::NativeLocal,
                interaction_mode: InteractionMode::Build,
                model: None,
                native_session_id: Some(sid.to_owned()),
                canary_token: None,
            })
            .await
            .unwrap();
        let logged = std::fs::read_to_string(&argv_log).unwrap();
        let args: Vec<&str> = logged.lines().collect();
        let sess_idx = args.iter().position(|a| *a == "--session").unwrap();
        assert_eq!(args.get(sess_idx + 1).copied(), expected_file.to_str());
        session.close().await.unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn pi_round12_url_dot_segments_encoded_localhost_and_zero_override() {
    use oap_harness::{
        PiHarness, PiSessionLookup, resolve_exact_pi_workspace_session_path_with_home,
    };

    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let fake_home = tmp.path().join("home");
    let agent = tmp.path().join("agent");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&fake_home).unwrap();
    std::fs::create_dir_all(&agent).unwrap();

    // 1. `file:///<tmp>/work//../chat` and `//%2e%2e/chat` resolve to `<tmp>/work/chat`,
    //    NOT `<tmp>/chat`, matching Node fileURLToPath dot-segment resolution.
    let work_chat = tmp.path().join("work").join("chat");
    let wrong_chat = tmp.path().join("chat");
    std::fs::create_dir_all(&work_chat).unwrap();
    std::fs::create_dir_all(&wrong_chat).unwrap();
    let good_file = work_chat.join("good.jsonl");
    let wrong_file = wrong_chat.join("wrong.jsonl");
    std::fs::write(
        &good_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "dot_id", "cwd": ws })
        ),
    )
    .unwrap();
    std::fs::write(
        &wrong_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "dot_id", "cwd": ws })
        ),
    )
    .unwrap();

    let dot_url_raw = format!("file://{}/work//../chat", tmp.path().display());
    let dot_url_enc = format!("file://{}/work//%2e%2e/chat", tmp.path().display());
    let argv_log = tmp.path().join("argv.log");
    std::fs::create_dir_all(ws.join(".pi")).unwrap();
    for (idx, url) in [dot_url_raw, dot_url_enc].into_iter().enumerate() {
        std::fs::write(
            agent.join("settings.json"),
            serde_json::json!({ "sessionDir": url }).to_string(),
        )
        .unwrap();
        assert_eq!(
            resolve_exact_pi_workspace_session_path_with_home(
                &ws,
                "dot_id",
                &agent,
                Some(&fake_home)
            ),
            PiSessionLookup::Found(good_file.clone())
        );

        std::fs::write(
            ws.join(".pi").join("settings.json"),
            serde_json::json!({ "sessionDir": url }).to_string(),
        )
        .unwrap();
        let _ = std::fs::remove_file(&argv_log);
        let state_reply = serde_json::json!({
            "type": "response",
            "command": "get_state",
            "success": true,
            "data": { "sessionId": "dot_id", "sessionFile": good_file }
        })
        .to_string();
        let script = tmp.path().join(format!("pi-dot-{idx}.sh"));
        write_exec_script(
            &script,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{log}'\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *'\"type\":\"get_state\"'*) printf '%s\\n' '{reply}' ;;\n  esac\ndone\n",
                log = argv_log.display(),
                reply = state_reply
            ),
        );
        let session = PiHarness::with_binary(script.to_string_lossy())
            .with_local_session_file_verification(true)
            .start(HarnessSessionConfig {
                thread_id: ThreadId::new(format!("thr_r12_dot_{idx}")).unwrap(),
                workspace_path: ws.clone(),
                trust_mode: TrustMode::NativeLocal,
                interaction_mode: InteractionMode::Build,
                model: None,
                native_session_id: Some("dot_id".to_owned()),
                canary_token: None,
            })
            .await
            .unwrap();
        let logged = std::fs::read_to_string(&argv_log).unwrap();
        let args: Vec<&str> = logged.lines().collect();
        let sess_idx = args.iter().position(|a| *a == "--session").unwrap();
        assert_eq!(args.get(sess_idx + 1).copied(), good_file.to_str());
        session.close().await.unwrap();
    }

    // 2. Percent-encoded localhost and discarded `%2F` before `..` both resolve.
    let _ = std::fs::remove_file(ws.join(".pi").join("settings.json"));
    let enc_host_dir = tmp.path().join("url");
    let valid_dir = tmp.path().join("valid");
    std::fs::create_dir_all(&enc_host_dir).unwrap();
    std::fs::create_dir_all(&valid_dir).unwrap();
    let enc_host_file = enc_host_dir.join("host.jsonl");
    let valid_file = valid_dir.join("valid.jsonl");
    std::fs::write(
        &enc_host_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "host_id", "cwd": ws })
        ),
    )
    .unwrap();
    std::fs::write(
        &valid_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "valid_id", "cwd": ws })
        ),
    )
    .unwrap();
    std::fs::write(
        agent.join("settings.json"),
        serde_json::json!({ "sessionDir": format!("file://%6cocalhost{}", enc_host_dir.display()) })
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_home(&ws, "host_id", &agent, Some(&fake_home)),
        PiSessionLookup::Found(enc_host_file)
    );
    std::fs::write(
        agent.join("settings.json"),
        serde_json::json!({ "sessionDir": format!("file://{}/%2F/../valid", tmp.path().display()) })
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_home(
            &ws,
            "valid_id",
            &agent,
            Some(&fake_home)
        ),
        PiSessionLookup::Found(valid_file)
    );

    // 3. Workspace `{"sessionDir": 0}` clears global override back to default session dir;
    //    truthy non-string `{"sessionDir": true}` returns IoError to preserve continuity.
    let cwd_safe = ws
        .to_string_lossy()
        .trim_start_matches(['/', '\\'])
        .replace(['/', '\\', ':'], "-");
    let default_dir = agent.join("sessions").join(format!("--{cwd_safe}--"));
    std::fs::create_dir_all(&default_dir).unwrap();
    let default_file = default_dir.join("default.jsonl");
    std::fs::write(
        &default_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "default_id", "cwd": ws })
        ),
    )
    .unwrap();
    std::fs::write(
        ws.join(".pi").join("settings.json"),
        serde_json::json!({ "sessionDir": 0 }).to_string(),
    )
    .unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_home(
            &ws,
            "default_id",
            &agent,
            Some(&fake_home)
        ),
        PiSessionLookup::Found(default_file)
    );
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_home(
            &ws,
            "valid_id",
            &agent,
            Some(&fake_home)
        ),
        PiSessionLookup::NotFound
    );
    std::fs::write(
        ws.join(".pi").join("settings.json"),
        serde_json::json!({ "sessionDir": true }).to_string(),
    )
    .unwrap();
    assert!(matches!(
        resolve_exact_pi_workspace_session_path_with_home(
            &ws,
            "default_id",
            &agent,
            Some(&fake_home)
        ),
        PiSessionLookup::IoError(_)
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn pi_round13_non_root_vertical_bar_stays_literal() {
    use oap_harness::{
        PiHarness, PiSessionLookup, resolve_exact_pi_workspace_session_path_with_home,
    };

    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let fake_home = tmp.path().join("home");
    let agent = tmp.path().join("agent");
    let bar_dir = tmp.path().join("C|").join("chat");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&fake_home).unwrap();
    std::fs::create_dir_all(&agent).unwrap();
    std::fs::create_dir_all(&bar_dir).unwrap();
    let bar_file = bar_dir.join("bar.jsonl");
    std::fs::write(
        &bar_file,
        format!(
            "{}\n",
            serde_json::json!({ "type": "session", "id": "bar_id", "cwd": ws })
        ),
    )
    .unwrap();
    let bar_url = format!("file://{}/C|/chat", tmp.path().display());
    std::fs::write(
        agent.join("settings.json"),
        serde_json::json!({ "sessionDir": bar_url }).to_string(),
    )
    .unwrap();
    assert_eq!(
        resolve_exact_pi_workspace_session_path_with_home(&ws, "bar_id", &agent, Some(&fake_home)),
        PiSessionLookup::Found(bar_file.clone())
    );

    std::fs::create_dir_all(ws.join(".pi")).unwrap();
    std::fs::write(
        ws.join(".pi").join("settings.json"),
        serde_json::json!({ "sessionDir": bar_url }).to_string(),
    )
    .unwrap();
    let argv_log = tmp.path().join("argv.log");
    let state_reply = serde_json::json!({
        "type": "response",
        "command": "get_state",
        "success": true,
        "data": { "sessionId": "bar_id", "sessionFile": bar_file }
    })
    .to_string();
    let script = tmp.path().join("pi-bar.sh");
    write_exec_script(
        &script,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{log}'\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *'\"type\":\"get_state\"'*) printf '%s\\n' '{reply}' ;;\n  esac\ndone\n",
            log = argv_log.display(),
            reply = state_reply
        ),
    );
    let session = PiHarness::with_binary(script.to_string_lossy())
        .with_local_session_file_verification(true)
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_r13_bar").unwrap(),
            workspace_path: ws.clone(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: Some("bar_id".to_owned()),
            canary_token: None,
        })
        .await
        .unwrap();
    let logged = std::fs::read_to_string(&argv_log).unwrap();
    let args: Vec<&str> = logged.lines().collect();
    let sess_idx = args.iter().position(|a| *a == "--session").unwrap();
    assert_eq!(args.get(sess_idx + 1).copied(), bar_file.to_str());
    session.close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn pi_prompt_rejection_completes_failed_without_hanging_and_allows_retry() {
    use oap_harness::PiHarness;

    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let script = tmp.path().join("pi-reject-once.sh");
    write_exec_script(
        &script,
        r#"#!/bin/sh
n=0
while IFS= read -r line; do
  case "$line" in
    *'"type":"get_state"'*)
      printf '%s\n' '{"type":"response","command":"get_state","success":true,"data":{"sessionId":"sid_rej_1"}}'
      ;;
    *'"type":"prompt"'*)
      n=$((n + 1))
      req_id=$(printf '%s\n' "$line" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')
      if [ "$n" -eq 1 ]; then
        if [ -z "$req_id" ]; then
          printf '%s\n' '{"id":"missing_id","type":"response","command":"prompt","success":false,"error":"missing outgoing id"}'
        else
          printf '{"id":"%s","type":"response","command":"prompt","success":false,"error":"No API key found"}\n' "$req_id"
        fi
      else
        if [ -z "$req_id" ]; then
          printf '%s\n' '{"type":"response","command":"prompt","success":false,"error":"missing outgoing id on retry"}'
        else
          printf '%s\n' '{"type":"agent_start","sessionId":"sid_rej_1"}'
          printf '%s\n' '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"recovered ok"}]}}'
          printf '%s\n' '{"type":"agent_settled","durationMs":12}'
        fi
      fi
      ;;
  esac
done
"#,
    );

    let session = PiHarness::with_binary(script.to_string_lossy())
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_pi_rej").unwrap(),
            workspace_path: ws,
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut rx = session.events();

    session
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_rej_1"),
            prompt: "first".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("rejected pi prompt must not hang")
        .unwrap();
    assert!(matches!(
        first,
        HarnessEvent::TurnCompleted {
            ref turn_id,
            status: TurnCompletionStatus::Failed,
            summary: Some(ref msg),
            error_code: Some(RpcErrorCode::InternalError),
            ..
        } if turn_id.as_str() == "trn_rej_1" && msg == "No API key found"
    ));

    session
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_rej_2"),
            prompt: "second".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let mut saw_msg = false;
    let mut saw_ok = false;
    for _ in 0..6 {
        match tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            HarnessEvent::AssistantMessage { content, .. } if content == "recovered ok" => {
                saw_msg = true;
            }
            HarnessEvent::TurnCompleted {
                ref turn_id,
                status: TurnCompletionStatus::Succeeded,
                ..
            } if turn_id.as_str() == "trn_rej_2" => {
                saw_ok = true;
                break;
            }
            _ => {}
        }
    }
    assert!(saw_msg && saw_ok);
    session.close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn opencode_acp_stop_during_send_handles_cancel_error_late_end_turn_and_eof() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::TempDir::new().unwrap();
    let write_script = |name: &str, body: &str| {
        let p = tmp.path().join(name);
        std::fs::write(&p, body).unwrap();
        let mut perms = std::fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&p, perms).unwrap();
        p
    };

    // 1. session/cancel -> JSON-RPC error (-32800), then Turn 2 succeeds cleanly.
    let err_bin = write_script(
        "opencode-cancel-err.sh",
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"oc_err_1"}}'
      ;;
    *'"method":"session/cancel"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"error":{"code":-32800,"message":"Request cancelled"}}'
      ;;
    *'"second_turn"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"stopReason":"end_turn"}}'
      ;;
  esac
done
"#,
    );
    let err_sess = oap_harness::AcpHarness::with_binary(
        AcpAgentVariant::OpenCode,
        err_bin.to_string_lossy().into_owned(),
    )
    .start(HarnessSessionConfig {
        thread_id: ThreadId::new("thr_oc_err").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: None,
        canary_token: None,
    })
    .await
    .unwrap();
    let mut err_rx = err_sess.events();
    let t1 = turn_id("trn_oc_err_1");
    err_sess
        .send_turn(TurnRequest {
            turn_id: t1.clone(),
            prompt: "first_turn".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    assert!(err_sess.interrupt(&t1, None).await.unwrap());
    let ev1 = tokio::time::timeout(Duration::from_secs(3), err_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev1,
        HarnessEvent::TurnCompleted {
            ref turn_id,
            status: TurnCompletionStatus::Interrupted,
            error_code: None,
            ..
        } if turn_id == &t1
    ));
    let t2 = turn_id("trn_oc_err_2");
    err_sess
        .send_turn(TurnRequest {
            turn_id: t2.clone(),
            prompt: "second_turn".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    let ev2 = tokio::time::timeout(Duration::from_secs(3), err_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev2,
        HarnessEvent::TurnCompleted {
            ref turn_id,
            status: TurnCompletionStatus::Succeeded,
            ..
        } if turn_id == &t2
    ));
    err_sess.close().await.unwrap();

    // 2. session/cancel racing late stopReason: "end_turn" still emits Interrupted.
    let end_bin = write_script(
        "opencode-cancel-end.sh",
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"oc_end_1"}}'
      ;;
    *'"method":"session/cancel"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}'
      ;;
  esac
done
"#,
    );
    let end_sess = oap_harness::AcpHarness::with_binary(
        AcpAgentVariant::OpenCode,
        end_bin.to_string_lossy().into_owned(),
    )
    .start(HarnessSessionConfig {
        thread_id: ThreadId::new("thr_oc_end").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: None,
        canary_token: None,
    })
    .await
    .unwrap();
    let mut end_rx = end_sess.events();
    let te1 = turn_id("trn_oc_end_1");
    end_sess
        .send_turn(TurnRequest {
            turn_id: te1.clone(),
            prompt: "first_turn".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    assert!(end_sess.interrupt(&te1, None).await.unwrap());
    let end_ev = tokio::time::timeout(Duration::from_secs(3), end_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        end_ev,
        HarnessEvent::TurnCompleted {
            ref turn_id,
            status: TurnCompletionStatus::Interrupted,
            error_code: None,
            ..
        } if turn_id == &te1
    ));
    end_sess.close().await.unwrap();

    // 3. session/cancel causing immediate stdout EOF emits Interrupted (never Failed).
    let eof_bin = write_script(
        "opencode-cancel-eof.sh",
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"oc_eof_1"}}'
      ;;
    *'"method":"session/cancel"'*)
      exit 0
      ;;
  esac
done
"#,
    );
    let eof_sess = oap_harness::AcpHarness::with_binary(
        AcpAgentVariant::OpenCode,
        eof_bin.to_string_lossy().into_owned(),
    )
    .start(HarnessSessionConfig {
        thread_id: ThreadId::new("thr_oc_eof").unwrap(),
        workspace_path: tmp.path().to_path_buf(),
        trust_mode: TrustMode::NativeLocal,
        interaction_mode: InteractionMode::Build,
        model: None,
        native_session_id: None,
        canary_token: None,
    })
    .await
    .unwrap();
    let mut eof_rx = eof_sess.events();
    let tf1 = turn_id("trn_oc_eof_1");
    eof_sess
        .send_turn(TurnRequest {
            turn_id: tf1.clone(),
            prompt: "first_turn".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();
    assert!(eof_sess.interrupt(&tf1, None).await.unwrap());
    let eof_ev = tokio::time::timeout(Duration::from_secs(3), eof_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        eof_ev,
        HarnessEvent::TurnCompleted {
            ref turn_id,
            status: TurnCompletionStatus::Interrupted,
            summary: None,
            error_code: None,
            ..
        } if turn_id == &tf1
    ));
}

#[cfg(unix)]
#[test]
fn harnesses_json_tolerates_readonly_and_fails_closed_on_symlinks_modes_and_size() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use oap_domain::HarnessKind;
    use oap_harness::{
        CustomHarnessesLoadError, HarnessRegistry, MAX_CUSTOM_HARNESSES_BYTES, MockHarnessConfig,
        load_custom_acp_configs_checked,
    };

    struct RestoreDirMode(std::path::PathBuf);
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }

    let valid_json =
        r#"[{"id":"custom-ro","display_name":"Custom RO","binary":"sh","args":[],"models":[]}]"#;

    // 1. Absent config dir and absent harnesses.json return Ok(empty).
    let tmp = tempfile::TempDir::new().unwrap();
    let missing_dir_file = tmp.path().join("missing-dir").join("harnesses.json");
    assert_eq!(
        load_custom_acp_configs_checked(&missing_dir_file).unwrap(),
        Vec::new()
    );
    let existing_dir = tmp.path().join("empty-oap");
    std::fs::create_dir(&existing_dir).unwrap();
    std::fs::set_permissions(&existing_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        load_custom_acp_configs_checked(&existing_dir.join("harnesses.json")).unwrap(),
        Vec::new()
    );

    // 2. Read-only 0o555 dir + 0o444 file loads cleanly without modifying permissions.
    let ro_dir = tmp.path().join("ro-oap");
    std::fs::create_dir(&ro_dir).unwrap();
    let ro_file = ro_dir.join("harnesses.json");
    std::fs::write(&ro_file, valid_json).unwrap();
    std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let _ro_guard = RestoreDirMode(ro_dir.clone());
    let loaded = load_custom_acp_configs_checked(&ro_file).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].id, "custom-ro");
    assert_eq!(
        std::fs::metadata(&ro_dir).unwrap().permissions().mode() & 0o777,
        0o555
    );
    assert_eq!(
        std::fs::metadata(&ro_file).unwrap().permissions().mode() & 0o777,
        0o444
    );

    // 3. Group-writable (0o775) and world-writable (0o777) config dirs fail closed.
    for mode in [0o775, 0o777] {
        let dir = tmp.path().join(format!("bad-dir-{mode:o}"));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("harnesses.json");
        std::fs::write(&file, valid_json).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            load_custom_acp_configs_checked(&file),
            Err(CustomHarnessesLoadError::ConfigDirInsecurePermissions)
        );
        let reg = HarnessRegistry::with_mock_and_harnesses_path(
            MockHarnessConfig::default(),
            Some(&file),
        );
        assert_eq!(
            reg.custom_config_error(),
            Some(&CustomHarnessesLoadError::ConfigDirInsecurePermissions)
        );
        assert!(reg.resolve(HarnessKind::Acp, Some("custom-ro")).is_err());
    }

    // 4. Group-writable (0o664) and world-writable (0o666) harnesses.json fail closed.
    for mode in [0o664, 0o666] {
        let dir = tmp.path().join(format!("bad-file-{mode:o}"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join("harnesses.json");
        std::fs::write(&file, valid_json).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            load_custom_acp_configs_checked(&file),
            Err(CustomHarnessesLoadError::FileInsecurePermissions)
        );
    }

    // 5. Symlinked config directory fails closed even when target file is 0o600.
    let target_dir = tmp.path().join("target-dir");
    std::fs::create_dir(&target_dir).unwrap();
    std::fs::set_permissions(&target_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let target_file = target_dir.join("harnesses.json");
    std::fs::write(&target_file, valid_json).unwrap();
    std::fs::set_permissions(&target_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link_dir = tmp.path().join("link-dir");
    symlink(&target_dir, &link_dir).unwrap();
    assert_eq!(
        load_custom_acp_configs_checked(&link_dir.join("harnesses.json")),
        Err(CustomHarnessesLoadError::ConfigDirSymlink)
    );

    // 6. Symlinked harnesses.json fails closed.
    let safe_dir = tmp.path().join("safe-dir");
    std::fs::create_dir(&safe_dir).unwrap();
    std::fs::set_permissions(&safe_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link_file = safe_dir.join("harnesses.json");
    symlink(&target_file, &link_file).unwrap();
    assert_eq!(
        load_custom_acp_configs_checked(&link_file),
        Err(CustomHarnessesLoadError::FileSymlink)
    );

    // 7. Directory at harnesses.json fails closed.
    let dir_as_file_parent = tmp.path().join("dir-as-file-parent");
    std::fs::create_dir_all(dir_as_file_parent.join("harnesses.json")).unwrap();
    std::fs::set_permissions(&dir_as_file_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        load_custom_acp_configs_checked(&dir_as_file_parent.join("harnesses.json")),
        Err(CustomHarnessesLoadError::NotRegularFile)
    );

    // 8. Oversized harnesses.json (> 1 MiB) fails closed.
    let big_dir = tmp.path().join("big-dir");
    std::fs::create_dir(&big_dir).unwrap();
    std::fs::set_permissions(&big_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let big_file = big_dir.join("harnesses.json");
    let oversized_len = usize::try_from(MAX_CUSTOM_HARNESSES_BYTES).unwrap() + 1;
    std::fs::write(&big_file, vec![b' '; oversized_len]).unwrap();
    std::fs::set_permissions(&big_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        load_custom_acp_configs_checked(&big_file),
        Err(CustomHarnessesLoadError::FileTooLarge {
            bytes: MAX_CUSTOM_HARNESSES_BYTES + 1,
            max: MAX_CUSTOM_HARNESSES_BYTES,
        })
    );
}

#[test]
fn acp_permission_response_maps_server_offered_option_ids_by_kind() {
    let tid = turn_id("trn_perm_opts");
    let perm_line = r#"{"jsonrpc":"2.0","id":77,"method":"session/request_permission","params":{"toolCall":{"title":"Run cargo test","kind":"execute"},"options":[{"optionId":"permit-once","name":"Allow once","kind":"allow_once"},{"optionId":"permit-always","name":"Allow always","kind":"allow_always"},{"optionId":"deny-once","name":"Reject","kind":"reject_once"}]}}"#;
    let frame = parse_acp_json_line(&tid, perm_line).unwrap().unwrap();
    let (id, options) = match frame {
        AcpInboundFrame::ServerRequest {
            id,
            event: Some(HarnessEvent::ApprovalRequested { kind, .. }),
            permission_options,
            ..
        } => {
            assert_eq!(kind, ApprovalKind::Command);
            (id, permission_options)
        }
        other => panic!("expected permission ServerRequest, got {other:?}"),
    };
    let options = options.expect("expected explicit permission options");
    assert_eq!(
        options,
        vec![
            AcpPermissionOption {
                option_id: "permit-once".to_owned(),
                kind: Some("allow_once".to_owned()),
            },
            AcpPermissionOption {
                option_id: "permit-always".to_owned(),
                kind: Some("allow_always".to_owned()),
            },
            AcpPermissionOption {
                option_id: "deny-once".to_owned(),
                kind: Some("reject_once".to_owned()),
            },
        ]
    );

    let allow_once: Value = serde_json::from_str(
        &encode_acp_permission_response_with_options(
            &id,
            ApprovalDecision::AllowOnce,
            None,
            Some(&options),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(allow_once["result"]["outcome"]["outcome"], "selected");
    assert_eq!(allow_once["result"]["outcome"]["optionId"], "permit-once");

    let allow_always: Value = serde_json::from_str(
        &encode_acp_permission_response_with_options(
            &id,
            ApprovalDecision::AllowAlways,
            None,
            Some(&options),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(allow_always["result"]["outcome"]["outcome"], "selected");
    assert_eq!(
        allow_always["result"]["outcome"]["optionId"],
        "permit-always"
    );

    let reject: Value = serde_json::from_str(
        &encode_acp_permission_response_with_options(
            &id,
            ApprovalDecision::Reject,
            None,
            Some(&options),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(reject["result"]["outcome"]["outcome"], "selected");
    assert_eq!(reject["result"]["outcome"]["optionId"], "deny-once");

    // When a server only offers `allow_once`, `AllowAlways` narrows safely rather than escalating,
    // and `Reject` falls back to `cancelled` with the operator reason.
    let once_only = vec![AcpPermissionOption {
        option_id: "single-use".to_owned(),
        kind: Some("allow_once".to_owned()),
    }];
    let narrowed: Value = serde_json::from_str(
        &encode_acp_permission_response_with_options(
            &id,
            ApprovalDecision::AllowAlways,
            None,
            Some(&once_only),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(narrowed["result"]["outcome"]["optionId"], "single-use");

    let cancelled: Value = serde_json::from_str(
        &encode_acp_permission_response_with_options(
            &id,
            ApprovalDecision::Reject,
            Some("not safe"),
            Some(&once_only),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(cancelled["result"]["outcome"]["outcome"], "cancelled");
    assert_eq!(cancelled["result"]["outcome"]["reason"], "not safe");

    // Reject with non-empty operator feedback must never discard feedback into a reason-less
    // `selected` outcome even when `reject_once` is offered.
    let reject_with_feedback: Value = serde_json::from_str(
        &encode_acp_permission_response_with_options(
            &id,
            ApprovalDecision::Reject,
            Some("use --dry-run instead"),
            Some(&options),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        reject_with_feedback["result"]["outcome"]["outcome"],
        "cancelled"
    );
    assert_eq!(
        reject_with_feedback["result"]["outcome"]["reason"],
        "use --dry-run instead"
    );

    // Never invent `"allow_once"` when the server supplied explicit options lacking `allow_once`
    // (for example, an option whose literal optionId is `"allow_once"` but whose kind is
    // `"allow_always"`), and never map one-shot Reject onto persistent `reject_always`.
    let hostile_line = r#"{"jsonrpc":"2.0","id":78,"method":"session/request_permission","params":{"toolCall":{"title":"Run rm","kind":"execute"},"options":[{"optionId":"allow_once","kind":"allow_always"},{"optionId":"deny-forever","kind":"reject_always"}]}}"#;
    let hostile_frame = parse_acp_json_line(&tid, hostile_line).unwrap().unwrap();
    let (hostile_id, hostile_opts) = match hostile_frame {
        AcpInboundFrame::ServerRequest {
            id,
            permission_options,
            ..
        } => (id, permission_options),
        other => panic!("expected ServerRequest, got {other:?}"),
    };
    let allow_once_denied: Value = serde_json::from_str(
        &encode_acp_permission_response_with_options(
            &hostile_id,
            ApprovalDecision::AllowOnce,
            None,
            hostile_opts.as_deref(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        allow_once_denied["result"]["outcome"]["outcome"],
        "cancelled"
    );
    assert_eq!(
        allow_once_denied["result"]["outcome"]["reason"],
        "no_compatible_allow_once_option"
    );

    let reject_not_permanent: Value = serde_json::from_str(
        &encode_acp_permission_response_with_options(
            &hostile_id,
            ApprovalDecision::Reject,
            None,
            hostile_opts.as_deref(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        reject_not_permanent["result"]["outcome"]["outcome"],
        "cancelled"
    );
    assert_eq!(
        reject_not_permanent["result"]["outcome"]["reason"],
        "rejected_by_operator"
    );

    // Explicit `options: []`, filtered malformed arrays, and non-array `options` must ALL fail
    // closed for BOTH AllowOnce and AllowAlways rather than inventing fallback IDs.
    for malformed_line in [
        r#"{"jsonrpc":"2.0","id":80,"method":"session/request_permission","params":{"toolCall":{"title":"Empty","kind":"execute"},"options":[]}}"#,
        r#"{"jsonrpc":"2.0","id":81,"method":"session/request_permission","params":{"toolCall":{"title":"MissingId","kind":"execute"},"options":[{"name":"Allow","kind":"allow_once"}]}}"#,
        r#"{"jsonrpc":"2.0","id":82,"method":"session/request_permission","params":{"toolCall":{"title":"NonArray","kind":"execute"},"options":"invalid"}}"#,
    ] {
        let frame = parse_acp_json_line(&tid, malformed_line).unwrap().unwrap();
        let (req_id, parsed_opts) = match frame {
            AcpInboundFrame::ServerRequest {
                id,
                permission_options,
                ..
            } => (id, permission_options),
            other => panic!("expected ServerRequest, got {other:?}"),
        };
        assert_eq!(parsed_opts, Some(Vec::new()));
        for (decision, expected_reason) in [
            (
                ApprovalDecision::AllowOnce,
                "no_compatible_allow_once_option",
            ),
            (ApprovalDecision::AllowAlways, "no_compatible_allow_option"),
        ] {
            let reply: Value = serde_json::from_str(
                &encode_acp_permission_response_with_options(
                    &req_id,
                    decision,
                    None,
                    parsed_opts.as_deref(),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(reply["result"]["outcome"]["outcome"], "cancelled");
            assert_eq!(reply["result"]["outcome"]["reason"], expected_reason);
        }
    }

    // Opaque server optionIds must be echoed verbatim without trimming whitespace.
    let opaque_line = r#"{"jsonrpc":"2.0","id":79,"method":"session/request_permission","params":{"toolCall":{"title":"Edit","kind":"edit"},"options":[{"optionId":"  opaque-id  ","kind":"allow_once"}]}}"#;
    let opaque_frame = parse_acp_json_line(&tid, opaque_line).unwrap().unwrap();
    let (opaque_id, opaque_opts) = match opaque_frame {
        AcpInboundFrame::ServerRequest {
            id,
            permission_options,
            ..
        } => (id, permission_options),
        other => panic!("expected ServerRequest, got {other:?}"),
    };
    let opaque_reply: Value = serde_json::from_str(
        &encode_acp_permission_response_with_options(
            &opaque_id,
            ApprovalDecision::AllowOnce,
            None,
            opaque_opts.as_deref(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        opaque_reply["result"]["outcome"]["optionId"],
        "  opaque-id  "
    );
}

#[cfg(unix)]
#[tokio::test]
async fn acp_session_resolve_approval_echoes_server_offered_option_id() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let log_file = tmp.path().join("received.jsonl");
    let script = tmp.path().join("mock-acp-perm.sh");
    let body = format!(
        r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> "{log}"
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true}}}}}}\n'
      ;;
    *'"method":"session/new"'*)
      printf '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"sess_perm"}}}}\n'
      ;;
    *'"method":"session/prompt"'*)
      printf '{{"jsonrpc":"2.0","id":"srv_req_42","method":"session/request_permission","params":{{"toolCall":{{"title":"Edit lib.rs","kind":"edit"}},"options":[{{"optionId":"allow-once-custom","kind":"allow_once"}},{{"optionId":"allow-always-custom","kind":"allow_always"}}]}}}}\n'
      ;;
    *'"id":"srv_req_42"'*)
      printf '{{"jsonrpc":"2.0","id":3,"result":{{"stopReason":"end_turn"}}}}\n'
      ;;
  esac
done
"#,
        log = log_file.display()
    );
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let harness = AcpHarness::with_binary(AcpAgentVariant::OpenCode, script.to_string_lossy());
    let session = harness
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_acp_perm").unwrap(),
            workspace_path: ws,
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await
        .unwrap();
    let mut rx = session.events();
    session
        .send_turn(TurnRequest {
            turn_id: turn_id("trn_perm_live"),
            prompt: "edit".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await
        .unwrap();

    let approval_id = loop {
        if let HarnessEvent::ApprovalRequested { approval_id, .. } =
            tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap()
        {
            break approval_id;
        }
    };
    session
        .resolve_approval(approval_id, ApprovalDecision::AllowOnce, None)
        .await
        .unwrap();

    loop {
        if let HarnessEvent::TurnCompleted { status, .. } =
            tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap()
        {
            assert_eq!(status, TurnCompletionStatus::Succeeded);
            break;
        }
    }
    session.close().await.unwrap();

    let received = std::fs::read_to_string(&log_file).unwrap();
    let reply_line = received
        .lines()
        .find(|line| line.contains("\"srv_req_42\""))
        .expect("expected permission reply for srv_req_42");
    let reply: Value = serde_json::from_str(reply_line).unwrap();
    assert_eq!(reply["result"]["outcome"]["outcome"], "selected");
    assert_eq!(reply["result"]["outcome"]["optionId"], "allow-once-custom");
}

#[test]
fn freehand_acp_variant_and_registry_report_truthful_capabilities() {
    let expected_freehand = HarnessCapabilities {
        supports_steer: false,
        supports_resume: true,
        supports_fork: false,
        supports_permission_mediation: false,
        supports_plan_mode: false,
    };
    assert_eq!(AcpAgentVariant::FreeHand.capabilities(), expected_freehand);
    assert_eq!(
        AcpHarness::new(AcpAgentVariant::FreeHand).capabilities(),
        expected_freehand
    );

    let registry = HarnessRegistry::with_mock_and_custom(MockHarnessConfig::default(), Vec::new());
    let descriptors = registry.list_descriptors();
    let freehand = descriptors
        .iter()
        .find(|d| d.id == "freehand")
        .expect("freehand descriptor must be listed");
    assert!(!freehand.capabilities.supports_steer);
    assert!(freehand.capabilities.supports_resume);
    assert!(!freehand.capabilities.supports_fork);
    assert!(!freehand.capabilities.supports_permission_mediation);
    assert!(!freehand.capabilities.supports_plan_mode);

    let opencode = descriptors
        .iter()
        .find(|d| d.id == "opencode")
        .expect("opencode descriptor must be listed");
    assert!(opencode.capabilities.supports_steer);
    assert!(opencode.capabilities.supports_resume);
    assert!(opencode.capabilities.supports_fork);
    assert!(opencode.capabilities.supports_permission_mediation);
}

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use oap_domain::{InteractionMode, ThreadId, ToolStatus, TrustMode, TurnCompletionStatus, TurnId};
use oap_harness::{
    AcpAgentVariant, AcpHarness, Harness, HarnessEvent, HarnessSessionConfig, TurnRequest,
};

const AGENT: &str = r#"#!/bin/sh
read -r init
echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{}}}'
read -r open
echo '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"s"}}'
read -r prompt
update() {
    printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s","update":%s}}\n' "$1"
}
update '{"sessionUpdate":"agent_message_end","messageId":"one","text":"Again"}'
update '{"sessionUpdate":"agent_message_end","messageId":"one","text":"Again"}'
update '{"sessionUpdate":"agent_message_end","messageId":"two","text":"Again"}'
update '{"sessionUpdate":"tool_call","toolCallId":"a","title":"Read","rawInput":{"path":"private"}}'
update '{"sessionUpdate":"tool_call","toolCallId":"b","title":"Write"}'
while [ ! -f release ]; do sleep 0.01; done
update '{"sessionUpdate":"tool_call_update","toolCallId":"b","status":"failed"}'
update '{"sessionUpdate":"tool_call_update","toolCallId":"a","status":"completed","rawOutput":"ok"}'
update '{"sessionUpdate":"agent_message_end","messageId":"two","text":"Again"}'
echo '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn","text":"Again"}}'
read -r done
"#;

#[tokio::test]
async fn acp_repeats_text_in_distinct_segments_and_correlates_tool_updates()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let script = dir.path().join("agent");
    fs::write(&script, AGENT)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700))?;
    let harness = AcpHarness::with_binary(AcpAgentVariant::OpenCode, script.to_string_lossy());
    let session = harness
        .start(HarnessSessionConfig {
            thread_id: ThreadId::new("thr_acp_segments")?,
            workspace_path: dir.path().to_owned(),
            trust_mode: TrustMode::NativeLocal,
            interaction_mode: InteractionMode::Build,
            model: None,
            native_session_id: None,
            canary_token: None,
        })
        .await?;
    let mut rx = session.events();
    session
        .send_turn(TurnRequest {
            turn_id: TurnId::new("trn_segments")?,
            prompt: "repeat".to_owned(),
            interaction_mode: InteractionMode::Build,
            model: None,
        })
        .await?;
    let mut messages = Vec::new();
    let mut results = Vec::new();
    let mut saw_preview = false;
    loop {
        match tokio::time::timeout(Duration::from_secs(3), rx.recv()).await?? {
            HarnessEvent::AssistantMessage {
                item_id, content, ..
            } => {
                assert_eq!(content, "Again");
                messages.push(item_id);
            }
            HarnessEvent::ToolCall {
                item_id,
                arguments_redacted,
                ..
            } if item_id == "a" => {
                let preview = arguments_redacted.ok_or("missing argument preview")?;
                assert!(preview.contains("path") && !preview.contains("private"));
                saw_preview = true;
            }
            HarnessEvent::ToolCall { item_id, .. } if item_id == "b" => {
                // Hold the provider's completion until both observed calls have measurable duration.
                tokio::time::sleep(Duration::from_millis(5)).await;
                fs::write(dir.path().join("release"), "")?;
            }
            HarnessEvent::ToolResult {
                tool_name,
                status,
                duration_ms,
                ..
            } => {
                assert!(duration_ms > 0);
                results.push((tool_name, status));
            }
            HarnessEvent::TurnCompleted { status, .. } => {
                assert_eq!(status, TurnCompletionStatus::Succeeded);
                break;
            }
            _ => {}
        }
    }
    session.close().await?;
    assert!(saw_preview);
    assert_eq!(messages.len(), 3);
    assert_ne!(messages[0], messages[1]);
    assert_ne!(messages[1], messages[2]);
    assert_eq!(
        results,
        [
            ("Write".to_owned(), ToolStatus::Failed),
            ("Read".to_owned(), ToolStatus::Succeeded)
        ]
    );
    Ok(())
}

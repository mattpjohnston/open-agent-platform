use oap_domain::{ToolStatus, TurnId};
use oap_harness::{CodexInboundFrame, HarnessEvent, parse_codex_line};
use serde_json::{Value, json};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn events(method: &str, item: &Value) -> TestResult<Vec<HarnessEvent>> {
    let frame = json!({
        "method": method,
        "params": {
            "threadId": "thread-1", "turnId": "turn-1", "item": item,
            "status": "completed", "durationMs": 1, "itemId": "wrong"
        }
    });
    let Some(CodexInboundFrame::Notification { events, .. }) =
        parse_codex_line(&TurnId::new("trn_codex")?, &frame.to_string())?
    else {
        return Err("missing Codex notification".into());
    };
    Ok(events)
}

#[test]
fn codex_completed_messages_are_prose_and_non_tools_are_skipped() -> TestResult<()> {
    let reply = json!({"id":"msg1", "type":"agentMessage", "text":"All done."});
    assert_eq!(events("item/started", &reply)?, Vec::new());
    assert!(matches!(
        events("item/completed", &reply)?.as_slice(),
        [HarnessEvent::AssistantMessage { item_id, content, .. }]
            if item_id == "msg1" && content == "All done."
    ));
    for kind in ["userMessage", "reasoning", "plan", "unknown"] {
        let item = json!({"id":"item1", "type":kind});
        for method in ["item/started", "item/completed"] {
            assert_eq!(events(method, &item)?, Vec::new());
        }
    }
    Ok(())
}

#[test]
fn codex_tools_use_nested_command_result_and_never_infer_success_on_error() -> TestResult<()> {
    let mut item = json!({
        "type":"commandExecution", "id":"cmd1", "command":"false", "cwd":"/workspace",
        "status":"inProgress", "processId":"p1", "commandActions":[],
        "aggregatedOutput":null, "exitCode":null, "durationMs":null
    });
    assert!(matches!(
        events("item/started", &item)?.as_slice(),
        [HarnessEvent::ToolCall { item_id, summary, .. }]
            if item_id == "cmd1" && summary == "false"
    ));
    item["durationMs"] = json!(321);
    item["aggregatedOutput"] = json!("failed output");
    for (raw, exit, expected) in [
        ("failed", 0, ToolStatus::Failed),
        ("declined", 1, ToolStatus::Blocked),
        ("completed", 1, ToolStatus::Failed),
        ("unknown", 0, ToolStatus::Failed),
        ("completed", 0, ToolStatus::Succeeded),
    ] {
        item["status"] = json!(raw);
        item["exitCode"] = json!(exit);
        assert!(matches!(
            events("item/completed", &item)?.as_slice(),
            [HarnessEvent::ToolResult {
                item_id, status, duration_ms: 321, output_preview: Some(text), summary, ..
            }] if *status == expected && item_id == "cmd1"
                && text == "failed output" && summary == "false"
        ));
    }
    item["aggregatedOutput"] = Value::Null;
    item["output"] = json!("fallback");
    assert!(matches!(
        events("item/completed", &item)?.as_slice(),
        [HarnessEvent::ToolResult { output_preview: Some(text), .. }] if text == "fallback"
    ));
    Ok(())
}

use std::collections::HashMap;
use std::time::Instant;

use serde_json::Value;

use crate::HarnessEvent;

/// Tool IDs can be interleaved and reused in later turns.
#[derive(Debug, Default)]
pub(crate) struct ToolCalls {
    active: HashMap<String, (String, Instant)>,
}

impl ToolCalls {
    pub(crate) fn observe(&mut self, event: &mut HarnessEvent) {
        match event {
            HarnessEvent::ToolCall {
                item_id, tool_name, ..
            } => {
                self.active
                    .insert(item_id.clone(), (tool_name.clone(), Instant::now()));
            }
            HarnessEvent::ToolResult {
                item_id,
                tool_name,
                duration_ms,
                summary,
                status,
                ..
            } => {
                if let Some((name, started)) = self.active.remove(item_id) {
                    *tool_name = name;
                    let outcome = match status {
                        oap_domain::ToolStatus::Succeeded => "succeeded",
                        oap_domain::ToolStatus::Failed => "failed",
                        oap_domain::ToolStatus::Blocked => "blocked",
                    };
                    *summary = format!("{tool_name} {outcome}");
                    if *duration_ms == 0 {
                        *duration_ms =
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    }
                }
            }
            HarnessEvent::TurnCompleted { .. } => self.active.clear(),
            _ => {}
        }
    }
}

// Provider-defined keys and values may both contain credentials. Only report known field names.
pub(crate) fn argument_preview(input: Option<&Value>) -> Option<String> {
    let input = input.filter(|value| !value.is_null())?;
    let Some(fields) = input.as_object() else {
        return Some("[redacted]".to_owned());
    };
    let mut names = [
        "command",
        "path",
        "file_path",
        "pattern",
        "query",
        "url",
        "cwd",
        "content",
    ]
    .into_iter()
    .filter(|field| fields.contains_key(*field))
    .collect::<Vec<_>>();
    if fields.is_empty() {
        return Some("{}".to_owned());
    }
    if fields.len() > names.len() {
        names.push("other");
    }
    Some(format!("{}: [redacted]", names.join(", ")))
}

pub(crate) fn text_preview(result: &Value) -> Option<String> {
    let content = result.get("content").unwrap_or(result);
    let mut preview = String::new();
    for block in content
        .as_array()
        .map_or_else(|| std::slice::from_ref(content), Vec::as_slice)
    {
        let Some(text) = block
            .get("text")
            .or_else(|| block.pointer("/content/text"))
            .unwrap_or(block)
            .as_str()
        else {
            continue;
        };
        if !preview.is_empty() {
            preview.push('\n');
        }
        preview.extend(text.chars().take(240));
        if preview.len() >= 240 {
            break;
        }
    }
    (!preview.is_empty()).then(|| preview.chars().take(240).collect())
}

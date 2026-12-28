//! Reusable secret-scrubbed thread transcript exporter for `thread.export` RPC and `oap export` CLI.

use std::collections::HashMap;
use std::fmt::Write as _;

use oap_domain::{
    ApprovalDecision, ApprovalRequest, ContextEdit, ContextEditOp, DomainEvent, EventEnvelope,
    MessageRole, Project, RpcErrorCode, Thread, ThreadId, ToolStatus, Turn, TurnCompletionStatus,
    TurnDeltaChannel, TurnId, Workspace,
};
use oap_protocol::{ThreadExportFormat, ThreadExportResult};
use oap_store::{EventSink, SqliteEventStore, StoreError};
use thiserror::Error;

use crate::security::{ScanOutcome, SecretBackstop};

/// Typed errors returned by [`export_thread_scrubbed`].
#[derive(Debug, Error)]
pub enum ExportThreadError {
    /// Target thread does not exist in the store.
    #[error("thread not found")]
    NotFound,
    /// Honey-token canary detected while scrubbing exported text; export blocked fail-closed.
    #[error("thread export blocked by security boundary")]
    CanaryBlocked {
        /// Value-free machine-readable block reason code.
        reason_code: &'static str,
    },
    /// Underlying `SQLite` store read error.
    #[error("store error during thread export: {0}")]
    Store(#[from] StoreError),
    /// Serialization error during JSON export.
    #[error("JSON serialization error during thread export: {0}")]
    Json(#[from] serde_json::Error),
}

impl ExportThreadError {
    /// Maps this export error to its canonical wire [`RpcErrorCode`].
    pub const fn rpc_code(&self) -> RpcErrorCode {
        match self {
            Self::NotFound => RpcErrorCode::NotFound,
            Self::CanaryBlocked { .. } => RpcErrorCode::Forbidden,
            Self::Store(_) | Self::Json(_) => RpcErrorCode::InternalError,
        }
    }
}

struct ExportBundle {
    event_log_id: oap_domain::EventLogId,
    thread: Thread,
    project: Option<Project>,
    workspace: Option<Workspace>,
    turns: Vec<Turn>,
    approvals: Vec<ApprovalRequest>,
    context_edits: Vec<ContextEdit>,
    events: Vec<EventEnvelope>,
}

/// Exports a thread's projection, turns, approvals, context edits, and durable event transcript
/// as either Markdown or JSON, scrubbing EVERY exported text field through [`SecretBackstop`]
/// so zero secrets or honey-token canaries can ever leak into exports.
pub fn export_thread_scrubbed(
    store: &SqliteEventStore,
    backstop: &SecretBackstop,
    thread_id: &ThreadId,
    format: ThreadExportFormat,
    canary: Option<&str>,
) -> Result<ThreadExportResult, ExportThreadError> {
    let bundle = load_export_bundle(store, thread_id)?;
    let content = match format {
        ThreadExportFormat::Markdown => render_markdown_scrubbed(&bundle, backstop, canary)?,
        ThreadExportFormat::Json => render_json_scrubbed(&bundle, backstop, canary)?,
    };
    Ok(ThreadExportResult {
        thread_id: thread_id.clone(),
        format,
        content,
    })
}

fn load_export_bundle(
    store: &SqliteEventStore,
    thread_id: &ThreadId,
) -> Result<ExportBundle, ExportThreadError> {
    let snap = store.load_snapshot()?;
    let thread = snap
        .threads
        .into_iter()
        .find(|t| &t.id == thread_id)
        .ok_or(ExportThreadError::NotFound)?;
    let workspace = snap
        .workspaces
        .into_iter()
        .find(|w| w.id == thread.workspace_id);
    let project = snap
        .projects
        .into_iter()
        .find(|p| p.id == thread.project_id);
    let approvals = snap
        .approvals
        .into_iter()
        .filter(|a| &a.thread_id == thread_id)
        .collect();
    let turns = store.list_turns(thread_id)?;
    let context_edits = store.list_context_edits(thread_id)?;

    let mut events = Vec::new();
    let mut after_seq = 0u64;
    loop {
        let batch = store.list_thread_events(thread_id, after_seq, 1000)?;
        let Some(last) = batch.last() else {
            break;
        };
        after_seq = last.seq;
        let count = batch.len();
        events.extend(batch);
        if count < 1000 {
            break;
        }
    }

    Ok(ExportBundle {
        event_log_id: snap.event_log_id,
        thread,
        project,
        workspace,
        turns,
        approvals,
        context_edits,
        events,
    })
}

fn scrub_text(
    raw: &str,
    backstop: &SecretBackstop,
    canary: Option<&str>,
) -> Result<String, ExportThreadError> {
    match backstop.scan(raw, canary) {
        ScanOutcome::Clean => Ok(raw.to_owned()),
        ScanOutcome::Redacted { scrubbed, .. } => Ok(scrubbed),
        ScanOutcome::CanaryBlocked { reason_code } => {
            Err(ExportThreadError::CanaryBlocked { reason_code })
        }
    }
}

fn scrub_json_value(
    value: &mut serde_json::Value,
    backstop: &SecretBackstop,
    canary: Option<&str>,
) -> Result<(), ExportThreadError> {
    match value {
        serde_json::Value::String(text) => {
            *text = scrub_text(text, backstop, canary)?;
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_json_value(item, backstop, canary)?;
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values_mut() {
                scrub_json_value(val, backstop, canary)?;
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
    Ok(())
}

/// Scrubs split secrets or canaries spanning consecutive `TurnDelta` events for the same
/// `(turn_id, item_id, channel)` before serializing JSON exports.
fn scrub_split_turn_deltas(
    events: &[EventEnvelope],
    backstop: &SecretBackstop,
    canary: Option<&str>,
) -> Result<Vec<EventEnvelope>, ExportThreadError> {
    let mut out = events.to_vec();
    let mut grouped: HashMap<(TurnId, String, TurnDeltaChannel), Vec<usize>> = HashMap::new();
    for (idx, env) in out.iter().enumerate() {
        if let DomainEvent::TurnDelta {
            turn_id,
            item_id,
            channel,
            ..
        } = &env.event
        {
            grouped
                .entry((turn_id.clone(), item_id.clone(), *channel))
                .or_default()
                .push(idx);
        }
    }

    for indices in grouped.into_values() {
        if indices.len() <= 1 {
            continue;
        }
        let mut combined = String::new();
        for &idx in &indices {
            if let DomainEvent::TurnDelta { delta, .. } = &out[idx].event {
                combined.push_str(delta);
            }
        }
        match backstop.scan(&combined, canary) {
            ScanOutcome::Clean => {}
            ScanOutcome::CanaryBlocked { reason_code } => {
                return Err(ExportThreadError::CanaryBlocked { reason_code });
            }
            ScanOutcome::Redacted { scrubbed, .. } => {
                for (pos, &idx) in indices.iter().enumerate() {
                    if let DomainEvent::TurnDelta { delta, .. } = &mut out[idx].event {
                        if pos == 0 {
                            delta.clone_from(&scrubbed);
                        } else {
                            delta.clear();
                        }
                    }
                }
            }
        }
    }

    Ok(out)
}

fn render_json_scrubbed(
    bundle: &ExportBundle,
    backstop: &SecretBackstop,
    canary: Option<&str>,
) -> Result<String, ExportThreadError> {
    let scrubbed_events = scrub_split_turn_deltas(&bundle.events, backstop, canary)?;
    let mut payload = serde_json::json!({
        "format_version": 1,
        "event_log_id": bundle.event_log_id,
        "thread_id": bundle.thread.id,
        "thread": bundle.thread,
        "project": bundle.project,
        "workspace": bundle.workspace,
        "turns": bundle.turns,
        "approvals": bundle.approvals,
        "context_edits": bundle.context_edits,
        "events": scrubbed_events,
    });
    scrub_json_value(&mut payload, backstop, canary)?;
    let rendered = serde_json::to_string_pretty(&payload)?;
    if let ScanOutcome::CanaryBlocked { reason_code } = backstop.scan(&rendered, canary) {
        return Err(ExportThreadError::CanaryBlocked { reason_code });
    }
    Ok(rendered)
}

fn render_markdown_scrubbed(
    bundle: &ExportBundle,
    backstop: &SecretBackstop,
    canary: Option<&str>,
) -> Result<String, ExportThreadError> {
    let mut md = String::with_capacity(2048);
    let title = scrub_text(&bundle.thread.title, backstop, canary)?;
    let _ = writeln!(md, "# {title}\n");
    let _ = writeln!(md, "- **Thread ID:** `{}`", bundle.thread.id);
    if let Some(ref parent) = bundle.thread.parent_thread_id {
        let _ = writeln!(md, "- **Parent Thread:** `{parent}`");
    }
    if let Some(ref project) = bundle.project {
        let name = scrub_text(&project.name, backstop, canary)?;
        let _ = writeln!(md, "- **Project:** {name}");
    }
    if let Some(ref workspace) = bundle.workspace {
        let name = scrub_text(&workspace.name, backstop, canary)?;
        let _ = write!(md, "- **Workspace:** {name}");
        if let Some(ref branch) = workspace.branch {
            let safe_branch = scrub_text(branch, backstop, canary)?;
            let _ = write!(md, " (`{safe_branch}`)");
        }
        md.push('\n');
    }
    let _ = writeln!(md, "- **Harness:** `{:?}`", bundle.thread.harness);
    if let Some(ref model) = bundle.thread.model {
        let safe_model = scrub_text(model, backstop, canary)?;
        let _ = writeln!(md, "- **Model:** `{safe_model}`");
    }
    let _ = writeln!(md, "- **Trust Mode:** `{:?}`", bundle.thread.trust_mode);
    md.push_str("\n## Transcript\n\n");

    let mut pending_delta: Option<(TurnId, String, TurnDeltaChannel, String)> = None;
    for env in &scrub_split_turn_deltas(&bundle.events, backstop, canary)? {
        if let DomainEvent::TurnDelta {
            turn_id,
            item_id,
            channel,
            delta,
            ..
        } = &env.event
        {
            match &mut pending_delta {
                Some((p_turn, p_item, p_chan, buf))
                    if p_turn == turn_id && p_item == item_id && p_chan == channel =>
                {
                    buf.push_str(delta);
                }
                _ => {
                    flush_pending_delta(&mut md, pending_delta.take(), backstop, canary)?;
                    pending_delta =
                        Some((turn_id.clone(), item_id.clone(), *channel, delta.clone()));
                }
            }
            continue;
        }

        // If a finalized `TurnMessage` immediately follows deltas with the same `item_id`,
        // check the delta buffer for canaries and drop the duplicate delta rendering.
        if let DomainEvent::TurnMessage {
            turn_id, item_id, ..
        } = &env.event
            && pending_delta
                .as_ref()
                .is_some_and(|(p_turn, p_item, _, _)| p_turn == turn_id && p_item == item_id)
            && let Some((_, _, _, buf)) = pending_delta.take()
        {
            let _ = scrub_text(&buf, backstop, canary)?;
        } else {
            flush_pending_delta(&mut md, pending_delta.take(), backstop, canary)?;
        }

        append_event_markdown(&mut md, &env.event, backstop, canary)?;
    }
    flush_pending_delta(&mut md, pending_delta.take(), backstop, canary)?;

    // Defense-in-depth full-document scrub so zero split secrets survive.
    scrub_text(&md, backstop, canary)
}

fn flush_pending_delta(
    md: &mut String,
    pending: Option<(TurnId, String, TurnDeltaChannel, String)>,
    backstop: &SecretBackstop,
    canary: Option<&str>,
) -> Result<(), ExportThreadError> {
    let Some((_, _, channel, buf)) = pending else {
        return Ok(());
    };
    if buf.is_empty() {
        return Ok(());
    }
    let safe = scrub_text(&buf, backstop, canary)?;
    let heading = match channel {
        TurnDeltaChannel::Text => "Assistant",
        TurnDeltaChannel::Reasoning => "Reasoning",
    };
    let _ = writeln!(md, "#### {heading}\n\n{safe}\n");
    Ok(())
}

fn append_event_markdown(
    md: &mut String,
    event: &DomainEvent,
    backstop: &SecretBackstop,
    canary: Option<&str>,
) -> Result<(), ExportThreadError> {
    match event {
        DomainEvent::TurnStarted {
            turn_id, prompt, ..
        } => {
            let safe = scrub_text(prompt, backstop, canary)?;
            let _ = writeln!(md, "### Turn `{turn_id}` — User\n\n{safe}\n");
        }
        DomainEvent::TurnMessage { role, content, .. } => {
            let safe = scrub_text(content, backstop, canary)?;
            let label = match role {
                MessageRole::User => "User",
                MessageRole::Assistant => "Assistant",
                MessageRole::System => "System",
            };
            let _ = writeln!(md, "#### {label}\n\n{safe}\n");
        }
        DomainEvent::ToolStarted {
            tool_name,
            summary,
            arguments_redacted,
            ..
        } => {
            let tool = scrub_text(tool_name, backstop, canary)?;
            let sum = scrub_text(summary, backstop, canary)?;
            let _ = write!(md, "- **Tool Started (`{tool}`):** {sum}");
            if let Some(args) = arguments_redacted {
                let safe_args = scrub_text(args, backstop, canary)?;
                let _ = write!(md, " (`{safe_args}`)");
            }
            md.push('\n');
        }
        DomainEvent::ToolCompleted {
            tool_name,
            status,
            summary,
            output_preview,
            ..
        } => {
            let tool = scrub_text(tool_name, backstop, canary)?;
            let sum = scrub_text(summary, backstop, canary)?;
            let st = match status {
                ToolStatus::Succeeded => "succeeded",
                ToolStatus::Failed => "failed",
                ToolStatus::Blocked => "blocked",
            };
            let _ = write!(md, "- **Tool Completed (`{tool}`, {st}):** {sum}");
            if let Some(preview) = output_preview {
                let safe_preview = scrub_text(preview, backstop, canary)?;
                let _ = write!(md, "\n  > {safe_preview}");
            }
            md.push('\n');
        }
        DomainEvent::TurnCompleted {
            turn_id,
            status,
            summary,
            ..
        } => {
            let st = match status {
                TurnCompletionStatus::Succeeded => "succeeded",
                TurnCompletionStatus::Failed => "failed",
                TurnCompletionStatus::Interrupted => "interrupted",
                TurnCompletionStatus::Blocked => "blocked",
                TurnCompletionStatus::Limited => "limited",
            };
            let _ = write!(md, "- **Turn `{turn_id}` completed ({st})**");
            if let Some(sum) = summary {
                let safe = scrub_text(sum, backstop, canary)?;
                let _ = write!(md, ": {safe}");
            }
            md.push_str("\n\n");
        }
        _ => append_secondary_event_markdown(md, event, backstop, canary)?,
    }
    Ok(())
}

fn append_secondary_event_markdown(
    md: &mut String,
    event: &DomainEvent,
    backstop: &SecretBackstop,
    canary: Option<&str>,
) -> Result<(), ExportThreadError> {
    match event {
        DomainEvent::ApprovalRequested { approval } => {
            let title = scrub_text(&approval.title, backstop, canary)?;
            let sum = scrub_text(&approval.summary, backstop, canary)?;
            let _ = writeln!(md, "- **Approval Requested:** {title} — {sum}");
        }
        DomainEvent::ApprovalResolved {
            approval_id,
            decision,
            feedback,
            ..
        } => {
            let dec = match decision {
                ApprovalDecision::AllowOnce => "allow_once",
                ApprovalDecision::AllowAlways => "allow_always",
                ApprovalDecision::Reject => "reject",
            };
            let _ = write!(md, "- **Approval Resolved (`{approval_id}`):** {dec}");
            if let Some(fb) = feedback {
                let safe_fb = scrub_text(fb, backstop, canary)?;
                let _ = write!(md, " ({safe_fb})");
            }
            md.push('\n');
        }
        DomainEvent::CheckpointCaptured {
            turn_id,
            git_ref,
            files_changed,
            insertions,
            deletions,
            ..
        } => {
            let safe_ref = scrub_text(git_ref, backstop, canary)?;
            let _ = writeln!(
                md,
                "- **Checkpoint Captured (`{turn_id}`):** `{safe_ref}` ({files_changed} files, +{insertions}/-{deletions})"
            );
        }
        DomainEvent::CheckpointFailed {
            turn_id, message, ..
        } => {
            let safe = scrub_text(message, backstop, canary)?;
            let _ = writeln!(md, "- **Checkpoint Failed (`{turn_id}`):** {safe}");
        }
        DomainEvent::ContextEditAppended {
            target_item_id,
            op,
            replacement_text,
            ..
        } => {
            let target = scrub_text(target_item_id, backstop, canary)?;
            let op_label = match op {
                ContextEditOp::Omit => "omit",
                ContextEditOp::Replace => "replace",
            };
            let _ = write!(md, "- **Context Edit ({op_label} `{target}`)**");
            if let Some(rep) = replacement_text {
                let safe = scrub_text(rep, backstop, canary)?;
                let _ = write!(md, ": {safe}");
            }
            md.push('\n');
        }
        _ => append_audit_and_git_markdown(md, event, backstop, canary)?,
    }
    Ok(())
}

fn append_audit_and_git_markdown(
    md: &mut String,
    event: &DomainEvent,
    backstop: &SecretBackstop,
    canary: Option<&str>,
) -> Result<(), ExportThreadError> {
    match event {
        DomainEvent::SecurityRedacted {
            reason_code,
            detail_summary,
            ..
        } => {
            let reason = scrub_text(reason_code, backstop, canary)?;
            let detail = scrub_text(detail_summary, backstop, canary)?;
            let _ = writeln!(md, "- **Security Redacted (`{reason}`):** {detail}");
        }
        DomainEvent::SecurityBlocked {
            reason_code,
            detail_summary,
            ..
        } => {
            let reason = scrub_text(reason_code, backstop, canary)?;
            let detail = scrub_text(detail_summary, backstop, canary)?;
            let _ = writeln!(md, "- **Security Blocked (`{reason}`):** {detail}");
        }
        DomainEvent::GitCommitted {
            branch,
            commit_sha,
            summary,
            ..
        } => {
            let safe_branch = scrub_text(branch, backstop, canary)?;
            let safe_sum = scrub_text(summary, backstop, canary)?;
            let _ = writeln!(
                md,
                "- **Git Committed (`{safe_branch}` @ `{commit_sha}`):** {safe_sum}"
            );
        }
        DomainEvent::GitPrOpened {
            pr_number,
            pr_url,
            branch,
            base_branch,
            ..
        } => {
            let safe_url = scrub_text(pr_url, backstop, canary)?;
            let safe_branch = scrub_text(branch, backstop, canary)?;
            let safe_base = scrub_text(base_branch, backstop, canary)?;
            let _ = writeln!(
                md,
                "- **Pull Request Opened (#{pr_number} `{safe_branch}` -> `{safe_base}`):** {safe_url}"
            );
        }
        _ => {}
    }
    Ok(())
}

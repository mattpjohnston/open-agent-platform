//! Native Ratatui terminal UI client for OAP v2.

pub mod app;
pub mod backend;
pub mod terminal;
pub mod theme;
pub mod ui;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::Arc;

use crossterm::event::{Event, EventStream};
use futures_util::StreamExt;
use oap_protocol::{
    ApprovalResolveParams, DiffGetParams, ThreadCreateParams, ThreadGetParams,
    ThreadInterruptParams, ThreadSendParams, ThreadSetTriageParams,
};
use tokio::sync::mpsc;

pub use app::{
    ActionOutcome, AppAction, AppState, ConnectionStatus, DEFAULT_SHELL_MAX_BYTES,
    DEFAULT_SHELL_TIMEOUT, FocusPane, HARNESS_PROFILES, HarnessProfile, MainView, NoteSeverity,
    Overlay, RailState, ScrollMode, ShellOrigin, ShellOutput, ToolCallState, ToolFold,
    TranscriptEntry, TriageBucket, run_bounded_shell,
};
pub use backend::{
    BackendEvent, MockCall, MockTuiBackend, ReplayCursor, TuiBackend, TuiError, WsTuiBackend,
    generate_command_id,
};
pub use terminal::{
    PanicHookGuard, TerminalGuard, encode_osc52_clipboard, restore_terminal_to_writer,
};
pub use theme::{Palette, ParseThemeError, TuiTheme};
pub use ui::{render, truncate_to_width};

/// Default loopback WebSocket URL matching `oap server`.
pub const DEFAULT_WS_URL: &str = "ws://127.0.0.1:47319/ws";

/// Configuration for launching the interactive `oap-tui` client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiConfig {
    /// WebSocket endpoint URL (defaults to `ws://127.0.0.1:47319/ws`).
    pub url: String,
    /// Optional Bearer authentication token.
    pub token: Option<String>,
    /// Semantic color theme (`Dark` or `Light`).
    pub theme: TuiTheme,
}

impl Default for TuiConfig {
    fn default() -> Self {
        Self {
            url: DEFAULT_WS_URL.to_owned(),
            token: None,
            theme: TuiTheme::Dark,
        }
    }
}

/// Connects to `oap server` over WebSocket, enters the RAII alternate-screen terminal, and runs
/// the interactive Ratatui event loop until clean exit.
pub async fn run(config: TuiConfig) -> Result<(), TuiError> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(TuiError::NotATty);
    }

    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let (backend, backend_rx) = WsTuiBackend::connect(&config.url, config.token.as_deref()).await?;
    let mut backend_rx = Some(backend_rx);
    let backend = Arc::new(backend);
    backend.subscribe(None, None, None).await?;

    let mut guard = TerminalGuard::enter()?;
    let mut state = AppState::new(config.theme);
    if let Ok((cols, rows)) = crossterm::terminal::size() {
        state.set_viewport_size(cols, rows);
    }

    let mut events = EventStream::new();
    let (shell_tx, mut shell_rx) = mpsc::channel::<(ShellOrigin, ShellOutput)>(16);
    let (outcome_tx, mut outcome_rx) = mpsc::channel::<ActionOutcome>(64);

    let initial_palette = resolve_palette(state.theme(), no_color);
    guard.draw(|frame| render(frame, &state, &initial_palette))?;

    let mut sigterm = install_sigterm();

    while !state.should_quit() {
        let mut pending_actions: Vec<AppAction> = Vec::new();

        tokio::select! {
            biased;
            () = wait_sigterm(&mut sigterm) => {
                break;
            }
            maybe_term = events.next() => {
                match maybe_term {
                    Some(Ok(Event::Key(key))) => {
                        pending_actions.extend(state.handle_key(key));
                    }
                    Some(Ok(Event::Paste(text))) => {
                        state.handle_paste(&text);
                    }
                    Some(Ok(Event::Resize(cols, rows))) => {
                        state.set_viewport_size(cols, rows);
                    }
                    Some(Ok(Event::FocusGained | Event::FocusLost | Event::Mouse(_))) => {}
                    Some(Err(err)) => return Err(TuiError::Io(err)),
                    None => break,
                }
            }
            event = next_backend_event(&mut backend_rx) => {
                pending_actions.extend(state.apply_backend_event(event));
            }
            Some((origin, output)) = shell_rx.recv() => {
                state.apply_shell_output(origin, output);
            }
            maybe_outcome = outcome_rx.recv() => {
                if let Some(outcome) = maybe_outcome {
                    state.apply_action_outcome(outcome);
                }
            }
        }

        for action in pending_actions {
            if matches!(action, AppAction::Quit) {
                break;
            }
            dispatch_action(action, &backend, &mut guard, &shell_tx, &outcome_tx);
        }

        if state.should_quit() {
            break;
        }

        let palette = resolve_palette(state.theme(), no_color);
        guard.draw(|frame| render(frame, &state, &palette))?;
    }

    backend.close().await;
    Ok(())
}

async fn next_backend_event(rx: &mut Option<mpsc::Receiver<BackendEvent>>) -> BackendEvent {
    let Some(receiver) = rx else {
        return std::future::pending().await;
    };
    let event = receiver
        .recv()
        .await
        .unwrap_or_else(|| BackendEvent::Disconnected {
            reason: "backend channel closed".to_owned(),
        });
    if matches!(event, BackendEvent::Disconnected { .. }) {
        *rx = None;
    }
    event
}

fn resolve_palette(theme: TuiTheme, no_color: bool) -> Palette {
    if no_color {
        Palette::no_color()
    } else {
        theme.palette()
    }
}

fn dispatch_action<B: TuiBackend + 'static>(
    action: AppAction,
    backend: &Arc<B>,
    guard: &mut TerminalGuard,
    shell_tx: &mpsc::Sender<(ShellOrigin, ShellOutput)>,
    outcome_tx: &mpsc::Sender<ActionOutcome>,
) {
    match action {
        AppAction::Quit => {}
        AppAction::CopyOsc52 { osc52_sequence, .. } => {
            if let Err(err) = guard.write_raw(osc52_sequence.as_bytes()) {
                let _ = outcome_tx.try_send(ActionOutcome::Error(format!(
                    "OSC 52 clipboard write failed: {err}"
                )));
            }
        }
        AppAction::ExportThread {
            thread_id,
            path,
            markdown,
        } => {
            let dest = path.unwrap_or_else(|| PathBuf::from(format!("oap-{thread_id}.md")));
            let tx = outcome_tx.clone();
            tokio::spawn(async move {
                let outcome = match tokio::fs::write(&dest, markdown).await {
                    Ok(()) => ActionOutcome::Notice(format!("Exported to {}", dest.display())),
                    Err(err) => {
                        ActionOutcome::Error(format!("Failed to export {}: {err}", dest.display()))
                    }
                };
                let _ = tx.send(outcome).await;
            });
        }
        AppAction::RunLocalShell {
            origin,
            command,
            cwd,
            attach_to_context,
        } => {
            let tx = shell_tx.clone();
            tokio::spawn(async move {
                let out = run_bounded_shell(
                    &command,
                    cwd.as_deref(),
                    DEFAULT_SHELL_TIMEOUT,
                    DEFAULT_SHELL_MAX_BYTES,
                    attach_to_context,
                )
                .await;
                let _ = tx.send((origin, out)).await;
            });
        }
        other => {
            let be = Arc::clone(backend);
            let tx = outcome_tx.clone();
            tokio::spawn(async move {
                if let Some(outcome) = execute_backend_action(be.as_ref(), other).await {
                    let _ = tx.send(outcome).await;
                }
            });
        }
    }
}

/// Executes a single RPC-oriented [`AppAction`] against any [`TuiBackend`].
pub async fn execute_backend_action<B: TuiBackend + ?Sized>(
    backend: &B,
    action: AppAction,
) -> Option<ActionOutcome> {
    match action {
        AppAction::SubscribeThread { thread_id } => backend
            .subscribe(None, None, Some(thread_id))
            .await
            .err()
            .map(|err| ActionOutcome::Error(err.to_string())),
        AppAction::LoadThread { thread_id } => Some(exec_load_thread(backend, thread_id).await),
        AppAction::SendPrompt {
            thread_id,
            prompt,
            delivery_mode,
            interaction_mode,
            harness,
            model,
        } => Some(
            exec_send_prompt(
                backend,
                thread_id,
                prompt,
                delivery_mode,
                interaction_mode,
                harness,
                model,
            )
            .await,
        ),
        AppAction::CreateThreadWithPrompt {
            workspace_id,
            prompt,
            interaction_mode,
            harness,
            model,
        } => Some(
            exec_create_thread(
                backend,
                workspace_id,
                None,
                None,
                Some(prompt),
                interaction_mode,
                harness,
                model,
            )
            .await,
        ),
        AppAction::ForkThread {
            workspace_id,
            parent_thread_id,
            title,
            harness,
            model,
            interaction_mode,
        } => Some(
            exec_create_thread(
                backend,
                workspace_id,
                Some(parent_thread_id),
                title,
                None,
                interaction_mode,
                harness,
                model,
            )
            .await,
        ),
        AppAction::InterruptThread { thread_id } => exec_interrupt(backend, thread_id).await,
        AppAction::SetInteractionMode { thread_id, mode } => {
            exec_set_triage(backend, thread_id, Some(mode), None).await
        }
        AppAction::MarkVisited { thread_id } => {
            let _ = exec_set_triage(backend, thread_id, None, Some(true)).await;
            None
        }
        AppAction::ResolveApproval {
            approval_id,
            decision,
        } => Some(exec_resolve_approval(backend, approval_id, decision).await),
        AppAction::LoadDiff {
            thread_id,
            scope,
            request_gen,
        } => Some(exec_load_diff(backend, thread_id, scope, request_gen).await),
        AppAction::Quit
        | AppAction::RunLocalShell { .. }
        | AppAction::CopyOsc52 { .. }
        | AppAction::ExportThread { .. } => None,
    }
}

async fn exec_load_thread<B: TuiBackend + ?Sized>(
    backend: &B,
    thread_id: oap_domain::ThreadId,
) -> ActionOutcome {
    let params = ThreadGetParams {
        thread_id,
        after_seq: None,
        before_seq: None,
        tail: Some(true),
        limit: Some(200),
    };
    match backend.get_thread(params).await {
        Ok(res) => ActionOutcome::ThreadLoaded(Box::new(res)),
        Err(err) => ActionOutcome::Error(err.to_string()),
    }
}

async fn exec_send_prompt<B: TuiBackend + ?Sized>(
    backend: &B,
    thread_id: oap_domain::ThreadId,
    prompt: String,
    delivery_mode: oap_domain::DeliveryMode,
    interaction_mode: oap_domain::InteractionMode,
    harness: oap_domain::HarnessKind,
    model: Option<String>,
) -> ActionOutcome {
    let command_id = match generate_command_id("send") {
        Ok(id) => id,
        Err(err) => return ActionOutcome::Error(err.to_string()),
    };
    let params = ThreadSendParams {
        command_id,
        thread_id,
        prompt,
        delivery_mode: Some(delivery_mode),
        interaction_mode: Some(interaction_mode),
        harness: Some(harness),
        harness_id: None,
        model,
        clear_model: None,
        review_comment_ids: None,
    };
    match backend.send_prompt(params).await {
        Ok(res) => ActionOutcome::Notice(format!("Prompt {:?}", res.disposition)),
        Err(err) => ActionOutcome::Error(err.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn exec_create_thread<B: TuiBackend + ?Sized>(
    backend: &B,
    workspace_id: oap_domain::WorkspaceId,
    parent_thread_id: Option<oap_domain::ThreadId>,
    title: Option<String>,
    initial_prompt: Option<String>,
    interaction_mode: oap_domain::InteractionMode,
    harness: oap_domain::HarnessKind,
    model: Option<String>,
) -> ActionOutcome {
    let prefix = if parent_thread_id.is_some() {
        "fork"
    } else {
        "create"
    };
    let command_id = match generate_command_id(prefix) {
        Ok(id) => id,
        Err(err) => return ActionOutcome::Error(err.to_string()),
    };
    let params = ThreadCreateParams {
        command_id,
        workspace_id,
        title,
        harness: Some(harness),
        harness_id: None,
        model,
        interaction_mode: Some(interaction_mode),
        activity_verbosity: None,
        parent_thread_id,
        group_id: None,
        initial_prompt,
    };
    match backend.create_thread(params).await {
        Ok(res) => ActionOutcome::ThreadCreated(Box::new(res)),
        Err(err) => ActionOutcome::Error(err.to_string()),
    }
}

async fn exec_interrupt<B: TuiBackend + ?Sized>(
    backend: &B,
    thread_id: oap_domain::ThreadId,
) -> Option<ActionOutcome> {
    let command_id = match generate_command_id("int") {
        Ok(id) => id,
        Err(err) => return Some(ActionOutcome::Error(err.to_string())),
    };
    let params = ThreadInterruptParams {
        command_id,
        thread_id,
        reason: Some("operator_interrupt".to_owned()),
    };
    backend
        .interrupt_thread(params)
        .await
        .err()
        .map(|err| ActionOutcome::Error(err.to_string()))
}

async fn exec_set_triage<B: TuiBackend + ?Sized>(
    backend: &B,
    thread_id: oap_domain::ThreadId,
    interaction_mode: Option<oap_domain::InteractionMode>,
    mark_visited: Option<bool>,
) -> Option<ActionOutcome> {
    let command_id = match generate_command_id("triage") {
        Ok(id) => id,
        Err(err) => return Some(ActionOutcome::Error(err.to_string())),
    };
    let params = ThreadSetTriageParams {
        command_id,
        thread_id,
        pinned: None,
        settled: None,
        archived: None,
        snoozed: None,
        snoozed_until_ms: None,
        mark_visited,
        interaction_mode,
        activity_verbosity: None,
        title: None,
    };
    backend
        .set_triage(params)
        .await
        .err()
        .map(|err| ActionOutcome::Error(err.to_string()))
}

async fn exec_resolve_approval<B: TuiBackend + ?Sized>(
    backend: &B,
    approval_id: oap_domain::ApprovalId,
    decision: oap_domain::ApprovalDecision,
) -> ActionOutcome {
    let command_id = match generate_command_id("appr") {
        Ok(id) => id,
        Err(err) => return ActionOutcome::Error(err.to_string()),
    };
    let params = ApprovalResolveParams {
        command_id,
        approval_id,
        decision,
        feedback: None,
        rule_patterns: None,
    };
    match backend.resolve_approval(params).await {
        Ok(res) => ActionOutcome::ApprovalResolved(Box::new(res.approval)),
        Err(err) => ActionOutcome::Error(err.to_string()),
    }
}

async fn exec_load_diff<B: TuiBackend + ?Sized>(
    backend: &B,
    thread_id: oap_domain::ThreadId,
    scope: oap_domain::DiffScope,
    request_gen: u64,
) -> ActionOutcome {
    let params = DiffGetParams {
        thread_id,
        scope: Some(scope),
        turn_id: None,
        include_patch: Some(true),
    };
    ActionOutcome::DiffLoaded {
        request_gen,
        result: backend
            .get_diff(params)
            .await
            .map(Box::new)
            .map_err(|err| err.to_string()),
    }
}

#[cfg(unix)]
fn install_sigterm() -> Option<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok()
}

#[cfg(not(unix))]
fn install_sigterm() -> Option<()> {
    None
}

#[cfg(unix)]
async fn wait_sigterm(sig: &mut Option<tokio::signal::unix::Signal>) {
    if let Some(stream) = sig {
        let _ = stream.recv().await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(not(unix))]
async fn wait_sigterm(_sig: &mut Option<()>) {
    std::future::pending::<()>().await;
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;
    use tokio::sync::mpsc;

    use super::{AppState, BackendEvent, ConnectionStatus, next_backend_event};

    #[tokio::test]
    async fn backend_eof_disconnects_once_and_yields_to_other_inputs() {
        let (tx, rx) = mpsc::channel(1);
        let mut receiver = Some(rx);
        drop(tx);
        let mut state = AppState::default();
        let _ = state.apply_backend_event(next_backend_event(&mut receiver).await);
        assert_eq!(state.connection(), ConnectionStatus::Offline);
        assert!(
            state
                .status_notice()
                .is_some_and(|s| s.contains("channel closed"))
        );
        assert!(next_backend_event(&mut receiver).now_or_never().is_none());

        let (tx, rx) = mpsc::channel(1);
        let mut receiver = Some(rx);
        assert!(
            tx.try_send(BackendEvent::Disconnected {
                reason: "server shutdown".to_owned(),
            })
            .is_ok()
        );
        drop(tx);
        let _ = state.apply_backend_event(next_backend_event(&mut receiver).await);
        assert_eq!(state.status_notice(), Some("Disconnected: server shutdown"));
        assert!(next_backend_event(&mut receiver).now_or_never().is_none());
    }
}

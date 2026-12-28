//! Deterministic zero-network `MockHarness` for CI, live smoke testing, steer/interrupt,
//! and `[approve]` approval-flow verification.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use oap_domain::{
    ApprovalDecision, ApprovalId, ApprovalKind, CommandOutputStream, HarnessKind, InteractionMode,
    ToolStatus, TurnCompletionStatus, TurnDeltaChannel, TurnId,
};
use tokio::sync::{Notify, broadcast, oneshot};

use crate::traits::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessSession,
    HarnessSessionConfig, TurnRequest,
};

/// Configuration knobs for [`MockHarness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockHarnessConfig {
    /// Delay between emitted streaming steps.
    pub step_delay: Duration,
    /// Longer delay used when prompts contain `[slow]` for deterministic interrupt/steer tests.
    pub slow_turn_delay: Duration,
}

impl Default for MockHarnessConfig {
    fn default() -> Self {
        Self {
            step_delay: Duration::from_millis(5),
            slow_turn_delay: Duration::from_millis(400),
        }
    }
}

/// Deterministic local mock harness emitting realistic streaming turn, tool, command-output,
/// approval, steer, and interrupt events with zero external network traffic.
#[derive(Debug, Default, Clone)]
pub struct MockHarness {
    config: MockHarnessConfig,
}

impl MockHarness {
    /// Creates a [`MockHarness`] with custom timing configuration.
    pub const fn new(config: MockHarnessConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Harness for MockHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Mock
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            supports_steer: true,
            supports_resume: true,
            supports_fork: true,
            supports_permission_mediation: true,
            supports_plan_mode: true,
        }
    }

    async fn detect(&self) -> HarnessProbe {
        HarnessProbe {
            kind: HarnessKind::Mock,
            binary_name: "mock".to_owned(),
            available: true,
            binary_path: Some("builtin://mock".to_owned()),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            capabilities: self.capabilities(),
        }
    }

    async fn start(
        &self,
        cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let (events_tx, _) = broadcast::channel(1024);
        let native_id = cfg
            .native_session_id
            .unwrap_or_else(|| format!("mock_sess_{}", cfg.thread_id));
        Ok(Box::new(MockSession {
            config: self.config.clone(),
            native_session_id: native_id,
            interaction_mode: cfg.interaction_mode,
            events_tx,
            state: Arc::new(Mutex::new(MockSessionState::default())),
            interrupt_notify: Arc::new(Notify::new()),
        }))
    }
}

#[derive(Default)]
struct MockSessionState {
    closed: bool,
    interrupted: bool,
    current_turn_id: Option<TurnId>,
    steers: Vec<String>,
    pending_approvals: HashMap<ApprovalId, oneshot::Sender<(ApprovalDecision, Option<String>)>>,
}

struct MockSession {
    config: MockHarnessConfig,
    native_session_id: String,
    interaction_mode: InteractionMode,
    events_tx: broadcast::Sender<HarnessEvent>,
    state: Arc<Mutex<MockSessionState>>,
    interrupt_notify: Arc<Notify>,
}

impl std::fmt::Debug for MockSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockSession")
            .field("native_session_id", &self.native_session_id)
            .field("interaction_mode", &self.interaction_mode)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl HarnessSession for MockSession {
    fn native_session_id(&self) -> Option<String> {
        Some(self.native_session_id.clone())
    }

    fn is_closed(&self) -> bool {
        self.state.lock().map_or(true, |g| g.closed)
    }

    fn interaction_mode(&self) -> InteractionMode {
        self.interaction_mode
    }

    fn supports_steering(&self) -> bool {
        true
    }

    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        {
            let mut guard = self.state.lock().map_err(|_| HarnessError::Closed)?;
            if guard.closed {
                return Err(HarnessError::Closed);
            }
            guard.current_turn_id = Some(req.turn_id.clone());
            guard.interrupted = false;
            guard.steers.clear();
        }

        let tx = self.events_tx.clone();
        let state = Arc::clone(&self.state);
        let interrupt_notify = Arc::clone(&self.interrupt_notify);
        let config = self.config.clone();
        let native_id = self.native_session_id.clone();

        tokio::spawn(async move {
            run_mock_turn(tx, state, interrupt_notify, config, native_id, req).await;
        });

        Ok(())
    }

    async fn steer(
        &self,
        expected_turn_id: Option<&TurnId>,
        prompt: String,
    ) -> Result<bool, HarnessError> {
        let mut guard = self.state.lock().map_err(|_| HarnessError::Closed)?;
        if expected_turn_id.is_some_and(|exp| guard.current_turn_id.as_ref() != Some(exp)) {
            return Ok(false);
        }
        if guard.closed {
            return Err(HarnessError::Closed);
        }
        guard.steers.push(prompt);
        Ok(true)
    }

    async fn interrupt(
        &self,
        expected_turn_id: &TurnId,
        _reason: Option<String>,
    ) -> Result<bool, HarnessError> {
        {
            let mut guard = self.state.lock().map_err(|_| HarnessError::Closed)?;
            if guard.current_turn_id.as_ref() != Some(expected_turn_id) {
                return Ok(false);
            }
            guard.interrupted = true;
            guard.pending_approvals.clear();
        }
        self.interrupt_notify.notify_waiters();
        Ok(true)
    }

    async fn resolve_approval(
        &self,
        approval_id: ApprovalId,
        decision: ApprovalDecision,
        feedback: Option<String>,
    ) -> Result<(), HarnessError> {
        let waiter = {
            let mut guard = self.state.lock().map_err(|_| HarnessError::Closed)?;
            guard.pending_approvals.remove(&approval_id)
        };
        if let Some(tx) = waiter {
            let _ = tx.send((decision, feedback));
        }
        Ok(())
    }

    fn events(&self) -> broadcast::Receiver<HarnessEvent> {
        self.events_tx.subscribe()
    }

    async fn close(&self) -> Result<(), HarnessError> {
        {
            let mut guard = self.state.lock().map_err(|_| HarnessError::Closed)?;
            guard.closed = true;
            guard.interrupted = true;
            guard.current_turn_id = None;
            guard.pending_approvals.clear();
        }
        self.interrupt_notify.notify_waiters();
        Ok(())
    }
}

fn clear_mock_turn_if_match(state: &Arc<Mutex<MockSessionState>>, turn_id: &TurnId) {
    if let Ok(mut guard) = state.lock()
        && guard.current_turn_id.as_ref() == Some(turn_id)
    {
        guard.current_turn_id = None;
    }
}

async fn run_mock_turn(
    tx: broadcast::Sender<HarnessEvent>,
    state: Arc<Mutex<MockSessionState>>,
    interrupt_notify: Arc<Notify>,
    config: MockHarnessConfig,
    native_id: String,
    req: TurnRequest,
) {
    let started = Instant::now();
    let turn_id = req.turn_id.clone();

    let _ = tx.send(HarnessEvent::TurnStarted {
        turn_id: turn_id.clone(),
        native_session_id: Some(native_id),
    });

    let item_msg = format!("msg_{turn_id}");
    let item_tool = format!("tool_{turn_id}");

    let _ = tx.send(HarnessEvent::AssistantDelta {
        turn_id: turn_id.clone(),
        item_id: item_msg.clone(),
        channel: TurnDeltaChannel::Text,
        delta: "Analyzing request: ".to_owned(),
    });

    if req.prompt.contains("[approve]")
        && !await_mock_approval(
            &tx,
            &state,
            &interrupt_notify,
            &turn_id,
            &item_tool,
            &req.prompt,
            started,
        )
        .await
    {
        clear_mock_turn_if_match(&state, &turn_id);
        return;
    }

    let delay = if req.prompt.contains("[slow]") {
        config.slow_turn_delay
    } else {
        config.step_delay
    };

    if sleep_or_interrupted(delay, &state, &interrupt_notify).await {
        clear_mock_turn_if_match(&state, &turn_id);
        emit_completed(
            &tx,
            turn_id,
            TurnCompletionStatus::Interrupted,
            Some("Turn interrupted by operator".to_owned()),
            started,
        );
        return;
    }

    let _ = tx.send(HarnessEvent::ToolCall {
        turn_id: turn_id.clone(),
        item_id: item_tool.clone(),
        tool_name: "shell".to_owned(),
        summary: "Inspecting workspace".to_owned(),
        arguments_redacted: Some("echo mock-ok".to_owned()),
    });

    let _ = tx.send(HarnessEvent::CommandOutput {
        turn_id: turn_id.clone(),
        stream: CommandOutputStream::Stdout,
        data: "mock-ok\n".to_owned(),
    });

    if sleep_or_interrupted(config.step_delay, &state, &interrupt_notify).await {
        clear_mock_turn_if_match(&state, &turn_id);
        emit_completed(
            &tx,
            turn_id,
            TurnCompletionStatus::Interrupted,
            Some("Turn interrupted during tool execution".to_owned()),
            started,
        );
        return;
    }

    let _ = tx.send(HarnessEvent::ToolResult {
        turn_id: turn_id.clone(),
        item_id: item_tool,
        tool_name: "shell".to_owned(),
        status: ToolStatus::Succeeded,
        summary: "Workspace check succeeded".to_owned(),
        output_preview: Some("mock-ok".to_owned()),
        duration_ms: elapsed_ms(started),
    });

    let steers = state
        .lock()
        .map_or_else(|_| Vec::new(), |g| g.steers.clone());
    clear_mock_turn_if_match(&state, &turn_id);
    emit_mock_final_response(&tx, turn_id, item_msg, &req.prompt, &steers, started);
}

fn emit_mock_final_response(
    tx: &broadcast::Sender<HarnessEvent>,
    turn_id: oap_domain::TurnId,
    item_msg: String,
    prompt: &str,
    steers: &[String],
    started: Instant,
) {
    let suffix = if steers.is_empty() {
        format!("Completed mock turn for: {prompt}")
    } else {
        format!(
            "Completed mock turn for: {prompt} (steered: {})",
            steers.join("; ")
        )
    };

    let _ = tx.send(HarnessEvent::AssistantDelta {
        turn_id: turn_id.clone(),
        item_id: item_msg.clone(),
        channel: TurnDeltaChannel::Text,
        delta: suffix.clone(),
    });

    let full_content = format!("Analyzing request: {suffix}");
    let _ = tx.send(HarnessEvent::AssistantMessage {
        turn_id: turn_id.clone(),
        item_id: item_msg,
        content: full_content.clone(),
    });

    emit_completed(
        tx,
        turn_id,
        TurnCompletionStatus::Succeeded,
        Some(full_content),
        started,
    );
}

async fn await_mock_approval(
    tx: &broadcast::Sender<HarnessEvent>,
    state: &Arc<Mutex<MockSessionState>>,
    interrupt_notify: &Arc<Notify>,
    turn_id: &oap_domain::TurnId,
    item_tool: &str,
    prompt: &str,
    started: Instant,
) -> bool {
    let Ok(approval_id) = ApprovalId::new(format!("apr_mock_{turn_id}"))
        .or_else(|_| ApprovalId::new("apr_mock_fallback"))
    else {
        return false;
    };
    let (decision_tx, decision_rx) = oneshot::channel();
    if let Ok(mut guard) = state.lock() {
        guard
            .pending_approvals
            .insert(approval_id.clone(), decision_tx);
    }

    let _ = tx.send(HarnessEvent::ApprovalRequested {
        turn_id: turn_id.clone(),
        approval_id,
        kind: ApprovalKind::Command,
        title: "Run mock verification command".to_owned(),
        summary: format!("Requested by prompt: {prompt}"),
        arguments_redacted: Some("sh -c 'echo verified'".to_owned()),
        patch_preview: None,
        proposed_always_patterns: Some(vec!["echo *".to_owned()]),
    });

    let resolution = tokio::select! {
        res = decision_rx => res.ok(),
        () = interrupt_notify.notified() => None,
    };

    match resolution {
        None => {
            emit_completed(
                tx,
                turn_id.clone(),
                TurnCompletionStatus::Interrupted,
                Some("Interrupted while awaiting approval".to_owned()),
                started,
            );
            false
        }
        Some((ApprovalDecision::Reject, feedback)) => {
            let _ = tx.send(HarnessEvent::ToolResult {
                turn_id: turn_id.clone(),
                item_id: item_tool.to_owned(),
                tool_name: "shell".to_owned(),
                status: ToolStatus::Blocked,
                summary: feedback.unwrap_or_else(|| "Rejected by operator".to_owned()),
                output_preview: None,
                duration_ms: elapsed_ms(started),
            });
            emit_completed(
                tx,
                turn_id.clone(),
                TurnCompletionStatus::Blocked,
                Some("Command rejected by operator".to_owned()),
                started,
            );
            false
        }
        Some((ApprovalDecision::AllowOnce | ApprovalDecision::AllowAlways, _)) => true,
    }
}

async fn sleep_or_interrupted(
    duration: Duration,
    state: &Arc<Mutex<MockSessionState>>,
    interrupt_notify: &Arc<Notify>,
) -> bool {
    if state.lock().map_or(true, |g| g.interrupted) {
        return true;
    }
    tokio::select! {
        () = tokio::time::sleep(duration) => state.lock().is_ok_and(|g| g.interrupted),
        () = interrupt_notify.notified() => state.lock().map_or(true, |g| g.interrupted),
    }
}

fn emit_completed(
    tx: &broadcast::Sender<HarnessEvent>,
    turn_id: oap_domain::TurnId,
    status: TurnCompletionStatus,
    summary: Option<String>,
    started: Instant,
) {
    let _ = tx.send(HarnessEvent::TurnCompleted {
        turn_id,
        status,
        summary,
        error_code: None,
        quiet: false,
        duration_ms: elapsed_ms(started),
    });
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

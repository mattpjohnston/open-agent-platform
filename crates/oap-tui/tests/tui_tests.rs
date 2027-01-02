#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use oap_domain::{
    ActivityVerbosity, ApprovalDecision, ApprovalId, ApprovalKind, ApprovalRequest, ApprovalStatus,
    DeliveryMode, DiffFile, DiffFileStatus, DiffHunkSummary, DiffScope, DomainEvent, EventEnvelope,
    EventLogId, HarnessKind, InteractionMode, Project, ProjectId, QueuedTurn, QueuedTurnState,
    Thread, ThreadId, ThreadSection, ThreadStatus, ToolStatus, TrustMode, TurnDeltaChannel, TurnId,
    Workspace, WorkspaceId, WorkspaceKind,
};
use oap_protocol::{DiffGetResult, ThreadCreateResult};
use oap_tui::{
    ActionOutcome, AppAction, AppState, BackendEvent, FocusPane, MainView, MockCall,
    MockTuiBackend, Overlay, Palette, PanicHookGuard, ScrollMode, ShellOutput, TriageBucket,
    TuiTheme, encode_osc52_clipboard, execute_backend_action, generate_command_id, render,
    restore_terminal_to_writer, run_bounded_shell, truncate_to_width,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn key_mod(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
    KeyEvent::new(code, modifiers)
}

fn type_str(state: &mut AppState, text: &str) {
    for ch in text.chars() {
        let _ = state.handle_key(key(KeyCode::Char(ch)));
    }
}

fn render_to_string(state: &AppState, palette: &Palette, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| render(frame, state, palette))
        .unwrap();
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn sample_project() -> Project {
    Project {
        id: ProjectId::new("proj_1").unwrap(),
        name: "oap".to_owned(),
        root_path: "/tmp/oap".to_owned(),
        default_branch: Some("main".to_owned()),
        default_trust_mode: TrustMode::NativeLocal,
        default_harness: HarnessKind::Claude,
        harness_id: None,
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    }
}

fn sample_workspace() -> Workspace {
    Workspace {
        id: WorkspaceId::new("ws_1").unwrap(),
        project_id: ProjectId::new("proj_1").unwrap(),
        name: "oap-v2".to_owned(),
        kind: WorkspaceKind::LocalDir,
        trust_mode: TrustMode::NativeLocal,
        path: "/tmp/oap".to_owned(),
        branch: Some("feat/tui".to_owned()),
        base_ref: Some("main".to_owned()),
        archived: false,
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    }
}

fn sample_thread(id: &str, title: &str, status: ThreadStatus) -> Thread {
    Thread {
        id: ThreadId::new(id).unwrap(),
        project_id: ProjectId::new("proj_1").unwrap(),
        workspace_id: WorkspaceId::new("ws_1").unwrap(),
        parent_thread_id: None,
        group_id: None,
        title: title.to_owned(),
        harness: HarnessKind::Claude,
        harness_id: None,
        native_session_id: None,
        model: Some("claude-sonnet".to_owned()),
        trust_mode: TrustMode::NativeLocal,
        status,
        section: ThreadSection::Active,
        interaction_mode: InteractionMode::Build,
        activity_verbosity: ActivityVerbosity::All,
        pinned: false,
        settled: false,
        archived: false,
        snoozed: false,
        snoozed_until_ms: None,
        woke: false,
        has_pending_approval: matches!(status, ThreadStatus::Approval),
        has_unseen_completion: false,
        has_unseen_failure: matches!(status, ThreadStatus::Failed),
        latest_turn_quiet: false,
        latest_turn_id: None,
        turn_count: 1,
        queue: Vec::new(),
        last_visited_at_ms: None,
        last_completed_at_ms: None,
        last_failure_at_ms: None,
        created_at_ms: 1_000,
        updated_at_ms: 2_000,
    }
}

fn sample_approval(id: &str, thread_id: &str) -> ApprovalRequest {
    ApprovalRequest {
        id: ApprovalId::new(id).unwrap(),
        thread_id: ThreadId::new(thread_id).unwrap(),
        turn_id: Some(TurnId::new("trn_1").unwrap()),
        kind: ApprovalKind::Command,
        status: ApprovalStatus::Pending,
        title: "Run cargo test".to_owned(),
        summary: "Execute workspace unit test suite".to_owned(),
        arguments_redacted: Some("cargo test --workspace".to_owned()),
        patch_preview: None,
        proposed_always_patterns: None,
        decision: None,
        feedback: None,
        created_at_ms: 2_000,
        resolved_at_ms: None,
    }
}

fn seeded_state() -> AppState {
    let mut state = AppState::new(TuiTheme::Dark);
    let mut t_attn = sample_thread("thr_attn", "Approve release check", ThreadStatus::Approval);
    t_attn.updated_at_ms = 5_000;

    let mut t_run = sample_thread("thr_run", "Implement TUI layout", ThreadStatus::Working);
    t_run.updated_at_ms = 4_000;

    let mut t_queue = sample_thread("thr_queue", "Queued refactor", ThreadStatus::Ready);
    t_queue.queue.push(QueuedTurn {
        queue_item_id: "q_1".to_owned(),
        prompt: "Follow up".to_owned(),
        delivery_mode: DeliveryMode::Queue,
        interaction_mode: None,
        harness: None,
        harness_id: None,
        model: None,
        state: QueuedTurnState::Queued,
        created_at_ms: 3_000,
        clear_model: None,
    });
    t_queue.updated_at_ms = 3_000;

    let mut t_recent = sample_thread("thr_recent", "Docs cleanup", ThreadStatus::Ready);
    t_recent.has_unseen_completion = true;
    t_recent.updated_at_ms = 2_000;

    let _ = state.apply_backend_event(BackendEvent::Snapshot {
        event_log_id: EventLogId::new("log_test_1").unwrap(),
        latest_seq: 10,
        projects: vec![sample_project()],
        workspaces: vec![sample_workspace()],
        threads: vec![t_attn, t_run, t_queue, t_recent],
        approvals: vec![sample_approval("apr_1", "thr_attn")],
    });
    state
}

#[test]
fn rail_toggle_renders_triage_buckets_and_collapses_via_ctrl_b() {
    let mut state = seeded_state();
    let palette = TuiTheme::Dark.palette();

    let expanded = render_to_string(&state, &palette, 120, 32);
    assert!(expanded.contains("Triage [Ctrl+B]"));
    assert!(expanded.contains("Needs Attention (1)"));
    assert!(expanded.contains("Running (1)"));
    assert!(expanded.contains("Queued (1)"));
    assert!(expanded.contains("Recent (1)"));
    assert!(expanded.contains("! Approve release"));
    assert!(expanded.contains("● Docs cleanup"));

    // Toggle rail off via Ctrl+B.
    let _ = state.handle_key(key_mod(KeyCode::Char('b'), KeyModifiers::CONTROL));
    assert!(!state.is_rail_visible());
    let collapsed = render_to_string(&state, &palette, 120, 32);
    assert!(!collapsed.contains("Needs Attention (1)"));

    // Toggle rail back on.
    let _ = state.handle_key(key_mod(KeyCode::Char('b'), KeyModifiers::CONTROL));
    assert!(state.is_rail_visible());
}

#[test]
fn prompt_rendering_p0_01_and_tool_fold_ctrl_o() {
    let mut state = seeded_state();
    let log_id = EventLogId::new("log_test_1").unwrap();
    let tid = ThreadId::new("thr_attn").unwrap();
    let turn_id = TurnId::new("trn_1").unwrap();

    let _ = state.apply_backend_event(BackendEvent::Event(Box::new(EventEnvelope {
        seq: 11,
        event_log_id: log_id.clone(),
        event: DomainEvent::TurnStarted {
            thread_id: tid.clone(),
            turn_id: turn_id.clone(),
            prompt: "Audit security boundaries carefully".to_owned(),
            delivery_mode: DeliveryMode::Steer,
            interaction_mode: InteractionMode::Build,
            harness: HarnessKind::Claude,
            model: Some("claude-sonnet".to_owned()),
            started_at_ms: 6_000,
        },
    })));
    let _ = state.apply_backend_event(BackendEvent::Event(Box::new(EventEnvelope {
        seq: 12,
        event_log_id: log_id.clone(),
        event: DomainEvent::TurnDelta {
            thread_id: tid.clone(),
            turn_id: turn_id.clone(),
            item_id: "msg_1".to_owned(),
            channel: TurnDeltaChannel::Text,
            delta: "Inspecting crate boundaries now.".to_owned(),
        },
    })));
    let _ = state.apply_backend_event(BackendEvent::Event(Box::new(EventEnvelope {
        seq: 13,
        event_log_id: log_id.clone(),
        event: DomainEvent::ToolStarted {
            thread_id: tid.clone(),
            turn_id: turn_id.clone(),
            item_id: "tool_1".to_owned(),
            tool_name: "shell_exec".to_owned(),
            summary: "Run check script".to_owned(),
            arguments_redacted: Some("cmd=./scripts/check".to_owned()),
            started_at_ms: 6_100,
        },
    })));
    let _ = state.apply_backend_event(BackendEvent::Event(Box::new(EventEnvelope {
        seq: 14,
        event_log_id: log_id,
        event: DomainEvent::ToolCompleted {
            thread_id: tid,
            turn_id,
            item_id: "tool_1".to_owned(),
            tool_name: "shell_exec".to_owned(),
            status: ToolStatus::Succeeded,
            summary: "All 7 gates passed".to_owned(),
            output_preview: Some("SECRET_FREE_TOOL_DETAIL_LINE".to_owned()),
            duration_ms: 420,
            completed_at_ms: 6_520,
        },
    })));

    let palette = TuiTheme::Dark.palette();
    let folded = render_to_string(&state, &palette, 120, 32);
    assert!(
        folded.contains("Audit security boundaries carefully"),
        "P0-01 user prompt from turn.started must render in transcript"
    );
    assert!(folded.contains("Inspecting crate boundaries now."));
    assert!(folded.contains("shell_exec"));
    assert!(
        !folded.contains("SECRET_FREE_TOOL_DETAIL_LINE"),
        "tool output preview must stay collapsed before Ctrl+O"
    );

    // Expand all tool outputs via Ctrl+O.
    let _ = state.handle_key(key_mod(KeyCode::Char('o'), KeyModifiers::CONTROL));
    assert!(state.are_tools_expanded());
    let expanded = render_to_string(&state, &palette, 120, 32);
    assert!(expanded.contains("cmd=./scripts/check"));
    assert!(expanded.contains("SECRET_FREE_TOOL_DETAIL_LINE"));
}

#[test]
fn anti_tail_yank_shows_new_output_badge_only_when_scrolled_up() {
    let mut state = seeded_state();
    state.set_viewport_size(120, 24);
    let log_id = EventLogId::new("log_test_1").unwrap();
    let tid = ThreadId::new("thr_attn").unwrap();
    let turn_id = TurnId::new("trn_scroll").unwrap();

    // Populate enough lines to scroll.
    let body = (0..40)
        .map(|i| format!("Line {i:02}: deterministic transcript row"))
        .collect::<Vec<_>>()
        .join("\n");
    let _ = state.apply_backend_event(BackendEvent::Event(Box::new(EventEnvelope {
        seq: 20,
        event_log_id: log_id.clone(),
        event: DomainEvent::TurnDelta {
            thread_id: tid.clone(),
            turn_id: turn_id.clone(),
            item_id: "msg_long".to_owned(),
            channel: TurnDeltaChannel::Text,
            delta: body,
        },
    })));

    assert_eq!(state.scroll_mode(), ScrollMode::FollowTail);
    assert!(!state.show_new_output_badge());

    // Leave composer to transcript and scroll up.
    let _ = state.handle_key(key(KeyCode::Esc));
    assert_eq!(state.focus(), FocusPane::Transcript);
    let _ = state.handle_key(key(KeyCode::PageUp));
    let detached_offset = match state.scroll_mode() {
        ScrollMode::Detached {
            offset,
            unseen_output,
        } => {
            assert!(!unseen_output);
            offset
        }
        ScrollMode::FollowTail => panic!("PageUp must detach from tail"),
    };

    // Push live delta -> offset MUST NOT yank, and `↓ New output` badge MUST appear.
    let _ = state.apply_backend_event(BackendEvent::Event(Box::new(EventEnvelope {
        seq: 21,
        event_log_id: log_id,
        event: DomainEvent::TurnDelta {
            thread_id: tid,
            turn_id,
            item_id: "msg_long".to_owned(),
            channel: TurnDeltaChannel::Text,
            delta: "\nFresh arriving chunk!".to_owned(),
        },
    })));
    assert_eq!(
        state.scroll_mode(),
        ScrollMode::Detached {
            offset: detached_offset,
            unseen_output: true,
        }
    );
    assert!(state.show_new_output_badge());

    let rendered = render_to_string(&state, &TuiTheme::Dark.palette(), 120, 24);
    assert!(rendered.contains("↓ New output"));

    // Press End -> snaps back to FollowTail and clears badge.
    let _ = state.handle_key(key(KeyCode::End));
    assert_eq!(state.scroll_mode(), ScrollMode::FollowTail);
    assert!(!state.show_new_output_badge());
}

#[test]
fn inline_approval_keys_1_2_3_resolve_decisions_in_transcript_focus() {
    for (digit, expected) in [
        ('1', ApprovalDecision::AllowOnce),
        ('2', ApprovalDecision::AllowAlways),
        ('3', ApprovalDecision::Reject),
    ] {
        let mut state = seeded_state();
        let rendered = render_to_string(&state, &TuiTheme::Dark.palette(), 120, 32);
        assert!(rendered.contains("[1] Allow Once"));
        assert!(rendered.contains("[2] Allow Always"));
        assert!(rendered.contains("[3] Deny"));

        // Focus transcript (non-composer) and press 1/2/3.
        state.set_focus(FocusPane::Transcript);
        let actions = state.handle_key(key(KeyCode::Char(digit)));
        assert_eq!(
            actions,
            vec![AppAction::ResolveApproval {
                approval_id: ApprovalId::new("apr_1").unwrap(),
                decision: expected,
            }]
        );
    }
}

#[test]
fn alt_m_toggles_build_and_plan_and_never_traps_shift_tab() {
    let mut state = seeded_state();
    assert_eq!(state.interaction_mode(), InteractionMode::Build);

    // Shift+Tab (`BackTab`) must NOT change mode or focus or emit actions.
    let initial_focus = state.focus();
    let backtab_actions = state.handle_key(key_mod(KeyCode::BackTab, KeyModifiers::SHIFT));
    assert_eq!(backtab_actions, Vec::<oap_tui::AppAction>::new());
    assert_eq!(state.interaction_mode(), InteractionMode::Build);
    assert_eq!(state.focus(), initial_focus);

    // Alt+M toggles Build -> Plan and emits SetInteractionMode.
    let actions = state.handle_key(key_mod(KeyCode::Char('m'), KeyModifiers::ALT));
    assert_eq!(state.interaction_mode(), InteractionMode::Plan);
    assert_eq!(
        actions,
        vec![AppAction::SetInteractionMode {
            thread_id: ThreadId::new("thr_attn").unwrap(),
            mode: InteractionMode::Plan,
        }]
    );

    // Alt+M again toggles Plan -> Build.
    let _ = state.handle_key(key_mod(KeyCode::Char('m'), KeyModifiers::ALT));
    assert_eq!(state.interaction_mode(), InteractionMode::Build);
}

#[tokio::test]
async fn local_shell_bang_attaches_context_and_double_bang_stays_local_only() {
    let mut state = seeded_state();

    // `!!echo local_only` -> attach_to_context = false.
    type_str(&mut state, "!!echo local_only");
    let actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(actions.len(), 1);
    match &actions[0] {
        AppAction::RunLocalShell {
            command,
            attach_to_context,
            ..
        } => {
            assert_eq!(command, "echo local_only");
            assert!(!attach_to_context);
        }
        other => panic!("expected RunLocalShell, got {other:?}"),
    }

    let local_out =
        run_bounded_shell("echo local_only", None, Duration::from_secs(5), 4096, false).await;
    assert_eq!(local_out.output, "local_only");
    assert_eq!(local_out.exit_code, Some(0));
    state.apply_shell_output(state.shell_origin(), local_out);
    assert!(
        state.pending_shell_context().is_empty(),
        "!!cmd must NEVER pollute pending agent prompt context"
    );

    // `!echo attached_ctx` -> attach_to_context = true.
    type_str(&mut state, "!echo attached_ctx");
    let actions = state.handle_key(key(KeyCode::Enter));
    match &actions[0] {
        AppAction::RunLocalShell {
            command,
            attach_to_context,
            ..
        } => {
            assert_eq!(command, "echo attached_ctx");
            assert!(*attach_to_context);
        }
        other => panic!("expected RunLocalShell, got {other:?}"),
    }

    let attached_out = run_bounded_shell(
        "echo attached_ctx",
        None,
        Duration::from_secs(5),
        4096,
        true,
    )
    .await;
    state.apply_shell_output(state.shell_origin(), attached_out);
    assert_eq!(state.pending_shell_context().len(), 1);

    // Sending next prompt embeds `!cmd` context and clears pending shell context.
    type_str(&mut state, "Please inspect this output");
    let send_actions = state.handle_key(key(KeyCode::Enter));
    match &send_actions[0] {
        AppAction::SendPrompt { prompt, .. } => {
            assert!(prompt.contains("attached_ctx"));
            assert!(prompt.contains("Please inspect this output"));
        }
        other => panic!("expected SendPrompt, got {other:?}"),
    }
    assert_eq!(state.pending_shell_context().len(), 0);

    // Verify bounded timeout & output truncation caps.
    let timed_out =
        run_bounded_shell("sleep 2", None, Duration::from_millis(80), 1024, false).await;
    assert!(timed_out.timed_out);

    let truncated = run_bounded_shell(
        "printf '0123456789abcdef0123456789abcdef'",
        None,
        Duration::from_secs(5),
        8,
        false,
    )
    .await;
    assert!(truncated.truncated);
    assert!(truncated.output.starts_with("01234567"));
}

#[tokio::test]
async fn slash_commands_hotkeys_copy_tree_and_diff_view() {
    let mut state = seeded_state();

    // `/hotkeys` opens overlay and renders shortcut table.
    type_str(&mut state, "/hotkeys");
    let _ = state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.overlay(), Overlay::Hotkeys);
    let overlay_view = render_to_string(&state, &TuiTheme::Dark.palette(), 100, 28);
    assert!(overlay_view.contains("OAP TUI Hotkeys & Commands"));
    assert!(overlay_view.contains("Alt+M"));
    let _ = state.handle_key(key(KeyCode::Esc));
    assert_eq!(state.overlay(), Overlay::None);

    // `/copy` emits valid OSC 52 sequence.
    type_str(&mut state, "/copy");
    let copy_actions = state.handle_key(key(KeyCode::Enter));
    match &copy_actions[0] {
        AppAction::CopyOsc52 { osc52_sequence, .. } => {
            assert!(osc52_sequence.starts_with("\x1b]52;c;"));
            assert!(osc52_sequence.ends_with('\x07'));
        }
        other => panic!("expected CopyOsc52, got {other:?}"),
    }
    assert_eq!(encode_osc52_clipboard("hello"), "\x1b]52;c;aGVsbG8=\x07");

    // `/tree feature fork` dispatches ForkThread -> baseline `thread.create` with `parent_thread_id`.
    type_str(&mut state, "/tree feature fork");
    let fork_actions = state.handle_key(key(KeyCode::Enter));
    assert_eq!(fork_actions.len(), 1);
    let mock = MockTuiBackend::new();
    let forked_thread = sample_thread("thr_fork", "feature fork", ThreadStatus::Ready);
    mock.set_thread_create_response(ThreadCreateResult {
        thread: forked_thread,
        turn_id: None,
    });
    let outcome = execute_backend_action(&mock, fork_actions[0].clone()).await;
    assert!(matches!(outcome, Some(ActionOutcome::ThreadCreated(_))));
    let calls = mock.recorded_calls();
    match &calls[0] {
        MockCall::CreateThread(params) => {
            assert_eq!(
                params.parent_thread_id,
                Some(ThreadId::new("thr_attn").unwrap())
            );
            assert_eq!(params.title.as_deref(), Some("feature fork"));
        }
        other => panic!("expected CreateThread call, got {other:?}"),
    }

    // `Alt+D` toggles Diff view and renders changed files & patch hunks.
    let diff_actions = state.handle_key(key_mod(KeyCode::Char('d'), KeyModifiers::ALT));
    assert_eq!(state.main_view(), MainView::Diff);
    assert!(matches!(
        diff_actions.first(),
        Some(AppAction::LoadDiff { .. })
    ));

    mock.set_diff_response(DiffGetResult {
        thread_id: ThreadId::new("thr_attn").unwrap(),
        workspace_id: WorkspaceId::new("ws_1").unwrap(),
        scope: DiffScope::Turn,
        turn_id: None,
        base_ref: "main".to_owned(),
        head_ref: "HEAD".to_owned(),
        diff_sha256: "abc123".to_owned(),
        excluded_base_drift_files: Vec::new(),
        files: vec![DiffFile {
            path: "crates/oap-tui/src/ui.rs".to_owned(),
            old_path: None,
            status: DiffFileStatus::Modified,
            insertions: 12,
            deletions: 2,
            patch: Some("@@ -1,2 +1,3 @@\n-old line\n+new line".to_owned()),
            hunks: vec![DiffHunkSummary {
                header: "@@ -1,2 +1,3 @@".to_owned(),
                old_start: 1,
                old_lines: 2,
                new_start: 1,
                new_lines: 3,
            }],
        }],
        truncated: false,
        current_branch: None,
        pr_eligible: None,
        pr_ineligible_reason: None,
    });
    let outcome = execute_backend_action(&mock, diff_actions[0].clone()).await;
    state.apply_action_outcome(outcome.unwrap());
    let diff_screen = render_to_string(&state, &TuiTheme::Dark.palette(), 120, 30);
    assert!(diff_screen.contains("crates/oap-tui/src/ui.rs"));
    assert!(diff_screen.contains("+new line"));
    assert!(diff_screen.contains("-old line"));
}

#[test]
fn narrow_60_col_layout_renders_compact_mode_without_clipping_and_supports_light_theme() {
    let mut state = seeded_state();
    state.set_viewport_size(60, 20);
    state.apply_shell_output(
        state.shell_origin(),
        ShellOutput {
            command: "pwd".to_owned(),
            output: "/tmp/oap".to_owned(),
            exit_code: Some(0),
            timed_out: false,
            truncated: false,
            attach_to_context: false,
        },
    );

    // Narrow 60-col viewport switches to compact mode automatically (hiding wide side rail).
    let light_palette = TuiTheme::Light.palette();
    let dark_palette = TuiTheme::Dark.palette();
    assert_ne!(light_palette.surface, dark_palette.surface);
    assert_eq!("light".parse::<TuiTheme>(), Ok(TuiTheme::Light));
    assert_eq!("dark".parse::<TuiTheme>(), Ok(TuiTheme::Dark));
    assert!("sepia".parse::<TuiTheme>().is_err());

    let screen = render_to_string(&state, &light_palette, 60, 20);
    assert!(screen.contains("[compact"));
    assert!(screen.contains("Composer"));
    assert!(screen.contains("? Keys"));
    assert!(!screen.contains("Triage [Ctrl+B]"));

    // Unicode width truncation respects CJK double-width glyphs and strips control escapes.
    let truncated = truncate_to_width("你好世界hello\x1b[31m", 6);
    assert_eq!(truncated, "你好…");

    // Ctrl+P cycles harness profiles deterministically.
    let first_harness = state.active_harness();
    let _ = state.handle_key(key_mod(KeyCode::Char('p'), KeyModifiers::CONTROL));
    assert_ne!(state.active_harness(), first_harness);

    // Generated command IDs are unique valid refinement IDs.
    let id1 = generate_command_id("tui").unwrap();
    let id2 = generate_command_id("tui").unwrap();
    assert_ne!(id1, id2);
}

#[test]
fn panic_hook_guard_restores_prior_hook_and_emits_terminal_teardown_sequences() {
    let mut bytes = Vec::new();
    restore_terminal_to_writer(&mut bytes, true).unwrap();
    let seq = String::from_utf8_lossy(&bytes);
    assert!(seq.contains("\x1b[<1u"), "must pop kitty keyboard flags");
    assert!(seq.contains("\x1b[?2004l"), "must disable bracketed paste");
    assert!(seq.contains("\x1b[?1049l"), "must leave alternate screen");

    // Verify PanicHookGuard delegates to prior hook on panic and cleanly restores prior hook
    // on Drop without leaking closures.
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let saved_original = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |_| {
        calls_ref.fetch_add(1, Ordering::SeqCst);
    }));

    // Normal (non-panicking) drop restores the prior hook cleanly without leaking wrappers.
    let guard = PanicHookGuard::install(Arc::new(AtomicBool::new(false)));
    drop(guard);
    let normal_unwind = std::panic::catch_unwind(|| {
        panic!("panic after non-unwinding drop");
    });
    assert!(normal_unwind.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Unwinding drop must invoke the prior hook once and must NEVER deadlock calling `set_hook`.
    let enhanced = Arc::new(AtomicBool::new(true));
    let unwind_result = std::panic::catch_unwind(|| {
        let _guard = PanicHookGuard::install(Arc::clone(&enhanced));
        panic!("intentional panic to verify PanicHookGuard");
    });
    assert!(unwind_result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    assert!(!enhanced.load(Ordering::Acquire));
    enhanced.store(true, Ordering::Release);
    let later = std::panic::catch_unwind(|| {
        panic!("unrelated panic following caught unwind");
    });
    assert!(later.is_err());
    assert!(enhanced.load(Ordering::Acquire));
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // Restore original test harness panic hook cleanly.
    std::panic::set_hook(saved_original);
}

#[test]
fn late_shell_output_and_queued_context_stay_with_the_submitting_thread() {
    let mut state = seeded_state();
    for (cmd, attach) in [("!echo private", true), ("!!echo private", false)] {
        type_str(&mut state, cmd);
        let actions = state.handle_key(key(KeyCode::Enter));
        let [
            AppAction::RunLocalShell {
                origin,
                command,
                attach_to_context,
                ..
            },
        ] = actions.as_slice()
        else {
            panic!("expected one local command");
        };
        assert_eq!(*attach_to_context, attach);
        let _ = state.select_thread(ThreadId::new("thr_recent").unwrap());
        state.apply_shell_output(
            origin.clone(),
            ShellOutput {
                command: command.clone(),
                output: "private bytes".to_owned(),
                exit_code: Some(0),
                timed_out: false,
                truncated: false,
                attach_to_context: attach,
            },
        );
        assert_eq!(state.active_transcript().len(), 0);
        assert_eq!(state.pending_shell_context().len(), 0);
        assert!(state.status_notice().is_none());
        type_str(&mut state, "other thread");
        assert!(matches!(
            state.handle_key(key(KeyCode::Enter)).as_slice(),
            [AppAction::SendPrompt { prompt, .. }] if prompt == "other thread"
        ));
        let _ = state.select_thread(ThreadId::new("thr_attn").unwrap());
    }
    assert_eq!(state.active_transcript().len(), 2);
    assert_eq!(state.pending_shell_context().len(), 1);
    type_str(&mut state, "inspect");
    assert!(matches!(
        state.handle_key(key(KeyCode::Enter)).as_slice(),
        [AppAction::SendPrompt { prompt, .. }] if prompt.matches("private bytes").count() == 1
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn shell_rejects_missing_cwd_and_stops_pipe_holding_descendants() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("absent");
    let result =
        run_bounded_shell("pwd", Some(&missing), Duration::from_secs(2), 1024, false).await;
    assert_eq!(result.exit_code, None);
    assert!(result.output.contains("failed to spawn"));

    let result = run_bounded_shell(
        "(sleep 0.5; echo leaked > survived) & echo started > ready; exit 0",
        Some(dir.path()),
        Duration::from_millis(200),
        1024,
        false,
    )
    .await;
    assert!(dir.path().join("ready").exists());
    assert!(result.timed_out);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(!dir.path().join("survived").exists());
}

#[tokio::test]
async fn diff_rejects_wrong_identity_scope_and_late_same_scope_response() {
    let mut state = seeded_state();
    let mock = MockTuiBackend::new();
    let first = state.handle_key(key_mod(KeyCode::Char('d'), KeyModifiers::ALT));
    let mut diff = DiffGetResult {
        thread_id: ThreadId::new("thr_attn").unwrap(),
        workspace_id: WorkspaceId::new("ws_1").unwrap(),
        scope: DiffScope::Turn,
        turn_id: None,
        base_ref: "main".to_owned(),
        head_ref: "HEAD".to_owned(),
        diff_sha256: "old".to_owned(),
        excluded_base_drift_files: Vec::new(),
        files: Vec::new(),
        truncated: false,
        current_branch: None,
        pr_eligible: None,
        pr_ineligible_reason: None,
    };
    mock.set_diff_response(diff.clone());
    let outdated = execute_backend_action(&mock, first[0].clone())
        .await
        .unwrap();
    let _ = state.handle_key(key(KeyCode::Char('s')));
    let _ = state.handle_key(key(KeyCode::Char('s')));
    let current = state.handle_key(key(KeyCode::Char('s')));
    assert_eq!(state.diff_scope(), DiffScope::Turn);
    let mut wrong_thread = diff.clone();
    wrong_thread.thread_id = ThreadId::new("thr_recent").unwrap();
    let mut wrong_workspace = diff.clone();
    wrong_workspace.workspace_id = WorkspaceId::new("ws_other").unwrap();
    let mut wrong_scope = diff.clone();
    wrong_scope.scope = DiffScope::Branch;
    for invalid in [wrong_thread, wrong_workspace, wrong_scope] {
        mock.set_diff_response(invalid);
        let response = execute_backend_action(&mock, current[0].clone())
            .await
            .unwrap();
        state.apply_action_outcome(response);
        assert!(state.diff_state().is_none());
    }
    diff.diff_sha256 = "fresh".to_owned();
    mock.set_diff_response(diff);
    let fresh = execute_backend_action(&mock, current[0].clone())
        .await
        .unwrap();
    state.apply_action_outcome(fresh);
    state.apply_action_outcome(outdated);
    assert_eq!(
        state.diff_state().map(|d| d.diff_sha256.as_str()),
        Some("fresh")
    );
    let _ = state.handle_key(key(KeyCode::Char('s')));
    assert!(state.diff_state().is_none());
}

#[test]
fn triage_buckets_separate_unseen_failure_attention_from_seen_failure_status() {
    let mut unseen_fail = sample_thread("thr_unseen_fail", "Unseen failure", ThreadStatus::Failed);
    unseen_fail.has_unseen_failure = true;

    let mut seen_fail = sample_thread("thr_seen_fail", "Seen failure", ThreadStatus::Failed);
    seen_fail.has_unseen_failure = false;

    let mut state = AppState::new(TuiTheme::Dark);
    let _ = state.apply_backend_event(BackendEvent::Snapshot {
        event_log_id: EventLogId::new("log_fail_triage").unwrap(),
        latest_seq: 1,
        projects: vec![sample_project()],
        workspaces: vec![sample_workspace()],
        threads: vec![unseen_fail, seen_fail],
        approvals: vec![],
    });

    let sections = state.triage_sections();
    let attn_ids: Vec<&str> = sections
        .iter()
        .find(|(bucket, _)| *bucket == TriageBucket::NeedsAttention)
        .map(|(_, threads)| threads.iter().map(|t| t.id.as_str()).collect())
        .unwrap_or_default();
    let recent_threads: Vec<&Thread> = sections
        .iter()
        .find(|(bucket, _)| *bucket == TriageBucket::Recent)
        .map(|(_, threads)| threads.clone())
        .unwrap_or_default();

    assert_eq!(attn_ids, vec!["thr_unseen_fail"]);
    assert_eq!(recent_threads.len(), 1);
    assert_eq!(recent_threads[0].id.as_str(), "thr_seen_fail");
    assert_eq!(recent_threads[0].status, ThreadStatus::Failed);
}

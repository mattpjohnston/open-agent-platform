#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use oap_domain::{
    ActivityVerbosity, ApprovalDecision, ApprovalId, ApprovalKind, ApprovalRequest, ApprovalStatus,
    CommandId, ConnectionOverlay, ContextEditOp, DecisionReceipt, DeliveryMode, DomainCommand,
    DomainError, DomainEvent, DomainSnapshot, EventLogId, HarnessCapabilities, HarnessKind,
    IdError, InteractionMode, MAX_ID_LEN, Orchestrator, OutboxEffectPayload, OutboxLane,
    PriorityClass, ProjectId, PromptDisposition, PtyId, QueueOp, RpcErrorCode, ThreadId,
    ThreadSection, ThreadSectionInput, ThreadStatus, ThreadStatusSignals, TrustMode,
    TurnCompletionStatus, TurnId, TurnLifecycleStatus, WorkspaceId, WorkspaceKind,
};

fn pid(s: &str) -> ProjectId {
    ProjectId::new(s).unwrap()
}

fn wid(s: &str) -> WorkspaceId {
    WorkspaceId::new(s).unwrap()
}

fn tid(s: &str) -> ThreadId {
    ThreadId::new(s).unwrap()
}

fn turn_id(s: &str) -> TurnId {
    TurnId::new(s).unwrap()
}

fn aid(s: &str) -> ApprovalId {
    ApprovalId::new(s).unwrap()
}

fn cid(s: &str) -> CommandId {
    CommandId::new(s).unwrap()
}

fn setup_base_snapshot() -> DomainSnapshot {
    let mut state = DomainSnapshot::default();
    let reg = DomainCommand::RegisterProject {
        command_id: cid("cmd_reg_1"),
        project_id: pid("proj_1"),
        default_workspace_id: wid("ws_1"),
        root_path: "/workspace/demo".to_owned(),
        name: Some("Demo".to_owned()),
        default_trust_mode: Some(TrustMode::NativeLocal),
        default_harness: Some(HarnessKind::Mock),
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, reg.clone(), 1_000).unwrap();
    state.apply_decision(&reg, &dec);
    state
}

#[test]
fn refinement_ids_validate_strict_boundaries_and_are_value_free() {
    assert!(ProjectId::new("proj_01-ABC_xyz").is_ok());
    assert!(WorkspaceId::new("ws_1").is_ok());
    assert!(ThreadId::new("thr_9").is_ok());
    assert!(TurnId::new("trn_1").is_ok());
    assert!(ApprovalId::new("apr_1").is_ok());
    assert!(CommandId::new("cmd_1").is_ok());
    assert!(PtyId::new("pty_1").is_ok());
    assert!(EventLogId::new("log_0123456789abcdef").is_ok());

    let exact_max = "a".repeat(MAX_ID_LEN);
    assert!(ThreadId::new(exact_max).is_ok());

    assert_eq!(ProjectId::new(""), Err(IdError::Empty));
    let overlong = "a".repeat(MAX_ID_LEN + 1);
    assert_eq!(
        ProjectId::new(&overlong),
        Err(IdError::TooLong {
            len: MAX_ID_LEN + 1,
            max: MAX_ID_LEN,
        })
    );

    let secret_traversal = "../secret_token_value";
    let err = ThreadId::new(secret_traversal).unwrap_err();
    assert_eq!(err, IdError::InvalidCharacter { offset: 0 });
    let msg = err.to_string();
    assert!(
        !msg.contains("secret_token_value"),
        "error message must remain value-free: {msg}"
    );

    for bad in [
        "has space",
        "tab\there",
        "line\nbreak",
        "nul\0byte",
        "dir/slash",
        "win\\slash",
        "dot.file",
        "..",
        "unicode_\u{00e9}",
    ] {
        assert!(
            CommandId::new(bad).is_err(),
            "expected invalid ID to be rejected: {bad:?}"
        );
    }
}

#[test]
fn thread_status_13_state_precedence_and_seen_failure_settling() {
    assert_eq!(ThreadStatus::ALL_BY_PRECEDENCE.len(), 13);
    for pair in ThreadStatus::ALL_BY_PRECEDENCE.windows(2) {
        assert!(
            pair[0].precedence() < pair[1].precedence(),
            "{:?} must outrank {:?}",
            pair[0],
            pair[1]
        );
    }

    // Approval beats everything else.
    let all_hot = ThreadStatusSignals {
        has_pending_approval: true,
        has_pending_input: true,
        needs_user_action: true,
        has_pending_request: true,
        connection: ConnectionOverlay::Offline,
        is_waiting: true,
        is_preparing: true,
        is_working: true,
        last_turn_failed: true,
        is_rate_limited: true,
    };
    assert_eq!(ThreadStatus::derive(all_hot), ThreadStatus::Approval);

    let mut s = all_hot;
    s.has_pending_approval = false;
    assert_eq!(ThreadStatus::derive(s), ThreadStatus::Input);
    s.has_pending_input = false;
    assert_eq!(ThreadStatus::derive(s), ThreadStatus::Action);
    s.needs_user_action = false;
    assert_eq!(ThreadStatus::derive(s), ThreadStatus::Request);
    s.has_pending_request = false;
    s.connection = ConnectionOverlay::Connecting;
    assert_eq!(ThreadStatus::derive(s), ThreadStatus::Connecting);
    s.connection = ConnectionOverlay::Reconnecting;
    assert_eq!(ThreadStatus::derive(s), ThreadStatus::Reconnecting);
    s.connection = ConnectionOverlay::Offline;
    assert_eq!(ThreadStatus::derive(s), ThreadStatus::Offline);
    s.connection = ConnectionOverlay::Connected;
    assert_eq!(ThreadStatus::derive(s), ThreadStatus::Waiting);
    s.is_waiting = false;
    assert_eq!(ThreadStatus::derive(s), ThreadStatus::Preparing);
    s.is_preparing = false;
    assert_eq!(ThreadStatus::derive(s), ThreadStatus::Working);
    s.is_working = false;
    assert_eq!(ThreadStatus::derive(s), ThreadStatus::Failed);
    s.last_turn_failed = false;
    assert_eq!(ThreadStatus::derive(s), ThreadStatus::Limited);
    s.is_rate_limited = false;
    assert_eq!(ThreadStatus::derive(s), ThreadStatus::Ready);

    assert_eq!(
        ThreadStatus::highest([
            ThreadStatus::Ready,
            ThreadStatus::Working,
            ThreadStatus::Input
        ]),
        ThreadStatus::Input
    );

    // Seen-failure attention separation preserves honest `Failed` execution status.
    assert_eq!(
        ThreadStatus::resolve_row_status(ThreadStatus::Failed, true),
        ThreadStatus::Failed
    );
    assert_eq!(
        ThreadStatus::resolve_row_status(ThreadStatus::Failed, false),
        ThreadStatus::Failed
    );
}

#[test]
fn should_recede_row_and_section_precedence_match_spec() {
    for status in [
        ThreadStatus::Preparing,
        ThreadStatus::Working,
        ThreadStatus::Waiting,
        ThreadStatus::Ready,
        ThreadStatus::Failed,
        ThreadStatus::Approval,
    ] {
        assert!(ThreadStatus::should_recede_row(status, false, false, false));
        assert!(!ThreadStatus::should_recede_row(status, true, false, false));
        assert!(!ThreadStatus::should_recede_row(status, false, true, false));
        assert!(!ThreadStatus::should_recede_row(status, false, false, true));
    }
    for non_receding in [
        ThreadStatus::Limited,
        ThreadStatus::Input,
        ThreadStatus::Action,
        ThreadStatus::Request,
        ThreadStatus::Offline,
    ] {
        assert!(!ThreadStatus::should_recede_row(
            non_receding,
            false,
            false,
            false
        ));
    }

    assert_eq!(
        ThreadSection::derive(ThreadSectionInput {
            archived: true,
            snoozed: true,
            settled: true,
            pinned: true,
            working_shelf_enabled: true,
            group_id: None,
            status: ThreadStatus::Working,
        }),
        ThreadSection::Archived
    );
    assert_eq!(
        ThreadSection::derive(ThreadSectionInput {
            archived: false,
            snoozed: true,
            settled: true,
            pinned: true,
            working_shelf_enabled: true,
            group_id: None,
            status: ThreadStatus::Working,
        }),
        ThreadSection::Snoozed
    );
    assert_eq!(
        ThreadSection::derive(ThreadSectionInput {
            archived: false,
            snoozed: false,
            settled: true,
            pinned: true,
            working_shelf_enabled: true,
            group_id: None,
            status: ThreadStatus::Working,
        }),
        ThreadSection::Settled
    );
    assert_eq!(
        ThreadSection::derive(ThreadSectionInput {
            archived: false,
            snoozed: false,
            settled: false,
            pinned: true,
            working_shelf_enabled: true,
            group_id: None,
            status: ThreadStatus::Working,
        }),
        ThreadSection::Pinned
    );
    assert_eq!(
        ThreadSection::derive(ThreadSectionInput {
            archived: false,
            snoozed: false,
            settled: false,
            pinned: false,
            working_shelf_enabled: true,
            group_id: None,
            status: ThreadStatus::Working,
        }),
        ThreadSection::Working
    );
    // Grouped threads do not move to the ungrouped Working shelf.
    assert_eq!(
        ThreadSection::derive(ThreadSectionInput {
            archived: false,
            snoozed: false,
            settled: false,
            pinned: false,
            working_shelf_enabled: true,
            group_id: Some("grp_1"),
            status: ThreadStatus::Working,
        }),
        ThreadSection::Active
    );
}

#[test]
fn dual_mode_trust_boundary_rejects_mismatched_workspace_kinds() {
    let state = setup_base_snapshot();

    let bad_local = DomainCommand::CreateWorkspace {
        command_id: cid("cmd_ws_bad_1"),
        workspace_id: wid("ws_bad_1"),
        project_id: pid("proj_1"),
        kind: WorkspaceKind::GitWorktree,
        name: None,
        path: "/workspace/demo-wt".to_owned(),
        branch: Some("feat/test".to_owned()),
        base_ref: Some("main".to_owned()),
        trust_mode: Some(TrustMode::VaultSandbox),
    };
    let err = Orchestrator::decide(&state, bad_local, 2_000).unwrap_err();
    assert_eq!(err.rpc_code(), RpcErrorCode::TrustBoundaryViolation);

    let bad_vault = DomainCommand::CreateWorkspace {
        command_id: cid("cmd_ws_bad_2"),
        workspace_id: wid("ws_bad_2"),
        project_id: pid("proj_1"),
        kind: WorkspaceKind::ContainerSandbox,
        name: None,
        path: "/sandbox/demo".to_owned(),
        branch: None,
        base_ref: None,
        trust_mode: Some(TrustMode::NativeLocal),
    };
    let err = Orchestrator::decide(&state, bad_vault, 2_000).unwrap_err();
    assert_eq!(err.rpc_code(), RpcErrorCode::TrustBoundaryViolation);
}

#[test]
fn orchestrator_idempotency_replays_cached_receipt_and_rejects_conflicts() {
    let mut state = setup_base_snapshot();

    let create_cmd = DomainCommand::CreateThread {
        command_id: cid("cmd_thr_1"),
        thread_id: tid("thr_1"),
        initial_turn_id: None,
        workspace_id: wid("ws_1"),
        title: Some("Fix parser".to_owned()),
        harness: None,
        model: None,
        interaction_mode: Some(InteractionMode::Build),
        activity_verbosity: Some(ActivityVerbosity::All),
        parent_thread_id: None,
        group_id: None,
        initial_prompt: None,
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };

    let first = Orchestrator::decide(&state, create_cmd.clone(), 2_000).unwrap();
    assert!(!first.replayed);
    assert_eq!(first.events.len(), 1);
    state.apply_decision(&create_cmd, &first);

    // Exact replay produces zero duplicate events/effects and identical receipt.
    let replay = Orchestrator::decide(&state, create_cmd, 3_000).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.events.len(), 0);
    assert_eq!(replay.effects.len(), 0);
    assert_eq!(replay.receipt, first.receipt);

    // Reusing the same CommandId with a different payload fails closed with IdempotencyConflict.
    let conflicting = DomainCommand::CreateThread {
        command_id: cid("cmd_thr_1"),
        thread_id: tid("thr_2"),
        initial_turn_id: None,
        workspace_id: wid("ws_1"),
        title: Some("Different title".to_owned()),
        harness: None,
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: None,
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let err = Orchestrator::decide(&state, conflicting, 3_500).unwrap_err();
    assert_eq!(err, DomainError::IdempotencyConflict);
    assert_eq!(err.rpc_code(), RpcErrorCode::Conflict);
}

#[test]
fn both_steer_commands_record_each_prompt_once_on_the_running_turn() {
    let mut state = setup_base_snapshot();
    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_create"),
        thread_id: tid("thr_steer"),
        initial_turn_id: Some(turn_id("trn_active")),
        workspace_id: wid("ws_1"),
        title: None,
        harness: Some(HarnessKind::Codex),
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Investigate".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let decision = Orchestrator::decide(&state, create.clone(), 2_000).unwrap();
    state.apply_decision(&create, &decision);

    let mut ids = std::collections::BTreeSet::new();
    for command in [
        DomainCommand::SendPrompt {
            command_id: cid("cmd_send"),
            thread_id: tid("thr_steer"),
            turn_id: turn_id("trn_unused"),
            queue_item_id: "q_unused".to_owned(),
            prompt: "Check logs".to_owned(),
            delivery_mode: DeliveryMode::Steer,
            interaction_mode: None,
            harness: None,
            model: None,
            harness_id: None,
            clear_model: false,
        },
        DomainCommand::SteerThread {
            command_id: cid("cmd_steer"),
            thread_id: tid("thr_steer"),
            prompt: "Check logs".to_owned(),
            queue_item_id: None,
        },
    ] {
        let decision = Orchestrator::decide(&state, command.clone(), 2_100).unwrap();
        assert!(matches!(
            decision.events.as_slice(),
            [DomainEvent::TurnMessage {
                thread_id, turn_id: active, item_id, role: oap_domain::MessageRole::User,
                content, created_at_ms: 2_100,
            }] if *thread_id == tid("thr_steer") && *active == turn_id("trn_active")
                && content == "Check logs" && ids.insert(item_id.clone())
        ));
        state.apply_decision(&command, &decision);
        let replay = Orchestrator::decide(&state, command, 2_200).unwrap();
        assert!(replay.replayed && replay.events.is_empty() && replay.effects.is_empty());
    }
}

#[test]
fn approval_pending_blocks_send_and_resolution_broadcasts_dismissal() {
    let mut state = setup_base_snapshot();

    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_thr_apr"),
        thread_id: tid("thr_apr"),
        initial_turn_id: Some(turn_id("trn_1")),
        workspace_id: wid("ws_1"),
        title: Some("Approval test".to_owned()),
        harness: None,
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Run migrations".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 2_000).unwrap();
    state.apply_decision(&create, &dec);

    let req_apr = DomainCommand::RequestApproval {
        command_id: cid("cmd_req_apr_1"),
        approval: ApprovalRequest {
            id: aid("apr_1"),
            thread_id: tid("thr_apr"),
            turn_id: Some(turn_id("trn_1")),
            kind: ApprovalKind::Command,
            status: ApprovalStatus::Pending,
            title: "Run cargo test".to_owned(),
            summary: "Execute unit tests".to_owned(),
            arguments_redacted: Some("cargo test".to_owned()),
            patch_preview: None,
            proposed_always_patterns: None,
            decision: None,
            feedback: None,
            created_at_ms: 2_100,
            resolved_at_ms: None,
        },
    };
    let dec = Orchestrator::decide(&state, req_apr.clone(), 2_100).unwrap();
    state.apply_decision(&req_apr, &dec);

    assert_eq!(
        state.threads.get(&tid("thr_apr")).unwrap().status,
        ThreadStatus::Approval
    );

    // SendPrompt must fail closed with ApprovalPending.
    let blocked_send = DomainCommand::SendPrompt {
        command_id: cid("cmd_send_blocked"),
        thread_id: tid("thr_apr"),
        turn_id: turn_id("trn_2"),
        queue_item_id: "q_1".to_owned(),
        prompt: "Also refactor".to_owned(),
        delivery_mode: DeliveryMode::Steer,
        interaction_mode: None,
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    let err = Orchestrator::decide(&state, blocked_send, 2_200).unwrap_err();
    assert_eq!(err, DomainError::ApprovalPending);
    assert_eq!(err.rpc_code(), RpcErrorCode::ApprovalPending);

    // Resolving emits approval.resolved for cross-client dismissal and forwards effect.
    let resolve = DomainCommand::ResolveApproval {
        command_id: cid("cmd_res_apr_1"),
        approval_id: aid("apr_1"),
        decision: ApprovalDecision::AllowOnce,
        feedback: Some("looks good".to_owned()),
        resolved_by: Some("operator".to_owned()),
    };
    let dec = Orchestrator::decide(&state, resolve.clone(), 2_300).unwrap();
    assert!(dec.events.iter().any(|ev| matches!(
        ev,
        DomainEvent::ApprovalResolved {
            approval_id,
            decision: ApprovalDecision::AllowOnce,
            ..
        } if *approval_id == aid("apr_1")
    )));
    assert_eq!(dec.effects.len(), 1);
    assert_eq!(dec.effects[0].lane, OutboxLane::ProviderTurn);
    assert!(matches!(
        dec.effects[0].payload,
        OutboxEffectPayload::ForwardApprovalResolution { .. }
    ));

    state.apply_decision(&resolve, &dec);
    let thr = state.threads.get(&tid("thr_apr")).unwrap();
    assert!(!thr.has_pending_approval);
    assert_eq!(thr.status, ThreadStatus::Working);

    // Double-resolving an already-resolved approval with a new command_id fails with Conflict.
    let double_resolve = DomainCommand::ResolveApproval {
        command_id: cid("cmd_res_apr_again"),
        approval_id: aid("apr_1"),
        decision: ApprovalDecision::Reject,
        feedback: None,
        resolved_by: None,
    };
    assert_eq!(
        Orchestrator::decide(&state, double_resolve, 2_400)
            .unwrap_err()
            .rpc_code(),
        RpcErrorCode::Conflict
    );
}

#[test]
fn craft_mode_preempts_chore_and_is_strictly_unlimited() {
    let mut state = setup_base_snapshot();
    state.chore_max_concurrent = 1;

    // First Chore turn starts cleanly.
    let chore1 = DomainCommand::CreateThread {
        command_id: cid("cmd_chore_1"),
        thread_id: tid("thr_chore_1"),
        initial_turn_id: Some(turn_id("trn_chore_1")),
        workspace_id: wid("ws_1"),
        title: Some("Chore 1".to_owned()),
        harness: None,
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Lint repo".to_owned()),
        priority_class: PriorityClass::Chore,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, chore1.clone(), 2_000).unwrap();
    state.apply_decision(&chore1, &dec);

    // Second concurrent Chore hits capacity cap.
    let chore2 = DomainCommand::CreateThread {
        command_id: cid("cmd_chore_2"),
        thread_id: tid("thr_chore_2"),
        initial_turn_id: Some(turn_id("trn_chore_2")),
        workspace_id: wid("ws_1"),
        title: Some("Chore 2".to_owned()),
        harness: None,
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Check deps".to_owned()),
        priority_class: PriorityClass::Chore,
        harness_id: None,
    };
    assert_eq!(
        Orchestrator::decide(&state, chore2, 2_100).unwrap_err(),
        DomainError::ChoreCapacityExceeded
    );

    // Even with chore budget exhausted AND chore slots full, Craft mode is strictly unlimited!
    state.chore_budget_exhausted = true;
    assert!(PriorityClass::Craft.preempts(PriorityClass::Chore));
    assert!(!PriorityClass::Chore.preempts(PriorityClass::Craft));

    let craft = DomainCommand::CreateThread {
        command_id: cid("cmd_craft_1"),
        thread_id: tid("thr_craft_1"),
        initial_turn_id: Some(turn_id("trn_craft_1")),
        workspace_id: wid("ws_1"),
        title: Some("Interactive Craft".to_owned()),
        harness: None,
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Build OAP v2".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, craft.clone(), 2_200).unwrap();
    assert_eq!(dec.effects.len(), 1);
    assert_eq!(dec.effects[0].lane, OutboxLane::ProviderTurn);
}

#[test]
fn seen_failure_settling_and_cancel_lane_interrupt_flow() {
    let mut state = setup_base_snapshot();

    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_t_flow"),
        thread_id: tid("thr_flow"),
        initial_turn_id: Some(turn_id("trn_1")),
        workspace_id: wid("ws_1"),
        title: Some("Flow test".to_owned()),
        harness: None,
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Start".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 2_000).unwrap();
    state.apply_decision(&create, &dec);

    // Interrupt dispatches strictly on Cancel lane.
    let interrupt = DomainCommand::InterruptThread {
        command_id: cid("cmd_int_1"),
        thread_id: tid("thr_flow"),
        reason: Some("Esc Esc".to_owned()),
    };
    let dec = Orchestrator::decide(&state, interrupt.clone(), 2_100).unwrap();
    assert_eq!(dec.effects.len(), 1);
    assert_eq!(dec.effects[0].lane, OutboxLane::Cancel);
    state.apply_decision(&interrupt, &dec);

    // Complete turn with Failed -> status is Failed with unseen failure.
    let fail = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_fail_1"),
        thread_id: tid("thr_flow"),
        turn_id: turn_id("trn_1"),
        status: TurnCompletionStatus::Failed,
        summary: Some("compile error".to_owned()),
        error_code: Some(RpcErrorCode::InternalError),
        quiet: false,
        duration_ms: 500,
    };
    let dec = Orchestrator::decide(&state, fail.clone(), 2_500).unwrap();
    state.apply_decision(&fail, &dec);
    let thr = state.threads.get(&tid("thr_flow")).unwrap();
    assert_eq!(thr.status, ThreadStatus::Failed);
    assert!(thr.has_unseen_failure);
    assert!(!thr.should_recede_row(false));

    // Visiting thread clears unseen-failure attention without erasing `Failed` execution status;
    // the row visually recedes when unselected.
    let visit = DomainCommand::SetTriage {
        command_id: cid("cmd_visit_1"),
        thread_id: tid("thr_flow"),
        pinned: None,
        settled: None,
        archived: None,
        snoozed: None,
        snoozed_until_ms: None,
        mark_visited: true,
        interaction_mode: None,
        activity_verbosity: None,
        title: None,
    };
    let dec = Orchestrator::decide(&state, visit.clone(), 2_600).unwrap();
    state.apply_decision(&visit, &dec);
    let thr = state.threads.get(&tid("thr_flow")).unwrap();
    assert!(!thr.has_unseen_failure);
    assert_eq!(thr.status, ThreadStatus::Failed);
    assert_eq!(thr.resolved_row_status(), ThreadStatus::Failed);
    assert!(thr.should_recede_row(false));
    assert!(!thr.should_recede_row(true));
}

#[test]
fn checkpoint_barrier_queue_mutations_and_context_edit_validation() {
    let mut state = setup_base_snapshot();

    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_t_ckpt"),
        thread_id: tid("thr_flow"),
        initial_turn_id: Some(turn_id("trn_2")),
        workspace_id: wid("ws_1"),
        title: Some("Checkpoint test".to_owned()),
        harness: None,
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Fix compile error".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 3_000).unwrap();
    state.apply_decision(&create, &dec);

    let done2 = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_done_2"),
        thread_id: tid("thr_flow"),
        turn_id: turn_id("trn_2"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("fixed".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 400,
    };
    let dec = Orchestrator::decide(&state, done2.clone(), 3_400).unwrap();
    assert_eq!(dec.effects.len(), 1);
    assert_eq!(dec.effects[0].lane, OutboxLane::Checkpoint);
    state.apply_decision(&done2, &dec);

    // Immediate steer while checkpoint is pending hits CheckpointBarrierPending.
    let blocked_by_ckpt = DomainCommand::SendPrompt {
        command_id: cid("cmd_send_barrier"),
        thread_id: tid("thr_flow"),
        turn_id: turn_id("trn_3"),
        queue_item_id: "q_2".to_owned(),
        prompt: "Next step".to_owned(),
        delivery_mode: DeliveryMode::Steer,
        interaction_mode: None,
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    assert_eq!(
        Orchestrator::decide(&state, blocked_by_ckpt, 3_450).unwrap_err(),
        DomainError::CheckpointBarrierPending
    );

    // Queuing behind the checkpoint barrier succeeds.
    let queued = DomainCommand::SendPrompt {
        command_id: cid("cmd_queue_barrier"),
        thread_id: tid("thr_flow"),
        turn_id: turn_id("trn_3"),
        queue_item_id: "q_item_1".to_owned(),
        prompt: "Follow up after checkpoint".to_owned(),
        delivery_mode: DeliveryMode::Queue,
        interaction_mode: None,
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    let dec = Orchestrator::decide(&state, queued.clone(), 3_460).unwrap();
    assert!(matches!(
        dec.receipt,
        DecisionReceipt::PromptAccepted {
            disposition: PromptDisposition::Queued,
            ..
        }
    ));
    state.apply_decision(&queued, &dec);

    let enq2 = DomainCommand::MutateQueue {
        command_id: cid("cmd_q_enq"),
        thread_id: tid("thr_flow"),
        op: QueueOp::Enqueue,
        prompt: Some("Second follow up".to_owned()),
        queue_item_id: Some("q_item_2".to_owned()),
        target_index: None,
    };
    let dec = Orchestrator::decide(&state, enq2.clone(), 3_470).unwrap();
    state.apply_decision(&enq2, &dec);

    let reorder = DomainCommand::MutateQueue {
        command_id: cid("cmd_q_reorder"),
        thread_id: tid("thr_flow"),
        op: QueueOp::Reorder,
        prompt: None,
        queue_item_id: Some("q_item_2".to_owned()),
        target_index: Some(0),
    };
    let dec = Orchestrator::decide(&state, reorder.clone(), 3_480).unwrap();
    state.apply_decision(&reorder, &dec);
    assert_eq!(
        state.threads.get(&tid("thr_flow")).unwrap().queue[0].queue_item_id,
        "q_item_2"
    );

    // Checkpoint capture lifts the barrier; with next_turn_id = None, queued items are flagged Stranded.
    let ckpt = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_ckpt_2"),
        thread_id: tid("thr_flow"),
        turn_id: turn_id("trn_2"),
        git_ref: "refs/oap/checkpoints/thr_flow/trn_2".to_owned(),
        diff_sha256: "abc123".to_owned(),
        files_changed: 2,
        insertions: 10,
        deletions: 3,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: None,
    };
    let dec = Orchestrator::decide(&state, ckpt.clone(), 3_500).unwrap();
    state.apply_decision(&ckpt, &dec);
    assert!(!state.pending_checkpoints.contains(&tid("thr_flow")));
    let thr = state.threads.get(&tid("thr_flow")).unwrap();
    assert_eq!(thr.status, ThreadStatus::Ready);
    assert!(
        thr.queue
            .iter()
            .all(|q| q.state == oap_domain::QueuedTurnState::Stranded)
    );
}

#[test]
fn checkpoint_failed_keeps_barrier_active_and_recovery_clears_it() {
    let mut state = setup_base_snapshot();
    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_cf_thr"),
        thread_id: tid("thr_cf"),
        initial_turn_id: Some(turn_id("trn_cf_1")),
        workspace_id: wid("ws_1"),
        title: Some("Checkpoint fail test".to_owned()),
        harness: None,
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Edit file".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 1_000).unwrap();
    state.apply_decision(&create, &dec);

    let done = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_cf_done"),
        thread_id: tid("thr_cf"),
        turn_id: turn_id("trn_cf_1"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("edited".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 100,
    };
    let dec = Orchestrator::decide(&state, done.clone(), 1_100).unwrap();
    state.apply_decision(&done, &dec);

    let failed = DomainCommand::RecordCheckpointFailed {
        command_id: cid("cmd_cf_fail"),
        thread_id: tid("thr_cf"),
        turn_id: turn_id("trn_cf_1"),
        error_code: RpcErrorCode::InternalError,
        message: "git index lock contention".to_owned(),
        failed_at_ms: 1_200,
    };
    let dec = Orchestrator::decide(&state, failed.clone(), 1_200).unwrap();
    assert!(dec.events.iter().any(|ev| ev.kind() == "checkpoint.failed"));
    state.apply_decision(&failed, &dec);

    // Barrier stays active and failure is surfaced explicitly.
    assert!(state.pending_checkpoints.contains(&tid("thr_cf")));
    let thr = state.threads.get(&tid("thr_cf")).unwrap();
    assert_eq!(thr.status, ThreadStatus::Failed);
    assert!(thr.has_unseen_failure);
    assert_eq!(
        state.turns.get(&turn_id("trn_cf_1")).unwrap().status,
        oap_domain::TurnLifecycleStatus::CheckpointFailed
    );

    let blocked = DomainCommand::SendPrompt {
        command_id: cid("cmd_cf_blocked"),
        thread_id: tid("thr_cf"),
        turn_id: turn_id("trn_cf_2"),
        queue_item_id: "q_cf".to_owned(),
        prompt: "Proceed anyway".to_owned(),
        delivery_mode: DeliveryMode::Steer,
        interaction_mode: None,
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    assert_eq!(
        Orchestrator::decide(&state, blocked, 1_250).unwrap_err(),
        DomainError::CheckpointBarrierPending
    );

    // Retrying checkpoint (including skipped_non_git) clears barrier and failure state.
    let recovered = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_cf_ok"),
        thread_id: tid("thr_cf"),
        turn_id: turn_id("trn_cf_1"),
        git_ref: String::new(),
        diff_sha256: String::new(),
        files_changed: 0,
        insertions: 0,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: true,
        next_turn_id: None,
    };
    let dec = Orchestrator::decide(&state, recovered.clone(), 1_300).unwrap();
    state.apply_decision(&recovered, &dec);
    assert!(!state.pending_checkpoints.contains(&tid("thr_cf")));
    let thr = state.threads.get(&tid("thr_cf")).unwrap();
    assert_eq!(thr.status, ThreadStatus::Ready);
    assert!(!thr.has_unseen_failure);
}

#[test]
fn checkpoint_captured_auto_progresses_oldest_queued_turn_and_strands_if_approval_pending() {
    let mut state = setup_base_snapshot();
    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_qp_thr"),
        thread_id: tid("thr_qp"),
        initial_turn_id: Some(turn_id("trn_qp_1")),
        workspace_id: wid("ws_1"),
        title: Some("Auto queue".to_owned()),
        harness: None,
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("First turn".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 1_000).unwrap();
    state.apply_decision(&create, &dec);

    // Enqueue two follow-up prompts while turn 1 runs.
    for (cmd, qid, text) in [
        ("cmd_qp_q1", "q_1", "Second turn"),
        ("cmd_qp_q2", "q_2", "Third turn"),
    ] {
        let q = DomainCommand::SendPrompt {
            command_id: cid(cmd),
            thread_id: tid("thr_qp"),
            turn_id: turn_id("trn_unused"),
            queue_item_id: qid.to_owned(),
            prompt: text.to_owned(),
            delivery_mode: DeliveryMode::Queue,
            interaction_mode: None,
            harness: None,
            model: None,
            harness_id: None,
            clear_model: false,
        };
        let dec = Orchestrator::decide(&state, q.clone(), 1_050).unwrap();
        state.apply_decision(&q, &dec);
    }

    let done1 = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_qp_done1"),
        thread_id: tid("thr_qp"),
        turn_id: turn_id("trn_qp_1"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("done 1".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 100,
    };
    let dec = Orchestrator::decide(&state, done1.clone(), 1_100).unwrap();
    state.apply_decision(&done1, &dec);

    // Capturing checkpoint automatically dequeues q_1 and launches trn_qp_2.
    let ckpt1 = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_qp_ckpt1"),
        thread_id: tid("thr_qp"),
        turn_id: turn_id("trn_qp_1"),
        git_ref: "refs/oap/checkpoints/thr_qp/trn_qp_1".to_owned(),
        diff_sha256: "sha1".to_owned(),
        files_changed: 1,
        insertions: 1,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: Some(turn_id("trn_qp_2")),
    };
    let dec = Orchestrator::decide(&state, ckpt1.clone(), 1_200).unwrap();
    assert_eq!(
        dec.receipt,
        DecisionReceipt::CheckpointCaptured {
            thread_id: tid("thr_qp"),
            turn_id: turn_id("trn_qp_1"),
            started_next_turn_id: Some(turn_id("trn_qp_2")),
        }
    );
    assert!(dec.events.iter().any(|e| matches!(
        e,
        DomainEvent::TurnStarted { turn_id, prompt, .. }
            if *turn_id == TurnId::new("trn_qp_2").unwrap() && prompt == "Second turn"
    )));
    assert_eq!(dec.effects.len(), 1);
    assert_eq!(dec.effects[0].lane, OutboxLane::ProviderTurn);
    assert!(matches!(
        &dec.effects[0].payload,
        OutboxEffectPayload::StartTurn { turn_id, prompt, .. }
            if *turn_id == TurnId::new("trn_qp_2").unwrap() && prompt == "Second turn"
    ));
    state.apply_decision(&ckpt1, &dec);
    let thr = state.threads.get(&tid("thr_qp")).unwrap();
    assert_eq!(thr.status, ThreadStatus::Working);
    assert_eq!(thr.queue.len(), 1);
    assert_eq!(thr.queue[0].queue_item_id, "q_2");

    // Interrupt turn 2 records turn-specific cancel intent on trn_qp_2 only.
    let int2 = DomainCommand::InterruptThread {
        command_id: cid("cmd_qp_int2"),
        thread_id: tid("thr_qp"),
        reason: Some("stop".to_owned()),
    };
    let dec = Orchestrator::decide(&state, int2.clone(), 1_250).unwrap();
    assert!(matches!(
        &dec.effects[0].payload,
        OutboxEffectPayload::InterruptTurn {
            turn_id: Some(tid),
            requested_at_ms: 1_250,
            ..
        } if *tid == TurnId::new("trn_qp_2").unwrap()
    ));
    state.apply_decision(&int2, &dec);
    assert_eq!(
        state
            .turns
            .get(&turn_id("trn_qp_2"))
            .unwrap()
            .cancel_requested_at_ms,
        Some(1_250)
    );
    assert_eq!(
        state
            .turns
            .get(&turn_id("trn_qp_1"))
            .unwrap()
            .cancel_requested_at_ms,
        None
    );

    // If a pending approval blocks auto-start on checkpoint completion, remaining queue is flagged Stranded.
    let done2 = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_qp_done2"),
        thread_id: tid("thr_qp"),
        turn_id: turn_id("trn_qp_2"),
        status: TurnCompletionStatus::Succeeded,
        summary: None,
        error_code: None,
        quiet: false,
        duration_ms: 80,
    };
    let dec = Orchestrator::decide(&state, done2.clone(), 1_300).unwrap();
    state.apply_decision(&done2, &dec);

    let apr = DomainCommand::RequestApproval {
        command_id: cid("cmd_qp_apr"),
        approval: ApprovalRequest {
            id: aid("apr_qp"),
            thread_id: tid("thr_qp"),
            turn_id: Some(turn_id("trn_qp_2")),
            kind: ApprovalKind::Command,
            status: ApprovalStatus::Pending,
            title: "Check".to_owned(),
            summary: "Confirm".to_owned(),
            arguments_redacted: None,
            patch_preview: None,
            proposed_always_patterns: None,
            decision: None,
            feedback: None,
            created_at_ms: 1_310,
            resolved_at_ms: None,
        },
    };
    let dec = Orchestrator::decide(&state, apr.clone(), 1_310).unwrap();
    state.apply_decision(&apr, &dec);

    let ckpt2 = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_qp_ckpt2"),
        thread_id: tid("thr_qp"),
        turn_id: turn_id("trn_qp_2"),
        git_ref: "refs/oap/checkpoints/thr_qp/trn_qp_2".to_owned(),
        diff_sha256: "sha2".to_owned(),
        files_changed: 0,
        insertions: 0,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: Some(turn_id("trn_qp_3")),
    };
    let dec = Orchestrator::decide(&state, ckpt2.clone(), 1_320).unwrap();
    assert_eq!(
        dec.receipt,
        DecisionReceipt::CheckpointCaptured {
            thread_id: tid("thr_qp"),
            turn_id: turn_id("trn_qp_2"),
            started_next_turn_id: None,
        }
    );
    assert_eq!(dec.effects.len(), 0);
    state.apply_decision(&ckpt2, &dec);
    let thr = state.threads.get(&tid("thr_qp")).unwrap();
    assert_eq!(thr.queue.len(), 1);
    assert_eq!(thr.queue[0].state, oap_domain::QueuedTurnState::Stranded);
}

#[test]
fn context_edit_replace_requires_replacement_text_and_emits_append_event() {
    let mut state = setup_base_snapshot();
    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_t_ce"),
        thread_id: tid("thr_ce"),
        initial_turn_id: None,
        workspace_id: wid("ws_1"),
        title: Some("Context edit test".to_owned()),
        harness: None,
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: None,
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 3_000).unwrap();
    state.apply_decision(&create, &dec);

    let bad_edit = DomainCommand::AppendContextEdit {
        command_id: cid("cmd_ce_bad"),
        thread_id: tid("thr_ce"),
        edit_id: "ce_1".to_owned(),
        target_item_id: "item_1".to_owned(),
        op: ContextEditOp::Replace,
        replacement_text: None,
    };
    assert_eq!(
        Orchestrator::decide(&state, bad_edit, 3_600)
            .unwrap_err()
            .rpc_code(),
        RpcErrorCode::InvalidParams
    );

    let good_edit = DomainCommand::AppendContextEdit {
        command_id: cid("cmd_ce_ok"),
        thread_id: tid("thr_ce"),
        edit_id: "ce_2".to_owned(),
        target_item_id: "item_1".to_owned(),
        op: ContextEditOp::Omit,
        replacement_text: None,
    };
    let dec = Orchestrator::decide(&state, good_edit, 3_610).unwrap();
    assert_eq!(dec.events.len(), 1);
    assert_eq!(dec.events[0].kind(), "context_edit.appended");
}

#[test]
fn duplicate_checkpoint_captured_for_finalized_turn_is_rejected_and_prevents_double_dequeue() {
    let mut state = setup_base_snapshot();

    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_dup_thr"),
        thread_id: tid("thr_dup"),
        initial_turn_id: Some(turn_id("trn_dup_1")),
        workspace_id: wid("ws_1"),
        title: Some("Dup checkpoint test".to_owned()),
        harness: Some(HarnessKind::Mock),
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Turn 1".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 1_000).unwrap();
    state.apply_decision(&create, &dec);

    // Enqueue two follow-ups.
    for (cmd, qid, prompt) in [
        ("cmd_dup_q1", "q_1", "Turn 2"),
        ("cmd_dup_q2", "q_2", "Turn 3"),
    ] {
        let q = DomainCommand::SendPrompt {
            command_id: cid(cmd),
            thread_id: tid("thr_dup"),
            turn_id: turn_id("trn_unused"),
            queue_item_id: qid.to_owned(),
            prompt: prompt.to_owned(),
            delivery_mode: DeliveryMode::Queue,
            interaction_mode: None,
            harness: None,
            model: None,
            harness_id: None,
            clear_model: false,
        };
        let dec = Orchestrator::decide(&state, q.clone(), 1_050).unwrap();
        state.apply_decision(&q, &dec);
    }

    // Recording checkpoint while turn is still Running must be rejected.
    let early_ckpt = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_dup_early"),
        thread_id: tid("thr_dup"),
        turn_id: turn_id("trn_dup_1"),
        git_ref: "refs/oap/checkpoints/thr_dup/trn_dup_1".to_owned(),
        diff_sha256: "early".to_owned(),
        files_changed: 0,
        insertions: 0,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: Some(turn_id("trn_dup_x")),
    };
    assert_eq!(
        Orchestrator::decide(&state, early_ckpt, 1_080)
            .unwrap_err()
            .rpc_code(),
        RpcErrorCode::Conflict
    );

    let done = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_dup_done"),
        thread_id: tid("thr_dup"),
        turn_id: turn_id("trn_dup_1"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("ok".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 100,
    };
    let dec = Orchestrator::decide(&state, done.clone(), 1_100).unwrap();
    state.apply_decision(&done, &dec);

    // First RecordCheckpointCaptured finalizes trn_dup_1 and dequeues q_1 into trn_dup_2.
    let ckpt1 = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_dup_ckpt1"),
        thread_id: tid("thr_dup"),
        turn_id: turn_id("trn_dup_1"),
        git_ref: "refs/oap/checkpoints/thr_dup/trn_dup_1".to_owned(),
        diff_sha256: "sha1".to_owned(),
        files_changed: 1,
        insertions: 2,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: Some(turn_id("trn_dup_2")),
    };
    let dec = Orchestrator::decide(&state, ckpt1.clone(), 1_200).unwrap();
    state.apply_decision(&ckpt1, &dec);
    assert_eq!(
        state.turns.get(&turn_id("trn_dup_1")).unwrap().status,
        TurnLifecycleStatus::Succeeded
    );
    assert_eq!(state.threads.get(&tid("thr_dup")).unwrap().queue.len(), 1);

    // Duplicate RecordCheckpointCaptured with a fresh command_id for already-Succeeded trn_dup_1
    // MUST fail with Conflict and MUST NOT dequeue q_2!
    let dup_ckpt = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_dup_ckpt2"),
        thread_id: tid("thr_dup"),
        turn_id: turn_id("trn_dup_1"),
        git_ref: "refs/oap/checkpoints/thr_dup/trn_dup_1".to_owned(),
        diff_sha256: "sha1".to_owned(),
        files_changed: 1,
        insertions: 2,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: Some(turn_id("trn_dup_3")),
    };
    let err = Orchestrator::decide(&state, dup_ckpt, 1_250).unwrap_err();
    assert!(matches!(err, DomainError::Conflict(_)));
    assert_eq!(err.rpc_code(), RpcErrorCode::Conflict);
    // q_2 remains untouched in the queue.
    assert_eq!(
        state.threads.get(&tid("thr_dup")).unwrap().queue[0].queue_item_id,
        "q_2"
    );

    // Duplicate RecordCheckpointFailed on already-Succeeded turn also fails with Conflict.
    let late_fail = DomainCommand::RecordCheckpointFailed {
        command_id: cid("cmd_dup_late_fail"),
        thread_id: tid("thr_dup"),
        turn_id: turn_id("trn_dup_1"),
        error_code: RpcErrorCode::InternalError,
        message: "late error".to_owned(),
        failed_at_ms: 1_260,
    };
    assert!(matches!(
        Orchestrator::decide(&state, late_fail, 1_260).unwrap_err(),
        DomainError::Conflict(_)
    ));
}

#[test]
fn retry_checkpoint_transitions_failed_turn_back_to_awaiting_and_reenqueues_effect() {
    let mut state = setup_base_snapshot();

    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_rc_thr"),
        thread_id: tid("thr_rc"),
        initial_turn_id: Some(turn_id("trn_rc_1")),
        workspace_id: wid("ws_1"),
        title: Some("Retry checkpoint".to_owned()),
        harness: Some(HarnessKind::Mock),
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Patch code".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 1_000).unwrap();
    state.apply_decision(&create, &dec);

    // Cannot retry while turn is still Running.
    let running_retry = DomainCommand::RetryCheckpoint {
        command_id: cid("cmd_rc_running"),
        thread_id: tid("thr_rc"),
        turn_id: turn_id("trn_rc_1"),
        requested_at_ms: 1_050,
    };
    assert!(matches!(
        Orchestrator::decide(&state, running_retry, 1_050).unwrap_err(),
        DomainError::Conflict(_)
    ));

    let done = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_rc_done"),
        thread_id: tid("thr_rc"),
        turn_id: turn_id("trn_rc_1"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("patched".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 100,
    };
    let dec = Orchestrator::decide(&state, done.clone(), 1_100).unwrap();
    state.apply_decision(&done, &dec);

    // Explicit RetryCheckpoint IS allowed while turn is in AwaitingCheckpoint so operators are
    // never locked out after transient failures.
    let awaiting_retry = DomainCommand::RetryCheckpoint {
        command_id: cid("cmd_rc_awaiting"),
        thread_id: tid("thr_rc"),
        turn_id: turn_id("trn_rc_1"),
        requested_at_ms: 1_150,
    };
    let dec = Orchestrator::decide(&state, awaiting_retry.clone(), 1_150).unwrap();
    assert_eq!(dec.effects.len(), 1);
    assert_eq!(dec.effects[0].lane, OutboxLane::Checkpoint);
    state.apply_decision(&awaiting_retry, &dec);
    assert_eq!(
        state.turns.get(&turn_id("trn_rc_1")).unwrap().status,
        TurnLifecycleStatus::AwaitingCheckpoint
    );

    // Mark checkpoint failed.
    let fail = DomainCommand::RecordCheckpointFailed {
        command_id: cid("cmd_rc_fail"),
        thread_id: tid("thr_rc"),
        turn_id: turn_id("trn_rc_1"),
        error_code: RpcErrorCode::InternalError,
        message: "git lock busy".to_owned(),
        failed_at_ms: 1_200,
    };
    let dec = Orchestrator::decide(&state, fail.clone(), 1_200).unwrap();
    state.apply_decision(&fail, &dec);
    assert_eq!(
        state.turns.get(&turn_id("trn_rc_1")).unwrap().status,
        TurnLifecycleStatus::CheckpointFailed
    );
    assert_eq!(
        state
            .turns
            .get(&turn_id("trn_rc_1"))
            .unwrap()
            .checkpoint_error
            .as_deref(),
        Some("git lock busy")
    );
    assert_eq!(
        state.threads.get(&tid("thr_rc")).unwrap().status,
        ThreadStatus::Failed
    );

    // RetryCheckpoint re-enqueues CaptureCheckpoint, resets turn -> AwaitingCheckpoint,
    // clears checkpoint_error, and sets thread status -> Waiting.
    let retry = DomainCommand::RetryCheckpoint {
        command_id: cid("cmd_rc_retry"),
        thread_id: tid("thr_rc"),
        turn_id: turn_id("trn_rc_1"),
        requested_at_ms: 1_300,
    };
    let dec = Orchestrator::decide(&state, retry.clone(), 1_300).unwrap();
    assert_eq!(dec.method, "thread.retry_checkpoint");
    assert_eq!(dec.effects.len(), 1);
    assert_eq!(dec.effects[0].lane, OutboxLane::Checkpoint);
    assert_eq!(
        dec.effects[0].payload,
        OutboxEffectPayload::CaptureCheckpoint {
            thread_id: tid("thr_rc"),
            turn_id: turn_id("trn_rc_1"),
            workspace_id: wid("ws_1"),
        }
    );
    assert!(matches!(
        &dec.receipt,
        DecisionReceipt::CheckpointRetried {
            thread_id,
            turn_id,
            thread,
        } if *thread_id == tid("thr_rc")
            && *turn_id == TurnId::new("trn_rc_1").unwrap()
            && thread.status == ThreadStatus::Waiting
    ));

    state.apply_decision(&retry, &dec);
    let turn = state.turns.get(&turn_id("trn_rc_1")).unwrap();
    assert_eq!(turn.status, TurnLifecycleStatus::AwaitingCheckpoint);
    assert_eq!(turn.checkpoint_error, None);
    assert_eq!(turn.error_code, None);
    let thr = state.threads.get(&tid("thr_rc")).unwrap();
    assert_eq!(thr.status, ThreadStatus::Waiting);
    assert!(!thr.has_unseen_failure);
    assert!(state.pending_checkpoints.contains(&tid("thr_rc")));

    // Completing the retried checkpoint finalizes the turn cleanly.
    let captured = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_rc_cap"),
        thread_id: tid("thr_rc"),
        turn_id: turn_id("trn_rc_1"),
        git_ref: "refs/oap/checkpoints/thr_rc/trn_rc_1".to_owned(),
        diff_sha256: "abc".to_owned(),
        files_changed: 1,
        insertions: 3,
        deletions: 1,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: None,
    };
    let dec = Orchestrator::decide(&state, captured.clone(), 1_400).unwrap();
    state.apply_decision(&captured, &dec);
    assert_eq!(
        state.turns.get(&turn_id("trn_rc_1")).unwrap().status,
        TurnLifecycleStatus::Succeeded
    );
    assert_eq!(
        state.threads.get(&tid("thr_rc")).unwrap().status,
        ThreadStatus::Ready
    );
    assert!(!state.pending_checkpoints.contains(&tid("thr_rc")));

    // Retrying an already-Succeeded turn is rejected with Conflict.
    let post_success_retry = DomainCommand::RetryCheckpoint {
        command_id: cid("cmd_rc_after_ok"),
        thread_id: tid("thr_rc"),
        turn_id: turn_id("trn_rc_1"),
        requested_at_ms: 1_410,
    };
    assert!(matches!(
        Orchestrator::decide(&state, post_success_retry, 1_410).unwrap_err(),
        DomainError::Conflict(_)
    ));
}

#[test]
fn harness_capabilities_enforce_plan_mode_and_mid_turn_steer() {
    assert_eq!(
        HarnessKind::Mock.capabilities(),
        HarnessCapabilities {
            supports_steer: true,
            supports_resume: true,
            supports_fork: true,
            supports_permission_mediation: true,
            supports_plan_mode: true,
        }
    );
    assert_eq!(
        HarnessKind::Native.capabilities(),
        HarnessCapabilities {
            supports_steer: true,
            supports_resume: false,
            supports_fork: false,
            supports_permission_mediation: false,
            supports_plan_mode: true,
        }
    );
    assert_eq!(
        HarnessKind::Claude.capabilities(),
        HarnessCapabilities {
            supports_steer: false,
            supports_resume: true,
            supports_fork: true,
            supports_permission_mediation: false,
            supports_plan_mode: true,
        }
    );
    for no_plan in [HarnessKind::Codex, HarnessKind::Acp] {
        assert_eq!(
            no_plan.capabilities(),
            HarnessCapabilities {
                supports_steer: true,
                supports_resume: true,
                supports_fork: true,
                supports_permission_mediation: true,
                supports_plan_mode: false,
            }
        );
    }
    assert_eq!(
        HarnessKind::Pi.capabilities(),
        HarnessCapabilities {
            supports_steer: true,
            supports_resume: true,
            supports_fork: true,
            supports_permission_mediation: false,
            supports_plan_mode: false,
        }
    );

    let mut state = setup_base_snapshot();

    // 1. Reject CreateThread with Plan mode on Codex, Pi, and Acp.
    for (idx, harness) in [HarnessKind::Codex, HarnessKind::Pi, HarnessKind::Acp]
        .into_iter()
        .enumerate()
    {
        let bad_create = DomainCommand::CreateThread {
            command_id: cid(&format!("cmd_bad_plan_{idx}")),
            thread_id: tid(&format!("thr_bad_plan_{idx}")),
            initial_turn_id: None,
            workspace_id: wid("ws_1"),
            title: Some("Plan unsupported".to_owned()),
            harness: Some(harness),
            model: None,
            interaction_mode: Some(InteractionMode::Plan),
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: None,
            priority_class: PriorityClass::Craft,
            harness_id: None,
        };
        let err = Orchestrator::decide(&state, bad_create, 2_000).unwrap_err();
        assert!(matches!(err, DomainError::UnsupportedCapability(_)));
        assert_eq!(err.rpc_code(), RpcErrorCode::InvalidParams);
    }

    // 2. Reject SendPrompt and SetTriage switching Codex to Plan mode.
    let create_codex = DomainCommand::CreateThread {
        command_id: cid("cmd_codex_create"),
        thread_id: tid("thr_codex"),
        initial_turn_id: None,
        workspace_id: wid("ws_1"),
        title: Some("Codex thread".to_owned()),
        harness: Some(HarnessKind::Codex),
        model: None,
        interaction_mode: Some(InteractionMode::Build),
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: None,
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create_codex.clone(), 2_050).unwrap();
    state.apply_decision(&create_codex, &dec);

    let send_plan = DomainCommand::SendPrompt {
        command_id: cid("cmd_codex_plan_send"),
        thread_id: tid("thr_codex"),
        turn_id: turn_id("trn_codex_1"),
        queue_item_id: "q_c1".to_owned(),
        prompt: "Make a plan".to_owned(),
        delivery_mode: DeliveryMode::Steer,
        interaction_mode: Some(InteractionMode::Plan),
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    assert!(matches!(
        Orchestrator::decide(&state, send_plan, 2_060).unwrap_err(),
        DomainError::UnsupportedCapability(_)
    ));

    let triage_plan = DomainCommand::SetTriage {
        command_id: cid("cmd_codex_plan_triage"),
        thread_id: tid("thr_codex"),
        pinned: None,
        settled: None,
        archived: None,
        snoozed: None,
        snoozed_until_ms: None,
        mark_visited: false,
        interaction_mode: Some(InteractionMode::Plan),
        activity_verbosity: None,
        title: None,
    };
    assert!(matches!(
        Orchestrator::decide(&state, triage_plan, 2_070).unwrap_err(),
        DomainError::UnsupportedCapability(_)
    ));

    // 3. Claude supports Plan mode and starting idle turns, but rejects mid-turn steer
    // (both SteerThread and active SendPrompt with DeliveryMode::Steer) directing caller to queue.
    let create_claude = DomainCommand::CreateThread {
        command_id: cid("cmd_claude_create"),
        thread_id: tid("thr_claude"),
        initial_turn_id: Some(turn_id("trn_claude_1")),
        workspace_id: wid("ws_1"),
        title: Some("Claude plan thread".to_owned()),
        harness: Some(HarnessKind::Claude),
        model: None,
        interaction_mode: Some(InteractionMode::Plan),
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Draft architecture".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create_claude.clone(), 2_100).unwrap();
    state.apply_decision(&create_claude, &dec);

    let steer_claude = DomainCommand::SteerThread {
        command_id: cid("cmd_claude_steer"),
        thread_id: tid("thr_claude"),
        prompt: "Also check security".to_owned(),
        queue_item_id: None,
    };
    let err = Orchestrator::decide(&state, steer_claude, 2_110).unwrap_err();
    assert!(matches!(err, DomainError::UnsupportedCapability(_)));
    assert_eq!(err.rpc_code(), RpcErrorCode::InvalidParams);
    assert!(
        err.to_string().contains("queue"),
        "steer rejection should instruct caller to use queue: {err}"
    );

    let active_steer_send = DomainCommand::SendPrompt {
        command_id: cid("cmd_claude_send_steer"),
        thread_id: tid("thr_claude"),
        turn_id: turn_id("trn_claude_2"),
        queue_item_id: "q_cl1".to_owned(),
        prompt: "Mid-turn steer attempt".to_owned(),
        delivery_mode: DeliveryMode::Steer,
        interaction_mode: None,
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    let err = Orchestrator::decide(&state, active_steer_send, 2_120).unwrap_err();
    assert!(matches!(err, DomainError::UnsupportedCapability(_)));
    assert_eq!(err.rpc_code(), RpcErrorCode::InvalidParams);
    assert!(
        err.to_string().contains("queue"),
        "active steer send rejection should instruct caller to use queue: {err}"
    );

    // Queueing on an active Claude turn works cleanly.
    let active_queue_send = DomainCommand::SendPrompt {
        command_id: cid("cmd_claude_send_queue"),
        thread_id: tid("thr_claude"),
        turn_id: turn_id("trn_claude_2"),
        queue_item_id: "q_cl1".to_owned(),
        prompt: "Queued follow-up".to_owned(),
        delivery_mode: DeliveryMode::Queue,
        interaction_mode: None,
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    let dec = Orchestrator::decide(&state, active_queue_send, 2_130).unwrap();
    assert!(matches!(
        dec.receipt,
        DecisionReceipt::PromptAccepted {
            disposition: PromptDisposition::Queued,
            ..
        }
    ));

    // Switching a Plan-mode Claude thread to Codex via SendPrompt without switching to Build fails.
    let bad_switch = DomainCommand::SendPrompt {
        command_id: cid("cmd_claude_switch_codex"),
        thread_id: tid("thr_claude"),
        turn_id: turn_id("trn_claude_3"),
        queue_item_id: "q_cl2".to_owned(),
        prompt: "Switch harness".to_owned(),
        delivery_mode: DeliveryMode::Queue,
        interaction_mode: None,
        harness: Some(HarnessKind::Codex),
        model: None,
        harness_id: None,
        clear_model: false,
    };
    assert!(matches!(
        Orchestrator::decide(&state, bad_switch, 2_140).unwrap_err(),
        DomainError::UnsupportedCapability(_)
    ));
}

#[test]
fn queued_plan_prompt_on_build_thread_starts_in_plan_mode_and_strands_if_unsupported() {
    let mut state = setup_base_snapshot();

    // 1. Start a Build-mode Mock thread with an active turn.
    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_qm_thr"),
        thread_id: tid("thr_qm"),
        initial_turn_id: Some(turn_id("trn_qm_1")),
        workspace_id: wid("ws_1"),
        title: Some("Queued mode test".to_owned()),
        harness: Some(HarnessKind::Mock),
        model: None,
        interaction_mode: Some(InteractionMode::Build),
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Build feature".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 1_000).unwrap();
    state.apply_decision(&create, &dec);

    // 2. Enqueue a follow-up prompt explicitly requesting Plan mode while turn 1 runs.
    let queue_plan = DomainCommand::SendPrompt {
        command_id: cid("cmd_qm_q1"),
        thread_id: tid("thr_qm"),
        turn_id: turn_id("trn_unused"),
        queue_item_id: "q_plan_1".to_owned(),
        prompt: "Design next phase".to_owned(),
        delivery_mode: DeliveryMode::Queue,
        interaction_mode: Some(InteractionMode::Plan),
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    let dec = Orchestrator::decide(&state, queue_plan.clone(), 1_050).unwrap();
    state.apply_decision(&queue_plan, &dec);
    assert_eq!(
        state.threads.get(&tid("thr_qm")).unwrap().queue[0].interaction_mode,
        Some(InteractionMode::Plan)
    );

    // 3. Complete turn 1 and capture checkpoint -> auto-dequeued turn 2 MUST start in Plan mode!
    let done1 = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_qm_done1"),
        thread_id: tid("thr_qm"),
        turn_id: turn_id("trn_qm_1"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("built".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 100,
    };
    let dec = Orchestrator::decide(&state, done1.clone(), 1_100).unwrap();
    state.apply_decision(&done1, &dec);

    let ckpt1 = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_qm_ckpt1"),
        thread_id: tid("thr_qm"),
        turn_id: turn_id("trn_qm_1"),
        git_ref: "refs/oap/checkpoints/thr_qm/trn_qm_1".to_owned(),
        diff_sha256: "sha1".to_owned(),
        files_changed: 1,
        insertions: 1,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: Some(turn_id("trn_qm_2")),
    };
    let dec = Orchestrator::decide(&state, ckpt1.clone(), 1_200).unwrap();
    assert!(dec.events.iter().any(|ev| matches!(
        ev,
        DomainEvent::TurnStarted {
            turn_id,
            interaction_mode: InteractionMode::Plan,
            ..
        } if *turn_id == TurnId::new("trn_qm_2").unwrap()
    )));
    assert!(matches!(
        &dec.effects[0].payload,
        OutboxEffectPayload::StartTurn {
            turn_id,
            interaction_mode: InteractionMode::Plan,
            ..
        } if *turn_id == TurnId::new("trn_qm_2").unwrap()
    ));
    state.apply_decision(&ckpt1, &dec);
    assert_eq!(
        state
            .turns
            .get(&turn_id("trn_qm_2"))
            .unwrap()
            .interaction_mode,
        InteractionMode::Plan
    );
    assert_eq!(
        state.threads.get(&tid("thr_qm")).unwrap().interaction_mode,
        InteractionMode::Plan
    );

    // 4. If a queued Plan item is dequeued on a harness without supports_plan_mode, it strands cleanly.
    let queue_plan2 = DomainCommand::SendPrompt {
        command_id: cid("cmd_qm_q2"),
        thread_id: tid("thr_qm"),
        turn_id: turn_id("trn_unused_2"),
        queue_item_id: "q_plan_2".to_owned(),
        prompt: "Another plan".to_owned(),
        delivery_mode: DeliveryMode::Queue,
        interaction_mode: Some(InteractionMode::Plan),
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    let dec = Orchestrator::decide(&state, queue_plan2.clone(), 1_250).unwrap();
    state.apply_decision(&queue_plan2, &dec);

    let done2 = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_qm_done2"),
        thread_id: tid("thr_qm"),
        turn_id: turn_id("trn_qm_2"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("planned".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 80,
    };
    let dec = Orchestrator::decide(&state, done2.clone(), 1_300).unwrap();
    state.apply_decision(&done2, &dec);

    // Simulate thread harness switched to Codex (no plan support) before dequeue.
    state.threads.get_mut(&tid("thr_qm")).unwrap().harness = HarnessKind::Codex;

    let ckpt2 = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_qm_ckpt2"),
        thread_id: tid("thr_qm"),
        turn_id: turn_id("trn_qm_2"),
        git_ref: "refs/oap/checkpoints/thr_qm/trn_qm_2".to_owned(),
        diff_sha256: "sha2".to_owned(),
        files_changed: 0,
        insertions: 0,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: Some(turn_id("trn_qm_3")),
    };
    let dec = Orchestrator::decide(&state, ckpt2.clone(), 1_350).unwrap();
    assert_eq!(dec.effects.len(), 0);
    assert_eq!(
        dec.receipt,
        DecisionReceipt::CheckpointCaptured {
            thread_id: tid("thr_qm"),
            turn_id: turn_id("trn_qm_2"),
            started_next_turn_id: None,
        }
    );
    state.apply_decision(&ckpt2, &dec);
    let thr = state.threads.get(&tid("thr_qm")).unwrap();
    assert_eq!(thr.queue.len(), 1);
    assert_eq!(thr.queue[0].state, oap_domain::QueuedTurnState::Stranded);
}

#[test]
fn queued_prompts_snapshot_effective_interaction_mode_across_intervening_mode_change() {
    let mut state = setup_base_snapshot();

    // Start a Plan-mode thread with active turn 1.
    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_snap_thr"),
        thread_id: tid("thr_snap"),
        initial_turn_id: Some(turn_id("trn_snap_1")),
        workspace_id: wid("ws_1"),
        title: Some("Snapshot mode queue".to_owned()),
        harness: Some(HarnessKind::Mock),
        model: None,
        interaction_mode: Some(InteractionMode::Plan),
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Initial plan".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 1_000).unwrap();
    state.apply_decision(&create, &dec);

    // Queue prompt A with explicit Build mode.
    let queue_a = DomainCommand::SendPrompt {
        command_id: cid("cmd_snap_qa"),
        thread_id: tid("thr_snap"),
        turn_id: turn_id("trn_unused_a"),
        queue_item_id: "q_a".to_owned(),
        prompt: "Build step A".to_owned(),
        delivery_mode: DeliveryMode::Queue,
        interaction_mode: Some(InteractionMode::Build),
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    let dec = Orchestrator::decide(&state, queue_a.clone(), 1_010).unwrap();
    state.apply_decision(&queue_a, &dec);

    // Queue prompt B via SendPrompt(Queue) with interaction_mode: None -> snapshots thread's Plan mode!
    let queue_b = DomainCommand::SendPrompt {
        command_id: cid("cmd_snap_qb"),
        thread_id: tid("thr_snap"),
        turn_id: turn_id("trn_unused_b"),
        queue_item_id: "q_b".to_owned(),
        prompt: "Plan step B".to_owned(),
        delivery_mode: DeliveryMode::Queue,
        interaction_mode: None,
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    let dec = Orchestrator::decide(&state, queue_b.clone(), 1_020).unwrap();
    state.apply_decision(&queue_b, &dec);

    // Queue prompt C via MutateQueue(Enqueue) -> ALSO snapshots thread's Plan mode!
    let queue_c = DomainCommand::MutateQueue {
        command_id: cid("cmd_snap_qc"),
        thread_id: tid("thr_snap"),
        op: QueueOp::Enqueue,
        prompt: Some("Plan step C".to_owned()),
        queue_item_id: Some("q_c".to_owned()),
        target_index: None,
    };
    let dec = Orchestrator::decide(&state, queue_c.clone(), 1_030).unwrap();
    state.apply_decision(&queue_c, &dec);

    let queue = &state.threads.get(&tid("thr_snap")).unwrap().queue;
    assert_eq!(queue.len(), 3);
    assert_eq!(queue[0].interaction_mode, Some(InteractionMode::Build));
    assert_eq!(queue[1].interaction_mode, Some(InteractionMode::Plan));
    assert_eq!(queue[2].interaction_mode, Some(InteractionMode::Plan));

    // Complete turn 1 + capture checkpoint -> prompt A starts in Build mode!
    let done1 = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_snap_d1"),
        thread_id: tid("thr_snap"),
        turn_id: turn_id("trn_snap_1"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("done 1".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 50,
    };
    let dec = Orchestrator::decide(&state, done1.clone(), 1_100).unwrap();
    state.apply_decision(&done1, &dec);

    let ckpt1 = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_snap_c1"),
        thread_id: tid("thr_snap"),
        turn_id: turn_id("trn_snap_1"),
        git_ref: "refs/oap/checkpoints/thr_snap/trn_snap_1".to_owned(),
        diff_sha256: "s1".to_owned(),
        files_changed: 0,
        insertions: 0,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: Some(turn_id("trn_snap_2")),
    };
    let dec = Orchestrator::decide(&state, ckpt1.clone(), 1_150).unwrap();
    assert!(matches!(
        &dec.effects[0].payload,
        OutboxEffectPayload::StartTurn {
            turn_id,
            interaction_mode: InteractionMode::Build,
            ..
        } if *turn_id == TurnId::new("trn_snap_2").unwrap()
    ));
    state.apply_decision(&ckpt1, &dec);
    assert_eq!(
        state
            .turns
            .get(&turn_id("trn_snap_2"))
            .unwrap()
            .interaction_mode,
        InteractionMode::Build
    );
    assert_eq!(
        state
            .threads
            .get(&tid("thr_snap"))
            .unwrap()
            .interaction_mode,
        InteractionMode::Build
    );

    // Complete turn 2 (Build) + capture checkpoint -> prompt B STILL starts in Plan mode!
    let done2 = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_snap_d2"),
        thread_id: tid("thr_snap"),
        turn_id: turn_id("trn_snap_2"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("done 2".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 50,
    };
    let dec = Orchestrator::decide(&state, done2.clone(), 1_200).unwrap();
    state.apply_decision(&done2, &dec);

    let ckpt2 = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_snap_c2"),
        thread_id: tid("thr_snap"),
        turn_id: turn_id("trn_snap_2"),
        git_ref: "refs/oap/checkpoints/thr_snap/trn_snap_2".to_owned(),
        diff_sha256: "s2".to_owned(),
        files_changed: 0,
        insertions: 0,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: Some(turn_id("trn_snap_3")),
    };
    let dec = Orchestrator::decide(&state, ckpt2.clone(), 1_250).unwrap();
    assert!(matches!(
        &dec.effects[0].payload,
        OutboxEffectPayload::StartTurn {
            turn_id,
            interaction_mode: InteractionMode::Plan,
            ..
        } if *turn_id == TurnId::new("trn_snap_3").unwrap()
    ));
    state.apply_decision(&ckpt2, &dec);
    assert_eq!(
        state
            .turns
            .get(&turn_id("trn_snap_3"))
            .unwrap()
            .interaction_mode,
        InteractionMode::Plan
    );

    // Complete turn 3 + capture checkpoint -> prompt C (enqueued via MutateQueue) starts in Plan mode!
    let done3 = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_snap_d3"),
        thread_id: tid("thr_snap"),
        turn_id: turn_id("trn_snap_3"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("done 3".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 50,
    };
    let dec = Orchestrator::decide(&state, done3.clone(), 1_300).unwrap();
    state.apply_decision(&done3, &dec);

    let ckpt3 = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_snap_c3"),
        thread_id: tid("thr_snap"),
        turn_id: turn_id("trn_snap_3"),
        git_ref: "refs/oap/checkpoints/thr_snap/trn_snap_3".to_owned(),
        diff_sha256: "s3".to_owned(),
        files_changed: 0,
        insertions: 0,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: Some(turn_id("trn_snap_4")),
    };
    let dec = Orchestrator::decide(&state, ckpt3.clone(), 1_350).unwrap();
    assert!(matches!(
        &dec.effects[0].payload,
        OutboxEffectPayload::StartTurn {
            turn_id,
            interaction_mode: InteractionMode::Plan,
            ..
        } if *turn_id == TurnId::new("trn_snap_4").unwrap()
    ));
    state.apply_decision(&ckpt3, &dec);
    assert_eq!(
        state
            .turns
            .get(&turn_id("trn_snap_4"))
            .unwrap()
            .interaction_mode,
        InteractionMode::Plan
    );
}

#[test]
fn fork_and_revert_thread_enforce_invariants_and_idempotency() {
    let mut state = setup_base_snapshot();

    // Create source thread with 2 completed turns.
    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_fr_create"),
        thread_id: tid("thr_src"),
        initial_turn_id: Some(turn_id("trn_1")),
        workspace_id: wid("ws_1"),
        title: Some("Primary investigation".to_owned()),
        harness: Some(HarnessKind::Mock),
        model: Some("mock-2".to_owned()),
        interaction_mode: Some(InteractionMode::Plan),
        activity_verbosity: Some(ActivityVerbosity::HideSuccessful),
        parent_thread_id: None,
        group_id: Some("grp_alpha".to_owned()),
        initial_prompt: Some("First turn".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 1_100).unwrap();
    state.apply_decision(&create, &dec);

    let done1 = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_fr_d1"),
        thread_id: tid("thr_src"),
        turn_id: turn_id("trn_1"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("ok 1".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 40,
    };
    let dec = Orchestrator::decide(&state, done1.clone(), 1_150).unwrap();
    state.apply_decision(&done1, &dec);

    let ckpt1 = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_fr_c1"),
        thread_id: tid("thr_src"),
        turn_id: turn_id("trn_1"),
        git_ref: "refs/oap/checkpoints/thr_src/trn_1".to_owned(),
        diff_sha256: "sha1".to_owned(),
        files_changed: 1,
        insertions: 2,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: None,
    };
    let dec = Orchestrator::decide(&state, ckpt1.clone(), 1_160).unwrap();
    state.apply_decision(&ckpt1, &dec);

    let send2 = DomainCommand::SendPrompt {
        command_id: cid("cmd_fr_s2"),
        thread_id: tid("thr_src"),
        turn_id: turn_id("trn_2"),
        queue_item_id: "qi_2".to_owned(),
        prompt: "Second turn".to_owned(),
        delivery_mode: DeliveryMode::Steer,
        interaction_mode: None,
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    let dec = Orchestrator::decide(&state, send2.clone(), 1_200).unwrap();
    state.apply_decision(&send2, &dec);

    // Reverting while a turn is active fails closed with Conflict.
    let active_revert = DomainCommand::RevertThread {
        command_id: cid("cmd_fr_rev_active"),
        thread_id: tid("thr_src"),
        target_turn_id: turn_id("trn_1"),
        restore_files: false,
        checkpoint_ref: None,
        restored_files: vec![],
    };
    assert!(matches!(
        Orchestrator::decide(&state, active_revert, 1_210).unwrap_err(),
        DomainError::Conflict(_)
    ));

    // Finish turn 2 + checkpoint.
    let done2 = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_fr_d2"),
        thread_id: tid("thr_src"),
        turn_id: turn_id("trn_2"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("ok 2".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 40,
    };
    let dec = Orchestrator::decide(&state, done2.clone(), 1_250).unwrap();
    state.apply_decision(&done2, &dec);

    let ckpt2 = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_fr_c2"),
        thread_id: tid("thr_src"),
        turn_id: turn_id("trn_2"),
        git_ref: "refs/oap/checkpoints/thr_src/trn_2".to_owned(),
        diff_sha256: "sha2".to_owned(),
        files_changed: 1,
        insertions: 3,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: None,
    };
    let dec = Orchestrator::decide(&state, ckpt2.clone(), 1_260).unwrap();
    state.apply_decision(&ckpt2, &dec);

    // Forking at a nonexistent turn fails closed with NotFound.
    let bad_fork = DomainCommand::ForkThread {
        command_id: cid("cmd_fr_fork_bad"),
        source_thread_id: tid("thr_src"),
        new_thread_id: tid("thr_fork_bad"),
        at_turn_id: Some(turn_id("trn_missing")),
        title: None,
    };
    assert!(matches!(
        Orchestrator::decide(&state, bad_fork, 1_300).unwrap_err(),
        DomainError::NotFound { entity: "turn" }
    ));

    // Fork preserves project, workspace, harness, model, trust_mode, and sets parent_thread_id.
    let fork_cmd = DomainCommand::ForkThread {
        command_id: cid("cmd_fr_fork_1"),
        source_thread_id: tid("thr_src"),
        new_thread_id: tid("thr_fork_1"),
        at_turn_id: Some(turn_id("trn_1")),
        title: Some("Alt branch".to_owned()),
    };
    let fork_dec = Orchestrator::decide(&state, fork_cmd.clone(), 1_310).unwrap();
    assert_eq!(fork_dec.method, "thread.fork");
    assert_eq!(fork_dec.events.len(), 2);
    assert!(matches!(
        &fork_dec.events[1],
        DomainEvent::TurnMessage { thread_id, turn_id: point, role: oap_domain::MessageRole::System, .. }
            if thread_id == &tid("thr_fork_1") && point.as_str() == "trn_1"
    ));
    assert!(matches!(
        &fork_dec.events[0],
        DomainEvent::ThreadCreated { thread }
            if thread.id == tid("thr_fork_1")
                && thread.parent_thread_id == Some(tid("thr_src"))
                && thread.project_id == pid("proj_1")
                && thread.workspace_id == wid("ws_1")
                && thread.harness == HarnessKind::Mock
                && thread.trust_mode == TrustMode::NativeLocal
                && thread.title == "Alt branch"
    ));
    state.apply_decision(&fork_cmd, &fork_dec);

    // Replaying exact fork command_id returns cached receipt with zero new events.
    let replay_fork = Orchestrator::decide(&state, fork_cmd, 1_320).unwrap();
    assert!(replay_fork.replayed);
    assert_eq!(replay_fork.events, Vec::<oap_domain::DomainEvent>::new());

    // Chat-only revert to trn_1 omits trn_2 via ContextEditAppended + records TurnMessage + updates latest_turn_id.
    let rev_cmd = DomainCommand::RevertThread {
        command_id: cid("cmd_fr_rev_1"),
        thread_id: tid("thr_src"),
        target_turn_id: turn_id("trn_1"),
        restore_files: false,
        checkpoint_ref: None,
        restored_files: vec![],
    };
    let rev_dec = Orchestrator::decide(&state, rev_cmd.clone(), 1_400).unwrap();
    assert_eq!(rev_dec.method, "thread.revert");
    assert!(rev_dec.events.iter().any(|ev| matches!(
        ev,
        DomainEvent::ContextEditAppended {
            target_item_id,
            op: ContextEditOp::Omit,
            ..
        } if target_item_id == "turn:trn_2"
    )));
    assert!(rev_dec.events.iter().any(|ev| matches!(
        ev,
        DomainEvent::TurnMessage { turn_id: t, content, .. }
            if *t == turn_id("trn_1") && content.contains("chat only")
    )));
    state.apply_decision(&rev_cmd, &rev_dec);
    assert_eq!(
        state.threads.get(&tid("thr_src")).unwrap().latest_turn_id,
        Some(turn_id("trn_1"))
    );
}

#[test]
fn queued_provider_switch_without_harness_id_preserves_target_harness_and_model() {
    assert!(HarnessKind::same_identity(
        HarnessKind::Acp,
        Some("MyAgent"),
        HarnessKind::Acp,
        Some("myagent"),
    ));

    let mut state = DomainSnapshot::default();
    let reg = DomainCommand::RegisterProject {
        command_id: cid("cmd_qs_reg"),
        project_id: pid("proj_qs"),
        default_workspace_id: wid("ws_qs"),
        root_path: "/tmp/oap-qs".to_owned(),
        name: Some("qs".to_owned()),
        default_trust_mode: Some(TrustMode::NativeLocal),
        default_harness: Some(HarnessKind::Claude),
        harness_id: Some("MyAgent".to_owned()),
    };
    let dec = Orchestrator::decide(&state, reg.clone(), 1_000).unwrap();
    state.apply_decision(&reg, &dec);
    assert_eq!(
        state
            .projects
            .get(&pid("proj_qs"))
            .unwrap()
            .harness_id
            .as_deref(),
        Some("myagent")
    );

    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_qs_tc"),
        thread_id: tid("thr_qs"),
        initial_turn_id: Some(turn_id("trn_qs_1")),
        workspace_id: wid("ws_qs"),
        title: Some("Queue switch".to_owned()),
        harness: Some(HarnessKind::Claude),
        model: Some("claude-sonnet".to_owned()),
        interaction_mode: Some(InteractionMode::Build),
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("first".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: Some("CLAUDE".to_owned()),
    };
    let dec = Orchestrator::decide(&state, create.clone(), 1_010).unwrap();
    state.apply_decision(&create, &dec);
    assert_eq!(
        state
            .threads
            .get(&tid("thr_qs"))
            .unwrap()
            .harness_id
            .as_deref(),
        Some("claude")
    );
    state
        .threads
        .get_mut(&tid("thr_qs"))
        .unwrap()
        .native_session_id = Some("old_claude_sid".to_owned());

    // Queue branch 1: active turn running, send harness: Some(Codex) with harness_id: None.
    let q_active = DomainCommand::SendPrompt {
        command_id: cid("cmd_qs_q1"),
        thread_id: tid("thr_qs"),
        turn_id: turn_id("trn_qs_unused_1"),
        queue_item_id: "q_1".to_owned(),
        prompt: "switch active".to_owned(),
        delivery_mode: DeliveryMode::Queue,
        interaction_mode: None,
        harness: Some(HarnessKind::Codex),
        model: Some("gpt-5-codex".to_owned()),
        harness_id: None,
        clear_model: false,
    };
    let dec = Orchestrator::decide(&state, q_active.clone(), 1_020).unwrap();
    state.apply_decision(&q_active, &dec);

    let done1 = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_qs_d1"),
        thread_id: tid("thr_qs"),
        turn_id: turn_id("trn_qs_1"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("ok".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 10,
    };
    let dec = Orchestrator::decide(&state, done1.clone(), 1_030).unwrap();
    state.apply_decision(&done1, &dec);

    // Queue branch 2: checkpoint barrier pending, queue another harness switch back to Pi.
    let q_barrier = DomainCommand::SendPrompt {
        command_id: cid("cmd_qs_q2"),
        thread_id: tid("thr_qs"),
        turn_id: turn_id("trn_qs_unused_2"),
        queue_item_id: "q_2".to_owned(),
        prompt: "switch barrier".to_owned(),
        delivery_mode: DeliveryMode::Queue,
        interaction_mode: None,
        harness: Some(HarnessKind::Pi),
        model: Some("pi-fast".to_owned()),
        harness_id: None,
        clear_model: false,
    };
    let dec = Orchestrator::decide(&state, q_barrier.clone(), 1_040).unwrap();
    state.apply_decision(&q_barrier, &dec);

    let ckpt1 = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_qs_c1"),
        thread_id: tid("thr_qs"),
        turn_id: turn_id("trn_qs_1"),
        git_ref: "refs/oap/c1".to_owned(),
        diff_sha256: "s1".to_owned(),
        files_changed: 0,
        insertions: 0,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: Some(turn_id("trn_qs_2")),
    };
    let dec = Orchestrator::decide(&state, ckpt1.clone(), 1_050).unwrap();
    assert!(dec.effects.iter().any(|ef| matches!(
        &ef.payload,
        OutboxEffectPayload::StartTurn { harness, harness_id, model, .. }
            if *harness == HarnessKind::Codex
                && harness_id.as_deref() == Some("codex")
                && model.as_deref() == Some("gpt-5-codex")
    )));
    state.apply_decision(&ckpt1, &dec);
    assert_eq!(
        state.threads.get(&tid("thr_qs")).unwrap().native_session_id,
        None
    );

    let done2 = DomainCommand::RecordTurnCompleted {
        command_id: cid("cmd_qs_d2"),
        thread_id: tid("thr_qs"),
        turn_id: turn_id("trn_qs_2"),
        status: TurnCompletionStatus::Succeeded,
        summary: Some("ok2".to_owned()),
        error_code: None,
        quiet: false,
        duration_ms: 10,
    };
    let dec = Orchestrator::decide(&state, done2.clone(), 1_060).unwrap();
    state.apply_decision(&done2, &dec);
    let ckpt2 = DomainCommand::RecordCheckpointCaptured {
        command_id: cid("cmd_qs_c2"),
        thread_id: tid("thr_qs"),
        turn_id: turn_id("trn_qs_2"),
        git_ref: "refs/oap/c2".to_owned(),
        diff_sha256: "s2".to_owned(),
        files_changed: 0,
        insertions: 0,
        deletions: 0,
        excluded_base_drift_files: vec![],
        skipped_non_git: false,
        next_turn_id: Some(turn_id("trn_qs_3")),
    };
    let dec = Orchestrator::decide(&state, ckpt2.clone(), 1_070).unwrap();
    assert!(dec.effects.iter().any(|ef| matches!(
        &ef.payload,
        OutboxEffectPayload::StartTurn { harness, harness_id, model, .. }
            if *harness == HarnessKind::Pi
                && harness_id.as_deref() == Some("pi")
                && model.as_deref() == Some("pi-fast")
    )));
}

#[test]
fn steer_turn_outbox_effect_binds_active_turn_id() {
    let mut state = setup_base_snapshot();
    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_st_tc"),
        thread_id: tid("thr_st"),
        initial_turn_id: Some(turn_id("trn_st_1")),
        workspace_id: wid("ws_1"),
        title: Some("Steer bind".to_owned()),
        harness: Some(HarnessKind::Mock),
        model: None,
        interaction_mode: Some(InteractionMode::Build),
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("go".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 1_000).unwrap();
    state.apply_decision(&create, &dec);

    let send_steer = DomainCommand::SendPrompt {
        command_id: cid("cmd_st_sp"),
        thread_id: tid("thr_st"),
        turn_id: turn_id("trn_unused"),
        queue_item_id: "q_unused".to_owned(),
        prompt: "adjust course".to_owned(),
        delivery_mode: DeliveryMode::Steer,
        interaction_mode: None,
        harness: None,
        model: None,
        harness_id: None,
        clear_model: false,
    };
    let dec = Orchestrator::decide(&state, send_steer, 1_010).unwrap();
    assert!(dec.effects.iter().any(|ef| matches!(
        &ef.payload,
        OutboxEffectPayload::SteerTurn { thread_id, turn_id: bound_turn_id, .. }
            if *thread_id == tid("thr_st") && *bound_turn_id == Some(turn_id("trn_st_1"))
    )));

    let direct_steer = DomainCommand::SteerThread {
        command_id: cid("cmd_st_direct"),
        thread_id: tid("thr_st"),
        prompt: "adjust again".to_owned(),
        queue_item_id: None,
    };
    let dec = Orchestrator::decide(&state, direct_steer, 1_020).unwrap();
    assert!(dec.effects.iter().any(|ef| matches!(
        &ef.payload,
        OutboxEffectPayload::SteerTurn { thread_id, turn_id: bound_turn_id, .. }
            if *thread_id == tid("thr_st") && *bound_turn_id == Some(turn_id("trn_st_1"))
    )));
}

#[test]
fn set_triage_covers_pin_snooze_unsnooze_woke_settle_archive_and_section_precedence() {
    let mut state = setup_base_snapshot();
    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_tr_create"),
        thread_id: tid("thr_tr"),
        initial_turn_id: None,
        workspace_id: wid("ws_1"),
        title: Some("Triage test".to_owned()),
        harness: Some(HarnessKind::Mock),
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: None,
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 1_000).unwrap();
    state.apply_decision(&create, &dec);

    let apply_triage = |state: &mut DomainSnapshot, cmd: DomainCommand, ts: u64| {
        let d = Orchestrator::decide(state, cmd.clone(), ts).unwrap();
        state.apply_decision(&cmd, &d);
        match d.receipt {
            DecisionReceipt::TriageUpdated { thread } => thread,
            other => panic!("expected TriageUpdated, got {other:?}"),
        }
    };

    // Pin moves thread to Pinned.
    let t = apply_triage(
        &mut state,
        DomainCommand::SetTriage {
            command_id: cid("cmd_tr_pin"),
            thread_id: tid("thr_tr"),
            pinned: Some(true),
            settled: None,
            archived: None,
            snoozed: None,
            snoozed_until_ms: None,
            mark_visited: false,
            interaction_mode: None,
            activity_verbosity: None,
            title: None,
        },
        1_100,
    );
    assert!(t.pinned);
    assert_eq!(t.section, ThreadSection::Pinned);

    // Waking an already-pinned snoozed thread with only snoozed: false sets woke = true.
    let _ = apply_triage(
        &mut state,
        DomainCommand::SetTriage {
            command_id: cid("cmd_tr_snooze_while_pinned"),
            thread_id: tid("thr_tr"),
            pinned: None,
            settled: None,
            archived: None,
            snoozed: None,
            snoozed_until_ms: Some(6_500),
            mark_visited: false,
            interaction_mode: None,
            activity_verbosity: None,
            title: None,
        },
        1_120,
    );
    let t = apply_triage(
        &mut state,
        DomainCommand::SetTriage {
            command_id: cid("cmd_tr_wake_pinned"),
            thread_id: tid("thr_tr"),
            pinned: None,
            settled: None,
            archived: None,
            snoozed: Some(false),
            snoozed_until_ms: None,
            mark_visited: false,
            interaction_mode: None,
            activity_verbosity: None,
            title: None,
        },
        1_140,
    );
    assert!(!t.snoozed);
    assert_eq!(t.snoozed_until_ms, None);
    assert!(t.woke);
    assert_eq!(t.section, ThreadSection::Pinned);

    // Settled outranks Pinned.
    let t = apply_triage(
        &mut state,
        DomainCommand::SetTriage {
            command_id: cid("cmd_tr_settle"),
            thread_id: tid("thr_tr"),
            pinned: None,
            settled: Some(true),
            archived: None,
            snoozed: None,
            snoozed_until_ms: None,
            mark_visited: false,
            interaction_mode: None,
            activity_verbosity: None,
            title: None,
        },
        1_200,
    );
    assert!(t.settled);
    assert_eq!(t.section, ThreadSection::Settled);

    // Snoozed outranks Settled and clears woke.
    let t = apply_triage(
        &mut state,
        DomainCommand::SetTriage {
            command_id: cid("cmd_tr_snooze"),
            thread_id: tid("thr_tr"),
            pinned: None,
            settled: None,
            archived: None,
            snoozed: None,
            snoozed_until_ms: Some(5_000),
            mark_visited: false,
            interaction_mode: None,
            activity_verbosity: None,
            title: None,
        },
        1_300,
    );
    assert!(t.snoozed);
    assert_eq!(t.snoozed_until_ms, Some(5_000));
    assert!(!t.woke);
    assert_eq!(t.section, ThreadSection::Snoozed);

    // Settling a snoozed thread clears snoozed without setting woke = true.
    let t = apply_triage(
        &mut state,
        DomainCommand::SetTriage {
            command_id: cid("cmd_tr_settle_snoozed"),
            thread_id: tid("thr_tr"),
            pinned: None,
            settled: Some(true),
            archived: None,
            snoozed: Some(false),
            snoozed_until_ms: None,
            mark_visited: false,
            interaction_mode: None,
            activity_verbosity: None,
            title: None,
        },
        5_001,
    );
    assert!(!t.snoozed);
    assert_eq!(t.snoozed_until_ms, None);
    assert!(!t.woke);
    assert_eq!(t.section, ThreadSection::Settled);

    // Pinning a snoozed thread clears snoozed without setting woke = true.
    let _ = apply_triage(
        &mut state,
        DomainCommand::SetTriage {
            command_id: cid("cmd_tr_snooze_for_pin"),
            thread_id: tid("thr_tr"),
            pinned: None,
            settled: None,
            archived: None,
            snoozed: None,
            snoozed_until_ms: Some(6_000),
            mark_visited: false,
            interaction_mode: None,
            activity_verbosity: None,
            title: None,
        },
        5_010,
    );
    let t = apply_triage(
        &mut state,
        DomainCommand::SetTriage {
            command_id: cid("cmd_tr_pin_snoozed"),
            thread_id: tid("thr_tr"),
            pinned: Some(true),
            settled: Some(false),
            archived: None,
            snoozed: Some(false),
            snoozed_until_ms: None,
            mark_visited: false,
            interaction_mode: None,
            activity_verbosity: None,
            title: None,
        },
        5_020,
    );
    assert!(!t.snoozed);
    assert!(!t.woke);
    assert_eq!(t.section, ThreadSection::Pinned);

    // Plain unsnooze on an unpinned, unsettled thread without mark_visited sets woke = true.
    let _ = apply_triage(
        &mut state,
        DomainCommand::SetTriage {
            command_id: cid("cmd_tr_snooze_plain"),
            thread_id: tid("thr_tr"),
            pinned: Some(false),
            settled: Some(false),
            archived: None,
            snoozed: None,
            snoozed_until_ms: Some(7_000),
            mark_visited: false,
            interaction_mode: None,
            activity_verbosity: None,
            title: None,
        },
        5_030,
    );
    let t = apply_triage(
        &mut state,
        DomainCommand::SetTriage {
            command_id: cid("cmd_tr_unsnooze"),
            thread_id: tid("thr_tr"),
            pinned: None,
            settled: None,
            archived: None,
            snoozed: Some(false),
            snoozed_until_ms: None,
            mark_visited: false,
            interaction_mode: None,
            activity_verbosity: None,
            title: None,
        },
        5_040,
    );
    assert!(!t.snoozed);
    assert_eq!(t.snoozed_until_ms, None);
    assert!(t.woke);

    // Archived outranks everything and clears woke.
    let t = apply_triage(
        &mut state,
        DomainCommand::SetTriage {
            command_id: cid("cmd_tr_archive"),
            thread_id: tid("thr_tr"),
            pinned: None,
            settled: None,
            archived: Some(true),
            snoozed: None,
            snoozed_until_ms: None,
            mark_visited: false,
            interaction_mode: None,
            activity_verbosity: None,
            title: None,
        },
        5_100,
    );
    assert!(t.archived);
    assert!(!t.woke);
    assert_eq!(t.section, ThreadSection::Archived);

    // Unarchiving restores prior section precedence cleanly.
    let t = apply_triage(
        &mut state,
        DomainCommand::SetTriage {
            command_id: cid("cmd_tr_unarchive"),
            thread_id: tid("thr_tr"),
            pinned: Some(true),
            settled: Some(false),
            archived: Some(false),
            snoozed: None,
            snoozed_until_ms: None,
            mark_visited: false,
            interaction_mode: None,
            activity_verbosity: None,
            title: None,
        },
        5_200,
    );
    assert!(!t.archived);
    assert_eq!(t.section, ThreadSection::Pinned);
}

#[test]
fn send_prompt_clear_model_resets_model_and_native_session_for_immediate_and_queued_turns() {
    let mut state = DomainSnapshot::default();
    let run = |s: &mut DomainSnapshot, cmd: DomainCommand, ts: u64| {
        let dec = Orchestrator::decide(s, cmd.clone(), ts).unwrap();
        s.apply_decision(&cmd, &dec);
        dec
    };
    run(
        &mut state,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_cm_proj"),
            project_id: ProjectId::new("proj_cm").unwrap(),
            default_workspace_id: WorkspaceId::new("ws_cm").unwrap(),
            root_path: "/tmp/cm".to_owned(),
            name: None,
            default_trust_mode: Some(TrustMode::NativeLocal),
            default_harness: Some(HarnessKind::Pi),
            harness_id: Some("pi".to_owned()),
        },
        1_000,
    );

    run(
        &mut state,
        DomainCommand::CreateThread {
            command_id: cid("cmd_cm_thr"),
            thread_id: tid("thr_cm"),
            initial_turn_id: None,
            workspace_id: WorkspaceId::new("ws_cm").unwrap(),
            title: Some("Clear model".to_owned()),
            harness: Some(HarnessKind::Pi),
            harness_id: Some("pi".to_owned()),
            model: Some("openrouter/~deepseek/deepseek-flash-latest".to_owned()),
            interaction_mode: Some(InteractionMode::Build),
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: None,
            priority_class: PriorityClass::Craft,
        },
        1_100,
    );
    state
        .threads
        .get_mut(&tid("thr_cm"))
        .unwrap()
        .native_session_id = Some("sess_old".to_owned());

    // Setting both model and clear_model fails closed with InvalidParams.
    let err = Orchestrator::decide(
        &state,
        DomainCommand::SendPrompt {
            command_id: cid("cmd_cm_bad"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_bad"),
            queue_item_id: "q_bad".to_owned(),
            prompt: "bad".to_owned(),
            delivery_mode: DeliveryMode::Steer,
            interaction_mode: None,
            harness: None,
            harness_id: None,
            model: Some("other-model".to_owned()),
            clear_model: true,
        },
        1_200,
    )
    .unwrap_err();
    assert!(matches!(err, DomainError::InvalidParams(_)), "{err:?}");

    // Immediate clear_model resets model and clears native_session_id with a system notice.
    let d_clear = run(
        &mut state,
        DomainCommand::SendPrompt {
            command_id: cid("cmd_cm_imm"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_1"),
            queue_item_id: "q_1".to_owned(),
            prompt: "back to default".to_owned(),
            delivery_mode: DeliveryMode::Steer,
            interaction_mode: None,
            harness: None,
            harness_id: None,
            model: None,
            clear_model: true,
        },
        1_300,
    );
    let thr = state.threads.get(&tid("thr_cm")).unwrap();
    assert_eq!(thr.model, None);
    assert_eq!(thr.native_session_id, None);
    assert!(
        d_clear
            .events
            .iter()
            .any(|e| matches!(e, DomainEvent::TurnStarted { model: None, .. }))
    );
    assert!(d_clear.events.iter().any(|e| matches!(
        e,
        DomainEvent::TurnMessage {
            item_id,
            role: oap_domain::MessageRole::System,
            content,
            ..
        } if item_id == "sys_model_reset_trn_cm_1"
            && content == "Model reset to CLI default; started a fresh session."
    )));

    // Calling clear_model when model is already None preserves native_session_id without a notice.
    run(
        &mut state,
        DomainCommand::RecordTurnCompleted {
            command_id: cid("cmd_cm_done1"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_1"),
            status: TurnCompletionStatus::Succeeded,
            summary: None,
            error_code: None,
            quiet: false,
            duration_ms: 10,
        },
        1_400,
    );
    run(
        &mut state,
        DomainCommand::RecordCheckpointCaptured {
            command_id: cid("cmd_cm_ckpt1"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_1"),
            git_ref: "refs/oap/checkpoints/thr_cm/trn_cm_1".to_owned(),
            diff_sha256: "deadbeef".to_owned(),
            files_changed: 0,
            insertions: 0,
            deletions: 0,
            excluded_base_drift_files: vec![],
            skipped_non_git: true,
            next_turn_id: None,
        },
        1_410,
    );
    state
        .threads
        .get_mut(&tid("thr_cm"))
        .unwrap()
        .native_session_id = Some("sess_default".to_owned());
    let d_noop = run(
        &mut state,
        DomainCommand::SendPrompt {
            command_id: cid("cmd_cm_noop"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_2"),
            queue_item_id: "q_2".to_owned(),
            prompt: "still default".to_owned(),
            delivery_mode: DeliveryMode::Steer,
            interaction_mode: None,
            harness: None,
            harness_id: None,
            model: None,
            clear_model: true,
        },
        1_500,
    );
    let thr = state.threads.get(&tid("thr_cm")).unwrap();
    assert_eq!(thr.model, None);
    assert_eq!(thr.native_session_id.as_deref(), Some("sess_default"));
    assert!(!d_noop.events.iter().any(|e| matches!(
        e,
        DomainEvent::TurnMessage { item_id, .. } if item_id.starts_with("sys_model_reset_")
    )));

    // Queued clear_model clears a model on dequeue and emits a system notice.
    run(
        &mut state,
        DomainCommand::RecordTurnCompleted {
            command_id: cid("cmd_cm_done2"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_2"),
            status: TurnCompletionStatus::Succeeded,
            summary: None,
            error_code: None,
            quiet: false,
            duration_ms: 10,
        },
        1_600,
    );
    run(
        &mut state,
        DomainCommand::RecordCheckpointCaptured {
            command_id: cid("cmd_cm_ckpt2"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_2"),
            git_ref: "refs/oap/checkpoints/thr_cm/trn_cm_2".to_owned(),
            diff_sha256: "deadbeef".to_owned(),
            files_changed: 0,
            insertions: 0,
            deletions: 0,
            excluded_base_drift_files: vec![],
            skipped_non_git: true,
            next_turn_id: None,
        },
        1_610,
    );
    run(
        &mut state,
        DomainCommand::SendPrompt {
            command_id: cid("cmd_cm_set"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_3"),
            queue_item_id: "q_3".to_owned(),
            prompt: "use custom".to_owned(),
            delivery_mode: DeliveryMode::Steer,
            interaction_mode: None,
            harness: None,
            harness_id: None,
            model: Some("custom-model".to_owned()),
            clear_model: false,
        },
        1_700,
    );
    state
        .threads
        .get_mut(&tid("thr_cm"))
        .unwrap()
        .native_session_id = Some("sess_custom".to_owned());
    run(
        &mut state,
        DomainCommand::SendPrompt {
            command_id: cid("cmd_cm_q"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_unused"),
            queue_item_id: "q_clear".to_owned(),
            prompt: "queued reset".to_owned(),
            delivery_mode: DeliveryMode::Queue,
            interaction_mode: None,
            harness: None,
            harness_id: None,
            model: None,
            clear_model: true,
        },
        1_800,
    );
    run(
        &mut state,
        DomainCommand::RecordTurnCompleted {
            command_id: cid("cmd_cm_done3"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_3"),
            status: TurnCompletionStatus::Succeeded,
            summary: None,
            error_code: None,
            quiet: false,
            duration_ms: 10,
        },
        1_900,
    );
    let d_ckpt3 = run(
        &mut state,
        DomainCommand::RecordCheckpointCaptured {
            command_id: cid("cmd_cm_ckpt3"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_3"),
            git_ref: "refs/oap/checkpoints/thr_cm/trn_cm_3".to_owned(),
            diff_sha256: "deadbeef".to_owned(),
            files_changed: 0,
            insertions: 0,
            deletions: 0,
            excluded_base_drift_files: vec![],
            skipped_non_git: true,
            next_turn_id: Some(turn_id("trn_cm_4")),
        },
        1_910,
    );
    let thr = state.threads.get(&tid("thr_cm")).unwrap();
    assert_eq!(thr.model, None);
    assert_eq!(thr.native_session_id, None);
    assert!(
        d_ckpt3
            .events
            .iter()
            .any(|e| matches!(e, DomainEvent::TurnStarted { model: None, .. }))
    );
    assert!(d_ckpt3.events.iter().any(|e| matches!(
        e,
        DomainEvent::TurnMessage {
            item_id,
            role: oap_domain::MessageRole::System,
            content,
            ..
        } if item_id == "sys_model_reset_trn_cm_4"
            && content == "Model reset to CLI default; started a fresh session."
    )));

    // Harness switch plus clear_model resets model and native_session_id without sys_model_reset_.
    run(
        &mut state,
        DomainCommand::RecordTurnCompleted {
            command_id: cid("cmd_cm_done4"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_4"),
            status: TurnCompletionStatus::Succeeded,
            summary: None,
            error_code: None,
            quiet: false,
            duration_ms: 10,
        },
        2_000,
    );
    run(
        &mut state,
        DomainCommand::RecordCheckpointCaptured {
            command_id: cid("cmd_cm_ckpt4"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_4"),
            git_ref: "refs/oap/checkpoints/thr_cm/trn_cm_4".to_owned(),
            diff_sha256: "deadbeef".to_owned(),
            files_changed: 0,
            insertions: 0,
            deletions: 0,
            excluded_base_drift_files: vec![],
            skipped_non_git: true,
            next_turn_id: None,
        },
        2_010,
    );
    let thr_mut = state.threads.get_mut(&tid("thr_cm")).unwrap();
    thr_mut.model = Some("stale-pi-model".to_owned());
    thr_mut.native_session_id = Some("sess_pi_2".to_owned());
    let d_switch = run(
        &mut state,
        DomainCommand::SendPrompt {
            command_id: cid("cmd_cm_switch"),
            thread_id: tid("thr_cm"),
            turn_id: turn_id("trn_cm_5"),
            queue_item_id: "q_5".to_owned(),
            prompt: "switch to codex default".to_owned(),
            delivery_mode: DeliveryMode::Steer,
            interaction_mode: None,
            harness: Some(HarnessKind::Codex),
            harness_id: Some("codex".to_owned()),
            model: None,
            clear_model: true,
        },
        2_100,
    );
    let thr = state.threads.get(&tid("thr_cm")).unwrap();
    assert_eq!(thr.harness, HarnessKind::Codex);
    assert_eq!(thr.harness_id.as_deref(), Some("codex"));
    assert_eq!(thr.model, None);
    assert_eq!(thr.native_session_id, None);
    assert!(!d_switch.events.iter().any(|e| matches!(
        e,
        DomainEvent::TurnMessage { item_id, .. } if item_id.starts_with("sys_model_reset_")
    )));
}

#[test]
fn freehand_acp_variant_rejects_mid_turn_steer_and_preserves_queued_items() {
    let mut state = setup_base_snapshot();

    let create = DomainCommand::CreateThread {
        command_id: cid("cmd_fh_create"),
        thread_id: tid("thr_fh"),
        initial_turn_id: Some(turn_id("trn_fh_1")),
        workspace_id: wid("ws_1"),
        title: Some("FreeHand thread".to_owned()),
        harness: Some(HarnessKind::Acp),
        harness_id: Some("freehand".to_owned()),
        model: None,
        interaction_mode: None,
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Start FreeHand task".to_owned()),
        priority_class: PriorityClass::Craft,
    };
    let dec = Orchestrator::decide(&state, create.clone(), 2_000).unwrap();
    state.apply_decision(&create, &dec);

    // Queueing while active succeeds.
    let enqueue = DomainCommand::SendPrompt {
        command_id: cid("cmd_fh_queue"),
        thread_id: tid("thr_fh"),
        turn_id: turn_id("trn_fh_q1"),
        queue_item_id: "q_fh_1".to_owned(),
        prompt: "follow-up".to_owned(),
        delivery_mode: DeliveryMode::Queue,
        interaction_mode: None,
        harness: None,
        harness_id: None,
        model: None,
        clear_model: false,
    };
    let dec = Orchestrator::decide(&state, enqueue.clone(), 2_100).unwrap();
    state.apply_decision(&enqueue, &dec);
    assert_eq!(state.threads.get(&tid("thr_fh")).unwrap().queue.len(), 1);

    // SendPrompt with Steer fails closed before mutating state.
    let steer_send = DomainCommand::SendPrompt {
        command_id: cid("cmd_fh_steer_send"),
        thread_id: tid("thr_fh"),
        turn_id: turn_id("trn_fh_2"),
        queue_item_id: "q_fh_2".to_owned(),
        prompt: "steer now".to_owned(),
        delivery_mode: DeliveryMode::Steer,
        interaction_mode: None,
        harness: None,
        harness_id: None,
        model: None,
        clear_model: false,
    };
    assert!(matches!(
        Orchestrator::decide(&state, steer_send, 2_200),
        Err(DomainError::UnsupportedCapability(_))
    ));

    // SteerThread promoting a queued item fails closed BEFORE removing the queued item.
    let steer_promote = DomainCommand::SteerThread {
        command_id: cid("cmd_fh_steer_promote"),
        thread_id: tid("thr_fh"),
        prompt: "follow-up".to_owned(),
        queue_item_id: Some("q_fh_1".to_owned()),
    };
    assert!(matches!(
        Orchestrator::decide(&state, steer_promote, 2_300),
        Err(DomainError::UnsupportedCapability(_))
    ));
    assert_eq!(state.threads.get(&tid("thr_fh")).unwrap().queue.len(), 1);
}

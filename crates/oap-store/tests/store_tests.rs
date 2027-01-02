#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use oap_domain::{
    ApprovalDecision, ApprovalId, ApprovalKind, ApprovalRequest, ApprovalStatus, CommandId,
    ContextEdit, ContextEditOp, Decision, DecisionReceipt, DeliveryMode, DomainCommand,
    DomainEvent, EventLogId, HarnessKind, InteractionMode, Orchestrator, OutboxEffect,
    OutboxEffectPayload, OutboxLane, PriorityClass, ProjectId, RpcErrorCode, ThreadId,
    ThreadStatus, TrustMode, TurnCompletionStatus, TurnId, TurnLifecycleStatus, Workspace,
    WorkspaceId, WorkspaceKind,
};
use oap_store::{
    ABANDONED_IN_FLIGHT_ERROR_JSON, CommandReceiptStatus, CommandReservationOutcome, CommitRequest,
    EventSink, ReplayResult, SnapshotReason, SqliteEventStore, StoreConfig, StoreError,
    ThreadEventCursor, sanitize_fts5_query,
};
use tempfile::TempDir;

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

fn execute_cmd(
    store: &mut SqliteEventStore,
    cmd: DomainCommand,
    payload_bytes: &[u8],
    now_ms: u64,
) -> oap_store::CommitOutcome {
    let snapshot = store.load_domain_snapshot().unwrap();
    let decision = Orchestrator::decide(&snapshot, cmd, now_ms).unwrap();
    let req = CommitRequest::from_decision(decision, payload_bytes, now_ms).unwrap();
    store.commit_decision(req).unwrap()
}

#[test]
fn file_backed_sqlite_enforces_wal_foreign_keys_busy_timeout_and_persists_log_epoch() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("oap.db");

    let initial_log_id = {
        let mut store = SqliteEventStore::open(&db_path).unwrap();
        let pragmas = store.pragmas().unwrap();
        assert_eq!(pragmas.journal_mode, "wal");
        assert!(pragmas.foreign_keys);
        assert_eq!(pragmas.synchronous, "full");
        assert_eq!(pragmas.fullfsync, cfg!(target_os = "macos"));
        assert_eq!(pragmas.busy_timeout_ms, 5000);

        let reg = DomainCommand::RegisterProject {
            command_id: cid("cmd_reg_1"),
            project_id: pid("proj_1"),
            default_workspace_id: wid("ws_1"),
            root_path: "/repos/alpha".to_owned(),
            name: Some("Alpha".to_owned()),
            default_trust_mode: Some(TrustMode::NativeLocal),
            default_harness: Some(HarnessKind::Mock),
            harness_id: None,
        };
        let out = execute_cmd(&mut store, reg, b"reg-alpha", 1_000);
        assert!(!out.replayed);
        assert_eq!(out.committed_events.len(), 2);
        assert_eq!(out.committed_events[0].seq, 1);
        assert_eq!(out.committed_events[1].seq, 2);
        store.event_log_id().clone()
    };

    // Reopening from disk preserves immutable event_log_id and latest_seq.
    let reopened = SqliteEventStore::open(&db_path).unwrap();
    assert_eq!(reopened.event_log_id(), &initial_log_id);
    assert_eq!(reopened.latest_seq().unwrap(), 2);
    let snap = reopened.load_snapshot().unwrap();
    assert_eq!(snap.projects.len(), 1);
    assert_eq!(snap.workspaces.len(), 1);
}

#[test]
fn idempotent_replay_produces_zero_duplicate_events_or_outbox_rows_and_detects_conflicts() {
    let tmp = TempDir::new().unwrap();
    let mut store = SqliteEventStore::open(tmp.path().join("idem.db")).unwrap();

    execute_cmd(
        &mut store,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_reg"),
            project_id: pid("proj_1"),
            default_workspace_id: wid("ws_1"),
            root_path: "/repos/idem".to_owned(),
            name: Some("Idem".to_owned()),
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        b"reg",
        1_000,
    );

    let create_thread = DomainCommand::CreateThread {
        command_id: cid("cmd_thr_idem"),
        thread_id: tid("thr_1"),
        initial_turn_id: Some(turn_id("trn_1")),
        workspace_id: wid("ws_1"),
        title: Some("Idempotent thread".to_owned()),
        harness: None,
        model: None,
        interaction_mode: Some(InteractionMode::Build),
        activity_verbosity: None,
        parent_thread_id: None,
        group_id: None,
        initial_prompt: Some("Ship it".to_owned()),
        priority_class: PriorityClass::Craft,
        harness_id: None,
    };

    let snap = store.load_domain_snapshot().unwrap();
    let decision = Orchestrator::decide(&snap, create_thread, 2_000).unwrap();

    let first = store
        .commit_decision(
            CommitRequest::from_decision(decision.clone(), b"payload-v1", 2_000).unwrap(),
        )
        .unwrap();
    assert!(!first.replayed);
    assert_eq!(first.committed_events.len(), 2);
    assert_eq!(first.enqueued_outbox_ids.len(), 1);
    let seq_after_first = store.latest_seq().unwrap();

    // Exact replay returns cached receipt with zero duplicate events or outbox rows.
    let second = store
        .commit_decision(
            CommitRequest::from_decision(decision.clone(), b"payload-v1", 2_500).unwrap(),
        )
        .unwrap();
    assert!(second.replayed);
    assert_eq!(second.response_json, first.response_json);
    assert_eq!(second.committed_events.len(), 0);
    assert_eq!(second.enqueued_outbox_ids.len(), 0);
    assert_eq!(store.latest_seq().unwrap(), seq_after_first);

    // Same command_id with different payload digest returns IdempotencyConflict.
    let conflict = store
        .commit_decision(
            CommitRequest::from_decision(decision, b"payload-tampered", 2_600).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(conflict, StoreError::IdempotencyConflict));
    assert_eq!(store.latest_seq().unwrap(), seq_after_first);
}

#[test]
fn atomic_transaction_rolls_back_completely_on_constraint_failure() {
    let tmp = TempDir::new().unwrap();
    let mut store = SqliteEventStore::open(tmp.path().join("atomic.db")).unwrap();

    let project = oap_domain::Project {
        id: pid("proj_valid"),
        name: "Valid".to_owned(),
        root_path: "/repos/valid".to_owned(),
        default_branch: None,
        default_trust_mode: TrustMode::NativeLocal,
        default_harness: HarnessKind::Mock,
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
        harness_id: None,
    };
    let bad_workspace = Workspace {
        id: wid("ws_orphan"),
        project_id: pid("proj_nonexistent"),
        name: "Orphan".to_owned(),
        kind: WorkspaceKind::LocalDir,
        trust_mode: TrustMode::NativeLocal,
        path: "/repos/orphan".to_owned(),
        branch: None,
        base_ref: None,
        archived: false,
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    };

    let failing_decision = Decision {
        command_id: cid("cmd_atomic_fail"),
        method: "project.register",
        events: vec![
            DomainEvent::ProjectRegistered {
                project: project.clone(),
            },
            DomainEvent::WorkspaceCreated {
                workspace: bad_workspace.clone(),
            },
        ],
        effects: vec![OutboxEffect {
            lane: OutboxLane::Checkpoint,
            thread_id: None,
            payload: OutboxEffectPayload::CommitGit {
                workspace_id: wid("ws_orphan"),
                thread_id: None,
                message: "nope".to_owned(),
                stage_all: true,
                paths: vec![],
                push: false,
            },
        }],
        receipt: DecisionReceipt::ProjectRegistered {
            project,
            default_workspace: bad_workspace,
            already_registered: false,
        },
        replayed: false,
    };

    let req = CommitRequest::from_decision(failing_decision, b"atomic", 1_000).unwrap();
    assert!(store.commit_decision(req).is_err());

    // Entire BEGIN IMMEDIATE transaction rolled back: zero events, zero projects, zero outbox rows.
    assert_eq!(store.latest_seq().unwrap(), 0);
    let snap = store.load_snapshot().unwrap();
    assert_eq!(snap.projects.len(), 0);
    assert_eq!(snap.workspaces.len(), 0);
    assert!(
        store
            .claim_next_outbox(OutboxLane::Checkpoint, 1_100)
            .unwrap()
            .is_none()
    );
}

#[test]
fn dual_cursor_replay_gap_fallback_fts5_search_and_append_only_context_edits() {
    let tmp = TempDir::new().unwrap();
    let cfg = StoreConfig {
        max_replay_gap: 10,
        initial_event_log_id: Some(EventLogId::new("log_primary").unwrap()),
    };
    let mut store = SqliteEventStore::open_with_config(tmp.path().join("replay.db"), cfg).unwrap();

    execute_cmd(
        &mut store,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_1"),
            project_id: pid("proj_1"),
            default_workspace_id: wid("ws_1"),
            root_path: "/repos/search".to_owned(),
            name: Some("SearchRepo".to_owned()),
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        b"1",
        1_000,
    );
    execute_cmd(
        &mut store,
        DomainCommand::CreateThread {
            command_id: cid("cmd_2"),
            thread_id: tid("thr_1"),
            initial_turn_id: Some(turn_id("trn_1")),
            workspace_id: wid("ws_1"),
            title: Some("Refactor quantum pairing handshake".to_owned()),
            harness: None,
            model: None,
            interaction_mode: None,
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: Some("Verify MLKEM768 exporter keying material".to_owned()),
            priority_class: PriorityClass::Craft,
            harness_id: None,
        },
        b"2",
        1_100,
    );
    execute_cmd(
        &mut store,
        DomainCommand::RecordTurnCompleted {
            command_id: cid("cmd_3"),
            thread_id: tid("thr_1"),
            turn_id: turn_id("trn_1"),
            status: TurnCompletionStatus::Succeeded,
            summary: Some("Verified strict PQ exporter tests".to_owned()),
            error_code: None,
            quiet: false,
            duration_ms: 250,
        },
        b"3",
        1_350,
    );

    let log_id = store.event_log_id().clone();
    let latest = store.latest_seq().unwrap();
    assert_eq!(latest, 6);

    // 1. Missing cursor triggers SnapshotRequired.
    assert_eq!(
        store.replay(None, Some(&log_id), None).unwrap(),
        ReplayResult::SnapshotRequired {
            reason: SnapshotReason::MissingCursor,
        }
    );

    // 2. Mismatched event_log_id triggers SnapshotRequired.
    let stale_log = EventLogId::new("log_restored_backup").unwrap();
    assert_eq!(
        store.replay(Some(2), Some(&stale_log), None).unwrap(),
        ReplayResult::SnapshotRequired {
            reason: SnapshotReason::EventLogMismatch,
        }
    );

    // 3. Cursor ahead of latest_seq triggers SnapshotRequired.
    assert_eq!(
        store.replay(Some(latest + 1), Some(&log_id), None).unwrap(),
        ReplayResult::SnapshotRequired {
            reason: SnapshotReason::CursorAheadOfLog,
        }
    );

    // 4. Contiguous cursor replays exact delta strictly after last_seq.
    let delta = match store.replay(Some(2), Some(&log_id), None).unwrap() {
        ReplayResult::Delta(events) => events,
        ReplayResult::SnapshotRequired { reason } => panic!("expected delta, got {reason:?}"),
    };
    let seqs: Vec<u64> = delta.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![3, 4, 5, 6]);

    // 5. FTS5 search finds thread by title, prompt, and completion summary.
    let hits = store.search_threads("MLKEM768", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].thread_id, tid("thr_1"));
    assert_eq!(hits[0].project_id, pid("proj_1"));

    // 6. Append-only context_edits never mutate historical events.
    let events_before = store.list_thread_events(&tid("thr_1"), 0, 100).unwrap();
    execute_cmd(
        &mut store,
        DomainCommand::AppendContextEdit {
            command_id: cid("cmd_ce_1"),
            thread_id: tid("thr_1"),
            edit_id: "edit_1".to_owned(),
            target_item_id: "item_old".to_owned(),
            op: ContextEditOp::Replace,
            replacement_text: Some("shortened summary".to_owned()),
        },
        b"ce1",
        1_400,
    );
    store
        .append_branched_context_edit(&ContextEdit {
            edit_id: "edit_2".to_owned(),
            thread_id: tid("thr_1"),
            branch_id: Some("branch_alt".to_owned()),
            target_item_id: "item_old".to_owned(),
            op: ContextEditOp::Omit,
            replacement_text: None,
            created_at_ms: 1_410,
        })
        .unwrap();

    let events_after = store.list_thread_events(&tid("thr_1"), 0, 100).unwrap();
    // Every historical event row before the edit is strictly preserved verbatim.
    assert_eq!(&events_after[..events_before.len()], &events_before[..]);
    let edits = store.list_context_edits(&tid("thr_1")).unwrap();
    assert_eq!(edits.len(), 2);
    assert_eq!(edits[0].op, ContextEditOp::Replace);
    assert_eq!(edits[1].branch_id.as_deref(), Some("branch_alt"));

    // 7. Pruned event window triggers ReplayGapExceeded while projections remain intact.
    store.prune_events_before(5).unwrap();
    assert_eq!(
        store.replay(Some(2), Some(&log_id), None).unwrap(),
        ReplayResult::SnapshotRequired {
            reason: SnapshotReason::ReplayGapExceeded,
        }
    );
    assert_eq!(store.load_snapshot().unwrap().threads.len(), 1);
}

#[test]
fn outbox_lane_isolation_never_blocks_cancel_behind_provider_turn() {
    let tmp = TempDir::new().unwrap();
    let mut store = SqliteEventStore::open(tmp.path().join("lanes.db")).unwrap();

    execute_cmd(
        &mut store,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_r"),
            project_id: pid("proj_1"),
            default_workspace_id: wid("ws_1"),
            root_path: "/repos/lanes".to_owned(),
            name: None,
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        b"r",
        1_000,
    );

    // Start thread + turn 1 (enqueues ProviderTurn #1 on thr_1).
    execute_cmd(
        &mut store,
        DomainCommand::CreateThread {
            command_id: cid("cmd_t"),
            thread_id: tid("thr_1"),
            initial_turn_id: Some(turn_id("trn_1")),
            workspace_id: wid("ws_1"),
            title: Some("Lane test".to_owned()),
            harness: None,
            model: None,
            interaction_mode: None,
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: Some("Long task".to_owned()),
            priority_class: PriorityClass::Craft,
            harness_id: None,
        },
        b"t",
        1_100,
    );

    // Enqueue a second ProviderTurn effect (steer) on thr_1 AND an approval + resolution (ProviderTurn).
    execute_cmd(
        &mut store,
        DomainCommand::SteerThread {
            command_id: cid("cmd_s"),
            thread_id: tid("thr_1"),
            prompt: "Adjust direction".to_owned(),
            queue_item_id: None,
        },
        b"s",
        1_200,
    );

    // Request interrupt -> enqueues Cancel lane effect on the SAME thr_1.
    execute_cmd(
        &mut store,
        DomainCommand::InterruptThread {
            command_id: cid("cmd_int"),
            thread_id: tid("thr_1"),
            reason: Some("abort".to_owned()),
        },
        b"int",
        1_300,
    );

    // Also enqueue an approval request + resolution and checkpoint commit on thr_1.
    execute_cmd(
        &mut store,
        DomainCommand::RequestApproval {
            command_id: cid("cmd_apr_req"),
            approval: ApprovalRequest {
                id: aid("apr_1"),
                thread_id: tid("thr_1"),
                turn_id: Some(turn_id("trn_1")),
                kind: ApprovalKind::Command,
                status: ApprovalStatus::Pending,
                title: "Allow".to_owned(),
                summary: "Run".to_owned(),
                arguments_redacted: None,
                patch_preview: None,
                proposed_always_patterns: None,
                decision: None,
                feedback: None,
                created_at_ms: 1_310,
                resolved_at_ms: None,
            },
        },
        b"apr-req",
        1_310,
    );
    execute_cmd(
        &mut store,
        DomainCommand::ResolveApproval {
            command_id: cid("cmd_apr_res"),
            approval_id: aid("apr_1"),
            decision: ApprovalDecision::AllowOnce,
            feedback: None,
            resolved_by: Some("local".to_owned()),
        },
        b"apr-res",
        1_320,
    );

    // Claim the first ProviderTurn effect on thr_1.
    let first_pt = store
        .claim_next_outbox(OutboxLane::ProviderTurn, 1_400)
        .unwrap()
        .unwrap();
    assert_eq!(first_pt.lane, OutboxLane::ProviderTurn);
    assert!(matches!(
        first_pt.payload,
        OutboxEffectPayload::StartTurn { .. }
    ));

    // SteerTurn and ForwardApprovalResolution on the same thread claim immediately without
    // head-of-line blocking behind StartTurn's handshake.
    let second_pt = store
        .claim_next_outbox(OutboxLane::ProviderTurn, 1_410)
        .unwrap()
        .unwrap();
    assert!(matches!(
        second_pt.payload,
        OutboxEffectPayload::SteerTurn { .. }
    ));
    assert!(second_pt.thread_seq > first_pt.thread_seq);

    let third_pt = store
        .claim_next_outbox(OutboxLane::ProviderTurn, 1_415)
        .unwrap()
        .unwrap();
    assert!(matches!(
        third_pt.payload,
        OutboxEffectPayload::ForwardApprovalResolution { .. }
    ));

    // Meanwhile, Cancel lane on the EXACT SAME thread is claimed immediately without blocking!
    let cancel = store
        .claim_next_outbox(OutboxLane::Cancel, 1_420)
        .unwrap()
        .unwrap();
    assert_eq!(cancel.lane, OutboxLane::Cancel);
    assert_eq!(cancel.thread_id, Some(tid("thr_1")));
    assert!(matches!(
        cancel.payload,
        OutboxEffectPayload::InterruptTurn { .. }
    ));
    store.complete_outbox(cancel.id, 1_425).unwrap();
    store.complete_outbox(first_pt.id, 1_430).unwrap();
    store.complete_outbox(second_pt.id, 1_450).unwrap();
    store.complete_outbox(third_pt.id, 1_470).unwrap();
    assert!(
        store
            .claim_next_outbox(OutboxLane::ProviderTurn, 1_480)
            .unwrap()
            .is_none()
    );
}

#[test]
fn durable_receipt_lookup_and_in_flight_reservation_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("reservations.db");
    let mut store = SqliteEventStore::open(&db_path).unwrap();

    let reg_cmd_id = cid("cmd_res_reg");
    assert!(store.lookup_receipt(&reg_cmd_id).unwrap().is_none());

    // 1. Reserve command before external side effects.
    assert_eq!(
        store
            .reserve_command(&reg_cmd_id, "project.register", "hash_reg_1", 1_000)
            .unwrap(),
        CommandReservationOutcome::Reserved
    );
    let rec = store.lookup_receipt(&reg_cmd_id).unwrap().unwrap();
    assert_eq!(rec.status, CommandReceiptStatus::InFlight);
    assert!(rec.matches_payload("project.register", "hash_reg_1"));

    // 2. Duplicate reserve returns AlreadyInFlight; conflicting payload fails with IdempotencyConflict.
    assert_eq!(
        store
            .reserve_command(&reg_cmd_id, "project.register", "hash_reg_1", 1_010)
            .unwrap(),
        CommandReservationOutcome::AlreadyInFlight {
            intermediate_json: None,
        }
    );
    assert!(matches!(
        store
            .reserve_command(&reg_cmd_id, "project.register", "hash_other", 1_015)
            .unwrap_err(),
        StoreError::IdempotencyConflict
    ));

    // 3. Persist intermediate reconciliation state (e.g. local commit succeeded before push).
    store
        .update_reservation_intermediate(&reg_cmd_id, r#"{"commit_sha":"deadbeef"}"#, 1_020)
        .unwrap();
    assert_eq!(
        store
            .reserve_command(&reg_cmd_id, "project.register", "hash_reg_1", 1_030)
            .unwrap(),
        CommandReservationOutcome::AlreadyInFlight {
            intermediate_json: Some(r#"{"commit_sha":"deadbeef"}"#.to_owned()),
        }
    );

    // 4. commit_decision respects matching in_flight reservation and atomically marks it completed!
    let snap = store.load_domain_snapshot().unwrap();
    let decision = Orchestrator::decide(
        &snap,
        DomainCommand::RegisterProject {
            command_id: reg_cmd_id.clone(),
            project_id: pid("proj_res"),
            default_workspace_id: wid("ws_res"),
            root_path: "/repos/res".to_owned(),
            name: Some("Res".to_owned()),
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        1_040,
    )
    .unwrap();
    let outcome = store
        .commit_decision(CommitRequest {
            decision,
            payload_sha256: "hash_reg_1".to_owned(),
            response_json: r#"{"ok":true}"#.to_owned(),
            now_ms: 1_040,
        })
        .unwrap();
    assert!(!outcome.replayed);
    assert_eq!(outcome.committed_events.len(), 2);

    let completed = store.lookup_receipt(&reg_cmd_id).unwrap().unwrap();
    assert_eq!(completed.status, CommandReceiptStatus::Completed);
    assert_eq!(completed.response_json.as_deref(), Some(r#"{"ok":true}"#));
    assert_eq!(
        store
            .reserve_command(&reg_cmd_id, "project.register", "hash_reg_1", 1_050)
            .unwrap(),
        CommandReservationOutcome::AlreadyCompleted {
            response_json: r#"{"ok":true}"#.to_owned(),
        }
    );

    // 5. Explicit complete_reservation and fail_reservation lifecycle.
    let ok_id = cid("cmd_res_direct");
    assert_eq!(
        store
            .reserve_command(&ok_id, "git.commit", "hash_ok", 1_100)
            .unwrap(),
        CommandReservationOutcome::Reserved
    );
    store
        .complete_reservation(&ok_id, r#"{"sha":"123"}"#, 1_110)
        .unwrap();
    assert_eq!(
        store.lookup_receipt(&ok_id).unwrap().unwrap().status,
        CommandReceiptStatus::Completed
    );

    let fail_id = cid("cmd_res_fail");
    assert_eq!(
        store
            .reserve_command(&fail_id, "git.open_pr", "hash_fail", 1_200)
            .unwrap(),
        CommandReservationOutcome::Reserved
    );
    store
        .fail_reservation(&fail_id, r#"{"code":"internal_error"}"#, 1_210)
        .unwrap();
    assert_eq!(
        store
            .reserve_command(&fail_id, "git.open_pr", "hash_fail", 1_220)
            .unwrap(),
        CommandReservationOutcome::AlreadyFailed {
            error_json: Some(r#"{"code":"internal_error"}"#.to_owned()),
        }
    );
}

#[test]
fn startup_reconciliation_retires_provider_outbox_interrupts_turns_and_resets_checkpoints() {
    let tmp = TempDir::new().unwrap();
    let mut store = SqliteEventStore::open(tmp.path().join("reconcile.db")).unwrap();

    execute_cmd(
        &mut store,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_rec_reg"),
            project_id: pid("proj_1"),
            default_workspace_id: wid("ws_1"),
            root_path: "/repos/rec".to_owned(),
            name: None,
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        b"rec-reg",
        1_000,
    );

    // Thread 1: active running turn with claimed ProviderTurn and pending Cancel outbox rows.
    execute_cmd(
        &mut store,
        DomainCommand::CreateThread {
            command_id: cid("cmd_rec_t1"),
            thread_id: tid("thr_1"),
            initial_turn_id: Some(turn_id("trn_1")),
            workspace_id: wid("ws_1"),
            title: Some("Running thread".to_owned()),
            harness: None,
            model: None,
            interaction_mode: None,
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: Some("Work".to_owned()),
            priority_class: PriorityClass::Craft,
            harness_id: None,
        },
        b"rec-t1",
        1_100,
    );
    let claimed_pt = store
        .claim_next_outbox(OutboxLane::ProviderTurn, 1_110)
        .unwrap()
        .unwrap();

    // Thread 2: turn completed awaiting checkpoint with claimed Checkpoint outbox row.
    execute_cmd(
        &mut store,
        DomainCommand::CreateThread {
            command_id: cid("cmd_rec_t2"),
            thread_id: tid("thr_2"),
            initial_turn_id: Some(turn_id("trn_2")),
            workspace_id: wid("ws_1"),
            title: Some("Checkpoint thread".to_owned()),
            harness: None,
            model: None,
            interaction_mode: None,
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: Some("Finish".to_owned()),
            priority_class: PriorityClass::Craft,
            harness_id: None,
        },
        b"rec-t2",
        1_200,
    );
    let pt2 = store
        .claim_next_outbox(OutboxLane::ProviderTurn, 1_210)
        .unwrap()
        .unwrap();
    store.complete_outbox(pt2.id, 1_220).unwrap();

    execute_cmd(
        &mut store,
        DomainCommand::RecordTurnCompleted {
            command_id: cid("cmd_rec_done2"),
            thread_id: tid("thr_2"),
            turn_id: turn_id("trn_2"),
            status: TurnCompletionStatus::Succeeded,
            summary: Some("done".to_owned()),
            error_code: None,
            quiet: false,
            duration_ms: 50,
        },
        b"rec-done2",
        1_250,
    );
    let claimed_ckpt = store
        .claim_next_outbox(OutboxLane::Checkpoint, 1_260)
        .unwrap()
        .unwrap();

    // Abandoned in_flight command reservation with intermediate state.
    let abandoned_cmd = cid("cmd_abandoned_git");
    store
        .reserve_command(&abandoned_cmd, "git.commit", "hash_git", 1_270)
        .unwrap();
    store
        .update_reservation_intermediate(&abandoned_cmd, r#"{"stage":"committed"}"#, 1_280)
        .unwrap();

    // Simulate process restart reconciliation!
    let report = store.reconcile_startup(2_000).unwrap();
    assert_eq!(report.retired_provider_outbox_ids, vec![claimed_pt.id]);
    assert_eq!(report.reset_checkpoint_outbox_ids, vec![claimed_ckpt.id]);
    assert_eq!(report.interrupted_turn_ids, vec![turn_id("trn_1")]);
    assert_eq!(report.committed_events.len(), 2);
    assert_eq!(report.committed_events[0].event.kind(), "turn.completed");
    assert_eq!(report.committed_events[1].event.kind(), "thread.updated");
    assert_eq!(report.failed_abandoned_commands.len(), 0);
    assert_eq!(report.recoverable_in_flight_commands.len(), 1);
    assert_eq!(
        report.recoverable_in_flight_commands[0].command_id,
        abandoned_cmd
    );

    // Abandoned ProviderTurn is retired; Thread 1 turn is Interrupted & thread Ready.
    assert!(
        store
            .claim_next_outbox(OutboxLane::ProviderTurn, 2_010)
            .unwrap()
            .is_none()
    );
    let trn1 = store
        .get_turn_for_thread(&tid("thr_1"), &turn_id("trn_1"))
        .unwrap()
        .unwrap();
    assert_eq!(trn1.status, TurnLifecycleStatus::Interrupted);
    let snap = store.load_domain_snapshot().unwrap();
    assert_eq!(
        snap.threads.get(&tid("thr_1")).unwrap().status,
        ThreadStatus::Ready
    );

    // Retryable Checkpoint outbox row was reset to pending and is claimable again!
    let retried_ckpt = store
        .claim_next_outbox(OutboxLane::Checkpoint, 2_020)
        .unwrap()
        .unwrap();
    assert_eq!(retried_ckpt.id, claimed_ckpt.id);
    assert!(snap.pending_checkpoints.contains(&tid("thr_2")));
}

#[test]
fn turn_cancel_intent_start_ref_ownership_and_checkpoint_failed_survive_reopen() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("turn_meta.db");

    {
        let mut store = SqliteEventStore::open(&db_path).unwrap();
        execute_cmd(
            &mut store,
            DomainCommand::RegisterProject {
                command_id: cid("cmd_tm_reg"),
                project_id: pid("proj_1"),
                default_workspace_id: wid("ws_1"),
                root_path: "/repos/tm".to_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: None,
                harness_id: None,
            },
            b"tm-reg",
            1_000,
        );
        execute_cmd(
            &mut store,
            DomainCommand::CreateThread {
                command_id: cid("cmd_tm_t1"),
                thread_id: tid("thr_1"),
                initial_turn_id: Some(turn_id("trn_1")),
                workspace_id: wid("ws_1"),
                title: Some("Turn meta".to_owned()),
                harness: None,
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("Start".to_owned()),
                priority_class: PriorityClass::Craft,
                harness_id: None,
            },
            b"tm-t1",
            1_100,
        );

        assert!(!store.is_turn_cancelled(&turn_id("trn_1")).unwrap());
        store
            .set_turn_start_ref(&turn_id("trn_1"), "0123456789abcdef")
            .unwrap();

        // InterruptThread atomically records turn-specific cancel_requested_at_ms.
        execute_cmd(
            &mut store,
            DomainCommand::InterruptThread {
                command_id: cid("cmd_tm_int"),
                thread_id: tid("thr_1"),
                reason: Some("cancel".to_owned()),
            },
            b"tm-int",
            1_150,
        );
        assert!(store.is_turn_cancelled(&turn_id("trn_1")).unwrap());
        assert!(!store.is_turn_cancelled(&turn_id("trn_other")).unwrap());

        // Complete turn and record CheckpointFailed -> persists CheckpointFailed barrier.
        execute_cmd(
            &mut store,
            DomainCommand::RecordTurnCompleted {
                command_id: cid("cmd_tm_done"),
                thread_id: tid("thr_1"),
                turn_id: turn_id("trn_1"),
                status: TurnCompletionStatus::Succeeded,
                summary: None,
                error_code: None,
                quiet: false,
                duration_ms: 90,
            },
            b"tm-done",
            1_200,
        );
        execute_cmd(
            &mut store,
            DomainCommand::RecordCheckpointFailed {
                command_id: cid("cmd_tm_cf"),
                thread_id: tid("thr_1"),
                turn_id: turn_id("trn_1"),
                error_code: RpcErrorCode::InternalError,
                message: "git diff timed out".to_owned(),
                failed_at_ms: 1_250,
            },
            b"tm-cf",
            1_250,
        );
    }

    // Reopen from disk and confirm cancel intent, start_ref, thread ownership, and checkpoint barrier persist.
    let reopened = SqliteEventStore::open(&db_path).unwrap();
    assert!(reopened.is_turn_cancelled(&turn_id("trn_1")).unwrap());
    let turn = reopened
        .get_turn_for_thread(&tid("thr_1"), &turn_id("trn_1"))
        .unwrap()
        .unwrap();
    assert_eq!(turn.start_ref.as_deref(), Some("0123456789abcdef"));
    assert_eq!(turn.cancel_requested_at_ms, Some(1_150));
    assert_eq!(turn.status, TurnLifecycleStatus::CheckpointFailed);
    assert_eq!(turn.checkpoint_error.as_deref(), Some("git diff timed out"));

    // Ownership check rejects cross-thread lookup.
    assert!(
        reopened
            .get_turn_for_thread(&tid("thr_other"), &turn_id("trn_1"))
            .unwrap()
            .is_none()
    );

    let snap = reopened.load_domain_snapshot().unwrap();
    assert!(snap.pending_checkpoints.contains(&tid("thr_1")));
}

#[test]
fn epoch_rotation_triggers_snapshot_fallback_and_partial_indexes_exist() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("rotate.db");
    let mut store = SqliteEventStore::open(&db_path).unwrap();

    execute_cmd(
        &mut store,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_rot_1"),
            project_id: pid("proj_1"),
            default_workspace_id: wid("ws_1"),
            root_path: "/repos/rotate".to_owned(),
            name: None,
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        b"rot-1",
        1_000,
    );

    // Verify D-01 partial indexes exist in sqlite_master.
    let indexes = store.list_index_sql().unwrap();
    assert!(indexes.iter().any(|(name, sql)| {
        name == "idx_events_command_id" && sql.contains("WHERE command_id IS NOT NULL")
    }));
    assert!(indexes.iter().any(|(name, sql)| {
        name == "idx_command_receipts_in_flight" && sql.contains("WHERE status = 'in_flight'")
    }));

    let old_log_id = store.event_log_id().clone();
    let new_log_id = store.rotate_event_log_id().unwrap();
    assert_ne!(new_log_id, old_log_id);
    assert_eq!(store.event_log_id(), &new_log_id);

    // Stale client cursor triggers EventLogMismatch snapshot fallback.
    assert_eq!(
        store.replay(Some(1), Some(&old_log_id), None).unwrap(),
        ReplayResult::SnapshotRequired {
            reason: SnapshotReason::EventLogMismatch,
        }
    );

    // Client holding the rotated epoch replays cleanly.
    let delta = match store.replay(Some(1), Some(&new_log_id), None).unwrap() {
        ReplayResult::Delta(ev) => ev,
        ReplayResult::SnapshotRequired { reason } => panic!("expected delta, got {reason:?}"),
    };
    assert_eq!(delta.len(), 1);
    assert_eq!(delta[0].event_log_id, new_log_id);

    // Persisted across reopen.
    let reopened = SqliteEventStore::open(&db_path).unwrap();
    assert_eq!(reopened.event_log_id(), &new_log_id);
}

#[test]
fn opening_raw_v1_database_runs_additive_migrations_before_post_migration_indexes() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("legacy_v1.db");

    // Create a raw v1 SQLite DB missing status/intermediate_json/error_json/created_at_ms/
    // updated_at_ms on command_receipts, command_id on events, and start_ref/cancel_requested_at_ms
    // on turns.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE command_receipts (
                command_id TEXT PRIMARY KEY,
                method TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                response_json TEXT,
                committed_at_ms INTEGER
            );
            CREATE TABLE events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_log_id TEXT NOT NULL,
                thread_id TEXT,
                kind TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
            );
            CREATE INDEX idx_events_log_seq ON events(event_log_id, seq);
            CREATE INDEX idx_events_thread_seq ON events(thread_id, seq);
            CREATE TABLE projects (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                root_path TEXT NOT NULL UNIQUE,
                default_branch TEXT,
                default_trust_mode TEXT NOT NULL,
                default_harness TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE workspaces (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id),
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                trust_mode TEXT NOT NULL,
                path TEXT NOT NULL,
                branch TEXT,
                base_ref TEXT,
                archived INTEGER NOT NULL CHECK(archived IN (0, 1)),
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE threads (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(id),
                workspace_id TEXT NOT NULL REFERENCES workspaces(id),
                parent_thread_id TEXT,
                group_id TEXT,
                title TEXT NOT NULL,
                harness TEXT NOT NULL,
                trust_mode TEXT NOT NULL,
                status TEXT NOT NULL,
                section TEXT NOT NULL,
                archived INTEGER NOT NULL CHECK(archived IN (0, 1)),
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE approvals (
                id TEXT PRIMARY KEY,
                thread_id TEXT NOT NULL REFERENCES threads(id),
                turn_id TEXT,
                status TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                resolved_at_ms INTEGER,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE turns (
                id TEXT PRIMARY KEY,
                thread_id TEXT NOT NULL REFERENCES threads(id),
                status TEXT NOT NULL,
                prompt TEXT NOT NULL,
                started_at_ms INTEGER NOT NULL,
                completed_at_ms INTEGER,
                payload_json TEXT NOT NULL
            );
            INSERT INTO meta(key, value) VALUES ('schema_version', '1');
            INSERT INTO meta(key, value) VALUES ('event_log_id', 'log_v1_legacy');
            INSERT INTO command_receipts(command_id, method, payload_sha256, response_json, committed_at_ms)
            VALUES ('cmd_legacy_1', 'project.register', 'deadbeef', '{"ok":true}', 1000);
            "#,
        )
        .unwrap();
    }

    // Opening via SqliteEventStore::open MUST succeed without "no such column: status/command_id"!
    let mut store = SqliteEventStore::open(&db_path).unwrap();
    assert_eq!(store.event_log_id().as_str(), "log_v1_legacy");

    let legacy_rec = store.lookup_receipt(&cid("cmd_legacy_1")).unwrap().unwrap();
    assert_eq!(legacy_rec.status, CommandReceiptStatus::Completed);

    // Post-migration partial indexes must now exist.
    let indexes = store.list_index_sql().unwrap();
    assert!(
        indexes
            .iter()
            .any(|(name, _)| name == "idx_command_receipts_in_flight")
    );
    assert!(
        indexes
            .iter()
            .any(|(name, _)| name == "idx_events_command_id")
    );

    // Full v2 writes (reservations, start_ref, cancel_requested_at_ms) work cleanly on upgraded DB.
    assert_eq!(
        store
            .reserve_command(&cid("cmd_v2_res"), "git.commit", "abc", 2_000)
            .unwrap(),
        CommandReservationOutcome::Reserved
    );
    execute_cmd(
        &mut store,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_v2_reg"),
            project_id: pid("proj_v2"),
            default_workspace_id: wid("ws_v2"),
            root_path: "/repos/v2".to_owned(),
            name: Some("V2".to_owned()),
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        b"v2-reg",
        2_100,
    );
    execute_cmd(
        &mut store,
        DomainCommand::CreateThread {
            command_id: cid("cmd_v2_thr"),
            thread_id: tid("thr_v2"),
            initial_turn_id: Some(turn_id("trn_v2")),
            workspace_id: wid("ws_v2"),
            title: Some("Migrated".to_owned()),
            harness: None,
            model: None,
            interaction_mode: None,
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: Some("Verify migration".to_owned()),
            priority_class: PriorityClass::Craft,
            harness_id: None,
        },
        b"v2-thr",
        2_200,
    );
    store
        .set_turn_start_ref(&turn_id("trn_v2"), "0123456789abcdef")
        .unwrap();
    execute_cmd(
        &mut store,
        DomainCommand::InterruptThread {
            command_id: cid("cmd_v2_int"),
            thread_id: tid("thr_v2"),
            reason: Some("test".to_owned()),
        },
        b"v2-int",
        2_250,
    );
    assert!(store.is_turn_cancelled(&turn_id("trn_v2")).unwrap());
}

#[test]
fn open_exclusive_blocks_second_writer_and_allows_read_only_inspector() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("exclusive.db");

    {
        let mut primary = SqliteEventStore::open_exclusive(&db_path).unwrap();
        execute_cmd(
            &mut primary,
            DomainCommand::RegisterProject {
                command_id: cid("cmd_ex_1"),
                project_id: pid("proj_ex"),
                default_workspace_id: wid("ws_ex"),
                root_path: "/repos/exclusive".to_owned(),
                name: Some("Exclusive".to_owned()),
                default_trust_mode: None,
                default_harness: None,
                harness_id: None,
            },
            b"ex-1",
            1_000,
        );

        // Second exclusive opener MUST immediately fail with StoreError::DatabaseLocked.
        let err = SqliteEventStore::open_exclusive(&db_path).unwrap_err();
        assert!(
            matches!(err, StoreError::DatabaseLocked),
            "expected DatabaseLocked, got {err:?}"
        );

        // Non-locking read-only helper for `oap doctor` succeeds while writer holds the lock.
        let ro = SqliteEventStore::open_read_only(&db_path).unwrap();
        assert_eq!(ro.event_log_id(), primary.event_log_id());
        assert_eq!(ro.load_snapshot().unwrap().projects.len(), 1);
    }

    // Dropping primary releases `<db_path>.lock`, so another exclusive opener succeeds.
    let reopened = SqliteEventStore::open_exclusive(&db_path).unwrap();
    assert_eq!(reopened.load_snapshot().unwrap().projects.len(), 1);
}

#[cfg(unix)]
#[test]
fn unix_permissions_enforce_0700_parent_dir_and_0600_db_sidecars() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let private_dir = tmp.path().join("oap_private_state");
    let db_path = private_dir.join("oap.db");

    let mut store = SqliteEventStore::open_exclusive(&db_path).unwrap();
    execute_cmd(
        &mut store,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_perm_1"),
            project_id: pid("proj_perm"),
            default_workspace_id: wid("ws_perm"),
            root_path: "/repos/perm".to_owned(),
            name: Some("Perm".to_owned()),
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        b"perm-1",
        1_000,
    );

    let dir_mode = std::fs::metadata(&private_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "parent directory mode must be 0o700");

    let db_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(db_mode, 0o600, "db file mode must be 0o600");

    let mut lock_os = db_path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_mode = std::fs::metadata(&lock_os).unwrap().permissions().mode() & 0o777;
    assert_eq!(lock_mode, 0o600, "lock file mode must be 0o600");

    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        if let Ok(meta) = std::fs::metadata(&sidecar) {
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "sidecar {suffix} mode must be 0o600");
        }
    }
}

#[test]
fn commit_decision_with_outbox_ack_is_atomic_and_rolls_back_on_missing_outbox() {
    let tmp = TempDir::new().unwrap();
    let mut store = SqliteEventStore::open(tmp.path().join("outbox_ack.db")).unwrap();

    execute_cmd(
        &mut store,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_oa_reg"),
            project_id: pid("proj_oa"),
            default_workspace_id: wid("ws_oa"),
            root_path: "/repos/oa".to_owned(),
            name: None,
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        b"oa-reg",
        1_000,
    );
    execute_cmd(
        &mut store,
        DomainCommand::CreateThread {
            command_id: cid("cmd_oa_t1"),
            thread_id: tid("thr_oa"),
            initial_turn_id: Some(turn_id("trn_oa_1")),
            workspace_id: wid("ws_oa"),
            title: Some("Outbox ack".to_owned()),
            harness: None,
            model: None,
            interaction_mode: None,
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: Some("First".to_owned()),
            priority_class: PriorityClass::Craft,
            harness_id: None,
        },
        b"oa-t1",
        1_100,
    );
    execute_cmd(
        &mut store,
        DomainCommand::SendPrompt {
            command_id: cid("cmd_oa_q1"),
            thread_id: tid("thr_oa"),
            turn_id: turn_id("trn_unused"),
            queue_item_id: "q_oa_1".to_owned(),
            prompt: "Queued second".to_owned(),
            delivery_mode: DeliveryMode::Queue,
            interaction_mode: None,
            harness: None,
            model: None,
            harness_id: None,
            clear_model: false,
        },
        b"oa-q1",
        1_150,
    );
    let pt1 = store
        .claim_next_outbox(OutboxLane::ProviderTurn, 1_160)
        .unwrap()
        .unwrap();
    store.complete_outbox(pt1.id, 1_170).unwrap();

    execute_cmd(
        &mut store,
        DomainCommand::RecordTurnCompleted {
            command_id: cid("cmd_oa_done"),
            thread_id: tid("thr_oa"),
            turn_id: turn_id("trn_oa_1"),
            status: TurnCompletionStatus::Succeeded,
            summary: Some("ok".to_owned()),
            error_code: None,
            quiet: false,
            duration_ms: 80,
        },
        b"oa-done",
        1_200,
    );

    let claimed_ckpt = store
        .claim_next_outbox(OutboxLane::Checkpoint, 1_210)
        .unwrap()
        .unwrap();
    let seq_before = store.latest_seq().unwrap();

    // 1. Supplying a non-existent/unclaimed outbox ID MUST fail and roll back the entire commit!
    let snap = store.load_domain_snapshot().unwrap();
    let bad_dec = Orchestrator::decide(
        &snap,
        DomainCommand::RecordCheckpointCaptured {
            command_id: cid("cmd_oa_bad"),
            thread_id: tid("thr_oa"),
            turn_id: turn_id("trn_oa_1"),
            git_ref: "refs/oap/checkpoints/thr_oa/trn_oa_1".to_owned(),
            diff_sha256: "sha".to_owned(),
            files_changed: 1,
            insertions: 1,
            deletions: 0,
            excluded_base_drift_files: vec![],
            skipped_non_git: false,
            next_turn_id: Some(turn_id("trn_oa_2")),
        },
        1_250,
    )
    .unwrap();
    let bad_err = store
        .commit_decision_with_outbox_ack(
            CommitRequest::from_decision(bad_dec, b"oa-bad", 1_250).unwrap(),
            Some(999_999),
        )
        .unwrap_err();
    assert!(matches!(bad_err, StoreError::OutboxNotFound));
    assert_eq!(store.latest_seq().unwrap(), seq_before);
    assert!(store.lookup_receipt(&cid("cmd_oa_bad")).unwrap().is_none());
    assert_eq!(
        store
            .get_turn_for_thread(&tid("thr_oa"), &turn_id("trn_oa_1"))
            .unwrap()
            .unwrap()
            .status,
        TurnLifecycleStatus::AwaitingCheckpoint
    );

    // 2. Supplying the claimed checkpoint outbox ID atomically commits CheckpointCaptured,
    // enqueues the auto-dequeued next turn, AND marks the checkpoint outbox completed!
    let snap = store.load_domain_snapshot().unwrap();
    let good_dec = Orchestrator::decide(
        &snap,
        DomainCommand::RecordCheckpointCaptured {
            command_id: cid("cmd_oa_good"),
            thread_id: tid("thr_oa"),
            turn_id: turn_id("trn_oa_1"),
            git_ref: "refs/oap/checkpoints/thr_oa/trn_oa_1".to_owned(),
            diff_sha256: "sha".to_owned(),
            files_changed: 1,
            insertions: 1,
            deletions: 0,
            excluded_base_drift_files: vec![],
            skipped_non_git: false,
            next_turn_id: Some(turn_id("trn_oa_2")),
        },
        1_300,
    )
    .unwrap();
    let outcome = store
        .commit_decision_with_outbox_ack(
            CommitRequest::from_decision(good_dec, b"oa-good", 1_300).unwrap(),
            Some(claimed_ckpt.id),
        )
        .unwrap();
    assert!(!outcome.replayed);
    assert_eq!(outcome.enqueued_outbox_ids.len(), 1);
    assert_eq!(
        store
            .get_turn_for_thread(&tid("thr_oa"), &turn_id("trn_oa_1"))
            .unwrap()
            .unwrap()
            .status,
        TurnLifecycleStatus::Succeeded
    );
    // Completing the same outbox ID again fails because it is already completed.
    assert!(matches!(
        store.complete_outbox(claimed_ckpt.id, 1_310).unwrap_err(),
        StoreError::OutboxNotFound
    ));
    // Auto-dequeued next turn is ready on ProviderTurn lane.
    let next_pt = store
        .claim_next_outbox(OutboxLane::ProviderTurn, 1_320)
        .unwrap()
        .unwrap();
    assert!(matches!(
        next_pt.payload,
        OutboxEffectPayload::StartTurn { ref turn_id, .. } if *turn_id == TurnId::new("trn_oa_2").unwrap()
    ));
}

#[test]
fn retry_checkpoint_persists_reset_state_and_reenqueues_checkpoint_effect() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("retry_ckpt.db");

    {
        let mut store = SqliteEventStore::open(&db_path).unwrap();
        execute_cmd(
            &mut store,
            DomainCommand::RegisterProject {
                command_id: cid("cmd_rck_reg"),
                project_id: pid("proj_rck"),
                default_workspace_id: wid("ws_rck"),
                root_path: "/repos/rck".to_owned(),
                name: None,
                default_trust_mode: None,
                default_harness: None,
                harness_id: None,
            },
            b"rck-reg",
            1_000,
        );
        execute_cmd(
            &mut store,
            DomainCommand::CreateThread {
                command_id: cid("cmd_rck_t1"),
                thread_id: tid("thr_rck"),
                initial_turn_id: Some(turn_id("trn_rck_1")),
                workspace_id: wid("ws_rck"),
                title: Some("Retry ckpt".to_owned()),
                harness: None,
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("Edit".to_owned()),
                priority_class: PriorityClass::Craft,
                harness_id: None,
            },
            b"rck-t1",
            1_100,
        );
        execute_cmd(
            &mut store,
            DomainCommand::RecordTurnCompleted {
                command_id: cid("cmd_rck_done"),
                thread_id: tid("thr_rck"),
                turn_id: turn_id("trn_rck_1"),
                status: TurnCompletionStatus::Succeeded,
                summary: None,
                error_code: None,
                quiet: false,
                duration_ms: 50,
            },
            b"rck-done",
            1_200,
        );
        let ckpt1 = store
            .claim_next_outbox(OutboxLane::Checkpoint, 1_210)
            .unwrap()
            .unwrap();
        store.fail_outbox(ckpt1.id, 1_220).unwrap();

        execute_cmd(
            &mut store,
            DomainCommand::RecordCheckpointFailed {
                command_id: cid("cmd_rck_fail"),
                thread_id: tid("thr_rck"),
                turn_id: turn_id("trn_rck_1"),
                error_code: RpcErrorCode::InternalError,
                message: "index.lock held".to_owned(),
                failed_at_ms: 1_230,
            },
            b"rck-fail",
            1_230,
        );

        // RetryCheckpoint atomically clears checkpoint_error, resets turn to AwaitingCheckpoint,
        // updates thread to Waiting, and enqueues a fresh Checkpoint outbox effect.
        let out = execute_cmd(
            &mut store,
            DomainCommand::RetryCheckpoint {
                command_id: cid("cmd_rck_retry"),
                thread_id: tid("thr_rck"),
                turn_id: turn_id("trn_rck_1"),
                requested_at_ms: 1_300,
            },
            b"rck-retry",
            1_300,
        );
        assert_eq!(out.enqueued_outbox_ids.len(), 1);
    }

    // Reopen from disk and confirm state + fresh claimable Checkpoint outbox row.
    let mut reopened = SqliteEventStore::open(&db_path).unwrap();
    let turn = reopened
        .get_turn_for_thread(&tid("thr_rck"), &turn_id("trn_rck_1"))
        .unwrap()
        .unwrap();
    assert_eq!(turn.status, TurnLifecycleStatus::AwaitingCheckpoint);
    assert_eq!(turn.checkpoint_error, None);
    let snap = reopened.load_domain_snapshot().unwrap();
    assert_eq!(
        snap.threads.get(&tid("thr_rck")).unwrap().status,
        ThreadStatus::Waiting
    );
    assert!(snap.pending_checkpoints.contains(&tid("thr_rck")));

    let retried_outbox = reopened
        .claim_next_outbox(OutboxLane::Checkpoint, 1_350)
        .unwrap()
        .unwrap();
    assert!(matches!(
        retried_outbox.payload,
        OutboxEffectPayload::CaptureCheckpoint { ref turn_id, .. }
            if *turn_id == TurnId::new("trn_rck_1").unwrap()
    ));
}

#[test]
fn reconcile_startup_fails_abandoned_in_flight_without_intermediate_and_keeps_recoverable() {
    let tmp = TempDir::new().unwrap();
    let mut store = SqliteEventStore::open(tmp.path().join("reconcile_cmds.db")).unwrap();

    // 1. Abandoned in_flight with NULL intermediate_json -> auto-failed on startup.
    let cmd_null = cid("cmd_null_inter");
    store
        .reserve_command(&cmd_null, "workspace.create", "h_null", 1_000)
        .unwrap();

    // 2. Abandoned in_flight with empty-string intermediate_json -> auto-failed on startup.
    let cmd_empty = cid("cmd_empty_inter");
    store
        .reserve_command(&cmd_empty, "git.commit", "h_empty", 1_010)
        .unwrap();
    store
        .update_reservation_intermediate(&cmd_empty, "", 1_015)
        .unwrap();

    // 3. Abandoned in_flight with populated intermediate_json (local commit succeeded, push pending)
    //    -> preserved as in_flight for explicit retry!
    let cmd_recov = cid("cmd_recov_inter");
    store
        .reserve_command(&cmd_recov, "git.commit", "h_recov", 1_020)
        .unwrap();
    store
        .update_reservation_intermediate(&cmd_recov, r#"{"commit_sha":"deadbeef"}"#, 1_025)
        .unwrap();

    let report = store.reconcile_startup(2_000).unwrap();
    let failed_ids: Vec<CommandId> = report
        .failed_abandoned_commands
        .iter()
        .map(|r| r.command_id.clone())
        .collect();
    assert_eq!(failed_ids, vec![cmd_null.clone(), cmd_empty.clone()]);
    for rec in &report.failed_abandoned_commands {
        assert_eq!(rec.status, CommandReceiptStatus::Failed);
        assert_eq!(
            rec.error_json.as_deref(),
            Some(ABANDONED_IN_FLIGHT_ERROR_JSON)
        );
        assert!(
            rec.error_json
                .as_deref()
                .unwrap()
                .contains("abandoned_before_external_commit")
        );
    }

    assert_eq!(report.recoverable_in_flight_commands.len(), 1);
    assert_eq!(
        report.recoverable_in_flight_commands[0].command_id,
        cmd_recov
    );
    assert_eq!(
        report.recoverable_in_flight_commands[0].status,
        CommandReceiptStatus::InFlight
    );

    // Persisted lookup + reserve_command reflect exact outcomes.
    assert_eq!(
        store
            .reserve_command(&cmd_null, "workspace.create", "h_null", 2_010)
            .unwrap(),
        CommandReservationOutcome::AlreadyFailed {
            error_json: Some(ABANDONED_IN_FLIGHT_ERROR_JSON.to_owned()),
        }
    );
    assert_eq!(
        store
            .reserve_command(&cmd_empty, "git.commit", "h_empty", 2_011)
            .unwrap(),
        CommandReservationOutcome::AlreadyFailed {
            error_json: Some(ABANDONED_IN_FLIGHT_ERROR_JSON.to_owned()),
        }
    );
    assert_eq!(
        store
            .reserve_command(&cmd_recov, "git.commit", "h_recov", 2_012)
            .unwrap(),
        CommandReservationOutcome::AlreadyInFlight {
            intermediate_json: Some(r#"{"commit_sha":"deadbeef"}"#.to_owned()),
        }
    );
}

#[test]
fn thread_event_pagination_supports_tail_before_seq_and_after_seq_over_250_events() {
    assert_eq!(
        ThreadEventCursor::from_params(None, None, None),
        Ok(ThreadEventCursor::Tail)
    );
    assert_eq!(
        ThreadEventCursor::from_params(None, None, Some(true)),
        Ok(ThreadEventCursor::Tail)
    );
    assert_eq!(
        ThreadEventCursor::from_params(None, None, Some(false)),
        Ok(ThreadEventCursor::After(0))
    );
    assert_eq!(
        ThreadEventCursor::from_params(None, Some(100), None),
        Ok(ThreadEventCursor::Before(100))
    );
    assert_eq!(
        ThreadEventCursor::from_params(Some(50), None, None),
        Ok(ThreadEventCursor::After(50))
    );
    assert!(ThreadEventCursor::from_params(Some(50), Some(100), None).is_err());
    assert!(ThreadEventCursor::from_params(Some(50), None, Some(true)).is_err());

    let tmp = TempDir::new().unwrap();
    let mut store = SqliteEventStore::open(tmp.path().join("paging.db")).unwrap();

    execute_cmd(
        &mut store,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_pg_reg"),
            project_id: pid("proj_pg"),
            default_workspace_id: wid("ws_pg"),
            root_path: "/repos/pg".to_owned(),
            name: None,
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        b"pg-reg",
        1_000,
    );
    execute_cmd(
        &mut store,
        DomainCommand::CreateThread {
            command_id: cid("cmd_pg_thr"),
            thread_id: tid("thr_pg"),
            initial_turn_id: None,
            workspace_id: wid("ws_pg"),
            title: Some("Long thread".to_owned()),
            harness: None,
            model: None,
            interaction_mode: None,
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: None,
            priority_class: PriorityClass::Craft,
            harness_id: None,
        },
        b"pg-thr",
        1_100,
    );

    // Append 260 additional durable events on thr_pg (261 total including thread.created).
    for i in 0..260u64 {
        let cmd_id = cid(&format!("cmd_pg_ev_{i}"));
        let decision = Decision {
            command_id: cmd_id,
            method: "internal.event",
            events: vec![DomainEvent::TurnMessage {
                thread_id: tid("thr_pg"),
                turn_id: turn_id("trn_pg_1"),
                item_id: format!("msg_{i}"),
                role: oap_domain::MessageRole::Assistant,
                content: format!("message {i}"),
                created_at_ms: 2_000 + i,
            }],
            effects: Vec::new(),
            receipt: DecisionReceipt::TurnCompleted {
                thread_id: tid("thr_pg"),
                turn_id: turn_id("trn_pg_1"),
            },
            replayed: false,
        };
        let req =
            CommitRequest::from_decision(decision, format!("pg-ev-{i}").as_bytes(), 2_000 + i)
                .unwrap();
        store.commit_decision(req).unwrap();
    }

    // 1. Tail page returns newest 60 events in ascending seq order with has_more == true.
    let tail_page = store
        .list_thread_events_page(&tid("thr_pg"), ThreadEventCursor::Tail, 60)
        .unwrap();
    assert_eq!(tail_page.events.len(), 60);
    assert!(tail_page.has_more);
    assert_eq!(tail_page.newest_seq, Some(store.latest_seq().unwrap()));
    assert_eq!(tail_page.oldest_seq, Some(tail_page.events[0].seq));
    assert!(tail_page.events.windows(2).all(|w| w[0].seq < w[1].seq));

    // 2. Walk backward using before_seq until has_more == false; verify contiguous ascending full history.
    let mut pages = vec![tail_page];
    while pages.last().unwrap().has_more {
        let cursor_seq = pages.last().unwrap().oldest_seq.unwrap();
        let older = store
            .list_thread_events_page(&tid("thr_pg"), ThreadEventCursor::Before(cursor_seq), 60)
            .unwrap();
        assert_ne!(older.events.len(), 0);
        assert!(older.events.windows(2).all(|w| w[0].seq < w[1].seq));
        assert!(older.newest_seq.unwrap() < cursor_seq);
        pages.push(older);
    }

    let mut reconstructed_seqs: Vec<u64> = Vec::new();
    for page in pages.into_iter().rev() {
        reconstructed_seqs.extend(page.events.iter().map(|e| e.seq));
    }
    assert_eq!(reconstructed_seqs.len(), 261);
    assert!(reconstructed_seqs.windows(2).all(|w| w[0] < w[1]));

    // 3. Forward pagination via After(0) reproduces the exact same 261 sequence numbers.
    let mut forward_seqs = Vec::new();
    let mut after = 0u64;
    loop {
        let page = store
            .list_thread_events_page(&tid("thr_pg"), ThreadEventCursor::After(after), 100)
            .unwrap();
        assert!(page.events.windows(2).all(|w| w[0].seq < w[1].seq));
        forward_seqs.extend(page.events.iter().map(|e| e.seq));
        if !page.has_more {
            break;
        }
        after = page.newest_seq.unwrap();
    }
    assert_eq!(forward_seqs, reconstructed_seqs);
}

#[test]
fn reconcile_startup_recovers_failed_and_missing_checkpoint_outbox_for_awaiting_turns() {
    let tmp = TempDir::new().unwrap();
    let mut store = SqliteEventStore::open(tmp.path().join("awaiting_ckpt.db")).unwrap();

    execute_cmd(
        &mut store,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_ac_reg"),
            project_id: pid("proj_ac"),
            default_workspace_id: wid("ws_ac"),
            root_path: "/repos/ac".to_owned(),
            name: None,
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        b"ac-reg",
        1_000,
    );

    // Create 3 threads that all reach AwaitingCheckpoint + 1 thread that reaches CheckpointFailed.
    for (suffix, ts) in [
        ("failed_ob", 1_100u64),
        ("missing_ob", 1_200),
        ("ckpt_failed", 1_300),
    ] {
        execute_cmd(
            &mut store,
            DomainCommand::CreateThread {
                command_id: cid(&format!("cmd_ac_thr_{suffix}")),
                thread_id: tid(&format!("thr_ac_{suffix}")),
                initial_turn_id: Some(turn_id(&format!("trn_ac_{suffix}"))),
                workspace_id: wid("ws_ac"),
                title: Some(format!("Thread {suffix}")),
                harness: None,
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some("Work".to_owned()),
                priority_class: PriorityClass::Craft,
                harness_id: None,
            },
            format!("ac-thr-{suffix}").as_bytes(),
            ts,
        );
        let pt = store
            .claim_next_outbox(OutboxLane::ProviderTurn, ts + 10)
            .unwrap()
            .unwrap();
        store.complete_outbox(pt.id, ts + 20).unwrap();
        execute_cmd(
            &mut store,
            DomainCommand::RecordTurnCompleted {
                command_id: cid(&format!("cmd_ac_done_{suffix}")),
                thread_id: tid(&format!("thr_ac_{suffix}")),
                turn_id: turn_id(&format!("trn_ac_{suffix}")),
                status: TurnCompletionStatus::Succeeded,
                summary: Some("ok".to_owned()),
                error_code: None,
                quiet: false,
                duration_ms: 30,
            },
            format!("ac-done-{suffix}").as_bytes(),
            ts + 30,
        );
    }

    // 1. Thread `failed_ob`: turn stays AwaitingCheckpoint, but its checkpoint outbox was marked failed.
    let ob_failed = store
        .claim_next_outbox(OutboxLane::Checkpoint, 1_400)
        .unwrap()
        .unwrap();
    store.fail_outbox(ob_failed.id, 1_410).unwrap();

    // 2. Thread `missing_ob`: turn stays AwaitingCheckpoint, but its checkpoint outbox was completed
    //    without committing CheckpointCaptured (zero pending/claimed/failed checkpoint outbox rows!).
    let ob_missing = store
        .claim_next_outbox(OutboxLane::Checkpoint, 1_420)
        .unwrap()
        .unwrap();
    store.complete_outbox(ob_missing.id, 1_430).unwrap();

    // 3. Thread `ckpt_failed`: checkpoint outbox failed AND turn explicitly transitioned to CheckpointFailed.
    let ob_explicit_fail = store
        .claim_next_outbox(OutboxLane::Checkpoint, 1_440)
        .unwrap()
        .unwrap();
    store.fail_outbox(ob_explicit_fail.id, 1_450).unwrap();
    execute_cmd(
        &mut store,
        DomainCommand::RecordCheckpointFailed {
            command_id: cid("cmd_ac_cf"),
            thread_id: tid("thr_ac_ckpt_failed"),
            turn_id: turn_id("trn_ac_ckpt_failed"),
            error_code: RpcErrorCode::InternalError,
            message: "disk full".to_owned(),
            failed_at_ms: 1_460,
        },
        b"ac-cf",
        1_460,
    );

    // Zero checkpoint outbox rows are currently claimable before restart reconciliation.
    assert!(
        store
            .claim_next_outbox(OutboxLane::Checkpoint, 1_470)
            .unwrap()
            .is_none()
    );

    // Restart reconciliation recovers BOTH AwaitingCheckpoint turns (resetting failed_ob and
    // re-enqueuing missing_ob), while NOT auto-retrying the explicit CheckpointFailed turn.
    let report = store.reconcile_startup(2_000).unwrap();
    assert_eq!(report.reset_checkpoint_outbox_ids.len(), 2);
    assert!(report.reset_checkpoint_outbox_ids.contains(&ob_failed.id));

    let mut recovered_turns = Vec::new();
    while let Some(rec) = store
        .claim_next_outbox(OutboxLane::Checkpoint, 2_010)
        .unwrap()
    {
        if let OutboxEffectPayload::CaptureCheckpoint { turn_id, .. } = rec.payload {
            recovered_turns.push(turn_id);
        }
        store.complete_outbox(rec.id, 2_020).unwrap();
    }
    assert_eq!(
        recovered_turns,
        vec![turn_id("trn_ac_failed_ob"), turn_id("trn_ac_missing_ob")]
    );

    // Explicit RetryCheckpoint also works for an AwaitingCheckpoint turn at the store layer.
    let retry_awaiting = execute_cmd(
        &mut store,
        DomainCommand::RetryCheckpoint {
            command_id: cid("cmd_ac_retry_awaiting"),
            thread_id: tid("thr_ac_missing_ob"),
            turn_id: turn_id("trn_ac_missing_ob"),
            requested_at_ms: 2_100,
        },
        b"ac-retry-awaiting",
        2_100,
    );
    assert_eq!(retry_awaiting.enqueued_outbox_ids.len(), 1);
    let claimed_retry = store
        .claim_next_outbox(OutboxLane::Checkpoint, 2_110)
        .unwrap()
        .unwrap();
    assert!(matches!(
        claimed_retry.payload,
        OutboxEffectPayload::CaptureCheckpoint { ref turn_id, .. }
            if *turn_id == TurnId::new("trn_ac_missing_ob").unwrap()
    ));
}

#[cfg(unix)]
#[test]
fn symlink_alias_shares_exclusive_lock_and_tightens_canonical_permissions() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new().unwrap();
    let real_dir = tmp.path().join("real_state");
    let real_db = real_dir.join("real.db");
    let alias_db = tmp.path().join("alias.db");
    let dir_link = tmp.path().join("dir_link");

    // 1. Existing file symlink (`alias.db -> real_state/real.db`) and symlinked parent dir
    //    (`dir_link -> real_state`) MUST share the exact same canonical advisory lock.
    {
        let primary = SqliteEventStore::open_exclusive(&real_db).unwrap();
        symlink(&real_db, &alias_db).unwrap();
        symlink(&real_dir, &dir_link).unwrap();

        let alias_err = SqliteEventStore::open_exclusive(&alias_db).unwrap_err();
        assert!(
            matches!(alias_err, StoreError::DatabaseLocked),
            "expected DatabaseLocked via file symlink, got {alias_err:?}"
        );

        let dir_link_err = SqliteEventStore::open_exclusive(dir_link.join("real.db")).unwrap_err();
        assert!(
            matches!(dir_link_err, StoreError::DatabaseLocked),
            "expected DatabaseLocked via parent dir symlink, got {dir_link_err:?}"
        );

        drop(primary);
    }

    // After dropping primary, opening through `alias.db` succeeds and locks `real.db` too!
    {
        let via_alias = SqliteEventStore::open_exclusive(&alias_db).unwrap();
        let real_err = SqliteEventStore::open_exclusive(&real_db).unwrap_err();
        assert!(matches!(real_err, StoreError::DatabaseLocked));
        drop(via_alias);
    }

    // 2. Dangling symlink (`dangling.db -> fresh_dir/fresh.db`) resolves target, creates dir 0700,
    //    locks canonical `fresh.db.lock`, and tightens canonical DB sidecars to 0600.
    let fresh_dir = tmp.path().join("fresh_dir");
    let fresh_db = fresh_dir.join("fresh.db");
    let dangling_alias = tmp.path().join("dangling.db");
    symlink(&fresh_db, &dangling_alias).unwrap();

    let mut via_dangling = SqliteEventStore::open_exclusive(&dangling_alias).unwrap();
    execute_cmd(
        &mut via_dangling,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_sym_1"),
            project_id: pid("proj_sym"),
            default_workspace_id: wid("ws_sym"),
            root_path: "/repos/sym".to_owned(),
            name: None,
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        b"sym-1",
        1_000,
    );

    assert!(matches!(
        SqliteEventStore::open_exclusive(&fresh_db).unwrap_err(),
        StoreError::DatabaseLocked
    ));

    let dir_mode = std::fs::metadata(&fresh_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let db_mode = std::fs::metadata(&fresh_db).unwrap().permissions().mode() & 0o777;
    assert_eq!(db_mode, 0o600);

    for suffix in [".lock", "-wal", "-shm"] {
        let mut p = fresh_db.as_os_str().to_os_string();
        p.push(suffix);
        if let Ok(meta) = std::fs::metadata(&p) {
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
    }
}

#[test]
fn search_threads_sanitizes_fts5_syntax_tokens_and_punctuation_without_errors() {
    assert_eq!(sanitize_fts5_query(""), None);
    assert_eq!(sanitize_fts5_query("   \t\n  "), None);
    assert_eq!(sanitize_fts5_query("\"\""), None);
    assert_eq!(sanitize_fts5_query("--- +++ () :"), None);
    assert_eq!(
        sanitize_fts5_query("foo-bar").as_deref(),
        Some("\"foo-bar\"")
    );
    assert_eq!(
        sanitize_fts5_query("NOT (a:b)").as_deref(),
        Some("\"NOT\" \"(a:b)\"")
    );
    assert_eq!(
        sanitize_fts5_query("error: \"unclosed").as_deref(),
        Some("\"error:\" \"\"\"unclosed\"")
    );
    assert_eq!(sanitize_fts5_query("C++").as_deref(), Some("\"C++\""));

    let mut store = SqliteEventStore::open_in_memory().unwrap();
    execute_cmd(
        &mut store,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_fts_reg"),
            project_id: pid("proj_fts"),
            default_workspace_id: wid("ws_fts"),
            root_path: "/repos/fts".to_owned(),
            name: Some("FtsRepo".to_owned()),
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        b"fts-reg",
        1_000,
    );
    execute_cmd(
        &mut store,
        DomainCommand::CreateThread {
            command_id: cid("cmd_fts_thr"),
            thread_id: tid("thr_fts"),
            initial_turn_id: Some(turn_id("trn_fts_1")),
            workspace_id: wid("ws_fts"),
            title: Some("Debug foo-bar and C++ parser".to_owned()),
            harness: None,
            model: None,
            interaction_mode: None,
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: Some("Saw error: \"unclosed near NOT (a:b) in C++ build".to_owned()),
            priority_class: PriorityClass::Craft,
            harness_id: None,
        },
        b"fts-thr",
        1_100,
    );

    // Every hazardous user paste query must succeed cleanly (zero fts5: syntax error).
    for matching_query in ["foo-bar", "NOT (a:b)", "error: \"unclosed", "C++"] {
        let hits = store.search_threads(matching_query, 10).unwrap();
        assert_eq!(
            hits.len(),
            1,
            "expected match for sanitized FTS5 query {matching_query:?}"
        );
        assert_eq!(hits[0].thread_id, tid("thr_fts"));
    }

    // Empty, whitespace-only, quote-only, and pure-operator queries never error.
    for empty_or_operator in [
        "",
        "   \t\n ",
        "\"\"",
        "\"",
        "AND OR NOT NEAR NEAR/3 ^foo *bar {title}:baz -neg +pos",
        "a\0b",
    ] {
        let res = store.search_threads(empty_or_operator, 10);
        assert!(
            res.is_ok(),
            "FTS5 query {empty_or_operator:?} must not return syntax error: {res:?}"
        );
    }
}

#[test]
fn fork_and_revert_thread_commit_atomically_and_replay_idempotently_in_sqlite() {
    let mut store = SqliteEventStore::open_in_memory().unwrap();
    execute_cmd(
        &mut store,
        DomainCommand::RegisterProject {
            command_id: cid("cmd_sf_reg"),
            project_id: pid("proj_sf"),
            default_workspace_id: wid("ws_sf"),
            root_path: "/repos/sf".to_owned(),
            name: Some("SfRepo".to_owned()),
            default_trust_mode: Some(TrustMode::NativeLocal),
            default_harness: Some(HarnessKind::Mock),
            harness_id: None,
        },
        b"sf-reg",
        1_000,
    );
    execute_cmd(
        &mut store,
        DomainCommand::CreateThread {
            command_id: cid("cmd_sf_t1"),
            thread_id: tid("thr_sf_src"),
            initial_turn_id: Some(turn_id("trn_sf_1")),
            workspace_id: wid("ws_sf"),
            title: Some("Original thread".to_owned()),
            harness: Some(HarnessKind::Mock),
            model: Some("mock-1".to_owned()),
            interaction_mode: Some(InteractionMode::Build),
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: Some("First step".to_owned()),
            priority_class: PriorityClass::Craft,
            harness_id: None,
        },
        b"sf-t1",
        1_100,
    );
    execute_cmd(
        &mut store,
        DomainCommand::RecordTurnCompleted {
            command_id: cid("cmd_sf_d1"),
            thread_id: tid("thr_sf_src"),
            turn_id: turn_id("trn_sf_1"),
            status: TurnCompletionStatus::Succeeded,
            summary: Some("step 1 ok".to_owned()),
            error_code: None,
            quiet: false,
            duration_ms: 10,
        },
        b"sf-d1",
        1_110,
    );
    execute_cmd(
        &mut store,
        DomainCommand::RecordCheckpointCaptured {
            command_id: cid("cmd_sf_c1"),
            thread_id: tid("thr_sf_src"),
            turn_id: turn_id("trn_sf_1"),
            git_ref: "refs/oap/checkpoints/thr_sf_src/trn_sf_1".to_owned(),
            diff_sha256: "deadbeef".to_owned(),
            files_changed: 1,
            insertions: 1,
            deletions: 0,
            excluded_base_drift_files: vec![],
            skipped_non_git: false,
            next_turn_id: None,
        },
        b"sf-c1",
        1_120,
    );

    // Fork atomically and replay idempotently.
    let fork_cmd = DomainCommand::ForkThread {
        command_id: cid("cmd_sf_fork"),
        source_thread_id: tid("thr_sf_src"),
        new_thread_id: tid("thr_sf_child"),
        at_turn_id: Some(turn_id("trn_sf_1")),
        title: Some("Forked branch".to_owned()),
    };
    let snap = store
        .load_domain_snapshot_with_thread_turns(&tid("thr_sf_src"))
        .unwrap();
    let fork_dec = Orchestrator::decide(&snap, fork_cmd, 1_200).unwrap();
    let first = store
        .commit_decision(
            CommitRequest::from_decision(fork_dec.clone(), b"fork-payload", 1_200).unwrap(),
        )
        .unwrap();
    assert!(!first.replayed);
    assert_eq!(first.committed_events.len(), 2);
    assert_eq!(first.committed_events[0].event.kind(), "thread.created");
    let history = store
        .list_thread_events(&tid("thr_sf_child"), 0, 10)
        .unwrap();
    assert!(matches!(
        &history[1].event,
        DomainEvent::TurnMessage { turn_id: point, content, .. }
            if point == &turn_id("trn_sf_1") && content.contains("thr_sf_src")
    ));

    let second = store
        .commit_decision(CommitRequest::from_decision(fork_dec, b"fork-payload", 1_250).unwrap())
        .unwrap();
    assert!(second.replayed);
    assert_eq!(
        second.committed_events,
        Vec::<oap_domain::EventEnvelope>::new()
    );

    let loaded = store.load_snapshot().unwrap();
    let child = loaded
        .threads
        .iter()
        .find(|t| t.id == tid("thr_sf_child"))
        .unwrap();
    assert_eq!(child.parent_thread_id, Some(tid("thr_sf_src")));
    assert_eq!(child.project_id, pid("proj_sf"));
    assert_eq!(child.workspace_id, wid("ws_sf"));
    assert_eq!(child.harness, HarnessKind::Mock);
    assert_eq!(child.trust_mode, TrustMode::NativeLocal);
}

#[test]
fn search_budgets_reject_oversized_queries_without_fts_errors() -> Result<(), StoreError> {
    let store = SqliteEventStore::open_in_memory()?;
    for boundary in [
        "a ".repeat(32),
        "é".repeat(64),
        format!("{}a", " ".repeat(1023)),
    ] {
        assert!(sanitize_fts5_query(&boundary).is_some());
    }
    for oversized in [
        "a ".repeat(33),
        format!("{}a", "é".repeat(64)),
        format!("{}a", " ".repeat(1024)),
    ] {
        assert_eq!(sanitize_fts5_query(&oversized), None);
        assert_eq!(store.search_threads(&oversized, 10)?, Vec::new());
    }
    Ok(())
}

#[test]
fn clear_native_session_id_and_atomic_trust_grant_rollback() -> Result<(), StoreError> {
    let mut store = SqliteEventStore::open_in_memory()?;
    let project_id = pid("proj_r1");
    let workspace_id = wid("ws_r1");
    let thread_id = tid("thr_r1");
    let cmd_register = cid("cmd_r1_reg");
    let cmd_thread = cid("cmd_r1_thr");

    let snap = store.load_domain_snapshot()?;
    let reg_dec = oap_domain::Orchestrator::decide(
        &snap,
        oap_domain::DomainCommand::RegisterProject {
            command_id: cmd_register,
            project_id,
            default_workspace_id: workspace_id.clone(),
            root_path: "/tmp/r1".to_owned(),
            name: Some("r1".to_owned()),
            default_trust_mode: None,
            default_harness: Some(HarnessKind::Claude),
            harness_id: Some("claude".to_owned()),
        },
        10,
    )
    .unwrap();
    store.commit_decision(oap_store::CommitRequest {
        decision: reg_dec,
        payload_sha256: "h1".to_owned(),
        response_json: "{}".to_owned(),
        now_ms: 10,
    })?;

    let snap2 = store.load_domain_snapshot()?;
    let thr_dec = oap_domain::Orchestrator::decide(
        &snap2,
        oap_domain::DomainCommand::CreateThread {
            command_id: cmd_thread,
            thread_id: thread_id.clone(),
            workspace_id: workspace_id.clone(),
            parent_thread_id: None,
            group_id: None,
            title: Some("t".to_owned()),
            harness: Some(HarnessKind::Claude),
            harness_id: Some("claude".to_owned()),
            model: None,
            interaction_mode: None,
            activity_verbosity: None,
            priority_class: oap_domain::PriorityClass::Craft,
            initial_prompt: None,
            initial_turn_id: None,
        },
        20,
    )
    .unwrap();
    store.commit_decision(oap_store::CommitRequest {
        decision: thr_dec,
        payload_sha256: "h2".to_owned(),
        response_json: "{}".to_owned(),
        now_ms: 20,
    })?;

    store.set_thread_native_session_id(&thread_id, "claude_sess_9")?;
    assert_eq!(
        store.load_domain_snapshot()?.threads[&thread_id]
            .native_session_id
            .as_deref(),
        Some("claude_sess_9")
    );
    store.clear_thread_native_session_id(&thread_id)?;
    assert_eq!(
        store.load_domain_snapshot()?.threads[&thread_id].native_session_id,
        None
    );

    // Atomic trust grant rolls back when the command reservation does not exist.
    let missing_cmd = cid("cmd_r1_missing");
    let err = store
        .complete_workspace_trust_grant(&missing_cmd, &workspace_id, "deadbeef", "{}", 30)
        .unwrap_err();
    assert!(matches!(err, StoreError::ReservationNotFound));
    assert_eq!(store.get_workspace_trust_grant(&workspace_id)?, None);

    // With a valid `in_flight` reservation, both trust grant and receipt commit atomically.
    let grant_cmd = cid("cmd_r1_grant");
    store.reserve_command(&grant_cmd, "workspace.grant_trust", "h3", 40)?;
    store.complete_workspace_trust_grant(
        &grant_cmd,
        &workspace_id,
        "cafebabe",
        r#"{"trusted":true}"#,
        41,
    )?;
    assert_eq!(
        store.get_workspace_trust_grant(&workspace_id)?,
        Some(("cafebabe".to_owned(), 41))
    );
    Ok(())
}

#[test]
fn clean_close_checkpoints_wal_to_main_db_and_handles_active_read_only_snapshot() {
    let mem = SqliteEventStore::open_in_memory().unwrap();
    let mem_pragmas = mem.pragmas().unwrap();
    assert_eq!(mem_pragmas.synchronous, "full");
    assert_eq!(mem_pragmas.fullfsync, cfg!(target_os = "macos"));

    // 1. Uncontested clean close flushes WAL into the main DB file and truncates `-wal` to 0 bytes
    //    even while a second idle connection stays open (which prevents SQLite's last-connection
    //    auto-checkpoint, proving `Drop`'s explicit `wal_checkpoint(TRUNCATE)` actually ran).
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("durable.db");
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = std::path::PathBuf::from(wal_os);

    let idle_conn = {
        let mut store = SqliteEventStore::open_exclusive(&db_path).unwrap();
        let pragmas = store.pragmas().unwrap();
        assert_eq!(pragmas.journal_mode, "wal");
        assert!(pragmas.foreign_keys);
        assert_eq!(pragmas.synchronous, "full");
        assert_eq!(pragmas.fullfsync, cfg!(target_os = "macos"));

        // Keep an initialized idle reader attached across writer drop without holding an active
        // read transaction mark.
        let idle_conn = rusqlite::Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        let initial_projects: i64 = idle_conn
            .query_row("SELECT COUNT(*) FROM projects", [], |row| row.get(0))
            .unwrap();
        assert_eq!(initial_projects, 0);

        execute_cmd(
            &mut store,
            DomainCommand::RegisterProject {
                command_id: cid("cmd_wal_flush_1"),
                project_id: pid("proj_wal"),
                default_workspace_id: wid("ws_wal"),
                root_path: "/repos/wal-flush".to_owned(),
                name: Some("WalFlush".to_owned()),
                default_trust_mode: None,
                default_harness: None,
                harness_id: None,
            },
            b"wal-flush-1",
            1_000,
        );
        let wal_len_while_open = std::fs::metadata(&wal_path).map_or(0, |m| m.len());
        assert!(
            wal_len_while_open > 0,
            "expected non-empty WAL before clean close"
        );
        idle_conn
    };

    let wal_len_after_close = std::fs::metadata(&wal_path).map_or(0, |m| m.len());
    assert_eq!(
        wal_len_after_close, 0,
        "explicit Drop wal_checkpoint(TRUNCATE) must truncate the WAL even while an idle reader stays open"
    );

    // Copying ONLY the main `.db` file (without `-wal` or `-shm`) while `idle_conn` is still open
    // preserves every committed row.
    let isolated_dir = TempDir::new().unwrap();
    let isolated_db = isolated_dir.path().join("isolated.db");
    std::fs::copy(&db_path, &isolated_db).unwrap();
    let isolated_ro = SqliteEventStore::open_read_only(&isolated_db).unwrap();
    assert_eq!(isolated_ro.latest_seq().unwrap(), 2);
    assert_eq!(isolated_ro.load_snapshot().unwrap().projects.len(), 1);
    drop(isolated_ro);
    drop(idle_conn);

    // 2. Clean close while a read-only connection holds an active snapshot succeeds without waiting
    //    on the 5s `busy_timeout`, preserving consistency for both the active reader and subsequent
    //    opens.
    let db_path2 = tmp.path().join("contested_close.db");
    let (reader, drop_elapsed) = {
        let mut store = SqliteEventStore::open_exclusive(&db_path2).unwrap();
        execute_cmd(
            &mut store,
            DomainCommand::RegisterProject {
                command_id: cid("cmd_wal_contested_1"),
                project_id: pid("proj_contested"),
                default_workspace_id: wid("ws_contested"),
                root_path: "/repos/wal-contested".to_owned(),
                name: Some("Contested".to_owned()),
                default_trust_mode: None,
                default_harness: None,
                harness_id: None,
            },
            b"wal-contested-1",
            2_000,
        );

        let reader = rusqlite::Connection::open_with_flags(
            &db_path2,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        reader.execute_batch("BEGIN;").unwrap();
        let count_before_drop: i64 = reader
            .query_row("SELECT COUNT(*) FROM projects", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count_before_drop, 1);

        let drop_start = std::time::Instant::now();
        drop(store);
        (reader, drop_start.elapsed())
    };

    assert!(
        drop_elapsed < std::time::Duration::from_secs(2),
        "contested Drop must not wait on the 5000ms busy_timeout (elapsed: {drop_elapsed:?})"
    );
    let count_after_drop: i64 = reader
        .query_row("SELECT COUNT(*) FROM projects", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count_after_drop, 1);
    reader.execute_batch("COMMIT;").unwrap();
    drop(reader);

    let reopened = SqliteEventStore::open_exclusive(&db_path2).unwrap();
    assert_eq!(reopened.pragmas().unwrap().synchronous, "full");
    assert_eq!(reopened.load_snapshot().unwrap().projects.len(), 1);
}

#[test]
fn pty_sessions_atomic_receipt_crdt_close_resize_reconcile_and_bounded_list() {
    use oap_domain::{PtyId, PtyPurpose};
    use oap_store::{CommandReservationOutcome, PersistedPtySession};

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("pty_durable.db");
    let ws1 = wid("ws_pty_store_1");
    let ws2 = wid("ws_pty_store_2");

    {
        let mut store = SqliteEventStore::open_exclusive(&db_path).unwrap();
        for (idx, (pid_s, wid_v, root)) in [
            ("proj_pty_1", &ws1, "/repos/pty-1"),
            ("proj_pty_2", &ws2, "/repos/pty-2"),
        ]
        .into_iter()
        .enumerate()
        {
            execute_cmd(
                &mut store,
                DomainCommand::RegisterProject {
                    command_id: cid(&format!("cmd_reg_pty_{idx}")),
                    project_id: pid(pid_s),
                    default_workspace_id: wid_v.clone(),
                    root_path: root.to_owned(),
                    name: Some(format!("P{idx}")),
                    default_trust_mode: None,
                    default_harness: None,
                    harness_id: None,
                },
                format!("reg-pty-{idx}").as_bytes(),
                1_000 + idx as u64,
            );
        }

        // 1. Atomic rollback: completing without an in_flight reservation must roll back `pty_sessions`.
        let orphan_pty = PtyId::new("pty_no_res").unwrap();
        let err = store
            .complete_pty_open_reservation(
                &cid("cmd_missing_res"),
                r#"{"pty_id":"pty_no_res"}"#,
                &PersistedPtySession {
                    pty_id: orphan_pty.clone(),
                    workspace_id: ws1.clone(),
                    thread_id: None,
                    purpose: PtyPurpose::Shell,
                    cols: 80,
                    rows: 24,
                    closed: false,
                    exit_code: None,
                    created_at_ms: 2_000,
                    updated_at_ms: 2_000,
                    closed_at_ms: None,
                },
                2_000,
            )
            .unwrap_err();
        assert!(matches!(err, StoreError::ReservationNotFound));
        assert!(store.get_pty_session(&orphan_pty).unwrap().is_none());

        // 2. `mark_pty_session_closed` is strictly UPDATE-only: a close callback firing before
        //    `complete_pty_open_reservation` commits must NEVER insert an orphan row.
        let uncommitted_pty = PtyId::new("pty_uncommitted_close").unwrap();
        assert!(
            !store
                .mark_pty_session_closed(&uncommitted_pty, Some((80, 24, 0)), Some(7), 3_000)
                .unwrap()
        );
        assert!(store.get_pty_session(&uncommitted_pty).unwrap().is_none());

        // 3. Atomic `complete_pty_close_reservation` commits closed+exit_code alongside the
        //    receipt, and rolls back BOTH if the `in_flight` reservation is missing.
        let explicit_pty = PtyId::new("pty_explicit_close").unwrap();
        let explicit_open_cmd = cid("cmd_pty_explicit_open");
        assert_eq!(
            store
                .reserve_command(&explicit_open_cmd, "pty.open", "hash_exp_open", 3_100)
                .unwrap(),
            CommandReservationOutcome::Reserved
        );
        store
            .complete_pty_open_reservation(
                &explicit_open_cmd,
                r#"{"pty_id":"pty_explicit_close"}"#,
                &PersistedPtySession {
                    pty_id: explicit_pty.clone(),
                    workspace_id: ws1.clone(),
                    thread_id: None,
                    purpose: PtyPurpose::Shell,
                    cols: 80,
                    rows: 24,
                    closed: false,
                    exit_code: None,
                    created_at_ms: 3_100,
                    updated_at_ms: 3_100,
                    closed_at_ms: None,
                },
                3_100,
            )
            .unwrap();
        let missing_close_err = store
            .complete_pty_close_reservation(
                &cid("cmd_missing_close"),
                &explicit_pty,
                Some((80, 24, 0)),
                Some(9),
                r#"{"pty_id":"pty_explicit_close","closed":true}"#,
                3_200,
            )
            .unwrap_err();
        assert!(matches!(missing_close_err, StoreError::ReservationNotFound));
        assert!(
            !store
                .get_pty_session(&explicit_pty)
                .unwrap()
                .unwrap()
                .closed,
            "failed complete_pty_close_reservation must roll back pty_sessions update"
        );

        let explicit_close_cmd = cid("cmd_pty_explicit_close");
        assert_eq!(
            store
                .reserve_command(&explicit_close_cmd, "pty.close", "hash_exp_close", 3_250)
                .unwrap(),
            CommandReservationOutcome::Reserved
        );
        store
            .complete_pty_close_reservation(
                &explicit_close_cmd,
                &explicit_pty,
                Some((80, 24, 0)),
                Some(9),
                r#"{"pty_id":"pty_explicit_close","closed":true}"#,
                3_260,
            )
            .unwrap();
        let closed_row = store.get_pty_session(&explicit_pty).unwrap().unwrap();
        assert!(closed_row.closed);
        assert_eq!(closed_row.exit_code, Some(9));
        assert_eq!(closed_row.closed_at_ms, Some(3_260));

        // Resizing an already-closed PTY must be ignored.
        store
            .update_pty_session_dimensions(&explicit_pty, 200, 60, 1, 3_300)
            .unwrap();
        let closed_after_resize = store.get_pty_session(&explicit_pty).unwrap().unwrap();
        assert_eq!(
            (closed_after_resize.cols, closed_after_resize.rows),
            (80, 24)
        );

        // 4. Open PTY resized out of order (`resize_seq = 2` arrives before `resize_seq = 1`):
        //    monotonic `resize_seq` gate must reject the stale resize!
        let open_pty = PtyId::new("pty_still_open").unwrap();
        let open_cmd = cid("cmd_pty_open");
        assert_eq!(
            store
                .reserve_command(&open_cmd, "pty.open", "hash_open", 4_000)
                .unwrap(),
            CommandReservationOutcome::Reserved
        );
        store
            .complete_pty_open_reservation(
                &open_cmd,
                r#"{"pty_id":"pty_still_open"}"#,
                &PersistedPtySession {
                    pty_id: open_pty.clone(),
                    workspace_id: ws1.clone(),
                    thread_id: None,
                    purpose: PtyPurpose::Agent,
                    cols: 80,
                    rows: 24,
                    closed: false,
                    exit_code: None,
                    created_at_ms: 4_000,
                    updated_at_ms: 4_000,
                    closed_at_ms: None,
                },
                4_000,
            )
            .unwrap();
        store
            .update_pty_session_dimensions(&open_pty, 132, 43, 2, 4_100)
            .unwrap();
        store
            .update_pty_session_dimensions(&open_pty, 99, 25, 1, 4_150)
            .unwrap();
        let resized = store.get_pty_session(&open_pty).unwrap().unwrap();
        assert_eq!(
            (resized.cols, resized.rows),
            (132, 43),
            "stale out-of-order resize_seq must not overwrite newer dimensions"
        );

        // Stale close dimensions (resize_seq = 0) must NEVER clobber newer resized dims!
        let stale_close_pty = PtyId::new("pty_stale_close_dims").unwrap();
        let stale_close_open_cmd = cid("cmd_pty_stale_close_open");
        assert_eq!(
            store
                .reserve_command(&stale_close_open_cmd, "pty.open", "hash_stale_c", 4_200)
                .unwrap(),
            CommandReservationOutcome::Reserved
        );
        store
            .complete_pty_open_reservation(
                &stale_close_open_cmd,
                r#"{"pty_id":"pty_stale_close_dims"}"#,
                &PersistedPtySession {
                    pty_id: stale_close_pty.clone(),
                    workspace_id: ws1.clone(),
                    thread_id: None,
                    purpose: PtyPurpose::Shell,
                    cols: 80,
                    rows: 24,
                    closed: false,
                    exit_code: None,
                    created_at_ms: 4_200,
                    updated_at_ms: 4_200,
                    closed_at_ms: None,
                },
                4_200,
            )
            .unwrap();
        store
            .update_pty_session_dimensions(&stale_close_pty, 140, 45, 2, 4_210)
            .unwrap();
        assert!(
            store
                .mark_pty_session_closed(&stale_close_pty, Some((80, 24, 0)), Some(0), 4_220)
                .unwrap()
        );
        let stale_closed = store.get_pty_session(&stale_close_pty).unwrap().unwrap();
        assert!(stale_closed.closed);
        assert_eq!(
            (stale_closed.cols, stale_closed.rows),
            (140, 45),
            "stale close dims with lower resize_seq must never clobber resized dimensions"
        );

        // Add closed sessions on ws2 to verify workspace filtering and closed_limit bounding.
        for i in 0..4u64 {
            let pid_ws2 = PtyId::new(format!("pty_ws2_{i}")).unwrap();
            let cmd_ws2 = cid(&format!("cmd_ws2_{i}"));
            assert_eq!(
                store
                    .reserve_command(&cmd_ws2, "pty.open", &format!("hash_ws2_{i}"), 5_000 + i)
                    .unwrap(),
                CommandReservationOutcome::Reserved
            );
            store
                .complete_pty_open_reservation(
                    &cmd_ws2,
                    &format!(r#"{{"pty_id":"pty_ws2_{i}"}}"#),
                    &PersistedPtySession {
                        pty_id: pid_ws2,
                        workspace_id: ws2.clone(),
                        thread_id: None,
                        purpose: PtyPurpose::Shell,
                        cols: 80,
                        rows: 24,
                        closed: true,
                        exit_code: Some(i32::try_from(i).unwrap()),
                        created_at_ms: 5_000 + i,
                        updated_at_ms: 5_000 + i,
                        closed_at_ms: Some(5_000 + i),
                    },
                    5_000 + i,
                )
                .unwrap();
        }
        let bounded_ws2 = store.list_pty_sessions(Some(&ws2), 2).unwrap();
        assert_eq!(bounded_ws2.len(), 2);
        assert_eq!(bounded_ws2[0].pty_id.as_str(), "pty_ws2_3");
        assert_eq!(bounded_ws2[1].pty_id.as_str(), "pty_ws2_2");
    }

    // 5. Reopen and run startup reconciliation: orphaned open PTY becomes closed=true while
    //    previously closed PTY keeps its original exit_code and closed_at_ms.
    let mut reopened = SqliteEventStore::open_exclusive(&db_path).unwrap();
    let rec = reopened.reconcile_startup(9_000).unwrap();
    assert_eq!(rec.closed_orphaned_pty_sessions, 1);

    let reconciled_open = reopened
        .get_pty_session(&PtyId::new("pty_still_open").unwrap())
        .unwrap()
        .unwrap();
    assert!(reconciled_open.closed);
    assert_eq!(reconciled_open.exit_code, None);
    assert_eq!(reconciled_open.closed_at_ms, Some(9_000));
    assert_eq!((reconciled_open.cols, reconciled_open.rows), (132, 43));
    assert_eq!(reconciled_open.purpose, PtyPurpose::Agent);

    let closed_after_boot = reopened
        .get_pty_session(&PtyId::new("pty_explicit_close").unwrap())
        .unwrap()
        .unwrap();
    assert!(closed_after_boot.closed);
    assert_eq!(closed_after_boot.exit_code, Some(9));
    assert_eq!(closed_after_boot.closed_at_ms, Some(3_260));
}

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;

use oap_protocol::{
    ActivityVerbosity, ApprovalDecision, ApprovalId, ApprovalKind, ApprovalRequest,
    ApprovalResolveParams, ApprovalResolveResult, ApprovalStatus, ClientFrame, CommandId,
    CommandOutputFrame, CommandOutputStream, ContextEditOp, DeliveryMode, DiffFile, DiffFileStatus,
    DiffGetParams, DiffGetResult, DiffHunkSummary, DiffScope, DomainEvent, EventEnvelope,
    EventLogId, ExportBundleError, ForeignSessionFormatWire, GitCommitParams, GitCommitResult,
    GitCommitSummary, GitListCommitsParams, GitListCommitsResult, GitOpenPrParams, GitOpenPrResult,
    GitRestackGroupParam, GitRestackParams, GuidanceInspectParams, HarnessCapabilities,
    HarnessDescriptor, HarnessKind, HarnessListParams, HarnessListResult, HealthResponse,
    HealthStatus, InteractionMode, MessageRole, PROTOCOL_TS_FILENAME, Project, ProjectId,
    ProjectListParams, ProjectListResult, ProjectRegisterParams, ProjectRegisterResult,
    PtyAttachParams, PtyAttachResult, PtyCloseParams, PtyCloseResult, PtyErrorOp, PtyId,
    PtyListParams, PtyListResult, PtyOpenParams, PtyOpenResult, PtyOutputFrame, PtySummary,
    QueueOp, QueuedTurn, QueuedTurnState, RpcErrorCode, RpcMethod, ServerFrame, SystemHealthParams,
    SystemHealthResult, Thread, ThreadAttachParams, ThreadAttachResult, ThreadCreateParams,
    ThreadCreateResult, ThreadExportFormat, ThreadExportParams, ThreadExportResult,
    ThreadFindParams, ThreadForkParams, ThreadForkResult, ThreadGetParams, ThreadGetResult,
    ThreadHandoffDraftParams, ThreadId, ThreadImportParams, ThreadInterruptParams,
    ThreadInterruptResult, ThreadListParams, ThreadListResult, ThreadQueueParams,
    ThreadQueueResult, ThreadReadParams, ThreadRetryCheckpointParams, ThreadRetryCheckpointResult,
    ThreadRevertParams, ThreadRevertResult, ThreadSection, ThreadSendDisposition, ThreadSendParams,
    ThreadSendResult, ThreadSetTriageParams, ThreadSetTriageResult, ThreadStatus,
    ThreadSteerParams, ThreadSteerResult, ToolStatus, TrustMode, TurnCompletionStatus,
    TurnDeltaChannel, TurnDeltaFrame, TurnId, Workspace, WorkspaceCreateParams,
    WorkspaceCreateResult, WorkspaceGrantTrustParams, WorkspaceGrantTrustResult, WorkspaceId,
    WorkspaceKind, WorkspaceTrustStatusParams, WorkspaceTrustStatusResult, export_typescript,
    render_typescript_bundle, validate_pty_dimensions,
};
use serde_json::{Value, json};
use tempfile::TempDir;

fn sample_project() -> Project {
    Project {
        id: ProjectId::new("proj_1").unwrap(),
        name: "Demo".to_owned(),
        root_path: "/repo/demo".to_owned(),
        default_branch: Some("main".to_owned()),
        default_trust_mode: TrustMode::NativeLocal,
        default_harness: HarnessKind::Mock,
        harness_id: None,
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    }
}

fn sample_workspace() -> Workspace {
    Workspace {
        id: WorkspaceId::new("ws_1").unwrap(),
        project_id: ProjectId::new("proj_1").unwrap(),
        name: "main".to_owned(),
        kind: WorkspaceKind::LocalDir,
        trust_mode: TrustMode::NativeLocal,
        path: "/repo/demo".to_owned(),
        branch: Some("main".to_owned()),
        base_ref: Some("origin/main".to_owned()),
        archived: false,
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    }
}

fn sample_thread() -> Thread {
    Thread {
        id: ThreadId::new("thr_1").unwrap(),
        project_id: ProjectId::new("proj_1").unwrap(),
        workspace_id: WorkspaceId::new("ws_1").unwrap(),
        parent_thread_id: None,
        group_id: None,
        title: "Build core".to_owned(),
        harness: HarnessKind::Mock,
        harness_id: None,
        native_session_id: None,
        model: Some("mock-1".to_owned()),
        trust_mode: TrustMode::NativeLocal,
        status: ThreadStatus::Ready,
        section: ThreadSection::Active,
        interaction_mode: InteractionMode::Build,
        activity_verbosity: ActivityVerbosity::All,
        pinned: false,
        settled: false,
        archived: false,
        snoozed: false,
        snoozed_until_ms: None,
        woke: false,
        has_pending_approval: false,
        has_unseen_completion: false,
        has_unseen_failure: false,
        latest_turn_quiet: false,
        latest_turn_id: Some(TurnId::new("trn_1").unwrap()),
        turn_count: 1,
        queue: vec![QueuedTurn {
            queue_item_id: "q_1".to_owned(),
            prompt: "Follow-up".to_owned(),
            delivery_mode: DeliveryMode::Queue,
            interaction_mode: Some(InteractionMode::Plan),
            harness: None,
            harness_id: None,
            model: None,
            state: QueuedTurnState::Queued,
            created_at_ms: 1_050,
            clear_model: None,
        }],
        last_visited_at_ms: Some(1_100),
        last_completed_at_ms: Some(1_090),
        last_failure_at_ms: None,
        created_at_ms: 1_000,
        updated_at_ms: 1_100,
    }
}

fn sample_approval() -> ApprovalRequest {
    ApprovalRequest {
        id: ApprovalId::new("apr_1").unwrap(),
        thread_id: ThreadId::new("thr_1").unwrap(),
        turn_id: Some(TurnId::new("trn_1").unwrap()),
        kind: ApprovalKind::Command,
        status: ApprovalStatus::Pending,
        title: "Run tests".to_owned(),
        summary: "cargo test".to_owned(),
        arguments_redacted: Some("cargo test".to_owned()),
        patch_preview: None,
        proposed_always_patterns: Some(vec!["cargo test*".to_owned()]),
        decision: None,
        feedback: None,
        created_at_ms: 1_200,
        resolved_at_ms: None,
    }
}

#[test]
fn client_and_server_frames_round_trip_with_exact_type_tags() {
    let client_frames = vec![
        (
            "rpc",
            ClientFrame::Rpc {
                id: "req-1".to_owned(),
                method: RpcMethod::ThreadSend,
                params: json!({"command_id": "cmd_1", "thread_id": "thr_1", "prompt": "hi"}),
            },
        ),
        (
            "subscribe",
            ClientFrame::Subscribe {
                last_seq: Some(42),
                event_log_id: Some(EventLogId::new("log_abc123").unwrap()),
                thread_id: Some(ThreadId::new("thr_1").unwrap()),
            },
        ),
        ("unsubscribe", ClientFrame::Unsubscribe { thread_id: None }),
        (
            "pty_input",
            ClientFrame::PtyInput {
                pty_id: PtyId::new("pty_1").unwrap(),
                data: "ls\n".to_owned(),
            },
        ),
        (
            "pty_resize",
            ClientFrame::PtyResize {
                pty_id: PtyId::new("pty_1").unwrap(),
                cols: 120,
                rows: 40,
            },
        ),
        ("ping", ClientFrame::Ping { ts_ms: 9_999 }),
    ];

    for (expected_tag, frame) in client_frames {
        let encoded = serde_json::to_value(&frame).unwrap();
        assert_eq!(
            encoded.get("type").and_then(Value::as_str),
            Some(expected_tag)
        );
        let decoded: ClientFrame = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, frame);
    }

    // Verify optional None fields are omitted on serialization.
    let unsub_json = serde_json::to_value(&ClientFrame::Unsubscribe { thread_id: None }).unwrap();
    assert!(unsub_json.get("thread_id").is_none());

    let log_id = EventLogId::new("log_01").unwrap();
    let server_frames = vec![
        (
            "connected",
            ServerFrame::Connected {
                version: "2.0.0-alpha.1".to_owned(),
                event_log_id: log_id.clone(),
                latest_seq: 10,
                server_time_ms: 2_000,
            },
        ),
        (
            "rpc_result",
            ServerFrame::RpcResult {
                id: "req-1".to_owned(),
                result: json!({"ok": true}),
            },
        ),
        (
            "rpc_error",
            ServerFrame::RpcError {
                id: "req-2".to_owned(),
                code: RpcErrorCode::ApprovalPending,
                message: "approval pending".to_owned(),
            },
        ),
        (
            "snapshot",
            ServerFrame::Snapshot {
                event_log_id: log_id.clone(),
                latest_seq: 10,
                projects: vec![sample_project()],
                workspaces: vec![sample_workspace()],
                threads: vec![sample_thread()],
                approvals: vec![sample_approval()],
            },
        ),
        (
            "event",
            ServerFrame::Event(Box::new(EventEnvelope {
                seq: 11,
                event_log_id: log_id,
                event: DomainEvent::ApprovalResolved {
                    approval_id: ApprovalId::new("apr_1").unwrap(),
                    thread_id: ThreadId::new("thr_1").unwrap(),
                    turn_id: Some(TurnId::new("trn_1").unwrap()),
                    decision: ApprovalDecision::AllowOnce,
                    feedback: None,
                    resolved_by: Some("local".to_owned()),
                    resolved_at_ms: 2_100,
                },
            })),
        ),
        (
            "pty_output",
            ServerFrame::PtyOutput(PtyOutputFrame {
                pty_id: PtyId::new("pty_1").unwrap(),
                seq: 7,
                data: "ready\r\n".to_owned(),
                closed: Some(false),
                exit_code: None,
            }),
        ),
        (
            "pty_error",
            ServerFrame::PtyError {
                pty_id: PtyId::new("pty_1").unwrap(),
                operation: PtyErrorOp::Input,
                code: RpcErrorCode::RateLimited,
                message: "PTY input buffer full".to_owned(),
            },
        ),
        (
            "command_output",
            ServerFrame::CommandOutput(CommandOutputFrame {
                thread_id: ThreadId::new("thr_1").unwrap(),
                turn_id: TurnId::new("trn_1").unwrap(),
                stream: CommandOutputStream::Stdout,
                data: "test passed\n".to_owned(),
            }),
        ),
        ("pong", ServerFrame::Pong { ts_ms: 9_999 }),
    ];

    for (expected_tag, frame) in server_frames {
        let encoded = serde_json::to_value(&frame).unwrap();
        assert_eq!(
            encoded.get("type").and_then(Value::as_str),
            Some(expected_tag)
        );
        let decoded: ServerFrame = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, frame);
    }

    for (op, expected) in [
        (PtyErrorOp::Input, "input"),
        (PtyErrorOp::Resize, "resize"),
        (PtyErrorOp::Stream, "stream"),
    ] {
        let encoded = serde_json::to_value(op).unwrap();
        assert_eq!(encoded.as_str(), Some(expected));
        assert_eq!(serde_json::from_value::<PtyErrorOp>(encoded).unwrap(), op);
    }

    assert!(!validate_pty_dimensions(0, 24));
    assert!(validate_pty_dimensions(1, 1));
    assert!(validate_pty_dimensions(1000, 1000));
    assert!(!validate_pty_dimensions(1001, 24));
}

#[test]
fn all_22_domain_events_round_trip_with_exact_dot_namespaced_kind_tags() {
    let thr_id = ThreadId::new("thr_1").unwrap();
    let trn_id = TurnId::new("trn_1").unwrap();
    let ws_id = WorkspaceId::new("ws_1").unwrap();
    let apr_id = ApprovalId::new("apr_1").unwrap();

    let events: Vec<(&str, DomainEvent)> = vec![
        (
            "project.registered",
            DomainEvent::ProjectRegistered {
                project: sample_project(),
            },
        ),
        (
            "workspace.created",
            DomainEvent::WorkspaceCreated {
                workspace: sample_workspace(),
            },
        ),
        (
            "workspace.updated",
            DomainEvent::WorkspaceUpdated {
                workspace: sample_workspace(),
            },
        ),
        (
            "thread.created",
            DomainEvent::ThreadCreated {
                thread: sample_thread(),
            },
        ),
        (
            "thread.updated",
            DomainEvent::ThreadUpdated {
                thread: sample_thread(),
            },
        ),
        (
            "turn.started",
            DomainEvent::TurnStarted {
                thread_id: thr_id.clone(),
                turn_id: trn_id.clone(),
                prompt: "Hello".to_owned(),
                delivery_mode: DeliveryMode::Steer,
                interaction_mode: InteractionMode::Build,
                harness: HarnessKind::Mock,
                model: None,
                started_at_ms: 1_000,
            },
        ),
        (
            "turn.delta",
            DomainEvent::TurnDelta {
                thread_id: thr_id.clone(),
                turn_id: trn_id.clone(),
                item_id: "msg_1".to_owned(),
                channel: TurnDeltaChannel::Text,
                delta: "chunk".to_owned(),
            },
        ),
        (
            "turn.message",
            DomainEvent::TurnMessage {
                thread_id: thr_id.clone(),
                turn_id: trn_id.clone(),
                item_id: "msg_1".to_owned(),
                role: MessageRole::Assistant,
                content: "Done".to_owned(),
                created_at_ms: 1_010,
            },
        ),
        (
            "tool.started",
            DomainEvent::ToolStarted {
                thread_id: thr_id.clone(),
                turn_id: trn_id.clone(),
                item_id: "tool_1".to_owned(),
                tool_name: "read_file".to_owned(),
                summary: "Read Cargo.toml".to_owned(),
                arguments_redacted: None,
                started_at_ms: 1_020,
            },
        ),
        (
            "tool.completed",
            DomainEvent::ToolCompleted {
                thread_id: thr_id.clone(),
                turn_id: trn_id.clone(),
                item_id: "tool_1".to_owned(),
                tool_name: "read_file".to_owned(),
                status: ToolStatus::Succeeded,
                summary: "Read 30 lines".to_owned(),
                output_preview: Some("ok".to_owned()),
                duration_ms: 12,
                completed_at_ms: 1_032,
            },
        ),
        (
            "turn.queued",
            DomainEvent::TurnQueued {
                thread_id: thr_id.clone(),
                queue_item_id: "q_1".to_owned(),
                prompt: "Next".to_owned(),
                delivery_mode: DeliveryMode::Queue,
                position: 0,
                created_at_ms: 1_040,
            },
        ),
        (
            "turn.queue_updated",
            DomainEvent::TurnQueueUpdated {
                thread_id: thr_id.clone(),
                queue: vec![],
            },
        ),
        (
            "turn.completed",
            DomainEvent::TurnCompleted {
                thread_id: thr_id.clone(),
                turn_id: trn_id.clone(),
                status: TurnCompletionStatus::Succeeded,
                summary: Some("All green".to_owned()),
                error_code: None,
                quiet: false,
                duration_ms: 500,
                completed_at_ms: 1_500,
            },
        ),
        (
            "approval.requested",
            DomainEvent::ApprovalRequested {
                approval: sample_approval(),
            },
        ),
        (
            "approval.resolved",
            DomainEvent::ApprovalResolved {
                approval_id: apr_id,
                thread_id: thr_id.clone(),
                turn_id: Some(trn_id.clone()),
                decision: ApprovalDecision::AllowAlways,
                feedback: None,
                resolved_by: Some("operator".to_owned()),
                resolved_at_ms: 1_510,
            },
        ),
        (
            "checkpoint.captured",
            DomainEvent::CheckpointCaptured {
                thread_id: thr_id.clone(),
                turn_id: trn_id.clone(),
                git_ref: "refs/oap/checkpoints/thr_1/trn_1".to_owned(),
                diff_sha256: "deadbeef".to_owned(),
                files_changed: 1,
                insertions: 4,
                deletions: 1,
                excluded_base_drift_files: vec!["upstream.lock".to_owned()],
                skipped_non_git: Some(false),
                captured_at_ms: 1_520,
            },
        ),
        (
            "checkpoint.failed",
            DomainEvent::CheckpointFailed {
                thread_id: thr_id.clone(),
                turn_id: trn_id.clone(),
                error_code: RpcErrorCode::InternalError,
                message: "git write-tree failed".to_owned(),
                failed_at_ms: 1_525,
            },
        ),
        (
            "context_edit.appended",
            DomainEvent::ContextEditAppended {
                thread_id: thr_id.clone(),
                edit_id: "ce_1".to_owned(),
                target_item_id: "msg_1".to_owned(),
                op: ContextEditOp::Replace,
                replacement_text: Some("concise".to_owned()),
                created_at_ms: 1_530,
            },
        ),
        (
            "security.redacted",
            DomainEvent::SecurityRedacted {
                thread_id: thr_id.clone(),
                turn_id: Some(trn_id.clone()),
                reason_code: "secret_backstop".to_owned(),
                detail_summary: "redacted matched token pattern".to_owned(),
                occurred_at_ms: 1_540,
            },
        ),
        (
            "security.blocked",
            DomainEvent::SecurityBlocked {
                thread_id: thr_id.clone(),
                turn_id: Some(trn_id),
                reason_code: "canary_detected".to_owned(),
                detail_summary: "canary detected in tool output".to_owned(),
                occurred_at_ms: 1_550,
            },
        ),
        (
            "git.committed",
            DomainEvent::GitCommitted {
                thread_id: Some(thr_id.clone()),
                workspace_id: ws_id.clone(),
                commit_sha: "0123456789abcdef".to_owned(),
                branch: "main".to_owned(),
                summary: "feat: core".to_owned(),
                committed_at_ms: 1_560,
            },
        ),
        (
            "git.pr_opened",
            DomainEvent::GitPrOpened {
                thread_id: Some(thr_id),
                workspace_id: ws_id,
                pr_number: 42,
                pr_url: "https://github.com/example/repo/pull/42".to_owned(),
                branch: "feat/v2".to_owned(),
                base_branch: "main".to_owned(),
                opened_at_ms: 1_570,
            },
        ),
    ];

    assert_eq!(events.len(), 22);
    for (expected_kind, ev) in events {
        assert_eq!(ev.kind(), expected_kind);
        let val = serde_json::to_value(&ev).unwrap();
        assert_eq!(val.get("kind").and_then(Value::as_str), Some(expected_kind));
        let decoded: DomainEvent = serde_json::from_value(val).unwrap();
        assert_eq!(decoded, ev);
    }
}

#[test]
fn all_24_rpc_methods_and_payloads_round_trip_cleanly() {
    assert_eq!(RpcMethod::ALL.len(), 35);
    assert_eq!(RpcMethod::MUTATING.len(), 20);

    let mutating_count = RpcMethod::ALL.iter().filter(|m| m.is_mutating()).count();
    assert_eq!(mutating_count, 20);
    assert!(RpcMethod::ThreadRetryCheckpoint.is_mutating());
    assert!(RpcMethod::ThreadFork.is_mutating());
    assert!(RpcMethod::ThreadRevert.is_mutating());
    assert!(RpcMethod::GitRestack.is_mutating());
    assert!(RpcMethod::ThreadImport.is_mutating());
    assert!(RpcMethod::ThreadAttach.is_mutating());
    assert!(!RpcMethod::GitListCommits.is_mutating());
    assert!(!RpcMethod::ThreadExport.is_mutating());
    assert!(!RpcMethod::PtyAttach.is_mutating());
    assert!(!RpcMethod::PtyList.is_mutating());
    assert!(!RpcMethod::ThreadFind.is_mutating());
    assert!(!RpcMethod::ThreadRead.is_mutating());
    assert!(!RpcMethod::GuidanceInspect.is_mutating());
    assert!(!RpcMethod::ThreadHandoffDraft.is_mutating());

    for retired in [
        "\"session.find\"",
        "\"session.read\"",
        "\"session.import\"",
        "\"session.attach\"",
        "\"session.handoff_draft\"",
    ] {
        assert!(
            serde_json::from_str::<RpcMethod>(retired).is_err(),
            "retired method {retired} must be rejected"
        );
    }

    for method in RpcMethod::ALL {
        let val = serde_json::to_value(method).unwrap();
        assert_eq!(val.as_str(), Some(method.as_str()));
        let decoded: RpcMethod = serde_json::from_value(val).unwrap();
        assert_eq!(decoded, method);
    }

    // Mutating RPCs fail deserialization when command_id is missing.
    assert!(
        serde_json::from_value::<ThreadSendParams>(json!({
            "thread_id": "thr_1",
            "prompt": "missing command_id"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ThreadRetryCheckpointParams>(json!({
            "thread_id": "thr_1"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ThreadForkParams>(json!({
            "thread_id": "thr_1"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ThreadRevertParams>(json!({
            "thread_id": "thr_1",
            "target_turn_id": "trn_1",
            "restore_files": false
        }))
        .is_err()
    );

    let log_id = EventLogId::new("log_01").unwrap();
    let cmd_id = CommandId::new("cmd_1").unwrap();
    let proj_id = ProjectId::new("proj_1").unwrap();
    let ws_id = WorkspaceId::new("ws_1").unwrap();
    let thr_id = ThreadId::new("thr_1").unwrap();
    let trn_id = TurnId::new("trn_1").unwrap();
    let apr_id = ApprovalId::new("apr_1").unwrap();
    let pty_id = PtyId::new("pty_1").unwrap();

    // Exercise round-trip across health + all 18 RPC param/result pairs.
    macro_rules! assert_rt {
        ($ty:ty, $val:expr) => {{
            let original: $ty = $val;
            let raw = serde_json::to_string(&original).unwrap();
            let decoded: $ty = serde_json::from_str(&raw).unwrap();
            assert_eq!(decoded, original);
        }};
    }

    assert_rt!(
        HealthResponse,
        HealthResponse {
            status: HealthStatus::Ok,
            version: "2.0.0-alpha.1".to_owned(),
            event_log_id: log_id.clone(),
            latest_seq: 42,
        }
    );
    assert_rt!(SystemHealthParams, SystemHealthParams {});
    assert_rt!(
        SystemHealthResult,
        SystemHealthResult {
            status: HealthStatus::Ok,
            version: "2.0.0-alpha.1".to_owned(),
            event_log_id: log_id.clone(),
            latest_seq: 42,
            server_time_ms: 2_000,
        }
    );
    assert_rt!(
        ProjectRegisterParams,
        ProjectRegisterParams {
            command_id: cmd_id.clone(),
            root_path: "/repo/demo".to_owned(),
            name: None,
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        }
    );
    assert_rt!(
        ProjectRegisterResult,
        ProjectRegisterResult {
            project: sample_project(),
            default_workspace: sample_workspace(),
            already_registered: false,
        }
    );
    assert_rt!(ProjectListParams, ProjectListParams {});
    assert_rt!(
        ProjectListResult,
        ProjectListResult {
            projects: vec![sample_project()],
            workspaces: vec![sample_workspace()],
        }
    );
    assert_rt!(
        WorkspaceCreateParams,
        WorkspaceCreateParams {
            command_id: cmd_id.clone(),
            project_id: proj_id.clone(),
            kind: WorkspaceKind::GitWorktree,
            name: Some("wt-1".to_owned()),
            branch: Some("feat/1".to_owned()),
            base_ref: Some("main".to_owned()),
            trust_mode: Some(TrustMode::NativeLocal),
        }
    );
    assert_rt!(
        WorkspaceCreateResult,
        WorkspaceCreateResult {
            workspace: sample_workspace(),
        }
    );
    assert_rt!(
        ThreadCreateParams,
        ThreadCreateParams {
            command_id: cmd_id.clone(),
            workspace_id: ws_id.clone(),
            title: None,
            harness: None,
            harness_id: None,
            model: None,
            interaction_mode: None,
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: Some("Hello".to_owned()),
        }
    );
    assert_rt!(
        ThreadCreateResult,
        ThreadCreateResult {
            thread: sample_thread(),
            turn_id: Some(trn_id.clone()),
        }
    );
    assert_rt!(
        ThreadListParams,
        ThreadListParams {
            project_id: Some(proj_id),
            workspace_id: None,
            include_archived: Some(false),
            limit: Some(50),
        }
    );
    assert_rt!(
        ThreadListResult,
        ThreadListResult {
            event_log_id: log_id.clone(),
            latest_seq: 1,
            threads: vec![sample_thread()],
        }
    );
    assert_rt!(
        HarnessCapabilities,
        HarnessCapabilities {
            supports_steer: false,
            supports_resume: true,
            supports_fork: true,
            supports_permission_mediation: false,
            supports_plan_mode: true,
        }
    );
    assert_rt!(
        HarnessDescriptor,
        HarnessDescriptor {
            id: "claude".to_owned(),
            kind: HarnessKind::Claude,
            display_name: "Claude Code".to_owned(),
            binary_name: "claude".to_owned(),
            available: true,
            binary_path: Some("/usr/local/bin/claude".to_owned()),
            version: Some("1.0.0".to_owned()),
            is_custom: false,
            default_model: None,
            models: vec![],
            capabilities: HarnessKind::Claude.capabilities(),
        }
    );
    assert_rt!(HarnessListParams, HarnessListParams {});
    assert_rt!(HarnessListResult, HarnessListResult { harnesses: vec![] });
    assert_rt!(
        WorkspaceTrustStatusParams,
        WorkspaceTrustStatusParams {
            workspace_id: WorkspaceId::new("ws_1").unwrap(),
        }
    );
    assert_rt!(
        WorkspaceTrustStatusResult,
        WorkspaceTrustStatusResult {
            workspace_id: WorkspaceId::new("ws_1").unwrap(),
            trust_mode: TrustMode::NativeLocal,
            detected_configs: vec![".mcp.json".to_owned()],
            config_digest: "a".repeat(64),
            trusted: false,
            truncated: false,
            granted_at_ms: None,
        }
    );
    assert_rt!(
        WorkspaceGrantTrustParams,
        WorkspaceGrantTrustParams {
            command_id: CommandId::new("cmd_trust_1").unwrap(),
            workspace_id: WorkspaceId::new("ws_1").unwrap(),
            expected_digest: "a".repeat(64),
        }
    );
    assert_rt!(
        WorkspaceGrantTrustResult,
        WorkspaceGrantTrustResult {
            workspace_id: WorkspaceId::new("ws_1").unwrap(),
            trust_mode: TrustMode::NativeLocal,
            config_digest: "a".repeat(64),
            trusted: true,
            granted_at_ms: 1_234,
        }
    );
    assert_rt!(
        ThreadGetParams,
        ThreadGetParams {
            thread_id: thr_id.clone(),
            after_seq: None,
            before_seq: Some(250),
            tail: Some(true),
            limit: Some(100),
        }
    );
    assert_rt!(
        ThreadGetResult,
        ThreadGetResult {
            event_log_id: log_id,
            latest_seq: 300,
            thread: sample_thread(),
            workspace: sample_workspace(),
            project: sample_project(),
            approvals: vec![sample_approval()],
            events: vec![],
            oldest_seq: Some(150),
            newest_seq: Some(249),
            has_more: true,
        }
    );
    assert_rt!(
        TurnDeltaFrame,
        TurnDeltaFrame {
            thread_id: thr_id.clone(),
            turn_id: trn_id.clone(),
            item_id: "item_1".to_owned(),
            channel: TurnDeltaChannel::Text,
            delta: "hello".to_owned(),
            created_at_ms: 1_500,
        }
    );
    assert_rt!(
        ThreadSendParams,
        ThreadSendParams {
            command_id: cmd_id.clone(),
            thread_id: thr_id.clone(),
            prompt: "Run checks".to_owned(),
            delivery_mode: Some(DeliveryMode::Steer),
            interaction_mode: None,
            harness: None,
            harness_id: None,
            model: None,
            review_comment_ids: None,
            clear_model: None,
        }
    );
    assert_rt!(
        ThreadSendParams,
        ThreadSendParams {
            command_id: cmd_id.clone(),
            thread_id: thr_id.clone(),
            prompt: "Reset model".to_owned(),
            delivery_mode: Some(DeliveryMode::Steer),
            interaction_mode: None,
            harness: None,
            harness_id: None,
            model: None,
            review_comment_ids: None,
            clear_model: Some(true),
        }
    );
    assert_rt!(
        ThreadSendResult,
        ThreadSendResult {
            thread_id: thr_id.clone(),
            turn_id: Some(trn_id.clone()),
            queue_item_id: None,
            disposition: ThreadSendDisposition::Started,
        }
    );
    assert_rt!(
        ThreadSteerParams,
        ThreadSteerParams {
            command_id: cmd_id.clone(),
            thread_id: thr_id.clone(),
            prompt: "Focus on tests".to_owned(),
            queue_item_id: None,
        }
    );
    assert_rt!(
        ThreadSteerResult,
        ThreadSteerResult {
            thread_id: thr_id.clone(),
            accepted: true,
            promoted_queue_item_id: None,
        }
    );
    assert_rt!(
        ThreadQueueParams,
        ThreadQueueParams {
            command_id: cmd_id.clone(),
            thread_id: thr_id.clone(),
            op: QueueOp::Enqueue,
            prompt: Some("Then lint".to_owned()),
            queue_item_id: None,
            target_index: None,
        }
    );
    assert_rt!(
        ThreadQueueResult,
        ThreadQueueResult {
            thread_id: thr_id.clone(),
            queue: vec![],
        }
    );
    assert_rt!(
        ThreadInterruptParams,
        ThreadInterruptParams {
            command_id: cmd_id.clone(),
            thread_id: thr_id.clone(),
            reason: Some("user_escape".to_owned()),
        }
    );
    assert_rt!(
        ThreadInterruptResult,
        ThreadInterruptResult {
            thread_id: thr_id.clone(),
            interrupted_turn_id: Some(trn_id.clone()),
            accepted: true,
        }
    );
    assert_rt!(
        ThreadSetTriageParams,
        ThreadSetTriageParams {
            command_id: cmd_id.clone(),
            thread_id: thr_id.clone(),
            pinned: Some(true),
            settled: None,
            archived: None,
            snoozed: Some(false),
            snoozed_until_ms: None,
            mark_visited: Some(true),
            interaction_mode: Some(InteractionMode::Plan),
            activity_verbosity: Some(ActivityVerbosity::Zen),
            title: None,
        }
    );
    assert_rt!(
        ThreadSetTriageResult,
        ThreadSetTriageResult {
            thread: sample_thread(),
        }
    );
    assert_rt!(
        ThreadRetryCheckpointParams,
        ThreadRetryCheckpointParams {
            command_id: cmd_id.clone(),
            thread_id: thr_id.clone(),
            turn_id: Some(trn_id.clone()),
        }
    );
    assert_rt!(
        ThreadRetryCheckpointResult,
        ThreadRetryCheckpointResult {
            thread_id: thr_id.clone(),
            turn_id: trn_id.clone(),
            thread: sample_thread(),
        }
    );
    assert_rt!(
        ThreadForkParams,
        ThreadForkParams {
            command_id: cmd_id.clone(),
            thread_id: thr_id.clone(),
            at_turn_id: Some(trn_id.clone()),
            title: Some("Branch experiment".to_owned()),
        }
    );
    assert_rt!(
        ThreadForkResult,
        ThreadForkResult {
            thread: sample_thread(),
            source_thread_id: thr_id.clone(),
            at_turn_id: Some(trn_id.clone()),
        }
    );
    assert_rt!(
        ThreadRevertParams,
        ThreadRevertParams {
            command_id: cmd_id.clone(),
            thread_id: thr_id.clone(),
            target_turn_id: trn_id.clone(),
            restore_files: true,
        }
    );
    assert_rt!(
        ThreadRevertResult,
        ThreadRevertResult {
            thread: sample_thread(),
            target_turn_id: trn_id.clone(),
            restore_files: true,
            checkpoint_ref: Some("refs/oap/checkpoints/thr_1/trn_1".to_owned()),
            restored_files: vec!["src/lib.rs".to_owned()],
        }
    );
    assert_rt!(ThreadExportFormat, ThreadExportFormat::Markdown);
    assert_rt!(ThreadExportFormat, ThreadExportFormat::Json);
    assert_rt!(
        ThreadExportParams,
        ThreadExportParams {
            thread_id: thr_id.clone(),
            format: ThreadExportFormat::Markdown,
        }
    );
    assert_rt!(
        ThreadExportResult,
        ThreadExportResult {
            thread_id: thr_id.clone(),
            format: ThreadExportFormat::Json,
            content: r#"{"thread_id":"thr_1"}"#.to_owned(),
        }
    );
    assert_rt!(
        ApprovalResolveParams,
        ApprovalResolveParams {
            command_id: cmd_id.clone(),
            approval_id: apr_id,
            decision: ApprovalDecision::AllowOnce,
            feedback: None,
            rule_patterns: None,
        }
    );
    assert_rt!(
        ApprovalResolveResult,
        ApprovalResolveResult {
            approval: sample_approval(),
        }
    );
    assert_rt!(
        PtyOpenParams,
        PtyOpenParams {
            command_id: cmd_id.clone(),
            workspace_id: ws_id.clone(),
            thread_id: Some(thr_id.clone()),
            cols: 120,
            rows: 36,
            shell: None,
            attach_thread_id: None,
            resume_native_session: None,
        }
    );
    assert_rt!(
        PtyOpenResult,
        PtyOpenResult {
            pty_id: pty_id.clone(),
            workspace_id: ws_id.clone(),
            thread_id: Some(thr_id.clone()),
            purpose: oap_domain::PtyPurpose::Shell,
            cols: 120,
            rows: 36,
            scrollback_seq: 0,
            scrollback: None,
            closed: None,
            exit_code: None,
        }
    );
    assert_rt!(
        PtyOpenResult,
        PtyOpenResult {
            pty_id: pty_id.clone(),
            workspace_id: ws_id.clone(),
            thread_id: Some(thr_id.clone()),
            purpose: oap_domain::PtyPurpose::Agent,
            cols: 120,
            rows: 36,
            scrollback_seq: 12,
            scrollback: Some("$ echo hi\nhi\n".to_owned()),
            closed: Some(true),
            exit_code: Some(0),
        }
    );
    assert_rt!(
        PtyCloseParams,
        PtyCloseParams {
            command_id: cmd_id.clone(),
            pty_id: pty_id.clone(),
        }
    );
    assert_rt!(
        PtyCloseResult,
        PtyCloseResult {
            pty_id: pty_id.clone(),
            closed: true,
        }
    );
    assert_rt!(
        PtyAttachParams,
        PtyAttachParams {
            pty_id: pty_id.clone(),
        }
    );
    assert_rt!(
        PtyAttachResult,
        PtyAttachResult {
            pty_id: pty_id.clone(),
            workspace_id: ws_id.clone(),
            thread_id: Some(thr_id.clone()),
            purpose: oap_domain::PtyPurpose::Agent,
            scrollback: "$ cargo test\nok\n".to_owned(),
            scrollback_seq: 42,
            closed: false,
            exit_code: None,
        }
    );
    assert_rt!(
        PtyListParams,
        PtyListParams {
            workspace_id: Some(ws_id.clone()),
        }
    );
    assert_rt!(
        PtyListResult,
        PtyListResult {
            sessions: vec![PtySummary {
                pty_id,
                workspace_id: ws_id.clone(),
                thread_id: Some(thr_id.clone()),
                purpose: oap_domain::PtyPurpose::Shell,
                cols: 120,
                rows: 36,
                closed: false,
                exit_code: None,
            }],
        }
    );
    assert_rt!(
        DiffGetParams,
        DiffGetParams {
            thread_id: thr_id.clone(),
            scope: Some(DiffScope::Turn),
            turn_id: Some(trn_id.clone()),
            include_patch: Some(true),
        }
    );
    assert_rt!(
        DiffGetResult,
        DiffGetResult {
            thread_id: thr_id.clone(),
            workspace_id: ws_id.clone(),
            scope: DiffScope::Turn,
            turn_id: Some(trn_id),
            base_ref: "main".to_owned(),
            head_ref: "HEAD".to_owned(),
            diff_sha256: "abc".to_owned(),
            excluded_base_drift_files: vec![],
            files: vec![DiffFile {
                path: "src/lib.rs".to_owned(),
                old_path: None,
                status: DiffFileStatus::Modified,
                insertions: 5,
                deletions: 2,
                patch: Some("+line".to_owned()),
                hunks: vec![DiffHunkSummary {
                    header: "@@ -1,2 +1,5 @@".to_owned(),
                    old_start: 1,
                    old_lines: 2,
                    new_start: 1,
                    new_lines: 5,
                }],
            }],
            truncated: false,
            current_branch: None,
            pr_eligible: None,
            pr_ineligible_reason: None,
        }
    );
    assert_rt!(
        GitCommitParams,
        GitCommitParams {
            command_id: cmd_id.clone(),
            workspace_id: ws_id.clone(),
            thread_id: Some(thr_id.clone()),
            message: "feat: initial".to_owned(),
            stage_all: Some(true),
            paths: None,
            expected_diff_sha256: Some("ab".repeat(32)),
            push: Some(false),
        }
    );
    assert_rt!(
        GitCommitResult,
        GitCommitResult {
            workspace_id: ws_id.clone(),
            branch: "main".to_owned(),
            commit_sha: "abcdef12".to_owned(),
            pushed: false,
            remote_ref: None,
        }
    );
    assert_rt!(
        GitOpenPrParams,
        GitOpenPrParams {
            command_id: cmd_id,
            workspace_id: ws_id.clone(),
            thread_id: Some(thr_id),
            title: "feat: v2".to_owned(),
            body: "summary".to_owned(),
            base_branch: Some("main".to_owned()),
            draft: Some(false),
            push_first: Some(true),
        }
    );
    assert_rt!(
        GitOpenPrResult,
        GitOpenPrResult {
            workspace_id: ws_id,
            branch: "feat/v2".to_owned(),
            base_branch: "main".to_owned(),
            pr_number: 7,
            pr_url: "https://github.com/example/repo/pull/7".to_owned(),
            draft: false,
        }
    );
}

#[test]
fn typescript_bundle_uses_number_not_bigint_and_detects_drift() {
    let ts = render_typescript_bundle();
    assert!(
        !ts.contains("bigint"),
        "wire u64 fields must map to TypeScript number, never bigint"
    );
    for symbol in [
        "export type ClientFrame =",
        "export type ServerFrame =",
        "export type DomainEvent =",
        "export type EventEnvelope =",
        "export type SequencedEvent = EventEnvelope;",
        "export type PtyOutputFrame =",
        "export type CommandOutputFrame =",
        "export type RpcMethod =",
        "export interface RpcMethodMap {",
        "export const MUTATING_RPC_METHODS:",
        "\"approval.resolved\"",
        "\"approval_pending\"",
        "\"checkpoint.failed\"",
        "\"thread.retry_checkpoint\"",
        "\"thread.fork\"",
        "\"thread.revert\"",
        "\"thread.export\"",
        "\"pty_error\"",
        "export type PtyErrorOp =",
        "export type TurnDeltaFrame =",
        "\"turn_delta\"",
        "operation: PtyErrorOp",
        "interaction_mode?: InteractionMode",
        "expected_diff_sha256?: string",
        "\"pty.attach\"",
        "\"pty.list\"",
        "scrollback_seq: number",
        "scrollback?: string",
        "before_seq?: number",
        "oldest_seq?: number",
        "newest_seq?: number",
        "export type HarnessCapabilities =",
        "export type HarnessDescriptor =",
        "\"harness.list\"",
        "\"workspace.trust_status\"",
        "\"workspace.grant_trust\"",
        "export type HarnessListParams =",
        "export type HarnessListResult =",
        "export type WorkspaceTrustStatusParams =",
        "export type WorkspaceTrustStatusResult =",
        "export type WorkspaceGrantTrustParams =",
        "export type WorkspaceGrantTrustResult =",
        "export type ThreadRetryCheckpointParams =",
        "export type ThreadRetryCheckpointResult =",
        "export type ThreadForkParams =",
        "export type ThreadForkResult =",
        "export type ThreadRevertParams =",
        "export type ThreadRevertResult =",
        "export type ThreadExportFormat =",
        "export type ThreadExportParams =",
        "export type ThreadExportResult =",
        "export type PtySummary =",
        "export type PtyAttachParams =",
        "export type PtyAttachResult =",
        "export type PtyListParams =",
        "export type PtyListResult =",
        "\"thread.find\"",
        "\"thread.read\"",
        "\"guidance.inspect\"",
        "\"git.restack\"",
        "\"thread.import\"",
        "\"thread.attach\"",
        "\"thread.handoff_draft\"",
        "export type ThreadFindParams =",
        "export type ThreadFindResult =",
        "export type ThreadReadParams =",
        "export type ThreadReadResult =",
        "export type GuidanceInspectParams =",
        "export type GuidanceInspectResult =",
        "export type GitRestackParams =",
        "export type GitRestackResult =",
        "export type ForeignSessionFormatWire =",
        "export type ThreadImportParams =",
        "export type ThreadImportResult =",
        "export type ThreadAttachParams =",
        "export type ThreadAttachResult =",
        "export type ThreadHandoffDraftParams =",
        "export type ThreadHandoffDraftResult =",
    ] {
        assert!(ts.contains(symbol), "missing expected TS symbol: {symbol}");
    }
    for retired in [
        "\"session.find\"",
        "\"session.read\"",
        "\"session.import\"",
        "\"session.attach\"",
        "\"session.handoff_draft\"",
    ] {
        assert!(
            !ts.contains(retired),
            "generated protocol.ts must not contain retired method {retired}"
        );
    }
    assert!(
        ts.lines().all(|line| !line.ends_with([' ', '\t'])),
        "generated protocol.ts must not contain trailing whitespace"
    );

    let tmp = TempDir::new().unwrap();
    let err = export_typescript(tmp.path(), true).unwrap_err();
    assert!(matches!(err, ExportBundleError::MissingFile { .. }));

    let write_report = export_typescript(tmp.path(), false).unwrap();
    assert!(!write_report.check_only);
    assert_eq!(write_report.path, tmp.path().join(PROTOCOL_TS_FILENAME));

    let check_report = export_typescript(tmp.path(), true).unwrap();
    assert!(check_report.check_only);
    assert_eq!(check_report.bytes, write_report.bytes);

    // Induce drift and confirm --check catches it.
    let mut drifted = fs::read_to_string(&write_report.path).unwrap();
    drifted.push_str("\n// drift\n");
    fs::write(&write_report.path, drifted).unwrap();

    let drift_err = export_typescript(tmp.path(), true).unwrap_err();
    assert!(matches!(drift_err, ExportBundleError::DriftDetected { .. }));
}

#[test]
fn phase2_rpc_payloads_round_trip_cleanly() {
    let cmd_id = CommandId::new("cmd_p2_rt").unwrap();
    let ws_id = WorkspaceId::new("ws_p2_rt").unwrap();
    let thr_id = ThreadId::new("thr_p2_rt").unwrap();

    // Mutating Phase 2 RPCs require command_id.
    assert!(
        serde_json::from_value::<GitRestackParams>(json!({
            "workspace_id": "ws_1",
            "base_ref": "main",
            "groups": [{ "message": "g1", "commits": ["abcdef1"] }]
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ThreadImportParams>(json!({
            "workspace_id": "ws_1",
            "raw_jsonl": "{}"
        }))
        .is_err()
    );

    let find = ThreadFindParams {
        query: "oauth".to_owned(),
        project: Some("proj_1".to_owned()),
        repo: None,
        commit: None,
        pr: Some(42),
        after_ms: Some(1_700_000_000_000),
        file: Some("src/lib.rs".to_owned()),
        limit: Some(10),
    };
    assert_eq!(
        serde_json::from_value::<ThreadFindParams>(serde_json::to_value(&find).unwrap()).unwrap(),
        find
    );

    let read = ThreadReadParams {
        thread_id: thr_id.clone(),
        branch_id: Some("main".to_owned()),
    };
    assert_eq!(
        serde_json::from_value::<ThreadReadParams>(serde_json::to_value(&read).unwrap()).unwrap(),
        read
    );

    let inspect = GuidanceInspectParams {
        workspace_id: Some(ws_id.clone()),
        path: Some("crates/oap-server".to_owned()),
    };
    assert_eq!(
        serde_json::from_value::<GuidanceInspectParams>(serde_json::to_value(&inspect).unwrap())
            .unwrap(),
        inspect
    );

    let restack = GitRestackParams {
        command_id: cmd_id.clone(),
        workspace_id: ws_id.clone(),
        thread_id: Some(thr_id.clone()),
        base_ref: "main".to_owned(),
        expected_head: Some("0123456789abcdef".to_owned()),
        expected_branch: Some("main".to_owned()),
        groups: vec![GitRestackGroupParam {
            message: "group 1".to_owned(),
            commits: vec!["0123456".to_owned()],
            preserve_original_message: Some(true),
        }],
    };
    assert_eq!(
        serde_json::from_value::<GitRestackParams>(serde_json::to_value(&restack).unwrap())
            .unwrap(),
        restack
    );

    let import = ThreadImportParams {
        command_id: cmd_id,
        workspace_id: ws_id,
        format: Some(ForeignSessionFormatWire::Claude),
        raw_jsonl: "{\"type\":\"user\"}\n".to_owned(),
        title: Some("Imported".to_owned()),
    };
    assert_eq!(
        serde_json::from_value::<ThreadImportParams>(serde_json::to_value(&import).unwrap())
            .unwrap(),
        import
    );

    let draft = ThreadHandoffDraftParams {
        thread_id: thr_id,
        goal: "Ship Phase 2".to_owned(),
        target_harness: HarnessKind::Codex,
        target_model: None,
        relevant_files: Some(vec!["crates/oap-server/src/rpc.rs".to_owned()]),
        branch_id: None,
        max_tokens: Some(8_000),
    };
    assert_eq!(
        serde_json::from_value::<ThreadHandoffDraftParams>(serde_json::to_value(&draft).unwrap())
            .unwrap(),
        draft
    );

    // Wave 4 RPCs: thread.attach (mutating) and git.list_commits (read-only).
    assert!(
        serde_json::from_value::<ThreadAttachParams>(json!({
            "workspace_id": "ws_1",
            "harness": "claude",
            "native_session_id": "sess_123"
        }))
        .is_err()
    );
    let attach = ThreadAttachParams {
        command_id: CommandId::new("cmd_attach_1").unwrap(),
        workspace_id: WorkspaceId::new("ws_1").unwrap(),
        harness: HarnessKind::Claude,
        harness_id: Some("claude".to_owned()),
        native_session_id: "claude-sess-42".to_owned(),
        model: Some("sonnet-4".to_owned()),
        title: Some("Attached".to_owned()),
    };
    assert_eq!(
        serde_json::from_value::<ThreadAttachParams>(serde_json::to_value(&attach).unwrap())
            .unwrap(),
        attach
    );
    let attach_res = ThreadAttachResult {
        thread: sample_thread(),
    };
    assert_eq!(
        serde_json::from_value::<ThreadAttachResult>(serde_json::to_value(&attach_res).unwrap())
            .unwrap(),
        attach_res
    );

    let list_params = GitListCommitsParams {
        workspace_id: WorkspaceId::new("ws_1").unwrap(),
        base_ref: Some("main".to_owned()),
        limit: Some(25),
    };
    assert_eq!(
        serde_json::from_value::<GitListCommitsParams>(serde_json::to_value(&list_params).unwrap())
            .unwrap(),
        list_params
    );
    let list_res = GitListCommitsResult {
        workspace_id: WorkspaceId::new("ws_1").unwrap(),
        base_ref: "main".to_owned(),
        base_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        head_sha: "fedcba9876543210fedcba9876543210fedcba98".to_owned(),
        branch: Some("feat/wave4".to_owned()),
        linear: true,
        clean: true,
        commits: vec![
            GitCommitSummary {
                sha: "fedcba9876543210fedcba9876543210fedcba98".to_owned(),
                short_sha: "fedcba9".to_owned(),
                subject: "feat: wire wave 4".to_owned(),
                message: "feat: wire wave 4\n\nBody line.\n".to_owned(),
                message_redacted: false,
                author_name: "Alice".to_owned(),
                authored_at_iso: "2026-12-29T14:00:00Z".to_owned(),
                trailer_thread_id: None,
            },
            GitCommitSummary {
                sha: "1111111111111111111111111111111111111111".to_owned(),
                short_sha: "1111111".to_owned(),
                subject: "feat: legacy trailer".to_owned(),
                message: "feat: legacy trailer\n\nOAP-Session-ID: thr_1\n".to_owned(),
                message_redacted: false,
                author_name: "Bob".to_owned(),
                authored_at_iso: "2026-12-29T15:00:00Z".to_owned(),
                trailer_thread_id: Some(ThreadId::new("thr_1").unwrap()),
            },
        ],
    };
    assert_eq!(
        serde_json::from_value::<GitListCommitsResult>(serde_json::to_value(&list_res).unwrap())
            .unwrap(),
        list_res
    );
}

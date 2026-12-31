use std::error::Error;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use oap_domain::{
    CommandId, ContextEdit, ContextEditOp, Decision, DecisionReceipt, DeliveryMode, DomainCommand,
    DomainEvent, MessageRole, Orchestrator, PriorityClass, ProjectId, ThreadId, ToolStatus,
    TurnCompletionStatus, TurnId, WorkspaceId,
};
use oap_store::{
    CommitRequest, EventSink, FindSessionQuery, LEGACY_SESSION_TRAILER_KEY, ReadSessionRequest,
    SqliteEventStore, StoreError, THREAD_TRAILER_KEY, extract_thread_id_from_commit_message,
    format_thread_trailer, validate_commit_message_trailer,
    validate_commit_message_trailer_with_existing,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn request(
    store: &SqliteEventStore,
    command: DomainCommand,
    now: u64,
) -> TestResult<CommitRequest> {
    let decision = Orchestrator::decide(&store.load_domain_snapshot()?, command, now)?;
    Ok(CommitRequest::from_decision(decision, b"memory-test", now)?)
}

fn commit(store: &mut SqliteEventStore, command: DomainCommand, now: u64) -> TestResult {
    store.commit_decision(request(store, command, now)?)?;
    Ok(())
}

fn register(store: &mut SqliteEventStore, path: &Path) -> TestResult {
    commit(
        store,
        DomainCommand::RegisterProject {
            command_id: CommandId::new("register")?,
            project_id: ProjectId::new("proj_memory")?,
            default_workspace_id: WorkspaceId::new("ws_memory")?,
            root_path: path.to_string_lossy().into_owned(),
            name: Some("memory-repo".to_owned()),
            default_trust_mode: None,
            default_harness: None,
            harness_id: None,
        },
        1_000,
    )
}

fn start(store: &mut SqliteEventStore, name: &str, title: &str) -> TestResult<(ThreadId, TurnId)> {
    let thread_id = ThreadId::new(format!("thr_{name}"))?;
    let turn_id = TurnId::new(format!("trn_{name}"))?;
    commit(
        store,
        DomainCommand::CreateThread {
            command_id: CommandId::new(format!("start_{name}"))?,
            thread_id: thread_id.clone(),
            initial_turn_id: Some(turn_id.clone()),
            workspace_id: WorkspaceId::new("ws_memory")?,
            title: Some(title.to_owned()),
            harness: None,
            model: None,
            interaction_mode: None,
            activity_verbosity: None,
            parent_thread_id: None,
            group_id: None,
            initial_prompt: Some("First instruction".to_owned()),
            priority_class: PriorityClass::Craft,
            harness_id: None,
        },
        2_000,
    )?;
    Ok((thread_id, turn_id))
}

fn append(store: &mut SqliteEventStore, events: Vec<DomainEvent>, now: u64) -> TestResult {
    let decision = Decision {
        command_id: CommandId::new(format!("events_{now}"))?,
        method: "internal.event",
        events,
        effects: Vec::new(),
        receipt: DecisionReceipt::TurnCompleted {
            thread_id: ThreadId::new("thr_placeholder")?,
            turn_id: TurnId::new("trn_placeholder")?,
        },
        replayed: false,
    };
    store.commit_decision(CommitRequest::from_decision(
        decision,
        b"memory-event",
        now,
    )?)?;
    Ok(())
}

fn message(thread: &ThreadId, turn: &TurnId, id: &str, content: &str, at: u64) -> DomainEvent {
    DomainEvent::TurnMessage {
        thread_id: thread.clone(),
        turn_id: turn.clone(),
        item_id: id.to_owned(),
        role: MessageRole::Assistant,
        content: content.to_owned(),
        created_at_ms: at,
    }
}

fn complete(
    store: &mut SqliteEventStore,
    thread: &ThreadId,
    turn: &TurnId,
    status: TurnCompletionStatus,
) -> TestResult {
    commit(
        store,
        DomainCommand::RecordTurnCompleted {
            command_id: CommandId::new(format!("finish_{turn}"))?,
            thread_id: thread.clone(),
            turn_id: turn.clone(),
            status,
            summary: Some("Completion summary".to_owned()),
            error_code: None,
            quiet: false,
            duration_ms: 1_000,
        },
        3_000,
    )
}

fn query(input: &str) -> FindSessionQuery {
    FindSessionQuery {
        query: input.to_owned(),
        ..FindSessionQuery::default()
    }
}

#[test]
fn session_search_combines_text_with_git_metadata_and_keeps_titles_current() -> TestResult {
    let mut store = SqliteEventStore::open_in_memory()?;
    register(&mut store, Path::new("/repos/memory-repo"))?;
    let (thread, turn) = start(&mut store, "target", "Originaltitle")?;
    start(&mut store, "other", "Resilient but unrelated")?;
    let mut renamed = store
        .load_snapshot()?
        .threads
        .into_iter()
        .find(|item| item.id == thread)
        .ok_or("missing thread to update")?;
    renamed.title = "Renamedtitle".to_owned();
    let workspace = renamed.workspace_id.clone();
    let sha = "abcdef0123456789abcdef0123456789abcdef01";
    append(
        &mut store,
        vec![
            DomainEvent::ThreadUpdated { thread: renamed },
            message(
                &thread,
                &turn,
                "message",
                "Resilient implementation handles C++",
                3_000,
            ),
            DomainEvent::GitCommitted {
                thread_id: Some(thread.clone()),
                workspace_id: workspace.clone(),
                commit_sha: sha.to_owned(),
                branch: "main".to_owned(),
                summary: "Fix search".to_owned(),
                committed_at_ms: 4_100,
            },
            DomainEvent::GitPrOpened {
                thread_id: Some(thread.clone()),
                workspace_id: workspace,
                pr_number: 42,
                pr_url: "https://example.invalid/team/memory-repo/pull/42".to_owned(),
                branch: "main".to_owned(),
                base_branch: "release".to_owned(),
                opened_at_ms: 5_100,
            },
        ],
        5_100,
    )?;

    assert_eq!(store.find_session(&query("Originaltitle"))?, []);
    assert_eq!(store.find_session(&query("Renamedtitle"))?.len(), 1);
    let input =
        format!("Resilient project:proj_memory repo:memory-repo commit:{sha} pr:42 after:4000");
    let hits = store.find_session(&query(&input))?;
    let [hit] = hits.as_slice() else {
        return Err(format!("expected one hit, got {hits:?}").into());
    };
    assert_eq!(hit.thread_id, thread);
    assert!(hit.snippet.contains("Resilient"));
    assert!(hit.rank.is_finite());
    assert_eq!(hit.latest_at_ms, 5_100);
    for suffix in [
        "project:other",
        "repo:other",
        "commit:ffffffff",
        "pr:43",
        "after:6000",
    ] {
        assert!(
            store
                .find_session(&query(&format!("Resilient {suffix}")))?
                .is_empty(),
            "{suffix}"
        );
    }
    for input in [
        r#"NEAR((bad):"needle*""#,
        r#""" ^ } ---"#,
        "C++",
        "a\0b",
        &"z".repeat(2_048),
    ] {
        assert!(store.find_session(&query(input)).is_ok(), "{input:?}");
    }
    Ok(())
}

fn git(path: &Path, args: &[&str]) -> TestResult<String> {
    let output = Command::new("git")
        .current_dir(path)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", path.join("missing-git-config"))
        .args([
            "-c",
            "user.name=OAP",
            "-c",
            "user.email=oap@example.invalid",
        ])
        .args(args)
        .output()?;
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

#[test]
fn checkpoint_commits_index_only_authored_paths_and_rollback_with_the_event() -> TestResult {
    let dir = tempfile::tempdir()?;
    let repo = dir.path().join("memory-repo");
    std::fs::create_dir_all(repo.join("src"))?;
    git(&repo, &["init", "-q", "--initial-branch=main"])?;
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "Base"])?;
    let start_sha = git(&repo, &["rev-parse", "HEAD"])?;
    let mut store = SqliteEventStore::open(dir.path().join("memory.db"))?;
    register(&mut store, &repo)?;
    let (thread, turn) = start(&mut store, "checkpoint", "Checkpoint")?;
    store.set_turn_start_ref(&turn, &start_sha)?;
    complete(&mut store, &thread, &turn, TurnCompletionStatus::Succeeded)?;

    std::fs::write(repo.join("src/foo.rs"), "authored\n")?;
    std::fs::write(repo.join("src/upstream.rs"), "upstream\n")?;
    git(&repo, &["add", "src"])?;
    let tree = git(&repo, &["write-tree"])?;
    let sha = git(
        &repo,
        &["commit-tree", &tree, "-p", &start_sha, "-m", "Checkpoint"],
    )?;
    let git_ref = format!("refs/oap/checkpoints/{thread}/{turn}");
    git(&repo, &["update-ref", &git_ref, &sha])?;
    let capture = request(
        &store,
        DomainCommand::RecordCheckpointCaptured {
            command_id: CommandId::new("capture")?,
            thread_id: thread.clone(),
            turn_id: turn,
            git_ref,
            diff_sha256: "0".repeat(64),
            files_changed: 1,
            insertions: 1,
            deletions: 0,
            excluded_base_drift_files: vec!["src/upstream.rs".to_owned()],
            skipped_non_git: false,
            next_turn_id: None,
        },
        4_000,
    )?;
    let seq = store.latest_seq()?;
    let find_file = query("--file src/foo.rs");
    assert!(matches!(
        store.commit_decision_with_outbox_ack(capture.clone(), Some(i64::MAX)),
        Err(StoreError::OutboxNotFound)
    ));
    assert_eq!(store.latest_seq()?, seq);
    assert_eq!(store.find_session(&find_file)?, []);
    assert!(!store.commit_decision(capture)?.replayed);
    let hits = store.find_session(&query(&format!("--file src/foo.rs commit:{sha}")))?;
    let [hit] = hits.as_slice() else {
        return Err(format!("expected one hit, got {hits:?}").into());
    };
    assert_eq!(hit.thread_id, thread);
    assert_eq!(hit.matched_paths, ["src/foo.rs"]);
    assert_eq!(hit.latest_at_ms, 4_000);
    assert_eq!(store.find_session(&query("--file src/upstream.rs"))?, []);
    Ok(())
}

#[test]
fn file_lookup_returns_all_matching_threads_under_50ms() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("memory.db");
    let mut store = SqliteEventStore::open(&db)?;
    register(&mut store, Path::new("/repos/memory-repo"))?;
    let (older, older_turn) = start(&mut store, "older", "Older touch")?;
    let (newer, newer_turn) = start(&mut store, "newer", "Newer touch")?;
    let target = ["src/foo.rs".to_owned()];
    store.record_session_touched_files(&older, &older_turn, &target, None, 3_000)?;
    for _ in 0..2 {
        store.record_session_touched_files(&newer, &newer_turn, &target, None, 4_000)?;
    }
    for group in 0..20 {
        let (thread, turn) = start(&mut store, &format!("unrelated_{group}"), "Other files")?;
        let paths: Vec<_> = (0..2_000)
            .map(|i| format!("src/unrelated/{group}/{i}.rs"))
            .collect();
        store.record_session_touched_files(&thread, &turn, &paths, None, 5_000)?;
    }
    drop(store);
    let store = SqliteEventStore::open_read_only(&db)?;
    let search = query("--file src/foo.rs");
    let start = Instant::now();
    let hits = store.find_session(&search)?;
    let elapsed = start.elapsed();
    eprintln!(
        "first file lookup across 40,002 touches returned {} threads in {elapsed:?}",
        hits.len()
    );
    assert!(
        elapsed < Duration::from_millis(50),
        "file lookup took {elapsed:?}"
    );
    let timeline: Vec<_> = hits
        .iter()
        .map(|hit| (&hit.thread_id, hit.latest_at_ms))
        .collect();
    assert_eq!(timeline, [(&newer, 4_000), (&older, 3_000)]);
    assert!(hits.iter().all(|hit| hit.matched_paths == target));
    let conn =
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let touches: u32 = conn.query_row("SELECT count(*) FROM session_touched_files", [], |row| {
        row.get(0)
    })?;
    assert_eq!(touches, 40_002);
    Ok(())
}

fn tool_activity(thread: &ThreadId, turn: &TurnId) -> [DomainEvent; 3] {
    let [call, pending] = ["call", "pending"].map(|id| DomainEvent::ToolStarted {
        thread_id: thread.clone(),
        turn_id: turn.clone(),
        item_id: id.to_owned(),
        tool_name: "check".to_owned(),
        summary: "Attempted verification".to_owned(),
        arguments_redacted: None,
        started_at_ms: 4_100,
    });
    let outcome = DomainEvent::ToolCompleted {
        thread_id: thread.clone(),
        turn_id: turn.clone(),
        item_id: "call".to_owned(),
        tool_name: "check".to_owned(),
        status: ToolStatus::Failed,
        summary: "Process failed".to_owned(),
        output_preview: None,
        duration_ms: 10,
        completed_at_ms: 4_110,
    };
    [call, pending, outcome]
}

#[test]
fn read_session_keeps_edited_records_and_tool_outcomes_after_pruning() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("memory.db");
    let mut store = SqliteEventStore::open(&db)?;
    register(&mut store, Path::new("/repos/memory-repo"))?;
    let (thread, first) = start(&mut store, "episode", "Requirement")?;
    let original = message(&thread, &first, "first", "Use the local cache", 2_500);
    append(&mut store, vec![original.clone()], 2_500)?;
    complete(
        &mut store,
        &thread,
        &first,
        TurnCompletionStatus::Interrupted,
    )?;
    let later = TurnId::new("trn_later")?;
    commit(
        &mut store,
        DomainCommand::SendPrompt {
            command_id: CommandId::new("later")?,
            thread_id: thread.clone(),
            turn_id: later.clone(),
            queue_item_id: "queue_later".to_owned(),
            prompt: "Reconsider the cache decision".to_owned(),
            delivery_mode: DeliveryMode::Steer,
            interaction_mode: None,
            harness: None,
            model: None,
            harness_id: None,
            clear_model: false,
        },
        4_000,
    )?;
    let tools = tool_activity(&thread, &later);
    let revised = message(&thread, &later, "revised", "Use the shared cache", 4_200);
    let events = tools.iter().cloned().chain([revised.clone()]).collect();
    append(&mut store, events, 4_200)?;
    for (id, target) in [
        ("edit_message", "revised".to_owned()),
        ("edit_turn", format!("turn:{later}")),
    ] {
        commit(
            &mut store,
            DomainCommand::AppendContextEdit {
                command_id: CommandId::new(id)?,
                thread_id: thread.clone(),
                edit_id: id.to_owned(),
                target_item_id: target,
                op: ContextEditOp::Replace,
                replacement_text: Some("Cache discussed".to_owned()),
            },
            5_000,
        )?;
    }
    store.prune_events_before(store.latest_seq()?)?;
    drop(store);
    let store = SqliteEventStore::open_read_only(&db)?;
    let view = store.read_session(&ReadSessionRequest {
        thread_id: thread,
        branch_id: None,
    })?;
    assert_eq!(
        view.turns.iter().map(|turn| &turn.id).collect::<Vec<_>>(),
        [&first, &later]
    );
    assert!(
        view.records
            .windows(2)
            .all(|pair| pair[0].seq < pair[1].seq)
    );
    assert_eq!(view.context_edits.len(), 2);
    assert!(view.records.iter().any(|record| record.event == original));
    assert!(view.records.iter().any(|record| record.event == revised
        && record.superseded_by_edit_id.as_deref() == Some("edit_message")));
    assert!(view.records.iter().any(
        |record| matches!(&record.event, DomainEvent::TurnStarted { turn_id, prompt, .. }
            if *turn_id == later && prompt == "Reconsider the cache decision")
            && record.superseded_by_edit_id.as_deref() == Some("edit_turn")
    ));
    let tool_events: Vec<_> = view
        .records
        .iter()
        .filter(|record| {
            matches!(
                record.event,
                DomainEvent::ToolStarted { .. } | DomainEvent::ToolCompleted { .. }
            )
        })
        .map(|record| &record.event)
        .collect();
    assert_eq!(tool_events, tools.iter().collect::<Vec<_>>());
    Ok(())
}

#[test]
fn thread_trailer_defaults_and_historical_session_trailer_reading() -> TestResult {
    let thread = ThreadId::new("thr_memory")?;
    assert_eq!(
        format_thread_trailer(&thread, true).as_deref(),
        Some("OAP-Thread-ID: thr_memory")
    );
    assert_eq!(format_thread_trailer(&thread, false), None);
    for (expected_key, line) in [
        (THREAD_TRAILER_KEY, "OAP-Thread-ID: thr_memory"),
        (THREAD_TRAILER_KEY, "oap-thread-id: thr_memory"),
        (THREAD_TRAILER_KEY, " OAP-Thread-ID: thr_memory"),
        (LEGACY_SESSION_TRAILER_KEY, "OAP-Session-ID: thr_memory"),
        (LEGACY_SESSION_TRAILER_KEY, "oap-session-id: thr_memory"),
        (LEGACY_SESSION_TRAILER_KEY, " OAP-Session-ID: thr_memory"),
    ] {
        let message = format!("Subject\r\n\r\n{line}\r\n");
        let Err(err) = validate_commit_message_trailer(&message, false) else {
            return Err(format!("expected disabled error for {line:?}").into());
        };
        assert!(matches!(
            err,
            StoreError::ThreadTrailerDisabled { key } if key == expected_key
        ));
        let rendered = err.to_string();
        assert!(rendered.contains(expected_key), "{rendered}");
        assert!(
            rendered.contains(&format!("remove the {expected_key} line")),
            "{rendered}"
        );
        assert!(rendered.contains("--thread-trailer"), "{rendered}");
        validate_commit_message_trailer(&message, true)?;
    }
    validate_commit_message_trailer("Discuss OAP-Thread-ID: trailer parsing", false)?;
    validate_commit_message_trailer("Discuss OAP-Session-ID: trailer parsing", false)?;

    let sources = vec![
        "feat: first\r\n\r\nOAP-Session-ID: thr_a\r\n".to_owned(),
        "feat: second\n\nOAP-Session-ID: thr_a\nOAP-Thread-ID: thr_b\n".to_owned(),
    ];
    validate_commit_message_trailer_with_existing(
        "feat: reworded\n\n oap-session-id: thr_a \nOAP-Session-ID: thr_a\nOAP-Thread-ID: thr_b\n",
        false,
        &sources,
    )?;
    for (expected_key, rejected_msg) in [
        (
            LEGACY_SESSION_TRAILER_KEY,
            "feat: altered\n\nOAP-Session-ID: thr_other\n",
        ),
        (
            THREAD_TRAILER_KEY,
            "feat: converted\n\nOAP-Thread-ID: thr_a\n",
        ),
        (
            THREAD_TRAILER_KEY,
            "feat: extra\n\nOAP-Session-ID: thr_a\nOAP-Thread-ID: thr_new\n",
        ),
    ] {
        let Err(err) = validate_commit_message_trailer_with_existing(rejected_msg, false, &sources)
        else {
            return Err(format!("expected disabled error for {rejected_msg:?}").into());
        };
        assert!(matches!(
            err,
            StoreError::ThreadTrailerDisabled { key } if key == expected_key
        ));
    }

    assert_eq!(
        extract_thread_id_from_commit_message("feat: x\n\nOAP-Thread-ID: thr_new\n"),
        Some(ThreadId::new("thr_new")?)
    );
    assert_eq!(
        extract_thread_id_from_commit_message(
            "feat: legacy\r\n\r\nSigned-off-by: A <a@b>\r\nOAP-Session-ID: thr_old\r\n"
        ),
        Some(ThreadId::new("thr_old")?)
    );
    assert_eq!(
        extract_thread_id_from_commit_message(
            "feat: both\n\nOAP-Session-ID: thr_old\nOAP-Thread-ID: thr_new\n"
        ),
        Some(ThreadId::new("thr_new")?)
    );
    assert_eq!(
        extract_thread_id_from_commit_message(
            "feat: body mention\n\nOAP-Thread-ID: thr_body\n\nSigned-off-by: A <a@b>\n"
        ),
        None
    );
    assert_eq!(
        extract_thread_id_from_commit_message("feat: redacted\n\nOAP-Thread-ID: [REDACTED]\n"),
        None
    );
    assert_eq!(
        extract_thread_id_from_commit_message("OAP-Thread-ID: thr_subject_only"),
        None
    );
    assert_eq!(
        extract_thread_id_from_commit_message("OAP-Session-ID: thr_subject_only"),
        None
    );
    Ok(())
}

#[test]
fn upgrade_preserves_old_fts_and_backfills_git_filters_once() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("legacy.db");
    let mut store = SqliteEventStore::open(&db)?;
    register(&mut store, Path::new("/repos/memory-repo"))?;
    let (thread, _) = start(&mut store, "existing", "Preserved")?;
    append(
        &mut store,
        vec![DomainEvent::GitCommitted {
            thread_id: Some(thread.clone()),
            workspace_id: WorkspaceId::new("ws_memory")?,
            commit_sha: "cafefeed".to_owned(),
            branch: "main".to_owned(),
            summary: "Existing".to_owned(),
            committed_at_ms: 7_000,
        }],
        7_000,
    )?;
    drop(store);
    rusqlite::Connection::open(&db)?.execute_batch(
        "ALTER TABLE thread_fts RENAME TO thread_search;
         DROP TABLE session_git_tags;
         DROP TABLE session_metadata_tags;
         DROP TABLE session_touched_files;
         DROP TABLE session_history;
         DROP VIEW session_transcript_events;",
    )?;
    assert_eq!(
        SqliteEventStore::open_read_only(&db)?
            .search_threads("Preserved", 1)?
            .len(),
        1
    );
    for _ in 0..2 {
        let store = SqliteEventStore::open(&db)?;
        let hits = store.find_session(&FindSessionQuery {
            query: "Preserved after:1970-01-01".to_owned(),
            project: Some("proj_memory".to_owned()),
            repo: Some("memory-repo".to_owned()),
            commit: Some("cafe".to_owned()),
            ..Default::default()
        })?;
        let [hit] = hits.as_slice() else {
            return Err("expected one migrated hit".into());
        };
        assert_eq!(hit.thread_id, thread);
        assert_eq!(hit.latest_at_ms, 7_000);
    }
    Ok(())
}

#[test]
fn branch_omission_preserves_the_current_message_without_changing_other_branches() -> TestResult {
    let mut store = SqliteEventStore::open_in_memory()?;
    register(&mut store, Path::new("/repos/memory-repo"))?;
    let (thread, turn) = start(&mut store, "branch", "Draft")?;
    let original = message(&thread, &turn, "msg", "Uncompacted", 2_500);
    append(&mut store, vec![original.clone()], 2_500)?;
    store.append_branched_context_edit(&ContextEdit {
        edit_id: "hide".to_owned(),
        thread_id: thread.clone(),
        branch_id: Some("draft".to_owned()),
        target_item_id: "msg".to_owned(),
        op: ContextEditOp::Omit,
        replacement_text: None,
        created_at_ms: 3_000,
    })?;
    for (branch, expected) in [(None, None), (Some("draft"), Some("hide"))] {
        let view = store.read_session(&ReadSessionRequest {
            thread_id: thread.clone(),
            branch_id: branch.map(String::from),
        })?;
        let record = view
            .records
            .iter()
            .find(|item| item.event == original)
            .ok_or("missing original")?;
        assert_eq!(record.superseded_by_edit_id.as_deref(), expected);
    }
    Ok(())
}

#[test]
fn migrating_raw_v1_schema_without_thread_search_backfills_fts_and_git_tags() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("raw_v1.db");
    {
        let conn = rusqlite::Connection::open(&db)?;
        conn.execute_batch(
            r#"
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE command_receipts (
                command_id TEXT PRIMARY KEY, method TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
                response_json TEXT, committed_at_ms INTEGER
            );
            CREATE TABLE events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, event_log_id TEXT NOT NULL, thread_id TEXT,
                kind TEXT NOT NULL, payload_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL
            );
            CREATE INDEX idx_events_log_seq ON events(event_log_id, seq);
            CREATE INDEX idx_events_thread_seq ON events(thread_id, seq);
            CREATE TABLE projects (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, root_path TEXT NOT NULL UNIQUE,
                default_branch TEXT, default_trust_mode TEXT NOT NULL, default_harness TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, payload_json TEXT NOT NULL
            );
            CREATE TABLE workspaces (
                id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
                name TEXT NOT NULL, kind TEXT NOT NULL, trust_mode TEXT NOT NULL, path TEXT NOT NULL,
                branch TEXT, base_ref TEXT, archived INTEGER NOT NULL CHECK(archived IN (0, 1)),
                created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, payload_json TEXT NOT NULL
            );
            CREATE TABLE threads (
                id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
                workspace_id TEXT NOT NULL REFERENCES workspaces(id), parent_thread_id TEXT,
                group_id TEXT, title TEXT NOT NULL, harness TEXT NOT NULL, trust_mode TEXT NOT NULL,
                status TEXT NOT NULL, section TEXT NOT NULL, archived INTEGER NOT NULL CHECK(archived IN (0, 1)),
                created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, payload_json TEXT NOT NULL
            );
            CREATE TABLE approvals (
                id TEXT PRIMARY KEY, thread_id TEXT NOT NULL REFERENCES threads(id), turn_id TEXT,
                status TEXT NOT NULL, created_at_ms INTEGER NOT NULL, resolved_at_ms INTEGER,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE turns (
                id TEXT PRIMARY KEY, thread_id TEXT NOT NULL REFERENCES threads(id), status TEXT NOT NULL,
                prompt TEXT NOT NULL, started_at_ms INTEGER NOT NULL, completed_at_ms INTEGER,
                payload_json TEXT NOT NULL
            );
            INSERT INTO meta(key, value) VALUES ('schema_version', '1'), ('event_log_id', 'log_raw_v1');
            INSERT INTO projects VALUES ('proj_v1', 'Legacy', '/repos/legacy', 'main', 'native_local', 'mock', 1000, 1000, '{}');
            INSERT INTO workspaces VALUES ('ws_v1', 'proj_v1', 'Main', 'local', 'native_local', '/repos/legacy', 'main', NULL, 0, 1000, 1000, '{}');
            INSERT INTO threads VALUES ('thr_v1', 'proj_v1', 'ws_v1', NULL, NULL, 'LegacyTitleNeedle', 'mock', 'native_local', 'idle', 'inbox', 0, 1000, 2000, '{}');
            INSERT INTO turns VALUES ('turn_v1', 'thr_v1', 'completed', 'RawV1PromptOnlyKeyword', 1500, 1600, '{}');
            INSERT INTO events(event_log_id, thread_id, kind, payload_json, created_at_ms)
            VALUES ('log_raw_v1', 'thr_v1', 'turn.message', '{"content":"RawV1MessageKeyword"}', 2500);
            INSERT INTO events(event_log_id, thread_id, kind, payload_json, created_at_ms)
            VALUES ('log_raw_v1', 'thr_v1', 'git.committed', '{"commit_sha":"deadbeef1234"}', 3000);
            "#,
        )?;
    }

    for _ in 0..2 {
        let store = SqliteEventStore::open(&db)?;
        let hits = store.find_session(&FindSessionQuery {
            query: "LegacyTitleNeedle".to_owned(),
            commit: Some("deadbeef".to_owned()),
            ..Default::default()
        })?;
        let [hit] = hits.as_slice() else {
            return Err("expected raw v1 migrated hit".into());
        };
        assert_eq!(hit.thread_id.as_str(), "thr_v1");
        assert_eq!(hit.latest_at_ms, 3_000);

        for needle in ["RawV1PromptOnlyKeyword", "RawV1MessageKeyword"] {
            let found = store.find_session(&FindSessionQuery {
                query: needle.to_owned(),
                ..Default::default()
            })?;
            assert_eq!(found.len(), 1, "missing {needle}");
            assert_eq!(found[0].thread_id.as_str(), "thr_v1");
        }
    }
    Ok(())
}

#[test]
fn read_only_session_apis_return_migration_required_on_pre_migration_schema() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("pre_migration.db");
    let mut store = SqliteEventStore::open(&db)?;
    register(&mut store, Path::new("/repos/memory-repo"))?;
    let (thread, _turn) = start(&mut store, "ro", "BeforeMigration")?;
    drop(store);
    rusqlite::Connection::open(&db)?.execute_batch(
        "DROP TABLE session_git_tags;
         DROP TABLE session_metadata_tags;
         DROP TABLE session_touched_files;
         DROP TABLE session_history;
         DROP VIEW session_transcript_events;",
    )?;
    let ro = SqliteEventStore::open_read_only(&db)?;
    assert!(matches!(
        ro.find_session(&FindSessionQuery {
            query: "BeforeMigration".to_owned(),
            ..Default::default()
        }),
        Err(oap_store::StoreError::MigrationRequired)
    ));
    assert!(matches!(
        ro.read_session(&ReadSessionRequest {
            thread_id: thread,
            branch_id: None,
        }),
        Err(oap_store::StoreError::MigrationRequired)
    ));
    Ok(())
}

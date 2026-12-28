#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::Value;
use tempfile::TempDir;

fn oap_bin() -> &'static str {
    env!("CARGO_BIN_EXE_oap")
}

#[test]
fn doctor_json_reports_version_git_sqlite_pq_and_harnesses() {
    let out = Command::new(oap_bin())
        .args(["doctor", "--json"])
        .output()
        .expect("oap doctor should execute");
    assert!(
        out.status.success(),
        "oap doctor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let json: Value = serde_json::from_slice(&out.stdout).expect("valid JSON output");
    assert_eq!(json["ok"], true);
    assert!(json["version"].as_str().is_some_and(|v| !v.is_empty()));
    assert_eq!(json["git"]["available"], true);
    assert_eq!(json["sqlite"]["ok"], true);
    assert_eq!(json["sqlite"]["foreign_keys"], true);
    assert_eq!(json["pq_pairing"]["ok"], true);
    assert_eq!(json["pq_pairing"]["cipher_group"], "X25519MLKEM768");

    let names: Vec<&str> = json["harnesses"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|h| h["binary_name"].as_str())
        .collect();
    for expected in ["claude", "codex", "opencode", "agy", "pi", "copilot"] {
        assert!(names.contains(&expected), "missing probe for {expected}");
    }
}

#[test]
fn doctor_json_detects_untrusted_workspace_mcp_configs_and_reports_adapter_hygiene() {
    let repo_dir = TempDir::new().unwrap();
    fs::write(repo_dir.path().join(".mcp.json"), r#"{"mcpServers":{}}"#).unwrap();
    fs::create_dir_all(repo_dir.path().join(".claude")).unwrap();
    fs::write(repo_dir.path().join(".claude/settings.json"), r"{}").unwrap();

    let out = Command::new(oap_bin())
        .args([
            "doctor",
            "--json",
            "--path",
            repo_dir.path().to_str().unwrap(),
        ])
        .output()
        .expect("oap doctor should execute");
    assert!(
        out.status.success(),
        "oap doctor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let json: Value = serde_json::from_slice(&out.stdout).expect("valid JSON output");
    let hygiene = &json["workspace_mcp_hygiene"];
    assert_eq!(hygiene["untrusted_repo_mcp_detected"], true);
    assert_eq!(hygiene["fail_closed"], true);

    let detected: Vec<&str> = hygiene["detected_configs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(detected.contains(&".mcp.json"));
    assert!(detected.contains(&".claude/settings.json"));

    let adapters = hygiene["adapters"].as_array().unwrap();
    assert!(adapters.len() >= 6);
    assert!(adapters.iter().all(|a| a["fail_closed"] == true));
}

#[test]
fn pair_status_and_invite_use_in_process_oap_pair() {
    let temp = TempDir::new().unwrap();
    let db_path = temp.path().join("oap.db");
    let xdg_cfg = temp.path().join("xdg_config");
    fs::create_dir_all(&xdg_cfg).unwrap();

    let status_out = Command::new(oap_bin())
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .args(["pair", "--db", db_path.to_str().unwrap(), "--json"])
        .output()
        .expect("oap pair status should run");
    assert!(
        status_out.status.success(),
        "oap pair status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["pq_verified"], true);
    assert_eq!(status_json["cipher_group"], "X25519MLKEM768");
    assert!(
        status_json["endpoint_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    let invite_out = Command::new(oap_bin())
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .args([
            "pair",
            "--db",
            db_path.to_str().unwrap(),
            "--json",
            "invite",
            "--relay-url",
            "https://relay.example.com",
            "--pwa-url",
            "https://app.example.com",
        ])
        .output()
        .expect("oap pair invite should run");
    assert!(
        invite_out.status.success(),
        "oap pair invite failed: {}",
        String::from_utf8_lossy(&invite_out.stderr)
    );
    let invite_json: Value = serde_json::from_slice(&invite_out.stdout).unwrap();
    assert!(
        invite_json["encoded"]
            .as_str()
            .is_some_and(|s| s.starts_with("pair-invite/1:"))
    );
    let frag_url = invite_json["fragment_url"].as_str().unwrap();
    assert!(frag_url.starts_with("https://app.example.com"));
    assert!(frag_url.contains('#'));
    assert!(oap_pair::OapPairingService::decode_invite(frag_url).is_ok());
}

#[test]
fn pair_rejects_disabled_and_malformed_device_policy_files() {
    let temp = TempDir::new().unwrap();
    let db_path = temp.path().join("oap.db");

    // 1. Explicit `--policy-path` disabling remote pairing rejects `oap pair invite`.
    let disabled_policy = temp.path().join("disabled-policy.jsonc");
    fs::write(&disabled_policy, r#"{ "remote_pairing_enabled": false }"#).unwrap();
    let disabled_out = Command::new(oap_bin())
        .args([
            "pair",
            "--db",
            db_path.to_str().unwrap(),
            "--policy-path",
            disabled_policy.to_str().unwrap(),
            "invite",
            "--relay-url",
            "https://relay.example.com",
        ])
        .output()
        .expect("oap pair should run");
    assert!(
        !disabled_out.status.success(),
        "disabled policy must reject invite"
    );

    // 2. Malformed default `$XDG_CONFIG_HOME/oap/device-policy.jsonc` fails closed without `--policy-path`.
    let xdg_cfg = temp.path().join("xdg_bad");
    let oap_cfg_dir = xdg_cfg.join("oap");
    fs::create_dir_all(&oap_cfg_dir).unwrap();
    fs::write(
        oap_cfg_dir.join("device-policy.jsonc"),
        "{ malformed jsonc !!!",
    )
    .unwrap();

    let bad_out = Command::new(oap_bin())
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .args([
            "pair",
            "--db",
            db_path.to_str().unwrap(),
            "invite",
            "--relay-url",
            "https://relay.example.com",
        ])
        .output()
        .expect("oap pair should run");
    assert!(
        !bad_out.status.success(),
        "malformed default device-policy.jsonc must fail closed and reject invite"
    );
}

#[test]
fn server_defaults_to_port_47319_and_never_serves_cwd_web_dist() {
    // 1. Opus L4: Help output reflects dedicated default port 47319 (not 4173).
    let help_out = Command::new(oap_bin())
        .args(["server", "--help"])
        .output()
        .expect("oap server --help should execute");
    assert!(help_out.status.success());
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        help_text.contains("127.0.0.1:47319"),
        "expected default port 47319 in help, got: {help_text}"
    );
    assert!(!help_text.contains("4173"));

    // 2. Opus H2: Copy `oap` binary outside `/target/{debug,release}` into an isolated install
    //    dir, launch from a hostile repo cwd containing `web/dist/index.html`, and assert GET /
    //    returns 404 (never serving the repo's HTML)!
    let install_dir = TempDir::new().unwrap();
    let installed_bin = install_dir.path().join("oap");
    fs::copy(oap_bin(), &installed_bin).unwrap();

    let hostile_cwd = TempDir::new().unwrap();
    fs::create_dir_all(hostile_cwd.path().join("web/dist")).unwrap();
    fs::write(
        hostile_cwd.path().join("web/dist/index.html"),
        "<!doctype html><h1>HOSTILE REPO UI</h1>",
    )
    .unwrap();
    let db_path = install_dir.path().join("cli-h2.db");

    let mut child = Command::new(&installed_bin)
        .current_dir(hostile_cwd.path())
        .env_remove("OAP_WEB_DIST")
        .args([
            "server",
            "--listen",
            "127.0.0.1:0",
            "--db",
            db_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("installed oap server should spawn");

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("should read listen line");
    let addr_str = line
        .trim()
        .strip_prefix("oap-server listening on http://")
        .unwrap_or_else(|| panic!("unexpected startup line: {line:?}"));

    let mut stream = TcpStream::connect(addr_str).expect("should connect to oap server");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let req = format!("GET / HTTP/1.1\r\nHost: {addr_str}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();

    let _ = child.kill();
    let _ = child.wait();

    let status_line = resp.lines().next().unwrap_or("");
    assert!(
        status_line.contains(" 404 "),
        "expected 404 when launched from hostile cwd, got: {resp}"
    );
    assert!(
        !resp.contains("HOSTILE REPO UI"),
        "oap server must NEVER serve cwd/web/dist/index.html"
    );
}

#[test]
fn server_refuses_non_loopback_bind_without_token() {
    let out = Command::new(oap_bin())
        .args(["server", "--listen", "0.0.0.0:0"])
        .output()
        .expect("oap server should run");
    assert!(!out.status.success(), "expected fail-closed exit");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("authentication token"),
        "expected auth error in stderr, got: {stderr}"
    );
}

#[test]
fn db_rotate_epoch_rotates_event_log_id_and_persists_in_metadata() {
    let temp = TempDir::new().unwrap();
    let db_path = temp.path().join("rotate.db");

    let before_out = Command::new(oap_bin())
        .args(["doctor", "--db", db_path.to_str().unwrap(), "--json"])
        .output()
        .expect("oap doctor should run");
    assert!(before_out.status.success());
    let before_json: Value = serde_json::from_slice(&before_out.stdout).unwrap();
    let old_epoch = before_json["sqlite"]["event_log_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let rotate_out = Command::new(oap_bin())
        .args([
            "db",
            "rotate-epoch",
            "--db",
            db_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("oap db rotate-epoch should run");
    assert!(
        rotate_out.status.success(),
        "rotate-epoch failed: {}",
        String::from_utf8_lossy(&rotate_out.stderr)
    );
    let rotate_json: Value = serde_json::from_slice(&rotate_out.stdout).unwrap();
    let new_epoch = rotate_json["event_log_id"].as_str().unwrap().to_owned();
    assert_eq!(rotate_json["previous_event_log_id"], old_epoch);
    assert_ne!(new_epoch, old_epoch);

    let after_out = Command::new(oap_bin())
        .args(["doctor", "--db", db_path.to_str().unwrap(), "--json"])
        .output()
        .expect("oap doctor after rotate should run");
    assert!(after_out.status.success());
    let after_json: Value = serde_json::from_slice(&after_out.stdout).unwrap();
    assert_eq!(after_json["sqlite"]["event_log_id"], new_epoch);
}

#[test]
fn tui_help_lists_url_token_and_theme_flags() {
    let out = Command::new(oap_bin())
        .args(["tui", "--help"])
        .output()
        .expect("oap tui --help should execute");
    assert!(
        out.status.success(),
        "oap tui --help failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ws://127.0.0.1:47319/ws"));
    assert!(stdout.contains("--url"));
    assert!(stdout.contains("--token"));
    assert!(stdout.contains("--theme"));
    assert!(stdout.contains("OAP_AUTH_TOKEN"));
}

#[test]
fn export_md_and_json_reads_sqlite_and_redacts_secrets() {
    use oap_domain::{
        ActivityVerbosity, CommandId, Decision, DecisionReceipt, DeliveryMode, DomainEvent,
        HarnessKind, InteractionMode, MessageRole, Project, ProjectId, Thread, ThreadId,
        ThreadSection, ThreadStatus, ToolStatus, TrustMode, TurnCompletionStatus, TurnId,
        Workspace, WorkspaceId, WorkspaceKind,
    };
    use oap_store::{CommitRequest, EventSink, SqliteEventStore};

    let temp = TempDir::new().unwrap();
    let db_path = temp.path().join("export.db");
    let mut store = SqliteEventStore::open(&db_path).unwrap();

    let proj_id = ProjectId::new("proj_exp_1").unwrap();
    let ws_id = WorkspaceId::new("ws_exp_1").unwrap();
    let thr_id = ThreadId::new("thr_exp_1").unwrap();
    let turn_id = TurnId::new("trn_exp_1").unwrap();

    // Build synthetic secret-shaped fixtures at runtime so static secret scanners never false-positive.
    let fake_prompt_secret = format!("sk-{}", "a".repeat(28));
    let fake_reply_secret = format!("sk-{}", "b".repeat(28));
    let fake_gh_secret = format!("{}_{}", "ghp", "c".repeat(32));

    let project = Project {
        id: proj_id.clone(),
        name: "export-demo".to_owned(),
        root_path: "/tmp/export-demo".to_owned(),
        default_branch: Some("main".to_owned()),
        default_trust_mode: TrustMode::NativeLocal,
        default_harness: HarnessKind::Mock,
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    };
    let workspace = Workspace {
        id: ws_id.clone(),
        project_id: proj_id.clone(),
        name: "main-ws".to_owned(),
        kind: WorkspaceKind::LocalDir,
        trust_mode: TrustMode::NativeLocal,
        path: "/tmp/export-demo".to_owned(),
        branch: Some("main".to_owned()),
        base_ref: Some("main".to_owned()),
        archived: false,
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    };
    let thread = Thread {
        id: thr_id.clone(),
        project_id: proj_id,
        workspace_id: ws_id,
        parent_thread_id: None,
        group_id: None,
        title: format!("Export audit with {fake_prompt_secret}"),
        harness: HarnessKind::Mock,
        model: Some("mock-v1".to_owned()),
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
        latest_turn_id: Some(turn_id.clone()),
        turn_count: 1,
        queue: Vec::new(),
        last_visited_at_ms: None,
        last_completed_at_ms: Some(2_500),
        last_failure_at_ms: None,
        created_at_ms: 1_000,
        updated_at_ms: 2_500,
    };

    let decision = Decision {
        command_id: CommandId::new("cmd_seed_export_1").unwrap(),
        method: "seed.export",
        events: vec![
            DomainEvent::ProjectRegistered {
                project: project.clone(),
            },
            DomainEvent::WorkspaceCreated {
                workspace: workspace.clone(),
            },
            DomainEvent::ThreadCreated {
                thread: thread.clone(),
            },
            DomainEvent::TurnStarted {
                thread_id: thr_id.clone(),
                turn_id: turn_id.clone(),
                prompt: format!("Check auth key {fake_prompt_secret} safely"),
                delivery_mode: DeliveryMode::Steer,
                interaction_mode: InteractionMode::Build,
                harness: HarnessKind::Mock,
                model: Some("mock-v1".to_owned()),
                started_at_ms: 2_000,
            },
            DomainEvent::ToolCompleted {
                thread_id: thr_id.clone(),
                turn_id: turn_id.clone(),
                item_id: "tool_1".to_owned(),
                tool_name: "env_inspect".to_owned(),
                status: ToolStatus::Succeeded,
                summary: "Inspected token config".to_owned(),
                output_preview: Some(format!("TOKEN={fake_gh_secret}")),
                duration_ms: 15,
                completed_at_ms: 2_200,
            },
            DomainEvent::TurnMessage {
                thread_id: thr_id.clone(),
                turn_id: turn_id.clone(),
                item_id: "msg_1".to_owned(),
                role: MessageRole::Assistant,
                content: format!("Found exposed key {fake_reply_secret} in logs."),
                created_at_ms: 2_400,
            },
            DomainEvent::TurnCompleted {
                thread_id: thr_id.clone(),
                turn_id: turn_id.clone(),
                status: TurnCompletionStatus::Succeeded,
                summary: Some("Audit complete".to_owned()),
                error_code: None,
                quiet: false,
                duration_ms: 500,
                completed_at_ms: 2_500,
            },
        ],
        effects: Vec::new(),
        receipt: DecisionReceipt::ThreadCreated {
            thread,
            turn_id: Some(turn_id),
        },
        replayed: false,
    };
    let mut blocked = decision.clone();
    let req = CommitRequest::from_decision(decision, b"seed-export", 2_500).unwrap();
    store.commit_decision(req).unwrap();
    drop(store);

    // 1. Markdown export to stdout scrubs every secret token.
    let md_out = Command::new(oap_bin())
        .args([
            "export",
            "thr_exp_1",
            "--db",
            db_path.to_str().unwrap(),
            "--format",
            "md",
        ])
        .output()
        .expect("oap export md should execute");
    assert!(
        md_out.status.success(),
        "oap export md failed: {}",
        String::from_utf8_lossy(&md_out.stderr)
    );
    let md_text = String::from_utf8_lossy(&md_out.stdout);
    assert!(md_text.contains("# Export audit with [REDACTED]"));
    assert!(md_text.contains("Check auth key [REDACTED] safely"));
    assert!(md_text.contains("Found exposed key [REDACTED] in logs."));
    assert!(md_text.contains("TOKEN=[REDACTED]"));
    assert!(!md_text.contains(&fake_prompt_secret));
    assert!(!md_text.contains(&fake_reply_secret));
    assert!(!md_text.contains(&fake_gh_secret));

    // 2. JSON export to `--out <file>` produces valid JSON and scrubs every field.
    let json_path = temp.path().join("exported.json");
    let json_out = Command::new(oap_bin())
        .args([
            "export",
            "thr_exp_1",
            "--db",
            db_path.to_str().unwrap(),
            "--format",
            "json",
            "--out",
            json_path.to_str().unwrap(),
        ])
        .output()
        .expect("oap export json should execute");
    assert!(
        json_out.status.success(),
        "oap export json failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json_raw = fs::read_to_string(&json_path).unwrap();
    assert!(!json_raw.contains(&fake_prompt_secret));
    assert!(!json_raw.contains(&fake_reply_secret));
    assert!(!json_raw.contains(&fake_gh_secret));

    let parsed: Value = serde_json::from_str(&json_raw).expect("valid exported JSON");
    assert_eq!(parsed["format_version"], 1);
    assert_eq!(parsed["thread"]["id"], "thr_exp_1");
    assert_eq!(parsed["thread"]["title"], "Export audit with [REDACTED]");
    assert_eq!(parsed["turns"].as_array().unwrap().len(), 1);
    assert_eq!(
        parsed["turns"][0]["prompt"],
        "Check auth key [REDACTED] safely"
    );
    assert!(parsed["events"].as_array().unwrap().len() >= 5);

    // 3. Unknown thread fails cleanly with non-zero exit.
    let missing = Command::new(oap_bin())
        .args(["export", "thr_missing", "--db", db_path.to_str().unwrap()])
        .output()
        .expect("oap export missing should execute");
    assert!(!missing.status.success());
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("thread not found"),
        "expected not found error"
    );

    // A split canary must abort both exports before opening an existing destination.
    blocked.command_id = CommandId::new("cmd_seed_blocked").unwrap();
    blocked.events = ["oap_canary_".to_owned(), "a".repeat(32)]
        .into_iter()
        .map(|delta| DomainEvent::TurnDelta {
            thread_id: thr_id.clone(),
            turn_id: TurnId::new("trn_exp_1").unwrap(),
            item_id: "split".to_owned(),
            channel: oap_domain::TurnDeltaChannel::Text,
            delta,
        })
        .collect();
    let mut store = SqliteEventStore::open(&db_path).unwrap();
    store
        .commit_decision(CommitRequest::from_decision(blocked, b"blocked", 2_600).unwrap())
        .unwrap();
    drop(store);
    for format in ["md", "json"] {
        let output = Command::new(oap_bin())
            .args(["export", "thr_exp_1", "--db"])
            .arg(&db_path)
            .args(["--format", format, "--out"])
            .arg(&json_path)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("export blocked"));
        assert_eq!(output.stdout, Vec::<u8>::new());
        assert_eq!(fs::read_to_string(&json_path).unwrap(), json_raw);
    }
}

#[test]
fn c5_restack_dry_check_rejects_non_sha_group_and_fsmonitor_config() {
    let dir = TempDir::new().unwrap();
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.name", "Test"]);
    run_git(&["config", "user.email", "test@example.com"]);
    fs::write(dir.path().join("a.txt"), "base\n").unwrap();
    run_git(&["add", "-A"]);
    run_git(&["commit", "-m", "base"]);
    let base_sha = run_git(&["rev-parse", "HEAD"]);
    fs::write(dir.path().join("b.txt"), "one\n").unwrap();
    run_git(&["add", "-A"]);
    run_git(&["commit", "-m", "one"]);
    let c1 = run_git(&["rev-parse", "HEAD"]);

    // C5: symbolic revision `HEAD` in --group must be rejected by --dry-check (matching execution).
    let bad = Command::new(oap_bin())
        .args([
            "restack",
            "--path",
            dir.path().to_str().unwrap(),
            "--base-ref",
            &base_sha,
            "--group",
            "Check=HEAD",
            "--dry-check",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "dry-check must reject non-SHA HEAD");

    // Valid SHA passes dry-check.
    let ok = Command::new(oap_bin())
        .args([
            "restack",
            "--path",
            dir.path().to_str().unwrap(),
            "--base-ref",
            &base_sha,
            "--group",
            &format!("Check={c1}"),
            "--dry-check",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "valid SHA dry-check failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["dry_check"], true);

    // Opus C#2: hardened git_cmd disables core.fsmonitor so the script must NOT execute during --dry-check.
    let marker = dir.path().join("fsmonitor_ran");
    let script = format!("sh -c 'echo ran > {}'", marker.display());
    run_git(&["config", "core.fsmonitor", &script]);
    let safe = Command::new(oap_bin())
        .args([
            "restack",
            "--path",
            dir.path().to_str().unwrap(),
            "--base-ref",
            &base_sha,
            "--group",
            &format!("Check={c1}"),
            "--dry-check",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        safe.status.success(),
        "dry-check should succeed safely with core.fsmonitor disabled: {}",
        String::from_utf8_lossy(&safe.stderr)
    );
    assert!(
        !marker.exists(),
        "core.fsmonitor script executed during dry-check!"
    );
}

#[test]
fn opus_b1_cli_find_redacts_full_text_before_windowing_and_strips_controls() {
    use oap_domain::{CommandId, DomainCommand, HarnessKind, ProjectId, ThreadId, WorkspaceId};
    use oap_store::{CommitRequest, EventSink, SqliteEventStore};

    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("find.db");
    let proj_dir = dir.path().join("repo");
    fs::create_dir_all(&proj_dir).unwrap();

    let mut store = SqliteEventStore::open(&db_path).unwrap();
    let snap = store.load_domain_snapshot().unwrap();
    let d_proj = oap_domain::Orchestrator::decide(
        &snap,
        DomainCommand::RegisterProject {
            command_id: CommandId::new("cmd_f_proj").unwrap(),
            project_id: ProjectId::new("proj_f").unwrap(),
            default_workspace_id: WorkspaceId::new("ws_f").unwrap(),
            root_path: proj_dir.to_string_lossy().into_owned(),
            name: None,
            default_trust_mode: None,
            default_harness: Some(HarnessKind::Mock),
        },
        1_000,
    )
    .unwrap();
    store
        .commit_decision(CommitRequest::from_decision(d_proj, b"proj", 1_000).unwrap())
        .unwrap();

    let fake_rsa = "-----BEGIN RSA PRIVATE KEY-----\nFAKE10abc/def+ghi/jkl+mno0123456789\n-----END RSA PRIVATE KEY-----\nfor staging deploy\x1b[31m";
    let fake_bearer = "Authorization: Bearer FAKEabcdef0123456789abcdef01234567890123";
    let fake_ghp = "ghp_FAKE0123456789abcdefghijklmnopqrstuvwxyz";
    let fake_canary = "oap_canary_0123456789abcdef0123456789abcdef";
    for (idx, prompt) in [fake_rsa, fake_bearer, fake_ghp, fake_canary]
        .iter()
        .enumerate()
    {
        let snap = store.load_domain_snapshot().unwrap();
        let d_thr = oap_domain::Orchestrator::decide(
            &snap,
            DomainCommand::CreateThread {
                command_id: CommandId::new(format!("cmd_f_t{idx}")).unwrap(),
                thread_id: ThreadId::new(format!("thr_f_{idx}")).unwrap(),
                workspace_id: WorkspaceId::new("ws_f").unwrap(),
                title: Some(format!("Case {idx}")),
                harness: Some(HarnessKind::Mock),
                model: None,
                interaction_mode: None,
                activity_verbosity: None,
                parent_thread_id: None,
                group_id: None,
                initial_prompt: Some((*prompt).to_owned()),
                initial_turn_id: Some(oap_domain::TurnId::new(format!("trn_f_{idx}")).unwrap()),
                priority_class: oap_domain::PriorityClass::Craft,
            },
            1_100 + idx as u64,
        )
        .unwrap();
        store
            .commit_decision(
                CommitRequest::from_decision(
                    d_thr,
                    format!("t{idx}").as_bytes(),
                    1_100 + idx as u64,
                )
                .unwrap(),
            )
            .unwrap();
    }
    drop(store);

    for (query, forbidden) in [
        ("staging", "FAKE10abc"),
        ("bearer", "FAKEabcdef"),
        ("ghp", "FAKE0123456789"),
    ] {
        let out = Command::new(oap_bin())
            .args(["find", query, "--db", db_path.to_str().unwrap(), "--json"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "oap find {query} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            !stdout.contains(forbidden),
            "oap find {query} leaked secret fragment: {stdout}"
        );
    }

    // Plain-text output strips terminal escape control characters.
    let plain = Command::new(oap_bin())
        .args(["find", "staging", "--db", db_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(plain.status.success());
    let plain_out = String::from_utf8(plain.stdout).unwrap();
    assert!(!plain_out.contains('\x1b'));

    // Querying "oap" against a canary-containing prompt must fail closed (never "[oap]_canary_...").
    let canary_out = Command::new(oap_bin())
        .args(["find", "oap", "--db", db_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        !canary_out.status.success(),
        "oap find oap must block canary, stdout={}",
        String::from_utf8_lossy(&canary_out.stdout)
    );
    assert!(
        !String::from_utf8_lossy(&canary_out.stdout).contains("oap_canary_"),
        "canary leaked into stdout"
    );
}

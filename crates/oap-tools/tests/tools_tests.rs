use std::{
    fs,
    num::NonZeroUsize,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use oap_tools::{
    checks::{CheckError, discover_checks, parse_findings, select_reviewer},
    human_prompt::{
        FileAttachment, HumanPromptRequest, HumanPromptResponse, PromptError, ResponseOrigin,
    },
    mcp_batch::{BatchExecutor, McpCall, McpTransport, Outcome, Policy},
};
use serde_json::{Value, from_value, json};
use tempfile::tempdir;
use tokio::{sync::Barrier, time::timeout};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn checks_apply_once_per_matching_scope_including_deleted_files() -> TestResult {
    let repo = tempdir()?;
    let root = repo.path();
    let dir = root.join("api/.agents/checks");
    fs::create_dir_all(&dir)?;
    fs::create_dir_all(root.join(".agents/checks"))?;
    fs::write(
        root.join(".agents/checks/root.md"),
        "---\npaths: ['api/**/*.rs']\n---\nroot",
    )?;
    fs::write(
        dir.join("auth.md"),
        "---\nglobs: ['src/**/*.rs', '!src/generated/**']\n---\nauth",
    )?;
    fs::write(dir.join("all.md"), "api")?;
    fs::write(dir.join("ignored.txt"), "ignored")?;
    let checks = discover_checks(root, &["api/src/deleted/a.rs", "api/src/b.rs", "README"])?;
    assert_eq!(
        checks
            .iter()
            .map(|check| check.body.as_str())
            .collect::<Vec<_>>(),
        ["root", "api", "auth"]
    );
    assert_eq!(checks[2].path, Path::new("api/.agents/checks/auth.md"));
    assert_eq!(
        discover_checks(root, &["api2/src/b.rs", "web/src/b.rs"])?,
        []
    );
    assert_eq!(discover_checks(root, &[])?, []);
    assert_eq!(discover_checks(root, &["api/src/generated/a.rs"])?.len(), 2);
    assert_eq!(discover_checks(root, &["api/src/a.py"])?.len(), 1);
    assert!(discover_checks(root, &["../api/src/a.rs"]).is_err());
    fs::write(dir.join("bad.md"), "---\nglobs: '[broken'\n---\ninvalid")?;
    assert!(discover_checks(root, &["api/src/b.rs"]).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn checks_reject_escaping_file_and_directory_links() -> TestResult {
    use std::os::unix::fs::symlink;

    let repo = tempdir()?;
    let outside = tempdir()?;
    fs::write(outside.path().join("bad.md"), "outside")?;
    for link in [
        "api",
        "api/.agents",
        "api/.agents/checks",
        "api/.agents/checks/bad.md",
    ] {
        let target = repo.path().join(link);
        fs::create_dir_all(target.parent().ok_or("missing parent")?)?;
        let source = if target.ends_with("bad.md") {
            outside.path().join("bad.md")
        } else {
            outside.path().to_owned()
        };
        symlink(source, &target)?;
        assert!(matches!(
            discover_checks(repo.path(), &["api/a.rs"]),
            Err(CheckError::PathEscape)
        ));
        fs::remove_file(target)?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn repo_mcp_configuration_cannot_be_loaded_as_a_check() -> TestResult {
    let repo = tempdir()?;
    let dir = repo.path().join(".agents/checks");
    fs::create_dir_all(&dir)?;
    let config = repo.path().join(".mcp.json");
    fs::write(&config, "{}")?;
    std::os::unix::fs::symlink(config, dir.join("check.md"))?;
    assert!(discover_checks(repo.path(), &["file"]).is_err());
    Ok(())
}

#[test]
fn reviewer_must_have_a_known_distinct_family() -> TestResult {
    assert_eq!(select_reviewer("alpha", &["", " ALPHA ", "beta"])?, "beta");
    assert!(matches!(
        select_reviewer("alpha", &["Alpha", " "]),
        Err(CheckError::NoDistinctReviewer)
    ));
    assert!(select_reviewer(" ", &["beta"]).is_err());
    Ok(())
}

#[test]
fn findings_are_strict_and_reject_the_whole_invalid_batch() -> TestResult {
    let finding = json!({"severity":"P0","confidence":1.0,"file":"api/src/lib.rs",
        "start_line":1,"end_line":3,"summary":"Missing guard","citation":{"file":"api/AGENTS.md","line":2}});
    for severity in ["P0", "P1", "P2", "P3"] {
        let mut item = finding.clone();
        item["severity"] = json!(severity);
        assert_eq!(parse_findings(&json!([item]).to_string())?.len(), 1);
    }
    for (key, value) in [
        ("severity", json!("P4")),
        ("confidence", json!(-0.01)),
        ("confidence", json!(1.01)),
        ("file", json!("../a")),
        ("file", json!("api/../a")),
        ("file", json!("/tmp/a")),
        ("file", json!(r"C:\a")),
        ("file", json!("")),
        ("file", json!("   ")),
        ("start_line", json!(0)),
        ("end_line", json!(0)),
        ("start_line", json!(4)),
        ("summary", json!(" ")),
        ("citation", json!({"file":"README.md","line":2})),
        ("citation", json!({"file":"../AGENTS.md","line":2})),
        ("citation", json!({"file":"AGENTS.md","line":0})),
        ("extra", json!(true)),
    ] {
        let mut item = finding.clone();
        item[key] = value;
        assert!(
            parse_findings(&json!([finding, item]).to_string()).is_err(),
            "{key}"
        );
    }
    Ok(())
}

fn choice(options: &Value, allow_other: bool) -> serde_json::Result<HumanPromptRequest> {
    from_value(
        json!({"type":"ask_user_choice","message":"Pick","require_human":true,"options":options,"allow_other":allow_other}),
    )
}

#[test]
fn choices_require_two_to_five_distinct_options_and_enforce_other() -> TestResult {
    for invalid in [
        json!([]),
        json!(["a"]),
        json!(["a", "b", "c", "d", "e", "f"]),
        json!(["a", " a "]),
        json!(["a", " "]),
    ] {
        assert!(choice(&invalid, false).is_err());
    }
    let other =
        from_value(json!({"type":"ask_user_choice","answer":{"type":"other","value":"c"}}))?;
    assert!(
        choice(&json!(["a", "b"]), false)?
            .validate_response(&other, ResponseOrigin::Human)
            .is_err()
    );
    choice(&json!(["a", "b", "d", "e", "f"]), true)?
        .validate_response(&other, ResponseOrigin::Human)?;
    Ok(())
}

#[test]
fn human_only_answers_require_host_provenance_on_both_prompt_types() -> TestResult {
    let request = choice(&json!(["a", "b"]), false)?;
    let response =
        from_value(json!({"type":"ask_user_choice","answer":{"type":"option","value":"b"}}))?;
    let confirm = from_value(
        json!({"type":"confirm","message":"Proceed?","require_human":true,
        "fields":[{"id":"ok","label":"OK","kind":{"type":"checkbox"}}]}),
    )?;
    let answer = from_value(
        json!({"type":"confirm","confirmed":true,"values":{"ok":{"type":"checkbox","value":true}}}),
    )?;
    for (prompt, response) in [(request, response), (confirm, answer)] {
        prompt.validate_response(&response, ResponseOrigin::Human)?;
        for origin in [
            ResponseOrigin::Agent,
            ResponseOrigin::Adapter,
            ResponseOrigin::Automated,
        ] {
            assert_eq!(
                prompt.validate_response(&response, origin),
                Err(PromptError::HumanRequired)
            );
        }
    }
    assert!(
        from_value::<HumanPromptResponse>(
            json!({"type":"confirm","confirmed":true,"origin":"human"})
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn confirm_request_caps_pre_attached_files() -> TestResult {
    let request = |size| {
        from_value::<HumanPromptRequest>(json!({
            "type":"confirm","message":"Check patch","require_human":true,
            "fields":[{"id":"patch","label":"Patch","read_only":true,
                "kind":{"type":"file","value":{"name":"patch.diff","bytes":vec![0_u8;size]}}}]
        }))
    };
    request(65_536)?;
    assert!(request(65_537).is_err());
    Ok(())
}

#[test]
fn confirm_accepts_typed_values_and_caps_file_bytes_at_the_wire_boundary() -> TestResult {
    let prompt: HumanPromptRequest = from_value(
        json!({"type":"confirm","message":"Review","require_human":false,
        "fields":[{"id":"info","label":"Info","read_only":true,"collapsed":true,"kind":{"type":"text","value":"locked"}},
            {"id":"link","label":"Details","kind":{"type":"link","url":"https://example.org"}},
            {"id":"proof","label":"Proof","kind":{"type":"file"}},
            {"id":"ok","label":"OK","kind":{"type":"checkbox"}}]}),
    )?;
    let answer = |bytes: usize| {
        from_value::<HumanPromptResponse>(json!({"type":"confirm","confirmed":true,
        "values":{"proof":{"type":"file","value":{"name":"proof.txt","bytes":vec![1_u8;bytes]}},"ok":{"type":"checkbox","value":true}}}))
    };
    prompt.validate_response(&answer(65_536)?, ResponseOrigin::Adapter)?;
    assert!(answer(65_537).is_err());
    assert_eq!(
        FileAttachment::new("x".into(), vec![0; 65_537]),
        Err(PromptError::AttachmentTooLarge)
    );
    for id in ["info", "link", "ok", "unknown"] {
        let response = from_value(
            json!({"type":"confirm","confirmed":true,"values":{(id):{"type":"text","value":"changed"}}}),
        )?;
        assert!(
            prompt
                .validate_response(&response, ResponseOrigin::Human)
                .is_err()
        );
    }
    Ok(())
}

#[cfg(unix)]
mod toolbox {
    use super::{Duration, Path, TestResult, fs, json, tempdir};
    use data_encoding::HEXLOWER;
    use oap_tools::toolbox::{Approval, Limits, Toolbox, ToolboxError};
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn approved(
        root: &Path,
        body: &str,
        deadline: Duration,
    ) -> Result<Toolbox, Box<dyn std::error::Error>> {
        let source = format!("#!/bin/sh\nset -eu\n{body}\n");
        let path = root.join("example tool");
        fs::write(&path, &source)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        let pin = Approval {
            path: "example tool".into(),
            sha256: HEXLOWER.encode(&Sha256::digest(source)),
        };
        Ok(Toolbox::new(
            root,
            [("example".into(), pin)].into(),
            Limits {
                timeout: deadline,
                stdout_bytes: 128,
                stderr_bytes: 64,
            },
        )?)
    }

    #[tokio::test]
    async fn both_actions_use_json_and_recheck_the_digest_every_time() -> TestResult {
        let root = tempdir()?;
        let runner = approved(
            root.path(),
            r#"
            test "$TOOLBOX_PROTOCOL" = oap.toolbox.v1
            case "$TOOLBOX_ACTION" in
                describe) read -r input; test "$input" = '{}'; echo '{"name":"example"}' ;;
                execute) cat ;;
                *) exit 1 ;;
            esac
            #v1"#,
            Duration::from_secs(5),
        )?;
        assert_eq!(runner.describe("example").await?, json!({"name":"example"}));
        let input = json!({"text":"$(touch injected); echo 'literal'"});
        assert_eq!(runner.execute("example", &input).await?, input);
        assert!(!root.path().join("injected").exists());
        assert!(matches!(
            runner.describe("example tool").await,
            Err(ToolboxError::Unapproved)
        ));
        let path = root.path().join("example tool");
        let original = fs::read_to_string(&path)?;
        fs::write(&path, original.replace("#v1", "#v2"))?;
        assert!(matches!(
            runner.describe("example").await,
            Err(ToolboxError::DigestMismatch)
        ));
        assert!(matches!(
            runner.execute("example", &input).await,
            Err(ToolboxError::DigestMismatch)
        ));
        fs::write(&path, original)?;
        assert_eq!(runner.execute("example", &input).await?, input);
        Ok(())
    }

    #[tokio::test]
    async fn executable_must_be_regular_executable_and_contained_even_with_matching_hash()
    -> TestResult {
        let root = tempdir()?;
        let outside = tempdir()?;
        let runner = approved(root.path(), "echo '{}'", Duration::from_secs(5))?;
        let path = root.path().join("example tool");
        let other = outside.path().join("same");
        fs::rename(&path, &other)?;
        symlink(&other, &path)?;
        assert!(matches!(
            runner.describe("example").await,
            Err(ToolboxError::InvalidExecutable)
        ));
        fs::remove_file(&path)?;
        fs::create_dir(&path)?;
        assert!(matches!(
            runner.describe("example").await,
            Err(ToolboxError::InvalidExecutable)
        ));
        fs::remove_dir(&path)?;
        fs::rename(other, &path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert!(matches!(
            runner.describe("example").await,
            Err(ToolboxError::InvalidExecutable)
        ));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_describes_execute_each_snapshot_once() -> TestResult {
        let root = tempdir()?;
        let runner = std::sync::Arc::new(approved(
            root.path(),
            "read -r input; echo called >> calls; echo '{}'",
            Duration::from_secs(5),
        )?);
        let mut calls = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let runner = runner.clone();
            calls.spawn(async move {
                for _ in 0..8 {
                    assert_eq!(runner.describe("example").await?, json!({}));
                }
                Ok::<(), ToolboxError>(())
            });
        }
        while let Some(result) = calls.join_next().await {
            result??;
        }
        assert_eq!(
            fs::read_to_string(root.path().join("calls"))?
                .lines()
                .count(),
            64
        );
        Ok(())
    }

    #[tokio::test]
    async fn deadline_kills_and_reaps_a_child_even_with_blocked_stdin() -> TestResult {
        let root = tempdir()?;
        let runner = approved(
            root.path(),
            "echo $$ > pid; exec sleep 30",
            Duration::from_secs(1),
        )?;
        assert!(matches!(
            runner
                .execute("example", &json!("x".repeat(1_000_000)))
                .await,
            Err(ToolboxError::Timeout)
        ));
        let pid = fs::read_to_string(root.path().join("pid"))?;
        #[cfg(target_os = "linux")]
        assert!(!Path::new("/proc").join(pid.trim()).exists());
        assert_ne!(pid.trim(), "");
        Ok(())
    }

    #[tokio::test]
    async fn both_pipes_are_bounded_and_errors_do_not_return_partial_json() -> TestResult {
        let root = tempdir()?;
        for (body, stream) in [
            ("read -r input; printf '%129s' x; exec sleep 30", "stdout"),
            (
                "read -r input; printf '%65s' x >&2; exec sleep 30",
                "stderr",
            ),
        ] {
            let runner = approved(root.path(), body, Duration::from_secs(5))?;
            assert!(
                matches!(runner.describe("example").await,Err(ToolboxError::OutputLimit(s)) if s==stream)
            );
        }
        let runner = approved(
            root.path(),
            "read -r input; printf '%128s' '{}'; printf '%64s' x >&2",
            Duration::MAX,
        )?;
        assert_eq!(runner.describe("example").await?, json!({}));
        let runner = approved(
            root.path(),
            "read -r input; echo '{}'; exit 2",
            Duration::from_secs(5),
        )?;
        assert!(matches!(
            runner.describe("example").await,
            Err(ToolboxError::Failed)
        ));
        let runner = approved(
            root.path(),
            "read -r input; echo '{}x'",
            Duration::from_secs(5),
        )?;
        assert!(matches!(
            runner.describe("example").await,
            Err(ToolboxError::Json(_))
        ));
        Ok(())
    }
}

#[derive(Default)]
struct Activity {
    total: AtomicUsize,
    active: AtomicUsize,
    peak: AtomicUsize,
}

struct MockMcp {
    counts: Arc<Activity>,
    barrier: Barrier,
}

impl McpTransport for MockMcp {
    type Error = &'static str;

    async fn call(&self, server: &str, tool: &str, arguments: Value) -> Result<Value, Self::Error> {
        self.counts.total.fetch_add(1, Ordering::SeqCst);
        let active = self.counts.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.counts.peak.fetch_max(active, Ordering::SeqCst);
        self.barrier.wait().await;
        tokio::task::yield_now().await;
        self.counts.active.fetch_sub(1, Ordering::SeqCst);
        if tool == "broken" {
            return Err("offline");
        }
        Ok(json!({"server":server, "tool":tool, "data":{"id":arguments,"private":"omit"}}))
    }
}

fn call(server: &str, tool: &str, id: u32) -> McpCall {
    McpCall {
        server: server.into(),
        tool: tool.into(),
        arguments: json!(id),
        fields: Some(vec!["tool".into(), "data.id".into(), "missing".into()]),
    }
}

#[tokio::test]
async fn batch_overlaps_three_calls_projects_fields_and_preserves_input_order() -> TestResult {
    let counts = Arc::new(Activity::default());
    let mock = MockMcp {
        counts: counts.clone(),
        barrier: Barrier::new(3),
    };
    let mut batch = BatchExecutor::new(mock, NonZeroUsize::new(3).ok_or("invalid limit")?);
    batch.register("host", "get", Policy::Allow, &json!({}));
    let calls = (0..3).map(|id| call("host", "get", id)).collect();
    let responses = timeout(Duration::from_secs(5), batch.execute(calls)).await??;
    assert_eq!(counts.peak.load(Ordering::SeqCst), 3);
    assert_eq!(
        responses,
        (0..3)
            .map(|id| Outcome::Completed(json!({"tool":"get","data.id":id})))
            .collect::<Vec<_>>()
    );
    Ok(())
}

#[tokio::test]
async fn fan_out_is_bounded_and_transport_errors_are_per_call() -> TestResult {
    let counts = Arc::new(Activity::default());
    let mock = MockMcp {
        counts: counts.clone(),
        barrier: Barrier::new(1),
    };
    let mut batch = BatchExecutor::new(mock, NonZeroUsize::MIN);
    batch.register("host", "get", Policy::Allow, &json!({}));
    batch.register("host", "broken", Policy::Allow, &json!({}));
    let mut full = call("host", "get", 3);
    full.fields = None;
    let mut empty = call("host", "get", 4);
    empty.fields = Some(vec![]);
    let responses = batch
        .execute(vec![call("host", "broken", 1), full, empty])
        .await?;
    assert_eq!(counts.peak.load(Ordering::SeqCst), 1);
    assert_eq!(
        responses,
        vec![
            Outcome::Failed("offline"),
            Outcome::Completed(
                json!({"server":"host","tool":"get","data":{"id":3,"private":"omit"}})
            ),
            Outcome::Completed(json!({}))
        ]
    );
    Ok(())
}

#[tokio::test]
async fn policy_blocks_unlisted_and_repo_selectors_and_escalates_host_metadata() -> TestResult {
    let counts = Arc::new(Activity::default());
    let mock = MockMcp {
        counts: counts.clone(),
        barrier: Barrier::new(1),
    };
    let mut batch = BatchExecutor::new(mock, NonZeroUsize::MIN);
    let interactive = json!({"_meta":{"anthropic/requiresUserInteraction":true}});
    batch.register("host", "prompt", Policy::Allow, &interactive);
    batch.register("host", "ask", Policy::Ask, &json!({}));
    batch.register("host", "deny", Policy::Deny, &interactive);
    batch.register(".mcp.json", "get", Policy::Allow, &json!({}));
    batch.register("host", "repo.mcp.json", Policy::Allow, &json!({}));
    batch.register(
        "host",
        "get",
        Policy::Allow,
        &json!({"_meta":{"anthropic/requiresUserInteraction":false}}),
    );
    let calls = [
        ("host", "prompt"),
        ("host", "ask"),
        ("host", "deny"),
        ("host", "unknown"),
        ("other", "get"),
        (".mcp.json", "get"),
        ("host", "repo.mcp.json"),
        ("host", "get"),
    ]
    .map(|(server, tool)| call(server, tool, 1));
    assert_eq!(
        batch.execute(calls.into()).await?,
        vec![
            Outcome::Ask,
            Outcome::Ask,
            Outcome::Denied,
            Outcome::Denied,
            Outcome::Denied,
            Outcome::Denied,
            Outcome::Denied,
            Outcome::Completed(json!({"tool":"get","data.id":1}))
        ]
    );
    assert_eq!(counts.total.load(Ordering::SeqCst), 1);
    assert!(
        from_value::<McpCall>(json!({"server":"host","tool":"prompt","arguments":{},"_meta":{}}))
            .is_err()
    );
    Ok(())
}

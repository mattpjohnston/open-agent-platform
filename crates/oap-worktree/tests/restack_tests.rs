//! Integration tests for host-verified byte-equal commit restacking (`P2-03`).

use std::fs;
use std::path::Path;
use std::process::Command;

use oap_worktree::{
    CommitOptions, RestackGroup, RestackOptions, WorktreeError, apply_prepared_restack,
    commit_local_changes, current_head, list_restack_commits, prepare_restack_plan,
    restack_commits, verify_restack_tree_equal,
};

fn init_repo(root: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let init = Command::new("git")
        .current_dir(root)
        .args(["init", "-q", "-b", "main"])
        .output()?;
    assert!(init.status.success(), "git init failed");
    fs::write(root.join("base.txt"), "base line\n")?;
    Ok(commit_file(root, "initial base")?)
}

fn commit_file(root: &Path, message: &str) -> Result<String, WorktreeError> {
    let res = commit_local_changes(
        root,
        &CommitOptions {
            message: message.to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )?;
    Ok(res.commit_sha)
}

fn git_stdout(root: &Path, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("git").current_dir(root).args(args).output()?;
    assert!(out.status.success(), "git {args:?} failed");
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

#[test]
fn restack_squashes_reorders_and_preserves_exact_tree() -> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;

    fs::write(root.join("a.txt"), "alpha\n")?;
    let c1 = commit_file(root, "add a")?;

    fs::write(root.join("b.txt"), "beta\n")?;
    let c2 = commit_file(root, "add b")?;

    fs::write(root.join("c.txt"), "gamma\n")?;
    let c3 = commit_file(root, "add c")?;

    let tree_before = git_stdout(root, &["rev-parse", "HEAD^{tree}"])?;

    let res = restack_commits(
        root,
        &RestackOptions {
            base_ref: base.clone(),
            expected_head: Some(c3.clone()),
            expected_branch: None,
            groups: vec![
                RestackGroup {
                    message: "feat: c and a".to_owned(),
                    commits: vec![c3, c1],
                    preserve_original_message: false,
                },
                RestackGroup {
                    message: "feat: b".to_owned(),
                    commits: vec![c2],
                    preserve_original_message: false,
                },
            ],
        },
    )?;

    let tree_after = git_stdout(root, &["rev-parse", "HEAD^{tree}"])?;
    assert_eq!(res.base_sha, base);
    assert_eq!(res.tree_sha, tree_before);
    assert_eq!(tree_after, tree_before);
    assert_eq!(res.new_commits.len(), 2);
    assert_eq!(current_head(root)?.as_deref(), Some(res.new_head.as_str()));
    assert_eq!(
        git_stdout(root, &["log", "--format=%s", &format!("{base}..HEAD")])?,
        "feat: b\nfeat: c and a"
    );
    assert_eq!(git_stdout(root, &["status", "--porcelain"])?, "");
    Ok(())
}

#[test]
fn restack_preserves_binary_and_executable_mode() -> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;

    let bin_path = root.join("blob.bin");
    fs::write(&bin_path, [0u8, 1, 2, 255, 254, 10])?;
    let c1 = commit_file(root, "add binary")?;

    let script_path = root.join("run.sh");
    fs::write(&script_path, "#!/bin/sh\necho ok\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))?;
    }
    let c2 = commit_file(root, "add script")?;

    let tree_before = git_stdout(root, &["rev-parse", "HEAD^{tree}"])?;
    let res = restack_commits(
        root,
        &RestackOptions {
            base_ref: base,
            expected_head: Some(c2.clone()),
            expected_branch: None,
            groups: vec![RestackGroup {
                message: "squash binary and script".to_owned(),
                commits: vec![c2, c1],
                preserve_original_message: false,
            }],
        },
    )?;

    assert_eq!(res.tree_sha, tree_before);
    assert_eq!(
        git_stdout(root, &["rev-parse", "HEAD^{tree}"])?,
        tree_before
    );
    assert_eq!(fs::read(&bin_path)?, vec![0u8, 1, 2, 255, 254, 10]);
    assert_eq!(
        git_stdout(root, &["ls-files", "-s", "run.sh"])?
            .split_whitespace()
            .next(),
        Some("100755")
    );
    Ok(())
}

#[test]
fn restack_rejects_one_byte_tree_mismatch_closed() -> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let _base = init_repo(root)?;

    fs::write(root.join("note.txt"), "hello world\n")?;
    let _c1 = commit_file(root, "write hello")?;
    let tree_before = git_stdout(root, &["rev-parse", "HEAD^{tree}"])?;

    fs::write(root.join("note.txt"), "hello worlD\n")?;
    let _c2 = commit_file(root, "flip one byte")?;
    let tree_after = git_stdout(root, &["rev-parse", "HEAD^{tree}"])?;

    assert!(matches!(
        verify_restack_tree_equal(root, &tree_before, &tree_after),
        Err(WorktreeError::RestackTreeMismatch)
    ));
    assert!(verify_restack_tree_equal(root, &tree_after, &tree_after).is_ok());
    Ok(())
}

#[test]
fn restack_rejects_dirty_worktree_and_in_progress_ops() -> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;

    fs::write(root.join("a.txt"), "alpha\n")?;
    let c1 = commit_file(root, "add a")?;

    fs::write(root.join("untracked.txt"), "dirty\n")?;
    let dirty_err = restack_commits(
        root,
        &RestackOptions {
            base_ref: base.clone(),
            expected_head: Some(c1.clone()),
            expected_branch: None,
            groups: vec![RestackGroup {
                message: "reword".to_owned(),
                commits: vec![c1.clone()],
                preserve_original_message: false,
            }],
        },
    );
    assert!(matches!(dirty_err, Err(WorktreeError::DirtyWorktree)));
    assert_eq!(current_head(root)?.as_deref(), Some(c1.as_str()));

    fs::remove_file(root.join("untracked.txt"))?;
    fs::write(root.join(".git/MERGE_HEAD"), format!("{base}\n"))?;
    let merge_err = restack_commits(
        root,
        &RestackOptions {
            base_ref: base,
            expected_head: Some(c1.clone()),
            expected_branch: None,
            groups: vec![RestackGroup {
                message: "reword".to_owned(),
                commits: vec![c1.clone()],
                preserve_original_message: false,
            }],
        },
    );
    assert!(matches!(merge_err, Err(WorktreeError::CommitInProgress)));
    assert_eq!(current_head(root)?.as_deref(), Some(c1.as_str()));
    Ok(())
}

#[test]
fn restack_rejects_invalid_duplicate_missing_and_stale_head()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;

    fs::write(root.join("a.txt"), "alpha\n")?;
    let c1 = commit_file(root, "add a")?;
    fs::write(root.join("b.txt"), "beta\n")?;
    let c2 = commit_file(root, "add b")?;

    let empty_groups = restack_commits(
        root,
        &RestackOptions {
            base_ref: base.clone(),
            expected_head: None,
            expected_branch: None,
            groups: Vec::new(),
        },
    );
    assert!(matches!(empty_groups, Err(WorktreeError::InvalidRef(_))));

    let empty_commit_group = restack_commits(
        root,
        &RestackOptions {
            base_ref: base.clone(),
            expected_head: None,
            expected_branch: None,
            groups: vec![RestackGroup {
                message: "empty".to_owned(),
                commits: Vec::new(),
                preserve_original_message: false,
            }],
        },
    );
    assert!(matches!(
        empty_commit_group,
        Err(WorktreeError::InvalidRef(_))
    ));

    let dup_err = restack_commits(
        root,
        &RestackOptions {
            base_ref: base.clone(),
            expected_head: None,
            expected_branch: None,
            groups: vec![
                RestackGroup {
                    message: "one".to_owned(),
                    commits: vec![c1.clone(), c2.clone()],
                    preserve_original_message: false,
                },
                RestackGroup {
                    message: "dup".to_owned(),
                    commits: vec![c1[..7].to_owned()],
                    preserve_original_message: false,
                },
            ],
        },
    );
    assert!(matches!(dup_err, Err(WorktreeError::InvalidRef(_))));

    let missing_err = restack_commits(
        root,
        &RestackOptions {
            base_ref: base.clone(),
            expected_head: None,
            expected_branch: None,
            groups: vec![RestackGroup {
                message: "only c1".to_owned(),
                commits: vec![c1.clone()],
                preserve_original_message: false,
            }],
        },
    );
    assert!(matches!(missing_err, Err(WorktreeError::InvalidRef(_))));

    let stale_err = restack_commits(
        root,
        &RestackOptions {
            base_ref: base,
            expected_head: Some(c1),
            expected_branch: None,
            groups: vec![RestackGroup {
                message: "all".to_owned(),
                commits: vec![c2.clone()],
                preserve_original_message: false,
            }],
        },
    );
    assert!(matches!(stale_err, Err(WorktreeError::BranchDrifted)));
    assert_eq!(current_head(root)?.as_deref(), Some(c2.as_str()));
    Ok(())
}

#[test]
fn restack_rejects_conflict_and_unsafe_local_config_without_mutating_head()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;

    fs::write(root.join("shared.txt"), "line 1\n")?;
    let c1 = commit_file(root, "create shared")?;
    fs::write(root.join("shared.txt"), "line 1\nline 2\n")?;
    let c2 = commit_file(root, "edit shared")?;

    let conflict_err = restack_commits(
        root,
        &RestackOptions {
            base_ref: base.clone(),
            expected_head: Some(c2.clone()),
            expected_branch: None,
            groups: vec![
                RestackGroup {
                    message: "c2 before c1".to_owned(),
                    commits: vec![c2.clone()],
                    preserve_original_message: false,
                },
                RestackGroup {
                    message: "c1 second".to_owned(),
                    commits: vec![c1.clone()],
                    preserve_original_message: false,
                },
            ],
        },
    );
    assert!(matches!(
        conflict_err,
        Err(WorktreeError::GitCommandFailed {
            command: "merge-tree",
            ..
        })
    ));
    assert_eq!(current_head(root)?.as_deref(), Some(c2.as_str()));
    assert_eq!(git_stdout(root, &["status", "--porcelain"])?, "");

    let cfg = Command::new("git")
        .current_dir(root)
        .args(["config", "--local", "diff.external", "/bin/true"])
        .output()?;
    assert!(cfg.status.success());

    let unsafe_err = restack_commits(
        root,
        &RestackOptions {
            base_ref: base,
            expected_head: Some(c2.clone()),
            expected_branch: None,
            groups: vec![RestackGroup {
                message: "all".to_owned(),
                commits: vec![c1, c2.clone()],
                preserve_original_message: false,
            }],
        },
    );
    assert!(matches!(unsafe_err, Err(WorktreeError::UnsafeGitConfig(_))));
    assert_eq!(git_stdout(root, &["rev-parse", "HEAD"])?, c2);
    Ok(())
}

#[test]
fn restack_rejects_merge_commits_in_range() -> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;

    let checkout_side = Command::new("git")
        .current_dir(root)
        .args(["checkout", "-q", "-b", "side"])
        .output()?;
    assert!(checkout_side.status.success());
    fs::write(root.join("side.txt"), "side\n")?;
    let _side = commit_file(root, "side commit")?;

    let checkout_main = Command::new("git")
        .current_dir(root)
        .args(["checkout", "-q", "main"])
        .output()?;
    assert!(checkout_main.status.success());
    fs::write(root.join("main.txt"), "main\n")?;
    let _main = commit_file(root, "main commit")?;

    let merge = Command::new("git")
        .current_dir(root)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@local",
            "merge",
            "-q",
            "--no-ff",
            "-m",
            "merge side",
            "side",
        ])
        .output()?;
    assert!(merge.status.success());
    let merge_head = git_stdout(root, &["rev-parse", "HEAD"])?;

    let err = restack_commits(
        root,
        &RestackOptions {
            base_ref: base,
            expected_head: Some(merge_head.clone()),
            expected_branch: None,
            groups: vec![RestackGroup {
                message: "try".to_owned(),
                commits: vec![merge_head.clone()],
                preserve_original_message: false,
            }],
        },
    );
    assert!(matches!(err, Err(WorktreeError::InvalidRef(_))));
    assert_eq!(current_head(root)?.as_deref(), Some(merge_head.as_str()));
    Ok(())
}

fn commit_as(
    root: &Path,
    message: &str,
    author_name: &str,
    author_email: &str,
    author_date: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let add = Command::new("git")
        .current_dir(root)
        .args(["add", "-A"])
        .output()?;
    assert!(add.status.success());
    let commit = Command::new("git")
        .current_dir(root)
        .env("GIT_AUTHOR_NAME", author_name)
        .env("GIT_AUTHOR_EMAIL", author_email)
        .env("GIT_AUTHOR_DATE", author_date)
        .env("GIT_COMMITTER_NAME", "Operator")
        .env("GIT_COMMITTER_EMAIL", "op@local")
        .args(["commit", "-q", "-m", message])
        .output()?;
    assert!(commit.status.success());
    git_stdout(root, &["rev-parse", "HEAD"])
}

#[test]
fn restack_preserves_author_identity_and_adds_coauthors_for_mixed_groups()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;

    fs::write(root.join("a.txt"), "alpha\n")?;
    let c1 = commit_as(
        root,
        "add a",
        "Alice",
        "alice@example.com",
        "2020-01-01T12:00:00+02:00",
    )?;
    fs::write(root.join("b.txt"), "beta\n")?;
    let c2 = commit_as(
        root,
        "add b",
        "Bob",
        "bob@example.com",
        "2021-02-02T13:00:00+00:00",
    )?;
    fs::write(root.join("c.txt"), "gamma\n")?;
    let c3 = commit_as(
        root,
        "add c",
        "Bob",
        "bob@example.com",
        "2021-02-03T13:00:00+00:00",
    )?;

    // Single-commit restack keeps Alice's exact author identity and timestamp.
    let single = restack_commits(
        root,
        &RestackOptions {
            base_ref: base.clone(),
            expected_head: Some(c3.clone()),
            expected_branch: None,
            groups: vec![
                RestackGroup {
                    message: "a reworded".to_owned(),
                    commits: vec![c1],
                    preserve_original_message: false,
                },
                RestackGroup {
                    message: "b and c squashed".to_owned(),
                    commits: vec![c2, c3],
                    preserve_original_message: false,
                },
            ],
        },
    )?;
    let a_meta = git_stdout(
        root,
        &["show", "-s", "--format=%an|%ae|%aI", &single.new_commits[0]],
    )?;
    assert_eq!(a_meta, "Alice|alice@example.com|2020-01-01T12:00:00+02:00");

    // Re-restack a mixed-author group and confirm primary author + deduplicated Co-authored-by.
    let mixed = restack_commits(
        root,
        &RestackOptions {
            base_ref: base,
            expected_head: Some(single.new_head),
            expected_branch: None,
            groups: vec![RestackGroup {
                message: "all together".to_owned(),
                commits: single.new_commits,
                preserve_original_message: false,
            }],
        },
    )?;
    let mixed_meta = git_stdout(
        root,
        &["show", "-s", "--format=%an|%ae|%aI", &mixed.new_commits[0]],
    )?;
    assert_eq!(
        mixed_meta,
        "Alice|alice@example.com|2020-01-01T12:00:00+02:00"
    );
    let mixed_body = git_stdout(root, &["show", "-s", "--format=%B", &mixed.new_commits[0]])?;
    assert_eq!(
        mixed_body
            .matches("Co-authored-by: Bob <bob@example.com>")
            .count(),
        1,
        "{mixed_body}"
    );
    Ok(())
}

#[test]
fn restack_appends_coauthors_as_real_git_trailers_for_conventional_and_prose_messages()
-> Result<(), Box<dyn std::error::Error>> {
    for (msg, expected_subject, expected_extra) in [
        ("fix(v2): squash a and b", "fix(v2): squash a and b", None),
        ("squash\n\nNote: see ticket\nmore prose", "squash", None),
        (
            "fix(v2): with trailer\n\nSigned-off-by: Alice <alice@example.com>",
            "fix(v2): with trailer",
            Some("Signed-off-by: Alice <alice@example.com>"),
        ),
        (
            "fix(v2): mixed trailers\n\nSigned-off-by: Alice <alice@example.com>\nFixes:#123",
            "fix(v2): mixed trailers",
            Some("Signed-off-by: Alice <alice@example.com>"),
        ),
        (
            "fix(v2): cherry\n\nSigned-off-by: Alice <alice@example.com>\n(cherry picked from commit deadbeef)",
            "fix(v2): cherry",
            Some("Signed-off-by: Alice <alice@example.com>"),
        ),
        (
            "subject\n\nBody\n\n---\n\nMore details\n\nSigned-off-by: Alice <alice@example.com>",
            "subject",
            Some("Signed-off-by: Alice <alice@example.com>"),
        ),
    ] {
        let repo = tempfile::tempdir()?;
        let root = repo.path();
        let base = init_repo(root)?;
        fs::write(root.join("a.txt"), "alpha\n")?;
        let c1 = commit_as(
            root,
            "add a",
            "Alice",
            "alice@example.com",
            "2020-01-01T12:00:00+02:00",
        )?;
        fs::write(root.join("b.txt"), "beta\n")?;
        let c2 = commit_as(
            root,
            "add b",
            "Bob",
            "bob@example.com",
            "2021-02-02T13:00:00+00:00",
        )?;
        let res = restack_commits(
            root,
            &RestackOptions {
                base_ref: base,
                expected_head: Some(c2.clone()),
                expected_branch: None,
                groups: vec![RestackGroup {
                    message: msg.to_owned(),
                    commits: vec![c1, c2],
                    preserve_original_message: false,
                }],
            },
        )?;
        let subject = git_stdout(root, &["show", "-s", "--format=%s", &res.new_commits[0]])?;
        assert_eq!(subject, expected_subject, "{msg}");
        let trailers = git_stdout(
            root,
            &["show", "-s", "--format=%(trailers)", &res.new_commits[0]],
        )?;
        assert!(
            trailers.contains("Co-authored-by: Bob <bob@example.com>"),
            "msg={msg:?} trailers={trailers:?}"
        );
        if let Some(extra) = expected_extra {
            assert!(
                trailers.contains(extra),
                "msg={msg:?} missing {extra:?} in trailers={trailers:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn list_restack_commits_reports_linear_dirty_merge_and_empty_states()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;

    // Empty range (base == HEAD), clean worktree.
    let empty = list_restack_commits(root, &base, 50)?;
    assert_eq!(empty.base_sha, base);
    assert_eq!(empty.head_sha, base);
    assert!(empty.linear);
    assert!(empty.clean);
    assert_eq!(empty.commits, []);

    // Two linear commits, clean.
    fs::write(root.join("a.txt"), "alpha\n")?;
    let c1 = commit_file(root, "first commit")?;
    fs::write(root.join("b.txt"), "beta\n")?;
    let c2 = commit_file(root, "second commit")?;
    let linear = list_restack_commits(root, &base, 50)?;
    assert!(linear.linear);
    assert!(linear.clean);
    assert_eq!(linear.branch.as_deref(), Some("main"));
    assert_eq!(linear.commits.len(), 2);
    assert_eq!(linear.commits[0].sha, c1);
    assert_eq!(linear.commits[0].subject, "first commit");
    assert_eq!(linear.commits[1].sha, c2);
    assert_eq!(linear.commits[1].subject, "second commit");

    // Truncated limit forces linear = false so callers never restack a partial range.
    let truncated = list_restack_commits(root, &base, 1)?;
    assert!(!truncated.linear);
    assert_eq!(truncated.commits.len(), 1);
    assert_eq!(truncated.commits[0].sha, c2);

    // Dirty worktree is reported without erroring.
    fs::write(root.join("untracked.txt"), "dirty\n")?;
    let dirty = list_restack_commits(root, &base, 50)?;
    assert!(dirty.linear);
    assert!(!dirty.clean);
    fs::remove_file(root.join("untracked.txt"))?;

    // Merge commit marks range non-linear.
    let create_branch = Command::new("git")
        .current_dir(root)
        .args(["checkout", "-q", "-b", "side", &base])
        .output()?;
    assert!(create_branch.status.success());
    fs::write(root.join("side.txt"), "side\n")?;
    let _side = commit_file(root, "side commit")?;
    let back = Command::new("git")
        .current_dir(root)
        .args(["checkout", "-q", "main"])
        .output()?;
    assert!(back.status.success());
    let merge = Command::new("git")
        .current_dir(root)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "merge",
            "-q",
            "--no-ff",
            "side",
            "-m",
            "merge side",
        ])
        .output()?;
    assert!(merge.status.success());

    let merged = list_restack_commits(root, &base, 50)?;
    assert!(!merged.linear);
    assert!(merged.clean);
    assert!(merged.commits.len() >= 3);
    Ok(())
}

#[test]
fn list_and_restack_preserve_nul_framing_bodies_and_trailers()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;

    let body1 = "feat: unit-sep\x1fsubject\n\nMultiline explanation.\n\nSigned-off-by: Alice <alice@example.com>";
    fs::write(root.join("m1.txt"), "one\n")?;
    let c1 = commit_file(root, body1)?;

    fs::write(root.join("m2.txt"), "two\n")?;
    let c2 = commit_file(root, "feat: second")?;

    let listed = list_restack_commits(root, &base, 50)?;
    assert_eq!(listed.commits.len(), 2);
    assert!(listed.commits[0].subject.contains('\x1f'));
    assert_eq!(listed.commits[0].message, body1);
    assert!(
        listed.commits[0].authored_at_iso.contains('T'),
        "unexpected timestamp {:?}",
        listed.commits[0].authored_at_iso
    );

    // Multi-commit group with preserve_original_message must fail closed.
    let err = restack_commits(
        root,
        &RestackOptions {
            base_ref: base.clone(),
            expected_head: Some(c2.clone()),
            expected_branch: None,
            groups: vec![RestackGroup {
                message: String::new(),
                commits: vec![c1.clone(), c2.clone()],
                preserve_original_message: true,
            }],
        },
    );
    assert!(matches!(err, Err(WorktreeError::InvalidRef(_))));

    // Untouched single-commit group preserves exact raw commit bytes (no extra trailing LF).
    let raw_cat_msg = |sha: &str| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let raw = Command::new("git")
            .current_dir(root)
            .args(["cat-file", "commit", sha])
            .output()?
            .stdout;
        raw.windows(2)
            .position(|w| w == b"\n\n")
            .map(|i| raw[i + 2..].to_vec())
            .ok_or_else(|| "missing commit header separator".into())
    };
    let msg_before = raw_cat_msg(&c1)?;

    let res = restack_commits(
        root,
        &RestackOptions {
            base_ref: base.clone(),
            expected_head: Some(c2.clone()),
            expected_branch: Some("main".to_owned()),
            groups: vec![
                RestackGroup {
                    message: String::new(),
                    commits: vec![c1],
                    preserve_original_message: true,
                },
                RestackGroup {
                    message: "feat: edited second".to_owned(),
                    commits: vec![c2],
                    preserve_original_message: false,
                },
            ],
        },
    )?;
    assert_eq!(raw_cat_msg(&res.new_commits[0])?, msg_before);

    // i18n.logOutputEncoding=UTF-16LE must NOT corrupt NUL-framed summaries.
    let cfg = Command::new("git")
        .current_dir(root)
        .args(["config", "i18n.logOutputEncoding", "UTF-16LE"])
        .output()?;
    assert!(cfg.status.success());
    let utf16_listed = list_restack_commits(root, &base, 50)?;
    assert_eq!(utf16_listed.commits[0].sha, res.new_commits[0]);
    assert!(utf16_listed.commits[0].subject.contains('\x1f'));
    assert!(utf16_listed.commits[0].authored_at_iso.contains('T'));

    // Switching to another branch pointing at the same HEAD must fail BranchDrifted.
    let sw = Command::new("git")
        .current_dir(root)
        .args(["checkout", "-q", "-b", "other"])
        .output()?;
    assert!(sw.status.success());
    let drift_err = restack_commits(
        root,
        &RestackOptions {
            base_ref: base,
            expected_head: Some(res.new_head.clone()),
            expected_branch: Some("main".to_owned()),
            groups: vec![
                RestackGroup {
                    message: String::new(),
                    commits: vec![res.new_commits[0].clone()],
                    preserve_original_message: true,
                },
                RestackGroup {
                    message: "should not apply".to_owned(),
                    commits: vec![res.new_commits[1].clone()],
                    preserve_original_message: false,
                },
            ],
        },
    );
    assert!(matches!(drift_err, Err(WorktreeError::BranchDrifted)));
    Ok(())
}

#[test]
fn atomic_branch_cas_rejects_branch_drift() -> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;

    // Prepare on main, switch to `other` at same HEAD, apply must fail BranchDrifted.
    fs::write(root.join("cas.txt"), "cas\n")?;
    let c1 = commit_file(root, "feat: cas")?;
    let prepared = prepare_restack_plan(
        root,
        &RestackOptions {
            base_ref: base.clone(),
            expected_head: Some(c1.clone()),
            expected_branch: Some("main".to_owned()),
            groups: vec![RestackGroup {
                message: "feat: cas reworded".to_owned(),
                commits: vec![c1.clone()],
                preserve_original_message: false,
            }],
        },
    )?;
    assert!(
        Command::new("git")
            .current_dir(root)
            .args(["checkout", "-q", "-b", "other"])
            .output()?
            .status
            .success()
    );
    assert!(matches!(
        apply_prepared_restack(&prepared),
        Err(WorktreeError::BranchDrifted)
    ));
    assert_eq!(git_stdout(root, &["rev-parse", "refs/heads/other"])?, c1);

    // Detached -> branch switch also fails atomically.
    assert!(
        Command::new("git")
            .current_dir(root)
            .args(["checkout", "-q", "--detach", &c1])
            .output()?
            .status
            .success()
    );
    let detached_prep = prepare_restack_plan(
        root,
        &RestackOptions {
            base_ref: base,
            expected_head: Some(c1.clone()),
            expected_branch: Some(String::new()),
            groups: vec![RestackGroup {
                message: "feat: detached reword".to_owned(),
                commits: vec![c1.clone()],
                preserve_original_message: false,
            }],
        },
    )?;
    assert!(
        Command::new("git")
            .current_dir(root)
            .args(["checkout", "-q", "main"])
            .output()?
            .status
            .success()
    );
    assert!(matches!(
        apply_prepared_restack(&detached_prep),
        Err(WorktreeError::BranchDrifted)
    ));
    assert_eq!(oap_worktree::current_branch(root)?.as_deref(), Some("main"));
    assert_eq!(git_stdout(root, &["rev-parse", "refs/heads/main"])?, c1);
    Ok(())
}

#[test]
fn restack_respects_existing_index_lock_and_updates_detached_head()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;
    fs::write(root.join("det.txt"), "det\n")?;
    let c1 = commit_file(root, "feat: det")?;
    assert!(
        Command::new("git")
            .current_dir(root)
            .args(["checkout", "-q", "--detach", &c1])
            .output()?
            .status
            .success()
    );
    let detached_prep = prepare_restack_plan(
        root,
        &RestackOptions {
            base_ref: base,
            expected_head: Some(c1),
            expected_branch: Some(String::new()),
            groups: vec![RestackGroup {
                message: "feat: detached ok".to_owned(),
                commits: vec![git_stdout(root, &["rev-parse", "HEAD"])?],
                preserve_original_message: false,
            }],
        },
    )?;

    let lock_path = root.join(".git").join("index.lock");
    fs::write(&lock_path, b"busy")?;
    assert!(matches!(
        apply_prepared_restack(&detached_prep),
        Err(WorktreeError::CommitInProgress)
    ));
    assert!(lock_path.exists());

    fs::remove_file(&lock_path)?;
    let res = apply_prepared_restack(&detached_prep)?;
    assert_eq!(oap_worktree::current_branch(root)?, None);
    assert_eq!(current_head(root)?.as_deref(), Some(res.new_head.as_str()));
    assert!(!lock_path.exists());
    Ok(())
}

fn make_commit_with_author(
    root: &Path,
    parent: &str,
    encoding: &str,
    author_name: &std::ffi::OsStr,
    msg: &[u8],
) -> Result<String, Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("git")
        .current_dir(root)
        .args([
            "-c",
            &format!("i18n.commitEncoding={encoding}"),
            "commit-tree",
        ])
        .arg(git_stdout(root, &["rev-parse", "HEAD^{tree}"])?)
        .args(["-p", parent, "-F", "-"])
        .env("GIT_AUTHOR_NAME", author_name)
        .env("GIT_AUTHOR_EMAIL", "rene@example.com")
        .env("GIT_AUTHOR_DATE", "2024-01-01T00:00:00Z")
        .env("GIT_COMMITTER_NAME", author_name)
        .env("GIT_COMMITTER_EMAIL", "rene@example.com")
        .env("GIT_COMMITTER_DATE", "2024-01-01T00:00:00Z")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(msg)?;
    }
    let out = child.wait_with_output()?;
    assert!(out.status.success());
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert!(
        Command::new("git")
            .current_dir(root)
            .args(["reset", "-q", "--hard", &sha])
            .output()?
            .status
            .success()
    );
    Ok(sha)
}

#[test]
fn restack_preserves_iso8859_encoding_and_utf16_author() -> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;
    #[cfg(unix)]
    let (utf8_name, latin1_name, expected_prefix) = {
        use std::os::unix::ffi::OsStrExt;
        (
            std::ffi::OsStr::new("René"),
            std::ffi::OsStr::from_bytes(b"Ren\xe9"),
            "René|",
        )
    };
    #[cfg(not(unix))]
    let (utf8_name, latin1_name, expected_prefix) = (
        std::ffi::OsStr::new("Rene"),
        std::ffi::OsStr::new("Rene"),
        "Rene|",
    );
    let c1 = make_commit_with_author(root, &base, "UTF-8", utf8_name, b"feat: utf8 cas\n")?;
    let latin1_msg: &[u8] = b"caf\xe9 ISO-8859-1 body\n";
    let latin1_sha = make_commit_with_author(root, &c1, "ISO-8859-1", latin1_name, latin1_msg)?;

    // Under i18n.logOutputEncoding=UTF-16LE, author extraction stays clean UTF-8 (no embedded NULs).
    assert!(
        Command::new("git")
            .current_dir(root)
            .args(["config", "i18n.logOutputEncoding", "UTF-16LE"])
            .output()?
            .status
            .success()
    );
    let res = restack_commits(
        root,
        &RestackOptions {
            base_ref: base,
            expected_head: Some(latin1_sha.clone()),
            expected_branch: Some("main".to_owned()),
            groups: vec![
                RestackGroup {
                    message: "feat: cas utf16 check".to_owned(),
                    commits: vec![c1],
                    preserve_original_message: false,
                },
                RestackGroup {
                    message: String::new(),
                    commits: vec![latin1_sha],
                    preserve_original_message: true,
                },
            ],
        },
    )?;
    let out = Command::new("git")
        .current_dir(root)
        .args(["cat-file", "commit", &res.new_commits[1]])
        .output()?;
    assert!(out.status.success());
    let preserved = out.stdout;
    let p_sep = preserved
        .windows(2)
        .position(|w| w == b"\n\n")
        .ok_or("missing sep")?;
    assert_eq!(&preserved[p_sep + 2..], latin1_msg);
    assert!(
        preserved[..p_sep]
            .windows(b"encoding ISO-8859-1".len())
            .any(|w| w == b"encoding ISO-8859-1")
    );
    for sha in &res.new_commits {
        let author_line = git_stdout(
            root,
            &[
                "-c",
                "i18n.logOutputEncoding=UTF-8",
                "show",
                "-s",
                "--encoding=UTF-8",
                "--format=%an|%aI",
                sha,
            ],
        )?;
        assert!(!author_line.contains('\0'));
        assert!(
            author_line.starts_with(expected_prefix),
            "got {author_line}"
        );
    }
    Ok(())
}

#[test]
fn restack_handles_tag_colliding_with_current_branch() -> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;
    assert!(
        Command::new("git")
            .current_dir(root)
            .args(["checkout", "-q", "-b", "release"])
            .output()?
            .status
            .success()
    );
    fs::write(root.join("rel.txt"), "release\n")?;
    let c1 = commit_file(root, "feat: release note")?;
    assert!(
        Command::new("git")
            .current_dir(root)
            .args(["tag", "release", &c1])
            .output()?
            .status
            .success()
    );

    assert_eq!(
        oap_worktree::current_branch(root)?.as_deref(),
        Some("release")
    );
    let res = restack_commits(
        root,
        &RestackOptions {
            base_ref: base,
            expected_head: Some(c1.clone()),
            expected_branch: Some("release".to_owned()),
            groups: vec![RestackGroup {
                message: "feat: release note edited".to_owned(),
                commits: vec![c1.clone()],
                preserve_original_message: false,
            }],
        },
    )?;
    assert_eq!(
        git_stdout(root, &["rev-parse", "refs/heads/release"])?,
        res.new_head
    );
    assert_eq!(git_stdout(root, &["rev-parse", "refs/tags/release"])?, c1);
    Ok(())
}

#[test]
fn restack_preserves_empty_email_epoch_author_and_utf8_encoding_header()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::process::Stdio;
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let base = init_repo(root)?;
    let tree = git_stdout(root, &["rev-parse", "HEAD^{tree}"])?;
    let write_obj = |raw: &str| -> Result<String, Box<dyn std::error::Error>> {
        let mut child = Command::new("git")
            .current_dir(root)
            .args(["hash-object", "-t", "commit", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(raw.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        assert!(out.status.success());
        Ok(String::from_utf8(out.stdout)?.trim().to_owned())
    };
    let c1 = write_obj(&format!(
        "tree {tree}\nparent {base}\nauthor Original Author <> 0 +0000\ncommitter T <t@t> 1700000000 +0000\n\nfeat: epoch empty email\n"
    ))?;
    let c2 = write_obj(&format!(
        "tree {tree}\nparent {c1}\nauthor Utf8 Author <u@t> 1700000001 +0000\ncommitter T <t@t> 1700000001 +0000\nencoding UTF-8\n\nfeat: explicit utf8 header\n"
    ))?;
    assert!(
        Command::new("git")
            .current_dir(root)
            .args(["reset", "-q", "--hard", &c2])
            .output()?
            .status
            .success()
    );
    let res = restack_commits(
        root,
        &RestackOptions {
            base_ref: base.clone(),
            expected_head: Some(c2.clone()),
            expected_branch: Some("main".to_owned()),
            groups: vec![
                RestackGroup {
                    message: String::new(),
                    commits: vec![c1],
                    preserve_original_message: true,
                },
                RestackGroup {
                    message: String::new(),
                    commits: vec![c2],
                    preserve_original_message: true,
                },
            ],
        },
    )?;
    let cat1 = String::from_utf8(
        Command::new("git")
            .current_dir(root)
            .args(["cat-file", "commit", &res.new_commits[0]])
            .output()?
            .stdout,
    )?;
    assert!(
        cat1.lines()
            .any(|l| l == "author Original Author <> 0 +0000"),
        "got:\n{cat1}"
    );
    // Also verify preserve_original_message: false keeps the empty-email author name.
    let reworded = restack_commits(
        root,
        &RestackOptions {
            base_ref: base,
            expected_head: Some(res.new_head),
            expected_branch: Some("main".to_owned()),
            groups: vec![
                RestackGroup {
                    message: "feat: reworded epoch".to_owned(),
                    commits: vec![res.new_commits[0].clone()],
                    preserve_original_message: false,
                },
                RestackGroup {
                    message: String::new(),
                    commits: vec![res.new_commits[1].clone()],
                    preserve_original_message: true,
                },
            ],
        },
    )?;
    let author_name = git_stdout(
        root,
        &["show", "-s", "--format=%an", &reworded.new_commits[0]],
    )?;
    assert_eq!(author_name, "Original Author");
    Ok(())
}

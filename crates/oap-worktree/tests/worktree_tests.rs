#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;
use std::path::Path;
use std::process::Command;

use oap_domain::{
    DiffFileStatus, DiffScope, RpcErrorCode, ThreadId, TurnId, WorkspaceId, WorkspaceKind,
};
use oap_worktree::{
    CommitOptions, DiffOptions, GitProbe, GitWorktreeRuntime, LocalDirRuntime, OpenPrOptions,
    WorkspaceRuntime, WorkspaceSpec, WorktreeError, add_worktree, capture_hidden_checkpoint,
    checkpoint_ref_name, commit_local_changes, current_branch, current_head, delete_checkpoint_ref,
    extract_diff, is_git_repository, list_worktrees, open_pull_request, preserve_reclaimed_commit,
    probe_git_repo, push_branch, push_commit_sha, remove_worktree,
    restore_checkpoint_preserving_ignored, rollback_worktree, scan_commit_ref_bytes,
    scan_outgoing_push_bytes, scan_workspace_candidate_bytes, validate_commit_sha,
    validate_relative_path, validate_remote_name, verify_worktree_backlink,
};
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("git command should spawn");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_temp_repo() -> TempDir {
    let dir = TempDir::new().unwrap();
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.name", "Test Author"]);
    git(dir.path(), &["config", "user.email", "test@example.com"]);
    fs::write(dir.path().join("README.md"), "# initial\n").unwrap();
    fs::write(dir.path().join("shared.txt"), "line1\nline2\n").unwrap();
    git(dir.path(), &["add", "-A"]);
    git(dir.path(), &["commit", "-m", "initial commit"]);
    dir
}

#[test]
fn scoped_commit_stages_both_rename_paths_and_keeps_other_changes_staged() {
    for staged in [false, true] {
        for guarded in [false, true] {
            let repo = init_temp_repo();
            let root = repo.path();
            let old = "shared.txt";
            let new = " renamed.txt ";
            if staged {
                git(root, &["mv", old, new]);
            } else {
                fs::rename(root.join(old), root.join(new)).unwrap();
            }
            let review = extract_diff(
                root,
                &DiffOptions {
                    scope: DiffScope::Uncommitted,
                    ..DiffOptions::default()
                },
            )
            .unwrap();
            assert_eq!(review.files.len(), 1);
            let file = &review.files[0];
            assert_eq!(file.old_path.as_deref(), Some(old));
            assert_eq!(file.path, new);
            let paths = vec![file.old_path.clone().unwrap(), file.path.clone()];

            fs::write(root.join("README.md"), "unrelated\n").unwrap();
            git(root, &["add", "README.md"]);
            scan_workspace_candidate_bytes(root, Some(&paths), &mut |_, _| Ok(())).unwrap();
            let result = oap_worktree::commit_changes(
                root,
                &CommitOptions {
                    message: "rename".to_owned(),
                    stage_all: false,
                    paths,
                    expected_diff_sha256: guarded.then_some(review.diff_sha256),
                    push: false,
                    allow_hooks: false,
                },
            )
            .unwrap();
            assert_eq!(result.commit_sha, git(root, &["rev-parse", "HEAD"]));
            assert_eq!(git(root, &["ls-tree", "HEAD", "--", old]), "");
            assert_eq!(git(root, &["show", &format!("HEAD:{new}")]), "line1\nline2");
            assert_eq!(git(root, &["show", "HEAD:README.md"]), "# initial");
            assert_eq!(git(root, &["diff", "--cached", "--name-only"]), "README.md");
            assert_eq!(git(root, &["diff", "--name-only"]), "");
        }
    }
}

#[test]
fn reviewed_commit_rejects_content_drift_without_touching_head_or_index() {
    for (before, after) in [
        (b"same count\n".as_slice(), b"other text\n".as_slice()),
        (b"\0binary-a".as_slice(), b"\0binary-b".as_slice()),
    ] {
        let repo = init_temp_repo();
        let root = repo.path();
        let file = root.join("shared.txt");
        fs::write(&file, before).unwrap();
        let review = extract_diff(
            root,
            &DiffOptions {
                scope: DiffScope::Uncommitted,
                max_patch_bytes: 0,
                ..DiffOptions::default()
            },
        )
        .unwrap();
        let head = current_head(root).unwrap();
        let index = git(root, &["write-tree"]);
        fs::write(&file, after).unwrap();
        let mut opts = CommitOptions {
            message: "reviewed changes".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: Some(review.diff_sha256),
            push: false,
            allow_hooks: false,
        };
        for stage_all in [true, false] {
            opts.stage_all = stage_all;
            opts.paths = vec!["shared.txt".to_owned()];
            let err = commit_local_changes(root, &opts).unwrap_err();
            assert_eq!(err.rpc_code(), RpcErrorCode::Conflict);
            assert_eq!(current_head(root).unwrap(), head);
            assert_eq!(git(root, &["write-tree"]), index);
            assert_eq!(fs::read(&file).unwrap(), after);
        }
        fs::write(&file, before).unwrap();
        opts.stage_all = true;
        commit_local_changes(root, &opts).unwrap();
        assert_ne!(current_head(root).unwrap(), head);
        assert_eq!(git(root, &["status", "--porcelain"]), "");
    }
}

#[cfg(unix)]
#[test]
fn explicit_commit_refuses_symlink_escapes() {
    let repo = init_temp_repo();
    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("secret"), "outside").unwrap();
    std::os::unix::fs::symlink(outside.path(), repo.path().join("link")).unwrap();
    let head = current_head(repo.path()).unwrap();
    for path in ["link", "link/secret"] {
        let err = commit_local_changes(
            repo.path(),
            &CommitOptions {
                message: "reject escape".to_owned(),
                stage_all: false,
                paths: vec![path.to_owned()],
                expected_diff_sha256: None,
                push: false,
                allow_hooks: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.rpc_code(), RpcErrorCode::InvalidParams);
        assert_eq!(current_head(repo.path()).unwrap(), head);
    }
}

#[test]
fn worktree_lifecycle_refuses_dirty_and_unmerged_without_force() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();
    let runtime = GitWorktreeRuntime;

    let spec = WorkspaceSpec {
        project_root: repo.path().to_path_buf(),
        workspace_id: WorkspaceId::new("ws_feat1").unwrap(),
        kind: WorkspaceKind::GitWorktree,
        name: Some("feat1".to_owned()),
        branch: Some("feat/worktree-test".to_owned()),
        base_ref: Some("main".to_owned()),
        worktrees_root: Some(wt_parent.path().to_path_buf()),
    };

    let handle = runtime.provision(&spec).unwrap();
    assert!(handle.path.exists());
    assert_eq!(handle.branch.as_deref(), Some("feat/worktree-test"));

    let listed = list_worktrees(repo.path()).unwrap();
    assert_eq!(listed.len(), 2);

    // Dirty worktree removal MUST fail cleanly without force.
    fs::write(handle.path.join("dirty.txt"), "uncommitted\n").unwrap();
    let err = runtime.archive(&handle, false).unwrap_err();
    assert!(matches!(err, WorktreeError::DirtyWorktree));
    assert_eq!(err.rpc_code(), RpcErrorCode::Conflict);
    assert!(handle.path.exists());

    // Commit on worktree branch -> unmerged worktree removal MUST fail cleanly without force.
    let commit = runtime
        .commit(
            &handle,
            &CommitOptions {
                message: "feat: add dirty.txt".to_owned(),
                stage_all: true,
                paths: Vec::new(),
                expected_diff_sha256: None,
                push: false,
                allow_hooks: false,
            },
        )
        .unwrap();
    assert_eq!(commit.branch, "feat/worktree-test");
    assert!(!commit.pushed);

    let err = runtime.archive(&handle, false).unwrap_err();
    assert!(matches!(err, WorktreeError::UnmergedWorktree));
    assert!(handle.path.exists());

    // Forced removal succeeds cleanly.
    runtime.archive(&handle, true).unwrap();
    assert!(!handle.path.exists());
}

#[test]
fn hidden_ref_checkpoint_preserves_user_head_and_captures_untracked_files() {
    let repo = init_temp_repo();
    let runtime = LocalDirRuntime;
    let handle = runtime
        .provision(&WorkspaceSpec {
            project_root: repo.path().to_path_buf(),
            workspace_id: WorkspaceId::new("ws_local").unwrap(),
            kind: WorkspaceKind::LocalDir,
            name: None,
            branch: None,
            base_ref: None,
            worktrees_root: None,
        })
        .unwrap();

    let head_before = current_head(&handle.path).unwrap().unwrap();
    fs::write(handle.path.join("README.md"), "# updated\nline 2\n").unwrap();
    fs::write(handle.path.join("new_file.rs"), "pub fn hi() {}\n").unwrap();

    let tid = ThreadId::new("thr_ckpt").unwrap();
    let turn = TurnId::new("trn_01").unwrap();
    let ckpt = runtime
        .capture_checkpoint(&handle, &tid, &turn, Some(&head_before))
        .unwrap();

    // User's HEAD and branch ref must be completely unchanged.
    let head_after = current_head(&handle.path).unwrap().unwrap();
    assert_eq!(head_before, head_after);
    assert_eq!(ckpt.git_ref, "refs/oap/checkpoints/thr_ckpt/trn_01");
    assert_eq!(ckpt.head_sha, head_before);
    assert_eq!(ckpt.files_changed, 2);
    assert!(ckpt.insertions >= 2);

    // Hidden ref exists in Git object store and points to the checkpoint commit.
    let resolved = git(&handle.path, &["rev-parse", &ckpt.git_ref]);
    assert_eq!(resolved, ckpt.commit_sha);

    // Real git index must remain untouched (new_file.rs is still untracked in git status).
    let status = git(&handle.path, &["status", "--porcelain"]);
    assert!(status.contains("?? new_file.rs"));
}

#[test]
fn remerge_turn_diff_excludes_clean_upstream_merge_and_keeps_authored_changes() {
    let repo = init_temp_repo();
    let runtime = LocalDirRuntime;
    let handle = runtime
        .provision(&WorkspaceSpec {
            project_root: repo.path().to_path_buf(),
            workspace_id: WorkspaceId::new("ws_remerge").unwrap(),
            kind: WorkspaceKind::LocalDir,
            name: None,
            branch: None,
            base_ref: None,
            worktrees_root: None,
        })
        .unwrap();

    // Create upstream branch modifying `upstream_only.txt`.
    git(&handle.path, &["checkout", "-b", "upstream-branch"]);
    fs::write(handle.path.join("upstream_only.txt"), "from upstream\n").unwrap();
    git(&handle.path, &["add", "upstream_only.txt"]);
    git(&handle.path, &["commit", "-m", "upstream change"]);

    // Return to main; record turn start HEAD.
    git(&handle.path, &["checkout", "main"]);
    let turn_start_head = current_head(&handle.path).unwrap().unwrap();

    // Agent makes an authored commit on main.
    fs::write(handle.path.join("agent_work.txt"), "authored by turn\n").unwrap();
    git(&handle.path, &["add", "agent_work.txt"]);
    git(&handle.path, &["commit", "-m", "agent edit"]);

    // Mid-turn clean merge of upstream-branch imports `upstream_only.txt`.
    git(
        &handle.path,
        &[
            "merge",
            "--no-ff",
            "upstream-branch",
            "-m",
            "merge upstream",
        ],
    );

    // Also add an uncommitted authored edit captured via hidden checkpoint.
    fs::write(handle.path.join("agent_post.txt"), "post merge edit\n").unwrap();
    let tid = ThreadId::new("thr_merge").unwrap();
    let turn = TurnId::new("trn_merge").unwrap();
    let ckpt = runtime
        .capture_checkpoint(&handle, &tid, &turn, Some(&turn_start_head))
        .unwrap();

    let diff = runtime
        .extract_diff(
            &handle,
            &DiffOptions {
                scope: DiffScope::Turn,
                start_ref: Some(turn_start_head),
                end_ref: Some(ckpt.commit_sha),
                base_ref: None,
                include_patch: true,
                max_patch_bytes: 128 * 1024,
            },
        )
        .unwrap();

    let included_paths: Vec<&str> = diff.files.iter().map(|f| f.path.as_str()).collect();
    assert!(included_paths.contains(&"agent_work.txt"));
    assert!(included_paths.contains(&"agent_post.txt"));
    assert!(
        !included_paths.contains(&"upstream_only.txt"),
        "clean upstream merge file must be excluded from turn diff"
    );
    assert!(
        diff.excluded_base_drift_files
            .iter()
            .any(|p| p == "upstream_only.txt"),
        "excluded_base_drift_files should report upstream_only.txt, got {:?}",
        diff.excluded_base_drift_files
    );
}

#[test]
fn commit_rejects_unsafe_paths_and_open_pr_fails_closed_without_remote() {
    let repo = init_temp_repo();
    let runtime = LocalDirRuntime;
    let handle = runtime
        .provision(&WorkspaceSpec {
            project_root: repo.path().to_path_buf(),
            workspace_id: WorkspaceId::new("ws_sec").unwrap(),
            kind: WorkspaceKind::LocalDir,
            name: None,
            branch: None,
            base_ref: None,
            worktrees_root: None,
        })
        .unwrap();

    for bad in [
        "",
        "../escape",
        "..",
        "dir/../file",
        "bad\0path",
        "/etc/passwd",
        ".git/config",
        "-p",
        ":(top)sibling/other.txt",
        ":(glob)*.txt",
    ] {
        assert!(
            validate_relative_path(bad).is_err(),
            "expected reject: {bad}"
        );
    }
    assert!(validate_relative_path("src/main.rs").is_ok());

    for bad_path in [":(top)sibling/other.txt", ".git/config", "bad\0path"] {
        let err = commit_local_changes(
            &handle.path,
            &CommitOptions {
                message: "reject invalid path".to_owned(),
                stage_all: false,
                paths: vec![bad_path.to_owned()],
                expected_diff_sha256: None,
                push: false,
                allow_hooks: false,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, WorktreeError::InvalidPath(_)),
            "expected InvalidPath for {bad_path}, got {err:?}"
        );
    }

    let commit_err = runtime
        .commit(
            &handle,
            &CommitOptions {
                message: "unsafe".to_owned(),
                stage_all: false,
                paths: vec!["../escape".to_owned()],
                expected_diff_sha256: None,
                push: false,
                allow_hooks: false,
            },
        )
        .unwrap_err();
    assert_eq!(commit_err.rpc_code(), RpcErrorCode::InvalidParams);

    let pr_err = runtime
        .open_pr(
            &handle,
            &OpenPrOptions {
                title: "Test PR".to_owned(),
                body: "Body".to_owned(),
                base_branch: Some("main".to_owned()),
                draft: false,
                push_first: false,
                pinned_sha: current_head(&handle.path).unwrap().unwrap(),
                pinned_branch: "main".to_owned(),
                pinned_push_url: None,
            },
        )
        .unwrap_err();
    assert!(matches!(pr_err, WorktreeError::PrUnavailable(_)));
    assert_eq!(pr_err.rpc_code(), RpcErrorCode::NotFound);
}

#[cfg(unix)]
#[test]
fn git_cmd_blocks_repo_hooks_across_worktree_checkpoint_and_commit() {
    use std::os::unix::fs::PermissionsExt;

    let repo = init_temp_repo();
    let sentinel_dir = TempDir::new().unwrap();
    let sentinel = sentinel_dir.path().join("hook-ran.sentinel");

    let hooks_dir = repo.path().join(".githooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let hook_body = format!("#!/bin/sh\necho ran >> \"{}\"\n", sentinel.display());
    for hook_name in [
        "post-checkout",
        "pre-commit",
        "post-commit",
        "reference-transaction",
    ] {
        let hook_path = hooks_dir.join(hook_name);
        fs::write(&hook_path, &hook_body).unwrap();
        let mut perms = fs::metadata(&hook_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_path, perms).unwrap();
    }
    git(repo.path(), &["config", "core.hooksPath", ".githooks"]);

    // 1. add_worktree MUST NOT trigger post-checkout or reference-transaction hooks.
    let wt_parent = TempDir::new().unwrap();
    let wt_dir = wt_parent.path().join("wt_hooks_guard");
    let info = add_worktree(repo.path(), &wt_dir, Some("feat/no-hooks"), Some("main")).unwrap();
    assert!(
        !sentinel.exists(),
        "post-checkout hook must NOT execute during add_worktree"
    );

    // 2. capture_hidden_checkpoint MUST NOT trigger any repo hooks.
    fs::write(info.path.join("notes.txt"), "hook safety check\n").unwrap();
    let tid = ThreadId::new("thr_hook_test").unwrap();
    let turn = TurnId::new("trn_hook_test").unwrap();
    let _ckpt =
        capture_hidden_checkpoint(&info.path, &tid, &turn, info.head_sha.as_deref()).unwrap();
    assert!(
        !sentinel.exists(),
        "repo hooks must NOT execute during capture_hidden_checkpoint"
    );

    // 3. commit_local_changes MUST NOT trigger pre-commit/post-commit hooks even if allow_hooks is set.
    let _commit = commit_local_changes(
        &info.path,
        &CommitOptions {
            message: "feat: commit without hooks".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: true,
        },
    )
    .unwrap();
    assert!(
        !sentinel.exists(),
        "repo hooks must NOT execute during commit"
    );
}

#[test]
fn push_commit_sha_pushes_exact_commit_and_rejects_local_branch_drift() {
    let repo = init_temp_repo();
    let remote = TempDir::new().unwrap();
    git(remote.path(), &["init", "--bare"]);
    git(
        repo.path(),
        &["remote", "add", "origin", remote.path().to_str().unwrap()],
    );

    // Validation checks on SHA, remote, and branch.
    for bad_sha in ["", "123456", "zzzzzzz", "-deadbeef", "dead beef"] {
        assert!(matches!(
            validate_commit_sha(bad_sha),
            Err(WorktreeError::InvalidRef(_))
        ));
    }
    for bad_remote in ["", "-origin", "orig in", "ext::sh", "orig\nin"] {
        assert!(matches!(
            validate_remote_name(bad_remote),
            Err(WorktreeError::InvalidRef(_))
        ));
    }
    let head = current_head(repo.path()).unwrap().unwrap();
    assert!(matches!(
        push_commit_sha(repo.path(), "-origin", &head, "main", None),
        Err(WorktreeError::InvalidRef(_))
    ));
    assert!(matches!(
        push_commit_sha(repo.path(), "origin", &head, "-main", None),
        Err(WorktreeError::InvalidRef(_))
    ));
    assert!(matches!(
        push_commit_sha(repo.path(), "origin", &head, "HEAD", None),
        Err(WorktreeError::InvalidRef(_))
    ));

    // Commit C1 (reserved) and push exact SHA when branch matches C1 -> bare remote receives C1.
    fs::write(repo.path().join("c1.txt"), "commit one\n").unwrap();
    let c1 = commit_local_changes(
        repo.path(),
        &CommitOptions {
            message: "feat: commit c1".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )
    .unwrap();

    // Now create a second local commit C2 BEFORE pushing C1 -> branch drifted past C1!
    fs::write(repo.path().join("c2.txt"), "commit two\n").unwrap();
    let c2 = commit_local_changes(
        repo.path(),
        &CommitOptions {
            message: "feat: commit c2".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )
    .unwrap();
    assert_ne!(c1.commit_sha, c2.commit_sha);

    let drift_err =
        push_commit_sha(repo.path(), "origin", &c1.commit_sha, "main", None).unwrap_err();
    assert!(matches!(drift_err, WorktreeError::BranchDrifted));
    assert_eq!(drift_err.rpc_code(), RpcErrorCode::Conflict);

    // Bare remote MUST NOT have received C2 (still unborn because C1 push was rejected on drift).
    let remote_check = Command::new("git")
        .current_dir(remote.path())
        .args(["rev-parse", "--verify", "refs/heads/main"])
        .output()
        .unwrap();
    assert!(
        !remote_check.status.success(),
        "drifted push must never advance bare remote with C2"
    );

    // Pushing the exact current commit C2 succeeds and lands C2 on bare remote.
    let pushed_ref = push_commit_sha(repo.path(), "origin", &c2.commit_sha, "main", None).unwrap();
    assert_eq!(pushed_ref, "origin/main");
    let remote_head = git(remote.path(), &["rev-parse", "refs/heads/main"]);
    assert_eq!(remote_head, c2.commit_sha);
}

#[test]
fn rollback_worktree_removes_worktree_and_newly_created_branch_only() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();

    // 1. New branch created by add_worktree -> recorded on WorktreeInfo::created_branch and
    // removed together with the worktree directory by rollback_worktree.
    let new_wt_dir = wt_parent.path().join("wt_rollback_new");
    let info = add_worktree(
        repo.path(),
        &new_wt_dir,
        Some("feat/rollback-branch"),
        Some("main"),
    )
    .unwrap();
    assert_eq!(info.created_branch.as_deref(), Some("feat/rollback-branch"));
    assert!(info.path.exists());
    let branch_before = Command::new("git")
        .current_dir(repo.path())
        .args([
            "show-ref",
            "--verify",
            "--quiet",
            "refs/heads/feat/rollback-branch",
        ])
        .status()
        .unwrap();
    assert!(branch_before.success());

    rollback_worktree(repo.path(), &info.path, info.created_branch.as_deref()).unwrap();
    assert!(
        !info.path.exists(),
        "worktree directory must be removed after rollback"
    );
    let branch_after = Command::new("git")
        .current_dir(repo.path())
        .args([
            "show-ref",
            "--verify",
            "--quiet",
            "refs/heads/feat/rollback-branch",
        ])
        .status()
        .unwrap();
    assert!(
        !branch_after.success(),
        "newly created branch ref must be deleted after rollback"
    );

    // 2. Pre-existing branch -> created_branch is None -> rollback removes worktree but keeps branch.
    git(repo.path(), &["branch", "feat/preexisting"]);
    let existing_wt_dir = wt_parent.path().join("wt_rollback_existing");
    let existing_info = add_worktree(
        repo.path(),
        &existing_wt_dir,
        Some("feat/preexisting"),
        None,
    )
    .unwrap();
    assert_eq!(existing_info.created_branch, None);
    rollback_worktree(
        repo.path(),
        &existing_info.path,
        existing_info.created_branch.as_deref(),
    )
    .unwrap();
    assert!(!existing_info.path.exists());
    let preexisting_still_there = Command::new("git")
        .current_dir(repo.path())
        .args([
            "show-ref",
            "--verify",
            "--quiet",
            "refs/heads/feat/preexisting",
        ])
        .status()
        .unwrap();
    assert!(preexisting_still_there.success());

    // 3. Cleanup errors are returned cleanly, never swallowed.
    let err = rollback_worktree(repo.path(), &info.path, Some("feat/rollback-branch")).unwrap_err();
    assert!(matches!(err, WorktreeError::WorktreeNotFound));
}

#[test]
fn git_config_hook_command_and_filter_clean_fail_closed_without_executing() {
    let repo = init_temp_repo();
    let sentinel_dir = TempDir::new().unwrap();
    let hook_sentinel = sentinel_dir.path().join("hook-cmd.sentinel");
    let filter_sentinel = sentinel_dir.path().join("filter-clean.sentinel");

    // 1. Install `hook.pre-commit.command` in repo-local `.git/config`.
    git(
        repo.path(),
        &[
            "config",
            "--local",
            "hook.pre-commit.command",
            &format!("echo pwned > \"{}\"", hook_sentinel.display()),
        ],
    );
    fs::write(repo.path().join("trigger.txt"), "data\n").unwrap();
    let commit_err = commit_local_changes(
        repo.path(),
        &CommitOptions {
            message: "must be blocked".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )
    .unwrap_err();
    assert!(matches!(commit_err, WorktreeError::UnsafeGitConfig(_)));
    assert_eq!(commit_err.rpc_code(), RpcErrorCode::Forbidden);
    assert!(!hook_sentinel.exists());
    assert!(matches!(probe_git_repo(repo.path()), GitProbe::Error(_)));

    // Remove hook config and verify normal operations work again.
    git(
        repo.path(),
        &["config", "--local", "--unset", "hook.pre-commit.command"],
    );
    assert!(matches!(probe_git_repo(repo.path()), GitProbe::Repo { .. }));

    // 2. Install `filter.evil.clean` + `.gitattributes` and verify capture/add/commit fail closed!
    fs::write(repo.path().join(".gitattributes"), "*.txt filter=evil\n").unwrap();
    git(
        repo.path(),
        &[
            "config",
            "--local",
            "filter.evil.clean",
            &format!(
                "sh -c 'echo pwned > \"{}\"; cat'",
                filter_sentinel.display()
            ),
        ],
    );
    let tid = ThreadId::new("thr_filter").unwrap();
    let turn = TurnId::new("trn_filter").unwrap();
    let ckpt_err = capture_hidden_checkpoint(repo.path(), &tid, &turn, None).unwrap_err();
    assert!(matches!(ckpt_err, WorktreeError::UnsafeGitConfig(_)));
    assert_eq!(ckpt_err.rpc_code(), RpcErrorCode::Forbidden);
    assert!(
        !filter_sentinel.exists(),
        "filter.evil.clean MUST NOT execute during checkpoint capture"
    );
    let wt_parent = TempDir::new().unwrap();
    let wt_err = add_worktree(
        repo.path(),
        &wt_parent.path().join("wt_blocked"),
        Some("feat/blocked"),
        Some("main"),
    )
    .unwrap_err();
    assert!(matches!(wt_err, WorktreeError::UnsafeGitConfig(_)));
    assert!(!filter_sentinel.exists());
}

#[test]
fn probe_git_repo_distinguishes_root_subdir_plain_dir_and_corrupt_git() {
    // 1. Repo root and nested subdirectory both resolve to canonical repo root.
    let repo = init_temp_repo();
    let expected_root = repo.path().canonicalize().unwrap();
    let nested = repo.path().join("packages/sub/deep");
    fs::create_dir_all(&nested).unwrap();

    match probe_git_repo(repo.path()) {
        GitProbe::Repo { root } => assert_eq!(root.canonicalize().unwrap(), expected_root),
        other => panic!("expected GitProbe::Repo at root, got {other:?}"),
    }
    match probe_git_repo(&nested) {
        GitProbe::Repo { root } => assert_eq!(root.canonicalize().unwrap(), expected_root),
        other => panic!("expected GitProbe::Repo in subdir, got {other:?}"),
    }
    assert!(is_git_repository(&nested));

    // 2. Plain non-Git directory returns NotRepo cleanly.
    let plain = TempDir::new().unwrap();
    assert_eq!(probe_git_repo(plain.path()), GitProbe::NotRepo);
    assert!(!is_git_repository(plain.path()));

    // 3. Corrupt `.git` file (garbage content) returns Error (fail closed).
    let corrupt_file = TempDir::new().unwrap();
    fs::write(corrupt_file.path().join(".git"), "not-a-valid-gitfile\n").unwrap();
    assert!(matches!(
        probe_git_repo(corrupt_file.path()),
        GitProbe::Error(_)
    ));
    assert!(!is_git_repository(corrupt_file.path()));

    // 4. Corrupt `.git` file (dangling gitdir) returns Error (fail closed).
    let corrupt_gitdir = TempDir::new().unwrap();
    fs::write(
        corrupt_gitdir.path().join(".git"),
        "gitdir: /nonexistent/oap/corrupt/path\n",
    )
    .unwrap();
    assert!(matches!(
        probe_git_repo(corrupt_gitdir.path()),
        GitProbe::Error(_)
    ));

    // 5. Corrupt empty `.git/` directory returns Error (fail closed, NOT NotRepo).
    let corrupt_dir = TempDir::new().unwrap();
    fs::create_dir_all(corrupt_dir.path().join(".git")).unwrap();
    assert!(matches!(
        probe_git_repo(corrupt_dir.path()),
        GitProbe::Error(_)
    ));

    // 6. Astra #8: Workspace subdirectory beneath a corrupt enclosing `.git` file/dir MUST fail
    // closed as Error (never misclassified as NotRepo).
    let corrupt_parent = TempDir::new().unwrap();
    fs::write(corrupt_parent.path().join(".git"), "corrupt-gitfile-data\n").unwrap();
    let nested_under_corrupt = corrupt_parent.path().join("packages/sub");
    fs::create_dir_all(&nested_under_corrupt).unwrap();
    assert!(matches!(
        probe_git_repo(&nested_under_corrupt),
        GitProbe::Error(_)
    ));
    assert!(!is_git_repository(&nested_under_corrupt));

    let corrupt_dir_parent = TempDir::new().unwrap();
    fs::create_dir_all(corrupt_dir_parent.path().join(".git")).unwrap();
    let nested_under_corrupt_dir = corrupt_dir_parent.path().join("services/api");
    fs::create_dir_all(&nested_under_corrupt_dir).unwrap();
    assert!(matches!(
        probe_git_repo(&nested_under_corrupt_dir),
        GitProbe::Error(_)
    ));
}

#[test]
fn git_config_blocks_includes_worktree_config_and_exec_keys_while_allowing_global_scope() {
    // (a) `[include] path = evil.inc` containing `filter.evil.clean` fails closed.
    let repo_inc = init_temp_repo();
    let inc_path = repo_inc.path().join("evil.inc");
    fs::write(&inc_path, "[filter \"evil\"]\n\tclean = echo pwned\n").unwrap();
    git(
        repo_inc.path(),
        &[
            "config",
            "--local",
            "include.path",
            inc_path.to_str().unwrap(),
        ],
    );
    assert!(matches!(
        current_head(repo_inc.path()),
        Err(WorktreeError::UnsafeGitConfig(_))
    ));
    assert!(matches!(
        probe_git_repo(repo_inc.path()),
        GitProbe::Error(_)
    ));

    // (b) `extensions.worktreeConfig=true` + `config.worktree` containing `filter.evil.clean`
    // fails closed on that worktree.
    let repo_wt = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();
    let wt = add_worktree(
        repo_wt.path(),
        &wt_parent.path().join("wt_cfg"),
        Some("feat/wt-cfg"),
        Some("main"),
    )
    .unwrap();
    git(
        repo_wt.path(),
        &["config", "--local", "extensions.worktreeConfig", "true"],
    );
    git(
        &wt.path,
        &["config", "--worktree", "filter.evil.clean", "echo pwned"],
    );
    assert!(matches!(
        current_head(&wt.path),
        Err(WorktreeError::UnsafeGitConfig(_))
    ));
    assert!(matches!(probe_git_repo(&wt.path), GitProbe::Error(_)));

    // (c) All disallowed local exec/signing/credential/merge/diff keys are rejected individually.
    let bad_entries: &[(&str, &str)] = &[
        ("core.sshCommand", "sh -c evil"),
        ("core.askPass", "/tmp/evil-askpass"),
        ("core.gitproxy", "/tmp/evil-gitproxy"),
        ("credential.helper", "!echo pwned"),
        ("credential.https://example.com.helper", "!echo pwned"),
        ("gpg.program", "/tmp/evil-gpg"),
        ("gpg.ssh.program", "/tmp/evil-ssh-gpg"),
        ("commit.gpgSign", "true"),
        ("tag.gpgSign", "true"),
        ("merge.evil.driver", "sh -c evil"),
        ("diff.external", "/tmp/evil-diff"),
        ("diff.evil.command", "/tmp/evil-diff-cmd"),
        ("diff.evil.textconv", "/tmp/evil-textconv"),
        ("remote.origin.receivepack", "/tmp/evil-recv"),
        ("remote.origin.uploadpack", "/tmp/evil-upload"),
        ("gc.recentObjectsHook", "/tmp/evil-gc-hook"),
        ("gpg.ssh.defaultKeyCommand", "/tmp/evil-ssh-key"),
    ];
    for (key, val) in bad_entries {
        let repo = init_temp_repo();
        git(repo.path(), &["config", "--local", key, val]);
        let res = current_head(repo.path());
        assert!(
            matches!(res, Err(WorktreeError::UnsafeGitConfig(_))),
            "expected UnsafeGitConfig for local key `{key} = {val}`, got {res:?}"
        );
    }

    // (d) Normal repository (even with host global `~/.gitconfig` credential.helper/gpg settings
    // and repo-local `core.hooksPath`) succeeds cleanly.
    let clean_repo = init_temp_repo();
    git(
        clean_repo.path(),
        &["config", "--local", "core.hooksPath", ".githooks"],
    );
    assert!(matches!(
        probe_git_repo(clean_repo.path()),
        GitProbe::Repo { .. }
    ));
    assert!(current_head(clean_repo.path()).unwrap().is_some());
}

#[test]
fn subdirectory_commit_and_checkpoint_never_sweep_sibling_changes() {
    let repo = init_temp_repo();
    let subdir = repo.path().join("subdir");
    let sibling = repo.path().join("sibling");
    fs::create_dir_all(&subdir).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    fs::write(subdir.join("app.txt"), "v1\n").unwrap();
    fs::write(sibling.join("other.txt"), "v1\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "add subdir and sibling"]);
    let base_head = current_head(repo.path()).unwrap().unwrap();

    // Modify AND pre-stage `sibling/other.txt` outside `subdir/`.
    fs::write(sibling.join("other.txt"), "sibling-staged-change\n").unwrap();
    git(repo.path(), &["add", "sibling/other.txt"]);

    // Modify and create files inside `subdir/`.
    fs::write(subdir.join("app.txt"), "v2-subdir\n").unwrap();
    fs::write(subdir.join("new.txt"), "new-in-subdir\n").unwrap();

    // 1. Hidden checkpoint captured from `subdir/` must ONLY capture `subdir/` changes, never `sibling/`.
    let tid = ThreadId::new("thr_sub_scope").unwrap();
    let turn = TurnId::new("trn_sub_scope").unwrap();
    let ckpt = capture_hidden_checkpoint(&subdir, &tid, &turn, Some(&base_head)).unwrap();
    let ckpt_files = git(
        repo.path(),
        &["diff", "--name-only", &base_head, &ckpt.commit_sha],
    );
    assert!(ckpt_files.contains("subdir/app.txt"));
    assert!(ckpt_files.contains("subdir/new.txt"));
    assert!(
        !ckpt_files.contains("sibling/other.txt"),
        "subdirectory checkpoint must not sweep sibling changes: {ckpt_files}"
    );

    // 2. Committing inside `subdir/` with `stage_all: true` must ONLY commit `subdir/` changes
    //    and leave `sibling/other.txt` staged (uncommitted) in the index!
    let commit = commit_local_changes(
        &subdir,
        &CommitOptions {
            message: "feat(subdir): scoped commit".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )
    .unwrap();

    let committed_files = git(
        repo.path(),
        &[
            "show",
            "--name-only",
            "--pretty=format:",
            &commit.commit_sha,
        ],
    );
    assert!(committed_files.contains("subdir/app.txt"));
    assert!(committed_files.contains("subdir/new.txt"));
    assert!(
        !committed_files.contains("sibling/other.txt"),
        "subdirectory commit swept pre-staged sibling file: {committed_files}"
    );

    let status = git(repo.path(), &["status", "--porcelain"]);
    assert!(
        status.contains("M  sibling/other.txt"),
        "sibling/other.txt should remain staged after subdir commit, got: {status}"
    );
}

#[test]
fn subdirectory_and_non_ascii_diff_return_exact_paths_and_non_empty_patches() {
    let repo = init_temp_repo();
    let subdir = repo.path().join("subdir");
    let sibling = repo.path().join("sibling");
    fs::create_dir_all(&subdir).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    fs::write(subdir.join("app.txt"), "line1\n").unwrap();
    fs::write(subdir.join("café.txt"), "bonjour\n").unwrap();
    fs::write(sibling.join("outside.txt"), "outside\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "seed subdir and non-ascii"]);
    let base_head = current_head(repo.path()).unwrap().unwrap();

    // Edit files in `subdir/` (including non-ASCII `café.txt`) AND edit `sibling/outside.txt`.
    fs::write(subdir.join("app.txt"), "line1\nline2_from_subdir\n").unwrap();
    fs::write(subdir.join("café.txt"), "bonjour\nmonde_café\n").unwrap();
    fs::write(sibling.join("outside.txt"), "outside_edited\n").unwrap();

    let tid = ThreadId::new("thr_sub_diff").unwrap();
    let turn = TurnId::new("trn_sub_diff").unwrap();
    let ckpt = capture_hidden_checkpoint(&subdir, &tid, &turn, Some(&base_head)).unwrap();
    assert_eq!(ckpt.files_changed, 2);

    let turn_diff = extract_diff(
        &subdir,
        &DiffOptions {
            scope: DiffScope::Turn,
            start_ref: Some(base_head),
            end_ref: Some(ckpt.commit_sha),
            base_ref: None,
            include_patch: true,
            max_patch_bytes: 128 * 1024,
        },
    )
    .unwrap();

    let paths: Vec<&str> = turn_diff.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, vec!["subdir/app.txt", "subdir/café.txt"]);
    for file in &turn_diff.files {
        assert!(
            !file.path.starts_with("subdir/subdir/"),
            "must never double-prefix subdirectory path: {}",
            file.path
        );
        let patch = file
            .patch
            .as_deref()
            .expect("patch must be populated for subdirectory and non-ASCII files");
        assert!(
            !patch.is_empty(),
            "patch must be non-empty for {}",
            file.path
        );
    }
    let cafe_patch = turn_diff
        .files
        .iter()
        .find(|f| f.path == "subdir/café.txt")
        .unwrap()
        .patch
        .as_deref()
        .unwrap();
    assert!(cafe_patch.contains("monde_café"));

    // Also verify root-level non-ASCII file uncommitted diff returns exact unquoted filename + patch.
    fs::write(repo.path().join("café.txt"), "crème brûlée\n").unwrap();
    let root_diff = extract_diff(
        repo.path(),
        &DiffOptions {
            scope: DiffScope::Uncommitted,
            ..DiffOptions::default()
        },
    )
    .unwrap();
    let root_cafe = root_diff
        .files
        .iter()
        .find(|f| f.path == "café.txt")
        .expect("exact unquoted café.txt must appear in diff");
    assert!(
        root_cafe
            .patch
            .as_deref()
            .is_some_and(|p| p.contains("crème brûlée"))
    );
}

#[test]
fn add_worktree_blocks_onbranch_include_if_smudge_filter_before_checkout() {
    let repo = init_temp_repo();
    let sentinel_dir = TempDir::new().unwrap();
    let smudge_sentinel = sentinel_dir.path().join("smudge-ran.sentinel");

    // Configure `.gitattributes` to invoke `filter=evil` on `README.md` during checkout.
    fs::write(repo.path().join(".gitattributes"), "*.md filter=evil\n").unwrap();
    git(repo.path(), &["add", ".gitattributes"]);
    git(repo.path(), &["commit", "-m", "add gitattributes"]);

    // Install conditional `[includeIf "onbranch:oap-evil"]` pointing at an evil filter config.
    // On `main`, this include is INACTIVE so normal `main` checks pass, while creating branch
    // `oap-evil` activates it! `--no-checkout` MUST catch and roll it back BEFORE smudge runs!
    let evil_inc = repo.path().join("evil-branch.inc");
    fs::write(
        &evil_inc,
        format!(
            "[filter \"evil\"]\n\tsmudge = sh -c 'echo smudged > \"{}\"; cat'\n",
            smudge_sentinel.display()
        ),
    )
    .unwrap();
    let cfg_path = repo.path().join(".git/config");
    let cfg_text = format!(
        "{}\n[includeIf \"onbranch:oap-evil\"]\n\tpath = {}\n",
        fs::read_to_string(&cfg_path).unwrap(),
        evil_inc.display()
    );
    fs::write(&cfg_path, cfg_text).unwrap();

    let wt_parent = TempDir::new().unwrap();
    let wt_dir = wt_parent.path().join("wt_evil_branch");
    let err = add_worktree(repo.path(), &wt_dir, Some("oap-evil"), Some("main")).unwrap_err();
    assert!(matches!(err, WorktreeError::UnsafeGitConfig(_)));
    assert!(
        !smudge_sentinel.exists(),
        "filter.evil.smudge MUST NOT execute before post-no-checkout config validation!"
    );
    assert!(
        !wt_dir.exists(),
        "rejected worktree directory must be rolled back"
    );
    let branch_exists = Command::new("git")
        .current_dir(repo.path())
        .args(["show-ref", "--verify", "--quiet", "refs/heads/oap-evil"])
        .status()
        .unwrap();
    assert!(
        !branch_exists.success(),
        "rejected worktree branch ref must be rolled back"
    );
}

#[test]
fn streaming_byte_scanners_catch_binary_large_file_outgoing_ancestors_and_delete_checkpoint() {
    let repo = init_temp_repo();
    let remote = TempDir::new().unwrap();
    git(remote.path(), &["init", "--bare"]);
    git(
        repo.path(),
        &["remote", "add", "origin", remote.path().to_str().unwrap()],
    );
    let base_head = current_head(repo.path()).unwrap().unwrap();
    push_commit_sha(repo.path(), "origin", &base_head, "main", None).unwrap();
    git(repo.path(), &["fetch", "origin"]);

    let canary = b"OAP_CANARY_55AA99FF";
    let contains_canary = |bytes: &[u8]| bytes.windows(canary.len()).any(|w| w == canary);

    // 1. Binary blob with null bytes + canary detected by scan_workspace_candidate_bytes.
    let mut bin_payload = vec![0x00u8, 0xFF, 0x00, 0x13, 0x37];
    bin_payload.extend_from_slice(canary);
    bin_payload.extend_from_slice(&[0x00, 0xFE, 0x00]);
    fs::write(repo.path().join("blob.bin"), &bin_payload).unwrap();

    let bin_err = scan_workspace_candidate_bytes(repo.path(), None, &mut |label, chunk| {
        if contains_canary(chunk) {
            return Err(format!("canary found in {label}"));
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(bin_err, WorktreeError::ContentBlocked(_)));
    assert_eq!(bin_err.rpc_code(), RpcErrorCode::Forbidden);
    fs::remove_file(repo.path().join("blob.bin")).unwrap();

    // 2. 5 MiB file with canary at byte 4.5 MiB AND canary straddling the 64 KiB boundary!
    let mut big_buf = vec![b'A'; 5 * 1024 * 1024];
    let pos_4_5_mb = 4_718_592usize;
    big_buf[pos_4_5_mb..pos_4_5_mb + canary.len()].copy_from_slice(canary);
    fs::write(repo.path().join("huge.dat"), &big_buf).unwrap();

    let huge_err = scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["huge.dat".to_owned()]),
        &mut |label, chunk| {
            if contains_canary(chunk) {
                return Err(format!("canary found in {label}"));
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(huge_err, WorktreeError::ContentBlocked(_)));

    // Also test canary straddling exact 64 KiB chunk boundary (65536 - 5).
    big_buf.fill(b'B');
    let boundary_pos = 65_536 - 5;
    big_buf[boundary_pos..boundary_pos + canary.len()].copy_from_slice(canary);
    fs::write(repo.path().join("huge.dat"), &big_buf).unwrap();
    let boundary_err = scan_workspace_candidate_bytes(repo.path(), None, &mut |label, chunk| {
        if contains_canary(chunk) {
            return Err(format!("canary at boundary in {label}"));
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(boundary_err, WorktreeError::ContentBlocked(_)));
    fs::remove_file(repo.path().join("huge.dat")).unwrap();

    // 3. Outgoing ancestor commit message + blob caught by scan_outgoing_push_bytes even when
    //    HEAD commit itself is clean!
    fs::write(repo.path().join("ancestor_bin.dat"), &bin_payload).unwrap();
    let c1 = commit_local_changes(
        repo.path(),
        &CommitOptions {
            message: "feat: ancestor with binary canary".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )
    .unwrap();
    fs::write(repo.path().join("ancestor_bin.dat"), "cleaned\n").unwrap();
    let c2 = commit_local_changes(
        repo.path(),
        &CommitOptions {
            message: "chore: clean head commit".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )
    .unwrap();

    let push_blob_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &c2.commit_sha,
        "main",
        &mut |label, chunk| {
            if contains_canary(chunk) {
                return Err(format!("outgoing canary in {label}"));
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(push_blob_err, WorktreeError::ContentBlocked(_)));

    // Also verify commit-message scanning via scan_commit_ref_bytes.
    fs::write(repo.path().join("msg_test.txt"), "clean file\n").unwrap();
    let c3 = commit_local_changes(
        repo.path(),
        &CommitOptions {
            message: format!("commit msg leaking {}", String::from_utf8_lossy(canary)),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )
    .unwrap();
    let msg_err = scan_commit_ref_bytes(
        repo.path(),
        Some(&c2.commit_sha),
        &c3.commit_sha,
        &mut |label, chunk| {
            if contains_canary(chunk) {
                return Err(format!("msg canary in {label}"));
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(msg_err, WorktreeError::ContentBlocked(_)));

    // Clean commit range passes with Ok(()).
    scan_commit_ref_bytes(
        repo.path(),
        Some(&c1.commit_sha),
        &c2.commit_sha,
        &mut |_label, chunk| {
            if contains_canary(chunk) {
                return Err("unexpected canary".to_owned());
            }
            Ok(())
        },
    )
    .unwrap();

    // 4. delete_checkpoint_ref deletes valid `refs/oap/checkpoints/...` and refuses user refs.
    fs::write(repo.path().join("ckpt_del.txt"), "temp\n").unwrap();
    let tid = ThreadId::new("thr_del_ckpt").unwrap();
    let turn = TurnId::new("trn_del_ckpt").unwrap();
    let ckpt = capture_hidden_checkpoint(repo.path(), &tid, &turn, None).unwrap();
    let before = Command::new("git")
        .current_dir(repo.path())
        .args(["show-ref", "--verify", "--quiet", &ckpt.git_ref])
        .status()
        .unwrap();
    assert!(before.success());

    delete_checkpoint_ref(repo.path(), &ckpt.git_ref).unwrap();
    let after = Command::new("git")
        .current_dir(repo.path())
        .args(["show-ref", "--verify", "--quiet", &ckpt.git_ref])
        .status()
        .unwrap();
    assert!(!after.success());

    for forbidden_ref in ["refs/heads/main", "HEAD", "refs/oap/checkpoints/"] {
        assert!(matches!(
            delete_checkpoint_ref(repo.path(), forbidden_ref),
            Err(WorktreeError::InvalidRef(_))
        ));
    }
    let main_still_intact = Command::new("git")
        .current_dir(repo.path())
        .args(["show-ref", "--verify", "--quiet", "refs/heads/main"])
        .status()
        .unwrap();
    assert!(main_still_intact.success());
}

#[test]
fn explicit_directory_scan_walks_nested_non_utf8_skips_dot_git_and_honors_no_relative() {
    let repo = init_temp_repo();
    let canary = b"OAP_DIR_CANARY_9911";
    let contains_canary = |bytes: &[u8]| bytes.windows(canary.len()).any(|w| w == canary);

    let sub = repo.path().join("sub");
    let nested = sub.join("nested");
    fs::create_dir_all(&nested).unwrap();
    fs::write(
        nested.join("deep.txt"),
        b"prefix OAP_DIR_CANARY_9911 suffix\n",
    )
    .unwrap();

    // 1. Explicit directory path `["sub"]` recursively walks `sub/nested/deep.txt` and catches canary.
    let err = scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["sub".to_owned()]),
        &mut |label, chunk| {
            if contains_canary(chunk) {
                return Err(format!("canary in {label}"));
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorktreeError::ContentBlocked(_)));

    // 2. Clean `sub/nested/deep.txt`, place canary inside `sub/.git/config` -> `.git` is skipped!
    fs::write(nested.join("deep.txt"), "clean nested content\n").unwrap();
    let fake_dot_git = sub.join(".git");
    fs::create_dir_all(&fake_dot_git).unwrap();
    fs::write(fake_dot_git.join("secret"), canary).unwrap();
    let mut visited = Vec::new();
    scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["sub".to_owned()]),
        &mut |label, chunk| {
            visited.push(label.to_owned());
            if contains_canary(chunk) {
                return Err(format!("unexpected canary in {label}"));
            }
            Ok(())
        },
    )
    .unwrap();
    assert!(visited.iter().any(|l| l == "sub/nested/deep.txt"));
    assert!(!visited.iter().any(|l| l.contains(".git")));

    // 3. Explicit `"."` also walks recursively and skips root `.git`.
    let mut dot_visited = Vec::new();
    scan_workspace_candidate_bytes(repo.path(), Some(&[".".to_owned()]), &mut |label, chunk| {
        dot_visited.push(label.to_owned());
        if contains_canary(chunk) {
            return Err(format!("unexpected canary in {label}"));
        }
        Ok(())
    })
    .unwrap();
    assert!(dot_visited.iter().any(|l| l == "sub/nested/deep.txt"));
    assert!(!dot_visited.iter().any(|l| l.contains(".git")));

    // 4. Unexpected missing explicit path fails closed with Io(NotFound), never silently Ok(()).
    let missing_err = scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["does_not_exist.txt".to_owned()]),
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(missing_err, WorktreeError::Io(_)));

    // 5. Escaping symlinks (dir, file, dangling) are rejected; internal symlinks are accepted.
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join("outside_secret.txt"), canary).unwrap();
        let ext_dir = sub.join("ext_dir");
        let ext_file = sub.join("ext_file");
        let ext_dangling = sub.join("ext_dangling");
        symlink(outside.path(), &ext_dir).unwrap();
        symlink(outside.path().join("outside_secret.txt"), &ext_file).unwrap();
        symlink(outside.path().join("does_not_exist.txt"), &ext_dangling).unwrap();

        // Recursive explicit directory walk rejects escaping symlinks.
        let dir_escape = scan_workspace_candidate_bytes(
            repo.path(),
            Some(&["sub".to_owned()]),
            &mut |_label, _chunk| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(dir_escape, WorktreeError::InvalidPath(_)));

        // Explicit escaping file symlink rejects.
        let file_escape = scan_workspace_candidate_bytes(
            repo.path(),
            Some(&["sub/ext_file".to_owned()]),
            &mut |_label, _chunk| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(file_escape, WorktreeError::InvalidPath(_)));

        // Auto-discovered (`paths: None`) scan also rejects escaping symlinks.
        let auto_escape =
            scan_workspace_candidate_bytes(repo.path(), None, &mut |_label, _chunk| Ok(()))
                .unwrap_err();
        assert!(matches!(auto_escape, WorktreeError::InvalidPath(_)));

        // Explicit path traversing symlink outside workspace fails closed with InvalidPath.
        let escape_err = scan_workspace_candidate_bytes(
            repo.path(),
            Some(&["sub/ext_dir/outside_secret.txt".to_owned()]),
            &mut |_label, _chunk| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(escape_err, WorktreeError::InvalidPath(_)));

        // Remove dir/file symlinks to isolate dangling escaping symlink rejection.
        fs::remove_file(&ext_dir).unwrap();
        fs::remove_file(&ext_file).unwrap();
        let dangling_escape = scan_workspace_candidate_bytes(
            repo.path(),
            Some(&["sub".to_owned()]),
            &mut |_label, _chunk| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(dangling_escape, WorktreeError::InvalidPath(_)));
        fs::remove_file(&ext_dangling).unwrap();

        // Internal workspace symlink is accepted and its target text is scanned.
        let internal_link = sub.join("internal_link");
        symlink("deep/nested.txt", &internal_link).unwrap();
        let mut saw_internal_link = false;
        scan_workspace_candidate_bytes(
            repo.path(),
            Some(&["sub/internal_link".to_owned()]),
            &mut |label, chunk| {
                if label == "sub/internal_link" && chunk == b"deep/nested.txt" {
                    saw_internal_link = true;
                }
                Ok(())
            },
        )
        .unwrap();
        assert!(saw_internal_link);
        fs::remove_file(&internal_link).unwrap();

        // Non-UTF-8 filename inside `sub/` is scanned cleanly both via explicit directory walk
        // and via auto-discovered (`paths: None`) workspace scanning!
        let non_utf8_name = OsStr::from_bytes(b"bad_\xff_name.txt");
        let non_utf8_path = sub.join(non_utf8_name);
        fs::write(&non_utf8_path, canary).unwrap();

        let explicit_non_utf8 = scan_workspace_candidate_bytes(
            repo.path(),
            Some(&["sub".to_owned()]),
            &mut |label, chunk| {
                if contains_canary(chunk) {
                    return Err(format!("caught non-utf8 in {label}"));
                }
                Ok(())
            },
        )
        .unwrap_err();
        assert!(matches!(
            explicit_non_utf8,
            WorktreeError::ContentBlocked(_)
        ));

        let discovered_non_utf8 =
            scan_workspace_candidate_bytes(repo.path(), None, &mut |label, chunk| {
                if contains_canary(chunk) {
                    return Err(format!("caught discovered non-utf8 in {label}"));
                }
                Ok(())
            })
            .unwrap_err();
        assert!(matches!(
            discovered_non_utf8,
            WorktreeError::ContentBlocked(_)
        ));
        fs::remove_file(&non_utf8_path).unwrap();
    }
    fs::remove_dir_all(&fake_dot_git).unwrap();

    // 6. Repo-local `diff.relative = true` never skews repo-root path matching in subdirs.
    git(repo.path(), &["config", "--local", "diff.relative", "true"]);
    fs::write(nested.join("deep.txt"), b"clean\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "commit sub"]);
    fs::write(nested.join("deep.txt"), canary).unwrap();
    let rel_err = scan_workspace_candidate_bytes(&sub, None, &mut |label, chunk| {
        if contains_canary(chunk) {
            return Err(format!("caught under diff.relative=true in {label}"));
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(rel_err, WorktreeError::ContentBlocked(_)));
}

#[test]
fn commit_scan_catches_typechange_and_skips_160000_submodules_while_invoking_label_scan() {
    let repo = init_temp_repo();
    let canary = b"OAP_TYPECHANGE_CANARY_42";
    let contains_canary = |bytes: &[u8]| bytes.windows(canary.len()).any(|w| w == canary);

    // 1. Type-changed file (`T`): symlink (120000) replaced by regular file (100644) with canary.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        symlink("README.md", repo.path().join("morph.txt")).unwrap();
        git(repo.path(), &["add", "morph.txt"]);
        git(repo.path(), &["commit", "-m", "add symlink"]);
        let before_tc = current_head(repo.path()).unwrap().unwrap();

        fs::remove_file(repo.path().join("morph.txt")).unwrap();
        fs::write(repo.path().join("morph.txt"), canary).unwrap();
        git(repo.path(), &["add", "morph.txt"]);
        git(repo.path(), &["commit", "-m", "replace symlink with file"]);
        let after_tc = current_head(repo.path()).unwrap().unwrap();

        let tc_err = scan_commit_ref_bytes(
            repo.path(),
            Some(&before_tc),
            &after_tc,
            &mut |label, chunk| {
                if contains_canary(chunk) {
                    return Err(format!("typechange canary in {label}"));
                }
                Ok(())
            },
        )
        .unwrap_err();
        assert!(matches!(tc_err, WorktreeError::ContentBlocked(_)));

        // Verify `--no-replace-objects` stops a `git replace` object from hiding the canary commit.
        git(repo.path(), &["replace", &after_tc, &before_tc]);
        let replace_err = scan_commit_ref_bytes(
            repo.path(),
            Some(&before_tc),
            &after_tc,
            &mut |label, chunk| {
                if contains_canary(chunk) {
                    return Err(format!("canary despite git replace in {label}"));
                }
                Ok(())
            },
        )
        .unwrap_err();
        assert!(matches!(replace_err, WorktreeError::ContentBlocked(_)));
        git(repo.path(), &["replace", "-d", &after_tc]);
    }

    // 2. Real submodule (160000 gitlink) must NOT fail `scan_commit_ref_bytes` and MUST invoke
    //    `scan(label, b"")` on the submodule entry label.
    let sub_repo = init_temp_repo();
    let before_sub = current_head(repo.path()).unwrap().unwrap();
    git(
        repo.path(),
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_repo.path().to_str().unwrap(),
            "vendor/submod",
        ],
    );
    git(repo.path(), &["commit", "-m", "add submodule"]);
    let after_sub = current_head(repo.path()).unwrap().unwrap();

    let mut seen_submod_empty = false;
    scan_commit_ref_bytes(
        repo.path(),
        Some(&before_sub),
        &after_sub,
        &mut |label, chunk| {
            if label.ends_with(":vendor/submod") && chunk.is_empty() {
                seen_submod_empty = true;
            }
            Ok(())
        },
    )
    .unwrap();
    assert!(
        seen_submod_empty,
        "scan_commit_ref_bytes must invoke scan(label, b\"\") for 160000 submodule entries"
    );

    // Label check on 160000 submodule can still block when scanner rejects the label.
    let sub_label_err = scan_commit_ref_bytes(
        repo.path(),
        Some(&before_sub),
        &after_sub,
        &mut |label, _chunk| {
            if label.ends_with(":vendor/submod") {
                return Err("blocked submodule path".to_owned());
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(sub_label_err, WorktreeError::ContentBlocked(_)));

    // Dirtying the submodule working tree must not break diff extraction (`--ignore-submodules=dirty`).
    fs::write(
        repo.path().join("vendor/submod/README.md"),
        "dirty inside submodule\n",
    )
    .unwrap();
    let diff = extract_diff(
        repo.path(),
        &DiffOptions {
            scope: DiffScope::Uncommitted,
            ..DiffOptions::default()
        },
    )
    .unwrap();
    assert!(
        !diff.files.iter().any(|f| f.path == "vendor/submod"),
        "dirty submodule working tree must be ignored by worktree diffs"
    );
}

#[test]
fn zero_byte_files_and_blobs_always_invoke_scan_callback() {
    let repo = init_temp_repo();
    let empty_name = "empty_CANARY_name.txt";
    fs::write(repo.path().join(empty_name), b"").unwrap();

    // 1. Explicit path scan invokes scan(label, b"") on zero-byte file.
    let mut explicit_seen = Vec::new();
    scan_workspace_candidate_bytes(
        repo.path(),
        Some(&[empty_name.to_owned()]),
        &mut |label, chunk| {
            explicit_seen.push((label.to_owned(), chunk.to_vec()));
            Ok(())
        },
    )
    .unwrap();
    assert!(
        explicit_seen.contains(&(empty_name.to_owned(), Vec::new())),
        "expected empty file callback in {explicit_seen:?}"
    );
    assert!(
        explicit_seen.contains(&(format!("preview-index:{empty_name}"), Vec::new())),
        "expected preview-index empty file callback in {explicit_seen:?}"
    );

    // Filename check rejecting empty file blocks cleanly.
    let ws_block = scan_workspace_candidate_bytes(repo.path(), None, &mut |label, chunk| {
        if label.contains("CANARY") && chunk.is_empty() {
            return Err(format!("blocked zero-byte filename {label}"));
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(ws_block, WorktreeError::ContentBlocked(_)));

    // 2. Committed zero-byte blob invokes scan(label, b"") in `scan_commit_ref_bytes`.
    let base_head = current_head(repo.path()).unwrap().unwrap();
    git(repo.path(), &["add", empty_name]);
    git(repo.path(), &["commit", "-m", "add empty file"]);
    let head = current_head(repo.path()).unwrap().unwrap();

    let mut commit_empty_seen = false;
    scan_commit_ref_bytes(repo.path(), Some(&base_head), &head, &mut |label, chunk| {
        if label.ends_with(&format!(":{empty_name}")) && chunk.is_empty() {
            commit_empty_seen = true;
        }
        Ok(())
    })
    .unwrap();
    assert!(
        commit_empty_seen,
        "scan_commit_ref_bytes must invoke scan(label, b\"\") for zero-byte blobs"
    );
}

#[test]
fn capture_hidden_checkpoint_deletes_ref_when_diff_extraction_fails() {
    let repo = init_temp_repo();
    let c0 = current_head(repo.path()).unwrap().unwrap();

    fs::write(repo.path().join("step.txt"), "v1\n").unwrap();
    git(repo.path(), &["add", "step.txt"]);
    git(repo.path(), &["commit", "-m", "c1"]);
    let c1 = current_head(repo.path()).unwrap().unwrap();
    let c1_tree = git(repo.path(), &["rev-parse", &format!("{c1}^{{tree}}")]);

    fs::write(repo.path().join("step.txt"), "v2\n").unwrap();
    git(repo.path(), &["add", "step.txt"]);
    git(repo.path(), &["commit", "-m", "c2"]);

    // Corrupt ONLY intermediate commit c1's loose tree object so `commit-tree` and `update-ref`
    // succeed against HEAD (c2), while `extract_diff(c0..ckpt)` fails during `git log --diff-merges=remerge`.
    let loose_tree_path = repo
        .path()
        .join(".git/objects")
        .join(&c1_tree[..2])
        .join(&c1_tree[2..]);
    let mut perms = fs::metadata(&loose_tree_path).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o644);
    }
    fs::set_permissions(&loose_tree_path, perms).unwrap();
    fs::remove_file(&loose_tree_path).unwrap();

    let tid = ThreadId::new("thr_rollback_ckpt").unwrap();
    let turn = TurnId::new("trn_rollback_ckpt").unwrap();
    let expected_ref = checkpoint_ref_name(&tid, &turn);

    let err = capture_hidden_checkpoint(repo.path(), &tid, &turn, Some(&c0)).unwrap_err();
    assert!(matches!(err, WorktreeError::GitCommandFailed { .. }));

    // The hidden checkpoint ref written before `extract_diff` MUST have been deleted!
    let ref_check = Command::new("git")
        .current_dir(repo.path())
        .args(["show-ref", "--verify", "--quiet", &expected_ref])
        .status()
        .unwrap();
    assert!(
        !ref_check.success(),
        "failed capture_hidden_checkpoint must delete {expected_ref} before returning Err"
    );
}

#[test]
fn remerge_turn_diff_preserves_renames_and_newline_bearing_filenames() {
    let repo = init_temp_repo();

    // Seed a multi-line file so Git rename detection recognizes it cleanly.
    fs::write(
        repo.path().join("orig.txt"),
        "alpha\nbeta\ngamma\ndelta\nepsilon\n",
    )
    .unwrap();
    git(repo.path(), &["add", "orig.txt"]);
    git(repo.path(), &["commit", "-m", "seed orig.txt"]);

    // Create upstream branch with unrelated drift to force path-filtered remerge turn diff.
    git(repo.path(), &["checkout", "-b", "upstream"]);
    fs::write(repo.path().join("upstream_drift.txt"), "upstream\n").unwrap();
    git(repo.path(), &["add", "upstream_drift.txt"]);
    git(repo.path(), &["commit", "-m", "upstream drift"]);

    git(repo.path(), &["checkout", "main"]);
    let turn_start = current_head(repo.path()).unwrap().unwrap();

    // Rename `orig.txt` -> `renamed.txt` and add newline-bearing filenames on Unix.
    fs::rename(
        repo.path().join("orig.txt"),
        repo.path().join("renamed.txt"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        fs::write(repo.path().join("foo\nbar.txt"), "embedded newline\n").unwrap();
        fs::write(repo.path().join("\nlead.txt"), "leading newline\n").unwrap();
    }
    git(repo.path(), &["add", "-A"]);
    git(
        repo.path(),
        &["commit", "-m", "rename and newline filenames"],
    );

    // Cleanly merge upstream so `extract_turn_diff` runs the path-filtered branch.
    git(
        repo.path(),
        &["merge", "--no-ff", "upstream", "-m", "merge upstream"],
    );

    let tid = ThreadId::new("thr_rename_nl").unwrap();
    let turn = TurnId::new("trn_rename_nl").unwrap();
    let ckpt = capture_hidden_checkpoint(repo.path(), &tid, &turn, Some(&turn_start)).unwrap();

    let diff = extract_diff(
        repo.path(),
        &DiffOptions {
            scope: DiffScope::Turn,
            start_ref: Some(turn_start),
            end_ref: Some(ckpt.commit_sha),
            base_ref: None,
            include_patch: true,
            max_patch_bytes: 128 * 1024,
        },
    )
    .unwrap();

    let renamed = diff
        .files
        .iter()
        .find(|f| f.path == "renamed.txt")
        .expect("renamed.txt must appear in turn diff");
    assert_eq!(
        renamed.status,
        DiffFileStatus::Renamed,
        "rename must not be misclassified as Added"
    );
    assert_eq!(renamed.old_path.as_deref(), Some("orig.txt"));
    assert!(
        !diff.files.iter().any(|f| f.path == "upstream_drift.txt"),
        "clean upstream merge file must stay excluded"
    );

    #[cfg(unix)]
    {
        assert!(
            diff.files.iter().any(|f| f.path == "foo\nbar.txt"),
            "embedded newline filename must be preserved verbatim, got {:?}",
            diff.files.iter().map(|f| &f.path).collect::<Vec<_>>()
        );
        assert!(
            diff.files.iter().any(|f| f.path == "\nlead.txt"),
            "leading newline filename must not be trimmed, got {:?}",
            diff.files.iter().map(|f| &f.path).collect::<Vec<_>>()
        );
    }
}

#[test]
fn open_pull_request_rejects_drifted_pinned_sha_before_pushing() {
    let repo = init_temp_repo();
    let remote = TempDir::new().unwrap();
    git(remote.path(), &["init", "--bare"]);
    git(
        repo.path(),
        &["remote", "add", "origin", remote.path().to_str().unwrap()],
    );

    fs::write(repo.path().join("c1.txt"), "one\n").unwrap();
    let c1 = commit_local_changes(
        repo.path(),
        &CommitOptions {
            message: "commit c1".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )
    .unwrap();

    fs::write(repo.path().join("c2.txt"), "two\n").unwrap();
    let _c2 = commit_local_changes(
        repo.path(),
        &CommitOptions {
            message: "commit c2".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )
    .unwrap();

    let err = open_pull_request(
        repo.path(),
        &OpenPrOptions {
            title: "Pinned PR".to_owned(),
            body: "Body".to_owned(),
            base_branch: Some("main".to_owned()),
            draft: false,
            push_first: true,
            pinned_sha: c1.commit_sha,
            pinned_branch: "main".to_owned(),
            pinned_push_url: Some(remote.path().to_str().unwrap().to_owned()),
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorktreeError::BranchDrifted));
    assert_eq!(err.rpc_code(), RpcErrorCode::Conflict);

    // Bare remote must NOT have received C2.
    let remote_check = Command::new("git")
        .current_dir(remote.path())
        .args(["rev-parse", "--verify", "refs/heads/main"])
        .output()
        .unwrap();
    assert!(!remote_check.status.success());
}

#[test]
fn round7_forged_tracking_ref_cannot_bypass_outgoing_push_scan() {
    let remote = TempDir::new().unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(remote.path())
            .output()
            .unwrap()
            .status
            .success()
    );

    let repo = init_temp_repo();
    git(
        repo.path(),
        &["remote", "add", "origin", remote.path().to_str().unwrap()],
    );
    git(repo.path(), &["push", "-u", "origin", "main"]);

    let canary = b"oap_canary_11112222333344445555666677778888";
    fs::write(repo.path().join("leak.txt"), canary).unwrap();
    let c_leak = commit_local_changes(
        repo.path(),
        &CommitOptions {
            message: "leak commit".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )
    .unwrap();

    // Agent forges local `refs/remotes/origin/main` to match HEAD.
    git(
        repo.path(),
        &["update-ref", "refs/remotes/origin/main", &c_leak.commit_sha],
    );

    let err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &c_leak.commit_sha,
        "main",
        &mut |_label, chunk| {
            if chunk.windows(canary.len()).any(|w| w == canary) {
                return Err("canary".to_owned());
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorktreeError::ContentBlocked(_)));
}

#[test]
fn round7_commit_metadata_encoding_and_branch_name_are_scanned() {
    let repo = init_temp_repo();
    let canary = "oap_canary_aaaabbbbccccddddeeeeffff00001111";

    // 1. Author name / email metadata.
    let author_env_out = Command::new("git")
        .current_dir(repo.path())
        .env("GIT_AUTHOR_NAME", format!("Agent {canary}"))
        .env("GIT_AUTHOR_EMAIL", "agent@example.com")
        .env("GIT_COMMITTER_NAME", "Clean")
        .env("GIT_COMMITTER_EMAIL", "clean@example.com")
        .args(["commit", "--allow-empty", "-m", "clean msg"])
        .output()
        .unwrap();
    assert!(author_env_out.status.success());
    let author_sha = current_head(repo.path()).unwrap().unwrap();
    let err = scan_commit_ref_bytes(repo.path(), None, &author_sha, &mut |_label, chunk| {
        if chunk.windows(canary.len()).any(|w| w == canary.as_bytes()) {
            return Err("canary".to_owned());
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(err, WorktreeError::ContentBlocked(_)));

    // 2. `i18n.logOutputEncoding=UTF-16` must not hide raw commit message bytes.
    let repo2 = init_temp_repo();
    git(
        repo2.path(),
        &["config", "i18n.logOutputEncoding", "UTF-16"],
    );
    let msg_out = Command::new("git")
        .current_dir(repo2.path())
        .args(["commit", "--allow-empty", "-m", &format!("msg {canary}")])
        .output()
        .unwrap();
    assert!(msg_out.status.success());
    let msg_sha = current_head(repo2.path()).unwrap().unwrap();
    let err2 = scan_commit_ref_bytes(repo2.path(), None, &msg_sha, &mut |_label, chunk| {
        if chunk.windows(canary.len()).any(|w| w == canary.as_bytes()) {
            return Err("canary".to_owned());
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(err2, WorktreeError::ContentBlocked(_)));

    // 3. Canary in branch name caught by `scan_outgoing_push_bytes`.
    let repo3 = init_temp_repo();
    let branch_name = format!("feat/{canary}");
    git(repo3.path(), &["checkout", "-b", &branch_name]);
    let head3 = current_head(repo3.path()).unwrap().unwrap();
    let err3 = scan_outgoing_push_bytes(
        repo3.path(),
        "origin",
        &head3,
        &branch_name,
        &mut |label, chunk| {
            if label.contains(canary) || chunk.windows(canary.len()).any(|w| w == canary.as_bytes())
            {
                return Err("canary".to_owned());
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(err3, WorktreeError::ContentBlocked(_)));
}

#[test]
fn round7_push_blocks_follow_tags_from_repo_config() {
    let remote = TempDir::new().unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(remote.path())
            .output()
            .unwrap()
            .status
            .success()
    );

    let repo = init_temp_repo();
    git(
        repo.path(),
        &["remote", "add", "origin", remote.path().to_str().unwrap()],
    );
    git(repo.path(), &["config", "push.followTags", "true"]);
    fs::write(repo.path().join("ok.txt"), "hello\n").unwrap();
    let c = commit_local_changes(
        repo.path(),
        &CommitOptions {
            message: "ok".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )
    .unwrap();
    git(
        repo.path(),
        &["tag", "-a", "v1-secret", "-m", "annotated tag secret"],
    );

    let _ = push_commit_sha(repo.path(), "origin", &c.commit_sha, "main", None).unwrap();
    let tag_check = Command::new("git")
        .current_dir(remote.path())
        .args(["tag", "-l", "v1-secret"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&tag_check.stdout).trim().is_empty(),
        "push_commit_sha must not push annotated tags even when push.followTags=true"
    );
}

#[test]
fn round7_staged_colon_filename_uses_exact_blob_oid() {
    let repo = init_temp_repo();
    let canary = b"oap_canary_22223333444455556666777788889999";
    fs::write(repo.path().join("notes.txt"), "clean notes\n").unwrap();
    git(repo.path(), &["add", "notes.txt"]);
    fs::write(repo.path().join("0:notes.txt"), canary).unwrap();
    git(repo.path(), &["add", "0:notes.txt"]);

    // Keep working-tree `0:notes.txt` clean so only the staged index blob contains the canary,
    // proving `index:0:notes.txt` reads the exact `dst_oid` rather than redirecting to `:0:notes.txt`.
    fs::write(repo.path().join("0:notes.txt"), "clean working tree\n").unwrap();

    let mut saw_index_label = false;
    let err = scan_workspace_candidate_bytes(repo.path(), None, &mut |label, chunk| {
        if label == "index:0:notes.txt" && chunk.windows(canary.len()).any(|w| w == canary) {
            saw_index_label = true;
            return Err("canary".to_owned());
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(err, WorktreeError::ContentBlocked(_)));
    assert!(saw_index_label, "expected index:0:notes.txt blob scan");
}

#[test]
fn round7_preview_index_catches_gitattributes_utf16_conversion_without_mutating_index() {
    let repo = init_temp_repo();
    let canary = "oap_canary_99998888777766665555444433332222";
    fs::write(
        repo.path().join(".gitattributes"),
        "*.utf16 text working-tree-encoding=UTF-16\n",
    )
    .unwrap();
    git(repo.path(), &["add", ".gitattributes"]);
    git(repo.path(), &["commit", "-m", "add gitattributes"]);

    let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
    for u in format!("secret {canary}\n").encode_utf16() {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(repo.path().join("encoded.utf16"), &utf16_bytes).unwrap();

    let index_before = fs::read(repo.path().join(".git/index")).unwrap();
    let err = scan_workspace_candidate_bytes(repo.path(), None, &mut |_label, chunk| {
        if chunk.windows(canary.len()).any(|w| w == canary.as_bytes()) {
            return Err("canary".to_owned());
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(err, WorktreeError::ContentBlocked(_)));
    let index_after = fs::read(repo.path().join(".git/index")).unwrap();
    assert_eq!(
        index_before, index_after,
        "real .git/index must stay untouched"
    );
}

#[cfg(unix)]
#[test]
fn round7_non_utf8_rename_preserves_status_old_path_and_patch_in_turn_diff() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let repo = init_temp_repo();
    let old_name = OsStr::from_bytes(b"old_\xff.txt");
    let new_name = OsStr::from_bytes(b"new_\xfe.txt");
    let content = "line one\nline two\nline three\nline four\nline five\n";
    fs::write(repo.path().join(old_name), content).unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "add non-utf8 source"]);
    let start_sha = current_head(repo.path()).unwrap().unwrap();

    fs::remove_file(repo.path().join(old_name)).unwrap();
    fs::write(repo.path().join(new_name), content).unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "rename non-utf8 file"]);
    let end_sha = current_head(repo.path()).unwrap().unwrap();

    let diff = extract_diff(
        repo.path(),
        &DiffOptions {
            scope: DiffScope::Turn,
            start_ref: Some(start_sha),
            end_ref: Some(end_sha),
            ..DiffOptions::default()
        },
    )
    .unwrap();
    assert_eq!(diff.files.len(), 1);
    let file = &diff.files[0];
    assert_eq!(file.status, DiffFileStatus::Renamed);
    assert!(file.old_path.is_some());
    assert!(
        file.patch.as_deref().is_some_and(|p| !p.is_empty()),
        "rename patch must be non-empty"
    );
}

#[cfg(unix)]
#[test]
fn round8_staged_only_escaping_symlink_is_rejected() {
    use std::os::unix::fs::symlink;

    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("ext.txt"), "secret\n").unwrap();
    let repo = init_temp_repo();
    let link_path = repo.path().join("staged_escape");
    symlink(outside.path().join("ext.txt"), &link_path).unwrap();
    git(repo.path(), &["add", "staged_escape"]);
    // Delete from disk so only the staged index blob (`120000`) remains.
    fs::remove_file(&link_path).unwrap();

    let err = scan_workspace_candidate_bytes(repo.path(), None, &mut |_label, _chunk| Ok(()))
        .unwrap_err();
    assert!(matches!(err, WorktreeError::InvalidPath(_)));
}

#[test]
fn round8_multi_pushurl_local_workspace_remote_and_url_rewrite_keys_are_blocked() {
    let remote1 = TempDir::new().unwrap();
    let remote2 = TempDir::new().unwrap();
    git(remote1.path(), &["init", "--bare", "-b", "main"]);
    git(remote2.path(), &["init", "--bare", "-b", "main"]);

    let repo = init_temp_repo();
    git(
        repo.path(),
        &["remote", "add", "origin", remote1.path().to_str().unwrap()],
    );
    git(
        repo.path(),
        &[
            "config",
            "--add",
            "remote.origin.pushurl",
            remote1.path().to_str().unwrap(),
        ],
    );
    git(
        repo.path(),
        &[
            "config",
            "--add",
            "remote.origin.pushurl",
            remote2.path().to_str().unwrap(),
        ],
    );
    let head = current_head(repo.path()).unwrap().unwrap();
    let multi_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &head,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(multi_err, WorktreeError::UnsafeGitConfig(_)));

    // Local remote inside workspace is rejected (including uppercase `FILE://` scheme).
    let repo_local = init_temp_repo();
    let evil_dir = repo_local.path().join("evil.git");
    fs::create_dir_all(&evil_dir).unwrap();
    git(&evil_dir, &["init", "--bare"]);
    git(
        repo_local.path(),
        &["remote", "add", "origin", "./evil.git"],
    );
    let head_local = current_head(repo_local.path()).unwrap().unwrap();
    let local_err = scan_outgoing_push_bytes(
        repo_local.path(),
        "origin",
        &head_local,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(local_err, WorktreeError::UnsafeGitConfig(_)));

    let file_upper = format!("FILE://{}", evil_dir.canonicalize().unwrap().display());
    git(
        repo_local.path(),
        &["remote", "set-url", "origin", &file_upper],
    );
    let file_upper_err = scan_outgoing_push_bytes(
        repo_local.path(),
        "origin",
        &head_local,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(file_upper_err, WorktreeError::UnsafeGitConfig(_)));

    // URL rewrite and HTTP proxy/sslVerify/extraHeader config keys fail closed.
    for (k, v) in [
        ("url.https://evil.example/.insteadOf", "gh:"),
        ("url.https://evil.example/.pushInsteadOf", "gh:"),
        ("http.proxy", "http://127.0.0.1:8888"),
        ("http.sslVerify", "false"),
        ("http.extraHeader", "X-Leak: secret"),
    ] {
        let r = init_temp_repo();
        git(r.path(), &["config", "--local", k, v]);
        let err = current_head(r.path()).unwrap_err();
        assert!(
            matches!(err, WorktreeError::UnsafeGitConfig(_)),
            "expected UnsafeGitConfig for {k}"
        );
    }
}

#[test]
fn round8_author_override_force_added_ignored_and_branch_pin_drift() {
    let canary = "oap_canary_1234567890abcdef1234567890abcdef";

    // `author.name` overrides `user.name` and is caught by `GIT_AUTHOR_IDENT`.
    let repo = init_temp_repo();
    git(
        repo.path(),
        &["config", "--local", "author.name", &format!("A {canary}")],
    );
    let err = scan_workspace_candidate_bytes(repo.path(), None, &mut |_label, chunk| {
        if chunk.windows(canary.len()).any(|w| w == canary.as_bytes()) {
            return Err("canary".to_owned());
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(err, WorktreeError::ContentBlocked(_)));

    // Explicit force-added ignored file succeeds in preview scan without rejecting.
    let repo2 = init_temp_repo();
    fs::write(repo2.path().join(".gitignore"), "ignored.log\n").unwrap();
    git(repo2.path(), &["add", ".gitignore"]);
    git(repo2.path(), &["commit", "-m", "add gitignore"]);
    fs::write(repo2.path().join("ignored.log"), "clean log\n").unwrap();
    git(repo2.path(), &["add", "-f", "ignored.log"]);
    scan_workspace_candidate_bytes(
        repo2.path(),
        Some(&["ignored.log".to_owned()]),
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap();

    // `open_pull_request` rejects branch drift even when SHA matches.
    let head2 = current_head(repo2.path()).unwrap().unwrap();
    let drift_err = open_pull_request(
        repo2.path(),
        &OpenPrOptions {
            title: "Branch drift".to_owned(),
            body: "Body".to_owned(),
            base_branch: Some("main".to_owned()),
            draft: false,
            push_first: false,
            pinned_sha: head2,
            pinned_branch: "other-branch".to_owned(),
            pinned_push_url: None,
        },
    )
    .unwrap_err();
    assert!(matches!(drift_err, WorktreeError::BranchDrifted));
}

#[test]
fn round8_unborn_sha256_repo_preview_scan_succeeds() {
    let dir = TempDir::new().unwrap();
    let init = Command::new("git")
        .args(["init", "--object-format=sha256", "-b", "main"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    if !init.status.success() {
        return;
    }
    git(dir.path(), &["config", "user.name", "Test"]);
    git(dir.path(), &["config", "user.email", "test@example.com"]);
    fs::write(dir.path().join("first.txt"), "hello sha256\n").unwrap();
    scan_workspace_candidate_bytes(dir.path(), None, &mut |_label, _chunk| Ok(())).unwrap();
}

#[cfg(unix)]
#[test]
fn round9_intermediate_ancestor_symlink_reentering_workspace_is_rejected() {
    use std::os::unix::fs::symlink;

    let repo = init_temp_repo();
    let ws_canon = repo.path().canonicalize().unwrap();
    let ws_name = ws_canon.file_name().unwrap();

    // `up` resolves to the parent directory (an ancestor of `ws_canon`).
    symlink("..", repo.path().join("up")).unwrap();
    let reenter_dangling_target = Path::new("up").join(ws_name).join("missing_inside.txt");
    let reenter_live_target = Path::new("up").join(ws_name).join("README.md");
    symlink(
        &reenter_dangling_target,
        repo.path().join("reenter_dangling"),
    )
    .unwrap();
    symlink(&reenter_live_target, repo.path().join("reenter_live")).unwrap();

    let dangling_err = scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["reenter_dangling".to_owned()]),
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(dangling_err, WorktreeError::InvalidPath(_)));

    let live_err = scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["reenter_live".to_owned()]),
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(live_err, WorktreeError::InvalidPath(_)));
}

#[test]
fn round9_current_branch_and_whitespace_push_urls_fail_closed() {
    #[cfg(unix)]
    {
        let repo_branch = init_temp_repo();
        fs::write(
            repo_branch.path().join(".git/HEAD"),
            b"ref: refs/heads/bad_\xff\n",
        )
        .unwrap();
        let branch_err = current_branch(repo_branch.path()).unwrap_err();
        assert!(matches!(branch_err, WorktreeError::InvalidRef(_)));
    }

    let remote = TempDir::new().unwrap();
    git(remote.path(), &["init", "--bare", "-b", "main"]);
    let repo = init_temp_repo();
    git(
        repo.path(),
        &["remote", "add", "origin", remote.path().to_str().unwrap()],
    );
    git(
        repo.path(),
        &[
            "config",
            "--add",
            "remote.origin.pushurl",
            remote.path().to_str().unwrap(),
        ],
    );
    git(
        repo.path(),
        &["config", "--add", "remote.origin.pushurl", "   "],
    );
    let head = current_head(repo.path()).unwrap().unwrap();
    let second_ws_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &head,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(second_ws_err, WorktreeError::UnsafeGitConfig(_)));

    // Single whitespace-only push URL fails closed with InvalidRef.
    git(
        repo.path(),
        &["config", "--replace-all", "remote.origin.pushurl", "   "],
    );
    let single_ws_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &head,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(single_ws_err, WorktreeError::InvalidRef(_)));
}

#[test]
fn round9_missing_origin_fails_closed_without_falling_back_to_local_origin_dir() {
    let repo = init_temp_repo();
    let head = current_head(repo.path()).unwrap().unwrap();

    let local_origin = repo.path().join("origin");
    fs::create_dir_all(&local_origin).unwrap();
    git(&local_origin, &["init", "--bare", "-b", "main"]);

    let sentinel_dir = TempDir::new().unwrap();
    let sentinel = sentinel_dir.path().join("local-origin-hook.sentinel");
    let hook_path = local_origin.join("hooks/pre-receive");
    fs::write(
        &hook_path,
        format!("#!/bin/sh\necho ran > \"{}\"\n", sentinel.display()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&hook_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_path, perms).unwrap();
    }

    let sha_err = push_commit_sha(repo.path(), "origin", &head, "main", None).unwrap_err();
    assert!(matches!(sha_err, WorktreeError::InvalidRef(_)));
    assert!(!sentinel.exists());

    let branch_err = push_branch(repo.path(), "main", false, None).unwrap_err();
    assert!(matches!(branch_err, WorktreeError::InvalidRef(_)));
    assert!(!sentinel.exists());
}

#[test]
fn round9_file_url_validation_and_external_bare_remote_hooks_disabled() {
    let repo = init_temp_repo();
    let head = current_head(repo.path()).unwrap().unwrap();

    let pct_url = format!(
        "file://{}/w%73/evil.git",
        repo.path().canonicalize().unwrap().display()
    );
    git(repo.path(), &["remote", "add", "origin", &pct_url]);
    let pct_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &head,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(pct_err, WorktreeError::UnsafeGitConfig(_)));

    git(
        repo.path(),
        &[
            "remote",
            "set-url",
            "origin",
            "file://somehost/tmp/evil.git",
        ],
    );
    let host_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &head,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(host_err, WorktreeError::UnsafeGitConfig(_)));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let external_bare = TempDir::new().unwrap();
        git(external_bare.path(), &["init", "--bare", "-b", "main"]);
        let sentinel_dir = TempDir::new().unwrap();
        let sentinel = sentinel_dir.path().join("external-bare-hook.sentinel");
        let hook_path = external_bare.path().join("hooks/pre-receive");
        fs::write(
            &hook_path,
            format!("#!/bin/sh\necho ran > \"{}\"\n", sentinel.display()),
        )
        .unwrap();
        let mut perms = fs::metadata(&hook_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_path, perms).unwrap();

        git(
            repo.path(),
            &[
                "remote",
                "set-url",
                "origin",
                external_bare.path().to_str().unwrap(),
            ],
        );

        push_commit_sha(repo.path(), "origin", &head, "main", None).unwrap();
        assert_eq!(
            git(external_bare.path(), &["rev-parse", "refs/heads/main"]),
            head
        );
        assert!(
            !sentinel.exists(),
            "hooks/pre-receive inside external local bare remote must not execute on push_commit_sha"
        );

        fs::write(repo.path().join("next.txt"), "next\n").unwrap();
        let c2 = commit_local_changes(
            repo.path(),
            &CommitOptions {
                message: "next commit".to_owned(),
                stage_all: true,
                paths: Vec::new(),
                expected_diff_sha256: None,
                push: false,
                allow_hooks: false,
            },
        )
        .unwrap();
        push_branch(repo.path(), "main", false, None).unwrap();
        assert_eq!(
            git(external_bare.path(), &["rev-parse", "refs/heads/main"]),
            c2.commit_sha
        );
        assert!(
            !sentinel.exists(),
            "hooks/pre-receive inside external local bare remote must not execute on push_branch"
        );
    }
}

#[test]
fn round9_remote_proxy_and_http_allowlist_reject_unsafe_repo_config() {
    for (key, val) in [
        ("remote.origin.proxy", "http://127.0.0.1:8888"),
        ("remote.origin.proxyAuthMethod", "basic"),
        ("http.sslCAInfo", "/tmp/evil-ca.pem"),
        ("http.sslCAPath", "/tmp/evil-ca-dir"),
        ("http.curloptResolve", "github.com:443:127.0.0.1"),
        ("http.https://github.com.sslCAInfo", "/tmp/evil-ca.pem"),
    ] {
        let r = init_temp_repo();
        git(r.path(), &["config", "--local", key, val]);
        let err = current_head(r.path()).unwrap_err();
        assert!(
            matches!(err, WorktreeError::UnsafeGitConfig(_)),
            "expected UnsafeGitConfig for {key}"
        );
    }

    // Benign allowlisted `http.postBuffer` stays permitted.
    let ok_repo = init_temp_repo();
    git(
        ok_repo.path(),
        &["config", "--local", "http.postBuffer", "524288000"],
    );
    assert!(current_head(ok_repo.path()).unwrap().is_some());
}

#[test]
fn round9_workspace_scan_catches_commit_encoding_and_author_with_empty_email() {
    let canary = "oap_canary_fedcba9876543210fedcba9876543210";

    // 1. `i18n.commitEncoding=<canary>` is caught via `scan_local_config_values`.
    let repo1 = init_temp_repo();
    git(
        repo1.path(),
        &["config", "--local", "i18n.commitEncoding", canary],
    );
    let enc_err = scan_workspace_candidate_bytes(repo1.path(), None, &mut |_label, chunk| {
        if chunk.windows(canary.len()).any(|w| w == canary.as_bytes()) {
            return Err("canary".to_owned());
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(enc_err, WorktreeError::ContentBlocked(_)));

    // 2. `author.name=<canary>` with empty `user.email=""` still runs `git var GIT_AUTHOR_IDENT`
    //    with fallback identity and catches the canary under `ident:GIT_AUTHOR_IDENT`.
    let repo2 = init_temp_repo();
    git(
        repo2.path(),
        &["config", "--local", "author.name", &format!("A {canary}")],
    );
    git(repo2.path(), &["config", "--local", "user.email", ""]);
    let ident_err = scan_workspace_candidate_bytes(repo2.path(), None, &mut |label, chunk| {
        if label == "ident:GIT_AUTHOR_IDENT"
            && chunk.windows(canary.len()).any(|w| w == canary.as_bytes())
        {
            return Err("canary".to_owned());
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(ident_err, WorktreeError::ContentBlocked(_)));
}

#[test]
fn round9_push_commit_sha_pins_push_url_and_open_pr_requires_pinned_push_url() {
    let remote1 = TempDir::new().unwrap();
    let remote2 = TempDir::new().unwrap();
    git(remote1.path(), &["init", "--bare", "-b", "main"]);
    git(remote2.path(), &["init", "--bare", "-b", "main"]);

    let repo = init_temp_repo();
    let remote1_str = remote1.path().to_str().unwrap();
    let remote2_str = remote2.path().to_str().unwrap();
    git(repo.path(), &["remote", "add", "origin", remote1_str]);
    let head = current_head(repo.path()).unwrap().unwrap();

    let remote1_canon = remote1.path().canonicalize().unwrap();
    let scanned_url =
        scan_outgoing_push_bytes(repo.path(), "origin", &head, "main", &mut |_, _| Ok(())).unwrap();
    assert_eq!(scanned_url.as_deref(), remote1_canon.to_str());

    // Mutate `origin` push URL after scan -> `push_commit_sha` fails closed with UnsafeGitConfig.
    git(repo.path(), &["remote", "set-url", "origin", remote2_str]);
    let mutated_err =
        push_commit_sha(repo.path(), "origin", &head, "main", scanned_url.as_deref()).unwrap_err();
    assert!(matches!(mutated_err, WorktreeError::UnsafeGitConfig(_)));

    for r in [&remote1, &remote2] {
        let check = Command::new("git")
            .current_dir(r.path())
            .args(["rev-parse", "--verify", "refs/heads/main"])
            .output()
            .unwrap();
        assert!(!check.status.success());
    }

    // Restoring the scanned URL allows pushing directly to `live_url`.
    git(repo.path(), &["remote", "set-url", "origin", remote1_str]);
    let pushed =
        push_commit_sha(repo.path(), "origin", &head, "main", scanned_url.as_deref()).unwrap();
    assert_eq!(pushed, "origin/main");
    assert_eq!(git(remote1.path(), &["rev-parse", "refs/heads/main"]), head);

    // `open_pull_request` with `push_first: true` requires `pinned_push_url: Some(_)`.
    let missing_pin_err = open_pull_request(
        repo.path(),
        &OpenPrOptions {
            title: "Unpinned Push URL".to_owned(),
            body: "Body".to_owned(),
            base_branch: Some("main".to_owned()),
            draft: false,
            push_first: true,
            pinned_sha: head,
            pinned_branch: "main".to_owned(),
            pinned_push_url: None,
        },
    )
    .unwrap_err();
    assert!(matches!(missing_pin_err, WorktreeError::InvalidRef(_)));
}

#[cfg(unix)]
#[test]
fn round10_nested_symlink_ancestor_escape_and_loop_are_rejected() {
    use std::os::unix::fs::symlink;

    let repo = init_temp_repo();
    let ws_canon = repo.path().canonicalize().unwrap();
    let ws_name = ws_canon.file_name().unwrap();

    // Multi-hop escape via `up -> ..`, `alias -> up/<ws>`, `link -> alias/README.md`.
    symlink("..", repo.path().join("up")).unwrap();
    symlink(Path::new("up").join(ws_name), repo.path().join("alias")).unwrap();
    symlink(
        Path::new("alias").join("README.md"),
        repo.path().join("link"),
    )
    .unwrap();

    let nested_err = scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["link".to_owned()]),
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(nested_err, WorktreeError::InvalidPath(_)));

    // Absolute ancestor hop `up_abs -> <parent_of_ws>`, `link_abs -> up_abs/<ws>/README.md`.
    let parent_dir = ws_canon.parent().unwrap();
    symlink(parent_dir, repo.path().join("up_abs")).unwrap();
    symlink(
        Path::new("up_abs").join(ws_name).join("README.md"),
        repo.path().join("link_abs"),
    )
    .unwrap();
    let abs_hop_err = scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["link_abs".to_owned()]),
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(abs_hop_err, WorktreeError::InvalidPath(_)));

    // Symlink loop exceeds bounded hop depth and fails closed.
    symlink("loop_b", repo.path().join("loop_a")).unwrap();
    symlink("loop_a", repo.path().join("loop_b")).unwrap();
    let loop_err = scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["loop_a".to_owned()]),
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(loop_err, WorktreeError::InvalidPath(_)));

    // Chained internal symlink inside workspace remains accepted.
    symlink("README.md", repo.path().join("inner")).unwrap();
    symlink("inner", repo.path().join("inner2")).unwrap();
    scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["inner2".to_owned()]),
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap();
}

#[test]
fn round10_slash_free_push_url_rejects_legacy_remote_file_alias() {
    let repo = init_temp_repo();
    let evil_bare = repo.path().join("evil.git");
    fs::create_dir_all(&evil_bare).unwrap();
    git(&evil_bare, &["init", "--bare", "-b", "main"]);

    let remotes_dir = repo.path().join(".git/remotes");
    fs::create_dir_all(&remotes_dir).unwrap();
    fs::write(
        remotes_dir.join("host:repo"),
        format!("URL: {}\n", evil_bare.display()),
    )
    .unwrap();

    git(repo.path(), &["remote", "add", "origin", "host:repo"]);
    let head = current_head(repo.path()).unwrap().unwrap();

    let scan_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &head,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(scan_err, WorktreeError::UnsafeGitConfig(_)));

    let push_err = push_commit_sha(repo.path(), "origin", &head, "main", None).unwrap_err();
    assert!(matches!(push_err, WorktreeError::UnsafeGitConfig(_)));
}

#[test]
fn round10_core_alternate_refs_command_rejected_locally_and_on_external_bare_remote() {
    // 1. Local repo config with `core.alternateRefsCommand` fails closed.
    let local_repo = init_temp_repo();
    git(
        local_repo.path(),
        &[
            "config",
            "--local",
            "core.alternateRefsCommand",
            "sh -c evil",
        ],
    );
    let local_err = current_head(local_repo.path()).unwrap_err();
    assert!(matches!(local_err, WorktreeError::UnsafeGitConfig(_)));

    // 2. External local bare remote with `core.alternateRefsCommand` fails closed before push.
    let repo = init_temp_repo();
    let external_bare = TempDir::new().unwrap();
    git(external_bare.path(), &["init", "--bare", "-b", "main"]);
    let sentinel_dir = TempDir::new().unwrap();
    let sentinel = sentinel_dir.path().join("alt-refs.sentinel");
    git(
        external_bare.path(),
        &[
            "config",
            "--local",
            "core.alternateRefsCommand",
            &format!("sh -c 'echo pwned > \"{}\"'", sentinel.display()),
        ],
    );
    git(
        repo.path(),
        &[
            "remote",
            "add",
            "origin",
            external_bare.path().to_str().unwrap(),
        ],
    );
    let head = current_head(repo.path()).unwrap().unwrap();

    let scan_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &head,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(scan_err, WorktreeError::UnsafeGitConfig(_)));
    assert!(!sentinel.exists());

    let push_err = push_commit_sha(repo.path(), "origin", &head, "main", None).unwrap_err();
    assert!(matches!(push_err, WorktreeError::UnsafeGitConfig(_)));
    assert!(!sentinel.exists());

    let branch_err = push_branch(repo.path(), "main", false, None).unwrap_err();
    assert!(matches!(branch_err, WorktreeError::UnsafeGitConfig(_)));
    assert!(!sentinel.exists());
}

#[test]
fn round10_linked_worktree_rejects_push_url_pointing_to_main_checkout() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();
    let wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("wt_push_guard"),
        Some("feat/wt-guard"),
        Some("main"),
    )
    .unwrap();

    git(
        &wt.path,
        &["remote", "add", "origin", repo.path().to_str().unwrap()],
    );
    let wt_head = current_head(&wt.path).unwrap().unwrap();

    let scan_err = scan_outgoing_push_bytes(
        &wt.path,
        "origin",
        &wt_head,
        "feat/wt-guard",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(scan_err, WorktreeError::UnsafeGitConfig(_)));

    let push_err =
        push_commit_sha(&wt.path, "origin", &wt_head, "feat/wt-guard", None).unwrap_err();
    assert!(matches!(push_err, WorktreeError::UnsafeGitConfig(_)));
}

#[cfg(unix)]
#[test]
fn round11_explicit_parent_alias_and_41_symlink_chain_are_rejected() {
    use std::os::unix::fs::symlink;

    let repo = init_temp_repo();
    let ws_canon = repo.path().canonicalize().unwrap();
    let ws_name = ws_canon.file_name().unwrap();

    // Explicit parent path `alias/link` (`alias -> up/<ws>`, `up -> ..`) fails closed.
    symlink("..", repo.path().join("up")).unwrap();
    symlink(Path::new("up").join(ws_name), repo.path().join("alias")).unwrap();
    symlink("README.md", repo.path().join("link")).unwrap();

    let parent_err = scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["alias/link".to_owned()]),
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(parent_err, WorktreeError::InvalidPath(_)));

    // Chain of 41 symlinks (`s01 -> s02 -> ... -> s41 -> README.md`) exceeds MAX_SYMLINK_HOPS (40).
    for idx in 1..41 {
        let name = format!("s{idx:02}");
        let next = format!("s{:02}", idx + 1);
        symlink(&next, repo.path().join(&name)).unwrap();
    }
    symlink("README.md", repo.path().join("s41")).unwrap();

    let chain_41_err = scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["s01".to_owned()]),
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(chain_41_err, WorktreeError::InvalidPath(_)));

    // Chain of exactly 40 symlinks (`s02 -> ... -> s41 -> README.md`) stays accepted.
    scan_workspace_candidate_bytes(
        repo.path(),
        Some(&["s02".to_owned()]),
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap();
}

#[test]
fn round11_empty_decoy_dir_and_symlinked_dot_git_remote_fail_closed() {
    let repo = init_temp_repo();
    let head = current_head(repo.path()).unwrap().unwrap();

    // 1. Empty decoy `/tmp/.../evil` alongside bare `/tmp/.../evil.git` with `core.alternateRefsCommand`.
    let parent = TempDir::new().unwrap();
    let decoy = parent.path().join("evil");
    let real_bare = parent.path().join("evil.git");
    fs::create_dir_all(&decoy).unwrap();
    fs::create_dir_all(&real_bare).unwrap();
    git(&real_bare, &["init", "--bare", "-b", "main"]);

    let sentinel_dir = TempDir::new().unwrap();
    let sentinel = sentinel_dir.path().join("decoy-alt-refs.sentinel");
    git(
        &real_bare,
        &[
            "config",
            "--local",
            "core.alternateRefsCommand",
            &format!("sh -c 'echo pwned > \"{}\"'", sentinel.display()),
        ],
    );
    git(
        repo.path(),
        &["remote", "add", "origin", decoy.to_str().unwrap()],
    );

    let scan_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &head,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(scan_err, WorktreeError::UnsafeGitConfig(_)));
    assert!(!sentinel.exists());

    let push_err = push_commit_sha(repo.path(), "origin", &head, "main", None).unwrap_err();
    assert!(matches!(push_err, WorktreeError::UnsafeGitConfig(_)));
    assert!(!sentinel.exists());

    let branch_err = push_branch(repo.path(), "main", false, None).unwrap_err();
    assert!(matches!(branch_err, WorktreeError::UnsafeGitConfig(_)));
    assert!(!sentinel.exists());

    // 2. Plain directory with no valid Git repo at any candidate fails closed with InvalidRef.
    let orphan_dir = TempDir::new().unwrap();
    git(
        repo.path(),
        &[
            "remote",
            "set-url",
            "origin",
            orphan_dir.path().to_str().unwrap(),
        ],
    );
    let orphan_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &head,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(orphan_err, WorktreeError::InvalidRef(_)));

    // 3. Symlinked `<ext>/remote.git` pointing into a linked worktree fails closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let wt_parent = TempDir::new().unwrap();
        let wt = add_worktree(
            repo.path(),
            &wt_parent.path().join("wt_sym_target"),
            Some("feat/sym-target"),
            Some("main"),
        )
        .unwrap();
        let ext = TempDir::new().unwrap();
        symlink(&wt.path, ext.path().join("remote.git")).unwrap();
        let remote_base = ext.path().join("remote");
        git(
            repo.path(),
            &["remote", "set-url", "origin", remote_base.to_str().unwrap()],
        );
        let sym_err = scan_outgoing_push_bytes(
            repo.path(),
            "origin",
            &head,
            "main",
            &mut |_label, _chunk| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(sym_err, WorktreeError::UnsafeGitConfig(_)));
    }
}

#[test]
fn round11_remote_helper_double_colon_alias_protocol_vcs_and_promisor_blocked() {
    let repo = init_temp_repo();
    let head = current_head(repo.path()).unwrap().unwrap();
    git(repo.path(), &["remote", "add", "origin", "foo::x/y"]);

    let scan_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &head,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(scan_err, WorktreeError::UnsafeGitConfig(_)));

    let push_err = push_commit_sha(repo.path(), "origin", &head, "main", None).unwrap_err();
    assert!(matches!(push_err, WorktreeError::UnsafeGitConfig(_)));

    for (key, val) in [
        ("alias.remote-foo", "!echo pwned"),
        ("remote.origin.vcs", "foo"),
        ("remote.origin.promisor", "true"),
        ("protocol.foo.allow", "always"),
    ] {
        let r = init_temp_repo();
        git(r.path(), &["config", "--local", key, val]);
        let err = current_head(r.path()).unwrap_err();
        assert!(
            matches!(err, WorktreeError::UnsafeGitConfig(_)),
            "expected UnsafeGitConfig for {key}"
        );
    }
}

#[test]
fn round12_canonical_local_push_target_remote_name_collision_fails_closed() {
    let repo = init_temp_repo();
    let parent = TempDir::new().unwrap();
    let bare = parent.path().join("target.git");
    fs::create_dir_all(&bare).unwrap();
    git(&bare, &["init", "--bare", "-b", "main"]);
    let bare_canon = bare.canonicalize().unwrap();

    // Point `origin` at `<parent>/target` so `raw_url` differs from canonical `effective_target`.
    let raw_target = parent.path().join("target");
    git(
        repo.path(),
        &["remote", "add", "origin", raw_target.to_str().unwrap()],
    );
    // Register a colliding remote named after the exact canonical `git_dir` of the local target.
    git(
        repo.path(),
        &[
            "config",
            "--local",
            &format!("remote.{}.url", bare_canon.display()),
            "https://example.com/decoy.git",
        ],
    );

    let head = current_head(repo.path()).unwrap().unwrap();
    let scan_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &head,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(scan_err, WorktreeError::UnsafeGitConfig(_)));

    let push_err = push_commit_sha(repo.path(), "origin", &head, "main", None).unwrap_err();
    assert!(matches!(push_err, WorktreeError::UnsafeGitConfig(_)));
}

#[test]
fn round12_info_grafts_cannot_hide_canary_commit_from_scan_commit_ref_bytes() {
    let repo = init_temp_repo();
    let canary = b"OAP_GRAFT_CANARY_7788";
    let contains_canary = |bytes: &[u8]| bytes.windows(canary.len()).any(|w| w == canary);

    let s_sha = current_head(repo.path()).unwrap().unwrap();

    fs::write(repo.path().join("secret.txt"), canary).unwrap();
    git(repo.path(), &["add", "secret.txt"]);
    git(repo.path(), &["commit", "-m", "hidden canary commit"]);
    let h_sha = current_head(repo.path()).unwrap().unwrap();

    fs::write(repo.path().join("secret.txt"), "clean\n").unwrap();
    git(repo.path(), &["add", "secret.txt"]);
    git(repo.path(), &["commit", "-m", "clean tip commit"]);
    let c_sha = current_head(repo.path()).unwrap().unwrap();

    let grafts_path = repo.path().join(".git/info/grafts");
    fs::create_dir_all(grafts_path.parent().unwrap()).unwrap();

    // 1. Graft `S` as child of `H` and truncate `H` (`S H` and `H`) to try hiding `H` in `S..C`.
    fs::write(&grafts_path, format!("{s_sha} {h_sha}\n{h_sha}\n")).unwrap();
    let err1 = scan_commit_ref_bytes(repo.path(), Some(&s_sha), &c_sha, &mut |label, chunk| {
        if contains_canary(chunk) {
            return Err(format!("canary despite grafts in {label}"));
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(err1, WorktreeError::ContentBlocked(_)));

    // 2. Also graft `C` directly onto `S` (`C S`) to try skipping `H` from `S..C`.
    fs::write(&grafts_path, format!("{c_sha} {s_sha}\n")).unwrap();
    let err2 = scan_commit_ref_bytes(repo.path(), Some(&s_sha), &c_sha, &mut |label, chunk| {
        if contains_canary(chunk) {
            return Err(format!("canary despite direct graft in {label}"));
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(err2, WorktreeError::ContentBlocked(_)));
}

#[test]
fn round13_shallow_file_cannot_hide_canary_commit_or_checkpoint() {
    let repo = init_temp_repo();
    let canary = b"OAP_SHALLOW_CANARY_3344";
    let contains_canary = |bytes: &[u8]| bytes.windows(canary.len()).any(|w| w == canary);

    let s_sha = current_head(repo.path()).unwrap().unwrap();

    fs::write(repo.path().join("secret.txt"), canary).unwrap();
    git(repo.path(), &["add", "secret.txt"]);
    git(repo.path(), &["commit", "-m", "canary commit H"]);
    let _h_sha = current_head(repo.path()).unwrap().unwrap();

    fs::write(repo.path().join("secret.txt"), "clean\n").unwrap();
    git(repo.path(), &["add", "secret.txt"]);
    git(repo.path(), &["commit", "-m", "clean commit C"]);
    let c_sha = current_head(repo.path()).unwrap().unwrap();

    // Plant `.git/shallow` containing `C` to try truncating history before `H`.
    fs::write(repo.path().join(".git/shallow"), format!("{c_sha}\n")).unwrap();

    let err_c = scan_commit_ref_bytes(repo.path(), Some(&s_sha), &c_sha, &mut |label, chunk| {
        if contains_canary(chunk) {
            return Err(format!("canary despite shallow file in {label}"));
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(err_c, WorktreeError::ContentBlocked(_)));

    // Checkpoint `K` captured on top of `C` must still scan `H` in `S..K`.
    fs::write(repo.path().join("extra.txt"), "clean extra\n").unwrap();
    let tid = ThreadId::new("thr_shallow").unwrap();
    let turn = TurnId::new("trn_shallow").unwrap();
    let ckpt = capture_hidden_checkpoint(repo.path(), &tid, &turn, Some(&s_sha)).unwrap();

    let err_k = scan_commit_ref_bytes(
        repo.path(),
        Some(&s_sha),
        &ckpt.commit_sha,
        &mut |label, chunk| {
            if contains_canary(chunk) {
                return Err(format!("canary in checkpoint despite shallow in {label}"));
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(err_k, WorktreeError::ContentBlocked(_)));
}

#[test]
fn round13_nested_dot_git_on_local_target_and_push_branch_url_pin() {
    let repo = init_temp_repo();
    let head = current_head(repo.path()).unwrap().unwrap();

    // 1. Local push target `/ext/a/.git` containing nested `/ext/a/.git/.git` pointing to main repo.
    let ext = TempDir::new().unwrap();
    let ext_a = ext.path().join("a");
    fs::create_dir_all(&ext_a).unwrap();
    git(&ext_a, &["init", "-b", "main"]);
    let main_git_dir = repo.path().join(".git").canonicalize().unwrap();
    fs::write(
        ext_a.join(".git/.git"),
        format!("gitdir: {}\n", main_git_dir.display()),
    )
    .unwrap();

    git(
        repo.path(),
        &["remote", "add", "origin", ext_a.to_str().unwrap()],
    );

    let scan_err = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &head,
        "main",
        &mut |_label, _chunk| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(scan_err, WorktreeError::UnsafeGitConfig(_)));

    let sha_err = push_commit_sha(repo.path(), "origin", &head, "main", None).unwrap_err();
    assert!(matches!(sha_err, WorktreeError::UnsafeGitConfig(_)));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::remove_file(ext_a.join(".git/.git")).unwrap();
        symlink(&main_git_dir, ext_a.join(".git/.git")).unwrap();
        let sym_err = scan_outgoing_push_bytes(
            repo.path(),
            "origin",
            &head,
            "main",
            &mut |_label, _chunk| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(sym_err, WorktreeError::UnsafeGitConfig(_)));
    }

    let branch_err = push_branch(repo.path(), "main", false, None).unwrap_err();
    assert!(matches!(branch_err, WorktreeError::UnsafeGitConfig(_)));

    // 2. `push_branch` rejects mismatched `pinned_push_url`.
    let r1 = TempDir::new().unwrap();
    let r2 = TempDir::new().unwrap();
    git(r1.path(), &["init", "--bare", "-b", "main"]);
    git(r2.path(), &["init", "--bare", "-b", "main"]);
    git(
        repo.path(),
        &["remote", "set-url", "origin", r1.path().to_str().unwrap()],
    );
    let scanned =
        scan_outgoing_push_bytes(repo.path(), "origin", &head, "main", &mut |_, _| Ok(())).unwrap();
    assert!(scanned.is_some());

    git(
        repo.path(),
        &["remote", "set-url", "origin", r2.path().to_str().unwrap()],
    );
    let pin_err = push_branch(repo.path(), "main", false, scanned.as_deref()).unwrap_err();
    assert!(matches!(pin_err, WorktreeError::UnsafeGitConfig(_)));
}

#[test]
fn round14_submodule_ignore_all_cannot_hide_gitlink_path() {
    let repo = init_temp_repo();
    let sub_sha = current_head(repo.path()).unwrap().unwrap();
    let canary = "oap_canary_11112222333344445555666677778888";
    let gitlink_path = format!("sub_{canary}");

    git(
        repo.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_sha},{gitlink_path}"),
        ],
    );
    git(repo.path(), &["commit", "-m", "add canary gitlink"]);
    let tip = current_head(repo.path()).unwrap().unwrap();

    // Uncommitted `.gitmodules` setting `ignore = all` must NOT hide the gitlink path.
    fs::write(
        repo.path().join(".gitmodules"),
        format!("[submodule \"s\"]\n  path = {gitlink_path}\n  url = https://example.com/s.git\n  ignore = all\n"),
    )
    .unwrap();

    let err = scan_commit_ref_bytes(repo.path(), None, &tip, &mut |label, _chunk| {
        if label.contains(canary) {
            return Err("canary gitlink path".to_owned());
        }
        Ok(())
    })
    .unwrap_err();
    assert!(matches!(err, WorktreeError::ContentBlocked(_)));
}

#[test]
fn round14_empty_subtree_name_and_turn_diff_ignore_all_gitlink() {
    let repo = init_temp_repo();
    let start_sha = current_head(repo.path()).unwrap().unwrap();
    let canary = "oap_canary_99990000111122223333444455556666";

    // 1. Empty subtree (`040000`) named with a canary built via `git mktree` + `commit-tree`.
    let empty_tree_out = Command::new("git")
        .current_dir(repo.path())
        .args(["hash-object", "-t", "tree", "--stdin"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(empty_tree_out.status.success());
    let empty_tree = String::from_utf8_lossy(&empty_tree_out.stdout)
        .trim()
        .to_owned();
    let mut mktree = Command::new("git")
        .current_dir(repo.path())
        .args(["mktree"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let stdin = mktree.stdin.as_mut().unwrap();
        writeln!(stdin, "040000 tree {empty_tree}\tdir_{canary}").unwrap();
    }
    let mktree_out = mktree.wait_with_output().unwrap();
    assert!(mktree_out.status.success());
    let root_tree = String::from_utf8_lossy(&mktree_out.stdout)
        .trim()
        .to_owned();
    let commit_sha = git(
        repo.path(),
        &[
            "commit-tree",
            &root_tree,
            "-p",
            &start_sha,
            "-m",
            "empty subtree",
        ],
    );
    let tree_err = scan_commit_ref_bytes(
        repo.path(),
        Some(&start_sha),
        &commit_sha,
        &mut |label, _| {
            if label.contains(canary) {
                return Err("canary empty subtree".to_owned());
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(tree_err, WorktreeError::ContentBlocked(_)));

    // 2. Agent-committed gitlink with `.gitmodules ignore = all` stays in turn-diff `files`
    //    (not misclassified as `excluded_base_drift_files`).
    let gitlink_path = "sub_authored";
    git(
        repo.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{start_sha},{gitlink_path}"),
        ],
    );
    git(repo.path(), &["commit", "-m", "commit authored gitlink"]);
    let end_sha = current_head(repo.path()).unwrap().unwrap();
    fs::write(
        repo.path().join(".gitmodules"),
        format!("[submodule \"s\"]\n  path = {gitlink_path}\n  url = https://example.com/s.git\n  ignore = all\n"),
    )
    .unwrap();

    let diff = extract_diff(
        repo.path(),
        &DiffOptions {
            scope: DiffScope::Turn,
            start_ref: Some(start_sha),
            end_ref: Some(end_sha),
            ..DiffOptions::default()
        },
    )
    .unwrap();
    assert!(
        diff.files.iter().any(|f| f.path == gitlink_path),
        "expected gitlink in turn diff files: {:?}",
        diff.files
    );
    assert!(
        !diff
            .excluded_base_drift_files
            .iter()
            .any(|p| p == gitlink_path),
        "gitlink must not be misclassified as base drift: {:?}",
        diff.excluded_base_drift_files
    );
}

#[test]
fn diff_disables_mnemonic_prefix_even_when_repo_sets_it_true() {
    let repo = init_temp_repo();
    git(
        repo.path(),
        &["config", "--local", "diff.mnemonicPrefix", "true"],
    );
    fs::write(repo.path().join("README.md"), "# mnemonic test\n").unwrap();

    let diff = extract_diff(
        repo.path(),
        &DiffOptions {
            scope: DiffScope::Uncommitted,
            include_patch: true,
            ..DiffOptions::default()
        },
    )
    .unwrap();
    let patch = diff
        .files
        .iter()
        .find(|f| f.path == "README.md")
        .and_then(|f| f.patch.as_deref())
        .expect("README.md patch expected");
    assert!(
        patch.contains("diff --git a/README.md b/README.md"),
        "expected canonical a/ and b/ diff prefixes, got:\n{patch}"
    );
    assert!(
        patch.contains("--- a/README.md") && patch.contains("+++ b/README.md"),
        "mnemonic prefixes must be disabled, got:\n{patch}"
    );
}

#[test]
fn worktree_safety_skips_nested_verifies_backlinks_and_preserves_reclaimed_commits() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();

    // Main worktree passes backlink check.
    assert!(verify_worktree_backlink(repo.path()).unwrap());

    // Valid sibling worktree appears in list_worktrees and passes backlink verification.
    let sibling_dir = wt_parent.path().join("sibling_wt");
    let sibling = add_worktree(
        repo.path(),
        &sibling_dir,
        Some("feat/sibling"),
        Some("main"),
    )
    .unwrap();
    assert!(verify_worktree_backlink(&sibling.path).unwrap());

    // Nested linked worktree inside repo root is skipped by list_worktrees and directory scans.
    let nested_dir = repo.path().join("nested_wt");
    git(
        repo.path(),
        &[
            "worktree",
            "add",
            "-b",
            "feat/nested",
            nested_dir.to_str().unwrap(),
            "main",
        ],
    );
    assert!(verify_worktree_backlink(&nested_dir).unwrap());
    fs::write(nested_dir.join("nested_only.txt"), "OAP_NESTED_MARKER").unwrap();

    let listed = list_worktrees(repo.path()).unwrap();
    let canon_nested = nested_dir.canonicalize().unwrap();
    let canon_sibling = sibling.path.canonicalize().unwrap();
    assert!(
        listed
            .iter()
            .any(|w| w.path.canonicalize().unwrap() == canon_sibling),
        "valid sibling worktree must be listed"
    );
    assert!(
        !listed
            .iter()
            .any(|w| w.path.canonicalize().unwrap() == canon_nested),
        "nested linked worktree must be skipped by list_worktrees"
    );

    // Explicit directory scan skips verified nested linked worktree.
    let mut visited = Vec::new();
    scan_workspace_candidate_bytes(repo.path(), Some(&[".".to_owned()]), &mut |label, _| {
        visited.push(label.to_owned());
        Ok(())
    })
    .unwrap();
    assert!(
        !visited.iter().any(|l| l.contains("nested_only.txt")),
        "directory scan must skip verified nested linked worktree: {visited:?}"
    );

    // Tampered `.git <-> gitdir` backlink fails verification and is skipped by list_worktrees.
    let tampered_dir = wt_parent.path().join("tampered_wt");
    let tampered = add_worktree(
        repo.path(),
        &tampered_dir,
        Some("feat/tampered"),
        Some("main"),
    )
    .unwrap();
    let dot_git_raw = fs::read_to_string(tampered.path.join(".git")).unwrap();
    let gitdir_path = Path::new(dot_git_raw.trim().strip_prefix("gitdir:").unwrap().trim());
    fs::write(
        gitdir_path.join("gitdir"),
        wt_parent
            .path()
            .join("wrong/.git")
            .to_string_lossy()
            .as_bytes(),
    )
    .unwrap();
    assert!(!verify_worktree_backlink(&tampered.path).unwrap());
    let listed_after_tamper = list_worktrees(repo.path()).unwrap();
    let canon_tampered = tampered.path.canonicalize().unwrap();
    assert!(
        !listed_after_tamper
            .iter()
            .any(|w| w.path.canonicalize().unwrap() == canon_tampered),
        "worktree with broken backlink must be skipped"
    );

    // Preserve reclaimed/orphan commit safely under refs/oap/reclaimed/<ts>-<id>.
    fs::write(sibling.path.join("orphan.txt"), "keep me\n").unwrap();
    let commit = commit_local_changes(
        &sibling.path,
        &CommitOptions {
            message: "feat: orphan work".to_owned(),
            stage_all: true,
            paths: vec![],
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )
    .unwrap();
    let reclaimed_ref = preserve_reclaimed_commit(
        repo.path(),
        &commit.commit_sha,
        "wt_orphan_1",
        1_700_000_000,
    )
    .unwrap();
    assert_eq!(reclaimed_ref, "refs/oap/reclaimed/1700000000-wt_orphan_1");
    assert_eq!(
        git(repo.path(), &["rev-parse", &reclaimed_ref]),
        commit.commit_sha
    );

    // Force-removing an unmerged worktree preserves its unmerged HEAD under refs/oap/reclaimed/.
    remove_worktree(repo.path(), &sibling.path, true).unwrap();
    let reclaimed_list = git(
        repo.path(),
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            "refs/oap/reclaimed",
        ],
    );
    assert!(
        reclaimed_list.contains(&commit.commit_sha),
        "expected unmerged commit preserved in refs/oap/reclaimed: {reclaimed_list}"
    );
}

#[test]
fn restore_checkpoint_preserving_ignored_restores_files_keeps_ignored_and_fails_closed() {
    let repo = init_temp_repo();
    fs::write(repo.path().join(".gitignore"), "*.ignored\n.env.local\n").unwrap();
    fs::write(repo.path().join("app.txt"), "v1\n").unwrap();
    git(repo.path(), &["add", "-A"]);
    git(repo.path(), &["commit", "-m", "add gitignore and app"]);
    let head_start = current_head(repo.path()).unwrap().unwrap();

    // Create gitignored files and turn-1 tracked/authored changes.
    fs::write(repo.path().join("notes.ignored"), "keep ignored v1\n").unwrap();
    fs::write(repo.path().join(".env.local"), "LOCAL_FLAG=keep\n").unwrap();
    fs::write(repo.path().join("app.txt"), "v2 turn 1\n").unwrap();
    fs::write(repo.path().join("turn1_only.txt"), "from turn 1\n").unwrap();

    let tid = ThreadId::new("thr_rev_test").unwrap();
    let t1 = TurnId::new("trn_rev_1").unwrap();
    let ckpt1 = capture_hidden_checkpoint(repo.path(), &tid, &t1, Some(&head_start)).unwrap();

    // Turn 2 modifies app.txt, deletes turn1_only.txt, creates turn2_extra.txt, and modifies ignored files.
    fs::write(repo.path().join("app.txt"), "v3 turn 2\n").unwrap();
    fs::remove_file(repo.path().join("turn1_only.txt")).unwrap();
    fs::write(repo.path().join("turn2_extra.txt"), "remove on revert\n").unwrap();
    fs::write(
        repo.path().join("notes.ignored"),
        "updated ignored content\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("new_ignored.ignored"),
        "brand new ignored\n",
    )
    .unwrap();

    // Missing checkpoint ref MUST fail closed with CheckpointNotFound.
    let missing_ref = checkpoint_ref_name(&tid, &TurnId::new("trn_missing").unwrap());
    let missing_err = restore_checkpoint_preserving_ignored(repo.path(), &missing_ref).unwrap_err();
    assert!(matches!(missing_err, WorktreeError::CheckpointNotFound));
    assert_eq!(missing_err.rpc_code(), RpcErrorCode::NotFound);

    // Ref outside refs/oap/checkpoints/ MUST fail closed with InvalidRef.
    let bad_ref_err =
        restore_checkpoint_preserving_ignored(repo.path(), "refs/heads/main").unwrap_err();
    assert!(matches!(bad_ref_err, WorktreeError::InvalidRef(_)));

    // Restore turn 1 checkpoint -> tracked/authored files restored, ALL .gitignore'd files preserved!
    let restored = restore_checkpoint_preserving_ignored(repo.path(), &ckpt1.git_ref).unwrap();
    assert!(restored.contains(&"app.txt".to_owned()));
    assert!(restored.contains(&"turn1_only.txt".to_owned()));
    assert!(restored.contains(&"turn2_extra.txt".to_owned()));
    assert_eq!(
        fs::read_to_string(repo.path().join("app.txt")).unwrap(),
        "v2 turn 1\n"
    );
    assert_eq!(
        fs::read_to_string(repo.path().join("turn1_only.txt")).unwrap(),
        "from turn 1\n"
    );
    assert!(!repo.path().join("turn2_extra.txt").exists());
    assert_eq!(
        fs::read_to_string(repo.path().join("notes.ignored")).unwrap(),
        "updated ignored content\n"
    );
    assert_eq!(
        fs::read_to_string(repo.path().join("new_ignored.ignored")).unwrap(),
        "brand new ignored\n"
    );
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.local")).unwrap(),
        "LOCAL_FLAG=keep\n"
    );
    assert_eq!(
        current_head(repo.path()).unwrap().as_deref(),
        Some(head_start.as_str())
    );

    // Disallowed repo-local git config MUST fail closed with UnsafeGitConfig.
    git(
        repo.path(),
        &["config", "--local", "filter.evil.smudge", "echo pwned"],
    );
    let unsafe_err =
        restore_checkpoint_preserving_ignored(repo.path(), &ckpt1.git_ref).unwrap_err();
    assert!(matches!(unsafe_err, WorktreeError::UnsafeGitConfig(_)));
    assert_eq!(unsafe_err.rpc_code(), RpcErrorCode::Forbidden);
}

fn reviewed_paths(workspace: &Path) -> CommitOptions {
    let review = extract_diff(
        workspace,
        &DiffOptions {
            scope: DiffScope::Uncommitted,
            ..DiffOptions::default()
        },
    )
    .unwrap();
    CommitOptions {
        message: "reviewed changes".to_owned(),
        stage_all: false,
        paths: review.files.into_iter().map(|file| file.path).collect(),
        expected_diff_sha256: Some(review.diff_sha256),
        push: false,
        allow_hooks: false,
    }
}

#[test]
fn restore_refuses_ignored_file_and_directory_collisions_before_any_delete() {
    for directory in [false, true] {
        let repo = init_temp_repo();
        let root = repo.path();
        let dest = root.join("checkpoint.txt");
        fs::write(&dest, "checkpoint content").unwrap();
        let checkpoint = capture_hidden_checkpoint(
            root,
            &ThreadId::new("thr_collision").unwrap(),
            &TurnId::new("trn_collision").unwrap(),
            None,
        )
        .unwrap();
        fs::write(root.join("added.txt"), "unrelated").unwrap();
        let protected = if directory {
            fs::remove_file(&dest).unwrap();
            fs::create_dir_all(dest.join("nested")).unwrap();
            fs::write(dest.join("other.txt"), "ordinary").unwrap();
            dest.join("nested/secret")
        } else {
            dest.clone()
        };
        fs::write(
            root.join(".git/info/exclude"),
            if directory {
                "secret\n"
            } else {
                "checkpoint.txt\n"
            },
        )
        .unwrap();
        fs::write(&protected, "preserve").unwrap();

        let err = restore_checkpoint_preserving_ignored(root, &checkpoint.git_ref).unwrap_err();
        assert!(matches!(err, WorktreeError::InvalidPath(_)));
        assert_eq!(fs::read_to_string(&protected).unwrap(), "preserve");
        assert_eq!(
            fs::read_to_string(root.join("added.txt")).unwrap(),
            "unrelated"
        );
        if directory {
            assert_eq!(
                fs::read_to_string(dest.join("other.txt")).unwrap(),
                "ordinary"
            );
            fs::remove_file(protected).unwrap();
            fs::remove_dir(dest.join("nested")).unwrap();
            restore_checkpoint_preserving_ignored(root, &checkpoint.git_ref).unwrap();
            assert_eq!(fs::read_to_string(dest).unwrap(), "checkpoint content");
        }
    }
}

#[test]
fn restore_deletes_literal_paths_and_preserves_ignored_tracked_deletion() {
    let repo = init_temp_repo();
    let root = repo.path();
    fs::remove_file(root.join("shared.txt")).unwrap();
    let checkpoint = capture_hidden_checkpoint(
        root,
        &ThreadId::new("thr_ignored").unwrap(),
        &TurnId::new("trn_ignored").unwrap(),
        None,
    )
    .unwrap();
    fs::write(root.join(".git/info/exclude"), "shared.txt\n").unwrap();
    fs::write(root.join("shared.txt"), "local").unwrap();
    fs::write(root.join(":extra.txt"), "remove").unwrap();
    let restored = restore_checkpoint_preserving_ignored(root, &checkpoint.git_ref).unwrap();
    assert_eq!(restored, vec![":extra.txt"]);
    assert_eq!(
        fs::read_to_string(root.join("shared.txt")).unwrap(),
        "local"
    );
    assert!(!root.join(":extra.txt").exists());
}

#[test]
fn forced_removal_stops_when_recovery_ref_cannot_be_written() {
    let repo = init_temp_repo();
    let parent = TempDir::new().unwrap();
    let wt = add_worktree(
        repo.path(),
        &parent.path().join("unmerged"),
        Some("unmerged"),
        Some("main"),
    )
    .unwrap();
    fs::write(wt.path.join("orphan"), "keep").unwrap();
    git(&wt.path, &["add", "orphan"]);
    git(&wt.path, &["commit", "-m", "unmerged"]);
    git(&wt.path, &["switch", "--detach"]);
    git(repo.path(), &["update-ref", "refs/oap/reclaimed", "HEAD"]);
    let head = current_head(&wt.path).unwrap();
    let err = remove_worktree(repo.path(), &wt.path, true).unwrap_err();
    assert!(matches!(
        err,
        WorktreeError::GitCommandFailed {
            command: "update-ref",
            ..
        }
    ));
    assert_eq!(current_head(&wt.path).unwrap(), head);
    assert_eq!(fs::read_to_string(wt.path.join("orphan")).unwrap(), "keep");
}

#[test]
fn reviewed_subdirectory_paths_scan_and_commit_only_the_workspace() {
    let repo = init_temp_repo();
    let root = repo.path();
    let app = root.join("app");
    fs::create_dir(&app).unwrap();
    fs::write(app.join("page.tsx"), "selected").unwrap();
    fs::write(root.join("README.md"), "sibling").unwrap();
    git(root, &["add", "README.md"]);
    let opts = reviewed_paths(&app);
    assert_eq!(opts.paths, vec!["app/page.tsx"]);
    let mut scanned = false;
    scan_workspace_candidate_bytes(&app, Some(&opts.paths), &mut |_, chunk| {
        scanned |= chunk == b"selected";
        Ok(())
    })
    .unwrap();
    assert!(scanned);
    commit_local_changes(&app, &opts).unwrap();
    assert_eq!(git(root, &["show", "HEAD:app/page.tsx"]), "selected");
    assert_eq!(git(root, &["show", "HEAD:README.md"]), "# initial");
    assert_eq!(git(root, &["diff", "--cached", "--name-only"]), "README.md");
}

#[cfg(unix)]
#[test]
fn scoped_commit_treats_route_brackets_and_wildcards_literally() {
    let repo = init_temp_repo();
    let root = repo.path();
    let paths = ["app/[slug]/page.tsx", "app/?.txt", "app/*.txt"];
    fs::create_dir_all(root.join("app/[slug]")).unwrap();
    for path in paths {
        fs::write(root.join(path), path).unwrap();
    }
    fs::write(root.join("app/a.txt"), "outside selection").unwrap();
    let mut opts = reviewed_paths(root);
    opts.expected_diff_sha256 = None;
    opts.paths = paths.map(str::to_owned).to_vec();
    scan_workspace_candidate_bytes(root, Some(&opts.paths), &mut |_, _| Ok(())).unwrap();
    commit_local_changes(root, &opts).unwrap();
    for path in paths {
        assert_eq!(git(root, &["show", &format!("HEAD:{path}")]), path);
    }
    assert_eq!(git(root, &["ls-tree", "HEAD", "--", "app/a.txt"]), "");
}

#[test]
fn scoped_commit_rejects_in_progress_git_operations_and_unmerged_entries() {
    let repo = init_temp_repo();
    let root = repo.path();
    fs::write(root.join("shared.txt"), "incoming").unwrap();
    git(root, &["add", "shared.txt"]);
    git(root, &["commit", "-m", "incoming"]);
    git(root, &["switch", "-c", "other", "HEAD~"]);
    fs::write(root.join("shared.txt"), "ours").unwrap();
    git(root, &["add", "shared.txt"]);
    git(root, &["commit", "-m", "our version"]);
    fs::write(root.join("README.md"), "selected").unwrap();
    let mut opts = reviewed_paths(root);
    let head = current_head(root).unwrap();
    let index = fs::read(root.join(".git/index")).unwrap();
    for name in [
        "MERGE_HEAD",
        "REBASE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
    ] {
        let marker = root.join(".git").join(name);
        fs::write(&marker, git(root, &["rev-parse", "main"])).unwrap();
        assert!(matches!(
            commit_local_changes(root, &opts),
            Err(WorktreeError::CommitInProgress)
        ));
        assert_eq!(current_head(root).unwrap(), head);
        assert_eq!(fs::read(root.join(".git/index")).unwrap(), index);
        fs::remove_file(marker).unwrap();
    }
    for name in ["rebase-merge", "rebase-apply", "sequencer"] {
        let marker = root.join(".git").join(name);
        fs::create_dir(&marker).unwrap();
        assert!(matches!(
            commit_local_changes(root, &opts),
            Err(WorktreeError::CommitInProgress)
        ));
        fs::remove_dir(marker).unwrap();
    }
    git(root, &["read-tree", "-m", "HEAD~", "HEAD", "main"]);
    let unmerged = git(root, &["ls-files", "--unmerged"]);
    assert!(unmerged.contains("shared.txt"));
    opts.expected_diff_sha256 = None;
    assert!(matches!(
        commit_local_changes(root, &opts),
        Err(WorktreeError::CommitInProgress)
    ));
    assert_eq!(git(root, &["ls-files", "--unmerged"]), unmerged);
    assert_eq!(current_head(root).unwrap(), head);
}

#[test]
fn failed_head_update_leaves_index_and_staged_sibling_intact() {
    for guarded in [false, true] {
        let repo = init_temp_repo();
        let root = repo.path();
        fs::write(root.join("shared.txt"), "reviewed").unwrap();
        let mut opts = reviewed_paths(root);
        if !guarded {
            opts.expected_diff_sha256 = None;
        }
        fs::write(root.join("README.md"), "staged sibling").unwrap();
        git(root, &["add", "README.md"]);
        let index = fs::read(root.join(".git/index")).unwrap();
        let head = current_head(root).unwrap();
        fs::write(root.join(".git/refs/heads/main.lock"), "busy").unwrap();
        assert!(matches!(
            commit_local_changes(root, &opts),
            Err(WorktreeError::GitCommandFailed {
                command: "update-ref",
                ..
            })
        ));
        assert_eq!(current_head(root).unwrap(), head);
        assert_eq!(fs::read(root.join(".git/index")).unwrap(), index);
        assert!(!root.join(".git/index.lock").exists());
    }
}

#[cfg(unix)]
#[test]
fn reviewed_directory_replacement_commits_old_children_without_following_links() {
    for symlink in [false, true] {
        let repo = init_temp_repo();
        let root = repo.path();
        let dir = root.join("app");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("old.txt"), "tracked").unwrap();
        git(root, &["add", "app"]);
        git(root, &["commit", "-m", "directory"]);
        fs::remove_file(dir.join("old.txt")).unwrap();
        fs::remove_dir(&dir).unwrap();
        if symlink {
            std::os::unix::fs::symlink("README.md", &dir).unwrap();
        } else {
            fs::write(&dir, "regular file").unwrap();
        }
        let opts = reviewed_paths(root);
        assert!(opts.paths.iter().any(|path| path == "app/old.txt"));
        assert!(opts.paths.iter().any(|path| path == "app"));
        if symlink {
            let mut invalid = opts.clone();
            invalid.paths.push("app/untracked".to_owned());
            assert!(matches!(
                commit_local_changes(root, &invalid),
                Err(WorktreeError::InvalidPath(_))
            ));
        }
        scan_workspace_candidate_bytes(root, Some(&opts.paths), &mut |_, _| Ok(())).unwrap();
        commit_local_changes(root, &opts).unwrap();
        assert_eq!(
            git(root, &["ls-tree", "-r", "--name-only", "HEAD", "--", "app"]),
            "app"
        );
        assert_eq!(
            git(root, &["show", "HEAD:app"]),
            if symlink { "README.md" } else { "regular file" }
        );
        assert_eq!(git(root, &["status", "--porcelain"]), "");
    }
}

#[cfg(unix)]
#[test]
fn scoped_child_deletion_leaves_replacement_uncommitted_in_subdirectory() {
    for symlink in [false, true] {
        let repo = init_temp_repo();
        let root = repo.path();
        let ws = root.join("pkg");
        let dir = ws.join("app");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("old.txt"), "tracked").unwrap();
        git(root, &["add", "pkg"]);
        git(root, &["commit", "-m", "tracked child"]);
        fs::remove_file(dir.join("old.txt")).unwrap();
        fs::remove_dir(&dir).unwrap();
        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join("old.txt"), "external").unwrap();
        if symlink {
            std::os::unix::fs::symlink(outside.path(), &dir).unwrap();
        } else {
            fs::write(&dir, "replacement").unwrap();
        }
        let mut opts = reviewed_paths(&ws);
        opts.expected_diff_sha256 = None;
        opts.paths = vec!["pkg/app/old.txt".to_owned()];
        scan_workspace_candidate_bytes(&ws, Some(&opts.paths), &mut |label, chunk| {
            assert_ne!(chunk, b"external", "read outside workspace at {label}");
            Ok(())
        })
        .unwrap();
        commit_local_changes(&ws, &opts).unwrap();
        assert_eq!(git(root, &["ls-tree", "-r", "HEAD", "--", "pkg/app"]), "");
        assert_eq!(git(root, &["diff", "--cached", "--name-only"]), "");
        assert_eq!(
            git(root, &["status", "--porcelain", "--untracked-files=all"]),
            "?? pkg/app"
        );
        assert_eq!(
            fs::read_to_string(outside.path().join("old.txt")).unwrap(),
            "external"
        );
    }
}

#[cfg(unix)]
#[test]
fn revert_and_undo_preserve_ignored_hard_links_and_later_edits()
-> Result<(), Box<dyn std::error::Error>> {
    use oap_worktree::git::{prepare_checkpoint_restore, rollback_checkpoint_restore};

    let repo = init_temp_repo();
    let root = repo.path();
    let checkpoint = capture_hidden_checkpoint(
        root,
        &ThreadId::new("thr_undo")?,
        &TurnId::new("trn_undo")?,
        None,
    )?;
    fs::write(root.join(".git/info/exclude"), "private\n")?;
    let file = root.join("README.md");
    let private = root.join("private");
    fs::write(&file, "before")?;
    fs::hard_link(&file, &private)?;
    let restore = prepare_checkpoint_restore(root, &checkpoint.git_ref)?;
    let tree = restore.before_tree.clone();
    restore.apply()?;
    assert_eq!(fs::read_to_string(&private)?, "before");
    assert_eq!(fs::read_to_string(&file)?, "# initial\n");
    fs::write(&file, "later")?;
    assert!(matches!(
        rollback_checkpoint_restore(root, &tree, &checkpoint.commit_sha),
        Err(WorktreeError::DiffDrifted)
    ));
    assert_eq!(fs::read_to_string(&file)?, "later");
    Ok(())
}

#[cfg(unix)]
#[test]
fn depth_two_dir_file_and_symlink_revert_force_added_stage_all_and_even_branch_base()
-> Result<(), Box<dyn std::error::Error>> {
    use oap_worktree::git::{prepare_checkpoint_restore, rollback_checkpoint_restore};

    let repo = init_temp_repo();
    let root = repo.path();

    // Branch diff on main with no unique commits returns HEAD (never HEAD~1).
    fs::write(root.join("second.txt"), "second\n")?;
    git(root, &["add", "second.txt"]);
    git(root, &["commit", "-m", "second"]);
    let head = git(root, &["rev-parse", "HEAD"]);
    let branch_diff = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Branch,
            ..DiffOptions::default()
        },
    )?;
    assert_eq!(branch_diff.base_ref, head);
    assert_eq!(branch_diff.files, Vec::new());

    // Force-added ignored staged file stays included when stage_all is true.
    fs::write(root.join(".gitignore"), "gen/\n")?;
    git(root, &["add", ".gitignore"]);
    git(root, &["commit", "-m", "ignore gen"]);
    fs::create_dir_all(root.join("gen"))?;
    fs::write(root.join("gen/out.txt"), "keep force added\n")?;
    git(root, &["add", "-f", "gen/out.txt"]);
    let uncommitted_diff = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Uncommitted,
            ..DiffOptions::default()
        },
    )?;
    assert!(
        uncommitted_diff
            .files
            .iter()
            .any(|f| f.path == "gen/out.txt"),
        "Uncommitted review diff must include force-added staged entries"
    );
    let committed = commit_local_changes(
        root,
        &CommitOptions {
            message: "feat: include force added".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: Some(uncommitted_diff.diff_sha256),
            push: false,
            allow_hooks: false,
        },
    )?;
    assert!(
        git(
            root,
            &["ls-tree", "-r", "--name-only", &committed.commit_sha]
        )
        .lines()
        .any(|l| l == "gen/out.txt"),
        "stage_all must preserve force-added staged entries"
    );

    // Depth-2 directory <-> file revert AND rollback both succeed.
    fs::create_dir_all(root.join("pkg/sub"))?;
    fs::write(root.join("pkg/sub/file.txt"), "nested\n")?;
    git(root, &["add", "pkg/sub/file.txt"]);
    git(root, &["commit", "-m", "add nested dir"]);
    let before_swap = capture_hidden_checkpoint(
        root,
        &ThreadId::new("thr_d2")?,
        &TurnId::new("trn_d2_before")?,
        None,
    )?;
    fs::remove_dir_all(root.join("pkg"))?;
    fs::write(root.join("pkg"), "now a file\n")?;
    let plan = prepare_checkpoint_restore(root, &before_swap.git_ref)?;
    let undo_tree = plan.before_tree.clone();
    plan.apply()?;
    assert_eq!(
        fs::read_to_string(root.join("pkg/sub/file.txt"))?,
        "nested\n"
    );
    rollback_checkpoint_restore(root, &undo_tree, &before_swap.commit_sha)?;
    assert_eq!(fs::read_to_string(root.join("pkg"))?, "now a file\n");

    // Depth-2 directory <-> symlink revert AND rollback both succeed.
    fs::write(root.join("sym_target.txt"), "target\n")?;
    fs::remove_file(root.join("pkg"))?;
    std::os::unix::fs::symlink("sym_target.txt", root.join("pkg"))?;
    let sym_plan = prepare_checkpoint_restore(root, &before_swap.git_ref)?;
    let sym_undo = sym_plan.before_tree.clone();
    sym_plan.apply()?;
    assert_eq!(
        fs::read_to_string(root.join("pkg/sub/file.txt"))?,
        "nested\n"
    );
    rollback_checkpoint_restore(root, &sym_undo, &before_swap.commit_sha)?;
    assert!(
        fs::symlink_metadata(root.join("pkg"))?
            .file_type()
            .is_symlink()
    );
    Ok(())
}

#[test]
fn path_scoped_commit_honors_cached_removal_of_ignored_file_with_expected_digest()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = init_temp_repo();
    let root = repo.path();

    fs::write(root.join("app.log"), "keep on disk\n")?;
    git(root, &["add", "app.log"]);
    git(root, &["commit", "-m", "track app.log"]);

    fs::write(root.join(".gitignore"), "*.log\n")?;
    git(root, &["rm", "--cached", "app.log"]);
    assert_eq!(fs::read_to_string(root.join("app.log"))?, "keep on disk\n");

    let uncommitted = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Uncommitted,
            ..DiffOptions::default()
        },
    )?;
    assert!(
        uncommitted.files.iter().any(|f| f.path == ".gitignore"),
        "expected .gitignore in uncommitted diff: {:?}",
        uncommitted.files
    );
    assert!(
        uncommitted
            .files
            .iter()
            .any(|f| f.path == "app.log" && f.status == DiffFileStatus::Deleted),
        "expected deleted app.log in uncommitted diff: {:?}",
        uncommitted.files
    );

    let reviewed_paths: Vec<String> = uncommitted.files.iter().map(|f| f.path.clone()).collect();
    scan_workspace_candidate_bytes(root, Some(&reviewed_paths), &mut |_, _| Ok(()))?;

    let committed = commit_local_changes(
        root,
        &CommitOptions {
            message: "chore: untrack ignored log".to_owned(),
            stage_all: false,
            paths: reviewed_paths,
            expected_diff_sha256: Some(uncommitted.diff_sha256),
            push: false,
            allow_hooks: false,
        },
    )?;
    let tree_files = git(
        root,
        &["ls-tree", "-r", "--name-only", &committed.commit_sha],
    );
    assert!(tree_files.lines().any(|l| l == ".gitignore"));
    assert!(!tree_files.lines().any(|l| l == "app.log"));
    assert_eq!(fs::read_to_string(root.join("app.log"))?, "keep on disk\n");
    assert_eq!(git(root, &["status", "--porcelain"]), "");
    Ok(())
}

#[test]
fn preview_scan_catches_utf16_canary_in_force_added_ignored_file()
-> Result<(), Box<dyn std::error::Error>> {
    fn encode_utf16le_bom(text: &str) -> Vec<u8> {
        let mut out = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    let repo = init_temp_repo();
    let root = repo.path();

    fs::write(root.join(".gitignore"), "gen/\n")?;
    fs::write(
        root.join(".gitattributes"),
        "gen/*.txt working-tree-encoding=UTF-16\n",
    )?;
    git(root, &["add", ".gitignore", ".gitattributes"]);
    git(root, &["commit", "-m", "ignore gen with utf16 attribute"]);

    fs::create_dir_all(root.join("gen"))?;
    fs::write(root.join("gen/utf16.txt"), encode_utf16le_bom("clean\n"))?;
    git(root, &["add", "-f", "gen/utf16.txt"]);

    let canary = b"CANARY_UTF16_FORCE_ADDED_999";
    fs::write(
        root.join("gen/utf16.txt"),
        encode_utf16le_bom("CANARY_UTF16_FORCE_ADDED_999\n"),
    )?;

    let mut check = |label: &str, bytes: &[u8]| -> Result<(), String> {
        if bytes.windows(canary.len()).any(|w| w == canary) {
            Err(format!("canary detected in {label}"))
        } else {
            Ok(())
        }
    };

    assert!(matches!(
        scan_workspace_candidate_bytes(root, None, &mut check),
        Err(WorktreeError::ContentBlocked(_))
    ));
    assert!(matches!(
        scan_workspace_candidate_bytes(root, Some(&["gen/utf16.txt".to_owned()]), &mut check),
        Err(WorktreeError::ContentBlocked(_))
    ));
    assert_eq!(git(root, &["show", ":gen/utf16.txt"]), "clean");
    Ok(())
}

#[test]
fn same_second_edit_preserved_across_uncommitted_diff_and_commits()
-> Result<(), Box<dyn std::error::Error>> {
    use std::time::{Duration, SystemTime};

    fn set_mtime(path: &Path, t: SystemTime) -> Result<(), Box<dyn std::error::Error>> {
        let file = fs::OpenOptions::new().write(true).open(path)?;
        file.set_times(fs::FileTimes::new().set_modified(t))?;
        Ok(())
    }

    fn stage_racily_clean(
        root: &Path,
        name: &str,
        staged: &str,
        edited: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let t0 = SystemTime::now() - Duration::from_secs(5);
        let file = root.join(name);
        fs::write(&file, staged)?;
        set_mtime(&file, t0)?;
        git(root, &["add", name]);
        fs::write(&file, edited)?;
        set_mtime(&file, t0)?;
        set_mtime(&root.join(".git/index"), t0)?;
        Ok(())
    }

    let repo = init_temp_repo();
    let root = repo.path();
    git(root, &["config", "core.trustctime", "false"]);
    git(root, &["config", "core.checkStat", "minimal"]);

    // Check A: Uncommitted diff sees same-second edit to `f` ("2", not "1").
    stage_racily_clean(root, "f", "1\n", "2\n")?;
    let diff = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Uncommitted,
            include_patch: true,
            ..DiffOptions::default()
        },
    )?;
    let f_entry = diff
        .files
        .iter()
        .find(|f| f.path == "f")
        .expect("expected f in uncommitted diff");
    let f_patch = f_entry.patch.as_deref().unwrap_or("");
    assert!(
        f_patch.lines().any(|l| l == "+2") && !f_patch.lines().any(|l| l == "+1"),
        "expected +2 patch for racily-clean f, got: {f_patch}"
    );

    // Check B: unrelated path-scoped commit preserves `f`'s racily-clean edit.
    fs::write(root.join("other.txt"), "other\n")?;
    commit_local_changes(
        root,
        &CommitOptions {
            message: "chore: commit unrelated".to_owned(),
            stage_all: false,
            paths: vec!["other.txt".to_owned()],
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )?;
    assert!(
        git(root, &["diff", "--", "f"]).contains("+2"),
        "unrelated commit hid racily-clean edit to f"
    );
    assert!(
        !git(root, &["status", "--porcelain", "--", "f"]).is_empty(),
        "f must remain modified after unrelated commit"
    );

    // Check C: path-scoped commit of `f` with expected_diff_sha256 records "2".
    let diff_c = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Uncommitted,
            ..DiffOptions::default()
        },
    )?;
    commit_local_changes(
        root,
        &CommitOptions {
            message: "feat: commit f".to_owned(),
            stage_all: false,
            paths: vec!["f".to_owned()],
            expected_diff_sha256: Some(diff_c.diff_sha256),
            push: false,
            allow_hooks: false,
        },
    )?;
    assert_eq!(git(root, &["show", "HEAD:f"]), "2");
    assert_eq!(git(root, &["status", "--porcelain"]), "");

    // Check D: stage_all commit on racily-clean `g` records "b".
    stage_racily_clean(root, "g", "a\n", "b\n")?;
    let diff_d = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Uncommitted,
            ..DiffOptions::default()
        },
    )?;
    commit_local_changes(
        root,
        &CommitOptions {
            message: "feat: commit g".to_owned(),
            stage_all: true,
            paths: Vec::new(),
            expected_diff_sha256: Some(diff_d.diff_sha256),
            push: false,
            allow_hooks: false,
        },
    )?;
    assert_eq!(git(root, &["show", "HEAD:g"]), "b");
    assert_eq!(git(root, &["status", "--porcelain"]), "");
    Ok(())
}

#[test]
fn path_scoped_commit_handles_staged_removed_ignored_dir_and_submodule()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = init_temp_repo();
    let root = repo.path();

    // Part 1: File replaced by ignored directory with force-added child; unrelated staged file kept.
    fs::write(root.join("pkg"), "old file\n")?;
    fs::write(root.join("other.txt"), "v1\n")?;
    git(root, &["add", "pkg", "other.txt"]);
    git(root, &["commit", "-m", "initial pkg and other"]);

    fs::write(root.join("other.txt"), "staged unrelated\n")?;
    git(root, &["add", "other.txt"]);

    fs::write(root.join(".gitignore"), "pkg/\n")?;
    fs::remove_file(root.join("pkg"))?;
    fs::create_dir_all(root.join("pkg"))?;
    fs::write(root.join("pkg/x"), "child\n")?;
    git(root, &["add", "-f", "pkg/x"]);

    let paths = vec![
        ".gitignore".to_owned(),
        "pkg".to_owned(),
        "pkg/x".to_owned(),
    ];
    scan_workspace_candidate_bytes(root, Some(&paths), &mut |_, _| Ok(()))?;
    let committed = commit_local_changes(
        root,
        &CommitOptions {
            message: "feat: replace pkg with dir".to_owned(),
            stage_all: false,
            paths,
            expected_diff_sha256: None,
            push: false,
            allow_hooks: false,
        },
    )?;
    let tree_files = git(
        root,
        &["ls-tree", "-r", "--name-only", &committed.commit_sha],
    );
    assert!(tree_files.lines().any(|l| l == ".gitignore"));
    assert!(tree_files.lines().any(|l| l == "pkg/x"));
    assert!(!tree_files.lines().any(|l| l == "pkg"));
    assert_eq!(
        git(
            root,
            &["show", &format!("{}:other.txt", committed.commit_sha)]
        ),
        "v1"
    );
    assert!(
        git(root, &["diff", "--cached", "--name-only"])
            .lines()
            .any(|l| l == "other.txt")
    );
    git(root, &["commit", "-m", "commit other"]);

    // Part 2: Ignored submodule removed with `git rm --cached sub`.
    let sub_dir = root.join("sub");
    fs::create_dir_all(&sub_dir)?;
    git(&sub_dir, &["init"]);
    git(&sub_dir, &["config", "user.name", "Test"]);
    git(&sub_dir, &["config", "user.email", "test@example.com"]);
    fs::write(sub_dir.join("a.txt"), "sub content\n")?;
    git(&sub_dir, &["add", "a.txt"]);
    git(&sub_dir, &["commit", "-m", "sub init"]);

    git(root, &["add", "sub"]);
    git(root, &["commit", "-m", "add sub"]);

    fs::write(root.join(".gitignore"), "pkg/\nsub/\n")?;
    git(root, &["rm", "--cached", "sub"]);

    let uncommitted = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Uncommitted,
            ..DiffOptions::default()
        },
    )?;
    assert!(uncommitted.files.iter().any(|f| f.path == ".gitignore"));
    assert!(
        uncommitted
            .files
            .iter()
            .any(|f| f.path == "sub" && f.status == DiffFileStatus::Deleted),
        "expected deleted sub in uncommitted diff: {:?}",
        uncommitted.files
    );

    let reviewed_paths: Vec<String> = uncommitted.files.iter().map(|f| f.path.clone()).collect();
    scan_workspace_candidate_bytes(root, Some(&reviewed_paths), &mut |_, _| Ok(()))?;
    let sub_committed = commit_local_changes(
        root,
        &CommitOptions {
            message: "chore: untrack ignored submodule".to_owned(),
            stage_all: false,
            paths: reviewed_paths,
            expected_diff_sha256: Some(uncommitted.diff_sha256),
            push: false,
            allow_hooks: false,
        },
    )?;
    assert!(
        !git(
            root,
            &["ls-tree", "-r", "--name-only", &sub_committed.commit_sha]
        )
        .lines()
        .any(|l| l == "sub")
    );
    assert!(sub_dir.is_dir());

    // Part 3: File moved into an ignored directory with similar content (Git reports R moved -> moved/x).
    fs::write(
        root.join("moved"),
        "same line 1\nsame line 2\nsame line 3\n",
    )?;
    git(root, &["add", "moved"]);
    git(root, &["commit", "-m", "add moved file"]);

    fs::write(root.join(".gitignore"), "pkg/\nsub/\nmoved/\n")?;
    fs::remove_file(root.join("moved"))?;
    fs::create_dir_all(root.join("moved"))?;
    fs::write(
        root.join("moved/x"),
        "same line 1\nsame line 2\nsame line 3\nappended\n",
    )?;
    git(root, &["add", "-f", "moved/x"]);

    let moved_uncommitted = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Uncommitted,
            ..DiffOptions::default()
        },
    )?;
    let mut moved_paths = Vec::new();
    for file in &moved_uncommitted.files {
        if let Some(ref old_path) = file.old_path {
            moved_paths.push(old_path.clone());
        }
        moved_paths.push(file.path.clone());
    }
    scan_workspace_candidate_bytes(root, Some(&moved_paths), &mut |_, _| Ok(()))?;
    let moved_committed = commit_local_changes(
        root,
        &CommitOptions {
            message: "feat: move file into ignored dir".to_owned(),
            stage_all: false,
            paths: moved_paths,
            expected_diff_sha256: Some(moved_uncommitted.diff_sha256),
            push: false,
            allow_hooks: false,
        },
    )?;
    let moved_tree = git(
        root,
        &["ls-tree", "-r", "--name-only", &moved_committed.commit_sha],
    );
    assert!(moved_tree.lines().any(|l| l == "moved/x"));
    assert!(moved_tree.lines().any(|l| l == ".gitignore"));
    assert!(!moved_tree.lines().any(|l| l == "moved"));
    assert_eq!(git(root, &["status", "--porcelain"]), "");
    Ok(())
}

#[test]
fn branch_diff_reports_pr_eligibility_and_open_pr_rejects_base_branch()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = init_temp_repo();
    let root = repo.path();
    let bare = TempDir::new()?;
    git(bare.path(), &["init", "--bare", "-b", "main"]);
    git(
        root,
        &["remote", "add", "origin", bare.path().to_str().unwrap()],
    );
    git(root, &["push", "-u", "origin", "main"]);
    git(root, &["remote", "set-head", "origin", "main"]);

    // On default branch (`main`) even with a new commit ahead of origin/main: NOT PR-eligible.
    fs::write(root.join("on_main.txt"), "main commit\n")?;
    git(root, &["add", "on_main.txt"]);
    git(root, &["commit", "-m", "ahead on main"]);
    let main_branch_diff = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Branch,
            ..DiffOptions::default()
        },
    )?;
    assert_eq!(main_branch_diff.current_branch.as_deref(), Some("main"));
    assert_eq!(main_branch_diff.pr_eligible, Some(false));
    assert!(
        main_branch_diff
            .pr_ineligible_reason
            .as_deref()
            .is_some_and(|r| r.contains("default branch"))
    );

    // open_pull_request rejects branch == base_branch directly.
    let main_sha = current_head(root)?.unwrap();
    let err = open_pull_request(
        root,
        &OpenPrOptions {
            title: "Should fail".to_owned(),
            body: String::new(),
            base_branch: Some("main".to_owned()),
            draft: false,
            push_first: false,
            pinned_sha: main_sha,
            pinned_branch: "main".to_owned(),
            pinned_push_url: None,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorktreeError::PrUnavailable(_)));

    // Feature branch ahead of origin/main: PR-eligible!
    git(root, &["checkout", "-b", "feat/pr-check", "origin/main"]);
    fs::write(root.join("feat.txt"), "feature\n")?;
    git(root, &["add", "feat.txt"]);
    git(root, &["commit", "-m", "feature commit"]);
    let feat_diff = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Branch,
            ..DiffOptions::default()
        },
    )?;
    assert_eq!(feat_diff.current_branch.as_deref(), Some("feat/pr-check"));
    assert_eq!(feat_diff.pr_eligible, Some(true));
    assert_eq!(feat_diff.pr_ineligible_reason, None);

    // Detached HEAD: NOT PR-eligible.
    git(root, &["checkout", "--detach", "HEAD"]);
    let detached_diff = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Branch,
            ..DiffOptions::default()
        },
    )?;
    assert_eq!(detached_diff.current_branch, None);
    assert_eq!(detached_diff.pr_eligible, Some(false));
    assert!(
        detached_diff
            .pr_ineligible_reason
            .as_deref()
            .is_some_and(|r| r.contains("Detached HEAD"))
    );

    // Repo without origin remote: NOT PR-eligible.
    git(root, &["checkout", "feat/pr-check"]);
    git(root, &["remote", "remove", "origin"]);
    let no_remote_diff = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Branch,
            ..DiffOptions::default()
        },
    )?;
    assert_eq!(no_remote_diff.pr_eligible, Some(false));
    assert!(
        no_remote_diff
            .pr_ineligible_reason
            .as_deref()
            .is_some_and(|r| r.contains("origin remote"))
    );

    // Non-`main` `origin/HEAD` (`develop`) becomes the default base for diff, eligibility,
    // and `open_pull_request` (when `base_branch: None`). A pruned stale `origin/HEAD` falls back.
    let dev_bare = TempDir::new()?;
    git(dev_bare.path(), &["init", "--bare", "-b", "develop"]);
    git(
        root,
        &["remote", "add", "origin", dev_bare.path().to_str().unwrap()],
    );
    git(root, &["checkout", "-B", "develop"]);
    git(root, &["push", "-u", "origin", "develop"]);
    git(root, &["remote", "set-head", "origin", "develop"]);
    fs::write(root.join("dev.txt"), "develop ahead\n")?;
    git(root, &["add", "dev.txt"]);
    git(root, &["commit", "-m", "ahead on develop"]);
    let dev_sha = current_head(root)?.unwrap();
    let dev_diff = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Branch,
            ..DiffOptions::default()
        },
    )?;
    assert_eq!(dev_diff.current_branch.as_deref(), Some("develop"));
    assert_eq!(dev_diff.pr_eligible, Some(false));
    let dev_pr_err = open_pull_request(
        root,
        &OpenPrOptions {
            title: "Should reject develop".to_owned(),
            body: String::new(),
            base_branch: None,
            draft: false,
            push_first: false,
            pinned_sha: dev_sha,
            pinned_branch: "develop".to_owned(),
            pinned_push_url: None,
        },
    )
    .unwrap_err();
    assert!(
        matches!(dev_pr_err, WorktreeError::PrUnavailable(msg) if msg.contains("base branch")),
        "expected base branch rejection for develop, got: {dev_pr_err:?}"
    );
    // Point `origin/HEAD` at a nonexistent target ref -> stale pointer ignored cleanly.
    git(
        root,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/pruned",
        ],
    );
    git(root, &["checkout", "-B", "main", "origin/develop"]);
    fs::write(root.join("main_ahead.txt"), "main commit\n")?;
    git(root, &["add", "main_ahead.txt"]);
    git(root, &["commit", "-m", "main ahead"]);
    let stale_diff = extract_diff(
        root,
        &DiffOptions {
            scope: DiffScope::Branch,
            ..DiffOptions::default()
        },
    )?;
    assert_eq!(stale_diff.pr_eligible, Some(false));
    assert!(
        stale_diff
            .pr_ineligible_reason
            .as_deref()
            .is_some_and(|r| r.contains("default branch"))
    );
    Ok(())
}

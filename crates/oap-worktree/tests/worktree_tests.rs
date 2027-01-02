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
    RollbackBranchState, TaintedCleanupStage, WorkspaceRuntime, WorkspaceSpec, WorktreeError,
    WorktreeHead, WorktreeIdentity, WorktreeInfo, add_worktree, capture_hidden_checkpoint,
    checkpoint_ref_name, cleanup_tainted_worktree, commit_local_changes,
    create_pull_request_on_remote_with_gh, current_branch, current_head, delete_checkpoint_ref,
    extract_diff, is_git_repository, list_worktrees, open_pull_request, open_pull_request_with_gh,
    parse_gh_repo_spec, preserve_reclaimed_commit, probe_git_repo, push_branch, push_commit_sha,
    remove_worktree, remove_worktree_checked, restore_checkpoint_preserving_ignored,
    rollback_worktree, rollback_worktree_checked, scan_commit_ref_bytes, scan_outgoing_push_bytes,
    scan_workspace_candidate_bytes, validate_commit_sha, validate_relative_path,
    validate_remote_name, verify_worktree_backlink,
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

fn wt_identity(wt: &WorktreeInfo) -> WorktreeIdentity {
    WorktreeIdentity {
        branch: wt.branch.clone(),
        head: WorktreeHead::from_option(wt.head_sha.clone()),
    }
}

#[test]
fn removal_and_both_rollback_paths_refuse_nested_registered_worktree_with_marker() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();
    let outer = add_worktree(
        repo.path(),
        &wt_parent.path().join("outer"),
        Some("feat/outer-nested"),
        Some("main"),
    )
    .unwrap();
    let outer_id = wt_identity(&outer);
    let child_path = outer.path.join("child-wt");
    let child = add_worktree(repo.path(), &child_path, Some("feat/child-nested"), None).unwrap();
    let marker_path = child.path.join("unsaved.txt");
    fs::write(&marker_path, "precious-nested-marker").unwrap();

    // Safe remove, forced remove, rollback, and both tainted cleanup stages must ALL refuse.
    assert!(matches!(
        remove_worktree(repo.path(), &outer.path, false),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("nested")
    ));
    assert!(matches!(
        remove_worktree(repo.path(), &outer.path, true),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("nested")
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &outer.path,
            outer.created_branch.as_deref(),
            Some(&outer_id),
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("nested")
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &outer.path,
            outer.created_branch.as_deref(),
            &outer_id,
            TaintedCleanupStage::NoCheckout,
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("nested")
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &outer.path,
            outer.created_branch.as_deref(),
            &outer_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("nested")
    ));

    // Verify marker bytes, nested registration, outer worktree, and branch all survived.
    assert_eq!(
        fs::read_to_string(&marker_path).unwrap(),
        "precious-nested-marker"
    );
    let wt_list = git(repo.path(), &["worktree", "list", "--porcelain"]);
    assert!(
        wt_list.contains(
            &child
                .path
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        )
    );
    assert!(outer.path.exists());
    assert_ne!(
        git(repo.path(), &["branch", "--list", "feat/outer-nested"]),
        ""
    );

    // R9 Finding 3: Force and Safe must also refuse a locked child worktree owned by a DIFFERENT repo B.
    let repo_b = init_temp_repo();
    let foreign_parent = add_worktree(
        repo.path(),
        &wt_parent.path().join("outer-foreign"),
        Some("feat/outer-foreign"),
        Some("main"),
    )
    .unwrap();
    fs::write(foreign_parent.path.join("unmerged.txt"), "tip\n").unwrap();
    git(&foreign_parent.path, &["add", "unmerged.txt"]);
    git(&foreign_parent.path, &["commit", "-m", "unmerged outer"]);
    let foreign_child = foreign_parent.path.join("nested");
    git(
        repo_b.path(),
        &[
            "worktree",
            "add",
            "--lock",
            "-b",
            "nested",
            &foreign_child.to_string_lossy(),
            "main",
        ],
    );
    let foreign_draft = foreign_child.join("draft");
    fs::write(&foreign_draft, "precious-foreign-draft").unwrap();
    assert!(matches!(
        remove_worktree(repo.path(), &foreign_parent.path, true),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("nested")
    ));
    assert!(matches!(
        remove_worktree(repo.path(), &foreign_parent.path, false),
        Err(WorktreeError::DirtyWorktree | WorktreeError::UnsafeRemoval(_))
    ));
    assert_eq!(
        fs::read_to_string(&foreign_draft).unwrap(),
        "precious-foreign-draft"
    );
    assert!(git(repo_b.path(), &["worktree", "list", "--porcelain"]).contains("locked"));
    assert_eq!(
        git(repo.path(), &["for-each-ref", "refs/oap/reclaimed/"]),
        ""
    );
    assert!(foreign_parent.path.exists());
}

#[test]
fn both_rollback_paths_refuse_dirty_targets_without_recursive_delete() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();

    // 1. Standard rollback_worktree and rollback_worktree_checked refuse untracked & modified files.
    let wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("dirty-rb"),
        Some("feat/dirty-rb"),
        Some("main"),
    )
    .unwrap();
    let wt_id = wt_identity(&wt);
    let untracked = wt.path.join("notes.txt");
    fs::write(&untracked, "keep-untracked").unwrap();
    assert!(matches!(
        rollback_worktree(repo.path(), &wt.path, wt.created_branch.as_deref()),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            Some(&wt_id),
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert_eq!(fs::read_to_string(&untracked).unwrap(), "keep-untracked");
    assert_ne!(git(repo.path(), &["branch", "--list", "feat/dirty-rb"]), "");

    fs::remove_file(&untracked).unwrap();
    fs::write(wt.path.join("README.md"), "modified-content\n").unwrap();
    assert!(matches!(
        rollback_worktree(repo.path(), &wt.path, wt.created_branch.as_deref()),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert_eq!(
        fs::read_to_string(wt.path.join("README.md")).unwrap(),
        "modified-content\n"
    );

    // 2. Tainted NoCheckout refuses any entry other than `.git` (no remove_dir_all fallback!).
    let no_checkout_dir = wt_parent.path().join("tainted-no-checkout");
    let no_checkout_str = no_checkout_dir.to_str().unwrap();
    git(
        repo.path(),
        &[
            "worktree",
            "add",
            "--no-checkout",
            "-b",
            "feat/tainted-nc",
            no_checkout_str,
            "main",
        ],
    );
    let nc_id = WorktreeIdentity {
        branch: Some("feat/tainted-nc".to_owned()),
        head: WorktreeHead::from_option(current_head(repo.path()).unwrap()),
    };
    let extra = no_checkout_dir.join("extra-file.txt");
    fs::write(&extra, "keep-nc").unwrap();
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &no_checkout_dir,
            Some("feat/tainted-nc"),
            &nc_id,
            TaintedCleanupStage::NoCheckout,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert_eq!(fs::read_to_string(&extra).unwrap(), "keep-nc");
    assert_ne!(
        git(repo.path(), &["branch", "--list", "feat/tainted-nc"]),
        ""
    );

    // Clean NoCheckout control succeeds.
    fs::remove_file(&extra).unwrap();
    cleanup_tainted_worktree(
        repo.path(),
        &no_checkout_dir,
        Some("feat/tainted-nc"),
        &nc_id,
        TaintedCleanupStage::NoCheckout,
    )
    .unwrap();
    assert!(!no_checkout_dir.exists());
    assert_eq!(
        git(repo.path(), &["branch", "--list", "feat/tainted-nc"]),
        ""
    );

    // 3. Tainted PostReset on a real populated checkout refuses untracked files and succeeds when
    //    only unstaged deletions remain against a clean index.
    let post_reset_wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("tainted-post-reset"),
        Some("feat/tainted-pr"),
        Some("main"),
    )
    .unwrap();
    let pr_id = wt_identity(&post_reset_wt);
    let pr_extra = post_reset_wt.path.join("keep-pr.txt");
    fs::write(&pr_extra, "keep-pr").unwrap();
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &post_reset_wt.path,
            Some("feat/tainted-pr"),
            &pr_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert_eq!(fs::read_to_string(&pr_extra).unwrap(), "keep-pr");
    assert_ne!(
        git(repo.path(), &["branch", "--list", "feat/tainted-pr"]),
        ""
    );

    // Remove the untracked file to verify a pristine populated PostReset control succeeds.
    fs::remove_file(&pr_extra).unwrap();
    cleanup_tainted_worktree(
        repo.path(),
        &post_reset_wt.path,
        Some("feat/tainted-pr"),
        &pr_id,
        TaintedCleanupStage::PostReset,
    )
    .unwrap();
    assert!(!post_reset_wt.path.exists());
    assert_eq!(
        git(repo.path(), &["branch", "--list", "feat/tainted-pr"]),
        ""
    );

    // Separate partial-reset control (clean index, tracked working copy missing -> ` D ` only).
    let partial_reset_wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("tainted-partial-reset"),
        Some("feat/tainted-partial"),
        Some("main"),
    )
    .unwrap();
    let partial_id = wt_identity(&partial_reset_wt);
    fs::remove_file(partial_reset_wt.path.join("README.md")).unwrap();
    cleanup_tainted_worktree(
        repo.path(),
        &partial_reset_wt.path,
        Some("feat/tainted-partial"),
        &partial_id,
        TaintedCleanupStage::PostReset,
    )
    .unwrap();
    assert!(!partial_reset_wt.path.exists());
    assert_eq!(
        git(repo.path(), &["branch", "--list", "feat/tainted-partial"]),
        ""
    );
}

#[test]
fn cleanup_and_removal_refuse_uninitialized_submodule_ignorecase_and_nested_dot_git() {
    let tmp = TempDir::new().unwrap();
    let repo = init_temp_repo();
    let sub_repo = tmp.path().join("sub-src");
    fs::create_dir_all(&sub_repo).unwrap();
    git(&sub_repo, &["init", "-b", "main"]);
    git(&sub_repo, &["config", "user.name", "Test"]);
    git(&sub_repo, &["config", "user.email", "test@example.com"]);
    fs::write(sub_repo.join("sub.txt"), "sub\n").unwrap();
    git(&sub_repo, &["add", "sub.txt"]);
    git(&sub_repo, &["commit", "-m", "sub init"]);
    let sub_sha = git(&sub_repo, &["rev-parse", "HEAD"]);
    git(
        repo.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_sha},child"),
        ],
    );
    fs::write(
        repo.path().join(".gitmodules"),
        format!(
            "[submodule \"child\"]\n\tpath = child\n\turl = {}\n",
            sub_repo.display()
        ),
    )
    .unwrap();
    fs::write(repo.path().join("note"), "base\n").unwrap();
    git(repo.path(), &["add", ".gitmodules", "note"]);
    git(repo.path(), &["commit", "-m", "add gitlink and note"]);

    // 1. Draft inside an uninitialized submodule directory blocks Safe, Rollback, and PostReset.
    let wt = add_worktree(
        repo.path(),
        &tmp.path().join("sub-wt"),
        Some("feat/sub-wt"),
        Some("main"),
    )
    .unwrap();
    let wt_id = wt_identity(&wt);
    let sub_draft = wt.path.join("child/draft");
    fs::create_dir_all(sub_draft.parent().unwrap()).unwrap();
    fs::write(&sub_draft, "precious-sub-draft").unwrap();
    assert!(matches!(
        remove_worktree(repo.path(), &wt.path, false),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            Some(&wt_id),
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            &wt_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert_eq!(
        fs::read_to_string(&sub_draft).unwrap(),
        "precious-sub-draft"
    );
    fs::remove_file(&sub_draft).unwrap();

    // 2. Case-variant `NOTE` beside tracked `note` with core.ignorecase=true blocks all 3 modes.
    #[cfg(unix)]
    {
        git(
            repo.path(),
            &["config", "--local", "core.ignorecase", "true"],
        );
        let upper_note = wt.path.join("NOTE");
        fs::write(&upper_note, "precious-case-variant").unwrap();
        assert!(matches!(
            remove_worktree(repo.path(), &wt.path, false),
            Err(WorktreeError::DirtyWorktree)
        ));
        assert!(matches!(
            rollback_worktree_checked(
                repo.path(),
                &wt.path,
                wt.created_branch.as_deref(),
                Some(&wt_id),
            ),
            Err(WorktreeError::DirtyWorktree)
        ));
        assert!(matches!(
            cleanup_tainted_worktree(
                repo.path(),
                &wt.path,
                wt.created_branch.as_deref(),
                &wt_id,
                TaintedCleanupStage::PostReset,
            ),
            Err(WorktreeError::DirtyWorktree)
        ));
        assert_eq!(
            fs::read_to_string(&upper_note).unwrap(),
            "precious-case-variant"
        );
        fs::remove_file(&upper_note).unwrap();
        git(
            repo.path(),
            &["config", "--local", "core.ignorecase", "false"],
        );
    }

    // 3. Nested `sub/.git/draft` blocks all 3 modes.
    let nested_git_draft = wt.path.join("sub/.git/draft");
    fs::create_dir_all(nested_git_draft.parent().unwrap()).unwrap();
    fs::write(&nested_git_draft, "precious-nested-git").unwrap();
    assert!(matches!(
        remove_worktree(repo.path(), &wt.path, false),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            Some(&wt_id),
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            &wt_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert_eq!(
        fs::read_to_string(&nested_git_draft).unwrap(),
        "precious-nested-git"
    );
    fs::remove_dir_all(wt.path.join("sub")).unwrap();

    // Clean empty submodule directory control succeeds.
    rollback_worktree_checked(
        repo.path(),
        &wt.path,
        wt.created_branch.as_deref(),
        Some(&wt_id),
    )
    .unwrap();
    assert!(!wt.path.exists());
    assert_eq!(git(repo.path(), &["branch", "--list", "feat/sub-wt"]), "");
}

#[test]
fn cleanup_and_removal_refuse_ignored_assume_unchanged_skip_worktree_and_staged_no_checkout() {
    let repo = init_temp_repo();
    fs::write(repo.path().join(".gitignore"), "*.draft\n").unwrap();
    git(repo.path(), &["add", ".gitignore"]);
    git(repo.path(), &["commit", "-m", "add gitignore"]);
    let wt_parent = TempDir::new().unwrap();

    // Ignored draft file must block safe removal, checked rollback, and PostReset.
    let wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("ignored-wt"),
        Some("feat/ignored-wt"),
        Some("main"),
    )
    .unwrap();
    let wt_id = wt_identity(&wt);
    let draft = wt.path.join("unsaved.draft");
    fs::write(&draft, "precious-ignored-draft").unwrap();
    assert!(matches!(
        remove_worktree(repo.path(), &wt.path, false),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            Some(&wt_id),
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            &wt_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert_eq!(
        fs::read_to_string(&draft).unwrap(),
        "precious-ignored-draft"
    );
    fs::remove_file(&draft).unwrap();

    // Modified tracked file marked assume-unchanged must block all three clean paths.
    fs::write(wt.path.join("README.md"), "hidden-edit-assume\n").unwrap();
    git(
        &wt.path,
        &["update-index", "--assume-unchanged", "README.md"],
    );
    assert!(matches!(
        remove_worktree(repo.path(), &wt.path, false),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            Some(&wt_id),
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            &wt_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert_eq!(
        fs::read_to_string(wt.path.join("README.md")).unwrap(),
        "hidden-edit-assume\n"
    );
    git(
        &wt.path,
        &["update-index", "--no-assume-unchanged", "README.md"],
    );

    // Modified tracked file marked skip-worktree must block all three clean paths.
    git(&wt.path, &["update-index", "--skip-worktree", "README.md"]);
    assert!(matches!(
        remove_worktree(repo.path(), &wt.path, false),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            Some(&wt_id),
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            &wt_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert_eq!(
        fs::read_to_string(wt.path.join("README.md")).unwrap(),
        "hidden-edit-assume\n"
    );

    // Staged-only file in a --no-checkout worktree (only .git remains on disk) must be retained.
    let nc_dir = wt_parent.path().join("staged-nc");
    git(
        repo.path(),
        &[
            "worktree",
            "add",
            "--no-checkout",
            "-b",
            "feat/staged-nc",
            nc_dir.to_str().unwrap(),
            "main",
        ],
    );
    let nc_id = WorktreeIdentity {
        branch: Some("feat/staged-nc".to_owned()),
        head: WorktreeHead::from_option(current_head(repo.path()).unwrap()),
    };
    let staged_file = nc_dir.join("only-in-index.txt");
    fs::write(&staged_file, "staged-secret").unwrap();
    git(&nc_dir, &["add", "only-in-index.txt"]);
    fs::remove_file(&staged_file).unwrap();
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &nc_dir,
            Some("feat/staged-nc"),
            &nc_id,
            TaintedCleanupStage::NoCheckout,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(git(&nc_dir, &["ls-files", "--stage"]).contains("only-in-index.txt"));
    assert_ne!(
        git(repo.path(), &["branch", "--list", "feat/staged-nc"]),
        ""
    );
}

#[cfg(unix)]
#[test]
fn post_reset_tainted_cleanup_rejects_local_clean_filter_without_running_it() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();
    let wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("filter-wt"),
        Some("feat/filter-wt"),
        Some("main"),
    )
    .unwrap();
    let wt_id = wt_identity(&wt);
    let sentinel = wt_parent.path().join("filter-ran");
    fs::write(wt.path.join(".gitattributes"), "README.md filter=evil\n").unwrap();
    git(&wt.path, &["add", ".gitattributes"]);
    git(&wt.path, &["commit", "-m", "attrs"]);
    let updated_id = WorktreeIdentity {
        branch: wt.branch.clone(),
        head: WorktreeHead::from_option(current_head(&wt.path).unwrap()),
    };
    let cmd = format!("sh -c 'touch {}; cat'", sentinel.display());
    git(
        repo.path(),
        &["config", "--local", "filter.evil.clean", &cmd],
    );
    // Rewrite file contents identically to force stat mismatch if filter were ever invoked.
    let existing = fs::read_to_string(wt.path.join("README.md")).unwrap();
    fs::write(wt.path.join("README.md"), existing).unwrap();

    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            &updated_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::UnsafeGitConfig(_))
    ));
    assert!(!sentinel.exists(), "clean filter must never execute");
    assert!(wt.path.exists());
    assert_ne!(
        git(repo.path(), &["branch", "--list", "feat/filter-wt"]),
        ""
    );
    assert_ne!(wt_id.head, updated_id.head);
}

#[cfg(unix)]
#[test]
fn removal_refuses_newline_prefixed_nested_child_worktree() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();
    let outer = add_worktree(
        repo.path(),
        &wt_parent.path().join("outer-nl"),
        Some("feat/outer-nl"),
        Some("main"),
    )
    .unwrap();
    let outer_id = wt_identity(&outer);
    let child_path = outer.path.join("\nchild-wt");
    git(
        repo.path(),
        &[
            "worktree",
            "add",
            "-b",
            "feat/child-nl",
            child_path.to_str().unwrap(),
            "main",
        ],
    );
    let marker = child_path.join("marker.txt");
    fs::write(&marker, "keep-nl-child").unwrap();

    assert!(matches!(
        remove_worktree(repo.path(), &outer.path, false),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("nested")
    ));
    assert!(matches!(
        remove_worktree(repo.path(), &outer.path, true),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("nested")
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &outer.path,
            outer.created_branch.as_deref(),
            Some(&outer_id),
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("nested")
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &outer.path,
            outer.created_branch.as_deref(),
            &outer_id,
            TaintedCleanupStage::NoCheckout,
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("nested")
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &outer.path,
            outer.created_branch.as_deref(),
            &outer_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("nested")
    ));
    assert_eq!(fs::read_to_string(&marker).unwrap(), "keep-nl-child");
    assert!(outer.path.exists());
}

#[test]
fn force_refuses_foreign_repo_valid_backlink_before_reclaimed_ref_write() {
    let tmp = TempDir::new().unwrap();
    let repo_a = init_temp_repo();
    let repo_b = tmp.path().join("repo-b");
    git(
        tmp.path(),
        &[
            "clone",
            repo_a.path().to_str().unwrap(),
            repo_b.to_str().unwrap(),
        ],
    );
    git(&repo_b, &["config", "user.name", "Test"]);
    git(&repo_b, &["config", "user.email", "test@example.com"]);

    // Create a linked checkout in repo A at `shared_slot` with an unmerged commit.
    let shared_slot = tmp.path().join("shared-slot");
    let wt_a = add_worktree(
        repo_a.path(),
        &shared_slot,
        Some("feat/repo-a-wt"),
        Some("main"),
    )
    .unwrap();
    fs::write(wt_a.path.join("shared.txt"), "unmerged\n").unwrap();
    git(&wt_a.path, &["add", "shared.txt"]);
    git(&wt_a.path, &["commit", "-m", "shared unmerged"]);
    let unmerged_tip = git(&wt_a.path, &["rev-parse", "HEAD"]);
    git(
        &repo_b,
        &[
            "fetch",
            repo_a.path().to_str().unwrap(),
            "feat/repo-a-wt:feat/repo-b-wt",
        ],
    );
    assert_eq!(git(&repo_b, &["rev-parse", "feat/repo-b-wt"]), unmerged_tip);

    // Case 1: Move repo A's checkout aside without updating its registration, then place a valid
    // linked checkout from repo B sharing the exact same unmerged commit at repo A's old path.
    let moved_a = tmp.path().join("moved-a");
    fs::rename(&shared_slot, &moved_a).unwrap();
    let _wt_b = add_worktree(&repo_b, &shared_slot, Some("feat/repo-b-wt"), None).unwrap();

    assert!(matches!(
        remove_worktree(repo_a.path(), &shared_slot, true),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("different repository")
    ));
    assert_eq!(
        git(repo_a.path(), &["for-each-ref", "refs/oap/reclaimed"]),
        "",
        "must not write reclaimed ref in repo A for foreign worktree"
    );
    assert!(shared_slot.exists());
    assert!(moved_a.exists());

    // Case 2: Tampered `<admin>/commondir` pointing to clone B while backlink round-trips cleanly.
    let wt_c = add_worktree(
        repo_a.path(),
        &tmp.path().join("tampered-commondir"),
        Some("feat/repo-a-common"),
        Some("main"),
    )
    .unwrap();
    fs::write(wt_c.path.join("only-c.txt"), "unmerged-c\n").unwrap();
    git(&wt_c.path, &["add", "only-c.txt"]);
    git(&wt_c.path, &["commit", "-m", "unmerged c"]);
    // Refresh identity AFTER committing so commondir refusal is exercised without a stale-ID confounder.
    let wt_c_id = WorktreeIdentity {
        branch: wt_c.branch.clone(),
        head: WorktreeHead::from_option(current_head(&wt_c.path).unwrap()),
    };
    git(
        &repo_b,
        &[
            "fetch",
            repo_a.path().to_str().unwrap(),
            "feat/repo-a-common:feat/repo-a-common",
        ],
    );
    let wt_c_dot_git = fs::read_to_string(wt_c.path.join(".git")).unwrap();
    let wt_c_admin = Path::new(wt_c_dot_git.trim().strip_prefix("gitdir:").unwrap().trim());
    let commondir_path = wt_c_admin.join("commondir");
    let orig_commondir = fs::read_to_string(&commondir_path).unwrap();
    fs::write(
        &commondir_path,
        format!("{}\n", repo_b.join(".git").display()),
    )
    .unwrap();

    assert!(matches!(
        remove_worktree(repo_a.path(), &wt_c.path, true),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("git directory")
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo_a.path(),
            &wt_c.path,
            Some("feat/repo-a-common"),
            Some(&wt_c_id),
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("git directory")
    ));
    assert_eq!(
        git(repo_a.path(), &["for-each-ref", "refs/oap/reclaimed"]),
        ""
    );
    assert!(wt_c.path.exists());
    assert_ne!(
        git(repo_a.path(), &["branch", "--list", "feat/repo-a-common"]),
        ""
    );
    fs::write(&commondir_path, orig_commondir).unwrap();
}

#[cfg(unix)]
#[test]
fn force_refuses_when_nested_child_admin_gitdir_unreadable_or_symlink_loop() {
    use std::os::unix::fs::PermissionsExt;

    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();
    let outer = add_worktree(
        repo.path(),
        &wt_parent.path().join("outer-admin"),
        Some("feat/outer-admin"),
        Some("main"),
    )
    .unwrap();
    let child = add_worktree(
        repo.path(),
        &outer.path.join("child-admin"),
        Some("feat/child-admin"),
        Some("main"),
    )
    .unwrap();
    git(
        repo.path(),
        &["worktree", "lock", child.path.to_str().unwrap()],
    );
    let marker = child.path.join("marker.txt");
    fs::write(&marker, "keep-hidden-child").unwrap();

    let child_dot_git = fs::read_to_string(child.path.join(".git")).unwrap();
    let child_admin = Path::new(child_dot_git.trim().strip_prefix("gitdir:").unwrap().trim());
    let child_gitdir_file = child_admin.join("gitdir");
    let orig_gitdir_bytes = fs::read(&child_gitdir_file).unwrap();

    // 1. Unreadable child admin `gitdir` file (mode 000).
    let orig_perms = fs::metadata(&child_gitdir_file).unwrap().permissions();
    let mut locked_perms = orig_perms.clone();
    locked_perms.set_mode(0o000);
    fs::set_permissions(&child_gitdir_file, locked_perms).unwrap();
    let unreadable_res = remove_worktree(repo.path(), &outer.path, true);
    fs::set_permissions(&child_gitdir_file, orig_perms).unwrap();
    assert!(matches!(
        unreadable_res,
        Err(WorktreeError::UnsafeRemoval(_))
    ));
    assert_eq!(fs::read_to_string(&marker).unwrap(), "keep-hidden-child");

    // 2. Symlink loop replacing child admin `gitdir`.
    let saved_gitdir = child_admin.join("gitdir.saved");
    fs::rename(&child_gitdir_file, &saved_gitdir).unwrap();
    std::os::unix::fs::symlink(&child_gitdir_file, &child_gitdir_file).unwrap();
    let loop_res = remove_worktree(repo.path(), &outer.path, true);
    fs::remove_file(&child_gitdir_file).unwrap();
    fs::rename(&saved_gitdir, &child_gitdir_file).unwrap();
    assert!(matches!(loop_res, Err(WorktreeError::UnsafeRemoval(_))));
    assert_eq!(fs::read(&child_gitdir_file).unwrap(), orig_gitdir_bytes);
    assert_eq!(fs::read_to_string(&marker).unwrap(), "keep-hidden-child");
}

#[test]
fn removal_refuses_dangerous_paths_symlinks_and_broken_backlink() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();
    let wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("safe-wt"),
        Some("feat/safe-wt"),
        Some("main"),
    )
    .unwrap();
    let wt_id = wt_identity(&wt);

    // Filesystem root, main repo root, and parent of repo root.
    let repo_parent = repo.path().parent().unwrap();
    for dangerous in [Path::new("/"), repo.path(), repo_parent] {
        assert!(matches!(
            remove_worktree(repo.path(), dangerous, true),
            Err(WorktreeError::UnsafeRemoval(_))
        ));
        assert!(matches!(
            rollback_worktree(repo.path(), dangerous, None),
            Err(WorktreeError::UnsafeRemoval(_))
        ));
        assert!(matches!(
            cleanup_tainted_worktree(
                repo.path(),
                dangerous,
                None,
                &wt_id,
                TaintedCleanupStage::NoCheckout,
            ),
            Err(WorktreeError::UnsafeRemoval(_))
        ));
    }

    // Symlinked worktree path including trailing `/` and `/.` forms.
    #[cfg(unix)]
    {
        let link_path = wt_parent.path().join("wt-symlink");
        std::os::unix::fs::symlink(&wt.path, &link_path).unwrap();
        let link_slash = std::path::PathBuf::from(format!("{}/", link_path.display()));
        let link_dot = std::path::PathBuf::from(format!("{}/.", link_path.display()));
        for candidate in [
            link_path.as_path(),
            link_slash.as_path(),
            link_dot.as_path(),
        ] {
            assert!(matches!(
                remove_worktree(repo.path(), candidate, true),
                Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("symlink")
            ));
            assert!(matches!(
                rollback_worktree(repo.path(), candidate, None),
                Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("symlink")
            ));
        }
    }

    // Broken `<gitdir>/gitdir` backlink: git itself re-reports the bogus path so removal refuses
    // with `WorktreeNotFound` and leaves the directory intact.
    let orig_git_file = fs::read_to_string(wt.path.join(".git")).unwrap();
    let gitdir_line = orig_git_file
        .trim()
        .strip_prefix("gitdir:")
        .unwrap()
        .trim()
        .to_owned();
    let backlink_path = Path::new(&gitdir_line).join("gitdir");
    let orig_backlink = fs::read_to_string(&backlink_path).unwrap();
    fs::write(&backlink_path, "/nonexistent/other/.git\n").unwrap();
    assert!(matches!(
        remove_worktree(repo.path(), &wt.path, true),
        Err(WorktreeError::WorktreeNotFound)
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            Some(&wt_id),
        ),
        Err(WorktreeError::WorktreeNotFound)
    ));
    fs::write(&backlink_path, orig_backlink).unwrap();

    // Tampered `<worktree>/.git` file while `<gitdir>/gitdir` still points to `<worktree>/.git`:
    // `git worktree list` still matches `wt.path`, and our backlink guard refuses `UnsafeRemoval`.
    fs::write(wt.path.join(".git"), "gitdir: /nonexistent/evil-gitdir\n").unwrap();
    assert!(matches!(
        remove_worktree(repo.path(), &wt.path, true),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("backlink")
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            Some(&wt_id),
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("backlink")
    ));
    fs::write(wt.path.join(".git"), orig_git_file).unwrap();

    assert!(wt.path.exists());
    assert_ne!(git(repo.path(), &["branch", "--list", "feat/safe-wt"]), "");
}

#[test]
fn rollback_binds_branch_deletion_to_exact_ref_and_reports_locked_branch_cleanup() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();

    // 1. Mismatched `created_branch` sharing the exact same SHA must be refused without deleting it.
    let wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("branch-bind"),
        Some("feat/topic-bind"),
        Some("main"),
    )
    .unwrap();
    let wt_id = wt_identity(&wt);
    let sha = wt.head_sha.clone().unwrap();
    git(repo.path(), &["branch", "feat/other-same-sha", &sha]);
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &wt.path,
            Some("feat/other-same-sha"),
            Some(&wt_id),
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("does not match")
    ));
    assert_ne!(
        git(repo.path(), &["branch", "--list", "feat/other-same-sha"]),
        ""
    );
    assert!(wt.path.exists());

    // 2. Symbolic branch alias matching `created_branch` must be refused.
    let sym_wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("sym-wt"),
        Some("feat/sym-direct"),
        Some("main"),
    )
    .unwrap();
    let sym_id = wt_identity(&sym_wt);
    git(
        repo.path(),
        &[
            "symbolic-ref",
            "refs/heads/feat/sym-direct",
            "refs/heads/feat/other-same-sha",
        ],
    );
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &sym_wt.path,
            Some("feat/sym-direct"),
            Some(&sym_id),
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("branch or HEAD changed")
    ));
    assert!(matches!(
        rollback_worktree_checked(repo.path(), &sym_wt.path, Some("feat/sym-direct"), None),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("does not match")
    ));
    assert!(sym_wt.path.exists());
    assert_ne!(
        git(repo.path(), &["branch", "--list", "feat/other-same-sha"]),
        ""
    );
    git(
        repo.path(),
        &["worktree", "remove", sym_wt.path.to_str().unwrap()],
    );
    git(
        repo.path(),
        &["symbolic-ref", "-d", "refs/heads/feat/sym-direct"],
    );

    // 3. Same-named tag does not interfere with deleting refs/heads/<branch>.
    git(repo.path(), &["tag", "feat/topic-bind", &sha]);
    rollback_worktree_checked(repo.path(), &wt.path, Some("feat/topic-bind"), Some(&wt_id))
        .unwrap();
    assert!(!wt.path.exists());
    assert_eq!(
        git(repo.path(), &["branch", "--list", "feat/topic-bind"]),
        ""
    );
    assert_ne!(git(repo.path(), &["tag", "--list", "feat/topic-bind"]), "");

    // 4. Locked branch ref after worktree removal returns RollbackBranchCleanupFailed.
    let lock_wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("ref-lock-wt"),
        Some("feat/ref-lock"),
        Some("main"),
    )
    .unwrap();
    let lock_id = wt_identity(&lock_wt);
    let ref_lock = repo.path().join(".git/refs/heads/feat/ref-lock.lock");
    fs::write(&ref_lock, "locked").unwrap();
    let err = rollback_worktree_checked(
        repo.path(),
        &lock_wt.path,
        Some("feat/ref-lock"),
        Some(&lock_id),
    );
    assert!(matches!(
        err,
        Err(WorktreeError::RollbackBranchCleanupFailed {
            state: RollbackBranchState::Retained,
            ..
        })
    ));
    assert!(!lock_wt.path.exists());
    assert_ne!(git(repo.path(), &["branch", "--list", "feat/ref-lock"]), "");
    fs::remove_file(&ref_lock).unwrap();
}

#[test]
fn add_worktree_disables_auto_tracking_and_refuses_paused_rebase_rollback() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();

    // 1. branch.autoSetupMerge=always must not leave stale branch.<name>.* tracking config.
    git(
        repo.path(),
        &["config", "--local", "branch.autoSetupMerge", "always"],
    );
    let wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("no-track-wt"),
        Some("feat/no-track"),
        Some("main"),
    )
    .unwrap();
    let wt_id = wt_identity(&wt);
    rollback_worktree_checked(repo.path(), &wt.path, Some("feat/no-track"), Some(&wt_id)).unwrap();
    let leftover = Command::new("git")
        .current_dir(repo.path())
        .args(["config", "--get-regexp", "^branch\\.feat/no-track\\."])
        .output()
        .unwrap();
    assert!(
        leftover.stdout.is_empty(),
        "unexpected tracking config left behind: {}",
        String::from_utf8_lossy(&leftover.stdout)
    );

    // 2. Paused rebase in another checkout (detached HEAD in porcelain) protects the branch.
    let other_wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("rebase-holder"),
        Some("feat/rebase-busy"),
        Some("main"),
    )
    .unwrap();
    fs::write(other_wt.path.join("r.txt"), "rebase\n").unwrap();
    git(&other_wt.path, &["add", "r.txt"]);
    git(&other_wt.path, &["commit", "-m", "rebase commit"]);
    let rb = Command::new("git")
        .current_dir(&other_wt.path)
        .args(["rebase", "--exec", "false", "main"])
        .output()
        .unwrap();
    assert!(!rb.status.success());

    let second_dir = wt_parent.path().join("rebase-second");
    git(
        repo.path(),
        &[
            "worktree",
            "add",
            "--force",
            second_dir.to_str().unwrap(),
            "feat/rebase-busy",
        ],
    );
    let second_id = WorktreeIdentity {
        branch: Some("feat/rebase-busy".to_owned()),
        head: WorktreeHead::from_option(current_head(&second_dir).unwrap()),
    };
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &second_dir,
            Some("feat/rebase-busy"),
            Some(&second_id),
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("rebase")
    ));
    assert!(second_dir.exists());
    assert_ne!(
        git(repo.path(), &["branch", "--list", "feat/rebase-busy"]),
        ""
    );
    let _ = Command::new("git")
        .current_dir(&other_wt.path)
        .args(["rebase", "--abort"])
        .output();

    // 3. Paused stacked rebase (`--update-refs`) reserves intermediate branches in `update-refs`.
    let stack_wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("stack-holder"),
        Some("feat/stack-top"),
        Some("main"),
    )
    .unwrap();
    fs::write(stack_wt.path.join("s.txt"), "middle\n").unwrap();
    git(&stack_wt.path, &["add", "s.txt"]);
    git(&stack_wt.path, &["commit", "-m", "middle"]);
    git(&stack_wt.path, &["branch", "feat/stack-mid"]);
    fs::write(stack_wt.path.join("s.txt"), "top\n").unwrap();
    git(&stack_wt.path, &["commit", "-am", "top"]);
    let stack_rb = Command::new("git")
        .current_dir(&stack_wt.path)
        .args(["rebase", "--update-refs", "--exec", "false", "main"])
        .output()
        .unwrap();
    assert!(!stack_rb.status.success());
    let stack_gitdir = git(&stack_wt.path, &["rev-parse", "--absolute-git-dir"]);
    assert!(
        fs::read_to_string(Path::new(&stack_gitdir).join("rebase-merge/update-refs"))
            .unwrap()
            .contains("refs/heads/feat/stack-mid")
    );
    let mid_dir = wt_parent.path().join("stack-mid");
    git(
        repo.path(),
        &[
            "worktree",
            "add",
            "--force",
            mid_dir.to_str().unwrap(),
            "feat/stack-mid",
        ],
    );
    let mid_id = WorktreeIdentity {
        branch: Some("feat/stack-mid".to_owned()),
        head: WorktreeHead::from_option(current_head(&mid_dir).unwrap()),
    };
    assert!(matches!(
        rollback_worktree_checked(repo.path(), &mid_dir, Some("feat/stack-mid"), Some(&mid_id)),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("rebase")
    ));
    assert!(mid_dir.exists());
    assert_ne!(
        git(repo.path(), &["branch", "--list", "feat/stack-mid"]),
        ""
    );
    let _ = Command::new("git")
        .current_dir(&stack_wt.path)
        .args(["rebase", "--abort"])
        .output();
}

#[cfg(unix)]
#[test]
fn cleanup_and_removal_refuse_stat_cache_mode_symlink_and_core_worktree_bypass() {
    use std::os::unix::fs::PermissionsExt;

    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();
    let link_path = repo.path().join("link");
    std::os::unix::fs::symlink("README.md", &link_path).unwrap();
    git(repo.path(), &["add", "link"]);
    git(repo.path(), &["commit", "-m", "add symlink"]);
    let wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("stat-cache-wt"),
        Some("feat/stat-cache"),
        Some("main"),
    )
    .unwrap();
    let wt_id = wt_identity(&wt);

    // 1. Same-length edit with restored mtime under core.trustctime=false.
    git(
        repo.path(),
        &["config", "--local", "core.trustctime", "false"],
    );
    let readme = wt.path.join("README.md");
    let orig_bytes = fs::read(&readme).unwrap();
    let fixed_mtime =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    fs::File::open(&readme)
        .unwrap()
        .set_modified(fixed_mtime)
        .unwrap();
    git(&wt.path, &["update-index", "--refresh"]);
    let edited = b"# my edit\n";
    assert_eq!(orig_bytes.len(), edited.len());
    fs::write(&readme, edited).unwrap();
    fs::File::open(&readme)
        .unwrap()
        .set_modified(fixed_mtime)
        .unwrap();
    assert_eq!(git(&wt.path, &["status", "--porcelain"]), "");
    assert!(matches!(
        remove_worktree(repo.path(), &wt.path, false),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        rollback_worktree_checked(repo.path(), &wt.path, Some("feat/stat-cache"), Some(&wt_id)),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &wt.path,
            Some("feat/stat-cache"),
            &wt_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert_eq!(fs::read(&readme).unwrap(), edited);
    fs::write(&readme, &orig_bytes).unwrap();
    git(
        repo.path(),
        &["config", "--local", "core.trustctime", "true"],
    );

    // 2. Executable-bit flip with restored mtime.
    let mut exec_perms = fs::metadata(&readme).unwrap().permissions();
    exec_perms.set_mode(0o755);
    fs::set_permissions(&readme, exec_perms).unwrap();
    assert!(matches!(
        rollback_worktree_checked(repo.path(), &wt.path, Some("feat/stat-cache"), Some(&wt_id)),
        Err(WorktreeError::DirtyWorktree)
    ));
    let mut normal_perms = fs::metadata(&readme).unwrap().permissions();
    normal_perms.set_mode(0o644);
    fs::set_permissions(&readme, normal_perms).unwrap();

    // 3. Symlink target edit.
    let wt_link = wt.path.join("link");
    fs::remove_file(&wt_link).unwrap();
    std::os::unix::fs::symlink("OTHER.md", &wt_link).unwrap();
    assert!(matches!(
        remove_worktree(repo.path(), &wt.path, false),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        rollback_worktree_checked(repo.path(), &wt.path, Some("feat/stat-cache"), Some(&wt_id)),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &wt.path,
            Some("feat/stat-cache"),
            &wt_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    fs::remove_file(&wt_link).unwrap();
    std::os::unix::fs::symlink("README.md", &wt_link).unwrap();

    // 4. Staged gitlink change hidden by `diff.ignoreSubmodules=all`.
    let head_sha = git(repo.path(), &["rev-parse", "HEAD"]);
    git(
        repo.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{head_sha},sub"),
        ],
    );
    git(repo.path(), &["commit", "-m", "add gitlink"]);
    let sub_wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("gitlink-wt"),
        Some("feat/gitlink-stage"),
        Some("main"),
    )
    .unwrap();
    let sub_id = wt_identity(&sub_wt);
    git(
        repo.path(),
        &["config", "--local", "diff.ignoreSubmodules", "all"],
    );
    let main_sha = git(repo.path(), &["rev-parse", "main~2"]);
    assert_ne!(main_sha, head_sha);
    git(
        &sub_wt.path,
        &[
            "update-index",
            "--cacheinfo",
            &format!("160000,{main_sha},sub"),
        ],
    );
    assert!(matches!(
        remove_worktree(repo.path(), &sub_wt.path, false),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &sub_wt.path,
            Some("feat/gitlink-stage"),
            Some(&sub_id),
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &sub_wt.path,
            Some("feat/gitlink-stage"),
            &sub_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));

    // 5. Worktree-local `core.worktree` redirection to main repo blocks PostReset.
    let redir_wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("redir-wt"),
        Some("feat/redir"),
        Some("main"),
    )
    .unwrap();
    let redir_id = wt_identity(&redir_wt);
    git(
        repo.path(),
        &["config", "--local", "extensions.worktreeConfig", "true"],
    );
    git(
        &redir_wt.path,
        &[
            "config",
            "--worktree",
            "core.worktree",
            repo.path().to_str().unwrap(),
        ],
    );
    let redir_readme = redir_wt.path.join("README.md");
    fs::write(&redir_readme, "keep-redir-edit\n").unwrap();
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &redir_wt.path,
            Some("feat/redir"),
            &redir_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("working tree")
    ));
    assert_eq!(
        fs::read_to_string(&redir_readme).unwrap(),
        "keep-redir-edit\n"
    );
}

#[cfg(unix)]
#[test]
fn cleanup_and_removal_refuse_autostash_owner_exec_drop_and_shadowed_unborn_rollback() {
    use std::os::unix::fs::PermissionsExt;

    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();

    // 1. MERGE_AUTOSTASH holds the user's only copy of an edit under clean status and unchanged HEAD.
    let stash_wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("autostash-wt"),
        Some("feat/autostash"),
        Some("main"),
    )
    .unwrap();
    let stash_id = wt_identity(&stash_wt);
    git(
        repo.path(),
        &["commit", "--allow-empty", "-m", "advance main"],
    );
    fs::write(stash_wt.path.join("README.md"), "my unsaved work\n").unwrap();
    let merge_out = Command::new("git")
        .current_dir(&stash_wt.path)
        .args(["merge", "--no-ff", "--no-commit", "--autostash", "main"])
        .output()
        .unwrap();
    assert!(
        merge_out.status.success(),
        "merge --autostash failed: {}",
        String::from_utf8_lossy(&merge_out.stderr)
    );
    assert_eq!(git(&stash_wt.path, &["status", "--porcelain"]), "");
    assert_eq!(
        git(&stash_wt.path, &["show", "MERGE_AUTOSTASH:README.md"]),
        "my unsaved work"
    );
    assert!(matches!(
        remove_worktree(repo.path(), &stash_wt.path, false),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &stash_wt.path,
            Some("feat/autostash"),
            Some(&stash_id),
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &stash_wt.path,
            Some("feat/autostash"),
            &stash_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(stash_wt.path.exists());
    assert_eq!(
        git(&stash_wt.path, &["show", "MERGE_AUTOSTASH:README.md"]),
        "my unsaved work"
    );

    // 2. Dropping only the owner execute bit (0655 on 100755) under core.filemode=false is caught.
    let mode_repo = init_temp_repo();
    let mode_parent = TempDir::new().unwrap();
    let exec_file = mode_repo.path().join("run.sh");
    fs::write(&exec_file, "#!/bin/sh\necho ok\n").unwrap();
    fs::set_permissions(&exec_file, fs::Permissions::from_mode(0o755)).unwrap();
    git(mode_repo.path(), &["add", "run.sh"]);
    git(mode_repo.path(), &["commit", "-m", "add executable script"]);
    git(
        mode_repo.path(),
        &["config", "--local", "core.filemode", "false"],
    );
    let mode_wt = add_worktree(
        mode_repo.path(),
        &mode_parent.path().join("mode-wt"),
        Some("feat/owner-exec"),
        Some("main"),
    )
    .unwrap();
    let mode_id = wt_identity(&mode_wt);
    fs::set_permissions(
        mode_wt.path.join("run.sh"),
        fs::Permissions::from_mode(0o655),
    )
    .unwrap();
    assert_eq!(git(&mode_wt.path, &["status", "--porcelain"]), "");
    assert!(
        git(
            &mode_wt.path,
            &["-c", "core.filemode=true", "diff", "--summary"],
        )
        .contains("mode change 100755 => 100644")
    );
    assert!(matches!(
        remove_worktree(mode_repo.path(), &mode_wt.path, false),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        rollback_worktree_checked(
            mode_repo.path(),
            &mode_wt.path,
            Some("feat/owner-exec"),
            Some(&mode_id),
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            mode_repo.path(),
            &mode_wt.path,
            Some("feat/owner-exec"),
            &mode_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(mode_wt.path.exists());

    // 3. Unborn rollback succeeds when shadowed by a literal tag `refs/tags/refs/heads/<branch>`.
    let unborn_repo = init_temp_repo();
    let unborn_parent = TempDir::new().unwrap();
    let unborn_dir = unborn_parent.path().join("unborn-shadow-wt");
    git(
        unborn_repo.path(),
        &[
            "worktree",
            "add",
            "--orphan",
            "-b",
            "feat/unborn-shadow",
            unborn_dir.to_str().unwrap(),
        ],
    );
    git(
        unborn_repo.path(),
        &["tag", "refs/heads/feat/unborn-shadow", "main"],
    );
    let unborn_id = WorktreeIdentity {
        branch: Some("feat/unborn-shadow".to_owned()),
        head: WorktreeHead::Unborn,
    };
    rollback_worktree_checked(
        unborn_repo.path(),
        &unborn_dir,
        Some("feat/unborn-shadow"),
        Some(&unborn_id),
    )
    .unwrap();
    assert!(!unborn_dir.exists());
    assert_eq!(
        git(
            unborn_repo.path(),
            &["tag", "--list", "refs/heads/feat/unborn-shadow"],
        ),
        "refs/heads/feat/unborn-shadow"
    );
}

#[test]
fn cleanup_and_removal_refuse_notes_merge_reftable_autostash_and_allow_pristine_crlf() {
    for fmt in ["files", "reftable"] {
        // 1. Pending Git notes merge with manual resolution in NOTES_MERGE_WORKTREE.
        for mode in ["safe", "rollback", "post", "no-checkout"] {
            let outer = TempDir::new().unwrap();
            let repo = outer.path().join("repo");
            fs::create_dir_all(&repo).unwrap();
            git(
                &repo,
                &["init", &format!("--ref-format={fmt}"), "-b", "main"],
            );
            git(&repo, &["config", "user.name", "Test"]);
            git(&repo, &["config", "user.email", "test@example.com"]);
            fs::write(repo.join("README.md"), "# test\n").unwrap();
            git(&repo, &["add", "README.md"]);
            git(&repo, &["commit", "-m", "init"]);

            let wt_dir = outer.path().join("wt-notes");
            if mode == "no-checkout" {
                git(
                    &repo,
                    &[
                        "worktree",
                        "add",
                        "--no-checkout",
                        "-b",
                        "feat/notes",
                        wt_dir.to_str().unwrap(),
                        "main",
                    ],
                );
            } else {
                git(
                    &repo,
                    &[
                        "worktree",
                        "add",
                        "-b",
                        "feat/notes",
                        wt_dir.to_str().unwrap(),
                        "main",
                    ],
                );
            }
            git(&wt_dir, &["notes", "add", "-m", "first"]);
            git(&wt_dir, &["notes", "--ref=other", "add", "-m", "second"]);
            let merge_out = Command::new("git")
                .current_dir(&wt_dir)
                .args(["notes", "merge", "other"])
                .output()
                .unwrap();
            assert_eq!(merge_out.status.code(), Some(1));
            let wt_gitdir = git(&wt_dir, &["rev-parse", "--absolute-git-dir"]);
            let head = git(&wt_dir, &["rev-parse", "HEAD"]);
            let res_file = Path::new(&wt_gitdir)
                .join("NOTES_MERGE_WORKTREE")
                .join(&head);
            assert!(res_file.is_file());
            fs::write(&res_file, "precious manual resolution").unwrap();
            let id = WorktreeIdentity {
                branch: Some("feat/notes".to_owned()),
                head: WorktreeHead::Commit(head),
            };
            let res = match mode {
                "safe" => remove_worktree(&repo, &wt_dir, false),
                "rollback" => {
                    rollback_worktree_checked(&repo, &wt_dir, Some("feat/notes"), Some(&id))
                }
                "post" => cleanup_tainted_worktree(
                    &repo,
                    &wt_dir,
                    Some("feat/notes"),
                    &id,
                    TaintedCleanupStage::PostReset,
                ),
                "no-checkout" => cleanup_tainted_worktree(
                    &repo,
                    &wt_dir,
                    Some("feat/notes"),
                    &id,
                    TaintedCleanupStage::NoCheckout,
                ),
                _ => unreachable!(),
            };
            assert!(
                matches!(res, Err(WorktreeError::DirtyWorktree)),
                "fmt={fmt} mode={mode} got {res:?}"
            );
            assert_eq!(
                fs::read_to_string(&res_file).unwrap(),
                "precious manual resolution"
            );
        }

        // 2. Isolated MERGE_AUTOSTASH ref (no marker files on disk for reftable).
        for mode in ["safe", "rollback", "post"] {
            let outer = TempDir::new().unwrap();
            let repo = outer.path().join("repo");
            fs::create_dir_all(&repo).unwrap();
            git(
                &repo,
                &["init", &format!("--ref-format={fmt}"), "-b", "main"],
            );
            git(&repo, &["config", "user.name", "Test"]);
            git(&repo, &["config", "user.email", "test@example.com"]);
            fs::write(repo.join("README.md"), "# test\n").unwrap();
            git(&repo, &["add", "README.md"]);
            git(&repo, &["commit", "-m", "init"]);

            let wt = add_worktree(
                &repo,
                &outer.path().join("wt-stash"),
                Some("feat/stash"),
                Some("main"),
            )
            .unwrap();
            let id = wt_identity(&wt);
            fs::write(wt.path.join("README.md"), "precious").unwrap();
            let stash = git(&wt.path, &["stash", "create"]);
            git(&wt.path, &["restore", "README.md"]);
            git(&wt.path, &["update-ref", "MERGE_AUTOSTASH", &stash]);
            assert_eq!(git(&wt.path, &["status", "--porcelain"]), "");
            if fmt == "reftable" {
                let wt_gd = git(&wt.path, &["rev-parse", "--absolute-git-dir"]);
                assert!(!Path::new(&wt_gd).join("MERGE_AUTOSTASH").exists());
            }
            let res = match mode {
                "safe" => remove_worktree(&repo, &wt.path, false),
                "rollback" => {
                    rollback_worktree_checked(&repo, &wt.path, Some("feat/stash"), Some(&id))
                }
                "post" => cleanup_tainted_worktree(
                    &repo,
                    &wt.path,
                    Some("feat/stash"),
                    &id,
                    TaintedCleanupStage::PostReset,
                ),
                _ => unreachable!(),
            };
            assert!(
                matches!(res, Err(WorktreeError::DirtyWorktree)),
                "fmt={fmt} mode={mode} got {res:?}"
            );
            assert_eq!(
                git(&wt.path, &["show", "MERGE_AUTOSTASH:README.md"]),
                "precious"
            );
        }
    }

    // 3. Pristine Git-managed CRLF (eol=crlf and core.autocrlf=true) is accepted cleanly.
    for setting in ["eol-crlf", "autocrlf"] {
        for mode in ["safe", "rollback", "post"] {
            let repo = init_temp_repo();
            let wt_parent = TempDir::new().unwrap();
            if setting == "eol-crlf" {
                fs::write(
                    repo.path().join(".gitattributes"),
                    "README.md text eol=crlf\n",
                )
                .unwrap();
                git(repo.path(), &["add", ".gitattributes"]);
                git(repo.path(), &["commit", "-m", "crlf attr"]);
            } else {
                git(repo.path(), &["config", "--local", "core.autocrlf", "true"]);
            }
            let wt = add_worktree(
                repo.path(),
                &wt_parent.path().join("crlf-wt"),
                Some("feat/crlf"),
                Some("main"),
            )
            .unwrap();
            let id = wt_identity(&wt);
            let eol = git(&wt.path, &["ls-files", "--eol", "README.md"]);
            assert!(
                eol.contains("i/lf") && eol.contains("w/crlf"),
                "unexpected eol: {eol}"
            );
            assert_eq!(git(&wt.path, &["status", "--porcelain"]), "");
            match mode {
                "safe" => remove_worktree(repo.path(), &wt.path, false).unwrap(),
                "rollback" => {
                    rollback_worktree_checked(repo.path(), &wt.path, Some("feat/crlf"), Some(&id))
                        .unwrap();
                }
                "post" => cleanup_tainted_worktree(
                    repo.path(),
                    &wt.path,
                    Some("feat/crlf"),
                    &id,
                    TaintedCleanupStage::PostReset,
                )
                .unwrap(),
                _ => unreachable!(),
            }
            assert!(!wt.path.exists());
        }
    }

    // 4. Same-mtime edit on eol=crlf under core.trustctime=false is still rejected.
    let crlf_repo = init_temp_repo();
    let crlf_parent = TempDir::new().unwrap();
    fs::write(
        crlf_repo.path().join(".gitattributes"),
        "README.md text eol=crlf\n",
    )
    .unwrap();
    git(crlf_repo.path(), &["add", ".gitattributes"]);
    git(crlf_repo.path(), &["commit", "-m", "crlf attr"]);
    git(
        crlf_repo.path(),
        &["config", "--local", "core.trustctime", "false"],
    );
    let crlf_wt = add_worktree(
        crlf_repo.path(),
        &crlf_parent.path().join("crlf-edit-wt"),
        Some("feat/crlf-edit"),
        Some("main"),
    )
    .unwrap();
    let crlf_id = wt_identity(&crlf_wt);
    let readme = crlf_wt.path.join("README.md");
    let orig = fs::read(&readme).unwrap();
    assert!(orig.ends_with(b"\r\n"));
    let fixed_mtime =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    fs::File::open(&readme)
        .unwrap()
        .set_modified(fixed_mtime)
        .unwrap();
    git(&crlf_wt.path, &["update-index", "--refresh"]);
    let mut edited = orig.clone();
    let flip_idx = edited.iter().position(u8::is_ascii_alphabetic).unwrap();
    edited[flip_idx] = b'Z';
    assert_eq!(edited.len(), orig.len());
    fs::write(&readme, &edited).unwrap();
    fs::File::open(&readme)
        .unwrap()
        .set_modified(fixed_mtime)
        .unwrap();
    assert_eq!(git(&crlf_wt.path, &["status", "--porcelain"]), "");
    assert!(matches!(
        remove_worktree(crlf_repo.path(), &crlf_wt.path, false),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        rollback_worktree_checked(
            crlf_repo.path(),
            &crlf_wt.path,
            Some("feat/crlf-edit"),
            Some(&crlf_id),
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            crlf_repo.path(),
            &crlf_wt.path,
            Some("feat/crlf-edit"),
            &crlf_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::DirtyWorktree)
    ));
    assert_eq!(fs::read(&readme).unwrap(), edited);
}

#[test]
fn cleanup_and_removal_handle_reftable_sparse_checkout_ident_squash_and_checkout_failures() {
    let fixed_mtime =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);

    // 1. `ident`: pristine checkout succeeds; edited `$Id: ... $` under empty status is retained.
    for mode in ["safe", "rollback", "post"] {
        let repo = init_temp_repo();
        let wt_parent = TempDir::new().unwrap();
        fs::write(repo.path().join(".gitattributes"), "README.md ident\n").unwrap();
        fs::write(repo.path().join("README.md"), "key=$Id$\n").unwrap();
        git(repo.path(), &["add", ".gitattributes", "README.md"]);
        git(repo.path(), &["commit", "-m", "ident"]);
        let wt = add_worktree(
            repo.path(),
            &wt_parent.path().join("ident-clean"),
            Some("feat/ident-clean"),
            Some("main"),
        )
        .unwrap();
        let id = wt_identity(&wt);
        match mode {
            "safe" => remove_worktree(repo.path(), &wt.path, false).unwrap(),
            "rollback" => {
                rollback_worktree_checked(
                    repo.path(),
                    &wt.path,
                    Some("feat/ident-clean"),
                    Some(&id),
                )
                .unwrap();
            }
            "post" => cleanup_tainted_worktree(
                repo.path(),
                &wt.path,
                Some("feat/ident-clean"),
                &id,
                TaintedCleanupStage::PostReset,
            )
            .unwrap(),
            _ => unreachable!(),
        }
        assert!(!wt.path.exists());
    }
    {
        let repo = init_temp_repo();
        let wt_parent = TempDir::new().unwrap();
        fs::write(repo.path().join(".gitattributes"), "README.md ident\n").unwrap();
        fs::write(repo.path().join("README.md"), "key=$Id$\n").unwrap();
        git(repo.path(), &["add", ".gitattributes", "README.md"]);
        git(repo.path(), &["commit", "-m", "ident"]);
        let wt = add_worktree(
            repo.path(),
            &wt_parent.path().join("ident-edit"),
            Some("feat/ident-edit"),
            Some("main"),
        )
        .unwrap();
        let id = wt_identity(&wt);
        // Use a 40-byte payload matching the checked-out `$Id: <40-hex> $` byte length so
        // `git status --porcelain` stays empty across Git 2.54..=2.98 while differing from the
        // pinned `cat-file --filters` checkout.
        fs::write(
            wt.path.join("README.md"),
            "key=$Id: precious manual notes inside ident field $\n",
        )
        .unwrap();
        assert_eq!(git(&wt.path, &["status", "--porcelain"]), "");
        for res in [
            remove_worktree(repo.path(), &wt.path, false),
            rollback_worktree_checked(repo.path(), &wt.path, Some("feat/ident-edit"), Some(&id)),
            cleanup_tainted_worktree(
                repo.path(),
                &wt.path,
                Some("feat/ident-edit"),
                &id,
                TaintedCleanupStage::PostReset,
            ),
        ] {
            assert!(matches!(res, Err(WorktreeError::DirtyWorktree)), "{res:?}");
        }
        assert_eq!(
            fs::read_to_string(wt.path.join("README.md")).unwrap(),
            "key=$Id: precious manual notes inside ident field $\n"
        );
    }

    // 2. `SQUASH_MSG` and private `refs/worktree/save` across both files and reftable backends.
    for fmt in ["files", "reftable"] {
        // SQUASH_MSG
        let outer = TempDir::new().unwrap();
        let repo = outer.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        git(
            &repo,
            &["init", &format!("--ref-format={fmt}"), "-b", "main"],
        );
        git(&repo, &["config", "user.name", "Test"]);
        git(&repo, &["config", "user.email", "test@example.com"]);
        fs::write(repo.join("README.md"), "# test\n").unwrap();
        git(&repo, &["add", "README.md"]);
        git(&repo, &["commit", "-m", "init"]);
        let wt = add_worktree(
            &repo,
            &outer.path().join("wt-squash"),
            Some("feat/squash"),
            Some("main"),
        )
        .unwrap();
        let id = wt_identity(&wt);
        git(&repo, &["commit", "--allow-empty", "-m", "advance"]);
        git(&wt.path, &["merge", "--squash", "main"]);
        let squash_msg =
            Path::new(&git(&wt.path, &["rev-parse", "--absolute-git-dir"])).join("SQUASH_MSG");
        assert!(squash_msg.is_file());
        fs::write(&squash_msg, "precious squash draft").unwrap();
        assert_eq!(git(&wt.path, &["status", "--porcelain"]), "");
        for res in [
            remove_worktree(&repo, &wt.path, false),
            rollback_worktree_checked(&repo, &wt.path, Some("feat/squash"), Some(&id)),
            cleanup_tainted_worktree(
                &repo,
                &wt.path,
                Some("feat/squash"),
                &id,
                TaintedCleanupStage::PostReset,
            ),
        ] {
            assert!(
                matches!(res, Err(WorktreeError::DirtyWorktree)),
                "fmt={fmt} {res:?}"
            );
        }
        assert_eq!(
            fs::read_to_string(&squash_msg).unwrap(),
            "precious squash draft"
        );

        // Private refs/worktree/save
        let wt_ref = add_worktree(
            &repo,
            &outer.path().join("wt-ref"),
            Some("feat/private-ref"),
            Some("main"),
        )
        .unwrap();
        let ref_id = wt_identity(&wt_ref);
        fs::write(wt_ref.path.join("README.md"), "precious").unwrap();
        let stash = git(&wt_ref.path, &["stash", "create"]);
        git(&wt_ref.path, &["restore", "README.md"]);
        git(&wt_ref.path, &["update-ref", "refs/worktree/save", &stash]);
        assert_eq!(git(&wt_ref.path, &["status", "--porcelain"]), "");
        for res in [
            remove_worktree(&repo, &wt_ref.path, false),
            rollback_worktree_checked(&repo, &wt_ref.path, Some("feat/private-ref"), Some(&ref_id)),
            cleanup_tainted_worktree(
                &repo,
                &wt_ref.path,
                Some("feat/private-ref"),
                &ref_id,
                TaintedCleanupStage::PostReset,
            ),
        ] {
            assert!(
                matches!(res, Err(WorktreeError::DirtyWorktree)),
                "fmt={fmt} {res:?}"
            );
        }
        assert_eq!(
            git(&wt_ref.path, &["show", "refs/worktree/save:README.md"]),
            "precious"
        );
    }

    // 3. Clean reftable positive controls across all five paths on an attached branch worktree.
    for mode in ["safe", "force", "rollback", "post", "no-checkout"] {
        let outer = TempDir::new().unwrap();
        let repo = outer.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "--ref-format=reftable", "-b", "main"]);
        git(&repo, &["config", "user.name", "Test"]);
        git(&repo, &["config", "user.email", "test@example.com"]);
        fs::write(repo.join("README.md"), "# test\n").unwrap();
        git(&repo, &["add", "README.md"]);
        git(&repo, &["commit", "-m", "init"]);
        let wt_dir = outer.path().join("wt-clean");
        let id = if mode == "no-checkout" {
            git(
                &repo,
                &[
                    "worktree",
                    "add",
                    "--no-checkout",
                    "-b",
                    "feat/reftable-clean",
                    wt_dir.to_str().unwrap(),
                    "main",
                ],
            );
            WorktreeIdentity {
                branch: Some("feat/reftable-clean".to_owned()),
                head: WorktreeHead::from_option(current_head(&wt_dir).unwrap()),
            }
        } else {
            let wt =
                add_worktree(&repo, &wt_dir, Some("feat/reftable-clean"), Some("main")).unwrap();
            wt_identity(&wt)
        };
        match mode {
            "safe" => remove_worktree(&repo, &wt_dir, false).unwrap(),
            "force" => remove_worktree_checked(&repo, &wt_dir, true, Some(&id)).unwrap(),
            "rollback" => {
                rollback_worktree_checked(&repo, &wt_dir, Some("feat/reftable-clean"), Some(&id))
                    .unwrap();
            }
            "post" => cleanup_tainted_worktree(
                &repo,
                &wt_dir,
                Some("feat/reftable-clean"),
                &id,
                TaintedCleanupStage::PostReset,
            )
            .unwrap(),
            "no-checkout" => cleanup_tainted_worktree(
                &repo,
                &wt_dir,
                Some("feat/reftable-clean"),
                &id,
                TaintedCleanupStage::NoCheckout,
            )
            .unwrap(),
            _ => unreachable!(),
        }
        assert!(!wt_dir.exists(), "mode={mode}");
    }

    // 4. Clean checkout failures (260-byte filename component) roll back cleanly and allow retry.
    for case in ["impossible", "partial"] {
        let repo = init_temp_repo();
        let wt_parent = TempDir::new().unwrap();
        let oid = git(repo.path(), &["rev-parse", "HEAD:README.md"]);
        if case == "impossible" {
            git(repo.path(), &["rm", "README.md"]);
        }
        let too_long = "z".repeat(260);
        git(
            repo.path(),
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("100644,{oid},{too_long}"),
            ],
        );
        git(repo.path(), &["commit", "-m", case]);
        let wt_dir = wt_parent.path().join(format!("wt-{case}"));
        let err = add_worktree(repo.path(), &wt_dir, Some("feat/fail-co"), Some("main"));
        assert!(err.is_err(), "case={case} expected checkout failure");
        assert!(
            !wt_dir.exists(),
            "case={case} failed checkout must be removed"
        );
        assert_eq!(
            git(repo.path(), &["branch", "--list", "feat/fail-co"]),
            "",
            "case={case} created branch must be removed"
        );
        git(repo.path(), &["reset", "--hard", "HEAD~1"]);
        let retry = add_worktree(repo.path(), &wt_dir, Some("feat/fail-co"), Some("main")).unwrap();
        assert!(retry.path.exists());
    }

    // 5. Sparse-checkout compatibility and manual skip-worktree rejection.
    for how in ["app", "git"] {
        for mode in ["safe", "rollback", "post"] {
            let repo = init_temp_repo();
            let wt_parent = TempDir::new().unwrap();
            fs::create_dir_all(repo.path().join("in")).unwrap();
            fs::create_dir_all(repo.path().join("out")).unwrap();
            fs::write(repo.path().join("in/file"), "in\n").unwrap();
            fs::write(repo.path().join("out/file"), "out\n").unwrap();
            git(repo.path(), &["add", "in", "out"]);
            git(repo.path(), &["commit", "-m", "sparse dirs"]);
            git(repo.path(), &["sparse-checkout", "set", "in"]);
            let wt_dir = wt_parent.path().join("wt-sparse");
            let id = if how == "app" {
                let wt =
                    add_worktree(repo.path(), &wt_dir, Some("feat/sparse"), Some("main")).unwrap();
                wt_identity(&wt)
            } else {
                git(
                    repo.path(),
                    &[
                        "worktree",
                        "add",
                        "-b",
                        "feat/sparse",
                        wt_dir.to_str().unwrap(),
                        "main",
                    ],
                );
                WorktreeIdentity {
                    branch: Some("feat/sparse".to_owned()),
                    head: WorktreeHead::from_option(current_head(&wt_dir).unwrap()),
                }
            };
            assert!(
                !wt_dir.join("out/file").exists(),
                "how={how} out-of-cone materialized"
            );
            assert!(git(&wt_dir, &["ls-files", "-v"]).contains("S out/file"));
            match mode {
                "safe" => remove_worktree(repo.path(), &wt_dir, false).unwrap(),
                "rollback" => {
                    rollback_worktree_checked(repo.path(), &wt_dir, Some("feat/sparse"), Some(&id))
                        .unwrap();
                }
                "post" => cleanup_tainted_worktree(
                    repo.path(),
                    &wt_dir,
                    Some("feat/sparse"),
                    &id,
                    TaintedCleanupStage::PostReset,
                )
                .unwrap(),
                _ => unreachable!(),
            }
            assert!(!wt_dir.exists());
        }
    }
    {
        let repo = init_temp_repo();
        let wt_parent = TempDir::new().unwrap();
        fs::create_dir_all(repo.path().join("in")).unwrap();
        fs::create_dir_all(repo.path().join("out")).unwrap();
        fs::write(repo.path().join("in/file"), "in-data\n").unwrap();
        fs::write(repo.path().join("out/file"), "out-data\n").unwrap();
        git(repo.path(), &["add", "in", "out"]);
        git(repo.path(), &["commit", "-m", "sparse dirs"]);
        git(repo.path(), &["sparse-checkout", "set", "in"]);
        git(
            repo.path(),
            &["config", "--local", "core.trustctime", "false"],
        );
        let wt = add_worktree(
            repo.path(),
            &wt_parent.path().join("wt-sparse-dirty"),
            Some("feat/sparse-dirty"),
            Some("main"),
        )
        .unwrap();
        let id = wt_identity(&wt);
        // Same-mtime edit to in-cone file is refused.
        let in_file = wt.path.join("in/file");
        fs::File::open(&in_file)
            .unwrap()
            .set_modified(fixed_mtime)
            .unwrap();
        git(&wt.path, &["update-index", "--refresh"]);
        fs::write(&in_file, "ED-data\n").unwrap();
        fs::File::open(&in_file)
            .unwrap()
            .set_modified(fixed_mtime)
            .unwrap();
        assert!(matches!(
            remove_worktree(repo.path(), &wt.path, false),
            Err(WorktreeError::DirtyWorktree)
        ));
        fs::write(&in_file, "in-data\n").unwrap();
        // Materialized dirty out-of-cone file is refused.
        fs::create_dir_all(wt.path.join("out")).unwrap();
        fs::write(wt.path.join("out/file"), "user draft\n").unwrap();
        assert!(matches!(
            remove_worktree(repo.path(), &wt.path, false),
            Err(WorktreeError::DirtyWorktree)
        ));
        fs::remove_dir_all(wt.path.join("out")).unwrap();
        // Manual skip-worktree on an in-cone file (modeled by expanding the sparse pattern file
        // while `S out/file` remains set in the index) is refused by sparse-checkout check-rules.
        let sparse_path = git(
            &wt.path,
            &["rev-parse", "--git-path", "info/sparse-checkout"],
        );
        fs::write(sparse_path.trim(), "/*\n!/*/\n/in/\n/out/\n").unwrap();
        assert!(git(&wt.path, &["ls-files", "-v"]).contains("S out/file"));
        assert!(matches!(
            rollback_worktree_checked(repo.path(), &wt.path, Some("feat/sparse-dirty"), Some(&id)),
            Err(WorktreeError::DirtyWorktree)
        ));
    }
    {
        // Manual skip-worktree on a non-sparse repo is refused.
        let repo = init_temp_repo();
        let wt_parent = TempDir::new().unwrap();
        let wt = add_worktree(
            repo.path(),
            &wt_parent.path().join("wt-manual-sw"),
            Some("feat/manual-sw"),
            Some("main"),
        )
        .unwrap();
        let id = wt_identity(&wt);
        git(&wt.path, &["update-index", "--skip-worktree", "README.md"]);
        assert!(git(&wt.path, &["ls-files", "-v"]).contains("S README.md"));
        assert!(matches!(
            rollback_worktree_checked(repo.path(), &wt.path, Some("feat/manual-sw"), Some(&id)),
            Err(WorktreeError::DirtyWorktree)
        ));
    }

    // 6. Pristine lone-CR/NUL `eol=crlf`, `UTF-16LE`, and `core.symlinks=false` succeed; edits fail.
    #[cfg(unix)]
    {
        let repo = init_temp_repo();
        let wt_parent = TempDir::new().unwrap();
        fs::write(repo.path().join("lone_cr.txt"), b"a\rb\n").unwrap();
        fs::write(repo.path().join("nul_text.txt"), b"a\0b\n").unwrap();
        let utf16_base: Vec<u8> = "base\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        fs::write(repo.path().join("utf16.txt"), &utf16_base).unwrap();
        std::os::unix::fs::symlink("README.md", repo.path().join("link")).unwrap();
        fs::write(
            repo.path().join(".gitattributes"),
            "lone_cr.txt text eol=crlf\nnul_text.txt text eol=crlf\nutf16.txt working-tree-encoding=UTF-16LE\n",
        )
        .unwrap();
        git(repo.path(), &["add", "."]);
        git(repo.path(), &["commit", "-m", "checkout policies"]);
        git(
            repo.path(),
            &["config", "--local", "core.symlinks", "false"],
        );
        git(
            repo.path(),
            &["config", "--local", "core.trustctime", "false"],
        );

        for mode in ["safe", "rollback", "post"] {
            let wt = add_worktree(
                repo.path(),
                &wt_parent.path().join(format!("wt-pol-{mode}")),
                Some(&format!("feat/pol-{mode}")),
                Some("main"),
            )
            .unwrap();
            let id = wt_identity(&wt);
            assert!(
                wt.path.join("link").is_file()
                    && !fs::symlink_metadata(wt.path.join("link"))
                        .unwrap()
                        .file_type()
                        .is_symlink()
            );
            assert_eq!(git(&wt.path, &["status", "--porcelain"]), "");
            match mode {
                "safe" => remove_worktree(repo.path(), &wt.path, false).unwrap(),
                "rollback" => rollback_worktree_checked(
                    repo.path(),
                    &wt.path,
                    Some(&format!("feat/pol-{mode}")),
                    Some(&id),
                )
                .unwrap(),
                "post" => cleanup_tainted_worktree(
                    repo.path(),
                    &wt.path,
                    Some(&format!("feat/pol-{mode}")),
                    &id,
                    TaintedCleanupStage::PostReset,
                )
                .unwrap(),
                _ => unreachable!(),
            }
            assert!(!wt.path.exists());
        }

        let edit_wt = add_worktree(
            repo.path(),
            &wt_parent.path().join("wt-pol-edit"),
            Some("feat/pol-edit"),
            Some("main"),
        )
        .unwrap();
        let utf16_path = edit_wt.path.join("utf16.txt");
        fs::File::open(&utf16_path)
            .unwrap()
            .set_modified(fixed_mtime)
            .unwrap();
        git(&edit_wt.path, &["update-index", "--refresh"]);
        let utf16_edit: Vec<u8> = "mine\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        fs::write(&utf16_path, &utf16_edit).unwrap();
        fs::File::open(&utf16_path)
            .unwrap()
            .set_modified(fixed_mtime)
            .unwrap();
        assert!(matches!(
            remove_worktree(repo.path(), &edit_wt.path, false),
            Err(WorktreeError::DirtyWorktree)
        ));
        assert_eq!(fs::read(&utf16_path).unwrap(), utf16_edit);
        fs::write(&utf16_path, &utf16_base).unwrap();
        fs::write(edit_wt.path.join("link"), "USER.md").unwrap();
        assert!(matches!(
            remove_worktree(repo.path(), &edit_wt.path, false),
            Err(WorktreeError::DirtyWorktree)
        ));
        assert_eq!(
            fs::read_to_string(edit_wt.path.join("link")).unwrap(),
            "USER.md"
        );
    }
}

#[cfg(unix)]
fn build_fast_commit_with_files(repo: &Path, entries: &[(String, &str)]) -> String {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut blob_cmd = Command::new("git")
        .current_dir(repo)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    blob_cmd.stdin.take().unwrap().write_all(b"seed\n").unwrap();
    let blob_out = blob_cmd.wait_with_output().unwrap();
    assert!(blob_out.status.success());
    let blob_oid = String::from_utf8(blob_out.stdout)
        .unwrap()
        .trim()
        .to_owned();

    let mut idx_cmd = Command::new("git")
        .current_dir(repo)
        .args(["update-index", "--index-info"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = idx_cmd.stdin.take().unwrap();
        for (path, mode) in entries {
            writeln!(stdin, "{mode} {blob_oid}\t{path}").unwrap();
        }
    }
    let idx_out = idx_cmd.wait_with_output().unwrap();
    assert!(
        idx_out.status.success(),
        "update-index failed: {}",
        String::from_utf8_lossy(&idx_out.stderr)
    );
    let tree = git(repo, &["write-tree"]);
    let parent = git(repo, &["rev-parse", "HEAD"]);
    let commit = git(
        repo,
        &[
            "commit-tree",
            tree.trim(),
            "-p",
            parent.trim(),
            "-m",
            "bulk files",
        ],
    );
    git(repo, &["reset", "--hard", commit.trim()]);
    commit.trim().to_owned()
}

#[cfg(unix)]
#[test]
fn cleanup_and_removal_handle_r7_symlink_ident_pipes_partial_checkout_and_private_state() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    // 1. Finding 1: `core.symlinks=false` + `* ident` on mode 120000 refuses edits on files & reftable.
    for ref_fmt in ["files", "reftable"] {
        let repo = TempDir::new().unwrap();
        git(
            repo.path(),
            &["init", "-b", "main", &format!("--ref-format={ref_fmt}")],
        );
        git(repo.path(), &["config", "user.name", "Test"]);
        git(repo.path(), &["config", "user.email", "test@example.com"]);
        fs::write(repo.path().join(".gitattributes"), "* ident\n").unwrap();
        std::os::unix::fs::symlink("docs/$Id$", repo.path().join("link")).unwrap();
        git(repo.path(), &["add", ".gitattributes", "link"]);
        git(repo.path(), &["commit", "-m", "ident symlink"]);
        git(
            repo.path(),
            &["config", "--local", "core.symlinks", "false"],
        );
        let wt_parent = TempDir::new().unwrap();
        for mode in ["safe", "rollback", "post"] {
            let wt = add_worktree(
                repo.path(),
                &wt_parent
                    .path()
                    .join(format!("wt-symid-ok-{ref_fmt}-{mode}")),
                Some(&format!("feat/symid-ok-{ref_fmt}-{mode}")),
                Some("main"),
            )
            .unwrap();
            let id = wt_identity(&wt);
            match mode {
                "safe" => remove_worktree(repo.path(), &wt.path, false).unwrap(),
                "rollback" => rollback_worktree_checked(
                    repo.path(),
                    &wt.path,
                    Some(&format!("feat/symid-ok-{ref_fmt}-{mode}")),
                    Some(&id),
                )
                .unwrap(),
                "post" => cleanup_tainted_worktree(
                    repo.path(),
                    &wt.path,
                    Some(&format!("feat/symid-ok-{ref_fmt}-{mode}")),
                    &id,
                    TaintedCleanupStage::PostReset,
                )
                .unwrap(),
                _ => unreachable!(),
            }
            assert!(!wt.path.exists());
        }
        let dirty_wt = add_worktree(
            repo.path(),
            &wt_parent.path().join(format!("wt-symid-dirty-{ref_fmt}")),
            Some(&format!("feat/symid-dirty-{ref_fmt}")),
            Some("main"),
        )
        .unwrap();
        let id = wt_identity(&dirty_wt);
        fs::write(dirty_wt.path.join("link"), "docs/$Id: manual notes $").unwrap();
        let git_ver = git(&dirty_wt.path, &["--version"]);
        let ver_parts: Vec<u32> = git_ver
            .split_whitespace()
            .nth(2)
            .unwrap_or("")
            .split('.')
            .filter_map(|s| s.parse::<u32>().ok())
            .collect();
        let porcelain_hides_size_change = ver_parts.first().copied().unwrap_or(0) > 2
            || (ver_parts.first().copied().unwrap_or(0) == 2
                && ver_parts.get(1).copied().unwrap_or(0) >= 98);
        if porcelain_hides_size_change {
            assert_eq!(git(&dirty_wt.path, &["status", "--porcelain"]), "");
        } else {
            // Compatibility exception (2027-01-02): Git 2.54..=2.56 (`ubuntu-26.04` CI) hides the
            // 9->24 byte emulated-symlink `$Id: ... $` edit in `git diff` via `ident` clean
            // filtering while `status --porcelain` still reports `M link` on `sd_size` mismatch;
            // Git 2.98+ hides it in `status --porcelain` as well (asserted above).
            assert_eq!(git(&dirty_wt.path, &["diff"]), "");
        }
        assert!(matches!(
            remove_worktree(repo.path(), &dirty_wt.path, false),
            Err(WorktreeError::DirtyWorktree)
        ));
        assert!(matches!(
            rollback_worktree_checked(
                repo.path(),
                &dirty_wt.path,
                Some(&format!("feat/symid-dirty-{ref_fmt}")),
                Some(&id),
            ),
            Err(WorktreeError::DirtyWorktree)
        ));
        assert!(matches!(
            cleanup_tainted_worktree(
                repo.path(),
                &dirty_wt.path,
                Some(&format!("feat/symid-dirty-{ref_fmt}")),
                &id,
                TaintedCleanupStage::PostReset,
            ),
            Err(WorktreeError::DirtyWorktree)
        ));
        assert_eq!(
            fs::read_to_string(dirty_wt.path.join("link")).unwrap(),
            "docs/$Id: manual notes $"
        );
    }

    // 1b. True symlink (`core.symlinks=true`) still passes without being followed.
    {
        let repo = init_temp_repo();
        let outside = TempDir::new().unwrap();
        let secret = outside.path().join("outside.txt");
        fs::write(&secret, "do-not-read").unwrap();
        std::os::unix::fs::symlink(&secret, repo.path().join("ext_link")).unwrap();
        git(repo.path(), &["add", "ext_link"]);
        git(repo.path(), &["commit", "-m", "real symlink"]);
        let wt_parent = TempDir::new().unwrap();
        let wt = add_worktree(
            repo.path(),
            &wt_parent.path().join("wt-real-sym"),
            Some("feat/real-sym"),
            Some("main"),
        )
        .unwrap();
        assert!(
            fs::symlink_metadata(wt.path.join("ext_link"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        remove_worktree(repo.path(), &wt.path, false).unwrap();
        assert!(!wt.path.exists());
    }

    // 2. Finding 2: Large file lists do not deadlock `check-attr` or `sparse-checkout check-rules`.
    {
        let repo = init_temp_repo();
        let entries: Vec<(String, &str)> = (0..4500)
            .map(|i| (format!("regular-file-{i:05}.txt"), "100644"))
            .collect();
        let _ = build_fast_commit_with_files(repo.path(), &entries);
        let wt_parent = TempDir::new().unwrap();
        for mode in ["safe", "rollback", "post"] {
            let wt = add_worktree(
                repo.path(),
                &wt_parent.path().join(format!("wt-many-{mode}")),
                Some(&format!("feat/many-{mode}")),
                Some("main"),
            )
            .unwrap();
            let id = wt_identity(&wt);
            match mode {
                "safe" => remove_worktree(repo.path(), &wt.path, false).unwrap(),
                "rollback" => rollback_worktree_checked(
                    repo.path(),
                    &wt.path,
                    Some(&format!("feat/many-{mode}")),
                    Some(&id),
                )
                .unwrap(),
                "post" => cleanup_tainted_worktree(
                    repo.path(),
                    &wt.path,
                    Some(&format!("feat/many-{mode}")),
                    &id,
                    TaintedCleanupStage::PostReset,
                )
                .unwrap(),
                _ => unreachable!(),
            }
            assert!(!wt.path.exists());
        }
    }
    {
        let repo = init_temp_repo();
        let mut entries = vec![("in/keep.txt".to_owned(), "100644")];
        entries.extend((0..8000).map(|i| (format!("out/skip-{i:05}.txt"), "100644")));
        let _ = build_fast_commit_with_files(repo.path(), &entries);
        git(repo.path(), &["sparse-checkout", "set", "in"]);
        let wt_parent = TempDir::new().unwrap();
        let wt = add_worktree(
            repo.path(),
            &wt_parent.path().join("wt-sparse-8k"),
            Some("feat/sparse-8k"),
            Some("main"),
        )
        .unwrap();
        let id = wt_identity(&wt);
        let sparse_path = git(
            &wt.path,
            &["rev-parse", "--git-path", "info/sparse-checkout"],
        );
        fs::write(sparse_path.trim(), "/*\n!/*/\n/in/\n/out/\n").unwrap();
        assert!(matches!(
            rollback_worktree_checked(repo.path(), &wt.path, Some("feat/sparse-8k"), Some(&id)),
            Err(WorktreeError::DirtyWorktree)
        ));
    }

    // 3. Finding 3: Real partial checkout failure after writing `note` cleans up & allows retry.
    for ref_fmt in ["files", "reftable"] {
        let repo = TempDir::new().unwrap();
        git(
            repo.path(),
            &["init", "-b", "main", &format!("--ref-format={ref_fmt}")],
        );
        git(repo.path(), &["config", "user.name", "Test"]);
        git(repo.path(), &["config", "user.email", "test@example.com"]);
        fs::write(repo.path().join("note"), "tracked\n").unwrap();
        git(repo.path(), &["add", "note"]);
        git(repo.path(), &["commit", "-m", "good"]);
        let good_sha = git(repo.path(), &["rev-parse", "HEAD"]);
        let mut child = Command::new("git")
            .current_dir(repo.path())
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&vec![b'z'; 5000])
            .unwrap();
        let oid = String::from_utf8(child.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_owned();
        git(
            repo.path(),
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("120000,{oid},z"),
            ],
        );
        git(repo.path(), &["commit", "-m", "uncheckoutable symlink"]);

        let wt_parent = TempDir::new().unwrap();
        let wt_dir = wt_parent.path().join(format!("wt-partial-{ref_fmt}"));
        let branch = format!("feat/partial-{ref_fmt}");
        assert!(add_worktree(repo.path(), &wt_dir, Some(&branch), Some("main")).is_err());
        assert!(
            !wt_dir.exists(),
            "partial checkout worktree remained on {ref_fmt}"
        );
        assert_eq!(git(repo.path(), &["branch", "--list", &branch]), "");

        // Verify PartialCheckout refuses edited or extra files while empty index remains.
        git(
            repo.path(),
            &[
                "worktree",
                "add",
                "--no-checkout",
                "-b",
                &branch,
                &wt_dir.to_string_lossy(),
                "main",
            ],
        );
        let wt_id = WorktreeIdentity {
            branch: Some(branch.clone()),
            head: WorktreeHead::Commit(git(repo.path(), &["rev-parse", "main"])),
        };
        fs::write(wt_dir.join("note"), "user edit\n").unwrap();
        assert!(matches!(
            cleanup_tainted_worktree(
                repo.path(),
                &wt_dir,
                Some(&branch),
                &wt_id,
                TaintedCleanupStage::PartialCheckout,
            ),
            Err(WorktreeError::DirtyWorktree)
        ));
        fs::write(wt_dir.join("note"), "tracked\n").unwrap();
        fs::write(wt_dir.join("extra.txt"), "extra\n").unwrap();
        assert!(matches!(
            cleanup_tainted_worktree(
                repo.path(),
                &wt_dir,
                Some(&branch),
                &wt_id,
                TaintedCleanupStage::PartialCheckout,
            ),
            Err(WorktreeError::DirtyWorktree)
        ));
        fs::remove_file(wt_dir.join("extra.txt")).unwrap();
        cleanup_tainted_worktree(
            repo.path(),
            &wt_dir,
            Some(&branch),
            &wt_id,
            TaintedCleanupStage::PartialCheckout,
        )
        .unwrap();
        assert!(!wt_dir.exists());
        assert_eq!(git(repo.path(), &["branch", "--list", &branch]), "");

        // Reset main to good commit and confirm retry succeeds at same path & branch.
        git(repo.path(), &["reset", "--hard", good_sha.trim()]);
        let retried = add_worktree(repo.path(), &wt_dir, Some(&branch), Some("main")).unwrap();
        assert_eq!(retried.branch.as_deref(), Some(branch.as_str()));

        // Finding 1 (R8): PartialCheckout refuses edited `ident` file even after `.gitattributes` is deleted.
        let id_repo = TempDir::new().unwrap();
        git(
            id_repo.path(),
            &["init", "-b", "main", &format!("--ref-format={ref_fmt}")],
        );
        git(id_repo.path(), &["config", "user.name", "Test"]);
        git(
            id_repo.path(),
            &["config", "user.email", "test@example.com"],
        );
        fs::write(id_repo.path().join(".gitattributes"), "note ident\n").unwrap();
        fs::write(id_repo.path().join("note"), "compare $Id$\n").unwrap();
        git(id_repo.path(), &["add", ".gitattributes", "note"]);
        let mut sym_child = Command::new("git")
            .current_dir(id_repo.path())
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        sym_child
            .stdin
            .take()
            .unwrap()
            .write_all(&vec![b'z'; 5000])
            .unwrap();
        let sym_oid = String::from_utf8(sym_child.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_owned();
        git(
            id_repo.path(),
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("120000,{sym_oid},z"),
            ],
        );
        git(id_repo.path(), &["commit", "-m", "ident plus bad symlink"]);
        let id_wt = wt_parent.path().join(format!("wt-partial-ident-{ref_fmt}"));
        let id_branch = format!("feat/partial-ident-{ref_fmt}");
        git(
            id_repo.path(),
            &[
                "worktree",
                "add",
                "--no-checkout",
                "-b",
                &id_branch,
                &id_wt.to_string_lossy(),
                "main",
            ],
        );
        let head_sha = git(id_repo.path(), &["rev-parse", "HEAD"]);
        let rt_status = Command::new("git")
            .current_dir(&id_wt)
            .args(["read-tree", "-m", "-u", head_sha.trim()])
            .status()
            .unwrap();
        assert!(!rt_status.success());
        fs::remove_file(id_wt.join(".gitattributes")).unwrap();
        fs::write(id_wt.join("note"), "compare $Id: personal notes $\n").unwrap();
        let id_ident = WorktreeIdentity {
            branch: Some(id_branch.clone()),
            head: WorktreeHead::Commit(head_sha),
        };
        assert!(matches!(
            cleanup_tainted_worktree(
                id_repo.path(),
                &id_wt,
                Some(&id_branch),
                &id_ident,
                TaintedCleanupStage::PartialCheckout,
            ),
            Err(WorktreeError::DirtyWorktree)
        ));
        assert_eq!(
            fs::read_to_string(id_wt.join("note")).unwrap(),
            "compare $Id: personal notes $\n"
        );
    }

    // 4. Finding 4: COMMIT_EDITMSG/TAG_EDITMSG/NOTES_EDITMSG & dangling symbolic refs.
    for ref_fmt in ["files", "reftable"] {
        let repo = TempDir::new().unwrap();
        git(
            repo.path(),
            &["init", "-b", "main", &format!("--ref-format={ref_fmt}")],
        );
        git(repo.path(), &["config", "user.name", "Test"]);
        git(repo.path(), &["config", "user.email", "test@example.com"]);
        fs::write(repo.path().join("a.txt"), "base\n").unwrap();
        git(repo.path(), &["add", "a.txt"]);
        git(repo.path(), &["commit", "-m", "init"]);
        let wt_parent = TempDir::new().unwrap();

        // 4a. Exact-match COMMIT_EDITMSG controls remain removable (empty or byte-equal to HEAD body).
        for case in [
            "dash_m_ref",
            "multi_line_m",
            "clean_editor",
            "verbatim_ok",
            "empty_editmsg",
        ] {
            let wt_branch = format!("feat/msg-{case}-{ref_fmt}");
            let ok_wt = add_worktree(
                repo.path(),
                &wt_parent.path().join(format!("wt-msg-{case}-{ref_fmt}")),
                Some(&wt_branch),
                Some("main"),
            )
            .unwrap();
            fs::write(ok_wt.path.join("a.txt"), format!("{case}\n")).unwrap();
            git(&ok_wt.path, &["add", "a.txt"]);
            match case {
                "dash_m_ref" => {
                    git(&ok_wt.path, &["commit", "-m", "ref: harmless subject"]);
                }
                "multi_line_m" => {
                    git(&ok_wt.path, &["commit", "-m", "subj\n\nbody line"]);
                }
                "clean_editor" => {
                    let st = Command::new("git")
                        .current_dir(&ok_wt.path)
                        .env("GIT_EDITOR", "sh -c 'printf \"good msg\\n\" > \"$1\"' _")
                        .args(["commit"])
                        .status()
                        .unwrap();
                    assert!(st.success());
                }
                "verbatim_ok" => {
                    let mut child = Command::new("git")
                        .current_dir(&ok_wt.path)
                        .args(["commit", "--cleanup=verbatim", "-F", "-"])
                        .stdin(Stdio::piped())
                        .spawn()
                        .unwrap();
                    child.stdin.take().unwrap().write_all(b"base").unwrap();
                    assert!(child.wait().unwrap().success());
                }
                "empty_editmsg" => {
                    git(&ok_wt.path, &["commit", "-m", "empty editmsg check"]);
                    let gd = std::path::PathBuf::from(git(
                        &ok_wt.path,
                        &["rev-parse", "--absolute-git-dir"],
                    ));
                    fs::write(gd.join("COMMIT_EDITMSG"), "").unwrap();
                }
                _ => unreachable!(),
            }
            let ok_id = WorktreeIdentity {
                branch: Some(wt_branch.clone()),
                head: WorktreeHead::from_option(current_head(&ok_wt.path).unwrap()),
            };
            git(
                repo.path(),
                &[
                    "update-ref",
                    &format!("refs/heads/{wt_branch}"),
                    &git(&ok_wt.path, &["rev-parse", "HEAD"]),
                ],
            );
            let tmp_main = git(repo.path(), &["rev-parse", "main"]);
            git(
                repo.path(),
                &[
                    "update-ref",
                    "refs/heads/main",
                    &git(&ok_wt.path, &["rev-parse", "HEAD"]),
                ],
            );
            rollback_worktree_checked(repo.path(), &ok_wt.path, Some(&wt_branch), Some(&ok_id))
                .unwrap();
            assert!(!ok_wt.path.exists(), "case={case} ref_fmt={ref_fmt}");
            git(
                repo.path(),
                &["update-ref", "refs/heads/main", tmp_main.trim()],
            );
        }

        // 4b-extra. R8 & R9 failed/ambiguous amend drafts are preserved fail-closed.
        for edge in [
            "verbatim_no_lf",
            "auto_hash_draft",
            "auto_upper",
            "comment_string_auto",
            "scissors_cfg",
            "default_with_scissors",
            "cleanup_verbatim_cfg",
            "comment_string_hash_char_semi",
        ] {
            let edge_branch = format!("feat/edge-{edge}-{ref_fmt}");
            let edge_wt = add_worktree(
                repo.path(),
                &wt_parent.path().join(format!("wt-edge-{edge}-{ref_fmt}")),
                Some(&edge_branch),
                Some("main"),
            )
            .unwrap();
            let edge_gitdir =
                std::path::PathBuf::from(git(&edge_wt.path, &["rev-parse", "--absolute-git-dir"]));
            fs::write(edge_wt.path.join("a.txt"), "v\n").unwrap();
            git(&edge_wt.path, &["add", "a.txt"]);
            let expected_draft = match edge {
                "verbatim_no_lf" => {
                    let mut child = Command::new("git")
                        .current_dir(&edge_wt.path)
                        .args(["commit", "--cleanup=verbatim", "-F", "-"])
                        .stdin(Stdio::piped())
                        .spawn()
                        .unwrap();
                    child.stdin.take().unwrap().write_all(b"base").unwrap();
                    assert!(child.wait().unwrap().success());
                    "unique draft"
                }
                "auto_hash_draft" => {
                    git(&edge_wt.path, &["commit", "-m", "#123 old"]);
                    git(
                        repo.path(),
                        &["config", "--local", "core.commentChar", "auto"],
                    );
                    "#456 new draft\n"
                }
                "auto_upper" => {
                    git(&edge_wt.path, &["commit", "-m", "#123 old"]);
                    git(
                        repo.path(),
                        &["config", "--local", "core.commentChar", "AUTO"],
                    );
                    "#456 new draft\n"
                }
                "comment_string_auto" => {
                    git(&edge_wt.path, &["commit", "-m", "#123 old"]);
                    git(
                        repo.path(),
                        &["config", "--local", "core.commentString", "auto"],
                    );
                    "#456 new draft\n"
                }
                "scissors_cfg" => {
                    git(&edge_wt.path, &["commit", "-m", "base"]);
                    git(
                        repo.path(),
                        &["config", "--local", "commit.cleanup", "scissors"],
                    );
                    "base\n#456 new draft\n# ------------------------ >8 ------------------------\nignore\n"
                }
                "default_with_scissors" => {
                    git(&edge_wt.path, &["commit", "-m", "base"]);
                    "base\n# ------------------------ >8 ------------------------\nnew draft\n"
                }
                "cleanup_verbatim_cfg" => {
                    git(&edge_wt.path, &["commit", "-m", "base"]);
                    git(
                        repo.path(),
                        &["config", "--local", "commit.cleanup", "verbatim"],
                    );
                    "base\n#456 new draft\n"
                }
                "comment_string_hash_char_semi" => {
                    git(&edge_wt.path, &["commit", "-m", "base"]);
                    git(
                        repo.path(),
                        &["config", "--local", "core.commentString", "#"],
                    );
                    git(repo.path(), &["config", "--local", "core.commentChar", ";"]);
                    "base\n#456 new draft\n"
                }
                _ => unreachable!(),
            };
            let editor_cmd = "sh -c 'printf \"%s\" \"$DRAFT\" > \"$1\"; exit 1' _";
            let st_edge = Command::new("git")
                .current_dir(&edge_wt.path)
                .env("DRAFT", expected_draft)
                .env("GIT_EDITOR", editor_cmd)
                .args(["commit", "--amend"])
                .status()
                .unwrap();
            assert!(!st_edge.success());
            let edge_id = WorktreeIdentity {
                branch: Some(edge_branch.clone()),
                head: WorktreeHead::from_option(current_head(&edge_wt.path).unwrap()),
            };
            assert!(
                matches!(
                    remove_worktree(repo.path(), &edge_wt.path, false),
                    Err(WorktreeError::DirtyWorktree)
                ),
                "edge={edge} ref_fmt={ref_fmt} safe"
            );
            assert!(
                matches!(
                    rollback_worktree_checked(
                        repo.path(),
                        &edge_wt.path,
                        Some(&edge_branch),
                        Some(&edge_id)
                    ),
                    Err(WorktreeError::DirtyWorktree)
                ),
                "edge={edge} ref_fmt={ref_fmt} rollback"
            );
            assert!(
                matches!(
                    cleanup_tainted_worktree(
                        repo.path(),
                        &edge_wt.path,
                        Some(&edge_branch),
                        &edge_id,
                        TaintedCleanupStage::PostReset,
                    ),
                    Err(WorktreeError::DirtyWorktree)
                ),
                "edge={edge} ref_fmt={ref_fmt} post"
            );
            assert_eq!(
                fs::read_to_string(edge_gitdir.join("COMMIT_EDITMSG")).unwrap(),
                expected_draft
            );
            for key in ["core.commentChar", "core.commentString", "commit.cleanup"] {
                let _ = Command::new("git")
                    .current_dir(repo.path())
                    .args(["config", "--local", "--unset", key])
                    .status();
            }
        }

        // 4b. Failed amend leaves unique draft in COMMIT_EDITMSG -> refused on safe/rollback/post.
        let amend_wt = add_worktree(
            repo.path(),
            &wt_parent.path().join(format!("wt-amend-{ref_fmt}")),
            Some(&format!("feat/amend-{ref_fmt}")),
            Some("main"),
        )
        .unwrap();
        let amend_id = wt_identity(&amend_wt);
        let amend_gitdir =
            std::path::PathBuf::from(git(&amend_wt.path, &["rev-parse", "--absolute-git-dir"]));
        let st_fail = Command::new("git")
            .current_dir(&amend_wt.path)
            .env(
                "GIT_EDITOR",
                "sh -c 'printf \"precious amend draft\\n\" > \"$1\"; exit 1' _",
            )
            .args(["commit", "--amend"])
            .status()
            .unwrap();
        assert!(!st_fail.success());
        assert!(matches!(
            remove_worktree(repo.path(), &amend_wt.path, false),
            Err(WorktreeError::DirtyWorktree)
        ));
        assert!(matches!(
            rollback_worktree_checked(
                repo.path(),
                &amend_wt.path,
                Some(&format!("feat/amend-{ref_fmt}")),
                Some(&amend_id),
            ),
            Err(WorktreeError::DirtyWorktree)
        ));
        assert!(matches!(
            cleanup_tainted_worktree(
                repo.path(),
                &amend_wt.path,
                Some(&format!("feat/amend-{ref_fmt}")),
                &amend_id,
                TaintedCleanupStage::PostReset,
            ),
            Err(WorktreeError::DirtyWorktree)
        ));
        assert_eq!(
            fs::read_to_string(amend_gitdir.join("COMMIT_EDITMSG")).unwrap(),
            "precious amend draft\n"
        );

        // 4c. Failed annotated tag & notes add leave TAG_EDITMSG / NOTES_EDITMSG -> refused.
        for (marker, args) in [
            ("TAG_EDITMSG", vec!["tag", "-a", "v-draft"]),
            ("NOTES_EDITMSG", vec!["notes", "add"]),
        ] {
            let m_wt = add_worktree(
                repo.path(),
                &wt_parent.path().join(format!("wt-{marker}-{ref_fmt}")),
                Some(&format!("feat/{marker}-{ref_fmt}")),
                Some("main"),
            )
            .unwrap();
            let m_id = wt_identity(&m_wt);
            let marker_gitdir =
                std::path::PathBuf::from(git(&m_wt.path, &["rev-parse", "--absolute-git-dir"]));
            let st = Command::new("git")
                .current_dir(&m_wt.path)
                .env(
                    "GIT_EDITOR",
                    "sh -c 'printf \"draft\\n\" > \"$1\"; exit 1' _",
                )
                .args(&args)
                .status()
                .unwrap();
            assert!(!st.success());
            assert!(marker_gitdir.join(marker).is_file());
            assert!(matches!(
                rollback_worktree_checked(
                    repo.path(),
                    &m_wt.path,
                    Some(&format!("feat/{marker}-{ref_fmt}")),
                    Some(&m_id),
                ),
                Err(WorktreeError::DirtyWorktree)
            ));
        }

        // 4d. Dangling symbolic private ref and direct root ref refused; deleting allows removal.
        let sym_wt = add_worktree(
            repo.path(),
            &wt_parent.path().join(format!("wt-dsym-{ref_fmt}")),
            Some(&format!("feat/dsym-{ref_fmt}")),
            Some("main"),
        )
        .unwrap();
        let sym_id = wt_identity(&sym_wt);
        git(
            &sym_wt.path,
            &["symbolic-ref", "refs/worktree/save", "refs/heads/planned"],
        );
        for mode in ["safe", "rollback", "post"] {
            let res = match mode {
                "safe" => remove_worktree(repo.path(), &sym_wt.path, false),
                "rollback" => rollback_worktree_checked(
                    repo.path(),
                    &sym_wt.path,
                    Some(&format!("feat/dsym-{ref_fmt}")),
                    Some(&sym_id),
                ),
                "post" => cleanup_tainted_worktree(
                    repo.path(),
                    &sym_wt.path,
                    Some(&format!("feat/dsym-{ref_fmt}")),
                    &sym_id,
                    TaintedCleanupStage::PostReset,
                ),
                _ => unreachable!(),
            };
            assert!(
                matches!(res, Err(WorktreeError::DirtyWorktree)),
                "ref_fmt={ref_fmt} mode={mode} got {res:?}"
            );
        }
        git(&sym_wt.path, &["symbolic-ref", "-d", "refs/worktree/save"]);
        let planned_oid = git(
            &sym_wt.path,
            &["commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "pending"],
        );
        git(&sym_wt.path, &["update-ref", "PLANNED", planned_oid.trim()]);
        for mode in ["safe", "rollback", "post"] {
            let res = match mode {
                "safe" => remove_worktree(repo.path(), &sym_wt.path, false),
                "rollback" => rollback_worktree_checked(
                    repo.path(),
                    &sym_wt.path,
                    Some(&format!("feat/dsym-{ref_fmt}")),
                    Some(&sym_id),
                ),
                "post" => cleanup_tainted_worktree(
                    repo.path(),
                    &sym_wt.path,
                    Some(&format!("feat/dsym-{ref_fmt}")),
                    &sym_id,
                    TaintedCleanupStage::PostReset,
                ),
                _ => unreachable!(),
            };
            assert!(
                matches!(res, Err(WorktreeError::DirtyWorktree)),
                "PLANNED ref_fmt={ref_fmt} mode={mode} got {res:?}"
            );
        }
        git(&sym_wt.path, &["update-ref", "-d", "PLANNED"]);
        rollback_worktree_checked(
            repo.path(),
            &sym_wt.path,
            Some(&format!("feat/dsym-{ref_fmt}")),
            Some(&sym_id),
        )
        .unwrap();
        assert!(!sym_wt.path.exists());

        // R12 Finding 1: truncated/corrupt loose root refs fail closed (show-ref --exists exits 1),
        // while genuine core.splitIndex=true sharedindex.<oid> files still allow removal.
        if ref_fmt == "files" {
            let trunc_branch = "feat/trunc-root";
            let trunc_wt = add_worktree(
                repo.path(),
                &wt_parent.path().join("wt-trunc-root"),
                Some(trunc_branch),
                Some("main"),
            )
            .unwrap();
            let trunc_id = wt_identity(&trunc_wt);
            let pending_oid = git(
                &trunc_wt.path,
                &["commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "pending"],
            );
            let pending_oid = pending_oid.trim();
            let trunc_bytes = format!("{}\n", &pending_oid[..30]);
            let trunc_gitdir = std::path::PathBuf::from(
                git(&trunc_wt.path, &["rev-parse", "--git-dir"])
                    .trim()
                    .to_string(),
            );

            for bad_name in ["PLANNED_HEAD", "PLANNED"] {
                git(&trunc_wt.path, &["update-ref", bad_name, pending_oid]);
                let bad_path = trunc_gitdir.join(bad_name);
                fs::write(&bad_path, trunc_bytes.as_bytes()).unwrap();
                for mode in ["safe", "rollback", "post"] {
                    let res = match mode {
                        "safe" => remove_worktree(repo.path(), &trunc_wt.path, false),
                        "rollback" => rollback_worktree_checked(
                            repo.path(),
                            &trunc_wt.path,
                            Some(trunc_branch),
                            Some(&trunc_id),
                        ),
                        "post" => cleanup_tainted_worktree(
                            repo.path(),
                            &trunc_wt.path,
                            Some(trunc_branch),
                            &trunc_id,
                            TaintedCleanupStage::PostReset,
                        ),
                        _ => unreachable!(),
                    };
                    assert!(
                        matches!(res, Err(WorktreeError::DirtyWorktree)),
                        "truncated {bad_name} mode={mode} got {res:?}"
                    );
                }
                assert_eq!(fs::read(&bad_path).unwrap(), trunc_bytes.as_bytes());
                assert!(trunc_wt.path.is_dir());
                assert_ne!(
                    git(repo.path(), &["branch", "--list", trunc_branch]).trim(),
                    ""
                );
                fs::remove_file(&bad_path).unwrap();
            }

            rollback_worktree_checked(
                repo.path(),
                &trunc_wt.path,
                Some(trunc_branch),
                Some(&trunc_id),
            )
            .unwrap();
            assert!(!trunc_wt.path.exists());

            let split_repo = TempDir::new().unwrap();
            git(
                split_repo.path(),
                &["init", "-b", "main", "--ref-format=files"],
            );
            git(split_repo.path(), &["config", "user.name", "Test"]);
            git(
                split_repo.path(),
                &["config", "user.email", "test@example.com"],
            );
            git(split_repo.path(), &["config", "core.splitIndex", "true"]);
            fs::write(split_repo.path().join("init.txt"), "init\n").unwrap();
            git(split_repo.path(), &["add", "init.txt"]);
            git(split_repo.path(), &["commit", "-m", "init"]);
            let split_parent = TempDir::new().unwrap();
            let split_wt = add_worktree(
                split_repo.path(),
                &split_parent.path().join("wt-split"),
                Some("feat/split"),
                Some("main"),
            )
            .unwrap();
            fs::write(split_wt.path.join("b.txt"), "b\n").unwrap();
            git(&split_wt.path, &["add", "b.txt"]);
            git(&split_wt.path, &["commit", "-m", "b"]);
            let split_gitdir = std::path::PathBuf::from(
                git(&split_wt.path, &["rev-parse", "--git-dir"])
                    .trim()
                    .to_string(),
            );
            let has_shared_index = fs::read_dir(&split_gitdir)
                .unwrap()
                .filter_map(Result::ok)
                .any(|e| e.file_name().to_string_lossy().starts_with("sharedindex."));
            assert!(
                has_shared_index,
                "expected sharedindex.* file in {}",
                split_gitdir.display()
            );
            git(split_repo.path(), &["merge", "--ff-only", "feat/split"]);
            remove_worktree(split_repo.path(), &split_wt.path, false).unwrap();
            assert!(!split_wt.path.exists());
        }

        // Genuine empty-index NoCheckout refuses dangling private ref.
        let noco_dir = wt_parent.path().join(format!("wt-noco-dsym-{ref_fmt}"));
        let noco_branch = format!("feat/noco-dsym-{ref_fmt}");
        git(
            repo.path(),
            &[
                "worktree",
                "add",
                "--no-checkout",
                "-b",
                &noco_branch,
                &noco_dir.to_string_lossy(),
                "main",
            ],
        );
        let noco_id = WorktreeIdentity {
            branch: Some(noco_branch.clone()),
            head: WorktreeHead::Commit(git(repo.path(), &["rev-parse", "main"])),
        };
        git(
            &noco_dir,
            &["symbolic-ref", "refs/worktree/save", "refs/heads/planned"],
        );
        assert!(matches!(
            cleanup_tainted_worktree(
                repo.path(),
                &noco_dir,
                Some(&noco_branch),
                &noco_id,
                TaintedCleanupStage::NoCheckout,
            ),
            Err(WorktreeError::DirtyWorktree)
        ));
        git(&noco_dir, &["symbolic-ref", "-d", "refs/worktree/save"]);
        cleanup_tainted_worktree(
            repo.path(),
            &noco_dir,
            Some(&noco_branch),
            &noco_id,
            TaintedCleanupStage::NoCheckout,
        )
        .unwrap();
        assert!(!noco_dir.exists());
    }

    // 4e. Multi-block (>4 KiB) reftable dangling symref detection + tombstone cleanup.
    {
        let repo = TempDir::new().unwrap();
        git(
            repo.path(),
            &["init", "-b", "main", "--ref-format=reftable"],
        );
        git(repo.path(), &["config", "user.name", "Test"]);
        git(repo.path(), &["config", "user.email", "test@example.com"]);
        fs::write(repo.path().join("a.txt"), "base\n").unwrap();
        git(repo.path(), &["add", "a.txt"]);
        git(repo.path(), &["commit", "-m", "init"]);
        let wt_parent = TempDir::new().unwrap();
        let wt = add_worktree(
            repo.path(),
            &wt_parent.path().join("wt-rt-multi"),
            Some("feat/rt-multi"),
            Some("main"),
        )
        .unwrap();
        let id = wt_identity(&wt);
        let rt_gitdir =
            std::path::PathBuf::from(git(&wt.path, &["rev-parse", "--absolute-git-dir"]));
        let mut add_input = Vec::new();
        let mut del_most = Vec::new();
        for i in 0..250 {
            let name = format!("refs/worktree/item-{i:04}-xxxxxxxxxxxxxxxxxxxx");
            let target = format!("refs/heads/planned-{i:04}-{}", "y".repeat(120));
            writeln!(add_input, "symref-create {name} {target}").unwrap();
            if i > 0 {
                writeln!(del_most, "option no-deref\ndelete {name}").unwrap();
            }
        }
        for batch in [&add_input, &del_most] {
            let mut child = Command::new("git")
                .current_dir(&wt.path)
                .args(["update-ref", "--stdin"])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(batch).unwrap();
            assert!(child.wait().unwrap().success());
        }
        let has_multi_block = fs::read_dir(rt_gitdir.join("reftable"))
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| {
                e.path().extension().is_some_and(|ext| ext == "ref")
                    && e.metadata().is_ok_and(|m| m.len() > 4096)
            });
        assert!(has_multi_block, "expected multi-block >4 KiB reftable file");
        assert!(matches!(
            remove_worktree(repo.path(), &wt.path, false),
            Err(WorktreeError::DirtyWorktree)
        ));
        git(
            &wt.path,
            &[
                "symbolic-ref",
                "-d",
                "refs/worktree/item-0000-xxxxxxxxxxxxxxxxxxxx",
            ],
        );
        rollback_worktree_checked(repo.path(), &wt.path, Some("feat/rt-multi"), Some(&id)).unwrap();
        assert!(!wt.path.exists());
    }

    // 5. Finding 5 + R8 Finding 4: `add_worktree` rejects HOME, symlink, missing HOME, unresolved `..`, and resolves relative paths against repo_root.
    {
        let repo = init_temp_repo();
        let test_exe = std::env::current_exe().unwrap();
        let fake_home = TempDir::new().unwrap();
        let empty_dir = TempDir::new().unwrap();
        let link_parent = TempDir::new().unwrap();
        let sym_target = link_parent.path().join("sym-wt");
        std::os::unix::fs::symlink(empty_dir.path(), &sym_target).unwrap();

        let status_home = Command::new(&test_exe)
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env("HOME", fake_home.path())
            .env("OAP_RACE_MODE", "add-empty-home")
            .env("OAP_RACE_REPO", repo.path())
            .env("OAP_RACE_WT", fake_home.path())
            .status()
            .unwrap();
        assert!(status_home.success(), "add-empty-home subproc failed");

        let status_sym = Command::new(&test_exe)
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env("OAP_RACE_MODE", "add-symlink-target")
            .env("OAP_RACE_REPO", repo.path())
            .env("OAP_RACE_WT", &sym_target)
            .status()
            .unwrap();
        assert!(status_sym.success(), "add-symlink-target subproc failed");

        let status_missing = Command::new(&test_exe)
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env_remove("HOME")
            .env("OAP_RACE_MODE", "add-missing-home")
            .env("OAP_RACE_REPO", repo.path())
            .env("OAP_RACE_WT", link_parent.path().join("wt-no-home"))
            .status()
            .unwrap();
        assert!(status_missing.success(), "add-missing-home subproc failed");

        let trav_base = TempDir::new().unwrap();
        let trav_home = trav_base.path().join("home");
        fs::create_dir_all(&trav_home).unwrap();
        let trav_target = trav_base.path().join("missing/../home");
        let status_trav_home = Command::new(&test_exe)
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env("HOME", &trav_home)
            .env("OAP_RACE_MODE", "add-unresolved-parent")
            .env("OAP_RACE_REPO", repo.path())
            .env("OAP_RACE_WT", &trav_target)
            .status()
            .unwrap();
        assert!(
            status_trav_home.success(),
            "add-unresolved-parent (home) subproc failed"
        );
        assert!(!trav_base.path().join("missing").exists());

        let trav_link = trav_base.path().join("link");
        std::os::unix::fs::symlink(empty_dir.path(), &trav_link).unwrap();
        let trav_link_target = trav_base.path().join("missing/../link");
        let status_trav_link = Command::new(&test_exe)
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env("OAP_RACE_MODE", "add-unresolved-parent")
            .env("OAP_RACE_REPO", repo.path())
            .env("OAP_RACE_WT", &trav_link_target)
            .status()
            .unwrap();
        assert!(
            status_trav_link.success(),
            "add-unresolved-parent (link) subproc failed"
        );
        assert!(!trav_base.path().join("missing").exists());

        let outside_cwd = TempDir::new().unwrap();
        let status_rel = Command::new(&test_exe)
            .current_dir(outside_cwd.path())
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env("OAP_RACE_MODE", "add-relative-outside-cwd")
            .env("OAP_RACE_REPO", repo.path())
            .env("OAP_RACE_WT", "rel-wt")
            .status()
            .unwrap();
        assert!(
            status_rel.success(),
            "add-relative-outside-cwd subproc failed"
        );
        assert!(repo.path().join("rel-wt").is_dir());
        assert!(!outside_cwd.path().join("rel-wt").exists());

        // R9 Finding 4: `..` through a regular file or symlink to a regular file is refused.
        let wt_list_before_nondir = git(repo.path(), &["worktree", "list", "--porcelain", "-z"]);
        let file_base = TempDir::new().unwrap();
        let regular_file = file_base.path().join("file");
        fs::write(&regular_file, "not a dir").unwrap();
        let file_parent_wt = file_base.path().join("file/../wt");
        let status_file_trav = Command::new(&test_exe)
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env("OAP_RACE_MODE", "add-nondir-parent")
            .env("OAP_RACE_REPO", repo.path())
            .env("OAP_RACE_WT", &file_parent_wt)
            .status()
            .unwrap();
        assert!(
            status_file_trav.success(),
            "add-nondir-parent (file) subproc failed"
        );
        assert!(!file_base.path().join("wt").exists());
        assert_eq!(
            git(repo.path(), &["worktree", "list", "--porcelain", "-z"]),
            wt_list_before_nondir
        );

        let tracked_file = repo.path().join("tracked-regular");
        fs::write(&tracked_file, "hello\n").unwrap();
        git(repo.path(), &["add", "tracked-regular"]);
        git(repo.path(), &["commit", "-m", "tracked file"]);
        let sym_to_file = file_base.path().join("sym-to-file");
        std::os::unix::fs::symlink(&tracked_file, &sym_to_file).unwrap();
        let wt_list_before_sym_nondir =
            git(repo.path(), &["worktree", "list", "--porcelain", "-z"]);
        let sym_file_parent_wt = file_base.path().join("sym-to-file/../wt");
        let status_sym_file_trav = Command::new(&test_exe)
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env("OAP_RACE_MODE", "add-nondir-parent")
            .env("OAP_RACE_REPO", repo.path())
            .env("OAP_RACE_WT", &sym_file_parent_wt)
            .status()
            .unwrap();
        assert!(
            status_sym_file_trav.success(),
            "add-nondir-parent (symlink to file) subproc failed"
        );
        assert!(!repo.path().join("wt").exists());
        assert_eq!(
            git(repo.path(), &["worktree", "list", "--porcelain", "-z"]),
            wt_list_before_sym_nondir
        );
        assert_eq!(git(repo.path(), &["branch", "--list", "feat/add-*"]), "");

        // R9 Finding 2: inherited GIT_CONFIG=/dev/null cannot hide local config or drafts.
        let cfg_repo = init_temp_repo();
        fs::create_dir_all(cfg_repo.path().join("in")).unwrap();
        fs::create_dir_all(cfg_repo.path().join("out")).unwrap();
        fs::write(cfg_repo.path().join("in/keep.txt"), "keep\n").unwrap();
        fs::write(cfg_repo.path().join("out/skip.txt"), "skip\n").unwrap();
        git(cfg_repo.path(), &["add", "in", "out"]);
        git(cfg_repo.path(), &["commit", "-m", "sparse"]);
        git(cfg_repo.path(), &["sparse-checkout", "set", "in"]);
        let cfg_wt_parent = TempDir::new().unwrap();
        let cfg_wt = add_worktree(
            cfg_repo.path(),
            &cfg_wt_parent.path().join("wt-gitcfg"),
            Some("feat/gitcfg"),
            Some("main"),
        )
        .unwrap();
        let st_gitcfg = Command::new(&test_exe)
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env("GIT_CONFIG", "/dev/null")
            .env("OAP_RACE_MODE", "git-config-override")
            .env("OAP_RACE_REPO", cfg_repo.path())
            .env("OAP_RACE_WT", &cfg_wt.path)
            .status()
            .unwrap();
        assert!(st_gitcfg.success(), "git-config-override subproc failed");
        assert!(!cfg_wt.path.exists());

        // R10 Finding 1: inherited GIT_ATTR_SOURCE=HEAD~1 and GIT_DIFF_OPTS=-w must not hide edits.
        for ref_fmt in ["files", "reftable"] {
            let attr_repo = TempDir::new().unwrap();
            git(
                attr_repo.path(),
                &["init", "-b", "main", &format!("--ref-format={ref_fmt}")],
            );
            git(attr_repo.path(), &["config", "user.name", "Test"]);
            git(
                attr_repo.path(),
                &["config", "user.email", "test@example.com"],
            );
            fs::write(attr_repo.path().join("sample"), b"a\nb\n").unwrap();
            fs::write(attr_repo.path().join(".gitattributes"), "sample text\n").unwrap();
            git(attr_repo.path(), &["add", "sample", ".gitattributes"]);
            git(attr_repo.path(), &["commit", "-m", "text attr"]);
            fs::write(attr_repo.path().join(".gitattributes"), "sample -text\n").unwrap();
            git(attr_repo.path(), &["add", ".gitattributes"]);
            git(attr_repo.path(), &["commit", "-m", "disable text attr"]);

            let attr_wt_parent = TempDir::new().unwrap();
            let attr_branch = format!("feat/attrsrc-{ref_fmt}");
            let attr_wt = add_worktree(
                attr_repo.path(),
                &attr_wt_parent.path().join(format!("wt-attrsrc-{ref_fmt}")),
                Some(&attr_branch),
                Some("main"),
            )
            .unwrap();
            fs::write(attr_wt.path.join("sample"), b"a\r\nb\n").unwrap();
            let st_attr = Command::new(&test_exe)
                .args(["--exact", "race_subproc_helper", "--ignored"])
                .env("GIT_ATTR_SOURCE", "HEAD~1")
                .env("GIT_DIFF_OPTS", "-w")
                .env("OAP_RACE_MODE", "git-attr-source-override")
                .env("OAP_RACE_REPO", attr_repo.path())
                .env("OAP_RACE_WT", &attr_wt.path)
                .env("OAP_RACE_OP", &attr_branch)
                .status()
                .unwrap();
            assert!(
                st_attr.success(),
                "git-attr-source-override ({ref_fmt}) subproc failed"
            );
            assert!(!attr_wt.path.exists());
        }

        // R11 Finding 1: inherited GIT_TRACE* must not pollute stderr and break clean add/rollback.
        for ref_fmt in ["files", "reftable"] {
            let tr_repo = TempDir::new().unwrap();
            git(
                tr_repo.path(),
                &["init", "-b", "main", &format!("--ref-format={ref_fmt}")],
            );
            git(tr_repo.path(), &["config", "user.name", "Test"]);
            git(
                tr_repo.path(),
                &["config", "user.email", "test@example.com"],
            );
            fs::write(tr_repo.path().join("tracked.txt"), "hello\n").unwrap();
            git(tr_repo.path(), &["add", "tracked.txt"]);
            git(tr_repo.path(), &["commit", "-m", "tracked"]);

            let tr_parent = TempDir::new().unwrap();
            let tr_wt = tr_parent.path().join(format!("wt-trace-{ref_fmt}"));
            let tr_branch = format!("feat/trace-{ref_fmt}");
            let st_trace = Command::new(&test_exe)
                .args(["--exact", "race_subproc_helper", "--ignored"])
                .env("GIT_TRACE", "1")
                .env("GIT_TRACE2_EVENT", "1")
                .env("GIT_TRACE_PERFORMANCE", "1")
                .env("OAP_RACE_MODE", "git-trace-override")
                .env("OAP_RACE_REPO", tr_repo.path())
                .env("OAP_RACE_WT", &tr_wt)
                .env("OAP_RACE_OP", &tr_branch)
                .status()
                .unwrap();
            assert!(
                st_trace.success(),
                "git-trace-override ({ref_fmt}) subproc failed"
            );
            assert!(!tr_wt.exists());
            assert_eq!(git(tr_repo.path(), &["branch", "--list", &tr_branch]), "");
        }

        // R12 Finding 2: global trace2.*Target=1 must be silenced by explicit GIT_TRACE2*=0
        // whether GIT_TRACE2* is unset or partially set (e.g. GIT_TRACE2_EVENT=0) in the caller.
        let trace2_cfg_dir = TempDir::new().unwrap();
        let trace2_cfg = trace2_cfg_dir.path().join("gitconfig");
        fs::write(
            &trace2_cfg,
            "[trace2]\n\tnormalTarget = 1\n\teventTarget = 1\n\tperfTarget = 1\n",
        )
        .unwrap();
        for ref_fmt in ["files", "reftable"] {
            let tr_repo = TempDir::new().unwrap();
            git(
                tr_repo.path(),
                &["init", "-b", "main", &format!("--ref-format={ref_fmt}")],
            );
            git(tr_repo.path(), &["config", "user.name", "Test"]);
            git(
                tr_repo.path(),
                &["config", "user.email", "test@example.com"],
            );
            fs::write(tr_repo.path().join("tracked.txt"), "hello\n").unwrap();
            git(tr_repo.path(), &["add", "tracked.txt"]);
            git(tr_repo.path(), &["commit", "-m", "tracked"]);

            for (case, set_event_zero) in [("unset", false), ("event-zero", true)] {
                let tr_parent = TempDir::new().unwrap();
                let tr_wt = tr_parent.path().join(format!("wt-trace2-{ref_fmt}-{case}"));
                let tr_branch = format!("feat/trace2-{ref_fmt}-{case}");
                let mut cmd = Command::new(&test_exe);
                cmd.args(["--exact", "race_subproc_helper", "--ignored"])
                    .env("GIT_CONFIG_GLOBAL", &trace2_cfg)
                    .env_remove("GIT_TRACE2")
                    .env_remove("GIT_TRACE2_EVENT")
                    .env_remove("GIT_TRACE2_PERF")
                    .env("OAP_RACE_MODE", "git-trace-override")
                    .env("OAP_RACE_REPO", tr_repo.path())
                    .env("OAP_RACE_WT", &tr_wt)
                    .env("OAP_RACE_OP", &tr_branch);
                if set_event_zero {
                    cmd.env("GIT_TRACE2_EVENT", "0");
                }
                let st_trace2 = cmd.status().unwrap();
                assert!(
                    st_trace2.success(),
                    "git-trace2-config ({ref_fmt}/{case}) subproc failed"
                );
                assert!(!tr_wt.exists());
                assert_eq!(git(tr_repo.path(), &["branch", "--list", &tr_branch]), "");
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn add_worktree_creation_race_and_late_branch_races_fail_closed() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let real_git = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let wrapper = bin_dir.join("git");
    fs::write(
        &wrapper,
        format!(
            r#"#!/bin/sh
set -eu
case "$OAP_RACE_MODE $* " in
  'advance-before-read '*" worktree add --no-checkout "*)
    "{real_git}" "$@"
    sha=$("{real_git}" -C "$OAP_RACE_REPO" commit-tree 'main^{{tree}}' -p main -m 'concurrent writer')
    "{real_git}" -C "$OAP_RACE_REPO" update-ref refs/heads/feat/race-topic "$sha"
    printf '%s' "$sha" > "$OAP_RACE_RECEIPT"
    exit 0 ;;
  'late-sym '*" update-ref --no-deref --stdin "*)
    if [ ! -e "$OAP_RACE_RECEIPT" ]; then
      : > "$OAP_RACE_RECEIPT"
      "{real_git}" -C "$OAP_RACE_REPO" branch feat/race-referent main >/dev/null 2>&1
      "{real_git}" -C "$OAP_RACE_REPO" symbolic-ref refs/heads/feat/race-sym refs/heads/feat/race-referent >/dev/null 2>&1
    fi ;;
  'late-checkout '*" update-ref --no-deref --stdin "*)
    if [ ! -e "$OAP_RACE_RECEIPT" ]; then
      : > "$OAP_RACE_RECEIPT"
      "{real_git}" -C "$OAP_RACE_REPO" worktree add "$OAP_RACE_EXTRA_WT" feat/race-checkout >/dev/null 2>&1
    fi ;;
  'first-edit '*" worktree add --no-checkout "*)
    "{real_git}" "$@"
    printf '%s' 'precious' > "$OAP_RACE_WT/README.md"
    : > "$OAP_RACE_RECEIPT"
    exit 0 ;;
  'detach-status '*" status --porcelain=v1 "*)
    if [ ! -e "$OAP_RACE_RECEIPT" ]; then
      "{real_git}" -C "$OAP_RACE_WT" switch --detach >/dev/null 2>&1
      printf '%s' 'detached draft' > "$OAP_RACE_WT/draft.txt"
      "{real_git}" -C "$OAP_RACE_WT" add draft.txt >/dev/null 2>&1
      "{real_git}" -C "$OAP_RACE_WT" commit -m 'save draft' >/dev/null 2>&1
      "{real_git}" -C "$OAP_RACE_WT" rev-parse HEAD > "$OAP_RACE_RECEIPT"
    fi ;;
  'redirect-cr '*" worktree add --no-checkout "*)
    "{real_git}" "$@"
    cr=$(printf '\r')
    dest="${{OAP_RACE_WT}}${{cr}}"
    mkdir -p "$dest"
    printf '%s' 'precious' > "$dest/README.md"
    "{real_git}" -C "$OAP_RACE_REPO" config --local extensions.worktreeConfig true >/dev/null 2>&1
    "{real_git}" -C "$OAP_RACE_WT" config --worktree core.worktree "$dest" >/dev/null 2>&1
    : > "$OAP_RACE_RECEIPT"
    exit 0 ;;
  'force-child '*" merge-base --is-ancestor "*)
    if [ ! -e "$OAP_RACE_RECEIPT" ]; then
      "{real_git}" -C "$OAP_RACE_REPO" worktree add --lock -b feat/race-nested "$OAP_RACE_WT/nested" main >/dev/null 2>&1
      printf '%s' 'precious' > "$OAP_RACE_WT/nested/draft.txt"
      : > "$OAP_RACE_RECEIPT"
    fi ;;
  'force-detach '*" merge-base --is-ancestor "*)
    if [ ! -e "$OAP_RACE_RECEIPT" ]; then
      "{real_git}" -C "$OAP_RACE_WT" switch --detach >/dev/null 2>&1
      printf '%s' 'precious' > "$OAP_RACE_WT/draft.txt"
      "{real_git}" -C "$OAP_RACE_WT" add draft.txt >/dev/null 2>&1
      "{real_git}" -C "$OAP_RACE_WT" commit -m 'late detached draft' >/dev/null 2>&1
      "{real_git}" -C "$OAP_RACE_WT" rev-parse HEAD > "$OAP_RACE_RECEIPT"
    fi ;;
  'content-status '*" status --porcelain=v1 "*)
    if [ ! -e "$OAP_RACE_RECEIPT" ]; then
      cp -p "$OAP_RACE_WT/README.md" "$OAP_RACE_RECEIPT.stat"
      printf '%s\n' '# my edit' > "$OAP_RACE_WT/README.md"
      touch -r "$OAP_RACE_RECEIPT.stat" "$OAP_RACE_WT/README.md"
      rm -f "$OAP_RACE_RECEIPT.stat"
      "{real_git}" -C "$OAP_RACE_WT" status --porcelain > "$OAP_RACE_RECEIPT"
    fi ;;
  'slot-index '*" ls-files -v -z "*)
    if [ ! -e "$OAP_RACE_RECEIPT" ]; then
      printf '%s' 'precious' > "$OAP_RACE_WT/README.md"
      : > "$OAP_RACE_RECEIPT"
    fi ;;
  'slot-redirect '*" ls-files -v -z "*)
    if [ ! -e "$OAP_RACE_RECEIPT" ]; then
      mkdir -p "$OAP_RACE_EXTRA_WT"
      printf '%s' 'precious' > "$OAP_RACE_EXTRA_WT/README.md"
      printf 'README.md\n' > "$OAP_RACE_REPO/.git/info/exclude"
      "{real_git}" -C "$OAP_RACE_REPO" config --local extensions.worktreeConfig true >/dev/null 2>&1
      "{real_git}" -C "$OAP_RACE_WT" config --worktree core.worktree "$OAP_RACE_EXTRA_WT" >/dev/null 2>&1
      : > "$OAP_RACE_RECEIPT"
    fi ;;
  'stage '*" ls-tree -r -z "*)
    if [ ! -e "$OAP_RACE_RECEIPT" ]; then
      printf '%s' 'precious' > "$OAP_RACE_WT/README.md"
      "{real_git}" -C "$OAP_RACE_WT" add README.md >/dev/null 2>&1
      : > "$OAP_RACE_RECEIPT"
    fi ;;
esac
exec "{real_git}" "$@"
"#
        ),
    )
    .unwrap();
    let mut perms = fs::metadata(&wrapper).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&wrapper, perms).unwrap();

    let exe = std::env::current_exe().unwrap();
    let wrapped_path = format!("{}:{orig_path}", bin_dir.display());

    // 1. Advance newly created branch immediately after `git worktree add --no-checkout`.
    let repo1 = init_temp_repo();
    let tmp1 = TempDir::new().unwrap();
    let inc = tmp1.path().join("cond.gitconfig");
    fs::write(&inc, "[filter \"evil\"]\n\tclean = cat\n").unwrap();
    git(
        repo1.path(),
        &[
            "config",
            "--local",
            "includeIf.onbranch:feat/race-topic.path",
            inc.to_str().unwrap(),
        ],
    );
    let receipt1 = tmp1.path().join("receipt1");
    let wt1 = tmp1.path().join("wt1");
    let st1 = Command::new(&exe)
        .args(["--exact", "race_subproc_helper", "--ignored"])
        .env("PATH", &wrapped_path)
        .env("OAP_RACE_MODE", "advance-before-read")
        .env("OAP_RACE_REPO", repo1.path())
        .env("OAP_RACE_WT", &wt1)
        .env("OAP_RACE_RECEIPT", &receipt1)
        .status()
        .unwrap();
    assert!(st1.success(), "advance-before-read subproc failed");
    let writer_sha = fs::read_to_string(&receipt1).unwrap();
    assert!(wt1.exists(), "drifted worktree must be retained");
    assert_eq!(
        git(repo1.path(), &["rev-parse", "refs/heads/feat/race-topic"]),
        writer_sha.trim()
    );

    // 2. Late symbolic alias swap immediately before `update-ref --no-deref --stdin`.
    let repo2 = init_temp_repo();
    let tmp2 = TempDir::new().unwrap();
    let wt2 = add_worktree(
        repo2.path(),
        &tmp2.path().join("wt2"),
        Some("feat/race-sym"),
        Some("main"),
    )
    .unwrap();
    let receipt2 = tmp2.path().join("receipt2");
    let st2 = Command::new(&exe)
        .args(["--exact", "race_subproc_helper", "--ignored"])
        .env("PATH", &wrapped_path)
        .env("OAP_RACE_MODE", "late-sym")
        .env("OAP_RACE_REPO", repo2.path())
        .env("OAP_RACE_WT", &wt2.path)
        .env("OAP_RACE_RECEIPT", &receipt2)
        .status()
        .unwrap();
    assert!(st2.success(), "late-sym subproc failed");
    assert!(!wt2.path.exists());
    assert_eq!(
        git(repo2.path(), &["symbolic-ref", "refs/heads/feat/race-sym"]),
        "refs/heads/feat/race-referent"
    );
    assert_ne!(
        git(repo2.path(), &["branch", "--list", "feat/race-referent"]),
        ""
    );

    // 3. Late `git worktree add` immediately before `update-ref --no-deref --stdin`.
    let repo3 = init_temp_repo();
    let tmp3 = TempDir::new().unwrap();
    let wt3 = add_worktree(
        repo3.path(),
        &tmp3.path().join("wt3"),
        Some("feat/race-checkout"),
        Some("main"),
    )
    .unwrap();
    let extra_wt3 = tmp3.path().join("extra-wt3");
    let receipt3 = tmp3.path().join("receipt3");
    let st3 = Command::new(&exe)
        .args(["--exact", "race_subproc_helper", "--ignored"])
        .env("PATH", &wrapped_path)
        .env("OAP_RACE_MODE", "late-checkout")
        .env("OAP_RACE_REPO", repo3.path())
        .env("OAP_RACE_WT", &wt3.path)
        .env("OAP_RACE_EXTRA_WT", &extra_wt3)
        .env("OAP_RACE_RECEIPT", &receipt3)
        .status()
        .unwrap();
    assert!(st3.success(), "late-checkout subproc failed");
    assert!(!wt3.path.exists());
    assert!(extra_wt3.exists());
    assert_ne!(
        git(repo3.path(), &["branch", "--list", "feat/race-checkout"]),
        ""
    );

    // 4. Unexpected file written into the `--no-checkout` slot right before initial reset.
    let repo4 = init_temp_repo();
    let tmp4 = TempDir::new().unwrap();
    let wt4 = tmp4.path().join("wt4");
    let receipt4 = tmp4.path().join("receipt4");
    let st4 = Command::new(&exe)
        .args(["--exact", "race_subproc_helper", "--ignored"])
        .env("PATH", &wrapped_path)
        .env("OAP_RACE_MODE", "first-edit")
        .env("OAP_RACE_REPO", repo4.path())
        .env("OAP_RACE_WT", &wt4)
        .env("OAP_RACE_RECEIPT", &receipt4)
        .status()
        .unwrap();
    assert!(st4.success(), "first-edit subproc failed");
    assert_eq!(
        fs::read_to_string(wt4.join("README.md")).unwrap(),
        "precious"
    );

    // 5. Detached commit arriving right before status check is caught by re-verification.
    let repo5 = init_temp_repo();
    let tmp5 = TempDir::new().unwrap();
    let wt5 = add_worktree(
        repo5.path(),
        &tmp5.path().join("wt5"),
        Some("feat/race-detach"),
        Some("main"),
    )
    .unwrap();
    let receipt5 = tmp5.path().join("receipt5");
    let st5 = Command::new(&exe)
        .args(["--exact", "race_subproc_helper", "--ignored"])
        .env("PATH", &wrapped_path)
        .env("OAP_RACE_MODE", "detach-status")
        .env("OAP_RACE_REPO", repo5.path())
        .env("OAP_RACE_WT", &wt5.path)
        .env("OAP_RACE_RECEIPT", &receipt5)
        .status()
        .unwrap();
    assert!(st5.success(), "detach-status subproc failed");
    let detached_sha = fs::read_to_string(&receipt5).unwrap();
    assert!(wt5.path.exists());
    assert_eq!(git(&wt5.path, &["rev-parse", "HEAD"]), detached_sha.trim());
    assert_eq!(
        fs::read_to_string(wt5.path.join("draft.txt")).unwrap(),
        "detached draft"
    );
    assert_ne!(
        git(repo5.path(), &["branch", "--list", "feat/race-detach"]),
        ""
    );

    // 6. Trailing CR in sibling dir name redirected via core.worktree must fail closed.
    let repo6 = init_temp_repo();
    let tmp6 = TempDir::new().unwrap();
    let wt6 = tmp6.path().join("wt6");
    let receipt6 = tmp6.path().join("receipt6");
    let st6 = Command::new(&exe)
        .args(["--exact", "race_subproc_helper", "--ignored"])
        .env("PATH", &wrapped_path)
        .env("OAP_RACE_MODE", "redirect-cr")
        .env("OAP_RACE_REPO", repo6.path())
        .env("OAP_RACE_WT", &wt6)
        .env("OAP_RACE_RECEIPT", &receipt6)
        .status()
        .unwrap();
    assert!(st6.success(), "redirect-cr subproc failed");
    assert!(receipt6.exists());
    let cr_sibling = tmp6.path().join("wt6\r");
    assert_eq!(
        fs::read_to_string(cr_sibling.join("README.md")).unwrap(),
        "precious"
    );
    assert!(!wt6.join("README.md").exists());

    // 7. Locked nested worktree created during force's merge-base check blocks before reclaimed ref.
    let repo7 = init_temp_repo();
    let tmp7 = TempDir::new().unwrap();
    let wt7 = add_worktree(
        repo7.path(),
        &tmp7.path().join("wt7"),
        Some("feat/force-child"),
        Some("main"),
    )
    .unwrap();
    git(&wt7.path, &["commit", "--allow-empty", "-m", "unmerged"]);
    let receipt7 = tmp7.path().join("receipt7");
    let st7 = Command::new(&exe)
        .args(["--exact", "race_subproc_helper", "--ignored"])
        .env("PATH", &wrapped_path)
        .env("OAP_RACE_MODE", "force-child")
        .env("OAP_RACE_REPO", repo7.path())
        .env("OAP_RACE_WT", &wt7.path)
        .env("OAP_RACE_RECEIPT", &receipt7)
        .status()
        .unwrap();
    assert!(st7.success(), "force-child subproc failed");
    assert!(receipt7.exists());
    assert_eq!(
        fs::read_to_string(wt7.path.join("nested/draft.txt")).unwrap(),
        "precious"
    );
    assert_eq!(
        git(repo7.path(), &["for-each-ref", "refs/oap/reclaimed"]),
        ""
    );

    // 8. Detached draft commit created during force's merge-base check blocks before reclaimed ref.
    let repo8 = init_temp_repo();
    let tmp8 = TempDir::new().unwrap();
    let wt8 = add_worktree(
        repo8.path(),
        &tmp8.path().join("wt8"),
        Some("feat/force-detach"),
        Some("main"),
    )
    .unwrap();
    git(&wt8.path, &["commit", "--allow-empty", "-m", "unmerged"]);
    let receipt8 = tmp8.path().join("receipt8");
    let st8 = Command::new(&exe)
        .args(["--exact", "race_subproc_helper", "--ignored"])
        .env("PATH", &wrapped_path)
        .env("OAP_RACE_MODE", "force-detach")
        .env("OAP_RACE_REPO", repo8.path())
        .env("OAP_RACE_WT", &wt8.path)
        .env("OAP_RACE_RECEIPT", &receipt8)
        .status()
        .unwrap();
    assert!(st8.success(), "force-detach subproc failed");
    let draft_sha8 = fs::read_to_string(&receipt8).unwrap();
    assert_eq!(git(&wt8.path, &["rev-parse", "HEAD"]), draft_sha8.trim());
    assert_eq!(
        fs::read_to_string(wt8.path.join("draft.txt")).unwrap(),
        "precious"
    );
    assert_eq!(
        git(repo8.path(), &["for-each-ref", "refs/oap/reclaimed"]),
        ""
    );

    // 9. Same-mtime edit written right before status under core.trustctime=false is caught by post-status disk check.
    let fixed_mtime =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    for op in ["safe", "rollback", "post"] {
        let repo9 = init_temp_repo();
        let tmp9 = TempDir::new().unwrap();
        let wt9 = add_worktree(
            repo9.path(),
            &tmp9.path().join("wt9"),
            Some("feat/content-status"),
            Some("main"),
        )
        .unwrap();
        git(
            repo9.path(),
            &["config", "--local", "core.trustctime", "false"],
        );
        fs::File::open(wt9.path.join("README.md"))
            .unwrap()
            .set_modified(fixed_mtime)
            .unwrap();
        git(&wt9.path, &["update-index", "--refresh"]);
        let receipt9 = tmp9.path().join("receipt9");
        let st9 = Command::new(&exe)
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env("PATH", &wrapped_path)
            .env("OAP_RACE_MODE", "content-status")
            .env("OAP_RACE_OP", op)
            .env("OAP_RACE_REPO", repo9.path())
            .env("OAP_RACE_WT", &wt9.path)
            .env("OAP_RACE_RECEIPT", &receipt9)
            .status()
            .unwrap();
        assert!(st9.success(), "content-status ({op}) subproc failed");
        assert_eq!(fs::read_to_string(&receipt9).unwrap().trim(), "");
        assert_eq!(
            fs::read_to_string(wt9.path.join("README.md")).unwrap(),
            "# my edit\n"
        );
    }

    // 10. File written into --no-checkout slot during ls-files -v -z is refused without overwriting.
    let repo10 = init_temp_repo();
    let tmp10 = TempDir::new().unwrap();
    let wt10 = tmp10.path().join("wt10");
    let receipt10 = tmp10.path().join("receipt10");
    let st10 = Command::new(&exe)
        .args(["--exact", "race_subproc_helper", "--ignored"])
        .env("PATH", &wrapped_path)
        .env("OAP_RACE_MODE", "slot-index")
        .env("OAP_RACE_REPO", repo10.path())
        .env("OAP_RACE_WT", &wt10)
        .env("OAP_RACE_RECEIPT", &receipt10)
        .status()
        .unwrap();
    assert!(st10.success(), "slot-index subproc failed");
    assert!(receipt10.exists());
    assert_eq!(
        fs::read_to_string(wt10.join("README.md")).unwrap(),
        "precious"
    );

    // 11. Inherited GIT_INDEX_FILE pointing at a clean index cannot hide staged edits.
    for op in ["safe", "rollback", "post"] {
        let inh_repo = init_temp_repo();
        let inh_tmp = TempDir::new().unwrap();
        let inh_wt = add_worktree(
            inh_repo.path(),
            &inh_tmp.path().join("inh-wt"),
            Some("feat/inherited-index"),
            Some("main"),
        )
        .unwrap();
        let inh_readme = inh_wt.path.join("README.md");
        let inh_orig = fs::read(&inh_readme).unwrap();
        fs::write(&inh_readme, "precious").unwrap();
        git(&inh_wt.path, &["add", "README.md"]);
        fs::write(&inh_readme, &inh_orig).unwrap();
        let inh_status = Command::new(&exe)
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env("OAP_RACE_MODE", "inherited-index")
            .env("OAP_RACE_OP", op)
            .env("OAP_RACE_REPO", inh_repo.path())
            .env("OAP_RACE_WT", &inh_wt.path)
            .env("GIT_INDEX_FILE", inh_repo.path().join(".git/index"))
            .status()
            .unwrap();
        assert!(
            inh_status.success(),
            "inherited-index ({op}) subproc failed"
        );
        assert_eq!(git(&inh_wt.path, &["show", ":README.md"]), "precious");
    }

    // 12. core.worktree redirection during ls-files -v -z refuses without touching ignored sibling file.
    {
        let redir_repo = init_temp_repo();
        let redir_tmp = TempDir::new().unwrap();
        let redir_wt = redir_tmp.path().join("redir-wt");
        let redir_sibling = redir_tmp.path().join("redir-sibling");
        let redir_receipt = redir_tmp.path().join("redir-receipt");
        let redir_status = Command::new(&exe)
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env("PATH", &wrapped_path)
            .env("OAP_RACE_MODE", "slot-redirect")
            .env("OAP_RACE_REPO", redir_repo.path())
            .env("OAP_RACE_WT", &redir_wt)
            .env("OAP_RACE_EXTRA_WT", &redir_sibling)
            .env("OAP_RACE_RECEIPT", &redir_receipt)
            .status()
            .unwrap();
        assert!(redir_status.success(), "slot-redirect subproc failed");
        assert!(redir_receipt.exists());
        assert_eq!(
            fs::read_to_string(redir_sibling.join("README.md")).unwrap(),
            "precious"
        );
        assert!(!redir_wt.join("README.md").exists());
    }

    // 13. Index substitution during disk walk (ls-tree -r -z) is rejected in Safe, Rollback, and PostReset.
    for op in ["safe", "rollback", "post"] {
        let stage_repo = init_temp_repo();
        let stage_tmp = TempDir::new().unwrap();
        let stage_wt = add_worktree(
            stage_repo.path(),
            &stage_tmp.path().join("stage-wt"),
            Some("feat/stage-race"),
            Some("main"),
        )
        .unwrap();
        let stage_receipt = stage_tmp.path().join("stage-receipt");
        let stage_status = Command::new(&exe)
            .args(["--exact", "race_subproc_helper", "--ignored"])
            .env("PATH", &wrapped_path)
            .env("OAP_RACE_MODE", "stage")
            .env("OAP_RACE_OP", op)
            .env("OAP_RACE_REPO", stage_repo.path())
            .env("OAP_RACE_WT", &stage_wt.path)
            .env("OAP_RACE_RECEIPT", &stage_receipt)
            .status()
            .unwrap();
        assert!(stage_status.success(), "stage ({op}) subproc failed");
        assert!(stage_receipt.exists());
        assert_eq!(git(&stage_wt.path, &["show", ":README.md"]), "precious");
    }
}

#[cfg(unix)]
#[test]
#[ignore = "invoked via subprocess with isolated PATH wrapper by add_worktree_creation_race_and_late_branch_races_fail_closed"]
fn race_subproc_helper() {
    let mode = std::env::var("OAP_RACE_MODE").unwrap();
    let repo = std::path::PathBuf::from(std::env::var_os("OAP_RACE_REPO").unwrap());
    let wt = std::path::PathBuf::from(std::env::var_os("OAP_RACE_WT").unwrap());
    match mode.as_str() {
        "advance-before-read" => {
            assert!(matches!(
                add_worktree(&repo, &wt, Some("feat/race-topic"), Some("main")),
                Err(WorktreeError::UnsafeGitConfig(_))
            ));
        }
        "first-edit" => {
            assert!(matches!(
                add_worktree(&repo, &wt, Some("feat/race-first-edit"), Some("main")),
                Err(WorktreeError::DirtyWorktree)
            ));
        }
        "detach-status" => {
            let id = WorktreeIdentity {
                branch: Some("feat/race-detach".to_owned()),
                head: WorktreeHead::from_option(current_head(&wt).unwrap()),
            };
            assert!(matches!(
                rollback_worktree_checked(&repo, &wt, Some("feat/race-detach"), Some(&id)),
                Err(WorktreeError::DirtyWorktree)
            ));
        }
        "late-sym" => {
            let id = WorktreeIdentity {
                branch: Some("feat/race-sym".to_owned()),
                head: WorktreeHead::from_option(current_head(&wt).unwrap()),
            };
            let err = rollback_worktree_checked(&repo, &wt, Some("feat/race-sym"), Some(&id));
            assert!(matches!(
                err,
                Err(WorktreeError::RollbackBranchCleanupFailed {
                    state: RollbackBranchState::Retained,
                    source,
                }) if matches!(*source, WorktreeError::UnsafeRemoval(msg) if msg.contains("symbolic"))
            ));
        }
        "late-checkout" => {
            let id = WorktreeIdentity {
                branch: Some("feat/race-checkout".to_owned()),
                head: WorktreeHead::from_option(current_head(&wt).unwrap()),
            };
            let err = rollback_worktree_checked(&repo, &wt, Some("feat/race-checkout"), Some(&id));
            assert!(matches!(
                err,
                Err(WorktreeError::RollbackBranchCleanupFailed {
                    state: RollbackBranchState::Retained,
                    source,
                }) if matches!(*source, WorktreeError::UnsafeRemoval(msg) if msg.contains("checked out"))
            ));
        }
        "redirect-cr" => {
            assert!(matches!(
                add_worktree(&repo, &wt, Some("feat/race-redirect-cr"), Some("main")),
                Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("working tree")
            ));
        }
        "force-child" => {
            let id = WorktreeIdentity {
                branch: Some("feat/force-child".to_owned()),
                head: WorktreeHead::from_option(current_head(&wt).unwrap()),
            };
            assert!(matches!(
                remove_worktree_checked(&repo, &wt, true, Some(&id)),
                Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("nested")
            ));
        }
        "force-detach" => {
            let id = WorktreeIdentity {
                branch: Some("feat/force-detach".to_owned()),
                head: WorktreeHead::from_option(current_head(&wt).unwrap()),
            };
            assert!(matches!(
                remove_worktree_checked(&repo, &wt, true, Some(&id)),
                Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("changed")
            ));
        }
        "content-status" => {
            let id = WorktreeIdentity {
                branch: Some("feat/content-status".to_owned()),
                head: WorktreeHead::from_option(current_head(&wt).unwrap()),
            };
            let op = std::env::var("OAP_RACE_OP").unwrap();
            let res = match op.as_str() {
                "safe" => remove_worktree(&repo, &wt, false),
                "rollback" => {
                    rollback_worktree_checked(&repo, &wt, Some("feat/content-status"), Some(&id))
                }
                "post" => cleanup_tainted_worktree(
                    &repo,
                    &wt,
                    Some("feat/content-status"),
                    &id,
                    TaintedCleanupStage::PostReset,
                ),
                other => panic!("unexpected OAP_RACE_OP: {other}"),
            };
            assert!(matches!(res, Err(WorktreeError::DirtyWorktree)));
        }
        "slot-index" => {
            assert!(matches!(
                add_worktree(&repo, &wt, Some("feat/race-slot-index"), Some("main")),
                Err(WorktreeError::DirtyWorktree)
            ));
        }
        "inherited-index" | "stage" => {
            let branch = if mode == "inherited-index" {
                "feat/inherited-index"
            } else {
                "feat/stage-race"
            };
            let id = WorktreeIdentity {
                branch: Some(branch.to_owned()),
                head: WorktreeHead::from_option(current_head(&wt).unwrap()),
            };
            let op = std::env::var("OAP_RACE_OP").unwrap();
            let res = match op.as_str() {
                "safe" => remove_worktree(&repo, &wt, false),
                "rollback" => rollback_worktree_checked(&repo, &wt, Some(branch), Some(&id)),
                "post" => cleanup_tainted_worktree(
                    &repo,
                    &wt,
                    Some(branch),
                    &id,
                    TaintedCleanupStage::PostReset,
                ),
                other => panic!("unexpected OAP_RACE_OP: {other}"),
            };
            assert!(
                matches!(res, Err(WorktreeError::DirtyWorktree)),
                "mode={mode} op={op} got {res:?}"
            );
        }
        "slot-redirect" => {
            assert!(matches!(
                add_worktree(&repo, &wt, Some("feat/slot-redirect"), Some("main")),
                Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("working tree")
            ));
        }
        "add-empty-home" => {
            assert!(matches!(
                add_worktree(&repo, &wt, Some("feat/add-home"), Some("main")),
                Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("home")
            ));
        }
        "add-symlink-target" => {
            assert!(matches!(
                add_worktree(&repo, &wt, Some("feat/add-sym"), Some("main")),
                Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("symlink")
            ));
        }
        "add-missing-home" => {
            assert!(matches!(
                add_worktree(&repo, &wt, Some("feat/add-no-home"), Some("main")),
                Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("home")
            ));
        }
        "add-unresolved-parent" => {
            assert!(matches!(
                add_worktree(&repo, &wt, Some("feat/add-trav"), Some("main")),
                Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("traversal")
            ));
        }
        "add-relative-outside-cwd" => {
            let info = add_worktree(&repo, &wt, Some("feat/rel-outside"), Some("main")).unwrap();
            assert_eq!(info.path, repo.canonicalize().unwrap().join("rel-wt"));
        }
        "add-nondir-parent" => {
            assert!(matches!(
                add_worktree(&repo, &wt, Some("feat/add-nondir"), Some("main")),
                Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("non-directory")
            ));
        }
        "git-config-override" => {
            // Inherited GIT_CONFIG=/dev/null must not hide local core.sparseCheckout or COMMIT_EDITMSG.
            let id = WorktreeIdentity {
                branch: Some("feat/gitcfg".to_owned()),
                head: WorktreeHead::from_option(current_head(&wt).unwrap()),
            };
            let wt_gd = std::path::PathBuf::from(git(&wt, &["rev-parse", "--absolute-git-dir"]));
            fs::write(wt_gd.join("COMMIT_EDITMSG"), "base\n#456 new draft\n").unwrap();
            assert!(matches!(
                remove_worktree(&repo, &wt, false),
                Err(WorktreeError::DirtyWorktree)
            ));
            assert_eq!(
                fs::read_to_string(wt_gd.join("COMMIT_EDITMSG")).unwrap(),
                "base\n#456 new draft\n"
            );
            fs::remove_file(wt_gd.join("COMMIT_EDITMSG")).unwrap();
            rollback_worktree_checked(&repo, &wt, Some("feat/gitcfg"), Some(&id)).unwrap();
        }
        "git-attr-source-override" => {
            let branch = std::env::var("OAP_RACE_OP").unwrap();
            let id = WorktreeIdentity {
                branch: Some(branch.clone()),
                head: WorktreeHead::from_option(current_head(&wt).unwrap()),
            };
            assert!(matches!(
                remove_worktree(&repo, &wt, false),
                Err(WorktreeError::DirtyWorktree)
            ));
            assert!(matches!(
                rollback_worktree_checked(&repo, &wt, Some(&branch), Some(&id)),
                Err(WorktreeError::DirtyWorktree)
            ));
            assert!(matches!(
                cleanup_tainted_worktree(
                    &repo,
                    &wt,
                    Some(&branch),
                    &id,
                    TaintedCleanupStage::PostReset,
                ),
                Err(WorktreeError::DirtyWorktree)
            ));
            assert_eq!(fs::read(wt.join("sample")).unwrap(), b"a\r\nb\n");
            fs::write(wt.join("sample"), b"a\nb\n").unwrap();
            rollback_worktree_checked(&repo, &wt, Some(&branch), Some(&id)).unwrap();
        }
        "git-trace-override" => {
            let branch = std::env::var("OAP_RACE_OP").unwrap();
            let info = add_worktree(&repo, &wt, Some(&branch), Some("main")).unwrap();
            assert!(info.path.join("tracked.txt").is_file());
            let id = WorktreeIdentity {
                branch: Some(branch.clone()),
                head: WorktreeHead::from_option(info.head_sha.clone()),
            };
            git(
                &info.path,
                &["symbolic-ref", "refs/worktree/save", "refs/heads/planned"],
            );
            assert!(matches!(
                remove_worktree(&repo, &info.path, false),
                Err(WorktreeError::DirtyWorktree)
            ));
            assert!(matches!(
                rollback_worktree_checked(&repo, &info.path, Some(&branch), Some(&id)),
                Err(WorktreeError::DirtyWorktree)
            ));
            assert!(matches!(
                cleanup_tainted_worktree(
                    &repo,
                    &info.path,
                    Some(&branch),
                    &id,
                    TaintedCleanupStage::PostReset,
                ),
                Err(WorktreeError::DirtyWorktree)
            ));
            git(&info.path, &["symbolic-ref", "-d", "refs/worktree/save"]);
            rollback_worktree_checked(&repo, &info.path, Some(&branch), Some(&id)).unwrap();
            assert!(!info.path.exists());

            let safe_branch = format!("{branch}-safe");
            let safe_path = wt.with_file_name(format!(
                "{}-safe",
                wt.file_name().unwrap().to_string_lossy()
            ));
            let safe_wt =
                add_worktree(&repo, &safe_path, Some(&safe_branch), Some("main")).unwrap();
            remove_worktree(&repo, &safe_wt.path, false).unwrap();
            assert!(!safe_wt.path.exists());
        }
        other => panic!("unexpected OAP_RACE_MODE: {other}"),
    }
}

#[test]
fn locked_and_drifted_worktrees_refuse_removal_before_reclaimed_ref_write() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();
    let wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("locked-wt"),
        Some("feat/locked-wt"),
        Some("main"),
    )
    .unwrap();
    let initial_id = wt_identity(&wt);

    // Add an unmerged commit, then lock the worktree.
    fs::write(wt.path.join("work.txt"), "unmerged\n").unwrap();
    git(&wt.path, &["add", "work.txt"]);
    git(&wt.path, &["commit", "-m", "unmerged commit"]);
    git(
        repo.path(),
        &["worktree", "lock", wt.path.to_str().unwrap()],
    );

    assert!(matches!(
        remove_worktree(repo.path(), &wt.path, true),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("locked")
    ));
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            Some(&initial_id),
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("locked")
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            &initial_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("locked")
    ));
    // Must have refused BEFORE preserve_reclaimed_commit created any ref.
    assert_eq!(
        git(repo.path(), &["for-each-ref", "refs/oap/reclaimed"]),
        ""
    );

    // Unlock; drifted HEAD vs initial_id must still refuse rollback, tainted cleanup, and checked force.
    git(
        repo.path(),
        &["worktree", "unlock", wt.path.to_str().unwrap()],
    );
    let unmerged_tip = git(&wt.path, &["rev-parse", "HEAD"]);
    assert!(matches!(
        rollback_worktree_checked(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            Some(&initial_id),
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("branch or HEAD changed")
    ));
    assert!(matches!(
        cleanup_tainted_worktree(
            repo.path(),
            &wt.path,
            wt.created_branch.as_deref(),
            &initial_id,
            TaintedCleanupStage::PostReset,
        ),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("branch or HEAD changed")
    ));
    assert!(matches!(
        remove_worktree_checked(repo.path(), &wt.path, true, Some(&initial_id)),
        Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("branch or HEAD changed")
    ));
    assert_eq!(
        git(repo.path(), &["for-each-ref", "refs/oap/reclaimed"]),
        ""
    );
    assert!(wt.path.exists());
    assert_ne!(
        git(repo.path(), &["branch", "--list", "feat/locked-wt"]),
        ""
    );

    // Checked force after unlock with the current identity succeeds and preserves the exact commit.
    let updated_id = WorktreeIdentity {
        branch: wt.branch.clone(),
        head: WorktreeHead::from_option(current_head(&wt.path).unwrap()),
    };
    remove_worktree_checked(repo.path(), &wt.path, true, Some(&updated_id)).unwrap();
    assert!(!wt.path.exists());
    let reclaimed = git(
        repo.path(),
        &[
            "for-each-ref",
            "--format=%(objectname)",
            "refs/oap/reclaimed",
        ],
    );
    assert_eq!(reclaimed, unmerged_tip);
}

#[test]
fn non_forced_removal_refuses_unmerged_worktree_when_main_head_is_unborn() {
    let repo = init_temp_repo();
    let wt_parent = TempDir::new().unwrap();
    let wt = add_worktree(
        repo.path(),
        &wt_parent.path().join("orphan-main-wt"),
        Some("feat/child-commit"),
        Some("main"),
    )
    .unwrap();
    fs::write(wt.path.join("child.txt"), "keep-commit\n").unwrap();
    git(&wt.path, &["add", "child.txt"]);
    git(&wt.path, &["commit", "-m", "child commit"]);

    // Move main repo HEAD onto an unborn orphan branch.
    git(repo.path(), &["checkout", "--orphan", "unborn-main"]);
    assert_eq!(current_head(repo.path()).unwrap(), None);

    assert!(matches!(
        remove_worktree(repo.path(), &wt.path, false),
        Err(WorktreeError::UnmergedWorktree)
    ));
    assert!(wt.path.exists());
    assert_ne!(
        git(repo.path(), &["branch", "--list", "feat/child-commit"]),
        ""
    );
}

#[cfg(unix)]
#[test]
fn open_pull_request_surfaces_pushed_branch_and_sha_when_gh_pr_create_fails_after_push() {
    use std::os::unix::fs::PermissionsExt;

    let repo = init_temp_repo();
    let bare = TempDir::new().unwrap();
    git(bare.path(), &["init", "--bare"]);
    git(
        repo.path(),
        &["remote", "add", "origin", bare.path().to_str().unwrap()],
    );
    git(repo.path(), &["push", "-u", "origin", "main"]);
    git(repo.path(), &["checkout", "-b", "feat/partial-pr"]);
    fs::write(repo.path().join("feature.txt"), "hello\n").unwrap();
    git(repo.path(), &["add", "feature.txt"]);
    git(repo.path(), &["commit", "-m", "feat: partial pr"]);
    let expected_sha = current_head(repo.path()).unwrap().unwrap();

    let stub_dir = TempDir::new().unwrap();
    let fake_gh = stub_dir.path().join("fake-gh");
    fs::write(
        &fake_gh,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'gh version 2.99.0'; exit 0; fi\nexit 1\n",
    )
    .unwrap();
    let mut perms = fs::metadata(&fake_gh).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_gh, perms).unwrap();

    let pinned_url = scan_outgoing_push_bytes(
        repo.path(),
        "origin",
        &expected_sha,
        "feat/partial-pr",
        &mut |_, _| Ok(()),
    )
    .unwrap()
    .expect("origin push URL should resolve");

    let opts = OpenPrOptions {
        title: "Partial push PR".to_owned(),
        body: "Body".to_owned(),
        base_branch: Some("main".to_owned()),
        draft: false,
        push_first: true,
        pinned_sha: expected_sha.clone(),
        pinned_branch: "feat/partial-pr".to_owned(),
        pinned_push_url: Some(pinned_url),
    };
    let err = open_pull_request_with_gh(repo.path(), &opts, Some(&fake_gh)).unwrap_err();
    assert_eq!(err.rpc_code(), RpcErrorCode::InternalError);
    match err {
        WorktreeError::PrCreationFailedAfterPush {
            branch,
            pushed_sha,
            source,
        } => {
            assert_eq!(branch, "feat/partial-pr");
            assert_eq!(pushed_sha, expected_sha);
            assert!(matches!(*source, WorktreeError::PrUnavailable(_)));
        }
        other => panic!("expected PrCreationFailedAfterPush, got {other:?}"),
    }
    assert_eq!(
        git(bare.path(), &["rev-parse", "refs/heads/feat/partial-pr"]),
        expected_sha,
        "remote branch must hold pushed_sha when PrCreationFailedAfterPush is returned"
    );

    // Without `push_first`, failure must stay `PrUnavailable` and never claim a push occurred.
    let no_push_opts = OpenPrOptions {
        push_first: false,
        pinned_push_url: None,
        ..opts
    };
    let no_push_err =
        open_pull_request_with_gh(repo.path(), &no_push_opts, Some(&fake_gh)).unwrap_err();
    assert!(
        matches!(no_push_err, WorktreeError::PrUnavailable(_)),
        "push_first=false must not report PrCreationFailedAfterPush: {no_push_err:?}"
    );

    // Canonical `gh --repo` spec parsing binds HTTPS/SSH repos and ignores local paths.
    assert_eq!(
        parse_gh_repo_spec("https://github.com/Example/Repo.git").as_deref(),
        Some("github.com/Example/Repo")
    );
    assert_eq!(
        parse_gh_repo_spec("git@github.com:Example/Repo.git").as_deref(),
        Some("github.com/Example/Repo")
    );
    assert_eq!(
        parse_gh_repo_spec("ssh://git@ghe.internal:2222/Org/Proj.git").as_deref(),
        Some("ghe.internal/Org/Proj")
    );
    assert_eq!(parse_gh_repo_spec("/tmp/local-bare-repo"), None);
    assert_eq!(parse_gh_repo_spec("file:///tmp/local-bare-repo"), None);

    // Reconciliation safeguards (H2a & H2b):
    // (a) A 101-row truncated `gh pr list` fails closed even if row 1 is a matching OPEN PR.
    // (b) An abbreviated headRefOid fails closed instead of falling through to `gh pr create`.
    let list_tsv = stub_dir.path().join("reconcile_list.tsv");
    let create_marker = stub_dir.path().join("unexpected_create.flag");
    let reconcile_gh = stub_dir.path().join("reconcile-gh");
    fs::write(
        &reconcile_gh,
        format!(
            "#!/bin/sh\n\
if [ \"$1\" = \"--version\" ]; then echo 'gh version 2.99.0'; exit 0; fi\n\
if [ \"$1\" = \"pr\" ] && [ \"$2\" = \"list\" ]; then cat \"{}\"; exit 0; fi\n\
touch \"{}\"\n\
echo 'https://github.com/example/repo/pull/999'\n\
exit 0\n",
            list_tsv.display(),
            create_marker.display()
        ),
    )
    .unwrap();
    let mut rperms = fs::metadata(&reconcile_gh).unwrap().permissions();
    rperms.set_mode(0o755);
    fs::set_permissions(&reconcile_gh, rperms).unwrap();

    // (a) 101 rows with matching OPEN row first must still fail closed on truncation.
    let mut truncated_rows =
        format!("1\tOPEN\tfalse\t{expected_sha}\tfalse\thttps://github.com/example/repo/pull/1\n");
    let other_sha = "0".repeat(expected_sha.len());
    for idx in 2..=101 {
        use std::fmt::Write as _;
        let _ = writeln!(
            truncated_rows,
            "{idx}\tCLOSED\tfalse\t{other_sha}\tfalse\thttps://github.com/example/repo/pull/{idx}"
        );
    }
    fs::write(&list_tsv, truncated_rows).unwrap();
    let trunc_err = create_pull_request_on_remote_with_gh(
        repo.path(),
        &no_push_opts,
        "main",
        None,
        true,
        Some(&reconcile_gh),
    )
    .unwrap_err();
    assert!(
        matches!(trunc_err, WorktreeError::PrUnavailable(msg) if msg.contains("reconciliation limit")),
        "truncated gh pr list must fail closed even when row 1 is OPEN: {trunc_err:?}"
    );
    assert!(
        !create_marker.exists(),
        "must not fall through to gh pr create"
    );

    // (b) Abbreviated 7-char headRefOid must fail closed instead of falling through to create.
    let short_sha = &expected_sha[..7];
    fs::write(
        &list_tsv,
        format!("5\tCLOSED\tfalse\t{short_sha}\tfalse\thttps://github.com/example/repo/pull/5\n"),
    )
    .unwrap();
    let short_err = create_pull_request_on_remote_with_gh(
        repo.path(),
        &no_push_opts,
        "main",
        None,
        true,
        Some(&reconcile_gh),
    )
    .unwrap_err();
    assert!(
        matches!(short_err, WorktreeError::PrUnavailable(msg) if msg.contains("headRefOid length")),
        "abbreviated headRefOid must fail closed: {short_err:?}"
    );
    assert!(
        !create_marker.exists(),
        "abbreviated OID must not fall through to gh pr create"
    );
}

//! Workspace runtime abstraction, Git worktrees, hidden-ref checkpoints, and `--diff-merges=remerge` turn diffs.

pub mod error;
pub mod git;
pub mod restack;
pub mod runtime;

pub use error::{RollbackBranchState, WorktreeError};
pub use git::{
    CheckpointRef, CommitOptions, CommitResult, DEFAULT_MAX_PATCH_BYTES, DiffOptions, DiffResponse,
    GitProbe, OpenPrOptions, OpenPrResult, TaintedCleanupStage, WorktreeHead, WorktreeIdentity,
    WorktreeInfo, add_worktree, capture_hidden_checkpoint, checkpoint_ref_name,
    cleanup_tainted_worktree, commit_changes, commit_local_changes, current_branch, current_head,
    delete_checkpoint_ref, extract_diff, is_git_repository, list_worktrees, open_pull_request,
    preserve_reclaimed_commit, probe_git_repo, push_branch, push_commit_sha, remove_worktree,
    remove_worktree_checked, restore_checkpoint_preserving_ignored, rollback_worktree,
    rollback_worktree_checked, scan_commit_ref_bytes, scan_outgoing_push_bytes,
    scan_workspace_candidate_bytes, validate_commit_sha, validate_ref_name, validate_relative_path,
    validate_remote_name, verify_worktree_backlink,
};
pub use restack::{
    PreparedRestack, RestackCommitList, RestackCommitSummary, RestackGroup, RestackOptions,
    RestackResult, ValidatedRestackPlan, append_git_trailers, apply_prepared_restack,
    apply_restack_recovery_cas, list_restack_commits, prepare_restack_plan,
    prepare_validated_restack_plan, restack_commits, validate_restack_plan,
    verify_restack_tree_equal,
};
pub use runtime::{
    GitWorktreeRuntime, LocalDirRuntime, WorkspaceHandle, WorkspaceRuntime, WorkspaceSpec,
};

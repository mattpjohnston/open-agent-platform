//! Value-free typed errors returned by `oap-worktree`.

use oap_domain::{RpcErrorCode, WorkspaceKind};
use thiserror::Error;

/// Observed state of a newly created branch ref when rollback cleanup fails after removing the
/// worktree directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackBranchState {
    /// The branch ref was confirmed to still exist (direct commit ref or symbolic ref).
    Retained,
    /// Both symbolic and direct ref probes confirmed the branch ref is no longer present.
    Absent,
    /// Probing the branch ref failed, so its presence could not be verified.
    Unknown,
}

impl std::fmt::Display for RollbackBranchState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Retained => f.write_str("branch retained"),
            Self::Absent => f.write_str("branch no longer present"),
            Self::Unknown => f.write_str("branch state unknown"),
        }
    }
}

/// Typed errors returned by workspace runtime and Git helpers.
#[derive(Debug, Error)]
pub enum WorktreeError {
    /// Directory is not inside a Git repository.
    #[error("path is not a git repository")]
    NotGitRepository,
    /// Path failed safety validation (traversal, absolute path, option injection, or `.git`).
    #[error("invalid workspace or repository path: {0}")]
    InvalidPath(&'static str),
    /// Branch or Git ref name failed validation.
    #[error("invalid git reference name: {0}")]
    InvalidRef(&'static str),
    /// Refused to remove a worktree with uncommitted changes without explicit force.
    #[error("worktree has uncommitted changes; pass force to remove")]
    DirtyWorktree,
    /// Refused to remove a worktree whose branch has unmerged commits without explicit force.
    #[error("worktree branch has unmerged commits; pass force to remove")]
    UnmergedWorktree,
    /// Target worktree was not found.
    #[error("worktree not found")]
    WorktreeNotFound,
    /// Refused unsafe worktree removal or rollback (main, root, home, locked, nested, drifted, or tampered).
    #[error("refused unsafe worktree removal: {0}")]
    UnsafeRemoval(&'static str),
    /// Worktree directory was removed during rollback, but deleting the created branch failed.
    #[error("worktree was removed, but created branch cleanup failed ({state}): {source}")]
    RollbackBranchCleanupFailed {
        /// Observed state of the branch ref after the cleanup failure.
        state: RollbackBranchState,
        /// Underlying branch cleanup error.
        #[source]
        source: Box<Self>,
    },
    /// Target hidden checkpoint reference does not exist.
    #[error("checkpoint reference not found")]
    CheckpointNotFound,
    /// Git is still resolving another operation or the index contains unresolved conflicts.
    #[error(
        "finish the current Git operation, resolve index conflicts, or clear a stale .git/index.lock before continuing"
    )]
    CommitInProgress,
    /// No staged changes were present when committing.
    #[error("nothing to commit in workspace")]
    NothingToCommit,
    /// The candidate tree no longer matches the reviewed changes.
    #[error("changes differ from the reviewed diff; refresh the diff before committing")]
    DiffDrifted,
    /// Local branch tip drifted away from the reserved commit SHA before push.
    #[error("local branch tip drifted away from the reserved commit SHA")]
    BranchDrifted,
    /// Reorganized restack candidate tree did not match the original `HEAD` tree byte-for-byte.
    #[error("restack verification failed: candidate tree differs from original HEAD tree")]
    RestackTreeMismatch,
    /// Repository-local Git config defines disallowed executable hook or filter commands.
    #[error("unsafe repository git config: {0}")]
    UnsafeGitConfig(&'static str),
    /// Content scanner rejected candidate workspace, commit, or outgoing push bytes.
    #[error("content scan blocked operation: {0}")]
    ContentBlocked(String),
    /// Requested workspace kind is not handled by this runtime.
    #[error("workspace kind {0:?} is not supported by this runtime")]
    UnsupportedKind(WorkspaceKind),
    /// Pull request tool (`gh`) or Git remote is unavailable/unconfigured.
    #[error("pull request creation unavailable: {0}")]
    PrUnavailable(&'static str),
    /// Remote branch push succeeded, but subsequent pull request creation failed.
    #[error(
        "branch '{branch}' ({pushed_sha}) was pushed to 'origin', but pull request creation failed: {source}"
    )]
    PrCreationFailedAfterPush {
        /// Branch name that was pushed to `origin`.
        branch: String,
        /// Exact commit SHA pushed to `origin`.
        pushed_sha: String,
        /// Underlying pull request creation error.
        #[source]
        source: Box<Self>,
    },
    /// A matching pull request for the pinned commit already exists in a terminal (`CLOSED`/`MERGED`) state.
    #[error(
        "pull request #{pr_number} ({pr_url}) for this commit is already {state}; refusing to create a duplicate PR"
    )]
    PrAlreadyFinalizedOnRemote {
        /// Existing pull request number on the remote forge.
        pr_number: u32,
        /// Existing pull request URL on the remote forge.
        pr_url: String,
        /// Observed terminal remote PR state (`CLOSED` or `MERGED`).
        state: String,
    },
    /// Underlying Git command exited with a non-zero status.
    #[error("git {command} failed: {detail}")]
    GitCommandFailed {
        /// Git subcommand name.
        command: &'static str,
        /// Redacted diagnostic summary.
        detail: String,
    },
    /// Filesystem or process I/O error.
    #[error("workspace I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl WorktreeError {
    /// Maps this error to its canonical wire [`RpcErrorCode`].
    pub const fn rpc_code(&self) -> RpcErrorCode {
        match self {
            Self::NotGitRepository
            | Self::InvalidPath(_)
            | Self::InvalidRef(_)
            | Self::UnsupportedKind(_) => RpcErrorCode::InvalidParams,
            Self::UnsafeGitConfig(_) | Self::ContentBlocked(_) => RpcErrorCode::Forbidden,
            Self::DirtyWorktree
            | Self::UnmergedWorktree
            | Self::UnsafeRemoval(_)
            | Self::RollbackBranchCleanupFailed { .. }
            | Self::CommitInProgress
            | Self::NothingToCommit
            | Self::DiffDrifted
            | Self::BranchDrifted
            | Self::RestackTreeMismatch
            | Self::PrAlreadyFinalizedOnRemote { .. } => RpcErrorCode::Conflict,
            Self::WorktreeNotFound | Self::CheckpointNotFound | Self::PrUnavailable(_) => {
                RpcErrorCode::NotFound
            }
            Self::PrCreationFailedAfterPush { source, .. } => match source.rpc_code() {
                RpcErrorCode::NotFound => RpcErrorCode::InternalError,
                code => code,
            },
            Self::GitCommandFailed { .. } | Self::Io(_) => RpcErrorCode::InternalError,
        }
    }
}

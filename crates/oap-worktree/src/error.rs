//! Value-free typed errors returned by `oap-worktree`.

use oap_domain::{RpcErrorCode, WorkspaceKind};
use thiserror::Error;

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
    /// No staged changes were present when committing.
    #[error("nothing to commit in workspace")]
    NothingToCommit,
    /// Local branch tip drifted away from the reserved commit SHA before push.
    #[error("local branch tip drifted away from the reserved commit SHA")]
    BranchDrifted,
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
            | Self::NothingToCommit
            | Self::BranchDrifted => RpcErrorCode::Conflict,
            Self::WorktreeNotFound | Self::PrUnavailable(_) => RpcErrorCode::NotFound,
            Self::GitCommandFailed { .. } | Self::Io(_) => RpcErrorCode::InternalError,
        }
    }
}

//! `WorkspaceRuntime` trait and Phase 1 implementations (`LocalDirRuntime`, `GitWorktreeRuntime`).
//!
//! Phase 3 sandboxes (`ContainerSandbox`, `CloudOrb`) plug directly into [`WorkspaceRuntime`]
//! without changing `oap-domain` or `oap-server`.

use std::fmt::Debug;
use std::path::PathBuf;

use oap_domain::{ThreadId, TrustMode, TurnId, WorkspaceId, WorkspaceKind};

use crate::error::WorktreeError;
use crate::git::{
    CheckpointRef, CommitOptions, CommitResult, DiffOptions, DiffResponse, OpenPrOptions,
    OpenPrResult, add_worktree, capture_hidden_checkpoint, commit_changes, current_branch,
    current_head, extract_diff, is_git_repository, open_pull_request, remove_worktree,
};

/// Provisioning specification for creating a workspace handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceSpec {
    /// Host project root directory.
    pub project_root: PathBuf,
    /// Allocated workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Target workspace kind (`LocalDir`, `GitWorktree`, etc.).
    pub kind: WorkspaceKind,
    /// Optional workspace display name.
    pub name: Option<String>,
    /// Optional branch name for Git worktrees.
    pub branch: Option<String>,
    /// Optional base Git ref.
    pub base_ref: Option<String>,
    /// Optional directory under which sibling worktrees are placed.
    pub worktrees_root: Option<PathBuf>,
}

/// Active materialized workspace handle returned by [`WorkspaceRuntime::provision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceHandle {
    /// Workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Workspace runtime kind.
    pub kind: WorkspaceKind,
    /// Enforced non-downgradable trust mode.
    pub trust_mode: TrustMode,
    /// Filesystem path of the materialized workspace.
    pub path: PathBuf,
    /// Owning project repository root path.
    pub repo_root: PathBuf,
    /// Checked-out Git branch if applicable.
    pub branch: Option<String>,
    /// Current `HEAD` commit SHA if applicable (`None` for non-Git or unborn repositories).
    pub head_sha: Option<String>,
    /// Newly created Git branch allocated during provisioning (`None` when reusing an existing branch).
    pub created_branch: Option<String>,
    /// Base Git ref if known.
    pub base_ref: Option<String>,
}

/// Narrow workspace lifecycle trait implemented by `LocalDir`, `GitWorktree`, and future
/// Phase 3 `ContainerSandbox` / `CloudOrb` runtimes.
pub trait WorkspaceRuntime: Send + Sync + Debug {
    /// Returns the [`WorkspaceKind`] served by this runtime.
    fn kind(&self) -> WorkspaceKind;

    /// Provisions or binds a workspace matching `spec`.
    fn provision(&self, spec: &WorkspaceSpec) -> Result<WorkspaceHandle, WorktreeError>;

    /// Captures a hidden-ref checkpoint (`refs/oap/checkpoints/<thread>/<turn>`) without
    /// mutating the user's branch or `HEAD`.
    fn capture_checkpoint(
        &self,
        handle: &WorkspaceHandle,
        thread_id: &ThreadId,
        turn_id: &TurnId,
        start_head: Option<&str>,
    ) -> Result<CheckpointRef, WorktreeError>;

    /// Extracts a turn-only (`--diff-merges=remerge`), uncommitted, or branch diff.
    fn extract_diff(
        &self,
        handle: &WorkspaceHandle,
        opts: &DiffOptions,
    ) -> Result<DiffResponse, WorktreeError>;

    /// Commits changes on the host using host-owned credentials.
    fn commit(
        &self,
        handle: &WorkspaceHandle,
        opts: &CommitOptions,
    ) -> Result<CommitResult, WorktreeError>;

    /// Opens a pull request via host SCM tooling, failing closed if unavailable.
    fn open_pr(
        &self,
        handle: &WorkspaceHandle,
        opts: &OpenPrOptions,
    ) -> Result<OpenPrResult, WorktreeError>;

    /// Archives or removes the workspace (refusing dirty/unmerged worktrees unless `force`).
    fn archive(&self, handle: &WorkspaceHandle, force: bool) -> Result<(), WorktreeError>;
}

/// Zero-config runtime operating directly on an existing local project directory.
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalDirRuntime;

impl WorkspaceRuntime for LocalDirRuntime {
    fn kind(&self) -> WorkspaceKind {
        WorkspaceKind::LocalDir
    }

    fn provision(&self, spec: &WorkspaceSpec) -> Result<WorkspaceHandle, WorktreeError> {
        if spec.kind != WorkspaceKind::LocalDir {
            return Err(WorktreeError::UnsupportedKind(spec.kind));
        }
        if !spec.project_root.is_dir() {
            return Err(WorktreeError::InvalidPath(
                "project_root must be an existing directory",
            ));
        }
        let canonical = spec
            .project_root
            .canonicalize()
            .unwrap_or_else(|_| spec.project_root.clone());
        let (branch, head_sha) = if is_git_repository(&canonical) {
            (current_branch(&canonical)?, current_head(&canonical)?)
        } else {
            (None, None)
        };
        Ok(WorkspaceHandle {
            workspace_id: spec.workspace_id.clone(),
            kind: WorkspaceKind::LocalDir,
            trust_mode: WorkspaceKind::LocalDir.required_trust_mode(),
            path: canonical.clone(),
            repo_root: canonical,
            branch,
            head_sha,
            created_branch: None,
            base_ref: spec.base_ref.clone(),
        })
    }

    fn capture_checkpoint(
        &self,
        handle: &WorkspaceHandle,
        thread_id: &ThreadId,
        turn_id: &TurnId,
        start_head: Option<&str>,
    ) -> Result<CheckpointRef, WorktreeError> {
        capture_hidden_checkpoint(&handle.path, thread_id, turn_id, start_head)
    }

    fn extract_diff(
        &self,
        handle: &WorkspaceHandle,
        opts: &DiffOptions,
    ) -> Result<DiffResponse, WorktreeError> {
        extract_diff(&handle.path, opts)
    }

    fn commit(
        &self,
        handle: &WorkspaceHandle,
        opts: &CommitOptions,
    ) -> Result<CommitResult, WorktreeError> {
        commit_changes(&handle.path, opts)
    }

    fn open_pr(
        &self,
        handle: &WorkspaceHandle,
        opts: &OpenPrOptions,
    ) -> Result<OpenPrResult, WorktreeError> {
        open_pull_request(&handle.path, opts)
    }

    fn archive(&self, _handle: &WorkspaceHandle, _force: bool) -> Result<(), WorktreeError> {
        // Never delete a user's primary local directory when archiving a LocalDir workspace.
        Ok(())
    }
}

/// Isolated sibling Git worktree runtime backed by `git worktree add/remove`.
#[derive(Debug, Default, Clone, Copy)]
pub struct GitWorktreeRuntime;

impl WorkspaceRuntime for GitWorktreeRuntime {
    fn kind(&self) -> WorkspaceKind {
        WorkspaceKind::GitWorktree
    }

    fn provision(&self, spec: &WorkspaceSpec) -> Result<WorkspaceHandle, WorktreeError> {
        if spec.kind != WorkspaceKind::GitWorktree {
            return Err(WorktreeError::UnsupportedKind(spec.kind));
        }
        let repo_root = spec
            .project_root
            .canonicalize()
            .unwrap_or_else(|_| spec.project_root.clone());

        let base_dir = if let Some(ref root) = spec.worktrees_root {
            root.clone()
        } else {
            let parent = repo_root
                .parent()
                .ok_or(WorktreeError::InvalidPath("project_root has no parent dir"))?;
            let repo_name = repo_root
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("repo");
            parent.join(format!("{repo_name}.oap-worktrees"))
        };
        let target_dir = base_dir.join(spec.workspace_id.as_str());
        let branch_name = spec
            .branch
            .clone()
            .unwrap_or_else(|| format!("oap/{}", spec.workspace_id));
        let info = add_worktree(
            &repo_root,
            &target_dir,
            Some(&branch_name),
            spec.base_ref.as_deref(),
        )?;

        Ok(WorkspaceHandle {
            workspace_id: spec.workspace_id.clone(),
            kind: WorkspaceKind::GitWorktree,
            trust_mode: WorkspaceKind::GitWorktree.required_trust_mode(),
            path: info.path,
            repo_root,
            branch: info.branch,
            head_sha: info.head_sha,
            created_branch: info.created_branch,
            base_ref: spec.base_ref.clone(),
        })
    }

    fn capture_checkpoint(
        &self,
        handle: &WorkspaceHandle,
        thread_id: &ThreadId,
        turn_id: &TurnId,
        start_head: Option<&str>,
    ) -> Result<CheckpointRef, WorktreeError> {
        capture_hidden_checkpoint(&handle.path, thread_id, turn_id, start_head)
    }

    fn extract_diff(
        &self,
        handle: &WorkspaceHandle,
        opts: &DiffOptions,
    ) -> Result<DiffResponse, WorktreeError> {
        extract_diff(&handle.path, opts)
    }

    fn commit(
        &self,
        handle: &WorkspaceHandle,
        opts: &CommitOptions,
    ) -> Result<CommitResult, WorktreeError> {
        commit_changes(&handle.path, opts)
    }

    fn open_pr(
        &self,
        handle: &WorkspaceHandle,
        opts: &OpenPrOptions,
    ) -> Result<OpenPrResult, WorktreeError> {
        open_pull_request(&handle.path, opts)
    }

    fn archive(&self, handle: &WorkspaceHandle, force: bool) -> Result<(), WorktreeError> {
        remove_worktree(&handle.repo_root, &handle.path, force)
    }
}

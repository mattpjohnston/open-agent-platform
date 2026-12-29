//! Safe host Git helpers: worktree lifecycle, hidden checkpoint refs, `--diff-merges=remerge`
//! turn-only diff extraction, safe commits, and PR delegation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsStr;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use oap_domain::{
    DiffFile, DiffFileStatus, DiffHunkSummary, DiffScope, ThreadId, TurnId, validate_id,
};
use sha2::{Digest, Sha256};

use crate::error::WorktreeError;

/// Default maximum total bytes of unified patch bodies included in a [`DiffResponse`].
pub const DEFAULT_MAX_PATCH_BYTES: usize = 512 * 1024;

const REMOTE_CHECK_CHUNK_SIZE: usize = 256;
const EMPTY_TREE_SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
const UNSAFE_LOCAL_CONFIG_MSG: &str =
    "repository git config defines disallowed executable command or signing override";
const CHECKPOINT_REF_PREFIX: &str = "refs/oap/checkpoints/";
const RECLAIMED_REF_PREFIX: &str = "refs/oap/reclaimed/";
const SCAN_CHUNK_BYTES: usize = 64 * 1024;
const SCAN_OVERLAP_BYTES: usize = 1024;
const MAX_SYMLINK_HOPS: usize = 40;
const LOCAL_RECEIVE_PACK_ARG: &str = "--receive-pack=git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c receive.denyCurrentBranch=refuse receive-pack";

/// Outcome of probing whether a directory lies inside a safe, readable Git repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitProbe {
    /// Directory is inside a valid Git repository with the resolved top-level working tree `root`.
    Repo {
        /// Canonical top-level Git repository root returned by `git rev-parse --show-toplevel`.
        root: PathBuf,
    },
    /// Directory is confirmed not to be inside any Git repository.
    NotRepo,
    /// Probing failed closed due to a corrupt `.git`, permission/I/O error, missing `git` binary,
    /// or disallowed repo-local hook/filter configuration.
    Error(String),
}

/// Metadata for a Git worktree reported by `git worktree list --porcelain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeInfo {
    /// Filesystem path of the worktree.
    pub path: PathBuf,
    /// Checked-out commit SHA if available.
    pub head_sha: Option<String>,
    /// Short branch name if on a branch (`None` when detached).
    pub branch: Option<String>,
    /// Newly created local branch name if `add_worktree` allocated a new branch (`None` otherwise).
    pub created_branch: Option<String>,
    /// True if this entry is a bare repository.
    pub bare: bool,
    /// True if the worktree is locked.
    pub locked: bool,
    /// True if the worktree is prunable.
    pub prunable: bool,
}

/// Captured hidden-ref checkpoint metadata (`refs/oap/checkpoints/<thread>/<turn>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointRef {
    /// Full hidden Git ref name (`refs/oap/checkpoints/<thread>/<turn>`).
    pub git_ref: String,
    /// Checkpoint commit SHA created via `git commit-tree`.
    pub commit_sha: String,
    /// User's unchanged `HEAD` SHA at capture time.
    pub head_sha: String,
    /// Captured tree SHA from `git write-tree`.
    pub tree_sha: String,
    /// SHA-256 hex digest of the filtered turn diff.
    pub diff_sha256: String,
    /// Number of changed files authored in this turn.
    pub files_changed: u32,
    /// Total inserted lines authored in this turn.
    pub insertions: u32,
    /// Total deleted lines authored in this turn.
    pub deletions: u32,
    /// Paths excluded as clean upstream merge/pull drift.
    pub excluded_base_drift_files: Vec<String>,
}

/// Options controlling [`extract_diff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffOptions {
    /// Diff scope (`Turn`, `Uncommitted`, or `Branch`).
    pub scope: DiffScope,
    /// Starting ref/commit SHA for turn-only diffs (defaults to `HEAD`).
    pub start_ref: Option<String>,
    /// Ending ref/commit SHA for turn-only diffs (defaults to live working tree snapshot).
    pub end_ref: Option<String>,
    /// Base ref for `DiffScope::Branch` (defaults to merge-base or `HEAD~1`).
    pub base_ref: Option<String>,
    /// Whether to include unified patch bodies in [`DiffFile::patch`].
    pub include_patch: bool,
    /// Maximum aggregate patch byte budget before setting `truncated = true`.
    pub max_patch_bytes: usize,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            scope: DiffScope::Turn,
            start_ref: None,
            end_ref: None,
            base_ref: None,
            include_patch: true,
            max_patch_bytes: DEFAULT_MAX_PATCH_BYTES,
        }
    }
}

/// Extracted diff payload matching `PROTOCOL.md` `DiffGetResult` fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffResponse {
    /// Base ref or commit SHA compared from.
    pub base_ref: String,
    /// Head ref, checkpoint ref, or working-tree tree SHA compared to.
    pub head_ref: String,
    /// SHA-256 hex digest of the filtered diff content.
    pub diff_sha256: String,
    /// Paths excluded as clean upstream base drift.
    pub excluded_base_drift_files: Vec<String>,
    /// Filtered file changes and optional unified patches.
    pub files: Vec<DiffFile>,
    /// True when patch output exceeded `max_patch_bytes`.
    pub truncated: bool,
    /// Current checked-out branch name (`None` on detached HEAD), populated for branch diffs.
    pub current_branch: Option<String>,
    /// Whether opening a pull request from this branch is currently eligible (`Some` for branch diffs).
    pub pr_eligible: Option<bool>,
    /// Operator-facing reason when `pr_eligible == Some(false)`.
    pub pr_ineligible_reason: Option<String>,
}

/// Options for host-owned 1-click Git commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitOptions {
    /// Non-empty commit message.
    pub message: String,
    /// Stage all tracked and untracked files when `true`.
    pub stage_all: bool,
    /// Explicit paths from the repository diff or relative to the workspace for scoped commits.
    pub paths: Vec<String>,
    /// Require the selected changes against HEAD to match this reviewed diff digest.
    pub expected_diff_sha256: Option<String>,
    /// Push to `origin` after committing when `true`.
    pub push: bool,
    /// When `false` (default), disables repository Git hooks (`core.hooksPath=/dev/null`).
    pub allow_hooks: bool,
}

/// Outcome of a host-owned [`commit_changes`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitResult {
    /// Branch committed to (or `"HEAD"` if detached).
    pub branch: String,
    /// Created commit SHA.
    pub commit_sha: String,
    /// True when pushed to a remote.
    pub pushed: bool,
    /// Remote ref updated when pushed.
    pub remote_ref: Option<String>,
}

/// Options for [`open_pull_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPrOptions {
    /// Pull request title.
    pub title: String,
    /// Pull request markdown body.
    pub body: String,
    /// Optional target base branch.
    pub base_branch: Option<String>,
    /// Create PR as draft.
    pub draft: bool,
    /// Push head branch to `origin` before calling `gh pr create`.
    pub push_first: bool,
    /// Exact commit SHA pinned before opening/pushing the PR.
    /// [`open_pull_request`] unconditionally verifies the local branch still points at this SHA
    /// and pushes via [`push_commit_sha`] instead of pushing a mutable branch name.
    pub pinned_sha: String,
    /// Exact branch name pinned during outgoing canary scanning.
    /// [`open_pull_request`] fails closed with [`WorktreeError::BranchDrifted`] if `HEAD`
    /// switches to a different branch (even at the same SHA).
    pub pinned_branch: String,
    /// Exact remote push URL pinned during outgoing canary scanning. Required whenever
    /// `push_first` is `true` so [`open_pull_request`] refuses to push if the remote URL
    /// changed after scanning.
    pub pinned_push_url: Option<String>,
}

/// Outcome of a real [`open_pull_request`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPrResult {
    /// Head branch name.
    pub branch: String,
    /// Base target branch name.
    pub base_branch: String,
    /// Pull request number returned by the forge CLI.
    pub pr_number: u32,
    /// Pull request URL returned by the forge CLI.
    pub pr_url: String,
    /// Whether the PR was opened as a draft.
    pub draft: bool,
}

/// Returns the canonical hidden checkpoint ref name for `(thread_id, turn_id)`.
pub fn checkpoint_ref_name(thread_id: &ThreadId, turn_id: &TurnId) -> String {
    format!("refs/oap/checkpoints/{thread_id}/{turn_id}")
}

/// Validates a user-supplied relative repository path, rejecting traversal, absolute paths,
/// option injection (`-`), Git pathspec magic (`:`), null bytes, and `.git` internals.
pub fn validate_relative_path(raw: &str) -> Result<(), WorktreeError> {
    if raw.is_empty() {
        return Err(WorktreeError::InvalidPath("path must not be empty"));
    }
    if raw.bytes().any(|b| b == 0) {
        return Err(WorktreeError::InvalidPath("path contains null byte"));
    }
    if raw.starts_with('-') {
        return Err(WorktreeError::InvalidPath(
            "path must not start with option prefix '-'",
        ));
    }
    if raw.starts_with(':') {
        return Err(WorktreeError::InvalidPath(
            "path must not start with git pathspec magic ':'",
        ));
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(WorktreeError::InvalidPath("path must be relative"));
    }
    for component in path.components() {
        match component {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(WorktreeError::InvalidPath(
                    "path must not traverse outside workspace",
                ));
            }
            Component::Normal(part) => {
                if part == OsStr::new(".git") {
                    return Err(WorktreeError::InvalidPath("path must not target .git"));
                }
            }
            Component::CurDir => {}
        }
    }
    Ok(())
}

/// Validates a Git branch or ref token against unsafe prefixes and control characters.
pub fn validate_ref_name(raw: &str) -> Result<(), WorktreeError> {
    if raw.is_empty() || raw.len() > 255 {
        return Err(WorktreeError::InvalidRef("ref length out of bounds"));
    }
    if raw.starts_with('-') || raw.contains("..") || raw.contains("//") || raw.ends_with('/') {
        return Err(WorktreeError::InvalidRef("ref contains forbidden sequence"));
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || raw.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
    {
        return Err(WorktreeError::InvalidRef(
            "ref contains forbidden character",
        ));
    }
    Ok(())
}

/// Validates a Git commit SHA token (7..=64 ASCII hexadecimal characters).
pub fn validate_commit_sha(raw: &str) -> Result<(), WorktreeError> {
    if !(7..=64).contains(&raw.len()) || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WorktreeError::InvalidRef(
            "commit_sha must be 7..=64 hexadecimal characters",
        ));
    }
    Ok(())
}

/// Validates a Git remote name (rejects option prefixes, control chars, whitespace, and URLs).
pub fn validate_remote_name(raw: &str) -> Result<(), WorktreeError> {
    if raw.starts_with('/') {
        return Err(WorktreeError::InvalidRef("remote must not start with '/'"));
    }
    validate_ref_name(raw)
}

/// Probes `dir` using `git rev-parse --show-toplevel`, distinguishing a valid repository (including
/// nested subdirectories), a confirmed non-Git directory, and fail-closed errors (corrupt `.git`
/// in `dir` or any enclosing ancestor, unreadable directory, missing `git` binary, or unsafe
/// repo-local / worktree-local hook/filter/signing/credential configuration).
pub fn probe_git_repo(dir: &Path) -> GitProbe {
    match probe_git_repo_internal(dir) {
        Ok(Some(root)) => GitProbe::Repo { root },
        Ok(None) => GitProbe::NotRepo,
        Err(err) => GitProbe::Error(err.to_string()),
    }
}

fn probe_git_repo_internal(dir: &Path) -> Result<Option<PathBuf>, WorktreeError> {
    let out = git_base_cmd(dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("not a git repository") {
            // Walk enclosing ancestors: if ANY ancestor contains a `.git` file/dir while Git
            // reports "not a git repository", the enclosing repository metadata is corrupt and
            // MUST fail closed as Error rather than NotRepo!
            let start = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
            if start
                .ancestors()
                .any(|ancestor| std::fs::symlink_metadata(ancestor.join(".git")).is_ok())
            {
                return Err(WorktreeError::GitCommandFailed {
                    command: "rev-parse",
                    detail: "corrupt enclosing .git metadata found in ancestor directory"
                        .to_owned(),
                });
            }
            return Ok(None);
        }
        return Err(git_failed("rev-parse", &out.stderr));
    }

    let Ok(stdout_str) = std::str::from_utf8(&out.stdout) else {
        return Err(WorktreeError::GitCommandFailed {
            command: "rev-parse",
            detail: "git rev-parse returned non-UTF-8 toplevel path".to_owned(),
        });
    };
    let trimmed = stdout_str.trim();
    if trimmed.is_empty() {
        return Err(WorktreeError::GitCommandFailed {
            command: "rev-parse",
            detail: "git rev-parse returned empty toplevel path".to_owned(),
        });
    }

    reject_repo_local_exec_config(dir)?;
    Ok(Some(PathBuf::from(trimmed)))
}

/// Returns `true` when `dir` is inside a valid, safe Git work tree.
pub fn is_git_repository(dir: &Path) -> bool {
    matches!(probe_git_repo(dir), GitProbe::Repo { .. })
}

/// Returns the current `HEAD` commit SHA, or `None` for an unborn repository.
pub fn current_head(dir: &Path) -> Result<Option<String>, WorktreeError> {
    ensure_git_repo(dir)?;
    let out = git_cmd(dir)?
        .args(["rev-parse", "--verify", "--quiet", "HEAD"])
        .output()?;
    if out.status.success() {
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if sha.is_empty() {
            Ok(None)
        } else {
            Ok(Some(sha))
        }
    } else {
        Ok(None)
    }
}

/// Returns the current branch name (`None` when detached or unborn).
pub fn current_branch(dir: &Path) -> Result<Option<String>, WorktreeError> {
    ensure_git_repo(dir)?;
    let out = git_cmd(dir)?
        .args(["symbolic-ref", "--quiet", "HEAD"])
        .output()?;
    if out.status.success() {
        let raw = std::str::from_utf8(&out.stdout)
            .map_err(|_| WorktreeError::InvalidRef("branch name is not valid UTF-8"))?;
        let without_lf = raw.strip_suffix('\n').unwrap_or(raw);
        let full = without_lf.strip_suffix('\r').unwrap_or(without_lf);
        let Some(name) = full.strip_prefix("refs/heads/") else {
            return Ok(None);
        };
        if name.is_empty() {
            Ok(None)
        } else {
            validate_ref_name(name)?;
            Ok(Some(name.to_owned()))
        }
    } else {
        Ok(None)
    }
}

/// Verifies the `.git <-> gitdir` backlink for a main or linked Git worktree.
///
/// - For a main worktree (`.git` directory), confirms `.git/HEAD` exists as a regular file.
/// - For a linked worktree (`.git` regular file containing `gitdir: <path>`), confirms the
///   referenced `gitdir` directory exists and its `gitdir` backlink file points right back to
///   `<worktree_path>/.git`.
/// - Returns `Ok(false)` (never following symlinked `.git`) for missing, symlinked, or tampered
///   worktree pointers.
pub fn verify_worktree_backlink(worktree_path: &Path) -> Result<bool, WorktreeError> {
    let dot_git = worktree_path.join(".git");
    let meta = match std::fs::symlink_metadata(&dot_git) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(WorktreeError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Ok(false);
    }
    if meta.is_dir() {
        return Ok(dot_git.join("HEAD").is_file());
    }
    if !meta.is_file() {
        return Ok(false);
    }

    let raw = std::fs::read_to_string(&dot_git)?;
    let Some(target_raw) = raw
        .trim_end_matches(['\r', '\n'])
        .strip_prefix("gitdir:")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(false);
    };

    let target_path = Path::new(target_raw);
    let resolved_gitdir = if target_path.is_relative() {
        worktree_path.join(target_path)
    } else {
        target_path.to_path_buf()
    };
    let Ok(canon_gitdir) = resolved_gitdir.canonicalize() else {
        return Ok(false);
    };
    if !canon_gitdir.is_dir() {
        return Ok(false);
    }

    let backlink_file = canon_gitdir.join("gitdir");
    let Ok(backlink_meta) = std::fs::symlink_metadata(&backlink_file) else {
        return Ok(false);
    };
    if backlink_meta.file_type().is_symlink() || !backlink_meta.is_file() {
        return Ok(false);
    }
    let backlink_raw = std::fs::read_to_string(&backlink_file)?;
    let backlink_trimmed = backlink_raw.trim_end_matches(['\r', '\n']).trim();
    if backlink_trimmed.is_empty() {
        return Ok(false);
    }
    let backlink_path = Path::new(backlink_trimmed);
    let resolved_backlink = if backlink_path.is_relative() {
        canon_gitdir.join(backlink_path)
    } else {
        backlink_path.to_path_buf()
    };

    let Ok(canon_dot_git) = dot_git.canonicalize() else {
        return Ok(false);
    };
    let Ok(canon_backlink) = resolved_backlink.canonicalize() else {
        return Ok(false);
    };
    Ok(canon_dot_git == canon_backlink)
}

fn is_verified_linked_worktree_dir(dir: &Path) -> bool {
    let dot_git = dir.join(".git");
    let Ok(meta) = std::fs::symlink_metadata(&dot_git) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    verify_worktree_backlink(dir).unwrap_or(false)
}

fn list_worktrees_raw(repo_root: &Path) -> Result<Vec<WorktreeInfo>, WorktreeError> {
    ensure_git_repo(repo_root)?;
    let raw = git_output(repo_root, "worktree", &["list", "--porcelain"])?;
    Ok(parse_worktree_porcelain(&raw))
}

/// Lists safe Git worktrees associated with `repo_root`, skipping nested linked worktrees and
/// any linked worktree whose `.git <-> gitdir` backlink is missing or tampered (`G-32`).
pub fn list_worktrees(repo_root: &Path) -> Result<Vec<WorktreeInfo>, WorktreeError> {
    let all = list_worktrees_raw(repo_root)?;
    let canonical_paths: Vec<PathBuf> = all
        .iter()
        .map(|wt| canonicalize_best_effort(&wt.path))
        .collect();

    let mut safe = Vec::with_capacity(all.len());
    for (idx, wt) in all.into_iter().enumerate() {
        if idx > 0 {
            let wt_canon = &canonical_paths[idx];
            let is_nested = canonical_paths
                .iter()
                .enumerate()
                .any(|(other_idx, other)| {
                    other_idx != idx && wt_canon != other && wt_canon.starts_with(other)
                });
            if is_nested {
                continue;
            }
            if !wt.bare && !verify_worktree_backlink(&wt.path).unwrap_or(false) {
                continue;
            }
        }
        safe.push(wt);
    }
    Ok(safe)
}

/// Preserves a reclaimed or orphaned commit SHA under `refs/oap/reclaimed/<ts>-<id>` instead of
/// letting Git GC drop it (`G-32`), returning the created hidden ref name.
pub fn preserve_reclaimed_commit(
    repo_root: &Path,
    commit_sha: &str,
    id: &str,
    timestamp_secs: u64,
) -> Result<String, WorktreeError> {
    ensure_git_repo(repo_root)?;
    validate_commit_sha(commit_sha)?;
    validate_id(id).map_err(|_| {
        WorktreeError::InvalidRef("reclaimed id must be 1..=64 ASCII [A-Za-z0-9_-] characters")
    })?;
    let resolved = resolve_rev(repo_root, &format!("{commit_sha}^{{commit}}"))?;
    let ref_name = format!("{RECLAIMED_REF_PREFIX}{timestamp_secs}-{id}");
    validate_ref_name(&ref_name)?;
    git_run(
        repo_root,
        "update-ref",
        &["update-ref", &ref_name, &resolved],
    )?;
    Ok(ref_name)
}

/// Creates a new isolated Git worktree at `target_dir`.
///
/// Uses `git worktree add --no-checkout` first, validates repo/worktree/conditional-include
/// Git configuration inside the newly created worktree (catching `[includeIf "onbranch:..."]`
/// and `[includeIf "gitdir:..."]` before any smudge filter can execute), rolls back on failure,
/// and only then populates the working tree via `git reset --hard HEAD`.
pub fn add_worktree(
    repo_root: &Path,
    target_dir: &Path,
    branch: Option<&str>,
    base_ref: Option<&str>,
) -> Result<WorktreeInfo, WorktreeError> {
    ensure_git_repo(repo_root)?;
    if let Some(b) = branch {
        validate_ref_name(b)?;
    }
    if let Some(base) = base_ref {
        validate_ref_name(base)?;
    }
    if let Some(parent) = target_dir.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let target_str = target_dir
        .to_str()
        .ok_or(WorktreeError::InvalidPath("worktree path is not UTF-8"))?;
    let mut args: Vec<&str> = vec!["worktree", "add", "--no-checkout"];
    let created_branch = if let Some(b) = branch {
        if branch_exists(repo_root, b)? {
            args.push(target_str);
            args.push(b);
            None
        } else {
            args.push("-b");
            args.push(b);
            args.push(target_str);
            if let Some(base) = base_ref {
                args.push(base);
            }
            Some(b.to_owned())
        }
    } else {
        args.push("--detach");
        args.push(target_str);
        if let Some(base) = base_ref {
            args.push(base);
        }
        None
    };

    git_run(repo_root, "worktree add", &args)?;

    let canonical_target = target_dir
        .canonicalize()
        .unwrap_or_else(|_| target_dir.to_path_buf());

    // Inspect the newly created worktree's effective `local` + `worktree` config (including any
    // branch/gitdir `[includeIf]` directives) BEFORE checking out files so smudge filters cannot run.
    if let Err(err) = reject_repo_local_exec_config(&canonical_target) {
        cleanup_tainted_worktree_best_effort(
            repo_root,
            &canonical_target,
            created_branch.as_deref(),
        );
        return Err(err);
    }

    let head_sha = current_head(&canonical_target)?;
    if head_sha.is_some()
        && let Err(err) = git_run(&canonical_target, "reset", &["reset", "--hard", "HEAD"])
    {
        cleanup_tainted_worktree_best_effort(
            repo_root,
            &canonical_target,
            created_branch.as_deref(),
        );
        return Err(err);
    }

    let actual_branch = current_branch(&canonical_target)?;
    Ok(WorktreeInfo {
        path: canonical_target,
        head_sha,
        branch: actual_branch,
        created_branch,
        bare: false,
        locked: false,
        prunable: false,
    })
}

/// Removes a freshly created worktree whose config check failed using `git_base_cmd` directly
/// (never calling `git_cmd` on the tainted worktree) without running checkout/filters.
fn cleanup_tainted_worktree_best_effort(
    repo_root: &Path,
    worktree_path: &Path,
    created_branch: Option<&str>,
) {
    if let Some(target_str) = worktree_path.to_str() {
        let _ = git_base_cmd(repo_root)
            .args(["worktree", "remove", "--force", target_str])
            .output();
    }
    if worktree_path.exists() {
        let _ = std::fs::remove_dir_all(worktree_path);
        let _ = git_base_cmd(repo_root).args(["worktree", "prune"]).output();
    }
    if let Some(branch) = created_branch {
        let _ = git_base_cmd(repo_root)
            .args(["branch", "-D", branch])
            .output();
    }
}

/// Deletes a hidden OAP checkpoint ref (`refs/oap/checkpoints/...`), refusing any ref outside
/// that strict prefix so user branches/tags can never be deleted.
pub fn delete_checkpoint_ref(dir: &Path, ref_name: &str) -> Result<(), WorktreeError> {
    ensure_git_repo(dir)?;
    if !ref_name.starts_with(CHECKPOINT_REF_PREFIX) || ref_name.len() <= CHECKPOINT_REF_PREFIX.len()
    {
        return Err(WorktreeError::InvalidRef(
            "delete_checkpoint_ref only permits refs/oap/checkpoints/... refs",
        ));
    }
    validate_ref_name(ref_name)?;
    git_run(dir, "update-ref", &["update-ref", "-d", ref_name])
}

struct CommitPaths {
    working: Vec<String>,
    removed_children: Vec<String>,
}

// Diff paths are repository-relative. The preview scan and the commit must resolve them
// identically before passing workspace-relative pathspecs to Git.
fn workspace_commit_paths(
    workspace_dir: &Path,
    repo_root: &Path,
    paths: &[String],
) -> Result<CommitPaths, WorktreeError> {
    let prefix = workspace_rel_prefix(repo_root, workspace_dir);
    let mut selected = BTreeSet::new();
    for raw in paths {
        validate_relative_path(raw)?;
        let rel = prefix
            .as_deref()
            .and_then(|prefix| raw.strip_prefix(prefix)?.strip_prefix('/'))
            .unwrap_or(raw);
        validate_relative_path(rel)?;
        selected.insert(rel);
    }

    // Walk down from the workspace, stopping at the first file or symlink. Only a tracked
    // child can be deleted beneath a replacement, and it must never be read through it.
    let mut working = Vec::new();
    let mut removed_children = Vec::new();
    'paths: for &rel in &selected {
        let mut ancestor = PathBuf::new();
        let mut components = Path::new(rel).components();
        components.next_back();
        for part in components {
            ancestor.push(part);
            match std::fs::symlink_metadata(workspace_dir.join(&ancestor)) {
                Ok(meta) if meta.is_dir() => continue,
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) => return Err(err.into()),
            }
            let old = git_output_bytes(
                workspace_dir,
                "ls-tree",
                &["-z", "--name-only", "HEAD", "--", rel],
            )?;
            if old.strip_suffix(&[0]) != Some(rel.as_bytes()) {
                return Err(WorktreeError::InvalidPath(
                    "replacement can only delete a tracked child",
                ));
            }
            if ancestor.to_str().is_none_or(|s| !selected.contains(s)) {
                removed_children.push(rel.to_owned());
            }
            continue 'paths;
        }
        working.push(rel.to_owned());
    }
    Ok(CommitPaths {
        working,
        removed_children,
    })
}

/// Streams raw candidate bytes for modified, staged, and untracked files in `workspace_dir`
/// (including binary files, directories passed in `paths`, non-UTF-8 filenames, and arbitrarily
/// large files in bounded 64 KiB chunks with 1 KiB overlap) to `scan`.
///
/// Also scans configured `user.name`/`user.email` metadata and Git-converted preview blobs staged
/// into an isolated temporary index and object directory (leaving `.git/index` and `.git/objects`
/// untouched) so `working-tree-encoding` conversions cannot bypass the pre-commit guard.
pub fn scan_workspace_candidate_bytes(
    workspace_dir: &Path,
    paths: Option<&[String]>,
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    let repo_root = ensure_git_repo_root(workspace_dir)?;
    let ws_canon = workspace_dir.canonicalize()?;
    let selected = paths
        .map(|paths| workspace_commit_paths(workspace_dir, &repo_root, paths))
        .transpose()?;
    let paths = selected.as_ref();

    scan_local_config_values(&repo_root, scan)?;

    for key in ["user.name", "user.email"] {
        let out = git_cmd(workspace_dir)?
            .args(["config", "--get", key])
            .output()?;
        if out.status.success() {
            let label = format!("config:{key}");
            scan(&label, &out.stdout).map_err(WorktreeError::ContentBlocked)?;
        }
    }
    for var in ["GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"] {
        let mut cmd = git_cmd(workspace_dir)?;
        apply_commit_identity_fallbacks(workspace_dir, &mut cmd);
        let out = cmd.args(["var", var]).output()?;
        if !out.status.success() {
            return Err(git_failed("var", &out.stderr));
        }
        let label = format!("ident:{var}");
        scan(&label, &out.stdout).map_err(WorktreeError::ContentBlocked)?;
    }

    if let Some(explicit_paths) = paths {
        for deleted in &explicit_paths.removed_children {
            scan(deleted, b"").map_err(WorktreeError::ContentBlocked)?;
        }
        scan_explicit_workspace_paths(
            workspace_dir,
            &repo_root,
            &ws_canon,
            &explicit_paths.working,
            scan,
        )?;
    } else {
        scan_discovered_workspace_paths(workspace_dir, &repo_root, &ws_canon, scan)?;
    }

    scan_staged_preview_blobs(workspace_dir, &repo_root, &ws_canon, paths, scan)
}

fn scan_explicit_workspace_paths(
    workspace_dir: &Path,
    repo_root: &Path,
    ws_canon: &Path,
    explicit_paths: &[String],
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    for rel in explicit_paths {
        ensure_no_parent_symlink_escape(workspace_dir, ws_canon, rel)?;
        let full = workspace_dir.join(rel);
        match std::fs::symlink_metadata(&full) {
            Ok(_) => scan_filesystem_entry(ws_canon, rel, &full, scan)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Only permit a missing working-tree file on an explicit path when Git confirms
                // it is a tracked/staged deletion; never silently skip unexpected missing files.
                if !is_tracked_or_staged_deletion(workspace_dir, repo_root, rel)? {
                    return Err(WorktreeError::Io(err));
                }
                scan(rel, b"").map_err(WorktreeError::ContentBlocked)?;
                let staged_raw = git_output_bytes(
                    workspace_dir,
                    "diff",
                    &[
                        "--no-ext-diff",
                        "--no-textconv",
                        "--no-relative",
                        "--ignore-submodules=dirty",
                        "--cached",
                        "--raw",
                        "--no-abbrev",
                        "-z",
                        "--diff-filter=AMCRT",
                        "--",
                        rel,
                    ],
                )?;
                scan_staged_raw_entries(repo_root, ws_canon, &staged_raw, scan)?;
            }
            Err(err) => return Err(WorktreeError::Io(err)),
        }
    }
    Ok(())
}

fn scan_discovered_workspace_paths(
    workspace_dir: &Path,
    repo_root: &Path,
    ws_canon: &Path,
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    let working_raw = git_output_bytes(
        workspace_dir,
        "diff",
        &[
            "--no-ext-diff",
            "--no-textconv",
            "--no-relative",
            "--ignore-submodules=dirty",
            "--raw",
            "--no-abbrev",
            "-z",
            "--diff-filter=AMCRT",
            "--",
            ".",
        ],
    )?;
    let staged_raw = git_output_bytes(
        workspace_dir,
        "diff",
        &[
            "--no-ext-diff",
            "--no-textconv",
            "--no-relative",
            "--ignore-submodules=dirty",
            "--cached",
            "--raw",
            "--no-abbrev",
            "-z",
            "--diff-filter=AMCRT",
            "--",
            ".",
        ],
    )?;
    let untracked_raw = git_nul_raw_paths(
        workspace_dir,
        "ls-files",
        &[
            "--full-name",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
            ".",
        ],
    )?;

    let mut disk_paths = BTreeSet::new();
    let mut working_submodules = BTreeSet::new();
    for entry in parse_diff_raw_z(&working_raw)? {
        if entry.dst_mode == "160000" {
            working_submodules.insert(entry.raw_path);
        } else {
            disk_paths.insert(entry.raw_path);
        }
    }
    for raw_path in untracked_raw {
        disk_paths.insert(raw_path);
    }

    for raw_path in &working_submodules {
        let label = String::from_utf8_lossy(raw_path);
        scan(&label, b"").map_err(WorktreeError::ContentBlocked)?;
    }

    for raw_path in &disk_paths {
        let label = String::from_utf8_lossy(raw_path);
        let full = repo_root.join(bytes_to_path_buf(raw_path));
        scan_filesystem_entry(ws_canon, &label, &full, scan)?;
    }

    scan_staged_raw_entries(repo_root, ws_canon, &staged_raw, scan)
}

fn scan_staged_raw_entries(
    repo_root: &Path,
    ws_canon: &Path,
    staged_raw: &[u8],
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    scan_raw_blob_entries(repo_root, "index", staged_raw, None, Some(ws_canon), scan)
}

fn scan_raw_blob_entries(
    repo_root: &Path,
    label_prefix: &str,
    diff_raw: &[u8],
    object_env: Option<(&Path, &Path)>,
    ws_canon: Option<&Path>,
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    let mut seen = BTreeSet::new();
    for entry in parse_diff_raw_z(diff_raw)? {
        if !seen.insert((
            entry.dst_mode.clone(),
            entry.dst_oid.clone(),
            entry.raw_path.clone(),
        )) {
            continue;
        }
        let path_display = String::from_utf8_lossy(&entry.raw_path);
        let label = format!("{label_prefix}:{path_display}");
        if entry.dst_mode == "160000" || entry.dst_mode == "040000" {
            scan(&label, b"").map_err(WorktreeError::ContentBlocked)?;
        } else if entry.dst_mode == "120000"
            && let Some(ws_c) = ws_canon
        {
            validate_non_zero_oid(&entry.dst_oid)?;
            let target_bytes =
                read_git_object_bytes(repo_root, "blob", &entry.dst_oid, object_env)?;
            let link_path = repo_root.join(bytes_to_path_buf(&entry.raw_path));
            let target_path = bytes_to_path_buf(&target_bytes);
            ensure_symlink_target_inside_workspace(ws_c, &link_path, &target_path)?;
            scan(&label, &target_bytes).map_err(WorktreeError::ContentBlocked)?;
        } else {
            validate_non_zero_oid(&entry.dst_oid)?;
            stream_git_object(repo_root, "blob", &entry.dst_oid, &label, object_env, scan)?;
        }
    }
    Ok(())
}

fn stage_candidate_paths(
    workspace_dir: &Path,
    repo_root: &Path,
    temp_index: &Path,
    object_dirs: Option<(&Path, &Path)>,
    paths: Option<&CommitPaths>,
    preserve_staged: bool,
) -> Result<(), WorktreeError> {
    let run = |command: &'static str, args: &[&str]| -> Result<(), WorktreeError> {
        let mut cmd = git_cmd(workspace_dir)?;
        if let Some((temp_objects, real_objects_dir)) = object_dirs {
            cmd.env("GIT_OBJECT_DIRECTORY", temp_objects)
                .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", real_objects_dir);
        }
        let out = cmd
            .env("GIT_INDEX_FILE", temp_index)
            .arg(command)
            .args(args)
            .output()?;
        if !out.status.success() {
            return Err(git_failed(command, &out.stderr));
        }
        Ok(())
    };
    let Some(explicit_paths) = paths else {
        return run("add", &["-A", "--", "."]);
    };
    let mut force_remove: Vec<&str> = explicit_paths
        .removed_children
        .iter()
        .map(String::as_str)
        .collect();
    let mut tracked_or_staged: Vec<&str> = Vec::new();
    let mut other: Vec<&str> = Vec::new();
    for rel in &explicit_paths.working {
        let meta = std::fs::symlink_metadata(workspace_dir.join(rel));
        let exists = meta.is_ok();
        let is_dir = meta.as_ref().is_ok_and(std::fs::Metadata::is_dir);
        if is_staged_file_deletion(workspace_dir, repo_root, rel)? {
            if !exists || (preserve_staged && is_git_ignored(workspace_dir, Path::new(rel))?) {
                force_remove.push(rel.as_str());
            } else if !is_dir && !preserve_staged {
                tracked_or_staged.push(rel.as_str());
            } else {
                other.push(rel.as_str());
            }
            continue;
        }
        if !is_dir {
            if is_in_real_index(workspace_dir, rel)? {
                tracked_or_staged.push(rel.as_str());
                continue;
            }
        } else if let Some(mode) = real_index_entry_mode(workspace_dir, rel)? {
            if mode == "160000" {
                tracked_or_staged.push(rel.as_str());
                continue;
            }
            if is_git_ignored(workspace_dir, Path::new(rel))? {
                force_remove.push(rel.as_str());
                continue;
            }
        }
        other.push(rel.as_str());
    }
    if !force_remove.is_empty() {
        let mut args = vec!["--force-remove", "--"];
        args.extend(force_remove);
        run("update-index", &args)?;
    }
    if !tracked_or_staged.is_empty() {
        let mut args = vec!["-f", "-A", "--"];
        args.extend(tracked_or_staged);
        run("add", &args)?;
    }
    if !other.is_empty() {
        let mut args = vec!["-A", "--"];
        args.extend(other);
        run("add", &args)?;
    }
    Ok(())
}

/// Stages candidate changes into an isolated temporary index and temporary object directory
/// (using the repository's real `objects` dir as `GIT_ALTERNATE_OBJECT_DIRECTORIES`) and scans
/// every resulting Git blob by exact `dst_oid`, catching `.gitattributes` conversions such as
/// `working-tree-encoding=UTF-16` without mutating `.git/index` or `.git/objects`.
fn scan_staged_preview_blobs(
    workspace_dir: &Path,
    repo_root: &Path,
    ws_canon: &Path,
    paths: Option<&CommitPaths>,
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    if let Some(explicit_paths) = paths
        && explicit_paths.working.is_empty()
        && explicit_paths.removed_children.is_empty()
    {
        return Ok(());
    }

    let common_dir_raw = git_output(workspace_dir, "rev-parse", &["--git-common-dir"])?;
    let common_dir_str = common_dir_raw.trim_end_matches(['\r', '\n']);
    let common_dir_path = Path::new(common_dir_str);
    let resolved_common_dir = if common_dir_path.is_relative() {
        workspace_dir.join(common_dir_path)
    } else {
        common_dir_path.to_path_buf()
    };
    let real_objects_dir = resolved_common_dir.join("objects").canonicalize()?;

    let temp_dir = tempfile::tempdir()?;
    let temp_index = temp_dir.path().join("oap.index");
    let temp_objects = temp_dir.path().join("objects");
    std::fs::create_dir_all(&temp_objects)?;

    let head_sha = current_head(workspace_dir)?;
    let preserve_staged = workspace_rel_prefix(repo_root, workspace_dir).is_none();
    seed_candidate_index(
        workspace_dir,
        head_sha.as_deref(),
        &temp_index,
        Some((&temp_objects, &real_objects_dir)),
        preserve_staged && paths.is_none(),
    )?;

    stage_candidate_paths(
        workspace_dir,
        repo_root,
        &temp_index,
        Some((&temp_objects, &real_objects_dir)),
        paths,
        preserve_staged,
    )?;

    let empty_tree;
    let base_ref = if let Some(head) = head_sha.as_deref() {
        head
    } else {
        empty_tree = empty_tree_sha(repo_root)?;
        empty_tree.as_str()
    };
    let diff_out = git_cmd(repo_root)?
        .env("GIT_INDEX_FILE", &temp_index)
        .env("GIT_OBJECT_DIRECTORY", &temp_objects)
        .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", &real_objects_dir)
        .args([
            "diff",
            "--cached",
            "--no-ext-diff",
            "--no-textconv",
            "--no-relative",
            "--ignore-submodules=dirty",
            "--raw",
            "--no-abbrev",
            "-z",
            "--diff-filter=AMCRT",
            base_ref,
        ])
        .output()?;
    if !diff_out.status.success() {
        return Err(git_failed("diff", &diff_out.stderr));
    }

    scan_raw_blob_entries(
        repo_root,
        "preview-index",
        &diff_out.stdout,
        Some((&temp_objects, &real_objects_dir)),
        Some(ws_canon),
        scan,
    )
}

/// Streams raw commit object bytes (author/committer metadata, headers, and raw message bytes
/// unaffected by `i18n.logOutputEncoding`) and every added/modified/copied/renamed/type-changed
/// blob (addressed by exact `--no-abbrev` `dst_oid`) for commits between `base_ref` (exclusive, or
/// all ancestors when `None`) and `target_ref` (inclusive) in bounded 64 KiB chunks with 1 KiB
/// overlap. Submodule gitlinks (`160000`) invoke `scan(label, b"")` without running `git cat-file`.
pub fn scan_commit_ref_bytes(
    dir: &Path,
    base_ref: Option<&str>,
    target_ref: &str,
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    let repo_root = ensure_git_repo_root(dir)?;
    validate_ref_name(target_ref)?;
    let target_sha = resolve_rev(&repo_root, &format!("{target_ref}^{{commit}}"))?;

    let commits_raw = if let Some(base) = base_ref {
        validate_ref_name(base)?;
        let base_sha = resolve_rev(&repo_root, &format!("{base}^{{commit}}"))?;
        let range = format!("{base_sha}..{target_sha}");
        git_output(&repo_root, "rev-list", &["--reverse", &range])?
    } else {
        git_output(&repo_root, "rev-list", &["--reverse", &target_sha])?
    };

    for sha in commits_raw.lines().map(str::trim).filter(|s| !s.is_empty()) {
        validate_non_zero_oid(sha)?;
        let raw_label = format!("commit:{sha}:raw");
        stream_git_object(&repo_root, "commit", sha, &raw_label, None, scan)?;

        let raw_entries = git_output_bytes(
            &repo_root,
            "diff-tree",
            &[
                "--root",
                "-r",
                "-t",
                "-m",
                "--first-parent",
                "--no-commit-id",
                "--no-relative",
                "--ignore-submodules=dirty",
                "-z",
                "--raw",
                "--no-abbrev",
                "--diff-filter=AMCRT",
                sha,
            ],
        )?;
        let label_prefix = format!("commit:{sha}");
        scan_raw_blob_entries(&repo_root, &label_prefix, &raw_entries, None, None, scan)?;
    }

    Ok(())
}

/// Scans the target branch name, raw commit objects, and changed blobs that would be sent by
/// pushing `commit_sha` to `<remote>/refs/heads/<branch>`, returning the exact resolved,
/// validated, and scanned push URL (`None` only when `remote` is not configured).
///
/// Determines the scan base from the real remote via `git remote get-url --push` and
/// `git ls-remote --heads` rather than local `refs/remotes/<remote>/<branch>` (which an agent
/// could forge). Falls back to scanning the full history reachable from `commit_sha` whenever the
/// remote is unconfigured/unreachable, the branch does not exist remotely, or the remote tip is
/// not present locally.
pub fn scan_outgoing_push_bytes(
    dir: &Path,
    remote: &str,
    commit_sha: &str,
    branch: &str,
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<Option<String>, WorktreeError> {
    let repo_root = ensure_git_repo_root(dir)?;
    validate_remote_name(remote)?;
    validate_commit_sha(commit_sha)?;
    if branch == "HEAD" {
        return Err(WorktreeError::InvalidRef("cannot push detached HEAD"));
    }
    validate_ref_name(branch)?;

    let branch_label = format!("branch:{branch}");
    scan(&branch_label, branch.as_bytes()).map_err(WorktreeError::ContentBlocked)?;

    // Scan local/worktree Git config values before any network call (`ls-remote` / `push`).
    scan_local_config_values(&repo_root, scan)?;

    let resolved = resolve_single_push_url(&repo_root, remote)?;
    if let Some(ref target) = resolved {
        let url_label = format!("remote:{remote}:pushurl");
        scan(&url_label, target.raw_url.as_bytes()).map_err(WorktreeError::ContentBlocked)?;
        if target.effective_target != target.raw_url {
            let target_label = format!("remote:{remote}:target");
            scan(&target_label, target.effective_target.as_bytes())
                .map_err(WorktreeError::ContentBlocked)?;
        }
    }

    let remote_tip = match resolved {
        Some(ref target) => {
            resolve_real_remote_branch_tip(&repo_root, &target.effective_target, branch)?
        }
        None => None,
    };
    scan_commit_ref_bytes(&repo_root, remote_tip.as_deref(), commit_sha, scan)?;
    Ok(resolved.map(|target| target.effective_target))
}

fn scan_local_config_values(
    repo_root: &Path,
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    let out = git_base_cmd(repo_root)
        .args(["config", "--list", "--show-scope", "--includes", "-z"])
        .output()?;
    if !out.status.success() {
        return Err(git_failed("config", &out.stderr));
    }
    let mut parts = out.stdout.split(|&b| b == 0);
    while let Some(scope_bytes) = parts.next() {
        if scope_bytes.is_empty() {
            continue;
        }
        let Some(entry_bytes) = parts.next() else {
            return Err(WorktreeError::UnsafeGitConfig(
                "malformed git config --list --show-scope output",
            ));
        };
        if scope_bytes != b"local" && scope_bytes != b"worktree" {
            continue;
        }
        let label = format!("config:{}", String::from_utf8_lossy(scope_bytes));
        scan(&label, entry_bytes).map_err(WorktreeError::ContentBlocked)?;
    }
    Ok(())
}

struct ResolvedPushTarget {
    raw_url: String,
    effective_target: String,
    is_local: bool,
}

fn resolve_single_push_url(
    repo_root: &Path,
    remote: &str,
) -> Result<Option<ResolvedPushTarget>, WorktreeError> {
    let url_out = git_cmd(repo_root)?
        .args(["remote", "get-url", "--push", "--all", remote])
        .output()?;
    if !url_out.status.success() {
        return Ok(None);
    }
    let stdout = std::str::from_utf8(&url_out.stdout)
        .map_err(|_| WorktreeError::InvalidRef("push URL is not valid UTF-8"))?;
    let trimmed_eol = stdout.strip_suffix('\n').unwrap_or(stdout);
    let urls: Vec<&str> = trimmed_eol
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    if urls.len() > 1 {
        return Err(WorktreeError::UnsafeGitConfig(
            "multiple push URLs configured for remote",
        ));
    }
    let Some(&push_url) = urls.first() else {
        return Err(WorktreeError::InvalidRef(
            "push URL must not be empty or whitespace-only",
        ));
    };
    if push_url.trim().is_empty() {
        return Err(WorktreeError::InvalidRef(
            "push URL must not be empty or whitespace-only",
        ));
    }
    if push_url.starts_with('-') {
        return Err(WorktreeError::InvalidRef(
            "push URL must not start with '-'",
        ));
    }
    if !push_url.contains('/') {
        return Err(WorktreeError::UnsafeGitConfig(
            "push URL must contain '/' to prevent legacy remote-file aliases",
        ));
    }
    let (effective_target, is_local) =
        if let Some(local_target) = resolve_local_push_target(repo_root, push_url)? {
            validate_local_push_target(repo_root, &local_target)?;
            let canonical_target = local_target
                .git_dir
                .to_str()
                .ok_or(WorktreeError::InvalidRef(
                    "local push target path is not valid UTF-8",
                ))?
                .to_owned();
            (canonical_target, true)
        } else {
            (push_url.to_owned(), false)
        };
    reject_push_url_colliding_with_remote_name(repo_root, push_url)?;
    if effective_target != push_url {
        reject_push_url_colliding_with_remote_name(repo_root, &effective_target)?;
    }
    Ok(Some(ResolvedPushTarget {
        raw_url: push_url.to_owned(),
        effective_target,
        is_local,
    }))
}

fn reject_push_url_colliding_with_remote_name(
    repo_root: &Path,
    push_url: &str,
) -> Result<(), WorktreeError> {
    let out = git_base_cmd(repo_root)
        .args(["config", "--list", "--show-scope", "--includes", "-z"])
        .output()?;
    if !out.status.success() {
        return Err(git_failed("config", &out.stderr));
    }
    let mut parts = out.stdout.split(|&b| b == 0);
    while let Some(scope_bytes) = parts.next() {
        if scope_bytes.is_empty() {
            continue;
        }
        let Some(entry_bytes) = parts.next() else {
            return Err(WorktreeError::UnsafeGitConfig(
                "malformed git config --list --show-scope output",
            ));
        };
        let key_bytes = entry_bytes
            .split(|&b| b == b'\n')
            .next()
            .unwrap_or(entry_bytes);
        let key = String::from_utf8_lossy(key_bytes);
        if let Some(rest) = key.strip_prefix("remote.")
            && let Some((name, leaf)) = rest.rsplit_once('.')
            && matches!(leaf, "url" | "pushurl")
            && name == push_url
        {
            return Err(WorktreeError::UnsafeGitConfig(
                "push URL collides with configured remote name",
            ));
        }
    }
    Ok(())
}

fn extract_local_push_path(push_url: &str) -> Result<Option<&str>, WorktreeError> {
    if let Some((scheme, rest)) = push_url.split_once("://") {
        match scheme.to_ascii_lowercase().as_str() {
            "file" => {
                if push_url.contains('%') {
                    return Err(WorktreeError::UnsafeGitConfig(
                        "percent-encoded file:// push URLs are not permitted",
                    ));
                }
                if rest.starts_with('/') {
                    Ok(Some(rest))
                } else if rest
                    .get(.."localhost/".len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("localhost/"))
                    && let Some(local_path) = rest.get("localhost".len()..)
                {
                    Ok(Some(local_path))
                } else {
                    Err(WorktreeError::UnsafeGitConfig(
                        "file:// push URL must use empty or localhost host",
                    ))
                }
            }
            "http" | "https" | "ssh" | "git" | "ftp" | "ftps" => Ok(None),
            _ => Err(WorktreeError::UnsafeGitConfig(
                "unsupported push URL scheme",
            )),
        }
    } else if push_url.contains("::") {
        Err(WorktreeError::UnsafeGitConfig(
            "remote-helper :: push URLs are not permitted",
        ))
    } else if !push_url.starts_with('/')
        && !push_url.starts_with("./")
        && !push_url.starts_with("../")
        && let Some((host, _path)) = push_url.split_once(':')
        && !host.contains('/')
    {
        Ok(None)
    } else {
        Ok(Some(push_url))
    }
}

struct LocalPushTarget {
    git_dir: PathBuf,
    worktree_root: Option<PathBuf>,
    containment_paths: Vec<PathBuf>,
}

fn resolve_exact_git_dir_candidate(
    abs_repo_root: &Path,
    cand_git_dir: &Path,
) -> Result<Option<PathBuf>, WorktreeError> {
    if std::fs::symlink_metadata(cand_git_dir).is_err() {
        return Ok(None);
    }
    let out = git_base_cmd(abs_repo_root)
        .args(["rev-parse", "--resolve-git-dir"])
        .arg(cand_git_dir)
        .output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Ok(None);
    }
    let resolved_path = Path::new(trimmed);
    let abs = if resolved_path.is_relative() {
        abs_repo_root.join(resolved_path)
    } else {
        resolved_path.to_path_buf()
    };
    Ok(Some(abs.canonicalize()?))
}

fn resolve_local_push_target(
    repo_root: &Path,
    push_url: &str,
) -> Result<Option<LocalPushTarget>, WorktreeError> {
    let Some(local_part) = extract_local_push_path(push_url)? else {
        return Ok(None);
    };
    let abs_root = repo_root
        .canonicalize()
        .unwrap_or_else(|_| repo_root.to_path_buf());
    let trimmed = local_part.trim_end_matches('/');
    let base_str = if trimmed.is_empty() { "/" } else { trimmed };
    let raw_path = Path::new(base_str);
    let base = if raw_path.is_relative() {
        abs_root.join(raw_path)
    } else {
        raw_path.to_path_buf()
    };
    let mut with_git = base.as_os_str().to_os_string();
    with_git.push(".git");
    let base_dot_git = PathBuf::from(with_git);

    let candidates: [(PathBuf, Option<&Path>); 4] = [
        (base.join(".git"), Some(&base)),
        (base.clone(), None),
        (base_dot_git.join(".git"), Some(&base_dot_git)),
        (base_dot_git.clone(), None),
    ];

    for (cand_git_dir, maybe_worktree) in candidates {
        if let Some(git_dir) = resolve_exact_git_dir_candidate(&abs_root, &cand_git_dir)? {
            let mut containment_paths = vec![git_dir.clone()];
            if let Ok(cand_canon) = cand_git_dir.canonicalize()
                && !containment_paths.contains(&cand_canon)
            {
                containment_paths.push(cand_canon);
            }
            let worktree_root = if let Some(wt) = maybe_worktree {
                let wt_canon = wt.canonicalize()?;
                if !containment_paths.contains(&wt_canon) {
                    containment_paths.push(wt_canon.clone());
                }
                Some(wt_canon)
            } else {
                None
            };
            return Ok(Some(LocalPushTarget {
                git_dir,
                worktree_root,
                containment_paths,
            }));
        }
    }

    Err(WorktreeError::InvalidRef(
        "local push target is not a valid git repository",
    ))
}

fn validate_local_push_target(
    repo_root: &Path,
    target: &LocalPushTarget,
) -> Result<(), WorktreeError> {
    let mut protected_roots = vec![
        repo_root
            .canonicalize()
            .unwrap_or_else(|_| repo_root.to_path_buf()),
    ];
    if let Ok(common_raw) = git_output(repo_root, "rev-parse", &["--git-common-dir"]) {
        let common_path = Path::new(common_raw.trim_end_matches(['\r', '\n']));
        let common_abs = if common_path.is_relative() {
            repo_root.join(common_path)
        } else {
            common_path.to_path_buf()
        };
        protected_roots.push(common_abs.canonicalize().unwrap_or(common_abs));
    }
    for wt in list_worktrees_raw(repo_root)? {
        protected_roots.push(canonicalize_best_effort(&wt.path));
    }

    for candidate_path in &target.containment_paths {
        if protected_roots
            .iter()
            .any(|root| candidate_path.starts_with(root))
        {
            return Err(WorktreeError::UnsafeGitConfig(
                "push URL points inside workspace or git directory",
            ));
        }
    }

    if !matches!(
        std::fs::symlink_metadata(target.git_dir.join(".git")),
        Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
    ) {
        return Err(WorktreeError::UnsafeGitConfig(
            "local push target contains nested .git entry",
        ));
    }

    reject_repo_local_exec_config(&target.git_dir)?;
    if let Some(ref wt_root) = target.worktree_root {
        reject_repo_local_exec_config(wt_root)?;
    }
    Ok(())
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = path.canonicalize() {
        return c;
    }
    let mut existing = path.to_path_buf();
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !existing.pop() {
            break;
        }
    }
    let mut base = existing.canonicalize().unwrap_or(existing);
    for seg in tail.into_iter().rev() {
        if seg == OsStr::new("..") {
            base.pop();
        } else if seg != OsStr::new(".") {
            base.push(seg);
        }
    }
    base
}

fn resolve_real_remote_branch_tip(
    repo_root: &Path,
    push_target: &str,
    branch: &str,
) -> Result<Option<String>, WorktreeError> {
    let expected_ref = format!("refs/heads/{branch}");
    let ls_out = git_cmd(repo_root)?
        .args(["ls-remote", "--heads", "--", push_target, &expected_ref])
        .output()?;
    if !ls_out.status.success() {
        return Ok(None);
    }

    let stdout = String::from_utf8_lossy(&ls_out.stdout);
    for line in stdout.lines() {
        let Some((sha_raw, ref_name)) = line.split_once('\t') else {
            continue;
        };
        if ref_name != expected_ref {
            continue;
        }
        if validate_commit_sha(sha_raw).is_err() {
            return Ok(None);
        }
        let commit_spec = format!("{sha_raw}^{{commit}}");
        if let Ok(local_sha) = resolve_rev(repo_root, &commit_spec)
            && local_sha == sha_raw
        {
            return Ok(Some(local_sha));
        }
        return Ok(None);
    }
    Ok(None)
}

/// Rolls back a freshly provisioned Git worktree by forcibly removing the worktree directory and
/// deleting any newly created local branch (`git branch -D <branch>`), surfacing any cleanup error
/// cleanly without swallowing failures.
pub fn rollback_worktree(
    repo_root: &Path,
    worktree_path: &Path,
    created_branch: Option<&str>,
) -> Result<(), WorktreeError> {
    ensure_git_repo(repo_root)?;
    if let Some(branch) = created_branch {
        if branch == "HEAD" {
            return Err(WorktreeError::InvalidRef(
                "cannot delete HEAD during rollback",
            ));
        }
        validate_ref_name(branch)?;
    }

    remove_worktree(repo_root, worktree_path, true)?;

    if let Some(branch) = created_branch {
        git_run(repo_root, "branch", &["branch", "-D", branch])?;
    }
    Ok(())
}

/// Safely removes a Git worktree, refusing dirty or unmerged worktrees unless `force` is `true`.
pub fn remove_worktree(
    repo_root: &Path,
    worktree_path: &Path,
    force: bool,
) -> Result<(), WorktreeError> {
    ensure_git_repo(repo_root)?;
    if !worktree_path.exists() {
        return Err(WorktreeError::WorktreeNotFound);
    }

    let canonical_target = worktree_path
        .canonicalize()
        .unwrap_or_else(|_| worktree_path.to_path_buf());
    let worktrees = list_worktrees(repo_root)?;
    let matched = worktrees
        .iter()
        .find(|wt| wt.path.canonicalize().unwrap_or_else(|_| wt.path.clone()) == canonical_target);
    if matched.is_none() {
        return Err(WorktreeError::WorktreeNotFound);
    }

    if force {
        if let Some(wt_head) = current_head(&canonical_target)?
            && match current_head(repo_root)? {
                Some(main_head) => {
                    wt_head != main_head && !is_ancestor(repo_root, &wt_head, &main_head)?
                }
                None => true,
            }
        {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let id_suffix: String = wt_head.chars().take(12).collect();
            preserve_reclaimed_commit(repo_root, &wt_head, &id_suffix, ts)?;
        }
    } else {
        let status = git_output(&canonical_target, "status", &["--porcelain"])?;
        if !status.trim().is_empty() {
            return Err(WorktreeError::DirtyWorktree);
        }

        if let (Some(wt_head), Some(main_head)) =
            (current_head(&canonical_target)?, current_head(repo_root)?)
            && wt_head != main_head
            && !is_ancestor(repo_root, &wt_head, &main_head)?
        {
            return Err(WorktreeError::UnmergedWorktree);
        }
    }

    let target_str = canonical_target
        .to_str()
        .ok_or(WorktreeError::InvalidPath("worktree path is not UTF-8"))?;
    let args: Vec<&str> = if force {
        vec!["worktree", "remove", "--force", target_str]
    } else {
        vec!["worktree", "remove", target_str]
    };
    git_run(repo_root, "worktree remove", &args)
}

/// Captures a hidden Git checkpoint into `refs/oap/checkpoints/<thread>/<turn>` using a temporary
/// index (`git write-tree` + `git commit-tree` + `git update-ref`), never mutating the user's
/// `HEAD`, branch ref, or `.git/index`.
pub fn capture_hidden_checkpoint(
    workspace_dir: &Path,
    thread_id: &ThreadId,
    turn_id: &TurnId,
    start_head: Option<&str>,
) -> Result<CheckpointRef, WorktreeError> {
    ensure_git_repo(workspace_dir)?;
    if let Some(sh) = start_head {
        validate_ref_name(sh)?;
    }

    let head_sha = current_head(workspace_dir)?
        .ok_or(WorktreeError::InvalidRef("repository has no HEAD commit"))?;
    let tree_sha = snapshot_working_tree(workspace_dir, Some(&head_sha))?;

    let mut commit_args: Vec<String> = vec![
        "commit-tree".to_owned(),
        tree_sha.clone(),
        "-p".to_owned(),
        head_sha.clone(),
    ];
    if let Some(sh) = start_head {
        let resolved_start = resolve_rev(workspace_dir, sh)?;
        if resolved_start != head_sha && !is_ancestor(workspace_dir, &resolved_start, &head_sha)? {
            commit_args.push("-p".to_owned());
            commit_args.push(resolved_start);
        }
    }
    commit_args.push("-m".to_owned());
    commit_args.push(format!("oap checkpoint {thread_id}/{turn_id}"));

    let commit_out = git_cmd(workspace_dir)?
        .env("GIT_AUTHOR_NAME", "oap")
        .env("GIT_AUTHOR_EMAIL", "oap@local")
        .env("GIT_COMMITTER_NAME", "oap")
        .env("GIT_COMMITTER_EMAIL", "oap@local")
        .args(&commit_args)
        .output()?;
    if !commit_out.status.success() {
        return Err(git_failed("commit-tree", &commit_out.stderr));
    }
    let commit_sha = String::from_utf8_lossy(&commit_out.stdout)
        .trim()
        .to_owned();

    let git_ref = checkpoint_ref_name(thread_id, turn_id);
    git_run(
        workspace_dir,
        "update-ref",
        &["update-ref", &git_ref, &commit_sha],
    )?;

    let diff_opts = DiffOptions {
        scope: DiffScope::Turn,
        start_ref: Some(start_head.unwrap_or(&head_sha).to_owned()),
        end_ref: Some(commit_sha.clone()),
        base_ref: None,
        include_patch: true,
        max_patch_bytes: DEFAULT_MAX_PATCH_BYTES,
    };
    let diff = match extract_diff(workspace_dir, &diff_opts) {
        Ok(diff) => diff,
        Err(err) => {
            if delete_checkpoint_ref(workspace_dir, &git_ref).is_err() {
                let _ = git_base_cmd(workspace_dir)
                    .args(["update-ref", "-d", &git_ref])
                    .output();
            }
            return Err(err);
        }
    };
    let files_changed = u32::try_from(diff.files.len()).unwrap_or(u32::MAX);
    let insertions = diff
        .files
        .iter()
        .fold(0u32, |acc, f| acc.saturating_add(f.insertions));
    let deletions = diff
        .files
        .iter()
        .fold(0u32, |acc, f| acc.saturating_add(f.deletions));

    Ok(CheckpointRef {
        git_ref,
        commit_sha,
        head_sha,
        tree_sha,
        diff_sha256: diff.diff_sha256,
        files_changed,
        insertions,
        deletions,
        excluded_base_drift_files: diff.excluded_base_drift_files,
    })
}

/// Restores tracked and authored working-tree files from a hidden OAP checkpoint ref
/// (`refs/oap/checkpoints/<thread>/<turn>`) while strictly preserving `.gitignore`d files,
/// user `HEAD`, and `.git/index`.
///
/// Fails closed if `workspace_dir` is not a valid Git repository, if repo/worktree Git config
/// defines disallowed hooks/filters/commands, if `checkpoint_ref` is outside
/// `refs/oap/checkpoints/` or does not exist, or if any restored path traverses symlinks or
/// escapes `workspace_dir`. Uses `git_base_cmd` (via `git_cmd`) exclusively.
pub fn restore_checkpoint_preserving_ignored(
    workspace_dir: &Path,
    checkpoint_ref: &str,
) -> Result<Vec<String>, WorktreeError> {
    prepare_checkpoint_restore(workspace_dir, checkpoint_ref)?.apply()
}

/// Validated restore with immutable Git object IDs for the durable undo record.
#[derive(Debug)]
pub struct CheckpointRestore {
    repo_root: PathBuf,
    workspace: PathBuf,
    /// Tree containing the workspace immediately before this restore.
    pub before_tree: String,
    /// Resolved checkpoint commit, independent of subsequent ref changes.
    pub target_commit: String,
    ops: Vec<RestoreOp>,
}

impl CheckpointRestore {
    /// Keep the undo tree reachable during a crash or concurrent Git maintenance.
    pub fn pin(&self, key: &str) -> Result<(), WorktreeError> {
        validate_non_zero_oid(key)?;
        let name = format!("refs/oap/reverts/{key}");
        git_run(
            &self.repo_root,
            "update-ref",
            &["update-ref", &name, &self.before_tree, ""],
        )
    }

    /// Apply exactly the operations validated at preparation time.
    pub fn apply(self) -> Result<Vec<String>, WorktreeError> {
        apply_checkpoint_restore(&self.repo_root, &self.workspace, self.ops)
    }
}

/// Release the undo tree only after the reservation leaves the in-flight state.
pub fn release_revert_tree(dir: &Path, key: &str, tree: &str) -> Result<(), WorktreeError> {
    validate_non_zero_oid(key)?;
    validate_non_zero_oid(tree)?;
    let name = format!("refs/oap/reverts/{key}");
    git_run(dir, "update-ref", &["update-ref", "-d", &name, tree])
}

/// Validate a hidden checkpoint and capture the original workspace before any writes.
pub fn prepare_checkpoint_restore(
    workspace_dir: &Path,
    checkpoint_ref: &str,
) -> Result<CheckpointRestore, WorktreeError> {
    let repo_root = ensure_git_repo_root(workspace_dir)?;
    if !checkpoint_ref.starts_with(CHECKPOINT_REF_PREFIX)
        || checkpoint_ref.len() <= CHECKPOINT_REF_PREFIX.len()
    {
        return Err(WorktreeError::InvalidRef(
            "restore_checkpoint_preserving_ignored only permits refs/oap/checkpoints/... refs",
        ));
    }
    validate_ref_name(checkpoint_ref)?;

    let commit_spec = format!("{checkpoint_ref}^{{commit}}");
    let verify_out = git_cmd(&repo_root)?
        .args(["rev-parse", "--verify", "--quiet", &commit_spec])
        .output()?;
    if !verify_out.status.success() {
        return Err(WorktreeError::CheckpointNotFound);
    }
    let checkpoint_commit = String::from_utf8_lossy(&verify_out.stdout)
        .trim()
        .to_owned();
    if checkpoint_commit.is_empty() {
        return Err(WorktreeError::CheckpointNotFound);
    }

    let workspace = workspace_dir.canonicalize()?;
    let head = current_head(&workspace)?;
    let before_tree = snapshot_working_tree(&workspace, head.as_deref())?;
    let entries = restore_diff(&repo_root, &workspace, &before_tree, &checkpoint_commit)?;
    let ops = plan_checkpoint_restore(&repo_root, &workspace, entries)?;
    Ok(CheckpointRestore {
        repo_root,
        workspace,
        before_tree,
        target_commit: checkpoint_commit,
        ops,
    })
}

/// Undo only paths changed by this restore. A newer edit to a touched path is a conflict,
/// never permission to overwrite it. Repeating an interrupted rollback is safe.
pub fn rollback_checkpoint_restore(
    workspace_dir: &Path,
    before_tree: &str,
    target_commit: &str,
) -> Result<(), WorktreeError> {
    validate_non_zero_oid(before_tree)?;
    validate_non_zero_oid(target_commit)?;
    let root = ensure_git_repo_root(workspace_dir)?;
    let workspace = workspace_dir.canonicalize()?;
    let head = current_head(&workspace)?;
    let live = snapshot_working_tree(&workspace, head.as_deref())?;
    if live == before_tree {
        return Ok(());
    }
    let changed_paths = |from, to| -> Result<BTreeSet<Vec<u8>>, WorktreeError> {
        Ok(restore_diff(&root, &workspace, from, to)?
            .into_iter()
            .map(|entry| entry.raw_path)
            .collect())
    };
    let planned = changed_paths(before_tree, target_commit)?;
    let diverged = changed_paths(&live, target_commit)?;
    let mut undo = restore_diff(&root, &workspace, &live, before_tree)?;
    undo.retain(|entry| planned.contains(&entry.raw_path));
    if undo.iter().any(|entry| diverged.contains(&entry.raw_path)) {
        return Err(WorktreeError::DiffDrifted);
    }
    let count = undo.len();
    let ops = plan_checkpoint_restore(&root, &workspace, undo)?;
    if ops.len() != count || apply_checkpoint_restore(&root, &workspace, ops)?.len() != count {
        return Err(WorktreeError::DiffDrifted);
    }
    Ok(())
}

fn restore_diff(
    repo_root: &Path,
    workspace: &Path,
    from: &str,
    to: &str,
) -> Result<Vec<DiffRawEntry>, WorktreeError> {
    let ws_prefix = workspace_rel_prefix(repo_root, workspace);
    let mut diff_args: Vec<&str> = vec![
        "--no-ext-diff",
        "--no-textconv",
        "--no-relative",
        "--ignore-submodules=dirty",
        "--no-renames",
        "--raw",
        "--no-abbrev",
        "-z",
        from,
        to,
    ];
    if let Some(ref prefix) = ws_prefix {
        diff_args.push("--");
        diff_args.push(prefix.as_str());
    }
    let raw_diff = git_output_bytes(repo_root, "diff", &diff_args)?;
    let ws_prefix_bytes = ws_prefix.as_deref().map(str::as_bytes);
    Ok(parse_diff_raw_z(&raw_diff)?
        .into_iter()
        .filter(|e| path_in_workspace_bytes(&e.raw_path, ws_prefix_bytes))
        .collect())
}

#[derive(Debug)]
enum RestoreOp {
    Delete {
        rel_path: PathBuf,
        display: String,
    },
    WriteFile {
        rel_path: PathBuf,
        display: String,
        blob_oid: String,
        executable: bool,
    },
    WriteSymlink {
        rel_path: PathBuf,
        display: String,
        target: PathBuf,
    },
}

fn validate_checkpoint_restore_path(raw: &[u8]) -> Result<PathBuf, WorktreeError> {
    if raw.is_empty() {
        return Err(WorktreeError::InvalidPath(
            "checkpoint path must not be empty",
        ));
    }
    if raw.contains(&0) {
        return Err(WorktreeError::InvalidPath(
            "checkpoint path contains null byte",
        ));
    }
    let path = bytes_to_path_buf(raw);
    if path.is_absolute() {
        return Err(WorktreeError::InvalidPath(
            "checkpoint path must be relative",
        ));
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(WorktreeError::InvalidPath(
                    "checkpoint path must not traverse outside workspace",
                ));
            }
            Component::Normal(part) => {
                if part == OsStr::new(".git") {
                    return Err(WorktreeError::InvalidPath(
                        "checkpoint path must not target .git",
                    ));
                }
            }
            Component::CurDir => {}
        }
    }
    Ok(path)
}

/// Returns `Some(ancestor_path)` if walking ancestors of `rel_path` encounters a non-directory
/// or symlink that is itself in `deletions` (meaning `rel_path` cannot exist beneath it on disk).
fn deleted_blocking_ancestor(
    repo_root: &Path,
    rel_path: &Path,
    deletions: &BTreeSet<PathBuf>,
) -> Result<Option<PathBuf>, WorktreeError> {
    let mut cur = repo_root.to_path_buf();
    let comps: Vec<_> = rel_path.components().collect();
    if comps.len() <= 1 {
        return Ok(None);
    }
    for comp in &comps[..comps.len() - 1] {
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                if deletions.contains(&cur) {
                    return Ok(Some(cur));
                }
                return Err(WorktreeError::InvalidPath(
                    if meta.file_type().is_symlink() {
                        "path must not traverse a symlink directory"
                    } else {
                        "path ancestor is not a directory"
                    },
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
                if let Some(found) = cur.ancestors().find(|a| deletions.contains(*a)) {
                    return Ok(Some(found.to_path_buf()));
                }
                return Err(WorktreeError::Io(err));
            }
            Err(err) => return Err(WorktreeError::Io(err)),
        }
    }
    Ok(None)
}

fn ensure_no_symlink_ancestors(repo_root: &Path, rel_path: &Path) -> Result<(), WorktreeError> {
    ensure_no_symlink_ancestors_with_deletions(repo_root, rel_path, None)
}

fn ensure_no_symlink_ancestors_with_deletions(
    repo_root: &Path,
    rel_path: &Path,
    deletions: Option<&BTreeSet<PathBuf>>,
) -> Result<(), WorktreeError> {
    if let Some(planned) = deletions {
        let _ = deleted_blocking_ancestor(repo_root, rel_path, planned)?;
        return Ok(());
    }
    let empty = BTreeSet::new();
    let _ = deleted_blocking_ancestor(repo_root, rel_path, &empty)?;
    Ok(())
}

fn is_git_ignored(repo_root: &Path, rel_path: &Path) -> Result<bool, WorktreeError> {
    // check-ignore rejects literal pathspec magic. A ./ prefix protects leading ':' and '-'.
    let out = git_cmd(repo_root)?
        .args([
            "--no-literal-pathspecs",
            "check-ignore",
            "--no-index",
            "-q",
            "--",
        ])
        .arg(Path::new(".").join(rel_path))
        .output()?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(git_failed("check-ignore", &out.stderr)),
    }
}

fn check_restore_collision(
    repo_root: &Path,
    rel_path: &Path,
    deletions: &BTreeSet<PathBuf>,
) -> Result<(), WorktreeError> {
    let dest = repo_root.join(rel_path);
    let meta = match std::fs::symlink_metadata(&dest) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err)
            if err.kind() == std::io::ErrorKind::NotADirectory
                && dest.ancestors().any(|path| deletions.contains(path)) =>
        {
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };
    if !meta.is_dir() {
        return Ok(());
    }
    // Only directories emptied by planned deletes may be replaced. Ignored files are
    // absent from the snapshot, so a tree diff alone cannot prove a directory is safe.
    let mut dirs = vec![dest];
    while let Some(dir) = dirs.pop() {
        for item in std::fs::read_dir(dir)? {
            let item = item?;
            if item.file_type()?.is_dir() {
                let path = item.path();
                if std::fs::read_dir(&path)?.next().is_none() {
                    return Err(WorktreeError::InvalidPath(
                        "checkpoint would replace an untracked directory",
                    ));
                }
                dirs.push(path);
            } else if !deletions.contains(&item.path()) {
                return Err(WorktreeError::InvalidPath(
                    "checkpoint would replace a directory containing protected files",
                ));
            }
        }
    }
    Ok(())
}

fn plan_checkpoint_restore(
    repo_root: &Path,
    ws_canon: &Path,
    entries: Vec<DiffRawEntry>,
) -> Result<Vec<RestoreOp>, WorktreeError> {
    let mut deletes = Vec::new();
    let mut writes = Vec::new();
    let mut deletions = BTreeSet::new();
    let mut validated = Vec::with_capacity(entries.len());
    for entry in entries {
        let rel_path = validate_checkpoint_restore_path(&entry.raw_path)?;
        if entry.status == "D" {
            deletions.insert(repo_root.join(&rel_path));
        }
        validated.push((entry, rel_path));
    }

    // Check shortest paths first so an ignored file/symlink ancestor is removed from `deletions`
    // before its descendants run `deleted_blocking_ancestor` (Git's `check-ignore` rejects paths
    // beneath a symlink/file ancestor).
    validated.sort_by_key(|(_, rel)| rel.components().count());
    let mut ignored_flags = Vec::with_capacity(validated.len());
    for (entry, rel_path) in &validated {
        let ignored = if deleted_blocking_ancestor(repo_root, rel_path, &deletions)?.is_some() {
            false
        } else {
            is_git_ignored(repo_root, rel_path)?
        };
        if entry.status == "D" && ignored {
            deletions.remove(&repo_root.join(rel_path));
        }
        ignored_flags.push(ignored);
    }

    for ((entry, rel_path), ignored) in validated.into_iter().zip(ignored_flags) {
        ensure_no_symlink_ancestors_with_deletions(repo_root, &rel_path, Some(&deletions))?;
        let display = String::from_utf8_lossy(&entry.raw_path).into_owned();

        if ignored {
            if entry.status == "D" {
                continue;
            }
            return Err(WorktreeError::InvalidPath(
                "checkpoint would overwrite an ignored path",
            ));
        }
        let dest_path = repo_root.join(&rel_path);
        if entry.status == "D" {
            deletes.push(RestoreOp::Delete { rel_path, display });
            continue;
        }

        if entry.dst_mode == "160000" || entry.dst_mode == "040000" {
            continue;
        }
        validate_non_zero_oid(&entry.dst_oid)?;

        if entry.dst_mode == "120000" {
            let target_bytes = read_git_object_bytes(repo_root, "blob", &entry.dst_oid, None)?;
            let target = bytes_to_path_buf(&target_bytes);
            if dest_path.parent().is_some_and(Path::exists) {
                ensure_symlink_target_inside_workspace(ws_canon, &dest_path, &target)?;
            } else {
                ensure_uncreated_symlink_target_inside_workspace(ws_canon, &dest_path, &target)?;
            }
            writes.push(RestoreOp::WriteSymlink {
                rel_path,
                display,
                target,
            });
        } else {
            writes.push(RestoreOp::WriteFile {
                rel_path,
                display,
                blob_oid: entry.dst_oid,
                executable: entry.dst_mode == "100755",
            });
        }
    }

    for op in &writes {
        if let RestoreOp::WriteFile { rel_path, .. } | RestoreOp::WriteSymlink { rel_path, .. } = op
        {
            check_restore_collision(repo_root, rel_path, &deletions)?;
        }
    }
    deletes.extend(writes);
    Ok(deletes)
}

fn apply_checkpoint_restore(
    repo_root: &Path,
    ws_canon: &Path,
    ops: Vec<RestoreOp>,
) -> Result<Vec<String>, WorktreeError> {
    let deletions: BTreeSet<PathBuf> = ops
        .iter()
        .filter_map(|op| match op {
            RestoreOp::Delete { rel_path, .. } => Some(repo_root.join(rel_path)),
            _ => None,
        })
        .collect();
    let mut restored = BTreeSet::new();
    for op in ops {
        match op {
            RestoreOp::Delete { rel_path, display } => {
                if deleted_blocking_ancestor(repo_root, &rel_path, &deletions)?.is_some() {
                    continue;
                }
                if is_git_ignored(repo_root, &rel_path)? {
                    continue;
                }
                let dest = repo_root.join(&rel_path);
                match std::fs::symlink_metadata(&dest) {
                    Ok(meta) if meta.file_type().is_symlink() || meta.is_file() => {
                        std::fs::remove_file(&dest)?;
                        prune_empty_parents(&dest, ws_canon);
                        restored.insert(display);
                    }
                    Ok(_) => {}
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) => {}
                    Err(err) => return Err(WorktreeError::Io(err)),
                }
            }
            RestoreOp::WriteFile {
                rel_path,
                display,
                blob_oid,
                executable,
            } => {
                let content = read_git_object_bytes(repo_root, "blob", &blob_oid, None)?;
                let dest = prepare_restore_destination(repo_root, ws_canon, &rel_path)?;
                // Publish complete bytes and mode together. In-place truncation can also
                // change an ignored hard link or leave a torn file after an interruption.
                let staging = tempfile::tempdir_in(dest.parent().unwrap_or(ws_canon))?;
                let staged = staging.path().join("file");
                std::fs::write(&staged, content)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = if executable { 0o755 } else { 0o644 };
                    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(mode))?;
                }
                #[cfg(not(unix))]
                let _ = executable;
                std::fs::rename(staged, dest)?;
                restored.insert(display);
            }
            RestoreOp::WriteSymlink {
                rel_path,
                display,
                target,
            } => {
                let dest = prepare_restore_destination(repo_root, ws_canon, &rel_path)?;
                ensure_symlink_target_inside_workspace(ws_canon, &dest, &target)?;
                let staging = tempfile::tempdir_in(dest.parent().unwrap_or(ws_canon))?;
                let staged = staging.path().join("link");
                #[cfg(unix)]
                std::os::unix::fs::symlink(&target, &staged)?;
                #[cfg(not(unix))]
                std::fs::write(&staged, target.to_string_lossy().as_bytes())?;
                std::fs::rename(staged, dest)?;
                restored.insert(display);
            }
        }
    }
    Ok(restored.into_iter().collect())
}

fn prepare_restore_destination(
    repo_root: &Path,
    ws_canon: &Path,
    rel_path: &Path,
) -> Result<PathBuf, WorktreeError> {
    ensure_no_symlink_ancestors(repo_root, rel_path)?;
    if is_git_ignored(repo_root, rel_path)? {
        return Err(WorktreeError::InvalidPath(
            "checkpoint would overwrite an ignored path",
        ));
    }
    let dest = repo_root.join(rel_path);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
        let parent_canon = parent.canonicalize()?;
        if !parent_canon.starts_with(ws_canon) {
            return Err(WorktreeError::InvalidPath(
                "restore parent resolves outside workspace",
            ));
        }
    }
    match std::fs::symlink_metadata(&dest) {
        Ok(meta) if meta.is_dir() => {
            let dir_canon = dest.canonicalize()?;
            if !dir_canon.starts_with(ws_canon) || dir_canon == ws_canon {
                return Err(WorktreeError::InvalidPath(
                    "restore target directory escapes workspace",
                ));
            }
            std::fs::remove_dir(&dest)?;
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(WorktreeError::Io(err)),
    }
    Ok(dest)
}

fn prune_empty_parents(removed_file: &Path, stop_at: &Path) {
    let mut cur = removed_file.parent();
    while let Some(dir) = cur {
        let Ok(canon) = dir.canonicalize() else {
            break;
        };
        if canon == stop_at || !canon.starts_with(stop_at) {
            break;
        }
        if std::fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

fn ensure_uncreated_symlink_target_inside_workspace(
    ws_canon: &Path,
    link_path: &Path,
    target: &Path,
) -> Result<(), WorktreeError> {
    let mut cur = if target.is_absolute() {
        PathBuf::new()
    } else {
        let parent = link_path.parent().ok_or(WorktreeError::InvalidPath(
            "symlink parent cannot be resolved",
        ))?;
        let base = canonicalize_best_effort(parent);
        if !base.starts_with(ws_canon) {
            return Err(WorktreeError::InvalidPath(
                "symlink target resolves outside workspace",
            ));
        }
        base
    };
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => cur.push(comp.as_os_str()),
            Component::ParentDir => {
                if !cur.pop() || !cur.starts_with(ws_canon) {
                    return Err(WorktreeError::InvalidPath(
                        "symlink target resolves outside workspace",
                    ));
                }
            }
            Component::Normal(seg) => cur.push(seg),
        }
    }
    if !cur.starts_with(ws_canon) {
        return Err(WorktreeError::InvalidPath(
            "symlink target resolves outside workspace",
        ));
    }
    Ok(())
}

/// Extracts a structured diff (`Turn` with `--diff-merges=remerge`, `Uncommitted`, or `Branch`).
pub fn extract_diff(
    workspace_dir: &Path,
    opts: &DiffOptions,
) -> Result<DiffResponse, WorktreeError> {
    let repo_root = ensure_git_repo_root(workspace_dir)?;
    let ws_prefix = workspace_rel_prefix(&repo_root, workspace_dir);
    let scope = RepoScope {
        root: &repo_root,
        ws_prefix: ws_prefix.as_deref(),
    };

    let head_sha = current_head(workspace_dir)?;
    let head_or_empty = head_sha
        .clone()
        .unwrap_or_else(|| EMPTY_TREE_SHA.to_owned());

    match opts.scope {
        DiffScope::Uncommitted => {
            let tree_sha = snapshot_working_tree_with_staged(
                workspace_dir,
                head_sha.as_deref(),
                scope.ws_prefix.is_none(),
            )?;
            build_diff_response(
                scope,
                &head_or_empty,
                &tree_sha,
                None,
                Vec::new(),
                opts.include_patch,
                opts.max_patch_bytes,
            )
        }
        DiffScope::Branch => {
            let base = if let Some(ref explicit) = opts.base_ref {
                validate_ref_name(explicit)?;
                resolve_rev(&repo_root, explicit)?
            } else {
                detect_branch_base(&repo_root, &head_or_empty)?
            };
            let tree_sha = snapshot_working_tree(workspace_dir, head_sha.as_deref())?;
            let mut resp = build_diff_response(
                scope,
                &base,
                &tree_sha,
                None,
                Vec::new(),
                opts.include_patch,
                opts.max_patch_bytes,
            )?;
            let branch = current_branch(&repo_root)?;
            let default_branch = detect_default_branch(&repo_root)?;
            let has_origin = has_origin_remote(&repo_root)?;
            let (eligible, reason) = evaluate_pr_eligibility(
                branch.as_deref(),
                default_branch.as_deref(),
                has_origin,
                &head_or_empty,
                &base,
            );
            resp.current_branch = branch;
            resp.pr_eligible = Some(eligible);
            resp.pr_ineligible_reason = reason;
            Ok(resp)
        }
        DiffScope::Turn => extract_turn_diff(workspace_dir, scope, head_sha.as_deref(), opts),
    }
}

/// Stages and commits workspace changes locally without pushing, disabling repository hooks by
/// default and rejecting unsafe paths.
pub fn commit_local_changes(
    workspace_dir: &Path,
    opts: &CommitOptions,
) -> Result<CommitResult, WorktreeError> {
    let repo_root = ensure_git_repo_root(workspace_dir)?;
    let message = opts.message.trim();
    if message.is_empty() {
        return Err(WorktreeError::InvalidPath(
            "commit message must not be empty",
        ));
    }

    let raw_dir = git_output_bytes(workspace_dir, "rev-parse", &["--absolute-git-dir"])?;
    let git_dir = bytes_to_path_buf(raw_dir.strip_suffix(b"\n").unwrap_or(&raw_dir));
    ensure_commit_ready(&repo_root, &git_dir)?;
    let paths = selected_commit_paths(workspace_dir, &repo_root, opts)?;
    let temp_dir = tempfile::tempdir()?;
    let head = current_head(workspace_dir)?;
    let branch = current_branch(workspace_dir)?;
    let ws_prefix = workspace_rel_prefix(&repo_root, workspace_dir);
    let tree = snapshot_paths(
        workspace_dir,
        &repo_root,
        head.as_deref(),
        &temp_dir.path().join("candidate.index"),
        paths.as_ref(),
        ws_prefix.is_none(),
    )?;
    let scope = RepoScope {
        root: &repo_root,
        ws_prefix: ws_prefix.as_deref(),
    };
    let empty;
    let base = if let Some(parent) = head.as_deref() {
        parent
    } else {
        empty = empty_tree_sha(&repo_root)?;
        &empty
    };
    let digest = diff_digest(scope, base, &tree, None)?;
    if opts
        .expected_diff_sha256
        .as_ref()
        .is_some_and(|expected| &digest != expected)
    {
        return Err(WorktreeError::DiffDrifted);
    }
    if digest == sha256_hex(b"") {
        return Err(WorktreeError::NothingToCommit);
    }

    let mut cmd = git_cmd(workspace_dir)?;
    apply_commit_identity_fallbacks(workspace_dir, &mut cmd);
    cmd.args(["commit-tree", &tree]);
    if let Some(parent) = &head {
        cmd.args(["-p", parent]);
    }
    let out = cmd.args(["-m", message]).output()?;
    if !out.status.success() {
        return Err(git_failed("commit-tree", &out.stderr));
    }
    let commit_sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    validate_commit_sha(&commit_sha)?;

    let lock = prepare_commit_index(
        workspace_dir,
        &git_dir,
        temp_dir.path(),
        &tree,
        paths.as_ref(),
    )?;
    ensure_commit_ready(&repo_root, &git_dir)?;
    if current_branch(workspace_dir)? != branch {
        return Err(WorktreeError::BranchDrifted);
    }
    advance_head(workspace_dir, message, &commit_sha, head.as_deref())?;
    lock.persist(git_dir.join("index"))
        .map_err(|err| err.error)?;

    Ok(CommitResult {
        branch: branch.unwrap_or_else(|| "HEAD".to_owned()),
        commit_sha,
        pushed: false,
        remote_ref: None,
    })
}

pub(crate) fn advance_head(
    workspace_dir: &Path,
    message: &str,
    commit_sha: &str,
    expected: Option<&str>,
) -> Result<(), WorktreeError> {
    let out = git_cmd(workspace_dir)?
        .args([
            "update-ref",
            "-m",
            message,
            "HEAD",
            commit_sha,
            expected.unwrap_or(""),
        ])
        .output()?;
    if !out.status.success() {
        return Err(if current_head(workspace_dir)?.as_deref() == expected {
            git_failed("update-ref", &out.stderr)
        } else {
            WorktreeError::DiffDrifted
        });
    }
    Ok(())
}

fn selected_commit_paths(
    workspace_dir: &Path,
    repo_root: &Path,
    opts: &CommitOptions,
) -> Result<Option<CommitPaths>, WorktreeError> {
    if opts.stage_all {
        return Ok(None);
    }
    if opts.paths.is_empty() {
        return Err(WorktreeError::InvalidPath(
            "at least one path is required when stage_all is false",
        ));
    }
    let ws_canon = workspace_dir.canonicalize()?;
    let selected = workspace_commit_paths(workspace_dir, repo_root, &opts.paths)?;
    for path in &selected.working {
        ensure_no_symlink_ancestors(workspace_dir, Path::new(path))?;
        let full = workspace_dir.join(path);
        match std::fs::symlink_metadata(&full) {
            Ok(meta) if meta.is_symlink() => {
                ensure_symlink_inside_workspace(&ws_canon, &full)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if !is_tracked_or_staged_deletion(workspace_dir, repo_root, path)? {
                    return Err(if opts.expected_diff_sha256.is_some() {
                        WorktreeError::DiffDrifted
                    } else {
                        WorktreeError::Io(err)
                    });
                }
            }
            Err(err) => return Err(err.into()),
            Ok(_) => {}
        }
    }
    Ok(Some(selected))
}

fn prepare_commit_index(
    workspace_dir: &Path,
    git_dir: &Path,
    temp_dir: &Path,
    tree: &str,
    paths: Option<&CommitPaths>,
) -> Result<tempfile::TempPath, WorktreeError> {
    // Hold Git's index lock while preparing a copy that preserves unrelated staged entries.
    // Publish it only after the old HEAD comparison succeeds, so failures leave the index intact.
    let index = git_dir.join("index");
    let lock_path = git_dir.join("index.lock");
    std::fs::File::create_new(&lock_path)?;
    let lock = tempfile::TempPath::try_from_path(lock_path)?;
    let next_index = temp_dir.join("next.index");
    if index.try_exists()? {
        copy_preserving_mtime(&index, &next_index)?;
    }
    let mut reset = git_cmd(workspace_dir)?;
    reset
        .env("GIT_INDEX_FILE", &next_index)
        .args(["reset", "-q", tree, "--"]);
    if let Some(selected) = paths {
        reset
            .args(&selected.working)
            .args(&selected.removed_children);
    } else {
        reset.arg(".");
    }
    let out = reset.output()?;
    if !out.status.success() {
        return Err(git_failed("reset", &out.stderr));
    }
    copy_preserving_mtime(&next_index, &lock)?;
    Ok(lock)
}

pub(crate) fn ensure_commit_ready(repo_root: &Path, git_dir: &Path) -> Result<(), WorktreeError> {
    for marker in [
        "MERGE_HEAD",
        "REBASE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "rebase-merge",
        "rebase-apply",
        "sequencer",
    ] {
        if git_dir.join(marker).try_exists()? {
            return Err(WorktreeError::CommitInProgress);
        }
    }
    if !git_output_bytes(repo_root, "ls-files", &["--unmerged", "-z"])?.is_empty() {
        return Err(WorktreeError::CommitInProgress);
    }
    Ok(())
}

fn verify_pinned_branch_head(
    dir: &Path,
    branch: &str,
    commit_sha: &str,
) -> Result<String, WorktreeError> {
    validate_commit_sha(commit_sha)?;
    let commit_spec = format!("{commit_sha}^{{commit}}");
    let resolved_commit = resolve_rev(dir, &commit_spec)?;
    let full_branch_ref = format!("refs/heads/{branch}");
    let branch_head = resolve_rev(dir, &full_branch_ref)?;
    if branch_head != resolved_commit {
        return Err(WorktreeError::BranchDrifted);
    }
    Ok(resolved_commit)
}

/// Pushes the exact reserved `commit_sha` directly to the resolved push URL of `<remote>` at
/// `refs/heads/<branch>`, rejecting with [`WorktreeError::BranchDrifted`] if the local branch has
/// moved past or away from `commit_sha`, failing closed if `<remote>` is unconfigured, and
/// rejecting with [`WorktreeError::UnsafeGitConfig`] if `pinned_push_url` does not match the live
/// remote push URL.
pub fn push_commit_sha(
    dir: &Path,
    remote: &str,
    commit_sha: &str,
    branch: &str,
    pinned_push_url: Option<&str>,
) -> Result<String, WorktreeError> {
    let repo_root = ensure_git_repo_root(dir)?;
    validate_remote_name(remote)?;
    if branch == "HEAD" {
        return Err(WorktreeError::InvalidRef("cannot push detached HEAD"));
    }
    validate_ref_name(branch)?;

    let live = resolve_single_push_url(&repo_root, remote)?
        .ok_or(WorktreeError::InvalidRef("git remote is not configured"))?;
    if let Some(expected) = pinned_push_url
        && live.effective_target != expected
    {
        return Err(WorktreeError::UnsafeGitConfig(
            "remote push URL changed after outgoing scan",
        ));
    }

    let resolved_commit = verify_pinned_branch_head(&repo_root, branch, commit_sha)?;
    let refspec = format!("{resolved_commit}:refs/heads/{branch}");
    let mut push_cmd = git_cmd(&repo_root)?;
    push_cmd.args(["push", "--no-follow-tags", "--recurse-submodules=no"]);
    if live.is_local {
        push_cmd.arg(LOCAL_RECEIVE_PACK_ARG);
    }
    let push_out = push_cmd
        .args(["--", &live.effective_target, &refspec])
        .output()?;
    if !push_out.status.success() {
        return Err(git_failed("push", &push_out.stderr));
    }
    Ok(format!("{remote}/{branch}"))
}

/// Pushes an existing local branch to `origin` with repository hooks, fsmonitor, ext protocol,
/// `followTags`, and `recurseSubmodules` disabled via `git_cmd`, rejecting with
/// [`WorktreeError::UnsafeGitConfig`] if `pinned_push_url` does not match the live remote push
/// target.
pub fn push_branch(
    workspace_dir: &Path,
    branch: &str,
    _allow_hooks: bool,
    pinned_push_url: Option<&str>,
) -> Result<String, WorktreeError> {
    let repo_root = ensure_git_repo_root(workspace_dir)?;
    if branch == "HEAD" {
        return Err(WorktreeError::InvalidRef("cannot push detached HEAD"));
    }
    validate_ref_name(branch)?;
    let live = resolve_single_push_url(&repo_root, "origin")?
        .ok_or(WorktreeError::InvalidRef("git remote is not configured"))?;
    if let Some(expected) = pinned_push_url
        && live.effective_target != expected
    {
        return Err(WorktreeError::UnsafeGitConfig(
            "remote push URL changed after outgoing scan",
        ));
    }
    let mut push_cmd = git_cmd(&repo_root)?;
    push_cmd.args(["push", "--no-follow-tags", "--recurse-submodules=no"]);
    if live.is_local {
        push_cmd.arg(LOCAL_RECEIVE_PACK_ARG);
    }
    let refspec = format!("refs/heads/{branch}:refs/heads/{branch}");
    let push_out = push_cmd
        .args(["--", &live.effective_target, &refspec])
        .output()?;
    if !push_out.status.success() {
        return Err(git_failed("push", &push_out.stderr));
    }
    Ok(format!("origin/{branch}"))
}

/// Stages and commits workspace changes using host credentials, optionally pushing the exact
/// created commit SHA to `origin`.
pub fn commit_changes(
    workspace_dir: &Path,
    opts: &CommitOptions,
) -> Result<CommitResult, WorktreeError> {
    let mut res = commit_local_changes(workspace_dir, opts)?;
    if opts.push {
        let remote_ref =
            push_commit_sha(workspace_dir, "origin", &res.commit_sha, &res.branch, None)?;
        res.pushed = true;
        res.remote_ref = Some(remote_ref);
    }
    Ok(res)
}

/// Opens a pull request via `gh pr create` if configured, or returns a clean typed error
/// ([`WorktreeError::PrUnavailable`]) without ever faking success.
///
/// Unconditionally verifies the local branch still points at [`OpenPrOptions::pinned_sha`]
/// (failing closed with [`WorktreeError::BranchDrifted`] on drift) and pushes via
/// [`push_commit_sha`] with the required [`OpenPrOptions::pinned_push_url`] when
/// [`OpenPrOptions::push_first`] is `true`. Re-verifies the pinned branch and SHA immediately
/// before invoking `gh pr create`.
pub fn open_pull_request(
    workspace_dir: &Path,
    opts: &OpenPrOptions,
) -> Result<OpenPrResult, WorktreeError> {
    ensure_git_repo(workspace_dir)?;
    let title = opts.title.trim();
    if title.is_empty() {
        return Err(WorktreeError::InvalidPath("PR title must not be empty"));
    }

    let branch = current_branch(workspace_dir)?.ok_or(WorktreeError::InvalidRef(
        "cannot open PR from detached HEAD",
    ))?;
    if branch != opts.pinned_branch {
        return Err(WorktreeError::BranchDrifted);
    }
    let base_branch = match opts.base_branch {
        Some(ref explicit) => explicit.clone(),
        None => detect_default_branch(workspace_dir)?.unwrap_or_else(|| "main".to_owned()),
    };
    validate_ref_name(&base_branch)?;

    let pinned = verify_pinned_branch_head(workspace_dir, &branch, &opts.pinned_sha)?;
    let pinned_push_url = if opts.push_first {
        Some(
            opts.pinned_push_url
                .as_deref()
                .ok_or(WorktreeError::InvalidRef(
                    "push URL must be pinned before pushing PR",
                ))?,
        )
    } else {
        None
    };

    if branch == base_branch {
        return Err(WorktreeError::PrUnavailable(
            "cannot open pull request from the base branch",
        ));
    }

    let remote_check = git_cmd(workspace_dir)?
        .args(["remote", "get-url", "origin"])
        .output()?;
    if !remote_check.status.success() {
        return Err(WorktreeError::PrUnavailable(
            "git remote 'origin' is not configured",
        ));
    }

    let gh_check = gh_cmd(None).arg("--version").output();
    if !matches!(gh_check, Ok(ref out) if out.status.success()) {
        return Err(WorktreeError::PrUnavailable("gh CLI is not installed"));
    }

    if let Some(pinned_url) = pinned_push_url {
        let _ = push_commit_sha(workspace_dir, "origin", &pinned, &branch, Some(pinned_url))?;
    }

    // Re-check local Git config, branch identity, and pinned HEAD immediately before spawning `gh`.
    reject_repo_local_exec_config(workspace_dir)?;
    let live_branch = current_branch(workspace_dir)?.ok_or(WorktreeError::BranchDrifted)?;
    if live_branch != opts.pinned_branch {
        return Err(WorktreeError::BranchDrifted);
    }
    let _ = verify_pinned_branch_head(workspace_dir, &live_branch, &pinned)?;

    let mut gh_command = gh_cmd(Some(workspace_dir));
    gh_command.args([
        "pr",
        "create",
        "--title",
        title,
        "--body",
        &opts.body,
        "--base",
        &base_branch,
        "--head",
        &branch,
    ]);
    if opts.draft {
        gh_command.arg("--draft");
    }
    let out = gh_command.output()?;
    if !out.status.success() {
        return Err(WorktreeError::PrUnavailable(
            "gh pr create failed; verify authentication and repository remote",
        ));
    }
    let (pr_number, pr_url) = parse_gh_pr_url(&out.stdout)?;

    Ok(OpenPrResult {
        branch,
        base_branch,
        pr_number,
        pr_url,
        draft: opts.draft,
    })
}

fn parse_gh_pr_url(stdout: &[u8]) -> Result<(u32, String), WorktreeError> {
    let pr_url = String::from_utf8_lossy(stdout)
        .lines()
        .rev()
        .find(|line| line.starts_with("http://") || line.starts_with("https://"))
        .map(str::trim)
        .ok_or(WorktreeError::PrUnavailable(
            "gh pr create did not return a pull request URL",
        ))?
        .to_owned();
    let pr_number = pr_url
        .rsplit('/')
        .next()
        .and_then(|segment| segment.parse::<u32>().ok())
        .ok_or(WorktreeError::PrUnavailable(
            "unable to parse pull request number from URL",
        ))?;
    Ok((pr_number, pr_url))
}

#[derive(Clone, Copy)]
struct RepoScope<'a> {
    root: &'a Path,
    ws_prefix: Option<&'a str>,
}

fn workspace_rel_prefix(repo_root: &Path, workspace_dir: &Path) -> Option<String> {
    let canonical_root = repo_root
        .canonicalize()
        .unwrap_or_else(|_| repo_root.to_path_buf());
    let canonical_ws = workspace_dir
        .canonicalize()
        .unwrap_or_else(|_| workspace_dir.to_path_buf());
    let rel = canonical_ws.strip_prefix(&canonical_root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            parts.push(seg.to_string_lossy().into_owned());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn path_in_workspace_bytes(repo_rel_path: &[u8], ws_prefix: Option<&[u8]>) -> bool {
    let Some(prefix) = ws_prefix else {
        return true;
    };
    repo_rel_path == prefix
        || repo_rel_path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(b"/"))
}

fn extract_turn_diff(
    workspace_dir: &Path,
    scope: RepoScope<'_>,
    head_sha: Option<&str>,
    opts: &DiffOptions,
) -> Result<DiffResponse, WorktreeError> {
    let start_ref = if let Some(ref s) = opts.start_ref {
        validate_ref_name(s)?;
        resolve_rev(scope.root, s)?
    } else {
        head_sha.map_or_else(|| EMPTY_TREE_SHA.to_owned(), ToOwned::to_owned)
    };

    let (end_ref, end_is_commit) = if let Some(ref e) = opts.end_ref {
        validate_ref_name(e)?;
        (resolve_rev(scope.root, e)?, true)
    } else {
        let tree_sha = snapshot_working_tree(workspace_dir, head_sha)?;
        (tree_sha, false)
    };

    if start_ref == end_ref {
        return build_diff_response(
            scope,
            &start_ref,
            &end_ref,
            None,
            Vec::new(),
            opts.include_patch,
            opts.max_patch_bytes,
        );
    }

    let all_changed = list_changed_paths(scope, &start_ref, &end_ref)?;
    if all_changed.is_empty() {
        return build_diff_response(
            scope,
            &start_ref,
            &end_ref,
            None,
            Vec::new(),
            opts.include_patch,
            opts.max_patch_bytes,
        );
    }

    // Collect authored paths using `--diff-merges=remerge` across the commit range so clean
    // upstream merge imports are excluded while manual conflict resolutions and authored edits
    // stay included.
    let end_commit_for_log = if end_is_commit {
        Some(end_ref.clone())
    } else {
        head_sha.map(ToOwned::to_owned)
    };

    let Some(log_tip) = end_commit_for_log else {
        return build_diff_response(
            scope,
            &start_ref,
            &end_ref,
            None,
            Vec::new(),
            opts.include_patch,
            opts.max_patch_bytes,
        );
    };

    if start_ref == log_tip {
        return build_diff_response(
            scope,
            &start_ref,
            &end_ref,
            None,
            Vec::new(),
            opts.include_patch,
            opts.max_patch_bytes,
        );
    }

    let mut authored_paths = collect_authored_paths_remerge(scope, &start_ref, &log_tip)?;
    if !end_is_commit {
        // Also include uncommitted edits relative to current HEAD.
        let uncommitted = list_changed_paths(scope, &log_tip, &end_ref)?;
        authored_paths.extend(uncommitted);
    }

    let included: BTreeSet<Vec<u8>> = all_changed
        .iter()
        .filter(|path| authored_paths.contains(*path))
        .cloned()
        .collect();
    let excluded: Vec<String> = all_changed
        .into_iter()
        .filter(|path| !included.contains(path))
        .map(|path| String::from_utf8_lossy(&path).into_owned())
        .collect();

    build_diff_response(
        scope,
        &start_ref,
        &end_ref,
        Some(&included),
        excluded,
        opts.include_patch,
        opts.max_patch_bytes,
    )
}

fn collect_authored_paths_remerge(
    scope: RepoScope<'_>,
    start_ref: &str,
    end_commit: &str,
) -> Result<BTreeSet<Vec<u8>>, WorktreeError> {
    let range = format!("{start_ref}..{end_commit}");
    let rev_list_raw = git_output(
        scope.root,
        "rev-list",
        &["--first-parent", "--parents", &range],
    )?;

    let mut merge_commits = Vec::new();
    let mut normal_commits = Vec::new();
    for line in rev_list_raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(sha) = parts.next() else {
            continue;
        };
        let parent_count = parts.count();
        if parent_count > 1 {
            merge_commits.push(sha.to_owned());
        } else {
            normal_commits.push(sha.to_owned());
        }
    }

    // Filter out pure upstream fast-forward commits reachable from `refs/remotes` in chunks of 256.
    let remote_imported = find_remote_imported_commits(scope.root, &normal_commits)?;
    let mut authored_commits: Vec<String> = normal_commits
        .into_iter()
        .filter(|sha| !remote_imported.contains(sha))
        .collect();
    // Always inspect merge commits with `--diff-merges=remerge` so clean merge imports emit zero
    // files while manual conflict resolutions emit only the resolved paths.
    authored_commits.extend(merge_commits);

    let mut authored_paths = BTreeSet::new();
    if authored_commits.is_empty() {
        return Ok(authored_paths);
    }

    for chunk in authored_commits.chunks(REMOTE_CHECK_CHUNK_SIZE) {
        let mut args: Vec<&str> = vec![
            "--no-ext-diff",
            "--no-textconv",
            "--no-relative",
            "--ignore-submodules=dirty",
            "--diff-merges=remerge",
            "--no-walk=unsorted",
            "--name-status",
            "--find-renames",
            "-z",
            "--pretty=format:",
        ];
        args.extend(chunk.iter().map(String::as_str));
        if let Some(prefix) = scope.ws_prefix {
            args.push("--");
            args.push(prefix);
        }
        let raw_bytes = git_output_bytes(scope.root, "log", &args)?;
        collect_name_status_z_paths(
            &raw_bytes,
            scope.ws_prefix.map(str::as_bytes),
            &mut authored_paths,
        );
    }

    Ok(authored_paths)
}

fn find_remote_imported_commits(
    workspace_dir: &Path,
    commits: &[String],
) -> Result<BTreeSet<String>, WorktreeError> {
    let mut imported = BTreeSet::new();
    if commits.is_empty() {
        return Ok(imported);
    }

    // Check whether any remote refs exist first to avoid unnecessary git invocations.
    let remotes = git_output(
        workspace_dir,
        "for-each-ref",
        &["--count=1", "--format=%(refname)", "refs/remotes"],
    )?;
    if remotes.trim().is_empty() {
        return Ok(imported);
    }

    for chunk in commits.chunks(REMOTE_CHECK_CHUNK_SIZE) {
        for sha in chunk {
            let out = git_output(
                workspace_dir,
                "for-each-ref",
                &[
                    "--count=1",
                    "--contains",
                    sha,
                    "--format=%(refname)",
                    "refs/remotes",
                ],
            )?;
            if !out.trim().is_empty() {
                imported.insert(sha.clone());
            }
        }
    }
    Ok(imported)
}

fn append_diff_filter_args(
    args: &mut Vec<std::ffi::OsString>,
    path_filter: Option<&BTreeSet<Vec<u8>>>,
    ws_prefix: Option<&str>,
) {
    if let Some(filter) = path_filter
        && !filter.is_empty()
    {
        args.push(std::ffi::OsString::from("--"));
        args.extend(filter.iter().map(|p| bytes_to_os_string(p)));
    } else if let Some(prefix) = ws_prefix {
        args.push(std::ffi::OsString::from("--"));
        args.push(std::ffi::OsString::from(prefix));
    }
}

// Hash full object IDs, modes and literal NUL-delimited paths independently of patch
// truncation, binary rendering and rename heuristics. Both sides of a rename participate.
fn diff_digest(
    scope: RepoScope<'_>,
    base_ref: &str,
    head_ref: &str,
    path_filter: Option<&BTreeSet<Vec<u8>>>,
) -> Result<String, WorktreeError> {
    let mut args: Vec<_> = [
        "--no-ext-diff",
        "--no-textconv",
        "--no-relative",
        "--ignore-submodules=dirty",
        "--raw",
        "--no-abbrev",
        "--no-renames",
        "-z",
        base_ref,
        head_ref,
    ]
    .into_iter()
    .map(std::ffi::OsString::from)
    .collect();
    append_diff_filter_args(&mut args, path_filter, scope.ws_prefix);
    Ok(sha256_hex(&git_output_bytes_os(scope.root, "diff", &args)?))
}

fn build_diff_response(
    scope: RepoScope<'_>,
    base_ref: &str,
    head_ref: &str,
    path_filter: Option<&BTreeSet<Vec<u8>>>,
    excluded_base_drift_files: Vec<String>,
    include_patch: bool,
    max_patch_bytes: usize,
) -> Result<DiffResponse, WorktreeError> {
    if let Some(filter) = path_filter
        && filter.is_empty()
    {
        return Ok(DiffResponse {
            base_ref: base_ref.to_owned(),
            head_ref: head_ref.to_owned(),
            diff_sha256: sha256_hex(b""),
            excluded_base_drift_files,
            files: Vec::new(),
            truncated: false,
            current_branch: None,
            pr_eligible: None,
            pr_ineligible_reason: None,
        });
    }

    let mut numstat_args: Vec<std::ffi::OsString> = [
        "--no-ext-diff",
        "--no-textconv",
        "--no-relative",
        "--ignore-submodules=dirty",
        "--numstat",
        "--find-renames",
        "-z",
        base_ref,
        head_ref,
    ]
    .into_iter()
    .map(std::ffi::OsString::from)
    .collect();
    let mut name_status_args: Vec<std::ffi::OsString> = [
        "--no-ext-diff",
        "--no-textconv",
        "--no-relative",
        "--ignore-submodules=dirty",
        "--name-status",
        "--find-renames",
        "-z",
        base_ref,
        head_ref,
    ]
    .into_iter()
    .map(std::ffi::OsString::from)
    .collect();
    append_diff_filter_args(&mut numstat_args, path_filter, scope.ws_prefix);
    append_diff_filter_args(&mut name_status_args, path_filter, scope.ws_prefix);

    let numstat_bytes = git_output_bytes_os(scope.root, "diff", &numstat_args)?;
    let status_bytes = git_output_bytes_os(scope.root, "diff", &name_status_args)?;

    let ws_prefix_bytes = scope.ws_prefix.map(str::as_bytes);
    let status_map = parse_name_status_z(&status_bytes);
    let mut parsed_files: Vec<ParsedDiffFile> = parse_numstat_z(&numstat_bytes, &status_map)
        .into_iter()
        .filter(|pf| path_in_workspace_bytes(&pf.raw_path, ws_prefix_bytes))
        .collect();

    let mut patch_bytes_used: usize = 0;
    let mut truncated = false;

    for pf in &mut parsed_files {
        if !include_patch || pf.file.status == DiffFileStatus::Binary {
            continue;
        }
        if patch_bytes_used >= max_patch_bytes {
            truncated = true;
            continue;
        }

        let patch_raw = fetch_file_patch(
            scope.root,
            base_ref,
            head_ref,
            &pf.raw_path,
            pf.raw_old_path.as_deref(),
        )?;
        pf.file.hunks = parse_hunks(&patch_raw);
        append_bounded_patch(
            &mut pf.file,
            patch_raw,
            max_patch_bytes,
            &mut patch_bytes_used,
            &mut truncated,
        );
    }

    Ok(DiffResponse {
        base_ref: base_ref.to_owned(),
        head_ref: head_ref.to_owned(),
        diff_sha256: diff_digest(scope, base_ref, head_ref, path_filter)?,
        excluded_base_drift_files,
        files: parsed_files.into_iter().map(|pf| pf.file).collect(),
        truncated,
        current_branch: None,
        pr_eligible: None,
        pr_ineligible_reason: None,
    })
}

fn fetch_file_patch(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
    raw_path: &[u8],
    raw_old_path: Option<&[u8]>,
) -> Result<String, WorktreeError> {
    // Always run repo-relative per-file patch commands from `repo_root` with `--literal-pathspecs`
    // and raw OS path bytes so subdirectory workspaces and non-UTF-8/non-ASCII renames resolve
    // accurately without lossy conversion or double-prefixing.
    let mut patch_args: Vec<std::ffi::OsString> = [
        "--no-ext-diff",
        "--no-textconv",
        "--no-relative",
        "--ignore-submodules=dirty",
        "--find-renames",
        "-U3",
        base_ref,
        head_ref,
        "--",
    ]
    .into_iter()
    .map(std::ffi::OsString::from)
    .collect();
    patch_args.push(bytes_to_os_string(raw_path));
    if let Some(old_p) = raw_old_path {
        patch_args.push(bytes_to_os_string(old_p));
    }
    let bytes = git_output_bytes_os(repo_root, "diff", &patch_args)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn append_bounded_patch(
    file: &mut DiffFile,
    patch_raw: String,
    max_patch_bytes: usize,
    patch_bytes_used: &mut usize,
    truncated: &mut bool,
) {
    if patch_bytes_used.saturating_add(patch_raw.len()) > max_patch_bytes {
        *truncated = true;
        let remaining = max_patch_bytes.saturating_sub(*patch_bytes_used);
        if remaining > 0 {
            let mut end = remaining.min(patch_raw.len());
            while end > 0 && !patch_raw.is_char_boundary(end) {
                end -= 1;
            }
            file.patch = Some(patch_raw[..end].to_owned());
            *patch_bytes_used = max_patch_bytes;
        }
    } else {
        *patch_bytes_used = patch_bytes_used.saturating_add(patch_raw.len());
        file.patch = Some(patch_raw);
    }
}

fn snapshot_working_tree(
    workspace_dir: &Path,
    head_sha: Option<&str>,
) -> Result<String, WorktreeError> {
    snapshot_working_tree_with_staged(workspace_dir, head_sha, false)
}

fn snapshot_working_tree_with_staged(
    workspace_dir: &Path,
    head_sha: Option<&str>,
    preserve_staged: bool,
) -> Result<String, WorktreeError> {
    let repo_root = ensure_git_repo_root(workspace_dir)?;
    let temp_dir = tempfile::tempdir()?;
    let temp_index = temp_dir.path().join("oap.index");

    snapshot_paths(
        workspace_dir,
        &repo_root,
        head_sha,
        &temp_index,
        None,
        preserve_staged,
    )
}

fn copy_preserving_mtime(src: &Path, dst: &Path) -> Result<(), WorktreeError> {
    let mut src_file = std::fs::File::open(src)?;
    let mtime = src_file.metadata()?.modified()?;
    let mut dst_file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)?;
    std::io::copy(&mut src_file, &mut dst_file)?;
    dst_file.set_times(std::fs::FileTimes::new().set_modified(mtime))?;
    Ok(())
}

fn seed_candidate_index(
    workspace_dir: &Path,
    head_sha: Option<&str>,
    temp_index: &Path,
    object_dirs: Option<(&Path, &Path)>,
    preserve_staged: bool,
) -> Result<(), WorktreeError> {
    if preserve_staged {
        let raw_dir = git_output_bytes(workspace_dir, "rev-parse", &["--absolute-git-dir"])?;
        let git_dir = bytes_to_path_buf(raw_dir.strip_suffix(b"\n").unwrap_or(&raw_dir));
        let real_index = git_dir.join("index");
        if real_index.try_exists()? {
            copy_preserving_mtime(&real_index, temp_index)?;
            return Ok(());
        }
    }
    if let Some(head) = head_sha {
        let mut cmd = git_cmd(workspace_dir)?;
        cmd.env("GIT_INDEX_FILE", temp_index);
        if let Some((temp_objects, real_objects_dir)) = object_dirs {
            cmd.env("GIT_OBJECT_DIRECTORY", temp_objects)
                .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", real_objects_dir);
        }
        let out = cmd.args(["read-tree", head]).output()?;
        if !out.status.success() {
            return Err(git_failed("read-tree", &out.stderr));
        }
    }
    Ok(())
}

fn snapshot_paths(
    workspace_dir: &Path,
    repo_root: &Path,
    head_sha: Option<&str>,
    temp_index: &Path,
    paths: Option<&CommitPaths>,
    preserve_staged: bool,
) -> Result<String, WorktreeError> {
    seed_candidate_index(
        workspace_dir,
        head_sha,
        temp_index,
        None,
        preserve_staged && paths.is_none(),
    )?;

    stage_candidate_paths(
        workspace_dir,
        repo_root,
        temp_index,
        None,
        paths,
        preserve_staged,
    )?;

    let tree_out = git_cmd(workspace_dir)?
        .env("GIT_INDEX_FILE", temp_index)
        .args(["write-tree"])
        .output()?;
    if !tree_out.status.success() {
        return Err(git_failed("write-tree", &tree_out.stderr));
    }

    Ok(String::from_utf8_lossy(&tree_out.stdout).trim().to_owned())
}

fn list_changed_paths(
    scope: RepoScope<'_>,
    from_ref: &str,
    to_ref: &str,
) -> Result<BTreeSet<Vec<u8>>, WorktreeError> {
    let mut args = vec![
        "--no-ext-diff",
        "--no-textconv",
        "--no-relative",
        "--ignore-submodules=dirty",
        "--name-status",
        "--find-renames",
        "-z",
        from_ref,
        to_ref,
    ];
    if let Some(prefix) = scope.ws_prefix {
        args.push("--");
        args.push(prefix);
    }
    let raw_bytes = git_output_bytes(scope.root, "diff", &args)?;
    let mut paths = BTreeSet::new();
    collect_name_status_z_paths(&raw_bytes, scope.ws_prefix.map(str::as_bytes), &mut paths);
    Ok(paths)
}

/// Parses NUL-delimited `--name-status --find-renames -z` output strictly on `\0` (preserving raw
/// path bytes and never stripping `\n` from filenames) and inserts both source and destination
/// paths for rename/copy (`R`/`C`) entries so downstream diff path filters preserve rename detection.
fn collect_name_status_z_paths(raw: &[u8], ws_prefix: Option<&[u8]>, out: &mut BTreeSet<Vec<u8>>) {
    let mut tokens = raw.split(|&b| b == 0);
    while let Some(code_bytes) = tokens.next() {
        if code_bytes.is_empty() {
            continue;
        }
        if code_bytes.starts_with(b"R") || code_bytes.starts_with(b"C") {
            let Some(old_bytes) = tokens.next() else {
                break;
            };
            let Some(new_bytes) = tokens.next() else {
                break;
            };
            if !old_bytes.is_empty() && path_in_workspace_bytes(old_bytes, ws_prefix) {
                out.insert(old_bytes.to_vec());
            }
            if !new_bytes.is_empty() && path_in_workspace_bytes(new_bytes, ws_prefix) {
                out.insert(new_bytes.to_vec());
            }
        } else {
            let Some(path_bytes) = tokens.next() else {
                break;
            };
            if !path_bytes.is_empty() && path_in_workspace_bytes(path_bytes, ws_prefix) {
                out.insert(path_bytes.to_vec());
            }
        }
    }
}

fn detect_branch_base(workspace_dir: &Path, head_or_empty: &str) -> Result<String, WorktreeError> {
    for candidate in [
        "refs/remotes/origin/HEAD",
        "origin/main",
        "origin/master",
        "main",
        "master",
    ] {
        let out = git_cmd(workspace_dir)?
            .args(["merge-base", "HEAD", candidate])
            .output()?;
        if out.status.success() {
            let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !sha.is_empty() {
                return Ok(sha);
            }
        }
    }
    let prev = git_cmd(workspace_dir)?
        .args(["rev-parse", "--verify", "--quiet", "HEAD~1"])
        .output()?;
    if prev.status.success() {
        let sha = String::from_utf8_lossy(&prev.stdout).trim().to_owned();
        if !sha.is_empty() {
            return Ok(sha);
        }
    }
    Ok(head_or_empty.to_owned())
}

fn detect_default_branch(repo_root: &Path) -> Result<Option<String>, WorktreeError> {
    let out = git_cmd(repo_root)?
        .args(["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"])
        .output()?;
    if out.status.success() {
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if let Some(branch) = raw.strip_prefix("refs/remotes/origin/")
            && !branch.is_empty()
            && resolve_rev(repo_root, &format!("refs/remotes/origin/{branch}")).is_ok()
        {
            return Ok(Some(branch.to_owned()));
        }
    }
    for candidate in ["main", "master"] {
        if branch_exists(repo_root, candidate)? {
            return Ok(Some(candidate.to_owned()));
        }
    }
    Ok(None)
}

fn has_origin_remote(repo_root: &Path) -> Result<bool, WorktreeError> {
    let out = git_cmd(repo_root)?
        .args(["remote", "get-url", "origin"])
        .output()?;
    Ok(out.status.success())
}

fn evaluate_pr_eligibility(
    branch: Option<&str>,
    default_branch: Option<&str>,
    has_origin: bool,
    head_ref: &str,
    base_ref: &str,
) -> (bool, Option<String>) {
    let Some(branch) = branch else {
        return (
            false,
            Some("Detached HEAD — switch to a feature branch to open a PR.".to_owned()),
        );
    };
    if !has_origin {
        return (
            false,
            Some("Configure an origin remote to open a PR.".to_owned()),
        );
    }
    let is_default =
        default_branch.map_or_else(|| matches!(branch, "main" | "master"), |def| branch == def);
    if is_default {
        return (
            false,
            Some("On default branch — switch to a feature branch to open a PR.".to_owned()),
        );
    }
    if head_ref == base_ref {
        return (false, Some("No commits to open a PR with yet.".to_owned()));
    }
    (true, None)
}

pub(crate) fn resolve_rev(workspace_dir: &Path, rev: &str) -> Result<String, WorktreeError> {
    let out = git_output(workspace_dir, "rev-parse", &["--verify", rev])?;
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return Err(WorktreeError::InvalidRef("unable to resolve revision"));
    }
    Ok(trimmed.to_owned())
}

fn branch_exists(repo_root: &Path, branch: &str) -> Result<bool, WorktreeError> {
    let full_ref = format!("refs/heads/{branch}");
    let status = git_cmd(repo_root)?
        .args(["show-ref", "--verify", "--quiet", &full_ref])
        .status()?;
    Ok(status.success())
}

pub(crate) fn is_ancestor(
    repo_root: &Path,
    ancestor: &str,
    descendant: &str,
) -> Result<bool, WorktreeError> {
    let status = git_cmd(repo_root)?
        .args(["merge-base", "--is-ancestor", ancestor, descendant])
        .status()?;
    Ok(status.success())
}

fn git_config_non_empty(dir: &Path, key: &str) -> bool {
    git_base_cmd(dir)
        .args(["config", "--get", key])
        .output()
        .is_ok_and(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
}

pub(crate) fn apply_commit_identity_fallbacks(workspace_dir: &Path, cmd: &mut Command) {
    if !git_config_non_empty(workspace_dir, "user.name") {
        cmd.args(["-c", "user.name=OAP Operator"]);
    }
    if !git_config_non_empty(workspace_dir, "user.email") {
        cmd.args(["-c", "user.email=oap@local"]);
    }
}

pub(crate) fn ensure_git_repo_root(dir: &Path) -> Result<PathBuf, WorktreeError> {
    match probe_git_repo_internal(dir)? {
        Some(root) => Ok(root),
        None => Err(WorktreeError::NotGitRepository),
    }
}

fn ensure_git_repo(dir: &Path) -> Result<(), WorktreeError> {
    let _ = ensure_git_repo_root(dir)?;
    Ok(())
}

/// Low-level host Git command builder: unconditionally passes `--no-replace-objects` and
/// `--literal-pathspecs`, disables repository hooks, fsmonitor, `ext::` protocol helpers,
/// auto-maintenance/GC, path quoting, `push.followTags`, and `push.recurseSubmodules`, and strips
/// `OAP_AUTH_TOKEN` from every child process.
///
/// Only [`git_cmd`], [`probe_git_repo_internal`], [`reject_repo_local_exec_config`],
/// [`git_config_non_empty`], [`cleanup_tainted_worktree_best_effort`], and checkpoint error
/// rollback call this directly so config validation never recurses.
fn git_base_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        .env_remove("OAP_AUTH_TOKEN")
        .env("GIT_ALLOW_PROTOCOL", "file:git:http:https:ssh")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_GRAFT_FILE", "/dev/null")
        .env("GIT_SHALLOW_FILE", "/dev/null")
        .args([
            "--no-replace-objects",
            "--literal-pathspecs",
            "-c",
            "advice.graftFileDeprecated=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.commitGraph=false",
            "-c",
            "pack.useBitmaps=false",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
            "-c",
            "push.followTags=false",
            "-c",
            "push.recurseSubmodules=no",
            "-c",
            "push.pushOption=",
        ]);
    cmd
}

/// Fails closed when repository-local (`local`) or worktree-local (`worktree`) Git configuration —
/// including files pulled in via `[include]` / `[includeIf]` or `extensions.worktreeConfig` —
/// defines executable hook/filter/ssh/askpass/credential/gpg/merge/diff commands or signing
/// overrides. Operator `global` and `system` settings remain untouched.
fn reject_repo_local_exec_config(dir: &Path) -> Result<(), WorktreeError> {
    let out = git_base_cmd(dir)
        .args(["config", "--list", "--show-scope", "--includes", "-z"])
        .output()?;
    if !out.status.success() {
        return Err(git_failed("config", &out.stderr));
    }

    let mut parts = out.stdout.split(|&b| b == 0);
    while let Some(scope_bytes) = parts.next() {
        if scope_bytes.is_empty() {
            continue;
        }
        let Some(entry_bytes) = parts.next() else {
            return Err(WorktreeError::UnsafeGitConfig(
                "malformed git config --list --show-scope output",
            ));
        };
        let scope = String::from_utf8_lossy(scope_bytes);
        if scope != "local" && scope != "worktree" {
            continue;
        }
        let key_bytes = entry_bytes
            .split(|&b| b == b'\n')
            .next()
            .unwrap_or(entry_bytes);
        let key = String::from_utf8_lossy(key_bytes).to_ascii_lowercase();
        if is_disallowed_repo_config_key(&key) {
            return Err(WorktreeError::UnsafeGitConfig(UNSAFE_LOCAL_CONFIG_MSG));
        }
    }
    Ok(())
}

/// Matches disallowed executable or signing override keys (already normalized to ASCII lowercase).
///
/// Intentionally permits `core.hookspath` because legitimate repos set it and `git_base_cmd`
/// unconditionally neutralizes it with `-c core.hooksPath=/dev/null`.
fn is_disallowed_repo_config_key(key: &str) -> bool {
    if matches!(
        key,
        "core.sshcommand"
            | "core.askpass"
            | "core.gitproxy"
            | "core.alternaterefscommand"
            | "credential.helper"
            | "gpg.program"
            | "gpg.ssh.defaultkeycommand"
            | "commit.gpgsign"
            | "tag.gpgsign"
            | "diff.external"
            | "gc.recentobjectshook"
    ) {
        return true;
    }
    if key.starts_with("alias.") || key.starts_with("protocol.") {
        return true;
    }
    if let Some(rest) = key.strip_prefix("url.")
        && let Some((name, leaf)) = rest.rsplit_once('.')
        && !name.is_empty()
        && matches!(leaf, "insteadof" | "pushinsteadof")
    {
        return true;
    }
    if let Some(rest) = key.strip_prefix("http.") {
        let leaf = rest.rsplit_once('.').map_or(rest, |(_, leaf)| leaf);
        if !matches!(
            leaf,
            "postbuffer" | "lowspeedlimit" | "lowspeedtime" | "maxrequests" | "version"
        ) {
            return true;
        }
    }
    if let Some(rest) = key.strip_prefix("hook.")
        && let Some((name, leaf)) = rest.rsplit_once('.')
        && !name.is_empty()
        && matches!(leaf, "command" | "exec")
    {
        return true;
    }
    if let Some(rest) = key.strip_prefix("filter.")
        && let Some((name, leaf)) = rest.rsplit_once('.')
        && !name.is_empty()
        && matches!(leaf, "clean" | "smudge" | "process")
    {
        return true;
    }
    if let Some(rest) = key.strip_prefix("credential.")
        && let Some((url, leaf)) = rest.rsplit_once('.')
        && !url.is_empty()
        && leaf == "helper"
    {
        return true;
    }
    if let Some(rest) = key.strip_prefix("gpg.")
        && let Some((fmt, leaf)) = rest.rsplit_once('.')
        && !fmt.is_empty()
        && leaf == "program"
    {
        return true;
    }
    if let Some(rest) = key.strip_prefix("merge.")
        && let Some((name, leaf)) = rest.rsplit_once('.')
        && !name.is_empty()
        && leaf == "driver"
    {
        return true;
    }
    if let Some(rest) = key.strip_prefix("diff.")
        && let Some((name, leaf)) = rest.rsplit_once('.')
        && !name.is_empty()
        && matches!(leaf, "command" | "textconv")
    {
        return true;
    }
    if let Some(rest) = key.strip_prefix("remote.")
        && let Some((name, leaf)) = rest.rsplit_once('.')
        && !name.is_empty()
        && matches!(
            leaf,
            "receivepack" | "uploadpack" | "proxy" | "proxyauthmethod" | "vcs" | "promisor"
        )
    {
        return true;
    }
    false
}

/// Centralized host Git command builder guarded by [`reject_repo_local_exec_config`].
pub(crate) fn git_cmd(dir: &Path) -> Result<Command, WorktreeError> {
    reject_repo_local_exec_config(dir)?;
    Ok(git_base_cmd(dir))
}

/// Hardened `gh` CLI builder stripping `OAP_AUTH_TOKEN` and propagating Git's safe config
/// overrides via `GIT_CONFIG_*` environment variables so nested `git` invocations stay locked down.
fn gh_cmd(dir: Option<&Path>) -> Command {
    let mut cmd = Command::new("gh");
    if let Some(d) = dir {
        cmd.current_dir(d);
    }
    cmd.env_remove("OAP_AUTH_TOKEN")
        .env("GIT_ALLOW_PROTOCOL", "file:git:http:https:ssh")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_GRAFT_FILE", "/dev/null")
        .env("GIT_SHALLOW_FILE", "/dev/null")
        .env("GIT_CONFIG_COUNT", "10")
        .env("GIT_CONFIG_KEY_0", "core.hooksPath")
        .env("GIT_CONFIG_VALUE_0", "/dev/null")
        .env("GIT_CONFIG_KEY_1", "core.fsmonitor")
        .env("GIT_CONFIG_VALUE_1", "false")
        .env("GIT_CONFIG_KEY_2", "protocol.ext.allow")
        .env("GIT_CONFIG_VALUE_2", "never")
        .env("GIT_CONFIG_KEY_3", "push.followTags")
        .env("GIT_CONFIG_VALUE_3", "false")
        .env("GIT_CONFIG_KEY_4", "push.recurseSubmodules")
        .env("GIT_CONFIG_VALUE_4", "no")
        .env("GIT_CONFIG_KEY_5", "push.pushOption")
        .env("GIT_CONFIG_VALUE_5", "")
        .env("GIT_CONFIG_KEY_6", "core.commitGraph")
        .env("GIT_CONFIG_VALUE_6", "false")
        .env("GIT_CONFIG_KEY_7", "pack.useBitmaps")
        .env("GIT_CONFIG_VALUE_7", "false")
        .env("GIT_CONFIG_KEY_8", "advice.graftFileDeprecated")
        .env("GIT_CONFIG_VALUE_8", "false")
        .env("GIT_CONFIG_KEY_9", "diff.mnemonicPrefix")
        .env("GIT_CONFIG_VALUE_9", "false");
    cmd
}

fn git_output_bytes_os(
    dir: &Path,
    subcommand: &'static str,
    args: &[std::ffi::OsString],
) -> Result<Vec<u8>, WorktreeError> {
    let mut cmd = git_cmd(dir)?;
    cmd.arg(subcommand).args(args);
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(git_failed(subcommand, &out.stderr));
    }
    Ok(out.stdout)
}

pub(crate) fn git_output_bytes(
    dir: &Path,
    subcommand: &'static str,
    args: &[&str],
) -> Result<Vec<u8>, WorktreeError> {
    let mut cmd = git_cmd(dir)?;
    cmd.arg(subcommand).args(args);
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(git_failed(subcommand, &out.stderr));
    }
    Ok(out.stdout)
}

pub(crate) fn git_output(
    dir: &Path,
    subcommand: &'static str,
    args: &[&str],
) -> Result<String, WorktreeError> {
    let bytes = git_output_bytes(dir, subcommand, args)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn git_nul_raw_paths(
    dir: &Path,
    subcommand: &'static str,
    args: &[&str],
) -> Result<Vec<Vec<u8>>, WorktreeError> {
    let bytes = git_output_bytes(dir, subcommand, args)?;
    Ok(bytes
        .split(|&b| b == 0)
        .filter(|tok| !tok.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

struct DiffRawEntry {
    status: String,
    dst_mode: String,
    dst_oid: String,
    raw_path: Vec<u8>,
}

fn validate_non_zero_oid(oid: &str) -> Result<(), WorktreeError> {
    if (oid.len() == 40 || oid.len() == 64)
        && oid.bytes().all(|b| b.is_ascii_hexdigit())
        && oid.bytes().any(|b| b != b'0')
    {
        Ok(())
    } else {
        Err(WorktreeError::InvalidRef(
            "expected non-zero 40- or 64-character hex Git object ID",
        ))
    }
}

/// Parses NUL-delimited `git diff --raw -z` / `git diff-tree --raw -z` output into
/// [`DiffRawEntry`] values, preserving non-UTF-8 path bytes and consuming both source and
/// destination path tokens for `R`/`C` statuses. Does not reject all-zero `dst_oid` because
/// working-tree `git diff --raw` emits all-zero OIDs for unstaged entries.
fn parse_diff_raw_z(raw: &[u8]) -> Result<Vec<DiffRawEntry>, WorktreeError> {
    let mut entries = Vec::new();
    let mut tokens = raw.split(|&b| b == 0);
    while let Some(meta_bytes) = tokens.next() {
        if meta_bytes.is_empty() {
            continue;
        }
        let meta = String::from_utf8_lossy(meta_bytes);
        let mut fields = meta.split_whitespace();
        let Some(src_mode) = fields.next() else {
            return Err(WorktreeError::GitCommandFailed {
                command: "diff-raw",
                detail: "malformed raw diff header (missing src mode)".to_owned(),
            });
        };
        let Some(dst_mode) = fields.next() else {
            return Err(WorktreeError::GitCommandFailed {
                command: "diff-raw",
                detail: "malformed raw diff header (missing dst mode)".to_owned(),
            });
        };
        let Some(_src_oid) = fields.next() else {
            return Err(WorktreeError::GitCommandFailed {
                command: "diff-raw",
                detail: "malformed raw diff header (missing src oid)".to_owned(),
            });
        };
        let Some(dst_oid) = fields.next() else {
            return Err(WorktreeError::GitCommandFailed {
                command: "diff-raw",
                detail: "malformed raw diff header (missing dst oid)".to_owned(),
            });
        };
        let Some(status) = fields.next() else {
            return Err(WorktreeError::GitCommandFailed {
                command: "diff-raw",
                detail: "malformed raw diff header (missing status)".to_owned(),
            });
        };
        if !src_mode.starts_with(':') {
            return Err(WorktreeError::GitCommandFailed {
                command: "diff-raw",
                detail: "malformed raw diff header (expected ':' prefix)".to_owned(),
            });
        }
        let raw_path = if status.starts_with('R') || status.starts_with('C') {
            let Some(_src_path) = tokens.next() else {
                return Err(WorktreeError::GitCommandFailed {
                    command: "diff-raw",
                    detail: "truncated raw diff rename/copy source path".to_owned(),
                });
            };
            let Some(dst_path) = tokens.next() else {
                return Err(WorktreeError::GitCommandFailed {
                    command: "diff-raw",
                    detail: "truncated raw diff rename/copy destination path".to_owned(),
                });
            };
            dst_path.to_vec()
        } else {
            let Some(path) = tokens.next() else {
                return Err(WorktreeError::GitCommandFailed {
                    command: "diff-raw",
                    detail: "truncated raw diff path".to_owned(),
                });
            };
            path.to_vec()
        };
        entries.push(DiffRawEntry {
            status: status.to_owned(),
            dst_mode: dst_mode.to_owned(),
            dst_oid: dst_oid.to_owned(),
            raw_path,
        });
    }
    Ok(entries)
}

pub(crate) fn bytes_to_os_string(bytes: &[u8]) -> std::ffi::OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(bytes.to_vec())
    }
    #[cfg(not(unix))]
    {
        std::ffi::OsString::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

pub(crate) fn bytes_to_path_buf(bytes: &[u8]) -> PathBuf {
    PathBuf::from(bytes_to_os_string(bytes))
}

fn ensure_no_parent_symlink_escape(
    workspace_dir: &Path,
    ws_canon: &Path,
    rel: &str,
) -> Result<(), WorktreeError> {
    let mut cur = workspace_dir.to_path_buf();
    let components: Vec<_> = Path::new(rel).components().collect();
    if components.len() <= 1 {
        return Ok(());
    }
    for comp in &components[..components.len() - 1] {
        cur.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            let _ = ensure_symlink_inside_workspace(ws_canon, &cur)?;
        }
    }
    Ok(())
}

fn real_index_entry_mode(workspace_dir: &Path, rel: &str) -> Result<Option<String>, WorktreeError> {
    let raw = git_output_bytes(workspace_dir, "ls-files", &["--stage", "-z", "--", rel])?;
    for record in raw.split(|&b| b == 0) {
        let Some(tab) = record.iter().position(|&b| b == b'\t') else {
            continue;
        };
        if &record[tab + 1..] == rel.as_bytes()
            && let Some(mode) = record[..tab].split(|&b| b == b' ').next()
        {
            return Ok(Some(String::from_utf8_lossy(mode).into_owned()));
        }
    }
    Ok(None)
}

fn is_in_real_index(workspace_dir: &Path, rel: &str) -> Result<bool, WorktreeError> {
    Ok(real_index_entry_mode(workspace_dir, rel)?.is_some())
}

fn is_staged_file_deletion(
    workspace_dir: &Path,
    repo_root: &Path,
    rel: &str,
) -> Result<bool, WorktreeError> {
    let expected = match workspace_rel_prefix(repo_root, workspace_dir) {
        Some(prefix) => format!("{prefix}/{rel}"),
        None => rel.to_owned(),
    };
    let staged_del = git_output_bytes(
        workspace_dir,
        "diff",
        &[
            "--no-ext-diff",
            "--no-textconv",
            "--no-relative",
            "--ignore-submodules=dirty",
            "--cached",
            "--no-renames",
            "--name-only",
            "--diff-filter=D",
            "-z",
            "--",
            rel,
        ],
    )?;
    Ok(staged_del
        .split(|&b| b == 0)
        .any(|entry| entry == expected.as_bytes()))
}

fn is_tracked_or_staged_deletion(
    workspace_dir: &Path,
    repo_root: &Path,
    rel: &str,
) -> Result<bool, WorktreeError> {
    Ok(is_in_real_index(workspace_dir, rel)?
        || is_staged_file_deletion(workspace_dir, repo_root, rel)?)
}

fn empty_tree_sha(repo_root: &Path) -> Result<String, WorktreeError> {
    let child = git_cmd(repo_root)?
        .args(["hash-object", "-t", "tree", "--stdin"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(git_failed("hash-object", &out.stderr));
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    validate_commit_sha(&sha)?;
    Ok(sha)
}

fn read_git_object_bytes(
    repo_root: &Path,
    object_type: &str,
    oid: &str,
    object_env: Option<(&Path, &Path)>,
) -> Result<Vec<u8>, WorktreeError> {
    let mut cmd = git_cmd(repo_root)?;
    if let Some((obj_dir, alt_dir)) = object_env {
        cmd.env("GIT_OBJECT_DIRECTORY", obj_dir)
            .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", alt_dir);
    }
    let out = cmd.args(["cat-file", object_type, oid]).output()?;
    if !out.status.success() {
        return Err(git_failed("cat-file", &out.stderr));
    }
    Ok(out.stdout)
}

enum PathStep {
    Root(std::ffi::OsString),
    ParentDir,
    Normal(std::ffi::OsString),
    EndHop,
}

fn push_target_steps_front(target: &Path, queue: &mut VecDeque<PathStep>) {
    let mut steps = Vec::new();
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => {
                steps.push(PathStep::Root(comp.as_os_str().to_os_string()));
            }
            Component::ParentDir => steps.push(PathStep::ParentDir),
            Component::Normal(seg) => steps.push(PathStep::Normal(seg.to_os_string())),
        }
    }
    for step in steps.into_iter().rev() {
        queue.push_front(step);
    }
}

fn step_normal_symlink_segment(
    ws_canon: &Path,
    seg: &OsStr,
    cur: &mut PathBuf,
    in_abs_descent: &mut bool,
    hops: &mut usize,
    queue: &mut VecDeque<PathStep>,
) -> Result<(), WorktreeError> {
    cur.push(seg);
    match std::fs::symlink_metadata(cur.as_path()) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if !cur.starts_with(ws_canon) {
                return Err(WorktreeError::InvalidPath(
                    "symlink target resolves outside workspace",
                ));
            }
            *hops += 1;
            if *hops > MAX_SYMLINK_HOPS {
                return Err(WorktreeError::InvalidPath("symlink nesting depth exceeded"));
            }
            let nested_target = std::fs::read_link(cur.as_path())?;
            cur.pop();
            if nested_target.is_absolute() {
                cur.clear();
                *in_abs_descent = true;
            } else {
                *in_abs_descent = false;
            }
            queue.push_front(PathStep::EndHop);
            push_target_steps_front(&nested_target, queue);
            Ok(())
        }
        Ok(_) => {
            if cur.starts_with(ws_canon) {
                *in_abs_descent = false;
            } else if !(*in_abs_descent && ws_canon.starts_with(cur.as_path())) {
                return Err(WorktreeError::InvalidPath(
                    "symlink target resolves outside workspace",
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if !cur.starts_with(ws_canon) {
                return Err(WorktreeError::InvalidPath(
                    "symlink target resolves outside workspace",
                ));
            }
            *in_abs_descent = false;
            Ok(())
        }
        Err(_) => Err(WorktreeError::InvalidPath(
            "symlink target cannot be verified inside workspace",
        )),
    }
}

fn ensure_symlink_target_inside_workspace(
    ws_canon: &Path,
    link_path: &Path,
    target: &Path,
) -> Result<(), WorktreeError> {
    let mut in_abs_descent = target.is_absolute();
    let mut cur = if in_abs_descent {
        PathBuf::new()
    } else {
        let parent = link_path.parent().ok_or(WorktreeError::InvalidPath(
            "symlink parent cannot be resolved",
        ))?;
        let parent_canon = parent.canonicalize().map_err(|_| {
            WorktreeError::InvalidPath("symlink target cannot be verified inside workspace")
        })?;
        if !parent_canon.starts_with(ws_canon) {
            return Err(WorktreeError::InvalidPath(
                "symlink target resolves outside workspace",
            ));
        }
        parent_canon
    };

    let mut hops = 1usize;
    let mut queue = VecDeque::new();
    push_target_steps_front(target, &mut queue);

    while let Some(step) = queue.pop_front() {
        match step {
            PathStep::Root(root) => {
                cur.push(root);
                in_abs_descent = true;
            }
            PathStep::EndHop => {
                if !cur.starts_with(ws_canon) {
                    return Err(WorktreeError::InvalidPath(
                        "symlink target resolves outside workspace",
                    ));
                }
                in_abs_descent = false;
            }
            PathStep::ParentDir => {
                if !cur.pop() || !cur.starts_with(ws_canon) {
                    return Err(WorktreeError::InvalidPath(
                        "symlink target resolves outside workspace",
                    ));
                }
                in_abs_descent = false;
            }
            PathStep::Normal(seg) => {
                step_normal_symlink_segment(
                    ws_canon,
                    &seg,
                    &mut cur,
                    &mut in_abs_descent,
                    &mut hops,
                    &mut queue,
                )?;
            }
        }
    }
    if !cur.starts_with(ws_canon) {
        return Err(WorktreeError::InvalidPath(
            "symlink target resolves outside workspace",
        ));
    }
    Ok(())
}

fn ensure_symlink_inside_workspace(ws_canon: &Path, path: &Path) -> Result<PathBuf, WorktreeError> {
    let target = std::fs::read_link(path)?;
    ensure_symlink_target_inside_workspace(ws_canon, path, &target)?;
    Ok(target)
}

fn scan_symlink_entry(
    ws_canon: &Path,
    label: &str,
    path: &Path,
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    let target = ensure_symlink_inside_workspace(ws_canon, path)?;
    #[cfg(unix)]
    let target_bytes = {
        use std::os::unix::ffi::OsStrExt;
        target.as_os_str().as_bytes().to_vec()
    };
    #[cfg(not(unix))]
    let target_bytes = target.to_string_lossy().into_owned().into_bytes();
    scan(label, &target_bytes).map_err(WorktreeError::ContentBlocked)
}

fn scan_directory_recursive(
    ws_canon: &Path,
    dir_path: &Path,
    rel_prefix: &str,
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    let dir_canon = dir_path.canonicalize()?;
    if !dir_canon.starts_with(ws_canon) {
        return Err(WorktreeError::InvalidPath(
            "directory resolves outside workspace",
        ));
    }

    let mut entries: Vec<std::fs::DirEntry> = Vec::new();
    for entry in std::fs::read_dir(dir_path)? {
        entries.push(entry?);
    }
    entries.sort_by_key(std::fs::DirEntry::file_name);

    let trimmed_prefix = rel_prefix.trim_end_matches('/');
    for entry in entries {
        let name = entry.file_name();
        if name == OsStr::new(".git") {
            continue;
        }
        let name_lossy = name.to_string_lossy();
        let child_label = if trimmed_prefix.is_empty() || trimmed_prefix == "." {
            name_lossy.into_owned()
        } else {
            format!("{trimmed_prefix}/{name_lossy}")
        };
        let child_path = entry.path();
        let child_meta = std::fs::symlink_metadata(&child_path)?;
        if child_meta.file_type().is_symlink() {
            scan_symlink_entry(ws_canon, &child_label, &child_path, scan)?;
        } else if child_meta.is_dir() {
            if is_verified_linked_worktree_dir(&child_path) {
                continue;
            }
            scan_directory_recursive(ws_canon, &child_path, &child_label, scan)?;
        } else if child_meta.is_file() {
            let file = std::fs::File::open(&child_path)?;
            stream_reader_to_scan(&child_label, file, scan)?;
        } else {
            scan(&child_label, b"").map_err(WorktreeError::ContentBlocked)?;
        }
    }
    Ok(())
}

fn scan_filesystem_entry(
    ws_canon: &Path,
    label: &str,
    path: &Path,
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return scan_symlink_entry(ws_canon, label, path, scan);
    }
    if meta.is_dir() {
        return scan_directory_recursive(ws_canon, path, label, scan);
    }
    if meta.is_file() {
        let canonical = path.canonicalize()?;
        if !canonical.starts_with(ws_canon) {
            return Err(WorktreeError::InvalidPath(
                "path resolves outside workspace",
            ));
        }
        let file = std::fs::File::open(path)?;
        return stream_reader_to_scan(label, file, scan);
    }
    scan(label, b"").map_err(WorktreeError::ContentBlocked)
}

fn stream_git_object(
    repo_root: &Path,
    object_type: &str,
    oid: &str,
    label: &str,
    object_env: Option<(&Path, &Path)>,
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    let mut cmd = git_cmd(repo_root)?;
    if let Some((obj_dir, alt_dir)) = object_env {
        cmd.env("GIT_OBJECT_DIRECTORY", obj_dir)
            .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", alt_dir);
    }
    let mut child = cmd
        .args(["cat-file", object_type, oid])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(WorktreeError::GitCommandFailed {
            command: "cat-file",
            detail: "failed to capture git cat-file stdout".to_owned(),
        });
    };

    let scan_res = stream_reader_to_scan(label, stdout, scan);
    if scan_res.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return scan_res;
    }

    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(git_failed("cat-file", &out.stderr));
    }
    Ok(())
}

fn stream_reader_to_scan<R: Read>(
    label: &str,
    mut reader: R,
    scan: &mut impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), WorktreeError> {
    let mut buf = vec![0u8; SCAN_OVERLAP_BYTES + SCAN_CHUNK_BYTES];
    let mut carry = 0usize;
    let mut saw_any = false;

    loop {
        let n = reader.read(&mut buf[carry..])?;
        if n == 0 {
            if !saw_any {
                scan(label, &buf[..carry]).map_err(WorktreeError::ContentBlocked)?;
            }
            break;
        }
        saw_any = true;
        let total = carry + n;
        scan(label, &buf[..total]).map_err(WorktreeError::ContentBlocked)?;
        if total > SCAN_OVERLAP_BYTES {
            buf.copy_within(total - SCAN_OVERLAP_BYTES..total, 0);
            carry = SCAN_OVERLAP_BYTES;
        } else {
            carry = total;
        }
    }
    Ok(())
}

fn git_run(dir: &Path, label: &'static str, args: &[&str]) -> Result<(), WorktreeError> {
    let out = git_cmd(dir)?.args(args).output()?;
    if !out.status.success() {
        return Err(git_failed(label, &out.stderr));
    }
    Ok(())
}

pub(crate) fn git_failed(command: &'static str, stderr: &[u8]) -> WorktreeError {
    let raw = String::from_utf8_lossy(stderr);
    let summary = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("non-zero exit status")
        .chars()
        .take(180)
        .collect();
    WorktreeError::GitCommandFailed {
        command,
        detail: summary,
    }
}

fn parse_worktree_porcelain(raw: &str) -> Vec<WorktreeInfo> {
    let mut result = Vec::new();
    let mut current: Option<WorktreeInfo> = None;

    for line in raw.lines() {
        if line.is_empty() {
            if let Some(info) = current.take() {
                result.push(info);
            }
            continue;
        }
        if let Some(path) = line.strip_prefix("worktree ") {
            if let Some(info) = current.take() {
                result.push(info);
            }
            current = Some(WorktreeInfo {
                path: PathBuf::from(path),
                head_sha: None,
                branch: None,
                created_branch: None,
                bare: false,
                locked: false,
                prunable: false,
            });
        } else if let Some(info) = current.as_mut() {
            if let Some(head) = line.strip_prefix("HEAD ") {
                info.head_sha = Some(head.to_owned());
            } else if let Some(branch) = line.strip_prefix("branch ") {
                let short = branch.strip_prefix("refs/heads/").unwrap_or(branch);
                info.branch = Some(short.to_owned());
            } else if line == "bare" {
                info.bare = true;
            } else if line == "locked" || line.starts_with("locked ") {
                info.locked = true;
            } else if line == "prunable" || line.starts_with("prunable ") {
                info.prunable = true;
            }
        }
    }
    if let Some(info) = current {
        result.push(info);
    }
    result
}

struct ParsedDiffFile {
    raw_path: Vec<u8>,
    raw_old_path: Option<Vec<u8>>,
    file: DiffFile,
}

fn parse_name_status_z(raw: &[u8]) -> BTreeMap<Vec<u8>, (DiffFileStatus, Option<Vec<u8>>)> {
    let mut map = BTreeMap::new();
    let mut tokens = raw.split(|&b| b == 0).peekable();
    while let Some(code_bytes) = tokens.next() {
        if code_bytes.is_empty() {
            continue;
        }
        if code_bytes.starts_with(b"R") || code_bytes.starts_with(b"C") {
            let Some(old_bytes) = tokens.next() else {
                break;
            };
            let Some(new_bytes) = tokens.next() else {
                break;
            };
            let status = if code_bytes.starts_with(b"R") {
                DiffFileStatus::Renamed
            } else {
                DiffFileStatus::Added
            };
            map.insert(new_bytes.to_vec(), (status, Some(old_bytes.to_vec())));
        } else {
            let Some(path_bytes) = tokens.next() else {
                break;
            };
            let status = match code_bytes.first() {
                Some(b'A') => DiffFileStatus::Added,
                Some(b'D') => DiffFileStatus::Deleted,
                _ => DiffFileStatus::Modified,
            };
            map.insert(path_bytes.to_vec(), (status, None));
        }
    }
    map
}

fn parse_numstat_z(
    raw: &[u8],
    status_map: &BTreeMap<Vec<u8>, (DiffFileStatus, Option<Vec<u8>>)>,
) -> Vec<ParsedDiffFile> {
    let mut files = Vec::new();
    let mut tokens = raw.split(|&b| b == 0);
    while let Some(entry_bytes) = tokens.next() {
        if entry_bytes.is_empty() {
            continue;
        }
        let mut parts = entry_bytes.splitn(3, |&b| b == b'\t');
        let (Some(ins_bytes), Some(del_bytes), Some(path_bytes)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let binary = ins_bytes == b"-" || del_bytes == b"-";
        let insertions = std::str::from_utf8(ins_bytes)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let deletions = std::str::from_utf8(del_bytes)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let (raw_path, numstat_old_path) = if path_bytes.is_empty() {
            // Rename/copy entry in `git diff --numstat -z`: `<ins>\t<del>\t\0<old>\0<new>\0`.
            let old_bytes = tokens.next().map(<[u8]>::to_vec);
            let Some(new_bytes) = tokens.next() else {
                break;
            };
            (new_bytes.to_vec(), old_bytes)
        } else {
            (path_bytes.to_vec(), None)
        };

        let (base_status, status_old_path) = status_map
            .get(&raw_path)
            .cloned()
            .unwrap_or((DiffFileStatus::Modified, None));
        let raw_old_path = status_old_path.or(numstat_old_path);
        let status = if binary {
            DiffFileStatus::Binary
        } else {
            base_status
        };

        let file = DiffFile {
            path: String::from_utf8_lossy(&raw_path).into_owned(),
            old_path: raw_old_path
                .as_deref()
                .map(|b| String::from_utf8_lossy(b).into_owned()),
            status,
            insertions,
            deletions,
            patch: None,
            hunks: Vec::new(),
        };
        files.push(ParsedDiffFile {
            raw_path,
            raw_old_path,
            file,
        });
    }
    files
}

fn parse_hunks(patch: &str) -> Vec<DiffHunkSummary> {
    let mut hunks = Vec::new();
    for line in patch.lines() {
        if !line.starts_with("@@ ") {
            continue;
        }
        let Some(rest) = line.strip_prefix("@@ -") else {
            continue;
        };
        let Some((ranges, _)) = rest.split_once(" @@") else {
            continue;
        };
        let Some((old_part, new_part)) = ranges.split_once(" +") else {
            continue;
        };
        let (old_start, old_lines) = parse_hunk_range(old_part);
        let (new_start, new_lines) = parse_hunk_range(new_part);
        hunks.push(DiffHunkSummary {
            header: line.to_owned(),
            old_start,
            old_lines,
            new_start,
            new_lines,
        });
    }
    hunks
}

fn parse_hunk_range(part: &str) -> (u32, u32) {
    if let Some((start, count)) = part.split_once(',') {
        (
            start.parse::<u32>().unwrap_or(0),
            count.parse::<u32>().unwrap_or(0),
        )
    } else {
        (part.parse::<u32>().unwrap_or(0), 1)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(bytes))
}

#[test]
fn stale_writer_cannot_replace_a_newer_head() -> Result<(), WorktreeError> {
    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let init = git_base_cmd(root).args(["init", "-q"]).output()?;
    if !init.status.success() {
        return Err(git_failed("init", &init.stderr));
    }
    let commit = |message: &str| {
        std::fs::write(root.join("file"), message)?;
        commit_local_changes(
            root,
            &CommitOptions {
                message: message.to_owned(),
                stage_all: true,
                paths: Vec::new(),
                expected_diff_sha256: None,
                push: false,
                allow_hooks: false,
            },
        )
    };
    let base = commit("base")?.commit_sha;
    let winner = commit("winner")?.commit_sha;
    for expected in [None, Some(base.as_str())] {
        assert!(matches!(
            advance_head(root, "stale writer", &base, expected),
            Err(WorktreeError::DiffDrifted)
        ));
        assert_eq!(current_head(root)?.as_deref(), Some(winner.as_str()));
    }
    Ok(())
}

//! Safe host Git helpers: worktree lifecycle, hidden checkpoint refs, `--diff-merges=remerge`
//! turn-only diff extraction, safe commits, and PR delegation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use oap_domain::{
    DiffFile, DiffFileStatus, DiffHunkSummary, DiffScope, ThreadId, TurnId, validate_id,
};
use sha2::{Digest, Sha256};

use crate::error::{RollbackBranchState, WorktreeError};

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

/// Expected `HEAD` state of a Git worktree captured before rollback or checked removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorktreeHead {
    /// `HEAD` points to an unborn branch (no commit yet).
    Unborn,
    /// `HEAD` points at an exact commit object ID.
    Commit(String),
}

impl WorktreeHead {
    /// Converts an optional commit SHA into a [`WorktreeHead`], treating `None`, empty strings,
    /// and all-zero OIDs as [`Self::Unborn`].
    #[must_use]
    pub fn from_option(head_sha: Option<String>) -> Self {
        match head_sha.filter(|s| !is_all_zero_oid_or_empty(s)) {
            Some(sha) => Self::Commit(sha),
            None => Self::Unborn,
        }
    }
}

/// Expected Git worktree identity captured before a rollback or checked removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeIdentity {
    /// Expected short branch name (`None` when detached; `Some(name)` when on a branch,
    /// including an unborn branch).
    pub branch: Option<String>,
    /// Expected `HEAD` state (`Unborn` or exact commit SHA).
    pub head: WorktreeHead,
}

enum HostHome {
    Env,
    #[cfg(test)]
    Explicit(Option<PathBuf>),
}

/// Stage at which tainted worktree creation cleanup is invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaintedCleanupStage {
    /// Immediately after `git worktree add --no-checkout` failed config validation (only `.git`
    /// expected on disk).
    NoCheckout,
    /// After `git read-tree -m -u <pinned_sha>` failed while leaving an empty index and only
    /// unmodified pinned files on disk.
    PartialCheckout,
    /// After `git read-tree -m -u <pinned_sha>` failed during checkout with a populated index.
    PostReset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemovalMode {
    Safe,
    Force,
    Rollback,
    Tainted(TaintedCleanupStage),
}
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
        let sha = std::str::from_utf8(&out.stdout)
            .map_err(|_| WorktreeError::InvalidRef("HEAD object id is not valid UTF-8"))?
            .trim();
        validate_commit_sha(sha)?;
        return Ok(Some(sha.to_owned()));
    }
    if out.status.code() == Some(1) && out.stderr.is_empty() {
        return Ok(None);
    }
    Err(git_failed("rev-parse", &out.stderr))
}

/// Returns the current short branch name (`None` when detached; returns `Some(name)` when on a
/// branch, including an unborn branch).
pub fn current_branch(dir: &Path) -> Result<Option<String>, WorktreeError> {
    ensure_git_repo(dir)?;
    let out = git_cmd(dir)?
        .args(["symbolic-ref", "--quiet", "HEAD"])
        .output()?;
    if out.status.success() {
        let raw = std::str::from_utf8(&out.stdout)
            .map_err(|_| WorktreeError::InvalidRef("branch name is not valid UTF-8"))?;
        let full = raw
            .strip_suffix('\n')
            .unwrap_or(raw)
            .strip_suffix('\r')
            .unwrap_or_else(|| raw.strip_suffix('\n').unwrap_or(raw));
        let Some(name) = full.strip_prefix("refs/heads/") else {
            return Ok(None);
        };
        if name.is_empty() {
            Ok(None)
        } else {
            validate_ref_name(name)?;
            Ok(Some(name.to_owned()))
        }
    } else if out.status.code() == Some(1) && out.stderr.is_empty() {
        Ok(None)
    } else {
        Err(git_failed("symbolic-ref", &out.stderr))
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
    let raw = git_output_bytes(repo_root, "worktree", &["list", "--porcelain", "-z"])?;
    parse_worktree_porcelain_z(&raw)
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

fn prepare_worktree_add_args(
    repo_root: &Path,
    target_str: &str,
    branch: Option<&str>,
    base_ref: Option<&str>,
) -> Result<(Vec<String>, Option<String>, WorktreeIdentity), WorktreeError> {
    let mut args: Vec<String> = vec![
        "worktree".to_owned(),
        "add".to_owned(),
        "--no-checkout".to_owned(),
    ];
    let (created_branch, expected_initial) = if let Some(b) = branch {
        if branch_exists(repo_root, b)? {
            let full_ref = format!("refs/heads/{b}");
            let eff_branch = match read_symbolic_ref_base(repo_root, &full_ref)? {
                Some(target_full) => match target_full.strip_prefix("refs/heads/") {
                    Some(name) if !name.is_empty() => {
                        validate_ref_name(name)?;
                        Some(name.to_owned())
                    }
                    _ => None,
                },
                None => Some(b.to_owned()),
            };
            let head = read_ref_state_base(repo_root, &full_ref)?;
            args.push(target_str.to_owned());
            args.push(b.to_owned());
            (
                None,
                WorktreeIdentity {
                    branch: eff_branch,
                    head,
                },
            )
        } else {
            let start_head = read_commit_oid_base(repo_root, base_ref.unwrap_or("HEAD"))?;
            if base_ref.is_some() && start_head == WorktreeHead::Unborn {
                return Err(WorktreeError::InvalidRef(
                    "base_ref does not resolve to a commit",
                ));
            }
            args.push("--no-track".to_owned());
            args.push("-b".to_owned());
            args.push(b.to_owned());
            args.push(target_str.to_owned());
            if let WorktreeHead::Commit(ref sha) = start_head {
                args.push(sha.clone());
            }
            (
                Some(b.to_owned()),
                WorktreeIdentity {
                    branch: Some(b.to_owned()),
                    head: start_head,
                },
            )
        }
    } else {
        let start_head = read_commit_oid_base(repo_root, base_ref.unwrap_or("HEAD"))?;
        if base_ref.is_some() && start_head == WorktreeHead::Unborn {
            return Err(WorktreeError::InvalidRef(
                "base_ref does not resolve to a commit",
            ));
        }
        args.push("--detach".to_owned());
        args.push(target_str.to_owned());
        if let WorktreeHead::Commit(ref sha) = start_head {
            args.push(sha.clone());
        }
        (
            None,
            WorktreeIdentity {
                branch: None,
                head: start_head,
            },
        )
    };
    Ok((args, created_branch, expected_initial))
}

fn describe_worktree_path_presence(path: &Path) -> (&'static str, &'static str) {
    match std::fs::symlink_metadata(path) {
        Ok(_) => ("retained worktree at", ""),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            ("worktree at", " is no longer present")
        }
        Err(_) => ("worktree state could not be verified at", ""),
    }
}

fn verify_provisioned_identity(
    canonical_target: &Path,
    created_branch: Option<&str>,
    expected_initial: &WorktreeIdentity,
    phase: &str,
) -> Result<WorktreeIdentity, WorktreeError> {
    let observed = match read_head_and_branch_base(canonical_target) {
        Ok(id) => id,
        Err(id_err) => {
            let (prefix, suffix) = describe_worktree_path_presence(canonical_target);
            eprintln!(
                "oap-worktree: {prefix} {}{suffix} (branch={created_branch:?}): could not verify {phase} identity: {id_err}",
                canonical_target.display()
            );
            return Err(id_err);
        }
    };
    if observed != *expected_initial {
        let (prefix, suffix) = describe_worktree_path_presence(canonical_target);
        eprintln!(
            "oap-worktree: {prefix} {}{suffix} (branch={created_branch:?}): worktree branch or HEAD changed during provisioning",
            canonical_target.display()
        );
        return Err(WorktreeError::UnsafeRemoval(
            "worktree branch or HEAD changed during provisioning",
        ));
    }
    Ok(observed)
}

/// Creates a new isolated Git worktree at `target_dir`.
///
/// Pins the starting commit OID before running `git worktree add --no-checkout` (passing
/// `--no-track` for new branches so `branch.autoSetupMerge` cannot leave tracking config behind),
/// validates repo/worktree/conditional-include Git configuration inside the newly created worktree
/// (catching `[includeIf "onbranch:..."]` and `[includeIf "gitdir:..."]` before any smudge filter
/// can execute), verifies effective git/common/toplevel directories and an untouched no-checkout
/// slot before running `git read-tree -m -u <pinned_sha>` (bound explicitly to the verified
/// `--git-dir` and `--work-tree`, honoring `sparse-checkout`), and re-verifies the backlink and
/// final identity pair. See `docs/v2/SECURITY.md` §2.4 and §6.5 for the threat-model boundary.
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
    let final_target = resolve_and_prepare_add_target(repo_root, target_dir)?;
    let target_str = final_target
        .to_str()
        .ok_or(WorktreeError::InvalidPath("worktree path is not UTF-8"))?;
    let (args, created_branch, expected_initial) =
        prepare_worktree_add_args(repo_root, target_str, branch, base_ref)?;
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    git_run(repo_root, "worktree add", &arg_refs)?;

    let canonical_target = final_target
        .canonicalize()
        .unwrap_or_else(|_| final_target.clone());

    // Inspect the newly created worktree's effective `local` + `worktree` config (including any
    // branch/gitdir `[includeIf]` directives) BEFORE checking out files so smudge filters cannot run.
    if let Err(err) = reject_repo_local_exec_config(&canonical_target) {
        cleanup_tainted_on_failure(
            repo_root,
            &canonical_target,
            created_branch.as_deref(),
            &expected_initial,
            TaintedCleanupStage::NoCheckout,
        );
        return Err(err);
    }

    verify_provisioned_identity(
        &canonical_target,
        created_branch.as_deref(),
        &expected_initial,
        "provisioning",
    )?;
    let canon_gitdir =
        verify_backlink_or_log(repo_root, &canonical_target, created_branch.as_deref())?;

    if let Err(err) = check_tainted_stage_clean(
        &canonical_target,
        &canon_gitdir,
        &expected_initial.head,
        TaintedCleanupStage::NoCheckout,
    ) {
        log_refused_initial_slot(&canonical_target, created_branch.as_deref(), &err);
        return Err(err);
    }
    let verified_gd =
        verify_backlink_or_log(repo_root, &canonical_target, created_branch.as_deref())?;
    if verified_gd != canon_gitdir {
        let err = WorktreeError::UnsafeRemoval(
            "worktree git directory, common directory, or working tree does not match target",
        );
        log_refused_initial_slot(&canonical_target, created_branch.as_deref(), &err);
        return Err(err);
    }

    if let WorktreeHead::Commit(ref pinned_sha) = expected_initial.head {
        checkout_initial_worktree(
            repo_root,
            &canonical_target,
            &canon_gitdir,
            created_branch.as_deref(),
            &expected_initial,
            pinned_sha,
        )?;
    }

    let _ = verify_backlink_or_log(repo_root, &canonical_target, created_branch.as_deref())?;

    let final_identity = verify_provisioned_identity(
        &canonical_target,
        created_branch.as_deref(),
        &expected_initial,
        "final",
    )?;
    let head_sha = match final_identity.head {
        WorktreeHead::Commit(sha) => Some(sha),
        WorktreeHead::Unborn => None,
    };
    Ok(WorktreeInfo {
        path: canonical_target,
        head_sha,
        branch: final_identity.branch,
        created_branch,
        bare: false,
        locked: false,
        prunable: false,
    })
}

fn check_add_target_not_protected(
    candidate: &Path,
    canon_repo: &Path,
    canon_home: &Path,
) -> Result<(), WorktreeError> {
    if candidate.parent().is_none() {
        return Err(WorktreeError::UnsafeRemoval(
            "cannot create worktree at filesystem root",
        ));
    }
    if candidate == canon_repo || canon_repo.starts_with(candidate) {
        return Err(WorktreeError::UnsafeRemoval(
            "cannot create worktree at repository root or an ancestor of it",
        ));
    }
    if candidate == canon_home || canon_home.starts_with(candidate) {
        return Err(WorktreeError::UnsafeRemoval(
            "cannot create worktree at host home directory or an ancestor of it",
        ));
    }
    Ok(())
}

fn reject_if_symlink(path: &Path) -> Result<(), WorktreeError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree path must not be a symlink",
        ));
    }
    Ok(())
}

fn resolve_and_prepare_add_target(
    repo_root: &Path,
    target_dir: &Path,
) -> Result<PathBuf, WorktreeError> {
    if target_dir.as_os_str().is_empty() {
        return Err(WorktreeError::UnsafeRemoval("worktree path is empty"));
    }
    let canon_home = resolve_host_home(&HostHome::Env)?;
    let canon_repo = std::fs::canonicalize(repo_root)?;
    let raw_abs = if target_dir.is_absolute() {
        target_dir.to_path_buf()
    } else {
        canon_repo.join(target_dir)
    };
    let mut resolved = PathBuf::new();
    for component in raw_abs.components() {
        match component {
            Component::Prefix(prefix) => resolved.push(prefix.as_os_str()),
            Component::RootDir => resolved.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::Normal(seg) => resolved.push(seg),
            Component::ParentDir => {
                let meta = std::fs::metadata(&resolved).map_err(|_| {
                    WorktreeError::UnsafeRemoval(
                        "worktree path contains unresolved parent traversal",
                    )
                })?;
                if !meta.is_dir() {
                    return Err(WorktreeError::UnsafeRemoval(
                        "worktree path parent traversal crosses non-directory",
                    ));
                }
                if resolved.parent().is_none() {
                    return Err(WorktreeError::UnsafeRemoval(
                        "cannot create worktree at filesystem root",
                    ));
                }
                resolved = std::fs::canonicalize(resolved.join(".."))?;
            }
        }
    }
    if resolved.as_os_str().is_empty() || resolved.parent().is_none() {
        return Err(WorktreeError::UnsafeRemoval(
            "cannot create worktree at filesystem root",
        ));
    }
    reject_if_symlink(&resolved)?;
    check_add_target_not_protected(
        &canonicalize_best_effort(&resolved),
        &canon_repo,
        &canon_home,
    )?;
    let Some(parent) = resolved.parent() else {
        return Err(WorktreeError::UnsafeRemoval(
            "cannot create worktree at filesystem root",
        ));
    };
    std::fs::create_dir_all(parent)?;
    reject_if_symlink(&resolved)?;
    let Some(name) = resolved.file_name() else {
        return Err(WorktreeError::UnsafeRemoval(
            "cannot create worktree at filesystem root",
        ));
    };
    let final_target = std::fs::canonicalize(parent)?.join(name);
    reject_if_symlink(&final_target)?;
    check_add_target_not_protected(&final_target, &canon_repo, &canon_home)?;
    Ok(final_target)
}

fn select_failed_checkout_cleanup_stage(
    canonical_target: &Path,
    canon_gitdir: &Path,
) -> TaintedCleanupStage {
    if check_index_clean_base(canonical_target, canon_gitdir, EMPTY_TREE_SHA, true).is_ok() {
        if verify_target_contains_only_dot_git(canonical_target).is_ok() {
            TaintedCleanupStage::NoCheckout
        } else {
            TaintedCleanupStage::PartialCheckout
        }
    } else {
        TaintedCleanupStage::PostReset
    }
}

fn checkout_initial_worktree(
    repo_root: &Path,
    canonical_target: &Path,
    canon_gitdir: &Path,
    created_branch: Option<&str>,
    expected_initial: &WorktreeIdentity,
    pinned_sha: &str,
) -> Result<(), WorktreeError> {
    let mut cmd = match git_bound_cmd(canonical_target, canon_gitdir) {
        Ok(cmd) => cmd,
        Err(err) => {
            cleanup_tainted_on_failure(
                repo_root,
                canonical_target,
                created_branch,
                expected_initial,
                TaintedCleanupStage::NoCheckout,
            );
            return Err(err);
        }
    };
    let out = match cmd.args(["read-tree", "-m", "-u", pinned_sha]).output() {
        Ok(out) => out,
        Err(io_err) => {
            let stage = select_failed_checkout_cleanup_stage(canonical_target, canon_gitdir);
            cleanup_tainted_on_failure(
                repo_root,
                canonical_target,
                created_branch,
                expected_initial,
                stage,
            );
            return Err(WorktreeError::Io(io_err));
        }
    };
    if !out.status.success() {
        let stage = select_failed_checkout_cleanup_stage(canonical_target, canon_gitdir);
        cleanup_tainted_on_failure(
            repo_root,
            canonical_target,
            created_branch,
            expected_initial,
            stage,
        );
        return Err(git_failed("read-tree", &out.stderr));
    }
    Ok(())
}

fn verify_backlink_or_log(
    repo_root: &Path,
    canonical_target: &Path,
    created_branch: Option<&str>,
) -> Result<PathBuf, WorktreeError> {
    verify_worktree_backlink_in_repo(repo_root, canonical_target).inspect_err(|err| {
        let (prefix, suffix) = describe_worktree_path_presence(canonical_target);
        eprintln!(
            "oap-worktree: {prefix} {}{suffix} (branch={created_branch:?}): {err}",
            canonical_target.display()
        );
    })
}

fn verify_target_contains_only_dot_git(canon_target: &Path) -> Result<(), WorktreeError> {
    for entry in std::fs::read_dir(canon_target)? {
        let entry = entry?;
        if entry.file_name() != OsStr::new(".git") {
            return Err(WorktreeError::DirtyWorktree);
        }
    }
    Ok(())
}

fn log_refused_initial_slot(
    canon_target: &Path,
    created_branch: Option<&str>,
    err: &WorktreeError,
) {
    let (prefix, suffix) = describe_worktree_path_presence(canon_target);
    eprintln!(
        "oap-worktree: {prefix} {}{suffix} (branch={created_branch:?}): refusing initial checkout into slot: {err}",
        canon_target.display()
    );
}

fn cleanup_tainted_on_failure(
    repo_root: &Path,
    worktree_path: &Path,
    created_branch: Option<&str>,
    identity: &WorktreeIdentity,
    stage: TaintedCleanupStage,
) {
    if let Err(rb_err) =
        cleanup_tainted_worktree(repo_root, worktree_path, created_branch, identity, stage)
    {
        match rb_err {
            WorktreeError::RollbackBranchCleanupFailed { state, source } => {
                eprintln!(
                    "oap-worktree: worktree at {} was removed; created branch cleanup failed for {created_branch:?} ({state}): {source}",
                    worktree_path.display()
                );
            }
            other => {
                let (prefix, suffix) = describe_worktree_path_presence(worktree_path);
                eprintln!(
                    "oap-worktree: {prefix} {}{suffix} (branch={created_branch:?}): {other}",
                    worktree_path.display()
                );
            }
        }
    }
}

fn is_all_zero_oid_or_empty(raw: &str) -> bool {
    raw.is_empty() || ((raw.len() == 40 || raw.len() == 64) && raw.bytes().all(|b| b == b'0'))
}

fn head_matches_expected(actual_sha: Option<&str>, expected: &WorktreeHead) -> bool {
    match expected {
        WorktreeHead::Unborn => actual_sha.is_none(),
        WorktreeHead::Commit(exp) => actual_sha == Some(exp.as_str()),
    }
}

// Fallible on non-Unix targets where non-UTF-8 paths are rejected.
#[cfg_attr(unix, allow(clippy::unnecessary_wraps))]
fn bytes_to_path(bytes: &[u8]) -> Result<PathBuf, WorktreeError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(PathBuf::from(OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| WorktreeError::InvalidPath("worktree path is not UTF-8"))?;
        Ok(PathBuf::from(s))
    }
}

// Fallible on non-Unix targets where non-UTF-8 paths cannot be borrowed as UTF-8 bytes.
#[cfg_attr(unix, allow(clippy::unnecessary_wraps))]
fn os_str_to_bytes(s: &OsStr) -> Result<&[u8], WorktreeError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(s.as_bytes())
    }
    #[cfg(not(unix))]
    {
        s.to_str()
            .map(str::as_bytes)
            .ok_or(WorktreeError::InvalidPath("worktree path is not UTF-8"))
    }
}

fn read_commit_oid_base(dir: &Path, spec: &str) -> Result<WorktreeHead, WorktreeError> {
    let commit_spec = format!("{spec}^{{commit}}");
    read_ref_state_base(dir, &commit_spec)
}

fn resolve_host_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let raw = std::env::var_os("USERPROFILE")?;
    #[cfg(not(windows))]
    let raw = std::env::var_os("HOME")?;
    if raw.is_empty() {
        return None;
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() || !path.is_dir() {
        return None;
    }
    std::fs::canonicalize(path).ok()
}

fn resolve_host_home(source: &HostHome) -> Result<PathBuf, WorktreeError> {
    match source {
        HostHome::Env => resolve_host_home_dir().ok_or(WorktreeError::UnsafeRemoval(
            "host home directory could not be resolved",
        )),
        #[cfg(test)]
        HostHome::Explicit(Some(h)) if h.is_absolute() && h.is_dir() => std::fs::canonicalize(h)
            .map_err(|_| WorktreeError::UnsafeRemoval("host home directory could not be resolved")),
        #[cfg(test)]
        HostHome::Explicit(_) => Err(WorktreeError::UnsafeRemoval(
            "host home directory could not be resolved",
        )),
    }
}

fn read_ref_state_base(dir: &Path, ref_name: &str) -> Result<WorktreeHead, WorktreeError> {
    let out = git_base_cmd(dir)
        .args(["rev-parse", "--verify", "--quiet", ref_name])
        .output()?;
    if out.status.success() {
        let sha = std::str::from_utf8(&out.stdout)
            .map_err(|_| WorktreeError::InvalidRef("ref object id is not valid UTF-8"))?
            .trim();
        validate_commit_sha(sha)?;
        return Ok(WorktreeHead::Commit(sha.to_owned()));
    }
    if out.status.code() == Some(1) && out.stderr.is_empty() {
        return Ok(WorktreeHead::Unborn);
    }
    Err(git_failed("rev-parse", &out.stderr))
}

fn read_symbolic_ref_base(dir: &Path, ref_name: &str) -> Result<Option<String>, WorktreeError> {
    let out = git_base_cmd(dir)
        .args(["symbolic-ref", "--quiet", ref_name])
        .output()?;
    if out.status.success() {
        let raw = std::str::from_utf8(&out.stdout)
            .map_err(|_| WorktreeError::InvalidRef("symbolic ref target is not valid UTF-8"))?;
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return Err(WorktreeError::GitCommandFailed {
                command: "symbolic-ref",
                detail: "symbolic-ref returned empty target".to_owned(),
            });
        }
        return Ok(Some(trimmed.to_owned()));
    }
    if out.status.code() == Some(1) && out.stderr.is_empty() {
        return Ok(None);
    }
    Err(git_failed("symbolic-ref", &out.stderr))
}

fn read_head_and_branch_base(dir: &Path) -> Result<WorktreeIdentity, WorktreeError> {
    let branch_before = read_symbolic_ref_base(dir, "HEAD")?;
    let head = read_ref_state_base(dir, "HEAD")?;
    let branch_after = read_symbolic_ref_base(dir, "HEAD")?;
    if branch_before != branch_after {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree branch or HEAD changed during identity check",
        ));
    }
    let branch = match branch_before {
        Some(full) => match full.strip_prefix("refs/heads/") {
            Some(name) if !name.is_empty() => {
                validate_ref_name(name)?;
                Some(name.to_owned())
            }
            _ => None,
        },
        None => None,
    };
    Ok(WorktreeIdentity { branch, head })
}

fn list_worktrees_raw_base(repo_root: &Path) -> Result<Vec<WorktreeInfo>, WorktreeError> {
    let out = git_base_cmd(repo_root)
        .args(["worktree", "list", "--porcelain", "-z"])
        .output()?;
    if !out.status.success() {
        return Err(git_failed("worktree", &out.stderr));
    }
    parse_worktree_porcelain_z(&out.stdout)
}

fn canonicalize_strict_opt(path: &Path) -> Result<Option<PathBuf>, WorktreeError> {
    match std::fs::canonicalize(path) {
        Ok(c) => Ok(Some(c)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(WorktreeError::Io(err)),
    }
}

fn resolve_git_common_dir_base(repo_root: &Path) -> Result<PathBuf, WorktreeError> {
    let out = git_base_cmd(repo_root)
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .output()?;
    if !out.status.success() {
        return Err(git_failed("rev-parse", &out.stderr));
    }
    let stripped = strip_single_output_eol(&out.stdout);
    if stripped.is_empty() {
        return Err(WorktreeError::GitCommandFailed {
            command: "rev-parse",
            detail: "git rev-parse returned empty git-common-dir".to_owned(),
        });
    }
    let common_path = bytes_to_path(stripped)?;
    std::fs::canonicalize(common_path).map_err(WorktreeError::Io)
}

fn strip_single_output_eol(bytes: &[u8]) -> &[u8] {
    #[cfg(unix)]
    {
        bytes.strip_suffix(b"\n").unwrap_or(bytes)
    }
    #[cfg(not(unix))]
    {
        strip_single_crlf_end(bytes)
    }
}

fn strip_output_field(bytes: &[u8]) -> &[u8] {
    #[cfg(unix)]
    {
        bytes
    }
    #[cfg(not(unix))]
    {
        bytes.strip_suffix(b"\r").unwrap_or(bytes)
    }
}

fn strip_single_crlf_end(bytes: &[u8]) -> &[u8] {
    let without_lf = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

fn parse_admin_gitdir_entry(entry_path: &Path) -> Result<PathBuf, WorktreeError> {
    let entry_meta = std::fs::symlink_metadata(entry_path).map_err(|_| {
        WorktreeError::UnsafeRemoval("unreadable or tampered worktree admin registration")
    })?;
    if entry_meta.file_type().is_symlink() || !entry_meta.is_dir() {
        return Err(WorktreeError::UnsafeRemoval(
            "unreadable or tampered worktree admin registration",
        ));
    }
    let gitdir_file = entry_path.join("gitdir");
    let gitdir_meta = std::fs::symlink_metadata(&gitdir_file).map_err(|_| {
        WorktreeError::UnsafeRemoval("unreadable or tampered worktree admin registration")
    })?;
    if gitdir_meta.file_type().is_symlink() || !gitdir_meta.is_file() {
        return Err(WorktreeError::UnsafeRemoval(
            "unreadable or tampered worktree admin registration",
        ));
    }
    let raw_bytes = std::fs::read(&gitdir_file).map_err(|_| {
        WorktreeError::UnsafeRemoval("unreadable or tampered worktree admin registration")
    })?;
    let trimmed = strip_single_crlf_end(&raw_bytes);
    if trimmed.is_empty() {
        return Err(WorktreeError::UnsafeRemoval(
            "unreadable or tampered worktree admin registration",
        ));
    }
    let raw_dot_git = bytes_to_path(trimmed)?;
    let resolved_dot_git = if raw_dot_git.is_relative() {
        entry_path.join(raw_dot_git)
    } else {
        raw_dot_git
    };
    if resolved_dot_git.file_name() != Some(OsStr::new(".git")) {
        return Err(WorktreeError::UnsafeRemoval(
            "unreadable or tampered worktree admin registration",
        ));
    }
    let Some(expected_wt_path) = resolved_dot_git.parent() else {
        return Err(WorktreeError::UnsafeRemoval(
            "unreadable or tampered worktree admin registration",
        ));
    };
    if expected_wt_path.as_os_str().is_empty() {
        return Err(WorktreeError::UnsafeRemoval(
            "unreadable or tampered worktree admin registration",
        ));
    }
    Ok(expected_wt_path.to_path_buf())
}

fn is_path_strictly_inside(candidate: &Path, canon_target: &Path) -> Result<bool, WorktreeError> {
    if let Some(canon_cand) = canonicalize_strict_opt(candidate)? {
        return Ok(canon_cand != canon_target && canon_cand.starts_with(canon_target));
    }
    let norm: PathBuf = candidate.components().collect();
    let best = canonicalize_best_effort(candidate);
    Ok((norm != canon_target && norm.starts_with(canon_target))
        || (best != canon_target && best.starts_with(canon_target)))
}

fn paths_match_inventory_entry(
    expected_wt_path: &Path,
    expected_canon: Option<&Path>,
    entry_path: &Path,
    entry_canon: Option<&Path>,
) -> bool {
    if let (Some(ec), Some(rc)) = (expected_canon, entry_canon) {
        return ec == rc;
    }
    let exp_norm: PathBuf = expected_wt_path.components().collect();
    let ent_norm: PathBuf = entry_path.components().collect();
    exp_norm == ent_norm
        || canonicalize_best_effort(expected_wt_path) == canonicalize_best_effort(entry_path)
}

fn verify_worktree_inventory_complete(
    repo_root: &Path,
    canon_target: Option<&Path>,
    raw: &[WorktreeInfo],
) -> Result<(PathBuf, Vec<PathBuf>), WorktreeError> {
    let canon_common_dir = resolve_git_common_dir_base(repo_root)?;
    let wt_admin_root = canon_common_dir.join("worktrees");
    let admin_meta = match std::fs::symlink_metadata(&wt_admin_root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if raw.len() > 1 {
                return Err(WorktreeError::UnsafeRemoval(
                    "worktree inventory does not match admin registrations",
                ));
            }
            return Ok((canon_common_dir, Vec::new()));
        }
        Err(_) => {
            return Err(WorktreeError::UnsafeRemoval(
                "unreadable or tampered worktree admin registration",
            ));
        }
    };
    if admin_meta.file_type().is_symlink() || !admin_meta.is_dir() {
        return Err(WorktreeError::UnsafeRemoval(
            "unreadable or tampered worktree admin registration",
        ));
    }

    let linked_raw = raw.get(1..).unwrap_or(&[]);
    let mut linked_canon = Vec::with_capacity(linked_raw.len());
    for wt in linked_raw {
        linked_canon.push(canonicalize_strict_opt(&wt.path)?);
    }

    let mut admin_gitdirs = Vec::new();
    let mut matched_raw_indices = BTreeSet::new();
    for entry in std::fs::read_dir(&wt_admin_root).map_err(|_| {
        WorktreeError::UnsafeRemoval("unreadable or tampered worktree admin registration")
    })? {
        let entry = entry.map_err(|_| {
            WorktreeError::UnsafeRemoval("unreadable or tampered worktree admin registration")
        })?;
        let entry_path = entry.path();
        let expected_wt_path = parse_admin_gitdir_entry(&entry_path)?;
        if let Some(target) = canon_target
            && is_path_strictly_inside(&expected_wt_path, target)?
        {
            return Err(WorktreeError::UnsafeRemoval(
                "worktree contains a nested registered worktree",
            ));
        }
        let expected_canon = canonicalize_strict_opt(&expected_wt_path)?;
        let Some(matched_pos) = linked_raw.iter().enumerate().position(|(idx, wt)| {
            !matched_raw_indices.contains(&idx)
                && paths_match_inventory_entry(
                    &expected_wt_path,
                    expected_canon.as_deref(),
                    &wt.path,
                    linked_canon[idx].as_deref(),
                )
        }) else {
            return Err(WorktreeError::UnsafeRemoval(
                "worktree inventory does not match admin registrations",
            ));
        };
        matched_raw_indices.insert(matched_pos);
        admin_gitdirs.push(std::fs::canonicalize(&entry_path)?);
    }
    if matched_raw_indices.len() != linked_raw.len() {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree inventory does not match admin registrations",
        ));
    }
    Ok((canon_common_dir, admin_gitdirs))
}

fn verify_target_effective_git_dirs(
    canon_target: &Path,
    canon_gitdir: &Path,
    canon_common_dir: &Path,
) -> Result<(), WorktreeError> {
    let commondir_file = canon_gitdir.join("commondir");
    match std::fs::symlink_metadata(&commondir_file) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(WorktreeError::UnsafeRemoval(
                    "worktree git directory or common directory points to a different repository",
                ));
            }
            let raw = std::fs::read(&commondir_file)?;
            let trimmed = strip_single_crlf_end(&raw);
            if trimmed.is_empty() {
                return Err(WorktreeError::UnsafeRemoval(
                    "worktree git directory or common directory points to a different repository",
                ));
            }
            let path = bytes_to_path(trimmed)?;
            let resolved = if path.is_relative() {
                canon_gitdir.join(path)
            } else {
                path
            };
            let canon_linked_common = std::fs::canonicalize(resolved).map_err(|_| {
                WorktreeError::UnsafeRemoval(
                    "worktree git directory or common directory points to a different repository",
                )
            })?;
            if canon_linked_common != canon_common_dir {
                return Err(WorktreeError::UnsafeRemoval(
                    "worktree git directory or common directory points to a different repository",
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(WorktreeError::UnsafeRemoval(
                "worktree git directory or common directory points to a different repository",
            ));
        }
    }

    let out = git_base_cmd(canon_target)
        .args([
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
            "--git-common-dir",
            "--show-toplevel",
        ])
        .output()?;
    if !out.status.success() {
        return Err(git_failed("rev-parse", &out.stderr));
    }
    let trimmed = strip_single_output_eol(&out.stdout);
    let mut lines = trimmed.split(|&b| b == b'\n');
    let (Some(gd_bytes), Some(cd_bytes), Some(top_bytes), None) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree git directory, common directory, or working tree does not match target",
        ));
    };
    let effective_git_dir = std::fs::canonicalize(bytes_to_path(strip_output_field(gd_bytes))?)
        .map_err(|_| {
            WorktreeError::UnsafeRemoval(
                "worktree git directory, common directory, or working tree does not match target",
            )
        })?;
    let effective_common_dir = std::fs::canonicalize(bytes_to_path(strip_output_field(cd_bytes))?)
        .map_err(|_| {
            WorktreeError::UnsafeRemoval(
                "worktree git directory, common directory, or working tree does not match target",
            )
        })?;
    let effective_toplevel = std::fs::canonicalize(bytes_to_path(strip_output_field(top_bytes))?)
        .map_err(|_| {
        WorktreeError::UnsafeRemoval(
            "worktree git directory, common directory, or working tree does not match target",
        )
    })?;
    if effective_git_dir != canon_gitdir
        || effective_common_dir != canon_common_dir
        || effective_toplevel != canon_target
    {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree git directory, common directory, or working tree does not match target",
        ));
    }
    Ok(())
}

fn verify_worktree_backlink_in_repo(
    repo_root: &Path,
    canon_target: &Path,
) -> Result<PathBuf, WorktreeError> {
    let canon_common_dir = resolve_git_common_dir_base(repo_root)?;
    let canon_wt_admin_root = canon_common_dir.join("worktrees");

    let dot_git = canon_target.join(".git");
    let dot_git_meta = std::fs::symlink_metadata(&dot_git)
        .map_err(|_| WorktreeError::UnsafeRemoval("worktree .git backlink verification failed"))?;
    if dot_git_meta.file_type().is_symlink() || !dot_git_meta.is_file() {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree .git backlink verification failed",
        ));
    }

    let raw_dot_git = std::fs::read(&dot_git)?;
    let line_dot_git = strip_single_crlf_end(&raw_dot_git);
    let Some(gitdir_bytes) = line_dot_git.strip_prefix(b"gitdir:") else {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree .git backlink verification failed",
        ));
    };
    let start = gitdir_bytes
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(gitdir_bytes.len());
    let target_bytes = &gitdir_bytes[start..];
    if target_bytes.is_empty() {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree .git backlink verification failed",
        ));
    }
    let target_path = bytes_to_path(target_bytes)?;
    let resolved_gitdir = if target_path.is_relative() {
        canon_target.join(target_path)
    } else {
        target_path
    };
    let canon_gitdir = std::fs::canonicalize(&resolved_gitdir)
        .map_err(|_| WorktreeError::UnsafeRemoval("worktree .git backlink verification failed"))?;
    if !canon_gitdir.is_dir() {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree .git backlink verification failed",
        ));
    }
    if canon_gitdir.parent() != Some(canon_wt_admin_root.as_path()) {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree .git backlink points to a different repository",
        ));
    }

    let backlink_file = canon_gitdir.join("gitdir");
    let backlink_meta = std::fs::symlink_metadata(&backlink_file)
        .map_err(|_| WorktreeError::UnsafeRemoval("worktree .git backlink verification failed"))?;
    if backlink_meta.file_type().is_symlink() || !backlink_meta.is_file() {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree .git backlink verification failed",
        ));
    }
    let raw_backlink = std::fs::read(&backlink_file)?;
    let backlink_bytes = strip_single_crlf_end(&raw_backlink);
    if backlink_bytes.is_empty() {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree .git backlink verification failed",
        ));
    }
    let backlink_path = bytes_to_path(backlink_bytes)?;
    let resolved_backlink = if backlink_path.is_relative() {
        canon_gitdir.join(backlink_path)
    } else {
        backlink_path
    };
    let canon_dot_git = std::fs::canonicalize(&dot_git)
        .map_err(|_| WorktreeError::UnsafeRemoval("worktree .git backlink verification failed"))?;
    let canon_backlink = std::fs::canonicalize(&resolved_backlink)
        .map_err(|_| WorktreeError::UnsafeRemoval("worktree .git backlink verification failed"))?;
    if canon_dot_git != canon_backlink {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree .git backlink verification failed",
        ));
    }
    verify_target_effective_git_dirs(canon_target, &canon_gitdir, &canon_common_dir)?;
    Ok(canon_gitdir)
}

fn validate_created_branch(branch: &str) -> Result<(), WorktreeError> {
    if branch == "HEAD" {
        return Err(WorktreeError::InvalidRef(
            "cannot delete HEAD during rollback",
        ));
    }
    validate_ref_name(branch)
}

struct VerifiedWorktreeTarget {
    matched_idx: usize,
    canon_gitdir: PathBuf,
    live_identity: WorktreeIdentity,
}

fn check_worktree_target_safety(
    repo_root: &Path,
    canon_repo: &Path,
    canon_target: &Path,
    canon_home: &Path,
    raw: &[WorktreeInfo],
    expected: Option<&WorktreeIdentity>,
) -> Result<VerifiedWorktreeTarget, WorktreeError> {
    if canon_target.parent().is_none() {
        return Err(WorktreeError::UnsafeRemoval(
            "cannot remove filesystem root",
        ));
    }
    if canon_target == canon_repo || canon_repo.starts_with(canon_target) {
        return Err(WorktreeError::UnsafeRemoval(
            "cannot remove repository root or an ancestor of it",
        ));
    }
    if canon_target == canon_home || canon_home.starts_with(canon_target) {
        return Err(WorktreeError::UnsafeRemoval(
            "cannot remove host home directory or an ancestor of it",
        ));
    }

    let _ = verify_worktree_inventory_complete(repo_root, Some(canon_target), raw)?;

    let mut matched_entry: Option<(usize, &WorktreeInfo)> = None;
    let mut canonical_entries = Vec::with_capacity(raw.len());
    for (idx, wt) in raw.iter().enumerate() {
        let wt_canon = canonicalize_strict_opt(&wt.path)?;
        if wt_canon.as_deref() == Some(canon_target) {
            if matched_entry.is_some() {
                return Err(WorktreeError::UnsafeRemoval(
                    "ambiguous duplicate worktree registration",
                ));
            }
            matched_entry = Some((idx, wt));
        }
        canonical_entries.push(wt_canon);
    }

    let Some((matched_idx, matched)) = matched_entry else {
        return Err(WorktreeError::WorktreeNotFound);
    };
    if matched_idx == 0 || matched.bare {
        return Err(WorktreeError::UnsafeRemoval(
            "cannot remove main or bare worktree",
        ));
    }
    if matched.locked {
        return Err(WorktreeError::UnsafeRemoval(
            "cannot remove locked worktree",
        ));
    }

    for (other_idx, other) in raw.iter().enumerate() {
        if other_idx == matched_idx {
            continue;
        }
        let is_nested = if let Some(other_canon) = &canonical_entries[other_idx] {
            other_canon != canon_target && other_canon.starts_with(canon_target)
        } else {
            let other_norm: PathBuf = other.path.components().collect();
            let other_best = canonicalize_best_effort(&other.path);
            (other_norm != canon_target && other_norm.starts_with(canon_target))
                || (other_best != canon_target && other_best.starts_with(canon_target))
        };
        if is_nested {
            return Err(WorktreeError::UnsafeRemoval(
                "worktree contains a nested registered worktree",
            ));
        }
    }

    let canon_gitdir = verify_worktree_backlink_in_repo(repo_root, canon_target)?;

    let live_identity = read_head_and_branch_base(canon_target)?;
    let live_head_opt = match &live_identity.head {
        WorktreeHead::Unborn => None,
        WorktreeHead::Commit(sha) => Some(sha.as_str()),
    };
    if live_identity.branch != matched.branch || live_head_opt != matched.head_sha.as_deref() {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree identity changed or does not match registration",
        ));
    }
    if let Some(exp) = expected
        && (live_identity.branch != exp.branch || !head_matches_expected(live_head_opt, &exp.head))
    {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree branch or HEAD changed before removal",
        ));
    }

    Ok(VerifiedWorktreeTarget {
        matched_idx,
        canon_gitdir,
        live_identity,
    })
}

fn check_rebase_dir_branch_in_use(rebase_dir: &Path, full_ref: &[u8]) -> Result<(), WorktreeError> {
    let meta = match std::fs::symlink_metadata(rebase_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {
            return Err(WorktreeError::UnsafeRemoval(
                "could not verify branch exclusivity across worktrees",
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(WorktreeError::UnsafeRemoval(
            "could not verify branch exclusivity across worktrees",
        ));
    }
    let head_name_file = rebase_dir.join("head-name");
    let hn_meta = std::fs::symlink_metadata(&head_name_file).map_err(|_| {
        WorktreeError::UnsafeRemoval("could not verify branch exclusivity across worktrees")
    })?;
    if hn_meta.file_type().is_symlink() || !hn_meta.is_file() {
        return Err(WorktreeError::UnsafeRemoval(
            "could not verify branch exclusivity across worktrees",
        ));
    }
    let hn_raw = std::fs::read(&head_name_file).map_err(|_| {
        WorktreeError::UnsafeRemoval("could not verify branch exclusivity across worktrees")
    })?;
    if strip_single_crlf_end(&hn_raw) == full_ref {
        return Err(WorktreeError::UnsafeRemoval(
            "created branch is in use by a rebase in another worktree",
        ));
    }
    let update_refs_file = rebase_dir.join("update-refs");
    match std::fs::symlink_metadata(&update_refs_file) {
        Ok(ur_meta) => {
            if ur_meta.file_type().is_symlink() || !ur_meta.is_file() {
                return Err(WorktreeError::UnsafeRemoval(
                    "could not verify branch exclusivity across worktrees",
                ));
            }
            let ur_raw = std::fs::read(&update_refs_file).map_err(|_| {
                WorktreeError::UnsafeRemoval("could not verify branch exclusivity across worktrees")
            })?;
            if ur_raw
                .split(|&b| b == b'\n')
                .any(|line| line.strip_suffix(b"\r").unwrap_or(line) == full_ref)
            {
                return Err(WorktreeError::UnsafeRemoval(
                    "created branch is in use by a rebase in another worktree",
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(WorktreeError::UnsafeRemoval(
                "could not verify branch exclusivity across worktrees",
            ));
        }
    }
    Ok(())
}

fn check_gitdir_branch_in_use(
    gitdir: &Path,
    full_ref: &[u8],
    branch: &str,
) -> Result<(), WorktreeError> {
    let head_file = gitdir.join("HEAD");
    let head_meta = std::fs::symlink_metadata(&head_file).map_err(|_| {
        WorktreeError::UnsafeRemoval("could not verify branch exclusivity across worktrees")
    })?;
    if head_meta.file_type().is_symlink() || !head_meta.is_file() {
        return Err(WorktreeError::UnsafeRemoval(
            "could not verify branch exclusivity across worktrees",
        ));
    }
    let head_raw = std::fs::read(&head_file).map_err(|_| {
        WorktreeError::UnsafeRemoval("could not verify branch exclusivity across worktrees")
    })?;
    if let Some(rest) = strip_single_crlf_end(&head_raw).strip_prefix(b"ref:") {
        let start = rest
            .iter()
            .position(|b| !matches!(b, b' ' | b'\t'))
            .unwrap_or(rest.len());
        if &rest[start..] == full_ref {
            return Err(WorktreeError::UnsafeRemoval(
                "created branch is checked out in another worktree",
            ));
        }
    }

    for dir_name in ["rebase-merge", "rebase-apply"] {
        check_rebase_dir_branch_in_use(&gitdir.join(dir_name), full_ref)?;
    }

    let bisect_file = gitdir.join("BISECT_START");
    match std::fs::symlink_metadata(&bisect_file) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(WorktreeError::UnsafeRemoval(
                    "could not verify branch exclusivity across worktrees",
                ));
            }
            let bisect_raw = std::fs::read(&bisect_file).map_err(|_| {
                WorktreeError::UnsafeRemoval("could not verify branch exclusivity across worktrees")
            })?;
            if strip_single_crlf_end(&bisect_raw) == branch.as_bytes() {
                return Err(WorktreeError::UnsafeRemoval(
                    "created branch is in use by a bisect in another worktree",
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(WorktreeError::UnsafeRemoval(
                "could not verify branch exclusivity across worktrees",
            ));
        }
    }
    Ok(())
}

fn verify_branch_unused_in_worktrees(
    repo_root: &Path,
    branch: &str,
    exclude: Option<(&Path, &Path)>,
    use_base_cmd: bool,
) -> Result<(), WorktreeError> {
    let raw = if use_base_cmd {
        list_worktrees_raw_base(repo_root)?
    } else {
        list_worktrees_raw(repo_root)?
    };
    let (canon_common_dir, linked_gitdirs) =
        verify_worktree_inventory_complete(repo_root, None, &raw)?;
    let exclude_wt = exclude.map(|(wt, _)| wt);
    let exclude_gd = exclude.map(|(_, gd)| gd);
    for wt in &raw {
        if let Some(ex_wt) = exclude_wt
            && canonicalize_strict_opt(&wt.path)?.as_deref() == Some(ex_wt)
        {
            continue;
        }
        if wt.branch.as_deref() == Some(branch) {
            return Err(WorktreeError::UnsafeRemoval(
                "created branch is checked out in another worktree",
            ));
        }
    }

    let full_ref = format!("refs/heads/{branch}");
    for gd in std::iter::once(canon_common_dir).chain(linked_gitdirs) {
        if exclude_gd.is_some_and(|ex_gd| gd == ex_gd) {
            continue;
        }
        check_gitdir_branch_in_use(&gd, full_ref.as_bytes(), branch)?;
    }
    Ok(())
}

fn validate_created_branch_before_removal(
    repo_root: &Path,
    branch: &str,
    canon_target: &Path,
    canon_gitdir: &Path,
    matched_idx: usize,
    raw: &[WorktreeInfo],
    use_base_cmd: bool,
) -> Result<(), WorktreeError> {
    if raw[matched_idx].branch.as_deref() != Some(branch) {
        return Err(WorktreeError::UnsafeRemoval(
            "created branch does not match worktree branch",
        ));
    }
    let ref_name = format!("refs/heads/{branch}");
    if read_symbolic_ref_base(repo_root, &ref_name)?.is_some() {
        return Err(WorktreeError::UnsafeRemoval(
            "created branch is a symbolic ref",
        ));
    }
    verify_branch_unused_in_worktrees(
        repo_root,
        branch,
        Some((canon_target, canon_gitdir)),
        use_base_cmd,
    )
}

fn check_unmerged_worktree(repo_root: &Path, canon_target: &Path) -> Result<(), WorktreeError> {
    if let Some(wt_head) = current_head(canon_target)? {
        let is_unmerged = match current_head(repo_root)? {
            Some(main_head) => {
                wt_head != main_head && !is_ancestor(repo_root, &wt_head, &main_head)?
            }
            None => true,
        };
        if is_unmerged {
            return Err(WorktreeError::UnmergedWorktree);
        }
    }
    Ok(())
}

fn check_no_untracked_or_ignored_files_base(
    canon_target: &Path,
    canon_gitdir: &Path,
) -> Result<(), WorktreeError> {
    let out = git_bound_base_cmd(canon_target, canon_gitdir)
        .args(["-c", "core.ignorecase=false", "ls-files", "--others", "-z"])
        .output()?;
    if !out.status.success() {
        return Err(git_failed("ls-files", &out.stderr));
    }
    if !out.stdout.is_empty() {
        return Err(WorktreeError::DirtyWorktree);
    }
    Ok(())
}

fn run_git_with_nul_stdin<'a>(
    cmd: &mut Command,
    items: impl IntoIterator<Item = &'a [u8]>,
) -> Result<std::process::Output, WorktreeError> {
    let mut tmp = tempfile::tempfile()?;
    {
        let mut writer = BufWriter::new(&mut tmp);
        for item in items {
            writer.write_all(item)?;
            writer.write_all(b"\0")?;
        }
        writer.flush()?;
    }
    tmp.seek(SeekFrom::Start(0))?;
    Ok(cmd.stdin(Stdio::from(tmp)).output()?)
}

fn check_index_clean_base(
    canon_target: &Path,
    canon_gitdir: &Path,
    expected_tree: &str,
    require_empty_index: bool,
) -> Result<BTreeSet<Vec<u8>>, WorktreeError> {
    let flags_out = git_bound_base_cmd(canon_target, canon_gitdir)
        .args(["ls-files", "-v", "-z"])
        .output()?;
    if !flags_out.status.success() {
        return Err(git_failed("ls-files", &flags_out.stderr));
    }
    if require_empty_index {
        if !flags_out.stdout.is_empty() {
            return Err(WorktreeError::DirtyWorktree);
        }
        return Ok(BTreeSet::new());
    }
    let mut skip_worktree_paths = BTreeSet::new();
    for entry in flags_out.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        if entry.starts_with(b"H ") {
            continue;
        }
        if let Some(path) = entry.strip_prefix(b"S ")
            && !path.is_empty()
        {
            skip_worktree_paths.insert(path.to_vec());
            continue;
        }
        return Err(WorktreeError::DirtyWorktree);
    }
    if !skip_worktree_paths.is_empty() {
        let sparse_cfg = git_bound_base_cmd(canon_target, canon_gitdir)
            .args(["config", "--bool", "--get", "core.sparseCheckout"])
            .output()?;
        if !sparse_cfg.status.success() || sparse_cfg.stdout.trim_ascii() != b"true" {
            return Err(WorktreeError::DirtyWorktree);
        }
        let mut rules_cmd = git_bound_base_cmd(canon_target, canon_gitdir);
        rules_cmd.args(["sparse-checkout", "check-rules", "-z"]);
        let rules_out = run_git_with_nul_stdin(
            &mut rules_cmd,
            skip_worktree_paths.iter().map(Vec::as_slice),
        )?;
        if !rules_out.status.success() || !rules_out.stdout.is_empty() {
            return Err(WorktreeError::DirtyWorktree);
        }
    }
    let diff_out = git_bound_base_cmd(canon_target, canon_gitdir)
        .args([
            "diff-index",
            "--cached",
            "--quiet",
            "--ignore-submodules=none",
            expected_tree,
            "--",
        ])
        .output()?;
    if diff_out.status.success() {
        return Ok(skip_worktree_paths);
    }
    if diff_out.status.code() == Some(1) && diff_out.stderr.is_empty() {
        return Err(WorktreeError::DirtyWorktree);
    }
    Err(git_failed("diff-index", &diff_out.stderr))
}

fn check_clean_status_porcelain_z(
    canon_target: &Path,
    canon_gitdir: &Path,
    allow_worktree_delete_only: bool,
) -> Result<(), WorktreeError> {
    let out = git_bound_cmd(canon_target, canon_gitdir)?
        .env("GIT_OPTIONAL_LOCKS", "0")
        .args([
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--ignored=matching",
            "-z",
        ])
        .output()?;
    if !out.status.success() {
        return Err(git_failed("status", &out.stderr));
    }
    for entry in out.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        if !allow_worktree_delete_only || !entry.starts_with(b" D ") {
            return Err(WorktreeError::DirtyWorktree);
        }
    }
    Ok(())
}

struct TreeManifest {
    regular_files: Vec<Vec<u8>>,
    symlinks: Vec<Vec<u8>>,
    gitlinks: BTreeSet<Vec<u8>>,
}

fn list_tree_entries_base(
    canon_gitdir: &Path,
    expected_tree: &str,
) -> Result<TreeManifest, WorktreeError> {
    if expected_tree == EMPTY_TREE_SHA {
        return Ok(TreeManifest {
            regular_files: Vec::new(),
            symlinks: Vec::new(),
            gitlinks: BTreeSet::new(),
        });
    }
    let out = git_base_cmd(canon_gitdir)
        .arg("--git-dir")
        .arg(canon_gitdir)
        .args(["ls-tree", "-r", "-z", expected_tree])
        .output()?;
    if !out.status.success() {
        return Err(git_failed("ls-tree", &out.stderr));
    }
    let mut regular_files = Vec::new();
    let mut symlinks = Vec::new();
    let mut gitlinks = BTreeSet::new();
    for entry in out.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
            return Err(WorktreeError::DirtyWorktree);
        };
        let header = &entry[..tab_pos];
        let rel_path = &entry[tab_pos + 1..];
        let mut fields = header.split(|&b| b == b' ');
        let (Some(mode), Some(obj_type), Some(oid_bytes), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(WorktreeError::DirtyWorktree);
        };
        if rel_path.is_empty() {
            return Err(WorktreeError::DirtyWorktree);
        }
        let oid_hex = std::str::from_utf8(oid_bytes)
            .map_err(|_| WorktreeError::DirtyWorktree)?
            .to_ascii_lowercase();
        validate_commit_sha(&oid_hex).map_err(|_| WorktreeError::DirtyWorktree)?;
        if mode == b"160000" && obj_type == b"commit" {
            if !gitlinks.insert(rel_path.to_vec()) {
                return Err(WorktreeError::DirtyWorktree);
            }
        } else if obj_type == b"blob" && matches!(mode, b"100644" | b"100755") {
            regular_files.push(rel_path.to_vec());
        } else if obj_type == b"blob" && mode == b"120000" {
            symlinks.push(rel_path.to_vec());
        } else {
            return Err(WorktreeError::DirtyWorktree);
        }
    }
    Ok(TreeManifest {
        regular_files,
        symlinks,
        gitlinks,
    })
}

fn check_partial_checkout_paths_in_manifest(
    canon_target: &Path,
    manifest: &TreeManifest,
) -> Result<(), WorktreeError> {
    let mut tracked_files = BTreeSet::new();
    let mut allowed_dirs = BTreeSet::new();
    for path in manifest.regular_files.iter().chain(&manifest.symlinks) {
        tracked_files.insert(path.as_slice());
        add_parent_prefixes(path, &mut allowed_dirs);
    }
    for path in &manifest.gitlinks {
        add_parent_prefixes(path, &mut allowed_dirs);
    }

    let mut stack = vec![(canon_target.to_path_buf(), Vec::<u8>::new())];
    while let Some((dir_path, rel_prefix)) = stack.pop() {
        for entry in std::fs::read_dir(&dir_path)? {
            let entry = entry?;
            let name_os = entry.file_name();
            let name_bytes = os_str_to_bytes(&name_os)?;
            if rel_prefix.is_empty() && name_bytes == b".git" {
                continue;
            }
            if name_bytes == b".git" {
                return Err(WorktreeError::DirtyWorktree);
            }
            let mut rel = Vec::with_capacity(rel_prefix.len() + 1 + name_bytes.len());
            if !rel_prefix.is_empty() {
                rel.extend_from_slice(&rel_prefix);
                rel.push(b'/');
            }
            rel.extend_from_slice(name_bytes);
            let full_path = entry.path();
            let meta = std::fs::symlink_metadata(&full_path)?;
            if !meta.file_type().is_symlink() && meta.is_dir() {
                if manifest.gitlinks.contains(&rel) {
                    if std::fs::read_dir(&full_path)?.next().is_some() {
                        return Err(WorktreeError::DirtyWorktree);
                    }
                } else if allowed_dirs.contains(&rel) {
                    stack.push((full_path, rel));
                } else {
                    return Err(WorktreeError::DirtyWorktree);
                }
            } else if !tracked_files.contains(rel.as_slice()) {
                return Err(WorktreeError::DirtyWorktree);
            }
        }
    }
    Ok(())
}

fn add_parent_prefixes(path: &[u8], out: &mut BTreeSet<Vec<u8>>) {
    for (idx, &byte) in path.iter().enumerate() {
        if byte == b'/' && idx > 0 {
            out.insert(path[..idx].to_vec());
        }
    }
}

fn check_empty_gitlink_dirs_and_no_nested_dot_git(
    canon_target: &Path,
    gitlinks: &BTreeSet<Vec<u8>>,
) -> Result<(), WorktreeError> {
    let mut stack = vec![(canon_target.to_path_buf(), Vec::<u8>::new())];
    while let Some((dir_path, rel_prefix)) = stack.pop() {
        for entry in std::fs::read_dir(&dir_path)? {
            let entry = entry?;
            let name_os = entry.file_name();
            let name_bytes = os_str_to_bytes(&name_os)?;
            if rel_prefix.is_empty() && name_bytes == b".git" {
                continue;
            }
            if name_bytes == b".git" {
                return Err(WorktreeError::DirtyWorktree);
            }
            let mut rel = Vec::with_capacity(rel_prefix.len() + 1 + name_bytes.len());
            if !rel_prefix.is_empty() {
                rel.extend_from_slice(&rel_prefix);
                rel.push(b'/');
            }
            rel.extend_from_slice(name_bytes);
            let full_path = entry.path();
            let meta = std::fs::symlink_metadata(&full_path)?;
            if !meta.file_type().is_symlink() && meta.is_dir() {
                if gitlinks.contains(&rel) {
                    if std::fs::read_dir(&full_path)?.next().is_some() {
                        return Err(WorktreeError::DirtyWorktree);
                    }
                } else {
                    stack.push((full_path, rel));
                }
            } else if gitlinks.contains(&rel) {
                return Err(WorktreeError::DirtyWorktree);
            }
        }
    }
    Ok(())
}

fn check_zero_stat_diff_against_tree(
    canon_target: &Path,
    canon_gitdir: &Path,
    expected_tree: &str,
    allow_worktree_delete_only: bool,
    sparse_excluded: &BTreeSet<Vec<u8>>,
) -> Result<(), WorktreeError> {
    if expected_tree == EMPTY_TREE_SHA {
        return Ok(());
    }
    let tmp_dir = tempfile::TempDir::new()?;
    let tmp_index = tmp_dir.path().join("index");
    let read_out = git_bound_cmd(canon_target, canon_gitdir)?
        .env("GIT_INDEX_FILE", &tmp_index)
        .args(["read-tree", "-m", expected_tree])
        .output()?;
    if !read_out.status.success() {
        return Err(git_failed("read-tree", &read_out.stderr));
    }
    let attr_tree_cfg = format!("attr.tree={expected_tree}");
    let refresh_out = git_bound_base_cmd(canon_target, canon_gitdir)
        .env("GIT_INDEX_FILE", &tmp_index)
        .args([
            "-c",
            "core.filemode=true",
            "-c",
            "diff.ignoreSubmodules=none",
            "-c",
            &attr_tree_cfg,
            "update-index",
            "-q",
            "--ignore-submodules",
            "--refresh",
        ])
        .output()?;
    if !matches!(refresh_out.status.code(), Some(0 | 1)) {
        return Err(git_failed("update-index", &refresh_out.stderr));
    }
    let diff_out = git_bound_base_cmd(canon_target, canon_gitdir)
        .env("GIT_INDEX_FILE", &tmp_index)
        .args([
            "-c",
            "core.filemode=true",
            "-c",
            "diff.ignoreSubmodules=none",
            "-c",
            &attr_tree_cfg,
            "diff-index",
            "--raw",
            "-z",
            "--no-renames",
            "--ignore-submodules=none",
            expected_tree,
            "--",
        ])
        .output()?;
    if !diff_out.status.success() {
        return Err(git_failed("diff-index", &diff_out.stderr));
    }
    let mut parts = diff_out.stdout.split(|&b| b == 0);
    while let Some(meta) = parts.next() {
        if meta.is_empty() {
            continue;
        }
        let Some(path) = parts.next() else {
            return Err(WorktreeError::DirtyWorktree);
        };
        if !meta.starts_with(b":") || path.is_empty() {
            return Err(WorktreeError::DirtyWorktree);
        }
        if meta.ends_with(b" D") {
            if allow_worktree_delete_only {
                continue;
            }
            if sparse_excluded.contains(path)
                && matches!(
                    std::fs::symlink_metadata(canon_target.join(bytes_to_path(path)?)),
                    Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
                )
            {
                continue;
            }
        }
        return Err(WorktreeError::DirtyWorktree);
    }
    Ok(())
}

fn check_ident_files_match_pinned_checkout(
    canon_target: &Path,
    canon_gitdir: &Path,
    expected_tree: &str,
    regular_files: &[Vec<u8>],
    sparse_excluded: &BTreeSet<Vec<u8>>,
    allow_worktree_delete_only: bool,
) -> Result<(), WorktreeError> {
    if expected_tree == EMPTY_TREE_SHA || regular_files.is_empty() {
        return Ok(());
    }
    let attr_tree_cfg = format!("attr.tree={expected_tree}");
    let mut attr_cmd = git_bound_base_cmd(canon_target, canon_gitdir);
    attr_cmd.args(["-c", &attr_tree_cfg, "check-attr", "--stdin", "-z", "ident"]);
    let attr_out = run_git_with_nul_stdin(&mut attr_cmd, regular_files.iter().map(Vec::as_slice))?;
    if !attr_out.status.success() {
        return Err(git_failed("check-attr", &attr_out.stderr));
    }

    let mut parts = attr_out.stdout.split(|&b| b == 0);
    while let Some(path) = parts.next() {
        if path.is_empty() {
            break;
        }
        let (Some(_attr), Some(val)) = (parts.next(), parts.next()) else {
            return Err(WorktreeError::DirtyWorktree);
        };
        if val != b"set" {
            continue;
        }
        let rel_os = bytes_to_path(path)?;
        let full_path = canon_target.join(&rel_os);
        match std::fs::symlink_metadata(&full_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if allow_worktree_delete_only || sparse_excluded.contains(path) {
                    continue;
                }
                return Err(WorktreeError::DirtyWorktree);
            }
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {}
            Ok(_) | Err(_) => return Err(WorktreeError::DirtyWorktree),
        }
        let mut spec = OsString::from(format!("{expected_tree}:"));
        spec.push(&rel_os);
        let expected_out = git_bound_cmd(canon_target, canon_gitdir)?
            .args(["-c", &attr_tree_cfg, "cat-file", "--filters"])
            .arg(&spec)
            .output()?;
        if !expected_out.status.success() {
            return Err(git_failed("cat-file", &expected_out.stderr));
        }
        if expected_out.stdout != std::fs::read(&full_path)? {
            return Err(WorktreeError::DirtyWorktree);
        }
    }
    Ok(())
}

fn check_emulated_symlinks_match_pinned_blob(
    canon_target: &Path,
    canon_gitdir: &Path,
    expected_tree: &str,
    symlinks: &[Vec<u8>],
    sparse_excluded: &BTreeSet<Vec<u8>>,
    allow_worktree_delete_only: bool,
) -> Result<(), WorktreeError> {
    if expected_tree == EMPTY_TREE_SHA || symlinks.is_empty() {
        return Ok(());
    }
    for rel in symlinks {
        let rel_os = bytes_to_path(rel)?;
        let full_path = canon_target.join(&rel_os);
        match std::fs::symlink_metadata(&full_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if allow_worktree_delete_only || sparse_excluded.contains(rel) {
                    continue;
                }
                return Err(WorktreeError::DirtyWorktree);
            }
            Ok(meta) if meta.file_type().is_symlink() => continue,
            Ok(meta) if meta.is_file() => {}
            Ok(_) | Err(_) => return Err(WorktreeError::DirtyWorktree),
        }
        // Under `core.symlinks=false`, Git writes the raw mode-120000 blob bytes directly
        // without running `ident`, `eol`, or encoding filters.
        let mut spec = OsString::from(format!("{expected_tree}:"));
        spec.push(&rel_os);
        let expected_out = git_bound_base_cmd(canon_target, canon_gitdir)
            .args(["cat-file", "blob"])
            .arg(&spec)
            .output()?;
        if !expected_out.status.success() {
            return Err(git_failed("cat-file", &expected_out.stderr));
        }
        if expected_out.stdout != std::fs::read(&full_path)? {
            return Err(WorktreeError::DirtyWorktree);
        }
    }
    Ok(())
}

fn check_no_pending_target_op_markers(canon_gitdir: &Path) -> Result<(), WorktreeError> {
    for marker in [
        "MERGE_HEAD",
        "MERGE_MSG",
        "MERGE_MODE",
        "MERGE_AUTOSTASH",
        "MERGE_RR",
        "AUTO_MERGE",
        "SQUASH_MSG",
        "TAG_EDITMSG",
        "NOTES_EDITMSG",
        "REBASE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "BISECT_LOG",
        "BISECT_START",
        "BISECT_NAMES",
        "BISECT_EXPECTED_REV",
        "BISECT_ANCESTORS_OK",
        "BISECT_RUN",
        "NOTES_MERGE_WORKTREE",
        "NOTES_MERGE_PARTIAL",
        "NOTES_MERGE_REF",
        "rebase-merge",
        "rebase-apply",
        "sequencer",
        "index.lock",
        "HEAD.lock",
    ] {
        match std::fs::symlink_metadata(canon_gitdir.join(marker)) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) | Err(_) => return Err(WorktreeError::DirtyWorktree),
        }
    }
    let entries = std::fs::read_dir(canon_gitdir).map_err(|_| WorktreeError::DirtyWorktree)?;
    for entry in entries {
        let entry = entry.map_err(|_| WorktreeError::DirtyWorktree)?;
        let name = entry.file_name();
        let bytes = os_str_to_bytes(&name)?;
        if bytes.ends_with(b"_AUTOSTASH")
            || bytes.ends_with(b".lock")
            || bytes.starts_with(b"NOTES_MERGE_")
            || bytes.starts_with(b"BISECT_")
        {
            return Err(WorktreeError::DirtyWorktree);
        }
    }
    Ok(())
}

fn check_no_pending_target_ops_git_refs(canon_gitdir: &Path) -> Result<(), WorktreeError> {
    let root_out = git_base_cmd(canon_gitdir)
        .arg("--git-dir")
        .arg(canon_gitdir)
        .args([
            "for-each-ref",
            "--include-root-refs",
            "--exclude=refs/",
            "--format=%(refname)",
        ])
        .output()?;
    if !root_out.status.success() {
        return Err(WorktreeError::DirtyWorktree);
    }
    for line in root_out.stdout.split(|&b| b == b'\n') {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.is_empty() {
            continue;
        }
        if !matches!(trimmed, b"HEAD" | b"ORIG_HEAD" | b"FETCH_HEAD") {
            return Err(WorktreeError::DirtyWorktree);
        }
    }

    let ns_out = git_base_cmd(canon_gitdir)
        .arg("--git-dir")
        .arg(canon_gitdir)
        .args([
            "for-each-ref",
            "--format=%(refname)",
            "refs/bisect",
            "refs/rewritten",
            "refs/worktree",
        ])
        .output()?;
    if !ns_out.status.success() || !ns_out.stdout.is_empty() {
        return Err(WorktreeError::DirtyWorktree);
    }

    for ref_name in [
        "MERGE_HEAD",
        "MERGE_AUTOSTASH",
        "AUTO_MERGE",
        "REBASE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "BISECT_EXPECTED_REV",
        "NOTES_MERGE_PARTIAL",
        "NOTES_MERGE_REF",
    ] {
        let sym_out = git_base_cmd(canon_gitdir)
            .arg("--git-dir")
            .arg(canon_gitdir)
            .args(["symbolic-ref", "--quiet", ref_name])
            .output()?;
        if sym_out.status.code() != Some(1) || !sym_out.stderr.is_empty() {
            return Err(WorktreeError::DirtyWorktree);
        }
        let ex_out = git_base_cmd(canon_gitdir)
            .arg("--git-dir")
            .arg(canon_gitdir)
            .args(["show-ref", "--exists", "--", ref_name])
            .output()?;
        if ex_out.status.code() != Some(2) {
            return Err(WorktreeError::DirtyWorktree);
        }
    }
    check_no_private_or_dangling_worktree_refs(canon_gitdir)
}

fn check_no_private_or_dangling_worktree_refs(canon_gitdir: &Path) -> Result<(), WorktreeError> {
    match std::fs::symlink_metadata(canon_gitdir.join("reftable")) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(WorktreeError::DirtyWorktree);
            }
            check_reftable_private_refs_empty(&canon_gitdir.join("reftable"))?;
            for subdir in ["refs/worktree", "refs/bisect", "refs/rewritten"] {
                check_dir_has_no_non_dir_entries(&canon_gitdir.join(subdir))?;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            check_dir_has_no_non_dir_entries(&canon_gitdir.join("refs"))?;
            check_no_private_root_ref_files(canon_gitdir)?;
        }
        Err(_) => return Err(WorktreeError::DirtyWorktree),
    }
    Ok(())
}

fn check_dir_has_no_non_dir_entries(root: &Path) -> Result<(), WorktreeError> {
    match std::fs::symlink_metadata(root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
        Ok(_) | Err(_) => return Err(WorktreeError::DirtyWorktree),
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|_| WorktreeError::DirtyWorktree)? {
            let entry = entry.map_err(|_| WorktreeError::DirtyWorktree)?;
            let path = entry.path();
            let meta =
                std::fs::symlink_metadata(&path).map_err(|_| WorktreeError::DirtyWorktree)?;
            if !meta.file_type().is_symlink() && meta.is_dir() {
                stack.push(path);
            } else {
                return Err(WorktreeError::DirtyWorktree);
            }
        }
    }
    Ok(())
}

fn check_no_private_root_ref_files(canon_gitdir: &Path) -> Result<(), WorktreeError> {
    for entry in std::fs::read_dir(canon_gitdir).map_err(|_| WorktreeError::DirtyWorktree)? {
        let entry = entry.map_err(|_| WorktreeError::DirtyWorktree)?;
        let name = entry.file_name();
        let bytes = os_str_to_bytes(&name)?;
        if matches!(
            bytes,
            b"HEAD"
                | b"ORIG_HEAD"
                | b"FETCH_HEAD"
                | b"COMMIT_EDITMSG"
                | b"gitdir"
                | b"commondir"
                | b"index"
                | b"config.worktree"
                | b"description"
                | b"shallow"
                | b"packed-refs"
        ) {
            continue;
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|_| WorktreeError::DirtyWorktree)?;
        if !meta.file_type().is_symlink() && meta.is_dir() {
            continue;
        }
        if !meta.file_type().is_symlink() && meta.is_file() {
            let mut prefix = [0u8; 4];
            let mut file = std::fs::File::open(&path).map_err(|_| WorktreeError::DirtyWorktree)?;
            let read_len = file
                .read(&mut prefix)
                .map_err(|_| WorktreeError::DirtyWorktree)?;
            if read_len == 4 && &prefix == b"ref:" {
                return Err(WorktreeError::DirtyWorktree);
            }
        }
        let ex_out = git_base_cmd(canon_gitdir)
            .arg("--git-dir")
            .arg(canon_gitdir)
            .args(["show-ref", "--exists", "--"])
            .arg(&name)
            .output()?;
        if ex_out.status.code() != Some(2) {
            return Err(WorktreeError::DirtyWorktree);
        }
    }
    Ok(())
}

fn check_reftable_private_refs_empty(reftable_dir: &Path) -> Result<(), WorktreeError> {
    let tables_list_path = reftable_dir.join("tables.list");
    let list_meta =
        std::fs::symlink_metadata(&tables_list_path).map_err(|_| WorktreeError::DirtyWorktree)?;
    if list_meta.file_type().is_symlink() || !list_meta.is_file() {
        return Err(WorktreeError::DirtyWorktree);
    }
    let list_bytes = std::fs::read(&tables_list_path).map_err(|_| WorktreeError::DirtyWorktree)?;
    let mut live_refs = BTreeSet::new();
    for raw_line in list_bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.contains(&b'/') || line.contains(&b'\\') || line.contains(&0) || line == b".." {
            return Err(WorktreeError::DirtyWorktree);
        }
        let table_path = reftable_dir.join(bytes_to_path(line)?);
        let meta =
            std::fs::symlink_metadata(&table_path).map_err(|_| WorktreeError::DirtyWorktree)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(WorktreeError::DirtyWorktree);
        }
        let data = std::fs::read(&table_path).map_err(|_| WorktreeError::DirtyWorktree)?;
        parse_reftable_file_into(&data, &mut live_refs)?;
    }
    for ref_name in live_refs {
        if !matches!(ref_name.as_slice(), b"HEAD" | b"ORIG_HEAD" | b"FETCH_HEAD") {
            return Err(WorktreeError::DirtyWorktree);
        }
    }
    Ok(())
}

fn parse_reftable_file_into(
    data: &[u8],
    live_refs: &mut BTreeSet<Vec<u8>>,
) -> Result<(), WorktreeError> {
    if data.len() < 24 || &data[..4] != b"REFT" {
        return Err(WorktreeError::DirtyWorktree);
    }
    let (hdr_len, footer_len, hash_size) = match data[4] {
        1 => (24usize, 68usize, 20usize),
        2 => {
            if data.len() < 28 {
                return Err(WorktreeError::DirtyWorktree);
            }
            let hs = match &data[24..28] {
                b"sha1" => 20usize,
                b"s256" => 32usize,
                _ => return Err(WorktreeError::DirtyWorktree),
            };
            (28usize, 72usize, hs)
        }
        _ => return Err(WorktreeError::DirtyWorktree),
    };
    let limit = data
        .len()
        .checked_sub(footer_len)
        .ok_or(WorktreeError::DirtyWorktree)?;
    if limit < hdr_len {
        return Err(WorktreeError::DirtyWorktree);
    }
    if limit == hdr_len {
        return Ok(());
    }
    let block_size =
        (usize::from(data[5]) << 16) | (usize::from(data[6]) << 8) | usize::from(data[7]);
    let mut pos = 0usize;
    let mut first = true;
    while pos.saturating_add(4) <= limit {
        let bh = if first { hdr_len } else { pos };
        if bh.checked_add(4).is_none_or(|end| end > limit) {
            return Err(WorktreeError::DirtyWorktree);
        }
        let btype = data[bh];
        if btype != b'r' {
            break;
        }
        let blen = (usize::from(data[bh + 1]) << 16)
            | (usize::from(data[bh + 2]) << 8)
            | usize::from(data[bh + 3]);
        let bend = if first {
            blen
        } else {
            pos.checked_add(blen).ok_or(WorktreeError::DirtyWorktree)?
        };
        if bend < bh + 6 || bend > limit {
            return Err(WorktreeError::DirtyWorktree);
        }
        parse_reftable_ref_block(&data[bh + 4..bend], hash_size, live_refs)?;
        pos = if block_size == 0 {
            bend
        } else {
            bend.checked_add(block_size - 1)
                .and_then(|n| n.checked_div(block_size))
                .and_then(|q| q.checked_mul(block_size))
                .ok_or(WorktreeError::DirtyWorktree)?
        };
        first = false;
    }
    Ok(())
}

fn parse_reftable_ref_block(
    block_body: &[u8],
    hash_size: usize,
    live_refs: &mut BTreeSet<Vec<u8>>,
) -> Result<(), WorktreeError> {
    if block_body.len() < 2 {
        return Err(WorktreeError::DirtyWorktree);
    }
    let rc_off = block_body.len() - 2;
    let restart_count = usize::from(u16::from_be_bytes([
        block_body[rc_off],
        block_body[rc_off + 1],
    ]));
    let tail_len = restart_count
        .checked_mul(3)
        .and_then(|n| n.checked_add(2))
        .ok_or(WorktreeError::DirtyWorktree)?;
    let rec_end = block_body
        .len()
        .checked_sub(tail_len)
        .ok_or(WorktreeError::DirtyWorktree)?;
    let mut ptr = 0usize;
    let mut prev = Vec::<u8>::new();
    while ptr < rec_end {
        let prefix_len = read_reftable_varint(block_body, &mut ptr, rec_end)?;
        let suffix_and_type = read_reftable_varint(block_body, &mut ptr, rec_end)?;
        let suffix_len = suffix_and_type >> 3;
        let val_type = suffix_and_type & 7;
        if prefix_len > prev.len() {
            return Err(WorktreeError::DirtyWorktree);
        }
        let suffix_end = ptr
            .checked_add(suffix_len)
            .ok_or(WorktreeError::DirtyWorktree)?;
        if suffix_end > rec_end {
            return Err(WorktreeError::DirtyWorktree);
        }
        let mut key = Vec::with_capacity(prefix_len + suffix_len);
        key.extend_from_slice(&prev[..prefix_len]);
        key.extend_from_slice(&block_body[ptr..suffix_end]);
        ptr = suffix_end;
        let _update_index_delta = read_reftable_varint(block_body, &mut ptr, rec_end)?;
        match val_type {
            0 => {
                live_refs.remove(&key);
            }
            1 => {
                ptr = ptr
                    .checked_add(hash_size)
                    .filter(|&end| end <= rec_end)
                    .ok_or(WorktreeError::DirtyWorktree)?;
                live_refs.insert(key.clone());
            }
            2 => {
                let double_hash = hash_size
                    .checked_mul(2)
                    .ok_or(WorktreeError::DirtyWorktree)?;
                ptr = ptr
                    .checked_add(double_hash)
                    .filter(|&end| end <= rec_end)
                    .ok_or(WorktreeError::DirtyWorktree)?;
                live_refs.insert(key.clone());
            }
            3 => {
                let target_len = read_reftable_varint(block_body, &mut ptr, rec_end)?;
                ptr = ptr
                    .checked_add(target_len)
                    .filter(|&end| end <= rec_end)
                    .ok_or(WorktreeError::DirtyWorktree)?;
                live_refs.insert(key.clone());
            }
            _ => return Err(WorktreeError::DirtyWorktree),
        }
        prev = key;
    }
    if ptr != rec_end {
        return Err(WorktreeError::DirtyWorktree);
    }
    Ok(())
}

fn read_reftable_varint(
    data: &[u8],
    pos: &mut usize,
    limit: usize,
) -> Result<usize, WorktreeError> {
    if *pos >= limit {
        return Err(WorktreeError::DirtyWorktree);
    }
    let mut byte = data[*pos];
    *pos += 1;
    let mut val = usize::from(byte & 0x7f);
    while (byte & 0x80) != 0 {
        if *pos >= limit {
            return Err(WorktreeError::DirtyWorktree);
        }
        byte = data[*pos];
        *pos += 1;
        val = val
            .checked_add(1)
            .and_then(|v| v.checked_mul(128))
            .and_then(|v| v.checked_add(usize::from(byte & 0x7f)))
            .ok_or(WorktreeError::DirtyWorktree)?;
    }
    Ok(val)
}

fn read_commit_body_base(
    canon_gitdir: &Path,
    live_head: &WorktreeHead,
) -> Result<Option<Vec<u8>>, WorktreeError> {
    let WorktreeHead::Commit(sha) = live_head else {
        return Ok(None);
    };
    let cat_out = git_base_cmd(canon_gitdir)
        .arg("--git-dir")
        .arg(canon_gitdir)
        .args(["cat-file", "commit", sha])
        .output()?;
    if !cat_out.status.success() {
        return Err(WorktreeError::DirtyWorktree);
    }
    let Some(split_pos) = cat_out.stdout.windows(2).position(|w| w == b"\n\n") else {
        return Err(WorktreeError::DirtyWorktree);
    };
    Ok(Some(cat_out.stdout[split_pos + 2..].to_vec()))
}

fn check_no_unmatched_commit_editmsg(
    canon_gitdir: &Path,
    live_head: &WorktreeHead,
) -> Result<(), WorktreeError> {
    let path = canon_gitdir.join("COMMIT_EDITMSG");
    match std::fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {}
        Ok(_) | Err(_) => return Err(WorktreeError::DirtyWorktree),
    }
    let raw_msg = std::fs::read(&path)?;
    if raw_msg.is_empty() {
        return Ok(());
    }
    let head_body = read_commit_body_base(canon_gitdir, live_head)?;
    if head_body.as_deref() == Some(raw_msg.as_slice()) {
        return Ok(());
    }
    Err(WorktreeError::DirtyWorktree)
}

fn check_no_pending_target_operations(
    canon_gitdir: &Path,
    live_head: &WorktreeHead,
) -> Result<(), WorktreeError> {
    check_no_pending_target_op_markers(canon_gitdir)?;
    check_no_pending_target_ops_git_refs(canon_gitdir)?;
    check_no_unmatched_commit_editmsg(canon_gitdir, live_head)
}

fn check_clean_working_tree(
    canon_target: &Path,
    canon_gitdir: &Path,
    live_head: &WorktreeHead,
    allow_worktree_delete_only: bool,
) -> Result<(), WorktreeError> {
    let (expected_tree, require_empty_index) = match live_head {
        WorktreeHead::Unborn => (EMPTY_TREE_SHA, true),
        WorktreeHead::Commit(sha) => (sha.as_str(), false),
    };
    check_no_pending_target_operations(canon_gitdir, live_head)?;
    check_no_untracked_or_ignored_files_base(canon_target, canon_gitdir)?;
    check_clean_status_porcelain_z(canon_target, canon_gitdir, allow_worktree_delete_only)?;
    let sparse_excluded = check_index_clean_base(
        canon_target,
        canon_gitdir,
        expected_tree,
        require_empty_index,
    )?;
    let manifest = list_tree_entries_base(canon_gitdir, expected_tree)?;
    check_empty_gitlink_dirs_and_no_nested_dot_git(canon_target, &manifest.gitlinks)?;
    check_zero_stat_diff_against_tree(
        canon_target,
        canon_gitdir,
        expected_tree,
        allow_worktree_delete_only,
        &sparse_excluded,
    )?;
    check_ident_files_match_pinned_checkout(
        canon_target,
        canon_gitdir,
        expected_tree,
        &manifest.regular_files,
        &sparse_excluded,
        allow_worktree_delete_only,
    )?;
    check_emulated_symlinks_match_pinned_blob(
        canon_target,
        canon_gitdir,
        expected_tree,
        &manifest.symlinks,
        &sparse_excluded,
        allow_worktree_delete_only,
    )
}

fn check_tainted_stage_clean(
    canon_target: &Path,
    canon_gitdir: &Path,
    live_head: &WorktreeHead,
    stage: TaintedCleanupStage,
) -> Result<(), WorktreeError> {
    match stage {
        TaintedCleanupStage::NoCheckout => {
            let _ = check_index_clean_base(canon_target, canon_gitdir, EMPTY_TREE_SHA, true)?;
            check_no_pending_target_operations(canon_gitdir, live_head)?;
            verify_target_contains_only_dot_git(canon_target)
        }
        TaintedCleanupStage::PartialCheckout => {
            let WorktreeHead::Commit(sha) = live_head else {
                return Err(WorktreeError::DirtyWorktree);
            };
            check_no_pending_target_operations(canon_gitdir, live_head)?;
            let _ = check_index_clean_base(canon_target, canon_gitdir, EMPTY_TREE_SHA, true)?;
            let manifest = list_tree_entries_base(canon_gitdir, sha)?;
            check_partial_checkout_paths_in_manifest(canon_target, &manifest)?;
            let empty_sparse = BTreeSet::new();
            check_zero_stat_diff_against_tree(
                canon_target,
                canon_gitdir,
                sha,
                true,
                &empty_sparse,
            )?;
            check_ident_files_match_pinned_checkout(
                canon_target,
                canon_gitdir,
                sha,
                &manifest.regular_files,
                &empty_sparse,
                true,
            )?;
            check_emulated_symlinks_match_pinned_blob(
                canon_target,
                canon_gitdir,
                sha,
                &manifest.symlinks,
                &empty_sparse,
                true,
            )
        }
        TaintedCleanupStage::PostReset => {
            check_clean_working_tree(canon_target, canon_gitdir, live_head, true)
        }
    }
}

struct RefDeleteTxn {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    finished: bool,
}

impl RefDeleteTxn {
    fn spawn(repo_root: &Path, use_base_cmd: bool) -> Result<Self, WorktreeError> {
        let mut cmd = if use_base_cmd {
            git_base_cmd(repo_root)
        } else {
            git_cmd(repo_root)?
        };
        let mut child = cmd
            .args(["update-ref", "--no-deref", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| {
            let _ = child.kill();
            let _ = child.wait();
            WorktreeError::GitCommandFailed {
                command: "update-ref",
                detail: "failed to capture stdin pipe".to_owned(),
            }
        })?;
        let Some(stdout) = child.stdout.take() else {
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
            return Err(WorktreeError::GitCommandFailed {
                command: "update-ref",
                detail: "failed to capture stdout pipe".to_owned(),
            });
        };
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            finished: false,
        })
    }

    fn read_ack(&mut self) -> Result<String, WorktreeError> {
        let mut line = String::new();
        self.stdout.read_line(&mut line)?;
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    }

    fn finish_failure(mut self) -> WorktreeError {
        self.finished = true;
        drop(self.stdin.take());
        let mut stderr = Vec::new();
        if let Some(mut err_pipe) = self.child.stderr.take() {
            let _ = err_pipe.read_to_end(&mut stderr);
        }
        let _ = self.child.wait();
        git_failed("update-ref", &stderr)
    }

    fn send_prepare(&mut self, ref_name: &str, old_oid: &str) -> Result<bool, WorktreeError> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Ok(false);
        };
        if write!(stdin, "start\ndelete {ref_name} {old_oid}\nprepare\n").is_err()
            || stdin.flush().is_err()
        {
            return Ok(false);
        }
        let start_ack = self.read_ack()?;
        if start_ack != "start: ok" {
            return Ok(false);
        }
        let prepare_ack = self.read_ack()?;
        Ok(prepare_ack == "prepare: ok")
    }

    fn abort(mut self) {
        self.finished = true;
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.write_all(b"abort\n");
            let _ = stdin.flush();
        }
        let mut discard = String::new();
        let _ = self.stdout.read_line(&mut discard);
        let _ = self.child.wait();
    }

    fn commit(mut self) -> Result<(), WorktreeError> {
        self.finished = true;
        let Some(mut stdin) = self.stdin.take() else {
            return Err(WorktreeError::GitCommandFailed {
                command: "update-ref",
                detail: "stdin pipe closed before commit".to_owned(),
            });
        };
        stdin.write_all(b"commit\n")?;
        stdin.flush()?;
        drop(stdin);
        let ack = self.read_ack()?;
        let mut stderr = Vec::new();
        if let Some(mut err_pipe) = self.child.stderr.take() {
            let _ = err_pipe.read_to_end(&mut stderr);
        }
        let status = self.child.wait()?;
        if ack != "commit: ok" || !status.success() {
            return Err(git_failed("update-ref", &stderr));
        }
        Ok(())
    }
}

impl Drop for RefDeleteTxn {
    fn drop(&mut self) {
        if !self.finished {
            drop(self.stdin.take());
            let _ = self.child.wait();
        }
    }
}

fn probe_branch_ref_presence_base(repo_root: &Path, branch: &str) -> RollbackBranchState {
    let ref_name = format!("refs/heads/{branch}");
    match read_symbolic_ref_base(repo_root, &ref_name) {
        Ok(Some(_)) => return RollbackBranchState::Retained,
        Ok(None) => {}
        Err(_) => return RollbackBranchState::Unknown,
    }
    let Ok(out) = git_base_cmd(repo_root)
        .args(["show-ref", "--exists", "--", &ref_name])
        .output()
    else {
        return RollbackBranchState::Unknown;
    };
    match out.status.code() {
        Some(0) => RollbackBranchState::Retained,
        Some(2) => RollbackBranchState::Absent,
        _ => RollbackBranchState::Unknown,
    }
}

fn delete_created_branch_atomic(
    repo_root: &Path,
    branch: &str,
    pin_head: &WorktreeHead,
    use_base_cmd: bool,
) -> Result<(), WorktreeError> {
    let ref_name = format!("refs/heads/{branch}");
    let WorktreeHead::Commit(old_oid) = pin_head else {
        if read_symbolic_ref_base(repo_root, &ref_name)?.is_some() {
            return Err(WorktreeError::UnsafeRemoval(
                "created branch is a symbolic ref",
            ));
        }
        verify_branch_unused_in_worktrees(repo_root, branch, None, use_base_cmd)?;
        return match probe_branch_ref_presence_base(repo_root, branch) {
            RollbackBranchState::Absent => Ok(()),
            RollbackBranchState::Retained => Err(WorktreeError::UnsafeRemoval(
                "created branch tip changed before rollback",
            )),
            RollbackBranchState::Unknown => Err(WorktreeError::UnsafeRemoval(
                "could not verify unborn branch state",
            )),
        };
    };

    let mut txn = RefDeleteTxn::spawn(repo_root, use_base_cmd)?;
    if !txn.send_prepare(&ref_name, old_oid)? {
        return Err(txn.finish_failure());
    }
    match read_symbolic_ref_base(repo_root, &ref_name) {
        Ok(Some(_)) => {
            txn.abort();
            return Err(WorktreeError::UnsafeRemoval(
                "created branch is a symbolic ref",
            ));
        }
        Ok(None) => {}
        Err(err) => {
            txn.abort();
            return Err(err);
        }
    }
    if let Err(err) = verify_branch_unused_in_worktrees(repo_root, branch, None, use_base_cmd) {
        txn.abort();
        return Err(err);
    }
    txn.commit()
}

fn execute_force_removal(ctx: &RemoveContext<'_>) -> Result<(), WorktreeError> {
    if let WorktreeHead::Commit(ref wt_head) = ctx.live_identity.head
        && match current_head(ctx.repo_root)? {
            Some(main_head) => {
                wt_head != &main_head && !is_ancestor(ctx.repo_root, wt_head, &main_head)?
            }
            None => true,
        }
    {
        let resolved = resolve_rev(ctx.repo_root, &format!("{wt_head}^{{commit}}"))?;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let id_suffix: String = wt_head.chars().take(12).collect();
        validate_id(&id_suffix).map_err(|_| {
            WorktreeError::InvalidRef("reclaimed id must be 1..=64 ASCII [A-Za-z0-9_-] characters")
        })?;
        let ref_name = format!("{RECLAIMED_REF_PREFIX}{ts}-{id_suffix}");
        validate_ref_name(&ref_name)?;
        reverify_before_worktree_remove(ctx, false, false)?;
        let out = git_base_cmd(ctx.repo_root)
            .args(["update-ref", &ref_name, &resolved])
            .output()?;
        if !out.status.success() {
            return Err(git_failed("update-ref", &out.stderr));
        }
    }
    reverify_before_worktree_remove(ctx, false, false)?;
    let out = git_base_cmd(ctx.repo_root)
        .args(["worktree", "remove", "--force"])
        .arg(ctx.canon_target)
        .output()?;
    if !out.status.success() {
        return Err(git_failed("worktree remove", &out.stderr));
    }
    Ok(())
}

struct RemoveContext<'a> {
    repo_root: &'a Path,
    canon_repo: &'a Path,
    canon_target: &'a Path,
    canon_gitdir: &'a Path,
    canon_home: &'a Path,
    created_branch: Option<&'a str>,
    expected: Option<&'a WorktreeIdentity>,
    live_identity: &'a WorktreeIdentity,
}

fn check_no_nested_dot_git_entries(canon_target: &Path) -> Result<(), WorktreeError> {
    let mut stack = vec![(canon_target.to_path_buf(), true)];
    while let Some((dir_path, is_root)) = stack.pop() {
        let entries = std::fs::read_dir(&dir_path).map_err(|_| {
            WorktreeError::UnsafeRemoval(
                "worktree contains unreadable directory during nested-worktree check",
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|_| {
                WorktreeError::UnsafeRemoval(
                    "worktree contains unreadable directory during nested-worktree check",
                )
            })?;
            let name_os = entry.file_name();
            let name_bytes = os_str_to_bytes(&name_os)?;
            if is_root && name_bytes == b".git" {
                continue;
            }
            if name_bytes == b".git" {
                return Err(WorktreeError::UnsafeRemoval(
                    "worktree contains a nested git repository or worktree",
                ));
            }
            let full_path = entry.path();
            let meta = std::fs::symlink_metadata(&full_path).map_err(|_| {
                WorktreeError::UnsafeRemoval(
                    "worktree contains unreadable directory during nested-worktree check",
                )
            })?;
            if !meta.file_type().is_symlink() && meta.is_dir() {
                stack.push((full_path, false));
            }
        }
    }
    Ok(())
}

fn reverify_before_worktree_remove(
    ctx: &RemoveContext<'_>,
    is_tainted: bool,
    require_no_pending_ops: bool,
) -> Result<(), WorktreeError> {
    let meta = match std::fs::symlink_metadata(ctx.canon_target) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(WorktreeError::WorktreeNotFound);
        }
        Err(err) => return Err(WorktreeError::Io(err)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree target changed before removal",
        ));
    }
    if std::fs::canonicalize(ctx.canon_target)? != ctx.canon_target {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree target changed before removal",
        ));
    }
    let raw = if is_tainted {
        list_worktrees_raw_base(ctx.repo_root)?
    } else {
        list_worktrees_raw(ctx.repo_root)?
    };
    let check_id = ctx.expected.unwrap_or(ctx.live_identity);
    let verified = check_worktree_target_safety(
        ctx.repo_root,
        ctx.canon_repo,
        ctx.canon_target,
        ctx.canon_home,
        &raw,
        Some(check_id),
    )?;
    if let Some(branch) = ctx.created_branch {
        validate_created_branch_before_removal(
            ctx.repo_root,
            branch,
            ctx.canon_target,
            &verified.canon_gitdir,
            verified.matched_idx,
            &raw,
            is_tainted,
        )?;
    }
    if require_no_pending_ops {
        check_no_pending_target_operations(&verified.canon_gitdir, &verified.live_identity.head)?;
    } else {
        check_no_nested_dot_git_entries(ctx.canon_target)?;
    }
    Ok(())
}

fn execute_rollback_or_tainted_removal(
    ctx: &RemoveContext<'_>,
    pin_head: &WorktreeHead,
    tainted_stage: Option<TaintedCleanupStage>,
    check_unmerged: bool,
) -> Result<(), WorktreeError> {
    let use_base_cmd = tainted_stage.is_some();
    match tainted_stage {
        None => {
            check_clean_working_tree(
                ctx.canon_target,
                ctx.canon_gitdir,
                &ctx.live_identity.head,
                false,
            )?;
            if check_unmerged {
                check_unmerged_worktree(ctx.repo_root, ctx.canon_target)?;
            }
        }
        Some(stage) => check_tainted_stage_clean(
            ctx.canon_target,
            ctx.canon_gitdir,
            &ctx.live_identity.head,
            stage,
        )?,
    }
    reverify_before_worktree_remove(ctx, use_base_cmd, true)?;

    let mut cmd = git_base_cmd(ctx.repo_root);
    cmd.args(["worktree", "remove"]);
    if use_base_cmd {
        cmd.arg("--force");
    }
    let out = cmd.arg(ctx.canon_target).output()?;
    if !out.status.success() {
        return Err(git_failed("worktree remove", &out.stderr));
    }

    if let Some(branch) = ctx.created_branch {
        delete_created_branch_atomic(ctx.repo_root, branch, pin_head, use_base_cmd).map_err(
            |err| WorktreeError::RollbackBranchCleanupFailed {
                state: probe_branch_ref_presence_base(ctx.repo_root, branch),
                source: Box::new(err),
            },
        )?;
    }
    Ok(())
}

struct ResolvedRemovalTarget {
    canon_repo: PathBuf,
    canon_home: PathBuf,
    canon_target: PathBuf,
    matched_idx: usize,
    canon_gitdir: PathBuf,
    live_identity: WorktreeIdentity,
    raw: Vec<WorktreeInfo>,
}

fn resolve_removal_target(
    repo_root: &Path,
    worktree_path: &Path,
    is_tainted: bool,
    expected: Option<&WorktreeIdentity>,
    home: &HostHome,
) -> Result<ResolvedRemovalTarget, WorktreeError> {
    let normalized_target: PathBuf = worktree_path.components().collect();
    if normalized_target.as_os_str().is_empty() {
        return Err(WorktreeError::UnsafeRemoval("worktree path is empty"));
    }
    let meta = match std::fs::symlink_metadata(&normalized_target) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(WorktreeError::WorktreeNotFound);
        }
        Err(err) => return Err(WorktreeError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree path must not be a symlink",
        ));
    }
    if !meta.is_dir() {
        return Err(WorktreeError::UnsafeRemoval(
            "worktree path is not a directory",
        ));
    }

    let canon_home = resolve_host_home(home)?;
    let canon_repo = std::fs::canonicalize(repo_root)?;
    let canon_target = std::fs::canonicalize(&normalized_target)?;
    let raw = if is_tainted {
        list_worktrees_raw_base(repo_root)?
    } else {
        list_worktrees_raw(repo_root)?
    };
    let verified = check_worktree_target_safety(
        repo_root,
        &canon_repo,
        &canon_target,
        &canon_home,
        &raw,
        expected,
    )?;
    Ok(ResolvedRemovalTarget {
        canon_repo,
        canon_home,
        canon_target,
        matched_idx: verified.matched_idx,
        canon_gitdir: verified.canon_gitdir,
        live_identity: verified.live_identity,
        raw,
    })
}

fn validate_and_remove_worktree(
    repo_root: &Path,
    worktree_path: &Path,
    mode: RemovalMode,
    created_branch: Option<&str>,
    expected: Option<&WorktreeIdentity>,
    home: &HostHome,
) -> Result<(), WorktreeError> {
    let is_tainted = matches!(mode, RemovalMode::Tainted(_));
    if is_tainted {
        if !repo_root.is_dir() {
            return Err(WorktreeError::NotGitRepository);
        }
    } else {
        ensure_git_repo(repo_root)?;
    }

    if let Some(branch) = created_branch {
        validate_created_branch(branch)?;
    }
    let resolved = resolve_removal_target(repo_root, worktree_path, is_tainted, expected, home)?;
    if let Some(branch) = created_branch {
        validate_created_branch_before_removal(
            repo_root,
            branch,
            &resolved.canon_target,
            &resolved.canon_gitdir,
            resolved.matched_idx,
            &resolved.raw,
            is_tainted,
        )?;
    }
    let ctx = RemoveContext {
        repo_root,
        canon_repo: &resolved.canon_repo,
        canon_target: &resolved.canon_target,
        canon_gitdir: &resolved.canon_gitdir,
        canon_home: &resolved.canon_home,
        created_branch,
        expected,
        live_identity: &resolved.live_identity,
    };
    let pin_head = expected.map_or(&resolved.live_identity.head, |exp| &exp.head);

    match mode {
        RemovalMode::Safe => {
            check_clean_working_tree(
                &resolved.canon_target,
                &resolved.canon_gitdir,
                &resolved.live_identity.head,
                false,
            )?;
            check_unmerged_worktree(repo_root, &resolved.canon_target)?;
            reverify_before_worktree_remove(&ctx, false, true)?;
            let out = git_base_cmd(repo_root)
                .args(["worktree", "remove"])
                .arg(&resolved.canon_target)
                .output()?;
            if !out.status.success() {
                return Err(git_failed("worktree remove", &out.stderr));
            }
            Ok(())
        }
        RemovalMode::Force => execute_force_removal(&ctx),
        RemovalMode::Rollback => {
            execute_rollback_or_tainted_removal(&ctx, pin_head, None, expected.is_none())
        }
        RemovalMode::Tainted(stage) => {
            execute_rollback_or_tainted_removal(&ctx, pin_head, Some(stage), false)
        }
    }
}

/// Removes a freshly created worktree whose config validation or initial reset failed, using
/// `git_base_cmd` directly so tainted config/hooks never execute, while enforcing full ownership,
/// home, nested-worktree, lock, backlink, identity, and clean-stage checks with zero recursive
/// `fs::remove_dir_all` fallback.
pub fn cleanup_tainted_worktree(
    repo_root: &Path,
    worktree_path: &Path,
    created_branch: Option<&str>,
    expected: &WorktreeIdentity,
    stage: TaintedCleanupStage,
) -> Result<(), WorktreeError> {
    validate_and_remove_worktree(
        repo_root,
        worktree_path,
        RemovalMode::Tainted(stage),
        created_branch,
        Some(expected),
        &HostHome::Env,
    )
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

/// Rolls back a freshly provisioned Git worktree using non-forced removal after checking
/// ownership, host home, nested worktrees, lock state, backlink integrity, and working-tree
/// cleanliness, then deletes any newly created local branch.
pub fn rollback_worktree(
    repo_root: &Path,
    worktree_path: &Path,
    created_branch: Option<&str>,
) -> Result<(), WorktreeError> {
    rollback_worktree_checked(repo_root, worktree_path, created_branch, None)
}

/// Same as [`rollback_worktree`], additionally verifying `expected` (the original provisioning
/// `(branch, head)` identity) before removal and atomically conditioning deletion of
/// `created_branch` on the verified tip while skipping `check_unmerged_worktree` when `expected`
/// is `Some(_)`.
///
/// Snapshot / lock boundary: see `docs/v2/SECURITY.md` §2.4 and §6.5. Re-verifies ownership,
/// identity, and inventory immediately before removal, and deletes created branches under Git's
/// ref lock via `update-ref --no-deref --stdin` `prepare`.
pub fn rollback_worktree_checked(
    repo_root: &Path,
    worktree_path: &Path,
    created_branch: Option<&str>,
    expected: Option<&WorktreeIdentity>,
) -> Result<(), WorktreeError> {
    validate_and_remove_worktree(
        repo_root,
        worktree_path,
        RemovalMode::Rollback,
        created_branch,
        expected,
        &HostHome::Env,
    )
}

/// Safely removes a Git worktree after verifying ownership, host home, nested worktrees, lock
/// state, and backlink integrity, refusing dirty or unmerged worktrees unless `force` is `true`.
pub fn remove_worktree(
    repo_root: &Path,
    worktree_path: &Path,
    force: bool,
) -> Result<(), WorktreeError> {
    remove_worktree_checked(repo_root, worktree_path, force, None)
}

/// Same as [`remove_worktree`], additionally verifying `expected` `(branch, head)` before
/// any ref mutation or removal.
///
/// Snapshot / lock boundary: see `docs/v2/SECURITY.md` §2.4 and §6.5. Re-verifies ownership,
/// identity, and inventory immediately before any ref mutation or removal.
pub fn remove_worktree_checked(
    repo_root: &Path,
    worktree_path: &Path,
    force: bool,
    expected: Option<&WorktreeIdentity>,
) -> Result<(), WorktreeError> {
    let mode = if force {
        RemovalMode::Force
    } else {
        RemovalMode::Safe
    };
    validate_and_remove_worktree(
        repo_root,
        worktree_path,
        mode,
        None,
        expected,
        &HostHome::Env,
    )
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

/// Verified branch and commit state produced by [`preflight_and_push_pull_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedPrPush {
    /// Verified feature branch name.
    pub branch: String,
    /// Resolved and validated target base branch name.
    pub base_branch: String,
    /// Verified pinned commit SHA (`HEAD` on `branch`).
    pub pushed_sha: String,
    /// Lowercase hex SHA-256 of the verified `origin` push target URL (never raw credentials).
    pub remote_url_sha256: String,
    /// Whether [`push_commit_sha`] pushed `pushed_sha` to `origin/<branch>`.
    pub pushed: bool,
}

/// Parses a GitHub/GHE remote URL (`https://host/owner/repo[.git]`, `ssh://git@host[:port]/owner/repo[.git]`,
/// or `git@host:owner/repo[.git]`) into a canonical `host/owner/repo` spec for `gh --repo`.
///
/// Returns `None` for local filesystem remotes or unrecognized URL formats.
pub fn parse_gh_repo_spec(remote_url: &str) -> Option<String> {
    let trimmed = remote_url.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.starts_with("file://") {
        return None;
    }

    let (host_port, path_raw) = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ssh://"))
        .or_else(|| trimmed.strip_prefix("git://"))
    {
        let (authority, path) = rest.split_once('/')?;
        let host_part = authority.rsplit('@').next().unwrap_or(authority);
        (host_part, path)
    } else if let Some((left, path)) = trimmed.split_once(':')
        && !left.contains('/')
        && !left.contains('\\')
    {
        let host_part = left.rsplit('@').next().unwrap_or(left);
        (host_part, path)
    } else {
        return None;
    };

    let host = host_port.split(':').next()?.trim();
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    let clean_path = path_raw.trim_matches('/');
    let clean_path = clean_path.strip_suffix(".git").unwrap_or(clean_path);
    let mut segments = clean_path.split('/');
    let owner = segments.next()?;
    let repo = segments.next()?;
    if segments.next().is_some() || owner.is_empty() || repo.is_empty() {
        return None;
    }
    let valid_seg = |s: &str| {
        !s.starts_with('-')
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    };
    if !valid_seg(owner) || !valid_seg(repo) {
        return None;
    }
    Some(format!("{}/{}/{}", host.to_ascii_lowercase(), owner, repo))
}

fn pr_url_matches_repo_spec(pr_url: &str, repo_spec: &str) -> bool {
    let without_scheme = pr_url
        .strip_prefix("https://")
        .or_else(|| pr_url.strip_prefix("http://"))
        .unwrap_or("");
    let prefix = format!("{repo_spec}/pull/");
    without_scheme
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(&prefix))
}

/// Checks whether `origin`'s remote push URL matches `expected_remote_url_sha256` (if provided) and
/// whether `refs/heads/<branch>` on `origin` currently points to `pinned_sha` via `git ls-remote`.
///
/// Returns `Ok(true)` when the remote branch matches `pinned_sha`, `Ok(false)` when the remote
/// ref is absent or points to a different commit, or `Err` on unsafe/drifted remote URL or Git failure.
pub fn remote_branch_matches_pinned_sha(
    workspace_dir: &Path,
    branch: &str,
    pinned_sha: &str,
    expected_remote_url_sha256: Option<&str>,
) -> Result<bool, WorktreeError> {
    let repo_root = ensure_git_repo_root(workspace_dir)?;
    validate_ref_name(branch)?;
    validate_commit_sha(pinned_sha)?;
    let live_remote = resolve_single_push_url(&repo_root, "origin")?.ok_or(
        WorktreeError::PrUnavailable("git remote 'origin' is not configured"),
    )?;
    if let Some(expected_digest) = expected_remote_url_sha256
        && sha256_hex(live_remote.effective_target.as_bytes()) != expected_digest
    {
        return Err(WorktreeError::UnsafeGitConfig(
            "remote push URL changed after outgoing scan",
        ));
    }
    check_remote_ref_matches_sha(
        &repo_root,
        &live_remote.effective_target,
        branch,
        pinned_sha,
    )
}

fn check_remote_ref_matches_sha(
    repo_root: &Path,
    effective_target: &str,
    branch: &str,
    pinned_sha: &str,
) -> Result<bool, WorktreeError> {
    let full_ref = format!("refs/heads/{branch}");
    let out = git_cmd(repo_root)?
        .args(["ls-remote", "--heads", "--", effective_target, &full_ref])
        .output()?;
    if !out.status.success() {
        return Err(WorktreeError::GitCommandFailed {
            command: "ls-remote",
            detail: "remote branch verification failed".to_owned(),
        });
    }
    let stdout = std::str::from_utf8(&out.stdout)
        .map_err(|_| WorktreeError::InvalidRef("ls-remote output is not valid UTF-8"))?;
    for line in stdout.lines() {
        let Some((oid, ref_name)) = line.split_once('\t') else {
            continue;
        };
        if ref_name.trim() == full_ref {
            return Ok(oid.trim().eq_ignore_ascii_case(pinned_sha));
        }
    }
    Ok(false)
}

fn verify_remote_branch_matches_pinned_sha(
    repo_root: &Path,
    effective_target: &str,
    branch: &str,
    pinned_sha: &str,
) -> Result<(), WorktreeError> {
    if check_remote_ref_matches_sha(repo_root, effective_target, branch, pinned_sha)? {
        Ok(())
    } else {
        Err(WorktreeError::BranchDrifted)
    }
}

struct ReconciledPrRow<'a> {
    pr_number: u32,
    state_upper: String,
    draft: bool,
    head_oid: &'a str,
    is_cross_repo: bool,
    url: &'a str,
}

fn parse_reconciled_pr_row(line: &str) -> Result<ReconciledPrRow<'_>, WorktreeError> {
    let mut parts = line.splitn(6, '\t');
    let (
        Some(num_str),
        Some(state_str),
        Some(draft_str),
        Some(head_oid),
        Some(cross_str),
        Some(url),
    ) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    )
    else {
        return Err(WorktreeError::PrUnavailable(
            "ambiguous gh pr list output while reconciling pull request state",
        ));
    };
    let pr_number = num_str.trim().parse::<u32>().map_err(|_| {
        WorktreeError::PrUnavailable(
            "ambiguous gh pr list number while reconciling pull request state",
        )
    })?;
    let draft = draft_str.trim().parse::<bool>().map_err(|_| {
        WorktreeError::PrUnavailable(
            "ambiguous gh pr list draft flag while reconciling pull request state",
        )
    })?;
    let is_cross_repo = cross_str.trim().parse::<bool>().map_err(|_| {
        WorktreeError::PrUnavailable(
            "ambiguous gh pr list cross-repository flag while reconciling pull request state",
        )
    })?;
    let url_trimmed = url.trim();
    if !(url_trimmed.starts_with("http://") || url_trimmed.starts_with("https://")) {
        return Err(WorktreeError::PrUnavailable(
            "ambiguous gh pr list URL while reconciling pull request state",
        ));
    }
    let head_oid_trimmed = head_oid.trim();
    validate_commit_sha(head_oid_trimmed).map_err(|_| {
        WorktreeError::PrUnavailable(
            "ambiguous gh pr list headRefOid while reconciling pull request state",
        )
    })?;
    Ok(ReconciledPrRow {
        pr_number,
        state_upper: state_str.trim().to_ascii_uppercase(),
        draft,
        head_oid: head_oid_trimmed,
        is_cross_repo,
        url: url_trimmed,
    })
}

fn reconcile_existing_pr_with_gh(
    workspace_dir: &Path,
    branch: &str,
    base_branch: &str,
    pinned_sha: &str,
    gh_repo: Option<&str>,
    gh_bin: Option<&Path>,
) -> Result<Option<OpenPrResult>, WorktreeError> {
    const MAX_RECONCILED_ROWS: usize = 100;
    let limit_arg = (MAX_RECONCILED_ROWS + 1).to_string();
    let mut cmd = gh_cmd(Some(workspace_dir), gh_bin);
    if let Some(repo_spec) = gh_repo {
        cmd.args(["--repo", repo_spec]);
    }
    let out = cmd
        .args([
            "pr",
            "list",
            "--head",
            branch,
            "--base",
            base_branch,
            "--state",
            "all",
            "--json",
            "number,url,state,isDraft,headRefOid,isCrossRepository",
            "--limit",
            &limit_arg,
            "--template",
            "{{range .}}{{.number}}\t{{.state}}\t{{.isDraft}}\t{{.headRefOid}}\t{{.isCrossRepository}}\t{{.url}}\n{{end}}",
        ])
        .output()?;
    if !out.status.success() {
        return Err(WorktreeError::PrUnavailable(
            "gh pr list failed while reconciling pull request state",
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut parsed_rows = 0usize;
    let mut open_match: Option<OpenPrResult> = None;
    let mut terminal_match: Option<(u32, String, String)> = None;
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        parsed_rows += 1;
        let row = parse_reconciled_pr_row(line)?;
        if row.head_oid.len() != pinned_sha.len() {
            return Err(WorktreeError::PrUnavailable(
                "ambiguous gh pr list headRefOid length while reconciling pull request state",
            ));
        }
        if row.is_cross_repo {
            continue;
        }
        if let Some(repo_spec) = gh_repo
            && !pr_url_matches_repo_spec(row.url, repo_spec)
        {
            return Err(WorktreeError::UnsafeGitConfig(
                "gh pr list returned a same-repository pull request URL for a different repository",
            ));
        }
        if !row.head_oid.eq_ignore_ascii_case(pinned_sha) {
            continue;
        }
        if row.state_upper == "OPEN" {
            if open_match.is_some() {
                return Err(WorktreeError::PrUnavailable(
                    "multiple matching open PRs returned while reconciling pull request state",
                ));
            }
            open_match = Some(OpenPrResult {
                branch: branch.to_owned(),
                base_branch: base_branch.to_owned(),
                pr_number: row.pr_number,
                pr_url: row.url.to_owned(),
                draft: row.draft,
            });
        } else if row.state_upper == "CLOSED" || row.state_upper == "MERGED" {
            terminal_match = Some((row.pr_number, row.url.to_owned(), row.state_upper));
        } else {
            return Err(WorktreeError::PrUnavailable(
                "unknown PR state in gh pr list output while reconciling pull request state",
            ));
        }
    }
    if parsed_rows > MAX_RECONCILED_ROWS {
        return Err(WorktreeError::PrUnavailable(
            "gh pr list output exceeded reconciliation limit; verify pull request state manually",
        ));
    }
    if let Some(existing) = open_match {
        return Ok(Some(existing));
    }
    if let Some((pr_number, pr_url, state)) = terminal_match {
        return Err(WorktreeError::PrAlreadyFinalizedOnRemote {
            pr_number,
            pr_url,
            state,
        });
    }
    Ok(None)
}

/// Validates PR prerequisites (`title`, pinned branch/SHA, base branch, `origin` remote URL pin,
/// and `gh` availability) WITHOUT executing `git push`.
///
/// Durable callers persist push intent after this preflight succeeds and BEFORE executing
/// [`push_commit_sha`] so crashes mid-push remain recoverable.
pub fn preflight_pull_request_with_gh(
    workspace_dir: &Path,
    opts: &OpenPrOptions,
    gh_bin: Option<&Path>,
) -> Result<PreparedPrPush, WorktreeError> {
    let repo_root = ensure_git_repo_root(workspace_dir)?;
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

    let live_remote = resolve_single_push_url(&repo_root, "origin")?.ok_or(
        WorktreeError::PrUnavailable("git remote 'origin' is not configured"),
    )?;
    if let Some(expected_url) = pinned_push_url
        && live_remote.effective_target != expected_url
    {
        return Err(WorktreeError::UnsafeGitConfig(
            "remote push URL changed after outgoing scan",
        ));
    }
    let remote_url_sha256 = sha256_hex(live_remote.effective_target.as_bytes());

    let gh_check = gh_cmd(None, gh_bin).arg("--version").output();
    if !matches!(gh_check, Ok(ref out) if out.status.success()) {
        return Err(WorktreeError::PrUnavailable("gh CLI is not installed"));
    }

    Ok(PreparedPrPush {
        branch,
        base_branch,
        pushed_sha: pinned,
        remote_url_sha256,
        pushed: false,
    })
}

/// Validates PR prerequisites (`title`, pinned branch/SHA, base branch, `origin` remote, and `gh`
/// availability) and, when [`OpenPrOptions::push_first`] is `true`, pushes the exact pinned commit
/// SHA to `origin/<branch>` via [`push_commit_sha`].
pub fn preflight_and_push_pull_request(
    workspace_dir: &Path,
    opts: &OpenPrOptions,
) -> Result<PreparedPrPush, WorktreeError> {
    preflight_and_push_pull_request_with_gh(workspace_dir, opts, None)
}

/// Same as [`preflight_and_push_pull_request`] with an optional explicit `gh` executable path
/// (intended for isolated tests without mutating process `PATH`).
pub fn preflight_and_push_pull_request_with_gh(
    workspace_dir: &Path,
    opts: &OpenPrOptions,
    gh_bin: Option<&Path>,
) -> Result<PreparedPrPush, WorktreeError> {
    let mut prepared = preflight_pull_request_with_gh(workspace_dir, opts, gh_bin)?;
    if opts.push_first {
        let pinned_url = opts
            .pinned_push_url
            .as_deref()
            .ok_or(WorktreeError::InvalidRef(
                "push URL must be pinned before pushing PR",
            ))?;
        let _ = push_commit_sha(
            workspace_dir,
            "origin",
            &prepared.pushed_sha,
            &prepared.branch,
            Some(pinned_url),
        )?;
        prepared.pushed = true;
    }
    Ok(prepared)
}

/// Re-verifies repository Git config safety, remote repository identity, local and remote branch
/// tips against [`OpenPrOptions::pinned_sha`], and `gh` availability, then reconciles any
/// pre-existing PR (when `reconcile_existing` is `true`) or creates the pull request via
/// `gh pr create` without re-pushing.
pub fn create_pull_request_on_remote(
    workspace_dir: &Path,
    opts: &OpenPrOptions,
    base_branch: &str,
) -> Result<OpenPrResult, WorktreeError> {
    create_pull_request_on_remote_with_gh(workspace_dir, opts, base_branch, None, false, None)
}

/// Same as [`create_pull_request_on_remote`] with optional remote URL digest verification,
/// pre-existing PR reconciliation (`gh pr list --state all`), and an explicit `gh` executable path
/// for tests.
pub fn create_pull_request_on_remote_with_gh(
    workspace_dir: &Path,
    opts: &OpenPrOptions,
    base_branch: &str,
    expected_remote_url_sha256: Option<&str>,
    reconcile_existing: bool,
    gh_bin: Option<&Path>,
) -> Result<OpenPrResult, WorktreeError> {
    let repo_root = ensure_git_repo_root(workspace_dir)?;
    let title = opts.title.trim();
    if title.is_empty() {
        return Err(WorktreeError::InvalidPath("PR title must not be empty"));
    }
    validate_ref_name(base_branch)?;

    // Re-check local Git config, branch identity, and pinned HEAD immediately before spawning `gh`.
    reject_repo_local_exec_config(workspace_dir)?;
    let live_branch = current_branch(workspace_dir)?.ok_or(WorktreeError::BranchDrifted)?;
    if live_branch != opts.pinned_branch {
        return Err(WorktreeError::BranchDrifted);
    }
    if live_branch == base_branch {
        return Err(WorktreeError::PrUnavailable(
            "cannot open pull request from the base branch",
        ));
    }
    let pinned = verify_pinned_branch_head(workspace_dir, &live_branch, &opts.pinned_sha)?;

    let live_remote = resolve_single_push_url(&repo_root, "origin")?.ok_or(
        WorktreeError::PrUnavailable("git remote 'origin' is not configured"),
    )?;
    if let Some(expected_digest) = expected_remote_url_sha256
        && sha256_hex(live_remote.effective_target.as_bytes()) != expected_digest
    {
        return Err(WorktreeError::UnsafeGitConfig(
            "remote push URL changed after outgoing scan",
        ));
    }
    verify_remote_branch_matches_pinned_sha(
        &repo_root,
        &live_remote.effective_target,
        &live_branch,
        &pinned,
    )?;

    let gh_repo = parse_gh_repo_spec(&live_remote.effective_target);
    // In production (`gh_bin.is_none()`), NEVER invoke `gh` without an explicitly pinned
    // `--repo host/owner/repo` derived from the verified push remote, preventing a local pushurl
    // paired with a different GitHub fetch remote or `gh repo set-default` from targeting the
    // wrong repository.
    if gh_bin.is_none() && gh_repo.is_none() {
        return Err(WorktreeError::PrUnavailable(
            "origin push remote is not a recognized GitHub repository URL",
        ));
    }

    let gh_check = gh_cmd(None, gh_bin).arg("--version").output();
    if !matches!(gh_check, Ok(ref out) if out.status.success()) {
        return Err(WorktreeError::PrUnavailable("gh CLI is not installed"));
    }

    if reconcile_existing
        && let Some(existing) = reconcile_existing_pr_with_gh(
            workspace_dir,
            &live_branch,
            base_branch,
            &pinned,
            gh_repo.as_deref(),
            gh_bin,
        )?
    {
        return Ok(existing);
    }

    let mut gh_command = gh_cmd(Some(workspace_dir), gh_bin);
    if let Some(ref repo_spec) = gh_repo {
        gh_command.args(["--repo", repo_spec]);
    }
    gh_command.args([
        "pr",
        "create",
        "--title",
        title,
        "--body",
        &opts.body,
        "--base",
        base_branch,
        "--head",
        &live_branch,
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
    if let Some(ref repo_spec) = gh_repo
        && !pr_url_matches_repo_spec(&pr_url, repo_spec)
    {
        return Err(WorktreeError::UnsafeGitConfig(
            "gh pr create returned a pull request URL for a different repository",
        ));
    }

    Ok(OpenPrResult {
        branch: live_branch,
        base_branch: base_branch.to_owned(),
        pr_number,
        pr_url,
        draft: opts.draft,
    })
}

/// Opens a pull request via `gh pr create` if configured, or returns a clean typed error
/// without ever faking success.
///
/// Unconditionally verifies the local and remote branch still point at [`OpenPrOptions::pinned_sha`]
/// (failing closed with [`WorktreeError::BranchDrifted`] on drift) and pushes via
/// [`push_commit_sha`] with the required [`OpenPrOptions::pinned_push_url`] when
/// [`OpenPrOptions::push_first`] is `true`. If the remote push succeeds and subsequent PR
/// creation fails, returns [`WorktreeError::PrCreationFailedAfterPush`] carrying the pushed
/// branch and commit SHA so callers never lose visibility into the partial remote effect.
pub fn open_pull_request(
    workspace_dir: &Path,
    opts: &OpenPrOptions,
) -> Result<OpenPrResult, WorktreeError> {
    open_pull_request_with_gh(workspace_dir, opts, None)
}

/// Same as [`open_pull_request`] with an optional explicit `gh` executable path (intended for
/// isolated tests without mutating process `PATH`).
pub fn open_pull_request_with_gh(
    workspace_dir: &Path,
    opts: &OpenPrOptions,
    gh_bin: Option<&Path>,
) -> Result<OpenPrResult, WorktreeError> {
    let prepared = preflight_and_push_pull_request_with_gh(workspace_dir, opts, gh_bin)?;
    match create_pull_request_on_remote_with_gh(
        workspace_dir,
        opts,
        &prepared.base_branch,
        Some(&prepared.remote_url_sha256),
        false,
        gh_bin,
    ) {
        Ok(res) => Ok(res),
        Err(err) if prepared.pushed => Err(WorktreeError::PrCreationFailedAfterPush {
            branch: prepared.branch,
            pushed_sha: prepared.pushed_sha,
            source: Box::new(err),
        }),
        Err(err) => Err(err),
    }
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
/// auto-maintenance/GC, path quoting, `push.followTags`, and `push.recurseSubmodules`, strips
/// inherited repo/index/worktree/config/attr/diff/pathspec override environment variables
/// (`GIT_CONFIG`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`, `GIT_ATTR_SOURCE`, `GIT_DIFF_OPTS`,
/// `GIT_EXTERNAL_DIFF`, `GIT_IMPLICIT_WORK_TREE`, `GIT_QUARANTINE_PATH`, `GIT_ICASE_PATHSPECS`,
/// `GIT_GLOB_PATHSPECS`, `GIT_NOGLOB_PATHSPECS`, `GIT_CEILING_DIRECTORIES`,
/// `GIT_REPLACE_REF_BASE`, `GIT_ALLOW_NULL_SHA1`, `GIT_INDEX_FILE`, `GIT_DIR`, `GIT_WORK_TREE`,
/// `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_NAMESPACE`,
/// `GIT_SUPER_PREFIX`, `GIT_PREFIX`, `GIT_TRACE*`, `GIT_TRANSLOOP_DEBUG`,
/// `GIT_TRANSPORT_HELPER_DEBUG`, `GIT_CURL_VERBOSE`), explicitly sets `GIT_TRACE2=0`,
/// `GIT_TRACE2_EVENT=0`, and `GIT_TRACE2_PERF=0` so configured `trace2.*Target` sinks stay silent,
/// and strips `OAP_AUTH_TOKEN` from every child process. Callers may still set explicit temporary
/// indexes or object directories after calling this builder.
///
/// Reserved for config validation itself, pre-validation probes against untrusted repo metadata,
/// low-level ref/inventory/index reads that do not execute filters or hooks, and rollback/tainted
/// cleanup paths that must never recurse back into [`reject_repo_local_exec_config`]. Callers
/// inspecting working-tree status (`git status`) MUST go through [`git_cmd`].
fn git_base_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key.as_encoded_bytes().starts_with(b"GIT_TRACE") {
            cmd.env_remove(key);
        }
    }
    cmd.current_dir(dir)
        .env("GIT_TRACE2", "0")
        .env("GIT_TRACE2_EVENT", "0")
        .env("GIT_TRACE2_PERF", "0")
        .env_remove("OAP_AUTH_TOKEN")
        .env_remove("GIT_TRANSLOOP_DEBUG")
        .env_remove("GIT_TRANSPORT_HELPER_DEBUG")
        .env_remove("GIT_CURL_VERBOSE")
        .env_remove("GIT_CONFIG")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_ATTR_SOURCE")
        .env_remove("GIT_DIFF_OPTS")
        .env_remove("GIT_EXTERNAL_DIFF")
        .env_remove("GIT_IMPLICIT_WORK_TREE")
        .env_remove("GIT_QUARANTINE_PATH")
        .env_remove("GIT_ICASE_PATHSPECS")
        .env_remove("GIT_GLOB_PATHSPECS")
        .env_remove("GIT_NOGLOB_PATHSPECS")
        .env_remove("GIT_CEILING_DIRECTORIES")
        .env_remove("GIT_REPLACE_REF_BASE")
        .env_remove("GIT_ALLOW_NULL_SHA1")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_NAMESPACE")
        .env_remove("GIT_SUPER_PREFIX")
        .env_remove("GIT_PREFIX")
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

fn git_bound_base_cmd(canon_target: &Path, canon_gitdir: &Path) -> Command {
    let mut cmd = git_base_cmd(canon_target);
    cmd.arg("--git-dir")
        .arg(canon_gitdir)
        .arg("--work-tree")
        .arg(canon_target);
    cmd
}

fn git_bound_cmd(canon_target: &Path, canon_gitdir: &Path) -> Result<Command, WorktreeError> {
    reject_repo_local_exec_config(canon_target)?;
    Ok(git_bound_base_cmd(canon_target, canon_gitdir))
}

/// Centralized host Git command builder guarded by [`reject_repo_local_exec_config`].
pub(crate) fn git_cmd(dir: &Path) -> Result<Command, WorktreeError> {
    reject_repo_local_exec_config(dir)?;
    Ok(git_base_cmd(dir))
}

/// Hardened `gh` CLI builder stripping `OAP_AUTH_TOKEN` and propagating Git's safe config
/// overrides via `GIT_CONFIG_*` environment variables so nested `git` invocations stay locked down.
fn gh_cmd(dir: Option<&Path>, gh_bin: Option<&Path>) -> Command {
    let mut cmd = match gh_bin {
        Some(path) => Command::new(path),
        None => Command::new("gh"),
    };
    if let Some(d) = dir {
        cmd.current_dir(d);
    }
    cmd.env_remove("OAP_AUTH_TOKEN")
        .env_remove("GH_REPO")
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

fn parse_worktree_porcelain_z(raw: &[u8]) -> Result<Vec<WorktreeInfo>, WorktreeError> {
    let mut result = Vec::new();
    let mut current: Option<WorktreeInfo> = None;

    for token in raw.split(|&b| b == 0) {
        if token.is_empty() {
            if let Some(info) = current.take() {
                result.push(info);
            }
            continue;
        }
        if let Some(path_bytes) = token.strip_prefix(b"worktree ") {
            if let Some(info) = current.take() {
                result.push(info);
            }
            current = Some(WorktreeInfo {
                path: bytes_to_path(path_bytes)?,
                head_sha: None,
                branch: None,
                created_branch: None,
                bare: false,
                locked: false,
                prunable: false,
            });
        } else if let Some(info) = current.as_mut() {
            if let Some(head_bytes) = token.strip_prefix(b"HEAD ") {
                let head = std::str::from_utf8(head_bytes)
                    .map_err(|_| WorktreeError::InvalidRef("worktree HEAD is not valid UTF-8"))?;
                info.head_sha = (!is_all_zero_oid_or_empty(head)).then(|| head.to_owned());
            } else if let Some(branch_bytes) = token.strip_prefix(b"branch ") {
                let branch = std::str::from_utf8(branch_bytes)
                    .map_err(|_| WorktreeError::InvalidRef("worktree branch is not valid UTF-8"))?;
                let short = branch.strip_prefix("refs/heads/").unwrap_or(branch);
                info.branch = Some(short.to_owned());
            } else if token == b"bare" {
                info.bare = true;
            } else if token == b"locked" || token.starts_with(b"locked ") {
                info.locked = true;
            } else if token == b"prunable" || token.starts_with(b"prunable ") {
                info.prunable = true;
            }
        }
    }
    if let Some(info) = current {
        result.push(info);
    }
    Ok(result)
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

#[cfg(test)]
mod removal_unit_tests {
    use super::*;
    use tempfile::TempDir;

    fn run_git(dir: &Path, args: &[&str]) -> Result<String, WorktreeError> {
        let out = Command::new("git").current_dir(dir).args(args).output()?;
        if !out.status.success() {
            return Err(git_failed("git", &out.stderr));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    fn init_repo(parent: &Path, name: &str) -> Result<PathBuf, WorktreeError> {
        let repo = parent.join(name);
        std::fs::create_dir_all(&repo)?;
        run_git(&repo, &["init", "-b", "main"])?;
        run_git(&repo, &["config", "user.name", "Test"])?;
        run_git(&repo, &["config", "user.email", "test@example.com"])?;
        std::fs::write(repo.join("README.md"), "init\n")?;
        run_git(&repo, &["add", "README.md"])?;
        run_git(&repo, &["commit", "-m", "init"])?;
        Ok(repo)
    }

    #[test]
    fn explicit_home_guard_rejects_unresolved_home_and_ancestors() -> Result<(), WorktreeError> {
        let tmp = TempDir::new()?;
        let repo = init_repo(tmp.path(), "repo")?;
        let wt = add_worktree(
            &repo,
            &tmp.path().join("wt-home"),
            Some("feat/wt-home"),
            Some("main"),
        )?;
        let id = WorktreeIdentity {
            branch: wt.branch.clone(),
            head: WorktreeHead::from_option(wt.head_sha.clone()),
        };

        for mode in [
            RemovalMode::Safe,
            RemovalMode::Force,
            RemovalMode::Rollback,
            RemovalMode::Tainted(TaintedCleanupStage::NoCheckout),
        ] {
            let err = validate_and_remove_worktree(
                &repo,
                &wt.path,
                mode,
                wt.created_branch.as_deref(),
                Some(&id),
                &HostHome::Explicit(None),
            );
            assert!(matches!(err, Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("home")));
        }

        let inside = wt.path.join("fake-home");
        std::fs::create_dir_all(&inside)?;
        for home in [wt.path.as_path(), inside.as_path()] {
            let err = validate_and_remove_worktree(
                &repo,
                &wt.path,
                RemovalMode::Force,
                None,
                Some(&id),
                &HostHome::Explicit(Some(home.to_path_buf())),
            );
            assert!(matches!(err, Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("home")));
            let rb_err = validate_and_remove_worktree(
                &repo,
                &wt.path,
                RemovalMode::Rollback,
                wt.created_branch.as_deref(),
                Some(&id),
                &HostHome::Explicit(Some(home.to_path_buf())),
            );
            assert!(
                matches!(rb_err, Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("home"))
            );
        }
        assert!(wt.path.exists());
        Ok(())
    }

    #[test]
    fn ref_readers_distinguish_unborn_from_corrupt_git_errors() -> Result<(), WorktreeError> {
        let tmp = TempDir::new()?;
        let repo = tmp.path().join("unborn");
        std::fs::create_dir_all(&repo)?;
        run_git(&repo, &["init", "-b", "main"])?;
        assert_eq!(read_ref_state_base(&repo, "HEAD")?, WorktreeHead::Unborn);
        assert_eq!(
            read_symbolic_ref_base(&repo, "HEAD")?,
            Some("refs/heads/main".to_owned())
        );

        let broken_repo = init_repo(tmp.path(), "broken")?;
        let bad_ref = broken_repo.join(".git/refs/heads/bad");
        std::fs::write(&bad_ref, "not-a-sha\n")?;
        assert!(matches!(
            read_ref_state_base(&broken_repo, "refs/heads/bad"),
            Err(WorktreeError::GitCommandFailed {
                command: "rev-parse",
                ..
            })
        ));
        assert!(matches!(
            read_symbolic_ref_base(&tmp.path().join("not-a-repo"), "HEAD"),
            Err(WorktreeError::Io(_))
        ));

        let sym_repo = init_repo(tmp.path(), "sym-branch")?;
        let sha = run_git(&sym_repo, &["rev-parse", "main"])?;
        run_git(&sym_repo, &["branch", "real-target", &sha])?;
        run_git(
            &sym_repo,
            &[
                "symbolic-ref",
                "refs/heads/sym-alias",
                "refs/heads/real-target",
            ],
        )?;
        let err = delete_created_branch_atomic(
            &sym_repo,
            "sym-alias",
            &WorktreeHead::Commit(sha.clone()),
            true,
        );
        assert!(matches!(err, Err(WorktreeError::UnsafeRemoval(msg)) if msg.contains("symbolic")));
        assert_ne!(
            run_git(
                &sym_repo,
                &["symbolic-ref", "--quiet", "refs/heads/sym-alias"]
            )?,
            ""
        );
        assert_ne!(
            run_git(&sym_repo, &["branch", "--list", "real-target"])?,
            ""
        );
        assert_eq!(
            probe_branch_ref_presence_base(&sym_repo, "sym-alias"),
            RollbackBranchState::Retained
        );
        assert_eq!(
            probe_branch_ref_presence_base(&sym_repo, "vanished-branch"),
            RollbackBranchState::Absent
        );
        assert!(
            delete_created_branch_atomic(
                &sym_repo,
                "vanished-branch",
                &WorktreeHead::Commit(sha),
                true,
            )
            .is_err()
        );

        let corrupt_head_repo = init_repo(tmp.path(), "corrupt-head")?;
        std::fs::write(corrupt_head_repo.join(".git/HEAD"), "ref: refs/heads/\n")?;
        assert!(current_branch(&corrupt_head_repo).is_err());
        std::fs::write(corrupt_head_repo.join(".git/HEAD"), "not-a-sha\n")?;
        assert!(current_head(&corrupt_head_repo).is_err());
        assert!(current_branch(&corrupt_head_repo).is_err());

        // Tag literally named `refs/heads/ghost` must NOT shadow absent branch `ghost`.
        let shadow_repo = init_repo(tmp.path(), "shadow-tag")?;
        run_git(&shadow_repo, &["tag", "refs/heads/ghost", "main"])?;
        assert_eq!(
            probe_branch_ref_presence_base(&shadow_repo, "ghost"),
            RollbackBranchState::Absent
        );
        std::fs::write(
            shadow_repo.join(".git/refs/heads/corrupt-branch"),
            "not-a-sha\n",
        )?;
        assert_eq!(
            probe_branch_ref_presence_base(&shadow_repo, "corrupt-branch"),
            RollbackBranchState::Unknown
        );
        Ok(())
    }

    #[test]
    fn reftable_empty_tables_and_varint_overflow_are_handled_safely() {
        let mut live_refs = BTreeSet::new();
        let mut empty_v1 = vec![0u8; 92];
        empty_v1[..4].copy_from_slice(b"REFT");
        empty_v1[4] = 1;
        empty_v1[7] = 0x10;
        assert!(parse_reftable_file_into(&empty_v1, &mut live_refs).is_ok());
        assert!(live_refs.is_empty());

        let mut empty_v2 = vec![0u8; 100];
        empty_v2[..4].copy_from_slice(b"REFT");
        empty_v2[4] = 2;
        empty_v2[7] = 0x10;
        empty_v2[24..28].copy_from_slice(b"s256");
        assert!(parse_reftable_file_into(&empty_v2, &mut live_refs).is_ok());
        assert!(live_refs.is_empty());

        let overflow_varint = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
        ];
        let mut pos = 0;
        assert!(matches!(
            read_reftable_varint(&overflow_varint, &mut pos, overflow_varint.len()),
            Err(WorktreeError::DirtyWorktree)
        ));
    }
}

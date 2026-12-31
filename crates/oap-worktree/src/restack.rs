//! Host-verified byte-equal commit restacking (`P2-03`).
//!
//! Reorganizes a linear commit range (`base_ref..HEAD`) into operator-specified [`RestackGroup`]s
//! purely inside the Git object database using `merge-tree --write-tree` and `commit-tree`.
//! Neither the working tree, the live index, nor `HEAD` is touched until the candidate tree is
//! verified byte-for-byte equal to the original `HEAD` tree (both exact SHA match and
//! `git diff --quiet <before_tree> <after_tree>`), and `HEAD` is finally advanced with an atomic
//! `update-ref` compare-and-swap against `expected_head`.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::error::WorktreeError;
use crate::git::{
    apply_commit_identity_fallbacks, bytes_to_os_string, bytes_to_path_buf, current_branch,
    current_head, ensure_commit_ready, ensure_git_repo_root, git_cmd, git_failed, git_output,
    git_output_bytes, is_ancestor, resolve_rev, validate_commit_sha, validate_ref_name,
};

/// One operator-specified commit group in a byte-equal restack plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestackGroup {
    /// Commit message for the reorganized commit created from this group.
    pub message: String,
    /// Full or abbreviated commit SHAs from `base_ref..HEAD` folded into this group, in order.
    pub commits: Vec<String>,
    /// When `true` on a single-commit group, copies the original commit's verbatim `%B` message
    /// (multiline body and trailers) instead of rewriting it from `message`.
    pub preserve_original_message: bool,
}

/// Options for [`restack_commits`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestackOptions {
    /// Base ref or commit SHA bounding the linear range `base_ref..HEAD`.
    pub base_ref: String,
    /// Optional expected `HEAD` commit SHA for compare-and-swap verification.
    /// When `None`, the `HEAD` resolved at the start of [`restack_commits`] is used.
    pub expected_head: Option<String>,
    /// Optional expected checked-out branch name (`Some("")` requires detached `HEAD`).
    pub expected_branch: Option<String>,
    /// Disjoint ordered partition covering every commit in `base_ref..HEAD`.
    pub groups: Vec<RestackGroup>,
}

/// One commit summary returned by [`list_restack_commits`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestackCommitSummary {
    /// Full commit SHA.
    pub sha: String,
    /// Abbreviated commit SHA.
    pub short_sha: String,
    /// Commit subject line.
    pub subject: String,
    /// Full commit message (subject, body, and trailers).
    pub message: String,
    /// Author display name.
    pub author_name: String,
    /// Author timestamp in strict ISO 8601 format.
    pub authored_at_iso: String,
}

/// Read-only inspection result for a restackable range `base_ref..HEAD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestackCommitList {
    /// Resolved base commit SHA.
    pub base_sha: String,
    /// Current `HEAD` commit SHA.
    pub head_sha: String,
    /// Checked-out branch name (`None` when detached).
    pub branch: Option<String>,
    /// `true` when `base_ref..HEAD` is a complete, un-truncated, single-parent linear chain.
    pub linear: bool,
    /// `true` when the working tree and index have zero uncommitted or untracked changes.
    pub clean: bool,
    /// Ordered commits from oldest to newest within `base_ref..HEAD`.
    pub commits: Vec<RestackCommitSummary>,
}

/// Lists commits in `base_ref..HEAD` (oldest first) along with linearity and clean-worktree flags
/// without modifying the repository.
pub fn list_restack_commits(
    workspace_dir: &Path,
    base_ref: &str,
    limit: usize,
) -> Result<RestackCommitList, WorktreeError> {
    let clamped_limit = limit.clamp(1, 100);
    let repo_root = ensure_git_repo_root(workspace_dir)?;
    validate_ref_name(base_ref)?;
    let base_sha = resolve_rev(&repo_root, &format!("{base_ref}^{{commit}}"))?;
    let head_sha = current_head(&repo_root)?.ok_or(WorktreeError::InvalidRef("HEAD is unborn"))?;
    let branch = current_branch(&repo_root)?;
    let clean = is_worktree_clean_readonly(&repo_root)?;

    if base_sha == head_sha {
        return Ok(RestackCommitList {
            base_sha,
            head_sha,
            branch,
            linear: true,
            clean,
            commits: Vec::new(),
        });
    }

    if !is_ancestor(&repo_root, &base_sha, &head_sha)? {
        return Ok(RestackCommitList {
            base_sha,
            head_sha,
            branch,
            linear: false,
            clean,
            commits: Vec::new(),
        });
    }

    let range = format!("{base_sha}..{head_sha}");
    let max_count_arg = format!("--max-count={}", clamped_limit + 1);
    let rev_out = git_output(
        &repo_root,
        "rev-list",
        &["--reverse", "--parents", &max_count_arg, &range],
    )?;
    let mut lines: Vec<&str> = rev_out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let truncated = lines.len() > clamped_limit;
    if truncated {
        // Keep the newest `clamped_limit` entries when truncated so the UI sees recent commits,
        // while marking `linear = false` so restack refuses to run on an incomplete range.
        let drop_count = lines.len() - clamped_limit;
        lines.drain(..drop_count);
    }

    let mut linear = !truncated;
    let mut expected_parent = base_sha.clone();
    let mut ordered_shas = Vec::with_capacity(lines.len());
    for line in &lines {
        let mut parts = line.split_whitespace();
        let Some(sha) = parts.next() else {
            continue;
        };
        let parents: Vec<&str> = parts.collect();
        validate_commit_sha(sha)?;
        if linear {
            if parents.len() != 1 || parents[0] != expected_parent {
                linear = false;
            } else {
                sha.clone_into(&mut expected_parent);
            }
        }
        ordered_shas.push(sha.to_owned());
    }
    if linear && (ordered_shas.is_empty() || expected_parent != head_sha) {
        linear = false;
    }

    let commits = read_commit_summaries(&repo_root, &ordered_shas)?;

    Ok(RestackCommitList {
        base_sha,
        head_sha,
        branch,
        linear,
        clean,
        commits,
    })
}

fn read_commit_summaries(
    repo_root: &Path,
    ordered_shas: &[String],
) -> Result<Vec<RestackCommitSummary>, WorktreeError> {
    let mut commits = Vec::with_capacity(ordered_shas.len());
    for sha in ordered_shas {
        let out = git_cmd(repo_root)?
            .args([
                "-c",
                "i18n.logOutputEncoding=UTF-8",
                "show",
                "-s",
                "--no-show-signature",
                "--encoding=UTF-8",
                "--format=%H%x00%h%x00%s%x00%an%x00%aI%x00%B",
                sha,
            ])
            .output()?;
        if !out.status.success() {
            return Err(git_failed("show", &out.stderr));
        }
        let fields: Vec<&[u8]> = out.stdout.splitn(6, |b| *b == 0).collect();
        if fields.len() != 6 {
            return Err(WorktreeError::InvalidRef(
                "malformed git commit summary framing",
            ));
        }
        let full_sha = String::from_utf8_lossy(fields[0]).into_owned();
        validate_commit_sha(&full_sha)?;
        if full_sha != *sha {
            return Err(WorktreeError::InvalidRef(
                "unexpected commit SHA in git summary",
            ));
        }
        let short_sha = String::from_utf8_lossy(fields[1]).into_owned();
        let subject = String::from_utf8_lossy(fields[2]).into_owned();
        let author_name = String::from_utf8_lossy(fields[3]).into_owned();
        let authored_at_iso = String::from_utf8_lossy(fields[4]).into_owned();
        let msg_bytes = fields[5].strip_suffix(b"\n").unwrap_or(fields[5]);
        let message = String::from_utf8_lossy(msg_bytes)
            .trim_end_matches('\n')
            .to_owned();
        commits.push(RestackCommitSummary {
            sha: full_sha,
            short_sha,
            subject,
            message,
            author_name,
            authored_at_iso,
        });
    }
    Ok(commits)
}

struct RawCommitAuthor {
    name: Vec<u8>,
    email: Vec<u8>,
    date: Vec<u8>,
}

struct RawCommitMeta {
    message: Vec<u8>,
    encoding: Option<String>,
    raw_author: Option<RawCommitAuthor>,
    raw_author_line: Option<Vec<u8>>,
}

fn parse_raw_commit_author(rest: &[u8]) -> Option<RawCommitAuthor> {
    let lt = rest.iter().position(|b| *b == b'<')?;
    let after_lt = &rest[lt + 1..];
    let gt = after_lt.iter().position(|b| *b == b'>')?;
    let name = rest[..lt].strip_suffix(b" ")?;
    let email = &after_lt[..gt];
    let date = after_lt[gt + 1..].strip_prefix(b" ")?;
    if name.is_empty()
        || date.is_empty()
        || name.contains(&0)
        || email.contains(&0)
        || date.contains(&0)
    {
        return None;
    }
    Some(RawCommitAuthor {
        name: name.to_vec(),
        email: email.to_vec(),
        date: date.to_vec(),
    })
}

fn normalize_commit_encoding(enc: Option<&str>) -> Option<&str> {
    match enc {
        Some(e) if e.eq_ignore_ascii_case("utf-8") || e.eq_ignore_ascii_case("utf8") => None,
        other => other,
    }
}

fn format_raw_git_date(raw: &[u8]) -> std::ffi::OsString {
    let needs_at = !raw.starts_with(b"@")
        && (raw.first().is_some_and(u8::is_ascii_digit)
            || (raw.starts_with(b"-") && raw.get(1).is_some_and(u8::is_ascii_digit)));
    if needs_at {
        let mut prefixed = Vec::with_capacity(raw.len() + 1);
        prefixed.push(b'@');
        prefixed.extend_from_slice(raw);
        bytes_to_os_string(&prefixed)
    } else {
        bytes_to_os_string(raw)
    }
}

fn read_raw_commit_meta(repo_root: &Path, sha: &str) -> Result<RawCommitMeta, WorktreeError> {
    let raw = git_output_bytes(repo_root, "cat-file", &["commit", sha])?;
    let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") else {
        return Err(WorktreeError::InvalidRef(
            "commit object missing message separator",
        ));
    };
    let headers = &raw[..pos];
    let mut encoding = None;
    let mut raw_author = None;
    let mut raw_author_line = None;
    for line in headers.split(|b| *b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"encoding ") {
            if encoding.is_some() {
                return Err(WorktreeError::InvalidRef(
                    "duplicate commit encoding header",
                ));
            }
            if rest.is_empty() || !rest.iter().all(u8::is_ascii_graphic) {
                return Err(WorktreeError::InvalidRef("invalid commit encoding header"));
            }
            encoding = Some(String::from_utf8_lossy(rest).into_owned());
        } else if raw_author_line.is_none()
            && let Some(rest) = line.strip_prefix(b"author ")
        {
            raw_author_line = Some(rest.to_vec());
            raw_author = parse_raw_commit_author(rest);
        }
    }
    Ok(RawCommitMeta {
        message: raw[pos + 2..].to_vec(),
        encoding,
        raw_author,
        raw_author_line,
    })
}

/// Verified outcome returned by [`restack_commits`] after advancing `HEAD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestackResult {
    /// Resolved base commit SHA.
    pub base_sha: String,
    /// Original `HEAD` commit SHA prior to restack.
    pub original_head: String,
    /// New `HEAD` commit SHA after restack.
    pub new_head: String,
    /// Verified tree SHA (guaranteed byte-for-byte identical before and after restack).
    pub tree_sha: String,
    /// New commit SHAs created for each group, in group order.
    pub new_commits: Vec<String>,
}

/// Validated restack plan produced by [`validate_restack_plan`] using hardened Git invocations.
#[derive(Debug)]
pub struct ValidatedRestackPlan {
    repo_root: PathBuf,
    /// Resolved base commit SHA.
    pub base_sha: String,
    /// Resolved current `HEAD` commit SHA.
    pub head_sha: String,
    /// Optional checked-out branch name (`None` when detached).
    pub before_branch: Option<String>,
    /// Number of commits in `base_sha..head_sha`.
    pub commit_count: usize,
    /// Number of target commit groups.
    pub group_count: usize,
    parent_map: HashMap<String, String>,
    resolved_groups: Vec<ResolvedGroup>,
}

/// Pure-ODB candidate restack prepared by [`prepare_restack_plan`] before advancing `HEAD`.
#[derive(Debug)]
pub struct PreparedRestack {
    repo_root: PathBuf,
    git_dir: PathBuf,
    /// Optional checked-out branch name (`None` when detached).
    pub before_branch: Option<String>,
    /// Resolved base commit SHA.
    pub base_sha: String,
    /// Original `HEAD` commit SHA prior to restack.
    pub original_head: String,
    /// Candidate `HEAD` commit SHA verified byte-for-byte tree-equal to `original_head`.
    pub new_head: String,
    /// Verified tree SHA (identical before and after restack).
    pub tree_sha: String,
    /// New commit SHAs created for each group, in group order.
    pub new_commits: Vec<String>,
}

#[derive(Debug)]
struct ResolvedGroup {
    message: String,
    commits: Vec<String>,
    preserve_original_message: bool,
}

/// Verifies byte-for-byte Git tree equality using both exact tree SHA comparison and
/// `git diff --quiet --no-ext-diff --no-textconv <before_tree> <after_tree>`.
///
/// Fails closed with [`WorktreeError::RestackTreeMismatch`] if even one byte or mode bit differs.
pub fn verify_restack_tree_equal(
    repo_root: &Path,
    before_tree: &str,
    after_tree: &str,
) -> Result<(), WorktreeError> {
    validate_commit_sha(before_tree)?;
    validate_commit_sha(after_tree)?;
    if !before_tree.eq_ignore_ascii_case(after_tree) {
        return Err(WorktreeError::RestackTreeMismatch);
    }
    let status = git_cmd(repo_root)?
        .args([
            "diff",
            "--quiet",
            "--no-ext-diff",
            "--no-textconv",
            before_tree,
            after_tree,
        ])
        .status()?;
    if !status.success() {
        return Err(WorktreeError::RestackTreeMismatch);
    }
    Ok(())
}

/// Validates a restack plan using hardened `git_cmd`, `validate_ref_name`,
/// `validate_commit_sha`, linearity checks, and complete disjoint group checks without modifying
/// the object database, working tree, index, or `HEAD`.
pub fn validate_restack_plan(
    workspace_dir: &Path,
    opts: &RestackOptions,
) -> Result<ValidatedRestackPlan, WorktreeError> {
    let repo_root = ensure_git_repo_root(workspace_dir)?;
    let raw_git_dir = git_output_bytes(&repo_root, "rev-parse", &["--absolute-git-dir"])?;
    let git_dir = bytes_to_path_buf(raw_git_dir.strip_suffix(b"\n").unwrap_or(&raw_git_dir));

    ensure_commit_ready(&repo_root, &git_dir)?;
    ensure_worktree_clean(&repo_root)?;

    validate_ref_name(&opts.base_ref)?;
    let base_sha = resolve_rev(&repo_root, &format!("{}^{{commit}}", opts.base_ref))?;
    let head_sha = current_head(&repo_root)?.ok_or(WorktreeError::InvalidRef("HEAD is unborn"))?;
    let before_branch = current_branch(&repo_root)?;

    if let Some(ref expected) = opts.expected_branch
        && before_branch.as_deref().unwrap_or("") != expected.as_str()
    {
        return Err(WorktreeError::BranchDrifted);
    }

    if let Some(ref raw_expected) = opts.expected_head {
        validate_commit_sha(raw_expected)?;
        let expected_sha = resolve_rev(&repo_root, &format!("{raw_expected}^{{commit}}"))?;
        if expected_sha != head_sha {
            return Err(WorktreeError::BranchDrifted);
        }
    }

    if !is_ancestor(&repo_root, &base_sha, &head_sha)? {
        return Err(WorktreeError::InvalidRef(
            "base_ref is not an ancestor of HEAD",
        ));
    }

    let parent_map = collect_linear_range(&repo_root, &base_sha, &head_sha)?;
    let resolved_groups = validate_and_resolve_groups(&repo_root, &opts.groups, &parent_map)?;
    Ok(ValidatedRestackPlan {
        repo_root,
        base_sha,
        head_sha,
        before_branch,
        commit_count: parent_map.len(),
        group_count: resolved_groups.len(),
        parent_map,
        resolved_groups,
    })
}

impl ValidatedRestackPlan {
    /// Reads the UTF-8 commit message (`%B`) for each resolved source commit in group `group_idx`.
    pub fn read_group_source_messages(
        &self,
        group_idx: usize,
    ) -> Result<Vec<String>, WorktreeError> {
        let group = self
            .resolved_groups
            .get(group_idx)
            .ok_or(WorktreeError::InvalidRef(
                "restack group index out of range",
            ))?;
        let mut messages = Vec::with_capacity(group.commits.len());
        for sha in &group.commits {
            let out = git_cmd(&self.repo_root)?
                .args([
                    "-c",
                    "i18n.logOutputEncoding=UTF-8",
                    "show",
                    "-s",
                    "--no-show-signature",
                    "--encoding=UTF-8",
                    "--format=%B",
                    sha,
                ])
                .output()?;
            if !out.status.success() {
                return Err(git_failed("show", &out.stderr));
            }
            let msg_bytes = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
            let message = String::from_utf8_lossy(msg_bytes)
                .trim_end_matches('\n')
                .to_owned();
            messages.push(message);
        }
        Ok(messages)
    }
}

/// Constructs candidate commits purely inside the Git object database from an already-validated
/// [`ValidatedRestackPlan`] and verifies byte-for-byte tree equality without modifying the working
/// tree, index, or `HEAD`.
pub fn prepare_validated_restack_plan(
    plan: ValidatedRestackPlan,
) -> Result<PreparedRestack, WorktreeError> {
    let raw_git_dir = git_output_bytes(&plan.repo_root, "rev-parse", &["--absolute-git-dir"])?;
    let git_dir = bytes_to_path_buf(raw_git_dir.strip_suffix(b"\n").unwrap_or(&raw_git_dir));
    let before_tree = resolve_rev(&plan.repo_root, &format!("{}^{{tree}}", plan.head_sha))?;

    let (new_head, new_commits) = build_restack_commits(
        &plan.repo_root,
        &plan.base_sha,
        &plan.resolved_groups,
        &plan.parent_map,
    )?;
    let after_tree = resolve_rev(&plan.repo_root, &format!("{new_head}^{{tree}}"))?;

    verify_restack_tree_equal(&plan.repo_root, &before_tree, &after_tree)?;
    Ok(PreparedRestack {
        repo_root: plan.repo_root,
        git_dir,
        before_branch: plan.before_branch,
        base_sha: plan.base_sha,
        original_head: plan.head_sha,
        new_head,
        tree_sha: before_tree,
        new_commits,
    })
}

/// Validates `opts`, constructs candidate commits purely inside the Git object database, and
/// verifies byte-for-byte tree equality without modifying the working tree, index, or `HEAD`.
pub fn prepare_restack_plan(
    workspace_dir: &Path,
    opts: &RestackOptions,
) -> Result<PreparedRestack, WorktreeError> {
    let plan = validate_restack_plan(workspace_dir, opts)?;
    prepare_validated_restack_plan(plan)
}

struct IndexLockGuard {
    path: PathBuf,
}

impl IndexLockGuard {
    fn acquire(git_dir: &Path) -> Result<Self, WorktreeError> {
        let path = git_dir.join("index.lock");
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_file) => Ok(Self { path }),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(WorktreeError::CommitInProgress)
            }
            Err(err) => Err(err.into()),
        }
    }
}

impl Drop for IndexLockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// Git's `update-ref --stdin` rejects combining `symref-verify HEAD` with updating its referent
// `refs/heads/<branch>` in the same transaction. Callers hold `<git_dir>/index.lock` to serialize
// worktree checkouts, and this helper targets `refs/heads/<branch>` (or `--no-deref HEAD` when
// detached) so no other branch can ever be advanced.
fn advance_restack_head(
    repo_root: &Path,
    expected_branch: Option<&str>,
    new_head: &str,
    original_head: &str,
) -> Result<(), WorktreeError> {
    if current_branch(repo_root)?.as_deref() != expected_branch {
        return Err(WorktreeError::BranchDrifted);
    }
    if let Some(branch) = expected_branch {
        validate_ref_name(branch)?;
        let ref_name = format!("refs/heads/{branch}");
        let out = git_cmd(repo_root)?
            .args([
                "update-ref",
                "-m",
                "oap restack",
                &ref_name,
                new_head,
                original_head,
            ])
            .output()?;
        if !out.status.success() {
            if current_branch(repo_root)?.as_deref() != Some(branch)
                || resolve_rev(repo_root, &ref_name).ok().as_deref() != Some(original_head)
            {
                return Err(WorktreeError::BranchDrifted);
            }
            return Err(git_failed("update-ref", &out.stderr));
        }
    } else {
        let out = git_cmd(repo_root)?
            .args([
                "update-ref",
                "--no-deref",
                "-m",
                "oap restack",
                "HEAD",
                new_head,
                original_head,
            ])
            .output()?;
        if !out.status.success() {
            if current_branch(repo_root)?.is_some()
                || current_head(repo_root)?.as_deref() != Some(original_head)
            {
                return Err(WorktreeError::BranchDrifted);
            }
            return Err(git_failed("update-ref", &out.stderr));
        }
    }
    Ok(())
}

/// Advances `HEAD` via compare-and-swap for a [`PreparedRestack`], re-checking that the worktree
/// is clean and the active branch has not drifted since preparation.
pub fn apply_prepared_restack(prepared: &PreparedRestack) -> Result<RestackResult, WorktreeError> {
    let _index_lock = IndexLockGuard::acquire(&prepared.git_dir)?;
    ensure_commit_ready(&prepared.repo_root, &prepared.git_dir)?;
    ensure_worktree_clean(&prepared.repo_root)?;
    advance_restack_head(
        &prepared.repo_root,
        prepared.before_branch.as_deref(),
        &prepared.new_head,
        &prepared.original_head,
    )?;

    Ok(RestackResult {
        base_sha: prepared.base_sha.clone(),
        original_head: prepared.original_head.clone(),
        new_head: prepared.new_head.clone(),
        tree_sha: prepared.tree_sha.clone(),
        new_commits: prepared.new_commits.clone(),
    })
}

/// Completes a crash-recovered restack whose `HEAD` is still at `original_head` by re-verifying
/// branch stability, clean worktree, and byte-equal tree SHA before CAS-advancing `HEAD`.
pub fn apply_restack_recovery_cas(
    workspace_dir: &Path,
    expected_branch: Option<&str>,
    original_head: &str,
    new_head: &str,
    expected_tree_sha: &str,
) -> Result<(), WorktreeError> {
    let repo_root = ensure_git_repo_root(workspace_dir)?;
    let raw_git_dir = git_output_bytes(&repo_root, "rev-parse", &["--absolute-git-dir"])?;
    let git_dir = bytes_to_path_buf(raw_git_dir.strip_suffix(b"\n").unwrap_or(&raw_git_dir));
    validate_commit_sha(original_head)?;
    validate_commit_sha(new_head)?;
    validate_commit_sha(expected_tree_sha)?;

    let _index_lock = IndexLockGuard::acquire(&git_dir)?;
    ensure_commit_ready(&repo_root, &git_dir)?;
    ensure_worktree_clean(&repo_root)?;
    let head_tree = resolve_rev(&repo_root, &format!("{original_head}^{{tree}}"))?;
    let new_tree = resolve_rev(&repo_root, &format!("{new_head}^{{tree}}"))?;
    verify_restack_tree_equal(&repo_root, expected_tree_sha, &head_tree)?;
    verify_restack_tree_equal(&repo_root, expected_tree_sha, &new_tree)?;

    advance_restack_head(&repo_root, expected_branch, new_head, original_head)?;
    Ok(())
}

/// Reorganizes the linear commit range `opts.base_ref..HEAD` according to `opts.groups` without
/// modifying the working tree or live index, verifying byte-for-byte tree equality before
/// advancing `HEAD` via compare-and-swap.
pub fn restack_commits(
    workspace_dir: &Path,
    opts: &RestackOptions,
) -> Result<RestackResult, WorktreeError> {
    let prepared = prepare_restack_plan(workspace_dir, opts)?;
    apply_prepared_restack(&prepared)
}

fn is_worktree_clean_readonly(repo_root: &Path) -> Result<bool, WorktreeError> {
    let out = git_cmd(repo_root)?
        .args([
            "--no-optional-locks",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=normal",
        ])
        .output()?;
    if !out.status.success() {
        return Err(git_failed("status", &out.stderr));
    }
    Ok(out.stdout.is_empty())
}

fn ensure_worktree_clean(repo_root: &Path) -> Result<(), WorktreeError> {
    let status = git_output_bytes(
        repo_root,
        "status",
        &["--porcelain=v1", "-z", "--untracked-files=normal"],
    )?;
    if !status.is_empty() {
        return Err(WorktreeError::DirtyWorktree);
    }
    Ok(())
}

fn collect_linear_range(
    repo_root: &Path,
    base_sha: &str,
    head_sha: &str,
) -> Result<HashMap<String, String>, WorktreeError> {
    if base_sha == head_sha {
        return Err(WorktreeError::InvalidRef(
            "restack commit range base_ref..HEAD is empty",
        ));
    }
    let range = format!("{base_sha}..{head_sha}");
    let out = git_output(repo_root, "rev-list", &["--reverse", "--parents", &range])?;
    let mut parent_map = HashMap::new();
    let mut expected_parent = base_sha.to_owned();

    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut parts = line.split_whitespace();
        let Some(sha) = parts.next() else {
            continue;
        };
        let parents: Vec<&str> = parts.collect();
        if parents.len() != 1 {
            return Err(WorktreeError::InvalidRef(
                "restack requires a linear commit range without merge commits",
            ));
        }
        if parents[0] != expected_parent {
            return Err(WorktreeError::InvalidRef(
                "restack commit range is not strictly linear from base_ref to HEAD",
            ));
        }
        validate_commit_sha(sha)?;
        parent_map.insert(sha.to_owned(), parents[0].to_owned());
        sha.clone_into(&mut expected_parent);
    }

    if parent_map.is_empty() || expected_parent != head_sha {
        return Err(WorktreeError::InvalidRef(
            "restack commit range could not be verified as linear",
        ));
    }

    Ok(parent_map)
}

fn validate_and_resolve_groups(
    repo_root: &Path,
    groups: &[RestackGroup],
    parent_map: &HashMap<String, String>,
) -> Result<Vec<ResolvedGroup>, WorktreeError> {
    if groups.is_empty() {
        return Err(WorktreeError::InvalidRef(
            "restack groups must not be empty",
        ));
    }

    let mut seen = HashSet::with_capacity(parent_map.len());
    let mut resolved_groups = Vec::with_capacity(groups.len());

    for group in groups {
        if group.preserve_original_message {
            if group.commits.len() != 1 {
                return Err(WorktreeError::InvalidRef(
                    "preserve_original_message requires a single-commit group",
                ));
            }
        } else if group.message.trim().is_empty() {
            return Err(WorktreeError::InvalidRef(
                "restack group message must not be empty",
            ));
        }
        if group.commits.is_empty() {
            return Err(WorktreeError::InvalidRef(
                "restack group must contain at least one commit",
            ));
        }

        let mut commits = Vec::with_capacity(group.commits.len());
        for raw_commit in &group.commits {
            validate_commit_sha(raw_commit)?;
            let sha = resolve_rev(repo_root, &format!("{raw_commit}^{{commit}}"))?;
            if !parent_map.contains_key(&sha) {
                return Err(WorktreeError::InvalidRef(
                    "restack commit is outside base_ref..HEAD range",
                ));
            }
            if !seen.insert(sha.clone()) {
                return Err(WorktreeError::InvalidRef(
                    "duplicate commit in restack groups",
                ));
            }
            commits.push(sha);
        }

        resolved_groups.push(ResolvedGroup {
            message: group.message.clone(),
            commits,
            preserve_original_message: group.preserve_original_message,
        });
    }

    if seen.len() != parent_map.len() {
        return Err(WorktreeError::InvalidRef(
            "restack groups must cover every commit in base_ref..HEAD",
        ));
    }

    Ok(resolved_groups)
}

fn build_restack_commits(
    repo_root: &Path,
    base_sha: &str,
    groups: &[ResolvedGroup],
    parent_map: &HashMap<String, String>,
) -> Result<(String, Vec<String>), WorktreeError> {
    let mut current_parent = base_sha.to_owned();
    let mut new_commits = Vec::with_capacity(groups.len());

    for group in groups {
        let mut accum_commit = current_parent.clone();
        let mut final_tree = String::new();

        for (idx, commit_sha) in group.commits.iter().enumerate() {
            let commit_parent = parent_map.get(commit_sha).ok_or(WorktreeError::InvalidRef(
                "missing parent metadata for restack commit",
            ))?;
            let merged_tree =
                merge_commit_onto(repo_root, commit_parent, &accum_commit, commit_sha)?;
            final_tree = merged_tree;
            if idx + 1 < group.commits.len() {
                accum_commit = commit_tree_with_message(
                    repo_root,
                    &final_tree,
                    &accum_commit,
                    b"restack step",
                    None,
                    None,
                )?;
            }
        }

        let authors = collect_group_authors(repo_root, &group.commits)?;
        let primary_author = authors.first();
        let preserved_meta = if group.preserve_original_message {
            Some(read_raw_commit_meta(repo_root, &group.commits[0])?)
        } else {
            None
        };
        let (message_bytes, commit_encoding, author_spec) = match &preserved_meta {
            Some(meta) => (
                meta.message.clone(),
                meta.encoding.as_deref(),
                meta.raw_author
                    .as_ref()
                    .map(CommitAuthorSpec::Raw)
                    .or_else(|| primary_author.map(CommitAuthorSpec::Utf8)),
            ),
            None => (
                append_coauthors(repo_root, &group.message, &authors)?.into_bytes(),
                None,
                primary_author.map(CommitAuthorSpec::Utf8),
            ),
        };
        let group_commit = commit_tree_with_message(
            repo_root,
            &final_tree,
            &current_parent,
            &message_bytes,
            author_spec.as_ref(),
            commit_encoding,
        )?;
        if let Some(meta) = &preserved_meta {
            let written = read_raw_commit_meta(repo_root, &group_commit)?;
            if written.message != meta.message
                || normalize_commit_encoding(written.encoding.as_deref())
                    != normalize_commit_encoding(meta.encoding.as_deref())
            {
                return Err(WorktreeError::InvalidRef(
                    "preserved commit message bytes changed during commit-tree; edit the message to restack",
                ));
            }
            if meta.raw_author_line.is_some() && written.raw_author_line != meta.raw_author_line {
                return Err(WorktreeError::InvalidRef(
                    "preserved commit author header changed during commit-tree; edit the commit message explicitly to restack",
                ));
            }
        }
        current_parent.clone_from(&group_commit);
        new_commits.push(group_commit);
    }

    Ok((current_parent, new_commits))
}

fn merge_commit_onto(
    repo_root: &Path,
    commit_parent: &str,
    accum_commit: &str,
    commit_sha: &str,
) -> Result<String, WorktreeError> {
    let merge_base_arg = format!("--merge-base={commit_parent}");
    let out = git_cmd(repo_root)?
        .args([
            "merge-tree",
            "--write-tree",
            "--no-messages",
            &merge_base_arg,
            accum_commit,
            commit_sha,
        ])
        .output()?;
    if !out.status.success() {
        if out.status.code() == Some(1) {
            return Err(WorktreeError::GitCommandFailed {
                command: "merge-tree",
                detail: "merge conflict while reorganizing commits".to_owned(),
            });
        }
        return Err(git_failed("merge-tree", &out.stderr));
    }
    let tree_sha = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    validate_commit_sha(&tree_sha)?;
    Ok(tree_sha)
}

struct CommitAuthor {
    name: String,
    email: String,
    date: String,
}

fn collect_group_authors(
    repo_root: &Path,
    commits: &[String],
) -> Result<Vec<CommitAuthor>, WorktreeError> {
    let mut authors = Vec::with_capacity(commits.len());
    for sha in commits {
        let out = git_cmd(repo_root)?
            .args([
                "-c",
                "i18n.logOutputEncoding=UTF-8",
                "show",
                "-s",
                "--no-show-signature",
                "--encoding=UTF-8",
                "--format=%an%x00%ae%x00%aI",
                sha,
            ])
            .output()?;
        if !out.status.success() {
            return Err(git_failed("show", &out.stderr));
        }
        let trimmed = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        let parts: Vec<&[u8]> = trimmed.splitn(3, |b| *b == 0).collect();
        if parts.len() != 3 {
            continue;
        }
        let name = String::from_utf8_lossy(parts[0]).into_owned();
        let email = String::from_utf8_lossy(parts[1]).into_owned();
        let date = String::from_utf8_lossy(parts[2]).into_owned();
        if !name.is_empty() && !date.is_empty() {
            authors.push(CommitAuthor { name, email, date });
        }
    }
    Ok(authors)
}

/// Appends Git commit trailers using `git interpret-trailers --if-exists addIfDifferent`.
///
/// Uses Git's own parser so conventional-commit subjects, multi-paragraph prose, and mixed
/// trailer blocks (e.g. `Signed-off-by:` followed by `Fixes:#123` or cherry-pick notices) are
/// preserved verbatim.
pub fn append_git_trailers(
    repo_root: &Path,
    message: &str,
    trailers: &[String],
) -> Result<String, WorktreeError> {
    if trailers.is_empty() {
        return Ok(message.to_owned());
    }
    let mut cmd = git_cmd(repo_root)?;
    cmd.args([
        "interpret-trailers",
        "--no-divider",
        "--if-exists",
        "addIfDifferent",
    ]);
    for trailer in trailers {
        cmd.args(["--trailer", trailer]);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(message.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(git_failed("interpret-trailers", &out.stderr));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn append_coauthors(
    repo_root: &Path,
    message: &str,
    authors: &[CommitAuthor],
) -> Result<String, WorktreeError> {
    let Some(primary) = authors.first() else {
        return Ok(message.to_owned());
    };
    let mut seen: HashSet<(String, String)> = HashSet::new();
    seen.insert((primary.name.clone(), primary.email.clone()));
    let existing_lower: HashSet<String> = message
        .lines()
        .map(|line| line.trim().to_ascii_lowercase())
        .collect();
    let mut trailers = Vec::new();
    for author in authors.iter().skip(1) {
        if !seen.insert((author.name.clone(), author.email.clone())) {
            continue;
        }
        let trailer = format!("Co-authored-by: {} <{}>", author.name, author.email);
        if !existing_lower.contains(&trailer.to_ascii_lowercase()) {
            trailers.push(trailer);
        }
    }
    append_git_trailers(repo_root, message, &trailers)
}

enum CommitAuthorSpec<'a> {
    Utf8(&'a CommitAuthor),
    Raw(&'a RawCommitAuthor),
}

fn commit_tree_with_message(
    repo_root: &Path,
    tree_sha: &str,
    parent_sha: &str,
    message: &[u8],
    author: Option<&CommitAuthorSpec<'_>>,
    commit_encoding: Option<&str>,
) -> Result<String, WorktreeError> {
    let mut cmd = git_cmd(repo_root)?;
    apply_commit_identity_fallbacks(repo_root, &mut cmd);
    let enc = commit_encoding.unwrap_or("UTF-8");
    cmd.args(["-c", &format!("i18n.commitEncoding={enc}")]);
    match author {
        Some(CommitAuthorSpec::Utf8(a)) => {
            cmd.env("GIT_AUTHOR_NAME", &a.name)
                .env("GIT_AUTHOR_EMAIL", &a.email)
                .env("GIT_AUTHOR_DATE", &a.date);
        }
        Some(CommitAuthorSpec::Raw(a)) => {
            cmd.env("GIT_AUTHOR_NAME", bytes_to_os_string(&a.name))
                .env("GIT_AUTHOR_EMAIL", bytes_to_os_string(&a.email))
                .env("GIT_AUTHOR_DATE", format_raw_git_date(&a.date));
        }
        None => {}
    }
    let mut child = cmd
        .args(["commit-tree", tree_sha, "-p", parent_sha, "-F", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(message)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(git_failed("commit-tree", &out.stderr));
    }
    let commit_sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    validate_commit_sha(&commit_sha)?;
    Ok(commit_sha)
}

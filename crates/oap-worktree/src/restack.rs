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
use std::path::Path;
use std::process::Stdio;

use crate::error::WorktreeError;
use crate::git::{
    advance_head, apply_commit_identity_fallbacks, bytes_to_path_buf, current_branch, current_head,
    ensure_commit_ready, ensure_git_repo_root, git_cmd, git_failed, git_output, git_output_bytes,
    is_ancestor, resolve_rev, validate_commit_sha, validate_ref_name,
};

/// One operator-specified commit group in a byte-equal restack plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestackGroup {
    /// Commit message for the reorganized commit created from this group.
    pub message: String,
    /// Full or abbreviated commit SHAs from `base_ref..HEAD` folded into this group, in order.
    pub commits: Vec<String>,
}

/// Options for [`restack_commits`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestackOptions {
    /// Base ref or commit SHA bounding the linear range `base_ref..HEAD`.
    pub base_ref: String,
    /// Optional expected `HEAD` commit SHA for compare-and-swap verification.
    /// When `None`, the `HEAD` resolved at the start of [`restack_commits`] is used.
    pub expected_head: Option<String>,
    /// Disjoint ordered partition covering every commit in `base_ref..HEAD`.
    pub groups: Vec<RestackGroup>,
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

struct ResolvedGroup {
    message: String,
    commits: Vec<String>,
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

/// Reorganizes the linear commit range `opts.base_ref..HEAD` according to `opts.groups` without
/// modifying the working tree or live index, verifying byte-for-byte tree equality before
/// advancing `HEAD` via compare-and-swap.
pub fn restack_commits(
    workspace_dir: &Path,
    opts: &RestackOptions,
) -> Result<RestackResult, WorktreeError> {
    let repo_root = ensure_git_repo_root(workspace_dir)?;
    let raw_git_dir = git_output_bytes(&repo_root, "rev-parse", &["--absolute-git-dir"])?;
    let git_dir = bytes_to_path_buf(raw_git_dir.strip_suffix(b"\n").unwrap_or(&raw_git_dir));

    ensure_commit_ready(&repo_root, &git_dir)?;
    ensure_worktree_clean(&repo_root)?;

    validate_ref_name(&opts.base_ref)?;
    let base_sha = resolve_rev(&repo_root, &format!("{}^{{commit}}", opts.base_ref))?;
    let head_sha = current_head(&repo_root)?.ok_or(WorktreeError::InvalidRef("HEAD is unborn"))?;
    let before_branch = current_branch(&repo_root)?;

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
    let before_tree = resolve_rev(&repo_root, &format!("{head_sha}^{{tree}}"))?;

    let (new_head, new_commits) =
        build_restack_commits(&repo_root, &base_sha, &resolved_groups, &parent_map)?;
    let after_tree = resolve_rev(&repo_root, &format!("{new_head}^{{tree}}"))?;

    verify_restack_tree_equal(&repo_root, &before_tree, &after_tree)?;

    ensure_commit_ready(&repo_root, &git_dir)?;
    ensure_worktree_clean(&repo_root)?;
    if current_branch(&repo_root)? != before_branch {
        return Err(WorktreeError::BranchDrifted);
    }

    advance_head(&repo_root, "oap restack", &new_head, Some(&head_sha)).map_err(|err| {
        if matches!(err, WorktreeError::DiffDrifted) {
            WorktreeError::BranchDrifted
        } else {
            err
        }
    })?;

    Ok(RestackResult {
        base_sha,
        original_head: head_sha,
        new_head,
        tree_sha: before_tree,
        new_commits,
    })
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
        if group.message.trim().is_empty() {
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
                    "restack step",
                    None,
                )?;
            }
        }

        let authors = collect_group_authors(repo_root, &group.commits)?;
        let primary_author = authors.first();
        let message = append_coauthors(&group.message, &authors);
        let group_commit = commit_tree_with_message(
            repo_root,
            &final_tree,
            &current_parent,
            &message,
            primary_author,
        )?;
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
        let raw = git_output(
            repo_root,
            "show",
            &[
                "-s",
                "--no-show-signature",
                "--format=%an%x00%ae%x00%aI",
                sha,
            ],
        )?;
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        let mut parts = trimmed.splitn(3, '\0');
        let name = parts.next().unwrap_or("").to_owned();
        let email = parts.next().unwrap_or("").to_owned();
        let date = parts.next().unwrap_or("").to_owned();
        if !name.is_empty() && !email.is_empty() && !date.is_empty() {
            authors.push(CommitAuthor { name, email, date });
        }
    }
    Ok(authors)
}

fn append_coauthors(message: &str, authors: &[CommitAuthor]) -> String {
    let Some(primary) = authors.first() else {
        return message.to_owned();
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
    if trailers.is_empty() {
        return message.to_owned();
    }
    let mut out = message.trim_end_matches(['\r', '\n']).to_owned();
    out.push_str(if has_git_trailer_block(&out) {
        "\n"
    } else {
        "\n\n"
    });
    out.push_str(&trailers.join("\n"));
    out.push('\n');
    out
}

fn has_git_trailer_block(message: &str) -> bool {
    let normalized = message.replace("\r\n", "\n");
    let mut paragraphs = Vec::new();
    let mut current = Vec::new();
    for line in normalized.split('\n') {
        if line.trim().is_empty() {
            if !current.is_empty() {
                paragraphs.push(std::mem::take(&mut current));
            }
        } else {
            current.push(line);
        }
    }
    if !current.is_empty() {
        paragraphs.push(current);
    }
    if paragraphs.len() < 2 {
        return false;
    }
    let Some(last) = paragraphs.last() else {
        return false;
    };
    let Some((first, rest)) = last.split_first() else {
        return false;
    };
    is_git_trailer_line(first)
        && rest
            .iter()
            .all(|line| is_git_trailer_line(line) || line.starts_with([' ', '\t']))
}

fn is_git_trailer_line(line: &str) -> bool {
    let Some((token, value)) = line.split_once(':') else {
        return false;
    };
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && value.starts_with([' ', '\t'])
        && !value.trim().is_empty()
}

fn commit_tree_with_message(
    repo_root: &Path,
    tree_sha: &str,
    parent_sha: &str,
    message: &str,
    author: Option<&CommitAuthor>,
) -> Result<String, WorktreeError> {
    let mut cmd = git_cmd(repo_root)?;
    apply_commit_identity_fallbacks(repo_root, &mut cmd);
    if let Some(author) = author {
        cmd.env("GIT_AUTHOR_NAME", &author.name)
            .env("GIT_AUTHOR_EMAIL", &author.email)
            .env("GIT_AUTHOR_DATE", &author.date);
    }
    let mut child = cmd
        .args(["commit-tree", tree_sha, "-p", parent_sha, "-F", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(message.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(git_failed("commit-tree", &out.stderr));
    }
    let commit_sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    validate_commit_sha(&commit_sha)?;
    Ok(commit_sha)
}

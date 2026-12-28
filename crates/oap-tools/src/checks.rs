//! Directory-scoped review checks and structured cross-family review findings.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use oap_guidance::{GlobMatcher, GuidanceError, MAX_GUIDANCE_FILE_BYTES, parse_frontmatter};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CheckError {
    #[error("expected a repository-relative diff path")]
    InvalidDiffPath,
    #[error("path escapes the repository")]
    PathEscape,
    #[error("expected a check directory or a regular Markdown file")]
    UnexpectedFileType,
    #[error("invalid check document")]
    Guidance(#[from] GuidanceError),
    #[error("cannot inspect check files")]
    Io(#[from] io::Error),
    #[error("author model family is empty")]
    InvalidAuthorFamily,
    #[error("no reviewer from a different model family is available")]
    NoDistinctReviewer,
    #[error("invalid structured review findings")]
    InvalidFindings(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewCheck {
    /// Repository-relative source of the check.
    pub path: PathBuf,
    pub body: String,
}

/// Finds checks in each changed path's ancestor directories, including the repository root.
/// Patterns are relative to the directory owning `.agents/checks`. A check without
/// patterns applies to every change within its directory scope. Negations exclude a
/// matching path without excluding other changed paths in scope.
pub fn discover_checks(root: &Path, changed: &[&str]) -> Result<Vec<ReviewCheck>, CheckError> {
    let root = root.canonicalize()?;
    if !root.is_dir() {
        return Err(CheckError::UnexpectedFileType);
    }

    let mut scopes = BTreeMap::<&Path, Vec<&str>>::new();
    for &file in changed {
        if !is_relative_path(file) {
            return Err(CheckError::InvalidDiffPath);
        }
        let path = Path::new(file);
        for scope in path.ancestors().skip(1) {
            let relative = path
                .strip_prefix(scope)
                .ok()
                .and_then(Path::to_str)
                .ok_or(CheckError::InvalidDiffPath)?;
            scopes.entry(scope).or_default().push(relative);
        }
    }

    let mut checks = Vec::new();
    for (scope, paths) in scopes {
        let Some(dir) = existing_dir(&root, &root.join(scope))? else {
            continue;
        };
        let Some(agents) = existing_dir(&root, &dir.join(".agents"))? else {
            continue;
        };
        let Some(check_dir) = existing_dir(&root, &agents.join("checks"))? else {
            continue;
        };
        for entry in fs::read_dir(check_dir)? {
            let entry = entry?;
            let file = entry.path();
            if file.extension() != Some(OsStr::new("md")) {
                continue;
            }
            let raw = read_check(&root, &file)?;
            let (frontmatter, body) = parse_frontmatter(&raw)?;
            if frontmatter.extra.contains_key("globs") || frontmatter.extra.contains_key("paths") {
                return Err(GuidanceError::InvalidFrontmatter {
                    reason: "expected_glob_patterns",
                }
                .into());
            }
            let globs = frontmatter
                .globs
                .iter()
                .map(|glob| GlobMatcher::compile(glob))
                .collect::<Result<Vec<_>, _>>()?;
            if paths.iter().any(|path| check_matches(&globs, path)) {
                checks.push(ReviewCheck {
                    path: scope.join(".agents/checks").join(entry.file_name()),
                    body: body.to_owned(),
                });
            }
        }
    }
    checks.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(checks)
}

fn existing_dir(root: &Path, candidate: &Path) -> Result<Option<PathBuf>, CheckError> {
    match candidate.symlink_metadata() {
        Ok(_) => {
            let path = canonicalize_contained(root, candidate)?;
            Ok(path.metadata()?.is_dir().then_some(path))
        }
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(err.into()),
    }
}

fn canonicalize_contained(root: &Path, candidate: &Path) -> Result<PathBuf, CheckError> {
    let path = candidate.canonicalize()?;
    if !path.starts_with(root) {
        return Err(CheckError::PathEscape);
    }
    Ok(path)
}

fn read_check(root: &Path, candidate: &Path) -> Result<String, CheckError> {
    let path = canonicalize_contained(root, candidate)?;
    if crate::is_mcp_config(&path) || !path.metadata()?.is_file() {
        return Err(CheckError::UnexpectedFileType);
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_GUIDANCE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if len > MAX_GUIDANCE_FILE_BYTES {
        return Err(GuidanceError::FileTooLarge {
            bytes: len,
            max: MAX_GUIDANCE_FILE_BYTES,
        }
        .into());
    }
    String::from_utf8(bytes).map_err(|_| GuidanceError::InvalidUtf8.into())
}

fn check_matches(globs: &[GlobMatcher], path: &str) -> bool {
    let mut included = globs.is_empty();
    for glob in globs {
        if glob.matches_raw(path) {
            if glob.is_negated() {
                return false;
            }
            included = true;
        }
    }
    included
}

fn is_relative_path(path: &str) -> bool {
    !path.contains(['\\', ':'])
        && !path.chars().any(char::is_control)
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

/// Selects the first non-empty reviewer family different from the author family.
/// Family names are compared without surrounding whitespace or ASCII letter case.
pub fn select_reviewer<'a>(
    author_family: &str,
    candidates: &[&'a str],
) -> Result<&'a str, CheckError> {
    let author_family = author_family.trim();
    if author_family.is_empty() {
        return Err(CheckError::InvalidAuthorFamily);
    }
    candidates
        .iter()
        .map(|candidate| candidate.trim())
        .find(|candidate| !candidate.is_empty() && !candidate.eq_ignore_ascii_case(author_family))
        .ok_or(CheckError::NoDistinctReviewer)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    P0,
    P1,
    P2,
    P3,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsCitation {
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "FindingInput")]
pub struct ReviewFinding {
    pub severity: Severity,
    pub confidence: f64,
    pub file: String,
    pub start_line: u32,
    pub end_line: u32,
    pub citation: Option<AgentsCitation>,
    pub summary: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingInput {
    severity: Severity,
    confidence: f64,
    file: String,
    start_line: u32,
    end_line: u32,
    citation: Option<AgentsCitation>,
    summary: String,
}

impl TryFrom<FindingInput> for ReviewFinding {
    type Error = &'static str;

    fn try_from(input: FindingInput) -> Result<Self, Self::Error> {
        if !(0.0..=1.0).contains(&input.confidence) {
            return Err("confidence must be between zero and one");
        }
        if input.file.trim().is_empty()
            || !is_relative_path(&input.file)
            || input.start_line == 0
            || input.end_line < input.start_line
        {
            return Err("expected a repository-relative file and a positive inclusive line range");
        }
        if input.citation.as_ref().is_some_and(|citation| {
            !is_relative_path(&citation.file)
                || citation.file.rsplit('/').next() != Some("AGENTS.md")
                || citation.line == 0
        }) {
            return Err("expected a repository-relative AGENTS.md citation with a positive line");
        }
        if input.summary.trim().is_empty() {
            return Err("finding summary is empty");
        }
        Ok(Self {
            severity: input.severity,
            confidence: input.confidence,
            file: input.file,
            start_line: input.start_line,
            end_line: input.end_line,
            citation: input.citation,
            summary: input.summary,
        })
    }
}

/// Parses a JSON array of findings. Severity, confidence, paths, line numbers,
/// and optional citation syntax are checked during deserialization.
pub fn parse_findings(json: &str) -> Result<Vec<ReviewFinding>, CheckError> {
    Ok(serde_json::from_str(json)?)
}

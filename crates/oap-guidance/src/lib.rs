//! Progressive hierarchical guidance, glob rule matching, 4-scope `SKILL.md`
//! disclosure, provenance inspection, and host-allowlisted lazy MCP filtering
//! for Open Agent Platform v2.
//!
//! This is an acyclic leaf crate depending only on `oap-domain`, `serde`,
//! `serde_json`, and `thiserror`. It never reads or executes repository
//! `.mcp.json` files and never mutates the frozen base system prompt once
//! discovered.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

pub mod frontmatter;
pub mod glob;
pub mod guidance;
pub mod inspect;
pub mod skills;

pub use frontmatter::{Frontmatter, FrontmatterValue, parse_frontmatter};
pub use glob::{GlobMatcher, matches_any_glob, normalize_rel_path};
pub use guidance::{
    DiscoveryConfig, GuidanceBundle, GuidanceEntry, GuidanceObservation, GuidanceSessionTracker,
    GuidanceTier, LazyRule,
};
pub use inspect::{
    GuidanceInspection, GuidanceInspectionEntry, GuidanceTrigger, RepoMcpPolicyStatus, SkipReason,
    SkippedGuidanceEntry, build_inspection,
};
pub use skills::{
    AllowedMcpTool, BuiltinSkill, ExpandedDraft, HostMcpAllowlist, LoadedSkill,
    McpDisclosureResult, McpRejectReason, RejectedMcpEntry, ServerToolAllowlist,
    SkillDiscoveryConfig, SkillIndex, SkillSummary, SkillTier, check_repo_mcp_json_policy,
    extract_skill_mentions, resolve_lazy_mcp_tools,
};

/// Environment variable that disables repo/user guidance and skill discovery
/// for isolated evaluation runs.
pub const IGNORE_GUIDANCE_ENV: &str = "OAP_IGNORE_GUIDANCE_FILES";

/// Maximum byte size permitted for any single guidance or `SKILL.md` file.
pub const MAX_GUIDANCE_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum byte size permitted for a YAML frontmatter header block.
pub const MAX_FRONTMATTER_BYTES: usize = 64 * 1024;

/// Value-free errors emitted by `oap-guidance` boundaries.
#[derive(Debug, Error)]
pub enum GuidanceError {
    /// Configured working directory is not inside the configured repository root.
    #[error("working directory is outside the repository root")]
    CwdOutsideRepoRoot,
    /// A path resolved through a symlink or traversal outside its containment root.
    #[error("path escapes containment root")]
    PathEscape,
    /// A user or system config directory or file is a symlink.
    #[error("config path must not be a symlink")]
    SymlinkRejected,
    /// A user or system config directory or file is group- or world-writable.
    #[error("config path has group- or world-writable permissions")]
    InsecurePermissions,
    /// A guidance or skill file exceeded [`MAX_GUIDANCE_FILE_BYTES`].
    #[error("guidance file size {bytes} exceeds maximum of {max} bytes")]
    FileTooLarge {
        /// Observed file size in bytes.
        bytes: u64,
        /// Configured ceiling in bytes.
        max: u64,
    },
    /// A guidance or skill file was not valid UTF-8.
    #[error("guidance file is not valid UTF-8")]
    InvalidUtf8,
    /// A glob pattern was malformed or exceeded expansion safety limits.
    #[error("invalid glob pattern: {reason}")]
    InvalidGlob {
        /// Static rule name explaining why the pattern was rejected.
        reason: &'static str,
    },
    /// A YAML frontmatter block was malformed or exceeded size limits.
    #[error("invalid frontmatter: {reason}")]
    InvalidFrontmatter {
        /// Static rule name explaining why frontmatter was rejected.
        reason: &'static str,
    },
    /// A skill identifier did not match `^[a-z0-9][a-z0-9_-]{0,63}$`.
    #[error("invalid skill name")]
    InvalidSkillName,
    /// Requested skill was not present in the skill index.
    #[error("skill not found in index")]
    SkillNotFound,
    /// Underlying filesystem I/O failure.
    #[error("filesystem error ({kind:?})")]
    Io {
        /// Coarse I/O error kind without echoing sensitive file contents.
        kind: std::io::ErrorKind,
    },
    /// JSON serialization error for inspection reports.
    #[error("json serialization failed")]
    Json(#[from] serde_json::Error),
}

impl From<std::io::Error> for GuidanceError {
    fn from(err: std::io::Error) -> Self {
        Self::Io { kind: err.kind() }
    }
}

/// Evaluates whether an `OAP_IGNORE_GUIDANCE_FILES` value activates eval isolation.
///
/// Accepts `"1"` or `"true"` (ASCII case-insensitive after trimming whitespace).
pub fn parse_ignore_guidance_flag(value: Option<&str>) -> bool {
    value.is_some_and(|raw| {
        let trimmed = raw.trim();
        trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
    })
}

/// Reads [`IGNORE_GUIDANCE_ENV`] from the current process environment.
pub fn read_ignore_guidance_env() -> bool {
    parse_ignore_guidance_flag(std::env::var(IGNORE_GUIDANCE_ENV).ok().as_deref())
}

/// Conservative projected token estimate from raw UTF-8 byte count (`ceil(bytes / 4)`).
pub fn estimate_tokens(bytes: usize) -> usize {
    bytes.div_ceil(4)
}

#[cfg(unix)]
pub(crate) fn is_group_or_world_writable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o022 != 0
}

#[cfg(not(unix))]
pub(crate) fn is_group_or_world_writable(_meta: &std::fs::Metadata) -> bool {
    false
}

/// Maps a [`GuidanceError`] to its typed [`SkipReason`] for inspection reports.
pub(crate) fn skip_reason_from_error(err: &GuidanceError) -> SkipReason {
    match err {
        GuidanceError::PathEscape => SkipReason::SymlinkEscape,
        GuidanceError::SymlinkRejected => SkipReason::SymlinkRejected,
        GuidanceError::InsecurePermissions => SkipReason::InsecurePermissions,
        GuidanceError::FileTooLarge { .. } => SkipReason::TooLarge,
        GuidanceError::InvalidUtf8 => SkipReason::InvalidUtf8,
        GuidanceError::InvalidFrontmatter { .. } => SkipReason::InvalidFrontmatter,
        _ => SkipReason::IoError,
    }
}

/// Validates a user or system config directory without modifying it.
///
/// Returns `Ok(None)` when absent, `Err(SymlinkRejected)` for symlinks (including dangling
/// symlinks), `Err(InsecurePermissions)` when group- or world-writable on Unix, and
/// `Ok(Some(canonical_path))` when valid.
pub fn validate_config_dir(dir: &Path) -> Result<Option<PathBuf>, GuidanceError> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(GuidanceError::Io { kind: err.kind() }),
    };
    if meta.file_type().is_symlink() {
        return Err(GuidanceError::SymlinkRejected);
    }
    if !meta.is_dir() {
        return Err(GuidanceError::Io {
            kind: std::io::ErrorKind::NotADirectory,
        });
    }
    if is_group_or_world_writable(&meta) {
        return Err(GuidanceError::InsecurePermissions);
    }
    Ok(Some(std::fs::canonicalize(dir)?))
}

/// Validates every path component of `sub_path` under `base_dir` against symlinks and
/// group/world-writable modes (`mode & 0o022 != 0`).
pub(crate) fn check_rules_subdir_strict(
    base_dir: &Path,
    sub_path: &str,
) -> Result<Option<PathBuf>, GuidanceError> {
    let mut current = base_dir.to_path_buf();
    let mut last_canon = None;
    for component in Path::new(sub_path).components() {
        if let Component::Normal(seg) = component {
            current.push(seg);
            match validate_config_dir(&current)? {
                Some(canon) => last_canon = Some(canon),
                None => return Ok(None),
            }
        }
    }
    Ok(last_canon)
}

fn read_bounded_utf8(file: std::fs::File, max_bytes: u64) -> Result<String, GuidanceError> {
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    let read_len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if read_len > max_bytes {
        return Err(GuidanceError::FileTooLarge {
            bytes: read_len,
            max: max_bytes,
        });
    }
    String::from_utf8(buf).map_err(|_| GuidanceError::InvalidUtf8)
}

/// Reads a strict user or system config file rejecting symlinks, non-regular files,
/// group/world-writable permissions (`mode & 0o022 != 0`), identity swaps, and oversized files.
pub(crate) fn read_strict_config_file(
    candidate: &Path,
    max_bytes: u64,
) -> Result<(PathBuf, String), GuidanceError> {
    let lmeta = std::fs::symlink_metadata(candidate)?;
    if lmeta.file_type().is_symlink() {
        return Err(GuidanceError::SymlinkRejected);
    }
    if !lmeta.is_file() {
        return Err(GuidanceError::Io {
            kind: std::io::ErrorKind::InvalidInput,
        });
    }
    if is_group_or_world_writable(&lmeta) {
        return Err(GuidanceError::InsecurePermissions);
    }
    if lmeta.len() > max_bytes {
        return Err(GuidanceError::FileTooLarge {
            bytes: lmeta.len(),
            max: max_bytes,
        });
    }
    let file = std::fs::File::open(candidate)?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(GuidanceError::Io {
            kind: std::io::ErrorKind::InvalidInput,
        });
    }
    if is_group_or_world_writable(&fmeta) {
        return Err(GuidanceError::InsecurePermissions);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(GuidanceError::SymlinkRejected);
        }
    }
    if fmeta.len() > max_bytes {
        return Err(GuidanceError::FileTooLarge {
            bytes: fmeta.len(),
            max: max_bytes,
        });
    }
    let content = read_bounded_utf8(file, max_bytes)?;
    let canonical = std::fs::canonicalize(candidate)?;
    Ok((canonical, content))
}

/// Reads a user-tier `SKILL.md` preserving individual dotfile symlinks while rejecting
/// group/world-writable permissions (`mode & 0o022 != 0`) on the resolved skill directory and file.
pub(crate) fn read_user_skill_file(
    candidate: &Path,
    max_bytes: u64,
) -> Result<(PathBuf, String), GuidanceError> {
    if let Some(parent) = candidate.parent()
        && let Ok(pmeta) = std::fs::metadata(parent)
        && pmeta.is_dir()
        && is_group_or_world_writable(&pmeta)
    {
        return Err(GuidanceError::InsecurePermissions);
    }
    let canonical = std::fs::canonicalize(candidate)?;
    if let Some(parent) = canonical.parent()
        && let Ok(pmeta) = std::fs::metadata(parent)
        && pmeta.is_dir()
        && is_group_or_world_writable(&pmeta)
    {
        return Err(GuidanceError::InsecurePermissions);
    }
    let meta = std::fs::metadata(&canonical)?;
    if !meta.is_file() {
        return Err(GuidanceError::Io {
            kind: std::io::ErrorKind::InvalidInput,
        });
    }
    if is_group_or_world_writable(&meta) {
        return Err(GuidanceError::InsecurePermissions);
    }
    if meta.len() > max_bytes {
        return Err(GuidanceError::FileTooLarge {
            bytes: meta.len(),
            max: max_bytes,
        });
    }
    let file = std::fs::File::open(&canonical)?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(GuidanceError::Io {
            kind: std::io::ErrorKind::InvalidInput,
        });
    }
    if is_group_or_world_writable(&fmeta) {
        return Err(GuidanceError::InsecurePermissions);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
            return Err(GuidanceError::SymlinkRejected);
        }
    }
    if fmeta.len() > max_bytes {
        return Err(GuidanceError::FileTooLarge {
            bytes: fmeta.len(),
            max: max_bytes,
        });
    }
    let content = read_bounded_utf8(file, max_bytes)?;
    Ok((canonical, content))
}

/// Canonicalizes `candidate` and verifies it resides within `canonical_root`.
pub(crate) fn canonicalize_contained(
    canonical_root: &Path,
    candidate: &Path,
) -> Result<PathBuf, GuidanceError> {
    let canonical = std::fs::canonicalize(candidate)?;
    if canonical.starts_with(canonical_root) {
        Ok(canonical)
    } else {
        Err(GuidanceError::PathEscape)
    }
}

/// Reads a regular file enforcing containment and [`MAX_GUIDANCE_FILE_BYTES`].
pub(crate) fn read_contained_file(
    canonical_root: &Path,
    candidate: &Path,
    max_bytes: u64,
) -> Result<(PathBuf, String), GuidanceError> {
    let canonical = canonicalize_contained(canonical_root, candidate)?;
    let meta = std::fs::metadata(&canonical)?;
    if !meta.is_file() {
        return Err(GuidanceError::PathEscape);
    }
    if meta.len() > max_bytes {
        return Err(GuidanceError::FileTooLarge {
            bytes: meta.len(),
            max: max_bytes,
        });
    }
    let bytes = std::fs::read(&canonical)?;
    let content = String::from_utf8(bytes).map_err(|_| GuidanceError::InvalidUtf8)?;
    Ok((canonical, content))
}

/// Normalizes a path into a clean display string relative to `root` when possible.
pub(crate) fn display_path(root: Option<&Path>, path: &Path) -> String {
    if let Some(base) = root
        && let Ok(rel) = path.strip_prefix(base)
    {
        return path_to_slash_string(rel);
    }
    path_to_slash_string(path)
}

/// Formats a path with forward slashes.
pub(crate) fn path_to_slash_string(path: &Path) -> String {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                parts.push(prefix.as_os_str().to_string_lossy().into_owned());
            }
            Component::RootDir => parts.push(String::new()),
            Component::CurDir => {}
            Component::ParentDir => parts.push("..".to_string()),
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
        }
    }
    let joined = parts.join("/");
    if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

/// Normalizes line endings and trims trailing whitespace for exact duplicate checks.
pub(crate) fn normalize_for_dedup(content: &str) -> Vec<u8> {
    content.replace("\r\n", "\n").trim_end().as_bytes().to_vec()
}

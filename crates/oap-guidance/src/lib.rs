//! Progressive hierarchical guidance, glob rule matching, 4-scope `SKILL.md`
//! disclosure, provenance inspection, and host-allowlisted lazy MCP filtering
//! for Open Agent Platform v2.
//!
//! This is an acyclic leaf crate depending only on `oap-domain`, `serde`,
//! `serde_json`, and `thiserror`. It never reads or executes repository
//! `.mcp.json` files and never mutates the frozen base system prompt once
//! discovered.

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

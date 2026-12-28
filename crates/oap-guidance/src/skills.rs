//! 4-scope `SKILL.md` progressive disclosure index (`builtin`, `user`, `repo`, `local`),
//! `:skill-name` inline draft expander, and host-allowlisted lazy MCP tool disclosure helper.
//!
//! Security boundary: repository `.mcp.json` files are never read, parsed, or
//! executed. Lazy `includeTools` entries are filtered strictly against an
//! explicit host-owned allowlist built from `oap.yaml`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::frontmatter::parse_frontmatter;
use crate::inspect::{RepoMcpPolicyStatus, SkipReason, SkippedGuidanceEntry};
use crate::{
    GuidanceError, MAX_GUIDANCE_FILE_BYTES, display_path, estimate_tokens, path_to_slash_string,
    read_contained_file, read_ignore_guidance_env,
};

const MAX_SKILL_NAME_LEN: usize = 64;

/// 4-scope skill discovery precedence order (`builtin < user < repo < local`).
///
/// Compatibility directories within each scope are scanned in ordered priority
/// (e.g. `[.claude/skills, .oap/skills, .agents/skills]`) as plain data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillTier {
    /// Bundled built-in skills and host/admin system skills (preserved under isolation).
    Builtin = 0,
    /// User-global skill directories (`<config>/oap/skills`, `<home>/.agents/skills`).
    User = 1,
    /// Repository-level skill directories (`.claude/skills`, `.oap/skills`, `.agents/skills`).
    Repo = 2,
    /// Working-directory and explicit CLI skill directories (highest precedence).
    Local = 3,
}

impl SkillTier {
    /// All 4 skill scopes in ascending precedence order.
    pub const ALL: [Self; 4] = [Self::Builtin, Self::User, Self::Repo, Self::Local];

    /// Numeric precedence rank (`0..=3`), where higher values override lower values.
    pub fn rank(self) -> u8 {
        self as u8
    }

    /// Stable lowercase identifier used in JSON inspection output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::User => "user",
            Self::Repo => "repo",
            Self::Local => "local",
        }
    }

    /// Returns `true` for scopes that remain active when `OAP_IGNORE_GUIDANCE_FILES` is set.
    pub fn survives_isolation(self) -> bool {
        matches!(self, Self::Builtin)
    }
}

/// An in-memory built-in skill definition registered at tier [`SkillTier::Builtin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltinSkill {
    /// Validated skill identifier (`^[a-z0-9][a-z0-9_-]{0,63}$`).
    pub name: String,
    /// Concise upfront description exposed in the progressive index.
    pub description: String,
    /// Full body returned only when explicitly loaded.
    pub body: String,
    /// Optional lazy MCP tool selectors requested when loaded.
    pub include_tools: Vec<String>,
}

/// Configuration for 4-scope `SKILL.md` discovery.
#[derive(Debug, Clone)]
pub struct SkillDiscoveryConfig {
    /// Built-in skills registered directly in memory.
    pub builtins: Vec<BuiltinSkill>,
    /// Explicit root directories mapped to specific tiers (supports multi-root per tier).
    pub tier_dirs: BTreeMap<SkillTier, Vec<PathBuf>>,
    /// Eval isolation flag corresponding to `OAP_IGNORE_GUIDANCE_FILES`.
    pub ignore_guidance_files: bool,
    /// Optional repo root used to format relative display paths.
    pub repo_root: Option<PathBuf>,
    /// Maximum byte size allowed per `SKILL.md` file.
    pub max_file_bytes: u64,
}

impl Default for SkillDiscoveryConfig {
    fn default() -> Self {
        Self {
            builtins: Vec::new(),
            tier_dirs: BTreeMap::new(),
            ignore_guidance_files: read_ignore_guidance_env(),
            repo_root: None,
            max_file_bytes: MAX_GUIDANCE_FILE_BYTES,
        }
    }
}

impl SkillDiscoveryConfig {
    /// Creates a config rooted at `(repo_root, cwd)` populating repo/cwd tiers automatically.
    pub fn for_workspace(repo_root: impl Into<PathBuf>, cwd: impl Into<PathBuf>) -> Self {
        let repo = repo_root.into();
        let cwd_path = cwd.into();
        let mut cfg = Self {
            repo_root: Some(repo.clone()),
            ..Self::default()
        };
        for dir in [".claude/skills", ".oap/skills", ".agents/skills"] {
            cfg.add_tier_dir(SkillTier::Repo, repo.join(dir));
        }
        if cwd_path != repo {
            for dir in [".claude/skills", ".oap/skills", ".agents/skills"] {
                cfg.add_tier_dir(SkillTier::Local, cwd_path.join(dir));
            }
        }
        cfg
    }

    /// Registers an additional root directory for `tier`.
    pub fn add_tier_dir(&mut self, tier: SkillTier, dir: impl Into<PathBuf>) {
        self.tier_dirs.entry(tier).or_default().push(dir.into());
    }

    /// Registers an in-memory built-in skill.
    #[must_use]
    pub fn with_builtin(mut self, skill: BuiltinSkill) -> Self {
        self.builtins.push(skill);
        self
    }

    /// Overrides the `OAP_IGNORE_GUIDANCE_FILES` isolation flag explicitly.
    #[must_use]
    pub fn with_ignore_guidance_files(mut self, ignore: bool) -> Self {
        self.ignore_guidance_files = ignore;
        self
    }

    /// Sets the per-file size limit in bytes.
    #[must_use]
    pub fn with_max_file_bytes(mut self, max_bytes: u64) -> Self {
        self.max_file_bytes = max_bytes;
        self
    }
}

/// Upfront progressive-disclosure metadata for a discovered skill (no full body stored).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSummary {
    /// Validated skill identifier (`name`).
    pub name: String,
    /// Upfront summary shown in the skill index (`description`).
    pub description: String,
    /// Winning discovery tier.
    pub tier: SkillTier,
    /// Logical source identifier (relative path or `builtin:<name>`).
    pub source: String,
    /// Byte length of the upfront index line (`name` + `description`).
    pub index_bytes: usize,
    /// Byte length of the full body on disk (or in memory), loaded only on demand.
    pub body_bytes: usize,
    /// Requested lazy MCP `includeTools` selectors from frontmatter.
    pub include_tools: Vec<String>,
}

/// Full skill payload returned strictly on demand via [`SkillIndex::load_skill`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedSkill {
    /// Upfront summary metadata.
    pub summary: SkillSummary,
    /// Full skill body loaded lazily.
    pub body: String,
    /// Projected token estimate for the full body.
    pub projected_tokens: usize,
}

/// Result of expanding `:skill-name` inline mentions in a prompt draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedDraft {
    /// Unmodified operator draft.
    pub original: String,
    /// Prompt with deduplicated `<skill name="...">` blocks appended for matched skills.
    pub expanded: String,
    /// Skills loaded during expansion (in first-mention order).
    pub loaded_skills: Vec<LoadedSkill>,
    /// Combined lazy MCP `includeTools` selectors requested by expanded skills.
    pub requested_include_tools: Vec<String>,
}

#[derive(Debug, Clone)]
enum SkillBacking {
    File {
        /// `Some(canonical_root)` for Repo/Local tiers; `None` for User-owned skill dirs
        /// where symlinks into dotfile/shared repos are expected.
        canonical_root: Option<PathBuf>,
        candidate_path: PathBuf,
        max_bytes: u64,
    },
    Builtin {
        body: String,
    },
}

#[derive(Debug, Clone)]
struct SkillRecord {
    summary: SkillSummary,
    backing: SkillBacking,
}

#[derive(Debug, Clone)]
pub(crate) struct ShadowedSkill {
    pub(crate) source: String,
    pub(crate) tier: SkillTier,
    pub(crate) body_bytes: usize,
    pub(crate) shadowed_by: String,
}

/// Progressive disclosure index across the 4 [`SkillTier`] scopes.
///
/// Discovers only frontmatter metadata upfront; full skill bodies are read from
/// disk strictly when [`Self::load_skill`] or [`Self::expand_draft`] is called.
#[derive(Debug, Clone)]
pub struct SkillIndex {
    isolated: bool,
    records: BTreeMap<String, SkillRecord>,
    loaded_names: BTreeSet<String>,
    shadowed: Vec<ShadowedSkill>,
    skipped: Vec<SkippedGuidanceEntry>,
}

impl SkillIndex {
    /// Scans all configured skill tiers and indexes valid `SKILL.md` frontmatter.
    pub fn discover(config: &SkillDiscoveryConfig) -> Result<Self, GuidanceError> {
        let canonical_repo_root = config
            .repo_root
            .as_deref()
            .and_then(|p| std::fs::canonicalize(p).ok());

        let mut index = Self {
            isolated: config.ignore_guidance_files,
            records: BTreeMap::new(),
            loaded_names: BTreeSet::new(),
            shadowed: Vec::new(),
            skipped: Vec::new(),
        };

        for tier in SkillTier::ALL {
            if config.ignore_guidance_files && !tier.survives_isolation() {
                if let Some(dirs) = config.tier_dirs.get(&tier) {
                    for dir in dirs {
                        index.skipped.push(SkippedGuidanceEntry {
                            source: path_to_slash_string(dir),
                            reason: SkipReason::Isolated,
                        });
                    }
                }
                continue;
            }

            if tier == SkillTier::Builtin {
                for builtin in &config.builtins {
                    if !is_valid_skill_name(&builtin.name) || builtin.description.trim().is_empty()
                    {
                        index.skipped.push(SkippedGuidanceEntry {
                            source: format!("builtin:{}", builtin.name),
                            reason: SkipReason::InvalidFrontmatter,
                        });
                        continue;
                    }
                    let summary = SkillSummary {
                        name: builtin.name.clone(),
                        description: builtin.description.trim().to_string(),
                        tier: SkillTier::Builtin,
                        source: format!("builtin:{}", builtin.name),
                        index_bytes: builtin.name.len() + builtin.description.trim().len(),
                        body_bytes: builtin.body.trim().len(),
                        include_tools: builtin.include_tools.clone(),
                    };
                    index.insert_record(SkillRecord {
                        summary,
                        backing: SkillBacking::Builtin {
                            body: builtin.body.trim().to_string(),
                        },
                    });
                }
            }

            let Some(dirs) = config.tier_dirs.get(&tier) else {
                continue;
            };
            for dir in dirs {
                if !dir.exists() {
                    continue;
                }
                let Ok(canonical_dir) = std::fs::canonicalize(dir) else {
                    continue;
                };
                let containment_root = match resolve_skill_containment(
                    tier,
                    dir,
                    &canonical_dir,
                    config.repo_root.as_deref(),
                    canonical_repo_root.as_deref(),
                ) {
                    SkillContainment::Confined(root) => Some(root),
                    SkillContainment::Unconfined => None,
                    SkillContainment::Escaped => {
                        index.skipped.push(SkippedGuidanceEntry {
                            source: display_path(canonical_repo_root.as_deref(), dir),
                            reason: SkipReason::SymlinkEscape,
                        });
                        continue;
                    }
                };
                index.scan_tier_dir(
                    &canonical_dir,
                    tier,
                    containment_root,
                    canonical_repo_root.as_deref(),
                    config.max_file_bytes,
                );
            }
        }

        Ok(index)
    }

    /// Returns whether eval isolation suppressed user/repo/cwd skill tiers.
    pub fn is_isolated(&self) -> bool {
        self.isolated
    }

    /// Returns the number of active unique skills in the index.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` when no skills are indexed.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Iterates upfront summaries sorted lexicographically by skill name.
    pub fn summaries(&self) -> impl Iterator<Item = &SkillSummary> {
        self.records.values().map(|rec| &rec.summary)
    }

    /// Returns the upfront summary for `name`, if indexed.
    pub fn get_summary(&self, name: &str) -> Option<&SkillSummary> {
        self.records.get(name).map(|rec| &rec.summary)
    }

    /// Returns whether `name`'s full body has already been loaded in this session.
    pub fn is_loaded(&self, name: &str) -> bool {
        self.loaded_names.contains(name)
    }

    /// Returns skipped skill entries discovered during scanning.
    pub fn skipped(&self) -> &[SkippedGuidanceEntry] {
        &self.skipped
    }

    pub(crate) fn shadowed(&self) -> &[ShadowedSkill] {
        &self.shadowed
    }

    /// Renders the compact upfront progressive-disclosure listing containing only
    /// skill `name` and `description` (zero full bodies).
    pub fn render_index(&self) -> String {
        let mut lines = Vec::with_capacity(self.records.len());
        for rec in self.records.values() {
            lines.push(format!(
                "- `{}`: {}",
                rec.summary.name, rec.summary.description
            ));
        }
        lines.join("\n")
    }

    /// Reads and returns the full body for `name` strictly on demand.
    pub fn load_skill(&mut self, name: &str) -> Result<LoadedSkill, GuidanceError> {
        if !is_valid_skill_name(name) {
            return Err(GuidanceError::InvalidSkillName);
        }
        let Some(rec) = self.records.get(name) else {
            return Err(GuidanceError::SkillNotFound);
        };
        let summary = rec.summary.clone();
        let body = match &rec.backing {
            SkillBacking::Builtin { body } => body.clone(),
            SkillBacking::File {
                canonical_root,
                candidate_path,
                max_bytes,
            } => {
                let (_, raw) =
                    read_skill_file(canonical_root.as_deref(), candidate_path, *max_bytes)?;
                let (_, body_raw) = parse_frontmatter(&raw)?;
                body_raw.trim().to_string()
            }
        };
        self.loaded_names.insert(name.to_string());
        Ok(LoadedSkill {
            projected_tokens: estimate_tokens(body.len()),
            summary,
            body,
        })
    }

    /// Expands known `:skill-name` inline mentions in `draft`, loading each
    /// matched skill body once and preserving unknown `:tokens` untouched.
    pub fn expand_draft(&mut self, draft: &str) -> Result<ExpandedDraft, GuidanceError> {
        let mentions = extract_skill_mentions(draft);
        let mut loaded_skills = Vec::new();
        let mut requested_include_tools = Vec::new();
        let mut seen = BTreeSet::new();

        for name in mentions {
            if !self.records.contains_key(&name) || !seen.insert(name.clone()) {
                continue;
            }
            let loaded = self.load_skill(&name)?;
            for sel in &loaded.summary.include_tools {
                if !requested_include_tools
                    .iter()
                    .any(|existing| existing == sel)
                {
                    requested_include_tools.push(sel.clone());
                }
            }
            loaded_skills.push(loaded);
        }

        let mut expanded = draft.to_string();
        for loaded in &loaded_skills {
            expanded.push_str("\n\n<skill name=\"");
            expanded.push_str(&loaded.summary.name);
            expanded.push_str("\" tier=\"");
            expanded.push_str(loaded.summary.tier.as_str());
            expanded.push_str("\">\n");
            expanded.push_str(&loaded.body);
            expanded.push_str("\n</skill>");
        }

        Ok(ExpandedDraft {
            original: draft.to_string(),
            expanded,
            loaded_skills,
            requested_include_tools,
        })
    }

    fn insert_record(&mut self, record: SkillRecord) {
        let name = record.summary.name.clone();
        if let Some(prev) = self.records.insert(name, record) {
            let winner_source = self
                .records
                .get(&prev.summary.name)
                .map_or_else(|| "unknown".to_string(), |r| r.summary.source.clone());
            self.shadowed.push(ShadowedSkill {
                source: prev.summary.source,
                tier: prev.summary.tier,
                body_bytes: prev.summary.body_bytes,
                shadowed_by: winner_source,
            });
        }
    }

    fn scan_tier_dir(
        &mut self,
        canonical_tier_dir: &Path,
        tier: SkillTier,
        containment_root: Option<&Path>,
        canonical_repo_root: Option<&Path>,
        max_file_bytes: u64,
    ) {
        let Ok(read_dir) = std::fs::read_dir(canonical_tier_dir) else {
            return;
        };
        let mut child_dirs = Vec::new();
        for entry in read_dir.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') {
                continue;
            }
            child_dirs.push(entry.path());
        }
        child_dirs.sort();

        for child in child_dirs {
            let skill_file = child.join("SKILL.md");
            if skill_file.symlink_metadata().is_err() {
                continue;
            }
            let display = display_path(canonical_repo_root, &skill_file);
            let (_canonical_path, raw) =
                match read_skill_file(containment_root, &skill_file, max_file_bytes) {
                    Ok(pair) => pair,
                    Err(err) => {
                        let reason = match err {
                            GuidanceError::PathEscape => SkipReason::SymlinkEscape,
                            GuidanceError::FileTooLarge { .. } => SkipReason::TooLarge,
                            GuidanceError::InvalidUtf8 => SkipReason::InvalidUtf8,
                            _ => SkipReason::IoError,
                        };
                        self.skipped.push(SkippedGuidanceEntry {
                            source: display,
                            reason,
                        });
                        continue;
                    }
                };
            let Ok((fm, body_raw)) = parse_frontmatter(&raw) else {
                self.skipped.push(SkippedGuidanceEntry {
                    source: display,
                    reason: SkipReason::InvalidFrontmatter,
                });
                continue;
            };
            let dir_fallback = child
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::to_string);
            let Some(name) = fm.name.or(dir_fallback) else {
                self.skipped.push(SkippedGuidanceEntry {
                    source: display,
                    reason: SkipReason::InvalidFrontmatter,
                });
                continue;
            };
            if !is_valid_skill_name(&name) {
                self.skipped.push(SkippedGuidanceEntry {
                    source: display,
                    reason: SkipReason::InvalidFrontmatter,
                });
                continue;
            }
            let Some(description) = fm.description.map(|d| d.trim().to_string()) else {
                self.skipped.push(SkippedGuidanceEntry {
                    source: display,
                    reason: SkipReason::InvalidFrontmatter,
                });
                continue;
            };
            if description.is_empty() {
                self.skipped.push(SkippedGuidanceEntry {
                    source: display,
                    reason: SkipReason::InvalidFrontmatter,
                });
                continue;
            }
            let body_bytes = body_raw.trim().len();
            let summary = SkillSummary {
                index_bytes: name.len() + description.len(),
                name,
                description,
                tier,
                source: display,
                body_bytes,
                include_tools: fm.include_tools,
            };
            self.insert_record(SkillRecord {
                summary,
                backing: SkillBacking::File {
                    canonical_root: containment_root.map(Path::to_path_buf),
                    candidate_path: skill_file,
                    max_bytes: max_file_bytes,
                },
            });
        }
    }
}

enum SkillContainment<'a> {
    Confined(&'a Path),
    Unconfined,
    Escaped,
}

fn resolve_skill_containment<'a>(
    tier: SkillTier,
    dir: &Path,
    canonical_dir: &'a Path,
    repo_root: Option<&Path>,
    canonical_repo_root: Option<&'a Path>,
) -> SkillContainment<'a> {
    match tier {
        SkillTier::Repo | SkillTier::Local => {
            let is_under_repo = repo_root.is_some_and(|r| dir.starts_with(r))
                || canonical_repo_root.is_some_and(|r| {
                    dir.starts_with(r)
                        || dir
                            .parent()
                            .and_then(|p| std::fs::canonicalize(p).ok())
                            .is_some_and(|cp| cp.starts_with(r))
                });
            if is_under_repo {
                let root = canonical_repo_root.unwrap_or(canonical_dir);
                if canonical_dir.starts_with(root) {
                    SkillContainment::Confined(root)
                } else {
                    SkillContainment::Escaped
                }
            } else {
                SkillContainment::Confined(canonical_dir)
            }
        }
        SkillTier::User | SkillTier::Builtin => SkillContainment::Unconfined,
    }
}

fn read_skill_file(
    containment_root: Option<&Path>,
    candidate: &Path,
    max_bytes: u64,
) -> Result<(PathBuf, String), GuidanceError> {
    if let Some(root) = containment_root {
        return read_contained_file(root, candidate, max_bytes);
    }
    let canonical = std::fs::canonicalize(candidate)?;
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

/// Extracts candidate `:skill-name` inline mentions outside fenced code blocks
/// and inline backtick spans.
pub fn extract_skill_mentions(draft: &str) -> Vec<String> {
    let mut mentions = Vec::new();
    let bytes = draft.as_bytes();
    let mut i = 0;
    let mut in_fence = false;
    let mut in_inline_code = false;

    while i < bytes.len() {
        // Track triple-backtick fenced blocks at line starts.
        if bytes[i] == b'`'
            && bytes.get(i..i + 3) == Some(b"```")
            && (i == 0 || bytes[i - 1] == b'\n')
        {
            in_fence = !in_fence;
            i += 3;
            continue;
        }
        if !in_fence && bytes[i] == b'`' {
            in_inline_code = !in_inline_code;
            i += 1;
            continue;
        }
        if in_fence || in_inline_code {
            i += 1;
            continue;
        }

        if bytes[i] == b':' {
            let prev_ok = i == 0
                || bytes[i - 1].is_ascii_whitespace()
                || matches!(bytes[i - 1], b'(' | b'[' | b'{');
            if prev_ok && i + 1 < bytes.len() && bytes[i + 1].is_ascii_lowercase() {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() {
                    let b = bytes[end];
                    if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let next_ok = end == bytes.len()
                    || bytes[end].is_ascii_whitespace()
                    || matches!(
                        bytes[end],
                        b'.' | b',' | b';' | b'!' | b'?' | b')' | b']' | b'}'
                    );
                if next_ok && end - start <= MAX_SKILL_NAME_LEN {
                    let candidate = &draft[start..end];
                    if is_valid_skill_name(candidate) {
                        mentions.push(candidate.to_string());
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }

    mentions
}

/// Validates a skill name against `^[a-z0-9][a-z0-9_-]{0,63}$`.
fn is_valid_skill_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_SKILL_NAME_LEN {
        return false;
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return false;
    }
    bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Per-server tool allowlist sourced strictly from host-owned `oap.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerToolAllowlist {
    /// Only the explicitly named tools may be disclosed lazily.
    Tools(BTreeSet<String>),
    /// Any tool selector referencing this host-allowlisted server is permitted.
    AnyOnServer,
}

/// Host-owned allowlist of MCP servers and tools from `oap.yaml`.
///
/// Repository `.mcp.json` files are never accepted into this allowlist.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostMcpAllowlist {
    servers: BTreeMap<String, ServerToolAllowlist>,
}

impl HostMcpAllowlist {
    /// Creates an empty deny-all allowlist.
    pub fn new() -> Self {
        Self::default()
    }

    /// Allows specific tool names on a host-owned MCP server.
    pub fn allow_server_tools<I, S>(&mut self, server: impl Into<String>, tools: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let set: BTreeSet<String> = tools.into_iter().map(Into::into).collect();
        self.servers
            .insert(server.into(), ServerToolAllowlist::Tools(set));
    }

    /// Allows all tools on a host-owned MCP server.
    pub fn allow_server_all(&mut self, server: impl Into<String>) {
        self.servers
            .insert(server.into(), ServerToolAllowlist::AnyOnServer);
    }

    /// Returns `true` if `server` is registered in the host allowlist.
    pub fn contains_server(&self, server: &str) -> bool {
        self.servers.contains_key(server)
    }
}

/// A lazy MCP tool approved against the host `oap.yaml` allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedMcpTool {
    /// Host-allowlisted server name.
    pub server: String,
    /// Tool name (or `*` when wildcarded on an `AnyOnServer` allowlist).
    pub tool: String,
    /// Canonical `server:tool` identifier.
    pub qualified: String,
}

/// Reason a requested `includeTools` entry was rejected fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpRejectReason {
    /// Referenced server is absent from host `oap.yaml`.
    ServerNotAllowlisted,
    /// Server is allowlisted, but the specific tool is not.
    ToolNotAllowlisted,
    /// Selector syntax was empty or malformed.
    InvalidSelector,
    /// Entry attempted to reference a repository `.mcp.json` source.
    RepoMcpJsonForbidden,
}

/// A rejected `includeTools` entry recorded without echoing secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedMcpEntry {
    /// Raw requested selector string.
    pub entry: String,
    /// Fail-closed rejection reason.
    pub reason: McpRejectReason,
}

/// Result of filtering skill `includeTools` strictly against host `oap.yaml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpDisclosureResult {
    /// Approved tools that may be lazily exposed to the harness.
    pub allowed: Vec<AllowedMcpTool>,
    /// Rejected selectors blocked fail-closed.
    pub rejected: Vec<RejectedMcpEntry>,
}

/// Filters requested lazy `includeTools` selectors strictly against `allowlist`.
///
/// Supports `server:tool`, `mcp__server__tool`, `server:*`, and `server`.
/// Any reference to `.mcp.json` or any server absent from `allowlist` is rejected.
pub fn resolve_lazy_mcp_tools(
    requested_include_tools: &[String],
    allowlist: &HostMcpAllowlist,
) -> McpDisclosureResult {
    let mut allowed = Vec::new();
    let mut seen_qualified = BTreeSet::new();
    let mut rejected = Vec::new();

    for raw in requested_include_tools {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            rejected.push(RejectedMcpEntry {
                entry: raw.clone(),
                reason: McpRejectReason::InvalidSelector,
            });
            continue;
        }
        if trimmed.contains(".mcp.json") {
            rejected.push(RejectedMcpEntry {
                entry: trimmed.to_string(),
                reason: McpRejectReason::RepoMcpJsonForbidden,
            });
            continue;
        }
        let Some((server, tool_opt)) = parse_mcp_selector(trimmed) else {
            rejected.push(RejectedMcpEntry {
                entry: trimmed.to_string(),
                reason: McpRejectReason::InvalidSelector,
            });
            continue;
        };
        let Some(policy) = allowlist.servers.get(server) else {
            rejected.push(RejectedMcpEntry {
                entry: trimmed.to_string(),
                reason: McpRejectReason::ServerNotAllowlisted,
            });
            continue;
        };

        match (tool_opt, policy) {
            (None | Some("*"), ServerToolAllowlist::Tools(set)) => {
                for tool in set {
                    let qualified = format!("{server}:{tool}");
                    if seen_qualified.insert(qualified.clone()) {
                        allowed.push(AllowedMcpTool {
                            server: server.to_string(),
                            tool: tool.clone(),
                            qualified,
                        });
                    }
                }
            }
            (None | Some("*"), ServerToolAllowlist::AnyOnServer) => {
                let qualified = format!("{server}:*");
                if seen_qualified.insert(qualified.clone()) {
                    allowed.push(AllowedMcpTool {
                        server: server.to_string(),
                        tool: "*".to_string(),
                        qualified,
                    });
                }
            }
            (Some(tool), ServerToolAllowlist::Tools(set)) => {
                if set.contains(tool) {
                    let qualified = format!("{server}:{tool}");
                    if seen_qualified.insert(qualified.clone()) {
                        allowed.push(AllowedMcpTool {
                            server: server.to_string(),
                            tool: tool.to_string(),
                            qualified,
                        });
                    }
                } else {
                    rejected.push(RejectedMcpEntry {
                        entry: trimmed.to_string(),
                        reason: McpRejectReason::ToolNotAllowlisted,
                    });
                }
            }
            (Some(tool), ServerToolAllowlist::AnyOnServer) => {
                let qualified = format!("{server}:{tool}");
                if seen_qualified.insert(qualified.clone()) {
                    allowed.push(AllowedMcpTool {
                        server: server.to_string(),
                        tool: tool.to_string(),
                        qualified,
                    });
                }
            }
        }
    }

    McpDisclosureResult { allowed, rejected }
}

/// Passive metadata-only check for a repository `.mcp.json`.
///
/// Strictly inspects `symlink_metadata` without ever opening, reading, parsing,
/// or executing `.mcp.json`.
pub fn check_repo_mcp_json_policy(repo_root: &Path) -> RepoMcpPolicyStatus {
    let candidate = repo_root.join(".mcp.json");
    let detected = candidate.symlink_metadata().is_ok();
    RepoMcpPolicyStatus {
        detected,
        policy: if detected {
            "fail_closed_ignored".to_string()
        } else {
            "absent".to_string()
        },
    }
}

fn parse_mcp_selector(raw: &str) -> Option<(&str, Option<&str>)> {
    if let Some(rest) = raw.strip_prefix("mcp__") {
        let (server, tool) = rest.split_once("__")?;
        if is_valid_mcp_token(server) && (tool == "*" || is_valid_mcp_token(tool)) {
            return Some((server, Some(tool)));
        }
        return None;
    }
    if let Some((server, tool)) = raw.split_once(':') {
        if is_valid_mcp_token(server) && (tool == "*" || is_valid_mcp_token(tool)) {
            return Some((server, Some(tool)));
        }
        return None;
    }
    if is_valid_mcp_token(raw) {
        return Some((raw, None));
    }
    None
}

fn is_valid_mcp_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

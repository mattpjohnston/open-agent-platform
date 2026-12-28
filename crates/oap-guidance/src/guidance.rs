//! Hierarchical always-on guidance discovery, lazy subtree `AGENTS.md`,
//! frontmatter `globs:` / `paths:` rule matching, and cache-safe session tracking.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use oap_domain::ThreadId;
use serde::{Deserialize, Serialize};

use crate::frontmatter::parse_frontmatter;
use crate::glob::{matches_any_glob, normalize_rel_path};
use crate::inspect::{GuidanceTrigger, SkipReason, SkippedGuidanceEntry};
use crate::{
    GuidanceError, IGNORE_GUIDANCE_ENV, MAX_GUIDANCE_FILE_BYTES, canonicalize_contained,
    display_path, estimate_tokens, normalize_for_dedup, path_to_slash_string, read_contained_file,
    read_ignore_guidance_env,
};

/// Precedence tier for Markdown guidance files (lowest to highest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuidanceTier {
    /// Host/admin policy directory (preserved even under eval isolation).
    System,
    /// Operator-global guidance directory (suppressed under eval isolation).
    Global,
    /// Repository root (`AGENTS.md`, `CLAUDE.md`, `.claude/rules/`, `.cursor/rules/`).
    RepoRoot,
    /// Intermediate directory strictly between repository root and `cwd`.
    Intermediate,
    /// Active working directory when distinct from repository root.
    Cwd,
    /// Subdirectory lazily entered when reading or editing a file.
    Subtree,
}

impl GuidanceTier {
    /// Stable lowercase identifier used in JSON inspection output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Global => "global",
            Self::RepoRoot => "repo_root",
            Self::Intermediate => "intermediate",
            Self::Cwd => "cwd",
            Self::Subtree => "subtree",
        }
    }
}

/// Configuration for discovering hierarchical and lazy guidance files.
#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    /// Host/admin system directories (never suppressed by `OAP_IGNORE_GUIDANCE_FILES`).
    pub system_dirs: Vec<PathBuf>,
    /// User-global directories (e.g. `~/.config/oap`; suppressed when isolated).
    pub global_dirs: Vec<PathBuf>,
    /// Optional repository root used as the symlink containment boundary.
    pub repo_root: Option<PathBuf>,
    /// Working directory for the active session.
    pub cwd: PathBuf,
    /// Eval isolation flag corresponding to `OAP_IGNORE_GUIDANCE_FILES`.
    pub ignore_guidance_files: bool,
    /// Maximum byte size allowed per guidance file.
    pub max_file_bytes: u64,
}

impl DiscoveryConfig {
    /// Creates a config anchored at `cwd` reading `OAP_IGNORE_GUIDANCE_FILES` from env.
    pub fn new(cwd: impl Into<PathBuf>) -> Self {
        Self {
            system_dirs: Vec::new(),
            global_dirs: Vec::new(),
            repo_root: None,
            cwd: cwd.into(),
            ignore_guidance_files: read_ignore_guidance_env(),
            max_file_bytes: MAX_GUIDANCE_FILE_BYTES,
        }
    }

    /// Creates a config anchored at `(repo_root, cwd)` reading env isolation.
    pub fn with_repo_root(repo_root: impl Into<PathBuf>, cwd: impl Into<PathBuf>) -> Self {
        Self {
            system_dirs: Vec::new(),
            global_dirs: Vec::new(),
            repo_root: Some(repo_root.into()),
            cwd: cwd.into(),
            ignore_guidance_files: read_ignore_guidance_env(),
            max_file_bytes: MAX_GUIDANCE_FILE_BYTES,
        }
    }

    /// Appends a system policy directory.
    #[must_use]
    pub fn with_system_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.system_dirs.push(dir.into());
        self
    }

    /// Appends a user-global guidance directory.
    #[must_use]
    pub fn with_global_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.global_dirs.push(dir.into());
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

/// An active guidance entry loaded into the frozen base system prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuidanceEntry {
    /// Logical display path (`AGENTS.md`, `api/AGENTS.md`, or absolute tier path).
    pub source: String,
    /// Canonical filesystem path used for exact deduplication.
    pub canonical_path: PathBuf,
    /// Precedence tier that contributed this entry.
    pub tier: GuidanceTier,
    /// Always [`GuidanceTrigger::Always`] for base entries.
    pub trigger: GuidanceTrigger,
    /// Raw file body byte count (after frontmatter stripping).
    pub bytes: usize,
    /// Conservative projected token estimate.
    pub projected_tokens: usize,
    /// Normalized Markdown body text.
    pub content: String,
}

/// A lazy rule discovered from `.claude/rules/*.md` or `.cursor/rules/*.mdc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LazyRule {
    /// Logical display path.
    pub source: String,
    /// Canonical filesystem path.
    pub canonical_path: PathBuf,
    /// Tier where the rule was declared.
    pub tier: GuidanceTier,
    /// Relative prefix if declared inside a subtree directory.
    pub scope_rel_prefix: Option<String>,
    /// Glob / path patterns collected from frontmatter `globs:` and `paths:`.
    pub globs: Vec<String>,
    /// Body text emitted once when matched.
    pub content: String,
    /// Body byte count.
    pub bytes: usize,
}

/// Tail observation emitted lazily on file access without mutating the base prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuidanceObservation {
    /// Logical display path of the rule or subtree guidance file.
    pub source: String,
    /// Canonical filesystem path.
    pub canonical_path: PathBuf,
    /// Tier contributing this observation.
    pub tier: GuidanceTier,
    /// Trigger reason (`subtree` or `glob`).
    pub trigger: GuidanceTrigger,
    /// Touched file path or matching glob pattern that caused emission.
    pub matched_by: String,
    /// Body byte count.
    pub bytes: usize,
    /// Conservative projected token estimate.
    pub projected_tokens: usize,
    /// Body text to append as a cache-safe tail observation.
    pub content: String,
}

impl GuidanceObservation {
    /// Formats this observation as a deterministic cache-safe tail block.
    pub fn format_tail_observation(&self) -> String {
        format!(
            "<guidance trigger=\"{}\" tier=\"{}\" source=\"{}\" matched_by=\"{}\">\n{}\n</guidance>",
            self.trigger.as_str(),
            self.tier.as_str(),
            self.source,
            self.matched_by,
            self.content
        )
    }
}

/// Duplicate entry tracked for inspection provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DedupRecord {
    pub(crate) source: String,
    pub(crate) tier: GuidanceTier,
    pub(crate) trigger: GuidanceTrigger,
    pub(crate) bytes: usize,
    pub(crate) shadowed_by: String,
    pub(crate) reason: SkipReason,
}

/// Immutable result of hierarchical always-on guidance discovery.
///
/// The rendered [`Self::base_system_prompt`] is frozen at discovery time and is
/// never mutated by subsequent lazy subtree or glob observations.
#[derive(Debug, Clone)]
pub struct GuidanceBundle {
    canonical_root: PathBuf,
    isolated: bool,
    isolation_reason: Option<String>,
    max_file_bytes: u64,
    base_system_prompt: String,
    always_on_entries: Vec<GuidanceEntry>,
    lazy_rules: Vec<LazyRule>,
    seen_canonical_paths: BTreeSet<PathBuf>,
    seen_contents: BTreeSet<Vec<u8>>,
    content_owners: Vec<(Vec<u8>, String)>,
    path_owners: Vec<(PathBuf, String)>,
    covered_dirs: BTreeSet<PathBuf>,
    dedup_records: Vec<DedupRecord>,
    skipped: Vec<SkippedGuidanceEntry>,
}

impl GuidanceBundle {
    /// Discovers always-on hierarchical guidance and registers lazy glob rules.
    pub fn discover(config: &DiscoveryConfig) -> Result<Self, GuidanceError> {
        let canonical_cwd = std::fs::canonicalize(&config.cwd)?;
        let (canonical_root, has_repo_root) = match &config.repo_root {
            Some(root) => {
                let canon_root = std::fs::canonicalize(root)?;
                if !canonical_cwd.starts_with(&canon_root) {
                    return Err(GuidanceError::CwdOutsideRepoRoot);
                }
                (canon_root, true)
            }
            None => (canonical_cwd.clone(), false),
        };

        let mut builder = BundleBuilder {
            canonical_root: canonical_root.clone(),
            repo_root_display: has_repo_root.then_some(canonical_root.clone()),
            max_file_bytes: config.max_file_bytes,
            always_on_entries: Vec::new(),
            lazy_rules: Vec::new(),
            seen_canonical_paths: BTreeSet::new(),
            seen_contents: BTreeSet::new(),
            content_owners: Vec::new(),
            path_owners: Vec::new(),
            covered_dirs: BTreeSet::new(),
            dedup_records: Vec::new(),
            skipped: Vec::new(),
        };

        // System policy directories stay active even under eval isolation.
        for dir in &config.system_dirs {
            if dir.exists() {
                builder.scan_directory(dir, GuidanceTier::System, false, None);
            }
        }

        let isolated = config.ignore_guidance_files;
        let isolation_reason = if isolated {
            for dir in &config.global_dirs {
                builder.skipped.push(SkippedGuidanceEntry {
                    source: path_to_slash_string(dir),
                    reason: SkipReason::Isolated,
                });
            }
            builder.skipped.push(SkippedGuidanceEntry {
                source: path_to_slash_string(&canonical_root),
                reason: SkipReason::Isolated,
            });
            Some(IGNORE_GUIDANCE_ENV.to_string())
        } else {
            for dir in &config.global_dirs {
                if dir.exists() {
                    builder.scan_directory(dir, GuidanceTier::Global, false, None);
                }
            }

            if has_repo_root {
                builder.scan_directory(&canonical_root, GuidanceTier::RepoRoot, true, None);
                builder.covered_dirs.insert(canonical_root.clone());

                let rel_cwd = canonical_cwd
                    .strip_prefix(&canonical_root)
                    .unwrap_or_else(|_| Path::new(""));
                let components: Vec<&std::ffi::OsStr> = rel_cwd.iter().collect();
                let mut current = canonical_root.clone();
                let mut rel_prefix = String::new();
                for (idx, comp) in components.iter().enumerate() {
                    current.push(comp);
                    if !rel_prefix.is_empty() {
                        rel_prefix.push('/');
                    }
                    rel_prefix.push_str(&comp.to_string_lossy());
                    let tier = if idx + 1 == components.len() {
                        GuidanceTier::Cwd
                    } else {
                        GuidanceTier::Intermediate
                    };
                    builder.scan_directory(&current, tier, true, Some(&rel_prefix));
                    builder.covered_dirs.insert(current.clone());
                }
            } else {
                builder.scan_directory(&canonical_cwd, GuidanceTier::Cwd, true, None);
                builder.covered_dirs.insert(canonical_cwd);
            }
            None
        };

        let base_system_prompt = render_base_prompt(&builder.always_on_entries);

        Ok(Self {
            canonical_root: builder.canonical_root,
            isolated,
            isolation_reason,
            max_file_bytes: builder.max_file_bytes,
            base_system_prompt,
            always_on_entries: builder.always_on_entries,
            lazy_rules: builder.lazy_rules,
            seen_canonical_paths: builder.seen_canonical_paths,
            seen_contents: builder.seen_contents,
            content_owners: builder.content_owners,
            path_owners: builder.path_owners,
            covered_dirs: builder.covered_dirs,
            dedup_records: builder.dedup_records,
            skipped: builder.skipped,
        })
    }

    /// Returns the immutable frozen base system prompt bytes.
    pub fn base_system_prompt(&self) -> &str {
        &self.base_system_prompt
    }

    /// Returns whether `OAP_IGNORE_GUIDANCE_FILES` isolation suppressed repo/user guidance.
    pub fn is_isolated(&self) -> bool {
        self.isolated
    }

    /// Returns the isolation reason string if active.
    pub fn isolation_reason(&self) -> Option<&str> {
        self.isolation_reason.as_deref()
    }

    /// Returns the canonical repository or working-directory containment root.
    pub fn canonical_root(&self) -> &Path {
        &self.canonical_root
    }

    /// Returns all always-on entries compiled into the base system prompt.
    pub fn always_on_entries(&self) -> &[GuidanceEntry] {
        &self.always_on_entries
    }

    /// Returns all lazy glob rules discovered during initial hierarchical scan.
    pub fn lazy_rules(&self) -> &[LazyRule] {
        &self.lazy_rules
    }

    /// Returns entries skipped during initial discovery.
    pub fn skipped(&self) -> &[SkippedGuidanceEntry] {
        &self.skipped
    }

    pub(crate) fn dedup_records(&self) -> &[DedupRecord] {
        &self.dedup_records
    }
}

/// Stateful per-session tracker emitting subtree `AGENTS.md` and matching
/// frontmatter glob rules **once per session per rule file** as tail observations.
///
/// The wrapped [`GuidanceBundle::base_system_prompt`] is never mutated.
#[derive(Debug, Clone)]
pub struct GuidanceSessionTracker {
    bundle: GuidanceBundle,
    thread_id: Option<ThreadId>,
    emitted_paths: BTreeSet<PathBuf>,
    emitted_contents: BTreeSet<Vec<u8>>,
    path_owners: Vec<(PathBuf, String)>,
    content_owners: Vec<(Vec<u8>, String)>,
    scanned_subtree_dirs: BTreeSet<PathBuf>,
    dynamic_lazy_rules: Vec<LazyRule>,
    emitted_observations: Vec<GuidanceObservation>,
    lazy_dedup_records: Vec<DedupRecord>,
    lazy_skipped: Vec<SkippedGuidanceEntry>,
}

impl GuidanceSessionTracker {
    /// Creates a tracker initialized with the discovered [`GuidanceBundle`].
    pub fn new(bundle: GuidanceBundle) -> Self {
        let emitted_paths = bundle.seen_canonical_paths.clone();
        let emitted_contents = bundle.seen_contents.clone();
        let path_owners = bundle.path_owners.clone();
        let content_owners = bundle.content_owners.clone();
        Self {
            bundle,
            thread_id: None,
            emitted_paths,
            emitted_contents,
            path_owners,
            content_owners,
            scanned_subtree_dirs: BTreeSet::new(),
            dynamic_lazy_rules: Vec::new(),
            emitted_observations: Vec::new(),
            lazy_dedup_records: Vec::new(),
            lazy_skipped: Vec::new(),
        }
    }

    /// Associates this tracker with a validated [`ThreadId`] for inspection provenance.
    #[must_use]
    pub fn with_thread_id(mut self, thread_id: ThreadId) -> Self {
        self.thread_id = Some(thread_id);
        self
    }

    /// Returns the optional associated [`ThreadId`].
    pub fn thread_id(&self) -> Option<&ThreadId> {
        self.thread_id.as_ref()
    }

    /// Returns the frozen base system prompt (never mutated by lazy triggers).
    pub fn base_system_prompt(&self) -> &str {
        self.bundle.base_system_prompt()
    }

    /// Returns the underlying immutable [`GuidanceBundle`].
    pub fn bundle(&self) -> &GuidanceBundle {
        &self.bundle
    }

    /// Returns all tail observations emitted so far during this session.
    pub fn emitted_observations(&self) -> &[GuidanceObservation] {
        &self.emitted_observations
    }

    /// Returns all lazy rules currently known (base + discovered in visited subtrees).
    pub fn all_lazy_rules(&self) -> impl Iterator<Item = &LazyRule> {
        self.bundle
            .lazy_rules
            .iter()
            .chain(self.dynamic_lazy_rules.iter())
    }

    /// Returns whether a canonical rule path has already been emitted in this session.
    pub fn has_emitted_path(&self, canonical_path: &Path) -> bool {
        self.emitted_paths.contains(canonical_path)
    }

    pub(crate) fn lazy_dedup_records(&self) -> &[DedupRecord] {
        &self.lazy_dedup_records
    }

    pub(crate) fn lazy_skipped(&self) -> &[SkippedGuidanceEntry] {
        &self.lazy_skipped
    }

    /// Records that the agent touched (read/edited/catted) `path` and returns any
    /// newly triggered subtree `AGENTS.md` or glob-matched rule observations.
    ///
    /// Each rule file is emitted at most once per session. Paths escaping the
    /// containment root or runs with `OAP_IGNORE_GUIDANCE_FILES` active return
    /// an empty vector without side effects.
    pub fn on_file_touched(&mut self, path: impl AsRef<Path>) -> Vec<GuidanceObservation> {
        if self.bundle.isolated {
            return Vec::new();
        }
        let Some(rel_file) = self.normalize_touched_path(path.as_ref()) else {
            return Vec::new();
        };

        let mut emitted = Vec::new();

        // 1. Discover any new subtree guidance along the touched file's ancestor chain.
        let ancestor_dirs = collect_relative_parent_dirs(&rel_file);
        for rel_dir in ancestor_dirs {
            let candidate_dir = self.bundle.canonical_root.join(&rel_dir);
            if self.bundle.covered_dirs.contains(&candidate_dir)
                || self.scanned_subtree_dirs.contains(&candidate_dir)
            {
                continue;
            }
            if !candidate_dir.exists() {
                continue;
            }
            let Ok(canonical_dir) =
                canonicalize_contained(&self.bundle.canonical_root, &candidate_dir)
            else {
                self.lazy_skipped.push(SkippedGuidanceEntry {
                    source: rel_dir,
                    reason: SkipReason::SymlinkEscape,
                });
                continue;
            };
            let already_covered = self.bundle.covered_dirs.contains(&canonical_dir)
                || self.scanned_subtree_dirs.contains(&canonical_dir);
            self.scanned_subtree_dirs.insert(candidate_dir);
            if already_covered {
                continue;
            }
            self.scanned_subtree_dirs.insert(canonical_dir.clone());
            self.scan_subtree_dir(&canonical_dir, &rel_dir, &rel_file, &mut emitted);
        }

        // 2. Match all registered lazy glob rules (base + newly discovered subtree rules).
        let candidates: Vec<LazyRule> = self
            .bundle
            .lazy_rules
            .iter()
            .chain(self.dynamic_lazy_rules.iter())
            .cloned()
            .collect();

        for rule in candidates {
            if self.emitted_paths.contains(&rule.canonical_path) {
                continue;
            }
            let target = match &rule.scope_rel_prefix {
                Some(prefix) => {
                    let with_slash = format!("{prefix}/");
                    match rel_file.strip_prefix(&with_slash) {
                        Some(sub) => sub,
                        None => continue,
                    }
                }
                None => rel_file.as_str(),
            };
            let Some(matched_pattern) = matches_any_glob(&rule.globs, target) else {
                continue;
            };

            let dedup_key = normalize_for_dedup(&rule.content);
            if self.emitted_contents.contains(&dedup_key) {
                let owner = find_content_owner(&self.content_owners, &dedup_key);
                self.lazy_dedup_records.push(DedupRecord {
                    source: rule.source.clone(),
                    tier: rule.tier,
                    trigger: GuidanceTrigger::Glob,
                    bytes: rule.bytes,
                    shadowed_by: owner,
                    reason: SkipReason::DuplicateContent,
                });
                self.emitted_paths.insert(rule.canonical_path);
                continue;
            }

            let obs = GuidanceObservation {
                source: rule.source.clone(),
                canonical_path: rule.canonical_path.clone(),
                tier: rule.tier,
                trigger: GuidanceTrigger::Glob,
                matched_by: matched_pattern.to_string(),
                bytes: rule.bytes,
                projected_tokens: estimate_tokens(rule.bytes),
                content: rule.content,
            };
            self.emitted_paths.insert(rule.canonical_path);
            self.path_owners
                .push((obs.canonical_path.clone(), obs.source.clone()));
            self.emitted_contents.insert(dedup_key.clone());
            self.content_owners.push((dedup_key, obs.source.clone()));
            self.emitted_observations.push(obs.clone());
            emitted.push(obs);
        }

        emitted
    }

    fn normalize_touched_path(&self, raw: &Path) -> Option<String> {
        let candidate = if raw.is_absolute() {
            if let Ok(rel) = raw.strip_prefix(&self.bundle.canonical_root) {
                path_to_slash_string(rel)
            } else {
                // Handle symlinked repo path spelling (e.g. /var vs /private/var).
                let canon = std::fs::canonicalize(raw).ok()?;
                let rel = canon.strip_prefix(&self.bundle.canonical_root).ok()?;
                path_to_slash_string(rel)
            }
        } else {
            path_to_slash_string(raw)
        };
        normalize_rel_path(&candidate)
    }

    fn scan_subtree_dir(
        &mut self,
        canonical_dir: &Path,
        rel_dir: &str,
        touched_rel_file: &str,
        emitted: &mut Vec<GuidanceObservation>,
    ) {
        for filename in ["AGENTS.md", "CLAUDE.md"] {
            let candidate = canonical_dir.join(filename);
            if candidate.symlink_metadata().is_ok() {
                self.load_subtree_file(
                    &candidate,
                    GuidanceTrigger::Subtree,
                    touched_rel_file,
                    false,
                    None,
                    emitted,
                );
            }
        }

        for (sub_path, ext) in [(".claude/rules", "md"), (".cursor/rules", "mdc")] {
            let rules_dir = canonical_dir.join(sub_path);
            if !rules_dir.exists() {
                continue;
            }
            let Ok(canon_rules_dir) =
                canonicalize_contained(&self.bundle.canonical_root, &rules_dir)
            else {
                self.lazy_skipped.push(SkippedGuidanceEntry {
                    source: format!("{rel_dir}/{sub_path}"),
                    reason: SkipReason::SymlinkEscape,
                });
                continue;
            };
            let files = sorted_files_with_ext(&canon_rules_dir, ext);
            for file in files {
                self.load_subtree_file(
                    &file,
                    GuidanceTrigger::Subtree,
                    touched_rel_file,
                    true,
                    Some(rel_dir.to_string()),
                    emitted,
                );
            }
        }
    }

    fn load_subtree_file(
        &mut self,
        candidate: &Path,
        default_trigger: GuidanceTrigger,
        touched_rel_file: &str,
        is_rule_file: bool,
        scope_rel_prefix: Option<String>,
        emitted: &mut Vec<GuidanceObservation>,
    ) {
        let display = display_path(Some(&self.bundle.canonical_root), candidate);
        let (canonical_path, raw) = match read_contained_file(
            &self.bundle.canonical_root,
            candidate,
            self.bundle.max_file_bytes,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.lazy_skipped.push(SkippedGuidanceEntry {
                    source: display,
                    reason: skip_reason_from_error(&err),
                });
                return;
            }
        };

        let Ok((fm, body_raw)) = parse_frontmatter(&raw) else {
            self.lazy_skipped.push(SkippedGuidanceEntry {
                source: display,
                reason: SkipReason::InvalidFrontmatter,
            });
            return;
        };
        let body = body_raw.trim().to_string();
        if body.is_empty() {
            return;
        }
        let bytes = body.len();

        if is_rule_file {
            match classify_rule(&fm) {
                RuleClass::ManualOnly => {
                    self.lazy_skipped.push(SkippedGuidanceEntry {
                        source: display,
                        reason: SkipReason::ManualOnly,
                    });
                    return;
                }
                RuleClass::LazyGlob => {
                    let already_known = self
                        .dynamic_lazy_rules
                        .iter()
                        .chain(self.bundle.lazy_rules.iter())
                        .any(|r| r.canonical_path == canonical_path);
                    if !already_known {
                        self.dynamic_lazy_rules.push(LazyRule {
                            source: display,
                            canonical_path,
                            tier: GuidanceTier::Subtree,
                            scope_rel_prefix,
                            globs: fm.globs,
                            content: body,
                            bytes,
                        });
                    }
                    return;
                }
                RuleClass::AlwaysOn => {}
            }
        }

        if let Some(reason_owner) = self.check_duplicate(&canonical_path, &body) {
            let (reason, shadowed_by) = reason_owner;
            self.lazy_dedup_records.push(DedupRecord {
                source: display,
                tier: GuidanceTier::Subtree,
                trigger: default_trigger,
                bytes,
                shadowed_by,
                reason,
            });
            self.emitted_paths.insert(canonical_path);
            return;
        }

        let obs = GuidanceObservation {
            source: display.clone(),
            canonical_path: canonical_path.clone(),
            tier: GuidanceTier::Subtree,
            trigger: default_trigger,
            matched_by: touched_rel_file.to_string(),
            bytes,
            projected_tokens: estimate_tokens(bytes),
            content: body,
        };
        let dedup_key = normalize_for_dedup(&obs.content);
        self.emitted_paths.insert(canonical_path.clone());
        self.path_owners.push((canonical_path, display.clone()));
        self.emitted_contents.insert(dedup_key.clone());
        self.content_owners.push((dedup_key, display));
        self.emitted_observations.push(obs.clone());
        emitted.push(obs);
    }

    fn check_duplicate(&self, canonical_path: &Path, body: &str) -> Option<(SkipReason, String)> {
        if self.emitted_paths.contains(canonical_path) {
            return Some((
                SkipReason::DuplicatePath,
                find_path_owner(&self.path_owners, canonical_path),
            ));
        }
        let dedup_key = normalize_for_dedup(body);
        if self.emitted_contents.contains(&dedup_key) {
            return Some((
                SkipReason::DuplicateContent,
                find_content_owner(&self.content_owners, &dedup_key),
            ));
        }
        None
    }
}

struct BundleBuilder {
    canonical_root: PathBuf,
    repo_root_display: Option<PathBuf>,
    max_file_bytes: u64,
    always_on_entries: Vec<GuidanceEntry>,
    lazy_rules: Vec<LazyRule>,
    seen_canonical_paths: BTreeSet<PathBuf>,
    seen_contents: BTreeSet<Vec<u8>>,
    content_owners: Vec<(Vec<u8>, String)>,
    path_owners: Vec<(PathBuf, String)>,
    covered_dirs: BTreeSet<PathBuf>,
    dedup_records: Vec<DedupRecord>,
    skipped: Vec<SkippedGuidanceEntry>,
}

impl BundleBuilder {
    fn scan_directory(
        &mut self,
        dir: &Path,
        tier: GuidanceTier,
        contain_in_repo: bool,
        scope_rel_prefix: Option<&str>,
    ) {
        let dir_root = if contain_in_repo {
            self.canonical_root.clone()
        } else {
            let Ok(canon_dir) = std::fs::canonicalize(dir) else {
                return;
            };
            canon_dir
        };

        for filename in ["AGENTS.md", "CLAUDE.md"] {
            let candidate = dir.join(filename);
            if candidate.symlink_metadata().is_ok() {
                self.load_file(&dir_root, &candidate, tier, false, contain_in_repo, None);
            }
        }

        for (sub_path, ext) in [(".claude/rules", "md"), (".cursor/rules", "mdc")] {
            let rules_dir = dir.join(sub_path);
            if rules_dir.symlink_metadata().is_err() {
                continue;
            }
            let resolved_rules_dir = if contain_in_repo {
                if let Ok(p) = canonicalize_contained(&dir_root, &rules_dir) {
                    p
                } else {
                    self.skipped.push(SkippedGuidanceEntry {
                        source: display_path(self.repo_root_display.as_deref(), &rules_dir),
                        reason: SkipReason::SymlinkEscape,
                    });
                    continue;
                }
            } else {
                match std::fs::canonicalize(&rules_dir) {
                    Ok(p) => p,
                    Err(_) => continue,
                }
            };
            for file in sorted_files_with_ext(&resolved_rules_dir, ext) {
                self.load_file(
                    &dir_root,
                    &file,
                    tier,
                    true,
                    contain_in_repo,
                    scope_rel_prefix,
                );
            }
        }
    }

    fn load_file(
        &mut self,
        containment_root: &Path,
        candidate: &Path,
        tier: GuidanceTier,
        is_rule_file: bool,
        contain_in_root: bool,
        scope_rel_prefix: Option<&str>,
    ) {
        let display = display_path(self.repo_root_display.as_deref(), candidate);
        let read_result = if contain_in_root {
            read_contained_file(containment_root, candidate, self.max_file_bytes)
        } else {
            read_trusted_file(candidate, self.max_file_bytes)
        };
        let (canonical_path, raw) = match read_result {
            Ok(pair) => pair,
            Err(err) => {
                self.skipped.push(SkippedGuidanceEntry {
                    source: display,
                    reason: skip_reason_from_error(&err),
                });
                return;
            }
        };

        let Ok((fm, body_raw)) = parse_frontmatter(&raw) else {
            self.skipped.push(SkippedGuidanceEntry {
                source: display,
                reason: SkipReason::InvalidFrontmatter,
            });
            return;
        };
        let body = body_raw.trim().to_string();
        if body.is_empty() {
            return;
        }
        let bytes = body.len();

        if is_rule_file {
            match classify_rule(&fm) {
                RuleClass::ManualOnly => {
                    self.skipped.push(SkippedGuidanceEntry {
                        source: display,
                        reason: SkipReason::ManualOnly,
                    });
                    return;
                }
                RuleClass::LazyGlob => {
                    self.register_lazy_rule(LazyRule {
                        source: display,
                        canonical_path,
                        tier,
                        scope_rel_prefix: scope_rel_prefix.map(str::to_string),
                        globs: fm.globs,
                        content: body,
                        bytes,
                    });
                    return;
                }
                RuleClass::AlwaysOn => {}
            }
        }

        self.insert_always_on(display, canonical_path, tier, body, bytes);
    }

    fn register_lazy_rule(&mut self, rule: LazyRule) {
        if self.seen_canonical_paths.contains(&rule.canonical_path)
            || self
                .lazy_rules
                .iter()
                .any(|r| r.canonical_path == rule.canonical_path)
        {
            let owner = self
                .lazy_rules
                .iter()
                .find(|r| r.canonical_path == rule.canonical_path)
                .map_or_else(
                    || find_path_owner(&self.path_owners, &rule.canonical_path),
                    |r| r.source.clone(),
                );
            self.dedup_records.push(DedupRecord {
                source: rule.source,
                tier: rule.tier,
                trigger: GuidanceTrigger::Glob,
                bytes: rule.bytes,
                shadowed_by: owner,
                reason: SkipReason::DuplicatePath,
            });
            return;
        }
        self.lazy_rules.push(rule);
    }

    fn insert_always_on(
        &mut self,
        source: String,
        canonical_path: PathBuf,
        tier: GuidanceTier,
        body: String,
        bytes: usize,
    ) {
        if self.seen_canonical_paths.contains(&canonical_path) {
            let owner = find_path_owner(&self.path_owners, &canonical_path);
            self.dedup_records.push(DedupRecord {
                source,
                tier,
                trigger: GuidanceTrigger::Always,
                bytes,
                shadowed_by: owner,
                reason: SkipReason::DuplicatePath,
            });
            return;
        }

        let dedup_key = normalize_for_dedup(&body);
        if self.seen_contents.contains(&dedup_key) {
            let owner = find_content_owner(&self.content_owners, &dedup_key);
            self.dedup_records.push(DedupRecord {
                source,
                tier,
                trigger: GuidanceTrigger::Always,
                bytes,
                shadowed_by: owner,
                reason: SkipReason::DuplicateContent,
            });
            self.seen_canonical_paths.insert(canonical_path);
            return;
        }

        self.seen_canonical_paths.insert(canonical_path.clone());
        self.path_owners
            .push((canonical_path.clone(), source.clone()));
        self.seen_contents.insert(dedup_key.clone());
        self.content_owners.push((dedup_key, source.clone()));
        self.always_on_entries.push(GuidanceEntry {
            source,
            canonical_path,
            tier,
            trigger: GuidanceTrigger::Always,
            bytes,
            projected_tokens: estimate_tokens(bytes),
            content: body,
        });
    }
}

enum RuleClass {
    AlwaysOn,
    LazyGlob,
    ManualOnly,
}

fn classify_rule(fm: &crate::frontmatter::Frontmatter) -> RuleClass {
    if fm.always_apply == Some(false) && fm.globs.is_empty() {
        RuleClass::ManualOnly
    } else if !fm.globs.is_empty() && fm.always_apply != Some(true) {
        RuleClass::LazyGlob
    } else {
        RuleClass::AlwaysOn
    }
}

fn read_trusted_file(candidate: &Path, max_bytes: u64) -> Result<(PathBuf, String), GuidanceError> {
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

fn sorted_files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some(ext) {
            paths.push(path);
        }
    }
    paths.sort();
    paths
}

fn collect_relative_parent_dirs(rel_file: &str) -> Vec<String> {
    let Some((dir_part, _)) = rel_file.rsplit_once('/') else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    let mut current = String::new();
    for seg in dir_part.split('/') {
        if seg.is_empty() {
            continue;
        }
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(seg);
        dirs.push(current.clone());
    }
    dirs
}

fn render_base_prompt(entries: &[GuidanceEntry]) -> String {
    let mut out = String::new();
    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            out.push_str("\n\n");
        }
        out.push_str("<!-- oap-guidance tier=");
        out.push_str(entry.tier.as_str());
        out.push_str(" source=");
        out.push_str(&entry.source);
        out.push_str(" -->\n");
        out.push_str(&entry.content);
    }
    out
}

fn find_path_owner(owners: &[(PathBuf, String)], path: &Path) -> String {
    owners
        .iter()
        .find(|(p, _)| p == path)
        .map_or_else(|| "unknown".to_string(), |(_, s)| s.clone())
}

fn find_content_owner(owners: &[(Vec<u8>, String)], content: &[u8]) -> String {
    owners
        .iter()
        .find(|(c, _)| c.as_slice() == content)
        .map_or_else(|| "unknown".to_string(), |(_, s)| s.clone())
}

fn skip_reason_from_error(err: &GuidanceError) -> SkipReason {
    match err {
        GuidanceError::PathEscape => SkipReason::SymlinkEscape,
        GuidanceError::FileTooLarge { .. } => SkipReason::TooLarge,
        GuidanceError::InvalidUtf8 => SkipReason::InvalidUtf8,
        GuidanceError::InvalidFrontmatter { .. } => SkipReason::InvalidFrontmatter,
        _ => SkipReason::IoError,
    }
}

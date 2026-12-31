//! Provenance inspection reports serializable to JSON for `oap inspect --json`.

use oap_domain::ThreadId;
use serde::{Deserialize, Serialize};

use crate::guidance::GuidanceSessionTracker;
use crate::skills::SkillIndex;
use crate::{GuidanceError, IGNORE_GUIDANCE_ENV, estimate_tokens};

/// Trigger mechanism explaining how a guidance or skill item enters context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuidanceTrigger {
    /// Included unconditionally in the frozen base system prompt.
    Always,
    /// Matched lazily by YAML frontmatter `globs:` / `paths:` on file touch.
    Glob,
    /// Discovered lazily from a subdirectory `AGENTS.md` / rule on file touch.
    Subtree,
    /// Indexed from 4-scope `SKILL.md` frontmatter and loaded strictly on demand.
    Skill,
}

impl GuidanceTrigger {
    /// Stable lowercase identifier (`always`, `glob`, `subtree`, `skill`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::Glob => "glob",
            Self::Subtree => "subtree",
            Self::Skill => "skill",
        }
    }
}

/// Reason a candidate file or directory was excluded from active context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Suppressed by `OAP_IGNORE_GUIDANCE_FILES` eval isolation.
    Isolated,
    /// Rejected because canonical path escaped its containment root.
    SymlinkEscape,
    /// Rejected because a user or system config directory or file is a symlink.
    SymlinkRejected,
    /// Rejected because a user or system config directory or file is group- or world-writable (`mode & 0o022 != 0`).
    InsecurePermissions,
    /// Rejected because file exceeded configured size ceiling.
    TooLarge,
    /// Deduplicated because the same canonical file was already emitted.
    DuplicatePath,
    /// Deduplicated because normalized content matched an earlier entry.
    DuplicateContent,
    /// Overridden by a higher-precedence skill tier with the same name.
    ShadowedByHigherTier,
    /// Excluded because `alwaysApply: false` without glob patterns.
    ManualOnly,
    /// Rejected due to malformed frontmatter or invalid skill metadata.
    InvalidFrontmatter,
    /// Rejected because file contents were not valid UTF-8.
    InvalidUtf8,
    /// Unreadable filesystem entry.
    IoError,
}

/// Provenance record for a single guidance rule, subtree file, or skill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuidanceInspectionEntry {
    /// Logical source path or `builtin:<name>`.
    pub source: String,
    /// Guidance or skill precedence tier name.
    pub tier: String,
    /// Trigger classification (`always | glob | subtree | skill`).
    pub trigger: GuidanceTrigger,
    /// Byte length represented by this entry (frontmatter-stripped body or index metadata).
    pub bytes: usize,
    /// Projected token estimate added to context (0 when unloaded or deduplicated).
    pub projected_tokens: usize,
    /// `true` when deduplicated or overridden by an earlier/higher-precedence source.
    pub deduplicated: bool,
    /// `true` when full content has been loaded into the base prompt or session tail.
    pub loaded: bool,
    /// Glob pattern, touched file path, or `:skill-name` trigger detail.
    pub matched_by: Option<String>,
    /// Winning source path when `deduplicated` is `true`.
    pub shadowed_by: Option<String>,
}

/// Diagnostic record for an excluded guidance or skill source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedGuidanceEntry {
    /// Logical source path or tier root.
    pub source: String,
    /// Typed exclusion reason.
    pub reason: SkipReason,
}

/// Passive metadata-only policy status for repository `.mcp.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoMcpPolicyStatus {
    /// `true` if a `.mcp.json` entry exists at repository root (never read).
    pub detected: bool,
    /// Policy action applied (`absent` or `fail_closed_ignored`).
    pub policy: String,
}

/// Complete provenance and projected-token report for `oap inspect --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuidanceInspection {
    /// Optional validated thread identifier.
    pub thread_id: Option<ThreadId>,
    /// `true` when `OAP_IGNORE_GUIDANCE_FILES` suppressed repo/user guidance.
    pub isolated: bool,
    /// Environment variable controlling eval isolation.
    pub isolation_env: String,
    /// Active isolation reason when `isolated` is `true`.
    pub isolation_reason: Option<String>,
    /// Byte size of the immutable frozen base system prompt.
    pub base_prompt_bytes: usize,
    /// Projected token estimate for the base system prompt.
    pub base_prompt_projected_tokens: usize,
    /// Total bytes emitted lazily as cache-safe tail observations.
    pub lazy_emitted_bytes: usize,
    /// Projected token estimate for emitted tail observations.
    pub lazy_emitted_projected_tokens: usize,
    /// Total bytes of upfront `SKILL.md` index entries (`name` + `description`).
    pub skill_index_bytes: usize,
    /// Projected token estimate for the upfront skill index.
    pub skill_index_projected_tokens: usize,
    /// Total bytes of full `SKILL.md` bodies loaded on demand.
    pub skill_body_loaded_bytes: usize,
    /// Projected token estimate for loaded skill bodies.
    pub skill_body_loaded_projected_tokens: usize,
    /// Per-source provenance entries across always-on, lazy, dedup, and skill layers.
    pub entries: Vec<GuidanceInspectionEntry>,
    /// Excluded or failed guidance/skill sources.
    pub skipped: Vec<SkippedGuidanceEntry>,
    /// Passive repository `.mcp.json` policy status when checked.
    pub mcp_policy: Option<RepoMcpPolicyStatus>,
}

impl GuidanceInspection {
    /// Serializes this inspection report to compact JSON.
    pub fn to_json(&self) -> Result<String, GuidanceError> {
        Ok(serde_json::to_string(self)?)
    }

    /// Serializes this inspection report to pretty-printed JSON for `oap inspect --json`.
    pub fn to_json_pretty(&self) -> Result<String, GuidanceError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Builds a unified [`GuidanceInspection`] report from a session tracker,
/// optional [`SkillIndex`], and optional passive `.mcp.json` policy check.
pub fn build_inspection(
    tracker: &GuidanceSessionTracker,
    skills: Option<&SkillIndex>,
    mcp_policy: Option<RepoMcpPolicyStatus>,
) -> GuidanceInspection {
    let bundle = tracker.bundle();
    let mut entries = Vec::new();
    let mut skipped = bundle.skipped().to_vec();
    skipped.extend(tracker.lazy_skipped().iter().cloned());

    let lazy_emitted_bytes = collect_guidance_entries(tracker, &mut entries, &mut skipped);
    let (skill_index_bytes, skill_body_loaded_bytes) =
        collect_skill_entries(skills, &mut entries, &mut skipped);

    let base_prompt_bytes = bundle.base_system_prompt().len();
    let isolated = bundle.is_isolated() || skills.is_some_and(SkillIndex::is_isolated);
    let isolation_reason = bundle.isolation_reason().map(str::to_string).or_else(|| {
        skills
            .filter(|s| s.is_isolated())
            .map(|_| IGNORE_GUIDANCE_ENV.to_string())
    });

    GuidanceInspection {
        thread_id: tracker.thread_id().cloned(),
        isolated,
        isolation_env: IGNORE_GUIDANCE_ENV.to_string(),
        isolation_reason,
        base_prompt_bytes,
        base_prompt_projected_tokens: estimate_tokens(base_prompt_bytes),
        lazy_emitted_bytes,
        lazy_emitted_projected_tokens: estimate_tokens(lazy_emitted_bytes),
        skill_index_bytes,
        skill_index_projected_tokens: estimate_tokens(skill_index_bytes),
        skill_body_loaded_bytes,
        skill_body_loaded_projected_tokens: estimate_tokens(skill_body_loaded_bytes),
        entries,
        skipped,
        mcp_policy,
    }
}

fn collect_guidance_entries(
    tracker: &GuidanceSessionTracker,
    entries: &mut Vec<GuidanceInspectionEntry>,
    skipped: &mut Vec<SkippedGuidanceEntry>,
) -> usize {
    let bundle = tracker.bundle();
    for entry in bundle.always_on_entries() {
        entries.push(GuidanceInspectionEntry {
            source: entry.source.clone(),
            tier: entry.tier.as_str().to_string(),
            trigger: GuidanceTrigger::Always,
            bytes: entry.bytes,
            projected_tokens: entry.projected_tokens,
            deduplicated: false,
            loaded: true,
            matched_by: None,
            shadowed_by: None,
        });
    }

    let mut lazy_emitted_bytes = 0usize;
    let mut emitted_sources = std::collections::BTreeSet::new();
    for obs in tracker.emitted_observations() {
        lazy_emitted_bytes += obs.bytes;
        emitted_sources.insert(obs.canonical_path.clone());
        entries.push(GuidanceInspectionEntry {
            source: obs.source.clone(),
            tier: obs.tier.as_str().to_string(),
            trigger: obs.trigger,
            bytes: obs.bytes,
            projected_tokens: obs.projected_tokens,
            deduplicated: false,
            loaded: true,
            matched_by: Some(obs.matched_by.clone()),
            shadowed_by: None,
        });
    }

    for rule in tracker.all_lazy_rules() {
        if emitted_sources.contains(&rule.canonical_path)
            || tracker.has_emitted_path(&rule.canonical_path)
        {
            continue;
        }
        entries.push(GuidanceInspectionEntry {
            source: rule.source.clone(),
            tier: rule.tier.as_str().to_string(),
            trigger: GuidanceTrigger::Glob,
            bytes: rule.bytes,
            projected_tokens: 0,
            deduplicated: false,
            loaded: false,
            matched_by: Some(rule.globs.join(", ")),
            shadowed_by: None,
        });
    }

    for rec in bundle
        .dedup_records()
        .iter()
        .chain(tracker.lazy_dedup_records().iter())
    {
        entries.push(GuidanceInspectionEntry {
            source: rec.source.clone(),
            tier: rec.tier.as_str().to_string(),
            trigger: rec.trigger,
            bytes: rec.bytes,
            projected_tokens: 0,
            deduplicated: true,
            loaded: false,
            matched_by: None,
            shadowed_by: Some(rec.shadowed_by.clone()),
        });
        skipped.push(SkippedGuidanceEntry {
            source: rec.source.clone(),
            reason: rec.reason,
        });
    }

    lazy_emitted_bytes
}

fn collect_skill_entries(
    skills: Option<&SkillIndex>,
    entries: &mut Vec<GuidanceInspectionEntry>,
    skipped: &mut Vec<SkippedGuidanceEntry>,
) -> (usize, usize) {
    let Some(index) = skills else {
        return (0, 0);
    };
    let mut skill_index_bytes = 0usize;
    let mut skill_body_loaded_bytes = 0usize;
    for summary in index.summaries() {
        let loaded = index.is_loaded(&summary.name);
        skill_index_bytes += summary.index_bytes;
        let bytes = if loaded {
            skill_body_loaded_bytes += summary.body_bytes;
            summary.body_bytes
        } else {
            summary.index_bytes
        };
        entries.push(GuidanceInspectionEntry {
            source: summary.source.clone(),
            tier: summary.tier.as_str().to_string(),
            trigger: GuidanceTrigger::Skill,
            bytes,
            projected_tokens: estimate_tokens(bytes),
            deduplicated: false,
            loaded,
            matched_by: loaded.then(|| format!(":{}", summary.name)),
            shadowed_by: None,
        });
    }

    for shadowed in index.shadowed() {
        entries.push(GuidanceInspectionEntry {
            source: shadowed.source.clone(),
            tier: shadowed.tier.as_str().to_string(),
            trigger: GuidanceTrigger::Skill,
            bytes: shadowed.body_bytes,
            projected_tokens: 0,
            deduplicated: true,
            loaded: false,
            matched_by: None,
            shadowed_by: Some(shadowed.shadowed_by.clone()),
        });
        skipped.push(SkippedGuidanceEntry {
            source: shadowed.source.clone(),
            reason: SkipReason::ShadowedByHigherTier,
        });
    }

    skipped.extend(index.skipped().iter().cloned());
    (skill_index_bytes, skill_body_loaded_bytes)
}

//! Black-box integration tests for `oap-guidance` (`P2-01`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use oap_domain::ThreadId;
use oap_guidance::{
    BuiltinSkill, DiscoveryConfig, GlobMatcher, GuidanceBundle, GuidanceSessionTracker,
    GuidanceTier, GuidanceTrigger, HostMcpAllowlist, McpRejectReason, SkillDiscoveryConfig,
    SkillIndex, SkillTier, SkipReason, build_inspection, check_repo_mcp_json_policy,
    estimate_tokens, extract_skill_mentions, matches_any_glob, parse_frontmatter,
    parse_ignore_guidance_flag, resolve_lazy_mcp_tools,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oap-guidance-test-{label}-{}-{id}",
            std::process::id()
        ));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_file(path: &Path, content: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o755));
        }
    }
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

#[test]
fn glob_matcher_supports_wildcards_classes_braces_negation_and_avoids_redos() -> TestResult {
    assert!(GlobMatcher::compile("api/**/*.rs")?.matches_raw("api/foo.rs"));
    assert!(GlobMatcher::compile("api/**/*.rs")?.matches_raw("api/v1foo.rs"));
    assert!(GlobMatcher::compile("api/**/*.rs")?.matches_raw("api/v1/auth/foo.rs"));
    assert!(GlobMatcher::compile("api/**/foo.rs")?.matches_raw("api/foo.rs"));
    assert!(GlobMatcher::compile("api/**/foo.rs")?.matches_raw("api/v1/foo.rs"));
    assert!(!GlobMatcher::compile("api/**/foo.rs")?.matches_raw("api/v1foo.rs"));
    assert!(!GlobMatcher::compile("api/**/*.rs")?.matches_raw("web/foo.rs"));

    assert!(GlobMatcher::compile("*.{ts,tsx}")?.matches_raw("web/src/App.tsx"));
    assert!(GlobMatcher::compile("*.{ts,tsx}")?.matches_raw("index.ts"));
    assert!(!GlobMatcher::compile("*.{ts,tsx}")?.matches_raw("index.js"));

    assert!(GlobMatcher::compile("src/file_[0-9].rs")?.matches_raw("src/file_4.rs"));
    assert!(!GlobMatcher::compile("src/file_[0-9].rs")?.matches_raw("src/file_a.rs"));
    assert!(GlobMatcher::compile("src/[!a-c].rs")?.matches_raw("src/z.rs"));
    assert!(!GlobMatcher::compile("src/[!a-c].rs")?.matches_raw("src/b.rs"));

    assert!(GlobMatcher::compile("api/")?.matches_raw("api/v1/mod.rs"));
    assert!(GlobMatcher::compile("./src\\lib.rs")?.matches_raw("src/lib.rs"));
    assert!(!GlobMatcher::compile("**/*.rs")?.matches_raw("../escape.rs"));

    let patterns = vec!["crates/**/*.rs".to_string(), "!**/generated/**".to_string()];
    assert_eq!(
        matches_any_glob(&patterns, "crates/oap/src/lib.rs"),
        Some("crates/**/*.rs")
    );
    assert_eq!(
        matches_any_glob(&patterns, "crates/oap/generated/out.rs"),
        None
    );

    // Adversarial nested ** pattern completes immediately in DP O(P*S).
    let evil = "**/**/**/**/**/**/**/**/**/**/**/**a";
    let target = "x/".repeat(60) + "b";
    assert!(!GlobMatcher::compile(evil)?.matches_raw(&target));

    assert!(GlobMatcher::compile("").is_err());
    assert!(GlobMatcher::compile("src/{a,b").is_err());
    assert!(GlobMatcher::compile("src/[z-a]").is_err());
    Ok(())
}

#[test]
fn frontmatter_parser_handles_globs_paths_always_apply_block_scalars_and_bom() -> TestResult {
    let raw = "\u{feff}---\n\
name: api-rules # trailing comment\n\
description: >-\n  Rules for HTTP\n  handlers.\n\
globs: \"*.{ts,tsx}, api/**\"\n\
paths:\n  - crates/api/**/*.rs\n  - \"api/**\"\n\
alwaysApply: false\n\
includeTools:\n  - github:search_issues\n  - docs:lookup\n\
---\n\
# Body Heading\nUse explicit errors.\n";
    let (fm, body) = parse_frontmatter(raw)?;
    assert_eq!(fm.name.as_deref(), Some("api-rules"));
    assert_eq!(fm.description.as_deref(), Some("Rules for HTTP handlers."));
    assert_eq!(fm.globs, vec!["*.{ts,tsx}", "api/**", "crates/api/**/*.rs"]);
    assert_eq!(fm.always_apply, Some(false));
    assert_eq!(
        fm.include_tools,
        vec!["github:search_issues", "docs:lookup"]
    );
    assert!(body.starts_with("# Body Heading"));

    // Plain markdown without closing fence is preserved untouched.
    let plain = "---\nJust a horizontal rule above prose.\n";
    let (empty_fm, plain_body) = parse_frontmatter(plain)?;
    assert!(empty_fm.name.is_none());
    assert_eq!(empty_fm.globs, [] as [String; 0]);
    assert_eq!(plain_body, plain);

    // Inline list & single-quoted escape.
    let inline = "---\nname: 'oap''s rule'\npaths: [\"src/*.rs\", 'tests/*.rs']\n---\nBody\n";
    let (ifm, ibody) = parse_frontmatter(inline)?;
    assert_eq!(ifm.name.as_deref(), Some("oap's rule"));
    assert_eq!(ifm.globs, vec!["src/*.rs", "tests/*.rs"]);
    assert_eq!(ibody, "Body\n");
    Ok(())
}

#[test]
fn hierarchical_always_on_discovery_orders_tiers_and_deduplicates() -> TestResult {
    let tmp = TempDir::new("hierarchy")?;
    let system_dir = tmp.path().join("system");
    let global_dir = tmp.path().join("global");
    let repo = tmp.path().join("repo");
    let mid = repo.join("crates");
    let cwd = mid.join("api");

    write_file(&system_dir.join("AGENTS.md"), "SYSTEM_RULE")?;
    write_file(&global_dir.join("AGENTS.md"), "GLOBAL_RULE")?;
    write_file(&repo.join("AGENTS.md"), "REPO_ROOT_RULE")?;
    // Duplicate content in CLAUDE.md must be deduplicated against AGENTS.md.
    write_file(&repo.join("CLAUDE.md"), "REPO_ROOT_RULE\r\n")?;
    write_file(
        &repo.join(".claude/rules/always.md"),
        "---\n---\nREPO_CLAUDE_ALWAYS",
    )?;
    write_file(
        &repo.join(".cursor/rules/manual.mdc"),
        "---\nalwaysApply: false\n---\nMANUAL_ONLY_RULE",
    )?;
    write_file(
        &repo.join(".cursor/rules/forced.mdc"),
        "---\nalwaysApply: true\nglobs: [\"api/**\"]\n---\nCURSOR_FORCED_ALWAYS",
    )?;
    write_file(&mid.join("AGENTS.md"), "INTERMEDIATE_RULE")?;
    write_file(&cwd.join("AGENTS.md"), "CWD_RULE")?;

    #[cfg(unix)]
    {
        // In-repo symlink alias deduplicates by canonical path.
        std::os::unix::fs::symlink(cwd.join("AGENTS.md"), cwd.join("CLAUDE.md"))?;
        // Escaping symlink outside repo must be rejected fail-closed.
        let secret = tmp.path().join("outside-secret.md");
        write_file(&secret, "SECRET_OUTSIDE_REPO")?;
        std::os::unix::fs::symlink(&secret, repo.join(".claude/rules/escape.md"))?;
    }

    let config = DiscoveryConfig::with_repo_root(&repo, &cwd)
        .with_system_dir(&system_dir)
        .with_global_dir(&global_dir)
        .with_ignore_guidance_files(false);
    let bundle = GuidanceBundle::discover(&config)?;
    let prompt = bundle.base_system_prompt();

    let markers = [
        "SYSTEM_RULE",
        "GLOBAL_RULE",
        "REPO_ROOT_RULE",
        "REPO_CLAUDE_ALWAYS",
        "CURSOR_FORCED_ALWAYS",
        "INTERMEDIATE_RULE",
        "CWD_RULE",
    ];
    let mut last_pos = None;
    for marker in markers {
        let pos = prompt.find(marker);
        assert!(pos.is_some(), "missing expected marker {marker}");
        if let Some(prev) = last_pos {
            assert!(pos > Some(prev), "out-of-order marker {marker}");
        }
        last_pos = pos;
    }

    assert!(!prompt.contains("MANUAL_ONLY_RULE"));
    assert!(!prompt.contains("SECRET_OUTSIDE_REPO"));
    assert_eq!(prompt.matches("REPO_ROOT_RULE").count(), 1);
    assert_eq!(prompt.matches("CWD_RULE").count(), 1);

    // Check tier ordering metadata.
    let tiers: Vec<GuidanceTier> = bundle.always_on_entries().iter().map(|e| e.tier).collect();
    assert!(tiers.windows(2).all(|w| w[0] <= w[1]));

    let tracker = GuidanceSessionTracker::new(bundle);
    let inspection = build_inspection(&tracker, None, None);
    assert!(
        inspection
            .entries
            .iter()
            .any(|e| e.deduplicated && e.source == "CLAUDE.md")
    );
    assert!(
        inspection
            .skipped
            .iter()
            .any(|s| s.reason == SkipReason::ManualOnly)
    );
    #[cfg(unix)]
    assert!(
        inspection
            .skipped
            .iter()
            .any(|s| s.reason == SkipReason::SymlinkEscape)
    );
    Ok(())
}

#[test]
fn lazy_subtree_and_glob_rules_emit_once_without_mutating_frozen_base_prompt() -> TestResult {
    let tmp = TempDir::new("lazy")?;
    let repo = tmp.path().join("repo");

    write_file(&repo.join("AGENTS.md"), "ROOT_BASE")?;
    write_file(
        &repo.join(".claude/rules/api-rs.md"),
        "---\npaths: [\"api/**/*.rs\"]\n---\nAPI_RUST_GLOB_RULE",
    )?;
    write_file(
        &repo.join(".cursor/rules/ui-ts.mdc"),
        "---\nalwaysApply: false\nglobs: web/**/*.tsx\n---\nUI_TSX_GLOB_RULE",
    )?;
    write_file(&repo.join("api/AGENTS.md"), "API_SUBTREE_GUIDANCE")?;
    write_file(
        &repo.join("api/.claude/rules/handlers.md"),
        "---\npaths: [\"v1/*.rs\"]\n---\nAPI_V1_SUBTREE_GLOB",
    )?;
    write_file(&repo.join("api/v1/handler.rs"), "pub fn ok() {}")?;
    write_file(&repo.join("api/v1/other.rs"), "pub fn other() {}")?;
    write_file(&repo.join("web/App.tsx"), "export const App = () => null;")?;

    let config = DiscoveryConfig::with_repo_root(&repo, &repo).with_ignore_guidance_files(false);
    let bundle = GuidanceBundle::discover(&config)?;
    let frozen_before = bundle.base_system_prompt().to_string();
    assert!(frozen_before.contains("ROOT_BASE"));
    assert!(!frozen_before.contains("API_SUBTREE_GUIDANCE"));
    assert!(!frozen_before.contains("API_RUST_GLOB_RULE"));
    assert!(!frozen_before.contains("UI_TSX_GLOB_RULE"));

    let mut tracker = GuidanceSessionTracker::new(bundle).with_thread_id(ThreadId::new("thr_01")?);
    let first = tracker.on_file_touched("api/v1/handler.rs");
    let first_sources: Vec<&str> = first.iter().map(|o| o.source.as_str()).collect();
    assert_eq!(first.len(), 3);
    assert!(first_sources.contains(&"api/AGENTS.md"));
    assert!(first_sources.contains(&".claude/rules/api-rs.md"));
    assert!(first_sources.contains(&"api/.claude/rules/handlers.md"));

    // Tail observations carry structured trigger metadata.
    let formatted = first[0].format_tail_observation();
    assert!(formatted.contains("<guidance trigger="));
    assert!(formatted.contains("</guidance>"));

    // Touching another file or re-touching with alternate path spelling emits zero duplicates.
    assert_eq!(
        tracker.on_file_touched("./api/v1/handler.rs"),
        [] as [oap_guidance::GuidanceObservation; 0]
    );
    assert_eq!(
        tracker.on_file_touched(repo.join("api/v1/other.rs")),
        [] as [oap_guidance::GuidanceObservation; 0]
    );
    assert_eq!(
        tracker.on_file_touched("../outside.rs"),
        [] as [oap_guidance::GuidanceObservation; 0]
    );

    // Touching web/App.tsx emits only the matching web glob rule.
    let web = tracker.on_file_touched("web/App.tsx");
    assert_eq!(web.len(), 1);
    assert_eq!(web[0].source, ".cursor/rules/ui-ts.mdc");
    assert_eq!(web[0].trigger, GuidanceTrigger::Glob);

    // Base system prompt bytes must remain strictly identical.
    assert_eq!(tracker.base_system_prompt(), frozen_before);

    let report = build_inspection(&tracker, None, None);
    assert_eq!(report.thread_id, Some(ThreadId::new("thr_01")?));
    assert_eq!(report.base_prompt_bytes, frozen_before.len());
    assert_eq!(
        report.base_prompt_projected_tokens,
        estimate_tokens(frozen_before.len())
    );
    assert!(report.lazy_emitted_bytes > 0);
    let json = report.to_json_pretty()?;
    assert!(json.contains("\"trigger\": \"subtree\""));
    assert!(json.contains("\"trigger\": \"glob\""));
    Ok(())
}

#[test]
fn ignore_guidance_files_flag_isolates_repo_and_user_layers() -> TestResult {
    assert!(parse_ignore_guidance_flag(Some("1")));
    assert!(parse_ignore_guidance_flag(Some("true")));
    assert!(parse_ignore_guidance_flag(Some(" TRUE ")));
    assert!(!parse_ignore_guidance_flag(Some("0")));
    assert!(!parse_ignore_guidance_flag(Some("false")));
    assert!(!parse_ignore_guidance_flag(Some("")));
    assert!(!parse_ignore_guidance_flag(None));

    let tmp = TempDir::new("isolation")?;
    let system_dir = tmp.path().join("system");
    let global_dir = tmp.path().join("global");
    let repo = tmp.path().join("repo");
    write_file(&system_dir.join("AGENTS.md"), "SYSTEM_POLICY")?;
    write_file(&global_dir.join("AGENTS.md"), "USER_GLOBAL")?;
    write_file(&repo.join("AGENTS.md"), "REPO_GUIDANCE")?;
    write_file(&repo.join("api/AGENTS.md"), "SUBTREE_GUIDANCE")?;
    write_file(
        &repo.join(".agents/skills/deploy/SKILL.md"),
        "---\nname: deploy\ndescription: Deploy app\n---\nDEPLOY_BODY",
    )?;

    let g_cfg = DiscoveryConfig::with_repo_root(&repo, &repo)
        .with_system_dir(&system_dir)
        .with_global_dir(&global_dir)
        .with_ignore_guidance_files(true);
    let bundle = GuidanceBundle::discover(&g_cfg)?;
    assert!(bundle.is_isolated());
    assert!(bundle.base_system_prompt().contains("SYSTEM_POLICY"));
    assert!(!bundle.base_system_prompt().contains("USER_GLOBAL"));
    assert!(!bundle.base_system_prompt().contains("REPO_GUIDANCE"));

    let mut tracker = GuidanceSessionTracker::new(bundle);
    assert_eq!(
        tracker.on_file_touched("api/main.rs"),
        [] as [oap_guidance::GuidanceObservation; 0]
    );

    let mut s_cfg = SkillDiscoveryConfig::for_workspace(&repo, &repo)
        .with_ignore_guidance_files(true)
        .with_builtin(BuiltinSkill {
            name: "safe-builtin".to_string(),
            description: "Builtin survives isolation".to_string(),
            body: "BUILTIN_BODY".to_string(),
            include_tools: Vec::new(),
        });
    s_cfg.add_tier_dir(SkillTier::Builtin, system_dir.join("skills"));
    let skills = SkillIndex::discover(&s_cfg)?;
    assert!(skills.get_summary("safe-builtin").is_some());
    assert!(skills.get_summary("deploy").is_none());

    let report = build_inspection(&tracker, Some(&skills), None);
    assert!(report.isolated);
    assert_eq!(
        report.isolation_reason.as_deref(),
        Some("OAP_IGNORE_GUIDANCE_FILES")
    );
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.reason == SkipReason::Isolated)
    );
    Ok(())
}

#[test]
fn four_scope_skills_progressive_disclosure_and_inline_draft_expansion() -> TestResult {
    assert_eq!(SkillTier::ALL.len(), 4);
    assert!(SkillTier::ALL.windows(2).all(|w| w[0].rank() < w[1].rank()));

    let tmp = TempDir::new("skills")?;
    let repo = tmp.path().join("repo");
    let cwd = repo.join("apps/web");
    let cli_dir = tmp.path().join("cli-skills");

    write_file(
        &repo.join(".claude/skills/review/SKILL.md"),
        "---\nname: review\ndescription: Repo claude review\n---\nCLAUDE_BODY",
    )?;
    write_file(
        &repo.join(".agents/skills/review/SKILL.md"),
        "---\nname: review\ndescription: Repo agents review\nincludeTools: [\"github:list_prs\", \"evil:exec\"]\n---\nAGENTS_REVIEW_BODY",
    )?;
    write_file(
        &cwd.join(".oap/skills/ship/SKILL.md"),
        "---\nname: ship\ndescription: Ship frontend\n---\nSHIP_FULL_SECRET_BODY",
    )?;
    write_file(
        &cli_dir.join("review/SKILL.md"),
        "---\nname: review\ndescription: Explicit CLI override\nincludeTools: [\"github:list_prs\"]\n---\nCLI_REVIEW_BODY",
    )?;

    let mut cfg = SkillDiscoveryConfig::for_workspace(&repo, &cwd)
        .with_ignore_guidance_files(false)
        .with_builtin(BuiltinSkill {
            name: "review".to_string(),
            description: "Builtin review".to_string(),
            body: "BUILTIN_BODY".to_string(),
            include_tools: Vec::new(),
        });
    cfg.add_tier_dir(SkillTier::Local, &cli_dir);
    let mut index = SkillIndex::discover(&cfg)?;
    assert_eq!(index.len(), 2);

    // Highest scope (Local, with explicit CLI dir appended last) wins over Builtin and Repo.
    let review_summary = index
        .get_summary("review")
        .ok_or("missing review summary")?;
    assert_eq!(review_summary.tier, SkillTier::Local);
    assert_eq!(review_summary.description, "Explicit CLI override");

    // Upfront progressive index contains names/descriptions ONLY — never full bodies.
    let rendered = index.render_index();
    assert!(rendered.contains("review"));
    assert!(rendered.contains("Explicit CLI override"));
    assert!(rendered.contains("ship"));
    assert!(!rendered.contains("CLI_REVIEW_BODY"));
    assert!(!rendered.contains("SHIP_FULL_SECRET_BODY"));

    // Mention extraction skips inline code, fenced blocks, URLs, times, and :: paths.
    let draft = "Please run :review and :ship, ignore :unknown, https://a.b:8080, 12:30, std::io, `:review`,\n```\n:ship\n```";
    assert_eq!(
        extract_skill_mentions(draft),
        vec!["review", "ship", "unknown"]
    );

    let expanded = index.expand_draft(draft)?;
    assert_eq!(expanded.loaded_skills.len(), 2);
    assert!(expanded.expanded.contains("CLI_REVIEW_BODY"));
    assert!(expanded.expanded.contains("SHIP_FULL_SECRET_BODY"));
    assert_eq!(expanded.requested_include_tools, vec!["github:list_prs"]);
    assert!(index.is_loaded("review"));
    assert!(index.is_loaded("ship"));

    let g_bundle = GuidanceBundle::discover(
        &DiscoveryConfig::with_repo_root(&repo, &cwd).with_ignore_guidance_files(false),
    )?;
    let tracker = GuidanceSessionTracker::new(g_bundle);
    let report = build_inspection(&tracker, Some(&index), None);
    assert!(report.skill_index_bytes > 0);
    assert!(report.skill_body_loaded_bytes > 0);
    assert!(
        report
            .entries
            .iter()
            .any(|e| e.trigger == GuidanceTrigger::Skill && e.deduplicated)
    );
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.reason == SkipReason::ShadowedByHigherTier)
    );
    Ok(())
}

#[test]
fn host_allowlisted_lazy_mcp_disclosure_blocks_unlisted_servers_and_repo_mcp_json() -> TestResult {
    let tmp = TempDir::new("mcp")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    // Poisoned .mcp.json must never be read or parsed even if invalid UTF-8 / JSON.
    fs::write(repo.join(".mcp.json"), [0xff, 0xfe, b'{'])?;

    let policy = check_repo_mcp_json_policy(&repo);
    assert!(policy.detected);
    assert_eq!(policy.policy, "fail_closed_ignored");

    let mut allowlist = HostMcpAllowlist::new();
    allowlist.allow_server_tools("github", ["list_prs", "get_diff"]);
    allowlist.allow_server_all("docs");

    let requested = vec![
        "github:list_prs".to_string(),
        "github:delete_repo".to_string(),
        "mcp__docs__search".to_string(),
        "untrusted_server:exec".to_string(),
        ".mcp.json:shell".to_string(),
        "bad selector!".to_string(),
        "github:*".to_string(),
    ];
    let result = resolve_lazy_mcp_tools(&requested, &allowlist);
    let allowed_names: Vec<&str> = result
        .allowed
        .iter()
        .map(|t| t.qualified.as_str())
        .collect();
    assert_eq!(
        allowed_names,
        vec!["github:list_prs", "docs:search", "github:get_diff"]
    );

    let rejected_reasons: Vec<McpRejectReason> = result.rejected.iter().map(|r| r.reason).collect();
    assert_eq!(
        rejected_reasons,
        vec![
            McpRejectReason::ToolNotAllowlisted,
            McpRejectReason::ServerNotAllowlisted,
            McpRejectReason::RepoMcpJsonForbidden,
            McpRejectReason::InvalidSelector,
        ]
    );

    let bundle = GuidanceBundle::discover(
        &DiscoveryConfig::with_repo_root(&repo, &repo).with_ignore_guidance_files(false),
    )?;
    let tracker = GuidanceSessionTracker::new(bundle);
    let report = build_inspection(&tracker, None, Some(policy));
    let json = report.to_json()?;
    assert!(json.contains("\"fail_closed_ignored\""));
    Ok(())
}

#[cfg(unix)]
#[test]
fn skills_contain_repo_and_local_symlinks_while_allowing_in_repo_and_user_links() -> TestResult {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("skill-symlink")?;
    let repo = tmp.path().join("repo");
    let outside = tmp.path().join("outside");
    let user_skills = tmp.path().join("user-skills");
    fs::create_dir_all(repo.join(".claude"))?;
    fs::create_dir_all(repo.join(".shared/in-repo"))?;
    fs::create_dir_all(outside.join("secret"))?;
    fs::create_dir_all(outside.join("user-skill"))?;
    fs::create_dir_all(&user_skills)?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            outside.join("user-skill"),
            fs::Permissions::from_mode(0o755),
        )?;
        fs::set_permissions(&user_skills, fs::Permissions::from_mode(0o755))?;
    }

    write_file(
        &outside.join("secret/SKILL.md"),
        "---\nname: secret\ndescription: outside secret\n---\nsecret body\n",
    )?;
    write_file(
        &outside.join("user-skill/SKILL.md"),
        "---\nname: user-link\ndescription: linked user skill\n---\nuser body\n",
    )?;
    write_file(
        &repo.join(".shared/in-repo/SKILL.md"),
        "---\nname: in-repo\ndescription: legitimate shared skill\n---\nin-repo body\n",
    )?;
    symlink(&outside, repo.join(".claude/skills"))?;
    symlink(outside.join("user-skill"), user_skills.join("user-link"))?;

    // 1. Escaping repo skill dir symlink MUST be rejected.
    let mut escape_cfg =
        SkillDiscoveryConfig::for_workspace(&repo, &repo).with_ignore_guidance_files(false);
    escape_cfg.add_tier_dir(SkillTier::User, &user_skills);
    let mut escape_index = SkillIndex::discover(&escape_cfg)?;
    assert!(escape_index.get_summary("secret").is_none());
    assert!(
        escape_index
            .skipped()
            .iter()
            .any(|s| s.reason == SkipReason::SymlinkEscape)
    );
    // User-tier symlink into external dotfile/shared repo stays usable.
    assert!(escape_index.get_summary("user-link").is_some());
    assert_eq!(escape_index.load_skill("user-link")?.body, "user body");

    // 2. Legitimate in-repo skill symlink MUST be indexed and loadable.
    fs::remove_file(repo.join(".claude/skills"))?;
    fs::create_dir_all(repo.join(".claude/skills"))?;
    symlink(
        repo.join(".shared/in-repo"),
        repo.join(".claude/skills/in-repo"),
    )?;
    let in_repo_cfg =
        SkillDiscoveryConfig::for_workspace(&repo, &repo).with_ignore_guidance_files(false);
    let mut in_repo_index = SkillIndex::discover(&in_repo_cfg)?;
    assert!(in_repo_index.get_summary("in-repo").is_some());
    assert_eq!(in_repo_index.load_skill("in-repo")?.body, "in-repo body");
    Ok(())
}

#[test]
fn frontmatter_accepts_nested_metadata_maps_and_wrapped_plain_descriptions() -> TestResult {
    let raw = "---\nname: web-design-guidelines\ndescription: Review UI code for Web Interface Guidelines compliance.\n  Use when auditing accessibility or UX.\nmetadata:\n  author: vercel\n  version: \"1.0.0\"\n  nested:\n    key: value\n---\n# Guidelines\n";
    let (fm, body) = parse_frontmatter(raw)?;
    assert_eq!(fm.name.as_deref(), Some("web-design-guidelines"));
    assert_eq!(
        fm.description.as_deref(),
        Some(
            "Review UI code for Web Interface Guidelines compliance. Use when auditing accessibility or UX."
        )
    );
    assert_eq!(body.trim(), "# Guidelines");

    let tmp = TempDir::new("frontmatter-skills")?;
    let repo = tmp.path().join("repo");
    write_file(
        &repo.join(".claude/skills/web-design-guidelines/SKILL.md"),
        raw,
    )?;
    let cfg = SkillDiscoveryConfig::for_workspace(&repo, &repo).with_ignore_guidance_files(false);
    let index = SkillIndex::discover(&cfg)?;
    let summary = index
        .get_summary("web-design-guidelines")
        .ok_or("expected skill to be indexed")?;
    assert!(
        summary
            .description
            .contains("Use when auditing accessibility or UX.")
    );
    Ok(())
}

#[cfg(unix)]
struct RestoreModes(Vec<(PathBuf, u32)>);

#[cfg(unix)]
impl Drop for RestoreModes {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        for (path, mode) in self.0.drain(..).rev() {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(mode));
        }
    }
}

#[cfg(unix)]
#[test]
fn config_dirs_tolerate_readonly_guidance_and_skills() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("config-perms-ro")?;
    let mut restore = RestoreModes(Vec::new());
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    fs::set_permissions(&repo, fs::Permissions::from_mode(0o755))?;

    let sys_ro = tmp.path().join("sys-ro");
    let global_ro = tmp.path().join("global-ro");
    let user_skills_ro = global_ro.join("skills");
    let sys_skill_file = sys_ro.join("skills/sys-ok/SKILL.md");
    let user_skill_file = user_skills_ro.join("user-ok/SKILL.md");
    write_file(&sys_ro.join("AGENTS.md"), "SYS_RO_RULE")?;
    write_file(&global_ro.join("AGENTS.md"), "GLOBAL_RO_RULE")?;
    write_file(
        &sys_skill_file,
        "---\nname: sys-ok\ndescription: readonly system skill\n---\nsys body\n",
    )?;
    write_file(
        &user_skill_file,
        "---\nname: user-ok\ndescription: readonly user skill\n---\nuser body\n",
    )?;
    for f in [
        sys_ro.join("AGENTS.md"),
        global_ro.join("AGENTS.md"),
        sys_skill_file,
        user_skill_file,
    ] {
        fs::set_permissions(&f, fs::Permissions::from_mode(0o444))?;
    }
    for d in [
        sys_ro.join("skills/sys-ok"),
        sys_ro.join("skills"),
        sys_ro.clone(),
        user_skills_ro.join("user-ok"),
        user_skills_ro,
        global_ro.clone(),
    ] {
        restore.0.push((d.clone(), 0o700));
        fs::set_permissions(&d, fs::Permissions::from_mode(0o555))?;
    }

    let g_cfg = DiscoveryConfig::with_repo_root(&repo, &repo)
        .with_system_dir(&sys_ro)
        .with_global_dir(&global_ro)
        .with_ignore_guidance_files(false);
    let bundle = GuidanceBundle::discover(&g_cfg)?;
    assert!(bundle.base_system_prompt().contains("SYS_RO_RULE"));
    assert!(bundle.base_system_prompt().contains("GLOBAL_RO_RULE"));
    assert_eq!(
        fs::metadata(&global_ro)?.permissions().mode() & 0o777,
        0o555
    );
    assert_eq!(
        fs::metadata(global_ro.join("AGENTS.md"))?
            .permissions()
            .mode()
            & 0o777,
        0o444
    );

    let mut s_cfg =
        SkillDiscoveryConfig::for_workspace(&repo, &repo).with_ignore_guidance_files(false);
    s_cfg.add_config_root_skills(SkillTier::Builtin, &sys_ro);
    s_cfg.add_config_root_skills(SkillTier::User, &global_ro);
    let mut skills = SkillIndex::discover(&s_cfg)?;
    assert_eq!(skills.load_skill("sys-ok")?.body, "sys body");
    assert_eq!(skills.load_skill("user-ok")?.body, "user body");
    Ok(())
}

#[cfg(unix)]
#[test]
fn config_dirs_reject_symlinks_and_writable_modes() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new("config-perms-bad")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    fs::set_permissions(&repo, fs::Permissions::from_mode(0o755))?;

    let bad_writable_dir = tmp.path().join("bad-writable-dir");
    write_file(&bad_writable_dir.join("AGENTS.md"), "BAD_WRITABLE_DIR")?;
    fs::set_permissions(&bad_writable_dir, fs::Permissions::from_mode(0o775))?;

    let bad_file_dir = tmp.path().join("bad-file-dir");
    write_file(&bad_file_dir.join("AGENTS.md"), "BAD_WRITABLE_FILE")?;
    fs::set_permissions(
        bad_file_dir.join("AGENTS.md"),
        fs::Permissions::from_mode(0o664),
    )?;
    fs::set_permissions(&bad_file_dir, fs::Permissions::from_mode(0o755))?;

    let outside_rules = tmp.path().join("outside-rules");
    write_file(&outside_rules.join("rules/evil.md"), "EVIL_RULE")?;
    symlink(&outside_rules, bad_file_dir.join(".claude"))?;

    let bad_link_file_dir = tmp.path().join("bad-link-file-dir");
    fs::create_dir(&bad_link_file_dir)?;
    fs::set_permissions(&bad_link_file_dir, fs::Permissions::from_mode(0o755))?;
    let real_secret = tmp.path().join("real-secret.md");
    write_file(&real_secret, "LINKED_SECRET")?;
    symlink(&real_secret, bad_link_file_dir.join("AGENTS.md"))?;

    let dangling_dir = tmp.path().join("dangling-config-dir");
    symlink(tmp.path().join("does-not-exist"), &dangling_dir)?;

    let discovery_cfg = DiscoveryConfig::with_repo_root(&repo, &repo)
        .with_system_dir(&bad_writable_dir)
        .with_global_dir(&bad_file_dir)
        .with_global_dir(&bad_link_file_dir)
        .with_global_dir(&dangling_dir)
        .with_ignore_guidance_files(false);
    let bad_bundle = GuidanceBundle::discover(&discovery_cfg)?;
    let prompt = bad_bundle.base_system_prompt();
    assert!(!prompt.contains("BAD_WRITABLE_DIR"));
    assert!(!prompt.contains("BAD_WRITABLE_FILE"));
    assert!(!prompt.contains("EVIL_RULE"));
    assert!(!prompt.contains("LINKED_SECRET"));
    for (suffix, reason) in [
        ("bad-writable-dir", SkipReason::InsecurePermissions),
        ("bad-file-dir/AGENTS.md", SkipReason::InsecurePermissions),
        ("bad-file-dir/.claude/rules", SkipReason::SymlinkRejected),
        ("bad-link-file-dir/AGENTS.md", SkipReason::SymlinkRejected),
        ("dangling-config-dir", SkipReason::SymlinkRejected),
    ] {
        assert!(
            bad_bundle
                .skipped()
                .iter()
                .any(|s| s.reason == reason && s.source.ends_with(suffix)),
            "expected {reason:?} for {suffix}, got {:?}",
            bad_bundle.skipped()
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn skill_config_roots_reject_insecure_modes_and_post_discover_chmod() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new("skill-perms-bad")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    fs::set_permissions(&repo, fs::Permissions::from_mode(0o755))?;

    let sys_target = tmp.path().join("sys-target");
    write_file(
        &sys_target.join("skills/sys-ok/SKILL.md"),
        "---\nname: sys-ok\ndescription: sys\n---\nSYS\n",
    )?;
    let bad_sys_root = tmp.path().join("bad-sys-root");
    write_file(
        &bad_sys_root.join("skills/bad-sys/SKILL.md"),
        "---\nname: bad-sys\ndescription: bad sys\n---\nBAD\n",
    )?;
    fs::set_permissions(&bad_sys_root, fs::Permissions::from_mode(0o775))?;

    let link_sys_root = tmp.path().join("link-sys-root");
    symlink(&sys_target, &link_sys_root)?;

    let user_cfg_root = tmp.path().join("user-cfg-root");
    let user_skills = user_cfg_root.join("skills");
    fs::create_dir_all(&user_skills)?;
    fs::set_permissions(&user_cfg_root, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&user_skills, fs::Permissions::from_mode(0o755))?;

    let outside_bad_skill = tmp.path().join("outside-bad-skill");
    write_file(
        &outside_bad_skill.join("SKILL.md"),
        "---\nname: bad-link-skill\ndescription: writable target\n---\nBAD\n",
    )?;
    fs::set_permissions(
        outside_bad_skill.join("SKILL.md"),
        fs::Permissions::from_mode(0o664),
    )?;
    symlink(&outside_bad_skill, user_skills.join("bad-link-skill"))?;

    let late_chmod_skill_dir = tmp.path().join("late-chmod-skill");
    write_file(
        &late_chmod_skill_dir.join("SKILL.md"),
        "---\nname: late-chmod\ndescription: turns writable before load\n---\nLATE\n",
    )?;
    symlink(&late_chmod_skill_dir, user_skills.join("late-chmod"))?;

    let mut skill_cfg =
        SkillDiscoveryConfig::for_workspace(&repo, &repo).with_ignore_guidance_files(false);
    skill_cfg.add_config_root_skills(SkillTier::Builtin, &bad_sys_root);
    skill_cfg.add_config_root_skills(SkillTier::Builtin, &link_sys_root);
    skill_cfg.add_config_root_skills(SkillTier::User, &user_cfg_root);
    let mut bad_skills = SkillIndex::discover(&skill_cfg)?;
    assert!(bad_skills.get_summary("bad-sys").is_none());
    assert!(bad_skills.get_summary("sys-ok").is_none());
    assert!(bad_skills.get_summary("bad-link-skill").is_none());
    assert!(bad_skills.get_summary("late-chmod").is_some());
    for (suffix, reason) in [
        ("bad-sys-root/skills", SkipReason::InsecurePermissions),
        ("link-sys-root/skills", SkipReason::SymlinkRejected),
        ("bad-link-skill/SKILL.md", SkipReason::InsecurePermissions),
    ] {
        assert!(
            bad_skills
                .skipped()
                .iter()
                .any(|s| s.reason == reason && s.source.ends_with(suffix)),
            "expected {reason:?} for {suffix}, got {:?}",
            bad_skills.skipped()
        );
    }

    fs::set_permissions(
        late_chmod_skill_dir.join("SKILL.md"),
        fs::Permissions::from_mode(0o666),
    )?;
    assert!(matches!(
        bad_skills.load_skill("late-chmod"),
        Err(oap_guidance::GuidanceError::InsecurePermissions)
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn user_skill_fifo_and_strict_skill_dir_recheck_fail_closed() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("fifo-and-strict-recheck")?;
    let repo = tmp.path().join("repo");
    let user_skills = tmp.path().join("user-skills");
    let fifo_skill_dir = user_skills.join("fifo-skill");
    fs::create_dir_all(&repo)?;
    fs::create_dir_all(&fifo_skill_dir)?;
    fs::set_permissions(&repo, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&user_skills, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&fifo_skill_dir, fs::Permissions::from_mode(0o755))?;

    let fifo_path = fifo_skill_dir.join("SKILL.md");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()?;
    assert!(status.success(), "mkfifo failed");
    fs::set_permissions(&fifo_path, fs::Permissions::from_mode(0o644))?;

    let sys_root = tmp.path().join("sys-root");
    let sys_skill_dir = sys_root.join("skills/strict-skill");
    write_file(
        &sys_skill_dir.join("SKILL.md"),
        "---\nname: strict-skill\ndescription: system skill\n---\nSTRICT\n",
    )?;
    fs::set_permissions(&sys_root, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(sys_root.join("skills"), fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&sys_skill_dir, fs::Permissions::from_mode(0o755))?;

    let mut skill_cfg =
        SkillDiscoveryConfig::for_workspace(&repo, &repo).with_ignore_guidance_files(false);
    skill_cfg.add_tier_dir(SkillTier::User, &user_skills);
    skill_cfg.add_config_root_skills(SkillTier::Builtin, &sys_root);
    let mut index = SkillIndex::discover(&skill_cfg)?;

    assert!(index.get_summary("fifo-skill").is_none());
    assert!(
        index
            .skipped()
            .iter()
            .any(|s| s.reason == SkipReason::IoError && s.source.ends_with("fifo-skill/SKILL.md")),
        "expected IoError for fifo-skill/SKILL.md, got {:?}",
        index.skipped()
    );
    assert!(index.get_summary("strict-skill").is_some());

    fs::set_permissions(&sys_skill_dir, fs::Permissions::from_mode(0o775))?;
    assert!(matches!(
        index.load_skill("strict-skill"),
        Err(oap_guidance::GuidanceError::InsecurePermissions)
    ));
    Ok(())
}

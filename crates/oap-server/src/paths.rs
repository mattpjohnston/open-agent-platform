//! Shared OS/XDG path resolution and workspace guidance config wiring for `oap-server` and `oap-cli`.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use oap_guidance::{DiscoveryConfig, SkillDiscoveryConfig, SkillTier};
use serde::{Deserialize, Serialize};

/// Scoped system and user directory lists reported by `oap paths --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedPathDirs {
    /// Host/system policy directories (preserved under `OAP_IGNORE_GUIDANCE_FILES`).
    pub system: Vec<PathBuf>,
    /// Operator-owned user directories (suppressed under `OAP_IGNORE_GUIDANCE_FILES`).
    pub user: Vec<PathBuf>,
}

/// Read-only resolution of every configuration, data, state, cache, guidance, and skill path used
/// by `oap`. Never creates, writes, or changes permissions on any directory or file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OapPaths {
    /// User configuration directory (`$XDG_CONFIG_HOME/oap` or OS equivalent).
    pub config_dir: Option<PathBuf>,
    /// Persistent data directory (`$XDG_DATA_HOME/oap` or OS equivalent).
    pub data_dir: Option<PathBuf>,
    /// Ephemeral runtime state directory (`$XDG_STATE_HOME/oap` or OS equivalent).
    pub state_dir: Option<PathBuf>,
    /// Cache directory (`$XDG_CACHE_HOME/oap` or OS equivalent).
    pub cache_dir: Option<PathBuf>,
    /// System configuration directories in descending priority (e.g. `/etc/oap`, `/etc/xdg/oap`).
    pub system_config_dirs: Vec<PathBuf>,
    /// Default SQLite WAL database path (`<data_dir>/oap-v2.db`).
    pub db_path: Option<PathBuf>,
    /// Custom ACP harness descriptor path (`<config_dir>/harnesses.json`).
    pub harnesses_config_path: Option<PathBuf>,
    /// Stage 3 remote pairing device policy path (`<config_dir>/device-policy.jsonc`).
    pub device_policy_path: Option<PathBuf>,
    /// System and user directories scanned for `AGENTS.md`, `CLAUDE.md`, and rules.
    pub guidance_dirs: ScopedPathDirs,
    /// System and user directories scanned for `SKILL.md` progressive disclosure.
    pub skill_dirs: ScopedPathDirs,
}

fn abs_env_path(val: Option<OsString>) -> Option<PathBuf> {
    let raw = val?;
    if raw.is_empty() || raw.to_str().is_some_and(|s| s.trim().is_empty()) {
        return None;
    }
    let path = PathBuf::from(raw);
    path.is_absolute().then_some(path)
}

fn push_unique(out: &mut Vec<PathBuf>, candidate: PathBuf) {
    if !out.iter().any(|existing| existing == &candidate) {
        out.push(candidate);
    }
}

struct PlatformDirs {
    config_dir: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    system_config_dirs: Vec<PathBuf>,
    user_skill_dirs: Vec<PathBuf>,
}

#[cfg(not(windows))]
fn resolve_platform_dirs<F: Fn(&str) -> Option<OsString>>(get_env: F) -> PlatformDirs {
    let home = abs_env_path(get_env("HOME"));
    let config_dir = abs_env_path(get_env("XDG_CONFIG_HOME"))
        .map(|d| d.join("oap"))
        .or_else(|| home.as_ref().map(|h| h.join(".config").join("oap")));
    let data_dir = abs_env_path(get_env("XDG_DATA_HOME"))
        .map(|d| d.join("oap"))
        .or_else(|| {
            home.as_ref()
                .map(|h| h.join(".local").join("share").join("oap"))
        });
    let state_dir = abs_env_path(get_env("XDG_STATE_HOME"))
        .map(|d| d.join("oap"))
        .or_else(|| {
            home.as_ref()
                .map(|h| h.join(".local").join("state").join("oap"))
        });
    let cache_dir = abs_env_path(get_env("XDG_CACHE_HOME"))
        .map(|d| d.join("oap"))
        .or_else(|| home.as_ref().map(|h| h.join(".cache").join("oap")));

    let mut system_config_dirs = vec![PathBuf::from("/etc/oap")];
    let mut xdg_sys_found = false;
    if let Some(raw_dirs) = get_env("XDG_CONFIG_DIRS") {
        for entry in std::env::split_paths(&raw_dirs) {
            if !entry.as_os_str().is_empty()
                && !entry.to_str().is_some_and(|s| s.trim().is_empty())
                && entry.is_absolute()
            {
                push_unique(&mut system_config_dirs, entry.join("oap"));
                xdg_sys_found = true;
            }
        }
    }
    if !xdg_sys_found {
        push_unique(&mut system_config_dirs, PathBuf::from("/etc/xdg/oap"));
    }

    let mut user_skill_dirs = Vec::new();
    if let Some(ref h) = home {
        push_unique(&mut user_skill_dirs, h.join(".agents").join("skills"));
    }
    if let Some(ref cfg) = config_dir {
        push_unique(&mut user_skill_dirs, cfg.join("skills"));
    }

    PlatformDirs {
        config_dir,
        data_dir,
        state_dir,
        cache_dir,
        system_config_dirs,
        user_skill_dirs,
    }
}

#[cfg(windows)]
fn resolve_platform_dirs<F: Fn(&str) -> Option<OsString>>(get_env: F) -> PlatformDirs {
    let config_dir = abs_env_path(get_env("APPDATA")).map(|d| d.join("oap"));
    let local = abs_env_path(get_env("LOCALAPPDATA"));
    let data_dir = local.as_ref().map(|d| d.join("oap").join("data"));
    let state_dir = local.as_ref().map(|d| d.join("oap").join("state"));
    let cache_dir = local.as_ref().map(|d| d.join("oap").join("cache"));
    let system_config_dirs = abs_env_path(get_env("PROGRAMDATA"))
        .map(|d| vec![d.join("oap")])
        .unwrap_or_default();

    let mut user_skill_dirs = Vec::new();
    if let Some(profile) = abs_env_path(get_env("USERPROFILE")) {
        push_unique(&mut user_skill_dirs, profile.join(".agents").join("skills"));
    }
    if let Some(ref cfg) = config_dir {
        push_unique(&mut user_skill_dirs, cfg.join("skills"));
    }

    PlatformDirs {
        config_dir,
        data_dir,
        state_dir,
        cache_dir,
        system_config_dirs,
        user_skill_dirs,
    }
}

impl OapPaths {
    /// Resolves all `oap` paths from the current process environment without touching the filesystem.
    pub fn resolve() -> Self {
        Self::resolve_with(|k| std::env::var_os(k))
    }

    /// Pure resolver parameterized over environment lookup for deterministic unit testing.
    pub fn resolve_with<F: Fn(&str) -> Option<OsString>>(get_env: F) -> Self {
        let PlatformDirs {
            config_dir,
            data_dir,
            state_dir,
            cache_dir,
            system_config_dirs,
            user_skill_dirs,
        } = resolve_platform_dirs(get_env);

        let db_path = data_dir.as_ref().map(|d| d.join("oap-v2.db"));
        let harnesses_config_path = config_dir.as_ref().map(|d| d.join("harnesses.json"));
        let device_policy_path = config_dir.as_ref().map(|d| d.join("device-policy.jsonc"));
        let guidance_dirs = ScopedPathDirs {
            system: system_config_dirs.clone(),
            user: config_dir.iter().cloned().collect(),
        };
        let skill_dirs = ScopedPathDirs {
            system: system_config_dirs
                .iter()
                .map(|d| d.join("skills"))
                .collect(),
            user: user_skill_dirs,
        };

        Self {
            config_dir,
            data_dir,
            state_dir,
            cache_dir,
            system_config_dirs,
            db_path,
            harnesses_config_path,
            device_policy_path,
            guidance_dirs,
            skill_dirs,
        }
    }
}

/// Builds workspace guidance and skill discovery configs populated with system and user dirs
/// from `paths`.
///
/// System guidance and skill roots are added in reverse order so lower-precedence entries (such as
/// `/etc/xdg/oap`) load before higher-precedence entries (such as `/etc/oap`).
/// Config roots ending in `skills` validate their parent config directory before descending.
pub fn build_workspace_guidance_configs(
    paths: &OapPaths,
    repo_root: &Path,
    target_path: &Path,
) -> (DiscoveryConfig, SkillDiscoveryConfig) {
    let mut discovery_cfg = DiscoveryConfig::with_repo_root(repo_root, target_path);
    for dir in paths.guidance_dirs.system.iter().rev() {
        discovery_cfg = discovery_cfg.with_system_dir(dir);
    }
    for dir in &paths.guidance_dirs.user {
        discovery_cfg = discovery_cfg.with_global_dir(dir);
    }

    let mut skill_cfg = SkillDiscoveryConfig::for_workspace(repo_root, target_path);
    for sys_skill_dir in paths.skill_dirs.system.iter().rev() {
        if sys_skill_dir.file_name() == Some(OsStr::new("skills"))
            && let Some(parent) = sys_skill_dir.parent()
        {
            skill_cfg.add_config_root_skills(SkillTier::Builtin, parent);
        } else {
            skill_cfg.add_tier_dir(SkillTier::Builtin, sys_skill_dir);
        }
    }
    for user_skill_dir in &paths.skill_dirs.user {
        if user_skill_dir.file_name() == Some(OsStr::new("skills"))
            && let Some(parent) = user_skill_dir.parent()
        {
            skill_cfg.add_config_root_skills(SkillTier::User, parent);
        } else {
            skill_cfg.add_tier_dir(SkillTier::User, user_skill_dir);
        }
    }

    (discovery_cfg, skill_cfg)
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn resolve_with_honors_xdg_overrides_ignores_relative_and_deduplicates() {
        let p = OapPaths::resolve_with(|k| match k {
            "HOME" => Some(OsString::from("/home/alice")),
            "XDG_CONFIG_HOME" => Some(OsString::from("/cfg")),
            "XDG_DATA_HOME" => Some(OsString::from("/data")),
            "XDG_STATE_HOME" => Some(OsString::from("/state")),
            "XDG_CACHE_HOME" => Some(OsString::from("/cache")),
            "XDG_CONFIG_DIRS" => Some(OsString::from(
                "/etc:/opt/sys:rel/bad:/etc/xdg:/opt/sys:   ",
            )),
            _ => None,
        });
        assert_eq!(p.config_dir, Some(PathBuf::from("/cfg/oap")));
        assert_eq!(p.data_dir, Some(PathBuf::from("/data/oap")));
        assert_eq!(p.state_dir, Some(PathBuf::from("/state/oap")));
        assert_eq!(p.cache_dir, Some(PathBuf::from("/cache/oap")));
        assert_eq!(p.db_path, Some(PathBuf::from("/data/oap/oap-v2.db")));
        assert_eq!(
            p.harnesses_config_path,
            Some(PathBuf::from("/cfg/oap/harnesses.json"))
        );
        assert_eq!(
            p.device_policy_path,
            Some(PathBuf::from("/cfg/oap/device-policy.jsonc"))
        );
        assert_eq!(
            p.system_config_dirs,
            vec![
                PathBuf::from("/etc/oap"),
                PathBuf::from("/opt/sys/oap"),
                PathBuf::from("/etc/xdg/oap"),
            ]
        );
        assert_eq!(p.guidance_dirs.user, vec![PathBuf::from("/cfg/oap")]);
        assert_eq!(
            p.skill_dirs.user,
            vec![
                PathBuf::from("/home/alice/.agents/skills"),
                PathBuf::from("/cfg/oap/skills"),
            ]
        );

        // Relative XDG_* falls back to HOME; relative/missing XDG_CONFIG_DIRS falls back to /etc/xdg/oap.
        let fallback = OapPaths::resolve_with(|k| match k {
            "HOME" => Some(OsString::from("/home/bob")),
            "XDG_CONFIG_HOME" => Some(OsString::from("rel/cfg")),
            "XDG_DATA_HOME" => Some(OsString::from("rel/data")),
            "XDG_STATE_HOME" => Some(OsString::from("rel/state")),
            "XDG_CACHE_HOME" => Some(OsString::from("rel/cache")),
            "XDG_CONFIG_DIRS" => Some(OsString::from("rel/sys:   ")),
            _ => None,
        });
        assert_eq!(
            fallback.config_dir,
            Some(PathBuf::from("/home/bob/.config/oap"))
        );
        assert_eq!(
            fallback.data_dir,
            Some(PathBuf::from("/home/bob/.local/share/oap"))
        );
        assert_eq!(
            fallback.state_dir,
            Some(PathBuf::from("/home/bob/.local/state/oap"))
        );
        assert_eq!(
            fallback.cache_dir,
            Some(PathBuf::from("/home/bob/.cache/oap"))
        );
        assert_eq!(
            fallback.system_config_dirs,
            vec![PathBuf::from("/etc/oap"), PathBuf::from("/etc/xdg/oap")]
        );

        // Missing or relative HOME yields None for all user-scoped paths.
        let none = OapPaths::resolve_with(|k| match k {
            "HOME" => Some(OsString::from("relative-home")),
            _ => None,
        });
        assert_eq!(none.config_dir, None);
        assert_eq!(none.data_dir, None);
        assert_eq!(none.state_dir, None);
        assert_eq!(none.cache_dir, None);
        assert_eq!(none.db_path, None);
        assert_eq!(none.harnesses_config_path, None);
        assert_eq!(none.device_policy_path, None);
        assert_eq!(none.guidance_dirs.user, [] as [PathBuf; 0]);
        assert_eq!(none.skill_dirs.user, [] as [PathBuf; 0]);

        // Consistency with oap-harness path resolution.
        assert_eq!(
            OapPaths::resolve().harnesses_config_path,
            oap_harness::default_custom_harnesses_path()
        );
    }

    #[test]
    fn build_workspace_guidance_configs_reverses_system_dirs_and_honors_custom_system_skills() {
        let paths = OapPaths {
            config_dir: Some(PathBuf::from("/user/oap")),
            data_dir: None,
            state_dir: None,
            cache_dir: None,
            system_config_dirs: vec![
                PathBuf::from("/ignored/high"),
                PathBuf::from("/ignored/low"),
            ],
            db_path: None,
            harnesses_config_path: None,
            device_policy_path: None,
            guidance_dirs: ScopedPathDirs {
                system: vec![PathBuf::from("/etc/oap"), PathBuf::from("/etc/xdg/oap")],
                user: vec![PathBuf::from("/user/oap")],
            },
            skill_dirs: ScopedPathDirs {
                system: vec![
                    PathBuf::from("/custom/high/skills"),
                    PathBuf::from("/custom/low-flat"),
                ],
                user: vec![PathBuf::from("/user/oap/skills")],
            },
        };
        let (discovery_cfg, skill_cfg) =
            build_workspace_guidance_configs(&paths, Path::new("/repo"), Path::new("/repo"));
        assert_eq!(
            discovery_cfg.system_dirs,
            vec![PathBuf::from("/etc/xdg/oap"), PathBuf::from("/etc/oap")]
        );
        assert_eq!(discovery_cfg.global_dirs, vec![PathBuf::from("/user/oap")]);
        assert_eq!(
            skill_cfg.config_root_skills.get(&SkillTier::Builtin),
            Some(&vec![PathBuf::from("/custom/high")])
        );
        assert_eq!(
            skill_cfg.tier_dirs.get(&SkillTier::Builtin),
            Some(&vec![PathBuf::from("/custom/low-flat")])
        );
        assert_eq!(
            skill_cfg.config_root_skills.get(&SkillTier::User),
            Some(&vec![PathBuf::from("/user/oap")])
        );
    }
}

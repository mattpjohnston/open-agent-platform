//! Registry resolving `harness_id` and [`HarnessKind`] to concrete [`Harness`] adapters,
//! loading optional custom ACP descriptors from `$XDG_CONFIG_HOME/oap/harnesses.json`, and
//! probing installed stock CLIs.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oap_domain::{HarnessDescriptor, HarnessKind};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::acp::{AcpAgentVariant, AcpHarness};
use crate::claude::ClaudeHarness;
use crate::codex::CodexHarness;
use crate::mock::{MockHarness, MockHarnessConfig};
use crate::native::NativeHarness;
use crate::pi::PiHarness;
use crate::traits::{Harness, HarnessError, HarnessProbe, find_in_path_env, probe_binary};

const RESERVED_BUILTIN_HARNESS_IDS: &[&str] = &[
    "mock", "claude", "codex", "pi", "native", "opencode", "agy", "copilot", "freehand",
];

const BUILTIN_ACP_VARIANTS: [(&str, &str, AcpAgentVariant); 4] = [
    ("opencode", "OpenCode", AcpAgentVariant::OpenCode),
    ("agy", "Antigravity", AcpAgentVariant::Agy),
    ("copilot", "GitHub Copilot", AcpAgentVariant::Copilot),
    ("freehand", "FreeHand", AcpAgentVariant::FreeHand),
];

/// User-defined ACP harness descriptor parsed from `$XDG_CONFIG_HOME/oap/harnesses.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomAcpConfig {
    /// Stable unique harness identifier (`[A-Za-z0-9_-]`, max 64 chars, no leading `-`).
    pub id: String,
    /// Human-readable display label.
    pub display_name: String,
    /// Executable name or absolute path.
    pub binary: String,
    /// CLI arguments passed when spawning the ACP stdio server.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional model identifiers surfaced in UI pickers.
    #[serde(default)]
    pub models: Vec<String>,
}

impl CustomAcpConfig {
    fn is_valid(&self) -> bool {
        let id = self.id.trim();
        let binary = self.binary.trim();
        !id.is_empty()
            && id.len() <= 64
            && !id.starts_with('-')
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !binary.is_empty()
            && !binary.contains('\0')
    }
}

/// Maximum byte size allowed for `$XDG_CONFIG_HOME/oap/harnesses.json` (`1 MiB`).
pub const MAX_CUSTOM_HARNESSES_BYTES: u64 = 1024 * 1024;

/// Value-free errors returned when loading custom ACP descriptors fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CustomHarnessesLoadError {
    /// Config directory containing `harnesses.json` is a symlink.
    #[error("custom harnesses config directory must not be a symlink")]
    ConfigDirSymlink,
    /// Config directory path exists but is not a directory.
    #[error("custom harnesses config directory path is not a directory")]
    ConfigDirNotDirectory,
    /// Config directory is group- or world-writable (`mode & 0o022 != 0`).
    #[error("custom harnesses config directory has group- or world-writable permissions")]
    ConfigDirInsecurePermissions,
    /// `harnesses.json` itself is a symlink.
    #[error("custom harnesses file must not be a symlink")]
    FileSymlink,
    /// `harnesses.json` exists but is not a regular file.
    #[error("custom harnesses path is not a regular file")]
    NotRegularFile,
    /// `harnesses.json` is group- or world-writable (`mode & 0o022 != 0`).
    #[error("custom harnesses file has group- or world-writable permissions")]
    FileInsecurePermissions,
    /// `harnesses.json` changed device or inode between lstat and open.
    #[error("custom harnesses file changed identity during read")]
    IdentityChanged,
    /// `harnesses.json` exceeded [`MAX_CUSTOM_HARNESSES_BYTES`].
    #[error("custom harnesses file size {bytes} exceeds maximum of {max} bytes")]
    FileTooLarge {
        /// Observed file size in bytes.
        bytes: u64,
        /// Configured ceiling in bytes.
        max: u64,
    },
    /// `harnesses.json` was not valid UTF-8.
    #[error("custom harnesses file is not valid UTF-8")]
    InvalidUtf8,
    /// `harnesses.json` was not valid JSON matching the descriptor schema.
    #[error("custom harnesses file is not valid JSON")]
    InvalidJson,
    /// Underlying filesystem error without reflecting file contents.
    #[error("custom harnesses filesystem error ({kind:?})")]
    Io {
        /// Coarse I/O error kind.
        kind: ErrorKind,
    },
}

fn abs_env_path(val: Option<OsString>) -> Option<PathBuf> {
    let raw = val?;
    if raw.is_empty() || raw.to_str().is_some_and(|s| s.trim().is_empty()) {
        return None;
    }
    let path = PathBuf::from(raw);
    path.is_absolute().then_some(path)
}

fn resolve_custom_harnesses_path_with<F: Fn(&str) -> Option<OsString>>(
    get_env: F,
) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        abs_env_path(get_env("APPDATA")).map(|dir| dir.join("oap").join("harnesses.json"))
    }
    #[cfg(not(windows))]
    {
        abs_env_path(get_env("XDG_CONFIG_HOME"))
            .map(|dir| dir.join("oap").join("harnesses.json"))
            .or_else(|| {
                abs_env_path(get_env("HOME"))
                    .map(|home| home.join(".config").join("oap").join("harnesses.json"))
            })
    }
}

/// Returns the default `$XDG_CONFIG_HOME/oap/harnesses.json` path if resolvable and absolute.
pub fn default_custom_harnesses_path() -> Option<PathBuf> {
    resolve_custom_harnesses_path_with(|k| std::env::var_os(k))
}

#[cfg(unix)]
fn is_group_or_world_writable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o022 != 0
}

#[cfg(not(unix))]
fn is_group_or_world_writable(_meta: &std::fs::Metadata) -> bool {
    false
}

fn validate_config_parent(parent_dir: &Path) -> Result<bool, CustomHarnessesLoadError> {
    match std::fs::symlink_metadata(parent_dir) {
        Ok(pmeta) => {
            if pmeta.file_type().is_symlink() {
                return Err(CustomHarnessesLoadError::ConfigDirSymlink);
            }
            if !pmeta.is_dir() {
                return Err(CustomHarnessesLoadError::ConfigDirNotDirectory);
            }
            if is_group_or_world_writable(&pmeta) {
                return Err(CustomHarnessesLoadError::ConfigDirInsecurePermissions);
            }
            Ok(true)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CustomHarnessesLoadError::Io { kind: err.kind() }),
    }
}

fn parse_custom_acp_json(raw: &str) -> Result<Vec<CustomAcpConfig>, CustomHarnessesLoadError> {
    let parsed: Vec<CustomAcpConfig> = if let Ok(list) = serde_json::from_str(raw) {
        list
    } else {
        #[derive(Deserialize)]
        struct Wrapper {
            harnesses: Vec<CustomAcpConfig>,
        }
        serde_json::from_str::<Wrapper>(raw)
            .map(|w| w.harnesses)
            .map_err(|_| CustomHarnessesLoadError::InvalidJson)?
    };
    Ok(parsed
        .into_iter()
        .filter(|entry| {
            if entry.is_valid() {
                true
            } else {
                eprintln!(
                    "oap-harness: skipping invalid custom harness entry {:?}",
                    entry.id
                );
                false
            }
        })
        .collect())
}

/// Loads and validates custom ACP descriptors from `path` fail-closed.
///
/// Never creates, writes, or `chmod`s any directory or file. Absent directories or files return
/// `Ok(vec![])`. Symlinked or group/world-writable directories and files, non-regular files,
/// identity changes during read, oversized payloads, invalid UTF-8, and invalid JSON return
/// typed value-free errors.
pub fn load_custom_acp_configs_checked(
    path: &Path,
) -> Result<Vec<CustomAcpConfig>, CustomHarnessesLoadError> {
    let parent = path.parent().map(|p| {
        if p.as_os_str().is_empty() {
            Path::new(".")
        } else {
            p
        }
    });
    if let Some(parent_dir) = parent
        && !validate_config_parent(parent_dir)?
    {
        return Ok(Vec::new());
    }

    let lmeta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(CustomHarnessesLoadError::Io { kind: err.kind() }),
    };
    if lmeta.file_type().is_symlink() {
        return Err(CustomHarnessesLoadError::FileSymlink);
    }
    if !lmeta.is_file() {
        return Err(CustomHarnessesLoadError::NotRegularFile);
    }
    if is_group_or_world_writable(&lmeta) {
        return Err(CustomHarnessesLoadError::FileInsecurePermissions);
    }
    if lmeta.len() > MAX_CUSTOM_HARNESSES_BYTES {
        return Err(CustomHarnessesLoadError::FileTooLarge {
            bytes: lmeta.len(),
            max: MAX_CUSTOM_HARNESSES_BYTES,
        });
    }

    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(CustomHarnessesLoadError::Io { kind: err.kind() }),
    };
    let fmeta = file
        .metadata()
        .map_err(|err| CustomHarnessesLoadError::Io { kind: err.kind() })?;
    if !fmeta.is_file() {
        return Err(CustomHarnessesLoadError::NotRegularFile);
    }
    if is_group_or_world_writable(&fmeta) {
        return Err(CustomHarnessesLoadError::FileInsecurePermissions);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(CustomHarnessesLoadError::IdentityChanged);
        }
    }
    if fmeta.len() > MAX_CUSTOM_HARNESSES_BYTES {
        return Err(CustomHarnessesLoadError::FileTooLarge {
            bytes: fmeta.len(),
            max: MAX_CUSTOM_HARNESSES_BYTES,
        });
    }

    let mut buf = Vec::new();
    file.take(MAX_CUSTOM_HARNESSES_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| CustomHarnessesLoadError::Io { kind: err.kind() })?;
    let read_len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if read_len > MAX_CUSTOM_HARNESSES_BYTES {
        return Err(CustomHarnessesLoadError::FileTooLarge {
            bytes: read_len,
            max: MAX_CUSTOM_HARNESSES_BYTES,
        });
    }
    let raw = String::from_utf8(buf).map_err(|_| CustomHarnessesLoadError::InvalidUtf8)?;
    parse_custom_acp_json(&raw)
}

/// Loads valid custom ACP descriptors from `path` (missing files return an empty list).
/// Accepts either a bare JSON array `[...]` or `{ "harnesses": [...] }`.
/// Logs a value-free warning and returns an empty list on any fail-closed error.
pub fn load_custom_acp_configs_from_path(path: &Path) -> Vec<CustomAcpConfig> {
    match load_custom_acp_configs_checked(path) {
        Ok(list) => list,
        Err(err) => {
            eprintln!(
                "oap-harness: refusing custom harnesses file {}: {err}",
                path.display()
            );
            Vec::new()
        }
    }
}

/// Lookup registry for Stage 1 harness adapters (`mock`, `claude`, `codex`, `pi`, `opencode`,
/// `agy`, `copilot`, `freehand`, plus custom ACP entries from `harnesses.json`).
///
/// The Stage 2 `native` harness is quarantined and excluded from default registration; callers
/// must opt in explicitly via [`HarnessRegistry::with_native`].
#[derive(Debug, Clone)]
pub struct HarnessRegistry {
    adapters: HashMap<HarnessKind, Arc<dyn Harness>>,
    by_id: HashMap<String, Arc<dyn Harness>>,
    custom_configs: Vec<CustomAcpConfig>,
    custom_config_error: Option<CustomHarnessesLoadError>,
    acp_search_path: Option<OsString>,
    has_native: bool,
}

impl Default for HarnessRegistry {
    fn default() -> Self {
        Self::with_mock_config(MockHarnessConfig::default())
    }
}

impl HarnessRegistry {
    /// Builds the default registry with custom [`MockHarnessConfig`] and loads optional custom
    /// ACP descriptors from `$XDG_CONFIG_HOME/oap/harnesses.json`.
    pub fn with_mock_config(mock_config: MockHarnessConfig) -> Self {
        Self::with_mock_and_harnesses_path(mock_config, default_custom_harnesses_path().as_deref())
    }

    /// Builds a registry loading custom ACP descriptors from `path` fail-closed.
    ///
    /// On any load or permission error, no custom descriptors are registered and
    /// [`Self::custom_config_error`] records the value-free diagnostic.
    pub fn with_mock_and_harnesses_path(
        mock_config: MockHarnessConfig,
        path: Option<&Path>,
    ) -> Self {
        let (custom_configs, custom_config_error) = match path {
            Some(p) => match load_custom_acp_configs_checked(p) {
                Ok(list) => (list, None),
                Err(err) => {
                    eprintln!(
                        "oap-harness: refusing custom harnesses file {}: {err}",
                        p.display()
                    );
                    (Vec::new(), Some(err))
                }
            },
            None => (Vec::new(), None),
        };
        let mut reg = Self::with_mock_and_custom(mock_config, custom_configs);
        reg.custom_config_error = custom_config_error;
        reg
    }

    /// Returns the fail-closed load error recorded when reading `harnesses.json`, if any.
    pub const fn custom_config_error(&self) -> Option<&CustomHarnessesLoadError> {
        self.custom_config_error.as_ref()
    }

    /// Builds a registry with explicit custom ACP configs (useful for deterministic tests).
    pub fn with_mock_and_custom(
        mock_config: MockHarnessConfig,
        custom_configs: Vec<CustomAcpConfig>,
    ) -> Self {
        let mock: Arc<dyn Harness> = Arc::new(MockHarness::new(mock_config));
        let claude: Arc<dyn Harness> = Arc::new(ClaudeHarness::new());
        let codex: Arc<dyn Harness> = Arc::new(CodexHarness::new());
        let pi: Arc<dyn Harness> = Arc::new(PiHarness::new());

        let mut adapters: HashMap<HarnessKind, Arc<dyn Harness>> = HashMap::new();
        adapters.insert(HarnessKind::Mock, Arc::clone(&mock));
        adapters.insert(HarnessKind::Claude, Arc::clone(&claude));
        adapters.insert(HarnessKind::Codex, Arc::clone(&codex));
        adapters.insert(HarnessKind::Pi, Arc::clone(&pi));

        let mut by_id: HashMap<String, Arc<dyn Harness>> = HashMap::new();
        by_id.insert("mock".to_owned(), mock);
        by_id.insert("claude".to_owned(), claude);
        by_id.insert("codex".to_owned(), codex);
        by_id.insert("pi".to_owned(), pi);
        for (id, _, variant) in BUILTIN_ACP_VARIANTS {
            by_id.insert(id.to_owned(), Arc::new(AcpHarness::new(variant)));
        }

        let mut accepted_custom = Vec::new();
        for cfg in custom_configs {
            let norm_id = cfg.id.trim().to_ascii_lowercase();
            if cfg.is_valid()
                && !RESERVED_BUILTIN_HARNESS_IDS.contains(&norm_id.as_str())
                && !by_id.contains_key(&norm_id)
            {
                let adapter: Arc<dyn Harness> =
                    Arc::new(AcpHarness::custom(cfg.binary.trim(), cfg.args.clone()));
                by_id.insert(norm_id.clone(), adapter);
                accepted_custom.push(CustomAcpConfig {
                    id: norm_id,
                    display_name: cfg.display_name,
                    binary: cfg.binary,
                    args: cfg.args,
                    models: cfg.models,
                });
            }
        }

        Self {
            adapters,
            by_id,
            custom_configs: accepted_custom,
            custom_config_error: None,
            acp_search_path: None,
            has_native: false,
        }
    }

    /// Overrides the `PATH` searched when automatically resolving an implicit [`HarnessKind::Acp`]
    /// binary (useful for deterministic isolated tests without mutating process `PATH`).
    #[must_use]
    pub fn with_acp_search_path(mut self, path: impl Into<OsString>) -> Self {
        self.acp_search_path = Some(path.into());
        self
    }

    /// Registers the quarantined Stage 2 [`NativeHarness`] (excluded from Stage 1 defaults).
    #[must_use]
    pub fn with_native(mut self, harness: NativeHarness) -> Self {
        let arc: Arc<dyn Harness> = Arc::new(harness);
        self.adapters.insert(HarnessKind::Native, Arc::clone(&arc));
        self.by_id.insert("native".to_owned(), arc);
        self.has_native = true;
        self
    }

    /// Registers or replaces an adapter for `kind` (and its canonical built-in ID when present).
    pub fn register(&mut self, harness: Arc<dyn Harness>) {
        let kind = harness.kind();
        if let Some(id) = canonical_id_for_kind(kind) {
            self.by_id.insert(id.to_owned(), Arc::clone(&harness));
        }
        if kind == HarnessKind::Native {
            self.has_native = true;
        }
        self.adapters.insert(kind, harness);
    }

    /// Registers or replaces an adapter under an explicit `harness_id` (case-normalized).
    pub fn register_named(&mut self, id: impl Into<String>, harness: Arc<dyn Harness>) {
        self.by_id
            .insert(id.into().trim().to_ascii_lowercase(), harness);
    }

    /// Resolves an adapter by explicit `harness_id` first (case-normalized to match
    /// `HarnessKind::from_harness_id`), falling back cleanly to `kind` only when `harness_id` is
    /// `None` or blank.
    pub fn resolve(
        &self,
        kind: HarnessKind,
        harness_id: Option<&str>,
    ) -> Result<Arc<dyn Harness>, HarnessError> {
        if let Some(id) = harness_id.map(str::trim).filter(|s| !s.is_empty()) {
            let norm = id.to_ascii_lowercase();
            return self
                .by_id
                .get(&norm)
                .cloned()
                .ok_or(HarnessError::Unavailable(
                    "requested harness_id is not registered",
                ));
        }
        self.get(kind)
    }

    /// Resolves the concrete ACP `harness_id` selected when [`HarnessKind::Acp`] is requested
    /// without an explicit `harness_id` (`opencode`, `agy`, `copilot`, `freehand`, or a configured
    /// custom ACP entry). Returns `None` if an explicit `HarnessKind::Acp` override adapter is
    /// registered or no ACP CLI is available on `PATH`.
    pub fn resolve_default_acp_id(&self) -> Option<String> {
        if self.adapters.contains_key(&HarnessKind::Acp) {
            return None;
        }
        let search = self.acp_search_path.as_deref();
        for (id, _, variant) in BUILTIN_ACP_VARIANTS {
            if find_in_path_env(variant.binary(), search).is_some() && self.by_id.contains_key(id) {
                return Some(id.to_owned());
            }
        }
        for cfg in &self.custom_configs {
            if find_in_path_env(cfg.binary.trim(), search).is_some()
                && self.by_id.contains_key(&cfg.id)
            {
                return Some(cfg.id.clone());
            }
        }
        None
    }

    /// Returns the registered adapter for `kind`.
    ///
    /// For [`HarnessKind::Acp`] without an explicit `harness_id`, resolves dynamically to the
    /// first installed built-in ACP CLI (`opencode`, `agy`, `copilot`, `freehand`) rather than
    /// hardcoding any single vendor.
    pub fn get(&self, kind: HarnessKind) -> Result<Arc<dyn Harness>, HarnessError> {
        if let Some(adapter) = self.adapters.get(&kind) {
            return Ok(Arc::clone(adapter));
        }
        if kind == HarnessKind::Acp {
            if let Some(id) = self.resolve_default_acp_id()
                && let Some(adapter) = self.by_id.get(&id)
            {
                return Ok(Arc::clone(adapter));
            }
            return Err(HarnessError::Unavailable(
                "no ACP agent CLI found on PATH; install an ACP CLI or specify harness_id",
            ));
        }
        Err(HarnessError::Unavailable(
            "requested harness kind is not registered",
        ))
    }

    fn build_probe_specs(&self) -> Vec<ProbeSpec> {
        let acp_caps = HarnessKind::Acp.capabilities();
        let mut specs = vec![
            ProbeSpec::builtin(
                "claude",
                "Claude Code",
                HarnessKind::Claude,
                "claude",
                ClaudeHarness::new().capabilities(),
            ),
            ProbeSpec::builtin(
                "codex",
                "Codex",
                HarnessKind::Codex,
                "codex",
                CodexHarness::new().capabilities(),
            ),
            ProbeSpec::builtin(
                "pi",
                "Pi",
                HarnessKind::Pi,
                "pi",
                PiHarness::new().capabilities(),
            ),
        ];
        for (id, display_name, variant) in BUILTIN_ACP_VARIANTS {
            specs.push(ProbeSpec::builtin(
                id,
                display_name,
                HarnessKind::Acp,
                variant.binary(),
                variant.capabilities(),
            ));
        }
        for cfg in &self.custom_configs {
            specs.push(ProbeSpec {
                id: cfg.id.clone(),
                display_name: cfg.display_name.clone(),
                kind: HarnessKind::Acp,
                binary: cfg.binary.trim().to_owned(),
                caps: acp_caps,
                is_custom: true,
                default_model: cfg.models.first().cloned(),
                models: cfg.models.clone(),
            });
        }
        specs
    }

    /// Probes all built-in CLIs, `mock`, optional `native` (only if registered via
    /// [`Self::with_native`]), and custom ACP descriptors from `harnesses.json` in parallel.
    pub fn list_descriptors(&self) -> Vec<HarnessDescriptor> {
        let specs = self.build_probe_specs();
        let mut out: Vec<HarnessDescriptor> = std::thread::scope(|scope| {
            let handles: Vec<_> = specs
                .into_iter()
                .map(|spec| {
                    scope.spawn(move || {
                        let probe = probe_binary(spec.kind, &spec.binary, spec.caps);
                        descriptor_from_probe(
                            &spec.id,
                            &spec.display_name,
                            probe,
                            spec.is_custom,
                            spec.default_model,
                            spec.models,
                        )
                    })
                })
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });

        out.push(HarnessDescriptor {
            id: "mock".to_owned(),
            kind: HarnessKind::Mock,
            display_name: "Mock Harness".to_owned(),
            binary_name: "mock".to_owned(),
            available: true,
            binary_path: Some("builtin://mock".to_owned()),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            is_custom: false,
            default_model: None,
            models: Vec::new(),
            capabilities: HarnessKind::Mock.capabilities(),
        });

        if self.has_native {
            out.push(HarnessDescriptor {
                id: "native".to_owned(),
                kind: HarnessKind::Native,
                display_name: "Native Reference".to_owned(),
                binary_name: "native".to_owned(),
                available: true,
                binary_path: Some("builtin://native".to_owned()),
                version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                is_custom: false,
                default_model: None,
                models: Vec::new(),
                capabilities: HarnessKind::Native.capabilities(),
            });
        }

        out
    }

    /// Probes all Tier-1 BYO CLI binaries (`claude`, `codex`, `opencode`, `agy`, `pi`, `copilot`).
    pub fn probe_installed_clis() -> Vec<HarnessProbe> {
        let claude = ClaudeHarness::new();
        let codex = CodexHarness::new();
        let pi = PiHarness::new();
        let acp_caps = HarnessKind::Acp.capabilities();
        vec![
            probe_binary(HarnessKind::Claude, "claude", claude.capabilities()),
            probe_binary(HarnessKind::Codex, "codex", codex.capabilities()),
            probe_binary(HarnessKind::Acp, "opencode", acp_caps),
            probe_binary(HarnessKind::Acp, "agy", acp_caps),
            probe_binary(HarnessKind::Pi, "pi", pi.capabilities()),
            probe_binary(HarnessKind::Acp, "copilot", acp_caps),
        ]
    }
}

struct ProbeSpec {
    id: String,
    display_name: String,
    kind: HarnessKind,
    binary: String,
    caps: oap_domain::HarnessCapabilities,
    is_custom: bool,
    default_model: Option<String>,
    models: Vec<String>,
}

impl ProbeSpec {
    fn builtin(
        id: &str,
        display_name: &str,
        kind: HarnessKind,
        binary: &str,
        caps: oap_domain::HarnessCapabilities,
    ) -> Self {
        Self {
            id: id.to_owned(),
            display_name: display_name.to_owned(),
            kind,
            binary: binary.to_owned(),
            caps,
            is_custom: false,
            default_model: None,
            models: Vec::new(),
        }
    }
}

const fn canonical_id_for_kind(kind: HarnessKind) -> Option<&'static str> {
    match kind {
        HarnessKind::Mock => Some("mock"),
        HarnessKind::Claude => Some("claude"),
        HarnessKind::Codex => Some("codex"),
        HarnessKind::Pi => Some("pi"),
        HarnessKind::Native => Some("native"),
        HarnessKind::Acp => None,
    }
}

fn descriptor_from_probe(
    id: &str,
    display_name: &str,
    probe: HarnessProbe,
    is_custom: bool,
    default_model: Option<String>,
    models: Vec<String>,
) -> HarnessDescriptor {
    HarnessDescriptor {
        id: id.to_owned(),
        kind: probe.kind,
        display_name: display_name.to_owned(),
        binary_name: probe.binary_name,
        available: probe.available,
        binary_path: probe.binary_path,
        version: probe.version,
        is_custom,
        default_model,
        models,
        capabilities: probe.capabilities,
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn resolve_custom_harnesses_path_rejects_relative_xdg_and_home() {
        let abs_xdg = resolve_custom_harnesses_path_with(|k| match k {
            "XDG_CONFIG_HOME" => Some(OsString::from("/opt/cfg")),
            "HOME" => Some(OsString::from("/home/u")),
            _ => None,
        });
        assert_eq!(abs_xdg, Some(PathBuf::from("/opt/cfg/oap/harnesses.json")));

        let rel_xdg = resolve_custom_harnesses_path_with(|k| match k {
            "XDG_CONFIG_HOME" => Some(OsString::from("relative/cfg")),
            "HOME" => Some(OsString::from("/home/u")),
            _ => None,
        });
        assert_eq!(
            rel_xdg,
            Some(PathBuf::from("/home/u/.config/oap/harnesses.json"))
        );

        let blank_xdg = resolve_custom_harnesses_path_with(|k| match k {
            "XDG_CONFIG_HOME" => Some(OsString::from("   ")),
            "HOME" => Some(OsString::from("rel/home")),
            _ => None,
        });
        assert_eq!(blank_xdg, None);

        let absent = resolve_custom_harnesses_path_with(|_| None);
        assert_eq!(absent, None);
    }
}

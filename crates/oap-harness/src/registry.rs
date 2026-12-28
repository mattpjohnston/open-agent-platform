//! Registry resolving `harness_id` and [`HarnessKind`] to concrete [`Harness`] adapters,
//! loading optional custom ACP descriptors from `$XDG_CONFIG_HOME/oap/harnesses.json`, and
//! probing installed stock CLIs.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oap_domain::{HarnessDescriptor, HarnessKind};
use serde::{Deserialize, Serialize};

use crate::acp::{AcpAgentVariant, AcpHarness};
use crate::claude::ClaudeHarness;
use crate::codex::CodexHarness;
use crate::mock::{MockHarness, MockHarnessConfig};
use crate::native::NativeHarness;
use crate::pi::PiHarness;
use crate::traits::{Harness, HarnessError, HarnessProbe, probe_binary};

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

/// Returns the default `$XDG_CONFIG_HOME/oap/harnesses.json` path if resolvable.
pub fn default_custom_harnesses_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(PathBuf::from(xdg).join("oap").join("harnesses.json"));
    }
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|home| {
            PathBuf::from(home)
                .join(".config")
                .join("oap")
                .join("harnesses.json")
        })
}

/// Loads valid custom ACP descriptors from `path` (missing files return an empty list).
/// Accepts either a bare JSON array `[...]` or `{ "harnesses": [...] }`.
pub fn load_custom_acp_configs_from_path(path: &Path) -> Vec<CustomAcpConfig> {
    let raw = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(err) => {
            eprintln!(
                "oap-harness: failed to read custom harnesses file {}: {err}",
                path.display()
            );
            return Vec::new();
        }
    };
    let parsed: Vec<CustomAcpConfig> = if let Ok(list) = serde_json::from_str(&raw) {
        list
    } else {
        #[derive(Deserialize)]
        struct Wrapper {
            harnesses: Vec<CustomAcpConfig>,
        }
        match serde_json::from_str::<Wrapper>(&raw) {
            Ok(w) => w.harnesses,
            Err(err) => {
                eprintln!(
                    "oap-harness: invalid custom harnesses JSON in {}: {err}",
                    path.display()
                );
                return Vec::new();
            }
        }
    };
    parsed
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
        .collect()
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
        let custom_configs = default_custom_harnesses_path()
            .map(|p| load_custom_acp_configs_from_path(&p))
            .unwrap_or_default();
        Self::with_mock_and_custom(mock_config, custom_configs)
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
            has_native: false,
        }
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
            for (id, _, variant) in BUILTIN_ACP_VARIANTS {
                let probe = probe_binary(HarnessKind::Acp, variant.binary(), kind.capabilities());
                if probe.available
                    && let Some(adapter) = self.by_id.get(id)
                {
                    return Ok(Arc::clone(adapter));
                }
            }
            for cfg in &self.custom_configs {
                let probe = probe_binary(HarnessKind::Acp, cfg.binary.trim(), kind.capabilities());
                if probe.available
                    && let Some(adapter) = self.by_id.get(&cfg.id)
                {
                    return Ok(Arc::clone(adapter));
                }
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
                acp_caps,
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

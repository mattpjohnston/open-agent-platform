//! Registry resolving [`HarnessKind`] to concrete [`Harness`] implementations and probing all CLIs.

use std::collections::HashMap;
use std::sync::Arc;

use oap_domain::HarnessKind;

use crate::acp::{AcpAgentVariant, AcpHarness};
use crate::claude::ClaudeHarness;
use crate::codex::CodexHarness;
use crate::mock::{MockHarness, MockHarnessConfig};
use crate::native::NativeHarness;
use crate::pi::PiHarness;
use crate::traits::{Harness, HarnessError, HarnessProbe, probe_binary};

/// Lookup registry for Stage 1 harness adapters (`mock`, `claude`, `codex`, `pi`, `acp`).
///
/// The Stage 2 `native` harness is quarantined and excluded from default registration; callers
/// must opt in explicitly via [`HarnessRegistry::with_native`].
#[derive(Debug, Clone)]
pub struct HarnessRegistry {
    adapters: HashMap<HarnessKind, Arc<dyn Harness>>,
}

impl Default for HarnessRegistry {
    fn default() -> Self {
        Self::with_mock_config(MockHarnessConfig::default())
    }
}

impl HarnessRegistry {
    /// Builds the default registry with custom [`MockHarnessConfig`].
    pub fn with_mock_config(mock_config: MockHarnessConfig) -> Self {
        let mut adapters: HashMap<HarnessKind, Arc<dyn Harness>> = HashMap::new();
        adapters.insert(HarnessKind::Mock, Arc::new(MockHarness::new(mock_config)));
        adapters.insert(HarnessKind::Claude, Arc::new(ClaudeHarness::new()));
        adapters.insert(HarnessKind::Codex, Arc::new(CodexHarness::new()));
        adapters.insert(HarnessKind::Pi, Arc::new(PiHarness::new()));
        adapters.insert(
            HarnessKind::Acp,
            Arc::new(AcpHarness::new(AcpAgentVariant::OpenCode)),
        );
        Self { adapters }
    }

    /// Registers the quarantined Stage 2 [`NativeHarness`] (excluded from Stage 1 defaults).
    #[must_use]
    pub fn with_native(mut self, harness: NativeHarness) -> Self {
        self.adapters.insert(HarnessKind::Native, Arc::new(harness));
        self
    }

    /// Registers or replaces an adapter for `kind`.
    pub fn register(&mut self, harness: Arc<dyn Harness>) {
        self.adapters.insert(harness.kind(), harness);
    }

    /// Returns the registered adapter for `kind`.
    pub fn get(&self, kind: HarnessKind) -> Result<Arc<dyn Harness>, HarnessError> {
        self.adapters
            .get(&kind)
            .cloned()
            .ok_or(HarnessError::Unavailable(
                "requested harness kind is not registered",
            ))
    }

    /// Probes all Tier-1 BYO CLI binaries (`claude`, `codex`, `opencode`, `agy`, `pi`, `copilot`).
    pub fn probe_installed_clis() -> Vec<HarnessProbe> {
        let claude = ClaudeHarness::new();
        let codex = CodexHarness::new();
        let pi = PiHarness::new();
        let acp_caps = AcpHarness::default().capabilities();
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

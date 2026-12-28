//! Thin, overridable per-model configuration for the native harness core.
//!
//! Avoids brittle vendor tier taxonomies and hardcoded multi-model catalogs:
//! callers receive conservative provider-level defaults and override any field
//! (output cap, adaptive thinking, cache TTL, opt-in keepalive, or integer-tick
//! pricing) via [`ModelConfig`].

use super::types::{Effort, ProviderKind, Usage};

/// Integer price unit: `10^-10` USD. One dollar per million tokens is 10,000 ticks per token.
pub const TICKS_PER_USD: u64 = 10_000_000_000;

const EFFORTS_ALL: &[Effort] = &[
    Effort::Low,
    Effort::Medium,
    Effort::High,
    Effort::Xhigh,
    Effort::Max,
];
const EFFORTS_TO_HIGH: &[Effort] = &[Effort::Low, Effort::Medium, Effort::High];

/// Prices in integer ticks (`10^-10` USD) per token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Price {
    /// Uncached input.
    pub input: u64,
    /// Input served from the prompt cache.
    pub cache_read: u64,
    /// Input written to the prompt cache.
    pub cache_write: u64,
    /// Output, including reasoning.
    pub output: u64,
}

impl Price {
    /// Constructs a per-token price table in integer ticks.
    pub const fn new(input: u64, cache_read: u64, cache_write: u64, output: u64) -> Self {
        Self {
            input,
            cache_read,
            cache_write,
            output,
        }
    }
}

/// Optional price override for prompts longer than `above` tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LongContext {
    /// Prompt size, in tokens, past which `price` applies to the whole request.
    pub above: u64,
    /// Price for the whole request once past the threshold.
    pub price: Price,
}

/// Overridable runtime configuration for a single model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelConfig {
    /// Wire protocol family.
    pub provider: ProviderKind,
    /// Maximum output tokens requested by default.
    pub max_output: u64,
    /// Whether the model paces its own reasoning from an effort level.
    pub adaptive_thinking: bool,
    /// Whether the model rejects requests attempting to disable reasoning.
    pub thinking_always_on: bool,
    /// Effort levels accepted by the wire API, ascending.
    pub efforts: &'static [Effort],
    /// Prompt cache lifetime in seconds.
    pub cache_ttl_s: u64,
    /// Opt-in Anthropic in-bash `max_tokens: 0` cache keepalive (defaults to `false`).
    pub keepalive_enabled: bool,
    /// Optional base pricing in integer ticks (`None` avoids fabricating dollar costs).
    pub price: Option<Price>,
    /// Optional long-context pricing override.
    pub long_context: Option<LongContext>,
}

impl ModelConfig {
    /// Returns conservative provider-level defaults without maintaining a hardcoded model table.
    pub fn defaults_for(provider: ProviderKind, model: &str) -> Self {
        let lower = model.trim().to_ascii_lowercase();
        match provider {
            ProviderKind::OpenAiResponses => Self {
                provider,
                max_output: 128_000,
                adaptive_thinking: true,
                thinking_always_on: false,
                efforts: EFFORTS_ALL,
                cache_ttl_s: 300,
                keepalive_enabled: false,
                price: None,
                long_context: None,
            },
            ProviderKind::AnthropicMessages => {
                // Haiku 3/3.5/4.x require manual thinking budgets and lower output caps;
                // Haiku 5.x+ and Sonnet/Opus 5.x+ use adaptive thinking and 128k output.
                let is_haiku_3_5 = lower.contains("3-5-haiku")
                    || lower.contains("3.5-haiku")
                    || lower.contains("haiku-3-5")
                    || lower.contains("haiku-3.5");
                let is_haiku_3 = !is_haiku_3_5
                    && (lower.contains("claude-3-haiku") || lower.contains("haiku-3"));
                let is_haiku_4 = lower.contains("haiku-4")
                    || lower.contains("4-5-haiku")
                    || lower.contains("4.5-haiku");
                let legacy_haiku = is_haiku_3 || is_haiku_3_5 || is_haiku_4;
                let max_output = if is_haiku_3 {
                    4_096
                } else if is_haiku_3_5 {
                    8_192
                } else if is_haiku_4 {
                    64_000
                } else {
                    128_000
                };
                Self {
                    provider,
                    max_output,
                    adaptive_thinking: !legacy_haiku,
                    thinking_always_on: false,
                    efforts: EFFORTS_ALL,
                    cache_ttl_s: 300,
                    keepalive_enabled: false,
                    price: None,
                    long_context: None,
                }
            }
            ProviderKind::Gemini => Self {
                provider,
                max_output: 65_536,
                adaptive_thinking: true,
                thinking_always_on: false,
                efforts: EFFORTS_TO_HIGH,
                cache_ttl_s: 300,
                keepalive_enabled: false,
                price: None,
                long_context: None,
            },
        }
    }

    /// Prompt size past which the long-context price applies.
    pub fn long_context_above(&self) -> Option<u64> {
        self.long_context.map(|tier| tier.above)
    }

    /// Effective price for a request with `prompt_tokens` of input, if pricing is configured.
    pub fn price_for(&self, prompt_tokens: u64) -> Option<Price> {
        match self.long_context {
            Some(tier) if prompt_tokens > tier.above => Some(tier.price),
            _ => self.price,
        }
    }

    /// Exact cost of one request in integer ticks, or `None` when pricing is unconfigured.
    pub fn cost_ticks(&self, usage: Usage) -> Option<u64> {
        let price = self.price_for(usage.prompt_tokens())?;
        Some(
            [
                (usage.input, price.input),
                (usage.cache_read, price.cache_read),
                (usage.cache_write, price.cache_write),
                (usage.output, price.output),
            ]
            .into_iter()
            .fold(0, |sum, (tokens, rate)| {
                sum.saturating_add(tokens.saturating_mul(rate))
            }),
        )
    }

    /// The strongest accepted effort no stronger than `requested`, or the weakest accepted level.
    pub fn wire_effort(&self, requested: Effort) -> &'static str {
        self.efforts
            .iter()
            .rev()
            .find(|effort| **effort <= requested)
            .or(self.efforts.first())
            .map_or("low", |effort| effort.as_str())
    }
}

//! Declarative model capability catalog: routing tier, output caps, cache lifetime and pricing.

use super::types::{Effort, Usage};

/// Integer price unit: `10^-10` USD. One dollar per million tokens is 10,000 ticks per token.
pub const TICKS_PER_USD: u64 = 10_000_000_000;

const EFFORTS_ALL: &[Effort] = &[
    Effort::Low,
    Effort::Medium,
    Effort::High,
    Effort::Xhigh,
    Effort::Max,
];
const EFFORTS_NO_XHIGH: &[Effort] = &[Effort::Low, Effort::Medium, Effort::High, Effort::Max];
const EFFORTS_TO_HIGH: &[Effort] = &[Effort::Low, Effort::Medium, Effort::High];

/// Tool profile a model is routed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// Minimal tool surface for models that edit reliably on their own.
    Frontier,
    /// Hashline and fuzzy-edit tooling for models that benefit from guard rails.
    Assisted,
}

/// Prices in ticks per token.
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
    const fn new(input: u64, cache_read: u64, cache_write: u64, output: u64) -> Self {
        Self {
            input,
            cache_read,
            cache_write,
            output,
        }
    }
}

/// Price tier for prompts longer than `above` tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LongContext {
    /// Prompt size, in tokens, past which `price` applies to the whole request.
    pub above: u64,
    /// Price for the whole request once past the threshold.
    pub price: Price,
}

/// Capabilities of every model whose slug matches `pattern`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelCapabilities {
    /// Slug pattern, where `*` matches any run of characters.
    pub pattern: &'static str,
    /// Tool profile.
    pub tier: Tier,
    /// Context window in tokens.
    pub context_window: u64,
    /// Largest output the model accepts, requested by default.
    pub max_output: u64,
    /// Whether the model paces its own reasoning from an effort level.
    pub adaptive_thinking: bool,
    /// Whether the model rejects a request to turn reasoning off.
    pub thinking_always_on: bool,
    /// Effort levels the wire API accepts, ascending.
    pub efforts: &'static [Effort],
    /// Prompt cache lifetime in seconds.
    pub cache_ttl_s: u64,
    /// Base price.
    pub price: Price,
    /// Price tier for long prompts.
    pub long_context: Option<LongContext>,
}

impl ModelCapabilities {
    /// Prompt size past which the long-context price applies.
    pub fn long_context_above(&self) -> Option<u64> {
        self.long_context.map(|tier| tier.above)
    }

    /// Price for a request with `prompt_tokens` of input.
    pub fn price_for(&self, prompt_tokens: u64) -> Price {
        match self.long_context {
            Some(tier) if prompt_tokens > tier.above => tier.price,
            _ => self.price,
        }
    }

    /// Cost of one request in ticks.
    pub fn cost_ticks(&self, usage: Usage) -> u64 {
        let price = self.price_for(usage.prompt_tokens());
        [
            (usage.input, price.input),
            (usage.cache_read, price.cache_read),
            (usage.cache_write, price.cache_write),
            (usage.output, price.output),
        ]
        .into_iter()
        .fold(0, |sum, (tokens, rate)| {
            sum.saturating_add(tokens.saturating_mul(rate))
        })
    }

    /// The strongest accepted effort that is no stronger than `requested`, or the weakest one.
    pub fn wire_effort(&self, requested: Effort) -> &'static str {
        self.efforts
            .iter()
            .rev()
            .find(|effort| **effort <= requested)
            .or(self.efforts.first())
            .map_or("low", |effort| effort.as_str())
    }
}

/// Resolves a model name, optionally prefixed by a provider, to its capabilities.
pub fn lookup(model: &str) -> &'static ModelCapabilities {
    let slug = normalize_slug(model);
    MODELS
        .iter()
        .filter(|entry| glob_matches(entry.pattern, &slug))
        .max_by_key(|entry| entry.pattern.bytes().filter(|byte| *byte != b'*').count())
        .unwrap_or(&FALLBACK)
}

fn normalize_slug(model: &str) -> String {
    let lower = model.trim().to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or_default();
    match name.find("claude-") {
        Some(at) => name[at..].replace('.', "-"),
        None => name.to_owned(),
    }
}

fn glob_matches(pattern: &str, slug: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(mut rest) = parts.next().and_then(|prefix| slug.strip_prefix(prefix)) else {
        return false;
    };
    let mut open_ended = false;
    for part in parts {
        let Some(at) = rest.find(part) else {
            return false;
        };
        rest = &rest[at + part.len()..];
        open_ended = part.is_empty();
    }
    open_ended || rest.is_empty()
}

const FALLBACK: ModelCapabilities = ModelCapabilities {
    pattern: "*",
    tier: Tier::Assisted,
    context_window: 128_000,
    max_output: 32_768,
    adaptive_thinking: false,
    thinking_always_on: false,
    efforts: EFFORTS_TO_HIGH,
    cache_ttl_s: 300,
    price: Price::new(30_000, 3_000, 37_500, 150_000),
    long_context: None,
};

const MODELS: &[ModelCapabilities] = &[
    ModelCapabilities {
        pattern: "claude-opus-5-6*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: true,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(40_000, 2_000, 50_000, 200_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-opus-5-5*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: true,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(40_000, 2_000, 50_000, 200_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-opus-5*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: true,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(50_000, 5_000, 62_500, 250_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-opus-4-8*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(50_000, 5_000, 62_500, 250_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-opus-4-7*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(50_000, 5_000, 62_500, 250_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-opus-4-6*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_NO_XHIGH,
        cache_ttl_s: 300,
        price: Price::new(50_000, 5_000, 62_500, 250_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-opus-4-5*",
        tier: Tier::Frontier,
        context_window: 200_000,
        max_output: 64_000,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(50_000, 5_000, 62_500, 250_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-opus-4*",
        tier: Tier::Frontier,
        context_window: 200_000,
        max_output: 32_000,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(150_000, 15_000, 187_500, 750_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-fable-5-2*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: true,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(80_000, 2_000, 100_000, 400_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-fable-5-1*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: true,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(100_000, 2_500, 125_000, 500_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-fable-*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: true,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(100_000, 10_000, 125_000, 500_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-mythos-5-2*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: true,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(80_000, 2_000, 100_000, 400_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-mythos-5-1*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: true,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(100_000, 2_500, 125_000, 500_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-mythos*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: true,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(100_000, 10_000, 125_000, 500_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-sonnet-5-6*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: true,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(20_000, 1_000, 25_000, 100_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-sonnet-5-5*",
        tier: Tier::Assisted,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: true,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(20_000, 1_000, 25_000, 100_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-sonnet-5*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(20_000, 2_000, 25_000, 100_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-sonnet-4-6*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_NO_XHIGH,
        cache_ttl_s: 300,
        price: Price::new(30_000, 3_000, 37_500, 150_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-sonnet-4-5*",
        tier: Tier::Frontier,
        context_window: 200_000,
        max_output: 64_000,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(30_000, 3_000, 37_500, 150_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-haiku-5-5*",
        tier: Tier::Assisted,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(1_000, 100, 1_250, 5_000),
        long_context: Some(LongContext {
            above: 100_000,
            price: Price::new(5_000, 500, 6_250, 25_000),
        }),
    },
    ModelCapabilities {
        pattern: "claude-haiku-4-5*",
        tier: Tier::Assisted,
        context_window: 200_000,
        max_output: 64_000,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(10_000, 1_000, 12_500, 50_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "claude-3-*",
        tier: Tier::Assisted,
        context_window: 200_000,
        max_output: 16_384,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(10_000, 1_000, 12_500, 50_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "gpt-6*-sol*",
        tier: Tier::Assisted,
        context_window: 272_000,
        max_output: 64_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(15_000, 1_500, 15_000, 60_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "gpt-6*-luna*",
        tier: Tier::Assisted,
        context_window: 272_000,
        max_output: 64_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(12_500, 1_250, 12_500, 50_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "gpt-6*",
        tier: Tier::Frontier,
        context_window: 400_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(50_000, 5_000, 50_000, 200_000),
        long_context: Some(LongContext {
            above: 272_000,
            price: Price::new(100_000, 10_000, 100_000, 300_000),
        }),
    },
    ModelCapabilities {
        pattern: "gpt-5*-mini*",
        tier: Tier::Assisted,
        context_window: 256_000,
        max_output: 64_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(5_000, 500, 5_000, 20_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "gpt-5*-nano*",
        tier: Tier::Assisted,
        context_window: 256_000,
        max_output: 64_000,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(2_000, 200, 2_000, 8_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "gpt-5*",
        tier: Tier::Frontier,
        context_window: 256_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(25_000, 2_500, 25_000, 100_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "o3-mini*",
        tier: Tier::Assisted,
        context_window: 200_000,
        max_output: 65_536,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(11_000, 5_500, 11_000, 44_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "o4-mini*",
        tier: Tier::Assisted,
        context_window: 200_000,
        max_output: 65_536,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(11_000, 2_750, 11_000, 44_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "o3*",
        tier: Tier::Frontier,
        context_window: 200_000,
        max_output: 100_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(20_000, 5_000, 20_000, 80_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "o4*",
        tier: Tier::Frontier,
        context_window: 200_000,
        max_output: 100_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(20_000, 5_000, 20_000, 80_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "codex*",
        tier: Tier::Frontier,
        context_window: 256_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(25_000, 2_500, 25_000, 100_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "gpt-4o-mini*",
        tier: Tier::Assisted,
        context_window: 128_000,
        max_output: 16_384,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(1_500, 750, 1_500, 6_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "gemini-4*-flash*",
        tier: Tier::Assisted,
        context_window: 1_000_000,
        max_output: 65_536,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(5_000, 500, 5_000, 30_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "gemini-4*-lite*",
        tier: Tier::Assisted,
        context_window: 1_000_000,
        max_output: 65_536,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(2_000, 200, 2_000, 10_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "gemini-4*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 65_536,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(25_000, 2_500, 25_000, 150_000),
        long_context: Some(LongContext {
            above: 200_000,
            price: Price::new(50_000, 5_000, 50_000, 225_000),
        }),
    },
    ModelCapabilities {
        pattern: "gemini-3*-flash*",
        tier: Tier::Assisted,
        context_window: 1_000_000,
        max_output: 65_536,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(4_000, 400, 4_000, 24_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "gemini-3*-lite*",
        tier: Tier::Assisted,
        context_window: 1_000_000,
        max_output: 65_536,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(1_500, 150, 1_500, 6_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "gemini-3*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 65_536,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(20_000, 2_000, 20_000, 120_000),
        long_context: Some(LongContext {
            above: 200_000,
            price: Price::new(40_000, 4_000, 40_000, 180_000),
        }),
    },
    ModelCapabilities {
        pattern: "gemini-2.5-flash*",
        tier: Tier::Assisted,
        context_window: 1_000_000,
        max_output: 65_536,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(3_000, 300, 3_000, 25_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "gemini-2.5-pro*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 65_536,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(12_500, 3_125, 12_500, 100_000),
        long_context: Some(LongContext {
            above: 200_000,
            price: Price::new(25_000, 6_250, 25_000, 150_000),
        }),
    },
    ModelCapabilities {
        pattern: "deepseek-v4*-flash*",
        tier: Tier::Assisted,
        context_window: 128_000,
        max_output: 64_000,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(1_400, 140, 1_400, 5_600),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "deepseek-v4*-lite*",
        tier: Tier::Assisted,
        context_window: 128_000,
        max_output: 64_000,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(1_400, 140, 1_400, 5_600),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "deepseek-v4*",
        tier: Tier::Frontier,
        context_window: 256_000,
        max_output: 64_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(5_500, 550, 5_500, 21_900),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "kimi-k3*-mini*",
        tier: Tier::Assisted,
        context_window: 128_000,
        max_output: 64_000,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(3_000, 300, 3_000, 12_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "kimi-k3*",
        tier: Tier::Frontier,
        context_window: 256_000,
        max_output: 64_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(8_000, 800, 8_000, 32_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "glm-5*-flash*",
        tier: Tier::Assisted,
        context_window: 128_000,
        max_output: 64_000,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(2_500, 250, 2_500, 10_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "glm-5*-air*",
        tier: Tier::Assisted,
        context_window: 128_000,
        max_output: 64_000,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(2_500, 250, 2_500, 10_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "glm-5*",
        tier: Tier::Frontier,
        context_window: 200_000,
        max_output: 64_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(9_000, 900, 9_000, 36_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "grok-4*-fast*",
        tier: Tier::Assisted,
        context_window: 256_000,
        max_output: 64_000,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(5_000, 500, 5_000, 20_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "grok-4*-mini*",
        tier: Tier::Assisted,
        context_window: 256_000,
        max_output: 64_000,
        adaptive_thinking: false,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(3_000, 300, 3_000, 12_000),
        long_context: None,
    },
    ModelCapabilities {
        pattern: "grok-4*",
        tier: Tier::Frontier,
        context_window: 256_000,
        max_output: 64_000,
        adaptive_thinking: true,
        thinking_always_on: false,
        efforts: EFFORTS_TO_HIGH,
        cache_ttl_s: 300,
        price: Price::new(30_000, 3_000, 30_000, 150_000),
        long_context: Some(LongContext {
            above: 200_000,
            price: Price::new(60_000, 6_000, 60_000, 225_000),
        }),
    },
    // A Claude release this table predates: every current one is adaptive with a 128K output cap.
    ModelCapabilities {
        pattern: "claude-*",
        tier: Tier::Frontier,
        context_window: 1_000_000,
        max_output: 128_000,
        adaptive_thinking: true,
        thinking_always_on: true,
        efforts: EFFORTS_ALL,
        cache_ttl_s: 300,
        price: Price::new(50_000, 5_000, 62_500, 250_000),
        long_context: None,
    },
];

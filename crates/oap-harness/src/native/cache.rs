//! Prompt-cache economics: keeping an entry alive under a long tool run, and sharing one cache write
//! between parallel subagents.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::Instant;

use super::catalog::{ModelConfig, Price, TICKS_PER_USD};
use super::types::{Conversation, ProviderKind, Usage};
use super::{NativeClient, anthropic};

/// Smallest expected saving that justifies a refresh: $0.05.
const MIN_SAVINGS_TICKS: u64 = TICKS_PER_USD / 20;
/// Margin kept between a refresh and the entry's expiry.
const EXPIRY_MARGIN: Duration = Duration::from_secs(10);
const MAX_REFRESH_REPLY_BYTES: usize = 256 * 1024;

/// When to refresh an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepaliveTiming {
    /// Entry lifetime, counted from the start of the request that last touched it.
    pub ttl: Duration,
    /// Age at which to refresh.
    pub refresh_after: Duration,
}

impl KeepaliveTiming {
    /// Refreshes at 90% of the lifetime and at least ten seconds before it ends. `None` when the
    /// lifetime is too short for that.
    pub fn for_ttl(ttl: Duration) -> Option<Self> {
        let refresh_after = (ttl * 9 / 10).min(ttl.checked_sub(EXPIRY_MARGIN)?);
        (!refresh_after.is_zero()).then_some(Self { ttl, refresh_after })
    }

    /// Latest moment a refresh due at `due` may still be sent.
    ///
    /// A timer that fires later than this, as after a laptop sleep, would probably find the entry
    /// gone and pay for a full cache write instead of a read.
    pub fn refresh_deadline_at(self, due: SystemTime) -> SystemTime {
        due + self.ttl.saturating_sub(self.refresh_after) / 2
    }
}

/// Cached request prefix that a keepalive can refresh.
#[derive(Debug, Clone, PartialEq)]
pub struct CacheAnchor {
    refresh_body: Value,
    touched_at: SystemTime,
    cached_tokens: u64,
    price: Price,
    /// Refresh schedule, from the model's cache lifetime.
    pub timing: KeepaliveTiming,
}

impl CacheAnchor {
    pub(super) fn new(
        client: &NativeClient,
        mut body: Value,
        touched_at: SystemTime,
        usage: Usage,
    ) -> Option<Self> {
        let cached_tokens = usage.cache_read.saturating_add(usage.cache_write);
        if client.config.provider != ProviderKind::AnthropicMessages
            || !client.caps.keepalive_enabled
            || cached_tokens == 0
            || !is_cache_warming_replayable(&body)
        {
            return None;
        }
        let price = client.caps.price_for(usage.prompt_tokens())?;
        // Everything else stays identical, or the refresh would miss the entry it means to extend.
        body["max_tokens"] = json!(0);
        body["stream"] = json!(false);
        Some(Self {
            refresh_body: body,
            touched_at,
            cached_tokens,
            price,
            timing: KeepaliveTiming::for_ttl(Duration::from_secs(client.caps.cache_ttl_s))?,
        })
    }
}

/// Whether an Anthropic request can be replayed with `max_tokens: 0`.
///
/// A fixed thinking budget must stay below `max_tokens`, so budget-thinking requests cannot, and
/// changing their thinking settings would miss the cache.
pub fn is_cache_warming_replayable(request: &Value) -> bool {
    request.pointer("/thinking/type").and_then(Value::as_str) != Some("enabled")
}

/// Expected saving, in ticks, of one more refresh of `cached_tokens` after `refreshes` earlier ones.
///
/// Without a refresh the next request rewrites the prefix; with it, the next request reads it.
/// `None` when refreshing would cost as much as it saves or save less than $0.05.
pub fn expected_savings_ticks(price: Price, cached_tokens: u64, refreshes: u32) -> Option<u64> {
    let saved = cached_tokens.saturating_mul(price.cache_write.checked_sub(price.cache_read)?);
    let spent = cached_tokens
        .saturating_mul(price.cache_read)
        .saturating_mul(u64::from(refreshes) + 1);
    saved
        .checked_sub(spent)
        .filter(|savings| *savings >= MIN_SAVINGS_TICKS)
}

/// What a keepalive did while a tool ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeepaliveReport {
    /// Refreshes the provider answered.
    pub refreshes: u32,
    /// Tokens they used.
    pub usage: Usage,
}

impl NativeClient {
    /// Runs `work`, refreshing the cached prefix for as long as that pays off.
    ///
    /// The keepalive never outlives or delays the work: when `work` finishes, or this future is
    /// dropped, an open refresh request is dropped with it.
    pub async fn keep_warm_while<F: Future>(
        &self,
        anchor: Option<&CacheAnchor>,
        work: F,
    ) -> (F::Output, KeepaliveReport) {
        let mut report = KeepaliveReport::default();
        let output = tokio::select! {
            biased;
            output = work => output,
            never = self.keep_warm(anchor, &mut report) => match never {},
        };
        (output, report)
    }

    async fn keep_warm(
        &self,
        anchor: Option<&CacheAnchor>,
        report: &mut KeepaliveReport,
    ) -> Infallible {
        if let Some(anchor) = anchor {
            let mut touched_at = anchor.touched_at;
            while expected_savings_ticks(anchor.price, anchor.cached_tokens, report.refreshes)
                .is_some()
            {
                // Wall time, because monotonic clocks stop while the machine sleeps and the
                // provider's clock does not.
                let due = touched_at + anchor.timing.refresh_after;
                tokio::time::sleep(due.duration_since(SystemTime::now()).unwrap_or_default()).await;
                touched_at = SystemTime::now();
                if touched_at > anchor.timing.refresh_deadline_at(due) {
                    break;
                }
                let Some(usage) = self.refresh(anchor).await else {
                    break;
                };
                report.refreshes += 1;
                report.usage.add(usage);
                // A write means the entry had already expired, so there is nothing left to protect
                // at the price this was approved for.
                if usage.cache_write > 0 || usage.cache_read == 0 {
                    break;
                }
            }
        }
        std::future::pending().await
    }

    async fn refresh(&self, anchor: &CacheAnchor) -> Option<Usage> {
        let request = async {
            let mut response = self.post(&anchor.refresh_body, "").await.ok()?;
            if response.status != 200 {
                return None;
            }
            let bytes = response.body.collect(MAX_REFRESH_REPLY_BYTES).await;
            let reply: Value = serde_json::from_slice(&bytes).ok()?;
            Some(anthropic::usage(reply.get("usage")?))
        };
        tokio::time::timeout(self.config.stall_timeout, request)
            .await
            .ok()
            .flatten()
    }

    /// Identity of the prefix that sibling sessions share.
    pub(super) fn prefix_key(&self, conversation: &Conversation) -> String {
        let tools: Vec<Value> = conversation
            .tools
            .iter()
            .map(|tool| json!([tool.name, tool.description, tool.input_schema]))
            .collect();
        json!([
            self.config.base_url,
            self.config.model,
            self.config.effort.as_str(),
            conversation.system,
            tools,
        ])
        .to_string()
    }
}

#[derive(Debug)]
enum PrefixState {
    /// A leader's request is in flight. The channel closes when it resolves either way.
    Warming(watch::Receiver<()>),
    /// Readable until the instant.
    Warm(Instant),
}

/// Lets one of several parallel sessions write a shared prompt prefix while the rest wait to read it.
#[derive(Debug, Default)]
pub struct PromptCacheFanout {
    prefixes: Mutex<HashMap<String, PrefixState>>,
}

impl PromptCacheFanout {
    /// Waits until the prefix is readable, or returns the lease to go first.
    pub(super) async fn enter(
        self: &Arc<Self>,
        prefix: String,
        caps: &ModelConfig,
    ) -> Option<WarmLease> {
        loop {
            let mut warming = {
                let now = Instant::now();
                let mut prefixes = self.prefixes.lock().unwrap_or_else(PoisonError::into_inner);
                prefixes
                    .retain(|_, state| !matches!(state, PrefixState::Warm(until) if *until <= now));
                match prefixes.get(&prefix) {
                    Some(PrefixState::Warm(_)) => return None,
                    Some(PrefixState::Warming(resolved)) => resolved.clone(),
                    None => {
                        let (resolve, resolved) = watch::channel(());
                        prefixes.insert(prefix.clone(), PrefixState::Warming(resolved));
                        return Some(WarmLease {
                            fanout: Arc::clone(self),
                            prefix,
                            ttl: Duration::from_secs(caps.cache_ttl_s) * 9 / 10,
                            warm: false,
                            _resolve: resolve,
                        });
                    }
                }
            };
            // Returns an error once the leader's sender is gone, which is the only signal sent.
            let _closed = warming.changed().await;
        }
    }
}

/// Exclusive right to write one prefix. Dropping it unwarmed passes the turn to the next session.
#[derive(Debug)]
pub(super) struct WarmLease {
    fanout: Arc<PromptCacheFanout>,
    prefix: String,
    ttl: Duration,
    warm: bool,
    // Dropped after the state change in `drop`, so woken sessions see the new state.
    _resolve: watch::Sender<()>,
}

impl WarmLease {
    pub(super) fn mark_warm(mut self) {
        self.warm = true;
    }
}

impl Drop for WarmLease {
    fn drop(&mut self) {
        let mut prefixes = self
            .fanout
            .prefixes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let prefix = std::mem::take(&mut self.prefix);
        if self.warm {
            prefixes.insert(prefix, PrefixState::Warm(Instant::now() + self.ttl));
        } else {
            prefixes.remove(&prefix);
        }
    }
}

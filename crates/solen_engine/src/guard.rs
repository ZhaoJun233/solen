//! Stage 2 ingress guards: three-tier RBAC + `official:` isolation, token-bucket rate limiter,
//! two-layer idempotency deduplication, and global inflight concurrency semaphore.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::error::SolenError;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{
    AccessRule, AccessRuleRepo, DedupRepo, DedupStatus, InboundMessage, MonotonicClock,
    SystemMonotonicClock,
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

/// Outcome returned by [`IngressGuard::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngressDecision {
    /// Event was already observed and must be silently dropped (idempotent no-op).
    Duplicate,
    /// Event passed authorization, rate limit, and deduplication checks.
    Admitted {
        /// Resolved three-tier principal role for this turn.
        role: PrincipalRole,
        /// Direct-message mutating tool allowlist flag.
        direct_allowlisted: bool,
        /// Explicitly granted tool names for this principal/scope.
        allowed_tools: Vec<String>,
    },
}

/// Configuration for per-user token-bucket rate limiting and in-memory LRU deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngressGuardConfig {
    /// Maximum burst tokens per `(conversation_key, sender_id)`.
    pub rate_limit_burst: u32,
    /// Refill rate in tokens per second.
    pub rate_limit_refill_per_sec: u32,
    /// Bounded in-memory LRU capacity for fast duplicate suppression.
    pub memory_dedup_capacity: usize,
    /// Bounded number of tracked user rate-limit buckets to cap memory.
    pub max_rate_limit_buckets: usize,
    /// Global maximum concurrent active LLM turns (`Semaphore` permits).
    pub max_inflight_turns: usize,
}

impl Default for IngressGuardConfig {
    fn default() -> Self {
        Self {
            rate_limit_burst: 10,
            rate_limit_refill_per_sec: 1,
            memory_dedup_capacity: 4_096,
            max_rate_limit_buckets: 4_096,
            max_inflight_turns: 8,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    tokens: u32,
    last_refill: Duration,
}

#[derive(Debug, Default)]
struct MemoryDedupCache {
    capacity: usize,
    order: VecDeque<(ChannelKind, String, i64)>,
    entries: BTreeMap<(ChannelKind, String), i64>,
}

impl MemoryDedupCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            order: VecDeque::new(),
            entries: BTreeMap::new(),
        }
    }

    fn contains(&mut self, channel: ChannelKind, event_id: &str, now_unix: i64, ttl: i64) -> bool {
        while let Some((_, _, seen)) = self.order.front()
            && now_unix.saturating_sub(*seen) > ttl
        {
            let Some((channel, id, seen)) = self.order.pop_front() else {
                break;
            };
            let key = (channel, id);
            if self.entries.get(&key) == Some(&seen) {
                self.entries.remove(&key);
            }
        }
        self.entries
            .get(&(channel, event_id.to_owned()))
            .is_some_and(|seen| now_unix.saturating_sub(*seen) <= ttl)
    }

    fn remove(&mut self, channel: ChannelKind, event_id: &str, seen: i64) {
        let key = (channel, event_id.to_owned());
        if self.entries.get(&key) != Some(&seen) {
            return;
        }
        self.entries.remove(&key);
        self.order
            .retain(|(item_channel, item_id, _)| *item_channel != channel || item_id != event_id);
    }

    fn insert(&mut self, channel: ChannelKind, event_id: &str, now_unix: i64) {
        let key = (channel, event_id.to_owned());
        if self.entries.contains_key(&key) {
            return;
        }
        if self.order.len() >= self.capacity
            && let Some((evicted_channel, evicted_id, seen)) = self.order.pop_front()
        {
            let evicted = (evicted_channel, evicted_id);
            if self.entries.get(&evicted) == Some(&seen) {
                self.entries.remove(&evicted);
            }
        }
        self.entries.insert(key.clone(), now_unix);
        self.order.push_back((key.0, key.1, now_unix));
    }
}

/// Pure Layer 2 ingress guard enforcing trust boundaries, RBAC, rate limiting, two-layer dedup,
/// and global inflight turn concurrency.
pub struct IngressGuard {
    config: IngressGuardConfig,
    access_repo: Arc<dyn AccessRuleRepo>,
    dedup_repo: Arc<dyn DedupRepo>,
    monotonic: Arc<dyn MonotonicClock>,
    buckets: Mutex<BTreeMap<(String, String), TokenBucket>>,
    memory_dedup: Mutex<MemoryDedupCache>,
    inflight_semaphore: Arc<Semaphore>,
}

impl IngressGuard {
    /// Constructs a new [`IngressGuard`] backed by Layer 0 repositories.
    #[must_use]
    pub fn new(
        config: IngressGuardConfig,
        access_repo: Arc<dyn AccessRuleRepo>,
        dedup_repo: Arc<dyn DedupRepo>,
    ) -> Self {
        Self::with_clock(
            config,
            access_repo,
            dedup_repo,
            Arc::new(SystemMonotonicClock::new()),
        )
    }

    /// Keeps every bucket on the same elapsed-time origin, independent of dedup timestamps.
    #[must_use]
    pub fn with_clock(
        config: IngressGuardConfig,
        access_repo: Arc<dyn AccessRuleRepo>,
        dedup_repo: Arc<dyn DedupRepo>,
        monotonic: Arc<dyn MonotonicClock>,
    ) -> Self {
        let permits = config.max_inflight_turns.max(1);
        Self {
            config,
            access_repo,
            dedup_repo,
            monotonic,
            buckets: Mutex::new(BTreeMap::new()),
            memory_dedup: Mutex::new(MemoryDedupCache::new(config.memory_dedup_capacity)),
            inflight_semaphore: Arc::new(Semaphore::new(permits)),
        }
    }

    /// Returns the shared global inflight concurrency semaphore.
    #[must_use]
    pub fn inflight_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.inflight_semaphore)
    }

    /// Returns the underlying persistent [`DedupRepo`] for periodic TTL cleanup.
    #[must_use]
    pub fn dedup_repo(&self) -> Arc<dyn DedupRepo> {
        Arc::clone(&self.dedup_repo)
    }

    /// Evaluates trust-domain isolation, RBAC, rate limit, and two-layer dedup for one inbound event.
    ///
    /// # Errors
    /// Returns [`SolenError::PolicyDenied`] on trust-domain mismatch, blocked/unauthorized principal,
    /// or rate limit exhaustion; propagates storage errors from ports.
    pub async fn check(
        &self,
        msg: &InboundMessage,
        now_unix: i64,
    ) -> Result<IngressDecision, SolenError> {
        self.check_with_ttl(
            msg,
            now_unix,
            solen_core::config::EngineSettings::default().inbound_dedup_ttl_secs,
        )
        .await
    }

    pub(crate) async fn check_with_ttl(
        &self,
        msg: &InboundMessage,
        now_unix: i64,
        ttl: i64,
    ) -> Result<IngressDecision, SolenError> {
        self.check_with_ttl_cancellable(msg, now_unix, ttl, None)
            .await
    }

    pub(crate) async fn check_with_ttl_cancellable(
        &self,
        msg: &InboundMessage,
        now_unix: i64,
        ttl: i64,
        cancel: Option<&CancellationToken>,
    ) -> Result<IngressDecision, SolenError> {
        let admitted = self.authorize_inner(msg, cancel).await?;
        // 3. Fast read-only in-memory dedup check (never pollutes cache on downstream failure).
        if self.memory_dedup_contains(msg.channel, &msg.event_id, now_unix, ttl) {
            return Ok(IngressDecision::Duplicate);
        }

        // 4. Per-user token-bucket rate limiter before persistent dedup so retries after backoff
        //    are not permanently recorded as duplicates.
        if !self.consume_rate_limit_token(&msg.conversation_key, &msg.sender_id) {
            return Err(SolenError::PolicyDenied {
                component: "engine",
                reason: "rate_limited",
            });
        }

        // 5. Persistent idempotency deduplication; populate in-memory LRU only after DB confirms.
        let dedup_status = self
            .dedup_repo
            .record_if_new(msg.channel, &msg.event_id, now_unix)
            .await?;
        if dedup_status == DedupStatus::Duplicate {
            return Ok(IngressDecision::Duplicate);
        }

        // A duplicate does not carry the original timestamp and must never extend retention.
        self.remember_memory_dedup(msg.channel, &msg.event_id, now_unix);
        Ok(admitted)
    }

    pub(crate) async fn authorize_cancellable(
        &self,
        msg: &InboundMessage,
        cancel: &CancellationToken,
    ) -> Result<IngressDecision, SolenError> {
        self.authorize_inner(msg, Some(cancel)).await
    }

    async fn authorize_inner(
        &self,
        msg: &InboundMessage,
        cancel: Option<&CancellationToken>,
    ) -> Result<IngressDecision, SolenError> {
        // 1. Strict `official:` <-> channel trust-domain isolation (Fail-Closed).
        if !msg
            .conversation_key
            .matches_channel_trust_domain(msg.channel)
        {
            return Err(SolenError::PolicyDenied {
                component: "engine",
                reason: "trust_domain_mismatch",
            });
        }

        // 2. Three-tier RBAC with strict `official:` isolation before mutating rate/dedup state.
        let resolve = self
            .access_repo
            .resolve_access(&msg.conversation_key, &msg.sender_id);
        let rule = match cancel {
            Some(token) => tokio::select! {
                biased;
                () = token.cancelled() => return Err(SolenError::Cancelled { component: "engine" }),
                result = resolve => result?,
            },
            None => resolve.await?,
        };
        resolve_effective_access(&msg.conversation_key, msg.channel, rule)
    }

    pub(crate) async fn access_revision(
        &self,
        cancel: Option<&CancellationToken>,
    ) -> Result<u64, SolenError> {
        let revision = self.access_repo.access_revision();
        match cancel {
            Some(token) => tokio::select! {
                biased;
                () = token.cancelled() => Err(SolenError::Cancelled { component: "engine" }),
                result = revision => result,
            },
            None => revision.await,
        }
    }

    pub(crate) fn sync_access_revision(&self) -> Option<u64> {
        self.access_repo.sync_access_revision()
    }

    pub(crate) async fn access_rules_snapshot(
        &self,
        cancel: Option<&CancellationToken>,
    ) -> Result<Vec<AccessRule>, SolenError> {
        let rules = self.access_repo.list_rules();
        match cancel {
            Some(token) => tokio::select! {
                biased;
                () = token.cancelled() => Err(SolenError::Cancelled { component: "engine" }),
                result = rules => result,
            },
            None => rules.await,
        }
    }

    pub(crate) fn memory_dedup_contains(
        &self,
        channel: ChannelKind,
        event_id: &str,
        now_unix: i64,
        ttl: i64,
    ) -> bool {
        self.memory_dedup
            .lock()
            .is_ok_and(|mut cache| cache.contains(channel, event_id, now_unix, ttl))
    }

    pub(crate) async fn release_aliases(
        &self,
        channel: ChannelKind,
        keys: &[String],
        seen: i64,
    ) -> Result<(), SolenError> {
        self.dedup_repo
            .release_keys_if_seen(channel, keys, seen)
            .await?;
        if let Ok(mut cache) = self.memory_dedup.lock() {
            for key in keys {
                cache.remove(channel, key, seen);
            }
        }
        Ok(())
    }
    pub(crate) async fn release_event(
        &self,
        msg: &InboundMessage,
        seen: i64,
    ) -> Result<(), SolenError> {
        self.dedup_repo
            .release_if_seen(msg.channel, &msg.event_id, seen)
            .await?;
        if let Ok(mut cache) = self.memory_dedup.lock() {
            cache.remove(msg.channel, &msg.event_id, seen);
        }
        Ok(())
    }

    pub(crate) fn remember_memory_dedup(
        &self,
        channel: ChannelKind,
        event_id: &str,
        now_unix: i64,
    ) {
        if let Ok(mut cache) = self.memory_dedup.lock() {
            cache.insert(channel, event_id, now_unix);
        }
    }

    pub(crate) fn consume_rate_limit_token(&self, key: &ConversationKey, sender_id: &str) -> bool {
        let Ok(mut guard) = self.buckets.lock() else {
            return false;
        };
        let now = self.monotonic.now_monotonic();
        let bucket_key = (key.as_str().to_owned(), sender_id.to_owned());
        if !guard.contains_key(&bucket_key) && guard.len() >= self.config.max_rate_limit_buckets {
            // Deterministic eviction of oldest lexicographic key when bucket cap is reached.
            if let Some(first_key) = guard.keys().next().cloned() {
                guard.remove(&first_key);
            }
        }
        let burst = self.config.rate_limit_burst.max(1);
        let entry = guard.entry(bucket_key).or_insert(TokenBucket {
            tokens: burst,
            last_refill: now,
        });
        refill_bucket(entry, now, burst, self.config.rate_limit_refill_per_sec);
        if entry.tokens == 0 {
            return false;
        }
        entry.tokens = entry.tokens.saturating_sub(1);
        true
    }
}

fn refill_bucket(bucket: &mut TokenBucket, now: Duration, burst: u32, refill_per_sec: u32) {
    let elapsed = now.saturating_sub(bucket.last_refill).as_secs();
    if elapsed > 0 {
        let elapsed_u32 = u32::try_from(elapsed).unwrap_or(u32::MAX);
        let added = elapsed_u32.saturating_mul(refill_per_sec);
        bucket.tokens = bucket.tokens.saturating_add(added).min(burst);
        // Advance by whole ticks only: subsecond remainders belong to the next refill.
        bucket.last_refill = bucket
            .last_refill
            .saturating_add(Duration::from_secs(elapsed));
    }
}

fn resolve_effective_access(
    key: &ConversationKey,
    channel: ChannelKind,
    rule: Option<AccessRule>,
) -> Result<IngressDecision, SolenError> {
    // Reject private wildcard rules when evaluating an `official:` trust-domain conversation.
    let isolated_rule = rule.filter(|candidate| {
        if key.is_official() {
            candidate
                .scope_key
                .split_once(':')
                .is_some_and(|(prefix, _)| prefix.eq_ignore_ascii_case("official"))
        } else {
            true
        }
    });

    match isolated_rule {
        Some(matched) => {
            if matched.role == PrincipalRole::Blocked {
                return Err(SolenError::PolicyDenied {
                    component: "engine",
                    reason: "principal_blocked",
                });
            }
            let effective_role = if key.is_official() {
                // `official:` trust domain never grants private elevated roles.
                PrincipalRole::Member
            } else {
                matched.role
            };
            Ok(IngressDecision::Admitted {
                role: effective_role,
                direct_allowlisted: !key.is_official() && matched.direct_allowlisted,
                allowed_tools: matched.allowed_tools,
            })
        }
        None if channel == ChannelKind::Local && !key.is_official() => {
            // Synthetic local CLI/test sandbox defaults to Owner when no explicit rule denies it.
            Ok(IngressDecision::Admitted {
                role: PrincipalRole::Owner,
                direct_allowlisted: true,
                allowed_tools: Vec::new(),
            })
        }
        None => Err(SolenError::PolicyDenied {
            component: "engine",
            reason: "unauthorized_scope",
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, TokenBucket, refill_bucket};

    #[test]
    fn refill_saturates_clock_rollback_without_draining_or_panicking() {
        let secs = Duration::from_secs;
        let mut bucket = TokenBucket {
            tokens: 3,
            last_refill: secs(1_000),
        };
        refill_bucket(&mut bucket, secs(900), 10, 2);
        assert_eq!(bucket.tokens, 3);
        assert_eq!(bucket.last_refill, secs(1_000));
        refill_bucket(&mut bucket, secs(1_000), 10, 2);
        assert_eq!(bucket.tokens, 3);
        refill_bucket(&mut bucket, secs(1_001), 10, 2);
        assert_eq!(bucket.tokens, 5);
        assert_eq!(bucket.last_refill, secs(1_001));
        refill_bucket(&mut bucket, secs(1_021), 10, 2);
        assert_eq!(bucket.tokens, 10);
        assert_eq!(bucket.last_refill, secs(1_021));

        let mut empty = TokenBucket {
            tokens: 0,
            last_refill: Duration::MAX,
        };
        refill_bucket(&mut empty, Duration::ZERO, 10, 2);
        assert_eq!(empty.tokens, 0);
        assert_eq!(empty.last_refill, Duration::MAX);
    }

    #[test]
    fn refill_keeps_fractional_ticks_and_caps_large_advances() {
        let mut bucket = TokenBucket {
            tokens: 0,
            last_refill: Duration::from_millis(750),
        };
        for (ms, expected) in [(1_749, 0), (2_749, 1), (2_750, 2)] {
            refill_bucket(&mut bucket, Duration::from_millis(ms), 10, 1);
            assert_eq!(bucket.tokens, expected);
        }
        refill_bucket(&mut bucket, Duration::MAX, 10, u32::MAX);
        assert_eq!(bucket.tokens, 10);
    }
}

//! Layer 2 pure Bot runtime (7-stage message pipeline, per-conversation Actor/Mailbox,
//! conservative reply pacing, fixed-budget context assembly, and bounded memory compaction).
//!
//! Contains zero direct database, HTTP, or process IO; interacts with Layer 1 adapters strictly
//! through `solen_core::ports`.

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]

pub mod context;
pub mod guard;
pub mod pacing;
#[cfg(feature = "reminders")]
pub mod reminder;
pub mod supervisor;

use std::sync::Arc;
use std::time::Duration;

use solen_core::channel::ConversationKey;
use solen_core::config::EngineSettings;
use solen_core::error::SolenError;
use solen_core::ports::{
    BotControlPort, BoxFuture, InboundDispatchPort, InboundMessage, LlmStreamSink, MuteState,
    ReadinessProbe, RuntimeStatusSnapshot,
};
use solen_core::redaction::redact_text_shape;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

pub use context::{
    AssembledContext, SummaryCompactionRequest, assemble_context, estimate_blocks_tokens,
    estimate_text_tokens,
};
pub use guard::{IngressDecision, IngressGuard, IngressGuardConfig};
pub use pacing::{
    ConversationMute, DeterministicInterjectionDecider, InterjectionDecider, MentionKind,
    PacingDecision, PacingInput, ReplyPacingDefaults, ReplyPacingState,
};
#[cfg(feature = "reminders")]
pub use reminder::{DEFAULT_REMINDER_BATCH_LIMIT, ReminderDispatcher, ReminderTickReport};
pub use supervisor::{BackpressureSnapshot, ConversationSupervisor, EnginePorts, TurnOutcome};

/// Default bounded per-conversation actor mailbox capacity.
pub const DEFAULT_MAILBOX_CAPACITY: usize = 32;
/// Default maximum tool rounds inside a single bounded Bot turn.
pub const DEFAULT_MAX_TOOL_ROUNDS: u8 = 6;
/// Hard ceiling for tool rounds inside a single Bot turn.
pub const HARD_MAX_TOOL_ROUNDS: u8 = 12;

/// Pure Layer 2 Bot engine runtime wrapping [`ConversationSupervisor`] and [`BotControlPort`].
#[derive(Clone)]
pub struct EngineRuntime {
    pacing: ReplyPacingDefaults,
    supervisor: Option<Arc<ConversationSupervisor>>,
    ports: Option<Arc<EnginePorts>>,
}

impl Default for EngineRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for EngineRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineRuntime")
            .field("pacing", &self.pacing)
            .field("active_actors", &self.active_actor_count())
            .finish_non_exhaustive()
    }
}

impl EngineRuntime {
    /// Creates a minimal engine runtime with conservative pacing defaults (Phase 0.5 baseline).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pacing: ReplyPacingDefaults {
                group_interjection_enabled: false,
                group_interjection_probability: 20,
                group_interjection_cooldown_secs: 30,
                group_debounce_ms: 400,
                group_debounce_max_messages: 8,
            },
            supervisor: None,
            ports: None,
        }
    }

    /// Wires a live 7-stage Bot engine runtime over pure Layer 0 ports.
    #[must_use]
    pub fn with_ports(
        settings: EngineSettings,
        pacing: ReplyPacingDefaults,
        guard: Arc<IngressGuard>,
        ports: Arc<EnginePorts>,
    ) -> Self {
        Self::with_ports_and_decider(
            settings,
            pacing,
            guard,
            ports,
            Arc::new(DeterministicInterjectionDecider),
        )
    }

    /// Wires a live 7-stage Bot engine runtime with an explicit deterministic [`InterjectionDecider`].
    #[must_use]
    pub fn with_ports_and_decider(
        settings: EngineSettings,
        pacing: ReplyPacingDefaults,
        guard: Arc<IngressGuard>,
        ports: Arc<EnginePorts>,
        decider: Arc<dyn InterjectionDecider>,
    ) -> Self {
        let supervisor = Arc::new(ConversationSupervisor::with_decider(
            settings,
            pacing,
            guard,
            Arc::clone(&ports),
            decider,
        ));
        Self {
            pacing,
            supervisor: Some(supervisor),
            ports: Some(ports),
        }
    }

    /// Returns the configured pacing defaults.
    #[must_use]
    pub const fn pacing_defaults(&self) -> ReplyPacingDefaults {
        self.pacing
    }

    /// Returns the number of active per-conversation actors.
    #[must_use]
    pub fn active_actor_count(&self) -> usize {
        self.supervisor
            .as_ref()
            .map_or(0, |sup| sup.active_actor_count())
    }

    /// Returns mailbox backpressure counter snapshots.
    #[must_use]
    pub fn backpressure_metrics(&self) -> BackpressureSnapshot {
        self.supervisor
            .as_ref()
            .map_or_else(BackpressureSnapshot::default, |sup| {
                sup.backpressure_metrics()
            })
    }

    /// Submits an inbound message to the per-conversation actor pipeline without awaiting turn end.
    ///
    /// # Errors
    /// Returns [`SolenError`] if the runtime is unwired, shutting down, or ingress denies the message.
    pub async fn submit(
        &self,
        inbound: InboundMessage,
        sink: Option<Arc<dyn LlmStreamSink>>,
        turn_cancel: Option<CancellationToken>,
    ) -> Result<oneshot::Receiver<Result<TurnOutcome, SolenError>>, SolenError> {
        let Some(sup) = &self.supervisor else {
            return Err(SolenError::Internal {
                component: "engine",
                detail: "engine supervisor not initialized".to_owned(),
            });
        };
        sup.submit(inbound, sink, turn_cancel).await
    }

    /// Executes a full inbound message turn through the 7-stage pipeline and awaits its outcome.
    ///
    /// # Errors
    /// Returns [`SolenError`] if ingress denies the turn or a required port fails.
    pub async fn handle_message(
        &self,
        inbound: InboundMessage,
        sink: Option<Arc<dyn LlmStreamSink>>,
        turn_cancel: Option<CancellationToken>,
    ) -> Result<TurnOutcome, SolenError> {
        let Some(sup) = &self.supervisor else {
            return Err(SolenError::Internal {
                component: "engine",
                detail: "engine supervisor not initialized".to_owned(),
            });
        };
        sup.handle_message(inbound, sink, turn_cancel).await
    }

    /// Bind a channel's actor-only enrichment adapter and whole-batch deadline.
    pub fn register_enricher(
        &self,
        port: Arc<dyn solen_core::ports::InboundEnrichmentPort>,
        timeout: Duration,
    ) {
        if let Some(sup) = &self.supervisor {
            sup.register_enricher(port, timeout);
        }
    }
    /// Starts the periodic idle-actor eviction task bound to this runtime's lifecycle.
    pub fn start_idle_reaper(&self, interval: Duration) {
        if let Some(sup) = &self.supervisor {
            sup.start_idle_reaper(interval);
        }
    }

    /// Reaps idle conversation actors exceeding the configured inactivity timeout.
    pub async fn reap_idle_actors(&self) -> usize {
        match &self.supervisor {
            Some(sup) => sup.reap_idle_actors().await,
            None => 0,
        }
    }

    /// Starts the periodic `inbound_dedup` TTL cleanup task bound to this runtime's lifecycle.
    pub fn start_dedup_pruner(&self, interval: Duration, ttl_secs: i64) {
        if let Some(sup) = &self.supervisor {
            sup.start_dedup_pruner(interval, ttl_secs);
        }
    }

    /// Prunes expired `inbound_dedup` rows older than `now_unix - ttl_secs`.
    ///
    /// # Errors
    /// Propagates storage errors from `DedupRepo::prune_before`.
    pub async fn prune_expired_dedup(&self, ttl_secs: i64) -> Result<u64, SolenError> {
        match &self.supervisor {
            Some(sup) => sup.prune_expired_dedup(ttl_secs).await,
            None => Ok(0),
        }
    }

    /// Cancels read-only admission stages before channel leases drain; committed turns keep
    /// their supervision until [`Self::shutdown`].
    pub fn cancel_admission(&self) {
        if let Some(sup) = &self.supervisor {
            sup.cancel_admission();
        }
    }

    /// Gracefully drains inflight turns up to `grace`, cancels stragglers, and joins all tasks.
    pub async fn shutdown(&self, grace: Duration) {
        if let Some(sup) = &self.supervisor {
            sup.shutdown(grace).await;
        }
    }
}

impl InboundDispatchPort for EngineRuntime {
    fn admit_webhook(
        &self,
        request: solen_core::ports::WebhookAdmissionRequest,
    ) -> BoxFuture<'_, Result<solen_core::ports::InboundAdmissionOutcome, SolenError>> {
        Box::pin(async move {
            let Some(sup) = &self.supervisor else {
                return Ok(solen_core::ports::InboundAdmissionOutcome::Closing);
            };
            sup.admit_webhook(request).await
        })
    }

    fn dispatch(&self, message: InboundMessage) -> BoxFuture<'_, Result<(), SolenError>> {
        Box::pin(async move {
            let scope_redacted = redact_text_shape(message.conversation_key.as_str());
            match self.submit(message, None, None).await {
                Ok(_rx) => Ok(()),
                Err(SolenError::PolicyDenied { reason, .. }) => {
                    aster_forge_logging::debug!(
                        scope = %scope_redacted,
                        reason = reason,
                        "inbound channel event rejected by ingress policy"
                    );
                    Ok(())
                }
                Err(err) => Err(err),
            }
        })
    }
}

impl ReadinessProbe for EngineRuntime {
    fn component_name(&self) -> &'static str {
        "engine"
    }

    fn is_ready(&self) -> bool {
        self.pacing.group_interjection_probability <= 100
    }
}

impl BotControlPort for EngineRuntime {
    fn runtime_status(&self) -> BoxFuture<'_, Result<RuntimeStatusSnapshot, SolenError>> {
        Box::pin(async move {
            let active_actors = self.active_actor_count();
            let channel_count = self
                .supervisor
                .as_ref()
                .map_or(0, |sup| sup.channel_count());
            let provider_count = usize::from(self.ports.is_some());
            let tool_count = self
                .ports
                .as_ref()
                .and_then(|p| p.tools.as_ref())
                .map_or(0, |reg| reg.tool_count());
            Ok(RuntimeStatusSnapshot {
                active_actors,
                channel_count,
                provider_count,
                tool_count,
            })
        })
    }

    fn set_conversation_muted<'a>(
        &'a self,
        key: &'a ConversationKey,
        state: MuteState,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            let Some(ports) = &self.ports else {
                return Err(SolenError::Internal {
                    component: "engine",
                    detail: "engine ports not initialized".to_owned(),
                });
            };
            ports.conversations.set_muted(key, state).await
        })
    }

    fn clear_conversation_context<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            let supervisor = self
                .supervisor
                .as_ref()
                .ok_or_else(|| SolenError::Internal {
                    component: "engine",
                    detail: "engine supervisor not initialized".to_owned(),
                })?;
            supervisor.clear_summary(key).await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use aster_forge_utils::time::TimeSource;
    use chrono::{DateTime, Utc};
    use solen_core::channel::{ChannelKind, ConversationKey};
    use solen_core::config::EngineSettings;
    use solen_core::content::ContentBlock;
    use solen_core::error::{ErrorKind, SolenError};
    use solen_core::policy::{ChatVisibility, PrincipalRole, ToolMutability};
    use solen_core::ports::{
        AccessRule, AccessRuleRepo, BoxFuture, CancelTokenPort, ChannelOutboundPort,
        ConversationRecord, ConversationRepo, ConversationSummary, DedupRepo, DedupStatus,
        InboundMessage, LlmProviderPort, LlmRequest, LlmResponse, LlmStreamSink, LlmToolCall,
        MemoryFact, MemoryRepo, OutboundMessage, ReadinessProbe, StoredMessage, TokenUsage,
        ToolCallContext, ToolName, ToolOutput, ToolRegistryPort, ToolSpec,
    };
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;

    use super::{
        DEFAULT_MAILBOX_CAPACITY, DEFAULT_MAX_TOOL_ROUNDS, EnginePorts, EngineRuntime,
        HARD_MAX_TOOL_ROUNDS, IngressGuard, IngressGuardConfig, MentionKind, ReplyPacingDefaults,
        TurnOutcome,
    };

    pub(crate) struct VirtualClock(pub(crate) AtomicI64);
    impl VirtualClock {
        pub(crate) fn new(unix: i64) -> Self {
            Self(AtomicI64::new(unix))
        }
        pub(crate) fn advance(&self, delta: i64) {
            self.0.fetch_add(delta, Ordering::AcqRel);
        }
    }
    impl TimeSource for VirtualClock {
        fn now(&self) -> DateTime<Utc> {
            DateTime::<Utc>::from_timestamp(self.0.load(Ordering::Acquire), 0).expect("ts")
        }
    }

    #[derive(Default)]
    pub(crate) struct InMemoryRepos {
        convs: Mutex<BTreeMap<String, ConversationRecord>>,
        messages: Mutex<Vec<StoredMessage>>,
        summaries: Mutex<BTreeMap<String, ConversationSummary>>,
        facts: Mutex<Vec<MemoryFact>>,
        dedup: Mutex<BTreeMap<(ChannelKind, String), i64>>,
        rules: Mutex<Vec<AccessRule>>,
        sent_outbound: Mutex<Vec<OutboundMessage>>,
        next_msg_id: AtomicI64,
        get_count: AtomicUsize,
        policy_epochs: Mutex<BTreeMap<String, u64>>,
    }

    impl InMemoryRepos {
        fn bump_policy_epoch(&self, key: &str) {
            let mut epochs = self.policy_epochs.lock().expect("lock");
            let entry = epochs.entry(key.to_owned()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    impl ConversationRepo for InMemoryRepos {
        fn get<'a>(
            &'a self,
            key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
            Box::pin(async move {
                let found = self.convs.lock().expect("lock").get(key.as_str()).cloned();
                self.get_count.fetch_add(1, Ordering::AcqRel);
                Ok(found)
            })
        }
        fn upsert<'a>(
            &'a self,
            record: &'a ConversationRecord,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async move {
                self.convs
                    .lock()
                    .expect("lock")
                    .insert(record.conversation_key.as_str().to_owned(), record.clone());
                self.bump_policy_epoch(record.conversation_key.as_str());
                Ok(())
            })
        }
        fn set_muted<'a>(
            &'a self,
            key: &'a ConversationKey,
            state: solen_core::ports::MuteState,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async move {
                let mut convs = self.convs.lock().expect("lock");
                let record = convs.get_mut(key.as_str()).ok_or(SolenError::Permanent {
                    component: "test",
                    detail: "conversation missing".to_owned(),
                })?;
                record.muted = state == solen_core::ports::MuteState::Muted;
                drop(convs);
                self.bump_policy_epoch(key.as_str());
                Ok(())
            })
        }
        fn touch<'a>(
            &'a self,
            key: &'a ConversationKey,
            channel: ChannelKind,
            title: String,
            now: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async move {
                self.convs
                    .lock()
                    .expect("lock")
                    .entry(key.as_str().to_owned())
                    .or_insert_with(|| ConversationRecord {
                        conversation_key: key.clone(),
                        channel_kind: channel,
                        title_masked: title,
                        persona_id: None,
                        model_override: None,
                        pacing_json: None,
                        muted: false,
                        last_active_unix: now,
                    })
                    .last_active_unix = now;
                self.bump_policy_epoch(key.as_str());
                Ok(())
            })
        }
        fn has_platform_message<'a>(
            &'a self,
            key: &'a ConversationKey,
            platform_id: &'a str,
        ) -> BoxFuture<'a, Result<bool, SolenError>> {
            Box::pin(async move {
                Ok(self.messages.lock().expect("lock").iter().any(|row| {
                    &row.conversation_key == key
                        && row.platform_msg_id.as_deref() == Some(platform_id)
                }))
            })
        }
        fn append_message<'a>(
            &'a self,
            message: &'a StoredMessage,
        ) -> BoxFuture<'a, Result<i64, SolenError>> {
            Box::pin(async move {
                let id = self
                    .next_msg_id
                    .fetch_add(1, Ordering::AcqRel)
                    .saturating_add(1);
                let mut stored = message.clone();
                stored.id = id;
                self.messages.lock().expect("lock").push(stored);
                Ok(id)
            })
        }
        fn recent_messages<'a>(
            &'a self,
            key: &'a ConversationKey,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            Box::pin(async move {
                let all = self.messages.lock().expect("lock");
                let mut filtered: Vec<StoredMessage> = all
                    .iter()
                    .filter(|m| &m.conversation_key == key)
                    .cloned()
                    .collect();
                if filtered.len() > limit {
                    let drop_count = filtered.len().saturating_sub(limit);
                    filtered.drain(..drop_count);
                }
                Ok(filtered)
            })
        }
        fn messages_after<'a>(
            &'a self,
            key: &'a ConversationKey,
            after_id: i64,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            Box::pin(async move {
                let all = self.messages.lock().expect("lock");
                let filtered: Vec<StoredMessage> = all
                    .iter()
                    .filter(|m| &m.conversation_key == key && m.id > after_id)
                    .take(limit)
                    .cloned()
                    .collect();
                Ok(filtered)
            })
        }
        fn conversation_revision(
            &self,
            key: &ConversationKey,
        ) -> BoxFuture<'_, Result<Option<u64>, SolenError>> {
            let revision = self
                .policy_epochs
                .lock()
                .expect("lock")
                .get(key.as_str())
                .copied()
                .unwrap_or(0);
            Box::pin(async move { Ok(Some(revision)) })
        }
        fn sync_conversation_revision(&self, key: &ConversationKey) -> Option<u64> {
            let revision = self
                .policy_epochs
                .lock()
                .expect("lock")
                .get(key.as_str())
                .copied()
                .unwrap_or(0);
            Some(revision)
        }
    }

    impl MemoryRepo for InMemoryRepos {
        fn get_summary<'a>(
            &'a self,
            key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Option<ConversationSummary>, SolenError>> {
            Box::pin(async move {
                Ok(self
                    .summaries
                    .lock()
                    .expect("lock")
                    .get(key.as_str())
                    .cloned())
            })
        }
        fn upsert_summary<'a>(
            &'a self,
            summary: &'a ConversationSummary,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async move {
                self.summaries.lock().expect("lock").insert(
                    summary.conversation_key.as_str().to_owned(),
                    summary.clone(),
                );
                Ok(())
            })
        }
        fn delete_summary<'a>(
            &'a self,
            key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async move {
                self.summaries.lock().expect("lock").remove(key.as_str());
                Ok(())
            })
        }
        fn write_fact<'a>(
            &'a self,
            fact: &'a MemoryFact,
        ) -> BoxFuture<'a, Result<i64, SolenError>> {
            Box::pin(async move {
                let mut guard = self.facts.lock().expect("lock");
                let id = i64::try_from(guard.len()).unwrap_or(0).saturating_add(1);
                let mut copy = fact.clone();
                copy.id = id;
                guard.push(copy);
                Ok(id)
            })
        }
        fn search_facts<'a>(
            &'a self,
            scope_key: &'a ConversationKey,
            query: &'a str,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<MemoryFact>, SolenError>> {
            assert!(
                !scope_key.is_official(),
                "official turns must skip memory recall"
            );
            Box::pin(async move {
                let guard = self.facts.lock().expect("lock");
                Ok(guard
                    .iter()
                    .filter(|f| &f.scope_key == scope_key && f.content.contains(query))
                    .take(limit)
                    .cloned()
                    .collect())
            })
        }
    }

    impl DedupRepo for InMemoryRepos {
        fn record_if_all_new<'a>(
            &'a self,
            ch: ChannelKind,
            keys: &'a [String],
            seen: i64,
        ) -> BoxFuture<'a, Result<DedupStatus, SolenError>> {
            Box::pin(async move {
                let mut map = self.dedup.lock().expect("map");
                if keys.iter().any(|k| map.contains_key(&(ch, k.clone()))) {
                    return Ok(DedupStatus::Duplicate);
                }
                for k in keys {
                    map.insert((ch, k.clone()), seen);
                }
                Ok(DedupStatus::Fresh)
            })
        }
        fn release_keys_if_seen<'a>(
            &'a self,
            ch: ChannelKind,
            keys: &'a [String],
            seen: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async move {
                let mut map = self.dedup.lock().expect("map");
                map.retain(|(channel, key), time| {
                    *channel != ch || *time != seen || !keys.contains(key)
                });
                Ok(())
            })
        }

        fn record_if_new<'a>(
            &'a self,
            channel: ChannelKind,
            event_key: &'a str,
            seen_unix: i64,
        ) -> BoxFuture<'a, Result<DedupStatus, SolenError>> {
            Box::pin(async move {
                let mut guard = self.dedup.lock().expect("lock");
                let key = (channel, event_key.to_owned());
                if let std::collections::btree_map::Entry::Vacant(entry) = guard.entry(key) {
                    entry.insert(seen_unix);
                    Ok(DedupStatus::Fresh)
                } else {
                    Ok(DedupStatus::Duplicate)
                }
            })
        }
        fn release_if_seen<'a>(
            &'a self,
            channel: ChannelKind,
            event_key: &'a str,
            seen_unix: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async move {
                let mut rows = self.dedup.lock().expect("lock");
                let key = (channel, event_key.to_owned());
                if rows.get(&key) == Some(&seen_unix) {
                    rows.remove(&key);
                }
                Ok(())
            })
        }
        fn prune_before(&self, cutoff_unix: i64) -> BoxFuture<'_, Result<u64, SolenError>> {
            Box::pin(async move {
                let mut guard = self.dedup.lock().expect("lock");
                let before = guard.len();
                guard.retain(|_, seen| *seen >= cutoff_unix);
                let removed = before.saturating_sub(guard.len());
                Ok(u64::try_from(removed).unwrap_or(0))
            })
        }
    }

    impl AccessRuleRepo for InMemoryRepos {
        fn resolve_access<'a>(
            &'a self,
            key: &'a ConversationKey,
            principal_id: &'a str,
        ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>> {
            Box::pin(async move {
                let guard = self.rules.lock().expect("lock");
                let matched = guard
                    .iter()
                    .find(|r| {
                        (r.scope_key == key.as_str() || r.scope_key == "*")
                            && (r.principal_id == principal_id || r.principal_id == "*")
                    })
                    .cloned();
                Ok(matched)
            })
        }
        fn upsert_rule<'a>(
            &'a self,
            rule: &'a AccessRule,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async move {
                self.rules.lock().expect("lock").push(rule.clone());
                Ok(())
            })
        }
        fn list_rules(&self) -> BoxFuture<'_, Result<Vec<AccessRule>, SolenError>> {
            Box::pin(async move { Ok(self.rules.lock().expect("lock").clone()) })
        }
        fn sync_access_revision(&self) -> Option<u64> {
            let rules = self.rules.lock().expect("lock");
            Some(solen_core::ports::access_rules_fingerprint(&rules))
        }
    }

    impl ChannelOutboundPort for InMemoryRepos {
        fn channel_kind(&self) -> ChannelKind {
            ChannelKind::Local
        }
        fn send<'a>(
            &'a self,
            message: &'a OutboundMessage,
        ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
            Box::pin(async move {
                let mut guard = self.sent_outbound.lock().expect("lock");
                guard.push(message.clone());
                Ok(Some(format!("out-{}", guard.len())))
            })
        }
    }

    pub(crate) enum MockLlmMode {
        Echo,
        Delayed {
            delay_ms: u64,
            order_log: Arc<Mutex<Vec<String>>>,
            active_now: Arc<AtomicUsize>,
            max_concurrent: Arc<AtomicUsize>,
        },
        Gated {
            gate: Arc<Notify>,
            started: Arc<Notify>,
        },
        FailWithSecret,
    }

    pub(crate) struct MockLlm {
        pub(crate) mode: MockLlmMode,
        pub(crate) calls: AtomicUsize,
    }

    impl LlmProviderPort for MockLlm {
        fn provider_id(&self) -> &'static str {
            "mock_llm"
        }
        fn complete<'a>(
            &'a self,
            request: &'a LlmRequest,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            self.complete_stream(request, None, None)
        }
        fn complete_stream<'a>(
            &'a self,
            request: &'a LlmRequest,
            _sink: Option<&'a dyn LlmStreamSink>,
            cancel: Option<&'a dyn CancelTokenPort>,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::AcqRel);
                let last_text = request
                    .messages
                    .last()
                    .and_then(|m| m.blocks.first())
                    .map_or_else(String::new, |b| match b {
                        ContentBlock::Text { text } => text.clone(),
                        ContentBlock::QuoteRef { .. }
                        | ContentBlock::ImageRef { .. }
                        | ContentBlock::Image { .. } => String::new(),
                    });
                match &self.mode {
                    MockLlmMode::Echo => Ok(LlmResponse {
                        provider_id: "mock_llm".to_owned(),
                        model: request.model_alias.clone(),
                        text: format!("echo:{last_text}"),
                        tool_calls: Vec::new(),
                        usage: TokenUsage {
                            input_tokens: 5,
                            output_tokens: 3,
                        },
                    }),
                    MockLlmMode::Delayed {
                        delay_ms,
                        order_log,
                        active_now,
                        max_concurrent,
                    } => {
                        let cur = active_now.fetch_add(1, Ordering::AcqRel).saturating_add(1);
                        let _ = max_concurrent.fetch_max(cur, Ordering::AcqRel);
                        order_log
                            .lock()
                            .expect("lock")
                            .push(format!("start:{last_text}"));
                        tokio::time::sleep(Duration::from_millis(*delay_ms)).await;
                        order_log
                            .lock()
                            .expect("lock")
                            .push(format!("end:{last_text}"));
                        active_now.fetch_sub(1, Ordering::AcqRel);
                        Ok(LlmResponse {
                            provider_id: "mock_llm".to_owned(),
                            model: request.model_alias.clone(),
                            text: format!("done:{last_text}"),
                            tool_calls: Vec::new(),
                            usage: TokenUsage::default(),
                        })
                    }
                    MockLlmMode::Gated { gate, started } => {
                        started.notify_one();
                        if let Some(tok) = cancel {
                            tokio::select! {
                                () = tok.cancelled() => return Err(SolenError::Cancelled { component: "mock_llm" }),
                                () = gate.notified() => {}
                            }
                        } else {
                            gate.notified().await;
                        }
                        Ok(LlmResponse {
                            provider_id: "mock_llm".to_owned(),
                            model: request.model_alias.clone(),
                            text: format!("gated:{last_text}"),
                            tool_calls: Vec::new(),
                            usage: TokenUsage::default(),
                        })
                    }
                    MockLlmMode::FailWithSecret => Err(SolenError::Internal {
                        component: "providers",
                        detail: "upstream failed with secret sk-must-never-reach-user-10001"
                            .to_owned(),
                    }),
                }
            })
        }
    }

    pub(crate) fn build_engine(
        settings: EngineSettings,
        repos: &Arc<InMemoryRepos>,
        llm: Arc<dyn LlmProviderPort>,
        clock: Arc<dyn TimeSource>,
    ) -> EngineRuntime {
        build_with_decider(
            settings,
            repos,
            llm,
            clock,
            Arc::new(super::DeterministicInterjectionDecider),
        )
    }

    fn build_with_decider(
        settings: EngineSettings,
        repos: &Arc<InMemoryRepos>,
        llm: Arc<dyn LlmProviderPort>,
        clock: Arc<dyn TimeSource>,
        decider: Arc<dyn super::InterjectionDecider>,
    ) -> EngineRuntime {
        let guard = Arc::new(IngressGuard::new(
            IngressGuardConfig {
                max_inflight_turns: settings.max_inflight_turns,
                rate_limit_burst: 64,
                ..IngressGuardConfig::default()
            },
            Arc::clone(repos) as Arc<dyn AccessRuleRepo>,
            Arc::clone(repos) as Arc<dyn DedupRepo>,
        ));
        let mut channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> = BTreeMap::new();
        channels.insert(
            ChannelKind::Local,
            Arc::clone(repos) as Arc<dyn ChannelOutboundPort>,
        );
        let ports = Arc::new(EnginePorts {
            conversations: Arc::clone(repos) as Arc<dyn ConversationRepo>,
            memory: Arc::clone(repos) as Arc<dyn MemoryRepo>,
            llm,
            channels,
            tools: None,
            time_source: clock,
        });
        let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
        EngineRuntime::with_ports_and_decider(settings, pacing, guard, ports, decider)
    }

    pub(crate) fn local_msg(
        conv: &str,
        event_id: &str,
        text: &str,
        visibility: ChatVisibility,
        mention: MentionKind,
    ) -> InboundMessage {
        InboundMessage {
            channel: ChannelKind::Local,
            conversation_key: ConversationKey::parse(conv).expect("key"),
            event_id: event_id.to_owned(),
            platform_msg_id: Some(format!("p-{event_id}")),
            sender_id: "user-10001".to_owned(),
            sender_name: "Alice".to_owned(),
            visibility,
            mentions_bot: mention == MentionKind::Addressed,
            blocks: vec![ContentBlock::Text {
                text: text.to_owned(),
            }],
            model_alias: None,
        }
    }

    #[test]
    fn conservative_pacing_and_turn_bounds_are_ready() {
        let engine = EngineRuntime::new();
        assert_eq!(engine.pacing_defaults().group_interjection_probability, 20);
        assert_eq!(DEFAULT_MAILBOX_CAPACITY, 32);
        const { assert!(DEFAULT_MAX_TOOL_ROUNDS <= HARD_MAX_TOOL_ROUNDS) };
        assert!(engine.is_ready());
    }

    #[tokio::test]
    async fn same_conversation_is_strictly_fifo_while_distinct_conversations_run_in_parallel() {
        let repos = Arc::new(InMemoryRepos::default());
        let order_log = Arc::new(Mutex::new(Vec::new()));
        let active_now = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let llm = Arc::new(MockLlm {
            mode: MockLlmMode::Delayed {
                delay_ms: 40,
                order_log: Arc::clone(&order_log),
                active_now,
                max_concurrent: Arc::clone(&max_concurrent),
            },
            calls: AtomicUsize::new(0),
        });
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let engine = build_engine(EngineSettings::default(), &repos, llm, clock);

        let r1 = engine
            .submit(
                local_msg(
                    "local:convA",
                    "e1",
                    "A1",
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("submit A1");
        let r2 = engine
            .submit(
                local_msg(
                    "local:convA",
                    "e2",
                    "A2",
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("submit A2");
        let r3 = engine
            .submit(
                local_msg(
                    "local:convB",
                    "e3",
                    "B1",
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("submit B1");

        assert!(matches!(
            r1.await.expect("r1"),
            Ok(TurnOutcome::Replied { .. })
        ));
        assert!(matches!(
            r2.await.expect("r2"),
            Ok(TurnOutcome::Replied { .. })
        ));
        assert!(matches!(
            r3.await.expect("r3"),
            Ok(TurnOutcome::Replied { .. })
        ));

        let log = order_log.lock().expect("lock").clone();
        let a1_end = log.iter().position(|s| s == "end:A1").expect("end:A1");
        let a2_start = log.iter().position(|s| s == "start:A2").expect("start:A2");
        assert!(
            a1_end < a2_start,
            "same conversation violated FIFO: {log:?}"
        );
        assert!(
            max_concurrent.load(Ordering::Acquire) >= 2,
            "distinct conversations must run concurrently"
        );
        engine.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn full_mailbox_evicts_low_priority_ambient_messages_to_preserve_bot_mentions() {
        let repos = Arc::new(InMemoryRepos::default());
        let gate = Arc::new(Notify::new());
        let started = Arc::new(Notify::new());
        let llm = Arc::new(MockLlm {
            mode: MockLlmMode::Gated {
                gate: Arc::clone(&gate),
                started: Arc::clone(&started),
            },
            calls: AtomicUsize::new(0),
        });
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let settings = EngineSettings {
            mailbox_capacity: 2,
            group_debounce_ms: 0,
            ..EngineSettings::default()
        };
        let engine = build_engine(settings, &repos, llm, clock);

        let t0 = engine
            .submit(
                local_msg(
                    "local:grp",
                    "g0",
                    "inflight",
                    ChatVisibility::Group,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("submit inflight");
        started.notified().await;

        let ambient1 = engine
            .submit(
                local_msg(
                    "local:grp",
                    "g1",
                    "amb1",
                    ChatVisibility::Group,
                    MentionKind::Ambient,
                ),
                None,
                None,
            )
            .await
            .expect("submit amb1");
        let ambient2 = engine
            .submit(
                local_msg(
                    "local:grp",
                    "g2",
                    "amb2",
                    ChatVisibility::Group,
                    MentionKind::Ambient,
                ),
                None,
                None,
            )
            .await
            .expect("submit amb2");

        let mention = engine
            .submit(
                local_msg(
                    "local:grp",
                    "g3",
                    "important",
                    ChatVisibility::Group,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("submit mention");

        assert_eq!(
            ambient1.await.expect("amb1"),
            Ok(TurnOutcome::DroppedBackpressure)
        );
        assert_eq!(engine.backpressure_metrics().evicted_low_priority, 1);

        gate.notify_waiters();
        assert!(matches!(
            t0.await.expect("t0"),
            Ok(TurnOutcome::Replied { .. })
        ));
        drop(ambient2.await);
        gate.notify_waiters();
        let mention_res = mention.await.expect("mention");
        assert!(
            matches!(mention_res, Ok(TurnOutcome::Replied { .. })),
            "high-priority mention must complete, got: {mention_res:?}"
        );
        engine.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn idle_eviction_dedup_and_official_domain_isolation() {
        let repos = Arc::new(InMemoryRepos::default());
        repos
            .upsert_rule(&AccessRule {
                scope_key: "*".to_owned(),
                principal_id: "*".to_owned(),
                role: PrincipalRole::Owner,
                direct_allowlisted: true,
                allowed_tools: Vec::new(),
                updated_unix: 1_000,
            })
            .await
            .expect("upsert wildcard");

        let clock = Arc::new(VirtualClock::new(10_000));
        let llm_echo = Arc::new(MockLlm {
            mode: MockLlmMode::Echo,
            calls: AtomicUsize::new(0),
        });
        let engine = build_engine(
            EngineSettings {
                actor_idle_evict_secs: 900,
                ..EngineSettings::default()
            },
            &repos,
            Arc::clone(&llm_echo) as Arc<dyn LlmProviderPort>,
            Arc::clone(&clock) as Arc<dyn TimeSource>,
        );

        let first = engine
            .handle_message(
                local_msg(
                    "local:dm1",
                    "dup-evt-1",
                    "hi",
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("first turn");
        assert!(matches!(first, TurnOutcome::Replied { .. }));
        let second = engine
            .handle_message(
                local_msg(
                    "local:dm1",
                    "dup-evt-1",
                    "hi",
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("dup turn");
        assert_eq!(second, TurnOutcome::Duplicate);
        assert_eq!(llm_echo.calls.load(Ordering::Acquire), 1);

        assert_eq!(engine.active_actor_count(), 1);
        clock.advance(899);
        assert_eq!(engine.reap_idle_actors().await, 0);
        clock.advance(1);
        assert_eq!(engine.reap_idle_actors().await, 1);
        assert_eq!(engine.active_actor_count(), 0);

        let official_msg = InboundMessage {
            channel: ChannelKind::QqOfficial,
            conversation_key: ConversationKey::parse("official:group:10001").expect("official"),
            event_id: "off-1".to_owned(),
            platform_msg_id: None,
            sender_id: "u1".to_owned(),
            sender_name: "U1".to_owned(),
            visibility: ChatVisibility::Group,
            mentions_bot: true,
            blocks: vec![ContentBlock::Text {
                text: "hello".to_owned(),
            }],
            model_alias: None,
        };
        let off_err = engine
            .handle_message(official_msg, None, None)
            .await
            .expect_err("official domain must deny private wildcard");
        assert_eq!(off_err.kind(), ErrorKind::PolicyDenied);
        engine.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn redacted_error_output_and_turn_cancellation() {
        let clock = Arc::new(VirtualClock::new(10_000));
        let err_repos = Arc::new(InMemoryRepos::default());
        let err_engine = build_engine(
            EngineSettings::default(),
            &err_repos,
            Arc::new(MockLlm {
                mode: MockLlmMode::FailWithSecret,
                calls: AtomicUsize::new(0),
            }),
            Arc::clone(&clock) as Arc<dyn TimeSource>,
        );
        let err_outcome = err_engine
            .handle_message(
                local_msg(
                    "local:err",
                    "err-1",
                    "trigger",
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("safe error reply");
        match err_outcome {
            TurnOutcome::RepliedSafeError {
                safe_message,
                trace_id,
            } => {
                assert!(trace_id.starts_with("tr-"));
                assert!(safe_message.contains(&trace_id));
                assert!(!safe_message.contains("sk-must-never-reach-user"));
            }
            TurnOutcome::Replied { .. }
            | TurnOutcome::Duplicate
            | TurnOutcome::Suppressed(_)
            | TurnOutcome::DroppedBackpressure
            | TurnOutcome::SafeErrorDeliveryFailed { .. }
            | TurnOutcome::SafeErrorDeliveryIncomplete { .. }
            | TurnOutcome::Cancelled => panic!("expected RepliedSafeError, got {err_outcome:?}"),
        }
        err_engine.shutdown(Duration::from_secs(2)).await;
        let gate = Arc::new(Notify::new());
        let started = Arc::new(Notify::new());
        let cancel_repos = Arc::new(InMemoryRepos::default());
        let cancel_engine = build_engine(
            EngineSettings::default(),
            &cancel_repos,
            Arc::new(MockLlm {
                mode: MockLlmMode::Gated {
                    gate,
                    started: Arc::clone(&started),
                },
                calls: AtomicUsize::new(0),
            }),
            clock,
        );
        let cancel_tok = CancellationToken::new();
        let rx = cancel_engine
            .submit(
                local_msg(
                    "local:cancel",
                    "c-1",
                    "slow",
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                Some(cancel_tok.clone()),
            )
            .await
            .expect("submit cancel");
        started.notified().await;
        cancel_tok.cancel();
        assert_eq!(rx.await.expect("cancel rx"), Ok(TurnOutcome::Cancelled));
        cancel_engine.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn async_fast_model_summary_compaction_triggers_above_threshold() {
        let repos = Arc::new(InMemoryRepos::default());
        let llm = Arc::new(MockLlm {
            mode: MockLlmMode::Echo,
            calls: AtomicUsize::new(0),
        });
        let clock = Arc::new(VirtualClock::new(20_000));
        let settings = EngineSettings {
            summary_trigger_messages: 4,
            ..EngineSettings::default()
        };
        let engine = build_engine(settings, &repos, llm, clock);

        let r1 = engine
            .handle_message(
                local_msg(
                    "local:sum1",
                    "s1",
                    "turn one",
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("turn 1");
        assert!(matches!(r1, TurnOutcome::Replied { .. }));
        let r2 = engine
            .handle_message(
                local_msg(
                    "local:sum1",
                    "s2",
                    "turn two",
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("turn 2");
        assert!(matches!(r2, TurnOutcome::Replied { .. }));

        engine.shutdown(Duration::from_secs(2)).await;
        let key = ConversationKey::parse("local:sum1").expect("key");
        let summary = repos
            .get_summary(&key)
            .await
            .expect("get summary")
            .expect("rolling summary should be generated");
        assert!(summary.covered_until_msg_id >= 4);
        assert!(!summary.summary_text.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_submit_and_idle_reap_never_loses_messages_and_periodic_reaper_works() {
        let repos = Arc::new(InMemoryRepos::default());
        let llm = Arc::new(MockLlm {
            mode: MockLlmMode::Echo,
            calls: AtomicUsize::new(0),
        });
        let clock = Arc::new(VirtualClock::new(30_000));
        let settings = EngineSettings {
            actor_idle_evict_secs: 0,
            mailbox_capacity: 64,
            ..EngineSettings::default()
        };
        let guard = Arc::new(IngressGuard::new(
            IngressGuardConfig {
                rate_limit_burst: 2_000,
                rate_limit_refill_per_sec: 1_000,
                ..IngressGuardConfig::default()
            },
            Arc::clone(&repos) as Arc<dyn AccessRuleRepo>,
            Arc::clone(&repos) as Arc<dyn DedupRepo>,
        ));
        let mut channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> = BTreeMap::new();
        channels.insert(
            ChannelKind::Local,
            Arc::clone(&repos) as Arc<dyn ChannelOutboundPort>,
        );
        let ports = Arc::new(EnginePorts {
            conversations: Arc::clone(&repos) as Arc<dyn ConversationRepo>,
            memory: Arc::clone(&repos) as Arc<dyn MemoryRepo>,
            llm,
            channels,
            tools: None,
            time_source: Arc::clone(&clock) as Arc<dyn TimeSource>,
        });
        let engine =
            EngineRuntime::with_ports(settings, ReplyPacingDefaults::default(), guard, ports);

        let reaper_engine = engine.clone();
        let stop_reap = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_reap_clone = Arc::clone(&stop_reap);
        let reaper_handle = tokio::spawn(async move {
            let mut total_reaped = 0_usize;
            while !stop_reap_clone.load(Ordering::Acquire) {
                total_reaped = total_reaped.saturating_add(reaper_engine.reap_idle_actors().await);
                tokio::task::yield_now().await;
            }
            total_reaped
        });

        // Hammer submit/handle while the reaper continuously evicts idle actors (exact TOCTOU stress).
        let mut replied = 0_usize;
        for i in 0..800_usize {
            let outcome = engine
                .handle_message(
                    local_msg(
                        "local:race",
                        &format!("race-evt-{i}"),
                        &format!("msg {i}"),
                        ChatVisibility::Direct,
                        MentionKind::Addressed,
                    ),
                    None,
                    None,
                )
                .await
                .expect("turn must not be spuriously cancelled by reaper");
            assert!(
                matches!(outcome, TurnOutcome::Replied { .. }),
                "event {i} had unexpected outcome {outcome:?}"
            );
            replied = replied.saturating_add(1);
        }
        assert_eq!(replied, 800);
        stop_reap.store(true, Ordering::Release);
        let total_reaped = reaper_handle.await.expect("reaper join");
        assert!(
            total_reaped > 0,
            "reaper must actually exercise actor evictions during race stress"
        );
        engine.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn periodic_idle_reaper_evicts_automatically_and_joins_on_shutdown() {
        let clock = Arc::new(VirtualClock::new(40_000));
        let repos = Arc::new(InMemoryRepos::default());
        let engine = build_engine(
            EngineSettings {
                actor_idle_evict_secs: 60,
                ..EngineSettings::default()
            },
            &repos,
            Arc::new(MockLlm {
                mode: MockLlmMode::Echo,
                calls: AtomicUsize::new(0),
            }),
            Arc::clone(&clock) as Arc<dyn TimeSource>,
        );
        engine.start_idle_reaper(Duration::from_millis(15));
        let first = engine
            .handle_message(
                local_msg(
                    "local:auto-reap",
                    "ar-1",
                    "hello",
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("first turn");
        assert!(matches!(first, TurnOutcome::Replied { .. }));
        assert_eq!(engine.active_actor_count(), 1);

        clock.advance(65);
        tokio::time::timeout(Duration::from_secs(2), async {
            while engine.active_actor_count() > 0 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("periodic reaper must automatically evict idle actor");

        engine.shutdown(Duration::from_secs(2)).await;
    }

    #[derive(Default)]
    pub(crate) struct MockToolRegistry {
        pub(crate) callers: Mutex<Vec<String>>,
        pub(crate) invoked_tools: Mutex<Vec<String>>,
    }

    impl ToolRegistryPort for MockToolRegistry {
        fn list_for_scope_versioned(
            &self,
            key: &ConversationKey,
            role: PrincipalRole,
        ) -> (u64, Vec<ToolSpec>) {
            (17, self.list_for_scope(key, role))
        }
        fn list_for_scope(&self, _key: &ConversationKey, _role: PrincipalRole) -> Vec<ToolSpec> {
            vec![
                ToolSpec {
                    name: ToolName::parse("read_secret").expect("valid tool"),
                    description: "Read-only synthetic tool".to_owned(),
                    input_schema: serde_json::json!({"type": "object"}),
                    mutability: ToolMutability::ReadOnly,
                    timeout_ms: 5_000,
                },
                ToolSpec {
                    name: ToolName::parse("mutate_secret").expect("valid tool"),
                    description: "Mutating synthetic tool".to_owned(),
                    input_schema: serde_json::json!({"type": "object"}),
                    mutability: ToolMutability::Mutating,
                    timeout_ms: 5_000,
                },
            ]
        }

        fn invoke<'a>(
            &'a self,
            ctx: &'a ToolCallContext,
            tool_name: &'a str,
            _args_json: serde_json::Value,
        ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
            Box::pin(async move {
                let auth = ctx.authorization.as_ref().expect("proof");
                assert_eq!(auth.snapshot_version, 17);
                assert_eq!(
                    auth.tool_grant,
                    solen_core::policy::ToolGrant::ExplicitlyAllowed
                );
                assert_eq!(
                    auth.expected_mutability,
                    if tool_name == "read_secret" {
                        ToolMutability::ReadOnly
                    } else {
                        ToolMutability::Mutating
                    }
                );
                self.callers
                    .lock()
                    .expect("lock")
                    .push(ctx.caller_id.clone());
                self.invoked_tools
                    .lock()
                    .expect("lock")
                    .push(tool_name.to_owned());
                Ok(ToolOutput {
                    content: format!("ran:{tool_name}"),
                    is_error: false,
                    truncated: false,
                })
            })
        }
    }

    struct ToolCallingLlm {
        tool_to_call: String,
    }

    impl LlmProviderPort for ToolCallingLlm {
        fn provider_id(&self) -> &'static str {
            "tool-llm"
        }

        fn complete<'a>(
            &'a self,
            request: &'a LlmRequest,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            self.complete_stream(request, None, None)
        }

        fn complete_stream<'a>(
            &'a self,
            request: &'a LlmRequest,
            _sink: Option<&'a dyn LlmStreamSink>,
            _cancel: Option<&'a dyn CancelTokenPort>,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            Box::pin(async move {
                let already_saw_tool = request.messages.iter().any(|m| m.role == "tool");
                if !already_saw_tool {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: vec![LlmToolCall {
                            call_id: "call_1".to_owned(),
                            tool_name: self.tool_to_call.clone(),
                            arguments: serde_json::json!({}),
                        }],
                        usage: TokenUsage::default(),
                        provider_id: "tool-llm".to_owned(),
                        model: "mock".to_owned(),
                    });
                }
                let tool_reply = request
                    .messages
                    .iter()
                    .rev()
                    .find(|m| m.role == "tool")
                    .and_then(|m| m.blocks.first())
                    .and_then(|b| match b {
                        ContentBlock::Text { text } => Some(text.clone()),
                        ContentBlock::Image { .. }
                        | ContentBlock::ImageRef { .. }
                        | ContentBlock::QuoteRef { .. } => None,
                    })
                    .unwrap_or_default();
                Ok(LlmResponse {
                    text: format!("final:{tool_reply}"),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    provider_id: "tool-llm".to_owned(),
                    model: "mock".to_owned(),
                })
            })
        }
    }

    pub(crate) fn build_tool_test_engine(
        repos: &Arc<InMemoryRepos>,
        registry: &Arc<MockToolRegistry>,
        tool_to_call: &str,
        clock: Arc<dyn TimeSource>,
    ) -> EngineRuntime {
        let guard = Arc::new(IngressGuard::new(
            IngressGuardConfig::default(),
            Arc::clone(repos) as Arc<dyn AccessRuleRepo>,
            Arc::clone(repos) as Arc<dyn DedupRepo>,
        ));
        let channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> = BTreeMap::from([
            (
                ChannelKind::QqOfficial,
                Arc::clone(repos) as Arc<dyn ChannelOutboundPort>,
            ),
            (
                ChannelKind::QqPrivate,
                Arc::clone(repos) as Arc<dyn ChannelOutboundPort>,
            ),
        ]);
        EngineRuntime::with_ports(
            EngineSettings::default(),
            ReplyPacingDefaults::default(),
            guard,
            Arc::new(EnginePorts {
                conversations: Arc::clone(repos) as Arc<dyn ConversationRepo>,
                memory: Arc::clone(repos) as Arc<dyn MemoryRepo>,
                llm: Arc::new(ToolCallingLlm {
                    tool_to_call: tool_to_call.to_owned(),
                }),
                channels,
                tools: Some(Arc::clone(registry) as Arc<dyn ToolRegistryPort>),
                time_source: clock,
            }),
        )
    }

    pub(crate) fn scoped_tool_msg(
        channel: ChannelKind,
        scope: &str,
        event_id: &str,
        sender_id: &str,
    ) -> InboundMessage {
        InboundMessage {
            channel,
            conversation_key: ConversationKey::parse(scope).expect("key"),
            event_id: event_id.to_owned(),
            platform_msg_id: None,
            sender_id: sender_id.to_owned(),
            sender_name: sender_id.to_owned(),
            visibility: ChatVisibility::Group,
            mentions_bot: true,
            blocks: vec![ContentBlock::Text {
                text: "call tool".to_owned(),
            }],
            model_alias: None,
        }
    }

    #[tokio::test]
    async fn empty_allowed_tools_is_strictly_fail_closed_across_official_and_private_domains() {
        let repos = Arc::new(InMemoryRepos::default());
        repos
            .upsert_rule(&AccessRule {
                scope_key: "official:group:10001".to_owned(),
                principal_id: "u1".to_owned(),
                role: PrincipalRole::Member,
                direct_allowlisted: false,
                allowed_tools: Vec::new(),
                updated_unix: 1,
            })
            .await
            .expect("seed official zero-grant rule");
        repos
            .upsert_rule(&AccessRule {
                scope_key: "group:10002".to_owned(),
                principal_id: "u2".to_owned(),
                role: PrincipalRole::Member,
                direct_allowlisted: false,
                allowed_tools: Vec::new(),
                updated_unix: 1,
            })
            .await
            .expect("seed private zero-grant rule");

        let registry = Arc::new(MockToolRegistry::default());
        let clock = Arc::new(VirtualClock::new(50_000));
        let engine = build_tool_test_engine(
            &repos,
            &registry,
            "read_secret",
            Arc::clone(&clock) as Arc<dyn TimeSource>,
        );

        let official_outcome = engine
            .handle_message(
                scoped_tool_msg(
                    ChannelKind::QqOfficial,
                    "official:group:10001",
                    "off-tool-1",
                    "u1",
                ),
                None,
                None,
            )
            .await
            .expect("official turn completes with policy denial");
        assert!(matches!(
            official_outcome,
            TurnOutcome::Replied { ref reply_text, .. } if reply_text.contains("denied")
        ));

        let private_outcome = engine
            .handle_message(
                scoped_tool_msg(ChannelKind::QqPrivate, "group:10002", "priv-tool-1", "u2"),
                None,
                None,
            )
            .await
            .expect("private turn completes with policy denial");
        assert!(matches!(
            private_outcome,
            TurnOutcome::Replied { ref reply_text, .. } if reply_text.contains("denied")
        ));
        assert!(
            registry.invoked_tools.lock().expect("lock").is_empty(),
            "zero-grant rules must never invoke tools"
        );
        engine.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn official_domain_allows_explicit_readonly_tool_but_still_denies_mutating_tool() {
        let repos = Arc::new(InMemoryRepos::default());
        repos
            .upsert_rule(&AccessRule {
                scope_key: "official:group:10001".to_owned(),
                principal_id: "u1".to_owned(),
                role: PrincipalRole::Member,
                direct_allowlisted: false,
                allowed_tools: vec!["read_secret".to_owned(), "mutate_secret".to_owned()],
                updated_unix: 2,
            })
            .await
            .expect("grant explicit tools");

        let registry = Arc::new(MockToolRegistry::default());
        let clock = Arc::new(VirtualClock::new(50_000));
        let engine = build_tool_test_engine(
            &repos,
            &registry,
            "read_secret",
            Arc::clone(&clock) as Arc<dyn TimeSource>,
        );
        let allowed = engine
            .handle_message(
                scoped_tool_msg(
                    ChannelKind::QqOfficial,
                    "official:group:10001",
                    "off-tool-2",
                    "u1",
                ),
                None,
                None,
            )
            .await
            .expect("explicitly granted read-only tool succeeds");
        assert!(matches!(
            allowed,
            TurnOutcome::Replied { ref reply_text, .. } if reply_text.contains("ran:read_secret")
        ));

        let mut_engine = build_tool_test_engine(&repos, &registry, "mutate_secret", clock);
        let mut_denied = mut_engine
            .handle_message(
                scoped_tool_msg(
                    ChannelKind::QqOfficial,
                    "official:group:10001",
                    "off-tool-3",
                    "u1",
                ),
                None,
                None,
            )
            .await
            .expect("mutating tool must remain denied in official domain");
        assert!(matches!(
            mut_denied,
            TurnOutcome::Replied { ref reply_text, .. } if reply_text.contains("denied")
        ));
        assert_eq!(
            *registry.invoked_tools.lock().expect("lock"),
            vec!["read_secret".to_owned()]
        );

        engine.shutdown(Duration::from_secs(2)).await;
        mut_engine.shutdown(Duration::from_secs(2)).await;
    }

    mod webhook;

    struct FlakyDedupRepo {
        fail_next: std::sync::atomic::AtomicBool,
        inner: Arc<InMemoryRepos>,
    }

    impl DedupRepo for FlakyDedupRepo {
        fn record_if_new<'a>(
            &'a self,
            channel: ChannelKind,
            event_id: &'a str,
            seen_unix: i64,
        ) -> BoxFuture<'a, Result<DedupStatus, SolenError>> {
            Box::pin(async move {
                if self.fail_next.swap(false, Ordering::AcqRel) {
                    return Err(SolenError::Transient {
                        component: "storage",
                        detail: "transient dedup fault".to_owned(),
                    });
                }
                self.inner.record_if_new(channel, event_id, seen_unix).await
            })
        }

        fn prune_before(&self, cutoff_unix: i64) -> BoxFuture<'_, Result<u64, SolenError>> {
            self.inner.prune_before(cutoff_unix)
        }

        fn release_if_seen<'a>(
            &'a self,
            channel: ChannelKind,
            event_key: &'a str,
            seen_unix: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.inner.release_if_seen(channel, event_key, seen_unix)
        }
    }

    #[tokio::test]
    async fn ingress_guard_does_not_pollute_dedup_on_unauthorized_rate_limit_or_transient_db_fault()
    {
        let repos = Arc::new(InMemoryRepos::default());
        let flaky_dedup = Arc::new(FlakyDedupRepo {
            fail_next: std::sync::atomic::AtomicBool::new(false),
            inner: Arc::clone(&repos),
        });
        let guard = IngressGuard::new(
            IngressGuardConfig {
                rate_limit_burst: 1,
                rate_limit_refill_per_sec: 1,
                ..IngressGuardConfig::default()
            },
            Arc::clone(&repos) as Arc<dyn AccessRuleRepo>,
            Arc::clone(&flaky_dedup) as Arc<dyn DedupRepo>,
        );

        // 1. Unauthorized message must fail RBAC without writing `inbound_dedup`.
        let unauth_msg = InboundMessage {
            channel: ChannelKind::QqPrivate,
            conversation_key: ConversationKey::parse("group:99999").expect("key"),
            event_id: "unauth-evt-1".to_owned(),
            platform_msg_id: None,
            sender_id: "stranger".to_owned(),
            sender_name: "Stranger".to_owned(),
            visibility: ChatVisibility::Group,
            mentions_bot: true,
            blocks: vec![ContentBlock::Text {
                text: "hi".to_owned(),
            }],
            model_alias: None,
        };
        let err = guard
            .check(&unauth_msg, 1_000)
            .await
            .expect_err("unauthorized must fail");
        assert_eq!(err.kind(), ErrorKind::PolicyDenied);
        assert!(repos.dedup.lock().expect("lock").is_empty());

        // 2. Rate-limited event must not be persisted to `inbound_dedup`; retry after refill works.
        let m1 = local_msg(
            "local:rl",
            "rl-evt-1",
            "first",
            ChatVisibility::Direct,
            MentionKind::Addressed,
        );
        let m2 = local_msg(
            "local:rl",
            "rl-evt-2",
            "second",
            ChatVisibility::Direct,
            MentionKind::Addressed,
        );
        assert!(matches!(
            guard.check(&m1, 1_000).await.expect("first admitted"),
            super::IngressDecision::Admitted { .. }
        ));
        let rl_err = guard
            .check(&m2, 1_000)
            .await
            .expect_err("second burst immediately hits rate limit");
        assert_eq!(rl_err.kind(), ErrorKind::PolicyDenied);
        assert!(
            !repos
                .dedup
                .lock()
                .expect("lock")
                .contains_key(&(ChannelKind::Local, "rl-evt-2".to_owned()))
        );
        assert!(matches!(
            guard.check(&m2, 1_002).await.expect("retry after refill"),
            super::IngressDecision::Admitted { .. }
        ));

        // 3. Transient `DedupRepo` failure must not pollute in-memory LRU cache.
        flaky_dedup.fail_next.store(true, Ordering::Release);
        let m3 = local_msg(
            "local:rl",
            "rl-evt-3",
            "third",
            ChatVisibility::Direct,
            MentionKind::Addressed,
        );
        let db_err = guard
            .check(&m3, 1_005)
            .await
            .expect_err("transient dedup error propagates");
        assert_eq!(db_err.kind(), ErrorKind::Transient);
        assert!(matches!(
            guard
                .check(&m3, 1_006)
                .await
                .expect("retry succeeds after DB recovers"),
            super::IngressDecision::Admitted { .. }
        ));
    }

    struct ConcurrencyRegistry {
        read_active: AtomicUsize,
        read_max: AtomicUsize,
        write_active: AtomicUsize,
        write_max: AtomicUsize,
        specs: Vec<ToolSpec>,
    }

    impl ToolRegistryPort for ConcurrencyRegistry {
        fn list_for_scope(&self, _key: &ConversationKey, _role: PrincipalRole) -> Vec<ToolSpec> {
            self.specs.clone()
        }
        fn invoke<'a>(
            &'a self,
            _ctx: &'a ToolCallContext,
            tool_name: &'a str,
            _arguments: serde_json::Value,
        ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
            let is_read = tool_name.starts_with("read_");
            Box::pin(async move {
                if is_read {
                    let cur = self
                        .read_active
                        .fetch_add(1, Ordering::AcqRel)
                        .saturating_add(1);
                    let _ = self.read_max.fetch_max(cur, Ordering::AcqRel);
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    self.read_active.fetch_sub(1, Ordering::AcqRel);
                } else {
                    let cur = self
                        .write_active
                        .fetch_add(1, Ordering::AcqRel)
                        .saturating_add(1);
                    let _ = self.write_max.fetch_max(cur, Ordering::AcqRel);
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    self.write_active.fetch_sub(1, Ordering::AcqRel);
                }
                Ok(ToolOutput::ok_bounded(&format!("ok:{tool_name}"), 4_096))
            })
        }
        fn tool_count(&self) -> usize {
            self.specs.len()
        }
    }

    struct ScriptedToolLlm {
        step: AtomicUsize,
        always_loop: bool,
    }

    impl LlmProviderPort for ScriptedToolLlm {
        fn provider_id(&self) -> &'static str {
            "scripted"
        }
        fn complete<'a>(
            &'a self,
            request: &'a LlmRequest,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            self.complete_stream(request, None, None)
        }
        fn complete_stream<'a>(
            &'a self,
            request: &'a LlmRequest,
            _sink: Option<&'a dyn LlmStreamSink>,
            _cancel: Option<&'a dyn CancelTokenPort>,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            let idx = self.step.fetch_add(1, Ordering::AcqRel);
            let always_loop = self.always_loop;
            Box::pin(async move {
                if always_loop {
                    if request.tools.is_empty() {
                        return Ok(LlmResponse {
                            provider_id: "scripted".to_owned(),
                            model: "m".to_owned(),
                            text: "converged-after-budget".to_owned(),
                            tool_calls: Vec::new(),
                            usage: TokenUsage::default(),
                        });
                    }
                    return Ok(LlmResponse {
                        provider_id: "scripted".to_owned(),
                        model: "m".to_owned(),
                        text: String::new(),
                        tool_calls: vec![LlmToolCall {
                            call_id: format!("c-{idx}"),
                            tool_name: "read_a".to_owned(),
                            arguments: serde_json::json!({}),
                        }],
                        usage: TokenUsage::default(),
                    });
                }
                if idx == 0 {
                    Ok(LlmResponse {
                        provider_id: "scripted".to_owned(),
                        model: "m".to_owned(),
                        text: String::new(),
                        tool_calls: ["read_a", "read_b", "read_c", "memory_write", "reminder"]
                            .iter()
                            .enumerate()
                            .map(|(i, name)| LlmToolCall {
                                call_id: format!("call-{i}"),
                                tool_name: (*name).to_owned(),
                                arguments: serde_json::json!({}),
                            })
                            .collect(),
                        usage: TokenUsage::default(),
                    })
                } else {
                    Ok(LlmResponse {
                        provider_id: "scripted".to_owned(),
                        model: "m".to_owned(),
                        text: "all-tools-done".to_owned(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                    })
                }
            })
        }
    }

    fn make_rw_specs() -> Vec<ToolSpec> {
        [
            ("read_a", ToolMutability::ReadOnly),
            ("read_b", ToolMutability::ReadOnly),
            ("read_c", ToolMutability::ReadOnly),
            ("memory_write", ToolMutability::Mutating),
            ("reminder", ToolMutability::Mutating),
        ]
        .into_iter()
        .map(|(name, mutability)| ToolSpec {
            name: ToolName::parse(name).expect("name"),
            description: "tool".to_owned(),
            input_schema: serde_json::json!({}),
            mutability,
            timeout_ms: 5_000,
        })
        .collect()
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ScriptedLlmMode {
        SingleRwBatch,
        AlwaysLoop,
    }

    async fn seed_rw_engine(
        mode: ScriptedLlmMode,
    ) -> (
        EngineRuntime,
        Arc<ConcurrencyRegistry>,
        Arc<ScriptedToolLlm>,
    ) {
        let repos = Arc::new(InMemoryRepos::default());
        repos
            .upsert_rule(&AccessRule {
                scope_key: "local:rw-test".to_owned(),
                principal_id: "user-10001".to_owned(),
                role: PrincipalRole::Owner,
                direct_allowlisted: true,
                allowed_tools: vec![
                    "read_a".to_owned(),
                    "read_b".to_owned(),
                    "read_c".to_owned(),
                    "memory_write".to_owned(),
                    "reminder".to_owned(),
                ],
                updated_unix: 1,
            })
            .await
            .expect("rule");
        let reg = Arc::new(ConcurrencyRegistry {
            read_active: AtomicUsize::new(0),
            read_max: AtomicUsize::new(0),
            write_active: AtomicUsize::new(0),
            write_max: AtomicUsize::new(0),
            specs: make_rw_specs(),
        });
        let llm = Arc::new(ScriptedToolLlm {
            step: AtomicUsize::new(0),
            always_loop: mode == ScriptedLlmMode::AlwaysLoop,
        });
        let guard = Arc::new(IngressGuard::new(
            IngressGuardConfig::default(),
            Arc::clone(&repos) as Arc<dyn AccessRuleRepo>,
            Arc::clone(&repos) as Arc<dyn DedupRepo>,
        ));
        let mut channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> = BTreeMap::new();
        channels.insert(
            ChannelKind::Local,
            Arc::clone(&repos) as Arc<dyn ChannelOutboundPort>,
        );
        let settings = EngineSettings {
            max_tool_rounds: 2,
            max_read_tool_concurrency: 4,
            ..EngineSettings::default()
        };
        let ports = Arc::new(EnginePorts {
            conversations: Arc::clone(&repos) as Arc<dyn ConversationRepo>,
            memory: Arc::clone(&repos) as Arc<dyn MemoryRepo>,
            llm: Arc::clone(&llm) as Arc<dyn LlmProviderPort>,
            channels,
            tools: Some(Arc::clone(&reg) as Arc<dyn ToolRegistryPort>),
            time_source: Arc::new(VirtualClock::new(10_000)),
        });
        let engine =
            EngineRuntime::with_ports(settings, ReplyPacingDefaults::default(), guard, ports);
        (engine, reg, llm)
    }

    #[tokio::test]
    async fn bounded_react_loop_converges_after_max_rounds_and_splits_read_concurrent_vs_write_serial()
     {
        let (engine, reg, _llm) = seed_rw_engine(ScriptedLlmMode::SingleRwBatch).await;
        let outcome = engine
            .handle_message(
                local_msg(
                    "local:rw-test",
                    "rw-1",
                    "run all",
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("rw turn");
        assert!(matches!(
            outcome,
            TurnOutcome::Replied { ref reply_text, .. } if reply_text == "all-tools-done"
        ));
        assert!(reg.read_max.load(Ordering::Acquire) >= 2);
        assert_eq!(reg.write_max.load(Ordering::Acquire), 1);
        let status = solen_core::ports::BotControlPort::runtime_status(&engine)
            .await
            .expect("runtime status");
        assert_eq!(status.tool_count, 5);
        engine.shutdown(Duration::from_secs(2)).await;

        let (loop_engine, _loop_reg, loop_llm) = seed_rw_engine(ScriptedLlmMode::AlwaysLoop).await;
        let converged = loop_engine
            .handle_message(
                local_msg(
                    "local:rw-test",
                    "rw-loop-1",
                    "loop forever",
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("converged turn");
        assert!(matches!(
            converged,
            TurnOutcome::Replied { ref reply_text, .. } if reply_text == "converged-after-budget"
        ));
        assert_eq!(loop_llm.step.load(Ordering::Acquire), 3);
        loop_engine.shutdown(Duration::from_secs(2)).await;
    }

    #[cfg(feature = "reminders")]
    struct InMemoryReminderStore {
        jobs: Mutex<Vec<solen_core::ports::ScheduledJob>>,
    }

    #[cfg(feature = "reminders")]
    impl solen_core::ports::ReminderStorePort for InMemoryReminderStore {
        fn create_job<'a>(
            &'a self,
            job: &'a solen_core::ports::NewScheduledJob,
        ) -> BoxFuture<'a, Result<solen_core::ports::ScheduledJob, SolenError>> {
            let rec = solen_core::ports::ScheduledJob {
                id: job.id.clone(),
                conversation_key: job.conversation_key.clone(),
                created_by: job.created_by.clone(),
                schedule_kind: job.schedule_kind,
                cron_expr: job.cron_expr.clone(),
                next_run_at: job.next_run_at,
                payload_text: job.payload_text.clone(),
                enabled: true,
                last_run_at: None,
                created_at: job.now_unix,
                updated_at: job.now_unix,
            };
            self.jobs.lock().expect("lock").push(rec.clone());
            Box::pin(async move { Ok(rec) })
        }
        fn list_jobs_for_conversation<'a>(
            &'a self,
            conversation_key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Vec<solen_core::ports::ScheduledJob>, SolenError>> {
            let list = self
                .jobs
                .lock()
                .expect("lock")
                .iter()
                .filter(|j| j.enabled && &j.conversation_key == conversation_key)
                .cloned()
                .collect();
            Box::pin(async move { Ok(list) })
        }
        fn cancel_job_for_conversation<'a>(
            &'a self,
            _conversation_key: &'a ConversationKey,
            _job_id: &'a str,
            _now_unix: i64,
        ) -> BoxFuture<'a, Result<bool, SolenError>> {
            Box::pin(async { Ok(false) })
        }
        fn claim_due_jobs(
            &self,
            now_unix: i64,
            limit: usize,
        ) -> BoxFuture<'_, Result<Vec<solen_core::ports::ScheduledJob>, SolenError>> {
            let mut out = Vec::new();
            for j in self.jobs.lock().expect("lock").iter_mut() {
                if out.len() >= limit {
                    break;
                }
                if j.enabled && j.next_run_at <= now_unix {
                    j.enabled = false;
                    j.last_run_at = Some(now_unix);
                    out.push(j.clone());
                }
            }
            Box::pin(async move { Ok(out) })
        }
    }

    #[cfg(feature = "reminders")]
    struct PendingClaimStore(Notify);

    #[cfg(feature = "reminders")]
    impl solen_core::ports::ReminderStorePort for PendingClaimStore {
        fn create_job<'a>(
            &'a self,
            _job: &'a solen_core::ports::NewScheduledJob,
        ) -> BoxFuture<'a, Result<solen_core::ports::ScheduledJob, SolenError>> {
            Box::pin(async {
                Err(SolenError::Internal {
                    component: "test",
                    detail: "unused".into(),
                })
            })
        }
        fn list_jobs_for_conversation<'a>(
            &'a self,
            _key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Vec<solen_core::ports::ScheduledJob>, SolenError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn cancel_job_for_conversation<'a>(
            &'a self,
            _key: &'a ConversationKey,
            _id: &'a str,
            _now: i64,
        ) -> BoxFuture<'a, Result<bool, SolenError>> {
            Box::pin(async { Ok(false) })
        }
        fn claim_due_jobs(
            &self,
            _now: i64,
            _limit: usize,
        ) -> BoxFuture<'_, Result<Vec<solen_core::ports::ScheduledJob>, SolenError>> {
            self.0.notify_one();
            Box::pin(std::future::pending())
        }
    }

    #[cfg(feature = "reminders")]
    struct HangingConversationRepo(Notify);

    #[cfg(feature = "reminders")]
    impl ConversationRepo for HangingConversationRepo {
        fn get<'a>(
            &'a self,
            _key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
            self.0.notify_one();
            Box::pin(std::future::pending())
        }
        fn upsert<'a>(
            &'a self,
            _record: &'a ConversationRecord,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn set_muted<'a>(
            &'a self,
            _key: &'a ConversationKey,
            _state: solen_core::ports::MuteState,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn touch<'a>(
            &'a self,
            _key: &'a ConversationKey,
            _channel: ChannelKind,
            _title: String,
            _now: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn has_platform_message<'a>(
            &'a self,
            _key: &'a ConversationKey,
            _platform_id: &'a str,
        ) -> BoxFuture<'a, Result<bool, SolenError>> {
            Box::pin(async { Ok(false) })
        }
        fn append_message<'a>(
            &'a self,
            _message: &'a StoredMessage,
        ) -> BoxFuture<'a, Result<i64, SolenError>> {
            Box::pin(async { Ok(0) })
        }
        fn recent_messages<'a>(
            &'a self,
            _key: &'a ConversationKey,
            _limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn messages_after<'a>(
            &'a self,
            _key: &'a ConversationKey,
            _after_id: i64,
            _limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[cfg(feature = "reminders")]
    #[tokio::test]
    async fn reminder_claim_and_conversation_resolution_observe_cancellation() {
        use solen_core::ports::{NewScheduledJob, ReminderStorePort, ScheduleKind};

        let store = Arc::new(PendingClaimStore(Notify::new()));
        let cancel = CancellationToken::new();
        let dispatcher = Arc::new(crate::ReminderDispatcher::new(
            store.clone(),
            BTreeMap::new(),
            None,
            Arc::new(VirtualClock::new(123)),
            Duration::from_millis(20),
        ));
        let handle = dispatcher.spawn(cancel.clone());
        tokio::time::timeout(Duration::from_secs(1), store.0.notified())
            .await
            .expect("claim started");
        cancel.cancel();
        tokio::time::timeout(Duration::from_millis(500), handle)
            .await
            .expect("pending claim unblocks on cancel")
            .expect("dispatcher joins cleanly");

        let jobs = Arc::new(InMemoryReminderStore {
            jobs: Mutex::new(Vec::new()),
        });
        jobs.create_job(&NewScheduledJob {
            id: "rem-cancel-resolve".into(),
            conversation_key: ConversationKey::parse("local:pending").expect("key"),
            created_by: "owner".into(),
            schedule_kind: ScheduleKind::Once,
            cron_expr: None,
            next_run_at: 100,
            payload_text: "fixture".into(),
            now_unix: 90,
        })
        .await
        .expect("seed job");
        let conversations = Arc::new(HangingConversationRepo(Notify::new()));
        let cancel = CancellationToken::new();
        let dispatcher = Arc::new(crate::ReminderDispatcher::new(
            jobs,
            BTreeMap::new(),
            Some(conversations.clone()),
            Arc::new(VirtualClock::new(123)),
            Duration::from_millis(20),
        ));
        let handle = dispatcher.spawn(cancel.clone());
        tokio::time::timeout(Duration::from_secs(1), conversations.0.notified())
            .await
            .expect("conversation resolution started");
        cancel.cancel();
        tokio::time::timeout(Duration::from_millis(500), handle)
            .await
            .expect("pending conversation resolution unblocks on cancel")
            .expect("dispatcher joins cleanly");
    }

    #[cfg(feature = "reminders")]
    #[tokio::test]
    async fn reminder_dispatcher_delivers_due_jobs_once_and_shuts_down_cleanly() {
        use solen_core::ports::{NewScheduledJob, ReminderStorePort, ScheduleKind};

        let repos = Arc::new(InMemoryRepos::default());
        let store = Arc::new(InMemoryReminderStore {
            jobs: Mutex::new(Vec::new()),
        });
        store
            .create_job(&NewScheduledJob {
                id: "rem-due-1".to_owned(),
                conversation_key: ConversationKey::parse("local:rem-disp").expect("key"),
                created_by: "owner".to_owned(),
                schedule_kind: ScheduleKind::Once,
                cron_expr: None,
                next_run_at: 2_000,
                payload_text: "Drink water".to_owned(),
                now_unix: 1_000,
            })
            .await
            .expect("seed job");

        store
            .create_job(&NewScheduledJob {
                id: "legacy".into(),
                conversation_key: ConversationKey::parse("OFFICIAL:dm:10001").expect("key"),
                created_by: "owner".into(),
                schedule_kind: ScheduleKind::Once,
                cron_expr: None,
                next_run_at: 2000,
                payload_text: "legacy".into(),
                now_unix: 1000,
            })
            .await
            .expect("seed legacy");
        let clock = Arc::new(VirtualClock::new(1_500));
        let mut channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> = BTreeMap::new();
        channels.insert(
            ChannelKind::Local,
            Arc::clone(&repos) as Arc<dyn ChannelOutboundPort>,
        );
        channels.insert(
            ChannelKind::QqOfficial,
            Arc::clone(&repos) as Arc<dyn ChannelOutboundPort>,
        );
        let dispatcher = Arc::new(crate::ReminderDispatcher::new(
            Arc::clone(&store) as Arc<dyn ReminderStorePort>,
            channels,
            Some(Arc::clone(&repos) as Arc<dyn ConversationRepo>),
            Arc::clone(&clock) as Arc<dyn TimeSource>,
            Duration::from_millis(50),
        ));

        assert_eq!(dispatcher.tick_once().await.claimed, 0);
        clock.advance(600);
        let r1 = dispatcher.tick_once().await;
        assert_eq!((r1.claimed, r1.delivered, r1.failed), (2, 1, 1));
        assert_eq!(dispatcher.tick_once().await.claimed, 0);
        assert_eq!(repos.sent_outbound.lock().expect("lock").len(), 1);

        let cancel = CancellationToken::new();
        let handle = dispatcher.spawn(cancel.clone());
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("dispatcher stops within 2s")
            .expect("dispatcher joins cleanly");
    }

    #[derive(Default)]
    struct InspectingLlm {
        requests: Mutex<Vec<LlmRequest>>,
        fast_delay_ms: u64,
        fast_active: AtomicUsize,
        fast_max_concurrent: AtomicUsize,
        fail_fast: std::sync::atomic::AtomicBool,
    }

    impl LlmProviderPort for InspectingLlm {
        fn provider_id(&self) -> &'static str {
            "inspecting_llm"
        }
        fn complete<'a>(
            &'a self,
            request: &'a LlmRequest,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            self.complete_stream(request, None, None)
        }
        fn complete_stream<'a>(
            &'a self,
            request: &'a LlmRequest,
            _sink: Option<&'a dyn LlmStreamSink>,
            cancel: Option<&'a dyn CancelTokenPort>,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            let req = request.clone();
            Box::pin(async move {
                self.requests.lock().expect("lock").push(req.clone());
                if req.model_alias == "fast" {
                    let cur = self
                        .fast_active
                        .fetch_add(1, Ordering::AcqRel)
                        .saturating_add(1);
                    let _ = self.fast_max_concurrent.fetch_max(cur, Ordering::AcqRel);
                    if self.fast_delay_ms == u64::MAX {
                        cancel.expect("summary cancellation").cancelled().await;
                        tokio::task::yield_now().await;
                    } else if self.fast_delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(self.fast_delay_ms)).await;
                    }
                    self.fast_active.fetch_sub(1, Ordering::AcqRel);
                    if self.fail_fast.load(Ordering::Acquire) {
                        return Err(SolenError::Transient {
                            component: "providers",
                            detail: "fast summary provider down".to_owned(),
                        });
                    }
                    return Ok(LlmResponse {
                        provider_id: "inspecting_llm".to_owned(),
                        model: "fast".to_owned(),
                        text: "compact rolling summary".to_owned(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                    });
                }
                Ok(LlmResponse {
                    provider_id: "inspecting_llm".to_owned(),
                    model: req.model_alias,
                    text: "ok-reply".to_owned(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                })
            })
        }
    }

    fn first_text(msg: Option<&solen_core::ports::LlmMessage>) -> &str {
        msg.and_then(|m| m.blocks.first())
            .and_then(|b| match b {
                ContentBlock::Text { text } => Some(text.as_str()),
                ContentBlock::QuoteRef { .. }
                | ContentBlock::ImageRef { .. }
                | ContentBlock::Image { .. } => None,
            })
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn group_burst_debounce_coalesces_messages_and_honors_conversation_overrides() {
        let repos = Arc::new(InMemoryRepos::default());
        let conv_key = ConversationKey::parse("local:grp-burst").expect("key");
        repos
            .upsert(&ConversationRecord {
                conversation_key: conv_key,
                channel_kind: ChannelKind::Local,
                title_masked: "grp".to_owned(),
                persona_id: Some("concise-mentor".to_owned()),
                model_override: Some("smart-alias".to_owned()),
                pacing_json: Some(r#"{"debounce_ms":80,"debounce_max_messages":3}"#.to_owned()),
                muted: false,
                last_active_unix: 10_000,
            })
            .await
            .expect("seed conversation override");

        let llm = Arc::new(InspectingLlm {
            requests: Mutex::new(Vec::new()),
            fast_delay_ms: 0,
            fast_active: AtomicUsize::new(0),
            fast_max_concurrent: AtomicUsize::new(0),
            fail_fast: std::sync::atomic::AtomicBool::new(false),
        });
        let clock = Arc::new(VirtualClock::new(10_000));
        let engine = build_engine(
            EngineSettings {
                group_debounce_ms: 400,
                group_debounce_max_messages: 8,
                ..EngineSettings::default()
            },
            &repos,
            Arc::clone(&llm) as Arc<dyn LlmProviderPort>,
            clock,
        );

        let rx1 = engine
            .submit(
                local_msg(
                    "local:grp-burst",
                    "b1",
                    "part one",
                    ChatVisibility::Group,
                    MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("submit b1");
        let rx2 = engine
            .submit(
                local_msg(
                    "local:grp-burst",
                    "b2",
                    "part two",
                    ChatVisibility::Group,
                    MentionKind::Ambient,
                ),
                None,
                None,
            )
            .await
            .expect("submit b2");
        let rx3 = engine
            .submit(
                local_msg(
                    "local:grp-burst",
                    "b3",
                    "part three",
                    ChatVisibility::Group,
                    MentionKind::Ambient,
                ),
                None,
                None,
            )
            .await
            .expect("submit b3");

        for rx in [rx1, rx2, rx3] {
            assert!(matches!(
                rx.await.expect("rx"),
                Ok(TurnOutcome::Replied { .. })
            ));
        }

        let reqs = llm.requests.lock().expect("lock").clone();
        assert_eq!(
            reqs.len(),
            1,
            "expected 3 burst messages to coalesce into 1 LLM call"
        );
        let first_req = reqs.first().expect("first request");
        assert_eq!(first_req.model_alias, "smart-alias");
        assert!(first_text(first_req.messages.first()).contains("concise-mentor"));
        let user_text = first_text(first_req.messages.last());
        assert!(
            user_text.contains("part one")
                && user_text.contains("part two")
                && user_text.contains("part three")
        );

        engine.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn rolling_summary_is_non_reentrant_non_blocking_on_failure_and_never_pollutes_facts() {
        let repos = Arc::new(InMemoryRepos::default());
        let llm = Arc::new(InspectingLlm {
            requests: Mutex::new(Vec::new()),
            fast_delay_ms: 80,
            fast_active: AtomicUsize::new(0),
            fast_max_concurrent: AtomicUsize::new(0),
            fail_fast: std::sync::atomic::AtomicBool::new(true),
        });
        let clock = Arc::new(VirtualClock::new(20_000));
        let engine = build_engine(
            EngineSettings {
                summary_trigger_messages: 2,
                summary_max_concurrency: 2,
                ..EngineSettings::default()
            },
            &repos,
            Arc::clone(&llm) as Arc<dyn LlmProviderPort>,
            Arc::clone(&clock) as Arc<dyn TimeSource>,
        );

        // Even while fast summary model fails, main turns MUST still succeed unblocked.
        for idx in 1..=3_u32 {
            let outcome = engine
                .handle_message(
                    local_msg(
                        "local:reentry",
                        &format!("re-{idx}"),
                        &format!("turn {idx}"),
                        ChatVisibility::Direct,
                        MentionKind::Addressed,
                    ),
                    None,
                    None,
                )
                .await
                .expect("main turn must not fail when fast summary fails");
            assert!(matches!(outcome, TurnOutcome::Replied { .. }));
        }

        // Wait for failed summary task to finish, then flip fast provider healthy and run 2 rapid turns.
        tokio::time::sleep(Duration::from_millis(120)).await;
        llm.fail_fast.store(false, Ordering::Release);
        for idx in 4..=5_u32 {
            let outcome = engine
                .handle_message(
                    local_msg(
                        "local:reentry",
                        &format!("re-{idx}"),
                        &format!("turn {idx}"),
                        ChatVisibility::Direct,
                        MentionKind::Addressed,
                    ),
                    None,
                    None,
                )
                .await
                .expect("turn succeeds");
            assert!(matches!(outcome, TurnOutcome::Replied { .. }));
        }

        engine.shutdown(Duration::from_secs(2)).await;

        // Per-conversation reentrancy guard guarantees at most 1 concurrent fast summary for this scope.
        assert_eq!(llm.fast_max_concurrent.load(Ordering::Acquire), 1);
        let key = ConversationKey::parse("local:reentry").expect("key");
        assert!(
            repos
                .get_summary(&key)
                .await
                .expect("get summary")
                .is_some()
        );
        // Rolling summary compaction must NEVER write silently into `memory_facts`.
        assert!(repos.facts.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn periodic_dedup_pruner_cleans_expired_entries_and_joins_on_shutdown() {
        let repos = Arc::new(InMemoryRepos::default());
        let clock = Arc::new(VirtualClock::new(100_000));
        let engine = build_engine(
            EngineSettings {
                inbound_dedup_ttl_secs: 60,
                ..EngineSettings::default()
            },
            &repos,
            Arc::new(MockLlm {
                mode: MockLlmMode::Echo,
                calls: AtomicUsize::new(0),
            }),
            Arc::clone(&clock) as Arc<dyn TimeSource>,
        );
        engine.start_dedup_pruner(Duration::from_millis(20), 60);

        // Isolate event TTL from the separate, durable identity of a platform message.
        let mut replay = local_msg(
            "local:dedup-ttl",
            "old-evt-1",
            "hello",
            ChatVisibility::Direct,
            MentionKind::Addressed,
        );
        replay.platform_msg_id = None;
        let _ = engine
            .handle_message(replay.clone(), None, None)
            .await
            .expect("initial turn");
        assert_eq!(repos.dedup.lock().expect("lock").len(), 1);

        clock.advance(61);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !repos.dedup.lock().expect("lock").is_empty() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("periodic dedup pruner must remove expired rows");
        assert!(matches!(
            engine
                .handle_message(replay.clone(), None, None)
                .await
                .expect("expired"),
            TurnOutcome::Replied { .. }
        ));
        assert_eq!(
            engine
                .handle_message(replay, None, None)
                .await
                .expect("duplicate"),
            TurnOutcome::Duplicate
        );

        engine.shutdown(Duration::from_secs(2)).await;
    }

    struct AlwaysInterject;
    impl super::InterjectionDecider for AlwaysInterject {
        fn roll_percentile(&self, _turns: u64) -> u8 {
            0
        }
    }

    #[tokio::test]
    async fn cooldown_survives_actor_reaping_and_invalid_overrides_disable_interjection() {
        let clock = Arc::new(VirtualClock::new(1000));
        let repos = Arc::new(InMemoryRepos::default());
        let engine = build_with_decider(
            EngineSettings {
                group_interjection_enabled: true,
                group_debounce_ms: 0,
                actor_idle_evict_secs: 10,
                ..EngineSettings::default()
            },
            &repos,
            Arc::new(InspectingLlm::default()),
            Arc::clone(&clock) as Arc<dyn TimeSource>,
            Arc::new(AlwaysInterject),
        );
        let msg = |id: &str| {
            local_msg(
                "local:cooldown",
                id,
                "hello",
                ChatVisibility::Group,
                MentionKind::Ambient,
            )
        };
        let suppressed = TurnOutcome::Suppressed(super::PacingDecision::SuppressedPacing);
        assert!(matches!(
            engine
                .handle_message(msg("first"), None, None)
                .await
                .expect("first"),
            TurnOutcome::Replied { .. }
        ));
        clock.advance(11);
        assert_eq!(engine.reap_idle_actors().await, 1);
        assert_eq!(
            engine
                .handle_message(msg("second"), None, None)
                .await
                .expect("cooldown"),
            suppressed
        );
        clock.advance(19);
        assert!(matches!(
            engine
                .handle_message(msg("third"), None, None)
                .await
                .expect("cooldown expired"),
            TurnOutcome::Replied { .. }
        ));
        let mut row = repos
            .get(&msg("read").conversation_key)
            .await
            .expect("get")
            .expect("record");
        for (idx, invalid) in [
            "{",
            " ",
            r#"{"interjection_probability":21}"#,
            r#"{"interjection_probability":0.21}"#,
            r#"{"interjection_probability":-1}"#,
            r#"{"interjection_cooldown_secs":-1}"#,
        ]
        .iter()
        .enumerate()
        {
            clock.advance(31);
            row.pacing_json = Some((*invalid).to_owned());
            repos.upsert(&row).await.expect("override");
            assert_eq!(
                engine
                    .handle_message(msg(&format!("invalid-{idx}")), None, None)
                    .await
                    .expect("invalid pacing"),
                suppressed
            );
        }
        engine.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn write_tool_uses_explicit_admin_anchor_and_distinct_roles_stay_separate() {
        let repos = Arc::new(InMemoryRepos::default());
        let registry = Arc::new(MockToolRegistry::default());
        let scope = "group:10002";
        for (id, role) in [
            ("A", PrincipalRole::Admin),
            ("B", PrincipalRole::Admin),
            ("C", PrincipalRole::Member),
        ] {
            repos
                .upsert_rule(&AccessRule {
                    scope_key: scope.to_owned(),
                    principal_id: id.to_owned(),
                    role,
                    direct_allowlisted: false,
                    allowed_tools: vec!["mutate_secret".to_owned()],
                    updated_unix: 1,
                })
                .await
                .expect("grant");
        }
        let engine = build_tool_test_engine(
            &repos,
            &registry,
            "mutate_secret",
            Arc::new(VirtualClock::new(1000)),
        );
        for sender in ["A", "C"] {
            let mut ambient = scoped_tool_msg(ChannelKind::QqPrivate, scope, sender, sender);
            ambient.mentions_bot = false;
            let mut explicit = scoped_tool_msg(
                ChannelKind::QqPrivate,
                scope,
                &format!("trigger-{sender}"),
                "B",
            );
            explicit.mentions_bot = true;
            explicit.platform_msg_id = Some(format!("anchor-{sender}"));
            let first = engine.submit(ambient, None, None).await.expect("ambient");
            let second = engine.submit(explicit, None, None).await.expect("mention");
            let a = first.await.expect("receive").expect("ambient");
            let b = second.await.expect("receive").expect("trigger");
            assert!(matches!(b, TurnOutcome::Replied { .. }));
            if sender == "A" {
                assert_eq!(a, b);
            } else {
                assert_eq!(
                    a,
                    TurnOutcome::Suppressed(super::PacingDecision::SuppressedPacing)
                );
            }
        }
        assert_eq!(*registry.callers.lock().expect("lock"), ["B", "B"]);
        engine.shutdown(Duration::from_secs(1)).await;
    }

    async fn start_blocked_summary() -> (
        EngineRuntime,
        Arc<InMemoryRepos>,
        Arc<InspectingLlm>,
        ConversationKey,
    ) {
        let repos = Arc::new(InMemoryRepos::default());
        let llm = Arc::new(InspectingLlm {
            fast_delay_ms: u64::MAX,
            ..InspectingLlm::default()
        });
        let engine = build_engine(
            EngineSettings {
                summary_trigger_messages: 2,
                ..EngineSettings::default()
            },
            &repos,
            Arc::clone(&llm) as Arc<dyn LlmProviderPort>,
            Arc::new(VirtualClock::new(1000)),
        );
        let msg = local_msg(
            "local:summary",
            "first",
            "test",
            ChatVisibility::Direct,
            MentionKind::Addressed,
        );
        let key = msg.conversation_key.clone();
        engine.handle_message(msg, None, None).await.expect("turn");
        tokio::time::timeout(Duration::from_secs(2), async {
            while llm.fast_active.load(Ordering::Acquire) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("summary started");
        (engine, repos, llm, key)
    }

    #[tokio::test]
    async fn shutdown_joins_fast_provider_after_cancellation() {
        let (engine, _repos, llm, _key) = start_blocked_summary().await;
        tokio::time::timeout(
            Duration::from_secs(3),
            engine.shutdown(Duration::from_secs(1)),
        )
        .await
        .expect("shutdown");
        assert_eq!(llm.fast_active.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn clear_invalidates_uncommitted_first_summary() {
        use solen_core::ports::BotControlPort as _;
        let (engine, repos, llm, key) = start_blocked_summary().await;
        engine
            .clear_conversation_context(&key)
            .await
            .expect("clear");
        tokio::time::timeout(Duration::from_secs(1), async {
            while llm.fast_active.load(Ordering::Acquire) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("clear cancels old generation");
        engine.shutdown(Duration::from_secs(1)).await;
        assert!(repos.get_summary(&key).await.expect("read").is_none());
    }
}

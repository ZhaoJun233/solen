//! Stage 3–7 per-conversation bounded actor supervisor, deterministic backpressure, idle eviction,
//! outbound-before-commit turn execution, and deterministic shutdown tree.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::EngineSettings;
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::policy::{ChatVisibility, PrincipalRole};
use solen_core::ports::{
    BoxFuture, CancelTokenPort, ChannelOutboundPort, ConversationRepo, DeliveryStatus,
    InboundMessage, LlmProviderPort, LlmStreamSink, MemoryRepo, MonotonicClock,
    SystemMonotonicClock, ToolRegistryPort,
};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod actor;
mod finalize;
mod policy;
#[cfg(test)]
mod r2_tests;
#[cfg(test)]
mod r7_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod tool_loop;
#[cfg(not(test))]
mod tool_loop;
mod turn_state;
mod turns;
mod webhook;

use crate::context::summary::{SummaryFoldCache, summary_state_error};
use crate::guard::{IngressDecision, IngressGuard};
use crate::pacing::{
    DeterministicInterjectionDecider, InterjectionDecider, PacingDecision, ReplyPacingDefaults,
};
use actor::BoundedMailbox;
use policy::{PolicySnapshot, policy_snapshot_current, policy_snapshot_current_parts};
use webhook::{EnrichmentRegistry, WebhookWork};

/// Snapshot of deterministic mailbox backpressure counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BackpressureSnapshot {
    /// Queued ambient group messages evicted to make room for `@Bot` or direct messages.
    pub evicted_low_priority: u64,
    /// Incoming ambient group messages dropped because the mailbox was full.
    pub dropped_low_priority: u64,
    /// Incoming `@Bot` or direct messages dropped because the mailbox was full of high-priority work.
    pub dropped_high_priority: u64,
}

#[derive(Default)]
struct BackpressureCounters {
    evicted_low: AtomicU64,
    dropped_low: AtomicU64,
    dropped_high: AtomicU64,
}

impl BackpressureCounters {
    fn snapshot(&self) -> BackpressureSnapshot {
        BackpressureSnapshot {
            evicted_low_priority: self.evicted_low.load(Ordering::Acquire),
            dropped_low_priority: self.dropped_low.load(Ordering::Acquire),
            dropped_high_priority: self.dropped_high.load(Ordering::Acquire),
        }
    }
}

#[derive(Default)]
struct DeliveryCounters {
    delivered: AtomicU64,
    partial: AtomicU64,
    uncertain: AtomicU64,
}

impl DeliveryCounters {
    fn counter(&self, status: DeliveryStatus) -> &AtomicU64 {
        match status {
            DeliveryStatus::Delivered => &self.delivered,
            DeliveryStatus::PartialDelivered => &self.partial,
            DeliveryStatus::Uncertain => &self.uncertain,
        }
    }
}

impl crate::EngineRuntime {
    /// Ordinary outbound receipts of this status, including turns without a waiting client.
    #[must_use]
    pub fn ordinary_delivery_count(&self, status: DeliveryStatus) -> u64 {
        self.supervisor
            .as_ref()
            .map_or(0, |supervisor| supervisor.ordinary_delivery_count(status))
    }
}

/// Terminal result for a single submitted inbound message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnOutcome {
    /// Assistant reply was generated. Only the confirmed prefix is persisted.
    Replied {
        /// Delivery certainty for the ordinary response.
        status: DeliveryStatus,
        /// Final reply text delivered to the channel.
        reply_text: String,
        /// Optional platform message identifier returned by the channel adapter.
        outbound_message_id: Option<String>,
        /// Concrete provider identifier that produced the reply.
        provider_id: String,
    },
    /// Message was already observed and skipped idempotently.
    Duplicate,
    /// Reply was intentionally suppressed by mute or group pacing restraint.
    Suppressed(PacingDecision),
    /// Message was dropped due to bounded per-conversation mailbox backpressure.
    DroppedBackpressure,
    /// Provider or tool error occurred; a safe redacted fallback message with anonymous `trace_id`
    /// was delivered outbound.
    RepliedSafeError {
        /// The original failure, independent of fallback delivery.
        reason: Option<solen_core::error::ChatFailure>,
        /// Safe user-facing message without internals or secrets.
        safe_message: String,
        /// Anonymous diagnostic trace identifier.
        trace_id: String,
    },
    /// Safe error fallback was generated but outbound delivery failed, so nothing was confirmed sent.
    SafeErrorDeliveryFailed {
        /// Anonymous diagnostic trace identifier.
        trace_id: String,
    },
    /// Safe error fallback reached the channel but delivery did not complete (`PartialDelivered`
    /// or `Uncertain`); callers must not report it as delivered or resend blindly.
    SafeErrorDeliveryIncomplete {
        /// Anonymous diagnostic trace identifier.
        trace_id: String,
        /// Delivery certainty reported by the channel adapter.
        status: DeliveryStatus,
    },
    /// Turn was cancelled due to caller abort or runtime shutdown.
    Cancelled,
}

/// Concrete Layer 0 ports injected into [`ConversationSupervisor`].
pub struct EnginePorts {
    /// Conversation metadata and message timeline persistence.
    pub conversations: Arc<dyn ConversationRepo>,
    /// Rolling summaries and scoped FTS5 memory persistence.
    pub memory: Arc<dyn MemoryRepo>,
    /// Multi-provider LLM streaming router.
    pub llm: Arc<dyn LlmProviderPort>,
    /// Outbound channel adapters indexed by [`ChannelKind`].
    pub channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>>,
    /// Optional unified tool registry (Stage 5/6 bounded tool loop hook).
    pub tools: Option<Arc<dyn ToolRegistryPort>>,
    /// Injected wall-clock time source.
    pub time_source: Arc<dyn TimeSource>,
}

struct TurnWork {
    webhook: Option<WebhookWork>,
    inbound: InboundMessage,
    seen_unix: i64,
    role: PrincipalRole,
    direct_allowlisted: bool,
    allowed_tools: Vec<String>,
    quotes_bot: bool,
    sink: Option<Arc<dyn LlmStreamSink>>,
    turn_cancel: CancellationToken,
    reply_tx: oneshot::Sender<Result<TurnOutcome, SolenError>>,
    enrichment: Vec<ContentBlock>,
    // Aborts the caller->turn cancellation forwarder when the work item is dropped.
    _cancel_link: Option<LinkedCancellation>,
}

impl TurnWork {
    async fn release(&self, guard: &IngressGuard) -> Result<(), SolenError> {
        if let Some(webhook) = &self.webhook {
            guard
                .release_aliases(self.inbound.channel, &webhook.keys, self.seen_unix)
                .await
        } else {
            guard.release_event(&self.inbound, self.seen_unix).await
        }
    }
    const fn is_high_priority(&self) -> bool {
        self.inbound.mentions_bot || matches!(self.inbound.visibility, ChatVisibility::Direct)
    }
}

struct ActorSlot {
    mailbox: Arc<BoundedMailbox>,
    cancel: CancellationToken,
    alive: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

pub(crate) struct EngineCancelAdapter {
    pub(crate) token: CancellationToken,
}

impl CancelTokenPort for EngineCancelAdapter {
    fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    fn cancelled(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.token.cancelled().await;
        })
    }

    fn cancel_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
        let token = self.token.clone();
        Arc::new(move || token.is_cancelled())
    }
}

type SummaryFlights = Arc<Mutex<BTreeMap<ConversationKey, CancellationToken>>>;

struct ActorSharedContext {
    enrichment: EnrichmentRegistry,
    ingress: Arc<IngressGuard>,
    monotonic_clock: Arc<dyn MonotonicClock>,
    cooldowns: actor::Cooldowns,
    notice_cooldowns: actor::Cooldowns,
    summary_gate: Arc<tokio::sync::Mutex<()>>,
    summary_epochs: Arc<Mutex<BTreeMap<ConversationKey, u64>>>,
    summary_folds: Arc<Mutex<SummaryFoldCache>>,
    settings: EngineSettings,
    pacing: ReplyPacingDefaults,
    interjection_decider: Arc<dyn InterjectionDecider>,
    ports: Arc<EnginePorts>,
    semaphore: Arc<Semaphore>,
    summary_semaphore: Arc<Semaphore>,
    summary_inflight: SummaryFlights,
    root_cancel: CancellationToken,
    // Wakes suspended first-permission reads during shutdown without cancelling active turns.
    admission_cancel: CancellationToken,
    trace_seq: Arc<AtomicU64>,
    background_tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    actor_deaths: Arc<AtomicU64>,
    ordinary_deliveries: DeliveryCounters,
    ordinary_delivery_failures: AtomicU64,
    turn_commit_failures: AtomicU64,
    safe_error_delivery_failures: Arc<AtomicU64>,
    // Per-turn token ceiling shared by every LLM call in one turn; `None` disables the cap.
    per_turn_max_tokens: Mutex<Option<u64>>,
}

impl ActorSharedContext {
    fn current_summary_epoch(&self, key: &ConversationKey) -> Result<u64, SolenError> {
        Ok(self
            .summary_epochs
            .lock()
            .map_err(|_poisoned| summary_state_error())?
            .get(key)
            .copied()
            .unwrap_or_default())
    }

    fn configured_per_turn_max_tokens(&self) -> Option<u64> {
        match self.per_turn_max_tokens.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => {
                aster_forge_logging::error!(
                    "per-turn token budget setting lock poisoned; reusing stored value"
                );
                *poisoned.into_inner()
            }
        }
    }

    fn set_per_turn_max_tokens(&self, limit: Option<u64>) {
        match self.per_turn_max_tokens.lock() {
            Ok(mut guard) => *guard = limit,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                *guard = limit;
            }
        }
    }
}

/// Supervises per-conversation Tokio actors with bounded mailboxes, backpressure, idle eviction,
/// periodic `inbound_dedup` TTL cleanup, bounded rolling summaries, and deterministic shutdown.
pub struct ConversationSupervisor {
    guard: Arc<IngressGuard>,
    shared: Arc<ActorSharedContext>,
    actors: Arc<Mutex<BTreeMap<ConversationKey, ActorSlot>>>,
    counters: Arc<BackpressureCounters>,
    accepting: AtomicBool,
    admissions: Arc<tokio::sync::RwLock<()>>,
    reaper_cancel: CancellationToken,
    reaper_task: Mutex<Option<JoinHandle<()>>>,
    dedup_prune_cancel: CancellationToken,
    dedup_prune_task: Mutex<Option<JoinHandle<()>>>,
}

impl ConversationSupervisor {
    /// Creates a new supervisor backed by [`IngressGuard`] and [`EnginePorts`].
    #[must_use]
    pub fn new(
        settings: EngineSettings,
        pacing: ReplyPacingDefaults,
        guard: Arc<IngressGuard>,
        ports: Arc<EnginePorts>,
    ) -> Self {
        Self::with_decider(
            settings,
            pacing,
            guard,
            ports,
            Arc::new(DeterministicInterjectionDecider),
        )
    }

    /// Creates a new supervisor with an explicit deterministic [`InterjectionDecider`].
    #[must_use]
    pub fn with_decider(
        settings: EngineSettings,
        pacing: ReplyPacingDefaults,
        guard: Arc<IngressGuard>,
        ports: Arc<EnginePorts>,
        interjection_decider: Arc<dyn InterjectionDecider>,
    ) -> Self {
        Self::with_decider_and_clock(
            settings,
            pacing,
            guard,
            ports,
            interjection_decider,
            Arc::new(SystemMonotonicClock::new()),
        )
    }

    /// Uses one monotonic origin for all actors and reservations across actor restarts.
    #[must_use]
    pub fn with_decider_and_clock(
        settings: EngineSettings,
        pacing: ReplyPacingDefaults,
        guard: Arc<IngressGuard>,
        ports: Arc<EnginePorts>,
        interjection_decider: Arc<dyn InterjectionDecider>,
        monotonic_clock: Arc<dyn MonotonicClock>,
    ) -> Self {
        let semaphore = guard.inflight_semaphore();
        let summary_permits = settings.summary_max_concurrency.clamp(1, 8);
        let root_cancel = CancellationToken::new();
        let admission_cancel = root_cancel.child_token();
        let reaper_cancel = root_cancel.child_token();
        let dedup_prune_cancel = root_cancel.child_token();
        let shared = Arc::new(ActorSharedContext {
            enrichment: EnrichmentRegistry::default(),
            settings,
            pacing,
            interjection_decider,
            ports,
            semaphore,
            summary_semaphore: Arc::new(Semaphore::new(summary_permits)),
            summary_inflight: Arc::default(),
            ingress: Arc::clone(&guard),
            monotonic_clock,
            cooldowns: Mutex::default(),
            notice_cooldowns: Mutex::default(),
            summary_gate: Arc::default(),
            summary_epochs: Arc::default(),
            summary_folds: Arc::default(),
            root_cancel,
            admission_cancel,
            trace_seq: Arc::new(AtomicU64::new(1)),
            background_tasks: Arc::new(Mutex::new(Vec::new())),
            actor_deaths: Arc::new(AtomicU64::new(0)),
            ordinary_deliveries: DeliveryCounters::default(),
            ordinary_delivery_failures: AtomicU64::default(),
            turn_commit_failures: AtomicU64::default(),
            safe_error_delivery_failures: Arc::new(AtomicU64::new(0)),
            per_turn_max_tokens: Mutex::new(None),
        });
        Self {
            guard,
            shared,
            actors: Arc::new(Mutex::new(BTreeMap::new())),
            counters: Arc::new(BackpressureCounters::default()),
            accepting: AtomicBool::new(true),
            admissions: Arc::default(),
            reaper_cancel,
            reaper_task: Mutex::new(None),
            dedup_prune_cancel,
            dedup_prune_task: Mutex::new(None),
        }
    }

    /// Sets the per-turn token ceiling shared by every LLM call within a single turn.
    ///
    /// Backward compatible builder: constructors default to `None` (no per-turn cap).
    #[must_use]
    pub fn with_per_turn_max_tokens(self, limit: Option<u64>) -> Self {
        self.shared.set_per_turn_max_tokens(limit);
        self
    }

    /// Updates the per-turn token ceiling used by turns that start after this call.
    pub(crate) fn set_per_turn_max_tokens(&self, limit: Option<u64>) {
        self.shared.set_per_turn_max_tokens(limit);
    }

    /// Prunes `inbound_dedup` rows older than `now_unix - ttl_secs` via [`IngressGuard::dedup_repo`].
    ///
    /// # Errors
    /// Propagates storage port errors from `DedupRepo::prune_before`.
    pub async fn prune_expired_dedup(&self, ttl_secs: i64) -> Result<u64, SolenError> {
        let now_unix = read_now_unix(&*self.shared.ports.time_source);
        let cutoff = now_unix.saturating_sub(ttl_secs.max(1));
        self.guard.dedup_repo().prune_before(cutoff).await
    }

    /// Starts the periodic `inbound_dedup` TTL cleanup task bound to this supervisor's lifecycle.
    ///
    /// Idempotent: calling more than once keeps the existing cleanup task. Stops cleanly and is
    /// joined inside [`Self::shutdown`].
    pub fn start_dedup_pruner(self: &Arc<Self>, interval: Duration, ttl_secs: i64) {
        let Ok(mut slot) = self.dedup_prune_task.lock() else {
            return;
        };
        if slot.is_some() || !self.accepting.load(Ordering::Acquire) {
            return;
        }
        let weak = Arc::downgrade(self);
        let cancel = self.dedup_prune_cancel.clone();
        let tick_every = interval.max(Duration::from_millis(10));
        let effective_ttl = ttl_secs.max(1);
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(tick_every);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let Some(sup) = weak.upgrade() else {
                            break;
                        };
                        if let Err(err) = sup.prune_expired_dedup(effective_ttl).await {
                            aster_forge_logging::warn!(
                                error_kind = err.kind().as_str(),
                                "periodic inbound_dedup TTL prune failed"
                            );
                        }
                    }
                }
            }
        });
        *slot = Some(handle);
    }

    /// Starts a periodic idle-actor eviction task bound to this supervisor's lifecycle.
    ///
    /// Idempotent: calling more than once keeps the existing reaper task. Stops cleanly and is
    /// joined inside [`Self::shutdown`].
    pub fn start_idle_reaper(self: &Arc<Self>, interval: Duration) {
        let Ok(mut slot) = self.reaper_task.lock() else {
            return;
        };
        if slot.is_some() || !self.accepting.load(Ordering::Acquire) {
            return;
        }
        let weak = Arc::downgrade(self);
        let cancel = self.reaper_cancel.clone();
        let tick_every = interval.max(Duration::from_millis(10));
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(tick_every);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Consume the immediate first tick so reaping starts after one full interval.
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let Some(sup) = weak.upgrade() else {
                            break;
                        };
                        let _reaped = sup.reap_idle_actors().await;
                    }
                }
            }
        });
        *slot = Some(handle);
    }

    /// Returns the number of currently active conversation actors.
    #[must_use]
    pub fn active_actor_count(&self) -> usize {
        self.actors.lock().map_or(0, |map| map.len())
    }

    /// Returns a snapshot of deterministic mailbox backpressure metrics.
    #[must_use]
    pub fn backpressure_metrics(&self) -> BackpressureSnapshot {
        self.counters.snapshot()
    }

    /// Returns the number of abnormal conversation actor terminations observed by supervision.
    #[must_use]
    pub fn actor_death_count(&self) -> u64 {
        self.shared.actor_deaths.load(Ordering::Acquire)
    }

    /// Returns the number of failed safe-error fallback outbound deliveries.
    #[must_use]
    pub fn safe_error_delivery_failure_count(&self) -> u64 {
        self.shared
            .safe_error_delivery_failures
            .load(Ordering::Acquire)
    }

    /// Counts one ordinary receipt per send, independently of batch size and fallback sends.
    #[must_use]
    pub fn ordinary_delivery_count(&self, status: DeliveryStatus) -> u64 {
        self.shared
            .ordinary_deliveries
            .counter(status)
            .load(Ordering::Acquire)
    }

    /// Returns the number of registered outbound channels.
    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.shared.ports.channels.len()
    }

    /// Submits an inbound message through Stage 2 guards and enqueues it on its conversation actor,
    /// returning a receiver that resolves when the turn completes.
    ///
    /// # Errors
    /// Returns [`SolenError::Cancelled`] if shutting down, or [`SolenError::PolicyDenied`] / port errors.
    pub async fn submit(
        &self,
        inbound: InboundMessage,
        sink: Option<Arc<dyn LlmStreamSink>>,
        turn_cancel: Option<CancellationToken>,
    ) -> Result<oneshot::Receiver<Result<TurnOutcome, SolenError>>, SolenError> {
        let _admission = self.admissions.read().await;
        if !self.accepting.load(Ordering::Acquire) || self.shared.admission_cancel.is_cancelled() {
            return Err(SolenError::Cancelled {
                component: "engine",
            });
        }
        if turn_cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(SolenError::Cancelled {
                component: "engine",
            });
        }
        let now_unix = read_now_unix(&*self.shared.ports.time_source);
        let linked_cancel = turn_cancel
            .as_ref()
            .map(|caller| link_cancellation(&self.shared.admission_cancel, caller.clone()));
        let check_cancel = linked_cancel
            .as_ref()
            .map_or(&self.shared.admission_cancel, |link| &link.token);
        let decision = self
            .guard
            .check_with_ttl_cancellable(
                &inbound,
                now_unix,
                self.shared.settings.inbound_dedup_ttl_secs,
                Some(check_cancel),
            )
            .await;
        if let Some(link) = linked_cancel {
            link.token.cancel();
        }
        let decision = decision?;
        let (role, direct_allowlisted, allowed_tools) = match decision {
            IngressDecision::Duplicate => {
                let (tx, rx) = oneshot::channel();
                drop(tx.send(Ok(TurnOutcome::Duplicate)));
                return Ok(rx);
            }
            IngressDecision::Admitted {
                role,
                direct_allowlisted,
                allowed_tools,
            } => {
                if self.shared.admission_cancel.is_cancelled() {
                    // The permission read crossed dedup accounting; compensate so a closing
                    // runtime never accepts a request suspended at admission.
                    self.guard.release_event(&inbound, now_unix).await?;
                    return Err(SolenError::Cancelled {
                        component: "engine",
                    });
                }
                (role, direct_allowlisted, allowed_tools)
            }
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        let (child_cancel, cancel_link) = match turn_cancel {
            Some(caller_token) => {
                let link = link_cancellation(&self.shared.root_cancel, caller_token);
                (link.token.clone(), Some(link))
            }
            None => (self.shared.root_cancel.child_token(), None),
        };
        let work = TurnWork {
            webhook: None,
            inbound: inbound.clone(),
            role,
            direct_allowlisted,
            allowed_tools,
            quotes_bot: false,
            sink,
            seen_unix: now_unix,
            turn_cancel: child_cancel,
            reply_tx,
            enrichment: Vec::new(),
            _cancel_link: cancel_link,
        };

        if let Err(returned) = self.enqueue_on_actor(&inbound.conversation_key, work) {
            self.guard.release_event(&inbound, now_unix).await?;
            drop(returned.reply_tx.send(Err(SolenError::Cancelled {
                component: "engine",
            })));
        }
        Ok(reply_rx)
    }

    /// Submits an inbound message and awaits its completion.
    ///
    /// # Errors
    /// Returns [`SolenError`] if ingress fails or the actor exits unexpectedly.
    pub async fn handle_message(
        &self,
        inbound: InboundMessage,
        sink: Option<Arc<dyn LlmStreamSink>>,
        turn_cancel: Option<CancellationToken>,
    ) -> Result<TurnOutcome, SolenError> {
        let rx = self.submit(inbound, sink, turn_cancel).await?;
        match rx.await {
            Ok(result) => result,
            Err(_recv_err) => Err(SolenError::Internal {
                component: "engine",
                detail: "conversation actor stopped before completing the turn".to_owned(),
            }),
        }
    }

    /// Evicts actors after both the idle threshold and any QQ follow-up window have elapsed.
    /// Returns the number of evicted actors.
    pub async fn reap_idle_actors(&self) -> usize {
        let now = self.shared.monotonic_clock.now_monotonic();
        let threshold = Duration::from_secs(
            u64::try_from(self.shared.settings.actor_idle_evict_secs).unwrap_or_default(),
        );
        let mut evicted_handles = Vec::new();
        if let Ok(mut guard) = self.actors.lock() {
            let to_remove: Vec<ConversationKey> = guard
                .iter()
                .filter(|(_key, slot)| slot.mailbox.is_idle_for(now, threshold))
                .map(|(key, _slot)| key.clone())
                .collect();

            for key in to_remove {
                if let Some(slot) = guard.remove(&key) {
                    slot.mailbox.close();
                    slot.cancel.cancel();
                    evicted_handles.push(slot.handle);
                }
            }
        }
        let count = evicted_handles.len();
        for handle in evicted_handles {
            log_join_error(handle.await, "conversation_actor");
        }
        count
    }

    pub(crate) async fn clear_summary(&self, key: &ConversationKey) -> Result<(), SolenError> {
        let _commit = self.shared.summary_gate.lock().await;
        {
            let mut epochs = self
                .shared
                .summary_epochs
                .lock()
                .map_err(|_poisoned| summary_state_error())?;
            let epoch = epochs.entry(key.clone()).or_default();
            *epoch = epoch.checked_add(1).ok_or_else(summary_state_error)?;
        }
        self.shared
            .summary_folds
            .lock()
            .map_err(|_poisoned| summary_state_error())?
            .remove(key);
        let token = self
            .shared
            .summary_inflight
            .lock()
            .map_err(|_poisoned| summary_state_error())?
            .get(key)
            .cloned();
        if let Some(token) = token {
            token.cancel();
        }
        self.shared.ports.memory.delete_summary(key).await?;
        // Both resident and recreated actors consult these same deadline maps.
        for deadlines in [&self.shared.cooldowns, &self.shared.notice_cooldowns] {
            deadlines
                .lock()
                .map_err(|_poisoned| SolenError::Internal {
                    component: "engine",
                    detail: "group cooldown lock poisoned".to_owned(),
                })?
                .remove(key);
        }
        Ok(())
    }

    /// Cancels read-only admission stages (new and suspended permission reads) without touching
    /// turns that already passed admission; [`Self::shutdown`] still governs their supervision.
    pub fn cancel_admission(&self) {
        self.shared.admission_cancel.cancel();
    }

    /// Deterministically drains all active turns within `grace`, cancels stragglers, and joins all
    /// actor, idle-reaper, and background compaction tasks (zero leaked tasks).
    pub async fn shutdown(&self, grace: Duration) {
        // Wake suspended read-only admission reads before waiting for the write lock; the grace
        // period below still governs active turns via root_cancel.
        self.shared.admission_cancel.cancel();
        // Drain admissions before closing the map: no reserved key may be left without an actor.
        let admission = self.admissions.write().await;
        self.accepting.store(false, Ordering::Release);
        drop(admission);
        self.reaper_cancel.cancel();
        self.dedup_prune_cancel.cancel();
        let reaper_handle = self
            .reaper_task
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(handle) = reaper_handle {
            log_join_error(handle.await, "idle_reaper");
        }
        let dedup_handle = self
            .dedup_prune_task
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(handle) = dedup_handle {
            log_join_error(handle.await, "dedup_pruner");
        }

        let slots = self
            .actors
            .lock()
            .map(|mut actors| std::mem::take(&mut *actors))
            .unwrap_or_default();
        let handles = slots
            .into_values()
            .map(|slot| {
                // Closed actors still pop every queued item and compensate cancelled reservations.
                slot.mailbox.close();
                slot.handle
            })
            .collect();
        join_with_grace(handles, grace, &self.shared.root_cancel).await;
        let summaries = self
            .shared
            .background_tasks
            .lock()
            .map(|mut tasks| std::mem::take(&mut *tasks))
            .unwrap_or_default();
        join_with_grace(
            summaries.into(),
            Duration::from_secs(1),
            &self.shared.root_cancel,
        )
        .await;
        self.shared.root_cancel.cancel();
    }
}

async fn join_with_grace(
    mut handles: VecDeque<JoinHandle<()>>,
    grace: Duration,
    root: &CancellationToken,
) {
    // Keep the pending handle owned by the queue even if the shared grace timer fires.
    let drain = async {
        while let Some(handle) = handles.front_mut() {
            log_join_error(handle.await, "conversation_actor");
            handles.pop_front();
        }
    };
    if tokio::time::timeout(grace, drain).await.is_err() {
        root.cancel();
        for handle in handles {
            log_join_error(handle.await, "conversation_actor");
        }
    }
}

fn log_join_error(result: Result<(), tokio::task::JoinError>, operation: &'static str) {
    if let Err(join_err) = result {
        let reason = if join_err.is_panic() {
            "task_panic"
        } else {
            "task_cancelled"
        };
        aster_forge_logging::error!(
            operation = operation,
            reason = reason,
            "supervised task exited with a join error"
        );
    }
}

struct LinkedCancellation {
    token: CancellationToken,
    task: JoinHandle<()>,
}

impl Drop for LinkedCancellation {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn link_cancellation(root: &CancellationToken, caller: CancellationToken) -> LinkedCancellation {
    let linked = root.child_token();
    let linked_clone = linked.clone();
    let task = tokio::spawn(async move {
        tokio::select! {
            () = caller.cancelled() => linked_clone.cancel(),
            () = linked_clone.cancelled() => {}
        }
    });
    LinkedCancellation {
        token: linked,
        task,
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "solen_engine has no aster_forge_db dependency; reads injected TimeSource directly"
)]
pub(crate) fn read_now_unix(source: &dyn TimeSource) -> i64 {
    source.now().timestamp()
}

impl crate::EngineRuntime {
    /// Sets the per-turn token ceiling shared by every LLM call within a single turn.
    ///
    /// Backward compatible builder: [`crate::EngineRuntime::with_ports`] defaults to `None`.
    #[must_use]
    pub fn with_per_turn_max_tokens(self, limit: Option<u64>) -> Self {
        if let Some(supervisor) = &self.supervisor {
            supervisor.set_per_turn_max_tokens(limit);
        }
        self
    }
}

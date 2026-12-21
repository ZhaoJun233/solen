//! Stage 3–7 per-conversation bounded actor supervisor, deterministic backpressure, idle eviction,
//! outbound-before-commit turn execution, and deterministic shutdown tree.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::{ConversationPacingOverride, EngineSettings};
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::policy::{
    ChatVisibility, DirectAllowlist, PrincipalRole, ToolAccessDecision, ToolAccessRequest,
    ToolGrant, ToolMutability, evaluate_tool_access,
};
use solen_core::ports::{
    AccessRule, BoxFuture, CancelTokenPort, ChannelOutboundPort, ConversationRecord,
    ConversationRepo, InboundMessage, LlmMessage, LlmProviderPort, LlmResponse, LlmStreamSink,
    LlmToolCall, MAX_TOOL_OUTPUT_BYTES, MemoryRepo, OutboundMessage, StoredMessage,
    ToolAuthorizationContext, ToolCallContext, ToolRegistryPort, ToolSpec, truncate_utf8_bytes,
};
use solen_core::redaction::redact_text_shape;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

mod webhook;
use crate::HARD_MAX_TOOL_ROUNDS;
use crate::context::{
    SummaryCompactionRequest, assemble_context, extract_query_text, maybe_compact_summary,
};
use crate::guard::{IngressDecision, IngressGuard};
use crate::pacing::{
    ConversationMute, DeterministicInterjectionDecider, InterjectionDecider, MentionKind,
    PacingDecision, PacingInput, ReplyPacingDefaults, ReplyPacingState,
};
use solen_core::ports::{DeliveryStatus, OutboundDeliveryReceipt};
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

/// Terminal result for a single submitted inbound message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnOutcome {
    /// Assistant reply was generated, delivered outbound, and persisted.
    Replied {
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

struct MailboxInner {
    queue: VecDeque<TurnWork>,
    reserved: usize,
    closed: bool,
    inflight: bool,
}

struct BoundedMailbox {
    capacity: usize,
    inner: Mutex<MailboxInner>,
    notify: Notify,
    counters: Arc<BackpressureCounters>,
}

impl BoundedMailbox {
    fn new(capacity: usize, counters: Arc<BackpressureCounters>) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Mutex::new(MailboxInner {
                queue: VecDeque::new(),
                reserved: 0,
                closed: false,
                inflight: false,
            }),
            notify: Notify::new(),
            counters,
        }
    }

    fn enqueue(&self, work: TurnWork) -> Result<(), Box<TurnWork>> {
        let Ok(mut guard) = self.inner.lock() else {
            return Err(Box::new(work));
        };
        if guard.closed {
            return Err(Box::new(work));
        }
        if guard.queue.len().saturating_add(guard.reserved) >= self.capacity {
            if work.is_high_priority() {
                if let Some(pos) = guard
                    .queue
                    .iter()
                    .position(|item| item.webhook.is_none() && !item.is_high_priority())
                    && let Some(evicted) = guard.queue.remove(pos)
                {
                    self.counters.evicted_low.fetch_add(1, Ordering::AcqRel);
                    drop(evicted.reply_tx.send(Ok(TurnOutcome::DroppedBackpressure)));
                    guard.queue.push_back(work);
                    drop(guard);
                    self.notify.notify_one();
                    return Ok(());
                }
                self.counters.dropped_high.fetch_add(1, Ordering::AcqRel);
                drop(work.reply_tx.send(Ok(TurnOutcome::DroppedBackpressure)));
                return Ok(());
            }
            self.counters.dropped_low.fetch_add(1, Ordering::AcqRel);
            drop(work.reply_tx.send(Ok(TurnOutcome::DroppedBackpressure)));
            return Ok(());
        }
        guard.queue.push_back(work);
        drop(guard);
        self.notify.notify_one();
        Ok(())
    }
    async fn pop(&self) -> Option<TurnWork> {
        loop {
            let notified = self.notify.notified();
            {
                let mut guard = self.inner.lock().ok()?;
                if let Some(item) = guard.queue.pop_front() {
                    guard.inflight = true;
                    return Some(item);
                }
                if guard.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
    fn finish_inflight(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.inflight = false;
        }
    }
    fn try_pop_if(&self, predicate: impl Fn(&TurnWork) -> bool) -> Option<TurnWork> {
        let mut guard = self.inner.lock().ok()?;
        let matches = guard.queue.front().is_some_and(predicate);
        if matches {
            guard.queue.pop_front()
        } else {
            None
        }
    }
    fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
    fn is_idle(&self) -> bool {
        self.inner
            .lock()
            .is_ok_and(|g| !g.inflight && g.queue.is_empty() && g.reserved == 0)
    }

    fn close(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.closed = true;
        }
        self.notify.notify_waiters();
    }
}

struct ActorSlot {
    mailbox: Arc<BoundedMailbox>,
    last_active_unix: Arc<AtomicI64>,
    cancel: CancellationToken,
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
    cooldowns: Mutex<BTreeMap<ConversationKey, i64>>,
    summary_gate: Arc<tokio::sync::Mutex<()>>,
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
}

/// Supervises per-conversation Tokio actors with bounded mailboxes, backpressure, idle eviction,
/// periodic `inbound_dedup` TTL cleanup, bounded rolling summaries, and deterministic shutdown.
pub struct ConversationSupervisor {
    guard: Arc<IngressGuard>,
    shared: Arc<ActorSharedContext>,
    actors: Mutex<BTreeMap<ConversationKey, ActorSlot>>,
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
            cooldowns: Mutex::default(),
            summary_gate: Arc::default(),
            root_cancel,
            admission_cancel,
            trace_seq: Arc::new(AtomicU64::new(1)),
            background_tasks: Arc::new(Mutex::new(Vec::new())),
        });
        Self {
            guard,
            shared,
            actors: Mutex::new(BTreeMap::new()),
            counters: Arc::new(BackpressureCounters::default()),
            accepting: AtomicBool::new(true),
            admissions: Arc::default(),
            reaper_cancel,
            reaper_task: Mutex::new(None),
            dedup_prune_cancel,
            dedup_prune_task: Mutex::new(None),
        }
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
            sink,
            seen_unix: now_unix,
            turn_cancel: child_cancel,
            reply_tx,
            enrichment: Vec::new(),
            _cancel_link: cancel_link,
        };

        if let Err(returned) = self.enqueue_on_actor(&inbound.conversation_key, now_unix, work) {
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
            Err(_recv_err) => Ok(TurnOutcome::Cancelled),
        }
    }

    /// Evicts idle actors whose inactivity duration meets or exceeds `actor_idle_evict_secs`.
    /// Returns the number of evicted actors.
    pub async fn reap_idle_actors(&self) -> usize {
        let now_unix = read_now_unix(&*self.shared.ports.time_source);
        let threshold = self.shared.settings.actor_idle_evict_secs;
        let mut evicted_handles = Vec::new();
        if let Ok(mut guard) = self.actors.lock() {
            let to_remove: Vec<ConversationKey> = guard
                .iter()
                .filter(|(_key, slot)| {
                    let idle_secs =
                        now_unix.saturating_sub(slot.last_active_unix.load(Ordering::Acquire));
                    slot.mailbox.is_idle() && idle_secs >= threshold
                })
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
            drop(handle.await);
        }
        count
    }

    pub(crate) async fn clear_summary(&self, key: &ConversationKey) -> Result<(), SolenError> {
        let _commit = self.shared.summary_gate.lock().await;
        if let Some(token) = self
            .shared
            .summary_inflight
            .lock()
            .ok()
            .and_then(|m| m.get(key).cloned())
        {
            token.cancel();
        }
        self.shared.ports.memory.delete_summary(key).await?;
        // Context text is assembled per turn. Only pacing state survives on the actor.
        if let Ok(mut cooldowns) = self.shared.cooldowns.lock() {
            cooldowns.remove(key);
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
            drop(handle.await);
        }
        let dedup_handle = self
            .dedup_prune_task
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(handle) = dedup_handle {
            drop(handle.await);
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

    /// Atomically looks up (or spawns) the actor slot and enqueues `work` while holding
    /// `self.actors`, eliminating the TOCTOU window with [`Self::reap_idle_actors`] and
    /// [`Self::shutdown`].
    ///
    /// Lock order invariant: `self.actors` -> `mailbox.inner` (never reversed).
    fn enqueue_on_actor(
        &self,
        key: &ConversationKey,
        now_unix: i64,
        work: TurnWork,
    ) -> Result<(), Box<TurnWork>> {
        let Ok(mut guard) = self.actors.lock() else {
            return Err(Box::new(work));
        };
        if !self.accepting.load(Ordering::Acquire) {
            return Err(Box::new(work));
        }

        let work = if let Some(existing) = guard.get(key) {
            existing.last_active_unix.store(now_unix, Ordering::Release);
            match existing.mailbox.enqueue(work) {
                Ok(()) => return Ok(()),
                Err(returned) => {
                    // Defensive recovery: replace closed slot before releasing `self.actors`.
                    let _stale = guard.remove(key);
                    *returned
                }
            }
        } else {
            work
        };

        let slot = self.new_actor(now_unix);
        let result = slot.mailbox.enqueue(work);
        guard.insert(key.clone(), slot);
        result
    }
    fn new_actor(&self, now_unix: i64) -> ActorSlot {
        let mailbox = Arc::new(BoundedMailbox::new(
            self.shared.settings.mailbox_capacity,
            Arc::clone(&self.counters),
        ));
        let last_active_unix = Arc::new(AtomicI64::new(now_unix));
        let cancel = self.shared.root_cancel.child_token();
        let handle = spawn_conversation_actor(
            Arc::clone(&mailbox),
            Arc::clone(&last_active_unix),
            cancel.clone(),
            Arc::clone(&self.shared),
        );
        ActorSlot {
            mailbox,
            last_active_unix,
            cancel,
            handle,
        }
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
            drop(handle.await);
            handles.pop_front();
        }
    };
    if tokio::time::timeout(grace, drain).await.is_err() {
        root.cancel();
        for handle in handles {
            drop(handle.await);
        }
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

fn spawn_conversation_actor(
    mailbox: Arc<BoundedMailbox>,
    last_active_unix: Arc<AtomicI64>,
    actor_cancel: CancellationToken,
    shared: Arc<ActorSharedContext>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut pacing_state = ReplyPacingState::default();
        while let Some(head) = mailbox.pop().await {
            let now_unix = read_now_unix(&*shared.ports.time_source);
            last_active_unix.store(now_unix, Ordering::Release);

            if actor_cancel.is_cancelled() || head.turn_cancel.is_cancelled() {
                finish_batch(
                    &mailbox,
                    &last_active_unix,
                    &shared,
                    vec![head],
                    &Ok(TurnOutcome::Cancelled),
                )
                .await;
                continue;
            }

            let existing_conv = match shared
                .ports
                .conversations
                .get(&head.inbound.conversation_key)
                .await
            {
                Ok(found) => found,
                Err(err) => {
                    finish_batch(&mailbox, &last_active_unix, &shared, vec![head], &Err(err)).await;
                    continue;
                }
            };
            let effective_pacing = resolve_effective_pacing(shared.pacing, existing_conv.as_ref());
            let is_muted = existing_conv.as_ref().is_some_and(|c| c.muted);

            let (mut batch, cancelled) = if head.inbound.visibility == ChatVisibility::Group
                && !is_muted
                && effective_pacing.group_debounce_ms > 0
                && effective_pacing.group_debounce_max_messages > 1
            {
                collect_debounced_group_batch(
                    &mailbox,
                    head,
                    effective_pacing.group_debounce_ms,
                    effective_pacing.group_debounce_max_messages,
                    &actor_cancel,
                )
                .await
            } else {
                (vec![head], false)
            };

            let outcome = if cancelled || actor_cancel.is_cancelled() {
                Ok(TurnOutcome::Cancelled)
            } else {
                batch = filter_platform_replays(&shared, batch).await;
                execute_batch_turn(&shared, &mut pacing_state, &mut batch).await
            };
            finish_batch(&mailbox, &last_active_unix, &shared, batch, &outcome).await;
        }
    })
}

// Check inside the serial actor, after earlier turns commit but before choosing the trigger.
// Different event keys in one burst can also refer to the same not-yet-committed platform ID.
async fn filter_platform_replays(
    shared: &ActorSharedContext,
    batch: Vec<TurnWork>,
) -> Vec<TurnWork> {
    let mut seen = BTreeSet::new();
    let mut fresh = Vec::with_capacity(batch.len());
    for item in batch {
        let Some(id) = &item.inbound.platform_msg_id else {
            fresh.push(item);
            continue;
        };
        let result = if seen.contains(id) {
            Ok(true)
        } else {
            shared
                .ports
                .conversations
                .has_platform_message(&item.inbound.conversation_key, id)
                .await
        };
        let outcome = match result {
            Ok(false) => {
                seen.insert(id.clone());
                fresh.push(item);
                continue;
            }
            Ok(true) => Ok(TurnOutcome::Duplicate),
            Err(err) => item.release(&shared.ingress).await.and(Err(err)),
        };
        item.turn_cancel.cancel();
        drop(item.reply_tx.send(outcome));
    }
    fresh
}

async fn finish_batch(
    mailbox: &BoundedMailbox,
    last_active_unix: &AtomicI64,
    shared: &ActorSharedContext,
    batch: Vec<TurnWork>,
    outcome: &Result<TurnOutcome, SolenError>,
) {
    let end_unix = read_now_unix(&*shared.ports.time_source);
    last_active_unix.store(end_unix, Ordering::Release);
    let cancelled = matches!(
        outcome,
        Ok(TurnOutcome::Cancelled) | Err(SolenError::Cancelled { .. })
    );
    for item in batch {
        item.turn_cancel.cancel();
        let result = if cancelled {
            item.release(&shared.ingress)
                .await
                .and_then(|()| outcome.clone())
        } else {
            outcome.clone()
        };
        drop(item.reply_tx.send(result));
    }
    mailbox.finish_inflight();
}

fn resolve_effective_pacing(
    base: ReplyPacingDefaults,
    existing_conv: Option<&ConversationRecord>,
) -> ReplyPacingDefaults {
    let Some(raw) = existing_conv
        .and_then(|c| c.pacing_json.as_deref())
        .map(str::trim)
    else {
        return base;
    };
    match ConversationPacingOverride::parse_json(raw) {
        Ok(ov) => base.apply_override(&ov),
        Err(err) => {
            aster_forge_logging::warn!(
                error = %err,
                "invalid conversation pacing_json; disabling interjections"
            );
            ReplyPacingDefaults {
                group_interjection_enabled: false,
                group_interjection_probability: 0,
                ..base
            }
        }
    }
}

fn can_coalesce_group_work(head: &TurnWork, candidate: &TurnWork) -> bool {
    // Only coalesce group messages carrying identical RBAC/tool grants so a lower-privilege
    // burst can never elevate into an Owner/Admin turn (or vice versa).
    candidate.inbound.visibility == ChatVisibility::Group
        && candidate.role == head.role
        && candidate.direct_allowlisted == head.direct_allowlisted
        && candidate.allowed_tools == head.allowed_tools
}

async fn collect_debounced_group_batch(
    mailbox: &BoundedMailbox,
    head: TurnWork,
    debounce_ms: u64,
    max_messages: usize,
    actor_cancel: &CancellationToken,
) -> (Vec<TurnWork>, bool) {
    let cap = max_messages.max(1);
    let head_cancel = head.turn_cancel.clone();
    let mut batch = Vec::with_capacity(cap.min(8));
    batch.push(head);

    let deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_millis(debounce_ms))
        .unwrap_or_else(tokio::time::Instant::now);
    loop {
        while batch.len() < cap {
            let Some(first) = batch.first() else {
                break;
            };
            let Some(next) = mailbox.try_pop_if(|cand| can_coalesce_group_work(first, cand)) else {
                break;
            };
            batch.push(next);
        }
        if batch.len() >= cap {
            return (batch, false);
        }
        let notified = mailbox.notified();
        if let Some(first) = batch.first()
            && let Some(next) = mailbox.try_pop_if(|cand| can_coalesce_group_work(first, cand))
        {
            batch.push(next);
            continue;
        }
        tokio::select! {
            biased;
            () = actor_cancel.cancelled() => return (batch, true),
            () = head_cancel.cancelled() => return (batch, true),
            () = tokio::time::sleep_until(deadline) => return (batch, false),
            () = notified => {}
        }
    }
}

fn build_merged_inbound(batch: &[TurnWork], anchor: &TurnWork) -> InboundMessage {
    let mut merged = if batch.len() == 1 {
        anchor.inbound.clone()
    } else {
        let mut merged_lines = Vec::with_capacity(batch.len());
        let mut extra_blocks = Vec::new();
        for item in batch {
            let mut text_parts = Vec::new();
            for block in &item.inbound.blocks {
                match block {
                    ContentBlock::Text { text } => {
                        let trimmed = text.trim();
                        if !trimmed.is_empty() {
                            text_parts.push(trimmed.to_owned());
                        }
                    }
                    ContentBlock::QuoteRef { .. }
                    | ContentBlock::ImageRef { .. }
                    | ContentBlock::Image { .. } => {
                        extra_blocks.push(block.clone());
                    }
                }
            }
            if !text_parts.is_empty() {
                merged_lines.push(format!(
                    "[{}]: {}",
                    item.inbound.sender_name,
                    text_parts.join(" ")
                ));
            }
        }

        let mut blocks = Vec::with_capacity(extra_blocks.len().saturating_add(1));
        if !merged_lines.is_empty() {
            blocks.push(ContentBlock::Text {
                text: merged_lines.join("\n"),
            });
        }
        blocks.extend(extra_blocks);

        let mut merged = anchor.inbound.clone();
        merged.blocks = blocks;
        merged
    };
    for item in batch {
        merged.blocks.extend(item.enrichment.iter().cloned());
    }
    merged
}

fn reserve_interjection(
    shared: &ActorSharedContext,
    key: &ConversationKey,
    now: i64,
    cooldown: u32,
) -> Option<i64> {
    const LIMIT: usize = 4096;
    let Ok(mut deadlines) = shared.cooldowns.lock() else {
        return None;
    };
    if deadlines.get(key).is_some_and(|until| *until > now) {
        return None;
    }
    if deadlines.len() >= LIMIT {
        deadlines.retain(|_, until| *until > now);
        if deadlines.len() >= LIMIT {
            return None;
        }
    }
    let until = now.saturating_add(i64::from(cooldown.max(30)));
    deadlines.insert(key.clone(), until);
    Some(until)
}

fn release_interjection(shared: &ActorSharedContext, key: &ConversationKey, until: i64) {
    if let Ok(mut deadlines) = shared.cooldowns.lock()
        && deadlines.get(key).copied() == Some(until)
    {
        deadlines.remove(key);
    }
}

fn rollback_pacing(
    shared: &ActorSharedContext,
    pacing_state: &mut ReplyPacingState,
    previous: &ReplyPacingState,
    key: &ConversationKey,
    reserved_until: Option<i64>,
) {
    *pacing_state = previous.clone();
    if let Some(until) = reserved_until {
        release_interjection(shared, key, until);
    }
}

struct PacingCheckpoint<'a> {
    shared: &'a ActorSharedContext,
    key: &'a ConversationKey,
    previous: ReplyPacingState,
    reserved_until: Option<i64>,
}

impl PacingCheckpoint<'_> {
    fn rollback(&self, pacing_state: &mut ReplyPacingState) {
        rollback_pacing(
            self.shared,
            pacing_state,
            &self.previous,
            self.key,
            self.reserved_until,
        );
    }
}

// Policy-relevant slice of a conversation record; activity timestamps are excluded so routine
// touch() writes do not invalidate an in-flight turn snapshot.
#[derive(Clone, PartialEq, Eq)]
struct ConversationPolicy {
    muted: bool,
    pacing_json: Option<String>,
    model_override: Option<String>,
    persona_id: Option<String>,
}

impl ConversationPolicy {
    fn from_record(record: Option<&ConversationRecord>) -> Self {
        Self {
            muted: record.is_some_and(|item| item.muted),
            pacing_json: record.and_then(|item| item.pacing_json.clone()),
            model_override: record.and_then(|item| item.model_override.clone()),
            persona_id: record.and_then(|item| item.persona_id.clone()),
        }
    }
}

#[derive(Clone, Copy)]
struct SyncTokens {
    access: Option<u64>,
    conversation: Option<u64>,
}

// Tool side effects and external enrichment downloads both require zero-await proof from both
// policy repositories; a repository without a sync token cannot close the window between the
// last async read and tool startup or the next external download.
impl SyncTokens {
    fn verifiable(self) -> bool {
        self.access.is_some() && self.conversation.is_some()
    }
}

#[derive(Clone)]
struct PolicySnapshot {
    access_revision: u64,
    conversation_revision: Option<u64>,
    conversation: ConversationPolicy,
    sync: Box<SyncTokens>,
    // Present only when the access repository has no sync token; non-tool fallback checks compare
    // full rule contents after the last await.
    access_rules: Option<Box<AccessRulesSnapshot>>,
}

#[derive(Clone)]
struct AccessRulesSnapshot(Vec<AccessRule>);

#[derive(Clone, PartialEq, Eq)]
struct ConversationView {
    record: Option<ConversationRecord>,
    revision: Option<u64>,
}

impl ConversationView {
    fn policy(&self) -> ConversationPolicy {
        ConversationPolicy::from_record(self.record.as_ref())
    }
}

async fn load_conversation_view_with(
    conversations: &dyn ConversationRepo,
    key: &ConversationKey,
    cancel: Option<&CancellationToken>,
) -> Result<ConversationView, SolenError> {
    let record = match cancel {
        Some(token) => tokio::select! {
            biased;
            () = token.cancelled() => return Err(SolenError::Cancelled { component: "engine" }),
            record = conversations.get(key) => record?,
        },
        None => conversations.get(key).await?,
    };
    let revision = match cancel {
        Some(token) => tokio::select! {
            biased;
            () = token.cancelled() => return Err(SolenError::Cancelled { component: "engine" }),
            revision = conversations.conversation_revision(key) => revision?,
        },
        None => conversations.conversation_revision(key).await?,
    };
    Ok(ConversationView { record, revision })
}

async fn load_conversation_view(
    shared: &ActorSharedContext,
    key: &ConversationKey,
    cancel: Option<&CancellationToken>,
) -> Result<ConversationView, SolenError> {
    load_conversation_view_with(&*shared.ports.conversations, key, cancel).await
}

async fn load_conversation_cancellable(
    shared: &ActorSharedContext,
    key: &ConversationKey,
    cancel: &CancellationToken,
) -> Result<Option<ConversationRecord>, SolenError> {
    Ok(load_conversation_view(shared, key, Some(cancel))
        .await?
        .record)
}

async fn policy_snapshot_current_parts(
    ingress: &IngressGuard,
    conversations: &dyn ConversationRepo,
    key: &ConversationKey,
    snapshot: &PolicySnapshot,
    cancel: &CancellationToken,
) -> Result<bool, SolenError> {
    let access_before = ingress.access_revision(Some(cancel)).await?;
    if access_before != snapshot.access_revision {
        return Ok(false);
    }
    let view_before = load_conversation_view_with(conversations, key, Some(cancel)).await?;
    if !view_matches_snapshot(&view_before, snapshot) {
        return Ok(false);
    }
    // Both policy sources are re-read after their awaits so a rule or mute committed while
    // either read was suspended can never be accepted as a consistent snapshot.
    let access_mid = ingress.access_revision(Some(cancel)).await?;
    if access_mid != snapshot.access_revision {
        return Ok(false);
    }
    let view_after = load_conversation_view_with(conversations, key, Some(cancel)).await?;
    if view_after != view_before {
        return Ok(false);
    }
    let access_after = ingress.access_revision(Some(cancel)).await?;
    if access_after != snapshot.access_revision {
        return Ok(false);
    }
    // Repositories without a sync token need a final async re-read after the last access await;
    // sync double-reads below close the remaining window for repositories that do expose tokens.
    if snapshot.sync.conversation.is_none() {
        let view_final = load_conversation_view_with(conversations, key, Some(cancel)).await?;
        if !view_matches_snapshot(&view_final, snapshot) {
            return Ok(false);
        }
    }
    if snapshot.sync.access.is_none() {
        let rules = ingress.access_rules_snapshot(Some(cancel)).await?;
        if snapshot
            .access_rules
            .as_deref()
            .map(|stored| stored.0.as_slice())
            != Some(rules.as_slice())
        {
            return Ok(false);
        }
    }
    Ok(policy_sync_revisions_current(
        ingress,
        conversations,
        key,
        snapshot,
    ))
}

// Tool execution gate: fail closed unless both repositories expose zero-await sync tokens, then
// run the regular async bracket and zero-await double-read without any async fallback.
async fn policy_tool_execution_current_parts(
    ingress: &IngressGuard,
    conversations: &dyn ConversationRepo,
    key: &ConversationKey,
    snapshot: &PolicySnapshot,
    cancel: &CancellationToken,
) -> Result<bool, SolenError> {
    if !snapshot.sync.verifiable() {
        return Ok(false);
    }
    policy_snapshot_current_parts(ingress, conversations, key, snapshot, cancel).await
}

/// Zero-await policy gate: double-read both repositories' sync revisions so a commit on the
/// other repository during any earlier await cannot be accepted as a consistent snapshot.
/// Missing tokens are tolerated here only for non-tool freshness checks and turn progression;
/// tool execution requires [`SyncTokens::verifiable`] first, and external enrichment skips all
/// downloads when it is false.
fn policy_sync_revisions_current(
    ingress: &IngressGuard,
    conversations: &dyn ConversationRepo,
    key: &ConversationKey,
    snapshot: &PolicySnapshot,
) -> bool {
    let sync = *snapshot.sync;
    let access_before = ingress.sync_access_revision();
    let conversation_before = conversations.sync_conversation_revision(key);
    let access_after = ingress.sync_access_revision();
    let conversation_after = conversations.sync_conversation_revision(key);
    sync_token_matches(sync.access, access_before, access_after)
        && sync_token_matches(sync.conversation, conversation_before, conversation_after)
}

fn sync_token_matches(expected: Option<u64>, before: Option<u64>, after: Option<u64>) -> bool {
    match (expected, before, after) {
        (Some(expected), Some(before), Some(after)) => before == expected && after == expected,
        (Some(_), _, _) => false,
        (None, _, _) => true,
    }
}

fn view_matches_snapshot(view: &ConversationView, snapshot: &PolicySnapshot) -> bool {
    view.revision == snapshot.conversation_revision && view.policy() == snapshot.conversation
}

async fn policy_snapshot_current(
    shared: &ActorSharedContext,
    key: &ConversationKey,
    snapshot: &PolicySnapshot,
    cancel: &CancellationToken,
) -> Result<bool, SolenError> {
    policy_snapshot_current_parts(
        &shared.ingress,
        &*shared.ports.conversations,
        key,
        snapshot,
        cancel,
    )
    .await
}

async fn policy_tool_execution_current(
    shared: &ActorSharedContext,
    key: &ConversationKey,
    snapshot: &PolicySnapshot,
    cancel: &CancellationToken,
) -> Result<bool, SolenError> {
    policy_tool_execution_current_parts(
        &shared.ingress,
        &*shared.ports.conversations,
        key,
        snapshot,
        cancel,
    )
    .await
}

#[derive(Clone)]
struct PolicyGuard {
    ingress: Arc<IngressGuard>,
    conversations: Arc<dyn ConversationRepo>,
    key: ConversationKey,
    snapshot: PolicySnapshot,
    cancel: CancellationToken,
}

impl PolicyGuard {
    fn from_exec(exec: &ToolExec<'_>) -> Self {
        Self {
            ingress: Arc::clone(&exec.shared.ingress),
            conversations: Arc::clone(&exec.shared.ports.conversations),
            key: exec.work.inbound.conversation_key.clone(),
            snapshot: exec.policy.clone(),
            cancel: exec.cancel.clone(),
        }
    }
    async fn current(&self) -> Result<bool, SolenError> {
        policy_tool_execution_current_parts(
            &self.ingress,
            &*self.conversations,
            &self.key,
            &self.snapshot,
            &self.cancel,
        )
        .await
    }
}

#[derive(Clone)]
struct TurnAuth {
    role: PrincipalRole,
    direct_allowlisted: bool,
    allowed_tools: Vec<String>,
}

fn least_role(left: PrincipalRole, right: PrincipalRole) -> PrincipalRole {
    match (left, right) {
        (PrincipalRole::Blocked, _) | (_, PrincipalRole::Blocked) => PrincipalRole::Blocked,
        (PrincipalRole::Member, _) | (_, PrincipalRole::Member) => PrincipalRole::Member,
        (PrincipalRole::Admin, _) | (_, PrincipalRole::Admin) => PrincipalRole::Admin,
        (PrincipalRole::Owner, PrincipalRole::Owner) => PrincipalRole::Owner,
    }
}

// Revalidated grants can diverge while queued; the merged turn runs with the intersection of
// every member's current authorization so a downgraded source cannot ride higher privileges.
fn batch_auth(head: &TurnWork, batch: &[TurnWork]) -> TurnAuth {
    let mut role = head.role;
    let mut direct_allowlisted = head.direct_allowlisted;
    for item in batch.iter().filter(|item| !std::ptr::eq(*item, head)) {
        role = least_role(role, item.role);
        direct_allowlisted = direct_allowlisted && item.direct_allowlisted;
    }
    let allowed_tools = head
        .allowed_tools
        .iter()
        .filter(|tool| {
            batch.iter().all(|item| {
                item.allowed_tools
                    .iter()
                    .any(|candidate| candidate == *tool)
            })
        })
        .cloned()
        .collect();
    TurnAuth {
        role,
        direct_allowlisted,
        allowed_tools,
    }
}

fn visible_tools_for_turn(
    shared: &ActorSharedContext,
    auth: &TurnAuth,
    merged_inbound: &InboundMessage,
) -> (u64, Vec<ToolSpec>) {
    let direct_allowlist = if auth.direct_allowlisted {
        DirectAllowlist::Allowlisted
    } else {
        DirectAllowlist::NotAllowlisted
    };
    let Some(reg) = &shared.ports.tools else {
        return (0, Vec::new());
    };
    let (version, mut specs) =
        reg.list_for_scope_versioned(&merged_inbound.conversation_key, auth.role);
    specs.retain(|spec| {
        let grant = if auth.allowed_tools.iter().any(|t| t == spec.name.as_str()) {
            ToolGrant::ExplicitlyAllowed
        } else {
            ToolGrant::NotGranted
        };
        evaluate_tool_access(&ToolAccessRequest {
            conversation_key: &merged_inbound.conversation_key,
            role: auth.role,
            chat_visibility: merged_inbound.visibility,
            direct_allowlist,
            tool_mutability: spec.mutability,
            tool_grant: grant,
        }) == ToolAccessDecision::Allow
    });
    (version, specs)
}

// Attribute authorization, enrichment and the outbound reply to the same explicit trigger.
fn trigger_index(batch: &[TurnWork]) -> Option<usize> {
    batch
        .iter()
        .rposition(|w| w.inbound.mentions_bot)
        .or_else(|| batch.len().checked_sub(1))
}
fn trigger(batch: &[TurnWork]) -> Option<&TurnWork> {
    trigger_index(batch).and_then(|index| batch.get(index))
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum RevalidateOutcome {
    Ready,
    Cancelled,
}

async fn revalidate_batch(
    shared: &ActorSharedContext,
    batch: &mut Vec<TurnWork>,
) -> Result<RevalidateOutcome, SolenError> {
    let mut active = Vec::with_capacity(batch.len());
    let mut items = std::mem::take(batch).into_iter();
    while let Some(mut item) = items.next() {
        match shared
            .ingress
            .authorize_cancellable(&item.inbound, &item.turn_cancel)
            .await
        {
            Ok(IngressDecision::Admitted {
                role,
                direct_allowlisted,
                allowed_tools,
            }) => {
                item.role = role;
                item.direct_allowlisted = direct_allowlisted;
                item.allowed_tools = allowed_tools;
                active.push(item);
            }
            Ok(IngressDecision::Duplicate) => {
                item.turn_cancel.cancel();
                drop(item.reply_tx.send(Ok(TurnOutcome::Duplicate)));
            }
            Err(err) if err.kind() == ErrorKind::Cancelled => {
                active.push(item);
                active.extend(items);
                *batch = active;
                return Ok(RevalidateOutcome::Cancelled);
            }
            Err(err) => {
                item.turn_cancel.cancel();
                drop(item.reply_tx.send(Err(err)));
            }
        }
    }
    *batch = active;
    Ok(RevalidateOutcome::Ready)
}
fn check_batch_pacing(
    shared: &ActorSharedContext,
    pacing_state: &mut ReplyPacingState,
    batch: &[TurnWork],
    head: &TurnWork,
    conversation: Option<&ConversationRecord>,
) -> Result<Option<i64>, TurnOutcome> {
    let merged = build_merged_inbound(batch, head);
    let effective_pacing = resolve_effective_pacing(shared.pacing, conversation);
    let now_unix = read_now_unix(&*shared.ports.time_source);
    let mute = if conversation.is_some_and(|c| c.muted) {
        ConversationMute::Muted
    } else {
        ConversationMute::Active
    };
    let mention = if merged.mentions_bot {
        MentionKind::Addressed
    } else {
        MentionKind::Ambient
    };
    // A re-created actor can pass its local check while the supervisor still holds a
    // cooldown. A denied attempt must not start a second cooldown at the retry time.
    let previous_state = pacing_state.clone();
    let pacing_decision = pacing_state.evaluate_for_scope(
        PacingInput {
            defaults: effective_pacing,
            conversation_key: &head.inbound.conversation_key,
            visibility: merged.visibility,
            mention,
            mute,
            now_unix,
        },
        &*shared.interjection_decider,
    );
    if pacing_decision != PacingDecision::Reply {
        return Err(TurnOutcome::Suppressed(pacing_decision));
    }
    if mention == MentionKind::Ambient && merged.visibility == ChatVisibility::Group {
        let Some(until) = reserve_interjection(
            shared,
            &head.inbound.conversation_key,
            now_unix,
            effective_pacing.group_interjection_cooldown_secs,
        ) else {
            *pacing_state = previous_state;
            return Err(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing));
        };
        return Ok(Some(until));
    }
    Ok(None)
}
const MAX_POLICY_ATTEMPTS: usize = 4;

enum BatchPreparation {
    Ready {
        snapshot: PolicySnapshot,
        conversation: Option<ConversationRecord>,
        reservation: Option<i64>,
    },
    Outcome(TurnOutcome),
}

async fn acquire_turn_permit(
    shared: &ActorSharedContext,
    cancel: &CancellationToken,
    pacing_state: &mut ReplyPacingState,
    checkpoint: &PacingCheckpoint<'_>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let permit = tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        acquired = Arc::clone(&shared.semaphore).acquire_owned() => acquired.ok(),
    };
    checkpoint.rollback(pacing_state);
    permit
}

// Brackets per-member revalidation with conversation and access-rule revisions so every member
// in the batch is authorized from one consistent committed policy snapshot.
async fn consistent_policy_snapshot(
    shared: &ActorSharedContext,
    batch: &mut Vec<TurnWork>,
    key: &ConversationKey,
    cancel: &CancellationToken,
) -> Result<Option<(ConversationView, PolicySnapshot)>, SolenError> {
    for _ in 0..MAX_POLICY_ATTEMPTS {
        let sync_access_before = shared.ingress.sync_access_revision();
        let sync_conversation_before = shared.ports.conversations.sync_conversation_revision(key);
        let before_view = load_conversation_view(shared, key, Some(cancel)).await?;
        let access_before = shared.ingress.access_revision(Some(cancel)).await?;
        if revalidate_batch(shared, batch).await? == RevalidateOutcome::Cancelled {
            return Err(SolenError::Cancelled {
                component: "engine",
            });
        }
        let after_view = load_conversation_view(shared, key, Some(cancel)).await?;
        let access_after = shared.ingress.access_revision(Some(cancel)).await?;
        if access_before != access_after || before_view != after_view {
            continue;
        }
        let access_rules = if shared.ingress.sync_access_revision().is_none() {
            let rules = shared.ingress.access_rules_snapshot(Some(cancel)).await?;
            if shared.ingress.access_revision(Some(cancel)).await? != access_after {
                continue;
            }
            Some(Box::new(AccessRulesSnapshot(rules)))
        } else {
            None
        };
        let sync_access_after = shared.ingress.sync_access_revision();
        let sync_conversation_after = shared.ports.conversations.sync_conversation_revision(key);
        // Snapshot tokens are only adopted when neither repository mutated across the async reads.
        if sync_access_before != sync_access_after
            || sync_conversation_before != sync_conversation_after
        {
            continue;
        }
        let snapshot = PolicySnapshot {
            access_revision: access_after,
            conversation_revision: after_view.revision,
            conversation: after_view.policy(),
            sync: Box::new(SyncTokens {
                access: sync_access_after,
                conversation: sync_conversation_after,
            }),
            access_rules,
        };
        return Ok(Some((after_view, snapshot)));
    }
    Ok(None)
}

async fn prepare_batch(
    shared: &ActorSharedContext,
    pacing_state: &mut ReplyPacingState,
    batch: &mut Vec<TurnWork>,
    key: &ConversationKey,
    previous_pacing: &ReplyPacingState,
    cancel: &CancellationToken,
) -> Result<BatchPreparation, SolenError> {
    for _ in 0..MAX_POLICY_ATTEMPTS {
        let Some((view, snapshot)) = consistent_policy_snapshot(shared, batch, key, cancel).await?
        else {
            return Ok(BatchPreparation::Outcome(TurnOutcome::Suppressed(
                PacingDecision::SuppressedPacing,
            )));
        };
        if view.record.as_ref().is_some_and(|record| record.muted) {
            return Ok(BatchPreparation::Outcome(TurnOutcome::Suppressed(
                PacingDecision::SuppressedMuted,
            )));
        }
        let Some(head) = trigger(batch) else {
            return Ok(BatchPreparation::Outcome(TurnOutcome::Suppressed(
                PacingDecision::SuppressedPacing,
            )));
        };
        let reservation =
            match check_batch_pacing(shared, pacing_state, batch, head, view.record.as_ref()) {
                Ok(until) => until,
                Err(outcome) => return Ok(BatchPreparation::Outcome(outcome)),
            };
        match policy_snapshot_current(shared, key, &snapshot, cancel).await {
            Ok(true) => {
                return Ok(BatchPreparation::Ready {
                    snapshot,
                    conversation: view.record,
                    reservation,
                });
            }
            Ok(false) => {
                rollback_pacing(shared, pacing_state, previous_pacing, key, reservation);
            }
            Err(err) => {
                rollback_pacing(shared, pacing_state, previous_pacing, key, reservation);
                return Err(err);
            }
        }
    }
    Ok(BatchPreparation::Outcome(TurnOutcome::Suppressed(
        PacingDecision::SuppressedPacing,
    )))
}

async fn execute_batch_turn(
    shared: &ActorSharedContext,
    pacing_state: &mut ReplyPacingState,
    batch: &mut Vec<TurnWork>,
) -> Result<TurnOutcome, SolenError> {
    let Some(initial_head) = trigger(batch) else {
        return Ok(TurnOutcome::Cancelled);
    };
    let initial_cancel = initial_head.turn_cancel.clone();
    let conversation_key = initial_head.inbound.conversation_key.clone();
    let initial =
        match load_conversation_cancellable(shared, &conversation_key, &initial_cancel).await {
            Ok(conversation) => conversation,
            Err(err) if err.kind() == ErrorKind::Cancelled => {
                return Ok(TurnOutcome::Cancelled);
            }
            Err(err) => return Err(err),
        };
    let previous_pacing = pacing_state.clone();
    let initial_reservation =
        match check_batch_pacing(shared, pacing_state, batch, initial_head, initial.as_ref()) {
            Ok(until) => until,
            Err(outcome) => return Ok(outcome),
        };
    let checkpoint = PacingCheckpoint {
        shared,
        key: &conversation_key,
        previous: previous_pacing.clone(),
        reserved_until: initial_reservation,
    };
    let Some(permit) =
        acquire_turn_permit(shared, &initial_cancel, pacing_state, &checkpoint).await
    else {
        return Ok(TurnOutcome::Cancelled);
    };
    // Batch-scoped cancellation token: individual items may be rejected/removed during
    // revalidation without cancelling the remaining batch.
    let cancel_token = shared.root_cancel.child_token();
    let prepared = match prepare_batch(
        shared,
        pacing_state,
        batch,
        &conversation_key,
        &previous_pacing,
        &cancel_token,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(err) if err.kind() == ErrorKind::Cancelled => {
            drop(permit);
            return Ok(TurnOutcome::Cancelled);
        }
        Err(err) => {
            drop(permit);
            return Err(err);
        }
    };
    let (snapshot, existing_conv, final_reservation) = match prepared {
        BatchPreparation::Ready {
            snapshot,
            conversation,
            reservation,
        } => (snapshot, conversation, reservation),
        BatchPreparation::Outcome(outcome) => {
            drop(permit);
            return Ok(outcome);
        }
    };
    let result = run_prepared_turn(PreparedTurn {
        shared,
        pacing_state,
        previous_pacing: &previous_pacing,
        batch,
        key: &conversation_key,
        snapshot,
        existing_conv,
        final_reservation,
        cancel_token: &cancel_token,
    })
    .await;
    drop(permit);
    result
}

enum EnrichFreshness {
    Fresh,
    Stale,
}

struct PreparedTurn<'a> {
    shared: &'a ActorSharedContext,
    pacing_state: &'a mut ReplyPacingState,
    previous_pacing: &'a ReplyPacingState,
    batch: &'a mut Vec<TurnWork>,
    key: &'a ConversationKey,
    snapshot: PolicySnapshot,
    existing_conv: Option<ConversationRecord>,
    final_reservation: Option<i64>,
    cancel_token: &'a CancellationToken,
}

impl PreparedTurn<'_> {
    fn rollback(&mut self) {
        rollback_pacing(
            self.shared,
            self.pacing_state,
            self.previous_pacing,
            self.key,
            self.final_reservation,
        );
    }

    async fn enrich(
        &mut self,
        trigger_idx: usize,
    ) -> Result<(Option<OwnedSemaphorePermit>, EnrichFreshness), SolenError> {
        let (anchor_alias, enrich_cancel) = match self.batch.get(trigger_idx) {
            Some(anchor) => (
                anchor.inbound.model_alias.clone(),
                anchor.turn_cancel.clone(),
            ),
            None => return Ok((None, EnrichFreshness::Fresh)),
        };
        let enrichment = webhook::enrich_batch(
            self.shared,
            self.batch,
            anchor_alias.as_deref(),
            self.existing_conv.as_ref(),
            &self.snapshot,
            self.key,
            &enrich_cancel,
        )
        .await;
        match enrichment {
            Ok(webhook::EnrichmentResult::Complete { media }) => {
                Ok((media, EnrichFreshness::Fresh))
            }
            Ok(webhook::EnrichmentResult::PolicyStale { media }) => {
                Ok((media, EnrichFreshness::Stale))
            }
            Err(err) => {
                self.rollback();
                Err(err)
            }
        }
    }

    async fn policy_is_current(&mut self) -> Result<bool, SolenError> {
        match policy_snapshot_current(self.shared, self.key, &self.snapshot, self.cancel_token)
            .await
        {
            Ok(current) => Ok(current),
            Err(err) => {
                self.rollback();
                Err(err)
            }
        }
    }

    async fn refresh_stale(&mut self) -> Result<Option<TurnOutcome>, SolenError> {
        self.rollback();
        let outcome = match prepare_batch(
            self.shared,
            self.pacing_state,
            self.batch,
            self.key,
            self.previous_pacing,
            self.cancel_token,
        )
        .await
        {
            Ok(BatchPreparation::Ready {
                snapshot,
                conversation,
                reservation,
            }) => {
                self.snapshot = snapshot;
                self.existing_conv = conversation;
                self.final_reservation = reservation;
                None
            }
            Ok(BatchPreparation::Outcome(outcome)) => Some(outcome),
            Err(err) if err.kind() == ErrorKind::Cancelled => Some(TurnOutcome::Cancelled),
            Err(err) => return Err(err),
        };
        if outcome.is_none() {
            webhook::mark_remaining_enrichment_omitted(self.batch);
        }
        Ok(outcome)
    }

    async fn finish(
        mut self,
        trigger_idx: usize,
        media: Option<OwnedSemaphorePermit>,
    ) -> Result<TurnOutcome, SolenError> {
        let Some(head) = self.batch.get(trigger_idx) else {
            return Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing));
        };
        let auth = batch_auth(head, self.batch);
        let merged_inbound = build_merged_inbound(self.batch, head);
        let (snapshot_version, visible_tools) =
            visible_tools_for_turn(self.shared, &auth, &merged_inbound);
        let assembled = assemble_context(
            &self.shared.settings,
            self.existing_conv.as_ref(),
            &merged_inbound,
            visible_tools,
            &*self.shared.ports.conversations,
            &*self.shared.ports.memory,
        )
        .await?;
        let muted_now =
            match load_conversation_cancellable(self.shared, self.key, self.cancel_token).await {
                Ok(record) => record.is_some_and(|item| item.muted),
                Err(err) => {
                    self.rollback();
                    return Err(err);
                }
            };
        if muted_now {
            self.rollback();
            return Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedMuted));
        }
        let Some(head) = self.batch.get(trigger_idx) else {
            return Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing));
        };
        let llm_result = run_llm_and_tool_loop(
            self.shared,
            head,
            &auth,
            assembled.request,
            snapshot_version,
            &self.snapshot,
            head.sink.as_deref(),
        )
        .await;
        let mut merged_inbound = merged_inbound;
        merged_inbound
            .blocks
            .retain(|b| !matches!(b, ContentBlock::Image { .. }));
        drop(media);
        finalize_turn(
            &head.turn_cancel,
            self.shared,
            &merged_inbound,
            self.batch,
            assembled.summary_covered_until_id,
            llm_result,
        )
        .await
    }
}

async fn run_prepared_turn(mut turn: PreparedTurn<'_>) -> Result<TurnOutcome, SolenError> {
    let Some(mut trigger_idx) = trigger_index(turn.batch) else {
        return Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing));
    };
    let (media, freshness) = turn.enrich(trigger_idx).await?;
    let stale = match freshness {
        EnrichFreshness::Stale => true,
        EnrichFreshness::Fresh => !turn.policy_is_current().await?,
    };
    if stale {
        if let Some(outcome) = turn.refresh_stale().await? {
            drop(media);
            return Ok(outcome);
        }
        let Some(index) = trigger_index(turn.batch) else {
            drop(media);
            return Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing));
        };
        trigger_idx = index;
    }
    turn.finish(trigger_idx, media).await
}

async fn finalize_turn(
    cancel: &CancellationToken,
    shared: &ActorSharedContext,
    inbound: &InboundMessage,
    batch: &[TurnWork],
    summary_covered_until_id: i64,
    llm_result: Result<LlmResponse, SolenError>,
) -> Result<TurnOutcome, SolenError> {
    if shared.root_cancel.is_cancelled() || matches!(&llm_result, Err(SolenError::Cancelled { .. }))
    {
        return Ok(TurnOutcome::Cancelled);
    }
    let muted = match load_conversation_cancellable(shared, &inbound.conversation_key, cancel).await
    {
        Ok(record) => record.is_some_and(|item| item.muted),
        Err(err) if err.kind() == ErrorKind::Cancelled => {
            return Ok(TurnOutcome::Cancelled);
        }
        Err(err) => return Err(err),
    };
    if muted {
        return Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedMuted));
    }
    match llm_result {
        Ok(response) => {
            let receipt = deliver_outbound(shared, inbound, &response.text, cancel).await?;
            let reply_text = receipt.delivered_text;
            let outbound_id = receipt.primary_message_id;
            persist_completed_turn(shared, inbound, batch, &reply_text, outbound_id.clone())
                .await?;
            maybe_spawn_summary_compaction(
                shared,
                inbound.conversation_key.clone(),
                summary_covered_until_id,
            )
            .await;
            Ok(TurnOutcome::Replied {
                reply_text,
                outbound_message_id: outbound_id,
                provider_id: response.provider_id,
            })
        }
        Err(err) if err.kind() == ErrorKind::Cancelled => Ok(TurnOutcome::Cancelled),
        Err(err) => {
            let trace_num = shared.trace_seq.fetch_add(1, Ordering::AcqRel);
            let trace_id = format!("tr-{trace_num:06}");
            aster_forge_logging::warn!(
                trace_id = %trace_id,
                error_kind = err.kind().as_str(),
                "dialogue turn failed; returning redacted safe fallback message"
            );
            let safe_message = format!("{} [trace: {trace_id}]", err.safe_user_message());
            drop(deliver_outbound(shared, inbound, &safe_message, cancel).await);
            Ok(TurnOutcome::RepliedSafeError {
                safe_message,
                trace_id,
            })
        }
    }
}

enum ClassifiedToolCall {
    Denied(usize),
    Allowed {
        index: usize,
        call: LlmToolCall,
        auth: ToolAuthorizationContext,
    },
}

async fn run_llm_and_tool_loop(
    shared: &ActorSharedContext,
    work: &TurnWork,
    turn_auth: &TurnAuth,
    mut request: solen_core::ports::LlmRequest,
    snapshot_version: u64,
    policy: &PolicySnapshot,
    sink: Option<&dyn LlmStreamSink>,
) -> Result<LlmResponse, SolenError> {
    let turn_budget = Duration::from_secs(shared.settings.turn_budget_secs.max(1));
    let budget_token = work.turn_cancel.child_token();
    let cancel_adapter = EngineCancelAdapter {
        token: budget_token.clone(),
    };
    let max_rounds = usize::from(
        shared
            .settings
            .max_tool_rounds
            .clamp(1, HARD_MAX_TOOL_ROUNDS),
    );
    let read_concurrency = shared.settings.max_read_tool_concurrency.clamp(1, 16);

    let loop_fut = async {
        for _round in 0..max_rounds {
            if budget_token.is_cancelled() {
                return Err(SolenError::Cancelled {
                    component: "engine",
                });
            }
            let response = shared
                .ports
                .llm
                .complete_stream(&request, sink, Some(&cancel_adapter))
                .await?;
            if response.tool_calls.is_empty() {
                return Ok(response);
            }
            let Some(registry) = shared.ports.tools.as_ref() else {
                return Ok(response);
            };
            let exec = ToolExec {
                shared,
                work,
                auth: turn_auth,
                policy,
                cancel: &budget_token,
            };
            let tool_outputs = execute_tool_round(
                registry,
                &exec,
                &request.tools,
                snapshot_version,
                &response.tool_calls,
                read_concurrency,
            )
            .await?;

            // Emit the assistant's tool-call turn before paired tool outputs so strict
            // OpenAI, Anthropic, and Gemini APIs can correlate every tool_call_id.
            request.messages.push(LlmMessage::assistant_tool_calls(
                response.text.clone(),
                response.tool_calls.clone(),
            ));
            for (call, tool_text) in response.tool_calls.iter().zip(tool_outputs) {
                request.messages.push(LlmMessage::tool_result(
                    call.call_id.clone(),
                    call.tool_name.clone(),
                    tool_text,
                ));
            }
        }

        // Bounded convergence: once `max_tool_rounds` is exhausted, strip all tools and request a
        // final direct summary so a looping model can never spin indefinitely.
        request.tools.clear();
        request.messages.push(LlmMessage::new(
            "system",
            vec![ContentBlock::Text {
                text: "Tool round limit reached. Provide your final answer directly without calling additional tools."
                    .to_owned(),
            }],
        ));
        let mut final_response = shared
            .ports
            .llm
            .complete_stream(&request, sink, Some(&cancel_adapter))
            .await?;
        final_response.tool_calls.clear();
        if final_response.text.trim().is_empty() {
            "Reached the maximum tool execution rounds for this turn."
                .clone_into(&mut final_response.text);
        }
        Ok(final_response)
    };

    if let Ok(res) = tokio::time::timeout(turn_budget, loop_fut).await {
        res
    } else {
        budget_token.cancel();
        Err(SolenError::Cancelled {
            component: "engine",
        })
    }
}

const TOOL_DENIED_TEXT: &str = "Tool invocation denied by access policy.";

struct ToolExec<'a> {
    shared: &'a ActorSharedContext,
    work: &'a TurnWork,
    auth: &'a TurnAuth,
    policy: &'a PolicySnapshot,
    cancel: &'a CancellationToken,
}

impl ToolExec<'_> {
    async fn policy_current(&self) -> Result<bool, SolenError> {
        policy_tool_execution_current(
            self.shared,
            &self.work.inbound.conversation_key,
            self.policy,
            self.cancel,
        )
        .await
    }
}

async fn execute_tool_round(
    registry: &Arc<dyn ToolRegistryPort>,
    exec: &ToolExec<'_>,
    available: &[ToolSpec],
    snapshot_version: u64,
    calls: &[LlmToolCall],
    read_concurrency: usize,
) -> Result<Vec<String>, SolenError> {
    let turn_auth = exec.auth;
    let work = exec.work;
    let direct_allowlist = if turn_auth.direct_allowlisted {
        DirectAllowlist::Allowlisted
    } else {
        DirectAllowlist::NotAllowlisted
    };

    // Second line of defense: re-validate every model-requested tool call Fail-Closed.
    let mut classified = Vec::with_capacity(calls.len());
    for (index, call) in calls.iter().enumerate() {
        let spec = available.iter().find(|s| s.name.as_str() == call.tool_name);
        let mutability = spec.map_or(ToolMutability::Mutating, |s| s.mutability);
        let grant =
            if spec.is_some() && turn_auth.allowed_tools.iter().any(|t| t == &call.tool_name) {
                ToolGrant::ExplicitlyAllowed
            } else {
                ToolGrant::NotGranted
            };
        let decision = evaluate_tool_access(&ToolAccessRequest {
            conversation_key: &work.inbound.conversation_key,
            role: turn_auth.role,
            chat_visibility: work.inbound.visibility,
            direct_allowlist,
            tool_mutability: mutability,
            tool_grant: grant,
        });
        match decision {
            ToolAccessDecision::Allow => classified.push(ClassifiedToolCall::Allowed {
                index,
                call: call.clone(),
                auth: ToolAuthorizationContext {
                    snapshot_version,
                    chat_visibility: work.inbound.visibility,
                    direct_allowlist,
                    tool_grant: grant,
                    expected_mutability: mutability,
                },
            }),
            ToolAccessDecision::Deny(_) => classified.push(ClassifiedToolCall::Denied(index)),
        }
    }

    let mut ordered_results: Vec<Option<String>> = vec![None; calls.len()];
    let mut pending_reads: Vec<(usize, LlmToolCall, ToolAuthorizationContext)> = Vec::new();

    for item in classified {
        match item {
            ClassifiedToolCall::Denied(index) => {
                if let Some(slot) = ordered_results.get_mut(index) {
                    *slot = Some(TOOL_DENIED_TEXT.to_owned());
                }
            }
            ClassifiedToolCall::Allowed { index, call, auth } => {
                // Re-verify the policy snapshot at the tool invocation boundary; a stale snapshot
                // fails closed instead of executing with authorization from another point in time.
                if !exec.policy_current().await? {
                    if let Some(slot) = ordered_results.get_mut(index) {
                        *slot = Some(TOOL_DENIED_TEXT.to_owned());
                    }
                    continue;
                }
                if auth.expected_mutability == ToolMutability::ReadOnly {
                    pending_reads.push((index, call, auth));
                    continue;
                }
                // Flush preceding read-only wave before executing any mutating tool serially.
                flush_read_wave(
                    registry,
                    exec,
                    &mut pending_reads,
                    read_concurrency,
                    &mut ordered_results,
                )
                .await?;
                // The read wave may outlive the snapshot; recheck after it drains.
                if !exec.policy_current().await? {
                    if let Some(slot) = ordered_results.get_mut(index) {
                        *slot = Some(TOOL_DENIED_TEXT.to_owned());
                    }
                    continue;
                }
                let text =
                    invoke_single_tool(registry, work, turn_auth, &call, auth, exec.cancel).await?;
                if let Some(slot) = ordered_results.get_mut(index) {
                    *slot = Some(text);
                }
            }
        }
    }

    flush_read_wave(
        registry,
        exec,
        &mut pending_reads,
        read_concurrency,
        &mut ordered_results,
    )
    .await?;

    Ok(ordered_results
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect())
}

async fn flush_read_wave(
    registry: &Arc<dyn ToolRegistryPort>,
    exec: &ToolExec<'_>,
    pending_reads: &mut Vec<(usize, LlmToolCall, ToolAuthorizationContext)>,
    read_concurrency: usize,
    ordered_results: &mut [Option<String>],
) -> Result<(), SolenError> {
    if pending_reads.is_empty() {
        return Ok(());
    }
    let batch = std::mem::take(pending_reads);
    if !exec.policy_current().await? {
        for (index, _, _) in batch {
            if let Some(slot) = ordered_results.get_mut(index) {
                *slot = Some(TOOL_DENIED_TEXT.to_owned());
            }
        }
        return Ok(());
    }
    if batch.len() == 1 {
        if let Some((index, call, auth)) = batch.into_iter().next() {
            let text = invoke_single_tool(registry, exec.work, exec.auth, &call, auth, exec.cancel)
                .await?;
            if let Some(slot) = ordered_results.get_mut(index) {
                *slot = Some(text);
            }
        }
        return Ok(());
    }

    let limiter = Arc::new(Semaphore::new(read_concurrency.max(1)));
    let policy_guard = PolicyGuard::from_exec(exec);
    let mut join_set: JoinSet<Result<(usize, String), SolenError>> = JoinSet::new();
    for (index, call, auth) in batch {
        let reg = Arc::clone(registry);
        let sem = Arc::clone(&limiter);
        let guard = policy_guard.clone();
        let conv_key = exec.work.inbound.conversation_key.clone();
        let role = exec.auth.role;
        let caller_id = exec.work.inbound.sender_id.clone();
        let tok = exec.cancel.clone();
        join_set.spawn(async move {
            let permit = tokio::select! {
                biased;
                () = tok.cancelled() => return Err(SolenError::Cancelled { component: "engine" }),
                acquired = sem.acquire_owned() => match acquired {
                    Ok(p) => p,
                    Err(_closed) => return Err(SolenError::Cancelled { component: "engine" }),
                },
            };
            // Waiting for a read permit can outlive the snapshot; recheck before side effects.
            if !guard.current().await? {
                return Ok((index, TOOL_DENIED_TEXT.to_owned()));
            }
            let ctx = ToolCallContext {
                authorization: Some(auth),
                conversation_key: conv_key,
                caller_role: role,
                caller_id,
                max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
            };
            let adapter = EngineCancelAdapter { token: tok };
            let res = invoke_with_safe_mapping(&reg, &ctx, &call, &adapter).await;
            drop(permit);
            res.map(|text| (index, text))
        });
    }

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(Ok((index, text))) => {
                if let Some(slot) = ordered_results.get_mut(index) {
                    *slot = Some(text);
                }
            }
            Ok(Err(err)) => {
                join_set.abort_all();
                return Err(err);
            }
            Err(_join_err) => {
                join_set.abort_all();
                return Err(SolenError::Internal {
                    component: "engine",
                    detail: "concurrent read-only tool task aborted unexpectedly".to_owned(),
                });
            }
        }
    }
    Ok(())
}

async fn invoke_single_tool(
    registry: &Arc<dyn ToolRegistryPort>,
    work: &TurnWork,
    turn_auth: &TurnAuth,
    call: &LlmToolCall,
    auth: ToolAuthorizationContext,
    cancel_token: &CancellationToken,
) -> Result<String, SolenError> {
    let ctx = ToolCallContext {
        authorization: Some(auth),
        conversation_key: work.inbound.conversation_key.clone(),
        caller_role: turn_auth.role,
        caller_id: work.inbound.sender_id.clone(),
        max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
    };
    let adapter = EngineCancelAdapter {
        token: cancel_token.clone(),
    };
    invoke_with_safe_mapping(registry, &ctx, call, &adapter).await
}

async fn invoke_with_safe_mapping(
    registry: &Arc<dyn ToolRegistryPort>,
    ctx: &ToolCallContext,
    call: &LlmToolCall,
    cancel: &dyn CancelTokenPort,
) -> Result<String, SolenError> {
    match registry
        .invoke_with_cancel(ctx, &call.tool_name, call.arguments.clone(), Some(cancel))
        .await
    {
        Ok(output) => {
            let (bounded, _) = truncate_utf8_bytes(&output.content, MAX_TOOL_OUTPUT_BYTES);
            Ok(bounded)
        }
        Err(err) if err.kind() == ErrorKind::Cancelled => Err(err),
        Err(SolenError::PolicyDenied { .. }) => {
            Ok("Tool invocation denied by access policy.".to_owned())
        }
        Err(err) => {
            aster_forge_logging::warn!(
                tool = %call.tool_name,
                error_kind = err.kind().as_str(),
                "tool invocation returned non-fatal error; feeding safe notice back to model"
            );
            Ok(format!("Tool error: {}", err.safe_user_message()))
        }
    }
}

async fn deliver_outbound(
    shared: &ActorSharedContext,
    inbound: &InboundMessage,
    reply_text: &str,
    cancel: &CancellationToken,
) -> Result<OutboundDeliveryReceipt, SolenError> {
    let Some(outbound_port) = shared.ports.channels.get(&inbound.channel) else {
        return Err(SolenError::Internal {
            component: "engine",
            detail: format!(
                "no outbound adapter registered for channel '{}'",
                inbound.channel.as_str()
            ),
        });
    };
    let outbound = OutboundMessage {
        conversation_key: inbound.conversation_key.clone(),
        reply_to_message_id: inbound.platform_msg_id.clone(),
        blocks: vec![ContentBlock::Text {
            text: reply_text.to_owned(),
        }],
    };
    let adapter = EngineCancelAdapter {
        token: cancel.clone(),
    };
    let receipt = outbound_port
        .send_with_receipt(&outbound, Some(&adapter))
        .await?;
    if receipt.status != DeliveryStatus::Delivered {
        aster_forge_logging::warn!(status=?receipt.status,"outbound delivery incomplete; retaining confirmed prefix only");
    }
    Ok(receipt)
}

async fn persist_completed_turn(
    shared: &ActorSharedContext,
    inbound: &InboundMessage,
    batch: &[TurnWork],
    reply_text: &str,
    outbound_msg_id: Option<String>,
) -> Result<(), SolenError> {
    let commit_unix = read_now_unix(&*shared.ports.time_source);
    shared
        .ports
        .conversations
        .touch(
            &inbound.conversation_key,
            inbound.channel,
            redact_text_shape(inbound.conversation_key.as_str()),
            commit_unix,
        )
        .await?;

    for item in batch {
        let user_content = extract_query_text(&item.inbound.blocks);
        let user_msg = StoredMessage {
            id: 0,
            conversation_key: item.inbound.conversation_key.clone(),
            platform_msg_id: item.inbound.platform_msg_id.clone(),
            sender_id: item.inbound.sender_id.clone(),
            sender_name: item.inbound.sender_name.clone(),
            role: "user".to_owned(),
            content: user_content,
            is_self: false,
            created_unix: commit_unix,
        };
        let _user_row_id = shared.ports.conversations.append_message(&user_msg).await?;
    }

    if reply_text.is_empty() {
        return Ok(());
    }
    let assistant_msg = StoredMessage {
        id: 0,
        conversation_key: inbound.conversation_key.clone(),
        platform_msg_id: outbound_msg_id,
        sender_id: "solen".to_owned(),
        sender_name: "Solen".to_owned(),
        role: "assistant".to_owned(),
        content: reply_text.to_owned(),
        is_self: true,
        created_unix: commit_unix,
    };
    let _bot_row_id = shared
        .ports
        .conversations
        .append_message(&assistant_msg)
        .await?;
    Ok(())
}

struct InflightSummaryGuard {
    key: ConversationKey,
    inflight: SummaryFlights,
}

impl Drop for InflightSummaryGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inflight.lock() {
            guard.remove(&self.key);
        }
    }
}

async fn maybe_spawn_summary_compaction(
    shared: &ActorSharedContext,
    key: ConversationKey,
    covered_until_id: i64,
) {
    let trigger = shared.settings.summary_trigger_messages;
    if trigger == 0 || shared.root_cancel.is_cancelled() {
        return;
    }
    let gate = Arc::clone(&shared.summary_gate);
    let _registration = shared.summary_gate.lock().await;
    let root_cancel = shared.root_cancel.child_token();
    {
        let Ok(mut flights) = shared.summary_inflight.lock() else {
            return;
        };
        let std::collections::btree_map::Entry::Vacant(slot) = flights.entry(key.clone()) else {
            return;
        };
        slot.insert(root_cancel.clone());
    }
    let guard_token = InflightSummaryGuard {
        key: key.clone(),
        inflight: Arc::clone(&shared.summary_inflight),
    };
    let summary_sem = Arc::clone(&shared.summary_semaphore);
    let conv_repo = Arc::clone(&shared.ports.conversations);
    let memory_repo = Arc::clone(&shared.ports.memory);
    let llm = Arc::clone(&shared.ports.llm);
    let updated_unix = read_now_unix(&*shared.ports.time_source);

    let handle = tokio::spawn(async move {
        let _reentrancy_guard = guard_token;
        let permit = tokio::select! {
            biased;
            () = root_cancel.cancelled() => return,
            acquired = summary_sem.acquire_owned() => match acquired {
                Ok(p) => p,
                Err(_closed) => return,
            },
        };
        let cancel_adapter = EngineCancelAdapter {
            token: root_cancel.child_token(),
        };
        maybe_compact_summary(
            SummaryCompactionRequest {
                key,
                fallback_covered_until_id: covered_until_id,
                trigger_threshold: trigger,
                updated_unix,
            },
            conv_repo,
            memory_repo,
            llm,
            Some(&cancel_adapter),
            &gate,
        )
        .await;
        drop(permit);
    });
    if let Ok(mut guard) = shared.background_tasks.lock() {
        guard.retain(|h| !h.is_finished());
        guard.push(handle);
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "solen_engine has no aster_forge_db dependency; reads injected TimeSource directly"
)]
pub(crate) fn read_now_unix(source: &dyn TimeSource) -> i64 {
    source.now().timestamp()
}

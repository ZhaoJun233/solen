//! Stage 3–7 per-conversation bounded actor supervisor, deterministic backpressure, idle eviction,
//! outbound-before-commit turn execution, and deterministic shutdown tree.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::EngineSettings;
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::policy::{
    ChatVisibility, DirectAllowlist, PrincipalRole, ToolAccessDecision, ToolAccessRequest,
    ToolGrant, evaluate_tool_access,
};
use solen_core::ports::{
    BoxFuture, CancelTokenPort, ChannelOutboundPort, ConversationRecord, ConversationRepo,
    InboundMessage, LlmMessage, LlmProviderPort, LlmResponse, LlmStreamSink, MemoryRepo,
    OutboundMessage, StoredMessage, ToolCallContext, ToolRegistryPort,
};
use solen_core::redaction::redact_text_shape;
use tokio::sync::{Notify, Semaphore, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::context::{assemble_context, extract_query_text, maybe_compact_summary};
use crate::guard::{IngressDecision, IngressGuard};
use crate::pacing::{
    ConversationMute, MentionKind, PacingDecision, ReplyPacingDefaults, ReplyPacingState,
};
use crate::{DEFAULT_MAX_TOOL_ROUNDS, HARD_MAX_TOOL_ROUNDS};

/// Default hard byte ceiling for a single tool invocation output (`24 KiB`).
const DEFAULT_MAX_TOOL_OUTPUT_BYTES: usize = 24 * 1024;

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
    inbound: InboundMessage,
    role: PrincipalRole,
    direct_allowlisted: bool,
    allowed_tools: Vec<String>,
    sink: Option<Arc<dyn LlmStreamSink>>,
    turn_cancel: CancellationToken,
    reply_tx: oneshot::Sender<Result<TurnOutcome, SolenError>>,
}

impl TurnWork {
    const fn is_high_priority(&self) -> bool {
        self.inbound.mentions_bot || matches!(self.inbound.visibility, ChatVisibility::Direct)
    }
}

struct MailboxInner {
    queue: VecDeque<TurnWork>,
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
        if guard.queue.len() >= self.capacity {
            if work.is_high_priority() {
                if let Some(pos) = guard.queue.iter().position(|item| !item.is_high_priority())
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

    fn is_idle(&self) -> bool {
        self.inner
            .lock()
            .is_ok_and(|g| !g.inflight && g.queue.is_empty())
    }

    fn close(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.closed = true;
        }
        self.notify.notify_waiters();
    }

    fn drain_as_cancelled(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.closed = true;
            while let Some(item) = guard.queue.pop_front() {
                drop(item.reply_tx.send(Ok(TurnOutcome::Cancelled)));
            }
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

struct EngineCancelAdapter {
    token: CancellationToken,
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
}

struct ActorSharedContext {
    settings: EngineSettings,
    pacing: ReplyPacingDefaults,
    ports: Arc<EnginePorts>,
    semaphore: Arc<Semaphore>,
    root_cancel: CancellationToken,
    trace_seq: Arc<AtomicU64>,
    background_tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

/// Supervises per-conversation Tokio actors with bounded mailboxes, backpressure, idle eviction,
/// and deterministic shutdown.
pub struct ConversationSupervisor {
    guard: Arc<IngressGuard>,
    shared: Arc<ActorSharedContext>,
    actors: Mutex<BTreeMap<ConversationKey, ActorSlot>>,
    counters: Arc<BackpressureCounters>,
    accepting: AtomicBool,
    reaper_cancel: CancellationToken,
    reaper_task: Mutex<Option<JoinHandle<()>>>,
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
        let semaphore = guard.inflight_semaphore();
        let root_cancel = CancellationToken::new();
        let reaper_cancel = root_cancel.child_token();
        let shared = Arc::new(ActorSharedContext {
            settings,
            pacing,
            ports,
            semaphore,
            root_cancel,
            trace_seq: Arc::new(AtomicU64::new(1)),
            background_tasks: Arc::new(Mutex::new(Vec::new())),
        });
        Self {
            guard,
            shared,
            actors: Mutex::new(BTreeMap::new()),
            counters: Arc::new(BackpressureCounters::default()),
            accepting: AtomicBool::new(true),
            reaper_cancel,
            reaper_task: Mutex::new(None),
        }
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
        if !self.accepting.load(Ordering::Acquire) {
            return Err(SolenError::Cancelled {
                component: "engine",
            });
        }
        let now_unix = read_now_unix(&*self.shared.ports.time_source);
        let decision = self.guard.check(&inbound, now_unix).await?;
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
            } => (role, direct_allowlisted, allowed_tools),
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        let child_cancel = match turn_cancel {
            Some(caller_token) => link_cancellation(&self.shared.root_cancel, caller_token),
            None => self.shared.root_cancel.child_token(),
        };
        let work = TurnWork {
            inbound: inbound.clone(),
            role,
            direct_allowlisted,
            allowed_tools,
            sink,
            turn_cancel: child_cancel,
            reply_tx,
        };

        if let Err(returned) = self.enqueue_on_actor(&inbound.conversation_key, now_unix, work) {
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

    /// Deterministically drains all active turns within `grace`, cancels stragglers, and joins all
    /// actor, idle-reaper, and background compaction tasks (zero leaked tasks).
    pub async fn shutdown(&self, grace: Duration) {
        self.reaper_cancel.cancel();
        let reaper_handle = self
            .reaper_task
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(handle) = reaper_handle {
            drop(handle.await);
        }

        // Flip `accepting` under `actors` lock so no concurrent `submit()` can spawn an orphan
        // actor after the map is drained.
        let slots: Vec<ActorSlot> = if let Ok(mut guard) = self.actors.lock() {
            self.accepting.store(false, Ordering::Release);
            std::mem::take(&mut *guard).into_values().collect()
        } else {
            self.accepting.store(false, Ordering::Release);
            Vec::new()
        };
        for slot in &slots {
            slot.mailbox.close();
        }

        let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(slots.len());
        let mut mailboxes: Vec<Arc<BoundedMailbox>> = Vec::with_capacity(slots.len());
        for slot in slots {
            mailboxes.push(slot.mailbox);
            handles.push(slot.handle);
        }

        let drain_all = async {
            for handle in &mut handles {
                drop(handle.await);
            }
        };

        if tokio::time::timeout(grace, drain_all).await.is_err() {
            self.shared.root_cancel.cancel();
            for mb in &mailboxes {
                mb.drain_as_cancelled();
            }
            for handle in handles {
                drop(handle.await);
            }
        }

        // Join background async summary compaction tasks.
        let bg_handles: Vec<JoinHandle<()>> = match self.shared.background_tasks.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(_) => Vec::new(),
        };
        for handle in bg_handles {
            if tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .is_err()
            {
                // Cancellation already propagated via root_cancel.
            }
        }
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
        let result = mailbox.enqueue(work);
        guard.insert(
            key.clone(),
            ActorSlot {
                mailbox,
                last_active_unix,
                cancel,
                handle,
            },
        );
        result
    }
}

fn link_cancellation(root: &CancellationToken, caller: CancellationToken) -> CancellationToken {
    let linked = root.child_token();
    let linked_clone = linked.clone();
    tokio::spawn(async move {
        tokio::select! {
            () = caller.cancelled() => linked_clone.cancel(),
            () = linked_clone.cancelled() => {}
        }
    });
    linked
}

fn spawn_conversation_actor(
    mailbox: Arc<BoundedMailbox>,
    last_active_unix: Arc<AtomicI64>,
    actor_cancel: CancellationToken,
    shared: Arc<ActorSharedContext>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut pacing_state = ReplyPacingState::default();
        while let Some(work) = mailbox.pop().await {
            let now_unix = read_now_unix(&*shared.ports.time_source);
            last_active_unix.store(now_unix, Ordering::Release);

            let outcome = if actor_cancel.is_cancelled() || work.turn_cancel.is_cancelled() {
                Ok(TurnOutcome::Cancelled)
            } else {
                execute_turn(&shared, &mut pacing_state, &work).await
            };

            let end_unix = read_now_unix(&*shared.ports.time_source);
            last_active_unix.store(end_unix, Ordering::Release);
            mailbox.finish_inflight();
            drop(work.reply_tx.send(outcome));
        }
    })
}

async fn execute_turn(
    shared: &ActorSharedContext,
    pacing_state: &mut ReplyPacingState,
    work: &TurnWork,
) -> Result<TurnOutcome, SolenError> {
    let now_unix = read_now_unix(&*shared.ports.time_source);
    let existing_conv = shared
        .ports
        .conversations
        .get(&work.inbound.conversation_key)
        .await?;

    let mute = if existing_conv.as_ref().is_some_and(|c| c.muted) {
        ConversationMute::Muted
    } else {
        ConversationMute::Active
    };
    let mention = if work.inbound.mentions_bot {
        MentionKind::Addressed
    } else {
        MentionKind::Ambient
    };
    let pacing_decision = pacing_state.evaluate(
        shared.pacing,
        work.inbound.visibility,
        mention,
        mute,
        now_unix,
    );
    if pacing_decision != PacingDecision::Reply {
        return Ok(TurnOutcome::Suppressed(pacing_decision));
    }

    let permit = tokio::select! {
        biased;
        () = work.turn_cancel.cancelled() => return Ok(TurnOutcome::Cancelled),
        acquired = Arc::clone(&shared.semaphore).acquire_owned() => {
            match acquired {
                Ok(p) => p,
                Err(_closed) => return Ok(TurnOutcome::Cancelled),
            }
        }
    };

    let direct_allowlist = if work.direct_allowlisted {
        DirectAllowlist::Allowlisted
    } else {
        DirectAllowlist::NotAllowlisted
    };
    let visible_tools = shared.ports.tools.as_ref().map_or_else(Vec::new, |reg| {
        reg.list_for_scope(&work.inbound.conversation_key, work.role)
            .into_iter()
            .filter(|spec| {
                let grant = if work.allowed_tools.iter().any(|t| t == spec.name.as_str()) {
                    ToolGrant::ExplicitlyAllowed
                } else {
                    ToolGrant::NotGranted
                };
                evaluate_tool_access(&ToolAccessRequest {
                    conversation_key: &work.inbound.conversation_key,
                    role: work.role,
                    chat_visibility: work.inbound.visibility,
                    direct_allowlist,
                    tool_mutability: spec.mutability,
                    tool_grant: grant,
                }) == ToolAccessDecision::Allow
            })
            .collect()
    });
    let assembled = assemble_context(
        &shared.settings,
        existing_conv.as_ref(),
        &work.inbound,
        visible_tools,
        &*shared.ports.conversations,
        &*shared.ports.memory,
    )
    .await?;

    let cancel_adapter = EngineCancelAdapter {
        token: work.turn_cancel.clone(),
    };
    let llm_result = run_llm_and_tool_loop(
        shared,
        work,
        assembled.request,
        work.sink.as_deref(),
        &cancel_adapter,
    )
    .await;
    drop(permit);

    finalize_turn(
        shared,
        existing_conv.as_ref(),
        &work.inbound,
        assembled.summary_covered_until_id,
        llm_result,
    )
    .await
}

async fn finalize_turn(
    shared: &ActorSharedContext,
    existing_conv: Option<&ConversationRecord>,
    inbound: &InboundMessage,
    summary_covered_until_id: i64,
    llm_result: Result<LlmResponse, SolenError>,
) -> Result<TurnOutcome, SolenError> {
    match llm_result {
        Ok(response) => {
            let reply_text = response.text;
            let outbound_id = deliver_outbound(shared, inbound, &reply_text).await?;
            persist_completed_turn(
                shared,
                existing_conv,
                inbound,
                &reply_text,
                outbound_id.clone(),
            )
            .await?;
            maybe_spawn_summary_compaction(
                shared,
                inbound.conversation_key.clone(),
                summary_covered_until_id,
            );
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
            drop(deliver_outbound(shared, inbound, &safe_message).await);
            Ok(TurnOutcome::RepliedSafeError {
                safe_message,
                trace_id,
            })
        }
    }
}

async fn run_llm_and_tool_loop(
    shared: &ActorSharedContext,
    work: &TurnWork,
    mut request: solen_core::ports::LlmRequest,
    sink: Option<&dyn LlmStreamSink>,
    cancel: &dyn CancelTokenPort,
) -> Result<LlmResponse, SolenError> {
    let max_rounds = usize::from(DEFAULT_MAX_TOOL_ROUNDS.min(HARD_MAX_TOOL_ROUNDS));
    for _round in 0..=max_rounds {
        let response = shared
            .ports
            .llm
            .complete_stream(&request, sink, Some(cancel))
            .await?;
        if response.tool_calls.is_empty() {
            return Ok(response);
        }
        let Some(registry) = shared.ports.tools.as_ref() else {
            return Ok(response);
        };
        let available = registry.list_for_scope(&work.inbound.conversation_key, work.role);
        for call in &response.tool_calls {
            let spec = available.iter().find(|s| s.name.as_str() == call.tool_name);
            let mutability = spec.map_or(solen_core::policy::ToolMutability::Mutating, |s| {
                s.mutability
            });
            // Fail-Closed: tools require explicit membership in `work.allowed_tools`;
            // an empty list (`[]`) never grants implicit access.
            let grant = if spec.is_some() && work.allowed_tools.iter().any(|t| t == &call.tool_name)
            {
                ToolGrant::ExplicitlyAllowed
            } else {
                ToolGrant::NotGranted
            };
            let direct_allowlist = if work.direct_allowlisted {
                DirectAllowlist::Allowlisted
            } else {
                DirectAllowlist::NotAllowlisted
            };
            let decision = evaluate_tool_access(&ToolAccessRequest {
                conversation_key: &work.inbound.conversation_key,
                role: work.role,
                chat_visibility: work.inbound.visibility,
                direct_allowlist,
                tool_mutability: mutability,
                tool_grant: grant,
            });
            let tool_text = match decision {
                ToolAccessDecision::Allow => {
                    let ctx = ToolCallContext {
                        conversation_key: work.inbound.conversation_key.clone(),
                        caller_role: work.role,
                        max_output_bytes: DEFAULT_MAX_TOOL_OUTPUT_BYTES,
                    };
                    let output = registry
                        .invoke(&ctx, &call.tool_name, call.arguments.clone())
                        .await?;
                    output.content
                }
                ToolAccessDecision::Deny(_) => {
                    "Tool invocation denied by access policy.".to_owned()
                }
            };
            request.messages.push(LlmMessage {
                role: "tool".to_owned(),
                blocks: vec![ContentBlock::Text { text: tool_text }],
            });
        }
    }
    Err(SolenError::Permanent {
        component: "engine",
        detail: "exceeded bounded tool loop round ceiling".to_owned(),
    })
}

async fn deliver_outbound(
    shared: &ActorSharedContext,
    inbound: &InboundMessage,
    reply_text: &str,
) -> Result<Option<String>, SolenError> {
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
    outbound_port.send(&outbound).await
}

async fn persist_completed_turn(
    shared: &ActorSharedContext,
    existing: Option<&ConversationRecord>,
    inbound: &InboundMessage,
    reply_text: &str,
    outbound_msg_id: Option<String>,
) -> Result<(), SolenError> {
    let commit_unix = read_now_unix(&*shared.ports.time_source);
    let record = match existing {
        Some(prev) => ConversationRecord {
            last_active_unix: commit_unix,
            ..prev.clone()
        },
        None => ConversationRecord {
            conversation_key: inbound.conversation_key.clone(),
            channel_kind: inbound.channel,
            title_masked: redact_text_shape(inbound.conversation_key.as_str()),
            persona_id: None,
            model_override: None,
            muted: false,
            last_active_unix: commit_unix,
        },
    };
    shared.ports.conversations.upsert(&record).await?;

    let user_content = extract_query_text(&inbound.blocks);
    let user_msg = StoredMessage {
        id: 0,
        conversation_key: inbound.conversation_key.clone(),
        platform_msg_id: inbound.platform_msg_id.clone(),
        sender_id: inbound.sender_id.clone(),
        sender_name: inbound.sender_name.clone(),
        role: "user".to_owned(),
        content: user_content,
        is_self: false,
        created_unix: commit_unix,
    };
    let _user_row_id = shared.ports.conversations.append_message(&user_msg).await?;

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

fn maybe_spawn_summary_compaction(
    shared: &ActorSharedContext,
    key: ConversationKey,
    covered_until_id: i64,
) {
    let trigger = shared.settings.summary_trigger_messages;
    if trigger == 0 || shared.root_cancel.is_cancelled() {
        return;
    }
    let conv_repo = Arc::clone(&shared.ports.conversations);
    let memory_repo = Arc::clone(&shared.ports.memory);
    let llm = Arc::clone(&shared.ports.llm);
    let updated_unix = read_now_unix(&*shared.ports.time_source);
    let handle = tokio::spawn(async move {
        maybe_compact_summary(
            key,
            covered_until_id,
            trigger,
            updated_unix,
            conv_repo,
            memory_repo,
            llm,
        )
        .await;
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

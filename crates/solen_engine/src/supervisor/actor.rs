//! Conversation actor mailbox, batch execution, pacing helpers, and supervision wrapper.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_logging::Instrument as _;
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::{ConversationPacingOverride, MIN_GROUP_INTERJECTION_COOLDOWN_SECS};
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::policy::ChatVisibility;
use solen_core::ports::{ConversationRecord, DeliveryStatus, InboundMessage};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::turns::execute_batch_turn;
use super::{
    ActorSharedContext, ActorSlot, BackpressureCounters, ConversationSupervisor, TurnOutcome,
    TurnWork,
};
use crate::pacing::{ReplyPacingDefaults, ReplyPacingState};

pub(super) struct MailboxInner {
    pub(super) queue: VecDeque<TurnWork>,
    pub(super) reserved: usize,
    pub(super) closed: bool,
    pub(super) inflight: bool,
    last_active: Duration,
    followup_until: Duration,
}

pub(super) struct BoundedMailbox {
    pub(super) capacity: usize,
    pub(super) inner: Mutex<MailboxInner>,
    pub(super) notify: Notify,
    counters: Arc<BackpressureCounters>,
}

impl BoundedMailbox {
    fn new(capacity: usize, counters: Arc<BackpressureCounters>, now: Duration) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Mutex::new(MailboxInner {
                queue: VecDeque::new(),
                reserved: 0,
                closed: false,
                inflight: false,
                last_active: now,
                followup_until: Duration::ZERO,
            }),
            notify: Notify::new(),
            counters,
        }
    }

    pub(super) fn enqueue(&self, work: TurnWork) -> Result<(), Box<TurnWork>> {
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

    fn finish_inflight(&self, now: Duration) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.last_active = now;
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

    pub(super) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    pub(super) fn is_idle_for(&self, now: Duration, threshold: Duration) -> bool {
        self.inner.lock().is_ok_and(|g| {
            !g.inflight
                && g.queue.is_empty()
                && g.reserved == 0
                && now >= g.followup_until
                && now.saturating_sub(g.last_active) >= threshold
        })
    }

    pub(super) fn close(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.closed = true;
        }
        self.notify.notify_waiters();
    }

    pub(super) fn is_closed(&self) -> bool {
        self.inner.lock().is_ok_and(|guard| guard.closed)
    }

    // Actor death path: atomically clear inflight, close the mailbox, and fail every queued turn
    // with an explicit internal error so no caller waits forever on a dead actor.
    fn fail_pending_and_close(&self, detail: &'static str) {
        let drained: Vec<TurnWork> = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            guard.closed = true;
            guard.inflight = false;
            guard.queue.drain(..).collect()
        };
        self.notify.notify_waiters();
        for item in drained {
            drop(item.reply_tx.send(Err(SolenError::Internal {
                component: "engine",
                detail: detail.to_owned(),
            })));
        }
    }
}

struct ActorLivenessGuard(Arc<AtomicBool>);

impl Drop for ActorLivenessGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl ConversationSupervisor {
    /// Atomically looks up (or spawns) the actor slot and enqueues `work` while holding
    /// `self.actors`, eliminating the TOCTOU window with [`Self::reap_idle_actors`] and
    /// [`Self::shutdown`].
    ///
    /// Lock order invariant: `self.actors` -> `mailbox.inner` (never reversed).
    pub(super) fn enqueue_on_actor(
        &self,
        key: &ConversationKey,
        work: TurnWork,
    ) -> Result<(), Box<TurnWork>> {
        let Ok(mut guard) = self.actors.lock() else {
            return Err(Box::new(work));
        };
        if !self.accepting.load(Ordering::Acquire) {
            return Err(Box::new(work));
        }

        let mut work = Box::new(work);
        if let Some(existing) = guard.get(key) {
            let dead = !existing.alive.load(Ordering::Acquire)
                || existing.handle.is_finished()
                || existing.mailbox.is_closed();
            if !dead {
                match existing.mailbox.enqueue(*work) {
                    Ok(()) => return Ok(()),
                    Err(returned) => work = returned,
                }
            }
        }
        if let Some(stale) = guard.remove(key) {
            stale
                .mailbox
                .fail_pending_and_close("conversation actor terminated unexpectedly");
            settle_cooldown(&self.shared.cooldowns, key, None);
            settle_cooldown(&self.shared.notice_cooldowns, key, None);
            stale.cancel.cancel();
        }

        let slot = self.new_actor(key);
        let result = slot.mailbox.enqueue(*work);
        guard.insert(key.clone(), slot);
        result
    }

    pub(super) fn new_actor(&self, key: &ConversationKey) -> ActorSlot {
        let mailbox = Arc::new(BoundedMailbox::new(
            self.shared.settings.mailbox_capacity,
            Arc::clone(&self.counters),
            self.shared.monotonic_clock.now_monotonic(),
        ));
        let cancel = self.shared.root_cancel.child_token();
        let alive = Arc::new(AtomicBool::new(true));
        let handle = spawn_supervised_conversation_actor(
            key.clone(),
            Arc::clone(&mailbox),
            cancel.clone(),
            Arc::clone(&self.shared),
            Arc::clone(&self.actors),
            Arc::clone(&alive),
        );
        ActorSlot {
            mailbox,
            cancel,
            alive,
            handle,
        }
    }
}

fn spawn_supervised_conversation_actor(
    key: ConversationKey,
    mailbox: Arc<BoundedMailbox>,
    actor_cancel: CancellationToken,
    shared: Arc<ActorSharedContext>,
    actors: Arc<Mutex<BTreeMap<ConversationKey, ActorSlot>>>,
    alive: Arc<AtomicBool>,
) -> JoinHandle<()> {
    let actor_mailbox = Arc::clone(&mailbox);
    let actor_shared = Arc::clone(&shared);
    // Spawned actor tasks keep the caller's logging dispatch (structured capture and spans).
    let actor = tokio::spawn(
        async move {
            let _liveness = ActorLivenessGuard(alive);
            run_conversation_actor(&actor_mailbox, &actor_cancel, &actor_shared).await;
        }
        .with_current_dispatch(),
    );
    tokio::spawn(
        async move {
            let abnormal_reason = match actor.await {
                Ok(()) if mailbox.is_closed() => None,
                Ok(()) => Some("actor_exited"),
                Err(join_err) if join_err.is_panic() => Some("actor_panic"),
                Err(_join_err) => Some("actor_cancelled"),
            };
            if let Some(reason) = abnormal_reason {
                shared.actor_deaths.fetch_add(1, Ordering::AcqRel);
                aster_forge_logging::error!(
                    reason = reason,
                    "conversation actor terminated abnormally; removing slot for self-healing"
                );
                mailbox.fail_pending_and_close("conversation actor terminated unexpectedly");
                if let Ok(mut map) = actors.lock()
                    && map
                        .get(&key)
                        .is_some_and(|slot| Arc::ptr_eq(&slot.mailbox, &mailbox))
                {
                    settle_cooldown(&shared.cooldowns, &key, None);
                    settle_cooldown(&shared.notice_cooldowns, &key, None);
                    let _removed = map.remove(&key);
                }
            } else {
                mailbox.finish_inflight(shared.monotonic_clock.now_monotonic());
            }
        }
        .with_current_dispatch(),
    )
}

async fn run_conversation_actor(
    mailbox: &BoundedMailbox,
    actor_cancel: &CancellationToken,
    shared: &ActorSharedContext,
) {
    let mut pacing_state = ReplyPacingState::default();
    while let Some(head) = mailbox.pop().await {
        if actor_cancel.is_cancelled() || head.turn_cancel.is_cancelled() {
            finish_batch(
                mailbox,
                shared,
                vec![head],
                Ok(TurnOutcome::Cancelled.into()),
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
                finish_batch(mailbox, shared, vec![head], Err(err.into())).await;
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
                mailbox,
                head,
                effective_pacing.group_debounce_ms,
                effective_pacing.group_debounce_max_messages,
                actor_cancel,
            )
            .await
        } else {
            (vec![head], false)
        };

        let outcome = if cancelled || actor_cancel.is_cancelled() {
            Ok(TurnOutcome::Cancelled.into())
        } else {
            match filter_platform_replays(shared, &mut batch).await {
                Ok(()) => {
                    resolve_trusted_quotes(shared, &mut batch).await;
                    execute_batch_turn(shared, &mut pacing_state, &mut batch).await
                }
                Err(err) => Err(err.into()),
            }
        };
        // Even an exhausted window blocks interjection rolls until the original expiry.
        if let Ok(mut inner) = mailbox.inner.lock() {
            inner.followup_until =
                pacing_state.followup_until(shared.settings.group_followup_window_secs);
        }
        finish_batch(mailbox, shared, batch, outcome).await;
    }
}

// Check inside the serial actor, after earlier turns commit but before choosing the trigger.
// Different event keys in one burst can also refer to the same not-yet-committed platform ID.
async fn filter_platform_replays(
    shared: &ActorSharedContext,
    batch: &mut Vec<TurnWork>,
) -> Result<(), SolenError> {
    let mut seen = BTreeSet::new();
    let mut index = 0usize;
    while let Some(item) = batch.get(index) {
        if let Some(id) = &item.inbound.platform_msg_id
            && (!seen.insert(id.clone())
                || shared
                    .ports
                    .conversations
                    .has_platform_message(&item.inbound.conversation_key, id)
                    .await?)
        {
            let duplicate = batch.remove(index);
            duplicate.turn_cancel.cancel();
            drop(duplicate.reply_tx.send(Ok(TurnOutcome::Duplicate)));
        } else {
            index = index.saturating_add(1);
        }
    }
    Ok(())
}

// Check quote ownership per item inside the serial actor after replay filtering and before
// choosing the batch trigger. Storage read errors fail closed (never treated as self-quote).
pub(super) async fn resolve_trusted_quotes(shared: &ActorSharedContext, batch: &mut [TurnWork]) {
    for item in batch {
        item.quotes_bot = false;
        if item.inbound.channel != ChannelKind::QqPrivate
            || item.inbound.visibility != ChatVisibility::Group
            || item.inbound.conversation_key.is_official()
        {
            continue;
        }
        for block in &item.inbound.blocks {
            if let ContentBlock::QuoteRef {
                quoted_message_id, ..
            } = block
                && !quoted_message_id.trim().is_empty()
            {
                match shared
                    .ports
                    .conversations
                    .is_self_platform_message(&item.inbound.conversation_key, quoted_message_id)
                    .await
                {
                    Ok(true) => {
                        item.quotes_bot = true;
                        break;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        aster_forge_logging::warn!(
                            error_kind = err.kind().as_str(),
                            "failed to verify quoted message ownership; failing closed"
                        );
                    }
                }
            }
        }
    }
}

pub(super) enum TurnFailureStage {
    TurnPrepare,
    OutboundDelivery,
    TurnCommit {
        delivery_status: DeliveryStatus,
        confirmed_ids: usize,
        confirmed_at: Option<Duration>,
    },
    LocalRejected,
}

pub(super) struct TurnFailure {
    pub(super) stage: TurnFailureStage,
    pub(super) error: SolenError,
}

impl From<SolenError> for TurnFailure {
    fn from(error: SolenError) -> Self {
        Self {
            stage: TurnFailureStage::TurnPrepare,
            error,
        }
    }
}

pub(super) struct BatchExecution {
    pub(super) outcome: TurnOutcome,
    pub(super) confirmed_ids: usize,
    pub(super) confirmed_at: Option<Duration>,
    pub(super) legitimate_no_reply: bool,
}

impl From<TurnOutcome> for BatchExecution {
    fn from(outcome: TurnOutcome) -> Self {
        Self {
            outcome,
            confirmed_ids: 0,
            confirmed_at: None,
            legitimate_no_reply: false,
        }
    }
}

pub(super) type BatchResult = Result<BatchExecution, TurnFailure>;

fn report_batch(shared: &ActorSharedContext, batch_size: usize, execution: &BatchResult) {
    let trace = || format!("tr-{:06}", shared.trace_seq.fetch_add(1, Ordering::AcqRel));
    match execution {
        Err(TurnFailure {
            stage:
                TurnFailureStage::TurnCommit {
                    delivery_status,
                    confirmed_ids,
                    confirmed_at,
                },
            error,
        }) => {
            shared.turn_commit_failures.fetch_add(1, Ordering::AcqRel);
            aster_forge_logging::error!(
                stage = "turn_commit",
                delivery_status = delivery_status.as_str(),
                confirmed_ids,
                has_confirmed_delivery = confirmed_at.is_some(),
                error_kind = error.kind().as_str(),
                trace_id = %trace(),
                batch_size,
                "turn commit failed after outbound receipt"
            );
        }
        Err(failure) if !matches!(failure.error, SolenError::Cancelled { .. }) => {
            let stage = match failure.stage {
                TurnFailureStage::OutboundDelivery => {
                    shared
                        .ordinary_delivery_failures
                        .fetch_add(1, Ordering::AcqRel);
                    "outbound_delivery"
                }
                TurnFailureStage::TurnPrepare => "turn_prepare",
                TurnFailureStage::LocalRejected | TurnFailureStage::TurnCommit { .. } => return,
            };
            aster_forge_logging::warn!(
                stage,
                error_kind = failure.error.kind().as_str(),
                trace_id = %trace(),
                batch_size,
                "turn failed"
            );
        }
        Ok(BatchExecution {
            outcome: TurnOutcome::Replied { status, .. },
            confirmed_ids,
            confirmed_at,
            legitimate_no_reply: _,
        }) if !status.is_complete() => {
            aster_forge_logging::warn!(
                stage = "outbound_delivery",
                delivery_status = status.as_str(),
                confirmed_ids,
                has_confirmed_delivery = confirmed_at.is_some(),
                trace_id = %trace(),
                batch_size,
                "outbound delivery incomplete; retained confirmed prefix only"
            );
        }
        Ok(_) | Err(_) => {}
    }
}

async fn finish_batch(
    mailbox: &BoundedMailbox,
    shared: &ActorSharedContext,
    batch: Vec<TurnWork>,
    execution: BatchResult,
) {
    report_batch(shared, batch.len(), &execution);
    // A failed commit cannot undo an external send, even if storage reports cancellation.
    let cancelled = matches!(
        &execution,
        Ok(BatchExecution {
            outcome: TurnOutcome::Cancelled,
            ..
        }) | Err(TurnFailure {
            stage: TurnFailureStage::TurnPrepare | TurnFailureStage::OutboundDelivery,
            error: SolenError::Cancelled { .. }
        })
    );
    let outcome = execution
        .map(|done| done.outcome)
        .map_err(|failure| failure.error);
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
    mailbox.finish_inflight(shared.monotonic_clock.now_monotonic());
}

pub(super) fn resolve_effective_pacing(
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

pub(super) fn build_merged_inbound(batch: &[TurnWork], anchor: &TurnWork) -> InboundMessage {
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

// In-flight reservations have no expiry: generation and delivery cannot spend the cooldown.
pub(super) type Cooldowns = Mutex<BTreeMap<ConversationKey, Option<Duration>>>;

pub(super) fn reserve_cooldown(
    cooldowns: &Cooldowns,
    key: &ConversationKey,
    now: Duration,
    cooldown: u32,
) -> Option<Duration> {
    const LIMIT: usize = 4096;
    let Ok(mut deadlines) = cooldowns.lock() else {
        return None;
    };
    if deadlines
        .get(key)
        .is_some_and(|until| until.is_none_or(|end| end > now))
    {
        return None;
    }
    if deadlines.len() >= LIMIT {
        deadlines.retain(|_, until| until.is_none_or(|end| end > now));
        if deadlines.len() >= LIMIT {
            return None;
        }
    }
    deadlines.insert(key.clone(), None);
    Some(Duration::from_secs(u64::from(
        cooldown.max(MIN_GROUP_INTERJECTION_COOLDOWN_SECS),
    )))
}

pub(super) fn settle_cooldown(
    cooldowns: &Cooldowns,
    key: &ConversationKey,
    deadline: Option<Duration>,
) {
    // The serial actor owns the only pending reservation. A clear may already have removed it.
    if let Ok(mut deadlines) = cooldowns.lock()
        && let Some(slot @ None) = deadlines.get_mut(key)
    {
        if deadline.is_some() {
            *slot = deadline;
        } else {
            deadlines.remove(key);
        }
    }
}

pub(super) fn rollback_pacing(
    shared: &ActorSharedContext,
    pacing_state: &mut ReplyPacingState,
    previous: &ReplyPacingState,
    key: &ConversationKey,
    reservation: Option<Duration>,
) {
    *pacing_state = previous.clone();
    if reservation.is_some() {
        settle_cooldown(&shared.cooldowns, key, None);
    }
}

pub(super) struct PacingCheckpoint<'a> {
    pub(super) shared: &'a ActorSharedContext,
    pub(super) key: &'a ConversationKey,
    pub(super) previous: ReplyPacingState,
    pub(super) reservation: Option<Duration>,
}

impl PacingCheckpoint<'_> {
    pub(super) fn rollback(&self, pacing_state: &mut ReplyPacingState) {
        rollback_pacing(
            self.shared,
            pacing_state,
            &self.previous,
            self.key,
            self.reservation,
        );
    }
}

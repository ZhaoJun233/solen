//! Conversation actor mailbox, batch execution, pacing helpers, and supervision wrapper.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_logging::Instrument as _;
use solen_core::channel::ConversationKey;
use solen_core::config::ConversationPacingOverride;
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::policy::ChatVisibility;
use solen_core::ports::{ConversationRecord, InboundMessage};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::turns::execute_batch_turn;
use super::{
    ActorSharedContext, ActorSlot, BackpressureCounters, ConversationSupervisor, TurnOutcome,
    TurnWork, read_now_unix,
};
use crate::pacing::{ReplyPacingDefaults, ReplyPacingState};

pub(super) struct MailboxInner {
    pub(super) queue: VecDeque<TurnWork>,
    pub(super) reserved: usize,
    pub(super) closed: bool,
    pub(super) inflight: bool,
}

pub(super) struct BoundedMailbox {
    pub(super) capacity: usize,
    pub(super) inner: Mutex<MailboxInner>,
    pub(super) notify: Notify,
    counters: Arc<BackpressureCounters>,
}

impl BoundedMailbox {
    pub(super) fn new(capacity: usize, counters: Arc<BackpressureCounters>) -> Self {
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

    pub(super) fn finish_inflight(&self) {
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

    pub(super) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    pub(super) fn is_idle(&self) -> bool {
        self.inner
            .lock()
            .is_ok_and(|g| !g.inflight && g.queue.is_empty() && g.reserved == 0)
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
        now_unix: i64,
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
            existing.last_active_unix.store(now_unix, Ordering::Release);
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
            stale.cancel.cancel();
        }

        let slot = self.new_actor(key, now_unix);
        let result = slot.mailbox.enqueue(*work);
        guard.insert(key.clone(), slot);
        result
    }

    pub(super) fn new_actor(&self, key: &ConversationKey, now_unix: i64) -> ActorSlot {
        let mailbox = Arc::new(BoundedMailbox::new(
            self.shared.settings.mailbox_capacity,
            Arc::clone(&self.counters),
        ));
        let last_active_unix = Arc::new(AtomicI64::new(now_unix));
        let cancel = self.shared.root_cancel.child_token();
        let alive = Arc::new(AtomicBool::new(true));
        let handle = spawn_supervised_conversation_actor(
            key.clone(),
            Arc::clone(&mailbox),
            Arc::clone(&last_active_unix),
            cancel.clone(),
            Arc::clone(&self.shared),
            Arc::clone(&self.actors),
            Arc::clone(&alive),
        );
        ActorSlot {
            mailbox,
            last_active_unix,
            cancel,
            alive,
            handle,
        }
    }
}

fn spawn_supervised_conversation_actor(
    key: ConversationKey,
    mailbox: Arc<BoundedMailbox>,
    last_active_unix: Arc<AtomicI64>,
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
            run_conversation_actor(
                &actor_mailbox,
                &last_active_unix,
                &actor_cancel,
                &actor_shared,
            )
            .await;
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
                    let _removed = map.remove(&key);
                }
            } else {
                mailbox.finish_inflight();
            }
        }
        .with_current_dispatch(),
    )
}

async fn run_conversation_actor(
    mailbox: &BoundedMailbox,
    last_active_unix: &AtomicI64,
    actor_cancel: &CancellationToken,
    shared: &ActorSharedContext,
) {
    let mut pacing_state = ReplyPacingState::default();
    while let Some(head) = mailbox.pop().await {
        let now_unix = read_now_unix(&*shared.ports.time_source);
        last_active_unix.store(now_unix, Ordering::Release);

        if actor_cancel.is_cancelled() || head.turn_cancel.is_cancelled() {
            finish_batch(
                mailbox,
                last_active_unix,
                shared,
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
                finish_batch(mailbox, last_active_unix, shared, vec![head], &Err(err)).await;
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
            Ok(TurnOutcome::Cancelled)
        } else {
            batch = filter_platform_replays(shared, batch).await;
            execute_batch_turn(shared, &mut pacing_state, &mut batch).await
        };
        finish_batch(mailbox, last_active_unix, shared, batch, &outcome).await;
    }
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

pub(super) async fn finish_batch(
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

pub(super) fn reserve_interjection(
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

pub(super) fn release_interjection(shared: &ActorSharedContext, key: &ConversationKey, until: i64) {
    if let Ok(mut deadlines) = shared.cooldowns.lock()
        && deadlines.get(key).copied() == Some(until)
    {
        deadlines.remove(key);
    }
}

pub(super) fn rollback_pacing(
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

pub(super) struct PacingCheckpoint<'a> {
    pub(super) shared: &'a ActorSharedContext,
    pub(super) key: &'a ConversationKey,
    pub(super) previous: ReplyPacingState,
    pub(super) reserved_until: Option<i64>,
}

impl PacingCheckpoint<'_> {
    pub(super) fn rollback(&self, pacing_state: &mut ReplyPacingState) {
        rollback_pacing(
            self.shared,
            pacing_state,
            &self.previous,
            self.key,
            self.reserved_until,
        );
    }
}

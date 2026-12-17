//! A reservation counts against capacity but cannot authorize delivery until fresh commit.
use super::{QqOfficialChannel, denied};
use solen_core::{
    error::SolenError,
    ports::{AdmissionCommitHook, CancelTokenPort},
};
use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

const MAX_TRACKED_TRIGGERS: usize = 4096;
#[derive(PartialOrd, Ord, PartialEq, Eq, Clone)]
enum PassiveDirection {
    Reply,
}
#[derive(PartialOrd, Ord, PartialEq, Eq, Clone)]
pub(super) struct TriggerAuthKey {
    app_id: String,
    conversation_key: String,
    direction: PassiveDirection,
    pub msg_id: String,
}
impl QqOfficialChannel {
    pub(super) fn key(&self, conversation: &str, id: &str) -> TriggerAuthKey {
        TriggerAuthKey {
            app_id: self.app.clone(),
            conversation_key: conversation.into(),
            direction: PassiveDirection::Reply,
            msg_id: id.into(),
        }
    }
}
#[derive(Default)]
pub(super) struct TrackerTables {
    slots: BTreeMap<TriggerAuthKey, Arc<PassiveTriggerSlot>>,
    pending: usize,
    revoked: BTreeMap<String, i64>,
    // Overflow must not evict a live tombstone and reopen an older trigger.
    overflow: Option<i64>,
    hydrated: bool,
}
/// Outbound request future parked in a slot so revocation can drop it synchronously.
pub(super) type InFlightSend =
    Pin<Box<dyn Future<Output = Result<reqwest::Response, reqwest::Error>> + Send>>;
#[derive(Default)]
struct InFlightSlot {
    // Once set, no further request future may be installed or polled for this trigger.
    revoked: bool,
    next_id: u64,
    // `polls` counts inner polls; `dispatched` flips once the first poll (which only starts
    // connection establishment on a fresh pinned client) has been followed by another pending
    // poll, meaning the request may already sit in the background connection task's queue.
    send: Option<(u64, InFlightSend, u8, bool)>,
}
#[derive(Default, Clone)]
pub(super) struct PassiveSeqTracker(Arc<Mutex<TrackerTables>>);
pub(super) struct PassiveTriggerSlot {
    deadline: i64,
    // Cancellation token wakes in-flight connects/writes the moment the slot is revoked.
    revoked: CancellationToken,
    pub send: AsyncMutex<TriggerSendState>,
    inflight: Mutex<InFlightSlot>,
}
pub(super) struct TriggerSendState {
    max: u8,
    used: u8,
}
impl TriggerSendState {
    pub fn remaining(&self) -> Result<u8, SolenError> {
        self.max
            .checked_sub(self.used)
            .filter(|n| *n > 0)
            .ok_or_else(|| denied("trigger_exhausted"))
    }
    pub fn issue(&mut self) -> Result<u8, SolenError> {
        self.remaining()?;
        self.used = self
            .used
            .checked_add(1)
            .ok_or_else(|| denied("trigger_exhausted"))?;
        Ok(self.used)
    }
    pub fn exhaust(&mut self) {
        self.used = self.max;
    }
}
impl PassiveTriggerSlot {
    pub fn check(&self, now: i64, cancel: Option<&dyn CancelTokenPort>) -> Result<(), SolenError> {
        if cancel.is_some_and(CancelTokenPort::is_cancelled) {
            return Err(super::stopped());
        }
        if self.revoked.is_cancelled() || now >= self.deadline {
            // A denying gate observation is authoritative over any queued write: retire the
            // slot so the connection task sees a canceled response callback before writing.
            drop(self.retire());
            return Err(denied("trigger_inactive"));
        }
        Ok(())
    }
    pub fn revoked_token(&self) -> &CancellationToken {
        &self.revoked
    }
    pub(super) fn deadline(&self) -> i64 {
        self.deadline
    }
    fn inflight(&self) -> MutexGuard<'_, InFlightSlot> {
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    // The parked future stays reachable from the slot; revocation replaces it with None before
    // the response callback can be polled by the connection task.
    pub(super) fn install_send(&self, future: InFlightSend) -> Option<u64> {
        let mut state = self.inflight();
        if state.revoked || self.revoked.is_cancelled() {
            drop(state);
            drop(future);
            return None;
        }
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        let previous = state.send.replace((id, future, 0, false));
        drop(state);
        drop(previous);
        Some(id)
    }
    // Holds the slot lock across the inner poll so revocation cannot interleave between the
    // authorization check and the poll that may hand the request to the connection task.
    pub(super) fn poll_send(
        &self,
        id: u64,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<reqwest::Response, reqwest::Error>>> {
        let mut state = self.inflight();
        if state.revoked {
            return Poll::Ready(None);
        }
        let outcome = {
            let Some((registered, future, polls, dispatched)) = state.send.as_mut() else {
                return Poll::Ready(None);
            };
            if *registered != id {
                return Poll::Ready(None);
            }
            *polls = polls.saturating_add(1);
            let outcome = future.as_mut().poll(cx);
            if outcome.is_pending() && *polls > 1 {
                *dispatched = true;
            }
            outcome
        };
        match outcome {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                state.send = None;
                Poll::Ready(Some(result))
            }
        }
    }
    pub(super) fn clear_send(&self, id: u64) {
        let mut state = self.inflight();
        if state
            .send
            .as_ref()
            .is_some_and(|(registered, _, _, _)| *registered == id)
        {
            let removed = state.send.take();
            drop(state);
            drop(removed.map(|(_, future, _, _)| future));
        }
    }
    // Deadline watcher: drop a parked future before the connection task can poll it.
    pub(super) fn expire_send(&self, id: u64) {
        self.clear_send(id);
    }
    // Cancels waiters and, once the request was handed to the connection task, drops the parked
    // future so hyper sees a canceled response callback before it can write the first byte.
    fn retire(&self) -> Option<InFlightSend> {
        self.revoked.cancel();
        let mut state = self.inflight();
        state.revoked = true;
        let dispatched = state.send.as_ref().is_some_and(|(_, _, _, d)| *d);
        let removed = if dispatched { state.send.take() } else { None };
        drop(state);
        removed.map(|(_, future, _, _)| future)
    }
}
struct Reservation {
    tracker: PassiveSeqTracker,
    key: TriggerAuthKey,
    event: i64,
    deadline: i64,
    max: u8,
    settled: AtomicBool,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.settled.load(Ordering::Acquire) {
            let mut t = self.tracker.tables();
            t.pending = t.pending.saturating_sub(1);
        }
    }
}
impl AdmissionCommitHook for Reservation {
    fn on_admitted(&self) {
        let mut t = self.tracker.tables();
        if self.settled.swap(true, Ordering::AcqRel) {
            return;
        }
        t.pending = t.pending.saturating_sub(1);
        if !t.blocked(&self.key, self.event) {
            t.slots.entry(self.key.clone()).or_insert_with(|| {
                Arc::new(PassiveTriggerSlot {
                    deadline: self.deadline,
                    revoked: CancellationToken::new(),
                    send: AsyncMutex::new(TriggerSendState {
                        max: self.max,
                        used: 0,
                    }),
                    inflight: Mutex::default(),
                })
            });
        }
    }
}
impl TrackerTables {
    fn blocked(&self, key: &TriggerAuthKey, event: i64) -> bool {
        self.revoked
            .get(&key.conversation_key)
            .is_some_and(|ts| event <= *ts)
            || self.overflow.is_some_and(|ts| event <= ts)
    }
    fn full(&self) -> bool {
        self.pending.saturating_add(self.slots.len()) >= MAX_TRACKED_TRIGGERS
    }
    fn record_watermark(&mut self, conversation: &str, event: i64, now: i64) {
        if self.revoked.len() >= MAX_TRACKED_TRIGGERS && !self.revoked.contains_key(conversation) {
            self.revoked.retain(|_, ts| ts.saturating_add(3600) > now);
        }
        if let Some(ts) = self.revoked.get_mut(conversation) {
            *ts = (*ts).max(event);
        } else if self.revoked.len() < MAX_TRACKED_TRIGGERS {
            self.revoked.insert(conversation.into(), event);
        } else {
            self.overflow = Some(event.max(self.overflow.unwrap_or(i64::MIN)));
        }
    }
}
pub(super) enum Reserve {
    Ready(Arc<dyn AdmissionCommitHook>),
    Busy,
    Ignored,
}
impl PassiveSeqTracker {
    fn tables(&self) -> MutexGuard<'_, TrackerTables> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub fn reserve(
        &self,
        key: TriggerAuthKey,
        event: i64,
        deadline: i64,
        max: u8,
        now: i64,
    ) -> Reserve {
        let mut t = self.tables();
        if now >= deadline || t.blocked(&key, event) || t.slots.contains_key(&key) {
            return Reserve::Ignored;
        }
        if t.full() {
            t.slots
                .retain(|_, s| s.deadline > now || Arc::strong_count(s) > 1);
            if t.full() {
                return Reserve::Busy;
            }
        }
        t.pending = t.pending.saturating_add(1);
        Reserve::Ready(Arc::new(Reservation {
            tracker: self.clone(),
            key,
            event,
            deadline,
            max,
            settled: AtomicBool::new(false),
        }))
    }
    pub fn slot(&self, key: &TriggerAuthKey) -> Result<Arc<PassiveTriggerSlot>, SolenError> {
        self.tables()
            .slots
            .get(key)
            .cloned()
            .ok_or_else(|| denied("trigger_not_tracked"))
    }
    pub fn revoke_conversation(&self, conversation: &str, event: i64, now: i64) {
        let mut targets = Vec::new();
        {
            let mut t = self.tables();
            for (k, s) in &t.slots {
                if k.conversation_key == conversation {
                    s.revoked.cancel();
                    targets.push(Arc::clone(s));
                }
            }
            t.record_watermark(conversation, event, now);
        }
        let mut dropped = Vec::new();
        for slot in targets {
            if let Some(future) = slot.retire() {
                dropped.push(future);
            }
        }
        drop(dropped);
    }
    pub fn hydrated(&self) -> bool {
        self.tables().hydrated
    }
    /// Merges persisted watermarks once; rows older than the passive window cannot authorize again.
    pub fn merge_persisted(&self, rows: Vec<(String, i64)>, now: i64) {
        let mut t = self.tables();
        for (conversation, event) in rows {
            if event.saturating_add(3600) > now {
                t.record_watermark(&conversation, event, now);
            }
        }
        t.hydrated = true;
    }
}

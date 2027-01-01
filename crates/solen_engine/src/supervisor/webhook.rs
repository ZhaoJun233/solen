//! Webhook admission owns a non-evicting slot until the durable decision is resolved.
use super::{
    ActorSharedContext, BoundedMailbox, ConversationSupervisor, EngineCancelAdapter,
    IngressDecision, PolicySnapshot, TurnWork, policy_snapshot_current,
    policy_snapshot_current_parts, read_now_unix,
};
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::ports::{
    BoxFuture, ConversationRecord, ConversationRepo, DedupStatus, DeferredEnrichment,
    EnrichmentPolicyPort, EnrichmentRequest, InboundAdmissionOutcome as Outcome,
    InboundEnrichmentPort, VisionCapability, WebhookAdmissionRequest,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, atomic::Ordering};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio_util::sync::CancellationToken;

const TURN_BYTES: u32 = 8_388_608;
type Enricher = (Arc<dyn InboundEnrichmentPort>, Duration);
pub(super) struct EnrichmentRegistry {
    ports: Mutex<BTreeMap<ChannelKind, Enricher>>,
    pending: Arc<Semaphore>,
    media: Arc<Semaphore>,
}
impl Default for EnrichmentRegistry {
    fn default() -> Self {
        Self {
            ports: Mutex::default(),
            pending: Arc::new(Semaphore::new(256)),
            media: Arc::new(Semaphore::new(16_777_216)),
        }
    }
}
pub(super) struct WebhookWork {
    pub(super) keys: Vec<String>,
    spec: Option<DeferredEnrichment>,
    _pending: Option<OwnedSemaphorePermit>,
}
enum ReserveError {
    Full,
    Closed,
}
struct MailboxReservationGuard {
    mailbox: Arc<BoundedMailbox>,
    pending: bool,
}
impl Drop for MailboxReservationGuard {
    fn drop(&mut self) {
        if self.pending
            && let Ok(mut inner) = self.mailbox.inner.lock()
        {
            inner.reserved = inner.reserved.saturating_sub(1);
        }
    }
}
impl BoundedMailbox {
    fn reserve_non_evicting(self: &Arc<Self>) -> Result<MailboxReservationGuard, ReserveError> {
        let mut inner = self.inner.lock().map_err(|_err| ReserveError::Closed)?;
        if inner.closed {
            return Err(ReserveError::Closed);
        }
        if inner.queue.len().saturating_add(inner.reserved) >= self.capacity {
            return Err(ReserveError::Full);
        }
        inner.reserved = inner.reserved.saturating_add(1);
        Ok(MailboxReservationGuard {
            mailbox: self.clone(),
            pending: true,
        })
    }
}
impl MailboxReservationGuard {
    fn commit_reserved(mut self, work: TurnWork, commit: impl FnOnce()) -> bool {
        let Ok(mut inner) = self.mailbox.inner.lock() else {
            return false;
        };
        if inner.closed {
            return false;
        }
        commit();
        inner.reserved = inner.reserved.saturating_sub(1);
        self.pending = false;
        inner.queue.push_back(work);
        drop(inner);
        self.mailbox.notify.notify_one();
        true
    }
}
impl ConversationSupervisor {
    pub(crate) fn register_enricher(
        &self,
        port: Arc<dyn InboundEnrichmentPort>,
        timeout: Duration,
    ) {
        if let Ok(mut ports) = self.shared.enrichment.ports.lock() {
            ports.insert(
                port.channel_kind(),
                (
                    port,
                    timeout.clamp(Duration::from_millis(200), Duration::from_secs(15)),
                ),
            );
        }
    }
    fn reserve_webhook(
        &self,
        key: &ConversationKey,
    ) -> Result<MailboxReservationGuard, ReserveError> {
        let mut actors = self.actors.lock().map_err(|_err| ReserveError::Closed)?;
        if let Some(slot) = actors.get(key) {
            match slot.mailbox.reserve_non_evicting() {
                Err(ReserveError::Closed) => {}
                result => return result,
            }
        }
        let slot = self.new_actor(key);
        let reservation = slot.mailbox.reserve_non_evicting()?;
        actors.insert(key.clone(), slot);
        Ok(reservation)
    }
    /// A successful ACK covers persistent dedup and volatile queue admission, not crash recovery.
    /// # Errors
    /// Propagates access and transaction failures to the adapter for retry.
    pub async fn admit_webhook(
        self: &Arc<Self>,
        mut request: WebhookAdmissionRequest,
    ) -> Result<Outcome, SolenError> {
        let admission = self.admissions.clone().read_owned().await;
        if !self.accepting.load(Ordering::Acquire) || self.shared.admission_cancel.is_cancelled() {
            return Ok(Outcome::Closing);
        }
        let msg = &request.message;
        let admission_cancel = self.shared.admission_cancel.clone();
        let access = match self
            .guard
            .authorize_cancellable(msg, &admission_cancel)
            .await
        {
            Err(SolenError::Cancelled { .. }) => return Ok(Outcome::Closing),
            Err(SolenError::PolicyDenied { reason, .. }) => return Ok(Outcome::Ignored { reason }),
            other => other?,
        };
        if admission_cancel.is_cancelled() {
            return Ok(Outcome::Closing);
        }
        if msg.blocks.iter().any(|b| {
            matches!(
                b,
                ContentBlock::Image { .. } | ContentBlock::ImageRef { .. }
            )
        }) || request.enrichment.as_ref().is_some_and(|e| {
            e.channel != msg.channel
                || e.conversation_key != msg.conversation_key
                || msg.platform_msg_id.as_ref() != Some(&e.platform_msg_id)
                || e.image_locators.len() > 8
                || e.image_locators.iter().fold(
                    e.platform_msg_id
                        .len()
                        .saturating_add(e.quote_message_id.as_ref().map_or(0, String::len)),
                    |n, v| n.saturating_add(v.len()),
                ) >= 1024
        }) {
            return Ok(Outcome::Ignored {
                reason: "invalid_enrichment",
            });
        }
        let now = read_now_unix(&*self.shared.ports.time_source);
        request.dedup_keys.push(msg.event_id.clone());
        request.dedup_keys.sort();
        request.dedup_keys.dedup();
        if request.dedup_keys.iter().any(|k| {
            self.guard.memory_dedup_contains(
                msg.channel,
                k,
                now,
                self.shared.settings.inbound_dedup_ttl_secs,
            )
        }) {
            return Ok(Outcome::Duplicate);
        }
        let reservation = match self.reserve_webhook(&msg.conversation_key) {
            Ok(r) => r,
            Err(ReserveError::Full) => {
                return Ok(Outcome::Busy {
                    reason: "mailbox_full",
                });
            }
            Err(ReserveError::Closed) => return Ok(Outcome::Closing),
        };
        let pending = if request.enrichment.is_some() {
            let Ok(p) = self.shared.enrichment.pending.clone().try_acquire_owned() else {
                return Ok(Outcome::Busy {
                    reason: "enrichment_queue_full",
                });
            };
            Some(p)
        } else {
            None
        };
        if !self
            .guard
            .consume_rate_limit_token(&msg.conversation_key, &msg.sender_id)
        {
            return Ok(Outcome::Busy {
                reason: "rate_limited",
            });
        }
        // No cancellation point between starting the write and handing ownership to a supervised task.
        let supervisor = self.clone();
        let task = tokio::spawn(async move {
            let _admission = admission;
            supervisor
                .commit_webhook(request, access, reservation, pending, now)
                .await
        });
        task.await.map_err(|_err| SolenError::Internal {
            component: "engine",
            detail: "webhook commit stopped".into(),
        })?
    }
    async fn commit_webhook(
        &self,
        request: WebhookAdmissionRequest,
        access: IngressDecision,
        reservation: MailboxReservationGuard,
        pending: Option<OwnedSemaphorePermit>,
        now: i64,
    ) -> Result<Outcome, SolenError> {
        let IngressDecision::Admitted {
            role,
            direct_allowlisted,
            allowed_tools,
        } = access
        else {
            return Ok(Outcome::Duplicate);
        };
        let channel = request.message.channel;
        let keys = request.dedup_keys;
        let repo = self.guard.dedup_repo();
        if repo.record_if_all_new(channel, &keys, now).await? == DedupStatus::Duplicate {
            return Ok(Outcome::Duplicate);
        }
        let work = TurnWork {
            inbound: request.message,
            role,
            direct_allowlisted,
            allowed_tools,
            quotes_bot: false,
            sink: None,
            seen_unix: now,
            turn_cancel: self.shared.root_cancel.child_token(),
            reply_tx: oneshot::channel().0,
            webhook: Some(WebhookWork {
                keys: keys.clone(),
                spec: request.enrichment,
                _pending: pending,
            }),
            enrichment: Vec::new(),
            _cancel_link: None,
        };
        if self.accepting.load(Ordering::Acquire)
            && reservation.commit_reserved(work, || {
                for key in &keys {
                    self.guard.remember_memory_dedup(channel, key, now);
                }
                if let Some(hook) = request.on_admitted {
                    hook.on_admitted();
                }
            })
        {
            return Ok(Outcome::Accepted);
        }
        repo.release_keys_if_seen(channel, &keys, now).await?;
        Ok(Outcome::Closing)
    }
}
fn omitted(reason: &str) -> ContentBlock {
    ContentBlock::Text {
        text: format!("[image omitted: {reason}]"),
    }
}
pub(super) enum EnrichmentResult {
    Complete { media: Option<OwnedSemaphorePermit> },
    PolicyStale { media: Option<OwnedSemaphorePermit> },
}

fn spec_has_operation(spec: &DeferredEnrichment) -> bool {
    spec.quote_message_id.is_some() || !spec.image_locators.is_empty()
}

// After a policy change stops enrichment, surviving items still record their dropped deferred
// sources without launching new downloads.
pub(super) fn mark_remaining_enrichment_omitted(batch: &mut [TurnWork]) {
    for item in batch {
        let Some(webhook) = item.webhook.as_mut() else {
            continue;
        };
        let Some(spec) = webhook.spec.take() else {
            continue;
        };
        if spec_has_operation(&spec) {
            item.enrichment.push(omitted("policy_changed"));
        }
    }
}

struct EnrichState<'a> {
    shared: &'a ActorSharedContext,
    vision: VisionCapability,
    remaining: usize,
    snapshot: &'a PolicySnapshot,
    conversation_key: &'a ConversationKey,
    cancel: &'a CancellationToken,
    started: tokio::time::Instant,
}

struct EnrichmentPolicy {
    ingress: Arc<crate::guard::IngressGuard>,
    conversations: Arc<dyn ConversationRepo>,
    key: ConversationKey,
    snapshot: PolicySnapshot,
    cancel: CancellationToken,
}

impl std::fmt::Debug for EnrichmentPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrichmentPolicy").finish_non_exhaustive()
    }
}

impl EnrichmentPolicyPort for EnrichmentPolicy {
    fn is_current(&self) -> BoxFuture<'_, Result<bool, SolenError>> {
        Box::pin(async move {
            policy_snapshot_current_parts(
                &self.ingress,
                &*self.conversations,
                &self.key,
                &self.snapshot,
                &self.cancel,
            )
            .await
        })
    }
}

fn enrichment_policy(state: &EnrichState<'_>) -> Arc<dyn EnrichmentPolicyPort> {
    Arc::new(EnrichmentPolicy {
        ingress: Arc::clone(&state.shared.ingress),
        conversations: Arc::clone(&state.shared.ports.conversations),
        key: state.conversation_key.clone(),
        snapshot: state.snapshot.clone(),
        cancel: state.cancel.clone(),
    })
}

async fn enrich_item(state: &mut EnrichState<'_>, item: &mut TurnWork) -> Result<bool, SolenError> {
    let has_pending = item
        .webhook
        .as_ref()
        .and_then(|webhook| webhook.spec.as_ref())
        .is_some_and(spec_has_operation);
    if !has_pending {
        return Ok(false);
    }
    if state.cancel.is_cancelled() {
        return Err(SolenError::Cancelled {
            component: "engine",
        });
    }
    if !policy_snapshot_current(
        state.shared,
        state.conversation_key,
        state.snapshot,
        state.cancel,
    )
    .await?
    {
        return Ok(true);
    }
    let Some(mut spec) = item
        .webhook
        .as_mut()
        .and_then(|webhook| webhook.spec.take())
    else {
        return Ok(false);
    };
    let mut blocks = Vec::new();
    if state.remaining == 0 && !spec.image_locators.is_empty() {
        let reason = if state.vision == VisionCapability::Supported {
            "media_budget_exhausted"
        } else {
            "model_no_vision"
        };
        blocks.extend(spec.image_locators.drain(..).map(|_| omitted(reason)));
    }
    if spec.quote_message_id.is_none() && spec.image_locators.is_empty() {
        item.enrichment.extend(blocks);
        return Ok(false);
    }
    let Some((port, timeout)) = state
        .shared
        .enrichment
        .ports
        .lock()
        .ok()
        .and_then(|ports| ports.get(&spec.channel).cloned())
    else {
        blocks.push(omitted("unavailable"));
        item.enrichment.extend(blocks);
        return Ok(false);
    };
    let req = EnrichmentRequest {
        spec,
        vision: state.vision,
        max_total_media_bytes: state.remaining,
        policy: Some(enrichment_policy(state)),
    };
    let adapter = EngineCancelAdapter {
        token: state.cancel.clone(),
    };
    let cancel = state.cancel.clone();
    let deadline = state.started.checked_add(timeout).unwrap_or(state.started);
    let result = tokio::select! {biased;
    ()=cancel.cancelled()=>return Err(SolenError::Cancelled{component:"engine"}),
    ()=tokio::time::sleep_until(deadline)=>None,
    result=port.enrich(req,Some(&adapter))=>result.ok(),};
    let Some(output) = result else {
        blocks.push(omitted("unavailable"));
        item.enrichment.extend(blocks);
        return Ok(false);
    };
    if let Some(quote @ ContentBlock::QuoteRef { .. }) = output.quote {
        blocks.push(quote);
    }
    for block in output.image_blocks {
        match block {
            ContentBlock::Image { ref image }
                if state.vision == VisionCapability::Supported
                    && image.bytes().len() <= state.remaining =>
            {
                state.remaining = state.remaining.saturating_sub(image.bytes().len());
                blocks.push(block);
            }
            ContentBlock::Text { .. } => blocks.push(block),
            ContentBlock::Image { .. }
            | ContentBlock::ImageRef { .. }
            | ContentBlock::QuoteRef { .. } => {
                blocks.push(omitted("media_budget_exhausted"));
            }
        }
    }
    item.enrichment.extend(blocks);
    Ok(false)
}

// External quote/image downloads require zero-await sync tokens from both policy repositories;
// without them drop deferred specs so the plain-text inbound continues without side effects.
fn skip_unverifiable_enrichment(batch: &mut [TurnWork]) {
    for item in batch {
        if let Some(webhook) = item.webhook.as_mut() {
            webhook.spec = None;
        }
    }
}

pub(super) async fn enrich_batch(
    shared: &ActorSharedContext,
    batch: &mut [TurnWork],
    anchor_alias: Option<&str>,
    conversation: Option<&ConversationRecord>,
    snapshot: &PolicySnapshot,
    conversation_key: &ConversationKey,
    cancel: &CancellationToken,
) -> Result<EnrichmentResult, SolenError> {
    if !snapshot.sync.verifiable() {
        skip_unverifiable_enrichment(batch);
        return Ok(EnrichmentResult::Complete { media: None });
    }
    let mut has_operation = false;
    let mut needs_media = false;
    for item in batch.iter() {
        let Some(spec) = item
            .webhook
            .as_ref()
            .and_then(|webhook| webhook.spec.as_ref())
        else {
            continue;
        };
        if spec_has_operation(spec) {
            has_operation = true;
            needs_media |= !spec.image_locators.is_empty();
        }
    }
    if !has_operation {
        return Ok(EnrichmentResult::Complete { media: None });
    }
    let explicit = anchor_alias.or_else(|| conversation.and_then(|c| c.model_override.as_deref()));
    if explicit.is_some_and(|alias| !shared.ports.llm.has_model_alias(alias)) {
        // The final policy snapshot decides rejection. Never enrich via a fallback route.
        return Ok(EnrichmentResult::Complete { media: None });
    }
    let vision = shared
        .ports
        .llm
        .supports_vision_for_alias(explicit.unwrap_or("default"));
    let media = if vision == VisionCapability::Supported && needs_media {
        shared
            .enrichment
            .media
            .clone()
            .try_acquire_many_owned(TURN_BYTES)
            .ok()
    } else {
        None
    };
    let mut state = EnrichState {
        shared,
        vision,
        remaining: media.as_ref().map_or(0, OwnedSemaphorePermit::num_permits),
        snapshot,
        conversation_key,
        cancel,
        started: tokio::time::Instant::now(),
    };
    for item in batch.iter_mut() {
        if enrich_item(&mut state, item).await? {
            return Ok(EnrichmentResult::PolicyStale { media });
        }
    }
    Ok(EnrichmentResult::Complete { media })
}

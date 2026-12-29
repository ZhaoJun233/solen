//! Turn preparation, pacing, policy-snapshot retries, and prepared-turn state flow.

use std::sync::Arc;
use std::time::Duration;

use solen_core::channel::ConversationKey;
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::policy::ChatVisibility;
use solen_core::ports::ConversationRecord;
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;

use super::actor::{
    BatchResult, PacingCheckpoint, build_merged_inbound, reserve_interjection,
    resolve_effective_pacing, rollback_pacing,
};
use super::finalize::finalize_turn;
use super::policy::{
    AccessRulesSnapshot, ConversationView, PolicySnapshot, RevalidateOutcome, SyncTokens,
    batch_auth, load_conversation_cancellable, load_conversation_view, policy_snapshot_current,
    revalidate_batch, trigger, trigger_index, visible_tools_for_turn,
};
use super::tool_loop::run_llm_and_tool_loop;
use super::turn_state::{
    EnrichFreshness, MuteCheckpoint, MuteObservation, PolicyFreshness, PolicyRetryState, TurnFlow,
};
use super::webhook;
use super::{ActorSharedContext, TurnOutcome, TurnWork};
use crate::context::assemble_context;
use crate::pacing::{ConversationMute, MentionKind, PacingDecision, PacingInput, ReplyPacingState};

fn check_batch_pacing(
    shared: &ActorSharedContext,
    pacing_state: &mut ReplyPacingState,
    batch: &[TurnWork],
    head: &TurnWork,
    conversation: Option<&ConversationRecord>,
) -> Result<Option<Duration>, TurnOutcome> {
    let merged = build_merged_inbound(batch, head);
    let effective_pacing = resolve_effective_pacing(shared.pacing, conversation);
    let now_monotonic = shared.monotonic_clock.now_monotonic();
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
    // A denied reservation must not advance the actor's percentile sequence.
    let previous_state = pacing_state.clone();
    let pacing_decision = pacing_state.evaluate_with_shared_cooldown(
        PacingInput {
            defaults: effective_pacing,
            conversation_key: &head.inbound.conversation_key,
            visibility: merged.visibility,
            mention,
            mute,
            now_monotonic,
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
            now_monotonic,
            effective_pacing.group_interjection_cooldown_secs,
        ) else {
            *pacing_state = previous_state;
            return Err(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing));
        };
        return Ok(Some(until));
    }
    Ok(None)
}
enum BatchPreparation {
    Ready {
        snapshot: PolicySnapshot,
        conversation: Option<ConversationRecord>,
        reservation: Option<Duration>,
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
    let mut attempts = PolicyRetryState::start();
    while !attempts.is_exhausted() {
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
            attempts = attempts.on_conflict();
            continue;
        }
        let access_rules = if shared.ingress.sync_access_revision().is_none() {
            let rules = shared.ingress.access_rules_snapshot(Some(cancel)).await?;
            if shared.ingress.access_revision(Some(cancel)).await? != access_after {
                attempts = attempts.on_conflict();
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
            attempts = attempts.on_conflict();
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
    let mut attempts = PolicyRetryState::start();
    while !attempts.is_exhausted() {
        let Some((view, snapshot)) = consistent_policy_snapshot(shared, batch, key, cancel).await?
        else {
            return Ok(BatchPreparation::Outcome(TurnOutcome::Suppressed(
                PacingDecision::SuppressedPacing,
            )));
        };
        let muted = view.record.as_ref().is_some_and(|record| record.muted);
        let observation = if muted {
            MuteObservation::Muted
        } else {
            MuteObservation::Active
        };
        if let Some(outcome) = MuteCheckpoint::Admission
            .observe(observation)
            .suppressed_pacing()
        {
            return Ok(BatchPreparation::Outcome(TurnOutcome::Suppressed(outcome)));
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
                attempts = attempts.on_conflict();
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

pub(super) async fn execute_batch_turn(
    shared: &ActorSharedContext,
    pacing_state: &mut ReplyPacingState,
    batch: &mut Vec<TurnWork>,
) -> BatchResult {
    let Some(initial_head) = trigger(batch) else {
        return Ok(TurnOutcome::Cancelled.into());
    };
    let initial_cancel = initial_head.turn_cancel.clone();
    let conversation_key = initial_head.inbound.conversation_key.clone();
    let initial =
        match load_conversation_cancellable(shared, &conversation_key, &initial_cancel).await {
            Ok(conversation) => conversation,
            Err(err) if err.kind() == ErrorKind::Cancelled => {
                return Ok(TurnOutcome::Cancelled.into());
            }
            Err(err) => return Err(err.into()),
        };
    let previous_pacing = pacing_state.clone();
    let initial_reservation =
        match check_batch_pacing(shared, pacing_state, batch, initial_head, initial.as_ref()) {
            Ok(until) => until,
            Err(outcome) => return Ok(outcome.into()),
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
        return Ok(TurnOutcome::Cancelled.into());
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
            return Ok(TurnOutcome::Cancelled.into());
        }
        Err(err) => {
            drop(permit);
            return Err(err.into());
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
            return Ok(outcome.into());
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

struct PreparedTurn<'a> {
    shared: &'a ActorSharedContext,
    pacing_state: &'a mut ReplyPacingState,
    previous_pacing: &'a ReplyPacingState,
    batch: &'a mut Vec<TurnWork>,
    key: &'a ConversationKey,
    snapshot: PolicySnapshot,
    existing_conv: Option<ConversationRecord>,
    final_reservation: Option<Duration>,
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
    ) -> BatchResult {
        let Some(head) = self.batch.get(trigger_idx) else {
            return Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing).into());
        };
        let auth = batch_auth(head, self.batch);
        let merged_inbound = build_merged_inbound(self.batch, head);
        let (snapshot_version, visible_tools) =
            visible_tools_for_turn(self.shared, &auth, &merged_inbound);
        let explicit = merged_inbound.model_alias.as_deref().or_else(|| {
            self.existing_conv
                .as_ref()
                .and_then(|c| c.model_override.as_deref())
        });
        let summary_epoch = self.shared.current_summary_epoch(self.key)?;
        let assembled =
            if explicit.is_some_and(|alias| !self.shared.ports.llm.has_model_alias(alias)) {
                Err(solen_core::error::ChatRejection::UnknownModelAlias.into())
            } else {
                assemble_context(
                    &self.shared.settings,
                    self.existing_conv.as_ref(),
                    &merged_inbound,
                    visible_tools,
                    &*self.shared.ports.conversations,
                    &*self.shared.ports.memory,
                )
                .await
            };
        let assembled = match assembled {
            Ok(context) => context,
            Err(err) if err.chat_rejection().is_some() => {
                drop(media);
                return finalize_turn(
                    &head.turn_cancel,
                    self.shared,
                    &merged_inbound,
                    self.batch,
                    summary_epoch,
                    Err(err),
                )
                .await;
            }
            Err(err) => return Err(err.into()),
        };
        let muted_now =
            match load_conversation_cancellable(self.shared, self.key, self.cancel_token).await {
                Ok(record) => record.is_some_and(|item| item.muted),
                Err(err) => {
                    self.rollback();
                    return Err(err.into());
                }
            };
        let observation = if muted_now {
            MuteObservation::Muted
        } else {
            MuteObservation::Active
        };
        if let Some(outcome) = MuteCheckpoint::PreLlm
            .observe(observation)
            .suppressed_pacing()
        {
            self.rollback();
            return Ok(TurnOutcome::Suppressed(outcome).into());
        }
        let Some(head) = self.batch.get(trigger_idx) else {
            return Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing).into());
        };
        let llm_result = run_llm_and_tool_loop(
            self.shared,
            head,
            &auth,
            assembled,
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
            summary_epoch,
            llm_result,
        )
        .await
    }
}

async fn run_prepared_turn(mut turn: PreparedTurn<'_>) -> BatchResult {
    let Some(trigger_idx) = trigger_index(turn.batch) else {
        return Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing).into());
    };
    let (media, freshness) = turn.enrich(trigger_idx).await?;
    let mut flow = TurnFlow::after_enrich(trigger_idx, freshness);
    loop {
        match flow {
            TurnFlow::CheckPolicy {
                trigger_index: index,
            } => {
                let freshness = if turn.policy_is_current().await? {
                    PolicyFreshness::Current
                } else {
                    PolicyFreshness::Stale
                };
                flow = TurnFlow::after_policy_check(index, freshness);
            }
            TurnFlow::Refresh => {
                if let Some(outcome) = turn.refresh_stale().await? {
                    drop(media);
                    return Ok(outcome.into());
                }
                let next = trigger_index(turn.batch);
                flow = TurnFlow::after_refresh(next);
            }
            TurnFlow::Finish {
                trigger_index: index,
            } => return turn.finish(index, media).await,
            TurnFlow::Stop => {
                drop(media);
                return Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing).into());
            }
        }
    }
}

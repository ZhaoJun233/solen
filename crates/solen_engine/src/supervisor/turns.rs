//! Turn preparation, pacing, policy-snapshot retries, and prepared-turn state flow.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::policy::ChatVisibility;
use solen_core::ports::{ConversationRecord, StoredMessage, SuppressedCommitGuard, TurnWrite};
use solen_core::redaction::redact_text_shape;
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;

use super::actor::{
    BatchResult, PacingCheckpoint, TurnFailureStage, build_merged_inbound, reserve_cooldown,
    resolve_effective_pacing, rollback_pacing, settle_cooldown,
};
use super::finalize::finalize_turn;
use super::policy::{
    AccessRulesSnapshot, ConversationView, PolicySnapshot, RevalidateOutcome, SyncTokens,
    ToolMutabilityGate, batch_auth, load_conversation_cancellable, load_conversation_view,
    policy_snapshot_current, revalidate_batch, trigger, trigger_index, visible_tools_for_turn,
};
use super::tool_loop::run_llm_and_tool_loop;
use super::turn_state::{
    EnrichFreshness, MuteCheckpoint, MuteObservation, PolicyFreshness, PolicyRetryState, TurnFlow,
};
use super::webhook;
use super::{ActorSharedContext, TurnOutcome, TurnWork, read_now_unix};
use crate::context::assemble_context;
use crate::pacing::{
    ConversationMute, GroupPacingInput, MentionKind, PacingDecision, QuoteAttribution,
    ReplyPacingState, ReplyTriggerKind,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PacingAdmitted {
    trigger_kind: ReplyTriggerKind,
    reservation: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuppressReason {
    GenuineAmbientPacing,
    NonRecordable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PacingRejected {
    outcome: TurnOutcome,
    reason: SuppressReason,
}

fn check_batch_pacing(
    shared: &ActorSharedContext,
    pacing_state: &mut ReplyPacingState,
    head: &TurnWork,
    summary_epoch: u64,
    conversation: Option<&ConversationRecord>,
) -> Result<PacingAdmitted, PacingRejected> {
    let effective_pacing = resolve_effective_pacing(shared.pacing, conversation);
    let now_monotonic = shared.monotonic_clock.now_monotonic();
    let mute = if conversation.is_some_and(|c| c.muted) {
        ConversationMute::Muted
    } else {
        ConversationMute::Active
    };
    let mention = if head.inbound.mentions_bot {
        MentionKind::Addressed
    } else {
        MentionKind::Ambient
    };
    let quote = if head.quotes_bot {
        QuoteAttribution::QuotesBot
    } else {
        QuoteAttribution::NotQuotingBot
    };
    let previous_state = pacing_state.clone();
    let trigger_kind = match pacing_state.evaluate_group_turn(
        GroupPacingInput {
            defaults: effective_pacing,
            channel: head.inbound.channel,
            conversation_key: &head.inbound.conversation_key,
            visibility: head.inbound.visibility,
            mention,
            quote,
            mute,
            now_monotonic,
            followup_window_secs: shared.settings.group_followup_window_secs,
            summary_epoch,
        },
        &*shared.interjection_decider,
    ) {
        Ok(kind) => kind,
        Err(decision) => {
            let reason = if decision == PacingDecision::SuppressedPacing {
                SuppressReason::GenuineAmbientPacing
            } else {
                SuppressReason::NonRecordable
            };
            return Err(PacingRejected {
                outcome: TurnOutcome::Suppressed(decision),
                reason,
            });
        }
    };
    if matches!(
        trigger_kind,
        ReplyTriggerKind::Interjection | ReplyTriggerKind::Ambient
    ) {
        let Some(duration) = reserve_cooldown(
            &shared.cooldowns,
            &head.inbound.conversation_key,
            now_monotonic,
            effective_pacing.group_interjection_cooldown_secs,
        ) else {
            *pacing_state = previous_state;
            return Err(PacingRejected {
                outcome: TurnOutcome::Suppressed(PacingDecision::SuppressedPacing),
                reason: SuppressReason::GenuineAmbientPacing,
            });
        };
        return Ok(PacingAdmitted {
            trigger_kind,
            reservation: Some(duration),
        });
    }
    Ok(PacingAdmitted {
        trigger_kind,
        reservation: None,
    })
}

enum BatchPreparation {
    Ready {
        snapshot: PolicySnapshot,
        conversation: Option<ConversationRecord>,
        trigger_kind: ReplyTriggerKind,
        reservation: Option<Duration>,
    },
    Outcome {
        outcome: TurnOutcome,
        suppressed_snapshot: Option<PolicySnapshot>,
    },
}

fn is_suppressed_recording_eligible(shared: &ActorSharedContext, batch: &[TurnWork]) -> bool {
    shared.settings.record_suppressed_group_messages
        && batch.first().is_some_and(|head| {
            head.inbound.channel == ChannelKind::QqPrivate
                && head.inbound.visibility == ChatVisibility::Group
                && !head.inbound.conversation_key.is_official()
        })
}

fn extract_suppressed_text(blocks: &[ContentBlock]) -> String {
    // Only persist the sender's own ContentBlock::Text blocks (including channel-degraded text),
    // never QuoteRef previews or synthetic placeholders for pure images.
    let mut parts = Vec::new();
    for block in blocks {
        if let ContentBlock::Text { text } = block {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed);
            }
        }
    }
    parts.join(" ")
}

async fn commit_suppressed_batch_if_valid(
    shared: &ActorSharedContext,
    batch: &[TurnWork],
    key: &ConversationKey,
    snapshot: &PolicySnapshot,
    cancel_token: &CancellationToken,
) -> Result<(), SolenError> {
    if !is_suppressed_recording_eligible(shared, batch)
        || shared.root_cancel.is_cancelled()
        || !policy_snapshot_current(shared, key, snapshot, cancel_token).await?
        || shared.root_cancel.is_cancelled()
    {
        return Ok(());
    }
    // Separate authorization set from message rows: collect every non-cancelled surviving batch
    // member's principal FIRST, then independently extract non-empty own Text rows.
    let survivors: Vec<&TurnWork> = batch
        .iter()
        .filter(|item| !item.turn_cancel.is_cancelled())
        .collect();
    let principals: Vec<String> = survivors
        .iter()
        .map(|item| item.inbound.sender_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let commit_unix = read_now_unix(&*shared.ports.time_source);
    let mut messages = Vec::new();
    for item in &survivors {
        let content = extract_suppressed_text(&item.inbound.blocks);
        if !content.is_empty() {
            messages.push(StoredMessage {
                id: 0,
                conversation_key: item.inbound.conversation_key.clone(),
                platform_msg_id: item.inbound.platform_msg_id.clone(),
                sender_id: item.inbound.sender_id.clone(),
                sender_name: item.inbound.sender_name.clone(),
                role: "user".to_owned(),
                content,
                is_self: false,
                created_unix: commit_unix,
            });
        }
    }
    if messages.is_empty() || principals.is_empty() {
        return Ok(());
    }
    shared
        .ports
        .conversations
        .commit_turn(TurnWrite {
            key,
            channel: ChannelKind::QqPrivate,
            title: redact_text_shape(key.as_str()),
            now: commit_unix,
            messages,
            extra_self_platform_msg_ids: Vec::new(),
            suppressed_guard: Some(SuppressedCommitGuard { principals }),
        })
        .await
}

async fn maybe_record_initial_suppressed(
    shared: &ActorSharedContext,
    batch: &mut Vec<TurnWork>,
    key: &ConversationKey,
    cancel_token: &CancellationToken,
) -> Result<(), SolenError> {
    if !is_suppressed_recording_eligible(shared, batch) || shared.root_cancel.is_cancelled() {
        return Ok(());
    }
    let Some((view, snapshot)) =
        consistent_policy_snapshot(shared, batch, key, cancel_token).await?
    else {
        return Ok(());
    };
    if view.record.as_ref().is_some_and(|record| record.muted) || batch.is_empty() {
        return Ok(());
    }
    commit_suppressed_batch_if_valid(shared, batch, key, &snapshot, cancel_token).await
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
            return Ok(BatchPreparation::Outcome {
                outcome: TurnOutcome::Suppressed(PacingDecision::SuppressedPacing),
                suppressed_snapshot: None,
            });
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
            return Ok(BatchPreparation::Outcome {
                outcome: TurnOutcome::Suppressed(outcome),
                suppressed_snapshot: None,
            });
        }
        super::actor::resolve_trusted_quotes(shared, batch).await;
        let Some(head) = trigger(batch) else {
            return Ok(BatchPreparation::Outcome {
                outcome: TurnOutcome::Suppressed(PacingDecision::SuppressedPacing),
                suppressed_snapshot: None,
            });
        };
        let admitted = match check_batch_pacing(
            shared,
            pacing_state,
            head,
            shared.current_summary_epoch(key)?,
            view.record.as_ref(),
        ) {
            Ok(admitted) => admitted,
            Err(rejected) => {
                let suppressed_snapshot =
                    (rejected.reason == SuppressReason::GenuineAmbientPacing).then_some(snapshot);
                return Ok(BatchPreparation::Outcome {
                    outcome: rejected.outcome,
                    suppressed_snapshot,
                });
            }
        };
        match policy_snapshot_current(shared, key, &snapshot, cancel).await {
            Ok(true) => {
                return Ok(BatchPreparation::Ready {
                    snapshot,
                    conversation: view.record,
                    trigger_kind: admitted.trigger_kind,
                    reservation: admitted.reservation,
                });
            }
            Ok(false) => {
                rollback_pacing(
                    shared,
                    pacing_state,
                    previous_pacing,
                    key,
                    admitted.reservation,
                );
                attempts = attempts.on_conflict();
            }
            Err(err) => {
                rollback_pacing(
                    shared,
                    pacing_state,
                    previous_pacing,
                    key,
                    admitted.reservation,
                );
                return Err(err);
            }
        }
    }
    Ok(BatchPreparation::Outcome {
        outcome: TurnOutcome::Suppressed(PacingDecision::SuppressedPacing),
        suppressed_snapshot: None,
    })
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
    let initial_admitted = match check_batch_pacing(
        shared,
        pacing_state,
        initial_head,
        shared.current_summary_epoch(&conversation_key)?,
        initial.as_ref(),
    ) {
        Ok(admitted) => admitted,
        Err(rejected) => {
            if rejected.reason == SuppressReason::GenuineAmbientPacing {
                let cancel_token = shared.root_cancel.child_token();
                maybe_record_initial_suppressed(shared, batch, &conversation_key, &cancel_token)
                    .await?;
            }
            return Ok(rejected.outcome.into());
        }
    };
    let checkpoint = PacingCheckpoint {
        shared,
        key: &conversation_key,
        previous: previous_pacing.clone(),
        reservation: initial_admitted.reservation,
    };
    let Some(permit) =
        acquire_turn_permit(shared, &initial_cancel, pacing_state, &checkpoint).await
    else {
        return Ok(TurnOutcome::Cancelled.into());
    };
    let result = run_permitted_batch_turn(
        shared,
        pacing_state,
        &previous_pacing,
        batch,
        &conversation_key,
    )
    .await;
    drop(permit);
    result
}

async fn run_permitted_batch_turn(
    shared: &ActorSharedContext,
    pacing_state: &mut ReplyPacingState,
    previous_pacing: &ReplyPacingState,
    batch: &mut Vec<TurnWork>,
    conversation_key: &ConversationKey,
) -> BatchResult {
    // Batch-scoped cancellation token: individual items may be rejected/removed during
    // revalidation without cancelling the remaining batch.
    let cancel_token = shared.root_cancel.child_token();
    let prepared = match prepare_batch(
        shared,
        pacing_state,
        batch,
        conversation_key,
        previous_pacing,
        &cancel_token,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(err) if err.kind() == ErrorKind::Cancelled => return Ok(TurnOutcome::Cancelled.into()),
        Err(err) => return Err(err.into()),
    };
    let (snapshot, existing_conv, trigger_kind, final_reservation) = match prepared {
        BatchPreparation::Ready {
            snapshot,
            conversation,
            trigger_kind,
            reservation,
        } => (snapshot, conversation, trigger_kind, reservation),
        BatchPreparation::Outcome {
            outcome,
            suppressed_snapshot,
        } => {
            if let Some(snap) = suppressed_snapshot {
                commit_suppressed_batch_if_valid(
                    shared,
                    batch,
                    conversation_key,
                    &snap,
                    &cancel_token,
                )
                .await?;
            }
            return Ok(outcome.into());
        }
    };
    run_prepared_turn(PreparedTurn {
        shared,
        pacing_state,
        previous_pacing,
        batch,
        key: conversation_key,
        snapshot,
        existing_conv,
        trigger_kind,
        final_reservation,
        cancel_token: &cancel_token,
    })
    .await
}

struct PreparedTurn<'a> {
    shared: &'a ActorSharedContext,
    pacing_state: &'a mut ReplyPacingState,
    previous_pacing: &'a ReplyPacingState,
    batch: &'a mut Vec<TurnWork>,
    key: &'a ConversationKey,
    snapshot: PolicySnapshot,
    existing_conv: Option<ConversationRecord>,
    trigger_kind: ReplyTriggerKind,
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
                trigger_kind,
                reservation,
            }) => {
                self.snapshot = snapshot;
                self.existing_conv = conversation;
                self.trigger_kind = trigger_kind;
                self.final_reservation = reservation;
                None
            }
            Ok(BatchPreparation::Outcome {
                outcome,
                suppressed_snapshot,
            }) => {
                if let Some(snap) = suppressed_snapshot {
                    commit_suppressed_batch_if_valid(
                        self.shared,
                        self.batch,
                        self.key,
                        &snap,
                        self.cancel_token,
                    )
                    .await?;
                }
                Some(outcome)
            }
            Err(err) if err.kind() == ErrorKind::Cancelled => Some(TurnOutcome::Cancelled),
            Err(err) => return Err(err),
        };
        if outcome.is_none() {
            webhook::mark_remaining_enrichment_omitted(self.batch);
        }
        Ok(outcome)
    }

    async fn assemble_turn_context(
        &self,
        merged_inbound: &solen_core::ports::InboundMessage,
        visible_tools: Vec<solen_core::ports::ToolSpec>,
    ) -> Result<crate::context::AssembledContext, SolenError> {
        let explicit = merged_inbound.model_alias.as_deref().or_else(|| {
            self.existing_conv
                .as_ref()
                .and_then(|c| c.model_override.as_deref())
        });
        if explicit.is_some_and(|alias| !self.shared.ports.llm.has_model_alias(alias)) {
            return Err(solen_core::error::ChatRejection::UnknownModelAlias.into());
        }
        let mut assembled = assemble_context(
            &self.shared.settings,
            self.existing_conv.as_ref(),
            merged_inbound,
            visible_tools,
            &*self.shared.ports.conversations,
            &*self.shared.ports.memory,
        )
        .await?;
        if self.trigger_kind.is_unaddressed() {
            assembled.append_optional_no_reply_hint(self.shared.settings.context_token_budget);
        }
        Ok(assembled)
    }

    async fn pre_llm_suppression(
        &mut self,
        trigger_idx: usize,
    ) -> Result<Option<PacingDecision>, SolenError> {
        let record =
            load_conversation_cancellable(self.shared, self.key, self.cancel_token).await?;
        let observation = if record.is_some_and(|item| item.muted) {
            MuteObservation::Muted
        } else {
            MuteObservation::Active
        };
        if let Some(outcome) = MuteCheckpoint::PreLlm
            .observe(observation)
            .suppressed_pacing()
        {
            return Ok(Some(outcome));
        }
        if self.trigger_kind == ReplyTriggerKind::TrustedQuote {
            let Some(anchor) = self.batch.get_mut(trigger_idx) else {
                return Ok(Some(PacingDecision::SuppressedPacing));
            };
            super::actor::resolve_trusted_quotes(self.shared, std::slice::from_mut(anchor)).await;
            if !anchor.quotes_bot {
                return Ok(Some(PacingDecision::SuppressedPacing));
            }
        }
        if self.trigger_kind == ReplyTriggerKind::FollowUp {
            // No quota or roll was spent by FollowUp. Only natural expiry may reuse this
            // read-only context for an interjection; never dispatch across a clear or policy change.
            if !policy_snapshot_current(self.shared, self.key, &self.snapshot, self.cancel_token)
                .await?
            {
                return Ok(Some(PacingDecision::SuppressedPacing));
            }
            let epoch = self.shared.current_summary_epoch(self.key)?;
            if !self.pacing_state.followup_epoch_current(epoch) {
                return Ok(Some(PacingDecision::SuppressedPacing));
            }
            let Some(head) = self.batch.get(trigger_idx) else {
                return Ok(Some(PacingDecision::SuppressedPacing));
            };
            match check_batch_pacing(
                self.shared,
                self.pacing_state,
                head,
                epoch,
                self.existing_conv.as_ref(),
            ) {
                Ok(admitted) => {
                    self.trigger_kind = admitted.trigger_kind;
                    self.final_reservation = admitted.reservation;
                }
                Err(rejected) => {
                    if rejected.reason == SuppressReason::GenuineAmbientPacing {
                        commit_suppressed_batch_if_valid(
                            self.shared,
                            self.batch,
                            self.key,
                            &self.snapshot,
                            self.cancel_token,
                        )
                        .await?;
                    }
                    return Ok(Some(PacingDecision::SuppressedPacing));
                }
            }
        }
        Ok(None)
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
        let head_cancel = head.turn_cancel.clone();
        let merged_inbound = build_merged_inbound(self.batch, head);
        let mutability_gate = if self.trigger_kind.is_unaddressed() {
            ToolMutabilityGate::ReadOnlyOnly
        } else {
            ToolMutabilityGate::Standard
        };
        let (snapshot_version, visible_tools) =
            visible_tools_for_turn(self.shared, &auth, &merged_inbound, mutability_gate);
        let summary_epoch = self.shared.current_summary_epoch(self.key)?;
        let llm_result = match self
            .assemble_turn_context(&merged_inbound, visible_tools)
            .await
        {
            Ok(assembled) => {
                match self.pre_llm_suppression(trigger_idx).await {
                    Ok(None) => {}
                    Ok(Some(decision)) => {
                        if decision == PacingDecision::SuppressedMuted {
                            self.rollback();
                        }
                        return Ok(TurnOutcome::Suppressed(decision).into());
                    }
                    Err(err) => {
                        self.rollback();
                        return Err(err.into());
                    }
                }
                let Some(head) = self.batch.get(trigger_idx) else {
                    return Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing).into());
                };
                // No visible stream until the exact yield sentinel has been ruled out.
                let sink = if self.trigger_kind.is_unaddressed() {
                    None
                } else {
                    head.sink.as_deref()
                };
                run_llm_and_tool_loop(
                    self.shared,
                    head,
                    &auth,
                    assembled,
                    snapshot_version,
                    &self.snapshot,
                    mutability_gate,
                    sink,
                )
                .await
            }
            Err(err) if err.chat_rejection().is_some() => Err(err),
            Err(err) => {
                self.rollback();
                return Err(err.into());
            }
        };
        let mut merged_inbound = merged_inbound;
        merged_inbound
            .blocks
            .retain(|b| !matches!(b, ContentBlock::Image { .. }));
        drop(media);
        let result = finalize_turn(
            &head_cancel,
            self.shared,
            &merged_inbound,
            self.batch,
            summary_epoch,
            self.trigger_kind,
            llm_result,
        )
        .await;
        self.after_finalize(&merged_inbound, summary_epoch, &result)
            .await?;
        result
    }

    async fn after_finalize(
        &mut self,
        merged_inbound: &solen_core::ports::InboundMessage,
        summary_epoch: u64,
        result: &BatchResult,
    ) -> Result<(), SolenError> {
        // A failed history transaction cannot refund an externally confirmed reply.
        let yielded = result.as_ref().is_ok_and(|exec| exec.legitimate_no_reply);
        let settled_at = match result {
            Ok(_) if yielded => Some(self.shared.monotonic_clock.now_monotonic()),
            Ok(exec)
                if self.trigger_kind.is_unaddressed()
                    && !matches!(exec.outcome, TurnOutcome::Replied { .. })
                    && (exec.confirmed_at.is_some()
                        || matches!(
                            exec.outcome,
                            TurnOutcome::Suppressed(PacingDecision::SuppressedPacing)
                        )) =>
            {
                // QQ notices have their own cooldown. Keep the roll, but let a later hit recover.
                if self.final_reservation.is_some() {
                    settle_cooldown(&self.shared.cooldowns, self.key, None);
                }
                return Ok(());
            }
            Ok(exec) => exec.confirmed_at,
            Err(failure) => match failure.stage {
                TurnFailureStage::TurnCommit { confirmed_at, .. } => confirmed_at,
                TurnFailureStage::TurnPrepare
                | TurnFailureStage::OutboundDelivery
                | TurnFailureStage::LocalRejected => None,
            },
        };
        let Some(at) = settled_at else {
            self.rollback();
            return Ok(());
        };
        if let Some(duration) = self.final_reservation {
            settle_cooldown(
                &self.shared.cooldowns,
                self.key,
                Some(at.saturating_add(duration)),
            );
        }
        if self.trigger_kind == ReplyTriggerKind::FollowUp {
            self.pacing_state.confirm_followup();
        }
        if yielded {
            commit_suppressed_batch_if_valid(
                self.shared,
                self.batch,
                self.key,
                &self.snapshot,
                self.cancel_token,
            )
            .await?;
        } else if result
            .as_ref()
            .is_ok_and(|exec| matches!(exec.outcome, TurnOutcome::Replied { .. }))
            && self.trigger_kind == ReplyTriggerKind::Direct
            && self.shared.settings.group_followup_window_secs > 0
            && merged_inbound.channel == ChannelKind::QqPrivate
            && merged_inbound.visibility == ChatVisibility::Group
            && !self.key.is_official()
            && self.shared.current_summary_epoch(self.key)? == summary_epoch
        {
            self.pacing_state.open_followup_window(at, summary_epoch);
        }
        Ok(())
    }
}

async fn run_prepared_turn(mut turn: PreparedTurn<'_>) -> BatchResult {
    let Some(trigger_idx) = trigger_index(turn.batch) else {
        turn.rollback();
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
                turn.rollback();
                return Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing).into());
            }
        }
    }
}

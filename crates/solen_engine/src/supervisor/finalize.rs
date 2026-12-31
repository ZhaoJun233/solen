//! Turn finalization: outbound delivery, persistence, safe fallback, and summary compaction.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aster_forge_logging::Instrument as _;
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError, UserNoticeLocale};
use solen_core::policy::ChatVisibility;
use solen_core::ports::{
    InboundMessage, LlmResponse, OutboundDeliveryReceipt, OutboundMessage, StoredMessage,
};
use solen_core::redaction::redact_text_shape;
use tokio_util::sync::CancellationToken;

use super::actor::{
    BatchExecution, BatchResult, TurnFailure, TurnFailureStage, reserve_cooldown,
    resolve_effective_pacing, settle_cooldown,
};
use super::policy::load_conversation_cancellable;
use super::turn_state::{MuteCheckpoint, MuteObservation};
use super::{
    ActorSharedContext, EngineCancelAdapter, SummaryFlights, TurnOutcome, TurnWork, read_now_unix,
};
use crate::context::summary::{SummaryFoldContext, compact_summary_with_state};
use crate::context::{SummaryCompactionRequest, extract_query_text};
use crate::pacing::{PacingDecision, ReplyTriggerKind};

fn collect_extra_self_ids(
    inbound: &InboundMessage,
    primary_id: Option<&str>,
    message_ids: Vec<String>,
) -> Vec<String> {
    if inbound.channel == ChannelKind::QqPrivate
        && inbound.visibility == ChatVisibility::Group
        && !inbound.conversation_key.is_official()
    {
        message_ids
            .into_iter()
            .filter(|id| primary_id != Some(id.as_str()))
            .collect()
    } else {
        Vec::new()
    }
}

pub(super) async fn finalize_turn(
    cancel: &CancellationToken,
    shared: &ActorSharedContext,
    inbound: &InboundMessage,
    batch: &[TurnWork],
    summary_epoch: u64,
    trigger_kind: ReplyTriggerKind,
    llm_result: Result<LlmResponse, SolenError>,
) -> BatchResult {
    if shared.root_cancel.is_cancelled() || matches!(&llm_result, Err(SolenError::Cancelled { .. }))
    {
        return Ok(TurnOutcome::Cancelled.into());
    }
    let conversation =
        match load_conversation_cancellable(shared, &inbound.conversation_key, cancel).await {
            Ok(record) => record,
            Err(err) if err.kind() == ErrorKind::Cancelled => {
                return Ok(TurnOutcome::Cancelled.into());
            }
            Err(err) => return Err(err.into()),
        };
    let observation = if conversation.as_ref().is_some_and(|record| record.muted) {
        MuteObservation::Muted
    } else {
        MuteObservation::Active
    };
    if let Some(outcome) = MuteCheckpoint::PreDelivery
        .observe(observation)
        .suppressed_pacing()
    {
        return Ok(TurnOutcome::Suppressed(outcome).into());
    }
    match llm_result.and_then(final_reply) {
        Ok(response) => {
            if trigger_kind.is_unaddressed() && response.text.trim() == "[NO_REPLY]" {
                return Ok(BatchExecution {
                    outcome: TurnOutcome::Suppressed(PacingDecision::SuppressedPacing),
                    confirmed_ids: 0,
                    confirmed_at: None,
                    legitimate_no_reply: true,
                });
            }
            let (receipt, confirmed_at) = deliver_outbound(shared, inbound, &response.text, cancel)
                .await
                .map_err(|error| TurnFailure {
                    stage: TurnFailureStage::OutboundDelivery,
                    error,
                })?;
            let confirmed_ids = receipt.message_ids.len();
            shared
                .ordinary_deliveries
                .counter(receipt.status)
                .fetch_add(1, Ordering::AcqRel);
            let reply_text = receipt.delivered_text;
            let outbound_id = receipt.primary_message_id;
            let extra_self_ids =
                collect_extra_self_ids(inbound, outbound_id.as_deref(), receipt.message_ids);
            persist_completed_turn(
                shared,
                inbound,
                batch,
                &reply_text,
                outbound_id.clone(),
                extra_self_ids,
            )
            .await
            .map_err(|error| TurnFailure {
                stage: TurnFailureStage::TurnCommit {
                    delivery_status: receipt.status,
                    confirmed_ids,
                    confirmed_at,
                },
                error,
            })?;
            maybe_spawn_summary_compaction(shared, inbound.conversation_key.clone(), summary_epoch)
                .await;
            Ok(BatchExecution {
                confirmed_ids,
                confirmed_at,
                legitimate_no_reply: false,
                outcome: TurnOutcome::Replied {
                    reply_text,
                    outbound_message_id: outbound_id,
                    status: receipt.status,
                    provider_id: response.provider_id,
                },
            })
        }
        Err(err) if err.kind() == ErrorKind::Cancelled => Ok(TurnOutcome::Cancelled.into()),
        Err(err)
            if inbound.channel == solen_core::channel::ChannelKind::Local
                && err.chat_rejection().is_some() =>
        {
            Err(TurnFailure {
                stage: TurnFailureStage::LocalRejected,
                error: err,
            })
        }
        Err(err) => {
            let cooldown = trigger_kind.is_unaddressed().then(|| {
                resolve_effective_pacing(shared.pacing, conversation.as_ref())
                    .group_interjection_cooldown_secs
            });
            Ok(deliver_safe_error(shared, inbound, cancel, &err, cooldown).await)
        }
    }
}

async fn deliver_safe_error(
    shared: &ActorSharedContext,
    inbound: &InboundMessage,
    cancel: &CancellationToken,
    err: &SolenError,
    cooldown_secs: Option<u32>,
) -> BatchExecution {
    // QQ follow-ups have no interjection reservation. Both paths share a notice limit.
    let key = &inbound.conversation_key;
    let reservation = if let Some(seconds) = cooldown_secs {
        let Some(duration) = reserve_cooldown(
            &shared.notice_cooldowns,
            key,
            shared.monotonic_clock.now_monotonic(),
            seconds,
        ) else {
            aster_forge_logging::warn!(
                error_kind = err.kind().as_str(),
                "safe fallback rate limited"
            );
            return TurnOutcome::Suppressed(PacingDecision::SuppressedPacing).into();
        };
        Some(duration)
    } else {
        None
    };
    let trace_num = shared.trace_seq.fetch_add(1, Ordering::AcqRel);
    let trace_id = format!("tr-{trace_num:06}");
    aster_forge_logging::warn!(
        trace_id = %trace_id,
        error_kind = err.kind().as_str(),
        "dialogue turn failed; returning redacted safe fallback message"
    );
    let locale = if inbound.channel == ChannelKind::Local {
        UserNoticeLocale::En
    } else {
        shared.settings.user_notice_locale
    };
    let include_trace =
        inbound.channel == ChannelKind::Local || shared.settings.include_error_trace_id;
    let message = err
        .chat_rejection()
        .map(|reason| reason.safe_user_message_localized(locale))
        .or_else(|| {
            err.chat_failure()
                .and_then(|failure| failure.safe_user_message_localized(locale))
        })
        .unwrap_or_else(|| err.safe_user_message_localized(locale));
    let safe_message = if include_trace {
        format!("{message} [trace: {trace_id}]")
    } else {
        message.to_owned()
    };
    let delivery = deliver_outbound(shared, inbound, &safe_message, cancel).await;
    let confirmed_at = delivery.as_ref().ok().and_then(|(_, at)| *at);
    if let Some(duration) = reservation {
        settle_cooldown(
            &shared.notice_cooldowns,
            key,
            confirmed_at.map(|at| at.saturating_add(duration)),
        );
    }
    let outcome = match delivery {
        Ok((receipt, _)) if receipt.is_fully_delivered() => TurnOutcome::RepliedSafeError {
            reason: err.chat_failure(),
            safe_message,
            trace_id,
        },
        Ok((receipt, _)) => {
            shared
                .safe_error_delivery_failures
                .fetch_add(1, Ordering::AcqRel);
            let status = receipt.status;
            aster_forge_logging::warn!(
                trace_id = %trace_id,
                status = status.as_str(),
                "safe error fallback delivery incomplete; reporting explicit incomplete status"
            );
            TurnOutcome::SafeErrorDeliveryIncomplete { trace_id, status }
        }
        Err(delivery_err) => {
            shared
                .safe_error_delivery_failures
                .fetch_add(1, Ordering::AcqRel);
            aster_forge_logging::error!(
                trace_id = %trace_id,
                error_kind = delivery_err.kind().as_str(),
                "safe error fallback delivery failed"
            );
            TurnOutcome::SafeErrorDeliveryFailed { trace_id }
        }
    };
    BatchExecution {
        confirmed_at,
        ..BatchExecution::from(outcome)
    }
}

fn final_reply(response: LlmResponse) -> Result<LlmResponse, SolenError> {
    if response.text.trim().is_empty() || !response.tool_calls.is_empty() {
        return Err(SolenError::Chat(solen_core::error::ChatFailure::Incomplete));
    }
    Ok(response)
}

async fn deliver_outbound(
    shared: &ActorSharedContext,
    inbound: &InboundMessage,
    reply_text: &str,
    cancel: &CancellationToken,
) -> Result<(OutboundDeliveryReceipt, Option<Duration>), SolenError> {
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
    // A rejected or cancelled suffix can finish long after the last successful chunk.
    let mut confirmed_at = None;
    let receipt = outbound_port
        .send_with_confirmations(&outbound, Some(&adapter), &mut || {
            confirmed_at = Some(shared.monotonic_clock.now_monotonic());
        })
        .await?;
    Ok((receipt, confirmed_at))
}

async fn persist_completed_turn(
    shared: &ActorSharedContext,
    inbound: &InboundMessage,
    batch: &[TurnWork],
    reply_text: &str,
    outbound_msg_id: Option<String>,
    extra_self_platform_msg_ids: Vec<String>,
) -> Result<(), SolenError> {
    let commit_unix = read_now_unix(&*shared.ports.time_source);
    let mut messages = Vec::with_capacity(batch.len().saturating_add(1));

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
        messages.push(user_msg);
    }

    if !reply_text.is_empty() {
        messages.push(StoredMessage {
            id: 0,
            conversation_key: inbound.conversation_key.clone(),
            platform_msg_id: outbound_msg_id,
            sender_id: "solen".to_owned(),
            sender_name: "Solen".to_owned(),
            role: "assistant".to_owned(),
            content: reply_text.to_owned(),
            is_self: true,
            created_unix: commit_unix,
        });
    }
    shared
        .ports
        .conversations
        .commit_turn(solen_core::ports::TurnWrite {
            key: &inbound.conversation_key,
            channel: inbound.channel,
            title: redact_text_shape(inbound.conversation_key.as_str()),
            now: commit_unix,
            messages,
            extra_self_platform_msg_ids,
            suppressed_guard: None,
        })
        .await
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
    expected_clear_epoch: u64,
) {
    let trigger = shared.settings.summary_trigger_messages;
    if trigger == 0 || shared.root_cancel.is_cancelled() {
        return;
    }
    let gate = Arc::clone(&shared.summary_gate);
    let _registration = shared.summary_gate.lock().await;
    match shared.current_summary_epoch(&key) {
        Ok(epoch) if epoch == expected_clear_epoch => {}
        Ok(_) => return,
        Err(error) => {
            aster_forge_logging::warn!(
                error_kind = error.kind().as_str(),
                "summary registration failed"
            );
            return;
        }
    }
    let epochs = Arc::clone(&shared.summary_epochs);
    let folds = Arc::clone(&shared.summary_folds);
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

    let task_budget = std::time::Duration::from_secs(shared.settings.turn_budget_secs);
    let context_token_budget = shared.settings.context_token_budget;
    let handle = tokio::spawn(
        async move {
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
            let compaction = compact_summary_with_state(
                SummaryCompactionRequest {
                    key,
                    fallback_covered_until_id: 0,
                    context_token_budget,
                    trigger_threshold: trigger,
                    updated_unix,
                },
                &*conv_repo,
                &*memory_repo,
                &*llm,
                Some(&cancel_adapter),
                &gate,
                SummaryFoldContext {
                    epochs: &epochs,
                    folds: &folds,
                    expected_clear_epoch,
                },
            );
            // Queue time is free. All segments and route attempts share one permit deadline.
            if tokio::time::timeout(task_budget, compaction).await.is_err() {
                cancel_adapter.token.cancel();
                aster_forge_logging::warn!(
                    stage = "summary_task_deadline_exceeded",
                    "rolling summary task timed out"
                );
            }
            drop(permit);
        }
        .with_current_dispatch(),
    );
    if let Ok(mut guard) = shared.background_tasks.lock() {
        guard.retain(|h| !h.is_finished());
        guard.push(handle);
    }
}

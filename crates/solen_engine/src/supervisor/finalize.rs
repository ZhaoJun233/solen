//! Turn finalization: outbound delivery, persistence, safe fallback, and summary compaction.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use aster_forge_logging::Instrument as _;
use solen_core::channel::ConversationKey;
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::{
    InboundMessage, LlmResponse, OutboundDeliveryReceipt, OutboundMessage, StoredMessage,
};
use solen_core::redaction::redact_text_shape;
use tokio_util::sync::CancellationToken;

use super::actor::{BatchExecution, BatchResult, TurnFailure, TurnFailureStage};
use super::policy::load_conversation_cancellable;
use super::turn_state::{MuteCheckpoint, MuteObservation};
use super::{
    ActorSharedContext, EngineCancelAdapter, SummaryFlights, TurnOutcome, TurnWork, read_now_unix,
};
use crate::context::summary::{SummaryFoldContext, compact_summary_with_state};
use crate::context::{SummaryCompactionRequest, extract_query_text};

pub(super) async fn finalize_turn(
    cancel: &CancellationToken,
    shared: &ActorSharedContext,
    inbound: &InboundMessage,
    batch: &[TurnWork],
    summary_epoch: u64,
    llm_result: Result<LlmResponse, SolenError>,
) -> BatchResult {
    if shared.root_cancel.is_cancelled() || matches!(&llm_result, Err(SolenError::Cancelled { .. }))
    {
        return Ok(TurnOutcome::Cancelled.into());
    }
    let observation =
        match load_conversation_cancellable(shared, &inbound.conversation_key, cancel).await {
            Ok(Some(record)) if record.muted => MuteObservation::Muted,
            Ok(_) => MuteObservation::Active,
            Err(err) if err.kind() == ErrorKind::Cancelled => {
                return Ok(TurnOutcome::Cancelled.into());
            }
            Err(err) => return Err(err.into()),
        };
    if let Some(outcome) = MuteCheckpoint::PreDelivery
        .observe(observation)
        .suppressed_pacing()
    {
        return Ok(TurnOutcome::Suppressed(outcome).into());
    }
    match llm_result.and_then(final_reply) {
        Ok(response) => {
            let receipt = deliver_outbound(shared, inbound, &response.text, cancel)
                .await
                .map_err(|error| TurnFailure {
                    stage: TurnFailureStage::OutboundDelivery,
                    error,
                })?;
            let confirmed_ids = receipt.message_ids.len();
            let has_confirmed_delivery = receipt.has_confirmed_delivery();
            shared
                .ordinary_deliveries
                .counter(receipt.status)
                .fetch_add(1, Ordering::AcqRel);
            let reply_text = receipt.delivered_text;
            let outbound_id = receipt.primary_message_id;
            persist_completed_turn(shared, inbound, batch, &reply_text, outbound_id.clone())
                .await
                .map_err(|error| TurnFailure {
                    stage: TurnFailureStage::TurnCommit {
                        delivery_status: receipt.status,
                        confirmed_ids,
                        has_confirmed_delivery,
                    },
                    error,
                })?;
            maybe_spawn_summary_compaction(shared, inbound.conversation_key.clone(), summary_epoch)
                .await;
            Ok(BatchExecution {
                confirmed_ids,
                has_confirmed_delivery,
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
        Err(err) => Ok(deliver_safe_error(shared, inbound, cancel, &err)
            .await
            .into()),
    }
}

async fn deliver_safe_error(
    shared: &ActorSharedContext,
    inbound: &InboundMessage,
    cancel: &CancellationToken,
    err: &SolenError,
) -> TurnOutcome {
    let trace_num = shared.trace_seq.fetch_add(1, Ordering::AcqRel);
    let trace_id = format!("tr-{trace_num:06}");
    aster_forge_logging::warn!(
        trace_id = %trace_id,
        error_kind = err.kind().as_str(),
        "dialogue turn failed; returning redacted safe fallback message"
    );
    let message = err
        .chat_rejection()
        .map(solen_core::error::ChatRejection::safe_user_message)
        .or_else(|| {
            err.chat_failure()
                .and_then(solen_core::error::ChatFailure::safe_user_message)
        })
        .unwrap_or_else(|| err.safe_user_message());
    let safe_message = format!("{message} [trace: {trace_id}]");
    match deliver_outbound(shared, inbound, &safe_message, cancel).await {
        Ok(receipt) if receipt.is_fully_delivered() => TurnOutcome::RepliedSafeError {
            reason: err.chat_failure(),
            safe_message,
            trace_id,
        },
        Ok(receipt) => {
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
    outbound_port
        .send_with_receipt(&outbound, Some(&adapter))
        .await
}

async fn persist_completed_turn(
    shared: &ActorSharedContext,
    inbound: &InboundMessage,
    batch: &[TurnWork],
    reply_text: &str,
    outbound_msg_id: Option<String>,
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

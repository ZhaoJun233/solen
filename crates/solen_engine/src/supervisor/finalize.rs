//! Turn finalization: outbound delivery, persistence, safe fallback, and summary compaction.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use solen_core::channel::ConversationKey;
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::{
    DeliveryStatus, InboundMessage, LlmResponse, OutboundDeliveryReceipt, OutboundMessage,
    StoredMessage,
};
use solen_core::redaction::redact_text_shape;
use tokio_util::sync::CancellationToken;

use super::policy::load_conversation_cancellable;
use super::turn_state::{MuteCheckpoint, MuteObservation};
use super::{
    ActorSharedContext, EngineCancelAdapter, SummaryFlights, TurnOutcome, TurnWork, read_now_unix,
};
use crate::context::{SummaryCompactionRequest, extract_query_text, maybe_compact_summary};

pub(super) async fn finalize_turn(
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
    let observation = if muted {
        MuteObservation::Muted
    } else {
        MuteObservation::Active
    };
    if let Some(outcome) = MuteCheckpoint::PreDelivery
        .observe(observation)
        .suppressed_pacing()
    {
        return Ok(TurnOutcome::Suppressed(outcome));
    }
    match llm_result.and_then(final_reply) {
        Ok(response) => {
            let receipt = deliver_outbound(shared, inbound, &response.text, cancel).await?;
            shared
                .ordinary_deliveries
                .counter(receipt.status)
                .fetch_add(1, Ordering::AcqRel);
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
                status: receipt.status,
                provider_id: response.provider_id,
            })
        }
        Err(err) if err.kind() == ErrorKind::Cancelled => Ok(TurnOutcome::Cancelled),
        Err(err)
            if inbound.channel == solen_core::channel::ChannelKind::Local
                && err.chat_rejection().is_some() =>
        {
            Err(err)
        }
        Err(err) => {
            let trace_num = shared.trace_seq.fetch_add(1, Ordering::AcqRel);
            let trace_id = format!("tr-{trace_num:06}");
            aster_forge_logging::warn!(
                trace_id = %trace_id,
                error_kind = err.kind().as_str(),
                "dialogue turn failed; returning redacted safe fallback message"
            );
            let message = err.chat_rejection().map_or_else(
                || err.safe_user_message(),
                |reason| reason.safe_user_message(),
            );
            let safe_message = format!("{message} [trace: {trace_id}]");
            match deliver_outbound(shared, inbound, &safe_message, cancel).await {
                Ok(receipt) if receipt.is_fully_delivered() => Ok(TurnOutcome::RepliedSafeError {
                    safe_message,
                    trace_id,
                }),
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
                    Ok(TurnOutcome::SafeErrorDeliveryIncomplete { trace_id, status })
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
                    Ok(TurnOutcome::SafeErrorDeliveryFailed { trace_id })
                }
            }
        }
    }
}

fn final_reply(response: LlmResponse) -> Result<LlmResponse, SolenError> {
    if response.text.trim().is_empty() || !response.tool_calls.is_empty() {
        return Err(SolenError::Permanent {
            component: "generation",
            detail: "no final assistant reply".to_owned(),
        });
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

    let context_token_budget = shared.settings.context_token_budget;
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
                context_token_budget,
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

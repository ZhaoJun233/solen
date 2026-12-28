//! Controlled online local chat: validation, explicit-rule authorization, bounded turn gate,
//! per-session serialization, cancellation propagation, and single-request receipt mapping.

use std::sync::atomic::Ordering;
use std::time::Duration;

use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::policy::{ChatVisibility, PrincipalRole};
use solen_core::ports::{
    AccessRuleRepo, InboundMessage, LlmProviderPort, LocalIpcChatCode, LocalIpcChatRequest,
    LocalIpcChatResponse, LocalIpcErrorResponse, LocalIpcResponse,
};
use solen_engine::TurnOutcome;
use tokio_util::sync::CancellationToken;

use super::{GatePermit, LocalIpcState};

/// Server-fixed principal identity for online local dialogue; clients can never override it.
pub(super) const LOCAL_IPC_PRINCIPAL_ID: &str = "cli-owner";
const LOCAL_IPC_SENDER_NAME: &str = "CLI";

enum SessionAuthError {
    Denied(&'static str, &'static str),
    Storage(SolenError),
}

/// Handles one validated chat frame and returns the single-request receipt.
pub(super) async fn handle_chat(
    state: &LocalIpcState,
    request: LocalIpcChatRequest,
    turn_cancel: CancellationToken,
    trace_id: String,
) -> LocalIpcResponse {
    let key = match request.validate() {
        Ok(key) => key,
        Err(err) => {
            return protocol_error(err.code(), "chat request validation failed", trace_id);
        }
    };
    if let Some(alias) = &request.model_alias
        && !state.providers.has_model_alias(alias)
    {
        return protocol_error(
            "unknown_model_alias",
            "model alias is not configured on this daemon",
            trace_id,
        );
    }
    if let Err(auth) = authorize_explicit_session(state, &key).await {
        return match auth {
            SessionAuthError::Denied(code, detail) => chat_response(
                LocalIpcChatCode::PolicyDenied,
                trace_id,
                Some(code),
                Some(detail),
            ),
            SessionAuthError::Storage(err) => chat_response(
                LocalIpcChatCode::InternalError,
                trace_id,
                Some(err.kind().as_str()),
                Some("access policy lookup failed"),
            ),
        };
    }
    let timeout = Duration::from_millis(state.limits.turn_timeout_ms.max(1));
    let deadline = tokio::time::Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(tokio::time::Instant::now);
    let (_permit, _session_guard) =
        match acquire_turn_slots(state, &key, &turn_cancel, &trace_id, deadline).await {
            Ok(slots) => slots,
            Err(response) => return response,
        };
    let inbound = match build_inbound(state, &key, &request, &trace_id) {
        Ok(inbound) => inbound,
        Err(err) => return protocol_error(err.code(), "invalid local event id", trace_id),
    };
    run_engine_turn(state, inbound, turn_cancel, trace_id, deadline).await
}

/// Holds one session's serialization guard and bounded queue slot for a whole turn.
struct SessionLockGuard {
    _queue_permit: tokio::sync::OwnedSemaphorePermit,
    _serial_guard: tokio::sync::OwnedMutexGuard<()>,
    // Keep the map entry live until the lock and permit have both been released.
    _slot: std::sync::Arc<super::SessionSlot>,
}

async fn acquire_turn_slots<'a>(
    state: &'a LocalIpcState,
    key: &ConversationKey,
    turn_cancel: &CancellationToken,
    trace_id: &str,
    deadline: tokio::time::Instant,
) -> Result<(GatePermit<'a>, SessionLockGuard), LocalIpcResponse> {
    // Serialize per session before taking a global slot so queued turns of one slow session
    // never hold global concurrency permits needed by other sessions (RFC 0004 §2.2.6).
    let Ok(slot) = state.session_slot(key.as_str()) else {
        return Err(chat_response(
            LocalIpcChatCode::InternalError,
            trace_id.to_owned(),
            Some("internal_error"),
            Some("session lock state unavailable"),
        ));
    };
    // Bounded per-session waiter depth prevents one session from piling up connections.
    let Ok(queue_permit) = std::sync::Arc::clone(&slot.queue).try_acquire_owned() else {
        return Err(chat_response(
            LocalIpcChatCode::Backpressure,
            trace_id.to_owned(),
            Some("session_queue_full"),
            None,
        ));
    };
    let serial = std::sync::Arc::clone(&slot.serial);
    let serial_guard = tokio::select! {
        biased;
        () = turn_cancel.cancelled() => {
            return Err(cancelled_response(trace_id));
        }
        result = tokio::time::timeout_at(deadline, serial.lock_owned()) => match result {
            Err(_elapsed) => return Err(timeout_response(trace_id)),
            Ok(guard) => guard,
        }
    };
    let permit = tokio::select! {
        biased;
        () = turn_cancel.cancelled() => {
            return Err(cancelled_response(trace_id));
        }
        result = tokio::time::timeout_at(deadline, state.gate.acquire()) => match result {
            Err(_elapsed) => return Err(timeout_response(trace_id)),
            Ok(Err(())) => {
                return Err(chat_response(
                    LocalIpcChatCode::Backpressure,
                    trace_id.to_owned(),
                    Some("queue_full"),
                    None,
                ));
            }
            Ok(Ok(permit)) => permit,
        }
    };
    Ok((
        permit,
        SessionLockGuard {
            _slot: slot,
            _queue_permit: queue_permit,
            _serial_guard: serial_guard,
        },
    ))
}

fn cancelled_response(trace_id: &str) -> LocalIpcResponse {
    chat_response(
        LocalIpcChatCode::Cancelled,
        trace_id.to_owned(),
        Some("cancelled"),
        None,
    )
}

fn timeout_response(trace_id: &str) -> LocalIpcResponse {
    chat_response(
        LocalIpcChatCode::Timeout,
        trace_id.to_owned(),
        Some("turn_timeout"),
        None,
    )
}

async fn run_engine_turn(
    state: &LocalIpcState,
    inbound: InboundMessage,
    turn_cancel: CancellationToken,
    trace_id: String,
    deadline: tokio::time::Instant,
) -> LocalIpcResponse {
    let outcome = tokio::time::timeout_at(
        deadline,
        state
            .engine
            .handle_message(inbound, None, Some(turn_cancel.clone())),
    )
    .await;
    match outcome {
        Err(_elapsed) => {
            // Propagate the timeout into the running engine turn before returning the receipt.
            turn_cancel.cancel();
            chat_response(
                LocalIpcChatCode::Timeout,
                trace_id,
                Some("turn_timeout"),
                None,
            )
        }
        Ok(Err(SolenError::Cancelled { .. })) => chat_response(
            LocalIpcChatCode::Cancelled,
            trace_id,
            Some("cancelled"),
            None,
        ),
        Ok(Err(SolenError::Timeout { .. })) => chat_response(
            LocalIpcChatCode::Timeout,
            trace_id,
            Some("turn_timeout"),
            None,
        ),
        Ok(Err(SolenError::PolicyDenied { reason, .. })) => chat_response(
            LocalIpcChatCode::PolicyDenied,
            trace_id,
            Some("policy_denied"),
            Some(reason),
        ),
        Ok(Err(err)) => {
            if let solen_core::error::SolenError::Chat(reason) = err {
                return protocol_error(reason.as_str(), "chat failed", trace_id);
            }
            if let Some(reason) = err.chat_rejection() {
                return protocol_error(reason.as_str(), reason.safe_user_message(), trace_id);
            }
            chat_response(
                LocalIpcChatCode::InternalError,
                trace_id,
                Some(err.kind().as_str()),
                Some("engine turn failed"),
            )
        }
        Ok(Ok(outcome)) => map_turn_outcome(outcome, trace_id),
    }
}

async fn authorize_explicit_session(
    state: &LocalIpcState,
    key: &ConversationKey,
) -> Result<(), SessionAuthError> {
    let rule = state
        .storage
        .resolve_access(key, LOCAL_IPC_PRINCIPAL_ID)
        .await
        .map_err(SessionAuthError::Storage)?;
    let Some(rule) = rule else {
        return Err(SessionAuthError::Denied(
            "unauthorized_scope",
            "no explicit access rule exists for this local session",
        ));
    };
    // Global wildcard rules never authorize online local sessions (RFC 0004 §2.2.3).
    if rule.scope_key != key.as_str() {
        return Err(SessionAuthError::Denied(
            "unauthorized_scope",
            "online local sessions require an explicit scope rule",
        ));
    }
    if matches!(rule.role, PrincipalRole::Blocked) {
        return Err(SessionAuthError::Denied(
            "principal_blocked",
            "principal is explicitly blocked for this session",
        ));
    }
    Ok(())
}

fn build_inbound(
    state: &LocalIpcState,
    key: &ConversationKey,
    request: &LocalIpcChatRequest,
    trace_id: &str,
) -> Result<InboundMessage, solen_core::ports::LocalIpcValidationError> {
    let seq = state.event_seq.fetch_add(1, Ordering::AcqRel);
    let delivery_id = format!("local-uds-{}-{seq}", state.instance_id);
    let event_id = if let Some(request_id) = &request.request_id {
        solen_core::ports::local_ipc_event_id(key.as_str(), request_id)?
    } else {
        delivery_id.clone()
    };
    Ok(InboundMessage {
        channel: ChannelKind::Local,
        conversation_key: key.clone(),
        event_id,
        // History outlives the dedup window. A reusable request ID cannot identify a message.
        platform_msg_id: Some(solen_channels::local_ipc::reply_target(
            &delivery_id,
            trace_id,
        )),
        sender_id: LOCAL_IPC_PRINCIPAL_ID.to_owned(),
        sender_name: LOCAL_IPC_SENDER_NAME.to_owned(),
        visibility: ChatVisibility::Direct,
        mentions_bot: true,
        blocks: vec![ContentBlock::Text {
            text: request.text.clone(),
        }],
        model_alias: request.model_alias.clone(),
    })
}

#[cfg(test)]
#[test]
fn incomplete_ordinary_receipts_do_not_expose_reply_text() {
    use solen_core::ports::DeliveryStatus;
    for status in [DeliveryStatus::PartialDelivered, DeliveryStatus::Uncertain] {
        let response = map_turn_outcome(
            TurnOutcome::Replied {
                status,
                reply_text: "synthetic".into(),
                outbound_message_id: None,
                provider_id: "mock".into(),
            },
            "trace".into(),
        );
        assert!(matches!(response, LocalIpcResponse::Chat(chat)
            if chat.code == LocalIpcChatCode::InternalError && chat.reply.is_none()
                && chat.error_code.as_deref() == Some("delivery_incomplete")
                && chat.detail.as_deref() == Some(status.as_str())));
    }
}

fn map_turn_outcome(outcome: TurnOutcome, trace_id: String) -> LocalIpcResponse {
    // Receipts come solely from the supervisor's per-request TurnOutcome; the shared production
    // LocalChannel delivery history is never consulted, so concurrent sessions cannot cross-talk.
    match outcome {
        TurnOutcome::Replied { status, .. } if !status.is_complete() => chat_response(
            LocalIpcChatCode::InternalError,
            trace_id,
            Some("delivery_incomplete"),
            Some(status.as_str()),
        ),
        TurnOutcome::Replied { reply_text, .. } => {
            LocalIpcResponse::Chat(LocalIpcChatResponse::replied(reply_text, trace_id))
        }
        TurnOutcome::Duplicate => chat_response(LocalIpcChatCode::Duplicate, trace_id, None, None),
        TurnOutcome::Suppressed(_) => {
            chat_response(LocalIpcChatCode::Suppressed, trace_id, None, None)
        }
        TurnOutcome::DroppedBackpressure => chat_response(
            LocalIpcChatCode::Backpressure,
            trace_id,
            Some("mailbox_full"),
            None,
        ),
        TurnOutcome::RepliedSafeError {
            reason: Some(reason),
            ..
        } => protocol_error(reason.as_str(), "chat failed", trace_id),
        TurnOutcome::RepliedSafeError {
            trace_id: engine_trace,
            ..
        } => chat_response(
            LocalIpcChatCode::InternalError,
            pick_trace(engine_trace, trace_id),
            Some("safe_error_delivered"),
            None,
        ),
        TurnOutcome::SafeErrorDeliveryFailed {
            trace_id: engine_trace,
        } => chat_response(
            LocalIpcChatCode::SafeErrorDeliveryFailed,
            pick_trace(engine_trace, trace_id),
            Some("safe_error_delivery_failed"),
            None,
        ),
        TurnOutcome::SafeErrorDeliveryIncomplete {
            trace_id: engine_trace,
            status,
        } => chat_response(
            LocalIpcChatCode::SafeErrorDeliveryIncomplete,
            pick_trace(engine_trace, trace_id),
            Some("safe_error_delivery_incomplete"),
            Some(status.as_str()),
        ),
        TurnOutcome::Cancelled => chat_response(
            LocalIpcChatCode::Cancelled,
            trace_id,
            Some("cancelled"),
            None,
        ),
    }
}

fn pick_trace(engine_trace: String, fallback: String) -> String {
    if engine_trace.trim().is_empty() {
        fallback
    } else {
        engine_trace
    }
}

fn chat_response(
    code: LocalIpcChatCode,
    trace_id: String,
    error_code: Option<&str>,
    detail: Option<&str>,
) -> LocalIpcResponse {
    let mut response = LocalIpcChatResponse::new(code, trace_id);
    response.error_code = error_code.map(str::to_owned);
    response.detail = detail.map(str::to_owned);
    LocalIpcResponse::Chat(response)
}

fn protocol_error(code: &str, detail: &str, trace_id: String) -> LocalIpcResponse {
    LocalIpcResponse::Error(LocalIpcErrorResponse {
        code: code.to_owned(),
        detail: detail.to_owned(),
        trace_id,
    })
}

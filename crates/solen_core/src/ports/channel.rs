//! Inbound/outbound channel, webhook, reverse WebSocket, and control port contracts.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::{BoxFuture, CancelTokenPort};
use crate::channel::{ChannelKind, ConversationKey};
use crate::content::ContentBlock;
use crate::error::SolenError;
use crate::policy::ChatVisibility;

/// Normalized inbound message delivered from a channel adapter into the Layer 2 engine pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundMessage {
    /// Originating messaging channel.
    pub channel: ChannelKind,
    /// Canonical validated conversation scope key.
    pub conversation_key: ConversationKey,
    /// Platform-unique event identifier used for idempotency deduplication.
    pub event_id: String,
    /// Optional platform-native message ID for reply threading and message uniqueness.
    pub platform_msg_id: Option<String>,
    /// Platform sender identifier.
    pub sender_id: String,
    /// Display sender label.
    pub sender_name: String,
    /// Group vs direct chat context.
    pub visibility: ChatVisibility,
    /// Whether this message explicitly mentioned or addressed the Bot (`@Bot` / direct chat).
    pub mentions_bot: bool,
    /// Ordered multimodal content blocks.
    pub blocks: Vec<ContentBlock>,
    /// Optional logical model alias override for this turn.
    pub model_alias: Option<String>,
}

/// Explicit vision capability enum avoiding boolean parameters (`max-fn-params-bools = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisionCapability {
    /// At least one enabled candidate for the target model alias supports vision.
    Supported,
    /// No enabled candidate for the target model alias supports vision; skip all image downloads.
    Unsupported,
}

/// Engine-supplied revalidation hook consulted by channel enrichers before each quote or image
/// download so a policy change committed mid-enrichment stops remaining side effects. External
/// enrichment also strictly requires both sync policy tokens: when either is missing the engine
/// skips all quote/image downloads and keeps the plain-text inbound.
pub trait EnrichmentPolicyPort: Send + Sync + std::fmt::Debug {
    /// Returns `Ok(true)` only while the turn's authorization and conversation snapshot is current.
    fn is_current(&self) -> BoxFuture<'_, Result<bool, SolenError>>;
}

/// Actor-scoped bounded enrichment request invoked after RBAC, dedup, pacing, and model route resolution.
#[derive(Debug, Clone)]
pub struct EnrichmentRequest {
    /// Owned deferred enrichment descriptor created during lightweight webhook parsing.
    pub spec: DeferredEnrichment,
    /// Whether the selected model route can consume inline bounded images.
    pub vision: VisionCapability,
    /// Remaining per-turn total media byte budget (shared across debounced merged messages).
    pub max_total_media_bytes: usize,
    /// Mid-enrichment policy probe; `None` only in isolated adapter tests.
    pub policy: Option<Arc<dyn EnrichmentPolicyPort>>,
}

/// Output produced by [`InboundEnrichmentPort::enrich`] to splice into the Actor's turn blocks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrichmentOutcome {
    /// Optional verified same-conversation quote block.
    pub quote: Option<ContentBlock>,
    /// Resolved inline bounded images or safe text placeholders (`[image omitted: ...]`).
    pub image_blocks: Vec<ContentBlock>,
    /// Total image payload bytes held by `image_blocks` (tracked against global media budget).
    pub media_bytes_held: usize,
}

/// Layer 0 port implemented by Layer 1 `solen_channels` adapters and called by Layer 2 `solen_engine`
/// inside the owning Conversation Actor (preserving per-conversation FIFO order).
pub trait InboundEnrichmentPort: Send + Sync {
    /// Channel kind served by this enricher.
    fn channel_kind(&self) -> ChannelKind;
    /// Resolves quote context and (when `vision == Supported`) bounded images under cancellation.
    fn enrich<'a>(
        &'a self,
        request: EnrichmentRequest,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<EnrichmentOutcome, SolenError>>;
}

/// Outbound message payload delivered to an IM or local channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundMessage {
    /// Target conversation scope key.
    pub conversation_key: ConversationKey,
    /// Optional platform message ID to reply to.
    pub reply_to_message_id: Option<String>,
    /// Ordered content blocks to render.
    pub blocks: Vec<ContentBlock>,
}

/// Delivery certainty reported by a channel adapter so `solen_engine` never records undelivered
/// text as sent or blindly resends partially delivered batches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStatus {
    /// All outbound chunks were confirmed accepted by the platform.
    Delivered,
    /// One or more leading chunks were accepted, and a subsequent chunk failed permanently/transiently.
    PartialDelivered,
    /// Network timeout or ambiguous response occurred after HTTP request dispatch; delivery unknown.
    Uncertain,
}

impl DeliveryStatus {
    /// Returns `true` only when every outbound chunk was confirmed accepted by the platform.
    #[must_use]
    pub const fn is_complete(self) -> bool {
        matches!(self, Self::Delivered)
    }

    /// Returns the stable `snake_case` machine identifier for logs and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::PartialDelivered => "partial_delivered",
            Self::Uncertain => "uncertain",
        }
    }
}

/// Structured delivery receipt returned by [`ChannelOutboundPort::send_with_receipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundDeliveryReceipt {
    /// Delivery certainty status.
    pub status: DeliveryStatus,
    /// Primary or last platform-assigned message ID (if returned by platform).
    pub primary_message_id: Option<String>,
    /// All platform-assigned message IDs across chunks (in send order).
    pub message_ids: Vec<String>,
    /// Platform-confirmed text content accepted so far (hard-split continuation chunks are
    /// concatenated directly; confirmed natural-paragraph bubbles retain a `"\n\n"` logical
    /// separator; reflects link stripping, truncation, or partial send).
    pub delivered_text: String,
}

impl OutboundDeliveryReceipt {
    /// Whether any text or message ID was confirmed, even if later chunks were not.
    #[must_use]
    pub fn has_confirmed_delivery(&self) -> bool {
        !self.delivered_text.is_empty() || !self.message_ids.is_empty()
    }

    /// Returns `true` only when this receipt confirms complete platform delivery.
    #[must_use]
    pub const fn is_fully_delivered(&self) -> bool {
        self.status.is_complete()
    }
}

/// Channel outbound delivery port implemented by `solen_channels`.
pub trait ChannelOutboundPort: Send + Sync {
    /// Channel kind served by this outbound adapter.
    fn channel_kind(&self) -> ChannelKind;
    /// Legacy single-send adapters confirm the original text as one delivery.
    /// Multi-chunk adapters must override this and share a private receipt implementation
    /// with [`Self::send`]. Preserve confirmed prefixes, never automatically resend, and
    /// report success from `send` only for [`DeliveryStatus::Delivered`].
    fn send_with_receipt<'a>(
        &'a self,
        message: &'a OutboundMessage,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<OutboundDeliveryReceipt, SolenError>> {
        Box::pin(async move {
            if cancel.is_some_and(CancelTokenPort::is_cancelled) {
                return Err(SolenError::Cancelled {
                    component: "channels",
                });
            }
            let primary_message_id = self.send(message).await?;
            let delivered_text = message
                .blocks
                .iter()
                .filter_map(|block| {
                    if let ContentBlock::Text { text } = block {
                        Some(text.as_str())
                    } else {
                        None
                    }
                })
                .collect::<String>();
            Ok(OutboundDeliveryReceipt {
                status: DeliveryStatus::Delivered,
                message_ids: primary_message_id.iter().cloned().collect(),
                primary_message_id,
                delivered_text,
            })
        })
    }
    /// Reports each accepted chunk synchronously, before attempting any later chunk. The caller
    /// timestamps confirmations on its own clock. Single-send adapters confirm on receipt return.
    fn send_with_confirmations<'a>(
        &'a self,
        message: &'a OutboundMessage,
        cancel: Option<&'a dyn CancelTokenPort>,
        on_confirmed: &'a mut (dyn FnMut() + Send),
    ) -> BoxFuture<'a, Result<OutboundDeliveryReceipt, SolenError>> {
        Box::pin(async move {
            let receipt = self.send_with_receipt(message, cancel).await?;
            if receipt.has_confirmed_delivery() {
                on_confirmed();
            }
            Ok(receipt)
        })
    }
    /// Sends an outbound message and returns an optional platform message identifier.
    fn send<'a>(
        &'a self,
        message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>>;
}

/// Maximum number of pending message handlers per socket; control traffic bypasses this limit.
pub const MAX_WS_INBOUND_TASKS: usize = 16;

/// Explicit observable admission decision returned to Webhook channel adapters so HTTP ACK
/// reflects actual durable-dedup + non-evicting mailbox reservation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundAdmissionOutcome {
    /// Event passed auth, rate limit, persistent dedup, and non-evicting mailbox admission.
    Accepted,
    /// Event (or one of its atomic alias keys) was already admitted earlier.
    Duplicate,
    /// Event was permanently rejected by policy (unauthorized scope, blocked principal, domain mismatch).
    Ignored {
        /// Stable machine-readable denial reason (never contains PII).
        reason: &'static str,
    },
    /// Temporary backpressure (mailbox full, rate limited, or global pending budget saturated); caller must ask platform to retry.
    Busy {
        /// Stable machine-readable busy reason.
        reason: &'static str,
    },
    /// Engine is shutting down and no longer accepting new turns.
    Closing,
}

/// Synchronous post-dedup, pre-actor-wakeup hook executed inside `admit_webhook` strictly once
/// when an event is freshly admitted and committed into its reserved mailbox slot.
///
/// Guarantees happens-before visibility (for example QQ `PassiveSeqTracker` slot activation)
/// before the Conversation Actor can dequeue the turn and invoke outbound `send`.
pub trait AdmissionCommitHook: Send + Sync {
    /// Invoked synchronously right after persistent dedup commits and before the Actor is woken.
    fn on_admitted(&self);
}

/// Owned, channel-scoped deferred enrichment descriptor carried alongside an [`InboundMessage`]
/// so webhook handlers never hold borrowed request slices or pre-fetched multi-MiB image buffers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredEnrichment {
    /// Originating channel kind.
    pub channel: ChannelKind,
    /// Canonical conversation key (used for strict same-conversation verification on quotes).
    pub conversation_key: ConversationKey,
    /// Platform message ID associated with this trigger.
    pub platform_msg_id: String,
    /// Optional platform quote/parent message ID to resolve inside the Actor.
    pub quote_message_id: Option<String>,
    /// Bounded list of owned image locator descriptors (Feishu `image_key` or QQ validated URL).
    pub image_locators: Vec<String>,
}

/// Admission envelope submitted by Webhook adapters into Layer 2 `solen_engine`.
pub struct WebhookAdmissionRequest {
    /// Normalized lightweight inbound message (zero pre-fetched image bytes).
    pub message: InboundMessage,
    /// Additional persistent idempotency alias keys checked and inserted atomically with `message.event_id`
    /// (for example Feishu `["message:<mid>", "event:<eid>"]` or QQ `["msg:<d.id>", "event:<outer_id>"]`).
    pub dedup_keys: Vec<String>,
    /// Optional deferred enrichment work executed inside the Conversation Actor after auth/dedup/vision check.
    pub enrichment: Option<DeferredEnrichment>,
    /// Optional synchronous hook fired once on fresh commit before waking the Actor.
    pub on_admitted: Option<Arc<dyn AdmissionCommitHook>>,
}

/// Inbound message dispatch port decoupling Layer 1 channel adapters from Layer 2 `solen_engine`.
pub trait InboundDispatchPort: Send + Sync {
    /// Compatibility bridge for simple sinks. Production sinks must forward the admission decision.
    fn admit_webhook(
        &self,
        request: WebhookAdmissionRequest,
    ) -> BoxFuture<'_, Result<InboundAdmissionOutcome, SolenError>> {
        Box::pin(async move {
            self.dispatch(request.message).await?;
            if let Some(hook) = request.on_admitted {
                hook.on_admitted();
            }
            Ok(InboundAdmissionOutcome::Accepted)
        })
    }

    /// Submits a normalized [`InboundMessage`] into the Bot dialogue pipeline.
    fn dispatch(&self, message: InboundMessage) -> BoxFuture<'_, Result<(), SolenError>>;
}

/// Authorization outcome for a reverse `WebSocket` channel upgrade request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsAuthDecision {
    /// Caller presented a valid constant-time verified token.
    Authorized,
    /// Caller lacked a token or failed constant-time verification (Fail-Closed).
    Unauthorized,
}

/// Outbound UTF-8 text frame sink bound to a single accepted reverse `WebSocket` session.
pub trait WsFrameSender: Send + Sync {
    /// Enqueues a UTF-8 text frame for delivery over the active `WebSocket` connection.
    ///
    /// # Errors
    /// Returns [`SolenError::Transient`] if the outbound queue is full or the session closed.
    fn send_text(&self, payload: String) -> Result<(), SolenError>;
    /// Requests orderly closure of the underlying `WebSocket` session.
    fn close(&self);
}

/// Reverse `WebSocket` ingress port decoupling Layer 2 `solen_control` from Layer 1 channel adapters.
pub trait ReverseWsIngressPort: Send + Sync + 'static {
    /// Handle control frames immediately, returning only deferred work for the session pool.
    ///
    /// # Errors
    /// Returns the adapter's validation error before any work is queued.
    fn prepare_text_frame(
        self: std::sync::Arc<Self>,
        connection_id: u64,
        payload: String,
    ) -> Result<Option<BoxFuture<'static, Result<(), SolenError>>>, SolenError> {
        Ok(Some(Box::pin(async move {
            self.on_text_frame(connection_id, payload).await
        })))
    }

    /// Channel kind served by this reverse `WebSocket` endpoint.
    fn channel_kind(&self) -> ChannelKind;
    /// Control-plane route path (for example `"/channels/onebot/ws"`).
    fn mount_path(&self) -> &str;
    /// Maximum inbound `WebSocket` frame/message byte ceiling to guard against OOM.
    fn max_frame_bytes(&self) -> usize;
    /// Constant-time token verification using `Authorization: Bearer <token>` or `?access_token=`.
    fn authorize<'a>(
        &'a self,
        authorization_header: Option<&'a str>,
        query_access_token: Option<&'a str>,
    ) -> BoxFuture<'a, Result<WsAuthDecision, SolenError>>;
    /// Registers an accepted reverse `WebSocket` session and returns its unique connection ID.
    fn on_connected(&self, sender: Arc<dyn WsFrameSender>) -> u64;
    /// Handles a single inbound UTF-8 text frame from `connection_id`.
    fn on_text_frame(
        &self,
        connection_id: u64,
        payload: String,
    ) -> BoxFuture<'_, Result<(), SolenError>>;
    /// Cleans up state when `connection_id` disconnects.
    fn on_disconnected(&self, connection_id: u64);
}

/// Safe runtime status snapshot exposed to `/api/v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeStatusSnapshot {
    /// Active conversation actor count.
    pub active_actors: usize,
    /// Registered channel count.
    pub channel_count: usize,
    /// Registered LLM provider count.
    pub provider_count: usize,
    /// Registered tool count.
    pub tool_count: usize,
}

/// Explicit mute transition enum avoiding boolean parameters (`max-fn-params-bools = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MuteState {
    /// Conversation replies are muted.
    Muted,
    /// Conversation replies are active.
    Active,
}

/// Layer 2 engine control port consumed by `solen_control` (keeps L2 crates peer-decoupled).
pub trait BotControlPort: Send + Sync {
    /// Returns a redacted runtime status snapshot.
    fn runtime_status(&self) -> BoxFuture<'_, Result<RuntimeStatusSnapshot, SolenError>>;
    /// Toggles mute state for a conversation.
    fn set_conversation_muted<'a>(
        &'a self,
        key: &'a ConversationKey,
        state: MuteState,
    ) -> BoxFuture<'a, Result<(), SolenError>>;
    /// Clears rolling summary / active context window for a conversation.
    fn clear_conversation_context<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<(), SolenError>>;
}

/// Canonical HTTP status codes returned by a Layer 1 [`WebhookIngressPort`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookHttpStatus {
    /// Request verified and accepted or intentionally acknowledged (`200 OK`).
    Ok,
    /// Malformed JSON, duplicate security fields, or unsupported protocol opcode (`400 Bad Request`).
    BadRequest,
    /// Signature, timestamp replay window, or verification credential failed (`401 Unauthorized`).
    Unauthorized,
    /// Channel misconfigured or operation explicitly forbidden (`403 Forbidden`).
    Forbidden,
    /// Rate limit exceeded on an unauthenticated/challenge path (`429 Too Many Requests`).
    TooManyRequests,
    /// Temporary downstream backpressure, secret/storage outage, or shutting down (`503 Service Unavailable`).
    ServiceUnavailable,
}

/// Platform-agnostic webhook HTTP request headers and raw body bytes forwarded from `solen_control`.
///
/// Implements redacted `Debug` (prints only header presence and body length, never raw bytes or values).
#[derive(Clone, Copy)]
pub struct WebhookRequest<'a> {
    /// Single-value primary signature header mapped by channel declaration.
    pub signature: Option<&'a str>,
    /// Single-value timestamp header mapped by channel declaration.
    pub timestamp: Option<&'a str>,
    /// Single-value optional nonce header (Feishu `X-Lark-Request-Nonce`).
    pub nonce: Option<&'a str>,
    /// Single-value optional auxiliary header (Feishu `X-Lark-Verification-Token` or QQ `X-Bot-Appid`).
    pub auxiliary: Option<&'a str>,
    /// Exact raw HTTP request body bytes (never re-serialized before cryptographic verification).
    pub body: &'a [u8],
}

/// Header names declared by a Layer 1 channel adapter so Layer 2 `solen_control` extracts
/// single-valued headers without hardcoding platform parsing logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebhookHeaderSpec {
    /// Primary cryptographic signature header name (lowercase ASCII).
    pub signature: &'static str,
    /// Signature timestamp header name (lowercase ASCII).
    pub timestamp: &'static str,
    /// Optional nonce header name (lowercase ASCII).
    pub nonce: Option<&'static str>,
    /// Optional auxiliary header name (lowercase ASCII).
    pub auxiliary: Option<&'static str>,
}

/// Structured webhook HTTP response returned to the platform callback sender.
///
/// Implements redacted `Debug` (prints only HTTP status and body byte length, never challenge/tokens).
#[derive(Clone, PartialEq, Eq)]
pub struct WebhookResponse {
    /// HTTP status code mapped by `solen_control`.
    pub status: WebhookHttpStatus,
    /// JSON response body string.
    pub body: String,
}

/// Signed webhook ingress port decoupling HTTP handlers (`solen_control`) from channel adapters.
pub trait WebhookIngressPort: Send + Sync + 'static {
    /// Channel kind served by this webhook endpoint.
    fn channel_kind(&self) -> ChannelKind;
    /// Control-plane mount path (for example `"/channels/feishu/webhook"`).
    fn mount_path(&self) -> &str;
    /// Maximum raw HTTP request body bytes accepted before returning `413 Payload Too Large`.
    fn max_body_bytes(&self) -> usize;
    /// End-to-end request lifecycle deadline in milliseconds (default `2500` ms).
    fn request_deadline_ms(&self) -> u64;
    /// Header names extracted as strictly single-valued headers by Layer 2.
    fn header_spec(&self) -> WebhookHeaderSpec;
    /// Verifies signature/replay window and handles one raw webhook callback payload.
    fn handle_webhook<'a>(
        &'a self,
        request: WebhookRequest<'a>,
    ) -> BoxFuture<'a, Result<WebhookResponse, SolenError>>;
}

impl std::fmt::Debug for WebhookRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookRequest")
            .field("signature", &self.signature.is_some())
            .field("timestamp", &self.timestamp.is_some())
            .field("nonce", &self.nonce.is_some())
            .field("auxiliary", &self.auxiliary.is_some())
            .field("body_len", &self.body.len())
            .finish()
    }
}
impl std::fmt::Debug for WebhookResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{DeliveryStatus, OutboundDeliveryReceipt};

    fn receipt(status: DeliveryStatus) -> OutboundDeliveryReceipt {
        OutboundDeliveryReceipt {
            status,
            primary_message_id: None,
            message_ids: Vec::new(),
            delivered_text: String::new(),
        }
    }

    #[test]
    fn confirmed_prefix_depends_on_text_or_ids_not_completion() {
        assert!(!receipt(DeliveryStatus::Delivered).has_confirmed_delivery());
        let mut partial = receipt(DeliveryStatus::PartialDelivered);
        partial.delivered_text = " ".to_owned();
        assert!(partial.has_confirmed_delivery());
        let mut uncertain = receipt(DeliveryStatus::Uncertain);
        assert!(!uncertain.has_confirmed_delivery());
        uncertain.message_ids.push("10001".to_owned());
        assert!(uncertain.has_confirmed_delivery());
    }

    #[test]
    fn only_delivered_status_counts_as_complete() {
        assert!(DeliveryStatus::Delivered.is_complete());
        assert!(!DeliveryStatus::PartialDelivered.is_complete());
        assert!(!DeliveryStatus::Uncertain.is_complete());
        assert_eq!(DeliveryStatus::Delivered.as_str(), "delivered");
        assert_eq!(
            DeliveryStatus::PartialDelivered.as_str(),
            "partial_delivered"
        );
        assert_eq!(DeliveryStatus::Uncertain.as_str(), "uncertain");
        assert!(receipt(DeliveryStatus::Delivered).is_fully_delivered());
        assert!(!receipt(DeliveryStatus::PartialDelivered).is_fully_delivered());
        assert!(!receipt(DeliveryStatus::Uncertain).is_fully_delivered());
    }

    #[test]
    fn delivered_text_preserves_logical_paragraph_separator_for_confirmed_bubbles() {
        let mut r = receipt(DeliveryStatus::Delivered);
        r.message_ids = vec!["101".to_owned(), "102".to_owned()];
        r.primary_message_id = Some("101".to_owned());
        r.delivered_text = "first bubble\n\nsecond bubble".to_owned();
        assert!(r.has_confirmed_delivery());
        assert!(r.is_fully_delivered());
        assert_eq!(r.delivered_text, "first bubble\n\nsecond bubble");
    }
}

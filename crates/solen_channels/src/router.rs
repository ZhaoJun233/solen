//! Unified multi-channel outbound [`ChannelRouter`] and reserved extension slots (`feishu`, `qq_official`).

use std::collections::BTreeMap;
use std::sync::Arc;

use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::error::SolenError;
use solen_core::ports::{
    BoxFuture, ChannelOutboundPort, OutboundMessage, ReadinessProbe, WebhookIngressPort,
};

use crate::ChannelDescriptor;

/// Routes outbound messages across registered channels (`local`, `onebot_v11`, and reserved
/// `feishu` / `qq_official` extension slots) while enforcing `official:` trust-domain boundaries.
#[derive(Clone, Default)]
pub struct ChannelRouter {
    adapters: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>>,
    descriptors: BTreeMap<ChannelKind, ChannelDescriptor>,
    webhooks: BTreeMap<ChannelKind, Arc<dyn WebhookIngressPort>>,
    probes: Vec<Arc<dyn ReadinessProbe>>,
}

impl std::fmt::Debug for ChannelRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelRouter")
            .field("channels", &self.descriptors.keys().collect::<Vec<_>>())
            .field("webhook_slots", &self.webhooks.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl ChannelRouter {
    /// Creates an empty [`ChannelRouter`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an outbound channel adapter with its human-readable descriptor and optional readiness probe.
    pub fn register_outbound(
        &mut self,
        label: &'static str,
        adapter: Arc<dyn ChannelOutboundPort>,
        probe: Option<Arc<dyn ReadinessProbe>>,
    ) {
        let kind = adapter.channel_kind();
        self.adapters.insert(kind, adapter);
        self.descriptors
            .insert(kind, ChannelDescriptor { kind, label });
        if let Some(p) = probe {
            self.probes.push(p);
        }
    }

    /// Registers an optional webhook ingress extension slot (`feishu` / `qq_official`).
    pub fn register_webhook(&mut self, webhook: Arc<dyn WebhookIngressPort>) {
        self.webhooks.insert(webhook.channel_kind(), webhook);
    }

    /// Looks up a registered webhook ingress slot by [`ChannelKind`].
    #[must_use]
    pub fn webhook(&self, kind: ChannelKind) -> Option<Arc<dyn WebhookIngressPort>> {
        self.webhooks.get(&kind).cloned()
    }

    /// Returns a cloned [`BTreeMap`] of outbound adapters for `EnginePorts` and `ReminderDispatcher`.
    #[must_use]
    pub fn channel_map(&self) -> BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> {
        self.adapters.clone()
    }

    /// Returns all registered channel descriptors in deterministic [`ChannelKind`] order.
    #[must_use]
    pub fn descriptors(&self) -> Vec<ChannelDescriptor> {
        self.descriptors.values().copied().collect()
    }

    /// Resolves the destination [`ChannelKind`] from a canonical [`ConversationKey`] prefix.
    #[must_use]
    pub fn infer_channel_kind(key: &ConversationKey) -> Option<ChannelKind> {
        if key.is_official() {
            return Some(ChannelKind::QqOfficial);
        }
        let raw = key.as_str();
        if raw.starts_with("local:") {
            Some(ChannelKind::Local)
        } else if raw.starts_with("feishu:") {
            Some(ChannelKind::Feishu)
        } else if raw.starts_with("group:") || raw.starts_with("dm:") || raw.starts_with("private:")
        {
            Some(ChannelKind::QqPrivate)
        } else {
            None
        }
    }

    /// Sends an outbound message by inferring its channel from [`OutboundMessage::conversation_key`]
    /// and verifying trust-domain isolation Fail-Closed.
    ///
    /// # Errors
    /// Returns [`SolenError::PolicyDenied`] on trust-domain mismatch or [`SolenError::Permanent`]
    /// if no adapter is registered for the inferred channel.
    pub async fn send_routed(
        &self,
        message: &OutboundMessage,
    ) -> Result<Option<String>, SolenError> {
        let Some(kind) = Self::infer_channel_kind(&message.conversation_key) else {
            return Err(SolenError::Permanent {
                component: "channels",
                detail: "unable to route outbound conversation key prefix".to_owned(),
            });
        };
        if !message.conversation_key.matches_channel_trust_domain(kind) {
            return Err(SolenError::PolicyDenied {
                component: "channels",
                reason: "channel_trust_domain_mismatch",
            });
        }
        let Some(adapter) = self.adapters.get(&kind) else {
            return Err(SolenError::Permanent {
                component: "channels",
                detail: format!("channel '{}' is not registered", kind.as_str()),
            });
        };
        adapter.send(message).await
    }
}

impl ReadinessProbe for ChannelRouter {
    fn component_name(&self) -> &'static str {
        "channels"
    }

    fn is_ready(&self) -> bool {
        !self.adapters.is_empty() && self.probes.iter().all(|probe| probe.is_ready())
    }
}

/// Reserved Fail-Closed extension slot for Phase 3b channels (`Feishu` / `QQ Official`).
#[derive(Debug, Clone, Copy)]
pub struct ReservedWebhookSlot {
    kind: ChannelKind,
}

impl ReservedWebhookSlot {
    /// Creates a reserved webhook slot for Feishu (`ChannelKind::Feishu`).
    #[must_use]
    pub const fn feishu() -> Self {
        Self {
            kind: ChannelKind::Feishu,
        }
    }

    /// Creates a reserved webhook slot for QQ Official (`ChannelKind::QqOfficial`).
    #[must_use]
    pub const fn qq_official() -> Self {
        Self {
            kind: ChannelKind::QqOfficial,
        }
    }
}

impl WebhookIngressPort for ReservedWebhookSlot {
    fn channel_kind(&self) -> ChannelKind {
        self.kind
    }

    fn mount_path(&self) -> &str {
        if self.kind == ChannelKind::Feishu {
            "/channels/feishu/webhook"
        } else {
            "/channels/qq-official/webhook"
        }
    }
    fn max_body_bytes(&self) -> usize {
        262_144
    }
    fn request_deadline_ms(&self) -> u64 {
        2500
    }
    fn header_spec(&self) -> solen_core::ports::WebhookHeaderSpec {
        use solen_core::ports::WebhookHeaderSpec;
        if self.kind == ChannelKind::Feishu {
            WebhookHeaderSpec {
                signature: "x-lark-signature",
                timestamp: "x-lark-request-timestamp",
                nonce: Some("x-lark-request-nonce"),
                auxiliary: Some("x-lark-verification-token"),
            }
        } else {
            WebhookHeaderSpec {
                signature: "x-signature-ed25519",
                timestamp: "x-signature-timestamp",
                nonce: None,
                auxiliary: Some("x-bot-appid"),
            }
        }
    }
    fn handle_webhook<'a>(
        &'a self,
        _request: solen_core::ports::WebhookRequest<'a>,
    ) -> BoxFuture<'a, Result<solen_core::ports::WebhookResponse, SolenError>> {
        let kind_name = self.kind.as_str();
        Box::pin(async move {
            Err(SolenError::PolicyDenied {
                component: "channels",
                reason: if kind_name == "qq_official" {
                    "qq_official_slot_disabled"
                } else {
                    "feishu_slot_disabled"
                },
            })
        })
    }
}

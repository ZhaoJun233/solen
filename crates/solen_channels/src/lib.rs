//! Layer 1 messaging channel adapters (`Local` in Phase 1; `OneBot` v11, `Feishu`, and `QQ Official`
//! follow in Phase 3).
//!
//! Workbench channel (`workspace:owner`) is retired per RFC 0002.

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use solen_core::channel::{ChannelKind, ConversationKey, ConversationKeyError};
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::policy::ChatVisibility;
use solen_core::ports::{
    BoxFuture, ChannelOutboundPort, InboundMessage, OutboundMessage, ReadinessProbe,
};
use uuid::Uuid;

/// Static descriptor for a registered platform channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelDescriptor {
    /// Channel trust boundary classification.
    pub kind: ChannelKind,
    /// Human-readable adapter label.
    pub label: &'static str,
}

/// Registry of enabled channel adapters (`Local` in Phase 1; `OneBot` v11 first in Phase 3a).
#[derive(Debug, Clone, Default)]
pub struct ChannelRegistry {
    channels: Vec<ChannelDescriptor>,
}

impl ChannelRegistry {
    /// Creates a baseline registry containing the synthetic local channel.
    #[must_use]
    pub fn baseline() -> Self {
        Self {
            channels: vec![ChannelDescriptor {
                kind: ChannelKind::Local,
                label: "Synthetic Local Channel",
            }],
        }
    }

    /// Returns registered channel descriptors.
    #[must_use]
    pub fn descriptors(&self) -> &[ChannelDescriptor] {
        &self.channels
    }
}

impl ReadinessProbe for ChannelRegistry {
    fn component_name(&self) -> &'static str {
        "channels"
    }

    fn is_ready(&self) -> bool {
        !self.channels.is_empty()
    }
}

/// In-process local channel adapter powering `solen chat` and end-to-end integration tests.
#[derive(Clone)]
pub struct LocalChannel {
    instance_id: String,
    delivered: Arc<Mutex<Vec<OutboundMessage>>>,
    seq: Arc<AtomicU64>,
}

impl Default for LocalChannel {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for LocalChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.delivered.lock().map_or(0, |v| v.len());
        f.debug_struct("LocalChannel")
            .field("instance_id", &self.instance_id)
            .field("delivered_count", &count)
            .finish_non_exhaustive()
    }
}

impl LocalChannel {
    /// Creates a fresh [`LocalChannel`] adapter with a unique per-instance ID prefix so repeated
    /// CLI runs never collide in persistent `inbound_dedup` or `messages.platform_msg_id`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            instance_id: Uuid::new_v4().simple().to_string(),
            delivered: Arc::new(Mutex::new(Vec::new())),
            seq: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Builds a normalized [`InboundMessage`] targeting `local:<session_id>`.
    ///
    /// # Errors
    /// Returns [`ConversationKeyError`] when `session_id` produces an invalid conversation key.
    pub fn build_inbound(
        &self,
        session_id: &str,
        sender_id: &str,
        sender_name: &str,
        text: impl Into<String>,
        model_alias: Option<String>,
    ) -> Result<InboundMessage, ConversationKeyError> {
        let trimmed = session_id.trim();
        let raw_key = if trimmed.starts_with("local:") {
            trimmed.to_owned()
        } else {
            format!("local:{trimmed}")
        };
        let conversation_key = ConversationKey::parse(raw_key)?;
        let id = self.seq.fetch_add(1, Ordering::AcqRel);
        let prefix = &self.instance_id;
        Ok(InboundMessage {
            channel: ChannelKind::Local,
            conversation_key,
            event_id: format!("local-evt-{prefix}-{id}"),
            platform_msg_id: Some(format!("local-in-{prefix}-{id}")),
            sender_id: sender_id.to_owned(),
            sender_name: sender_name.to_owned(),
            visibility: ChatVisibility::Direct,
            mentions_bot: true,
            blocks: vec![ContentBlock::Text { text: text.into() }],
            model_alias,
        })
    }

    /// Returns a snapshot of all outbound messages delivered through this channel.
    #[must_use]
    pub fn delivered_messages(&self) -> Vec<OutboundMessage> {
        self.delivered
            .lock()
            .map_or_else(|_| Vec::new(), |guard| guard.clone())
    }

    /// Drains and returns all delivered outbound messages.
    #[must_use]
    pub fn take_delivered(&self) -> Vec<OutboundMessage> {
        self.delivered
            .lock()
            .map_or_else(|_| Vec::new(), |mut guard| std::mem::take(&mut *guard))
    }
}

impl ChannelOutboundPort for LocalChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Local
    }

    fn send<'a>(
        &'a self,
        message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move {
            let id = self.seq.fetch_add(1, Ordering::AcqRel);
            if let Ok(mut guard) = self.delivered.lock() {
                guard.push(message.clone());
            }
            Ok(Some(format!("local-out-{}-{id}", self.instance_id)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{ChannelRegistry, LocalChannel};
    use solen_core::channel::ChannelKind;
    use solen_core::content::ContentBlock;
    use solen_core::ports::{ChannelOutboundPort, OutboundMessage, ReadinessProbe};

    #[test]
    fn baseline_registry_is_ready_with_local_channel() {
        let registry = ChannelRegistry::baseline();
        assert_eq!(registry.descriptors().len(), 1);
        assert_eq!(
            registry.descriptors().first().map(|d| d.kind),
            Some(ChannelKind::Local)
        );
        assert!(registry.is_ready());
    }

    #[test]
    fn local_channel_builds_valid_inbound_and_records_outbound() {
        let ch = LocalChannel::new();
        let inbound = ch
            .build_inbound("cli-default", "owner", "Owner", "hello", None)
            .expect("valid local inbound");
        assert_eq!(inbound.channel, ChannelKind::Local);
        assert_eq!(inbound.conversation_key.as_str(), "local:cli-default");
        assert!(inbound.mentions_bot);
        assert_eq!(ch.channel_kind(), ChannelKind::Local);

        let outbound = OutboundMessage {
            conversation_key: inbound.conversation_key,
            reply_to_message_id: inbound.platform_msg_id,
            blocks: vec![ContentBlock::Text {
                text: "world".to_owned(),
            }],
        };
        let fut = ch.send(&outbound);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut pinned = fut;
        match pinned.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(Ok(Some(msg_id))) => {
                assert!(msg_id.starts_with("local-out-"));
            }
            std::task::Poll::Ready(other) => {
                panic!("expected immediate ready outbound send, got {other:?}")
            }
            std::task::Poll::Pending => panic!("local channel send should not pend"),
        }
        assert_eq!(ch.take_delivered().len(), 1);
        assert!(ch.delivered_messages().is_empty());
    }
}

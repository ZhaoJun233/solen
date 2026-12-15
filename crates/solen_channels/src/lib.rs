//! Layer 1 messaging channel adapters (`OneBot` v11, `Local`, followed by `Feishu` and `QQ Official`).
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

use solen_core::channel::ChannelKind;
use solen_core::ports::ReadinessProbe;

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

#[cfg(test)]
mod tests {
    use super::ChannelRegistry;
    use solen_core::channel::ChannelKind;
    use solen_core::ports::ReadinessProbe;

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
}

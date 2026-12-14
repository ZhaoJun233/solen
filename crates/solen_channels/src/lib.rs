//! Layer 1 messaging channel adapters (`OneBot` v11, QQ Official, Feishu, Local, Owner Workspace).

#![cfg_attr(
    not(test),
    deny(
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

/// Registry of enabled channel adapters (expanded with live transports in Phase 3).
#[derive(Debug, Clone, Default)]
pub struct ChannelRegistry {
    channels: Vec<ChannelDescriptor>,
}

impl ChannelRegistry {
    /// Creates a registry containing the default baseline owner workbench and local channel.
    #[must_use]
    pub fn phase0_baseline() -> Self {
        Self {
            channels: vec![
                ChannelDescriptor {
                    kind: ChannelKind::OwnerWorkspace,
                    label: "Owner Workbench (workspace:owner)",
                },
                ChannelDescriptor {
                    kind: ChannelKind::Local,
                    label: "Synthetic Local Channel",
                },
            ],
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
    use solen_core::ports::ReadinessProbe;

    #[test]
    fn baseline_registry_is_ready() {
        let registry = ChannelRegistry::phase0_baseline();
        assert_eq!(registry.descriptors().len(), 2);
        assert!(registry.is_ready());
    }
}

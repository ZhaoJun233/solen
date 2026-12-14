//! Layer 2 conversation pacing, layered memory, and persistent Agent session engine.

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

use solen_core::ports::ReadinessProbe;

/// Pure domain defaults for reply pacing restraint (expanded in Phase 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyPacingDefaults {
    /// Percentage probability (`0..=100`) of unsolicited group interjection.
    pub group_interjection_probability: u8,
    /// Cooldown seconds after completing an interjection.
    pub group_interjection_cooldown_secs: u32,
}

impl Default for ReplyPacingDefaults {
    fn default() -> Self {
        Self {
            group_interjection_probability: 20,
            group_interjection_cooldown_secs: 30,
        }
    }
}

/// Engine runtime state handle (Phase 0 skeleton).
#[derive(Debug, Clone, Default)]
pub struct EngineRuntime {
    pacing: ReplyPacingDefaults,
}

impl EngineRuntime {
    /// Creates an engine runtime with conservative pacing defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pacing: ReplyPacingDefaults {
                group_interjection_probability: 20,
                group_interjection_cooldown_secs: 30,
            },
        }
    }

    /// Returns the configured pacing defaults.
    #[must_use]
    pub const fn pacing_defaults(&self) -> ReplyPacingDefaults {
        self.pacing
    }
}

impl ReadinessProbe for EngineRuntime {
    fn component_name(&self) -> &'static str {
        "engine"
    }

    fn is_ready(&self) -> bool {
        self.pacing.group_interjection_probability <= 100
    }
}

#[cfg(test)]
mod tests {
    use super::EngineRuntime;
    use solen_core::ports::ReadinessProbe;

    #[test]
    fn conservative_pacing_defaults_are_ready() {
        let engine = EngineRuntime::new();
        assert_eq!(engine.pacing_defaults().group_interjection_probability, 20);
        assert!(engine.is_ready());
    }
}

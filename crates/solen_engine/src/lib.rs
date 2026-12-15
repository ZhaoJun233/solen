//! Layer 2 pure Bot runtime (7-stage message pipeline, per-conversation Actor/Mailbox,
//! conservative reply pacing, and bounded memory assembly).
//!
//! Contains zero direct database, HTTP, or process IO; interacts with Layer 1 adapters strictly
//! through `solen_core::ports`.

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

use solen_core::ports::ReadinessProbe;

/// Default bounded per-conversation actor mailbox capacity.
pub const DEFAULT_MAILBOX_CAPACITY: usize = 32;
/// Default maximum tool rounds inside a single bounded Bot turn.
pub const DEFAULT_MAX_TOOL_ROUNDS: u8 = 6;
/// Hard ceiling for tool rounds inside a single Bot turn.
pub const HARD_MAX_TOOL_ROUNDS: u8 = 12;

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

/// Pure Bot engine runtime state handle (Phase 0.5 baseline).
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
    use super::{
        DEFAULT_MAILBOX_CAPACITY, DEFAULT_MAX_TOOL_ROUNDS, EngineRuntime, HARD_MAX_TOOL_ROUNDS,
    };
    use solen_core::ports::ReadinessProbe;

    #[test]
    fn conservative_pacing_and_turn_bounds_are_ready() {
        let engine = EngineRuntime::new();
        assert_eq!(engine.pacing_defaults().group_interjection_probability, 20);
        assert_eq!(DEFAULT_MAILBOX_CAPACITY, 32);
        const { assert!(DEFAULT_MAX_TOOL_ROUNDS <= HARD_MAX_TOOL_ROUNDS) };
        assert!(engine.is_ready());
    }
}

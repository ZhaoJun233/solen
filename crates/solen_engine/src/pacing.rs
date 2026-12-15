//! Pure state machine controlling conservative reply pacing and group interjection cooldowns.

use solen_core::policy::ChatVisibility;

/// Pure domain defaults for reply pacing restraint.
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

/// Outcome of evaluating whether the Bot should reply to a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacingDecision {
    /// Proceed with generating and sending a reply.
    Reply,
    /// Suppress reply because the conversation is muted.
    SuppressedMuted,
    /// Suppress unsolicited group interjection due to cooldown or restraint probability.
    SuppressedPacing,
}

/// Mute state passed to the pure pacing state machine (avoids bare `bool` params).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConversationMute {
    /// Conversation is active.
    Active,
    /// Conversation is muted.
    Muted,
}

/// Whether the inbound message explicitly addressed or mentioned the Bot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MentionKind {
    /// Explicitly `@Bot` mentioned or directly addressed.
    Addressed,
    /// Ambient group chatter without explicit mention.
    Ambient,
}

/// Per-conversation reply pacing state machine driven purely by injected timestamps.
#[derive(Debug, Clone, Default)]
pub struct ReplyPacingState {
    last_interjection_unix: Option<i64>,
    observed_ambient_turns: u64,
}

impl ReplyPacingState {
    /// Evaluates whether the Bot should respond to an inbound message.
    #[must_use]
    pub fn evaluate(
        &mut self,
        defaults: ReplyPacingDefaults,
        visibility: ChatVisibility,
        mention: MentionKind,
        mute: ConversationMute,
        now_unix: i64,
    ) -> PacingDecision {
        if mute == ConversationMute::Muted {
            return PacingDecision::SuppressedMuted;
        }
        if visibility == ChatVisibility::Direct || mention == MentionKind::Addressed {
            return PacingDecision::Reply;
        }
        if defaults.group_interjection_probability == 0 {
            return PacingDecision::SuppressedPacing;
        }
        if let Some(last_unix) = self.last_interjection_unix {
            let cooldown = i64::from(defaults.group_interjection_cooldown_secs);
            if now_unix.saturating_sub(last_unix) < cooldown {
                return PacingDecision::SuppressedPacing;
            }
        }
        self.observed_ambient_turns = self.observed_ambient_turns.saturating_add(1);
        let bucket =
            u8::try_from(self.observed_ambient_turns.saturating_mul(37) % 100).unwrap_or(99);
        if bucket < defaults.group_interjection_probability {
            self.last_interjection_unix = Some(now_unix);
            PacingDecision::Reply
        } else {
            PacingDecision::SuppressedPacing
        }
    }
}

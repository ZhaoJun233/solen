//! Pure state machine controlling conservative reply pacing, group interjection cooldowns,
//! `official:` trust-domain restraint, and per-conversation `pacing_json` overrides.

use std::time::Duration;

use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::{
    ConversationPacingOverride, EngineSettings, MAX_GROUP_DEBOUNCE_MESSAGES, MAX_GROUP_DEBOUNCE_MS,
    MAX_GROUP_INTERJECTION_PROBABILITY, MIN_GROUP_INTERJECTION_COOLDOWN_SECS,
};
use solen_core::policy::ChatVisibility;

/// Fixed maximum consecutive unmentioned follow-up turns within a post-mention window.
pub(crate) const GROUP_FOLLOWUP_MAX_TURNS: u8 = 2;

/// Internal reason a turn was admitted for reply generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyTriggerKind {
    /// Direct chat or explicit `@Bot` mention.
    Direct,
    /// Private QQ group message quoting a confirmed self-authored Bot message.
    TrustedQuote,
    /// Unmentioned private QQ group turn inside the active post-mention follow-up window.
    FollowUp,
    /// Existing group pacing outside `OneBot` carries no QQ-specific reply restrictions.
    Ambient,
    /// Unsolicited `OneBot` group interjection admitted by probability and cooldown.
    Interjection,
}

impl ReplyTriggerKind {
    /// Returns `true` for unaddressed turns subject to read-only tool gating and `[NO_REPLY]` yield.
    pub(crate) const fn is_unaddressed(self) -> bool {
        matches!(self, Self::FollowUp | Self::Interjection)
    }
}

/// Whether the turn's trigger message carries a verified quote of a self-authored Bot message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuoteAttribution {
    /// Trigger quotes a confirmed self-authored message in the same private group.
    QuotesBot,
    /// Trigger does not carry a verified self-quote.
    NotQuotingBot,
}

/// Internal input bundle for evaluating full group pacing including trusted quotes and follow-ups.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GroupPacingInput<'a> {
    pub(crate) defaults: ReplyPacingDefaults,
    pub(crate) channel: ChannelKind,
    pub(crate) conversation_key: &'a ConversationKey,
    pub(crate) visibility: ChatVisibility,
    pub(crate) mention: MentionKind,
    pub(crate) quote: QuoteAttribution,
    pub(crate) mute: ConversationMute,
    pub(crate) now_monotonic: Duration,
    pub(crate) followup_window_secs: u32,
    pub(crate) summary_epoch: u64,
}

/// Injectable deterministic percentile source (`0..100`) for unsolicited group interjections.
pub trait InterjectionDecider: Send + Sync {
    /// Returns a percentile bucket in `0..100` for the given ambient observation count.
    fn roll_percentile(&self, observed_ambient_turns: u64) -> u8;
}

/// Default deterministic pseudo-uniform percentile decider (zero RNG dependency).
#[derive(Debug, Default, Clone, Copy)]
pub struct DeterministicInterjectionDecider;

impl InterjectionDecider for DeterministicInterjectionDecider {
    fn roll_percentile(&self, observed_ambient_turns: u64) -> u8 {
        u8::try_from(observed_ambient_turns.saturating_mul(37) % 100).unwrap_or(99)
    }
}

/// Pure domain defaults for reply pacing restraint and group burst debounce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyPacingDefaults {
    /// Whether unsolicited ambient group interjection without `@Bot` is enabled (default `false`).
    pub group_interjection_enabled: bool,
    /// Conservative percentage probability (`0..=20`) of unsolicited group interjection.
    pub group_interjection_probability: u8,
    /// Conservative cooldown floor (`>= 30s`) after completing an interjection.
    pub group_interjection_cooldown_secs: u32,
    /// Short burst debounce coalescing window for group chats in milliseconds (default `400`).
    pub group_debounce_ms: u64,
    /// Maximum messages coalesced per burst window to prevent starvation (default `8`).
    pub group_debounce_max_messages: usize,
}

impl Default for ReplyPacingDefaults {
    fn default() -> Self {
        Self {
            group_interjection_enabled: false,
            group_interjection_probability: MAX_GROUP_INTERJECTION_PROBABILITY,
            group_interjection_cooldown_secs: MIN_GROUP_INTERJECTION_COOLDOWN_SECS,
            group_debounce_ms: 400,
            group_debounce_max_messages: 8,
        }
    }
}

impl ReplyPacingDefaults {
    /// Derives conservative pacing defaults from [`EngineSettings`], enforcing hard caps.
    #[must_use]
    pub const fn from_engine_settings(settings: &EngineSettings) -> Self {
        let prob = if settings.group_interjection_probability > MAX_GROUP_INTERJECTION_PROBABILITY {
            MAX_GROUP_INTERJECTION_PROBABILITY
        } else {
            settings.group_interjection_probability
        };
        let cooldown =
            if settings.group_interjection_cooldown_secs < MIN_GROUP_INTERJECTION_COOLDOWN_SECS {
                MIN_GROUP_INTERJECTION_COOLDOWN_SECS
            } else {
                settings.group_interjection_cooldown_secs
            };
        let debounce_ms = if settings.group_debounce_ms > MAX_GROUP_DEBOUNCE_MS {
            MAX_GROUP_DEBOUNCE_MS
        } else {
            settings.group_debounce_ms
        };
        let debounce_max = if settings.group_debounce_max_messages == 0 {
            1
        } else if settings.group_debounce_max_messages > MAX_GROUP_DEBOUNCE_MESSAGES {
            MAX_GROUP_DEBOUNCE_MESSAGES
        } else {
            settings.group_debounce_max_messages
        };
        Self {
            group_interjection_enabled: settings.group_interjection_enabled,
            group_interjection_probability: prob,
            group_interjection_cooldown_secs: cooldown,
            group_debounce_ms: debounce_ms,
            group_debounce_max_messages: debounce_max,
        }
    }

    /// Merges a validated per-conversation [`ConversationPacingOverride`] while strictly clamping
    /// conservative probability (`<= 20%`) and cooldown (`>= 30s`) invariants.
    #[must_use]
    pub fn apply_override(&self, ov: &ConversationPacingOverride) -> Self {
        Self {
            group_interjection_enabled: ov
                .interjection_enabled
                .unwrap_or(self.group_interjection_enabled),
            group_interjection_probability: ov
                .interjection_probability
                .unwrap_or(self.group_interjection_probability)
                .min(MAX_GROUP_INTERJECTION_PROBABILITY),
            group_interjection_cooldown_secs: ov
                .interjection_cooldown_secs
                .unwrap_or(self.group_interjection_cooldown_secs)
                .max(MIN_GROUP_INTERJECTION_COOLDOWN_SECS),
            group_debounce_ms: ov
                .debounce_ms
                .unwrap_or(self.group_debounce_ms)
                .min(MAX_GROUP_DEBOUNCE_MS),
            group_debounce_max_messages: ov
                .debounce_max_messages
                .unwrap_or(self.group_debounce_max_messages)
                .clamp(1, MAX_GROUP_DEBOUNCE_MESSAGES),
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
    /// Suppress unsolicited group interjection due to disabled flag, `official:` domain, cooldown, or probability.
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

/// Typed input bundle for evaluating reply pacing within a specific conversation scope.
#[derive(Debug, Clone, Copy)]
pub struct PacingInput<'a> {
    /// Effective pacing defaults (after applying any validated `pacing_json` override).
    pub defaults: ReplyPacingDefaults,
    /// Canonical conversation scope key (`official:` never allows unsolicited ambient replies).
    pub conversation_key: &'a ConversationKey,
    /// Group vs direct visibility.
    pub visibility: ChatVisibility,
    /// Explicit `@Bot` mention vs ambient group chatter.
    pub mention: MentionKind,
    /// Conversation mute state.
    pub mute: ConversationMute,
    /// Elapsed time from the supervisor's monotonic clock origin.
    pub now_monotonic: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FollowUpWindow {
    started_at: Duration,
    used_turns: u8,
    summary_epoch: u64,
}

/// Per-conversation reply pacing state machine driven purely by injected timestamps and decider.
#[derive(Debug, Clone, Default)]
pub struct ReplyPacingState {
    last_interjection: Option<Duration>,
    observed_ambient_turns: u64,
    followup: Option<FollowUpWindow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrustScope {
    Private,
    Official,
}

impl ReplyPacingState {
    /// Evaluates whether the Bot should respond to an inbound message in a private scope
    /// using the default deterministic percentile decider.
    #[must_use]
    pub fn evaluate(
        &mut self,
        defaults: ReplyPacingDefaults,
        visibility: ChatVisibility,
        mention: MentionKind,
        mute: ConversationMute,
        now_monotonic: Duration,
    ) -> PacingDecision {
        let decider = DeterministicInterjectionDecider;
        self.evaluate_core(
            defaults,
            TrustScope::Private,
            visibility,
            mention,
            mute,
            now_monotonic,
            &decider,
        )
    }

    /// Actors keep the percentile sequence locally but share the deadline across eviction and clear.
    pub(crate) fn evaluate_with_shared_cooldown(
        &mut self,
        input: PacingInput<'_>,
        decider: &dyn InterjectionDecider,
    ) -> PacingDecision {
        let decision = self.evaluate_for_scope(input, decider);
        self.last_interjection = None;
        decision
    }

    /// Opens or resets the post-mention follow-up window after a confirmed explicit direct reply.
    pub(crate) fn open_followup_window(&mut self, now_monotonic: Duration, summary_epoch: u64) {
        self.followup = Some(FollowUpWindow {
            started_at: now_monotonic,
            used_turns: 0,
            summary_epoch,
        });
    }

    pub(crate) fn followup_epoch_current(&mut self, summary_epoch: u64) -> bool {
        if self
            .followup
            .is_some_and(|window| window.summary_epoch != summary_epoch)
        {
            self.followup = None;
        }
        self.followup.is_some()
    }

    pub(crate) fn followup_until(&self, window_secs: u32) -> Duration {
        self.followup.map_or(Duration::ZERO, |window| {
            window
                .started_at
                .saturating_add(Duration::from_secs(u64::from(window_secs)))
        })
    }

    fn followup_window_current(
        &mut self,
        now_monotonic: Duration,
        summary_epoch: u64,
        window_secs: u32,
    ) -> bool {
        if !self.followup_epoch_current(summary_epoch) {
            return false;
        }
        let valid = now_monotonic < self.followup_until(window_secs);
        if !valid {
            self.followup = None;
        }
        valid
    }
    pub(crate) fn confirm_followup(&mut self) {
        if let Some(window) = &mut self.followup {
            window.used_turns = window.used_turns.saturating_add(1);
        }
    }

    /// Evaluates full turn pacing including trusted quotes and the bounded follow-up window for
    /// private unmuted `QqPrivate` groups while keeping `official:`, muted, and other channels isolated.
    pub(crate) fn evaluate_group_turn(
        &mut self,
        input: GroupPacingInput<'_>,
        decider: &dyn InterjectionDecider,
    ) -> Result<ReplyTriggerKind, PacingDecision> {
        if input.mute == ConversationMute::Muted {
            return Err(PacingDecision::SuppressedMuted);
        }
        if input.visibility == ChatVisibility::Direct || input.mention == MentionKind::Addressed {
            return Ok(ReplyTriggerKind::Direct);
        }
        if input.conversation_key.is_official() {
            return Err(PacingDecision::SuppressedPacing);
        }
        if input.channel == ChannelKind::QqPrivate && input.visibility == ChatVisibility::Group {
            if input.quote == QuoteAttribution::QuotesBot {
                return Ok(ReplyTriggerKind::TrustedQuote);
            }
            if self.followup_window_current(
                input.now_monotonic,
                input.summary_epoch,
                input.followup_window_secs,
            ) && let Some(window) = self.followup
            {
                return if window.used_turns < GROUP_FOLLOWUP_MAX_TURNS {
                    Ok(ReplyTriggerKind::FollowUp)
                } else {
                    Err(PacingDecision::SuppressedPacing)
                };
            }
        }
        match self.evaluate_with_shared_cooldown(
            PacingInput {
                defaults: input.defaults,
                conversation_key: input.conversation_key,
                visibility: input.visibility,
                mention: input.mention,
                mute: input.mute,
                now_monotonic: input.now_monotonic,
            },
            decider,
        ) {
            PacingDecision::Reply if input.channel == ChannelKind::QqPrivate => {
                Ok(ReplyTriggerKind::Interjection)
            }
            PacingDecision::Reply => Ok(ReplyTriggerKind::Ambient),
            other @ (PacingDecision::SuppressedMuted | PacingDecision::SuppressedPacing) => {
                Err(other)
            }
        }
    }

    /// Evaluates whether the Bot should respond within `input.conversation_key`, strictly blocking
    /// unsolicited ambient interjections for muted conversations and the `official:` trust domain.
    #[must_use]
    pub fn evaluate_for_scope(
        &mut self,
        input: PacingInput<'_>,
        decider: &dyn InterjectionDecider,
    ) -> PacingDecision {
        let trust = if input.conversation_key.is_official() {
            TrustScope::Official
        } else {
            TrustScope::Private
        };
        self.evaluate_core(
            input.defaults,
            trust,
            input.visibility,
            input.mention,
            input.mute,
            input.now_monotonic,
            decider,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper consolidates legacy evaluate and scoped PacingInput paths"
    )]
    fn evaluate_core(
        &mut self,
        defaults: ReplyPacingDefaults,
        trust: TrustScope,
        visibility: ChatVisibility,
        mention: MentionKind,
        mute: ConversationMute,
        now_monotonic: Duration,
        decider: &dyn InterjectionDecider,
    ) -> PacingDecision {
        if mute == ConversationMute::Muted {
            return PacingDecision::SuppressedMuted;
        }
        if visibility == ChatVisibility::Direct || mention == MentionKind::Addressed {
            return PacingDecision::Reply;
        }
        // Unsolicited ambient group interjection is forbidden in the `official:` trust domain.
        if trust == TrustScope::Official {
            return PacingDecision::SuppressedPacing;
        }
        if !defaults.group_interjection_enabled || defaults.group_interjection_probability == 0 {
            return PacingDecision::SuppressedPacing;
        }
        let effective_prob = defaults
            .group_interjection_probability
            .min(MAX_GROUP_INTERJECTION_PROBABILITY);
        let effective_cooldown = defaults
            .group_interjection_cooldown_secs
            .max(MIN_GROUP_INTERJECTION_COOLDOWN_SECS);
        if let Some(last) = self.last_interjection
            && now_monotonic.saturating_sub(last)
                < Duration::from_secs(u64::from(effective_cooldown))
        {
            return PacingDecision::SuppressedPacing;
        }
        self.observed_ambient_turns = self.observed_ambient_turns.saturating_add(1);
        let bucket = decider.roll_percentile(self.observed_ambient_turns) % 100;
        if bucket < effective_prob {
            self.last_interjection = Some(now_monotonic);
            PacingDecision::Reply
        } else {
            PacingDecision::SuppressedPacing
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use solen_core::channel::{ChannelKind, ConversationKey};
    use solen_core::config::ConversationPacingOverride;
    use solen_core::policy::ChatVisibility;

    use super::{
        ConversationMute, GroupPacingInput, InterjectionDecider, MentionKind, PacingDecision,
        PacingInput, QuoteAttribution, ReplyPacingDefaults, ReplyPacingState, ReplyTriggerKind,
    };

    struct FixedDecider(u8);
    impl InterjectionDecider for FixedDecider {
        fn roll_percentile(&self, _observed_ambient_turns: u64) -> u8 {
            self.0
        }
    }

    #[test]
    fn unsolicited_group_interjection_is_off_by_default_and_forbidden_for_official_or_muted() {
        let mut state = ReplyPacingState::default();
        let private_group = ConversationKey::parse("group:10001").expect("group");
        let official_group = ConversationKey::parse("official:group:10001").expect("official");
        let always_hit = FixedDecider(0);

        // Default disables unsolicited interjection even if decider rolls 0.
        assert_eq!(
            state.evaluate_for_scope(
                PacingInput {
                    defaults: ReplyPacingDefaults::default(),
                    conversation_key: &private_group,
                    visibility: ChatVisibility::Group,
                    mention: MentionKind::Ambient,
                    mute: ConversationMute::Active,
                    now_monotonic: Duration::ZERO,
                },
                &always_hit,
            ),
            PacingDecision::SuppressedPacing
        );

        // Enabled pacing allows private group interjection, then enforces >= 30s cooldown.
        let enabled = ReplyPacingDefaults {
            group_interjection_enabled: true,
            group_interjection_probability: 15,
            group_interjection_cooldown_secs: 30,
            ..ReplyPacingDefaults::default()
        };
        assert_eq!(
            state.evaluate_for_scope(
                PacingInput {
                    defaults: enabled,
                    conversation_key: &private_group,
                    visibility: ChatVisibility::Group,
                    mention: MentionKind::Ambient,
                    mute: ConversationMute::Active,
                    now_monotonic: Duration::ZERO,
                },
                &always_hit,
            ),
            PacingDecision::Reply
        );
        assert_eq!(
            state.evaluate_for_scope(
                PacingInput {
                    defaults: enabled,
                    conversation_key: &private_group,
                    visibility: ChatVisibility::Group,
                    mention: MentionKind::Ambient,
                    mute: ConversationMute::Active,
                    now_monotonic: Duration::from_millis(29_999),
                },
                &always_hit,
            ),
            PacingDecision::SuppressedPacing
        );
        assert_eq!(
            state.evaluate_for_scope(
                PacingInput {
                    defaults: enabled,
                    conversation_key: &private_group,
                    visibility: ChatVisibility::Group,
                    mention: MentionKind::Ambient,
                    mute: ConversationMute::Active,
                    now_monotonic: Duration::from_secs(30),
                },
                &always_hit,
            ),
            PacingDecision::Reply
        );

        // `official:` domain NEVER triggers unsolicited ambient interjection even when enabled.
        let mut official_state = ReplyPacingState::default();
        assert_eq!(
            official_state.evaluate_for_scope(
                PacingInput {
                    defaults: enabled,
                    conversation_key: &official_group,
                    visibility: ChatVisibility::Group,
                    mention: MentionKind::Ambient,
                    mute: ConversationMute::Active,
                    now_monotonic: Duration::from_mins(1),
                },
                &always_hit,
            ),
            PacingDecision::SuppressedPacing
        );

        // Muted group suppresses even explicit @Bot mentions.
        assert_eq!(
            state.evaluate_for_scope(
                PacingInput {
                    defaults: enabled,
                    conversation_key: &private_group,
                    visibility: ChatVisibility::Group,
                    mention: MentionKind::Addressed,
                    mute: ConversationMute::Muted,
                    now_monotonic: Duration::from_mins(1),
                },
                &always_hit,
            ),
            PacingDecision::SuppressedMuted
        );
    }

    #[test]
    fn conversation_pacing_override_clamps_to_conservative_bounds() {
        let base = ReplyPacingDefaults::default();
        let merged = base.apply_override(&ConversationPacingOverride {
            debounce_ms: Some(150),
            debounce_max_messages: Some(4),
            interjection_enabled: Some(true),
            interjection_probability: Some(99),
            interjection_cooldown_secs: Some(5),
        });
        assert!(merged.group_interjection_enabled);
        assert_eq!(merged.group_interjection_probability, 20);
        assert_eq!(merged.group_interjection_cooldown_secs, 30);
        assert_eq!(merged.group_debounce_ms, 150);
        assert_eq!(merged.group_debounce_max_messages, 4);
    }

    #[test]
    fn followup_window_trusted_quote_and_channel_isolation_state_machine() {
        let mut state = ReplyPacingState::default();
        let private_group = ConversationKey::parse("group:10001").expect("group");
        let always_hit = FixedDecider(0);
        let interject_on = ReplyPacingDefaults {
            group_interjection_enabled: true,
            group_interjection_probability: 20,
            group_interjection_cooldown_secs: 30,
            ..ReplyPacingDefaults::default()
        };

        // Window disabled (0s): ambient follows interjection, trusted quote still replies directly.
        assert_eq!(
            state.evaluate_group_turn(
                GroupPacingInput {
                    defaults: ReplyPacingDefaults::default(),
                    channel: ChannelKind::QqPrivate,
                    conversation_key: &private_group,
                    visibility: ChatVisibility::Group,
                    mention: MentionKind::Ambient,
                    quote: QuoteAttribution::QuotesBot,
                    mute: ConversationMute::Active,
                    now_monotonic: Duration::from_secs(1),
                    followup_window_secs: 0,
                    summary_epoch: 0,
                },
                &always_hit,
            ),
            Ok(ReplyTriggerKind::TrustedQuote)
        );

        // Open 90s follow-up window at t=10s (epoch 1).
        state.open_followup_window(Duration::from_secs(10), 1);
        let eval_ambient = |s: &mut ReplyPacingState, secs: u64, epoch: u64, defaults| {
            s.evaluate_group_turn(
                GroupPacingInput {
                    defaults,
                    channel: ChannelKind::QqPrivate,
                    conversation_key: &private_group,
                    visibility: ChatVisibility::Group,
                    mention: MentionKind::Ambient,
                    quote: QuoteAttribution::NotQuotingBot,
                    mute: ConversationMute::Active,
                    now_monotonic: Duration::from_secs(secs),
                    followup_window_secs: 90,
                    summary_epoch: epoch,
                },
                &always_hit,
            )
        };

        // Turn 1 of 2 consumed.
        assert_eq!(
            eval_ambient(&mut state, 20, 1, ReplyPacingDefaults::default()),
            Ok(ReplyTriggerKind::FollowUp)
        );
        state.confirm_followup();
        // Pure trusted quote replies directly without resetting or consuming follow-up quota.
        assert_eq!(
            state.evaluate_group_turn(
                GroupPacingInput {
                    defaults: ReplyPacingDefaults::default(),
                    channel: ChannelKind::QqPrivate,
                    conversation_key: &private_group,
                    visibility: ChatVisibility::Group,
                    mention: MentionKind::Ambient,
                    quote: QuoteAttribution::QuotesBot,
                    mute: ConversationMute::Active,
                    now_monotonic: Duration::from_secs(25),
                    followup_window_secs: 90,
                    summary_epoch: 1,
                },
                &always_hit,
            ),
            Ok(ReplyTriggerKind::TrustedQuote)
        );
        // Turn 2 of 2 consumed.
        assert_eq!(
            eval_ambient(&mut state, 30, 1, ReplyPacingDefaults::default()),
            Ok(ReplyTriggerKind::FollowUp)
        );
        state.confirm_followup();
        // Quota exhausted inside same 90s window: MUST NOT fall back to interjection roll even when enabled.
        assert_eq!(
            eval_ambient(&mut state, 40, 1, interject_on),
            Err(PacingDecision::SuppressedPacing)
        );
        // After window expires (t=100s >= 10s + 90s), interjection roll resumes normally.
        assert_eq!(
            eval_ambient(&mut state, 100, 1, interject_on),
            Ok(ReplyTriggerKind::Interjection)
        );

        // Summary clear (epoch bump) invalidates active follow-up window immediately.
        state.open_followup_window(Duration::from_secs(110), 1);
        assert_eq!(
            eval_ambient(&mut state, 120, 2, ReplyPacingDefaults::default()),
            Err(PacingDecision::SuppressedPacing)
        );
    }

    #[test]
    fn followup_and_trusted_quote_stay_isolated_from_feishu_official_and_muted() {
        let mut state = ReplyPacingState::default();
        let private_group = ConversationKey::parse("group:10001").expect("group");
        let official_group = ConversationKey::parse("official:group:10001").expect("official");
        let always_hit = FixedDecider(0);
        let interject_on = ReplyPacingDefaults {
            group_interjection_enabled: true,
            group_interjection_probability: 20,
            group_interjection_cooldown_secs: 30,
            ..ReplyPacingDefaults::default()
        };
        state.open_followup_window(Duration::from_secs(130), 2);
        assert_eq!(
            state.evaluate_group_turn(
                GroupPacingInput {
                    defaults: ReplyPacingDefaults::default(),
                    channel: ChannelKind::Feishu,
                    conversation_key: &private_group,
                    visibility: ChatVisibility::Group,
                    mention: MentionKind::Ambient,
                    quote: QuoteAttribution::QuotesBot,
                    mute: ConversationMute::Active,
                    now_monotonic: Duration::from_secs(135),
                    followup_window_secs: 90,
                    summary_epoch: 2,
                },
                &always_hit,
            ),
            Err(PacingDecision::SuppressedPacing)
        );
        assert_eq!(
            state.evaluate_group_turn(
                GroupPacingInput {
                    defaults: interject_on,
                    channel: ChannelKind::QqOfficial,
                    conversation_key: &official_group,
                    visibility: ChatVisibility::Group,
                    mention: MentionKind::Ambient,
                    quote: QuoteAttribution::QuotesBot,
                    mute: ConversationMute::Active,
                    now_monotonic: Duration::from_secs(135),
                    followup_window_secs: 90,
                    summary_epoch: 2,
                },
                &always_hit,
            ),
            Err(PacingDecision::SuppressedPacing)
        );
        assert_eq!(
            state.evaluate_group_turn(
                GroupPacingInput {
                    defaults: interject_on,
                    channel: ChannelKind::QqPrivate,
                    conversation_key: &private_group,
                    visibility: ChatVisibility::Group,
                    mention: MentionKind::Ambient,
                    quote: QuoteAttribution::QuotesBot,
                    mute: ConversationMute::Muted,
                    now_monotonic: Duration::from_secs(135),
                    followup_window_secs: 90,
                    summary_epoch: 2,
                },
                &always_hit,
            ),
            Err(PacingDecision::SuppressedMuted)
        );
    }
}

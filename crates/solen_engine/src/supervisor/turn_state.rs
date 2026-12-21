//! Explicit finite state machines for the three nonlinear turn branches: mute rechecks,
//! stale-enrichment refresh jumps, and policy-snapshot retry exhaustion.

use super::PacingDecision;

/// Number of full policy-snapshot attempts before a turn degrades to suppression.
pub(super) const MAX_POLICY_ATTEMPTS: usize = 4;

/// Three timepoints where a conversation's mute state is rechecked inside one turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MuteCheckpoint {
    /// Before pacing reservation and policy preparation.
    Admission,
    /// After context assembly, immediately before LLM execution.
    PreLlm,
    /// After LLM/tool rounds, immediately before outbound delivery.
    PreDelivery,
}

/// Observed mute flag at a checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MuteObservation {
    /// Conversation is not muted.
    Active,
    /// Conversation is muted.
    Muted,
}

/// Outcome of evaluating a mute observation at one checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MuteDecision {
    /// Conversation is not muted; the turn may advance to the next checkpoint.
    Continue,
    /// Conversation is muted; suppress with [`PacingDecision::SuppressedMuted`].
    Suppress,
}

impl MuteCheckpoint {
    /// Returns the next checkpoint in turn order, if any.
    #[cfg(test)]
    #[must_use]
    pub(super) const fn next(self) -> Option<Self> {
        match self {
            Self::Admission => Some(Self::PreLlm),
            Self::PreLlm => Some(Self::PreDelivery),
            Self::PreDelivery => None,
        }
    }

    /// Evaluates a freshly read mute observation at this checkpoint.
    #[must_use]
    pub(super) const fn observe(self, observation: MuteObservation) -> MuteDecision {
        match self {
            Self::Admission | Self::PreLlm | Self::PreDelivery => match observation {
                MuteObservation::Muted => MuteDecision::Suppress,
                MuteObservation::Active => MuteDecision::Continue,
            },
        }
    }
}

impl MuteDecision {
    /// Converts a suppressed observation into the terminal pacing decision, if suppressed.
    #[must_use]
    pub(super) const fn suppressed_pacing(self) -> Option<PacingDecision> {
        match self {
            Self::Continue => None,
            Self::Suppress => Some(PacingDecision::SuppressedMuted),
        }
    }
}

/// Freshness verdict reported by webhook enrichment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EnrichFreshness {
    /// Policy snapshot stayed current across enrichment.
    Fresh,
    /// Policy snapshot drifted during enrichment; refresh preparation before finishing.
    Stale,
}

/// Policy snapshot freshness verdict at the post-enrichment check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PolicyFreshness {
    /// Snapshot still matches the committed policy repositories.
    Current,
    /// Snapshot drifted and preparation must refresh.
    Stale,
}

/// Finite states for the post-enrichment turn pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TurnFlow {
    /// Enrichment finished fresh; verify the policy snapshot is still current.
    CheckPolicy {
        /// Trigger message index resolved before enrichment.
        trigger_index: usize,
    },
    /// Policy snapshot drifted; refresh preparation and pacing state once.
    Refresh,
    /// Turn is ready to finalize with the resolved trigger message.
    Finish {
        /// Resolved trigger message index.
        trigger_index: usize,
    },
    /// Refresh suppressed the turn or no trigger remains; stop cleanly.
    Stop,
}

impl TurnFlow {
    /// Builds the initial flow state from the enrichment freshness verdict.
    #[must_use]
    pub(super) const fn after_enrich(trigger_index: usize, freshness: EnrichFreshness) -> Self {
        match freshness {
            EnrichFreshness::Fresh => Self::CheckPolicy { trigger_index },
            EnrichFreshness::Stale => Self::Refresh,
        }
    }

    /// Transitions after re-verifying that the policy snapshot is still current.
    #[must_use]
    pub(super) const fn after_policy_check(
        trigger_index: usize,
        freshness: PolicyFreshness,
    ) -> Self {
        match freshness {
            PolicyFreshness::Current => Self::Finish { trigger_index },
            PolicyFreshness::Stale => Self::Refresh,
        }
    }

    /// Transitions after a stale refresh completes; `None` means the refreshed batch is empty.
    #[must_use]
    pub(super) const fn after_refresh(trigger_index: Option<usize>) -> Self {
        match trigger_index {
            Some(index) => Self::Finish {
                trigger_index: index,
            },
            None => Self::Stop,
        }
    }
}

/// Bounded retry state for policy-snapshot stabilization attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PolicyRetryState {
    /// Currently on the zero-based attempt index.
    Attempt {
        /// Zero-based index of the current attempt.
        index: usize,
    },
    /// All [`MAX_POLICY_ATTEMPTS`] attempts conflicted.
    Exhausted,
}

impl PolicyRetryState {
    /// Starts at attempt index zero.
    #[must_use]
    pub(super) const fn start() -> Self {
        Self::Attempt { index: 0 }
    }

    /// Returns `true` once every attempt has been consumed.
    #[must_use]
    pub(super) const fn is_exhausted(self) -> bool {
        matches!(self, Self::Exhausted)
    }

    /// Records a conflicting observation and advances or exhausts the budget.
    #[must_use]
    pub(super) const fn on_conflict(self) -> Self {
        match self {
            Self::Attempt { index } if index.saturating_add(1) >= MAX_POLICY_ATTEMPTS => {
                Self::Exhausted
            }
            Self::Attempt { index } => Self::Attempt {
                index: index.saturating_add(1),
            },
            Self::Exhausted => Self::Exhausted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EnrichFreshness, MAX_POLICY_ATTEMPTS, MuteCheckpoint, MuteDecision, MuteObservation,
        PolicyFreshness, PolicyRetryState, TurnFlow,
    };
    use crate::pacing::PacingDecision;

    #[test]
    fn mute_checkpoints_progress_in_order_and_suppress_at_every_stage() {
        assert_eq!(
            MuteCheckpoint::Admission.next(),
            Some(MuteCheckpoint::PreLlm)
        );
        assert_eq!(
            MuteCheckpoint::PreLlm.next(),
            Some(MuteCheckpoint::PreDelivery)
        );
        assert_eq!(MuteCheckpoint::PreDelivery.next(), None);

        for checkpoint in [
            MuteCheckpoint::Admission,
            MuteCheckpoint::PreLlm,
            MuteCheckpoint::PreDelivery,
        ] {
            assert_eq!(
                checkpoint.observe(MuteObservation::Active),
                MuteDecision::Continue
            );
            assert_eq!(
                checkpoint.observe(MuteObservation::Muted),
                MuteDecision::Suppress
            );
            assert_eq!(MuteDecision::Continue.suppressed_pacing(), None);
            assert_eq!(
                MuteDecision::Suppress.suppressed_pacing(),
                Some(PacingDecision::SuppressedMuted)
            );
        }
    }

    #[test]
    fn turn_flow_transitions_cover_fresh_stale_and_refresh_outcomes() {
        assert_eq!(
            TurnFlow::after_enrich(2, EnrichFreshness::Fresh),
            TurnFlow::CheckPolicy { trigger_index: 2 }
        );
        assert_eq!(
            TurnFlow::after_enrich(2, EnrichFreshness::Stale),
            TurnFlow::Refresh
        );
        assert_eq!(
            TurnFlow::after_policy_check(2, PolicyFreshness::Current),
            TurnFlow::Finish { trigger_index: 2 }
        );
        assert_eq!(
            TurnFlow::after_policy_check(2, PolicyFreshness::Stale),
            TurnFlow::Refresh
        );
        assert_eq!(
            TurnFlow::after_refresh(Some(4)),
            TurnFlow::Finish { trigger_index: 4 }
        );
        assert_eq!(TurnFlow::after_refresh(None), TurnFlow::Stop);
    }

    #[test]
    fn policy_retry_state_exhausts_after_four_conflicts() {
        let mut state = PolicyRetryState::start();
        for expected in 1..MAX_POLICY_ATTEMPTS {
            state = state.on_conflict();
            assert_eq!(state, PolicyRetryState::Attempt { index: expected });
            assert!(!state.is_exhausted());
        }
        state = state.on_conflict();
        assert_eq!(state, PolicyRetryState::Exhausted);
        assert!(state.is_exhausted());
        assert_eq!(state.on_conflict(), PolicyRetryState::Exhausted);
    }
}

//! Upstream SSE usage-completeness and protocol terminal-marker tracking (RFC 0004 §3.2).

use solen_core::config::ProviderProtocol;
use solen_core::ports::TokenUsage;

/// Tracks prompt and completion token counts separately so an omitted field stays distinct from
/// an explicitly reported zero.
#[derive(Debug, Default)]
pub(crate) struct UsageTracker {
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
}

impl UsageTracker {
    pub(crate) const fn new() -> Self {
        Self {
            input_tokens: None,
            output_tokens: None,
        }
    }

    pub(crate) fn set_input(&mut self, tokens: u64) {
        self.input_tokens = Some(tokens);
    }

    pub(crate) fn set_output(&mut self, tokens: u64) {
        self.output_tokens = Some(tokens);
    }

    pub(crate) fn snapshot(&self) -> TokenUsage {
        TokenUsage {
            input_tokens: self.input_tokens.unwrap_or(0),
            output_tokens: self.output_tokens.unwrap_or(0),
        }
    }

    /// Returns reported usage only when both input and output counts were explicitly provided.
    pub(crate) fn complete_total(&self) -> Option<u64> {
        match (self.input_tokens, self.output_tokens) {
            (Some(input), Some(output)) => input.checked_add(output),
            _ => None,
        }
    }
}

/// Tracks protocol-specific terminal markers so an early HTTP EOF is rejected as truncation.
#[derive(Debug, Default)]
pub(crate) struct TerminalTracker {
    done_marker: bool,
    finish_reason: bool,
    message_stop: bool,
}

impl TerminalTracker {
    pub(crate) const fn new() -> Self {
        Self {
            done_marker: false,
            finish_reason: false,
            message_stop: false,
        }
    }

    pub(crate) fn mark_done(&mut self) {
        self.done_marker = true;
    }

    pub(crate) fn mark_finish_reason(&mut self, reason: &str) {
        if !reason.trim().is_empty() {
            self.finish_reason = true;
        }
    }

    pub(crate) fn mark_message_stop(&mut self) {
        self.message_stop = true;
    }

    pub(crate) fn is_terminated(&self, kind: ProviderProtocol) -> bool {
        match kind {
            ProviderProtocol::OpenAiCompatible => self.done_marker || self.finish_reason,
            ProviderProtocol::Anthropic => self.message_stop,
            ProviderProtocol::Gemini => self.finish_reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use solen_core::config::ProviderProtocol;

    use super::{TerminalTracker, UsageTracker};

    #[test]
    fn usage_tracker_requires_both_counts_and_distinguishes_reported_zero() {
        let mut tracker = UsageTracker::default();
        assert_eq!(tracker.complete_total(), None);
        assert_eq!(tracker.snapshot().input_tokens, 0);

        tracker.set_input(9);
        assert_eq!(tracker.complete_total(), None);
        assert_eq!(tracker.snapshot().output_tokens, 0);

        tracker.set_output(0);
        assert_eq!(tracker.complete_total(), Some(9));

        let mut zero = UsageTracker::default();
        zero.set_input(0);
        zero.set_output(0);
        assert_eq!(zero.complete_total(), Some(0));
    }

    #[test]
    fn terminal_tracker_requires_protocol_specific_end_marker() {
        let mut openai = TerminalTracker::default();
        assert!(!openai.is_terminated(ProviderProtocol::OpenAiCompatible));
        openai.mark_finish_reason("   ");
        assert!(!openai.is_terminated(ProviderProtocol::OpenAiCompatible));
        openai.mark_finish_reason("stop");
        assert!(openai.is_terminated(ProviderProtocol::OpenAiCompatible));
        assert!(!openai.is_terminated(ProviderProtocol::Anthropic));

        let mut done = TerminalTracker::default();
        done.mark_done();
        assert!(done.is_terminated(ProviderProtocol::OpenAiCompatible));
        assert!(!done.is_terminated(ProviderProtocol::Anthropic));

        let mut anthropic = TerminalTracker::default();
        anthropic.mark_finish_reason("end_turn");
        assert!(!anthropic.is_terminated(ProviderProtocol::Anthropic));
        anthropic.mark_message_stop();
        assert!(anthropic.is_terminated(ProviderProtocol::Anthropic));

        let mut gemini = TerminalTracker::default();
        assert!(!gemini.is_terminated(ProviderProtocol::Gemini));
        gemini.mark_finish_reason("STOP");
        assert!(gemini.is_terminated(ProviderProtocol::Gemini));
    }
}

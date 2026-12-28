//! Upstream SSE usage-completeness and protocol terminal-marker tracking (RFC 0004 §3.2).

use serde_json::Value;
use solen_core::config::ProviderProtocol;
use solen_core::ports::TokenUsage;

/// Tracks reported token components so an omitted field stays distinct from an explicit zero.
///
/// Protocol-specific observers record every component the upstream reports; `complete_total`
/// derives the authoritative total without double counting.
#[derive(Debug, Default)]
pub(crate) struct UsageTracker {
    input: Option<u64>,
    output: Option<u64>,
    thoughts: Option<u64>,
    tool_use_prompt: Option<u64>,
    cache_creation_input: Option<u64>,
    cache_read_input: Option<u64>,
    total: Option<u64>,
}

impl UsageTracker {
    pub(crate) const fn new() -> Self {
        Self {
            input: None,
            output: None,
            thoughts: None,
            tool_use_prompt: None,
            cache_creation_input: None,
            cache_read_input: None,
            total: None,
        }
    }

    pub(crate) fn snapshot(&self) -> TokenUsage {
        TokenUsage {
            input_tokens: self.input.unwrap_or(0),
            output_tokens: self.output.unwrap_or(0),
        }
    }

    /// Records OpenAI-compatible usage counters from one `usage` object.
    pub(crate) fn observe_openai(&mut self, usage: &Value) {
        if let Some(prompt) = usage.get("prompt_tokens").and_then(Value::as_u64) {
            self.input = Some(prompt);
        }
        if let Some(completion) = usage.get("completion_tokens").and_then(Value::as_u64) {
            self.output = Some(completion);
        }
        if let Some(total) = usage.get("total_tokens").and_then(Value::as_u64) {
            self.total = Some(total);
        }
    }

    /// Records Anthropic usage counters; cache tokens are additive to input/output totals.
    pub(crate) fn observe_anthropic(&mut self, usage: &Value) {
        if let Some(input) = usage.get("input_tokens").and_then(Value::as_u64) {
            self.input = Some(input);
        }
        if let Some(output) = usage.get("output_tokens").and_then(Value::as_u64) {
            self.output = Some(output);
        }
        if let Some(cache_creation) = usage
            .get("cache_creation_input_tokens")
            .and_then(Value::as_u64)
        {
            self.cache_creation_input = Some(cache_creation);
        }
        if let Some(cache_read) = usage.get("cache_read_input_tokens").and_then(Value::as_u64) {
            self.cache_read_input = Some(cache_read);
        }
    }

    /// Records Gemini `usageMetadata` counters, including thoughts and tool-use prompt tokens.
    pub(crate) fn observe_gemini(&mut self, usage: &Value) {
        if let Some(prompt) = usage.get("promptTokenCount").and_then(Value::as_u64) {
            self.input = Some(prompt);
        }
        if let Some(candidates) = usage.get("candidatesTokenCount").and_then(Value::as_u64) {
            self.output = Some(candidates);
        }
        if let Some(thoughts) = usage.get("thoughtsTokenCount").and_then(Value::as_u64) {
            self.thoughts = Some(thoughts);
        }
        if let Some(tool_prompt) = usage.get("toolUsePromptTokenCount").and_then(Value::as_u64) {
            self.tool_use_prompt = Some(tool_prompt);
        }
        if let Some(total) = usage.get("totalTokenCount").and_then(Value::as_u64) {
            self.total = Some(total);
        }
    }

    /// Returns the protocol-authoritative total, or `None` when usage cannot be determined.
    ///
    /// An explicit provider total (`total_tokens` / `totalTokenCount`) is
    /// authoritative and is floored by the sum of known components so additional billed tokens
    /// (reasoning, cached, tool-use prompt) are never lost and never added twice. Without an
    /// explicit total, both base sides must be present or the attempt stays unresolved.
    pub(crate) fn complete_total(&self, kind: ProviderProtocol) -> Option<u64> {
        match kind {
            ProviderProtocol::OpenAiCompatible => {
                let components = sum_present(&[self.input, self.output])?;
                match self.total {
                    Some(total) => Some(total.max(components)),
                    None => complete_from_base(self.input, self.output, components),
                }
            }
            ProviderProtocol::Anthropic => {
                let input = self.input?;
                let output = self.output?;
                let extras = sum_present(&[self.cache_creation_input, self.cache_read_input])?;
                input.checked_add(output)?.checked_add(extras)
            }
            ProviderProtocol::Gemini => {
                let components =
                    sum_present(&[self.input, self.output, self.thoughts, self.tool_use_prompt])?;
                match self.total {
                    Some(total) => Some(total.max(components)),
                    None => complete_from_base(self.input, self.output, components),
                }
            }
        }
    }
}

/// Requires both prompt and completion counters when no explicit total was reported.
fn complete_from_base(input: Option<u64>, output: Option<u64>, components: u64) -> Option<u64> {
    match (input, output) {
        (Some(_), Some(_)) => Some(components),
        _ => None,
    }
}

fn sum_present(values: &[Option<u64>]) -> Option<u64> {
    values
        .iter()
        .flatten()
        .try_fold(0_u64, |sum, value| sum.checked_add(*value))
}

/// Tracks protocol-specific terminal markers so an early HTTP EOF is rejected as truncation.
#[derive(Debug, Default)]
pub(crate) struct TerminalTracker {
    done_marker: bool,
    finish_reason: Option<String>,
    message_stop: bool,
}

impl TerminalTracker {
    pub(crate) const fn new() -> Self {
        Self {
            done_marker: false,
            finish_reason: None,
            message_stop: false,
        }
    }

    pub(crate) fn mark_done(&mut self) {
        self.done_marker = true;
    }

    pub(crate) fn mark_finish_reason(&mut self, reason: &str) {
        if !reason.trim().is_empty() {
            self.finish_reason.get_or_insert_with(|| reason.to_owned());
        }
    }

    pub(crate) fn finish_reason(&self) -> Option<&str> {
        self.finish_reason.as_deref()
    }

    pub(crate) fn mark_message_stop(&mut self) {
        self.message_stop = true;
    }

    pub(crate) fn is_terminated(&self, kind: ProviderProtocol) -> bool {
        match kind {
            ProviderProtocol::OpenAiCompatible => self.done_marker || self.finish_reason.is_some(),
            ProviderProtocol::Anthropic => self.message_stop,
            ProviderProtocol::Gemini => self.finish_reason.is_some(),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use solen_core::config::ProviderProtocol;

    use super::{TerminalTracker, UsageTracker};

    #[test]
    fn usage_tracker_state_is_protocol_aware_and_distinguishes_reported_zero() {
        let mut openai = UsageTracker::default();
        assert_eq!(
            openai.complete_total(ProviderProtocol::OpenAiCompatible),
            None
        );
        openai.observe_openai(&json!({"prompt_tokens": 9}));
        assert_eq!(
            openai.complete_total(ProviderProtocol::OpenAiCompatible),
            None
        );
        assert_eq!(openai.snapshot().output_tokens, 0);
        openai.observe_openai(&json!({"completion_tokens": 0}));
        assert_eq!(
            openai.complete_total(ProviderProtocol::OpenAiCompatible),
            Some(9)
        );

        let mut zero = UsageTracker::default();
        zero.observe_openai(&json!({"prompt_tokens": 0, "completion_tokens": 0}));
        assert_eq!(
            zero.complete_total(ProviderProtocol::OpenAiCompatible),
            Some(0)
        );

        let mut gemini = UsageTracker::default();
        gemini.observe_gemini(&json!({
            "promptTokenCount": 9,
            "candidatesTokenCount": 2,
            "thoughtsTokenCount": 19,
            "toolUsePromptTokenCount": 3,
            "totalTokenCount": 33
        }));
        assert_eq!(gemini.snapshot().input_tokens, 9);
        assert_eq!(gemini.snapshot().output_tokens, 2);
        assert_eq!(gemini.complete_total(ProviderProtocol::Gemini), Some(33));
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
        assert!(!done.is_terminated(ProviderProtocol::Gemini));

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

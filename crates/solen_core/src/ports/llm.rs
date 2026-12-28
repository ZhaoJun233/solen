//! LLM request/response DTOs, streaming sink contract, and provider port.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{BoxFuture, CancelTokenPort, ToolSpec, TurnBudgetTracker, VisionCapability};
use crate::content::ContentBlock;
use crate::error::SolenError;

/// Single conversational message sent to an LLM provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmMessage {
    /// Message role (`system`, `user`, `assistant`, `tool`).
    pub role: String,
    /// Multimodal content blocks.
    pub blocks: Vec<ContentBlock>,
    /// Correlation identifier attached to `tool` result messages for OpenAI/Anthropic/Gemini wire APIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// Optional tool name associated with a `tool` result message (used by Gemini `functionResponse`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// Tool calls requested by an `assistant` turn (preserves strict multi-round wire semantics).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<LlmToolCall>,
}

impl LlmMessage {
    /// Constructs a plain role + blocks message with no tool metadata.
    #[must_use]
    pub fn new(role: impl Into<String>, blocks: Vec<ContentBlock>) -> Self {
        Self {
            role: role.into(),
            blocks,
            tool_call_id: None,
            tool_name: None,
            tool_calls: Vec::new(),
        }
    }

    /// Constructs an `assistant` turn carrying model-emitted tool calls and optional prose.
    #[must_use]
    pub fn assistant_tool_calls(text: String, tool_calls: Vec<LlmToolCall>) -> Self {
        let blocks = if text.is_empty() {
            Vec::new()
        } else {
            vec![ContentBlock::Text { text }]
        };
        Self {
            role: "assistant".to_owned(),
            blocks,
            tool_call_id: None,
            tool_name: None,
            tool_calls,
        }
    }

    /// Constructs a `tool` result message correlated to a specific tool call ID and name.
    #[must_use]
    pub fn tool_result(call_id: String, tool_name: String, content: String) -> Self {
        Self {
            role: "tool".to_owned(),
            blocks: vec![ContentBlock::Text { text: content }],
            tool_call_id: Some(call_id),
            tool_name: Some(tool_name),
            tool_calls: Vec::new(),
        }
    }
}

/// Model completion request dispatched across Layer 1 `solen_providers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmRequest {
    /// Logical model alias (for example `default`, `fast`, `vision`).
    pub model_alias: String,
    /// Ordered prompt messages.
    pub messages: Vec<LlmMessage>,
    /// Tool schemas visible for this turn.
    pub tools: Vec<ToolSpec>,
    /// Optional maximum output tokens.
    pub max_output_tokens: Option<u32>,
    /// Shared per-turn budget ledger; every LLM call and candidate retry in one turn shares the
    /// same tracker so `per_turn_max_tokens` holds across calls. Not serialized on the wire.
    #[serde(skip)]
    pub turn_budget: Option<Arc<TurnBudgetTracker>>,
}

impl PartialEq for LlmRequest {
    fn eq(&self, other: &Self) -> bool {
        self.model_alias == other.model_alias
            && self.messages == other.messages
            && self.tools == other.tools
            && self.max_output_tokens == other.max_output_tokens
    }
}

impl Eq for LlmRequest {}

/// Tool call emitted by an LLM response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmToolCall {
    /// Provider-assigned call correlation ID.
    pub call_id: String,
    /// Requested tool name.
    pub tool_name: String,
    /// JSON arguments object.
    pub arguments: Value,
}

/// Token accounting reported by an LLM provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    /// Prompt/input tokens consumed.
    pub input_tokens: u64,
    /// Completion/output tokens generated.
    pub output_tokens: u64,
}

/// Normalized LLM completion response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmResponse {
    /// Concrete provider identifier that served the request.
    pub provider_id: String,
    /// Concrete upstream model name.
    pub model: String,
    /// Assistant textual reply (if any).
    pub text: String,
    /// Tool calls requested by the model.
    pub tool_calls: Vec<LlmToolCall>,
    /// Token usage summary.
    pub usage: TokenUsage,
}

/// Model outcome, independent of transport termination and downstream delivery.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenerationFinish {
    /// Normal stop, including end of turn.
    Stop,
    /// A complete tool request, not a final assistant answer.
    ToolCalls,
    /// Output length limit reached.
    MaxTokens,
    /// Upstream safety or content filter interrupted generation.
    ContentFilter,
    /// No terminal generation reason was received.
    #[default]
    Incomplete,
    /// A malformed argument fragment or a non-object tool input.
    InvalidToolArguments,
    /// An unrecognized terminal reason must not authorize delivery.
    Unknown,
}

/// Retains usage even when the generated output is not fit for delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmGeneration {
    /// Generated payload and accounting, not a delivery receipt.
    pub response: LlmResponse,
    /// Normalized upstream generation status.
    pub finish: GenerationFinish,
}

impl LlmGeneration {
    /// Gates both tool execution and final output after accounting for this attempt.
    ///
    /// # Errors
    /// Returns a non-retryable, payload-free error on incomplete or inconsistent output.
    pub fn into_complete(self) -> Result<LlmResponse, SolenError> {
        use crate::error::ChatFailure;
        let reason = match self.finish {
            GenerationFinish::Stop if self.response.tool_calls.is_empty() => {
                return Ok(self.response);
            }
            GenerationFinish::ToolCalls if !self.response.tool_calls.is_empty() => {
                if self
                    .response
                    .tool_calls
                    .iter()
                    .any(|call| !call.arguments.is_object() || call.tool_name.trim().is_empty())
                {
                    return Err(SolenError::Chat(ChatFailure::InvalidToolArguments));
                }
                return Ok(self.response);
            }
            GenerationFinish::InvalidToolArguments => ChatFailure::InvalidToolArguments,
            GenerationFinish::Stop | GenerationFinish::ToolCalls | GenerationFinish::Incomplete => {
                ChatFailure::Incomplete
            }
            GenerationFinish::MaxTokens => ChatFailure::MaxTokens,
            GenerationFinish::ContentFilter => ChatFailure::ContentFilter,
            GenerationFinish::Unknown => ChatFailure::UnknownFinish,
        };
        Err(SolenError::Chat(reason))
    }
}

/// Incremental event emitted while streaming an LLM response across providers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LlmStreamEvent {
    /// Incremental assistant text fragment.
    TextDelta(String),
    /// Incremental tool call fragment.
    ToolCallDelta {
        /// Zero-based tool call index within the turn.
        index: usize,
        /// Optional provider-assigned call identifier.
        call_id: Option<String>,
        /// Optional tool name fragment.
        tool_name: Option<String>,
        /// Partial JSON arguments fragment.
        arguments_delta: String,
    },
    /// Token accounting update.
    Usage(TokenUsage),
    /// Terminal completion signal.
    Done {
        /// Concrete provider identifier that completed the request.
        provider_id: String,
        /// Concrete upstream model name.
        model: String,
        /// Optional provider finish reason.
        finish_reason: Option<String>,
    },
}

/// Pure event sink receiving incremental [`LlmStreamEvent`] updates during a streaming turn.
///
/// Once an attempt has forwarded any visible delta (tracked via [`StreamDeltaState`]), providers
/// must not silently fail over to another candidate after a stream interruption (RFC 0004 R-M4).
pub trait LlmStreamSink: Send + Sync {
    /// Consumes a single streaming event without blocking the provider transport.
    fn on_event(&self, event: LlmStreamEvent);
}

impl LlmStreamEvent {
    /// Returns `true` when this event carries incremental model output visible to a consumer.
    ///
    /// `Usage` and `Done` are accounting/terminal markers and never count as visible deltas.
    #[must_use]
    pub fn is_visible_delta(&self) -> bool {
        match self {
            Self::TextDelta(text) => !text.is_empty(),
            Self::ToolCallDelta {
                call_id,
                tool_name,
                arguments_delta,
                ..
            } => {
                !arguments_delta.is_empty()
                    || tool_name.as_deref().is_some_and(|name| !name.is_empty())
                    || call_id.as_deref().is_some_and(|id| !id.is_empty())
            }
            Self::Usage(_) | Self::Done { .. } => false,
        }
    }
}

/// Tracks whether the current upstream attempt already delivered a visible delta to a sink.
///
/// Providers reset this state before every candidate attempt. Once `delivered_visible_delta`
/// returns `true`, an interrupted stream must fail explicitly instead of silently failing over
/// to another candidate, so user-visible output and persisted history never splice two runs.
#[derive(Debug, Default)]
pub struct StreamDeltaState {
    delivered: AtomicBool,
}

impl StreamDeltaState {
    /// Creates a fresh state with no delivered visible delta.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an event that was already forwarded to a sink.
    pub fn note_event(&self, event: &LlmStreamEvent) {
        if event.is_visible_delta() {
            self.delivered.store(true, Ordering::Release);
        }
    }

    /// Forwards `event` to `sink` and records whether it was a visible incremental delta.
    pub fn forward(&self, sink: &dyn LlmStreamSink, event: LlmStreamEvent) {
        let visible = event.is_visible_delta();
        sink.on_event(event);
        if visible {
            self.delivered.store(true, Ordering::Release);
        }
    }

    /// Returns `true` when at least one visible delta was delivered for the current attempt.
    #[must_use]
    pub fn delivered_visible_delta(&self) -> bool {
        self.delivered.load(Ordering::Acquire)
    }

    /// Resets state before starting a new upstream candidate attempt.
    pub fn reset(&self) {
        self.delivered.store(false, Ordering::Release);
    }
}

/// Layer 1 LLM routing and streaming execution port.
pub trait LlmProviderPort: Send + Sync {
    /// Only an exact configured route qualifies for an explicit override. Internal aliases may
    /// still use fallback routing. Providers without a route catalog reject overrides by default.
    fn has_model_alias(&self, _alias: &str) -> bool {
        false
    }

    /// Whether the effective route can accept validated inline images.
    fn supports_vision_for_alias(&self, _model_alias: &str) -> VisionCapability {
        VisionCapability::Unsupported
    }

    /// Stable router or provider identifier.
    fn provider_id(&self) -> &str;
    /// Executes a completion request with failover and circuit breaking.
    fn complete<'a>(
        &'a self,
        request: &'a LlmRequest,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>>;

    /// Legacy ports promise complete responses on success. Wire providers must override
    /// this method to preserve actual finish reasons, even when there is no event sink.
    fn complete_generation<'a>(
        &'a self,
        request: &'a LlmRequest,
        sink: Option<&'a dyn LlmStreamSink>,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmGeneration, SolenError>> {
        Box::pin(async move {
            let response = self.complete_stream(request, sink, cancel).await?;
            let finish = if response.tool_calls.is_empty() {
                GenerationFinish::Stop
            } else {
                GenerationFinish::ToolCalls
            };
            Ok(LlmGeneration { response, finish })
        })
    }

    /// Executes a streaming completion request, emitting [`LlmStreamEvent`]s and honoring cancellation.
    fn complete_stream<'a>(
        &'a self,
        request: &'a LlmRequest,
        sink: Option<&'a dyn LlmStreamSink>,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        Box::pin(async move {
            if cancel.is_some_and(CancelTokenPort::is_cancelled) {
                return Err(SolenError::Cancelled {
                    component: "providers",
                });
            }
            let response = self.complete(request).await?;
            if let Some(target) = sink {
                if !response.text.is_empty() {
                    target.on_event(LlmStreamEvent::TextDelta(response.text.clone()));
                }
                if response.usage.input_tokens > 0 || response.usage.output_tokens > 0 {
                    target.on_event(LlmStreamEvent::Usage(response.usage));
                }
                target.on_event(LlmStreamEvent::Done {
                    provider_id: response.provider_id.clone(),
                    model: response.model.clone(),
                    finish_reason: Some(if response.tool_calls.is_empty() {
                        "stop".to_owned()
                    } else {
                        "tool_calls".to_owned()
                    }),
                });
            }
            Ok(response)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        LlmRequest, LlmStreamEvent, LlmStreamSink, StreamDeltaState, TokenUsage, TurnBudgetTracker,
    };

    #[test]
    fn generation_outcomes_gate_answers_and_tools_independently_of_transport() {
        use super::GenerationFinish::{
            ContentFilter, Incomplete, MaxTokens, Stop, ToolCalls, Unknown,
        };
        let mut generation = super::LlmGeneration {
            response: super::LlmResponse {
                provider_id: "mock".to_owned(),
                model: "test".to_owned(),
                text: "private-fragment".to_owned(),
                tool_calls: Vec::new(),
                usage: TokenUsage {
                    input_tokens: 2,
                    output_tokens: 3,
                },
            },
            finish: Stop,
        };
        assert_eq!(
            generation
                .clone()
                .into_complete()
                .expect("answer")
                .usage
                .output_tokens,
            3
        );
        for finish in [Incomplete, Unknown, MaxTokens, ContentFilter, ToolCalls] {
            generation.finish = finish;
            let error = generation
                .clone()
                .into_complete()
                .expect_err("not a complete answer");
            assert!(matches!(error, super::SolenError::Chat(_)));
            assert!(!error.to_string().contains("private-fragment"));
        }
        generation.response.tool_calls.push(super::LlmToolCall {
            call_id: "test".to_owned(),
            tool_name: "test".to_owned(),
            arguments: serde_json::json!({}),
        });
        generation.finish = ToolCalls;
        generation
            .clone()
            .into_complete()
            .expect("complete tool round");
        let mut mixed = generation.clone();
        mixed.response.tool_calls.push(super::LlmToolCall {
            call_id: "second".to_owned(),
            tool_name: "test".to_owned(),
            arguments: serde_json::json!([1]),
        });
        assert_eq!(
            mixed.into_complete().unwrap_err().chat_failure(),
            Some(crate::error::ChatFailure::InvalidToolArguments)
        );
        for finish in [Stop, MaxTokens, ContentFilter, Unknown, Incomplete] {
            generation.finish = finish;
            assert!(generation.clone().into_complete().is_err());
        }
    }

    #[test]
    fn providers_without_routes_reject_explicit_aliases() {
        struct NoRoutes;
        impl super::LlmProviderPort for NoRoutes {
            fn provider_id(&self) -> &'static str {
                "synthetic"
            }

            fn complete<'a>(
                &'a self,
                _: &'a LlmRequest,
            ) -> super::BoxFuture<'a, Result<super::LlmResponse, super::SolenError>> {
                Box::pin(std::future::pending())
            }
        }
        let provider: &dyn super::LlmProviderPort = &NoRoutes;
        assert!(!provider.has_model_alias("default"));
        assert!(!provider.has_model_alias("missing"));
    }

    #[derive(Default)]
    struct RecordingSink {
        events: std::sync::Mutex<Vec<LlmStreamEvent>>,
    }

    impl LlmStreamSink for RecordingSink {
        fn on_event(&self, event: LlmStreamEvent) {
            self.events.lock().expect("synthetic sink lock").push(event);
        }
    }

    #[test]
    fn visible_delta_classification_and_tracker_lifecycle() {
        assert!(LlmStreamEvent::TextDelta("hi".to_owned()).is_visible_delta());
        assert!(!LlmStreamEvent::TextDelta(String::new()).is_visible_delta());
        assert!(
            LlmStreamEvent::ToolCallDelta {
                index: 0,
                call_id: None,
                tool_name: None,
                arguments_delta: "{\"a\":".to_owned(),
            }
            .is_visible_delta()
        );
        assert!(
            !LlmStreamEvent::Usage(TokenUsage {
                input_tokens: 1,
                output_tokens: 2,
            })
            .is_visible_delta()
        );
        assert!(
            !LlmStreamEvent::Done {
                provider_id: "p".to_owned(),
                model: "m".to_owned(),
                finish_reason: Some("stop".to_owned()),
            }
            .is_visible_delta()
        );

        let sink = RecordingSink::default();
        let state = StreamDeltaState::new();
        assert!(!state.delivered_visible_delta());
        state.forward(
            &sink,
            LlmStreamEvent::Usage(TokenUsage {
                input_tokens: 1,
                output_tokens: 0,
            }),
        );
        assert!(!state.delivered_visible_delta());
        state.forward(&sink, LlmStreamEvent::TextDelta("hello".to_owned()));
        assert!(state.delivered_visible_delta());
        assert_eq!(sink.events.lock().expect("events").len(), 2);
        state.reset();
        assert!(!state.delivered_visible_delta());
        state.note_event(&LlmStreamEvent::TextDelta("x".to_owned()));
        assert!(state.delivered_visible_delta());
    }

    #[test]
    fn turn_budget_is_skipped_in_serde_and_ignored_in_request_equality() {
        let request = LlmRequest {
            model_alias: "default".to_owned(),
            messages: Vec::new(),
            tools: Vec::new(),
            max_output_tokens: None,
            turn_budget: Some(std::sync::Arc::new(TurnBudgetTracker::new(Some(64)))),
        };
        let json = serde_json::to_value(&request).expect("serialize");
        assert!(json.get("turn_budget").is_none());
        let decoded: LlmRequest = serde_json::from_value(json).expect("deserialize");
        assert!(decoded.turn_budget.is_none());
        assert_eq!(decoded, request);
    }
}

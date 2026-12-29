//! Protocol encoders and SSE stream decoders for `OpenAI`-compatible, Anthropic, and Gemini APIs.

mod anthropic;
mod gemini;
mod openai;

use std::collections::BTreeMap;

use serde_json::Value;
use solen_core::config::ProviderProtocol;
use solen_core::content::ContentBlock;
use solen_core::error::{ChatFailure, SolenError};
use solen_core::ports::{
    GenerationFinish, LlmGeneration, LlmRequest, LlmResponse, LlmStreamEvent, LlmToolCall,
};

use crate::sse::SseFrame;
use crate::wire_usage::{TerminalTracker, UsageTracker};

/// Prepared HTTP target URL, request JSON body, and protocol-specific auth header metadata.
#[derive(Clone)]
pub struct EncodedProviderRequest {
    /// Full endpoint URL. Query parameters may be sensitive.
    pub url: String,
    /// Serialized JSON request payload.
    pub body: Value,
}

impl std::fmt::Debug for EncodedProviderRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncodedProviderRequest")
            .finish_non_exhaustive()
    }
}

pub(crate) fn parse_base(raw: &str) -> Result<reqwest::Url, solen_core::config::ConfigError> {
    solen_core::config::validate_provider_base_url(raw)?;
    reqwest::Url::parse(raw)
        .ok()
        .filter(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.fragment().is_none()
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
        })
        .ok_or_else(|| solen_core::config::ConfigError::InvalidProvider {
            detail: "invalid HTTP(S) provider base_url or forbidden fragment".to_owned(),
        })
}

/// Builds the upstream URL and JSON payload for a streaming completion request.
///
/// # Errors
/// Returns [`SolenError::Permanent`] if the provider URL or request payload cannot be encoded.
pub fn encode_request(
    kind: ProviderProtocol,
    base_url: &str,
    model: &str,
    request: &LlmRequest,
) -> Result<EncodedProviderRequest, SolenError> {
    let mut base = parse_base(base_url).map_err(|err| SolenError::Permanent {
        component: "providers",
        detail: err.to_string(),
    })?;
    let path = base.path().trim_end_matches('/').to_owned();
    base.set_path(&path);
    match kind {
        ProviderProtocol::OpenAiCompatible => Ok(openai::encode_openai(base, model, request)),
        ProviderProtocol::Anthropic => Ok(anthropic::encode_anthropic(base, model, request)),
        ProviderProtocol::Gemini => {
            let locked = solen_core::config::gemini_endpoint_model(base_url).map_err(|err| {
                SolenError::Permanent {
                    component: "providers",
                    detail: err.to_string(),
                }
            })?;
            if locked.is_some_and(|name| name != model) {
                return Err(SolenError::Permanent {
                    component: "providers",
                    detail: "Gemini model conflicts with operation path".to_owned(),
                });
            }
            gemini::encode_gemini(base, locked.is_none().then_some(model), request)
        }
    }
}

fn tool_arguments_as_object(val: &Value) -> Value {
    match val {
        Value::Object(_) => val.clone(),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            Value::Object(serde_json::Map::new())
        }
    }
}

fn join_text_blocks(blocks: &[ContentBlock]) -> String {
    let mut parts = Vec::new();
    for block in blocks {
        match block {
            ContentBlock::Text { text } => parts.push(text.clone()),
            ContentBlock::QuoteRef {
                quoted_message_id,
                preview,
            } => parts.push(format_quote_ref(quoted_message_id, preview.as_deref())),
            ContentBlock::ImageRef { .. } => parts.push("[image reference omitted]".to_owned()),
            ContentBlock::Image { .. } => {}
        }
    }
    parts.join("\n")
}

fn format_quote_ref(quoted_message_id: &str, preview: Option<&str>) -> String {
    match preview {
        Some(snippet) if !snippet.trim().is_empty() => {
            format!("[quoted:{quoted_message_id}] {snippet}")
        }
        _ => format!("[quoted:{quoted_message_id}]"),
    }
}

#[derive(Debug, Default)]
struct PendingToolCall {
    call_id: String,
    tool_name: String,
    arguments_raw: String,
}

/// Stateful stream accumulator normalizing SSE frames into [`LlmStreamEvent`]s and a final [`LlmResponse`].
#[derive(Debug)]
pub struct StreamAccumulator {
    kind: ProviderProtocol,
    provider_id: String,
    model: String,
    text: String,
    tool_calls: BTreeMap<usize, PendingToolCall>,
    usage: UsageTracker,
    terminal: TerminalTracker,
    malformed_call: bool,
    done_emitted: bool,
    next_gemini_tool_idx: usize,
}

impl StreamAccumulator {
    /// Creates a new stream accumulator for one upstream attempt.
    #[must_use]
    pub const fn new(kind: ProviderProtocol, provider_id: String, model: String) -> Self {
        Self {
            kind,
            provider_id,
            model,
            text: String::new(),
            tool_calls: BTreeMap::new(),
            usage: UsageTracker::new(),
            terminal: TerminalTracker::new(),
            malformed_call: false,
            done_emitted: false,
            next_gemini_tool_idx: 0,
        }
    }

    /// Processes a single SSE frame and returns all normalized [`LlmStreamEvent`]s produced.
    ///
    /// # Errors
    /// Returns a non-retryable error for unexpected data after the business content ends.
    /// Returns [`SolenError::Transient`] or [`SolenError::Permanent`] if the upstream emits an error frame.
    pub fn consume_frame(&mut self, frame: &SseFrame) -> Result<Vec<LlmStreamEvent>, SolenError> {
        let trimmed = frame.data.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        if trimmed == "[DONE]" {
            // `[DONE]` is only a terminal marker for the OpenAI-compatible protocol; other
            // protocols must reach their own marker or fail as truncated without a fake `Done`.
            if self.kind == ProviderProtocol::OpenAiCompatible {
                self.terminal.mark_done();
            }
            return Ok(Vec::new());
        }
        let payload: Value =
            serde_json::from_str(trimmed).map_err(|_parse_err| SolenError::Transient {
                component: "providers",
                detail: "malformed SSE JSON frame from upstream provider".to_owned(),
            })?;
        let frozen = self.is_terminated() || self.terminal.finish_reason().is_some();
        // Freeze before merging deltas, but keep draining the stream for usage and UTF-8 checks.
        if frozen && !self.allows_trailer(frame.event.as_deref(), &payload) {
            return Err(SolenError::Chat(ChatFailure::Incomplete));
        }
        match self.kind {
            ProviderProtocol::OpenAiCompatible => self.consume_openai(&payload),
            ProviderProtocol::Anthropic => self.consume_anthropic(frame.event.as_deref(), &payload),
            ProviderProtocol::Gemini => self.consume_gemini(&payload),
        }
    }

    fn allows_trailer(&self, event: Option<&str>, payload: &Value) -> bool {
        if payload.get("error").is_some() {
            return false;
        }
        let empty = |key: &str| {
            payload
                .get(key)
                .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
        };
        match self.kind {
            ProviderProtocol::OpenAiCompatible => {
                empty("choices") && payload.get("usage").is_some_and(Value::is_object)
            }
            ProviderProtocol::Gemini => {
                empty("candidates")
                    && payload.get("usageMetadata").is_some_and(Value::is_object)
                    && payload.pointer("/promptFeedback/blockReason").is_none()
            }
            ProviderProtocol::Anthropic => {
                let declared = payload.get("type").and_then(Value::as_str);
                if event.is_some() && declared.is_some() && event != declared {
                    return false;
                }
                match event.or(declared) {
                    Some("message_stop" | "ping") => payload.get("delta").is_none(),
                    Some("message_delta") => {
                        payload.get("usage").is_some_and(Value::is_object)
                            && payload.get("delta").is_none_or(|delta| {
                                delta.as_object().is_some_and(|fields| {
                                    fields.iter().all(|(key, value)| {
                                        matches!(key.as_str(), "stop_reason" | "stop_sequence")
                                            && value.is_null()
                                    })
                                })
                            })
                    }
                    _ => false,
                }
            }
        }
    }

    /// Ensures a terminal [`LlmStreamEvent::Done`] event is emitted once, only after the
    /// protocol-specific terminal marker was observed.
    pub fn finish_events(&mut self) -> Vec<LlmStreamEvent> {
        if !self.is_terminated() {
            return Vec::new();
        }
        self.emit_done_once()
    }

    /// Returns `true` only after the protocol-specific terminal marker was observed.
    #[must_use]
    pub fn is_terminated(&self) -> bool {
        self.terminal.is_terminated(self.kind)
    }

    /// Returns the protocol-authoritative usage total, or `None` when usage is incomplete.
    #[must_use]
    pub fn complete_usage_total(&self) -> Option<u64> {
        self.usage.complete_total(self.kind)
    }

    pub(crate) fn into_generation(self) -> LlmGeneration {
        use ProviderProtocol::{Anthropic, Gemini, OpenAiCompatible};
        let finish = match (self.kind, self.terminal.finish_reason()) {
            (_, None) => GenerationFinish::Incomplete,
            (Gemini, Some("STOP"))
            | (OpenAiCompatible, Some("tool_calls"))
            | (Anthropic, Some("tool_use"))
                if self.malformed_call =>
            {
                GenerationFinish::InvalidToolArguments
            }
            (Gemini, Some("STOP")) if !self.tool_calls.is_empty() => GenerationFinish::ToolCalls,
            (OpenAiCompatible, Some("stop"))
            | (Anthropic, Some("end_turn" | "stop_sequence"))
            | (Gemini, Some("STOP")) => GenerationFinish::Stop,
            (OpenAiCompatible, Some("tool_calls")) | (Anthropic, Some("tool_use")) => {
                GenerationFinish::ToolCalls
            }
            (OpenAiCompatible, Some("length"))
            | (Anthropic, Some("max_tokens"))
            | (Gemini, Some("MAX_TOKENS")) => GenerationFinish::MaxTokens,
            (OpenAiCompatible, Some("content_filter"))
            | (Anthropic, Some("refusal"))
            | (
                Gemini,
                Some(
                    "SAFETY"
                    | "RECITATION"
                    | "BLOCKLIST"
                    | "PROHIBITED_CONTENT"
                    | "SPII"
                    | "IMAGE_SAFETY"
                    | "IMAGE_PROHIBITED_CONTENT"
                    | "IMAGE_RECITATION",
                ),
            ) => GenerationFinish::ContentFilter,
            _ => GenerationFinish::Unknown,
        };
        let (response, malformed) = self.assemble();
        let finish = if malformed && finish == GenerationFinish::ToolCalls {
            GenerationFinish::InvalidToolArguments
        } else {
            finish
        };
        LlmGeneration { response, finish }
    }

    /// Consumes the accumulator and returns the assembled [`LlmResponse`].
    #[must_use]
    pub fn into_response(self) -> LlmResponse {
        self.assemble().0
    }

    fn assemble(self) -> (LlmResponse, bool) {
        let mut malformed = self.malformed_call;
        let mut calls = Vec::with_capacity(self.tool_calls.len());
        for (idx, pending) in self.tool_calls {
            let call_id = if pending.call_id.is_empty() {
                format!("call_{idx}")
            } else {
                pending.call_id
            };
            let arguments = if pending.arguments_raw.is_empty() {
                Value::Object(serde_json::Map::new())
            } else if let Ok(value) = serde_json::from_str::<Value>(&pending.arguments_raw) {
                value
            } else {
                malformed = true;
                Value::Null
            };
            calls.push(LlmToolCall {
                call_id,
                tool_name: pending.tool_name,
                arguments,
            });
        }
        (
            LlmResponse {
                provider_id: self.provider_id,
                model: self.model,
                text: self.text,
                tool_calls: calls,
                usage: self.usage.snapshot(),
            },
            malformed,
        )
    }

    fn emit_done_once(&mut self) -> Vec<LlmStreamEvent> {
        if self.done_emitted {
            return Vec::new();
        }
        self.done_emitted = true;
        vec![LlmStreamEvent::Done {
            provider_id: self.provider_id.clone(),
            model: self.model.clone(),
            finish_reason: self.terminal.finish_reason().map(str::to_owned),
        }]
    }

    fn record_tool_delta(
        &mut self,
        index: usize,
        call_id: Option<&str>,
        tool_name: Option<&str>,
        arguments_delta: &str,
    ) {
        let entry = self.tool_calls.entry(index).or_default();
        if let Some(id) = call_id
            && !id.is_empty()
        {
            id.clone_into(&mut entry.call_id);
        }
        if let Some(name) = tool_name
            && !name.is_empty()
        {
            entry.tool_name.push_str(name);
        }
        if !arguments_delta.is_empty() {
            entry.arguments_raw.push_str(arguments_delta);
        }
    }
}

/// Maps HTTP status codes to [`SolenError::Transient`] vs [`SolenError::Permanent`] without leaking
/// upstream response bodies or credentials.
#[must_use]
pub fn classify_http_status(provider_id: &str, status: u16) -> SolenError {
    match status {
        408 | 429 | 500 | 502 | 503 | 504 => SolenError::Transient {
            component: "providers",
            detail: format!("provider '{provider_id}' returned retryable HTTP {status}"),
        },
        400 | 401 | 403 | 404 | 413 | 422 => SolenError::Permanent {
            component: "providers",
            detail: format!("provider '{provider_id}' rejected request with HTTP {status}"),
        },
        other if (500..600).contains(&other) => SolenError::Transient {
            component: "providers",
            detail: format!("provider '{provider_id}' returned server HTTP {other}"),
        },
        other => SolenError::Permanent {
            component: "providers",
            detail: format!("provider '{provider_id}' returned non-retryable HTTP {other}"),
        },
    }
}

fn classify_sse_error_object(err_obj: &Value) -> SolenError {
    let err_type = err_obj
        .get("type")
        .or_else(|| err_obj.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let code = err_obj.get("code").and_then(Value::as_u64);
    let transient = matches!(
        err_type,
        "overloaded_error"
            | "rate_limit_error"
            | "api_error"
            | "RESOURCE_EXHAUSTED"
            | "UNAVAILABLE"
    ) || matches!(code, Some(429 | 500 | 502 | 503 | 504));
    if transient {
        SolenError::Transient {
            component: "providers",
            detail: format!("upstream stream reported transient error '{err_type}'"),
        }
    } else {
        SolenError::Permanent {
            component: "providers",
            detail: format!("upstream stream reported permanent error '{err_type}'"),
        }
    }
}

#[cfg(test)]
mod tests;

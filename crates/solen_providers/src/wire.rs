//! Protocol encoders and SSE stream decoders for `OpenAI`-compatible, Anthropic, and Gemini APIs.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::{Value, json};
use solen_core::config::ProviderProtocol;
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::ports::{
    LlmMessage, LlmRequest, LlmResponse, LlmStreamEvent, LlmToolCall, TokenUsage,
};

use crate::sse::SseFrame;

/// Prepared HTTP target URL, request JSON body, and protocol-specific auth header metadata.
#[derive(Debug, Clone)]
pub struct EncodedProviderRequest {
    /// Full endpoint URL (never contains API keys in query parameters).
    pub url: String,
    /// Serialized JSON request payload.
    pub body: Value,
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
    let trimmed_base = base_url.trim().trim_end_matches('/');
    if trimmed_base.is_empty() {
        return Err(SolenError::Permanent {
            component: "providers",
            detail: "provider base_url must not be empty".to_owned(),
        });
    }
    match kind {
        ProviderProtocol::OpenAiCompatible => Ok(encode_openai(trimmed_base, model, request)),
        ProviderProtocol::Anthropic => Ok(encode_anthropic(trimmed_base, model, request)),
        ProviderProtocol::Gemini => Ok(encode_gemini(trimmed_base, model, request)),
    }
}

fn encode_openai(base_url: &str, model: &str, request: &LlmRequest) -> EncodedProviderRequest {
    let url = if base_url.ends_with("/chat/completions") {
        base_url.to_owned()
    } else {
        format!("{base_url}/chat/completions")
    };

    let messages: Vec<Value> = request.messages.iter().map(encode_openai_message).collect();
    let mut body = json!({
        "model": model,
        "messages": messages,
        "stream": true,
        "stream_options": { "include_usage": true },
    });
    if let Some(max_tokens) = request.max_output_tokens
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("max_tokens".to_owned(), json!(max_tokens));
    }
    if !request.tools.is_empty()
        && let Some(obj) = body.as_object_mut()
    {
        let tools: Vec<Value> = request
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "type": "function",
                    "function": {
                        "name": tool.name.as_str(),
                        "description": tool.description,
                        "parameters": tool.input_schema,
                    }
                })
            })
            .collect();
        obj.insert("tools".to_owned(), Value::Array(tools));
    }
    EncodedProviderRequest { url, body }
}

fn encode_openai_message(msg: &LlmMessage) -> Value {
    if msg.role == "assistant" && !msg.tool_calls.is_empty() {
        let tool_calls: Vec<Value> = msg
            .tool_calls
            .iter()
            .map(|tc| {
                json!({
                    "id": tc.call_id,
                    "type": "function",
                    "function": {
                        "name": tc.tool_name,
                        "arguments": tool_arguments_as_object(&tc.arguments).to_string(),
                    }
                })
            })
            .collect();
        let content = if msg.blocks.is_empty() {
            Value::Null
        } else {
            Value::String(join_text_blocks(&msg.blocks))
        };
        return json!({
            "role": "assistant",
            "content": content,
            "tool_calls": tool_calls,
        });
    }
    if msg.role == "tool" {
        let joined = join_text_blocks(&msg.blocks);
        let mut obj = json!({
            "role": "tool",
            "content": joined,
        });
        if let Some(call_id) = &msg.tool_call_id
            && let Some(map) = obj.as_object_mut()
        {
            map.insert("tool_call_id".to_owned(), Value::String(call_id.clone()));
        }
        return obj;
    }

    let has_non_text = msg.blocks.iter().any(|block| {
        matches!(
            block,
            ContentBlock::Image { .. } | ContentBlock::ImageRef { .. }
        )
    });
    if !has_non_text {
        let joined = join_text_blocks(&msg.blocks);
        return json!({
            "role": msg.role,
            "content": joined,
        });
    }

    let parts: Vec<Value> = msg
        .blocks
        .iter()
        .map(|block| match block {
            ContentBlock::Text { text } => json!({ "type": "text", "text": text }),
            ContentBlock::QuoteRef {
                quoted_message_id,
                preview,
            } => json!({
                "type": "text",
                "text": format_quote_ref(quoted_message_id, preview.as_deref()),
            }),
            ContentBlock::ImageRef { url, .. } => json!({
                "type": "image_url",
                "image_url": { "url": url },
            }),
            ContentBlock::Image { image } => {
                let encoded = BASE64_STANDARD.encode(image.bytes());
                let data_uri = format!("data:{};base64,{encoded}", image.mime_type());
                json!({
                    "type": "image_url",
                    "image_url": { "url": data_uri },
                })
            }
        })
        .collect();

    json!({
        "role": msg.role,
        "content": parts,
    })
}

fn encode_anthropic(base_url: &str, model: &str, request: &LlmRequest) -> EncodedProviderRequest {
    let url = if base_url.ends_with("/messages") {
        base_url.to_owned()
    } else if base_url.ends_with("/v1") {
        format!("{base_url}/messages")
    } else {
        format!("{base_url}/v1/messages")
    };

    let mut system_parts = Vec::new();
    let mut messages: Vec<Value> = Vec::new();
    let mut last_was_tool_result = false;
    for msg in &request.messages {
        if msg.role == "system" {
            let text = join_text_blocks(&msg.blocks);
            if !text.is_empty() {
                system_parts.push(text);
            }
            continue;
        }
        if msg.role == "tool"
            && let Some(call_id) = &msg.tool_call_id
        {
            // Anthropic requires consecutive tool_result blocks from a parallel tool round to be
            // coalesced into a single `role: "user"` message to preserve strict role alternation.
            let block = json!({
                "type": "tool_result",
                "tool_use_id": call_id,
                "content": join_text_blocks(&msg.blocks),
            });
            if last_was_tool_result
                && let Some(prev_content) = messages
                    .last_mut()
                    .and_then(|m| m.get_mut("content"))
                    .and_then(Value::as_array_mut)
            {
                prev_content.push(block);
            } else {
                messages.push(json!({ "role": "user", "content": [block] }));
                last_was_tool_result = true;
            }
            continue;
        }
        last_was_tool_result = false;
        messages.push(encode_anthropic_message(msg));
    }

    let max_tokens = request.max_output_tokens.unwrap_or(1024);
    let mut body = json!({
        "model": model,
        "max_tokens": max_tokens,
        "stream": true,
        "messages": messages,
    });
    if !system_parts.is_empty()
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert(
            "system".to_owned(),
            Value::String(system_parts.join("\n\n")),
        );
    }
    if !request.tools.is_empty()
        && let Some(obj) = body.as_object_mut()
    {
        let tools: Vec<Value> = request
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "name": tool.name.as_str(),
                    "description": tool.description,
                    "input_schema": tool.input_schema,
                })
            })
            .collect();
        obj.insert("tools".to_owned(), Value::Array(tools));
    }
    EncodedProviderRequest { url, body }
}

fn encode_anthropic_message(msg: &LlmMessage) -> Value {
    if msg.role == "tool"
        && let Some(call_id) = &msg.tool_call_id
    {
        return json!({
            "role": "user",
            "content": [{
                "type": "tool_result",
                "tool_use_id": call_id,
                "content": join_text_blocks(&msg.blocks),
            }],
        });
    }
    let role = if msg.role == "assistant" {
        "assistant"
    } else {
        "user"
    };
    let mut content: Vec<Value> = msg
        .blocks
        .iter()
        .map(|block| match block {
            ContentBlock::Text { text } => json!({ "type": "text", "text": text }),
            ContentBlock::QuoteRef {
                quoted_message_id,
                preview,
            } => json!({
                "type": "text",
                "text": format_quote_ref(quoted_message_id, preview.as_deref()),
            }),
            ContentBlock::ImageRef { url, .. } => json!({
                "type": "image",
                "source": { "type": "url", "url": url },
            }),
            ContentBlock::Image { image } => json!({
                "type": "image",
                "source": {
                    "type": "base64",
                    "media_type": image.mime_type(),
                    "data": BASE64_STANDARD.encode(image.bytes()),
                }
            }),
        })
        .collect();
    if msg.role == "assistant" && !msg.tool_calls.is_empty() {
        for tc in &msg.tool_calls {
            content.push(json!({
                "type": "tool_use",
                "id": tc.call_id,
                "name": tc.tool_name,
                "input": tool_arguments_as_object(&tc.arguments),
            }));
        }
    }
    json!({ "role": role, "content": content })
}

fn encode_gemini(base_url: &str, model: &str, request: &LlmRequest) -> EncodedProviderRequest {
    let url = format!("{base_url}/models/{model}:streamGenerateContent?alt=sse");
    let mut system_parts = Vec::new();
    let mut contents: Vec<Value> = Vec::new();
    let mut last_was_tool_result = false;

    for msg in &request.messages {
        if msg.role == "system" {
            let text = join_text_blocks(&msg.blocks);
            if !text.is_empty() {
                system_parts.push(json!({ "text": text }));
            }
            continue;
        }
        if msg.role == "tool" {
            // Gemini requires consecutive functionResponse parts from a parallel tool round to be
            // coalesced into a single `role: "user"` turn to preserve strict role alternation.
            let fn_name = msg.tool_name.as_deref().unwrap_or("tool");
            let part = json!({
                "functionResponse": {
                    "name": fn_name,
                    "response": { "result": join_text_blocks(&msg.blocks) },
                }
            });
            if last_was_tool_result
                && let Some(prev_parts) = contents
                    .last_mut()
                    .and_then(|m| m.get_mut("parts"))
                    .and_then(Value::as_array_mut)
            {
                prev_parts.push(part);
            } else {
                contents.push(json!({ "role": "user", "parts": [part] }));
                last_was_tool_result = true;
            }
            continue;
        }
        last_was_tool_result = false;
        contents.push(encode_gemini_message(msg));
    }

    let mut body = json!({ "contents": contents });
    if !system_parts.is_empty()
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert(
            "systemInstruction".to_owned(),
            json!({ "parts": system_parts }),
        );
    }
    if let Some(max_tokens) = request.max_output_tokens
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert(
            "generationConfig".to_owned(),
            json!({ "maxOutputTokens": max_tokens }),
        );
    }
    if !request.tools.is_empty()
        && let Some(obj) = body.as_object_mut()
    {
        let declarations: Vec<Value> = request
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "name": tool.name.as_str(),
                    "description": tool.description,
                    "parameters": tool.input_schema,
                })
            })
            .collect();
        obj.insert(
            "tools".to_owned(),
            json!([{ "functionDeclarations": declarations }]),
        );
    }
    EncodedProviderRequest { url, body }
}

fn encode_gemini_message(msg: &LlmMessage) -> Value {
    if msg.role == "tool" {
        let fn_name = msg.tool_name.as_deref().unwrap_or("tool");
        return json!({
            "role": "user",
            "parts": [{
                "functionResponse": {
                    "name": fn_name,
                    "response": { "result": join_text_blocks(&msg.blocks) },
                }
            }],
        });
    }
    let role = if msg.role == "assistant" {
        "model"
    } else {
        "user"
    };
    let mut parts: Vec<Value> = msg
        .blocks
        .iter()
        .map(|block| match block {
            ContentBlock::Text { text } => json!({ "text": text }),
            ContentBlock::QuoteRef {
                quoted_message_id,
                preview,
            } => json!({ "text": format_quote_ref(quoted_message_id, preview.as_deref()) }),
            ContentBlock::ImageRef { url, mime_type } => json!({
                "file_data": {
                    "mime_type": mime_type.as_deref().unwrap_or("image/jpeg"),
                    "file_uri": url,
                }
            }),
            ContentBlock::Image { image } => json!({
                "inline_data": {
                    "mime_type": image.mime_type(),
                    "data": BASE64_STANDARD.encode(image.bytes()),
                }
            }),
        })
        .collect();
    if msg.role == "assistant" && !msg.tool_calls.is_empty() {
        for tc in &msg.tool_calls {
            parts.push(json!({
                "functionCall": {
                    "name": tc.tool_name,
                    "args": tool_arguments_as_object(&tc.arguments),
                }
            }));
        }
    }
    json!({ "role": role, "parts": parts })
}

fn normalize_tool_arguments_object(val: Value) -> Value {
    match val {
        Value::Object(map) => Value::Object(map),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            Value::Object(serde_json::Map::new())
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
            ContentBlock::ImageRef { .. } | ContentBlock::Image { .. } => {}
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
    usage: TokenUsage,
    finish_reason: Option<String>,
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
            usage: TokenUsage {
                input_tokens: 0,
                output_tokens: 0,
            },
            finish_reason: None,
            done_emitted: false,
            next_gemini_tool_idx: 0,
        }
    }

    /// Processes a single SSE frame and returns all normalized [`LlmStreamEvent`]s produced.
    ///
    /// # Errors
    /// Returns [`SolenError::Transient`] or [`SolenError::Permanent`] if the upstream emits an error frame.
    pub fn consume_frame(&mut self, frame: &SseFrame) -> Result<Vec<LlmStreamEvent>, SolenError> {
        let trimmed = frame.data.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        if trimmed == "[DONE]" {
            return Ok(self.emit_done_once());
        }
        let payload: Value =
            serde_json::from_str(trimmed).map_err(|_parse_err| SolenError::Transient {
                component: "providers",
                detail: "malformed SSE JSON frame from upstream provider".to_owned(),
            })?;
        match self.kind {
            ProviderProtocol::OpenAiCompatible => self.consume_openai(&payload),
            ProviderProtocol::Anthropic => self.consume_anthropic(frame.event.as_deref(), &payload),
            ProviderProtocol::Gemini => self.consume_gemini(&payload),
        }
    }

    /// Ensures a terminal [`LlmStreamEvent::Done`] event is emitted once when the stream closes.
    pub fn finish_events(&mut self) -> Vec<LlmStreamEvent> {
        self.emit_done_once()
    }

    /// Consumes the accumulator and returns the assembled [`LlmResponse`].
    #[must_use]
    pub fn into_response(self) -> LlmResponse {
        let mut calls = Vec::with_capacity(self.tool_calls.len());
        for (idx, pending) in self.tool_calls {
            let call_id = if pending.call_id.is_empty() {
                format!("call_{idx}")
            } else {
                pending.call_id
            };
            let parsed = serde_json::from_str::<Value>(&pending.arguments_raw)
                .unwrap_or_else(|_| Value::Object(serde_json::Map::new()));
            let arguments = normalize_tool_arguments_object(parsed);
            calls.push(LlmToolCall {
                call_id,
                tool_name: pending.tool_name,
                arguments,
            });
        }
        LlmResponse {
            provider_id: self.provider_id,
            model: self.model,
            text: self.text,
            tool_calls: calls,
            usage: self.usage,
        }
    }

    fn emit_done_once(&mut self) -> Vec<LlmStreamEvent> {
        if self.done_emitted {
            return Vec::new();
        }
        self.done_emitted = true;
        vec![LlmStreamEvent::Done {
            provider_id: self.provider_id.clone(),
            model: self.model.clone(),
            finish_reason: self.finish_reason.clone(),
        }]
    }

    fn consume_openai(&mut self, payload: &Value) -> Result<Vec<LlmStreamEvent>, SolenError> {
        if let Some(err_obj) = payload.get("error") {
            return Err(classify_sse_error_object(err_obj));
        }
        let mut events = Vec::new();
        if let Some(usage) = payload.get("usage")
            && !usage.is_null()
        {
            if let Some(prompt) = usage.get("prompt_tokens").and_then(Value::as_u64) {
                self.usage.input_tokens = prompt;
            }
            if let Some(completion) = usage.get("completion_tokens").and_then(Value::as_u64) {
                self.usage.output_tokens = completion;
            }
            events.push(LlmStreamEvent::Usage(self.usage));
        }

        if let Some(choice) = payload
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
        {
            if let Some(delta) = choice.get("delta") {
                if let Some(text) = delta.get("content").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    self.text.push_str(text);
                    events.push(LlmStreamEvent::TextDelta(text.to_owned()));
                }
                if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                    for tc in tool_calls {
                        let index = tc
                            .get("index")
                            .and_then(Value::as_u64)
                            .and_then(|v| usize::try_from(v).ok())
                            .unwrap_or(0);
                        let call_id = tc.get("id").and_then(Value::as_str).map(str::to_owned);
                        let function = tc.get("function");
                        let tool_name = function
                            .and_then(|f| f.get("name"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let arguments_delta = function
                            .and_then(|f| f.get("arguments"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        self.record_tool_delta(
                            index,
                            call_id.as_deref(),
                            tool_name.as_deref(),
                            &arguments_delta,
                        );
                        events.push(LlmStreamEvent::ToolCallDelta {
                            index,
                            call_id,
                            tool_name,
                            arguments_delta,
                        });
                    }
                }
            }
            if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
                self.finish_reason = Some(reason.to_owned());
            }
        }
        Ok(events)
    }

    fn consume_anthropic(
        &mut self,
        event_hint: Option<&str>,
        payload: &Value,
    ) -> Result<Vec<LlmStreamEvent>, SolenError> {
        let kind = event_hint
            .or_else(|| payload.get("type").and_then(Value::as_str))
            .unwrap_or("");
        let mut events = Vec::new();
        match kind {
            "error" => {
                let err_obj = payload.get("error").unwrap_or(payload);
                return Err(classify_sse_error_object(err_obj));
            }
            "message_start" => {
                if let Some(input) = payload
                    .get("message")
                    .and_then(|m| m.get("usage"))
                    .and_then(|u| u.get("input_tokens"))
                    .and_then(Value::as_u64)
                {
                    self.usage.input_tokens = input;
                    events.push(LlmStreamEvent::Usage(self.usage));
                }
            }
            "content_block_start" => {
                if let Some(block) = payload.get("content_block")
                    && block.get("type").and_then(Value::as_str) == Some("tool_use")
                {
                    let index = payload
                        .get("index")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(0);
                    let call_id = block.get("id").and_then(Value::as_str).map(str::to_owned);
                    let tool_name = block.get("name").and_then(Value::as_str).map(str::to_owned);
                    self.record_tool_delta(index, call_id.as_deref(), tool_name.as_deref(), "");
                    events.push(LlmStreamEvent::ToolCallDelta {
                        index,
                        call_id,
                        tool_name,
                        arguments_delta: String::new(),
                    });
                }
            }
            "content_block_delta" => {
                if let Some(delta) = payload.get("delta") {
                    match delta.get("type").and_then(Value::as_str) {
                        Some("text_delta") => {
                            if let Some(text) = delta.get("text").and_then(Value::as_str)
                                && !text.is_empty()
                            {
                                self.text.push_str(text);
                                events.push(LlmStreamEvent::TextDelta(text.to_owned()));
                            }
                        }
                        Some("input_json_delta") => {
                            let index = payload
                                .get("index")
                                .and_then(Value::as_u64)
                                .and_then(|v| usize::try_from(v).ok())
                                .unwrap_or(0);
                            let arguments_delta = delta
                                .get("partial_json")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned();
                            self.record_tool_delta(index, None, None, &arguments_delta);
                            events.push(LlmStreamEvent::ToolCallDelta {
                                index,
                                call_id: None,
                                tool_name: None,
                                arguments_delta,
                            });
                        }
                        _ => {}
                    }
                }
            }
            "message_delta" => {
                if let Some(reason) = payload
                    .get("delta")
                    .and_then(|d| d.get("stop_reason"))
                    .and_then(Value::as_str)
                {
                    self.finish_reason = Some(reason.to_owned());
                }
                if let Some(output) = payload
                    .get("usage")
                    .and_then(|u| u.get("output_tokens"))
                    .and_then(Value::as_u64)
                {
                    self.usage.output_tokens = output;
                    events.push(LlmStreamEvent::Usage(self.usage));
                }
            }
            "message_stop" => {
                events.extend(self.emit_done_once());
            }
            _ => {}
        }
        Ok(events)
    }

    fn consume_gemini(&mut self, payload: &Value) -> Result<Vec<LlmStreamEvent>, SolenError> {
        if let Some(err_obj) = payload.get("error") {
            return Err(classify_sse_error_object(err_obj));
        }
        let mut events = Vec::new();
        if let Some(candidate) = payload
            .get("candidates")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
        {
            if let Some(parts) = candidate
                .get("content")
                .and_then(|c| c.get("parts"))
                .and_then(Value::as_array)
            {
                for part in parts {
                    if let Some(text) = part.get("text").and_then(Value::as_str)
                        && !text.is_empty()
                    {
                        self.text.push_str(text);
                        events.push(LlmStreamEvent::TextDelta(text.to_owned()));
                    }
                    if let Some(call) = part.get("functionCall")
                        && let Some(name) = call.get("name").and_then(Value::as_str)
                    {
                        let idx = self.next_gemini_tool_idx;
                        self.next_gemini_tool_idx = self.next_gemini_tool_idx.saturating_add(1);
                        let call_id = format!("gemini_call_{idx}");
                        let args_str = call
                            .get("args")
                            .map_or_else(|| "{}".to_owned(), Value::to_string);
                        self.record_tool_delta(idx, Some(&call_id), Some(name), &args_str);
                        events.push(LlmStreamEvent::ToolCallDelta {
                            index: idx,
                            call_id: Some(call_id),
                            tool_name: Some(name.to_owned()),
                            arguments_delta: args_str,
                        });
                    }
                }
            }
            if let Some(reason) = candidate.get("finishReason").and_then(Value::as_str) {
                self.finish_reason = Some(reason.to_owned());
            }
        }
        if let Some(usage) = payload.get("usageMetadata") {
            if let Some(prompt) = usage.get("promptTokenCount").and_then(Value::as_u64) {
                self.usage.input_tokens = prompt;
            }
            if let Some(candidates) = usage.get("candidatesTokenCount").and_then(Value::as_u64) {
                self.usage.output_tokens = candidates;
            }
            events.push(LlmStreamEvent::Usage(self.usage));
        }
        Ok(events)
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
mod tests {
    use serde_json::json;
    use solen_core::config::ProviderProtocol;
    use solen_core::content::ContentBlock;
    use solen_core::ports::{LlmMessage, LlmRequest, LlmToolCall};

    use super::encode_request;

    fn sample_multi_round_tool_request() -> LlmRequest {
        LlmRequest {
            model_alias: "default".to_owned(),
            messages: vec![
                LlmMessage::new(
                    "user",
                    vec![ContentBlock::Text {
                        text: "search solen".to_owned(),
                    }],
                ),
                LlmMessage::assistant_tool_calls(
                    String::new(),
                    vec![LlmToolCall {
                        call_id: "call_42".to_owned(),
                        tool_name: "websearch".to_owned(),
                        arguments: json!({"query": "solen"}),
                    }],
                ),
                LlmMessage::tool_result(
                    "call_42".to_owned(),
                    "websearch".to_owned(),
                    "1. Solen Docs".to_owned(),
                ),
            ],
            tools: Vec::new(),
            max_output_tokens: Some(256),
        }
    }

    #[test]
    fn multi_round_tool_wire_encoding_openai_and_anthropic() {
        let req = sample_multi_round_tool_request();
        let openai = encode_request(
            ProviderProtocol::OpenAiCompatible,
            "https://example.com/v1",
            "gpt-test",
            &req,
        )
        .expect("encode openai");
        let o_msgs = openai
            .body
            .get("messages")
            .and_then(serde_json::Value::as_array)
            .expect("openai messages");
        assert_eq!(o_msgs.len(), 3);
        let o_asst = o_msgs.get(1).expect("assistant msg");
        assert_eq!(
            o_asst.get("role").and_then(serde_json::Value::as_str),
            Some("assistant")
        );
        assert_eq!(
            o_asst
                .get("tool_calls")
                .and_then(|v| v.get(0))
                .and_then(|v| v.get("id"))
                .and_then(serde_json::Value::as_str),
            Some("call_42")
        );
        let o_tool = o_msgs.get(2).expect("tool msg");
        assert_eq!(
            o_tool.get("role").and_then(serde_json::Value::as_str),
            Some("tool")
        );
        assert_eq!(
            o_tool
                .get("tool_call_id")
                .and_then(serde_json::Value::as_str),
            Some("call_42")
        );

        let anthropic = encode_request(
            ProviderProtocol::Anthropic,
            "https://example.com/v1",
            "claude-test",
            &req,
        )
        .expect("encode anthropic");
        let a_msgs = anthropic
            .body
            .get("messages")
            .and_then(serde_json::Value::as_array)
            .expect("anthropic messages");
        assert_eq!(a_msgs.len(), 3);
        let a_asst = a_msgs.get(1).expect("assistant msg");
        assert_eq!(
            a_asst
                .get("content")
                .and_then(|v| v.get(0))
                .and_then(|v| v.get("type"))
                .and_then(serde_json::Value::as_str),
            Some("tool_use")
        );
        let a_tool = a_msgs.get(2).expect("tool msg");
        assert_eq!(
            a_tool
                .get("content")
                .and_then(|v| v.get(0))
                .and_then(|v| v.get("tool_use_id"))
                .and_then(serde_json::Value::as_str),
            Some("call_42")
        );
    }

    #[test]
    fn multi_round_tool_wire_encoding_gemini() {
        let req = sample_multi_round_tool_request();
        let gemini = encode_request(
            ProviderProtocol::Gemini,
            "https://example.com/v1beta",
            "gemini-test",
            &req,
        )
        .expect("encode gemini");
        let g_contents = gemini
            .body
            .get("contents")
            .and_then(serde_json::Value::as_array)
            .expect("gemini contents");
        assert_eq!(g_contents.len(), 3);
        let g_model = g_contents.get(1).expect("model msg");
        assert_eq!(
            g_model.get("role").and_then(serde_json::Value::as_str),
            Some("model")
        );
        assert_eq!(
            g_model
                .get("parts")
                .and_then(|v| v.get(0))
                .and_then(|v| v.get("functionCall"))
                .and_then(|v| v.get("name"))
                .and_then(serde_json::Value::as_str),
            Some("websearch")
        );
        let g_tool = g_contents.get(2).expect("tool msg");
        assert_eq!(
            g_tool
                .get("parts")
                .and_then(|v| v.get(0))
                .and_then(|v| v.get("functionResponse"))
                .and_then(|v| v.get("name"))
                .and_then(serde_json::Value::as_str),
            Some("websearch")
        );
    }

    #[test]
    fn parallel_tool_results_coalesce_into_single_user_turn_for_anthropic_and_gemini() {
        let req = LlmRequest {
            model_alias: "default".to_owned(),
            messages: vec![
                LlmMessage::new(
                    "user",
                    vec![ContentBlock::Text {
                        text: "run two tools".to_owned(),
                    }],
                ),
                LlmMessage::assistant_tool_calls(
                    String::new(),
                    vec![
                        LlmToolCall {
                            call_id: "c1".to_owned(),
                            tool_name: "websearch".to_owned(),
                            arguments: json!([1, 2]),
                        },
                        LlmToolCall {
                            call_id: "c2".to_owned(),
                            tool_name: "fetch_doc".to_owned(),
                            arguments: json!(42),
                        },
                    ],
                ),
                LlmMessage::tool_result("c1".to_owned(), "websearch".to_owned(), "res1".to_owned()),
                LlmMessage::tool_result("c2".to_owned(), "fetch_doc".to_owned(), "res2".to_owned()),
            ],
            tools: Vec::new(),
            max_output_tokens: Some(256),
        };

        // Anthropic: strictly ["user", "assistant", "user"] with 2 tool_result blocks + object inputs.
        let anth = encode_request(
            ProviderProtocol::Anthropic,
            "https://example.com/v1",
            "claude-test",
            &req,
        )
        .expect("encode anthropic");
        let a_msgs = anth
            .body
            .get("messages")
            .and_then(serde_json::Value::as_array)
            .expect("anthropic messages");
        assert_eq!(a_msgs.len(), 3);
        let a_roles: Vec<_> = a_msgs
            .iter()
            .filter_map(|m| m.get("role").and_then(serde_json::Value::as_str))
            .collect();
        assert_eq!(a_roles, vec!["user", "assistant", "user"]);
        let a_asst_blocks = a_msgs
            .get(1)
            .and_then(|m| m.get("content"))
            .and_then(serde_json::Value::as_array)
            .expect("assistant blocks");
        assert_eq!(a_asst_blocks.len(), 2);
        assert!(
            a_asst_blocks
                .iter()
                .all(|b| b.get("input").is_some_and(serde_json::Value::is_object))
        );
        let a_res_blocks = a_msgs
            .get(2)
            .and_then(|m| m.get("content"))
            .and_then(serde_json::Value::as_array)
            .expect("coalesced tool_result blocks");
        assert_eq!(a_res_blocks.len(), 2);

        // Gemini: strictly ["user", "model", "user"] with 2 functionResponse parts + object args.
        let gem = encode_request(
            ProviderProtocol::Gemini,
            "https://example.com/v1beta",
            "gemini-test",
            &req,
        )
        .expect("encode gemini");
        let g_contents = gem
            .body
            .get("contents")
            .and_then(serde_json::Value::as_array)
            .expect("gemini contents");
        assert_eq!(g_contents.len(), 3);
        let g_roles: Vec<_> = g_contents
            .iter()
            .filter_map(|m| m.get("role").and_then(serde_json::Value::as_str))
            .collect();
        assert_eq!(g_roles, vec!["user", "model", "user"]);
        let g_model_parts = g_contents
            .get(1)
            .and_then(|m| m.get("parts"))
            .and_then(serde_json::Value::as_array)
            .expect("model parts");
        assert!(g_model_parts.iter().all(|p| {
            p.get("functionCall")
                .and_then(|fc| fc.get("args"))
                .is_some_and(serde_json::Value::is_object)
        }));
        let g_res_parts = g_contents
            .get(2)
            .and_then(|m| m.get("parts"))
            .and_then(serde_json::Value::as_array)
            .expect("coalesced functionResponse parts");
        assert_eq!(g_res_parts.len(), 2);
    }

    #[test]
    fn stream_accumulator_normalizes_non_object_json_tool_arguments_to_empty_object() {
        use super::StreamAccumulator;
        use crate::sse::SseFrame;

        for raw_args in ["42", "[1,2]", "null", "\"text\"", "not-json"] {
            let mut acc = StreamAccumulator::new(
                ProviderProtocol::OpenAiCompatible,
                "mock".to_owned(),
                "gpt-test".to_owned(),
            );
            let frame = SseFrame {
                event: None,
                data: json!({
                    "choices": [{
                        "delta": {
                            "tool_calls": [{
                                "index": 0,
                                "id": "call_nonobj",
                                "type": "function",
                                "function": {
                                    "name": "websearch",
                                    "arguments": raw_args
                                }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }]
                })
                .to_string(),
            };
            acc.consume_frame(&frame).expect("consume frame");
            let resp = acc.into_response();
            assert_eq!(resp.tool_calls.len(), 1);
            let tc = resp.tool_calls.first().expect("tool call");
            assert!(
                tc.arguments.is_object(),
                "expected empty object for raw_args={raw_args}, got {:?}",
                tc.arguments
            );
        }
    }
}

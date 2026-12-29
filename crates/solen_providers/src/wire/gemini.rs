use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::{Value, json};
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::ports::{LlmMessage, LlmRequest, LlmStreamEvent};

use super::{
    EncodedProviderRequest, StreamAccumulator, classify_sse_error_object, format_quote_ref,
    join_text_blocks, tool_arguments_as_object,
};

pub(super) fn encode_gemini(
    mut base: reqwest::Url,
    prefix_model: Option<&str>,
    request: &LlmRequest,
) -> Result<EncodedProviderRequest, solen_core::error::SolenError> {
    if let Some(model) = prefix_model {
        base.path_segments_mut()
            .map_err(|()| solen_core::error::SolenError::Permanent {
                component: "providers",
                detail: "invalid Gemini base path".to_owned(),
            })?
            .pop_if_empty()
            .push("models")
            .push(&format!("{model}:streamGenerateContent"));
    }
    if !base
        .query_pairs()
        .any(|(key, _)| key.eq_ignore_ascii_case("alt"))
    {
        base.query_pairs_mut().append_pair("alt", "sse");
    }
    let url = base.into();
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
    Ok(EncodedProviderRequest { url, body })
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
            ContentBlock::ImageRef { .. } => json!({"text":"[image reference omitted]"}),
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

impl StreamAccumulator {
    pub(super) fn consume_gemini(
        &mut self,
        payload: &Value,
    ) -> Result<Vec<LlmStreamEvent>, SolenError> {
        if let Some(err_obj) = payload.get("error") {
            return Err(classify_sse_error_object(err_obj));
        }
        let mut events = Vec::new();
        if payload
            .pointer("/promptFeedback/blockReason")
            .and_then(Value::as_str)
            .is_some_and(|reason| !reason.is_empty() && reason != "BLOCK_REASON_UNSPECIFIED")
        {
            self.terminal.mark_finish_reason("SAFETY");
        }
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
                    // A thought part is neither visible output nor an executable tool request.
                    if part.get("thought").and_then(Value::as_bool) == Some(true) {
                        continue;
                    }
                    if let Some(text) = part.get("text").and_then(Value::as_str)
                        && !text.is_empty()
                    {
                        self.text.push_str(text);
                        events.push(LlmStreamEvent::TextDelta(text.to_owned()));
                    }
                    if let Some(call) = part.get("functionCall") {
                        let Some(name) = call.get("name").and_then(Value::as_str).filter(|name| {
                            !name.trim().is_empty() && call.get("args").is_none_or(Value::is_object)
                        }) else {
                            self.malformed_call = true;
                            continue;
                        };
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
                self.terminal.mark_finish_reason(reason);
            }
        }
        if let Some(usage) = payload.get("usageMetadata") {
            self.usage.observe_gemini(usage);
            events.push(LlmStreamEvent::Usage(self.usage.snapshot()));
        }
        Ok(events)
    }
}

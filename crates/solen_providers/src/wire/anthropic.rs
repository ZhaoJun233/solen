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

pub(super) fn encode_anthropic(
    mut base: reqwest::Url,
    model: &str,
    request: &LlmRequest,
) -> EncodedProviderRequest {
    let path = base.path().trim_end_matches('/');
    if !path.ends_with("/messages") {
        let suffix = if path.ends_with("/v1") {
            "messages"
        } else {
            "v1/messages"
        };
        base.set_path(&format!("{path}/{suffix}"));
    }
    let url = base.into();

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
            ContentBlock::ImageRef { .. } => {
                json!({"type":"text","text":"[image reference omitted]"})
            }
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

impl StreamAccumulator {
    pub(super) fn consume_anthropic(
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
                if let Some(usage) = payload
                    .get("message")
                    .and_then(|m| m.get("usage"))
                    .filter(|usage| !usage.is_null())
                {
                    self.usage.observe_anthropic(usage);
                    events.push(LlmStreamEvent::Usage(self.usage.snapshot()));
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
                    let initial = self.initial_input(block);
                    self.record_tool_delta(
                        index,
                        call_id.as_deref(),
                        tool_name.as_deref(),
                        &initial,
                    );
                    events.push(LlmStreamEvent::ToolCallDelta {
                        index,
                        call_id,
                        tool_name,
                        arguments_delta: initial,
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
                            let Some(fragment) = delta.get("partial_json").and_then(Value::as_str)
                            else {
                                self.malformed_call = true;
                                return Ok(events);
                            };
                            let arguments_delta = fragment.to_owned();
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
                    self.terminal.mark_finish_reason(reason);
                }
                if let Some(usage) = payload.get("usage").filter(|usage| !usage.is_null()) {
                    self.usage.observe_anthropic(usage);
                    events.push(LlmStreamEvent::Usage(self.usage.snapshot()));
                }
            }
            "message_stop" => {
                self.terminal.mark_message_stop();
            }
            _ => {}
        }
        Ok(events)
    }

    fn initial_input(&mut self, block: &Value) -> String {
        // An empty start object is a placeholder for subsequent JSON deltas.
        match block.get("input") {
            None => String::new(),
            Some(Value::Object(map)) if map.is_empty() => String::new(),
            Some(value @ Value::Object(_)) => value.to_string(),
            Some(_) => {
                self.malformed_call = true;
                String::new()
            }
        }
    }
}

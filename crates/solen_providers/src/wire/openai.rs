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

pub(super) fn encode_openai(
    mut base: reqwest::Url,
    model: &str,
    request: &LlmRequest,
) -> EncodedProviderRequest {
    let path = base.path().trim_end_matches('/');
    if !path.ends_with("/chat/completions") {
        base.set_path(&format!("{path}/chat/completions"));
    }
    let url = base.into();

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
            ContentBlock::ImageRef { .. } => {
                json!({"type":"text","text":"[image reference omitted]"})
            }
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

impl StreamAccumulator {
    pub(super) fn consume_openai(
        &mut self,
        payload: &Value,
    ) -> Result<Vec<LlmStreamEvent>, SolenError> {
        if let Some(err_obj) = payload.get("error") {
            return Err(classify_sse_error_object(err_obj));
        }
        let mut events = Vec::new();
        if let Some(usage) = payload.get("usage")
            && !usage.is_null()
        {
            self.usage.observe_openai(usage);
            events.push(LlmStreamEvent::Usage(self.usage.snapshot()));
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
                        if function
                            .and_then(|f| f.get("arguments"))
                            .is_some_and(|value| !value.is_string())
                        {
                            self.malformed_call = true;
                        }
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
                self.terminal.mark_finish_reason(reason);
            }
        }
        Ok(events)
    }
}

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
        turn_budget: None,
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

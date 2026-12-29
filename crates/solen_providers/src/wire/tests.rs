use serde_json::{Value, json};
use solen_core::config::ProviderProtocol;
use solen_core::content::ContentBlock;
use solen_core::error::{ChatFailure, SolenError};
use solen_core::ports::{GenerationFinish, LlmMessage, LlmRequest, LlmStreamEvent, LlmToolCall};

use super::{StreamAccumulator, encode_request};
use crate::sse::SseFrame;

#[test]
fn business_end_rejects_late_content_before_merging_or_forwarding() {
    use ProviderProtocol::{Anthropic, Gemini, OpenAiCompatible};
    let frame = |data: &str| SseFrame {
        event: None,
        data: data.into(),
    };
    for (kind, ends, invalid) in [
        (
            OpenAiCompatible,
            vec![r#"{"choices":[{"finish_reason":"stop"}]}"#, "[DONE]"],
            vec![
                json!({"choices":[{"delta":{"content":"late"}}]}),
                json!({"choices":[{"delta":{"tool_calls":[{"function":{"arguments":"{}"}}]}}]}),
                json!({"choices":[{"finish_reason":"length"}]}),
            ],
        ),
        (
            Anthropic,
            vec![
                r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"}}"#,
                r#"{"type":"message_stop"}"#,
            ],
            vec![
                json!({"type":"content_block_delta","delta":{"type":"text_delta","text":"late"}}),
                json!({"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{}"}}),
                json!({"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{}}),
            ],
        ),
        (
            Gemini,
            vec![r#"{"candidates":[{"finishReason":"STOP"}]}"#],
            vec![
                json!({"candidates":[{"content":{"parts":[{"text":"late"}]}}]}),
                json!({"candidates":[{"content":{"parts":[{"functionCall":{"name":"late"}}]}}]}),
                json!({"candidates":[{"finishReason":"MAX_TOKENS"}]}),
            ],
        ),
    ] {
        for end in ends {
            let mut acc = StreamAccumulator::new(kind, "mock".into(), "test".into());
            acc.consume_frame(&frame(end)).unwrap();
            for late in &invalid {
                assert_eq!(
                    acc.consume_frame(&frame(&late.to_string())),
                    Err(SolenError::Chat(ChatFailure::Incomplete))
                );
            }
            let response = acc.into_response();
            assert!(response.text.is_empty() && response.tool_calls.is_empty());
        }
    }
}

#[test]
fn usage_trailers_do_not_reopen_business_content() {
    use ProviderProtocol::{Anthropic, Gemini, OpenAiCompatible};
    for (kind, frames) in [
        (
            OpenAiCompatible,
            vec![
                r#"{"choices":[{"finish_reason":"stop"}]}"#,
                r#"{"choices":[],"usage":{"prompt_tokens":4,"completion_tokens":3}}"#,
                "[DONE]",
            ],
        ),
        (
            Anthropic,
            vec![
                r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"}}"#,
                r#"{"type":"message_delta","usage":{"input_tokens":4,"output_tokens":3}}"#,
                r#"{"type":"message_stop"}"#,
            ],
        ),
        (
            Gemini,
            vec![
                r#"{"candidates":[{"finishReason":"STOP"}]}"#,
                r#"{"usageMetadata":{"totalTokenCount":7}}"#,
            ],
        ),
    ] {
        let mut acc = StreamAccumulator::new(kind, "mock".into(), "test".into());
        for data in frames {
            acc.consume_frame(&SseFrame {
                event: None,
                data: data.into(),
            })
            .unwrap();
        }
        assert!(acc.is_terminated());
        assert_eq!(acc.complete_usage_total(), Some(7));
    }
}

fn gemini_parts(parts: &Value) -> SseFrame {
    SseFrame {
        event: None,
        data: json!({"candidates":[{"content":{"parts":parts}}]}).to_string(),
    }
}

#[test]
fn gemini_thought_is_neither_text_nor_a_tool_call() {
    let thought =
        json!({"thought":true,"text":"hidden","functionCall":{"name":"hidden","args":{}}});
    let answer = json!({"text":"answer", "thought":false});
    let visible = LlmStreamEvent::TextDelta("answer".into());
    for frames in [
        vec![gemini_parts(&json!([answer]))],
        vec![gemini_parts(&json!([thought, answer]))],
        vec![
            gemini_parts(&json!([thought])),
            gemini_parts(&json!([answer])),
        ],
    ] {
        let mut acc =
            StreamAccumulator::new(ProviderProtocol::Gemini, "mock".into(), "test".into());
        let events: Vec<_> = frames
            .iter()
            .flat_map(|frame| acc.consume_frame(frame).unwrap())
            .collect();
        assert_eq!(events.as_slice(), std::slice::from_ref(&visible));
        let response = acc.into_response();
        assert_eq!(response.text, "answer");
        assert!(response.tool_calls.is_empty());
    }
}

#[test]
fn gemini_only_normal_parts_can_start_a_tool_round() {
    for normal_call in [false, true] {
        let mut acc =
            StreamAccumulator::new(ProviderProtocol::Gemini, "mock".into(), "test".into());
        let mut parts = vec![
            json!({"thought":true,"text":"hidden","functionCall":{"name":"hidden","args":{}}}),
            json!({"thought":true,"functionCall":{"args":42}}),
        ];
        if normal_call {
            parts.push(json!({"functionCall":{"name":"visible","args":{"key":1}}}));
        }
        let events = acc.consume_frame(&gemini_parts(&json!(parts))).unwrap();
        if normal_call {
            assert!(
                matches!(events.as_slice(), [LlmStreamEvent::ToolCallDelta{index:0,tool_name:Some(name),..}] if name == "visible")
            );
        } else {
            assert!(events.is_empty());
        }
        let stop = json!({
            "candidates": [{"finishReason": "STOP"}],
            "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 2, "thoughtsTokenCount": 7}
        });
        acc.consume_frame(&SseFrame {
            event: None,
            data: stop.to_string(),
        })
        .unwrap();
        assert_eq!(acc.complete_usage_total(), Some(12));
        assert!(!format!("{acc:?}").contains("hidden"));
        let generation = acc.into_generation();
        assert!(generation.response.text.is_empty());
        if normal_call {
            assert_eq!(generation.finish, GenerationFinish::ToolCalls);
            let response = generation.into_complete().unwrap();
            assert_eq!(
                response.tool_calls,
                [LlmToolCall {
                    call_id: "gemini_call_0".into(),
                    tool_name: "visible".into(),
                    arguments: json!({"key":1})
                }]
            );
        } else {
            assert_eq!(generation.finish, GenerationFinish::Stop);
            assert!(generation.response.tool_calls.is_empty());
            assert_eq!(
                generation.clone().into_step(),
                Err(SolenError::Chat(ChatFailure::Incomplete))
            );
            assert_eq!(
                generation.into_convergence_answer(),
                Err(SolenError::Chat(ChatFailure::ToolRoundsExhausted))
            );
        }
    }
}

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
fn stream_accumulator_rejects_non_object_json_tool_arguments() {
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
        let generation = acc.into_generation();
        assert_eq!(generation.response.tool_calls.len(), 1);
        assert_eq!(
            generation.into_complete(),
            Err(solen_core::error::SolenError::Chat(
                solen_core::error::ChatFailure::InvalidToolArguments
            ))
        );
    }
}

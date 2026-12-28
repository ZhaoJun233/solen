//! Wire-encoder and stream-accumulator regression tests moved out of `wire.rs` (file-length ratchet).

use serde_json::json;
use solen_core::config::ProviderProtocol;
use solen_core::content::ContentBlock;
use solen_core::ports::{LlmMessage, LlmRequest, LlmToolCall};

use crate::sse::SseFrame;
use crate::wire::{StreamAccumulator, encode_request};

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
        turn_budget: None,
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
fn protocol_generation_finishes_survive_usage_and_transport_markers() {
    use ProviderProtocol::{Anthropic, Gemini};
    use solen_core::ports::GenerationFinish::{
        ContentFilter, InvalidToolArguments, MaxTokens, Stop, ToolCalls, Unknown,
    };
    for (reason, expected) in [
        ("max_tokens", MaxTokens),
        ("end_turn", Stop),
        ("tool_use", ToolCalls),
        ("refusal", ContentFilter),
        ("other", Unknown),
    ] {
        let mut acc = StreamAccumulator::new(Anthropic, "mock".into(), "test".into());
        for value in [
            json!({"type":"message_delta","delta":{"stop_reason":reason}}),
            json!({"type":"message_delta","usage":{"output_tokens":3}}),
            json!({"type":"message_stop"}),
        ] {
            acc.consume_frame(&frame(&value)).unwrap();
        }
        assert!(acc.is_terminated());
        assert_eq!(acc.into_generation().finish, expected);
    }
    for (payload, expected) in [
        (
            json!({"candidates":[{"finishReason":"MAX_TOKENS"}]}),
            MaxTokens,
        ),
        (
            json!({"candidates":[{"finishReason":"SAFETY"}]}),
            ContentFilter,
        ),
        (
            json!({"promptFeedback":{"blockReason":"SAFETY"}}),
            ContentFilter,
        ),
        (json!({"candidates":[{"finishReason":"STOP"}]}), Stop),
        (
            json!({"candidates":[{"finishReason":"STOP","content":{"parts":[{"functionCall":{"name":"demo","args":{}}}]}}]}),
            ToolCalls,
        ),
        (
            json!({"candidates":[{"finishReason":"STOP","content":{"parts":[{"functionCall":{"name":"demo","args":[]}}]}}]}),
            InvalidToolArguments,
        ),
        (json!({"candidates":[{"finishReason":"NEW"}]}), Unknown),
    ] {
        let mut acc = StreamAccumulator::new(Gemini, "mock".into(), "test".into());
        acc.consume_frame(&frame(&payload)).unwrap();
        acc.consume_frame(&frame(&json!({"usageMetadata":{"totalTokenCount":3}})))
            .unwrap();
        assert!(acc.is_terminated());
        assert_eq!(acc.into_generation().finish, expected);
    }
}

fn frame(data: &serde_json::Value) -> SseFrame {
    SseFrame {
        event: None,
        data: data.to_string(),
    }
}

#[test]
fn stream_accumulator_tracks_partial_and_explicit_zero_usage() {
    let mut partial = StreamAccumulator::new(
        ProviderProtocol::OpenAiCompatible,
        "mock".to_owned(),
        "gpt-test".to_owned(),
    );
    partial
        .consume_frame(&frame(
            &json!({"choices": [], "usage": {"prompt_tokens": 9}}),
        ))
        .expect("consume partial usage");
    assert_eq!(partial.complete_usage_total(), None);
    let response = partial.into_response();
    assert_eq!(response.usage.input_tokens, 9);
    assert_eq!(response.usage.output_tokens, 0);

    let mut complete = StreamAccumulator::new(
        ProviderProtocol::OpenAiCompatible,
        "mock".to_owned(),
        "gpt-test".to_owned(),
    );
    complete
        .consume_frame(&frame(
            &json!({"choices": [], "usage": {"prompt_tokens": 9, "completion_tokens": 2}}),
        ))
        .expect("consume complete usage");
    assert_eq!(complete.complete_usage_total(), Some(11));
    complete
        .consume_frame(&frame(
            &json!({"choices": [], "usage": {"prompt_tokens": 0, "completion_tokens": 0}}),
        ))
        .expect("consume zero usage");
    assert_eq!(complete.complete_usage_total(), Some(0));
}

#[test]
fn stream_accumulator_requires_protocol_terminal_marker() {
    let mut openai = StreamAccumulator::new(
        ProviderProtocol::OpenAiCompatible,
        "mock".to_owned(),
        "gpt-test".to_owned(),
    );
    openai
        .consume_frame(&frame(
            &json!({"choices": [{"delta": {"content": "partial"}}]}),
        ))
        .expect("content frame");
    assert!(!openai.is_terminated());
    openai
        .consume_frame(&frame(
            &json!({"choices": [{"delta": {}, "finish_reason": "stop"}]}),
        ))
        .expect("finish reason frame");
    assert!(openai.is_terminated());

    let mut done = StreamAccumulator::new(
        ProviderProtocol::OpenAiCompatible,
        "mock".to_owned(),
        "gpt-test".to_owned(),
    );
    done.consume_frame(&SseFrame {
        event: None,
        data: "[DONE]".to_owned(),
    })
    .expect("done frame");
    assert!(done.is_terminated());

    let mut anthropic = StreamAccumulator::new(
        ProviderProtocol::Anthropic,
        "mock".to_owned(),
        "claude-test".to_owned(),
    );
    anthropic
        .consume_frame(&SseFrame {
            event: Some("message_delta".to_owned()),
            data: json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}})
                .to_string(),
        })
        .expect("message_delta frame");
    assert!(!anthropic.is_terminated());
    anthropic
        .consume_frame(&SseFrame {
            event: Some("message_stop".to_owned()),
            data: json!({"type": "message_stop"}).to_string(),
        })
        .expect("message_stop frame");
    assert!(anthropic.is_terminated());

    let mut gemini = StreamAccumulator::new(
        ProviderProtocol::Gemini,
        "mock".to_owned(),
        "gemini-test".to_owned(),
    );
    gemini
        .consume_frame(&frame(
            &json!({"candidates": [{"content": {"parts": [{"text": "x"}]}}]}),
        ))
        .expect("gemini content frame");
    assert!(!gemini.is_terminated());
    gemini
        .consume_frame(&frame(&json!({"candidates": [{"finishReason": "STOP"}]})))
        .expect("gemini finish frame");
    assert!(gemini.is_terminated());
}

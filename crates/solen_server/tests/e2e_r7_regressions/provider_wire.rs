use super::{Fixture, history_len, key, ledger, stop, turn};
use aster_forge_logging::test_support::CapturedLogs;
use serde_json::{Value, json};
use solen_core::{config::ProviderProtocol, error::ChatFailure, ports::MemoryRepo};
use solen_engine::TurnOutcome;

use std::fmt::Write as _;
fn gemini(parts: impl Into<Value>) -> Vec<u8> {
    let parts = parts.into();
    let data = json!({"candidates":[{"content":{"parts":parts},"finishReason":"STOP"}],"usageMetadata":{"totalTokenCount":17,"thoughtsTokenCount":3}});
    format!("data: {data}\n\n").into_bytes()
}
fn write() -> Value {
    json!({"name":"memory_write","args":{"content":"oolong fact"}})
}

#[tokio::test]
async fn gemini_thoughts_never_reach_history_logs_or_tools() {
    let hidden = json!({"text":"private-marker","thought":true,"functionCall":write()});
    let visible = json!({"text":"answer"});
    let tool = json!({"functionCall":write()});
    let mut split = b"data: {\"candidates\":[{\"content\":{\"parts\":[{\"thought\":true,\"text\":\"private-marker\"}]}}]}\n\n".to_vec();
    split.extend(gemini(json!([visible])));
    for (first, last, expected) in [
        (gemini(json!([visible])), None, None),
        (gemini(json!([hidden, visible])), None, None),
        (split, None, None),
        (gemini(json!([hidden])), None, Some(ChatFailure::Incomplete)),
        (
            gemini(json!([hidden, tool])),
            Some(gemini(json!([visible]))),
            None,
        ),
        (
            gemini(json!([tool])),
            Some(gemini(json!([hidden]))),
            Some(ChatFailure::ToolRoundsExhausted),
        ),
    ] {
        let tools = usize::from(last.is_some());
        let mut fixture = Fixture::new(move |index, _| {
            if index == 0 {
                first.clone()
            } else {
                last.clone().expect("convergence")
            }
        })
        .await;
        fixture.config.providers.first_mut().expect("provider").kind = ProviderProtocol::Gemini;
        fixture.config.engine.max_tool_rounds = 1;
        let server = fixture.start().await;
        let logs = CapturedLogs::new();
        let outcome = logs.capture_future(turn(&server)).await;
        assert!(!logs.text().contains("private-marker"));
        if let Some(reason) = expected {
            assert!(
                matches!(outcome, TurnOutcome::RepliedSafeError { reason: Some(code), .. } if code == reason),
                "{outcome:?}"
            );
            assert_eq!(history_len(&server).await, 0);
        } else {
            assert!(
                matches!(&outcome, TurnOutcome::Replied {reply_text, ..} if reply_text == "answer"),
                "{outcome:?}"
            );
            assert_eq!(history_len(&server).await, 2);
        }
        assert_eq!(
            server
                .storage()
                .search_facts(&key(), "oolong", 5)
                .await
                .expect("facts")
                .len(),
            tools
        );
        assert_eq!(
            ledger(&server).await.settled_tokens,
            if tools == 0 { 17 } else { 34 }
        );
        assert!(
            !format!("{:?}", fixture.requests.lock().expect("requests")).contains("private-marker")
        );
        stop(server).await;
    }
}

fn wire(kind: ProviderProtocol, calls: usize) -> Vec<u8> {
    let mut payload = String::new();
    for index in 0..calls {
        let id = format!("tool-{index}");
        let frame = match kind {
            ProviderProtocol::OpenAiCompatible => {
                json!({"choices":[{"delta":{"tool_calls":[{"index":index,"id":id,"type":"function","function":{"name":"memory_write","arguments":"{\"content\":\"oolong\"}"}}]}}]})
            }
            ProviderProtocol::Anthropic => {
                json!({"type":"content_block_start","index":index,"content_block":{"type":"tool_use","id":id,"name":"memory_write","input":{"content":"oolong"}}})
            }
            ProviderProtocol::Gemini => {
                json!({"candidates":[{"content":{"parts":[{"functionCall":write()}]}}]})
            }
        };
        write!(payload, "data: {frame}\n\n").expect("frame");
    }
    payload.push_str(match kind {
        ProviderProtocol::OpenAiCompatible => "data: {\"choices\":[{\"finish_reason\":\"tool_calls\"}],\"usage\":{\"total_tokens\":17}}\n\ndata: [DONE]\n\n",
        ProviderProtocol::Anthropic => "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"input_tokens\":10,\"output_tokens\":7}}\n\ndata: {\"type\":\"message_stop\"}\n\n",
        ProviderProtocol::Gemini => "data: {\"candidates\":[{\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"totalTokenCount\":17}}\n\n",
    });
    payload.into_bytes()
}

#[tokio::test]
async fn invalid_wire_blocks_entire_batch_but_keeps_authoritative_usage() {
    use ProviderProtocol::{Anthropic, Gemini, OpenAiCompatible};
    for kind in [OpenAiCompatible, Anthropic, Gemini] {
        for calls in [1, 2] {
            for terminated in [false, true] {
                let mut bytes = wire(kind, calls);
                if terminated {
                    bytes.extend_from_slice(b"data: private-marker\xe2\x82");
                } else {
                    let offset = bytes
                        .windows(6)
                        .rposition(|w| w == b"oolong")
                        .expect("argument");
                    bytes.insert(offset, 0xff);
                }
                let mut fixture = Fixture::new(move |_, _| bytes.clone()).await;
                let provider = fixture.config.providers.first_mut().expect("provider");
                provider.kind = kind;
                let mut fallback = provider.clone();
                "fallback".clone_into(&mut fallback.id);
                fixture.config.providers.push(fallback);
                fixture.config.models = crate::support::route_of(&["mock", "fallback"]);
                let server = fixture.start().await;
                let logs = CapturedLogs::new();
                let outcome = logs.capture_future(turn(&server)).await;
                assert!(
                    matches!(&outcome, TurnOutcome::RepliedSafeError { reason: Some(ChatFailure::InvalidStreamEncoding), safe_message, trace_id } if safe_message == &format!("{} [trace: {trace_id}]", ChatFailure::InvalidStreamEncoding.safe_user_message().expect("dedicated message"))),
                    "{kind:?} {outcome:?}"
                );
                assert!(!logs.text().contains("private-marker"));
                assert_eq!(history_len(&server).await, 0);
                assert_eq!(fixture.requests.lock().expect("requests").len(), 1);
                assert!(
                    server
                        .storage()
                        .search_facts(&key(), "oolong", 5)
                        .await
                        .expect("facts")
                        .is_empty()
                );
                let snapshot = ledger(&server).await;
                assert_eq!(
                    snapshot.settled_tokens,
                    if terminated { 17 } else { 0 },
                    "{kind:?}"
                );
                assert_eq!(snapshot.unsettled_attempts, u64::from(!terminated));
                stop(server).await;
            }
        }
    }
}

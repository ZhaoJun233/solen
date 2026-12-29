use std::sync::Arc;

use axum::{Router, body::Body, response::Response, routing::post};
use serde_json::json;
use solen_core::config::ProviderProtocol::{self, Anthropic, Gemini, OpenAiCompatible};
use solen_core::error::{ChatFailure, ErrorKind, SolenError};
use solen_core::ports::{LlmProviderPort, StreamDeltaState};

use crate::ProviderRouter;
use crate::budget_test_support::{
    FakeBudget, RecordingSink, SSE_OK_USAGE, VirtualClock, budget_config, build_router,
    endpoint_cfg, spawn_router, text_request,
};
use crate::sse::SseParser;
use crate::stream::{StreamDispatchError, StreamTargets, feed_sse};
use crate::wire::StreamAccumulator;

const PROTOCOLS: [ProviderProtocol; 3] = [OpenAiCompatible, Anthropic, Gemini];

fn tool_frame(kind: ProviderProtocol, index: usize, text: &str) -> String {
    let args = json!({"value":text});
    let id = format!("call_{index}");
    let payload = match kind {
        OpenAiCompatible => json!({"choices":[{"delta":{"tool_calls":[{
            "index":index,"id":id,"function":{"name":"lookup","arguments":args.to_string()}
        }]}}]}),
        Anthropic => json!({"type":"content_block_start","index":index,
            "content_block":{"type":"tool_use","id":id,"name":"lookup","input":args}}),
        Gemini => json!({"candidates":[{"content":{"parts":[{
            "functionCall":{"name":"lookup","args":args}
        }]}}]}),
    };
    format!("data: {payload}\n\n")
}

fn usage(kind: ProviderProtocol) -> &'static str {
    match kind {
        OpenAiCompatible => "data: {\"usage\":{\"total_tokens\":17}}\n\n",
        Anthropic => {
            "data: {\"type\":\"message_delta\",\"usage\":{\"input_tokens\":10,\"output_tokens\":7}}\n\n"
        }
        Gemini => "data: {\"usageMetadata\":{\"totalTokenCount\":17}}\n\n",
    }
}

fn terminal(kind: ProviderProtocol) -> &'static str {
    match kind {
        OpenAiCompatible => {
            "data: {\"choices\":[{\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n"
        }
        Anthropic => concat!(
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n",
            "data: {\"type\":\"message_stop\"}\n\n"
        ),
        Gemini => "data: {\"candidates\":[{\"finishReason\":\"STOP\"}]}\n\n",
    }
}

// Exercise the production feed directly: TCP writes cannot guarantee HTTP read boundaries.
fn decode<'a>(
    kind: ProviderProtocol,
    chunks: impl IntoIterator<Item = &'a [u8]>,
) -> Result<StreamAccumulator, StreamDispatchError> {
    let mut parser = SseParser::new();
    let mut acc = StreamAccumulator::new(kind, "mock".into(), "test".into());
    let targets = StreamTargets {
        sink: None,
        cancel: None,
        delta_state: &StreamDeltaState::new(),
    };
    for chunk in chunks {
        feed_sse(&mut parser, &mut acc, Some(chunk), &targets, "mock")?;
    }
    feed_sse(&mut parser, &mut acc, None, &targets, "mock")?;
    Ok(acc)
}

fn assert_encoding_failure(failure: &StreamDispatchError, expected_usage: Option<u64>) {
    assert_eq!(
        failure.error,
        SolenError::Chat(ChatFailure::InvalidStreamEncoding)
    );
    assert_eq!(failure.error.kind(), ErrorKind::Permanent);
    assert_eq!(failure.usage_tokens, expected_usage);
    assert!(!format!("{failure:?} {}", failure.error).contains("private"));
}

#[test]
fn tool_arguments_preserve_valid_utf8_including_split_replacement_characters() {
    for kind in PROTOCOLS {
        for count in [1, 2] {
            for text in ["ab", "a\u{fffd}b", "中文🦀"] {
                let mut wire: String = (0..count).map(|i| tool_frame(kind, i, text)).collect();
                let trailing = decode(kind, wire.trim_end().as_bytes().chunks(1))
                    .unwrap()
                    .into_response();
                assert_eq!(trailing.tool_calls.len(), count);
                assert_eq!(
                    trailing.tool_calls.last().unwrap().arguments,
                    json!({"value":text})
                );
                wire.push_str(usage(kind));
                wire.push_str(terminal(kind));
                assert!(wire.contains(text));
                for (body, chunk_size) in [
                    (wire.as_str(), wire.len()),
                    (wire.as_str(), 1),
                    (wire.trim_end(), 1),
                ] {
                    let acc = decode(kind, body.as_bytes().chunks(chunk_size)).unwrap();
                    assert!(acc.is_terminated());
                    assert_eq!(acc.complete_usage_total(), Some(17));
                    let response = acc.into_generation().into_complete().unwrap();
                    assert_eq!(response.tool_calls.len(), count);
                    for call in response.tool_calls {
                        assert_eq!(call.arguments, json!({"value":text}));
                    }
                }
            }
        }
    }
}

fn corrupt_tool(kind: ProviderProtocol, index: usize, bad: &[u8]) -> Vec<u8> {
    let frame = tool_frame(kind, index, "private-marker");
    let (before, after) = frame.split_once("marker").unwrap();
    [before.as_bytes(), bad, after.as_bytes()].concat()
}

#[test]
fn bad_utf8_in_any_tool_blocks_the_batch_before_generation() {
    for kind in PROTOCOLS {
        for index in [0, 1] {
            let prefix = if index == 1 {
                tool_frame(kind, 0, "first")
            } else {
                String::new()
            };
            for bad in [b"a\xffb".as_slice(), b"\xf0\x9f\xa6"] {
                let corrupt = corrupt_tool(kind, index, bad);
                let body = [
                    prefix.as_bytes(),
                    &corrupt,
                    usage(kind).as_bytes(),
                    terminal(kind).as_bytes(),
                ]
                .concat();
                let eof = [prefix.as_bytes(), corrupt.strip_suffix(b"\n\n").unwrap()].concat();
                for (wire, size) in [(&body, body.len()), (&body, 1), (&eof, 1)] {
                    assert_encoding_failure(&decode(kind, wire.chunks(size)).unwrap_err(), None);
                }
            }
        }
    }
}

#[test]
fn terminal_usage_survives_only_payload_failures_independent_of_chunking() {
    for kind in PROTOCOLS {
        for index in [0, 1] {
            let calls: String = (0..=index).map(|i| tool_frame(kind, i, "ab")).collect();
            for (suffix, expected) in [
                (format!("{}{}", usage(kind), terminal(kind)), Some(17)),
                (usage(kind).to_owned(), None),
                (terminal(kind).to_owned(), None),
            ] {
                let prefix = format!("{calls}{suffix}");
                let bad = b"data: private\xff\n\n";
                let wire = [prefix.as_bytes(), bad].concat();
                for failure in [
                    decode(kind, [wire.as_slice()]).unwrap_err(),
                    decode(kind, [prefix.as_bytes(), bad]).unwrap_err(),
                    decode(kind, wire.chunks(1)).unwrap_err(),
                    decode(kind, [prefix.as_bytes(), b"data: private\xe4\xb8"]).unwrap_err(),
                ] {
                    assert_encoding_failure(&failure, expected);
                }
                let consumer =
                    decode(kind, [prefix.as_bytes(), b"data: {private\n\n"]).unwrap_err();
                assert_eq!(consumer.usage_tokens, expected);
                assert_eq!(consumer.error.kind(), ErrorKind::Transient);
                assert!(!format!("{consumer:?}").contains("private"));
            }
        }
    }
}

#[test]
fn gemini_thought_split_across_chunks_and_frames_never_reaches_the_sink() {
    let thought =
        json!({"thought":true,"text":"private🦀","functionCall":{"name":"private","args":{}}});
    let answer = json!({"text":"answer"});
    for parts in [
        vec![json!([thought, answer])],
        vec![json!([thought]), json!([answer])],
    ] {
        let mut parser = SseParser::new();
        let mut acc = StreamAccumulator::new(Gemini, "mock".into(), "test".into());
        let sink = RecordingSink::default();
        let targets = StreamTargets {
            sink: Some(&sink),
            cancel: None,
            delta_state: &StreamDeltaState::new(),
        };
        for frame in parts {
            let payload = json!({"candidates":[{"content":{"parts":frame}}]});
            for byte in format!("data: {payload}\n\n").as_bytes().chunks(1) {
                feed_sse(&mut parser, &mut acc, Some(byte), &targets, "mock").unwrap();
            }
        }
        feed_sse(
            &mut parser,
            &mut acc,
            Some(terminal(Gemini).as_bytes()),
            &targets,
            "mock",
        )
        .unwrap();
        feed_sse(&mut parser, &mut acc, None, &targets, "mock").unwrap();
        let response = acc.into_generation().into_final_answer().unwrap();
        assert_eq!(response.text, "answer");
        assert!(response.tool_calls.is_empty());
        assert_eq!(sink.text_deltas(), ["answer"]);
    }
}

#[test]
fn framing_limits_stay_transient_and_unresolved_after_terminal_usage() {
    let mut line = vec![b'x'; crate::sse::MAX_SSE_LINE_BYTES];
    line.push(b'x');
    let frame = format!("data: {}\n", "x".repeat(1024)).repeat(1024);
    for bad in [line.as_slice(), frame.as_bytes()] {
        let failure = decode(OpenAiCompatible, [SSE_OK_USAGE.as_bytes(), bad]).unwrap_err();
        assert_eq!(failure.usage_tokens, None);
        assert_eq!(failure.error.kind(), ErrorKind::Transient);
    }
}

async fn route(
    kind: ProviderProtocol,
    body: Vec<u8>,
) -> (ProviderRouter, Arc<FakeBudget>, tokio::task::JoinHandle<()>) {
    let app = Router::new().fallback(post(move || async move {
        Response::builder()
            .header("content-type", "text/event-stream")
            .body(Body::from(body))
            .unwrap()
    }));
    let (base, server) = spawn_router(app).await;
    let ledger = Arc::new(FakeBudget::new());
    let providers = ["first", "fallback"].map(|id| {
        let mut endpoint = endpoint_cfg(id, base.clone(), 1, 2, 5000);
        endpoint.kind = kind;
        endpoint
    });
    let router = build_router(
        &providers,
        &["first", "fallback"],
        &Arc::new(VirtualClock::new(0)),
        &ledger,
        budget_config(100_000, Some(128), Some(10_000)),
    );
    (router, ledger, server)
}

#[tokio::test]
async fn invalid_encoding_stops_routing_and_ledger_fault_takes_precedence() {
    for kind in PROTOCOLS {
        for terminal_usage in [false, true] {
            for ledger_fault in [false, true] {
                let mut body = tool_frame(kind, 0, "first").into_bytes();
                if terminal_usage {
                    body.extend_from_slice(usage(kind).as_bytes());
                    body.extend_from_slice(terminal(kind).as_bytes());
                }
                body.extend_from_slice(&corrupt_tool(kind, 1, b"a\xffb"));
                let (router, ledger, server) = route(kind, body).await;
                if ledger_fault {
                    ledger.arm_settle_some_fault();
                    ledger.arm_settle_unresolved_fault();
                }
                let error = router.complete(&text_request(Some(64))).await.unwrap_err();
                server.abort();
                assert_eq!(ledger.reserves().len(), 1);
                let settles = ledger.settles();
                assert_eq!(settles.len(), 1);
                assert_eq!(
                    settles.first().unwrap().actual_tokens,
                    terminal_usage.then_some(17)
                );
                if ledger_fault {
                    assert!(matches!(
                        error,
                        SolenError::Internal {
                            component: "budget",
                            ..
                        }
                    ));
                } else {
                    assert_eq!(error, SolenError::Chat(ChatFailure::InvalidStreamEncoding));
                }
                assert!(!format!("{error:?} {error}").contains("private"));
            }
        }
    }
}

#[tokio::test]
async fn router_rejects_blank_stop_and_thought_only_without_losing_usage() {
    let blank = SSE_OK_USAGE.replace("\"ok\"", "\"   \"");
    let thought = format!(
        "data: {}\n\n",
        json!({
            "candidates":[{"content":{"parts":[{"thought":true,"text":"private","functionCall":{"name":"private","args":{}}}]},"finishReason":"STOP"}],
            "usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":2,"thoughtsTokenCount":7,"totalTokenCount":17}
        })
    );
    for (kind, body) in [(OpenAiCompatible, blank), (Gemini, thought)] {
        let (router, ledger, server) = route(kind, body.into_bytes()).await;
        let req = text_request(Some(64));
        let sink = RecordingSink::default();
        for error in [
            router.complete(&req).await.unwrap_err(),
            router
                .complete_stream(&req, Some(&sink), None)
                .await
                .unwrap_err(),
        ] {
            assert_eq!(error, SolenError::Chat(ChatFailure::Incomplete));
            assert!(!format!("{error:?} {error}").contains("private"));
        }
        if kind == Gemini {
            assert!(sink.text_deltas().is_empty());
        }
        assert_eq!(ledger.reserves().len(), 2);
        assert_eq!(ledger.settles().len(), 2);
        assert_eq!(ledger.used_tokens(), 34);
        server.abort();
    }
}

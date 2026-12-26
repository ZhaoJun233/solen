//! Stage S2 R3 focused boundary regressions for R2-5 and R2-6.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use serde_json::json;
use solen_core::config::ProviderProtocol;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::{LlmProviderPort, LlmStreamEvent};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::budget_test_support::{
    RecordingSink, SSE_OK_USAGE, VirtualClock, endpoint_cfg, route_of, spawn_router, sse_response,
    text_request,
};
use crate::sse::SseFrame;
use crate::wire::StreamAccumulator;
use crate::{CircuitState, ProviderRouter, TokioCancelAdapter};

// ---------------------------------------------------------------------------
// R2-5: half-open stream cancelled mid-stream releases only its own permit
// ---------------------------------------------------------------------------

struct StreamProbeState {
    calls: AtomicUsize,
    started: Notify,
    release: Notify,
}

async fn stream_probe_handler(State(state): State<Arc<StreamProbeState>>) -> Response {
    let call = state.calls.fetch_add(1, Ordering::AcqRel);
    if call == 0 {
        return Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(Body::from("synthetic outage"))
            .expect("503 response");
    }
    if call > 1 {
        return sse_response(SSE_OK_USAGE);
    }
    let (sender, mut receiver) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(4);
    let state = Arc::clone(&state);
    tokio::spawn(async move {
        if sender
            .send(Ok(
                "data: {\"choices\":[{\"delta\":{\"content\":\"chunk\"}}]}\n\n".to_owned(),
            ))
            .await
            .is_ok()
        {
            state.started.notify_one();
            state.release.notified().await;
            drop(sender.send(Ok(SSE_OK_USAGE.to_owned())).await);
        }
    });
    let stream = futures_util::stream::poll_fn(move |cx| receiver.poll_recv(cx));
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(stream))
        .expect("streaming sse response")
}

#[tokio::test]
async fn r2_5_half_open_stream_cancelled_midstream_releases_probe_and_allows_next() {
    let state = Arc::new(StreamProbeState {
        calls: AtomicUsize::new(0),
        started: Notify::new(),
        release: Notify::new(),
    });
    let app = Router::new()
        .route("/chat/completions", post(stream_probe_handler))
        .with_state(Arc::clone(&state));
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(325_000));
    let router = ProviderRouter::from_config_with_clock(
        &[endpoint_cfg("primary", base, 10, 1, 5_000)],
        &route_of(&["primary"]),
        None,
        Arc::clone(&clock) as Arc<dyn TimeSource>,
        clock.clone(),
    )
    .expect("build router")
    .with_base_backoff_ms(0);

    let first = router
        .complete(&text_request(None))
        .await
        .expect_err("503 trips the breaker");
    assert_eq!(first.kind(), ErrorKind::Transient);
    clock.advance(10);
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen)
    );

    let token = CancellationToken::new();
    let adapter = TokioCancelAdapter::new(token.clone());
    let sink = RecordingSink::default();
    let request = text_request(None);
    let mut probe = router.complete_stream(&request, Some(&sink), Some(&adapter));
    tokio::select! {
        () = state.started.notified() => {}
        result = &mut probe => panic!("half-open probe finished before delta: {result:?}"),
    }
    tokio::select! {
        () = async {
            loop {
                if !sink.text_deltas().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        } => {}
        result = &mut probe => panic!("half-open probe finished before delta: {result:?}"),
    }
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen)
    );

    token.cancel();
    let err = tokio::time::timeout(Duration::from_secs(2), &mut probe)
        .await
        .expect("cancelled stream must return promptly")
        .expect_err("mid-stream cancellation must fail explicitly");
    assert_eq!(
        err,
        SolenError::Cancelled {
            component: "providers"
        }
    );
    assert_eq!(sink.text_deltas(), vec!["chunk".to_owned()]);
    assert_eq!(sink.done_count(), 0);
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen),
        "cancelled half-open stream must keep the breaker half-open"
    );

    let follow = router
        .complete(&text_request(None))
        .await
        .expect("cancelled probe slot must be released for the next probe");
    assert_eq!(follow.text, "ok");
    assert_eq!(state.calls.load(Ordering::Acquire), 3);
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    state.release.notify_one();
    server.abort();
}

// ---------------------------------------------------------------------------
// R2-6: protocol terminal markers emit Done exactly once
// ---------------------------------------------------------------------------

fn data_frame(value: &serde_json::Value) -> SseFrame {
    SseFrame {
        event: None,
        data: value.to_string(),
    }
}

fn raw_frame(data: &str) -> SseFrame {
    SseFrame {
        event: None,
        data: data.to_owned(),
    }
}

fn event_frame(event: &str, value: &serde_json::Value) -> SseFrame {
    SseFrame {
        event: Some(event.to_owned()),
        data: value.to_string(),
    }
}

fn consume_all(kind: ProviderProtocol, frames: &[SseFrame]) -> StreamAccumulator {
    let mut acc = StreamAccumulator::new(kind, "mock".to_owned(), "model-test".to_owned());
    for frame in frames {
        acc.consume_frame(frame).expect("consume frame");
    }
    acc
}

fn finish_done_count(acc: &mut StreamAccumulator) -> usize {
    let first = acc.finish_events();
    let second = acc.finish_events();
    let first_done = first
        .iter()
        .filter(|event| matches!(event, LlmStreamEvent::Done { .. }))
        .count();
    let second_done = second
        .iter()
        .filter(|event| matches!(event, LlmStreamEvent::Done { .. }))
        .count();
    assert_eq!(second_done, 0, "finish_events must be idempotent");
    assert_eq!(
        first_done,
        usize::from(acc.is_terminated()),
        "valid terminal marker emits exactly one Done"
    );
    first_done
}

#[test]
fn r2_6_openai_finish_reason_and_done_emit_single_done() {
    let mut acc = consume_all(
        ProviderProtocol::OpenAiCompatible,
        &[
            data_frame(&json!({"choices": [{"delta": {"content": "x"}}]})),
            data_frame(&json!({"choices": [{"delta": {}, "finish_reason": "stop"}]})),
            raw_frame("[DONE]"),
            raw_frame("[DONE]"),
        ],
    );
    assert!(acc.is_terminated());
    assert_eq!(finish_done_count(&mut acc), 1);
}

#[test]
fn r2_6_anthropic_requires_message_stop_and_emits_single_done() {
    let frames = [
        event_frame(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 0,
                "delta": {"type": "text_delta", "text": "x"}}),
        ),
        event_frame(
            "message_delta",
            &json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}}),
        ),
        event_frame("message_stop", &json!({"type": "message_stop"})),
        raw_frame("[DONE]"),
    ];
    let mut acc = consume_all(ProviderProtocol::Anthropic, &frames);
    assert!(acc.is_terminated());
    assert_eq!(finish_done_count(&mut acc), 1);

    let prefix = frames.get(..2).expect("first two anthropic frames");
    let mut without_stop = consume_all(ProviderProtocol::Anthropic, prefix);
    assert!(!without_stop.is_terminated());
    assert_eq!(finish_done_count(&mut without_stop), 0);

    let delta_frame = frames.first().expect("delta frame").clone();
    let mut foreign_done = consume_all(
        ProviderProtocol::Anthropic,
        &[delta_frame, raw_frame("[DONE]")],
    );
    assert!(!foreign_done.is_terminated());
    assert_eq!(finish_done_count(&mut foreign_done), 0);
}

#[test]
fn r2_6_gemini_requires_finish_reason_and_ignores_foreign_done() {
    let stop_frame = data_frame(&json!({
        "candidates": [{
            "content": {"parts": [{"text": "x"}]},
            "finishReason": "STOP"
        }]
    }));
    let mut acc = consume_all(
        ProviderProtocol::Gemini,
        &[stop_frame.clone(), raw_frame("[DONE]")],
    );
    assert!(acc.is_terminated());
    assert_eq!(finish_done_count(&mut acc), 1);

    let text_only = data_frame(&json!({
        "candidates": [{"content": {"parts": [{"text": "partial "}]}}]
    }));
    let mut foreign_done = consume_all(ProviderProtocol::Gemini, &[text_only, raw_frame("[DONE]")]);
    assert!(!foreign_done.is_terminated());
    assert_eq!(finish_done_count(&mut foreign_done), 0);
}

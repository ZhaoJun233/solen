//! Stage S2 R2 regression tests for B1 / B2 / B3 / B4 / B5 and budget rejection metrics.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::{
    BUDGET_EXHAUSTED_CODE, BUDGET_REJECTED_CODE, BUDGET_UNBOUNDED_INPUT_CODE, BudgetAttemptStatus,
    BudgetMetricsPort, LlmProviderPort, LlmRequest, TurnBudgetTracker,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::budget_guard::{estimate_wire_input_upper_bound, with_output_ceiling};
use crate::budget_test_support::{
    FakeBudget, FakeMode, RecordingBudgetMetrics, RecordingSink, SSE_NO_USAGE, SSE_OK_USAGE,
    VirtualClock, budget_config, build_router, endpoint_cfg, image_request, spawn_router,
    sse_response, text_request,
};
use crate::{CircuitState, TokioCancelAdapter};

const SSE_PARTIAL_TRUNCATED: &str =
    "data: {\"choices\":[{\"delta\":{\"content\":\"partial \"}}]}\n\n";
const SSE_EMPTY_TRUNCATED: &str = "data: {\"choices\":[{\"delta\":{}}]}\n\n";
const SSE_FINISH_REASON_ONLY: &str =
    "data: {\"choices\":[{\"delta\":{\"content\":\"done\"},\"finish_reason\":\"stop\"}]}\n\n";
const SSE_USAGE_PROMPT_ONLY: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n\
data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9}}\n\n\
data: [DONE]\n\n";
const SSE_USAGE_COMPLETION_ONLY: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n\
data: {\"choices\":[],\"usage\":{\"completion_tokens\":2}}\n\n\
data: [DONE]\n\n";
const SSE_USAGE_COMPLETE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n\
data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":2}}\n\n\
data: [DONE]\n\n";
const SSE_USAGE_ZERO: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n\
data: {\"choices\":[],\"usage\":{\"prompt_tokens\":0,\"completion_tokens\":0}}\n\n\
data: [DONE]\n\n";

fn openai_wire_bound(request: &LlmRequest, output_ceiling: u32) -> u64 {
    let effective = with_output_ceiling(request, output_ceiling);
    let encoded = crate::wire::encode_request(
        solen_core::config::ProviderProtocol::OpenAiCompatible,
        "http://example.invalid/v1",
        "gpt-4o-mini",
        &effective,
    )
    .expect("encode wire payload");
    let bytes = serde_json::to_vec(&encoded.body).expect("serialize wire payload");
    estimate_wire_input_upper_bound(bytes.len(), effective.messages.len()).expect("wire bound")
}

async fn settled_actual_for_usage(body: &'static str) -> Option<u64> {
    let app = Router::new().route(
        "/chat/completions",
        post(move || async move { sse_response(body) }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(230_000));
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[endpoint_cfg("primary", base, 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), None),
    );
    let response = router
        .complete(&text_request(None))
        .await
        .expect("terminated stream succeeds");
    assert_eq!(response.text, "x");
    server.abort();
    fake.settles()
        .first()
        .expect("settle request")
        .actual_tokens
}

#[tokio::test]
async fn b1_shared_turn_tracker_caps_calls_and_keeps_unresolved_reservations() {
    let app = Router::new().route(
        "/chat/completions",
        post(|| async { sse_response(SSE_NO_USAGE) }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(200_000));
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[endpoint_cfg("primary", base, 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(10_000, Some(100), None),
    );
    let reserved = openai_wire_bound(&text_request(None), 100).saturating_add(100);
    let tracker = Arc::new(TurnBudgetTracker::new(Some(
        reserved.saturating_mul(2).saturating_sub(1),
    )));
    let mut request = text_request(None);
    request.turn_budget = Some(Arc::clone(&tracker));

    let first = router
        .complete(&request)
        .await
        .expect("first call fits the shared turn budget");
    assert_eq!(first.text, "no-usage");
    assert_eq!(tracker.spent_tokens(), reserved);

    let second = router
        .complete(&request)
        .await
        .expect_err("second call in the same turn must exceed per-turn cap");
    assert_eq!(
        second,
        SolenError::PolicyDenied {
            component: "providers",
            reason: BUDGET_REJECTED_CODE
        }
    );
    assert_eq!(fake.reserves().len(), 1);
    assert_eq!(fake.settles().len(), 1);
    assert_eq!(fake.settles().first().expect("settle").actual_tokens, None);
    server.abort();
}

#[tokio::test]
async fn b1_shared_turn_tracker_reconciles_reported_usage_across_calls() {
    let app = Router::new().route(
        "/chat/completions",
        post(|| async { sse_response(SSE_OK_USAGE) }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(205_000));
    let fake = Arc::new(FakeBudget::new());
    let reserved = openai_wire_bound(&text_request(None), 100).saturating_add(100);
    let per_turn = reserved
        .saturating_add(17)
        .min(reserved.saturating_mul(2).saturating_sub(1));
    assert!(per_turn >= reserved.saturating_add(17));
    assert!(per_turn < reserved.saturating_mul(2));
    let router = build_router(
        &[endpoint_cfg("primary", base, 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(10_000, Some(100), Some(per_turn)),
    );
    let tracker = Arc::new(TurnBudgetTracker::new(Some(1_000)));
    let mut request = text_request(None);
    request.turn_budget = Some(Arc::clone(&tracker));

    for _ in 0..2 {
        let response = router
            .complete(&request)
            .await
            .expect("reconciled actual usage leaves room for the next call");
        assert_eq!(response.text, "ok");
    }
    assert_eq!(tracker.spent_tokens(), 34);
    let settles = fake.settles();
    assert_eq!(settles.len(), 2);
    assert!(
        settles
            .iter()
            .all(|settle| settle.actual_tokens == Some(17))
    );
    server.abort();
}

#[tokio::test]
async fn b1_shared_turn_tracker_releases_unspent_reservation_on_pre_dispatch_cancel() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let app = Router::new().route(
        "/chat/completions",
        post(move || {
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::AcqRel);
                sse_response(SSE_OK_USAGE)
            }
        }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(210_000));
    let fake = Arc::new(FakeBudget::new());
    let token = CancellationToken::new();
    fake.arm_cancel_on_reserve(token.clone());
    let adapter = TokioCancelAdapter::new(token);
    let router = build_router(
        &[endpoint_cfg("primary", base, 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(10_000, Some(100), None),
    );
    let reserved = openai_wire_bound(&text_request(None), 100).saturating_add(100);
    let tracker = Arc::new(TurnBudgetTracker::new(Some(reserved)));
    let mut request = text_request(None);
    request.turn_budget = Some(Arc::clone(&tracker));

    let cancelled = router
        .complete_stream(&request, None, Some(&adapter))
        .await
        .expect_err("pre-dispatch cancellation must fail");
    assert_eq!(
        cancelled,
        SolenError::Cancelled {
            component: "providers"
        }
    );
    assert_eq!(tracker.spent_tokens(), 0);
    assert_eq!(fake.releases().len(), 1);
    assert_eq!(calls.load(Ordering::Acquire), 0);

    let response = router
        .complete(&request)
        .await
        .expect("released turn reservation lets the next call through");
    assert_eq!(response.text, "ok");
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(tracker.spent_tokens(), 17);
    server.abort();
}

#[tokio::test]
async fn b2_quote_ref_wire_expansion_is_bounded_before_reserve_and_dispatch() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let app = Router::new().route(
        "/chat/completions",
        post(move || {
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::AcqRel);
                sse_response("data: [DONE]\n\n")
            }
        }),
    );
    let (base, server) = spawn_router(app).await;
    let mut request = text_request(None);
    request.messages.first_mut().expect("user message").blocks = vec![
        ContentBlock::QuoteRef {
            quoted_message_id: "x".to_owned(),
            preview: None,
        };
        64
    ];

    let effective = with_output_ceiling(&request, 64);
    let encoded = crate::wire::encode_request(
        solen_core::config::ProviderProtocol::OpenAiCompatible,
        "http://example.invalid/v1",
        "gpt-4o-mini",
        &effective,
    )
    .expect("encode quote payload");
    let content_len = encoded
        .body
        .get("messages")
        .and_then(serde_json::Value::as_array)
        .and_then(|messages| messages.first())
        .and_then(|message| message.get("content"))
        .and_then(serde_json::Value::as_str)
        .map_or(0, str::len);
    assert!(
        content_len >= 703,
        "quote refs expand to at least 703 bytes, got {content_len}"
    );
    let payload_bytes = serde_json::to_vec(&encoded.body).expect("serialize quote payload");
    let bound = estimate_wire_input_upper_bound(payload_bytes.len(), effective.messages.len())
        .expect("wire bound");
    assert!(bound >= 703);
    assert!(bound.saturating_add(64) > 230);

    let clock = Arc::new(VirtualClock::new(220_000));
    let fake = Arc::new(FakeBudget::new());
    fake.set_mode(FakeMode::EnforceDaily);
    let router = build_router(
        &[endpoint_cfg("primary", base, 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(230, Some(64), None),
    );
    let err = router
        .complete(&request)
        .await
        .expect_err("expanded quote payload exceeds the 230-token daily limit");
    assert_eq!(
        err,
        SolenError::PolicyDenied {
            component: "providers",
            reason: BUDGET_EXHAUSTED_CODE
        }
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    let reserves = fake.reserves();
    assert_eq!(reserves.len(), 1);
    let reserve = reserves.first().expect("reserve request");
    assert_eq!(reserve.daily_limit_tokens, 230);
    assert!(reserve.reserved_tokens > 230);
    assert!(fake.settles().is_empty());
    server.abort();
}

#[tokio::test]
async fn b3_truncated_sse_after_visible_delta_errors_and_never_fails_over() {
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/trunc/chat/completions",
            post(|| async { sse_response(SSE_PARTIAL_TRUNCATED) }),
        )
        .route(
            "/fallback/chat/completions",
            post(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(SSE_OK_USAGE)
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(225_000));
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[
            endpoint_cfg("primary", format!("{base}/trunc"), 10, 3, 1_000),
            endpoint_cfg("fallback", format!("{base}/fallback"), 20, 3, 1_000),
        ],
        &["primary", "fallback"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), None),
    );
    let sink = RecordingSink::default();
    let err = router
        .complete_stream(&text_request(None), Some(&sink), None)
        .await
        .expect_err("EOF before protocol terminal marker must be an explicit error");
    assert!(matches!(
        err,
        SolenError::Chat(solen_core::error::ChatFailure::TransportInterrupted)
    ));
    assert!(err.is_retryable());
    assert_eq!(sink.text_deltas(), vec!["partial ".to_owned()]);
    assert_eq!(sink.done_count(), 0);
    assert_eq!(fallback_calls.load(Ordering::Acquire), 0);
    assert_eq!(fake.reserves().len(), 1);
    let settles = fake.settles();
    assert_eq!(settles.len(), 1);
    assert_eq!(settles.first().expect("settle").actual_tokens, None);
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    server.abort();
}

#[tokio::test]
async fn b3_truncated_sse_before_visible_delta_fails_over_and_settles_both_attempts() {
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/empty/chat/completions",
            post(|| async { sse_response(SSE_EMPTY_TRUNCATED) }),
        )
        .route(
            "/fallback/chat/completions",
            post(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(SSE_OK_USAGE)
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(226_000));
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[
            endpoint_cfg("primary", format!("{base}/empty"), 10, 3, 1_000),
            endpoint_cfg("fallback", format!("{base}/fallback"), 20, 3, 1_000),
        ],
        &["primary", "fallback"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), None),
    );
    let response = router
        .complete(&text_request(None))
        .await
        .expect("pre-delta truncation may fail over to fallback");
    assert_eq!(response.provider_id, "fallback");
    assert_eq!(fallback_calls.load(Ordering::Acquire), 1);
    let settles = fake.settles();
    assert_eq!(settles.len(), 2);
    assert_eq!(settles.first().expect("primary settle").actual_tokens, None);
    assert_eq!(
        settles.get(1).expect("fallback settle").actual_tokens,
        Some(17)
    );
    server.abort();
}

#[tokio::test]
async fn b3_finish_reason_terminates_stream_and_partial_or_zero_usage_is_exact() {
    let app = Router::new().route(
        "/finish/chat/completions",
        post(|| async { sse_response(SSE_FINISH_REASON_ONLY) }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(227_000));
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[endpoint_cfg(
            "primary",
            format!("{base}/finish"),
            10,
            3,
            1_000,
        )],
        &["primary"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), None),
    );
    let response = router
        .complete(&text_request(None))
        .await
        .expect("explicit terminal finish_reason is accepted without [DONE]");
    assert_eq!(response.text, "done");
    assert_eq!(fake.settles().first().expect("settle").actual_tokens, None);
    server.abort();

    assert_eq!(settled_actual_for_usage(SSE_USAGE_PROMPT_ONLY).await, None);
    assert_eq!(
        settled_actual_for_usage(SSE_USAGE_COMPLETION_ONLY).await,
        None
    );
    assert_eq!(settled_actual_for_usage(SSE_USAGE_COMPLETE).await, Some(11));
    assert_eq!(settled_actual_for_usage(SSE_USAGE_ZERO).await, Some(0));
}

struct HalfOpenDropState {
    calls: AtomicUsize,
    started: Notify,
    release: Notify,
}

async fn half_open_drop_handler(State(state): State<Arc<HalfOpenDropState>>) -> Response {
    let call = state.calls.fetch_add(1, Ordering::AcqRel);
    if call == 0 {
        return Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(axum::body::Body::from("outage"))
            .expect("503 response");
    }
    if call == 1 {
        state.started.notify_one();
        state.release.notified().await;
    }
    sse_response(SSE_OK_USAGE)
}

#[tokio::test]
async fn b4_dropped_half_open_probe_releases_permit_and_settles_unresolved() {
    let state = Arc::new(HalfOpenDropState {
        calls: AtomicUsize::new(0),
        started: Notify::new(),
        release: Notify::new(),
    });
    let app = Router::new()
        .route("/chat/completions", post(half_open_drop_handler))
        .with_state(Arc::clone(&state));
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(250_000));
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[endpoint_cfg("primary", base, 10, 1, 5_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(10_000, Some(64), None),
    );

    let first = router
        .complete(&text_request(None))
        .await
        .expect_err("503 trips breaker");
    assert_eq!(first.kind(), ErrorKind::Transient);
    assert_eq!(state.calls.load(Ordering::Acquire), 1);
    assert!(matches!(
        router.circuit_state("primary"),
        Some(CircuitState::Open { .. })
    ));
    clock.advance(10);
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen)
    );

    let request = text_request(None);
    let mut probe = router.complete(&request);
    tokio::select! {
        () = state.started.notified() => {}
        result = &mut probe => panic!("probe finished unexpectedly: {result:?}"),
    }
    assert_eq!(state.calls.load(Ordering::Acquire), 2);
    drop(probe);

    tokio::time::timeout(Duration::from_secs(2), async {
        while fake.settles().len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dropped dispatched attempt must be settled asynchronously");
    let reserves = fake.reserves();
    assert_eq!(reserves.len(), 2);
    let probe_attempt_id = reserves
        .get(1)
        .expect("probe reserve")
        .attempt_id
        .as_str()
        .to_owned();
    assert_eq!(
        fake.row_status(&probe_attempt_id),
        Some(BudgetAttemptStatus::Unsettled)
    );
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen)
    );

    clock.advance(300);
    let follow = tokio::time::timeout(Duration::from_millis(1_500), router.complete(&request))
        .await
        .expect("follow-up waits for bounded probe completion")
        .expect("released half-open permit allows the next probe");
    assert_eq!(follow.text, "ok");
    assert_eq!(state.calls.load(Ordering::Acquire), 3);
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    state.release.notify_waiters();
    server.abort();
}

#[tokio::test]
async fn b5_unresolved_settlement_ledger_error_stops_route_without_failover() {
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/a/chat/completions",
            post(|| async {
                Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(axum::body::Body::from("outage"))
                    .expect("503 response")
            }),
        )
        .route(
            "/b/chat/completions",
            post(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(SSE_OK_USAGE)
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(260_000));
    let fake = Arc::new(FakeBudget::new());
    fake.arm_settle_unresolved_fault();
    let router = build_router(
        &[
            endpoint_cfg("a", format!("{base}/a"), 10, 1, 5_000),
            endpoint_cfg("b", format!("{base}/b"), 20, 1, 5_000),
        ],
        &["a", "b"],
        &clock,
        &fake,
        budget_config(10_000, Some(64), None),
    );
    let err = router
        .complete(&text_request(None))
        .await
        .expect_err("ledger settlement fault must abort the route");
    assert!(matches!(
        err,
        SolenError::Internal {
            component: "budget",
            ..
        }
    ));
    assert_eq!(fallback_calls.load(Ordering::Acquire), 0);
    assert_eq!(fake.reserves().len(), 1);
    let settles = fake.settles();
    assert_eq!(settles.len(), 1);
    assert_eq!(settles.first().expect("settle").actual_tokens, None);
    assert!(fake.releases().is_empty());
    assert!(matches!(
        router.circuit_state("a"),
        Some(CircuitState::Open { .. })
    ));
    server.abort();
}

#[tokio::test]
async fn b5_release_and_success_settlement_ledger_errors_stop_route_without_failover() {
    // Release fault on pre-dispatch cancellation must surface the ledger error, not failover.
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/a/chat/completions",
            post(|| async { sse_response(SSE_OK_USAGE) }),
        )
        .route(
            "/b/chat/completions",
            post(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(SSE_OK_USAGE)
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(270_000));
    let fake_release = Arc::new(FakeBudget::new());
    let token = CancellationToken::new();
    fake_release.arm_cancel_on_reserve(token.clone());
    fake_release.arm_release_fault();
    let adapter = TokioCancelAdapter::new(token);
    let router_release = build_router(
        &[
            endpoint_cfg("a", format!("{base}/a"), 10, 1, 5_000),
            endpoint_cfg("b", format!("{base}/b"), 20, 1, 5_000),
        ],
        &["a", "b"],
        &clock,
        &fake_release,
        budget_config(10_000, Some(64), None),
    );
    let release_err = router_release
        .complete_stream(&text_request(None), None, Some(&adapter))
        .await
        .expect_err("release ledger fault must abort");
    assert!(matches!(
        release_err,
        SolenError::Internal {
            component: "budget",
            ..
        }
    ));
    assert_eq!(fake_release.releases().len(), 1);
    assert_eq!(fallback_calls.load(Ordering::Acquire), 0);
    assert_eq!(
        router_release.circuit_state("a"),
        Some(CircuitState::Closed)
    );

    // Success-path settlement fault must also return the ledger error and stop routing.
    let fake_success = Arc::new(FakeBudget::new());
    fake_success.arm_settle_some_fault();
    let router_success = build_router(
        &[
            endpoint_cfg("a", format!("{base}/a"), 10, 1, 5_000),
            endpoint_cfg("b", format!("{base}/b"), 20, 1, 5_000),
        ],
        &["a", "b"],
        &clock,
        &fake_success,
        budget_config(10_000, Some(64), None),
    );
    let settle_err = router_success
        .complete(&text_request(None))
        .await
        .expect_err("settlement ledger fault must abort");
    assert!(matches!(
        settle_err,
        SolenError::Internal {
            component: "budget",
            ..
        }
    ));
    assert_eq!(fallback_calls.load(Ordering::Acquire), 0);
    assert_eq!(fake_success.settles().len(), 1);
    assert_eq!(
        fake_success
            .settles()
            .first()
            .expect("settle")
            .actual_tokens,
        Some(17)
    );
    assert_eq!(
        router_success.circuit_state("a"),
        Some(CircuitState::Closed)
    );
    server.abort();
}

#[tokio::test]
async fn budget_rejections_record_metrics_for_all_three_codes() {
    let app = Router::new().route(
        "/chat/completions",
        post(|| async { sse_response(SSE_OK_USAGE) }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(280_000));
    let metrics = Arc::new(RecordingBudgetMetrics::default());
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[endpoint_cfg("primary", base.clone(), 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), None),
    )
    .with_budget_metrics(Arc::clone(&metrics) as Arc<dyn BudgetMetricsPort>);

    fake.set_mode(FakeMode::Exhausted);
    let exhausted = router
        .complete(&text_request(None))
        .await
        .expect_err("exhausted rejection");
    assert!(matches!(
        exhausted,
        SolenError::PolicyDenied {
            reason: BUDGET_EXHAUSTED_CODE,
            ..
        }
    ));
    fake.set_mode(FakeMode::Reserve);
    let unbounded = router
        .complete(&image_request())
        .await
        .expect_err("unbounded multimodal rejection");
    assert!(matches!(
        unbounded,
        SolenError::PolicyDenied {
            reason: BUDGET_UNBOUNDED_INPUT_CODE,
            ..
        }
    ));
    assert_eq!(
        metrics.reasons(),
        vec![BUDGET_EXHAUSTED_CODE, BUDGET_UNBOUNDED_INPUT_CODE]
    );

    let metrics_turn = Arc::new(RecordingBudgetMetrics::default());
    let router_turn = build_router(
        &[endpoint_cfg("primary", base, 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), Some(10)),
    )
    .with_budget_metrics(Arc::clone(&metrics_turn) as Arc<dyn BudgetMetricsPort>);
    let rejected = router_turn
        .complete(&text_request(None))
        .await
        .expect_err("per-turn rejection");
    assert!(matches!(
        rejected,
        SolenError::PolicyDenied {
            reason: BUDGET_REJECTED_CODE,
            ..
        }
    ));
    assert_eq!(metrics_turn.reasons(), vec![BUDGET_REJECTED_CODE]);
    server.abort();
}

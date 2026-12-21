//! D2-A / M9 pre-attempt budget admission and settlement tests (part 1).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use chrono::DateTime;
use serde_json::Value;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::LlmProviderPort;
use solen_core::ports::{BUDGET_EXHAUSTED_CODE, BUDGET_REJECTED_CODE, BUDGET_UNBOUNDED_INPUT_CODE};

use crate::CircuitState;
use crate::budget_guard::{estimate_wire_input_upper_bound, with_output_ceiling};
use crate::budget_test_support::{
    FakeBudget, FakeMode, SSE_NO_USAGE, SSE_OK_USAGE, VirtualClock, budget_config, build_router,
    endpoint_cfg, image_request, spawn_router, sse_response, text_request,
};

fn expected_wire_bound(request: &solen_core::ports::LlmRequest, output_ceiling: u32) -> u64 {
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

#[tokio::test]
async fn budget_reserves_before_send_and_settles_usage_in_start_window() {
    let start_unix = DateTime::parse_from_rfc3339("2026-12-21T23:59:59Z")
        .expect("timestamp")
        .timestamp();
    let clock = Arc::new(VirtualClock::new(start_unix));
    let captured = Arc::new(Mutex::new(None::<Value>));
    let handler_clock = Arc::clone(&clock);
    let handler_captured = Arc::clone(&captured);
    let app = Router::new().route(
        "/chat/completions",
        post(move |Json(body): Json<Value>| {
            let clock = Arc::clone(&handler_clock);
            let captured = Arc::clone(&handler_captured);
            async move {
                *captured.lock().expect("capture lock") = Some(body);
                clock.advance(2);
                sse_response(SSE_OK_USAGE)
            }
        }),
    );
    let (base, server) = spawn_router(app).await;
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[endpoint_cfg("primary", base.clone(), 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), None),
    );
    let request = text_request(None);
    let expected_bound = expected_wire_bound(&request, 100);
    let response = router.complete(&request).await.expect("budgeted success");
    assert_eq!(response.text, "ok");

    let reserves = fake.reserves();
    assert_eq!(reserves.len(), 1);
    let reserve = reserves.first().expect("reserve request");
    assert_eq!(reserve.window_utc_day, "2026-12-21");
    assert_eq!(reserve.now_unix, start_unix);
    assert_eq!(reserve.reserved_tokens, expected_bound.saturating_add(100));
    assert_eq!(reserve.daily_limit_tokens, 1_000);
    assert_eq!(reserve.provider_id, "primary");
    assert_eq!(reserve.model, "gpt-4o-mini");
    assert_eq!(reserve.trace_id, None);

    let settles = fake.settles();
    assert_eq!(settles.len(), 1);
    let settle = settles.first().expect("settle request");
    assert_eq!(settle.attempt_id, reserve.attempt_id);
    assert_eq!(settle.actual_tokens, Some(17));
    assert_eq!(settle.now_unix, start_unix.saturating_add(2));
    assert!(fake.releases().is_empty());

    let body = captured
        .lock()
        .expect("capture lock")
        .clone()
        .expect("body");
    assert_eq!(body.get("max_tokens"), Some(&serde_json::json!(100)));
    server.abort();
}

#[tokio::test]
async fn budget_clamps_request_output_limit_below_forced_ceiling() {
    let captured = Arc::new(Mutex::new(None::<Value>));
    let handler_captured = Arc::clone(&captured);
    let app = Router::new().route(
        "/chat/completions",
        post(move |Json(body): Json<Value>| {
            let captured = Arc::clone(&handler_captured);
            async move {
                *captured.lock().expect("capture lock") = Some(body);
                sse_response(SSE_OK_USAGE)
            }
        }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(70_000));
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[endpoint_cfg("primary", base.clone(), 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), None),
    );
    let request = text_request(Some(42));
    let expected_bound = expected_wire_bound(&request, 42);
    router.complete(&request).await.expect("budgeted success");
    let reserves = fake.reserves();
    assert_eq!(
        reserves.first().expect("reserve request").reserved_tokens,
        expected_bound.saturating_add(42)
    );
    let body = captured
        .lock()
        .expect("capture lock")
        .clone()
        .expect("body");
    assert_eq!(body.get("max_tokens"), Some(&serde_json::json!(42)));
    server.abort();
}

#[tokio::test]
async fn budget_missing_usage_stays_unresolved_without_refund() {
    let app = Router::new().route(
        "/chat/completions",
        post(|| async { sse_response(SSE_NO_USAGE) }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(80_000));
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[endpoint_cfg("primary", base.clone(), 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), None),
    );
    let response = router
        .complete(&text_request(None))
        .await
        .expect("response");
    assert_eq!(response.text, "no-usage");
    let settles = fake.settles();
    assert_eq!(settles.len(), 1);
    assert_eq!(settles.first().expect("settle").actual_tokens, None);
    assert!(fake.releases().is_empty());
    server.abort();
}

#[tokio::test]
async fn budget_exhausted_rejects_without_upstream_breaker_fault_or_failover() {
    let primary_calls = Arc::new(AtomicUsize::new(0));
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let primary = Arc::clone(&primary_calls);
    let fallback = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/chat/completions",
            post(move || {
                let counter = Arc::clone(&primary);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(SSE_OK_USAGE)
                }
            }),
        )
        .route(
            "/fallback/chat/completions",
            post(move || {
                let counter = Arc::clone(&fallback);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(SSE_OK_USAGE)
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(90_000));
    let fake = Arc::new(FakeBudget::new());
    fake.set_mode(FakeMode::Exhausted);
    let router = build_router(
        &[
            endpoint_cfg("primary", base.clone(), 10, 3, 1_000),
            endpoint_cfg("fallback", format!("{base}/fallback"), 20, 3, 1_000),
        ],
        &["primary", "fallback"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), None),
    );
    let err = router
        .complete(&text_request(None))
        .await
        .expect_err("exhausted budget must reject");
    assert_eq!(
        err,
        SolenError::PolicyDenied {
            component: "providers",
            reason: BUDGET_EXHAUSTED_CODE
        }
    );
    assert_eq!(primary_calls.load(Ordering::Acquire), 0);
    assert_eq!(fallback_calls.load(Ordering::Acquire), 0);
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    assert_eq!(fake.reserves().len(), 1);
    assert!(fake.settles().is_empty());
    assert!(fake.releases().is_empty());
    server.abort();
}

struct ProbeState {
    calls: AtomicUsize,
}

async fn probe_handler(State(state): State<Arc<ProbeState>>) -> Response {
    let call = state.calls.fetch_add(1, Ordering::AcqRel);
    if call == 0 {
        return Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(axum::body::Body::from("outage"))
            .expect("503 response");
    }
    sse_response(SSE_OK_USAGE)
}

#[tokio::test]
async fn budget_half_open_rejection_releases_probe_and_preserves_breaker_state() {
    let state = Arc::new(ProbeState {
        calls: AtomicUsize::new(0),
    });
    let app = Router::new()
        .route("/chat/completions", post(probe_handler))
        .with_state(Arc::clone(&state));
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(100_000));
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[endpoint_cfg("primary", base.clone(), 10, 1, 1_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), None),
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

    fake.set_mode(FakeMode::Exhausted);
    let rejected = router
        .complete(&text_request(None))
        .await
        .expect_err("budget exhaustion during half-open probe");
    assert_eq!(
        rejected,
        SolenError::PolicyDenied {
            component: "providers",
            reason: BUDGET_EXHAUSTED_CODE
        }
    );
    assert_eq!(state.calls.load(Ordering::Acquire), 1);
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen),
        "budget denial must not trip or close the breaker"
    );
    assert_eq!(fake.reserves().len(), 2);
    assert_eq!(fake.settles().len(), 1);
    assert_eq!(fake.settles().first().expect("settle").actual_tokens, None);
    assert!(fake.releases().is_empty());

    fake.set_mode(FakeMode::Reserve);
    let recovered = router
        .complete(&text_request(None))
        .await
        .expect("released probe permits the next attempt");
    assert_eq!(recovered.text, "ok");
    assert_eq!(state.calls.load(Ordering::Acquire), 2);
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    server.abort();
}

#[tokio::test]
async fn budget_unbounded_multimodal_and_missing_output_ceiling_rejected() {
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
    let clock = Arc::new(VirtualClock::new(110_000));
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[endpoint_cfg("primary", base.clone(), 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), None),
    );
    let multimodal = router
        .complete(&image_request())
        .await
        .expect_err("multimodal input has no provable bound");
    assert_eq!(
        multimodal,
        SolenError::PolicyDenied {
            component: "providers",
            reason: BUDGET_UNBOUNDED_INPUT_CODE
        }
    );

    let fake_no_cap = Arc::new(FakeBudget::new());
    let router_no_cap = build_router(
        &[endpoint_cfg("primary", base.clone(), 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake_no_cap,
        budget_config(1_000, None, None),
    );
    let unbounded = router_no_cap
        .complete(&text_request(None))
        .await
        .expect_err("missing forced output ceiling must reject");
    assert_eq!(
        unbounded,
        SolenError::PolicyDenied {
            component: "providers",
            reason: BUDGET_UNBOUNDED_INPUT_CODE
        }
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert!(fake.reserves().is_empty());
    assert!(fake_no_cap.reserves().is_empty());
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    server.abort();
}

#[tokio::test]
async fn budget_per_turn_limit_rejects_single_and_cumulative_attempts() {
    let primary_calls = Arc::new(AtomicUsize::new(0));
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let primary = Arc::clone(&primary_calls);
    let fallback = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/chat/completions",
            post(move || {
                let counter = Arc::clone(&primary);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    Response::builder()
                        .status(StatusCode::BAD_GATEWAY)
                        .body(axum::body::Body::from("bad gateway"))
                        .expect("502 response")
                }
            }),
        )
        .route(
            "/fallback/chat/completions",
            post(move || {
                let counter = Arc::clone(&fallback);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(SSE_OK_USAGE)
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(120_000));

    let fake_single = Arc::new(FakeBudget::new());
    let router_single = build_router(
        &[endpoint_cfg("primary", base.clone(), 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake_single,
        budget_config(1_000, Some(100), Some(10)),
    );
    let single = router_single
        .complete(&text_request(None))
        .await
        .expect_err("single attempt over per-turn cap");
    assert_eq!(
        single,
        SolenError::PolicyDenied {
            component: "providers",
            reason: BUDGET_REJECTED_CODE
        }
    );
    assert!(fake_single.reserves().is_empty());
    assert_eq!(primary_calls.load(Ordering::Acquire), 0);

    let request = text_request(None);
    let unit = expected_wire_bound(&request, 100).saturating_add(100);
    let per_turn = unit.saturating_mul(2).saturating_sub(1);
    let fake = Arc::new(FakeBudget::new());
    let router = build_router(
        &[
            endpoint_cfg("primary", base.clone(), 10, 3, 1_000),
            endpoint_cfg("fallback", format!("{base}/fallback"), 20, 3, 1_000),
        ],
        &["primary", "fallback"],
        &clock,
        &fake,
        budget_config(1_000, Some(100), Some(per_turn)),
    );
    let cumulative = router
        .complete(&request)
        .await
        .expect_err("second attempt exceeds per-turn cap");
    assert_eq!(
        cumulative,
        SolenError::PolicyDenied {
            component: "providers",
            reason: BUDGET_REJECTED_CODE
        }
    );
    assert_eq!(primary_calls.load(Ordering::Acquire), 1);
    assert_eq!(fallback_calls.load(Ordering::Acquire), 0);
    assert_eq!(fake.reserves().len(), 1);
    assert_eq!(fake.settles().len(), 1);
    assert_eq!(fake.settles().first().expect("settle").actual_tokens, None);
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    server.abort();
}

//! D2-A / M9 budget isolation, release, and unresolved-outcome tests (part 2).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use solen_core::config::BudgetConfig;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::BUDGET_REJECTED_CODE;
use solen_core::ports::LlmProviderPort;
use tokio_util::sync::CancellationToken;

use crate::budget_test_support::{
    FakeBudget, FakeMode, RecordingSink, SSE_OK_USAGE, VirtualClock, budget_config, build_router,
    endpoint_cfg, spawn_router, sse_response, text_request,
};
use crate::{CircuitState, TokioCancelAdapter};

#[tokio::test]
async fn budget_send_failure_and_partial_stream_keep_reservations_unresolved() {
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let fallback = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/fail/chat/completions",
            post(|| async {
                Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(axum::body::Body::from("outage"))
                    .expect("503 response")
            }),
        )
        .route(
            "/partial/chat/completions",
            post(|| async {
                sse_response(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"primary-partial \"}}]}\n\ndata: {\"error\":{\"type\":\"api_error\"}}\n\n",
                )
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
    let clock = Arc::new(VirtualClock::new(130_000));

    let fake_5xx = Arc::new(FakeBudget::new());
    let router_5xx = build_router(
        &[endpoint_cfg(
            "primary",
            format!("{base}/fail"),
            10,
            3,
            1_000,
        )],
        &["primary"],
        &clock,
        &fake_5xx,
        budget_config(1_000, Some(100), None),
    );
    let err = router_5xx
        .complete(&text_request(None))
        .await
        .expect_err("503 fails");
    assert_eq!(err.kind(), ErrorKind::Transient);
    let settles = fake_5xx.settles();
    assert_eq!(settles.len(), 1);
    assert_eq!(settles.first().expect("settle").actual_tokens, None);
    assert!(fake_5xx.releases().is_empty());

    let fake_partial = Arc::new(FakeBudget::new());
    let router_partial = build_router(
        &[
            endpoint_cfg("primary", format!("{base}/partial"), 10, 3, 1_000),
            endpoint_cfg("fallback", format!("{base}/fallback"), 20, 3, 1_000),
        ],
        &["primary", "fallback"],
        &clock,
        &fake_partial,
        budget_config(1_000, Some(100), None),
    );
    let sink = RecordingSink::default();
    let err = router_partial
        .complete_stream(&text_request(None), Some(&sink), None)
        .await
        .expect_err("partial stream fails explicitly");
    assert_eq!(err.kind(), ErrorKind::Transient);
    assert_eq!(sink.text_deltas(), vec!["primary-partial ".to_owned()]);
    assert_eq!(fallback_calls.load(Ordering::Acquire), 0);
    assert_eq!(fake_partial.reserves().len(), 1);
    let settles = fake_partial.settles();
    assert_eq!(settles.len(), 1);
    assert_eq!(settles.first().expect("settle").actual_tokens, None);
    assert!(fake_partial.releases().is_empty());
    server.abort();
}

#[tokio::test]
async fn budget_releases_reservation_when_request_never_dispatched() {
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
    let clock = Arc::new(VirtualClock::new(140_000));

    // Local assembly failure after reservation: base_url whitespace fails encode_request.
    let fake_local = Arc::new(FakeBudget::new());
    let router_local = build_router(
        &[endpoint_cfg("primary", "   ".to_owned(), 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake_local,
        budget_config(1_000, Some(100), None),
    );
    let local_err = router_local
        .complete(&text_request(None))
        .await
        .expect_err("local encode failure");
    assert_eq!(local_err.kind(), ErrorKind::Permanent);
    let reserves = fake_local.reserves();
    let releases = fake_local.releases();
    assert_eq!(reserves.len(), 1);
    assert_eq!(releases.len(), 1);
    assert_eq!(
        releases.first().expect("release").attempt_id,
        reserves.first().expect("reserve").attempt_id
    );
    assert!(fake_local.settles().is_empty());
    assert_eq!(calls.load(Ordering::Acquire), 0);

    // Cancellation triggered during reservation must release before dispatch.
    let fake_cancel = Arc::new(FakeBudget::new());
    let token = CancellationToken::new();
    fake_cancel.arm_cancel_on_reserve(token.clone());
    let router_cancel = build_router(
        &[endpoint_cfg("primary", base, 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake_cancel,
        budget_config(1_000, Some(100), None),
    );
    let adapter = TokioCancelAdapter::new(token);
    let cancel_err = router_cancel
        .complete_stream(&text_request(None), None, Some(&adapter))
        .await
        .expect_err("cancellation before dispatch");
    assert_eq!(
        cancel_err,
        SolenError::Cancelled {
            component: "providers"
        }
    );
    let reserves = fake_cancel.reserves();
    let releases = fake_cancel.releases();
    assert_eq!(reserves.len(), 1);
    assert_eq!(releases.len(), 1);
    assert_eq!(
        releases.first().expect("release").attempt_id,
        reserves.first().expect("reserve").attempt_id
    );
    assert!(fake_cancel.settles().is_empty());
    assert_eq!(calls.load(Ordering::Acquire), 0);
    server.abort();
}

#[tokio::test]
async fn budget_storage_fault_fails_closed_without_breaker_or_failover() {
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
    let clock = Arc::new(VirtualClock::new(150_000));
    let fake = Arc::new(FakeBudget::new());
    fake.set_mode(FakeMode::StorageFault);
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
        .expect_err("ledger fault fails closed");
    assert_eq!(
        err,
        SolenError::PolicyDenied {
            component: "providers",
            reason: BUDGET_REJECTED_CODE
        }
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    assert_eq!(fake.reserves().len(), 1);
    assert!(fake.settles().is_empty());
    assert!(fake.releases().is_empty());
    server.abort();
}

#[tokio::test]
async fn budget_already_recorded_attempt_id_fails_closed_without_upstream_send() {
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
    let clock = Arc::new(VirtualClock::new(170_000));
    let fake = Arc::new(FakeBudget::new());
    fake.set_mode(FakeMode::AlreadyRecorded);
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
        .expect_err("colliding attempt id must fail closed");
    assert_eq!(
        err,
        SolenError::PolicyDenied {
            component: "providers",
            reason: BUDGET_REJECTED_CODE
        }
    );
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    assert_eq!(fake.reserves().len(), 1);
    assert!(fake.settles().is_empty());
    assert!(fake.releases().is_empty());
    server.abort();
}

#[tokio::test]
async fn budget_disabled_skips_ledger_entirely() {
    let app = Router::new().route(
        "/chat/completions",
        post(|| async { sse_response(SSE_OK_USAGE) }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(160_000));
    let fake = Arc::new(FakeBudget::new());
    fake.set_mode(FakeMode::StorageFault);
    let router = build_router(
        &[endpoint_cfg("primary", base, 10, 3, 1_000)],
        &["primary"],
        &clock,
        &fake,
        BudgetConfig::default(),
    );
    let response = router
        .complete(&text_request(None))
        .await
        .expect("disabled");
    assert_eq!(response.text, "ok");
    assert!(fake.reserves().is_empty());
    assert!(fake.settles().is_empty());
    assert!(fake.releases().is_empty());
    server.abort();
}

//! Stage S2 R3 regression tests covering R2-3 / R2-4 / R2-5 / R2-6.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use serde_json::json;
use solen_core::config::{BudgetConfig, ProviderEndpointConfig, ProviderProtocol};
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::{
    BUDGET_EXHAUSTED_CODE, BoxFuture, BudgetAttemptStatus, BudgetPruneRequest,
    BudgetReleaseOutcome, BudgetReleaseRequest, BudgetReserveOutcome, BudgetReserveRequest,
    BudgetSettleOutcome, BudgetSettleRequest, BudgetWindowQuery, BudgetWindowSnapshot,
    LlmProviderPort, TokenBudgetPort, TurnBudgetTracker,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::budget_test_support::{
    FakeBudget, FakeMode, RecordingSink, SSE_OK_USAGE, VirtualClock, budget_config, endpoint_cfg,
    route_of, spawn_router, sse_response, text_request,
};
use crate::sse::SseFrame;
use crate::wire::StreamAccumulator;
use crate::{CircuitState, ProviderRouter, TokioCancelAdapter};

const GEMINI_TOTAL_USAGE_SSE: &str = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"x\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":9,\"candidatesTokenCount\":2,\"thoughtsTokenCount\":19,\"totalTokenCount\":30}}\n\n";
const ANTHROPIC_FOREIGN_DONE_SSE: &str = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"partial \"}}\n\ndata: [DONE]\n\n";
const GEMINI_FOREIGN_DONE_SSE: &str = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"partial \"}]}}]}\n\ndata: [DONE]\n\n";

fn protocol_endpoint(
    id: &str,
    kind: ProviderProtocol,
    base_url: String,
    model: &str,
    priority: u16,
    threshold: u32,
) -> ProviderEndpointConfig {
    ProviderEndpointConfig {
        id: id.to_owned(),
        kind,
        base_url,
        default_model: model.to_owned(),
        api_key_ref: None,
        priority,
        supports_vision: true,
        breaker_failure_threshold: threshold,
        breaker_cooldown_secs: 10,
        timeout_ms: 5_000,
    }
}

fn router_with_port(
    providers: &[ProviderEndpointConfig],
    route: &[&str],
    clock: &Arc<VirtualClock>,
    port: Arc<dyn TokenBudgetPort>,
    config: BudgetConfig,
) -> ProviderRouter {
    ProviderRouter::from_config(
        providers,
        &route_of(route),
        None,
        Arc::clone(clock) as Arc<dyn TimeSource>,
    )
    .expect("build router")
    .with_base_backoff_ms(0)
    .with_budget_guard(port, config)
}

fn fake_port(fake: &Arc<FakeBudget>) -> Arc<dyn TokenBudgetPort> {
    Arc::clone(fake) as Arc<dyn TokenBudgetPort>
}

#[tokio::test]
async fn r2_3_gemini_authoritative_total_prevents_daily_budget_overrun() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let app = Router::new().route(
        "/models/gemini-test:streamGenerateContent",
        post(move || {
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::AcqRel);
                sse_response(GEMINI_TOTAL_USAGE_SSE)
            }
        }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(300_000));
    let fake = Arc::new(FakeBudget::new());
    fake.set_mode(FakeMode::EnforceCumulative);
    let router = router_with_port(
        &[protocol_endpoint(
            "gemini_primary",
            ProviderProtocol::Gemini,
            base,
            "gemini-test",
            10,
            3,
        )],
        &["gemini_primary"],
        &clock,
        fake_port(&fake),
        budget_config(500, Some(64), None),
    );
    let tracker = Arc::new(TurnBudgetTracker::new(None));
    let mut request = text_request(None);
    request.turn_budget = Some(Arc::clone(&tracker));

    for expected in 1..=9_u64 {
        let response = router
            .complete(&request)
            .await
            .expect("authoritative total keeps attempt within daily limit");
        assert_eq!(response.text, "x");
        assert_eq!(response.usage.input_tokens, 9);
        assert_eq!(response.usage.output_tokens, 2);
        assert_eq!(fake.used_tokens(), expected.saturating_mul(30));
        assert_eq!(tracker.spent_tokens(), expected.saturating_mul(30));
    }

    let rejected = router
        .complete(&request)
        .await
        .expect_err("tenth attempt must be rejected before reaching upstream");
    assert_eq!(
        rejected,
        SolenError::PolicyDenied {
            component: "providers",
            reason: BUDGET_EXHAUSTED_CODE,
        }
    );
    assert_eq!(calls.load(Ordering::Acquire), 9);
    assert_eq!(fake.used_tokens(), 270);
    assert_eq!(tracker.spent_tokens(), 270);
    let settles = fake.settles();
    assert_eq!(settles.len(), 9);
    assert!(
        settles
            .iter()
            .all(|settle| settle.actual_tokens == Some(30))
    );
    let reserves = fake.reserves();
    assert_eq!(reserves.len(), 10);
    assert!(
        240_u64.saturating_add(reserves.get(8).expect("ninth reserve").reserved_tokens) <= 500,
        "ninth reservation must fit the daily budget"
    );
    assert!(
        270_u64.saturating_add(reserves.get(9).expect("tenth reserve").reserved_tokens) > 500,
        "tenth reservation must exceed the daily budget under the authoritative total"
    );
    server.abort();
}

fn accumulate_usage(kind: ProviderProtocol, frames: &[SseFrame]) -> Option<u64> {
    let mut acc = StreamAccumulator::new(kind, "mock".to_owned(), "model-test".to_owned());
    for frame in frames {
        acc.consume_frame(frame).expect("consume frame");
    }
    acc.complete_usage_total()
}

macro_rules! data_frame {
    ($value:expr $(,)?) => {
        SseFrame {
            event: None,
            data: ($value).to_string(),
        }
    };
}

macro_rules! event_frame {
    ($event:expr, $value:expr $(,)?) => {
        SseFrame {
            event: Some(($event).to_owned()),
            data: ($value).to_string(),
        }
    };
}

#[test]
fn r2_3_openai_total_tokens_and_single_sided_unresolved() {
    assert_eq!(
        accumulate_usage(
            ProviderProtocol::OpenAiCompatible,
            &[data_frame!(json!({
                "choices": [],
                "usage": {"prompt_tokens": 9, "completion_tokens": 2, "total_tokens": 30}
            }))],
        ),
        Some(30)
    );
    assert_eq!(
        accumulate_usage(
            ProviderProtocol::OpenAiCompatible,
            &[data_frame!(json!({
                "choices": [],
                "usage": {"prompt_tokens": 9, "completion_tokens": 2, "total_tokens": 5}
            }))],
        ),
        Some(11)
    );
    assert_eq!(
        accumulate_usage(
            ProviderProtocol::OpenAiCompatible,
            &[data_frame!(
                json!({"choices": [], "usage": {"total_tokens": 42}})
            )],
        ),
        Some(42)
    );
    assert_eq!(
        accumulate_usage(
            ProviderProtocol::OpenAiCompatible,
            &[data_frame!(
                json!({"choices": [], "usage": {"prompt_tokens": 9}})
            )],
        ),
        None
    );
    assert_eq!(
        accumulate_usage(
            ProviderProtocol::OpenAiCompatible,
            &[data_frame!(
                json!({"choices": [], "usage": {"completion_tokens": 2}})
            )],
        ),
        None
    );
}

#[test]
fn r2_3_anthropic_cache_tokens_and_single_sided_unresolved() {
    assert_eq!(
        accumulate_usage(
            ProviderProtocol::Anthropic,
            &[
                event_frame!(
                    "message_start",
                    json!({
                        "type": "message_start",
                        "message": {"usage": {
                            "input_tokens": 10,
                            "cache_creation_input_tokens": 3,
                            "cache_read_input_tokens": 4
                        }}
                    }),
                ),
                event_frame!(
                    "message_delta",
                    json!({"type": "message_delta", "usage": {"output_tokens": 5}}),
                ),
            ],
        ),
        Some(22)
    );
    assert_eq!(
        accumulate_usage(
            ProviderProtocol::Anthropic,
            &[event_frame!(
                "message_start",
                json!({"type": "message_start", "message": {"usage": {"input_tokens": 10}}}),
            )],
        ),
        None
    );
}

#[test]
fn r2_3_gemini_thoughts_and_tool_prompt_tokens_counted_once() {
    assert_eq!(
        accumulate_usage(
            ProviderProtocol::Gemini,
            &[data_frame!(json!({
                "candidates": [{"finishReason": "STOP"}],
                "usageMetadata": {
                    "promptTokenCount": 9,
                    "candidatesTokenCount": 2,
                    "thoughtsTokenCount": 19,
                    "toolUsePromptTokenCount": 4,
                    "totalTokenCount": 34
                }
            }))],
        ),
        Some(34)
    );
    assert_eq!(
        accumulate_usage(
            ProviderProtocol::Gemini,
            &[data_frame!(json!({
                "candidates": [{"finishReason": "STOP"}],
                "usageMetadata": {
                    "promptTokenCount": 9,
                    "candidatesTokenCount": 2,
                    "thoughtsTokenCount": 19,
                    "toolUsePromptTokenCount": 4
                }
            }))],
        ),
        Some(34)
    );
    assert_eq!(
        accumulate_usage(
            ProviderProtocol::Gemini,
            &[data_frame!(
                json!({"usageMetadata": {"totalTokenCount": 30}})
            )],
        ),
        Some(30)
    );
    assert_eq!(
        accumulate_usage(
            ProviderProtocol::Gemini,
            &[data_frame!(json!({
                "usageMetadata": {"promptTokenCount": 9, "thoughtsTokenCount": 19}
            }))],
        ),
        None
    );
}

struct BarrierBudget {
    inner: Arc<FakeBudget>,
    hold: AtomicBool,
    entered: Notify,
    release: Notify,
    returned: Notify,
}

impl BarrierBudget {
    fn new(inner: Arc<FakeBudget>) -> Self {
        Self {
            inner,
            hold: AtomicBool::new(false),
            entered: Notify::new(),
            release: Notify::new(),
            returned: Notify::new(),
        }
    }

    fn park(&self) {
        self.hold.store(true, Ordering::Release);
    }

    fn unpark(&self) {
        self.hold.store(false, Ordering::Release);
    }
}

impl TokenBudgetPort for BarrierBudget {
    fn reserve_attempt<'a>(
        &'a self,
        request: &'a BudgetReserveRequest,
    ) -> BoxFuture<'a, Result<BudgetReserveOutcome, SolenError>> {
        Box::pin(async move {
            let outcome = self.inner.reserve_attempt(request).await;
            if self.hold.load(Ordering::Acquire) {
                self.entered.notify_one();
                self.release.notified().await;
                self.returned.notify_one();
            }
            outcome
        })
    }

    fn settle_attempt<'a>(
        &'a self,
        request: &'a BudgetSettleRequest,
    ) -> BoxFuture<'a, Result<BudgetSettleOutcome, SolenError>> {
        self.inner.settle_attempt(request)
    }

    fn release_attempt<'a>(
        &'a self,
        request: &'a BudgetReleaseRequest,
    ) -> BoxFuture<'a, Result<BudgetReleaseOutcome, SolenError>> {
        self.inner.release_attempt(request)
    }

    fn window_snapshot<'a>(
        &'a self,
        query: &'a BudgetWindowQuery,
    ) -> BoxFuture<'a, Result<BudgetWindowSnapshot, SolenError>> {
        self.inner.window_snapshot(query)
    }

    fn prune_expired<'a>(
        &'a self,
        request: &'a BudgetPruneRequest,
    ) -> BoxFuture<'a, Result<u64, SolenError>> {
        self.inner.prune_expired(request)
    }
}

#[tokio::test]
async fn r2_4_cancelled_reservation_before_delivery_releases_and_refunds() {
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
    let clock = Arc::new(VirtualClock::new(310_000));
    let fake = Arc::new(FakeBudget::new());
    fake.set_mode(FakeMode::EnforceCumulative);
    let barrier = Arc::new(BarrierBudget::new(Arc::clone(&fake)));
    let port = Arc::clone(&barrier) as Arc<dyn TokenBudgetPort>;
    let router = router_with_port(
        &[endpoint_cfg("primary", base, 10, 3, 5_000)],
        &["primary"],
        &clock,
        port,
        budget_config(300, Some(64), Some(300)),
    );
    let tracker = Arc::new(TurnBudgetTracker::new(Some(300)));
    let mut request = text_request(None);
    request.turn_budget = Some(Arc::clone(&tracker));

    for round in 0..4_u64 {
        barrier.park();
        let mut future = router.complete(&request);
        tokio::select! {
            () = barrier.entered.notified() => {}
            result = &mut future => panic!("round {round} finished before reservation delivery: {result:?}"),
        }
        let attempt_id = fake
            .reserves()
            .last()
            .expect("reserve logged before commitment")
            .attempt_id
            .as_str()
            .to_owned();
        assert_eq!(
            fake.row_status(&attempt_id),
            Some(BudgetAttemptStatus::Reserved)
        );
        drop(future);
        assert_eq!(tracker.spent_tokens(), 0);
        barrier.release.notify_one();
        barrier.returned.notified().await;
        tokio::time::timeout(Duration::from_secs(2), async {
            let expected_releases = usize::try_from(round.saturating_add(1)).unwrap_or(usize::MAX);
            while fake.releases().len() < expected_releases {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled reservation is released asynchronously");
        assert_eq!(
            fake.row_status(&attempt_id),
            Some(BudgetAttemptStatus::Released)
        );
        assert_eq!(calls.load(Ordering::Acquire), 0);
        assert_eq!(fake.used_tokens(), 0);
        assert_eq!(tracker.spent_tokens(), 0);
    }
    assert_eq!(fake.releases().len(), 4);
    assert_eq!(fake.reserves().len(), 4);
    assert!(fake.settles().is_empty());
    assert_eq!(calls.load(Ordering::Acquire), 0);

    barrier.unpark();
    let ok = router
        .complete(&request)
        .await
        .expect("released quota allows the follow-up request");
    assert_eq!(ok.text, "ok");
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(fake.releases().len(), 4);
    assert_eq!(tracker.spent_tokens(), 17);
    server.abort();
}

#[tokio::test]
async fn r2_4_already_recorded_reservation_drop_never_releases_colliding_row() {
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
    let clock = Arc::new(VirtualClock::new(315_000));
    let fake = Arc::new(FakeBudget::new());
    fake.set_mode(FakeMode::AlreadyRecorded);
    let barrier = Arc::new(BarrierBudget::new(Arc::clone(&fake)));
    let port = Arc::clone(&barrier) as Arc<dyn TokenBudgetPort>;
    let router = router_with_port(
        &[endpoint_cfg("primary", base, 10, 3, 5_000)],
        &["primary"],
        &clock,
        port,
        budget_config(400, Some(64), Some(400)),
    );
    let tracker = Arc::new(TurnBudgetTracker::new(Some(400)));
    let mut request = text_request(None);
    request.turn_budget = Some(Arc::clone(&tracker));

    barrier.park();
    let mut future = router.complete(&request);
    tokio::select! {
        () = barrier.entered.notified() => {}
        result = &mut future => panic!("collision attempt finished before delivery: {result:?}"),
    }
    drop(future);
    barrier.release.notify_one();
    barrier.returned.notified().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(fake.releases().is_empty());
    assert!(fake.settles().is_empty());
    assert_eq!(fake.reserves().len(), 1);
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(tracker.spent_tokens(), 0);
    server.abort();
}

#[derive(Clone, Copy)]
enum LateClosedOutcome {
    Success,
    Failure,
}

struct AbcState {
    calls: AtomicUsize,
    a_started: Notify,
    c_started: Notify,
    a_release: Notify,
    c_release: Notify,
    a_outcome: LateClosedOutcome,
}

async fn abc_handler(State(state): State<Arc<AbcState>>) -> Response {
    let call = state.calls.fetch_add(1, Ordering::AcqRel);
    match call {
        0 => {
            state.a_started.notify_one();
            state.a_release.notified().await;
            match state.a_outcome {
                LateClosedOutcome::Success => sse_response(SSE_OK_USAGE),
                LateClosedOutcome::Failure => Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(Body::from("outage"))
                    .expect("503 response"),
            }
        }
        1 => Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(Body::from("outage"))
            .expect("503 response"),
        2 => {
            state.c_started.notify_one();
            state.c_release.notified().await;
            sse_response(SSE_OK_USAGE)
        }
        _ => sse_response(SSE_OK_USAGE),
    }
}

async fn setup_r2_5(
    a_outcome: LateClosedOutcome,
) -> (
    Arc<AbcState>,
    ProviderRouter,
    Arc<VirtualClock>,
    tokio::task::JoinHandle<()>,
) {
    let state = Arc::new(AbcState {
        calls: AtomicUsize::new(0),
        a_started: Notify::new(),
        c_started: Notify::new(),
        a_release: Notify::new(),
        c_release: Notify::new(),
        a_outcome,
    });
    let app = Router::new()
        .route("/chat/completions", post(abc_handler))
        .with_state(Arc::clone(&state));
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(320_000));
    let router = ProviderRouter::from_config_with_clock(
        &[endpoint_cfg("primary", base, 10, 1, 5_000)],
        &route_of(&["primary"]),
        None,
        Arc::clone(&clock) as Arc<dyn TimeSource>,
        clock.clone(),
    )
    .expect("build router")
    .with_base_backoff_ms(0);
    (state, router, clock, server)
}

async fn assert_probe_excluded(router: &ProviderRouter, state: &AbcState) {
    let err = router
        .complete(&text_request(None))
        .await
        .expect_err("active half-open probe must exclude other requests");
    assert_eq!(err.kind(), ErrorKind::Transient);
    assert_eq!(state.calls.load(Ordering::Acquire), 3);
}

#[tokio::test]
async fn r2_5_cancelled_stale_closed_request_cannot_release_current_half_open_probe() {
    let (state, router, clock, server) = setup_r2_5(LateClosedOutcome::Success).await;
    let token = CancellationToken::new();
    let token_a = token.clone();
    let router_a = router.clone();
    let a_task = tokio::spawn(async move {
        let adapter = TokioCancelAdapter::new(token_a);
        router_a
            .complete_stream(&text_request(None), None, Some(&adapter))
            .await
    });
    state.a_started.notified().await;
    assert_eq!(state.calls.load(Ordering::Acquire), 1);

    let b_err = router
        .complete(&text_request(None))
        .await
        .expect_err("503 trips the breaker");
    assert_eq!(b_err.kind(), ErrorKind::Transient);
    assert_eq!(state.calls.load(Ordering::Acquire), 2);
    assert!(matches!(
        router.circuit_state("primary"),
        Some(CircuitState::Open { .. })
    ));
    clock.advance(10);
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen)
    );

    let router_c = router.clone();
    let c_task = tokio::spawn(async move { router_c.complete(&text_request(None)).await });
    state.c_started.notified().await;
    assert_eq!(state.calls.load(Ordering::Acquire), 3);
    assert_probe_excluded(&router, &state).await;

    token.cancel();
    let a_result = a_task.await.expect("a join");
    assert_eq!(
        a_result,
        Err(SolenError::Cancelled {
            component: "providers"
        })
    );
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen)
    );
    assert_probe_excluded(&router, &state).await;

    state.c_release.notify_one();
    let c_response = c_task.await.expect("c join").expect("probe succeeds");
    assert_eq!(c_response.text, "ok");
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    let follow = router
        .complete(&text_request(None))
        .await
        .expect("closed breaker allows the next request");
    assert_eq!(follow.text, "ok");
    assert_eq!(state.calls.load(Ordering::Acquire), 4);
    server.abort();
}

#[tokio::test]
async fn r2_5_late_stale_closed_success_cannot_close_current_half_open_probe() {
    let (state, router, clock, server) = setup_r2_5(LateClosedOutcome::Success).await;
    let router_a = router.clone();
    let a_task = tokio::spawn(async move { router_a.complete(&text_request(None)).await });
    state.a_started.notified().await;

    let b_err = router
        .complete(&text_request(None))
        .await
        .expect_err("503 trips the breaker");
    assert_eq!(b_err.kind(), ErrorKind::Transient);
    clock.advance(10);
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen)
    );

    let router_c = router.clone();
    let c_task = tokio::spawn(async move { router_c.complete(&text_request(None)).await });
    state.c_started.notified().await;
    assert_probe_excluded(&router, &state).await;

    state.a_release.notify_one();
    let a_response = a_task
        .await
        .expect("a join")
        .expect("late closed success returns its own response");
    assert_eq!(a_response.text, "ok");
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen),
        "stale closed success must not close the active half-open generation"
    );
    assert_probe_excluded(&router, &state).await;

    state.c_release.notify_one();
    let c_response = c_task.await.expect("c join").expect("probe succeeds");
    assert_eq!(c_response.text, "ok");
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    let follow = router
        .complete(&text_request(None))
        .await
        .expect("closed breaker allows the next request");
    assert_eq!(follow.text, "ok");
    assert_eq!(state.calls.load(Ordering::Acquire), 4);
    server.abort();
}

#[tokio::test]
async fn r2_5_late_stale_closed_failure_cannot_reopen_or_release_current_half_open_probe() {
    let (state, router, clock, server) = setup_r2_5(LateClosedOutcome::Failure).await;
    let router_a = router.clone();
    let a_task = tokio::spawn(async move { router_a.complete(&text_request(None)).await });
    state.a_started.notified().await;

    let b_err = router
        .complete(&text_request(None))
        .await
        .expect_err("503 trips the breaker");
    assert_eq!(b_err.kind(), ErrorKind::Transient);
    clock.advance(10);
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen)
    );

    let router_c = router.clone();
    let c_task = tokio::spawn(async move { router_c.complete(&text_request(None)).await });
    state.c_started.notified().await;
    assert_probe_excluded(&router, &state).await;

    state.a_release.notify_one();
    let a_err = a_task
        .await
        .expect("a join")
        .expect_err("late closed 503 fails its own attempt");
    assert_eq!(a_err.kind(), ErrorKind::Transient);
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen),
        "stale closed failure must not reopen or release the active half-open probe"
    );
    assert_probe_excluded(&router, &state).await;

    state.c_release.notify_one();
    let c_response = c_task.await.expect("c join").expect("probe succeeds");
    assert_eq!(c_response.text, "ok");
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    let follow = router
        .complete(&text_request(None))
        .await
        .expect("closed breaker allows the next request");
    assert_eq!(follow.text, "ok");
    assert_eq!(state.calls.load(Ordering::Acquire), 4);
    server.abort();
}

#[tokio::test]
async fn r2_6_anthropic_foreign_done_never_emits_done_and_never_fails_over() {
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/anthropic/v1/messages",
            post(|| async { sse_response(ANTHROPIC_FOREIGN_DONE_SSE) }),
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
    let clock = Arc::new(VirtualClock::new(340_000));
    let fake = Arc::new(FakeBudget::new());
    let router = router_with_port(
        &[
            protocol_endpoint(
                "anthropic_primary",
                ProviderProtocol::Anthropic,
                format!("{base}/anthropic"),
                "claude-test",
                10,
                3,
            ),
            endpoint_cfg("fallback", format!("{base}/fallback"), 20, 3, 5_000),
        ],
        &["anthropic_primary", "fallback"],
        &clock,
        fake_port(&fake),
        budget_config(1_000, Some(100), None),
    );
    let sink = RecordingSink::default();
    let err = router
        .complete_stream(&text_request(None), Some(&sink), None)
        .await
        .expect_err("foreign [DONE] without message_stop must be rejected as truncation");
    assert_eq!(
        err,
        SolenError::Chat(solen_core::error::ChatFailure::TransportInterrupted)
    );
    assert!(err.is_retryable());
    assert_eq!(sink.done_count(), 0);
    assert_eq!(sink.text_deltas(), vec!["partial ".to_owned()]);
    assert_eq!(fallback_calls.load(Ordering::Acquire), 0);
    assert_eq!(fake.reserves().len(), 1);
    let settles = fake.settles();
    assert_eq!(settles.len(), 1);
    assert_eq!(settles.first().expect("settle").actual_tokens, None);
    let attempt_id = fake
        .reserves()
        .first()
        .expect("reserve")
        .attempt_id
        .as_str()
        .to_owned();
    assert_eq!(
        fake.row_status(&attempt_id),
        Some(BudgetAttemptStatus::Unsettled)
    );
    server.abort();
}

#[tokio::test]
async fn r2_6_gemini_foreign_done_never_emits_done_and_never_fails_over() {
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/gemini/models/gemini-test:streamGenerateContent",
            post(|| async { sse_response(GEMINI_FOREIGN_DONE_SSE) }),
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
    let clock = Arc::new(VirtualClock::new(350_000));
    let fake = Arc::new(FakeBudget::new());
    let router = router_with_port(
        &[
            protocol_endpoint(
                "gemini_primary",
                ProviderProtocol::Gemini,
                format!("{base}/gemini"),
                "gemini-test",
                10,
                3,
            ),
            endpoint_cfg("fallback", format!("{base}/fallback"), 20, 3, 5_000),
        ],
        &["gemini_primary", "fallback"],
        &clock,
        fake_port(&fake),
        budget_config(1_000, Some(100), None),
    );
    let sink = RecordingSink::default();
    let err = router
        .complete_stream(&text_request(None), Some(&sink), None)
        .await
        .expect_err("foreign [DONE] without finishReason must be rejected as truncation");
    assert_eq!(
        err,
        SolenError::Chat(solen_core::error::ChatFailure::TransportInterrupted)
    );
    assert!(err.is_retryable());
    assert_eq!(sink.done_count(), 0);
    assert_eq!(sink.text_deltas(), vec!["partial ".to_owned()]);
    assert_eq!(fallback_calls.load(Ordering::Acquire), 0);
    assert_eq!(fake.reserves().len(), 1);
    let settles = fake.settles();
    assert_eq!(settles.len(), 1);
    assert_eq!(settles.first().expect("settle").actual_tokens, None);
    let attempt_id = fake
        .reserves()
        .first()
        .expect("reserve")
        .attempt_id
        .as_str()
        .to_owned();
    assert_eq!(
        fake.row_status(&attempt_id),
        Some(BudgetAttemptStatus::Unsettled)
    );
    server.abort();
}

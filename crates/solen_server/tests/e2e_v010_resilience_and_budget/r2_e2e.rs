//! Stage S2 R2 end-to-end regressions: B1/B2/B3/B4/B5/B11 and §二-4 metrics wiring.

#[path = "r3_e2e.rs"]
mod r3_e2e;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use solen_core::config::{
    BudgetConfig, EnvOverrides, ModelRouteCandidate, PortPolicy, ProviderEndpointConfig,
    ProviderProtocol, SolenConfig,
};
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::{
    BoxFuture, BudgetPruneRequest, BudgetReleaseOutcome, BudgetReleaseRequest,
    BudgetReserveOutcome, BudgetReserveRequest, BudgetSettleOutcome, BudgetSettleRequest,
    BudgetWindowQuery, BudgetWindowSnapshot, LlmProviderPort, LlmResponse, LlmStreamEvent,
    LlmStreamSink, TokenBudgetPort,
};
use solen_engine::TurnOutcome;
use solen_providers::{CircuitState, ProviderRouter, TokioCancelAdapter};
use solen_storage::SolenStorage;
use tempfile::TempDir;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::support::{
    VirtualClock, budget_config, build_budget_router, endpoint_cfg, open_storage, route_of,
    spawn_router, sse_response, sse_usage, text_request,
};
use super::{send_local_turn, start_server, stop_server};

async fn spawn_app(app: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (addr, handle)
}

async fn budget_snapshot(
    storage: &SolenStorage,
    clock: &VirtualClock,
    daily_limit: u64,
) -> BudgetWindowSnapshot {
    storage
        .window_snapshot(&BudgetWindowQuery {
            window_utc_day: clock.utc_day(),
            daily_limit_tokens: daily_limit,
        })
        .await
        .expect("budget snapshot")
}

fn two_provider_config(
    data_dir: &Path,
    primary: SocketAddr,
    fallback: SocketAddr,
    budget: BudgetConfig,
) -> SolenConfig {
    let env = EnvOverrides {
        bind_host: Some("127.0.0.1".to_owned()),
        port: Some("0".to_owned()),
        data_dir: Some(data_dir.to_string_lossy().into_owned()),
        ..EnvOverrides::default()
    };
    SolenConfig {
        providers: vec![
            ProviderEndpointConfig {
                id: "mock-primary".to_owned(),
                kind: ProviderProtocol::OpenAiCompatible,
                base_url: format!("http://{primary}/v1"),
                default_model: "mock-gpt".to_owned(),
                api_key_ref: None,
                priority: 10,
                supports_vision: false,
                breaker_failure_threshold: 1,
                breaker_cooldown_secs: 30,
                timeout_ms: 10_000,
            },
            ProviderEndpointConfig {
                id: "mock-fallback".to_owned(),
                kind: ProviderProtocol::OpenAiCompatible,
                base_url: format!("http://{fallback}/v1"),
                default_model: "mock-gpt".to_owned(),
                api_key_ref: None,
                priority: 20,
                supports_vision: false,
                breaker_failure_threshold: 1,
                breaker_cooldown_secs: 30,
                timeout_ms: 10_000,
            },
        ],
        models: BTreeMap::from([(
            "default".to_owned(),
            vec![
                ModelRouteCandidate {
                    provider_id: "mock-primary".to_owned(),
                    model: None,
                },
                ModelRouteCandidate {
                    provider_id: "mock-fallback".to_owned(),
                    model: None,
                },
            ],
        )]),
        budget,
        ..SolenConfig::default()
    }
    .finalize(&env, PortPolicy::AllowEphemeral)
    .expect("finalized server config")
}

// ---------------------------------------------------------------------------
// B1: per-turn budget spans tool round and final summary with a real engine
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ToolRoundState {
    calls: AtomicUsize,
}

impl ToolRoundState {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

async fn tool_round_handler(
    State(state): State<Arc<ToolRoundState>>,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> Response {
    state.calls.fetch_add(1, Ordering::AcqRel);
    let has_tool_result = body
        .get("messages")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|messages| {
            messages.iter().any(|message| {
                message.get("role").and_then(serde_json::Value::as_str) == Some("tool")
            })
        });
    if has_tool_result {
        return sse_response(
            "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n\
             data: [DONE]\n\n",
        );
    }
    let delta = serde_json::json!({
        "tool_calls": [{
            "index": 0,
            "id": "call-b1-10001",
            "type": "function",
            "function": {"name": "unknown_test", "arguments": "{}"}
        }]
    });
    let frame = serde_json::json!({"choices": [{"delta": delta, "finish_reason": "tool_calls"}]});
    sse_response(format!("data: {frame}\n\ndata: [DONE]\n\n"))
}

#[tokio::test]
async fn b1_real_engine_turn_budget_spans_tool_round_and_final_summary() {
    let primary_state = Arc::new(ToolRoundState::default());
    let primary_app = Router::new()
        .route("/v1/chat/completions", post(tool_round_handler))
        .with_state(Arc::clone(&primary_state));
    let (primary_addr, primary_server) = spawn_app(primary_app).await;
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let fallback_counter = Arc::clone(&fallback_calls);
    let fallback_app = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let counter = Arc::clone(&fallback_counter);
            async move {
                counter.fetch_add(1, Ordering::AcqRel);
                sse_response(sse_usage(1, 1))
            }
        }),
    );
    let (fallback_addr, fallback_server) = spawn_app(fallback_app).await;
    let tmp = TempDir::new().expect("tempdir");
    let clock = Arc::new(VirtualClock::new(1_798_000_000));
    let mut budget = budget_config(10_000, 1_024);
    budget.per_turn_max_tokens = Some(2_000);
    let config = two_provider_config(tmp.path(), primary_addr, fallback_addr, budget);
    let (engine, storage, local, shutdown, handle) =
        start_server(&config, Arc::clone(&clock) as Arc<dyn TimeSource>).await;

    let first = send_local_turn(&engine, &local, "b1-turn-1").await;
    assert!(
        matches!(first, TurnOutcome::RepliedSafeError { .. }),
        "per-turn overrun must fail closed with a safe reply, got {first:?}"
    );
    assert_eq!(
        primary_state.calls(),
        1,
        "second round must be rejected locally"
    );
    assert_eq!(
        fallback_calls.load(Ordering::Acquire),
        0,
        "budget rejection must never fail over to the fallback provider"
    );
    let after_first = budget_snapshot(&storage, &clock, 10_000).await;
    assert_eq!(after_first.unsettled_attempts, 1);
    assert_eq!(after_first.reserved_attempts, 0);
    assert_eq!(after_first.settled_attempts, 0);
    assert!(after_first.outstanding_tokens > 0);
    assert!(
        after_first.outstanding_tokens <= 2_000,
        "a single turn must stay within per_turn_max_tokens, got {}",
        after_first.outstanding_tokens
    );

    // A second turn proves the primary breaker stayed closed despite the rejected round.
    let second = send_local_turn(&engine, &local, "b1-turn-2").await;
    assert!(
        matches!(second, TurnOutcome::RepliedSafeError { .. }),
        "second per-turn overrun must fail closed too, got {second:?}"
    );
    assert_eq!(primary_state.calls(), 2);
    assert_eq!(fallback_calls.load(Ordering::Acquire), 0);
    let after_second = budget_snapshot(&storage, &clock, 10_000).await;
    assert_eq!(after_second.unsettled_attempts, 2);
    assert_eq!(after_second.reserved_attempts, 0);
    let second_turn_tokens = after_second
        .outstanding_tokens
        .saturating_sub(after_first.outstanding_tokens);
    assert!(second_turn_tokens > 0);
    assert!(
        second_turn_tokens <= 2_000,
        "each turn must be independently capped, got {second_turn_tokens}"
    );

    stop_server(shutdown, handle).await;
    primary_server.abort();
    fallback_server.abort();
}

// ---------------------------------------------------------------------------
// B2: QuoteRef wire expansion is bounded before reservation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn b2_quote_ref_reservation_covers_serialized_wire_bytes() {
    let content_len = Arc::new(AtomicUsize::new(0));
    let content_record = Arc::clone(&content_len);
    let calls = Arc::new(AtomicUsize::new(0));
    let call_counter = Arc::clone(&calls);
    let app = Router::new().route(
        "/chat/completions",
        post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let content_record = Arc::clone(&content_record);
            let call_counter = Arc::clone(&call_counter);
            async move {
                call_counter.fetch_add(1, Ordering::AcqRel);
                let len = body
                    .get("messages")
                    .and_then(serde_json::Value::as_array)
                    .and_then(|messages| messages.first())
                    .and_then(|message| message.get("content"))
                    .and_then(serde_json::Value::as_str)
                    .map_or(0, str::len);
                content_record.store(len, Ordering::Release);
                sse_response("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
            }
        }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(230_000));
    let mut request = text_request();
    request.messages.first_mut().expect("user message").blocks = vec![
        ContentBlock::QuoteRef {
            quoted_message_id: "x".to_owned(),
            preview: None,
        };
        64
    ];

    let tmp_budget = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp_budget.path()).await;
    let router = build_budget_router(
        &storage,
        &[endpoint_cfg("primary", base.clone(), 10, 3, 2_000)],
        &["primary"],
        Arc::clone(&clock) as Arc<dyn TimeSource>,
        10_000,
        64,
    );
    router
        .complete(&request)
        .await
        .expect("expanded quote request fits the 10,000 daily limit");
    assert_eq!(calls.load(Ordering::Acquire), 1);
    let observed_content = content_len.load(Ordering::Acquire);
    assert!(
        observed_content >= 703,
        "64 QuoteRefs must expand to at least 703 wire bytes, got {observed_content}"
    );
    let snapshot = budget_snapshot(&storage, &clock, 10_000).await;
    assert_eq!(snapshot.unsettled_attempts, 1);
    assert!(
        snapshot.outstanding_tokens >= 703_u64.saturating_add(64),
        "reservation must cover serialized quote bytes plus output ceiling, got {}",
        snapshot.outstanding_tokens
    );
    drop(router);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }

    let tmp_tight = TempDir::new().expect("tempdir");
    let tight_storage = open_storage(tmp_tight.path()).await;
    let tight_router = build_budget_router(
        &tight_storage,
        &[endpoint_cfg("primary", base, 10, 3, 2_000)],
        &["primary"],
        Arc::clone(&clock) as Arc<dyn TimeSource>,
        230,
        64,
    );
    let rejected = tight_router
        .complete(&request)
        .await
        .expect_err("expanded quote request must exceed the 230 daily limit");
    assert_eq!(
        rejected,
        SolenError::PolicyDenied {
            component: "providers",
            reason: solen_core::ports::BUDGET_EXHAUSTED_CODE
        }
    );
    assert_eq!(
        calls.load(Ordering::Acquire),
        1,
        "rejected attempt must send zero upstream requests"
    );
    drop(tight_router);
    if let Ok(owned) = Arc::try_unwrap(tight_storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }
    server.abort();
}

// ---------------------------------------------------------------------------
// B3: SSE terminal markers and incomplete usage stay unresolved
// ---------------------------------------------------------------------------

const SSE_PARTIAL_TRUNCATED: &str =
    "data: {\"choices\":[{\"delta\":{\"content\":\"partial \"}}]}\n\n";
const SSE_PROMPT_ONLY: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n\
data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9}}\n\n\
data: [DONE]\n\n";
const SSE_COMPLETION_ONLY: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n\
data: {\"choices\":[],\"usage\":{\"completion_tokens\":2}}\n\n\
data: [DONE]\n\n";
const SSE_COMPLETE_USAGE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n\
data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":2}}\n\n\
data: [DONE]\n\n";

#[derive(Default)]
struct EventSink {
    events: Mutex<Vec<LlmStreamEvent>>,
}

impl LlmStreamSink for EventSink {
    fn on_event(&self, event: LlmStreamEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }
}

impl EventSink {
    fn deltas(&self) -> Vec<String> {
        self.events
            .lock()
            .expect("sink lock")
            .iter()
            .filter_map(|event| match event {
                LlmStreamEvent::TextDelta(text) => Some(text.clone()),
                LlmStreamEvent::ToolCallDelta { .. }
                | LlmStreamEvent::Usage(_)
                | LlmStreamEvent::Done { .. } => None,
            })
            .collect()
    }

    fn done_count(&self) -> usize {
        self.events
            .lock()
            .expect("sink lock")
            .iter()
            .filter(|event| matches!(event, LlmStreamEvent::Done { .. }))
            .count()
    }
}

struct StreamOutcome {
    result: Result<LlmResponse, SolenError>,
    deltas: Vec<String>,
    done_count: usize,
    snapshot: BudgetWindowSnapshot,
}

async fn run_budgeted_stream(body: &'static str) -> StreamOutcome {
    let app = Router::new().route(
        "/chat/completions",
        post(move || async move { sse_response(body) }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(240_000));
    let tmp = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp.path()).await;
    let router = build_budget_router(
        &storage,
        &[endpoint_cfg("primary", base, 10, 3, 2_000)],
        &["primary"],
        Arc::clone(&clock) as Arc<dyn TimeSource>,
        1_000,
        64,
    );
    let sink = EventSink::default();
    let result = router
        .complete_stream(&text_request(), Some(&sink), None)
        .await;
    let snapshot = budget_snapshot(&storage, &clock, 1_000).await;
    let outcome = StreamOutcome {
        result,
        deltas: sink.deltas(),
        done_count: sink.done_count(),
        snapshot,
    };
    drop(router);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }
    server.abort();
    outcome
}

#[tokio::test]
async fn b3_truncated_sse_errors_without_fake_done_and_partial_usage_stays_unresolved() {
    let truncated = run_budgeted_stream(SSE_PARTIAL_TRUNCATED).await;
    let err = truncated
        .result
        .expect_err("EOF without terminal marker must be an explicit error");
    assert_eq!(
        err,
        SolenError::Chat(solen_core::error::ChatFailure::TransportInterrupted)
    );
    assert!(err.is_retryable());
    assert_eq!(truncated.deltas, vec!["partial ".to_owned()]);
    assert_eq!(truncated.done_count, 0, "truncation must never fake Done");
    assert_eq!(truncated.snapshot.unsettled_attempts, 1);
    assert_eq!(truncated.snapshot.settled_attempts, 0);
    assert_eq!(truncated.snapshot.reserved_attempts, 0);
    assert!(truncated.snapshot.outstanding_tokens > 0);

    let prompt_only = run_budgeted_stream(SSE_PROMPT_ONLY).await;
    assert!(prompt_only.result.is_ok());
    assert_eq!(prompt_only.done_count, 1);
    assert_eq!(prompt_only.snapshot.unsettled_attempts, 1);
    assert_eq!(prompt_only.snapshot.settled_attempts, 0);
    assert_eq!(prompt_only.snapshot.settled_tokens, 0);
    assert!(prompt_only.snapshot.outstanding_tokens > 9);

    let completion_only = run_budgeted_stream(SSE_COMPLETION_ONLY).await;
    assert!(completion_only.result.is_ok());
    assert_eq!(completion_only.snapshot.unsettled_attempts, 1);
    assert_eq!(completion_only.snapshot.settled_attempts, 0);
    assert_eq!(completion_only.snapshot.settled_tokens, 0);
    assert!(completion_only.snapshot.outstanding_tokens > 2);

    let complete = run_budgeted_stream(SSE_COMPLETE_USAGE).await;
    let response = complete.result.expect("complete usage stream succeeds");
    assert_eq!(response.text, "x");
    assert_eq!(complete.snapshot.settled_tokens, 11);
    assert_eq!(complete.snapshot.settled_attempts, 1);
    assert_eq!(complete.snapshot.unsettled_attempts, 0);
    assert_eq!(complete.snapshot.outstanding_tokens, 0);
}

// ---------------------------------------------------------------------------
// B4: dropped HalfOpen probe releases permit and settles unresolved
// ---------------------------------------------------------------------------

struct DropProbeState {
    calls: AtomicUsize,
    started: Notify,
    release: Notify,
}

async fn drop_probe_handler(State(state): State<Arc<DropProbeState>>) -> Response {
    let call = state.calls.fetch_add(1, Ordering::AcqRel);
    if call == 0 {
        return Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(Body::from("synthetic outage"))
            .expect("503 response");
    }
    if call == 1 {
        state.started.notify_one();
        state.release.notified().await;
    }
    sse_response(sse_usage(1, 1))
}

#[tokio::test]
async fn b4_dropped_half_open_probe_releases_permit_and_settles_unresolved() {
    let state = Arc::new(DropProbeState {
        calls: AtomicUsize::new(0),
        started: Notify::new(),
        release: Notify::new(),
    });
    let app = Router::new()
        .route("/chat/completions", post(drop_probe_handler))
        .with_state(Arc::clone(&state));
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(250_000));
    let tmp = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp.path()).await;
    let monotonic = Arc::new(super::support::ManualMonotonic::default());
    let router = super::support::probe_router(base, 5_000, clock.clone(), monotonic.clone())
        .with_budget_guard(storage.clone(), budget_config(10_000, 64));

    let first = router
        .complete(&text_request())
        .await
        .expect_err("503 trips the breaker");
    assert_eq!(first.kind(), ErrorKind::Transient);
    assert_eq!(state.calls.load(Ordering::Acquire), 1);
    monotonic.advance(10);
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen)
    );

    let request = text_request();
    let mut probe = router.complete(&request);
    tokio::select! {
        () = state.started.notified() => {}
        result = &mut probe => panic!("probe finished unexpectedly: {result:?}"),
    }
    assert_eq!(state.calls.load(Ordering::Acquire), 2);
    drop(probe);

    let after_drop = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let snapshot = budget_snapshot(&storage, &clock, 10_000).await;
            if snapshot.unsettled_attempts == 2 && snapshot.reserved_attempts == 0 {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("dropped probe must settle asynchronously as unresolved");
    assert_eq!(after_drop.settled_attempts, 0);
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen),
        "dropped probe must release its half-open permit"
    );

    clock.advance(300);
    let follow = tokio::time::timeout(Duration::from_secs(5), router.complete(&request))
        .await
        .expect("follow-up must not deadlock on a stuck probe")
        .expect("released permit allows the next probe");
    assert_eq!(follow.text, "ok");
    assert_eq!(state.calls.load(Ordering::Acquire), 3);
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    state.release.notify_waiters();
    drop(router);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }
    server.abort();
}

// ---------------------------------------------------------------------------
// B5: ledger settle/release errors stop routing without failover
// ---------------------------------------------------------------------------

struct FaultBudget {
    inner: Arc<SolenStorage>,
    fail_settle_unresolved: bool,
    fail_release: bool,
    cancel_on_reserve: Option<CancellationToken>,
    releases: AtomicUsize,
}

impl TokenBudgetPort for FaultBudget {
    fn reserve_attempt<'a>(
        &'a self,
        request: &'a BudgetReserveRequest,
    ) -> BoxFuture<'a, Result<BudgetReserveOutcome, SolenError>> {
        Box::pin(async move {
            let outcome = self.inner.reserve_attempt(request).await?;
            if let Some(token) = &self.cancel_on_reserve {
                token.cancel();
            }
            Ok(outcome)
        })
    }

    fn settle_attempt<'a>(
        &'a self,
        request: &'a BudgetSettleRequest,
    ) -> BoxFuture<'a, Result<BudgetSettleOutcome, SolenError>> {
        if self.fail_settle_unresolved && request.actual_tokens.is_none() {
            return Box::pin(async {
                Err(SolenError::Internal {
                    component: "storage",
                    detail: "synthetic settle failure".to_owned(),
                })
            });
        }
        self.inner.settle_attempt(request)
    }

    fn release_attempt<'a>(
        &'a self,
        request: &'a BudgetReleaseRequest,
    ) -> BoxFuture<'a, Result<BudgetReleaseOutcome, SolenError>> {
        self.releases.fetch_add(1, Ordering::AcqRel);
        if self.fail_release {
            return Box::pin(async {
                Err(SolenError::Internal {
                    component: "storage",
                    detail: "synthetic release failure".to_owned(),
                })
            });
        }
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

fn router_with_budget_port(
    port: Arc<dyn TokenBudgetPort>,
    providers: &[ProviderEndpointConfig],
    route: &[&str],
    clock: Arc<dyn TimeSource>,
) -> ProviderRouter {
    ProviderRouter::from_config(providers, &route_of(route), None, clock)
        .expect("router")
        .with_base_backoff_ms(0)
        .with_budget_guard(port, budget_config(10_000, 64))
}

#[tokio::test]
async fn b5_settle_error_stops_route_without_failover() {
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let fallback_counter = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/a/chat/completions",
            post(|| async {
                Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(Body::from("synthetic outage"))
                    .expect("503 response")
            }),
        )
        .route(
            "/b/chat/completions",
            post(move || {
                let counter = Arc::clone(&fallback_counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(sse_usage(1, 1))
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(260_000));
    let tmp = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp.path()).await;
    let port = Arc::new(FaultBudget {
        inner: Arc::clone(&storage),
        fail_settle_unresolved: true,
        fail_release: false,
        cancel_on_reserve: None,
        releases: AtomicUsize::new(0),
    });
    let router = router_with_budget_port(
        port as Arc<dyn TokenBudgetPort>,
        &[
            endpoint_cfg("a", format!("{base}/a"), 10, 1, 5_000),
            endpoint_cfg("b", format!("{base}/b"), 20, 1, 5_000),
        ],
        &["a", "b"],
        Arc::clone(&clock) as Arc<dyn TimeSource>,
    );
    let err = router
        .complete(&text_request())
        .await
        .expect_err("ledger settle failure must abort the route");
    assert!(
        matches!(&err, SolenError::Internal { detail, .. } if detail.contains("synthetic settle failure")),
        "unexpected error: {err:?}"
    );
    assert_eq!(
        fallback_calls.load(Ordering::Acquire),
        0,
        "ledger failure must not fail over to the fallback provider"
    );
    let snapshot = budget_snapshot(&storage, &clock, 10_000).await;
    assert_eq!(snapshot.reserved_attempts, 1);
    assert_eq!(snapshot.unsettled_attempts, 0);
    assert!(matches!(
        router.circuit_state("a"),
        Some(CircuitState::Open { .. })
    ));
    drop(router);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }
    server.abort();
}

#[tokio::test]
async fn b5_release_error_stops_route_without_failover() {
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let fallback_counter = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/a/chat/completions",
            post(|| async { sse_response(sse_usage(1, 1)) }),
        )
        .route(
            "/b/chat/completions",
            post(move || {
                let counter = Arc::clone(&fallback_counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(sse_usage(1, 1))
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(270_000));
    let tmp = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp.path()).await;
    let token = CancellationToken::new();
    let port = Arc::new(FaultBudget {
        inner: Arc::clone(&storage),
        fail_settle_unresolved: false,
        fail_release: true,
        cancel_on_reserve: Some(token.clone()),
        releases: AtomicUsize::new(0),
    });
    let adapter = TokioCancelAdapter::new(token);
    let router = router_with_budget_port(
        Arc::clone(&port) as Arc<dyn TokenBudgetPort>,
        &[
            endpoint_cfg("a", format!("{base}/a"), 10, 1, 5_000),
            endpoint_cfg("b", format!("{base}/b"), 20, 1, 5_000),
        ],
        &["a", "b"],
        Arc::clone(&clock) as Arc<dyn TimeSource>,
    );
    let err = router
        .complete_stream(&text_request(), None, Some(&adapter))
        .await
        .expect_err("ledger release failure must abort the route");
    assert!(
        matches!(&err, SolenError::Internal { detail, .. } if detail.contains("synthetic release failure")),
        "unexpected error: {err:?}"
    );
    assert_eq!(port.releases.load(Ordering::Acquire), 1);
    assert_eq!(
        fallback_calls.load(Ordering::Acquire),
        0,
        "ledger failure must not fail over to the fallback provider"
    );
    let snapshot = budget_snapshot(&storage, &clock, 10_000).await;
    assert_eq!(snapshot.reserved_attempts, 1);
    assert_eq!(snapshot.unsettled_attempts, 0);
    assert_eq!(router.circuit_state("a"), Some(CircuitState::Closed));
    drop(router);
    drop(port);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }
    server.abort();
}

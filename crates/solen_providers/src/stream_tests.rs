//! Deterministic R-M3 timeout, R-M4 sink rollback, and S3 failover timing tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aster_forge_utils::time::TimeSource;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use chrono::{DateTime, Utc};
use solen_core::config::{ModelRouteCandidate, ProviderEndpointConfig, ProviderProtocol};
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::{LlmMessage, LlmProviderPort, LlmRequest, LlmStreamEvent, LlmStreamSink};
use tokio::net::TcpListener;
use tokio::sync::Notify;

use crate::{CircuitState, ProviderRouter};

#[derive(Debug)]
struct VirtualClock {
    unix_secs: AtomicI64,
}

impl VirtualClock {
    fn new(unix_secs: i64) -> Self {
        Self {
            unix_secs: AtomicI64::new(unix_secs),
        }
    }

    fn advance(&self, delta_secs: i64) {
        self.unix_secs.fetch_add(delta_secs, Ordering::AcqRel);
    }
}

impl TimeSource for VirtualClock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(self.unix_secs.load(Ordering::Acquire), 0)
            .expect("valid unix timestamp")
    }
}

#[derive(Default)]
struct RecordingSink {
    events: Mutex<Vec<LlmStreamEvent>>,
}

impl LlmStreamSink for RecordingSink {
    fn on_event(&self, event: LlmStreamEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }
}

impl RecordingSink {
    fn text_deltas(&self) -> Vec<String> {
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
}

fn stream_from_mpsc(
    mut rx: tokio::sync::mpsc::Receiver<Result<String, std::io::Error>>,
) -> impl futures_util::Stream<Item = Result<String, std::io::Error>> {
    futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

fn sse_response(body: &'static str) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from(body))
        .expect("sse response")
}

async fn spawn_router(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock listener");
    let addr = listener.local_addr().expect("mock addr");
    let handle = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (format!("http://{addr}"), handle)
}

fn endpoint_cfg(
    id: &str,
    base_url: String,
    priority: u16,
    threshold: u32,
    timeout_ms: u64,
) -> ProviderEndpointConfig {
    ProviderEndpointConfig {
        id: id.to_owned(),
        kind: ProviderProtocol::OpenAiCompatible,
        base_url,
        default_model: "gpt-4o-mini".to_owned(),
        api_key_ref: None,
        priority,
        supports_vision: true,
        breaker_failure_threshold: threshold,
        breaker_cooldown_secs: 10,
        timeout_ms,
    }
}

fn route_of(ids: &[&str]) -> BTreeMap<String, Vec<ModelRouteCandidate>> {
    BTreeMap::from([(
        "default".to_owned(),
        ids.iter()
            .map(|id| ModelRouteCandidate {
                provider_id: (*id).to_owned(),
                model: None,
            })
            .collect(),
    )])
}

fn text_request() -> LlmRequest {
    LlmRequest {
        model_alias: "default".to_owned(),
        messages: vec![LlmMessage::new(
            "user",
            vec![ContentBlock::Text {
                text: "hello".to_owned(),
            }],
        )],
        tools: Vec::new(),
        max_output_tokens: Some(64),
        turn_budget: None,
    }
}

fn build_router(
    providers: &[ProviderEndpointConfig],
    route: &[&str],
    clock: Arc<VirtualClock>,
) -> ProviderRouter {
    ProviderRouter::from_config(providers, &route_of(route), None, clock)
        .expect("build router")
        .with_base_backoff_ms(0)
}

#[tokio::test]
async fn long_stream_exceeding_single_phase_timeout_succeeds_while_frames_keep_arriving() {
    // Phase timeout is 200ms; the stream delivers a frame every 40ms for ~320ms total.
    let app = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(16);
            tokio::spawn(async move {
                for idx in 0..8_u32 {
                    let frame =
                        format!("data: {{\"choices\":[{{\"delta\":{{\"content\":\"c{idx}\"}}}}]}}\n\n");
                    if tx.send(Ok(frame)).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
                drop(
                    tx.send(Ok(
                        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}\n\n"
                            .to_owned(),
                    ))
                    .await,
                );
                drop(tx.send(Ok("data: [DONE]\n\n".to_owned())).await);
            });
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(stream_from_mpsc(rx)))
                .expect("streaming sse")
        }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(10_000));
    let router = build_router(
        &[endpoint_cfg("primary", format!("{base}/v1"), 10, 3, 200)],
        &["primary"],
        clock,
    );
    let sink = RecordingSink::default();
    let started = Instant::now();
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        router.complete_stream(&text_request(), Some(&sink), None),
    )
    .await
    .expect("bounded wait")
    .expect("long stream must not be cut by a total timeout");
    assert!(
        started.elapsed() >= Duration::from_millis(200),
        "stream must outlive a single phase timeout"
    );
    assert_eq!(response.text, "c0c1c2c3c4c5c6c7");
    assert_eq!(response.usage.input_tokens, 7);
    assert_eq!(response.usage.output_tokens, 3);
    assert_eq!(sink.text_deltas().len(), 8);
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    server.abort();
}

#[tokio::test]
async fn read_idle_timeout_after_visible_delta_returns_timeout_and_refuses_failover() {
    let app = Router::new()
        .route(
            "/stall/v1/chat/completions",
            post(|| async {
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(4);
                tokio::spawn(async move {
                    drop(
                        tx.send(Ok(
                            "data: {\"choices\":[{\"delta\":{\"content\":\"primary-partial \"}}]}\n\n"
                                .to_owned(),
                        ))
                        .await,
                    );
                    tx.closed().await;
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(Body::from_stream(stream_from_mpsc(rx)))
                    .expect("stalling sse")
            }),
        )
        .route(
            "/ok/v1/chat/completions",
            post(|| async { sse_response("data: {\"choices\":[{\"delta\":{\"content\":\"fallback\"}}]}\n\ndata: [DONE]\n\n") }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(20_000));
    let router = build_router(
        &[
            endpoint_cfg("primary", format!("{base}/stall/v1"), 10, 3, 150),
            endpoint_cfg("fallback", format!("{base}/ok/v1"), 20, 3, 2_000),
        ],
        &["primary", "fallback"],
        clock,
    );
    let sink = RecordingSink::default();
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        router.complete_stream(&text_request(), Some(&sink), None),
    )
    .await
    .expect("bounded wait");
    let err = result.expect_err("idle stall must time out");
    assert_eq!(
        err,
        SolenError::Timeout {
            component: "llm_provider"
        }
    );
    assert_eq!(err.kind(), ErrorKind::Timeout);
    assert_eq!(sink.text_deltas(), vec!["primary-partial ".to_owned()]);
    // Fallback must not be invoked after a visible delta reached the sink.
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    server.abort();
}

#[tokio::test]
async fn first_byte_timeout_returns_explicit_timeout() {
    let app = Router::new().route(
        "/stallhead/v1/chat/completions",
        post(|| async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            sse_response(
                "data: {\"choices\":[{\"delta\":{\"content\":\"late\"}}]}\n\ndata: [DONE]\n\n",
            )
        }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(30_000));
    let router = build_router(
        &[endpoint_cfg(
            "primary",
            format!("{base}/stallhead/v1"),
            10,
            3,
            150,
        )],
        &["primary"],
        clock,
    );
    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(3), router.complete(&text_request()))
        .await
        .expect("bounded wait");
    assert_eq!(
        result.expect_err("first byte stall must time out"),
        SolenError::Timeout {
            component: "llm_provider"
        }
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "first-byte timeout must fire near the 150ms phase bound"
    );
    server.abort();
}

async fn spawn_failure_routes() -> (
    String,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let fail_calls = Arc::new(AtomicUsize::new(0));
    let ok_calls = Arc::new(AtomicUsize::new(0));
    let fail_counter = Arc::clone(&fail_calls);
    let ok_counter = Arc::clone(&ok_calls);
    let app = Router::new()
        .route(
            "/fail/v1/chat/completions",
            post(move || {
                let counter = Arc::clone(&fail_counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    Response::builder()
                        .status(StatusCode::BAD_GATEWAY)
                        .body(Body::from("upstream bad gateway"))
                        .expect("502 response")
                }
            }),
        )
        .route(
            "/stallhead/v1/chat/completions",
            post(|| async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                sse_response("data: [DONE]\n\n")
            }),
        )
        .route(
            "/stallbody/v1/chat/completions",
            post(|| async {
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(4);
                tokio::spawn(async move {
                    tx.closed().await;
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(Body::from_stream(stream_from_mpsc(rx)))
                    .expect("empty sse")
            }),
        )
        .route(
            "/ok/v1/chat/completions",
            post(move || {
                let counter = Arc::clone(&ok_counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(
                        "data: {\"choices\":[{\"delta\":{\"content\":\"fallback-ok\"}}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n",
                    )
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    (base, fail_calls, ok_calls, server)
}

async fn assert_pre_delta_failover(primary_path: &str, primary_timeout_ms: u64) {
    let (base, _fail_calls, ok_calls, server) = spawn_failure_routes().await;
    let clock = Arc::new(VirtualClock::new(40_000));
    let router = build_router(
        &[
            endpoint_cfg(
                "primary",
                format!("{base}{primary_path}"),
                10,
                3,
                primary_timeout_ms,
            ),
            endpoint_cfg("fallback", format!("{base}/ok/v1"), 20, 3, 1_000),
        ],
        &["primary", "fallback"],
        clock,
    );
    let sink = RecordingSink::default();
    let response = tokio::time::timeout(
        Duration::from_secs(3),
        router.complete_stream(&text_request(), Some(&sink), None),
    )
    .await
    .expect("bounded wait")
    .expect("pre-delta failure must fail over");
    assert_eq!(response.provider_id, "fallback");
    assert_eq!(sink.text_deltas(), vec!["fallback-ok".to_owned()]);
    assert_eq!(ok_calls.load(Ordering::Acquire), 1);
    server.abort();
}

#[tokio::test]
async fn failover_is_allowed_on_502_before_any_visible_delta() {
    let (base, fail_calls, ok_calls, server) = spawn_failure_routes().await;
    let clock = Arc::new(VirtualClock::new(40_000));
    let router = build_router(
        &[
            endpoint_cfg("primary", format!("{base}/fail/v1"), 10, 3, 1_000),
            endpoint_cfg("fallback", format!("{base}/ok/v1"), 20, 3, 1_000),
        ],
        &["primary", "fallback"],
        clock,
    );
    let sink = RecordingSink::default();
    let response = router
        .complete_stream(&text_request(), Some(&sink), None)
        .await
        .expect("502 failover");
    assert_eq!(response.provider_id, "fallback");
    assert_eq!(sink.text_deltas(), vec!["fallback-ok".to_owned()]);
    assert_eq!(fail_calls.load(Ordering::Acquire), 1);
    assert_eq!(ok_calls.load(Ordering::Acquire), 1);
    server.abort();
}

#[tokio::test]
async fn failover_is_allowed_on_first_byte_timeout_before_any_visible_delta() {
    assert_pre_delta_failover("/stallhead/v1", 150).await;
}

#[tokio::test]
async fn failover_is_allowed_on_read_idle_timeout_before_any_visible_delta() {
    assert_pre_delta_failover("/stallbody/v1", 150).await;
}

#[tokio::test]
async fn failover_is_allowed_on_connect_error_before_any_visible_delta() {
    let closed_base = {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind closed port");
        let addr = listener.local_addr().expect("closed addr");
        drop(listener);
        format!("http://{addr}/dead/v1")
    };
    let (base, _fail_calls, ok_calls, server) = spawn_failure_routes().await;
    let clock = Arc::new(VirtualClock::new(40_000));
    let router = build_router(
        &[
            endpoint_cfg("primary", closed_base, 10, 3, 1_000),
            endpoint_cfg("fallback", format!("{base}/ok/v1"), 20, 3, 1_000),
        ],
        &["primary", "fallback"],
        clock,
    );
    let sink = RecordingSink::default();
    let response = router
        .complete_stream(&text_request(), Some(&sink), None)
        .await
        .expect("connect failure failover");
    assert_eq!(response.provider_id, "fallback");
    assert_eq!(sink.text_deltas(), vec!["fallback-ok".to_owned()]);
    assert_eq!(ok_calls.load(Ordering::Acquire), 1);
    server.abort();
}

#[tokio::test]
async fn abrupt_stream_error_after_visible_delta_refuses_failover() {
    let primary_calls = Arc::new(AtomicUsize::new(0));
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let primary_counter = Arc::clone(&primary_calls);
    let fallback_counter = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/partial/v1/chat/completions",
            post(move || {
                let counter = Arc::clone(&primary_counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(
                        "data: {\"choices\":[{\"delta\":{\"content\":\"primary-partial \"}}]}\n\ndata: {\"error\":{\"type\":\"api_error\"}}\n\n",
                    )
                }
            }),
        )
        .route(
            "/ok/v1/chat/completions",
            post(move || {
                let counter = Arc::clone(&fallback_counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response("data: {\"choices\":[{\"delta\":{\"content\":\"fallback\"}}]}\n\ndata: [DONE]\n\n")
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(50_000));
    let router = build_router(
        &[
            endpoint_cfg("primary", format!("{base}/partial/v1"), 10, 3, 1_000),
            endpoint_cfg("fallback", format!("{base}/ok/v1"), 20, 3, 1_000),
        ],
        &["primary", "fallback"],
        clock,
    );
    let sink = RecordingSink::default();
    let err = router
        .complete_stream(&text_request(), Some(&sink), None)
        .await
        .expect_err("interrupted stream must fail explicitly");
    assert_eq!(err.kind(), ErrorKind::Transient);
    assert_eq!(sink.text_deltas(), vec!["primary-partial ".to_owned()]);
    assert_eq!(primary_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        fallback_calls.load(Ordering::Acquire),
        0,
        "fallback must not be called after visible output was delivered"
    );
    server.abort();
}

#[derive(Default)]
struct ProbeState {
    calls: AtomicUsize,
    started: Notify,
    release: Notify,
}

async fn probe_handler(State(state): State<Arc<ProbeState>>) -> Response {
    let call = state.calls.fetch_add(1, Ordering::AcqRel);
    if call == 0 {
        return Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(Body::from("synthetic outage"))
            .expect("503 response");
    }
    state.started.notify_one();
    state.release.notified().await;
    sse_response(
        "data: {\"choices\":[{\"delta\":{\"content\":\"probe-ok\"}}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n",
    )
}

#[tokio::test]
async fn half_open_allows_only_one_in_flight_probe_until_barrier_releases() {
    let state = Arc::new(ProbeState::default());
    let app = Router::new()
        .route("/v1/chat/completions", post(probe_handler))
        .with_state(Arc::clone(&state));
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(60_000));
    let router = build_router(
        &[endpoint_cfg("primary", format!("{base}/v1"), 10, 1, 2_000)],
        &["primary"],
        clock.clone(),
    );

    let first_err = router
        .complete(&text_request())
        .await
        .expect_err("first 503 trips breaker");
    assert_eq!(first_err.kind(), ErrorKind::Transient);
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

    let probe_router = router.clone();
    let probe_call = tokio::spawn(async move { probe_router.complete(&text_request()).await });
    state.started.notified().await;
    assert_eq!(state.calls.load(Ordering::Acquire), 2);
    assert!(!probe_call.is_finished());

    let second_err = router
        .complete(&text_request())
        .await
        .expect_err("second concurrent request must not acquire half-open permit");
    assert_eq!(second_err.kind(), ErrorKind::Transient);
    assert!(second_err.to_string().contains("circuit breakers are open"));
    assert_eq!(state.calls.load(Ordering::Acquire), 2);

    state.release.notify_one();
    let probe_response = probe_call
        .await
        .expect("probe join")
        .expect("single probe succeeds");
    assert_eq!(probe_response.text, "probe-ok");
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    server.abort();
}

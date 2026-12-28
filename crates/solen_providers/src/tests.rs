use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::Value;
use solen_core::config::{ModelRouteCandidate, ProviderEndpointConfig, ProviderProtocol};
use solen_core::content::{BoundedImage, ContentBlock};
use solen_core::error::ErrorKind;
use solen_core::ports::{
    BoxFuture, LlmMessage, LlmProviderPort, LlmRequest, LlmStreamEvent, LlmStreamSink,
    ReadinessProbe, SecretStore, SecretValue,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use super::{
    CircuitBreaker, CircuitState, ProviderDescriptor, ProviderKind, ProviderRouter,
    TokioCancelAdapter,
};

use crate::budget_test_support::VirtualClock;

struct MapSecrets(BTreeMap<String, String>);

impl SecretStore for MapSecrets {
    fn resolve<'a>(
        &'a self,
        secret_ref: &'a str,
    ) -> BoxFuture<'a, Result<Option<SecretValue>, solen_core::error::SolenError>> {
        Box::pin(async move { Ok(self.0.get(secret_ref).cloned().map(SecretValue::new)) })
    }

    fn put<'a>(
        &'a self,
        _name: &'a str,
        _value: &'a SecretValue,
        _updated_unix: i64,
    ) -> BoxFuture<'a, Result<(), solen_core::error::SolenError>> {
        Box::pin(async { Ok(()) })
    }

    fn delete<'a>(
        &'a self,
        _name: &'a str,
    ) -> BoxFuture<'a, Result<(), solen_core::error::SolenError>> {
        Box::pin(async { Ok(()) })
    }

    fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, solen_core::error::SolenError>> {
        Box::pin(async { Ok(self.0.keys().cloned().collect()) })
    }
}

#[derive(Default)]
struct CollectingSink {
    events: Mutex<Vec<LlmStreamEvent>>,
}

impl LlmStreamSink for CollectingSink {
    fn on_event(&self, event: LlmStreamEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }
}

mod targets;

#[derive(Default)]
struct MockServerState {
    targets: Mutex<Vec<String>>,
    last_openai_body: Mutex<Option<Value>>,
    last_anthropic_body: Mutex<Option<Value>>,
    last_gemini_body: Mutex<Option<Value>>,
    last_gemini_key_header: Mutex<Option<String>>,
    primary_calls: AtomicUsize,
    fallback_calls: AtomicUsize,
}

async fn spawn_mock_llm_server(
    state: Arc<MockServerState>,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route("/openai/chat/completions", post(handle_openai))
        .route("/anthropic/v1/messages", post(handle_anthropic))
        .route(
            "/gemini/models/gemini-2.5-flash:streamGenerateContent",
            post(handle_gemini),
        )
        .route("/fail429/chat/completions", post(handle_429))
        .route("/fail401/chat/completions", post(handle_401))
        .route("/slow/chat/completions", post(handle_slow_sse))
        .route("/oversized/chat/completions", post(handle_oversized_sse))
        .layer(axum::middleware::from_fn({
            let state = state.clone();
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                state.targets.lock().unwrap().push(req.uri().to_string());
                next.run(req)
            }
        }))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock llm listener");
    let addr = listener.local_addr().expect("mock addr");
    let handle = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (format!("http://{addr}"), handle)
}

async fn handle_openai(
    State(state): State<Arc<MockServerState>>,
    Json(body): Json<Value>,
) -> Response {
    state.fallback_calls.fetch_add(1, Ordering::AcqRel);
    if let Ok(mut guard) = state.last_openai_body.lock() {
        *guard = Some(body);
    }
    let sse = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"Solen!\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"websearch\",\"arguments\":\"{\\\"q\\\":\\\"rust\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":5}}\n\n",
        "data: [DONE]\n\n"
    );
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from(sse))
        .expect("openai sse response")
}

async fn handle_anthropic(
    State(state): State<Arc<MockServerState>>,
    Json(body): Json<Value>,
) -> Response {
    if let Ok(mut guard) = state.last_anthropic_body.lock() {
        *guard = Some(body);
    }
    let sse = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":15}}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Anthropic \"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"reply\"}}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":8}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
    );
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from(sse))
        .expect("anthropic sse response")
}

async fn handle_gemini(
    State(state): State<Arc<MockServerState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Ok(mut guard) = state.last_gemini_body.lock() {
        *guard = Some(body);
    }
    if let Ok(mut guard) = state.last_gemini_key_header.lock() {
        *guard = headers
            .get("x-goog-api-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
    }
    let sse = concat!(
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Gemini \"}]}}]}\n\n",
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"stream\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":9,\"candidatesTokenCount\":4}}\n\n"
    );
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from(sse))
        .expect("gemini sse response")
}

async fn handle_429(State(state): State<Arc<MockServerState>>) -> Response {
    let count = state.primary_calls.fetch_add(1, Ordering::AcqRel);
    if count >= 2 {
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"recovered\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(Body::from(sse))
            .expect("recovered response");
    }
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .body(Body::from("rate limit exceeded"))
        .expect("429 response")
}

async fn handle_401(State(state): State<Arc<MockServerState>>) -> Response {
    state.primary_calls.fetch_add(1, Ordering::AcqRel);
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .body(Body::from("invalid api key sk-secret-must-not-leak"))
        .expect("401 response")
}

async fn handle_slow_sse() -> Response {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(4);
    tokio::spawn(async move {
        drop(
            tx.send(Ok(
                "data: {\"choices\":[{\"delta\":{\"content\":\"first \"}}]}\n\n".to_owned(),
            ))
            .await,
        );
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let stream = tokio_stream_from_mpsc(rx);
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(stream))
        .expect("slow sse response")
}

async fn handle_oversized_sse() -> Response {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(4);
    tokio::spawn(async move {
        let chunk = "A".repeat(64 * 1024);
        // Stream up to 8 MiB without any '\n'; client must abort once MAX_SSE_LINE_BYTES is hit.
        for _ in 0..128 {
            if tx.send(Ok(chunk.clone())).await.is_err() {
                break;
            }
        }
    });
    let stream = tokio_stream_from_mpsc(rx);
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(stream))
        .expect("oversized sse response")
}

fn tokio_stream_from_mpsc(
    mut rx: tokio::sync::mpsc::Receiver<Result<String, std::io::Error>>,
) -> impl futures_util::Stream<Item = Result<String, std::io::Error>> {
    futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

fn endpoint_cfg(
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
        api_key_ref: Some("test_key".to_owned()),
        priority,
        supports_vision: true,
        breaker_failure_threshold: threshold,
        breaker_cooldown_secs: 30,
        timeout_ms: 5_000,
    }
}

fn multimodal_request(alias: &str) -> LlmRequest {
    let img = BoundedImage::new("image/png", vec![137_u8, 80, 78, 71]).expect("valid png");
    LlmRequest {
        model_alias: alias.to_owned(),
        messages: vec![
            LlmMessage::new(
                "system",
                vec![ContentBlock::Text {
                    text: "You are Solen.".to_owned(),
                }],
            ),
            LlmMessage::new(
                "user",
                vec![
                    ContentBlock::Text {
                        text: "Describe image".to_owned(),
                    },
                    ContentBlock::Image { image: img },
                ],
            ),
        ],
        tools: Vec::new(),
        max_output_tokens: Some(128),
        turn_budget: None,
    }
}

#[test]
fn circuit_breaker_trips_only_on_transient_errors_and_recovers_after_cooldown() {
    let clock = Arc::new(VirtualClock::new(0));
    let mut breaker = CircuitBreaker::with_clock(2, 30, clock.clone());
    assert!(breaker.allows_request(1_000));

    breaker.record_error(ErrorKind::Permanent, 1_001);
    breaker.record_error(ErrorKind::PolicyDenied, 1_002);
    assert_eq!(breaker.evaluate(1_003), CircuitState::Closed);

    breaker.record_error(ErrorKind::Transient, 1_010);
    assert_eq!(breaker.evaluate(1_010), CircuitState::Closed);

    breaker.record_error(ErrorKind::Transient, 1_011);
    clock.advance(9);
    assert_eq!(
        breaker.evaluate(1_020),
        CircuitState::Open {
            retry_after_unix: 1_041
        }
    );
    clock.advance(20);
    assert!(!breaker.allows_request(1_040));
    clock.advance(1);
    assert!(breaker.allows_request(1_041));
    assert_eq!(breaker.evaluate(1_041), CircuitState::HalfOpen);

    breaker.record_success();
    assert_eq!(breaker.evaluate(1_042), CircuitState::Closed);
}

#[test]
fn router_orders_providers_by_priority_and_reports_readiness() {
    let mut router = ProviderRouter::new();
    assert!(router.is_ready());
    router.register(ProviderDescriptor {
        id: "fallback".to_owned(),
        kind: ProviderKind::Anthropic,
        default_model: "claude-sonnet".to_owned(),
        priority: 20,
        supports_vision: true,
    });
    router.register(ProviderDescriptor {
        id: "primary".to_owned(),
        kind: ProviderKind::OpenAiCompatible,
        default_model: "gpt-4o-mini".to_owned(),
        priority: 10,
        supports_vision: true,
    });
    assert_eq!(router.providers().len(), 2);
    assert_eq!(
        router.providers().first().map(|p| p.id.as_str()),
        Some("primary")
    );
}

fn make_test_router(
    providers: &[ProviderEndpointConfig],
    alias_map: &BTreeMap<String, Vec<ModelRouteCandidate>>,
    secret_value: &str,
    clock: Arc<VirtualClock>,
) -> ProviderRouter {
    let mut secret_map = BTreeMap::new();
    secret_map.insert("test_key".to_owned(), secret_value.to_owned());
    let secrets: Arc<dyn SecretStore> = Arc::new(MapSecrets(secret_map));
    ProviderRouter::from_config_with_clock(
        providers,
        alias_map,
        Some(secrets),
        clock.clone(),
        clock,
    )
    .expect("build router")
    .with_base_backoff_ms(0)
}

#[test]
fn cooldown_ignores_wall_clock_jumps_and_restarts_on_failed_probe() {
    let clock = Arc::new(VirtualClock::new(0));
    let mut breaker = CircuitBreaker::with_clock(1, 30, clock.clone());
    breaker.record_error(ErrorKind::Transient, 1_000);
    assert!(!breaker.try_acquire(i64::MAX));
    assert_eq!(
        breaker.evaluate(i64::MAX),
        CircuitState::Open {
            retry_after_unix: i64::MAX
        }
    );
    clock.advance(29);
    assert_eq!(
        breaker.evaluate(-1_000_000),
        CircuitState::Open {
            retry_after_unix: -999_999
        }
    );
    assert!(!breaker.allows_request(1_000_000));
    clock.advance(1);
    assert!(breaker.try_acquire(i64::MIN));
    assert!(!breaker.try_acquire(i64::MAX));
    breaker.record_error(ErrorKind::Timeout, i64::MIN);
    assert!(!breaker.try_acquire(i64::MAX));
    clock.advance(30);
    assert!(breaker.try_acquire(i64::MIN));
}

#[tokio::test]
async fn configured_blank_reference_is_not_an_anonymous_request() {
    let store: Arc<dyn SecretStore> = Arc::new(MapSecrets(BTreeMap::from([
        (String::new(), "test-token".to_owned()),
        ("blank-value".to_owned(), " \t".to_owned()),
    ])));
    let mut endpoint = endpoint_cfg(
        "mock",
        ProviderProtocol::OpenAiCompatible,
        "https://example.com".into(),
        "test",
        0,
        1,
    );
    for key in ["", " \t", "blank-value"] {
        endpoint.api_key_ref = Some(key.to_owned());
        let router = ProviderRouter::from_config(
            std::slice::from_ref(&endpoint),
            &BTreeMap::new(),
            Some(store.clone()),
            Arc::new(VirtualClock::new(0)),
        );
        if key.trim().is_empty() {
            assert_invalid_key(router.expect_err("blank reference"));
            continue;
        }
        let error = router
            .expect("valid reference")
            .complete(&multimodal_request("default"))
            .await
            .expect_err("blank");
        assert!(
            matches!(error, solen_core::error::SolenError::Permanent { detail, .. }
            if detail == "configured secret reference must not be blank"
            || detail == "missing configured secret for provider 'mock'")
        );
    }
}

fn assert_invalid_key(error: crate::ProviderBuildError) {
    assert!(matches!(error, crate::ProviderBuildError::Configuration(
        solen_core::config::ConfigError::InvalidProvider { detail }
    ) if detail == "invalid provider api_key_ref"));
}

#[test]
fn padded_provider_database_key_is_not_a_different_reference() {
    let store = Arc::new(MapSecrets(BTreeMap::from([(
        "db-key".to_owned(),
        "test-token".to_owned(),
    )])));
    let mut endpoint = endpoint_cfg(
        "mock",
        ProviderProtocol::OpenAiCompatible,
        "https://example.com".into(),
        "test",
        0,
        1,
    );
    endpoint.api_key_ref = Some(" db-key ".to_owned());
    let router = ProviderRouter::from_config(
        &[endpoint],
        &BTreeMap::new(),
        Some(store),
        Arc::new(VirtualClock::new(0)),
    );
    assert_invalid_key(router.expect_err("padded key"));
}

#[test]
fn malformed_provider_env_refs_are_rejected_before_secret_lookup() {
    let invalid = ["${", "${KEY", "${}", "${1A}", "${A-B}", "${A}tail", "${é}"];
    let store: Arc<dyn SecretStore> = Arc::new(MapSecrets(
        invalid
            .into_iter()
            .map(|key| (key.to_owned(), "test-token".to_owned()))
            .collect(),
    ));
    let mut endpoint = endpoint_cfg(
        "mock",
        ProviderProtocol::OpenAiCompatible,
        "https://example.com".into(),
        "test",
        0,
        1,
    );
    for key in invalid {
        endpoint.api_key_ref = Some(format!(" {key} "));
        for backend in [None, Some(store.clone())] {
            let router = ProviderRouter::from_config(
                std::slice::from_ref(&endpoint),
                &BTreeMap::new(),
                backend,
                Arc::new(VirtualClock::new(0)),
            );
            assert_invalid_key(router.expect_err("invalid reference"));
        }
    }
}

fn alias_single(provider_id: &str) -> Vec<ModelRouteCandidate> {
    vec![ModelRouteCandidate {
        provider_id: provider_id.to_owned(),
        model: None,
    }]
}

fn alias_pair(primary: &str, fallback: &str) -> Vec<ModelRouteCandidate> {
    vec![
        ModelRouteCandidate {
            provider_id: primary.to_owned(),
            model: None,
        },
        ModelRouteCandidate {
            provider_id: fallback.to_owned(),
            model: None,
        },
    ]
}

#[tokio::test]
async fn invalid_registrations_and_unknown_aliases_never_reach_the_upstream() {
    let state = Arc::new(MockServerState::default());
    let (base, server) = spawn_mock_llm_server(state.clone()).await;
    let clock = Arc::new(VirtualClock::new(0));
    let endpoint = endpoint_cfg(
        "mock",
        ProviderProtocol::OpenAiCompatible,
        format!("{base}/openai"),
        "provider-default",
        1,
        2,
    );
    let mut router = make_test_router(&[], &BTreeMap::new(), "fixture", clock.clone());
    let fragment = format!("{base}/openai?tenant=private-query#section");
    for (id, url) in [
        ("mock", fragment.as_str()),
        (" mock ", endpoint.base_url.as_str()),
        ("mock", "http://127.0.0.1:bad"),
        ("mock", "   "),
    ] {
        let invalid = ProviderEndpointConfig {
            id: id.into(),
            base_url: url.into(),
            ..endpoint.clone()
        };
        let err = ProviderRouter::from_config(
            std::slice::from_ref(&invalid),
            &BTreeMap::new(),
            None,
            clock.clone(),
        )
        .expect_err("invalid endpoint");
        assert!(matches!(err, crate::ProviderBuildError::Configuration(_)));
        assert!(!err.to_string().contains("private-query"));
        let failure = router
            .register_endpoint(invalid)
            .expect_err("invalid endpoint");
        assert!(!failure.to_string().contains("private-query"));
        assert!(router.providers().is_empty());
        assert!(
            router
                .complete(&multimodal_request("default"))
                .await
                .is_err()
        );
    }
    router
        .register_endpoint(endpoint.clone())
        .expect("valid endpoint");
    router
        .set_model_route("default", alias_single("mock"))
        .expect("valid default");
    for mut chain in [alias_single("mock"), alias_pair("mock", "mock")] {
        chain.first_mut().expect("head").model = Some("  ".into());
        let invalid_models = BTreeMap::from([("default".to_owned(), chain.clone())]);
        let err = ProviderRouter::from_config(
            std::slice::from_ref(&endpoint),
            &invalid_models,
            None,
            clock.clone(),
        )
        .expect_err("invalid chain");
        assert!(matches!(err, crate::ProviderBuildError::Configuration(_)));
        router
            .set_model_route("invalid", chain)
            .expect_err("blank override");
        assert!(!router.has_model_alias("invalid"));
        assert!(
            router
                .complete(&multimodal_request("invalid"))
                .await
                .is_err()
        );
    }
    let mut unknown = crate::budget_test_support::text_request(None);
    unknown.model_alias = "unknown".into();
    assert!(router.complete(&unknown).await.is_err());
    assert_eq!(state.fallback_calls.load(Ordering::Acquire), 0);
    router
        .register_endpoint(ProviderEndpointConfig {
            base_url: fragment,
            ..endpoint.clone()
        })
        .expect_err("preserve existing route");
    assert!(state.targets.lock().unwrap().is_empty());
    assert!(router.has_model_alias("default"));
    router
        .complete(&multimodal_request("default"))
        .await
        .expect("valid default");
    assert_eq!(state.fallback_calls.load(Ordering::Acquire), 1);
    assert!(captured_body_text(&state.last_openai_body).contains("provider-default"));
    server.abort();
}

fn captured_body_text(slot: &Mutex<Option<Value>>) -> String {
    slot.lock()
        .expect("lock")
        .as_ref()
        .expect("captured body")
        .to_string()
}

#[tokio::test]
async fn streams_openai_anthropic_and_gemini_with_multimodal_image_passthrough() {
    let state = Arc::new(MockServerState::default());
    let (base, server) = spawn_mock_llm_server(Arc::clone(&state)).await;
    let clock: Arc<VirtualClock> = Arc::new(VirtualClock::new(1_700_000_000));
    let providers = vec![
        endpoint_cfg(
            "openai",
            ProviderProtocol::OpenAiCompatible,
            format!("{base}/openai"),
            "gpt-4o-mini",
            10,
            3,
        ),
        endpoint_cfg(
            "anthropic",
            ProviderProtocol::Anthropic,
            format!("{base}/anthropic"),
            "claude-sonnet",
            20,
            3,
        ),
        endpoint_cfg(
            "gemini",
            ProviderProtocol::Gemini,
            format!("{base}/gemini"),
            "gemini-2.5-flash",
            30,
            3,
        ),
    ];
    let alias_map = BTreeMap::from([
        ("openai_alias".to_owned(), alias_single("openai")),
        ("anthropic_alias".to_owned(), alias_single("anthropic")),
        ("gemini_alias".to_owned(), alias_single("gemini")),
    ]);
    let router = make_test_router(&providers, &alias_map, "sk-synthetic-10001", clock);

    let sink = CollectingSink::default();
    let openai_res = router
        .complete_stream(&multimodal_request("openai_alias"), Some(&sink), None)
        .await
        .expect("openai stream");
    assert_eq!(openai_res.text, "Hello Solen!");
    assert_eq!(openai_res.tool_calls.len(), 1);
    assert_eq!(openai_res.usage.input_tokens, 12);
    assert_eq!(openai_res.usage.output_tokens, 5);
    assert!(captured_body_text(&state.last_openai_body).contains("data:image/png;base64,"));

    let anthropic_res = router
        .complete_stream(&multimodal_request("anthropic_alias"), None, None)
        .await
        .expect("anthropic stream");
    assert_eq!(anthropic_res.text, "Anthropic reply");
    assert_eq!(anthropic_res.usage.input_tokens, 15);
    assert_eq!(anthropic_res.usage.output_tokens, 8);
    assert!(
        captured_body_text(&state.last_anthropic_body).contains("\"media_type\":\"image/png\"")
    );

    let gemini_res = router
        .complete_stream(&multimodal_request("gemini_alias"), None, None)
        .await
        .expect("gemini stream");
    assert_eq!(gemini_res.text, "Gemini stream");
    assert_eq!(gemini_res.usage.input_tokens, 9);
    assert_eq!(gemini_res.usage.output_tokens, 4);
    assert_eq!(
        state
            .last_gemini_key_header
            .lock()
            .expect("lock")
            .as_deref(),
        Some("sk-synthetic-10001")
    );
    assert!(captured_body_text(&state.last_gemini_body).contains("\"inline_data\""));
    server.abort();
}

#[tokio::test]
async fn failover_on_429_fail_fast_on_401_and_circuit_breaker_recovery() {
    let state = Arc::new(MockServerState::default());
    let (base, server) = spawn_mock_llm_server(Arc::clone(&state)).await;
    let clock = Arc::new(VirtualClock::new(2_000));
    let providers = vec![
        endpoint_cfg(
            "primary_429",
            ProviderProtocol::OpenAiCompatible,
            format!("{base}/fail429"),
            "gpt-4o",
            10,
            2,
        ),
        endpoint_cfg(
            "fallback_ok",
            ProviderProtocol::OpenAiCompatible,
            format!("{base}/openai"),
            "gpt-4o-mini",
            20,
            2,
        ),
        endpoint_cfg(
            "bad_auth",
            ProviderProtocol::OpenAiCompatible,
            format!("{base}/fail401"),
            "gpt-4o",
            30,
            2,
        ),
    ];
    let alias_map = BTreeMap::from([
        (
            "default".to_owned(),
            alias_pair("primary_429", "fallback_ok"),
        ),
        (
            "auth_fail".to_owned(),
            alias_pair("bad_auth", "fallback_ok"),
        ),
    ]);
    let router = make_test_router(
        &providers,
        &alias_map,
        "sk-secret-must-not-leak",
        Arc::clone(&clock),
    );

    let err_401 = router
        .complete(&multimodal_request("auth_fail"))
        .await
        .expect_err("401 must fail fast");
    assert_eq!(err_401.kind(), ErrorKind::Permanent);
    assert!(!err_401.to_string().contains("sk-secret-must-not-leak"));
    assert_eq!(state.fallback_calls.load(Ordering::Acquire), 0);
    assert_eq!(router.circuit_state("bad_auth"), Some(CircuitState::Closed));

    state.primary_calls.store(0, Ordering::Release);
    for _ in 0..2 {
        let res = router
            .complete(&multimodal_request("default"))
            .await
            .expect("failover");
        assert_eq!(res.provider_id, "fallback_ok");
    }
    assert!(matches!(
        router.circuit_state("primary_429"),
        Some(CircuitState::Open { .. })
    ));

    let _skip = router
        .complete(&multimodal_request("default"))
        .await
        .expect("skip open primary");
    assert_eq!(state.primary_calls.load(Ordering::Acquire), 2);

    clock.advance(30);
    assert_eq!(
        router.circuit_state("primary_429"),
        Some(CircuitState::HalfOpen)
    );
    let recovered = router
        .complete(&multimodal_request("default"))
        .await
        .expect("half-open probe succeeds");
    assert_eq!(recovered.provider_id, "primary_429");
    assert_eq!(recovered.text, "recovered");
    assert_eq!(
        router.circuit_state("primary_429"),
        Some(CircuitState::Closed)
    );
    server.abort();
}

#[tokio::test]
async fn cancellation_token_aborts_in_flight_sse_stream_immediately() {
    let state = Arc::new(MockServerState::default());
    let (base, server) = spawn_mock_llm_server(Arc::clone(&state)).await;
    let clock = Arc::new(VirtualClock::new(3_000));

    let providers = vec![ProviderEndpointConfig {
        id: "slow".to_owned(),
        kind: ProviderProtocol::OpenAiCompatible,
        base_url: format!("{base}/slow"),
        default_model: "gpt-4o".to_owned(),
        api_key_ref: None,
        priority: 10,
        supports_vision: true,
        breaker_failure_threshold: 2,
        breaker_cooldown_secs: 30,
        timeout_ms: 15_000,
    }];
    let router =
        ProviderRouter::from_config(&providers, &BTreeMap::new(), None, clock).expect("router");

    let cancel_token = CancellationToken::new();
    let cancel_trigger = cancel_token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel_trigger.cancel();
    });

    let adapter = TokioCancelAdapter::new(cancel_token);
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        router.complete_stream(&multimodal_request("default"), None, Some(&adapter)),
    )
    .await
    .expect("must abort promptly on cancellation");

    let err = res.expect_err("expected cancelled error");
    assert_eq!(err.kind(), ErrorKind::Cancelled);
    assert_eq!(router.circuit_state("slow"), Some(CircuitState::Closed));

    server.abort();
}

#[tokio::test]
async fn oversized_sse_stream_aborts_immediately_without_unbounded_buffering() {
    let state = Arc::new(MockServerState::default());
    let (base, server) = spawn_mock_llm_server(Arc::clone(&state)).await;
    let clock = Arc::new(VirtualClock::new(4_000));

    let providers = vec![ProviderEndpointConfig {
        id: "rogue_sse".to_owned(),
        kind: ProviderProtocol::OpenAiCompatible,
        base_url: format!("{base}/oversized"),
        default_model: "gpt-4o".to_owned(),
        api_key_ref: None,
        priority: 10,
        supports_vision: true,
        breaker_failure_threshold: 2,
        breaker_cooldown_secs: 30,
        timeout_ms: 5_000,
    }];
    let router =
        ProviderRouter::from_config(&providers, &BTreeMap::new(), None, clock).expect("router");

    let err = router
        .complete(&multimodal_request("default"))
        .await
        .expect_err("oversized SSE line must be rejected");
    assert_eq!(err.kind(), ErrorKind::Transient);
    assert!(err.to_string().contains("SSE framing limit exceeded"));

    server.abort();
}

#[tokio::test]
async fn vision_routes_exclude_text_only_and_never_encode_remote_references() {
    use solen_core::ports::VisionCapability;
    let mut router = ProviderRouter::new();
    let mut ep = endpoint_cfg(
        "text",
        ProviderProtocol::Anthropic,
        "https://example.com".into(),
        "test",
        1,
        2,
    );
    ep.supports_vision = false;
    router.register_endpoint(ep).expect("text endpoint");
    router
        .register_endpoint(endpoint_cfg(
            "vision",
            ProviderProtocol::Gemini,
            "https://example.com".into(),
            "test",
            2,
            2,
        ))
        .expect("vision endpoint");
    assert!(!router.has_model_alias("default"));
    router
        .set_model_route("broken", alias_single("missing"))
        .expect_err("missing endpoint");
    router
        .set_model_route("empty", Vec::new())
        .expect_err("empty chain");
    router
        .set_model_route("default", alias_pair("text", "vision"))
        .expect("default chain");
    router
        .set_model_route("text", alias_single("text"))
        .expect("text chain");
    for alias in ["broken", "empty", "other", "DEFAULT", " text", ""] {
        assert!(!router.has_model_alias(alias));
    }
    assert!(router.has_model_alias("default"));
    assert!(router.has_model_alias("text"));
    assert_eq!(
        router.supports_vision_for_alias("other"),
        VisionCapability::Unsupported
    );
    assert_eq!(
        router.supports_vision_for_alias("text"),
        VisionCapability::Unsupported
    );
    assert_eq!(
        router
            .resolve_candidates(&multimodal_request("default"))
            .len(),
        1
    );
    assert!(matches!(
        router.complete(&multimodal_request("text")).await,
        Err(solen_core::error::SolenError::PolicyDenied {
            reason: "vision_provider_unavailable",
            ..
        })
    ));
    let mut req = multimodal_request("default");
    req.messages
        .last_mut()
        .expect("user")
        .blocks
        .push(ContentBlock::ImageRef {
            url: "https://example.com/private-ref".into(),
            mime_type: None,
        });
    for kind in [
        ProviderProtocol::OpenAiCompatible,
        ProviderProtocol::Anthropic,
        ProviderProtocol::Gemini,
    ] {
        let encoded =
            super::wire::encode_request(kind, "https://example.com", "test", &req).expect("encode");
        let body = encoded.body.to_string();
        assert!(body.contains("[image reference omitted]"));
        assert!(!body.contains("private-ref"));
    }
}

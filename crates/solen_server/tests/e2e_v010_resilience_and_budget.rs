//! T4 (S3 / R-M1..R-M4 / D2-A): streaming timeouts, visible-delta failover guard, half-open single
//! probe, actor self-healing, explicit safe-error delivery failure, real `SQLite` v4 hard budget
//! (contention, breaker/failover isolation, midnight write-back, restart reserved rows), and
//! `solend` composition-root budget wiring.

#[path = "e2e_v010_resilience_and_budget/r2_contract.rs"]
mod r2_contract;
#[path = "e2e_v010_resilience_and_budget/r2_e2e.rs"]
mod r2_e2e;
mod support;
use aster_forge_crypto::MasterKey;
use aster_forge_logging::test_support::CapturedLogs;
use aster_forge_utils::time::{SystemClock, TimeSource};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use chrono::NaiveDate;
use solen_channels::LocalChannel;
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::{
    BudgetConfig, EngineSettings, EnvOverrides, ModelRouteCandidate, PortPolicy,
    ProviderEndpointConfig, ProviderProtocol, SolenConfig,
};
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::policy::ChatVisibility;
use solen_core::ports::{
    AccessRuleRepo, BoxFuture, BudgetAttemptId, BudgetReserveOutcome, BudgetReserveRequest,
    BudgetWindowQuery, CancelTokenPort, ChannelOutboundPort, ConversationRepo, DedupRepo,
    InboundMessage, LlmProviderPort, LlmRequest, LlmResponse, LlmStreamSink, MemoryRepo,
    OutboundMessage, TokenBudgetPort, TokenUsage,
};
use solen_engine::{
    ConversationSupervisor, EnginePorts, IngressGuard, IngressGuardConfig, ReplyPacingDefaults,
    TurnOutcome,
};
use solen_providers::{CircuitState, ProviderRouter};
use solen_server::{ServerError, prepare_server_with_storage_options};
use solen_storage::{MasterKeySource, SolenStorage, StorageOpenOptions};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use support::{
    RecordingSink, VirtualClock, budget_config, build_budget_router, endpoint_cfg, open_storage,
    route_of, spawn_router, spawn_usage_llm, sse_response, sse_usage, stream_from_mpsc,
    text_request,
};

// ---------------------------------------------------------------------------
// Streaming timeouts and visible-delta failover guard
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sustained_stream_past_phase_timeout_succeeds_and_stalled_stream_returns_timeout() {
    let app = Router::new()
        .route(
            "/long/chat/completions",
            post(|| async {
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(16);
                tokio::spawn(async move {
                    for idx in 0..8_u32 {
                        let frame = format!(
                            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"c{idx}\"}}}}]}}\n\n"
                        );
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
                sse_response(Body::from_stream(stream_from_mpsc(rx)))
            }),
        )
        .route(
            "/stall/chat/completions",
            post(|| async {
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(4);
                tokio::spawn(async move {
                    drop(
                        tx.send(Ok(
                            "data: {\"choices\":[{\"delta\":{\"content\":\"stalled-delta\"}}]}\n\n"
                                .to_owned(),
                        ))
                        .await,
                    );
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
                sse_response(Body::from_stream(stream_from_mpsc(rx)))
            }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(10_000));

    let long_router = ProviderRouter::from_config(
        &[endpoint_cfg("long", format!("{base}/long"), 10, 3, 200)],
        &route_of(&["long"]),
        None,
        Arc::clone(&clock) as Arc<dyn TimeSource>,
    )
    .expect("long router");
    let sink = RecordingSink::default();
    let started = Instant::now();
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        long_router.complete_stream(&text_request(), Some(&sink), None),
    )
    .await
    .expect("outer timeout")
    .expect("sustained stream must survive past the single-phase timeout");
    assert_eq!(response.text, "c0c1c2c3c4c5c6c7");
    assert_eq!(sink.text_deltas().len(), 8);
    assert!(
        started.elapsed() > Duration::from_millis(250),
        "stream must outlive the 200ms phase timeout to prove non-truncation"
    );

    let stall_router = ProviderRouter::from_config(
        &[endpoint_cfg("stall", format!("{base}/stall"), 10, 3, 200)],
        &route_of(&["stall"]),
        None,
        clock,
    )
    .expect("stall router");
    let stall_sink = RecordingSink::default();
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        stall_router.complete_stream(&text_request(), Some(&stall_sink), None),
    )
    .await
    .expect("outer timeout")
    .expect_err("stalled stream must time out explicitly");
    assert_eq!(
        err,
        SolenError::Timeout {
            component: "llm_provider"
        }
    );
    assert_eq!(err.kind(), ErrorKind::Timeout);
    assert_eq!(stall_sink.text_deltas(), vec!["stalled-delta".to_owned()]);
    server.abort();
}

#[tokio::test]
async fn interrupted_stream_after_visible_delta_refuses_silent_failover() {
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let fallback_counter = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/partial/chat/completions",
            post(|| async {
                sse_response(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"primary-partial \"}}]}\n\n\
                     data: {\"error\":{\"type\":\"api_error\"}}\n\n",
                )
            }),
        )
        .route(
            "/fallback/chat/completions",
            post(move || {
                let counter = Arc::clone(&fallback_counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(sse_usage(9, 4))
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(20_000));
    let router = ProviderRouter::from_config(
        &[
            endpoint_cfg("primary", format!("{base}/partial"), 10, 3, 1_000),
            endpoint_cfg("fallback", format!("{base}/fallback"), 20, 3, 1_000),
        ],
        &route_of(&["primary", "fallback"]),
        None,
        clock,
    )
    .expect("router");
    let sink = RecordingSink::default();
    let err = router
        .complete_stream(&text_request(), Some(&sink), None)
        .await
        .expect_err("interrupted stream must fail explicitly");
    assert_eq!(err.kind(), ErrorKind::Transient);
    assert_eq!(sink.text_deltas(), vec!["primary-partial ".to_owned()]);
    assert_eq!(
        fallback_calls.load(Ordering::Acquire),
        0,
        "fallback must not run after a visible delta was already delivered"
    );
    server.abort();
}

// ---------------------------------------------------------------------------
// Half-open single probe gate
// ---------------------------------------------------------------------------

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
    sse_response(sse_usage(1, 1))
}

#[tokio::test]
async fn half_open_allows_only_one_in_flight_probe_until_barrier_releases() {
    let state = Arc::new(ProbeState::default());
    let app = Router::new()
        .route("/chat/completions", post(probe_handler))
        .with_state(Arc::clone(&state));
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(60_000));
    let monotonic = Arc::new(support::ManualMonotonic::default());
    let router = support::probe_router(base, 2_000, clock.clone(), monotonic.clone());

    let first = router
        .complete(&text_request())
        .await
        .expect_err("first 503 trips the breaker");
    assert_eq!(first.kind(), ErrorKind::Transient);
    assert_eq!(state.calls.load(Ordering::Acquire), 1);
    assert!(matches!(
        router.circuit_state("primary"),
        Some(CircuitState::Open { .. })
    ));

    clock.advance(10);
    assert!(matches!(
        router.circuit_state("primary"),
        Some(CircuitState::Open { .. })
    ));
    monotonic.advance(10);
    assert_eq!(
        router.circuit_state("primary"),
        Some(CircuitState::HalfOpen)
    );

    let probe_router = router.clone();
    let probe_call = tokio::spawn(async move { probe_router.complete(&text_request()).await });
    state.started.notified().await;
    assert_eq!(state.calls.load(Ordering::Acquire), 2);
    assert!(!probe_call.is_finished());

    let second = router
        .complete(&text_request())
        .await
        .expect_err("second concurrent caller must not get a half-open permit");
    assert_eq!(second.kind(), ErrorKind::Transient);
    assert!(second.to_string().contains("circuit breakers are open"));
    assert_eq!(state.calls.load(Ordering::Acquire), 2);

    state.release.notify_one();
    let response = probe_call
        .await
        .expect("probe join")
        .expect("single probe succeeds");
    assert_eq!(response.text, "ok");
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    server.abort();
}

// ---------------------------------------------------------------------------
// Actor supervision and safe-error delivery
// ---------------------------------------------------------------------------

struct PanicOnceLlm {
    panic_once: AtomicBool,
}

impl LlmProviderPort for PanicOnceLlm {
    fn provider_id(&self) -> &'static str {
        "panic_once_llm"
    }

    fn complete<'a>(
        &'a self,
        request: &'a LlmRequest,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        self.complete_stream(request, None, None)
    }

    fn complete_stream<'a>(
        &'a self,
        request: &'a LlmRequest,
        _sink: Option<&'a dyn LlmStreamSink>,
        _cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        Box::pin(async move {
            assert!(
                !self.panic_once.swap(false, Ordering::AcqRel),
                "synthetic conversation actor panic"
            );
            Ok(LlmResponse {
                provider_id: "panic_once_llm".to_owned(),
                model: request.model_alias.clone(),
                text: "recovered".to_owned(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
            })
        })
    }
}

struct FailingLlm;

impl LlmProviderPort for FailingLlm {
    fn provider_id(&self) -> &'static str {
        "failing_llm"
    }

    fn complete<'a>(
        &'a self,
        _request: &'a LlmRequest,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        Box::pin(async {
            Err(SolenError::Transient {
                component: "providers",
                detail: "synthetic upstream outage".to_owned(),
            })
        })
    }
}

struct LocalCaptureChannel {
    delivered: Arc<Mutex<Vec<OutboundMessage>>>,
}

impl ChannelOutboundPort for LocalCaptureChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Local
    }

    fn send<'a>(
        &'a self,
        message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move {
            if let Ok(mut guard) = self.delivered.lock() {
                guard.push(message.clone());
            }
            Ok(Some("capture-out".to_owned()))
        })
    }
}

#[derive(Default)]
struct FailingChannel {
    attempts: AtomicUsize,
}

impl ChannelOutboundPort for FailingChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Local
    }

    fn send<'a>(
        &'a self,
        _message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::AcqRel);
            Err(SolenError::Transient {
                component: "channels",
                detail: "synthetic delivery outage".to_owned(),
            })
        })
    }
}

fn local_inbound(scope: &str, event_id: &str) -> InboundMessage {
    InboundMessage {
        channel: ChannelKind::Local,
        conversation_key: ConversationKey::parse(scope).expect("local key"),
        event_id: event_id.to_owned(),
        platform_msg_id: Some(format!("pmid-{event_id}")),
        sender_id: "owner-10001".to_owned(),
        sender_name: "Owner".to_owned(),
        visibility: ChatVisibility::Direct,
        mentions_bot: true,
        blocks: vec![ContentBlock::Text {
            text: "synthetic-resilience-body-10001".to_owned(),
        }],
        model_alias: Some("default".to_owned()),
    }
}

async fn build_supervisor(
    dir: &Path,
    llm: Arc<dyn LlmProviderPort>,
    channel: Arc<dyn ChannelOutboundPort>,
) -> (Arc<ConversationSupervisor>, Arc<SolenStorage>) {
    let storage = open_storage(dir).await;
    let mut channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> = BTreeMap::new();
    channels.insert(ChannelKind::Local, channel);
    let ports = Arc::new(EnginePorts {
        conversations: Arc::clone(&storage) as Arc<dyn ConversationRepo>,
        memory: Arc::clone(&storage) as Arc<dyn MemoryRepo>,
        llm,
        channels,
        tools: None,
        time_source: Arc::new(SystemClock),
    });
    let settings = EngineSettings {
        group_debounce_ms: 0,
        ..EngineSettings::default()
    };
    let guard = Arc::new(IngressGuard::new(
        IngressGuardConfig {
            rate_limit_burst: 100,
            rate_limit_refill_per_sec: 100,
            ..IngressGuardConfig::default()
        },
        Arc::clone(&storage) as Arc<dyn AccessRuleRepo>,
        Arc::clone(&storage) as Arc<dyn DedupRepo>,
    ));
    let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
    let supervisor = Arc::new(ConversationSupervisor::new(settings, pacing, guard, ports));
    (supervisor, storage)
}

async fn close_storage(supervisor: Arc<ConversationSupervisor>, storage: Arc<SolenStorage>) {
    supervisor.shutdown(Duration::from_secs(2)).await;
    drop(supervisor);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        let _closed = owned.checkpoint_and_close().await;
    }
}

#[tokio::test]
async fn actor_panic_self_heals_and_safe_error_delivery_failure_is_explicit() {
    let tmp = TempDir::new().expect("tempdir");
    let delivered = Arc::new(Mutex::new(Vec::new()));
    let channel = Arc::new(LocalCaptureChannel {
        delivered: Arc::clone(&delivered),
    });
    let (supervisor, storage) = build_supervisor(
        tmp.path(),
        Arc::new(PanicOnceLlm {
            panic_once: AtomicBool::new(true),
        }),
        channel as Arc<dyn ChannelOutboundPort>,
    )
    .await;
    let first = supervisor
        .handle_message(local_inbound("local:panic-heal", "panic-1"), None, None)
        .await;
    assert!(matches!(
        first,
        Err(SolenError::Internal {
            component: "engine",
            ..
        })
    ));
    tokio::time::timeout(Duration::from_secs(2), async {
        while supervisor.actor_death_count() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("actor death must be observed by supervision");
    let second = supervisor
        .handle_message(local_inbound("local:panic-heal", "panic-2"), None, None)
        .await
        .expect("next message rebuilds the actor and succeeds");
    assert!(matches!(
        second,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text == "recovered"
    ));
    assert_eq!(supervisor.actor_death_count(), 1);
    assert_eq!(supervisor.active_actor_count(), 1);
    assert_eq!(delivered.lock().expect("lock").len(), 1);
    close_storage(supervisor, storage).await;

    let tmp2 = TempDir::new().expect("tempdir");
    let failing = Arc::new(FailingChannel::default());
    let (supervisor, storage) = build_supervisor(
        tmp2.path(),
        Arc::new(FailingLlm),
        Arc::clone(&failing) as Arc<dyn ChannelOutboundPort>,
    )
    .await;
    let logs = CapturedLogs::new();
    let sup = Arc::clone(&supervisor);
    let outcome = logs
        .capture_future(async move {
            sup.handle_message(local_inbound("local:delivery-fail", "df-1"), None, None)
                .await
        })
        .await
        .expect("turn completes with explicit delivery failure");
    match outcome {
        TurnOutcome::SafeErrorDeliveryFailed { trace_id } => {
            assert!(trace_id.starts_with("tr-"));
            let events = logs.events();
            assert!(
                events.iter().any(|event| {
                    event.message == "safe error fallback delivery failed"
                        && event.field("trace_id") == Some(trace_id.as_str())
                }),
                "safe error delivery failure log must carry the trace id: {}",
                logs.text()
            );
        }
        TurnOutcome::Replied { .. }
        | TurnOutcome::Duplicate
        | TurnOutcome::Suppressed(_)
        | TurnOutcome::DroppedBackpressure
        | TurnOutcome::RepliedSafeError { .. }
        | TurnOutcome::SafeErrorDeliveryIncomplete { .. }
        | TurnOutcome::Cancelled => panic!("expected SafeErrorDeliveryFailed"),
    }
    assert_eq!(failing.attempts.load(Ordering::Acquire), 1);
    assert_eq!(supervisor.safe_error_delivery_failure_count(), 1);
    assert_eq!(supervisor.actor_death_count(), 0);
    close_storage(supervisor, storage).await;
}

// ---------------------------------------------------------------------------
// Real SQLite v4 budget ledger + ProviderRouter
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sqlite_budget_concurrency_rejects_excess_with_zero_upstream_breaker_or_failover() {
    let primary_calls = Arc::new(AtomicUsize::new(0));
    let primary_counter = Arc::clone(&primary_calls);
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let fallback_counter = Arc::clone(&fallback_calls);
    let app = Router::new()
        .route(
            "/primary/chat/completions",
            post(move || {
                let counter = Arc::clone(&primary_counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    // 200 + 40 = 240 settled tokens; daily limit 300 while each reservation is
                    // input bound (~105) + output cap 64.
                    sse_response(sse_usage(200, 40))
                }
            }),
        )
        .route(
            "/fallback/chat/completions",
            post(move || {
                let counter = Arc::clone(&fallback_counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(sse_usage(9, 4))
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    let tmp = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp.path()).await;
    let clock = Arc::new(VirtualClock::new(1_798_000_000));
    let day = clock.utc_day();
    let router = build_budget_router(
        &storage,
        &[
            endpoint_cfg("primary", format!("{base}/primary"), 10, 2, 2_000),
            endpoint_cfg("fallback", format!("{base}/fallback"), 20, 2, 2_000),
        ],
        &["primary", "fallback"],
        Arc::clone(&clock) as Arc<dyn TimeSource>,
        300,
        64,
    );

    let mut handles = Vec::new();
    for _ in 0..8 {
        let clone = router.clone();
        let request = text_request();
        handles.push(tokio::spawn(async move { clone.complete(&request).await }));
    }
    let (mut successes, mut exhausted) = (0_usize, 0_usize);
    for handle in handles {
        let result = tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("join budget caller")
            .expect("task join");
        match result {
            Ok(response) => {
                assert_eq!(response.text, "ok");
                successes += 1;
            }
            Err(SolenError::PolicyDenied {
                component: "providers",
                reason,
            }) => {
                assert_eq!(reason, solen_core::ports::BUDGET_EXHAUSTED_CODE);
                exhausted += 1;
            }
            Err(other) => panic!("unexpected concurrent budget error: {other:?}"),
        }
    }
    assert_eq!(successes, 1, "only one concurrent attempt fits the quota");
    assert_eq!(exhausted, 7);
    assert_eq!(
        primary_calls.load(Ordering::Acquire),
        1,
        "rejected attempts must send zero upstream HTTP requests"
    );
    assert_eq!(
        fallback_calls.load(Ordering::Acquire),
        0,
        "budget rejection must not fail over to the fallback provider"
    );
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    assert_eq!(router.circuit_state("fallback"), Some(CircuitState::Closed));
    let snapshot = storage
        .window_snapshot(&BudgetWindowQuery {
            window_utc_day: day,
            daily_limit_tokens: 300,
        })
        .await
        .expect("window snapshot");
    assert_eq!(snapshot.settled_tokens, 240);
    assert_eq!(snapshot.settled_attempts, 1);
    assert_eq!(snapshot.reserved_attempts, 0);
    assert_eq!(snapshot.used_tokens, 240);

    drop(router);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }
    server.abort();
}

#[tokio::test]
async fn sqlite_budget_cross_midnight_settlement_writes_back_to_start_utc_day() {
    let start_unix = NaiveDate::from_ymd_opt(2026, 12, 21)
        .and_then(|date| date.and_hms_opt(23, 59, 59))
        .expect("start timestamp")
        .and_utc()
        .timestamp();
    let clock = Arc::new(VirtualClock::new(start_unix));
    let handler_clock = Arc::clone(&clock);
    let app = Router::new().route(
        "/chat/completions",
        post(move || {
            let clock = Arc::clone(&handler_clock);
            async move {
                // The response completes after UTC midnight; the window stays on the start day.
                clock.advance(5);
                sse_response(sse_usage(12, 5))
            }
        }),
    );
    let (base, server) = spawn_router(app).await;
    let tmp = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp.path()).await;
    let start_day = clock.utc_day();
    let router = build_budget_router(
        &storage,
        &[endpoint_cfg("primary", base, 10, 3, 2_000)],
        &["primary"],
        Arc::clone(&clock) as Arc<dyn TimeSource>,
        1_000,
        64,
    );
    let response = router
        .complete(&text_request())
        .await
        .expect("budgeted completion succeeds across midnight");
    assert_eq!(response.text, "ok");
    let next_day = clock.utc_day();
    assert_ne!(start_day, next_day);

    let start_snapshot = storage
        .window_snapshot(&BudgetWindowQuery {
            window_utc_day: start_day,
            daily_limit_tokens: 1_000,
        })
        .await
        .expect("start-day snapshot");
    assert_eq!(start_snapshot.settled_tokens, 17);
    assert_eq!(start_snapshot.settled_attempts, 1);
    let next_snapshot = storage
        .window_snapshot(&BudgetWindowQuery {
            window_utc_day: next_day,
            daily_limit_tokens: 1_000,
        })
        .await
        .expect("next-day snapshot");
    assert_eq!(next_snapshot.used_tokens, 0);
    assert_eq!(next_snapshot.settled_attempts, 0);
    assert_eq!(next_snapshot.reserved_attempts, 0);
    assert_eq!(next_snapshot.unsettled_attempts, 0);

    drop(router);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }
    server.abort();
}

#[tokio::test]
async fn sqlite_budget_reserved_attempt_survives_restart_and_keeps_blocking_quota() {
    let clock = Arc::new(VirtualClock::new(1_798_000_000));
    let day = clock.utc_day();
    let tmp = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp.path()).await;
    let reserve_request = BudgetReserveRequest {
        attempt_id: BudgetAttemptId::new("restart-reserved-10001"),
        window_utc_day: day.clone(),
        reserved_tokens: 300,
        daily_limit_tokens: 300,
        provider_id: "primary".to_owned(),
        model: "gpt-4o-mini".to_owned(),
        trace_id: None,
        now_unix: clock.unix_secs(),
    };
    let outcome = storage
        .reserve_attempt(&reserve_request)
        .await
        .expect("reserve attempt");
    assert!(matches!(outcome, BudgetReserveOutcome::Reserved { .. }));
    let owned = Arc::try_unwrap(storage).expect("unique storage lease");
    owned
        .checkpoint_and_close()
        .await
        .expect("close for restart");

    // Reopen the same v4 database: the unresolved `reserved` row must still consume quota.
    let reopened = open_storage(tmp.path()).await;
    let snapshot = reopened
        .window_snapshot(&BudgetWindowQuery {
            window_utc_day: day.clone(),
            daily_limit_tokens: 300,
        })
        .await
        .expect("reopened snapshot");
    assert_eq!(snapshot.reserved_attempts, 1);
    assert_eq!(snapshot.outstanding_tokens, 300);
    assert_eq!(snapshot.used_tokens, 300);

    let primary_calls = Arc::new(AtomicUsize::new(0));
    let primary_counter = Arc::clone(&primary_calls);
    let app = Router::new().route(
        "/chat/completions",
        post(move || {
            let counter = Arc::clone(&primary_counter);
            async move {
                counter.fetch_add(1, Ordering::AcqRel);
                sse_response(sse_usage(1, 1))
            }
        }),
    );
    let (base, server) = spawn_router(app).await;
    let router = build_budget_router(
        &reopened,
        &[endpoint_cfg("primary", base, 10, 3, 2_000)],
        &["primary"],
        clock as Arc<dyn TimeSource>,
        300,
        64,
    );
    let err = router
        .complete(&text_request())
        .await
        .expect_err("reserved row after restart still blocks new attempts");
    assert_eq!(
        err,
        SolenError::PolicyDenied {
            component: "providers",
            reason: solen_core::ports::BUDGET_EXHAUSTED_CODE
        }
    );
    assert_eq!(primary_calls.load(Ordering::Acquire), 0);
    assert_eq!(router.circuit_state("primary"), Some(CircuitState::Closed));
    let after = reopened
        .window_snapshot(&BudgetWindowQuery {
            window_utc_day: day,
            daily_limit_tokens: 300,
        })
        .await
        .expect("post-reject snapshot");
    assert_eq!(
        after.reserved_attempts, 1,
        "reserved row must not be auto-refunded"
    );
    assert_eq!(after.outstanding_tokens, 300);
    assert_eq!(after.settled_attempts, 0);

    drop(router);
    if let Ok(owned) = Arc::try_unwrap(reopened) {
        owned.checkpoint_and_close().await.expect("close reopened");
    }
    server.abort();
}

// ---------------------------------------------------------------------------
// solend composition-root budget wiring
// ---------------------------------------------------------------------------

fn server_config(data_dir: &Path, mock_addr: SocketAddr, budget: BudgetConfig) -> SolenConfig {
    let env = EnvOverrides {
        bind_host: Some("127.0.0.1".to_owned()),
        port: Some("0".to_owned()),
        data_dir: Some(data_dir.to_string_lossy().into_owned()),
        ..EnvOverrides::default()
    };
    SolenConfig {
        providers: vec![ProviderEndpointConfig {
            id: "mock-openai".to_owned(),
            kind: ProviderProtocol::OpenAiCompatible,
            base_url: format!("http://{mock_addr}/v1"),
            default_model: "mock-gpt".to_owned(),
            api_key_ref: None,
            priority: 10,
            supports_vision: false,
            breaker_failure_threshold: 3,
            breaker_cooldown_secs: 30,
            timeout_ms: 10_000,
        }],
        models: BTreeMap::from([(
            "default".to_owned(),
            vec![ModelRouteCandidate {
                provider_id: "mock-openai".to_owned(),
                model: None,
            }],
        )]),
        budget,
        ..SolenConfig::default()
    }
    .finalize(&env, PortPolicy::AllowEphemeral)
    .expect("finalized server config")
}

type RunningServer = (
    Arc<solen_engine::EngineRuntime>,
    SolenStorage,
    LocalChannel,
    CancellationToken,
    JoinHandle<Result<(), ServerError>>,
);

async fn start_server(config: &SolenConfig, clock: Arc<dyn TimeSource>) -> RunningServer {
    let server = prepare_server_with_storage_options(
        config,
        clock,
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(
                MasterKey::new(support::MASTER_KEY).expect("key"),
            ),
            ..StorageOpenOptions::default()
        },
    )
    .await
    .expect("prepare solend");
    let engine = server.engine().clone();
    let storage = server.storage().clone();
    let local = server.local_channel().clone();
    let shutdown = server.shutdown_token();
    let handle = tokio::spawn(async move { server.run().await });
    (Arc::new(engine), storage, local, shutdown, handle)
}

async fn stop_server(shutdown: CancellationToken, handle: JoinHandle<Result<(), ServerError>>) {
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("shutdown within 5s")
        .expect("join server")
        .expect("clean shutdown");
}

async fn send_local_turn(
    engine: &solen_engine::EngineRuntime,
    local: &LocalChannel,
    session: &str,
) -> TurnOutcome {
    engine
        .handle_message(
            local
                .build_inbound(session, "owner", "Owner", "hello", None)
                .expect("inbound"),
            None,
            None,
        )
        .await
        .expect("turn completes")
}

#[tokio::test]
async fn solend_wiring_enforces_budget_when_enabled_and_skips_ledger_when_disabled() {
    let clock = Arc::new(VirtualClock::new(1_798_000_000));

    // Enabled: daily limit 1 is below any reservation, so the wired guard rejects locally.
    let enabled_calls = Arc::new(AtomicUsize::new(0));
    let (enabled_addr, enabled_mock) = spawn_usage_llm(Arc::clone(&enabled_calls)).await;
    let tmp_enabled = TempDir::new().expect("tempdir");
    let old_day = support::seed_prunable_ledger(tmp_enabled.path(), clock.unix_secs()).await;
    let config = server_config(tmp_enabled.path(), enabled_addr, budget_config(1, 64));
    let (engine, storage, local, shutdown, handle) =
        start_server(&config, Arc::clone(&clock) as Arc<dyn TimeSource>).await;
    let outcome = send_local_turn(&engine, &local, "budget-enabled").await;
    assert!(
        matches!(outcome, TurnOutcome::RepliedSafeError { ref safe_message, .. }
            if safe_message.to_ascii_lowercase().contains("denied")),
        "budget rejection must surface a safe policy fallback, got {outcome:?}"
    );
    assert_eq!(
        enabled_calls.load(Ordering::Acquire),
        0,
        "solend provider wiring must reject before any upstream HTTP attempt"
    );
    let enabled_snapshot = storage
        .window_snapshot(&BudgetWindowQuery {
            window_utc_day: clock.utc_day(),
            daily_limit_tokens: 1,
        })
        .await
        .expect("budget-enabled snapshot");
    assert_eq!(enabled_snapshot.used_tokens, 0);
    assert_eq!(enabled_snapshot.reserved_attempts, 0);
    assert_eq!(enabled_snapshot.settled_attempts, 0);
    let pruned = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snapshot = storage
                .window_snapshot(&BudgetWindowQuery {
                    window_utc_day: old_day.clone(),
                    daily_limit_tokens: 1_000,
                })
                .await
                .expect("old-day snapshot");
            if snapshot.settled_attempts == 0 {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("budget pruner must sweep expired settled rows");
    assert_eq!(pruned.settled_tokens, 0);
    assert_eq!(pruned.unsettled_attempts, 1, "unresolved rows must be kept");
    assert_eq!(pruned.outstanding_tokens, 20);
    stop_server(shutdown, handle).await;
    enabled_mock.abort();

    // Disabled (default None): the same wiring succeeds and performs zero ledger writes.
    let disabled_calls = Arc::new(AtomicUsize::new(0));
    let (disabled_addr, disabled_mock) = spawn_usage_llm(Arc::clone(&disabled_calls)).await;
    let tmp_disabled = TempDir::new().expect("tempdir");
    let config = server_config(tmp_disabled.path(), disabled_addr, BudgetConfig::default());
    let (engine, storage, local, shutdown, handle) =
        start_server(&config, Arc::clone(&clock) as Arc<dyn TimeSource>).await;
    let outcome = send_local_turn(&engine, &local, "budget-disabled").await;
    assert!(matches!(
        outcome,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text == "ok"
    ));
    assert_eq!(disabled_calls.load(Ordering::Acquire), 1);
    let disabled_snapshot = storage
        .window_snapshot(&BudgetWindowQuery {
            window_utc_day: clock.utc_day(),
            daily_limit_tokens: 1_000_000,
        })
        .await
        .expect("budget-disabled snapshot");
    assert_eq!(
        disabled_snapshot.used_tokens, 0,
        "disabled budget must never touch the ledger"
    );
    assert_eq!(disabled_snapshot.settled_attempts, 0);
    stop_server(shutdown, handle).await;
    disabled_mock.abort();
}

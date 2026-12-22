//! Stage S2 R3/R4 real-`SQLite` end-to-end regressions for R2-3, R2-4, R2-6 and R3-3.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use axum::Router;
use axum::routing::post;
use solen_core::config::{BudgetConfig, ProviderEndpointConfig, ProviderProtocol};
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::{
    BUDGET_EXHAUSTED_CODE, BoxFuture, BudgetPruneRequest, BudgetReleaseOutcome,
    BudgetReleaseRequest, BudgetReserveOutcome, BudgetReserveRequest, BudgetSettleOutcome,
    BudgetSettleRequest, BudgetWindowQuery, BudgetWindowSnapshot, LlmProviderPort, LlmRequest,
    LlmResponse, LlmStreamEvent, LlmStreamSink, TokenBudgetPort, TurnBudgetTracker,
};
use solen_providers::ProviderRouter;
use solen_storage::SolenStorage;
use tempfile::TempDir;
use tokio::sync::Notify;

use crate::support::{
    VirtualClock, budget_config, open_storage, route_of, spawn_router, sse_response, sse_usage,
    text_request,
};

const GEMINI_TOTAL_USAGE_SSE: &str = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"x\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":9,\"candidatesTokenCount\":2,\"thoughtsTokenCount\":19,\"totalTokenCount\":30}}\n\n";
const GEMINI_STOP_THEN_DONE_SSE: &str = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"x\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":9,\"candidatesTokenCount\":2,\"thoughtsTokenCount\":19,\"totalTokenCount\":30}}\n\ndata: [DONE]\n\n";
const ANTHROPIC_FOREIGN_DONE_SSE: &str = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"partial \"}}\n\ndata: [DONE]\n\n";
const GEMINI_FOREIGN_DONE_SSE: &str = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"partial \"}]}}]}\n\ndata: [DONE]\n\n";

fn protocol_endpoint(
    id: &str,
    kind: ProviderProtocol,
    base_url: String,
    model: &str,
    priority: u16,
) -> ProviderEndpointConfig {
    ProviderEndpointConfig {
        id: id.to_owned(),
        kind,
        base_url,
        default_model: model.to_owned(),
        api_key_ref: None,
        priority,
        supports_vision: true,
        breaker_failure_threshold: 3,
        breaker_cooldown_secs: 10,
        timeout_ms: 5_000,
    }
}

fn budgeted_router(
    storage: &Arc<SolenStorage>,
    providers: &[ProviderEndpointConfig],
    route: &[&str],
    clock: &Arc<VirtualClock>,
    budget: BudgetConfig,
) -> ProviderRouter {
    ProviderRouter::from_config(
        providers,
        &route_of(route),
        None,
        Arc::clone(clock) as Arc<dyn TimeSource>,
    )
    .expect("build budgeted router")
    .with_base_backoff_ms(0)
    .with_budget_guard(Arc::clone(storage) as Arc<dyn TokenBudgetPort>, budget)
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
        .expect("budget window snapshot")
}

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

    fn done_count(&self) -> usize {
        self.events
            .lock()
            .expect("sink lock")
            .iter()
            .filter(|event| matches!(event, LlmStreamEvent::Done { .. }))
            .count()
    }
}

fn poll_once<F: Future>(future: &mut Pin<Box<F>>) -> Poll<F::Output> {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    future.as_mut().poll(&mut context)
}

// ---------------------------------------------------------------------------
// R2-3: Gemini authoritative totalTokenCount through real SQLite on both paths
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum BudgetPath {
    Complete,
    Stream,
}

impl BudgetPath {
    const fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Stream => "stream",
        }
    }

    const fn expected_done(self) -> usize {
        match self {
            Self::Complete => 0,
            Self::Stream => 1,
        }
    }

    async fn call(
        self,
        router: &ProviderRouter,
        request: &LlmRequest,
        sink: &EventSink,
    ) -> Result<LlmResponse, SolenError> {
        match self {
            Self::Complete => router.complete(request).await,
            Self::Stream => router.complete_stream(request, Some(sink), None).await,
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "assertion helper threads the router, ledger, clock, tracker, counter and request"
)]
async fn assert_gemini_budget_attempt_succeeds(
    path: BudgetPath,
    router: &ProviderRouter,
    storage: &SolenStorage,
    clock: &VirtualClock,
    tracker: &TurnBudgetTracker,
    calls: &AtomicUsize,
    request: &LlmRequest,
    expected: u64,
) {
    let sink = EventSink::default();
    let label = path.label();
    let response = path
        .call(router, request, &sink)
        .await
        .unwrap_or_else(|err| panic!("{label} attempt {expected} must succeed: {err:?}"));
    assert_eq!(response.text, "x");
    assert_eq!(response.usage.input_tokens, 9);
    assert_eq!(response.usage.output_tokens, 2);
    assert_eq!(
        sink.done_count(),
        path.expected_done(),
        "{label}: valid Gemini STOP emits exactly one Done on the streaming path"
    );
    let snapshot = budget_snapshot(storage, clock, 500).await;
    let expected_tokens = expected.checked_mul(30).expect("expected tokens fit");
    assert_eq!(snapshot.settled_tokens, expected_tokens, "{label}");
    assert_eq!(
        snapshot.settled_attempts, expected,
        "{label}: each attempt settles once"
    );
    assert_eq!(snapshot.reserved_attempts, 0, "{label}");
    assert_eq!(snapshot.unsettled_attempts, 0, "{label}");
    assert_eq!(snapshot.outstanding_tokens, 0, "{label}");
    assert_eq!(tracker.spent_tokens(), expected_tokens, "{label}");
    assert_eq!(
        calls.load(Ordering::Acquire),
        usize::try_from(expected).expect("expected fits usize"),
        "{label}: upstream call count"
    );
}

async fn assert_gemini_daily_budget_path(path: BudgetPath) {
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
    let clock = Arc::new(VirtualClock::new(1_798_000_000));
    let tmp = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp.path()).await;
    let router = budgeted_router(
        &storage,
        &[protocol_endpoint(
            "gemini-primary",
            ProviderProtocol::Gemini,
            base,
            "gemini-test",
            10,
        )],
        &["gemini-primary"],
        &clock,
        budget_config(500, 64),
    );
    let tracker = Arc::new(TurnBudgetTracker::new(None));
    let mut request = text_request();
    request.turn_budget = Some(Arc::clone(&tracker));
    let label = path.label();

    for expected in 1..=9_u64 {
        assert_gemini_budget_attempt_succeeds(
            path, &router, &storage, &clock, &tracker, &calls, &request, expected,
        )
        .await;
    }

    let sink = EventSink::default();
    let rejected = path
        .call(&router, &request, &sink)
        .await
        .expect_err("tenth attempt must be rejected before reaching upstream");
    assert_eq!(
        rejected,
        SolenError::PolicyDenied {
            component: "providers",
            reason: BUDGET_EXHAUSTED_CODE,
        },
        "{label}: tenth attempt rejection"
    );
    assert_eq!(calls.load(Ordering::Acquire), 9, "{label}: upstream total");
    assert_eq!(sink.done_count(), 0, "{label}: no Done for rejected stream");
    let after = budget_snapshot(&storage, &clock, 500).await;
    assert_eq!(
        after.settled_tokens, 270,
        "{label}: cumulative authoritative total"
    );
    assert_eq!(after.settled_attempts, 9, "{label}");
    assert_eq!(after.reserved_attempts, 0, "{label}");
    assert_eq!(after.unsettled_attempts, 0, "{label}");
    assert_eq!(after.outstanding_tokens, 0, "{label}");
    assert_eq!(tracker.spent_tokens(), 270, "{label}");

    drop(router);
    drop(server);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }
}

#[tokio::test]
async fn r2_3_real_sqlite_gemini_total_usage_blocks_tenth_attempt_complete() {
    assert_gemini_daily_budget_path(BudgetPath::Complete).await;
}

#[tokio::test]
async fn r2_3_real_sqlite_gemini_total_usage_blocks_tenth_attempt_stream() {
    assert_gemini_daily_budget_path(BudgetPath::Stream).await;
}

// ---------------------------------------------------------------------------
// R2-4: cancelled reservation against unwrapped real SQLite port
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r2_4_unwrapped_sqlite_cancel_after_reserved_row_releases_all_rounds() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let app = Router::new().route(
        "/chat/completions",
        post(move || {
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::AcqRel);
                sse_response(sse_usage(12, 5))
            }
        }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(1_798_000_050));
    let tmp = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp.path()).await;
    let mut budget = budget_config(300, 64);
    budget.per_turn_max_tokens = Some(300);
    let router = ProviderRouter::from_config(
        &[protocol_endpoint(
            "primary",
            ProviderProtocol::OpenAiCompatible,
            base,
            "gpt-4o-mini",
            10,
        )],
        &route_of(&["primary"]),
        None,
        Arc::clone(&clock) as Arc<dyn TimeSource>,
    )
    .expect("build router")
    .with_base_backoff_ms(0)
    .with_budget_guard(Arc::clone(&storage) as Arc<dyn TokenBudgetPort>, budget);
    let tracker = Arc::new(TurnBudgetTracker::new(Some(300)));
    let mut request = text_request();
    request.turn_budget = Some(Arc::clone(&tracker));

    for round in 0..8_usize {
        let mut future = Box::pin(router.complete(&request));
        assert!(
            matches!(poll_once(&mut future), Poll::Pending),
            "round {round}: complete must wait on the reservation receipt"
        );
        let reserved = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let snapshot = budget_snapshot(&storage, &clock, 300).await;
                if snapshot.reserved_attempts == 1 {
                    break snapshot;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("round reservation must commit in SQLite");
        assert_eq!(reserved.reserved_attempts, 1, "round {round}");
        assert_eq!(reserved.used_tokens, 300, "round {round}");
        assert_eq!(tracker.spent_tokens(), 300, "round {round}");
        // Drop as soon as the reserved row is independently visible and before re-polling.
        drop(future);
        assert_eq!(
            tracker.spent_tokens(),
            0,
            "round {round}: in-memory turn charge must be refunded on cancellation"
        );
        let released = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let snapshot = budget_snapshot(&storage, &clock, 300).await;
                if snapshot.reserved_attempts == 0 {
                    break snapshot;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("cancelled SQLite reservation must be released asynchronously");
        assert_eq!(released.reserved_attempts, 0, "round {round}");
        assert_eq!(released.used_tokens, 0, "round {round}");
        assert_eq!(released.settled_attempts, 0, "round {round}");
        assert_eq!(released.unsettled_attempts, 0, "round {round}");
        assert_eq!(tracker.spent_tokens(), 0, "round {round}");
        assert_eq!(calls.load(Ordering::Acquire), 0, "round {round}");
    }

    let response = router
        .complete(&request)
        .await
        .expect("released quota allows the follow-up request");
    assert_eq!(response.text, "ok");
    assert_eq!(calls.load(Ordering::Acquire), 1);
    let after = budget_snapshot(&storage, &clock, 300).await;
    assert_eq!(after.settled_tokens, 17);
    assert_eq!(after.settled_attempts, 1);
    assert_eq!(after.reserved_attempts, 0);
    assert_eq!(after.unsettled_attempts, 0);
    assert_eq!(tracker.spent_tokens(), 17);

    drop(router);
    drop(server);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }
}

// ---------------------------------------------------------------------------
// R3-3 (R4): queued receipt dropped off-runtime releases via the saved handle
// ---------------------------------------------------------------------------

/// Pass-through port over real `SQLite` that parks a successful reservation until released.
struct ParkAfterReservePort {
    inner: Arc<SolenStorage>,
    hold: AtomicBool,
    parked: Notify,
    release: Notify,
}

impl ParkAfterReservePort {
    fn new(inner: Arc<SolenStorage>) -> Self {
        Self {
            inner,
            hold: AtomicBool::new(false),
            parked: Notify::new(),
            release: Notify::new(),
        }
    }

    fn park(&self) {
        self.hold.store(true, Ordering::Release);
    }

    fn unpark(&self) {
        self.hold.store(false, Ordering::Release);
    }
}

impl TokenBudgetPort for ParkAfterReservePort {
    fn reserve_attempt<'a>(
        &'a self,
        request: &'a BudgetReserveRequest,
    ) -> BoxFuture<'a, Result<BudgetReserveOutcome, SolenError>> {
        Box::pin(async move {
            let outcome = self.inner.reserve_attempt(request).await;
            if self.hold.load(Ordering::Acquire)
                && matches!(outcome, Ok(BudgetReserveOutcome::Reserved { .. }))
            {
                self.parked.notify_one();
                self.release.notified().await;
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

struct WakeFlag {
    woken: AtomicBool,
    notify: Notify,
}

impl WakeFlag {
    fn new() -> Self {
        Self {
            woken: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn is_woken(&self) -> bool {
        self.woken.load(Ordering::Acquire)
    }
}

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.woken.store(true, Ordering::Release);
        self.notify.notify_one();
    }
}

async fn wait_for_wake(flag: &WakeFlag, message: &'static str) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !flag.is_woken() {
            flag.notify.notified().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{message}"));
}

fn drop_future_on_plain_thread<F: Send>(future: F) {
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                assert!(
                    tokio::runtime::Handle::try_current().is_err(),
                    "plain OS thread must not carry a Tokio runtime context"
                );
                drop(future);
            })
            .join()
            .expect("plain OS thread join");
    });
}

#[expect(
    clippy::too_many_arguments,
    reason = "round helper threads the path, router, request, sink, port, ledger, clock, tracker and counter"
)]
async fn cross_thread_cancel_round(
    path: BudgetPath,
    round: usize,
    router: &ProviderRouter,
    request: &LlmRequest,
    sink: &EventSink,
    port: &ParkAfterReservePort,
    storage: &SolenStorage,
    clock: &VirtualClock,
    tracker: &TurnBudgetTracker,
    calls: &AtomicUsize,
) {
    let label = path.label();
    let round_u64 = u64::try_from(round).expect("round fits u64");
    port.park();
    let flag = Arc::new(WakeFlag::new());
    let mut future = Box::pin(path.call(router, request, sink));
    {
        let waker = Waker::from(Arc::clone(&flag));
        let mut cx = Context::from_waker(&waker);
        assert!(
            future.as_mut().poll(&mut cx).is_pending(),
            "round {round} ({label}): outer future must wait for the reservation receipt"
        );
    }
    tokio::time::timeout(Duration::from_secs(2), port.parked.notified())
        .await
        .unwrap_or_else(|_| panic!("round {round} ({label}): reserve_attempt never parked"));
    let reserved = budget_snapshot(storage, clock, 300).await;
    assert_eq!(reserved.reserved_attempts, 1, "round {round} ({label})");
    assert_eq!(reserved.used_tokens, 300, "round {round} ({label})");
    assert_eq!(tracker.spent_tokens(), 300, "round {round} ({label})");

    port.unpark();
    port.release.notify_one();
    wait_for_wake(
        &flag,
        "outer future was not woken after the receipt was queued",
    )
    .await;
    let queued = budget_snapshot(storage, clock, 300).await;
    assert_eq!(
        queued.released_attempts, round_u64,
        "round {round} ({label}): queued receipt must not release before its future is dropped"
    );
    assert_eq!(queued.reserved_attempts, 1, "round {round} ({label})");

    drop_future_on_plain_thread(future);
    assert_eq!(
        tracker.spent_tokens(),
        0,
        "round {round} ({label}): dropping the future on a plain thread must refund the turn charge"
    );
    let released = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let snapshot = budget_snapshot(storage, clock, 300).await;
            if snapshot.reserved_attempts == 0 && snapshot.released_attempts > round_u64 {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!("round {round} ({label}): queued receipt was not released within 2s")
    });
    assert_eq!(released.reserved_attempts, 0, "round {round} ({label})");
    assert!(
        released.released_attempts >= 1,
        "round {round} ({label}): expected at least one released attempt"
    );
    assert_eq!(
        released.released_attempts,
        round_u64.checked_add(1).expect("released count fits"),
        "round {round} ({label})"
    );
    assert_eq!(released.used_tokens, 0, "round {round} ({label})");
    assert_eq!(released.settled_attempts, 0, "round {round} ({label})");
    assert_eq!(released.unsettled_attempts, 0, "round {round} ({label})");
    assert_eq!(tracker.spent_tokens(), 0, "round {round} ({label})");
    assert_eq!(
        calls.load(Ordering::Acquire),
        0,
        "round {round} ({label}): cancelled request must never reach upstream"
    );
}

#[tokio::test]
async fn r3_3_real_sqlite_queued_receipts_release_when_dropped_on_plain_threads() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let app = Router::new().route(
        "/chat/completions",
        post(move || {
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::AcqRel);
                sse_response(sse_usage(12, 5))
            }
        }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(1_798_000_200));
    let tmp = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp.path()).await;
    let port = Arc::new(ParkAfterReservePort::new(Arc::clone(&storage)));
    let mut budget = budget_config(300, 64);
    budget.per_turn_max_tokens = Some(300);
    let router = ProviderRouter::from_config(
        &[protocol_endpoint(
            "primary",
            ProviderProtocol::OpenAiCompatible,
            base,
            "gpt-4o-mini",
            10,
        )],
        &route_of(&["primary"]),
        None,
        Arc::clone(&clock) as Arc<dyn TimeSource>,
    )
    .expect("build router")
    .with_base_backoff_ms(0)
    .with_budget_guard(Arc::clone(&port) as Arc<dyn TokenBudgetPort>, budget);
    let tracker = Arc::new(TurnBudgetTracker::new(Some(300)));
    let mut request = text_request();
    request.turn_budget = Some(Arc::clone(&tracker));
    let sink = EventSink::default();

    for (round, path) in [
        BudgetPath::Complete,
        BudgetPath::Stream,
        BudgetPath::Complete,
        BudgetPath::Stream,
    ]
    .into_iter()
    .enumerate()
    {
        cross_thread_cancel_round(
            path, round, &router, &request, &sink, &port, &storage, &clock, &tracker, &calls,
        )
        .await;
    }

    let drained = budget_snapshot(&storage, &clock, 300).await;
    assert_eq!(drained.released_attempts, 4);
    assert_eq!(drained.reserved_attempts, 0);
    assert_eq!(drained.used_tokens, 0);
    assert_eq!(calls.load(Ordering::Acquire), 0);

    let response = router
        .complete(&request)
        .await
        .expect("released quota allows the follow-up request");
    assert_eq!(response.text, "ok");
    assert_eq!(calls.load(Ordering::Acquire), 1);
    let after = budget_snapshot(&storage, &clock, 300).await;
    assert_eq!(after.settled_tokens, 17);
    assert_eq!(after.settled_attempts, 1);
    assert_eq!(after.reserved_attempts, 0);
    assert_eq!(after.unsettled_attempts, 0);
    assert_eq!(after.used_tokens, 17);
    assert_eq!(after.released_attempts, 4);
    assert_eq!(tracker.spent_tokens(), 17);

    drop(router);
    drop(port);
    drop(server);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }
}

// ---------------------------------------------------------------------------
// R2-6: foreign `[DONE]` rejection and single Done with real SQLite ledger
// ---------------------------------------------------------------------------

async fn assert_foreign_done_rejected(kind: ProviderProtocol) {
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&fallback_calls);
    let (primary_path, primary_model, foreign_body) = match kind {
        ProviderProtocol::Anthropic => ("/v1/messages", "claude-test", ANTHROPIC_FOREIGN_DONE_SSE),
        ProviderProtocol::Gemini => (
            "/models/gemini-test:streamGenerateContent",
            "gemini-test",
            GEMINI_FOREIGN_DONE_SSE,
        ),
        ProviderProtocol::OpenAiCompatible => {
            unreachable!("foreign [DONE] probe covers Anthropic and Gemini protocols only")
        }
    };
    let app = Router::new()
        .route(
            primary_path,
            post(move || async move { sse_response(foreign_body) }),
        )
        .route(
            "/fallback/chat/completions",
            post(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::AcqRel);
                    sse_response(sse_usage(9, 4))
                }
            }),
        );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(1_798_000_100));
    let tmp = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp.path()).await;
    let router = budgeted_router(
        &storage,
        &[
            protocol_endpoint("primary", kind, base.clone(), primary_model, 10),
            protocol_endpoint(
                "fallback",
                ProviderProtocol::OpenAiCompatible,
                format!("{base}/fallback"),
                "gpt-4o-mini",
                20,
            ),
        ],
        &["primary", "fallback"],
        &clock,
        budget_config(1_000, 64),
    );
    let sink = EventSink::default();
    let err = router
        .complete_stream(&text_request(), Some(&sink), None)
        .await
        .expect_err("foreign [DONE] must be rejected as truncation");
    assert!(
        matches!(
            &err,
            SolenError::Transient {
                component: "llm_provider",
                ..
            }
        ),
        "{kind:?}: unexpected error: {err:?}"
    );
    assert_eq!(err.kind(), ErrorKind::Transient);
    assert_eq!(
        sink.done_count(),
        0,
        "{kind:?}: foreign [DONE] must not emit Done"
    );
    assert_eq!(sink.text_deltas(), vec!["partial ".to_owned()]);
    assert_eq!(
        fallback_calls.load(Ordering::Acquire),
        0,
        "{kind:?}: visible delta must block fallback splicing"
    );
    let snapshot = budget_snapshot(&storage, &clock, 1_000).await;
    assert_eq!(snapshot.unsettled_attempts, 1, "{kind:?}");
    assert_eq!(snapshot.settled_attempts, 0, "{kind:?}");
    assert_eq!(snapshot.reserved_attempts, 0, "{kind:?}");
    assert!(snapshot.outstanding_tokens > 0, "{kind:?}");

    drop(router);
    drop(server);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }
}

#[tokio::test]
async fn r2_6_real_sqlite_anthropic_foreign_done_is_transient_and_unresolved() {
    assert_foreign_done_rejected(ProviderProtocol::Anthropic).await;
}

#[tokio::test]
async fn r2_6_real_sqlite_gemini_foreign_done_is_transient_and_unresolved() {
    assert_foreign_done_rejected(ProviderProtocol::Gemini).await;
}

#[tokio::test]
async fn r2_6_real_sqlite_gemini_stop_then_done_emits_single_done() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let app = Router::new().route(
        "/models/gemini-test:streamGenerateContent",
        post(move || {
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::AcqRel);
                sse_response(GEMINI_STOP_THEN_DONE_SSE)
            }
        }),
    );
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(1_798_000_150));
    let tmp = TempDir::new().expect("tempdir");
    let storage = open_storage(tmp.path()).await;
    let router = budgeted_router(
        &storage,
        &[protocol_endpoint(
            "gemini-primary",
            ProviderProtocol::Gemini,
            base,
            "gemini-test",
            10,
        )],
        &["gemini-primary"],
        &clock,
        budget_config(1_000, 64),
    );
    let sink = EventSink::default();
    let response = router
        .complete_stream(&text_request(), Some(&sink), None)
        .await
        .expect("valid Gemini STOP followed by [DONE] must succeed");
    assert_eq!(response.text, "x");
    assert_eq!(response.usage.input_tokens, 9);
    assert_eq!(response.usage.output_tokens, 2);
    assert_eq!(sink.text_deltas(), vec!["x".to_owned()]);
    assert_eq!(
        sink.done_count(),
        1,
        "valid Gemini STOP + trailing [DONE] must emit Done exactly once"
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);
    let snapshot = budget_snapshot(&storage, &clock, 1_000).await;
    assert_eq!(snapshot.settled_tokens, 30);
    assert_eq!(snapshot.settled_attempts, 1);
    assert_eq!(snapshot.unsettled_attempts, 0);
    assert_eq!(snapshot.reserved_attempts, 0);
    assert_eq!(snapshot.outstanding_tokens, 0);

    drop(router);
    drop(server);
    if let Ok(owned) = Arc::try_unwrap(storage) {
        owned.checkpoint_and_close().await.expect("close storage");
    }
}

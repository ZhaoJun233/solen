//! Stage S2 R4 regression tests covering R3-3: cross-thread drops of queued reservations.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use axum::Router;
use axum::extract::State;
use axum::response::Response;
use axum::routing::post;
use solen_core::config::{BudgetConfig, ProviderEndpointConfig};
use solen_core::error::SolenError;
use solen_core::ports::{
    BoxFuture, BudgetAttemptStatus, BudgetPruneRequest, BudgetReleaseOutcome, BudgetReleaseRequest,
    BudgetReserveOutcome, BudgetReserveRequest, BudgetSettleOutcome, BudgetSettleRequest,
    BudgetWindowQuery, BudgetWindowSnapshot, LlmProviderPort, LlmRequest, TokenBudgetPort,
    TurnBudgetTracker,
};
use tokio::sync::Notify;

use crate::ProviderRouter;
use crate::budget_test_support::{
    FakeBudget, FakeMode, RecordingSink, SSE_OK_USAGE, VirtualClock, budget_config, endpoint_cfg,
    route_of, spawn_router, sse_response, text_request,
};

/// Reservation port that parks after a successful reserve outcome until the test releases it.
struct ParkAfterReserveBudget {
    inner: Arc<FakeBudget>,
    hold: AtomicBool,
    parked: Notify,
    release: Notify,
}

impl ParkAfterReserveBudget {
    fn new(inner: Arc<FakeBudget>) -> Self {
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

impl TokenBudgetPort for ParkAfterReserveBudget {
    fn reserve_attempt<'a>(
        &'a self,
        request: &'a BudgetReserveRequest,
    ) -> BoxFuture<'a, Result<BudgetReserveOutcome, SolenError>> {
        Box::pin(async move {
            let outcome = self.inner.reserve_attempt(request).await;
            if self.hold.load(Ordering::Acquire) && outcome.is_ok() {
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

/// Waker that only records and notifies when a queued receipt becomes ready.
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

async fn wait_woken(flag: &WakeFlag, message: &'static str) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !flag.is_woken() {
            flag.notify.notified().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{message}"));
}

/// Moves a suspended future to a plain OS thread without Tokio context and drops it there.
fn drop_on_plain_thread<F: Send>(future: F) {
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

#[derive(Clone, Copy)]
enum CallMode {
    Complete,
    Stream,
}

#[expect(
    clippy::too_many_arguments,
    reason = "round helper needs the router, request, sink, port, ledger, tracker and call counter"
)]
async fn cancel_queued_round(
    router: &ProviderRouter,
    request: &LlmRequest,
    sink: &RecordingSink,
    port: &ParkAfterReserveBudget,
    fake: &FakeBudget,
    tracker: &TurnBudgetTracker,
    calls: &AtomicUsize,
    round: usize,
    mode: CallMode,
) -> String {
    port.park();
    let flag = Arc::new(WakeFlag::new());
    let mut future = match mode {
        CallMode::Complete => router.complete(request),
        CallMode::Stream => router.complete_stream(request, Some(sink), None),
    };
    {
        let waker = Waker::from(Arc::clone(&flag));
        let mut cx = Context::from_waker(&waker);
        assert!(
            future.as_mut().poll(&mut cx).is_pending(),
            "round {round}: outer future must wait for the reservation receipt"
        );
    }
    tokio::time::timeout(Duration::from_secs(2), port.parked.notified())
        .await
        .unwrap_or_else(|_| panic!("round {round}: reserve_attempt never parked"));
    let reserve = fake.reserves().last().cloned().expect("reserve logged");
    let attempt_id = reserve.attempt_id.as_str().to_owned();
    let reserved_tokens = reserve.reserved_tokens;
    assert_eq!(
        fake.row_status(&attempt_id),
        Some(BudgetAttemptStatus::Reserved)
    );
    assert_eq!(fake.used_tokens(), reserved_tokens);
    assert_eq!(tracker.spent_tokens(), reserved_tokens);

    port.unpark();
    port.release.notify_one();
    wait_woken(
        &flag,
        "outer future was not woken after the receipt was queued",
    )
    .await;
    assert_eq!(
        fake.releases().len(),
        round,
        "queued receipt must not release before its future is dropped"
    );

    drop_on_plain_thread(future);

    tokio::time::timeout(Duration::from_secs(2), async {
        while fake.releases().len() < round.saturating_add(1) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("round {round}: queued receipt was not released"));
    assert_eq!(
        fake.row_status(&attempt_id),
        Some(BudgetAttemptStatus::Released)
    );
    assert_eq!(tracker.spent_tokens(), 0);
    assert_eq!(fake.used_tokens(), 0);
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert!(fake.settles().is_empty());
    attempt_id
}

#[tokio::test]
async fn r3_3_queued_reservation_receipt_releases_from_plain_thread() {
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
    let clock = Arc::new(VirtualClock::new(360_000));
    let fake = Arc::new(FakeBudget::new());
    fake.set_mode(FakeMode::EnforceCumulative);
    let port_impl = Arc::new(ParkAfterReserveBudget::new(Arc::clone(&fake)));
    let port = Arc::clone(&port_impl) as Arc<dyn TokenBudgetPort>;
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
    let sink = RecordingSink::default();
    let mut attempt_ids: Vec<String> = Vec::new();

    for (round, mode) in [
        CallMode::Complete,
        CallMode::Stream,
        CallMode::Complete,
        CallMode::Stream,
    ]
    .into_iter()
    .enumerate()
    {
        let attempt_id = cancel_queued_round(
            &router, &request, &sink, &port_impl, &fake, &tracker, &calls, round, mode,
        )
        .await;
        attempt_ids.push(attempt_id);
    }

    assert_eq!(fake.releases().len(), 4);
    assert_eq!(fake.reserves().len(), 4);
    assert!(
        attempt_ids
            .iter()
            .all(|id| fake.row_status(id.as_str()) == Some(BudgetAttemptStatus::Released))
    );

    let response = router
        .complete(&request)
        .await
        .expect("follow-up request succeeds after cross-thread releases");
    assert_eq!(response.text, "ok");
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(tracker.spent_tokens(), 17);
    assert_eq!(fake.used_tokens(), 17);
    assert_eq!(fake.releases().len(), 4);
    assert_eq!(fake.settles().len(), 1);
    server.abort();
}

#[tokio::test]
async fn r3_3_already_recorded_collision_dropped_on_plain_thread_never_releases() {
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
    let clock = Arc::new(VirtualClock::new(365_000));
    let fake = Arc::new(FakeBudget::new());
    fake.set_mode(FakeMode::AlreadyRecorded);
    let port_impl = Arc::new(ParkAfterReserveBudget::new(Arc::clone(&fake)));
    let port = Arc::clone(&port_impl) as Arc<dyn TokenBudgetPort>;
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

    port_impl.park();
    let flag = Arc::new(WakeFlag::new());
    let mut future = router.complete(&request);
    {
        let waker = Waker::from(Arc::clone(&flag));
        let mut cx = Context::from_waker(&waker);
        assert!(future.as_mut().poll(&mut cx).is_pending());
    }
    tokio::time::timeout(Duration::from_secs(2), port_impl.parked.notified())
        .await
        .expect("reserve_attempt never parked");
    assert_eq!(fake.reserves().len(), 1);

    port_impl.unpark();
    port_impl.release.notify_one();
    wait_woken(&flag, "outer future was not woken after collision outcome").await;

    drop_on_plain_thread(future);
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(
        fake.releases().is_empty(),
        "AlreadyRecorded must never trigger release"
    );
    assert!(fake.settles().is_empty());
    assert_eq!(fake.reserves().len(), 1);
    assert_eq!(fake.used_tokens(), 0);
    assert_eq!(tracker.spent_tokens(), 0);
    assert_eq!(calls.load(Ordering::Acquire), 0);
    server.abort();
}

struct DispatchHold {
    calls: AtomicUsize,
    release: Notify,
}

async fn hold_dispatch_handler(State(state): State<Arc<DispatchHold>>) -> Response {
    state.calls.fetch_add(1, Ordering::AcqRel);
    state.release.notified().await;
    sse_response(SSE_OK_USAGE)
}

#[tokio::test]
async fn r3_3_pending_settlement_dropped_on_plain_thread_settles_unresolved() {
    let state = Arc::new(DispatchHold {
        calls: AtomicUsize::new(0),
        release: Notify::new(),
    });
    let app = Router::new()
        .route("/chat/completions", post(hold_dispatch_handler))
        .with_state(Arc::clone(&state));
    let (base, server) = spawn_router(app).await;
    let clock = Arc::new(VirtualClock::new(370_000));
    let fake = Arc::new(FakeBudget::new());
    fake.set_mode(FakeMode::EnforceCumulative);
    let router = router_with_port(
        &[endpoint_cfg("primary", base, 10, 3, 5_000)],
        &["primary"],
        &clock,
        fake_port(&fake),
        budget_config(1_000, Some(64), Some(1_000)),
    );
    let tracker = Arc::new(TurnBudgetTracker::new(Some(1_000)));
    let mut request = text_request(None);
    request.turn_budget = Some(Arc::clone(&tracker));

    let flag = Arc::new(WakeFlag::new());
    let waker = Waker::from(Arc::clone(&flag));
    let mut future = router.complete(&request);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            {
                let mut cx = Context::from_waker(&waker);
                assert!(
                    future.as_mut().poll(&mut cx).is_pending(),
                    "request must stay suspended on the held upstream response"
                );
            }
            if state.calls.load(Ordering::Acquire) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("request never reached the mock upstream");

    let reserve = fake.reserves().first().cloned().expect("reserve logged");
    let attempt_id = reserve.attempt_id.as_str().to_owned();
    let reserved_tokens = reserve.reserved_tokens;
    assert_eq!(
        fake.row_status(&attempt_id),
        Some(BudgetAttemptStatus::Reserved)
    );
    assert_eq!(tracker.spent_tokens(), reserved_tokens);

    drop_on_plain_thread(future);

    tokio::time::timeout(Duration::from_secs(2), async {
        while fake.settles().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dropped dispatched attempt must settle unresolved via the saved runtime handle");
    let settles = fake.settles();
    assert_eq!(settles.len(), 1);
    assert_eq!(settles.first().expect("settle").actual_tokens, None);
    assert_eq!(
        fake.row_status(&attempt_id),
        Some(BudgetAttemptStatus::Unsettled)
    );
    assert!(fake.releases().is_empty());
    assert_eq!(fake.used_tokens(), reserved_tokens);
    assert_eq!(tracker.spent_tokens(), reserved_tokens);
    state.release.notify_one();
    server.abort();
}

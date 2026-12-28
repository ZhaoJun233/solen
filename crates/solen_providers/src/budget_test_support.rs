//! Shared synthetic fixtures for D2-A / M9 budget tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aster_forge_utils::time::TimeSource;
use axum::Router;
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use solen_core::config::{
    BudgetConfig, ModelRouteCandidate, ProviderEndpointConfig, ProviderProtocol,
};
use solen_core::content::{BoundedImage, ContentBlock};
use solen_core::error::SolenError;
use solen_core::ports::{BoxFuture, LlmMessage, LlmRequest, LlmStreamEvent, LlmStreamSink};
use solen_core::ports::{
    BudgetAttemptStatus, BudgetMetricsPort, BudgetPruneRequest, BudgetReleaseOutcome,
    BudgetReleaseRequest, BudgetReserveOutcome, BudgetReserveRequest, BudgetSettleOutcome,
    BudgetSettleRequest, BudgetWindowQuery, BudgetWindowSnapshot, TokenBudgetPort,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::ProviderRouter;

pub(crate) const SSE_OK_USAGE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":5}}\n\ndata: [DONE]\n\n";
pub(crate) const SSE_NO_USAGE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"no-usage\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";

#[derive(Debug)]
pub(crate) struct VirtualClock {
    unix_secs: AtomicI64,
    elapsed_secs: AtomicU64,
}

impl VirtualClock {
    pub(crate) fn new(unix_secs: i64) -> Self {
        Self {
            unix_secs: AtomicI64::new(unix_secs),
            elapsed_secs: AtomicU64::new(0),
        }
    }

    pub(crate) fn advance(&self, delta_secs: i64) {
        self.elapsed_secs.fetch_add(
            u64::try_from(delta_secs).expect("nonnegative advance"),
            Ordering::AcqRel,
        );
        self.unix_secs.fetch_add(delta_secs, Ordering::AcqRel);
    }
}

impl solen_core::ports::MonotonicClock for VirtualClock {
    fn now_monotonic(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.elapsed_secs.load(Ordering::Acquire))
    }
}

impl TimeSource for VirtualClock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(self.unix_secs.load(Ordering::Acquire), 0)
            .expect("valid unix timestamp")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FakeMode {
    Reserve,
    Exhausted,
    StorageFault,
    AlreadyRecorded,
    EnforceDaily,
    EnforceCumulative,
}

#[derive(Default)]
struct BudgetLog {
    reserves: Vec<BudgetReserveRequest>,
    settles: Vec<BudgetSettleRequest>,
    releases: Vec<BudgetReleaseRequest>,
}

struct Row {
    status: BudgetAttemptStatus,
    reserved_tokens: u64,
    actual_tokens: Option<u64>,
    window_utc_day: String,
}

pub(crate) struct FakeBudget {
    mode: Mutex<FakeMode>,
    log: Mutex<BudgetLog>,
    cancel_on_reserve: Mutex<Option<CancellationToken>>,
    rows: Mutex<BTreeMap<String, Row>>,
    settle_unresolved_fault: AtomicBool,
    settle_some_fault: AtomicBool,
    release_fault: AtomicBool,
}

impl FakeBudget {
    pub(crate) fn new() -> Self {
        Self {
            mode: Mutex::new(FakeMode::Reserve),
            log: Mutex::new(BudgetLog::default()),
            cancel_on_reserve: Mutex::new(None),
            rows: Mutex::new(BTreeMap::new()),
            settle_unresolved_fault: AtomicBool::new(false),
            settle_some_fault: AtomicBool::new(false),
            release_fault: AtomicBool::new(false),
        }
    }

    pub(crate) fn set_mode(&self, mode: FakeMode) {
        *self.mode.lock().expect("mode lock") = mode;
    }

    pub(crate) fn arm_cancel_on_reserve(&self, token: CancellationToken) {
        *self.cancel_on_reserve.lock().expect("cancel lock") = Some(token);
    }

    pub(crate) fn arm_settle_unresolved_fault(&self) {
        self.settle_unresolved_fault.store(true, Ordering::Release);
    }

    pub(crate) fn arm_settle_some_fault(&self) {
        self.settle_some_fault.store(true, Ordering::Release);
    }

    pub(crate) fn arm_release_fault(&self) {
        self.release_fault.store(true, Ordering::Release);
    }

    pub(crate) fn row_status(&self, attempt_id: &str) -> Option<BudgetAttemptStatus> {
        self.rows
            .lock()
            .expect("rows lock")
            .get(attempt_id)
            .map(|row| row.status)
    }

    pub(crate) fn reserves(&self) -> Vec<BudgetReserveRequest> {
        self.log.lock().expect("log lock").reserves.clone()
    }

    pub(crate) fn settles(&self) -> Vec<BudgetSettleRequest> {
        self.log.lock().expect("log lock").settles.clone()
    }

    pub(crate) fn releases(&self) -> Vec<BudgetReleaseRequest> {
        self.log.lock().expect("log lock").releases.clone()
    }

    /// Tokens currently counted in the window: settled actuals plus full reserved/unsettled rows.
    pub(crate) fn used_tokens(&self) -> u64 {
        row_used_tokens(&self.rows.lock().expect("rows lock"))
    }
}

fn row_used_tokens(rows: &BTreeMap<String, Row>) -> u64 {
    rows.values().fold(0_u64, |used, row| {
        used.saturating_add(match row.status {
            BudgetAttemptStatus::Reserved | BudgetAttemptStatus::Unsettled => row.reserved_tokens,
            BudgetAttemptStatus::Settled => row.actual_tokens.unwrap_or(row.reserved_tokens),
            BudgetAttemptStatus::Released => 0,
        })
    })
}

fn window_snapshot(day: &str, limit: u64, used: u64) -> BudgetWindowSnapshot {
    BudgetWindowSnapshot {
        window_utc_day: day.to_owned(),
        daily_limit_tokens: limit,
        settled_tokens: used,
        outstanding_tokens: 0,
        reserved_tokens: 0,
        unresolved_tokens: 0,
        used_tokens: used,
        remaining_tokens: limit.saturating_sub(used),
        reserved_attempts: 0,
        settled_attempts: 0,
        released_attempts: 0,
        unsettled_attempts: 0,
    }
}

impl TokenBudgetPort for FakeBudget {
    fn reserve_attempt<'a>(
        &'a self,
        request: &'a BudgetReserveRequest,
    ) -> BoxFuture<'a, Result<BudgetReserveOutcome, SolenError>> {
        Box::pin(async move {
            self.log
                .lock()
                .expect("log lock")
                .reserves
                .push(request.clone());
            let cancel_on_reserve = self.cancel_on_reserve.lock().expect("cancel lock").take();
            if let Some(token) = cancel_on_reserve {
                token.cancel();
            }
            let mode = *self.mode.lock().expect("mode lock");
            match mode {
                FakeMode::EnforceDaily if request.reserved_tokens > request.daily_limit_tokens => {
                    Ok(BudgetReserveOutcome::Exhausted {
                        attempt_id: request.attempt_id.clone(),
                        requested_tokens: request.reserved_tokens,
                        window: window_snapshot(
                            &request.window_utc_day,
                            request.daily_limit_tokens,
                            request.daily_limit_tokens,
                        ),
                    })
                }
                FakeMode::Reserve | FakeMode::EnforceDaily => {
                    self.rows.lock().expect("rows lock").insert(
                        request.attempt_id.as_str().to_owned(),
                        Row {
                            status: BudgetAttemptStatus::Reserved,
                            reserved_tokens: request.reserved_tokens,
                            actual_tokens: None,
                            window_utc_day: request.window_utc_day.clone(),
                        },
                    );
                    Ok(BudgetReserveOutcome::Reserved {
                        attempt_id: request.attempt_id.clone(),
                        reserved_tokens: request.reserved_tokens,
                        window: window_snapshot(
                            &request.window_utc_day,
                            request.daily_limit_tokens,
                            request.reserved_tokens,
                        ),
                    })
                }
                FakeMode::Exhausted => Ok(BudgetReserveOutcome::Exhausted {
                    attempt_id: request.attempt_id.clone(),
                    requested_tokens: request.reserved_tokens,
                    window: window_snapshot(
                        &request.window_utc_day,
                        request.daily_limit_tokens,
                        request.daily_limit_tokens,
                    ),
                }),
                FakeMode::AlreadyRecorded => Ok(BudgetReserveOutcome::AlreadyRecorded {
                    attempt_id: request.attempt_id.clone(),
                    status: BudgetAttemptStatus::Settled,
                    reserved_tokens: request.reserved_tokens,
                }),
                FakeMode::StorageFault => Err(SolenError::Internal {
                    component: "budget",
                    detail: "synthetic ledger fault".to_owned(),
                }),
                FakeMode::EnforceCumulative => {
                    let mut rows = self.rows.lock().expect("rows lock");
                    let used = row_used_tokens(&rows);
                    if used.saturating_add(request.reserved_tokens) > request.daily_limit_tokens {
                        Ok(BudgetReserveOutcome::Exhausted {
                            attempt_id: request.attempt_id.clone(),
                            requested_tokens: request.reserved_tokens,
                            window: window_snapshot(
                                &request.window_utc_day,
                                request.daily_limit_tokens,
                                used,
                            ),
                        })
                    } else {
                        rows.insert(
                            request.attempt_id.as_str().to_owned(),
                            Row {
                                status: BudgetAttemptStatus::Reserved,
                                reserved_tokens: request.reserved_tokens,
                                actual_tokens: None,
                                window_utc_day: request.window_utc_day.clone(),
                            },
                        );
                        Ok(BudgetReserveOutcome::Reserved {
                            attempt_id: request.attempt_id.clone(),
                            reserved_tokens: request.reserved_tokens,
                            window: window_snapshot(
                                &request.window_utc_day,
                                request.daily_limit_tokens,
                                used.saturating_add(request.reserved_tokens),
                            ),
                        })
                    }
                }
            }
        })
    }

    fn settle_attempt<'a>(
        &'a self,
        request: &'a BudgetSettleRequest,
    ) -> BoxFuture<'a, Result<BudgetSettleOutcome, SolenError>> {
        Box::pin(async move {
            self.log
                .lock()
                .expect("log lock")
                .settles
                .push(request.clone());
            if request.actual_tokens.is_none()
                && self.settle_unresolved_fault.load(Ordering::Acquire)
            {
                return Err(SolenError::Internal {
                    component: "budget",
                    detail: "synthetic unresolved settle fault".to_owned(),
                });
            }
            if request.actual_tokens.is_some() && self.settle_some_fault.load(Ordering::Acquire) {
                return Err(SolenError::Internal {
                    component: "budget",
                    detail: "synthetic settle fault".to_owned(),
                });
            }
            let mut rows = self.rows.lock().expect("rows lock");
            let Some(row) = rows.get_mut(request.attempt_id.as_str()) else {
                return Ok(BudgetSettleOutcome::NotFound {
                    attempt_id: request.attempt_id.clone(),
                });
            };
            let day = row.window_utc_day.clone();
            let reserved = row.reserved_tokens;
            let existing_actual = row.actual_tokens;
            match row.status {
                BudgetAttemptStatus::Reserved => {
                    if let Some(actual) = request.actual_tokens {
                        row.status = BudgetAttemptStatus::Settled;
                        row.actual_tokens = Some(actual);
                        Ok(BudgetSettleOutcome::Settled {
                            attempt_id: request.attempt_id.clone(),
                            actual_tokens: actual,
                            window: window_snapshot(&day, 1_000, actual),
                        })
                    } else {
                        row.status = BudgetAttemptStatus::Unsettled;
                        Ok(BudgetSettleOutcome::Unsettled {
                            attempt_id: request.attempt_id.clone(),
                            reserved_tokens: reserved,
                            window: window_snapshot(&day, 1_000, reserved),
                        })
                    }
                }
                BudgetAttemptStatus::Settled
                | BudgetAttemptStatus::Released
                | BudgetAttemptStatus::Unsettled => Ok(BudgetSettleOutcome::AlreadyRecorded {
                    attempt_id: request.attempt_id.clone(),
                    status: row.status,
                    actual_tokens: existing_actual,
                }),
            }
        })
    }

    fn release_attempt<'a>(
        &'a self,
        request: &'a BudgetReleaseRequest,
    ) -> BoxFuture<'a, Result<BudgetReleaseOutcome, SolenError>> {
        Box::pin(async move {
            self.log
                .lock()
                .expect("log lock")
                .releases
                .push(request.clone());
            if self.release_fault.load(Ordering::Acquire) {
                return Err(SolenError::Internal {
                    component: "budget",
                    detail: "synthetic release fault".to_owned(),
                });
            }
            let mut rows = self.rows.lock().expect("rows lock");
            match rows.get_mut(request.attempt_id.as_str()) {
                Some(row) if row.status == BudgetAttemptStatus::Reserved => {
                    row.status = BudgetAttemptStatus::Released;
                    Ok(BudgetReleaseOutcome::Released {
                        attempt_id: request.attempt_id.clone(),
                    })
                }
                Some(row) => Ok(BudgetReleaseOutcome::AlreadyRecorded {
                    attempt_id: request.attempt_id.clone(),
                    status: row.status,
                }),
                None => Ok(BudgetReleaseOutcome::NotFound {
                    attempt_id: request.attempt_id.clone(),
                }),
            }
        })
    }

    fn window_snapshot<'a>(
        &'a self,
        query: &'a BudgetWindowQuery,
    ) -> BoxFuture<'a, Result<BudgetWindowSnapshot, SolenError>> {
        Box::pin(async move {
            Ok(window_snapshot(
                &query.window_utc_day,
                query.daily_limit_tokens,
                0,
            ))
        })
    }

    fn prune_expired<'a>(
        &'a self,
        _request: &'a BudgetPruneRequest,
    ) -> BoxFuture<'a, Result<u64, SolenError>> {
        Box::pin(async { Ok(0) })
    }
}

pub(crate) async fn spawn_router(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock listener");
    let addr = listener.local_addr().expect("mock addr");
    let handle = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (format!("http://{addr}"), handle)
}

pub(crate) fn sse_response(body: &'static str) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(axum::body::Body::from(body))
        .expect("sse response")
}

pub(crate) fn endpoint_cfg(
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

pub(crate) fn route_of(ids: &[&str]) -> BTreeMap<String, Vec<ModelRouteCandidate>> {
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

pub(crate) fn text_request(max_output_tokens: Option<u32>) -> LlmRequest {
    LlmRequest {
        model_alias: "default".to_owned(),
        messages: vec![LlmMessage::new(
            "user",
            vec![ContentBlock::Text {
                text: "hi".to_owned(),
            }],
        )],
        tools: Vec::new(),
        max_output_tokens,
        turn_budget: None,
    }
}

pub(crate) fn image_request() -> LlmRequest {
    let image = BoundedImage::new("image/png", vec![137, 80, 78, 71]).expect("synthetic png");
    LlmRequest {
        model_alias: "default".to_owned(),
        messages: vec![LlmMessage::new(
            "user",
            vec![
                ContentBlock::Text {
                    text: "describe".to_owned(),
                },
                ContentBlock::Image { image },
            ],
        )],
        tools: Vec::new(),
        max_output_tokens: Some(64),
        turn_budget: None,
    }
}

pub(crate) fn budget_config(
    daily: u64,
    per_call: Option<u32>,
    per_turn: Option<u64>,
) -> BudgetConfig {
    BudgetConfig {
        daily_token_budget: Some(daily),
        per_call_max_output_tokens: per_call,
        per_turn_max_tokens: per_turn,
        ledger_retention_days: 30,
    }
}

pub(crate) fn build_router(
    providers: &[ProviderEndpointConfig],
    route: &[&str],
    clock: &Arc<VirtualClock>,
    fake: &Arc<FakeBudget>,
    config: BudgetConfig,
) -> ProviderRouter {
    let port: Arc<dyn TokenBudgetPort> = Arc::clone(fake) as Arc<dyn TokenBudgetPort>;
    ProviderRouter::from_config_with_clock(
        providers,
        &route_of(route),
        None,
        Arc::clone(clock) as Arc<dyn TimeSource>,
        clock.clone(),
    )
    .expect("build router")
    .with_base_backoff_ms(0)
    .with_budget_guard(port, config)
}

#[derive(Default)]
pub(crate) struct RecordingSink {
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
    pub(crate) fn text_deltas(&self) -> Vec<String> {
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

    pub(crate) fn done_count(&self) -> usize {
        self.events
            .lock()
            .expect("sink lock")
            .iter()
            .filter(|event| matches!(event, LlmStreamEvent::Done { .. }))
            .count()
    }
}

#[derive(Default)]
pub(crate) struct RecordingBudgetMetrics {
    reasons: Mutex<Vec<&'static str>>,
}

impl RecordingBudgetMetrics {
    pub(crate) fn reasons(&self) -> Vec<&'static str> {
        self.reasons.lock().expect("metrics lock").clone()
    }
}

impl BudgetMetricsPort for RecordingBudgetMetrics {
    fn record_budget_rejection(&self, reason: &'static str) {
        self.reasons.lock().expect("metrics lock").push(reason);
    }
}

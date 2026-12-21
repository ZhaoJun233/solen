//! Shared synthetic fixtures for T4 resilience and budget integration tests.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::{SystemClock, TimeSource};
use axum::Router;
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use solen_core::config::{
    BudgetConfig, ModelRouteCandidate, ProviderEndpointConfig, ProviderProtocol, StorageConfig,
};
use solen_core::content::ContentBlock;
use solen_core::ports::{
    BudgetAttemptId, BudgetReserveRequest, BudgetSettleRequest, LlmMessage, LlmRequest,
    LlmStreamEvent, LlmStreamSink, TokenBudgetPort,
};
use solen_providers::ProviderRouter;
use solen_storage::{MasterKeySource, SolenStorage, StorageOpenOptions};
use tokio::net::TcpListener;

pub const MASTER_KEY: &str = "solen-synthetic-master-key-10001-abcdef0123456789";

#[derive(Debug)]
pub struct VirtualClock {
    unix_secs: AtomicI64,
}

impl VirtualClock {
    pub fn new(unix_secs: i64) -> Self {
        Self {
            unix_secs: AtomicI64::new(unix_secs),
        }
    }

    pub fn advance(&self, delta_secs: i64) {
        self.unix_secs.fetch_add(delta_secs, Ordering::AcqRel);
    }

    pub fn unix_secs(&self) -> i64 {
        self.unix_secs.load(Ordering::Acquire)
    }

    pub fn now_utc(&self) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(self.unix_secs(), 0).expect("valid timestamp")
    }

    pub fn utc_day(&self) -> String {
        self.now_utc().format("%Y-%m-%d").to_string()
    }
}

impl TimeSource for VirtualClock {
    fn now(&self) -> DateTime<Utc> {
        self.now_utc()
    }
}

#[derive(Default)]
pub struct RecordingSink {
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
    pub fn text_deltas(&self) -> Vec<String> {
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

pub fn stream_from_mpsc(
    mut rx: tokio::sync::mpsc::Receiver<Result<String, std::io::Error>>,
) -> impl futures_util::Stream<Item = Result<String, std::io::Error>> {
    futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

pub fn sse_response(body: impl Into<Body>) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(body.into())
        .expect("sse response")
}

pub fn sse_usage(prompt_tokens: u32, completion_tokens: u32) -> String {
    format!(
        "data: {{\"choices\":[{{\"delta\":{{\"content\":\"ok\"}}}}]}}\n\n\
         data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":{prompt_tokens},\"completion_tokens\":{completion_tokens}}}}}\n\n\
         data: [DONE]\n\n"
    )
}

pub async fn spawn_router(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock listener");
    let addr = listener.local_addr().expect("mock addr");
    let handle = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (format!("http://{addr}"), handle)
}

pub fn endpoint_cfg(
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

pub fn route_of(ids: &[&str]) -> BTreeMap<String, Vec<ModelRouteCandidate>> {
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

pub fn text_request() -> LlmRequest {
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

pub fn budget_config(daily_limit: u64, output_cap: u32) -> BudgetConfig {
    BudgetConfig {
        daily_token_budget: Some(daily_limit),
        per_call_max_output_tokens: Some(output_cap),
        per_turn_max_tokens: None,
        ledger_retention_days: 30,
    }
}

pub async fn open_storage(dir: &Path) -> Arc<SolenStorage> {
    let storage = SolenStorage::open_with_options(
        &StorageConfig {
            data_dir: dir.to_path_buf(),
        },
        Arc::new(SystemClock),
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(MasterKey::new(MASTER_KEY).expect("key")),
            ..StorageOpenOptions::default()
        },
    )
    .await
    .expect("open storage");
    Arc::new(storage)
}

pub fn build_budget_router(
    storage: &Arc<SolenStorage>,
    providers: &[ProviderEndpointConfig],
    route: &[&str],
    clock: Arc<dyn TimeSource>,
    daily_limit: u64,
    output_cap: u32,
) -> ProviderRouter {
    ProviderRouter::from_config(providers, &route_of(route), None, clock)
        .expect("build router")
        .with_base_backoff_ms(0)
        .with_budget_guard(
            Arc::clone(storage) as Arc<dyn TokenBudgetPort>,
            budget_config(daily_limit, output_cap),
        )
}

pub async fn spawn_usage_llm(
    calls: Arc<std::sync::atomic::AtomicUsize>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use axum::extract::State;
    use axum::routing::post;
    use std::sync::atomic::Ordering;

    async fn handle(State(calls): State<Arc<std::sync::atomic::AtomicUsize>>) -> Response {
        calls.fetch_add(1, Ordering::AcqRel);
        sse_response(sse_usage(12, 5))
    }

    let app = Router::new()
        .route("/v1/chat/completions", post(handle))
        .with_state(calls);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (addr, handle)
}

/// Seeds one expired `settled` row and one expired `unresolved` row forty days before `now_unix`,
/// returning the old UTC window day. Used to verify the `solend` retention pruner wiring.
pub async fn seed_prunable_ledger(dir: &Path, now_unix: i64) -> String {
    let old_unix = now_unix.saturating_sub(40 * 86_400);
    let old_day = DateTime::<Utc>::from_timestamp(old_unix, 0)
        .expect("old timestamp")
        .format("%Y-%m-%d")
        .to_string();
    let storage = open_storage(dir).await;
    for (attempt_id, reserved_tokens, actual) in [
        ("prune-expired-settled-10001", 10_u64, Some(5_u64)),
        ("prune-expired-unresolved-10001", 20_u64, None),
    ] {
        let id = BudgetAttemptId::new(attempt_id);
        let reserved = storage
            .reserve_attempt(&BudgetReserveRequest {
                attempt_id: id.clone(),
                window_utc_day: old_day.clone(),
                reserved_tokens,
                daily_limit_tokens: 1_000,
                provider_id: "primary".to_owned(),
                model: "gpt-4o-mini".to_owned(),
                trace_id: None,
                now_unix: old_unix,
            })
            .await
            .expect("seed reserve");
        assert!(reserved.permits_attempt());
        storage
            .settle_attempt(&BudgetSettleRequest {
                attempt_id: id,
                actual_tokens: actual,
                now_unix: old_unix,
            })
            .await
            .expect("seed settle");
    }
    let owned = Arc::try_unwrap(storage).expect("unique seeded storage");
    owned
        .checkpoint_and_close()
        .await
        .expect("close seeded storage");
    old_day
}

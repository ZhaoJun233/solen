//! Cross-crate regressions using the daemon composition root and isolated `SQLite` stores.
#[path = "e2e_r7_regressions/config_and_startup.rs"]
mod config_and_startup;
#[path = "e2e_r7_regressions/onebot_receipts.rs"]
mod onebot_receipts;
#[path = "e2e_r7_regressions/provider_wire.rs"]
mod provider_wire;
#[path = "e2e_r7_regressions/rolling_summary.rs"]
mod rolling_summary;
#[expect(
    dead_code,
    reason = "shared server fixtures include unrelated budget probes"
)]
mod support;
#[path = "e2e_r7_regressions/tool_convergence.rs"]
mod tool_convergence;

use aster_forge_crypto::MasterKey;
use axum::{Json, Router};
use serde_json::{Value, json};
use solen_core::channel::ConversationKey;
use solen_core::config::SolenConfig;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{
    AccessRule, AccessRuleRepo, BudgetWindowQuery, BudgetWindowSnapshot, ConversationRepo,
    TokenBudgetPort,
};
use solen_engine::TurnOutcome;
use solen_server::{PreparedServer, prepare_server_with_storage_options};
use solen_storage::{MasterKeySource, StorageOpenOptions};
use std::sync::{Arc, Mutex};
use support::{VirtualClock, spawn_router, sse_response};

struct Fixture {
    _dir: tempfile::TempDir,
    config: SolenConfig,
    requests: Arc<Mutex<Vec<Value>>>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn options() -> StorageOpenOptions {
    StorageOpenOptions {
        master_key: MasterKeySource::Explicit(MasterKey::new("synthetic".repeat(5)).expect("key")),
        ..StorageOpenOptions::default()
    }
}

impl Fixture {
    async fn new(respond: impl Fn(usize, &Value) -> Vec<u8> + Send + Sync + 'static) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let respond = Arc::new(respond);
        let record = requests.clone();
        let app = Router::new().fallback(move |Json(body): Json<Value>| {
            let mut seen = record.lock().expect("requests");
            let bytes = respond(seen.len(), &body);
            seen.push(body);
            async move { sse_response(bytes) }
        });
        let (url, task) = spawn_router(app).await;
        let dir = tempfile::tempdir().expect("root");
        let mut config = SolenConfig::default();
        config.server.port = 0;
        dir.path().clone_into(&mut config.storage.data_dir);
        config.tools.reminders.enabled = false;
        config.engine.group_debounce_ms = 0;
        config.providers = vec![support::endpoint_cfg(
            "mock",
            format!("{url}/v1"),
            1,
            3,
            10000,
        )];
        config.models = support::route_of(&["mock"]);
        config.budget = support::budget_config(1_000_000, 512);
        Self {
            _dir: dir,
            config,
            requests,
            task,
        }
    }
    async fn start(&self) -> PreparedServer {
        let server = prepare_server_with_storage_options(
            &self.config,
            Arc::new(VirtualClock::new(10000)),
            options(),
        )
        .await
        .expect("prepare");
        server
            .storage()
            .upsert_rule(&AccessRule {
                scope_key: "local:fixture".into(),
                principal_id: "owner".into(),
                role: PrincipalRole::Owner,
                direct_allowlisted: true,
                allowed_tools: vec!["memory_write".into()],
                updated_unix: 10000,
            })
            .await
            .expect("rule");
        server
    }
}
async fn stop(server: PreparedServer) {
    server.shutdown_token().cancel();
    server.run().await.expect("shutdown");
}
fn key() -> ConversationKey {
    ConversationKey::parse("local:fixture").expect("key")
}
fn turn(server: &PreparedServer) -> impl Future<Output = TurnOutcome> + Send + '_ {
    let input = server
        .local_channel()
        .build_inbound("fixture", "owner", "Owner", "hello", None)
        .expect("input");
    let engine = server.engine();
    async move {
        engine
            .handle_message(input, None, None)
            .await
            .expect("turn")
    }
}
fn history_len(server: &PreparedServer) -> impl Future<Output = usize> + Send + '_ {
    let storage = server.storage();
    async move {
        storage
            .messages_after(&key(), 0, 100)
            .await
            .expect("history")
            .len()
    }
}
fn ledger(server: &PreparedServer) -> impl Future<Output = BudgetWindowSnapshot> + Send + '_ {
    let storage = server.storage();
    async move {
        storage
            .window_snapshot(&BudgetWindowQuery {
                window_utc_day: VirtualClock::new(10000).utc_day(),
                daily_limit_tokens: 1_000_000,
            })
            .await
            .expect("ledger")
    }
}
fn completion(delta: impl Into<Value>, finish: &str) -> Vec<u8> {
    let delta = delta.into();
    let frame = json!({"choices":[{"delta":delta,"finish_reason":finish}],"usage":{"prompt_tokens":10,"completion_tokens":7}});
    format!("data: {frame}\n\ndata: [DONE]\n\n").into_bytes()
}
fn answer(text: &str) -> Vec<u8> {
    completion(json!({"content":text}), "stop")
}

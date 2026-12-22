//! `/api/v1/status` runtime telemetry contract at the Axum boundary.
use aster_forge_metrics::MetricsProvider;
use aster_forge_utils::time::SystemClock;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use solen_control::{ControlPlaneState, build_router};
use solen_core::ports::{
    AccessRule, BackpressureStatus, ChannelStatus, ControlAdminPort, ControlAuthPort,
    ControlFuture, ControlPortError, ControlRuntime, ControlStatus, ControlTokenBudget,
    ConversationDetail, ConversationListQuery, ConversationPage, ConversationPatch,
    ConversationRecord, MemoryFact, MetricsAuthMode, ProviderStatus, ReloadResult,
    ReminderMetadata, RuntimeStatusSnapshot, SecretValue,
};
use std::sync::Arc;
use tower::ServiceExt;

const TOKEN: &str = "synthetic-control-10001";

struct Credential(Option<[u8; 32]>);
impl ControlAuthPort for Credential {
    fn expected_token_sha256(&self) -> Option<[u8; 32]> {
        self.0
    }
}

struct StubAdmin {
    status: ControlStatus,
}

fn unused<T: Send + 'static>() -> ControlFuture<'static, T> {
    Box::pin(async {
        Err(ControlPortError::FeatureDisabled {
            code: "unused_in_status_contract",
        })
    })
}

impl ControlAdminPort for StubAdmin {
    fn status(&self) -> ControlFuture<'_, ControlStatus> {
        let status = ControlStatus {
            runtime: ControlRuntime {
                counts: RuntimeStatusSnapshot {
                    active_actors: self.status.runtime.counts.active_actors,
                    channel_count: self.status.runtime.counts.channel_count,
                    provider_count: self.status.runtime.counts.provider_count,
                    tool_count: self.status.runtime.counts.tool_count,
                },
                reminders_compiled: self.status.runtime.reminders_compiled,
                reminders_enabled: self.status.runtime.reminders_enabled,
                backpressure: BackpressureStatus {
                    dropped_turns: self.status.runtime.backpressure.dropped_turns,
                    mailbox_full: self.status.runtime.backpressure.mailbox_full,
                },
                rss_kib: self.status.runtime.rss_kib,
                token_budget: self.status.runtime.token_budget.clone(),
            },
            channels: self
                .status
                .channels
                .iter()
                .map(|c| ChannelStatus {
                    kind: c.kind,
                    label: c.label.clone(),
                })
                .collect(),
            providers: self
                .status
                .providers
                .iter()
                .map(|p| ProviderStatus {
                    id: p.id.clone(),
                    kind: p.kind,
                    default_model: p.default_model.clone(),
                    priority: p.priority,
                    supports_vision: p.supports_vision,
                    circuit_state: p.circuit_state.clone(),
                })
                .collect(),
        };
        Box::pin(async move { Ok(status) })
    }
    fn conversations(&self, _query: ConversationListQuery) -> ControlFuture<'_, ConversationPage> {
        unused()
    }
    fn conversation(
        &self,
        _key: solen_core::channel::ConversationKey,
    ) -> ControlFuture<'_, ConversationDetail> {
        unused()
    }
    fn patch(
        &self,
        _key: solen_core::channel::ConversationKey,
        _patch: ConversationPatch,
    ) -> ControlFuture<'_, ConversationRecord> {
        unused()
    }
    fn clear_context(&self, _key: solen_core::channel::ConversationKey) -> ControlFuture<'_, ()> {
        unused()
    }
    fn facts(
        &self,
        _scope: solen_core::channel::ConversationKey,
        _q: String,
        _limit: usize,
    ) -> ControlFuture<'_, Vec<MemoryFact>> {
        unused()
    }
    fn rules(&self, _scope: Option<String>) -> ControlFuture<'_, Vec<AccessRule>> {
        unused()
    }
    fn put_rule(&self, _rule: AccessRule) -> ControlFuture<'_, ()> {
        unused()
    }
    fn delete_rule(&self, _scope: String, _principal: String) -> ControlFuture<'_, ()> {
        unused()
    }
    fn secret_names(&self) -> ControlFuture<'_, Vec<String>> {
        unused()
    }
    fn put_secret(&self, _name: String, _value: SecretValue, _now: i64) -> ControlFuture<'_, bool> {
        unused()
    }
    fn delete_secret(&self, _name: String) -> ControlFuture<'_, ()> {
        unused()
    }
    fn reload_mcp(&self) -> ControlFuture<'_, ReloadResult> {
        unused()
    }
    fn reminders_enabled(&self) -> bool {
        false
    }
    fn reminders(
        &self,
        _key: solen_core::channel::ConversationKey,
    ) -> ControlFuture<'_, Vec<ReminderMetadata>> {
        unused()
    }
    fn cancel_reminder(
        &self,
        _key: solen_core::channel::ConversationKey,
        _id: String,
        _now: i64,
    ) -> ControlFuture<'_, ()> {
        unused()
    }
}

fn provider(circuit_state: &str) -> ProviderStatus {
    ProviderStatus {
        id: "primary".into(),
        kind: solen_core::config::ProviderProtocol::OpenAiCompatible,
        default_model: "synthetic-model".into(),
        priority: 1,
        supports_vision: false,
        circuit_state: circuit_state.into(),
    }
}

fn runtime_snapshot(
    rss_kib: Option<u64>,
    token_budget: Option<ControlTokenBudget>,
) -> ControlRuntime {
    ControlRuntime {
        counts: RuntimeStatusSnapshot {
            active_actors: 2,
            channel_count: 1,
            provider_count: 1,
            tool_count: 3,
        },
        reminders_compiled: true,
        reminders_enabled: false,
        backpressure: BackpressureStatus {
            dropped_turns: 4,
            mailbox_full: 9,
        },
        rss_kib,
        token_budget,
    }
}

fn sample_budget() -> ControlTokenBudget {
    ControlTokenBudget {
        window_utc_day: "2026-12-21".into(),
        daily_limit: 10_000,
        used_tokens: 3_200,
        reserved_tokens: 500,
        settled_tokens: 2_500,
        unresolved_tokens: 200,
        remaining_tokens: 6_800,
        active_reserved_attempts: 2,
        unresolved_attempts: 1,
        per_turn_max_tokens: Some(4_096),
        max_output_tokens_per_call: Some(1_024),
    }
}

fn router(status: ControlStatus) -> Router {
    let credential = Credential(Some(Sha256::digest(TOKEN).into()));
    let state = ControlPlaneState::new("test", Arc::new(SystemClock))
        .with_control_admin(Arc::new(StubAdmin { status }))
        .with_control_auth(Arc::new(credential), MetricsAuthMode::Public, 65536);
    let metrics = MetricsProvider::builder()
        .with_prometheus()
        .expect("metrics")
        .build()
        .expect("build");
    build_router(state, metrics)
}

async fn fetch_status(status: ControlStatus) -> Value {
    let request = Request::builder()
        .uri("/api/v1/status")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .expect("request");
    let response = router(status).oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .expect("content"),
        "application/json; charset=utf-8"
    );
    serde_json::from_slice(
        &to_bytes(response.into_body(), 1_048_576)
            .await
            .expect("bytes"),
    )
    .expect("JSON")
}

#[tokio::test]
async fn status_route_emits_explicit_nulls_and_preserves_unknown_circuit_state() {
    let body = fetch_status(ControlStatus {
        runtime: runtime_snapshot(None, None),
        channels: Vec::new(),
        providers: vec![provider("unknown")],
    })
    .await;
    let runtime = body
        .pointer("/runtime")
        .and_then(Value::as_object)
        .expect("runtime object");
    assert!(runtime.contains_key("rss_kib"), "rss_kib key must exist");
    assert_eq!(runtime.get("rss_kib"), Some(&Value::Null));
    assert!(
        runtime.contains_key("token_budget"),
        "token_budget key must exist"
    );
    assert_eq!(runtime.get("token_budget"), Some(&Value::Null));
    assert_eq!(runtime.get("active_actors"), Some(&json!(2)));
    assert_eq!(runtime.get("channel_count"), Some(&json!(1)));
    assert_eq!(runtime.get("provider_count"), Some(&json!(1)));
    assert_eq!(runtime.get("tool_count"), Some(&json!(3)));
    assert_eq!(runtime.get("reminders_compiled"), Some(&json!(true)));
    assert_eq!(runtime.get("reminders_enabled"), Some(&json!(false)));
    assert_eq!(
        runtime.get("backpressure"),
        Some(&json!({"dropped_turns": 4, "mailbox_full": 9}))
    );
    assert_eq!(
        body.pointer("/providers/0/circuit_state"),
        Some(&Value::from("unknown"))
    );
    for state in ["closed", "open", "half_open", "unknown"] {
        let body = fetch_status(ControlStatus {
            runtime: runtime_snapshot(None, None),
            channels: Vec::new(),
            providers: vec![provider(state)],
        })
        .await;
        assert_eq!(
            body.pointer("/providers/0/circuit_state"),
            Some(&Value::from(state))
        );
    }
}

#[tokio::test]
async fn status_route_projects_exact_rss_and_complete_token_budget_fields() {
    let budget = sample_budget();
    let body = fetch_status(ControlStatus {
        runtime: runtime_snapshot(Some(20_480), Some(budget)),
        channels: Vec::new(),
        providers: vec![provider("closed")],
    })
    .await;
    assert_eq!(body.pointer("/runtime/rss_kib"), Some(&json!(20_480)));
    let projected = body
        .pointer("/runtime/token_budget")
        .and_then(Value::as_object)
        .expect("token_budget object");
    let mut keys = projected.keys().map(String::as_str).collect::<Vec<_>>();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "active_reserved_attempts",
            "daily_limit",
            "max_output_tokens_per_call",
            "per_turn_max_tokens",
            "remaining_tokens",
            "reserved_tokens",
            "settled_tokens",
            "unresolved_attempts",
            "unresolved_tokens",
            "used_tokens",
            "window_utc_day",
        ]
    );
    assert_eq!(projected.get("window_utc_day"), Some(&json!("2026-12-21")));
    assert_eq!(projected.get("daily_limit"), Some(&json!(10_000)));
    assert_eq!(projected.get("used_tokens"), Some(&json!(3_200)));
    assert_eq!(projected.get("reserved_tokens"), Some(&json!(500)));
    assert_eq!(projected.get("settled_tokens"), Some(&json!(2_500)));
    assert_eq!(projected.get("unresolved_tokens"), Some(&json!(200)));
    assert_eq!(projected.get("remaining_tokens"), Some(&json!(6_800)));
    assert_eq!(projected.get("active_reserved_attempts"), Some(&json!(2)));
    assert_eq!(projected.get("unresolved_attempts"), Some(&json!(1)));
    assert_eq!(projected.get("per_turn_max_tokens"), Some(&json!(4_096)));
    assert_eq!(
        projected.get("max_output_tokens_per_call"),
        Some(&json!(1_024))
    );

    let unset_optionals = ControlTokenBudget {
        per_turn_max_tokens: None,
        max_output_tokens_per_call: None,
        ..sample_budget()
    };
    let body = fetch_status(ControlStatus {
        runtime: runtime_snapshot(Some(0), Some(unset_optionals)),
        channels: Vec::new(),
        providers: vec![provider("closed")],
    })
    .await;
    assert_eq!(body.pointer("/runtime/rss_kib"), Some(&json!(0)));
    assert_eq!(
        body.pointer("/runtime/token_budget/per_turn_max_tokens"),
        Some(&Value::Null)
    );
    assert_eq!(
        body.pointer("/runtime/token_budget/max_output_tokens_per_call"),
        Some(&Value::Null)
    );
    assert_eq!(
        body.pointer("/runtime/token_budget/window_utc_day"),
        Some(&json!("2026-12-21"))
    );
}

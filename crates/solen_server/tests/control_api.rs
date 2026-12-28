//! Isolated loopback control-plane tests with real WAL storage and encrypted credentials.
use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use reqwest::{Client, RequestBuilder};
use serde_json::{Value, json};
use solen_core::{
    channel::{ChannelKind, ConversationKey},
    config::{ProviderEndpointConfig, SolenConfig},
    ports::{
        ConversationRepo, ConversationSummary, MemoryFact, MemoryRepo, SecretStore, SecretValue,
    },
};
use solen_server::{PreparedServer, prepare_server_with_config_path};
use solen_storage::{MasterKeySource, SecretCipher, SolenStorage, StorageOpenOptions};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

#[path = "control_api/models.rs"]
mod models;
#[path = "control_api/reload_env.rs"]
mod reload_env;

const TOKEN: &str = "synthetic-control-10001";
const ROTATED: &str = "synthetic-rotated-10001";
fn options(token: Option<&str>) -> StorageOpenOptions {
    let mut vars = BTreeMap::new();
    if let Some(token) = token {
        vars.insert("SOLEN_CONTROL_TOKEN".to_owned(), token.to_owned());
    }
    StorageOpenOptions {
        master_key: MasterKeySource::Explicit(
            MasterKey::new("synthetic-master-key-10001-abcdef0123456789").expect("key"),
        ),
        env_lookup: Some(SecretCipher::map_env_lookup(vars)),
        ..Default::default()
    }
}
fn config(dir: &TempDir) -> SolenConfig {
    let mut config = SolenConfig::default();
    dir.path().clone_into(&mut config.storage.data_dir);
    config.server.port = 0;
    config
}
struct App {
    base: String,
    client: Client,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<Result<(), solen_server::ServerError>>,
}
impl App {
    fn run(server: PreparedServer) -> Self {
        Self {
            base: format!("http://{}/api/v1", server.local_addr()),
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("client"),
            shutdown: server.shutdown_token(),
            task: tokio::spawn(server.run()),
        }
    }
    fn request(&self, method: &str, path: &str) -> RequestBuilder {
        self.client
            .request(
                method.parse().expect("method"),
                format!("{}{path}", self.base),
            )
            .bearer_auth(TOKEN)
    }
    async fn get(&self, path: &str, status: u16) -> Value {
        check(self.request("GET", path), status).await
    }
    async fn stop(self) {
        self.shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(8), self.task)
            .await
            .expect("drain")
            .expect("join")
            .expect("shutdown");
    }
}
async fn check(request: RequestBuilder, status: u16) -> Value {
    let response = request.send().await.expect("response");
    assert_eq!(response.status(), status);
    for (name, expected) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("content-type", "application/json; charset=utf-8"),
    ] {
        assert_eq!(response.headers().get(name).expect("header"), expected);
    }
    if status == 429 {
        assert_eq!(response.headers().get("retry-after").expect("retry"), "2");
    }
    let bytes = response.bytes().await.expect("body");
    let text = std::str::from_utf8(&bytes).expect("utf8");
    for sensitive in [
        TOKEN,
        ROTATED,
        "private-synthetic-summary",
        "private-key-ref",
        "base_url",
        "api_key_ref",
        "synthetic-secret-value",
    ] {
        assert!(!text.contains(sensitive));
    }
    let value: Value = serde_json::from_slice(&bytes).expect("json");
    if status >= 400 {
        for key in ["code", "kind", "message"] {
            assert!(
                value
                    .pointer(&format!("/error/{key}"))
                    .is_some_and(Value::is_string)
            );
        }
    }
    value
}
async fn start(config: &SolenConfig) -> App {
    App::run(
        prepare_server_with_config_path(config, Arc::new(SystemClock), options(Some(TOKEN)), None)
            .await
            .expect("prepare"),
    )
}
fn key(raw: &str) -> ConversationKey {
    ConversationKey::parse(raw).expect("scope")
}
async fn seed(storage: &SolenStorage) {
    for (scope, channel, time) in [
        ("local:c", ChannelKind::Local, 5),
        ("local:b", ChannelKind::Local, 5),
        ("local:a", ChannelKind::Local, 5),
        ("OFFICIAL:group:10001", ChannelKind::QqOfficial, 4),
    ] {
        storage
            .touch(&key(scope), channel, "masked".into(), time)
            .await
            .expect("conversation");
    }
    storage
        .upsert_summary(&ConversationSummary {
            conversation_key: key("local:a"),
            summary_text: "private-synthetic-summary".into(),
            covered_until_msg_id: 12,
            updated_unix: 8,
        })
        .await
        .expect("summary");
    for (scope, text) in [
        ("local:a", "coffee first"),
        ("local:a", "coffee second"),
        ("local:b", "coffee isolated"),
    ] {
        storage
            .write_fact(&MemoryFact {
                id: 0,
                scope_key: key(scope),
                subject_id: None,
                category: "note".into(),
                content: text.into(),
                updated_unix: 8,
            })
            .await
            .expect("fact");
    }
}
#[tokio::test]
async fn conversations_keyset_patch_clear_and_fact_scope() {
    let dir = TempDir::new().expect("tmp");
    let server = prepare_server_with_config_path(
        &models::routed_config(&dir, "https://example.com"),
        Arc::new(SystemClock),
        options(Some(TOKEN)),
        None,
    )
    .await
    .expect("prepare");
    seed(server.storage()).await;
    storage_limits(server.storage()).await;
    let app = App::run(server);
    pagination(&app).await;
    patch_and_clear(&app).await;
    scoped_facts(&app).await;
    app.stop().await;
}
async fn storage_limits(storage: &SolenStorage) {
    for limit in [0, 101] {
        assert!(storage.list_facts(&key("local:a"), limit).await.is_err());
        assert!(
            storage
                .search_facts(&key("local:a"), "q", limit)
                .await
                .is_err()
        );
        assert!(
            storage
                .list_conversations(&solen_core::ports::ConversationListQuery {
                    limit,
                    cursor: None,
                    channel: None,
                    muted: None,
                    domain: None
                })
                .await
                .is_err()
        );
    }
    assert!(
        storage
            .search_facts(&key("local:a"), &"q".repeat(257), 1)
            .await
            .is_err()
    );
}
async fn pagination(app: &App) {
    let first = app.get("/conversations?limit=2", 200).await;
    assert_eq!(
        first.pointer("/next_cursor"),
        Some(&json!({"cursor_last_active_unix":5,"cursor_conversation_key":"local:b"}))
    );
    assert_eq!(
        first.pointer("/items/0/conversation_key"),
        Some(&json!("local:a"))
    );
    let last = app
        .get(
            "/conversations?limit=2&cursor_last_active_unix=5&cursor_conversation_key=local:b",
            200,
        )
        .await;
    assert_eq!(
        last.pointer("/items/0/conversation_key"),
        Some(&json!("local:c"))
    );
    assert_eq!(
        last.pointer("/items/1/conversation_key"),
        Some(&json!("OFFICIAL:group:10001"))
    );
    assert_eq!(last.get("next_cursor"), Some(&Value::Null));
    for bad in [
        "cursor_last_active_unix=1",
        "cursor_conversation_key=local:c",
        "cursor_last_active_unix=1&cursor_conversation_key=%20",
    ] {
        assert_eq!(
            app.get(&format!("/conversations?{bad}"), 400)
                .await
                .pointer("/error/code"),
            Some(&json!("invalid_cursor"))
        );
    }
}
async fn patch_and_clear(app: &App) {
    let path = "/conversations/local:a";
    let detail = app.get(path, 200).await;
    assert_eq!(
        detail.pointer("/summary/covered_until_msg_id"),
        Some(&json!(12))
    );
    check(app.request("PATCH",path).json(&json!({"muted":true,"persona_id":"test","model_override":"test","pacing":{"debounce_ms":200}})),200).await;
    let filtered = app
        .get(
            "/conversations?muted=true&domain=private&channel=local",
            200,
        )
        .await;
    assert_eq!(
        filtered.pointer("/items/0/persona_id"),
        Some(&json!("test"))
    );
    let patched = check(
        app.request("PATCH", path)
            .json(&json!({"persona_id":null,"pacing":null})),
        200,
    )
    .await;
    assert_eq!(patched.get("persona_id"), Some(&Value::Null));
    assert_eq!(patched.get("model_override"), Some(&json!("test")));
    for _ in 0..2 {
        check(
            app.request("POST", "/conversations/local:a/clear-context"),
            200,
        )
        .await;
    }
    assert_eq!(
        app.get(path, 200).await.pointer("/summary/present"),
        Some(&json!(false))
    );
    check(
        app.request("PATCH", "/conversations/OFFICIAL:group:10001")
            .json(&json!({"pacing":{"interjection_enabled":true}})),
        403,
    )
    .await;
}
async fn scoped_facts(app: &App) {
    for query in ["", "&q=coffee", "&q=co"] {
        let facts = app
            .get(&format!("/memory/facts?scope_key=local:a{query}"), 200)
            .await;
        assert_eq!(
            facts
                .get("items")
                .and_then(Value::as_array)
                .expect("items")
                .len(),
            2
        );
        assert!(!facts.to_string().contains("isolated"));
        if query.is_empty() {
            assert_eq!(
                facts.pointer("/items/0/content"),
                Some(&json!("coffee second"))
            );
        }
    }
}
#[tokio::test]
async fn validation_rejections_and_missing_resources() {
    let dir = TempDir::new().expect("tmp");
    let mut cfg = config(&dir);
    cfg.server.max_api_body_bytes = 4096;
    let app = start(&cfg).await;
    for path in [
        "/conversations?limit=0",
        "/conversations?limit=101",
        "/memory/facts",
        "/memory/facts?scope_key=*",
        "/memory/facts?scope_key=local:a&limit=101",
        "/conversations/%20",
        "/access-rules?unknown=1",
    ] {
        app.get(path, 400).await;
    }
    app.get(
        &format!("/memory/facts?scope_key=local:a&q={}", "x".repeat(257)),
        400,
    )
    .await;
    let path = "/conversations/local:missing";
    app.get(path, 404).await;
    check(app.request("PATCH", path).json(&json!({"muted":true})), 404).await;
    check(
        app.request("POST", "/conversations/local:missing/clear-context"),
        404,
    )
    .await;
    for value in [
        json!({}),
        json!({"unknown":true}),
        json!({"pacing":{"debounce_ms":5001}}),
        json!({"persona_id":"x".repeat(129)}),
        json!([]),
    ] {
        check(app.request("PATCH", path).json(&value), 400).await;
    }
    check(
        app.request("PATCH", path)
            .header("Content-Type", "text/plain")
            .body("{}"),
        415,
    )
    .await;
    check(app.request("PATCH", path).body("x".repeat(4097)), 413).await;
    check(app.request("GET", "/status").body("x"), 413).await;
    check(
        app.request("POST", "/tools/reload-mcp")
            .json(&json!({"unknown":true})),
        400,
    )
    .await;
    let error = check(app.request("POST", "/tools/reload-mcp"), 400).await;
    assert_eq!(
        error.pointer("/error/code"),
        Some(&json!("config_file_not_configured"))
    );
    app.stop().await;
}
#[tokio::test]
async fn access_rules_guard_global_and_mixed_case_official_writes() {
    let dir = TempDir::new().expect("tmp");
    let app = start(&config(&dir)).await;
    for (scope, direct, tool, expected) in [
        ("*", true, "fetch_doc", 403),
        ("OffICIal:group:10001", true, "fetch_doc", 403),
        ("official:group:10001", false, "reminder", 403),
        ("OffICIal:dm:10001", false, "unknown_tool", 403),
        ("OffICIal:dm:10001", false, "fetch_doc", 200),
        ("OFFICIAL:group:10001", false, "memory_write", 403),
        ("local:a", false, "!", 400),
        ("local:a", true, "memory_write", 200),
        ("local:b", false, "fetch_doc", 200),
    ] {
        let rule = json!({"scope_key":scope,"principal_id":"*","role":"member","direct_allowlisted":direct,"allowed_tools":[tool]});
        check(app.request("PUT", "/access-rules").json(&rule), expected).await;
    }
    for scope in [
        "official:group:10001",
        "OfFiCiAL:dm:10001",
        "OFFICIAL:group:10001",
        "local:role",
    ] {
        for role in ["owner", "admin", "member", "blocked"] {
            let denied = scope != "local:role" && matches!(role, "owner" | "admin");
            let rule = json!({"scope_key":scope,"principal_id":"*","role":role,"direct_allowlisted":false,"allowed_tools":[]});
            let result = check(
                app.request("PUT", "/access-rules").json(&rule),
                if denied { 403 } else { 200 },
            )
            .await;
            if denied {
                assert_eq!(
                    result.pointer("/error/code"),
                    Some(&json!("official_domain_forbidden"))
                );
            }
        }
    }
    for suffix in ["", "&q=coffee"] {
        let error = app
            .get(
                &format!("/memory/facts?scope_key=OfFiCial:group:10001{suffix}"),
                403,
            )
            .await;
        assert_eq!(
            error.pointer("/error/code"),
            Some(&json!("official_memory_read_forbidden"))
        );
    }
    let rules = app.get("/access-rules?scope_key=local:a", 200).await;
    assert_eq!(
        rules
            .get("items")
            .and_then(Value::as_array)
            .expect("rules")
            .len(),
        1
    );
    for status in [200, 404] {
        check(
            app.request("DELETE", "/access-rules?scope_key=local:a&principal_id=*"),
            status,
        )
        .await;
    }
    app.stop().await;
}
#[tokio::test]
async fn rotation_is_restart_only_and_credentials_are_write_only() {
    let dir = TempDir::new().expect("tmp");
    let mut cfg = config(&dir);
    cfg.server.control_token_ref = Some("operator".into());
    let storage =
        SolenStorage::open_with_options(&cfg.storage, Arc::new(SystemClock), options(None))
            .await
            .expect("open");
    storage
        .put("operator", &SecretValue::new(TOKEN), 1)
        .await
        .expect("seed");
    storage.checkpoint_and_close().await.expect("close");
    let app = start(&cfg).await;
    let path = "/secrets/operator";
    for value in ["weak", " leading-space-10001", "test-token-10001 "] {
        check(app.request("PUT", path).json(&json!({"value":value})), 400).await;
    }
    let stored = check(
        app.request("PUT", path).json(&json!({"value":ROTATED})),
        200,
    )
    .await;
    assert_eq!(stored.get("restart_required"), Some(&json!(true)));
    assert_eq!(
        check(app.request("DELETE", path), 403)
            .await
            .pointer("/error/code"),
        Some(&json!("protected_control_secret"))
    );
    check(
        app.client
            .get(format!("{}/status", app.base))
            .bearer_auth(ROTATED),
        401,
    )
    .await;
    check(
        app.request("PUT", "/secrets/extra")
            .json(&json!({"value":"synthetic-secret-value"})),
        200,
    )
    .await;
    assert_eq!(
        app.get("/secrets", 200).await,
        json!({"names":["extra","operator"]})
    );
    for status in [200, 404] {
        check(app.request("DELETE", "/secrets/extra"), status).await;
    }
    for value in [String::new(), "x\0y".into(), "x".repeat(8193)] {
        check(
            app.request("PUT", "/secrets/extra")
                .json(&json!({"value":value})),
            400,
        )
        .await;
    }
    check(
        app.request("PUT", "/secrets/extra").body("x".repeat(16385)),
        413,
    )
    .await;
    app.stop().await;
    let app = start(&cfg).await;
    app.get("/status", 401).await;
    check(
        app.client
            .get(format!("{}/status", app.base))
            .bearer_auth(ROTATED),
        200,
    )
    .await;
    app.stop().await;
}
#[tokio::test]
async fn bad_reference_never_falls_back_and_invalid_direct_tokens_fail_closed() {
    for (reference, token) in [
        (Some("missing"), Some(TOKEN)),
        (Some("${MISSING}"), Some(TOKEN)),
        (None, None),
        (None, Some("weak")),
        (None, Some("synthetic control-10001")),
    ] {
        let dir = TempDir::new().expect("tmp");
        let mut cfg = config(&dir);
        cfg.server.control_token_ref = reference.map(str::to_owned);
        cfg.server.metrics_require_auth = true;
        let server =
            prepare_server_with_config_path(&cfg, Arc::new(SystemClock), options(token), None)
                .await
                .expect("prepare");
        let metrics = format!("http://{}/metrics", server.local_addr());
        let app = App::run(server);
        assert_eq!(
            app.get("/status", 503).await.pointer("/error/code"),
            Some(&json!("control_auth_unconfigured"))
        );
        check(app.client.get(metrics), 503).await;
        app.stop().await;
    }
}
#[tokio::test]
async fn runtime_capabilities_and_reminder_scope_follow_both_feature_sets() {
    let dir = TempDir::new().expect("tmp");
    let mut cfg = config(&dir);
    cfg.providers.push(ProviderEndpointConfig {
        id: "test".into(),
        base_url: "https://example.com".into(),
        default_model: "test".into(),
        api_key_ref: Some("private-key-ref".into()),
        kind: solen_core::config::ProviderProtocol::OpenAiCompatible,
        priority: 1,
        supports_vision: false,
        breaker_failure_threshold: 3,
        breaker_cooldown_secs: 30,
        timeout_ms: 3000,
    });
    let server =
        prepare_server_with_config_path(&cfg, Arc::new(SystemClock), options(Some(TOKEN)), None)
            .await
            .expect("prepare");
    #[cfg(feature = "reminders")]
    {
        use solen_core::ports::{NewScheduledJob, ReminderStorePort, ScheduleKind};
        seed(server.storage()).await;
        server
            .storage()
            .create_job(&NewScheduledJob {
                id: "job".into(),
                conversation_key: key("local:a"),
                created_by: "test".into(),
                schedule_kind: ScheduleKind::Once,
                cron_expr: None,
                next_run_at: 4_000_000_000,
                payload_text: "synthetic".into(),
                now_unix: 1,
            })
            .await
            .expect("create");
    }
    let app = App::run(server);
    let status = app.get("/status", 200).await;
    for flag in ["reminders_compiled", "reminders_enabled"] {
        assert_eq!(
            status.pointer(&format!("/runtime/{flag}")),
            Some(&json!(cfg!(feature = "reminders")))
        );
    }
    assert_eq!(status.pointer("/providers/0/id"), Some(&json!("test")));
    for (method, path) in [
        ("GET", "/reminders?conversation_key=OFFICIAL:dm:10001"),
        (
            "DELETE",
            "/reminders?conversation_key=OfFicial:dm:10001&id=job",
        ),
    ] {
        let enabled = cfg!(feature = "reminders");
        let result = check(app.request(method, path), if enabled { 403 } else { 501 }).await;
        assert_eq!(
            result.pointer("/error/code"),
            Some(&json!(if enabled {
                "official_reminder_forbidden"
            } else {
                "feature_disabled"
            }))
        );
    }
    let path = "/reminders?conversation_key=local:a";
    if cfg!(feature = "reminders") {
        assert_eq!(
            app.get(path, 200).await.pointer("/items/0/id"),
            Some(&json!("job"))
        );
        check(
            app.request("DELETE", "/reminders?conversation_key=local:b&id=job"),
            404,
        )
        .await;
        for expected in [200, 404] {
            check(app.request("DELETE", &format!("{path}&id=job")), expected).await;
        }
    } else {
        app.get(path, 501).await;
        check(app.request("DELETE", path), 501).await;
    }
    app.stop().await;
    cfg.tools.reminders.enabled = false;
    let app = start(&cfg).await;
    app.get("/reminders", 501).await;
    check(app.request("DELETE", "/reminders"), 501).await;
    app.stop().await;
}
const REMINDER_PAYLOAD_PROBE: &str = "synthetic-reminder-payload-probe-10001";
const REMINDER_CREATOR_PROBE: &str = "synthetic-reminder-creator-probe-10001";
struct ReminderExpectation<'a> {
    scope: &'a str,
    id: &'a str,
    kind: &'a str,
    cron: Value,
    next_run_at: i64,
    timestamp: i64,
}
#[cfg(feature = "reminders")]
async fn seed_reminder_probes(storage: &SolenStorage) {
    use solen_core::ports::{NewScheduledJob, ReminderStorePort, ScheduleKind};
    for (id, scope, kind, cron, next_run_at, now_unix) in [
        (
            "onebot-job",
            "group:10001",
            ScheduleKind::Once,
            None,
            4_000_000_000,
            100,
        ),
        (
            "feishu-job",
            "feishu:group:room",
            ScheduleKind::Cron,
            Some("0 9 * * *"),
            4_000_100_000,
            200,
        ),
    ] {
        storage
            .create_job(&NewScheduledJob {
                id: id.into(),
                conversation_key: key(scope),
                created_by: REMINDER_CREATOR_PROBE.into(),
                schedule_kind: kind,
                cron_expr: cron.map(str::to_owned),
                next_run_at,
                payload_text: REMINDER_PAYLOAD_PROBE.into(),
                now_unix,
            })
            .await
            .expect("create reminder");
    }
}
async fn assert_reminder_metadata_response(app: &App, expected: &ReminderExpectation<'_>) {
    let response = app
        .request(
            "GET",
            &format!("/reminders?conversation_key={}", expected.scope),
        )
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), 200);
    let text = response.text().await.expect("body");
    for forbidden in [
        "payload_text",
        "created_by",
        REMINDER_PAYLOAD_PROBE,
        REMINDER_CREATOR_PROBE,
        expected.scope,
    ] {
        assert!(!text.contains(forbidden), "response leaked {forbidden}");
    }
    let body: Value = serde_json::from_str(&text).expect("json");
    let masked = solen_core::redaction::redact_text_shape(expected.scope);
    assert_eq!(body.get("conversation_key_masked"), Some(&json!(masked)));
    let items = body.get("items").and_then(Value::as_array).expect("items");
    assert_eq!(items.len(), 1);
    let item = items.first().and_then(Value::as_object).expect("item");
    let fields = item
        .keys()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        fields,
        std::collections::BTreeSet::from([
            "conversation_key_masked",
            "created_at",
            "cron_expr",
            "enabled",
            "id",
            "last_run_at",
            "next_run_at",
            "schedule_kind",
            "updated_at",
        ])
    );
    assert_eq!(item.get("id"), Some(&json!(expected.id)));
    assert_eq!(item.get("conversation_key_masked"), Some(&json!(masked)));
    assert_eq!(item.get("schedule_kind"), Some(&json!(expected.kind)));
    assert_eq!(item.get("cron_expr"), Some(&expected.cron));
    assert_eq!(item.get("next_run_at"), Some(&json!(expected.next_run_at)));
    assert_eq!(item.get("last_run_at"), Some(&Value::Null));
    assert_eq!(item.get("enabled"), Some(&json!(true)));
    assert_eq!(item.get("created_at"), Some(&json!(expected.timestamp)));
    assert_eq!(item.get("updated_at"), Some(&json!(expected.timestamp)));
}
#[tokio::test]
async fn reminder_metadata_projection_is_redacted_and_channel_scoped() {
    let dir = TempDir::new().expect("tmp");
    let mut cfg = config(&dir);
    let server =
        prepare_server_with_config_path(&cfg, Arc::new(SystemClock), options(Some(TOKEN)), None)
            .await
            .expect("prepare");
    #[cfg(feature = "reminders")]
    seed_reminder_probes(server.storage()).await;
    let app = App::run(server);
    if cfg!(feature = "reminders") {
        for expected in [
            ReminderExpectation {
                scope: "group:10001",
                id: "onebot-job",
                kind: "once",
                cron: Value::Null,
                next_run_at: 4_000_000_000,
                timestamp: 100,
            },
            ReminderExpectation {
                scope: "feishu:group:room",
                id: "feishu-job",
                kind: "cron",
                cron: json!("0 9 * * *"),
                next_run_at: 4_000_100_000,
                timestamp: 200,
            },
        ] {
            assert_reminder_metadata_response(&app, &expected).await;
        }
        for scope in [
            "official:group:10001",
            "OFFICIAL:group:10001",
            "OfFicial:dm:10001",
        ] {
            let denied = check(
                app.request("GET", &format!("/reminders?conversation_key={scope}")),
                403,
            )
            .await;
            assert_eq!(
                denied.pointer("/error/code"),
                Some(&json!("official_reminder_forbidden"))
            );
        }
    } else {
        for scope in [
            "group:10001",
            "feishu:group:room",
            "official:group:10001",
            "OFFICIAL:group:10001",
        ] {
            let disabled = check(
                app.request("GET", &format!("/reminders?conversation_key={scope}")),
                501,
            )
            .await;
            assert_eq!(
                disabled.pointer("/error/code"),
                Some(&json!("feature_disabled"))
            );
        }
    }
    app.stop().await;
    cfg.tools.reminders.enabled = false;
    let app = start(&cfg).await;
    for scope in ["group:10001", "feishu:group:room", "OFFICIAL:group:10001"] {
        let disabled = check(
            app.request("GET", &format!("/reminders?conversation_key={scope}")),
            501,
        )
        .await;
        assert_eq!(
            disabled.pointer("/error/code"),
            Some(&json!("feature_disabled"))
        );
    }
    app.stop().await;
}
fn blocking_mcp(dir: &TempDir, port: u16) -> std::path::PathBuf {
    let python = ["python3", "python"]
        .into_iter()
        .find_map(|name| {
            let out = std::process::Command::new(name)
                .args(["-c", "import sys; print(sys.executable)"])
                .output()
                .ok()?;
            out.status
                .success()
                .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        })
        .expect("python executable");
    let script = dir.path().join("handshake.py");
    std::fs::write(
        &script,
        r"import json, socket, sys
for line in sys.stdin:
    req = json.loads(line)
    if 'id' not in req:
        continue
    if req['method'] == 'initialize':
        with socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=10) as signal:
            signal.recv(1)
    result = {'tools': [{'name': 'synthetic_tool', 'inputSchema': {'type': 'object'}}]} if req['method'] == 'tools/list' else {}
    print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':result}), flush=True)
",
    )
    .expect("script");
    let script = script.to_string_lossy();
    let file = dir.path().join("config.toml");
    let mut text = format!(
        "[[tools.mcp_servers]]\nid='test'\nallowed_tools=['synthetic_tool']\n[tools.mcp_servers.transport]\nkind='stdio'\ncommand={python:?}\nargs=[{script:?},'{port}']\n"
    );
    if let Ok(root) = std::env::var("SystemRoot") {
        use std::fmt::Write as _;
        writeln!(text, "env_allowlist={{SystemRoot={root:?}}}").expect("env");
    }
    std::fs::write(&file, text).expect("config");
    file
}
#[tokio::test]
async fn reload_rejects_concurrent_calls_and_cancels_handshakes_on_shutdown() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listen");
    for expected in [200, 503] {
        let dir = TempDir::new().expect("tmp");
        let path = blocking_mcp(&dir, listener.local_addr().expect("addr").port());
        let server = prepare_server_with_config_path(
            &config(&dir),
            Arc::new(SystemClock),
            options(Some(TOKEN)),
            Some(&path),
        )
        .await
        .expect("prepare");
        let app = App::run(server);
        let first = tokio::spawn(check(app.request("POST", "/tools/reload-mcp"), expected));
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(6), listener.accept())
            .await
            .expect("handshake")
            .expect("accept");
        let conflict = check(app.request("POST", "/tools/reload-mcp"), 409).await;
        assert_eq!(
            conflict.pointer("/error/code"),
            Some(&json!("reload_in_progress"))
        );
        if expected == 200 {
            stream.write_all(b"x").await.expect("release");
        } else {
            app.shutdown.cancel();
        }
        let result = first.await.expect("request");
        if expected == 200 {
            assert_eq!(result.get("mcp_servers_active"), Some(&json!(1)));
        } else {
            assert_eq!(
                result.pointer("/error/code"),
                Some(&json!("service_shutting_down"))
            );
            let mut buf = [0; 1];
            let closed = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
                .await
                .expect("child socket closed");
            assert!(matches!(closed, Ok(0) | Err(_)));
        }
        app.stop().await;
    }
}
#[tokio::test]
async fn reload_validates_the_bound_file_and_enforces_cooldown() {
    for (content, expected) in [
        ("[tools]", 200),
        ("[server]\nmax_api_body_bytes=1", 400),
        (
            "[[tools.mcp_servers]]\nid='test'\n[tools.mcp_servers.transport]\nkind='stdio'\ncommand='nonexistent-synthetic-mcp-tool'",
            503,
        ),
    ] {
        let dir = TempDir::new().expect("tmp");
        let cfg = config(&dir);
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[tools]").expect("seed");
        let server = prepare_server_with_config_path(
            &cfg,
            Arc::new(SystemClock),
            options(Some(TOKEN)),
            Some(&path),
        )
        .await
        .expect("prepare");
        let app = App::run(server);
        let initial = app.get("/status", 200).await;
        std::fs::write(&path, content).expect("edit");
        let result = check(
            app.request("POST", "/tools/reload-mcp").json(&json!({})),
            expected,
        )
        .await;
        if expected == 200 {
            assert_eq!(result.get("reloaded"), Some(&json!(true)));
        }
        check(app.request("POST", "/tools/reload-mcp"), 429).await;
        let after = app.get("/status", 200).await;
        assert_eq!(
            after.pointer("/runtime/tool_count"),
            initial.pointer("/runtime/tool_count")
        );
        app.stop().await;
    }
}

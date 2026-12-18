//! Real HTTP ingress, `SQLite`, conversation actors and SSE provider with synthetic platform I/O.
use aster_forge_utils::time::SystemClock;
use axum::{Json, Router, routing::post};
use http::StatusCode;
use serde_json::{Value, json};
use solen_channels::{ImageFetchError, ImageFetchPort, feishu::SyntheticApi};
use solen_core::{
    channel::{ChannelKind, ConversationKey},
    config::{
        FeishuConfig, ModelRouteCandidate, ProviderEndpointConfig, ProviderProtocol, SolenConfig,
    },
    content::BoundedImage,
    error::SolenError,
    policy::PrincipalRole,
    ports::{
        AccessRule, AccessRuleRepo, BoxFuture, CancelTokenPort, ConversationRepo, DedupRepo,
        SecretValue,
    },
};
use solen_server::prepare_server_with_synthetic_feishu;
use solen_storage::{SolenStorage, StorageOpenOptions};
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tempfile::TempDir;
use tokio::{net::TcpListener, sync::Notify, time::timeout};

#[derive(Default)]
struct Platform {
    tokens: AtomicUsize,
    bots: AtomicUsize,
    downloads: AtomicUsize,
    downloading: Notify,
    release: Notify,
    replies: Mutex<Vec<String>>,
    quotes: Mutex<Vec<String>>,
    prompts: Mutex<Vec<String>>,
}
impl ImageFetchPort for Platform {
    fn fetch_image<'a>(
        &'a self,
        _: &'a str,
        _: usize,
    ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
        Box::pin(async { Err(ImageFetchError::UnsupportedMime) })
    }
    fn fetch_image_with_bearer<'a>(
        &'a self,
        url: &'a str,
        origin: &'a str,
        token: &'a SecretValue,
        _: usize,
        _: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
        Box::pin(async move {
            self.downloads.fetch_add(1, Ordering::Relaxed);
            assert_eq!(
                url,
                format!("{origin}/open-apis/im/v1/messages/slow/resources/fixture?type=image")
            );
            assert_eq!(token.expose(), "synthetic-tenant");
            self.downloading.notify_one();
            self.release.notified().await;
            Ok(
                BoundedImage::new("image/png", b"\x89PNG\r\n\x1a\nfixture".to_vec())
                    .expect("image"),
            )
        })
    }
}
impl SyntheticApi for Platform {
    fn respond<'a>(
        &'a self,
        path: &'a str,
        body: Option<&'a Value>,
        token: Option<&'a SecretValue>,
    ) -> BoxFuture<'a, Result<(StatusCode, Value), SolenError>> {
        Box::pin(async move {
            if path == "/open-apis/auth/v3/tenant_access_token/internal" {
                self.tokens.fetch_add(1, Ordering::Relaxed);
                assert_eq!(body.expect("token request")["app_id"], "fixture");
                return Ok((
                    StatusCode::OK,
                    json!({"code":0,"tenant_access_token":"synthetic-tenant","expire":7200}),
                ));
            }
            assert_eq!(token.expect("authenticated").expose(), "synthetic-tenant");
            let response = if path == "/open-apis/bot/v3/info" {
                self.bots.fetch_add(1, Ordering::Relaxed);
                json!({"code":0,"bot":{"open_id":"ou_fixture"}})
            } else {
                let id = path
                    .strip_prefix("/open-apis/im/v1/messages/")
                    .expect("message API");
                if let Some(mid) = id.strip_suffix("/reply") {
                    assert!(
                        body.expect("reply")["content"]
                            .as_str()
                            .expect("content")
                            .contains("answer")
                    );
                    self.replies.lock().expect("replies").push(mid.into());
                    json!({"code":0,"data":{"message_id":format!("reply_{mid}")}})
                } else {
                    self.quotes.lock().expect("quotes").push(id.into());
                    let chat = if id == "foreign" { "other" } else { "room" };
                    json!({"code":0,"data":{"items":[{"message_id":id,"chat_id":chat,"deleted":id=="recalled","body":{"content":json!({"text":format!("preview_{id}")}).to_string()}}]}})
                }
            };
            Ok((StatusCode::OK, response))
        })
    }
}
fn options() -> StorageOpenOptions {
    StorageOpenOptions {
        env_lookup: Some(Arc::new(|key| match key {
            "APP" => Some("synthetic-app".into()),
            "TOKEN" => Some("synthetic-token".into()),
            "BLANK" => Some("   ".into()),
            _ => None,
        })),
        ..StorageOpenOptions::default()
    }
}
fn config(dir: &Path) -> SolenConfig {
    let mut cfg = SolenConfig::default();
    cfg.storage.data_dir = dir.into();
    cfg.server.port = 0;
    cfg.engine.group_debounce_ms = 0;
    cfg.engine.shutdown_grace_secs = 4;
    cfg.channels.feishu = FeishuConfig {
        enabled: true,
        app_id: Some("fixture".into()),
        app_secret_ref: Some("${APP}".into()),
        verification_token_ref: Some("${TOKEN}".into()),
        allow_unencrypted_verification_token: true,
        enrichment_timeout_ms: 10_000,
        ..FeishuConfig::default()
    };
    cfg
}
fn event(id: &str, parent: Option<&str>) -> Value {
    let (kind, content) = if id == "slow" {
        ("image", json!({"image_key":"fixture"}))
    } else {
        ("text", json!({"text":format!("prompt_{id}")}))
    };
    json!({"schema":"2.0","header":{"event_type":"im.message.receive_v1","app_id":"fixture","event_id":id,"token":"synthetic-token"},"event":{"sender":{"sender_type":"user","sender_id":{"open_id":"ou_user"}},"message":{"message_id":id,"chat_type":"group","chat_id":"room","parent_id":parent,"mentions":[{"id":{"open_id":"ou_fixture"}}],"message_type":kind,"content":content.to_string()}}})
}
async fn callback(url: &str, payload: Value) -> Value {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
        .post(url)
        .json(&payload)
        .send()
        .await
        .expect("callback")
        .error_for_status()
        .expect("status")
        .json()
        .await
        .expect("json")
}
async fn model(cfg: &mut SolenConfig, platform: Arc<Platform>) -> tokio::task::JoinHandle<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    cfg.providers.push(ProviderEndpointConfig {
        id: "mock".into(),
        kind: ProviderProtocol::OpenAiCompatible,
        base_url: format!("http://{}/v1", listener.local_addr().expect("address")),
        default_model: "mock".into(),
        api_key_ref: None,
        priority: 1,
        supports_vision: true,
        breaker_failure_threshold: 3,
        breaker_cooldown_secs: 30,
        timeout_ms: 5000,
    });
    cfg.models.insert(
        "default".into(),
        vec![ModelRouteCandidate {
            provider_id: "mock".into(),
            model: None,
        }],
    );
    let app = Router::new().route("/v1/chat/completions",post(move |Json(body):Json<Value>| async move {
        platform.prompts.lock().expect("prompts").push(body.to_string());
        ([("content-type","text/event-stream")], "data: {\"choices\":[{\"delta\":{\"content\":\"answer\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
    }));
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("mock model");
    })
}
async fn ready(base: &str) {
    let state = reqwest::get(format!("{base}/readyz"))
        .await
        .expect("ready")
        .error_for_status()
        .expect("ready status")
        .json::<Value>()
        .await
        .expect("ready JSON");
    assert_eq!(
        state.pointer("/components/channel.feishu"),
        Some(&Value::Bool(true))
    );
}
#[tokio::test]
async fn startup_requires_every_configured_secret_and_cold_token_is_ready() {
    let platform = Arc::new(Platform::default());
    for (app, verify, encrypt) in [
        ("${MISSING}", "${TOKEN}", None),
        ("${APP}", "${BLANK}", None),
        ("${APP}", "${TOKEN}", Some("missing-key")),
        ("${APP}", "missing-token", Some("${APP}")),
    ] {
        let dir = TempDir::new().expect("dir");
        let mut cfg = config(dir.path());
        cfg.channels.feishu.app_secret_ref = Some(app.into());
        cfg.channels.feishu.verification_token_ref = Some(verify.into());
        cfg.channels.feishu.encrypt_key_ref = encrypt.map(str::to_owned);
        cfg.channels.feishu.allow_unencrypted_verification_token = encrypt.is_none();
        assert!(matches!(
            prepare_server_with_synthetic_feishu(
                &cfg,
                Arc::new(SystemClock),
                options(),
                platform.clone()
            )
            .await,
            Err(solen_server::ServerError::Channel(_))
        ));
    }
    let dir = TempDir::new().expect("dir");
    let mut cfg = config(dir.path());
    cfg.channels.feishu.bot_open_id = Some("ou_fixture".into());
    let mock = model(&mut cfg, platform.clone()).await;
    let server = prepare_server_with_synthetic_feishu(
        &cfg,
        Arc::new(SystemClock),
        options(),
        platform.clone(),
    )
    .await
    .expect("server");
    let shutdown = server.shutdown_token();
    let base = format!("http://{}", server.local_addr());
    let task = tokio::spawn(server.run());
    ready(&base).await;
    assert_eq!(platform.tokens.load(Ordering::Relaxed), 0);
    shutdown.cancel();
    task.await.expect("join").expect("shutdown");
    mock.abort();
}
#[tokio::test]
async fn slow_image_fast_ack_order_bound_quotes_dedup_and_drain() {
    let dir = TempDir::new().expect("dir");
    let mut cfg = config(dir.path());
    let platform = Arc::new(Platform::default());
    let mock = model(&mut cfg, platform.clone()).await;
    let server = prepare_server_with_synthetic_feishu(
        &cfg,
        Arc::new(SystemClock),
        options(),
        platform.clone(),
    )
    .await
    .expect("server");
    assert_eq!(platform.bots.load(Ordering::Relaxed), 1);
    server
        .storage()
        .upsert_rule(&AccessRule {
            scope_key: "feishu:group:room".into(),
            principal_id: "*".into(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: vec![],
            updated_unix: 1,
        })
        .await
        .expect("rule");
    server
        .storage()
        .record_if_new(ChannelKind::Feishu, "event:legacy", 2_000_000_000)
        .await
        .expect("migrated alias");
    let shutdown = server.shutdown_token();
    let base = format!("http://{}", server.local_addr());
    let url = format!("{base}{}", cfg.channels.feishu.webhook_path);
    let task = tokio::spawn(server.run());
    ready(&base).await;
    assert_eq!(
        callback(&url, event("legacy", None)).await,
        json!({"code":0,"msg":"duplicate"})
    );
    assert_eq!(
        timeout(
            Duration::from_millis(2500),
            callback(&url, event("slow", None))
        )
        .await
        .expect("ACK before download"),
        json!({"code":0,"msg":"accepted"})
    );
    timeout(Duration::from_secs(3), platform.downloading.notified())
        .await
        .expect("download started");
    let challenge =
        json!({"type":"url_verification","token":"synthetic-token","challenge":"fixture"});
    assert_eq!(
        timeout(Duration::from_millis(800), callback(&url, challenge))
            .await
            .expect("challenge budget"),
        json!({"challenge":"fixture"})
    );
    for (id, parent) in [
        ("fast", None),
        ("cross", Some("foreign")),
        ("deleted", Some("recalled")),
        ("valid", Some("owned")),
    ] {
        assert_eq!(
            callback(&url, event(id, parent)).await,
            json!({"code":0,"msg":"accepted"})
        );
    }
    assert!(platform.prompts.lock().expect("prompts").is_empty());
    shutdown.cancel();
    platform.release.notify_one();
    timeout(Duration::from_secs(6), task)
        .await
        .expect("drain")
        .expect("join")
        .expect("server");
    mock.abort();
    check_deliveries(&platform, &cfg).await;
}

async fn check_deliveries(platform: &Platform, cfg: &SolenConfig) {
    assert_eq!(
        *platform.replies.lock().expect("replies"),
        ["slow", "fast", "cross", "deleted", "valid"]
    );
    assert_eq!(
        *platform.quotes.lock().expect("quotes"),
        ["foreign", "recalled", "owned"]
    );
    let prompts = platform.prompts.lock().expect("prompts").clone();
    let [first, second, _, _, last] = prompts.as_slice() else {
        panic!("expected exactly five model requests");
    };
    assert!(first.contains("image_url"));
    assert!(!first.contains("prompt_fast"));
    assert!(second.contains("prompt_fast"));
    assert!(last.contains("preview_owned"));
    let store = SolenStorage::open_with_options(&cfg.storage, Arc::new(SystemClock), options())
        .await
        .expect("reopen after drain");
    let history = store
        .recent_messages(
            &ConversationKey::parse("feishu:group:room").expect("key"),
            20,
        )
        .await
        .expect("history");
    assert_eq!(history.len(), 10);
    for text in prompts.iter().chain(history.iter().map(|m| &m.content)) {
        assert!(
            !text.contains("preview_recalled")
                && !text.contains("preview_foreign")
                && !text.contains("prompt_legacy")
        );
    }
    store.checkpoint_and_close().await.expect("close");
}

async fn gated_model(
    cfg: &mut SolenConfig,
    platform: Arc<Platform>,
    paused: Arc<Notify>,
    resume: Arc<Notify>,
) -> tokio::task::JoinHandle<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    cfg.providers.push(ProviderEndpointConfig {
        id: "mock".into(),
        kind: ProviderProtocol::OpenAiCompatible,
        base_url: format!("http://{}/v1", listener.local_addr().expect("address")),
        default_model: "mock".into(),
        api_key_ref: None,
        priority: 1,
        supports_vision: true,
        breaker_failure_threshold: 3,
        breaker_cooldown_secs: 30,
        timeout_ms: 5000,
    });
    cfg.models.insert(
        "default".into(),
        vec![ModelRouteCandidate {
            provider_id: "mock".into(),
            model: None,
        }],
    );
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let platform = platform.clone();
            let paused = paused.clone();
            let resume = resume.clone();
            async move {
                let prompt = body.to_string();
                platform.prompts.lock().expect("prompts").push(prompt.clone());
                if prompt.contains("prompt_hold") {
                    paused.notify_one();
                    resume.notified().await;
                }
                (
                    [("content-type", "text/event-stream")],
                    "data: {\"choices\":[{\"delta\":{\"content\":\"answer\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
                )
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("llm");
    })
}
async fn set_group_rule(store: &SolenStorage, role: PrincipalRole, updated_unix: i64) {
    store
        .upsert_rule(&AccessRule {
            scope_key: "feishu:group:room".into(),
            principal_id: "*".into(),
            role,
            direct_allowlisted: false,
            allowed_tools: vec![],
            updated_unix,
        })
        .await
        .expect("rule");
}
#[tokio::test]
async fn blocked_while_queued_skips_image_model_and_reply() {
    let dir = TempDir::new().expect("dir");
    let mut cfg = config(dir.path());
    cfg.engine.max_inflight_turns = 1;
    let platform = Arc::new(Platform::default());
    let paused = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let mock = gated_model(&mut cfg, platform.clone(), paused.clone(), resume.clone()).await;
    let server = prepare_server_with_synthetic_feishu(
        &cfg,
        Arc::new(SystemClock),
        options(),
        platform.clone(),
    )
    .await
    .expect("server");
    let store = server.storage().clone();
    set_group_rule(&store, PrincipalRole::Member, 1).await;
    let base = format!("http://{}", server.local_addr());
    let url = format!("{base}{}", cfg.channels.feishu.webhook_path);
    let stop = server.shutdown_token();
    let run = tokio::spawn(server.run());
    ready(&base).await;
    assert_eq!(
        callback(&url, event("hold", None)).await,
        json!({"code":0,"msg":"accepted"})
    );
    timeout(Duration::from_secs(3), paused.notified())
        .await
        .expect("model paused");
    assert_eq!(
        callback(&url, event("slow", None)).await,
        json!({"code":0,"msg":"accepted"})
    );
    set_group_rule(&store, PrincipalRole::Blocked, 2).await;
    drop(store);
    resume.notify_one();
    timeout(Duration::from_secs(3), async {
        loop {
            if platform
                .replies
                .lock()
                .expect("replies")
                .iter()
                .any(|reply| reply == "hold")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("hold reply");
    tokio::time::sleep(Duration::from_millis(80)).await;
    platform.release.notify_waiters();
    stop.cancel();
    timeout(Duration::from_secs(5), run)
        .await
        .expect("bounded shutdown")
        .expect("join")
        .expect("stop");
    mock.abort();
    assert_eq!(platform.downloads.load(Ordering::Relaxed), 0);
    assert_eq!(*platform.replies.lock().expect("replies"), ["hold"]);
    assert_eq!(platform.prompts.lock().expect("prompts").len(), 1);
}

mod sqlite_credential_revision {
    use super::*;
    use solen_channels::{FeishuChannel, FeishuDeps, media::GlobalMediaBudget};
    use solen_core::ports::{InboundDispatchPort, InboundMessage, SecretStore};

    #[derive(Default)]
    struct Service {
        issued: AtomicUsize,
        old_used: AtomicUsize,
        entered: Notify,
        release: Notify,
    }
    impl InboundDispatchPort for Service {
        fn dispatch(&self, _: InboundMessage) -> BoxFuture<'_, Result<(), SolenError>> {
            panic!("dispatch must not be used")
        }
    }
    impl ImageFetchPort for Service {
        fn fetch_image<'a>(
            &'a self,
            _: &'a str,
            _: usize,
        ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
            panic!("image fetch must not be used")
        }
    }
    impl SyntheticApi for Service {
        fn respond<'a>(
            &'a self,
            path: &'a str,
            _: Option<&'a Value>,
            token: Option<&'a SecretValue>,
        ) -> BoxFuture<'a, Result<(StatusCode, Value), SolenError>> {
            Box::pin(async move {
                if path.ends_with("/internal") {
                    let n = self.issued.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        self.entered.notify_one();
                        self.release.notified().await;
                    }
                    Ok((
                        StatusCode::OK,
                        json!({"code":0,"tenant_access_token":if n==0{"old"}else{"fresh"},"expire":600}),
                    ))
                } else {
                    assert_eq!(path, "/open-apis/bot/v3/info");
                    if token.is_some_and(|value| value.expose() == "old") {
                        self.old_used.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok((
                        StatusCode::OK,
                        json!({"code":0,"bot":{"open_id":"ou_fixture"}}),
                    ))
                }
            })
        }
    }
    async fn run(op: &str) {
        let dir = TempDir::new().unwrap();
        let mut cfg = config(dir.path());
        let mut opt = options();
        opt.master_key = solen_storage::MasterKeySource::Explicit(
            aster_forge_crypto::MasterKey::new("synthetic-master-key-10001-abcdef0123456789")
                .unwrap(),
        );
        let store = Arc::new(
            SolenStorage::open_with_options(&cfg.storage, Arc::new(SystemClock), opt)
                .await
                .unwrap(),
        );
        cfg.channels.feishu.app_secret_ref = Some("fixture".into());
        store
            .put("fixture", &SecretValue::new("initial"), 10)
            .await
            .unwrap();
        let service = Arc::new(Service::default());
        let mut channel = FeishuChannel::new(
            cfg.channels.feishu.clone(),
            FeishuDeps {
                clock: Arc::new(SystemClock),
                secrets: store.clone(),
                images: service.clone(),
                ingress: service.clone(),
                budget: GlobalMediaBudget::default(),
            },
        )
        .unwrap();
        channel.use_synthetic_api(service.clone());
        let mut pending = Box::pin(channel.refresh_bot(None));
        tokio::select! {
            () = service.entered.notified() => {}
            _ = &mut pending => panic!("refresh completed before barrier"),
            () = tokio::time::sleep(Duration::from_secs(1)) => panic!("refresh did not start"),
        }
        if op != "rotate" {
            store.delete("fixture").await.unwrap();
            assert!(store.resolve("fixture").await.unwrap().is_none());
        }
        if op != "delete" {
            let value = if op == "aba" { "initial" } else { "second" };
            store
                .put("fixture", &SecretValue::new(value), 11)
                .await
                .unwrap();
            assert!(
                store
                    .resolve("fixture")
                    .await
                    .unwrap()
                    .is_some_and(|current| current.expose() == value)
            );
        }
        service.release.notify_one();
        let first = timeout(Duration::from_millis(500), pending)
            .await
            .unwrap()
            .is_ok();
        let second = timeout(Duration::from_millis(500), channel.refresh_bot(None))
            .await
            .unwrap()
            .is_ok();
        let issued = service.issued.load(Ordering::SeqCst);
        let old_used = service.old_used.load(Ordering::SeqCst);
        drop(channel);
        Arc::into_inner(store)
            .unwrap()
            .checkpoint_and_close()
            .await
            .unwrap();
        assert_eq!(old_used, 0);
        assert!(!first);
        assert_eq!(second, op != "delete");
        assert_eq!(issued, if op == "delete" { 1 } else { 2 });
    }
    #[tokio::test]
    async fn credential_write_delete_restore_invalidates_inflight_token_refresh() {
        for op in ["aba", "delete", "rotate"] {
            run(op).await;
        }
    }
}

mod cross_repo_sync_revision {
    use super::*;
    use solen_channels::{FeishuChannel, FeishuDeps, media::GlobalMediaBudget};
    use solen_core::{
        policy::ToolMutability,
        ports::{
            ChannelOutboundPort, ConversationRecord, InboundDispatchPort, InboundMessage,
            LlmProviderPort, LlmRequest, LlmResponse, LlmToolCall, MuteState, StoredMessage,
            TokenUsage, ToolCallContext, ToolName, ToolOutput, ToolProvider, ToolSpec,
            VisionCapability, WebhookAdmissionRequest, WebhookHttpStatus, WebhookIngressPort,
            WebhookRequest,
        },
    };
    use solen_engine::{
        EnginePorts, EngineRuntime, IngressGuard, IngressGuardConfig, ReplyPacingDefaults,
    };
    use solen_plugins::ToolRegistry;
    use std::{
        collections::BTreeMap,
        sync::{
            Weak,
            atomic::{AtomicBool, Ordering::SeqCst},
        },
    };

    const LIMIT: Duration = Duration::from_secs(3);

    #[derive(Default)]
    struct Bridge(Mutex<Weak<EngineRuntime>>);
    impl InboundDispatchPort for Bridge {
        fn dispatch(&self, _: InboundMessage) -> BoxFuture<'_, Result<(), SolenError>> {
            panic!("direct dispatch must not be used")
        }
        fn admit_webhook(
            &self,
            request: WebhookAdmissionRequest,
        ) -> BoxFuture<'_, Result<solen_core::ports::InboundAdmissionOutcome, SolenError>> {
            let engine = self.0.lock().expect("bridge").upgrade().expect("engine");
            Box::pin(async move { engine.admit_webhook(request).await })
        }
    }

    #[derive(Default)]
    struct Fixture {
        platform: Platform,
        reads: AtomicUsize,
        writes: AtomicUsize,
        model: AtomicUsize,
        hit: Notify,
        go: Notify,
        mode: String,
        specs: Vec<ToolSpec>,
    }
    impl ImageFetchPort for Fixture {
        fn fetch_image<'a>(
            &'a self,
            _: &'a str,
            _: usize,
        ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
            panic!("text regression must not fetch images")
        }
        fn fetch_image_with_bearer<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a SecretValue,
            _: usize,
            _: Option<&'a dyn CancelTokenPort>,
        ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
            panic!("text regression must not fetch images")
        }
    }
    impl SyntheticApi for Fixture {
        fn respond<'a>(
            &'a self,
            path: &'a str,
            body: Option<&'a Value>,
            token: Option<&'a SecretValue>,
        ) -> BoxFuture<'a, Result<(StatusCode, Value), SolenError>> {
            self.platform.respond(path, body, token)
        }
    }
    impl ToolProvider for Fixture {
        fn provider_id(&self) -> &'static str {
            "mcp.fixture"
        }
        fn list_tools(&self) -> &[ToolSpec] {
            &self.specs
        }
        fn call<'a>(
            &'a self,
            _: &'a ToolCallContext,
            name: &'a str,
            _: Value,
        ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
            Box::pin(async move {
                if name == "lookup" {
                    if self.reads.fetch_add(1, SeqCst) == 0 {
                        self.hit.notify_one();
                        self.go.notified().await;
                    }
                } else {
                    assert_eq!(name, "change");
                    self.writes.fetch_add(1, SeqCst);
                }
                Ok(ToolOutput {
                    content: "ok".into(),
                    is_error: false,
                    truncated: false,
                })
            })
        }
    }
    impl LlmProviderPort for Fixture {
        fn provider_id(&self) -> &'static str {
            "mock"
        }
        fn supports_vision_for_alias(&self, _: &str) -> VisionCapability {
            VisionCapability::Supported
        }
        fn complete<'a>(
            &'a self,
            request: &'a LlmRequest,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            Box::pin(async move {
                let turn = self.model.fetch_add(1, SeqCst);
                let mut calls = Vec::new();
                if turn == 0 {
                    let second = if self.mode.starts_with("write") {
                        "change"
                    } else {
                        "lookup"
                    };
                    for (index, name) in ["lookup", second].into_iter().enumerate() {
                        assert!(request.tools.iter().any(|tool| tool.name.as_str() == name));
                        calls.push(LlmToolCall {
                            call_id: format!("c{index}"),
                            tool_name: name.into(),
                            arguments: json!({}),
                        });
                    }
                }
                Ok(LlmResponse {
                    provider_id: "mock".into(),
                    model: "mock".into(),
                    text: "answer".into(),
                    usage: TokenUsage::default(),
                    tool_calls: calls,
                })
            })
        }
    }

    struct SqliteAccess {
        db: Arc<SolenStorage>,
        armed: Arc<AtomicBool>,
        count: Arc<AtomicUsize>,
        check: Arc<Notify>,
        resume: Arc<Notify>,
    }
    impl AccessRuleRepo for SqliteAccess {
        fn resolve_access<'a>(
            &'a self,
            key: &'a ConversationKey,
            principal_id: &'a str,
        ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>> {
            self.db.resolve_access(key, principal_id)
        }
        fn upsert_rule<'a>(
            &'a self,
            rule: &'a AccessRule,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.db.upsert_rule(rule)
        }
        fn list_rules(&self) -> BoxFuture<'_, Result<Vec<AccessRule>, SolenError>> {
            self.db.list_rules()
        }
        fn access_revision(&self) -> BoxFuture<'_, Result<u64, SolenError>> {
            Box::pin(async move {
                if self.armed.load(SeqCst) && self.count.fetch_add(1, SeqCst) == 2 {
                    self.armed.store(false, SeqCst);
                    self.check.notify_one();
                    self.resume.notified().await;
                }
                self.db.access_revision().await
            })
        }
        fn sync_access_revision(&self) -> Option<u64> {
            self.db.sync_access_revision()
        }
    }

    struct SqliteConversations {
        db: Arc<SolenStorage>,
    }
    impl ConversationRepo for SqliteConversations {
        fn get<'a>(
            &'a self,
            key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
            self.db.get(key)
        }
        fn conversation_revision(
            &self,
            key: &ConversationKey,
        ) -> BoxFuture<'_, Result<Option<u64>, SolenError>> {
            self.db.conversation_revision(key)
        }
        fn sync_conversation_revision(&self, key: &ConversationKey) -> Option<u64> {
            self.db.sync_conversation_revision(key)
        }
        fn upsert<'a>(
            &'a self,
            record: &'a ConversationRecord,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.db.upsert(record)
        }
        fn set_muted<'a>(
            &'a self,
            key: &'a ConversationKey,
            state: MuteState,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.db.set_muted(key, state)
        }
        fn touch<'a>(
            &'a self,
            key: &'a ConversationKey,
            channel: ChannelKind,
            title: String,
            now: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.db.touch(key, channel, title, now)
        }
        fn has_platform_message<'a>(
            &'a self,
            key: &'a ConversationKey,
            platform_id: &'a str,
        ) -> BoxFuture<'a, Result<bool, SolenError>> {
            self.db.has_platform_message(key, platform_id)
        }
        fn append_message<'a>(
            &'a self,
            message: &'a StoredMessage,
        ) -> BoxFuture<'a, Result<i64, SolenError>> {
            self.db.append_message(message)
        }
        fn recent_messages<'a>(
            &'a self,
            key: &'a ConversationKey,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            self.db.recent_messages(key, limit)
        }
        fn messages_after<'a>(
            &'a self,
            key: &'a ConversationKey,
            after_id: i64,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            self.db.messages_after(key, after_id, limit)
        }
    }

    struct Seeded {
        dir: TempDir,
        cfg: SolenConfig,
        db: Arc<SolenStorage>,
        key: ConversationKey,
    }
    async fn open_seeded() -> Seeded {
        let dir = TempDir::new().expect("dir");
        let mut cfg = config(dir.path());
        cfg.channels.feishu.bot_open_id = Some("ou_fixture".into());
        cfg.engine.group_debounce_ms = 0;
        cfg.engine.max_inflight_turns = 1;
        cfg.engine.max_read_tool_concurrency = 1;
        let mut opt = options();
        opt.master_key = solen_storage::MasterKeySource::Explicit(
            aster_forge_crypto::MasterKey::new("synthetic-master-key-10001-abcdef0123456789")
                .expect("master key"),
        );
        let db = Arc::new(
            SolenStorage::open_with_options(&cfg.storage, Arc::new(SystemClock), opt)
                .await
                .expect("storage"),
        );
        let key = ConversationKey::parse("feishu:group:room").expect("key");
        db.touch(&key, ChannelKind::Feishu, "fixture".into(), 100)
            .await
            .expect("touch");
        db.upsert_rule(&AccessRule {
            scope_key: key.as_str().into(),
            principal_id: "ou_user".into(),
            role: PrincipalRole::Admin,
            direct_allowlisted: false,
            allowed_tools: vec!["lookup".into(), "change".into()],
            updated_unix: 100,
        })
        .await
        .expect("rule");
        Seeded { dir, cfg, db, key }
    }

    struct Harness {
        _dir: TempDir,
        db: Arc<SolenStorage>,
        key: ConversationKey,
        fixture: Arc<Fixture>,
        armed: Arc<AtomicBool>,
        check: Arc<Notify>,
        resume: Arc<Notify>,
        channel: Arc<FeishuChannel>,
        registry: Arc<ToolRegistry>,
        engine: Arc<EngineRuntime>,
        semaphore: Arc<tokio::sync::Semaphore>,
    }
    impl Harness {
        async fn open(mode: &str) -> Self {
            let Seeded { dir, cfg, db, key } = open_seeded().await;
            let specs = [
                ("lookup", ToolMutability::ReadOnly),
                ("change", ToolMutability::Mutating),
            ]
            .into_iter()
            .map(|(name, mutability)| ToolSpec {
                name: ToolName::parse(name).expect("tool name"),
                description: "test".into(),
                input_schema: json!({"type": "object"}),
                mutability,
                timeout_ms: 3000,
            })
            .collect();
            let fixture = Arc::new(Fixture {
                mode: mode.into(),
                specs,
                ..Default::default()
            });
            let armed = Arc::new(AtomicBool::new(false));
            let check = Arc::new(Notify::new());
            let resume = Arc::new(Notify::new());
            let guard = Arc::new(IngressGuard::new(
                IngressGuardConfig {
                    max_inflight_turns: 1,
                    ..Default::default()
                },
                Arc::new(SqliteAccess {
                    db: db.clone(),
                    armed: armed.clone(),
                    count: Arc::new(AtomicUsize::new(0)),
                    check: check.clone(),
                    resume: resume.clone(),
                }),
                db.clone(),
            ));
            let bridge = Arc::new(Bridge::default());
            let mut channel = FeishuChannel::new(
                cfg.channels.feishu.clone(),
                FeishuDeps {
                    secrets: db.clone(),
                    clock: Arc::new(SystemClock),
                    ingress: bridge.clone(),
                    images: fixture.clone(),
                    budget: GlobalMediaBudget::default(),
                },
            )
            .expect("channel");
            channel.use_synthetic_api(fixture.clone());
            let channel = Arc::new(channel);
            let registry = Arc::new(ToolRegistry::empty());
            registry
                .reload_mcp_providers(vec![fixture.clone()])
                .await
                .expect("providers");
            let semaphore = guard.inflight_semaphore();
            let pacing = ReplyPacingDefaults::from_engine_settings(&cfg.engine);
            let engine = Arc::new(EngineRuntime::with_ports(
                cfg.engine.clone(),
                pacing,
                guard,
                Arc::new(EnginePorts {
                    conversations: Arc::new(SqliteConversations { db: db.clone() }),
                    memory: db.clone(),
                    llm: fixture.clone(),
                    channels: BTreeMap::from([(
                        ChannelKind::Feishu,
                        channel.clone() as Arc<dyn ChannelOutboundPort>,
                    )]),
                    tools: Some(registry.clone()),
                    time_source: Arc::new(SystemClock),
                }),
            ));
            *bridge.0.lock().expect("bridge") = Arc::downgrade(&engine);
            engine.register_enricher(channel.clone(), LIMIT);
            Self {
                _dir: dir,
                db,
                key,
                fixture,
                armed,
                check,
                resume,
                channel,
                registry,
                engine,
                semaphore,
            }
        }

        async fn submit_event(&self) {
            let payload = serde_json::to_vec(&event("sync", None)).expect("event");
            let response = self
                .channel
                .handle_webhook(WebhookRequest {
                    body: &payload,
                    signature: None,
                    nonce: None,
                    timestamp: None,
                    auxiliary: None,
                })
                .await
                .expect("webhook");
            assert_eq!(response.status, WebhookHttpStatus::Ok);
            assert_eq!(
                serde_json::from_str::<Value>(&response.body)
                    .expect("body")
                    .pointer("/msg"),
                Some(&json!("accepted"))
            );
        }

        async fn close(self) {
            let Self {
                _dir,
                db,
                key: _,
                fixture: _,
                armed: _,
                check: _,
                resume: _,
                channel,
                registry,
                engine,
                semaphore: _,
            } = self;
            drop(engine);
            drop(channel);
            registry.shutdown().await;
            Arc::into_inner(db)
                .expect("unique storage")
                .checkpoint_and_close()
                .await
                .expect("close");
        }
    }

    async fn run(mode: &str) {
        let harness = Harness::open(mode).await;
        harness.submit_event().await;
        timeout(LIMIT, harness.fixture.hit.notified())
            .await
            .expect("first tool");
        harness.armed.store(true, SeqCst);
        harness.fixture.go.notify_one();
        timeout(LIMIT, harness.check.notified())
            .await
            .expect("last access read");
        let access_before = harness.db.sync_access_revision().expect("access token");
        let conversation_before = harness
            .db
            .sync_conversation_revision(&harness.key)
            .expect("conversation token");
        if mode.ends_with("mute") {
            harness
                .db
                .set_muted(&harness.key, MuteState::Muted)
                .await
                .expect("mute");
            assert_eq!(harness.db.sync_access_revision(), Some(access_before));
            assert_ne!(
                harness.db.sync_conversation_revision(&harness.key),
                Some(conversation_before)
            );
        }
        harness.resume.notify_one();
        timeout(LIMIT, harness.engine.shutdown(Duration::from_secs(2)))
            .await
            .expect("shutdown");
        assert_eq!(harness.semaphore.available_permits(), 1);
        assert_eq!(harness.engine.active_actor_count(), 0);
        let reads = harness.fixture.reads.load(SeqCst);
        let writes = harness.fixture.writes.load(SeqCst);
        let outbound = harness
            .fixture
            .platform
            .replies
            .lock()
            .expect("replies")
            .len();
        let mute = mode.ends_with("mute");
        let expected = if mode.starts_with("write") {
            (1, usize::from(!mute), usize::from(!mute))
        } else {
            (if mute { 1 } else { 2 }, 0, usize::from(!mute))
        };
        assert_eq!((reads, writes, outbound), expected, "mode={mode}");
        harness.close().await;
    }

    #[tokio::test]
    async fn cross_repo_sync_revision_blocks_tool_after_last_access_wait() {
        for mode in ["read_control", "read_mute", "write_control", "write_mute"] {
            run(mode).await;
        }
    }
}

mod sqlite_dual_sync_enrichment {
    use super::*;
    use solen_channels::{FeishuChannel, FeishuDeps, media::GlobalMediaBudget};
    use solen_core::{
        content::ContentBlock,
        ports::{
            AccessRule, AccessRuleRepo, ChannelOutboundPort, ConversationRecord, ConversationRepo,
            InboundAdmissionOutcome, InboundDispatchPort, InboundMessage, LlmProviderPort,
            LlmRequest, LlmResponse, LlmStreamSink, MuteState, StoredMessage, TokenUsage,
            VisionCapability, WebhookAdmissionRequest, WebhookHttpStatus, WebhookIngressPort,
            WebhookRequest,
        },
    };
    use solen_engine::{
        EnginePorts, EngineRuntime, IngressGuard, IngressGuardConfig, ReplyPacingDefaults,
    };
    use std::{
        collections::BTreeMap,
        sync::{
            Weak,
            atomic::{AtomicBool, Ordering::SeqCst},
        },
    };

    const LIMIT: Duration = Duration::from_secs(3);

    #[derive(Default)]
    struct Bridge(Mutex<Weak<EngineRuntime>>);
    impl InboundDispatchPort for Bridge {
        fn dispatch(&self, _: InboundMessage) -> BoxFuture<'_, Result<(), SolenError>> {
            panic!("direct dispatch must not be used")
        }
        fn admit_webhook(
            &self,
            request: WebhookAdmissionRequest,
        ) -> BoxFuture<'_, Result<InboundAdmissionOutcome, SolenError>> {
            let engine = self.0.lock().expect("bridge").upgrade().expect("engine");
            Box::pin(async move { engine.admit_webhook(request).await })
        }
    }

    #[derive(Default)]
    struct Gate {
        armed: AtomicBool,
        triggered: AtomicBool,
        count: AtomicUsize,
        hit: Notify,
        go: Notify,
        recheck: Notify,
    }

    struct GatedStore {
        db: Arc<SolenStorage>,
        gate: Arc<Gate>,
        hide_access: bool,
        hide_conversation: bool,
    }

    impl AccessRuleRepo for GatedStore {
        fn resolve_access<'a>(
            &'a self,
            key: &'a ConversationKey,
            principal: &'a str,
        ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>> {
            self.db.resolve_access(key, principal)
        }
        fn upsert_rule<'a>(
            &'a self,
            rule: &'a AccessRule,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.db.upsert_rule(rule)
        }
        fn list_rules(&self) -> BoxFuture<'_, Result<Vec<AccessRule>, SolenError>> {
            self.db.list_rules()
        }
        fn access_revision(&self) -> BoxFuture<'_, Result<u64, SolenError>> {
            Box::pin(async move {
                let revision = self.db.access_revision().await?;
                if self.gate.triggered.load(SeqCst) {
                    self.gate.recheck.notify_one();
                }
                if self.gate.armed.load(SeqCst) && self.gate.count.fetch_add(1, SeqCst) == 2 {
                    self.gate.armed.store(false, SeqCst);
                    self.gate.triggered.store(true, SeqCst);
                    self.gate.hit.notify_one();
                    self.gate.go.notified().await;
                }
                Ok(revision)
            })
        }
        fn sync_access_revision(&self) -> Option<u64> {
            if self.hide_access {
                None
            } else {
                self.db.sync_access_revision()
            }
        }
    }

    impl ConversationRepo for GatedStore {
        fn get<'a>(
            &'a self,
            key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
            self.db.get(key)
        }
        fn upsert<'a>(
            &'a self,
            record: &'a ConversationRecord,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.db.upsert(record)
        }
        fn set_muted<'a>(
            &'a self,
            key: &'a ConversationKey,
            state: MuteState,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.db.set_muted(key, state)
        }
        fn touch<'a>(
            &'a self,
            key: &'a ConversationKey,
            channel: ChannelKind,
            title: String,
            now: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.db.touch(key, channel, title, now)
        }
        fn has_platform_message<'a>(
            &'a self,
            key: &'a ConversationKey,
            platform_id: &'a str,
        ) -> BoxFuture<'a, Result<bool, SolenError>> {
            self.db.has_platform_message(key, platform_id)
        }
        fn append_message<'a>(
            &'a self,
            message: &'a StoredMessage,
        ) -> BoxFuture<'a, Result<i64, SolenError>> {
            self.db.append_message(message)
        }
        fn recent_messages<'a>(
            &'a self,
            key: &'a ConversationKey,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            self.db.recent_messages(key, limit)
        }
        fn messages_after<'a>(
            &'a self,
            key: &'a ConversationKey,
            after_id: i64,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            self.db.messages_after(key, after_id, limit)
        }
        fn conversation_revision(
            &self,
            key: &ConversationKey,
        ) -> BoxFuture<'_, Result<Option<u64>, SolenError>> {
            self.db.conversation_revision(key)
        }
        fn sync_conversation_revision(&self, key: &ConversationKey) -> Option<u64> {
            if self.hide_conversation {
                None
            } else {
                self.db.sync_conversation_revision(key)
            }
        }
    }

    #[derive(Clone, Copy)]
    enum SyncVisibility {
        Dual,
        MissingAccess,
        MissingConversation,
        MissingBoth,
    }

    impl SyncVisibility {
        fn hides_access(self) -> bool {
            matches!(self, Self::MissingAccess | Self::MissingBoth)
        }

        fn hides_conversation(self) -> bool {
            matches!(self, Self::MissingConversation | Self::MissingBoth)
        }
    }

    #[derive(Default)]
    struct Fixture {
        downloads: AtomicUsize,
        first_started: Notify,
        proceed: Notify,
        quotes: AtomicUsize,
        replies: AtomicUsize,
        calls: AtomicUsize,
        prompts: Mutex<Vec<String>>,
    }

    impl ImageFetchPort for Fixture {
        fn fetch_image<'a>(
            &'a self,
            _: &'a str,
            _: usize,
        ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
            panic!("feishu image enrichment must use bearer fetch")
        }
        fn fetch_image_with_bearer<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a SecretValue,
            _: usize,
            _: Option<&'a dyn CancelTokenPort>,
        ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
            Box::pin(async move {
                let n = self.downloads.fetch_add(1, SeqCst).saturating_add(1);
                if n == 1 {
                    self.first_started.notify_one();
                    self.proceed.notified().await;
                }
                Ok(
                    BoundedImage::new("image/png", b"\x89PNG\r\n\x1a\nfixture".to_vec())
                        .expect("image"),
                )
            })
        }
    }

    impl SyntheticApi for Fixture {
        fn respond<'a>(
            &'a self,
            path: &'a str,
            body: Option<&'a Value>,
            token: Option<&'a SecretValue>,
        ) -> BoxFuture<'a, Result<(StatusCode, Value), SolenError>> {
            Box::pin(async move {
                if path == "/open-apis/auth/v3/tenant_access_token/internal" {
                    assert_eq!(body.expect("token request")["app_id"], "fixture");
                    return Ok((
                        StatusCode::OK,
                        json!({"code":0,"tenant_access_token":"synthetic-tenant","expire":7200}),
                    ));
                }
                assert_eq!(token.expect("authenticated").expose(), "synthetic-tenant");
                if path == "/open-apis/bot/v3/info" {
                    return Ok((
                        StatusCode::OK,
                        json!({"code":0,"bot":{"open_id":"ou_fixture"}}),
                    ));
                }
                let id = path
                    .strip_prefix("/open-apis/im/v1/messages/")
                    .expect("message API");
                if let Some(mid) = id.strip_suffix("/reply") {
                    assert!(
                        body.expect("reply")["content"]
                            .as_str()
                            .expect("content")
                            .contains("answer")
                    );
                    self.replies.fetch_add(1, SeqCst);
                    Ok((
                        StatusCode::OK,
                        json!({"code":0,"data":{"message_id":format!("reply_{mid}")}}),
                    ))
                } else {
                    self.quotes.fetch_add(1, SeqCst);
                    Ok((
                        StatusCode::OK,
                        json!({"code":0,"data":{"items":[{"message_id":id,"chat_id":"room","body":{"content":json!({"text":format!("preview_{id}")}).to_string()}}]}}),
                    ))
                }
            })
        }
    }

    impl LlmProviderPort for Fixture {
        fn provider_id(&self) -> &'static str {
            "mock"
        }
        fn supports_vision_for_alias(&self, _: &str) -> VisionCapability {
            VisionCapability::Supported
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
                self.calls.fetch_add(1, SeqCst);
                let mut prompt = String::new();
                for message in &request.messages {
                    for block in &message.blocks {
                        match block {
                            ContentBlock::Text { text } => {
                                prompt.push_str(text);
                                prompt.push('\n');
                            }
                            ContentBlock::QuoteRef { preview, .. } => {
                                if let Some(preview) = preview {
                                    prompt.push_str(preview);
                                    prompt.push('\n');
                                }
                            }
                            ContentBlock::ImageRef { .. } | ContentBlock::Image { .. } => {}
                        }
                    }
                }
                self.prompts.lock().expect("prompts").push(prompt);
                Ok(LlmResponse {
                    provider_id: "mock".into(),
                    model: "mock".into(),
                    text: "answer".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                })
            })
        }
    }

    fn rich_event() -> Value {
        let content = json!({
            "zh_cn": {
                "title": "",
                "content": [[
                    {"tag": "text", "text": "rich_prompt"},
                    {"tag": "img", "image_key": "image_a"},
                    {"tag": "img", "image_key": "image_b"}
                ]]
            }
        });
        json!({
            "schema": "2.0",
            "header": {
                "event_type": "im.message.receive_v1",
                "app_id": "fixture",
                "event_id": "rich",
                "token": "synthetic-token"
            },
            "event": {
                "sender": {"sender_type": "user", "sender_id": {"open_id": "ou_user"}},
                "message": {
                    "message_id": "richmsg",
                    "chat_type": "group",
                    "chat_id": "room",
                    "parent_id": "owned",
                    "mentions": [{"id": {"open_id": "ou_fixture"}}],
                    "message_type": "post",
                    "content": content.to_string()
                }
            }
        })
    }

    struct Harness {
        _dir: TempDir,
        db: Arc<SolenStorage>,
        key: ConversationKey,
        gate: Arc<Gate>,
        fixture: Arc<Fixture>,
        channel: Arc<FeishuChannel>,
        engine: Arc<EngineRuntime>,
    }

    impl Harness {
        async fn open(visibility: SyncVisibility) -> Self {
            let hide_access = visibility.hides_access();
            let hide_conversation = visibility.hides_conversation();
            let dir = TempDir::new().expect("dir");
            let mut cfg = config(dir.path());
            cfg.channels.feishu.bot_open_id = Some("ou_fixture".into());
            cfg.engine.group_debounce_ms = 0;
            cfg.engine.max_inflight_turns = 1;
            let mut opt = options();
            opt.master_key = solen_storage::MasterKeySource::Explicit(
                aster_forge_crypto::MasterKey::new("synthetic-master-key-10001-abcdef0123456789")
                    .expect("master key"),
            );
            let db = Arc::new(
                SolenStorage::open_with_options(&cfg.storage, Arc::new(SystemClock), opt)
                    .await
                    .expect("storage"),
            );
            let key = ConversationKey::parse("feishu:group:room").expect("key");
            db.touch(&key, ChannelKind::Feishu, "fixture".into(), 100)
                .await
                .expect("touch");
            db.upsert_rule(&AccessRule {
                scope_key: key.as_str().into(),
                principal_id: "ou_user".into(),
                role: PrincipalRole::Member,
                direct_allowlisted: false,
                allowed_tools: vec![],
                updated_unix: 100,
            })
            .await
            .expect("rule");
            let gate = Arc::new(Gate::default());
            let store = Arc::new(GatedStore {
                db: db.clone(),
                gate: gate.clone(),
                hide_access,
                hide_conversation,
            });
            let fixture = Arc::new(Fixture::default());
            let bridge = Arc::new(Bridge::default());
            let mut channel = FeishuChannel::new(
                cfg.channels.feishu.clone(),
                FeishuDeps {
                    secrets: db.clone(),
                    clock: Arc::new(SystemClock),
                    ingress: bridge.clone(),
                    images: fixture.clone(),
                    budget: GlobalMediaBudget::default(),
                },
            )
            .expect("channel");
            channel.use_synthetic_api(fixture.clone());
            let channel = Arc::new(channel);
            let access: Arc<dyn AccessRuleRepo> = store.clone();
            let conversations: Arc<dyn ConversationRepo> = store;
            let guard = Arc::new(IngressGuard::new(
                IngressGuardConfig {
                    max_inflight_turns: 1,
                    rate_limit_burst: 64,
                    ..IngressGuardConfig::default()
                },
                access,
                db.clone(),
            ));
            let pacing = ReplyPacingDefaults::from_engine_settings(&cfg.engine);
            let engine = Arc::new(EngineRuntime::with_ports(
                cfg.engine.clone(),
                pacing,
                guard,
                Arc::new(EnginePorts {
                    conversations,
                    memory: db.clone(),
                    llm: fixture.clone(),
                    channels: BTreeMap::from([(
                        ChannelKind::Feishu,
                        channel.clone() as Arc<dyn ChannelOutboundPort>,
                    )]),
                    tools: None,
                    time_source: Arc::new(SystemClock),
                }),
            ));
            *bridge.0.lock().expect("bridge") = Arc::downgrade(&engine);
            engine.register_enricher(channel.clone(), LIMIT);
            Self {
                _dir: dir,
                db,
                key,
                gate,
                fixture,
                channel,
                engine,
            }
        }

        async fn submit(&self) {
            let payload = serde_json::to_vec(&rich_event()).expect("event");
            let response = self
                .channel
                .handle_webhook(WebhookRequest {
                    body: &payload,
                    signature: None,
                    nonce: None,
                    timestamp: None,
                    auxiliary: None,
                })
                .await
                .expect("webhook");
            assert_eq!(response.status, WebhookHttpStatus::Ok);
            assert_eq!(
                serde_json::from_str::<Value>(&response.body)
                    .expect("body")
                    .pointer("/msg"),
                Some(&json!("accepted"))
            );
        }

        async fn shutdown(&self) {
            timeout(LIMIT, self.engine.shutdown(Duration::from_secs(2)))
                .await
                .expect("shutdown");
            assert_eq!(self.engine.active_actor_count(), 0);
        }

        async fn close(self) {
            let Self {
                _dir,
                db,
                key: _,
                gate: _,
                fixture: _,
                channel,
                engine,
            } = self;
            drop(engine);
            drop(channel);
            Arc::into_inner(db)
                .expect("unique storage")
                .checkpoint_and_close()
                .await
                .expect("close");
        }
    }

    async fn run(effect: &str) {
        let h = Harness::open(SyncVisibility::Dual).await;
        h.submit().await;
        timeout(LIMIT, h.fixture.first_started.notified())
            .await
            .expect("first download started");
        assert_eq!(h.fixture.downloads.load(SeqCst), 1);
        if effect == "control" {
            h.fixture.proceed.notify_one();
            timeout(LIMIT, async {
                while h.fixture.calls.load(SeqCst) == 0 || h.fixture.replies.load(SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("reply completed");
        } else {
            h.gate.armed.store(true, SeqCst);
            h.fixture.proceed.notify_one();
            timeout(LIMIT, h.gate.hit.notified())
                .await
                .expect("second policy check paused");
            assert_eq!(h.fixture.downloads.load(SeqCst), 1);
            let access_before = h.db.sync_access_revision().expect("access sync");
            let conversation_before =
                h.db.sync_conversation_revision(&h.key)
                    .expect("conversation sync");
            if effect == "mute" {
                h.db.set_muted(&h.key, MuteState::Muted)
                    .await
                    .expect("mute");
            } else {
                assert_eq!(effect, "block");
                h.db.upsert_rule(&AccessRule {
                    scope_key: h.key.as_str().into(),
                    principal_id: "ou_user".into(),
                    role: PrincipalRole::Blocked,
                    direct_allowlisted: false,
                    allowed_tools: vec![],
                    updated_unix: 200,
                })
                .await
                .expect("block");
            }
            let access_after = h.db.sync_access_revision().expect("access sync");
            let conversation_after =
                h.db.sync_conversation_revision(&h.key)
                    .expect("conversation sync");
            if effect == "mute" {
                assert_eq!(access_after, access_before);
                assert_ne!(conversation_after, conversation_before);
            } else {
                assert_ne!(access_after, access_before);
                assert_eq!(conversation_after, conversation_before);
            }
            h.gate.go.notify_one();
            timeout(LIMIT, h.gate.recheck.notified())
                .await
                .expect("post-enrichment freshness check started");
        }
        h.shutdown().await;
        let downloads = h.fixture.downloads.load(SeqCst);
        let quotes = h.fixture.quotes.load(SeqCst);
        let models = h.fixture.calls.load(SeqCst);
        let replies = h.fixture.replies.load(SeqCst);

        match effect {
            "control" => {
                assert_eq!((downloads, quotes, models, replies), (2, 1, 1, 1));
                let prompts = h.fixture.prompts.lock().expect("prompts");
                let prompt = prompts.first().expect("prompt");
                assert!(prompt.contains("rich_prompt"));
                assert!(prompt.contains("preview_owned"));
            }
            "mute" | "block" => {
                assert_eq!((downloads, models, replies), (1, 0, 0));
            }
            _ => panic!("unknown effect"),
        }
        h.close().await;
    }

    async fn run_missing(visibility: SyncVisibility) {
        let h = Harness::open(visibility).await;
        h.submit().await;
        timeout(LIMIT, async {
            while h.fixture.calls.load(SeqCst) == 0 || h.fixture.replies.load(SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reply completed");
        h.shutdown().await;
        let downloads = h.fixture.downloads.load(SeqCst);
        let quotes = h.fixture.quotes.load(SeqCst);
        let models = h.fixture.calls.load(SeqCst);
        let replies = h.fixture.replies.load(SeqCst);

        assert_eq!((downloads, quotes, models, replies), (0, 0, 1, 1));
        {
            let prompts = h.fixture.prompts.lock().expect("prompts");
            let prompt = prompts.first().expect("prompt");
            assert!(prompt.contains("rich_prompt"));
            assert!(!prompt.contains("preview_owned"));
        }
        h.close().await;
    }

    #[tokio::test]
    async fn sqlite_dual_sync_enrichment_downloads_and_policy_blocks() {
        for effect in ["control", "mute", "block"] {
            run(effect).await;
        }
    }

    #[tokio::test]
    async fn sqlite_missing_sync_tokens_skip_external_downloads_and_reply_with_plain_text() {
        run_missing(SyncVisibility::MissingAccess).await;
        run_missing(SyncVisibility::MissingConversation).await;
        run_missing(SyncVisibility::MissingBoth).await;
    }
}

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

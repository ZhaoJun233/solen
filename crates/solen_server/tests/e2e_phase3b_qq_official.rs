//! Fixed-time Ed25519 vectors signed independently over timestamp || raw HTTP body.
use aster_forge_utils::time::TimeSource;
use axum::{Json, Router, routing::post};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use solen_channels::{ImageFetchError, ImageFetchPort, qq_official::SyntheticApi};
use solen_core::{
    channel::{ChannelKind, ConversationKey},
    config::{
        FeishuConfig, ModelRouteCandidate, OneBotConnectionMode, ProviderEndpointConfig,
        ProviderProtocol, QqOfficialConfig, SolenConfig,
    },
    content::{BoundedImage, ContentBlock},
    error::SolenError,
    policy::{PrincipalRole, ToolMutability},
    ports::{
        AccessRule, AccessRuleRepo, BoxFuture, ConversationRepo, MemoryFact, MemoryRepo,
        OutboundMessage, ToolCallContext, ToolName, ToolOutput, ToolProvider, ToolSpec,
    },
};
use solen_server::{PreparedServer, prepare_server_with_synthetic_qq};
use solen_storage::{SolenStorage, StorageOpenOptions};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tempfile::TempDir;
use tokio::{net::TcpListener, sync::Notify, time::timeout};

const CONTROL: &str = "synthetic-control-10001";
const GROUP_KEY: &str = "official:group:room";
struct Clock;
impl TimeSource for Clock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000, 0).expect("clock")
    }
}
struct Callback(&'static str, &'static str);
const CHALLENGE: Callback = Callback(
    r#"{"op":13,"d":{"plain_token":"fixture","event_ts":"123"}}"#,
    "86ecf7499bb5177b845d4a692f4cda583198c4e9aac6c0d423d37be3daf4dd91d4dde24c1c78a1fa927bbd6833f97030a69829ef8973fd1e7f5f72e6e8d39d09",
);
const ANSWER: &str = "53277326e8547e8c806758f29d39eb5ec7b73c88993f787c5d55afb6dbeb489dccbf2392efed26c1d17dda471f71bf17a92edccaa45e2d1135e4245c2ddf5102";
const GROUP: Callback = Callback(
    r#"{"op":0,"t":"GROUP_AT_MESSAGE_CREATE","d":{"timestamp":"2023-11-14T22:13:20Z","id":"GROUP","group_openid":"room","author":{"member_openid":"member"},"content":"prompt_GROUP","attachments":[{"content_type":"image/png","url":"https://example.com/image"}]}}"#,
    "d50081df496e87538c63a8316a72d0d6abe8b385b55d15a01f63006590d5109c911a39530518419c156fc199adfef835bbb0e4d05f4348cbba14901161c4750f",
);
const OLD: Callback = Callback(
    r#"{"op":0,"t":"GROUP_AT_MESSAGE_CREATE","d":{"timestamp":"2023-11-14T22:13:20Z","id":"OLD","group_openid":"room","author":{"member_openid":"member"},"content":"prompt_OLD"}}"#,
    "531f6892b455542c15abf9b3c9cb82ece2ca85333f28ed3694597515e9bbb67bbce308a29f3d9336e7d041a0da0d06856d5f639b1716c3c8006a28a9c649140a",
);
const BLOCK: Callback = Callback(
    r#"{"op":0,"t":"GROUP_AT_MESSAGE_CREATE","d":{"timestamp":"2023-11-14T22:13:20Z","id":"BLOCK","group_openid":"room","author":{"member_openid":"member"},"content":"prompt_BLOCK"}}"#,
    "3f428b19929843ca0533a73a3293716b417fff7be83a46ecf54ddcd98dcc6e2e83c9292cd587c3c8d381f3fcd6e58b555777e1e927db08ae30058ff05bc0970b",
);
const MCP: Callback = Callback(
    r#"{"op":0,"t":"GROUP_AT_MESSAGE_CREATE","d":{"timestamp":"2023-11-14T22:13:20Z","id":"MCP","group_openid":"room","author":{"member_openid":"member"},"content":"prompt_MCP"}}"#,
    "8474382dc78b28cddb20436e890a6a1a8feac4f365bc0d4811ae85f3d00d866cf9b54fba60409020d22b6a916ed3c9323e10afe6b366b5dc4905ea51f162bc04",
);
const DENIED: Callback = Callback(
    r#"{"op":0,"t":"GROUP_AT_MESSAGE_CREATE","d":{"timestamp":"2023-11-14T22:13:20Z","id":"DENIED","group_openid":"room","author":{"member_openid":"member"},"content":"prompt_DENIED"}}"#,
    "f8c93151ca39ff19ec2ad981f1d9f4f8f027065ba5185ad6a211e47cf2059bc154f2ce8a8bdfaff3468614452a5c84f5634070a83e7d8eaba95c347265fdc203",
);
const DM: Callback = Callback(
    r#"{"op":0,"t":"C2C_MESSAGE_CREATE","d":{"timestamp":"2023-11-14T22:13:20Z","id":"DM","author":{"user_openid":"peer"},"content":"prompt_DM"}}"#,
    "de2d63a8b04d70dd466ed0962357be1741478ad609798a9f92435d48613fb624db44de6186b84bf5e458a552c4743d677dd29fb94ca5665daf96d41255c4ae09",
);
const REVOKE: Callback = Callback(
    r#"{"op":0,"t":"GROUP_DEL_ROBOT","d":{"timestamp":"2023-11-14T22:13:20Z","group_openid":"room"}}"#,
    "e0996f3703292d444084bba15f2807474352e253b9fe4de070e19fd8bf1b7ec9a00e2ec57b47034bd047e140e799f1eeda8833f4d9ce072f6a21312851889404",
);

impl Callback {
    async fn post(&self, base: &str, signature: Option<&str>) -> reqwest::Response {
        let req = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client")
            .post(format!("{base}/qq-hook"))
            .header("content-type", "application/json")
            .body(self.0);
        let req = if let Some(sig) = signature {
            req.header("x-signature-timestamp", "1700000000")
                .header("x-signature-ed25519", sig)
                .header("x-bot-appid", "10001")
        } else {
            req
        };
        req.send().await.expect("callback")
    }
    async fn ack(&self, base: &str) {
        let v = self
            .post(base, Some(self.1))
            .await
            .error_for_status()
            .expect("status")
            .json::<Value>()
            .await
            .expect("json");
        assert_eq!(v, json!({"op":12,"d":0}));
    }
}
#[derive(Default)]
struct Platform {
    tokens: AtomicUsize,
    images: AtomicUsize,
    sent: Mutex<Vec<Value>>,
    prompts: Mutex<Vec<String>>,
    segmented: Notify,
    paused: Notify,
    resume: Notify,
    completed: Notify,
}
impl ImageFetchPort for Platform {
    fn fetch_image<'a>(
        &'a self,
        _: &'a str,
        _: usize,
    ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
        self.images.fetch_add(1, Ordering::Relaxed);
        Box::pin(async {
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
        message: Option<&'a Value>,
    ) -> BoxFuture<'a, (u16, Value)> {
        Box::pin(async move {
            let Some(body) = message else {
                assert_eq!(path, "/app/getAppAccessToken");
                self.tokens.fetch_add(1, Ordering::Relaxed);
                return (
                    200,
                    json!({"access_token":"synthetic-issued","expires_in":"7200"}),
                );
            };
            let id = body["msg_id"].as_str().expect("trigger");
            let seq = body["msg_seq"].as_u64().expect("seq");
            assert_eq!(
                path,
                if id == "DM" {
                    "/v2/users/peer/messages"
                } else {
                    "/v2/groups/room/messages"
                }
            );
            self.sent.lock().expect("sent").push(body.clone());
            match (id, seq) {
                ("GROUP", 1) => return (403, json!({"code":304_036})),
                ("GROUP", 3) => self.completed.notify_one(),
                ("BLOCK", 2) => {
                    self.segmented.notify_one();
                    std::future::pending::<()>().await;
                }
                _ => {}
            }
            (200, json!({"id":format!("response_{id}_{seq}")}))
        })
    }
}
fn options() -> StorageOpenOptions {
    StorageOpenOptions {
        env_lookup: Some(Arc::new(|k| match k {
            "QQ" => Some("synthetic-qq".into()),
            "BLANK" => Some("  ".into()),
            "TOKEN" => Some("synthetic-token".into()),
            "SOLEN_CONTROL_TOKEN" => Some(CONTROL.into()),
            _ => None,
        })),
        ..StorageOpenOptions::default()
    }
}
fn config(dir: &TempDir) -> SolenConfig {
    let mut c = SolenConfig::default();
    dir.path().clone_into(&mut c.storage.data_dir);
    c.server.port = 0;
    c.server.control_token_ref = Some("${SOLEN_CONTROL_TOKEN}".into());
    c.engine.group_debounce_ms = 0;
    c.engine.shutdown_grace_secs = 1;
    c.channels.qq_official = QqOfficialConfig {
        enabled: true,
        app_id: Some("10001".into()),
        client_secret_ref: Some("${QQ}".into()),
        webhook_path: "/qq-hook".into(),
        max_outbound_chars: 100,
        enable_markdown: true,
        ..QqOfficialConfig::default()
    };
    c
}
async fn model(c: &mut SolenConfig, p: Arc<Platform>) -> tokio::task::JoinHandle<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    c.providers.push(ProviderEndpointConfig {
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
    c.models.insert(
        "default".into(),
        vec![ModelRouteCandidate {
            provider_id: "mock".into(),
            model: None,
        }],
    );
    let app=Router::new().route("/v1/chat/completions",post(move |Json(body):Json<Value>| async move {
    let prompt=body.to_string();
    p.prompts.lock().expect("prompts").push(prompt.clone());
    let chunk=if prompt.contains("prompt_MCP") && !prompt.contains("tool_call_id") {
        p.paused.notify_one(); p.resume.notified().await;
        json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_fixture","type":"function","function":{"name":"lookup","arguments":"{}"}}]},"finish_reason":"tool_calls"}]})
    } else {
        let text=if prompt.contains("prompt_BLOCK") {"b".repeat(350)} else if prompt.contains("prompt_GROUP") {"a".repeat(140)} else {"answer".into()};
        json!({"choices":[{"delta":{"content":text},"finish_reason":"stop"}]})
    };
    ([("content-type","text/event-stream")],format!("data: {chunk}\n\ndata: [DONE]\n\n"))
 }));
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("model");
    })
}
async fn prepare(c: &SolenConfig, p: &Arc<Platform>) -> PreparedServer {
    prepare_server_with_synthetic_qq(c, Arc::new(Clock), options(), p.clone())
        .await
        .expect("prepare")
}
async fn grant(store: &SolenStorage, scope: &str) {
    store
        .upsert_rule(&AccessRule {
            scope_key: scope.into(),
            principal_id: "*".into(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: vec![],
            updated_unix: 1,
        })
        .await
        .expect("grant");
}
async fn wait(signal: &Notify) {
    timeout(Duration::from_secs(5), signal.notified())
        .await
        .expect("barrier");
}
fn key(scope: &str) -> ConversationKey {
    ConversationKey::parse(scope).expect("key")
}
fn reply(id: Option<&str>) -> OutboundMessage {
    OutboundMessage {
        conversation_key: key(GROUP_KEY),
        reply_to_message_id: id.map(str::to_owned),
        blocks: vec![ContentBlock::Text {
            text: "synthetic".into(),
        }],
    }
}
#[tokio::test]
async fn startup_fails_closed_and_three_channels_are_ready_before_token_fetch() {
    for reference in ["${ABSENT}", "${BLANK}", "missing-key"] {
        let dir = TempDir::new().expect("dir");
        let mut c = config(&dir);
        c.channels.qq_official.client_secret_ref = Some(reference.into());
        assert!(matches!(
            solen_server::prepare_server_with_storage_options(&c, Arc::new(Clock), options()).await,
            Err(solen_server::ServerError::Channel(_))
        ));
    }
    let dir = TempDir::new().expect("dir");
    let mut c = config(&dir);
    let p = Arc::new(Platform::default());
    let mock = model(&mut c, p.clone()).await;
    c.channels.feishu = FeishuConfig {
        enabled: true,
        app_id: Some("fixture".into()),
        app_secret_ref: Some("${TOKEN}".into()),
        bot_open_id: Some("ou_fixture".into()),
        allow_unencrypted_verification_token: true,
        verification_token_ref: Some("${TOKEN}".into()),
        ..FeishuConfig::default()
    };
    c.channels.onebot_v11.enabled = true;
    c.channels.onebot_v11.mode = OneBotConnectionMode::HttpOnly;
    c.channels.onebot_v11.http_api_url = Some("https://example.com".into());
    let server = prepare(&c, &p).await;
    let router = server.channel_router().clone();
    assert_eq!(router.channel_map().len(), 4);
    for (kind, port) in router.channel_map() {
        if kind != ChannelKind::QqOfficial {
            assert!(port.send(&reply(Some("GROUP"))).await.is_err());
        }
    }
    assert!(router.send_routed(&reply(None)).await.is_err());
    let base = format!("http://{}", server.local_addr());
    let stop = server.shutdown_token();
    let run = tokio::spawn(server.run());
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let ready = client
        .get(format!("{base}/readyz"))
        .send()
        .await
        .expect("ready")
        .error_for_status()
        .expect("status")
        .json::<Value>()
        .await
        .expect("json");
    for name in ["channel.qq_official", "channel.feishu", "onebot_v11"] {
        assert_eq!(
            ready.pointer(&format!("/components/{name}")),
            Some(&Value::Bool(true))
        );
    }
    let challenge = client
        .post(format!("{base}/channels/feishu/webhook"))
        .json(&json!({"type":"url_verification","token":"synthetic-token","challenge":"fixture"}))
        .send()
        .await
        .expect("challenge")
        .json::<Value>()
        .await
        .expect("json");
    assert_eq!(challenge, json!({"challenge":"fixture"}));
    assert_eq!(CHALLENGE.post(&base, None).await.status(), 401);
    assert_eq!(CHALLENGE.post(&base, Some(DM.1)).await.status(), 401);
    assert_eq!(
        CHALLENGE
            .post(&base, Some(CHALLENGE.1))
            .await
            .json::<Value>()
            .await
            .expect("json"),
        json!({"plain_token":"fixture","signature":ANSWER})
    );
    assert_eq!(p.tokens.load(Ordering::Relaxed), 0);
    stop.cancel();
    run.await.expect("join").expect("stop");
    mock.abort();
}
#[tokio::test]
async fn passive_delivery_dedup_format_fallback_and_tombstone() {
    let dir = TempDir::new().expect("dir");
    let mut c = config(&dir);
    let p = Arc::new(Platform::default());
    let mock = model(&mut c, p.clone()).await;
    let server = prepare(&c, &p).await;
    let router = server.channel_router().clone();
    grant(server.storage(), GROUP_KEY).await;
    grant(server.storage(), "official:dm:peer").await;
    let base = format!("http://{}", server.local_addr());
    let stop = server.shutdown_token();
    let run = tokio::spawn(server.run());
    GROUP.ack(&base).await;
    wait(&p.completed).await;
    GROUP.ack(&base).await;
    REVOKE.ack(&base).await;
    OLD.ack(&base).await;
    for id in ["GROUP", "OLD"] {
        assert!(router.send_routed(&reply(Some(id))).await.is_err());
    }
    drop(router);
    DM.ack(&base).await;
    stop.cancel();
    run.await.expect("join").expect("stop");
    mock.abort();
    assert_eq!(p.images.load(Ordering::Relaxed), 1);
    let sent = p.sent.lock().expect("sent").clone();
    let [md, first, second, dm] = sent.as_slice() else {
        panic!("expected fallback, two plain segments, and DM: {sent:?}")
    };
    for (body, seq, kind) in [(md, 1, 2), (first, 2, 0), (second, 3, 0), (dm, 1, 2)] {
        assert_eq!(body["msg_seq"], seq);
        assert_eq!(body["msg_type"], kind);
    }
    assert_eq!(
        md.pointer("/markdown/content").expect("markdown"),
        &first["content"]
    );
    assert_eq!(dm["msg_id"], "DM");
    let store = SolenStorage::open_with_options(&c.storage, Arc::new(Clock), options())
        .await
        .expect("store");
    for (scope, expected) in [
        (GROUP_KEY, "a".repeat(140)),
        ("official:dm:peer", "answer".into()),
    ] {
        let history = store
            .recent_messages(&key(scope), 10)
            .await
            .expect("history");
        assert_eq!(history.len(), 2);
        assert!(history.iter().any(|m| m.content == expected));
    }
    store.checkpoint_and_close().await.expect("close");
    let prompts = p.prompts.lock().expect("prompts");
    assert_eq!(prompts.len(), 2);
    assert!(prompts.first().expect("prompt").contains("image_url"));
    assert!(!prompts.last().expect("dm").contains("prompt_GROUP"));
}
struct Mcp {
    spec: ToolSpec,
    calls: Arc<AtomicUsize>,
}
impl ToolProvider for Mcp {
    fn provider_id(&self) -> &'static str {
        "mcp.fixture"
    }
    fn list_tools(&self) -> &[ToolSpec] {
        std::slice::from_ref(&self.spec)
    }
    fn call<'a>(
        &'a self,
        _: &'a ToolCallContext,
        _: &'a str,
        _: Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Box::pin(async {
            Ok(ToolOutput {
                content: "unexpected".into(),
                is_error: false,
                truncated: false,
            })
        })
    }
}
async fn check_api(base: &str) {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    for (role, tool, status) in [
        ("owner", "lookup", 403),
        ("member", "memory_write", 403),
        ("member", "lookup", 200),
    ] {
        let response=client.put(format!("{base}/api/v1/access-rules")).bearer_auth(CONTROL).json(&json!({"scope_key":GROUP_KEY,"principal_id":"*","role":role,"direct_allowlisted":false,"allowed_tools":[tool]})).send().await.expect("rule");
        assert_eq!(response.status(), status);
    }
    for (path, status) in [
        ("memory/facts?scope_key=official:group:room", 403),
        (
            "reminders?conversation_key=official:group:room",
            if cfg!(feature = "reminders") {
                403
            } else {
                501
            },
        ),
    ] {
        assert_eq!(
            client
                .get(format!("{base}/api/v1/{path}"))
                .bearer_auth(CONTROL)
                .send()
                .await
                .expect("api")
                .status(),
            status
        );
    }
}
#[tokio::test]
async fn official_isolation_and_same_name_mcp_reload_before_invocation() {
    let dir = TempDir::new().expect("dir");
    let mut c = config(&dir);
    let p = Arc::new(Platform::default());
    let mock = model(&mut c, p.clone()).await;
    let server = prepare(&c, &p).await;
    grant(server.storage(), "*").await;
    let fact = MemoryFact {
        id: 0,
        scope_key: key(GROUP_KEY),
        subject_id: None,
        category: "note".into(),
        content: "private_marker".into(),
        updated_unix: 1,
    };
    let store = server.storage();
    assert!(store.write_fact(&fact).await.is_err());
    assert!(
        store
            .search_facts(&fact.scope_key, "marker", 10)
            .await
            .is_err()
    );
    assert!(store.list_facts(&fact.scope_key, 10).await.is_err());
    store
        .write_fact(&MemoryFact {
            scope_key: key("group:room"),
            ..fact
        })
        .await
        .expect("private");
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = |mutability| {
        Arc::new(Mcp {
            spec: ToolSpec {
                name: ToolName::parse("lookup").expect("name"),
                description: "fixture".into(),
                input_schema: json!({"type":"object"}),
                mutability,
                timeout_ms: 1000,
            },
            calls: calls.clone(),
        }) as Arc<dyn ToolProvider>
    };
    let tools = server.tool_registry().clone();
    tools
        .reload_mcp_providers(vec![provider(ToolMutability::ReadOnly)])
        .await
        .expect("read");
    let base = format!("http://{}", server.local_addr());
    let stop = server.shutdown_token();
    let run = tokio::spawn(server.run());
    DENIED.ack(&base).await;
    check_api(&base).await;
    MCP.ack(&base).await;
    wait(&p.paused).await;
    tools
        .reload_mcp_providers(vec![provider(ToolMutability::Mutating)])
        .await
        .expect("write");
    p.resume.notify_one();
    stop.cancel();
    run.await.expect("join").expect("stop");
    mock.abort();
    let prompts = p.prompts.lock().expect("prompts");
    let [first, last] = prompts.as_slice() else {
        panic!("expected exactly two model requests")
    };
    assert!(
        first.contains("lookup")
            && !first.contains("memory_write")
            && !first.contains("private_marker")
            && !first.contains("prompt_DENIED")
    );
    assert!(last.contains("Tool invocation denied by access policy"));
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}
#[tokio::test]
async fn shutdown_cancels_inflight_segment_and_never_starts_next() {
    let dir = TempDir::new().expect("dir");
    let mut c = config(&dir);
    let p = Arc::new(Platform::default());
    let mock = model(&mut c, p.clone()).await;
    let server = prepare(&c, &p).await;
    grant(server.storage(), GROUP_KEY).await;
    let base = format!("http://{}", server.local_addr());
    let stop = server.shutdown_token();
    let run = tokio::spawn(server.run());
    BLOCK.ack(&base).await;
    wait(&p.segmented).await;
    stop.cancel();
    timeout(Duration::from_secs(4), run)
        .await
        .expect("bounded drain")
        .expect("join")
        .expect("stop");
    mock.abort();
    assert_eq!(p.sent.lock().expect("sent").len(), 2);
}
#[tokio::test]
async fn revocation_watermark_persists_across_restart() {
    let dir = TempDir::new().expect("dir");
    let mut c = config(&dir);
    let p = Arc::new(Platform::default());
    let mock = model(&mut c, p.clone()).await;
    for phase in 0..2 {
        let server = prepare(&c, &p).await;
        if phase == 0 {
            grant(server.storage(), GROUP_KEY).await;
        }
        let base = format!("http://{}", server.local_addr());
        let stop = server.shutdown_token();
        let run = tokio::spawn(server.run());
        if phase == 0 {
            REVOKE.ack(&base).await;
        }
        OLD.ack(&base).await;
        stop.cancel();
        run.await.expect("join").expect("stop");
    }
    mock.abort();
    assert!(p.prompts.lock().expect("prompts").is_empty());
    assert!(p.sent.lock().expect("sent").is_empty());
}
#[tokio::test]
async fn live_mute_while_waiting_prevents_qq_image_download() {
    use solen_core::ports::MuteState;
    let dir = TempDir::new().expect("dir");
    let mut c = config(&dir);
    c.engine.max_inflight_turns = 1;
    c.engine.actor_idle_evict_secs = 0;
    let p = Arc::new(Platform::default());
    let first = model(&mut c, p.clone()).await;
    first.abort();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    c.providers.first_mut().expect("provider").base_url =
        format!("http://{}/v1", listener.local_addr().expect("address"));
    let prompt = p.clone();
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let p = prompt.clone();
            async move {
                p.prompts.lock().expect("prompts").push(body.to_string());
                p.paused.notify_one();
                p.resume.notified().await;
                (
                    [("content-type", "text/event-stream")],
                    "data: {\"choices\":[{\"delta\":{\"content\":\"answer\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
                )
            }
        }),
    );
    let mock = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("llm");
    });
    let server = prepare(&c, &p).await;
    let store = server.storage().clone();
    grant(&store, GROUP_KEY).await;
    grant(&store, "official:dm:peer").await;
    store
        .touch(
            &key(GROUP_KEY),
            ChannelKind::QqOfficial,
            "fixture".into(),
            123,
        )
        .await
        .expect("touch");
    let base = format!("http://{}", server.local_addr());
    let stop = server.shutdown_token();
    let engine = server.engine().clone();
    let run = tokio::spawn(server.run());
    DM.ack(&base).await;
    wait(&p.paused).await;
    GROUP.ack(&base).await;
    timeout(Duration::from_secs(5), async {
        while engine.active_actor_count() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both conversations registered");
    assert_eq!(p.images.load(Ordering::Acquire), 0);
    store
        .set_muted(&key(GROUP_KEY), MuteState::Muted)
        .await
        .expect("mute");
    drop(store);
    p.resume.notify_one();
    timeout(Duration::from_secs(5), async {
        while engine.active_actor_count() > 0 {
            let _ = engine.reap_idle_actors().await;
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both turns settled before shutdown");
    assert_eq!(p.images.load(Ordering::Acquire), 0);
    assert_eq!(p.prompts.lock().expect("prompts").len(), 1);
    stop.cancel();
    timeout(Duration::from_secs(5), run)
        .await
        .expect("bounded shutdown")
        .expect("join")
        .expect("stop");
    mock.abort();
    assert_eq!(p.images.load(Ordering::Acquire), 0);
    assert_eq!(p.prompts.lock().expect("prompts").len(), 1);
}

#[tokio::test]
async fn blocked_while_queued_skips_image_model_and_send() {
    let dir = TempDir::new().expect("dir");
    let mut c = config(&dir);
    c.engine.max_inflight_turns = 1;
    let p = Arc::new(Platform::default());
    let first = model(&mut c, p.clone()).await;
    first.abort();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    c.providers.first_mut().expect("provider").base_url =
        format!("http://{}/v1", listener.local_addr().expect("address"));
    let prompt = p.clone();
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let p = prompt.clone();
            async move {
                p.prompts.lock().expect("prompts").push(body.to_string());
                p.paused.notify_one();
                p.resume.notified().await;
                (
                    [("content-type", "text/event-stream")],
                    "data: {\"choices\":[{\"delta\":{\"content\":\"answer\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
                )
            }
        }),
    );
    let mock = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("llm");
    });
    let server = prepare(&c, &p).await;
    let store = server.storage().clone();
    grant(&store, GROUP_KEY).await;
    grant(&store, "official:dm:peer").await;
    let base = format!("http://{}", server.local_addr());
    let stop = server.shutdown_token();
    let run = tokio::spawn(server.run());
    DM.ack(&base).await;
    wait(&p.paused).await;
    GROUP.ack(&base).await;
    store
        .upsert_rule(&AccessRule {
            scope_key: GROUP_KEY.into(),
            principal_id: "*".into(),
            role: PrincipalRole::Blocked,
            direct_allowlisted: false,
            allowed_tools: vec![],
            updated_unix: 2,
        })
        .await
        .expect("block");
    drop(store);
    p.resume.notify_one();
    stop.cancel();
    timeout(Duration::from_secs(5), run)
        .await
        .expect("bounded shutdown")
        .expect("join")
        .expect("stop");
    mock.abort();
    assert_eq!(p.images.load(Ordering::Acquire), 0);
    let prompts = p.prompts.lock().expect("prompts");
    assert_eq!(prompts.len(), 1);
    assert!(
        prompts
            .first()
            .is_some_and(|prompt| prompt.contains("prompt_DM"))
    );
    let sent = p.sent.lock().expect("sent");
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent.first().and_then(|body| body.get("msg_id")),
        Some(&json!("DM"))
    );
}

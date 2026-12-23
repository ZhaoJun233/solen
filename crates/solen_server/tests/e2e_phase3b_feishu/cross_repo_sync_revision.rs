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
    fn upsert_rule<'a>(&'a self, rule: &'a AccessRule) -> BoxFuture<'a, Result<(), SolenError>> {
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

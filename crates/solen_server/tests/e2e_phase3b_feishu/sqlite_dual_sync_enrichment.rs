use super::*;
use solen_channels::{FeishuChannel, FeishuDeps, media::GlobalMediaBudget};
use solen_core::{
    content::ContentBlock,
    ports::{
        AccessRule, AccessRuleRepo, ChannelOutboundPort, ConversationRecord, ConversationRepo,
        InboundAdmissionOutcome, InboundDispatchPort, InboundMessage, LlmProviderPort, LlmRequest,
        LlmResponse, LlmStreamSink, MuteState, StoredMessage, TokenUsage, VisionCapability,
        WebhookAdmissionRequest, WebhookHttpStatus, WebhookIngressPort, WebhookRequest,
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
    fn upsert_rule<'a>(&'a self, rule: &'a AccessRule) -> BoxFuture<'a, Result<(), SolenError>> {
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

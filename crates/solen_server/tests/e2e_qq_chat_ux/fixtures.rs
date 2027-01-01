use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::TimeSource;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::{EngineSettings, StorageConfig};
use solen_core::content::{BoundedImage, ContentBlock};
use solen_core::error::SolenError;
use solen_core::policy::{ChatVisibility, PrincipalRole, ToolMutability};
use solen_core::ports::{
    AccessRule, AccessRuleRepo, BoxFuture, CancelTokenPort, ChannelOutboundPort,
    ConversationRecord, ConversationRepo, DedupRepo, DeliveryStatus, InboundMessage,
    LlmProviderPort, LlmRequest, LlmResponse, LlmStreamEvent, LlmStreamSink, LlmToolCall,
    MemoryRepo, MuteState, OutboundDeliveryReceipt, OutboundMessage, StoredMessage, TokenUsage,
    ToolCallContext, ToolName, ToolOutput, ToolProvider, ToolRegistryPort, ToolSpec, TurnWrite,
};
use solen_engine::{
    EnginePorts, EngineRuntime, IngressGuard, IngressGuardConfig, MentionKind, ReplyPacingDefaults,
};
use solen_storage::{MasterKeySource, SolenStorage, StorageOpenOptions};

pub(super) struct FixedClock(pub(super) i64);
impl TimeSource for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(self.0, 0).expect("ts")
    }
}

pub(super) async fn open_real_storage(dir: &std::path::Path) -> Arc<SolenStorage> {
    let key =
        MasterKey::new("solen-synthetic-master-key-10001-abcdef0123456789").expect("master key");
    Arc::new(
        SolenStorage::open_with_options(
            &StorageConfig {
                data_dir: dir.to_path_buf(),
            },
            Arc::new(FixedClock(1_700_000_000)),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(key),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open storage"),
    )
}

pub(super) async fn seed_member(
    storage: &SolenStorage,
    scope: &str,
    principal: &str,
    role: PrincipalRole,
    tools: &[&str],
) {
    storage
        .upsert_rule(&AccessRule {
            scope_key: scope.to_owned(),
            principal_id: principal.to_owned(),
            role,
            direct_allowlisted: false,
            allowed_tools: tools.iter().map(|t| (*t).to_owned()).collect(),
            updated_unix: 1,
        })
        .await
        .expect("seed rule");
}

pub(super) struct MultiBubbleChannel {
    ids_per_send: Mutex<VecDeque<Vec<String>>>,
    pub(super) sent: Mutex<Vec<OutboundMessage>>,
    pub(super) before_receipt: Option<Box<dyn Fn() + Send + Sync>>,
}

impl MultiBubbleChannel {
    pub(super) fn new(ids: Vec<Vec<String>>) -> Self {
        Self {
            ids_per_send: Mutex::new(ids.into()),
            sent: Mutex::new(Vec::new()),
            before_receipt: None,
        }
    }
}

impl ChannelOutboundPort for MultiBubbleChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::QqPrivate
    }

    fn send_with_receipt<'a>(
        &'a self,
        message: &'a OutboundMessage,
        _cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<OutboundDeliveryReceipt, SolenError>> {
        Box::pin(async move {
            self.sent.lock().expect("lock").push(message.clone());
            let ids = self
                .ids_per_send
                .lock()
                .expect("lock")
                .pop_front()
                .unwrap_or_else(|| vec!["default-bot-id".to_owned()]);
            let text = message
                .blocks
                .iter()
                .filter_map(|b| match b {
                    ContentBlock::Text { text } => Some(text.as_str()),
                    ContentBlock::Image { .. }
                    | ContentBlock::ImageRef { .. }
                    | ContentBlock::QuoteRef { .. } => None,
                })
                .collect::<String>();
            if let Some(hook) = &self.before_receipt {
                hook();
            }
            Ok(OutboundDeliveryReceipt {
                status: DeliveryStatus::Delivered,
                primary_message_id: ids.first().cloned(),
                message_ids: ids,
                delivered_text: text,
            })
        })
    }

    fn send<'a>(
        &'a self,
        message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move {
            Ok(self
                .send_with_receipt(message, None)
                .await?
                .primary_message_id)
        })
    }
}

pub(super) struct QueueLlm {
    replies: Mutex<VecDeque<LlmResponse>>,
    seen_tools: Mutex<Vec<Vec<String>>>,
}

impl QueueLlm {
    pub(super) fn from_texts(texts: &[&str]) -> Self {
        let replies = texts
            .iter()
            .map(|text| LlmResponse {
                provider_id: "queue-llm".to_owned(),
                model: "mock".to_owned(),
                text: (*text).to_owned(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
            })
            .collect();
        Self {
            replies: Mutex::new(replies),
            seen_tools: Mutex::new(Vec::new()),
        }
    }
}

impl LlmProviderPort for QueueLlm {
    fn provider_id(&self) -> &'static str {
        "queue-llm"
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
        sink: Option<&'a dyn LlmStreamSink>,
        _cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        Box::pin(async move {
            self.seen_tools.lock().expect("lock").push(
                request
                    .tools
                    .iter()
                    .map(|t| t.name.as_str().to_owned())
                    .collect(),
            );
            let reply = self
                .replies
                .lock()
                .expect("lock")
                .pop_front()
                .unwrap_or_else(|| LlmResponse {
                    provider_id: "queue-llm".to_owned(),
                    model: "mock".to_owned(),
                    text: "fallback".to_owned(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                });
            if let Some(s) = sink {
                s.on_event(LlmStreamEvent::TextDelta(reply.text.clone()));
            }
            Ok(reply)
        })
    }
}

pub(super) struct WriteCallingLlm {
    pub(super) offered: Mutex<Vec<Vec<String>>>,
    pub(super) turn: AtomicUsize,
}

impl LlmProviderPort for WriteCallingLlm {
    fn provider_id(&self) -> &'static str {
        "write-caller"
    }
    fn complete<'a>(
        &'a self,
        req: &'a LlmRequest,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        self.complete_stream(req, None, None)
    }
    fn complete_stream<'a>(
        &'a self,
        req: &'a LlmRequest,
        _sink: Option<&'a dyn LlmStreamSink>,
        _cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        Box::pin(async move {
            self.offered.lock().expect("lock").push(
                req.tools
                    .iter()
                    .map(|t| t.name.as_str().to_owned())
                    .collect(),
            );
            let n = self.turn.fetch_add(1, Ordering::AcqRel);
            if n == 0 {
                return Ok(LlmResponse {
                    provider_id: "write-caller".into(),
                    model: "mock".into(),
                    text: "opened window".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                });
            }
            if req.messages.iter().any(|m| m.role == "tool") {
                Ok(LlmResponse {
                    provider_id: "write-caller".into(),
                    model: "mock".into(),
                    text: "after-denied-write".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                })
            } else {
                Ok(LlmResponse {
                    provider_id: "write-caller".into(),
                    model: "mock".into(),
                    text: String::new(),
                    tool_calls: vec![LlmToolCall {
                        call_id: "c1".into(),
                        tool_name: "write_tool".into(),
                        arguments: json!({}),
                    }],
                    usage: TokenUsage::default(),
                })
            }
        })
    }
}

pub(super) struct ReadWriteTools {
    specs: Vec<ToolSpec>,
    pub(super) invoked: Mutex<Vec<String>>,
}

impl ReadWriteTools {
    pub(super) fn new() -> Self {
        Self {
            specs: vec![
                ToolSpec {
                    name: ToolName::parse("read_tool").expect("name"),
                    description: "read".to_owned(),
                    input_schema: json!({"type":"object"}),
                    mutability: ToolMutability::ReadOnly,
                    timeout_ms: 2_000,
                },
                ToolSpec {
                    name: ToolName::parse("write_tool").expect("name"),
                    description: "write".to_owned(),
                    input_schema: json!({"type":"object"}),
                    mutability: ToolMutability::Mutating,
                    timeout_ms: 2_000,
                },
            ],
            invoked: Mutex::new(Vec::new()),
        }
    }
}

impl ToolProvider for ReadWriteTools {
    fn provider_id(&self) -> &'static str {
        "synthetic"
    }
    fn list_tools(&self) -> &[ToolSpec] {
        &self.specs
    }
    fn call<'a>(
        &'a self,
        _ctx: &'a ToolCallContext,
        tool_name: &'a str,
        _arguments: Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        Box::pin(async move {
            self.invoked
                .lock()
                .expect("lock")
                .push(tool_name.to_owned());
            Ok(ToolOutput {
                content: format!("ok:{tool_name}"),
                is_error: false,
                truncated: false,
            })
        })
    }
}

pub(super) struct CaptureSink(pub(super) Mutex<Vec<String>>);
impl LlmStreamSink for CaptureSink {
    fn on_event(&self, event: LlmStreamEvent) {
        if let LlmStreamEvent::TextDelta(chunk) = event {
            self.0.lock().expect("lock").push(chunk);
        }
    }
}

pub(super) type BeforeCommitHook = Arc<dyn Fn() -> BoxFuture<'static, ()> + Send + Sync>;

pub(super) struct HookedConversationRepo {
    inner: Arc<SolenStorage>,
    before_suppressed_commit: Mutex<Option<BeforeCommitHook>>,
    on_conv_rev: Mutex<Option<(usize, BeforeCommitHook)>>,
    conv_rev_calls: AtomicUsize,
}

impl HookedConversationRepo {
    pub(super) fn new(inner: Arc<SolenStorage>) -> Self {
        Self {
            inner,
            before_suppressed_commit: Mutex::new(None),
            on_conv_rev: Mutex::new(None),
            conv_rev_calls: AtomicUsize::new(0),
        }
    }
    pub(super) fn arm_before_suppressed(&self, hook: BeforeCommitHook) {
        *self.before_suppressed_commit.lock().expect("lock") = Some(hook);
    }
    pub(super) fn arm_on_conv_rev(&self, target_call: usize, cb: BeforeCommitHook) {
        self.conv_rev_calls.store(0, Ordering::Release);
        *self.on_conv_rev.lock().expect("lock") = Some((target_call, cb));
    }
}

impl ConversationRepo for HookedConversationRepo {
    fn conversation_revision(
        &self,
        key: &ConversationKey,
    ) -> BoxFuture<'_, Result<Option<u64>, SolenError>> {
        let key = key.clone();
        Box::pin(async move {
            let rev = self.inner.conversation_revision(&key).await?;
            let n = self
                .conv_rev_calls
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1);
            let cb = {
                let mut slot = self.on_conv_rev.lock().expect("lock");
                if slot.as_ref().is_some_and(|(target, _)| *target == n) {
                    slot.take().map(|(_, cb)| cb)
                } else {
                    None
                }
            };
            if let Some(cb) = cb {
                cb().await;
            }
            Ok(rev)
        })
    }
    fn sync_conversation_revision(&self, key: &ConversationKey) -> Option<u64> {
        self.inner.sync_conversation_revision(key)
    }
    fn get<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
        self.inner.get(key)
    }
    fn upsert<'a>(
        &'a self,
        record: &'a ConversationRecord,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        self.inner.upsert(record)
    }
    fn set_muted<'a>(
        &'a self,
        key: &'a ConversationKey,
        state: MuteState,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        self.inner.set_muted(key, state)
    }
    fn commit_turn<'a>(&'a self, turn: TurnWrite<'a>) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            let hook = if turn.suppressed_guard.is_some() {
                self.before_suppressed_commit.lock().expect("lock").take()
            } else {
                None
            };
            if let Some(hook) = hook {
                hook().await;
            }
            self.inner.commit_turn(turn).await
        })
    }
    fn has_platform_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        pid: &'a str,
    ) -> BoxFuture<'a, Result<bool, SolenError>> {
        self.inner.has_platform_message(key, pid)
    }
    fn is_self_platform_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        pid: &'a str,
    ) -> BoxFuture<'a, Result<bool, SolenError>> {
        self.inner.is_self_platform_message(key, pid)
    }
    fn append_message<'a>(
        &'a self,
        msg: &'a StoredMessage,
    ) -> BoxFuture<'a, Result<i64, SolenError>> {
        self.inner.append_message(msg)
    }
    fn recent_messages<'a>(
        &'a self,
        key: &'a ConversationKey,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
        self.inner.recent_messages(key, limit)
    }
    fn messages_after<'a>(
        &'a self,
        key: &'a ConversationKey,
        after_id: i64,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
        self.inner.messages_after(key, after_id, limit)
    }
}

pub(super) fn qq_group_msg(
    scope: &str,
    event_id: &str,
    pid: &str,
    sender: &str,
    mention: MentionKind,
    blocks: Vec<ContentBlock>,
) -> InboundMessage {
    InboundMessage {
        channel: ChannelKind::QqPrivate,
        conversation_key: ConversationKey::parse(scope).expect("key"),
        event_id: event_id.to_owned(),
        platform_msg_id: Some(pid.to_owned()),
        sender_id: sender.to_owned(),
        sender_name: sender.to_owned(),
        visibility: ChatVisibility::Group,
        mentions_bot: mention == MentionKind::Addressed,
        blocks,
        model_alias: None,
    }
}

pub(super) fn text_blocks(text: &str) -> Vec<ContentBlock> {
    vec![ContentBlock::Text {
        text: text.to_owned(),
    }]
}

pub(super) fn image_block() -> Vec<ContentBlock> {
    vec![ContentBlock::Image {
        image: BoundedImage::new("image/png", vec![1, 2, 3]).expect("img"),
    }]
}

pub(super) fn build_engine(
    storage: &Arc<SolenStorage>,
    conv_repo: Arc<dyn ConversationRepo>,
    llm: Arc<dyn LlmProviderPort>,
    channel: Arc<dyn ChannelOutboundPort>,
    tools: Option<Arc<dyn ToolRegistryPort>>,
    settings: EngineSettings,
) -> EngineRuntime {
    let guard = Arc::new(IngressGuard::new(
        IngressGuardConfig {
            rate_limit_burst: 100,
            rate_limit_refill_per_sec: 100,
            ..IngressGuardConfig::default()
        },
        Arc::clone(storage) as Arc<dyn AccessRuleRepo>,
        Arc::clone(storage) as Arc<dyn DedupRepo>,
    ));
    let mut channels = BTreeMap::new();
    channels.insert(ChannelKind::QqPrivate, channel);
    let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
    EngineRuntime::with_ports(
        settings,
        pacing,
        guard,
        Arc::new(EnginePorts {
            conversations: conv_repo,
            memory: Arc::clone(storage) as Arc<dyn MemoryRepo>,
            llm,
            channels,
            tools,
            time_source: Arc::new(FixedClock(1_700_000_000)),
        }),
    )
}

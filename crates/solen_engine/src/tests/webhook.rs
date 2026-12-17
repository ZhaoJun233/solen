use super::{
    Arc, AtomicUsize, BoxFuture, CancelTokenPort, ChannelKind, ChannelOutboundPort, ChatVisibility,
    Duration, EnginePorts, EngineRuntime, EngineSettings, FlakyDedupRepo, InMemoryRepos,
    IngressGuard, IngressGuardConfig, MentionKind, MockLlm, MockLlmMode, Notify, Ordering,
    OutboundMessage, ReplyPacingDefaults, SolenError, TurnOutcome, VirtualClock, build_engine,
    local_msg,
};
use solen_core::channel::ConversationKey;
use solen_core::content::ContentBlock;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{
    AccessRule, AccessRuleRepo, AdmissionCommitHook, ConversationRepo, DeferredEnrichment,
    DeliveryStatus, EnrichmentOutcome, EnrichmentRequest, InboundAdmissionOutcome as Outcome,
    InboundDispatchPort, InboundEnrichmentPort, InboundMessage, LlmProviderPort, LlmRequest,
    LlmResponse, LlmStreamSink, MemoryRepo, MuteState, OutboundDeliveryReceipt, TokenUsage,
    ToolRegistryPort, VisionCapability, WebhookAdmissionRequest,
};
use std::sync::Mutex;
fn request(id: &str) -> WebhookAdmissionRequest {
    WebhookAdmissionRequest {
        message: local_msg(
            "local:webhook",
            id,
            id,
            ChatVisibility::Direct,
            MentionKind::Addressed,
        ),
        dedup_keys: vec![format!("alias:{id}")],
        on_admitted: None,
        enrichment: None,
    }
}
fn deferred(id: &str) -> WebhookAdmissionRequest {
    let mut req = request(id);
    req.enrichment = Some(DeferredEnrichment {
        channel: ChannelKind::Local,
        conversation_key: req.message.conversation_key.clone(),
        platform_msg_id: format!("p-{id}"),
        quote_message_id: Some("quote".into()),
        image_locators: vec!["image".into()],
    });
    req
}
fn mock(mode: MockLlmMode) -> Arc<MockLlm> {
    Arc::new(MockLlm {
        mode,
        calls: AtomicUsize::new(0),
    })
}
#[derive(Default)]
struct Hook(AtomicUsize);
impl AdmissionCommitHook for Hook {
    fn on_admitted(&self) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}
#[tokio::test]
async fn webhook_non_evicting_full_and_forced_cancellation_releases_all_aliases() {
    for low in [false, true] {
        let repos = Arc::new(InMemoryRepos::default());
        let started = Arc::new(Notify::new());
        let engine = build_engine(
            EngineSettings {
                mailbox_capacity: 1,
                group_debounce_ms: 0,
                ..EngineSettings::default()
            },
            &repos,
            mock(MockLlmMode::Gated {
                gate: Arc::default(),
                started: started.clone(),
            }),
            Arc::new(VirtualClock::new(100)),
        );
        assert_eq!(
            engine.admit_webhook(request("head")).await.expect("head"),
            Outcome::Accepted
        );
        started.notified().await;
        let mut queued = request("queued");
        if low {
            queued.message.visibility = ChatVisibility::Group;
            queued.message.mentions_bot = false;
        }
        assert_eq!(
            engine.admit_webhook(queued).await.expect("queued"),
            Outcome::Accepted
        );
        assert_eq!(
            engine.admit_webhook(request("busy")).await.expect("full"),
            Outcome::Busy {
                reason: "mailbox_full"
            }
        );
        let rx = engine
            .submit(request("legacy").message, None, None)
            .await
            .expect("legacy");
        assert_eq!(
            rx.await.expect("reply").expect("result"),
            TurnOutcome::DroppedBackpressure
        );
        assert_eq!(engine.backpressure_metrics().evicted_low_priority, 0);
        assert_eq!(engine.active_actor_count(), 1);
        engine.shutdown(Duration::ZERO).await;
        {
            let map = repos.dedup.lock().expect("map");
            assert_eq!(map.len(), 1);
            assert!(map.contains_key(&(ChannelKind::Local, "legacy".into())));
        }
        assert_eq!(
            engine
                .admit_webhook(request("later"))
                .await
                .expect("closed"),
            Outcome::Closing
        );
    }
}
#[tokio::test]
async fn webhook_racing_aliases_commit_one_hook_and_one_turn() {
    let repos = Arc::new(InMemoryRepos::default());
    let hook = Arc::new(Hook::default());
    let llm = mock(MockLlmMode::Echo);
    let engine = build_engine(
        EngineSettings::default(),
        &repos,
        llm.clone(),
        Arc::new(VirtualClock::new(100)),
    );
    let make = |id| {
        let mut req = request(id);
        req.dedup_keys.push("shared".into());
        req.on_admitted = Some(hook.clone());
        req
    };
    let (a, b) = tokio::join!(
        engine.admit_webhook(make("one")),
        engine.admit_webhook(make("two"))
    );
    assert!(matches!(
        (a.expect("a"), b.expect("b")),
        (Outcome::Accepted, Outcome::Duplicate) | (Outcome::Duplicate, Outcome::Accepted)
    ));
    assert_eq!(
        engine.admit_webhook(make("third")).await.expect("cached"),
        Outcome::Duplicate
    );
    engine.shutdown(Duration::from_secs(1)).await;
    assert_eq!(hook.0.load(Ordering::Acquire), 1);
    assert_eq!(llm.calls.load(Ordering::Acquire), 1);
    assert_eq!(repos.dedup.lock().expect("dedup").len(), 3);
}
fn wired(
    repos: &Arc<InMemoryRepos>,
    clock: Arc<VirtualClock>,
    dedup: Arc<dyn solen_core::ports::DedupRepo>,
    outbound: Arc<dyn ChannelOutboundPort>,
) -> EngineRuntime {
    let guard = Arc::new(IngressGuard::new(
        IngressGuardConfig {
            rate_limit_burst: 1,
            rate_limit_refill_per_sec: 1,
            ..IngressGuardConfig::default()
        },
        repos.clone(),
        dedup,
    ));
    EngineRuntime::with_ports(
        EngineSettings {
            mailbox_capacity: 1,
            ..EngineSettings::default()
        },
        ReplyPacingDefaults::default(),
        guard,
        Arc::new(EnginePorts {
            conversations: repos.clone(),
            memory: repos.clone(),
            llm: mock(MockLlmMode::Echo),
            channels: std::collections::BTreeMap::from([(ChannelKind::Local, outbound)]),
            tools: None,
            time_source: clock,
        }),
    )
}
#[tokio::test]
async fn webhook_db_fault_and_rate_limit_return_slot_without_polluting_dedup() {
    let repos = Arc::new(InMemoryRepos::default());
    let clock = Arc::new(VirtualClock::new(100));
    let engine = wired(
        &repos,
        clock.clone(),
        Arc::new(FlakyDedupRepo {
            fail_next: true.into(),
            inner: repos.clone(),
        }),
        repos.clone(),
    );
    let mut invalid = request("denied");
    invalid.message.channel = ChannelKind::QqOfficial;
    assert!(matches!(
        engine.admit_webhook(invalid).await,
        Ok(Outcome::Ignored { .. })
    ));
    assert_eq!(engine.active_actor_count(), 0);
    let retry = || {
        let mut req = request("retry");
        req.dedup_keys.clear();
        req
    };
    assert!(matches!(
        engine.admit_webhook(retry()).await,
        Err(SolenError::Transient { .. })
    ));
    assert_eq!(
        engine.admit_webhook(retry()).await.expect("rate"),
        Outcome::Busy {
            reason: "rate_limited"
        }
    );
    assert!(repos.dedup.lock().expect("map").is_empty());
    clock.advance(1);
    assert_eq!(
        engine.admit_webhook(retry()).await.expect("retry"),
        Outcome::Accepted
    );
    engine.shutdown(Duration::from_secs(1)).await;
}
#[derive(Default)]
struct Adapter {
    started: Notify,
    gate: Notify,
    calls: AtomicUsize,
}
impl InboundEnrichmentPort for Adapter {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Local
    }
    fn enrich<'a>(
        &'a self,
        req: EnrichmentRequest,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<EnrichmentOutcome, SolenError>> {
        Box::pin(async move {
            assert_eq!(req.vision, VisionCapability::Unsupported);
            assert!(req.spec.image_locators.is_empty());
            assert!(cancel.is_some());
            self.calls.fetch_add(1, Ordering::AcqRel);
            self.started.notify_one();
            self.gate.notified().await;
            Ok(EnrichmentOutcome::default())
        })
    }
}
impl ChannelOutboundPort for Adapter {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Local
    }
    fn send<'a>(
        &'a self,
        _msg: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async {
            Err(SolenError::Cancelled {
                component: "unexpected_legacy_send",
            })
        })
    }
    fn send_with_receipt<'a>(
        &'a self,
        _msg: &'a OutboundMessage,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<OutboundDeliveryReceipt, SolenError>> {
        Box::pin(async move {
            assert!(cancel.is_some());
            Ok(OutboundDeliveryReceipt {
                status: DeliveryStatus::PartialDelivered,
                primary_message_id: Some("prefix".into()),
                message_ids: vec!["prefix".into()],
                delivered_text: "confirmed".into(),
            })
        })
    }
}
#[tokio::test]
async fn webhook_ack_precedes_enrichment_and_only_confirmed_prefix_is_persisted() {
    let repos = Arc::new(InMemoryRepos::default());
    let adapter = Arc::new(Adapter::default());
    let engine = wired(
        &repos,
        Arc::new(VirtualClock::new(100)),
        repos.clone(),
        adapter.clone(),
    );
    engine.register_enricher(adapter.clone(), Duration::from_secs(3));
    assert_eq!(
        engine.admit_webhook(deferred("first")).await.expect("ack"),
        Outcome::Accepted
    );
    adapter.started.notified().await;
    assert!(repos.messages.lock().expect("messages").is_empty());
    assert_eq!(
        engine
            .admit_webhook(deferred("first"))
            .await
            .expect("duplicate"),
        Outcome::Duplicate
    );
    adapter.gate.notify_one();
    engine.shutdown(Duration::from_secs(1)).await;
    assert_eq!(adapter.calls.load(Ordering::Acquire), 1);
    let messages = repos.messages.lock().expect("messages");
    assert_eq!(messages.len(), 2);
    let last = messages.last().expect("assistant");
    assert_eq!(last.content, "confirmed");
    assert_eq!(last.platform_msg_id.as_deref(), Some("prefix"));
}
struct AliasVisionMock {
    inner: Arc<MockLlm>,
    supported_alias: &'static str,
}
impl LlmProviderPort for AliasVisionMock {
    fn provider_id(&self) -> &'static str {
        "vision_mock"
    }
    fn supports_vision_for_alias(&self, model_alias: &str) -> VisionCapability {
        if model_alias == self.supported_alias {
            VisionCapability::Supported
        } else {
            VisionCapability::Unsupported
        }
    }
    fn complete<'a>(
        &'a self,
        request: &'a LlmRequest,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        self.inner.complete(request)
    }
    fn complete_stream<'a>(
        &'a self,
        request: &'a LlmRequest,
        sink: Option<&'a dyn LlmStreamSink>,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        self.inner.complete_stream(request, sink, cancel)
    }
}
#[derive(Default)]
struct EnrichCounter {
    hits: AtomicUsize,
}
impl InboundEnrichmentPort for EnrichCounter {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Local
    }
    fn enrich<'a>(
        &'a self,
        request: EnrichmentRequest,
        _cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<EnrichmentOutcome, SolenError>> {
        Box::pin(async move {
            self.hits
                .fetch_add(request.spec.image_locators.len(), Ordering::AcqRel);
            Ok(EnrichmentOutcome::default())
        })
    }
}
fn vision_engine(
    repos: &Arc<InMemoryRepos>,
    enricher: Arc<EnrichCounter>,
    llm: Arc<MockLlm>,
) -> (EngineRuntime, Arc<IngressGuard>) {
    let guard = Arc::new(IngressGuard::new(
        IngressGuardConfig {
            max_inflight_turns: 1,
            ..IngressGuardConfig::default()
        },
        repos.clone(),
        repos.clone(),
    ));
    let conversations: Arc<dyn ConversationRepo> = repos.clone();
    let memory: Arc<dyn MemoryRepo> = repos.clone();
    let outbound: Arc<dyn ChannelOutboundPort> = repos.clone();
    let engine = EngineRuntime::with_ports(
        EngineSettings {
            group_debounce_ms: 0,
            ..EngineSettings::default()
        },
        ReplyPacingDefaults::default(),
        guard.clone(),
        Arc::new(EnginePorts {
            conversations,
            memory,
            llm: Arc::new(AliasVisionMock {
                inner: llm,
                supported_alias: "default",
            }),
            channels: std::collections::BTreeMap::from([(ChannelKind::Local, outbound)]),
            tools: None,
            time_source: Arc::new(VirtualClock::new(100)),
        }),
    );
    engine.register_enricher(enricher, Duration::from_secs(1));
    (engine, guard)
}
async fn wait_queued_turn(repos: &InMemoryRepos) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while repos.get_count.load(Ordering::Acquire) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("actor reached queued turn");
}
#[tokio::test]
async fn muted_while_waiting_for_turn_permit_skips_enrichment_and_model() {
    let repos = Arc::new(InMemoryRepos::default());
    let llm = Arc::new(MockLlm {
        mode: MockLlmMode::Echo,
        calls: AtomicUsize::new(0),
    });
    let enricher = Arc::new(EnrichCounter::default());
    let (engine, guard) = vision_engine(&repos, enricher.clone(), llm.clone());
    let request = deferred("muted");
    let key = request.message.conversation_key.clone();
    repos
        .touch(&key, ChannelKind::Local, "fixture".into(), 100)
        .await
        .expect("touch");
    let held = guard
        .inflight_semaphore()
        .acquire_owned()
        .await
        .expect("permit");
    assert_eq!(
        engine.admit_webhook(request).await.expect("admit"),
        Outcome::Accepted
    );
    wait_queued_turn(&repos).await;
    repos.set_muted(&key, MuteState::Muted).await.expect("mute");
    drop(held);
    engine.shutdown(Duration::from_secs(2)).await;
    assert_eq!(enricher.hits.load(Ordering::Acquire), 0);
    assert_eq!(llm.calls.load(Ordering::Acquire), 0);
}
#[tokio::test]
async fn route_override_while_queued_uses_latest_conversation_model_alias() {
    let repos = Arc::new(InMemoryRepos::default());
    let llm = Arc::new(MockLlm {
        mode: MockLlmMode::Echo,
        calls: AtomicUsize::new(0),
    });
    let enricher = Arc::new(EnrichCounter::default());
    let (engine, guard) = vision_engine(&repos, enricher.clone(), llm.clone());
    let request = deferred("route");
    let key = request.message.conversation_key.clone();
    repos
        .touch(&key, ChannelKind::Local, "fixture".into(), 100)
        .await
        .expect("touch");
    let held = guard
        .inflight_semaphore()
        .acquire_owned()
        .await
        .expect("permit");
    assert_eq!(
        engine.admit_webhook(request).await.expect("admit"),
        Outcome::Accepted
    );
    wait_queued_turn(&repos).await;
    let mut record = repos
        .get(&key)
        .await
        .expect("get")
        .expect("conversation record");
    record.model_override = Some("text-only".into());
    repos.upsert(&record).await.expect("upsert");
    drop(held);
    engine.shutdown(Duration::from_secs(2)).await;
    assert_eq!(enricher.hits.load(Ordering::Acquire), 0);
    assert_eq!(llm.calls.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn access_revoked_while_waiting_for_turn_permit_skips_enrichment_model_and_outbound() {
    let repos = Arc::new(InMemoryRepos::default());
    let llm = Arc::new(MockLlm {
        mode: MockLlmMode::Echo,
        calls: AtomicUsize::new(0),
    });
    let enricher = Arc::new(EnrichCounter::default());
    let (engine, guard) = vision_engine(&repos, enricher.clone(), llm.clone());
    let request = deferred("revoked");
    let key = request.message.conversation_key.clone();
    repos
        .touch(&key, ChannelKind::Local, "fixture".into(), 100)
        .await
        .expect("touch");
    let held = guard
        .inflight_semaphore()
        .acquire_owned()
        .await
        .expect("permit");
    assert_eq!(
        engine.admit_webhook(request).await.expect("admit"),
        Outcome::Accepted
    );
    wait_queued_turn(&repos).await;
    repos
        .upsert_rule(&AccessRule {
            scope_key: key.as_str().to_owned(),
            principal_id: "*".into(),
            role: PrincipalRole::Blocked,
            direct_allowlisted: false,
            allowed_tools: vec![],
            updated_unix: 100,
        })
        .await
        .expect("block");
    drop(held);
    engine.shutdown(Duration::from_secs(2)).await;
    assert_eq!(enricher.hits.load(Ordering::Acquire), 0);
    assert_eq!(llm.calls.load(Ordering::Acquire), 0);
    assert_eq!(repos.sent_outbound.lock().expect("outbound").len(), 0);
}

#[derive(Default)]
struct CaptureLlm {
    calls: AtomicUsize,
    prompts: Mutex<Vec<String>>,
    tools: Mutex<Vec<Vec<String>>>,
}
impl LlmProviderPort for CaptureLlm {
    fn provider_id(&self) -> &'static str {
        "capture_llm"
    }
    fn supports_vision_for_alias(&self, _model_alias: &str) -> VisionCapability {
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
            self.calls.fetch_add(1, Ordering::AcqRel);
            let prompt = request
                .messages
                .iter()
                .flat_map(|message| message.blocks.iter())
                .filter_map(|block| match block {
                    ContentBlock::Text { text } => Some(text.as_str()),
                    ContentBlock::QuoteRef { .. }
                    | ContentBlock::ImageRef { .. }
                    | ContentBlock::Image { .. } => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            self.prompts.lock().expect("prompts").push(prompt);
            self.tools.lock().expect("tools").push(
                request
                    .tools
                    .iter()
                    .map(|tool| tool.name.as_str().to_owned())
                    .collect(),
            );
            Ok(LlmResponse {
                provider_id: "capture_llm".to_owned(),
                model: request.model_alias.clone(),
                text: "captured".to_owned(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
            })
        })
    }
}
const BATCH_SCOPE: &str = "local:batch-group";
fn batch_rule(principal: &str, role: PrincipalRole, tools: Vec<&str>) -> AccessRule {
    AccessRule {
        scope_key: BATCH_SCOPE.to_owned(),
        principal_id: principal.to_owned(),
        role,
        direct_allowlisted: false,
        allowed_tools: tools.into_iter().map(str::to_owned).collect(),
        updated_unix: 1,
    }
}
fn replace_rules(repos: &InMemoryRepos, rules: Vec<AccessRule>) {
    *repos.rules.lock().expect("rules") = rules;
}
#[derive(Clone, Copy)]
enum Attachment {
    None,
    Image,
}
fn batch_request(
    id: &str,
    sender: &str,
    text: &str,
    mention: MentionKind,
    attachment: Attachment,
) -> WebhookAdmissionRequest {
    let enrichment = match attachment {
        Attachment::None => None,
        Attachment::Image => Some(DeferredEnrichment {
            channel: ChannelKind::Local,
            conversation_key: ConversationKey::parse(BATCH_SCOPE).expect("key"),
            platform_msg_id: format!("p-{id}"),
            quote_message_id: None,
            image_locators: vec!["image".into()],
        }),
    };
    WebhookAdmissionRequest {
        message: InboundMessage {
            channel: ChannelKind::Local,
            conversation_key: ConversationKey::parse(BATCH_SCOPE).expect("key"),
            event_id: id.to_owned(),
            platform_msg_id: Some(format!("p-{id}")),
            sender_id: sender.to_owned(),
            sender_name: sender.to_owned(),
            visibility: ChatVisibility::Group,
            mentions_bot: mention == MentionKind::Addressed,
            blocks: vec![ContentBlock::Text {
                text: text.to_owned(),
            }],
            model_alias: None,
        },
        dedup_keys: vec![format!("alias:{id}")],
        enrichment,
        on_admitted: None,
    }
}
fn batch_engine(
    repos: &Arc<InMemoryRepos>,
    enricher: Arc<EnrichCounter>,
    llm: Arc<CaptureLlm>,
    tools: Option<Arc<dyn ToolRegistryPort>>,
) -> (EngineRuntime, Arc<IngressGuard>) {
    let guard = Arc::new(IngressGuard::new(
        IngressGuardConfig {
            max_inflight_turns: 1,
            rate_limit_burst: 64,
            ..IngressGuardConfig::default()
        },
        repos.clone(),
        repos.clone(),
    ));
    let settings = EngineSettings {
        group_debounce_ms: 500,
        group_debounce_max_messages: 2,
        max_inflight_turns: 1,
        ..EngineSettings::default()
    };
    let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
    let engine = EngineRuntime::with_ports(
        settings,
        pacing,
        guard.clone(),
        Arc::new(EnginePorts {
            conversations: repos.clone(),
            memory: repos.clone(),
            llm,
            channels: std::collections::BTreeMap::from([(
                ChannelKind::Local,
                repos.clone() as Arc<dyn ChannelOutboundPort>,
            )]),
            tools,
            time_source: Arc::new(VirtualClock::new(100)),
        }),
    );
    engine.register_enricher(enricher, Duration::from_secs(1));
    (engine, guard)
}
#[tokio::test]
async fn coalesced_batch_with_removed_only_mention_skips_enrichment_model_and_reply() {
    let repos = Arc::new(InMemoryRepos::default());
    replace_rules(&repos, vec![batch_rule("*", PrincipalRole::Member, vec![])]);
    let enricher = Arc::new(EnrichCounter::default());
    let llm = Arc::new(CaptureLlm::default());
    let (engine, guard) = batch_engine(&repos, enricher.clone(), llm.clone(), None);
    let held = guard
        .inflight_semaphore()
        .acquire_owned()
        .await
        .expect("permit");
    assert_eq!(
        engine
            .admit_webhook(batch_request(
                "a",
                "user-a",
                "ambient-image",
                MentionKind::Ambient,
                Attachment::Image,
            ))
            .await
            .expect("a"),
        Outcome::Accepted
    );
    assert_eq!(
        engine
            .admit_webhook(batch_request(
                "b",
                "user-b",
                "directed-text",
                MentionKind::Addressed,
                Attachment::None,
            ))
            .await
            .expect("b"),
        Outcome::Accepted
    );
    wait_queued_turn(&repos).await;
    replace_rules(
        &repos,
        vec![
            batch_rule("user-b", PrincipalRole::Blocked, vec![]),
            batch_rule("*", PrincipalRole::Member, vec![]),
        ],
    );
    drop(held);
    engine.shutdown(Duration::from_secs(2)).await;
    assert_eq!(enricher.hits.load(Ordering::Acquire), 0);
    assert_eq!(llm.calls.load(Ordering::Acquire), 0);
    assert!(repos.sent_outbound.lock().expect("outbound").is_empty());
}
#[tokio::test]
async fn coalesced_batch_downgraded_member_constrains_visible_tools_to_intersection() {
    let repos = Arc::new(InMemoryRepos::default());
    replace_rules(
        &repos,
        vec![
            batch_rule("user-a", PrincipalRole::Member, vec!["read_secret"]),
            batch_rule("user-b", PrincipalRole::Member, vec!["read_secret"]),
        ],
    );
    let llm = Arc::new(CaptureLlm::default());
    let registry = Arc::new(super::MockToolRegistry::default());
    let (engine, guard) = batch_engine(
        &repos,
        Arc::new(EnrichCounter::default()),
        llm.clone(),
        Some(Arc::clone(&registry) as Arc<dyn ToolRegistryPort>),
    );
    let held = guard
        .inflight_semaphore()
        .acquire_owned()
        .await
        .expect("permit");
    assert_eq!(
        engine
            .admit_webhook(batch_request(
                "a",
                "user-a",
                "prompt_a",
                MentionKind::Ambient,
                Attachment::None,
            ))
            .await
            .expect("a"),
        Outcome::Accepted
    );
    assert_eq!(
        engine
            .admit_webhook(batch_request(
                "b",
                "user-b",
                "prompt_b",
                MentionKind::Addressed,
                Attachment::None,
            ))
            .await
            .expect("b"),
        Outcome::Accepted
    );
    wait_queued_turn(&repos).await;
    replace_rules(
        &repos,
        vec![
            batch_rule("user-a", PrincipalRole::Member, vec![]),
            batch_rule("user-b", PrincipalRole::Member, vec!["read_secret"]),
        ],
    );
    drop(held);
    engine.shutdown(Duration::from_secs(2)).await;
    assert_eq!(llm.calls.load(Ordering::Acquire), 1);
    let tools = llm.tools.lock().expect("tools");
    assert_eq!(tools.len(), 1);
    let entry = tools.first().expect("tool list");
    assert!(
        entry.is_empty(),
        "downgraded batch member must constrain tools: {entry:?}"
    );
    let prompts = llm.prompts.lock().expect("prompts");
    let prompt = prompts.first().expect("prompt");
    assert!(prompt.contains("prompt_a") && prompt.contains("prompt_b"));
}
#[tokio::test]
async fn coalesced_batch_unchanged_grants_keep_shared_tools_and_enrichment() {
    let repos = Arc::new(InMemoryRepos::default());
    replace_rules(
        &repos,
        vec![batch_rule("*", PrincipalRole::Member, vec!["read_secret"])],
    );
    let enricher = Arc::new(EnrichCounter::default());
    let llm = Arc::new(CaptureLlm::default());
    let registry = Arc::new(super::MockToolRegistry::default());
    let (engine, guard) = batch_engine(
        &repos,
        enricher.clone(),
        llm.clone(),
        Some(Arc::clone(&registry) as Arc<dyn ToolRegistryPort>),
    );
    let held = guard
        .inflight_semaphore()
        .acquire_owned()
        .await
        .expect("permit");
    assert_eq!(
        engine
            .admit_webhook(batch_request(
                "a",
                "user-a",
                "prompt_a",
                MentionKind::Ambient,
                Attachment::Image,
            ))
            .await
            .expect("a"),
        Outcome::Accepted
    );
    assert_eq!(
        engine
            .admit_webhook(batch_request(
                "b",
                "user-b",
                "prompt_b",
                MentionKind::Addressed,
                Attachment::None,
            ))
            .await
            .expect("b"),
        Outcome::Accepted
    );
    wait_queued_turn(&repos).await;
    drop(held);
    engine.shutdown(Duration::from_secs(2)).await;
    assert_eq!(enricher.hits.load(Ordering::Acquire), 1);
    assert_eq!(llm.calls.load(Ordering::Acquire), 1);
    assert_eq!(repos.sent_outbound.lock().expect("outbound").len(), 1);
    let tools = llm.tools.lock().expect("tools");
    assert_eq!(
        tools.first().map(Vec::as_slice),
        Some(["read_secret".to_owned()].as_slice())
    );
    let prompts = llm.prompts.lock().expect("prompts");
    let prompt = prompts.first().expect("prompt");
    assert!(prompt.contains("prompt_a") && prompt.contains("prompt_b"));
}
#[tokio::test]
async fn blocked_mention_removal_still_replies_to_remaining_addressed_member() {
    let repos = Arc::new(InMemoryRepos::default());
    replace_rules(&repos, vec![batch_rule("*", PrincipalRole::Member, vec![])]);
    let llm = Arc::new(CaptureLlm::default());
    let (engine, guard) = batch_engine(
        &repos,
        Arc::new(EnrichCounter::default()),
        llm.clone(),
        None,
    );
    let held = guard
        .inflight_semaphore()
        .acquire_owned()
        .await
        .expect("permit");
    assert_eq!(
        engine
            .admit_webhook(batch_request(
                "a",
                "user-a",
                "prompt_a",
                MentionKind::Addressed,
                Attachment::None,
            ))
            .await
            .expect("a"),
        Outcome::Accepted
    );
    assert_eq!(
        engine
            .admit_webhook(batch_request(
                "b",
                "user-b",
                "prompt_b",
                MentionKind::Addressed,
                Attachment::None,
            ))
            .await
            .expect("b"),
        Outcome::Accepted
    );
    wait_queued_turn(&repos).await;
    replace_rules(
        &repos,
        vec![
            batch_rule("user-b", PrincipalRole::Blocked, vec![]),
            batch_rule("*", PrincipalRole::Member, vec![]),
        ],
    );
    drop(held);
    engine.shutdown(Duration::from_secs(2)).await;
    assert_eq!(llm.calls.load(Ordering::Acquire), 1);
    let outbound = repos.sent_outbound.lock().expect("outbound");
    assert_eq!(outbound.len(), 1);
    let sent = outbound.first().expect("outbound message");
    assert_eq!(sent.reply_to_message_id.as_deref(), Some("p-a"));
    let prompts = llm.prompts.lock().expect("prompts");
    let prompt = prompts.first().expect("prompt");
    assert!(prompt.contains("prompt_a"));
    assert!(!prompt.contains("prompt_b"));
}

mod r5_policy_consistency {
    use super::*;
    use solen_core::channel::ConversationKey;
    use solen_core::policy::PrincipalRole;
    use solen_core::ports::{AccessRule, AccessRuleRepo, LlmToolCall};
    use std::collections::BTreeMap;
    use std::sync::atomic::Ordering::SeqCst;

    struct PausingAccess {
        repos: Arc<InMemoryRepos>,
        b_reads: AtomicUsize,
        hit: Notify,
        go: Notify,
    }
    impl AccessRuleRepo for PausingAccess {
        fn resolve_access<'a>(
            &'a self,
            key: &'a ConversationKey,
            principal: &'a str,
        ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>> {
            Box::pin(async move {
                if principal == "user-b" && self.b_reads.fetch_add(1, SeqCst) == 1 {
                    self.hit.notify_one();
                    self.go.notified().await;
                }
                self.repos.resolve_access(key, principal).await
            })
        }
        fn upsert_rule<'a>(
            &'a self,
            rule: &'a AccessRule,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.upsert_rule(rule)
        }
        fn list_rules(&self) -> BoxFuture<'_, Result<Vec<AccessRule>, SolenError>> {
            self.repos.list_rules()
        }
    }
    fn pausing_engine(
        repos: &Arc<InMemoryRepos>,
        enricher: Arc<EnrichCounter>,
        llm: Arc<dyn LlmProviderPort>,
        tools: Option<Arc<dyn ToolRegistryPort>>,
    ) -> (EngineRuntime, Arc<IngressGuard>, Arc<PausingAccess>) {
        let access = Arc::new(PausingAccess {
            repos: repos.clone(),
            b_reads: AtomicUsize::default(),
            hit: Notify::new(),
            go: Notify::new(),
        });
        let guard = Arc::new(IngressGuard::new(
            IngressGuardConfig {
                max_inflight_turns: 1,
                rate_limit_burst: 64,
                ..IngressGuardConfig::default()
            },
            access.clone(),
            repos.clone(),
        ));
        let settings = EngineSettings {
            group_debounce_ms: 500,
            group_debounce_max_messages: 2,
            max_inflight_turns: 1,
            ..EngineSettings::default()
        };
        let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
        let engine = EngineRuntime::with_ports(
            settings,
            pacing,
            guard.clone(),
            Arc::new(EnginePorts {
                conversations: repos.clone(),
                memory: repos.clone(),
                llm,
                channels: BTreeMap::from([(
                    ChannelKind::Local,
                    repos.clone() as Arc<dyn ChannelOutboundPort>,
                )]),
                tools,
                time_source: Arc::new(VirtualClock::new(100)),
            }),
        );
        engine.register_enricher(enricher, Duration::from_secs(1));
        (engine, guard, access)
    }
    async fn admit_pair(engine: &EngineRuntime, attachment: Attachment) {
        for request in [
            batch_request("a", "user-a", "prompt_a", MentionKind::Ambient, attachment),
            batch_request(
                "b",
                "user-b",
                "prompt_b",
                MentionKind::Addressed,
                Attachment::None,
            ),
        ] {
            assert_eq!(
                engine.admit_webhook(request).await.expect("admit"),
                Outcome::Accepted
            );
        }
    }
    #[tokio::test]
    async fn batch_revalidation_retries_to_consistent_policy_snapshot() {
        let repos = Arc::new(InMemoryRepos::default());
        replace_rules(
            &repos,
            vec![
                batch_rule("user-a", PrincipalRole::Member, vec![]),
                batch_rule("user-b", PrincipalRole::Member, vec![]),
            ],
        );
        let llm = Arc::new(CaptureLlm::default());
        let enricher = Arc::new(EnrichCounter::default());
        let llm_port: Arc<dyn LlmProviderPort> = llm.clone();
        let (engine, guard, access) = pausing_engine(&repos, enricher.clone(), llm_port, None);
        let held = guard
            .inflight_semaphore()
            .acquire_owned()
            .await
            .expect("permit");
        admit_pair(&engine, Attachment::Image).await;
        wait_queued_turn(&repos).await;
        replace_rules(
            &repos,
            vec![
                batch_rule("user-a", PrincipalRole::Member, vec!["read_secret"]),
                batch_rule("user-b", PrincipalRole::Member, vec![]),
            ],
        );
        drop(held);
        tokio::time::timeout(Duration::from_secs(2), access.hit.notified())
            .await
            .expect("second member read started");
        replace_rules(
            &repos,
            vec![
                batch_rule("user-a", PrincipalRole::Member, vec![]),
                batch_rule("user-b", PrincipalRole::Member, vec!["read_secret"]),
            ],
        );
        access.go.notify_one();
        engine.shutdown(Duration::from_secs(2)).await;
        assert_eq!(enricher.hits.load(Ordering::Acquire), 1);
        assert_eq!(llm.calls.load(SeqCst), 1);
        let tools = llm.tools.lock().expect("tools");
        assert!(
            tools.first().is_some_and(Vec::is_empty),
            "intersection over a consistent snapshot must stay empty: {tools:?}"
        );
        let prompts = llm.prompts.lock().expect("prompts");
        let prompt = prompts.first().expect("prompt");
        assert!(prompt.contains("prompt_a") && prompt.contains("prompt_b"));
    }
    #[tokio::test]
    async fn mute_during_member_authorization_skips_enrichment_and_model() {
        let repos = Arc::new(InMemoryRepos::default());
        replace_rules(
            &repos,
            vec![batch_rule("*", PrincipalRole::Member, vec!["read_secret"])],
        );
        let key = ConversationKey::parse(BATCH_SCOPE).expect("key");
        repos
            .touch(&key, ChannelKind::Local, "fixture".into(), 100)
            .await
            .expect("touch");
        let llm = Arc::new(CaptureLlm::default());
        let enricher = Arc::new(EnrichCounter::default());
        let llm_port: Arc<dyn LlmProviderPort> = llm.clone();
        let (engine, guard, access) = pausing_engine(&repos, enricher.clone(), llm_port, None);
        let held = guard
            .inflight_semaphore()
            .acquire_owned()
            .await
            .expect("permit");
        admit_pair(&engine, Attachment::Image).await;
        wait_queued_turn(&repos).await;
        drop(held);
        tokio::time::timeout(Duration::from_secs(2), access.hit.notified())
            .await
            .expect("second member read started");
        repos.set_muted(&key, MuteState::Muted).await.expect("mute");
        assert!(repos.get(&key).await.expect("get").expect("record").muted);
        access.go.notify_one();
        engine.shutdown(Duration::from_secs(2)).await;
        assert_eq!(enricher.hits.load(Ordering::Acquire), 0);
        assert_eq!(llm.calls.load(SeqCst), 0);
        assert!(repos.sent_outbound.lock().expect("outbound").is_empty());
    }
    #[tokio::test]
    async fn shutdown_cancels_blocked_member_authorization_and_releases_permits() {
        let repos = Arc::new(InMemoryRepos::default());
        replace_rules(&repos, vec![batch_rule("*", PrincipalRole::Member, vec![])]);
        let llm = Arc::new(CaptureLlm::default());
        let enricher = Arc::new(EnrichCounter::default());
        let llm_port: Arc<dyn LlmProviderPort> = llm.clone();
        let (engine, guard, access) = pausing_engine(&repos, enricher.clone(), llm_port, None);
        let sem = guard.inflight_semaphore();
        let held = Arc::clone(&sem).acquire_owned().await.expect("permit");
        admit_pair(&engine, Attachment::Image).await;
        wait_queued_turn(&repos).await;
        drop(held);
        tokio::time::timeout(Duration::from_secs(2), access.hit.notified())
            .await
            .expect("second member read started");
        let mut closing = Box::pin(engine.shutdown(Duration::from_millis(10)));
        let stopped = tokio::time::timeout(Duration::from_millis(500), &mut closing)
            .await
            .is_ok();
        let left = sem.available_permits();
        access.go.notify_one();
        if !stopped {
            tokio::time::timeout(Duration::from_secs(1), closing)
                .await
                .expect("fallback shutdown completion");
        }
        assert!(stopped, "shutdown must cancel blocked authorization read");
        assert_eq!(left, 1);
        assert_eq!(sem.available_permits(), 1);
        assert_eq!(engine.active_actor_count(), 0);
        assert_eq!(enricher.hits.load(Ordering::Acquire), 0);
        assert_eq!(llm.calls.load(SeqCst), 0);
    }
    struct RevokingLlm {
        repos: Arc<InMemoryRepos>,
        calls: AtomicUsize,
    }
    impl LlmProviderPort for RevokingLlm {
        fn provider_id(&self) -> &'static str {
            "revoking"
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
            _: Option<&'a dyn LlmStreamSink>,
            _: Option<&'a dyn CancelTokenPort>,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            Box::pin(async move {
                let call = self.calls.fetch_add(1, SeqCst);
                let tool_calls = if call == 0 {
                    replace_rules(
                        &self.repos,
                        vec![batch_rule("user-a", PrincipalRole::Member, vec![])],
                    );
                    vec![LlmToolCall {
                        call_id: "c1".into(),
                        tool_name: "read_secret".into(),
                        arguments: serde_json::json!({}),
                    }]
                } else {
                    vec![]
                };
                Ok(LlmResponse {
                    provider_id: "revoking".into(),
                    model: request.model_alias.clone(),
                    text: if call == 0 {
                        String::new()
                    } else {
                        "done".into()
                    },
                    tool_calls,
                    usage: TokenUsage::default(),
                })
            })
        }
    }
    #[tokio::test]
    async fn tool_invocation_rechecks_policy_snapshot_after_model_returns() {
        let repos = Arc::new(InMemoryRepos::default());
        replace_rules(
            &repos,
            vec![batch_rule(
                "user-a",
                PrincipalRole::Member,
                vec!["read_secret"],
            )],
        );
        let llm = Arc::new(RevokingLlm {
            repos: repos.clone(),
            calls: AtomicUsize::default(),
        });
        let registry = Arc::new(super::super::MockToolRegistry::default());
        let llm_port: Arc<dyn LlmProviderPort> = llm.clone();
        let tools: Arc<dyn ToolRegistryPort> = registry.clone();
        let (engine, _, _) = pausing_engine(
            &repos,
            Arc::new(EnrichCounter::default()),
            llm_port,
            Some(tools),
        );
        assert_eq!(
            engine
                .admit_webhook(batch_request(
                    "a",
                    "user-a",
                    "prompt_a",
                    MentionKind::Addressed,
                    Attachment::None,
                ))
                .await
                .expect("admit"),
            Outcome::Accepted
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while repos.sent_outbound.lock().expect("outbound").is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("turn completed");
        engine.shutdown(Duration::from_secs(2)).await;
        assert_eq!(llm.calls.load(SeqCst), 2);
        assert!(
            registry.invoked_tools.lock().expect("tools").is_empty(),
            "stale policy snapshot must deny tool provider invocation"
        );
    }
}

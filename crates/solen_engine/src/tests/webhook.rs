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
    monotonic: Arc<super::ManualClock>,
    dedup: Arc<dyn solen_core::ports::DedupRepo>,
    outbound: Arc<dyn ChannelOutboundPort>,
) -> EngineRuntime {
    let guard = super::clock::limited_guard(repos, dedup, monotonic.clone());
    EngineRuntime::with_ports_decider_and_clock(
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
        Arc::new(crate::DeterministicInterjectionDecider),
        monotonic,
    )
}
#[tokio::test]
async fn webhook_db_fault_and_rate_limit_return_slot_without_polluting_dedup() {
    let repos = Arc::new(InMemoryRepos::default());
    let clock = Arc::new(VirtualClock::new(100));
    let monotonic = Arc::new(super::ManualClock::default());
    let engine = wired(
        &repos,
        clock.clone(),
        monotonic.clone(),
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
    clock.advance(31_536_000);
    assert_eq!(
        engine.admit_webhook(retry()).await.expect("rate"),
        Outcome::Busy {
            reason: "rate_limited"
        }
    );
    assert!(repos.dedup.lock().expect("map").is_empty());
    clock.advance(-63_072_000);
    monotonic.advance(1);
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
        Arc::default(),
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
    fn has_model_alias(&self, alias: &str) -> bool {
        alias == self.supported_alias || alias == "text-only"
    }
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
        fn sync_access_revision(&self) -> Option<u64> {
            self.repos.sync_access_revision()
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

mod r6_policy_boundaries {
    use super::*;
    use solen_core::policy::ToolMutability;
    use solen_core::ports::{
        DedupRepo, DedupStatus, LlmToolCall, ToolCallContext, ToolName, ToolOutput, ToolSpec,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::Ordering::SeqCst;
    use tokio::time::timeout;
    use tokio_util::sync::CancellationToken;

    struct GatedAccess {
        repos: Arc<InMemoryRepos>,
        reads: AtomicUsize,
        hit: Notify,
        go: Notify,
    }
    impl AccessRuleRepo for GatedAccess {
        fn resolve_access<'a>(
            &'a self,
            key: &'a ConversationKey,
            principal: &'a str,
        ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>> {
            Box::pin(async move {
                if self.reads.fetch_add(1, SeqCst) == 0 {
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

    struct GatedDedup {
        repos: Arc<InMemoryRepos>,
        entered: Notify,
        release: Notify,
        first: AtomicUsize,
    }
    impl DedupRepo for GatedDedup {
        fn record_if_new<'a>(
            &'a self,
            channel: ChannelKind,
            event_key: &'a str,
            seen_unix: i64,
        ) -> BoxFuture<'a, Result<DedupStatus, SolenError>> {
            Box::pin(async move {
                if self.first.fetch_add(1, SeqCst) == 0 {
                    self.entered.notify_one();
                    self.release.notified().await;
                }
                self.repos
                    .record_if_new(channel, event_key, seen_unix)
                    .await
            })
        }
        fn record_if_all_new<'a>(
            &'a self,
            channel: ChannelKind,
            keys: &'a [String],
            seen_unix: i64,
        ) -> BoxFuture<'a, Result<DedupStatus, SolenError>> {
            self.repos.record_if_all_new(channel, keys, seen_unix)
        }
        fn release_if_seen<'a>(
            &'a self,
            channel: ChannelKind,
            event_key: &'a str,
            seen_unix: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.release_if_seen(channel, event_key, seen_unix)
        }
        fn release_keys_if_seen<'a>(
            &'a self,
            channel: ChannelKind,
            keys: &'a [String],
            seen_unix: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.release_keys_if_seen(channel, keys, seen_unix)
        }
        fn prune_before(&self, cutoff_unix: i64) -> BoxFuture<'_, Result<u64, SolenError>> {
            self.repos.prune_before(cutoff_unix)
        }
    }

    fn test_engine(
        repos: &Arc<InMemoryRepos>,
        access: Arc<dyn AccessRuleRepo>,
        dedup: Arc<dyn DedupRepo>,
        llm: Arc<dyn LlmProviderPort>,
        tools: Option<Arc<dyn ToolRegistryPort>>,
        settings: EngineSettings,
    ) -> (EngineRuntime, Arc<IngressGuard>) {
        let guard = Arc::new(IngressGuard::new(
            IngressGuardConfig {
                max_inflight_turns: 1,
                rate_limit_burst: 64,
                ..IngressGuardConfig::default()
            },
            access,
            dedup,
        ));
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
        (engine, guard)
    }

    #[tokio::test]
    async fn shutdown_wakes_suspended_webhook_and_submit_permission_reads() {
        for mode in ["webhook", "submit"] {
            let repos = Arc::new(InMemoryRepos::default());
            replace_rules(
                &repos,
                vec![batch_rule("user-a", PrincipalRole::Admin, vec![])],
            );
            let access = Arc::new(GatedAccess {
                repos: repos.clone(),
                reads: AtomicUsize::default(),
                hit: Notify::new(),
                go: Notify::new(),
            });
            let llm = mock(MockLlmMode::Echo);
            let settings = EngineSettings {
                group_debounce_ms: 0,
                max_inflight_turns: 1,
                ..EngineSettings::default()
            };
            let (engine, guard) = test_engine(
                &repos,
                access.clone(),
                repos.clone(),
                llm.clone(),
                None,
                settings,
            );
            let task_engine = engine.clone();
            let task = tokio::spawn(async move {
                if mode == "webhook" {
                    matches!(
                        task_engine.admit_webhook(request("id")).await,
                        Ok(Outcome::Closing)
                    )
                } else {
                    task_engine
                        .submit(request("id").message, None, None)
                        .await
                        .is_err()
                }
            });
            timeout(Duration::from_secs(2), access.hit.notified())
                .await
                .expect("first permission read started");
            assert!(repos.dedup.lock().expect("dedup").is_empty());
            let mut close = Box::pin(engine.shutdown(Duration::from_millis(10)));
            let stopped = timeout(Duration::from_millis(500), &mut close)
                .await
                .is_ok();
            access.go.notify_waiters();
            if !stopped {
                timeout(Duration::from_secs(1), close)
                    .await
                    .expect("fallback shutdown completion");
            }
            assert!(stopped, "shutdown must wake blocked admission ({mode})");
            assert!(
                timeout(Duration::from_secs(1), task)
                    .await
                    .expect("admission resolved")
                    .expect("task")
            );
            assert_eq!(llm.calls.load(SeqCst), 0);
            assert!(repos.dedup.lock().expect("dedup").is_empty());
            assert_eq!(guard.inflight_semaphore().available_permits(), 1);
            assert_eq!(engine.active_actor_count(), 0);
        }
    }

    #[tokio::test]
    async fn caller_cancel_wakes_suspended_submit_permission_read() {
        let repos = Arc::new(InMemoryRepos::default());
        let access = Arc::new(GatedAccess {
            repos: repos.clone(),
            reads: AtomicUsize::default(),
            hit: Notify::new(),
            go: Notify::new(),
        });
        let llm = mock(MockLlmMode::Echo);
        let settings = EngineSettings {
            group_debounce_ms: 0,
            max_inflight_turns: 1,
            ..EngineSettings::default()
        };
        let (engine, _guard) = test_engine(
            &repos,
            access.clone(),
            repos.clone(),
            llm.clone(),
            None,
            settings,
        );
        let task_engine = engine.clone();
        let caller = CancellationToken::new();
        let caller_task = caller.clone();
        let task = tokio::spawn(async move {
            task_engine
                .submit(request("id").message, None, Some(caller_task))
                .await
                .is_err()
        });
        timeout(Duration::from_secs(2), access.hit.notified())
            .await
            .expect("first permission read started");
        caller.cancel();
        assert!(
            timeout(Duration::from_secs(1), task)
                .await
                .expect("caller cancel woke admission")
                .expect("task")
        );
        engine.shutdown(Duration::from_secs(1)).await;
        assert_eq!(llm.calls.load(SeqCst), 0);
        assert!(repos.dedup.lock().expect("dedup").is_empty());
    }

    #[tokio::test]
    async fn shutdown_compensates_submit_paused_in_persistent_dedup() {
        let repos = Arc::new(InMemoryRepos::default());
        let dedup = Arc::new(GatedDedup {
            repos: repos.clone(),
            entered: Notify::new(),
            release: Notify::new(),
            first: AtomicUsize::default(),
        });
        let llm = mock(MockLlmMode::Echo);
        let settings = EngineSettings {
            group_debounce_ms: 0,
            max_inflight_turns: 1,
            ..EngineSettings::default()
        };
        let (engine, guard) = test_engine(
            &repos,
            repos.clone(),
            dedup.clone(),
            llm.clone(),
            None,
            settings,
        );
        let task_engine = engine.clone();
        let submit = tokio::spawn(async move {
            task_engine
                .submit(request("id").message, None, None)
                .await
                .is_err()
        });
        timeout(Duration::from_secs(2), dedup.entered.notified())
            .await
            .expect("dedup write started");
        let mut close = Box::pin(engine.shutdown(Duration::from_millis(10)));
        assert!(
            timeout(Duration::from_millis(50), &mut close)
                .await
                .is_err(),
            "shutdown must wait for the admission read guard"
        );
        dedup.release.notify_one();
        timeout(Duration::from_secs(1), close)
            .await
            .expect("shutdown completes");
        assert!(
            timeout(Duration::from_secs(1), submit)
                .await
                .expect("submit returns")
                .expect("task")
        );
        assert!(repos.dedup.lock().expect("dedup").is_empty());
        assert_eq!(llm.calls.load(SeqCst), 0);
        assert_eq!(guard.inflight_semaphore().available_permits(), 1);
        assert_eq!(engine.active_actor_count(), 0);
    }

    struct GatedEnricher {
        calls: AtomicUsize,
        hit: Notify,
        go: Notify,
    }
    impl InboundEnrichmentPort for GatedEnricher {
        fn channel_kind(&self) -> ChannelKind {
            ChannelKind::Local
        }
        fn enrich<'a>(
            &'a self,
            _req: EnrichmentRequest,
            _cancel: Option<&'a dyn CancelTokenPort>,
        ) -> BoxFuture<'a, Result<EnrichmentOutcome, SolenError>> {
            Box::pin(async move {
                if self.calls.fetch_add(1, SeqCst) == 0 {
                    self.hit.notify_one();
                    self.go.notified().await;
                }
                Ok(EnrichmentOutcome::default())
            })
        }
    }

    #[tokio::test]
    async fn batch_enrichment_rechecks_policy_before_next_source() {
        let repos = Arc::new(InMemoryRepos::default());
        replace_rules(
            &repos,
            vec![
                batch_rule("user-a", PrincipalRole::Admin, vec!["read_secret"]),
                batch_rule("user-b", PrincipalRole::Admin, vec!["read_secret"]),
            ],
        );
        let llm = Arc::new(CaptureLlm::default());
        let enricher = Arc::new(GatedEnricher {
            calls: AtomicUsize::default(),
            hit: Notify::new(),
            go: Notify::new(),
        });
        let settings = EngineSettings {
            group_debounce_ms: 500,
            group_debounce_max_messages: 2,
            max_inflight_turns: 1,
            ..EngineSettings::default()
        };
        let (engine, guard) = test_engine(
            &repos,
            repos.clone(),
            repos.clone(),
            llm.clone(),
            None,
            settings,
        );
        engine.register_enricher(enricher.clone(), Duration::from_secs(1));
        let held = guard
            .inflight_semaphore()
            .acquire_owned()
            .await
            .expect("permit");
        for item in [
            batch_request(
                "a",
                "user-a",
                "prompt_a",
                MentionKind::Ambient,
                Attachment::Image,
            ),
            batch_request(
                "b",
                "user-b",
                "prompt_b",
                MentionKind::Addressed,
                Attachment::Image,
            ),
        ] {
            assert_eq!(
                engine.admit_webhook(item).await.expect("admit"),
                Outcome::Accepted
            );
        }
        wait_queued_turn(&repos).await;
        drop(held);
        timeout(Duration::from_secs(2), enricher.hit.notified())
            .await
            .expect("first enrichment started");
        replace_rules(
            &repos,
            vec![
                batch_rule("user-a", PrincipalRole::Admin, vec!["read_secret"]),
                batch_rule("user-b", PrincipalRole::Blocked, vec![]),
            ],
        );
        enricher.go.notify_one();
        engine.shutdown(Duration::from_secs(2)).await;
        assert_eq!(enricher.calls.load(SeqCst), 1);
        assert_eq!(llm.calls.load(SeqCst), 0);
        assert!(repos.sent_outbound.lock().expect("outbound").is_empty());
    }

    struct GatedTools {
        reads: AtomicUsize,
        calls: Mutex<Vec<String>>,
        hit: Notify,
        go: Notify,
    }
    impl ToolRegistryPort for GatedTools {
        fn list_for_scope(&self, _key: &ConversationKey, _role: PrincipalRole) -> Vec<ToolSpec> {
            vec![
                ToolSpec {
                    name: ToolName::parse("read_secret").expect("valid tool"),
                    description: "Read-only synthetic tool".to_owned(),
                    input_schema: serde_json::json!({"type": "object"}),
                    mutability: ToolMutability::ReadOnly,
                    timeout_ms: 5_000,
                },
                ToolSpec {
                    name: ToolName::parse("mutate_secret").expect("valid tool"),
                    description: "Mutating synthetic tool".to_owned(),
                    input_schema: serde_json::json!({"type": "object"}),
                    mutability: ToolMutability::Mutating,
                    timeout_ms: 5_000,
                },
            ]
        }
        fn list_for_scope_versioned(
            &self,
            key: &ConversationKey,
            role: PrincipalRole,
        ) -> (u64, Vec<ToolSpec>) {
            (17, self.list_for_scope(key, role))
        }
        fn invoke<'a>(
            &'a self,
            _ctx: &'a ToolCallContext,
            tool_name: &'a str,
            _arguments: serde_json::Value,
        ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
            Box::pin(async move {
                self.calls.lock().expect("calls").push(tool_name.to_owned());
                if tool_name == "read_secret" && self.reads.fetch_add(1, SeqCst) == 0 {
                    self.hit.notify_one();
                    self.go.notified().await;
                }
                Ok(ToolOutput {
                    content: format!("ran:{tool_name}"),
                    is_error: false,
                    truncated: false,
                })
            })
        }
    }

    struct TwoCallLlm {
        calls: AtomicUsize,
        mode: &'static str,
    }
    impl LlmProviderPort for TwoCallLlm {
        fn provider_id(&self) -> &'static str {
            "r6-two-call"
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
                let turn = self.calls.fetch_add(1, SeqCst);
                let tool_calls = if turn == 0 {
                    let names: &[&str] = if self.mode == "write" {
                        &["read_secret", "mutate_secret"]
                    } else {
                        &["read_secret", "read_secret"]
                    };
                    names
                        .iter()
                        .enumerate()
                        .map(|(index, name)| LlmToolCall {
                            call_id: format!("c{index}"),
                            tool_name: (*name).to_owned(),
                            arguments: serde_json::json!({}),
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                Ok(LlmResponse {
                    provider_id: "r6-two-call".to_owned(),
                    model: request.model_alias.clone(),
                    text: "answer".to_owned(),
                    tool_calls,
                    usage: TokenUsage::default(),
                })
            })
        }
    }

    #[tokio::test]
    async fn read_permit_and_post_read_wave_write_recheck_policy() {
        for mode in ["reads", "write"] {
            let repos = Arc::new(InMemoryRepos::default());
            replace_rules(
                &repos,
                vec![batch_rule(
                    "user-a",
                    PrincipalRole::Admin,
                    vec!["read_secret", "mutate_secret"],
                )],
            );
            let registry = Arc::new(GatedTools {
                reads: AtomicUsize::default(),
                calls: Mutex::new(Vec::new()),
                hit: Notify::new(),
                go: Notify::new(),
            });
            let llm = Arc::new(TwoCallLlm {
                calls: AtomicUsize::default(),
                mode,
            });
            let settings = EngineSettings {
                group_debounce_ms: 0,
                max_inflight_turns: 1,
                max_read_tool_concurrency: 1,
                ..EngineSettings::default()
            };
            let tools: Arc<dyn ToolRegistryPort> = registry.clone();
            let (engine, _guard) = test_engine(
                &repos,
                repos.clone(),
                repos.clone(),
                llm.clone(),
                Some(tools),
                settings,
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
            timeout(Duration::from_secs(2), registry.hit.notified())
                .await
                .expect("first read started");
            replace_rules(
                &repos,
                vec![batch_rule("user-a", PrincipalRole::Member, vec![])],
            );
            registry.go.notify_one();
            timeout(Duration::from_secs(2), async {
                while repos.sent_outbound.lock().expect("outbound").is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("turn completed");
            engine.shutdown(Duration::from_secs(2)).await;
            assert_eq!(
                registry.calls.lock().expect("calls").as_slice(),
                ["read_secret"],
                "mode={mode}: stale snapshot must deny remaining tools"
            );
            assert!(llm.calls.load(SeqCst) >= 2);
        }
    }
}

mod r7_policy_and_cancel_guards {
    use super::*;
    use solen_core::policy::ToolMutability;
    use solen_core::ports::{
        AccessRule, AccessRuleRepo, ConversationRecord, LlmToolCall, MuteState, StoredMessage,
        ToolCallContext, ToolName, ToolOutput, ToolSpec,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use tokio_util::sync::CancellationToken;

    struct PendingAccess;
    impl AccessRuleRepo for PendingAccess {
        fn resolve_access<'a>(
            &'a self,
            _key: &'a ConversationKey,
            _principal: &'a str,
        ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>> {
            Box::pin(async { std::future::pending().await })
        }
        fn upsert_rule<'a>(
            &'a self,
            _rule: &'a AccessRule,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn list_rules(&self) -> BoxFuture<'_, Result<Vec<AccessRule>, SolenError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[tokio::test]
    async fn dropped_submit_with_caller_token_aborts_link_task() {
        let repos = Arc::new(InMemoryRepos::default());
        let guard = Arc::new(IngressGuard::new(
            IngressGuardConfig {
                max_inflight_turns: 1,
                rate_limit_burst: 64,
                ..IngressGuardConfig::default()
            },
            Arc::new(PendingAccess),
            repos.clone(),
        ));
        let settings = EngineSettings::default();
        let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
        let engine = EngineRuntime::with_ports(
            settings,
            pacing,
            guard,
            Arc::new(EnginePorts {
                conversations: repos.clone(),
                memory: repos.clone(),
                llm: mock(MockLlmMode::Echo),
                channels: BTreeMap::new(),
                tools: None,
                time_source: Arc::new(VirtualClock::new(100)),
            }),
        );
        let metrics = tokio::runtime::Handle::current().metrics();
        let baseline = metrics.num_alive_tasks();
        for index in 0..16 {
            let caller = CancellationToken::new();
            let mut submit = Box::pin(engine.submit(
                local_msg(
                    "local:webhook",
                    &format!("e{index}"),
                    &format!("m{index}"),
                    ChatVisibility::Direct,
                    MentionKind::Addressed,
                ),
                None,
                Some(caller),
            ));
            assert!(
                std::future::Future::poll(
                    submit.as_mut(),
                    &mut std::task::Context::from_waker(std::task::Waker::noop())
                )
                .is_pending()
            );
            drop(submit);
        }
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            metrics.num_alive_tasks(),
            baseline,
            "dropped submits must abort caller-linked tasks immediately"
        );
        engine.shutdown(Duration::from_millis(10)).await;
        assert_eq!(metrics.num_alive_tasks(), baseline);
    }

    struct GatedConversation {
        inner: Arc<InMemoryRepos>,
        armed: AtomicBool,
        hit: Notify,
        go: Notify,
    }
    impl ConversationRepo for GatedConversation {
        fn sync_conversation_revision(&self, key: &ConversationKey) -> Option<u64> {
            self.inner.sync_conversation_revision(key)
        }
        fn get<'a>(
            &'a self,
            key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
            Box::pin(async move {
                if self.armed.swap(false, SeqCst) {
                    self.hit.notify_one();
                    self.go.notified().await;
                }
                self.inner.get(key).await
            })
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
        fn touch<'a>(
            &'a self,
            key: &'a ConversationKey,
            channel: ChannelKind,
            title: String,
            now: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.inner.touch(key, channel, title, now)
        }
        fn has_platform_message<'a>(
            &'a self,
            key: &'a ConversationKey,
            platform_id: &'a str,
        ) -> BoxFuture<'a, Result<bool, SolenError>> {
            self.inner.has_platform_message(key, platform_id)
        }
        fn append_message<'a>(
            &'a self,
            message: &'a StoredMessage,
        ) -> BoxFuture<'a, Result<i64, SolenError>> {
            self.inner.append_message(message)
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
        fn conversation_revision(
            &self,
            key: &ConversationKey,
        ) -> BoxFuture<'_, Result<Option<u64>, SolenError>> {
            self.inner.conversation_revision(key)
        }
    }

    struct GatedTools {
        reads: AtomicUsize,
        calls: Mutex<Vec<String>>,
        hit: Notify,
        go: Notify,
    }
    impl ToolRegistryPort for GatedTools {
        fn list_for_scope(&self, _key: &ConversationKey, _role: PrincipalRole) -> Vec<ToolSpec> {
            vec![ToolSpec {
                name: ToolName::parse("read_secret").expect("valid tool"),
                description: "Read-only synthetic tool".to_owned(),
                input_schema: serde_json::json!({"type": "object"}),
                mutability: ToolMutability::ReadOnly,
                timeout_ms: 5_000,
            }]
        }
        fn list_for_scope_versioned(
            &self,
            key: &ConversationKey,
            role: PrincipalRole,
        ) -> (u64, Vec<ToolSpec>) {
            (17, self.list_for_scope(key, role))
        }
        fn invoke<'a>(
            &'a self,
            _ctx: &'a ToolCallContext,
            tool_name: &'a str,
            _arguments: serde_json::Value,
        ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
            Box::pin(async move {
                self.calls.lock().expect("calls").push(tool_name.to_owned());
                if self.reads.fetch_add(1, SeqCst) == 0 {
                    self.hit.notify_one();
                    self.go.notified().await;
                }
                Ok(ToolOutput {
                    content: format!("ran:{tool_name}"),
                    is_error: false,
                    truncated: false,
                })
            })
        }
    }

    struct ReadTwiceLlm {
        calls: AtomicUsize,
    }
    impl LlmProviderPort for ReadTwiceLlm {
        fn provider_id(&self) -> &'static str {
            "r7-read-twice"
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
                let turn = self.calls.fetch_add(1, SeqCst);
                let tool_calls = if turn == 0 {
                    (0..2)
                        .map(|index| LlmToolCall {
                            call_id: format!("c{index}"),
                            tool_name: "read_secret".to_owned(),
                            arguments: serde_json::json!({}),
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                Ok(LlmResponse {
                    provider_id: "r7-read-twice".to_owned(),
                    model: request.model_alias.clone(),
                    text: "answer".to_owned(),
                    tool_calls,
                    usage: TokenUsage::default(),
                })
            })
        }
    }

    #[tokio::test]
    async fn policy_recheck_rejects_access_change_committed_during_conversation_read() {
        let repos = Arc::new(InMemoryRepos::default());
        replace_rules(
            &repos,
            vec![batch_rule(
                "user-a",
                PrincipalRole::Admin,
                vec!["read_secret"],
            )],
        );
        let conversation = Arc::new(GatedConversation {
            inner: repos.clone(),
            armed: AtomicBool::new(false),
            hit: Notify::new(),
            go: Notify::new(),
        });
        let registry = Arc::new(GatedTools {
            reads: AtomicUsize::default(),
            calls: Mutex::new(Vec::new()),
            hit: Notify::new(),
            go: Notify::new(),
        });
        let llm = Arc::new(ReadTwiceLlm {
            calls: AtomicUsize::default(),
        });
        let settings = EngineSettings {
            group_debounce_ms: 0,
            max_inflight_turns: 1,
            max_read_tool_concurrency: 1,
            ..EngineSettings::default()
        };
        let guard = Arc::new(IngressGuard::new(
            IngressGuardConfig {
                max_inflight_turns: 1,
                rate_limit_burst: 64,
                ..IngressGuardConfig::default()
            },
            repos.clone(),
            repos.clone(),
        ));
        let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
        let engine = EngineRuntime::with_ports(
            settings,
            pacing,
            guard,
            Arc::new(EnginePorts {
                conversations: conversation.clone(),
                memory: repos.clone(),
                llm,
                channels: BTreeMap::from([(
                    ChannelKind::Local,
                    repos.clone() as Arc<dyn ChannelOutboundPort>,
                )]),
                tools: Some(registry.clone()),
                time_source: Arc::new(VirtualClock::new(100)),
            }),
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
        tokio::time::timeout(Duration::from_secs(2), registry.hit.notified())
            .await
            .expect("first read started");
        conversation.armed.store(true, SeqCst);
        registry.go.notify_one();
        tokio::time::timeout(Duration::from_secs(2), conversation.hit.notified())
            .await
            .expect("policy recheck paused in conversation read");
        replace_rules(
            &repos,
            vec![batch_rule("user-a", PrincipalRole::Member, vec![])],
        );
        conversation.go.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            while repos.sent_outbound.lock().expect("outbound").is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("turn completed");
        engine.shutdown(Duration::from_secs(2)).await;
        assert_eq!(
            registry.calls.lock().expect("calls").as_slice(),
            ["read_secret"],
            "access change committed during the recheck conversation read must deny the second tool"
        );
    }
}

mod r7_shutdown_admission {
    use super::*;
    use solen_core::ports::AccessRuleRepo;
    use std::collections::BTreeMap;
    use tokio::time::timeout;

    struct PendingAccess;
    impl AccessRuleRepo for PendingAccess {
        fn resolve_access<'a>(
            &'a self,
            _key: &'a ConversationKey,
            _principal: &'a str,
        ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>> {
            Box::pin(async { std::future::pending().await })
        }
        fn upsert_rule<'a>(
            &'a self,
            _rule: &'a AccessRule,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn list_rules(&self) -> BoxFuture<'_, Result<Vec<AccessRule>, SolenError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[tokio::test]
    async fn cancel_admission_releases_suspended_webhook_without_engine_shutdown() {
        let repos = Arc::new(InMemoryRepos::default());
        let guard = Arc::new(IngressGuard::new(
            IngressGuardConfig {
                max_inflight_turns: 1,
                rate_limit_burst: 64,
                ..IngressGuardConfig::default()
            },
            Arc::new(PendingAccess),
            repos.clone(),
        ));
        let settings = EngineSettings {
            group_debounce_ms: 0,
            max_inflight_turns: 1,
            ..EngineSettings::default()
        };
        let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
        let engine = EngineRuntime::with_ports(
            settings,
            pacing,
            guard,
            Arc::new(EnginePorts {
                conversations: repos.clone(),
                memory: repos.clone(),
                llm: mock(MockLlmMode::Echo),
                channels: BTreeMap::new(),
                tools: None,
                time_source: Arc::new(VirtualClock::new(100)),
            }),
        );
        let task_engine = engine.clone();
        let pending = tokio::spawn(async move { task_engine.admit_webhook(request("id")).await });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        engine.cancel_admission();
        let outcome = timeout(Duration::from_millis(500), pending)
            .await
            .expect("cancelled admission returns")
            .expect("join")
            .expect("admit");
        assert_eq!(outcome, Outcome::Closing);
        assert!(repos.dedup.lock().expect("dedup").is_empty());
        assert_eq!(engine.active_actor_count(), 0);
        assert!(matches!(
            engine
                .submit(
                    local_msg(
                        "local:webhook",
                        "x",
                        "y",
                        ChatVisibility::Direct,
                        MentionKind::Addressed,
                    ),
                    None,
                    None,
                )
                .await,
            Err(SolenError::Cancelled { .. })
        ));
        engine.shutdown(Duration::from_millis(10)).await;
    }
}

mod r8_sync_policy_gate {
    use super::*;
    use solen_core::policy::ToolMutability;
    use solen_core::ports::{
        AccessRule, AccessRuleRepo, ConversationRecord, LlmToolCall, MuteState, StoredMessage,
        ToolCallContext, ToolName, ToolOutput, ToolSpec,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use tokio::time::timeout;

    struct SyncAccess {
        repos: Arc<InMemoryRepos>,
        armed: AtomicBool,
        count: AtomicUsize,
        hit: Notify,
        go: Notify,
    }
    impl AccessRuleRepo for SyncAccess {
        fn resolve_access<'a>(
            &'a self,
            key: &'a ConversationKey,
            principal: &'a str,
        ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>> {
            self.repos.resolve_access(key, principal)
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
        fn access_revision(&self) -> BoxFuture<'_, Result<u64, SolenError>> {
            Box::pin(async move {
                if self.armed.load(SeqCst) && self.count.fetch_add(1, SeqCst) == 2 {
                    self.armed.store(false, SeqCst);
                    self.hit.notify_one();
                    self.go.notified().await;
                }
                self.repos.access_revision().await
            })
        }
        fn sync_access_revision(&self) -> Option<u64> {
            self.repos.sync_access_revision()
        }
    }

    struct SyncConversations {
        repos: Arc<InMemoryRepos>,
    }
    impl ConversationRepo for SyncConversations {
        fn get<'a>(
            &'a self,
            key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
            self.repos.get(key)
        }
        fn upsert<'a>(
            &'a self,
            record: &'a ConversationRecord,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.upsert(record)
        }
        fn set_muted<'a>(
            &'a self,
            key: &'a ConversationKey,
            state: MuteState,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.set_muted(key, state)
        }
        fn touch<'a>(
            &'a self,
            key: &'a ConversationKey,
            channel: ChannelKind,
            title: String,
            now: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.touch(key, channel, title, now)
        }
        fn has_platform_message<'a>(
            &'a self,
            key: &'a ConversationKey,
            platform_id: &'a str,
        ) -> BoxFuture<'a, Result<bool, SolenError>> {
            self.repos.has_platform_message(key, platform_id)
        }
        fn append_message<'a>(
            &'a self,
            message: &'a StoredMessage,
        ) -> BoxFuture<'a, Result<i64, SolenError>> {
            self.repos.append_message(message)
        }
        fn recent_messages<'a>(
            &'a self,
            key: &'a ConversationKey,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            self.repos.recent_messages(key, limit)
        }
        fn messages_after<'a>(
            &'a self,
            key: &'a ConversationKey,
            after_id: i64,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            self.repos.messages_after(key, after_id, limit)
        }
        fn conversation_revision(
            &self,
            key: &ConversationKey,
        ) -> BoxFuture<'_, Result<Option<u64>, SolenError>> {
            self.repos.conversation_revision(key)
        }
        fn sync_conversation_revision(&self, key: &ConversationKey) -> Option<u64> {
            self.repos.sync_conversation_revision(key)
        }
    }

    struct PausingTools {
        reads: AtomicUsize,
        calls: Mutex<Vec<String>>,
        hit: Notify,
        go: Notify,
    }
    impl ToolRegistryPort for PausingTools {
        fn list_for_scope(&self, _key: &ConversationKey, _role: PrincipalRole) -> Vec<ToolSpec> {
            vec![
                ToolSpec {
                    name: ToolName::parse("read_secret").expect("valid tool"),
                    description: "Read-only synthetic tool".to_owned(),
                    input_schema: serde_json::json!({"type": "object"}),
                    mutability: ToolMutability::ReadOnly,
                    timeout_ms: 5_000,
                },
                ToolSpec {
                    name: ToolName::parse("mutate_secret").expect("valid tool"),
                    description: "Mutating synthetic tool".to_owned(),
                    input_schema: serde_json::json!({"type": "object"}),
                    mutability: ToolMutability::Mutating,
                    timeout_ms: 5_000,
                },
            ]
        }
        fn list_for_scope_versioned(
            &self,
            key: &ConversationKey,
            role: PrincipalRole,
        ) -> (u64, Vec<ToolSpec>) {
            (23, self.list_for_scope(key, role))
        }
        fn invoke<'a>(
            &'a self,
            _ctx: &'a ToolCallContext,
            tool_name: &'a str,
            _arguments: serde_json::Value,
        ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
            Box::pin(async move {
                self.calls.lock().expect("calls").push(tool_name.to_owned());
                if tool_name == "read_secret" && self.reads.fetch_add(1, SeqCst) == 0 {
                    self.hit.notify_one();
                    self.go.notified().await;
                }
                Ok(ToolOutput {
                    content: format!("ran:{tool_name}"),
                    is_error: false,
                    truncated: false,
                })
            })
        }
    }

    struct TwoToolLlm {
        calls: AtomicUsize,
        write: bool,
    }
    impl LlmProviderPort for TwoToolLlm {
        fn provider_id(&self) -> &'static str {
            "r8-two-tool"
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
                let turn = self.calls.fetch_add(1, SeqCst);
                let tool_calls = if turn == 0 {
                    let names: &[&str] = if self.write {
                        &["read_secret", "mutate_secret"]
                    } else {
                        &["read_secret", "read_secret"]
                    };
                    names
                        .iter()
                        .enumerate()
                        .map(|(index, name)| LlmToolCall {
                            call_id: format!("c{index}"),
                            tool_name: (*name).to_owned(),
                            arguments: serde_json::json!({}),
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                Ok(LlmResponse {
                    provider_id: "r8-two-tool".to_owned(),
                    model: request.model_alias.clone(),
                    text: "answer".to_owned(),
                    tool_calls,
                    usage: TokenUsage::default(),
                })
            })
        }
    }

    #[derive(Clone, Copy)]
    enum ToolMode {
        Read,
        Write,
    }

    struct Harness {
        repos: Arc<InMemoryRepos>,
        key: ConversationKey,
        access: Arc<SyncAccess>,
        registry: Arc<PausingTools>,
        llm: Arc<TwoToolLlm>,
        engine: EngineRuntime,
    }

    async fn harness(mode: ToolMode) -> Harness {
        let repos = Arc::new(InMemoryRepos::default());
        let key = ConversationKey::parse(BATCH_SCOPE).expect("key");
        repos
            .touch(&key, ChannelKind::Local, "fixture".into(), 100)
            .await
            .expect("touch");
        replace_rules(
            &repos,
            vec![batch_rule(
                "user-a",
                PrincipalRole::Admin,
                vec!["read_secret", "mutate_secret"],
            )],
        );
        let access = Arc::new(SyncAccess {
            repos: repos.clone(),
            armed: AtomicBool::new(false),
            count: AtomicUsize::default(),
            hit: Notify::new(),
            go: Notify::new(),
        });
        let conversations = Arc::new(SyncConversations {
            repos: repos.clone(),
        });
        let registry = Arc::new(PausingTools {
            reads: AtomicUsize::default(),
            calls: Mutex::new(Vec::new()),
            hit: Notify::new(),
            go: Notify::new(),
        });
        let llm = Arc::new(TwoToolLlm {
            calls: AtomicUsize::default(),
            write: matches!(mode, ToolMode::Write),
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
            group_debounce_ms: 0,
            max_inflight_turns: 1,
            max_read_tool_concurrency: 1,
            ..EngineSettings::default()
        };
        let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
        let tools: Arc<dyn ToolRegistryPort> = registry.clone();
        let llm_port: Arc<dyn LlmProviderPort> = llm.clone();
        let conversations_port: Arc<dyn ConversationRepo> = conversations.clone();
        let engine = EngineRuntime::with_ports(
            settings,
            pacing,
            guard,
            Arc::new(EnginePorts {
                conversations: conversations_port,
                memory: repos.clone(),
                llm: llm_port,
                channels: BTreeMap::from([(
                    ChannelKind::Local,
                    repos.clone() as Arc<dyn ChannelOutboundPort>,
                )]),
                tools: Some(tools),
                time_source: Arc::new(VirtualClock::new(100)),
            }),
        );
        Harness {
            repos,
            key,
            access,
            registry,
            llm,
            engine,
        }
    }

    async fn run(mode: ToolMode, change: &str) {
        let h = harness(mode).await;
        assert_eq!(
            h.engine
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
        timeout(Duration::from_secs(2), h.registry.hit.notified())
            .await
            .expect("first read started");
        h.access.armed.store(true, SeqCst);
        h.registry.go.notify_one();
        timeout(Duration::from_secs(2), h.access.hit.notified())
            .await
            .expect("last policy read started");
        match change {
            "mute" => h
                .repos
                .set_muted(&h.key, MuteState::Muted)
                .await
                .expect("mute"),
            "deny" => replace_rules(
                &h.repos,
                vec![batch_rule("user-a", PrincipalRole::Member, vec![])],
            ),
            _ => {}
        }
        h.access.go.notify_one();
        timeout(Duration::from_secs(2), async {
            while h.llm.calls.load(SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("tool loop finished");
        timeout(
            Duration::from_secs(2),
            h.engine.shutdown(Duration::from_secs(2)),
        )
        .await
        .expect("shutdown");
        let calls = h.registry.calls.lock().expect("calls").clone();
        let expected: &[&str] = match (matches!(mode, ToolMode::Write), change) {
            (true, "control") => &["read_secret", "mutate_secret"],
            (false, "control") => &["read_secret", "read_secret"],
            _ => &["read_secret"],
        };
        assert_eq!(calls, expected, "change={change}");
        assert_eq!(h.engine.active_actor_count(), 0);
    }

    #[tokio::test]
    async fn sync_gate_blocks_read_after_last_access_read() {
        run(ToolMode::Read, "control").await;
        run(ToolMode::Read, "mute").await;
        run(ToolMode::Read, "deny").await;
    }
    #[tokio::test]
    async fn sync_gate_blocks_write_after_last_access_read() {
        run(ToolMode::Write, "control").await;
        run(ToolMode::Write, "mute").await;
        run(ToolMode::Write, "deny").await;
    }
}

mod r10_sync_token_tool_gate {
    use super::*;
    use solen_core::policy::ToolMutability;
    use solen_core::ports::{
        AccessRuleRepo, ConversationRecord, ConversationRepo, LlmResponse, LlmToolCall,
        StoredMessage, TokenUsage, ToolCallContext, ToolName, ToolOutput, ToolSpec,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use tokio::sync::Barrier;
    use tokio::time::timeout;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum SyncTokenMode {
        Present,
        Missing,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum AsyncSource {
        Live,
        Frozen,
    }

    struct TestAccess {
        repos: Arc<InMemoryRepos>,
        sync: SyncTokenMode,
        async_source: AsyncSource,
        frozen_rules: Vec<AccessRule>,
        frozen_revision: u64,
    }

    impl AccessRuleRepo for TestAccess {
        fn resolve_access<'a>(
            &'a self,
            key: &'a ConversationKey,
            principal: &'a str,
        ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>> {
            self.repos.resolve_access(key, principal)
        }
        fn upsert_rule<'a>(
            &'a self,
            rule: &'a AccessRule,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.upsert_rule(rule)
        }
        fn list_rules(&self) -> BoxFuture<'_, Result<Vec<AccessRule>, SolenError>> {
            if self.async_source == AsyncSource::Frozen {
                let rules = self.frozen_rules.clone();
                return Box::pin(async move { Ok(rules) });
            }
            self.repos.list_rules()
        }
        fn access_revision(&self) -> BoxFuture<'_, Result<u64, SolenError>> {
            if self.async_source == AsyncSource::Frozen {
                let revision = self.frozen_revision;
                return Box::pin(async move { Ok(revision) });
            }
            self.repos.access_revision()
        }
        fn sync_access_revision(&self) -> Option<u64> {
            match self.sync {
                SyncTokenMode::Present => self.repos.sync_access_revision(),
                SyncTokenMode::Missing => None,
            }
        }
    }

    struct TestConversations {
        repos: Arc<InMemoryRepos>,
        sync: SyncTokenMode,
        async_source: AsyncSource,
        frozen_record: Option<ConversationRecord>,
        armed: AtomicBool,
    }

    impl TestConversations {
        fn freeze_active(&self) -> bool {
            self.async_source == AsyncSource::Frozen && self.armed.load(SeqCst)
        }
    }

    impl ConversationRepo for TestConversations {
        fn sync_conversation_revision(&self, key: &ConversationKey) -> Option<u64> {
            match self.sync {
                SyncTokenMode::Present => self.repos.sync_conversation_revision(key),
                SyncTokenMode::Missing => None,
            }
        }
        fn get<'a>(
            &'a self,
            key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
            if self.freeze_active() {
                let record = self.frozen_record.clone();
                return Box::pin(async move { Ok(record) });
            }
            self.repos.get(key)
        }
        fn upsert<'a>(
            &'a self,
            record: &'a ConversationRecord,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.upsert(record)
        }
        fn set_muted<'a>(
            &'a self,
            key: &'a ConversationKey,
            state: MuteState,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.set_muted(key, state)
        }
        fn touch<'a>(
            &'a self,
            key: &'a ConversationKey,
            channel: ChannelKind,
            title: String,
            now: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.touch(key, channel, title, now)
        }
        fn has_platform_message<'a>(
            &'a self,
            key: &'a ConversationKey,
            platform_id: &'a str,
        ) -> BoxFuture<'a, Result<bool, SolenError>> {
            self.repos.has_platform_message(key, platform_id)
        }
        fn append_message<'a>(
            &'a self,
            message: &'a StoredMessage,
        ) -> BoxFuture<'a, Result<i64, SolenError>> {
            self.repos.append_message(message)
        }
        fn recent_messages<'a>(
            &'a self,
            key: &'a ConversationKey,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            self.repos.recent_messages(key, limit)
        }
        fn messages_after<'a>(
            &'a self,
            key: &'a ConversationKey,
            after_id: i64,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            self.repos.messages_after(key, after_id, limit)
        }
        fn conversation_revision(
            &self,
            key: &ConversationKey,
        ) -> BoxFuture<'_, Result<Option<u64>, SolenError>> {
            if self.freeze_active() {
                return Box::pin(async move { Ok(Some(0)) });
            }
            self.repos.conversation_revision(key)
        }
    }

    struct GateTools {
        calls: Mutex<Vec<String>>,
        barrier: Option<Arc<Barrier>>,
        pause_first: AtomicBool,
        first_hit: Notify,
        first_go: Notify,
    }

    impl GateTools {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls").clone()
        }
    }

    impl ToolRegistryPort for GateTools {
        fn list_for_scope(&self, _key: &ConversationKey, _role: PrincipalRole) -> Vec<ToolSpec> {
            vec![
                ToolSpec {
                    name: ToolName::parse("read_secret").expect("valid tool"),
                    description: "Read-only synthetic tool".to_owned(),
                    input_schema: serde_json::json!({"type": "object"}),
                    mutability: ToolMutability::ReadOnly,
                    timeout_ms: 5_000,
                },
                ToolSpec {
                    name: ToolName::parse("mutate_secret").expect("valid tool"),
                    description: "Mutating synthetic tool".to_owned(),
                    input_schema: serde_json::json!({"type": "object"}),
                    mutability: ToolMutability::Mutating,
                    timeout_ms: 5_000,
                },
            ]
        }
        fn list_for_scope_versioned(
            &self,
            key: &ConversationKey,
            role: PrincipalRole,
        ) -> (u64, Vec<ToolSpec>) {
            (31, self.list_for_scope(key, role))
        }
        fn invoke<'a>(
            &'a self,
            _ctx: &'a ToolCallContext,
            tool_name: &'a str,
            _arguments: serde_json::Value,
        ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
            Box::pin(async move {
                self.calls.lock().expect("calls").push(tool_name.to_owned());
                if let Some(barrier) = &self.barrier {
                    barrier.wait().await;
                }
                if self.pause_first.swap(false, SeqCst) {
                    self.first_hit.notify_one();
                    self.first_go.notified().await;
                }
                Ok(ToolOutput {
                    content: format!("ran:{tool_name}"),
                    is_error: false,
                    truncated: false,
                })
            })
        }
    }

    struct ScriptedLlm {
        calls: AtomicUsize,
        plan: Vec<Vec<&'static str>>,
        change: Option<&'static str>,
        repos: Arc<InMemoryRepos>,
        conversations: Arc<TestConversations>,
    }

    impl LlmProviderPort for ScriptedLlm {
        fn provider_id(&self) -> &'static str {
            "r10-scripted"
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
                let turn = self.calls.fetch_add(1, SeqCst);
                if turn == 0 {
                    match self.change {
                        Some("deny") => replace_rules(
                            &self.repos,
                            vec![batch_rule("user-a", PrincipalRole::Member, vec![])],
                        ),
                        Some("mute") => self
                            .repos
                            .set_muted(
                                &ConversationKey::parse(BATCH_SCOPE).expect("key"),
                                MuteState::Muted,
                            )
                            .await
                            .expect("mute"),
                        Some(_) | None => {}
                    }
                } else {
                    // Disarm the stale conversation view before finalization checks mute state.
                    self.conversations.armed.store(false, SeqCst);
                }
                let tool_calls = self
                    .plan
                    .get(turn)
                    .map(|names| {
                        names
                            .iter()
                            .enumerate()
                            .map(|(index, name)| LlmToolCall {
                                call_id: format!("c{index}"),
                                tool_name: (*name).to_owned(),
                                arguments: serde_json::json!({}),
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(LlmResponse {
                    provider_id: "r10-scripted".to_owned(),
                    model: request.model_alias.clone(),
                    text: "answer".to_owned(),
                    tool_calls,
                    usage: TokenUsage::default(),
                })
            })
        }
    }

    struct Setup {
        access_sync: SyncTokenMode,
        conversation_sync: SyncTokenMode,
        access_async: AsyncSource,
        conversation_async: AsyncSource,
        plan: Vec<Vec<&'static str>>,
        change: Option<&'static str>,
        read_concurrency: usize,
        barrier: Option<Arc<Barrier>>,
        pause_first: bool,
    }

    impl Setup {
        fn new(plan: Vec<Vec<&'static str>>) -> Self {
            Self {
                access_sync: SyncTokenMode::Present,
                conversation_sync: SyncTokenMode::Present,
                access_async: AsyncSource::Live,
                conversation_async: AsyncSource::Live,
                plan,
                change: None,
                read_concurrency: 1,
                barrier: None,
                pause_first: false,
            }
        }
    }

    struct Harness {
        repos: Arc<InMemoryRepos>,
        tools: Arc<GateTools>,
        llm: Arc<ScriptedLlm>,
        engine: EngineRuntime,
    }

    async fn harness(setup: Setup) -> Harness {
        let repos = Arc::new(InMemoryRepos::default());
        let key = ConversationKey::parse(BATCH_SCOPE).expect("key");
        repos
            .touch(&key, ChannelKind::Local, "fixture".into(), 100)
            .await
            .expect("touch");
        replace_rules(
            &repos,
            vec![batch_rule(
                "user-a",
                PrincipalRole::Admin,
                vec!["read_secret", "mutate_secret"],
            )],
        );
        let frozen_rules = repos.list_rules().await.expect("rules");
        let frozen_revision = repos.access_revision().await.expect("revision");
        let frozen_record = repos.get(&key).await.expect("get");
        let access: Arc<dyn AccessRuleRepo> = Arc::new(TestAccess {
            repos: repos.clone(),
            sync: setup.access_sync,
            async_source: setup.access_async,
            frozen_rules,
            frozen_revision,
        });
        let conversations = Arc::new(TestConversations {
            repos: repos.clone(),
            sync: setup.conversation_sync,
            async_source: setup.conversation_async,
            frozen_record,
            armed: AtomicBool::new(true),
        });
        let tools = Arc::new(GateTools {
            calls: Mutex::new(Vec::new()),
            barrier: setup.barrier,
            pause_first: AtomicBool::new(setup.pause_first),
            first_hit: Notify::new(),
            first_go: Notify::new(),
        });
        let llm = Arc::new(ScriptedLlm {
            calls: AtomicUsize::default(),
            plan: setup.plan,
            change: setup.change,
            repos: repos.clone(),
            conversations: conversations.clone(),
        });
        let guard = Arc::new(IngressGuard::new(
            IngressGuardConfig {
                max_inflight_turns: 1,
                rate_limit_burst: 64,
                ..IngressGuardConfig::default()
            },
            access,
            repos.clone(),
        ));
        let settings = EngineSettings {
            group_debounce_ms: 0,
            max_inflight_turns: 1,
            max_read_tool_concurrency: setup.read_concurrency,
            ..EngineSettings::default()
        };
        let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
        let llm_port: Arc<dyn LlmProviderPort> = llm.clone();
        let tool_port: Arc<dyn ToolRegistryPort> = tools.clone();
        let engine = EngineRuntime::with_ports(
            settings,
            pacing,
            guard,
            Arc::new(EnginePorts {
                conversations,
                memory: repos.clone(),
                llm: llm_port,
                channels: BTreeMap::from([(
                    ChannelKind::Local,
                    repos.clone() as Arc<dyn ChannelOutboundPort>,
                )]),
                tools: Some(tool_port),
                time_source: Arc::new(VirtualClock::new(100)),
            }),
        );
        Harness {
            repos,
            tools,
            llm,
            engine,
        }
    }

    async fn admit(h: &Harness) {
        assert_eq!(
            h.engine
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
    }

    async fn wait_model_and_shutdown(h: &Harness) {
        let expected = h.llm.plan.len().saturating_add(1);
        timeout(Duration::from_secs(2), async {
            while h.llm.calls.load(SeqCst) < expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("model rounds finished");
        timeout(
            Duration::from_secs(2),
            h.engine.shutdown(Duration::from_secs(2)),
        )
        .await
        .expect("shutdown");
        assert_eq!(h.engine.active_actor_count(), 0);
    }

    async fn run_turn(h: &Harness) {
        admit(h).await;
        wait_model_and_shutdown(h).await;
    }

    fn outbound_count(h: &Harness) -> usize {
        h.repos.sent_outbound.lock().expect("outbound").len()
    }

    fn flatten(plan: &[Vec<&'static str>]) -> Vec<String> {
        plan.iter()
            .flatten()
            .map(|name| (*name).to_owned())
            .collect()
    }

    async fn apply_change(h: &Harness, change: &str) {
        match change {
            "deny" => replace_rules(
                &h.repos,
                vec![batch_rule("user-a", PrincipalRole::Member, vec![])],
            ),
            "mute" => h
                .repos
                .set_muted(
                    &ConversationKey::parse(BATCH_SCOPE).expect("key"),
                    MuteState::Muted,
                )
                .await
                .expect("mute"),
            _ => {}
        }
    }

    #[tokio::test]
    async fn missing_sync_tokens_fail_closed_on_first_tool() {
        let plans = [
            vec![vec!["read_secret"]],
            vec![vec!["mutate_secret"]],
            vec![vec!["read_secret", "read_secret"]],
            vec![vec!["read_secret", "mutate_secret"]],
        ];
        let modes = [
            (SyncTokenMode::Missing, SyncTokenMode::Present),
            (SyncTokenMode::Present, SyncTokenMode::Missing),
            (SyncTokenMode::Missing, SyncTokenMode::Missing),
        ];
        for (access_sync, conversation_sync) in modes {
            for plan in &plans {
                let h = harness(Setup {
                    access_sync,
                    conversation_sync,
                    ..Setup::new(plan.clone())
                })
                .await;
                run_turn(&h).await;
                assert!(
                    h.tools.calls().is_empty(),
                    "missing sync token must deny every tool from the first call: access={access_sync:?} conversation={conversation_sync:?} plan={plan:?}"
                );
                assert_eq!(outbound_count(&h), 1);
            }
        }
    }

    #[tokio::test]
    async fn missing_sync_access_denies_despite_stale_async_rule_reads() {
        for plan in [vec![vec!["read_secret"]], vec![vec!["mutate_secret"]]] {
            let h = harness(Setup {
                access_sync: SyncTokenMode::Missing,
                access_async: AsyncSource::Frozen,
                change: Some("deny"),
                ..Setup::new(plan)
            })
            .await;
            run_turn(&h).await;
            assert!(
                h.tools.calls().is_empty(),
                "stale async rule reads must not authorize a tool without a sync access token"
            );
        }
    }

    #[tokio::test]
    async fn missing_sync_conversation_denies_despite_stale_async_view() {
        for plan in [vec![vec!["read_secret"]], vec![vec!["mutate_secret"]]] {
            let h = harness(Setup {
                conversation_sync: SyncTokenMode::Missing,
                conversation_async: AsyncSource::Frozen,
                change: Some("mute"),
                ..Setup::new(plan)
            })
            .await;
            run_turn(&h).await;
            assert!(
                h.tools.calls().is_empty(),
                "stale async conversation view must not authorize a tool without a sync conversation token"
            );
            assert_eq!(outbound_count(&h), 0);
        }
    }

    #[tokio::test]
    async fn missing_sync_tokens_deny_after_policy_change_and_suppress_mute() {
        let modes = [
            (SyncTokenMode::Missing, SyncTokenMode::Present),
            (SyncTokenMode::Present, SyncTokenMode::Missing),
            (SyncTokenMode::Missing, SyncTokenMode::Missing),
        ];
        for (access_sync, conversation_sync) in modes {
            for change in ["deny", "mute"] {
                for plan in [vec![vec!["read_secret"]], vec![vec!["mutate_secret"]]] {
                    let h = harness(Setup {
                        access_sync,
                        conversation_sync,
                        change: Some(change),
                        ..Setup::new(plan)
                    })
                    .await;
                    run_turn(&h).await;
                    assert!(
                        h.tools.calls().is_empty(),
                        "missing sync token must deny tools after change={change}"
                    );
                    let expected_outbound = usize::from(change != "mute");
                    assert_eq!(outbound_count(&h), expected_outbound);
                }
            }
        }
    }

    #[tokio::test]
    async fn dual_sync_tokens_allow_multi_tool_and_multi_round() {
        let plans = [
            vec![vec!["read_secret", "read_secret"]],
            vec![vec!["read_secret", "mutate_secret"]],
            vec![vec!["read_secret"], vec!["mutate_secret"]],
            vec![
                vec!["read_secret", "mutate_secret"],
                vec!["read_secret", "mutate_secret"],
            ],
        ];
        for plan in plans {
            let expected = flatten(&plan);
            let h = harness(Setup::new(plan)).await;
            run_turn(&h).await;
            assert_eq!(
                h.tools.calls(),
                expected,
                "dual sync tokens must allow every authorized tool across tools and rounds"
            );
            assert_eq!(outbound_count(&h), 1);
        }
    }

    #[tokio::test]
    async fn dual_sync_tokens_allow_concurrent_reads() {
        let barrier = Arc::new(Barrier::new(4));
        let plan = vec![vec!["read_secret"; 4]];
        let h = harness(Setup {
            read_concurrency: 4,
            barrier: Some(barrier),
            ..Setup::new(plan)
        })
        .await;
        run_turn(&h).await;
        let calls = h.tools.calls();
        assert_eq!(calls.len(), 4);
        assert!(calls.iter().all(|name| name == "read_secret"));
        assert_eq!(outbound_count(&h), 1);
    }

    #[tokio::test]
    async fn dual_sync_tokens_block_policy_change_before_first_tool() {
        for change in ["deny", "mute"] {
            for plan in [vec![vec!["read_secret"]], vec![vec!["mutate_secret"]]] {
                let h = harness(Setup {
                    change: Some(change),
                    ..Setup::new(plan)
                })
                .await;
                run_turn(&h).await;
                assert!(
                    h.tools.calls().is_empty(),
                    "change={change}: committed change must deny the first tool immediately"
                );
                let expected_outbound = usize::from(change != "mute");
                assert_eq!(outbound_count(&h), expected_outbound);
            }
        }
    }

    #[tokio::test]
    async fn dual_sync_tokens_block_change_hidden_by_stale_async_reads() {
        for change in ["deny", "mute"] {
            let access_async = if change == "deny" {
                AsyncSource::Frozen
            } else {
                AsyncSource::Live
            };
            let conversation_async = if change == "mute" {
                AsyncSource::Frozen
            } else {
                AsyncSource::Live
            };
            for plan in [
                vec![vec!["read_secret", "read_secret"]],
                vec![vec!["read_secret", "mutate_secret"]],
            ] {
                let h = harness(Setup {
                    access_async,
                    conversation_async,
                    pause_first: true,
                    ..Setup::new(plan)
                })
                .await;
                admit(&h).await;
                timeout(Duration::from_secs(2), h.tools.first_hit.notified())
                    .await
                    .expect("first tool started");
                apply_change(&h, change).await;
                h.tools.first_go.notify_one();
                wait_model_and_shutdown(&h).await;
                assert_eq!(
                    h.tools.calls(),
                    vec!["read_secret".to_owned()],
                    "change={change}: zero-await sync token must deny the next tool even when async reads are stale"
                );
                if change == "mute" {
                    assert_eq!(outbound_count(&h), 0);
                }
            }
        }
    }

    #[tokio::test]
    async fn dual_sync_tokens_block_policy_change_after_first_tool() {
        for change in ["deny", "mute"] {
            for plan in [
                vec![vec!["read_secret", "read_secret"]],
                vec![vec!["read_secret", "mutate_secret"]],
            ] {
                let h = harness(Setup {
                    pause_first: true,
                    ..Setup::new(plan)
                })
                .await;
                admit(&h).await;
                timeout(Duration::from_secs(2), h.tools.first_hit.notified())
                    .await
                    .expect("first tool started");
                apply_change(&h, change).await;
                h.tools.first_go.notify_one();
                wait_model_and_shutdown(&h).await;
                let expected: Vec<String> = vec!["read_secret".to_owned()];
                assert_eq!(h.tools.calls(), expected, "change={change}");
                let expected_outbound = usize::from(change != "mute");
                assert_eq!(outbound_count(&h), expected_outbound);
            }
        }
    }
}

mod r11_enrichment_fallback_policy {
    use super::*;
    use solen_core::ports::{
        AccessRule, AccessRuleRepo, ConversationRecord, LlmResponse, MuteState, StoredMessage,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use tokio::time::timeout;

    const LIMIT: Duration = Duration::from_secs(2);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum SyncMode {
        Dual,
        MissingConversation,
        MissingAccess,
        MissingDual,
    }

    impl SyncMode {
        fn hides_access(self) -> bool {
            matches!(self, Self::MissingAccess | Self::MissingDual)
        }
        fn hides_conversation(self) -> bool {
            matches!(self, Self::MissingConversation | Self::MissingDual)
        }
    }

    const MISSING_MODES: [SyncMode; 3] = [
        SyncMode::MissingAccess,
        SyncMode::MissingConversation,
        SyncMode::MissingDual,
    ];

    struct GatedAccess {
        repos: Arc<InMemoryRepos>,
        hide_sync: bool,
        armed: AtomicBool,
        triggered: AtomicBool,
        count: AtomicUsize,
        hit: Notify,
        go: Notify,
        recheck: Notify,
    }

    impl AccessRuleRepo for GatedAccess {
        fn resolve_access<'a>(
            &'a self,
            key: &'a ConversationKey,
            principal: &'a str,
        ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>> {
            self.repos.resolve_access(key, principal)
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
        fn access_revision(&self) -> BoxFuture<'_, Result<u64, SolenError>> {
            Box::pin(async move {
                let revision = self.repos.access_revision().await?;
                if self.triggered.load(SeqCst) {
                    self.recheck.notify_one();
                }
                if self.armed.load(SeqCst) && self.count.fetch_add(1, SeqCst) == 2 {
                    self.armed.store(false, SeqCst);
                    self.triggered.store(true, SeqCst);
                    self.hit.notify_one();
                    self.go.notified().await;
                }
                Ok(revision)
            })
        }
        fn sync_access_revision(&self) -> Option<u64> {
            if self.hide_sync {
                None
            } else {
                self.repos.sync_access_revision()
            }
        }
    }

    struct GatedConversations {
        repos: Arc<InMemoryRepos>,
        hide_sync: bool,
    }

    impl ConversationRepo for GatedConversations {
        fn get<'a>(
            &'a self,
            key: &'a ConversationKey,
        ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
            self.repos.get(key)
        }
        fn upsert<'a>(
            &'a self,
            record: &'a ConversationRecord,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.upsert(record)
        }
        fn set_muted<'a>(
            &'a self,
            key: &'a ConversationKey,
            state: MuteState,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.set_muted(key, state)
        }
        fn touch<'a>(
            &'a self,
            key: &'a ConversationKey,
            channel: ChannelKind,
            title: String,
            now: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            self.repos.touch(key, channel, title, now)
        }
        fn has_platform_message<'a>(
            &'a self,
            key: &'a ConversationKey,
            platform_id: &'a str,
        ) -> BoxFuture<'a, Result<bool, SolenError>> {
            self.repos.has_platform_message(key, platform_id)
        }
        fn append_message<'a>(
            &'a self,
            message: &'a StoredMessage,
        ) -> BoxFuture<'a, Result<i64, SolenError>> {
            self.repos.append_message(message)
        }
        fn recent_messages<'a>(
            &'a self,
            key: &'a ConversationKey,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            self.repos.recent_messages(key, limit)
        }
        fn messages_after<'a>(
            &'a self,
            key: &'a ConversationKey,
            after_id: i64,
            limit: usize,
        ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
            self.repos.messages_after(key, after_id, limit)
        }
        fn conversation_revision(
            &self,
            key: &ConversationKey,
        ) -> BoxFuture<'_, Result<Option<u64>, SolenError>> {
            self.repos.conversation_revision(key)
        }
        fn sync_conversation_revision(&self, key: &ConversationKey) -> Option<u64> {
            if self.hide_sync {
                None
            } else {
                self.repos.sync_conversation_revision(key)
            }
        }
    }

    struct TwoImageEnricher {
        invocations: AtomicUsize,
        downloads: AtomicUsize,
        at_second: Notify,
        proceed: Notify,
        decided: Notify,
        second_rejected: AtomicBool,
    }

    impl InboundEnrichmentPort for TwoImageEnricher {
        fn channel_kind(&self) -> ChannelKind {
            ChannelKind::Local
        }
        fn enrich<'a>(
            &'a self,
            request: EnrichmentRequest,
            _cancel: Option<&'a dyn CancelTokenPort>,
        ) -> BoxFuture<'a, Result<EnrichmentOutcome, SolenError>> {
            Box::pin(async move {
                self.invocations.fetch_add(1, SeqCst);
                let policy = request.policy.as_ref().ok_or(SolenError::Internal {
                    component: "test",
                    detail: "missing enrichment policy".to_owned(),
                })?;
                let mut out = EnrichmentOutcome::default();
                for (index, _) in request.spec.image_locators.iter().enumerate() {
                    if index == 1 {
                        self.at_second.notify_one();
                        self.proceed.notified().await;
                    }
                    if !policy.is_current().await? {
                        if index == 1 {
                            self.second_rejected.store(true, SeqCst);
                            self.decided.notify_one();
                        }
                        return Err(SolenError::Cancelled { component: "local" });
                    }
                    self.downloads.fetch_add(1, SeqCst);
                    if index == 1 {
                        self.second_rejected.store(false, SeqCst);
                        self.decided.notify_one();
                    }
                    out.image_blocks.push(ContentBlock::Text {
                        text: format!("image-{index}"),
                    });
                }
                Ok(out)
            })
        }
    }

    struct AnswerLlm {
        calls: AtomicUsize,
        prompts: Mutex<Vec<String>>,
    }

    impl LlmProviderPort for AnswerLlm {
        fn provider_id(&self) -> &'static str {
            "r11-answer"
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
                self.calls.fetch_add(1, SeqCst);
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
                Ok(LlmResponse {
                    provider_id: "r11-answer".to_owned(),
                    model: request.model_alias.clone(),
                    text: "answer".to_owned(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                })
            })
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Change {
        None,
        Mute,
        Deny,
        Block,
    }

    struct TestHarness {
        repos: Arc<InMemoryRepos>,
        key: ConversationKey,
        access: Arc<GatedAccess>,
        conversations: Arc<GatedConversations>,
        enricher: Arc<TwoImageEnricher>,
        llm: Arc<AnswerLlm>,
        engine: EngineRuntime,
    }

    async fn test_harness(mode: SyncMode) -> TestHarness {
        let repos = Arc::new(InMemoryRepos::default());
        let key = ConversationKey::parse(BATCH_SCOPE).expect("key");
        repos
            .touch(&key, ChannelKind::Local, "fixture".into(), 100)
            .await
            .expect("touch");
        replace_rules(
            &repos,
            vec![batch_rule("user-a", PrincipalRole::Admin, vec![])],
        );
        let access = Arc::new(GatedAccess {
            repos: repos.clone(),
            hide_sync: mode.hides_access(),
            armed: AtomicBool::new(false),
            triggered: AtomicBool::new(false),
            count: AtomicUsize::default(),
            hit: Notify::new(),
            go: Notify::new(),
            recheck: Notify::new(),
        });
        let conversations = Arc::new(GatedConversations {
            repos: repos.clone(),
            hide_sync: mode.hides_conversation(),
        });
        let enricher = Arc::new(TwoImageEnricher {
            invocations: AtomicUsize::default(),
            downloads: AtomicUsize::default(),
            at_second: Notify::new(),
            proceed: Notify::new(),
            decided: Notify::new(),
            second_rejected: AtomicBool::new(false),
        });
        let llm = Arc::new(AnswerLlm {
            calls: AtomicUsize::default(),
            prompts: Mutex::new(Vec::new()),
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
            group_debounce_ms: 0,
            max_inflight_turns: 1,
            ..EngineSettings::default()
        };
        let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
        let engine = EngineRuntime::with_ports(
            settings,
            pacing,
            guard,
            Arc::new(EnginePorts {
                conversations: conversations.clone(),
                memory: repos.clone(),
                llm: llm.clone(),
                channels: BTreeMap::from([(
                    ChannelKind::Local,
                    repos.clone() as Arc<dyn ChannelOutboundPort>,
                )]),
                tools: None,
                time_source: Arc::new(VirtualClock::new(100)),
            }),
        );
        engine.register_enricher(enricher.clone(), Duration::from_secs(3));
        TestHarness {
            repos,
            key,
            access,
            conversations,
            enricher,
            llm,
            engine,
        }
    }

    fn image_request(key: &ConversationKey) -> WebhookAdmissionRequest {
        WebhookAdmissionRequest {
            message: InboundMessage {
                channel: ChannelKind::Local,
                conversation_key: key.clone(),
                event_id: "img".into(),
                platform_msg_id: Some("p-img".into()),
                sender_id: "user-a".into(),
                sender_name: "user-a".into(),
                visibility: ChatVisibility::Group,
                mentions_bot: true,
                blocks: vec![ContentBlock::Text { text: "hi".into() }],
                model_alias: None,
            },
            dedup_keys: vec!["alias:img".into()],
            enrichment: Some(DeferredEnrichment {
                channel: ChannelKind::Local,
                conversation_key: key.clone(),
                platform_msg_id: "p-img".into(),
                quote_message_id: Some("q".into()),
                image_locators: vec!["a".into(), "b".into()],
            }),
            on_admitted: None,
        }
    }

    async fn apply_change(h: &TestHarness, change: Change) {
        match change {
            Change::Mute => {
                let before = h
                    .conversations
                    .conversation_revision(&h.key)
                    .await
                    .expect("revision")
                    .expect("revision tracked");
                h.repos
                    .set_muted(&h.key, MuteState::Muted)
                    .await
                    .expect("mute");
                let record = h
                    .conversations
                    .get(&h.key)
                    .await
                    .expect("get")
                    .expect("record");
                assert!(record.muted);
                assert_ne!(
                    h.conversations
                        .conversation_revision(&h.key)
                        .await
                        .expect("revision")
                        .expect("revision tracked"),
                    before
                );
            }
            Change::Deny => replace_rules(
                &h.repos,
                vec![batch_rule("user-a", PrincipalRole::Member, vec![])],
            ),
            Change::Block => replace_rules(
                &h.repos,
                vec![batch_rule("user-a", PrincipalRole::Blocked, vec![])],
            ),
            Change::None => {}
        }
    }

    async fn wait_for_reply(h: &TestHarness) {
        timeout(LIMIT, async {
            while h.llm.calls.load(SeqCst) == 0
                || h.repos.sent_outbound.lock().expect("outbound").is_empty()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("model and reply completed");
        assert_eq!(h.llm.calls.load(SeqCst), 1);
        assert_eq!(h.repos.sent_outbound.lock().expect("outbound").len(), 1);
    }

    async fn shutdown(h: &TestHarness) {
        timeout(LIMIT, h.engine.shutdown(Duration::from_secs(2)))
            .await
            .expect("shutdown");
        assert_eq!(h.engine.active_actor_count(), 0);
    }

    async fn run_dual_post(change: Change) {
        let h = test_harness(SyncMode::Dual).await;
        assert_eq!(
            h.engine
                .admit_webhook(image_request(&h.key))
                .await
                .expect("admit"),
            Outcome::Accepted
        );
        timeout(LIMIT, h.enricher.at_second.notified())
            .await
            .expect("first download reached");
        assert_eq!(h.enricher.invocations.load(SeqCst), 1);
        assert_eq!(h.enricher.downloads.load(SeqCst), 1);
        if matches!(change, Change::None) {
            h.enricher.proceed.notify_one();
            timeout(LIMIT, h.enricher.decided.notified())
                .await
                .expect("second policy check finished");
            assert!(!h.enricher.second_rejected.load(SeqCst));
            assert_eq!(h.enricher.downloads.load(SeqCst), 2);
            wait_for_reply(&h).await;
            let prompts = h.llm.prompts.lock().expect("prompts");
            assert!(prompts.first().is_some_and(|prompt| prompt.contains("hi")));
        } else {
            h.access.armed.store(true, SeqCst);
            h.enricher.proceed.notify_one();
            timeout(LIMIT, h.access.hit.notified())
                .await
                .expect("second policy check paused");
            assert_eq!(h.enricher.downloads.load(SeqCst), 1);
            apply_change(&h, change).await;
            h.access.go.notify_one();
            timeout(LIMIT, h.enricher.decided.notified())
                .await
                .expect("second policy check finished");
            assert!(h.enricher.second_rejected.load(SeqCst));
            assert_eq!(h.enricher.downloads.load(SeqCst), 1);
            timeout(LIMIT, h.access.recheck.notified())
                .await
                .expect("post-enrichment freshness check started");
            if matches!(change, Change::Deny) {
                wait_for_reply(&h).await;
            }
        }
        shutdown(&h).await;
        if matches!(change, Change::Mute | Change::Block) {
            assert_eq!(h.llm.calls.load(SeqCst), 0);
            assert!(h.repos.sent_outbound.lock().expect("outbound").is_empty());
        }
    }

    async fn run_missing_reply(mode: SyncMode) {
        let h = test_harness(mode).await;
        assert_eq!(
            h.engine
                .admit_webhook(image_request(&h.key))
                .await
                .expect("admit"),
            Outcome::Accepted
        );
        wait_for_reply(&h).await;
        assert_eq!(h.enricher.invocations.load(SeqCst), 0, "mode={mode:?}");
        assert_eq!(h.enricher.downloads.load(SeqCst), 0, "mode={mode:?}");
        {
            let prompts = h.llm.prompts.lock().expect("prompts");
            assert_eq!(prompts.len(), 1, "mode={mode:?}");
            assert!(
                prompts.first().is_some_and(|prompt| prompt.contains("hi")),
                "mode={mode:?}"
            );
        }
        shutdown(&h).await;
    }

    async fn run_missing_suppressed(mode: SyncMode, change: Change) {
        let h = test_harness(mode).await;
        if matches!(change, Change::Block) {
            replace_rules(
                &h.repos,
                vec![batch_rule("user-a", PrincipalRole::Blocked, vec![])],
            );
        } else {
            h.repos
                .set_muted(&h.key, MuteState::Muted)
                .await
                .expect("mute");
        }
        let outcome = h
            .engine
            .admit_webhook(image_request(&h.key))
            .await
            .expect("admit");
        if matches!(change, Change::Block) {
            assert_eq!(
                outcome,
                Outcome::Ignored {
                    reason: "principal_blocked"
                }
            );
        } else {
            assert_eq!(outcome, Outcome::Accepted);
        }
        shutdown(&h).await;
        assert_eq!(h.enricher.invocations.load(SeqCst), 0, "mode={mode:?}");
        assert_eq!(h.enricher.downloads.load(SeqCst), 0, "mode={mode:?}");
        assert_eq!(h.llm.calls.load(SeqCst), 0, "mode={mode:?}");
        assert!(h.repos.sent_outbound.lock().expect("outbound").is_empty());
    }

    #[tokio::test]
    async fn missing_sync_tokens_skip_downloads_and_keep_plain_text_reply() {
        for mode in MISSING_MODES {
            run_missing_reply(mode).await;
        }
    }

    #[tokio::test]
    async fn missing_sync_tokens_keep_mute_and_block_suppression() {
        for mode in MISSING_MODES {
            run_missing_suppressed(mode, Change::Mute).await;
            run_missing_suppressed(mode, Change::Block).await;
        }
    }

    #[tokio::test]
    async fn dual_sync_tokens_download_all_images_and_reply() {
        run_dual_post(Change::None).await;
    }

    #[tokio::test]
    async fn dual_sync_tokens_mute_blocks_second_download_and_reply() {
        run_dual_post(Change::Mute).await;
    }

    #[tokio::test]
    async fn dual_sync_tokens_block_blocks_second_download_and_reply() {
        run_dual_post(Change::Block).await;
    }

    #[tokio::test]
    async fn dual_sync_tokens_rule_change_blocks_second_download() {
        run_dual_post(Change::Deny).await;
    }
}

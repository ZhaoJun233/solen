//! End-to-end regressions for QQ group UX: trusted secondary-bubble quotes, 90s/2-turn follow-up,
//! unaddressed read-only tool gate, `[NO_REPLY]` yield, and SQLite-guarded suppressed commits.

mod fixtures;
mod regressions;

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fixtures::{
    CaptureSink, FixedClock, HookedConversationRepo, MultiBubbleChannel, QueueLlm, ReadWriteTools,
    WriteCallingLlm, build_engine, image_block, open_real_storage, qq_group_msg, seed_member,
    text_blocks,
};
use solen_core::channel::ConversationKey;
use solen_core::config::{EngineSettings, ToolsConfig};
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{
    BotControlPort as _, ChannelOutboundPort, ConversationRepo, LlmProviderPort, LlmStreamSink,
    MuteState, ToolProvider, ToolRegistryPort,
};
use solen_engine::{EngineRuntime, MentionKind, PacingDecision, TurnOutcome};
use solen_plugins::ToolRegistry;
use solen_storage::SolenStorage;
use tempfile::TempDir;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

type TurnRx = oneshot::Receiver<Result<TurnOutcome, SolenError>>;

#[tokio::test]
async fn partial_bubbles_followup_ends_at_last_success_plus_ninety_seconds() {
    check_partial_bubble_pacing(MentionKind::Addressed, 90_000).await;
}

#[tokio::test]
async fn partial_bubbles_interjection_recovers_at_last_success_plus_thirty_seconds() {
    check_partial_bubble_pacing(MentionKind::Ambient, 30_000).await;
}

async fn partial_bubble_wire(
    timer: Arc<AtomicU64>,
    requests: Arc<AtomicUsize>,
) -> (
    solen_channels::onebot::OneBotV11Channel,
    tokio::task::JoinHandle<()>,
) {
    use axum::{Json, Router, routing::post};
    use serde_json::json;
    use solen_channels::onebot::{OneBotChannelDeps, OneBotV11Channel};
    use solen_core::config::OneBotV11Config;

    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let route = post(move || {
        let requests = requests.clone();
        let timer = timer.clone();
        async move {
            let index = requests.fetch_add(1, Ordering::AcqRel);
            match index {
                0 => timer.store(1_000, Ordering::Release),
                1 => timer.store(9_000, Ordering::Release),
                2 => {
                    timer.store(17_000, Ordering::Release);
                    return Json(json!({"status":"failed","retcode":100}));
                }
                _ => {}
            }
            Json(json!({"status":"ok","retcode":0,"data":{"message_id":format!("sent{index}")}}))
        }
    });
    let app = Router::new().route("/send_group_msg", route);
    let host = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let wire = OneBotV11Channel::new(
        OneBotV11Config {
            http_api_url: Some(url),
            split_paragraphs: true,
            ..Default::default()
        },
        OneBotChannelDeps {
            time_source: Arc::new(FixedClock(1_700_000_000)),
            secret_store: None,
            inbound_sink: None,
            image_fetcher: None,
        },
    )
    .unwrap();
    (wire, host)
}

async fn check_partial_bubble_pacing(mention: MentionKind, ttl_ms: u64) {
    use solen_core::ports::{DeliveryStatus, MonotonicClock};
    use solen_engine::{
        EnginePorts, IngressGuard, IngressGuardConfig, InterjectionDecider, ReplyPacingDefaults,
    };
    struct Clock(Arc<AtomicU64>);
    impl MonotonicClock for Clock {
        fn now_monotonic(&self) -> Duration {
            Duration::from_millis(self.0.load(Ordering::Acquire))
        }
    }
    struct Hit;
    impl InterjectionDecider for Hit {
        fn roll_percentile(&self, _: u64) -> u8 {
            0
        }
    }

    let direct = mention == MentionKind::Addressed;
    let scope = "group:10001";
    let dir = TempDir::new().unwrap();
    let db = open_real_storage(dir.path()).await;
    seed_member(&db, scope, "u1", PrincipalRole::Member, &[]).await;
    let clock = Arc::new(Clock(Arc::default()));
    let count = Arc::new(AtomicUsize::new(0));
    let (wire, host) = partial_bubble_wire(clock.0.clone(), count.clone()).await;
    let settings = EngineSettings {
        group_followup_window_secs: 90,
        group_interjection_enabled: !direct,
        group_interjection_cooldown_secs: 30,
        group_debounce_ms: 0,
        ..Default::default()
    };
    let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
    let engine = EngineRuntime::with_ports_decider_and_clock(
        settings,
        pacing,
        Arc::new(IngressGuard::new(
            IngressGuardConfig::default(),
            db.clone(),
            db.clone(),
        )),
        Arc::new(EnginePorts {
            conversations: db.clone(),
            memory: db.clone(),
            llm: Arc::new(QueueLlm::from_texts(&["first\n\nsecond\n\nfailed", "next"])),
            channels: [(
                solen_core::channel::ChannelKind::QqPrivate,
                Arc::new(wire) as Arc<dyn ChannelOutboundPort>,
            )]
            .into(),
            tools: None,
            time_source: Arc::new(FixedClock(1_700_000_000)),
        }),
        Arc::new(Hit),
        clock.clone(),
    );
    let first = send_text_turn(&engine, scope, "start", "start", mention, "start").await;
    assert!(
        matches!(first, TurnOutcome::Replied { status: DeliveryStatus::PartialDelivered, reply_text, .. } if reply_text == "first\n\nsecond")
    );
    assert_eq!(count.load(Ordering::Acquire), 3);
    let key = ConversationKey::parse(scope).unwrap();
    assert!(db.is_self_platform_message(&key, "sent1").await.unwrap());
    assert!(!db.is_self_platform_message(&key, "sent2").await.unwrap());
    let deadline = 9_000_u64.saturating_add(ttl_ms);
    for (id, now, expected) in [
        ("early", deadline.saturating_sub(1), direct),
        ("due", deadline, !direct),
    ] {
        clock.0.store(now, Ordering::Release);
        let result = send_text_turn(&engine, scope, id, id, MentionKind::Ambient, "next").await;
        if expected {
            assert!(matches!(result, TurnOutcome::Replied { .. }));
        } else {
            assert_eq!(
                result,
                TurnOutcome::Suppressed(PacingDecision::SuppressedPacing)
            );
        }
    }
    assert_eq!(count.load(Ordering::Acquire), 4);
    engine.shutdown(Duration::from_secs(2)).await;
    host.abort();
}

fn hooked_settings() -> EngineSettings {
    EngineSettings {
        group_debounce_ms: 80,
        group_debounce_max_messages: 8,
        record_suppressed_group_messages: true,
        ..EngineSettings::default()
    }
}

fn build_hooked_engine(
    storage: &Arc<SolenStorage>,
    hooked: &Arc<HookedConversationRepo>,
) -> EngineRuntime {
    build_engine(
        storage,
        Arc::clone(hooked) as Arc<dyn ConversationRepo>,
        Arc::new(QueueLlm::from_texts(&[])),
        Arc::new(MultiBubbleChannel::new(Vec::new())),
        None,
        hooked_settings(),
    )
}

async fn submit_ambient(
    engine: &EngineRuntime,
    scope: &str,
    ev: &str,
    pid: &str,
    sender: &str,
    blocks: Vec<ContentBlock>,
    cancel: Option<CancellationToken>,
) -> TurnRx {
    engine
        .submit(
            qq_group_msg(scope, ev, pid, sender, MentionKind::Ambient, blocks),
            None,
            cancel,
        )
        .await
        .expect("submit")
}

async fn send_text_turn_as(
    engine: &EngineRuntime,
    scope: &str,
    ev: &str,
    pid: &str,
    sender: &str,
    mention: MentionKind,
    text: &str,
) -> TurnOutcome {
    engine
        .handle_message(
            qq_group_msg(scope, ev, pid, sender, mention, text_blocks(text)),
            None,
            None,
        )
        .await
        .expect("turn")
}

async fn send_text_turn(
    engine: &EngineRuntime,
    scope: &str,
    ev: &str,
    pid: &str,
    mention: MentionKind,
    text: &str,
) -> TurnOutcome {
    send_text_turn_as(engine, scope, ev, pid, "u1", mention, text).await
}

async fn send_ambient_with_sink(
    engine: &EngineRuntime,
    scope: &str,
    ev: &str,
    pid: &str,
    text: &str,
    sink: &Arc<CaptureSink>,
) -> TurnOutcome {
    engine
        .handle_message(
            qq_group_msg(
                scope,
                ev,
                pid,
                "u1",
                MentionKind::Ambient,
                text_blocks(text),
            ),
            Some(Arc::clone(sink) as Arc<dyn LlmStreamSink>),
            None,
        )
        .await
        .expect("sink turn")
}

async fn assert_storage_state(
    storage: &SolenStorage,
    key: &ConversationKey,
    expected_rows: usize,
    expected_rev: Option<u64>,
    expected_active: i64,
) {
    assert_eq!(
        storage.recent_messages(key, 10).await.expect("rows").len(),
        expected_rows
    );
    assert_eq!(
        storage.conversation_revision(key).await.expect("rev"),
        expected_rev
    );
    assert_eq!(
        storage
            .get(key)
            .await
            .expect("conv")
            .expect("exists")
            .last_active_unix,
        expected_active
    );
}

#[tokio::test]
async fn trusted_secondary_quote_followup_window_and_clear_lifecycle() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open_real_storage(dir.path()).await;
    let scope = "group:10011";
    let key = ConversationKey::parse(scope).expect("key");
    seed_member(&storage, scope, "u1", PrincipalRole::Member, &[]).await;

    let channel = Arc::new(MultiBubbleChannel::new(vec![
        vec!["bot-1".into(), "bot-2".into()],
        vec!["bot-3".into()],
        vec!["bot-4".into()],
        vec!["bot-5".into()],
        vec!["bot-6".into()],
    ]));
    let settings = EngineSettings {
        group_debounce_ms: 0,
        group_followup_window_secs: 90,
        group_interjection_enabled: true,
        group_interjection_probability: 20,
        ..EngineSettings::default()
    };
    let engine = build_engine(
        &storage,
        Arc::clone(&storage) as Arc<dyn ConversationRepo>,
        Arc::new(QueueLlm::from_texts(&["p1\n\np2", "f1", "q1", "f2", "d2"])),
        channel,
        None,
        settings,
    );

    let d1 = send_text_turn(&engine, scope, "e1", "m1", MentionKind::Addressed, "hi").await;
    assert!(matches!(d1, TurnOutcome::Replied { .. }));
    assert!(
        storage
            .is_self_platform_message(&key, "bot-2")
            .await
            .expect("bot-2")
    );

    let f1 = send_text_turn(&engine, scope, "e2", "m2", MentionKind::Ambient, "next").await;
    assert!(matches!(f1, TurnOutcome::Replied { ref reply_text, .. } if reply_text == "f1"));

    let q1 = engine
        .handle_message(
            qq_group_msg(
                scope,
                "e3",
                "m3",
                "u1",
                MentionKind::Ambient,
                vec![
                    ContentBlock::QuoteRef {
                        quoted_message_id: "bot-2".into(),
                        preview: Some("p2".into()),
                    },
                    ContentBlock::Text {
                        text: "why?".into(),
                    },
                ],
            ),
            None,
            None,
        )
        .await
        .expect("q1");
    assert!(matches!(q1, TurnOutcome::Replied { ref reply_text, .. } if reply_text == "q1"));

    let f2 = send_text_turn(&engine, scope, "e4", "m4", MentionKind::Ambient, "more").await;
    assert!(matches!(f2, TurnOutcome::Replied { ref reply_text, .. } if reply_text == "f2"));
    let f3 = send_text_turn(&engine, scope, "e5", "m5", MentionKind::Ambient, "extra").await;
    assert_eq!(
        f3,
        TurnOutcome::Suppressed(PacingDecision::SuppressedPacing)
    );

    let d2 = send_text_turn(&engine, scope, "e6", "m6", MentionKind::Addressed, "again").await;
    assert!(matches!(d2, TurnOutcome::Replied { .. }));
    engine
        .clear_conversation_context(&key)
        .await
        .expect("clear");
    let after = send_text_turn(&engine, scope, "e7", "m7", MentionKind::Ambient, "after").await;
    assert_eq!(
        after,
        TurnOutcome::Suppressed(PacingDecision::SuppressedPacing)
    );

    engine.shutdown(Duration::from_secs(2)).await;
    (*storage)
        .clone()
        .checkpoint_and_close()
        .await
        .expect("close");
}

#[tokio::test]
async fn admin_unaddressed_mutating_tool_denied_while_read_tool_remains_visible() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open_real_storage(dir.path()).await;
    let scope = "group:10012";
    seed_member(
        &storage,
        scope,
        "admin-1",
        PrincipalRole::Admin,
        &["read_tool", "write_tool"],
    )
    .await;

    let provider = Arc::new(ReadWriteTools::new());
    let registry = Arc::new(
        ToolRegistry::with_providers(
            &ToolsConfig::default(),
            vec![Arc::clone(&provider) as Arc<dyn ToolProvider>],
            Vec::new(),
        )
        .expect("registry"),
    );
    let llm = Arc::new(WriteCallingLlm {
        offered: Mutex::new(Vec::new()),
        turn: AtomicUsize::new(0),
    });
    let settings = EngineSettings {
        group_debounce_ms: 0,
        group_followup_window_secs: 90,
        ..EngineSettings::default()
    };
    let engine = build_engine(
        &storage,
        Arc::clone(&storage) as Arc<dyn ConversationRepo>,
        Arc::clone(&llm) as Arc<dyn LlmProviderPort>,
        Arc::new(MultiBubbleChannel::new(vec![
            vec!["b1".into()],
            vec!["b2".into()],
        ])),
        Some(registry as Arc<dyn ToolRegistryPort>),
        settings,
    );

    let direct = engine
        .handle_message(
            qq_group_msg(
                scope,
                "a1",
                "p1",
                "admin-1",
                MentionKind::Addressed,
                text_blocks("hi"),
            ),
            None,
            None,
        )
        .await
        .expect("direct");
    assert!(matches!(direct, TurnOutcome::Replied { .. }));

    let followup = engine
        .handle_message(
            qq_group_msg(
                scope,
                "a2",
                "p2",
                "admin-1",
                MentionKind::Ambient,
                text_blocks("write"),
            ),
            None,
            None,
        )
        .await
        .expect("followup");
    assert!(
        matches!(followup, TurnOutcome::Replied { ref reply_text, .. } if reply_text == "after-denied-write")
    );
    assert!(provider.invoked.lock().expect("lock").is_empty());
    let offered = llm.offered.lock().expect("lock").clone();
    assert_eq!(
        offered.first().map(Vec::as_slice),
        Some(["read_tool".into(), "write_tool".into()].as_slice())
    );
    assert_eq!(
        offered.get(1).map(Vec::as_slice),
        Some(["read_tool".into()].as_slice())
    );

    engine.shutdown(Duration::from_secs(2)).await;
    (*storage)
        .clone()
        .checkpoint_and_close()
        .await
        .expect("close");
}

#[tokio::test]
async fn no_reply_yield_suppresses_delivery_and_sink_while_preserving_exact_match_and_dedup() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open_real_storage(dir.path()).await;
    let scope = "group:10013";
    let key = ConversationKey::parse(scope).expect("key");
    seed_member(&storage, scope, "u1", PrincipalRole::Member, &[]).await;

    let channel = Arc::new(MultiBubbleChannel::new(vec![
        vec!["b1".into()],
        vec!["b2".into()],
        vec!["b3".into()],
    ]));
    let settings = EngineSettings {
        group_debounce_ms: 0,
        group_followup_window_secs: 90,
        record_suppressed_group_messages: true,
        ..EngineSettings::default()
    };
    let engine = build_engine(
        &storage,
        Arc::clone(&storage) as Arc<dyn ConversationRepo>,
        Arc::new(QueueLlm::from_texts(&[
            "opened",
            "  [NO_REPLY] \n",
            "\"[NO_REPLY]\"",
            "[NO_REPLY]",
        ])),
        Arc::clone(&channel) as Arc<dyn ChannelOutboundPort>,
        None,
        settings,
    );

    let _ = send_text_turn(
        &engine,
        scope,
        "nr-1",
        "pm-1",
        MentionKind::Addressed,
        "start",
    )
    .await;
    let sink = Arc::new(CaptureSink(Mutex::new(Vec::new())));
    let yielded = send_ambient_with_sink(&engine, scope, "nr-2", "pm-2", "chatter", &sink).await;
    assert_eq!(
        yielded,
        TurnOutcome::Suppressed(PacingDecision::SuppressedPacing)
    );
    assert!(sink.0.lock().expect("lock").is_empty());
    assert_eq!(channel.sent.lock().expect("lock").len(), 1);
    let dup = send_text_turn(
        &engine,
        scope,
        "nr-2",
        "pm-2",
        MentionKind::Ambient,
        "chatter",
    )
    .await;
    assert_eq!(dup, TurnOutcome::Duplicate);
    let rows = storage.recent_messages(&key, 10).await.expect("rows");
    assert!(
        rows.iter()
            .any(|r| r.role == "user" && r.content == "chatter")
    );
    assert!(!rows.iter().any(|r| r.content.contains("[NO_REPLY]")));

    let non_exact = send_text_turn(
        &engine,
        scope,
        "nr-3",
        "pm-3",
        MentionKind::Ambient,
        "quote",
    )
    .await;
    assert!(
        matches!(non_exact, TurnOutcome::Replied { ref reply_text, .. } if reply_text == "\"[NO_REPLY]\"")
    );
    let direct = send_text_turn(
        &engine,
        scope,
        "nr-4",
        "pm-4",
        MentionKind::Addressed,
        "tag",
    )
    .await;
    assert!(
        matches!(direct, TurnOutcome::Replied { ref reply_text, .. } if reply_text == "[NO_REPLY]")
    );

    engine.shutdown(Duration::from_secs(2)).await;
    (*storage)
        .clone()
        .checkpoint_and_close()
        .await
        .expect("close");
}

#[tokio::test]
async fn suppressed_mixed_batch_positive_control_writes_surviving_own_text_only() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open_real_storage(dir.path()).await;
    let scope = "group:10014";
    let key = ConversationKey::parse(scope).expect("key");
    seed_member(&storage, scope, "user-a", PrincipalRole::Member, &[]).await;
    seed_member(&storage, scope, "user-b", PrincipalRole::Member, &[]).await;

    let settings = EngineSettings {
        group_debounce_ms: 80,
        group_debounce_max_messages: 8,
        record_suppressed_group_messages: true,
        ..EngineSettings::default()
    };
    let engine = build_engine(
        &storage,
        Arc::clone(&storage) as Arc<dyn ConversationRepo>,
        Arc::new(QueueLlm::from_texts(&[])),
        Arc::new(MultiBubbleChannel::new(Vec::new())),
        None,
        settings,
    );

    let rx_a = engine
        .submit(
            qq_group_msg(
                scope,
                "mb-1a",
                "pm-1a",
                "user-a",
                MentionKind::Ambient,
                vec![
                    ContentBlock::QuoteRef {
                        quoted_message_id: "other-msg".into(),
                        preview: Some("secret-quote-preview".into()),
                    },
                    ContentBlock::Text {
                        text: "hello ambient".into(),
                    },
                    ContentBlock::Text {
                        text: "[image omitted: unsupported]".into(),
                    },
                ],
            ),
            None,
            None,
        )
        .await
        .expect("submit a");
    let rx_b = engine
        .submit(
            qq_group_msg(
                scope,
                "mb-1b",
                "pm-1b",
                "user-b",
                MentionKind::Ambient,
                image_block(),
            ),
            None,
            None,
        )
        .await
        .expect("submit b");
    seed_member(&storage, scope, "user-b", PrincipalRole::Blocked, &[]).await;
    assert_eq!(
        rx_a.await.expect("a"),
        Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing))
    );
    assert!(rx_b.await.expect("b").is_err());
    let rows = storage.recent_messages(&key, 10).await.expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows.first().expect("row").content,
        "hello ambient [image omitted: unsupported]"
    );

    engine.shutdown(Duration::from_secs(2)).await;
    (*storage)
        .clone()
        .checkpoint_and_close()
        .await
        .expect("close");
}

#[tokio::test]
async fn suppressed_mixed_batch_negative_control_skips_when_image_sender_blocked_pre_txn() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open_real_storage(dir.path()).await;
    let hooked = Arc::new(HookedConversationRepo::new(Arc::clone(&storage)));
    let scope = "group:10016";
    let key = ConversationKey::parse(scope).expect("key");
    seed_member(&storage, scope, "user-a", PrincipalRole::Member, &[]).await;
    seed_member(&storage, scope, "user-b", PrincipalRole::Member, &[]).await;
    let engine = build_hooked_engine(&storage, &hooked);

    // Seed initial baseline row so we verify revision & last_active_unix stay unchanged.
    assert_eq!(
        send_text_turn_as(
            &engine,
            scope,
            "seed",
            "p-seed",
            "user-a",
            MentionKind::Ambient,
            "seed"
        )
        .await,
        TurnOutcome::Suppressed(PacingDecision::SuppressedPacing)
    );
    let baseline_rev = storage.conversation_revision(&key).await.expect("rev");
    let baseline_active = storage
        .get(&key)
        .await
        .expect("conv")
        .expect("exists")
        .last_active_unix;

    let storage_for_hook = Arc::clone(&storage);
    let fired = Arc::new(AtomicBool::new(false));
    let fired_hook = Arc::clone(&fired);
    hooked.arm_before_suppressed(Arc::new(move || {
        let st = Arc::clone(&storage_for_hook);
        let flag = Arc::clone(&fired_hook);
        Box::pin(async move {
            flag.store(true, Ordering::Release);
            seed_member(&st, scope, "user-b", PrincipalRole::Blocked, &[]).await;
        })
    }));
    let rx_a = submit_ambient(
        &engine,
        scope,
        "mb-2a",
        "pm-2a",
        "user-a",
        text_blocks("skip"),
        None,
    )
    .await;
    let rx_b = submit_ambient(
        &engine,
        scope,
        "mb-2b",
        "pm-2b",
        "user-b",
        image_block(),
        None,
    )
    .await;
    assert_eq!(
        rx_a.await.expect("a"),
        Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing))
    );
    assert_eq!(
        rx_b.await.expect("b"),
        Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing))
    );
    assert!(fired.load(Ordering::Acquire));
    assert_storage_state(&storage, &key, 1, baseline_rev, baseline_active).await;

    engine.shutdown(Duration::from_secs(2)).await;
    (*storage)
        .clone()
        .checkpoint_and_close()
        .await
        .expect("close");
}

#[tokio::test]
async fn suppressed_commit_respects_per_item_cancel_and_post_snapshot_mute() {
    let dir = TempDir::new().expect("tempdir");
    let storage = open_real_storage(dir.path()).await;
    let hooked = Arc::new(HookedConversationRepo::new(Arc::clone(&storage)));
    let scope = "group:10015";
    let key = ConversationKey::parse(scope).expect("key");
    seed_member(&storage, scope, "user-a", PrincipalRole::Member, &[]).await;
    seed_member(&storage, scope, "user-b", PrincipalRole::Member, &[]).await;
    let engine = build_hooked_engine(&storage, &hooked);

    let cancel_b = CancellationToken::new();
    let cancel_b_hook = cancel_b.clone();
    hooked.arm_on_conv_rev(
        4,
        Arc::new(move || {
            let tok = cancel_b_hook.clone();
            Box::pin(async move {
                tok.cancel();
                tokio::task::yield_now().await;
            })
        }),
    );
    let rx_b = submit_ambient(
        &engine,
        scope,
        "mc-1b",
        "pmc-1b",
        "user-b",
        text_blocks("drop-b"),
        Some(cancel_b),
    )
    .await;
    let rx_a = submit_ambient(
        &engine,
        scope,
        "mc-1a",
        "pmc-1a",
        "user-a",
        text_blocks("keep-a"),
        None,
    )
    .await;
    assert_eq!(
        rx_a.await.expect("a"),
        Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing))
    );
    assert_eq!(
        rx_b.await.expect("b"),
        Ok(TurnOutcome::Suppressed(PacingDecision::SuppressedPacing))
    );
    let rows = storage.recent_messages(&key, 10).await.expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows.first().expect("row").content, "keep-a");

    let active_before = storage
        .get(&key)
        .await
        .expect("conv")
        .expect("exists")
        .last_active_unix;
    let storage_for_hook = Arc::clone(&storage);
    let key_for_hook = key.clone();
    let post_mute_rev = Arc::new(Mutex::new(None));
    let rev_slot = Arc::clone(&post_mute_rev);
    hooked.arm_before_suppressed(Arc::new(move || {
        let st = Arc::clone(&storage_for_hook);
        let k = key_for_hook.clone();
        let slot = Arc::clone(&rev_slot);
        Box::pin(async move {
            st.set_muted(&k, MuteState::Muted).await.expect("mute");
            *slot.lock().expect("lock") = st.conversation_revision(&k).await.expect("rev");
        })
    }));
    let res = send_text_turn_as(
        &engine,
        scope,
        "mc-2a",
        "pmc-2a",
        "user-a",
        MentionKind::Ambient,
        "muted-race",
    )
    .await;
    assert_eq!(
        res,
        TurnOutcome::Suppressed(PacingDecision::SuppressedPacing)
    );
    let expected_rev = *post_mute_rev.lock().expect("lock");
    assert_storage_state(&storage, &key, 1, expected_rev, active_before).await;

    engine.shutdown(Duration::from_secs(2)).await;
    (*storage)
        .clone()
        .checkpoint_and_close()
        .await
        .expect("close");
}
